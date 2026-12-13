/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "technician_store.h"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>

#include "device_password.h"
#include "totp.h"
#include "log.h"
#include "sqlite_util.h"

namespace vendidesk {
namespace {

// Table names start with vd_ so they can never collide with upstream tables.
constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS vd_technicians ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " username TEXT UNIQUE NOT NULL,"
    " display_name TEXT NOT NULL,"
    " role TEXT NOT NULL CHECK(role IN ('technician','admin')),"
    " password_salt TEXT NOT NULL,"
    " password_hash TEXT NOT NULL,"
    " must_change_password INTEGER NOT NULL DEFAULT 1,"
    " disabled INTEGER NOT NULL DEFAULT 0,"
    " auth_epoch INTEGER NOT NULL DEFAULT 1,"
    " created_at INTEGER NOT NULL,"
    " updated_at INTEGER NOT NULL,"
    " last_login_at INTEGER NOT NULL DEFAULT 0,"
    " totp_secret TEXT NOT NULL DEFAULT '',"
    " totp_last_step INTEGER NOT NULL DEFAULT -1);";

constexpr const char* kColumns =
    "SELECT id, username, display_name, role, must_change_password, disabled,"
    " auth_epoch, created_at, updated_at, last_login_at, password_salt,"
    " password_hash, totp_secret, totp_last_step FROM vd_technicians ";

// Accounts that do not exist share one lock-out bucket, so guessing many
// made-up names cannot fill the lock-out table.
constexpr const char* kUnknownAccount = "\x01unknown-account";

const char* RoleText(Role role) { return role == Role::Admin ? "admin" : "technician"; }

std::string Text(sqlite3_stmt* stmt, int column) {
  const auto* text = sqlite3_column_text(stmt, column);
  return text ? reinterpret_cast<const char*>(text) : "";
}

// Number of characters, counting each UTF-8 sequence once.
size_t CharacterCount(const std::string& text) {
  size_t count = 0;
  for (unsigned char c : text)
    if ((c & 0xC0) != 0x80) ++count;
  return count;
}

std::string Lower(std::string text) {
  for (auto& c : text)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return text;
}

}  // namespace

const char* StoreErrorCode(StoreError error) {
  switch (error) {
    case StoreError::None: return "ok";
    case StoreError::InvalidUsername: return "invalid_username";
    case StoreError::InvalidDisplayName: return "invalid_display_name";
    case StoreError::WeakPassword: return "weak_password";
    case StoreError::DuplicateUsername: return "duplicate_username";
    case StoreError::NotFound: return "not_found";
    case StoreError::LastAdmin: return "last_admin";
    case StoreError::Database: return "database_error";
    case StoreError::Crypto: return "crypto_error";
  }
  return "unknown";
}

int64_t TechnicianStore::SystemNow() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

TechnicianStore::TechnicianStore(const std::string& db_path, WallClock now,
                                 DeviceAuthLimiter::Now limiter_now)
    : now_(std::move(now)),
      source_limiter_(limiter_now, kSourceFailures, kSourceAccountFailures,
                      DeviceAuthLimiter::Policy::Exponential),
      account_limiter_(limiter_now, kAccountFailures, kAccountFailures,
                       DeviceAuthLimiter::Policy::Exponential),
      // 10 wrong codes per account, 5 per address and account.
      totp_limiter_(limiter_now, 10, 5, DeviceAuthLimiter::Policy::Exponential) {
  DevicePassword::CheckSupport();
  db_ = OpenDatabase(db_path, kSchema);
}

TechnicianStore::~TechnicianStore() { sqlite3_close(db_); }

std::optional<std::string> TechnicianStore::NormaliseUsername(const std::string& username) {
  const std::string name = Lower(username);
  if (name.size() < 3 || name.size() > 64) return std::nullopt;
  for (size_t i = 0; i < name.size(); ++i) {
    const char c = name[i];
    const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    if (i == 0 && !alnum) return std::nullopt;
    if (!alnum && c != '.' && c != '_' && c != '-' && c != '@') return std::nullopt;
  }
  return name;
}

bool TechnicianStore::ValidDisplayName(const std::string& display_name) {
  if (display_name.empty() || display_name.size() > 100) return false;
  if (display_name.front() == ' ' || display_name.back() == ' ') return false;
  for (unsigned char c : display_name)
    if (c < 0x20 || c == 0x7F) return false;
  return true;
}

bool TechnicianStore::StrongEnough(const std::string& password, const std::string& username) {
  if (!DevicePassword::ValidInput(password) || password.size() > kMaxPasswordBytes)
    return false;
  if (CharacterCount(password) < kMinPasswordChars) return false;
  // Refuse the user name itself, and passwords made of one repeated character.
  if (!username.empty() && Lower(password).find(Lower(username)) != std::string::npos)
    return false;
  return password.find_first_not_of(password.front()) != std::string::npos;
}

std::optional<TechnicianStore::Record> TechnicianStore::Load(
    const char* where, int64_t id, const std::string& username) {
  const std::string sql = std::string(kColumns) + where;
  Statement stmt(db_, sql.c_str());
  if (!stmt) return std::nullopt;
  if (username.empty()) stmt.Bind(1, id); else stmt.Bind(1, username);
  if (stmt.Step() != SQLITE_ROW) return std::nullopt;
  Record record;
  auto& t = record.technician;
  sqlite3_stmt* s = stmt.get();
  t.id = sqlite3_column_int64(s, 0);
  t.username = Text(s, 1);
  t.display_name = Text(s, 2);
  t.role = Text(s, 3) == "admin" ? Role::Admin : Role::Technician;
  t.must_change_password = sqlite3_column_int64(s, 4) != 0;
  t.disabled = sqlite3_column_int64(s, 5) != 0;
  t.auth_epoch = sqlite3_column_int64(s, 6);
  t.created_at = sqlite3_column_int64(s, 7);
  t.updated_at = sqlite3_column_int64(s, 8);
  t.last_login_at = sqlite3_column_int64(s, 9);
  record.salt = Text(s, 10);
  record.hash = Text(s, 11);
  record.totp_secret = Text(s, 12);
  record.totp_last_step = sqlite3_column_int64(s, 13);
  t.totp_enabled = !record.totp_secret.empty();
  return record;
}

std::optional<Technician> TechnicianStore::Find(int64_t id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto record = Load("WHERE id=?1", id, "");
  if (!record) return std::nullopt;
  return record->technician;
}

std::optional<Technician> TechnicianStore::FindByUsername(const std::string& username) {
  const auto name = NormaliseUsername(username);
  if (!name) return std::nullopt;
  std::lock_guard<std::mutex> lock(mutex_);
  auto record = Load("WHERE username=?1", 0, *name);
  if (!record) return std::nullopt;
  return record->technician;
}

std::vector<Technician> TechnicianStore::List() {
  std::vector<Technician> result;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_, "SELECT id FROM vd_technicians ORDER BY username;");
  if (!stmt) return result;
  std::vector<int64_t> ids;
  while (stmt.Step() == SQLITE_ROW) ids.push_back(sqlite3_column_int64(stmt.get(), 0));
  for (auto id : ids)
    if (auto record = Load("WHERE id=?1", id, "")) result.push_back(record->technician);
  return result;
}

CreateResult TechnicianStore::Create(const std::string& username,
                                     const std::string& display_name,
                                     const std::string& password, Role role) {
  const auto name = NormaliseUsername(username);
  if (!name) return {StoreError::InvalidUsername, std::nullopt};
  if (!ValidDisplayName(display_name)) return {StoreError::InvalidDisplayName, std::nullopt};
  if (!StrongEnough(password, *name)) return {StoreError::WeakPassword, std::nullopt};
  const auto digest = DevicePassword::Hash(password);  // slow: outside the lock
  if (!digest) return {StoreError::Crypto, std::nullopt};

  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "INSERT INTO vd_technicians (username, display_name, role, password_salt,"
      " password_hash, must_change_password, disabled, auth_epoch, created_at,"
      " updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, 1, ?6, ?6);");
  if (!stmt) return {StoreError::Database, std::nullopt};
  stmt.Bind(1, *name);
  stmt.Bind(2, display_name);
  stmt.Bind(3, std::string(RoleText(role)));
  stmt.Bind(4, digest->salt);
  stmt.Bind(5, digest->hash);
  stmt.Bind(6, now_());
  const int rc = stmt.Step();
  if (rc == SQLITE_CONSTRAINT) return {StoreError::DuplicateUsername, std::nullopt};
  if (rc != SQLITE_DONE) return {StoreError::Database, std::nullopt};
  auto record = Load("WHERE id=?1", sqlite3_last_insert_rowid(db_), "");
  if (!record) return {StoreError::Database, std::nullopt};
  LOG_INFO("VendiDesk: created {} account [{}]", RoleText(role), *name);
  return {StoreError::None, record->technician};
}

CreateResult TechnicianStore::EnsureBootstrapAdmin(const std::string& username,
                                                   const std::string& password) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement stmt(db_, "SELECT 1 FROM vd_technicians WHERE role='admin' LIMIT 1;");
    if (!stmt) return {StoreError::Database, std::nullopt};
    if (stmt.Step() == SQLITE_ROW) return {StoreError::None, std::nullopt};
  }
  const auto name = NormaliseUsername(username);
  if (!name) return {StoreError::InvalidUsername, std::nullopt};
  // The old settings-file password may be shorter than today's rule; it is
  // accepted once, and must be replaced at the first sign-in.
  if (password.empty() || !DevicePassword::ValidInput(password) ||
      password.size() > kMaxPasswordBytes)
    return {StoreError::WeakPassword, std::nullopt};
  const auto digest = DevicePassword::Hash(password);
  if (!digest) return {StoreError::Crypto, std::nullopt};

  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "INSERT INTO vd_technicians (username, display_name, role, password_salt,"
      " password_hash, must_change_password, disabled, auth_epoch, created_at,"
      " updated_at) SELECT ?1, 'Administrator', 'admin', ?2, ?3, 1, 0, 1, ?4, ?4"
      " WHERE NOT EXISTS (SELECT 1 FROM vd_technicians WHERE role='admin');");
  if (!stmt) return {StoreError::Database, std::nullopt};
  stmt.Bind(1, *name);
  stmt.Bind(2, digest->salt);
  stmt.Bind(3, digest->hash);
  stmt.Bind(4, now_());
  const int rc = stmt.Step();
  if (rc == SQLITE_CONSTRAINT) return {StoreError::DuplicateUsername, std::nullopt};
  if (rc != SQLITE_DONE) return {StoreError::Database, std::nullopt};
  if (sqlite3_changes(db_) == 0) return {StoreError::None, std::nullopt};
  auto record = Load("WHERE id=?1", sqlite3_last_insert_rowid(db_), "");
  if (!record) return {StoreError::Database, std::nullopt};
  LOG_INFO("VendiDesk: created first admin account [{}] from the settings file", *name);
  return {StoreError::None, record->technician};
}

bool TechnicianStore::AdminWouldRemain(int64_t changing_id, bool disabled, Role role) {
  if (role == Role::Admin && !disabled) return true;
  // Only matters when the account being changed is an enabled admin today.
  {
    Statement current(db_,
        "SELECT 1 FROM vd_technicians WHERE id=?1 AND role='admin' AND disabled=0;");
    if (!current) return false;
    current.Bind(1, changing_id);
    if (current.Step() != SQLITE_ROW) return true;
  }
  Statement stmt(db_,
      "SELECT COUNT(*) FROM vd_technicians WHERE role='admin' AND disabled=0 AND id<>?1;");
  if (!stmt) return false;
  stmt.Bind(1, changing_id);
  return stmt.Step() == SQLITE_ROW && sqlite3_column_int64(stmt.get(), 0) > 0;
}

StoreError TechnicianStore::StorePassword(int64_t id, const std::string& password,
                                          bool must_change) {
  const auto digest = DevicePassword::Hash(password);
  if (!digest) return StoreError::Crypto;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_technicians SET password_salt=?1, password_hash=?2,"
      " must_change_password=?3, auth_epoch=auth_epoch+1, updated_at=?4 WHERE id=?5;");
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, digest->salt);
  stmt.Bind(2, digest->hash);
  stmt.Bind(3, static_cast<int64_t>(must_change ? 1 : 0));
  stmt.Bind(4, now_());
  stmt.Bind(5, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  return sqlite3_changes(db_) ? StoreError::None : StoreError::NotFound;
}

StoreError TechnicianStore::ResetPassword(int64_t id, const std::string& new_password) {
  const auto technician = Find(id);
  if (!technician) return StoreError::NotFound;
  if (!StrongEnough(new_password, technician->username)) return StoreError::WeakPassword;
  return StorePassword(id, new_password, true);
}

AuthResult TechnicianStore::ChangeOwnPassword(int64_t id,
                                              const std::string& current_password,
                                              const std::string& new_password,
                                              const std::string& source,
                                              StoreError* error) {
  if (error) *error = StoreError::None;
  std::optional<Record> record;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    record = Load("WHERE id=?1", id, "");
  }
  if (!record) {
    if (error) *error = StoreError::NotFound;
    return {AuthStatus::Invalid, 0, std::nullopt};
  }
  auto result = Verify(record->technician.username, source, record->technician.username,
                       record, current_password);
  if (result.status != AuthStatus::Ok) return result;
  if (new_password == current_password ||
      !StrongEnough(new_password, record->technician.username)) {
    if (error) *error = StoreError::WeakPassword;
    return {AuthStatus::Invalid, 0, std::nullopt};
  }
  if (const auto stored = StorePassword(id, new_password, false); stored != StoreError::None) {
    if (error) *error = stored;
    return {AuthStatus::Unavailable, 0, std::nullopt};
  }
  result.technician = Find(id);
  LOG_INFO("VendiDesk: account [{}] changed its password", record->technician.username);
  return result;
}

StoreError TechnicianStore::UpdateFlags(int64_t id, const char* sql, int64_t value) {
  Statement stmt(db_, sql);
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, value);
  stmt.Bind(2, now_());
  stmt.Bind(3, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  return sqlite3_changes(db_) ? StoreError::None : StoreError::NotFound;
}

StoreError TechnicianStore::SetDisabled(int64_t id, bool disabled) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto record = Load("WHERE id=?1", id, "");
  if (!record) return StoreError::NotFound;
  if (record->technician.disabled == disabled) return StoreError::None;
  if (!AdminWouldRemain(id, disabled, record->technician.role)) return StoreError::LastAdmin;
  const auto error = UpdateFlags(id,
      "UPDATE vd_technicians SET disabled=?1, auth_epoch=auth_epoch+1, updated_at=?2"
      " WHERE id=?3;", disabled ? 1 : 0);
  if (error == StoreError::None)
    LOG_INFO("VendiDesk: account [{}] {}", record->technician.username,
             disabled ? "disabled" : "enabled");
  return error;
}

StoreError TechnicianStore::SetRole(int64_t id, Role role) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto record = Load("WHERE id=?1", id, "");
  if (!record) return StoreError::NotFound;
  if (record->technician.role == role) return StoreError::None;
  if (!AdminWouldRemain(id, record->technician.disabled, role)) return StoreError::LastAdmin;
  Statement stmt(db_,
      "UPDATE vd_technicians SET role=?1, auth_epoch=auth_epoch+1, updated_at=?2"
      " WHERE id=?3;");
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, std::string(RoleText(role)));
  stmt.Bind(2, now_());
  stmt.Bind(3, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  LOG_INFO("VendiDesk: account [{}] is now {}", record->technician.username, RoleText(role));
  return StoreError::None;
}

StoreError TechnicianStore::SetDisplayName(int64_t id, const std::string& display_name) {
  if (!ValidDisplayName(display_name)) return StoreError::InvalidDisplayName;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_technicians SET display_name=?1, updated_at=?2 WHERE id=?3;");
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, display_name);
  stmt.Bind(2, now_());
  stmt.Bind(3, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  return sqlite3_changes(db_) ? StoreError::None : StoreError::NotFound;
}

StoreError TechnicianStore::EnableTotp(int64_t id, const std::string& base32_secret,
                                       int64_t step) {
  if (!totp::Base32Decode(base32_secret)) return StoreError::Crypto;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_technicians SET totp_secret=?1, totp_last_step=?2, updated_at=?3"
      " WHERE id=?4;");
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, base32_secret);
  stmt.Bind(2, step);
  stmt.Bind(3, now_());
  stmt.Bind(4, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  if (!sqlite3_changes(db_)) return StoreError::NotFound;
  LOG_INFO("VendiDesk: account id {} set up two-step sign-in", id);
  return StoreError::None;
}

StoreError TechnicianStore::ClearTotp(int64_t id) {
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_technicians SET totp_secret='', totp_last_step=-1,"
      " auth_epoch=auth_epoch+1, updated_at=?1 WHERE id=?2;");
  if (!stmt) return StoreError::Database;
  stmt.Bind(1, now_());
  stmt.Bind(2, id);
  if (stmt.Step() != SQLITE_DONE) return StoreError::Database;
  if (!sqlite3_changes(db_)) return StoreError::NotFound;
  LOG_INFO("VendiDesk: two-step sign-in reset for account id {}", id);
  return StoreError::None;
}

AuthResult TechnicianStore::VerifyTotp(int64_t id, const std::string& code,
                                       const std::string& source) {
  std::optional<Record> record;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    record = Load("WHERE id=?1", id, "");
  }
  if (!record || record->totp_secret.empty())
    return {AuthStatus::Invalid, 0, std::nullopt};
  const std::string account = "totp:" + std::to_string(id);
  const std::string address = source.empty() ? "unknown" : source;
  std::optional<int64_t> step;
  const auto checked = totp_limiter_.Verify(account, address + "\n" + account, [&] {
    step = totp::Match(record->totp_secret, code, now_());
    // A code from a step already used is refused (and counts as a failure).
    return step.has_value() && *step > record->totp_last_step;
  });
  if (checked.retry_after > 0) return {AuthStatus::Locked, checked.retry_after, std::nullopt};
  if (!checked.authenticated) return {AuthStatus::Invalid, 0, std::nullopt};
  std::lock_guard<std::mutex> lock(mutex_);
  // Record the step atomically: a second request with the same code loses.
  Statement stmt(db_,
      "UPDATE vd_technicians SET totp_last_step=?1 WHERE id=?2 AND totp_last_step<?1"
      " AND auth_epoch=?3 AND disabled=0;");
  if (!stmt) return {AuthStatus::Unavailable, 0, std::nullopt};
  stmt.Bind(1, *step);
  stmt.Bind(2, id);
  stmt.Bind(3, record->technician.auth_epoch);
  if (stmt.Step() != SQLITE_DONE) return {AuthStatus::Unavailable, 0, std::nullopt};
  if (!sqlite3_changes(db_)) {
    return {record->technician.disabled ? AuthStatus::Disabled : AuthStatus::Invalid, 0,
            std::nullopt};
  }
  auto fresh = Load("WHERE id=?1", id, "");
  if (!fresh) return {AuthStatus::Unavailable, 0, std::nullopt};
  return {AuthStatus::Ok, 0, fresh->technician};
}

AuthResult TechnicianStore::Authenticate(const std::string& username,
                                         const std::string& password,
                                         const std::string& source) {
  const auto name = NormaliseUsername(username);
  std::optional<Record> record;
  if (name) {
    std::lock_guard<std::mutex> lock(mutex_);
    record = Load("WHERE username=?1", 0, *name);
  }
  auto result = Verify(record ? record->technician.username : kUnknownAccount, source,
                       name ? *name : username, record, password);
  if (result.status == AuthStatus::Ok) {
    std::lock_guard<std::mutex> lock(mutex_);
    // Only count the sign-in if nothing changed while the password was checked.
    Statement stmt(db_,
        "UPDATE vd_technicians SET last_login_at=?1 WHERE id=?2 AND auth_epoch=?3"
        " AND disabled=0;");
    if (!stmt) return {AuthStatus::Unavailable, 0, std::nullopt};
    stmt.Bind(1, now_());
    stmt.Bind(2, record->technician.id);
    stmt.Bind(3, record->technician.auth_epoch);
    if (stmt.Step() != SQLITE_DONE) return {AuthStatus::Unavailable, 0, std::nullopt};
    if (sqlite3_changes(db_) == 0) return {AuthStatus::Invalid, 0, std::nullopt};
    auto fresh = Load("WHERE id=?1", record->technician.id, "");
    if (!fresh) return {AuthStatus::Unavailable, 0, std::nullopt};
    result.technician = fresh->technician;
  }
  return result;
}

// Lock-out buckets: the network address; the address plus the typed name; and
// the account alone (all unknown names share one bucket).
AuthResult TechnicianStore::Verify(const std::string& account,
                                   const std::string& address,
                                   const std::string& typed_name,
                                   const std::optional<Record>& record,
                                   const std::string& password) {
  const std::string pair = address + "\n" + typed_name;
  // Refuse at once, without the password calculation, while a limit cools down.
  const int waiting = std::max(source_limiter_.CooldownRemaining(address, pair),
                               account_limiter_.CooldownRemaining(account, account));
  if (waiting > 0) return {AuthStatus::Locked, waiting, std::nullopt};

  bool password_ok = false;
  int inner_retry = 0;
  const auto outer = source_limiter_.Verify(address, pair, [&] {
    const auto inner = account_limiter_.Verify(account, account, [&] {
      // Digests not in today's format are treated as missing, so an old or
      // damaged record can never be accepted by a weaker check.
      std::optional<DevicePasswordRecord> stored;
      if (record) {
        DevicePasswordRecord candidate{record->salt, record->hash};
        if (DevicePassword::IsCurrent(candidate)) stored = candidate;
      }
      // The same amount of work is done whether or not the account exists.
      const auto verified = DevicePassword::Verify(stored, password);
      password_ok = verified.has_value() && stored.has_value();
      return password_ok;
    });
    inner_retry = inner.retry_after;
    return inner.authenticated;
  });
  if (outer.retry_after > 0 || inner_retry > 0)
    return {AuthStatus::Locked, std::max(outer.retry_after, inner_retry), std::nullopt};
  if (!outer.authenticated || !password_ok || !record)
    return {AuthStatus::Invalid, 0, std::nullopt};
  if (record->technician.disabled) return {AuthStatus::Disabled, 0, std::nullopt};
  return {AuthStatus::Ok, 0, record->technician};
}

}  // namespace vendidesk
