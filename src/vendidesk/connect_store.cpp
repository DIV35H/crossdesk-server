/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "connect_store.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>

#include "log.h"
#include "sqlite_util.h"

namespace vendidesk {
namespace {

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS vd_connect_tickets ("
    " token_hash TEXT PRIMARY KEY,"
    " technician_id INTEGER NOT NULL,"
    " auth_epoch INTEGER NOT NULL,"
    " device_id TEXT NOT NULL,"
    " created_at INTEGER NOT NULL,"
    " expires_at INTEGER NOT NULL,"
    " used_at INTEGER NOT NULL DEFAULT 0,"
    " log_id INTEGER NOT NULL DEFAULT 0);"
    "CREATE INDEX IF NOT EXISTS vd_connect_tickets_technician ON vd_connect_tickets(technician_id);"
    "CREATE TABLE IF NOT EXISTS vd_connection_log ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " at INTEGER NOT NULL,"
    " technician_id INTEGER NOT NULL DEFAULT 0,"
    " username TEXT NOT NULL DEFAULT '',"
    " device_id TEXT NOT NULL,"
    " device_name TEXT NOT NULL DEFAULT '',"
    " source TEXT NOT NULL DEFAULT '',"
    " client_id TEXT NOT NULL DEFAULT '',"
    " outcome TEXT NOT NULL,"
    " reason TEXT NOT NULL DEFAULT '',"
    " connected_at INTEGER NOT NULL DEFAULT 0,"
    " ended_at INTEGER NOT NULL DEFAULT 0);"
    "CREATE INDEX IF NOT EXISTS vd_connection_log_at ON vd_connection_log(at);"
    "CREATE INDEX IF NOT EXISTS vd_connection_log_open ON vd_connection_log(device_id, client_id)"
    " WHERE connected_at > 0 AND ended_at = 0;";

std::string Hex(const unsigned char* data, size_t size) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 15];
  }
  return out;
}

std::string RandomHex32() {
  std::array<unsigned char, 32> buffer{};
  if (RAND_priv_bytes(buffer.data(), static_cast<int>(buffer.size())) != 1) return {};
  auto text = Hex(buffer.data(), buffer.size());
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return text;
}

std::string Digest(const std::string& token) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(token.data()), token.size(), digest);
  return Hex(digest, sizeof(digest));
}

std::string Clip(const std::string& text, size_t limit) {
  std::string out = text.substr(0, limit);
  for (auto& c : out)
    if (static_cast<unsigned char>(c) < 0x20) c = ' ';
  return out;
}

}  // namespace

ConnectStore::ConnectStore(const std::string& db_path, WallClock now) : now_(std::move(now)) {
  db_ = OpenDatabase(db_path, kSchema);
  try {  // step 6 columns, added to logs created by step 4
    EnsureColumn(db_, "vd_connection_log", "method", "TEXT NOT NULL DEFAULT ''");
    EnsureColumn(db_, "vd_connection_log", "auth_epoch", "INTEGER NOT NULL DEFAULT 0");
    EnsureColumn(db_, "vd_connection_log", "end_reason", "TEXT NOT NULL DEFAULT ''");
  } catch (...) {
    sqlite3_close(db_);
    db_ = nullptr;
    throw;
  }
}

ConnectStore::~ConnectStore() { sqlite3_close(db_); }

bool ConnectStore::ValidTicketFormat(const std::string& ticket) {
  return ticket.size() == 64 && ticket.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::optional<std::string> ConnectStore::Issue(int64_t technician_id, int64_t auth_epoch,
                                               const std::string& username,
                                               const std::string& device_id,
                                               const std::string& device_name,
                                               const std::string& source, std::string* refusal) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Prune();
  const int64_t now = now_();
  {
    Statement open(db_,
        "SELECT COUNT(*) FROM vd_connect_tickets WHERE technician_id=?1 AND used_at=0 AND expires_at>?2;");
    if (!open) return std::nullopt;
    open.Bind(1, technician_id);
    open.Bind(2, now);
    if (open.Step() != SQLITE_ROW) return std::nullopt;
    if (open.Int(0) >= static_cast<int64_t>(kMaxOpenTicketsPerTechnician)) {
      if (refusal) *refusal = "too_many_tickets";
      return std::nullopt;
    }
  }
  const std::string ticket = RandomHex32();
  if (ticket.size() != 64) return std::nullopt;

  if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return std::nullopt;
  bool ok = false;
  {
    Statement log(db_,
        "INSERT INTO vd_connection_log (at, technician_id, username, device_id, device_name, source, outcome, reason,"
        " method, auth_epoch) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'allowed', 'ticket issued', 'ticket', ?7);");
    if (log) {
      log.Bind(1, now);
      log.Bind(2, technician_id);
      log.Bind(3, Clip(username, 64));
      log.Bind(4, device_id);
      log.Bind(5, Clip(device_name, 400));
      log.Bind(6, Clip(source, 64));
      log.Bind(7, auth_epoch);
      ok = log.Step() == SQLITE_DONE;
    }
  }
  if (ok) {
    const int64_t log_id = sqlite3_last_insert_rowid(db_);
    Statement stmt(db_,
        "INSERT INTO vd_connect_tickets (token_hash, technician_id, auth_epoch, device_id, created_at, expires_at, log_id)"
        " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, Digest(ticket));
      stmt.Bind(2, technician_id);
      stmt.Bind(3, auth_epoch);
      stmt.Bind(4, device_id);
      stmt.Bind(5, now);
      stmt.Bind(6, now + kTicketSeconds);
      stmt.Bind(7, log_id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  sqlite3_exec(db_, ok ? "COMMIT;" : "ROLLBACK;", nullptr, nullptr, nullptr);
  if (!ok) {
    LOG_ERROR("VendiDesk: could not store a connect ticket");
    return std::nullopt;
  }
  LOG_INFO("VendiDesk: connect ticket for [{}] to device [{}] issued (from {})", username, device_id, source);
  return ticket;
}

TakeResult ConnectStore::Take(const std::string& ticket, const std::string& client_id,
                              ConnectTicket* out) {
  if (!ValidTicketFormat(ticket)) return TakeResult::Unknown;
  const std::string hash = Digest(ticket);
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  ConnectTicket record;
  {
    Statement find(db_,
        "SELECT technician_id, auth_epoch, device_id, created_at, expires_at, used_at, log_id"
        " FROM vd_connect_tickets WHERE token_hash=?1;");
    if (!find) return TakeResult::Unknown;
    find.Bind(1, hash);
    if (find.Step() != SQLITE_ROW) return TakeResult::Unknown;
    record = {find.Int(0), find.Int(1), find.Text(2), find.Int(3), find.Int(4), find.Int(5), find.Int(6)};
  }
  // The conditional update is what makes a ticket single-use, even if two
  // requests race: only one of them changes the row.
  Statement use(db_, "UPDATE vd_connect_tickets SET used_at=?1 WHERE token_hash=?2 AND used_at=0;");
  if (!use) return TakeResult::Unknown;
  const int64_t now = std::max<int64_t>(now_(), 1);
  use.Bind(1, now);
  use.Bind(2, hash);
  if (use.Step() != SQLITE_DONE || sqlite3_changes(db_) != 1) {
    if (out) *out = record;
    return TakeResult::AlreadyUsed;
  }
  record.used_at = now;
  if (out) *out = record;
  (void)client_id;
  return TakeResult::Taken;
}

int64_t ConnectStore::LogRefused(int64_t technician_id, const std::string& username,
                                 const std::string& device_id, const std::string& source,
                                 const std::string& client_id, const std::string& reason) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "INSERT INTO vd_connection_log (at, technician_id, username, device_id, device_name, source, client_id, outcome, reason)"
      " VALUES (?1, ?2, ?3, ?4, COALESCE((SELECT name FROM vd_devices WHERE device_id=?4), ''), ?5, ?6, 'refused', ?7);");
  if (!stmt) return 0;
  stmt.Bind(1, now_());
  stmt.Bind(2, technician_id);
  stmt.Bind(3, Clip(username, 64));
  stmt.Bind(4, Clip(device_id, 128));
  stmt.Bind(5, Clip(source, 64));
  stmt.Bind(6, Clip(client_id, 128));
  stmt.Bind(7, Clip(reason, 64));
  if (stmt.Step() != SQLITE_DONE) {
    LOG_ERROR("VendiDesk: could not write the connection log");
    return 0;
  }
  LOG_INFO("VendiDesk: connection to [{}] refused ({}) for [{}] from {}", Clip(device_id, 128),
           reason, username.empty() ? Clip(client_id, 128) : username, source);
  return sqlite3_last_insert_rowid(db_);
}

void ConnectStore::MarkRefused(int64_t log_id, const std::string& client_id,
                               const std::string& source, const std::string& reason) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_connection_log SET outcome='refused', reason=?2,"
      " client_id=CASE WHEN ?3='' THEN client_id ELSE ?3 END,"
      " source=CASE WHEN ?4='' THEN source ELSE ?4 END WHERE id=?1;");
  if (!stmt) return;
  stmt.Bind(1, log_id);
  stmt.Bind(2, Clip(reason, 64));
  stmt.Bind(3, Clip(client_id, 128));
  stmt.Bind(4, Clip(source, 64));
  stmt.Step();
}

void ConnectStore::MarkConnected(int64_t log_id, const std::string& client_id,
                                 const std::string& source) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_connection_log SET outcome='connected', reason='', connected_at=?2,"
      " client_id=CASE WHEN ?3='' THEN client_id ELSE ?3 END,"
      " source=CASE WHEN ?4='' THEN source ELSE ?4 END WHERE id=?1;");
  if (!stmt) return;
  stmt.Bind(1, log_id);
  stmt.Bind(2, std::max<int64_t>(now_(), 1));
  stmt.Bind(3, Clip(client_id, 128));
  stmt.Bind(4, Clip(source, 64));
  if (stmt.Step() != SQLITE_DONE) LOG_ERROR("VendiDesk: could not update the connection log");
}

void ConnectStore::MarkEnded(const std::string& device_id, const std::string& client_id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_connection_log SET ended_at=?1 WHERE device_id=?2 AND client_id=?3"
      " AND connected_at>0 AND ended_at=0;");
  if (!stmt) return;
  stmt.Bind(1, std::max<int64_t>(now_(), 1));
  stmt.Bind(2, device_id);
  stmt.Bind(3, client_id);
  stmt.Step();
}

std::vector<ConnectionEntry> ConnectStore::List(size_t limit, int64_t before_id,
                                               const LogFilter& filter) {
  std::vector<ConnectionEntry> entries;
  limit = std::min<size_t>(std::max<size_t>(limit, 1), 1000);
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT id, at, technician_id, username, device_id, device_name, source, client_id, outcome, reason,"
      " connected_at, ended_at, method, end_reason FROM vd_connection_log"
      " WHERE (?1=0 OR id<?1) AND (?3='' OR username=?3) AND (?4='' OR device_id=?4)"
      " AND (?5='' OR outcome=?5) AND (?6=0 OR at>=?6) AND (?7=0 OR at<?7)"
      " ORDER BY id DESC LIMIT ?2;");
  if (!stmt) return entries;
  stmt.Bind(1, before_id);
  stmt.Bind(2, static_cast<int64_t>(limit));
  stmt.Bind(3, filter.username);
  stmt.Bind(4, filter.device);
  stmt.Bind(5, filter.outcome);
  stmt.Bind(6, filter.from);
  stmt.Bind(7, filter.to);
  while (stmt.Step() == SQLITE_ROW)
    entries.push_back({stmt.Int(0), stmt.Int(1), stmt.Int(2), stmt.Text(3), stmt.Text(4), stmt.Text(5),
                       stmt.Text(6), stmt.Text(7), stmt.Text(8), stmt.Text(9), stmt.Int(10), stmt.Int(11),
                       stmt.Text(12), stmt.Text(13)});
  return entries;
}

int64_t ConnectStore::BeginAttempt(int64_t technician_id, int64_t auth_epoch,
                                   const std::string& username, const std::string& device_id,
                                   const std::string& source, const std::string& client_id,
                                   const std::string& method) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Prune();
  Statement stmt(db_,
      "INSERT INTO vd_connection_log (at, technician_id, username, device_id, device_name, source, client_id,"
      " outcome, reason, method, auth_epoch) VALUES (?1, ?2, ?3, ?4,"
      " COALESCE((SELECT name FROM vd_devices WHERE device_id=?4), ''), ?5, ?6, 'allowed', 'checking password',"
      " ?7, ?8);");
  if (!stmt) return 0;
  stmt.Bind(1, now_());
  stmt.Bind(2, technician_id);
  stmt.Bind(3, Clip(username, 64));
  stmt.Bind(4, Clip(device_id, 128));
  stmt.Bind(5, Clip(source, 64));
  stmt.Bind(6, Clip(client_id, 128));
  stmt.Bind(7, Clip(method, 16));
  stmt.Bind(8, auth_epoch);
  if (stmt.Step() != SQLITE_DONE) {
    LOG_ERROR("VendiDesk: could not write the connection log");
    return 0;
  }
  return sqlite3_last_insert_rowid(db_);
}

int64_t ConnectStore::CountRefusals(int64_t technician_id, const std::string& reason, int64_t since) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT COUNT(*) FROM vd_connection_log WHERE technician_id=?1 AND outcome='refused'"
      " AND reason=?2 AND at>=?3;");
  if (!stmt) return -1;
  stmt.Bind(1, technician_id);
  stmt.Bind(2, reason);
  stmt.Bind(3, since);
  if (stmt.Step() != SQLITE_ROW) return -1;
  return stmt.Int(0);
}

std::vector<OpenSession> ConnectStore::OpenSessions(size_t limit) {
  std::vector<OpenSession> sessions;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT id, technician_id, auth_epoch, device_id, client_id, method FROM vd_connection_log"
      " WHERE connected_at>0 AND ended_at=0 ORDER BY id DESC LIMIT ?1;");
  if (!stmt) throw std::runtime_error("cannot read open sessions");
  stmt.Bind(1, static_cast<int64_t>(limit));
  while (stmt.Step() == SQLITE_ROW)
    sessions.push_back({stmt.Int(0), stmt.Int(1), stmt.Int(2), stmt.Text(3), stmt.Text(4), stmt.Text(5)});
  return sessions;
}

bool ConnectStore::EndSession(int64_t log_id, const std::string& reason) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_connection_log SET ended_at=?2, end_reason=?3 WHERE id=?1 AND connected_at>0 AND ended_at=0;");
  if (!stmt) return false;
  stmt.Bind(1, log_id);
  stmt.Bind(2, std::max<int64_t>(now_(), 1));
  stmt.Bind(3, Clip(reason, 64));
  return stmt.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

void ConnectStore::Prune() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  const int64_t now = now_();
  if (now - last_prune_ < 3600 && last_prune_ <= now) return;
  last_prune_ = now;
  Statement tickets(db_, "DELETE FROM vd_connect_tickets WHERE expires_at < ?1;");
  if (tickets) {
    tickets.Bind(1, now - 24 * 3600);
    tickets.Step();
  }
  Statement log(db_, "DELETE FROM vd_connection_log WHERE at < ?1;");
  if (log) {
    log.Bind(1, now - kLogRetentionSeconds);
    log.Step();
  }
}

}  // namespace vendidesk
