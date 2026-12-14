/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "enrol_store.h"

#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cctype>
#include <string_view>

#include "log.h"
#include "sqlite_util.h"

namespace vendidesk {
namespace {

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS vd_enrol_codes ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " code_hash TEXT NOT NULL UNIQUE,"
    " label TEXT NOT NULL,"
    " created_by TEXT NOT NULL,"
    " created_at INTEGER NOT NULL,"
    " expires_at INTEGER NOT NULL,"
    " max_uses INTEGER NOT NULL,"
    " uses INTEGER NOT NULL DEFAULT 0,"
    " group_id INTEGER NOT NULL DEFAULT 0,"
    " revoked_at INTEGER NOT NULL DEFAULT 0);";

// No 0/O, 1/I: easy to read out and type.
constexpr char kAlphabet[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
constexpr size_t kCodeLength = 12;  // 12 x 5 bits = 60 bits

std::string Digest(const std::string& code) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  const std::string input = "vendidesk-enrol:" + code;
  SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (auto byte : digest) {
    out += hex[byte >> 4];
    out += hex[byte & 15];
  }
  return out;
}

std::string Clip(const std::string& text, size_t limit) {
  std::string out = text.substr(0, limit);
  for (auto& c : out)
    if (static_cast<unsigned char>(c) < 0x20) c = ' ';
  return out;
}

}  // namespace

const char* RedeemResultCode(RedeemResult result) {
  switch (result) {
    case RedeemResult::Taken: return "ok";
    case RedeemResult::Unknown: return "code_unknown";
    case RedeemResult::Expired: return "code_expired";
    case RedeemResult::Revoked: return "code_revoked";
    case RedeemResult::UsedUp: return "code_used_up";
    case RedeemResult::Database: return "database_error";
  }
  return "unknown";
}

EnrolStore::EnrolStore(const std::string& db_path, WallClock now) : now_(std::move(now)) {
  db_ = OpenDatabase(db_path, kSchema);
}

EnrolStore::~EnrolStore() { sqlite3_close(db_); }

std::string EnrolStore::Normalize(const std::string& text) {
  if (text.size() > 32) return {};
  std::string code;
  for (char c : text) {
    if (c == '-' || c == ' ') continue;
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (std::string_view(kAlphabet).find(c) == std::string_view::npos) return {};
    code += c;
  }
  return code.size() == kCodeLength ? code : std::string();
}

std::string EnrolStore::Display(const std::string& code) {
  if (code.size() != kCodeLength) return code;
  return code.substr(0, 4) + "-" + code.substr(4, 4) + "-" + code.substr(8, 4);
}

std::optional<std::string> EnrolStore::Create(const std::string& label, int64_t days, int64_t max_uses,
                                              int64_t group_id, const std::string& created_by,
                                              int64_t* id, std::string* error) {
  auto fail = [&](const char* reason) -> std::optional<std::string> {
    if (error) *error = reason;
    return std::nullopt;
  };
  if (label.empty() || label.size() > 100) return fail("invalid_label");
  for (unsigned char c : label)
    if (c < 0x20) return fail("invalid_label");
  if (days < 1 || days > kMaxDays) return fail("invalid_days");
  if (max_uses < 1 || max_uses > kMaxUses) return fail("invalid_uses");
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  const int64_t now = now_();
  {
    Statement live(db_, "SELECT COUNT(*) FROM vd_enrol_codes WHERE revoked_at=0 AND expires_at>?1;");
    if (!live) return fail("database_error");
    live.Bind(1, now);
    if (live.Step() != SQLITE_ROW) return fail("database_error");
    if (live.Int(0) >= static_cast<int64_t>(kMaxCodes)) return fail("too_many_codes");
  }
  unsigned char random[kCodeLength];
  if (RAND_priv_bytes(random, sizeof(random)) != 1) return fail("random_failed");
  std::string code;
  for (auto byte : random) code += kAlphabet[byte & 31];  // 32 symbols: no bias
  Statement stmt(db_,
      "INSERT INTO vd_enrol_codes (code_hash, label, created_by, created_at, expires_at, max_uses, group_id)"
      " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);");
  if (!stmt) return fail("database_error");
  stmt.Bind(1, Digest(code));
  stmt.Bind(2, label);
  stmt.Bind(3, Clip(created_by, 64));
  stmt.Bind(4, now);
  stmt.Bind(5, now + days * 24 * 3600);
  stmt.Bind(6, max_uses);
  stmt.Bind(7, group_id);
  if (stmt.Step() != SQLITE_DONE) return fail("database_error");
  if (id) *id = sqlite3_last_insert_rowid(db_);
  return code;
}

std::vector<EnrolCode> EnrolStore::List() {
  std::vector<EnrolCode> codes;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT id, label, created_by, created_at, expires_at, revoked_at, max_uses, uses, group_id"
      " FROM vd_enrol_codes ORDER BY id DESC LIMIT 1000;");
  if (!stmt) return codes;
  while (stmt.Step() == SQLITE_ROW)
    codes.push_back({stmt.Int(0), stmt.Text(1), stmt.Text(2), stmt.Int(3), stmt.Int(4), stmt.Int(5),
                     stmt.Int(6), stmt.Int(7), stmt.Int(8)});
  return codes;
}

bool EnrolStore::Revoke(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "UPDATE vd_enrol_codes SET revoked_at=?2 WHERE id=?1 AND revoked_at=0;");
  if (!stmt) return false;
  stmt.Bind(1, id);
  stmt.Bind(2, std::max<int64_t>(now_(), 1));
  return stmt.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

RedeemResult EnrolStore::Redeem(const std::string& text, EnrolCode* out) {
  const std::string code = Normalize(text);
  if (code.empty()) return RedeemResult::Unknown;
  const std::string hash = Digest(code);
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  const int64_t now = now_();
  EnrolCode record;
  {
    Statement find(db_,
        "SELECT id, label, created_by, created_at, expires_at, revoked_at, max_uses, uses, group_id"
        " FROM vd_enrol_codes WHERE code_hash=?1;");
    if (!find) return RedeemResult::Database;
    find.Bind(1, hash);
    if (find.Step() != SQLITE_ROW) return RedeemResult::Unknown;
    record = {find.Int(0), find.Text(1), find.Text(2), find.Int(3), find.Int(4), find.Int(5),
              find.Int(6), find.Int(7), find.Int(8)};
  }
  if (record.revoked_at) return RedeemResult::Revoked;
  if (now >= record.expires_at) return RedeemResult::Expired;
  Statement use(db_,
      "UPDATE vd_enrol_codes SET uses=uses+1 WHERE id=?1 AND revoked_at=0 AND expires_at>?2 AND uses<max_uses;");
  if (!use) return RedeemResult::Database;
  use.Bind(1, record.id);
  use.Bind(2, now);
  if (use.Step() != SQLITE_DONE) return RedeemResult::Database;
  if (sqlite3_changes(db_) != 1) return RedeemResult::UsedUp;
  record.uses += 1;
  if (out) *out = record;
  return RedeemResult::Taken;
}

void EnrolStore::Unredeem(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "UPDATE vd_enrol_codes SET uses=uses-1 WHERE id=?1 AND uses>0;");
  if (!stmt) return;
  stmt.Bind(1, id);
  stmt.Step();
}

}  // namespace vendidesk
