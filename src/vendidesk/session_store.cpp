/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "session_store.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <array>

#include "sqlite_util.h"

namespace vendidesk {
namespace {

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS vd_sessions ("
    " token_hash TEXT PRIMARY KEY,"
    " technician_id INTEGER NOT NULL,"
    " auth_epoch INTEGER NOT NULL,"
    " stage TEXT NOT NULL CHECK(stage IN ('change_password','totp_setup','totp','active')),"
    " csrf TEXT NOT NULL,"
    " pending_totp_secret TEXT NOT NULL DEFAULT '',"
    " created_at INTEGER NOT NULL,"
    " last_seen_at INTEGER NOT NULL,"
    " expires_at INTEGER NOT NULL,"
    " source TEXT NOT NULL,"
    " user_agent TEXT NOT NULL);"
    "CREATE INDEX IF NOT EXISTS vd_sessions_technician ON vd_sessions(technician_id);";

constexpr size_t kTokenBytes = 32;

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

std::string RandomHex(size_t bytes) {
  std::array<unsigned char, 64> buffer{};
  if (bytes > buffer.size() || RAND_priv_bytes(buffer.data(), static_cast<int>(bytes)) != 1)
    return {};
  auto text = Hex(buffer.data(), bytes);
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return text;
}

std::string Digest(const std::string& token) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(token.data()), token.size(), digest);
  return Hex(digest, sizeof(digest));
}

std::optional<Stage> ParseStage(const std::string& text) {
  if (text == "change_password") return Stage::ChangePassword;
  if (text == "totp_setup") return Stage::TotpSetup;
  if (text == "totp") return Stage::Totp;
  if (text == "active") return Stage::Active;
  return std::nullopt;
}

std::string Clip(const std::string& text, size_t limit) {
  std::string out = text.substr(0, limit);
  for (auto& c : out)
    if (static_cast<unsigned char>(c) < 0x20) c = ' ';
  return out;
}
}  // namespace

const char* StageName(Stage stage) {
  switch (stage) {
    case Stage::ChangePassword: return "change_password";
    case Stage::TotpSetup: return "totp_setup";
    case Stage::Totp: return "totp";
    case Stage::Active: return "active";
  }
  return "active";
}

SessionStore::SessionStore(const std::string& db_path, WallClock now)
    : now_(std::move(now)) {
  db_ = OpenDatabase(db_path, kSchema);
}

SessionStore::~SessionStore() { sqlite3_close(db_); }

bool SessionStore::ValidTokenFormat(const std::string& token) {
  return token.size() == kTokenBytes * 2 &&
         token.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool SessionStore::SameSecret(const std::string& a, const std::string& b) {
  return !a.empty() && a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::optional<NewSession> SessionStore::Create(int64_t technician_id, int64_t auth_epoch,
                                               Stage stage, const std::string& source,
                                               const std::string& user_agent,
                                               const std::string& pending_totp_secret) {
  NewSession created;
  created.token = RandomHex(kTokenBytes);
  const std::string csrf = RandomHex(kTokenBytes);
  if (created.token.empty() || csrf.empty()) return std::nullopt;
  const int64_t now = now_();
  const int64_t expires =
      now + (stage == Stage::Active ? kAbsoluteSeconds : kUnfinishedSeconds);

  std::lock_guard<std::mutex> lock(mutex_);
  {
    // Keep at most kMaxSessionsPerAccount: drop the oldest beyond the limit.
    Statement trim(db_,
        "DELETE FROM vd_sessions WHERE technician_id=?1 AND token_hash NOT IN ("
        " SELECT token_hash FROM vd_sessions WHERE technician_id=?1"
        " ORDER BY created_at DESC LIMIT ?2);");
    if (!trim) return std::nullopt;
    trim.Bind(1, technician_id);
    trim.Bind(2, static_cast<int64_t>(kMaxSessionsPerAccount - 1));
    if (trim.Step() != SQLITE_DONE) return std::nullopt;
  }
  Statement stmt(db_,
      "INSERT INTO vd_sessions (token_hash, technician_id, auth_epoch, stage, csrf,"
      " pending_totp_secret, created_at, last_seen_at, expires_at, source, user_agent)"
      " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8, ?9, ?10);");
  if (!stmt) return std::nullopt;
  stmt.Bind(1, Digest(created.token));
  stmt.Bind(2, technician_id);
  stmt.Bind(3, auth_epoch);
  stmt.Bind(4, std::string(StageName(stage)));
  stmt.Bind(5, csrf);
  stmt.Bind(6, pending_totp_secret);
  stmt.Bind(7, now);
  stmt.Bind(8, expires);
  stmt.Bind(9, Clip(source, 64));
  stmt.Bind(10, Clip(user_agent, 256));
  if (stmt.Step() != SQLITE_DONE) return std::nullopt;
  created.session = {technician_id, stage, csrf, pending_totp_secret, now, now, expires};
  return created;
}

std::optional<Session> SessionStore::Find(const std::string& token) {
  if (!ValidTokenFormat(token)) return std::nullopt;
  const int64_t now = now_();
  std::lock_guard<std::mutex> lock(mutex_);
  // The account must still exist, be enabled and have the same auth epoch.
  Statement stmt(db_,
      "SELECT s.technician_id, s.stage, s.csrf, s.pending_totp_secret, s.created_at,"
      " s.last_seen_at, s.expires_at FROM vd_sessions s"
      " JOIN vd_technicians t ON t.id = s.technician_id"
      " WHERE s.token_hash=?1 AND t.disabled=0 AND t.auth_epoch=s.auth_epoch"
      " AND s.expires_at>?2 AND (s.stage<>'active' OR s.last_seen_at>?3);");
  if (!stmt) return std::nullopt;
  const std::string digest = Digest(token);
  stmt.Bind(1, digest);
  stmt.Bind(2, now);
  stmt.Bind(3, now - kIdleSeconds);
  if (stmt.Step() != SQLITE_ROW) return std::nullopt;
  auto stage = ParseStage(stmt.Text(1));
  if (!stage) return std::nullopt;
  Session session{stmt.Int(0), *stage, stmt.Text(2), stmt.Text(3),
                  stmt.Int(4), stmt.Int(5), stmt.Int(6)};
  if (now - session.last_seen_at >= kTouchEverySeconds) {
    Statement touch(db_, "UPDATE vd_sessions SET last_seen_at=?1 WHERE token_hash=?2;");
    if (touch) {
      touch.Bind(1, now);
      touch.Bind(2, digest);
      touch.Step();
      session.last_seen_at = now;
    }
  }
  return session;
}

std::optional<NewSession> SessionStore::Advance(const std::string& token, int64_t auth_epoch,
                                                Stage stage, const std::string& source,
                                                const std::string& user_agent,
                                                const std::string& pending_totp_secret) {
  const auto current = Find(token);
  if (!current) return std::nullopt;
  Delete(token);
  return Create(current->technician_id, auth_epoch, stage, source, user_agent,
                pending_totp_secret);
}

bool SessionStore::SetPendingTotp(const std::string& token, const std::string& secret) {
  if (!ValidTokenFormat(token)) return false;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "UPDATE vd_sessions SET pending_totp_secret=?1 WHERE token_hash=?2"
      " AND stage='totp_setup';");
  if (!stmt) return false;
  stmt.Bind(1, secret);
  stmt.Bind(2, Digest(token));
  return stmt.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

void SessionStore::Delete(const std::string& token) {
  if (!ValidTokenFormat(token)) return;
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_, "DELETE FROM vd_sessions WHERE token_hash=?1;");
  if (!stmt) return;
  stmt.Bind(1, Digest(token));
  stmt.Step();
}

void SessionStore::DeleteForTechnician(int64_t technician_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_, "DELETE FROM vd_sessions WHERE technician_id=?1;");
  if (!stmt) return;
  stmt.Bind(1, technician_id);
  stmt.Step();
}

void SessionStore::PruneExpired() {
  const int64_t now = now_();
  std::lock_guard<std::mutex> lock(mutex_);
  Statement stmt(db_,
      "DELETE FROM vd_sessions WHERE expires_at<=?1 OR (stage='active' AND last_seen_at<=?2)"
      " OR technician_id NOT IN (SELECT id FROM vd_technicians);");
  if (!stmt) return;
  stmt.Bind(1, now);
  stmt.Bind(2, now - kIdleSeconds);
  stmt.Step();
}

}  // namespace vendidesk
