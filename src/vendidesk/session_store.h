/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Portal sign-in sessions. The browser holds a random 256-bit token in a
 * cookie; the database holds only its SHA-256 digest. A session moves through
 * stages: password accepted -> (change password) -> (set up / enter two-step
 * code) -> active. Only an active session gives access. Every change of stage
 * issues a new token and deletes the old one.
 *
 * A session stops working at once when its account is disabled, or its
 * password, role or two-step setup is changed (the account's auth epoch moves).
 */

#ifndef VENDIDESK_SESSION_STORE_H_
#define VENDIDESK_SESSION_STORE_H_

#include <sqlite3.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>

namespace vendidesk {

enum class Stage { ChangePassword, TotpSetup, Totp, Active };
const char* StageName(Stage stage);

struct Session {
  int64_t technician_id = 0;
  Stage stage = Stage::Active;
  std::string csrf;                 // anti-forgery token, sent back in a header
  std::string pending_totp_secret;  // only while setting up two-step sign-in
  int64_t created_at = 0, last_seen_at = 0, expires_at = 0;
};

struct NewSession {
  std::string token;  // goes into the cookie; never stored
  Session session;
};

class SessionStore {
 public:
  using WallClock = std::function<int64_t()>;
  static constexpr int64_t kIdleSeconds = 8 * 3600;         // approved: 8 hours
  static constexpr int64_t kAbsoluteSeconds = 24 * 3600;    // approved: 24 hours
  static constexpr int64_t kUnfinishedSeconds = 10 * 60;    // stages before Active
  static constexpr int64_t kTouchEverySeconds = 60;
  static constexpr size_t kMaxSessionsPerAccount = 20;

  explicit SessionStore(const std::string& db_path, WallClock now);
  ~SessionStore();
  SessionStore(const SessionStore&) = delete;
  SessionStore& operator=(const SessionStore&) = delete;

  // auth_epoch is the account's value when the password (and code) was checked.
  std::optional<NewSession> Create(int64_t technician_id, int64_t auth_epoch, Stage stage,
                                   const std::string& source, const std::string& user_agent,
                                   const std::string& pending_totp_secret = "");
  // Valid, unexpired session whose account is enabled and unchanged.
  std::optional<Session> Find(const std::string& token);
  // Replace the session with a new token at a new stage (same account).
  std::optional<NewSession> Advance(const std::string& token, int64_t auth_epoch, Stage stage,
                                    const std::string& source, const std::string& user_agent,
                                    const std::string& pending_totp_secret = "");
  bool SetPendingTotp(const std::string& token, const std::string& secret);
  void Delete(const std::string& token);
  void DeleteForTechnician(int64_t technician_id);
  void PruneExpired();

  static bool ValidTokenFormat(const std::string& token);
  static bool SameSecret(const std::string& a, const std::string& b);

 private:
  sqlite3* db_ = nullptr;
  std::mutex mutex_;
  WallClock now_;
};

}  // namespace vendidesk

#endif  // VENDIDESK_SESSION_STORE_H_
