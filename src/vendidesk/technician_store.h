/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Technician accounts: who may sign in to the VendiDesk portal and admin
 * console. Passwords are stored only as Argon2id digests (the same scheme the
 * server uses for device passwords). Repeated wrong guesses are slowed down
 * per network address, per address-and-account pair and per account.
 */

#ifndef VENDIDESK_TECHNICIAN_STORE_H_
#define VENDIDESK_TECHNICIAN_STORE_H_

#include <sqlite3.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "device_auth_limiter.h"

namespace vendidesk {

enum class Role { Technician, Admin };

struct Technician {
  int64_t id = 0;
  std::string username;      // lower case, unique
  std::string display_name;
  Role role = Role::Technician;
  bool must_change_password = true;
  bool disabled = false;
  bool totp_enabled = false;  // two-step sign-in is set up
  // Increases whenever the password, role or disabled state changes. Sessions
  // remember the value they were created with and stop working when it moves.
  int64_t auth_epoch = 1;
  int64_t created_at = 0, updated_at = 0, last_login_at = 0;
};

enum class StoreError {
  None,
  InvalidUsername,
  InvalidDisplayName,
  WeakPassword,
  DuplicateUsername,
  NotFound,
  LastAdmin,        // the change would leave no enabled admin account
  Database,
  Crypto,
};
const char* StoreErrorCode(StoreError error);

enum class AuthStatus {
  Ok,           // technician is set; check must_change_password
  Invalid,      // wrong user name or password (never says which)
  Locked,       // too many failures; retry_after says how long to wait
  Disabled,     // correct password, but the account is disabled
  Unavailable,  // database or crypto failure
};

struct AuthResult {
  AuthStatus status = AuthStatus::Invalid;
  int retry_after = 0;
  std::optional<Technician> technician;
};

struct CreateResult {
  StoreError error = StoreError::None;
  std::optional<Technician> technician;
};

class TechnicianStore {
 public:
  using WallClock = std::function<int64_t()>;  // seconds since 1970
  static constexpr size_t kMinPasswordChars = 12;
  static constexpr size_t kMaxPasswordBytes = 256;
  // Wrong guesses before a cool-down. The per-account limit is higher than
  // the per-address one so that a stranger cannot easily lock a technician out.
  static constexpr size_t kSourceFailures = 20;
  static constexpr size_t kSourceAccountFailures = 5;
  static constexpr size_t kAccountFailures = 30;

  explicit TechnicianStore(const std::string& db_path,
                           WallClock now = SystemNow,
                           DeviceAuthLimiter::Now limiter_now =
                               DeviceAuthLimiter::Clock::now);
  ~TechnicianStore();
  TechnicianStore(const TechnicianStore&) = delete;
  TechnicianStore& operator=(const TechnicianStore&) = delete;

  // Accounts created by an admin must change their password on first sign-in.
  CreateResult Create(const std::string& username,
                      const std::string& display_name,
                      const std::string& password, Role role);
  // If no admin account exists yet, create one from the old single-admin
  // settings (ADMIN_USERNAME / ADMIN_PASSWORD). It must change its password on
  // first sign-in. Does nothing when an admin already exists.
  CreateResult EnsureBootstrapAdmin(const std::string& username,
                                    const std::string& password);

  // Admin reset: sets a temporary password the technician must change.
  StoreError ResetPassword(int64_t id, const std::string& new_password);
  // Technician's own change: needs the current password; clears must-change.
  AuthResult ChangeOwnPassword(int64_t id, const std::string& current_password,
                               const std::string& new_password,
                               const std::string& source,
                               StoreError* error = nullptr);
  StoreError SetDisabled(int64_t id, bool disabled);
  StoreError SetRole(int64_t id, Role role);
  StoreError SetDisplayName(int64_t id, const std::string& display_name);

  // Two-step sign-in. EnableTotp stores the secret the technician has just
  // proved with a code from their app (`step` is the time step that code used,
  // so it cannot be used again). ClearTotp is the admin "reset two-step
  // sign-in" action; it also ends the account's sessions.
  StoreError EnableTotp(int64_t id, const std::string& base32_secret, int64_t step);
  StoreError ClearTotp(int64_t id);
  // Checks a 6-digit code. Each code works once. Wrong codes are limited like
  // passwords (5 per address and account, 10 per account, then a cool-down).
  AuthResult VerifyTotp(int64_t id, const std::string& code, const std::string& source);

  std::optional<Technician> Find(int64_t id);
  std::optional<Technician> FindByUsername(const std::string& username);
  std::vector<Technician> List();

  AuthResult Authenticate(const std::string& username,
                          const std::string& password,
                          const std::string& source);

  // Input rules, exposed for the admin console and tests.
  static std::optional<std::string> NormaliseUsername(const std::string& username);
  static bool ValidDisplayName(const std::string& display_name);
  static bool StrongEnough(const std::string& password, const std::string& username);
  static int64_t SystemNow();

 private:
  struct Record {
    Technician technician;
    std::string salt, hash;
    std::string totp_secret;
    int64_t totp_last_step = -1;
  };
  std::optional<Record> Load(const char* where, int64_t id, const std::string& username);
  bool AdminWouldRemain(int64_t changing_id, bool disabled, Role role);
  StoreError StorePassword(int64_t id, const std::string& password, bool must_change);
  StoreError UpdateFlags(int64_t id, const char* sql, int64_t value);
  AuthResult Verify(const std::string& account, const std::string& address,
                    const std::string& typed_name, const std::optional<Record>& record,
                    const std::string& password);

  sqlite3* db_ = nullptr;
  std::mutex mutex_;  // one statement at a time on db_
  WallClock now_;
  DeviceAuthLimiter source_limiter_;   // address, and address + account
  DeviceAuthLimiter account_limiter_;  // account alone, from any address
  DeviceAuthLimiter totp_limiter_;     // wrong two-step codes
};

}  // namespace vendidesk

#endif  // VENDIDESK_TECHNICIAN_STORE_H_
