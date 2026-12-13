// VendiDesk addition: tests for technician accounts (Phase 4, step 1).
#include "technician_store.h"

#include <sqlite3.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

using vendidesk::AuthStatus;
using vendidesk::Role;
using vendidesk::StoreError;
using vendidesk::TechnicianStore;

namespace {
int failures = 0;

void Expect(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << std::endl;
    ++failures;
  } else {
    std::cout << "ok   " << message << std::endl;
  }
}

std::filesystem::path TempDb() {
  static int sequence = 0;
  return std::filesystem::temp_directory_path() /
         ("vendidesk_technicians_" +
          std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
          "_" + std::to_string(++sequence) + ".db");
}

struct Clocks {
  int64_t wall = 1'800'000'000;
  DeviceAuthLimiter::Clock::time_point steady = DeviceAuthLimiter::Clock::now();
};

const std::string kGood = "correct horse battery";
const std::string kOther = "another long passphrase";
}  // namespace

int main() {
  // ---- input rules
  Expect(TechnicianStore::NormaliseUsername("Alice.Smith") == std::string("alice.smith"),
         "user names are stored in lower case");
  Expect(!TechnicianStore::NormaliseUsername("ab"), "user names under 3 characters are refused");
  Expect(!TechnicianStore::NormaliseUsername("-alice"), "user names must start with a letter or digit");
  Expect(!TechnicianStore::NormaliseUsername("al ice"), "spaces are refused in user names");
  Expect(!TechnicianStore::NormaliseUsername("ålice"), "non-ASCII user names are refused");
  Expect(!TechnicianStore::StrongEnough("short pass", "bob"), "passwords under 12 characters are refused");
  Expect(!TechnicianStore::StrongEnough("aaaaaaaaaaaaaaaa", "bob"), "one repeated character is refused");
  Expect(!TechnicianStore::StrongEnough("my-name-is-alice!", "alice"), "passwords containing the user name are refused");
  Expect(!TechnicianStore::StrongEnough(std::string("abcdefgh\0ijklmn", 15), "bob"), "passwords with a NUL character are refused");
  Expect(!TechnicianStore::StrongEnough(std::string(300, 'x') + "y", "bob"), "passwords over 256 bytes are refused");
  Expect(TechnicianStore::StrongEnough(kGood, "alice"), "a long passphrase is accepted");
  Expect(!TechnicianStore::ValidDisplayName(""), "empty display names are refused");
  Expect(!TechnicianStore::ValidDisplayName("Bad\nName"), "control characters are refused in display names");

  const auto path = TempDb();
  Clocks clocks;
  {
    TechnicianStore store(path.string(), [&] { return clocks.wall; },
                          [&] { return clocks.steady; });

    // ---- creating accounts
    auto alice = store.Create("Alice", "Alice Smith", kGood, Role::Technician);
    Expect(alice.error == StoreError::None && alice.technician, "create a technician");
    Expect(alice.technician->username == "alice", "created user name is normalised");
    Expect(alice.technician->must_change_password, "new accounts must change their password");
    Expect(store.Create("ALICE", "Duplicate", kOther, Role::Technician).error ==
               StoreError::DuplicateUsername,
           "user names are unique regardless of case");
    Expect(store.Create("bob", "Bob", "tooshort", Role::Technician).error == StoreError::WeakPassword,
           "create refuses a weak password");

    // ---- password is never stored in readable form
    {
      sqlite3* db = nullptr;
      sqlite3_open(path.string().c_str(), &db);
      sqlite3_stmt* stmt = nullptr;
      sqlite3_prepare_v2(db, "SELECT password_hash, password_salt FROM vd_technicians WHERE username='alice';",
                         -1, &stmt, nullptr);
      bool found = sqlite3_step(stmt) == SQLITE_ROW;
      std::string hash = found ? reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)) : "";
      std::string salt = found ? reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1)) : "";
      sqlite3_finalize(stmt);
      sqlite3_close(db);
      Expect(found && hash.rfind("argon2id$", 0) == 0, "password is stored as an Argon2id digest");
      Expect(hash.find(kGood) == std::string::npos && salt.find(kGood) == std::string::npos,
             "the password itself is not in the database");
    }

    // ---- signing in
    auto ok = store.Authenticate("ALICE", kGood, "10.0.0.1");
    Expect(ok.status == AuthStatus::Ok && ok.technician && ok.technician->id == alice.technician->id,
           "correct password signs in (name in any case)");
    Expect(ok.technician->last_login_at == clocks.wall, "last sign-in time is recorded");
    Expect(store.Authenticate("alice", kOther, "10.0.0.1").status == AuthStatus::Invalid,
           "wrong password is refused");
    Expect(store.Authenticate("nobody", kGood, "10.0.0.1").status == AuthStatus::Invalid,
           "unknown user gets the same answer as a wrong password");
    Expect(store.Authenticate("alice", "", "10.0.0.1").status == AuthStatus::Invalid,
           "empty password is refused");

    // ---- changing your own password
    StoreError error = StoreError::None;
    auto changed = store.ChangeOwnPassword(alice.technician->id, kOther, "new pass phrase 2027", "10.0.0.9", &error);
    Expect(changed.status == AuthStatus::Invalid, "own change needs the current password");
    changed = store.ChangeOwnPassword(alice.technician->id, kGood, kGood, "10.0.0.9", &error);
    Expect(changed.status == AuthStatus::Invalid && error == StoreError::WeakPassword,
           "own change refuses re-using the same password");
    const auto epoch_before = store.Find(alice.technician->id)->auth_epoch;
    changed = store.ChangeOwnPassword(alice.technician->id, kGood, "new pass phrase 2027", "10.0.0.9", &error);
    Expect(changed.status == AuthStatus::Ok && changed.technician && !changed.technician->must_change_password,
           "own change succeeds and clears must-change");
    Expect(changed.technician->auth_epoch > epoch_before, "password change ends other sessions (epoch moves)");
    Expect(store.Authenticate("alice", kGood, "10.0.0.9").status == AuthStatus::Invalid,
           "old password no longer works");
    Expect(store.Authenticate("alice", "new pass phrase 2027", "10.0.0.9").status == AuthStatus::Ok,
           "new password works");

    // ---- admin reset
    Expect(store.ResetPassword(alice.technician->id, "temporary pass 99") == StoreError::None,
           "admin can reset a password");
    Expect(store.Find(alice.technician->id)->must_change_password, "reset forces a change at next sign-in");
    Expect(store.ResetPassword(9999, "temporary pass 99") == StoreError::NotFound, "reset of unknown account");

    // ---- disabling
    const auto epoch_enabled = store.Find(alice.technician->id)->auth_epoch;
    Expect(store.SetDisabled(alice.technician->id, true) == StoreError::None, "disable an account");
    Expect(store.Find(alice.technician->id)->auth_epoch > epoch_enabled, "disabling ends sessions (epoch moves)");
    Expect(store.Authenticate("alice", "temporary pass 99", "10.0.0.2").status == AuthStatus::Disabled,
           "disabled account cannot sign in even with the right password");
    Expect(store.Authenticate("alice", kOther, "10.0.0.2").status == AuthStatus::Invalid,
           "disabled account with a wrong password just says invalid");
    Expect(store.SetDisabled(alice.technician->id, false) == StoreError::None, "re-enable an account");
    Expect(store.Authenticate("alice", "temporary pass 99", "10.0.0.2").status == AuthStatus::Ok,
           "re-enabled account can sign in");

    // ---- admins: there must always be one enabled admin
    auto boot = store.EnsureBootstrapAdmin("admin", "old-env-pw");
    Expect(boot.error == StoreError::None && boot.technician && boot.technician->role == Role::Admin,
           "first admin is created from the old settings (short password accepted once)");
    Expect(boot.technician->must_change_password, "first admin must change its password");
    Expect(store.Authenticate("admin", "old-env-pw", "10.0.0.3").status == AuthStatus::Ok,
           "first admin can sign in with the settings password");
    Expect(!store.EnsureBootstrapAdmin("admin2", "whatever-pass").technician,
           "no second bootstrap admin once one exists");
    Expect(store.SetDisabled(boot.technician->id, true) == StoreError::LastAdmin,
           "the last enabled admin cannot be disabled");
    Expect(store.SetRole(boot.technician->id, Role::Technician) == StoreError::LastAdmin,
           "the last enabled admin cannot be demoted");
    Expect(store.SetRole(alice.technician->id, Role::Admin) == StoreError::None, "promote a technician to admin");
    Expect(store.SetDisabled(boot.technician->id, true) == StoreError::None,
           "an admin can be disabled when another admin remains");
    Expect(store.SetDisabled(boot.technician->id, false) == StoreError::None &&
               store.SetDisabled(alice.technician->id, true) == StoreError::None &&
               store.SetDisabled(alice.technician->id, false) == StoreError::None,
           "an admin can be disabled and re-enabled while another admin is enabled");
    Expect(store.SetDisabled(boot.technician->id, true) == StoreError::None, "disable the first admin again");
    Expect(store.SetDisplayName(alice.technician->id, "Alice S.") == StoreError::None &&
               store.Find(alice.technician->id)->display_name == "Alice S.",
           "display name can be changed");
    Expect(store.List().size() == 2, "list shows every account");

    // ---- lock-out: 5 wrong guesses from one address on one account
    store.Create("carol", "Carol", kGood, Role::Technician);
    for (int i = 0; i < 5; ++i) store.Authenticate("carol", "wrong password " + std::to_string(i), "192.0.2.7");
    auto locked = store.Authenticate("carol", kGood, "192.0.2.7");
    Expect(locked.status == AuthStatus::Locked && locked.retry_after > 0,
           "after 5 wrong guesses the right password is refused for a while");
    Expect(store.Authenticate("carol", kGood, "198.51.100.4").status == AuthStatus::Ok,
           "the same account still works from another address");
    clocks.steady += std::chrono::seconds(locked.retry_after + 1);
    Expect(store.Authenticate("carol", kGood, "192.0.2.7").status == AuthStatus::Ok,
           "after the cool-down the right password works again");

    // ---- lock-out: one address guessing many names
    for (int i = 0; i < 20; ++i)
      store.Authenticate("user" + std::to_string(i), "wrong password here", "203.0.113.9");
    Expect(store.Authenticate("carol", kGood, "203.0.113.9").status == AuthStatus::Locked,
           "an address that made 20 wrong guesses is slowed down for every account");

    // ---- lock-out: many addresses guessing one account
    store.Create("dave", "Dave", kGood, Role::Technician);
    for (int i = 0; i < 30; ++i)
      store.Authenticate("dave", "wrong password here", "100.64.0." + std::to_string(i));
    Expect(store.Authenticate("dave", kGood, "100.64.1.1").status == AuthStatus::Locked,
           "30 wrong guesses from many addresses slow down that account");
    Expect(store.Authenticate("carol", kGood, "100.64.1.1").status == AuthStatus::Ok,
           "other accounts are not affected");
  }

  // ---- data survives a restart
  {
    TechnicianStore reopened(path.string(), [&] { return clocks.wall; }, [&] { return clocks.steady; });
    Expect(reopened.FindByUsername("alice").has_value(), "accounts survive a server restart");
  }
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"})
    std::filesystem::remove(path.string() + suffix, ignored);

  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
