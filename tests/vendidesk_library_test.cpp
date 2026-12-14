// VendiDesk addition: tests for the device library, the access rule and the
// admin API (Phase 4, step 3).
#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

#include "library_store.h"
#include "portal.h"
#include "session_store.h"
#include "technician_store.h"
#include "totp.h"

using namespace vendidesk;
using json = nlohmann::json;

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
  return std::filesystem::temp_directory_path() /
         ("vendidesk_library_" +
          std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".db");
}

// The two upstream tables the library reads (normally created by the server).
void CreateUpstreamTables(const std::string& path) {
  sqlite3* db = nullptr;
  sqlite3_open(path.c_str(), &db);
  sqlite3_exec(db,
               "CREATE TABLE IF NOT EXISTS devices (id INTEGER PRIMARY KEY AUTOINCREMENT,"
               " device_id TEXT UNIQUE NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL);"
               "CREATE TABLE IF NOT EXISTS device_presence (device_id TEXT PRIMARY KEY, online INTEGER NOT NULL,"
               " updated_at INTEGER NOT NULL, online_since INTEGER NOT NULL DEFAULT 0,"
               " client_version TEXT, client_platform TEXT);",
               nullptr, nullptr, nullptr);
  sqlite3_close(db);
}

void Register(const std::string& path, const std::string& id, bool online, const std::string& platform) {
  sqlite3* db = nullptr;
  sqlite3_open(path.c_str(), &db);
  const std::string sql =
      "INSERT OR IGNORE INTO devices (device_id, password_salt, password_hash) VALUES ('" + id +
      "','s','h'); INSERT OR REPLACE INTO device_presence (device_id, online, updated_at,"
      " client_version, client_platform) VALUES ('" + id + "'," + (online ? "1" : "0") +
      ",1800000000,'1.7.10','" + platform + "');";
  sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
  sqlite3_close(db);
}

std::string Header(const PortalResponse& response, const std::string& name) {
  for (const auto& [key, value] : response.headers)
    if (key == name) return value;
  return {};
}

struct Browser {
  Portal& portal;
  std::string cookie, csrf, source = "198.51.100.30";
  PortalResponse Send(const std::string& method, const std::string& path, const json& body = {},
                      bool with_csrf = true) {
    PortalRequest request{method, path, body.is_null() ? "" : body.dump(),
                          cookie.empty() ? "" : "vd_portal=" + cookie, with_csrf ? csrf : "",
                          "application/json", "test-agent", source};
    auto response = portal.Handle(request);
    const auto set_cookie = Header(response, "Set-Cookie");
    if (!set_cookie.empty())
      cookie = Portal::ExtractCookie(set_cookie.substr(0, set_cookie.find(';')), "vd_portal");
    const json parsed = json::parse(response.body, nullptr, false);
    if (parsed.is_object() && parsed.contains("csrf")) csrf = parsed["csrf"].get<std::string>();
    return response;
  }
  json Body(const PortalResponse& response) {
    const json parsed = json::parse(response.body, nullptr, false);
    return parsed.is_discarded() ? json::object() : parsed;
  }
};

// Signs a new account in all the way: new password, two-step setup.
bool SignIn(Browser& browser, const std::string& user, const std::string& temporary,
            const std::string& chosen, int64_t now) {
  browser.Send("POST", "/api/portal/login", {{"username", user}, {"password", temporary}});
  browser.Send("POST", "/api/portal/password", {{"current_password", temporary}, {"new_password", chosen}});
  const auto secret = browser.Body(browser.Send("POST", "/api/portal/totp/setup/start", json::object()))
                          .value("secret", "");
  const auto code = totp::CodeAt(*totp::Base32Decode(secret), now / totp::kPeriod);
  return browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", code}}).status == 200;
}

bool Has(const json& devices, const std::string& id) {
  for (const auto& d : devices)
    if (d.value("device_id", "") == id) return true;
  return false;
}
}  // namespace

int main() {
  Expect(LibraryStore::ValidDeviceId("123456789"), "9-digit device IDs are valid");
  Expect(!LibraryStore::ValidDeviceId("12345678") && !LibraryStore::ValidDeviceId("012345678") &&
             !LibraryStore::ValidDeviceId("12345678a") && !LibraryStore::ValidDeviceId("web-12345"),
         "other device IDs are refused");
  Expect(!LibraryStore::ValidName("") && !LibraryStore::ValidName("Bad\tname") &&
             LibraryStore::ValidName("Front desk PC – Suva"),
         "device and group names: 1-100 characters, no control characters");

  const auto path = TempDb();
  CreateUpstreamTables(path.string());
  int64_t wall = 1'800'000'000;
  auto steady = DeviceAuthLimiter::Clock::now();
  {
    TechnicianStore technicians(path.string(), [&] { return wall; }, [&] { return steady; });
    SessionStore sessions(path.string(), [&] { return wall; });
    LibraryStore library(path.string(), [&] { return wall; });
    ConnectStore connect(path.string(), [&] { return wall; });
    Portal portal(technicians, sessions, library, connect, [&] { return wall; }, [&] { return steady; });

    const auto alice = technicians.Create("alice", "Alice", "temporary first pw", Role::Technician).technician;
    const auto bob = technicians.Create("bob", "Bob", "temporary first pw", Role::Technician).technician;
    Register(path.string(), "111111111", true, "windows");
    Register(path.string(), "222222222", false, "linux");
    Register(path.string(), "333333333", true, "windows");
    Register(path.string(), "web-123456789", true, "web");

    // ---- enrolment
    Expect(library.EnrolDevice("999999999", "Never seen", "", "admin:test") == LibraryError::UnknownDevice,
           "a device that never registered with the server cannot be enrolled");
    Expect(library.EnrolDevice("111111111", "", "", "admin:test") == LibraryError::InvalidName,
           "a device needs a name");
    Expect(library.EnrolDevice("111111111", "Front desk PC", "Reception", "admin:test") == LibraryError::None,
           "enrol a registered device");
    Expect(library.EnrolDevice("111111111", "Again", "", "admin:test") == LibraryError::AlreadyEnrolled,
           "a device is enrolled only once");
    Expect(library.EnrolDevice("222222222", "Back office server", "", "admin:test") == LibraryError::None,
           "enrol a second device");
    const auto front = library.FindDevice("111111111");
    Expect(front && front->online && front->client_platform == "windows" && front->notes == "Reception",
           "the library shows name, notes, online status and platform");
    const auto waiting = library.OnlineUnenrolled();
    Expect(waiting.size() == 1 && waiting[0].device_id == "333333333",
           "online devices not yet enrolled are listed (browsers and enrolled devices are not)");

    // ---- the access rule
    Expect(!library.CanAccess(alice->id, "111111111"), "nobody can reach a device until it is assigned");
    Expect(library.SetDeviceAccess("111111111", {alice->id}, {}) == LibraryError::None, "assign a device directly");
    Expect(library.CanAccess(alice->id, "111111111"), "directly assigned: allowed");
    Expect(!library.CanAccess(bob->id, "111111111"), "someone else: not allowed");
    Expect(!library.CanAccess(alice->id, "333333333"), "a device outside the library: not allowed");
    int64_t suva = 0;
    Expect(library.CreateGroup("Suva branch", "", &suva) == LibraryError::None, "create a group");
    Expect(library.CreateGroup("suva BRANCH", "", nullptr) == LibraryError::DuplicateName,
           "group names are unique regardless of case");
    library.SetGroupMembers(suva, {bob->id});
    library.SetGroupDevices(suva, {"222222222"});
    Expect(library.CanAccess(bob->id, "222222222"), "through a group: allowed");
    Expect(!library.CanAccess(alice->id, "222222222"), "not in the group: not allowed");
    Expect(library.SetDeviceAccess("111111111", {alice->id, 9999}, {}) == LibraryError::UnknownTechnician,
           "assigning to an unknown account is refused");
    Expect(library.CanAccess(alice->id, "111111111"), "a refused change leaves access as it was");
    const auto bobs = library.AccessibleDevices(bob->id);
    Expect(bobs.size() == 1 && bobs[0].name == "Back office server" && !bobs[0].online &&
               bobs[0].group_names == std::vector<std::string>({"Suva branch"}),
           "a technician's list shows only their devices, with group and status");
    library.SetGroupMembers(suva, {});
    Expect(!library.CanAccess(bob->id, "222222222"), "removed from the group: no longer allowed");
    library.SetTechnicianGroups(bob->id, {suva});
    Expect(library.CanAccess(bob->id, "222222222"), "added back from the technician's side: allowed");
    technicians.SetDisabled(bob->id, true);
    Expect(!library.CanAccess(bob->id, "222222222") && library.AccessibleDevices(bob->id).empty(),
           "a disabled account reaches nothing");
    technicians.SetDisabled(bob->id, false);
    Expect(library.DeleteGroup(suva) == LibraryError::None && !library.CanAccess(bob->id, "222222222"),
           "deleting the group removes the access it gave");
    library.SetDeviceAccess("222222222", {bob->id}, {});
    Expect(library.RemoveDevice("222222222") == LibraryError::None && !library.CanAccess(bob->id, "222222222"),
           "removing a device from the library removes all access to it");
    Expect(library.EnrolDevice("222222222", "Back office server", "", "admin:test") == LibraryError::None &&
               !library.CanAccess(bob->id, "222222222"),
           "re-enrolling a removed device does not bring old access back");

    // ---- admin API
    technicians.Create("boss", "The Boss", "temporary first pw", Role::Admin);
    Browser admin{portal}, tech{portal}, nobody{portal};
    Expect(SignIn(admin, "boss", "temporary first pw", "coral reef lantern 7", wall), "admin signs in");
    Expect(SignIn(tech, "alice", "temporary first pw", "harbour lights 2027", wall), "technician signs in");

    Expect(nobody.Send("GET", "/api/portal/admin/overview").status == 401, "admin pages need sign-in");
    Expect(tech.Send("GET", "/api/portal/admin/overview").status == 403, "technicians cannot use admin pages");
    Expect(tech.Send("POST", "/api/portal/admin/groups/create", {{"name", "Sneaky"}}).status == 403,
           "technicians cannot make admin changes");
    Expect(tech.Send("GET", "/api/portal/check-admin").status == 401 &&
               admin.Send("GET", "/api/portal/check-admin").status == 204,
           "the console check lets admins through only");

    auto r = admin.Send("GET", "/api/portal/admin/overview");
    auto overview = admin.Body(r);
    Expect(r.status == 200 && overview["technicians"].size() == 3 && overview["devices"].size() == 2 &&
               overview["online_not_enrolled"].size() == 1,
           "overview lists accounts, devices and devices waiting to be enrolled");
    Expect(admin.Send("POST", "/api/portal/admin/groups/create", {{"name", "Lautoka"}}, false).status == 403,
           "admin changes need the anti-forgery token");
    r = admin.Send("POST", "/api/portal/admin/groups/create", {{"name", "Lautoka"}, {"description", "West"}});
    const int64_t lautoka = admin.Body(r).value("id", 0);
    Expect(r.status == 200 && lautoka > 0, "admin creates a group");
    r = admin.Send("POST", "/api/portal/admin/devices/enrol",
                   {{"device_id", "333333333"}, {"name", "Lautoka POS 1"}, {"group_ids", {lautoka}}});
    Expect(r.status == 200, "admin enrols a device and gives it to a group");
    r = admin.Send("POST", "/api/portal/admin/devices/enrol", {{"device_id", "33333333x"}, {"name", "x"}});
    Expect(r.status == 400, "malformed device IDs are refused");
    r = admin.Send("POST", "/api/portal/admin/technicians/create",
                   {{"username", "carl"}, {"display_name", "Carl"}, {"role", "technician"},
                    {"password", "temporary first pw"}, {"group_ids", {lautoka}}});
    const int64_t carl = admin.Body(r).value("id", 0);
    Expect(r.status == 200 && carl > 0, "admin creates a technician in a group");
    Expect(library.CanAccess(carl, "333333333"), "the new technician can reach the group's device");
    Expect(admin.Send("POST", "/api/portal/admin/technicians/create",
                      {{"username", "dave"}, {"display_name", "Dave"}, {"role", "technician"},
                       {"password", "short"}}).status == 400,
           "weak temporary passwords are refused");

    // Technician's own list
    r = tech.Send("GET", "/api/portal/devices");
    auto mine = tech.Body(r)["devices"];
    Expect(r.status == 200 && mine.size() == 1 && Has(mine, "111111111") && !Has(mine, "333333333") &&
               !mine[0].contains("notes") && !mine[0].contains("technician_ids"),
           "a technician sees only their devices, without admin details");
    r = admin.Send("POST", "/api/portal/admin/devices/update",
                   {{"device_id", "333333333"}, {"technician_ids", {alice->id}}});
    Expect(r.status == 200 && Has(tech.Body(tech.Send("GET", "/api/portal/devices"))["devices"], "333333333"),
           "giving a device to a technician shows it in their list");
    admin.Send("POST", "/api/portal/admin/devices/update", {{"device_id", "333333333"}, {"technician_ids", json::array()}});
    Expect(!Has(tech.Body(tech.Send("GET", "/api/portal/devices"))["devices"], "333333333"),
           "taking it away removes it from their list");
    Expect(library.CanAccess(carl, "333333333"), "changing direct access leaves group access alone");

    // Accounts
    const int64_t boss_id = technicians.FindByUsername("boss")->id;
    Expect(admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", boss_id}, {"disabled", true}}).status == 409,
           "an admin cannot disable their own account");
    Expect(admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", boss_id}, {"role", "technician"}}).status == 409,
           "an admin cannot remove their own admin role");
    r = admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", alice->id}, {"disabled", true}});
    Expect(r.status == 200 && tech.Send("GET", "/api/portal/devices").status == 401,
           "disabling a technician ends their session at once");
    admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", alice->id}, {"disabled", false}});
    r = admin.Send("POST", "/api/portal/admin/technicians/reset-2fa", {{"id", alice->id}});
    Expect(r.status == 200 && !technicians.Find(alice->id)->totp_enabled, "admin resets a technician's two-step sign-in");
    r = admin.Send("POST", "/api/portal/admin/technicians/reset-password", {{"id", alice->id}, {"password", "new temporary pw"}});
    Expect(r.status == 200 && technicians.Find(alice->id)->must_change_password, "admin sets a temporary password");
    Expect(admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", 99999}}).status == 404,
           "unknown accounts: not found");
    Expect(admin.Send("POST", "/api/portal/admin/technicians/update", {{"id", "1; DROP TABLE"}}).status == 400,
           "IDs must be numbers");

    // Audit trail
    r = admin.Send("GET", "/api/portal/admin/audit");
    const auto entries = admin.Body(r)["entries"];
    bool all_by_boss = !entries.empty();
    std::vector<std::string> actions;
    for (const auto& e : entries) {
      all_by_boss = all_by_boss && e.value("actor", "") == "boss" && e.value("source", "") == "198.51.100.30";
      actions.push_back(e.value("action", ""));
    }
    Expect(r.status == 200 && all_by_boss, "every admin change is recorded with the admin's name and address");
    Expect(std::find(actions.begin(), actions.end(), "enrol_device") != actions.end() &&
               std::find(actions.begin(), actions.end(), "reset_two_step") != actions.end() &&
               actions.front() == "reset_password",
           "the audit trail lists changes, newest first");
    Expect(admin.Send("GET", "/api/portal/admin/audit?before=abc").status == 400, "bad audit paging is refused");

    // Remove device and group through the API
    Expect(admin.Send("POST", "/api/portal/admin/groups/delete", {{"id", lautoka}}).status == 200 &&
               !library.CanAccess(carl, "333333333"),
           "admin deletes a group; its access ends");
    Expect(admin.Send("POST", "/api/portal/admin/devices/remove", {{"device_id", "111111111"}}).status == 200 &&
               !library.FindDevice("111111111"),
           "admin removes a device from the library");
  }
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path.string() + suffix, ignored);
  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
