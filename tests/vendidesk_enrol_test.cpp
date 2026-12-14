// VendiDesk addition: enrolment codes and the connection-log filters
// (Phase 4, step 7).
// Licensed under the LGPL-3.0, like the rest of this server.
#include <stdlib.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>

#include "connect_store.h"
#include "device_db_manager.h"
#include "enrol_store.h"
#include "library_store.h"
#include "portal.h"
#include "server_hooks.h"
#include "session_store.h"
#include "technician_store.h"
#include "totp.h"

using namespace vendidesk;
using nlohmann::json;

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

std::string Header(const PortalResponse& response, const std::string& name) {
  for (const auto& [key, value] : response.headers)
    if (key == name) return value;
  return {};
}

struct Browser {
  Portal& portal;
  std::string cookie, csrf;
  PortalResponse Send(const std::string& method, const std::string& path, const json& body = {}) {
    PortalRequest request{method, path, body.is_null() ? "" : body.dump(),
                          cookie.empty() ? "" : "vd_portal=" + cookie, csrf, "application/json",
                          "test-agent", "198.51.100.40"};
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

bool SignIn(Browser& browser, const std::string& user, const std::string& temporary,
            const std::string& chosen) {
  browser.Send("POST", "/api/portal/login", {{"username", user}, {"password", temporary}});
  browser.Send("POST", "/api/portal/password", {{"current_password", temporary}, {"new_password", chosen}});
  const auto secret = browser.Body(browser.Send("POST", "/api/portal/totp/setup/start", json::object()))
                          .value("secret", "");
  const auto code = totp::CodeAt(*totp::Base32Decode(secret), TechnicianStore::SystemNow() / totp::kPeriod);
  return browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", code}}).status == 200;
}
}  // namespace

int main() {
  Expect(EnrolStore::Normalize("k7q2 m9xd-4htr") == "K7Q2M9XD4HTR", "codes are read case- and space-insensitively");
  Expect(EnrolStore::Normalize("K7Q2-M9XD-4HT0").empty() && EnrolStore::Normalize("K7Q2-M9XD").empty() &&
             EnrolStore::Normalize("K7Q2-M9XD-4HTR-X").empty(),
         "no 0, 1, O or I, and exactly 12 characters");
  Expect(EnrolStore::Display("K7Q2M9XD4HTR") == "K7Q2-M9XD-4HTR", "shown in groups of four");

  const auto path = std::filesystem::temp_directory_path() /
                    ("vendidesk_enrol_" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".db");
  unsetenv("VENDIDESK_REQUIRE_TICKET");
  unsetenv("ADMIN_USERNAME");
  unsetenv("ADMIN_PASSWORD");
  {
    DeviceDBManager db(path.string());
    const auto pc1 = db.AddDevice("", "");
    const auto pc2 = db.AddDevice("", "");
    const auto pc3 = db.AddDevice("", "");
    LibraryStore library(path.string(), TechnicianStore::SystemNow);
    EnrolStore codes(path.string(), TechnicianStore::SystemNow);

    std::string error;
    Expect(!codes.Create("", 7, 5, 0, "boss", nullptr, &error) && error == "invalid_label", "a label is needed");
    Expect(!codes.Create("x", 0, 5, 0, "boss", nullptr, &error) && error == "invalid_days" &&
               !codes.Create("x", 91, 5, 0, "boss", nullptr, &error) &&
               !codes.Create("x", 7, 0, 0, "boss", nullptr, &error) && error == "invalid_uses" &&
               !codes.Create("x", 7, 1001, 0, "boss", nullptr, &error),
           "1-90 days and 1-1000 uses");
    std::set<std::string> seen;
    for (int i = 0; i < 20; ++i) seen.insert(*codes.Create("batch", 1, 1, 0, "boss", nullptr, nullptr));
    Expect(seen.size() == 20, "codes are random");
    int64_t id = 0;
    const auto two_uses = codes.Create("Suva branch", 7, 2, 0, "boss", &id, nullptr);
    Expect(two_uses && two_uses->size() == 12 && id > 0, "a code is created");
    EnrolCode record;
    Expect(codes.Redeem(EnrolStore::Display(*two_uses), &record) == RedeemResult::Taken && record.uses == 1 &&
               record.label == "Suva branch",
           "first use");
    Expect(codes.Redeem(*two_uses, nullptr) == RedeemResult::Taken, "second use");
    Expect(codes.Redeem(*two_uses, nullptr) == RedeemResult::UsedUp, "a third PC cannot use a 2-use code");
    codes.Unredeem(id);
    Expect(codes.Redeem(*two_uses, nullptr) == RedeemResult::Taken, "a use given back can be used again");
    Expect(codes.Redeem("ABCD-EFGH-JKLM", nullptr) == RedeemResult::Unknown, "a made-up code is unknown");
    const auto revoked = codes.Create("old", 7, 5, 0, "boss", &id, nullptr);
    Expect(codes.Revoke(id) && codes.Redeem(*revoked, nullptr) == RedeemResult::Revoked, "a revoked code is refused");
    {
      EnrolStore past(path.string(), [] { return TechnicianStore::SystemNow() - 3 * 24 * 3600; });
      const auto old = past.Create("expired", 1, 5, 0, "boss", nullptr, nullptr);
      Expect(codes.Redeem(*old, nullptr) == RedeemResult::Expired, "an expired code is refused");
    }

    // ---- a PC enrols itself
    ServerHooks hooks(path.string(), [](std::exception_ptr) {});
    int64_t group_id = 0;
    library.CreateGroup("Suva branch", "", &group_id);
    const auto group_code = codes.Create("Suva PCs", 7, 10, group_id, "boss", nullptr, nullptr);
    auto outcome = hooks.Enrol(pc1.device_id, *group_code, "FRONT-DESK-01", "windows", "203.0.113.5");
    Expect(outcome.ok && outcome.reason == "enrolled", "a PC enrols itself with a code");
    const auto device = library.FindDevice(pc1.device_id);
    Expect(device && device->name == "FRONT-DESK-01" && device->enrolled_by.rfind("code:", 0) == 0 &&
               device->notes.find("Suva PCs") != std::string::npos,
           "it is named after the computer and records the code it used");
    Expect(device && device->group_ids.size() == 1 && device->group_ids[0] == group_id,
           "and is put into the code's group");
    Expect(hooks.IsManaged(pc1.device_id) && !hooks.IsManaged(pc2.device_id), "it is now managed; others are not");
    const auto uses_before = codes.List();
    outcome = hooks.Enrol(pc1.device_id, *group_code, "FRONT-DESK-01", "windows", "203.0.113.5");
    Expect(outcome.ok && outcome.reason == "already_enrolled", "sending the code again is harmless");
    Expect(codes.List().front().uses == uses_before.front().uses, "and does not use the code up");
    outcome = hooks.Enrol(pc2.device_id, *group_code, std::string("\x01\x02", 2), "windows\n", "203.0.113.5");
    Expect(outcome.ok && library.FindDevice(pc2.device_id)->name == "PC " + pc2.device_id,
           "an unusable computer name falls back to the device ID");
    Expect(!hooks.Enrol("123", *group_code, "x", "", "").ok, "invalid device IDs are refused");

    for (int i = 0; i < 5; ++i) hooks.Enrol(pc3.device_id, "ABCD-EFGH-JKLM", "x", "", "203.0.113.6");
    outcome = hooks.Enrol(pc3.device_id, *group_code, "x", "", "203.0.113.6");
    Expect(!outcome.ok && outcome.reason == "too_many_attempts",
           "after 5 wrong codes a PC must wait, even with a good code");
    Expect(!library.FindDevice(pc3.device_id), "and was not enrolled");

    // ---- admin pages
    TechnicianStore technicians(path.string());
    SessionStore sessions(path.string(), TechnicianStore::SystemNow);
    ConnectStore connect(path.string(), TechnicianStore::SystemNow);
    Portal portal(technicians, sessions, library, connect);
    portal.SetEnrolStore(&codes);
    technicians.Create("boss", "Boss", "temporary first pw", Role::Admin);
    technicians.Create("tess", "Tess", "temporary first pw", Role::Technician);
    Browser admin{portal}, tech{portal};
    Expect(SignIn(admin, "boss", "temporary first pw", "coral reef lantern 7") &&
               SignIn(tech, "tess", "temporary first pw", "lagoon sunrise 2027"),
           "an admin and a technician signed in");
    auto r = admin.Send("POST", "/api/portal/admin/enrol-codes/create",
                        {{"label", "Lautoka"}, {"days", 14}, {"max_uses", 25}, {"group_id", group_id}});
    const auto shown = admin.Body(r).value("code", "");
    Expect(r.status == 200 && shown.size() == 14 && shown[4] == '-', "an admin creates a code and sees it once");
    r = admin.Send("GET", "/api/portal/admin/enrol-codes");
    const auto list = admin.Body(r)["codes"];
    bool listed = false, no_code = true;
    for (const auto& c : list) {
      if (c.value("label", "") == "Lautoka" && c.value("group_name", "") == "Suva branch" &&
          c.value("max_uses", 0) == 25)
        listed = true;
      if (c.contains("code") || c.dump().find(EnrolStore::Normalize(shown)) != std::string::npos) no_code = false;
    }
    Expect(r.status == 200 && listed, "the list shows label, group and uses");
    Expect(no_code, "the list never shows the codes themselves");
    Expect(admin.Send("POST", "/api/portal/admin/enrol-codes/create",
                      {{"label", "x"}, {"days", 7}, {"max_uses", 5}, {"group_id", 9999}}).status == 400,
           "a code for a group that does not exist is refused");
    Expect(tech.Send("GET", "/api/portal/admin/enrol-codes").status == 403 &&
               tech.Send("POST", "/api/portal/admin/enrol-codes/create",
                         {{"label", "x"}, {"days", 7}, {"max_uses", 5}}).status == 403,
           "technicians cannot see or create codes");
    const auto lautoka_id = list[0].value("id", 0);
    Expect(admin.Send("POST", "/api/portal/admin/enrol-codes/revoke", {{"id", lautoka_id}}).status == 200 &&
               codes.Redeem(shown, nullptr) == RedeemResult::Revoked,
           "an admin revokes a code");

    // ---- connection log filters
    connect.LogRefused(0, "", pc1.device_id, "203.0.113.1", "a", "password_not_allowed");
    connect.LogRefused(0, "tess", pc2.device_id, "203.0.113.1", "b", "not_assigned");
    r = admin.Send("GET", "/api/portal/admin/connections?device=" + pc2.device_id + "&outcome=refused");
    auto entries = admin.Body(r)["entries"];
    Expect(r.status == 200 && entries.size() == 1 && entries[0].value("reason", "") == "not_assigned",
           "the log can be filtered by device and outcome");
    r = admin.Send("GET", "/api/portal/admin/connections?username=tess&limit=1");
    Expect(r.status == 200 && admin.Body(r)["entries"].size() == 1, "and by technician, with a page size");
    const int64_t future = TechnicianStore::SystemNow() + 3600;
    r = admin.Send("GET", "/api/portal/admin/connections?from=" + std::to_string(future));
    Expect(r.status == 200 && admin.Body(r)["entries"].empty(), "and by time");
    Expect(admin.Send("GET", "/api/portal/admin/connections?outcome=bogus").status == 400 &&
               admin.Send("GET", "/api/portal/admin/connections?username=a%27b").status == 400 &&
               admin.Send("GET", "/api/portal/admin/connections?limit=5000").status == 400,
           "odd filter values are refused");
    hooks.Stop();
  }
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path.string() + suffix, ignored);
  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
