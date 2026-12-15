// VendiDesk addition: connect tickets, managed-device enforcement in the real
// join code, and the connection log (Phase 4, step 4).
#include <sqlite3.h>
#include <stdlib.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "connect_store.h"
#include "device_db_manager.h"
#include "library_store.h"
#include "portal.h"
#include "server_hooks.h"
#include "session_store.h"
#include "signal_negotiation.h"
#include "technician_store.h"
#include "totp.h"
#include "transmission_manager.h"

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
  std::string cookie, csrf, source = "198.51.100.40";
  PortalResponse Send(const std::string& method, const std::string& path, const json& body = {}) {
    PortalRequest request{method, path, body.is_null() ? "" : body.dump(),
                          cookie.empty() ? "" : "vd_portal=" + cookie, csrf, "application/json",
                          "test-agent", source};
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
  std::string CookieHeader() const { return "theme=dark; vd_portal=" + cookie; }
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

struct Sent {
  const void* to;
  json message;
};

// Last connection-log entry.
ConnectionEntry LastLog(ConnectStore& store) {
  const auto entries = store.List(1);
  return entries.empty() ? ConnectionEntry{} : entries.front();
}
}  // namespace

int main() {
  Expect(ConnectStore::ValidTicketFormat(std::string(64, 'a')), "64 lowercase hex characters is a ticket");
  Expect(!ConnectStore::ValidTicketFormat(std::string(64, 'A')) &&
             !ConnectStore::ValidTicketFormat(std::string(63, 'a')) &&
             !ConnectStore::ValidTicketFormat(std::string(63, 'a') + "g"),
         "anything else is not");

  const auto path = std::filesystem::temp_directory_path() /
                    ("vendidesk_connect_" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".db");
  unsetenv("VENDIDESK_REQUIRE_TICKET");
  unsetenv("ADMIN_USERNAME");
  unsetenv("ADMIN_PASSWORD");
  {
    DeviceDBManager db(path.string());
    const auto managed = db.AddDevice("", "");
    const auto other = db.AddDevice("", "");
    Expect(LibraryStore::ValidDeviceId(managed.device_id) && LibraryStore::ValidDeviceId(other.device_id),
           "two test devices registered");

    TechnicianStore technicians(path.string());
    SessionStore sessions(path.string(), TechnicianStore::SystemNow);
    LibraryStore library(path.string(), TechnicianStore::SystemNow);
    ConnectStore connect(path.string(), TechnicianStore::SystemNow);
    Portal portal(technicians, sessions, library, connect);
    ServerHooks hooks(path.string(), [](std::exception_ptr) {});

    const auto alice = technicians.Create("alice", "Alice", "temporary first pw", Role::Technician).technician;
    const auto bob = technicians.Create("bob", "Bob", "temporary first pw", Role::Technician).technician;
    Browser alice_browser{portal}, bob_browser{portal};
    Expect(SignIn(alice_browser, "alice", "temporary first pw", "harbour lights 2027") &&
               SignIn(bob_browser, "bob", "temporary first pw", "seaside morning 2027"),
           "two technicians signed in");
    library.EnrolDevice(managed.device_id, "Front desk PC", "", "admin:test");
    library.SetDeviceAccess(managed.device_id, {alice->id}, {});

    // ---- signalling set-up: both devices online, two browsers
    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(transmission, &db);
    std::vector<Sent> sent;
    negotiation.SetSendMsgCallback([&](websocketpp::connection_hdl hdl, json message) {
      sent.push_back({hdl.lock().get(), std::move(message)});
    });
    negotiation.SetConnectPolicy(
        {[&](const std::string& d) { return hooks.AllowsPassword(d); },
         [&](const std::string& d, const std::string& t, const std::string& c, const std::string& s,
             const std::string& k) { return hooks.RedeemTicket(d, t, c, s, k); },
         [&](const std::string& d, const std::string& c, const std::string& s, const std::string& r) {
           hooks.LogRefused(d, c, s, r);
         }});
    auto host_conn = std::make_shared<int>(1), other_conn = std::make_shared<int>(2);
    websocketpp::connection_hdl host_hdl(host_conn), other_hdl(other_conn);
    transmission->BindUserToWsHandle(managed.device_id, host_hdl);
    transmission->BindHostToTransmission(managed.device_id, managed.device_id);
    transmission->BindUserToWsHandle(other.device_id, other_hdl);
    transmission->BindHostToTransmission(other.device_id, other.device_id);
    std::vector<std::shared_ptr<int>> guests;
    int next_guest = 100;
    // Each attempt comes from a fresh browser connection.
    auto join = [&](const std::string& target, const std::string& credential, const std::string& cookie) {
      auto conn = std::make_shared<int>(next_guest);
      guests.push_back(conn);
      const std::string guest_id = "web-guest" + std::to_string(next_guest++);
      websocketpp::connection_hdl hdl(conn);
      transmission->BindUserToWsHandle(guest_id, hdl);
      sent.clear();
      negotiation.join_transmission(hdl,
                                    {{"type", "join_transmission"}, {"user_id", guest_id},
                                     {"transmission_id", target + "@" + credential}},
                                    "172.30.99.10", {}, "203.0.113.7", cookie);
      for (const auto& s : sent)
        if ((s.to == host_conn.get() || s.to == other_conn.get()) &&
            s.message.value("type", "") == "user_join_transmission" &&
            s.message.value("status", "") == "success")
          return guest_id;
      return std::string();
    };
    auto ticket_for = [&](Browser& browser, const std::string& device) {
      const auto r = browser.Send("POST", "/api/portal/connect", {{"device_id", device}});
      return r.status == 200 ? browser.Body(r).value("ticket", "") : std::string();
    };

    // ---- passwords and invites
    // Since 2026-12-15 library devices accept their password and codes too.
    const auto by_password = join(managed.device_id, managed.password, "");
    Expect(!by_password.empty(), "managed device: the correct fixed password is accepted");
    // (Logging of password connections is covered in vendidesk_revoke_test.)
    negotiation.EndGuestSession(managed.device_id, by_password);
    Expect(join(managed.device_id, "invite:ABCDEF23", "").empty(),
           "managed device: a wrong temporary code is refused");
    sent.clear();
    negotiation.query_user_id_list(host_hdl, {{"transmission_id", managed.device_id + "@" + managed.password}},
                                   "172.30.99.10");
    Expect(!sent.empty() && sent.back().message.value("status", "") != "failed",
           "managed device: the member list accepts the password as well");
    Expect(!join(other.device_id, other.password, "").empty(),
           "a device outside the library still accepts its password (switch off)");

    // ---- tickets
    Expect(ticket_for(bob_browser, managed.device_id).empty() && LastLog(connect).reason == "not_assigned" &&
               LastLog(connect).username == "bob",
           "no ticket for a device that is not yours, and the attempt is logged");
    std::string ticket = ticket_for(alice_browser, managed.device_id);
    Expect(ticket.rfind("ticket:", 0) == 0 && ticket.size() == 71, "a ticket for an assigned device");
    auto log = LastLog(connect);
    Expect(log.outcome == "allowed" && log.username == "alice" && log.source == "198.51.100.40",
           "issuing a ticket is logged as allowed");
    {
      sqlite3* raw = nullptr;
      sqlite3_open(path.string().c_str(), &raw);
      sqlite3_stmt* stmt = nullptr;
      sqlite3_prepare_v2(raw, "SELECT COUNT(*) FROM vd_connect_tickets WHERE token_hash=?1;", -1, &stmt, nullptr);
      const std::string plain = ticket.substr(7);
      sqlite3_bind_text(stmt, 1, plain.c_str(), -1, SQLITE_TRANSIENT);
      sqlite3_step(stmt);
      Expect(sqlite3_column_int(stmt, 0) == 0, "the database holds only a digest of the ticket");
      sqlite3_finalize(stmt);
      sqlite3_close(raw);
    }
    Expect(join(managed.device_id, ticket, "").empty() && LastLog(connect).reason == "not_signed_in_on_this_connection",
           "a ticket from a connection without the technician's sign-in is refused");
    Expect(join(managed.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "ticket_already_used",
           "and is then used up (a leaked ticket cannot be retried)");

    ticket = ticket_for(alice_browser, managed.device_id);
    Expect(join(managed.device_id, ticket, bob_browser.CookieHeader()).empty(),
           "alice's ticket from bob's signed-in browser is refused");
    ticket = ticket_for(alice_browser, managed.device_id);
    const auto guest = join(managed.device_id, ticket, alice_browser.CookieHeader());
    Expect(!guest.empty(), "alice's ticket from alice's signed-in browser connects");
    log = LastLog(connect);
    Expect(log.outcome == "connected" && log.client_id == guest && log.connected_at > 0 && log.source == "203.0.113.7",
           "the log entry changes to connected, with the browser's ID and address");
    Expect(join(managed.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "ticket_already_used",
           "a ticket works only once");
    hooks.SessionEnded(managed.device_id, guest);
    Expect(connect.List(5)[1].ended_at > 0, "the end of the session is recorded");

    ticket = ticket_for(alice_browser, managed.device_id);
    library.EnrolDevice(other.device_id, "Back office", "", "admin:test");
    library.SetDeviceAccess(other.device_id, {alice->id}, {});
    Expect(join(other.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "ticket_for_other_device",
           "a ticket for one device does not open another");
    const auto other_by_password = join(other.device_id, other.password, "");
    Expect(!other_by_password.empty(), "once enrolled, the second device still accepts its password");
    negotiation.EndGuestSession(other.device_id, other_by_password);

    ticket = ticket_for(alice_browser, managed.device_id);
    library.SetDeviceAccess(managed.device_id, {}, {});
    Expect(join(managed.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "not_assigned",
           "access removed after the ticket was issued: refused");
    library.SetDeviceAccess(managed.device_id, {alice->id}, {});

    {
      ConnectStore past(path.string(), [] { return TechnicianStore::SystemNow() - 120; });
      const auto old = past.Issue(alice->id, technicians.Find(alice->id)->auth_epoch, "alice",
                                  managed.device_id, "", "test", nullptr);
      Expect(old && join(managed.device_id, "ticket:" + *old, alice_browser.CookieHeader()).empty() &&
                 LastLog(connect).reason == "ticket_expired",
             "an expired ticket is refused");
    }
    Expect(join(managed.device_id, "ticket:" + std::string(64, 'b'), alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "ticket_unknown",
           "a made-up ticket is refused and logged");
    Expect(join(managed.device_id, "ticket:short", alice_browser.CookieHeader()).empty(),
           "a malformed ticket is refused");

    // Device offline: the ticket is not used up.
    ticket = ticket_for(alice_browser, managed.device_id);
    transmission->ReleaseTransmission(managed.device_id);
    Expect(join(managed.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "device_offline",
           "device offline: refused and logged");
    transmission->BindHostToTransmission(managed.device_id, managed.device_id);
    Expect(!join(managed.device_id, ticket, alice_browser.CookieHeader()).empty(),
           "the same ticket still works once the device is back");

    ticket = ticket_for(alice_browser, managed.device_id);
    technicians.SetDisabled(alice->id, true);
    Expect(join(managed.device_id, ticket, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "account_disabled",
           "account disabled after the ticket was issued: refused");
    technicians.SetDisabled(alice->id, false);

    // Too many unused tickets
    Browser carol_browser{portal};
    const auto carol = technicians.Create("carol", "Carol", "temporary first pw", Role::Technician).technician;
    SignIn(carol_browser, "carol", "temporary first pw", "quiet lagoon 2027");
    library.SetDeviceAccess(managed.device_id, {alice->id, carol->id}, {});
    int issued = 0, last_status = 0;
    for (int i = 0; i < 12; ++i) {
      last_status = carol_browser.Send("POST", "/api/portal/connect", {{"device_id", managed.device_id}}).status;
      if (last_status == 200) ++issued;
    }
    Expect(issued == 10 && last_status == 429, "at most 10 unused tickets per technician");
    Expect(carol_browser.Send("POST", "/api/portal/connect", {{"device_id", "12345"}}).status == 400,
           "malformed device IDs are refused");

    // Admin view of the log
    technicians.Create("boss", "Boss", "temporary first pw", Role::Admin);
    Browser admin{portal};
    SignIn(admin, "boss", "temporary first pw", "coral reef lantern 7");
    const auto r = admin.Send("GET", "/api/portal/admin/connections");
    Expect(r.status == 200 && admin.Body(r)["entries"].size() > 20, "admins can read the connection log");
    Expect(bob_browser.Send("GET", "/api/portal/admin/connections").status == 403,
           "technicians cannot");

    // No policy installed (upstream behaviour): tickets are not accepted at all.
    SignalNegotiation plain(transmission, &db);
    sent.clear();
    plain.SetSendMsgCallback([&](websocketpp::connection_hdl hdl, json message) {
      sent.push_back({hdl.lock().get(), std::move(message)});
    });
    auto conn = std::make_shared<int>(999);
    websocketpp::connection_hdl hdl(conn);
    transmission->BindUserToWsHandle("web-plain", hdl);
    plain.join_transmission(hdl, {{"type", "join_transmission"}, {"user_id", "web-plain"},
                                  {"transmission_id", managed.device_id + "@" + ticket_for(alice_browser, managed.device_id)}});
    Expect(!sent.empty() && sent.back().message.value("status", "") == "failed",
           "without the VendiDesk policy a ticket is just refused");
    hooks.Stop();
  }
  {
    setenv("VENDIDESK_REQUIRE_TICKET", "1", 1);
    ServerHooks strict(path.string(), [](std::exception_ptr) {});
    Expect(strict.RequireTicket() && !strict.AllowsPassword("123456789"),
           "switch on: passwords refused for every device");
    strict.Stop();
    unsetenv("VENDIDESK_REQUIRE_TICKET");
  }
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path.string() + suffix, ignored);
  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
