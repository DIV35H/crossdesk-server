// VendiDesk addition: temporary access for signed-in technicians and ending
// sessions when access is removed (Phase 4, step 6). Drives the real join
// code in signal_negotiation.cpp.
// Licensed under the LGPL-3.0, like the rest of this server.
#include <stdlib.h>

#include <algorithm>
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
  std::string CookieHeader() const { return "vd_portal=" + cookie; }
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

ConnectionEntry LastLog(ConnectStore& store) {
  const auto entries = store.List(1);
  return entries.empty() ? ConnectionEntry{} : entries.front();
}

SignalNegotiation::ConnectPolicy PolicyOf(ServerHooks& hooks) {
  return {[&hooks](const std::string& d) { return hooks.AllowsPassword(d); },
          [&hooks](const std::string& d, const std::string& t, const std::string& c, const std::string& s,
                   const std::string& k) { return hooks.RedeemTicket(d, t, c, s, k); },
          [&hooks](const std::string& d, const std::string& c, const std::string& s, const std::string& r) {
            hooks.LogRefused(d, c, s, r);
          },
          [&hooks](const std::string& d, const std::string& c, const std::string& s, const std::string& k,
                   const std::string& m) {
            const auto attempt = hooks.BeginPassword(d, c, s, k, m);
            return SignalNegotiation::ConnectPolicy::Attempt{attempt.allowed, attempt.log_id};
          },
          [&hooks](int64_t id, bool ok, const std::string& reason) { hooks.PasswordResult(id, ok, reason); }};
}

bool HasOrder(const std::vector<ServerHooks::EndOrder>& orders, const std::string& client,
              const std::string& reason) {
  for (const auto& order : orders)
    if (order.client_id == client && order.reason == reason) return true;
  return false;
}
}  // namespace

int main() {
  const auto path = std::filesystem::temp_directory_path() /
                    ("vendidesk_revoke_" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".db");
  unsetenv("VENDIDESK_REQUIRE_TICKET");
  unsetenv("ADMIN_USERNAME");
  unsetenv("ADMIN_PASSWORD");
  {
    DeviceDBManager db(path.string());
    const auto library_pc = db.AddDevice("", "");
    const auto customer_pc = db.AddDevice("", "");

    TechnicianStore technicians(path.string());
    SessionStore sessions(path.string(), TechnicianStore::SystemNow);
    LibraryStore library(path.string(), TechnicianStore::SystemNow);
    ConnectStore connect(path.string(), TechnicianStore::SystemNow);
    Portal portal(technicians, sessions, library, connect);
    ServerHooks hooks(path.string(), [](std::exception_ptr) {});

    const auto alice = technicians.Create("alice", "Alice", "temporary first pw", Role::Technician).technician;
    Browser alice_browser{portal};
    Expect(SignIn(alice_browser, "alice", "temporary first pw", "harbour lights 2027"), "alice signed in");
    library.EnrolDevice(library_pc.device_id, "Front desk PC", "", "admin:test");
    library.SetDeviceAccess(library_pc.device_id, {alice->id}, {});

    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(transmission, &db);
    std::vector<Sent> sent;
    negotiation.SetSendMsgCallback([&](websocketpp::connection_hdl hdl, json message) {
      sent.push_back({hdl.lock().get(), std::move(message)});
    });
    negotiation.SetConnectPolicy(PolicyOf(hooks));
    auto library_conn = std::make_shared<int>(1), customer_conn = std::make_shared<int>(2);
    websocketpp::connection_hdl library_hdl(library_conn), customer_hdl(customer_conn);
    transmission->BindUserToWsHandle(library_pc.device_id, library_hdl);
    transmission->BindHostToTransmission(library_pc.device_id, library_pc.device_id);
    transmission->BindUserToWsHandle(customer_pc.device_id, customer_hdl);
    transmission->BindHostToTransmission(customer_pc.device_id, customer_pc.device_id);

    std::vector<std::shared_ptr<int>> guests;
    int next_guest = 100;
    auto join_with = [&](SignalNegotiation& who, const std::string& target, const std::string& credential,
                         const std::string& cookie) {
      auto conn = std::make_shared<int>(next_guest);
      guests.push_back(conn);
      const std::string guest_id = "web-guest" + std::to_string(next_guest++);
      websocketpp::connection_hdl hdl(conn);
      transmission->BindUserToWsHandle(guest_id, hdl);
      sent.clear();
      who.join_transmission(hdl,
                            {{"type", "join_transmission"}, {"user_id", guest_id},
                             {"transmission_id", target + "@" + credential}},
                            "203.0.113.7", {}, "203.0.113.7", cookie);
      for (const auto& s : sent)
        if ((s.to == library_conn.get() || s.to == customer_conn.get()) &&
            s.message.value("type", "") == "user_join_transmission" &&
            s.message.value("status", "") == "success")
          return guest_id;
      return std::string();
    };
    auto join = [&](const std::string& target, const std::string& credential, const std::string& cookie) {
      return join_with(negotiation, target, credential, cookie);
    };
    auto no_secret_sent = [&] {
      for (const auto& s : sent)
        if (s.message.contains("vd_attempt")) return false;
      return true;
    };

    // ---- temporary access, switch off (until the app can sign in)
    const auto anonymous = join(customer_pc.device_id, customer_pc.password, "");
    auto log = LastLog(connect);
    Expect(!anonymous.empty() && log.outcome == "connected" && log.method == "password" &&
               log.technician_id == 0 && log.client_id == anonymous && log.source == "203.0.113.7",
           "switch off: an anonymous device password still connects, and is now logged");
    const auto alice_temp = join(customer_pc.device_id, customer_pc.password, alice_browser.CookieHeader());
    log = LastLog(connect);
    Expect(!alice_temp.empty() && log.outcome == "connected" && log.username == "alice" &&
               log.method == "password",
           "a signed-in technician's temporary access is logged under their name");
    Expect(join(customer_pc.device_id, "zzzzzz", alice_browser.CookieHeader()).empty(), "wrong password refused");
    log = LastLog(connect);
    Expect(log.outcome == "refused" && log.username == "alice" && log.reason == "password_verification_failed",
           "the wrong password is logged under the technician's name");
    Expect(no_secret_sent(), "the log entry number is never sent to the browser");
    Expect(join(customer_pc.device_id, "invite:ABCDEF23", alice_browser.CookieHeader()).empty() &&
               LastLog(connect).method == "invite" && LastLog(connect).outcome == "refused",
           "a temporary code is checked and logged the same way");
    const auto alice_library_pw = join(library_pc.device_id, library_pc.password, alice_browser.CookieHeader());
    Expect(!alice_library_pw.empty() && LastLog(connect).method == "password" &&
               LastLog(connect).outcome == "connected" && LastLog(connect).username == "alice",
           "library devices accept their password too (since 2026-12-15), logged under the technician");

    // Guess limit per technician (counted from the log).
    for (int i = 0; i < 9; ++i)
      connect.LogRefused(alice->id, "alice", customer_pc.device_id, "test", "x", "password_verification_failed");
    Expect(join(customer_pc.device_id, customer_pc.password, alice_browser.CookieHeader()).empty() &&
               LastLog(connect).reason == "too_many_wrong_passwords",
           "after 10 wrong passwords in 15 minutes the technician must wait, even with the right one");

    // ---- ending sessions
    Expect(hooks.AccessSweep().empty(), "nothing to end while everything is allowed");
    const auto ticket_response = alice_browser.Send("POST", "/api/portal/connect", {{"device_id", library_pc.device_id}});
    const auto ticket = alice_browser.Body(ticket_response).value("ticket", "");
    const auto alice_library = join(library_pc.device_id, ticket, alice_browser.CookieHeader());
    Expect(!alice_library.empty(), "alice connected to her library device with a ticket");

    library.SetDeviceAccess(library_pc.device_id, {}, {});
    auto orders = hooks.AccessSweep();
    Expect(orders.size() == 1 && HasOrder(orders, alice_library, "access_removed"),
           "unassigning the device: only that session is due to end");
    sent.clear();
    for (const auto& order : orders) {
      hooks.EndingSession(order);
      negotiation.EndGuestSession(order.device_id, order.client_id);
    }
    bool told_guest = false, told_device = false;
    for (const auto& s : sent) {
      if (s.message.value("type", "") != "user_leave_transmission") continue;
      if (s.message.value("user_id", "") == library_pc.device_id) told_guest = true;
      if (s.to == library_conn.get() && s.message.value("user_id", "") == alice_library) told_device = true;
    }
    Expect(told_guest && told_device, "both the technician's browser and the device are told to stop");
    const auto members = transmission->GetAllUserIdOfTransmission(library_pc.device_id);
    Expect(std::find(members.begin(), members.end(), alice_library) == members.end(),
           "the technician is out of the device's session");
    bool ended = false;
    for (const auto& e : connect.List(50))
      if (e.client_id == alice_library && e.outcome == "connected")
        ended = e.ended_at > 0 && e.end_reason == "access_removed";
    Expect(ended, "the log says when and why the session was ended");
    Expect(hooks.AccessSweep().empty(), "and it is not ended twice");

    library.SetDeviceAccess(library_pc.device_id, {alice->id}, {});
    library.EnrolDevice(customer_pc.device_id, "Customer PC", "", "admin:test");
    orders = hooks.AccessSweep();
    Expect(!HasOrder(orders, anonymous, "device_now_in_library") && !HasOrder(orders, alice_temp, "access_removed") &&
               orders.empty(),
           "putting a device into the library does not end password sessions to it");
    for (const auto& order : orders) {
      hooks.EndingSession(order);
      negotiation.EndGuestSession(order.device_id, order.client_id);
    }
    library.RemoveDevice(customer_pc.device_id);

    const auto again = join(customer_pc.device_id, customer_pc.password, alice_browser.CookieHeader());
    Expect(again.empty() && LastLog(connect).reason == "too_many_wrong_passwords",
           "the guess limit still holds");
    {
      // Clear alice's wrong-password history for the next checks.
      ConnectStore future(path.string(), [] { return TechnicianStore::SystemNow() + 3600; });
      Expect(future.CountRefusals(alice->id, "password_verification_failed",
                                  TechnicianStore::SystemNow() + 3600 - ServerHooks::kWrongPasswordWindow) == 0,
             "wrong passwords older than 15 minutes no longer count");
    }

    auto ticket_now = [&] {
      return alice_browser.Body(alice_browser.Send("POST", "/api/portal/connect",
                                                   {{"device_id", library_pc.device_id}})).value("ticket", "");
    };
    // Taking the device out of the library ends ticket sessions to it.
    const auto alice_again = join(library_pc.device_id, ticket_now(), alice_browser.CookieHeader());
    Expect(!alice_again.empty(), "alice connected again");
    library.RemoveDevice(library_pc.device_id);
    orders = hooks.AccessSweep();
    Expect(orders.size() == 1 && HasOrder(orders, alice_again, "device_removed_from_library"),
           "taking the device out of the library ends the session");
    for (const auto& order : orders) hooks.EndingSession(order);
    library.EnrolDevice(library_pc.device_id, "Front desk PC", "", "admin:test");
    library.SetDeviceAccess(library_pc.device_id, {alice->id}, {});

    // Disabling the account ends every session of that technician.
    const auto alice_third = join(library_pc.device_id, ticket_now(), alice_browser.CookieHeader());
    Expect(!alice_third.empty(), "alice connected a third time");
    technicians.SetDisabled(alice->id, true);
    orders = hooks.AccessSweep();
    Expect(HasOrder(orders, alice_third, "account_disabled") && HasOrder(orders, alice_temp, "account_disabled") &&
               HasOrder(orders, alice_library_pw, "account_disabled") && !HasOrder(orders, anonymous, "account_disabled"),
           "disabling the account ends all her sessions, password ones included");
    for (const auto& order : orders) hooks.EndingSession(order);
    technicians.SetDisabled(alice->id, false);
    Expect(hooks.AccessSweep().empty(), "an ended session is not ended again after re-enabling");
    hooks.Stop();
  }
  {
    // ---- switch on: temporary access only for signed-in technicians
    setenv("VENDIDESK_REQUIRE_TICKET", "1", 1);
    DeviceDBManager db(path.string());
    const auto pc = db.AddDevice("", "");
    TechnicianStore technicians(path.string());
    SessionStore sessions(path.string(), TechnicianStore::SystemNow);
    LibraryStore library(path.string(), TechnicianStore::SystemNow);
    ConnectStore connect(path.string(), TechnicianStore::SystemNow);
    Portal portal(technicians, sessions, library, connect);
    ServerHooks strict(path.string(), [](std::exception_ptr) {});
    const auto dave = technicians.Create("dave", "Dave", "temporary first pw", Role::Technician).technician;
    Browser dave_browser{portal};
    Expect(SignIn(dave_browser, "dave", "temporary first pw", "mangrove tide 2027"), "dave signed in");

    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(transmission, &db);
    std::vector<Sent> sent;
    negotiation.SetSendMsgCallback([&](websocketpp::connection_hdl hdl, json message) {
      sent.push_back({hdl.lock().get(), std::move(message)});
    });
    negotiation.SetConnectPolicy(PolicyOf(strict));
    auto host_conn = std::make_shared<int>(1);
    websocketpp::connection_hdl host_hdl(host_conn);
    transmission->BindUserToWsHandle(pc.device_id, host_hdl);
    transmission->BindHostToTransmission(pc.device_id, pc.device_id);
    std::vector<std::shared_ptr<int>> guests;
    int next_guest = 500;
    auto join = [&](const std::string& credential, const std::string& cookie) {
      auto conn = std::make_shared<int>(next_guest);
      guests.push_back(conn);
      const std::string guest_id = "web-guest" + std::to_string(next_guest++);
      websocketpp::connection_hdl hdl(conn);
      transmission->BindUserToWsHandle(guest_id, hdl);
      sent.clear();
      negotiation.join_transmission(hdl,
                                    {{"type", "join_transmission"}, {"user_id", guest_id},
                                     {"transmission_id", pc.device_id + "@" + credential}},
                                    "203.0.113.9", {}, "203.0.113.9", cookie);
      for (const auto& s : sent)
        if (s.to == host_conn.get() && s.message.value("type", "") == "user_join_transmission" &&
            s.message.value("status", "") == "success")
          return guest_id;
      return std::string();
    };
    Expect(join(pc.password, "").empty() && LastLog(connect).reason == "sign_in_required",
           "switch on: an anonymous device password is refused and logged");
    Expect(join(pc.password, "vd_portal=" + std::string(64, 'f')).empty() &&
               LastLog(connect).reason == "sign_in_required",
           "a made-up sign-in cookie counts as anonymous");
    const auto dave_guest = join(pc.password, dave_browser.CookieHeader());
    Expect(!dave_guest.empty() && LastLog(connect).username == "dave",
           "switch on: a signed-in technician can still use the device password");
    dave_browser.Send("POST", "/api/portal/logout", json::object());
    Expect(join(pc.password, dave_browser.CookieHeader()).empty() && LastLog(connect).reason == "sign_in_required",
           "after signing out, the old cookie no longer counts");
    (void)dave;
    strict.Stop();
    unsetenv("VENDIDESK_REQUIRE_TICKET");
  }
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"}) std::filesystem::remove(path.string() + suffix, ignored);
  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
