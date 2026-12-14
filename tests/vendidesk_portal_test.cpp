// VendiDesk addition: tests for portal sign-in, sessions and two-step codes
// (Phase 4, step 2).
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

#include "portal.h"
#include "server_hooks.h"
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
  static int sequence = 0;
  return std::filesystem::temp_directory_path() /
         ("vendidesk_portal_" +
          std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "_" +
          std::to_string(++sequence) + ".db");
}

void RemoveDb(const std::filesystem::path& path) {
  std::error_code ignored;
  for (const char* suffix : {"", "-wal", "-shm"})
    std::filesystem::remove(path.string() + suffix, ignored);
}

std::string Header(const PortalResponse& response, const std::string& name) {
  for (const auto& [key, value] : response.headers)
    if (key == name) return value;
  return {};
}

// A browser: keeps the session cookie and the anti-forgery token.
struct Browser {
  Portal& portal;
  std::string cookie, csrf, source = "198.51.100.20";

  PortalResponse Send(const std::string& method, const std::string& path, const json& body = {},
                      bool with_csrf = true, const std::string& type = "application/json") {
    PortalRequest request{method, path, body.is_null() ? "" : body.dump(),
                          cookie.empty() ? "" : "theme=dark; vd_portal=" + cookie,
                          with_csrf ? csrf : "", type, "test-agent", source};
    auto response = portal.Handle(request);
    const auto set_cookie = Header(response, "Set-Cookie");
    if (!set_cookie.empty()) {
      cookie = Portal::ExtractCookie(set_cookie.substr(0, set_cookie.find(';')), "vd_portal");
    }
    const json parsed = json::parse(response.body, nullptr, false);
    if (parsed.is_object() && parsed.contains("csrf")) csrf = parsed["csrf"].get<std::string>();
    return response;
  }
  std::string Stage(const PortalResponse& response) {
    const json parsed = json::parse(response.body, nullptr, false);
    return parsed.is_object() ? parsed.value("stage", "") : "";
  }
  std::string ErrorCode(const PortalResponse& response) {
    const json parsed = json::parse(response.body, nullptr, false);
    return parsed.is_object() ? parsed.value("error", "") : "";
  }
};

std::string CodeFor(const std::string& base32, int64_t unix_time) {
  return totp::CodeAt(*totp::Base32Decode(base32), unix_time / totp::kPeriod);
}
}  // namespace

int main() {
  // ---- one-time codes: the published RFC 6238 test values (SHA-1)
  const std::string rfc = "12345678901234567890";
  Expect(totp::CodeAt(rfc, 59 / 30, 8) == "94287082", "RFC 6238 code at time 59");
  Expect(totp::CodeAt(rfc, 1111111109 / 30, 8) == "07081804", "RFC 6238 code at time 1111111109");
  Expect(totp::CodeAt(rfc, 1234567890 / 30, 8) == "89005924", "RFC 6238 code at time 1234567890");
  Expect(totp::CodeAt(rfc, 2000000000 / 30, 8) == "69279037", "RFC 6238 code at time 2000000000");
  const auto secret = totp::GenerateSecret();
  Expect(secret.size() == 32 && totp::Base32Decode(secret)->size() == 20,
         "new two-step secrets are 160 random bits");
  Expect(totp::GenerateSecret() != secret, "two new secrets differ");
  Expect(totp::Base32Decode("gezd gnbv gy3t qojq") == std::string("1234567890"),
         "secrets typed with spaces or lower case are understood");
  Expect(!totp::Base32Decode("not base32 at all!"), "invalid secrets are refused");
  const int64_t t0 = 1'800'000'000;
  Expect(totp::Match(secret, CodeFor(secret, t0), t0).has_value(), "current code matches");
  Expect(totp::Match(secret, CodeFor(secret, t0 - 30), t0).has_value(), "previous 30-second code still matches");
  Expect(!totp::Match(secret, CodeFor(secret, t0 - 90), t0).has_value(), "a code 90 seconds old is refused");
  Expect(!totp::Match(secret, "12345", t0).has_value() && !totp::Match(secret, "abcdef", t0).has_value(),
         "codes must be exactly 6 digits");
  Expect(totp::ProvisioningUri("VendiDesk", "alice", "ABC") ==
             "otpauth://totp/VendiDesk:alice?secret=ABC&issuer=VendiDesk&algorithm=SHA1&digits=6&period=30",
         "authenticator app address");

  const auto path = TempDb();
  int64_t wall = t0;
  auto steady = DeviceAuthLimiter::Clock::now();
  {
    TechnicianStore technicians(path.string(), [&] { return wall; }, [&] { return steady; });
    SessionStore sessions(path.string(), [&] { return wall; });
    LibraryStore library(path.string(), [&] { return wall; });
    ConnectStore connect(path.string(), [&] { return wall; });
    Portal portal(technicians, sessions, library, connect, [&] { return wall; }, [&] { return steady; });
    const auto alice = technicians.Create("alice", "Alice", "first temporary pass", Role::Technician);

    Browser browser{portal};
    // ---- before signing in
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "check says not signed in");
    Expect(browser.Send("GET", "/api/portal/session").status == 401, "no session before sign-in");
    Expect(browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "x"}}, false,
                        "text/plain").status == 415,
           "form posts (not JSON) are refused");
    Expect(browser.Send("POST", "/api/portal/login", {{"username", "alice"}}).status == 400,
           "missing password is a bad request");
    auto r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "wrong password"}});
    Expect(r.status == 401 && browser.ErrorCode(r) == "invalid_credentials" && browser.cookie.empty(),
           "wrong password: refused, no cookie");

    // ---- first sign-in: must change password
    r = browser.Send("POST", "/api/portal/login", {{"username", "Alice"}, {"password", "first temporary pass"}});
    Expect(r.status == 200 && browser.Stage(r) == "change_password", "first sign-in must change the password");
    const auto set_cookie = Header(r, "Set-Cookie");
    Expect(set_cookie.find("HttpOnly") != std::string::npos && set_cookie.find("Secure") != std::string::npos &&
               set_cookie.find("SameSite=Strict") != std::string::npos &&
               set_cookie.find("Path=/") != std::string::npos,
           "session cookie is HttpOnly, Secure, SameSite=Strict");
    Expect(browser.cookie.size() == 64, "session token is 256 bits");
    Expect(Header(r, "Cache-Control") == "no-store", "responses are not cached");
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "half-way sessions do not give access");
    Expect(browser.Send("POST", "/api/portal/totp/setup/start", json::object()).status == 409,
           "cannot skip the password change");
    r = browser.Send("POST", "/api/portal/password",
                     {{"current_password", "first temporary pass"}, {"new_password", "harbour lights 2027"}},
                     false);
    Expect(r.status == 403 && browser.ErrorCode(r) == "csrf_failed", "changes need the anti-forgery token");
    r = browser.Send("POST", "/api/portal/password",
                     {{"current_password", "first temporary pass"}, {"new_password", "short"}});
    Expect(r.status == 400 && browser.ErrorCode(r) == "weak_password", "weak new password refused");
    r = browser.Send("POST", "/api/portal/password",
                     {{"current_password", "not the password"}, {"new_password", "harbour lights 2027"}});
    Expect(r.status == 401, "password change needs the current password");
    const std::string before_change = browser.cookie;
    r = browser.Send("POST", "/api/portal/password",
                     {{"current_password", "first temporary pass"}, {"new_password", "harbour lights 2027"}});
    Expect(r.status == 200 && browser.Stage(r) == "totp_setup", "after the change: set up two-step sign-in");
    Expect(browser.cookie != before_change, "a new session token is issued at each stage");
    Expect(!sessions.Find(before_change), "the old token no longer works");

    // ---- setting up two-step sign-in
    r = browser.Send("POST", "/api/portal/totp/setup/start", json::object());
    const json setup = json::parse(r.body);
    const std::string base32 = setup.value("secret", "");
    Expect(r.status == 200 && base32.size() == 32 &&
               setup.value("uri", "").rfind("otpauth://totp/VendiDesk:alice?secret=", 0) == 0,
           "setup shows a secret and an authenticator address");
    r = browser.Send("POST", "/api/portal/totp/setup/start", json::object());
    Expect(json::parse(r.body).value("secret", "") == base32, "reloading setup shows the same secret");
    Expect(browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", "000000"}}).status == 401 ||
               CodeFor(base32, wall) == "000000",
           "a wrong setup code is refused");
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "still no access during setup");
    r = browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", CodeFor(base32, wall)}});
    Expect(r.status == 200 && browser.Stage(r) == "active", "the right code finishes setup and signs in");
    Expect(technicians.Find(alice.technician->id)->totp_enabled, "two-step sign-in is now on for the account");
    Expect(browser.Send("GET", "/api/portal/check").status == 204, "fully signed in: check passes");
    r = browser.Send("GET", "/api/portal/session");
    Expect(r.status == 200 && json::parse(r.body).value("username", "") == "alice" &&
               json::parse(r.body).value("role", "") == "technician",
           "session shows who is signed in");

    // ---- signing out
    Expect(browser.Send("POST", "/api/portal/logout", json::object(), false).status == 403,
           "signing out needs the anti-forgery token");
    r = browser.Send("POST", "/api/portal/logout", json::object());
    Expect(r.status == 200 && Header(r, "Set-Cookie").find("Max-Age=0") != std::string::npos,
           "signing out clears the cookie");
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "after signing out there is no access");

    // ---- signing in again: password, then code; codes work once
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    Expect(r.status == 200 && browser.Stage(r) == "totp", "next sign-in asks for the code");
    r = browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    Expect(r.status == 401, "a code that was already used is refused");
    wall += 30;
    r = browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    Expect(r.status == 200 && browser.Stage(r) == "active", "a fresh code signs in");

    // ---- session limits
    wall += SessionStore::kIdleSeconds + 1;
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "8 hours without activity ends the session");
    wall += 60;
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    Expect(browser.Send("GET", "/api/portal/check").status == 204, "signed in again");
    for (int hour = 1; hour <= 23; ++hour) {
      wall += 3600;
      browser.Send("GET", "/api/portal/check");
    }
    Expect(browser.Send("GET", "/api/portal/check").status == 204, "an active session lasts through a working day");
    wall += 3601;
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "every session ends after 24 hours");

    // ---- half-way sessions expire after 10 minutes
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    wall += SessionStore::kUnfinishedSeconds + 1;
    wall += 30;
    r = browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    Expect(r.status == 401 && browser.ErrorCode(r) == "not_signed_in",
           "an unfinished sign-in expires after 10 minutes");

    // ---- disabling the account ends its sessions at once
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    wall += 30;
    browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    Expect(browser.Send("GET", "/api/portal/check").status == 204, "signed in before being disabled");
    technicians.SetDisabled(alice.technician->id, true);
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "disabling the account ends the session at once");
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    Expect(r.status == 403 && browser.ErrorCode(r) == "account_disabled", "a disabled account cannot sign in");
    technicians.SetDisabled(alice.technician->id, false);

    // ---- admin resets two-step sign-in: sessions end, setup is required again
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    wall += 30;
    browser.Send("POST", "/api/portal/totp", {{"code", CodeFor(base32, wall)}});
    technicians.ClearTotp(alice.technician->id);
    Expect(browser.Send("GET", "/api/portal/check").status == 401, "resetting two-step sign-in ends sessions");
    r = browser.Send("POST", "/api/portal/login", {{"username", "alice"}, {"password", "harbour lights 2027"}});
    Expect(browser.Stage(r) == "totp_setup", "after a reset the technician sets it up again");

    // ---- other browsers and stray requests
    Browser stranger{portal};
    stranger.cookie = std::string(64, 'a');
    Expect(stranger.Send("GET", "/api/portal/check").status == 401, "a made-up token gives no access");
    stranger.cookie = "../../etc/passwd";
    Expect(stranger.Send("GET", "/api/portal/session").status == 401, "a malformed token gives no access");
    Expect(stranger.Send("GET", "/api/portal/nothing").status == 404, "unknown addresses: not found");
    Expect(stranger.Send("DELETE", "/api/portal/session").status == 405, "other methods are refused");
    Expect(stranger.Send("POST", "/api/portal/login", json::array()).status == 400, "a JSON list is refused");
    PortalRequest garbage{"POST", "/api/portal/login", "{not json", "", "", "application/json", "", "1.2.3.4"};
    Expect(portal.Handle(garbage).status == 400, "broken JSON is refused");

    // ---- wrong codes are limited
    Browser carol_browser{portal};
    technicians.Create("carol", "Carol", "temporary wharf 12", Role::Technician);
    carol_browser.Send("POST", "/api/portal/login", {{"username", "carol"}, {"password", "temporary wharf 12"}});
    carol_browser.Send("POST", "/api/portal/password",
                       {{"current_password", "temporary wharf 12"}, {"new_password", "seaside morning 2027"}});
    Expect(technicians.FindByUsername("carol") && !technicians.FindByUsername("carol")->must_change_password,
           "carol reached the two-step setup");
    const auto carol_secret = json::parse(carol_browser.Send("POST", "/api/portal/totp/setup/start", json::object()).body)
                                  .value("secret", "");
    for (int i = 0; i < 5; ++i) carol_browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", "999999"}});
    r = carol_browser.Send("POST", "/api/portal/totp/setup/finish", {{"code", CodeFor(carol_secret, wall)}});
    Expect(r.status == 429 && !Header(r, "Retry-After").empty() &&
               CodeFor(carol_secret, wall) != "999999",
           "after 5 wrong setup codes, even the right one waits");
  }
  RemoveDb(path);

  // ---- the visitor's address behind our own nginx
  Expect(ServerHooks::ParseList(" 172.17.0.2 ,10.0.0.1,, ") ==
             std::vector<std::string>({"172.17.0.2", "10.0.0.1"}),
         "trusted proxy list is read from the setting");
  Expect(ServerHooks::PlausibleAddress("203.0.113.5") && ServerHooks::PlausibleAddress("2001:db8::1"),
         "IPv4 and IPv6 addresses are accepted");
  Expect(!ServerHooks::PlausibleAddress("1.2.3.4, 5.6.7.8") && !ServerHooks::PlausibleAddress("evil\nheader") &&
             !ServerHooks::PlausibleAddress(""),
         "lists, line breaks and empty values are refused");
  const auto hooks_db = TempDb();
  setenv("VENDIDESK_TRUSTED_PROXIES", "172.17.0.2, not-an-address", 1);
  setenv("ADMIN_USERNAME", "admin", 1);
  setenv("ADMIN_PASSWORD", "settings-file-pw", 1);
  {
    ServerHooks hooks(hooks_db.string(), [](std::exception_ptr) {});
    Expect(hooks.ClientAddress("172.17.0.2", "203.0.113.5") == "203.0.113.5",
           "our nginx may state the visitor's address");
    Expect(hooks.ClientAddress("172.17.0.2", "") == "172.17.0.2", "without the header, the peer is used");
    Expect(hooks.ClientAddress("172.17.0.2", "1.1.1.1, 2.2.2.2") == "172.17.0.2",
           "a malformed header is ignored");
    Expect(hooks.ClientAddress("198.51.100.9", "203.0.113.5") == "198.51.100.9",
           "anyone else cannot fake their address");
  }
  {
    TechnicianStore check(hooks_db.string());
    const auto admin = check.FindByUsername("admin");
    Expect(admin && admin->role == Role::Admin && admin->must_change_password,
           "the server creates the first admin from the settings file");
  }
  RemoveDb(hooks_db);

  std::cout << (failures ? "FAILED: " : "all passed, failures: ") << failures << std::endl;
  return failures == 0 ? 0 : 1;
}
