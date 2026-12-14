/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "portal.h"

#include <algorithm>

#include "log.h"
#include "totp.h"

namespace vendidesk {
namespace {

using json = nlohmann::json;

const char* RoleName(Role role) { return role == Role::Admin ? "admin" : "technician"; }

// Returns the string field, or nullopt if missing, not a string or too long.
std::optional<std::string> Field(const json& body, const char* name, size_t limit) {
  const auto it = body.find(name);
  if (it == body.end() || !it->is_string()) return std::nullopt;
  auto value = it->get<std::string>();
  if (value.size() > limit) return std::nullopt;
  return value;
}

// For log lines: user names are only logged if they are well-formed.
std::string LogName(const std::string& typed) {
  const auto name = TechnicianStore::NormaliseUsername(typed);
  return name ? *name : "<invalid name>";
}

bool IsJson(const std::string& content_type) {
  const auto type = content_type.substr(0, content_type.find(';'));
  std::string lower;
  for (char c : type)
    if (c != ' ') lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  return lower == "application/json";
}
}  // namespace

Portal::Portal(TechnicianStore& technicians, SessionStore& sessions, LibraryStore& library,
               ConnectStore& connect, std::function<int64_t()> now, DeviceAuthLimiter::Now limiter_now)
    : technicians_(technicians),
      sessions_(sessions),
      library_(library),
      connect_(connect),
      now_(std::move(now)),
      setup_limiter_(limiter_now, 10, 5, DeviceAuthLimiter::Policy::Exponential) {}

bool Portal::IsRoute(const std::string& resource) {
  return resource.rfind("/api/portal/", 0) == 0;
}

std::string Portal::ExtractCookie(const std::string& header, const std::string& name) {
  size_t pos = 0;
  while (pos < header.size()) {
    size_t end = header.find(';', pos);
    if (end == std::string::npos) end = header.size();
    std::string part = header.substr(pos, end - pos);
    const size_t first = part.find_first_not_of(' ');
    if (first != std::string::npos) part.erase(0, first);
    if (part.size() > name.size() && part.compare(0, name.size(), name) == 0 &&
        part[name.size()] == '=')
      return part.substr(name.size() + 1);
    pos = end + 1;
  }
  return {};
}

std::string Portal::SessionCookie(const std::string& token, int64_t max_age) {
  return std::string(kCookieName) + "=" + token +
         "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + std::to_string(max_age);
}

PortalResponse Portal::Json(int status, const json& body) {
  PortalResponse response;
  response.status = status;
  response.body = body.dump();
  response.headers = {{"Cache-Control", "no-store"},
                      {"X-Content-Type-Options", "nosniff"},
                      {"Referrer-Policy", "no-referrer"}};
  return response;
}

PortalResponse Portal::Error(int status, const std::string& code, int retry_after) {
  json body = {{"error", code}};
  if (retry_after > 0) body["retry_after"] = retry_after;
  auto response = Json(status, body);
  if (retry_after > 0) response.headers.emplace_back("Retry-After", std::to_string(retry_after));
  return response;
}

Stage Portal::NextStage(const Technician& technician, bool) const {
  if (technician.must_change_password) return Stage::ChangePassword;
  return technician.totp_enabled ? Stage::Totp : Stage::TotpSetup;
}

std::optional<Portal::Current> Portal::Load(const PortalRequest& request) {
  Current current;
  current.token = ExtractCookie(request.cookie, kCookieName);
  auto session = sessions_.Find(current.token);
  if (!session) return std::nullopt;
  auto technician = technicians_.Find(session->technician_id);
  if (!technician || technician->disabled) return std::nullopt;
  current.session = std::move(*session);
  current.technician = std::move(*technician);
  return current;
}

PortalResponse Portal::Handle(const PortalRequest& request) {
  const std::string path = request.resource.substr(0, request.resource.find('?'));
  if (const auto now = now_(); now >= next_prune_) {
    sessions_.PruneExpired();
    next_prune_ = now + 300;
  }

  if (request.method == "GET") {
    if (path == "/api/portal/check") {
      // Used by nginx before serving the web client: 204 only when fully signed in.
      const auto current = Load(request);
      PortalResponse response = Json(current && current->session.stage == Stage::Active ? 204 : 401,
                                     json::object());
      response.body.clear();
      return response;
    }
    if (path == "/api/portal/check-admin") {
      // Used by nginx before the server console: 204 only for signed-in admins.
      const auto current = Load(request);
      const bool admin = current && current->session.stage == Stage::Active &&
                         current->technician.role == Role::Admin;
      PortalResponse response = Json(admin ? 204 : 401, json::object());
      response.body.clear();
      return response;
    }
    if (path == "/api/portal/devices") {
      const auto current = Load(request);
      if (!current || current->session.stage != Stage::Active) return Error(401, "not_signed_in");
      return MyDevices(*current);
    }
    if (path.rfind("/api/portal/admin/", 0) == 0) {
      const auto current = Load(request);
      if (!current || current->session.stage != Stage::Active) return Error(401, "not_signed_in");
      return Admin(request, *current, path, json());
    }
    if (path == "/api/portal/session") {
      const auto current = Load(request);
      if (!current) return Error(401, "not_signed_in");
      return SessionInfo(*current);
    }
    return Error(404, "not_found");
  }
  if (request.method != "POST") return Error(405, "method_not_allowed");
  if (!IsJson(request.content_type)) return Error(415, "json_required");
  const json body = json::parse(request.body, nullptr, false);
  if (body.is_discarded() || !body.is_object()) return Error(400, "bad_request");

  if (path == "/api/portal/login") return Login(request, body);
  if (path == "/api/portal/logout") return Logout(request);

  const auto current = Load(request);
  if (!current) return Error(401, "not_signed_in");
  if (!SessionStore::SameSecret(current->session.csrf, request.csrf))
    return Error(403, "csrf_failed");

  if (path == "/api/portal/password") return ChangePassword(request, *current, body);
  if (path == "/api/portal/totp/setup/start") return TotpSetupStart(request, *current);
  if (path == "/api/portal/totp/setup/finish") return TotpSetupFinish(request, *current, body);
  if (path == "/api/portal/totp") return TotpVerify(request, *current, body);
  if (path == "/api/portal/connect") {
    if (current->session.stage != Stage::Active) return Error(401, "not_signed_in");
    return Connect(request, *current, body);
  }
  if (path.rfind("/api/portal/admin/", 0) == 0) {
    if (current->session.stage != Stage::Active) return Error(401, "not_signed_in");
    return Admin(request, *current, path, body);
  }
  return Error(404, "not_found");
}

PortalResponse Portal::Started(const NewSession& created, const Technician& technician) {
  const int64_t max_age = std::max<int64_t>(1, created.session.expires_at - now_());
  auto response = Json(200, {{"stage", StageName(created.session.stage)},
                             {"csrf", created.session.csrf},
                             {"username", technician.username},
                             {"display_name", technician.display_name},
                             {"role", RoleName(technician.role)}});
  response.headers.emplace_back("Set-Cookie", SessionCookie(created.token, max_age));
  return response;
}

PortalResponse Portal::Login(const PortalRequest& request, const json& body) {
  const auto username = Field(body, "username", 128);
  const auto password = Field(body, "password", TechnicianStore::kMaxPasswordBytes);
  if (!username || !password) return Error(400, "bad_request");

  // Signing in again replaces any session this browser already had.
  sessions_.Delete(ExtractCookie(request.cookie, kCookieName));

  const auto result = technicians_.Authenticate(*username, *password, request.source);
  switch (result.status) {
    case AuthStatus::Ok: break;
    case AuthStatus::Locked:
      LOG_WARN("VendiDesk portal: sign-in for [{}] from {} refused, cooling down {}s",
               LogName(*username), request.source, result.retry_after);
      return Error(429, "too_many_attempts", result.retry_after);
    case AuthStatus::Disabled:
      LOG_WARN("VendiDesk portal: disabled account [{}] tried to sign in from {}",
               LogName(*username), request.source);
      return Error(403, "account_disabled");
    case AuthStatus::Unavailable:
      return Error(503, "unavailable");
    case AuthStatus::Invalid:
      LOG_WARN("VendiDesk portal: wrong user name or password for [{}] from {}",
               LogName(*username), request.source);
      return Error(401, "invalid_credentials");
  }
  const auto& technician = *result.technician;
  const auto created = sessions_.Create(technician.id, technician.auth_epoch,
                                        NextStage(technician, false), request.source,
                                        request.user_agent);
  if (!created) return Error(503, "unavailable");
  LOG_INFO("VendiDesk portal: password accepted for [{}] from {}, next: {}",
           technician.username, request.source, StageName(created->session.stage));
  return Started(*created, technician);
}

PortalResponse Portal::ChangePassword(const PortalRequest& request, const Current& current,
                                      const json& body) {
  if (current.session.stage != Stage::ChangePassword && current.session.stage != Stage::Active)
    return Error(409, "wrong_stage");
  const auto old_password = Field(body, "current_password", TechnicianStore::kMaxPasswordBytes);
  const auto new_password = Field(body, "new_password", TechnicianStore::kMaxPasswordBytes);
  if (!old_password || !new_password) return Error(400, "bad_request");

  StoreError error = StoreError::None;
  const auto result = technicians_.ChangeOwnPassword(current.technician.id, *old_password,
                                                     *new_password, request.source, &error);
  if (result.status == AuthStatus::Locked)
    return Error(429, "too_many_attempts", result.retry_after);
  if (error == StoreError::WeakPassword) return Error(400, "weak_password");
  if (result.status != AuthStatus::Ok || !result.technician) {
    if (result.status == AuthStatus::Unavailable) return Error(503, "unavailable");
    return Error(401, "invalid_current_password");
  }
  const auto& technician = *result.technician;
  // The change ended every session of this account; continue in a new one.
  const Stage next = current.session.stage == Stage::Active
                         ? Stage::Active
                         : (technician.totp_enabled ? Stage::Totp : Stage::TotpSetup);
  sessions_.Delete(current.token);
  const auto created = sessions_.Create(technician.id, technician.auth_epoch, next,
                                        request.source, request.user_agent);
  if (!created) return Error(503, "unavailable");
  return Started(*created, technician);
}

PortalResponse Portal::TotpSetupStart(const PortalRequest&, const Current& current) {
  if (current.session.stage != Stage::TotpSetup) return Error(409, "wrong_stage");
  // Re-use the secret already shown in this session, so reloading the page
  // does not invalidate what the technician has just scanned.
  std::string secret = current.session.pending_totp_secret;
  if (secret.empty()) {
    secret = totp::GenerateSecret();
    if (secret.empty() || !sessions_.SetPendingTotp(current.token, secret))
      return Error(503, "unavailable");
  }
  return Json(200, {{"secret", secret},
                    {"uri", totp::ProvisioningUri(kIssuer, current.technician.username, secret)}});
}

PortalResponse Portal::TotpSetupFinish(const PortalRequest& request, const Current& current,
                                       const json& body) {
  if (current.session.stage != Stage::TotpSetup) return Error(409, "wrong_stage");
  if (current.session.pending_totp_secret.empty()) return Error(409, "setup_not_started");
  const auto code = Field(body, "code", 16);
  if (!code) return Error(400, "bad_request");
  const std::string account = "setup:" + std::to_string(current.technician.id);
  std::optional<int64_t> step;
  const auto checked = setup_limiter_.Verify(account, request.source + "\n" + account, [&] {
    step = totp::Match(current.session.pending_totp_secret, *code, now_());
    return step.has_value();
  });
  if (checked.retry_after > 0) return Error(429, "too_many_attempts", checked.retry_after);
  if (!checked.authenticated) return Error(401, "invalid_code");
  if (technicians_.EnableTotp(current.technician.id, current.session.pending_totp_secret,
                              *step) != StoreError::None)
    return Error(503, "unavailable");
  const auto technician = technicians_.Find(current.technician.id);
  if (!technician) return Error(503, "unavailable");
  const auto created = sessions_.Advance(current.token, technician->auth_epoch, Stage::Active,
                                         request.source, request.user_agent);
  if (!created) return Error(401, "not_signed_in");
  LOG_INFO("VendiDesk portal: [{}] set up two-step sign-in and signed in from {}",
           technician->username, request.source);
  return Started(*created, *technician);
}

PortalResponse Portal::TotpVerify(const PortalRequest& request, const Current& current,
                                  const json& body) {
  if (current.session.stage != Stage::Totp) return Error(409, "wrong_stage");
  const auto code = Field(body, "code", 16);
  if (!code) return Error(400, "bad_request");
  const auto result = technicians_.VerifyTotp(current.technician.id, *code, request.source);
  if (result.status == AuthStatus::Locked)
    return Error(429, "too_many_attempts", result.retry_after);
  if (result.status == AuthStatus::Disabled) return Error(403, "account_disabled");
  if (result.status != AuthStatus::Ok || !result.technician) {
    LOG_WARN("VendiDesk portal: wrong two-step code for [{}] from {}",
             current.technician.username, request.source);
    return Error(401, "invalid_code");
  }
  const auto created = sessions_.Advance(current.token, result.technician->auth_epoch,
                                         Stage::Active, request.source, request.user_agent);
  if (!created) return Error(401, "not_signed_in");
  LOG_INFO("VendiDesk portal: [{}] signed in from {}", result.technician->username,
           request.source);
  return Started(*created, *result.technician);
}

PortalResponse Portal::SessionInfo(const Current& current) {
  return Json(200, {{"stage", StageName(current.session.stage)},
                    {"csrf", current.session.csrf},
                    {"username", current.technician.username},
                    {"display_name", current.technician.display_name},
                    {"role", RoleName(current.technician.role)},
                    {"expires_at", current.session.expires_at},
                    {"idle_timeout_seconds", SessionStore::kIdleSeconds}});
}

json Portal::DeviceJson(const DeviceRecord& d, bool admin) {
  json out = {{"device_id", d.device_id},
              {"name", d.name},
              {"online", d.online},
              {"platform", d.client_platform},
              {"version", d.client_version},
              {"last_seen", d.presence_updated_at},
              {"groups", d.group_names}};
  if (admin) {
    out["notes"] = d.notes;
    out["enrolled_at"] = d.enrolled_at;
    out["enrolled_by"] = d.enrolled_by;
    out["technician_ids"] = d.technician_ids;
    out["group_ids"] = d.group_ids;
  }
  return out;
}

PortalResponse Portal::MyDevices(const Current& current) {
  json devices = json::array();
  for (const auto& device : library_.AccessibleDevices(current.technician.id))
    devices.push_back(DeviceJson(device, false));
  return Json(200, {{"devices", devices}});
}

// Issues a one-time connect ticket after checking, at this moment, that the
// technician is signed in and may reach the device. Every request is logged.
PortalResponse Portal::Connect(const PortalRequest& request, const Current& current,
                               const json& body) {
  const auto field = body.find("device_id");
  if (field == body.end() || !field->is_string() || !LibraryStore::ValidDeviceId(field->get<std::string>()))
    return Error(400, "invalid_device_id");
  const std::string device_id = field->get<std::string>();
  const auto& technician = current.technician;
  if (!library_.CanAccess(technician.id, device_id)) {
    connect_.LogRefused(technician.id, technician.username, device_id, request.source, "", "not_assigned");
    return Error(403, "not_assigned");
  }
  const auto device = library_.FindDevice(device_id);
  std::string refusal;
  const auto ticket = connect_.Issue(technician.id, technician.auth_epoch, technician.username,
                                     device_id, device ? device->name : "", request.source, &refusal);
  if (!ticket) {
    if (refusal == "too_many_tickets") return Error(429, "too_many_tickets", 60);
    return Error(503, "unavailable");
  }
  return Json(200, {{"device_id", device_id},
                    {"ticket", "ticket:" + *ticket},
                    {"expires_in", ConnectStore::kTicketSeconds}});
}

PortalResponse Portal::Logout(const PortalRequest& request) {
  // Signing out needs the anti-forgery token too, so another site cannot sign
  // a technician out; a missing or expired session just clears the cookie.
  const std::string token = ExtractCookie(request.cookie, kCookieName);
  if (const auto session = sessions_.Find(token)) {
    if (!SessionStore::SameSecret(session->csrf, request.csrf)) return Error(403, "csrf_failed");
    sessions_.Delete(token);
  }
  auto response = Json(200, {{"signed_out", true}});
  response.headers.emplace_back("Set-Cookie", SessionCookie("", 0));
  return response;
}

}  // namespace vendidesk
