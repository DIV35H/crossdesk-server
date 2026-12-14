/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * The technician portal's web API, under /api/portal/. The pages themselves
 * are static files served by nginx; they talk to this API with JSON.
 *
 *   POST /api/portal/login              {username, password}
 *   POST /api/portal/password           {current_password, new_password}
 *   POST /api/portal/totp/setup/start   -> {secret, uri}
 *   POST /api/portal/totp/setup/finish  {code}
 *   POST /api/portal/totp               {code}
 *   GET  /api/portal/session            who is signed in, and at which stage
 *   GET  /api/portal/check              204 if fully signed in (used by nginx)
 *   POST /api/portal/logout
 *   GET  /api/portal/devices            the signed-in technician's devices
 *
 * Admin accounts only (see portal_admin.cpp):
 *   GET  /api/portal/admin/overview     technicians, groups, devices
 *   GET  /api/portal/admin/audit        admin audit trail (?before=<id>)
 *   POST /api/portal/admin/technicians/{create,update,reset-password,reset-2fa}
 *   POST /api/portal/admin/groups/{create,update,delete}
 *   POST /api/portal/admin/devices/{enrol,update,remove}
 *   GET  /api/portal/admin/connections  connection log; filters: username, device,
 *                                       outcome, from, to (unix seconds), before, limit
 *   GET  /api/portal/admin/enrol-codes  enrolment codes (step 7)
 *   POST /api/portal/admin/enrol-codes/{create,revoke}
 *   GET  /api/portal/check-admin        204 if signed in as an admin (used by nginx)
 *
 * Every POST except login needs the session's anti-forgery token in the
 * X-VendiDesk-CSRF header, and every POST must be JSON.
 */

#ifndef VENDIDESK_PORTAL_H_
#define VENDIDESK_PORTAL_H_

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "device_auth_limiter.h"
#include "connect_store.h"
#include "enrol_store.h"
#include "library_store.h"
#include "session_store.h"
#include "technician_store.h"

namespace vendidesk {

struct PortalRequest {
  std::string method;
  std::string resource;      // path and query
  std::string body;
  std::string cookie;        // the Cookie header
  std::string csrf;          // the X-VendiDesk-CSRF header
  std::string content_type;
  std::string user_agent;
  std::string source;        // the visitor's network address
};

struct PortalResponse {
  int status = 200;
  std::string content_type = "application/json; charset=utf-8";
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

class Portal {
 public:
  static constexpr const char* kCookieName = "vd_portal";
  static constexpr const char* kIssuer = "VendiDesk";

  Portal(TechnicianStore& technicians, SessionStore& sessions, LibraryStore& library,
         ConnectStore& connect,
         std::function<int64_t()> now = TechnicianStore::SystemNow,
         DeviceAuthLimiter::Now limiter_now = DeviceAuthLimiter::Clock::now);

  static bool IsRoute(const std::string& resource);
  PortalResponse Handle(const PortalRequest& request);

  static std::string ExtractCookie(const std::string& header, const std::string& name);
  // Step 7: enables the enrolment-code admin pages.
  void SetEnrolStore(EnrolStore* enrol) { enrol_ = enrol; }

 private:
  struct Current {
    std::string token;
    Session session;
    Technician technician;
  };
  std::optional<Current> Load(const PortalRequest& request);

  PortalResponse Login(const PortalRequest& request, const nlohmann::json& body);
  PortalResponse ChangePassword(const PortalRequest& request, const Current& current,
                                const nlohmann::json& body);
  PortalResponse TotpSetupStart(const PortalRequest& request, const Current& current);
  PortalResponse TotpSetupFinish(const PortalRequest& request, const Current& current,
                                 const nlohmann::json& body);
  PortalResponse TotpVerify(const PortalRequest& request, const Current& current,
                            const nlohmann::json& body);
  PortalResponse SessionInfo(const Current& current);
  PortalResponse Logout(const PortalRequest& request);
  PortalResponse MyDevices(const Current& current);
  PortalResponse Connect(const PortalRequest& request, const Current& current,
                         const nlohmann::json& body);
  PortalResponse AdminConnections(const PortalRequest& request);

  // Admin pages (portal_admin.cpp)
  PortalResponse Admin(const PortalRequest& request, const Current& current,
                       const std::string& path, const nlohmann::json& body);
  PortalResponse AdminOverview();
  PortalResponse AdminAudit(const PortalRequest& request);
  PortalResponse AdminTechnicians(const PortalRequest& request, const Current& current,
                                  const std::string& action, const nlohmann::json& body);
  PortalResponse AdminGroups(const PortalRequest& request, const Current& current,
                             const std::string& action, const nlohmann::json& body);
  PortalResponse AdminDevices(const PortalRequest& request, const Current& current,
                              const std::string& action, const nlohmann::json& body);
  PortalResponse AdminEnrolCodes(const PortalRequest& request, const Current& current,
                                 const std::string& action, const nlohmann::json& body);
  static nlohmann::json DeviceJson(const DeviceRecord& device, bool admin);

  // Issues the session cookie and reports the next stage to the page.
  PortalResponse Started(const NewSession& created, const Technician& technician);
  Stage NextStage(const Technician& technician, bool password_changed_now) const;

  static PortalResponse Json(int status, const nlohmann::json& body);
  static PortalResponse Error(int status, const std::string& code, int retry_after = 0);
  static std::string SessionCookie(const std::string& token, int64_t max_age);

  TechnicianStore& technicians_;
  SessionStore& sessions_;
  LibraryStore& library_;
  ConnectStore& connect_;
  EnrolStore* enrol_ = nullptr;
  std::function<int64_t()> now_;
  DeviceAuthLimiter setup_limiter_;  // wrong codes while setting up two-step sign-in
  int64_t next_prune_ = 0;
};

}  // namespace vendidesk

#endif  // VENDIDESK_PORTAL_H_
