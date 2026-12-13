/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Everything VendiDesk adds to the running server, behind one object, so the
 * upstream file signal_server.cpp needs only a few lines to call it.
 *
 * Settings (environment):
 *   ADMIN_USERNAME / ADMIN_PASSWORD   used once to create the first admin account
 *   VENDIDESK_TRUSTED_PROXIES         comma-separated addresses of our own nginx;
 *                                     only requests from these may state the
 *                                     visitor's address (X-VendiDesk-Client-IP)
 */

#ifndef VENDIDESK_SERVER_HOOKS_H_
#define VENDIDESK_SERVER_HOOKS_H_

#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "bounded_executor.h"
#include "library_store.h"
#include "portal.h"
#include "session_store.h"
#include "technician_store.h"

namespace vendidesk {

class ServerHooks {
 public:
  ServerHooks(const std::string& db_path, std::function<void(std::exception_ptr)> on_error);
  ~ServerHooks();

  static bool IsHttpRoute(const std::string& resource) { return Portal::IsRoute(resource); }
  // Runs the request on VendiDesk's own worker thread (password checks are
  // deliberately slow). False if too many requests are already waiting.
  bool SubmitHttp(PortalRequest request, std::function<bool()> alive,
                  std::function<void(PortalResponse)> complete);
  // The visitor's address: the TCP peer, unless the peer is one of our own
  // proxies and it supplied a well-formed address header.
  std::string ClientAddress(const std::string& peer, const std::string& header) const;
  void Stop();

  static std::vector<std::string> ParseList(const std::string& text);
  static bool PlausibleAddress(const std::string& text);

 private:
  std::unique_ptr<TechnicianStore> technicians_;
  std::unique_ptr<SessionStore> sessions_;
  std::unique_ptr<LibraryStore> library_;
  std::unique_ptr<Portal> portal_;
  std::vector<std::string> trusted_proxies_;
  std::unique_ptr<BoundedExecutor> worker_;  // declared last: stops first
};

}  // namespace vendidesk

#endif  // VENDIDESK_SERVER_HOOKS_H_
