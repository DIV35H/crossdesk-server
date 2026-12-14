/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "server_hooks.h"

#include <cstdlib>
#include <utility>

#include "log.h"

namespace vendidesk {
namespace {
std::string Env(const char* name) {
  const char* value = std::getenv(name);
  return value ? value : "";
}
}  // namespace

std::vector<std::string> ServerHooks::ParseList(const std::string& text) {
  std::vector<std::string> items;
  size_t pos = 0;
  while (pos <= text.size()) {
    size_t end = text.find(',', pos);
    if (end == std::string::npos) end = text.size();
    std::string item = text.substr(pos, end - pos);
    const auto first = item.find_first_not_of(' ');
    const auto last = item.find_last_not_of(' ');
    if (first != std::string::npos) items.push_back(item.substr(first, last - first + 1));
    pos = end + 1;
  }
  return items;
}

bool ServerHooks::PlausibleAddress(const std::string& text) {
  // An IPv4 or IPv6 address: digits, hex letters, dots and colons only.
  return !text.empty() && text.size() <= 45 &&
         text.find_first_not_of("0123456789abcdefABCDEF.:") == std::string::npos;
}

ServerHooks::ServerHooks(const std::string& db_path,
                         std::function<void(std::exception_ptr)> on_error) {
  technicians_ = std::make_unique<TechnicianStore>(db_path);
  sessions_ = std::make_unique<SessionStore>(db_path, TechnicianStore::SystemNow);
  library_ = std::make_unique<LibraryStore>(db_path, TechnicianStore::SystemNow);
  connect_ = std::make_unique<ConnectStore>(db_path, TechnicianStore::SystemNow);
  portal_ = std::make_unique<Portal>(*technicians_, *sessions_, *library_, *connect_);
  const std::string require = Env("VENDIDESK_REQUIRE_TICKET");
  require_ticket_ = require == "1" || require == "true" || require == "on" || require == "yes";

  const auto admin = technicians_->EnsureBootstrapAdmin(Env("ADMIN_USERNAME"),
                                                        Env("ADMIN_PASSWORD"));
  if (admin.error != StoreError::None)
    LOG_WARN("VendiDesk: could not create the first admin account from the settings ({})",
             StoreErrorCode(admin.error));

  for (const auto& proxy : ParseList(Env("VENDIDESK_TRUSTED_PROXIES"))) {
    if (PlausibleAddress(proxy)) trusted_proxies_.push_back(proxy);
    else LOG_WARN("VendiDesk: ignoring invalid trusted proxy address [{}]", proxy);
  }
  LOG_INFO("VendiDesk: technician portal ready; {} trusted proxy address(es); {}",
           trusted_proxies_.size(),
           require_ticket_ ? "technician sign-in required for every connection"
                           : "technician sign-in required for library devices only");
  worker_ = std::make_unique<BoundedExecutor>(64, 0, std::move(on_error));
}

ServerHooks::~ServerHooks() { Stop(); }

void ServerHooks::Stop() {
  if (worker_) worker_->Stop();
}

std::string ServerHooks::ClientAddress(const std::string& peer, const std::string& header) const {
  for (const auto& proxy : trusted_proxies_) {
    if (proxy == peer) return PlausibleAddress(header) ? header : peer;
  }
  return peer;
}

bool ServerHooks::SubmitHttp(PortalRequest request, std::function<bool()> alive,
                             std::function<void(PortalResponse)> complete) {
  return worker_->Submit([this, request = std::move(request), alive = std::move(alive),
                          complete = std::move(complete)] {
    if (!alive()) return;
    PortalResponse response;
    try {
      response = portal_->Handle(request);
    } catch (const std::bad_alloc&) {
      throw;
    } catch (const std::exception& error) {
      LOG_ERROR("VendiDesk portal: request failed: {}", error.what());
      response = {500, "application/json", {{"Cache-Control", "no-store"}},
                  "{\"error\":\"internal_error\"}"};
    }
    complete(std::move(response));
  });
}

bool ServerHooks::AllowsPassword(const std::string& device_id) {
  if (require_ticket_) return false;
  try {
    return !library_->IsEnrolled(device_id);
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: connection policy check failed: {}", error.what());
    return false;  // fail closed
  }
}

bool ServerHooks::RedeemTicket(const std::string& device_id, const std::string& ticket,
                               const std::string& client_id, const std::string& source,
                               const std::string& portal_cookie_header) {
  try {
    ConnectTicket record;
    const auto taken = connect_->Take(ticket, client_id, &record);
    if (taken == TakeResult::Unknown) {
      connect_->LogRefused(0, "", device_id, source, client_id, "ticket_unknown");
      return false;
    }
    const auto technician = technicians_->Find(record.technician_id);
    const std::string username = technician ? technician->username : "";
    auto refuse = [&](const char* reason) {
      // A second use gets its own log entry; otherwise the ticket's entry
      // changes from "allowed" to "refused".
      if (taken == TakeResult::AlreadyUsed)
        connect_->LogRefused(record.technician_id, username, device_id, source, client_id, reason);
      else
        connect_->MarkRefused(record.log_id, client_id, source, reason);
      LOG_WARN("VendiDesk: connect ticket of [{}] for [{}] refused: {} (from {})", username,
               record.device_id, reason, source);
      return false;
    };
    if (taken == TakeResult::AlreadyUsed) return refuse("ticket_already_used");
    if (TechnicianStore::SystemNow() >= record.expires_at) return refuse("ticket_expired");
    if (record.device_id != device_id) return refuse("ticket_for_other_device");
    if (!technician || technician->disabled) return refuse("account_disabled");
    if (technician->auth_epoch != record.auth_epoch) return refuse("account_changed");
    const std::string token = Portal::ExtractCookie(portal_cookie_header, Portal::kCookieName);
    const auto session = SessionStore::ValidTokenFormat(token) ? sessions_->Find(token) : std::nullopt;
    if (!session || session->stage != Stage::Active || session->technician_id != record.technician_id)
      return refuse("not_signed_in_on_this_connection");
    if (!library_->CanAccess(record.technician_id, device_id)) return refuse("not_assigned");
    connect_->MarkConnected(record.log_id, client_id, source);
    LOG_INFO("VendiDesk: [{}] connected to device [{}] with a ticket (from {})", username, device_id, source);
    return true;
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: connect ticket check failed: {}", error.what());
    return false;  // fail closed
  }
}

void ServerHooks::LogRefused(const std::string& device_id, const std::string& client_id,
                             const std::string& source, const std::string& reason) {
  try {
    connect_->LogRefused(0, "", device_id, source, client_id, reason);
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: could not log a refused connection: {}", error.what());
  }
}

void ServerHooks::SessionEnded(const std::string& device_id, const std::string& client_id) {
  try {
    connect_->MarkEnded(device_id, client_id);
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: could not log a session end: {}", error.what());
  }
}

}  // namespace vendidesk
