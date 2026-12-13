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
  portal_ = std::make_unique<Portal>(*technicians_, *sessions_, *library_);

  const auto admin = technicians_->EnsureBootstrapAdmin(Env("ADMIN_USERNAME"),
                                                        Env("ADMIN_PASSWORD"));
  if (admin.error != StoreError::None)
    LOG_WARN("VendiDesk: could not create the first admin account from the settings ({})",
             StoreErrorCode(admin.error));

  for (const auto& proxy : ParseList(Env("VENDIDESK_TRUSTED_PROXIES"))) {
    if (PlausibleAddress(proxy)) trusted_proxies_.push_back(proxy);
    else LOG_WARN("VendiDesk: ignoring invalid trusted proxy address [{}]", proxy);
  }
  LOG_INFO("VendiDesk: technician portal ready; {} trusted proxy address(es)",
           trusted_proxies_.size());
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

}  // namespace vendidesk
