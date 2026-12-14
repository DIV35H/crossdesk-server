/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "server_hooks.h"

#include <cctype>
#include <cstdlib>
#include <map>
#include <optional>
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
  enrol_ = std::make_unique<EnrolStore>(db_path, TechnicianStore::SystemNow);
  portal_ = std::make_unique<Portal>(*technicians_, *sessions_, *library_, *connect_);
  portal_->SetEnrolStore(enrol_.get());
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

ServerHooks::Attempt ServerHooks::BeginPassword(const std::string& device_id,
                                                const std::string& client_id,
                                                const std::string& source,
                                                const std::string& portal_cookie_header,
                                                const std::string& method) {
  try {
    // Who is asking: a technician only if this connection carries their
    // active portal sign-in.
    std::optional<Technician> technician;
    const std::string token = Portal::ExtractCookie(portal_cookie_header, Portal::kCookieName);
    if (SessionStore::ValidTokenFormat(token)) {
      const auto session = sessions_->Find(token);
      if (session && session->stage == Stage::Active) {
        technician = technicians_->Find(session->technician_id);
        if (technician && technician->disabled) technician.reset();
      }
    }
    const int64_t technician_id = technician ? technician->id : 0;
    const std::string username = technician ? technician->username : "";
    auto refuse = [&](const char* reason) {
      connect_->LogRefused(technician_id, username, device_id, source, client_id, reason);
      return Attempt{false, 0};
    };
    if (library_->IsEnrolled(device_id))
      return refuse(method == "invite" ? "invite_not_allowed" : "password_not_allowed");
    if (!technician && require_ticket_) return refuse("sign_in_required");
    if (technician) {
      const auto wrong = connect_->CountRefusals(technician_id, "password_verification_failed",
                                                 TechnicianStore::SystemNow() - kWrongPasswordWindow);
      if (wrong < 0) return refuse("policy_check_failed");
      if (wrong >= kMaxWrongPasswords) return refuse("too_many_wrong_passwords");
    }
    const auto log_id = connect_->BeginAttempt(technician_id, technician ? technician->auth_epoch : 0,
                                               username, device_id, source, client_id, method);
    if (log_id <= 0) return Attempt{false, 0};  // cannot log: fail closed
    return Attempt{true, log_id};
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: temporary access check failed: {}", error.what());
    return Attempt{false, 0};  // fail closed
  }
}

void ServerHooks::PasswordResult(int64_t log_id, bool connected, const std::string& reason) {
  try {
    if (connected) connect_->MarkConnected(log_id, "", "");
    else connect_->MarkRefused(log_id, "", "", reason.empty() ? "refused" : reason);
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: could not log a temporary access result: {}", error.what());
  }
}

bool ServerHooks::SubmitAccessSweep(std::function<void(std::vector<EndOrder>)> done) {
  return worker_->Submit([this, done = std::move(done)] { done(AccessSweep()); });
}

std::vector<ServerHooks::EndOrder> ServerHooks::AccessSweep() {
  std::vector<EndOrder> orders;
  try {
    std::map<std::string, bool> enrolled;
    std::map<int64_t, std::optional<Technician>> accounts;
    for (const auto& open : connect_->OpenSessions()) {
      auto managed = enrolled.find(open.device_id);
      if (managed == enrolled.end())
        managed = enrolled.emplace(open.device_id, library_->IsEnrolled(open.device_id)).first;
      const char* reason = nullptr;
      if (open.technician_id > 0) {
        auto account = accounts.find(open.technician_id);
        if (account == accounts.end())
          account = accounts.emplace(open.technician_id, technicians_->Find(open.technician_id)).first;
        const auto& technician = account->second;
        if (!technician || technician->disabled) reason = "account_disabled";
        else if (open.auth_epoch != 0 && technician->auth_epoch != open.auth_epoch) reason = "account_changed";
        else if (open.method == "ticket" && !managed->second) reason = "device_removed_from_library";
        else if (managed->second && !library_->CanAccess(open.technician_id, open.device_id))
          reason = "access_removed";
      } else if (managed->second) {
        // An anonymous password session to a device enrolled since.
        reason = "device_now_in_library";
      }
      if (reason) orders.push_back({open.log_id, open.device_id, open.client_id, reason});
    }
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: access check failed: {}", error.what());
  }
  return orders;
}

void ServerHooks::EndingSession(const EndOrder& order) {
  try {
    if (connect_->EndSession(order.log_id, order.reason))
      LOG_WARN("VendiDesk: ending session of [{}] on device [{}]: {}", order.client_id,
               order.device_id, order.reason);
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: could not log a session end: {}", error.what());
  }
}

bool ServerHooks::IsManaged(const std::string& device_id) {
  try {
    return library_->IsEnrolled(device_id);
  } catch (const std::exception&) {
    return false;
  }
}

ServerHooks::EnrolOutcome ServerHooks::Enrol(const std::string& device_id, const std::string& code,
                                             const std::string& host_name, const std::string& platform,
                                             const std::string& source) {
  const int64_t now = TechnicianStore::SystemNow();
  {
    std::lock_guard<std::mutex> lock(enrol_mutex_);
    auto it = enrol_failures_.find(device_id);
    if (it != enrol_failures_.end() && now - it->second.second > 15 * 60) enrol_failures_.erase(it);
    it = enrol_failures_.find(device_id);
    if (it != enrol_failures_.end() && it->second.first >= kMaxEnrolFailures)
      return {false, "too_many_attempts"};
  }
  auto failed = [&](const std::string& reason) {
    std::lock_guard<std::mutex> lock(enrol_mutex_);
    if (enrol_failures_.size() > 10000) enrol_failures_.clear();
    auto& entry = enrol_failures_[device_id];
    if (entry.first == 0) entry.second = now;
    ++entry.first;
    LOG_WARN("VendiDesk: device [{}] could not enrol with a code: {} (from {})", device_id, reason, source);
    return EnrolOutcome{false, reason};
  };
  try {
    if (library_->IsEnrolled(device_id)) return {true, "already_enrolled"};
    EnrolCode record;
    const auto taken = enrol_->Redeem(code, &record);
    if (taken == RedeemResult::Database) return {false, "database_error"};
    if (taken != RedeemResult::Taken) return failed(RedeemResultCode(taken));

    std::string name;
    for (unsigned char c : host_name.substr(0, 100))
      if (c >= 0x20 && c != 0x7f) name += static_cast<char>(c);
    if (!LibraryStore::ValidName(name)) name = "PC " + device_id;
    std::string clean_platform;
    for (unsigned char c : platform.substr(0, 32))
      if (std::isalnum(c) || c == ' ' || c == '-' || c == '.' || c == '_') clean_platform += static_cast<char>(c);
    const std::string notes = "Enrolled with code \"" + record.label + "\"" +
                              (clean_platform.empty() ? "" : " (" + clean_platform + ")");
    const auto error = library_->EnrolDevice(device_id, name, notes, "code:" + std::to_string(record.id));
    if (error == LibraryError::AlreadyEnrolled) {
      enrol_->Unredeem(record.id);
      return {true, "already_enrolled"};
    }
    if (error != LibraryError::None) {
      enrol_->Unredeem(record.id);
      return {false, LibraryErrorCode(error)};
    }
    std::string group_note;
    if (record.group_id > 0) {
      const auto group_error = library_->AddDeviceToGroup(record.group_id, device_id);
      group_note = group_error == LibraryError::None ? " group=" + std::to_string(record.group_id)
                                                     : " group not found";
    }
    library_->Audit("code:" + record.label, "enrol_device", device_id, "name=" + name + group_note, source);
    LOG_INFO("VendiDesk: device [{}] enrolled itself with code [{}] (from {})", device_id, record.label, source);
    return {true, "enrolled"};
  } catch (const std::exception& error) {
    LOG_ERROR("VendiDesk: enrolment failed: {}", error.what());
    return {false, "database_error"};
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
