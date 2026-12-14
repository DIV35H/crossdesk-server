/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Admin part of the portal API: technicians, groups, devices, audit trail.
 * Only fully signed-in accounts with the admin role get here; the role is
 * read from the database on every request. Every change is written to the
 * audit trail with the admin's user name and address.
 */

#include <map>
#include <string>

#include "log.h"
#include "portal.h"

namespace vendidesk {
namespace {

using json = nlohmann::json;

const char* RoleText(Role role) { return role == Role::Admin ? "admin" : "technician"; }

std::optional<std::string> Text(const json& body, const char* name, size_t limit, bool required = true) {
  const auto it = body.find(name);
  if (it == body.end()) return required ? std::nullopt : std::optional<std::string>("");
  if (!it->is_string()) return std::nullopt;
  auto value = it->get<std::string>();
  if (value.size() > limit) return std::nullopt;
  return value;
}

std::optional<int64_t> Id(const json& body, const char* name) {
  const auto it = body.find(name);
  if (it == body.end() || !it->is_number_integer()) return std::nullopt;
  const auto value = it->get<int64_t>();
  if (value <= 0) return std::nullopt;
  return value;
}

// A list of positive integer IDs; missing means "not changing".
bool Ids(const json& body, const char* name, std::optional<std::vector<int64_t>>& out) {
  const auto it = body.find(name);
  if (it == body.end()) return true;
  if (!it->is_array() || it->size() > LibraryStore::kMaxListSize) return false;
  std::vector<int64_t> ids;
  for (const auto& item : *it) {
    if (!item.is_number_integer() || item.get<int64_t>() <= 0) return false;
    ids.push_back(item.get<int64_t>());
  }
  out = std::move(ids);
  return true;
}

bool DeviceIds(const json& body, const char* name, std::optional<std::vector<std::string>>& out) {
  const auto it = body.find(name);
  if (it == body.end()) return true;
  if (!it->is_array() || it->size() > LibraryStore::kMaxListSize) return false;
  std::vector<std::string> ids;
  for (const auto& item : *it) {
    if (!item.is_string() || !LibraryStore::ValidDeviceId(item.get<std::string>())) return false;
    ids.push_back(item.get<std::string>());
  }
  out = std::move(ids);
  return true;
}

// Query string of a GET request: name -> value. Values may only use a small,
// safe character set (no decoding needed); anything else makes the request
// invalid.
std::optional<std::map<std::string, std::string>> Query(const std::string& resource) {
  std::map<std::string, std::string> out;
  const auto mark = resource.find('?');
  if (mark == std::string::npos) return out;
  const std::string text = resource.substr(mark + 1);
  if (text.size() > 512) return std::nullopt;
  size_t pos = 0;
  while (pos <= text.size()) {
    size_t end = text.find('&', pos);
    if (end == std::string::npos) end = text.size();
    const std::string pair = text.substr(pos, end - pos);
    pos = end + 1;
    if (pair.empty()) continue;
    const auto eq = pair.find('=');
    if (eq == std::string::npos) return std::nullopt;
    const std::string name = pair.substr(0, eq), value = pair.substr(eq + 1);
    if (value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@") !=
        std::string::npos || value.size() > 128 || out.count(name))
      return std::nullopt;
    out[name] = value;
  }
  return out;
}

bool Number(const std::map<std::string, std::string>& query, const char* name, int64_t& out) {
  const auto it = query.find(name);
  if (it == query.end()) return true;
  if (it->second.empty() || it->second.size() > 18 ||
      it->second.find_first_not_of("0123456789") != std::string::npos)
    return false;
  out = std::stoll(it->second);
  return true;
}

std::string Join(const std::vector<int64_t>& ids) {
  std::string out;
  for (auto id : ids) out += (out.empty() ? "" : ",") + std::to_string(id);
  return "[" + out + "]";
}

std::string Join(const std::vector<std::string>& ids) {
  std::string out;
  for (const auto& id : ids) out += (out.empty() ? "" : ",") + id;
  return "[" + out + "]";
}

int StatusFor(StoreError error) {
  switch (error) {
    case StoreError::NotFound: return 404;
    case StoreError::DuplicateUsername:
    case StoreError::LastAdmin: return 409;
    case StoreError::Database:
    case StoreError::Crypto: return 503;
    default: return 400;
  }
}

int StatusFor(LibraryError error) {
  switch (error) {
    case LibraryError::NotFound:
    case LibraryError::NotEnrolled:
    case LibraryError::UnknownDevice: return 404;
    case LibraryError::AlreadyEnrolled:
    case LibraryError::DuplicateName: return 409;
    case LibraryError::Database: return 503;
    default: return 400;
  }
}
}  // namespace

PortalResponse Portal::Admin(const PortalRequest& request, const Current& current,
                             const std::string& path, const json& body) {
  if (current.technician.role != Role::Admin) {
    LOG_WARN("VendiDesk admin: [{}] (not an admin) tried {} from {}", current.technician.username,
             path, request.source);
    return Error(403, "admin_only");
  }
  const std::string rest = path.substr(std::string("/api/portal/admin/").size());
  if (request.method == "GET") {
    if (rest == "overview") return AdminOverview();
    if (rest == "audit") return AdminAudit(request);
    if (rest == "connections" || rest.rfind("connections?", 0) == 0) return AdminConnections(request);
    if (rest == "enrol-codes") return AdminEnrolCodes(request, current, "list", json::object());
    return Error(404, "not_found");
  }
  const auto slash = rest.find('/');
  if (slash == std::string::npos) return Error(404, "not_found");
  const std::string area = rest.substr(0, slash), action = rest.substr(slash + 1);
  if (area == "technicians") return AdminTechnicians(request, current, action, body);
  if (area == "groups") return AdminGroups(request, current, action, body);
  if (area == "devices") return AdminDevices(request, current, action, body);
  if (area == "enrol-codes") return AdminEnrolCodes(request, current, action, body);
  return Error(404, "not_found");
}

PortalResponse Portal::AdminOverview() {
  json technicians = json::array();
  for (const auto& t : technicians_.List()) {
    technicians.push_back({{"id", t.id},
                           {"username", t.username},
                           {"display_name", t.display_name},
                           {"role", RoleText(t.role)},
                           {"disabled", t.disabled},
                           {"totp_enabled", t.totp_enabled},
                           {"must_change_password", t.must_change_password},
                           {"last_login_at", t.last_login_at},
                           {"group_ids", library_.GroupsOfTechnician(t.id)}});
  }
  json groups = json::array();
  for (const auto& g : library_.ListGroups()) {
    groups.push_back({{"id", g.id},
                      {"name", g.name},
                      {"description", g.description},
                      {"technician_ids", g.technician_ids},
                      {"device_ids", g.device_ids}});
  }
  json devices = json::array();
  for (const auto& d : library_.ListDevices()) devices.push_back(DeviceJson(d, true));
  json waiting = json::array();
  for (const auto& d : library_.OnlineUnenrolled())
    waiting.push_back({{"device_id", d.device_id},
                       {"platform", d.client_platform},
                       {"version", d.client_version},
                       {"last_seen", d.presence_updated_at}});
  return Json(200, {{"technicians", technicians},
                    {"groups", groups},
                    {"devices", devices},
                    {"online_not_enrolled", waiting}});
}

PortalResponse Portal::AdminAudit(const PortalRequest& request) {
  int64_t before = 0;
  const auto query = request.resource.find("?before=");
  if (query != std::string::npos) {
    const std::string value = request.resource.substr(query + 8);
    if (value.empty() || value.size() > 18 || value.find_first_not_of("0123456789") != std::string::npos)
      return Error(400, "bad_request");
    before = std::stoll(value);
  }
  json entries = json::array();
  for (const auto& e : library_.ListAudit(200, before))
    entries.push_back({{"id", e.id}, {"at", e.at}, {"actor", e.actor}, {"action", e.action},
                       {"target", e.target}, {"detail", e.detail}, {"source", e.source}});
  return Json(200, {{"entries", entries}});
}

PortalResponse Portal::AdminConnections(const PortalRequest& request) {
  const auto query = Query(request.resource);
  if (!query) return Error(400, "bad_request");
  int64_t before = 0, limit = 200;
  LogFilter filter;
  if (!Number(*query, "before", before) || !Number(*query, "limit", limit) ||
      !Number(*query, "from", filter.from) || !Number(*query, "to", filter.to) || limit < 1 || limit > 500)
    return Error(400, "bad_request");
  auto text = [&](const char* name) {
    const auto it = query->find(name);
    return it == query->end() ? std::string() : it->second;
  };
  filter.username = text("username");
  filter.device = text("device");
  filter.outcome = text("outcome");
  if (!filter.outcome.empty() && filter.outcome != "allowed" && filter.outcome != "connected" &&
      filter.outcome != "refused")
    return Error(400, "bad_request");
  json entries = json::array();
  for (const auto& e : connect_.List(static_cast<size_t>(limit), before, filter))
    entries.push_back({{"id", e.id}, {"at", e.at}, {"technician_id", e.technician_id},
                       {"username", e.username}, {"device_id", e.device_id}, {"device_name", e.device_name},
                       {"source", e.source}, {"client_id", e.client_id}, {"outcome", e.outcome},
                       {"reason", e.reason}, {"connected_at", e.connected_at}, {"ended_at", e.ended_at},
                       {"method", e.method}, {"end_reason", e.end_reason}});
  return Json(200, {{"entries", entries}});
}

PortalResponse Portal::AdminEnrolCodes(const PortalRequest& request, const Current& current,
                                       const std::string& action, const json& body) {
  if (!enrol_) return Error(404, "not_found");
  const auto& actor = current.technician.username;
  if (action == "list") {
    std::map<int64_t, std::string> group_names;
    for (const auto& g : library_.ListGroups()) group_names[g.id] = g.name;
    json codes = json::array();
    for (const auto& c : enrol_->List())
      codes.push_back({{"id", c.id}, {"label", c.label}, {"created_by", c.created_by},
                       {"created_at", c.created_at}, {"expires_at", c.expires_at},
                       {"revoked_at", c.revoked_at}, {"max_uses", c.max_uses}, {"uses", c.uses},
                       {"group_id", c.group_id},
                       {"group_name", c.group_id && group_names.count(c.group_id) ? group_names[c.group_id] : ""}});
    return Json(200, {{"codes", codes}});
  }
  if (action == "create") {
    const auto label = Text(body, "label", 100);
    const auto days = body.find("days"), uses = body.find("max_uses"), group = body.find("group_id");
    if (!label || days == body.end() || !days->is_number_integer() || uses == body.end() ||
        !uses->is_number_integer() || (group != body.end() && !group->is_number_integer()))
      return Error(400, "bad_request");
    const int64_t group_id = group == body.end() ? 0 : group->get<int64_t>();
    if (group_id < 0 || (group_id > 0 && !library_.FindGroup(group_id))) return Error(400, "unknown_group");
    int64_t id = 0;
    std::string error;
    const auto code = enrol_->Create(*label, days->get<int64_t>(), uses->get<int64_t>(), group_id, actor,
                                     &id, &error);
    if (!code) return Error(error == "database_error" || error == "random_failed" ? 503 : 400, error);
    library_.Audit(actor, "create_enrol_code", *label,
                   "days=" + std::to_string(days->get<int64_t>()) + " uses=" +
                       std::to_string(uses->get<int64_t>()) + " group=" + std::to_string(group_id),
                   request.source);
    return Json(200, {{"id", id}, {"code", EnrolStore::Display(*code)}});
  }
  if (action == "revoke") {
    const auto id = Id(body, "id");
    if (!id) return Error(400, "bad_request");
    if (!enrol_->Revoke(*id)) return Error(404, "not_found");
    library_.Audit(actor, "revoke_enrol_code", std::to_string(*id), "", request.source);
    return Json(200, {{"ok", true}});
  }
  return Error(404, "not_found");
}

PortalResponse Portal::AdminTechnicians(const PortalRequest& request, const Current& current,
                                        const std::string& action, const json& body) {
  const auto& actor = current.technician.username;
  if (action == "create") {
    const auto username = Text(body, "username", 128);
    const auto display = Text(body, "display_name", 400);
    const auto role = Text(body, "role", 20);
    const auto password = Text(body, "password", TechnicianStore::kMaxPasswordBytes);
    std::optional<std::vector<int64_t>> groups;
    if (!username || !display || !role || !password || (*role != "admin" && *role != "technician") ||
        !Ids(body, "group_ids", groups))
      return Error(400, "bad_request");
    const auto created = technicians_.Create(*username, *display, *password,
                                             *role == "admin" ? Role::Admin : Role::Technician);
    if (created.error != StoreError::None) return Error(StatusFor(created.error), StoreErrorCode(created.error));
    if (groups) {
      const auto error = library_.SetTechnicianGroups(created.technician->id, *groups);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    }
    library_.Audit(actor, "create_account", created.technician->username,
                   "role=" + *role + " groups=" + Join(groups.value_or(std::vector<int64_t>{})),
                   request.source);
    return Json(200, {{"id", created.technician->id}});
  }

  const auto id = Id(body, "id");
  if (!id) return Error(400, "bad_request");
  const auto target = technicians_.Find(*id);
  if (!target) return Error(404, "not_found");

  if (action == "update") {
    std::optional<std::vector<int64_t>> groups;
    if (!Ids(body, "group_ids", groups)) return Error(400, "bad_request");
    const auto display = Text(body, "display_name", 400, false);
    const auto role = Text(body, "role", 20, false);
    if (!display || !role || (!role->empty() && *role != "admin" && *role != "technician"))
      return Error(400, "bad_request");
    const auto disabled = body.find("disabled");
    if (disabled != body.end() && !disabled->is_boolean()) return Error(400, "bad_request");
    const bool changes_role = !role->empty() && (*role == "admin") != (target->role == Role::Admin);
    const bool changes_disabled = disabled != body.end() && disabled->get<bool>() != target->disabled;
    // Admins cannot lock themselves out by accident; another admin must do it.
    if (*id == current.technician.id && (changes_role || changes_disabled))
      return Error(409, "own_account");

    std::string detail;
    if (!display->empty() && *display != target->display_name) {
      const auto error = technicians_.SetDisplayName(*id, *display);
      if (error != StoreError::None) return Error(StatusFor(error), StoreErrorCode(error));
      detail += "display_name ";
    }
    if (changes_role) {
      const auto error = technicians_.SetRole(*id, *role == "admin" ? Role::Admin : Role::Technician);
      if (error != StoreError::None) return Error(StatusFor(error), StoreErrorCode(error));
      detail += "role=" + *role + " ";
    }
    if (changes_disabled) {
      const auto error = technicians_.SetDisabled(*id, disabled->get<bool>());
      if (error != StoreError::None) return Error(StatusFor(error), StoreErrorCode(error));
      detail += disabled->get<bool>() ? "disabled " : "enabled ";
    }
    if (groups) {
      const auto error = library_.SetTechnicianGroups(*id, *groups);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
      detail += "groups=" + Join(*groups);
    }
    library_.Audit(actor, "update_account", target->username, detail, request.source);
    return Json(200, {{"ok", true}});
  }
  if (action == "reset-password") {
    if (*id == current.technician.id) return Error(409, "own_account");
    const auto password = Text(body, "password", TechnicianStore::kMaxPasswordBytes);
    if (!password) return Error(400, "bad_request");
    const auto error = technicians_.ResetPassword(*id, *password);
    if (error != StoreError::None) return Error(StatusFor(error), StoreErrorCode(error));
    library_.Audit(actor, "reset_password", target->username, "", request.source);
    return Json(200, {{"ok", true}});
  }
  if (action == "reset-2fa") {
    if (*id == current.technician.id) return Error(409, "own_account");
    const auto error = technicians_.ClearTotp(*id);
    if (error != StoreError::None) return Error(StatusFor(error), StoreErrorCode(error));
    library_.Audit(actor, "reset_two_step", target->username, "", request.source);
    return Json(200, {{"ok", true}});
  }
  return Error(404, "not_found");
}

PortalResponse Portal::AdminGroups(const PortalRequest& request, const Current& current,
                                   const std::string& action, const json& body) {
  const auto& actor = current.technician.username;
  if (action == "create") {
    const auto name = Text(body, "name", 400);
    const auto description = Text(body, "description", 4000, false);
    if (!name || !description) return Error(400, "bad_request");
    int64_t id = 0;
    const auto error = library_.CreateGroup(*name, *description, &id);
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    library_.Audit(actor, "create_group", *name, "", request.source);
    return Json(200, {{"id", id}});
  }
  const auto id = Id(body, "id");
  if (!id) return Error(400, "bad_request");
  const auto group = library_.FindGroup(*id);
  if (!group) return Error(404, "not_found");
  if (action == "update") {
    const auto name = Text(body, "name", 400, false);
    const auto description = Text(body, "description", 4000, false);
    std::optional<std::vector<int64_t>> members;
    std::optional<std::vector<std::string>> devices;
    if (!name || !description || !Ids(body, "technician_ids", members) ||
        !DeviceIds(body, "device_ids", devices))
      return Error(400, "bad_request");
    std::string detail;
    if (!name->empty() || body.contains("description")) {
      const auto error = library_.UpdateGroup(*id, name->empty() ? group->name : *name,
                                              body.contains("description") ? *description : group->description);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
      if (!name->empty() && *name != group->name) detail += "renamed to " + *name + " ";
    }
    if (members) {
      const auto error = library_.SetGroupMembers(*id, *members);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
      detail += "technicians=" + Join(*members) + " ";
    }
    if (devices) {
      const auto error = library_.SetGroupDevices(*id, *devices);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
      detail += "devices=" + Join(*devices);
    }
    library_.Audit(actor, "update_group", group->name, detail, request.source);
    return Json(200, {{"ok", true}});
  }
  if (action == "delete") {
    const auto error = library_.DeleteGroup(*id);
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    library_.Audit(actor, "delete_group", group->name, "", request.source);
    return Json(200, {{"ok", true}});
  }
  return Error(404, "not_found");
}

PortalResponse Portal::AdminDevices(const PortalRequest& request, const Current& current,
                                    const std::string& action, const json& body) {
  const auto& actor = current.technician.username;
  const auto device_id = Text(body, "device_id", 16);
  if (!device_id || !LibraryStore::ValidDeviceId(*device_id)) return Error(400, "invalid_device_id");
  std::optional<std::vector<int64_t>> technicians, groups;
  if (!Ids(body, "technician_ids", technicians) || !Ids(body, "group_ids", groups))
    return Error(400, "bad_request");

  auto set_access = [&](const DeviceRecord& before) -> LibraryError {
    if (!technicians && !groups) return LibraryError::None;
    return library_.SetDeviceAccess(*device_id, technicians.value_or(before.technician_ids),
                                    groups.value_or(before.group_ids));
  };
  auto access_detail = [&]() {
    std::string detail;
    if (technicians) detail += " technicians=" + Join(*technicians);
    if (groups) detail += " groups=" + Join(*groups);
    return detail;
  };

  if (action == "enrol") {
    const auto name = Text(body, "name", 400);
    const auto notes = Text(body, "notes", 4000, false);
    if (!name || !notes) return Error(400, "bad_request");
    auto error = library_.EnrolDevice(*device_id, *name, *notes, "admin:" + actor);
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    error = set_access(DeviceRecord{});
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    library_.Audit(actor, "enrol_device", *device_id, "name=" + *name + access_detail(), request.source);
    return Json(200, {{"ok", true}});
  }
  const auto device = library_.FindDevice(*device_id);
  if (!device) return Error(404, "not_enrolled");
  if (action == "update") {
    const auto name = Text(body, "name", 400, false);
    const auto notes = Text(body, "notes", 4000, false);
    if (!name || !notes) return Error(400, "bad_request");
    std::string detail;
    if (!name->empty() || body.contains("notes")) {
      const auto error = library_.UpdateDevice(*device_id, name->empty() ? device->name : *name,
                                               body.contains("notes") ? *notes : device->notes);
      if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
      if (!name->empty() && *name != device->name) detail += "name=" + *name;
    }
    const auto error = set_access(*device);
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    library_.Audit(actor, "update_device", *device_id, detail + access_detail(), request.source);
    return Json(200, {{"ok", true}});
  }
  if (action == "remove") {
    const auto error = library_.RemoveDevice(*device_id);
    if (error != LibraryError::None) return Error(StatusFor(error), LibraryErrorCode(error));
    library_.Audit(actor, "remove_device", *device_id, "name=" + device->name, request.source);
    return Json(200, {{"ok", true}});
  }
  return Error(404, "not_found");
}

}  // namespace vendidesk
