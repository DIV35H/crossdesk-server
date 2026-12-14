/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 */

#include "library_store.h"

#include <algorithm>
#include <set>

#include "log.h"
#include "sqlite_util.h"

namespace vendidesk {
namespace {

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS vd_devices ("
    " device_id TEXT PRIMARY KEY,"
    " name TEXT NOT NULL,"
    " notes TEXT NOT NULL DEFAULT '',"
    " enrolled_at INTEGER NOT NULL,"
    " enrolled_by TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS vd_groups ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " name TEXT NOT NULL UNIQUE COLLATE NOCASE,"
    " description TEXT NOT NULL DEFAULT '',"
    " created_at INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS vd_group_members ("
    " group_id INTEGER NOT NULL, technician_id INTEGER NOT NULL,"
    " PRIMARY KEY (group_id, technician_id));"
    "CREATE INDEX IF NOT EXISTS vd_group_members_technician ON vd_group_members(technician_id);"
    "CREATE TABLE IF NOT EXISTS vd_group_devices ("
    " group_id INTEGER NOT NULL, device_id TEXT NOT NULL,"
    " PRIMARY KEY (group_id, device_id));"
    "CREATE INDEX IF NOT EXISTS vd_group_devices_device ON vd_group_devices(device_id);"
    "CREATE TABLE IF NOT EXISTS vd_device_technicians ("
    " device_id TEXT NOT NULL, technician_id INTEGER NOT NULL,"
    " PRIMARY KEY (device_id, technician_id));"
    "CREATE INDEX IF NOT EXISTS vd_device_technicians_technician ON vd_device_technicians(technician_id);"
    // Removing a device or group removes every link to it.
    "CREATE TRIGGER IF NOT EXISTS vd_device_removed AFTER DELETE ON vd_devices BEGIN"
    " DELETE FROM vd_group_devices WHERE device_id=OLD.device_id;"
    " DELETE FROM vd_device_technicians WHERE device_id=OLD.device_id; END;"
    "CREATE TRIGGER IF NOT EXISTS vd_group_removed AFTER DELETE ON vd_groups BEGIN"
    " DELETE FROM vd_group_members WHERE group_id=OLD.id;"
    " DELETE FROM vd_group_devices WHERE group_id=OLD.id; END;"
    "CREATE TABLE IF NOT EXISTS vd_audit ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,"
    " target TEXT NOT NULL, detail TEXT NOT NULL, source TEXT NOT NULL);";

// The access rule, shared by CanAccess and AccessibleDevices. ?1 = technician.
constexpr const char* kAccessible =
    " d.device_id IN ("
    "  SELECT a.device_id FROM vd_device_technicians a WHERE a.technician_id=?1"
    "  UNION SELECT gd.device_id FROM vd_group_devices gd"
    "  JOIN vd_group_members gm ON gm.group_id=gd.group_id WHERE gm.technician_id=?1)"
    " AND EXISTS (SELECT 1 FROM vd_technicians t WHERE t.id=?1 AND t.disabled=0)";

size_t Characters(const std::string& text) {
  size_t count = 0;
  for (unsigned char c : text)
    if ((c & 0xC0) != 0x80) ++count;
  return count;
}

bool NoControl(const std::string& text, bool allow_newlines) {
  for (unsigned char c : text) {
    if (allow_newlines && (c == '\n' || c == '\r' || c == '\t')) continue;
    if (c < 0x20 || c == 0x7F) return false;
  }
  return true;
}

template <typename T>
std::vector<T> Unique(const std::vector<T>& items) {
  std::vector<T> out(items);
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}
}  // namespace

const char* LibraryErrorCode(LibraryError error) {
  switch (error) {
    case LibraryError::None: return "ok";
    case LibraryError::InvalidDeviceId: return "invalid_device_id";
    case LibraryError::UnknownDevice: return "unknown_device";
    case LibraryError::AlreadyEnrolled: return "already_enrolled";
    case LibraryError::NotEnrolled: return "not_enrolled";
    case LibraryError::InvalidName: return "invalid_name";
    case LibraryError::InvalidNotes: return "invalid_notes";
    case LibraryError::DuplicateName: return "duplicate_name";
    case LibraryError::NotFound: return "not_found";
    case LibraryError::UnknownTechnician: return "unknown_technician";
    case LibraryError::UnknownGroup: return "unknown_group";
    case LibraryError::TooMany: return "too_many";
    case LibraryError::Database: return "database_error";
  }
  return "unknown";
}

LibraryStore::LibraryStore(const std::string& db_path, WallClock now) : now_(std::move(now)) {
  db_ = OpenDatabase(db_path, kSchema);
}

LibraryStore::~LibraryStore() { sqlite3_close(db_); }

bool LibraryStore::ValidDeviceId(const std::string& id) {
  return id.size() == 9 && id.find_first_not_of("0123456789") == std::string::npos && id[0] != '0';
}

bool LibraryStore::ValidName(const std::string& name) {
  return !name.empty() && Characters(name) <= 100 && name.size() <= 400 && name.front() != ' ' &&
         name.back() != ' ' && NoControl(name, false);
}

bool LibraryStore::ValidNotes(const std::string& notes) {
  return Characters(notes) <= 1000 && notes.size() <= 4000 && NoControl(notes, true);
}

bool LibraryStore::Exec(const char* sql) {
  return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

// ---------------------------------------------------------------- devices

LibraryError LibraryStore::EnrolDevice(const std::string& device_id, const std::string& name,
                                       const std::string& notes, const std::string& enrolled_by) {
  if (!ValidDeviceId(device_id)) return LibraryError::InvalidDeviceId;
  if (!ValidName(name)) return LibraryError::InvalidName;
  if (!ValidNotes(notes)) return LibraryError::InvalidNotes;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  {
    // Only devices that have registered with this server can be enrolled.
    Statement known(db_, "SELECT 1 FROM devices WHERE device_id=?1;");
    if (!known) return LibraryError::Database;
    known.Bind(1, device_id);
    if (known.Step() != SQLITE_ROW) return LibraryError::UnknownDevice;
  }
  Statement stmt(db_,
      "INSERT INTO vd_devices (device_id, name, notes, enrolled_at, enrolled_by)"
      " VALUES (?1, ?2, ?3, ?4, ?5);");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, device_id);
  stmt.Bind(2, name);
  stmt.Bind(3, notes);
  stmt.Bind(4, now_());
  stmt.Bind(5, enrolled_by);
  const int rc = stmt.Step();
  if (rc == SQLITE_CONSTRAINT) return LibraryError::AlreadyEnrolled;
  return rc == SQLITE_DONE ? LibraryError::None : LibraryError::Database;
}

LibraryError LibraryStore::UpdateDevice(const std::string& device_id, const std::string& name,
                                        const std::string& notes) {
  if (!ValidName(name)) return LibraryError::InvalidName;
  if (!ValidNotes(notes)) return LibraryError::InvalidNotes;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "UPDATE vd_devices SET name=?1, notes=?2 WHERE device_id=?3;");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, name);
  stmt.Bind(2, notes);
  stmt.Bind(3, device_id);
  if (stmt.Step() != SQLITE_DONE) return LibraryError::Database;
  return sqlite3_changes(db_) ? LibraryError::None : LibraryError::NotEnrolled;
}

LibraryError LibraryStore::RemoveDevice(const std::string& device_id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "DELETE FROM vd_devices WHERE device_id=?1;");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, device_id);
  if (stmt.Step() != SQLITE_DONE) return LibraryError::Database;
  return sqlite3_changes(db_) ? LibraryError::None : LibraryError::NotEnrolled;
}

std::vector<DeviceRecord> LibraryStore::QueryDevices(const char* where, int64_t technician_id) {
  const std::string sql =
      std::string(
          "SELECT d.device_id, d.name, d.notes, d.enrolled_at, d.enrolled_by,"
          " COALESCE(p.online,0), COALESCE(p.updated_at,0), COALESCE(p.client_version,''),"
          " COALESCE(p.client_platform,'') FROM vd_devices d"
          " LEFT JOIN device_presence p ON p.device_id=d.device_id WHERE ") +
      where + " ORDER BY d.name COLLATE NOCASE, d.device_id LIMIT 5000;";
  std::vector<DeviceRecord> devices;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, sql.c_str());
  if (!stmt) return devices;
  if (technician_id) stmt.Bind(1, technician_id);
  while (stmt.Step() == SQLITE_ROW) {
    DeviceRecord d;
    d.device_id = stmt.Text(0);
    d.name = stmt.Text(1);
    d.notes = stmt.Text(2);
    d.enrolled_at = stmt.Int(3);
    d.enrolled_by = stmt.Text(4);
    d.online = stmt.Int(5) != 0;
    d.presence_updated_at = stmt.Int(6);
    d.client_version = stmt.Text(7);
    d.client_platform = stmt.Text(8);
    devices.push_back(std::move(d));
  }
  for (auto& device : devices) FillLinks(device);
  return devices;
}

void LibraryStore::FillLinks(DeviceRecord& device) {
  Statement direct(db_,
      "SELECT technician_id FROM vd_device_technicians WHERE device_id=?1 ORDER BY technician_id;");
  if (direct) {
    direct.Bind(1, device.device_id);
    while (direct.Step() == SQLITE_ROW) device.technician_ids.push_back(direct.Int(0));
  }
  Statement groups(db_,
      "SELECT g.id, g.name FROM vd_group_devices gd JOIN vd_groups g ON g.id=gd.group_id"
      " WHERE gd.device_id=?1 ORDER BY g.name COLLATE NOCASE;");
  if (groups) {
    groups.Bind(1, device.device_id);
    while (groups.Step() == SQLITE_ROW) {
      device.group_ids.push_back(groups.Int(0));
      device.group_names.push_back(groups.Text(1));
    }
  }
}

bool LibraryStore::IsEnrolled(const std::string& device_id) {
  if (!ValidDeviceId(device_id)) return false;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "SELECT 1 FROM vd_devices WHERE device_id=?1;");
  if (!stmt) throw std::runtime_error("cannot read the device library");
  stmt.Bind(1, device_id);
  const int result = stmt.Step();
  if (result == SQLITE_ROW) return true;
  if (result == SQLITE_DONE) return false;
  throw std::runtime_error("cannot read the device library");
}

std::optional<DeviceRecord> LibraryStore::FindDevice(const std::string& device_id) {
  if (!ValidDeviceId(device_id)) return std::nullopt;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "SELECT 1 FROM vd_devices WHERE device_id=?1;");
  if (!stmt) return std::nullopt;
  stmt.Bind(1, device_id);
  if (stmt.Step() != SQLITE_ROW) return std::nullopt;
  // device_id is checked to be 9 digits above, so it is safe inside the text.
  const std::string where = "d.device_id='" + device_id + "'";
  auto devices = QueryDevices(where.c_str(), 0);
  if (devices.empty()) return std::nullopt;
  return devices.front();
}

std::vector<DeviceRecord> LibraryStore::ListDevices() { return QueryDevices("1", 0); }

bool LibraryStore::TechniciansExist(const std::vector<int64_t>& ids) {
  for (auto id : ids) {
    Statement stmt(db_, "SELECT 1 FROM vd_technicians WHERE id=?1;");
    if (!stmt) return false;
    stmt.Bind(1, id);
    if (stmt.Step() != SQLITE_ROW) return false;
  }
  return true;
}

bool LibraryStore::GroupsExist(const std::vector<int64_t>& ids) {
  for (auto id : ids) {
    Statement stmt(db_, "SELECT 1 FROM vd_groups WHERE id=?1;");
    if (!stmt) return false;
    stmt.Bind(1, id);
    if (stmt.Step() != SQLITE_ROW) return false;
  }
  return true;
}

LibraryError LibraryStore::SetDeviceAccess(const std::string& device_id,
                                           const std::vector<int64_t>& technician_ids,
                                           const std::vector<int64_t>& group_ids) {
  const auto technicians = Unique(technician_ids);
  const auto groups = Unique(group_ids);
  if (technicians.size() > kMaxListSize || groups.size() > kMaxListSize) return LibraryError::TooMany;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  {
    Statement stmt(db_, "SELECT 1 FROM vd_devices WHERE device_id=?1;");
    if (!stmt) return LibraryError::Database;
    stmt.Bind(1, device_id);
    if (stmt.Step() != SQLITE_ROW) return LibraryError::NotEnrolled;
  }
  if (!TechniciansExist(technicians)) return LibraryError::UnknownTechnician;
  if (!GroupsExist(groups)) return LibraryError::UnknownGroup;
  if (!Exec("BEGIN IMMEDIATE;")) return LibraryError::Database;
  bool ok = true;
  {
    Statement a(db_, "DELETE FROM vd_device_technicians WHERE device_id=?1;");
    Statement b(db_, "DELETE FROM vd_group_devices WHERE device_id=?1;");
    ok = static_cast<bool>(a) && static_cast<bool>(b);
    if (ok) {
      a.Bind(1, device_id);
      b.Bind(1, device_id);
      ok = a.Step() == SQLITE_DONE && b.Step() == SQLITE_DONE;
    }
  }
  for (auto id : technicians) {
    if (!ok) break;
    Statement stmt(db_, "INSERT INTO vd_device_technicians (device_id, technician_id) VALUES (?1, ?2);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, device_id);
      stmt.Bind(2, id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  for (auto id : groups) {
    if (!ok) break;
    Statement stmt(db_, "INSERT INTO vd_group_devices (group_id, device_id) VALUES (?1, ?2);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, id);
      stmt.Bind(2, device_id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  if (!ok) {
    Exec("ROLLBACK;");
    return LibraryError::Database;
  }
  return Exec("COMMIT;") ? LibraryError::None : (Exec("ROLLBACK;"), LibraryError::Database);
}

// ---------------------------------------------------------------- groups

LibraryError LibraryStore::CreateGroup(const std::string& name, const std::string& description,
                                       int64_t* id) {
  if (!ValidName(name)) return LibraryError::InvalidName;
  if (!ValidNotes(description)) return LibraryError::InvalidNotes;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "INSERT INTO vd_groups (name, description, created_at) VALUES (?1, ?2, ?3);");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, name);
  stmt.Bind(2, description);
  stmt.Bind(3, now_());
  const int rc = stmt.Step();
  if (rc == SQLITE_CONSTRAINT) return LibraryError::DuplicateName;
  if (rc != SQLITE_DONE) return LibraryError::Database;
  if (id) *id = sqlite3_last_insert_rowid(db_);
  return LibraryError::None;
}

LibraryError LibraryStore::UpdateGroup(int64_t id, const std::string& name,
                                       const std::string& description) {
  if (!ValidName(name)) return LibraryError::InvalidName;
  if (!ValidNotes(description)) return LibraryError::InvalidNotes;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "UPDATE vd_groups SET name=?1, description=?2 WHERE id=?3;");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, name);
  stmt.Bind(2, description);
  stmt.Bind(3, id);
  const int rc = stmt.Step();
  if (rc == SQLITE_CONSTRAINT) return LibraryError::DuplicateName;
  if (rc != SQLITE_DONE) return LibraryError::Database;
  return sqlite3_changes(db_) ? LibraryError::None : LibraryError::NotFound;
}

LibraryError LibraryStore::DeleteGroup(int64_t id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "DELETE FROM vd_groups WHERE id=?1;");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, id);
  if (stmt.Step() != SQLITE_DONE) return LibraryError::Database;
  return sqlite3_changes(db_) ? LibraryError::None : LibraryError::NotFound;
}

std::vector<Group> LibraryStore::ListGroups() {
  std::vector<Group> groups;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT id, name, description, created_at FROM vd_groups ORDER BY name COLLATE NOCASE;");
  if (!stmt) return groups;
  while (stmt.Step() == SQLITE_ROW)
    groups.push_back({stmt.Int(0), stmt.Text(1), stmt.Text(2), stmt.Int(3), {}, {}});
  for (auto& group : groups) {
    Statement members(db_,
        "SELECT technician_id FROM vd_group_members WHERE group_id=?1 ORDER BY technician_id;");
    if (members) {
      members.Bind(1, group.id);
      while (members.Step() == SQLITE_ROW) group.technician_ids.push_back(members.Int(0));
    }
    Statement devices(db_,
        "SELECT device_id FROM vd_group_devices WHERE group_id=?1 ORDER BY device_id;");
    if (devices) {
      devices.Bind(1, group.id);
      while (devices.Step() == SQLITE_ROW) group.device_ids.push_back(devices.Text(0));
    }
  }
  return groups;
}

std::optional<Group> LibraryStore::FindGroup(int64_t id) {
  for (auto& group : ListGroups())
    if (group.id == id) return group;
  return std::nullopt;
}

LibraryError LibraryStore::SetGroupMembers(int64_t group_id, const std::vector<int64_t>& technician_ids) {
  const auto technicians = Unique(technician_ids);
  if (technicians.size() > kMaxListSize) return LibraryError::TooMany;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!GroupsExist({group_id})) return LibraryError::NotFound;
  if (!TechniciansExist(technicians)) return LibraryError::UnknownTechnician;
  if (!Exec("BEGIN IMMEDIATE;")) return LibraryError::Database;
  bool ok;
  {
    Statement clear(db_, "DELETE FROM vd_group_members WHERE group_id=?1;");
    ok = static_cast<bool>(clear);
    if (ok) {
      clear.Bind(1, group_id);
      ok = clear.Step() == SQLITE_DONE;
    }
  }
  for (auto id : technicians) {
    if (!ok) break;
    Statement stmt(db_, "INSERT INTO vd_group_members (group_id, technician_id) VALUES (?1, ?2);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, group_id);
      stmt.Bind(2, id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  if (!ok) {
    Exec("ROLLBACK;");
    return LibraryError::Database;
  }
  return Exec("COMMIT;") ? LibraryError::None : (Exec("ROLLBACK;"), LibraryError::Database);
}

LibraryError LibraryStore::AddDeviceToGroup(int64_t group_id, const std::string& device_id) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!GroupsExist({group_id})) return LibraryError::UnknownGroup;
  Statement stmt(db_,
      "INSERT OR IGNORE INTO vd_group_devices (group_id, device_id)"
      " SELECT ?1, device_id FROM vd_devices WHERE device_id=?2;");
  if (!stmt) return LibraryError::Database;
  stmt.Bind(1, group_id);
  stmt.Bind(2, device_id);
  return stmt.Step() == SQLITE_DONE ? LibraryError::None : LibraryError::Database;
}

LibraryError LibraryStore::SetGroupDevices(int64_t group_id, const std::vector<std::string>& device_ids) {
  const auto devices = Unique(device_ids);
  if (devices.size() > kMaxListSize) return LibraryError::TooMany;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!GroupsExist({group_id})) return LibraryError::NotFound;
  for (const auto& id : devices) {
    Statement stmt(db_, "SELECT 1 FROM vd_devices WHERE device_id=?1;");
    if (!stmt) return LibraryError::Database;
    stmt.Bind(1, id);
    if (stmt.Step() != SQLITE_ROW) return LibraryError::NotEnrolled;
  }
  if (!Exec("BEGIN IMMEDIATE;")) return LibraryError::Database;
  bool ok;
  {
    Statement clear(db_, "DELETE FROM vd_group_devices WHERE group_id=?1;");
    ok = static_cast<bool>(clear);
    if (ok) {
      clear.Bind(1, group_id);
      ok = clear.Step() == SQLITE_DONE;
    }
  }
  for (const auto& id : devices) {
    if (!ok) break;
    Statement stmt(db_, "INSERT INTO vd_group_devices (group_id, device_id) VALUES (?1, ?2);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, group_id);
      stmt.Bind(2, id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  if (!ok) {
    Exec("ROLLBACK;");
    return LibraryError::Database;
  }
  return Exec("COMMIT;") ? LibraryError::None : (Exec("ROLLBACK;"), LibraryError::Database);
}

LibraryError LibraryStore::SetTechnicianGroups(int64_t technician_id, const std::vector<int64_t>& group_ids) {
  const auto groups = Unique(group_ids);
  if (groups.size() > kMaxListSize) return LibraryError::TooMany;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!TechniciansExist({technician_id})) return LibraryError::UnknownTechnician;
  if (!GroupsExist(groups)) return LibraryError::UnknownGroup;
  if (!Exec("BEGIN IMMEDIATE;")) return LibraryError::Database;
  bool ok;
  {
    Statement clear(db_, "DELETE FROM vd_group_members WHERE technician_id=?1;");
    ok = static_cast<bool>(clear);
    if (ok) {
      clear.Bind(1, technician_id);
      ok = clear.Step() == SQLITE_DONE;
    }
  }
  for (auto id : groups) {
    if (!ok) break;
    Statement stmt(db_, "INSERT INTO vd_group_members (group_id, technician_id) VALUES (?1, ?2);");
    ok = static_cast<bool>(stmt);
    if (ok) {
      stmt.Bind(1, id);
      stmt.Bind(2, technician_id);
      ok = stmt.Step() == SQLITE_DONE;
    }
  }
  if (!ok) {
    Exec("ROLLBACK;");
    return LibraryError::Database;
  }
  return Exec("COMMIT;") ? LibraryError::None : (Exec("ROLLBACK;"), LibraryError::Database);
}

std::vector<int64_t> LibraryStore::GroupsOfTechnician(int64_t technician_id) {
  std::vector<int64_t> groups;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, "SELECT group_id FROM vd_group_members WHERE technician_id=?1 ORDER BY group_id;");
  if (!stmt) return groups;
  stmt.Bind(1, technician_id);
  while (stmt.Step() == SQLITE_ROW) groups.push_back(stmt.Int(0));
  return groups;
}

std::vector<DeviceRecord> LibraryStore::OnlineUnenrolled(size_t limit) {
  std::vector<DeviceRecord> devices;
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT p.device_id, p.updated_at, COALESCE(p.client_version,''),"
      " COALESCE(p.client_platform,'') FROM device_presence p"
      " JOIN devices r ON r.device_id=p.device_id"
      " WHERE p.online=1 AND p.device_id NOT IN (SELECT device_id FROM vd_devices)"
      " ORDER BY p.updated_at DESC LIMIT ?1;");
  if (!stmt) return devices;
  stmt.Bind(1, static_cast<int64_t>(std::min<size_t>(limit, 1000)));
  while (stmt.Step() == SQLITE_ROW) {
    DeviceRecord d;
    d.device_id = stmt.Text(0);
    if (!ValidDeviceId(d.device_id)) continue;  // skip browser and command-line controllers
    d.online = true;
    d.presence_updated_at = stmt.Int(1);
    d.client_version = stmt.Text(2);
    d.client_platform = stmt.Text(3);
    devices.push_back(std::move(d));
  }
  return devices;
}

// ---------------------------------------------------------------- access

bool LibraryStore::CanAccess(int64_t technician_id, const std::string& device_id) {
  if (!ValidDeviceId(device_id)) return false;
  const std::string sql = std::string("SELECT 1 FROM vd_devices d WHERE d.device_id=?2 AND") + kAccessible + ";";
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_, sql.c_str());
  if (!stmt) return false;  // any doubt means no access
  stmt.Bind(1, technician_id);
  stmt.Bind(2, device_id);
  return stmt.Step() == SQLITE_ROW;
}

std::vector<DeviceRecord> LibraryStore::AccessibleDevices(int64_t technician_id) {
  if (technician_id <= 0) return {};
  return QueryDevices(kAccessible, technician_id);
}

// ---------------------------------------------------------------- audit

void LibraryStore::Audit(const std::string& actor, const std::string& action,
                         const std::string& target, const std::string& detail,
                         const std::string& source) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "INSERT INTO vd_audit (at, actor, action, target, detail, source) VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
  if (!stmt) return;
  stmt.Bind(1, now_());
  stmt.Bind(2, actor.substr(0, 64));
  stmt.Bind(3, action.substr(0, 64));
  stmt.Bind(4, target.substr(0, 200));
  stmt.Bind(5, detail.substr(0, 2000));
  stmt.Bind(6, source.substr(0, 64));
  if (stmt.Step() != SQLITE_DONE) LOG_ERROR("VendiDesk: could not write the admin audit entry");
  LOG_INFO("VendiDesk admin: [{}] {} {} from {}", actor, action, target, source);
}

std::vector<AuditEntry> LibraryStore::ListAudit(size_t limit, int64_t before_id) {
  std::vector<AuditEntry> entries;
  limit = std::min<size_t>(std::max<size_t>(limit, 1), 500);
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  Statement stmt(db_,
      "SELECT id, at, actor, action, target, detail, source FROM vd_audit"
      " WHERE (?1=0 OR id<?1) ORDER BY id DESC LIMIT ?2;");
  if (!stmt) return entries;
  stmt.Bind(1, before_id);
  stmt.Bind(2, static_cast<int64_t>(limit));
  while (stmt.Step() == SQLITE_ROW)
    entries.push_back({stmt.Int(0), stmt.Int(1), stmt.Text(2), stmt.Text(3), stmt.Text(4),
                       stmt.Text(5), stmt.Text(6)});
  return entries;
}

}  // namespace vendidesk
