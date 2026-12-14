/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * The device library: which devices are enrolled ("managed"), their names,
 * groups of technicians and devices, and who may reach which device.
 *
 * Access rule (the only one): a technician may reach a managed device if the
 * technician's account is enabled and the device is assigned to them directly
 * or to a group they belong to.
 *
 * Also the admin audit trail: every change made through the admin pages,
 * with the admin's user name.
 *
 * Device presence (online, app version, platform) is read from the upstream
 * table device_presence; registered devices from the upstream table devices.
 * Neither upstream table is ever written here.
 */

#ifndef VENDIDESK_LIBRARY_STORE_H_
#define VENDIDESK_LIBRARY_STORE_H_

#include <sqlite3.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace vendidesk {

enum class LibraryError {
  None,
  InvalidDeviceId,
  UnknownDevice,       // not registered with the server (never connected)
  AlreadyEnrolled,
  NotEnrolled,
  InvalidName,
  InvalidNotes,
  DuplicateName,
  NotFound,
  UnknownTechnician,
  UnknownGroup,
  TooMany,
  Database,
};
const char* LibraryErrorCode(LibraryError error);

struct DeviceRecord {
  std::string device_id;
  std::string name;
  std::string notes;
  int64_t enrolled_at = 0;
  std::string enrolled_by;   // "admin:<user>" (later: "code:<id>")
  bool online = false;
  int64_t presence_updated_at = 0;
  std::string client_version, client_platform;
  std::vector<int64_t> technician_ids;  // direct assignments
  std::vector<int64_t> group_ids;
  std::vector<std::string> group_names;
};

struct Group {
  int64_t id = 0;
  std::string name;
  std::string description;
  int64_t created_at = 0;
  std::vector<int64_t> technician_ids;
  std::vector<std::string> device_ids;
};

struct AuditEntry {
  int64_t id = 0;
  int64_t at = 0;
  std::string actor, action, target, detail, source;
};

class LibraryStore {
 public:
  using WallClock = std::function<int64_t()>;
  static constexpr size_t kMaxListSize = 2000;

  LibraryStore(const std::string& db_path, WallClock now);
  ~LibraryStore();
  LibraryStore(const LibraryStore&) = delete;
  LibraryStore& operator=(const LibraryStore&) = delete;

  static bool ValidDeviceId(const std::string& device_id);
  static bool ValidName(const std::string& name);    // 1-100 characters, no control characters
  static bool ValidNotes(const std::string& notes);  // up to 1000 characters

  // Devices
  LibraryError EnrolDevice(const std::string& device_id, const std::string& name,
                           const std::string& notes, const std::string& enrolled_by);
  LibraryError UpdateDevice(const std::string& device_id, const std::string& name,
                            const std::string& notes);
  // Takes the device out of the library and removes every assignment to it.
  LibraryError RemoveDevice(const std::string& device_id);
  std::optional<DeviceRecord> FindDevice(const std::string& device_id);
  // Throws if the database cannot be read (callers fail closed).
  bool IsEnrolled(const std::string& device_id);
  std::vector<DeviceRecord> ListDevices();
  // Replaces who may reach this device (direct technicians and groups).
  LibraryError SetDeviceAccess(const std::string& device_id,
                               const std::vector<int64_t>& technician_ids,
                               const std::vector<int64_t>& group_ids);

  // Groups
  LibraryError CreateGroup(const std::string& name, const std::string& description,
                           int64_t* id = nullptr);
  LibraryError UpdateGroup(int64_t id, const std::string& name, const std::string& description);
  LibraryError DeleteGroup(int64_t id);
  std::optional<Group> FindGroup(int64_t id);
  std::vector<Group> ListGroups();
  LibraryError SetGroupMembers(int64_t group_id, const std::vector<int64_t>& technician_ids);
  LibraryError SetGroupDevices(int64_t group_id, const std::vector<std::string>& device_ids);
  LibraryError SetTechnicianGroups(int64_t technician_id, const std::vector<int64_t>& group_ids);
  std::vector<int64_t> GroupsOfTechnician(int64_t technician_id);
  // Adds one enrolled device to a group (enrolment codes, step 7).
  LibraryError AddDeviceToGroup(int64_t group_id, const std::string& device_id);

  // Registered devices online now that are not in the library yet (to enrol).
  std::vector<DeviceRecord> OnlineUnenrolled(size_t limit = 200);

  // The access rule
  bool CanAccess(int64_t technician_id, const std::string& device_id);
  std::vector<DeviceRecord> AccessibleDevices(int64_t technician_id);

  // Admin audit trail
  void Audit(const std::string& actor, const std::string& action, const std::string& target,
             const std::string& detail, const std::string& source);
  std::vector<AuditEntry> ListAudit(size_t limit, int64_t before_id = 0);

 private:
  std::vector<DeviceRecord> QueryDevices(const char* where, int64_t technician_id);
  void FillLinks(DeviceRecord& device);
  bool TechniciansExist(const std::vector<int64_t>& ids);
  bool GroupsExist(const std::vector<int64_t>& ids);
  bool Exec(const char* sql);

  sqlite3* db_ = nullptr;
  std::recursive_mutex mutex_;
  WallClock now_;
};

}  // namespace vendidesk

#endif  // VENDIDESK_LIBRARY_STORE_H_
