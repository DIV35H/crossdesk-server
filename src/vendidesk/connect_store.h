/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Connect tickets and the connection log (Phase 4, step 4).
 *
 * A ticket is a one-time pass for one technician to one device. It is random
 * (256 bits), lasts 60 seconds and is stored only as its SHA-256 digest. The
 * log records every ticket issued, every connection made with one, every
 * refused attempt and (where the server sees it) when the session ended.
 *
 * Step 6 adds: how each connection was made ("ticket", "password" or
 * "invite" - the last two are "temporary access"), the account version
 * (auth_epoch) it was made under, and why the server ended a session
 * ("access_removed", "account_disabled", ...).
 */

#ifndef VENDIDESK_CONNECT_STORE_H_
#define VENDIDESK_CONNECT_STORE_H_

#include <sqlite3.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace vendidesk {

struct ConnectTicket {
  int64_t technician_id = 0;
  int64_t auth_epoch = 0;
  std::string device_id;
  int64_t created_at = 0, expires_at = 0, used_at = 0;
  int64_t log_id = 0;
};

// What happened when a ticket was presented.
enum class TakeResult { Taken, Unknown, AlreadyUsed };

struct ConnectionEntry {
  int64_t id = 0, at = 0;
  int64_t technician_id = 0;  // 0: no technician (for example a password attempt)
  std::string username, device_id, device_name, source, client_id;
  std::string outcome;  // "allowed", "connected", "refused"
  std::string reason;
  int64_t connected_at = 0, ended_at = 0;
  std::string method;      // "ticket", "password", "invite"
  std::string end_reason;  // set when the server ended the session
};

// A session the log says is still running.
struct OpenSession {
  int64_t log_id = 0, technician_id = 0, auth_epoch = 0;
  std::string device_id, client_id, method;
};

// Filters for the connection log page. Empty / zero means "any".
struct LogFilter {
  std::string username;  // exact technician user name
  std::string device;    // exact device ID
  std::string outcome;   // "allowed", "connected", "refused"
  int64_t from = 0, to = 0;  // unix seconds, inclusive / exclusive
};

class ConnectStore {
 public:
  using WallClock = std::function<int64_t()>;
  static constexpr int64_t kTicketSeconds = 60;
  static constexpr size_t kMaxOpenTicketsPerTechnician = 10;
  static constexpr int64_t kLogRetentionSeconds = 365LL * 24 * 3600;  // approved: 1 year

  ConnectStore(const std::string& db_path, WallClock now);
  ~ConnectStore();
  ConnectStore(const ConnectStore&) = delete;
  ConnectStore& operator=(const ConnectStore&) = delete;

  static bool ValidTicketFormat(const std::string& ticket);  // 64 lowercase hex

  // Writes the "allowed" log entry and stores a new ticket. Returns the ticket
  // (to hand to the browser once) or nothing if refused or on error.
  std::optional<std::string> Issue(int64_t technician_id, int64_t auth_epoch,
                                   const std::string& username, const std::string& device_id,
                                   const std::string& device_name, const std::string& source,
                                   std::string* refusal);

  // Marks the ticket used (once only) and returns its record.
  TakeResult Take(const std::string& ticket, const std::string& client_id, ConnectTicket* out);

  // Connection log.
  int64_t LogRefused(int64_t technician_id, const std::string& username,
                     const std::string& device_id, const std::string& source,
                     const std::string& client_id, const std::string& reason);
  void MarkRefused(int64_t log_id, const std::string& client_id, const std::string& source,
                   const std::string& reason);
  void MarkConnected(int64_t log_id, const std::string& client_id, const std::string& source);
  void MarkEnded(const std::string& device_id, const std::string& client_id);
  std::vector<ConnectionEntry> List(size_t limit, int64_t before_id = 0,
                                    const LogFilter& filter = {});

  // Temporary access: writes an "allowed / checking password" entry before
  // the device password is checked; MarkConnected or MarkRefused follow.
  int64_t BeginAttempt(int64_t technician_id, int64_t auth_epoch, const std::string& username,
                       const std::string& device_id, const std::string& source,
                       const std::string& client_id, const std::string& method);
  // Refusals with `reason` for this technician since `since` (guess limit).
  int64_t CountRefusals(int64_t technician_id, const std::string& reason, int64_t since);
  // Sessions still running according to the log (newest first, bounded).
  std::vector<OpenSession> OpenSessions(size_t limit = 2000);
  // Records that the server ended this session and why. False if it had
  // already ended.
  bool EndSession(int64_t log_id, const std::string& reason);

  // Deletes old tickets (after a day) and log entries (after a year).
  void Prune();

 private:
  sqlite3* db_ = nullptr;
  WallClock now_;
  std::recursive_mutex mutex_;
  int64_t last_prune_ = 0;
};

}  // namespace vendidesk

#endif  // VENDIDESK_CONNECT_STORE_H_
