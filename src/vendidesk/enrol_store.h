/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Enrolment codes (Phase 4, step 7).
 *
 * An admin creates a code such as "K7Q2-M9XD-4HTR" with a label, an expiry
 * (1-90 days), a number of uses (1-1000) and optionally a group. The silent
 * installer hands it to the VendiDesk app, which sends it once to the server
 * after signing in. The server then puts that PC into the device library
 * (and the group) by itself.
 *
 * Codes have 60 random bits, are shown to the admin once, and are stored only
 * as their SHA-256 digest. Each use is counted with a conditional update, so
 * two PCs racing for the last use cannot both get it.
 */

#ifndef VENDIDESK_ENROL_STORE_H_
#define VENDIDESK_ENROL_STORE_H_

#include <sqlite3.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace vendidesk {

struct EnrolCode {
  int64_t id = 0;
  std::string label, created_by;
  int64_t created_at = 0, expires_at = 0, revoked_at = 0;
  int64_t max_uses = 0, uses = 0;
  int64_t group_id = 0;  // 0: no group
};

enum class RedeemResult { Taken, Unknown, Expired, Revoked, UsedUp, Database };
const char* RedeemResultCode(RedeemResult result);

class EnrolStore {
 public:
  using WallClock = std::function<int64_t()>;
  static constexpr int64_t kMaxDays = 90;
  static constexpr int64_t kMaxUses = 1000;
  static constexpr size_t kMaxCodes = 500;  // live (not expired, not revoked) codes

  EnrolStore(const std::string& db_path, WallClock now);
  ~EnrolStore();
  EnrolStore(const EnrolStore&) = delete;
  EnrolStore& operator=(const EnrolStore&) = delete;

  // "k7q2 m9xd-4htr" -> "K7Q2M9XD4HTR"; empty if not a possible code.
  static std::string Normalize(const std::string& text);
  // "K7Q2M9XD4HTR" -> "K7Q2-M9XD-4HTR"
  static std::string Display(const std::string& code);

  // Returns the new code (to show once) or nothing. `error` gets a reason.
  std::optional<std::string> Create(const std::string& label, int64_t days, int64_t max_uses,
                                    int64_t group_id, const std::string& created_by,
                                    int64_t* id, std::string* error);
  std::vector<EnrolCode> List();
  bool Revoke(int64_t id);
  // Counts one use of the code. On Taken, `out` has the code's details.
  RedeemResult Redeem(const std::string& code, EnrolCode* out);
  // Gives a use back (the enrolment failed after the code was counted).
  void Unredeem(int64_t id);

 private:
  sqlite3* db_ = nullptr;
  WallClock now_;
  std::recursive_mutex mutex_;
};

}  // namespace vendidesk

#endif  // VENDIDESK_ENROL_STORE_H_
