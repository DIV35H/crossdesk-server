/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * Small helpers shared by the VendiDesk stores: a prepared statement that
 * always uses bound parameters (never text pasted into SQL), and opening the
 * server database with the same settings the upstream stores use.
 */

#ifndef VENDIDESK_SQLITE_UTIL_H_
#define VENDIDESK_SQLITE_UTIL_H_

#include <sqlite3.h>

#include <cstdint>
#include <stdexcept>
#include <string>

#include "log.h"

namespace vendidesk {

class Statement {
 public:
  Statement(sqlite3* db, const char* sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
      LOG_ERROR("VendiDesk: cannot prepare statement: {}", sqlite3_errmsg(db));
      stmt_ = nullptr;
    }
  }
  ~Statement() { sqlite3_finalize(stmt_); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;
  explicit operator bool() const { return stmt_ != nullptr; }
  sqlite3_stmt* get() const { return stmt_; }
  void Bind(int index, int64_t value) { sqlite3_bind_int64(stmt_, index, value); }
  void Bind(int index, const std::string& value) {
    sqlite3_bind_text(stmt_, index, value.data(), static_cast<int>(value.size()),
                      SQLITE_TRANSIENT);
  }
  int Step() { return sqlite3_step(stmt_); }
  int64_t Int(int column) const { return sqlite3_column_int64(stmt_, column); }
  std::string Text(int column) const {
    const auto* text = sqlite3_column_text(stmt_, column);
    return text ? reinterpret_cast<const char*>(text) : "";
  }

 private:
  sqlite3_stmt* stmt_ = nullptr;
};

// Opens (creating if needed) the database and runs `schema`. Throws on failure.
inline sqlite3* OpenDatabase(const std::string& path, const std::string& schema) {
  sqlite3* db = nullptr;
  const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
  if (sqlite3_open_v2(path.c_str(), &db, flags, nullptr) != SQLITE_OK) {
    const std::string error = db ? sqlite3_errmsg(db) : "out of memory";
    sqlite3_close(db);
    throw std::runtime_error("Cannot open VendiDesk database: " + error);
  }
  sqlite3_busy_timeout(db, 5000);
  char* error = nullptr;
  const std::string setup = "PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;" + schema;
  if (sqlite3_exec(db, setup.c_str(), nullptr, nullptr, &error) != SQLITE_OK) {
    const std::string message = error ? error : "unknown error";
    sqlite3_free(error);
    sqlite3_close(db);
    throw std::runtime_error("Cannot create VendiDesk tables: " + message);
  }
  return db;
}

// Adds a column to an existing table if an older version created the table
// without it. `table`, `column` and `declaration` are fixed text from our own
// code, never user input. Throws on failure.
inline void EnsureColumn(sqlite3* db, const std::string& table, const std::string& column,
                         const std::string& declaration) {
  {
    Statement info(db, ("PRAGMA table_info(" + table + ");").c_str());
    if (!info) throw std::runtime_error("Cannot read VendiDesk table " + table);
    while (info.Step() == SQLITE_ROW)
      if (info.Text(1) == column) return;
  }
  const std::string sql = "ALTER TABLE " + table + " ADD COLUMN " + column + " " + declaration + ";";
  if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error("Cannot add column " + column + " to VendiDesk table " + table);
}

}  // namespace vendidesk

#endif  // VENDIDESK_SQLITE_UTIL_H_
