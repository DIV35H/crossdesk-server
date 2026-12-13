/*
 * VendiDesk addition (not part of upstream CrossDesk Server).
 * Licensed under the LGPL-3.0, like the rest of this server.
 *
 * vendidesk-admin: emergency account tool for whoever runs the server, for
 * example when the only admin has lost their phone. Run inside the server
 * container:
 *
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin list
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin create <user> "<Display name>" [technician|admin]
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin reset-password <user>
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin reset-2fa <user>
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin disable <user>
 *   docker exec -it vendidesk_server /crossdesk-server/vendidesk-admin enable <user>
 *
 * Passwords are read from standard input (one line), never from the command
 * line, so they do not end up in shell history or process lists. New and
 * reset passwords are temporary: the person must choose their own at sign-in.
 */

#include <termios.h>
#include <unistd.h>

#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>

#include "technician_store.h"

using namespace vendidesk;

namespace {
const char* kDefaultDb = "/var/lib/crossdesk/db/crossdesk-server.db";

int Usage() {
  std::cerr << "Usage: vendidesk-admin list\n"
               "       vendidesk-admin create <user> <display name> [technician|admin]\n"
               "       vendidesk-admin reset-password <user>\n"
               "       vendidesk-admin reset-2fa <user>\n"
               "       vendidesk-admin disable <user>\n"
               "       vendidesk-admin enable <user>\n"
               "Database: $VENDIDESK_DB or " << kDefaultDb << "\n";
  return 2;
}

std::string ReadPassword(const char* prompt) {
  const bool tty = isatty(STDIN_FILENO);
  termios saved{};
  if (tty) {
    std::cerr << prompt << std::flush;
    tcgetattr(STDIN_FILENO, &saved);
    termios quiet = saved;
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
  }
  std::string line;
  std::getline(std::cin, line);
  if (tty) {
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    std::cerr << "\n";
  }
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
}

std::string Date(int64_t when) {
  if (when <= 0) return "never";
  std::time_t t = static_cast<std::time_t>(when);
  char text[32];
  std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M UTC", std::gmtime(&t));
  return text;
}

int Report(StoreError error, const std::string& done) {
  if (error == StoreError::None) {
    std::cout << done << "\n";
    return 0;
  }
  std::cerr << "Failed: " << StoreErrorCode(error) << "\n";
  return 1;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return Usage();
  const std::string command = argv[1];
  const char* env_db = std::getenv("VENDIDESK_DB");
  try {
    TechnicianStore store(env_db && *env_db ? env_db : kDefaultDb);

    if (command == "list" && argc == 2) {
      for (const auto& t : store.List()) {
        std::cout << t.username << "  (" << t.display_name << ")  "
                  << (t.role == Role::Admin ? "admin" : "technician")
                  << (t.disabled ? "  DISABLED" : "")
                  << (t.totp_enabled ? "  two-step: on" : "  two-step: not set up")
                  << (t.must_change_password ? "  must change password" : "")
                  << "  last sign-in: " << Date(t.last_login_at) << "\n";
      }
      return 0;
    }
    if (command == "create" && (argc == 4 || argc == 5)) {
      Role role = Role::Technician;
      if (argc == 5) {
        const std::string r = argv[4];
        if (r == "admin") role = Role::Admin;
        else if (r != "technician") return Usage();
      }
      const auto password = ReadPassword("Temporary password (min. 12 characters): ");
      const auto result = store.Create(argv[2], argv[3], password, role);
      return Report(result.error, "Created. They must choose their own password and set up two-step sign-in at first sign-in.");
    }
    if (argc != 3) return Usage();
    const auto technician = store.FindByUsername(argv[2]);
    if (!technician) {
      std::cerr << "No such account.\n";
      return 1;
    }
    if (command == "reset-password") {
      const auto password = ReadPassword("New temporary password (min. 12 characters): ");
      return Report(store.ResetPassword(technician->id, password),
                    "Password reset. They must choose their own at next sign-in; their sessions have ended.");
    }
    if (command == "reset-2fa")
      return Report(store.ClearTotp(technician->id),
                    "Two-step sign-in reset. They will set it up again at next sign-in; their sessions have ended.");
    if (command == "disable")
      return Report(store.SetDisabled(technician->id, true), "Disabled. Their sessions have ended.");
    if (command == "enable")
      return Report(store.SetDisabled(technician->id, false), "Enabled.");
    return Usage();
  } catch (const std::exception& error) {
    std::cerr << "Error: " << error.what() << "\n";
    return 1;
  }
}
