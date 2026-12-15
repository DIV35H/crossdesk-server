# Changes made by VendiDesk to CrossDesk Server

Based on CrossDesk Server v1.1.52 (commit f3bf658).

## 2026-12-11 – Rebrand (VendiDesk Phase 3)

All branding is defined in, and applied by, `vendidesk/rebrand.py`.

- Admin console: product name, page titles, logo picture, footer, and the
  About page links now point to the VendiDesk source repositories. Added a
  sentence on the About page stating that this is a modified version of
  CrossDesk Server.
- Fallback admin pages, the device-data export file name and the startup log
  line use the VendiDesk name.
- New certificates are issued with the organisation name "VendiDesk" and no
  country/region fields (`docker/generate_certs.sh`). Existing certificates
  are not touched.
- `compose.yaml`: image `vendidesk/vendidesk-server`, containers
  `vendidesk_server` / `vendidesk_coturn`.
- Removed the upstream self-updater hook from `compose.yaml` (the update
  folder setting and its two mounts). The upstream updater installs official
  CrossDesk releases, which would replace this modified server. The `updater/`
  folder is left in place, unused.
- Added `vendidesk/Dockerfile`, which builds the server from this source and
  runs its tests, so the image no longer comes from the upstream Docker Hub
  account.
- Added `vendidesk/NOTICE.md`, this file, and a notice at the top of the READMEs.

Not changed, on purpose: setting names (`CROSSDESK_*`), data and log folders,
certificate file names, the `X-CrossDesk-CSRF` header, and every protocol
message and label. These are internal names that the apps and scripts rely on.

## 2026-12-13 – Technician accounts (VendiDesk Phase 4, step 1)

Design: technician accounts, device library and server-authorised connections
(see the Phase 4 design document). Step 1 adds the account store only; nothing
uses it yet, so the running server behaves exactly as before.

- New folder `src/vendidesk/` for VendiDesk-only server code, so upstream
  files stay untouched where possible.
- `technician_store.{h,cpp}`: technician and admin accounts in a new table
  `vd_technicians` in the existing database. Passwords are stored as Argon2id
  digests (same scheme as device passwords), must be at least 12 characters,
  and must be changed at first sign-in. Wrong guesses are slowed down per
  network address, per address and account, and per account. Disabling an
  account, or changing its password or role, moves an "auth epoch" counter
  that later steps use to end that account's sessions. The last enabled admin
  cannot be disabled or demoted. The old single admin from the settings file
  can become the first admin account (it must change its password).
- `tests/vendidesk_technician_store_test.cpp`, built and run by
  `vendidesk/Dockerfile` with the upstream tests.

## 2026-12-13 – Technician portal sign-in (VendiDesk Phase 4, step 2)

- `src/vendidesk/portal.{h,cpp}`: the portal's JSON API under `/api/portal/`
  (sign in, change password, set up and enter two-step codes, session,
  check, sign out). Every POST must be JSON and, after sign-in, carry the
  session's anti-forgery token in `X-VendiDesk-CSRF`.
- `src/vendidesk/session_store.{h,cpp}`: sign-in sessions in a new table
  `vd_sessions`. The browser holds a random 256-bit token in an HttpOnly,
  Secure, SameSite=Strict cookie (`vd_portal`); the database holds only its
  SHA-256 digest. A new token is issued at every stage. Sessions end after
  8 hours without activity and always after 24 hours; unfinished sign-ins
  after 10 minutes. Disabling an account, or changing its password, role or
  two-step setup, ends its sessions at once.
- `src/vendidesk/totp.{h,cpp}`: two-step sign-in codes (RFC 6238, the codes
  shown by authenticator apps). Required for every account. Each code works
  once; wrong codes are limited like passwords.
- `src/vendidesk/server_hooks.{h,cpp}`: everything above behind one object.
  `signal_server.{h,cpp}` gain a few marked lines that pass `/api/portal/`
  requests to it on its own worker thread. On start the server creates the
  first admin account from `ADMIN_USERNAME`/`ADMIN_PASSWORD` if none exists.
- New setting `VENDIDESK_TRUSTED_PROXIES` (`compose.yaml`, `.env.example`):
  only requests from these addresses may state the visitor's address in
  `X-VendiDesk-Client-IP`, so lock-outs work per visitor behind nginx.
- `tests/vendidesk_portal_test.cpp`: the whole sign-in journey, session
  limits, and the RFC 6238 published test values.
- `src/vendidesk/admin_cli.cpp` -> `/crossdesk-server/vendidesk-admin` in the
  image: emergency account tool run with `docker exec` (list, create,
  reset-password, reset-2fa, disable, enable). Passwords are read from
  standard input, never from the command line.

## 2026-12-14 – Device library and admin pages (VendiDesk Phase 4, step 3)

- `src/vendidesk/library_store.{h,cpp}`: the device library in new tables
  (`vd_devices`, `vd_groups`, `vd_group_members`, `vd_group_devices`,
  `vd_device_technicians`) and the admin history (`vd_audit`). Only devices
  that have registered with this server can be enrolled. The access rule: an
  enabled technician may reach an enrolled device assigned to them directly
  or to one of their groups. Online status, platform and version are read
  from the upstream `device_presence` table (read only).
- `src/vendidesk/portal_admin.cpp` and `portal.{h,cpp}`: `/api/portal/devices`
  (a technician's own devices) and the admin API under
  `/api/portal/admin/` (accounts, groups, devices, history), for admin
  accounts only; the role is checked on every request. Admins cannot disable
  or demote their own account. Every change is recorded with the admin's
  user name and address. `/api/portal/check-admin` lets nginx admit only
  admins to the admin pages and the original server console.
- `tests/vendidesk_library_test.cpp`: the access rule (direct, via group,
  removed, disabled, deleted group, removed device) and the admin API.

## 2026-12-14 – Connect tickets, managed devices, connection log (VendiDesk Phase 4, step 4)

- `src/vendidesk/connect_store.{h,cpp}`: one-time connect tickets
  (`vd_connect_tickets`; 256-bit, 60 seconds, one device, stored as SHA-256)
  and the connection log (`vd_connection_log`, kept 1 year).
- `POST /api/portal/connect` issues a ticket after checking the technician's
  sign-in and assignment at that moment (at most 10 unused per technician);
  `GET /api/portal/admin/connections` lists the log for admins.
- `src/signal_negotiation.{h,cpp}` (upstream file, edits marked "VendiDesk"):
  `join_transmission` accepts `<device>@ticket:<ticket>`. The ticket is used
  up at admission and only if the WebSocket connection carries the portal
  sign-in of the same technician, still valid, still assigned. For devices in
  the library the fixed password and invite codes are refused (also for the
  member-list query). `VENDIDESK_REQUIRE_TICKET=1` refuses them for every
  device. Without the VendiDesk policy, tickets are refused.
- `src/signal_server.{h,cpp}` (upstream files, edits marked): remembers each
  WebSocket's Cookie header and visitor address at open; passes them to the
  join; records session ends in the connection log.
- `tests/vendidesk_connect_test.cpp`: drives the real join code.

## 2026-12-14 – Removing access, temporary access, visitor address (VendiDesk Phase 4, step 6)

- **Ending sessions when access is removed.** Every 3 seconds the server
  checks the sessions the connection log says are open
  (`ServerHooks::AccessSweep`, on VendiDesk's own worker) and ends those no
  longer allowed: account disabled, account changed (password, role or
  two-step reset), device unassigned, device taken out of the library, or a
  device put into the library during an anonymous password session.
  `SignalNegotiation::EndGuestSession` (upstream file, addition marked) tells
  both the technician's side and the device to stop, takes the guest out of
  the device's session and cancels its resume pass
  (`SessionRecovery::Revoke`, addition marked). The log records when and why
  (`end_reason`).
- **Temporary access.** For devices that are not in the library, a device
  password or the app's temporary code is checked as before, but now every
  attempt is logged (with the technician's name if the connection carries
  their portal sign-in), at most 10 wrong passwords per technician per 15
  minutes, and with `VENDIDESK_REQUIRE_TICKET=1` only signed-in technicians
  may use it (`ServerHooks::BeginPassword`). Library devices still refuse
  passwords and codes.
- **Visitor address.** Once a WebSocket is open, the server's password
  lock-outs and per-address limits use the visitor's real address passed by
  our own nginx (only trusted from `VENDIDESK_TRUSTED_PROXIES`), not nginx's
  address, which every visitor through the tunnel shares
  (`signal_server.cpp`, marked).
- `vd_connection_log` gains `method`, `auth_epoch` and `end_reason` (added to
  existing databases automatically).
- Deployment: relay passes (`COTURN_CREDENTIAL_TTL_SECONDS`) are now 600
  seconds. Tested: coturn keeps an existing relay alive after its pass
  expires, and refuses a new relay with an expired pass.
- `tests/vendidesk_revoke_test.cpp`.

## 2026-12-14 – Enrolment codes, connection log filters (VendiDesk Phase 4, step 7)

- `src/vendidesk/enrol_store.{h,cpp}`: enrolment codes (`vd_enrol_codes`):
  12 characters (60 random bits), shown once, stored as SHA-256; label,
  1–90 days, 1–1000 uses, optional group; revocable. Uses are counted with a
  conditional update.
- New WebSocket message `vendidesk_enrol` {code, host_name, platform}: a
  device signed in to the server enrols itself (only its own ID), named after
  the computer, into the code's group. At most 5 wrong codes per device per
  15 minutes. After sign-in the server also tells every device whether it is
  in the library (`vendidesk_device` {managed}); older apps ignore both.
- Admin API: `GET /api/portal/admin/enrol-codes`,
  `POST /api/portal/admin/enrol-codes/{create,revoke}`;
  `GET /api/portal/admin/connections` takes filters (technician, device,
  outcome, from, to, page size).
- `tests/vendidesk_enrol_test.cpp`.

## 2026-12-15 – Library devices accept their password (owner's decision)

- `src/vendidesk/server_hooks.{h,cpp}`: devices in the library now accept
  their fixed password and the app's temporary code, like any other device
  (still logged; still refused for everyone not signed in when
  `VENDIDESK_REQUIRE_TICKET=1`). Removing a technician's assignment, or the
  device from the library, now ends only connect-ticket sessions; disabling
  or changing an account still ends all of that technician's sessions.
  Putting a device into the library no longer ends password sessions.
- `tests/vendidesk_connect_test.cpp`, `tests/vendidesk_revoke_test.cpp`:
  updated for the new rule.

## 2026-12-15 – Ready to move to a cloud server

- New `vendidesk/vps/`: `README.md` (step-by-step move guide),
  `make-move-bundle.sh` (packs settings and an online, integrity-checked copy
  of the database), `vps.env.example` (the values to fill in; no secrets) and
  `setup-vps.sh` (Ubuntu 24.04: Docker, ufw firewall, fail2ban, automatic
  security updates, restores settings with the new addresses and relay name,
  restores the database, builds and starts the server and relay, deploys the
  website bound to 127.0.0.1 for a Cloudflare tunnel on the same server).
- Tested on the test VM: bundle made while the server ran; restored into a
  throwaway in-memory server, which started, made new certificates for its
  address and had the same accounts as the live server.
