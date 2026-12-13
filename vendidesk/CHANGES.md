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
