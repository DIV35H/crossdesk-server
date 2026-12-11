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
