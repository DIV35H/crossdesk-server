#!/usr/bin/env python3
"""VendiDesk branding for this repository - the one place it is defined.

VendiDesk Server is a modified version of CrossDesk Server (LGPL-3.0).
This script holds the brand values and applies them to the upstream files.
It is safe to run again: after taking new changes from upstream, run

    python3 vendidesk/rebrand.py

and it re-applies the brand, and stops with an error if an upstream line it
expects has changed (so nothing is silently left un-branded).

Deliberately NOT changed (internal names the apps and scripts rely on):
setting names (CROSSDESK_*), folders (/var/lib/crossdesk), certificate file
names (api.crossdesk.cn*), the X-CrossDesk-CSRF header and protocol labels.
"""
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent

# ---- brand values -----------------------------------------------------------
NAME = "VendiDesk"
UPSTREAM = "CrossDesk"
GITHUB_OWNER = "DIV35H"
SERVER_REPO = f"https://github.com/{GITHUB_OWNER}/crossdesk-server"
APP_REPO = f"https://github.com/{GITHUB_OWNER}/crossdesk"
WEB_REPO = f"https://github.com/{GITHUB_OWNER}/crossdesk-web-client"
IMAGE = "vendidesk/vendidesk-server"
LOGO = Path(__file__).resolve().parent / "logo.png"          # 128x128 PNG
MODIFIED_NOTE = (f"{NAME} Server is a modified version of {UPSTREAM} Server and is "
                 f"not affiliated with or endorsed by the {UPSTREAM} project.")
# -----------------------------------------------------------------------------

UP = "https://github.com/kunkundi"
DESC_OLD = f"Device registration, client presence and remote session services for {UPSTREAM}."
DESC_NEW = f"Device registration, client presence and remote session services for {NAME}."

# (file, old text, new text, how many times old must appear upstream)
EDITS = [
    ("src/admin/web/index.html", f"<title>{UPSTREAM} Admin</title>", f"<title>{NAME} Admin</title>", 1),
    ("src/admin/web/index.html", f'<span class="brand-name">{UPSTREAM}</span>', f'<span class="brand-name">{NAME}</span>', 1),
    ("src/admin/web/index.html", f"<span>{UPSTREAM} Server</span>", f"<span>{NAME} Server</span>", 1),
    ("src/admin/web/index.html", f'<h2 id="about-product-title">{UPSTREAM} Server</h2>', f'<h2 id="about-product-title">{NAME} Server</h2>', 1),
    ("src/admin/web/index.html",
     f'<p class="about-description" data-i18n="{DESC_OLD}">{DESC_OLD}</p>',
     f'<p class="about-description" data-i18n="{DESC_NEW}">{DESC_NEW}</p>\n'
     f'              <p class="about-description">{MODIFIED_NOTE}</p>', 1),
    ("src/admin/web/index.html", f"          <span>\n            {UPSTREAM}\n", f"          <span>\n            {NAME}\n", 1),
    ("src/admin/web/index.html", f"{UP}/crossdesk-server", SERVER_REPO, 5),
    ("src/admin/web/index.html", f"{UP}/crossdesk-web-client", WEB_REPO, 1),
    ("src/admin/web/index.html", f'{UP}/crossdesk"', f'{APP_REPO}"', 1),
    ("src/admin/web/admin.js", f"'{DESC_OLD}': '为 {UPSTREAM} 提供", f"'{DESC_NEW}': '为 {NAME} 提供", 1),
    ("src/admin/web/admin.js", "document.title = `${t(title)} · " + UPSTREAM + "`;", "document.title = `${t(title)} · " + NAME + "`;", 1),
    ("src/admin/web/admin.js", "link.download = `crossdesk-device-", "link.download = `vendidesk-device-", 1),
    ("src/admin/admin_device_data.cpp", 'filename=\\"crossdesk-device-', 'filename=\\"vendidesk-device-', 1),
    ("src/admin/admin_controller.cpp", f'<title>{UPSTREAM} "', f'<title>{NAME} "', 2),
    ("src/admin/admin_controller.cpp", f"<h1>{UPSTREAM} Admin</h1>", f"<h1>{NAME} Admin</h1>", 2),
    ("src/signal_server.cpp", f'"Starting {UPSTREAM} Signaling Server', f'"Starting {NAME} Signaling Server', 1),
    ("docker/generate_certs.sh", f"/C=CN/ST=Zhejiang/L=Hangzhou/O={UPSTREAM}/OU={UPSTREAM}/CN=", f"/O={NAME}/OU={NAME}/CN=", 1),
    ("docker/generate_certs.sh", f"C = CN\nST = Zhejiang\nL = Hangzhou\nO = {UPSTREAM}\nOU = {UPSTREAM}\n", f"O = {NAME}\nOU = {NAME}\n", 1),
    ("docker/start.sh", 'echo "Starting crossdesk-server..."', 'echo "Starting vendidesk-server..."', 1),
    ("compose.yaml", '"${CROSSDESK_IMAGE:-crossdesk/crossdesk-server:latest}"', '"${CROSSDESK_IMAGE:-' + IMAGE + ':latest}"', 1),
    ("compose.yaml", "container_name: crossdesk_server", "container_name: vendidesk_server", 1),
    ("compose.yaml", "container_name: crossdesk_coturn", "container_name: vendidesk_coturn", 1),
    # VendiDesk does not use the upstream self-updater (it would replace our
    # modified server with upstream releases). Without these lines the admin
    # console reports updates as "disabled".
    ("compose.yaml", "      CROSSDESK_UPDATE_DIR: /run/crossdesk-update\n", "", 1),
    ("compose.yaml",
     "      - /var/lib/crossdesk-updater/control:/run/crossdesk-update:ro\n"
     "      - /var/lib/crossdesk-updater/control/requests:/run/crossdesk-update/requests:rw\n", "", 1),
    (".env.example", "CROSSDESK_IMAGE=crossdesk/crossdesk-server:latest", f"CROSSDESK_IMAGE={IMAGE}:latest", 1),
]


def main():
    problems = []
    for rel, old, new, count in EDITS:
        path = ROOT / rel
        text = path.read_text(encoding="utf-8")
        found = text.count(old)
        if found == count:
            path.write_text(text.replace(old, new), encoding="utf-8")
            print(f"branded   {rel}: {count}x {old[:50]!r}")
        elif found == 0 and (new == "" or new in text):
            print(f"already   {rel}: {old[:50]!r}")
        else:
            problems.append(f"{rel}: expected {count}x {old[:70]!r}, found {found}")
    if LOGO.is_file():
        # The file keeps its upstream name because the server only serves a
        # fixed list of admin files; only the picture changes.
        shutil.copyfile(LOGO, ROOT / "src/admin/web/crossdesk-logo.png")
        print("branded   src/admin/web/crossdesk-logo.png (picture replaced)")
    else:
        problems.append("vendidesk/logo.png is missing")
    if problems:
        sys.exit("NOT fully branded - upstream changed these lines:\n  " + "\n  ".join(problems))
    print("Done.")


if __name__ == "__main__":
    main()
