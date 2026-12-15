# Moving VendiDesk to a cloud server (VPS)

VendiDesk addition. Plain-language checklist for moving the VendiDesk server,
relay and website from the office test VM to a cloud server. Installed PCs need
**no new installer**: they connect to `vendidesk.tech360.com.fj:443`, which
stays the same; only where that name points changes.

Time needed: about an hour, plus 15-30 minutes for the first server build.
Short interruption for PCs and technicians: a minute or two when the tunnel
switches over (step 7).

## What you need

- A VPS with **Ubuntu 24.04**, 2 vCPU, 4 GB RAM, 40 GB disk, generous
  traffic, in a data centre near Fiji (Sydney or Auckland). Its public IPv4
  address must be on the server itself (true for Vultr, DigitalOcean, Linode,
  Hetzner and most VPS providers; **not** for AWS, Google Cloud or Azure
  without extra work).
- Access to the Cloudflare dashboard for `tech360.com.fj`.
- SSH access to the new server and to the office test VM.

## Files in this folder

| File | Runs on | What it does |
| --- | --- | --- |
| `make-move-bundle.sh` | old server (test VM) | Packs the settings (with secrets) and a safe copy of the database into one file. The server keeps running. |
| `vps.env.example` | new server | The five values to fill in (copy to `vps.env`). No secrets. |
| `setup-vps.sh` | new server | Installs everything, sets the firewall, restores settings and database, builds and starts the server, relay and website. Safe to run again. |

The website side lives in the web-client repository:
`vendidesk/deploy/deploy.sh` reads `/opt/vendidesk-web/settings.env`
(`setup-vps.sh` writes it for you).

## Steps

1. **Snapshot first.** Take a snapshot of the office test VM.

2. **Create the relay's DNS name.** In Cloudflare DNS add an `A` record:
   name `turn.vendidesk` (giving `turn.vendidesk.tech360.com.fj`), value = the
   VPS's public IP, proxy status **DNS only** (grey cloud). Cloudflare's proxy
   cannot carry the relay's traffic, so this one record must not be proxied.

3. **Put the code on the VPS** (as root, or with sudo):

   ```bash
   apt-get update && apt-get install -y git
   mkdir -p /opt/vendidesk-src && cd /opt/vendidesk-src
   git clone -b vendidesk https://github.com/DIV35H/crossdesk-server.git
   git clone -b vendidesk https://github.com/DIV35H/crossdesk-web-client.git
   ```

4. **Fill in the settings** on the VPS:

   ```bash
   cd /opt/vendidesk-src/crossdesk-server/vendidesk/vps
   cp vps.env.example vps.env
   nano vps.env      # PUBLIC_IP, RELAY_HOST, SSH_ALLOW_FROM (your office IP)
   ```

   Before going on, check that `SSH_ALLOW_FROM` really is the address you
   connect from (the script switches the firewall on), or keep the provider's
   web console open as a way back in.

5. **Make the move bundle on the test VM, and copy it across:**

   ```bash
   sudo bash vendidesk/vps/make-move-bundle.sh
   sudo scp /opt/vendidesk-backups/move-<date>.tar.gz root@<VPS IP>:/root/
   ```

   The bundle contains the relay secret and the admin password. Copy it
   directly; do not email it or leave it in Downloads.

6. **Run the setup on the VPS:**

   ```bash
   sudo bash /opt/vendidesk-src/crossdesk-server/vendidesk/vps/setup-vps.sh /root/move-<date>.tar.gz
   ```

   At the end it lists `vendidesk_server`, `vendidesk_coturn` and the website
   as running. Nothing is reachable from the internet yet except SSH and the
   relay.

7. **Move the Cloudflare tunnel to the VPS.** Cloudflare dashboard → Zero
   Trust → Networks → Tunnels → the VendiDesk tunnel:
   - *Install connector*: choose Debian/Ubuntu and run the command shown on
     the VPS (it contains the tunnel token, a secret - do not paste it into
     chat or tickets).
   - *Public hostname* `vendidesk.tech360.com.fj`: set the service to
     `http://localhost:80`.
   - When the VPS connector shows as *Healthy*, stop the old connector on the
     office machine (172.16.0.163) so all traffic goes to the VPS.

8. **Check:**
   - `https://vendidesk.tech360.com.fj` shows the sign-in page; sign in as a
     technician and as the admin.
   - Within a minute or two the PCs show as online in *My devices* (they
     reconnect by themselves).
   - Connect to a PC from **outside the office** (for example a phone
     hotspot): in the session menu, *Network status* may show *Relay* - that
     is the relay doing its job.

9. **Publish the installer** for the Download page (installers are not in
   the move bundle). Copy the `.exe` to the VPS, then:

   ```bash
   sudo bash /opt/vendidesk-src/crossdesk-web-client/vendidesk/deploy/publish-installer.sh /root/VendiDesk-win-x64-1.7.10-unsigned.exe 1.7.10
   ```

10. **Afterwards:**
   - Delete the bundle on the VPS (`/root/move-<date>.tar.gz`) and keep the
     copy in `/opt/vendidesk-backups` on the old VM, or delete it there too.
   - SSH: log in with a key, then turn off password login
     (`PasswordAuthentication no` in `/etc/ssh/sshd_config`, then
     `systemctl reload ssh`).
   - Set up off-server backups (the provider's backup feature, or a nightly
     copy of `/var/lib/crossdesk/db` and `/opt/crossdesk/.env`).
   - Keep the old test VM switched off but kept for a week, as a way back.

## Going back

Point the tunnel's public hostname back to the old connector (or start it
again on 172.16.0.163). The old VM still has its own database; anything
changed on the VPS in the meantime (new technicians, new PCs) would need to be
redone there.

## What the firewall allows (set by setup-vps.sh)

| Port | Why |
| --- | --- |
| 22/tcp | SSH, only from `SSH_ALLOW_FROM` |
| 3478/udp+tcp | relay (STUN/TURN) |
| 50000-60000/udp | relay traffic |
| 9099/tcp | only from the website container on the same server |

Everything else incoming is closed. The website itself is bound to
`127.0.0.1`, so only the tunnel connector on the same server can reach it.
