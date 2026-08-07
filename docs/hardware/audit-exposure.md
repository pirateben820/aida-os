# plabs-pi — exposure and silent-failure audit

Host `192.168.88.7` (plabs-pi), audited 2026-08-06 ~21:30 MST. Read-only; nothing was changed,
restarted or installed. Uptime 18h, Docker restarted ~10 min before the audit.

Two faults were excluded as already known and being handled: the container-DNS/IPv6 fault (fixed),
and the bot's heartbeat health check that reported healthy through it. Findings 3 and 7 below are
*other instances of that same shape* and are reported deliberately.

No secret values appear in this document. Where a credential is implicated, only the variable name
and the observation are recorded.

---

## 1. The community stack has no working backup at all — failing silently for 8 nights

**What is wrong.** Root's nightly restic backup of the community site (members, entitlements,
uploads, `deploy/.env`) has failed every single night since at least 2026-07-30. Its primary target
is a USB disk that is not mounted and whose path does not exist. Its offsite target is configured
but empty, so the script's `if [ -n "$RESTIC_REPO_OFFSITE" ]` branch silently skips offsite too.
The weekly restore-verification job fails for the same reason. Net result: **zero restic snapshots
exist, primary or offsite.**

**How I know.**

```
$ sudo bash -c '. /DATA/AppData/community/deploy/.env; echo "$RESTIC_REPO_USB"; \
    [ -e "$RESTIC_REPO_USB" ] && echo EXISTS || echo MISSING; \
    echo "offsite_len=${#RESTIC_REPO_OFFSITE}"'
/DATA/usb-seagate/restic-community
MISSING
offsite_len=0

$ df -h | grep -v -E 'tmpfs|overlay'
/dev/nvme0n1p2  918G   36G  836G   5% /
/dev/nvme0n1p1  510M   64M  447M  13% /boot/firmware
    # no /DATA/usb-seagate anywhere; lsblk shows only nvme0n1. The USB disk is gone.

$ sudo grep -ac '^From ' /var/mail/root
8
$ sudo awk '/^From /{n++} n==8' /var/mail/root | tail -6
2026-08-06T10:10:55Z [backup] backing up to primary (USB) repo: /DATA/usb-seagate/restic-community
Fatal: unable to open config file: stat /DATA/usb-seagate/restic-community/config: no such file or directory
Is there a repository at the following location?
/DATA/usb-seagate/restic-community
2026-08-06T10:10:55Z [backup] ERROR: restic backup to primary repo failed (is it initialized? ...)
```

**Why it stayed silent.** The crontab sets `MAILTO=root` specifically so a failure would be
delivered rather than dying in a log — and that worked. The mail is being written. But it goes to
local Postfix at `/var/mail/root`, which has never been read: 8 failure notices sit there unopened,
the oldest from 2026-07-31. The alerting channel is real but terminates in a mailbox nobody opens.
This is the same failure shape as the bot health check: a monitor that is technically functioning
while conveying nothing.

**What it affects.** All community-site durability guarantees. The only surviving backup is
`/home/pirateben/alex/backup-community.sh`, which writes `community-YYYY-MM-DD.db.gz` to
`/DATA/backups/community` — on the same NVMe as the live data. That protects against a bad
migration or a wrong `DELETE`; it does not survive the disk or the Pi. The script's own header
says exactly this ("it does NOT protect against the Pi itself dying"), and the restic job that was
supposed to close that gap is the one that is broken.

**Severity: critical.** Single disk, no offsite copy, and `deploy/.env` (Discord bot token, session
and IP-hash keys) is inside the backup set that is not being written. Losing the NVMe loses the
member database and requires re-provisioning every secret.

---

## 2. JDownloader exposes an unauthenticated remote desktop to the whole LAN

**What is wrong.** `jdownloader2` publishes both a noVNC web UI and a raw VNC server on all
interfaces with no password and no TLS.

**How I know.**

```
$ sudo ss -tulpn | grep -E ':(5800|5900) '
tcp LISTEN 0 4096 0.0.0.0:5800 0.0.0.0:* users:(("docker-proxy",pid=834625,fd=4))
tcp LISTEN 0 4096 0.0.0.0:5900 0.0.0.0:* users:(("docker-proxy",pid=834658,fd=4))

$ curl -s -o /dev/null -w '%{http_code}\n' -m 8 http://localhost:5800/
200                       # noVNC UI served directly, no auth challenge

$ timeout 5 bash -c 'exec 3<>/dev/tcp/localhost/5900; head -c 12 <&3'
RFB 003.008               # VNC answering

$ sudo docker inspect jdownloader2 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -iE 'vnc|passw|secure'
SECURE_CONNECTION=0
VNC_PASSWORD=                          # empty
WEB_AUTHENTICATION_DEFAULT_PASSWORD=   # empty
MYJDOWNLOADER_PASSWORD=                # empty
```

**What it affects.** Anyone on 192.168.88.0/24 (including any guest-Wi-Fi or IoT device that can
route to the Pi) gets an interactive desktop session inside the container, with whatever the
download directories are bind-mounted from. It is not reachable from the internet — no tunnel
ingress points at 5800/5900 — so the blast radius is the LAN, not the world.

**Severity: high on the LAN.** This is the largest unauthenticated surface on the host. `SECURE_CONNECTION=0`
also means the VNC stream is plaintext.

---

## 3. Immich's Postgres health check can never pass — the mirror image of the bot bug

**What is wrong.** The health check for `immich-postgres` is broken by a variable-interpolation bug:
`$Chksum` was consumed by Compose before reaching the container, so the check compares an empty
string against `'0'`, which is always false, so it always `exit 1`.

**How I know.**

```
$ sudo docker inspect immich-postgres --format '{{json .Config.Healthcheck.Test}}'
["CMD-SHELL","pg_isready --dbname='immich' --username='postgres' || exit 1; Chksum=\"$(psql ...
  --command='SELECT COALESCE(SUM(checksum_failures), 0) FROM pg_stat_database')\";
  echo \"checksum failure count is \"; [ \"\" = '0' ] || exit 1"]
                                          ^^^^ $Chksum expanded to nothing, both in the
                                               assignment's use site and in the comparison

$ sudo docker inspect immich-postgres --format '{{range .State.Health.Log}}exit={{.ExitCode}} out={{.Output}}{{end}}' | tail -c 200
exit=1 out=/var/run/postgresql:5432 - accepting connections
checksum failure count is
```

Postgres itself is fine — `pg_isready` reports "accepting connections" on every probe. I let this
one run rather than reporting the "health: starting" state at face value: it does not settle, it
fails on every probe and will land permanently on `unhealthy`.

**What it affects.** Two things. First, the check's actual purpose — watching
`pg_stat_database.checksum_failures` for silent page corruption in the photo database — is not
being performed at all. Second, `immich-postgres` will sit permanently red while being perfectly
healthy, which trains you to ignore a red Immich container. If anything is ever given a
`depends_on: service_healthy` on this container, it will never start.

**Severity: medium-high.** No current outage, but it is both a dead corruption detector and a
permanent false alarm. Same class as the known bot fault, inverted: a check whose result carries no
information about the thing it names.

---

## 4. Jellyseerr is pointed at the Pi's old address and has not synced for days

**What is wrong.** Jellyseerr's Jellyfin server record still holds `192.168.88.9`. Its library sync
runs every 5 minutes and fails every time.

**How I know.**

```
$ sudo python3 -c "import json; d=json.load(open('/DATA/AppData/jellyseerr/settings.json')); print(d['jellyfin']['ip'], d['jellyfin']['port'])"
192.168.88.9 8097

$ sudo tail -c 4000 /DATA/AppData/jellyseerr/logs/jellyseerr-2026-08-07.log | grep -i error | tail -4
[error][Jellyfin API]: Something went wrong while getting library content from the Jellyfin server:
  connect EHOSTUNREACH 192.168.88.9:8097 {}
[error][Jellyfin Sync]: Sync interrupted {"errorMessage":""}
    ...repeating at 04:15, 04:20, 04:25, 04:30
```

Jellyfin is up and answering on `localhost:8097` (302 → `/web/`), so only the address is wrong.
Its Radarr and Sonarr records correctly use `localhost` — only the Jellyfin one is stale.

**What it affects.** Jellyseerr's view of the library never refreshes: it cannot tell what is
already downloaded, so requests for existing media are not deduplicated and user/library
permissions do not update. The container reports no health status at all (`Healthcheck: NONE`), so
nothing surfaces this. The retry loop has also written ~30 MB of identical errors.

**Severity: medium.** Functional degradation of a user-facing service with no outward signal.

---

## 5. qBittorrent and Bazarr are dead and will not come back on their own

**What is wrong.** Both containers use `network_mode: service:gluetun`. During the Docker restart
they tried to attach to gluetun before it was up, exited 128, and Docker does **not** retry a
`unless-stopped` container that fails at network-join time. gluetun has since recovered and is
healthy — but nothing will restart the two that died, and the systemd unit that would have is in a
failed state.

**How I know.**

```
$ sudo docker ps -a --filter status=exited --format '{{.Names}}|{{.Status}}'
qbittorrent|Exited (128) 7 minutes ago
bazarr|Exited (128) 7 minutes ago

$ sudo docker inspect qbittorrent --format '{{.HostConfig.RestartPolicy.Name}} exit={{.State.ExitCode}} err={{.State.Error}}'
unless-stopped exit=128 err=cannot join network of a non running container: 636bf8cbcc28...

$ sudo docker inspect gluetun --format '{{.State.Health.Status}} fails={{.State.Health.FailingStreak}}'
healthy fails=0            # gluetun recovered; the dependents did not

$ systemctl --failed --no-pager
● arr-stack.service   loaded failed failed   arr media stack (gluetun VPN + arr apps)
$ systemctl status arr-stack.service | tail -3
dependency failed to start: container gluetun is unhealthy
arr-stack.service: Failed with result 'exit-code'      # failed 18h ago, will not retry
```

**The queue that never drains.** Sonarr and Radarr both still have the qBittorrent client enabled
and will keep handing it grabs:

```
$ sudo sqlite3 /DATA/AppData/sonarr/sonarr.db 'select name,implementation,enable from DownloadClients;'
qBittorrent|QBittorrent|1
$ sudo sqlite3 /DATA/AppData/radarr/radarr.db 'select name,implementation,enable from DownloadClients;'
qBittorrent|QBittorrent|1
```

Neither `sonarr` nor `radarr` nor `bazarr` defines any health check (`Healthcheck: NONE`), so the
stack looks green in Portainer while downloads go nowhere.

**Severity: medium.** No data at risk, but the media stack is silently half-dead and `arr-stack.service`
is `enabled` yet failed — a reboot would be needed to notice.

---

## 6. Prowlarr is pointed at the old address for FlareSolverr

**What is wrong.** Prowlarr's FlareSolverr proxy is configured as `192.168.88.9:8191`. FlareSolverr
is running and healthy locally on `8191`; only the address is wrong.

**How I know.**

```
$ sudo strings /DATA/AppData/prowlarr/logs/prowlarr.txt | grep -c '192.168.88.9:8191'
16
$ sudo grep -h '192.168.88.9' /DATA/AppData/prowlarr/logs/prowlarr.txt | tail -1
[v2.4.0.5397] System.Net.Http.HttpRequestException: Network unreachable (192.168.88.9:8191)
```

**What it affects.** Any indexer that needs Cloudflare challenge-solving silently returns no
results. Prowlarr reports the indexer as merely empty, not broken. Prowlarr also has no health
check defined.

**Severity: low-medium.** Degraded search only. Included because it is the same stale-address class
as findings 4 and 8.

---

## 7. The community site's health check has the same shape as the bot's — it cannot detect a dead database

**What is wrong.** `community-site-1`'s health check fetches `GET /health`, which returns a static
literal. It never touches SQLite.

**How I know.**

```
$ sudo docker inspect community-site-1 --format '{{json .Config.Healthcheck.Test}}'
["CMD","python","-c","import urllib.request as u,sys; sys.exit(0 if u.urlopen('http://localhost:8420/health',timeout=3).status==200 else 1)"]

$ curl -s http://localhost:8420/health
{"ok":true}
```

`tests/test_web.py` asserts exactly `response.json() == {"ok": True}`, confirming the endpoint is a
constant by design.

**What it affects.** The site reports healthy whenever the Python process is running — including if
`community.db` is locked, corrupt, its volume unmounted, or every request is 500ing. This is
narrower than the bot's heartbeat bug (this one does at least die when the process dies), but it is
the same shape: a green light that does not depend on the thing that actually matters. Worth
extending to a cheap `SELECT 1` against the DB.

**Severity: medium** as latent risk; nothing is currently wrong behind it.

---

## 8. `olympus.plabs.cloud` is the only internet-facing route with no Cloudflare Access in front

**What is wrong.** Seven of the eight tunnel hostnames sit behind Cloudflare Access. Two do not:
`vault` (deliberate — Vaultwarden has its own vault auth and Access would break the mobile clients)
and `olympus`, which was appended to the ingress on 2026-07-29.

**How I know.**

```
$ for h in home git photos media request vault search olympus; do \
    curl -s -o /dev/null -w "$h %{http_code} %{url_effective}\n" -m 15 -L https://$h.plabs.cloud/; done
home     -> super-snow-6117.cloudflareaccess.com/cdn-cgi/access/login/home.plabs.cloud
git      -> ...cloudflareaccess.com/cdn-cgi/access/login/git.plabs.cloud
photos   -> ...cloudflareaccess.com/cdn-cgi/access/login/photos.plabs.cloud
media    -> ...cloudflareaccess.com/cdn-cgi/access/login/media.plabs.cloud
request  -> ...cloudflareaccess.com/cdn-cgi/access/login/request.plabs.cloud
vault    200 https://vault.plabs.cloud/          # intentional
search   -> ...cloudflareaccess.com/cdn-cgi/access/login/search.plabs.cloud
olympus  200 https://olympus.plabs.cloud/        # no Access policy

$ sudo diff /DATA/AppData/cloudflared-tunnel/config.yml.bak-20260729-064903 \
            /DATA/AppData/cloudflared-tunnel/config.yml
> - hostname: olympus.plabs.cloud
>   service: http://localhost:8420
```

**This is probably intended** — a community site needs to be publicly reachable — and its own auth
holds up under probing: protected routes redirect to login rather than serving content.

```
$ for p in /dashboard /profile /music /admin /settings /uploads/private/tracks/ /static/../deploy/.env; do \
    curl -s -o /dev/null -w "$p %{http_code}\n" -m 10 https://olympus.plabs.cloud$p; done
/dashboard 303   /profile 303   /music 303          # redirect to Discord login
/admin 404  /settings 404  /uploads/private/tracks/ 404  /static/../deploy/.env 404
```

**What it affects.** The site's own Discord-based login is the sole gate between the internet and
the member database. Every other service gets defence in depth from Access; this one does not.
The bot's internal AI-seam API is *not* exposed — `community-bot-1` publishes no ports and has no
tunnel ingress.

**Severity: low as a fault, worth an explicit decision.** Flagging the asymmetry, not calling it a
misconfiguration. If it is intended, note it next to the `vault` entry so the next audit does not
re-raise it.

---

## 9. No host firewall of any kind, with ~40 ports on 0.0.0.0

**How I know.**

```
$ sudo iptables -S INPUT
-P INPUT ACCEPT                       # default accept, no rules beyond Docker's own chains
$ sudo systemctl is-active nftables firewalld ufw
inactive
inactive
inactive
$ sudo ufw status
sudo: ufw: command not found
```

Everything Docker publishes is therefore reachable from any LAN host. Notable services on `0.0.0.0`
with no network-layer restriction: Portainer (`9000`, `9443`), Pi-hole admin (`8800`), Gitea
(`3002`, SSH `222`), Vaultwarden (`8222`), Immich (`2283`), Jellyfin (`8097`, `8921`), SearXNG
(`9017`), Crafty (`8443`, Minecraft `25565-25570`), Dashy (`8295`), Downtify (`8582`), gitea-mcp
(`8181`), the arr apps via gluetun (`7878`, `8989`, `9696`, `8080`, `5055`, `6767`), plus JDownloader
from finding 2, and host services SMB (`139`, `445`) and Postfix (`25`).

**Good news, verified not faults:** Alex is correctly bound to loopback only —
`127.0.0.1:5433` (Postgres) and `127.0.0.1:3010` (PostgREST) — so the Alex database is not on the
LAN. Portainer's admin account is initialised (`GET /api/users/admin/check` → 204), so it is not in
the "anyone can claim admin" state.

**Severity: medium, and partly a design choice.** A flat trusted LAN is a defensible homelab
posture. It is recorded here because it is the reason findings 2 and 9 have the reach they do —
there is no second layer if any single service's auth fails.

---

## 10. Placeholder credentials still in `deploy/.env`

Reported by variable name only; no values were read or printed.

```
$ sudo grep -nE '^[A-Za-z_]+ *= *[\"'\'']?(changeme|admin|secret|test|xxx|your[-_]|example|placeholder|TODO|<[^>]+>|REPLACE)' \
    /DATA/AppData/community/deploy/.env | sed -E 's/(=).*/\1 <looks unchanged>/'
212: AWS_ACCESS_KEY_ID = <looks unchanged>
213: AWS_SECRET_ACCESS_KEY = <looks unchanged>

$ sudo bash -c '. /DATA/AppData/community/deploy/.env; echo "b2_len=${#B2_ACCOUNT_ID}"'
b2_len=8                  # short enough to be the example value, not a real B2 account id
```

`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` still hold their example-file placeholders, and
`B2_ACCOUNT_ID` is 8 characters — too short for a real Backblaze account id. These are the
credentials the offsite restic repo would use, which corroborates finding 1: offsite was never
actually provisioned, only sketched.

Separately, the Lavalink server password is embedded in cleartext in the container's health check
command, so it is readable by anyone who can run `docker inspect` (or reach the Docker socket via
Portainer). **Severity: low** — it is a loopback-only service — but it should move to an env
reference rather than an inline literal.

**No credential is expiring.** Certificates checked: Crafty `8443` valid to 2027-07-25, Portainer
`9443` valid to 2030-02-26. Cloudflare Access issues short-lived JWTs; the tunnel's own
`cert.pem` and credentials JSON are present with correct `0400`/`0600` ownership.

---

## 11. Log growth without rotation

```
$ journalctl --disk-usage
Archived and active journals take up 3.9G in the file system.
$ grep -E '^[^#]*SystemMaxUse' /etc/systemd/journald.conf || echo 'not set'
not set                                    # defaults to 10% of / = ~91G

$ sudo cat /etc/docker/daemon.json
{ "dns": ["192.168.88.1", "1.1.1.1"] }     # no log-driver / max-size / max-file

$ sudo bash -c 'du -ch /var/lib/docker/containers/*/*-json.log | tail -1'
171M  total
    immich-redis   50M   (RDB save chatter every few minutes)
    gluetun        49M
    jellyseerr     30M   (the finding-4 error loop)
    plabs-tunnel   19M
```

**Severity: low.** The root filesystem is 918 GB with 836 GB free (5% used), so nothing is close to
filling. Recorded because the ceiling is unbounded in both places: no `SystemMaxUse` in journald and
no `max-size`/`max-file` in the Docker daemon config. Setting both is cheap insurance, not urgent.

---

## 12. Other holders of the stale `192.168.88.9` address

Beyond findings 4 and 6, a full-disk sweep found these:

```
$ sudo grep -rIl '192.168.88.9' /DATA/AppData /opt /srv /home/pirateben /etc 2>/dev/null
```

| Location | Setting | Status |
|---|---|---|
| `/DATA/AppData/gitea/data/gitea/conf/app.ini` | `ROOT_URL`, `DOMAIN`, `SSH_DOMAIN` = `192.168.88.9` | **Known** — already being handled |
| `/home/pirateben/.config/archon/env` | `ARCHON_SPACE_URL=http://192.168.88.9:3002` | **Stale** — Archon cannot reach the Gitea space |
| `/DATA/AppData/jellyseerr/settings.json` | Jellyfin `ip` | Finding 4 |
| `/DATA/AppData/prowlarr/logs/` | FlareSolverr proxy | Finding 6 |
| `/home/pirateben/archon/archon/space.py` | docstring example only | Cosmetic |
| `/home/pirateben/alex/sql/005_inventory.sql` | SQL comment example only | Cosmetic |
| `/home/pirateben/.ssh/known_hosts` | old host key entry | Cosmetic |
| `/DATA/AppData/community/docs/*`, `deploy/DEPLOY.md` | documentation prose | Cosmetic — but will mislead the next person following DEPLOY.md |

The one worth acting on is `ARCHON_SPACE_URL`. Note that Gitea's own `ROOT_URL` being wrong is what
makes this class hard to spot: clone URLs and webhook targets rendered by Gitea will hand out
`192.168.88.9` to anything that reads them, re-seeding the bad address into new configs.

---

## Checked and found *not* to be faults

Recording these so they are not re-raised:

- **gluetun "unhealthy"** — it settled. `FailingStreak=0`, status `healthy`, last five probes
  `exit=0`. The transient unhealthy state during the Docker restart is what killed qbittorrent and
  bazarr (finding 5), but gluetun itself is fine. Its log noise is a `api.github.com` version-check
  failure, cosmetic.
- **`uploads-*.tar.gz` at 143 bytes every night** — looks like an empty-backup bug, is not. The live
  `uploads/` volume genuinely contains only empty directories (`uploads/private/tracks`,
  `uploads/spool`). `tar -tzf` lists the directory entries correctly. Nothing is being lost.
- **Alex nightly dumps** — all 216 KB, which looks suspiciously identical, but `md5sum` differs for
  every one of the 10 files. The dumps are real and the 14-day retention is working.
- **`dashy` / `immich-postgres` "health: starting"** — dashy settles to healthy; immich-postgres does
  not, which is finding 3.
- **Portainer, Vaultwarden, Immich, Gitea, Pi-hole** — all present a login. Pi-hole's admin root
  returns 403 by design.
- **Alex Postgres and PostgREST** — bound to `127.0.0.1` only. Correct.
- **`NetworkManager-wait-online.service` failed** — cosmetic on a Wi-Fi-only host; nothing depends
  on it.

---

## Suggested order of work

1. Re-point or re-provision the community backup target, and read `/var/mail/root` (finding 1).
   Until this is done the member database exists in one place on one disk.
2. Set a VNC password on `jdownloader2`, or unpublish 5800/5900 (finding 2).
3. Fix the `$Chksum` escaping in the Immich compose health check (finding 3).
4. Fix the three stale `192.168.88.9` configs — Jellyseerr, Prowlarr, Archon (findings 4, 6, 12).
5. Start `qbittorrent` and `bazarr`; decide whether `arr-stack.service` should have
   `Restart=on-failure` so a slow gluetun does not strand its dependents (finding 5).
6. Deepen the site health check to touch the database (finding 7).
7. Decide and document whether `olympus` should sit behind Access (finding 8).
