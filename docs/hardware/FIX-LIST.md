# plabs-pi — fix list

Built from the three audits of 2026-08-06 (`audit-containers.md`, `audit-host.md`,
`audit-exposure.md`). Ordered by what hurts most if left alone, not by what is easiest.

Each item: what is wrong, what happens if ignored, how to fix it, how long, and who.
"Agent" means it can be done unattended by someone with sudo on the Pi. "Ben" means it needs
a decision, a credential, or a hand on the hardware.

Everything here is one host: `plabs-pi`, `192.168.88.7`, ssh as `pirateben`.

---

## Losing data

Failures in this group mean something is gone for good. The first four are one story:
**there is not a single off-machine copy of anything on this Pi, and there never has been.**

### 1. Vaultwarden and Gitea have never been backed up — not once, anywhere

**Wrong.** No script, cron entry, or systemd unit references Vaultwarden or Gitea; the only
artifact is `/DATA/gitea-backup-20260717.tar.gz`, a one-off now three weeks stale.

**If ignored.** The NVMe dies and every password in the vault is gone, along with every
repository. Vaultwarden is 356 KB — the least replaceable data on the machine, with exactly
one copy. Gitea is 269 MB. Nothing about this improves with time; it is pure exposure to a
single disk.

**Fix.** Tonight, before anything clever: get a copy off the box.

```
# 1. Consistent snapshot of both (stop-copy-start is safest for Vaultwarden's SQLite)
sudo docker stop vaultwarden
sudo tar czf /DATA/backups/vaultwarden-$(date +%F).tar.gz -C /DATA/AppData vaultwarden
sudo docker start vaultwarden

sudo docker exec -u git gitea /usr/local/bin/gitea dump -c /data/gitea/conf/app.ini \
  -f /data/gitea-dump-$(date +%F).zip
sudo mv /DATA/AppData/gitea/data/gitea-dump-*.zip /DATA/backups/

# 2. Get them off the machine (any of: another box, B2, an attached disk)
scp /DATA/backups/vaultwarden-*.tar.gz /DATA/backups/gitea-dump-*.zip <somewhere-not-the-pi>
```

Then fold both paths into the restic set once item 2 is fixed — add `/DATA/AppData/vaultwarden`
and a nightly `gitea dump` output dir to the backup script's include list.

**Risk in the fix.** Stopping Vaultwarden drops active sessions for ~10 seconds. Acceptable.
Do not copy Vaultwarden's `db.sqlite3` while it is running without stopping it or using
`sqlite3 .backup` — a live file copy can be torn.

**Time.** 20 minutes for the one-off copy. 1 hour to wire into the nightly job.
**Who.** Agent can do the copy. Ben chooses where "off the machine" is.

Immich and Pi-hole are also uncovered. Immich's photos may exist on phones; assume nothing,
but it ranks below the vault.

### 2. The community/bot restic backup has failed every night since 30 Jul — its repository no longer exists

**Wrong.** The primary restic repo lives on a USB Seagate at `/DATA/usb-seagate/restic-community`.
That drive is not attached — `lsblk` shows only `nvme0n1`, `dmesg` shows the USB storage drivers
loaded and no device ever enumerated. `nofail` in `/etc/fstab` let the boot continue silently, so
`/DATA/usb-seagate` is now an ordinary empty directory on the root disk.

**If ignored.** Last good snapshot is `e0fcd67e`, 2026-08-05 03:00. `community.db` (members,
entitlements, link requests), the private uploads, `config/`, and `deploy/.env` (Discord bot
token, session and IP-hash keys, Lavalink password) exist in one place — live, on one NVMe. Lose
that disk and you rebuild the member database from nothing and re-provision every secret.

**Fix, in order.**

1. Find out what happened to the drive. This is the fork in the road:
   ```
   ls -l /dev/disk/by-uuid/1A98069498066F17     # the fstab UUID; absent = drive not seen
   dmesg -T | tail -40                          # plug it in and watch
   ```
   - Unplugged/unpowered: reseat, confirm it mounts, run `restic -r /DATA/usb-seagate/restic-community snapshots`.
   - Dead: the restic history is gone with it. Initialise a fresh repo somewhere else and treat
     items 1–4 as a from-scratch rebuild.
2. Once a target exists, run the backup by hand and read the result:
   ```
   sudo APP_DIR=/DATA/AppData/community /DATA/AppData/community/scripts/backup.sh; echo "exit=$?"
   ```
3. Add a mount assertion so this can never be silent again — near the top of `backup.sh`:
   ```
   mountpoint -q /DATA/usb-seagate || die "USB repo not mounted - refusing to run"
   ```

**Risk in the fix.** If the drive is NTFS and was pulled while mounted, run `ntfsfix` before
trusting it. Do not `restic init` over the existing path if the drive comes back — check for a
`config` file first, or you overwrite the history you are trying to recover.

**Time.** 15 minutes if it is a loose cable. Half a day if the drive is dead.
**Who.** **Ben** — someone has to physically look at the drive.

### 3. The offsite copy has never run once, and by design cannot run while item 2 is broken

**Wrong.** Two independent faults. `RESTIC_REPO_OFFSITE` in
`/DATA/AppData/community/deploy/.env` is present but empty (`len=0`), so the guard at
`backup.sh:170` has always been false — the Aug 5 log says
`RESTIC_REPO_OFFSITE not set -- skipping optional offsite backup` and then
`backup run complete`. And the ordering is fatal: the primary write and prune both `die()` at
lines 161 and 167, *above* the offsite block. The one condition that makes you need an offsite
copy — the local disk being gone — is the exact condition that skips it.

**If ignored.** A fire, a theft, or a ransomware event takes both the live data and every backup,
because they are in the same room and lately on the same disk.

**Fix.**

1. Provision a real B2 bucket (or S3). Related: `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` in
   `deploy/.env` are still the example-file placeholders and `B2_ACCOUNT_ID` is 8 characters —
   too short to be real. Offsite was sketched, never provisioned.
2. Set `RESTIC_REPO_OFFSITE` and `RESTIC_PASSWORD_OFFSITE`, then `restic init` against it.
3. **Move the offsite block above the primary block** in `backup.sh` (currently line 170 moves
   above line 155-ish), and make the primary failure non-fatal to the offsite path — swap
   `|| die` for a captured exit code that is reported at the end:
   ```
   rc=0
   restic -r "$RESTIC_REPO_OFFSITE" backup ... || rc=1
   restic -r "$RESTIC_REPO_USB"     backup ... || rc=1
   ...
   [ "$rc" -eq 0 ] || die "one or more repos failed"
   ```
4. Verify: `restic -r "$RESTIC_REPO_OFFSITE" snapshots` returns a snapshot from today.

**Risk in the fix.** Editing a script that cron runs at 03:00 — make the edit, then run it by
hand once and read the output before leaving it to the schedule. Keep a copy of the original.

**Time.** 1–2 hours including the B2 account.
**Who.** **Ben** for the B2 account and credentials. Agent can do the script surgery.

### 4. The backup's failure alarm goes to a mailbox nobody opens, and cannot report its own failure

**Wrong.** Two channels, both weak. `MAILTO=root` delivers to local Postfix — eight unread
failure notices sit in `/var/mail/root`, the oldest from 2026-07-31, with no `/root/.forward` and
no alias to send them anywhere. The second channel, `scripts/alert.sh`, posts to Discord and *is*
configured, but every error path ends in `exit 0` and the curl is `-o /dev/null ... || true`. If
Discord returns 401/403/404, or the network is down, the alerter reports success.

**If ignored.** This is why items 2 and 3 ran for eight nights unnoticed, and why the next silent
failure will also run for eight nights. An alarm you cannot trust is worse than none, because it
buys false confidence.

**Fix.**

1. First, just look: open the Discord alert channel and check whether the 2026-08-06 03:11 message
   arrived. If it did, the Discord path works and only the mail path is dead. If it did not, there
   has been no failure signal at all and this item moves above item 3.
2. Read and clear the backlog: `sudo mail -f /var/mail/root` (8 messages).
3. Give `alert.sh` a self-check: capture the HTTP status and log it to a file the backup script
   asserts on —
   ```
   code=$(curl -sS -o /tmp/alert.out -w '%{http_code}' -m 20 ... )
   echo "$(date -Is) alert http=$code" >> /var/log/alert.log
   ```
   Keep the `exit 0` — the rationale in its header (an alerter must not fail the job it reports
   on) is correct. The fix is a record, not a hard failure.
4. Add a weekly canary: a cron job that sends a deliberate test alert every Sunday, so silence
   itself becomes a signal.

**Time.** 30 minutes for steps 1–2, 1 hour for 3–4.
**Who.** **Ben** for step 1 (only he can see the Discord channel). Agent for the rest.

### 5. Every surviving backup is on the same disk as the data it protects

**Wrong.** `/DATA` is not a mount — it is a directory on `nvme0n1p2`. So
`/DATA/backups/alex/*.dump` and `/DATA/backups/community/*.db.gz` sit on the same filesystem,
same partition, same physical NVMe as the live Postgres and SQLite they copy.

**If ignored.** They defend against a bad migration or a wrong `DELETE`, and against nothing
else. `backup-community.sh` says so in its own header ("Copy /DATA/backups somewhere else as
well") and that has not been done.

**Fix.** Resolved by item 3 — add `/DATA/backups` to the offsite restic set. No separate work,
listed so it is not mistaken for coverage in the meantime.

**Time.** 0 (folded into item 3). **Who.** Agent.

### 6. Disputed: the nightly uploads tarball may be archiving the wrong directory — verify before fixing

**Wrong (maybe).** The host audit found `backup-community.sh` tars
`/DATA/AppData/community/uploads` (empty) while the real uploads live in the Docker volume at
`/var/lib/docker/volumes/community_community-data/_data/uploads/private`, measured at 7.2 MB, and
that every `uploads-*.tar.gz` in `/DATA/backups/community/` has been exactly 143 bytes — an empty
gzipped tar — byte-identical for nine days. The exposure audit checked the same thing and
concluded the volume genuinely holds only empty directories, so nothing is being lost.

**They cannot both be right.** Settle it in one command before spending any time:

```
sudo find /var/lib/docker/volumes/community_community-data/_data/uploads -type f | head -20
sudo du -sh /var/lib/docker/volumes/community_community-data/_data/uploads/private
```

**If ignored.** If the host audit is right, 7.2 MB of member uploads have never been backed up
and nobody would ever know, because the script exits 0 and produces a plausibly-named file on
schedule. If the exposure audit is right, this is a no-op today and a live bug the moment the
first real upload lands.

**Fix (correct either way).** Point the tar at the Docker volume, and assert the output is not
empty:

```
tar czf "$OUT" -C /var/lib/docker/volumes/community_community-data/_data uploads
[ "$(stat -c%s "$OUT")" -gt 1024 ] || die "uploads tarball is empty - refusing to call this a backup"
```

The size assertion is the real fix. 143 bytes for nine days should have failed loudly.

**Time.** 5 minutes to verify, 20 minutes to fix.
**Who.** Agent.

> The database half of the same script is correct — `community-*.db.gz` grows (6.8 KB → 27.3 KB)
> and uses SQLite's online backup API properly. Leave it alone.

---

## Silently broken

Running but not working, or a check that cannot fail.

### 7. gluetun cannot hold a VPN tunnel — six containers behind it are dead and not one of them says so

**Wrong.** gluetun loops forever: dial → TLS negotiation times out after 20s → retry in 15s.
`tun0` exists for roughly 5 seconds out of every 45. Its failing streak climbed 15 → 50 over three
minutes of sampling. Both endpoints it has are bad — `217.138.215.51` rejects the credentials
outright (`AUTH_FAILED`), `.52` never completes TLS. That is the signature of a stale baked-in
server list; the image is `qmcgaw/gluetun:latest`, pulled five weeks ago.

**Note the disagreement:** the exposure audit sampled gluetun once and saw
`healthy fails=0`. The container audit sampled it 20 times over three minutes and saw it fail
almost continuously. Treat it as flapping, not fixed — confirm with the sampling loop below
before concluding anything.

**If ignored.** sonarr, radarr, prowlarr and jellyseerr sit in gluetun's network namespace with
**no health check at all**, so they read `Up` forever while doing nothing: no indexers, no
downloads, no reachable trackers. sonarr and radarr write a full .NET stack trace every
monitoring cycle into an unrotated log. qbittorrent and bazarr are already dead behind it
(item 8).

**Nothing is leaking** — the kill-switch holds. Verified from inside the namespace: `curl` to
ipinfo.io returns exit 35 (SSL connect error) or 52, and during a DOWN window DNS stops resolving
entirely. This is a functionality outage, not an exposure one.

**Fix.**

```
# 1. Confirm the state yourself
for i in $(seq 1 20); do
  h=$(sudo docker inspect gluetun --format "{{.State.Health.Status}}/{{.State.Health.FailingStreak}}")
  t=$(sudo docker exec gluetun sh -c "ip link show tun0 >/dev/null 2>&1 && echo UP || echo DOWN")
  echo "$(date +%H:%M:%S) health=$h tun0=$t"; sleep 9
done

# 2. Re-check the VPN credentials with the provider (AUTH_FAILED is not a network problem)
# 3. Refresh the server list and pin the image
sudo docker pull qmcgaw/gluetun:v3.40.0     # pin, do not stay on :latest
sudo docker compose -f <arr compose file> up -d gluetun
sudo docker logs -f gluetun                  # want: "VPN is up"
```

**Risk in the fix.** Recreating gluetun tears down the network namespace its dependents share —
qbittorrent and bazarr will exit 128 again exactly as they did on 07 Aug. Expect it, and start
them explicitly afterwards (item 8). Do this when nothing is mid-download.

**Time.** 30 minutes if the credentials are just stale. Longer if the provider changed endpoints.
**Who.** **Ben** — the VPN provider credentials are his.

### 8. qbittorrent and bazarr are down, will not come back on their own, and their ports still answer

**Wrong.** Both use `network_mode: service:gluetun`. When Docker restarted at 04:26 they tried to
attach to gluetun's namespace before it was up and exited 128
(`cannot join network of a non running container`). `unless-stopped` does **not** retry a
container that fails at sandbox-creation time — this is not a crash-after-start. `arr-stack.service`
is `enabled` but sitting in `failed` since 02:43 with `Restart=` unset, so it will not retry
either.

**If ignored.** They stay down until someone starts them by hand. Worse: `docker-proxy` still
listens on gluetun for `8080` (qbittorrent) and `6767` (bazarr), so anything probing those ports
sees an open socket and gets nothing — a port check reports these as fine. Meanwhile sonarr and
radarr both still have the qBittorrent client enabled (`select name,enable from DownloadClients` →
`qBittorrent|1` in both DBs) and keep handing it grabs that go nowhere.

**Fix.** After gluetun holds (item 7):

```
sudo docker start qbittorrent bazarr
sudo docker ps --filter name='qbittorrent|bazarr'
```

Then make it survive the next restart — add to the compose file:

```
depends_on:
  gluetun:
    condition: service_healthy
```

and to `arr-stack.service`:

```
[Service]
Restart=on-failure
RestartSec=30
```
followed by `sudo systemctl daemon-reload && sudo systemctl reset-failed arr-stack.service`.

**Time.** 5 minutes to start, 30 minutes to make it durable.
**Who.** Agent, once item 7 is done.

### 9. Immich's Postgres health check can never pass — and its real purpose is silently skipped

**Wrong.** A Compose interpolation bug. `${Chksum}` was written where `$${Chksum}` was meant, so
Compose consumed it at parse time. What reached the container is
`echo "checksum failure count is "` with nothing after it, and `[ "" = '0' ] || exit 1` —
comparing an empty string to the literal `0`, which is always false. Every probe exits 1. Postgres
itself answers fine on every one: `accepting connections`.

**If ignored.** Two costs. It reaches `unhealthy` about 20 minutes after every boot and stays
there forever, which trains everyone to ignore a red Immich — so a genuine Immich DB failure will
look identical to the noise. And the `checksum_failures` query, the actual point of the check, is
computed and thrown away: real page-checksum corruption in the photo database would never raise
anything. Also, anything given `depends_on: service_healthy` on this container will never start.

**Fix.** In the Immich compose file, either escape the variable (`$${Chksum}`) or drop the
checksum clause and keep the part that works:

```yaml
healthcheck:
  test: ["CMD-SHELL", "pg_isready --dbname='immich' --username='postgres' || exit 1; Chksum=\"$$(psql --dbname='immich' --username='postgres' --tuples-only --no-align --command='SELECT COALESCE(SUM(checksum_failures), 0) FROM pg_stat_database')\"; echo \"checksum failure count is $$Chksum\"; [ \"$$Chksum\" = '0' ] || exit 1"]
```

Then `sudo docker compose up -d immich-postgres` and watch
`docker inspect immich-postgres --format '{{.State.Health.Status}}'` reach `healthy`.

**Risk in the fix.** Recreating the container restarts the Immich database. Photos are not at
risk from a clean restart, but Immich's server and ML containers will error until it is back —
do it when nobody is browsing. Do **not** take this as an opportunity to upgrade Immich (see
item 22).

**Time.** 20 minutes.
**Who.** Agent.

### 10. Four configs still point at the Pi's old address, 192.168.88.9

**Wrong.** The Pi is `192.168.88.7`; `.9` is unreachable. Each of these starts cleanly and only
fails when it tries to use the address.

| File | Setting | Effect |
|---|---|---|
| `/DATA/AppData/gitea/data/gitea/conf/app.ini` | `DOMAIN`, `SSH_DOMAIN`, `ROOT_URL` | every clone URL, webhook target and redirect Gitea generates points at a dead host |
| `/DATA/AppData/jellyseerr/settings.json` | Jellyfin `ip` | library sync fails every 5 minutes, all day, and has written ~30 MB of identical errors |
| Prowlarr (`/DATA/AppData/prowlarr/prowlarr.db`, IndexerProxies) | FlareSolverr `192.168.88.9:8191` | indexers needing Cloudflare solving return no results and report as merely empty |
| `/home/pirateben/.config/archon/env` | `ARCHON_SPACE_URL` | Archon cannot reach the Gitea space |

**If ignored.** Gitea is the one that compounds: it hands `192.168.88.9` to everything that reads
it, re-seeding the bad address into new configs and new clones. The others are quiet degradation
with no outward signal — jellyseerr has no health check at all.

**Fix.**

```
# Gitea
sudo cp /DATA/AppData/gitea/data/gitea/conf/app.ini{,.bak-$(date +%F)}
sudo sed -i 's/192\.168\.88\.9/192.168.88.7/g' /DATA/AppData/gitea/data/gitea/conf/app.ini
sudo docker restart gitea && sudo docker logs gitea | grep AppURL

# Jellyseerr  (better: change it in the UI, Settings > Jellyfin; localhost:8097 also works)
sudo docker stop jellyseerr
sudo sed -i 's/192\.168\.88\.9/192.168.88.7/' /DATA/AppData/jellyseerr/settings.json
sudo docker start jellyseerr

# Archon
sed -i 's/192\.168\.88\.9/192.168.88.7/' /home/pirateben/.config/archon/env

# Prowlarr: Settings > Indexers > FlareSolverr proxy > host -> http://192.168.88.7:8191
# (or localhost:8191 — but note prowlarr is behind gluetun, so localhost is gluetun's)
```

Better still, use a hostname (`plabs-pi.lan` or a Pi-hole/router DNS record) so the next address
change is one edit, not five.

**Risk in the fix.** Edit jellyseerr's `settings.json` only while the container is stopped — it
rewrites the file on shutdown and will clobber your edit. Gitea needs a restart to pick up
`app.ini`; existing clone remotes on other machines still point at `.9` and need updating by hand.

**Time.** 45 minutes for all four including restarts.
**Who.** Agent. Note jellyseerr will still be broken afterwards until item 7 is fixed — it sits
behind the dead VPN, so it cannot reach a LAN host either way. Two layers deep.

### 11. Seventeen of thirty-two containers have no health check, and three of the checks that exist test nothing

**Wrong.** No check at all on: `sonarr`, `radarr`, `prowlarr`, `jellyseerr`, `qbittorrent`,
`bazarr`, `jellyfin`, `gitea`, `gitea-mcp`, `portainer`, `plabs-tunnel`, `alex-api`,
`community-transcoder-1`, `crafty`, `searxng`, `flaresolverr`, `jdownloader2`, `downtify`,
`openspeedtest`. And three that exist prove nothing: Pi-hole's (item 12), the community site's
(`GET /health` returns a hardcoded `{"ok":true}` and never touches SQLite), and Vaultwarden's
(reads config off disk, then probes its own port).

**If ignored.** This is the mechanism behind items 7, 8 and 12 — every one of them would have
been caught by a single outbound probe. Specifically at risk: `plabs-tunnel` is the sole ingress
for all eight public hostnames and has no check; `alex-api` (PostgREST) can hold a stale schema
cache and answer *wrongly* rather than fail; `community-transcoder-1` has no way to distinguish
"idle because no work" from "poll loop died"; and the community site will report healthy while
`community.db` is locked, corrupt or unmounted.

**Fix.** Do not try to do all seventeen. Add four that would have caught real outages:

```yaml
# sonarr (and radarr) — proves the VPN path actually works
healthcheck:
  test: ["CMD-SHELL", "curl -fsS --max-time 10 https://api.github.com/ >/dev/null || exit 1"]
  interval: 120s
  retries: 3

# plabs-tunnel
healthcheck:
  test: ["CMD-SHELL", "cloudflared tunnel info >/dev/null 2>&1 || exit 1"]

# community-site — extend the existing check to touch the DB
# in the /health handler: run SELECT 1 against community.db, return 503 on failure
```

**Time.** 2 hours for the four. Longer if you go for all seventeen — don't, yet.
**Who.** Agent. The community-site `/health` change is a code change and needs its test updated
(`tests/test_web.py` currently asserts `== {"ok": True}`).

### 12. Pi-hole is blocking 99,558 domains for zero clients, and its health check cannot tell

**Wrong.** Every query it has ever served came from itself: 2,534 queries in the log, 0 from
anything other than `127.0.0.1` — all its own health probe every 30s. The host does not use it
either (`/etc/resolv.conf` → `nameserver 192.168.88.1`, the router). The health check is
`dig +short +norecurse @127.0.0.1 pi.hole`, which asks Pi-hole about a name Pi-hole itself owns —
it passes with 50 clients or none, and would pass with upstream resolution completely broken.

**If ignored.** You believe the network is being filtered and it is not. Nothing bad happens; it
just is not doing the job you think it is, indefinitely, while reading green.

**Fix.** A decision, then five minutes of work.

- **Keep it:** point DHCP at it on the router (192.168.88.1 → DNS server 192.168.88.7), or set
  `/etc/resolv.conf` on the Pi. Then change the health check to resolve an *external* name:
  `dig +short @127.0.0.1 example.com | grep -q .`
- **Drop it:** `docker compose down pihole` and reclaim the memory and the port.

**Time.** 10 minutes either way.
**Who.** **Ben** — this is a choice, not a fix.

### 13. Nothing is applying updates, but a timer makes it look like something is

**Wrong.** `apt-daily-upgrade.timer` is active and fires nightly. It invokes
`unattended-upgrade`, which is not installed — no `unattended-upgrades.service`, no
`/etc/apt/apt.conf.d/20auto-upgrades`. So it does nothing, successfully, every night, and
`systemctl list-timers` shows a healthy patching schedule that patches nothing.

**If ignored.** Hundreds of packages are behind, including security-pocket ones (`udisks2`,
`util-linux`, `udev`, and `tzdata` two years stale — its own hazard on a box whose cron schedule
depends on correct DST rules). And `/var/run/reboot-required` will never be written, so that
check will keep reading "clean" no matter how far behind the kernel gets.

**Fix.**

```
sudo apt update
sudo apt install unattended-upgrades apt-listchanges
sudo dpkg-reconfigure -plow unattended-upgrades     # writes 20auto-upgrades
# start with security only, in /etc/apt/apt.conf.d/50unattended-upgrades
sudo unattended-upgrade --dry-run --debug           # read this before trusting it
```

**Risk in the fix.** A large first upgrade on a box with 31 containers and marginal power (item
19) is not a background task. Take the backups from items 1–3 first, then run the upgrade
attended, then reboot deliberately. Do not enable `Unattended-Upgrade::Automatic-Reboot`.

**Time.** 30 minutes to install and configure, 1–2 hours for the first catch-up upgrade.
**Who.** **Ben** should be around for the first run and the reboot.

### 14. The NVMe is at 78 °C on sensor 2 — past its own warning threshold — and will never report it

**Wrong.** `smartctl` shows composite 53 °C, sensor 1 at 63 °C, sensor 2 at **78 °C**, against a
warning threshold of 75 °C and critical at 85 °C. Confirmed independently at
`/sys/class/hwmon/hwmonN/temp3_input` = 77850. But `Warning Comp. Temperature Time: 0` — because
that counter is driven by the *composite* temperature, which is the value compared against the
threshold. The controller hotspot never touches it. Every tool reading `Temperature:` or the
warning counter will report this drive as cool, forever.

**If ignored.** 7 °C of margin, in a metal case with no airflow, and this is not summer peak.
`Thermal Temp. 1 Total Time: 28799` — 8 hours already spent in thermal management, meaning the
drive is already throttling itself to stay alive. The drive is otherwise healthy (1% used, 100%
spare, zero media errors), so this is a heat problem, not a wear problem.

**Fix.** Physical: a heatsink on the NVMe, or a fan, or open the case. Then point monitoring at
the right sensor:

```
cat /sys/class/hwmon/hwmon*/temp3_input     # sensor 2, not the composite
```

**Time.** 15 minutes plus whatever the heatsink costs and takes to arrive.
**Who.** **Ben** — hands on hardware.

### 15. The clock is wrong for the first ~53 minutes of every boot, and all three backup jobs run inside that window

**Wrong.** There is an RTC but no battery cell, so `fake-hwclock` seeds a stale timestamp and real
NTP did not land until 03:10:22 — 53 minutes after `systemd-timesyncd` started.

**If ignored.** Three things break in that window. TLS validation (`notBefore`/`notAfter`) —
which is the Cloudflare tunnel, `apt`, restic to any TLS endpoint, and the Discord gateway
handshake that `alert.sh` needs to tell you the backup broke. Cron: observably, the 03:00 backup
did not run at 03:00, it ran at 03:10:55, right after the clock stepped; a forward step skips a
job silently. And log correlation — boot IDs already overlap, so any incident timeline spanning a
boot is untrustworthy. The backup jobs sit at 03:00, 03:17 and 03:40, squarely inside it.

**Fix.** Either buy a £2 RTC battery (fixes it outright), or fix the ordering:

```
# move the backup jobs out of the window: 03:00 -> 04:00, 03:17 -> 04:17, 03:40 -> 04:40
sudo crontab -e
# or, if converted to systemd timers:
[Unit]
After=time-sync.target
Wants=time-sync.target
```

**Time.** 10 minutes for the cron change.
**Who.** Agent for the cron change; **Ben** if he wants the battery.

---

## Exposed

Reachable by more people than intended.

### 16. JDownloader exposes an unauthenticated remote desktop to the whole LAN

**Wrong.** `jdownloader2` publishes noVNC on `0.0.0.0:5800` and raw VNC on `0.0.0.0:5900` with
`SECURE_CONNECTION=0`, `VNC_PASSWORD=` empty, `WEB_AUTHENTICATION_DEFAULT_PASSWORD=` empty. The
web UI serves 200 with no auth challenge; the VNC port answers `RFB 003.008`.

**If ignored.** Anyone on 192.168.88.0/24 — including any guest-Wi-Fi device or IoT thing that
can route to the Pi — gets an interactive desktop session inside the container, with whatever the
download directories are bind-mounted from, over a plaintext stream. This is the largest
unauthenticated surface on the host. Not reachable from the internet: no tunnel ingress points at
5800 or 5900, so the blast radius is the LAN, not the world.

**Fix.** Either set a password or stop publishing the ports. Publishing to loopback is cleanest —
in the compose file:

```yaml
ports:
  - "127.0.0.1:5800:5800"
  - "127.0.0.1:5900:5900"
environment:
  - VNC_PASSWORD=<set one>
  - WEB_AUTHENTICATION_DEFAULT_PASSWORD=<set one>
  - SECURE_CONNECTION=1
```
Then reach it over an SSH tunnel: `ssh -L 5800:127.0.0.1:5800 pirateben@192.168.88.7`.

**Time.** 15 minutes.
**Who.** Agent can do the port binding. **Ben** supplies the password (put it in Vaultwarden).

### 17. No host firewall of any kind, with ~40 ports on 0.0.0.0

**Wrong.** `iptables -S INPUT` → `-P INPUT ACCEPT` with no rules beyond Docker's own chains.
`nftables`, `firewalld` and `ufw` are all inactive; `ufw` is not even installed. Everything Docker
publishes is reachable from any LAN host: Portainer (9000, 9443), Pi-hole admin (8800), Gitea
(3002, SSH 222), Vaultwarden (8222), Immich (2283), Jellyfin (8097, 8921), SearXNG (9017), Crafty
(8443, Minecraft 25565-25570), Dashy (8295), Downtify (8582), gitea-mcp (8181), the arr apps via
gluetun (7878, 8989, 9696, 8080, 5055, 6767), plus JDownloader, plus host SMB (139, 445) and
Postfix (25).

**If ignored.** There is no second layer if any single service's auth fails. This is also the
reason item 16 has the reach it does.

**A flat trusted LAN is a defensible homelab posture** — this is recorded as a decision to make,
not a misconfiguration to panic about. If you want a layer:

```
sudo apt install ufw
sudo ufw default deny incoming
sudo ufw allow from 192.168.88.0/24 to any port 22
# then allow only what you actually reach directly; everything public already comes via the tunnel
sudo ufw enable
```

**Risk in the fix.** `ufw` and Docker interact badly — Docker's own iptables rules bypass the
`INPUT` chain, so `ufw` alone will *not* block published container ports without
`DOCKER-USER` chain rules or `iptables: false` in the daemon config. Do not enable this over SSH
without an out-of-band way back in, and do not assume it worked without re-running the port scan
from another machine.

**Time.** 2–3 hours to do properly, given the Docker interaction.
**Who.** **Ben** — it is a posture decision, and getting it wrong locks him out.

**Good news, verified:** Alex is correctly bound to loopback only (`127.0.0.1:5433` Postgres,
`127.0.0.1:3010` PostgREST), and Portainer's admin account is initialised, so it is not in the
"anyone can claim admin" state.

### 18. Portainer: plaintext HTTP on every interface, unencrypted database, 23 months old

**Wrong.** Version 2.21.1 (build 87), released 23 months ago. Publishes `0.0.0.0:9000` (plain
HTTP) alongside `0.0.0.0:9443` (HTTPS). Its log says `encryption key file not present |
proceeding without encryption key` — the BoltDB holding credentials for every environment it
manages is unencrypted at rest.

**If ignored.** LAN-only, so the exposure is bounded, but it holds Docker socket access, which is
root on the host. Plaintext 9000 means an admin session can be sniffed on the LAN. A 23-month-old
release has known CVEs.

**Fix.** Drop the plaintext port and update:

```yaml
ports:
  - "9443:9443"        # remove the 9000 and 8000 mappings
```
```
sudo docker pull portainer/portainer-ce:2.27.9   # pin a version, check current LTS first
sudo docker compose up -d portainer
```

**Risk in the fix.** A Portainer major upgrade migrates its BoltDB and is not reversible — copy
`/DATA/AppData/portainer` first. Removing port 9000 breaks any bookmark using `http://`.

**Time.** 30 minutes.
**Who.** Agent, once a copy of the Portainer data exists.

### 19. Placeholder credentials in `deploy/.env`, and the Lavalink password readable via `docker inspect`

**Wrong.** `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in
`/DATA/AppData/community/deploy/.env` still hold their example-file placeholders, and
`B2_ACCOUNT_ID` is 8 characters — too short for a real Backblaze account id. Separately,
`community-lavalink-1`'s health check embeds the Lavalink password as a plaintext literal in the
container config, readable by anyone who can run `docker inspect` or reach the Docker socket
through Portainer.

**If ignored.** The placeholders are not a leak — they are proof that offsite backup was sketched
and never provisioned, which is item 3. The Lavalink password is minor: it is a loopback-only
service, so the exposure requires Docker socket access, which is already root-equivalent.

**Fix.** Replace the AWS/B2 values as part of item 3. For Lavalink, move the literal to an env
reference:

```yaml
healthcheck:
  test: ["CMD-SHELL", "curl -fsS -H \"Authorization: $$LAVALINK_SERVER_PASSWORD\" http://localhost:2333/version || exit 1"]
```

**Time.** 15 minutes for Lavalink; the credentials are part of item 3.
**Who.** Agent for Lavalink; **Ben** for the real credentials.

**No credential is expiring:** Crafty's cert is valid to 2027-07-25, Portainer's to 2030-02-26,
and the tunnel's `cert.pem` and credentials JSON have correct `0400`/`0600` ownership.

### 20. `olympus.plabs.cloud` is the only public route with no Cloudflare Access — a decision to record, not a fault

**Wrong (probably not wrong).** Seven of eight tunnel hostnames redirect to Cloudflare Access.
Two do not: `vault` (deliberate — Access breaks the Bitwarden mobile clients) and `olympus`,
appended to the ingress on 2026-07-29.

**If ignored.** Nothing breaks. The site's own Discord login is the sole gate between the internet
and the member database, and it holds up under probing: `/dashboard`, `/profile`, `/music` all
303 to login; `/admin`, `/settings`, `/uploads/private/tracks/` and a `../` traversal attempt all
404. The bot's internal AI-seam API is not exposed at all — `community-bot-1` publishes no ports
and has no tunnel ingress. The real cost of leaving it is that the next audit re-raises it.

**Fix.** Make the decision and write it down. Add a comment next to the `olympus` entry in
`/DATA/AppData/cloudflared-tunnel/config.yml`, beside the `vault` one:

```yaml
# intentionally no Access policy: public community site, own Discord auth (decided 2026-08)
- hostname: olympus.plabs.cloud
  service: http://localhost:8420
```

**Time.** 5 minutes.
**Who.** **Ben** — it is his call.

---

## Degraded

Working, but worse than it should be.

### 21. Docker cannot enforce a memory limit on any container, and cannot tell you which one is leaking

**Wrong.** The memory cgroup controller is not enabled: `/sys/fs/cgroup/cgroup.controllers` shows
`cpuset cpu io pids` with no `memory`, because `/boot/firmware/cmdline.txt` lacks
`cgroup_enable=memory cgroup_memory=1`. `docker info` says `WARNING: No memory limit support`.

**If ignored.** Any `mem_limit` or `deploy.resources` in your compose files is silently ignored —
one leaking container can take all 8 GB and the host with it, and the kernel OOM killer picks a
victim by heuristic rather than by whose limit was breached. And `docker stats` reports
`0B / 0B 0.00%` for all 31 containers, so when the box next runs out of memory there is no way to
tell which one did it.

**Fix.**

```
sudo cp /boot/firmware/cmdline.txt{,.bak}
# append to the END of the single existing line — do not add a newline:
sudo sed -i '1 s/$/ cgroup_enable=memory cgroup_memory=1/' /boot/firmware/cmdline.txt
sudo reboot
# verify: grep memory /sys/fs/cgroup/cgroup.controllers
```

**Risk in the fix.** `cmdline.txt` must be a single line — a stray newline makes the Pi
unbootable, and recovery means pulling the NVMe. Keep the `.bak`. And this needs a reboot on a
machine with 49 unsafe shutdowns out of 75 power cycles (item 23) — take the backups first, and
do it when you can physically reach the Pi.

**Time.** 10 minutes plus a reboot.
**Who.** **Ben** — reboot, and physical access if it goes wrong. Combine with item 22.

### 22. Swap is 200 MB and 99% consumed

**Wrong.** `CONF_SWAPSIZE=200` in `/etc/dphys-swapfile` — the Raspberry Pi OS default, never
raised. 197 MiB of 199 MiB used, 2.7 MiB free.

**If ignored.** It is not thrashing now — `pswpout` is 25018 (~98 MB in 18 hours, low), zero OOM
kills in four days, 4.1 GB available and 2.9 GB of reclaimable cache. The problem is headroom:
the kernel has nowhere to page an idle container when something spikes, and item 21 means nothing
will be contained when it does.

**Fix.**

```
sudo sed -i 's/^CONF_SWAPSIZE=.*/CONF_SWAPSIZE=2048/' /etc/dphys-swapfile
sudo dphys-swapfile swapoff && sudo dphys-swapfile setup && sudo dphys-swapfile swapon
free -h
```

**Risk in the fix.** `swapoff` on a box with only 2.7 MB free swap has to fault 197 MB back into
RAM at once. There is 4.1 GB available so it should be fine, but do it when the machine is quiet,
not during a backup. Note the extra 1.8 GB of writes lands on the NVMe that is already running
hot (item 14) and already at 25:1 write:read.

**Time.** 15 minutes.
**Who.** Agent, but pair it with the item 21 reboot.

### 23. Undervoltage and throttling have both occurred, and two thirds of this machine's power-offs were unclean

**Wrong.** `vcgencmd get_throttled` → `0x50000`: bit 16 (under-voltage has occurred) and bit 18
(throttling has occurred). `dmesg` shows `hwmon hwmon4: Undervoltage detected!` at 04:48:32 and
`Voltage normalised` two seconds later. SMART shows **49 unsafe shutdowns across 75 power
cycles**.

**If ignored.** A Pi 5 running an NVMe plus a powered USB drive sits close to the limit of an
undersized supply. Unclean shutdowns are how filesystems and SQLite databases get corrupted. And
if the USB Seagate in item 2 was bus-powered, marginal supply is a plausible common cause for
both problems.

**Fix.** Check the PSU is a genuine 27 W USB-C Raspberry Pi 5 supply, not a phone charger. Replace
if not. Then clear the flag and watch: `vcgencmd get_throttled` should stay `0x0` across a week.

**Worth saying plainly:** that undervoltage line is the *only* error-level kernel message in the
entire log. No NVMe I/O errors, no PCIe AER events, no ext4 errors, no USB resets. The kernel is
otherwise clean.

**Time.** 10 minutes to check, plus whatever a supply costs.
**Who.** **Ben** — hands on hardware.

### 24. Media downloads land on the root filesystem, under the missing mountpoint

**Wrong.** Because the USB drive is absent and `nofail` let the boot continue, anything writing
to `/DATA/usb-seagate/...` writes to the root NVMe instead. Currently trivial — 4 KB in
`download/`, 20 KB in `medialibrary/` — **only because the arr stack is down**.

**If ignored.** If item 7 is fixed before the drive comes back, Sonarr, Radarr and jDownloader
will write media into the root filesystem. There is no separate partition and no quota to stop
them. 836 GB of runway, so not urgent — but the failure mode is a full root filesystem, which
takes all 31 containers down at once along with Postgres and SQLite mid-write. This is the
mechanism by which a missing backup disk becomes a data-loss outage.

**Fix.** Sequencing, mostly: resolve item 2 before item 7. If the arr stack must come back first,
make the mountpoint refuse writes:

```
sudo chattr +i /DATA/usb-seagate        # immutable while unmounted; downloads fail loudly
# or set a Sonarr/Radarr root folder that does not exist, so it errors instead of filling /
```

**Time.** 5 minutes.
**Who.** Agent.

### 25. Eleven containers on a moving `:latest` tag, and Immich is 18 months old on an EOL database

**Wrong.** No pinned version anywhere in: gluetun, both cloudflared, vaultwarden, flaresolverr,
crafty, gitea-mcp, jdownloader2, dashy, searxng, and all five `lscr.io/linuxserver/*`. Genuinely
old and running: `immich-server:v1.125.7` (18 months), `pgvecto-rs:pg14-v0.2.0` (18 months, and
**pgvecto-rs is EOL** — Immich has moved to pgvector), `jellyfin:10.9.6` (2 years),
`pihole:2024.07.0` (2 years), `portainer-ce:2.21.1` (23 months).

**If ignored.** The next `docker compose pull` moves eleven containers by an unknown amount, at
once, with no record of what they were and no way back. Note gluetun's 5-week-old `:latest` is
the container in item 7 with the stale server list — `:latest` did not save it.

**Fix.** Pin everything to the digest or version currently running, before any pull:

```
sudo docker inspect --format '{{.Name}} {{index .Config.Image}} {{.Image}}' $(sudo docker ps -q) \
  > /DATA/backups/image-pins-$(date +%F).txt
# then edit each compose file to name the version explicitly
```

**Risk in the fix — read this before touching Immich.** Upgrading Immich from v1.125.7 requires
migrating the vector database from pgvecto-rs to pgvector. That is a one-way database migration
on the photo library, with a documented multi-step upgrade path that must be followed in order.
**Do not do this casually and do not do it before item 1 gives Immich a backup.** Pinning the
current version is safe; upgrading is a separate, planned piece of work.

**Time.** 1 hour to pin. Immich's upgrade is a half-day project of its own, later.
**Who.** Agent for the pinning. **Ben** to schedule the Immich migration.

### 26. No log rotation anywhere — Docker or journald

**Wrong.** `/etc/docker/daemon.json` contains only `{"dns": [...]}` — no `log-opts`, so the
`json-file` driver is unbounded across all 31 containers. `journald` has no `SystemMaxUse` and is
already at 3.9 GB.

**If ignored.** Slow burn, not a threat: 836 GB free, container logs total 171 MB, journald's own
default cap is 10% of the filesystem (~91 GB). But gluetun writes a reconnect cycle every 45
seconds and sonarr/radarr write a full stack trace per monitoring pass, so this grows for as long
as item 7 is unfixed. Current largest: immich-redis 50 MB, gluetun 49 MB, jellyseerr 30 MB.

**Fix.** Next time the daemon is being restarted anyway — not on its own:

```
# /etc/docker/daemon.json
{ "dns": ["192.168.88.1", "1.1.1.1"],
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" } }

# /etc/systemd/journald.conf
SystemMaxUse=1G
```
```
sudo systemctl restart docker           # see risk below
sudo systemctl restart systemd-journald
sudo journalctl --vacuum-size=1G
```

**Risk in the fix.** Restarting the Docker daemon is what killed qbittorrent and bazarr on 07 Aug
(item 8). Only do it alongside item 7, and expect to start the gluetun dependents by hand
afterwards. Also: `log-opts` only applies to containers created *after* the change.

**Time.** 20 minutes, bundled with another restart.
**Who.** Agent.

---

## Tidy-up

Real, harmless. Listed so they can be dismissed rather than chased.

- **82 dangling images, 10.55 GB reclaimable**, plus 742 MB build cache. `docker image prune -a`
  will also remove images not currently used by a container — run `docker image prune` (no `-a`)
  unless you have pinned everything first (item 25). 5 minutes, agent.
- **`cf-login`** — exited 0 two weeks ago with `RestartPolicy=no`. A one-shot login helper that
  completed. `docker rm cf-login`. 1 minute, agent.
- **`searxng`** — `WARNING: missing config file: /etc/searxng/limiter.toml`, and wikidata
  returning HTTP 403 with `suspended_time=86400`. Wikidata results unavailable; everything else
  works. Upstream rate-limiting, not a local fault.
- **`crafty`** — running 4.10.7, 4.10.8 available. One patch behind.
- **`dashy`** — health check intermittently exceeds its 5s timeout during startup, then settles to
  healthy. Startup noise on a busy Pi. Raise the timeout to 15s if it irritates.
- **`NetworkManager-wait-online.service` failed** — cosmetic on a Wi-Fi-only host. It is the
  reason `network-online.target` was reached by timeout rather than readiness, which feeds item
  15, but nothing else depends on it.
- **Cloudflared receive-buffer warning** — `wanted 7168 kiB, got 416 kiB`. A `net.core.rmem_max`
  default; minor throughput impact only.
- **Remaining cosmetic `192.168.88.9` references** — `space.py` docstring,
  `alex/sql/005_inventory.sql` comment, `~/.ssh/known_hosts` old host key. One exception worth
  fixing: `/DATA/AppData/community/deploy/DEPLOY.md` and `docs/*` will actively mislead the next
  person who follows them. 10 minutes, agent.

---

## What is fine — do not re-audit

Recorded so nobody spends time here. Disk space and inodes on every filesystem (5% and 2%). NVMe
wear: 1% used, 100% spare, zero media errors, zero error-log entries. Kernel log clean of all
storage, PCIe, USB and ext4 errors. Zero OOM kills; the machine is not thrashing. NTP synced and
correct now. `fstrim.timer` running weekly, last run clean. No reboot pending. Alex's nightly
Postgres dumps run correctly with working 14-day retention — the byte-identical sizes looked
suspicious but `md5sum` differs for all ten files, so they are real. The community SQLite dumps
use the online backup API properly. Alex's Postgres and PostgREST are bound to `127.0.0.1` only.
Portainer's admin account is initialised. The gluetun kill-switch is holding — nothing is leaking.
All eight tunnel origins answer and four QUIC connections are registered. Certificates are all
long-dated.

One caveat on that last group: `request.plabs.cloud` returns 307 while jellyseerr is functionally
dead. If you ever build uptime monitoring on HTTP status alone, that is exactly what it will miss.

---

## The three things to do first

**1. Get Vaultwarden and Gitea off this machine tonight (item 1).**
It is 356 KB and 269 MB, it takes twenty minutes, and right now the passwords and the
repositories have exactly one copy each and always have. Everything else on this list is
recoverable. This one is not. It is also the only top-three item that needs nothing from anyone —
no drive, no decision, no credential.

**2. Find out what happened to the USB Seagate (item 2).**
Every other backup question depends on the answer. If it is unplugged, the community stack is
five minutes from being protected again. If it is dead, the member database, the private uploads
and `deploy/.env` have had one copy since 05 Aug and the plan changes completely. You cannot fix
items 3, 5 or 6 sensibly without knowing which world you are in — and this is the only step on the
list that requires walking over and looking at the hardware.

**3. Check the Discord alert channel for the 03:11 failure message (item 4).**
Two minutes, and it tells you whether you have any working failure signal on this host at all.
Eight failure notices sat unread in `/var/mail/root` for a week. If the Discord message is also
missing, then every other fix on this list is provisional — because whatever breaks next will
break the same way, quietly, for as long as it takes someone to happen to look.

The common thread: the audits found relatively few things broken and a great many things unable to
say they were broken. Fix the reporting and the rest becomes maintenance.
