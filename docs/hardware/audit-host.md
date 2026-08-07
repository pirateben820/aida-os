# Host audit — plabs-pi (192.168.88.7)

Read-only audit, 2026-08-06 ~21:30 MST. Raspberry Pi 5, 8 GB, Debian 12 (now
oldstable), kernel 6.6.31+rpt-rpi-2712. Root on a 1 TB Kingston SNV2S1000G NVMe.
Booted 03:06 (~18 h). Nothing was changed.

Scope: host, storage, data. Container-level faults are out of scope except where
they explain a host symptom. The two known faults (host IPv6 nameservers, bot
heartbeat health check) are not re-reported — but finding **5** below is the same
shape as the second one, and finding **1** is the same shape as the first.

---

## 1. CRITICAL — the community/bot backup has been failing since 03:11 today, and its only repository no longer exists

The primary restic repository is on a USB Seagate drive. **That drive is not
attached.**

```
$ sudo tail /var/mail/root
2026-08-06T10:10:55Z [backup] backing up to primary (USB) repo: /DATA/usb-seagate/restic-community
Fatal: unable to open config file: stat /DATA/usb-seagate/restic-community/config: no such file or directory
Is there a repository at the following location?
/DATA/usb-seagate/restic-community
2026-08-06T10:10:55Z [backup] ERROR: restic backup to primary repo failed (is it initialized? ...)

$ lsblk
nvme0n1     259:0    0 931.5G  0 disk
├─nvme0n1p1 259:1    0   512M  0 part /boot/firmware
└─nvme0n1p2 259:2    0   931G  0 part /
                                   # no sd* — no USB block device at all

$ sudo dmesg -T | grep -iE 'sd[a-z]|uas|usb-storage'
[Thu Aug  6 03:06:33 2026] usbcore: registered new interface driver uas
[Thu Aug  6 03:06:33 2026] usbcore: registered new interface driver usb-storage
                                   # drivers loaded, no device ever enumerated

$ mount | grep usb-seagate      # (no output — nothing mounted there)
$ cat /etc/fstab
UUID=1A98069498066F17 /DATA/usb-seagate ntfs-3g defaults,nofail,uid=1000,gid=1000,umask=022 0 0
```

`nofail` is why the boot said nothing. `/DATA/usb-seagate` is now an ordinary
empty directory on the root filesystem.

**Last good snapshot: `e0fcd67e`, 2026-08-05 03:00:01.** Every run since has
aborted. This repo held the *only* copies of `community.db` (members,
entitlements, link requests), the private uploads, `config/`, and `deploy/.env`
(Discord bot token, session and IP-hash keys, Lavalink password).

**Severity: highest in this audit.** The site and bot's data currently has one
copy — the live one. The drive is either unplugged, dead, or lost its
enclosure/power. Establish which before anything else; if the drive itself
failed, the last two days of restic history went with it.

## 2. CRITICAL — the offsite copy has never run once, and by design cannot run while #1 is broken

Two independent reasons, both silent:

```
$ sudo awk -F= '/^RESTIC_REPO_OFFSITE=/{print "len=" length($2)}' /DATA/AppData/community/deploy/.env
len=0                                    # the variable is present but EMPTY
```

So `backup.sh`'s guard at line 170, `if [ -n "${RESTIC_REPO_OFFSITE:-}" ]`, has
always been false. Confirmed in the Aug 5 log, on a run that otherwise
*succeeded*:

```
2026-08-05T10:00:04Z [backup] RESTIC_REPO_OFFSITE not set -- skipping optional offsite backup (primary/USB only this run)
2026-08-05T10:00:04Z [backup] backup run complete
```

Note the last line: the run reports **complete** while having written exactly one
copy, to a single USB drive, in the same room as the Pi.

Second reason — the ordering is fatal. The primary write and its prune both
`die()` on failure (lines 161 and 167), and the offsite block is line 170:

```
restic -r "$RESTIC_REPO_USB" ... backup ... || die "restic backup to primary repo failed ..."
restic -r "$RESTIC_REPO_USB" ... forget --prune ... || die "restic forget --prune failed on primary repo"
# --- offsite target: optional, DB dump + config only, NEVER uploads ---
if [ -n "${RESTIC_REPO_OFFSITE:-}" ]; then
```

So the offsite copy — the one that survives the building — is gated behind the
health of the local USB drive. The single most likely cause of needing offsite
is the exact condition that skips it. Setting `RESTIC_REPO_OFFSITE` alone will
not fix this while the USB is missing; the offsite write has to move ahead of
the primary, or the primary failure has to become non-fatal.

**Net position: there are zero off-machine copies of anything on this host.**

## 3. CRITICAL — Vaultwarden and Gitea are not backed up at all

Nothing references them. Not in root's crontab, not in `pirateben`'s, not in
`/etc/cron.d`, not in any systemd unit, and not in any of the three backup
scripts.

```
$ sudo grep -rlniE 'vaultwarden|gitea|immich' /home/pirateben/*.sh /home/pirateben/alex/*.sh /DATA/AppData/community/scripts/*.sh
(no matches)

$ sudo systemctl list-units --all | grep -iE 'backup|borg|restic|duplicat|rsnap|snapshot'
  dpkg-db-backup.service / .timer     # Debian's own dpkg database, not yours

$ sudo du -sh /DATA/AppData/vaultwarden /DATA/AppData/gitea
356K    /DATA/AppData/vaultwarden
269M    /DATA/AppData/gitea
```

The only Gitea artifact anywhere is a one-off, three weeks stale:

```
$ sudo ls -la /DATA/
-rw-r--r--  1 root root  49316 Jul 17 01:39 gitea-backup-20260717.tar.gz
```

Vaultwarden is a password manager. Its 356 KB is the least replaceable data on
the machine and it has exactly one copy. Gitea holds the repositories. Immich
and Pi-hole are likewise uncovered (Immich at least is photo data that may exist
elsewhere; assume nothing).

**Only two of the four data stores you asked about are backed up at all.** Alex
and community are. Vaultwarden and Gitea are not.

## 4. HIGH — the backup's failure alarm is delivered somewhere nobody looks, and cannot report its own failure

Two channels, both weak.

`MAILTO=root` in root's crontab. Postfix *is* installed (contrary to the comment
in `alert.sh`, which asserts the Pi has no MTA), so the mail is delivered — to
the local spool, and no further:

```
$ sudo grep -c '^From ' /var/mail/root
8
$ sudo grep -E '^(From |Subject:)' /var/mail/root | tail -2
From root@plabs-pi  Thu Aug  6 03:11:08 2026
Subject: Cron <root@plabs-pi> APP_DIR=/DATA/AppData/community /DATA/AppData/community/scripts/backup.sh
```

Eight unread messages sitting in `/var/mail/root`, including today's failure.
Nothing forwards them off the box; there is no `/root/.forward` and no alias.

The second channel, `scripts/alert.sh`, posts to Discord and *is* configured
(`ALERT_CHANNEL_ID` is set, non-empty). But every error path in it is swallowed
by design:

```
[ -n "$TOKEN" ] || exit 0
[ -n "$CHANNEL" ] || exit 0
PAYLOAD="$(python3 - ... )" || exit 0
curl -sS -o /dev/null -m 20 ... || true
exit 0
```

`curl -o /dev/null` with `|| true` and a hard `exit 0`: if Discord returns 401,
403, 404, or the network is down, the alerter reports success. The rationale in
its header comment is sound — an alerter that fails the script it reports on is
worse — but the result is an alarm with no self-check. **Nothing on this host
proves the Aug 6 failure alert actually reached Discord.** Verify by looking in
the channel; if it is not there, the backup has been failing with no signal at
all.

## 5. HIGH — the nightly uploads tarball has been 143 bytes every night since Jul 29

This is the "healthy while doing nothing" shape, in the backup path.

`backup-community.sh` archives the wrong directory. It tars
`/DATA/AppData/community/uploads`, which holds an empty `private/` and nothing
else. The real uploads are in the Docker volume — which the *other* script
(`backup.sh`) correctly targets as
`/var/lib/docker/volumes/community_community-data/_data/uploads/private`.

```
$ sudo ls -la /DATA/AppData/community/uploads/
drwxr-xr-x  2 pirateben pirateben 4096 Jul 24 07:12 private     # empty

$ sudo du -sh /var/lib/docker/volumes/community_community-data/_data/uploads
7.2M    ...                                                      # the real data

$ sudo ls -la /DATA/backups/community/
-rw-r--r-- 1 pirateben pirateben   143 Jul 29 03:40 uploads-2026-07-29.tar.gz
-rw-r--r-- 1 pirateben pirateben   143 Jul 30 03:40 uploads-2026-07-30.tar.gz
   ... every single day ...
-rw-r--r-- 1 pirateben pirateben   143 Aug  6 03:40 uploads-2026-08-06.tar.gz
```

143 bytes is an empty gzipped tar. Byte-identical for nine consecutive days. The
script exits 0, cron is happy, the file is created on schedule and has a
plausible name. 7.2 MB of member uploads have never been in this backup.

The database half of the same script *is* correct — `community-*.db.gz` grows
(6.8 KB → 27.3 KB) and uses SQLite's online backup API properly.

## 6. HIGH — every surviving backup is on the same disk as the data it protects

With the USB gone (#1) and offsite never configured (#2), what remains is:

```
$ mount | grep -E '^/dev'
/dev/nvme0n1p2 on / type ext4 (rw,noatime)
/dev/nvme0n1p1 on /boot/firmware type vfat (...)
```

`/DATA` is not a mount — it is a directory on `nvme0n1p2`. So
`/DATA/backups/alex/*.dump` and `/DATA/backups/community/*.db.gz` live on the
same filesystem, same partition, same physical NVMe as the live Postgres and
SQLite they are copied from. They defend against a bad migration or a wrong
`DELETE`. They defend against nothing else. `backup-community.sh` says so in its
own header ("GAP, stated plainly... Copy /DATA/backups somewhere else as well"),
and that has not been done.

The Alex dumps themselves are running cleanly — 10 days retained, 14-day policy,
log all `ok`:

```
$ sudo tail -3 /DATA/backups/alex/backup.log
2026-08-04T03:17:01-07:00 ok 216K
2026-08-05T03:17:01-07:00 ok 216K
2026-08-06T03:17:01-07:00 ok 216K
```

**Minor thing worth a glance:** those dumps are byte-identical (218392 bytes) for
Aug 2 through Aug 6 — five days. `pg_dump -Fc` is compressed, so identical size
across five days points to identical content. That is fine if Alex genuinely had
no writes that week; it is worth confirming rather than assuming, because "the
dump succeeds and captures nothing" is the same failure as #5. Low confidence,
cheap to check.

---

## 7. MEDIUM — Docker cannot enforce a memory limit on any of the 31 containers

The memory cgroup controller is not enabled on this kernel:

```
$ cat /sys/fs/cgroup/cgroup.controllers
cpuset cpu io pids                       # no "memory"

$ cat /boot/firmware/cmdline.txt
console=serial0,115200 console=tty1 root=PARTUUID=a1194d87-02 rootfstype=ext4 fsck.repair=yes rootwait cfg80211.ieee80211_regdom=US
                                         # no cgroup_enable=memory cgroup_memory=1

$ sudo docker info | grep -i warning
WARNING: No memory limit support
WARNING: No swap limit support
```

Two consequences. First, any `mem_limit` / `deploy.resources` in your compose
files is being silently ignored — one leaking container can consume all 8 GB and
take the host down, and the kernel OOM killer will pick a victim by heuristic
rather than by whose limit was breached. Second, there is no per-container
accounting at all, which is why this is useless for diagnosis:

```
$ sudo docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.MemPerc}}'
vaultwarden 0B / 0B 0.00%
sonarr 0B / 0B 0.00%
...all 31 identical...
```

When the box next runs out of memory you will have no way to tell which
container did it. Fixing requires appending `cgroup_enable=memory cgroup_memory=1`
to `cmdline.txt` and rebooting.

## 8. MEDIUM — swap is 200 MB and 99 % consumed, but the machine is not currently thrashing

```
$ free -h
               total        used        free      shared  buff/cache   available
Mem:           7.9Gi       3.7Gi       1.5Gi       206Mi       2.9Gi       4.1Gi
Swap:          199Mi       197Mi       2.7Mi

$ cat /proc/swaps
/var/swap    file    204784    202016    -2
$ grep CONF_SWAPSIZE /etc/dphys-swapfile
CONF_SWAPSIZE=200                        # Raspberry Pi OS default, never raised
```

To answer the question directly — **no, it is not thrashing now**, and the
earlier "88 MB free" reading was almost certainly pre-restart:

```
$ grep -E 'pswpin|pswpout|pgmajfault' /proc/vmstat
pswpin 6040
pswpout 25018                            # ~98 MB paged out in 18 h — low
pgmajfault 42480
$ sudo journalctl -k | grep -ic 'out of memory|oom-kill'
0                                        # zero OOM kills, this boot or the last four days
$ cat /proc/loadavg
0.68 2.12 1.57 2/1888                    # 4 cores; the 5.37 seen earlier was my own audit
```

4.1 GB available and 2.9 GB of reclaimable cache. Real memory consumers, for the
record (RSS, KB): two JVMs at 394 MB and 285 MB (Lavalink / Gitea-adjacent),
immich 269 MB + immich-api 182 MB, jellyfin 263 MB, gunicorn 218 MB (the site),
uvicorn 183 MB, the three arr apps ~200/162/158 MB, gitea 155 MB.

The real problem is headroom, not current usage: 2.7 MB of free swap means the
kernel has no slack to page out an idle container when something spikes, and #7
means nothing will be contained when it does. `/proc/sys/vm/swappiness` is 60.
Raising `CONF_SWAPSIZE` to 2048 would give the machine somewhere to go.

## 9. MEDIUM — the NVMe's second sensor is at 78 °C, past the drive's own warning threshold, and the drive will never report it

Both sensors, as asked:

```
$ sudo smartctl -a /dev/nvme0
Warning  Comp. Temp. Threshold:     75 Celsius
Critical Comp. Temp. Threshold:     85 Celsius
Temperature:                        53 Celsius     <-- composite
Temperature Sensor 1:               63 Celsius
Temperature Sensor 2:               78 Celsius     <-- 3 C over the warning threshold
Temperature Sensor 3:               53 Celsius
Warning  Comp. Temperature Time:    0
Critical Comp. Temperature Time:    0
Thermal Temp. 1 Transition Count:   1
Thermal Temp. 1 Total Time:         28799

$ for f in /sys/class/hwmon/hwmon*/; do ... done
nvme temp1_input 51850
nvme temp2_input 62850
nvme temp3_input 77850                   # 77.85 C, confirms sensor 2 independently
cpu_thermal temp1_input 68850
```

This is a quiet one and it is the same class of defect as the bot's heartbeat.
`Warning Comp. Temperature Time: 0` reads as "this drive has never been too
hot" — but the counter is driven by the **composite** temperature (53 °C), which
is the value compared against the 75 °C threshold. The controller hotspot at
78 °C never touches it. So every monitoring tool that reads `Temperature:` or
the warning counter will report this drive as cool, indefinitely.

`Thermal Temp. 1 Total Time: 28799` (8 hours) shows the drive has already spent
real time in thermal management. Kingston SNV2S1000G, critical at 85 °C — 7 °C
of margin, in a metal case with no airflow, and it is not summer-peak right now.

Otherwise the drive is healthy and this is not an imminent failure:

```
Critical Warning:                   0x00
Available Spare:                    100%   (threshold 10%)
Percentage Used:                    1%
Media and Data Integrity Errors:    0
Error Information Log Entries:      0
Data Units Read:                    385,748 [197 GB]
Data Units Written:                 9,520,534 [4.87 TB]
Power On Hours:                     9,159
Power Cycles:                       75
Unsafe Shutdowns:                   49
```

Two notes on those numbers. Writes exceed reads 25:1 (4.87 TB vs 197 GB) —
about 530 MB/h sustained, consistent with 31 containers logging and a Postgres;
at 1 % endurance used after 9,159 h there is no wear concern, but it is why the
controller is hot. And **49 unsafe shutdowns across 75 power cycles** — two
thirds of this machine's power-offs were not clean, which ties directly to #10.

Airflow or a heatsink on the NVMe is the fix. Monitoring should read sensor 2
(`/sys/class/hwmon/hwmonN/temp3_input`), not the composite.

## 10. MEDIUM — undervoltage and throttling have both occurred this boot

```
$ vcgencmd get_throttled
throttled=0x50000        # bit 16 = under-voltage HAS occurred
                         # bit 18 = throttling HAS occurred
$ vcgencmd measure_temp
temp=68.6'C

$ sudo dmesg -T --level=err,crit,alert,emerg
[Thu Aug  6 04:48:32 2026] hwmon hwmon4: Undervoltage detected!
[Thu Aug  6 04:48:34 2026] hwmon hwmon4: Voltage normalised
```

That is the *only* error-level kernel message in the entire log — worth saying
plainly, because it means the kernel log is otherwise clean: no NVMe I/O errors,
no PCIe AER events, no ext4 errors, no USB resets. A 2-second dip, recovered.

But a Pi 5 running an NVMe plus a powered USB drive draws close to the limit of
an undersized supply, and 49 unsafe shutdowns (#9) is the historical signature of
this happening repeatedly. If the USB Seagate in #1 was bus-powered, marginal
supply is a plausible common cause for both. Check the PSU is a genuine 27 W
USB-C unit.

## 11. MEDIUM — nothing is applying updates, but a timer makes it look like something is

```
$ systemctl is-enabled unattended-upgrades
Failed to get unit file state for unattended-upgrades.service: No such file or directory
$ cat /etc/apt/apt.conf.d/20auto-upgrades
cat: /etc/apt/apt.conf.d/20auto-upgrades: No such file or directory

$ systemctl list-timers | grep apt
Fri 2026-08-07 06:55:01 MST  apt-daily-upgrade.timer   apt-daily-upgrade.service
Fri 2026-08-07 09:01:22 MST  apt-daily.timer           apt-daily.service
```

`apt-daily-upgrade.timer` is active and fires nightly. It invokes
`unattended-upgrade`, which is not installed — so it does nothing, successfully,
every night. `systemctl list-timers` shows a healthy patching schedule that
patches nothing.

Meanwhile:

```
$ apt list --upgradable | wc -l    # hundreds, including:
udisks2/oldstable,oldstable-security 2.9.4-4+deb12u2 arm64 [upgradable from: 2.9.4-4]
util-linux/oldstable 2.38.1-5+deb12u3 [upgradable from: 2.38.1-5+deb12u1]
udev/oldstable 252.39-1~deb12u2 [upgradable from: 252.26-1~deb12u2]
tzdata/oldstable 2026b-0+deb12u1 [upgradable from: 2024a-0+deb12u1]
```

Security-pocket packages are among them. Note `oldstable` throughout — Debian 12
is a release behind, so this host is heading toward the end of its security
window. `tzdata` two years stale is its own small hazard on a box whose cron
schedule and log timestamps depend on correct DST rules.

**No reboot is pending:**

```
$ ls /var/run/reboot-required* /run/reboot-required*
ls: cannot access ...: No such file or directory
```

— but that is only because nothing has installed a kernel. With
`unattended-upgrades` absent, the `reboot-required` flag will never be written
either, so that check will keep reading "clean" no matter how far behind the
kernel gets.

## 12. MEDIUM — media downloads now land on the root filesystem, under the missing mountpoint

Because the USB drive is absent and `nofail` let the boot continue, anything
writing to `/DATA/usb-seagate/...` writes to the **root NVMe** instead:

```
$ sudo ls -la /DATA/usb-seagate/
drwxr-xr-x  2 pirateben pirateben 4096 Aug  6 00:56 download
drwxr-xr-x  6 root      root      4096 Aug  6 01:09 medialibrary
$ sudo du -sh /DATA/usb-seagate/*
4.0K    /DATA/usb-seagate/download
20K     /DATA/usb-seagate/medialibrary
```

Currently trivial — only because the arr stack is down (#13). If it comes back
before the drive does, Sonarr/Radarr/jDownloader will write media into the root
filesystem. There is no separate partition and no quota to stop them:

```
$ df -h /
/dev/nvme0n1p2  918G   36G  836G   5% /
```

836 GB of runway, so not urgent — but the failure mode is a full root filesystem,
which takes every one of the 31 containers down at once, along with Postgres and
SQLite mid-write. This is the mechanism by which a missing backup disk becomes an
outage.

**Space and inodes are otherwise fine everywhere:**

```
$ df -h                        $ df -i
/dev/nvme0n1p2  918G  36G  836G  5% /        58042608 inodes, 907701 used  (2%)
/dev/nvme0n1p1  510M   64M  447M 13% /boot/firmware
tmpfs           4.0G     0  4.0G  0% /dev/shm
```

## 13. LOW-MEDIUM — two failed systemd units, one of which disagrees with reality

```
$ systemctl --failed
● arr-stack.service                  loaded failed failed arr media stack (gluetun VPN + arr apps)
● NetworkManager-wait-online.service loaded failed failed Network Manager Wait Online

$ systemctl status arr-stack
Active: failed (Result: exit-code) since Thu 2026-08-06 02:43:11 MST; 18h ago
Aug 06 02:43:11 plabs-pi docker[9425]: dependency failed to start: container gluetun is unhealthy
```

`arr-stack` is collateral from the DNS outage — gluetun could not resolve its VPN
endpoint at 02:43 and its healthcheck failed, so the compose unit aborted. The
containers are running *now* via Docker's own restart policy (sonarr, radarr,
prowlarr all appear in `docker stats`), so the service works while systemd
believes it is dead. The unit has `Restart=` unset and will not retry; it stays
`failed` until someone looks, and nothing alerts on `systemctl --failed`.

`NetworkManager-wait-online` failing is close to cosmetic in effect but is the
reason `network-online.target` was reached by timeout rather than by actual
readiness — which matters for #14.

## 14. LOW-MEDIUM — the clock is wrong for the first ~53 minutes of every boot

There is an RTC (`/dev/rtc0`, Pi 5 has one) but no battery cell, so it comes up
meaningless and `fake-hwclock` seeds it from the last recorded timestamp:

```
$ timedatectl
System clock synchronized: yes      NTP service: active
Local time: Thu 2026-08-06 21:30:20 MST      RTC time: Fri 2026-08-07 04:30:20
$ cat /etc/fake-hwclock.data
2026-08-07 04:17:01

$ sudo journalctl -b -u systemd-timesyncd
Aug 06 02:17:01  Starting systemd-timesyncd.service...
Aug 06 02:17:02  System clock time unset or jumped backwards, restoring from recorded timestamp: Thu 2026-08-06 02:41:38 MST
Aug 06 03:10:22  Contacted time server 204.2.134.172:123 (0.debian.pool.ntp.org).
Aug 06 03:10:22  Initial clock synchronization to Thu 2026-08-06 03:10:22.680975 MST.
Aug 06 03:15:43  Timed out waiting for reply from 204.2.134.172:123 ...  (x4 servers)
Aug 06 19:24:21  Contacted time server 158.51.99.19:123
```

Real NTP did not land until **03:10:22 — 53 minutes after timesyncd started**,
and the four consecutive timeouts at 03:15 are the container-DNS window bleeding
into host time sync. The clock is correct now.

What depends on time being right at boot, in dependency order:

- **TLS certificate validation.** A clock in the past or future makes every
  `notBefore`/`notAfter` check fail. That is the Cloudflare tunnel, `apt`,
  restic to any TLS endpoint, and the Discord gateway handshake — including the
  one `alert.sh` needs to tell you the backup broke (#4). During those 53
  minutes the alerting path is unreliable by construction.
- **Cron.** Observable in this very boot: the 03:00 root backup did not run at
  03:00, it ran at **03:10:55**, immediately after the step —
  `CRON[15155]: (root) CMD (APP_DIR=... backup.sh)`. A backward step can re-run a
  job; a forward step skips it silently. Your three backup jobs sit at 03:00,
  03:17 and 03:40, squarely in the window.
- **Log correlation.** Boot IDs already overlap —
  `journalctl --list-boots` shows boot `-1` ending 02:42 while boot `0` starts
  02:17. Any incident timeline spanning a boot is untrustworthy.

Mitigation is ordering, not hardware: make the backup units depend on
`time-sync.target`, or move the jobs later. A £2 RTC battery also fixes it
outright.

## 15. LOW — journald is at 3.9 GB and Docker has no log rotation

```
$ sudo du -sh /var/log
4.0G    /var/log
$ sudo journalctl --disk-usage
Archived and active journals take up 3.9G in the file system.

$ cat /etc/docker/daemon.json
{
  "dns": ["192.168.88.1", "1.1.1.1"]
}
```

No `log-opts` — so the `json-file` driver is unbounded across all 31 containers.
No single container log exceeds 50 MB yet (`find ... -size +50M` returns
nothing), and journald's own default cap is 10 % of the filesystem (~90 GB), so
with 836 GB free this is a slow burn, not a threat. Worth capping
(`"log-opts": {"max-size": "10m", "max-file": "3"}` and `SystemMaxUse=1G`) the
next time the daemon is touched for another reason — not on its own.

`fstrim.timer` is active and running weekly; last run Aug 3 completed cleanly.

---

## What I would do, in order

1. **Find the USB Seagate.** Everything in #1 and #2 hangs off it. Is it
   unplugged, unpowered, or dead? If dead, the community stack has had one copy
   of its data since Aug 5.
2. **Set `RESTIC_REPO_OFFSITE` to a real B2/S3 target and move the offsite write
   *ahead* of the primary** — or make the primary failure non-fatal. Right now
   the local disk gates the remote copy.
3. **Add Vaultwarden and Gitea to a backup.** Neither has ever been backed up.
   Vaultwarden is 356 KB; there is no excuse for it not being in the offsite repo
   tonight.
4. **Fix the uploads path in `backup-community.sh`** to the Docker volume, and
   assert non-empty output — 143 bytes for nine days should have failed loudly.
5. **Check the Discord alert channel** for the Aug 6 03:11 message. If it is not
   there, #4 is worse than stated and you have had no failure signal at all.
6. Then the host items: airflow over the NVMe (#9), verify the PSU (#10),
   `cgroup_enable=memory` + a larger swapfile (#7, #8), install
   `unattended-upgrades` (#11).

## What is fine, so it does not get re-audited

Disk space and inodes on every filesystem (5 % and 2 %). NVMe wear (1 % used,
100 % spare, zero media errors, zero error-log entries). Kernel log clean of all
storage, PCIe, USB and ext4 errors. Zero OOM kills. Not thrashing. NTP synced
and correct. `fstrim` running. No reboot pending. Alex's Postgres dumps running
correctly with working retention, and the community SQLite dumps using the online
backup API properly — the two scripts that do run, run their database halves
right.
