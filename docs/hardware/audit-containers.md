# Container audit — plabs-pi (192.168.88.7)

Read-only audit, 2026-08-06 ~21:30 PDT / 2026-08-07 04:30 UTC. Host up 18h22m; Docker
restarted 04:26 UTC, so all uptimes are ~minutes. 32 containers, 29 running, 3 exited.

Two known faults excluded by instruction: the host's link-local IPv6 nameservers (now
fixed at the daemon) and the bot's heartbeat-file health check. Both have look-alikes
below and those *are* reported.

Findings worst first. Everything here was verified live; commands and output are inline.

---

## 1. gluetun cannot hold a VPN tunnel — six containers behind it have no internet, and not one of them says so

**Severity: high. This is the big one.** It is silent by construction: `docker ps` shows
five of the six as `Up`, and the sixth pair as gone-but-unnoticed.

gluetun is not connecting. It loops forever: dial → TLS negotiation times out after 20s →
retry in 15s. `tun0` exists for roughly 5 seconds out of every ~45-second cycle.

Sampled health and tunnel state together for three minutes:

```
$ for i in $(seq 1 20); do
    h=$(sudo docker inspect gluetun --format "{{.State.Health.Status}}/{{.State.Health.FailingStreak}}")
    t=$(sudo docker exec gluetun sh -c "ip link show tun0 >/dev/null 2>&1 && echo UP || echo DOWN")
    echo "$(date +%H:%M:%S) health=$h tun0=$t"; sleep 9; done

21:38:15 health=unhealthy/15 tun0=DOWN
21:38:24 health=unhealthy/17 tun0=DOWN
...
21:39:46 health=unhealthy/33 tun0=UP      <- the only two UP samples in 20
...
21:40:32 health=unhealthy/42 tun0=UP
...
21:41:08 health=unhealthy/50 tun0=DOWN
```

The failing streak climbs without bound (15 → 50 over three minutes, and it was already at
39 when the audit started).

Cause, from the container's own log:

```
$ sudo docker logs gluetun --tail 30
... TCP/UDP: Preserving recently used remote address: [AF_INET]217.138.215.52:4443
... WARN [openvpn] TLS Error: TLS key negotiation failed to occur within 20 seconds
... INFO [openvpn] TLS Error: TLS handshake failed
... INFO [openvpn] SIGTERM[soft,tls-error] received, process exiting
... INFO [vpn] retrying in 15s
```

Earlier in the same boot it was failing differently — credentials rejected outright:

```
... ERROR [openvpn] AUTH: Received control message: AUTH_FAILED
    Your credentials might be wrong
```

So both endpoints it has (`217.138.215.51` and `.52`) are bad: one rejects the
credentials, the other never completes TLS. That pattern — an endpoint list that no
longer matches reality — is what a stale baked-in server list looks like. The image is
`qmcgaw/gluetun:latest`, pulled 5 weeks ago.

**Exposure question: nothing is leaking.** The kill-switch is holding. Traffic is cut off,
not escaping:

```
$ curl -s https://ipinfo.io/ip                              # host
69.53.223.231
$ sudo docker exec sonarr curl -s --max-time 15 https://ipinfo.io/ip
                                                            # (empty — no output at all)
$ sudo docker exec sonarr curl -s -o /dev/null --max-time 20 https://ipinfo.io/ip; echo $?
35                                                          # SSL connect error
$ sudo docker exec sonarr curl -s --max-time 20 http://ipinfo.io/ip; echo $?
52                                                          # empty reply from server
```

During a DOWN window it degrades further — DNS itself stops resolving (`curl` exit 6,
"couldn't resolve host") and `ip link show tun0` returns `can't find device 'tun0'`.

**What it affects.** Everything sharing gluetun's network namespace:

| Container | State | Health check | Reality |
|---|---|---|---|
| sonarr | Up | **none** | no indexers, no downloads |
| radarr | Up | **none** | same |
| prowlarr | Up | **none** | cannot reach any tracker |
| jellyseerr | Up | **none** | cannot reach anything |
| qbittorrent | **Exited (128)** | none | dead, see §2 |
| bazarr | **Exited (128)** | none | dead, see §2 |

Sonarr and radarr are both logging the consequence on a loop — full stack traces every
download-monitoring cycle:

```
$ sudo docker logs sonarr --tail 12
... NzbDrone.Core.Download.Clients.QBittorrent.QBittorrentProxyV2.IsApiSupported(...)
... NzbDrone.Core.Download.TrackedDownloads.DownloadMonitoringService.ProcessClientDownloads(...)
```

**Why nobody noticed.** gluetun's *container* has `RestartCount=0` — the OpenVPN process
inside restarts, the container never does, so Docker's restart machinery stays quiet. The
only signal is the health status, and nothing consumes it. The four `Up` containers have
no health check at all, so they will read healthy forever while doing nothing. This is
precisely the bot-heartbeat shape, repeated four times.

## 2. qbittorrent and bazarr are down and will not come back on their own

**Severity: high**, and invisible — a plain `docker ps` does not list them.

```
$ sudo docker inspect qbittorrent --format "{{json .State}}"
{"Status":"exited","Running":false,"ExitCode":128,
 "Error":"cannot join network of a non running container: 636bf8cb...",
 "FinishedAt":"2026-08-07T04:26:30.711952845Z"}
```

`636bf8cb...` is gluetun. When Docker restarted at 04:26 they tried to attach to gluetun's
namespace before gluetun was up, failed at *creation* time, and exited 128. A
`unless-stopped` policy does not retry a container that fails this way — it is not a
crash-after-start, it is a failure to build the sandbox. They have been down since, and
will stay down until started by hand.

Their published ports still accept TCP, because `docker-proxy` is still listening on
gluetun (`8080` qbittorrent, `6767` bazarr) — so anything probing those ports sees an open
socket and gets nothing. A port check would report these as fine.

## 3. Immich's Postgres health check can never pass — the exact inverse of the bot heartbeat

**Severity: medium-high.** The database is healthy; the check is broken, permanently, in a
way that both cries wolf and hides the one real thing it was written to detect.

```
$ sudo docker inspect immich-postgres --format "{{json .Config.Healthcheck}}"
{"Test":["CMD-SHELL",
  "pg_isready --dbname='immich' --username='postgres' || exit 1;
   Chksum=\"$(psql ... --command='SELECT COALESCE(SUM(checksum_failures), 0) FROM pg_stat_database')\";
   echo \"checksum failure count is \";
   [ \"\" = '0' ] || exit 1"],
 "Interval":300000000000,"StartPeriod":300000000000}
```

Look at the last two clauses. `$Chksum` was interpolated away by Compose at parse time (an
un-escaped `${Chksum}` where `$${Chksum}` was meant). What remains is `echo "checksum
failure count is "` with nothing after it, and `[ "" = '0' ]` — comparing an empty string
to the literal `0`. That is always false, so the check always runs `exit 1`.

Every recorded probe confirms it, and note the output: Postgres is answering fine.

```
$ sudo docker inspect immich-postgres --format "{{json .State.Health}}"
{"Status":"starting","FailingStreak":0,"Log":[
 {"ExitCode":1,"Output":"/var/run/postgresql:5432 - accepting connections\nchecksum failure count is \n"},
 {"ExitCode":1,"Output":"/var/run/postgresql:5432 - accepting connections\nchecksum failure count is \n"},
 ... all five identical, all ExitCode 1 ...
```

Watched live, the streak climbs: `starting streak=0` → `streak=1` → `streak=2`. With a
5-minute interval and a 5-minute start period it reaches `unhealthy` about 20 minutes after
every boot, and stays there. That matches the "Immich Postgres unhealthy" report — and it
is **not** the DNS fault, so fixing DNS did not and will not fix it.

Two costs. It is a permanent false alarm, which trains you to ignore Immich's health
status — so a genuine Immich DB failure will look identical to the noise. And the
`checksum_failures` query, the actual point of the check, is computed and then thrown
away: real page-checksum corruption would never raise anything.

## 4. Pi-hole is blocking 99,558 domains for zero clients

**Severity: medium** (a service you believe is protecting the network, and is not).
Textbook up-but-idle, and its health check cannot detect it.

```
$ sudo docker exec pihole pihole -c -e
   Pi-hole: Active             (Blocking: 99558 sites)
   Blocked: 0%                 (Total: 0 of 0)
  Top Client:                                    <- blank
```

Every query it has ever served came from itself:

```
$ sudo docker exec pihole sh -c "grep -c query /var/log/pihole/pihole.log"
2534
$ sudo docker exec pihole sh -c "grep query /var/log/pihole/pihole.log | grep -v 127.0.0.1 | wc -l"
0
```

All 2,534 are its own health check probing itself every 30s:

```
Aug  6 21:31:16 dnsmasq[208]: query[A] pi.hole from 127.0.0.1
```

The host does not use it either:

```
$ cat /etc/resolv.conf
nameserver 192.168.88.1          # the router, not Pi-hole
```

**The health check is the same shape as the bot's heartbeat.** `dig +short +norecurse
@127.0.0.1 pi.hole` only asks Pi-hole about a name Pi-hole itself owns. It passes whether
Pi-hole has 50 clients or none, and would pass even with upstream resolution completely
broken. It reads `healthy` right now and has told you nothing.

Either point DHCP/clients at it, or stop pretending it is doing a job.

## 5. The Pi's address changed to .7 and several configs still say .9

**Severity: medium.** Silent: each service starts cleanly and only fails when it tries to
use the address.

```
$ hostname -I
192.168.88.7 172.24.0.1 ...
$ ping -c1 -W2 192.168.88.9 && echo yes || echo "NO - unreachable"
NO - unreachable
```

**Gitea** hands out a dead address in every URL it generates:

```
$ sudo grep -E "DOMAIN|ROOT_URL" /DATA/AppData/gitea/data/gitea/conf/app.ini
DOMAIN = 192.168.88.9
SSH_DOMAIN = 192.168.88.9
ROOT_URL = http://192.168.88.9:3002/
$ sudo docker logs gitea | grep AppURL
... [I] AppURL(ROOT_URL): http://192.168.88.9:3002/
```

The web UI works through the tunnel, so this looks fine — but every clone URL shown in the
UI, every webhook target and every redirect Gitea builds points at an unreachable host.
`gitea-mcp` is configured against `.9` as well (`docker inspect gitea-mcp`).

**Jellyseerr** has been failing its Jellyfin sync all day, every five minutes:

```
$ sudo grep '"ip"' /DATA/AppData/jellyseerr/settings.json
  "ip": "192.168.88.9",
$ sudo docker logs jellyseerr --tail 3
[error][Jellyfin API]: Something went wrong while getting library content from the
  Jellyfin server: connect EHOSTUNREACH 192.168.88.9:8097
[error][Jellyfin Sync]: Sync interrupted
```

Confirmed all day in `/DATA/AppData/jellyseerr/logs/.machinelogs-2026-08-07.json` — the
same error at 04:00, 04:05, 04:10, 04:15, 04:20, 04:25, 04:30. Two layers deep: the
address is wrong *and* jellyseerr sits behind the broken VPN, so it could not reach a LAN
host anyway. Fixing gluetun alone will not fix jellyseerr.

## 6. Seventeen of thirty-two containers have no health check at all

**Severity: medium** — this is the reason §1 and §2 went unnoticed.

```
$ sudo docker inspect $(sudo docker ps -aq) \
    --format "{{.Name}}: {{if .Config.Healthcheck}}HAS{{else}}NO HEALTHCHECK{{end}}"
```

No check: `sonarr`, `radarr`, `prowlarr`, `jellyseerr`, `qbittorrent`, `bazarr`,
`jellyfin`, `gitea`, `gitea-mcp`, `portainer`, `plabs-tunnel`, `alex-api`,
`community-transcoder-1`, `crafty`, `searxng`, `flaresolverr`, `jdownloader2`, `downtify`,
`openspeedtest`.

Worth singling out:

- **The four arr containers** — the entire §1 outage would have been caught by one
  outbound HTTP probe on any of them.
- **`plabs-tunnel`** — the single ingress path for all eight public hostnames.
- **`alex-api`** (PostgREST) — it recovers cleanly today (log shows `Attempting to
  reconnect` → `Successfully connected` → `Schema cache loaded`), but PostgREST can hold a
  stale schema cache and answer wrongly rather than fail. Nothing would notice.
- **`community-transcoder-1`** — runs with `NetworkMode=none` and its whole log since
  04:26 is one line, `worker ... polling every 5.0s`, at 0.00% CPU. Probably correct
  (queue is on a shared volume, not the network) but there is no way to distinguish "idle
  because no work" from "poll loop died" — no check, no job counter, no heartbeat.

Of the fifteen that do have a check, three test almost nothing: pihole (§4), the bot
(known), and vaultwarden's `/healthcheck.sh` (reads config off disk, then probes its own
port).

## 7. Cloudflare tunnel: healthy, all eight origins answer — but "answers" is not "works"

**Severity: none for the tunnel itself.** Included because it was asked for, and because
one origin is a trap.

```
$ sudo cat /DATA/AppData/cloudflared-tunnel/config.yml     # ingress
$ for p in 80 3002 2283 8097 5055 8222 9017 8420; do
    printf "port %-5s -> " $p; curl -s -o /dev/null -w "http=%{http_code}\n" --max-time 8 http://localhost:$p/; done
```

| Hostname | Origin | Result |
|---|---|---|
| home.plabs.cloud | :80 (CasaOS) | 200 |
| git.plabs.cloud | :3002 (gitea) | 200 |
| photos.plabs.cloud | :2283 (immich) | 200 |
| media.plabs.cloud | :8097 (jellyfin) | 302 |
| request.plabs.cloud | :5055 (jellyseerr) | 307 — **see below** |
| vault.plabs.cloud | :8222 (vaultwarden) | 200 |
| search.plabs.cloud | :9017 (searxng) | 200 |
| olympus.plabs.cloud | :8420 (community-site) | 200 |

Four QUIC connections registered (phx01, lax05, lax11, phx01), all pre-checks PASS. Fine.

**But `request.plabs.cloud` returns 307 while jellyseerr is functionally dead** (§1 + §5):
it cannot reach Jellyfin and cannot reach the internet. An origin health probe passes; the
service does nothing. If you build uptime monitoring on HTTP status alone, this is exactly
what it will miss.

The one buffer warning is cosmetic: `failed to sufficiently increase receive buffer size
(was: 208 kiB, wanted: 7168 kiB, got: 416 kiB)` — a `net.core.rmem_max` default, minor
throughput impact only.

## 8. Portainer: running correctly, but old and exposed on every interface

**Severity: low.**

```
$ sudo docker logs portainer --tail 20
... starting Portainer | version=2.21.1 build_number=87 image_tag=linux-arm64-2.21.1
... starting HTTPS server | bind_address=:9443
... encryption key file not present | proceeding without encryption key
$ sudo docker port portainer
8000/tcp -> 0.0.0.0:8000   9000/tcp -> 0.0.0.0:9000   9443/tcp -> 0.0.0.0:9443
```

Working. Three notes: version 2.21.1 is 23 months old; plaintext HTTP on `:9000` is
published on all interfaces alongside HTTPS on `:9443`; and its BoltDB sits unencrypted
("proceeding without encryption key"). LAN-only, so low, but it holds credentials for
every environment it manages.

## 9. Stale images, and eleven containers on a moving tag

**Severity: low-medium**, mostly a future-surprise problem.

```
$ sudo docker images --format "{{.Repository}}:{{.Tag}}|{{.CreatedSince}}"
```

Genuinely old and running:

| Image | Age | Note |
|---|---|---|
| `altran1502/immich-server:v1.125.7` | 18 months | plus `immich-machine-learning` same |
| `tensorchord/pgvecto-rs:pg14-v0.2.0` | 18 months | **pgvecto-rs is EOL**; Immich moved to pgvector. Upgrading Immich requires a DB migration — do not do it casually |
| `linuxserver/jellyfin:10.9.6` | 2 years | |
| `pihole/pihole:2024.07.0` | 2 years | Core v5.18.3 — v6 exists |
| `portainer/portainer-ce:2.21.1` | 23 months | |
| `searxng:latest` / `dashy:latest` | 18–23 months | `:latest` that has not moved in ~2 years |
| `jdownloader-2`, `openspeedtest`, `downtify` | 2 years / 17 months | |

**Eleven containers run a `:latest` tag** — gluetun, both cloudflared, vaultwarden,
flaresolverr, crafty, gitea-mcp, jdownloader2, dashy, searxng, and all five
`lscr.io/linuxserver/*`. There is no pinned version anywhere in that set, so the next
`docker compose pull` moves them all by an unknown amount, at once, with no record of what
they were. Note gluetun's 5-week-old `:latest` is the container in §1 with the stale
server list.

`gitea/gitea:1.24` is a moving minor tag too, though far tamer.

## 10. No log rotation configured on any container

**Severity: low now, certain later.**

```
$ sudo docker inspect gluetun --format "{{.HostConfig.LogConfig.Type}} {{json .HostConfig.LogConfig.Config}}"
json-file {}
```

Empty config means no `max-size` and no `max-file` — unbounded, on all 32 containers.
Disk is at 5% (36G of 918G) so there is plenty of runway, but gluetun currently writes a
reconnect cycle every 45 seconds and sonarr/radarr write a full .NET stack trace per
monitoring pass. Those two will grow steadily for as long as §1 is unfixed.

## 11. Cosmetic — noted so they can be dismissed, not chased

- **`cf-login`** — exited 0 two weeks ago, `RestartPolicy=no`. A one-shot login helper that
  completed. Leftover clutter, not a fault.
- **`dashy`** — health check intermittently exceeds its 5s timeout during startup
  (`Health check exceeded timeout (5s)`) then settles to `healthy`. It had settled by the
  end of the audit. Startup noise on a busy Pi.
- **`searxng`** — `WARNING: missing config file: /etc/searxng/limiter.toml` and wikidata
  returning HTTP 403 with `suspended_time=86400`. Wikidata results are unavailable; the
  rest of the engine works (returns 200 through the tunnel). Upstream rate-limiting.
- **`crafty`** — reports 4.10.8 available, running 4.10.7. One patch behind.
- **`community-lavalink-1`** — healthy and serving. Its health check embeds the Lavalink
  password in plaintext in the container config, readable by anyone who can run
  `docker inspect`. Minor hygiene.
- **`community-bot-1` / `community-site-1`** — both healthy and recovered. The bot's
  startup DNS errors and `Event loop is closed` traces are from the known outage; it has
  since logged `logged in as Olympus_Oracle#1029` and `music: connected to Lavalink`. No
  SQLite contention found between the two — grepped both for `database is locked` /
  `OperationalError`, clean.
- **82 dangling images, 10.55 GB reclaimable** (`docker system df`), plus 742 MB build
  cache. Housekeeping.
- **Swap is 195 MiB of 199 MiB used** with load average 5.10 — host-level, worth a glance,
  outside this audit's scope.

---

## Root cause still present on the host

Not re-reporting the DNS fault, but flagging that the host condition behind it is
unchanged:

```
$ cat /etc/resolv.conf
nameserver 192.168.88.1
nameserver fe80::8e86:ddff:fe99:2fcc%eth0
nameserver fe80::8e86:ddff:fe99:2fcc%wlan0
```

The link-local IPv6 nameservers are still being written by NetworkManager. If the fix was
applied at the Docker daemon rather than here, it will survive a daemon restart but not
necessarily a NetworkManager reconfiguration or a change in what the router advertises.

## Suggested order

1. gluetun (§1) — fix credentials and refresh the server list; six containers are dead behind it
2. Start qbittorrent and bazarr (§2) once gluetun holds, and add `depends_on` so they survive the next restart
3. Immich Postgres health check (§3) — escape the variable, or drop the checksum clause
4. The `.9` → `.7` configs (§5) — gitea `app.ini`, jellyseerr `settings.json`, gitea-mcp
5. Decide what Pi-hole is for (§4)
6. Add real health checks to the arr stack and the tunnel (§6)
7. Pin the `:latest` tags (§9) and set `max-size` on the log driver (§10)
