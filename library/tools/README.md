# Alex — the inventory scanner

`scan_inventory.py` tells Alex what is already on a machine, so that nothing
gets downloaded twice and a person can check what we have without asking anyone.

The Pi runs Sonarr, Radarr, qBittorrent, jdownloader, Immich and Jellyfin. None
of them knows what the others already pulled. Alex is the thing that knows, and
this script is how Alex finds out.

It needs `library/sql/005_inventory.sql` applied. It writes through the guard
functions in that file — `record_holding()` and `record_missing()` — and never
touches the tables directly.

It checks that the schema is there **before** it starts walking, and says so if
it is not. Finding that out after an hour of hashing films would be an hour
nobody gets back.

---

## What it does to your files: nothing

It opens files for reading and it stats directories. **It never writes, moves,
renames or deletes anything on disk.** There is no flag that makes it do so, and
there is no code path in it that can.

The only two things it changes are rows in Alex, and its own cache file.

Marking something gone does not delete the row — `present` becomes false and the
row stays. "We used to have this and it went" is worth knowing, and it is what
stops the next sweep deciding the gap needs re-downloading.

---

## Requirements

Python 3.11 or newer, standard library only. Nothing to install.

3.11 is a real floor, not a preference: it is the version that added
`hashlib.file_digest`, which is what streams a 40 GB film through a 256 KiB
buffer instead of into memory.

It reaches Postgres one of two ways and tells you which in the banner:

| Path | When | Notes |
|---|---|---|
| **psycopg** | `import psycopg` or `import psycopg2` works | Preferred. Parameters bound server-side. |
| **psql** | no psycopg module | Shells out. Works through `docker exec`. |

Neither is a hard requirement. If the Pi has no psycopg and no psql on the host,
point it at the container:

```bash
--psql 'docker exec -i alex-db psql'
```

The `-i` matters — batches are fed in on stdin.

---

## Running it on the Pi

```bash
ssh pi
cd ~/alex            # or wherever this repo is checked out
```

The database defaults match `library/deploy/docker-compose.yml`: `127.0.0.1`,
port `5433`, database `alex`, user `postgres`. Override with `--dsn` or the
usual `PGHOST` / `PGPORT` / `PGUSER` / `PGDATABASE`.

The password comes from `PGPASSWORD`, `ALEX_DB_PASSWORD` or `~/.pgpass` — never
from the command line, because a command line is visible in `ps` to every user
on the box.

### Look first

```bash
export ALEX_DB_PASSWORD='...'          # same value as ~/alex/deploy/.env
python3 library/tools/scan_inventory.py --dry-run --host plabs-pi /DATA/Media
```

`--dry-run` walks and hashes and tells you exactly what it would do, and writes
nothing to Alex or to its own cache. **Dry run is OFF by default** — without the
flag, the script writes. Use it the first time you point at anything.

### Then do it

```bash
python3 library/tools/scan_inventory.py --host plabs-pi /DATA/Media
```

The first run over a large media library is slow, because it reads every byte of
every file. Subsequent runs are fast — see *Why the second run is quick*, below.

### And read it back, as a person

```bash
python3 library/tools/scan_inventory.py --report
```

No walking, no writes, no models. It prints what Alex holds: how much, by kind,
by machine, the biggest things, what is duplicated and how much that is costing,
and what has gone. Add `--host plabs-pi` to narrow it to one machine.

---

## What to point it at

Check the real paths before trusting this table — CasaOS moves things and app
names differ between installs:

```bash
docker inspect --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' \
  jellyfin qbittorrent immich_server 2>/dev/null
lsblk -o NAME,SIZE,MOUNTPOINT
```

| Point at | Why |
|---|---|
| the media library (Jellyfin's, usually under `/DATA/Media`) | The big one. This is where "did we already grab this?" pays for itself. |
| `/DATA/Downloads` and the qBittorrent / jdownloader complete folders | Where the same film lands a second time under a different name. |
| Immich's `upload/library` and `upload/upload` | Photos. Immich has its own dedupe; Alex is what makes it visible next to everything else. |
| `/DATA/AppData` **only if you mean it** | Thousands of tiny config files. Big, slow, and not knowledge. |

Do **not** point it at `/` on the Pi. Start narrow, widen when it is proving
useful.

Skip Immich's derivative folders — they are regenerated from the originals and
recording them tells you nothing:

```bash
--exclude thumbs --exclude encoded-video --exclude profile
```

Partial downloads are already excluded by default (`*.part`, `*.!qB`,
`*.crdownload`, `*.aria2`, and the rest), along with `.git`, `node_modules`,
`@eaDir`, `.Trash*`, `lost+found` and the other junk. See the whole list:

```bash
python3 library/tools/scan_inventory.py --show-excludes
```

---

## A config file, so it is the same every time

```
# /etc/alex/scan.conf
host = plabs-pi
confirm-every-days = 7
exclude = thumbs
exclude = encoded-video

/DATA/Media
/DATA/Downloads
/DATA/AppData/immich/upload/library
```

A line with an `=` is a setting, named after the long flag without the dashes.
Anything else is a directory to scan. `#` starts a comment. Anything given on
the command line wins over the file.

```bash
python3 library/tools/scan_inventory.py --config /etc/alex/scan.conf
```

---

## Why the second run is quick

The scanner keeps a small SQLite cache — by default
`~/.local/state/alex/scan_inventory.sqlite3` — holding, per path, the size, the
modification time and the digest it computed. On the next run a file whose size
**and** mtime both match is not opened at all.

On a media library this is the difference between hours and minutes, and it is
the single most important thing in the script.

What it trades away, plainly: a file whose contents change while its size and
mtime stay identical is missed. That takes deliberate effort to arrange. When
you want certainty instead of speed:

```bash
python3 library/tools/scan_inventory.py --rehash /DATA/Media
```

The cache is a cache and never a source of truth. Delete it and the next run
re-hashes everything and reaches exactly the same answer, slowly:

```bash
rm ~/.local/state/alex/scan_inventory.sqlite3
```

Note that it lives under the home directory of whoever runs the scan. Run it as
the same user every time, or pass `--state` explicitly, or `sudo` will quietly
give you a second empty cache and a very slow night.

Unchanged files are still re-confirmed to Alex every `--confirm-every-days`
(default 7) so `last_checked_at` does not drift forever. That is a cheap upsert,
not a re-read.

---

## How often

Nightly, off-peak. It is I/O bound, and the Pi has other jobs.

```cron
# /etc/cron.d/alex-scan
30 3 * * *  pirateben  ALEX_DB_PASSWORD=... /usr/bin/python3 /home/pirateben/alex/library/tools/scan_inventory.py --config /etc/alex/scan.conf --quiet >> /var/log/alex-scan.log 2>&1
```

`--quiet` drops the summary but **never** suppresses warnings. A disk that did
not mount, or a file that could not be read, still reaches the log.

After a big import, run it by hand rather than waiting.

---

## Safety: what stops it wrecking the register

Three guards, and they exist because the failure they prevent is much worse than
the failure they cause.

**A root that is completely empty is treated as a disk that did not mount, not
as a folder that was emptied.** An unmounted mountpoint lists as an empty
directory rather than failing, so without this a loose USB cable would mark an
entire media library gone. If a root has *any* entries in it, the sweep runs
normally — so a genuinely deleted file is still noticed.

**Nothing is marked missing without checking the disk first.** A path is only a
candidate once the filesystem says it is not there. Adding a new `--exclude`
therefore cannot mark anything missing: the files are still on the disk, we just
did not look at them.

**No more than `--missing-limit` locations go missing in one run** (default
1000). Past that it refuses, tells you the real number, and changes nothing:

```
! 4210 paths look gone, which is more than --missing-limit 1000. Marking none
  of them. If a disk really was emptied, re-run with --missing-limit 4210.
```

A partial walk — `--max-files`, or Ctrl-C — never marks anything missing at all.
Interrupting is safe: every batch is one transaction, hashing done so far is
already cached, and running it again carries on.

---

## Reading the summary

```
  host             plabs-pi
  roots            2 walked, 3,914 directories, in 6m 12s
  files seen       48,213  (2.9 TiB)
    hashed         612  (41.2 GiB) — new or changed since the last scan
    unchanged      47,601  — size and mtime matched, not re-read
    skipped        184  (excluded 171, symlinks 9, under --min-size 4)

  wrote            616 calls to record_holding / record_missing
  new holdings     598  (Alex now knows 12,431 distinct things)
  new locations    604  (13,002 in total)
  gone missing     12 locations marked not present (the rows are kept)

  duplicates       37 things held more than once, 41 extra copies, 88.4 GiB wasted
                      18.2 GiB  Some Film (2019) 2160p.mkv
                                /DATA/Media/Films/Some Film (2019) 2160p.mkv
                                /DATA/Downloads/Some.Film.2019.2160p.mkv
```

`duplicates` is what the owner actually wants to see: the same bytes sitting in
more than one place, and what that is costing. The scan reports what it saw this
run; `--report` gives the fleet-wide figure, across every machine that has ever
been scanned.

Exit codes: `0` fine, `1` a database error, `2` bad arguments, `130`
interrupted.

---

## Checking it by hand, without the script

The whole point of 005 is that a person can ask these questions directly.

```bash
psql -h 127.0.0.1 -p 5433 -U postgres -d alex
```

Do we already have this exact file? Paste `sha256sum` output straight in,
filename and all:

```bash
psql -h 127.0.0.1 -p 5433 -U postgres -d alex \
  -c "select * from have_we_got('$(sha256sum /DATA/Media/film.mkv)')"
```

No rows means no. Rows means yes, and they say where.

What have we got, and where:

```sql
select what, kind, size, host, path, present from inventory
 order by size_bytes desc nulls last limit 20;

select what, host, path, last_checked_at from inventory where present = false;
```

Anything stored twice? This must always return no rows — it is the promise of
the whole design, written as a query:

```sql
select sha256, count(*) from holdings group by sha256 having count(*) > 1;
```

The same bytes at more than one path, which is the disk actually being wasted:

```sql
select h.title, count(*) as copies,
       pg_size_pretty((count(*) - 1) * h.size_bytes) as wasted
  from holding_locations l join holdings h on h.id = l.holding_id
 where l.present
 group by h.id, h.title, h.size_bytes
having count(*) > 1
 order by (count(*) - 1) * h.size_bytes desc
 limit 20;
```

Before pulling anything, from a downloader or from a person at a prompt:

```sql
select * from should_fetch('https://example.com/thing.iso');
--  fetch_it | reason        | url_normalized
--  t        | never fetched | https://example.com/thing.iso
```

---

## Other machines

The same script, the same database, a different `--host`. Names are how a person
says them — `plabs-pi`, `zeus`, `jetson` — never an IP, because addresses move
and a location row has to still read correctly in a year.

From another machine, tunnel to the Pi first — Postgres is bound to `127.0.0.1`
and is deliberately not on the Cloudflare tunnel:

```bash
ssh -N -L 5433:127.0.0.1:5433 pi &
python3 library/tools/scan_inventory.py --host zeus /srv/media
```

Each machine keeps its own cache. `holdings` is content-addressed, so the same
film on the Pi and on Zeus is **one** holding with two locations, and the
duplicate report sees across both.

---

## When something is wrong

**"cannot reach Alex"** — check the container is up (`docker ps | grep alex-db`)
and that 005 is applied (`psql ... -c '\d holdings'`).

**Everything is being re-hashed every night** — the cache is not being found.
Different user, different `HOME`, or a `--state` path that moved. The banner
prints the cache path it used.

**A whole root shows as gone** — it did not mount. The guards should have caught
it; if `present` is already false, remount and run again, and the next scan puts
it back.

**`record_holding` silently writes nothing** — the guard functions are
`SECURITY DEFINER` and must be owned by the role that owns the tables. See the
operator note at the top of `library/sql/005_inventory.sql`.

**Paths that are not valid UTF-8** are skipped and counted, not written. Postgres
text is UTF-8; writing mojibake would mean no later scan ever matched that path
again.
