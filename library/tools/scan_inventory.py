#!/usr/bin/env python3
"""Alex — tell the library what is already on this machine.

Walks directories, hashes what it finds, and records each file in Alex as a
holding (the bytes) plus a location (this host and this path). After a scan,
"do we already have this?" is one index lookup for a person at a psql prompt
and for an agent over the API, and neither of them has to go and look.

The reason it exists: the Pi runs Sonarr, Radarr, qBittorrent, jdownloader,
Immich and Jellyfin, and none of them knows what the others already pulled.
Alex is the thing that knows. This script is how Alex finds out.

It writes through the guard functions in library/sql/005_inventory.sql —
``record_holding()`` and ``record_missing()`` — and never touches those tables
directly, so the digest is validated and the invariants stay in one place.

WHAT IT DOES TO YOUR FILES: nothing. It opens files for reading and stats
directories. It never writes, moves, renames or deletes anything on disk. The
only things it changes are rows in Alex and its own cache file.

Design constraints, all deliberate:

* **Standard library only, Python 3.11+.** This runs on the Pi, which has about
  3 GB of RAM free and 25 other containers on it. No wheels to install, and
  ``hashlib.file_digest`` (3.11) does the streaming read for us.
* **Nothing is ever loaded whole.** There are films on that box. Digests are
  streamed; the peak memory of this script does not depend on file size.
* **Unchanged files are not re-read.** Size and modification time are remembered
  per path in a small SQLite cache; a file whose size and mtime both match the
  last scan is not opened at all. On a media library that is the difference
  between minutes and hours, and it is the single most important decision in
  this file.
* **Missing means missing, not deleted.** A path that has gone is marked
  ``present = false``. The row stays. Knowing we used to have something is what
  stops the next sweep deciding it needs downloading again.
* **psycopg if it is installed, psql if it is not.** The Pi may have neither
  psycopg2 nor psycopg 3, and that is not a reason to fail. The banner says
  which path it took.

Quick use::

    # look, change nothing
    python3 scan_inventory.py --dry-run /DATA/Media

    # do it
    python3 scan_inventory.py /DATA/Media /DATA/Downloads

    # what have we got? (reads only, writes nothing, needs no roots)
    python3 scan_inventory.py --report

Connection settings come from the usual libpq environment variables — PGHOST,
PGPORT, PGUSER, PGPASSWORD, PGDATABASE — or from ``--dsn``. The defaults match
the container in library/deploy/docker-compose.yml: 127.0.0.1:5433, database
``alex``, user ``postgres``. See library/tools/README.md.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import mimetypes
import os
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Sequence

# Bumped when the cache layout changes in a way that makes old rows wrong. A
# mismatch throws the cache away and re-hashes, which is slow but never wrong.
CACHE_VERSION = 1


# ---------------------------------------------------------------------------
# What to skip
# ---------------------------------------------------------------------------
#
# Two kinds of junk, and they are junk for different reasons.
#
# Directories that are never worth hashing: version control internals, package
# caches, and the hidden folders NAS and desktop software leaves everywhere.
# Hashing them is slow and the answer is worthless.
#
# Partial downloads: hashing one of these produces the digest of a file that
# does not exist yet. Recording it would be worse than skipping it — the next
# scan would see a different digest for the same path, and Alex would hold a
# permanent record of a file nobody ever had. Every one of these extensions is
# a client saying "I am still writing this": .part is Firefox and jdownloader,
# .!qB is qBittorrent, .crdownload is Chrome, .aria2 is aria2c, .!ut is
# uTorrent, .bts is BitTorrent.

DEFAULT_EXCLUDES: tuple[str, ...] = (
    # version control, build output, package caches
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".cache",
    ".npm",
    ".tox",
    # NAS and desktop clutter
    "@eaDir",
    ".Trash",
    ".Trash-*",
    ".Trashes",
    "#recycle",
    "$RECYCLE.BIN",
    "System Volume Information",
    "lost+found",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    ".@__thumb",
    ".thumbnails",
    # downloads still in flight
    "*.part",
    "*.!qB",
    "*.crdownload",
    "*.partial",
    "*.aria2",
    "*.download",
    "*.filepart",
    "*.!ut",
    "*.bts",
    "*.tmp",
    "~$*",
)


# ---------------------------------------------------------------------------
# What a file is
# ---------------------------------------------------------------------------
#
# `mimetypes` knows the common web types and very little else, so these fill in
# what a media box is actually full of. Extension only — nothing here opens a
# file to sniff it, because the whole point of the mtime cache is not opening
# files we do not have to.

EXTRA_MEDIA_TYPES: dict[str, str] = {
    ".mkv": "video/x-matroska",
    ".m4v": "video/x-m4v",
    ".m4b": "audio/mp4",
    ".m4a": "audio/mp4",
    ".flac": "audio/flac",
    ".opus": "audio/opus",
    ".ape": "audio/x-ape",
    ".dsf": "audio/x-dsf",
    ".ts": "video/mp2t",
    ".vob": "video/x-ms-vob",
    ".divx": "video/x-msvideo",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".avif": "image/avif",
    ".webp": "image/webp",
    ".raw": "image/x-raw",
    ".cr2": "image/x-canon-cr2",
    ".nef": "image/x-nikon-nef",
    ".dng": "image/x-adobe-dng",
    ".epub": "application/epub+zip",
    ".mobi": "application/x-mobipocket-ebook",
    ".azw3": "application/vnd.amazon.ebook",
    ".djvu": "image/vnd.djvu",
    ".cbz": "application/vnd.comicbook+zip",
    ".cbr": "application/vnd.comicbook-rar",
    ".zst": "application/zstd",
    ".7z": "application/x-7z-compressed",
    ".rar": "application/vnd.rar",
    ".iso": "application/x-iso9660-image",
    ".img": "application/octet-stream",
    ".qcow2": "application/x-qemu-disk",
    ".vmdk": "application/x-vmdk",
    ".squashfs": "application/x-squashfs",
    ".gguf": "application/octet-stream",
    ".safetensors": "application/octet-stream",
    ".parquet": "application/vnd.apache.parquet",
    ".jsonl": "application/x-ndjson",
    ".ndjson": "application/x-ndjson",
    ".sqlite": "application/vnd.sqlite3",
    ".sqlite3": "application/vnd.sqlite3",
    ".srt": "application/x-subrip",
    ".ass": "text/x-ssa",
    ".vtt": "text/vtt",
    ".nfo": "text/plain",
    ".md": "text/markdown",
}

# The `kind` column is a rough class for browsing, not a mime type. It is
# deliberately coarse: document, media, archive, dataset, other. Anything not
# listed becomes 'other', and record_holding() lets a later caller that knows
# better fill it in — 'other' is the "nobody said" value.
KIND_BY_EXT: dict[str, str] = {}


def _fill_kinds() -> None:
    groups = {
        "media": (
            "mkv m4v m4b m4a mp4 mp3 avi mov wmv flv webm mpg mpeg ts vob divx "
            "flac opus ogg oga wav aac wma aiff ape dsf "
            "jpg jpeg png gif bmp tif tiff heic heif avif webp svg raw cr2 nef dng "
            "srt ass ssa sub idx vtt"
        ),
        "document": (
            "pdf epub mobi azw azw3 djvu cbz cbr "
            "doc docx odt rtf txt md rst tex html htm xhtml "
            "ppt pptx odp xls xlsx ods "
            "json xml yaml yml toml ini conf nfo"
        ),
        "archive": (
            "zip tar gz tgz bz2 tbz xz txz zst 7z rar lz4 "
            "iso img dmg squashfs qcow2 vmdk vdi vhd "
            "deb rpm apk jar war whl"
        ),
        "dataset": (
            "csv tsv parquet jsonl ndjson arrow feather "
            "sqlite sqlite3 db duckdb h5 hdf5 npz npy "
            "gguf safetensors onnx pt pth ckpt bin.gguf"
        ),
    }
    for kind, extensions in groups.items():
        for ext in extensions.split():
            KIND_BY_EXT["." + ext] = kind


_fill_kinds()


def classify(name: str) -> tuple[str | None, str]:
    """Return (media_type, kind) for a filename, from its extension alone."""
    ext = os.path.splitext(name)[1].lower()
    media_type = EXTRA_MEDIA_TYPES.get(ext)
    if media_type is None:
        media_type = mimetypes.guess_type(name, strict=False)[0]

    kind = KIND_BY_EXT.get(ext)
    if kind is None and media_type:
        # Fall back to the top-level mime type, which is right often enough.
        top = media_type.split("/", 1)[0]
        kind = {"audio": "media", "video": "media", "image": "media",
                "text": "document"}.get(top)
    return media_type, kind or "other"


# ---------------------------------------------------------------------------
# Small formatting helpers, for the human summary
# ---------------------------------------------------------------------------

def human_bytes(n: int | None) -> str:
    if n is None:
        return "?"
    if n < 1024:
        return f"{n} B"
    size = float(n)
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        size /= 1024.0
        if size < 1024.0:
            return f"{size:,.1f} {unit}"
    return f"{size:,.1f} EiB"


def human_time(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"


def parse_size(text: str) -> int:
    """Accept 4096, 10k, 2M, 1G."""
    text = text.strip().lower()
    multipliers = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}
    if text and text[-1] in multipliers:
        return int(float(text[:-1]) * multipliers[text[-1]])
    return int(text)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_host() -> str:
    """What this machine is called.

    The schema wants the name a person uses — plabs-pi, zeus, jetson — and
    explicitly not an address, because addresses move and a location row has to
    still read correctly in a year. The hostname is usually already that; if it
    is not, pass --host.
    """
    return os.environ.get("ALEX_HOST") or socket.gethostname() or "unknown"


# ---------------------------------------------------------------------------
# SQL literals
# ---------------------------------------------------------------------------

def sql_literal(value: object) -> str:
    """Render a Python value as a Postgres literal.

    Only the psql path uses this — psycopg binds parameters server-side and
    never sees it. It assumes ``standard_conforming_strings = on``, which is
    the default in every supported Postgres and which the psql batch sets
    explicitly at the top of every transaction, so a backslash is a backslash
    and doubling the single quotes is the whole rule.

    Paths are the dangerous input here. A filename may contain a quote, and on
    Linux it may contain very nearly anything else; this is what stands between
    that and a broken transaction.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if "\x00" in text:
        # Postgres text cannot hold a NUL and neither can a Linux filename, so
        # this only fires on a corrupt read. Refuse rather than truncate.
        raise ValueError("NUL byte in a value bound for SQL")
    return "'" + text.replace("'", "''") + "'"


def render(sql: str, params: Sequence[object]) -> str:
    """Substitute %s placeholders with literals, left to right."""
    out: list[str] = []
    rest = sql
    for param in params:
        head, sep, rest = rest.partition("%s")
        if not sep:
            raise ValueError("more parameters than placeholders")
        out.append(head)
        out.append(sql_literal(param))
    out.append(rest)
    if "%s" in rest:
        raise ValueError("more placeholders than parameters")
    return "".join(out)


# ---------------------------------------------------------------------------
# The database, two ways
# ---------------------------------------------------------------------------
#
# One interface, two implementations. Callers pass SQL with %s placeholders and
# a tuple of parameters and never learn which backend they got — that is the
# point, because two spellings of the same statement is two behaviours waiting
# to diverge.
#
# Every query casts its columns to text and coalesces its nulls. That is not
# decoration: psql's unaligned output cannot tell an empty string from a null,
# so nothing here is allowed to depend on the difference.


class DatabaseError(RuntimeError):
    pass


class Database:
    """What the scanner needs from Postgres, and nothing more."""

    label = "?"

    def query(self, sql: str, params: Sequence[object] = ()) -> list[tuple[str, ...]]:
        raise NotImplementedError

    def run_batch(self, statements: list[tuple[str, Sequence[object]]]) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class PsycopgDatabase(Database):
    """The preferred path: a real connection, server-side parameter binding."""

    def __init__(self, module, conninfo: str) -> None:
        self._module = module
        self._conn = module.connect(conninfo)
        self.label = f"psycopg ({module.__name__} {getattr(module, '__version__', '?')})"

    def query(self, sql: str, params: Sequence[object] = ()) -> list[tuple[str, ...]]:
        with self._conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        self._conn.rollback()          # a read must not leave a transaction open
        return [tuple("" if v is None else str(v) for v in row) for row in rows]

    def run_batch(self, statements: list[tuple[str, Sequence[object]]]) -> None:
        if not statements:
            return
        try:
            with self._conn.cursor() as cur:
                for sql, params in statements:
                    cur.execute(sql, tuple(params))
            self._conn.commit()
        except Exception as exc:                       # noqa: BLE001 — re-raised
            self._conn.rollback()
            raise DatabaseError(str(exc).strip()) from exc

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:                              # noqa: BLE001
            pass


class PsqlDatabase(Database):
    """The fallback: shell out. Slower per statement, always available.

    Queries go through ``-c`` so they work through ``docker exec`` as well as
    against a local psql. Batches go through stdin rather than ``-f`` for the
    same reason: a file path on this machine means nothing inside a container.
    """

    def __init__(self, argv: list[str], env: dict[str, str]) -> None:
        self._argv = argv
        self._env = env
        self.label = f"psql ({' '.join(argv[:3])} …)"

    def _run(self, extra: list[str], stdin: str | None) -> subprocess.CompletedProcess:
        return subprocess.run(
            self._argv + extra,
            input=stdin,
            env=self._env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def query(self, sql: str, params: Sequence[object] = ()) -> list[tuple[str, ...]]:
        # -A unaligned, -t tuples only, and explicit separators that cannot
        # occur in a path: unit separator between fields, record separator
        # between rows. A filename with a newline in it is legal on Linux and
        # would otherwise split one row into two.
        proc = self._run(
            ["-A", "-t", "-F", "\x1f", "-R", "\x1e", "-c", render(sql, params)],
            None,
        )
        if proc.returncode != 0:
            raise DatabaseError(proc.stderr.strip() or "psql failed")

        body = proc.stdout.rstrip("\n")
        if not body:
            return []
        return [tuple(rec.split("\x1f")) for rec in body.split("\x1e") if rec != ""]

    def run_batch(self, statements: list[tuple[str, Sequence[object]]]) -> None:
        if not statements:
            return
        lines = [
            # sql_literal() assumes this. Say so to the server rather than hope.
            "set standard_conforming_strings = on;",
            "set client_min_messages = warning;",
            "begin;",
        ]
        lines += [render(sql, params) + ";" for sql, params in statements]
        lines.append("commit;")

        proc = self._run(["-q", "-v", "ON_ERROR_STOP=1", "-f", "-"], "\n".join(lines) + "\n")
        if proc.returncode != 0:
            raise DatabaseError(proc.stderr.strip() or "psql failed")


def build_conninfo(args: argparse.Namespace) -> tuple[str, str]:
    """Return (libpq conninfo, a description safe to print).

    The description never contains a password. Passwords come from PGPASSWORD,
    ALEX_DB_PASSWORD or ~/.pgpass and are not accepted on the command line —
    a command line is visible in `ps` to every user on the box.
    """
    if args.dsn:
        # Given whole, used whole. Print only the scheme and host part.
        shown = args.dsn
        if "@" in shown:
            shown = shown.split("@", 1)[0].split("//")[0] + "//…@" + shown.split("@", 1)[1]
        return args.dsn, shown

    host = args.pghost or os.environ.get("PGHOST", "127.0.0.1")
    port = args.pgport or os.environ.get("PGPORT", "5433")
    user = args.pguser or os.environ.get("PGUSER", "postgres")
    dbname = args.pgdatabase or os.environ.get("PGDATABASE", "alex")

    def kv(key: str, value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        return f"{key}='{escaped}'"

    conninfo = " ".join([kv("host", host), kv("port", str(port)),
                         kv("user", user), kv("dbname", dbname)])
    return conninfo, f"{user}@{host}:{port}/{dbname}"


def open_database(args: argparse.Namespace) -> Database:
    conninfo, _shown = build_conninfo(args)
    wanted = args.db

    if wanted in ("auto", "psycopg"):
        module = None
        for name in ("psycopg", "psycopg2"):
            try:
                module = __import__(name)
                break
            except ImportError:
                continue
        if module is not None:
            return PsycopgDatabase(module, conninfo)
        if wanted == "psycopg":
            raise DatabaseError(
                "--db psycopg was asked for and neither psycopg nor psycopg2 is "
                "installed. Leave --db alone and it will use psql instead.")

    argv = shlex.split(args.psql)
    if shutil.which(argv[0]) is None:
        raise DatabaseError(
            f"no psycopg module and {argv[0]!r} is not on PATH. Either "
            f"`pip install psycopg[binary]`, or install the postgresql client, "
            f"or point --psql at the container: "
            f"--psql 'docker exec -i alex-db psql'")

    env = dict(os.environ)
    # The compose file calls it ALEX_DB_PASSWORD. Accept that spelling too,
    # rather than making the operator remember two names for one secret.
    if "PGPASSWORD" not in env and "ALEX_DB_PASSWORD" in env:
        env["PGPASSWORD"] = env["ALEX_DB_PASSWORD"]

    if args.dsn:
        argv = argv + [args.dsn]
    else:
        host = args.pghost or env.get("PGHOST", "127.0.0.1")
        port = args.pgport or env.get("PGPORT", "5433")
        user = args.pguser or env.get("PGUSER", "postgres")
        dbname = args.pgdatabase or env.get("PGDATABASE", "alex")
        argv = argv + ["-h", str(host), "-p", str(port), "-U", user, "-d", dbname]

    argv = argv + ["-X", "-w"]     # no psqlrc, never prompt for a password
    return PsqlDatabase(argv, env)


# ---------------------------------------------------------------------------
# The cache — why a scan of a media library takes minutes and not hours
# ---------------------------------------------------------------------------
#
# One SQLite file, one row per path, holding the size, the modification time in
# nanoseconds, and the digest we computed last time. On the next scan a file
# whose size and mtime both match is not opened at all, and its digest is read
# from here.
#
# What that trades away, stated plainly: a file whose contents change while its
# size and mtime stay identical will be missed. That takes deliberate effort —
# restoring a modified file's timestamps, or a filesystem with a one-second
# mtime resolution being written to twice in the same second. `--rehash` exists
# for when you want certainty instead of speed. On a library of films and books,
# which is what this is for, the trade is not close.
#
# This file is a cache and never a source of truth. Delete it and the next scan
# re-hashes everything and reaches exactly the same answer, slowly. Alex is
# where the knowledge lives.


@dataclass
class CachedFile:
    size_bytes: int
    mtime_ns: int
    sha256: str
    recorded_at: str | None
    present: int


class Cache:
    def __init__(self, path: Path, read_only: bool = False) -> None:
        self.path = path
        self.read_only = read_only
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path)
        self._conn.execute("pragma journal_mode = wal")
        # The cache can be rebuilt from the disks at any time, so durability is
        # not worth the fsync per commit on an SD card.
        self._conn.execute("pragma synchronous = normal")
        self._setup()

    def _setup(self) -> None:
        cur = self._conn.cursor()
        cur.execute("create table if not exists meta (key text primary key, value text)")
        row = cur.execute("select value from meta where key = 'version'").fetchone()
        version = int(row[0]) if row else None

        if version is not None and version != CACHE_VERSION:
            # Older layout: throw it away rather than guess. Costs one slow scan.
            cur.execute("drop table if exists seen")
            version = None

        cur.execute(
            """
            create table if not exists seen (
              host        text    not null,
              path        text    not null,
              size_bytes  integer not null,
              mtime_ns    integer not null,
              sha256      text    not null,
              recorded_at text,
              present     integer not null default 1,
              primary key (host, path)
            )
            """
        )
        cur.execute("insert or replace into meta values ('version', ?)", (str(CACHE_VERSION),))
        self._conn.commit()

    def get(self, host: str, path: str) -> CachedFile | None:
        row = self._conn.execute(
            "select size_bytes, mtime_ns, sha256, recorded_at, present "
            "from seen where host = ? and path = ?",
            (host, path),
        ).fetchone()
        return CachedFile(*row) if row else None

    def known_under(self, host: str, root: str) -> list[tuple[str, int]]:
        """Every path we have ever seen under this root, with its present flag.

        A range scan on the primary key rather than a LIKE, because SQLite does
        not use an index for LIKE. The upper bound is the separator plus one —
        '0' where the separator is '/' — which brackets exactly the children of
        this root and nothing else. Derived from os.sep rather than written as
        '/', because a path in the cache is spelled the way the machine that
        recorded it spells paths.
        """
        base = root.rstrip(os.sep)
        low = base + os.sep
        high = base + chr(ord(os.sep) + 1)
        return list(self._conn.execute(
            "select path, present from seen where host = ? and path >= ? and path < ?",
            (host, low, high),
        ))

    def put(self, host: str, path: str, entry: CachedFile) -> None:
        if self.read_only:
            return
        self._conn.execute(
            "insert or replace into seen "
            "(host, path, size_bytes, mtime_ns, sha256, recorded_at, present) "
            "values (?, ?, ?, ?, ?, ?, ?)",
            (host, path, entry.size_bytes, entry.mtime_ns, entry.sha256,
             entry.recorded_at, entry.present),
        )

    def mark_gone(self, host: str, path: str) -> None:
        if self.read_only:
            return
        self._conn.execute(
            "update seen set present = 0 where host = ? and path = ?", (host, path))

    def commit(self) -> None:
        if not self.read_only:
            self._conn.commit()

    def close(self) -> None:
        try:
            self.commit()
            self._conn.close()
        except Exception:                              # noqa: BLE001
            pass


def default_cache_path() -> Path:
    state = os.environ.get("XDG_STATE_HOME")
    if state:
        return Path(state) / "alex" / "scan_inventory.sqlite3"
    try:
        base = Path.home() / ".local" / "state"
    except RuntimeError:
        # No HOME, which happens under a bare systemd unit or a cron job with
        # a stripped environment. Somewhere durable and world-writable beats
        # failing to start.
        base = Path("/var/tmp")
    return base / "alex" / "scan_inventory.sqlite3"


# ---------------------------------------------------------------------------
# Walking
# ---------------------------------------------------------------------------


@dataclass
class Counts:
    roots: int = 0
    dirs: int = 0
    files_seen: int = 0
    bytes_seen: int = 0
    hashed: int = 0
    bytes_hashed: int = 0
    unchanged: int = 0
    skipped_excluded: int = 0
    skipped_symlink: int = 0
    skipped_tiny: int = 0
    skipped_other_fs: int = 0
    unreadable: int = 0
    vanished: int = 0
    changed_while_reading: int = 0
    bad_encoding: int = 0
    written: int = 0
    marked_missing: int = 0
    holdings_before: int = 0
    holdings_after: int = 0
    locations_before: int = 0
    locations_after: int = 0


@dataclass
class FoundFile:
    path: str
    size_bytes: int
    mtime_ns: int
    sha256: str
    media_type: str | None
    kind: str


@dataclass
class DigestSeen:
    """What this run learned about one digest.

    Only a handful of example paths are kept per digest. Holding every path of
    a media library in a dict would be tens of megabytes on a machine with
    about 3 GB free, and four examples is all the duplicate report can show
    anybody anyway.
    """

    count: int = 0
    size_bytes: int = 0
    examples: list[str] = field(default_factory=list)

    def add(self, path: str, size_bytes: int) -> None:
        self.count += 1
        self.size_bytes = size_bytes
        if len(self.examples) < 5:
            self.examples.append(path)


def matches_any(name: str, patterns: Sequence[str]) -> bool:
    """Case-insensitive glob match on the basename.

    Case-insensitive on purpose: the junk this excludes is spelled @eaDir,
    .DS_Store and $RECYCLE.BIN by software that does not agree with itself
    about capitals, and nobody wants to write each pattern twice.
    """
    lowered = name.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in patterns)


class Walker:
    """Iterative, prunes as it goes, never recurses into itself."""

    def __init__(self, args: argparse.Namespace, counts: Counts,
                 excludes: Sequence[str], log) -> None:
        self.args = args
        self.counts = counts
        self.excludes = excludes
        self.log = log
        self.follow = args.follow_symlinks
        # Every directory entry encountered under this root, whatever we then
        # did with it. This is how a scan tells an emptied folder from a disk
        # that did not mount — see the guard in Scanner.scan_root.
        self.entries = 0

    def walk(self, root: str) -> Iterator[tuple[str, os.stat_result]]:
        try:
            root_stat = os.stat(root)
        except OSError as exc:
            self.log.warn(f"cannot open {root}: {exc.strerror}")
            return

        if not os.path.isdir(root):
            # A single file is a legitimate root.
            self.entries = 1
            yield root, root_stat
            return

        root_dev = root_stat.st_dev
        stack = [root]

        # Loop protection, and only that. A directory can only be reached twice
        # if we are following symlinks or there is a bind mount, so the check
        # is not paid for otherwise. Inode 0 means the filesystem did not tell
        # us — Windows does that for a scandir entry — and an unknown inode
        # must never be treated as one we have already walked, or the second
        # directory of every scan is silently skipped.
        visited: set[tuple[int, int]] = set()
        if self.follow and root_stat.st_ino:
            visited.add((root_stat.st_dev, root_stat.st_ino))

        while stack:
            current = stack.pop()
            try:
                entries = list(os.scandir(current))
            except PermissionError:
                self.counts.unreadable += 1
                self.log.warn(f"cannot list {current}: permission denied")
                continue
            except OSError as exc:
                self.counts.unreadable += 1
                self.log.warn(f"cannot list {current}: {exc.strerror}")
                continue

            self.counts.dirs += 1
            # Sorted so two runs walk in the same order and the progress line
            # means something. Reversed because the stack pops from the end.
            for entry in sorted(entries, key=lambda e: e.name, reverse=True):
                self.entries += 1
                if matches_any(entry.name, self.excludes):
                    self.counts.skipped_excluded += 1
                    continue

                try:
                    if entry.is_symlink() and not self.follow:
                        self.counts.skipped_symlink += 1
                        continue
                    stat = entry.stat(follow_symlinks=self.follow)

                    if entry.is_dir(follow_symlinks=self.follow):
                        if self.args.one_file_system and stat.st_dev != root_dev:
                            self.counts.skipped_other_fs += 1
                            continue
                        if self.follow and stat.st_ino:
                            key = (stat.st_dev, stat.st_ino)
                            if key in visited:
                                continue      # a bind mount or a symlink loop
                            visited.add(key)
                        stack.append(entry.path)
                        continue

                    if not entry.is_file(follow_symlinks=self.follow):
                        continue              # fifo, socket, device: not a holding
                except OSError as exc:
                    self.counts.unreadable += 1
                    self.log.warn(f"cannot stat {entry.path}: {exc.strerror}")
                    continue

                yield entry.path, stat


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


class Log:
    def __init__(self, quiet: bool = False, verbose: bool = False) -> None:
        self.quiet = quiet
        self.verbose = verbose
        self.warnings = 0
        self._last_progress = 0.0

    def say(self, message: str = "") -> None:
        if not self.quiet:
            print(message)

    def detail(self, message: str) -> None:
        if self.verbose:
            print(message)

    def warn(self, message: str) -> None:
        # Always printed, --quiet or not. A warning here means a disk did not
        # mount or a file could not be read, and swallowing that because
        # somebody wanted a tidy cron log is how a scan lies to you.
        self.warnings += 1
        print(f"  ! {message}", file=sys.stderr)

    def progress(self, message: str) -> None:
        """A heartbeat, at most every two seconds, and only to a terminal."""
        if self.quiet or not sys.stderr.isatty():
            return
        now = time.monotonic()
        if now - self._last_progress < 2.0:
            return
        self._last_progress = now
        print(f"\r  {message[:110]:<110}", end="", file=sys.stderr, flush=True)

    def clear_progress(self) -> None:
        if not self.quiet and sys.stderr.isatty():
            print("\r" + " " * 112 + "\r", end="", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------

RECORD_HOLDING_SQL = """
select record_holding(
  p_sha256     => %s,
  p_host       => %s,
  p_path       => %s,
  p_size_bytes => %s::bigint,
  p_media_type => %s,
  p_kind       => %s,
  p_title      => %s,
  p_page_id    => null,
  p_extra      => %s::jsonb)
""".strip()

RECORD_MISSING_SQL = "select record_missing(%s, %s)"


class Scanner:
    def __init__(self, args: argparse.Namespace, db: Database | None,
                 cache: Cache, log: Log) -> None:
        self.args = args
        self.db = db
        self.cache = cache
        self.log = log
        self.counts = Counts()
        self.host = args.host
        self.excludes = list(DEFAULT_EXCLUDES) + list(args.exclude or ())

        self._batch: list[tuple[str, Sequence[object]]] = []
        self._pending_cache: list[tuple[str, CachedFile]] = []
        # digest per (device, inode), so a hardlinked file is read once and
        # recorded at both of its paths.
        self._by_inode: dict[tuple[int, int], str] = {}
        # digest -> what we saw of it this run. This is how duplicates are
        # counted without asking the database anything, so it works in a dry
        # run and with no database at all.
        self._digests: dict[str, DigestSeen] = {}
        self.interrupted = False
        self.truncated = False

    # -- writing -----------------------------------------------------------

    def flush(self) -> None:
        """Write the batch, then the cache rows it covers — in that order.

        If the database write fails we have not told the cache anything, so the
        next run re-hashes and re-writes. The other order would leave the cache
        claiming we recorded files that Alex never heard about.
        """
        if not self._batch:
            self._commit_cache()
            return
        if self.db is None or self.args.dry_run:
            self._batch.clear()
            self._pending_cache.clear()
            return

        self.db.run_batch(self._batch)
        self.counts.written += len(self._batch)
        self._batch.clear()
        self._commit_cache()

    def _commit_cache(self) -> None:
        stamp = now_iso()
        for path, entry in self._pending_cache:
            entry.recorded_at = stamp
            self.cache.put(self.host, path, entry)
        self._pending_cache.clear()
        self.cache.commit()

    def _record(self, found: FoundFile) -> None:
        title = os.path.basename(found.path)
        ext = os.path.splitext(found.path)[1].lower()
        extra = json.dumps({"ext": ext}) if ext else "{}"

        self._batch.append((
            RECORD_HOLDING_SQL,
            (found.sha256, self.host, found.path, found.size_bytes,
             found.media_type, found.kind, title, extra),
        ))
        self._pending_cache.append((
            found.path,
            CachedFile(found.size_bytes, found.mtime_ns, found.sha256, None, 1),
        ))
        if len(self._batch) >= self.args.batch:
            self.flush()

    # -- hashing -----------------------------------------------------------

    def _digest(self, path: str, stat: os.stat_result) -> str | None:
        """sha256, streamed. Returns None if the file moved under us."""
        # Hardlinks: two paths, one set of bytes, so read them once. Only for a
        # file that actually has more than one link, and only when the
        # filesystem gave us a real inode number — a scandir entry on Windows
        # reports inode 0 for everything, and keying a digest cache on that
        # would give every file on the disk the same hash.
        key = (stat.st_dev, stat.st_ino) if stat.st_nlink > 1 and stat.st_ino else None
        if key is not None and key in self._by_inode:
            return self._by_inode[key]

        try:
            # buffering=0 so file_digest can read straight into its own buffer
            # rather than through Python's. Nothing here holds more than one
            # 256 KiB block, whatever the file weighs.
            with open(path, "rb", buffering=0) as handle:
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
        except PermissionError:
            self.counts.unreadable += 1
            self.log.warn(f"cannot read {path}: permission denied")
            return None
        except FileNotFoundError:
            self.counts.vanished += 1
            return None
        except OSError as exc:
            self.counts.unreadable += 1
            self.log.warn(f"cannot read {path}: {exc.strerror}")
            return None

        # Re-stat. A file being written while we read it gives a digest for
        # bytes that were never a whole file — the download-in-progress case
        # that the *.part excludes only catch when the client renames.
        try:
            after = os.stat(path)
        except OSError:
            self.counts.vanished += 1
            return None
        if after.st_size != stat.st_size or after.st_mtime_ns != stat.st_mtime_ns:
            self.counts.changed_while_reading += 1
            self.log.detail(f"changed while reading, skipped: {path}")
            return None

        if key is not None:
            self._by_inode[key] = digest
        self.counts.hashed += 1
        self.counts.bytes_hashed += stat.st_size
        return digest

    # -- the walk ----------------------------------------------------------

    def scan_root(self, root: str) -> bool:
        """Returns True if the root was walked completely."""
        self.counts.roots += 1
        self.log.say(f"  {root}")

        walker = Walker(self.args, self.counts, self.excludes, self.log)
        confirm_after = self.args.confirm_every_days * 86400

        for path, stat in walker.walk(root):
            if self.args.max_files and self.counts.files_seen >= self.args.max_files:
                self.truncated = True
                self.log.warn(
                    f"stopped at --max-files {self.args.max_files}; nothing will "
                    f"be marked missing after a partial walk")
                return False

            # Postgres text is UTF-8. A Linux filename is bytes, and on a box
            # that has ever had a disk from somewhere else plugged into it,
            # some of them are not valid UTF-8. Skip and say so rather than
            # write mojibake that no later scan will match.
            try:
                path.encode("utf-8")
            except UnicodeEncodeError:
                self.counts.bad_encoding += 1
                self.log.warn(f"path is not valid UTF-8, skipped: {path!r}")
                continue

            if stat.st_size < self.args.min_size:
                # An empty file has no contents to hold, and every empty file
                # on the machine shares one digest — recording them would give
                # one holding a thousand locations and tell nobody anything.
                self.counts.skipped_tiny += 1
                continue

            self.counts.files_seen += 1
            self.counts.bytes_seen += stat.st_size

            cached = None if self.args.rehash else self.cache.get(self.host, path)
            unchanged = (
                cached is not None
                and cached.size_bytes == stat.st_size
                and cached.mtime_ns == stat.st_mtime_ns
                and cached.present == 1
            )

            if unchanged:
                self.counts.unchanged += 1
                digest = cached.sha256
                self._note_digest(digest, path, stat.st_size)

                # It has not changed, but Alex's idea of when we last laid eyes
                # on it should not drift forever. Re-confirm on a slow clock so
                # a nightly scan of an unchanged library is nearly free.
                recorded = cached.recorded_at
                fresh_enough = False
                if recorded:
                    try:
                        age = (datetime.now(timezone.utc)
                               - datetime.fromisoformat(recorded)).total_seconds()
                        fresh_enough = age < confirm_after
                    except (ValueError, TypeError):
                        # Unparseable, or naive where we expect aware — from an
                        # older cache. Re-confirm rather than guess.
                        fresh_enough = False
                if fresh_enough:
                    self.log.progress(f"unchanged  {os.path.basename(path)}")
                    continue

                media_type, kind = classify(path)
                self._record(FoundFile(path, stat.st_size, stat.st_mtime_ns,
                                       digest, media_type, kind))
                self.log.progress(f"confirming {os.path.basename(path)}")
                continue

            self.log.progress(f"hashing    {os.path.basename(path)}")
            digest = self._digest(path, stat)
            if digest is None:
                continue

            self._note_digest(digest, path, stat.st_size)
            media_type, kind = classify(path)
            self._record(FoundFile(path, stat.st_size, stat.st_mtime_ns,
                                   digest, media_type, kind))
            self.log.detail(f"    {digest[:12]}  {human_bytes(stat.st_size):>10}  {path}")

        self.flush()
        self.log.clear_progress()

        # A root with NOTHING in it at all — not one directory entry — when
        # Alex knows of files there is almost never a deletion. It is a disk
        # that did not mount, and an unmounted mountpoint lists as an empty
        # directory rather than failing. Refuse to sweep it, because the
        # alternative is marking a whole media library gone over a loose cable.
        #
        # The test is entries and not files on purpose. A folder holding
        # nothing but excluded junk, or one thing that was genuinely deleted,
        # still has entries and is still swept — which is the common case and
        # the one this is for.
        if walker.entries == 0:
            known = [p for p, present in self.cache.known_under(self.host, root) if present]
            if known:
                self.log.warn(
                    f"{root} is completely empty but Alex knows of {len(known)} "
                    f"files there. Treating it as not mounted, not as emptied. "
                    f"Nothing marked missing under it.")
                return False
        return True

    def _note_digest(self, digest: str, path: str, size: int) -> None:
        self._digests.setdefault(digest, DigestSeen()).add(path, size)

    @property
    def distinct_files(self) -> int:
        return len(self._digests)

    # -- the gone list -----------------------------------------------------

    def sweep_missing(self, roots: Sequence[str]) -> None:
        """Mark paths we knew about, under roots we walked fully, that are gone.

        The test is the disk itself, not our own bookkeeping: a path is only a
        candidate once ``lexists`` says it is not there. That is deliberate and
        it is what makes a new --exclude harmless — a file we deliberately did
        not look at this run is still on the disk, so it is not marked missing.
        It also costs one stat per known path, which is nothing next to the
        walk that just happened.
        """
        candidates: list[str] = []

        for root in roots:
            for path, present in self.cache.known_under(self.host, root):
                if not present:
                    continue
                if os.path.lexists(path):
                    continue          # still there, we just did not look at it
                candidates.append(path)

        if not candidates:
            return

        if len(candidates) > self.args.missing_limit:
            self.log.warn(
                f"{len(candidates)} paths look gone, which is more than "
                f"--missing-limit {self.args.missing_limit}. Marking none of "
                f"them. If a disk really was emptied, re-run with "
                f"--missing-limit {len(candidates)}.")
            return

        for path in candidates:
            self._batch.append((RECORD_MISSING_SQL, (self.host, path)))
            self.counts.marked_missing += 1
            self.log.detail(f"    gone: {path}")
            if not self.args.dry_run:
                self.cache.mark_gone(self.host, path)
            if len(self._batch) >= self.args.batch:
                self.flush()
        self.flush()

    # -- counting ----------------------------------------------------------

    def table_counts(self) -> tuple[int, int]:
        if self.db is None:
            return 0, 0
        row = one_row(
            self.db,
            "select (select count(*) from holdings)::text, "
            "       (select count(*) from holding_locations)::text", 2)
        return int(row[0]), int(row[1])

    def probe_new_holdings(self) -> int | None:
        """How many of the digests we saw are new to Alex. Dry run only.

        Every digest is re-checked against the hex pattern before it is put in
        the SQL. They all came from hexdigest() or from our own cache, so this
        should never drop one — but "should never" is not a reason to inline
        unchecked text into a query.
        """
        if self.db is None:
            return None
        digests = [d for d in self._digests
                   if len(d) == 64 and all(c in "0123456789abcdef" for c in d)]
        known = 0
        for start in range(0, len(digests), 2000):
            chunk = digests[start:start + 2000]
            values = ", ".join("'" + d + "'" for d in chunk)
            rows = self.db.query(
                f"select count(*)::text from holdings "
                f"where sha256 = any(array[{values}]::text[])")
            known += int(rows[0][0])
        return len(digests) - known

    def duplicates(self) -> tuple[int, int, int]:
        """(groups, extra copies, bytes those extra copies waste) for this run."""
        groups = copies = wasted = 0
        for seen in self._digests.values():
            if seen.count < 2:
                continue
            groups += 1
            copies += seen.count - 1
            wasted += seen.size_bytes * (seen.count - 1)
        return groups, copies, wasted

    def biggest_duplicates(self, limit: int = 5) -> list[tuple[int, DigestSeen]]:
        ranked = [
            (seen.size_bytes * (seen.count - 1), seen)
            for seen in self._digests.values() if seen.count > 1
        ]
        ranked.sort(key=lambda item: item[0], reverse=True)
        return ranked[:limit]


# ---------------------------------------------------------------------------
# The summary a person reads
# ---------------------------------------------------------------------------


def print_summary(scanner: Scanner, args: argparse.Namespace,
                  elapsed: float, log: Log) -> None:
    counts = scanner.counts
    groups, copies, wasted = scanner.duplicates()

    def line(label: str, value: str) -> None:
        log.say(f"  {label:<16} {value}")

    log.say()
    log.say("-" * 66)
    log.say("what happened")
    log.say("-" * 66)

    line("host", scanner.host)
    line("roots", f"{counts.roots} walked, {counts.dirs:,} directories, "
                  f"in {human_time(elapsed)}")
    line("files seen", f"{counts.files_seen:,}  ({human_bytes(counts.bytes_seen)})")
    line("  hashed", f"{counts.hashed:,}  ({human_bytes(counts.bytes_hashed)}) "
                     f"— new or changed since the last scan")
    line("  unchanged", f"{counts.unchanged:,}  — size and mtime matched, not re-read")

    skipped = (counts.skipped_excluded + counts.skipped_symlink
               + counts.skipped_tiny + counts.skipped_other_fs)
    if skipped:
        parts = []
        if counts.skipped_excluded:
            parts.append(f"excluded {counts.skipped_excluded:,}")
        if counts.skipped_symlink:
            parts.append(f"symlinks {counts.skipped_symlink:,}")
        if counts.skipped_tiny:
            parts.append(f"under --min-size {counts.skipped_tiny:,}")
        if counts.skipped_other_fs:
            parts.append(f"other filesystem {counts.skipped_other_fs:,}")
        line("  skipped", f"{skipped:,}  ({', '.join(parts)})")

    trouble = []
    if counts.unreadable:
        trouble.append(f"unreadable {counts.unreadable:,}")
    if counts.vanished:
        trouble.append(f"vanished mid-scan {counts.vanished:,}")
    if counts.changed_while_reading:
        trouble.append(f"changed while reading {counts.changed_while_reading:,}")
    if counts.bad_encoding:
        trouble.append(f"path not UTF-8 {counts.bad_encoding:,}")
    if trouble:
        line("  trouble", ", ".join(trouble))

    log.say()
    if args.dry_run:
        try:
            new = scanner.probe_new_holdings()
        except DatabaseError as exc:
            log.warn(f"could not ask Alex what it already knows: {exc}")
            new = None
        line("would record", f"{scanner.distinct_files:,} distinct files "
                             f"at {counts.files_seen:,} paths")
        if new is not None:
            line("  new to Alex", f"{new:,} holdings Alex has never seen")
        line("would mark gone", f"{counts.marked_missing:,} locations")
    else:
        new_holdings = counts.holdings_after - counts.holdings_before
        new_locations = counts.locations_after - counts.locations_before
        line("wrote", f"{counts.written:,} calls to record_holding / record_missing")
        line("new holdings", f"{new_holdings:,}  (Alex now knows "
                             f"{counts.holdings_after:,} distinct things)")
        line("new locations", f"{new_locations:,}  ({counts.locations_after:,} in total)")
        line("gone missing", f"{counts.marked_missing:,} locations marked "
                             f"not present (the rows are kept)")

    log.say()
    if groups:
        line("duplicates", f"{groups:,} thing{'' if groups == 1 else 's'} held "
                           f"more than once, {copies:,} extra "
                           f"cop{'y' if copies == 1 else 'ies'}, "
                           f"{human_bytes(wasted)} wasted")
        for wasted_bytes, seen in scanner.biggest_duplicates():
            log.say(f"                   {human_bytes(wasted_bytes):>10}  "
                    f"{os.path.basename(seen.examples[0])}")
            for path in seen.examples[:4]:
                log.say(f"                               {path}")
            if seen.count > len(seen.examples[:4]):
                log.say(f"                               … and "
                        f"{seen.count - len(seen.examples[:4])} more")
    else:
        line("duplicates", "none — every file scanned has distinct contents")

    if scanner.interrupted:
        log.say()
        log.say("  interrupted. Everything hashed so far is written and cached;")
        log.say("  nothing was marked missing. Run it again to carry on.")
    elif scanner.truncated:
        log.say()
        log.say("  stopped early at --max-files, so nothing was marked missing.")

    log.say()
    log.say("  check it yourself:")
    log.say(f"    psql -h 127.0.0.1 -p 5433 -U postgres -d alex \\")
    log.say(f"      -c \"select what, kind, size, path from inventory "
            f"where host = '{scanner.host}' order by size_bytes desc limit 20\"")
    log.say()


# ---------------------------------------------------------------------------
# --report: what we have, for a person, with nothing written
# ---------------------------------------------------------------------------


def one_row(db: Database, sql: str, columns: int) -> tuple[str, ...]:
    """Run a query that must return exactly one row of `columns` fields.

    Indexing the result directly would turn a schema that is not there, or a
    psql result that did not split the way we expected, into an IndexError and
    a stack trace. An operator on the Pi deserves a sentence instead.
    """
    rows = db.query(sql)
    if not rows or len(rows[0]) < columns:
        raise DatabaseError(
            f"the database gave an answer this did not understand.\n"
            f"  query : {' '.join(sql.split())[:120]}\n"
            f"  got   : {rows[0] if rows else 'no rows'}")
    return rows[0]


def check_schema(db: Database) -> None:
    """Fail before the walk, not after it.

    Without this, scanning a media library against a database that has not had
    005_inventory.sql applied spends an hour hashing films and then dies on the
    first write. The four tables and functions it needs are cheap to look for.
    """
    tables = db.query(
        "select relname from pg_class "
        "where relname in ('holdings', 'holding_locations') "
        "  and relnamespace = 'public'::regnamespace")
    found = {row[0] for row in tables}
    missing = {"holdings", "holding_locations"} - found
    if missing:
        raise DatabaseError(
            f"{', '.join(sorted(missing))} not found in this database. "
            f"Apply library/sql/005_inventory.sql first:\n"
            f"  psql -v ON_ERROR_STOP=1 -U postgres -d alex -f library/sql/005_inventory.sql")

    functions = db.query(
        "select proname from pg_proc "
        "where proname in ('record_holding', 'record_missing') "
        "  and pronamespace = 'public'::regnamespace")
    absent = {"record_holding", "record_missing"} - {row[0] for row in functions}
    if absent:
        raise DatabaseError(
            f"the tables exist but {', '.join(sorted(absent))} does not. "
            f"005_inventory.sql was applied only partly — re-apply it.")


def report(db: Database, host: str | None) -> int:
    """Print what Alex holds. Reads only. No walking, no writing, no models."""

    check_schema(db)
    where_host = ""
    if host:
        where_host = f" and l.host = {sql_literal(host)}"

    def flatten(cell: str) -> str:
        # A filename may legally contain a newline or a tab. One of those in a
        # column turns the whole table into nonsense, so show it as an escape
        # rather than let it break the layout.
        return cell.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")

    def table(title: str, rows: list[tuple[str, ...]], headers: Sequence[str]) -> None:
        print()
        print(title)
        print("-" * max(len(title), 60))
        if not rows:
            print("  (nothing)")
            return
        rows = [tuple(flatten(cell) for cell in row) for row in rows]
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row[:len(headers)]):
                widths[i] = max(widths[i], len(cell))
        print("  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
        print("  " + "  ".join("-" * widths[i] for i in range(len(headers))))
        for row in rows:
            print("  " + "  ".join(
                str(cell).ljust(widths[i]) for i, cell in enumerate(row[:len(headers)])))

    # Every aggregate with a FILTER is parenthesised before it is cast. The
    # cast binds to the whole aggregate either way, but spelling it out costs
    # nothing and these queries get copied into psql by hand.
    totals = one_row(
        db,
        "select count(*)::text, "
        "       coalesce(pg_size_pretty(sum(size_bytes)), '0 bytes'), "
        "       (count(*) filter (where page_id is not null))::text "
        "from holdings", 3)

    locs = one_row(
        db,
        f"select (count(*) filter (where l.present))::text, "
        f"       (count(*) filter (where not l.present))::text "
        f"from holding_locations l where true{where_host}", 2)

    print()
    print("=" * 60)
    print(" What Alex knows we have" + (f" on {host}" if host else ""))
    print("=" * 60)
    print(f"  distinct things   {totals[0]}")
    print(f"  total size        {totals[1]}")
    print(f"  read into a page  {totals[2]}  (the rest are bytes nothing has read yet)")
    print(f"  locations         {locs[0]} present, {locs[1]} gone")

    table(
        "By kind",
        db.query(
            "select kind::text, count(*)::text, "
            "       coalesce(pg_size_pretty(sum(size_bytes)), '0 bytes') "
            "from holdings group by 1 order by sum(size_bytes) desc nulls last"),
        ("kind", "files", "size"),
    )

    table(
        "By machine",
        db.query(
            "select l.host, "
            "       (count(*) filter (where l.present))::text, "
            "       (count(*) filter (where not l.present))::text, "
            "       coalesce(pg_size_pretty(sum(h.size_bytes) "
            "                filter (where l.present)), '0 bytes') "
            "from holding_locations l join holdings h on h.id = l.holding_id "
            "group by 1 order by 1"),
        ("host", "present", "gone", "size"),
    )

    table(
        "Biggest things",
        db.query(
            f"select coalesce(pg_size_pretty(h.size_bytes), '?'), "
            f"       h.kind::text, "
            f"       coalesce(h.title, left(h.sha256, 12)) "
            f"from holdings h "
            f"where exists (select 1 from holding_locations l "
            f"              where l.holding_id = h.id{where_host}) "
            f"order by h.size_bytes desc nulls last limit 15"),
        ("size", "kind", "what"),
    )

    dupes = one_row(
        db,
        f"select coalesce(pg_size_pretty(sum(wasted)), '0 bytes'), "
        f"       count(*)::text, coalesce(sum(extra)::text, '0') "
        f"from ( "
        f"  select (count(*) - 1) as extra, "
        f"         (count(*) - 1) * coalesce(h.size_bytes, 0) as wasted "
        f"  from holding_locations l join holdings h on h.id = l.holding_id "
        f"  where l.present{where_host} "
        f"  group by h.id, h.size_bytes having count(*) > 1) d", 3)

    print()
    print("The same bytes in more than one place")
    print("-" * 60)
    print(f"  {dupes[1]} things sit at more than one path, {dupes[2]} extra copies, "
          f"{dupes[0]} wasted")

    table(
        "Worst offenders",
        db.query(
            f"select coalesce(pg_size_pretty((count(*) - 1) * h.size_bytes), '?'), "
            f"       count(*)::text, "
            f"       coalesce(h.title, left(h.sha256, 12)), "
            f"       coalesce(string_agg(l.host || ':' || l.path, '  |  ' "
            f"                order by l.path), '') "
            f"from holding_locations l join holdings h on h.id = l.holding_id "
            f"where l.present{where_host} "
            f"group by h.id, h.title, h.sha256, h.size_bytes having count(*) > 1 "
            f"order by (count(*) - 1) * coalesce(h.size_bytes, 0) desc limit 10"),
        ("wasted", "copies", "what", "where"),
    )

    table(
        "Gone — we used to have these",
        db.query(
            f"select l.host, to_char(l.last_checked_at, 'YYYY-MM-DD'), l.path "
            f"from holding_locations l "
            f"where not l.present{where_host} "
            f"order by l.last_checked_at desc limit 20"),
        ("host", "noticed", "path"),
    )

    has_fetches = db.query(
        "select count(*)::text from pg_class "
        "where relname = 'fetches' and relnamespace = 'public'::regnamespace")
    if has_fetches and int(has_fetches[0][0]) > 0:
        table(
            "URLs anything has ever pulled",
            db.query("select status::text, count(*)::text from fetches "
                     "group by 1 order by 2 desc"),
            ("status", "urls"),
        )

    print()
    print("Ask about one file:")
    print("  psql -h 127.0.0.1 -p 5433 -U postgres -d alex \\")
    print("    -c \"select * from have_we_got('$(sha256sum /path/to/file)')\"")
    print()
    print("Ask about one URL, before pulling it:")
    print("  psql ... -c \"select * from should_fetch('https://example.com/thing.iso')\"")
    print()
    return 0


# ---------------------------------------------------------------------------
# Config file
# ---------------------------------------------------------------------------
#
# Plain text, because a person has to be able to read and edit it over SSH
# without remembering a syntax. A line with an "=" is a setting named after the
# long flag; anything else is a directory to scan. Comments start with #.
#
#     # /etc/alex/scan.conf
#     host = plabs-pi
#     exclude = *.iso
#     confirm-every-days = 7
#
#     /DATA/Media
#     /DATA/Downloads
#
# Command-line arguments win over anything in here.

def read_config(path: Path) -> tuple[dict[str, str], list[str], list[str]]:
    settings: dict[str, str] = {}
    excludes: list[str] = []
    roots: list[str] = []

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip().lower().replace("_", "-")
            value = value.strip()
            if key == "exclude":
                excludes.append(value)
            elif key == "root":
                roots.append(value)
            else:
                settings[key] = value
            continue
        roots.append(line)

    return settings, excludes, roots


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan_inventory.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Tell Alex what is already on this machine, so nothing gets "
            "downloaded twice and a person can check what we have."),
        epilog=(
            "It reads your files and never writes, moves or deletes one.\n"
            "\n"
            "  --dry-run is OFF by default. Without it, this writes to Alex.\n"
            "  Run it with --dry-run first on anything you have not scanned before.\n"
            "\n"
            "Examples:\n"
            "  scan_inventory.py --dry-run /DATA/Media\n"
            "  scan_inventory.py /DATA/Media /DATA/Downloads\n"
            "  scan_inventory.py --config /etc/alex/scan.conf\n"
            "  scan_inventory.py --report\n"),
    )

    parser.add_argument("roots", nargs="*", help="directories (or single files) to scan")

    parser.add_argument("--dry-run", action="store_true", default=None,
                        help="walk and hash, report what would happen, write nothing")
    parser.add_argument("--report", action="store_true", default=None,
                        help="print what Alex already holds and exit; no walking, "
                             "no writes")

    parser.add_argument("--config", metavar="FILE",
                        help="read roots and settings from a file (see README)")
    parser.add_argument("--host", metavar="NAME",
                        help="how a person names this machine: plabs-pi, zeus, "
                             "jetson. Defaults to the system hostname")
    parser.add_argument("--exclude", metavar="GLOB", action="append",
                        help="skip names matching this glob; repeatable. Added to "
                             "the built-in list, which already covers .git, "
                             "node_modules, @eaDir, .Trash and partial downloads")
    parser.add_argument("--show-excludes", action="store_true",
                        help="print the built-in exclude list and exit")

    parser.add_argument("--rehash", action="store_true", default=None,
                        help="re-read every file even if size and mtime are "
                             "unchanged. Slow, and the answer is the same unless "
                             "something has rewritten a file behind its timestamp")
    parser.add_argument("--confirm-every-days", type=int, metavar="N",
                        help="re-tell Alex about an unchanged file at most this "
                             "often, so last_checked_at does not drift (default 7)")
    parser.add_argument("--min-size", metavar="BYTES",
                        help="ignore files smaller than this (default 1: an empty "
                             "file has no contents to hold)")
    parser.add_argument("--max-files", type=int, metavar="N",
                        help="stop after this many files. Nothing is marked "
                             "missing after a partial walk")
    parser.add_argument("--one-file-system", action="store_true", default=None,
                        help="do not cross into another filesystem, so a "
                             "mountpoint does not pull in a whole NAS")
    parser.add_argument("--follow-symlinks", action="store_true", default=None,
                        help="follow symlinks. Off by default: it double counts "
                             "and it can loop")
    parser.add_argument("--missing-limit", type=int, metavar="N",
                        help="refuse to mark more than this many locations missing "
                             "in one run (default 1000). A disk that did not mount "
                             "should not empty the library")

    parser.add_argument("--state", metavar="FILE",
                        help="the size/mtime cache. Delete it and everything is "
                             "re-hashed, slowly, to the same answer")
    parser.add_argument("--batch", type=int, metavar="N",
                        help="database calls per transaction (default 500)")

    parser.add_argument("--dsn", metavar="URI",
                        help="libpq connection string. Otherwise PGHOST, PGPORT, "
                             "PGUSER, PGDATABASE, defaulting to "
                             "127.0.0.1:5433/alex as postgres")
    parser.add_argument("--pghost", metavar="HOST")
    parser.add_argument("--pgport", metavar="PORT")
    parser.add_argument("--pguser", metavar="USER")
    parser.add_argument("--pgdatabase", metavar="NAME")
    parser.add_argument("--db", choices=("auto", "psycopg", "psql"), default="auto",
                        help="how to reach Postgres (default auto: psycopg if it "
                             "is installed, psql if it is not)")
    parser.add_argument("--psql", metavar="COMMAND",
                        help="the psql command, if it is not just 'psql'. On the "
                             "Pi: --psql 'docker exec -i alex-db psql'")

    parser.add_argument("-v", "--verbose", action="store_true", help="say every file")
    parser.add_argument("-q", "--quiet", action="store_true", help="say almost nothing")

    return parser


def apply_config(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Fill in from the config file, then from the built-in defaults.

    Anything given on the command line is already set and is left alone, which
    is what makes a config file a starting point rather than a straitjacket.
    """
    settings: dict[str, str] = {}
    if args.config:
        path = Path(args.config).expanduser()
        if not path.exists():
            parser.error(f"config file not found: {path}")
        settings, excludes, roots = read_config(path)
        args.exclude = (args.exclude or []) + excludes
        args.roots = list(args.roots) + roots

    # --report shows the whole fleet unless a host was actually asked for.
    # Remembered before the default fills it in, because after that every run
    # has a host and there is no way to tell the two apart.
    args.host_given = args.host is not None or "host" in settings

    def pick(name: str, fallback, convert=lambda v: v):
        current = getattr(args, name)
        if current is not None and current is not False:
            return
        key = name.replace("_", "-")
        if key in settings:
            setattr(args, name, convert(settings[key]))
        else:
            setattr(args, name, fallback)

    def as_bool(value: str) -> bool:
        return value.strip().lower() in ("1", "true", "yes", "on")

    pick("host", default_host())
    pick("dry_run", False, as_bool)
    pick("report", False, as_bool)
    pick("rehash", False, as_bool)
    pick("one_file_system", False, as_bool)
    pick("follow_symlinks", False, as_bool)
    pick("confirm_every_days", 7, int)
    pick("max_files", 0, int)
    pick("missing_limit", 1000, int)
    pick("batch", 500, int)
    args.batch = max(1, args.batch)     # a batch of zero would never flush
    pick("psql", "psql")
    pick("dsn", os.environ.get("ALEX_DSN"))
    pick("pghost", None)
    pick("pgport", None)
    pick("pguser", None)
    pick("pgdatabase", None)
    pick("state", None)

    # min_size is parsed rather than picked, because it accepts 10M.
    raw_min = args.min_size if args.min_size is not None else settings.get("min-size", "1")
    try:
        args.min_size = parse_size(str(raw_min))
    except ValueError:
        parser.error(f"--min-size: not a size: {raw_min!r}")

    args.state = Path(args.state).expanduser() if args.state else default_cache_path()


def main(argv: Sequence[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv[1:])

    if args.show_excludes:
        print("Built-in excludes (matched on the name, case-insensitively):")
        for pattern in DEFAULT_EXCLUDES:
            print(f"  {pattern}")
        print("\nAdd more with --exclude GLOB, repeatable.")
        return 0

    apply_config(args, parser)
    log = Log(quiet=args.quiet, verbose=args.verbose)

    if not args.report and not args.roots:
        parser.error("give at least one directory to scan, or --report, "
                     "or --config FILE")

    _conninfo, shown = build_conninfo(args)

    try:
        db: Database | None = open_database(args)
    except DatabaseError as exc:
        if args.dry_run:
            # A dry run with no database is still useful: it walks, hashes and
            # counts. It just cannot say which of these Alex already knows.
            log.warn(f"no database ({exc}); dry run will not check what Alex "
                     f"already knows")
            db = None
        else:
            print(f"cannot reach Alex: {exc}", file=sys.stderr)
            return 1
    except Exception as exc:                           # noqa: BLE001
        print(f"cannot reach Alex: {exc}", file=sys.stderr)
        return 1

    if args.report:
        if db is None:
            print("--report needs the database", file=sys.stderr)
            return 1
        try:
            return report(db, args.host if args.host_given else None)
        except DatabaseError as exc:
            print(f"cannot report: {exc}", file=sys.stderr)
            return 1
        finally:
            db.close()

    roots = []
    for root in args.roots:
        resolved = os.path.abspath(os.path.expanduser(root))
        if not os.path.exists(resolved):
            log.warn(f"not there, skipping: {resolved}")
            continue
        roots.append(resolved.rstrip(os.sep) or os.sep)

    if not roots:
        print("nothing to scan", file=sys.stderr)
        return 2

    # Two roots where one contains the other means every file underneath is
    # walked and hashed twice for one row. Harmless — record_holding is
    # idempotent — but it doubles the slowest part of the job, so say so.
    for root in roots:
        for other in roots:
            if root != other and root.startswith(other.rstrip(os.sep) + os.sep):
                log.warn(f"{root} is inside {other}; everything under it will "
                         f"be walked twice. Drop one of them.")

    cache = Cache(args.state, read_only=bool(args.dry_run))
    scanner = Scanner(args, db, cache, log)

    log.say()
    log.say("=" * 66)
    log.say(" Alex — scanning what this machine already has")
    log.say("=" * 66)
    log.say("  mode        " + (
        "DRY RUN — nothing will be written to Alex or to the cache"
        if args.dry_run else "writing to Alex"))
    log.say(f"  host        {scanner.host}")
    log.say(f"  database    {db.label if db else 'none'}  ->  {shown}")
    log.say(f"  cache       {args.state}")
    log.say(f"  excludes    {len(scanner.excludes)} patterns "
            f"({len(args.exclude or [])} of them yours)")
    log.say(f"  roots       {len(roots)}")

    started = time.monotonic()
    fully_walked: list[str] = []

    # Before the walk, not after it. Hashing a media library and then finding
    # out the schema is not there is an hour nobody gets back.
    if db is not None:
        try:
            check_schema(db)
            if not args.dry_run:
                scanner.counts.holdings_before, scanner.counts.locations_before = \
                    scanner.table_counts()
        except DatabaseError as exc:
            print(f"cannot use this database: {exc}", file=sys.stderr)
            cache.close()
            db.close()
            return 1

    exit_code = 0
    try:
        for root in roots:
            if scanner.scan_root(root):
                fully_walked.append(root)
            if scanner.truncated:
                break

        if fully_walked and not scanner.truncated:
            scanner.sweep_missing(fully_walked)
        scanner.flush()

    except KeyboardInterrupt:
        scanner.interrupted = True
        exit_code = 130
        log.clear_progress()
        try:
            scanner.flush()
        except DatabaseError as exc:
            log.warn(f"final write failed: {exc}")
    except DatabaseError as exc:
        log.clear_progress()
        print(f"\nwrite failed: {exc}", file=sys.stderr)
        print("Nothing was half-written — each batch is one transaction. "
              "Fix the cause and run it again.", file=sys.stderr)
        exit_code = 1

    if db is not None and not args.dry_run and exit_code != 1:
        try:
            scanner.counts.holdings_after, scanner.counts.locations_after = \
                scanner.table_counts()
        except DatabaseError:
            pass

    elapsed = time.monotonic() - started
    log.clear_progress()
    if exit_code != 1:
        print_summary(scanner, args, elapsed, log)

    cache.close()
    if db is not None:
        db.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
