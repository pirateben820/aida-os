"""
Where an AIDA-ID deployment keeps its state.

One root, configured once, with a fixed subdirectory per purpose. Every store
in this package — the ledger, the claim store, the pin store, the trust store,
a door's roster, the nonce store, the receipt deny-list — hangs off the same
`StoreLayout`, so a deployment sets one path and knows where everything is.

**No absolute path is compiled in.** The v0 system wrote to `/var/lib/aida`,
which on Windows silently became `C:\\var\\lib\\aida` and was created there
without a word. The root here is an explicit argument, or an environment
variable, or the platform's own answer for per-user data — in that order, and
never a literal.

The durable-write helpers live here for the same reason the root does: three
modules had grown their own copy of "write this JSON object where a crash
cannot leave half of it", and three copies of a fail-closed rule is three
places for it to stop being fail-closed.

Two of those copies were also wrong in the same way, so the corrected version
is published here once and imported everywhere.

*The staging file had a fixed name.* Every writer to one store key staged its
bytes through `<name>.tmp`, which is not a temporary file but a second store
key that every writer collides on. On Windows the second writer's `open`
fails and the update is lost loudly; on POSIX two writers interleave into one
staging file and the update is lost silently. `unique_temp_name` draws a fresh
name per write, and nothing in this package may stage a write through a name
it did not draw.

*The lock had no owner.* An exclusive-create lock file carrying nothing cannot
be told from a lock held by a process that died three days ago, so one crash
made every later write to that key fail forever -- a permanent, silent denial
of service on one identity. The holder records its pid and the second it took
the lock, and a lock older than `STALE_LOCK_SECONDS` is broken and reported
through `on_broken`, never waited on and never silently ignored.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from .errors import EncodingError, PolicyError
from .jcs import canonicalize
from .timefmt import duration_seconds

STORE_ROOT_ENV_VARS: tuple[str, ...] = (
    "AIDA_ID_HOME",
    "AIDA_ID_ROOT",
    "AIDA_ID_STORE_ROOT",
    "AIDA_ID_DATA_DIR",
)
"""Environment variables consulted, in order, for the store root."""

SUBDIRECTORIES: Mapping[str, str] = {
    "ledger": "ledger",
    "keychain": "keychain",
    "checkpoints": "checkpoints",
    "pins": "pins",
    "issuers": "issuers",
    "claims": "claims",
    "trust": "trust",
    "doors": "doors",
    "nonces": "nonces",
    "receipts": "receipts",
}
"""One directory per purpose, under one root. The names are part of the layout:
an operator who backs up the root backs up every store, and an operator who
looks inside it can tell what each directory holds without reading the code."""

SLUG_KEEP = 40
SLUG_DIGEST = 12

TEMP_NAME_BYTES = 8
"""Randomness in a staging file's name. One draw per write, never a constant."""

STALE_LOCK_SECONDS: float = 60.0
"""How long a lock may go unrefreshed before a later writer may break it."""

LOCK_SUFFIX = ".lock"
LOCK_POLL_SECONDS = 0.02

LOCK_CONFIRM_POLLS = 2
"""How many consecutive polls must find nothing usable in a lock before it is
declared debris.

`create_exclusive` publishes the name and *then* writes the bytes, so there is
a real instant in which a lock file exists and is empty while its holder is
very much alive. One poll cannot tell that instant from an interrupted write;
two polls a `LOCK_POLL_SECONDS` apart can, and without this a waiting writer
breaks a live lock and two holders run at once -- the exact condition the lock
exists to prevent, introduced by its own recovery path."""

LOCK_TOKEN_BYTES = 8
"""Randomness in a lock record's ownership token. One draw per acquisition."""

RETRY_ATTEMPTS = 100
RETRY_PAUSE_SECONDS = 0.01

SWEEP_BUDGET: int = 64
"""Directory entries one automatic sweep may examine. Amortized, not per-call."""

MINT_GRACE_SECONDS: float = 5.0
"""A store record is created and then written; a file younger than this may be a
write in flight and is never garbage on the strength of being unreadable."""

QUARANTINE_SUFFIX = ".quarantine"
"""What an unreadable record older than the grace is renamed to."""

_NOT_A_RECORD_SUFFIXES: tuple[str, ...] = (".tmp", LOCK_SUFFIX, QUARANTINE_SUFFIX)
"""Names a sweep never treats as store records: staging files it did not draw,
lock files belonging to `exclusive_lock`, and entries a previous sweep already
set aside. Quarantining a quarantine file would rename it forever."""

_UNREADABLE = "fail closed on an unreadable store"
_CORRUPT = "fail closed on a corrupt store"
_WRITE_FAILS = "a store write that fails, fails"
_ONE_WRITER = "one writer at a time on one store key"


def default_store_root() -> Path:
    """Where a store lives when no root is passed.

    Environment first, then the platform's own answer for per-user data.
    """
    for name in STORE_ROOT_ENV_VARS:
        value = os.environ.get(name)
        if value:
            return Path(value).expanduser()
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "aida-id"
    share = os.environ.get("XDG_DATA_HOME")
    if share:
        return Path(share) / "aida-id"
    return Path.home() / ".local" / "share" / "aida-id"


def store_root(root: str | os.PathLike[str] | None = None) -> Path:
    """An explicit root, or the configured default. Never a compiled-in path."""
    if root is not None:
        return Path(root).expanduser()
    return default_store_root()


def store_slug(locator: str) -> str:
    """A filesystem-safe, collision-resistant directory name for a locator.

    An issuer locator carries `:` and `/`, both of which Windows refuses in a
    path component, so the readable part is folded and a digest of the exact
    byte string keeps two locators that fold alike apart.
    """
    keep = "".join(
        char if char.isascii() and (char.isalnum() or char in "._-") else "-"
        for char in locator.lower()
    ).strip("-")[:SLUG_KEEP]
    digest = hashlib.sha256(locator.encode("utf-8")).hexdigest()[:SLUG_DIGEST]
    return f"{keep or 'issuer'}-{digest}"


def digest_name(value: str) -> str:
    """A case-safe filename for a store key with no readable part.

    `code_id`, a nonce and a receipt token are all base64url and therefore
    case-significant, while NTFS is not, so the key is never a path component:
    the path is a digest of it.
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StoreLayout:
    """One configured root and the directory each store lives in beneath it."""

    root: Path

    @classmethod
    def at(cls, root: str | os.PathLike[str] | None = None) -> "StoreLayout":
        """The layout under an explicit root, or under the configured default."""
        return cls(root=store_root(root))

    def directory(self, purpose: str) -> Path:
        """The directory one purpose owns, refusing a purpose with no place."""
        if purpose not in SUBDIRECTORIES:
            raise PolicyError(
                f"{purpose!r} is not one of {sorted(SUBDIRECTORIES)}",
                rule="every store has a named place under one root",
            )
        return self.root / SUBDIRECTORIES[purpose]

    @property
    def ledger(self) -> Path:
        return self.directory("ledger")

    @property
    def keychain(self) -> Path:
        return self.directory("keychain")

    @property
    def checkpoints(self) -> Path:
        return self.directory("checkpoints")

    @property
    def pins(self) -> Path:
        return self.directory("pins")

    @property
    def issuers(self) -> Path:
        return self.directory("issuers")

    @property
    def claims(self) -> Path:
        return self.directory("claims")

    @property
    def trust(self) -> Path:
        return self.directory("trust")

    @property
    def doors(self) -> Path:
        return self.directory("doors")

    @property
    def nonces(self) -> Path:
        return self.directory("nonces")

    @property
    def receipts(self) -> Path:
        return self.directory("receipts")


_STORE_RECORD = "a store record that cannot be read is a typed refusal, never a raw exception"


def require_member(raw: Mapping[str, Any], name: str, *, record: str) -> Any:
    """`raw[name]`, or an `EncodingError` naming the record and the member.

    **The class sweep this came out of.** Every `from_json` in this package
    read its required members with `raw["x"]`, so a store record that is valid
    JSON and an object but is missing a member raised a bare `KeyError` --
    which is not an `AidaIdError`, so it walked straight through every
    `except AidaIdError` a caller wrote. That is the same defect C-1 named at
    `door.py:420`, where `MembershipState(...)` raised a bare `ValueError` on a
    corrupt record; the order fixed the one site it measured and this is the
    rest of its class. `Membership`, `TrustRow`, `TrustEvent`,
    `FirstContactRecord`, `IssuerHonor`, `KeyPin` and `ledger.Pin` are all read
    back off disk by code that catches `AidaIdError` and nothing else.
    """
    try:
        return raw[name]
    except (KeyError, TypeError) as exc:
        raise EncodingError(
            f"a stored {record} is missing {name!r}", rule=_STORE_RECORD
        ) from exc


def read_json(path: Path) -> dict[str, Any] | None:
    """One stored JSON object, or None when it is not there."""
    if not path.exists():
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"could not read {path}: {exc}", rule=_UNREADABLE) from exc
    try:
        obj = json.loads(raw)
    except ValueError as exc:
        raise PolicyError(f"{path} is not JSON: {exc}", rule=_CORRUPT) from exc
    if not isinstance(obj, dict):
        raise PolicyError(f"{path} is not a JSON object", rule=_CORRUPT)
    return obj


def unique_temp_name(path: Path) -> Path:
    """A staging name beside `path` that no concurrent writer can also draw.

    A fixed `<name>.tmp` is a second store key, not a temporary file: two
    writers to one key contend for it, and the contention is a hard error on
    Windows and a silent interleave on POSIX. It is the mechanism behind the
    lost trust update, and it is fixed here rather than in each caller.
    """
    return path.with_name(f"{path.name}.{secrets.token_hex(TEMP_NAME_BYTES)}.tmp")


def create_exclusive(path: Path, obj: Mapping[str, Any]) -> bool:
    """Create `path` holding canonical JSON, or return False if it exists.

    The exclusive create is the linearization point of every operation in this
    package that must happen exactly once: on every filesystem this code runs
    on, exactly one caller can create a given name. `rename` was the other
    candidate and is atomic on POSIX, but its overwrite semantics differ on
    Windows, and a primitive that means two different things on two platforms
    is not a primitive.

    False means the name was taken -- a decided outcome the caller acts on.
    Anything else is a store fault and raises, because a `PolicyError` turned
    into a False return is a fail-closed rule becoming an open door.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PolicyError(
            f"could not create {path.parent}: {exc}", rule=_WRITE_FAILS
        ) from exc
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    try:
        handle = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    except OSError as exc:
        raise PolicyError(f"could not create {path}: {exc}", rule=_WRITE_FAILS) from exc
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(canonicalize(obj))
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise PolicyError(f"could not write {path}: {exc}", rule=_WRITE_FAILS) from exc
    return True


# ---------------------------------------------------------------------------
# the one expiring-directory sweep
# ---------------------------------------------------------------------------


def entry_is_older_than(path: Path, seconds: float) -> bool:
    """True when `path`'s mtime is outside `seconds` of now. False if it cannot stat.

    A filesystem timestamp, read for housekeeping only. Nothing here is a
    signed value and no verification decision reads it; a clock that misreads
    it costs one delayed sweep.

    Lifted verbatim from `login._older_than`, which was the only correct copy
    in the tree. It is published here because three callers needed the same
    rule -- the nonce store, the deny list, and `exclusive_lock`'s recovery
    path -- and three copies of a fail-closed rule is three places for it to
    stop being fail-closed. It fails closed in both directions a caller uses
    it: a file it cannot stat is never old enough to delete, and never old
    enough to break a lock over.
    """
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return False
    return age > seconds


def quarantine(path: Path) -> bool:
    """Rename `path` to `<name>.quarantine` rather than deleting it.

    An unreadable record outside the grace is evidence, not garbage: for a deny
    list it is still a presented receipt, and deleting it un-spends it -- the
    presenter gets a second presentation of a single-use token. Best effort;
    never raises.
    """
    target = path.with_name(path.name + QUARANTINE_SUFFIX)
    try:
        os.replace(path, target)
    except OSError:
        return False
    return True


@dataclass(frozen=True)
class SweepPolicy:
    """One sweep rule, so two stores cannot implement two."""

    grace_seconds: float = MINT_GRACE_SECONDS
    budget: int = SWEEP_BUDGET


_SWEEP_CURSORS: dict[str, str] = {}
"""Where the last sweep of each directory stopped, so the next one resumes.

Keyed by the directory, holding the last entry name examined. A name rather
than an offset, because the directory changes between calls and an offset into
a list that shrank points at a different entry."""

_SWEEP_GUARD = threading.Lock()


def _remove_quietly(path: Path) -> bool:
    """Unlink `path`, best effort. A sweep never raises on what it cannot remove."""
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    return True


def sweep_expiring_directory(
    root: Path,
    *,
    expiry_of: Callable[[Path], str | None],
    now: str,
    keep: Path | None = None,
    policy: SweepPolicy = SweepPolicy(),
) -> tuple[int, int]:
    """Drop expired entries under `root`; return (dropped, examined).

    Never raises: any exception from `expiry_of` is treated as "unreadable",
    and an unreadable entry is QUARANTINED when it is older than the grace and
    LEFT ALONE when it is younger. It is never deleted on the strength of being
    unparseable -- a store that deletes what it cannot read un-spends a
    single-use token, and one that raises turns a write that would have
    succeeded into a failure. `expiry_of` returning None is the same answer as
    raising: the expiry was not determined, so nothing is decided against it.

    `keep` is never touched. Examines at most `policy.budget` entries per call,
    resuming where the last call stopped, so the amortized cost per call is
    bounded and the whole directory is still covered.

    `expiry_of` is the caller's hook precisely so that a store on an
    unauthenticated path can answer from the directory entry alone -- an mtime
    stamped with the record's own `expires_at` -- while an operator's full
    `purge` answers by reading the record. The sweep does not care which.
    """
    directory = Path(root)
    names: list[str] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name.endswith(_NOT_A_RECORD_SUFFIXES):
                    continue
                try:
                    if not entry.is_file():
                        continue
                except OSError:
                    continue
                names.append(entry.name)
    except OSError:
        return (0, 0)
    if not names:
        return (0, 0)
    names.sort()

    budget = policy.budget if policy.budget > 0 else 1
    key = str(directory)
    with _SWEEP_GUARD:
        cursor = _SWEEP_CURSORS.get(key)
        start = 0 if cursor is None else bisect.bisect_right(names, cursor)
        if start >= len(names):
            start = 0
        window = names[start : start + budget]
        if len(window) < budget and start:
            # **Wrap.** Without this, one call examines only what sorts after
            # the cursor, so a directory smaller than the budget is swept a
            # fraction at a time no matter how much budget is left: five
            # expired records and a budget of sixty-four dropped one per mint.
            # The budget is the bound on work, and the cursor is only where to
            # start -- it must never *reduce* the work below the budget while
            # entries are still unexamined.
            remaining = budget - len(window)
            window = window + [one for one in names[:start][:remaining]]
        _SWEEP_CURSORS[key] = window[-1]

    dropped = 0
    for name in window:
        path = directory / name
        if keep is not None and path == keep:
            continue
        try:
            expires_at = expiry_of(path)
        except Exception:  # noqa: BLE001 - a sweep classifies, it does not propagate
            expires_at = None
        decided = False
        expired = False
        if isinstance(expires_at, str):
            try:
                expired = duration_seconds(expires_at, now) > 0
                decided = True
            except Exception:  # noqa: BLE001 - a malformed instant is undecidable
                decided = False
        if not decided:
            if entry_is_older_than(path, policy.grace_seconds):
                quarantine(path)
            continue
        if expired and _remove_quietly(path):
            dropped += 1
    return (dropped, len(window))


# ---------------------------------------------------------------------------
# the lock
# ---------------------------------------------------------------------------


UNREADABLE_LOCK = object()
"""Sentinel: the lock file could not be opened at all, which is not the same
as a lock file that opened and held nothing. On Windows a file open for
reading cannot be deleted, so the two states race with each other during a
release and only the second one is evidence of anything."""


def _unlink_durably(path: Path) -> bool:
    """Remove `path`, retrying through Windows' transient sharing violations.

    Python opens files on Windows without `FILE_SHARE_DELETE`, so a waiting
    writer reading the holder's record makes the holder's own `unlink` fail
    with `ERROR_ACCESS_DENIED`. Swallowing that leaves the lock file behind
    after its holder is gone, and every later writer then waits out its full
    timeout on a lock nobody holds -- which is precisely the denial of service
    the owner record was added to prevent, reintroduced by the release path.
    """
    for _attempt in range(RETRY_ATTEMPTS):
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(RETRY_PAUSE_SECONDS)
    return False


def _lock_record(path: Path) -> dict[str, Any] | None | object:
    """The holder's record, None when it holds nothing usable, or the sentinel.

    `None` is a decided answer -- the file opened and what came out of it was
    empty, not JSON, or not an object -- and that is a broken lock. The
    sentinel is *no* answer, and a caller must poll again rather than treat it
    as evidence.
    """
    try:
        raw = path.read_bytes()
    except OSError:
        return UNREADABLE_LOCK
    if not raw.strip():
        return None
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def _lock_is_broken(record: Mapping[str, Any] | None, stale_after: float) -> bool:
    """True when the lock file holds nothing a live holder would have left.

    An unreadable, empty or malformed lock is an interrupted write, and half a
    lock holds nothing. A lock whose `taken_at` is older than `stale_after` was
    left by a process that is not coming back.
    """
    if record is None:
        return True
    taken_at = record.get("taken_at")
    if isinstance(taken_at, bool) or not isinstance(taken_at, int):
        return True
    return time.time() - taken_at > stale_after


def _release_own_lock(lock_path: Path, token: str) -> bool:
    """Unlink `lock_path` only when it still holds this acquisition's token.

    A holder whose lock was broken out from under it -- the recovery path
    below, or an operator -- used to remove whatever held the name by the time
    it left, which is the *new* holder's lock file, and a third writer then
    walked in behind it. The recovery path compounded the window instead of
    bounding it.

    A lock this cannot read is left alone: the stale-lock path reclaims it
    after `STALE_LOCK_SECONDS`, and a release that cannot prove ownership must
    not guess. Best effort and silent; a release never raises.
    """
    held = _lock_record(lock_path)
    if held is UNREADABLE_LOCK or not isinstance(held, dict):
        return False
    if held.get("token") != token:
        return False
    return _unlink_durably(lock_path)


@contextmanager
def exclusive_lock(
    path: Path,
    *,
    timeout: float = 10.0,
    stale_after: float = STALE_LOCK_SECONDS,
    on_broken: Callable[[Path, Mapping[str, Any] | None], None] | None = None,
) -> Iterator[None]:
    """Serialize writers on `path` through `<path>.lock`.

    The lock file holds `{"pid": ..., "taken_at": ..., "token": ...}` --
    `taken_at` an int, because `jcs.canonicalize` refuses floats. A lock that
    `_lock_is_broken` calls broken is unlinked, reported through `on_broken`,
    and the acquire retried; anything else is polled until `timeout` and then
    raises.

    Breaking a stale lock is deliberately noisy rather than silent: the caller
    is told which lock it broke and what was in it, because a lock that had to
    be broken means a writer died mid-operation and the state under it is
    worth looking at.

    **An empty or unparseable lock is not debris on poll count alone.**
    `create_exclusive` publishes the name and then writes the record, so there
    is a real instant in which a live holder's lock file is empty, and nothing
    bounds how long a thread may sit in it: a GC pause, a page fault, or being
    descheduled twice on exactly the loaded machine that produced the
    contention. Two samples 20 ms apart is a probability argument, not a rule.
    Such a lock is broken only once its mtime is outside `MINT_GRACE_SECONDS`,
    the same grace the nonce store applies to the identical "created empty and
    then written" problem, *and* only once this waiter has watched it hold
    nothing for that whole grace. `LOCK_CONFIRM_POLLS` remains as a secondary
    condition and is no longer sufficient on its own. The consequence is that a
    caller whose `timeout` is inside the grace refuses rather than breaking an
    empty lock at all, and a caller willing to wait longer than the grace still
    reclaims an abandoned one.

    The window itself is not removed, and that is deliberate: staging the
    record and `os.replace`-ing it into place would make the publish atomic and
    would also destroy the exclusive-create semantics every once-only operation
    in this package linearizes on, because `os.replace` overwrites. A record
    with a well-formed `taken_at` is still broken on staleness alone, so a
    writer that died holding a *complete* lock is reclaimed as before.
    """
    lock_path = path.with_name(path.name + LOCK_SUFFIX)
    token = secrets.token_hex(LOCK_TOKEN_BYTES)
    deadline = time.monotonic() + timeout
    unusable = 0
    unusable_since: float | None = None
    while True:
        try:
            took = create_exclusive(
                lock_path,
                {"pid": os.getpid(), "taken_at": int(time.time()), "token": token},
            )
        except PolicyError:
            # Windows refuses to open a name whose deletion is still pending
            # with ERROR_ACCESS_DENIED rather than reporting it as existing,
            # so a lock being released this instant arrives here as a store
            # fault. That is contention: poll it out, and surface it only if
            # it outlives the timeout, so a directory that genuinely cannot be
            # written still fails and still fails closed.
            if time.monotonic() >= deadline:
                raise
            time.sleep(LOCK_POLL_SECONDS)
            continue
        if took:
            break
        holder = _lock_record(lock_path)
        record = None if holder is UNREADABLE_LOCK else holder
        if record is None:
            unusable += 1
            if unusable_since is None:
                unusable_since = time.monotonic()
        else:
            unusable = 0
            unusable_since = None
        stale = record is not None and _lock_is_broken(record, stale_after)
        # Three conditions, and the file's own age is not enough on its own.
        # The mtime grace and a waiter's timeout can cross inside one 20 ms
        # poll -- measured, that is R-07's trace exactly: the waiter declared
        # debris in the same iteration its deadline expired and walked in on a
        # live holder on its way out the door. A waiter must therefore also
        # have *watched* the lock hold nothing for the whole grace, which it
        # cannot have done before its own deadline when the deadline is inside
        # the grace, and the deadline is tested first so a caller that has run
        # out of time refuses rather than starting a recovery it will not use.
        # A caller willing to wait longer than the grace still reclaims an
        # abandoned empty lock, so this is not the permanent denial of service
        # the owner record was added to prevent.
        debris = (
            record is None
            and unusable >= LOCK_CONFIRM_POLLS
            and unusable_since is not None
            and time.monotonic() - unusable_since >= MINT_GRACE_SECONDS
            and entry_is_older_than(lock_path, MINT_GRACE_SECONDS)
        )
        if time.monotonic() >= deadline:
            held_by = record.get("pid") if record is not None else None
            raise PolicyError(
                f"could not acquire {lock_path} within {timeout}s;"
                f" it is held by pid {held_by!r}",
                rule=_ONE_WRITER,
            )
        if stale or debris:
            _unlink_durably(lock_path)
            if on_broken is not None:
                on_broken(lock_path, record)
            unusable = 0
            unusable_since = None
            continue
        time.sleep(LOCK_POLL_SECONDS)
    try:
        yield
    finally:
        _release_own_lock(lock_path, token)


def _replace_durably(temporary: Path, path: Path) -> None:
    """`os.replace`, retried through Windows' transient rename contention.

    Two threads renaming onto one destination is legal on POSIX and fails on
    Windows with `ERROR_ACCESS_DENIED` while the other rename is in flight.
    That is contention between writers, not a store fault, and a durable-write
    helper that surfaces it as `PolicyError: could not write ...` is how the
    lost trust update presented itself. The retry is bounded, and a rename
    that still cannot happen after `RETRY_ATTEMPTS` raises as before.
    """
    last: OSError | None = None
    for _attempt in range(RETRY_ATTEMPTS):
        try:
            os.replace(temporary, path)
            return
        except FileNotFoundError:
            raise
        except OSError as exc:
            last = exc
            time.sleep(RETRY_PAUSE_SECONDS)
    assert last is not None
    raise last


def write_json(path: Path, obj: Mapping[str, Any]) -> Path:
    """Write one JSON object durably, replacing whatever was there."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = unique_temp_name(path)
    try:
        with open(temporary, "wb") as handle:
            handle.write(canonicalize(obj))
            handle.flush()
            os.fsync(handle.fileno())
        _replace_durably(temporary, path)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise PolicyError(f"could not write {path}: {exc}", rule=_WRITE_FAILS) from exc
    return path


def append_line(path: Path, obj: Mapping[str, Any]) -> Path:
    """Append one JSON line durably; a journal that cannot be written raises."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "ab") as handle:
            handle.write(canonicalize(obj) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise PolicyError(
            f"could not append to {path}: {exc}", rule=_WRITE_FAILS
        ) from exc
    return path


def read_lines(path: Path) -> list[dict[str, Any]]:
    """Every JSON line of a journal, oldest first."""
    if not path.exists():
        return []
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"could not read {path}: {exc}", rule=_UNREADABLE) from exc
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(raw.splitlines()):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise PolicyError(
                f"{path} line {number + 1} is not JSON: {exc}", rule=_CORRUPT
            ) from exc
        if not isinstance(row, dict):
            raise PolicyError(
                f"{path} line {number + 1} is not a JSON object", rule=_CORRUPT
            )
        rows.append(row)
    return rows


__all__ = [
    "LOCK_SUFFIX",
    "MINT_GRACE_SECONDS",
    "QUARANTINE_SUFFIX",
    "STALE_LOCK_SECONDS",
    "STORE_ROOT_ENV_VARS",
    "SUBDIRECTORIES",
    "SWEEP_BUDGET",
    "StoreLayout",
    "SweepPolicy",
    "append_line",
    "create_exclusive",
    "default_store_root",
    "digest_name",
    "entry_is_older_than",
    "exclusive_lock",
    "quarantine",
    "read_json",
    "read_lines",
    "store_root",
    "store_slug",
    "sweep_expiring_directory",
    "unique_temp_name",
    "write_json",
]
