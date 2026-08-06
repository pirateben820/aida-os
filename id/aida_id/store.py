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
of service on one identity. The holder records who it is, and a lock whose
holder can be shown to be gone is broken and reported through `on_broken`,
never waited on and never silently ignored.

*The lock's liveness was decided by a clock two machines merely hoped agreed.*
`time.time() - record["taken_at"] > stale_after` subtracts **another
process's** wall clock from this one's. A forward step larger than the
staleness window -- an NTP correction, a VM resume, a hypervisor catch-up, and
this alpha is VM-only -- makes every live lock in the deployment read as
abandoned at the same instant; measured, that admitted a second writer to a
chain and appended a block at a tip another writer held. A backward step makes
the age negative and the lock permanently unbreakable, which is the denial of
service the owner record exists to prevent. Those are not two defects. They are
one subtraction, and it is gone: a lock's liveness is now established by
evidence *this* process can itself produce, and `taken_at` stays in the record
as evidence for an operator, read by nothing that decides.

Two kinds of evidence qualify, in this order. First, an affirmative proof that
the holding process is gone: the record names a host, a pid and a **process
start token** that changes when a pid is reused, so when the record names this
host and the platform probe answers, `pid absent` or `start token differs` is
`dead`, and a dead lock is debris immediately with no waiting and no clock.
Anything else -- another host, a probe this platform cannot make -- is
`unknown`, and the evidence is simply absent. Second, this process's own
`time.monotonic()` observation of a byte-identical record: a lock is stale only
once *this* process has watched it hold the same bytes for `stale_after`
seconds. Monotonic clocks do not step. **Any change to the record's bytes
resets the watch**, which is what makes it sound -- a holder that released and
a new holder that took the name produce different bytes, so no observation ever
carries across an ownership change.

*The successor design is a lease, and it is deliberately not this round.* A
refresher thread per held lock is the textbook answer and the right one for a
long-running service. It is also a background thread inside a `contextmanager`
that callers hold across `fsync`s and whole-chain verification, and putting a
thread lifecycle inside the one primitive every store linearizes on is a larger
regression surface than the two mechanisms above, which need no threads. It is
recorded here as the successor rather than smuggled in as a comment.

*The break removed whatever held the name.* The release proved ownership --
read the record, compare the token, unlink -- and the acquire loop's recovery
twenty lines above did the same act with no proof at all, having established
only that a record it read one poll ago looked old. Both judgements now re-prove
themselves immediately before the unlink, through **one function each**:
`_unlink_if_token` serves the release *and* the stale break, so after this edit
the two cannot disagree, because there is nothing left to disagree about; and
`_unlink_if_unusable` re-reads and unlinks only if what comes out is still the
decided `None`. `UNREADABLE_LOCK` is not a decision and authorizes no unlink
anywhere.

**The residual is stated rather than hidden, and so is the platform it hides
on.** Neither construction is a compare-and-swap: a third party can still
replace the file between the re-read and the `unlink`. What the repair removes
is the *interval* -- from a whole poll cycle plus the grace down to two adjacent
syscalls -- and what it removes completely is the asymmetry, which was the
defect. And the reason the shipped suite never saw the old break cause harm is
a **Windows** file-sharing rule: Python opens without `FILE_SHARE_DELETE`, so
while a holder's descriptor is open a waiter's `unlink` fails. **This system
ships on Arch Linux**, where `unlink` succeeds on an open file and the holder
writes on into an orphaned inode with `create_exclusive` still returning True.
A reader of a green suite must not conclude otherwise.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from .errors import EncodingError, PolicyError
from .jcs import canonicalize
from .timefmt import SKEW_SECONDS, duration_seconds, is_canonical_ts, parse_ts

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

LOCK_WATCH_SECONDS: float = STALE_LOCK_SECONDS
"""How long ONE process must watch a byte-identical lock record, on its own
monotonic clock, before it may call that lock stale. Never a wall clock, and
never a timestamp another process wrote."""

MAX_LOCK_TIMEOUT_SECONDS: float = 60.0
"""The longest a caller may wait for a store key before it MUST fail closed.

`timeout` got a floor last round -- a caller that cannot outwait
`MINT_GRACE_SECONDS` can never reclaim an abandoned lock -- and no ceiling, so
`exclusive_lock(timeout=10**9)` was accepted. `Door.admit`, `TrustStore.apply`
and `LedgerStore.append` all take this lock **inside a request**, so an
unbounded timeout is not a patient handler, it is one that never returns: the
contention bound the timeout exists to impose is removed by widening the knob
that imposes it. A minute is longer than any critical section in this package
and shorter than any caller's own patience, which is what a ceiling on a
failure deadline has to be.

Refused, never clamped. A silently repaired configuration value is a deployment
running a rule nobody chose -- `SweepPolicy`'s ruling, and this package's third
application of it."""

MAX_LOCK_STALE_SECONDS: float = 600.0
"""The longest this process may watch a lock before it may call it stale.

The floor is `MINT_GRACE_SECONDS` and its argument is the stronger one: below
the grace this takes a lock away from a live holder. The ceiling's argument is
the mirror image and is what T-02's repair created. `holder_liveness` returns
`DEAD` only for a record naming **this** machine, so for a lock another machine
wrote -- and on any platform where `machine_identity()` is None -- the monotonic
watch is the *whole* recovery path. Widened past it, a crashed writer's lock is
never reclaimed at all, which is the permanent denial of service on one
identity's chain, trust row and membership that the owner record was added to
prevent, reintroduced through the argument that replaced the wall clock.

Ten minutes is an order of magnitude above the default watch and still inside
the window a contended entry survives in `_LOCK_WATCH`, which is bounded at
`WATCH_MEMORY`: a window longer than the watch can remember is a recovery no
process reaches."""

BROKEN_LOCK_MEMORY: int = 64
"""How many broken locks the default `on_broken` handler remembers.

Bounded on purpose. A record of breaks is exactly the kind of process state
that only ever grows, and this module already carries one measured instance of
that class in its sweep cursors."""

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

class _KeepNothing:
    """The explicit "this caller is writing nothing a sweep must spare" answer.

    A named singleton rather than a `None` default, for the reason
    `login.no_withdrawal_notices` is a named function: `keep` is what stops a
    sweep removing the key its caller is in the middle of writing, and that is
    the guarantee standing between the sweep and handing two presenters of one
    token the exclusive create. A caller that omits it does not get a weaker
    sweep by choice, it gets one by accident -- and an omitted argument MUST
    NOT silently remove a check. Passing this is a decision; omitting the
    argument is not, and is refused.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - a debugging affordance
        return "store.KEEP_NOTHING"


KEEP_NOTHING = _KeepNothing()
"""See `_KeepNothing`. The sentinel a sweep's caller passes when it protects
nothing."""


def skip_nothing(_path: Path) -> bool:
    """The explicit "every entry in these buckets is mine to judge" answer.

    `purge_live_buckets`' twin of `KEEP_NOTHING`. The nonce store passes a real
    predicate -- a `.burned` leftover is a burn in flight and belongs to a
    different pass on a different grace -- and a caller that omits the argument
    silently claims there is no such family in its store. That claim is either
    true and worth stating, or false and worth failing on.
    """
    return False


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


_SWEEP_KNOB = "a sweep knob is refused, never repaired"


def require_count(value: Any, name: str, *, minimum: int) -> int:
    """An `int` that is not a `bool` and is at least `minimum`, or a refusal.

    A `bool` is an `int`, so the type guard comes first and separately, exactly
    as `purge_every` has been guarded in both stores since R-01.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{name} must be an integer, got {type(value).__name__}", rule=_SWEEP_KNOB
        )
    if value < minimum:
        raise PolicyError(f"{name} is {value}, below {minimum}", rule=_SWEEP_KNOB)
    return value


def _require_seconds(value: Any, name: str, *, minimum: float) -> float:
    """A real number of seconds, not a `bool`, at least `minimum`, or a refusal."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EncodingError(
            f"{name} must be a number of seconds, got {type(value).__name__}",
            rule=_SWEEP_KNOB,
        )
    if value < minimum:
        raise PolicyError(f"{name} is {value}, below {minimum}", rule=_SWEEP_KNOB)
    return float(value)


@dataclass(frozen=True)
class SweepPolicy:
    """One sweep rule, so two stores cannot implement two.

    **Both members are refused, never repaired.** `budget = value if value > 0
    else 1` is the defect and not the guard: a configuration value silently
    corrected into validity is a deployment running a rule nobody chose. A
    `budget` that is not an `int` used to reach the mechanism unchecked and
    raise a bare `TypeError` out of a mint -- not an `AidaIdError`, so it walked
    through every `except AidaIdError` a caller wrote, and it broke the one
    requirement stated as un-tradeable: a sweep can never turn a write that
    would have succeeded into a failure. A negative `grace_seconds` disabled the
    grace outright and quarantined a write in flight, which is precisely the
    window the grace exists to hold open.
    """

    grace_seconds: float = MINT_GRACE_SECONDS
    budget: int = SWEEP_BUDGET

    def __post_init__(self) -> None:
        require_count(self.budget, "budget", minimum=1)
        _require_seconds(self.grace_seconds, "grace_seconds", minimum=0.0)


WATCH_MEMORY: int = 256
"""How many lock paths this process remembers a monotonic observation for.

It was `SWEEP_CURSOR_MEMORY` while a flat sweep kept a resume cursor per
directory -- measured, 300 sweeps of 300 directories left 300 entries in a
module global that nothing ever pruned. **The bucketed sweep needs no cursor at
all**, so the cursor and its bound are gone and the name moved to the one
process-global map that is still keyed by caller-reachable strings. Losing a
watch entry costs one lock that must be observed again from zero."""


def _remove_quietly(path: Path) -> bool:
    """Unlink `path`, best effort. A sweep never raises on what it cannot remove."""
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------
# the bucketed layout: a sweep's cost is its budget, not its store
# ---------------------------------------------------------------------------


BUCKET_WINDOW_SECONDS: int = 3600
"""How much time one bucket directory covers.

The flat sweep enumerated and sorted the **whole** directory on every call and
applied its budget to the window afterwards, so one anonymous request cost
`O(entries)` however small the budget was: measured, 10.9 ms at 500 entries,
40.0 at 5 000 and 118.1 at 20 000, saturating a core at about thirty-seven
challenges a second. The budget bounded the entries *examined* and nothing
bounded the enumeration.

The layout is the fix. A record lives at `root/<bucket>/<digest>.json`, where
`<bucket>` is the record's own `expires_at` truncated to this window, so the
expired set is **findable without enumeration**: a sweep lists bucket names, a
set bounded by the retention horizon and never by the request rate, drops
entries from buckets whose whole window is past, and removes an emptied bucket.

Lookup by token survives with no index and no second file, and the reasoning is
load-bearing: **a token has exactly one `expires_at`** -- it is a member of the
signed receipt object and of the nonce record the store itself wrote -- so it
has exactly one bucket. A reader therefore stats the live buckets, of which
there are at most `ceil(max_ttl / window) + 1`, and no others. A caller
presenting one token under two different `expires_at` values gets one
presentation, because both values land in buckets the reader looks in."""

_BUCKET_PATTERN = re.compile(r"\A(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z\Z")
"""A bucket name: the UTC instant its window opens, fixed width, no `:`.

Fixed width and UTC so that lexicographic order is chronological order, and no
colon because a Windows path component may not carry one -- the same rule that
sent `digest_name` through a hash."""


def _bucket_name(epoch: int) -> str:
    """The name of the bucket whose window contains `epoch`."""
    start = (epoch // BUCKET_WINDOW_SECONDS) * BUCKET_WINDOW_SECONDS
    when = datetime.fromtimestamp(start, timezone.utc)
    return (
        f"{when.year:04d}{when.month:02d}{when.day:02d}"
        f"T{when.hour:02d}{when.minute:02d}{when.second:02d}Z"
    )


def _bucket_epoch(name: str) -> int | None:
    """The instant a bucket's window opens, or None if `name` is not a bucket."""
    match = _BUCKET_PATTERN.match(name)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        return int(
            datetime(
                year, month, day, hour, minute, second, tzinfo=timezone.utc
            ).timestamp()
        )
    except (ValueError, OverflowError, OSError):
        return None


def expiry_bucket(expires_at: str) -> str:
    """The bucket directory a record expiring at `expires_at` belongs in.

    Refuses a non-canonical instant rather than repairing one: the value is a
    member of a signed object at every caller, and this is where a store key is
    derived from it.
    """
    if not is_canonical_ts(expires_at):
        raise EncodingError(
            f"expires_at is {expires_at!r}, which is not a canonical instant",
            rule="a store key derives from a canonical value or from nothing",
        )
    return _bucket_name(int(parse_ts(expires_at).timestamp()))


def live_buckets(now: str, max_ttl_seconds: int) -> tuple[str, ...]:
    """Every bucket a record that has not yet expired could be in, oldest first.

    Bounded by `ceil(max_ttl_seconds / BUCKET_WINDOW_SECONDS) + 1` and by
    nothing else -- in particular not by how many records exist, which is what
    makes a lookup constant in the size of the store.

    `max_ttl_seconds` is the longest life the calling store issues. A caller
    that understates it would look in too few buckets and miss a live record,
    so it is refused rather than defaulted: an omitted or malformed argument
    MUST NOT silently weaken a check.

    **This is the WRITER's window, and a reader wants `retained_buckets`.** The
    first entry is the bucket containing `now`, which is where a record written
    this instant goes; it is not where a record still being accepted may be
    found. See `retained_buckets` for why those are two different questions and
    what happened while they were one.
    """
    if not is_canonical_ts(now):
        raise EncodingError(
            f"now is {now!r}, which is not a canonical instant",
            rule="a store key derives from a canonical value or from nothing",
        )
    require_count(max_ttl_seconds, "max_ttl_seconds", minimum=0)
    reference = int(parse_ts(now).timestamp())
    first = (reference // BUCKET_WINDOW_SECONDS) * BUCKET_WINDOW_SECONDS
    last = (
        (reference + max_ttl_seconds) // BUCKET_WINDOW_SECONDS
    ) * BUCKET_WINDOW_SECONDS
    return tuple(
        _bucket_name(start)
        for start in range(first, last + BUCKET_WINDOW_SECONDS, BUCKET_WINDOW_SECONDS)
    )


RETENTION_TOLERANCE_SECONDS: int = SKEW_SECONDS
"""How far past its own `expires_at` a record must still be kept and found.

**A record that says "this token was used" MUST outlive every window in which
that token is still accepted**, and this is that number, written down once in
the module that decides retention rather than inferred in each store.

It is `timefmt.SKEW_SECONDS` because that is the tolerance every consumer in
this package applies to an `expires_at` it did not write: `login.verify_receipt`
accepts a receipt until `expires_at + skew_seconds`, and `card`, `claim`,
`issuers` and `ledger` all take the same constant for the same reason. While the
two numbers lived in different modules with nothing tying them together, the
deny list dropped its record at `expires_at` and the only reader of that record
went on accepting the token for 300 s more, so a spent single-use receipt was
presentable twice for any expiry landing in the last five minutes of a bucket
window -- one presentation in twelve at the default TTL -- and an explicit
revocation lapsed at the same instant, with no sweep, no other traffic and no
race. The deny list is the one store in this package where **removing a record
grants a permission** rather than refusing one, which is why its retention errs
long and every other store's may err short.

Widening retention can only cost disk. Narrowing it un-spends a token."""


def retained_buckets(
    now: str,
    max_ttl_seconds: int,
    *,
    tolerance_seconds: int = RETENTION_TOLERANCE_SECONDS,
) -> tuple[str, ...]:
    """Every bucket a reader must still consult and no sweep may drop.

    `live_buckets` widened by `tolerance_seconds` at **both** ends, and each end
    closes a measured defect:

    * *Backwards.* A reader that starts at the bucket containing `now` cannot
      find an entry it wrote in the previous one, so the instant the wall clock
      crossed a bucket boundary the store forgot a token it had recorded as
      spent while its reader was still accepting that token.
    * *Forwards.* An entry may legitimately be written for an `expires_at` up to
      one full skew beyond the caller's clock, and an entry past the last bucket
      a reader consults is a revocation nobody can see and a sweep cannot reach.

    Bounded by `ceil((max_ttl_seconds + 2*tolerance) / BUCKET_WINDOW_SECONDS) + 1`
    and by nothing else, so a lookup is still constant in the size of the store:
    at the shipped numbers this is two more `stat` calls than `live_buckets`.

    `tolerance_seconds` is refused rather than defaulted into a repair, exactly
    as `max_ttl_seconds` is.
    """
    require_count(tolerance_seconds, "tolerance_seconds", minimum=0)
    if not is_canonical_ts(now):
        raise EncodingError(
            f"now is {now!r}, which is not a canonical instant",
            rule="a store key derives from a canonical value or from nothing",
        )
    require_count(max_ttl_seconds, "max_ttl_seconds", minimum=0)
    reference = int(parse_ts(now).timestamp())
    first = (
        (reference - tolerance_seconds) // BUCKET_WINDOW_SECONDS
    ) * BUCKET_WINDOW_SECONDS
    last = (
        (reference + tolerance_seconds + max_ttl_seconds) // BUCKET_WINDOW_SECONDS
    ) * BUCKET_WINDOW_SECONDS
    return tuple(
        _bucket_name(start)
        for start in range(first, last + BUCKET_WINDOW_SECONDS, BUCKET_WINDOW_SECONDS)
    )


def sweep_expiring_buckets(
    root: Path,
    *,
    now: str,
    max_ttl_seconds: int,
    keep: Path | _KeepNothing | None = None,
    policy: SweepPolicy = SweepPolicy(),
    tolerance_seconds: int = RETENTION_TOLERANCE_SECONDS,
) -> tuple[int, int]:
    """Drop whole expired buckets under `root`; return (dropped, examined).

    Cost is `O(buckets + budget)`, and buckets are bounded by the retention
    horizon and never by the request rate. One `scandir` of the root, then at
    most `policy.budget` entries from the oldest wholly-past buckets, then an
    `rmdir` of any bucket that emptied.

    An entry in a bucket whose window has wholly passed **is** expired, because
    the layout put it there from its own `expires_at`; no record is opened and
    no expiry is guessed. That is why this form needs no `expiry_of` hook and
    why it reads nothing: the decision is in the path.

    `max_ttl_seconds` is the longest life the calling store issues, and it is
    here so that this function and `retained_buckets` **cannot disagree**: a
    bucket a reader would still consult is never dropped, whatever either side
    is later edited into. Passing one that is too large costs a delayed sweep;
    passing one that is too small could otherwise delete a record a lookup still
    needs, so it is refused rather than defaulted.

    **And a bucket is "wholly past" only once the tolerance has passed too.** A
    bucket whose window closed one second ago still holds records their
    consumers accept for `tolerance_seconds` more, and dropping one there is
    exactly the un-spending this store's whole set-aside rule exists to prevent
    -- reached through the front door instead of through an unreadable file. The
    entry is deleted unread, as before, because the layout has still decided its
    expiry; what moved is when the layout is entitled to say so.

    **What "never raises" covers, exactly.** No state of the store can make this
    raise: a directory it cannot list, an instant it cannot parse, a file it
    cannot remove -- each decides nothing and the sweep returns what it has,
    because housekeeping that raises turns a write that would have succeeded
    into a failure. An *argument* that is not a number of seconds is a different
    thing and is refused, because a knob silently repaired instead of refused is
    the defect this round closed one function above.

    `keep` is never touched, so a sweep can never remove the key its caller is
    in the middle of writing and hand a second presenter the exclusive create.
    **It is REQUIRED**, and `KEEP_NOTHING` is how an operator's full walk says
    it is writing nothing: the `None` default made the strongest guarantee this
    function offers vanish for any caller that forgot the keyword, which is the
    disappearing-check class this package has now refused on `freshness`,
    `accepted_issuers`, `trust_store` and `withdrawn`.
    Quarantined entries and staging files are left where they are and are the
    business of `purge_quarantined`.

    **No resume cursor, by construction.** Each call makes progress by deleting,
    so there is nothing to resume; an operator's full walk therefore cannot
    relocate the write path's starting point, which is a property the two
    `purge` docstrings previously claimed and did not have.
    """
    if keep is None:
        raise PolicyError(
            "a sweep MUST state the key its caller is writing; pass that path,"
            " or store.KEEP_NOTHING to declare that this caller protects none",
            rule=_ONE_WRITER,
        )
    if isinstance(keep, _KeepNothing):
        keep = None
    directory = Path(root)
    require_count(max_ttl_seconds, "max_ttl_seconds", minimum=0)
    require_count(tolerance_seconds, "tolerance_seconds", minimum=0)
    if not is_canonical_ts(now):
        return (0, 0)
    reference = int(parse_ts(now).timestamp())
    still_read = frozenset(
        retained_buckets(now, max_ttl_seconds, tolerance_seconds=tolerance_seconds)
    )

    names: list[str] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if _bucket_epoch(entry.name) is None:
                    continue
                try:
                    if not entry.is_dir():
                        continue
                except OSError:
                    continue
                names.append(entry.name)
    except OSError:
        return (0, 0)
    names.sort()

    dropped = 0
    examined = 0
    for name in names:
        if examined >= policy.budget:
            break
        start = _bucket_epoch(name)
        if (
            start is None
            or start + BUCKET_WINDOW_SECONDS + tolerance_seconds > reference
        ):
            continue
        if name in still_read:
            # Unreachable while the two agree, and that is the point: it is the
            # line that keeps them agreeing after the next edit to either.
            continue
        bucket = directory / name
        emptied = True
        try:
            with os.scandir(bucket) as entries:
                for entry in entries:
                    if examined >= policy.budget:
                        emptied = False
                        break
                    if entry.name.endswith(_NOT_A_RECORD_SUFFIXES):
                        emptied = False
                        continue
                    path = bucket / entry.name
                    if keep is not None and path == keep:
                        emptied = False
                        continue
                    examined += 1
                    if _remove_quietly(path):
                        dropped += 1
                    else:
                        emptied = False
        except OSError:
            emptied = False
        if emptied:
            try:
                bucket.rmdir()
            except OSError:
                pass
    return (dropped, examined)


def purge_live_buckets(
    root: Path,
    *,
    expiry_of: Callable[[Path], str | None],
    now: str,
    max_ttl_seconds: int,
    grace_seconds: float = MINT_GRACE_SECONDS,
    skip: Callable[[Path], bool] | None = None,
    tolerance_seconds: float = RETENTION_TOLERANCE_SECONDS,
) -> int:
    """Drop expired records from the buckets a lookup still reads; return how many.

    **The one place the read-and-decide expiry rule lives.** It is the rule
    `sweep_expiring_directory` carried before the bucket layout replaced it, and
    it is published here rather than copied into the two stores for the reason
    D-3 gave when it was first centralised: the deny list and the nonce store
    had ended up with two different answers to "may I delete a record I cannot
    read", and two copies of a fail-closed rule is two places for it to stop
    being fail-closed.

    `sweep_expiring_buckets` handles the wholly-past buckets and reads nothing,
    because there the layout has already decided. This handles the buckets a
    reader still consults, where a record may have expired **inside** the
    current window and only the record can say so. It is therefore the
    operator's pass and nothing on an unauthenticated path calls it: it costs
    one open per live entry, which is the accurate answer rather than the cheap
    one.

    Never raises. Any exception from `expiry_of` is treated as "unreadable", and
    an unreadable entry is QUARANTINED when it is older than `grace_seconds` and
    LEFT ALONE when it is younger -- never deleted, because a store that deletes
    what it cannot read un-spends a single-use token, and a record is created
    and only then written, so a file this cannot parse may simply be a write in
    flight. `expiry_of` returning None is the same answer as raising.

    **Read, decide, act -- and why this instance of that shape is bounded**
    (Ruling 8). The entry is read, judged expired, and removed as a separate
    operation, so in principle a rewrite could land in between. The bound is
    structural rather than a hope: a store key here is a digest of the token the
    record is about, and the expiry is a **signed member** of the object that
    digest is taken over, so every writer of a given path writes the same
    `expires_at` and there is no second value a rewrite could carry. The worst a
    lost race costs is that one caller removes an entry another caller just
    rewrote with identical content, and the token is expired in both readings. A
    compare-and-swap would buy nothing the digest and the signature have not
    already bought, so the residual is stated rather than engineered away.

    **`tolerance_seconds` defaults to the retention horizon, which means this
    pass keeps a record until every consumer has stopped accepting the token it
    is about.** It had no tolerance at all, so an operator's purge ten seconds
    after a receipt expired removed the record of a spent single-use token while
    `verify_receipt` still had 290 s of tolerance left for it: no bucket
    boundary, no sweep and no race required. A store that can show removing its
    record is a **refusal** rather than a permission -- the nonce store, where an
    absent record makes `burn` return None and the login INVALID -- may pass a
    smaller tolerance, and should say why where it passes it. The default is the
    one that cannot un-spend anything.

    **`skip` is REQUIRED, and `skip_nothing` is the caller that has no such
    family.** A `None` default made "there is nothing here this pass must leave
    alone" the answer a caller gave by forgetting the keyword rather than by
    deciding it -- and in this store that family is a burn in flight, which the
    nonce store loses if this pass removes it. Same rule as `keep` one function
    above, and the same reason.
    """
    if skip is None:
        raise PolicyError(
            "a purge MUST state which entries are not its business; pass a"
            " predicate, or store.skip_nothing to declare that none are",
            rule=_ONE_WRITER,
        )
    _require_seconds(grace_seconds, "grace_seconds", minimum=0.0)
    _require_seconds(tolerance_seconds, "tolerance_seconds", minimum=0.0)
    dropped = 0
    for path in bucket_entries(
        root,
        now=now,
        max_ttl_seconds=max_ttl_seconds,
        include_past=False,
        tolerance_seconds=int(tolerance_seconds),
    ):
        if skip(path):
            continue
        try:
            expires_at = expiry_of(path)
        except Exception:  # noqa: BLE001 - a sweep classifies, it does not propagate
            expires_at = None
        decided = False
        expired = False
        if isinstance(expires_at, str):
            try:
                expired = duration_seconds(expires_at, now) > tolerance_seconds
                decided = True
            except Exception:  # noqa: BLE001 - a malformed instant is undecidable
                decided = False
        if not decided:
            if entry_is_older_than(path, grace_seconds):
                quarantine(path)
            continue
        if expired and _remove_quietly(path):
            dropped += 1
    return dropped


def bucket_path(root: Path, name: str, expires_at: str) -> Path:
    """Where a record named `name` and expiring at `expires_at` lives.

    The one place the layout is written down for a writer. A record's bucket is
    a function of a value the record's own signed object carries, which is what
    lets every reader below find it again without an index.
    """
    return Path(root) / expiry_bucket(expires_at) / name


def locate_in_buckets(
    root: Path,
    names: Sequence[str],
    *,
    now: str,
    max_ttl_seconds: int,
    tolerance_seconds: int = RETENTION_TOLERANCE_SECONDS,
) -> Path | None:
    """The first of `names` that exists in any live bucket, oldest bucket first.

    This is the lookup that replaces an index. A token has **exactly one**
    `expires_at` -- it is a member of the signed object the store key is a
    digest of -- so it has exactly one bucket, and a reader therefore consults
    at most `ceil(max_ttl_seconds / BUCKET_WINDOW_SECONDS) + 1` of them and no
    others. That bound is the retention horizon; it is not the size of the
    store, and it does not move when other anonymous callers write.

    **Why every live bucket and not the one bucket the caller expects.** A
    caller presenting one token under two different `expires_at` values would
    otherwise get two presentations: the second value names a second bucket, the
    exclusive create there succeeds, and a single-use token has been spent
    twice. Looking in all of them costs a bounded number of `stat` calls and
    closes that completely. It is pinned by a test.

    `names` is a sequence rather than one name because a record wears more than
    one name -- the record itself, and the name a sweep set it aside under --
    and a reader that consults only the first has the R-02 defect back.

    **The buckets are `retained_buckets`, not `live_buckets`, and that is the
    difference between finding a spent token and forgetting one.** A reader that
    starts at the bucket containing `now` cannot see the entry it wrote in the
    previous window, so at every bucket boundary a token recorded as spent
    became presentable again for as long as its consumer's skew tolerance ran.
    The lookup is still bounded by the retention horizon and not by the size of
    the store; it is two `stat` calls wider.
    """
    directory = Path(root)
    for bucket in retained_buckets(
        now, max_ttl_seconds, tolerance_seconds=tolerance_seconds
    ):
        for name in names:
            candidate = directory / bucket / name
            if candidate.exists():
                return candidate
    return None


def bucket_entries(
    root: Path,
    *,
    now: str,
    max_ttl_seconds: int,
    include_past: bool = True,
    tolerance_seconds: int = RETENTION_TOLERANCE_SECONDS,
) -> Iterator[Path]:
    """Every record file under `root`, bucket by bucket, oldest bucket first.

    The operator's walk, and the only enumeration of a bucketed store that is
    *meant* to cost the size of the store. Nothing on an unauthenticated path
    calls it. Never raises: a directory it cannot list contributes nothing.

    `include_past` False restricts it to the buckets a lookup would still
    consult -- `retained_buckets`, the same set every reader and every sweep in
    this module agrees on -- which is what a caller wanting live records asks
    for.
    """
    directory = Path(root)
    still_read = frozenset(
        retained_buckets(now, max_ttl_seconds, tolerance_seconds=tolerance_seconds)
    )
    try:
        with os.scandir(directory) as entries:
            names = sorted(
                entry.name
                for entry in entries
                if _bucket_epoch(entry.name) is not None and entry.is_dir()
            )
    except OSError:
        return
    for name in names:
        if not include_past and name not in still_read:
            continue
        bucket = directory / name
        try:
            with os.scandir(bucket) as entries:
                children = sorted(
                    entry.name
                    for entry in entries
                    if not entry.name.endswith(_NOT_A_RECORD_SUFFIXES)
                    and entry.is_file()
                )
        except OSError:
            continue
        for child in children:
            yield bucket / child


_RECLAIMABLE_SUFFIXES: tuple[str, ...] = (QUARANTINE_SUFFIX, ".tmp")
"""The names every sweep excludes that something else must therefore reach.

`_NOT_A_RECORD_SUFFIXES` names three. `.lock` is reached -- `exclusive_lock`'s
own break path is what looks at it. The other two were reached by nothing at
all, which is one defect and not two: an entry a sweep set aside survived every
`purge`, so the store could not heal itself and the only recovery was a human
with a shell; and a writer killed between the `open` and the `os.replace`
leaves a staging file that nothing in this package has ever removed. They are
reclaimed by one function rather than two because a second, unwired function
would be the defect this project keeps finding -- written, never called."""


def purge_quarantined(root: Path, *, older_than_seconds: float) -> int:
    """Remove set-aside and abandoned files older than a stated horizon.

    The operator's repair path for the two names every sweep excludes: an entry
    a sweep quarantined because it could not be read, and a staging file whose
    writer died. Returns how many went, so an operator can watch a store
    accumulating evidence rather than discovering it by running out of inodes.

    The horizon is the caller's, and it is refused rather than defaulted:
    quarantined evidence is a *presented receipt*, and destroying it un-spends a
    single-use token, so nothing here may pick a number on the operator's
    behalf. `.quarantine` stays out of the expiry sweeps -- quarantining a
    quarantine file would rename it forever -- and that reasoning is unchanged.

    Walks the whole tree, including the expiry buckets, and never raises.
    """
    _require_seconds(older_than_seconds, "older_than_seconds", minimum=0.0)
    removed = 0
    try:
        walk = list(os.walk(Path(root)))
    except OSError:
        return 0
    for parent, _directories, files in walk:
        for name in files:
            if not name.endswith(_RECLAIMABLE_SUFFIXES):
                continue
            path = Path(parent) / name
            if not entry_is_older_than(path, older_than_seconds):
                continue
            if _remove_quietly(path):
                removed += 1
    return removed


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


def _parse_lock(raw: bytes) -> dict[str, Any] | None:
    """A holder's record out of the bytes a lock file held, or a decided None."""
    if not raw.strip():
        return None
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def _lock_record(path: Path) -> dict[str, Any] | None | object:
    """The holder's record, None when it holds nothing usable, or the sentinel.

    `None` is a decided answer -- the file opened and what came out of it was
    empty, not JSON, or not an object -- and that is a broken lock. The
    sentinel is *no* answer, and a caller must poll again rather than treat it
    as evidence.
    """
    raw = _lock_bytes(path)
    return UNREADABLE_LOCK if raw is None else _parse_lock(raw)


def _lock_bytes(path: Path) -> bytes | None:
    """Exactly what the lock file holds, or None when it could not be opened."""
    try:
        return path.read_bytes()
    except OSError:
        return None


ALIVE = "alive"
DEAD = "dead"
UNKNOWN = "unknown"

_NO_PROBE = object()
"""Sentinel: this platform cannot answer whether that pid is there.

Distinct from "the pid is not there". A platform that cannot probe produces
`UNKNOWN` liveness and the caller falls back to observation; it never produces
`DEAD`, because the whole point of the affirmative evidence is that it is
affirmative."""


def _linux_start_token(pid: int) -> Any:
    """Field 22 of `/proc/<pid>/stat`: the process's start time since boot."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return None
    except OSError:
        return _NO_PROBE
    try:
        # `comm` may contain spaces and parentheses; everything after the last
        # `)` is space-separated, and `state` is the first of those fields.
        fields = raw[raw.rindex(b")") + 2 :].split()
        return fields[19].decode("ascii")
    except (ValueError, IndexError, UnicodeDecodeError):
        return _NO_PROBE


_KERNEL32: Any = None
"""The probe library, loaded once. Loading it per poll is a syscall storm on a
contended lock, and it cannot change under us."""


def _kernel32() -> Any:
    global _KERNEL32
    if _KERNEL32 is None:
        import ctypes
        from ctypes import wintypes

        library = ctypes.WinDLL("kernel32", use_last_error=True)
        library.OpenProcess.restype = wintypes.HANDLE
        library.OpenProcess.argtypes = (
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        )
        _KERNEL32 = library
    return _KERNEL32


def _windows_start_token(pid: int) -> Any:
    """The process creation `FILETIME`, which changes when a pid is reused."""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = _kernel32()
        query_limited_information = 0x1000
        handle = kernel32.OpenProcess(query_limited_information, False, pid)
        if not handle:
            code = ctypes.get_last_error()
            # ERROR_INVALID_PARAMETER is how Windows says "no such process".
            return None if code == 87 else _NO_PROBE
        try:
            still_active = wintypes.DWORD(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(still_active)):
                if still_active.value != 259:  # STILL_ACTIVE
                    return None
            created = wintypes.FILETIME()
            exited = wintypes.FILETIME()
            in_kernel = wintypes.FILETIME()
            in_user = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(created),
                ctypes.byref(exited),
                ctypes.byref(in_kernel),
                ctypes.byref(in_user),
            ):
                return _NO_PROBE
            return f"{created.dwHighDateTime:08x}{created.dwLowDateTime:08x}"
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - a probe degrades to UNKNOWN, it never raises
        return _NO_PROBE


def _start_token(pid: int) -> Any:
    """A start token for `pid`, None when the pid is absent, or `_NO_PROBE`."""
    if os.name == "nt":
        return _windows_start_token(pid)
    if os.path.isdir("/proc"):
        return _linux_start_token(pid)
    return _NO_PROBE


_HOST: str | None = None


def _this_host() -> str:
    """A name for this machine that a different **container** cannot collide with.

    Evidence, and only one half of it. The hostname alone is not enough: two
    containers on one kernel routinely share it and have **separate pid
    namespaces**, so "this host, pid 41" would name two different processes, and
    on Linux the pid namespace's inode disambiguates that exactly.

    **It is not enough between two machines either, and that is why it no longer
    decides anything on its own.** The initial pid namespace's inode is a fixed
    kernel constant, identical on every Linux host, and on Windows there is no
    disambiguator at all -- so two machines with the same hostname produce the
    same string. Two machines with the same hostname is the *default* here:
    AIDA OS ships as an ISO, the alpha is VM-only, and every VM booted from one
    image carries one hostname until an operator changes it, while the store
    root is a configured path with no rule against a shared volume. Each machine
    then probed the other's pid in its own process table, did not find it, and
    got `DEAD` -- the strongest answer this module has, taken with no waiting and
    no clock. The identity that decides is `machine_identity()`; this narrows it
    within a machine and never widens it across one.

    Computed once: neither the hostname nor this process's pid namespace can
    change under it, and a contended lock asks on every poll.
    """
    global _HOST
    if _HOST is not None:
        return _HOST
    try:
        host = socket.gethostname()
    except OSError:
        host = "unknown-host"
    try:
        host = f"{host}/{os.stat('/proc/self/ns/pid').st_ino}"
    except OSError:
        pass
    _HOST = host
    return _HOST


MACHINE_ID_ENV_VAR = "AIDA_ID_MACHINE_ID"
"""Where a deployment whose platform answers for itself states its own identity.

Consulted first, and it is the escape hatch for a container image, an embedded
system or a platform this module has no source for. The value MUST be unique
per machine: two machines that set it to one string are the collision this
whole construction exists to remove, and nothing here can detect that."""

_MACHINE_ID_FILES: tuple[str, ...] = ("/etc/machine-id", "/var/lib/dbus/machine-id")
"""The OS's own answer for "which machine is this", in preference order.

These are **not** store paths, and the module's no-compiled-in-path rule is not
weakened by naming them: they are read-only identity files the operating system
publishes at fixed locations, they are never written, and nothing about the
store's layout depends on them. `/etc/machine-id` is what AIDA OS's own platform
(Arch Linux, systemd) supplies; the D-Bus file is the pre-systemd fallback that
distributions still symlink."""

_MACHINE_LABEL = b"aida-id.store.machine"
"""Prefix for the digest published in a lock record.

**Not a §3.2 hash-domain label and deliberately not named like one.** Nothing
here is signed, verified by another implementation, or part of any wire format:
the value never leaves the machine's own store directory and is compared only
against a value this same function produced. It is hashed rather than published
raw because `/etc/machine-id` is documented by its own platform as a value that
should not be exposed to anything that does not need it, and a lock record can
sit on a volume more than one party can read."""

_MACHINE_UNSET = object()
_MACHINE_ID: Any = _MACHINE_UNSET


def _machine_id_file(path: str) -> str | None:
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="ignore")
    except (OSError, ValueError):
        return None
    return raw.strip() or None


def _windows_machine_id() -> str | None:
    """`HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`, Windows' own answer.

    Written at installation and stable for the life of the install, which is
    the property required: durable, and different on two machines that share a
    hostname.
    """
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "MachineGuid")
    except Exception:  # noqa: BLE001 - an absent identity is UNKNOWN, never a raise
        return None
    return value.strip() or None if isinstance(value, str) else None


def machine_identity() -> str | None:
    """A durable identifier for **this machine**, or None when there is none.

    The identity a lock break rests on, and the one thing in the record a
    second machine cannot produce by coincidence. A hostname can be shared by
    an entire fleet booted from one image; this cannot, because every source
    below is either drawn once per installation by the operating system or
    stated explicitly by the operator.

    **None is a refusal, never a permission.** A platform that cannot answer
    means this process cannot show that a lock record is its own, so
    `holder_liveness` returns UNKNOWN for every record and the lock falls back
    to the monotonic watch -- slower, and correct. The failure this replaces
    went the other way: an identity that could not be established was treated
    as an identity that matched, and a live holder's lock was broken for it.

    **Why the identity is not drawn and written into the store root.** That was
    one of the two remedies the finding offered, and it is wrong *here*: the
    configuration this defect lives in is two machines sharing one store root,
    and a file under that root would be read by both, hand them the same
    identity, and reproduce the collision under a new name. An identity must
    come from the machine, not from the state the machines share.

    Computed once. None of the sources can change while this process runs.
    """
    global _MACHINE_ID
    if _MACHINE_ID is not _MACHINE_UNSET:
        return _MACHINE_ID
    stated = os.environ.get(MACHINE_ID_ENV_VAR, "")
    raw = stated.strip() or None
    if raw is None and os.name == "nt":
        raw = _windows_machine_id()
    if raw is None:
        for candidate in _MACHINE_ID_FILES:
            raw = _machine_id_file(candidate)
            if raw is not None:
                break
    if raw is None:
        _MACHINE_ID = None
    else:
        digest = hashlib.sha256(_MACHINE_LABEL + b"\x00" + raw.encode("utf-8"))
        _MACHINE_ID = digest.hexdigest()[:32]
    return _MACHINE_ID


def process_identity() -> dict[str, Any]:
    """`{"machine": ..., "host": ..., "pid": ..., "start": ...}` for this process.

    `machine` is the durable identity of this machine, or None where the
    platform supplies none. `start` is a monotonic, boot-relative process start
    token, or None where the platform cannot supply one. **Either one absent
    makes a holder's liveness UNKNOWN, never DEAD**, and the lock falls back to
    observation: every member here is evidence a break needs, and evidence that
    is missing is not evidence that is satisfied.
    """
    pid = os.getpid()
    token = _start_token(pid)
    return {
        "machine": machine_identity(),
        "host": _this_host(),
        "pid": pid,
        "start": None if token is _NO_PROBE or token is None else token,
    }


def holder_liveness(record: Mapping[str, Any] | None) -> str:
    """"alive" | "dead" | "unknown" for the process a lock record names.

    "dead" requires the record to name THIS machine and THIS host, and the
    platform probe to answer: a pid that is absent, or one whose start token
    differs from the recorded one -- a reused pid -- is dead, and a dead lock is
    debris immediately. Anything else is "unknown" and the caller falls back to
    its own monotonic observation. Nothing here reads `taken_at`, and nothing
    here subtracts one clock from another.

    **Every one of those conditions fails closed when its input is missing.** A
    record with no `machine`, a `machine` that is not a non-empty string, a
    machine this platform cannot identify at all, a record with no `host`, a
    `pid` that is not a positive int, a platform that cannot probe, a record
    with no `start` -- each is UNKNOWN. `DEAD` is an affirmative claim that the
    holder is gone and it is made only on affirmative evidence, because the act
    it authorizes is taking a lock away from whoever holds it.
    """
    if not isinstance(record, Mapping):
        return UNKNOWN
    mine = machine_identity()
    machine = record.get("machine")
    if mine is None or not isinstance(machine, str) or machine != mine:
        return UNKNOWN
    host = record.get("host")
    pid = record.get("pid")
    if not isinstance(host, str) or host != _this_host():
        return UNKNOWN
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return UNKNOWN
    token = _start_token(pid)
    if token is _NO_PROBE:
        return UNKNOWN
    if token is None:
        return DEAD
    recorded = record.get("start")
    if not isinstance(recorded, str):
        # The record names a live pid and no start token, so a reused pid and
        # the original are indistinguishable. That is not evidence of death.
        return UNKNOWN
    return ALIVE if recorded == token else DEAD


_LOCK_WATCH: "OrderedDict[str, tuple[float, bytes]]" = OrderedDict()
"""What this process has watched each lock hold, and since when, monotonically.

Keyed by lock path. The observation accumulates across successive
`exclusive_lock` calls, so a deployment still reclaims an abandoned cross-host
lock within `stale_after` of continuous contention while each caller keeps its
own short acquire timeout. Any change in the bytes resets the entry, and
acquiring or breaking the lock clears it.

**Evicted by recency of observation, not by first insertion (U-05).** After
T-02 `holder_liveness` can never return DEAD for a record another machine
wrote, so for the configuration the owner record exists for -- two machines
sharing one store root -- this watch is the *whole* of the recovery of an
abandoned lock, not a fallback. A plain dict re-inserted a key only when the
bytes changed, so an entry that had been watched longest kept its position at
the front and was the first one dropped: the lock closest to reaching
`stale_after` was the lock the process forgot first, and once forgotten the
abandoned lock is never reclaimed at all -- a permanent denial of service on
one identity's chain, trust row and membership, reintroduced through the
mechanism that replaced the wall clock. Reading an entry now moves it to the
end, so the lock somebody is waiting on survives and the one nobody is waiting
on is the one dropped, which is what the bound's own cost paragraph says it
buys."""

_LOCK_WATCH_GUARD = threading.Lock()


def _watch_seconds(lock_path: Path, raw: bytes) -> float:
    """How long this process has seen `lock_path` hold exactly these bytes."""
    key = str(lock_path)
    now = time.monotonic()
    with _LOCK_WATCH_GUARD:
        seen = _LOCK_WATCH.get(key)
        if seen is None or seen[1] != raw:
            _LOCK_WATCH[key] = (now, raw)
            _LOCK_WATCH.move_to_end(key)
            while len(_LOCK_WATCH) > WATCH_MEMORY:
                _LOCK_WATCH.popitem(last=False)
            return 0.0
        # A read is an observation. Moving the entry on a read as well as on a
        # write is the whole of the repair: without it the eviction order is
        # first-insertion, which is exactly the order that drops the entry
        # nearest to maturing.
        _LOCK_WATCH.move_to_end(key)
        return now - seen[0]


def _forget_watch(lock_path: Path) -> None:
    with _LOCK_WATCH_GUARD:
        _LOCK_WATCH.pop(str(lock_path), None)


_BROKEN_LOCKS: list[dict[str, Any]] = []
_BROKEN_GUARD = threading.Lock()


def default_on_broken(
    lock_path: Path, record: Mapping[str, Any] | None, *, reason: str = UNKNOWN
) -> None:
    """Record a broken lock where an operator can find it.

    `exclusive_lock`'s docstring has promised since it was written that a
    caller "is told which lock it broke and what was in it", and `grep -rn
    "on_broken" aida_id/` returned only this module: no caller passed one, so
    the guarantee was written and never read. This is the handler a caller that
    passes nothing gets, and a lock that had to be broken means a writer died
    mid-operation and the state under it is worth looking at.
    """
    entry = {
        "lock": str(lock_path),
        "record": dict(record) if isinstance(record, Mapping) else None,
        "reason": reason,
        "at": int(time.time()),
    }
    with _BROKEN_GUARD:
        _BROKEN_LOCKS.append(entry)
        while len(_BROKEN_LOCKS) > BROKEN_LOCK_MEMORY:
            _BROKEN_LOCKS.pop(0)


def broken_locks() -> tuple[dict[str, Any], ...]:
    """Every break the default handler recorded, oldest first."""
    with _BROKEN_GUARD:
        return tuple(dict(entry) for entry in _BROKEN_LOCKS)


def forget_broken_locks() -> None:
    """Drop the recorded breaks, for an operator who has read them."""
    with _BROKEN_GUARD:
        _BROKEN_LOCKS.clear()


_NO_HARD_LINKS: frozenset[int] = frozenset(
    code
    for code in (
        getattr(errno, name, None)
        for name in ("ENOSYS", "ENOTSUP", "EOPNOTSUPP", "EPERM", "EXDEV", "EINVAL")
    )
    if code is not None
)
"""The errnos that mean *this filesystem has no hard links*, and no others.

FAT, exFAT and some network mounts answer `os.link` with one of these; a full
disk, a read-only mount, a permission fault or an I/O error answer with
something else and are store faults. The distinction is the whole of
`publish_lock`'s fallback rule: degrading on any `OSError` bought the weaker
publication -- and the create-then-write window S-02 removed -- on evidence that
said nothing about links."""

_NO_HARD_LINKS_WINERROR: frozenset[int] = frozenset((1, 50))
"""`ERROR_INVALID_FUNCTION` and `ERROR_NOT_SUPPORTED`, which is how Windows
reports `os.link` on a volume that does not implement it."""


def _links_unsupported(exc: OSError) -> bool:
    """True only when `exc` says this filesystem cannot make a hard link."""
    winerror = getattr(exc, "winerror", None)
    if isinstance(winerror, int):
        return winerror in _NO_HARD_LINKS_WINERROR
    return exc.errno in _NO_HARD_LINKS


def publish_lock(lock_path: Path, record: Mapping[str, Any]) -> bool:
    """Create `lock_path` already holding `record`, or False if it is taken.

    **The lock's own publication, and the reason it is not `create_exclusive`.**
    `create_exclusive` publishes the name with `O_CREAT|O_EXCL` and *then* writes
    the record, so there is a real instant in which a live holder's lock file
    exists and is empty, and nothing bounds how long a thread may sit in it: a
    GC pause, a page fault, or being descheduled twice on exactly the loaded
    machine that produced the contention. A waiter that finds an empty lock
    cannot tell that instant from a writer that died mid-publish, and the debris
    path it needs in the second case is what admits a second writer in the
    first. Measured, with the holder descheduled past the grace:
    `['waiter in', 'holder in', 'holder out', 'waiter out']` -- two writers
    holding one store key.

    `os.link` closes it. The record is written to a staging name and **linked**
    into place, so the name and its full contents appear in one operation; and
    unlike `os.replace`, `link` **fails on an existing target**, which is the
    exclusive-create semantics every once-only operation in this package
    linearizes on. That combination is why this is not the `os.replace` the
    `exclusive_lock` docstring rejected: `replace` would have bought atomicity
    by giving up exclusion, and this gives up neither.

    Where `link` is unsupported -- a FAT or exFAT volume, some network
    filesystems -- it falls back to `create_exclusive` and the create-then-write
    window is back, which is why the debris path stays. The fallback is by
    filesystem answer, never by guess, and it never converts an existing name
    into a successful acquire.

    **"By filesystem answer" was a sentence and not a check.** The fallback
    fired on *any* `OSError`, so a full disk, a read-only mount, a permission
    fault or an I/O error each bought the weaker publication and the window it
    reopens -- degrading a security property on evidence that says nothing about
    hard links. Only the errnos in `_NO_HARD_LINKS` (and the two Windows codes
    beside them) mean what the paragraph above claims; every other `OSError` is
    a store fault and fails closed like the staging write already did.

    **A name that is already taken costs no disk.** Staging happened first and
    unconditionally, so a waiter paid a create, a write, an `fsync` and an
    unlink to be told the lock was held -- once every `LOCK_POLL_SECONDS`, on
    the primitive every store in this package linearizes on. `create_exclusive`,
    which this replaced, returned False out of a failed `os.open(O_EXCL)` having
    touched no disk at all. Measured: 44 `os.open` and 44 `os.fsync` in one
    second of one waiter polling one held lock, a cost an unauthenticated waiter
    could drive, competing with the holder's own `fsync`s and so lengthening the
    critical section that produces the next waiter. The `exists()` below is a
    **cheap negative and not the authority**: `os.link`'s `FileExistsError` is
    still what refuses a taken name, exactly as `locate_in_buckets` uses
    `exists()` before opening.
    """
    if lock_path.exists():
        return False
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PolicyError(
            f"could not create {lock_path.parent}: {exc}", rule=_WRITE_FAILS
        ) from exc
    staged = unique_temp_name(lock_path)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    try:
        handle = os.open(staged, flags, 0o600)
    except OSError as exc:
        raise PolicyError(
            f"could not stage {staged}: {exc}", rule=_WRITE_FAILS
        ) from exc
    try:
        os.write(handle, canonicalize(record))
        os.fsync(handle)
    except OSError as exc:
        os.close(handle)
        _remove_quietly(staged)
        raise PolicyError(
            f"could not stage {staged}: {exc}", rule=_WRITE_FAILS
        ) from exc
    else:
        os.close(handle)
    try:
        os.link(staged, lock_path)
    except FileExistsError:
        _remove_quietly(staged)
        return False
    except (NotImplementedError, AttributeError):
        # `os.link` is absent on this build of Python. Fall back to the
        # publication every filesystem does, and accept the window the debris
        # path covers.
        _remove_quietly(staged)
        return create_exclusive(lock_path, record)
    except OSError as exc:
        _remove_quietly(staged)
        if not _links_unsupported(exc):
            # A store fault is not evidence about hard links, and this
            # `except` used to treat it as though it were: a full disk, a
            # read-only mount or a permission fault silently bought the
            # weaker primitive and the create-then-write window that admits a
            # second writer to one store key. Fail closed instead, exactly as
            # the staging half above already does.
            raise PolicyError(
                f"could not publish {lock_path}: {exc}", rule=_WRITE_FAILS
            ) from exc
        return create_exclusive(lock_path, record)
    _remove_quietly(staged)
    return True


def _unlink_if_token(lock_path: Path, token: Any) -> bool:
    """Unlink `lock_path` only when it still holds the record `token` names.

    **One function, two callers, and that is the point.** The release used this
    proof and the break did not, so a holder whose lock was broken out from
    under it removed the *new* holder's file, and a waiter that judged a record
    stale one poll ago removed whatever held the name by the time it acted.
    After this edit the release and the break cannot disagree, because they are
    the same three lines.

    A lock this cannot read is left alone: `UNREADABLE_LOCK` is not a decision
    and authorizes no unlink. Best effort and silent; it never raises.

    **The proof is not satisfied by the absence of the thing it proves.** The
    release always passes a real token; the break passes `record.get("token")`,
    which is `None` for any record that parses as an object without that member,
    and `None != None` is False -- so a record that established no ownership
    passed the check that ownership was established, and a readable record with
    no owner authorized *more* than one that could not be read at all, which is
    the opposite of `UNREADABLE_LOCK`'s whole rule. Both sides must be a
    non-empty string or there is no proof to make.
    """
    if not isinstance(token, str) or not token:
        return False
    held = _lock_record(lock_path)
    if held is UNREADABLE_LOCK or not isinstance(held, dict):
        return False
    owner = held.get("token")
    if not isinstance(owner, str) or not owner or owner != token:
        return False
    return _unlink_durably(lock_path)


def _unlink_if_unusable(lock_path: Path) -> bool:
    """Unlink `lock_path` only if it *still* holds nothing a live holder left.

    The debris twin of `_unlink_if_token`: the judgement was "this file opened
    and what came out was empty, not JSON, or not an object", so the act
    re-establishes exactly that judgement immediately before the unlink. A file
    that has since become a well-formed record belongs to somebody, and
    `UNREADABLE_LOCK` decides nothing here either.
    """
    held = _lock_record(lock_path)
    if held is not None:
        return False
    return _unlink_durably(lock_path)


@contextmanager
def exclusive_lock(
    path: Path,
    *,
    timeout: float = 10.0,
    stale_after: float = LOCK_WATCH_SECONDS,
    on_broken: Callable[[Path, Mapping[str, Any] | None], None] | None = None,
) -> Iterator[None]:
    """Serialize writers on `path` through `<path>.lock`.

    The lock file holds `{"host", "pid", "start", "taken_at", "token"}`.
    `taken_at` is an int because `jcs.canonicalize` refuses floats, and it is
    **evidence only**: it exists so that an operator reading a broken lock can
    see when it was taken, and **no code path may read it to decide anything.**
    Subtracting this process's wall clock from it was the defect that let a
    clock step admit a second writer to one store key.

    `stale_after` is how long **this process** must watch the lock hold
    byte-identical bytes on its own `time.monotonic()` before calling it stale.
    It is not how old a foreign timestamp may be. A lock whose holder is proved
    `dead` by `holder_liveness` is debris immediately and waits for nothing.

    A broken lock is unlinked -- through the proving primitives, never blindly
    -- reported through `on_broken`, and the acquire retried; anything else is
    polled until `timeout` and then raises. Breaking is deliberately noisy: the
    caller is told which lock it broke and what was in it, and a caller that
    passes no handler gets `default_on_broken`, so the guarantee is one that
    can actually be exercised.

    **`timeout` below `MINT_GRACE_SECONDS` is refused.** The debris path below
    cannot complete inside the grace, so a shorter timeout silently removes the
    entire recovery path and a crashed writer becomes a permanent denial of
    service on that key -- the outcome the owner record exists to prevent. That
    premise used to be a fact about callers that nothing checked, on a public
    keyword argument. Shortening the grace instead is rejected: the
    create-then-write window is real, and two samples 20 ms apart is a
    probability argument, not a rule.

    **`stale_after` below `MINT_GRACE_SECONDS` is refused too, and the argument
    for that floor is the stronger of the two.** `timeout` decides how long this
    caller waits; `stale_after` decides how long it watches before **taking a
    lock away from whoever is holding it**, and the only guard was that it be
    above zero. Measured on the tree this repaired: `stale_after=0.001` was
    accepted and produced `['holder in', 'waiter in', 'waiter out', 'holder
    out']` -- two writers in one critical section, from a public keyword with no
    floor. A holder's record is written once and never refreshed, so a live
    holder's bytes never change and this watch is the only thing standing
    between a slow critical section and a second writer; the same grace that
    protects a write in flight is the least it may be. **Refused and not
    clamped**, for `SweepPolicy`'s reason: a knob silently corrected into
    validity is a deployment running a rule nobody chose, and it is the same
    defect as a check that disappears when its input is missing.

    **And both have ceilings, for the reason the floors have floors.** A knob
    that can be set to a value which disables a security property is the
    disappearing-check class wearing a number: `timeout=10**9` is the contention
    bound removed on a lock taken inside a request, and `stale_after=10**9` is
    the abandoned-lock recovery removed on the one path T-02's repair left
    carrying it. `MAX_LOCK_TIMEOUT_SECONDS` and `MAX_LOCK_STALE_SECONDS` carry
    the arguments; both are refused rather than clamped.

    **An empty or unparseable lock is not debris on poll count alone.** Such a
    lock is broken only once this waiter has watched it hold nothing for the
    whole of `MINT_GRACE_SECONDS` on its own monotonic clock. The file's own
    mtime is **not** consulted -- a filesystem timestamp is a foreign clock and
    the monotonic watch beside it makes the same argument without one.
    `LOCK_CONFIRM_POLLS` remains a secondary condition and is not sufficient on
    its own.

    **The create-then-write window is removed, and `publish_lock` is how.** The
    record is staged and `os.link`-ed into place, so the lock's name and its
    full contents appear in one operation and a live holder's lock is never
    observed empty. The earlier reading rejected this as `os.replace` -- which
    would indeed have destroyed the exclusive-create semantics every once-only
    operation here linearizes on, because `replace` overwrites -- and missed
    that `link` refuses an existing target and therefore gives up neither
    property. The debris path stays because `link` is unsupported on some
    filesystems and `publish_lock` falls back there; on those volumes, and only
    there, the window and its residual are what they were.

    **A note a reader of a green suite needs.** `R-07`'s test passes on Windows
    partly because Python opens files without `FILE_SHARE_DELETE`, so a waiter
    reading a holder's record makes the holder's own `unlink` fail rather than
    succeed. On POSIX `unlink` succeeds on an open file and the holder writes on
    into an orphaned inode. **This system ships on Arch Linux.** That is why the
    break goes through `_unlink_if_token` and `_unlink_if_unusable`, which
    re-prove immediately before the act, rather than resting on a platform rule.
    Neither is a compare-and-swap: a third party can still replace the file
    between the re-read and the `unlink`, and what the construction removes is
    the interval -- from a whole poll cycle plus the grace down to two adjacent
    syscalls -- and the asymmetry, which was the defect.
    """
    _require_seconds(timeout, "timeout", minimum=0.0)
    _require_seconds(stale_after, "stale_after", minimum=0.0)
    if timeout < MINT_GRACE_SECONDS:
        raise PolicyError(
            f"timeout is {timeout}s, inside the {MINT_GRACE_SECONDS}s mint grace;"
            " a caller that cannot outwait the grace can never reclaim an"
            " abandoned lock, so a crashed writer would be permanent",
            rule=_ONE_WRITER,
        )
    if timeout > MAX_LOCK_TIMEOUT_SECONDS:
        raise PolicyError(
            f"timeout is {timeout}s, beyond the {MAX_LOCK_TIMEOUT_SECONDS}s"
            " ceiling; this lock is taken inside a request, so a deadline a"
            " caller can widen without bound is the contention bound removed"
            " rather than raised",
            rule=_ONE_WRITER,
        )
    if stale_after < MINT_GRACE_SECONDS:
        raise PolicyError(
            f"stale_after is {stale_after}s, inside the {MINT_GRACE_SECONDS}s"
            " mint grace; it decides when this process may take a lock away from"
            " whoever holds it, and a window shorter than the grace takes it from"
            " a live holder in a slow critical section",
            rule=_ONE_WRITER,
        )
    if stale_after > MAX_LOCK_STALE_SECONDS:
        raise PolicyError(
            f"stale_after is {stale_after}s, beyond the {MAX_LOCK_STALE_SECONDS}s"
            " ceiling; since holder_liveness can never prove a foreign machine's"
            " holder dead, this watch is the whole recovery path for an abandoned"
            " lock, and a window nothing reaches is that path removed",
            rule=_ONE_WRITER,
        )
    lock_path = path.with_name(path.name + LOCK_SUFFIX)
    token = secrets.token_hex(LOCK_TOKEN_BYTES)
    mine = process_identity()
    deadline = time.monotonic() + timeout
    unusable = 0
    unusable_since: float | None = None
    while True:
        try:
            took = publish_lock(
                lock_path,
                {
                    "machine": mine["machine"],
                    "host": mine["host"],
                    "pid": mine["pid"],
                    "start": mine["start"],
                    "taken_at": int(time.time()),
                    "token": token,
                },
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
            _forget_watch(lock_path)
            break
        raw = _lock_bytes(lock_path)
        record = None if raw is None else _parse_lock(raw)
        if record is None:
            unusable += 1
            if unusable_since is None:
                unusable_since = time.monotonic()
        else:
            unusable = 0
            unusable_since = None
        # A lock this poll could not open resets nothing: on Windows a release
        # in flight is unopenable for an instant, and forgetting the watch over
        # that would make an abandoned cross-host lock unreclaimable.
        watched = 0.0 if raw is None else _watch_seconds(lock_path, raw)
        liveness = holder_liveness(record) if record is not None else UNKNOWN
        stale = record is not None and (liveness == DEAD or watched >= stale_after)
        debris = (
            record is None
            and unusable >= LOCK_CONFIRM_POLLS
            and unusable_since is not None
            and time.monotonic() - unusable_since >= MINT_GRACE_SECONDS
        )
        # The deadline is tested before the break so a caller that has run out
        # of time refuses rather than starting a recovery it will not use.
        if time.monotonic() >= deadline:
            held_by = record.get("pid") if record is not None else None
            raise PolicyError(
                f"could not acquire {lock_path} within {timeout}s;"
                f" it is held by pid {held_by!r}",
                rule=_ONE_WRITER,
            )
        if stale or debris:
            reason = DEAD if (stale and liveness == DEAD) else (
                "watched" if stale else "debris"
            )
            broke = (
                _unlink_if_token(lock_path, record.get("token"))
                if stale
                else _unlink_if_unusable(lock_path)
            )
            if broke:
                _forget_watch(lock_path)
                if on_broken is None:
                    default_on_broken(lock_path, record, reason=reason)
                else:
                    on_broken(lock_path, record)
                unusable = 0
                unusable_since = None
                continue
            # The re-proof failed: whatever holds the name now is not what was
            # judged. Poll again rather than acting on a stale decision.
        time.sleep(LOCK_POLL_SECONDS)
    try:
        yield
    finally:
        _unlink_if_token(lock_path, token)
        _forget_watch(lock_path)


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
    "ALIVE",
    "BROKEN_LOCK_MEMORY",
    "BUCKET_WINDOW_SECONDS",
    "DEAD",
    "KEEP_NOTHING",
    "LOCK_SUFFIX",
    "LOCK_WATCH_SECONDS",
    "MACHINE_ID_ENV_VAR",
    "MAX_LOCK_STALE_SECONDS",
    "MAX_LOCK_TIMEOUT_SECONDS",
    "MINT_GRACE_SECONDS",
    "QUARANTINE_SUFFIX",
    "RETENTION_TOLERANCE_SECONDS",
    "STALE_LOCK_SECONDS",
    "STORE_ROOT_ENV_VARS",
    "SUBDIRECTORIES",
    "SWEEP_BUDGET",
    "WATCH_MEMORY",
    "UNKNOWN",
    "StoreLayout",
    "SweepPolicy",
    "append_line",
    "broken_locks",
    "bucket_entries",
    "bucket_path",
    "create_exclusive",
    "default_on_broken",
    "default_store_root",
    "digest_name",
    "entry_is_older_than",
    "exclusive_lock",
    "expiry_bucket",
    "forget_broken_locks",
    "holder_liveness",
    "live_buckets",
    "locate_in_buckets",
    "machine_identity",
    "process_identity",
    "retained_buckets",
    "purge_live_buckets",
    "purge_quarantined",
    "quarantine",
    "read_json",
    "require_count",
    "read_lines",
    "skip_nothing",
    "store_root",
    "store_slug",
    "sweep_expiring_buckets",
    "unique_temp_name",
    "write_json",
]
