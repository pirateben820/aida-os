"""
The shared store primitives -- atomic create, durable replace, and a lock
that survives the process that took it dying.

Three modules had each grown their own copy of "write this JSON where a crash
cannot leave half of it", and each copy staged its write through a temporary
file named `<name>.tmp`. One fixed name per store key is not a temporary file,
it is a second store key that every writer collides on: on Windows the second
writer's `open` fails outright and the update is lost with an error, on POSIX
the two writers interleave into one another's bytes and the update is lost
silently. The name is therefore unique per write, and the primitives live
here once so a fail-closed rule has one place to stop being fail-closed.

The lock has the same shape of defect in its own dimension. A bare exclusive
create with no owner and no timestamp is a lock nobody can ever break: a
writer that dies holding it leaves a file that makes every later write to that
key fail forever. The holder therefore records who it is and when it took the
lock, and a lock older than `STALE_LOCK_SECONDS` is broken and reported, never
waited on.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping

import pytest

from aida_id import store as store_mod
from aida_id.errors import AidaIdError, EncodingError, PolicyError
from aida_id.jcs import canonicalize
from aida_id.timefmt import format_ts, now_ts, parse_ts

WORKERS = 8
CONTENDERS = 16


def _backdate(path: Path, seconds: float) -> None:
    """Move `path`'s mtime `seconds` into the past, so a grace can expire."""
    when = time.time() - seconds
    os.utime(path, (when, when))


def _stamp(offset_seconds: int) -> str:
    """A canonical timestamp `offset_seconds` from now."""
    from datetime import timedelta

    return format_ts(parse_ts(now_ts()) + timedelta(seconds=offset_seconds))


def _expiry_from_record(path: Path) -> str | None:
    """The caller's hook: read the record and report what it says. Raises on junk."""
    return json.loads(path.read_text(encoding="utf-8"))["expires_at"]


# --------------------------------------------------------------------------
# unique temporary names
# --------------------------------------------------------------------------


def test_a_temp_name_is_never_the_same_twice(tmp_path: Path):
    path = tmp_path / "rows" / "one.json"
    drawn = {store_mod.unique_temp_name(path) for _ in range(64)}
    assert len(drawn) == 64
    for candidate in drawn:
        assert candidate.parent == path.parent
        assert candidate.name.startswith(path.name + ".")
        assert candidate.name.endswith(".tmp")
        assert candidate != path


def test_two_writers_to_one_store_key_do_not_share_a_temp_file(tmp_path: Path):
    """Eight concurrent writers, one key: no error, and one canonical survivor.

    Against the fixed `path.name + ".tmp"` staging name this fails on Windows
    with `PolicyError: could not write ... [WinError 32]` -- the file is open
    by another writer -- and on POSIX it is the mechanism behind the lost
    trust update, where two writers' bytes interleave in one staging file.
    """
    path = tmp_path / "rows" / "shared.json"
    barrier = threading.Barrier(WORKERS)
    failures: list[BaseException] = []
    guard = threading.Lock()

    def write(index: int) -> None:
        barrier.wait()
        try:
            store_mod.write_json(path, {"index": index})
        except BaseException as exc:  # noqa: BLE001 - the test classifies them
            with guard:
                failures.append(exc)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(write, range(WORKERS)))

    assert failures == [], [str(exc) for exc in failures]
    survivor = path.read_bytes()
    assert survivor in {canonicalize({"index": index}) for index in range(WORKERS)}
    assert sorted(path.parent.glob("*.tmp")) == []


# --------------------------------------------------------------------------
# the exclusive create
# --------------------------------------------------------------------------


def test_create_exclusive_admits_exactly_one_of_n_callers(tmp_path: Path):
    """The linearization point of every operation that must happen once."""
    path = tmp_path / "markers" / "once.json"
    barrier = threading.Barrier(CONTENDERS)
    outcomes: list[bool] = []
    guard = threading.Lock()

    def attempt(index: int) -> None:
        barrier.wait()
        won = store_mod.create_exclusive(path, {"index": index})
        with guard:
            outcomes.append(won)

    with ThreadPoolExecutor(max_workers=CONTENDERS) as pool:
        list(pool.map(attempt, range(CONTENDERS)))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == CONTENDERS - 1
    assert path.read_bytes() in {
        canonicalize({"index": index}) for index in range(CONTENDERS)
    }


def test_create_exclusive_reports_an_existing_name_rather_than_raising(tmp_path: Path):
    path = tmp_path / "markers" / "twice.json"
    assert store_mod.create_exclusive(path, {"first": True}) is True
    assert store_mod.create_exclusive(path, {"first": False}) is False
    assert store_mod.read_json(path) == {"first": True}


def test_a_store_write_that_cannot_happen_raises_rather_than_returning_false(
    tmp_path: Path,
):
    """A parent that is a file is a store fault, never "already taken"."""
    blocker = tmp_path / "markers"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(PolicyError):
        store_mod.create_exclusive(blocker / "child.json", {"x": 1})


# --------------------------------------------------------------------------
# the lock
# --------------------------------------------------------------------------


def _lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


def test_the_lock_record_is_canonicalizable_and_names_its_holder(tmp_path: Path):
    """`taken_at` is an int because `jcs.canonicalize` refuses floats.

    The record also names the host and the process start token, because those
    are the affirmative evidence a later writer needs to decide whether the
    holder is gone. `taken_at` stays, and is read by nothing that decides.
    """
    path = tmp_path / "rows" / "guarded.json"
    with store_mod.exclusive_lock(path):
        record = store_mod.read_json(_lock_path(path))
        assert record is not None
        assert record["pid"] == os.getpid()
        assert isinstance(record["taken_at"], int)
        assert record["host"] == store_mod.process_identity()["host"]
        assert record["start"] == store_mod.process_identity()["start"]
        assert store_mod.holder_liveness(record) == "alive"
        canonicalize(record)
    assert not _lock_path(path).exists()


def test_a_stale_lock_is_broken_and_a_live_one_is_not(tmp_path: Path):
    """A dead writer's lock is not a permanent denial of service on one key.

    Rewritten for Ruling 7. Staleness used to be "this process's wall clock
    minus a `taken_at` another process wrote", so this test used to prove the
    defect rather than the property. The abandoned lock here is abandoned in
    the two ways the module now recognises: its holder is provably gone, or
    this process has watched it hold the same bytes for the whole watch. The
    live one is a holder this process can see is alive.
    """
    path = tmp_path / "rows" / "guarded.json"
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    me = store_mod.process_identity()

    abandoned = {
        "machine": me["machine"],
        "host": me["host"],
        "pid": me["pid"],
        "start": str(me["start"]) + "-gone",
        "taken_at": int(time.time()),
        "token": "abandoned",
    }
    lock.write_bytes(canonicalize(abandoned))
    broken: list[tuple[Path, Mapping[str, Any] | None]] = []
    with store_mod.exclusive_lock(
        path,
        timeout=store_mod.MINT_GRACE_SECONDS,
        on_broken=lambda p, r: broken.append((p, r)),
    ):
        assert lock.exists()
    assert [entry[0] for entry in broken] == [lock]
    assert broken[0][1] is not None and broken[0][1]["token"] == "abandoned"
    assert not lock.exists()

    live = dict(me, taken_at=int(time.time()), token="live")
    lock.write_bytes(canonicalize(live))
    started = time.monotonic()
    with pytest.raises(PolicyError) as caught:
        with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS):
            pass
    assert time.monotonic() - started >= store_mod.MINT_GRACE_SECONDS
    assert "acquire" in str(caught.value)
    assert lock.exists()


def test_an_unreadable_lock_is_broken_rather_than_waited_on(tmp_path: Path):
    """An interrupted write left half a lock; half a lock holds nothing.

    Half a lock is only evidence of an interrupted write once it has stopped
    being a write in flight. `create_exclusive` publishes the lock name and
    then writes the record, so an empty lock file whose mtime is inside
    `MINT_GRACE_SECONDS` is indistinguishable from a live holder that has not
    reached its write yet -- see `test_a_lock_whose_record_is_not_there_yet_is_not_broken`.
    This one is the same file, aged past the grace, and the waiter is willing
    to wait longer than the grace -- a waiter inside it refuses instead, which
    is `test_a_lock_whose_record_is_not_there_yet_is_not_broken` below.
    """
    path = tmp_path / "rows" / "torn.json"
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_bytes(b"")
    _backdate(lock, store_mod.MINT_GRACE_SECONDS + 5)
    broken: list[Path] = []
    with store_mod.exclusive_lock(
        path,
        timeout=store_mod.MINT_GRACE_SECONDS + 10,
        on_broken=lambda p, _r: broken.append(p),
    ):
        pass
    assert broken == [lock]


# --------------------------------------------------------------------------
# D-1 (R-07)  the create-then-write window, and whose lock a release frees
# --------------------------------------------------------------------------


def test_a_lock_whose_record_is_not_there_yet_is_not_broken(tmp_path: Path):
    """A live holder that has not written its record yet keeps its lock.

    `create_exclusive` opens the lock name `O_EXCL` and only then writes the
    holder's record, so there is a real instant where the file exists and is
    empty while its holder is alive. Two consecutive unreadable samples 20 ms
    apart is a probability argument, not a rule: nothing bounds how long a
    thread may sit between the `os.open` and the write. The window is held
    open here rather than raced for, so the test is about the rule.
    """
    key = tmp_path / "key.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    lock_path = _lock_path(key)
    entered = threading.Event()
    may_leave = threading.Event()
    trace: list[str] = []

    def holder() -> None:
        with store_mod.exclusive_lock(key, timeout=30):
            lock_path.write_bytes(b"")  # the create-then-write window, held open
            trace.append("holder in")
            entered.set()
            may_leave.wait(10)
            trace.append("holder out")

    def waiter() -> None:
        entered.wait(10)
        try:
            with store_mod.exclusive_lock(key, timeout=store_mod.MINT_GRACE_SECONDS):
                trace.append("waiter in")
        except PolicyError:
            trace.append("waiter refused")
        may_leave.set()

    threads = [threading.Thread(target=holder), threading.Thread(target=waiter)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)

    assert trace[:2] != ["holder in", "waiter in"], (
        f"two writers held one store key at once: {trace}"
    )


def test_a_stale_lock_is_still_broken_after_the_grace(tmp_path: Path):
    """The guard against over-correcting into a lock nothing can reclaim.

    A permanently unbreakable lock is the denial of service the owner record
    was added to prevent, reintroduced by the fix for its recovery path.
    """
    path = tmp_path / "rows" / "abandoned.json"
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_bytes(b"{ not json")
    _backdate(lock, store_mod.MINT_GRACE_SECONDS + 5)
    broken: list[Path] = []
    started = time.monotonic()
    with store_mod.exclusive_lock(
        path,
        timeout=store_mod.MINT_GRACE_SECONDS + 10,
        on_broken=lambda p, _r: broken.append(p),
    ):
        pass
    assert broken == [lock]
    assert time.monotonic() - started >= store_mod.MINT_GRACE_SECONDS, (
        "an empty lock was reclaimed without being watched for the whole grace"
    )


def test_a_holder_releases_only_its_own_lock(tmp_path: Path):
    """The release frees the lock it took, never whatever holds the name now.

    When a lock is broken out from under a holder -- the recovery path above --
    the holder's `finally` used to unlink the *new* holder's file, so a third
    writer walked in behind it. The record carries a token and the release
    unlinks only on a match.
    """
    path = tmp_path / "rows" / "handed-over.json"
    lock = _lock_path(path)
    successor = {"pid": 4242, "taken_at": int(time.time()), "token": "not-ours"}
    with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS):
        mine = store_mod.read_json(lock)
        assert mine is not None and isinstance(mine.get("token"), str) and mine["token"]
        lock.write_bytes(canonicalize(successor))  # someone else now holds the name
    assert lock.exists(), "the release freed a lock it did not take"
    assert store_mod.read_json(lock) == successor


# --------------------------------------------------------------------------
# D-3 (E-0)  the one expiring-directory sweep
# --------------------------------------------------------------------------


def _live(root: Path, name: str) -> Path:
    """A path in a bucket a lookup still reads, for a record expiring in an hour.

    The rule under test applies to the buckets a reader still consults; a
    wholly-past bucket is decided by its own path and `sweep_expiring_buckets`
    removes it unread.
    """
    path = store_mod.bucket_path(root, name, _stamp(1800))
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def test_a_sweep_never_raises_on_a_file_it_cannot_read(tmp_path: Path):
    """Housekeeping that can raise turns a write that would have succeeded
    into a failure, which is how one malformed entry took an audience down.

    Moved from the deleted flat sweep to `purge_live_buckets`, which is where
    the read-and-decide rule now lives; the rule itself is unchanged and it is
    still in exactly one place.
    """
    root = tmp_path / "entries"
    _live(root, "junk.json").write_text("not json at all", encoding="utf-8")
    _live(root, "empty.json").write_bytes(b"")
    _live(root, "bad-instant.json").write_text(
        json.dumps({"expires_at": "2026-13-45T99:99:99Z"}), encoding="utf-8"
    )
    live = _live(root, "live.json")
    live.write_text(json.dumps({"expires_at": _stamp(1800)}), encoding="utf-8")

    dropped = store_mod.purge_live_buckets(
        root, expiry_of=_expiry_from_record, now=now_ts(), max_ttl_seconds=3600,
        skip=store_mod.skip_nothing,
    )
    assert dropped == 0
    assert live.exists()


def test_a_sweep_quarantines_rather_than_deletes_an_unreadable_entry(tmp_path: Path):
    """An unreadable deny-list entry is still a presented receipt: deleting it
    un-spends it, so it is renamed aside as evidence instead."""
    root = tmp_path / "entries"
    torn = _live(root, "spent.json")
    torn.write_bytes(b"")
    _backdate(torn, store_mod.MINT_GRACE_SECONDS + 5)
    expired = _live(root, "gone.json")
    expired.write_text(json.dumps({"expires_at": _stamp(-3600)}), encoding="utf-8")

    dropped = store_mod.purge_live_buckets(
        root, expiry_of=_expiry_from_record, now=now_ts(), max_ttl_seconds=3600,
        skip=store_mod.skip_nothing,
    )
    assert dropped == 1
    assert not expired.exists()
    assert not torn.exists()
    assert torn.with_name("spent.json.quarantine").exists()


def test_a_sweep_leaves_an_unreadable_entry_younger_than_the_grace(tmp_path: Path):
    """A record is created and then written; a file younger than the grace may
    be a write in flight and is never garbage on the strength of being
    unreadable."""
    root = tmp_path / "entries"
    in_flight = _live(root, "minting.json")
    in_flight.write_bytes(b"")

    dropped = store_mod.purge_live_buckets(
        root, expiry_of=_expiry_from_record, now=now_ts(), max_ttl_seconds=3600,
        skip=store_mod.skip_nothing,
    )
    assert dropped == 0
    assert in_flight.exists()
    assert not in_flight.with_name("minting.json.quarantine").exists()


def test_the_operator_pass_never_touches_a_wholly_past_bucket(tmp_path: Path):
    """The division of labour, pinned so a later edit cannot blur it.

    `purge_live_buckets` reads records and is the operator's; it MUST NOT reach
    into a bucket whose window has wholly passed, because that bucket's contents
    are decided by the layout and are `sweep_expiring_buckets`' unread business.
    A pass that did both would put one record under two rules.
    """
    root = tmp_path / "entries"
    dead = store_mod.bucket_path(
        root, "old.json", _stamp(-3 * store_mod.BUCKET_WINDOW_SECONDS)
    )
    dead.parent.mkdir(parents=True, exist_ok=True)
    dead.write_bytes(b"")
    _backdate(dead, store_mod.MINT_GRACE_SECONDS + 5)

    opened: list[Path] = []

    def watching(path: Path) -> str | None:
        opened.append(path)
        return _expiry_from_record(path)

    assert (
        store_mod.purge_live_buckets(
            root, expiry_of=watching, now=now_ts(), max_ttl_seconds=3600,
            skip=store_mod.skip_nothing,
        )
        == 0
    )
    assert opened == [], f"the operator pass read a wholly-past bucket: {opened}"
    assert dead.exists() and not dead.with_name("old.json.quarantine").exists()


def test_the_lock_serializes_writers_on_one_key(tmp_path: Path):
    """No two holders at once, which is the whole point of the primitive.

    Many short rounds rather than one, because the interesting window is the
    instant between `create_exclusive` publishing the lock's name and writing
    its bytes: a waiting writer that reads the file in that window sees an
    empty lock, and an implementation that calls an empty lock debris breaks a
    live one and lets two holders run. One round hits that window rarely
    enough to pass by luck.
    """
    path = tmp_path / "rows" / "counted.json"
    rounds = 5
    inside = 0
    overlaps = 0
    held = 0
    guard = threading.Lock()
    barrier = threading.Barrier(WORKERS)

    def hold(_index: int) -> None:
        nonlocal inside, overlaps, held
        barrier.wait()
        for _round in range(rounds):
            with store_mod.exclusive_lock(path, timeout=30.0):
                with guard:
                    inside += 1
                    held += 1
                    if inside > 1:
                        overlaps += 1
                time.sleep(0.002)
                with guard:
                    inside -= 1

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(hold, range(WORKERS)))

    assert held == WORKERS * rounds
    assert overlaps == 0
    assert not _lock_path(path).exists()


# `test_a_sweep_examines_at_most_its_budget_and_still_covers_the_directory` and
# `test_a_sweep_with_budget_to_spare_wraps_past_its_cursor` were deleted with
# `sweep_expiring_directory` (Ruling 10(a)). Both pinned the resume cursor: that
# one call examines at most `budget` names of a sorted flat directory, and that a
# call with budget to spare wraps past the cursor rather than sweeping a slice at
# a time. **There is no cursor.** The bucketed sweep makes progress by deleting,
# so coverage is not a function of where a previous call stopped, and the
# properties those two tests protected are asserted where they now live:
# `test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory` (the budget
# still bounds the entries examined) and
# `test_no_sweep_keeps_process_state_an_unauthenticated_caller_can_grow` (there
# is no per-directory state left to resume from). Deleting a test whose
# mechanism is gone is correct; deleting one whose property is still owed is not,
# and the two replacements are named here so the next reader can check which
# happened.


# ==========================================================================
# Round three, Cluster A -- A-7, A-8, A-9, A-10, A-11, A-12.
#
# The character of these is different from the rounds above. Nothing here is
# a forgery: they are a lock two writers can hold at once, a break that
# removes a name it never proved was debris, and work an anonymous caller
# buys that scales with how much other anonymous work is outstanding.
#
# Each was written before the repair and watched failing for the reason its
# docstring gives.
# ==========================================================================


def _record_bytes(**members: Any) -> bytes:
    """A lock record on disk, canonical, exactly as a holder would write it."""
    return canonicalize(members)


def _write_lock(path: Path, **members: Any) -> Path:
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_bytes(_record_bytes(**members))
    return lock


# --------------------------------------------------------------------------
# A-7 (S-01)  a lock's liveness is evidence this process can itself produce
# --------------------------------------------------------------------------


def test_this_process_can_name_itself_and_the_platform_answers():
    """`process_identity` is the whole of the affirmative evidence.

    A platform that cannot supply a process start token can never answer
    `dead`, so every lock in that deployment falls back to observation. Both
    platforms this code runs on can, and a test that skipped here would hide
    the day one of them stopped.
    """
    me = store_mod.process_identity()
    assert set(me) == {"machine", "host", "pid", "start"}
    assert isinstance(me["host"], str) and me["host"]
    assert me["machine"] == store_mod.machine_identity()
    assert me["pid"] == os.getpid()
    assert me["start"] is not None, (
        "this platform supplies no process start token, so no holder can ever"
        " be proved dead here and every lock waits out the watch"
    )
    canonicalize(me)


def test_holder_liveness_answers_unknown_rather_than_guessing():
    """`dead` requires *this* host and an answering probe. Nothing else."""
    me = store_mod.process_identity()
    foreign = dict(me, host=me["host"] + "-somewhere-else")
    assert store_mod.holder_liveness(foreign) == "unknown"
    assert store_mod.holder_liveness({"pid": me["pid"], "taken_at": 1}) == "unknown"
    assert store_mod.holder_liveness({}) == "unknown"
    assert store_mod.holder_liveness(None) == "unknown"
    assert store_mod.holder_liveness(dict(me, pid="nine")) == "unknown"


def test_a_reused_pid_is_a_dead_holder_and_this_process_is_a_live_one():
    me = store_mod.process_identity()
    assert store_mod.holder_liveness(me) == "alive"
    assert store_mod.holder_liveness(
        dict(me, start=str(me["start"]) + "-not-this-one")
    ) == "dead"


def test_a_lock_is_not_broken_on_a_timestamp_another_process_wrote(tmp_path: Path):
    """S-01, the forward step. Measured: 61 s of skew admitted a second writer.

    `taken_at` is the wall clock of another process and the subtraction was
    against this one's. An NTP correction, a VM resume or a hypervisor
    catch-up larger than `STALE_LOCK_SECONDS` made every live lock in the
    deployment readable as abandoned at the same instant. Ageing a holder's
    own `taken_at` is byte-for-byte what the step produces.
    """
    path = tmp_path / "rows" / "stepped.json"
    lock = _write_lock(
        path, pid=999_999, taken_at=int(time.time()) - 3600, token="held"
    )
    with pytest.raises(PolicyError):
        with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS):
            pass
    assert lock.exists(), "a foreign timestamp broke a lock this process never watched"


def test_a_backward_clock_step_does_not_make_a_lock_unbreakable(tmp_path: Path):
    """The other half of the same subtraction, and it is one bug, not two.

    A `taken_at` in the future makes the age negative, and the test was
    one-sided, so the lock became permanently unbreakable -- the denial of
    service the owner record was added to prevent. D-4 fixed exactly this
    shape in `card.py` step 8 and the sweep did not reach here. Under the
    monotonic watch the quantity that produced both halves is not computed.
    """
    path = tmp_path / "rows" / "future.json"
    lock = _write_lock(
        path, pid=999_999, taken_at=int(time.time()) + 3600, token="held"
    )
    broken: list[tuple[Path, Mapping[str, Any] | None]] = []
    with store_mod.exclusive_lock(
        path,
        timeout=store_mod.MINT_GRACE_SECONDS * 3,
        stale_after=store_mod.MINT_GRACE_SECONDS,
        on_broken=lambda p, r: broken.append((p, r)),
    ):
        assert lock.exists()
    assert [entry[0] for entry in broken] == [lock]
    assert broken[0][1] is not None and broken[0][1]["pid"] == 999_999


def test_a_lock_whose_bytes_keep_changing_is_never_watched_into_staleness(
    tmp_path: Path,
):
    """Any change to the record resets the watch, which is what makes it sound.

    A holder that released and a new holder that took the name produce
    different bytes, so an observation may never carry across an ownership
    change.
    """
    path = tmp_path / "rows" / "churning.json"
    lock = _write_lock(path, pid=999_999, taken_at=1, token="one")
    stop = threading.Event()

    def churn() -> None:
        index = 0
        while not stop.is_set():
            index += 1
            try:
                lock.write_bytes(
                    _record_bytes(pid=999_999, taken_at=1, token=str(index))
                )
            except OSError:
                return
            time.sleep(store_mod.LOCK_POLL_SECONDS / 2)

    worker = threading.Thread(target=churn)
    worker.start()
    try:
        with pytest.raises(PolicyError):
            with store_mod.exclusive_lock(
                path,
                timeout=store_mod.MINT_GRACE_SECONDS * 2,
                stale_after=store_mod.MINT_GRACE_SECONDS,
            ):
                pass
    finally:
        stop.set()
        worker.join(10)


def test_a_dead_holder_is_reclaimed_without_waiting_out_the_watch(tmp_path: Path):
    """An affirmative proof that the holder is gone needs no clock at all.

    The record names this host and a pid whose start token differs, which is
    a reused pid: the process that took this lock is not there. A `DEAD` lock
    is debris immediately, with no waiting.
    """
    me = store_mod.process_identity()
    path = tmp_path / "rows" / "orphan.json"
    lock = _write_lock(
        path,
        machine=me["machine"],
        host=me["host"],
        pid=me["pid"],
        start=str(me["start"]) + "-not-this-one",
        taken_at=int(time.time()),
        token="held",
    )
    started = time.monotonic()
    with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS):
        assert lock.exists()
    elapsed = time.monotonic() - started
    assert elapsed < 1.0, (
        f"a lock whose holder was proved gone was waited on for {elapsed:.2f}s"
    )


def test_a_broken_lock_is_recorded_where_an_operator_will_find_it(tmp_path: Path):
    """`on_broken` promised the caller would be told and no caller passed one.

    `grep -rn "on_broken" aida_id/` returned only `store.py`: written, never
    read, which is `TagRow.signers` before D-2. The default handler makes the
    guarantee reachable for a caller that passes nothing.
    """
    store_mod.forget_broken_locks()
    me = store_mod.process_identity()
    path = tmp_path / "rows" / "reported.json"
    lock = _write_lock(
        path,
        machine=me["machine"],
        host=me["host"],
        pid=me["pid"],
        start=str(me["start"]) + "-not-this-one",
        taken_at=int(time.time()),
        token="held",
    )
    with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS):
        pass
    reported = store_mod.broken_locks()
    assert [row["lock"] for row in reported] == [str(lock)]
    assert reported[0]["record"]["token"] == "held"
    assert reported[0]["reason"] == "dead"


def test_the_broken_lock_record_is_bounded(tmp_path: Path):
    """Process state that only grows is the class the sweep cursors are in."""
    store_mod.forget_broken_locks()
    for index in range(store_mod.BROKEN_LOCK_MEMORY + 20):
        store_mod.default_on_broken(tmp_path / f"{index}.lock", None, reason="dead")
    assert len(store_mod.broken_locks()) == store_mod.BROKEN_LOCK_MEMORY


# --------------------------------------------------------------------------
# A-8 (S-02)  the break gets the proof the release already has
# --------------------------------------------------------------------------


def test_a_break_unlinks_only_the_record_it_decided_on(tmp_path: Path):
    """`if stale or debris: _unlink_durably(lock_path)` proved nothing.

    Twenty lines below, the release proved ownership. Same file, same round,
    same class, one site fixed. After this edit the release and the break are
    one function and cannot disagree, because there is nothing left to
    disagree about.
    """
    lock = tmp_path / "rows" / "k.json.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)

    lock.write_bytes(_record_bytes(pid=1, taken_at=1, token="old"))
    assert store_mod._unlink_if_token(lock, "new") is False
    assert lock.exists(), "a break removed a record it had not decided on"
    assert store_mod._unlink_if_token(lock, "old") is True
    assert not lock.exists()

    lock.write_bytes(b"")
    assert store_mod._unlink_if_unusable(lock) is True
    assert not lock.exists()

    lock.write_bytes(_record_bytes(pid=1, taken_at=1, token="live"))
    assert store_mod._unlink_if_unusable(lock) is False
    assert lock.exists(), "a debris break removed a lock that stopped being debris"

    lock.unlink()
    assert store_mod._unlink_if_unusable(lock) is False
    assert store_mod._unlink_if_token(lock, "old") is False


def test_the_break_path_goes_through_the_proving_primitive(tmp_path: Path, monkeypatch):
    """The routing, not just the primitive: a proof nothing calls is not a proof."""
    calls: list[Path] = []
    original = store_mod._unlink_if_unusable

    def watched(lock_path: Path) -> bool:
        calls.append(lock_path)
        return original(lock_path)

    monkeypatch.setattr(store_mod, "_unlink_if_unusable", watched)
    path = tmp_path / "rows" / "debris.json"
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_bytes(b"")
    with store_mod.exclusive_lock(path, timeout=store_mod.MINT_GRACE_SECONDS + 10):
        pass
    assert calls == [lock]


# --------------------------------------------------------------------------
# A-9 (S-03)  a sweep's cost is its budget, not its directory
# --------------------------------------------------------------------------


class _CountingScandir:
    """`os.scandir`, counting the entries the enumeration actually yields.

    Lazily, and that is the point: a bucket holding eight thousand records
    yields eight thousand entries only if something iterates it that far.
    """

    def __init__(self, inner: Any, tally: dict[str, int]) -> None:
        self._inner = inner
        self._tally = tally

    def __enter__(self) -> "_CountingScandir":
        self._inner.__enter__()
        return self

    def __exit__(self, *exc: Any) -> Any:
        return self._inner.__exit__(*exc)

    def __iter__(self) -> Any:
        for entry in self._inner:
            self._tally["entries"] += 1
            yield entry

    def close(self) -> None:
        self._inner.close()


def _count_scandir(monkeypatch) -> dict[str, int]:
    tally = {"entries": 0}
    original = os.scandir

    def counting(path: Any) -> _CountingScandir:
        return _CountingScandir(original(path), tally)

    monkeypatch.setattr(store_mod.os, "scandir", counting)
    return tally


def _fill_buckets(root: Path, count: int, *, expiries: list[str]) -> int:
    """`count` records spread over the buckets `expiries` name; returns buckets."""
    buckets = set()
    for index in range(count):
        expires_at = expiries[index % len(expiries)]
        bucket = root / store_mod.expiry_bucket(expires_at)
        bucket.mkdir(parents=True, exist_ok=True)
        buckets.add(bucket)
        (bucket / f"{index:064x}.json").write_bytes(b'{"x":1}')
    return len(buckets)


def test_a_sweep_costs_its_budget_and_not_the_size_of_the_store(
    tmp_path: Path, monkeypatch
):
    """S-03's gate, rewritten to assert the mechanism rather than a wall clock.

    The shipped version asserted `large < small * 4` on elapsed time over a
    20x directory and measured **4.02**: it passed in the whole-file run and
    failed when run alone, on cache warmth. A gate that reports the defect
    closed when the machine is warm is not a gate, so this counts the entries
    the enumeration yields -- the quantity the defect was about -- and
    requires it to be bounded by the budget and the bucket count, whatever
    the store holds.
    """
    budget = 8
    policy = store_mod.SweepPolicy(budget=budget)
    now = now_ts()
    past = [_stamp(-store_mod.BUCKET_WINDOW_SECONDS * step) for step in (3, 4, 5)]
    sizes = (60, 600)

    yields: dict[int, int] = {}
    buckets: dict[int, int] = {}
    for count in sizes:
        root = tmp_path / f"store{count}"
        buckets[count] = _fill_buckets(root, count, expiries=past)
        tally = _count_scandir(monkeypatch)
        store_mod.sweep_expiring_buckets(
            root, now=now, max_ttl_seconds=3600, policy=policy,
            keep=store_mod.KEEP_NOTHING,
        )
        yields[count] = tally["entries"]
        monkeypatch.undo()

    ceiling = budget + 2 * max(buckets.values()) + 2
    for count in sizes:
        assert yields[count] <= ceiling, (
            f"a sweep of {count} entries with a budget of {budget} enumerated"
            f" {yields[count]} directory entries; the enumeration, not the"
            f" budget, is what a caller pays"
        )
    assert yields[sizes[1]] == yields[sizes[0]], (
        f"the enumeration grew with the store: {yields[sizes[0]]} entries at"
        f" {sizes[0]}, {yields[sizes[1]]} at {sizes[1]}"
    )


def test_one_token_has_one_bucket_and_a_reader_stats_only_the_live_ones():
    """The reasoning that lets lookup survive without an index, pinned.

    A token has exactly one `expires_at` -- it is a signed member of the
    receipt and of the nonce record the store wrote -- so it has exactly one
    bucket, and a reader that stats the live buckets finds it or it is not
    there. Two different `expires_at` values for one token must therefore not
    buy two presentations, and the property that makes that true is that
    every bucket a live record can be in is in `live_buckets`.
    """
    from datetime import timedelta

    base = parse_ts(now_ts())
    now = format_ts(base)
    horizon = 6 * store_mod.BUCKET_WINDOW_SECONDS
    live = store_mod.live_buckets(now, horizon)
    assert len(live) <= horizon // store_mod.BUCKET_WINDOW_SECONDS + 2, (
        f"{len(live)} buckets for a {horizon}s horizon is not bounded by it"
    )
    assert len(set(live)) == len(live)
    for offset in range(0, horizon + 1, 137):
        expires_at = format_ts(base + timedelta(seconds=offset))
        assert store_mod.expiry_bucket(expires_at) in live, (
            f"a record expiring in {offset}s lands outside the live buckets"
        )


def test_a_sweep_drops_a_bucket_whose_whole_window_is_past(tmp_path: Path):
    root = tmp_path / "nonces"
    dead = _stamp(-3 * store_mod.BUCKET_WINDOW_SECONDS)
    live = _stamp(store_mod.BUCKET_WINDOW_SECONDS)
    _fill_buckets(root, 5, expiries=[dead])
    _fill_buckets(root, 5, expiries=[live])
    dropped, examined = store_mod.sweep_expiring_buckets(
        root, now=now_ts(), max_ttl_seconds=3600,
        keep=store_mod.KEEP_NOTHING,
    )
    assert (dropped, examined) == (5, 5)
    assert not (root / store_mod.expiry_bucket(dead)).exists(), (
        "an emptied bucket was left behind, so the bucket set grows without bound"
    )
    assert len(list((root / store_mod.expiry_bucket(live)).glob("*.json"))) == 5


def test_a_sweep_never_touches_the_entry_its_caller_is_writing(tmp_path: Path):
    root = tmp_path / "nonces"
    dead = _stamp(-3 * store_mod.BUCKET_WINDOW_SECONDS)
    _fill_buckets(root, 4, expiries=[dead])
    keep = sorted((root / store_mod.expiry_bucket(dead)).glob("*.json"))[0]
    dropped, _examined = store_mod.sweep_expiring_buckets(
        root, now=now_ts(), max_ttl_seconds=3600, keep=keep
    )
    assert dropped == 3
    assert keep.exists()


def test_a_bucketed_sweep_never_raises_on_a_store_it_cannot_decide(tmp_path: Path):
    root = tmp_path / "nonces"
    root.mkdir(parents=True)
    (root / "not-a-bucket").write_text("junk", encoding="utf-8")
    (root / "20260806T0000Z").mkdir()
    assert store_mod.sweep_expiring_buckets(
        root, now="not an instant", max_ttl_seconds=3600,
        keep=store_mod.KEEP_NOTHING,
    ) == (0, 0)
    assert store_mod.sweep_expiring_buckets(
        root, now=now_ts(), max_ttl_seconds=3600,
        keep=store_mod.KEEP_NOTHING,
    ) == (0, 0)
    assert store_mod.sweep_expiring_buckets(
        tmp_path / "absent", now=now_ts(), max_ttl_seconds=3600,
        keep=store_mod.KEEP_NOTHING,
    ) == (0, 0)


def test_no_sweep_keeps_process_state_an_unauthenticated_caller_can_grow(
    tmp_path: Path,
):
    """A-12(b) and A-9's cursor bound, asserted as the property that replaced them.

    `FileDenyList.purge` and `FileNonceStore.purge` both moved `_SWEEP_CURSORS`,
    so an operator's full walk relocated the write path's resume point while
    both docstrings said the walks were independent; and the map itself was a
    module global keyed by directory string that nothing ever pruned -- 300
    sweeps of 300 directories left 300 entries.

    **Both are now closed by construction rather than by a bound**, because the
    bucketed sweep makes progress by deleting and therefore has nothing to
    resume. The cursor map does not exist, so this asserts the stronger fact
    directly: after sweeping many distinct directories the module holds no
    per-directory state at all. A bound that has to be maintained is a bound
    somebody eventually raises; an absent map is not.
    """
    assert not hasattr(store_mod, "_SWEEP_CURSORS"), (
        "the resume cursor is back; a sweep that resumes needs per-directory"
        " process state an unauthenticated caller can grow"
    )
    dead = _stamp(-3 * store_mod.BUCKET_WINDOW_SECONDS)
    globals_before = {
        name: len(value)
        for name, value in vars(store_mod).items()
        if isinstance(value, dict) and not name.startswith("__")
    }
    for index in range(64):
        root = tmp_path / f"d{index}"
        _fill_buckets(root, 2, expiries=[dead])
        store_mod.sweep_expiring_buckets(root, now=now_ts(), max_ttl_seconds=3600, keep=store_mod.KEEP_NOTHING)
    globals_after = {
        name: len(value)
        for name, value in vars(store_mod).items()
        if isinstance(value, dict) and not name.startswith("__")
    }
    assert globals_after == globals_before, (
        f"sweeping 64 directories grew module state: {globals_before} ->"
        f" {globals_after}"
    )


# --------------------------------------------------------------------------
# A-10 (S-08)  a configuration value is refused, never repaired
# --------------------------------------------------------------------------


def test_a_sweep_policy_refuses_a_member_that_is_not_a_number():
    """`purge_every` is guarded twice over and the two knobs beside it were not.

    Measured: `SweepPolicy(budget="64")` raised a bare `TypeError` out of
    `FileNonceStore.mint`, which is not an `AidaIdError` and which breaks the
    one requirement D-3 wrote down as un-tradeable -- that a sweep can never
    turn a write that would have succeeded into a failure.
    """
    for bad in ("64", 1.5, None, True):
        with pytest.raises(EncodingError):
            store_mod.SweepPolicy(budget=bad)
    for bad in ("5", None, True):
        with pytest.raises(EncodingError):
            store_mod.SweepPolicy(grace_seconds=bad)


def test_a_sweep_policy_refuses_a_value_it_would_otherwise_repair():
    """`budget = value if value > 0 else 1` is the defect, not the guard."""
    for bad in (0, -3):
        with pytest.raises(PolicyError):
            store_mod.SweepPolicy(budget=bad)
    with pytest.raises(PolicyError):
        store_mod.SweepPolicy(grace_seconds=-1)
    assert store_mod.SweepPolicy(budget=1).budget == 1
    assert store_mod.SweepPolicy(grace_seconds=0).grace_seconds == 0


def test_every_refusal_a_sweep_policy_makes_is_typed():
    for bad in ("64", 0, -3):
        with pytest.raises(AidaIdError):
            store_mod.SweepPolicy(budget=bad)


# --------------------------------------------------------------------------
# A-11 (S-07)  a name a sweep excludes, with something that looks at it
# --------------------------------------------------------------------------


def test_purge_can_clear_an_entry_a_sweep_set_aside(tmp_path: Path):
    """R-02 traded a deletion for a leak nothing in the package could clear.

    Quarantining rather than deleting is right. Excluding `.quarantine` from
    the sweep is also right -- quarantining a quarantine file would rename it
    forever -- but nothing else ever looked at the name, so the operator's
    own repair path could not see one either and the directory only grew.
    """
    root = tmp_path / "receipts"
    root.mkdir(parents=True)
    aside = root / "spent.json.quarantine"
    aside.write_bytes(b"")
    _backdate(aside, 600)
    fresh = root / "just-set-aside.json.quarantine"
    fresh.write_bytes(b"")

    assert store_mod.purge_quarantined(root, older_than_seconds=300) == 1
    assert not aside.exists()
    assert fresh.exists(), "evidence younger than the horizon was destroyed"


def test_purge_reaches_a_crashed_writers_staging_file(tmp_path: Path):
    """The other excluded name with no reader, found by re-running the sweep.

    `.tmp` is drawn per write and unlinked by its own writer -- on the paths
    that reach the `except`. A writer killed between the `open` and the
    `os.replace` leaves `<name>.<hex>.tmp` behind, `_NOT_A_RECORD_SUFFIXES`
    keeps every sweep away from it, and before this nothing in the package
    ever removed one. Same root cause, one suffix over.
    """
    root = tmp_path / "trust"
    root.mkdir(parents=True)
    abandoned = store_mod.unique_temp_name(root / "row.json")
    abandoned.write_bytes(b"half a record")
    _backdate(abandoned, 600)
    in_flight = store_mod.unique_temp_name(root / "row.json")
    in_flight.write_bytes(b"")

    assert store_mod.purge_quarantined(root, older_than_seconds=300) == 1
    assert not abandoned.exists()
    assert in_flight.exists(), "a staging file in flight was removed under its writer"


def test_purge_quarantined_reaches_into_the_buckets(tmp_path: Path):
    root = tmp_path / "nonces"
    bucket = root / store_mod.expiry_bucket(_stamp(-7200))
    bucket.mkdir(parents=True)
    aside = bucket / "abcd.json.quarantine"
    aside.write_bytes(b"")
    _backdate(aside, 600)
    assert store_mod.purge_quarantined(root, older_than_seconds=300) == 1
    assert not aside.exists()


def test_purge_quarantined_refuses_a_horizon_that_is_not_a_number(tmp_path: Path):
    with pytest.raises(EncodingError):
        store_mod.purge_quarantined(tmp_path, older_than_seconds="300")
    with pytest.raises(PolicyError):
        store_mod.purge_quarantined(tmp_path, older_than_seconds=-1)


# --------------------------------------------------------------------------
# A-12  the two observations the reviews recorded and no order carried
# --------------------------------------------------------------------------


def test_a_lock_timeout_below_the_grace_is_refused(tmp_path: Path):
    """The docstring's premise was a fact about callers that nothing checked.

    Below `MINT_GRACE_SECONDS` the debris path is unreachable, so a crashed
    writer is a permanent denial of service on that key -- the outcome the
    owner record exists to prevent. `timeout` is a public keyword argument,
    so the premise is enforced rather than hoped for.
    """
    path = tmp_path / "rows" / "hasty.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    with pytest.raises(PolicyError) as caught:
        with store_mod.exclusive_lock(path, timeout=1.0):
            pass
    assert time.monotonic() - started < 1.0, (
        "the refusal was about acquisition, not about the argument"
    )
    assert "grace" in str(caught.value)
    assert not _lock_path(path).exists()


def test_a_lock_watch_that_would_weaken_the_check_is_refused(tmp_path: Path):
    """Standing rule 1 on the other public knob.

    `stale_after` at zero makes every lock stale on its first poll, and any
    value below `MINT_GRACE_SECONDS` takes a lock from a live holder in a slow
    critical section (T-07, pinned in full by
    `test_a_staleness_window_shorter_than_the_grace_is_refused`). Every one of
    these is **refused**, never repaired into validity.
    """
    path = tmp_path / "rows" / "watched.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    for bad in (0, -1, store_mod.MINT_GRACE_SECONDS / 2):
        with pytest.raises(PolicyError):
            with store_mod.exclusive_lock(path, stale_after=bad):
                pass
    for bad in ("60", None, True):
        with pytest.raises(EncodingError):
            with store_mod.exclusive_lock(path, stale_after=bad):
                pass


# ==========================================================================
# Round four, Cluster B -- T-02, T-06, T-07, F4-06, and the retention horizon.
#
# The shape all five share: a check that DISAPPEARS rather than fails when
# what it needs is missing. A lock record with no machine identity is read as
# this machine's; a record with no token satisfies the proof that a token
# exists; a knob with no floor takes a live holder's lock; and a store drops
# the record of a spent token while its only reader still accepts that token.
#
# Each was written before the repair and watched failing for the reason its
# docstring gives.
# ==========================================================================


def test_this_machine_names_itself_with_something_that_cannot_collide():
    """T-02. `host` was a hostname, and every VM off one ISO shares one.

    `holder_liveness` answers `dead` -- the strongest answer it has, taken
    with no waiting and no clock -- on the strength of "the record names this
    host and that pid is not in my process table". That is sound only if the
    record really names this machine. A hostname does not: the disambiguator
    beside it is a pid-namespace inode, which is a fixed kernel constant in
    the initial namespace and therefore identical on every Linux host, and on
    Windows there is none at all.

    The identity a break rests on must be one a second machine cannot produce
    by coincidence, and it must be durable, so a record this machine wrote
    before a restart is still recognisably its own.
    """
    me = store_mod.process_identity()
    assert "machine" in me, (
        "a lock record carries no machine identity, so the only thing tying"
        " a record to this machine is a hostname"
    )
    identity = store_mod.machine_identity()
    assert identity == me["machine"]
    assert identity is not None, (
        "this platform supplies no durable machine identity, so no holder can"
        " ever be proved dead here and every lock waits out the watch"
    )
    assert isinstance(identity, str) and identity
    assert identity != socket.gethostname()
    assert store_mod.machine_identity() == identity, "the identity is not stable"
    canonicalize(me)


def test_a_lock_held_by_a_second_machine_of_the_same_name_is_not_dead():
    """T-02, the outcome. Two machines, one hostname, one shared store root.

    Each probes the other's pid in its *own* process table, does not find it,
    and gets `dead` -- so a live holder's lock is broken with no waiting at
    all, which is S-01's own measured outcome reached through the mechanism
    S-01's repair introduced.
    """
    me = store_mod.process_identity()
    elsewhere = dict(me, machine="0f" * 16, pid=999_999, start="104857600")
    assert store_mod.holder_liveness(elsewhere) != store_mod.DEAD, (
        "a record written by another machine was declared dead because it"
        " reported the same hostname"
    )


def test_a_lock_record_that_proves_no_machine_is_never_dead():
    """The same rule at its absent end: absence must fail closed.

    A record with no `machine` member -- one written by an older build, or by
    a deployment whose platform cannot answer -- proves nothing about which
    machine holds it, and "cannot establish an identity" is a refusal to break
    anybody's lock, never a permission to break everybody's.
    """
    me = store_mod.process_identity()
    for missing in (None, "", 17, {}):
        record = dict(me, pid=999_999, start="104857600")
        if missing is None:
            record.pop("machine", None)
        else:
            record["machine"] = missing
        assert store_mod.holder_liveness(record) == store_mod.UNKNOWN, (
            f"a record whose machine identity is {missing!r} was decided on"
        )


def test_a_break_is_never_authorized_by_a_record_that_carries_no_token(
    tmp_path: Path,
):
    """F4-06. The proof is satisfied by the absence of the thing it proves.

    The break passes `record.get("token")`, which is `None` for any lock
    record that parses as an object without that member, and `None != None`
    is False -- so the ownership proof passes on a record that establishes no
    ownership. `UNREADABLE_LOCK` was carefully made to authorize nothing, and
    a record that is readable and simply has no owner currently authorizes
    *more* than one that cannot be read at all.
    """
    lock = tmp_path / "rows" / "k.json.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)

    lock.write_bytes(_record_bytes(pid=1, taken_at=1))
    assert store_mod._unlink_if_token(lock, None) is False, (
        "a record with no token satisfied the proof that a token exists"
    )
    assert lock.exists()
    for empty in ("", 0, False, [], {}):
        lock.write_bytes(_record_bytes(pid=1, taken_at=1, token=empty))
        assert store_mod._unlink_if_token(lock, empty) is False, (
            f"a record whose token is {empty!r} proved ownership of itself"
        )
        assert lock.exists()

    lock.write_bytes(_record_bytes(pid=1, taken_at=1, token="real"))
    assert store_mod._unlink_if_token(lock, "real") is True
    assert not lock.exists()


def test_polling_a_held_lock_costs_no_durable_write(tmp_path: Path, monkeypatch):
    """T-06. A waiter pays a create + write + fsync + unlink per poll.

    `publish_lock` stages the record, writes it and `fsync`s it before it
    discovers, from `os.link`, that the name is taken. `create_exclusive`,
    which it replaced, returned False out of the failed `os.open(O_EXCL)`
    having touched no disk at all. The acquire loop calls it once every
    `LOCK_POLL_SECONDS`, on the primitive every store in the package
    linearizes on, so the cost scales with the number of waiters and not with
    any useful work -- and each `fsync` competes with the holder's own, which
    lengthens the critical section, which produces more waiters.

    The cheap negative is not the authority: `os.link`'s `FileExistsError`
    still is, exactly as `locate_in_buckets` uses `exists()` before opening.
    """
    lock = tmp_path / "rows" / "held.json.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    record = {"host": "h", "pid": 1, "start": None, "taken_at": 0, "token": "t"}
    assert store_mod.publish_lock(lock, record) is True

    counted = {"fsync": 0, "open": 0}
    real_fsync = os.fsync
    real_open = os.open

    def counting_fsync(handle: Any) -> Any:
        counted["fsync"] += 1
        return real_fsync(handle)

    def counting_open(path: Any, *args: Any, **kwargs: Any) -> Any:
        counted["open"] += 1
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(store_mod.os, "fsync", counting_fsync)
    monkeypatch.setattr(store_mod.os, "open", counting_open)
    for _poll in range(10):
        assert store_mod.publish_lock(lock, dict(record, token="u")) is False
    monkeypatch.undo()

    assert counted["fsync"] == 0, (
        f"{counted['fsync']} durable writes in 10 polls of a lock this caller"
        " was never going to get"
    )
    assert counted["open"] == 0
    assert sorted(lock.parent.glob("*.tmp")) == []
    assert store_mod.read_json(lock)["token"] == "t"


def test_a_staleness_window_shorter_than_the_grace_is_refused(tmp_path: Path):
    """T-07. `timeout` got a floor with a written reason; `stale_after` did not.

    `stale_after` decides how long this process must watch a lock before
    taking it **from whoever is holding it**, and the only guard was that it
    be above zero. Measured on the shipped tree: `stale_after=0.001` was
    accepted and two writers stood in one critical section.

    A floor of `MINT_GRACE_SECONDS` is the same number the debris path already
    waits out, and it is **refused, not clamped**: a knob silently corrected
    into validity is a deployment running a rule nobody chose, which is the
    defect `SweepPolicy` closed one file over.
    """
    path = tmp_path / "rows" / "hurried.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    for hasty in (0.001, 0.5, store_mod.MINT_GRACE_SECONDS - 0.001):
        started = time.monotonic()
        with pytest.raises(PolicyError) as caught:
            with store_mod.exclusive_lock(path, timeout=30.0, stale_after=hasty):
                pass
        assert time.monotonic() - started < 1.0, (
            "the refusal was about acquisition, not about the argument"
        )
        assert "grace" in str(caught.value)
    assert not _lock_path(path).exists()
    with store_mod.exclusive_lock(
        path, timeout=30.0, stale_after=store_mod.MINT_GRACE_SECONDS
    ):
        pass


# --------------------------------------------------------------------------
# T-01 / F4-01, the half of it the layout owns: a record of a spent token
# MUST outlive every window in which that token is still accepted.
# --------------------------------------------------------------------------


def _hour() -> Any:
    """The instant this hour's bucket window opens, as a datetime."""
    return parse_ts(now_ts()).replace(minute=0, second=0, microsecond=0)


def test_a_spent_entry_outlives_every_window_in_which_it_is_accepted(tmp_path: Path):
    """T-01/F4-01. The reader's horizon and the store's retention are one number.

    `verify_receipt` accepts a token until `expires_at + SKEW_SECONDS`. The
    layout retained it until `expires_at`, or until the end of the bucket
    `expires_at` fell in -- whichever the site happened to use -- so for 300 s
    out of every 3 600 the record of a spent single-use token was gone while
    the token was still good, and an explicit revocation lapsed at the same
    instant.

    Three sites, all in this module and all wrong in the same direction: the
    reader (`locate_in_buckets` starts at the bucket containing `now` and
    never looks back), the write-path sweep (`sweep_expiring_buckets` drops a
    bucket the instant its window closes) and the operator's pass
    (`purge_live_buckets` drops an entry the instant it expires).
    """
    from datetime import timedelta

    root = tmp_path / "deny"
    base = _hour()

    def at(seconds: int) -> str:
        return format_ts(base + timedelta(seconds=seconds))

    expires = at(3599)  # the last second of this bucket's window
    entry = store_mod.bucket_path(root, "spent.json", expires)
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text(json.dumps({"expires_at": expires}), encoding="utf-8")

    later = at(3601)  # two seconds past expiry: still accepted, next bucket
    assert (
        store_mod.locate_in_buckets(
            root, ("spent.json",), now=later, max_ttl_seconds=900
        )
        == entry
    ), "the reader could not find the record of a token it still accepts"
    dropped, _examined = store_mod.sweep_expiring_buckets(
        root, now=later, max_ttl_seconds=900,
        keep=store_mod.KEEP_NOTHING,
    )
    assert (dropped, entry.exists()) == (0, True), (
        "the write-path sweep deleted the record of a token still being accepted"
    )

    # The operator's pass, on an entry that expired *inside* a live bucket and
    # therefore needs no bucket boundary at all.
    mid_expires = at(4000)
    mid = store_mod.bucket_path(root, "mid.json", mid_expires)
    mid.parent.mkdir(parents=True, exist_ok=True)
    mid.write_text(json.dumps({"expires_at": mid_expires}), encoding="utf-8")
    assert (
        store_mod.purge_live_buckets(
            root,
            expiry_of=_expiry_from_record,
            now=at(4010),
            max_ttl_seconds=900,
        skip=store_mod.skip_nothing,
        )
        == 0
    ), "an operator's purge un-spent a token its verifier still accepts"
    assert mid.exists()

    # And once the acceptance window has really closed, every pass releases it.
    gone = at(3600 + 301)
    assert (
        store_mod.locate_in_buckets(
            root, ("spent.json",), now=gone, max_ttl_seconds=900
        )
        is None
    )
    dropped, _examined = store_mod.sweep_expiring_buckets(
        root, now=gone, max_ttl_seconds=900,
        keep=store_mod.KEEP_NOTHING,
    )
    assert (dropped, entry.exists()) == (1, False)
    assert (
        store_mod.purge_live_buckets(
            root,
            expiry_of=_expiry_from_record,
            now=at(4000 + 301),
            max_ttl_seconds=900,
        skip=store_mod.skip_nothing,
        )
        == 1
    )
    assert not mid.exists()


# ---------------------------------------------------------------------------
# round five: a public bound with no ceiling, a housekeeping argument whose
# absence removes a guarantee, and a fallback that fires on the wrong evidence
# (U-02 / U-07, and the two sites the last round reported across a boundary)
# ---------------------------------------------------------------------------


def test_a_lock_bound_cannot_be_widened_into_nothing(tmp_path):
    """U-07 / U-02. T-07 gave `timeout` and `stale_after` floors, with the
    reasons written out, and gave neither a ceiling.

    A `timeout` of `10**9` is a request handler that never returns rather than
    one that fails closed, and `Door.admit`, `TrustStore.apply` and
    `LedgerStore.append` all take this lock inside a request. A `stale_after`
    of `10**9` is the recovery path removed: after T-02 the monotonic watch is
    the *only* thing that can reclaim a lock a dead process on another machine
    left behind, so widening it past the watch's own memory is a permanent
    denial of service on one identity's chain, trust row and membership.

    Refused rather than clamped, for `SweepPolicy`'s reason: a knob silently
    corrected into validity is a deployment running a rule nobody chose.
    """
    path = tmp_path / "row.json"
    with pytest.raises(PolicyError) as slow:
        with store_mod.exclusive_lock(path, timeout=10**9):
            pass
    assert str(store_mod.MAX_LOCK_TIMEOUT_SECONDS) in str(slow.value)

    with pytest.raises(PolicyError) as patient:
        with store_mod.exclusive_lock(path, stale_after=10**9):
            pass
    assert str(store_mod.MAX_LOCK_STALE_SECONDS) in str(patient.value)

    # Both ceilings are themselves configured answers and still acquire.
    with store_mod.exclusive_lock(
        path,
        timeout=store_mod.MAX_LOCK_TIMEOUT_SECONDS,
        stale_after=store_mod.MAX_LOCK_STALE_SECONDS,
    ):
        pass


def test_a_sweep_states_what_it_is_writing_rather_than_omitting_it(tmp_path):
    """`sweep_expiring_buckets(keep=None)` and `purge_live_buckets(skip=None)`
    both defaulted to "nothing is protected", so a caller that forgot the
    keyword lost *"never sweep the key I am writing"* in silence -- and that
    guarantee is the one thing standing between a sweep and handing two
    presenters of one token the exclusive create.

    A caller with nothing to protect says so; omission is a deployment error.
    """
    root = tmp_path / "buckets"
    root.mkdir()
    with pytest.raises(PolicyError) as swept:
        store_mod.sweep_expiring_buckets(root, now=now_ts(), max_ttl_seconds=900)
    assert "KEEP_NOTHING" in str(swept.value)

    with pytest.raises(PolicyError) as purged:
        store_mod.purge_live_buckets(
            root, expiry_of=_expiry_from_record, now=now_ts(), max_ttl_seconds=900
        )
    assert "skip_nothing" in str(purged.value)

    assert store_mod.sweep_expiring_buckets(
        root, now=now_ts(), max_ttl_seconds=900, keep=store_mod.KEEP_NOTHING
    ) == (0, 0)
    assert (
        store_mod.purge_live_buckets(
            root,
            expiry_of=_expiry_from_record,
            now=now_ts(),
            max_ttl_seconds=900,
            skip=store_mod.skip_nothing,
        )
        == 0
    )


def test_the_lock_falls_back_to_the_unsafe_publication_only_where_links_do_not_exist(
    tmp_path, monkeypatch
):
    """S-02's repair degraded to `create_exclusive` -- and to the create-then-
    write window that admits a second writer -- on **any** `OSError` from
    `os.link`. A full disk, a permission fault or a read-only mount is not
    evidence that this filesystem has no hard links; it is a store fault, and a
    store fault MUST fail closed rather than quietly buy a weaker primitive.
    """
    import errno

    record = {"token": "abc", "pid": os.getpid()}

    def refuse(code):
        def _link(_src, _dst):
            raise OSError(code, os.strerror(code))

        return _link

    # A genuine "this filesystem does not do hard links" still degrades, and
    # says so through the same primitive it always did.
    monkeypatch.setattr(os, "link", refuse(errno.ENOSYS))
    assert store_mod.publish_lock(tmp_path / "a.lock", record) is True
    assert (tmp_path / "a.lock").exists()

    # Everything else is a store fault and fails closed.
    for code in (errno.EACCES, errno.ENOSPC, errno.EROFS, errno.EIO):
        monkeypatch.setattr(os, "link", refuse(code))
        with pytest.raises(PolicyError):
            store_mod.publish_lock(tmp_path / f"{code}.lock", record)
        assert not (tmp_path / f"{code}.lock").exists()
