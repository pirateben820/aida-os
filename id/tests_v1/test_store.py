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
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping

import pytest

from aida_id import store as store_mod
from aida_id.errors import PolicyError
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
    """`taken_at` is an int because `jcs.canonicalize` refuses floats."""
    path = tmp_path / "rows" / "guarded.json"
    with store_mod.exclusive_lock(path):
        record = store_mod.read_json(_lock_path(path))
        assert record is not None
        assert record["pid"] == os.getpid()
        assert isinstance(record["taken_at"], int)
        canonicalize(record)
    assert not _lock_path(path).exists()


def test_a_stale_lock_is_broken_and_a_live_one_is_not(tmp_path: Path):
    """A dead writer's lock is not a permanent denial of service on one key.

    Against a bare `O_EXCL` lock file with no owner and no timestamp the first
    half raises `PolicyError: could not acquire ...` after the timeout, because
    there is nothing in the file to decide staleness from.
    """
    path = tmp_path / "rows" / "guarded.json"
    lock = _lock_path(path)
    lock.parent.mkdir(parents=True, exist_ok=True)

    stale = {"pid": 999_999, "taken_at": int(time.time()) - 3600}
    lock.write_bytes(canonicalize(stale))
    broken: list[tuple[Path, Mapping[str, Any] | None]] = []
    with store_mod.exclusive_lock(
        path, timeout=1.0, on_broken=lambda p, r: broken.append((p, r))
    ):
        assert lock.exists()
    assert [entry[0] for entry in broken] == [lock]
    assert broken[0][1] is not None and broken[0][1]["pid"] == 999_999
    assert not lock.exists()

    live = {"pid": os.getpid(), "taken_at": int(time.time())}
    lock.write_bytes(canonicalize(live))
    started = time.monotonic()
    with pytest.raises(PolicyError) as caught:
        with store_mod.exclusive_lock(path, timeout=0.2):
            pass
    assert time.monotonic() - started >= 0.2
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
            with store_mod.exclusive_lock(key, timeout=2.0):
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
    with store_mod.exclusive_lock(path, timeout=2.0):
        mine = store_mod.read_json(lock)
        assert mine is not None and isinstance(mine.get("token"), str) and mine["token"]
        lock.write_bytes(canonicalize(successor))  # someone else now holds the name
    assert lock.exists(), "the release freed a lock it did not take"
    assert store_mod.read_json(lock) == successor


# --------------------------------------------------------------------------
# D-3 (E-0)  the one expiring-directory sweep
# --------------------------------------------------------------------------


def test_a_sweep_never_raises_on_a_file_it_cannot_read(tmp_path: Path):
    """Housekeeping that can raise turns a write that would have succeeded
    into a failure, which is how one malformed entry took an audience down."""
    root = tmp_path / "entries"
    root.mkdir(parents=True)
    (root / "junk.json").write_text("not json at all", encoding="utf-8")
    (root / "empty.json").write_bytes(b"")
    (root / "bad-instant.json").write_text(
        json.dumps({"expires_at": "2026-13-45T99:99:99Z"}), encoding="utf-8"
    )
    (root / "live.json").write_text(
        json.dumps({"expires_at": _stamp(3600)}), encoding="utf-8"
    )
    dropped, examined = store_mod.sweep_expiring_directory(
        root, expiry_of=_expiry_from_record, now=now_ts()
    )
    assert dropped == 0
    assert examined == 4
    assert (root / "live.json").exists()


def test_a_sweep_quarantines_rather_than_deletes_an_unreadable_entry(tmp_path: Path):
    """An unreadable deny-list entry is still a presented receipt: deleting it
    un-spends it, so it is renamed aside as evidence instead."""
    root = tmp_path / "entries"
    root.mkdir(parents=True)
    torn = root / "spent.json"
    torn.write_bytes(b"")
    _backdate(torn, store_mod.MINT_GRACE_SECONDS + 5)
    expired = root / "gone.json"
    expired.write_text(json.dumps({"expires_at": _stamp(-3600)}), encoding="utf-8")

    dropped, _examined = store_mod.sweep_expiring_directory(
        root, expiry_of=_expiry_from_record, now=now_ts()
    )
    assert dropped == 1
    assert not expired.exists()
    assert not torn.exists()
    assert (root / "spent.json.quarantine").exists()


def test_a_sweep_leaves_an_unreadable_entry_younger_than_the_grace(tmp_path: Path):
    """A record is created and then written; a file younger than the grace may
    be a write in flight and is never garbage on the strength of being
    unreadable."""
    root = tmp_path / "entries"
    root.mkdir(parents=True)
    in_flight = root / "minting.json"
    in_flight.write_bytes(b"")

    dropped, _examined = store_mod.sweep_expiring_directory(
        root, expiry_of=_expiry_from_record, now=now_ts()
    )
    assert dropped == 0
    assert in_flight.exists()
    assert not (root / "minting.json.quarantine").exists()


def test_a_sweep_examines_at_most_its_budget_and_still_covers_the_directory(
    tmp_path: Path,
):
    """Bounded per call, and the cursor resumes, so the whole directory is
    still covered. `keep` is never touched however many rounds run."""
    root = tmp_path / "entries"
    root.mkdir(parents=True)
    expired = _stamp(-3600)
    for index in range(12):
        (root / f"e{index:02d}.json").write_text(
            json.dumps({"expires_at": expired}), encoding="utf-8"
        )
    keep = root / "e05.json"
    policy = store_mod.SweepPolicy(budget=3)

    total_dropped = 0
    for _round in range(8):
        dropped, examined = store_mod.sweep_expiring_directory(
            root, expiry_of=_expiry_from_record, now=now_ts(), keep=keep, policy=policy
        )
        assert examined <= 3, f"a sweep examined {examined} entries on a budget of 3"
        total_dropped += dropped

    assert total_dropped == 11
    assert sorted(p.name for p in root.glob("*.json")) == ["e05.json"]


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


def test_a_sweep_with_budget_to_spare_wraps_past_its_cursor(tmp_path: Path):
    """The cursor says where to start; it may never shrink the work below the
    budget while entries are still unexamined.

    `names[start : start + budget]` returns only what sorts *after* the cursor,
    so a directory smaller than the budget was swept a slice at a time and an
    expired entry sorting before the cursor was never reached at all --
    however much budget was left over. `FileNonceStore.mint` sweeps on every
    mint, so in practice the cursor was almost never at the beginning:
    measured, five expired nonce records and a budget of sixty-four dropped
    **one** per mint, and the F-14 acceptance test failed roughly half the
    time depending on where the cursor had stopped.
    """
    root = tmp_path / "entries"
    root.mkdir(parents=True)
    live = _stamp(3600)
    expired = _stamp(-3600)
    names = [f"e{index:02d}.json" for index in range(6)]
    for name in names:
        (root / name).write_text(json.dumps({"expires_at": live}), encoding="utf-8")

    # Park the cursor halfway, the way a run of mints does.
    dropped, examined = store_mod.sweep_expiring_directory(
        root,
        expiry_of=_expiry_from_record,
        now=now_ts(),
        policy=store_mod.SweepPolicy(budget=3),
    )
    assert (dropped, examined) == (0, 3)

    # The entries that sort *before* the cursor are the ones that expire.
    for name in names[:3]:
        (root / name).write_text(json.dumps({"expires_at": expired}), encoding="utf-8")

    dropped, examined = store_mod.sweep_expiring_directory(
        root,
        expiry_of=_expiry_from_record,
        now=now_ts(),
        policy=store_mod.SweepPolicy(budget=64),
    )
    assert examined == 6, f"a sweep with 64 of budget examined {examined} of 6 entries"
    assert dropped == 3, f"a sweep dropped {dropped} of 3 expired entries"
    assert sorted(p.name for p in root.glob("*.json")) == names[3:]
