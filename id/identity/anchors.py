"""
Anchors — what makes a v0 `.id` REAL instead of LOCAL.

The rule changed on 2026-10-28 (Ben: "all of them"). The old rule was one
anchor: a proven Tor onion address. Now:

    A card starts as LOCAL and becomes REAL once it has earned enough trust
    from its anchors: official node signature, linked accounts, vouches,
    play history, passkey, or Tor onion.

Each anchor is worth trust points, capped per kind; REAL is a total at or
above THRESHOLD (100):

    kind             strength      points  cap   lifetime ceiling
    countersign      strong        100     100   365 days
    onion            strong        100     100   none
    vouch            weak/medium    40     100   365 days
    linked_account   medium         50      75   180 days
    play_history     medium         50      50   180 days
    passkey          weak           25      25   none

So one strong anchor reaches REAL alone, as do linked account + play history
(100) and two vouches + a passkey (105); a passkey alone (25), two vouches
(80) and any number of linked accounts (capped at 75) do not.

This is the v0 system and it shares no code with `aida_id` (the v1 package,
`aida_id/anchors.py`, which carries the full ceremonies and the signed
ledger). The table is duplicated on purpose and `tests/test_anchors.py`
asserts the two agree, so they cannot drift.

**Backward compatibility.** A v0 `.id` that proved an onion before this rule
(`onion_address` + `onion_verified_at`) counts as one `onion` anchor, so it is
still REAL. Files without an `anchors` list load unchanged: it defaults empty.

**Grade is computed, never stored** — the v0 invariant holds: `grade()` reads
the anchors and the clock, so an anchor that expires drops the id back to
LOCAL with no write, and `revoke_anchor` drops it at once (recorded in the
ledger, with the grade after).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .model import Anchor, IdentityFile, IdPayload

log = logging.getLogger(__name__)

THRESHOLD = 100

# kind: (points, cap, strength, max_lifetime_days or None, to-do text)
TABLE: dict[str, tuple[int, int, str, int | None, str]] = {
    "countersign": (
        100, 100, "strong", 365,
        "get a countersign from an official node after an admin check"
        " (a voice check on Discord, or being a known tester)",
    ),
    "onion": (100, 100, "strong", None, "prove you own a Tor onion address"),
    "vouch": (40, 100, "weak/medium", 365, "ask REAL members who know you to vouch for you"),
    "linked_account": (
        50, 75, "medium", 180,
        "link an account you own (GitHub, Discord, Steam or a website) by"
        " posting a short message signed with your card key",
    ),
    "play_history": (
        50, 50, "medium", 180,
        "play on an official place (first: OpenMAG's official game server)"
        " for 10 hours over 5 different days, with no abuse flags",
    ),
    "passkey": (
        25, 25, "weak", None,
        "hold your card key in a passkey (Windows Hello, a phone passkey or"
        " a security key) so it cannot be copied",
    ),
}
KINDS = tuple(TABLE)

# Anchors of these kinds count once per attester; the rest once per evidence.
_PER_ATTESTER = frozenset({"countersign", "vouch"})

REVOKE_REASONS = frozenset(
    {"expired", "abuse", "holder_request", "evidence_withdrawn", "attester_untrusted"}
)

_SYSTEM_PRIVATE_KEY_PATH = Path("/etc/aida/identity/private.key")


def _parse(ts: str) -> datetime:
    value = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def counted(payload: "IdPayload", now: datetime | None = None) -> list[tuple[str, str, str]]:
    """`(kind, attester, evidence)` of every anchor that counts at `now`.

    The legacy onion fields count as one `onion` anchor attested by this
    node, with no expiry -- which is exactly what they were.
    """
    at = now or _now()
    items: list[tuple[str, str, str]] = []
    if payload.onion_address and payload.onion_verified_at:
        items.append(("onion", payload.issuer, payload.onion_address))
    for a in payload.anchors:
        if a.kind not in TABLE:
            continue  # an unknown kind earns nothing, rather than crashing a load
        if _parse(a.verified_at) > at:
            continue
        if a.expires_at and _parse(a.expires_at) <= at:
            continue
        if a.kind == "vouch" and a.attester in (payload.ain, payload.uid):
            continue
        items.append((a.kind, a.attester, a.evidence))
    return items


def score(payload: "IdPayload", now: datetime | None = None) -> dict[str, int]:
    """Capped points per kind; `sum(score(...).values())` is the total."""
    seen: set[tuple[str, str]] = set()
    raw = {kind: 0 for kind in KINDS}
    for kind, attester, evidence in counted(payload, now):
        key = (kind, attester if kind in _PER_ATTESTER else evidence)
        if key in seen:
            continue
        seen.add(key)
        raw[kind] += TABLE[kind][0]
    return {kind: min(points, TABLE[kind][1]) for kind, points in raw.items() if points}


def total(payload: "IdPayload", now: datetime | None = None) -> int:
    return sum(score(payload, now).values())


def grade(payload: "IdPayload", now: datetime | None = None) -> str:
    """"real" at THRESHOLD points or more, else "local"."""
    return "real" if total(payload, now) >= THRESHOLD else "local"


def todo(payload: "IdPayload | None", now: datetime | None = None) -> list[str]:
    """What the holder could add to reach REAL, strongest first; [] when REAL."""
    have = score(payload, now) if payload is not None else {}
    points = sum(have.values())
    if points >= THRESHOLD:
        return []
    lines = [
        f"earn REAL trust from anchors: you have {points} of {THRESHOLD} points;"
        " any of these adds to it"
    ]
    for kind, (each, cap, _strength, _life, text) in TABLE.items():
        if cap - have.get(kind, 0) <= 0:
            continue
        worth = f"+{each} each, up to {cap}" if cap > each else f"+{each}"
        lines.append(f"{text} ({worth})")
    return lines


def anchor_bytes(ain: str, kind: str, attester: str, evidence: str, verified_at: str, expires_at: str) -> bytes:
    """What the node signs for one anchor (v0: canonical JSON, the node key)."""
    import json

    return json.dumps(
        {
            "ain": ain,
            "kind": kind,
            "attester": attester,
            "evidence": evidence,
            "verified_at": verified_at,
            "expires_at": expires_at,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def add_anchor(
    id_file: "IdentityFile",
    kind: str,
    evidence: str,
    *,
    attester: str | None = None,
    lifetime_days: int | None = None,
    verified_at: datetime | None = None,
    session_dir: Path | None = None,
    private_key_path: Path = _SYSTEM_PRIVATE_KEY_PATH,
    ledger_dir: Path | None = None,
) -> "IdentityFile":
    """Attest one anchor with this node's key, re-sign the .id, record it.

    The node has done the check (admin check, signed post, vouch, play
    history, WebAuthn, Tor challenge) before calling this. The ledger block
    carries the grade and points after the change, so "when did this id
    become REAL, and on what" is answerable from the chain.
    """
    from .issuer import _sign
    from .model import Anchor

    if kind not in TABLE:
        raise ValueError(f"unknown anchor kind {kind!r}; one of {list(KINDS)}")
    ceiling = TABLE[kind][3]
    if lifetime_days is None:
        lifetime_days = ceiling
    if ceiling is not None and (lifetime_days is None or lifetime_days > ceiling):
        raise ValueError(f"a {kind} anchor lives at most {ceiling} days")
    p = id_file.payload
    when = verified_at or _now()
    expires = _fmt(when + timedelta(days=lifetime_days)) if lifetime_days else ""
    who = attester or p.issuer
    stamp = _fmt(when)
    sig = _sign(private_key_path, anchor_bytes(p.ain, kind, who, evidence, stamp, expires))
    before = grade(p)
    p.anchors.append(
        Anchor(kind=kind, attester=who, evidence=evidence, verified_at=stamp, expires_at=expires, sig=sig)
    )
    _resign_and_record(
        id_file, "anchor_added",
        {"kind": kind, "attester": who, "evidence": evidence, "verified_at": stamp,
         "expires_at": expires, "grade_before": before},
        session_dir=session_dir, private_key_path=private_key_path, ledger_dir=ledger_dir,
    )
    return id_file


def revoke_anchor(
    id_file: "IdentityFile",
    kind: str,
    attester: str,
    evidence: str,
    *,
    reason: str,
    session_dir: Path | None = None,
    private_key_path: Path = _SYSTEM_PRIVATE_KEY_PATH,
    ledger_dir: Path | None = None,
) -> "IdentityFile":
    """Remove one anchor; if that drops the id to LOCAL, the ledger says so."""
    if reason not in REVOKE_REASONS:
        raise ValueError(f"reason {reason!r} is not one of {sorted(REVOKE_REASONS)}")
    p = id_file.payload
    before = grade(p)
    kept = [a for a in p.anchors if (a.kind, a.attester, a.evidence) != (kind, attester, evidence)]
    legacy = kind == "onion" and evidence == p.onion_address and p.onion_verified_at
    if len(kept) == len(p.anchors) and not legacy:
        raise ValueError(f"no anchor {(kind, attester, evidence)} on this id")
    p.anchors = kept
    if legacy:
        p.onion_verified_at = ""
    _resign_and_record(
        id_file, "anchor_revoked",
        {"kind": kind, "attester": attester, "evidence": evidence, "reason": reason,
         "grade_before": before},
        session_dir=session_dir, private_key_path=private_key_path, ledger_dir=ledger_dir,
    )
    return id_file


def _resign_and_record(
    id_file: "IdentityFile",
    event: str,
    detail: dict,
    *,
    session_dir: Path | None,
    private_key_path: Path,
    ledger_dir: Path | None,
) -> None:
    from . import ledger
    from .issuer import _sign

    p = id_file.payload
    id_file.signature = _sign(private_key_path, id_file.canonical_bytes())
    if session_dir is not None:
        path = session_dir / f"{p.session_id}.id"
        if path.exists():
            id_file.to_file(path)
    after = grade(p)
    detail = {**detail, "grade": after, "points": total(p)}
    if p.ain:
        led = {"ledger_dir": ledger_dir} if ledger_dir is not None else {}
        try:
            ledger.append(p.ain, event, detail=detail, **led)
            if after != detail["grade_before"]:
                ledger.append(p.ain, "grade_changed", detail={"from": detail["grade_before"], "to": after}, **led)
        except Exception as exc:  # dev machines without /var/lib/aida
            log.warning("Ledger append failed: %s", exc)
