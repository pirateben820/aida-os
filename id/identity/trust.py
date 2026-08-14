"""
Trust score updater — called by aidad whenever a session-relevant
event happens. Scores are written back into the .id file and
re-signed so the change is tamper-evident.

Score range: 0–10 (integers).
The score lives in the .id payload and is visible on the card.

Events that raise score
-----------------------
+2  first_login          — very first login ever on this machine
+1  clean_session        — session expired naturally (not killed)
+1  stamp_earned         — user earned a new achievement stamp
+1  log_streak_30        — 30-day uninterrupted log streak
+1  config_write_ok      — successful system config modification
+2  uptime_7d            — node stayed online for 7 consecutive days

Events that lower score
-----------------------
-1  session_force_killed — session was revoked before expiry
-2  capability_violation — agent tried a denied capability
-3  signature_tamper     — .id file signature check failed
-1  log_gap              — log stream broke (suggests tampering)

Score is clamped to [0, 10] at all times.
It is NOT reset on logout — it persists in the user database
and is re-embedded into new .id files at login.

Trust is LOCAL and stays local. It is this instance's opinion, formed
from what this instance watched happen, so it is not on the member's
card and it is not something another machine should adopt. When it
crosses a boundary at all it is spelled `home_trust` (see
`model.public_record` and `attest.py`) — a claim about somebody else's
house, worth zero here unless an admin decided otherwise.

The events land in this instance's observation log, not the member's
signed chain: "we watched their session get killed" is something we
observed, not something they authored.
"""
from __future__ import annotations

import logging
from pathlib import Path

from .model import IdentityFile
from .issuer import _sign

log = logging.getLogger(__name__)

_SYSTEM_PRIVATE_KEY_PATH = Path("/etc/aida/identity/private.key")

EVENTS: dict[str, int] = {
    "first_login":           +2,
    "clean_session":         +1,
    "stamp_earned":          +1,
    "log_streak_30":         +1,
    "config_write_ok":       +1,
    "uptime_7d":             +2,
    "session_force_killed":  -1,
    "capability_violation":  -2,
    "signature_tamper":      -3,
    "log_gap":               -1,
}


def apply_event(
    id_file: IdentityFile,
    event: str,
    session_dir: Path = Path("/run/aida/sessions"),
    private_key_path: Path = _SYSTEM_PRIVATE_KEY_PATH,
) -> IdentityFile:
    """
    Apply a trust event to an IdentityFile, re-sign it, and write it back.

    Returns the updated IdentityFile.
    Raises KeyError if event is unknown.
    """
    delta = EVENTS[event]
    old = id_file.payload.trust_score
    new = max(0, min(10, old + delta))

    if new == old:
        return id_file  # no change, skip re-sign

    id_file.payload.trust_score = new

    # Apply the tier change BEFORE signing. It used to be applied after
    # the file had already been signed and written, so the new rank
    # never reached disk and the returned object carried a signature
    # that no longer matched its own payload.
    old_rank, new_rank = rank_for_score(old), rank_for_score(new)
    if old_rank != new_rank:
        id_file.payload.rank = new_rank

    # The instance just rewrote the payload, so any member
    # countersignature over the old bytes is now stale. Drop it rather
    # than leave a signature that no longer matches what it covers —
    # the member did not agree to this change and should not appear to.
    id_file.member_signature = ""

    # Re-sign with updated payload
    id_file.signature = _sign(private_key_path, id_file.canonical_bytes())

    # Write back
    sid = id_file.payload.session_id
    path = session_dir / f"{sid}.id"
    if path.exists():
        id_file.to_file(path)

    log.info(
        "Trust score %s → %s for %s (event=%s)",
        old, new, id_file.payload.username, event,
    )

    # Record to this instance's observation log — we watched this
    # happen, the member did not sign it. Tier crossings get their own
    # entry so Discord bridges can react to them in real time.
    if id_file.payload.ain:
        from . import ledger
        try:
            ledger.append_local(
                id_file.payload.ain, "trust_event",
                detail={"event": event, "old": old, "new": new},
            )
            if old_rank != new_rank:
                ledger.append_local(
                    id_file.payload.ain, "rank_changed",
                    detail={"from": old_rank, "to": new_rank},
                )
        except Exception as exc:
            log.warning("Ledger append failed: %s", exc)

    return id_file


def rank_for_score(trust_score: int) -> str:
    """Return the rank label that matches a trust score."""
    if trust_score <= 2:
        return "crew"
    if trust_score <= 5:
        return "pathfinder"
    if trust_score <= 8:
        return "captain"
    return "admiral"
