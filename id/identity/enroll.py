"""
Enrollment flow — the funnel from guest to full network member.

    FIND -> GUEST -> LOCAL -> VERIFIED -> REAL -> MEMBER(place)

Stage rules (each stage requires everything before it):

  guest     nothing. You found a place and can look around.
  local     username + password on your node. AIN assigned. .id issued.
  verified  at least one external channel proven (email, discord, ...).
  real      enough trust earned from anchors (identity/anchors.py): an
            official node's countersign, linked accounts, vouches, play
            history, a passkey, or a Tor onion -- 100 points, capped per
            kind. This is the highest *identity* grade, see
            IdentityFile.grade(); an anchor that expires or is revoked
            drops it back. (Until 2026-10-28 only a Tor onion did this.)
  member    per-place: you presented your id to a community and signed
            its required agreements. One user can be MEMBER of many
            places; membership never changes your identity grade.

Places declare their entry requirement:

    place = PlaceRequirement(
        place_id="discord:guild/1234",
        min_stage="real",
        required_agreements=["discord-conduct-v1"],
        min_trust=3,
    )
    ok, missing = check_admission(id_file, place)

Every stage transition and admission is written to the AIN's ledger,
so "where did this identity come from" is always answerable.
"""
from __future__ import annotations

import logging
from pydantic import BaseModel, Field

from .model import IdentityFile

log = logging.getLogger(__name__)

STAGES = ["guest", "local", "verified", "real"]


def stage_of(id_file: IdentityFile | None) -> str:
    """Compute the identity stage from what's actually proven in the .id."""
    if id_file is None:
        return "guest"
    p = id_file.payload
    if id_file.grade() == "real":
        return "real"
    if p.verified_channels:
        return "verified"
    return "local"


def stage_at_least(id_file: IdentityFile | None, wanted: str) -> bool:
    return STAGES.index(stage_of(id_file)) >= STAGES.index(wanted)


class PlaceRequirement(BaseModel):
    """What a community (Discord server, website, node) demands at the door."""
    place_id: str                                   # e.g. "discord:guild/1234"
    label: str = ""                                 # display name
    min_stage: str = "local"                        # guest|local|verified|real
    required_agreements: list[str] = Field(default_factory=list)
    min_trust: int = 0                              # 0-10


def check_admission(
    id_file: IdentityFile | None,
    place: PlaceRequirement,
) -> tuple[bool, list[str]]:
    """
    Can this identity enter this place? Returns (ok, missing) where
    missing is a human-readable list of what's still needed — exactly
    what the UI shows the user as their to-do list.
    """
    missing: list[str] = []

    if not stage_at_least(id_file, place.min_stage):
        have = stage_of(id_file)
        need_idx = STAGES.index(place.min_stage)
        have_idx = STAGES.index(have)
        steps = {
            "local": "create an account (username + password)",
            "verified": "verify an external channel (email or Discord)",
            "real": "earn enough trust from anchors to read REAL",
        }
        from . import anchors

        for s in STAGES[have_idx + 1 : need_idx + 1]:
            missing.append(steps[s])
            if s == "real":
                # The anchors the card could still add, and what each is worth.
                missing.extend(anchors.todo(id_file.payload if id_file else None))

    if id_file is not None:
        for agreement_id in place.required_agreements:
            if not id_file.has_agreed(agreement_id):
                missing.append(f"sign agreement '{agreement_id}'")
        if id_file.payload.trust_score < place.min_trust:
            missing.append(
                f"raise trust score to {place.min_trust}"
                f" (currently {id_file.payload.trust_score})"
            )
    elif place.required_agreements or place.min_trust:
        missing.append("create an account first")

    return (len(missing) == 0, missing)


def admit(id_file: IdentityFile, place: PlaceRequirement) -> bool:
    """
    Final door check. On success, records membership to the ledger and
    returns True. The place stores the AIN as the member key.
    """
    ok, missing = check_admission(id_file, place)
    ain = id_file.payload.ain
    from . import ledger
    if ok:
        ledger.append(ain, "member_joined", actor=place.place_id,
                      detail={"place": place.label or place.place_id})
        log.info("%s admitted to %s", ain, place.place_id)
    else:
        ledger.append(ain, "admission_denied", actor=place.place_id,
                      detail={"missing": missing})
    return ok
