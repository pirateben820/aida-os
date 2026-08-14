"""
Enrollment flow — the funnel from guest to full network member.

    FIND -> GUEST -> LOCAL -> VERIFIED -> REAL -> MEMBER(place)

Stage rules (each stage requires everything before it):

  guest     nothing. You found a place and can look around.
  local     username + password on your node. AIN assigned. .id issued.
  verified  at least one external channel proven (email, discord, ...).
  real      Tor onion anchor challenge passed (identity/onion.py).
            This is the highest *identity* grade — see IdentityFile.grade().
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
    if p.onion_address and p.onion_verified_at:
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
            "real": "prove ownership of a Tor onion address",
        }
        for s in STAGES[have_idx + 1 : need_idx + 1]:
            missing.append(steps[s])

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

    # An admission is something this instance decided, not something the
    # member signed, so it goes in the observation log. It used to be
    # appended to the member's own chain — which both broke single-writer
    # and published the member's door history to anyone who asked.
    if ok:
        ledger.append_local(ain, "member_joined", actor=place.place_id,
                            detail={"place": place.label or place.place_id})
        log.info("%s admitted to %s", ain, place.place_id)
    else:
        ledger.append_local(ain, "admission_denied", actor=place.place_id,
                            detail={"missing": missing})
    return ok
