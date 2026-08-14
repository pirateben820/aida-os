"""
identity — signed identity documents for AIDA OS.

Three document types, in order of how far they travel:

    IdentityFile  (model.py)        session token. Never leaves the box.
    MemberCard    (card.py)         self-signed by the member. Portable.
    Attestation   (attest.py)       signed by an instance about a member.
                                    The only way rank ever travels.
    Presentation  (presentation.py) a member-chosen bundle of the above.

`store.py` holds them and keeps the wall between "who exists" and "who
is allowed to do things here".
"""
from .model import (
    CapabilityGrant,
    AchievementStamp,
    SignedAgreement,
    VerifiedChannel,
    IdPayload,
    IdentityFile,
)
from .verify import IdentityError, load, load_all, verify_member_signature
from .trust import apply_event, rank_for_score, EVENTS
from .card import CardVerdict, DeviceKey, MemberCard, issue_card, reissue, verify_card
from .attest import (
    Attestation,
    AttestationArt,
    AttestationVerdict,
    WEIGHT_NONE,
    issue_attestation,
    verify_attestation,
)
from .presentation import (
    Presentation,
    build_presentation,
    render,
    verify_presentation,
)
from . import ain
from . import attest
from . import canonical
from . import card
from . import keys
from . import ledger
from . import onion
from . import enroll
from . import presentation
from . import store

__all__ = [
    "CapabilityGrant",
    "AchievementStamp",
    "SignedAgreement",
    "VerifiedChannel",
    "IdPayload",
    "IdentityFile",
    "IdentityError",
    "load",
    "load_all",
    "verify_member_signature",
    "apply_event",
    "rank_for_score",
    "EVENTS",
    "MemberCard",
    "CardVerdict",
    "DeviceKey",
    "issue_card",
    "reissue",
    "verify_card",
    "Attestation",
    "AttestationArt",
    "AttestationVerdict",
    "WEIGHT_NONE",
    "issue_attestation",
    "verify_attestation",
    "Presentation",
    "build_presentation",
    "verify_presentation",
    "render",
    "ain",
    "attest",
    "canonical",
    "card",
    "keys",
    "ledger",
    "onion",
    "enroll",
    "presentation",
    "store",
]
