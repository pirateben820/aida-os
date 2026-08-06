"""
The door: what a place demands, and what a holder still has to do about it.

A `PlaceRequirement` is a community's entry policy. The predecessor had one and
it was good at the part it did: `check_admission` returned a list of plain
sentences a user could act on rather than a bare boolean, and that quality is
kept here deliberately. What it could not express is the primitive this whole
specification rests on -- "I accept cards from issuer X but not issuer Y" -- so
`accepted_issuers` is added, with per-issuer floors, and an absent or empty map
denies everyone. A door meaning "anyone we honor" has to say so with `"*"`.

Evaluation is ordered. The card is verified first and completely; only then is
policy consulted, so a policy refusal is never mistaken for a cryptographic one
or the reverse. A card that does not verify is *invalid*; a valid card from an
issuer this verifier does not honor is *denied*; and the two are different
answers with different remedies. Step five reads the trust row and does not
create one: rows are created at first login, so a stranger at the door is a
stranger, and an `admiral` rank earned at some other verifier is invisible here
because it lives in that verifier's store and never travels.

Downgrades **mute rather than eject**. When an issuer's honor falls or a
holder's trust drops below a floor, an existing member becomes a muted,
read-only member and keeps their row, their history and their membership.
Honor decisions are social judgements made on partial information and are
routinely reversed; ejecting destroys the provenance needed to reverse one
correctly, cuts people off for actions outside their control, and buys nothing
that waiting out a receipt's 24-hour lifetime does not already give.

Membership storage takes a configurable root and compiles in no absolute path.
"""
from __future__ import annotations

import os
from collections.abc import Mapping as MappingABC
from functools import partial
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import card as card_mod
from .card import (
    CardVerification,
    IssuerKeySet,
    IssuerResolver,
    Outcome,
    require_issuer,
    require_stage,
    stage_at_least,
    stage_rank,
)
from .errors import AidaIdError, EncodingError, PolicyError
from .issuers import (
    append_store_line,
    read_store_file,
    read_store_lines,
    write_store_file,
)
from .card import require_ain as require_canonical_ain
from .login import LoginResult, ReceiptVerification
from .store import StoreLayout, require_member, store_slug
from .store import exclusive_lock as store_lock
from .timefmt import now_ts, require_canonical_ts
from .trust import (
    IssuerHonor,
    TrustRow,
    TrustStore,
    require_trust,
)
from .trust import require_ain as normalize_ain_key

"""Two spellings of "an AIN", kept apart because they are two different rules.

`require_canonical_ain` comes from `card`: it rejects anything that is not
already canonical, and it is what a value read *out of a signed object* goes
through, because §2 forbids normalizing such a value into validity.
`normalize_ain_key` comes from `trust`: a store key is not a signed value, so
operator input is folded once at the boundary and everything downstream sees
the canonical string. One name serving both is how a signed member came to be
repaired instead of refused."""

WILDCARD = "*"
"""The one reserved `accepted_issuers` key: any issuer honored at `full`, only."""

STAGE_STEPS: Mapping[str, str] = {
    "verified": "verify a channel with your issuer, so your card reads 'verified'",
    "real": "prove ownership of a Tor onion address, so your card reads 'real'",
}
"""What a holder actually has to go and do to reach each stage."""

_DOOR_CLOSED = "an absent or empty accepted_issuers denies everyone"
_NOT_LAXER = "a door's per-issuer floor MAY be stricter than the store's, never laxer"
_READS_NO_ROW = "the door reads a trust row and never creates one"
_MUTE = "a downgrade mutes rather than ejects, and deletes nothing"
_POSSESSION = "a card is public; admission requires proof of key possession"

NEEDS_PROOF = (
    "log in from a device this card names and present the receipt; a card is"
    " public and proves nothing on its own"
)
"""The to-do a door hands someone who presented a card and nothing else."""

NEEDS_CURRENT_STATE = (
    "ask an operator to give this door a chain or a checkpoint for this subject,"
    " so it can tell a superseded card from a live one"
)
"""The to-do an offline door hands someone whose freshness it could not establish."""

_NOT_A_VERDICT: tuple[Outcome, ...] = (
    Outcome.INVALID,
    Outcome.UNSUPPORTED_VERSION,
    Outcome.UNEVALUATED,
)
"""Card outcomes the door reads as `invalid`.

`UNEVALUATED` -- a deciding input was not supplied, so no verdict was reached
-- belongs here for the same reason `INVALID` does: the door was not told
enough to open, and the absence of an input never becomes a yes.

Every member is named directly. The `getattr(Outcome, "UNEVALUATED", None)`
that used to stand here was scaffolding for a parallel landing, and what it
left behind is a construction in which the absence of a member silently
*shortens a deny list*: rename or move the member and an unevaluated card
falls through to the ordinary policy path with no import error and no failing
test. Renaming it now is an `ImportError`, which is the alarm."""


_STORE_RECORD = "a store record that cannot be read is a typed refusal, never a raw exception"


def _require_record(value: object, record: str) -> Mapping[str, Any]:
    """A stored JSON object, or the typed refusal every other parser gives.

    `store.require_member` already types a non-mapping, through the `TypeError`
    its own `raw[name]` raises -- but only for a parser that has a required
    member to route through it. Two here do not. `IssuerFloor`'s members are
    all optional, so it reaches `raw.get` with nothing guarding the shape, and
    `PlaceRequirement` read `raw["place_id"]` directly instead of adopting
    `require_member` at all. Both therefore raised a bare `AttributeError`,
    `TypeError` or `KeyError` on a corrupt record, and none of those is an
    `AidaIdError`, so each walks straight through every `except AidaIdError` a
    caller wrote.

    That is the defect C-1 named at `door.py:420`, where `MembershipState(...)`
    raised a bare `ValueError` -- the order fixed the site it measured, and
    these are the rest of its class. `IssuerFloor` is the reachable one: it
    parses the *values* of `accepted_issuers`, and `_require_issuer_map` guards
    only the object that holds them.
    """
    if not isinstance(value, MappingABC):
        raise EncodingError(
            f"a stored {record} is a JSON object, got {type(value).__name__}",
            rule=_STORE_RECORD,
        )
    return value


def _require_agreement_ids(value: object) -> tuple[str, ...]:
    """A sequence of agreement ids, refusing the string that reads as seven.

    `tuple("terms-v1")` is seven single-character agreement ids. It fails
    closed -- nobody satisfies them -- so it is not a hole, but it is silent,
    and a coercion that walks past a type guard is the construction R-01 came
    out of whichever way it happens to fail.
    """
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(
        value, (list, tuple)
    ):
        raise PolicyError(
            "required_agreements is a list of agreement ids, got"
            f" {type(value).__name__}",
            rule=_DOOR_CLOSED,
        )
    ids = tuple(value)
    for item in ids:
        if not isinstance(item, str) or not item:
            raise PolicyError(
                f"required_agreements holds agreement ids, got {item!r}",
                rule=_DOOR_CLOSED,
            )
    return ids


def _require_issuer_map(value: object) -> dict[str, Any]:
    """A mapping of locator to floor, refusing what `dict()` would coerce.

    `dict([[locator, floor]])` silently reads a list of pairs as a mapping, so
    a store record that lost its object shape configures a door nobody wrote.
    """
    if not isinstance(value, MappingABC):
        raise PolicyError(
            f"accepted_issuers is a mapping of issuer to floor, got"
            f" {type(value).__name__}",
            rule=_DOOR_CLOSED,
        )
    return dict(value)


class Admission(str, Enum):
    """The four distinguishable answers a door gives.

    `invalid` and `denied` are kept apart on purpose: one says the card is not
    what it claims to be, the other says the card is fine and this room does
    not want it yet. Collapsing them leaves an operator unable to tell an
    attack from a policy they wrote themselves.
    """

    ADMITTED = "admitted"
    MUTED = "muted"
    DENIED = "denied"
    INVALID = "invalid"


class MembershipState(str, Enum):
    """A member is present or present-and-muted. There is no third state."""

    ACTIVE = "active"
    MUTED = "muted"


@dataclass(frozen=True)
class IssuerFloor:
    """One accepted issuer's entry bar. `None` inherits the door's own value."""

    min_stage: str | None = None
    min_trust: int | None = None
    initial_trust: int | None = None

    def __post_init__(self) -> None:
        if self.min_stage is not None:
            require_stage(self.min_stage, "min_stage")
        if self.min_trust is not None:
            require_trust(self.min_trust, "min_trust")
        if self.initial_trust is not None:
            require_trust(self.initial_trust, "initial_trust")

    def to_json(self) -> dict[str, Any]:
        return {
            name: value
            for name, value in (
                ("initial_trust", self.initial_trust),
                ("min_stage", self.min_stage),
                ("min_trust", self.min_trust),
            )
            if value is not None
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "IssuerFloor":
        """Read one per-issuer floor, refusing a record that is not an object.

        Every member is optional, so there is no required member to route
        through `store.require_member` and nothing else would have typed the
        refusal. A floor is read from the *values* of a stored
        `accepted_issuers`, one level below the guard `_require_issuer_map`
        makes on the object that holds them.
        """
        record = _require_record(raw, "per-issuer floor")
        return cls(
            min_stage=record.get("min_stage"),
            min_trust=record.get("min_trust"),
            initial_trust=record.get("initial_trust"),
        )


@dataclass(frozen=True)
class EffectiveFloor:
    """The bar actually applied to one holder, after the door and store agree."""

    issuer: str
    min_stage: str
    min_trust: int
    initial_trust: int
    wildcard: bool = False


@dataclass(frozen=True)
class PlaceRequirement:
    """What a community demands at its door.

    `min_stage` and `min_trust` are the door-wide floor. `accepted_issuers`
    names the issuers this door will take a card from at all and MAY raise the
    floor per issuer; a per-issuer floor that *lowers* it is a configuration
    error rather than a silently ignored value, because a floor that quietly
    does nothing is a trap.

    `audience` is this door's own receipt audience, and a door that accepts
    receipts MUST name it: a receipt proves possession only for the audience it
    was minted for, and an unset audience that accepted any receipt would be the
    same defect as an unbound accepted-issuer set.

    `allow_card_only` is how an offline door opts *in* to admitting on a card
    with no proof of key possession. It is off by default because a card is
    portable, public and served by lookup, so holding a copy is evidence of
    nothing at all.
    """

    place_id: str
    label: str = ""
    min_stage: str = "verified"
    min_trust: int = 0
    required_agreements: tuple[str, ...] = ()
    accepted_issuers: Mapping[str, IssuerFloor] = field(default_factory=dict)
    audience: str = ""
    allow_card_only: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.place_id, str) or not self.place_id:
            raise PolicyError("a place has an identifier", rule=_DOOR_CLOSED)
        if not isinstance(self.audience, str):
            raise PolicyError(
                f"audience is a locator string, got {type(self.audience).__name__}",
                rule=_POSSESSION,
            )
        if self.audience:
            object.__setattr__(
                self, "audience", require_issuer(self.audience, "audience")
            )
        if not isinstance(self.allow_card_only, bool):
            raise PolicyError(
                "allow_card_only is a boolean an operator sets deliberately",
                rule=_POSSESSION,
            )
        object.__setattr__(self, "min_stage", require_stage(self.min_stage, "min_stage"))
        object.__setattr__(self, "min_trust", require_trust(self.min_trust, "min_trust"))
        object.__setattr__(
            self,
            "required_agreements",
            _require_agreement_ids(self.required_agreements),
        )
        accepted: dict[str, IssuerFloor] = {}
        for locator, floor in _require_issuer_map(self.accepted_issuers).items():
            key = locator if locator == WILDCARD else require_issuer(locator, "issuer")
            accepted[key] = (
                floor if isinstance(floor, IssuerFloor) else IssuerFloor.from_json(floor)
            )
        object.__setattr__(self, "accepted_issuers", accepted)

    @property
    def name(self) -> str:
        return self.label or self.place_id

    @property
    def open_to_anyone_honored(self) -> bool:
        """True if the door carries the wildcard entry."""
        return WILDCARD in self.accepted_issuers

    def accepts(self, issuer: str, honor: IssuerHonor) -> bool:
        """True if this door will consider a card from `issuer` at all."""
        locator = require_issuer(issuer)
        if locator in self.accepted_issuers:
            return True
        return self.open_to_anyone_honored and honor.honor == "full"

    def floor_for(self, issuer: str, honor: IssuerHonor) -> EffectiveFloor:
        """Resolve the bar applied to one issuer, or refuse the configuration."""
        locator = require_issuer(issuer)
        wildcard = locator not in self.accepted_issuers
        if wildcard and not self.accepts(locator, honor):
            raise PolicyError(
                f"{self.name} does not accept cards from {locator}", rule=_DOOR_CLOSED
            )
        floor = self.accepted_issuers[WILDCARD if wildcard else locator]
        min_stage = floor.min_stage or self.min_stage
        if stage_rank(min_stage) < stage_rank(self.min_stage):
            raise PolicyError(
                f"{self.name} sets {locator} at min_stage {min_stage!r}, below its own"
                f" {self.min_stage!r}",
                rule=_NOT_LAXER,
            )
        if stage_rank(min_stage) < stage_rank(honor.min_stage):
            raise PolicyError(
                f"{self.name} sets {locator} at min_stage {min_stage!r}, below the trust"
                f" store's {honor.min_stage!r} for that issuer",
                rule=_NOT_LAXER,
            )
        min_trust = self.min_trust if floor.min_trust is None else floor.min_trust
        if min_trust < self.min_trust:
            raise PolicyError(
                f"{self.name} sets {locator} at min_trust {floor.min_trust}, below its"
                f" own {self.min_trust}",
                rule=_NOT_LAXER,
            )
        if floor.initial_trust is not None and floor.initial_trust > honor.ceiling:
            raise PolicyError(
                f"{self.name} sets {locator} at initial_trust {floor.initial_trust},"
                f" above the trust store's ceiling of {honor.ceiling} for that issuer",
                rule=_NOT_LAXER,
            )
        # Which of the two `initial_trust` values may exceed the ceiling is the
        # whole of this branch. The door's per-issuer floor may not: a value
        # that would be silently clamped is a configuration error, exactly as a
        # `min_trust` or a `min_stage` below the door's own is, and silently
        # lowering it is the same trap the class docstring names, facing the
        # other way. `honor.initial_trust` is the *trust store's* own row, a
        # different party's deliberate choice that
        # `IssuerHonor.deliberate_head_start` already records as one, so that
        # path keeps the clamp.
        initial_trust = (
            floor.initial_trust
            if floor.initial_trust is not None
            else min(honor.initial_trust, honor.ceiling)
        )
        return EffectiveFloor(
            issuer=locator,
            min_stage=min_stage,
            min_trust=min_trust,
            initial_trust=initial_trust,
            wildcard=wildcard,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "accepted_issuers": {
                locator: floor.to_json()
                for locator, floor in sorted(self.accepted_issuers.items())
            },
            "allow_card_only": self.allow_card_only,
            "audience": self.audience,
            "label": self.label,
            "min_stage": self.min_stage,
            "min_trust": self.min_trust,
            "place_id": self.place_id,
            "required_agreements": list(self.required_agreements),
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "PlaceRequirement":
        """Read back what `to_json` wrote, defaults included, coercing nothing.

        `allow_card_only` defaults to False on the way in as well as out: a
        stored policy that predates the member is an offline door nobody
        configured, and it must not become one by omission. An *omission* is
        the only way it defaults; a value of any other type reaches
        `__post_init__` untouched and is refused there.

        The `bool()` that used to stand here is why: `bool("false")` is True,
        and so are `"no"`, `"0"` and `"off"`. Every configuration layer that
        round-trips a boolean as text -- hand-edited JSON, a quoted YAML
        scalar, an environment variable, a form post -- therefore switched off
        proof of possession, on the one member of this class that does. The
        asymmetry was the tell: `min_trust`, `min_stage` and `IssuerFloor` were
        all passed through uncoerced and their guards worked.

        `place_id` is read through `store.require_member` and the record's own
        shape is checked before anything reads it, so a truncated or
        non-object stored policy is an `EncodingError` like every other corrupt
        store record rather than a bare `KeyError` or `TypeError`.
        """
        record = _require_record(raw, "door policy")
        return cls(
            place_id=require_member(record, "place_id", record="door policy"),
            label=record.get("label", ""),
            min_stage=record.get("min_stage", "verified"),
            min_trust=record.get("min_trust", 0),
            required_agreements=_require_agreement_ids(
                record.get("required_agreements", ())
            ),
            accepted_issuers={
                locator: IssuerFloor.from_json(floor)
                for locator, floor in _require_issuer_map(
                    record.get("accepted_issuers", {})
                ).items()
            },
            audience=record.get("audience", ""),
            allow_card_only=record.get("allow_card_only", False),
        )


@dataclass(frozen=True)
class Membership:
    """One holder's standing at one door. Muting changes the state, not the row."""

    place_id: str
    issuer: str
    ain: str
    state: MembershipState = MembershipState.ACTIVE
    joined_at: str = ""
    changed_at: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "ain", normalize_ain_key(self.ain))
        try:
            state = MembershipState(self.state)
        except ValueError as exc:
            # A corrupt store record must fail the way every other rejection in
            # this package does. A bare `ValueError` is not an `AidaIdError`,
            # so it escapes every `except AidaIdError` a caller wrote.
            raise PolicyError(
                f"{self.state!r} is not a membership state; a member is present"
                " or present-and-muted, and there is no third state",
                rule=_MUTE,
            ) from exc
        object.__setattr__(self, "state", state)
        object.__setattr__(
            self, "joined_at", require_canonical_ts(self.joined_at, "joined_at")
        )
        object.__setattr__(
            self,
            "changed_at",
            require_canonical_ts(self.changed_at or self.joined_at, "changed_at"),
        )

    @property
    def muted(self) -> bool:
        return self.state is MembershipState.MUTED

    def mute(self, reason: str, *, at: str | None = None) -> "Membership":
        """Demote to read-only, keeping the row, the history and the relationship."""
        stamp = require_canonical_ts(at, "at") if at else now_ts()
        return Membership(
            place_id=self.place_id,
            issuer=self.issuer,
            ain=self.ain,
            state=MembershipState.MUTED,
            joined_at=self.joined_at,
            changed_at=stamp,
            reason=reason,
        )

    def unmute(self, *, at: str | None = None, reason: str = "") -> "Membership":
        """Restore full membership; the join date is the original one."""
        stamp = require_canonical_ts(at, "at") if at else now_ts()
        return Membership(
            place_id=self.place_id,
            issuer=self.issuer,
            ain=self.ain,
            state=MembershipState.ACTIVE,
            joined_at=self.joined_at,
            changed_at=stamp,
            reason=reason,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "ain": self.ain,
            "changed_at": self.changed_at,
            "issuer": self.issuer,
            "joined_at": self.joined_at,
            "place_id": self.place_id,
            "reason": self.reason,
            "state": self.state.value,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "Membership":
        member = partial(require_member, raw, record="membership")
        return cls(
            place_id=member("place_id"),
            issuer=member("issuer"),
            ain=member("ain"),
            state=raw.get("state", "active"),
            joined_at=member("joined_at"),
            changed_at=raw.get("changed_at", ""),
            reason=raw.get("reason", ""),
        )


@dataclass(frozen=True)
class AdmissionResult:
    """The door's answer, and the holder's to-do list.

    `todo` is prose meant to be shown to a person verbatim -- that is the part
    of the predecessor worth keeping. `decision` is the machine-readable half,
    so a federated door can act on the outcome without parsing sentences.
    """

    place_id: str
    decision: Admission
    todo: tuple[str, ...] = ()
    issuer: str | None = None
    ain: str | None = None
    stage: str | None = None
    honor: str = "none"
    trust: int | None = None
    rank: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.decision is Admission.ADMITTED

    def __bool__(self) -> bool:
        return self.ok

    @property
    def missing(self) -> list[str]:
        """The to-do list, in the shape the predecessor's callers expect."""
        return list(self.todo)

    def as_tuple(self) -> tuple[bool, list[str]]:
        """`(ok, missing)`, for a caller written against the audited signature."""
        return self.ok, self.missing

    def summary(self) -> str:
        """A human-readable answer, to-do list included."""
        head = f"{self.decision.value}: {self.ain or 'no card'} at {self.place_id}"
        if self.detail:
            head = f"{head} -- {self.detail}"
        body = "".join(f"\n  - {item}" for item in self.todo)
        return head + body


def _stage_todo(have: str | None, want: str) -> list[str]:
    steps: list[str] = []
    start = -1 if have is None else stage_rank(have)
    for index in range(start + 1, stage_rank(want) + 1):
        steps.append(STAGE_STEPS[card_mod.STAGES[index]])
    return steps


def verify_for(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    trust_store: TrustStore,
    *,
    now: str | None = None,
    issuer_keys: IssuerKeySet | IssuerResolver | None = None,
    **options: Any,
) -> CardVerification | None:
    """Run the canonical card-verification procedure against a verifier's store.

    A `CardVerification` passes through untouched, so a caller that already ran
    the procedure -- during login, say -- is not made to run it twice.
    """
    if subject is None or isinstance(subject, CardVerification):
        return subject
    return card_mod.verify_card(
        subject,
        issuer_keys=issuer_keys,
        trust_store=trust_store.policies(),
        now=now,
        **options,
    )


def proof_failure(
    proof: "LoginResult | ReceiptVerification",
    place: PlaceRequirement,
    issuer: str,
    ain: str,
) -> str | None:
    """Why this proof does not bind to this card at this door, or None.

    A proof is evidence that the party at the door holds a key the card names.
    It has to be *this* card's key -- a valid receipt for somebody else proves
    somebody else -- and, for a receipt, it has to have been minted for *this*
    door, because a receipt is scoped to one audience and a door that accepted
    any audience would accept one minted by a service that is not this one.
    """
    if isinstance(proof, LoginResult):
        if not proof.ok:
            return f"the login proof did not verify ({proof.outcome.value})"
        if proof.subject != (issuer, ain):
            return f"the login proof names {proof.subject}, not {(issuer, ain)}"
        return None
    if isinstance(proof, ReceiptVerification):
        if not place.audience:
            raise PolicyError(
                f"{place.name} was given a receipt but names no audience; a receipt"
                " proves possession only for the audience it was minted for, and a"
                " door that accepts any audience has bound nothing",
                rule=_POSSESSION,
            )
        if proof.subject != (issuer, ain):
            return f"the receipt names {proof.subject}, not {(issuer, ain)}"
        if proof.claims.get("audience") != place.audience:
            return (
                f"the receipt was minted for {proof.claims.get('audience')!r},"
                f" not {place.audience!r}"
            )
        return None
    raise PolicyError(
        "a proof is a LoginResult or a ReceiptVerification, got"
        f" {type(proof).__name__}",
        rule=_POSSESSION,
    )


def check_admission(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    place: PlaceRequirement,
    trust_store: TrustStore,
    *,
    proof: "LoginResult | ReceiptVerification | None" = None,
    signed_agreements: Sequence[str] = (),
    membership: Membership | None = None,
    now: str | None = None,
    issuer_keys: IssuerKeySet | IssuerResolver | None = None,
    **verify_options: Any,
) -> AdmissionResult:
    """Decide whether a holder may enter, and say what is still missing.

    `subject` is a completed `CardVerification`, a raw card to verify here, or
    `None` for someone with no card at all. Evaluation is ordered and every
    step must pass: the card verifies, the presenter proves they hold a key it
    names, its issuer is honored, the door accepts that issuer, the card's stage
    clears the effective floor, the `(issuer, ain)` row clears the trust floor,
    and every required agreement is signed.

    `proof` is a `LoginResult` or a `ReceiptVerification` binding the presenter
    to the card's `(issuer, ain)` pair. It is REQUIRED unless the door sets
    `allow_card_only`, because a card is a public document served by lookup and
    a copy of one is evidence of nothing.
    """
    stamp = require_canonical_ts(now, "now") if now else now_ts()

    if subject is None:
        return AdmissionResult(
            place_id=place.place_id,
            decision=Admission.DENIED,
            todo=tuple(
                ["get a card from an issuer this room accepts"]
                + _stage_todo(None, place.min_stage)
                + [f"sign agreement '{name}'" for name in place.required_agreements]
            ),
            detail="no card was presented",
        )

    verification = verify_for(
        subject, trust_store, now=stamp, issuer_keys=issuer_keys, **verify_options
    )

    if verification.outcome in _NOT_A_VERDICT:
        failed = verification.failure
        return AdmissionResult(
            place_id=place.place_id,
            decision=Admission.INVALID,
            todo=("ask your issuer for a card that verifies; this one does not",),
            issuer=verification.issuer,
            ain=verification.ain,
            detail=failed.detail if failed else verification.outcome.value,
        )

    document = verification.document or {}
    payload = document.get("payload", {})
    issuer = require_issuer(verification.issuer or document.get("issuer"))
    subject_ain = require_canonical_ain(verification.ain or payload.get("ain"))
    stage = payload.get("stage")
    honor = trust_store.honor(issuer)
    row = trust_store.row(issuer, subject_ain)

    def refuse(decision: Admission, step: str, why: str) -> AdmissionResult:
        return AdmissionResult(
            place_id=place.place_id,
            decision=decision,
            todo=(step,),
            issuer=issuer,
            ain=subject_ain,
            stage=stage,
            honor=honor.honor,
            trust=None if row is None else row.trust,
            rank=None if row is None else row.rank,
            detail=why,
        )

    if proof is None:
        if not place.allow_card_only:
            return refuse(
                Admission.DENIED,
                NEEDS_PROOF,
                "no proof of key possession was presented",
            )
    else:
        mismatch = proof_failure(proof, place, issuer, subject_ain)
        if mismatch is not None:
            return refuse(Admission.INVALID, NEEDS_PROOF, mismatch)

    if place.allow_card_only and not verification.claims_current_state:
        return refuse(
            Admission.DENIED,
            NEEDS_CURRENT_STATE,
            "this door admits on a card alone and could not establish that the"
            " card still describes current state",
        )

    todo: list[str] = []
    detail = ""

    if not honor.honored:
        todo.append(
            f"ask an operator of {place.name} to honor the issuer {issuer};"
            " unknown issuers are honored for nothing by default"
        )
        detail = f"{issuer} is honored none"
    elif not place.accepted_issuers:
        todo.append(
            f"{place.name} accepts no issuers yet; an operator has to name at least one"
        )
        detail = "accepted_issuers is empty"
    elif not place.accepts(issuer, honor):
        todo.append(f"present a card from an issuer {place.name} accepts, not {issuer}")
        detail = f"{issuer} is not in accepted_issuers"

    floor: EffectiveFloor | None = None
    if honor.honored and place.accepted_issuers and place.accepts(issuer, honor):
        floor = place.floor_for(issuer, honor)
        if not stage_at_least(stage, honor.min_stage):
            todo.extend(_stage_todo(stage, honor.min_stage))
        if not stage_at_least(stage, floor.min_stage):
            todo.extend(
                step for step in _stage_todo(stage, floor.min_stage) if step not in todo
            )
        if row is None:
            todo.append(
                f"log in at {place.name} once, so this room can start counting your"
                " history here; reputation is earned locally and never travels"
            )
        elif row.trust < floor.min_trust:
            todo.append(
                f"raise trust to {floor.min_trust} (currently {row.trust})"
            )

    # `set("terms-v1")` is nine characters, and a one-character required
    # agreement would then read as signed. Same class as the parser coercions
    # above, on an argument a caller supplies rather than a store does.
    if isinstance(signed_agreements, (str, bytes, bytearray)):
        raise PolicyError(
            "signed_agreements is a sequence of agreement ids, not one string",
            rule=_DOOR_CLOSED,
        )
    held = set(signed_agreements)
    for name in place.required_agreements:
        if name not in held:
            todo.append(f"sign agreement '{name}'")

    if not todo:
        decision = Admission.ADMITTED
    elif membership is not None:
        decision = Admission.MUTED
        detail = detail or "membership kept, muted while the door is not met"
    else:
        decision = Admission.DENIED

    return AdmissionResult(
        place_id=place.place_id,
        decision=decision,
        todo=tuple(todo),
        issuer=issuer,
        ain=subject_ain,
        stage=stage,
        honor=honor.honor,
        trust=None if row is None else row.trust,
        rank=None if row is None else row.rank,
        detail=detail,
    )


class Door:
    """One place, its policy, and the memberships it has granted.

    `admit` records a member. `review` re-runs the local half of the policy --
    issuer honor and the trust row, which are the two things a downgrade moves
    -- and mutes a member who no longer clears it. Nothing here removes a
    member, a row or a history entry; that is the whole of "mute, not eject".
    """

    __slots__ = ("place", "trust", "layout")

    def __init__(
        self,
        place: PlaceRequirement,
        trust_store: TrustStore,
        *,
        root: str | os.PathLike[str] | None = None,
    ) -> None:
        self.place = place
        self.trust = trust_store
        self.layout = StoreLayout.at(root) if root is not None else trust_store.layout

    def __repr__(self) -> str:
        return f"Door({self.place.place_id!r}, {os.fspath(self.root)!r})"

    # -- locations ---------------------------------------------------------

    @property
    def root(self) -> Path:
        return self.layout.root

    @property
    def base(self) -> Path:
        return self.layout.doors / store_slug(self.place.place_id)

    def membership_path(self, issuer: str, ain: str) -> Path:
        return (
            self.base
            / "members"
            / store_slug(require_issuer(issuer))
            / f"{normalize_ain_key(ain)}.json"
        )

    @property
    def journal_path(self) -> Path:
        return self.base / "admissions.jsonl"

    # -- serialization of read-modify-write ---------------------------------

    def _membership_lock(self, issuer: str, ain: str):
        """Serialize every writer of one membership record.

        `admit` reads a membership, unmutes or creates it and writes it back;
        `review` reads one, decides on it and writes it back. That is the same
        read-modify-write E-5 locked `apply`, `open_row` and `set_label`
        against, and without the lock two admissions -- or an admission racing
        a mute -- hold one record at once and one of the two decisions is lost
        with nothing raised. The stakes are lower than a trust row's and the
        shape is identical, which is the whole reason it is here.
        """
        return store_lock(self.membership_path(issuer, ain))

    # -- decisions ---------------------------------------------------------

    def check(
        self,
        subject: CardVerification | Mapping[str, Any] | bytes | str | None,
        *,
        proof: "LoginResult | ReceiptVerification | None" = None,
        now: str | None = None,
        issuer_keys: IssuerKeySet | IssuerResolver | None = None,
        signed_agreements: Sequence[str] = (),
        membership: Membership | None = None,
        **verify_options: Any,
    ) -> AdmissionResult:
        """Run the door's policy, taking any existing membership into account.

        `proof` is the presenter's evidence that they hold a key this card
        names, and is required unless the place sets `allow_card_only`.

        `**verify_options` reach `verify_card` unchanged, so a door that wants
        step 12 -- the freshness check that tells a superseded card from a live
        one -- passes `generation_source=`. A door with `allow_card_only` set
        MUST pass one, because it has nothing else to go on.
        """
        verification = verify_for(
            subject, self.trust, now=now, issuer_keys=issuer_keys, **verify_options
        )
        if membership is None and isinstance(verification, CardVerification):
            if verification.issuer and verification.ain:
                membership = self.membership(verification.issuer, verification.ain)
        return check_admission(
            verification,
            self.place,
            self.trust,
            proof=proof,
            signed_agreements=signed_agreements,
            membership=membership,
            now=now,
        )

    def admit(
        self,
        subject: CardVerification | Mapping[str, Any] | bytes | str | None,
        *,
        proof: "LoginResult | ReceiptVerification | None" = None,
        now: str | None = None,
        **options: Any,
    ) -> AdmissionResult:
        """Check, and on success record or restore the membership."""
        result = self.check(subject, proof=proof, now=now, **options)
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        if result.ok and result.issuer and result.ain:
            # The read and the write are one operation or they are a lost
            # update, exactly as for a trust row.
            with self._membership_lock(result.issuer, result.ain):
                existing = self.membership(result.issuer, result.ain)
                member = (
                    existing.unmute(at=stamp, reason="door met again")
                    if existing is not None
                    else Membership(
                        place_id=self.place.place_id,
                        issuer=result.issuer,
                        ain=result.ain,
                        joined_at=stamp,
                    )
                )
                self._store(member)
        self._journal(result, stamp)
        return result

    def review(
        self,
        issuer: str,
        ain: str,
        *,
        now: str | None = None,
        reason: str = "",
    ) -> Membership | None:
        """Re-evaluate a member against the local policy and mute if it fails.

        Only the two things a downgrade actually moves are consulted: the
        issuer's honor and the holder's trust row. The card is not re-fetched,
        because an honor change propagates within one receipt lifetime with no
        revocation channel and no coordination, and that is by design.
        """
        with self._membership_lock(issuer, ain):
            member = self.membership(issuer, ain)
            if member is None:
                return None
            stamp = require_canonical_ts(now, "now") if now else now_ts()
            honor = self.trust.honor(member.issuer)
            row = self.trust.row(member.issuer, member.ain)
            why = self._local_failure(member.issuer, honor, row)
            if why is None:
                return member if not member.muted else self._store(
                    member.unmute(at=stamp, reason=reason or "policy met again")
                )
            if member.muted:
                return member
            return self._store(member.mute(reason or why, at=stamp))

    def _local_failure(
        self, issuer: str, honor: IssuerHonor, row: TrustRow | None
    ) -> str | None:
        if not honor.honored:
            return f"{issuer} is no longer honored here"
        if not self.place.accepts(issuer, honor):
            return f"{issuer} is no longer an accepted issuer at {self.place.name}"
        try:
            floor = self.place.floor_for(issuer, honor)
        except AidaIdError as exc:
            return exc.message
        if row is None:
            return "no trust row exists at this verifier"
        if row.trust < floor.min_trust:
            return f"trust {row.trust} is below this door's {floor.min_trust}"
        return None

    # -- membership --------------------------------------------------------

    def membership(self, issuer: str, ain: str) -> Membership | None:
        raw = read_store_file(self.membership_path(issuer, ain))
        return None if raw is None else Membership.from_json(raw)

    def roster(self) -> tuple[Membership, ...]:
        """Every member, muted ones included; muting is not removal."""
        directory = self.base / "members"
        if not directory.exists():
            return ()
        found: list[Membership] = []
        for folder in sorted(directory.iterdir()):
            if not folder.is_dir():
                continue
            for path in sorted(folder.glob("*.json")):
                raw = read_store_file(path)
                if raw is not None:
                    found.append(Membership.from_json(raw))
        return tuple(sorted(found, key=lambda item: (item.issuer, item.ain)))

    def admissions(self) -> tuple[dict[str, Any], ...]:
        """The door's own log of what it decided, oldest first."""
        return tuple(read_store_lines(self.journal_path))

    def _store(self, member: Membership) -> Membership:
        """Write one membership record. **Lock-required.**

        Every caller inside this class holds `_membership_lock` for the same
        `(issuer, ain)`; the write is the second half of a read-modify-write
        and taking the lock here instead would leave the read outside it. A new
        caller that does not hold it reintroduces the lost update.
        """
        write_store_file(
            self.membership_path(member.issuer, member.ain), member.to_json()
        )
        return member

    def _journal(self, result: AdmissionResult, at: str) -> None:
        append_store_line(
            self.journal_path,
            {
                "ain": result.ain or "",
                "at": at,
                "decision": result.decision.value,
                "detail": result.detail,
                "issuer": result.issuer or "",
                "place_id": result.place_id,
                "todo": list(result.todo),
            },
        )


__all__ = [
    "WILDCARD",
    "STAGE_STEPS",
    "NEEDS_PROOF",
    "NEEDS_CURRENT_STATE",
    "Admission",
    "AdmissionResult",
    "Door",
    "EffectiveFloor",
    "IssuerFloor",
    "Membership",
    "MembershipState",
    "PlaceRequirement",
    "check_admission",
    "proof_failure",
    "verify_for",
]
