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

**A withdrawal is asked about at every door, not at one call site.** Charter
v1.6 section 9.13's MUST -- *a verifier holding a valid withdrawal notice for
`(issuer, ain)` MUST NOT complete a login for that pair* -- was implemented in
`login.verify_response` and nowhere else, so a subject who had exercised their
erasure right was still admitted here on a receipt minted before the notice
(up to 24 h) or on a copy of their card at an offline door (up to 90 days).
Admitting that pair to a room on a stale bearer token is the same act under a
different function name. The question is asked in `_refusal_before_verification`
for every presentation and in `review` for every member already on the roster,
and the answer comes from the register under this door's own store root, so
there is no door that does not ask and no argument whose absence turns it off.

Membership storage takes a configurable root and compiles in no absolute path.
"""
from __future__ import annotations

import json
import os
from collections.abc import Mapping as MappingABC
from functools import partial
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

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
from .ledger import withdrawal_index
from .login import LoginResult, ReceiptVerification, WithdrawalIndex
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
    "real": (
        "earn enough trust from anchors that your card reads 'real'; the lines"
        " below say which anchors your card could still add"
    ),
}
"""What a holder actually has to go and do to reach each stage.

Until charter v1.7 the `real` step was one sentence -- prove ownership of a Tor
onion address -- because that was the one way to get there. It is now the
header of a list: `anchors.todo` follows it with every anchor kind the card
still has room for and what each is worth, so a holder at 65 of 100 points is
told that a passkey would not do it and a linked account would."""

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

WITHDRAWN_TODO = (
    "this identity was withdrawn at its issuer; there is no step that reverses"
    " a withdrawal, and a new identity is a new enrolment"
)
"""The to-do for a subject this verifier holds a section 9.13 notice for.

It is a to-do that says *there is nothing to do*, deliberately: withdrawal is
final in v1 (`ledger.WithdrawalNotice`), so a list that suggested otherwise
would send someone to an issuer that cannot help them."""

_WITHDRAWN = (
    "charter section 9.13: a verifier holding a valid withdrawal notice for"
    " (issuer, ain) admits that pair nowhere, on no evidence"
)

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

    **`allow_card_only` decides admission and nothing else, and an operator
    setting it should know exactly what they are buying.** It restores an
    anonymous CPU cost: a presenter holding a copy of somebody's card gets the
    thirteen-step verification procedure spent on it, bounded by
    `card.MAX_DEVICES` and `card.MAX_CHANNELS`. **Measured on this tree, per
    anonymous presentation at such a door: 5.0 ms for a one-device card and
    46-48 ms for a full 64-device one** -- the cost is per device entry, so the
    64-device figure is the one to size a deployment on. That is the price of
    the feature and it cannot be avoided: a door cannot admit on a card it has
    not verified.

    The two numbers this paragraph used to give (24 ms and 30 ms) were an
    estimate and were wrong in the dimension that matters -- they had the
    64-device card costing a quarter more than a one-device card rather than
    ten times as much -- and a disclosed price nobody re-measures is a price
    the operator did not get. These were taken by presenting a copied card 30
    times at a configured door, twice.

    What such a door does **not** give up is the rest: a card from an issuer it
    does not accept is refused before the procedure runs, a subject this
    verifier holds a section 9.13 notice for is refused before it too, its
    private opinion of a holder is not disclosed to a presenter who proved
    nothing, no journal row is written for one, and -- since U-03 -- a repeat
    presentation of an unchanged member costs **no durable write and no lock**
    on that subject's record.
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
    """One holder's standing at one door. Muting changes the state, not the row.

    **`changed_at` is when the state last changed, not when the member was
    last seen.** It used to be both, because `admit` rewrote the record on
    every presentation -- which is what made an anonymous flood at an
    `allow_card_only` door a durable, lock-serialized write per request (U-03).
    A door that wants a last-seen heartbeat needs a store bounded by something
    other than the request rate, and this package does not keep one.
    """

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
        """Read one membership record back, defaulting nothing that decides.

        **`state` is REQUIRED.** It used to default to `"active"`, which meant
        a record that lost the member -- truncated, hand-edited, written by an
        older writer -- read back as a full member, and a *mute* is exactly
        what that member set records. An absent value silently undoing a
        moderation decision is the class this round was told to sweep: absence
        must fail closed, and here failing closed is refusing to read the
        record rather than guessing the permissive half of a two-value enum.
        `to_json` has always written it, so nothing conforming loses anything.

        `changed_at` and `reason` keep their defaults and are examined rather
        than assumed: `changed_at` falls back to `joined_at`, which is a
        narrower claim than the record made, and `reason` is prose for an
        operator that decides nothing.
        """
        member = partial(require_member, raw, record="membership")
        return cls(
            place_id=member("place_id"),
            issuer=member("issuer"),
            ain=member("ain"),
            state=member("state"),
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


def _stage_todo(have: str | None, want: str, earned: Any = None) -> list[str]:
    """The steps from `have` to `want`; the `real` step lists its anchors.

    `earned` is the card's `anchors.AnchorScore` when it has one. Without it
    the list starts from zero points, which is the truth for a card minted
    before the anchor rule and for a holder with no card at all.
    """
    from .anchors import todo as anchor_todo

    steps: list[str] = []
    start = -1 if have is None else stage_rank(have)
    for index in range(start + 1, stage_rank(want) + 1):
        stage = card_mod.STAGES[index]
        steps.append(STAGE_STEPS[stage])
        if stage == "real":
            steps.extend(anchor_todo(earned))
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

    **Both branches ask whether the proof verified.** The `LoginResult` branch
    always did; the `ReceiptVerification` branch asked nothing, and was safe
    only because `verify_receipt` raises rather than returning a failed
    verification. That is safety resting on a neighbouring module's choice of
    failure mode -- the asymmetric-sibling shape that produced R-01, R-02 and
    R-05 -- so the question is asked here too.

    The handoff that note recorded is closed: `ReceiptVerification` now carries
    an `ok` symmetric with `LoginResult.ok`, so both branches ask the same
    question in the neighbour's own words, and the structural check below stays
    beside it rather than instead of it. The two are not redundant. `ok` is the
    neighbour's own verdict and is what a future failing form of that type would
    move; the structural check refuses an object that cannot have come out of
    `verify_receipt` at all -- a real one carries the bytes its signature
    covered, its signature and its digest -- which is what a caller
    hand-constructing the dataclass would defeat.
    """
    if isinstance(proof, LoginResult):
        if not proof.ok:
            return f"the login proof did not verify ({proof.outcome.value})"
        if proof.subject != (issuer, ain):
            return f"the login proof names {proof.subject}, not {(issuer, ain)}"
        return None
    if isinstance(proof, ReceiptVerification):
        if not proof.ok:
            return "the receipt verification did not verify"
        if not (proof.payload and proof.signature and proof.digest):
            return (
                "the receipt verification carries no verified bytes; it did not"
                " come out of verify_receipt"
            )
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


def _unbound_refusal(
    place: PlaceRequirement,
    decision: Admission,
    todo: tuple[str, ...],
    detail: str,
    *,
    issuer: str | None = None,
    ain: str | None = None,
) -> AdmissionResult:
    """A refusal that reached no policy step, and therefore carries no result.

    `stage`, `honor`, `trust` and `rank` are absent because the values do not
    exist yet: the trust-store reads that produce `honor` and `row` happen below
    the proof gate, so this constructor cannot reach them. That is deliberate.
    Filtering the four members out of the shared closure was rejected -- it
    leaves the reads (and their two `exclusive_lock` acquisitions) on the
    anonymous path, and leaves a closure one edit away from putting them back.
    Here the disclosure is unconstructible rather than filtered.

    `issuer` and `ain` are passed only where the presenter handed over the
    document that names them; they are telling the presenter what they told the
    door. **`stage` is different and the reason is worth saying plainly:** it is
    card content, it is not secret, and it is stripped anyway -- so that the
    rule is one sentence with no exception a later reader has to remember. The
    honest reason for the fourth member is uniformity, not confidentiality, and
    this package does not launder a tidiness argument as a security one.
    """
    return AdmissionResult(
        place_id=place.place_id,
        decision=decision,
        todo=todo,
        issuer=issuer,
        ain=ain,
        detail=detail,
    )


def require_withdrawal_index(
    withdrawn: "WithdrawalIndex | None",
    root: str | os.PathLike[str],
) -> WithdrawalIndex:
    """The section 9.13 register this door asks, or a typed refusal.

    **Absence is not one of the answers, and it is not an omission either.**
    `login.verify_response` makes the index REQUIRED because a login verifier
    has no way to guess where a deployment keeps its notices; a door does, and
    it is the same store root it keeps memberships and pins under. So the
    default here is the register itself rather than a raise: there is no way to
    construct a door that does not ask, which is what makes the rule structural
    rather than a second call site somebody has to remember to add.

    A verifier whose notices live elsewhere passes its own index; one that
    holds none passes `login.no_withdrawal_notices`, which is a decision a
    reader of that deployment's code can see. Anything else is refused rather
    than treated as one of those two.

    **The census of the rule, since the finding was that one call site is not
    enforcement.** Every place in this package where a verifier grants
    something to an `(issuer, ain)`, and what it does:

    * `login.verify_response` -- asks. The original site.
    * `door._refusal_before_verification` -- asks, on the pair the presentation
      claims, before anything is verified. A cheap refusal working from an
      unverified read, so it answers "could not tell" rather than "no".
    * `door._admission`, after step 13 -- asks, on the pair the verification
      established. This is the one that decides; the gate above only ever
      subtracts work.
    * `Door.review` -- asks, because a member already on the roster is granted
      standing by nobody until something re-evaluates them.
    * `ledger.PinStore.put` and `.observe` -- ask (charter 9.13's re-pin and
      reappearance rules).
    * `ledger.LedgerStore.write_pin` -- asks, as of this round: it is the
      writer underneath `PinStore.put` and it did not.
    * `card.verify_card` -- deliberately does **not** ask. A withdrawal is
      verifier-held state and a card's validity is a property of the card; the
      procedure takes no verifier store and giving it one would put policy
      inside the thirteen steps. Both consumers that grant on a card ask.
    * `login.verify_receipt` -- **asks, as of the integration pass.** It was
      the one site left open when this census was first written, on the
      reasoning that a receipt presented *at a door* is covered here anyway.
      True, and it left every non-door consumer of a receipt uncovered: with no
      `withdrawn` parameter at all, a consumer holding a notice went on
      honouring a token minted before it arrived for up to
      `MAX_RECEIPT_TTL_SECONDS`. It now takes the argument on the same REQUIRED
      discipline `accepted_issuers` and `deny_list` have there, and asks after
      the signature verifies and before the deny-list write.

    **The census is now closed: every site in this package that grants
    something to an `(issuer, ain)` either asks, or says here why it does
    not.** One entry says "deliberately not asked" (`card.verify_card`) and
    gives its reason; the rest ask.
    """
    if withdrawn is None:
        return withdrawal_index(root)
    if not callable(withdrawn):
        raise PolicyError(
            "withdrawn resolves (issuer, ain) to a bool, got"
            f" {type(withdrawn).__name__}; pass ledger.PinStore.is_withdrawn,"
            " login.no_withdrawal_notices, or omit it to use this store's own"
            " register",
            rule=_WITHDRAWN,
        )
    return withdrawn


def _declared_issuer(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    *,
    max_bytes: int = card_mod.MAX_CARD_BYTES,
) -> str | None:
    """The `issuer` a presented document claims, read without verifying it.

    This exists for one purpose: it is the only thing a door can learn about a
    stranger's document cheaply, and it is what lets an offline door refuse a
    card it could never admit *before* buying the thirteen-step procedure.

    **It is used only to refuse, never to admit**, and that is what makes
    reading an unverified member sound here. `issuer` is inside the signed
    region, so a document whose envelope names an issuer this door does not
    accept could not have been admitted whatever its signature says; believing
    a claim that can only lose the presenter the argument gives away nothing
    and costs a parse instead of a procedure.

    `None` means *could not tell* -- not a card, over the cap, unparseable, or
    already a completed verification -- and the caller carries on to full
    verification, which is where a malformed document gets its own INVALID
    verdict with its own detail. That direction is deliberate: the cheap read
    may only subtract from what the door would have accepted.
    """
    document = _declared_document(subject, max_bytes=max_bytes)
    if document is None:
        return None
    try:
        return require_issuer(document.get("issuer"))
    except AidaIdError:
        return None


def _declared_document(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    *,
    max_bytes: int = card_mod.MAX_CARD_BYTES,
) -> Mapping[str, Any] | None:
    """The presented document as a mapping, parsed and nothing else.

    One parse for every cheap pre-verification read, so the two readers cannot
    come to disagree about what "could not tell" means. `None` is that answer.
    """
    if subject is None or isinstance(subject, CardVerification):
        return None
    raw: Any = subject
    if isinstance(subject, (bytes, bytearray, str)):
        encoded = (
            subject.encode("utf-8") if isinstance(subject, str) else bytes(subject)
        )
        if len(encoded) > max_bytes:
            return None
        try:
            raw = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
    if not isinstance(raw, MappingABC):
        return None
    return raw


def _declared_pair(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    proof: "LoginResult | ReceiptVerification | None",
) -> tuple[str, str] | None:
    """The `(issuer, ain)` a presentation claims, read without verifying it.

    A verified proof names the pair outright and is preferred, because it has
    already been checked; otherwise the pair is read off the presented document
    under `_declared_issuer`'s standing -- **used only to refuse, never to
    admit**, so believing a claim that can only lose the presenter the argument
    gives away nothing.

    `ain` goes through `require_canonical_ain` and not through the normalizing
    spelling: it is a value inside a signed object, section 2 forbids
    normalizing one into validity, and a door that folded it here would be F7
    again one function over. A non-canonical AIN is *could not tell*, and the
    presentation carries on to full verification, which refuses it there.

    **`None` here does not mean the question goes unasked.** This is the cheap
    read; `_admission` asks again on the *verified* pair, which is the answer
    that decides. A gate that could be skipped by presenting a shape this
    function cannot parse would be a rule with a door beside it -- the exact
    finding this is a repair for.
    """
    if isinstance(subject, CardVerification):
        try:
            return require_issuer(subject.issuer), require_canonical_ain(subject.ain)
        except AidaIdError:
            return None
    if proof is not None and getattr(proof, "subject", None):
        pair = proof.subject
        if getattr(proof, "ok", False) and isinstance(pair, tuple) and len(pair) == 2:
            try:
                return require_issuer(pair[0]), require_canonical_ain(pair[1])
            except AidaIdError:
                return None
    document = _declared_document(subject)
    if document is None:
        return None
    payload = document.get("payload")
    if not isinstance(payload, MappingABC):
        return None
    try:
        return require_issuer(document.get("issuer")), require_canonical_ain(
            payload.get("ain")
        )
    except AidaIdError:
        return None


def _refusal_before_verification(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    place: PlaceRequirement,
    proof: "LoginResult | ReceiptVerification | None",
    withdrawn: WithdrawalIndex,
) -> AdmissionResult | None:
    """The refusals that need nothing verified, or None to carry on.

    One implementation, two callers -- `check_admission` and `Door._decide` --
    because the whole value of hoisting the gate is lost if the door and the
    free function can come to disagree about where it is.

    **`withdrawn` is charter v1.6 section 9.13, asked here.** The MUST is *a
    verifier holding a valid withdrawal notice for `(issuer, ain)` MUST NOT
    complete a login for that pair*, and a door admitting that pair on a stale
    bearer token is the same act under a different function name: a receipt
    outlives a notice by up to 24 hours and a card at an offline door by up to
    90 days. It is asked before verification because it is the cheapest refusal
    the door has and because the pair it needs is one the presentation already
    claims -- and it is not a configured input a caller may omit: the door
    builds it from its own store root, where the register lives beside the pins
    (`ledger.withdrawal_index`).

    **`allow_card_only` decides admission and nothing else.** It used to decide
    three further things by accident, because Ruling 9 (a refusal discloses no
    policy result), Ruling 10(b) (an anonymous caller does not buy the
    procedure) and Ruling 10(c) (an audit trail a stranger writes to is not an
    audit trail) were all implemented by hoisting this one gate. Setting the
    flag opened it and all three protections went with it -- measured, at an
    offline door: 23.77 ms of verifier CPU, an `fsync`-ed journal row, and
    `trust=0 rank='crew' honor='full'` returned to a party holding no key.
    Each is now separate: the cost bound is the two free refusals below, the
    disclosure bound is `_disclosable`, and the journal bound is in `admit`.
    """
    if subject is None:
        return _unbound_refusal(
            place,
            Admission.DENIED,
            tuple(
                ["get a card from an issuer this room accepts"]
                + _stage_todo(None, place.min_stage)
                + [f"sign agreement '{name}'" for name in place.required_agreements]
            ),
            "no card was presented",
        )
    if proof is None and not place.allow_card_only:
        return _unbound_refusal(
            place,
            Admission.DENIED,
            (NEEDS_PROOF,),
            "no proof of key possession was presented",
        )
    pair = _declared_pair(subject, proof)
    if pair is not None and withdrawn(*pair):
        return _unbound_refusal(
            place,
            Admission.DENIED,
            (WITHDRAWN_TODO,),
            f"this verifier holds a withdrawal notice for {pair[1]} at {pair[0]}",
            issuer=pair[0],
            ain=pair[1],
        )
    if proof is not None:
        return None

    # Below here the presenter proved nothing and the door admits on a card
    # alone. The procedure is still owed to a card this door might accept --
    # that is the operator's opt-in -- but not to one it could never accept,
    # and neither of these refusals costs a signature check or a store read.
    if not place.accepted_issuers:
        return _unbound_refusal(
            place,
            Admission.DENIED,
            (
                f"{place.name} accepts no issuers yet; an operator has to name"
                " at least one",
            ),
            "accepted_issuers is empty",
        )
    declared = _declared_issuer(subject)
    if (
        declared is not None
        and not place.open_to_anyone_honored
        and declared not in place.accepted_issuers
    ):
        return _unbound_refusal(
            place,
            Admission.DENIED,
            (f"present a card from an issuer {place.name} accepts, not {declared}",),
            f"{declared} is not in accepted_issuers",
            issuer=declared,
        )
    return None


def _disclosable(
    bound: bool,
    stage: str | None,
    honor: IssuerHonor,
    row: TrustRow | None,
) -> tuple[str | None, str, int | None, str | None]:
    """The four policy members a result may carry, given who is asking.

    **A presenter learns the door's private opinion of a subject only by
    proving they hold a key that subject's card names.** `_unbound_refusal`
    makes that unconstructible for a refusal that reached no policy step,
    because the reads have not happened there. This is the other half, and it
    is honestly a filter rather than an impossibility: a card-only door reaches
    the policy without a proof, and its own floor is stated in `honor` and
    `trust`, so the values have to be read to decide. What must not follow is
    that they are *told* to the presenter.

    Ruling 9 rejected filtering as the fix for the anonymous refusal, and the
    reasons it gave were that the filter would leave the store reads on the
    anonymous path and leave a closure one edit away from putting the members
    back. Neither applies here: the reads are what the operator's own policy
    asked for, and there is exactly one construction site, which is this
    function. Saying that out loud is the condition on which the round-four
    review offered this route -- *"if it cannot, then Ruling 9's rule needs
    restating as 'unless the door is offline', said out loud"*.

    `claims_current_state` binds nothing. It is a property of the card, which
    is public and portable, so it must not unlock a row -- and `stage` is
    stripped with the other three for the same uniformity reason
    `_unbound_refusal` gives: one sentence, no exception a later reader has to
    remember.
    """
    if not bound:
        return None, "none", None, None
    return (
        stage,
        honor.honor,
        None if row is None else row.trust,
        None if row is None else row.rank,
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
    withdrawn: "WithdrawalIndex | None" = None,
    **verify_options: Any,
) -> AdmissionResult:
    """Decide whether a holder may enter, and say what is still missing.

    `subject` is a completed `CardVerification`, a raw card to verify here, or
    `None` for someone with no card at all. Evaluation is ordered and every
    step must pass: the presenter offers a proof at all, the card verifies, the
    proof binds to the card's `(issuer, ain)`, its issuer is honored, the door
    accepts that issuer, the card's stage clears the effective floor, the
    `(issuer, ain)` row clears the trust floor, and every required agreement is
    signed.

    `proof` is a `LoginResult` or a `ReceiptVerification` binding the presenter
    to the card's `(issuer, ain)` pair. It is REQUIRED unless the door sets
    `allow_card_only`, because a card is a public document served by lookup and
    a copy of one is evidence of nothing.

    **The proof gate is first, above verification and above every store read.**
    A refusal that reached no policy step carries no policy result, and the way
    that is guaranteed is that the policy inputs have not been read yet. It is
    also what stops an anonymous caller buying the thirteen-step procedure: the
    layer that may refuse before the specification's step order is the door's
    admission policy, which the specification does not order. `verify_card`'s
    own step order is untouched.

    **A door that sets `allow_card_only` opens that gate and keeps everything
    else.** The two free refusals -- this door names no accepted issuer, or the
    presented document names one it does not accept -- still run above
    verification; `trust` and `rank` are still withheld from a presenter who
    proved nothing; and `Door.admit` still writes no journal row for one.

    `withdrawn` is charter section 9.13's index. Omitting it does **not** omit
    the check: it defaults to the register under this trust store's own root,
    because that is where a verifier keeps its notices. A verifier whose
    notices live elsewhere passes its own index; one that holds none passes
    `login.no_withdrawal_notices` and has said so.
    """
    return _admission(
        subject,
        place,
        trust_store,
        proof=proof,
        signed_agreements=signed_agreements,
        membership=membership,
        now=now,
        issuer_keys=issuer_keys,
        withdrawn=withdrawn,
        **verify_options,
    )[0]


def _admission(
    subject: CardVerification | Mapping[str, Any] | bytes | str | None,
    place: PlaceRequirement,
    trust_store: TrustStore,
    *,
    proof: "LoginResult | ReceiptVerification | None" = None,
    signed_agreements: Sequence[str] = (),
    membership: Membership | None = None,
    now: str | None = None,
    issuer_keys: IssuerKeySet | IssuerResolver | None = None,
    withdrawn: "WithdrawalIndex | None" = None,
    membership_of: "Callable[[str, str], Membership | None] | None" = None,
    **verify_options: Any,
) -> tuple[AdmissionResult, bool]:
    """`check_admission`, plus whether the run reached the policy evaluation.

    The flag is what `Door.admit` journals on: a decision is written where a
    decision was made, and a refusal that reached no policy step is counted
    instead. It is a second return value rather than a member of
    `AdmissionResult` because it is the door's bookkeeping and not the holder's
    answer, and because a member would be one more thing a caller could render.

    `membership_of` is the door's own lookup, deferred so that the read happens
    below the proof gate and below the card's verdict rather than above them.
    """
    stamp = require_canonical_ts(now, "now") if now else now_ts()
    holds_notice = require_withdrawal_index(withdrawn, trust_store.layout.root)

    early = _refusal_before_verification(subject, place, proof, holds_notice)
    if early is not None:
        return early, False

    verification = verify_for(
        subject, trust_store, now=stamp, issuer_keys=issuer_keys, **verify_options
    )

    if verification.outcome in _NOT_A_VERDICT:
        failed = verification.failure
        return (
            _unbound_refusal(
                place,
                Admission.INVALID,
                ("ask your issuer for a card that verifies; this one does not",),
                failed.detail if failed else verification.outcome.value,
                issuer=verification.issuer,
                ain=verification.ain,
            ),
            False,
        )

    document = verification.document or {}
    payload = document.get("payload", {})
    issuer = require_issuer(verification.issuer or document.get("issuer"))
    subject_ain = require_canonical_ain(verification.ain or payload.get("ain"))
    # The effective stage (charter v1.7): never above what the card says, and
    # below it once its anchors have lapsed. A `CardVerification` built before
    # step 5 has none, and then the card's own word is all there is.
    stage = verification.stage or payload.get("stage")
    earned = verification.anchor_score

    if proof is not None:
        mismatch = proof_failure(proof, place, issuer, subject_ain)
        if mismatch is not None:
            return (
                _unbound_refusal(
                    place,
                    Admission.INVALID,
                    (NEEDS_PROOF,),
                    mismatch,
                    issuer=issuer,
                    ain=subject_ain,
                ),
                False,
            )

    # Section 9.13 again, on the pair the *verification* established. The gate
    # above is a cheap refusal working from an unverified read, so it answers
    # "could not tell" for a shape it cannot parse -- a completed
    # `CardVerification`, a document over the cap. This is the one that
    # decides, and it sits above every store read for the same reason the
    # proof gate does.
    if holds_notice(issuer, subject_ain):
        return (
            _unbound_refusal(
                place,
                Admission.DENIED,
                (WITHDRAWN_TODO,),
                f"this verifier holds a withdrawal notice for {subject_ain}"
                f" at {issuer}",
                issuer=issuer,
                ain=subject_ain,
            ),
            False,
        )

    if place.allow_card_only and not verification.claims_current_state:
        return (
            _unbound_refusal(
                place,
                Admission.DENIED,
                (NEEDS_CURRENT_STATE,),
                "this door admits on a card alone and could not establish that"
                " the card still describes current state",
                issuer=issuer,
                ain=subject_ain,
            ),
            False,
        )

    # Below this line the presenter has bound themselves to this subject, so
    # the door's private opinion of that subject may be read -- and only here.
    honor = trust_store.honor(issuer)
    row = trust_store.row(issuer, subject_ain)
    if membership is None and membership_of is not None:
        membership = membership_of(issuer, subject_ain)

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
            todo.extend(_stage_todo(stage, honor.min_stage, earned))
        if not stage_at_least(stage, floor.min_stage):
            todo.extend(
                step
                for step in _stage_todo(stage, floor.min_stage, earned)
                if step not in todo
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

    # A proof that did not bind was refused above, so reaching this line with a
    # proof at all means the presenter is bound to this subject.
    shown_stage, shown_honor, shown_trust, shown_rank = _disclosable(
        proof is not None, stage, honor, row
    )

    return (
        AdmissionResult(
            place_id=place.place_id,
            decision=decision,
            todo=tuple(todo),
            issuer=issuer,
            ain=subject_ain,
            stage=shown_stage,
            honor=shown_honor,
            trust=shown_trust,
            rank=shown_rank,
            detail=detail,
        ),
        True,
    )


class Door:
    """One place, its policy, and the memberships it has granted.

    `admit` records a member. `review` re-runs the local half of the policy --
    issuer honor and the trust row, which are the two things a downgrade moves
    -- and mutes a member who no longer clears it. Nothing here removes a
    member, a row or a history entry; that is the whole of "mute, not eject".
    """

    __slots__ = ("place", "trust", "layout", "withdrawn", "_refusals", "_unproved")

    def __init__(
        self,
        place: PlaceRequirement,
        trust_store: TrustStore,
        *,
        root: str | os.PathLike[str] | None = None,
        withdrawn: "WithdrawalIndex | None" = None,
    ) -> None:
        self.place = place
        self.trust = trust_store
        self.layout = StoreLayout.at(root) if root is not None else trust_store.layout
        # Charter section 9.13, resolved once at construction against *this*
        # door's root rather than the trust store's, because a door given an
        # explicit root keeps its memberships there and its notices with them.
        # It is an attribute and not an argument-per-call so that there is one
        # answer per door and no call that can be made without one.
        self.withdrawn = require_withdrawal_index(withdrawn, self.layout.root)
        self._refusals = 0
        self._unproved = 0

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

        The proof gate runs before `verify_for` and before the membership
        lookup. Measured before that change: 145.8 ms of verifier CPU per
        anonymous presentation, plus one membership read and two trust-store
        reads, buyable by anyone holding a copy of somebody's public card.
        """
        return self._decide(
            subject,
            proof=proof,
            now=now,
            issuer_keys=issuer_keys,
            signed_agreements=signed_agreements,
            membership=membership,
            **verify_options,
        )[0]

    def _decide(
        self,
        subject: CardVerification | Mapping[str, Any] | bytes | str | None,
        *,
        proof: "LoginResult | ReceiptVerification | None" = None,
        now: str | None = None,
        issuer_keys: IssuerKeySet | IssuerResolver | None = None,
        signed_agreements: Sequence[str] = (),
        membership: Membership | None = None,
        **verify_options: Any,
    ) -> tuple[AdmissionResult, bool]:
        """`check`, plus whether the run reached the policy evaluation.

        Every decision this door makes goes through here, so this is where a
        pre-policy refusal is counted -- `check` and `admit` alike, because an
        operator watching refusal traffic should not have to know which of the
        two a deployment calls.

        **The section 9.13 index is the door's, and there is no per-call
        argument for it.** A door has one answer to "do I hold a notice for
        this pair", fixed when it was built; a keyword here would be a way for
        one call to admit a pair the door's own register refuses, which is the
        bypass this repair exists to remove rather than relocate.
        """
        result, reached = _admission(
            subject,
            self.place,
            self.trust,
            proof=proof,
            signed_agreements=signed_agreements,
            membership=membership,
            now=now,
            issuer_keys=issuer_keys,
            withdrawn=self.withdrawn,
            membership_of=self.membership,
            **verify_options,
        )
        if not reached:
            self._refusals += 1
        elif proof is None:
            self._unproved += 1
        return result, reached

    @property
    def refusals(self) -> int:
        """How many presentations were refused before reaching any policy step.

        The rows an operator no longer gets are counted instead, or the traffic
        becomes invisible rather than bounded. This is process-local and is not
        persisted: it is a liveness signal, not an audit record, and an audit
        record an anonymous party can write to is not an audit record.
        """
        return self._refusals

    @property
    def unproved(self) -> int:
        """How many presentations reached the policy carrying no proof at all.

        Only an `allow_card_only` door has any: everywhere else a presentation
        with no proof is refused above the gate and counted by `refusals`. It
        is a second counter rather than a larger `refusals`, because some of
        these are admissions and calling an admission a refusal would be the
        kind of tidy name that costs an operator an hour.

        It exists so that the journal bound `admit` keeps does not buy itself a
        blind spot: the rows a card-only door no longer writes are counted
        here, and the admissions themselves are in the roster.
        """
        return self._unproved

    def admit(
        self,
        subject: CardVerification | Mapping[str, Any] | bytes | str | None,
        *,
        proof: "LoginResult | ReceiptVerification | None" = None,
        now: str | None = None,
        **options: Any,
    ) -> AdmissionResult:
        """Check, and on a **state change** record or restore the membership.

        **A repeat presentation of an unchanged member is a read.** T-03's
        repair moved the anonymous cost out of the journal and into here, where
        it was worse: `_store` stages, writes and `fsync`s under
        `exclusive_lock` on `(issuer, ain)` -- the same key `TrustStore.apply`,
        `open_row` and `Door.review` serialize on for that subject -- so an
        anonymous flood at an `allow_card_only` door did not merely cost disk,
        it contended the holder's own writes. Measured: 50 anonymous
        presentations, 50 durable writes, 50 lock acquisitions, and the only
        thing that differed between the records written was `changed_at`.

        A timestamp is not a state change. The two that are -- a new member, and
        an unmute -- are still written, durably, under the lock.

        **The read outside the lock decides nothing.** It is a hint that says
        *no write is needed*; when a write may be needed the record is read
        again inside the lock and the decision is made there, so two admissions
        racing on a member who does not exist yet still produce one record and
        one write rather than a lost update.

        **One clock per admission, resolved first and threaded down.** With
        `now` omitted this function read `now_ts()` for the record it writes
        while `_admission` read `now_ts()` again for the verdict, so a single
        `admit` call could stamp a membership and a journal row at an instant
        the verification never saw -- the two-clocks-disagreeing shape U-01
        found in `FileDenyList._sweep`, at the layer where it costs an audit
        trail rather than a replay. The instant is resolved once here and
        passed into `_decide`, which is the same repair one module over:
        a single source of time per operation, threaded rather than fetched.
        """
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        result, reached = self._decide(subject, proof=proof, now=stamp, **options)
        if result.ok and result.issuer and result.ain:
            seen = self.membership(result.issuer, result.ain)
            if seen is None or seen.muted:
                with self._membership_lock(result.issuer, result.ain):
                    existing = self.membership(result.issuer, result.ain)
                    if existing is None:
                        self._store(
                            Membership(
                                place_id=self.place.place_id,
                                issuer=result.issuer,
                                ain=result.ain,
                                joined_at=stamp,
                            )
                        )
                    elif existing.muted:
                        self._store(existing.unmute(at=stamp, reason="door met again"))
        if reached and proof is not None:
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

        Only the things a downgrade actually moves are consulted: the issuer's
        honor, the holder's trust row, and this verifier's section 9.13
        register. The card is not re-fetched, because an honor change
        propagates within one receipt lifetime with no revocation channel and
        no coordination, and that is by design.

        A withdrawal is asked here because this is the third site the condition
        arises at: a member already on the roster keeps full standing until
        something re-evaluates them, and a rule enforced at admission and not at
        review is a rule with a door beside it.
        """
        with self._membership_lock(issuer, ain):
            member = self.membership(issuer, ain)
            if member is None:
                return None
            stamp = require_canonical_ts(now, "now") if now else now_ts()
            honor = self.trust.honor(member.issuer)
            row = self.trust.row(member.issuer, member.ain)
            why = self._local_failure(member.issuer, honor, row, member.ain)
            if why is None:
                return member if not member.muted else self._store(
                    member.unmute(at=stamp, reason=reason or "policy met again")
                )
            if member.muted:
                return member
            return self._store(member.mute(reason or why, at=stamp))

    def _local_failure(
        self, issuer: str, honor: IssuerHonor, row: TrustRow | None, ain: str
    ) -> str | None:
        """Why this member no longer clears the local policy, or None.

        `ain` has no default. It is here for one reason -- the section 9.13
        question -- and a default of `""` would have made that question skip
        itself for any caller who forgot the argument, which is the shape of
        every finding this round closed.
        """
        if self.withdrawn(issuer, require_canonical_ain(ain)):
            return f"{ain} was withdrawn at {issuer}; this verifier holds the notice"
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
        and taking the lock here instead would leave the *deciding* read
        outside it. A new caller that does not hold it reintroduces the lost
        update.

        `admit` also reads the record once **outside** the lock. That read
        decides nothing: it can only conclude *no write is needed*, and every
        path that may write re-reads under the lock and decides there.
        """
        write_store_file(
            self.membership_path(member.issuer, member.ain), member.to_json()
        )
        return member

    def _journal(self, result: AdmissionResult, at: str) -> None:
        """Record one decision. **Only where a proof of possession was made.**

        `admit` used to write a row per presentation -- 302 bytes and one
        `fsync` for every refusal, unbounded, on a file nothing prunes, driven
        by anyone holding a copy of somebody's public card.

        Every row here now corresponds to a presentation that carried a proof
        of key possession, so the journal's growth is bounded by authenticated
        use. **That is why no rotation is ordered**: a bound is a stronger
        statement than a rotation, and a rotation on an unbounded writer only
        decides how much of the flood is kept.

        **The bound holds on both kinds of door, and it did not before.** It
        was written against `reached`, which the proof gate made equivalent to
        *proved* -- at every door except one. An `allow_card_only` door reaches
        the policy without a proof, so this sentence was false there and 20
        anonymous presentations wrote 20 `fsync`-ed rows on the store whose
        rotation was declined on the strength of it. The condition in `admit`
        is now the sentence itself rather than a proxy for it.

        A card-only admission is still recorded, in the place that is bounded
        by the roster rather than by the request rate: the membership record.
        Presentations counted and not written appear as `refusals` (refused
        above the gate) or `unproved` (reached the policy with no proof), so no
        traffic becomes invisible.

        **That sentence was true of the roster and false of the write rate**,
        which is what the verifier actually pays, and it was written here as
        though one bound implied the other -- 50 anonymous presentations, 50
        `fsync`-ed rewrites of one record, each under `exclusive_lock` on the
        subject's own key. `admit` now writes only on a state change, so the
        claim holds in both dimensions: one record per member, written when the
        member arrives or is unmuted, and not once per presentation.
        """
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
    "WITHDRAWN_TODO",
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
    "require_withdrawal_index",
    "verify_for",
]
