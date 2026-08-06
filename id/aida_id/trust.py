"""
The per-verifier trust store: issuer honor, local trust rows, provenance.

One rule shapes this whole module and it is the paper's central claim:
**identity is portable, reputation is earned locally and never travels.**

The attack it defeats is free to mount. Anyone can stand up an issuer -- a
key and a well-known document, or an onion address, and no permission exists to
grant. That issuer can enroll itself, self-grant `admiral`, and write whatever
trust events it likes into a ledger it owns and signs. Every signature checks
out; nothing is forged. If a verifier honored the imported score, the attacker
would walk in at the top of a ladder they never climbed. The attack cannot be
closed cryptographically, because nothing in it is a lie about identity. It is
closed structurally, here: a trust lookup is keyed on `(issuer, ain)` in the
verifier's own store, and this module contains no code path that reads a score,
a rank or any other reputation assertion out of a card, a receipt, a wallet or
a holder. `assert_no_reputation` refuses a card that even carries one.

Two consequences follow that are easy to get wrong. First, **default deny**: an
issuer absent from the store and an issuer recorded `"honor": "none"` are the
same thing, so an unknown issuer is honored for nothing until an operator says
otherwise. First contact is therefore a recorded *decision* -- `first_contact`
writes a record whichever way it goes -- and never a default. Second,
**provenance**: every trust event carries `granted_by`, either the canonical
AIN of the actor at this verifier or the reserved literal `"automatic"`. The
predecessor recorded `{event, old, new}` and nothing else, so who granted a
score was unreconstructable after the fact, while the neighbouring `actor`
field carried a Discord handle -- a deanonymization vector rather than an audit
trail. A channel handle is refused here.

Clamped updates are still events. An increment at 10 or a decrement at 0
changes no number and is exactly the event an operator later needs to find; the
predecessor returned early and left no trace.

Storage takes a configurable root and compiles in no absolute path.
"""
from __future__ import annotations

import os
from functools import partial
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from . import ain as ain_mod
from . import card as card_mod
from . import keys as keys_mod
from . import receipts as receipts_mod
from . import store as store_mod
from .card import HONORS, IssuerPolicy, require_issuer, require_stage
from .errors import AidaIdError, EncodingError, PolicyError
from .issuers import (
    KeyPin,
    append_store_line,
    read_store_file,
    read_store_lines,
    write_store_file,
)
from .receipts import MAX_TRUST, MIN_TRUST, RANKS, rank_for_trust, require_trust
from .store import StoreLayout, require_member, store_slug
from .timefmt import now_ts, require_canonical_ts

RANK_BANDS: tuple[tuple[int, int], ...] = tuple(
    (low, high) for low, high, _ in receipts_mod.RANK_BANDS
)
"""The four tiers as inclusive score bands, in rank order.

The ladder itself is defined once, in `receipts`, because that is where a
`trust` and a `rank` reach the wire and where the two are required to agree.
Two tables would be two ladders the moment one of them was edited."""

HONOR_ORDER: Mapping[str, int] = {"none": 0, "provisional": 1, "full": 2}

PROVISIONAL_CEILING = 2
"""A `provisional` issuer's holders are capped at the crew band, whatever they earn."""

AUTOMATIC = "automatic"
"""The reserved `granted_by` value for a verifier-generated event with no human actor."""

FIRST_LOGIN = "first_login"
"""Names the row's creation. There is no first-login bonus in v1."""

DEFAULT_MIN_STAGE = "verified"
DEFAULT_INITIAL_TRUST = 0

_DEFAULT_DENY = "an issuer absent from the store is honored none"
_NEVER_TRANSFERS = "trust is computed from events this verifier observed itself"
_PROVENANCE = "granted_by is a canonical AIN at this verifier, or the literal automatic"
_KEYED_ON_PAIR = "a trust row is keyed on (issuer, ain), never on a bare AIN"
_TIERS = "rank is a pure function of score over four tiers"
_BAND = "trust is an integer in [0, 10]"
_NO_DELETE = "a downgrade mutes; it MUST NOT delete rows, blocks or history"


# --------------------------------------------------------------------------
# ranks and scores
# --------------------------------------------------------------------------


def rank_for(score: int) -> str:
    """The tier a score falls in. Four tiers, no fifth value, ever."""
    return rank_for_trust(score)


def band_for(rank: str) -> tuple[int, int]:
    """The inclusive score band of a tier."""
    if not isinstance(rank, str) or rank not in RANKS:
        raise PolicyError(f"{rank!r} is not one of {list(RANKS)}", rule=_TIERS)
    return RANK_BANDS[RANKS.index(rank)]


def require_delta(value: object, member: str = "delta") -> int:
    """A signed integer step, refused the same way a score is.

    `require_trust`'s band is wrong for a step -- a penalty of -3 is not a
    score -- so the range is the width of the band in either direction, but the
    *type* guard is the same one and it is the load-bearing half. `apply` used
    to reach `int(row.trust + delta)`, and `int("-1")` and `int(-1.5)` both
    succeed, so a string or a float step moved a real trust row having gone
    past no guard at all.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{member} must be an integer, got {type(value).__name__}", rule=_BAND
        )
    if not -MAX_TRUST <= value <= MAX_TRUST:
        raise PolicyError(
            f"{member} is {value}, a step wider than the whole"
            f" [{MIN_TRUST}, {MAX_TRUST}] band",
            rule=_BAND,
        )
    return value


def require_honor(value: object, member: str = "honor") -> str:
    """One of `full`, `provisional`, `none`; anything else is a configuration error."""
    if not isinstance(value, str) or value not in HONORS:
        raise PolicyError(
            f"{member} is {value!r}, not one of {list(HONORS)}",
            rule="an issuer is honored full, provisional or none",
        )
    return value


def require_ain(value: object, member: str = "ain") -> str:
    """A canonical AIN, normalized from user input and then checked.

    This is the normalize-out side of the rule: a store key is not a signed
    value, so sloppy input is folded once here and everything downstream sees
    only the canonical string.
    """
    if isinstance(value, Mapping):
        raise PolicyError(
            f"{member} is a JSON object; a trust lookup takes an issuer and an AIN,"
            " never a card -- no score is ever read out of a card",
            rule=_NEVER_TRANSFERS,
        )
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} is a string, got {type(value).__name__}", rule=_KEYED_ON_PAIR
        )
    canonical = ain_mod.normalize(value)
    if not ain_mod.validate(canonical):
        raise EncodingError(
            f"{canonical} fails its check character", rule="the AIN check character"
        )
    return canonical


ACTOR_TAG_BYTES = 16
ACTOR_TAG_CHARACTERS = 22
"""A published `granted_by` actor tag: 22 base64url-nopad characters, 16 bytes.

Charter section 8.5 (v1.6). Stated here as well as in `ledger.py` because this
is where a local row becomes a published block, and a boundary that cannot
state the shape it is converting to cannot refuse a value that is not it."""

_PUBLISHED_ACTOR = (
    "a published granted_by is the reserved literal or a keyed 128-bit actor"
    " tag, never the AIN a local row records"
)


def require_actor_tag(value: object, member: str = "actor_tag") -> str:
    """The published form of an actor: `automatic`, or a keyed 128-bit tag.

    The shape only. Nothing in this package holds the per-issuer `actor_key`
    that computes a tag, so nothing here may imply that a tag it accepted was
    computed under anybody's key -- what is enforced is that a value the charter
    forbids cannot reach a published block. `ledger._actor` applies the same
    rule on the reading side; this is the writing side of one rule.
    """
    if not isinstance(value, str) or not value:
        raise PolicyError(
            f"{member} is REQUIRED to publish a human-actor trust event",
            rule=_PUBLISHED_ACTOR,
        )
    if value == AUTOMATIC:
        return value
    if len(value) != ACTOR_TAG_CHARACTERS:
        raise PolicyError(
            f"{member} is {value!r}: charter section 8.5 admits the reserved"
            f" {AUTOMATIC!r} or a keyed 128-bit actor tag of"
            f" {ACTOR_TAG_CHARACTERS} base64url-nopad characters, and never an"
            " AIN, a fingerprint or a channel handle",
            rule=_PUBLISHED_ACTOR,
        )
    try:
        keys_mod.b64u_decode(value, expect=ACTOR_TAG_BYTES)
    except AidaIdError as exc:
        raise PolicyError(
            f"{member} is {value!r}, which is not a canonical base64url-nopad"
            f" {ACTOR_TAG_BYTES}-byte actor tag: {exc.message}",
            rule=_PUBLISHED_ACTOR,
        ) from None
    return value


def require_granted_by(value: object, member: str = "granted_by") -> str:
    """Provenance: a canonical AIN at this verifier, or the literal `automatic`.

    A channel handle is refused. Channel internals never appear in a public
    record, and a moderator's Discord name in a world-readable block is a
    deanonymization vector rather than an audit trail.

    **This is the LOCAL rule and it is deliberately not the published one.** A
    verifier-local row names the actor, because the row is never exported and an
    operator asking who moved a score is entitled to a name. Charter section 8.5
    governs what may appear in a world-readable block, which is a different
    object with a different reader; `TrustEvent.detail` is the boundary between
    them and `require_actor_tag` is the rule on the far side. Applying the
    published rule here instead would put a tag nobody can resolve in the one
    store whose whole purpose is that its operator can.
    """
    if not isinstance(value, str) or not value:
        raise PolicyError(
            f"{member} is REQUIRED on every trust event", rule=_PROVENANCE
        )
    if value == AUTOMATIC:
        return value
    if ":" in value:
        raise PolicyError(
            f"{member} is {value!r}, which looks like a channel handle;"
            f" provenance is an AIN or the literal {AUTOMATIC!r}",
            rule=_PROVENANCE,
        )
    try:
        return require_ain(value, member)
    except AidaIdError as exc:
        raise PolicyError(f"{member}: {exc.message}", rule=_PROVENANCE) from None


def assert_no_reputation(document: Mapping[str, Any]) -> None:
    """Refuse a card that carries a trust score, a rank or any other assertion.

    Named for the rule rather than for the mechanism, so that the one place a
    reputation value could enter from outside is the one place that says no.
    """
    card_mod.check_no_forbidden_members(document)


# --------------------------------------------------------------------------
# rows and events
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class IssuerHonor:
    """A verifier's policy row for one issuer. The default is deny."""

    issuer: str
    honor: str = "none"
    min_stage: str = DEFAULT_MIN_STAGE
    initial_trust: int = DEFAULT_INITIAL_TRUST

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "honor", require_honor(self.honor))
        object.__setattr__(self, "min_stage", require_stage(self.min_stage, "min_stage"))
        object.__setattr__(
            self, "initial_trust", require_trust(self.initial_trust, "initial_trust")
        )

    @property
    def honored(self) -> bool:
        """True when this verifier will act on the issuer's cards at all."""
        return self.honor != "none"

    @property
    def ceiling(self) -> int:
        """The highest score a holder from this issuer may reach here.

        `provisional` is not a waiting room: it is a permanently usable state
        for an issuer a verifier wants to interoperate with and stake nothing
        on, so the crew cap is a property of the honor level, not a timer.
        """
        if self.honor == "full":
            return MAX_TRUST
        if self.honor == "provisional":
            return PROVISIONAL_CEILING
        return MIN_TRUST

    @property
    def deliberate_head_start(self) -> bool:
        """True if `initial_trust` seats a stranger above `crew`.

        A value above the crew band grants rank on the strength of nothing but
        which issuer minted the card, which is §8.4's laundering reintroduced
        as local policy. It is permitted, and it is recorded as an operator
        decision rather than inferred.
        """
        return self.initial_trust > PROVISIONAL_CEILING

    def as_policy(self) -> IssuerPolicy:
        """The row in the shape the card-verification procedure's step 13 reads."""
        return IssuerPolicy(
            honor=self.honor,
            min_stage=self.min_stage,
            initial_trust=self.initial_trust,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "honor": self.honor,
            "initial_trust": self.initial_trust,
            "issuer": self.issuer,
            "min_stage": self.min_stage,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "IssuerHonor":
        return cls(
            issuer=require_member(raw, "issuer", record="issuer honor"),
            honor=raw.get("honor", "none"),
            min_stage=raw.get("min_stage", DEFAULT_MIN_STAGE),
            initial_trust=raw.get("initial_trust", DEFAULT_INITIAL_TRUST),
        )


@dataclass(frozen=True)
class TrustRow:
    """One holder's locally earned standing at one verifier, for one issuer."""

    issuer: str
    ain: str
    trust: int = MIN_TRUST
    granted_by: str = AUTOMATIC
    updated_at: str = ""
    label: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "ain", require_ain(self.ain))
        object.__setattr__(self, "trust", require_trust(self.trust))
        object.__setattr__(self, "granted_by", require_granted_by(self.granted_by))
        object.__setattr__(
            self, "updated_at", require_canonical_ts(self.updated_at, "updated_at")
        )
        if not isinstance(self.label, str):
            raise EncodingError(
                "a label is a string", rule="a label is verifier-local state"
            )

    @property
    def rank(self) -> str:
        """Derived from the score, never stored, so the two cannot desynchronize."""
        return rank_for(self.trust)

    @property
    def key(self) -> tuple[str, str]:
        return (self.issuer, self.ain)

    def to_json(self) -> dict[str, Any]:
        return {
            "ain": self.ain,
            "granted_by": self.granted_by,
            "issuer": self.issuer,
            "label": self.label,
            "rank": self.rank,
            "trust": self.trust,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "TrustRow":
        member = partial(require_member, raw, record="trust row")
        return cls(
            issuer=member("issuer"),
            ain=member("ain"),
            trust=member("trust"),
            granted_by=member("granted_by"),
            updated_at=member("updated_at"),
            label=raw.get("label", ""),
        )


@dataclass(frozen=True)
class TrustEvent:
    """One change to a trust row, with the provenance that made it."""

    issuer: str
    ain: str
    event: str
    old: int
    new: int
    granted_by: str
    at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "ain", require_ain(self.ain))
        if not isinstance(self.event, str) or not self.event:
            raise PolicyError("a trust event is named", rule=_PROVENANCE)
        object.__setattr__(self, "old", require_trust(self.old, "old"))
        object.__setattr__(self, "new", require_trust(self.new, "new"))
        object.__setattr__(self, "granted_by", require_granted_by(self.granted_by))
        object.__setattr__(self, "at", require_canonical_ts(self.at, "at"))

    @property
    def clamped(self) -> bool:
        """True when the event changed no number and is recorded anyway."""
        return self.old == self.new

    def detail(self, *, actor_tag: str | None = None) -> dict[str, Any]:
        """The `trust_event` ledger block's `detail`, in its exact member set.

        **`granted_by` is not the same value here as it is on the row, and this
        method is the boundary where that becomes true.** A verifier-local row
        records the actor's canonical AIN, which is correct: the row is local,
        it is never exported, and an operator asking "who moved this score" is
        entitled to a name. A **published** block is a different object with a
        different reader, and charter section 8.5 (v1.6) admits only the
        reserved literal `"automatic"` or a keyed 128-bit actor tag there --
        never an AIN -- because sorting an issuer's chains by `granted_by`
        otherwise yields every decision a moderator ever made, permanently and
        publicly, about people who are not them.

        Until this method took `actor_tag`, it emitted the AIN and called the
        result "the ledger row's exact member set": `ledger.check_detail_members`
        refuses that block, so this package could **write an artifact its own
        verifier rejects** -- the class F-02 settled for `ledger.append` and
        S-06 settled for `card.mint`, at a third site, reached because
        `granted_by`'s refusal landed in `ledger.py` and this module is not in
        that file's cluster. It is refused here instead, at the boundary, so the
        failure is a typed error naming the charter rather than a `ChainError`
        surfacing from an append the caller has already committed to.

        `actor_tag` is the caller's, because **nothing in this package can
        compute one**: the tag is an HMAC under a per-issuer `actor_key`, and
        that key's lifecycle -- generation, its place in `StoreLayout`, and the
        rotation rule -- is deferred and recorded as a deferral in
        `docs/pim/v1-implementation-status.md`. This method therefore does not
        pretend to derive a tag, and it does not silently pass an AIN through:
        an event with a human actor and no tag has no conforming published form
        yet, and says so.
        """
        if self.granted_by == AUTOMATIC:
            published = AUTOMATIC
        elif actor_tag is None:
            raise PolicyError(
                f"granted_by is {self.granted_by!r}, an AIN, and charter section"
                " 8.5 admits only 'automatic' or a keyed 128-bit actor tag in a"
                " published trust_event; pass actor_tag= for this actor. The"
                " per-issuer actor_key that computes one is not implemented in"
                " this release and is recorded as a deferral, so a human-actor"
                " trust_event has no conforming published form yet",
                rule=_PUBLISHED_ACTOR,
            )
        else:
            published = require_actor_tag(actor_tag)
        return {
            "event": self.event,
            "granted_by": published,
            "new": self.new,
            "old": self.old,
        }

    def to_json(self) -> dict[str, Any]:
        return {
            "ain": self.ain,
            "at": self.at,
            "event": self.event,
            "granted_by": self.granted_by,
            "issuer": self.issuer,
            "new": self.new,
            "old": self.old,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "TrustEvent":
        member = partial(require_member, raw, record="trust event")
        return cls(
            issuer=member("issuer"),
            ain=member("ain"),
            event=member("event"),
            old=member("old"),
            new=member("new"),
            granted_by=member("granted_by"),
            at=member("at"),
        )


# --------------------------------------------------------------------------
# first contact
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Corroboration:
    """One already-honored verifier's answer to "which key_id did you pin?"."""

    peer: str
    key_id: str


@dataclass(frozen=True)
class FirstContact:
    """What a verifier knows the first time it meets an issuer.

    For an onion issuer this is not blind: the address *is* the key, so a
    correctly delivered address is a correctly delivered key. For an https
    issuer it is blind beyond TLS, and corroboration reduces the exposure
    without removing it.
    """

    issuer: str
    key_id: str
    at: str
    corroborations: tuple[Corroboration, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(
            self, "key_id", card_mod.require_fingerprint(self.key_id, "key_id")
        )
        object.__setattr__(self, "at", require_canonical_ts(self.at, "at"))
        # Same shape as `door._require_agreement_ids`: a bare string here is
        # `tuple("ab")`, two one-character "corroborations" whose `.key_id`
        # lookup raises an untyped `AttributeError` further down instead of a
        # refusal, and a corroboration count decides an adoption.
        reports = tuple(self.corroborations)
        for item in reports:
            if not isinstance(item, Corroboration):
                raise EncodingError(
                    "corroborations holds Corroboration records, got"
                    f" {type(item).__name__}",
                    rule=_DEFAULT_DENY,
                )
        object.__setattr__(self, "corroborations", reports)

    @property
    def self_certifying(self) -> bool:
        """True if the locator itself carries the key, so nothing was taken on faith."""
        return card_mod.is_onion_issuer(self.issuer)

    @property
    def agreeing(self) -> int:
        """How many corroborating verifiers report the key this contact presents."""
        return sum(1 for item in self.corroborations if item.key_id == self.key_id)

    @property
    def dissenting(self) -> tuple[str, ...]:
        """Peers reporting a different key. One is enough to stop an adoption."""
        return tuple(
            item.peer for item in self.corroborations if item.key_id != self.key_id
        )

    def pin(self) -> KeyPin:
        """The pin this contact would install."""
        return KeyPin(issuer=self.issuer, key_id=self.key_id, pinned_at=self.at)


@dataclass(frozen=True)
class FirstContactRecord:
    """The explicit record of a first-contact decision, taken either way.

    An unknown issuer is a decision, never a default, so a refusal is written
    down exactly as an adoption is: an operator reading this store later can
    tell "we looked and said no" from "nobody ever looked".
    """

    issuer: str
    key_id: str
    at: str
    honor: str
    decided_by: str
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(
            self, "key_id", card_mod.require_fingerprint(self.key_id, "key_id")
        )
        object.__setattr__(self, "at", require_canonical_ts(self.at, "at"))
        object.__setattr__(self, "honor", require_honor(self.honor))
        object.__setattr__(
            self, "decided_by", require_granted_by(self.decided_by, "decided_by")
        )

    @property
    def adopted(self) -> bool:
        return self.honor != "none"

    def to_json(self) -> dict[str, Any]:
        return {
            "at": self.at,
            "decided_by": self.decided_by,
            "honor": self.honor,
            "issuer": self.issuer,
            "key_id": self.key_id,
            "reason": self.reason,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "FirstContactRecord":
        member = partial(require_member, raw, record="first-contact record")
        return cls(
            issuer=member("issuer"),
            key_id=member("key_id"),
            at=member("at"),
            honor=member("honor"),
            decided_by=member("decided_by"),
            reason=raw.get("reason", ""),
        )


FirstContactPolicy = Callable[[FirstContact], "IssuerHonor | None"]
"""Decide what honor, if any, a newly met issuer gets. None means no honor."""


def deny_unknown_issuers(contact: FirstContact) -> IssuerHonor | None:
    """The default policy: meet the issuer, record it, honor it for nothing."""
    return None


def trust_on_first_use(
    honor: str = "provisional",
    *,
    min_stage: str = DEFAULT_MIN_STAGE,
    initial_trust: int = DEFAULT_INITIAL_TRUST,
    min_corroborations: int = 0,
    require_self_certifying: bool = False,
) -> FirstContactPolicy:
    """A TOFU policy an operator opts into, with optional corroboration.

    Corroboration is the Perspectives move: ask verifiers already honored which
    `key_id` they pinned and adopt only on agreement. It is a local procedure
    and not a protocol -- the peers are chosen by the operator, the answers are
    advisory, there is no consensus mechanism, and a verifier that skips it
    entirely is fully conforming. It makes the first observation harder to
    forge; it does not make it authoritative.
    """
    level = require_honor(honor)

    def policy(contact: FirstContact) -> IssuerHonor | None:
        if contact.dissenting:
            return None
        if require_self_certifying and not contact.self_certifying:
            return None
        if contact.agreeing < min_corroborations:
            return None
        return IssuerHonor(
            issuer=contact.issuer,
            honor=level,
            min_stage=min_stage,
            initial_trust=initial_trust,
        )

    return policy


# --------------------------------------------------------------------------
# the store
# --------------------------------------------------------------------------

TrustSink = Callable[[TrustEvent], None]
"""Somewhere a trust event goes besides the local journal, e.g. a ledger append."""


class TrustStore:
    """One verifier's own opinions: issuer honor, trust rows, and their history.

    Nothing here is exported, imported, mirrored or seeded from anywhere else.
    A row exists because this verifier watched a holder behave; that is the
    only way a row ever comes to exist, and it is why an `admiral` earned at
    another verifier buys precisely nothing at this one.
    """

    __slots__ = ("layout", "sink")

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        sink: TrustSink | None = None,
    ) -> None:
        self.layout = StoreLayout.at(root)
        self.sink = sink

    def __repr__(self) -> str:
        return f"TrustStore({os.fspath(self.root)!r})"

    # -- locations ---------------------------------------------------------

    @property
    def root(self) -> Path:
        return self.layout.root

    @property
    def base(self) -> Path:
        return self.layout.trust

    @property
    def honors_path(self) -> Path:
        return self.base / "issuers.json"

    @property
    def decisions_path(self) -> Path:
        return self.base / "decisions.jsonl"

    def row_path(self, issuer: str, ain: str) -> Path:
        return (
            self.base
            / "rows"
            / store_slug(require_issuer(issuer))
            / f"{require_ain(ain)}.json"
        )

    def events_path(self, issuer: str, ain: str) -> Path:
        return (
            self.base
            / "events"
            / store_slug(require_issuer(issuer))
            / f"{require_ain(ain)}.jsonl"
        )

    def first_contact_path(self, issuer: str) -> Path:
        return self.base / "first-contact" / f"{store_slug(require_issuer(issuer))}.json"

    # -- serialization of read-modify-write ---------------------------------

    def _row_lock(self, issuer: str, ain: str):
        """Serialize every writer of one `(issuer, ain)` row.

        A trust update is a read, an arithmetic step and a write, and the three
        are one operation or they are a lost update. Without this, two
        concurrent penalties both reach the journal and at most one reaches the
        row, so the audit trail and the score disagree -- which is worse than
        either of them being wrong, because it leaves an operator no way to
        tell which one to believe.
        """
        return store_mod.exclusive_lock(self.row_path(issuer, ain))

    def _issuer_lock(self, issuer: str):
        """The same, for the per-issuer records that are not keyed on a subject.

        This locks `first_contact_path`, which is the *wrong file* for an honor
        decision -- honors live in one shared file -- so it is not a substitute
        for `_honors_lock`.
        """
        return store_mod.exclusive_lock(self.first_contact_path(issuer))

    def _honors_lock(self):
        """Serialize every writer of the shared honors file.

        `honors.json` holds every issuer this verifier has an opinion about, so
        a read-modify-write of it collides between decisions about *different*
        issuers rather than only about one -- which makes it worse than the row
        case, not better. The security shape is an operator revoking a
        compromised issuer losing the revocation to any other concurrent
        decision: the issuer stays honored, the journal says it was revoked,
        and nothing raises.

        **Lock ordering.** Where both are held, `_issuer_lock` is taken first
        and `_honors_lock` second. They are different files, so they nest
        without deadlock as long as that order is never reversed.
        """
        return store_mod.exclusive_lock(self.honors_path)

    # -- issuer honor ------------------------------------------------------

    def honor(self, issuer: str) -> IssuerHonor:
        """This verifier's policy for an issuer. Absent means `none`.

        An absent key and an explicit `"honor": "none"` are identical, which is
        what makes the default deny rather than a gap in the configuration.
        """
        locator = require_issuer(issuer)
        stored = read_store_file(self.honors_path) or {}
        raw = stored.get(locator)
        if raw is None:
            return IssuerHonor(issuer=locator)
        return IssuerHonor.from_json({**raw, "issuer": locator})

    def honors(self) -> dict[str, IssuerHonor]:
        """Every issuer this verifier has an explicit opinion about."""
        stored = read_store_file(self.honors_path) or {}
        return {
            locator: IssuerHonor.from_json({**raw, "issuer": locator})
            for locator, raw in sorted(stored.items())
        }

    def policies(self) -> dict[str, IssuerPolicy]:
        """The honor map in the shape the card-verification procedure reads."""
        return {
            locator: honor.as_policy() for locator, honor in self.honors().items()
        }

    def set_honor(
        self,
        issuer: str,
        honor: str,
        *,
        decided_by: str,
        min_stage: str = DEFAULT_MIN_STAGE,
        initial_trust: int = DEFAULT_INITIAL_TRUST,
        reason: str = "",
        now: str | None = None,
    ) -> IssuerHonor:
        """Record an operator's decision about an issuer.

        Downgrading never deletes anything: rows, events and memberships all
        survive, because honor decisions are social judgements made on partial
        information and are routinely reversed, and the provenance needed to
        reverse one correctly is the thing a deletion destroys.

        The read, the mutation and the write happen inside one lock on the
        shared honors file, and the journal append is inside it too, so the
        state and the audit trail cannot come apart.
        """
        with self._honors_lock():
            return self._set_honor_locked(
                issuer,
                honor,
                decided_by=decided_by,
                min_stage=min_stage,
                initial_trust=initial_trust,
                reason=reason,
                now=now,
            )

    def _set_honor_locked(
        self,
        issuer: str,
        honor: str,
        *,
        decided_by: str,
        min_stage: str = DEFAULT_MIN_STAGE,
        initial_trust: int = DEFAULT_INITIAL_TRUST,
        reason: str = "",
        now: str | None = None,
    ) -> IssuerHonor:
        """The body of `set_honor`. **Lock-required:** callers hold `_honors_lock`.

        It exists as its own function only because `first_contact` has to make
        this decision while already inside the lock, and the file lock is not
        reentrant.
        """
        row = IssuerHonor(
            issuer=issuer,
            honor=honor,
            min_stage=min_stage,
            initial_trust=initial_trust,
        )
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        actor = require_granted_by(decided_by, "decided_by")
        stored = read_store_file(self.honors_path) or {}
        stored[row.issuer] = row.to_json()
        write_store_file(self.honors_path, stored)
        append_store_line(
            self.decisions_path,
            {
                "at": stamp,
                "decided_by": actor,
                "deliberate_head_start": row.deliberate_head_start,
                "honor": row.honor,
                "initial_trust": row.initial_trust,
                "issuer": row.issuer,
                "min_stage": row.min_stage,
                "reason": reason,
            },
        )
        return row

    def decisions(self) -> tuple[dict[str, Any], ...]:
        """The operator's honor decisions, oldest first."""
        return tuple(read_store_lines(self.decisions_path))

    # -- first contact -----------------------------------------------------

    def first_contact(
        self,
        contact: FirstContact,
        *,
        decided_by: str,
        policy: FirstContactPolicy | None = None,
        reason: str = "",
    ) -> FirstContactRecord:
        """Meet an issuer for the first time and write down what was decided.

        The record is written whichever way the policy goes. Re-contacting an
        issuer already recorded raises rather than silently re-pinning: a later
        presentation of a different key is an operator-visible alarm, and a
        silent re-pin defeats the mechanism entirely.
        """
        chooser = policy or deny_unknown_issuers
        with self._issuer_lock(contact.issuer):
            existing = self.first_contact_record(contact.issuer)
            if existing is not None:
                if existing.key_id != contact.key_id:
                    raise PolicyError(
                        f"{contact.issuer} was pinned at {existing.key_id} and now"
                        f" presents {contact.key_id}; this is an alarm, never a silent"
                        " re-pin",
                        rule="a verifier MUST raise an alarm on an unreachable key",
                    )
                return existing
            decided = chooser(contact)
            if decided is not None and decided.issuer != contact.issuer:
                raise PolicyError(
                    "a first-contact policy returned a decision about a different"
                    " issuer",
                    rule=_DEFAULT_DENY,
                )
            level = decided.honor if decided is not None else "none"
            record = FirstContactRecord(
                issuer=contact.issuer,
                key_id=contact.key_id,
                at=contact.at,
                honor=level,
                decided_by=decided_by,
                reason=reason
                or ("adopted at first contact" if decided else "not adopted"),
            )
            write_store_file(self.first_contact_path(contact.issuer), record.to_json())
            if decided is not None:
                # The adoption's honor write is a read-modify-write of the one
                # shared honors file and needs its own lock; taking it here,
                # nested inside `_issuer_lock`, keeps the ordering rule
                # `_honors_lock` states -- issuer lock first, honors lock
                # second, never the reverse. Calling the public `set_honor`
                # from inside a scope that does not serialize this file is what
                # ran the concurrent adoption path straight into R-05.
                with self._honors_lock():
                    self._set_honor_locked(
                        decided.issuer,
                        decided.honor,
                        decided_by=decided_by,
                        min_stage=decided.min_stage,
                        initial_trust=decided.initial_trust,
                        reason=record.reason,
                        now=contact.at,
                    )
        return record

    def first_contact_record(self, issuer: str) -> FirstContactRecord | None:
        """What this verifier decided the first time it met an issuer, if ever."""
        raw = read_store_file(self.first_contact_path(issuer))
        return None if raw is None else FirstContactRecord.from_json(raw)

    # -- trust rows --------------------------------------------------------

    def row(self, issuer: str, ain: str) -> TrustRow | None:
        """The `(issuer, ain)` row, or None when this verifier has never met them.

        There is no lookup by bare AIN, and there is no fallback that reads a
        score from anywhere else. None means stranger, and stranger is the
        answer a verifier is supposed to give about someone it has not watched.
        """
        raw = read_store_file(self.row_path(issuer, ain))
        return None if raw is None else TrustRow.from_json(raw)

    def trust(self, issuer: str, ain: str) -> int | None:
        """The row's score, or None when there is no row."""
        row = self.row(issuer, ain)
        return None if row is None else row.trust

    def rank(self, issuer: str, ain: str) -> str | None:
        """The row's tier, or None when there is no row."""
        row = self.row(issuer, ain)
        return None if row is None else row.rank

    def rows(self, issuer: str | None = None) -> tuple[TrustRow, ...]:
        """Every row, or every row for one issuer, sorted by `(issuer, ain)`."""
        directory = self.base / "rows"
        if not directory.exists():
            return ()
        wanted = None if issuer is None else store_slug(require_issuer(issuer))
        found: list[TrustRow] = []
        for folder in sorted(directory.iterdir()):
            if not folder.is_dir() or (wanted is not None and folder.name != wanted):
                continue
            for path in sorted(folder.glob("*.json")):
                raw = read_store_file(path)
                if raw is not None:
                    found.append(TrustRow.from_json(raw))
        return tuple(sorted(found, key=lambda item: item.key))

    def open_row(
        self,
        issuer: str,
        ain: str,
        *,
        granted_by: str = AUTOMATIC,
        event: str = FIRST_LOGIN,
        ceiling: int | None = None,
        now: str | None = None,
    ) -> tuple[TrustRow, TrustEvent]:
        """Create the first row for a subject, at this verifier's `initial_trust`.

        Enrollment creates no row: the verifier creates it on the first
        successful login here, and `first_login` names that creation rather
        than a grant. The predecessor's `+2` is not carried forward, so a
        freshly enrolled holder reads `trust 0, rank crew`.

        The existence check and the creation are one operation, so two
        concurrent first logins open one row and the loser is told so.
        """
        locator = require_issuer(issuer)
        subject = require_ain(ain)
        honor = self.honor(locator)
        if not honor.honored:
            raise PolicyError(
                f"{locator} is honored none; a row is not opened for an issuer this"
                " verifier will not act on",
                rule=_DEFAULT_DENY,
            )
        with self._row_lock(locator, subject):
            if self.row(locator, subject) is not None:
                raise PolicyError(
                    f"a row already exists for {subject} at {locator}",
                    rule="the first row is created once, at first login",
                )
            cap = (
                honor.ceiling
                if ceiling is None
                else min(honor.ceiling, require_trust(ceiling, "ceiling"))
            )
            score = min(honor.initial_trust, cap)
            stamp = require_canonical_ts(now, "now") if now else now_ts()
            row = TrustRow(
                issuer=locator,
                ain=subject,
                trust=score,
                granted_by=granted_by,
                updated_at=stamp,
            )
            record = TrustEvent(
                issuer=locator,
                ain=subject,
                event=event,
                old=MIN_TRUST,
                new=score,
                granted_by=granted_by,
                at=stamp,
            )
            self._commit(row, record)
        return row, record

    def apply(
        self,
        issuer: str,
        ain: str,
        *,
        event: str,
        granted_by: str,
        delta: int | None = None,
        to: int | None = None,
        now: str | None = None,
    ) -> tuple[TrustRow, TrustEvent]:
        """Move a row's score and record who moved it.

        The result is clamped to `[0, 10]` and to the issuer's honor ceiling. A
        clamped update is still written: an event that changes no number -- a
        violation at 0, a reward at 10 -- is exactly the one an operator later
        needs to find, and the predecessor returned early and left no trace of
        it anywhere.

        The read, the arithmetic and the write happen inside one lock on the
        row, so two concurrent penalties both land and the journal and the row
        cannot come apart.
        """
        locator = require_issuer(issuer)
        subject = require_ain(ain)
        if (delta is None) == (to is None):
            raise PolicyError(
                "an update names either a delta or a target score, not both and not"
                " neither",
                rule=_BAND,
            )
        # Both arguments go through a guard before either reaches the
        # arithmetic. `to` is a score, so it is `require_trust`; `delta` is a
        # step, so it is `require_delta`. Neither used to be checked at all --
        # a bare `int(...)` further down accepted `"9"` and `9.9` alike and
        # wrote the result to a real trust row, which is R-01's defect on a
        # path that moves a score rather than one that opens a door.
        step = None if delta is None else require_delta(delta, "delta")
        target = None if to is None else require_trust(to, "to")
        honor = self.honor(locator)
        if not honor.honored:
            raise PolicyError(
                f"{locator} is honored none; this verifier records no trust for it",
                rule=_DEFAULT_DENY,
            )
        with self._row_lock(locator, subject):
            row = self.row(locator, subject)
            if row is None:
                raise PolicyError(
                    f"no trust row exists for {subject} at {locator}; a row is created"
                    " at first login, never by a grant",
                    rule=_KEYED_ON_PAIR,
                )
            # A *step* that carries the row past an edge of the band is still
            # clamped and still recorded -- a violation at 0 and a reward at 10
            # are exactly the events an operator later needs to find. A
            # *target* was checked against the band above and needs no clamp,
            # only the honor ceiling.
            raw = row.trust + step if step is not None else target
            score = max(MIN_TRUST, min(MAX_TRUST, raw))
            score = min(score, honor.ceiling)
            stamp = require_canonical_ts(now, "now") if now else now_ts()
            updated = TrustRow(
                issuer=locator,
                ain=subject,
                trust=score,
                granted_by=granted_by,
                updated_at=stamp,
                label=row.label,
            )
            record = TrustEvent(
                issuer=locator,
                ain=subject,
                event=event,
                old=row.trust,
                new=score,
                granted_by=granted_by,
                at=stamp,
            )
            self._commit(updated, record)
        return updated, record

    def events(self, issuer: str, ain: str) -> tuple[TrustEvent, ...]:
        """Every recorded change to one row, oldest first, provenance included."""
        return tuple(
            TrustEvent.from_json(raw)
            for raw in read_store_lines(self.events_path(issuer, ain))
        )

    def set_label(
        self, issuer: str, ain: str, label: str, *, now: str | None = None
    ) -> TrustRow:
        """Set the verifier-local human-readable name for a holder.

        Labels are local because the card cannot carry one: a signed label
        would be an issuer's assertion about a person no verifier could
        contest. They are not unique, are never exported, and MUST be escaped
        wherever they are rendered.
        """
        with self._row_lock(issuer, ain):
            row = self.row(issuer, ain)
            if row is None:
                raise PolicyError(
                    "a label belongs to a row, and no row exists", rule=_KEYED_ON_PAIR
                )
            stamp = require_canonical_ts(now, "now") if now else now_ts()
            updated = TrustRow(
                issuer=row.issuer,
                ain=row.ain,
                trust=row.trust,
                granted_by=row.granted_by,
                updated_at=stamp,
                label=label,
            )
            write_store_file(self.row_path(row.issuer, row.ain), updated.to_json())
        return updated

    # -- internals ---------------------------------------------------------

    def _commit(self, row: TrustRow, event: TrustEvent) -> None:
        """Write the row and its event together. **Lock-required.**

        Every caller holds `_row_lock` for the same `(issuer, ain)`. The
        journal append and the row write are one operation, and a caller
        outside the lock puts them back on either side of a concurrent writer,
        which is how the score and the audit trail come to disagree.
        """
        append_store_line(self.events_path(row.issuer, row.ain), event.to_json())
        write_store_file(self.row_path(row.issuer, row.ain), row.to_json())
        if self.sink is not None:
            self.sink(event)


__all__ = [
    "MIN_TRUST",
    "MAX_TRUST",
    "RANKS",
    "RANK_BANDS",
    "HONORS",
    "HONOR_ORDER",
    "PROVISIONAL_CEILING",
    "AUTOMATIC",
    "FIRST_LOGIN",
    "DEFAULT_MIN_STAGE",
    "DEFAULT_INITIAL_TRUST",
    "Corroboration",
    "FirstContact",
    "FirstContactPolicy",
    "FirstContactRecord",
    "IssuerHonor",
    "TrustEvent",
    "TrustRow",
    "TrustSink",
    "TrustStore",
    "assert_no_reputation",
    "band_for",
    "deny_unknown_issuers",
    "rank_for",
    "require_ain",
    "require_delta",
    "require_granted_by",
    "require_honor",
    "require_trust",
    "trust_on_first_use",
]
