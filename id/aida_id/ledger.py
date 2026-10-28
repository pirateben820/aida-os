"""
The AIDA-ID v1 ledger: per-AIN hash chains, checkpoints and key history.

Three things separate this from the predecessor chain. **Blocks are signed.**
The v0 chain hashed its blocks and stopped there, so anyone with write access
could rewrite it from genesis and recompute every hash -- a chain that
constrained every party except the one it most needed to constrain. Here every
block carries the issuer's Ed25519 signature over the same bytes the hash
covers, selected by `issuer_key_id` rather than by trial, and checked against
that key's status and validity window.

**`detail` is closed and its holder signatures carry their own preimages.**
A block whose event row names a holder signature is invalid unless that
signature verifies over a preimage rebuilt *from the block alone* --
`reconstruct_preimages` is that rebuild, and it is deliberately a separate,
inspectable function rather than a branch inside the verifier, because the
claim "consent forgery is detected" is only true if a third party holding
nothing but the block can perform it. **There is no exempt row.** Charter v1.5
removes the one that existed: `guardian_policy.root_sig` used to withhold its
preimage on privacy grounds and now signs the seven-member *public* statement,
because the withheld signature was the one that fixed `threshold`. What the
guardian approvals on `rebind` establish is narrower and is stated where they
are checked -- they are counted, never verified, because v1 publishes no
guardian key.

**Appends fail closed.** v0 wrapped its appends in bare `except Exception:
pass`, so an AIN could exist with no genesis block and no error anywhere. Here
a block that cannot be durably written raises, the operation that requested it
fails, and a partial line is truncated back off the file rather than left to
break every later link.

Truncation is the property a hash chain alone cannot give: deleting the tail
leaves a shorter chain that verifies perfectly. Detection comes from
checkpoints and the pin -- `check_consistency` -- and only once a checkpoint
covering the truncated tip has been published and compared.

Storage takes a configurable root and compiles in no absolute path.
"""
from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from . import ain as ain_mod
from . import anchors as anchors_mod
from . import keys as keys_mod
from . import store as store_mod
from .errors import AidaIdError, EncodingError, MemberSetError, PolicyError
from .jcs import canonicalize
from .keys import SigningKey, fingerprint
from .store import (
    require_member,
    STORE_ROOT_ENV_VARS,
    StoreLayout,
    default_store_root,
    store_slug,
)
from .tags import (
    REGISTRY,
    TAG_AGREEMENT,
    TAG_BINDING,
    TAG_CANCEL,
    TAG_CHECKPOINT,
    TAG_DEVICE,
    TAG_DEVICE_REVOKE,
    TAG_GUARDIANS,
    TAG_KEYCHAIN,
    TAG_KEYCHAIN_CHECKPOINT,
    TAG_LEDGER,
    TAG_REBIND,
    TAG_WITHDRAWAL,
    Signer,
    check_members,
    row as tag_row,
    signing_bytes,
)
from .timefmt import (
    SKEW_SECONDS,
    duration_seconds,
    is_canonical_ts,
    now_ts,
    require_bounded,
    within_window,
)

ZERO_HASH = "0" * 64
"""Genesis `prev_hash`: 64 zero characters, and the structural genesis mark."""

HASH_LENGTH = 64
OPEN_ENDED = ""
"""`not_after: ""` means a key's validity window has no upper bound."""

KEY_STATUSES = frozenset({"active", "retired", "revoked"})
HONOURED_KEY_STATUSES = frozenset({"active", "retired"})

REBIND_DELAY_SECONDS: int = 72 * 3600
"""The recovery delay a request must outlive before it is *unresolved*.

Charter section 10: a recovery is open until `expires_at`, and the approval
window is followed by the delay. Only once `expires_at + 72 h + skew` has
passed is a still-open recovery evidence of anything, which is why
`unresolved_recoveries` takes a clock and refuses to guess one.
"""

_ADVISORY_AUTHORITY = "issuer"
_ROOT_AUTHORITY = "root"
"""The only authority that moves device state (charter v1.5 sections 1, 3.1, 9).

`_GUARDIAN_AUTHORITY` and the `_HOLDER_AUTHORITIES` set that held both are
deleted, not narrowed to one member: a set with one member reads as a place to
add a second, and adding a second is the thing the charter ruled out. The test
is `authority == _ROOT_AUTHORITY`, spelled out at its one site.
"""
_DEVICE_ROLES = frozenset({"device", "root_or_device"})

_CLOSED_VOCABULARY = "the event vocabulary is closed at thirteen events"
_ANCHOR_SCORE = (
    "an anchor block records the score and stage its chain computes after it"
)
_KEYCHAIN_VOCABULARY = "the key-history vocabulary is closed at three events"
_WHITELIST = "detail carries exactly the members its event's row lists"
_PREIMAGE_RULE = (
    "a block naming a holder signature carries that signature's complete preimage"
)
_NINE_MEMBERS = "a block has exactly nine members and no others"
_POSITION = "index MUST equal the block's actual position"
_LINK = "prev_hash MUST be the previous block's hash"
_MONOTONIC = "ts MUST be non-decreasing along the chain"
_GENESIS = "genesis is block 0 and only block 0"
_KEY_SELECTION = "key selection is by issuer_key_id, never by trial"
_WINDOW = "a block's ts MUST fall inside its signing key's validity window"
_REVOKED = "a revoked key verifies nothing, ever"
_NO_PARTIAL = "a failed chain MUST NOT enrich a decision"
_FAIL_CLOSED = "a ledger append that cannot be persisted fails the operation"
_PIN_ADVANCES = "pins only ever advance"
_REVOKED_DEVICE = "a revoked device key authorizes nothing"
_ADVISORY_ONLY = "an issuer-authority revocation is advisory and changes no state"
_SIGNER_ROW = "a named signature's role is one its registry row lists"
_POLICY_MONOTONIC = "policy_seq only ever increases"
_POLICY_IN_FORCE = (
    "a guardian quorum is measured against the policy the chain published"
)
_QUORUM = "k-of-n quorum"
_REBIND_MATURES = "a rebind's effective_at is its quorum_at plus the fixed delay"
_ONE_RECOVERY = "a recovery_id is opened once and resolved once"
_EXECUTES_THE_REQUEST = "a rebind executes the request the chain opened"
_VETO_STANDING = "a device attested after requested_at MUST NOT veto that recovery"
_PENDING_POLICY = "a policy publication may be vetoed only while it is pending"
_GFPR_PER_POLICY = (
    "a gfpr_key is fresh on every policy_seq and is never reused across policies"
)
_GUARDIAN_FPR = (
    "a guardian is named by the keyed GFPR, never by the unkeyed fingerprint"
)
_ACTOR_TAG = (
    "granted_by is the reserved literal or a keyed 128-bit actor tag, never an"
    " AIN, a fingerprint or a channel handle"
)


class ChainError(AidaIdError):
    """A chain, a block or a checkpoint was rejected. The whole chain fails."""

    def __init__(self, message: str, *, rule: str, index: int | None = None) -> None:
        where = f"block {index}: " if index is not None else ""
        super().__init__(f"{where}{message}", rule=rule)
        self.index = index


class LedgerWriteError(AidaIdError):
    """A block could not be durably persisted, so its operation MUST fail."""


# --------------------------------------------------------------------------
# the event vocabulary
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class EventRow:
    """One row of a chain's closed event vocabulary."""

    event: str
    required: tuple[str, ...]
    conditional: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    condition_member: str | None = None
    genesis_only: tuple[str, ...] = ()
    signs: tuple[str, ...] = ()
    exempt: tuple[str, ...] = ()
    enums: Mapping[str, frozenset[str]] = field(default_factory=dict)
    occurred_at: str | None = None
    note: str = ""

    def member_set(
        self, detail: Mapping[str, Any], *, genesis: bool = False
    ) -> frozenset[str]:
        """The exact member set this row demands of `detail`.

        For `device_revoked` the set depends on `authority`, which the row
        calls conditional -- and conditional never means at the issuer's
        discretion, so the branch is resolved here and then closed like any
        other row. `genesis_only` members are REQUIRED at index 0 and
        FORBIDDEN everywhere else, which is how `self_signed` becomes a
        declaration the structure can contradict.
        """
        members = set(self.required)
        if genesis:
            members.update(self.genesis_only)
        if self.condition_member is not None:
            value = detail.get(self.condition_member)
            if not isinstance(value, str) or value not in self.conditional:
                raise MemberSetError(
                    f"{self.event}.detail.{self.condition_member} is {value!r},"
                    f" not one of {sorted(self.conditional)}",
                    rule=_WHITELIST,
                )
            members.update(self.conditional[value])
        return frozenset(members)


_REVOKE_REASONS = frozenset(
    {"key_compromise_reported", "holder_request_unverified", "operational", "legal"}
)

_RECOVERY_METHODS = frozenset({"guardian_recovery"})
"""`rebind.detail.method`: charter section 10.4's controlled vocabulary.

*"`method` is a controlled vocabulary. v1 defines exactly one value,
`guardian_recovery`. No other value exists, and in particular no enrollment or
channel value is definable."* Section 10.6's disjoint-evidence argument leans
on it in terms -- *"`method` has no value a channel could ever write"* -- and
until this row carried an enum the member was typed `_text` and accepted every
string but the empty one. The proof that it bit is inside the package: `demo.py`
wrote `guardians`, `tests_v1/test_ledger.py` wrote `guardian_recovery`, and both
chains verified, so nothing in the tree could say which of the two was
conforming. Nothing is forged by a wrong value -- `pop_sig`, `binding_sig`, the
quorum count and the policy binding are all still checked -- but section 10.7's
detection story reads `method` as the record of *which* recovery path executed,
and a chain recording a path it did not take is a record the chain contradicts,
which is the class this verifier rejects everywhere else.
"""

_ACTOR_TAG_BYTES = 16
_ACTOR_TAG_CHARACTERS = 22
"""`granted_by`'s keyed actor tag: 22 base64url-nopad characters, 16 bytes."""

AUTOMATIC_ACTOR = "automatic"
"""The reserved `granted_by` value for an event with no human actor (section 8.5)."""

_LEDGER_ROWS: tuple[EventRow, ...] = (
    EventRow(
        event="binding",
        required=("issuer", "root_key", "generation", "bound_at", "binding_sig"),
        signs=("binding_sig",),
        occurred_at="bound_at",
        note="genesis; the holder's half of the dual-signed identity",
    ),
    EventRow(
        event="device_added",
        required=("issuer", "device_id", "sign_key", "dh_key", "added_at", "root_sig"),
        signs=("root_sig",),
        occurred_at="added_at",
        note="`issuer` and `added_at` are REQUIRED so the six-member attestation rebuilds",
    ),
    EventRow(
        event="device_revoked",
        required=("device_id", "revoked_at", "authority"),
        condition_member="authority",
        conditional={
            "root": ("revoke_stmt", "revoke_sig", "revoked_by"),
            "issuer": ("reason",),
        },
        signs=("revoke_sig",),
        enums={
            "authority": frozenset({"root", "issuer"}),
            "reason": _REVOKE_REASONS,
        },
        occurred_at="revoked_at",
        note=(
            "charter v1.5: two authorities. `root` retires; `issuer` is"
            " advisory and changes no state. `guardian_sigs` is not a member of"
            " either branch and survives only on `rebind`"
        ),
    ),
    EventRow(
        event="login",
        required=("audience", "device_id"),
        note=(
            "OPTIONAL to emit; charter v1.6 section 9.5: an issuer MUST NOT record"
            " `login` blocks on a chain it serves to unauthenticated readers"
        ),
    ),
    EventRow(
        event="trust_event",
        required=("event", "old", "new", "granted_by"),
        note="no-op events are still recorded, with old == new",
    ),
    EventRow(
        event="agreement_signed",
        required=("agreement", "root_sig"),
        signs=("root_sig",),
        note="`agreement` is the complete agreement object, so it is its own preimage",
    ),
    EventRow(
        event="guardian_policy",
        required=(
            "recovery_id",
            "issuer",
            "policy_hash",
            "policy_seq",
            "threshold",
            "n",
            "effective_at",
            "root_sig",
        ),
        signs=("root_sig",),
        note="charter v1.5: there is no preimage exception; root_sig MUST verify",
    ),
    EventRow(
        event="rebind_requested",
        required=(
            "recovery_id",
            "requested_at",
            "expires_at",
            "generation",
            "guardian_count",
        ),
        occurred_at="requested_at",
    ),
    EventRow(
        event="rebind_cancelled",
        required=(
            "recovery_id",
            "cancelled_at",
            "actor_class",
            "cancel_stmt",
            "cancel_sig",
            "actor_fpr",
        ),
        signs=("cancel_sig",),
        enums={"actor_class": frozenset({"device", "guardian"})},
        occurred_at="cancelled_at",
    ),
    EventRow(
        event="rebind",
        required=(
            "method",
            "recovery_id",
            "generation",
            "old_root_fpr",
            "new_root_key",
            "policy_hash",
            "threshold",
            "statement",
            "guardian_sigs",
            "pop_sig",
            "binding_sig",
            "bound_at",
            "requested_at",
            "quorum_at",
            "effective_at",
            "executed_at",
        ),
        signs=("guardian_sigs", "pop_sig", "binding_sig"),
        enums={"method": _RECOVERY_METHODS},
        occurred_at="executed_at",
        note="sixteen members; `bound_at` and `pop_sig` are published, never derived",
    ),
    EventRow(event="ain_recheck", required=("old_ain", "new_ain")),
    EventRow(
        event="anchor_added",
        required=("issuer", "root_key", "anchor", "score", "stage"),
        enums={"stage": frozenset({"verified", "real"})},
        note=(
            "charter v1.7: an anchor toward stage real; `anchor` is the complete"
            " anchor object, so it is its own preimage, and `score` and `stage`"
            " are recomputed from the chain and MUST agree"
        ),
    ),
    EventRow(
        event="anchor_revoked",
        required=(
            "kind",
            "attester",
            "evidence",
            "revoked_at",
            "reason",
            "score",
            "stage",
        ),
        enums={
            "kind": frozenset(anchors_mod.KINDS),
            "reason": anchors_mod.REVOKE_REASONS,
            "stage": frozenset({"verified", "real"}),
        },
        occurred_at="revoked_at",
        note=(
            "charter v1.7: an anchor stops counting, named by kind, attester and"
            " evidence; a drop from real to verified is this block's `stage`"
        ),
    ),
)

_KEYCHAIN_ROWS: tuple[EventRow, ...] = (
    EventRow(
        event="issuer_key_added",
        required=("key_id", "public_key", "alg", "not_before"),
        genesis_only=("self_signed",),
        enums={"alg": frozenset({"ed25519"})},
        note="`self_signed` is REQUIRED on genesis and FORBIDDEN on every later block",
    ),
    EventRow(event="issuer_key_retired", required=("key_id", "not_after")),
    EventRow(event="issuer_key_revoked", required=("key_id", "revoked_at", "reason")),
)

EVENTS: Mapping[str, EventRow] = {row.event: row for row in _LEDGER_ROWS}
KEYCHAIN_EVENTS: Mapping[str, EventRow] = {row.event: row for row in _KEYCHAIN_ROWS}


# --------------------------------------------------------------------------
# how a chain is served (charter v1.6, section 9.5)
# --------------------------------------------------------------------------

LOGIN_EVENT = "login"
"""The one event whose recording depends on how the chain is served."""

SERVING_PUBLIC = "public"
SERVING_AUTHENTICATED = "authenticated"
SERVING_MODES = frozenset({SERVING_PUBLIC, SERVING_AUTHENTICATED})
"""How a deployment serves its chains. Two values, closed, and neither is a default.

Charter v1.6 raised section 9.5's `login` rule from SHOULD NOT to **MUST NOT**:
*"An issuer MUST NOT record `login` blocks on a chain it serves to
unauthenticated readers."* A permanent, world-readable, per-person record of
where somebody logged in and from which device is not defensible, and the
receipt is already the node-local record.

The event survives -- section 9.5 says so in terms -- for chains that are not
publicly served, and the published example chain carries a `login` block at
index 3 and answers the rule with a **declaration**, `serving: "authenticated"`,
rather than with an exemption. This vocabulary is that declaration.
"""

_SERVING = (
    "charter section 9.5: an issuer MUST NOT record `login` blocks on a chain it"
    " serves to unauthenticated readers"
)


def require_serving(value: object, member: str = "serving") -> str:
    """One of the two declarations, refusing anything that reads as one.

    `True` is not `"authenticated"` and `"PUBLIC"` is not `"public"`: a
    configuration layer that round-trips a value as text or as a flag must not
    be able to declare a serving mode nobody wrote. Same standard as
    `PlaceRequirement.allow_card_only`, for the same reason.
    """
    if not isinstance(value, str) or isinstance(value, bool):
        raise PolicyError(
            f"{member} is one of {sorted(SERVING_MODES)}, got"
            f" {type(value).__name__}",
            rule=_SERVING,
        )
    if value not in SERVING_MODES:
        raise PolicyError(
            f"{member} is {value!r}, not one of {sorted(SERVING_MODES)}",
            rule=_SERVING,
        )
    return value


def refuse_public_login_blocks(blocks: Sequence[Mapping[str, Any]], serving: object) -> None:
    """Refuse a chain that carries a `login` block and is served publicly.

    `serving` is **positional and required**, so there is no way to ask this
    question and have the check quietly not run -- the class this round was
    told to sweep. An undeclared serving mode is not a permission: a deployment
    that has not said how it serves its chains cannot have said it does not
    serve them to unauthenticated readers, so `None` is refused exactly as
    `"public"` is.

    A publisher or a mirror that did not write the chain can call this before
    serving it; `LedgerStore` calls the same rule on the write path, one block
    at a time, so the two cannot disagree.
    """
    mode = require_serving(serving)
    if mode != SERVING_PUBLIC:
        return None
    for block in blocks:
        if not isinstance(block, Mapping):
            continue
        if block.get("event") == LOGIN_EVENT:
            raise PolicyError(
                f"block {block.get('index')}: a chain served to unauthenticated"
                " readers MUST NOT carry a login block",
                rule=_SERVING,
            )
    return None


@dataclass(frozen=True)
class ChainSpec:
    """Everything that distinguishes one chain type from the other."""

    name: str
    tag: str
    subject_member: str
    events: Mapping[str, EventRow]
    checkpoint_tag: str
    rule: str
    block_signer: Signer = Signer.ISSUER_KEY
    checkpoint_signer: Signer = Signer.ISSUER_KEY

    @property
    def members(self) -> tuple[str, ...]:
        """The block's nine members: the tag's signed region plus hash and sig."""
        return REGISTRY[self.tag].members + ("hash", "sig")

    @property
    def checkpoint_members(self) -> tuple[str, ...]:
        return REGISTRY[self.checkpoint_tag].members


LEDGER_CHAIN = ChainSpec(
    name="per-AIN ledger",
    tag=TAG_LEDGER,
    subject_member="ain",
    events=EVENTS,
    checkpoint_tag=TAG_CHECKPOINT,
    rule=_CLOSED_VOCABULARY,
    block_signer=Signer.ISSUER_KEY,
    checkpoint_signer=Signer.ISSUER_KEY,
)

KEYCHAIN = ChainSpec(
    name="issuer key history",
    tag=TAG_KEYCHAIN,
    subject_member="subject",
    events=KEYCHAIN_EVENTS,
    checkpoint_tag=TAG_KEYCHAIN_CHECKPOINT,
    rule=_KEYCHAIN_VOCABULARY,
    block_signer=Signer.PRIOR_ISSUER_KEY,
    checkpoint_signer=Signer.ISSUER_KEY,
)
"""`block_signer` is `PRIOR_ISSUER_KEY` for *every* keychain block, genesis
included. FIX-ORDERS-2's D-2 table says the genesis block "signs itself and
takes ISSUER_KEY", but `TAG_KEYCHAIN`'s registry row names one role and E-5
forbids editing it, so `check_signer(TAG_KEYCHAIN, ISSUER_KEY)` would raise on
the block the order describes. Genesis is its own prior key -- that is what
self-signing means here -- so the one role the row names is the true one, and
the contradiction is resolved in favour of the registry rather than by widening
a row."""


def event_row(event: object, spec: ChainSpec = LEDGER_CHAIN) -> EventRow:
    """Return the row for `event`, or refuse an event outside the vocabulary."""
    if not isinstance(event, str) or event not in spec.events:
        raise ChainError(
            f"{event!r} is not one of the {len(spec.events)}"
            f" {spec.name} events {sorted(spec.events)}",
            rule=spec.rule,
        )
    return spec.events[event]


# --------------------------------------------------------------------------
# member typing
# --------------------------------------------------------------------------


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ChainError(f"{where} must be a non-empty string", rule=_WHITELIST)
    return value


def _locator(value: object, where: str) -> str:
    """The minimum this module needs of an issuer locator: an origin-shaped string.

    Full locator grammar belongs to the card and federation layers; what a
    chain needs is that the byte string it compares is a byte string, carries
    no whitespace and no trailing separator, so that a comparison inside a
    signed preimage is meaningful.
    """
    text = _text(value, where)
    if text.strip() != text or any(char.isspace() for char in text):
        raise ChainError(f"{where} carries whitespace", rule=_WHITELIST)
    if text.endswith("/"):
        raise ChainError(f"{where} has a trailing '/'", rule=_WHITELIST)
    return text


def _ts(value: object, where: str) -> str:
    if not is_canonical_ts(value):
        raise ChainError(
            f"{where} is {value!r}, which is not an RFC 3339 UTC second-precision"
            " timestamp and MUST NOT be normalized into validity",
            rule="canonical-in, normalize-out",
        )
    return str(value)


def _ts_or_open(value: object, where: str) -> str:
    if value == OPEN_ENDED:
        return OPEN_ENDED
    return _ts(value, where)


def _ain_value(value: object, where: str) -> str:
    text = _text(value, where)
    try:
        canonical = ain_mod.normalize(text)
    except EncodingError as exc:
        raise ChainError(f"{where} is not an AIN: {exc.message}", rule=_WHITELIST) from exc
    if canonical != text or not ain_mod.validate(text):
        raise ChainError(
            f"{where} is {text!r}, which is not the canonical AIN and MUST NOT be"
            " normalized into validity",
            rule="canonical-in, normalize-out",
        )
    return text


def _ed25519(value: object, where: str) -> str:
    try:
        keys_mod.parse_ed25519(_text(value, where))
    except AidaIdError as exc:
        raise ChainError(f"{where}: {exc.message}", rule=_WHITELIST) from exc
    return str(value)


def _x25519(value: object, where: str) -> str:
    try:
        keys_mod.parse_x25519(_text(value, where))
    except AidaIdError as exc:
        raise ChainError(f"{where}: {exc.message}", rule=_WHITELIST) from exc
    return str(value)


def _signature(value: object, where: str) -> str:
    try:
        keys_mod.parse_signature(_text(value, where))
    except AidaIdError as exc:
        raise ChainError(f"{where}: {exc.message}", rule=_WHITELIST) from exc
    return str(value)


def _fingerprint(value: object, where: str) -> str:
    text = _text(value, where)
    try:
        canonical = keys_mod.normalize_fingerprint(text)
    except AidaIdError as exc:
        raise ChainError(f"{where}: {exc.message}", rule=_WHITELIST) from exc
    if canonical != text:
        raise ChainError(
            f"{where} is {text!r}, not the canonical fingerprint rendering",
            rule="canonical-in, normalize-out",
        )
    return text


def _integer(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ChainError(f"{where} must be an integer, got {value!r}", rule=_WHITELIST)
    return value


def _non_negative(value: object, where: str) -> int:
    number = _integer(value, where)
    if number < 0:
        raise ChainError(f"{where} must not be negative, got {number}", rule=_WHITELIST)
    return number


def _positive(value: object, where: str) -> int:
    number = _integer(value, where)
    if number < 1:
        raise ChainError(f"{where} must be at least 1, got {number}", rule=_WHITELIST)
    return number


def _hex64(value: object, where: str) -> str:
    text = _text(value, where)
    if len(text) != HASH_LENGTH or any(char not in "0123456789abcdef" for char in text):
        raise ChainError(
            f"{where} must be {HASH_LENGTH} lowercase hex characters", rule=_WHITELIST
        )
    return text


def _actor(value: object, where: str) -> str:
    """`granted_by`: the reserved literal, or a keyed 128-bit actor tag.

    Charter section 8.5 (v1.6). The member names a **third party** in a
    stranger's permanent, world-readable record, and the charter's own argument
    against putting a moderator's channel handle there applies verbatim to the
    moderator's AIN, which was what it put there instead: sorting an issuer's
    chains by `granted_by` yields every decision that moderator ever made,
    permanently, publicly, with timestamps. The conforming actor form is

        base64url-nopad( HMAC-SHA256(actor_key, ACTOR-label preimage)[:16] )

    -- 128 bits under a per-issuer secret held off-chain -- so what this
    function can check, and does, is the **shape**: 22 base64url-nopad
    characters decoding to exactly 16 bytes, or the reserved literal.

    **Only the refusal lands in this round, and that is disclosed rather than
    implied.** The `actor_key` lifecycle -- generating a >=256-bit per-issuer
    secret, giving it a place in `StoreLayout`, and specifying rotation
    (section 9.13: an issuer that rotates it anyway MUST treat pre- and
    post-rotation tags as distinct actors) -- is deferred, and is recorded as a
    deferral in `docs/pim/v1-implementation-status.md`. Nothing here computes an
    actor tag, so nothing here may claim a tag it accepts was computed under
    anybody's key: what is refused is a value the charter forbids, which is the
    half that protects the third party who is not the subject of the record.
    """
    text = _text(value, where)
    if text == AUTOMATIC_ACTOR:
        return text
    if len(text) != _ACTOR_TAG_CHARACTERS:
        raise ChainError(
            f"{where} is {text!r}: charter section 8.5 admits the reserved"
            f" {AUTOMATIC_ACTOR!r} or a keyed 128-bit actor tag of"
            f" {_ACTOR_TAG_CHARACTERS} base64url-nopad characters, and never an"
            " AIN, a fingerprint or a channel handle",
            rule=_ACTOR_TAG,
        )
    try:
        keys_mod.b64u_decode(text, expect=_ACTOR_TAG_BYTES)
    except AidaIdError as exc:
        raise ChainError(
            f"{where} is {text!r}, which is not a canonical base64url-nopad"
            f" {_ACTOR_TAG_BYTES}-byte actor tag: {exc.message}",
            rule=_ACTOR_TAG,
        ) from exc
    return text


def _boolean(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise ChainError(f"{where} must be a boolean, got {value!r}", rule=_WHITELIST)
    return value


_MEMBER_RULES: Mapping[str, Callable[[object, str], Any]] = {
    "ain": _ain_value,
    "old_ain": _ain_value,
    "new_ain": _ain_value,
    "issuer": _locator,
    "subject": _locator,
    "audience": _locator,
    "root_key": _ed25519,
    "sign_key": _ed25519,
    "new_root_key": _ed25519,
    "public_key": _ed25519,
    "dh_key": _x25519,
    "binding_sig": _signature,
    "root_sig": _signature,
    "revoke_sig": _signature,
    "cancel_sig": _signature,
    "pop_sig": _signature,
    "sig": _signature,
    "device_id": _fingerprint,
    "target_device_id": _fingerprint,
    "revoked_by": _fingerprint,
    "actor_fpr": _fingerprint,
    "old_root_fpr": _fingerprint,
    "key_id": _fingerprint,
    "issuer_key_id": _fingerprint,
    "fpr": _fingerprint,
    "generation": _positive,
    "policy_seq": _positive,
    "threshold": _positive,
    "n": _positive,
    "guardian_count": _positive,
    "index": _non_negative,
    "old": _non_negative,
    "new": _non_negative,
    "policy_hash": _hex64,
    "doc_sha256": _hex64,
    "prev_hash": _hex64,
    "hash": _hex64,
    "tip_hash": _hex64,
    "bound_at": _ts,
    "added_at": _ts,
    "revoked_at": _ts,
    "effective_at": _ts,
    "requested_at": _ts,
    "expires_at": _ts,
    "cancelled_at": _ts,
    "quorum_at": _ts,
    "executed_at": _ts,
    "signed_at": _ts,
    "not_before": _ts,
    "proved_at": _ts,
    "withdrawn_at": _ts,
    "ts": _ts,
    "not_after": _ts_or_open,
    "self_signed": _boolean,
    "nonce": _text,
    "recovery_id": _text,
    "agreement_id": _text,
    "granted_by": _actor,
    "method": _text,
    "alg": _text,
    "authority": _text,
    "actor_class": _text,
    "reason": _text,
    "event": _text,
    "kind": _text,
    "attester": _text,
    "evidence": _text,
    "stage": _text,
    "score": _non_negative,
}
"""Per-member canonical form, keyed by name and applied wherever it appears.

The closed *values* of `reason`, `authority`, `actor_class` and `alg` are row
business, not member business: `reason` is a closed set on `device_revoked`
and free text on `issuer_key_revoked`, so only the row can say which. The
same applies to `event`, which is a free label inside a `trust_event` detail
and a closed vocabulary at the top of a block.
"""


def _check_member(name: str, value: object, where: str) -> None:
    rule = _MEMBER_RULES.get(name)
    if rule is not None:
        rule(value, where)


def _check_nested(tag: str, obj: object, where: str) -> Mapping[str, Any]:
    """A nested signed object: closed against its registry row, then typed."""
    if not isinstance(obj, dict):
        raise ChainError(f"{where} must be a JSON object", rule=_WHITELIST)
    try:
        check_members(tag, obj)
    except MemberSetError as exc:
        raise ChainError(f"{where}: {exc.message}", rule=exc.rule) from exc
    for name, value in obj.items():
        _check_member(name, value, f"{where}.{name}")
    return obj


def _check_guardian_sigs(value: object, where: str) -> tuple[dict[str, str], ...]:
    if not isinstance(value, list) or not value:
        raise ChainError(f"{where} must be a non-empty array", rule=_WHITELIST)
    seen: set[str] = set()
    entries: list[dict[str, str]] = []
    for position, entry in enumerate(value):
        at = f"{where}[{position}]"
        if not isinstance(entry, dict) or set(entry) != {"fpr", "sig"}:
            raise ChainError(
                f"{at} must be exactly {{fpr, sig}} -- guardians are named by"
                " root-key fingerprint and nothing else",
                rule=_WHITELIST,
            )
        _fingerprint(entry["fpr"], f"{at}.fpr")
        _signature(entry["sig"], f"{at}.sig")
        if entry["fpr"] in seen:
            raise ChainError(f"{at}.fpr is a duplicate approval", rule=_WHITELIST)
        seen.add(entry["fpr"])
        entries.append(entry)
    return tuple(entries)


# --------------------------------------------------------------------------
# detail: the closed whitelist and the row's own coherence
# --------------------------------------------------------------------------


def check_detail_members(
    block: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN
) -> EventRow:
    """Enforce the row's closed `detail` member set, member typing and coherence.

    This is the whitelist half of `detail_conforms`. Over-disclosure is a
    conformance failure any reader can detect, which is the whole point of
    closing the set rather than documenting a convention.

    **A block that is not a mapping is refused as a block, not as a `TypeError`.**
    This is a public export -- an auditor or a mirror calls it on material it
    just parsed off the wire -- and `block.get(...)` on a string raised a bare
    `AttributeError`, which is not an `AidaIdError` and therefore walked
    straight through every `except AidaIdError` a caller wrote, turning a
    refusal into a crash. Same class as Ruling 15(a), one argument earlier: the
    entry point owes a decided answer for every input, including the input that
    is not a block at all.
    """
    if not isinstance(block, Mapping):
        raise ChainError(
            f"a block is a JSON object, got {type(block).__name__}",
            rule=_WHITELIST,
        )
    row = event_row(block.get("event"), spec)
    detail = block.get("detail")
    if not isinstance(detail, dict):
        raise ChainError(
            f"{row.event}.detail must be a JSON object", rule=_WHITELIST,
            index=_index_of(block),
        )
    try:
        expected = row.member_set(detail, genesis=block.get("prev_hash") == ZERO_HASH)
    except MemberSetError as exc:
        # Found by A-4's sweep. `member_set` is the one rejection inside
        # `check_detail_members` that left as a `MemberSetError` while every
        # other rejection on this path -- including the `row.enums` loop twenty
        # lines below, which refuses exactly the same kind of thing -- is a
        # `ChainError` carrying the block's index. A caller that catches
        # `ChainError` around `verify_chain` therefore saw the closed-set
        # refusals it knew about and not the one that decides which member set
        # a conditional row demands. `_check_nested` already does this
        # conversion for a nested signed object; this is its sibling.
        raise ChainError(
            exc.message, rule=exc.rule, index=_index_of(block)
        ) from exc
    present = frozenset(detail)
    if present != expected:
        missing = sorted(expected - present)
        extra = sorted(present - expected)
        raise ChainError(
            f"{row.event}.detail is not its row"
            f" (missing: {missing or 'none'}; unregistered: {extra or 'none'})",
            rule=_WHITELIST,
            index=_index_of(block),
        )
    for name, value in detail.items():
        _check_member(name, value, f"{row.event}.detail.{name}")
    for name, allowed in row.enums.items():
        if name in detail and detail[name] not in allowed:
            raise ChainError(
                f"{row.event}.detail.{name} is {detail[name]!r},"
                f" not one of {sorted(allowed)}",
                rule=_WHITELIST,
                index=_index_of(block),
            )
    checker = _ROW_CHECKS.get(row.event)
    if checker is not None:
        checker(block, detail)
    return row


def _index_of(block: Mapping[str, Any]) -> int | None:
    value = block.get("index")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _subject_of(block: Mapping[str, Any], spec: ChainSpec) -> str:
    value = block.get(spec.subject_member)
    if not isinstance(value, str):
        raise ChainError(
            f"the block has no {spec.subject_member}", rule=_NINE_MEMBERS,
            index=_index_of(block),
        )
    return value


def _same(left: object, right: object, what: str, index: int | None = None) -> None:
    if left != right:
        raise ChainError(
            f"{what}: {left!r} != {right!r}", rule=_PREIMAGE_RULE, index=index
        )


def _check_binding(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    if detail["generation"] != 1:
        raise ChainError(
            "a binding block is generation 1; only recovery increments it",
            rule=_GENESIS,
            index=_index_of(block),
        )


def _check_device_added(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    computed = fingerprint(detail["sign_key"])
    _same(
        detail["device_id"],
        computed,
        "device_id is the fingerprint of sign_key and MUST be recomputed",
        _index_of(block),
    )


def _check_device_revoked(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    index = _index_of(block)
    if "revoke_stmt" in detail:
        statement = _check_nested(
            TAG_DEVICE_REVOKE, detail["revoke_stmt"], "device_revoked.detail.revoke_stmt"
        )
        _same(
            statement["ain"],
            _subject_of(block, LEDGER_CHAIN),
            "revoke_stmt.ain is the chain's AIN",
            index,
        )
        _same(
            statement["target_device_id"],
            detail["device_id"],
            "revoke_stmt.target_device_id is the revoked device",
            index,
        )
    if detail.get("revoked_by") == detail["device_id"]:
        raise ChainError(
            "the revoking key MUST be the root key or an unrevoked device other"
            " than the target",
            rule="a device cannot authorize its own removal",
            index=index,
        )
    # The *unrevoked* half of that sentence needs chain state and lives where
    # the state is: `HolderKeys.resolve` refuses a device key already retired at
    # this index, and `_state_device_revoked` refuses a `revoked_by` that names
    # neither the live root key nor an unrevoked device the chain introduced.
    #
    # There is no `guardian_sigs` branch here. Charter v1.5 removes the member
    # from both of this row's conditional branches, so `check_detail_members`
    # rejects a block carrying it as unregistered before this function runs, and
    # a check for a member that cannot be present is dead enforcement -- written,
    # never read, and wrong the day someone re-enables the path.


def _check_agreement_signed(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    agreement = _check_nested(
        TAG_AGREEMENT, detail["agreement"], "agreement_signed.detail.agreement"
    )
    _same(
        agreement["ain"],
        _subject_of(block, LEDGER_CHAIN),
        "agreement.ain is the chain's AIN",
        _index_of(block),
    )


def _check_guardian_policy(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    if detail["threshold"] > detail["n"]:
        raise ChainError(
            f"threshold {detail['threshold']} exceeds n {detail['n']}",
            rule="a k-of-n policy has k <= n",
            index=_index_of(block),
        )


def _check_rebind_requested(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    if duration_seconds(detail["requested_at"], detail["expires_at"]) <= 0:
        raise ChainError(
            "expires_at MUST follow requested_at",
            rule="expires_at bounds the approval window",
            index=_index_of(block),
        )


def _check_rebind_cancelled(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    index = _index_of(block)
    statement = _check_nested(
        TAG_CANCEL, detail["cancel_stmt"], "rebind_cancelled.detail.cancel_stmt"
    )
    _same(statement["ain"], _subject_of(block, LEDGER_CHAIN), "cancel_stmt.ain", index)
    _same(
        statement["recovery_id"],
        detail["recovery_id"],
        "cancel_stmt.recovery_id",
        index,
    )
    _same(
        statement["cancelled_at"],
        detail["cancelled_at"],
        "cancel_stmt.cancelled_at",
        index,
    )


def _check_rebind(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    """The block's internal coherence, which is not the same as its authority.

    The `len(approvals) < detail["threshold"]` count below is a
    **self-consistency check on a malformed block**, not the quorum check. Both
    sides of it were written by the same party into the same block, so it
    proves nothing about authority (Ruling 4); it is kept because it is a cheap
    rejection that needs no chain state and therefore fires at construction
    time, where the writer sees it. The quorum check that matters compares the
    approvals against the `guardian_policy` the chain published, and it lives
    in `_state_rebind`, where the state is.

    Both counts **count**; neither verifies. `_check_guardian_sigs` establishes
    that the entries are structurally well-formed and distinct, and that is the
    whole of what it establishes -- v1 publishes no guardian public key, so
    nothing here or anywhere else in this package can say the entries came from
    the committed set (charter section 10, P6d part 4).

    **`effective_at == quorum_at + REBIND_DELAY_SECONDS` is checked here, and
    it is the one piece of section 10.5.2's delay a third party can check.**
    The relation is between two members of *this* block, so it needs no chain
    state, no clock and therefore **no skew**: a tolerance belongs to a
    comparison against a reader's clock, and this is a comparison of a signed
    block against itself. Without it `quorum_at` had no reader beyond its type,
    and a chain could declare that quorum was reached and that the rebind
    matured at the same instant -- a chain recording a procedure it did not
    follow, which is the class this verifier already rejects for
    `device_added`, `device_revoked`, `rebind_cancelled`, `login`, `method`
    and `policy_hash`. Section 10.5.3's device-veto window is measured in this
    delay and section 10.7's detection story reads these two members as the
    record of when quorum was reached.

    It rejects no conforming artifact: `VECTORS.md` V15's rebind carries its
    `quorum_at` and `effective_at` exactly 259 200 s apart, and
    `test_ledger.py` pins that through the harness rather than restating it.

    **The reason it was not landed a round earlier is worth keeping.** This
    docstring recorded the finding correctly and then declined it on a cost
    estimate -- *three writers across two packages* -- which was never
    executed: `demo.py` and `tests_v1/test_end_to_end.py` both already wrote
    the full delay, and the only writer that did not was one helper in one test
    file. A census is a measurement and this one was a guess, in the file that
    carries this project's own ruling that a census wrong by one is worse than
    none. **A note in the module is a control only when the thing it records
    gets landed or scheduled; otherwise it is a note with better lighting.**
    """
    index = _index_of(block)
    statement = _check_nested(TAG_REBIND, detail["statement"], "rebind.detail.statement")
    _same(statement["ain"], _subject_of(block, LEDGER_CHAIN), "statement.ain", index)
    _same(statement["new_root_key"], detail["new_root_key"], "statement.new_root_key", index)
    _same(statement["generation"], detail["generation"], "statement.generation", index)
    _same(statement["recovery_id"], detail["recovery_id"], "statement.recovery_id", index)
    _same(statement["requested_at"], detail["requested_at"], "statement.requested_at", index)
    approvals = _check_guardian_sigs(detail["guardian_sigs"], "rebind.detail.guardian_sigs")
    if len(approvals) < detail["threshold"]:
        raise ChainError(
            f"{len(approvals)} guardian approvals for a threshold of {detail['threshold']}",
            rule="k-of-n quorum",
            index=index,
        )
    if detail["generation"] < 2:
        raise ChainError(
            "a rebind produces generation 2 or higher", rule=_GENESIS, index=index
        )
    matured = duration_seconds(detail["quorum_at"], detail["effective_at"])
    if matured != REBIND_DELAY_SECONDS:
        raise ChainError(
            f"effective_at is {int(matured)}s after quorum_at; charter section"
            f" 10.5.2 fixes it at {REBIND_DELAY_SECONDS}s, with no tolerance --"
            " both members are in the same signed block, so there is no clock to"
            " be skewed against",
            rule=_REBIND_MATURES,
            index=index,
        )


def _check_ain_recheck(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    if ain_mod.body_of(detail["old_ain"]) != ain_mod.body_of(detail["new_ain"]):
        raise ChainError(
            "an ain_recheck recomputes the check character; the 60-bit body is preserved",
            rule="v0 to v1 migration is recomputation, not reissue",
            index=_index_of(block),
        )


def _check_anchor_added(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    try:
        anchors_mod.require_anchor(detail["anchor"], "anchor_added.detail.anchor")
    except AidaIdError as exc:
        raise ChainError(exc.message, rule=exc.rule, index=_index_of(block)) from exc


def _check_anchor_revoked(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    where = "anchor_revoked.detail"
    try:
        kind = anchors_mod.require_kind(detail["kind"], f"{where}.kind")
        if anchors_mod.RULES[kind].attester_form == "ain":
            _ain_value(detail["attester"], f"{where}.attester")
        else:
            _locator(detail["attester"], f"{where}.attester")
        anchors_mod.require_evidence(kind, detail["evidence"], f"{where}.evidence")
    except AidaIdError as exc:
        raise ChainError(exc.message, rule=exc.rule, index=_index_of(block)) from exc


_ROW_CHECKS: Mapping[str, Callable[[Mapping[str, Any], Mapping[str, Any]], None]] = {
    "anchor_added": _check_anchor_added,
    "anchor_revoked": _check_anchor_revoked,
    "binding": _check_binding,
    "device_added": _check_device_added,
    "device_revoked": _check_device_revoked,
    "agreement_signed": _check_agreement_signed,
    "guardian_policy": _check_guardian_policy,
    "rebind_requested": _check_rebind_requested,
    "rebind_cancelled": _check_rebind_cancelled,
    "rebind": _check_rebind,
    "ain_recheck": _check_ain_recheck,
}


# --------------------------------------------------------------------------
# holder signatures: the preimage rebuilt from the block alone
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class NamedSignature:
    """A holder signature a block names, with its preimage rebuilt from the block.

    `public_key` is set when the block itself carries the verifying key, so
    the check is self-contained; `key_id` is set when the key must be resolved
    from the chain (the root key, a device signing key) or, for guardians,
    cannot be resolved from published material at all.

    `signers` is the key role or roles this call site expects, drawn from
    `tags.Signer`. It is a tuple because two rows are genuinely ambiguous at
    build time -- `device_revoked.revoke_sig` may be the root key or a device
    key -- and it is checked against the tag's registry row before anything is
    verified, so a row and a call site can never silently drift apart again.
    """

    member: str
    tag: str
    obj: Mapping[str, Any]
    signature: str
    role: str
    public_key: str | None = None
    key_id: str | None = None
    signers: tuple[Signer, ...] = ()

    @property
    def preimage(self) -> bytes:
        """`UTF8(tag) || 0x00 || JCS(obj)` -- the bytes the signature covers."""
        return signing_bytes(self.tag, self.obj)


def reconstruct_preimages(
    block: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN
) -> tuple[NamedSignature, ...]:
    """Rebuild every holder-signature preimage this block names, from the block.

    Nothing outside `block` is consulted -- no fetch URL, no card, no
    out-of-band issuer string -- because the property being asserted is that a
    third party holding only the block can perform the check.

    **There is no exception, and this docstring used to say there was one.**
    It read: *`guardian_policy` returns nothing: its `root_sig` is the single
    declared exception, whose preimage is the guardian policy itself and is
    deliberately withheld.* Charter v1.5 removed that exception, `detail`
    gained a REQUIRED `issuer` so the seven-member public statement is
    reconstructible from the block alone, and `_guardian_policy_preimages` has
    been in `_PREIMAGE_BUILDERS` ever since -- so every word of the sentence
    was false about the function it documents. It survived the A-5 sweep
    because that sweep grepped for the phrasings the order named
    (`not settled`, `is a reading`, `v1.4`, `PENDING-FIXES`) and this site
    spells the same superseded ruling differently. A comment that describes a
    specification question the charter has since answered is exactly how an
    implementation keeps enforcing a superseded rule with a clean conscience,
    and the class does not end at the phrasings an order happened to list.

    **The row's checks run before any builder, and this function refuses a
    block the row forbids (Ruling 15(a)).** It used to return `()` for one --
    handed a `device_revoked` carrying `authority: "guardians"` and a
    `guardian_sigs` array, the block charter v1.5 deleted, it answered *nothing
    to verify* rather than *this is not a block*. In-tree that was masked,
    because `detail_conforms` calls `check_detail_members` first; out of tree it
    was not, and this is a **public export** documented as the primitive by
    which a third party holding only the block performs the check. A
    precondition that has to be established by a caller outside this package is
    not a precondition, it is a hazard, so the checks are performed here.

    **The empty tuple now has exactly one meaning: this block's row names no
    holder signature.** That is the advisory (`issuer`) branch of
    `device_revoked`, `login`, `trust_event`, `rebind_requested` and
    `ain_recheck` -- and it is a different answer from *this is not a block*,
    which raises.
    """
    row = check_detail_members(block, spec)
    detail = block["detail"]
    if not row.signs:
        return ()
    subject = _subject_of(block, spec)
    builder = _PREIMAGE_BUILDERS.get(row.event)
    return builder(subject, detail) if builder is not None else ()


def _binding_preimages(ain: str, detail: Mapping[str, Any]) -> tuple[NamedSignature, ...]:
    statement = {
        "ain": ain,
        "issuer": detail["issuer"],
        "root_key": detail["root_key"],
        "generation": detail["generation"],
        "bound_at": detail["bound_at"],
    }
    return (
        NamedSignature(
            member="binding_sig",
            tag=TAG_BINDING,
            obj=statement,
            signature=detail["binding_sig"],
            role="root",
            public_key=detail["root_key"],
            signers=(Signer.ROOT_KEY,),
        ),
    )


def _device_added_preimages(
    ain: str, detail: Mapping[str, Any]
) -> tuple[NamedSignature, ...]:
    attestation = {
        "ain": ain,
        "issuer": detail["issuer"],
        "id": detail["device_id"],
        "sign_key": detail["sign_key"],
        "dh_key": detail["dh_key"],
        "added_at": detail["added_at"],
    }
    return (
        NamedSignature(
            member="root_sig",
            tag=TAG_DEVICE,
            obj=attestation,
            signature=detail["root_sig"],
            role="root",
            signers=(Signer.ROOT_KEY,),
        ),
    )


def _device_revoked_preimages(
    ain: str, detail: Mapping[str, Any]
) -> tuple[NamedSignature, ...]:
    """The one signature this event can name, or none at all.

    Charter v1.5 removes the `guardians` authority from `device_revoked`, so
    the guardian fan-out this function used to return is gone with it: there is
    no `device_revoked` preimage attributed to a guardian role, and
    `.device_revoke`'s registry row no longer lists one either. The advisory
    (`issuer`) branch names no signature and returns `()`.
    """
    if "revoke_stmt" not in detail or "revoke_sig" not in detail:
        return ()
    return (
        NamedSignature(
            member="revoke_sig",
            tag=TAG_DEVICE_REVOKE,
            obj=detail["revoke_stmt"],
            signature=detail["revoke_sig"],
            role="root_or_device",
            key_id=detail["revoked_by"],
            signers=(Signer.ROOT_KEY, Signer.DEVICE_KEY),
        ),
    )


def _agreement_preimages(ain: str, detail: Mapping[str, Any]) -> tuple[NamedSignature, ...]:
    return (
        NamedSignature(
            member="root_sig",
            tag=TAG_AGREEMENT,
            obj=detail["agreement"],
            signature=detail["root_sig"],
            role="root",
            signers=(Signer.ROOT_KEY,),
        ),
    )


def _cancel_preimages(ain: str, detail: Mapping[str, Any]) -> tuple[NamedSignature, ...]:
    by_device = detail["actor_class"] == "device"
    return (
        NamedSignature(
            member="cancel_sig",
            tag=TAG_CANCEL,
            obj=detail["cancel_stmt"],
            signature=detail["cancel_sig"],
            role="device" if by_device else "guardian",
            key_id=detail["actor_fpr"],
            signers=(Signer.DEVICE_KEY,) if by_device else (Signer.GUARDIAN_ROOT_KEY,),
        ),
    )


def _rebind_preimages(ain: str, detail: Mapping[str, Any]) -> tuple[NamedSignature, ...]:
    statement = detail["statement"]
    new_binding = {
        "ain": ain,
        "issuer": statement["issuer"],
        "root_key": detail["new_root_key"],
        "generation": detail["generation"],
        "bound_at": detail["bound_at"],
    }
    named = [
        NamedSignature(
            member="pop_sig",
            tag=TAG_REBIND,
            obj=statement,
            signature=detail["pop_sig"],
            role="new_root",
            public_key=detail["new_root_key"],
            signers=(Signer.NEW_ROOT_KEY,),
        ),
        NamedSignature(
            member="binding_sig",
            tag=TAG_BINDING,
            obj=new_binding,
            signature=detail["binding_sig"],
            role="new_root",
            public_key=detail["new_root_key"],
            signers=(Signer.ROOT_KEY,),
        ),
    ]
    named.extend(
        NamedSignature(
            member=f"guardian_sigs[{position}]",
            tag=TAG_REBIND,
            obj=statement,
            signature=entry["sig"],
            role="guardian",
            key_id=entry["fpr"],
            signers=(Signer.GUARDIAN_ROOT_KEY,),
        )
        for position, entry in enumerate(detail["guardian_sigs"])
    )
    return tuple(named)


def _guardian_policy_preimages(
    ain: str, detail: Mapping[str, Any]
) -> tuple[NamedSignature, ...]:
    """The seven-member public statement `root_sig` signs (charter v1.5).

    This used to return nothing. `guardian_policy.root_sig` was the single
    declared preimage exception -- its preimage was the guardian membership
    object, which is deliberately withheld -- so a third party could check
    `policy_hash` was well-formed hex and nothing else. That exception was the
    load-bearing member of a forgery: the withheld signature is the one that
    fixes `threshold`, so an issuer could publish `policy_seq: 1, threshold: 1,
    n: 1` under a signature no reader can check and then exercise the authority
    that policy grants.

    Charter v1.5 splits the signed object and removes the exception. The tag
    now signs `{ain, issuer, policy_seq, threshold, n, effective_at,
    policy_hash}` -- `ain` from the block, everything else from `detail`, which
    is why `issuer` became a REQUIRED member of the row -- and it still
    prefixes the *commitment preimage* of the withheld membership object, whose
    digest is `policy_hash`. The two are told apart by member set, and no
    signature over the membership object exists in v1.

    `policy_hash` discloses nothing about who is in the set, so the privacy the
    old exception was defending is intact and the forgery it enabled is not.

    What this does **not** close is the quorum on `rebind`: guardian public
    keys are published nowhere, so a verifier can establish that a genuine,
    holder-signed policy is in force and can count the approvals against its
    threshold, and can verify none of them. See `_state_rebind`.
    """
    return (
        NamedSignature(
            member="root_sig",
            tag=TAG_GUARDIANS,
            obj={
                "ain": ain,
                "issuer": detail["issuer"],
                "policy_seq": detail["policy_seq"],
                "threshold": detail["threshold"],
                "n": detail["n"],
                "effective_at": detail["effective_at"],
                "policy_hash": detail["policy_hash"],
            },
            signature=detail["root_sig"],
            role="root",
            signers=(Signer.ROOT_KEY,),
        ),
    )


_PREIMAGE_BUILDERS: Mapping[
    str, Callable[[str, Mapping[str, Any]], tuple[NamedSignature, ...]]
] = {
    "binding": _binding_preimages,
    "guardian_policy": _guardian_policy_preimages,
    "device_added": _device_added_preimages,
    "device_revoked": _device_revoked_preimages,
    "agreement_signed": _agreement_preimages,
    "rebind_cancelled": _cancel_preimages,
    "rebind": _rebind_preimages,
}


@dataclass
class HolderKeys:
    """The holder-side keys a block's named signatures verify under.

    `root_key` is the AIN's live root key; `by_fingerprint` holds every key
    the chain has introduced, which is what lets `revoked_by` and `actor_fpr`
    resolve without leaving the chain. Guardian root keys are never published
    -- `rebind.detail` carries fingerprints only -- so a guardian signature
    whose key does not resolve is reported as unverified rather than accepted
    or rejected, unless `require_guardian_keys` says a caller has them.

    `revoked_at_index` is the other half of "an *unrevoked* device key". The
    map accumulates as the chain advances, and because `verify_chain` runs
    `detail_conforms` for block *i* before `_advance_state` for block *i*, the
    state a signature is checked against is the state through block *i-1* --
    which is exactly "unrevoked at that index".

    **Two fingerprint indexes, because charter v1.6 §4.11 has two
    constructions.** A guardian is named by `GFPR(gfpr_key, K)` and everything
    else by the unkeyed `FPR(K)`; `by_fingerprint` is the unkeyed index and
    `by_guardian_fingerprint` the keyed one, and `resolve` picks by role. They
    are separate maps rather than one map with two writers because a single
    index would let a guardian entry be found by an unkeyed lookup, which is
    the dictionary attack v1.6 exists to close.

    **A missing `gfpr_key` is not a downgrade to the unkeyed construction.**
    Where no key is supplied the keyed index is empty, a guardian fingerprint
    resolves to nothing, and the signature lands in `ChainVerdict.unverified`
    exactly as it did before -- which is the same answer v1 has always given
    for a quorum whose keys are published nowhere. Falling back to `FPR` would
    make every guardian on every chain resolvable from a published root key
    again, so it is refused by name here.
    """

    root_key: str | None = None
    by_fingerprint: dict[str, str] = field(default_factory=dict)
    require_guardian_keys: bool = False
    revoked_at_index: dict[str, int] = field(default_factory=dict)
    gfpr_key: bytes | None = None
    by_guardian_fingerprint: dict[str, str] = field(default_factory=dict)

    def learn(self, public_key: str) -> str:
        """Record a key under its **unkeyed** fingerprint (charter §4.11).

        This is the construction for `issuer_key_id`, `device_id`,
        `revoked_by`, `old_root_fpr` and a device-class `actor_fpr` -- every
        member naming a key the reader can already obtain, or a device of the
        chain's own subject. It is unchanged and stays unchanged.
        """
        fpr = fingerprint(public_key)
        self.by_fingerprint[fpr] = public_key
        return fpr

    def learn_guardian(self, public_key: str, gfpr_key: bytes | None = None) -> str:
        """Record a guardian's root key under `GFPR(k, K)` and return it.

        `k` is `gfpr_key` if given, else this object's -- the `gfpr_key` of the
        guardian policy in force at the block being checked, a member of the
        withheld membership object and therefore already committed by
        `policy_hash`. There is no unkeyed form and no default key: a guardian
        fingerprint computed without one is the dictionary attack arriving by
        the other door, so the absence is a refusal here rather than a
        fallback.
        """
        key = gfpr_key if gfpr_key is not None else self.gfpr_key
        if key is None:
            raise ChainError(
                "a guardian fingerprint has no unkeyed form; supply the"
                " in-force policy's gfpr_key",
                rule=_GUARDIAN_FPR,
            )
        gfpr = keys_mod.guardian_fingerprint(key, public_key)
        self.by_guardian_fingerprint[gfpr] = public_key
        return gfpr

    def retire(self, fingerprint_value: str, index: int) -> None:
        """Record that a device key stopped authorizing anything at `index`.

        Only a holder-authorized revocation calls this. An issuer-authority
        revocation is advisory (Ruling 1) and retires nothing.
        """
        self.revoked_at_index.setdefault(fingerprint_value, index)

    def reinstate(self, fingerprint_value: str) -> None:
        """Undo a retirement, for a device the holder re-attests on the chain."""
        self.revoked_at_index.pop(fingerprint_value, None)

    def resolve(self, named: NamedSignature) -> str | None:
        if named.role in _DEVICE_ROLES and named.key_id is not None:
            at = self.revoked_at_index.get(named.key_id)
            if at is not None:
                raise ChainError(
                    f"names device key {named.key_id}, revoked at index {at};"
                    f" {_REVOKED_DEVICE}",
                    rule=_REVOKED_DEVICE,
                )
        if named.public_key is not None:
            return named.public_key
        if named.role == "root":
            return self.root_key
        if named.key_id is None:
            return None
        if named.role == "guardian":
            # Charter §3.2: exactly two members are named by the KEYED
            # construction, and both arrive here with role "guardian" --
            # `rebind.detail.guardian_sigs[].fpr` and a guardian-class
            # `rebind_cancelled.detail.actor_fpr`. The unkeyed index is not
            # consulted as a fallback; see the class docstring.
            return self.by_guardian_fingerprint.get(named.key_id)
        return self.by_fingerprint.get(named.key_id)


def _check_signer_roles(row: EventRow, named: NamedSignature, index: int | None) -> None:
    """A call site may only claim roles its tag's registry row already names.

    The `signers` column was written eighteen times and read nowhere, which is
    how `device_revoked`'s guardian path came to mint signatures under a role
    the row did not list. Reading the column here makes that drift a test
    failure rather than a silent widening.
    """
    if not named.signers:
        raise ChainError(
            f"{row.event}.detail.{named.member} names no signer role",
            rule=_SIGNER_ROW,
            index=index,
        )
    registered = set(tag_row(named.tag).signers)
    claimed = set(named.signers)
    if not claimed <= registered:
        outside = sorted(signer.name for signer in claimed - registered)
        raise ChainError(
            f"{row.event}.detail.{named.member} claims {outside}, which"
            f" {named.tag}'s registry row does not list",
            rule=_SIGNER_ROW,
            index=index,
        )


def _attributed_role(
    named: NamedSignature, public_key: str, resolver: "HolderKeys"
) -> Signer:
    """Which of `named.signers` the key that actually resolved is playing.

    `_check_signer_roles` has already established that every role the call site
    claims is one the tag's registry row names, which is the stronger check.
    This picks the single role `keys.verify` is told, so the argument names the
    key that is really being used rather than the first entry of a tuple.

    One row is genuinely ambiguous: `device_revoked.revoke_sig` may be the root
    key or a device key, and §9.5 lets either sign. The resolved public key
    decides, and it is decided here rather than at the call site so that adding
    a second ambiguous row cannot quietly pick the wrong half.
    """
    if len(named.signers) == 1:
        return named.signers[0]
    if resolver.root_key is not None and public_key == resolver.root_key:
        return Signer.ROOT_KEY
    if Signer.DEVICE_KEY in named.signers:
        return Signer.DEVICE_KEY
    return named.signers[0]


def detail_conforms(
    block: Mapping[str, Any],
    *,
    keys: HolderKeys | None = None,
    spec: ChainSpec = LEDGER_CHAIN,
) -> tuple[str, ...]:
    """Enforce the whitelist, then verify every holder signature the row names.

    Returns the members it could not verify -- only ever guardian approvals,
    whose keys v1 does not publish. Everything else either verifies or raises:
    a block whose named holder signature does not verify over the preimage
    rebuilt from `detail` is an invalid chain, not a block to skip past.
    """
    row = check_detail_members(block, spec)
    index = _index_of(block)
    resolver = keys if keys is not None else HolderKeys()
    unverified: list[str] = []
    for named in reconstruct_preimages(block, spec):
        _check_signer_roles(row, named, index)
        try:
            public_key = resolver.resolve(named)
        except ChainError as exc:
            raise ChainError(
                f"{row.event}.detail.{named.member} {exc.message}",
                rule=exc.rule,
                index=index,
            ) from None
        if public_key is None:
            if named.role == "guardian" and not resolver.require_guardian_keys:
                unverified.append(named.member)
                continue
            raise ChainError(
                f"{row.event}.detail.{named.member} names a key"
                f" ({named.key_id or named.role}) that does not resolve",
                rule=_PREIMAGE_RULE,
                index=index,
            )
        try:
            ok = keys_mod.verify(
                public_key,
                named.signature,
                named.tag,
                named.obj,
                signer=_attributed_role(named, public_key, resolver),
            )
        except AidaIdError as exc:
            raise ChainError(
                f"{row.event}.detail.{named.member}: {exc.message}",
                rule=_PREIMAGE_RULE,
                index=index,
            ) from exc
        if not ok:
            raise ChainError(
                f"{row.event}.detail.{named.member} does not verify over the"
                f" {named.tag} preimage rebuilt from this block",
                rule=_PREIMAGE_RULE,
                index=index,
            )
    return tuple(unverified)


# --------------------------------------------------------------------------
# blocks
# --------------------------------------------------------------------------


def block_body(block: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN) -> dict[str, Any]:
    """The signed and hashed region: the block minus `hash` and `sig`."""
    return {name: block[name] for name in REGISTRY[spec.tag].members if name in block}


def block_preimage(block: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN) -> bytes:
    """`UTF8(tag) || 0x00 || JCS(block minus hash, sig)` -- hashed and signed alike."""
    return signing_bytes(spec.tag, block_body(block, spec))


def block_hash(block: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN) -> str:
    """Lowercase hex SHA-256 of the block's preimage."""
    return hashlib.sha256(block_preimage(block, spec)).hexdigest()


def make_block(
    *,
    index: int,
    subject: str,
    issuer_key_id: str,
    event: str,
    detail: Mapping[str, Any],
    ts: str,
    prev_hash: str,
    spec: ChainSpec = LEDGER_CHAIN,
) -> dict[str, Any]:
    """Build an unsealed block body, refusing anything the row would reject."""
    body = {
        "index": index,
        spec.subject_member: subject,
        "issuer_key_id": issuer_key_id,
        "event": event,
        "detail": dict(detail),
        "ts": ts,
        "prev_hash": prev_hash,
    }
    _check_block_shape(body, spec, sealed=False)
    check_detail_members(body, spec)
    return body


def seal_block(
    body: Mapping[str, Any], key: SigningKey, spec: ChainSpec = LEDGER_CHAIN
) -> dict[str, Any]:
    """Sign and hash a block body, returning the complete nine-member block."""
    if not isinstance(key, SigningKey):
        raise ChainError(
            f"a block is signed by an Ed25519 SigningKey, got {type(key).__name__}",
            rule="real Ed25519 only; a missing key is fatal, never a downgrade",
        )
    preimage_source = dict(body)
    sealed = dict(preimage_source)
    sealed["hash"] = hashlib.sha256(block_preimage(preimage_source, spec)).hexdigest()
    sealed["sig"] = key.sign(
        spec.tag, block_body(preimage_source, spec), signer=spec.block_signer
    )
    return sealed


def _check_block_shape(
    block: Mapping[str, Any], spec: ChainSpec, *, sealed: bool = True
) -> None:
    expected = frozenset(spec.members if sealed else REGISTRY[spec.tag].members)
    present = frozenset(block)
    if present != expected:
        missing = sorted(expected - present)
        extra = sorted(present - expected)
        raise ChainError(
            f"a {spec.name} block is exactly {sorted(expected)}"
            f" (missing: {missing or 'none'}; unregistered: {extra or 'none'})",
            rule=_NINE_MEMBERS,
            index=_index_of(block),
        )
    _non_negative(block["index"], "index")
    _fingerprint(block["issuer_key_id"], "issuer_key_id")
    _ts(block["ts"], "ts")
    _hex64(block["prev_hash"], "prev_hash")
    if spec.subject_member == "ain":
        _ain_value(block["ain"], "ain")
    else:
        _locator(block["subject"], "subject")
    if sealed:
        _hex64(block["hash"], "hash")
        _signature(block["sig"], "sig")


# --------------------------------------------------------------------------
# issuer keys
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class IssuerKey:
    """One issuer signing key with its status and validity window."""

    key_id: str
    public_key: str
    alg: str = "ed25519"
    not_before: str | None = None
    not_after: str = OPEN_ENDED
    status: str = "active"
    revoked_at: str | None = None

    def __post_init__(self) -> None:
        _fingerprint(self.key_id, "key_id")
        _ed25519(self.public_key, "public_key")
        if self.alg != "ed25519":
            raise ChainError(
                f"alg is {self.alg!r}; v1 pins ed25519 and defines no fallback",
                rule="alg is declared, pinned, and has no fallback",
            )
        if self.status not in KEY_STATUSES:
            raise ChainError(
                f"status is {self.status!r}, not one of {sorted(KEY_STATUSES)}",
                rule="the well-known status enum is closed",
            )
        if fingerprint(self.public_key) != self.key_id:
            raise ChainError(
                "key_id MUST be the fingerprint of public_key, recomputed",
                rule="key_id is derived, never asserted",
            )

    def covers(self, ts: str, tolerance_seconds: int = SKEW_SECONDS) -> bool:
        """True if `ts` falls inside this key's window, with the skew tolerance.

        The tolerance has a ceiling, for the reason `card.IssuerKey.covers`
        carries it: this predicate *is* the key window, and `KeySet.check` --
        which decides which key a block's signature is verified under -- is the
        only thing standing between a revoked or retired issuer key and a
        chain that still verifies under it. Measured unbounded: a key whose
        `not_after` passed in 2020 covered a 2026 instant at
        `tolerance_seconds=10**9`.
        """
        require_bounded(
            tolerance_seconds,
            "tolerance_seconds",
            SKEW_SECONDS,
            why=(
                "it is this key's whole validity window, and KeySet.check is"
                " what stops a block verifying under a key already retired at"
                " its own ts"
            ),
        )
        return within_window(ts, self.not_before, self.not_after, tolerance_seconds)


class KeySet:
    """An issuer's attested key set, addressed by `issuer_key_id`.

    Selection is by identifier. Trial verification across a key history cannot
    express "signed by a key already revoked at `ts`", which is the only thing
    that makes issuer key revocation mean anything for a chain.
    """

    __slots__ = ("_keys",)

    def __init__(self, keys: Iterable[IssuerKey] = ()) -> None:
        self._keys: dict[str, IssuerKey] = {}
        for key in keys:
            self.add(key)

    def add(self, key: IssuerKey) -> None:
        if key.key_id in self._keys:
            raise ChainError(
                f"duplicate key_id {key.key_id}", rule="duplicate key_id is fatal"
            )
        self._keys[key.key_id] = key

    def replace(self, key: IssuerKey) -> None:
        """Overwrite a key's row, as a retirement or revocation block does."""
        self._keys[key.key_id] = key

    def select(self, key_id: object) -> IssuerKey:
        if not isinstance(key_id, str) or key_id not in self._keys:
            raise ChainError(
                f"issuer_key_id {key_id!r} is not in the resolved key set",
                rule=_KEY_SELECTION,
            )
        return self._keys[key_id]

    def check(self, key_id: object, ts: str) -> IssuerKey:
        """Select a key and refuse it if revoked or outside its window at `ts`."""
        key = self.select(key_id)
        if key.status == "revoked":
            raise ChainError(
                f"{key.key_id} is revoked; a revoked key verifies nothing, ever",
                rule=_REVOKED,
            )
        if key.status not in HONOURED_KEY_STATUSES:
            raise ChainError(
                f"{key.key_id} has status {key.status!r}", rule=_REVOKED
            )
        if not key.covers(ts):
            raise ChainError(
                f"{ts} falls outside {key.key_id}'s window"
                f" [{key.not_before or '-inf'}, {key.not_after or 'open'})",
                rule=_WINDOW,
            )
        return key

    def __contains__(self, key_id: object) -> bool:
        return key_id in self._keys

    def __iter__(self) -> Iterator[IssuerKey]:
        return iter(self._keys.values())

    def __len__(self) -> int:
        return len(self._keys)

    def __repr__(self) -> str:
        return f"KeySet({sorted(self._keys)})"


# --------------------------------------------------------------------------
# chain verification
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceState:
    """One device's life on the chain, by fingerprint."""

    device_id: str
    sign_key: str
    dh_key: str
    added_at: str
    revoked_at: str | None = None

    @property
    def revoked(self) -> bool:
        return self.revoked_at is not None


@dataclass(frozen=True)
class AdvisoryRevocation:
    """An issuer's assertion about a device, recorded and acted on by nobody here.

    Charter section 9: an issuer-authorized revocation is advisory -- a verifier
    MAY demand a fresh login from another device, it MUST NOT by itself
    invalidate a device, or a malicious issuer has a conforming total-lockout
    primitive. So the assertion is carried out of the verifier verbatim and the
    deployment decides; nothing in this package decides on its behalf.
    """

    device_id: str
    revoked_at: str
    reason: str
    index: int


@dataclass(frozen=True)
class GuardianPolicy:
    """One `guardian_policy` block's commitment, as the chain published it.

    The whole of Ruling 4 -- charter v1.5 section 9, now normative -- is that a
    quorum is measured against *this* record and never against a number the
    block exercising the quorum wrote about itself.

    Every member here is covered by the block's `root_sig` under `.guardians`,
    which MUST verify under the holder's root key: charter v1.5 removes the
    v1.2 preimage exception that used to withhold this signature's preimage,
    because the withheld signature was the one that fixed `threshold`, and an
    issuer could therefore mint a `policy_seq: 1, threshold: 1, n: 1` policy no
    reader could check. `policy_hash` still commits to the guardian membership
    object, which is still withheld and still discloses nothing about who is in
    the set -- so what a third party can hold is *this*, verified, and not the
    membership. That is a stronger statement than the one it replaces, and it
    is a different one: the old docstring said this record was all a third
    party could hold *because* nothing about it could be checked.
    """

    policy_seq: int
    policy_hash: str
    threshold: int
    n: int
    effective_at: str
    recovery_id: str
    index: int
    cancelled_at_index: int | None = None
    """The index of the `rebind_cancelled` block that vetoed this publication.

    Charter section 10.3.2 (v1.2) gives any existing guardian or unrevoked
    device a veto over a *pending* policy change, and `recovery_id` is the
    member the schema gained so that veto would have a conforming artifact.
    A vetoed policy never comes into force: `policy_in_force` skips it.

    `policies` stays append-only -- the record of the publication survives,
    marked -- because append-only is a property worth keeping and there is no
    reason to spend it here. `policy_seq` does **not** roll back either: a
    cancelled policy still consumed its sequence number and the holder
    republishes higher, which is what makes supersession lose the race the
    phrase thief would otherwise win.
    """


@dataclass(frozen=True)
class ChainVerdict:
    """The result of a chain that verified. A chain that did not raises."""

    subject: str
    tip_index: int
    tip_hash: str
    generation: int
    root_key: str | None
    devices: Mapping[str, DeviceState]
    unverified: tuple[str, ...]
    events: tuple[str, ...]
    advisory_revocations: Mapping[str, AdvisoryRevocation] = field(default_factory=dict)
    policy_seq: int = 0
    open_recoveries: tuple[str, ...] = ()
    anchors: tuple[Mapping[str, Any], ...] = ()
    """The anchors active at the tip and bound to the live root key (v1.7)."""
    anchor_revocations: Mapping[tuple[str, str, str], str] = field(default_factory=dict)
    """Natural key -> `revoked_at`, for every anchor this chain revoked.

    This is the answer `card.verify_card(anchor_revocations=...)` asks for:
    pass `verdict.revocations_for`. A card minted before a revocation still
    carries the anchor; this is what stops it counting before the card
    expires."""
    guardian_policy: GuardianPolicy | None = None
    """The policy in force at the tip, which is not always the highest published.

    `policy_seq` keeps its own meaning -- the highest sequence the chain has
    published, in force or not -- because that is what the monotonicity rule
    reports. A policy published and not yet effective advances one and not the
    other, and a caller that needs to know which quorum a block at the tip
    would have to meet needs this one.
    """

    @property
    def length(self) -> int:
        return self.tip_index + 1

    def revocations_for(self, issuer: str, ain: str) -> Mapping[tuple[str, str, str], str]:
        """`anchor_revocations`, for this chain's subject only.

        Shaped as `verify_card`'s `anchor_revocations` callable. A chain for
        one AIN says nothing about another, so asking it about one is refused
        rather than answered with an empty map that would read as "none".
        """
        if ain != self.subject:
            raise PolicyError(
                f"this chain is for {self.subject}, not {ain}",
                rule="a chain answers for its own subject",
            )
        return dict(self.anchor_revocations)

    def anchor_score(self, at: str) -> "anchors_mod.AnchorScore":
        """The chain's own anchors scored at `at`, against its live root key."""
        return anchors_mod.score(
            self.anchors,
            at=at,
            ain=self.subject,
            root_key=self.root_key or "",
            revoked=self.anchor_revocations,
        )

    @property
    def active_devices(self) -> tuple[str, ...]:
        return tuple(
            device_id
            for device_id, state in self.devices.items()
            if not state.revoked
        )


def unresolved_recoveries(
    blocks: Sequence[Mapping[str, Any]],
    *,
    now: str,
    delay_seconds: int = REBIND_DELAY_SECONDS,
    tolerance_seconds: int = SKEW_SECONDS,
) -> tuple[str, ...]:
    """Recovery ids opened on this chain, never resolved, and now matured.

    This is the whole of what a third party reading the chain can see about a
    stalled recovery. Quorum is not a chain event and this specification does
    not make one: nothing is appended between the request and the execution,
    and the party who would append it is the party who would withhold the
    `rebind`. Guardians can demonstrate quorum out of band; a reader of the
    chain alone cannot.

    `now` is REQUIRED and has no default. An unresolved recovery is one whose
    `expires_at + 72 h + skew` has passed with no `rebind` and no
    `rebind_cancelled` at any later index; a recovery still inside its approval
    window is *open*, not unresolved. Guessing the clock -- or omitting it, as
    the first draft of this function did -- turns every in-flight recovery into
    an alarm and trains an operator to ignore the one signal the charter says a
    third party has.

    **Both numbers have ceilings, and widening either silences the signal.**
    This function is the whole of what a third party can see about a stalled
    recovery, so a caller that can push the maturity bound out is a caller who
    can turn charter section 9.11's only detection off by keyword. Measured
    unbounded, on a chain carrying one matured unresolved recovery: the
    default returned `('R1',)` and both `delay_seconds=10**9` and
    `tolerance_seconds=10**9` returned `()`. A caller may *tighten* either --
    reporting sooner is a stricter monitor, not a weaker one -- and 0 is legal.
    """
    require_bounded(
        delay_seconds,
        "delay_seconds",
        REBIND_DELAY_SECONDS,
        why=(
            "charter section 10.5.2 fixes the recovery delay; widened, a"
            " recovery that has matured and stalled is never reported and"
            " section 9.11's only third-party signal goes silent"
        ),
    )
    require_bounded(
        tolerance_seconds,
        "tolerance_seconds",
        SKEW_SECONDS,
        why=(
            "it is the clock-skew grace on the same maturity bound, and it"
            " silences the same signal one keyword further along"
        ),
    )
    _ts(now, "now")
    opened: dict[str, str] = {}
    for position, block in enumerate(blocks):
        event = block.get("event")
        if event not in ("rebind_requested", "rebind", "rebind_cancelled"):
            continue
        detail = block.get("detail")
        if not isinstance(detail, dict):
            continue
        recovery_id = detail.get("recovery_id")
        if not isinstance(recovery_id, str):
            continue
        if event == "rebind_requested":
            expires_at = detail.get("expires_at")
            if not is_canonical_ts(expires_at):
                raise ChainError(
                    f"rebind_requested.detail.expires_at is {expires_at!r};"
                    " a request without a canonical expiry is a malformed block,"
                    " not an unresolved recovery",
                    rule=_WHITELIST,
                    index=position,
                )
            opened[recovery_id] = str(expires_at)
        else:
            opened.pop(recovery_id, None)
    matured = tuple(
        recovery_id
        for recovery_id, expires_at in opened.items()
        if duration_seconds(expires_at, now) > delay_seconds + tolerance_seconds
    )
    return tuple(sorted(matured))


def _guardian_keying(
    gfpr_key: "bytes | Mapping[int, bytes] | None",
) -> "tuple[bytes | None, dict[int, bytes] | None]":
    """Normalize the `gfpr_key` argument into (single, by policy_seq).

    Charter v1.6 §4.11: *`gfpr_key` is REQUIRED, at least 256 bits from a
    CSPRNG, and **fresh on every `policy_seq`**. It MUST NOT be reused across
    policies.* The MUST is enforced here rather than documented: a mapping that
    hands the same bytes to two `policy_seq` values is refused, and so is a
    single key on a chain that published a second policy (`verify_chain`).
    Freshness is what makes the same guardian's `fpr` differ between policies,
    so a reader cannot correlate a roster across a policy change -- collapsing
    two policies onto one key gives that back.

    Each key still goes through `keys.require_gfpr_key`, so a short key is
    refused here rather than at the first fingerprint it is asked to compute.
    """
    if gfpr_key is None:
        return None, None
    if isinstance(gfpr_key, (bytes, bytearray)):
        return keys_mod.require_gfpr_key(bytes(gfpr_key)), None
    if not isinstance(gfpr_key, Mapping):
        raise EncodingError(
            "gfpr_key is bytes for a single policy, or a mapping"
            f" policy_seq -> bytes, got {type(gfpr_key).__name__}",
            rule=_GFPR_PER_POLICY,
        )
    by_seq: dict[int, bytes] = {}
    for policy_seq, key in gfpr_key.items():
        if isinstance(policy_seq, bool) or not isinstance(policy_seq, int):
            raise EncodingError(
                f"a gfpr_key mapping is keyed by policy_seq, got"
                f" {type(policy_seq).__name__}",
                rule=_GFPR_PER_POLICY,
            )
        if policy_seq < 1:
            raise PolicyError(
                f"policy_seq {policy_seq} is not a published sequence number",
                rule=_GFPR_PER_POLICY,
            )
        by_seq[policy_seq] = keys_mod.require_gfpr_key(key)
    reused = [
        sorted(seq for seq, value in by_seq.items() if value == key)
        for key in {bytes(value) for value in by_seq.values()}
    ]
    for group in reused:
        if len(group) > 1:
            raise PolicyError(
                f"one gfpr_key is reused across policy_seq {group}; charter"
                " 4.11 makes it fresh on every policy_seq, so that the same"
                " guardian reads differently under each and a roster cannot be"
                " correlated across a policy change",
                rule=_GFPR_PER_POLICY,
            )
    return None, by_seq


def verify_chain(
    blocks: Sequence[Mapping[str, Any]],
    *,
    key_set: KeySet,
    subject: str | None = None,
    guardian_keys: Mapping[str, str] | None = None,
    gfpr_key: "bytes | Mapping[int, bytes] | None" = None,
    require_guardian_keys: bool = False,
    spec: ChainSpec = LEDGER_CHAIN,
    on_verified: Callable[[int, Mapping[str, Any]], None] | None = None,
) -> ChainVerdict:
    """Verify a whole chain, rejecting all of it on any failure.

    In the order the specification fixes: member set, index against position,
    subject, event vocabulary, `detail_conforms`, genesis, link, monotonic
    `ts`, hash, key selection by identifier, key status and window, signature.
    A failed chain MUST NOT enrich a decision, so there is no partial result
    and no "the parts that verified" -- the function raises. `on_verified`
    runs after a block has fully verified and is how the key-history chain
    learns the key that signs the next block.

    `gfpr_key` carries the `gfpr_key` of the guardian policy **in force at each
    block** (charter v1.6 §4.11). It is what lets a caller who *holds* the
    withheld membership object -- the holder, a guardian, or the executing
    issuer -- resolve `guardian_sigs[].fpr` and a guardian-class `actor_fpr`,
    which are the only two members named by the keyed construction. Without it
    those fingerprints resolve to nothing and land in `unverified`, which is
    what a third party has always seen; there is no unkeyed fallback, because
    that fallback is the dictionary attack §4.11 was keyed to close.

    **§4.11 makes the key fresh on every `policy_seq` and forbids reuse across
    policies, so one chain may need several.** Pass a `Mapping[int, bytes]`
    keyed by `policy_seq`; each block's guardian entries are then resolved under
    the key of the policy `policy_in_force` selects for that block, and an entry
    computed under a superseded policy's key does not resolve. Bare `bytes` is
    the single-policy shorthand and is refused on a chain that publishes a
    second policy -- one key covering two policies is precisely the reuse the
    charter forbids, and the alternative to refusing is a silently partial
    verdict (F5-03: with one key of two, half the entries stayed in
    `unverified` and the caller had no way to tell that from a forgery).
    """
    if not blocks:
        raise ChainError("a chain without a genesis block is invalid", rule=_GENESIS)
    single, by_seq = _guardian_keying(gfpr_key)
    holder = HolderKeys(
        require_guardian_keys=require_guardian_keys, gfpr_key=single
    )
    guardian_public_keys = tuple(guardian_keys.values()) if guardian_keys else ()
    for public_key in guardian_public_keys:
        holder.learn(public_key)
    keyed_under: int | None = None
    seen_policies: set[int] = set()
    prev_hash = ZERO_HASH
    last_ts: str | None = None
    state = _ChainState(key_set=key_set if spec is LEDGER_CHAIN else None)
    unverified: list[str] = []
    events: list[str] = []
    chain_subject: str | None = None

    for position, block in enumerate(blocks):
        if not isinstance(block, dict):
            raise ChainError("a block is a JSON object", rule=_NINE_MEMBERS, index=position)
        _check_block_shape(block, spec)
        if block["index"] != position:
            raise ChainError(
                f"index {block['index']} at position {position}",
                rule=_POSITION,
                index=position,
            )
        here = _subject_of(block, spec)
        if chain_subject is None:
            chain_subject = here
            if subject is not None and here != subject:
                raise ChainError(
                    f"chain is for {here!r}, not {subject!r}",
                    rule="the subject is identical in every block",
                    index=position,
                )
        elif here != chain_subject:
            raise ChainError(
                f"{spec.subject_member} changed to {here!r}",
                rule="the subject is identical in every block",
                index=position,
            )
        row = event_row(block["event"], spec)
        events.append(row.event)
        # The keyed guardian index is rebuilt for the policy in force *at this
        # block*, before the block's own signatures are checked against it.
        # `_advance_state` has not run for this block yet, so `state` is the
        # state through block i-1 -- which is the state that granted whatever
        # authority this block exercises.
        in_force = state.policy_in_force(block["ts"])
        if in_force is not None:
            seen_policies.add(in_force.policy_seq)
        if single is not None and len(seen_policies) > 1:
            raise PolicyError(
                "one gfpr_key was supplied for a chain that has published"
                f" {len(seen_policies)} guardian policies (policy_seq"
                f" {sorted(seen_policies)}); charter 4.11 makes gfpr_key fresh"
                " on every policy_seq and forbids reuse across them, so pass a"
                " mapping {policy_seq: gfpr_key}",
                rule=_GFPR_PER_POLICY,
            )
        wanted = (
            single
            if by_seq is None
            else (None if in_force is None else by_seq.get(in_force.policy_seq))
        )
        here_seq = None if in_force is None else in_force.policy_seq
        if by_seq is not None and here_seq != keyed_under:
            holder.by_guardian_fingerprint.clear()
            holder.gfpr_key = wanted
            if wanted is not None:
                for public_key in guardian_public_keys:
                    holder.learn_guardian(public_key)
            keyed_under = here_seq
        elif by_seq is None and single is not None and not holder.by_guardian_fingerprint:
            for public_key in guardian_public_keys:
                holder.learn_guardian(public_key)
        unverified.extend(
            f"{position}.{member}"
            for member in detail_conforms(block, keys=holder, spec=spec)
        )
        _check_genesis(block, position, spec)
        if block["prev_hash"] != prev_hash:
            raise ChainError(
                f"prev_hash {block['prev_hash']} does not link to {prev_hash}",
                rule=_LINK,
                index=position,
            )
        if last_ts is not None and duration_seconds(last_ts, block["ts"]) < 0:
            raise ChainError(
                f"ts {block['ts']} precedes {last_ts}", rule=_MONOTONIC, index=position
            )
        if row.occurred_at is not None:
            occurred = block["detail"].get(row.occurred_at)
            if isinstance(occurred, str) and is_canonical_ts(occurred):
                if duration_seconds(occurred, block["ts"]) < -SKEW_SECONDS:
                    raise ChainError(
                        f"ts {block['ts']} precedes detail.{row.occurred_at}"
                        f" {occurred} by more than the skew tolerance",
                        rule="a block is appended after the act it records",
                        index=position,
                    )
        preimage = block_preimage(block, spec)
        computed = hashlib.sha256(preimage).hexdigest()
        if block["hash"] != computed:
            raise ChainError(
                f"hash {block['hash']} is not SHA-256 of the preimage ({computed})",
                rule="hash and signature are taken over the same bytes",
                index=position,
            )
        key = _select_signing_key(block, key_set, spec, position)
        if not keys_mod.verify(
            key.public_key,
            block["sig"],
            spec.tag,
            block_body(block, spec),
            signer=spec.block_signer,
        ):
            raise ChainError(
                f"sig does not verify under {key.key_id}",
                rule="blocks are signed; the chain constrains its own owner",
                index=position,
            )
        _advance_state(block, row, holder, state, position, spec)
        if on_verified is not None:
            on_verified(position, block)
        prev_hash = block["hash"]
        last_ts = block["ts"]

    return ChainVerdict(
        subject=chain_subject or "",
        tip_index=len(blocks) - 1,
        tip_hash=prev_hash,
        generation=state.generation,
        root_key=holder.root_key,
        devices=dict(state.devices),
        unverified=tuple(unverified + state.unverified),
        events=tuple(events),
        advisory_revocations=dict(state.advisory),
        policy_seq=state.policy_seq,
        open_recoveries=state.open_of_kind(RECOVERY_OPENER),
        anchors=tuple(state.live_anchors(holder.root_key)),
        anchor_revocations=dict(state.anchor_revocations),
        guardian_policy=(
            state.policy_in_force(last_ts) if last_ts is not None else None
        ),
    )


def _check_genesis(block: Mapping[str, Any], position: int, spec: ChainSpec) -> None:
    """The structural genesis predicate: `(i == 0) == (prev_hash == "0"x64)`.

    A declaration is checked against structure and never trusted, which is why
    the keychain's `self_signed` is read only after the position is already
    established by the link, and is FORBIDDEN everywhere else.
    """
    is_first = position == 0
    looks_first = block["prev_hash"] == ZERO_HASH
    if is_first != looks_first:
        raise ChainError(
            "the genesis mark and the position disagree:"
            f" position {position} with prev_hash {block['prev_hash']}",
            rule=_GENESIS,
            index=position,
        )
    detail = block["detail"]
    if spec is KEYCHAIN:
        if is_first:
            if block["event"] != "issuer_key_added":
                raise ChainError(
                    "keychain genesis MUST be issuer_key_added", rule=_GENESIS, index=0
                )
            if detail.get("self_signed") is not True:
                raise ChainError(
                    "keychain genesis MUST declare self_signed: true",
                    rule=_GENESIS,
                    index=0,
                )
            if block["issuer_key_id"] != fingerprint(detail["public_key"]):
                raise ChainError(
                    "keychain genesis issuer_key_id MUST be FPR(detail.public_key)",
                    rule=_GENESIS,
                    index=0,
                )
        return
    if is_first != (block["event"] == "binding"):
        raise ChainError(
            "block 0 is the binding event and no later block carries it",
            rule=_GENESIS,
            index=position,
        )


def _select_signing_key(
    block: Mapping[str, Any], key_set: KeySet, spec: ChainSpec, position: int
) -> IssuerKey:
    try:
        return key_set.check(block["issuer_key_id"], block["ts"])
    except ChainError as exc:
        raise ChainError(exc.message, rule=exc.rule, index=position) from None


RECOVERY_OPENER = "recovery"
POLICY_OPENER = "policy"


@dataclass(frozen=True)
class _Opener:
    """One thing a `recovery_id` was minted for, and what may close it.

    Charter section 10 opens a `recovery_id` in **two** places, not one: a
    `rebind_requested` block opens a pending rebind, and (charter v1.2) a
    `guardian_policy` block opens a pending *policy publication*, precisely so
    that section 10.3.2's veto -- *the one bullet that stops "steal the phrase,
    quietly swap in your own guardians"* -- has a conforming artifact behind
    it. F8's repair implemented the sentence its finding wrote and reached one
    of the two, so both forms of that veto were refused with *"never opened by
    a rebind_requested block"*: the control charter v1.2 amended the schema to
    create was unconstructible in this implementation.

    `kind` is what makes a closer name what it closes. A `rebind` closes a
    recovery opener only -- closing a policy opener would rotate the root key
    on the strength of a policy publication -- while a `rebind_cancelled`
    closes either, because section 10.3.2 gives the veto over both.

    `requested_at` is *the instant the opener was asked for*, which is what the
    device veto-standing rule measures against: `detail.requested_at` for a
    rebind, and the block's own `ts` for a policy publication. It is **not**
    `effective_at`, which is when a policy takes effect and not when it was
    asked for.
    """

    kind: str
    index: int
    requested_at: str
    effective_at: str | None = None
    policy_at: int | None = None


@dataclass
class _ChainState:
    """Everything `verify_chain` learns as it walks a per-AIN chain.

    Grown out of six positional arguments because the recovery invariants need
    three more, and a seven-argument state tuple is how a branch comes to be
    added without every rule seeing it.
    """

    devices: dict[str, DeviceState] = field(default_factory=dict)
    retired_device_ids: set[str] = field(default_factory=set)
    generation: int = 0
    policy_seq: int = 0
    open_recoveries: dict[str, _Opener] = field(default_factory=dict)
    advisory: dict[str, AdvisoryRevocation] = field(default_factory=dict)
    policies: list[GuardianPolicy] = field(default_factory=list)
    issuer: str | None = None
    key_set: "KeySet | None" = None
    anchors: dict[tuple[str, str, str], tuple[dict[str, Any], str]] = field(
        default_factory=dict
    )
    anchor_revocations: dict[tuple[str, str, str], str] = field(default_factory=dict)
    unverified: list[str] = field(default_factory=list)

    def live_anchors(self, root_key: str | None) -> list[dict[str, Any]]:
        """Active anchors bound to `root_key`; a recovery leaves the rest behind."""
        return [anchor for anchor, bound in self.anchors.values() if bound == root_key]

    def open_of_kind(self, kind: str) -> tuple[str, ...]:
        """The open `recovery_id`s of one kind, sorted.

        `ChainVerdict.open_recoveries` reports `RECOVERY_OPENER` alone and
        keeps its meaning: a pending rebind. A published policy is not a
        stalled recovery and reporting one as if it were would train an
        operator to ignore the one signal charter section 12.3 R13 says a third
        party has.
        """
        return tuple(
            sorted(
                recovery_id
                for recovery_id, opener in self.open_recoveries.items()
                if opener.kind == kind
            )
        )

    def policy_in_force(self, ts: str) -> GuardianPolicy | None:
        """The highest `policy_seq` whose `effective_at` is at or before `ts`.

        Inclusive at the instant, and with **no skew allowance**. Charter v1.5
        section 9 rules this in terms -- *"inclusive at the instant and with no
        +/-5 min tolerance"* -- and gives the reason this code had already
        taken as the safe reading: **a tolerance that widens a validity window
        MUST NOT widen a grant of authority**, because the skew-widened reading
        lets a block exercise an authority up to five minutes before the holder
        granted it. Section 8.2.1.1's "there is one window rule" sentence gains
        the carve-out in the same edit, so it stays true rather than being
        contradicted by a rule stated elsewhere.

        This was previously documented here as a reading the specification had
        not settled. It is settled, and the comment saying otherwise was how an
        implementation keeps enforcing a superseded rule with a clean
        conscience.

        A policy published and not yet effective is exactly the pending
        publication section 10.3.2 lets a device or an incumbent guardian veto,
        so honouring it early would execute against a policy whose veto window
        had not closed.

        A **cancelled** policy is skipped and never comes into force (Ruling
        14): a vetoed publication that took effect anyway would leave section
        10.3.2's veto with a conforming artifact and no consequence, which is
        the same defect one layer down.
        """
        live = [
            policy
            for policy in self.policies
            if policy.cancelled_at_index is None
            and duration_seconds(policy.effective_at, ts) >= 0
        ]
        if not live:
            return None
        return max(live, key=lambda policy: policy.policy_seq)


def _advance_state(
    block: Mapping[str, Any],
    row: EventRow,
    holder: HolderKeys,
    state: _ChainState,
    position: int,
    spec: ChainSpec,
) -> None:
    if spec is not LEDGER_CHAIN:
        return
    handler = _STATE_RULES.get(row.event)
    if handler is not None:
        handler(block, block["detail"], holder, state, position)


def _state_binding(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    holder.root_key = detail["root_key"]
    holder.learn(detail["root_key"])
    state.generation = detail["generation"]
    state.issuer = detail["issuer"]


def _state_device_added(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """A device enters the set, or a device carrying an advisory re-enters it.

    Re-attesting a key that an issuer advisory named is the ordinary
    continuation of the chain Ruling 1 points at: the holder demonstrates the
    device is still theirs, and the advisory is cleared by that act rather than
    by a block only the accused party could write.
    """
    device_id = detail["device_id"]
    if device_id in state.retired_device_ids:
        raise ChainError(
            f"{device_id} was revoked and MUST NOT be re-added",
            rule="a revoked device identifier can never be re-added",
            index=position,
        )
    if device_id in state.devices and device_id not in state.advisory:
        raise ChainError(
            f"{device_id} is already an active device",
            rule="one attestation per device identifier",
            index=position,
        )
    holder.learn(detail["sign_key"])
    holder.reinstate(device_id)
    state.advisory.pop(device_id, None)
    state.devices[device_id] = DeviceState(
        device_id=device_id,
        sign_key=detail["sign_key"],
        dh_key=detail["dh_key"],
        added_at=detail["added_at"],
    )


def _state_device_revoked(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """Charter v1.5: `root` moves device state, `issuer` is advisory, and there
    is no third authority.

    Ruling 1 (charter v1.4, unchanged): an issuer-authorized revocation is
    advisory. It is recorded so a verifier that wants to act on it can, and it
    is not acted on here -- the device keeps its place in `devices` with
    `revoked_at` unset, and its identifier is not retired, so the holder can
    re-attest the same key. A twelfth `device_reinstated` event was refused: an
    advisory that changes no state needs no undo, and an issuer willing to
    publish a bogus advisory is equally willing to withhold the reinstatement.

    Ruling 5 (charter v1.5 sections 1, 3.1 and 9): the `guardians` authority is
    removed from this event altogether. The reason is the one the previous
    round recorded as its own residual -- a guardians block's approvals are
    verifiable by nobody outside the guardian set, so "holder-authorized" was,
    to a third party, a word the issuer wrote. Binding it to a published policy
    made the forgery expensive; deleting the branch makes it unreachable, and
    costs nothing, because no vector, chain or deployment carries one.

    So the quorum check that used to stand here is gone rather than kept
    "in case the charter changes back": dead enforcement on an unreachable
    branch is written, never read, and wrong the day someone re-enables the
    path. The refusal now happens earlier and elsewhere -- `authority:
    "guardians"` is a value outside the row's closed enum, rejected by
    `check_detail_members` before any state handler runs -- which is why the
    test below is a whitelist message and not a quorum one. The check kept here
    is the residual guard: an unknown authority is a refusal, never a
    fall-through to the advisory reading.

    `_ChainState.policy_in_force` and `GuardianPolicy` stay. They are Ruling
    4's machinery and `rebind`, which still carries the identical unverifiable
    quorum over a *superset* of this outcome, needs every one of them.
    """
    device_id = detail["device_id"]
    present = state.devices.get(device_id)
    if present is None:
        raise ChainError(
            f"{device_id} was never introduced by a device_added block",
            rule="a device leaves the set it entered",
            index=position,
        )
    authority = detail["authority"]
    if authority == _ADVISORY_AUTHORITY:
        state.advisory[device_id] = AdvisoryRevocation(
            device_id=device_id,
            revoked_at=detail["revoked_at"],
            reason=detail["reason"],
            index=position,
        )
        return
    if authority != _ROOT_AUTHORITY:
        raise ChainError(
            f"authority {authority!r} is neither advisory nor the root authority;"
            " charter v1.5 closes this event at {root, issuer}",
            rule=_WHITELIST,
            index=position,
        )
    # `revoked_by` is REQUIRED on the one branch that reaches here, so its
    # absence is a refusal and not a skipped check. It was guarded by
    # `if revoked_by is not None` while the `guardians` branch existed, because
    # that branch carried no `revoked_by`; with the branch deleted the same
    # guard could only ever remove the check that decides whether the revoking
    # key was live, which is standing rule 1's exact shape.
    revoked_by = detail.get("revoked_by")
    if revoked_by is None:
        raise ChainError(
            "a root-authority revocation names the key that authorized it, and"
            " this block has no revoked_by",
            rule=_WHITELIST,
            index=position,
        )
    live_root = fingerprint(holder.root_key) if holder.root_key else None
    actor = state.devices.get(revoked_by)
    if revoked_by != live_root and (actor is None or actor.revoked):
        raise ChainError(
            f"revoked_by {revoked_by} is neither the live root key nor an"
            " unrevoked device this chain introduced",
            rule=_REVOKED_DEVICE,
            index=position,
        )
    state.devices[device_id] = replace(present, revoked_at=detail["revoked_at"])
    state.retired_device_ids.add(device_id)
    state.advisory.pop(device_id, None)
    holder.retire(device_id, position)


def _state_login(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """A login names a device the chain introduced *and has not revoked*.

    No signature is authorized by a `login` block, so nothing here is forged;
    it is a record the chain contradicts, and `verify_chain` rejects that class
    everywhere else. The two messages stay distinct because "never introduced"
    and "revoked" are different chains and an operator needs to know which. A
    device carrying only an issuer advisory is *not* revoked (Ruling 1), so it
    still logs in.
    """
    device_id = detail["device_id"]
    present = state.devices.get(device_id)
    if present is None:
        raise ChainError(
            f"{device_id} logged in without an attestation on this chain",
            rule="a login names a device the chain introduced",
            index=position,
        )
    if present.revoked:
        raise ChainError(
            f"{device_id} logged in after it was revoked",
            rule=_REVOKED_DEVICE,
            index=position,
        )


def _state_guardian_policy(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """Charter section 10: a policy whose `policy_seq` does not advance is refused.

    The charter words this as an issuer duty, but a third party reading the
    chain can check it, which is the standard `verify_chain` holds itself to
    everywhere else.

    The commitment is then recorded, because Rulings 3 and 4 measure every
    guardian quorum against it. `policies` is append-only: a superseded policy
    is still the policy in force for any block whose `ts` precedes its
    successor's `effective_at`, so nothing is ever removed.

    **And the block's `recovery_id` is registered as a policy opener (Ruling
    14).** Charter v1.2 added the member for one purpose -- so that section
    10.3.2's veto of a *pending policy change* would have a conforming artifact
    -- and until now it was REQUIRED, stored, and read by nothing, so both the
    device and the guardian form of that veto were refused with *"recovery
    ... was never opened by a rebind_requested block"*. The one bullet that
    stops "steal the phrase, quietly swap in your own guardians" had no
    artifact in this implementation, which is the exact condition the charter
    amendment removed.
    """
    published = detail["policy_seq"]
    if published <= state.policy_seq:
        raise ChainError(
            f"policy_seq {published} does not advance the current {state.policy_seq}",
            rule=_POLICY_MONOTONIC,
            index=position,
        )
    recovery_id = detail["recovery_id"]
    _refuse_a_reused_opener(recovery_id, state, position)
    state.policy_seq = published
    state.policies.append(
        GuardianPolicy(
            policy_seq=published,
            policy_hash=detail["policy_hash"],
            threshold=detail["threshold"],
            n=detail["n"],
            effective_at=detail["effective_at"],
            recovery_id=recovery_id,
            index=position,
        )
    )
    state.open_recoveries[recovery_id] = _Opener(
        kind=POLICY_OPENER,
        index=position,
        # The request instant is the publication's own `ts`: that is when the
        # change was asked for. `effective_at` is when it would take effect,
        # and it is the other end of the veto window, not this one.
        requested_at=block["ts"],
        effective_at=detail["effective_at"],
        policy_at=len(state.policies) - 1,
    )


def _state_rebind_requested(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    if detail["generation"] != state.generation + 1:
        raise ChainError(
            f"a request at generation {detail['generation']} against a live"
            f" generation {state.generation}; generation advances only at executed_at",
            rule="a pending recovery does not change the live generation",
            index=position,
        )
    recovery_id = detail["recovery_id"]
    _refuse_a_reused_opener(recovery_id, state, position)
    state.open_recoveries[recovery_id] = _Opener(
        kind=RECOVERY_OPENER,
        index=position,
        requested_at=detail["requested_at"],
    )


def _refuse_a_reused_opener(
    recovery_id: str, state: _ChainState, position: int
) -> None:
    """One `recovery_id`, one opener, across **both** namespaces.

    A `rebind_requested` re-using a published policy's `recovery_id` -- or the
    reverse -- would put two openers under one name and let one closer resolve
    the wrong one. The refusal covers both for free now that both register, so
    the two namespaces cannot collide.
    """
    open_now = state.open_recoveries.get(recovery_id)
    if open_now is not None:
        raise ChainError(
            f"recovery {recovery_id!r} is already open on this chain"
            f" as a {open_now.kind} opener at index {open_now.index}",
            rule=_ONE_RECOVERY,
            index=position,
        )


def _close_recovery(
    detail: Mapping[str, Any],
    state: _ChainState,
    position: int,
    *,
    kinds: tuple[str, ...],
) -> _Opener:
    """Close an opener of one of `kinds`, or raise without closing anything.

    The kind is checked **before** the pop, so a closer that names the wrong
    kind leaves the opener open. A `rebind` naming a policy's `recovery_id`
    would otherwise close a policy opener and rotate the root key.
    """
    recovery_id = detail["recovery_id"]
    opener = state.open_recoveries.get(recovery_id)
    if opener is None:
        raise ChainError(
            f"recovery {recovery_id!r} was never opened by a rebind_requested"
            " or guardian_policy block",
            rule=_ONE_RECOVERY,
            index=position,
        )
    if opener.kind not in kinds:
        raise ChainError(
            f"recovery {recovery_id!r} was opened at index {opener.index} as a"
            f" {opener.kind} opener, which this block may not close",
            rule=_ONE_RECOVERY,
            index=position,
        )
    del state.open_recoveries[recovery_id]
    return opener


def _state_rebind_cancelled(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """A veto of a pending rebind **or** of a pending policy publication.

    Charter section 10.3.2 gives the veto to any existing guardian or unrevoked
    device, over both kinds of pending change.

    **The asymmetry this function implements is in AUTHORIZATION, and that is
    the only asymmetry it has.** A guardian veto requires a policy in force; a
    device veto requires an unrevoked device with veto standing. Both then call
    `_close_recovery` with the same `kinds`, so both close the `recovery_id`
    identically.

    The charter's other asymmetry -- *a device veto **suspends** the rebind and
    forces a second, independent quorum round under a fresh `recovery_id`,
    while a guardian veto terminates it*, and *a device veto **lapses** unless
    that device completes a fresh section 7 login inside the 72 h window* -- is
    **not implemented anywhere in this package**, and this docstring used to
    claim it was. Nothing here models a suspension, a second quorum round or a
    lapse; both halves are issuer-side and are gap-list item 1. Closing the
    `recovery_id` in both cases is not a smoothing of that asymmetry either: it
    is section 9.11's own predicate for an unresolved recovery, which is *a
    `rebind_requested` with no `rebind` and no `rebind_cancelled` bearing the
    same `recovery_id` at any later index* and does not distinguish actor
    classes. A docstring that asserts a property the code does not have is the
    class this tree was ordered to sweep, and it survived the sweep by being in
    the paragraph the same round rewrote.

    **Ruling 11: the `guardian` branch is no longer bound by nothing.** It used
    to `return` before every check the `device` branch runs, so one self-minted
    keypair cancelled a recovery on a chain that had published no guardian
    policy at all -- and, because `unresolved_recoveries` reads a closed
    recovery as resolved, the fabricated veto silenced the only signal charter
    section 12.3 R13 says a third party has. The checkable half is the
    policy-in-force rule Rulings 3 and 4 established and the other two sites
    already enforce: a guardians-authority act on a chain with no guardian set
    in force asserts approval by a set that provably does not exist.

    **What is still not checkable is stated and not implied.** Whether the
    entry came from the committed set cannot be established by any third party
    in v1, because guardian public keys are published nowhere; the signature
    keeps landing in `ChainVerdict.unverified`. That is charter section 10 P6d
    part 4's own sentence and no code here may say more -- see
    `PENDING-FIXES.md` P6d addendum four.
    """
    by_device = detail["actor_class"] == "device"
    if not by_device and state.policy_in_force(block["ts"]) is None:
        raise ChainError(
            "a guardian veto on a chain with no guardian policy in force at"
            f" {block['ts']}",
            rule=_POLICY_IN_FORCE,
            index=position,
        )
    opener = _close_recovery(
        detail, state, position, kinds=(RECOVERY_OPENER, POLICY_OPENER)
    )
    if opener.kind == POLICY_OPENER:
        _cancel_pending_policy(block, opener, state, position)
    if not by_device:
        return
    actor_fpr = detail["actor_fpr"]
    actor = state.devices.get(actor_fpr)
    if actor is None or actor.revoked:
        raise ChainError(
            f"actor_fpr {actor_fpr} is not an unrevoked device on this chain",
            rule=_REVOKED_DEVICE,
            index=position,
        )
    if duration_seconds(opener.requested_at, actor.added_at) > 0:
        raise ChainError(
            f"{actor_fpr} was attested at {actor.added_at}, after the change was"
            f" requested at {opener.requested_at}, and MUST NOT veto it",
            rule=_VETO_STANDING,
            index=position,
        )


def _cancel_pending_policy(
    block: Mapping[str, Any], opener: _Opener, state: _ChainState, position: int
) -> None:
    """Mark a pending policy publication cancelled, while it is still pending.

    The window closes at `effective_at`, strictly and with no skew, for the
    reason `policy_in_force` gives for its own boundary: a tolerance that
    widens a validity window MUST NOT widen a grant of authority, and here it
    would hand any one device a retroactive cancel of a policy the chain has
    already been operating under.

    `state.policies` stays append-only and `state.policy_seq` does not roll
    back. The publication consumed its sequence number and the holder
    republishes higher.
    """
    effective_at = opener.effective_at
    if effective_at is None or duration_seconds(block["ts"], effective_at) <= 0:
        raise ChainError(
            f"the policy published at index {opener.index} became effective at"
            f" {effective_at}, at or before this veto at {block['ts']}, and a"
            " policy that is already in force is not a pending publication",
            rule=_PENDING_POLICY,
            index=position,
        )
    at = opener.policy_at
    if at is None:  # pragma: no cover - a policy opener always carries one
        raise ChainError(
            f"the policy opener at index {opener.index} names no publication",
            rule=_PENDING_POLICY,
            index=position,
        )
    state.policies[at] = replace(state.policies[at], cancelled_at_index=position)


def _state_rebind(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """Ruling 4, now charter v1.5 section 9: the policy in force governs, never
    a number the block carries.

    Normative text: *a `rebind` block is invalid unless a `guardian_policy`
    block whose `effective_at` has passed exists at a lower index on the same
    chain*, its `policy_hash` and `threshold` MUST equal that block's byte for
    byte, and `guardian_sigs` MUST carry at least `threshold` distinct entries.
    No policy in force, no guardian authority -- no default and no fallback,
    which is why the absence of the deciding input raises here rather than
    being read permissively. Section 10.3.2 gives the reason the *superseded*
    policy is not enough either: a recovery executed against it produces an
    internally valid block that section 10.7's detection story does not cover.

    **The approvals are counted, not verified, and no sentence here may say
    otherwise.** Guardian public keys are published nowhere in v1, so every
    approval lands in `ChainVerdict.unverified` and a third party can establish
    exactly three things: which policy is in force, that it was signed by the
    holder's root key, and that at least `threshold` structurally well-formed,
    distinct entries are present. It cannot establish that those entries came
    from the committed set (charter section 10, P6d part 4). The residual is
    therefore real and is not closed by anything below: on a chain carrying a
    genuine guardian policy, `threshold` self-minted keypairs execute a
    `rebind` no third party can tell from a recovery -- and section 10.5.4
    retires every device with the old root, which is a superset of the outcome
    charter v1.5 closed on `device_revoked`. It is a specification matter and
    it lives in `PENDING-FIXES.md` P6d addendum three.

    **`detail["effective_at"]` is NOT compared to the policy's, and that is a
    decision, not an open question.** It was escalated and it is settled here.

    Charter v1.5 section 9 states the comparison it wants and names two
    members: *the block's `policy_hash` and `threshold` MUST equal that policy
    block's byte for byte*. It does not name `effective_at`, and the reason is
    that the two members share a spelling and nothing else. Section 10.5.2
    fixes the `rebind` member as `quorum_at + 259200 s` -- the maturation
    instant of *this recovery* -- while the policy's is when *that policy* took
    effect. They are different quantities on different timelines.

    The evidence is decisive rather than interpretive: the specification's own
    published chain carries them a month apart. In `VECTORS.md` V15, the
    `guardian_policy` at block 2 states `effective_at 2026-08-07T12:19:52Z` and
    the `rebind` at index 11 states `effective_at 2026-09-04T15:30:00Z`.
    Charter v1.5 section 9 remarks on exactly that spread in the course of
    ruling on the no-skew boundary. A verifier that required the two to be
    byte-equal would reject V15 -- the chain the paper publishes as
    conformant -- so the comparison is not merely unrequired, it is wrong.

    FIX-ORDERS-2 Ruling 4's fourth bullet asks for it, and Part II's Ruling
    6(a) note 1 records it as implemented, stricter than the charter, and
    unable to reject a conforming chain. All three statements are false: the
    order asks for a check the charter does not, and the note's argument --
    that the comparison is safe *because* it runs against the policy the
    preceding predicate already selected -- is the error, because the selected
    policy's `effective_at` is precisely the value that differs. `policy_hash`
    already says *which commitment* and, since it is a salted commitment over
    one membership object published once, it already says *which publication*;
    `effective_at` was never carrying the second half of that pair. Ruling 4's
    other three bullets stand and are enforced above.
    """
    if detail["generation"] != state.generation + 1:
        raise ChainError(
            f"a rebind to generation {detail['generation']} from {state.generation}",
            rule="only the recovery protocol increments generation, by one",
            index=position,
        )
    if holder.root_key is None or detail["old_root_fpr"] != fingerprint(
        holder.root_key
    ):
        raise ChainError(
            "old_root_fpr is not the fingerprint of the superseded root key",
            rule="the rebind names the key it supersedes",
            index=position,
        )
    policy = state.policy_in_force(block["ts"])
    if policy is None:
        raise ChainError(
            "a rebind on a chain that has published no guardian policy in force"
            f" at {block['ts']}",
            rule=_POLICY_IN_FORCE,
            index=position,
        )
    if detail["policy_hash"] != policy.policy_hash:
        raise ChainError(
            f"policy_hash {detail['policy_hash']} is not the commitment"
            f" {policy.policy_hash} published at index {policy.index}",
            rule=_POLICY_IN_FORCE,
            index=position,
        )
    if detail["threshold"] != policy.threshold:
        raise ChainError(
            f"threshold {detail['threshold']} is not the published"
            f" {policy.threshold} of policy_seq {policy.policy_seq}",
            rule=_POLICY_IN_FORCE,
            index=position,
        )
    approvals = len(detail["guardian_sigs"])
    if approvals < policy.threshold:
        # Unreachable while the two checks above hold and `_check_rebind`'s
        # self-consistency count has run -- and kept anyway, because the rule
        # is "the quorum is measured against the published threshold" and a
        # rule that depends on two other checks staying in place is not a rule.
        raise ChainError(
            f"{approvals} guardian approvals against a published threshold"
            f" of {policy.threshold}",
            rule=_QUORUM,
            index=position,
        )
    # A `rebind` closes a RECOVERY opener only. Closing a policy opener would
    # rotate the root key on the strength of a policy publication, which is
    # the one thing the two namespaces have to be told apart for.
    opener = _close_recovery(detail, state, position, kinds=(RECOVERY_OPENER,))
    requested_at = opener.requested_at
    if detail["requested_at"] != requested_at:
        # Found by this round's sweep of Ruling 4's class, one member over:
        # `_close_recovery` has always returned the instant the chain
        # published and `_state_rebind` discarded it, so the executing block
        # could restate it. Charter section 9.5's reason applies verbatim --
        # a value the issuer would restate is a value it could restate
        # differently -- and `_state_rebind_cancelled` already reads the
        # published one for veto standing, so this was the asymmetric half.
        raise ChainError(
            f"requested_at {detail['requested_at']} is not the"
            f" {requested_at} the chain opened this recovery at",
            rule=_EXECUTES_THE_REQUEST,
            index=position,
        )
    holder.root_key = detail["new_root_key"]
    holder.learn(detail["new_root_key"])
    state.devices.clear()
    state.advisory.clear()
    state.generation = detail["generation"]


class _ChainAttesterKeys:
    """The chain's own issuer key set, shaped as an attester resolver's answer."""

    def __init__(self, key_set: "KeySet") -> None:
        self._key_set = key_set

    def select(self, key_id: str) -> "IssuerKey | None":
        return self._key_set.select(key_id) if key_id in self._key_set else None


def _anchor_score_agrees(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    after = anchors_mod.score(
        state.live_anchors(holder.root_key),
        at=block["ts"],
        ain=_subject_of(block, LEDGER_CHAIN),
        root_key=holder.root_key or "",
        revoked=state.anchor_revocations,
    )
    if (detail["score"], detail["stage"]) != (after.total, after.stage):
        raise ChainError(
            f"{block['event']} records score {detail['score']} ({detail['stage']});"
            f" the chain computes {after.total} ({after.stage}) at {block['ts']}",
            rule=_ANCHOR_SCORE,
            index=position,
        )


def _state_anchor_added(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """An anchor enters: bound to this chain, verified where it can be, scored."""
    anchor = dict(detail["anchor"])
    subject = _subject_of(block, LEDGER_CHAIN)
    if detail["issuer"] != state.issuer:
        raise ChainError(
            f"anchor_added names {detail['issuer']}; this chain's issuer is {state.issuer}",
            rule=_PREIMAGE_RULE,
            index=position,
        )
    if detail["root_key"] != holder.root_key:
        raise ChainError(
            "anchor_added.root_key is not the chain's live root key",
            rule="an anchor is bound to the root key it was attested for",
            index=position,
        )
    if duration_seconds(anchor["verified_at"], block["ts"]) < -SKEW_SECONDS:
        raise ChainError(
            "an anchor is recorded after it was verified, not before",
            rule="a block is appended after the act it records",
            index=position,
        )
    key = anchors_mod.natural_key(anchor)
    if key in state.anchors:
        raise ChainError(
            f"the anchor {key} is already active; revoke it before re-attesting it",
            rule="one active anchor per kind, attester and evidence",
            index=position,
        )
    revoked_at = state.anchor_revocations.get(key)
    if revoked_at is not None and duration_seconds(anchor["verified_at"], revoked_at) >= 0:
        raise ChainError(
            f"the anchor {key} was revoked at {revoked_at}; a revoked anchor is"
            " re-attested, never re-added",
            rule="a revocation is not undone by replaying what it revoked",
            index=position,
        )
    offline = anchor["kind"] == "vouch" or anchors_mod.card_mod.is_onion_issuer(
        anchor["attester"]
    )
    own = anchor["attester"] == state.issuer and state.key_set is not None
    if offline or own:
        resolver = (
            (lambda _attester: _ChainAttesterKeys(state.key_set)) if own else None
        )
        try:
            anchors_mod.verify_anchor(
                anchor,
                ain=subject,
                issuer=detail["issuer"],
                root_key=detail["root_key"],
                resolver=resolver,
            )
        except AidaIdError as exc:
            raise ChainError(
                f"anchor_added.detail.anchor: {exc.message}",
                rule=exc.rule,
                index=position,
            ) from exc
    else:
        # Another node's attestation: its key is that node's business, and a
        # chain carries no key set but its own issuer's. Recorded, not trusted.
        state.unverified.append(f"{position}.anchor.sig")
    state.anchors[key] = (anchor, detail["root_key"])
    _anchor_score_agrees(block, detail, holder, state, position)


def _state_anchor_revoked(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    """An anchor leaves: it must be active, and the score after is recomputed."""
    key = (detail["kind"], detail["attester"], detail["evidence"])
    if key not in state.anchors:
        raise ChainError(
            f"anchor_revoked names {key}, which is not an active anchor on this chain",
            rule="a revocation names something the chain added",
            index=position,
        )
    anchor, _bound = state.anchors.pop(key)
    if duration_seconds(anchor["verified_at"], detail["revoked_at"]) < 0:
        raise ChainError(
            "an anchor is revoked after it was verified",
            rule="a revocation follows what it revokes",
            index=position,
        )
    state.anchor_revocations[key] = detail["revoked_at"]
    _anchor_score_agrees(block, detail, holder, state, position)


_STATE_RULES: Mapping[
    str,
    Callable[
        [Mapping[str, Any], Mapping[str, Any], HolderKeys, _ChainState, int], None
    ],
] = {
    # handler(block, detail, holder, state, position) -> None. Every handler
    # takes the block, not only the two that read its `ts`: a table with two
    # shapes is how a rule comes to be added without seeing the state it needs.
    "binding": _state_binding,
    "device_added": _state_device_added,
    "device_revoked": _state_device_revoked,
    "login": _state_login,
    "guardian_policy": _state_guardian_policy,
    "rebind_requested": _state_rebind_requested,
    "rebind_cancelled": _state_rebind_cancelled,
    "rebind": _state_rebind,
    "anchor_added": _state_anchor_added,
    "anchor_revoked": _state_anchor_revoked,
}


# --------------------------------------------------------------------------
# the issuer key-history chain
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeychainVerdict:
    """A verified key-history chain and the key set it attests."""

    subject: str
    tip_index: int
    tip_hash: str
    key_set: KeySet

    @property
    def key_chain_tip(self) -> str:
        """The value the well-known document publishes as `key_chain_tip`."""
        return self.tip_hash


def verify_keychain(
    blocks: Sequence[Mapping[str, Any]], *, subject: str | None = None
) -> KeychainVerdict:
    """Verify an issuer key-history chain and return the key set it attests.

    Old key signs new: an `issuer_key_added` after genesis MUST be signed by a
    key already active and MUST NOT sign itself in. Genesis is identified
    structurally -- `(i == 0) == (prev_hash == "0"x64)` -- and its
    `self_signed` declaration is then checked against `issuer_key_id ==
    FPR(detail.public_key)` and against the signature itself, never trusted.
    """
    if not blocks:
        raise ChainError("a key-history chain without genesis is invalid", rule=_GENESIS)
    key_set = KeySet()
    genesis = blocks[0]
    _check_block_shape(genesis, KEYCHAIN)
    check_detail_members(genesis, KEYCHAIN)
    _check_genesis(genesis, 0, KEYCHAIN)
    genesis_key = IssuerKey(
        key_id=genesis["detail"]["key_id"],
        public_key=genesis["detail"]["public_key"],
        alg=genesis["detail"]["alg"],
        not_before=genesis["detail"]["not_before"],
    )
    if not keys_mod.verify(
        genesis_key.public_key,
        genesis["sig"],
        KEYCHAIN.tag,
        block_body(genesis, KEYCHAIN),
        signer=KEYCHAIN.block_signer,
    ):
        raise ChainError(
            "genesis does not verify under the key it declares",
            rule="a self-signed genesis is proven by structure, not by a flag",
            index=0,
        )
    key_set.add(genesis_key)

    verdict = verify_chain(
        blocks,
        key_set=key_set,
        subject=subject,
        spec=KEYCHAIN,
        on_verified=lambda position, block: _apply_keychain_event(
            block, position, key_set
        ),
    )
    return KeychainVerdict(
        subject=verdict.subject,
        tip_index=verdict.tip_index,
        tip_hash=verdict.tip_hash,
        key_set=key_set,
    )


def _apply_keychain_event(
    block: Mapping[str, Any], position: int, key_set: KeySet
) -> None:
    detail = block["detail"]
    event = block["event"]
    if event == "issuer_key_added":
        if position == 0:
            return
        if block["issuer_key_id"] == detail["key_id"]:
            raise ChainError(
                "only genesis is self-signed; a later key is signed by the key"
                " active immediately before it",
                rule="old key signs new",
                index=position,
            )
        if detail["key_id"] in key_set:
            raise ChainError(
                f"{detail['key_id']} is added twice", rule="duplicate key_id is fatal",
                index=position,
            )
        key_set.add(
            IssuerKey(
                key_id=detail["key_id"],
                public_key=detail["public_key"],
                alg=detail["alg"],
                not_before=detail["not_before"],
            )
        )
        return
    key = key_set.select(detail["key_id"])
    if event == "issuer_key_retired":
        key_set.replace(replace(key, status="retired", not_after=detail["not_after"]))
    elif event == "issuer_key_revoked":
        key_set.replace(
            replace(key, status="revoked", revoked_at=detail["revoked_at"])
        )


def make_keychain_block(
    *,
    index: int,
    subject: str,
    issuer_key_id: str,
    event: str,
    detail: Mapping[str, Any],
    ts: str,
    prev_hash: str,
) -> dict[str, Any]:
    """Build an unsealed key-history block body."""
    return make_block(
        index=index,
        subject=subject,
        issuer_key_id=issuer_key_id,
        event=event,
        detail=detail,
        ts=ts,
        prev_hash=prev_hash,
        spec=KEYCHAIN,
    )


# --------------------------------------------------------------------------
# checkpoints
# --------------------------------------------------------------------------


def make_checkpoint(
    *,
    subject: str,
    index: int,
    tip_hash: str,
    ts: str,
    issuer_key_id: str,
    issuer: str | None = None,
    spec: ChainSpec = LEDGER_CHAIN,
) -> dict[str, Any]:
    """Build an unsigned checkpoint over a chain prefix.

    `index` and `tip_hash` together say *this chain has index + 1 blocks and
    ends here*, which is the only reason tail truncation is ever detectable.
    """
    checkpoint: dict[str, Any] = {
        spec.subject_member: subject,
        "index": index,
        "issuer_key_id": issuer_key_id,
        "tip_hash": tip_hash,
        "ts": ts,
    }
    if "issuer" in spec.checkpoint_members:
        if issuer is None:
            raise ChainError(
                "issuer is REQUIRED so a checkpoint is attributable from inside"
                " its own signed bytes",
                rule="checkpoints carry issuer and issuer_key_id",
            )
        checkpoint["issuer"] = issuer
    return checkpoint


def seal_checkpoint(
    checkpoint: Mapping[str, Any], key: SigningKey, spec: ChainSpec = LEDGER_CHAIN
) -> dict[str, Any]:
    """Sign a checkpoint; the signature covers everything except `sig`."""
    body = {name: checkpoint[name] for name in checkpoint if name != "sig"}
    sealed = dict(body)
    sealed["sig"] = key.sign(spec.checkpoint_tag, body, signer=spec.checkpoint_signer)
    return sealed


def checkpoint_for(
    blocks: Sequence[Mapping[str, Any]],
    *,
    key: SigningKey,
    issuer_key_id: str,
    ts: str | None = None,
    issuer: str | None = None,
    index: int | None = None,
    spec: ChainSpec = LEDGER_CHAIN,
) -> dict[str, Any]:
    """Build and sign a checkpoint over a prefix of `blocks`."""
    if not blocks:
        raise ChainError("there is no prefix of an empty chain to commit to", rule=_GENESIS)
    at = blocks[-1]["index"] if index is None else index
    if not 0 <= at < len(blocks):
        raise ChainError(
            f"index {at} is outside the chain's {len(blocks)} blocks", rule=_POSITION
        )
    return seal_checkpoint(
        make_checkpoint(
            subject=_subject_of(blocks[at], spec),
            index=at,
            tip_hash=blocks[at]["hash"],
            ts=ts or now_ts(),
            issuer_key_id=issuer_key_id,
            issuer=issuer,
            spec=spec,
        ),
        key,
        spec,
    )


def verify_checkpoint(
    checkpoint: Mapping[str, Any],
    *,
    key_set: KeySet,
    subject: str | None = None,
    spec: ChainSpec = LEDGER_CHAIN,
) -> IssuerKey:
    """Verify a checkpoint's member set, key status, window and signature."""
    if not isinstance(checkpoint, dict):
        raise ChainError("a checkpoint is a JSON object", rule="closed member set")
    expected = frozenset(spec.checkpoint_members) | {"sig"}
    if frozenset(checkpoint) != expected:
        raise ChainError(
            f"a checkpoint is exactly {sorted(expected)}, got {sorted(checkpoint)}",
            rule="closed member set",
        )
    for name, value in checkpoint.items():
        _check_member(name, value, f"checkpoint.{name}")
    if spec.subject_member == "ain":
        _ain_value(checkpoint["ain"], "checkpoint.ain")
    if subject is not None and checkpoint[spec.subject_member] != subject:
        raise ChainError(
            f"checkpoint is for {checkpoint[spec.subject_member]!r}, not {subject!r}",
            rule="a checkpoint a verifier cannot attribute is not evidence",
        )
    key = key_set.check(checkpoint["issuer_key_id"], checkpoint["ts"])
    body = {name: value for name, value in checkpoint.items() if name != "sig"}
    if not keys_mod.verify(
        key.public_key,
        checkpoint["sig"],
        spec.checkpoint_tag,
        body,
        signer=spec.checkpoint_signer,
    ):
        raise ChainError(
            f"checkpoint signature does not verify under {key.key_id}",
            rule="a checkpoint is the issuer's signed commitment",
        )
    return key


# --------------------------------------------------------------------------
# the withdrawal notice (charter v1.6 section 9.13)
# --------------------------------------------------------------------------

_WITHDRAWAL_RULE = "a withdrawal notice is the issuer's signed lawful erasure"
_WITHDRAWN_RETIRED = "a withdrawn AIN is retired, not released"

WITHDRAWAL_MEMBERS: tuple[str, ...] = REGISTRY[TAG_WITHDRAWAL].members
"""`{ain, issuer, issuer_key_id, withdrawn_at}` -- four members, closed.

**No chain-derived value, and this is the reason rather than an oversight.**
A block hash is an unsalted commitment to the very data being erased, so a
notice preserving a `tip_hash` or an `index` would preserve a confirmable
commitment to it. The cost is that a verifier cannot confirm the erased prefix
was consistent with its pin, which is the correct trade: after erasure there
is nothing left to be consistent with. **Do not add one for convenience.**
"""


@dataclass(frozen=True)
class WithdrawalNotice:
    """A verified withdrawal notice: the four signed members plus `sig`.

    Charter v1.6 section 9.13. Sections 9.9 and 9.10 exist so that a chain
    which suddenly gets shorter or vanishes looks like an attack -- and erasing
    a chain makes it suddenly get shorter or vanish. Without this object a
    verifier built on this library reads a *lawful* erasure as issuer
    misbehaviour, fires a fork alarm, and stops issuing receipts against an
    issuer that did the right thing. That is the defect section 9.13 was added
    to fix, and until this round the whole of it was a normative MUST with no
    code behind it.

    **It is not a tombstone block.** Appending a twelfth event erases nothing
    and adds a permanent public record that this person asked to be forgotten,
    which is worse than doing nothing. The ledger event vocabulary did not grow
    for it: it stood at **eleven** then, and the **thirteen** of charter v1.7
    are those eleven plus `anchor_added` and `anchor_revoked` -- none of them a
    withdrawal.

    **Withdrawal is final in v1.** There is no un-withdrawal, for the reason
    that refused `device_reinstated`, `rebind_matured` and `logout`: an issuer
    willing to publish a bogus withdrawal is willing to withhold its reversal,
    so the reversal buys no detection at the cost of a tag and a version-bump
    precedent.

    **It is not a claim that copies elsewhere have gone** (section 12.3 R14).
    """

    ain: str
    issuer: str
    issuer_key_id: str
    withdrawn_at: str
    sig: str


def withdrawal_statement(
    *, ain: str, issuer: str, issuer_key_id: str, withdrawn_at: str
) -> dict[str, Any]:
    """Build the unsigned four-member statement, member-checked."""
    statement = {
        "ain": _ain_value(ain, "withdrawal.ain"),
        "issuer": _locator(issuer, "withdrawal.issuer"),
        "issuer_key_id": _fingerprint(issuer_key_id, "withdrawal.issuer_key_id"),
        "withdrawn_at": _ts(withdrawn_at, "withdrawal.withdrawn_at"),
    }
    check_members(TAG_WITHDRAWAL, statement)
    return statement


def sign_withdrawal(issuer_key: SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign a withdrawal statement under `aida-id.v1.withdrawal`."""
    check_members(TAG_WITHDRAWAL, statement)
    return issuer_key.sign(TAG_WITHDRAWAL, statement, signer=Signer.ISSUER_KEY)


def is_withdrawal(document: object) -> bool:
    """True when this object's member set is a withdrawal notice's.

    The notice is published **at the checkpoint path, in place of the
    checkpoint** -- no new endpoint and no new path literal -- so a reader has
    to tell the two apart from the object alone. Section 2's closure rule makes
    that decidable: they share only `ain` and `issuer_key_id`. A reader MUST
    verify under the tag matching the member set it found and MUST reject an
    object matching neither, which is what `verify_withdrawal` and
    `verify_checkpoint` between them do.
    """
    return isinstance(document, dict) and frozenset(document) == frozenset(
        WITHDRAWAL_MEMBERS
    ) | {"sig"}


def verify_withdrawal(
    document: Mapping[str, Any],
    *,
    key_set: KeySet,
    subject: str | None = None,
    now: str | None = None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> WithdrawalNotice:
    """Verify a withdrawal notice, or raise. Never returns a failed verdict.

    In order: the closed member set (which is also what tells it from a
    checkpoint), member typing, the subject when the caller names one, the
    signing key's **status and window** at `withdrawn_at` under section
    8.2.1.1's window rule and section 9.3's status rule -- a `revoked` key
    verifies nothing, ever -- and the signature.

    The key MUST be reachable from the verifier's pin through the key-history
    chain, and that is what passing a `key_set` built by `verify_keychain`
    means here; this function will not resolve a key any other way. The
    standard is a checkpoint's, and it is required because the notice
    instructs a verifier to *forget*: a forged one would drop a pin and let an
    issuer equivocate unwatched. It grants no new power to whoever holds the
    issuer key, who already signs every block on the chain, which is why no
    stronger authorization is specified.

    `now` additionally refuses a notice dated in the future beyond the skew
    tolerance, and **it defaults to this reader's own clock rather than to
    None**, so the refusal runs on every call. It was optional, on the reasoning
    that section 9.13 fixes the rejection rule on the key's window and not on
    the reader's clock -- which is true of the *rule* and was false of the
    *code*: the check was written, and omitting one argument removed it in
    silence. A clock is not a policy input the way a trust store is, because
    there is always a real one, so the safe form here is a default and not a
    raise: nothing a past-dated notice can do is refused by it, and a notice
    dated a year ahead -- which is what an issuer would write to pre-authorize
    dropping a pin it has not yet earned the right to drop -- no longer depends
    on the caller having remembered.
    """
    # The tolerance has a ceiling for the same reason the clock got a default:
    # the future-dating refusal below is the check, and a keyword that widens
    # it removes exactly what defaulting the clock restored. A notice dated a
    # year ahead is what an issuer would write to pre-authorize dropping a pin
    # it has not yet earned the right to drop, and `tolerance_seconds=10**9`
    # accepts one. Tightening to 0 is legal and is the strict reading.
    require_bounded(
        tolerance_seconds,
        "tolerance_seconds",
        SKEW_SECONDS,
        why=(
            "it is the whole of the future-dating refusal on withdrawn_at;"
            " widened, a notice dated a year ahead verifies and drops a pin"
            " before the issuer has the right to drop it"
        ),
    )
    if not is_withdrawal(document):
        present = sorted(document) if isinstance(document, dict) else document
        raise ChainError(
            f"a withdrawal notice is exactly"
            f" {sorted(frozenset(WITHDRAWAL_MEMBERS) | {'sig'})}, got {present}",
            rule="closed member set",
        )
    for name, value in document.items():
        _check_member(name, value, f"withdrawal.{name}")
    _ain_value(document["ain"], "withdrawal.ain")
    if subject is not None and document["ain"] != subject:
        raise ChainError(
            f"withdrawal is for {document['ain']!r}, not {subject!r}",
            rule="a notice a verifier cannot attribute is not evidence",
        )
    if now is None:
        reference = now_ts()
    elif is_canonical_ts(now):
        reference = now
    else:
        raise ChainError(
            f"now is a canonical RFC 3339 instant, got {now!r}",
            rule=_WITHDRAWAL_RULE,
        )
    if duration_seconds(document["withdrawn_at"], reference) < -tolerance_seconds:
        raise ChainError(
            f"withdrawn_at {document['withdrawn_at']} is in the future at {reference}",
            rule=_WITHDRAWAL_RULE,
        )
    key = key_set.check(document["issuer_key_id"], document["withdrawn_at"])
    body = {name: document[name] for name in WITHDRAWAL_MEMBERS}
    if not keys_mod.verify(
        key.public_key,
        document["sig"],
        TAG_WITHDRAWAL,
        body,
        signer=Signer.ISSUER_KEY,
    ):
        raise ChainError(
            f"withdrawal signature does not verify under {key.key_id}",
            rule=_WITHDRAWAL_RULE,
        )
    return WithdrawalNotice(
        ain=document["ain"],
        issuer=document["issuer"],
        issuer_key_id=document["issuer_key_id"],
        withdrawn_at=document["withdrawn_at"],
        sig=document["sig"],
    )


# --------------------------------------------------------------------------
# the consistency rule
# --------------------------------------------------------------------------


class Consistency(str, Enum):
    """What a fetched checkpoint or chain says about a remembered pin."""

    EXTENDED = "extension confirmed"
    UNCHANGED = "heartbeat, same tip"
    UNCONFIRMED = "longer, but no chain to confirm the extension"
    UNAVAILABLE = "nothing retrievable"
    ALARM_ROLLBACK = "alarm: rollback or tail truncation"
    ALARM_FORK = "alarm: fork at the pinned index"
    ALARM_REWRITE = "alarm: history rewritten beneath a longer chain"

    @property
    def is_alarm(self) -> bool:
        return self.name.startswith("ALARM")

    @property
    def advances_pin(self) -> bool:
        return self is Consistency.EXTENDED


@dataclass(frozen=True)
class Pin:
    """The most recent checkpoint a verifier accepted for `(issuer, ain)`.

    `issuer_key_id` is retained because the key-revocation exception to "pins
    only ever advance" cannot be evaluated without knowing which key signed
    the pinned checkpoint.
    """

    issuer: str
    subject: str
    index: int
    tip_hash: str
    ts: str
    issuer_key_id: str
    sig: str

    @classmethod
    def from_checkpoint(
        cls, checkpoint: Mapping[str, Any], *, issuer: str | None = None,
        spec: ChainSpec = LEDGER_CHAIN,
    ) -> "Pin":
        """Build the pin a verifier keeps, from a checkpoint it has verified.

        **A stated expectation is a check, not a fallback.** This read
        `checkpoint.get("issuer", issuer)`, so a caller that named the issuer it
        was asking about was silently overruled whenever the document carried
        one -- which a per-AIN checkpoint always does, `issuer` being one of its
        six closed members. A pin is the record a verifier keeps *about* an
        issuer, so a pin filed under a locator the reader never asked about is
        the equivocation the pin exists to detect, recorded as agreement. Where
        both are present they MUST agree; where only one is, it is the answer.
        """
        stated = checkpoint.get("issuer")
        if isinstance(stated, str) and isinstance(issuer, str) and stated != issuer:
            raise ChainError(
                f"the checkpoint names {stated!r}, not the {issuer!r} this pin"
                " was asked about",
                rule="pins are per (issuer, subject)",
            )
        locator = stated if isinstance(stated, str) else issuer
        if not isinstance(locator, str):
            raise ChainError(
                "a pin needs an issuer locator", rule="pins are per (issuer, subject)"
            )
        return cls(
            issuer=locator,
            subject=checkpoint[spec.subject_member],
            index=checkpoint["index"],
            tip_hash=checkpoint["tip_hash"],
            ts=checkpoint["ts"],
            issuer_key_id=checkpoint["issuer_key_id"],
            sig=checkpoint["sig"],
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "subject": self.subject,
            "index": self.index,
            "tip_hash": self.tip_hash,
            "ts": self.ts,
            "issuer_key_id": self.issuer_key_id,
            "sig": self.sig,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "Pin":
        """Read a stored pin, refusing a truncated record in this package's terms.

        `raw[name]` raised a bare `KeyError` on a record that was valid JSON,
        was an object, and was missing a member -- and `KeyError` is not an
        `AidaIdError`, so it escaped the `except AidaIdError` every caller of
        `read_pin` wrote. Same shape as C-1's `door.py:420`, a file away.
        """
        return cls(
            **{
                name: require_member(raw, name, record="checkpoint pin")
                for name in cls.__dataclass_fields__
            }
        )


@dataclass(frozen=True)
class ConsistencyResult:
    """A verdict, the pin to keep, and why."""

    verdict: Consistency
    pin: Pin
    detail: str = ""

    @property
    def is_alarm(self) -> bool:
        return self.verdict.is_alarm

    def require_consistent(self) -> "ConsistencyResult":
        """Raise on an alarm; on alarm a verifier MUST NOT issue a receipt."""
        if self.is_alarm:
            raise ChainError(self.detail or self.verdict.value, rule=_PIN_ADVANCES)
        return self


def _observation_is_about(
    pin: Pin, document: Mapping[str, Any], spec: ChainSpec, what: str
) -> None:
    """Refuse an observation that is not about the pair this pin names.

    The comparison below is entirely on `index` and `tip_hash`, and it never
    asked whether the document in front of it was about the pin's own subject
    -- so a checkpoint fetched for the wrong AIN, or served for one, reached
    `ALARM_FORK` or `ALARM_ROLLBACK` and recorded an accusation against an
    issuer that had done nothing. The hash chain makes a false *pass*
    unreachable (`EXTENDED` requires the observed blocks to carry this pin's
    own tip at this pin's own index), so this was never a forgery; it was a
    misattributed alarm, which for a mechanism whose entire output is an
    accusation is the failure that matters. An observation whose subject is
    absent is refused for the same reason a lock record with no token proves no
    ownership: absence is not agreement.
    """
    subject = document.get(spec.subject_member)
    if not isinstance(subject, str) or subject != pin.subject:
        raise ChainError(
            f"this {what} is for {subject!r}, not the {pin.subject!r} this pin"
            " names; a pin is per (issuer, subject) and an observation about"
            " another subject is not evidence about this one",
            rule="pins are per (issuer, subject)",
        )
    locator = document.get("issuer")
    if isinstance(locator, str) and locator != pin.issuer:
        raise ChainError(
            f"this {what} names {locator!r}, not the {pin.issuer!r} this pin"
            " names",
            rule="pins are per (issuer, subject)",
        )


def check_consistency(
    pin: Pin,
    *,
    checkpoint: Mapping[str, Any] | None = None,
    blocks: Sequence[Mapping[str, Any]] | None = None,
    spec: ChainSpec = LEDGER_CHAIN,
) -> ConsistencyResult:
    """Compare a fetched checkpoint, or a fetched chain, against the pin.

    A tip below the pinned index is an alarm, not a silent accept -- which is
    the whole of v1's truncation evidence, and why it works only once a
    checkpoint covering the truncated tip has been published and compared.
    Passing `blocks` alone treats the chain's own tip as the observation, so a
    truncated chain served without a fresh checkpoint is caught too.

    **Both absent is a real state and is deliberately not an alarm**, so it is
    written down rather than left for a reader to infer: an issuer that cannot
    be reached is the ordinary case, and a verifier that alarmed on it would
    alarm every time a network failed. `UNAVAILABLE` retains the pin, advances
    nothing, clears nothing and passes `require_consistent` -- it is the
    absence of evidence, reported as such and distinguishable from every other
    verdict, which is the same shape as `card.Outcome.UNEVALUATED`. What it
    must never become is a *silent* pass: the verdict is on the result, a
    caller that renders it sees it, and the pin it returns is the pin it was
    given.
    """
    if checkpoint is not None:
        _observation_is_about(pin, checkpoint, spec, "checkpoint")
        observed_index = checkpoint["index"]
        observed_tip = checkpoint["tip_hash"]
        source = "checkpoint"
    elif blocks:
        for position, block in enumerate(blocks):
            _observation_is_about(pin, block, spec, f"block {position}")
        observed_index = len(blocks) - 1
        observed_tip = blocks[-1]["hash"]
        source = "chain"
    else:
        return ConsistencyResult(
            Consistency.UNAVAILABLE, pin, "nothing retrievable; the pin is retained"
        )

    if observed_index < pin.index:
        return ConsistencyResult(
            Consistency.ALARM_ROLLBACK,
            pin,
            f"{source} index {observed_index} is below the pinned {pin.index}:"
            " the tail was truncated or the chain rolled back",
        )
    if observed_index == pin.index:
        if observed_tip != pin.tip_hash:
            return ConsistencyResult(
                Consistency.ALARM_FORK,
                pin,
                f"two tips at index {pin.index}: {pin.tip_hash} and {observed_tip}",
            )
        return ConsistencyResult(Consistency.UNCHANGED, pin, "same tip, same index")
    if blocks is None:
        return ConsistencyResult(
            Consistency.UNCONFIRMED,
            pin,
            "a longer checkpoint with no chain to confirm the extension;"
            " the pin MUST NOT advance",
        )
    if len(blocks) <= pin.index or blocks[pin.index]["hash"] != pin.tip_hash:
        return ConsistencyResult(
            Consistency.ALARM_REWRITE,
            pin,
            f"the block at position {pin.index} does not carry the pinned hash",
        )
    advanced = replace(
        pin,
        index=observed_index,
        tip_hash=observed_tip,
        ts=checkpoint["ts"] if checkpoint is not None else blocks[-1]["ts"],
        issuer_key_id=(
            checkpoint["issuer_key_id"] if checkpoint is not None else pin.issuer_key_id
        ),
        sig=checkpoint["sig"] if checkpoint is not None else pin.sig,
    )
    return ConsistencyResult(Consistency.EXTENDED, advanced, "extension confirmed")


def pin_survives_revocation(
    pin: Pin, *, revoked_key_id: str, compromised_at: str
) -> bool:
    """False when the pin MUST be invalidated and re-established.

    The one exception to "pins only ever advance": a pin supported by a key
    revoked at or before the pin's own timestamp is an attacker's forgery
    waiting to fire a fork alarm against the honest issuer.
    """
    if pin.issuer_key_id != revoked_key_id:
        return True
    return duration_seconds(compromised_at, pin.ts) < 0


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------


def _store_subject(subject: str, spec: ChainSpec = LEDGER_CHAIN) -> str:
    """Normalize a subject arriving from a caller into its canonical form.

    A store key is not a signed value, so this is the normalize-out side of
    the rule: sloppy input is normalized here, once, at the boundary, and
    everything downstream -- the path, the block, the comparison -- sees only
    the canonical string.
    """
    if spec is not LEDGER_CHAIN:
        return _locator(subject, "subject")
    if not isinstance(subject, str):
        raise ChainError(f"an AIN is a string, got {type(subject).__name__}", rule=_WHITELIST)
    try:
        canonical = ain_mod.normalize(subject)
    except EncodingError as exc:
        raise ChainError(f"{subject!r} is not an AIN: {exc.message}", rule=_WHITELIST) from exc
    if not ain_mod.validate(canonical):
        raise ChainError(
            f"{canonical} fails its check character", rule="the check character holds"
        )
    return canonical


def _subject_filename(subject: str) -> str:
    """A canonical AIN names its own file; anything else is slugged."""
    try:
        return _store_subject(subject)
    except ChainError:
        return store_slug(_locator(subject, "subject"))


@contextmanager
def _exclusive(path: Path, timeout: float = 10.0) -> Iterator[None]:
    """Serialize appends to one chain; two writers at one tip is a fork.

    The lock itself lives in `store.exclusive_lock`, which records the holder's
    pid and the instant it was taken and breaks a lock whose holder is long
    gone. A bare `O_EXCL` file with no owner and no timestamp -- what this was
    -- turns a process that dies mid-append into a permanent, silent denial of
    service on one identity, so the staleness rule is not reimplemented here.
    """
    try:
        with store_mod.exclusive_lock(path, timeout=timeout):
            yield
    except PolicyError as exc:
        raise LedgerWriteError(exc.message, rule=_FAIL_CLOSED) from exc


def _append_durably(path: Path, line: bytes) -> None:
    """Append one line and fsync it, or leave the file exactly as it was."""
    path.parent.mkdir(parents=True, exist_ok=True)
    before = path.stat().st_size if path.exists() else 0
    try:
        with open(path, "ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        _rollback(path, before)
        raise LedgerWriteError(
            f"could not append to {path}: {exc}", rule=_FAIL_CLOSED
        ) from exc
    if hasattr(os, "O_DIRECTORY"):
        try:
            directory = os.open(path.parent, os.O_DIRECTORY)
        except OSError as exc:
            raise LedgerWriteError(
                f"could not fsync {path.parent}: {exc}", rule=_FAIL_CLOSED
            ) from exc
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def _rollback(path: Path, size: int) -> None:
    try:
        with open(path, "r+b") as handle:
            handle.truncate(size)
    except OSError:
        pass


def _write_json_durably(path: Path, obj: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = store_mod.unique_temp_name(path)
    try:
        with open(temporary, "wb") as handle:
            handle.write(canonicalize(obj))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise LedgerWriteError(
            f"could not write {path}: {exc}", rule=_FAIL_CLOSED
        ) from exc


class LedgerStore:
    """Per-AIN chain files, key-history chains, checkpoints and pins on disk.

    The root is configurable and has no compiled-in absolute path. Every write
    is fail-closed: an append that cannot be flushed raises, so the operation
    that requested the block fails with it rather than succeeding over a chain
    that does not record it.

    `serving` is the deployment's declaration of how it serves these chains,
    and it is what makes charter section 9.5's `login` prohibition a rule this
    library can enforce rather than a sentence in a `note`. **Absence is not a
    permission.** An undeclared store refuses a `login` append exactly as a
    `"public"` one does, because a deployment that has not said how it serves
    its chains has not said it does not serve them to unauthenticated readers.
    It is `None` by default rather than `"authenticated"` for that reason: a
    default that permits is the shape where a check disappears instead of
    failing, and this round exists because of three of them.

    Only the `login` event is affected. The other ten are recorded whatever the
    declaration says, so an existing deployment that never emits a `login`
    block needs no edit -- which is why this is a keyword with a refusing
    default rather than a required constructor argument that would break every
    caller in order to reach one of them.
    """

    __slots__ = ("layout", "serving")

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        serving: str | None = None,
    ) -> None:
        self.layout = StoreLayout.at(root)
        self.serving = None if serving is None else require_serving(serving)

    def __repr__(self) -> str:
        declared = "" if self.serving is None else f", serving={self.serving!r}"
        return f"LedgerStore({os.fspath(self.root)!r}{declared})"

    def _refuse_unserved_login(self, event: object) -> None:
        """Charter section 9.5's prohibition, on both writers.

        The rule is checked before anything is built, hashed or signed: it is a
        refusal about the deployment's configuration and not about the block,
        so nothing is spent discovering it.
        """
        if event != LOGIN_EVENT:
            return
        if self.serving == SERVING_AUTHENTICATED:
            return
        undeclared = self.serving is None
        raise PolicyError(
            "this store declares no serving mode, so it cannot record a login"
            " block; pass serving='authenticated' if these chains are not"
            " served to unauthenticated readers"
            if undeclared
            else "this store serves its chains to unauthenticated readers, and"
            " charter section 9.5 forbids a login block on such a chain",
            rule=_SERVING,
        )

    @property
    def root(self) -> Path:
        """The one configured root; every path below hangs off it."""
        return self.layout.root

    # -- locations ---------------------------------------------------------

    def chain_path(self, ain: str) -> Path:
        """The file holding one AIN's chain, named by its canonical AIN."""
        return self.layout.ledger / f"{_store_subject(ain)}.chain"

    def keychain_path(self, subject: str) -> Path:
        return self.layout.keychain / f"{store_slug(_locator(subject, 'subject'))}.chain"

    def checkpoint_path(self, ain: str) -> Path:
        return self.layout.checkpoints / f"{_store_subject(ain)}.json"

    def pin_path(self, issuer: str, subject: str) -> Path:
        return self.layout.pins / store_slug(issuer) / f"{_subject_filename(subject)}.json"

    def path_for(self, subject: str, spec: ChainSpec = LEDGER_CHAIN) -> Path:
        """The chain file for a subject under either chain type."""
        if spec is LEDGER_CHAIN:
            return self.chain_path(subject)
        return self.keychain_path(subject)

    # -- reading -----------------------------------------------------------

    def read(
        self, subject: str, spec: ChainSpec = LEDGER_CHAIN
    ) -> list[dict[str, Any]]:
        """Every block of a chain, oldest first; a malformed line is fatal."""
        return _read_chain_file(self.path_for(subject, spec))

    def read_keychain(self, subject: str) -> list[dict[str, Any]]:
        return _read_chain_file(self.keychain_path(subject))

    def tip(self, subject: str, spec: ChainSpec = LEDGER_CHAIN) -> tuple[int, str]:
        """`(index, hash)` of the last block, or `(-1, ZERO_HASH)` when empty."""
        blocks = self.read(subject, spec)
        if not blocks:
            return -1, ZERO_HASH
        return blocks[-1]["index"], blocks[-1]["hash"]

    # -- appending ---------------------------------------------------------

    def append(
        self,
        subject: str,
        event: str,
        detail: Mapping[str, Any],
        *,
        key: SigningKey,
        issuer_key_id: str | None = None,
        ts: str | None = None,
        spec: ChainSpec = LEDGER_CHAIN,
    ) -> dict[str, Any]:
        """Build, sign and durably append one block; anything else raises.

        The whole operation runs under an exclusive lock, because two appends
        computing `prev_hash` from the same tip produce two blocks at one
        index -- a fork the issuer created by accident and indistinguishable
        on the wire from one created on purpose.

        The genesis predicate is checked here against the index this call just
        computed, not only at verify time. A writer that can build a chain its
        own verifier refuses to read makes the damage unrecoverable, because
        the ledger is append-only and there is no block that undoes one.

        A `login` block additionally needs this store to have declared that its
        chains are not served to unauthenticated readers (section 9.5); the
        refusal is first, so a forbidden block costs no signature and no lock.
        """
        if spec is LEDGER_CHAIN:
            self._refuse_unserved_login(event)
        subject = _store_subject(subject, spec)
        path = self.path_for(subject, spec)
        with _exclusive(path):
            blocks = _read_chain_file(path)
            index = len(blocks)
            prev_hash = blocks[-1]["hash"] if blocks else ZERO_HASH
            stamp = ts or now_ts()
            if blocks and duration_seconds(blocks[-1]["ts"], stamp) < 0:
                raise ChainError(
                    f"ts {stamp} precedes the tip's {blocks[-1]['ts']}", rule=_MONOTONIC
                )
            body = make_block(
                index=index,
                subject=subject,
                issuer_key_id=issuer_key_id or key.fingerprint,
                event=event,
                detail=detail,
                ts=stamp,
                prev_hash=prev_hash,
                spec=spec,
            )
            _check_genesis(body, index, spec)
            block = seal_block(body, key, spec)
            _append_durably(path, canonicalize(block) + b"\n")
        return block

    def append_block(
        self, block: Mapping[str, Any], *, spec: ChainSpec = LEDGER_CHAIN
    ) -> dict[str, Any]:
        """Append an already-sealed block, refusing one that does not link.

        Section 9.5's `login` prohibition is checked here too. A rule one
        writer enforces and the other does not is a rule with a door beside
        it, and this class has two writers.
        """
        _check_block_shape(block, spec)
        if spec is LEDGER_CHAIN:
            self._refuse_unserved_login(block.get("event"))
        path = self.path_for(_subject_of(block, spec), spec)
        with _exclusive(path):
            blocks = _read_chain_file(path)
            expected_prev = blocks[-1]["hash"] if blocks else ZERO_HASH
            if block["index"] != len(blocks) or block["prev_hash"] != expected_prev:
                raise ChainError(
                    f"block {block['index']} does not extend a chain of"
                    f" {len(blocks)} blocks",
                    rule=_LINK,
                )
            if block["hash"] != block_hash(block, spec):
                raise ChainError("hash does not match the block", rule=_LINK)
            _check_genesis(block, block["index"], spec)
            _append_durably(path, canonicalize(block) + b"\n")
        return dict(block)

    # -- verification ------------------------------------------------------

    def verify(
        self,
        subject: str,
        *,
        key_set: KeySet,
        spec: ChainSpec = LEDGER_CHAIN,
        **options: Any,
    ) -> ChainVerdict:
        """Read and verify a stored chain in one step."""
        canonical = _store_subject(subject, spec)
        return verify_chain(
            self.read(canonical, spec),
            key_set=key_set,
            subject=canonical,
            spec=spec,
            **options,
        )

    # -- checkpoints and pins ---------------------------------------------

    def write_checkpoint(
        self, checkpoint: Mapping[str, Any], spec: ChainSpec = LEDGER_CHAIN
    ) -> Path:
        subject = checkpoint[spec.subject_member]
        path = (
            self.checkpoint_path(subject)
            if spec is LEDGER_CHAIN
            else self.layout.keychain / f"{store_slug(subject)}.checkpoint.json"
        )
        _write_json_durably(path, checkpoint)
        return path

    def read_checkpoint(self, ain: str) -> dict[str, Any] | None:
        """The object at the checkpoint path, which may be a **withdrawal**.

        Charter v1.6 section 9.13 publishes a withdrawal notice at this path
        *in place of* the checkpoint -- no new endpoint and no new path literal
        -- so this returns the raw object and the caller decides with
        `is_withdrawal` before handing it to `verify_checkpoint` or
        `verify_withdrawal`. Both refuse the other's member set, so a caller
        that forgets to branch fails closed; it fails *uninformatively*, which
        is why the branch is named here rather than left to be discovered.
        """
        path = self.checkpoint_path(ain)
        if not path.exists():
            return None
        return _read_json_file(path)

    def write_pin(self, pin: Pin) -> Path:
        """Record a pin, refusing one for a withdrawn AIN. **Both writers.**

        Charter v1.6 §9.13: a verifier MUST NOT re-pin on any later chain for a
        withdrawn AIN, because the identifier is retired and not released.
        `PinStore.put` enforced that and this -- the writer underneath it, and
        the one `PinStore.put` itself calls -- did not, so a caller holding a
        `LedgerStore` re-pinned a withdrawn subject with nothing raised. A rule
        one writer enforces and the other does not is a rule with a door beside
        it; this class already says so about §9.5's `login` prohibition and
        enforces that one on `append` and `append_block` alike.

        The register is `withdrawal_path`, which is derived from `pin_path`, so
        the lower writer asks the question with no new state, no new argument
        and no compiled-in path.
        """
        if self.withdrawal_path(pin.issuer, pin.subject).exists():
            raise ChainError(
                f"{pin.subject} was withdrawn at {pin.issuer}; a verifier MUST"
                " NOT re-pin on any later chain for a withdrawn AIN",
                rule=_WITHDRAWN_RETIRED,
            )
        path = self.pin_path(pin.issuer, pin.subject)
        _write_json_durably(path, pin.to_json())
        return path

    def read_pin(self, issuer: str, subject: str) -> Pin | None:
        path = self.pin_path(issuer, subject)
        if not path.exists():
            return None
        return Pin.from_json(_read_json_file(path))

    def withdrawal_path(self, issuer: str, subject: str) -> Path:
        """Where a withdrawal is recorded: beside the pin it replaces.

        Deriving it from `pin_path` rather than adding a layout member keeps
        the record in the one place a verifier already keeps its per-(issuer,
        subject) state, and adds no compiled-in path.
        """
        pin = self.pin_path(issuer, subject)
        return pin.with_name(pin.name[: -len(".json")] + ".withdrawn.json")

    def write_withdrawal(self, issuer: str, notice: WithdrawalNotice) -> Path:
        path = self.withdrawal_path(issuer, notice.ain)
        _write_json_durably(
            path,
            {
                "ain": notice.ain,
                "issuer": notice.issuer,
                "issuer_key_id": notice.issuer_key_id,
                "withdrawn_at": notice.withdrawn_at,
                "sig": notice.sig,
            },
        )
        return path

    def read_withdrawal(self, issuer: str, subject: str) -> WithdrawalNotice | None:
        path = self.withdrawal_path(issuer, subject)
        if not path.exists():
            return None
        raw = _read_json_file(path)
        return WithdrawalNotice(
            **{
                name: require_member(raw, name, record="withdrawal record")
                for name in WithdrawalNotice.__dataclass_fields__
            }
        )

    def drop_pin(self, issuer: str, subject: str) -> bool:
        """Remove a pin, returning whether one was there. Never raises."""
        try:
            self.pin_path(issuer, subject).unlink()
        except FileNotFoundError:
            return False
        except OSError:
            return False
        return True


class PinStore:
    """A verifier's checkpoint pins, and the withdrawal register beside them.

    This is the **checkpoint** pin store. `issuers.PinStore` pins an issuer's
    *key history*; the two are different objects with different subjects and
    neither is a wrapper for the other.

    It exists because charter v1.6 section 9.13's pin rule is a sequence of
    normative MUSTs about what a verifier does *after* a lawful erasure, and a
    normative MUST with no code behind it is the one category section 0.5
    exists to catch. On a valid notice for `(issuer, ain)` a verifier MUST
    discard its pinned checkpoint; MUST NOT read the subsequent absence or
    shortening of that chain as a fork or a rollback; MUST NOT re-pin on any
    later chain for that AIN and MUST alarm if one appears, because the AIN is
    **retired, not released**; and MUST NOT complete a login for that pair
    thereafter (the login half is wired in `login.py`).

    The SHOULD -- deleting cached chains, cards and rows -- is left to the
    deployment and is not enforced here, for section 9.13's own stated reason:
    a verifier is an independent party, this specification has no push channel
    to it (R12/R8), and a MUST no protocol can enforce is a wish.
    """

    __slots__ = ("store",)

    def __init__(self, store: LedgerStore | None = None) -> None:
        self.store = store if store is not None else LedgerStore()

    def __repr__(self) -> str:
        return f"PinStore({os.fspath(self.store.root)!r})"

    def get(self, issuer: str, ain: str) -> Pin | None:
        return self.store.read_pin(issuer, ain)

    def _refuse_if_withdrawn(self, issuer: str, ain: str, what: str) -> None:
        if self.is_withdrawn(issuer, ain):
            raise ChainError(
                f"{ain} was withdrawn at {issuer}; a verifier MUST NOT {what}"
                " on any later chain for a withdrawn AIN",
                rule=_WITHDRAWN_RETIRED,
            )

    def put(self, pin: Pin) -> Pin:
        """Record a pin, refusing to re-pin a withdrawn AIN."""
        self._refuse_if_withdrawn(pin.issuer, pin.subject, "re-pin")
        self.store.write_pin(pin)
        return pin

    def is_withdrawn(self, issuer: str, ain: str) -> bool:
        return self.store.withdrawal_path(issuer, ain).exists()

    def withdrawal(self, issuer: str, ain: str) -> WithdrawalNotice | None:
        return self.store.read_withdrawal(issuer, ain)

    @property
    def index(self) -> "Callable[[str, str], bool]":
        """This register as the one question every §9.13 consumer asks.

        `login.WithdrawalIndex` is the type; this is the provider, bound to a
        store. It is a property rather than a bare method reference so that the
        thing a caller passes reads as what it is at the call site.
        """
        return self.is_withdrawn

    def withdraw(self, issuer: str, ain: str, notice: WithdrawalNotice) -> None:
        """Honour a verified notice: drop the pin, and retire the AIN.

        `notice` is the return of `verify_withdrawal`, which is the only thing
        that produces one -- there is no path from an unverified document to
        this method, which is what keeps a forged notice from dropping a pin.
        """
        if notice.ain != ain or notice.issuer != issuer:
            raise ChainError(
                f"notice is for ({notice.issuer!r}, {notice.ain!r}), not"
                f" ({issuer!r}, {ain!r})",
                rule="a notice a verifier cannot attribute is not evidence",
            )
        existing = self.store.read_withdrawal(issuer, ain)
        if existing is not None:
            # Withdrawal is final in v1 and the record is not rewritten: a
            # second notice changes nothing, and silently overwriting the
            # first would let an issuer move `withdrawn_at`.
            return
        self.store.write_withdrawal(issuer, notice)
        self.store.drop_pin(issuer, ain)

    def observe(
        self,
        issuer: str,
        ain: str,
        *,
        checkpoint: Mapping[str, Any] | None = None,
        blocks: Sequence[Mapping[str, Any]] | None = None,
        spec: ChainSpec = LEDGER_CHAIN,
    ) -> ConsistencyResult | None:
        """What this observation says about `(issuer, ain)`, honouring 9.13.

        Returns `None` when there is nothing to compare -- no pin, or a
        withdrawn AIN whose chain is now absent. **That absence is not an
        alarm**, which is the whole point: before this, a verifier holding a
        pin read a lawful erasure as a rollback and stopped issuing receipts
        against an issuer that did the right thing.

        A chain or checkpoint that *reappears* for a withdrawn AIN **is** an
        alarm, because the identifier is retired and not released: without that
        rule a withdrawn AIN could be handed to somebody else and an old
        history misattributed to them.
        """
        if self.is_withdrawn(issuer, ain):
            if checkpoint is None and not blocks:
                return None
            raise ChainError(
                f"{ain} was withdrawn at {issuer} and a chain for it has"
                " reappeared; a withdrawn AIN is retired, never re-pinned",
                rule=_WITHDRAWN_RETIRED,
            )
        pin = self.get(issuer, ain)
        if pin is None:
            return None
        result = check_consistency(
            pin, checkpoint=checkpoint, blocks=blocks, spec=spec
        )
        if result.verdict.advances_pin:
            self.put(result.pin)
        return result


def withdrawal_index(
    root: str | os.PathLike[str] | None = None,
) -> "Callable[[str, str], bool]":
    """The §9.13 register kept under one store root, as a question.

    Charter v1.6 §9.13's MUST is about a *verifier*, not about one function, and
    it was enforced at exactly one call site -- so the erasure took effect on
    new logins immediately and on a receipt or an offline door up to 24 hours or
    90 days later. A rule enforced in one place is advice.

    The register is not a configured input a caller may forget: it lives beside
    the pins under the verifier's own store root, so any component holding that
    root can ask, and `door.py` builds one from its own layout rather than
    taking an argument that could be omitted. A verifier whose notices live
    elsewhere passes its own index; one that holds none says so with
    `login.no_withdrawal_notices`. Absence is not one of the answers.
    """
    return PinStore(LedgerStore(root)).is_withdrawn


def _read_chain_file(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerWriteError(
            f"could not read {path}: {exc}", rule="a chain that cannot be read is not a chain"
        ) from exc
    blocks: list[dict[str, Any]] = []
    for number, line in enumerate(raw.splitlines()):
        if not line.strip():
            continue
        try:
            block = json.loads(line)
        except ValueError as exc:
            raise ChainError(
                f"{path} line {number + 1} is not JSON: {exc}",
                rule="a malformed chain is rejected, never partially read",
            ) from exc
        if not isinstance(block, dict):
            raise ChainError(
                f"{path} line {number + 1} is not a JSON object",
                rule="a malformed chain is rejected, never partially read",
            )
        blocks.append(block)
    return blocks


def _read_json_file(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerWriteError(f"could not read {path}: {exc}", rule=_FAIL_CLOSED) from exc
    try:
        obj = json.loads(raw)
    except ValueError as exc:
        raise ChainError(f"{path} is not JSON: {exc}", rule="fail closed on a bad store") from exc
    if not isinstance(obj, dict):
        raise ChainError(f"{path} is not a JSON object", rule="fail closed on a bad store")
    return obj


__all__ = [
    "ZERO_HASH",
    "OPEN_ENDED",
    "STORE_ROOT_ENV_VARS",
    "KEY_STATUSES",
    "ChainError",
    "LedgerWriteError",
    "EventRow",
    "EVENTS",
    "KEYCHAIN_EVENTS",
    "LOGIN_EVENT",
    "SERVING_PUBLIC",
    "SERVING_AUTHENTICATED",
    "SERVING_MODES",
    "require_serving",
    "refuse_public_login_blocks",
    "ChainSpec",
    "LEDGER_CHAIN",
    "KEYCHAIN",
    "event_row",
    "check_detail_members",
    "NamedSignature",
    "reconstruct_preimages",
    "HolderKeys",
    "detail_conforms",
    "block_body",
    "block_preimage",
    "block_hash",
    "make_block",
    "seal_block",
    "make_keychain_block",
    "IssuerKey",
    "KeySet",
    "DeviceState",
    "AdvisoryRevocation",
    "GuardianPolicy",
    "ChainVerdict",
    "verify_chain",
    "REBIND_DELAY_SECONDS",
    "unresolved_recoveries",
    "KeychainVerdict",
    "verify_keychain",
    "make_checkpoint",
    "seal_checkpoint",
    "checkpoint_for",
    "verify_checkpoint",
    "WITHDRAWAL_MEMBERS",
    "WithdrawalNotice",
    "withdrawal_statement",
    "sign_withdrawal",
    "is_withdrawal",
    "verify_withdrawal",
    "withdrawal_index",
    "Consistency",
    "ConsistencyResult",
    "Pin",
    "PinStore",
    "check_consistency",
    "pin_survives_revocation",
    "default_store_root",
    "LedgerStore",
]
