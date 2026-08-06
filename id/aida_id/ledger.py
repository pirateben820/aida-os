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

_CLOSED_VOCABULARY = "the event vocabulary is closed at eleven events"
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
_ONE_RECOVERY = "a recovery_id is opened once and resolved once"
_EXECUTES_THE_REQUEST = "a rebind executes the request the chain opened"
_VETO_STANDING = "a device attested after requested_at MUST NOT veto that recovery"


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
        note="OPTIONAL to emit, and SHOULD NOT reach a publicly readable chain",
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
        raw = keys_mod.decode_b64url(text, where=where)
    except AidaIdError as exc:
        raise ChainError(
            f"{where} is not base64url-nopad: {exc.message}", rule=_ACTOR_TAG
        ) from exc
    if len(raw) != 16:
        raise ChainError(
            f"{where} decodes to {len(raw)} bytes, not the 16 of a 128-bit"
            " actor tag",
            rule=_ACTOR_TAG,
        )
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
    "ts": _ts,
    "not_after": _ts_or_open,
    "self_signed": _boolean,
    "nonce": _text,
    "recovery_id": _text,
    "agreement_id": _text,
    "granted_by": _text,
    "method": _text,
    "alg": _text,
    "authority": _text,
    "actor_class": _text,
    "reason": _text,
    "event": _text,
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
    """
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


def _check_ain_recheck(block: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    if ain_mod.body_of(detail["old_ain"]) != ain_mod.body_of(detail["new_ain"]):
        raise ChainError(
            "an ain_recheck recomputes the check character; the 60-bit body is preserved",
            rule="v0 to v1 migration is recomputation, not reissue",
            index=_index_of(block),
        )


_ROW_CHECKS: Mapping[str, Callable[[Mapping[str, Any], Mapping[str, Any]], None]] = {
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
    """
    row = event_row(block.get("event"), spec)
    detail = block.get("detail")
    if not isinstance(detail, dict) or not row.signs:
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
    """

    root_key: str | None = None
    by_fingerprint: dict[str, str] = field(default_factory=dict)
    require_guardian_keys: bool = False
    revoked_at_index: dict[str, int] = field(default_factory=dict)

    def learn(self, public_key: str) -> str:
        """Record a key under its fingerprint and return that fingerprint."""
        fpr = fingerprint(public_key)
        self.by_fingerprint[fpr] = public_key
        return fpr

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
        """True if `ts` falls inside this key's window, with the skew tolerance."""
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
    """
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


def verify_chain(
    blocks: Sequence[Mapping[str, Any]],
    *,
    key_set: KeySet,
    subject: str | None = None,
    guardian_keys: Mapping[str, str] | None = None,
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
    """
    if not blocks:
        raise ChainError("a chain without a genesis block is invalid", rule=_GENESIS)
    holder = HolderKeys(require_guardian_keys=require_guardian_keys)
    if guardian_keys:
        for public_key in guardian_keys.values():
            holder.learn(public_key)
    prev_hash = ZERO_HASH
    last_ts: str | None = None
    state = _ChainState()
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
        unverified=tuple(unverified),
        events=tuple(events),
        advisory_revocations=dict(state.advisory),
        policy_seq=state.policy_seq,
        open_recoveries=tuple(sorted(state.open_recoveries)),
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
    open_recoveries: dict[str, tuple[int, str]] = field(default_factory=dict)
    advisory: dict[str, AdvisoryRevocation] = field(default_factory=dict)
    policies: list[GuardianPolicy] = field(default_factory=list)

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
        """
        live = [
            policy
            for policy in self.policies
            if duration_seconds(policy.effective_at, ts) >= 0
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
    """
    published = detail["policy_seq"]
    if published <= state.policy_seq:
        raise ChainError(
            f"policy_seq {published} does not advance the current {state.policy_seq}",
            rule=_POLICY_MONOTONIC,
            index=position,
        )
    state.policy_seq = published
    state.policies.append(
        GuardianPolicy(
            policy_seq=published,
            policy_hash=detail["policy_hash"],
            threshold=detail["threshold"],
            n=detail["n"],
            effective_at=detail["effective_at"],
            recovery_id=detail["recovery_id"],
            index=position,
        )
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
    if recovery_id in state.open_recoveries:
        raise ChainError(
            f"recovery {recovery_id!r} is already open on this chain",
            rule=_ONE_RECOVERY,
            index=position,
        )
    state.open_recoveries[recovery_id] = (position, detail["requested_at"])


def _close_recovery(
    detail: Mapping[str, Any], state: _ChainState, position: int
) -> tuple[int, str]:
    recovery_id = detail["recovery_id"]
    opening = state.open_recoveries.pop(recovery_id, None)
    if opening is None:
        raise ChainError(
            f"recovery {recovery_id!r} was never opened by a rebind_requested block",
            rule=_ONE_RECOVERY,
            index=position,
        )
    return opening


def _state_rebind_cancelled(
    block: Mapping[str, Any],
    detail: Mapping[str, Any],
    holder: HolderKeys,
    state: _ChainState,
    position: int,
) -> None:
    _opened_at, requested_at = _close_recovery(detail, state, position)
    if detail["actor_class"] != "device":
        return
    actor_fpr = detail["actor_fpr"]
    actor = state.devices.get(actor_fpr)
    if actor is None or actor.revoked:
        raise ChainError(
            f"actor_fpr {actor_fpr} is not an unrevoked device on this chain",
            rule=_REVOKED_DEVICE,
            index=position,
        )
    if duration_seconds(requested_at, actor.added_at) > 0:
        raise ChainError(
            f"{actor_fpr} was attested at {actor.added_at}, after the recovery was"
            f" requested at {requested_at}, and MUST NOT veto it",
            rule=_VETO_STANDING,
            index=position,
        )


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
    _opened_at, requested_at = _close_recovery(detail, state, position)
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
        locator = checkpoint.get("issuer", issuer)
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
    """
    if checkpoint is not None:
        observed_index = checkpoint["index"]
        observed_tip = checkpoint["tip_hash"]
        source = "checkpoint"
    elif blocks:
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
    """

    __slots__ = ("layout",)

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.layout = StoreLayout.at(root)

    def __repr__(self) -> str:
        return f"LedgerStore({os.fspath(self.root)!r})"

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
        """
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
        """Append an already-sealed block, refusing one that does not link."""
        _check_block_shape(block, spec)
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
        path = self.checkpoint_path(ain)
        if not path.exists():
            return None
        return _read_json_file(path)

    def write_pin(self, pin: Pin) -> Path:
        path = self.pin_path(pin.issuer, pin.subject)
        _write_json_durably(path, pin.to_json())
        return path

    def read_pin(self, issuer: str, subject: str) -> Pin | None:
        path = self.pin_path(issuer, subject)
        if not path.exists():
            return None
        return Pin.from_json(_read_json_file(path))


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
    "Consistency",
    "ConsistencyResult",
    "Pin",
    "check_consistency",
    "pin_survives_revocation",
    "default_store_root",
    "LedgerStore",
]
