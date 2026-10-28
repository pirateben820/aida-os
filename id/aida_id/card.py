"""
The card -- the normative object of AIDA-ID v1.

One JSON object. The issuer's signature covers everything except `signature`,
and the holder's `binding_sig` covers the five members that say which root key
owns this AIN, so the card is dual-signed: the issuer attests the document, the
holder attests the identity. That is what replaces v0's unsigned
`public_record()`, the object that crossed the trust boundary carrying no
signature at all.

Three rules shape every function here.

*Canonical-in, normalize-out.* A value inside a card is already canonical or the
card is rejected. `require_*` is the inbound direction and never repairs;
`normalize_*` is for values arriving from user input, which are normalized first
and then compared byte for byte.

*Closed member sets, except the card.* The binding statement is exactly five
members and the device attestation exactly six; either object is rejected when
its member set is not byte-exactly its registry row, even when the signature
verifies. The card is the one row that extends, and an unknown member is
preserved verbatim and covered by the signature.

*The raw document is the signed document.* `card_signing_bytes` canonicalizes
the raw parsed JSON minus `signature`, and refuses a typed model outright. The
models in this module are a constructor-side guarantee about shape; they are
never the input to a signature, because a model that drops a member it did not
expect computes the bytes of a different document -- the defect that let v0
verify a payload with unsigned data riding inside it.

Signature *verification* is the ordered procedure of `verify_card`, not a model
validator: the order is normative, issuer-key resolution comes before signature
verification, and the result records which checks ran and which were skipped.
Offline verification is stale verification, and the result object says so
rather than hiding it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import timedelta
from enum import Enum
from typing import Any, Callable, Iterator, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import ain as ain_module
from . import keys
from .errors import (
    AidaIdError,
    CanonicalizationError,
    EncodingError,
    ExpiryError,
    MemberSetError,
    PolicyError,
    SignatureError,
)
from .jcs import canonicalize, nesting_depth
from .tags import (
    TAG_BINDING,
    TAG_CARD,
    TAG_DEVICE,
    Signer,
    check_members,
    check_signer,
    signing_bytes,
)
from .timefmt import (
    SKEW_SECONDS,
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
    require_bounded,
    require_canonical_ts,
    within_window,
)

CARD_VERSION = "aida-id/v1"
ALG_ED25519 = "ed25519"
ALGORITHMS = frozenset({ALG_ED25519})

# E-4 (D-2/N5). The registry's `signers` column was read by exactly one
# function in the package, so on this module's three signature paths it was
# documentation. Each path's role is fixed by its context -- the binding and
# the device attestation are the holder's root key, the card envelope is the
# issuer's key -- and each is now asserted against its row before the signing
# bytes are built, so a second role added to one of these rows cannot slip past
# unnoticed the way F3 did.
#
# INTEGRATOR: E-4 also makes `signer` a required keyword-only argument of
# `keys.verify` and `SigningKey.sign`. `keys.py` is not this cluster's file and
# has not landed that change; when it does, each call below takes `signer=`
# with the constant named beside it, and these `check_signer` calls become the
# redundant statement of the same rule rather than the only one.
BINDING_SIGNER = Signer.ROOT_KEY
DEVICE_SIGNER = Signer.ROOT_KEY
CARD_SIGNER = Signer.ISSUER_KEY

MAX_CARD_BYTES = 65_536
"""How large a card may be on the wire.

This bounds the **transport** and not the work. Steps 5 and 6 walk every key in
`payload.devices`, so the cost of a presentation is a function of how many
entries it carries, and the cheapest possible entry is what converts a byte
budget into a work budget: measured on this tree, a 48 010-byte card carrying
150 devices cost 38.3 ms to reject with a signature that was a run of 'A'
characters. Worse, the cap is *skipped entirely* when the document arrives
already parsed, because there are then no bytes to measure. `MAX_DEVICES` and
`MAX_CHANNELS` are the bound on the work.
"""
MAX_DEVICES: int = 64
MAX_CHANNELS: int = 32
"""Count bounds on the two arrays whose members cost per element.

**These are implementation limits, not charter values.** The specification
fixes a byte cap and no count cap; that gap is recorded in `PENDING-FIXES.md`
rather than papered over with a number the paper never chose. Both are
keyword-overridable on `verify_card` (`max_devices=`, `max_channels=`), so a
deployment that knows its own holders may raise or lower them.

The residual is stated rather than claimed away: a *genuine* card at exactly
`MAX_DEVICES` still costs steps 5 and 6 for every entry. That is bounded, and
after C-6 it is charged to a caller who supplied a valid proof of possession --
it is not a constant, and this round does not deliver one.
"""
MAX_JSON_DEPTH: int = 64
"""How deeply a card may nest before it is refused as malformed.

A card nests five levels -- document, payload, devices, entry, member -- so
this ceiling refuses nothing legitimate. It exists because CPython's JSON
scanner raises `RecursionError` on deeply nested input, which is a
`RuntimeError` and not an `AidaIdError`, and because catching an exception
raised near the stack limit is fragile: the handler can re-raise. The
pre-scan is the guard; the `except` clause is the backstop.
"""
MAX_ISSUER_BYTES = 255
MIN_GENERATION = 1
MAX_GENERATION = 2_147_483_647
MAX_HANDLE_LENGTH = 128
MAX_CHANNEL_KIND_LENGTH = 32

DAY_SECONDS = 86_400
MAX_LIFETIME_DAYS = 90
RECOMMENDED_LIFETIME_DAYS = 30
MAX_LIFETIME_SECONDS = MAX_LIFETIME_DAYS * DAY_SECONDS
RECOMMENDED_LIFETIME_SECONDS = RECOMMENDED_LIFETIME_DAYS * DAY_SECONDS

KEY_SET_MAX_AGE_SECONDS = 24 * 3600

# The ceiling rule is `timefmt.require_bounded` and this name is a re-export,
# not a second implementation. It was written here and again in `login`, one
# module apart, with a test guarding the two against drift and a docstring
# saying a shared home was impossible because `login` imports `card` and not
# the reverse. True of those two and wrong about the package: `ledger` imports
# neither and needed the same rule, so the third copy would have been the one
# that drifted. It moved down to `timefmt`, which is below everything that
# needs it and already owns the tolerances the ceilings are expressed against.


KINDS: tuple[str, ...] = ("human", "agent")
STAGES: tuple[str, ...] = ("verified", "real")
NON_STAGES: frozenset[str] = frozenset({"guest", "local"})
HONORS: tuple[str, ...] = ("none", "provisional", "full")
KEY_STATUSES: tuple[str, ...] = ("active", "retired", "revoked")

ENVELOPE_MEMBERS: tuple[str, ...] = (
    "card",
    "alg",
    "issuer",
    "issuer_key_id",
    "payload",
    "signature",
)
PAYLOAD_MEMBERS: tuple[str, ...] = (
    "ain",
    "generation",
    "kind",
    "root_key",
    "bound_at",
    "binding_sig",
    "devices",
    "channels",
    "stage",
    "issued_at",
    "expires_at",
)
OPTIONAL_PAYLOAD_MEMBERS: tuple[str, ...] = ("anchors",)
"""Registered payload members a card MAY carry (charter v1.7, section 4.3).

`anchors` is defined, not an unknown extension: a reader conforming to this
revision acts on it (`anchors.effective_stage`), and a pre-revision reader
preserves it, covers it with the signature and ignores it, which is exactly
section 4.8's rule for a member it does not know. Its absence is meaningful --
the card was minted under the onion-era rule -- so it is OPTIONAL rather than
REQUIRED-and-empty, and every card minted before the revision still verifies
byte for byte."""

DEVICE_MEMBERS: tuple[str, ...] = (
    "id",
    "sign_key",
    "dh_key",
    "added_at",
    "revoked_at",
    "root_sig",
)
CHANNEL_MEMBERS: tuple[str, ...] = ("kind", "handle")

FORBIDDEN_MEMBERS: frozenset[str] = frozenset(
    {
        "trust",
        "trust_score",
        "rank",
        "machine_id",
        "hostname",
        "uid",
        "user_id",
        "session_id",
        "email",
        "phone",
        "date_of_birth",
        "legal_name",
        "display_name",
        "username",
        "capabilities",
        "avatar",
        "label",
    }
)
"""Member names a card MUST NOT carry at any nesting level.

A card names a key and an AIN. A trust score is self-assertion and enables
reputation laundering; a machine identifier binds a portable object to one
host; `display_name` and `username` are verifier-local presentation state and
are forbidden **including as an unregistered extension member**, because an
unregistered label is exactly the unregulated field the rule exists to prevent.
"""

ONION_SUFFIX = ".onion"
ONION_BODY_LENGTH = 56
ONION_VERSION = 3
_ONION_CHECKSUM_LABEL = b".onion checksum"

HTTPS_SCHEME = "https://"
DEFAULT_HTTPS_PORT = 443

_ONION_RE = re.compile(rf"\A[a-z2-7]{{{ONION_BODY_LENGTH}}}\Z")
_HOST_RE = re.compile(
    r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_CHANNEL_KIND_RE = re.compile(rf"\A[a-z][a-z0-9_-]{{0,{MAX_CHANNEL_KIND_LENGTH - 1}}}\Z")
"""Both bounds are read from the constants above rather than retyped here.

`MAX_CHANNEL_KIND_LENGTH` and the deleted `ONION_LENGTH` were the round's
instance of *a value written and never read*: named bounds, consulted nowhere,
while the numbers they name sat spelled out inside these two patterns. Nothing
was wrong today, and nothing would have gone wrong tomorrow either -- it would
have gone wrong silently, because raising `MAX_CHANNEL_KIND_LENGTH` to 64
would have moved no check at all. The tell is the twin one function away:
`require_handle` reads `MAX_HANDLE_LENGTH`, and `require_channel_kind` read a
literal. `ONION_LENGTH` was a pure restatement of
`ONION_BODY_LENGTH + len(ONION_SUFFIX)` with no reader, no export and no test,
so it is deleted rather than given a redundant one: a constant that no check
consults is not a check, and the fix for one is either a reader or a removal,
never a comment."""

_CANONICAL_IN = "canonical-in, normalize-out"
_ISSUER_GRAMMAR = (
    "an issuer is an https origin with no path or a 56-character .onion address"
)
_LIFETIME = f"expires_at - issued_at MUST NOT exceed {MAX_LIFETIME_DAYS} days"
_ORDERING = "bound_at <= issued_at < expires_at"
_STAGE_ORDER = "stage is totally ordered verified < real"
_DEVICE_ID = "a device id is the fingerprint of that entry's sign_key"
_COUNT_BOUND = (
    "a bound expressed in bytes does not bound work performed per element"
)
_ONE_ENTRY_PER_DEVICE = (
    "one entry per device identifier; two make 'which key signed this' a"
    " question the document cannot answer"
)
_RAW_DOCUMENT = (
    "verifiers canonicalize the raw parsed JSON, never a re-dump of a typed model"
)
_NO_FALLBACK = "alg is declared inside the signed region and there is no fallback"
_DECIDING_INPUTS = "a verdict requires the deciding inputs"


# ---------------------------------------------------------------------------
# grammar: values that appear inside a card
# ---------------------------------------------------------------------------


def _ascii_lower(value: str) -> str:
    """ASCII case folding only; every other code point is left alone."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in value)


def _require_str(value: object, member: str, rule: str) -> str:
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} must be a string, got {type(value).__name__}", rule=rule
        )
    return value


def require_card_version(value: object, member: str = "card") -> str:
    """The version string, which MUST be exactly `aida-id/v1`."""
    text = _require_str(value, member, rule="card is the literal aida-id/v1")
    if text != CARD_VERSION:
        raise PolicyError(
            f"{member} is {text!r}; a v1 verifier MUST NOT verify another version",
            rule="card is the literal aida-id/v1",
        )
    return text


def require_alg(value: object, algorithms: frozenset[str] = ALGORITHMS) -> str:
    """The declared algorithm, checked against the verifier's configured set."""
    text = _require_str(value, "alg", rule=_NO_FALLBACK)
    if text not in algorithms:
        raise SignatureError(
            f"alg is {text!r}, not one of {sorted(algorithms)}", rule=_NO_FALLBACK
        )
    return text


def is_onion_issuer(value: object) -> bool:
    """True if `value` is syntactically the onion form of an issuer locator."""
    return (
        isinstance(value, str)
        and value.endswith(ONION_SUFFIX)
        and bool(_ONION_RE.match(value[: -len(ONION_SUFFIX)]))
    )


def require_issuer(value: object, member: str = "issuer") -> str:
    """An issuer locator in one of the two canonical forms, or a rejection.

    https form: `https://`, a lowercase host and an OPTIONAL non-default port.
    No userinfo, no path, no query, no fragment, no trailing `/` -- forbidding
    the path is what makes `<issuer>/.well-known/aida-id` unambiguous. Onion
    form: exactly 56 lowercase base32 characters and `.onion`, nothing else.
    Issuers are compared as exact byte strings, so no further URL
    normalization is applied here or anywhere.
    """
    text = _require_str(value, member, rule=_ISSUER_GRAMMAR)
    if not text:
        raise EncodingError(f"{member} is empty", rule=_ISSUER_GRAMMAR)
    if len(text.encode("utf-8")) > MAX_ISSUER_BYTES:
        raise EncodingError(
            f"{member} exceeds {MAX_ISSUER_BYTES} bytes", rule=_ISSUER_GRAMMAR
        )
    if text.endswith(ONION_SUFFIX):
        body = text[: -len(ONION_SUFFIX)]
        if not _ONION_RE.match(body):
            raise EncodingError(
                f"{member} is not {ONION_BODY_LENGTH} lowercase base32 characters"
                f" and {ONION_SUFFIX!r}",
                rule=_ISSUER_GRAMMAR,
            )
        return text
    if not text.startswith(HTTPS_SCHEME):
        raise EncodingError(
            f"{member} is neither an https origin nor an onion address",
            rule=_ISSUER_GRAMMAR,
        )
    rest = text[len(HTTPS_SCHEME) :]
    for token, what in (
        ("/", "a path or a trailing slash"),
        ("?", "a query"),
        ("#", "a fragment"),
        ("@", "userinfo"),
        ("[", "a bracketed host"),
        ("]", "a bracketed host"),
    ):
        if token in rest:
            raise EncodingError(f"{member} carries {what}", rule=_ISSUER_GRAMMAR)
    host, separator, port = rest.partition(":")
    if not _HOST_RE.match(host):
        raise EncodingError(
            f"{member} host {host!r} is not a lowercase DNS name", rule=_ISSUER_GRAMMAR
        )
    if separator:
        if not _PORT_RE.match(port) or not 1 <= int(port) <= 65535:
            raise EncodingError(f"{member} port {port!r} is not a port number", rule=_ISSUER_GRAMMAR)
        if int(port) == DEFAULT_HTTPS_PORT:
            raise EncodingError(
                f"{member} states the default port, which MUST be omitted",
                rule=_ISSUER_GRAMMAR,
            )
    return text


def normalize_issuer(value: str) -> str:
    """Fold an issuer locator arriving from user input into canonical form.

    ASCII-lowercases, drops surrounding whitespace, a single trailing `/` and
    an explicit `:443`, then requires the result to be canonical. A value read
    out of a signed object MUST NOT go through here.
    """
    text = _ascii_lower(_require_str(value, "issuer", rule=_ISSUER_GRAMMAR).strip())
    if text.endswith("/"):
        text = text[:-1]
    if text.startswith(HTTPS_SCHEME) and text.endswith(f":{DEFAULT_HTTPS_PORT}"):
        text = text[: -len(f":{DEFAULT_HTTPS_PORT}")]
    return require_issuer(text)


def require_ain(value: object, member: str = "ain") -> str:
    """A canonical AIN whose check character holds; never repaired into validity."""
    text = _require_str(value, member, rule=_CANONICAL_IN)
    try:
        canonical = ain_module.normalize(text)
    except EncodingError as exc:
        raise EncodingError(f"{member}: {exc.message}", rule=exc.rule) from None
    if canonical != text:
        raise EncodingError(
            f"{member} is {text!r}, which is not the canonical form {canonical!r}"
            " and MUST NOT be normalized into validity inside a signed object",
            rule=_CANONICAL_IN,
        )
    if not ain_module.validate(text):
        raise EncodingError(
            f"{member} {text!r} fails its check character", rule="the AIN check character"
        )
    return text


def require_generation(value: object, member: str = "generation") -> int:
    """An integer generation in `[1, 2^31 - 1]`; only recovery increments it."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{member} must be an integer, got {type(value).__name__}",
            rule="integers only in signed JSON",
        )
    if not MIN_GENERATION <= value <= MAX_GENERATION:
        raise EncodingError(
            f"{member} is {value}, outside [{MIN_GENERATION}, {MAX_GENERATION}]",
            rule="generation starts at 1",
        )
    return value


def require_kind(value: object, member: str = "kind") -> str:
    """`human` or `agent`; v1 attaches no further semantics to either."""
    text = _require_str(value, member, rule="kind is human or agent")
    if text not in KINDS:
        raise PolicyError(
            f"{member} is {text!r}, not one of {list(KINDS)}",
            rule="kind is human or agent",
        )
    return text


def require_stage(value: object, member: str = "stage") -> str:
    """`verified` or `real`; `guest` and `local` describe a subject with no card."""
    text = _require_str(value, member, rule=_STAGE_ORDER)
    if text in NON_STAGES:
        raise PolicyError(
            f"{member} is {text!r}, a node-local state describing a subject with no card",
            rule=_STAGE_ORDER,
        )
    if text not in STAGES:
        raise PolicyError(
            f"{member} is {text!r}, not one of {list(STAGES)}", rule=_STAGE_ORDER
        )
    return text


def stage_rank(value: str) -> int:
    """The position of a stage in the total order `verified < real`."""
    return STAGES.index(require_stage(value))


def stage_at_least(value: str, minimum: str) -> bool:
    """True if `value` is at or above `minimum` in the stage order.

    An unrecognised `minimum` raises: an unknown `min_stage` is a
    configuration error, never a permissive default.
    """
    return stage_rank(value) >= stage_rank(minimum)


def require_handle(value: object, member: str = "handle") -> str:
    """A channel's public handle -- never the channel's internal account id."""
    text = _require_str(value, member, rule="a handle is the subject's public handle")
    if not 1 <= len(text) <= MAX_HANDLE_LENGTH:
        raise EncodingError(
            f"{member} is {len(text)} characters, outside [1, {MAX_HANDLE_LENGTH}]",
            rule="a handle is the subject's public handle",
        )
    return text


def require_channel_kind(value: object, member: str = "kind") -> str:
    """A lowercase channel type such as `discord`."""
    text = _require_str(value, member, rule="a channel kind is a lowercase type name")
    if not _CHANNEL_KIND_RE.match(text):
        raise EncodingError(
            f"{member} is {text!r}, not a lowercase channel type",
            rule="a channel kind is a lowercase type name",
        )
    return text


def require_fingerprint(value: object, member: str) -> str:
    """A fingerprint in the canonical five-groups-of-five rendering."""
    text = _require_str(value, member, rule=_CANONICAL_IN)
    try:
        canonical = keys.normalize_fingerprint(text)
    except EncodingError as exc:
        raise EncodingError(f"{member}: {exc.message}", rule=exc.rule) from None
    if canonical != text:
        raise EncodingError(
            f"{member} is {text!r}, which is not the canonical rendering {canonical!r}",
            rule=_CANONICAL_IN,
        )
    return text


def require_key_shape(value: object, member: str, prefix: str) -> str:
    """The encoding half of a key value: prefix, length, alphabet, spare bits."""
    text = _require_str(value, member, rule="key encodings are base64url-nopad")
    if not text.startswith(prefix):
        raise EncodingError(
            f"{member} is missing the {prefix!r} prefix",
            rule="key encodings are base64url-nopad",
        )
    try:
        keys.b64u_decode(text[len(prefix) :], expect=keys.KEY_BYTES)
    except EncodingError as exc:
        raise EncodingError(f"{member}: {exc.message}", rule=exc.rule) from None
    return text


def require_signature_shape(value: object, member: str) -> str:
    """The encoding half of a signature value: 86 base64url characters."""
    text = _require_str(value, member, rule="signatures are base64url-nopad, 64 bytes")
    try:
        keys.b64u_decode(text, expect=keys.SIGNATURE_BYTES)
    except EncodingError as exc:
        raise EncodingError(f"{member}: {exc.message}", rule=exc.rule) from None
    return text


def require_ed25519(value: object, member: str) -> str:
    """A canonical `ed25519:` value whose point encoding is usable."""
    text = require_key_shape(value, member, keys.ED25519_PREFIX)
    try:
        keys.parse_ed25519(text)
    except AidaIdError as exc:
        raise type(exc)(f"{member}: {exc.message}", rule=exc.rule) from None
    return text


def require_x25519(value: object, member: str) -> str:
    """A canonical `x25519:` value that is not a low-order point."""
    text = require_key_shape(value, member, keys.X25519_PREFIX)
    try:
        keys.parse_x25519(text)
    except AidaIdError as exc:
        raise type(exc)(f"{member}: {exc.message}", rule=exc.rule) from None
    return text


def require_signature(value: object, member: str) -> str:
    """A canonical signature value whose scalar S is in range."""
    text = require_signature_shape(value, member)
    try:
        keys.parse_signature(text)
    except AidaIdError as exc:
        raise type(exc)(f"{member}: {exc.message}", rule=exc.rule) from None
    return text


def require_optional_ts(value: object, member: str) -> str:
    """A canonical timestamp, or `""` for "no instant" (an active device)."""
    text = _require_str(value, member, rule=_CANONICAL_IN)
    return "" if text == "" else require_canonical_ts(text, member)


def check_lifetime(bound_at: str, issued_at: str, expires_at: str) -> list[str]:
    """Enforce the card's ordering and its bounded lifetime; return advisories.

    In the absence of a status mechanism the card lifetime *is* the revocation
    window, which is why 90 days is a ceiling rather than a suggestion. The
    30-day recommendation is returned as an advisory, not a rejection.
    """
    if duration_seconds(bound_at, issued_at) < 0:
        raise ExpiryError(
            f"bound_at {bound_at} is after issued_at {issued_at}", rule=_ORDERING
        )
    lifetime = duration_seconds(issued_at, expires_at)
    if lifetime <= 0:
        raise ExpiryError(
            f"expires_at {expires_at} does not follow issued_at {issued_at}",
            rule=_ORDERING,
        )
    if lifetime > MAX_LIFETIME_SECONDS:
        raise ExpiryError(
            f"card lifetime is {lifetime // DAY_SECONDS} days,"
            f" beyond the {MAX_LIFETIME_DAYS}-day ceiling",
            rule=_LIFETIME,
        )
    if lifetime > RECOMMENDED_LIFETIME_SECONDS:
        return [
            f"card lifetime is {lifetime // DAY_SECONDS} days;"
            f" {RECOMMENDED_LIFETIME_DAYS} days or fewer is RECOMMENDED"
        ]
    return []


def walk_members(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield `(path, member name)` for every member at every nesting level."""
    if isinstance(value, Mapping):
        for name, item in value.items():
            here = f"{path}.{name}"
            yield here, name
            yield from walk_members(item, here)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from walk_members(item, f"{path}[{index}]")


def check_no_forbidden_members(document: Mapping[str, Any]) -> None:
    """Refuse a card carrying a member name v1 forbids, at any nesting level."""
    for path, name in walk_members(document):
        if _ascii_lower(name) in FORBIDDEN_MEMBERS:
            raise PolicyError(
                f"{path} is a member a card MUST NOT carry, including as an"
                " unregistered extension member",
                rule="what a card MUST NOT carry",
            )


# ---------------------------------------------------------------------------
# typed models
# ---------------------------------------------------------------------------

_MODEL_CONFIG = ConfigDict(extra="allow")
"""Extensions are preserved verbatim rather than dropped.

`extra="allow"` is the extension mechanism: an unknown member survives the
model instead of being silently discarded, which is what v0's `extra="ignore"`
did before recomputing the canonical bytes without it and passing.

Every field validator runs in `before` mode and calls the `require_*` helpers
above, so a value of the wrong JSON type is refused rather than coerced into
one -- a card is validated, not repaired.
"""


class ChannelEntry(BaseModel):
    """One enrollment channel: a type and the subject's public handle."""

    model_config = _MODEL_CONFIG

    kind: str
    handle: str

    @field_validator("kind", mode="before")
    @classmethod
    def _kind(cls, value: object) -> str:
        return require_channel_kind(value)

    @field_validator("handle", mode="before")
    @classmethod
    def _handle(cls, value: object) -> str:
        return require_handle(value)


class DeviceEntry(BaseModel):
    """One device as it appears in a card.

    `id` is the fingerprint of this entry's own `sign_key` and is recomputed
    rather than believed, which is what makes "a revoked device identifier can
    never be re-added" checkable by a third party instead of issuer
    bookkeeping. `revoked_at` and `root_sig` sit outside the attestation
    preimage: the first is issuer-authored, the second cannot cover itself.
    """

    model_config = _MODEL_CONFIG

    id: str
    sign_key: str
    dh_key: str
    added_at: str
    revoked_at: str
    root_sig: str

    @field_validator("id", mode="before")
    @classmethod
    def _id(cls, value: object) -> str:
        return require_fingerprint(value, "devices[].id")

    @field_validator("sign_key", mode="before")
    @classmethod
    def _sign_key(cls, value: object) -> str:
        return require_ed25519(value, "devices[].sign_key")

    @field_validator("dh_key", mode="before")
    @classmethod
    def _dh_key(cls, value: object) -> str:
        return require_x25519(value, "devices[].dh_key")

    @field_validator("added_at", mode="before")
    @classmethod
    def _added_at(cls, value: object) -> str:
        return require_canonical_ts(value, "devices[].added_at")

    @field_validator("revoked_at", mode="before")
    @classmethod
    def _revoked_at(cls, value: object) -> str:
        return require_optional_ts(value, "devices[].revoked_at")

    @field_validator("root_sig", mode="before")
    @classmethod
    def _root_sig(cls, value: object) -> str:
        return require_signature(value, "devices[].root_sig")

    @model_validator(mode="after")
    def _id_is_the_fingerprint(self) -> "DeviceEntry":
        expected = keys.fingerprint(self.sign_key)
        if self.id != expected:
            raise ValueError(
                f"device id {self.id} is not the fingerprint of its sign_key"
                f" ({expected}) [rule: {_DEVICE_ID}]"
            )
        return self

    @property
    def active(self) -> bool:
        """False once `revoked_at` is set; a revoked device is inactive for all purposes."""
        return self.revoked_at == ""


class CardPayload(BaseModel):
    """The claims a card carries. No trust, no rank, no label, no machine id."""

    model_config = _MODEL_CONFIG

    ain: str
    generation: int = Field(ge=MIN_GENERATION, le=MAX_GENERATION)
    kind: str
    root_key: str
    bound_at: str
    binding_sig: str
    devices: list[DeviceEntry]
    channels: list[ChannelEntry]
    stage: str
    issued_at: str
    expires_at: str

    @field_validator("ain", mode="before")
    @classmethod
    def _ain(cls, value: object) -> str:
        return require_ain(value)

    @field_validator("generation", mode="before")
    @classmethod
    def _generation(cls, value: object) -> int:
        return require_generation(value)

    @field_validator("kind", mode="before")
    @classmethod
    def _kind(cls, value: object) -> str:
        return require_kind(value)

    @field_validator("root_key", mode="before")
    @classmethod
    def _root_key(cls, value: object) -> str:
        return require_ed25519(value, "root_key")

    @field_validator("binding_sig", mode="before")
    @classmethod
    def _binding_sig(cls, value: object) -> str:
        return require_signature(value, "binding_sig")

    @field_validator("stage", mode="before")
    @classmethod
    def _stage(cls, value: object) -> str:
        return require_stage(value)

    @field_validator("bound_at", "issued_at", "expires_at", mode="before")
    @classmethod
    def _timestamps(cls, value: object) -> str:
        return require_canonical_ts(value, "timestamp")

    @field_validator("devices", "channels", mode="before")
    @classmethod
    def _arrays(cls, value: object) -> list[Any]:
        if not isinstance(value, list):
            raise ValueError(
                f"devices and channels are arrays, got {type(value).__name__}"
            )
        return value

    @model_validator(mode="after")
    def _window(self) -> "CardPayload":
        try:
            check_lifetime(self.bound_at, self.issued_at, self.expires_at)
        except AidaIdError as exc:
            raise ValueError(str(exc)) from None
        return self

    @model_validator(mode="after")
    def _anchors(self) -> "CardPayload":
        extra = self.model_extra or {}
        if "anchors" in extra:
            from . import anchors as anchors_mod

            try:
                anchors_mod.require_anchors(extra["anchors"])
            except AidaIdError as exc:
                raise ValueError(str(exc)) from None
        return self

    @property
    def active_devices(self) -> tuple[DeviceEntry, ...]:
        """The device entries with an empty `revoked_at`."""
        return tuple(device for device in self.devices if device.active)


class Card(BaseModel):
    """The card envelope.

    A typed view for construction and validation. It is deliberately not the
    input to any signature: `card_signing_bytes` takes the raw parsed
    document, because a model can only canonicalize what it kept.
    """

    model_config = _MODEL_CONFIG

    card: str
    alg: str
    issuer: str
    issuer_key_id: str
    payload: CardPayload
    signature: str

    @field_validator("card", mode="before")
    @classmethod
    def _card(cls, value: object) -> str:
        return require_card_version(value)

    @field_validator("alg", mode="before")
    @classmethod
    def _alg(cls, value: object) -> str:
        return require_alg(value)

    @field_validator("issuer", mode="before")
    @classmethod
    def _issuer(cls, value: object) -> str:
        return require_issuer(value)

    @field_validator("issuer_key_id", mode="before")
    @classmethod
    def _issuer_key_id(cls, value: object) -> str:
        return require_fingerprint(value, "issuer_key_id")

    @field_validator("signature", mode="before")
    @classmethod
    def _signature(cls, value: object) -> str:
        return require_signature(value, "signature")

    @field_validator("payload", mode="before")
    @classmethod
    def _payload(cls, value: object) -> object:
        if not isinstance(value, (Mapping, CardPayload)):
            raise ValueError(f"payload is a JSON object, got {type(value).__name__}")
        return value

    @model_validator(mode="after")
    def _forbidden(self) -> "Card":
        try:
            check_no_forbidden_members(self.model_dump())
        except AidaIdError as exc:
            raise ValueError(str(exc)) from None
        return self


# ---------------------------------------------------------------------------
# the binding statement
# ---------------------------------------------------------------------------


def binding_statement(
    *,
    ain: str,
    issuer: str,
    root_key: str,
    generation: int,
    bound_at: str,
) -> dict[str, Any]:
    """Build the five-member binding statement of tag `aida-id.v1.binding`."""
    statement = {
        "ain": require_ain(ain),
        "issuer": require_issuer(issuer),
        "root_key": require_ed25519(root_key, "root_key"),
        "generation": require_generation(generation),
        "bound_at": require_canonical_ts(bound_at, "bound_at"),
    }
    check_members(TAG_BINDING, statement)
    return statement


def sign_binding(root_key: keys.SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign a binding statement with the root key the statement names."""
    check_signer(TAG_BINDING, BINDING_SIGNER)
    check_members(TAG_BINDING, statement)
    if root_key.public_key != statement["root_key"]:
        raise SignatureError(
            "the signing key is not the root_key the statement names",
            rule="the binding statement is signed by the key it binds",
        )
    return root_key.sign(TAG_BINDING, dict(statement), signer=BINDING_SIGNER)


def verify_binding(statement: Mapping[str, Any], signature: str) -> bool:
    """True if `signature` is the statement's own `root_key`'s signature over it."""
    check_signer(TAG_BINDING, BINDING_SIGNER)
    check_members(TAG_BINDING, statement)
    return keys.verify(
        statement["root_key"],
        signature,
        TAG_BINDING,
        dict(statement),
        signer=BINDING_SIGNER,
    )


def binding_of(document: Mapping[str, Any]) -> dict[str, Any]:
    """The binding statement of a card, all five members taken from the card."""
    payload = document["payload"]
    statement = {
        "ain": payload["ain"],
        "issuer": document["issuer"],
        "root_key": payload["root_key"],
        "generation": payload["generation"],
        "bound_at": payload["bound_at"],
    }
    check_members(TAG_BINDING, statement)
    return statement


# ---------------------------------------------------------------------------
# the device attestation
# ---------------------------------------------------------------------------


def device_attestation(
    *,
    ain: str,
    issuer: str,
    sign_key: str,
    dh_key: str,
    added_at: str,
    device_id: str | None = None,
) -> dict[str, Any]:
    """Build the six-member device attestation of tag `aida-id.v1.device`.

    `issuer` is a member, so an attestation is not replayable onto a card
    issued under the same root key at a different issuer. `id` is derived from
    `sign_key`; supplying it is allowed and is checked, never trusted.
    """
    canonical_sign_key = require_ed25519(sign_key, "sign_key")
    expected = keys.fingerprint(canonical_sign_key)
    if device_id is not None:
        supplied = require_fingerprint(device_id, "id")
        if supplied != expected:
            raise EncodingError(
                f"device id {supplied} is not the fingerprint of sign_key ({expected})",
                rule=_DEVICE_ID,
            )
    statement = {
        "ain": require_ain(ain),
        "issuer": require_issuer(issuer),
        "id": expected,
        "sign_key": canonical_sign_key,
        "dh_key": require_x25519(dh_key, "dh_key"),
        "added_at": require_canonical_ts(added_at, "added_at"),
    }
    check_members(TAG_DEVICE, statement)
    return statement


def sign_device_attestation(
    root_key: keys.SigningKey, statement: Mapping[str, Any]
) -> str:
    """Sign a device attestation with the holder's root key."""
    check_signer(TAG_DEVICE, DEVICE_SIGNER)
    check_members(TAG_DEVICE, statement)
    return root_key.sign(TAG_DEVICE, dict(statement), signer=DEVICE_SIGNER)


def verify_device_attestation(
    statement: Mapping[str, Any], signature: str, root_key: str
) -> bool:
    """True if `signature` is the root key's signature over the attestation."""
    check_signer(TAG_DEVICE, DEVICE_SIGNER)
    check_members(TAG_DEVICE, statement)
    return keys.verify(
        root_key, signature, TAG_DEVICE, dict(statement), signer=DEVICE_SIGNER
    )


def device_entry(
    statement: Mapping[str, Any], root_sig: str, *, revoked_at: str = ""
) -> dict[str, Any]:
    """Render an attestation and its signature as a card `devices[]` entry."""
    check_members(TAG_DEVICE, statement)
    return {
        "id": statement["id"],
        "sign_key": statement["sign_key"],
        "dh_key": statement["dh_key"],
        "added_at": statement["added_at"],
        "revoked_at": require_optional_ts(revoked_at, "revoked_at"),
        "root_sig": require_signature(root_sig, "root_sig"),
    }


def attestation_of(
    entry: Mapping[str, Any], *, ain: str, issuer: str
) -> dict[str, Any]:
    """Reconstruct the attestation preimage of a card device entry.

    `ain` and `issuer` come from the card that carries the entry; the other
    four members come from the entry itself.
    """
    statement = {
        "ain": ain,
        "issuer": issuer,
        "id": entry["id"],
        "sign_key": entry["sign_key"],
        "dh_key": entry["dh_key"],
        "added_at": entry["added_at"],
    }
    check_members(TAG_DEVICE, statement)
    return statement


# ---------------------------------------------------------------------------
# issuer identity
# ---------------------------------------------------------------------------


def onion_public_key(issuer: str) -> str:
    """The Ed25519 key a Tor v3 onion issuer locator encodes.

    The address IS the key: `base32(PUBKEY || CHECKSUM || VERSION)`, with
    `CHECKSUM = SHA3-256(".onion checksum" || PUBKEY || VERSION)[:2]`. Both the
    checksum and the version byte are checked, so "ends in the right character"
    is necessary and not sufficient.
    """
    locator = require_issuer(issuer)
    if not locator.endswith(ONION_SUFFIX):
        raise EncodingError(
            f"{locator!r} is not an onion locator", rule=_ISSUER_GRAMMAR
        )
    raw = base64.b32decode(locator[: -len(ONION_SUFFIX)].upper())
    public, checksum, version = raw[:32], raw[32:34], raw[34]
    if version != ONION_VERSION:
        raise EncodingError(
            f"onion version byte is {version}, not {ONION_VERSION}",
            rule="a v3 onion address carries version 3",
        )
    expected = hashlib.sha3_256(
        _ONION_CHECKSUM_LABEL + public + bytes([ONION_VERSION])
    ).digest()[:2]
    if checksum != expected:
        raise EncodingError(
            "onion address checksum does not hold",
            rule="a v3 onion address is checksummed",
        )
    return keys.format_ed25519(public)


@dataclass(frozen=True)
class IssuerKey:
    """One key of an issuer's published key set.

    `not_before` and `not_after` bound the window in which this key may have
    signed; `""` means open-ended on that side. A `revoked` key verifies
    nothing, ever, retroactively for every card regardless of `issued_at`.
    """

    key_id: str
    public_key: str
    alg: str = ALG_ED25519
    status: str = "active"
    not_before: str = ""
    not_after: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "public_key", require_ed25519(self.public_key, "public_key"))
        object.__setattr__(self, "key_id", require_fingerprint(self.key_id, "key_id"))
        if self.alg != ALG_ED25519:
            raise SignatureError(
                f"issuer key alg is {self.alg!r}, not {ALG_ED25519!r}", rule=_NO_FALLBACK
            )
        if self.status not in KEY_STATUSES:
            raise PolicyError(
                f"issuer key status is {self.status!r}, not one of {list(KEY_STATUSES)}",
                rule="the well-known status enum is closed and fails closed",
            )
        object.__setattr__(self, "not_before", require_optional_ts(self.not_before, "not_before"))
        object.__setattr__(self, "not_after", require_optional_ts(self.not_after, "not_after"))
        expected = keys.fingerprint(self.public_key)
        if self.key_id != expected:
            raise EncodingError(
                f"key_id {self.key_id} is not the fingerprint of its public_key ({expected})",
                rule="a key_id is the fingerprint of its own public key",
            )

    @classmethod
    def from_public_key(cls, public_key: str, **fields: Any) -> "IssuerKey":
        """Build a key whose `key_id` is computed rather than supplied."""
        canonical = require_ed25519(public_key, "public_key")
        return cls(key_id=keys.fingerprint(canonical), public_key=canonical, **fields)

    def covers(self, instant: str, tolerance_seconds: int = SKEW_SECONDS) -> bool:
        """True if `instant` falls inside `[not_before - skew, not_after + skew)`.

        The skew is the same one the ledger applies to a block's `ts`, and it
        is not a courtesy: a hand-off block signed by the outgoing key at
        exactly its `not_after` is conformant and is the common case, so a
        window evaluated without the tolerance rejects a valid rotation.

        **The tolerance has a ceiling.** It is the whole of this key's validity
        window: measured on the unbounded form, a key whose `not_after` passed
        in 2020 answered `True` for an instant in 2026 at
        `tolerance_seconds=10**9`, which is an issuer key rotation that never
        takes effect. `covers` is public on a public dataclass and is what
        `verify_card` step 8 and `verify_chain` decide a signature's key on.
        """
        require_bounded(
            tolerance_seconds,
            "tolerance_seconds",
            SKEW_SECONDS,
            why=(
                "it is this key's whole validity window; widened, a key whose"
                " not_after has passed goes on covering signatures and a"
                " rotation never takes effect"
            ),
        )
        return within_window(instant, self.not_before, self.not_after, tolerance_seconds)


@dataclass(frozen=True)
class IssuerKeySet:
    """An issuer's key set as of the moment it was resolved.

    `resolved_at` is load-bearing: a verifier MUST NOT honour a card whose
    issuer key set it last resolved more than 24 hours ago, because a key whose
    status has become `revoked` must stop verifying immediately.
    """

    issuer: str
    keys: tuple[IssuerKey, ...]
    resolved_at: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "keys", tuple(self.keys))
        if not self.keys:
            raise PolicyError(
                f"the key set for {self.issuer} is empty",
                rule="an empty keys array is fatal",
            )
        seen = [key.key_id for key in self.keys]
        if len(set(seen)) != len(seen):
            raise PolicyError(
                f"the key set for {self.issuer} repeats a key_id",
                rule="a duplicate key_id is fatal",
            )
        if self.resolved_at is not None:
            object.__setattr__(
                self, "resolved_at", require_canonical_ts(self.resolved_at, "resolved_at")
            )

    def select(self, key_id: str) -> IssuerKey | None:
        """The key whose fingerprint is `key_id`, or None."""
        for key in self.keys:
            if key.key_id == key_id:
                return key
        return None

    def age_seconds(self, now: str) -> int | None:
        """How long ago this set was resolved, or None if it does not say.

        Negative for a set that claims to have been resolved in the future.
        The value is reported, not repaired: step 8 refuses an age further
        ahead than the skew tolerance, because a one-sided ceiling (`age >
        max`) passes every negative age however large.
        """
        if self.resolved_at is None:
            return None
        return duration_seconds(self.resolved_at, now)


def onion_key_set(issuer: str, *, resolved_at: str | None = None) -> IssuerKeySet:
    """The one-key set an onion issuer carries in its own locator, no fetch.

    `resolved_at` is stamped with the current instant when the caller does not
    supply one. Nothing was fetched, so there is nothing to go stale -- but a
    set that states its age needs no exemption from the age ceiling, and step 8
    is then belt-and-braces rather than the only thing standing between an
    undated set and the revocation window.
    """
    return IssuerKeySet(
        issuer=issuer,
        keys=(IssuerKey.from_public_key(onion_public_key(issuer)),),
        resolved_at=resolved_at if resolved_at is not None else now_ts(),
    )


IssuerResolver = Callable[[str], "IssuerKeySet | None"]
"""Resolve an issuer locator to its key set, or None when it is unresolvable."""


@dataclass(frozen=True)
class IssuerPolicy:
    """A verifier's trust-store row for one issuer. The default is deny."""

    honor: str = "none"
    min_stage: str = "verified"
    initial_trust: int = 0

    def __post_init__(self) -> None:
        if self.honor not in HONORS:
            raise PolicyError(
                f"honor is {self.honor!r}, not one of {list(HONORS)}",
                rule="an issuer is honored full, provisional or none",
            )
        require_stage(self.min_stage, "min_stage")
        if isinstance(self.initial_trust, bool) or not isinstance(self.initial_trust, int):
            raise PolicyError(
                "initial_trust must be an integer", rule="trust is an integer 0-10"
            )


# ---------------------------------------------------------------------------
# signing bytes
# ---------------------------------------------------------------------------


def signed_region(document: Mapping[str, Any]) -> dict[str, Any]:
    """The card minus `signature`, and nothing else removed."""
    if isinstance(document, BaseModel):
        raise PolicyError(
            "the signed region is taken from the raw parsed document, never from a"
            " typed model, which can only canonicalize the members it kept",
            rule=_RAW_DOCUMENT,
        )
    if not isinstance(document, Mapping):
        raise MemberSetError(
            f"a card is a JSON object, got {type(document).__name__}",
            rule="the card envelope",
        )
    return {name: value for name, value in document.items() if name != "signature"}


def card_signing_bytes(document: Mapping[str, Any]) -> bytes:
    """`UTF8("aida-id.v1.card") || 0x00 || JCS(document minus "signature")`.

    Takes the raw parsed JSON. Passing a typed model is refused rather than
    accommodated: a model that dropped an unknown member computes the bytes of
    a different document, and the signature that verified would be a signature
    over something nobody sent.
    """
    return signing_bytes(TAG_CARD, signed_region(document))


# ---------------------------------------------------------------------------
# minting
# ---------------------------------------------------------------------------


_VERIFIES_BEFORE_SIGNING = "the issuer verifies before it signs"


def _refuse_extension_collisions(
    payload_extensions: Mapping[str, Any] | None,
    extensions: Mapping[str, Any] | None,
) -> None:
    """Refuse an extension named after a member `mint` has already verified."""
    clash = sorted(
        set(payload_extensions or ()) & (set(PAYLOAD_MEMBERS) | set(OPTIONAL_PAYLOAD_MEMBERS))
    )
    if clash:
        raise PolicyError(
            f"payload_extensions names the registered payload member(s) {clash},"
            " which would replace a value this mint verified before signing it",
            rule=_VERIFIES_BEFORE_SIGNING,
        )
    clash = sorted(set(extensions or ()) & (set(ENVELOPE_MEMBERS) | {"signature"}))
    if clash:
        raise PolicyError(
            f"extensions names the registered envelope member(s) {clash},"
            " which would replace a value this mint verified before signing it",
            rule=_VERIFIES_BEFORE_SIGNING,
        )


def mint(
    *,
    issuer_key: keys.SigningKey,
    issuer: str,
    ain: str,
    root_key: str,
    bound_at: str,
    binding_sig: str,
    generation: int = MIN_GENERATION,
    kind: str = "human",
    stage: str | None = None,
    devices: Sequence[Mapping[str, Any]] = (),
    channels: Sequence[Mapping[str, Any]] = (),
    issued_at: str | None = None,
    expires_at: str | None = None,
    lifetime_days: int = RECOMMENDED_LIFETIME_DAYS,
    extensions: Mapping[str, Any] | None = None,
    payload_extensions: Mapping[str, Any] | None = None,
    sort_devices: bool = True,
    anchors: Sequence[Mapping[str, Any]] | None = None,
    anchor_keys: "IssuerResolver | None" = None,
    legacy_real: bool = False,
) -> dict[str, Any]:
    """Issue a signed card over a verified binding and a verified device set.

    **Stage is earned, not chosen (charter v1.7).** With `anchors`, every
    anchor is verified against its attester's key before signing --
    `anchor_keys` resolves an https attester; a vouch and an onion attester
    carry their own key -- and `stage` is *computed* from their score at
    `issued_at`: `real` at `anchors.THRESHOLD` points or more, `verified`
    below. Passing a `stage` that disagrees is refused, because the writer
    runs the reader's predicate. Without `anchors` the card is the onion-era
    shape: `stage` defaults to `verified`, and `real` is refused unless the
    caller says `legacy_real=True` -- reissuing a subject whose REAL predates
    the revision, which an issuer SHOULD instead migrate by recording an
    `onion` anchor for the address it proved.

    The issuer verifies before it signs: the holder's `binding_sig` MUST verify
    over the five-member statement built from these arguments, and every device
    entry's `id` MUST be the fingerprint of its `sign_key` with a `root_sig`
    that verifies over the six-member attestation. An issuer that signs an
    unverified binding is asserting something it has not checked.

    Returns the raw document, which is the artifact -- the same mapping whose
    canonical bytes were signed.

    An extension MUST NOT be named after a registered member. Extensions are
    applied on top of the members this function has just verified, so an
    extension called `root_key`, `devices` or `issuer` would replace the value
    whose signature was checked and the issuer would sign the substitution --
    the invariant "the issuer verifies before it signs" being false. An
    unregistered name still passes through and is still covered by the
    signature; that is the extension mechanism and this check does not narrow
    it.

    **A writer that cannot produce an artifact its own verifier rejects.** That
    is the rule F-02 settled for `ledger.append`, and this is its second site.
    `mint` enforces, before it signs, every predicate of `verify_card` it is in
    a position to evaluate: the `MAX_DEVICES` / `MAX_CHANNELS` count bounds
    (step 5), one entry per device identifier (step 11 counts an identifier once
    per entry, and `login.device_entry_of` refuses a repeat by name), and the
    `MAX_CARD_BYTES` cap (step 1) measured on the canonical bytes it is about to
    sign. Before this, 400 entries produced a 127 010-byte card against a
    65 536-byte cap, which verified `INVALID` as bytes and `UNHONORED` as a
    mapping -- whether a freshly signed artifact was verifiable depended on
    which argument type the verifier was handed.

    The size measure is the canonical form, which is a lower bound on any
    serialization a caller may transmit: a document over the cap canonically is
    over it however it is rendered.
    """
    _refuse_extension_collisions(payload_extensions, extensions)
    if len(devices) > MAX_DEVICES:
        raise PolicyError(
            f"devices carries {len(devices)} entries, over the"
            f" {MAX_DEVICES}-entry cap this issuer's own verifier applies",
            rule=_COUNT_BOUND,
        )
    if len(channels) > MAX_CHANNELS:
        raise PolicyError(
            f"channels carries {len(channels)} entries, over the"
            f" {MAX_CHANNELS}-entry cap this issuer's own verifier applies",
            rule=_COUNT_BOUND,
        )
    locator = require_issuer(issuer)
    if is_onion_issuer(locator) and issuer_key.public_key != onion_public_key(locator):
        raise SignatureError(
            "an onion issuer's signing key MUST be the key its address encodes",
            rule="a Tor v3 address is self-certifying",
        )
    issued = require_canonical_ts(issued_at, "issued_at") if issued_at else now_ts()
    if expires_at is None:
        expires = format_ts(parse_ts(issued) + timedelta(days=lifetime_days))
    else:
        expires = require_canonical_ts(expires_at, "expires_at")
    bound = require_canonical_ts(bound_at, "bound_at")
    check_lifetime(bound, issued, expires)

    statement = binding_statement(
        ain=ain,
        issuer=locator,
        root_key=root_key,
        generation=generation,
        bound_at=bound,
    )
    if not verify_binding(statement, binding_sig):
        raise SignatureError(
            "binding_sig does not verify over this card's binding statement",
            rule="the issuer verifies the holder's binding before it signs",
        )

    anchor_entries: list[dict[str, Any]] | None = None
    if anchors is not None:
        from . import anchors as anchors_mod

        def resolve(attester: str) -> "IssuerKeySet | None":
            found = anchor_keys(attester) if anchor_keys is not None else None
            if found is None and attester == locator:
                # The issuer's own current key, which it is holding right now.
                # An anchor it signed under an earlier key needs `anchor_keys`.
                found = IssuerKeySet(
                    issuer=locator,
                    keys=(IssuerKey.from_public_key(issuer_key.public_key),),
                    resolved_at=issued,
                )
            return found

        anchor_entries, earned = anchors_mod.check_for_mint(
            anchors,
            ain=statement["ain"],
            issuer=locator,
            root_key=statement["root_key"],
            issued_at=issued,
            resolver=resolve,
        )
        if stage is not None and require_stage(stage) != earned.stage:
            raise PolicyError(
                f"stage {stage!r} disagrees with the anchors, which score"
                f" {earned.total} of {anchors_mod.THRESHOLD} at issued_at and so"
                f" make the card {earned.stage!r}",
                rule="REAL is anchor points at or above the threshold",
            )
        stage = earned.stage
    elif stage is None:
        stage = "verified"
    elif require_stage(stage) == "real" and not legacy_real:
        raise PolicyError(
            "a card is REAL because its anchors earned it; mint with anchors=, or"
            " pass legacy_real=True to reissue a subject whose REAL predates the"
            " anchor rule",
            rule="REAL is anchor points at or above the threshold",
        )

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in devices:
        if isinstance(entry, BaseModel):
            raise PolicyError(
                "a device entry is supplied as a raw mapping", rule=_RAW_DOCUMENT
            )
        rendered = dict(entry)
        attestation = attestation_of(rendered, ain=statement["ain"], issuer=locator)
        if attestation["id"] != keys.fingerprint(attestation["sign_key"]):
            raise EncodingError(
                f"device id {attestation['id']} is not the fingerprint of its sign_key",
                rule=_DEVICE_ID,
            )
        if attestation["id"] in seen:
            raise MemberSetError(
                f"devices names {attestation['id']} more than once",
                rule=_ONE_ENTRY_PER_DEVICE,
            )
        seen.add(attestation["id"])
        if not verify_device_attestation(
            attestation, rendered["root_sig"], statement["root_key"]
        ):
            raise SignatureError(
                f"device {attestation['id']} carries a root_sig that does not verify",
                rule="the issuer verifies every attestation before it signs",
            )
        entries.append(rendered)
    if sort_devices:
        entries.sort(key=lambda item: (item["added_at"], item["id"]))

    payload: dict[str, Any] = {
        "ain": statement["ain"],
        "generation": statement["generation"],
        "kind": require_kind(kind),
        "root_key": statement["root_key"],
        "bound_at": bound,
        "binding_sig": require_signature(binding_sig, "binding_sig"),
        "devices": entries,
        "channels": [dict(channel) for channel in channels],
        "stage": require_stage(stage),
        "issued_at": issued,
        "expires_at": expires,
    }
    if anchor_entries is not None:
        payload["anchors"] = anchor_entries
    payload.update(dict(payload_extensions or {}))

    document: dict[str, Any] = {
        "card": CARD_VERSION,
        "alg": ALG_ED25519,
        "issuer": locator,
        "issuer_key_id": issuer_key.fingerprint,
        "payload": payload,
    }
    document.update(dict(extensions or {}))
    document["signature"] = ""

    probe = {**document, "signature": _PLACEHOLDER_SIGNATURE}
    Card.model_validate(probe)
    check_counts(probe)
    size = len(canonicalize(probe))
    if size > MAX_CARD_BYTES:
        # The placeholder is exactly as long as a real base64url signature, so
        # this is the size of the artifact and not an estimate of it.
        raise PolicyError(
            f"this card canonicalizes to {size} bytes, over the"
            f" {MAX_CARD_BYTES}-byte cap its own verifier applies at step 1",
            rule=_COUNT_BOUND,
        )
    check_signer(TAG_CARD, CARD_SIGNER)
    document["signature"] = issuer_key.sign(
        TAG_CARD, signed_region(document), signer=CARD_SIGNER
    )
    return document


_PLACEHOLDER_SIGNATURE = keys.b64u_encode(bytes(keys.SIGNATURE_BYTES))
"""A syntactically valid all-zero signature, used only to validate before signing."""


# ---------------------------------------------------------------------------
# the canonical verification procedure
# ---------------------------------------------------------------------------


class CheckStatus(str, Enum):
    """What became of one step of the procedure."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class Outcome(str, Enum):
    """The five distinguishable results of verifying a card.

    A policy rejection is reported distinguishably from a cryptographic one,
    and version skew from either: collapsing the classes is a conformance
    failure, because an operator cannot tell an attack from a stale deployment.

    `UNEVALUATED` is the same argument applied to the verifier's own
    configuration: a deciding input was not supplied, so no verdict was
    reached. It is kept apart from `UNHONORED` -- a store was consulted and
    said no -- and from `INVALID` -- the card is not what it claims -- because
    an operator must be able to tell a misconfiguration from an attack. It is
    never `VALID`: an omitted argument MUST NOT silently remove a check.
    """

    VALID = "valid"
    INVALID = "invalid"
    UNHONORED = "unhonored"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNEVALUATED = "unevaluated"


@dataclass(frozen=True)
class Check:
    """One step of the procedure, and what became of it."""

    step: int
    name: str
    status: CheckStatus
    detail: str = ""

    def __str__(self) -> str:
        suffix = f" -- {self.detail}" if self.detail else ""
        return f"{self.step:>2}. {self.name}: {self.status.value}{suffix}"


STEPS: tuple[tuple[int, str], ...] = (
    (1, "size"),
    (2, "parse"),
    (3, "version"),
    (4, "alg"),
    (5, "members"),
    (6, "key_material"),
    (7, "window"),
    (8, "issuer_key"),
    (9, "envelope_signature"),
    (10, "binding"),
    (11, "devices"),
    (12, "freshness"),
    (13, "policy"),
)
"""The thirteen steps, in the one order this specification fixes.

Issuer-key resolution is step 8 and envelope verification is step 9, so a
signature is never checked against a key the verifier has not yet decided it
trusts. The trust store is step 13, the terminal step, so a policy rejection
can never be mistaken for a cryptographic one.
"""


@dataclass(frozen=True)
class CardVerification:
    """What a verifier did, and what it therefore may claim.

    `checks` covers all thirteen steps whatever happened, so a verifier can
    state which checks ran and which it skipped. That matters most for step 12:
    an offline verifier accepts a card whose binding has been superseded or
    whose device has been revoked, until `expires_at`. `claims_current_state`
    is false in that case, and hiding it would be the claim this specification
    refuses to make.
    """

    outcome: Outcome
    checks: tuple[Check, ...]
    document: Mapping[str, Any] | None = None
    issuer: str | None = None
    ain: str | None = None
    issuer_key: IssuerKey | None = None
    active_devices: tuple[str, ...] = ()
    revoked_devices: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    stage: str | None = None
    """The **effective** stage step 13 compared, never above `payload.stage`.

    For a card carrying `anchors` it is recomputed at `now` from the anchors
    that still count -- unexpired, unrevoked as far as this verifier knows,
    and with a signature it could check or the issuer's word for one it
    could not -- so an anchor that lapsed since issue drops a `real` card to
    `verified` here, without a reissue. `None` until step 5 has passed."""
    anchor_points: int | None = None
    """The anchor score behind `stage`, or `None` for an onion-era card."""
    anchor_score: Any = None
    """The `anchors.AnchorScore` behind `anchor_points` -- per kind, what
    counted and what did not and why -- so a door can say which anchors
    a holder could still add. `None` for an onion-era card."""
    anchors_current: bool = False
    """True only if a source of anchor revocations was consulted."""

    @property
    def ok(self) -> bool:
        """True only for a card that is cryptographically valid and honored."""
        return self.outcome is Outcome.VALID

    def __bool__(self) -> bool:
        return self.ok

    @property
    def failure(self) -> Check | None:
        """The step that failed, or None."""
        return next((c for c in self.checks if c.status is CheckStatus.FAILED), None)

    @property
    def performed(self) -> tuple[str, ...]:
        """The names of the checks that actually ran and passed."""
        return tuple(c.name for c in self.checks if c.status is CheckStatus.PASSED)

    @property
    def skipped(self) -> tuple[str, ...]:
        """The names of the checks that did not run."""
        return tuple(c.name for c in self.checks if c.status is CheckStatus.SKIPPED)

    def check(self, name: str) -> Check:
        """One step by name."""
        for item in self.checks:
            if item.name == name:
                return item
        raise KeyError(name)

    @property
    def claims_current_state(self) -> bool:
        """True only if freshness ran: otherwise the card is stale, not wrong."""
        return self.check("freshness").status is CheckStatus.PASSED

    def raise_for_status(self) -> "CardVerification":
        """Return self, or raise the typed failure the outcome names."""
        if self.ok:
            return self
        failed = self.failure
        detail = failed.detail if failed else self.outcome.value
        if self.outcome is Outcome.UNSUPPORTED_VERSION:
            raise PolicyError(detail, rule="card is the literal aida-id/v1")
        if self.outcome is Outcome.UNHONORED:
            raise PolicyError(detail, rule="the issuer trust store defaults to deny")
        if self.outcome is Outcome.UNEVALUATED:
            raise PolicyError(detail, rule=_DECIDING_INPUTS)
        raise SignatureError(detail, rule="the canonical card-verification procedure")

    def summary(self) -> str:
        """A human-readable transcript of the thirteen steps."""
        head = f"{self.outcome.value} ({self.issuer or '?'} / {self.ain or '?'})"
        body = "\n".join(str(item) for item in self.checks)
        tail = "".join(f"\nwarning: {w}" for w in self.warnings)
        return f"{head}\n{body}{tail}"


def _duplicate_free(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for name, value in pairs:
        if name in seen:
            raise ValueError(f"duplicate member name {name!r}")
        seen[name] = value
    return seen


def _reject_float(raw: str) -> Any:
    raise ValueError(f"fractional number {raw!r}; v1 signed JSON carries integers only")


def _reject_constant(raw: str) -> Any:
    raise ValueError(f"{raw} is not an I-JSON value")


def check_json_depth(text: str, maximum: int = MAX_JSON_DEPTH) -> int:
    """The deepest nesting in `text`, or a rejection past `maximum`.

    This runs *before* `json.loads`, because CPython's scanner answers deep
    nesting with `RecursionError` -- an untyped `RuntimeError` raised near the
    stack limit, where even the handler is unreliable. Every other rejection in
    this package is an `AidaIdError` and this one is too; the `RecursionError`
    catch in `parse_document` stays only as a backstop.

    The walk itself is `jcs.nesting_depth`, shared with the receipt parser. The
    ceiling differs between the two -- a card nests five levels, a claim set is
    flat -- but what counts as a level does not, and two copies of the scanner
    would be one rule with two implementations free to drift apart.
    """
    return nesting_depth(text, maximum, subject="the card")


def parse_document(raw: bytes | str) -> dict[str, Any]:
    """Parse card bytes under I-JSON rules: no duplicates, no floats, no NaN."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EncodingError(f"card is not valid UTF-8: {exc}", rule="I-JSON") from None
    else:
        text = raw
    check_json_depth(text)
    try:
        document = json.loads(
            text,
            object_pairs_hook=_duplicate_free,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise CanonicalizationError(f"card does not parse: {exc}", rule="I-JSON") from None
    if not isinstance(document, dict):
        raise MemberSetError(
            f"a card is a JSON object, got {type(document).__name__}",
            rule="the card envelope",
        )
    return document


def check_counts(
    document: Mapping[str, Any],
    *,
    max_devices: int = MAX_DEVICES,
    max_channels: int = MAX_CHANNELS,
) -> None:
    """Refuse a payload carrying more entries than a verifier will walk.

    This runs **first inside step 5**, before `validate_structure` walks
    anything, because everything that walk does is per entry. It deliberately
    says nothing about a payload that is not a mapping or an array that is not
    a list: those are `validate_structure`'s rejections and its messages are
    better. Counting is all this does.

    It is a public export and Ruling 15(a) applies to it, so the meaning of a
    quiet return is pinned here: it means **"no array is over its cap"** and it
    never means "this is a card". That is a narrow answer and not a neutral one
    -- for a document with no `payload` at all it is still true -- which is what
    separates it from `reconstruct_preimages` returning `()` for a block the
    rules forbid. A caller wanting a verdict calls `verify_card`.
    """
    payload = document.get("payload") if isinstance(document, Mapping) else None
    if not isinstance(payload, Mapping):
        return
    from .anchors import MAX_ANCHORS

    for name, ceiling in (
        ("devices", max_devices),
        ("channels", max_channels),
        ("anchors", MAX_ANCHORS),
    ):
        entries = payload.get(name)
        if isinstance(entries, list) and len(entries) > ceiling:
            raise MemberSetError(
                f"payload.{name} carries {len(entries)} entries, over the"
                f" {ceiling}-entry cap; the byte cap bounds the transport and"
                " this bounds the work",
                rule=_COUNT_BOUND,
            )


def validate_structure(document: Mapping[str, Any]) -> None:
    """Every member of a card against its type, length, alphabet and profile.

    Encoding checks only -- key *points* are step 6 and signatures are steps
    9 to 11. Nothing here repairs a value: a non-canonical member inside a
    signed object is a rejection, never an input to normalization.
    """
    if not isinstance(document, Mapping):
        raise MemberSetError(
            f"a card is a JSON object, got {type(document).__name__}",
            rule="the card envelope",
        )
    missing = [name for name in ENVELOPE_MEMBERS if name not in document]
    if missing:
        raise MemberSetError(
            f"the card envelope is missing {missing}", rule="the card envelope"
        )
    require_card_version(document["card"])
    require_issuer(document["issuer"])
    require_fingerprint(document["issuer_key_id"], "issuer_key_id")
    require_signature_shape(document["signature"], "signature")

    payload = document["payload"]
    if not isinstance(payload, Mapping):
        raise MemberSetError(
            f"payload is a JSON object, got {type(payload).__name__}",
            rule="the card payload",
        )
    absent = [name for name in PAYLOAD_MEMBERS if name not in payload]
    if absent:
        raise MemberSetError(f"the payload is missing {absent}", rule="the card payload")
    require_ain(payload["ain"])
    require_generation(payload["generation"])
    require_kind(payload["kind"])
    require_key_shape(payload["root_key"], "root_key", keys.ED25519_PREFIX)
    require_canonical_ts(payload["bound_at"], "bound_at")
    require_signature_shape(payload["binding_sig"], "binding_sig")
    require_stage(payload["stage"])
    require_canonical_ts(payload["issued_at"], "issued_at")
    require_canonical_ts(payload["expires_at"], "expires_at")

    for name in ("devices", "channels"):
        if not isinstance(payload[name], list):
            raise MemberSetError(
                f"payload.{name} is an array, got {type(payload[name]).__name__}",
                rule="the card payload",
            )
    for index, entry in enumerate(payload["devices"]):
        where = f"devices[{index}]"
        if not isinstance(entry, Mapping):
            raise MemberSetError(f"{where} is a JSON object", rule="the device object")
        gone = [name for name in DEVICE_MEMBERS if name not in entry]
        if gone:
            raise MemberSetError(f"{where} is missing {gone}", rule="the device object")
        require_fingerprint(entry["id"], f"{where}.id")
        require_key_shape(entry["sign_key"], f"{where}.sign_key", keys.ED25519_PREFIX)
        require_key_shape(entry["dh_key"], f"{where}.dh_key", keys.X25519_PREFIX)
        require_canonical_ts(entry["added_at"], f"{where}.added_at")
        require_optional_ts(entry["revoked_at"], f"{where}.revoked_at")
        require_signature_shape(entry["root_sig"], f"{where}.root_sig")
    for index, entry in enumerate(payload["channels"]):
        where = f"channels[{index}]"
        if not isinstance(entry, Mapping):
            raise MemberSetError(f"{where} is a JSON object", rule="the channel object")
        gone = [name for name in CHANNEL_MEMBERS if name not in entry]
        if gone:
            raise MemberSetError(f"{where} is missing {gone}", rule="the channel object")
        require_channel_kind(entry["kind"], f"{where}.kind")
        require_handle(entry["handle"], f"{where}.handle")
    if "anchors" in payload:
        from .anchors import require_anchors

        require_anchors(payload["anchors"])

    check_no_forbidden_members(document)
    canonicalize(signed_region(document))


def validate_key_material(document: Mapping[str, Any]) -> None:
    """Decode every key and signature: point encodings, low order, scalar range."""
    payload = document["payload"]
    require_ed25519(payload["root_key"], "root_key")
    require_signature(payload["binding_sig"], "binding_sig")
    require_signature(document["signature"], "signature")
    for index, entry in enumerate(payload["devices"]):
        where = f"devices[{index}]"
        require_ed25519(entry["sign_key"], f"{where}.sign_key")
        require_x25519(entry["dh_key"], f"{where}.dh_key")
        require_signature(entry["root_sig"], f"{where}.root_sig")
    for index, entry in enumerate(payload.get("anchors", ())):
        require_signature(entry["sig"], f"anchors[{index}].sig")


def _resolve(
    issuer: str,
    issuer_keys: IssuerKeySet | IssuerResolver | None,
) -> IssuerKeySet | None:
    if issuer_keys is None:
        return onion_key_set(issuer) if is_onion_issuer(issuer) else None
    if isinstance(issuer_keys, IssuerKeySet):
        return issuer_keys if issuer_keys.issuer == issuer else None
    resolved = issuer_keys(issuer)
    if resolved is None:
        return None
    if not isinstance(resolved, IssuerKeySet):
        raise PolicyError(
            f"the resolver returned {type(resolved).__name__}, not an IssuerKeySet",
            rule="issuer resolution returns a key set or nothing",
        )
    return resolved if resolved.issuer == issuer else None


def verify_card(
    document: bytes | str | Mapping[str, Any],
    *,
    issuer_keys: IssuerKeySet | IssuerResolver | None = None,
    trust_store: Mapping[str, IssuerPolicy] | None = None,
    generation_source: Callable[[str, str], int] | None = None,
    now: str | None = None,
    algorithms: frozenset[str] = ALGORITHMS,
    device_ids: Sequence[str] | None = None,
    max_bytes: int = MAX_CARD_BYTES,
    max_devices: int = MAX_DEVICES,
    max_channels: int = MAX_CHANNELS,
    key_set_max_age_seconds: int = KEY_SET_MAX_AGE_SECONDS,
    skew_seconds: int = SKEW_SECONDS,
    anchor_keys: IssuerResolver | None = None,
    anchor_revocations: "Callable[[str, str], Mapping[tuple[str, str, str], str]] | None" = None,
) -> CardVerification:
    """Run the one canonical card-verification procedure, in order.

    **Step 13 compares the effective stage (charter v1.7).** A card carrying
    `anchors` and saying `real` is REAL here only while its anchors still score
    `anchors.THRESHOLD` at `now`. Each anchor's own signature is checked where
    this verifier can resolve the attester -- a vouch and an onion attester
    carry their key, the card's own issuer is the key set of step 8, any other
    attester needs `anchor_keys` -- and an anchor whose signature fails counts
    for nothing. One whose attester cannot be resolved counts on the issuer's
    signature, which covers it, and says so in `warnings`. `anchor_revocations`
    is the chain's answer for `(issuer, ain)`; without it only expiry is
    applied, `anchors_current` is false, and the warning says that too. None of
    this can raise a stage: it can only find that a `real` card no longer is.

    The steps are performed in the order fixed by the specification and abort
    on the first failure. Issuer-key resolution (step 8) precedes envelope
    verification (step 9); the trust store (step 13) is terminal.

    Step 12 is online. It is recorded as SKIPPED when no generation source is
    supplied, and a verifier that skipped it MUST NOT claim to have verified
    revocation or rebind state -- `claims_current_state` on the result is how
    it says so. Skipping it narrows what the verdict means; it does not change
    whether the card is what it claims to be.

    Step 13 is policy and is different. `trust_store` decides the verdict, so
    its absence is not a narrower verdict but no verdict at all: the step is
    recorded FAILED and the outcome is `UNEVALUATED`, never `VALID`. An
    omitted argument MUST NOT silently remove a check. `{}` is a legal store
    meaning default-deny for every issuer and reports `UNHONORED`, which is a
    different and distinguishable answer.

    `max_devices` and `max_channels` are checked first inside step 5, before
    `validate_structure` walks anything, because steps 5 and 6 cost per entry
    and `max_bytes` bounds only the transport -- and is skipped entirely for a
    document that arrives already parsed. **The step order is not touched.**
    Issuer-key resolution is step 8 precisely so that a signature is never
    checked against a key the verifier has not yet decided it trusts; moving
    step 9 above steps 5 and 6 would be the cheaper rejection at the cost of
    the property the ordering exists for. The layer that may refuse early is
    the door's admission policy, which the specification does not order.

    **Every keyword below that widens a check has a ceiling** (`require_bounded`).
    The two that decide are `skew_seconds` and `key_set_max_age_seconds`; the
    three caps are conformance limits, so raising one accepts a document no
    conforming verifier may accept anyway. All five may be tightened, and a
    caller that wants no tolerance at all passes 0.
    """
    require_bounded(
        skew_seconds,
        "skew_seconds",
        SKEW_SECONDS,
        why=(
            "it is step 7's whole validity window, and a card's lifetime is the"
            " only expiry an offline door has (R12); widened, the expiry check"
            " does not fire at all"
        ),
    )
    require_bounded(
        key_set_max_age_seconds,
        "key_set_max_age_seconds",
        KEY_SET_MAX_AGE_SECONDS,
        why=(
            "this ceiling exists so that a key whose status has become"
            " 'revoked' takes effect; widened, an issuer's revocation never"
            " propagates to this verifier"
        ),
    )
    require_bounded(
        max_bytes,
        "max_bytes",
        MAX_CARD_BYTES,
        why=(
            "a card over the conformance cap is not a card this verifier may"
            " accept, so raising it buys only the parse cost F-11 bounded"
        ),
    )
    require_bounded(
        max_devices,
        "max_devices",
        MAX_DEVICES,
        why="steps 5 and 6 cost per entry, and the cap is what bounds them",
    )
    require_bounded(
        max_channels,
        "max_channels",
        MAX_CHANNELS,
        why="steps 5 and 6 cost per entry, and the cap is what bounds them",
    )
    reference = require_canonical_ts(now, "now") if now else now_ts()
    checks: list[Check] = []
    warnings: list[str] = []
    state: dict[str, Any] = {}

    def passed(step: int, name: str, detail: str = "") -> None:
        checks.append(Check(step, name, CheckStatus.PASSED, detail))

    def skipped(step: int, name: str, detail: str) -> None:
        checks.append(Check(step, name, CheckStatus.SKIPPED, detail))

    def finish(outcome: Outcome, step: int | None = None, detail: str = "") -> CardVerification:
        if step is not None:
            checks.append(Check(step, dict(STEPS)[step], CheckStatus.FAILED, detail))
        done = {item.step for item in checks}
        aborted = step
        for number, name in STEPS:
            if number not in done:
                note = f"not reached; aborted at step {aborted}" if aborted else ""
                checks.append(Check(number, name, CheckStatus.SKIPPED, note))
        payload = state.get("payload") or {}
        return CardVerification(
            outcome=outcome,
            checks=tuple(sorted(checks, key=lambda item: item.step)),
            document=state.get("document"),
            issuer=state.get("issuer"),
            ain=payload.get("ain") if isinstance(payload, Mapping) else None,
            issuer_key=state.get("issuer_key"),
            active_devices=tuple(state.get("active", ())),
            revoked_devices=tuple(state.get("revoked", ())),
            warnings=tuple(warnings),
            stage=state.get("stage"),
            anchor_points=state.get("anchor_points"),
            anchor_score=state.get("anchor_score"),
            anchors_current=bool(state.get("anchors_current")),
        )

    # 1. size
    raw: bytes | None = None
    if isinstance(document, (bytes, bytearray)):
        raw = bytes(document)
    elif isinstance(document, str):
        raw = document.encode("utf-8")
    if raw is None:
        skipped(1, "size", "the document was supplied already parsed; the caller enforces the cap")
    elif len(raw) > max_bytes:
        return finish(Outcome.INVALID, 1, f"card is {len(raw)} bytes, over the {max_bytes}-byte cap")
    else:
        passed(1, "size", f"{len(raw)} bytes")

    # 2. parse
    if raw is None:
        if isinstance(document, BaseModel):
            return finish(
                Outcome.INVALID,
                2,
                "a typed model is not a document; verification canonicalizes raw parsed JSON",
            )
        if not isinstance(document, Mapping):
            return finish(Outcome.INVALID, 2, f"a card is a JSON object, got {type(document).__name__}")
        parsed = dict(document)
        skipped(2, "parse", "the caller parsed the document; I-JSON rules were theirs to enforce")
    else:
        try:
            parsed = parse_document(raw)
        except AidaIdError as exc:
            return finish(Outcome.INVALID, 2, exc.message)
        passed(2, "parse", "I-JSON, no duplicate members")
    state["document"] = parsed

    # 3. version
    try:
        require_card_version(parsed.get("card"))
    except AidaIdError as exc:
        return finish(Outcome.UNSUPPORTED_VERSION, 3, exc.message)
    passed(3, "version", CARD_VERSION)

    # 4. alg
    try:
        require_alg(parsed.get("alg"), algorithms)
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 4, exc.message)
    passed(4, "alg", str(parsed["alg"]))

    # 5. members -- counts first, because everything below this line is per entry
    try:
        check_counts(parsed, max_devices=max_devices, max_channels=max_channels)
        validate_structure(parsed)
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 5, exc.message)
    state["issuer"] = parsed["issuer"]
    state["payload"] = parsed["payload"]
    state["stage"] = parsed["payload"]["stage"]
    passed(5, "members", "presence, type, alphabet, canonical encodings, timestamp profile")

    # 6. key material
    try:
        validate_key_material(parsed)
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 6, exc.message)
    passed(6, "key_material", "32-byte decode, canonical points, small order rejected")

    # 7. window
    payload = parsed["payload"]
    try:
        warnings.extend(
            check_lifetime(payload["bound_at"], payload["issued_at"], payload["expires_at"])
        )
        if duration_seconds(reference, payload["issued_at"]) > skew_seconds:
            raise ExpiryError(
                f"issued_at {payload['issued_at']} is in the future beyond the"
                f" +/-{skew_seconds}s tolerance",
                rule="clock skew tolerance",
            )
        if duration_seconds(payload["expires_at"], reference) > skew_seconds:
            raise ExpiryError(
                f"the card expired at {payload['expires_at']}", rule="the card validity window"
            )
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 7, exc.message)
    passed(7, "window", f"{payload['issued_at']} .. {payload['expires_at']}")

    # 8. issuer key resolution -- before any signature is checked
    issuer = parsed["issuer"]
    key_set = _resolve(issuer, issuer_keys)
    if key_set is None:
        return finish(
            Outcome.INVALID,
            8,
            f"{issuer} is unresolvable; a fetch failure is fail-closed, never a stale cache",
        )
    age = key_set.age_seconds(reference)
    if age is None and not is_onion_issuer(issuer):
        # The ceiling exists so that a key whose status has become `revoked`
        # stops verifying within a day. A set that does not say when it was
        # resolved has no age to compare, so the ceiling cannot be applied --
        # and omitting one optional member is then the cheapest way past the
        # revocation window. An onion issuer is the one exemption: its address
        # IS its key, nothing was resolved, and nothing can go stale.
        return finish(
            Outcome.INVALID,
            8,
            f"the key set for {issuer} does not state when it was resolved, so the"
            f" {key_set_max_age_seconds}s ceiling cannot be applied to it",
        )
    if age is not None and age < -skew_seconds:
        # The ceiling is `age > max`, and `age` is negative for a set resolved
        # in the future, so a `resolved_at` ahead of the verifier's clock walks
        # past the ceiling however far ahead it is -- unbounded exemption from
        # the revocation window from one member. Step 7 bounds the card's own
        # `issued_at` on both sides; this is the same bound on the same side.
        # `resolved_at` stays optional: a set that does not state its age is
        # refused above, and this refuses one that states an impossible age.
        return finish(
            Outcome.INVALID,
            8,
            f"the key set for {issuer} says it was resolved at {key_set.resolved_at},"
            f" which is {-age}s in the future beyond the +/-{skew_seconds}s tolerance",
        )
    if age is not None and age > key_set_max_age_seconds:
        return finish(
            Outcome.INVALID,
            8,
            f"the key set for {issuer} was resolved {age}s ago, beyond"
            f" {key_set_max_age_seconds}s; it MUST be re-resolved first",
        )
    issuer_key = key_set.select(parsed["issuer_key_id"])
    if issuer_key is None:
        return finish(
            Outcome.INVALID, 8, f"{issuer} publishes no key {parsed['issuer_key_id']}"
        )
    if issuer_key.status == "revoked":
        return finish(
            Outcome.INVALID,
            8,
            f"issuer key {issuer_key.key_id} is revoked; a revoked key verifies nothing, ever",
        )
    if not issuer_key.covers(payload["issued_at"]):
        return finish(
            Outcome.INVALID,
            8,
            f"issued_at {payload['issued_at']} falls outside the validity window of"
            f" issuer key {issuer_key.key_id}",
        )
    state["issuer_key"] = issuer_key
    passed(8, "issuer_key", f"{issuer_key.key_id} ({issuer_key.status})")

    # 9. envelope signature, over the raw parsed document
    try:
        check_signer(TAG_CARD, CARD_SIGNER)
        ok = keys.verify(
            issuer_key.public_key,
            parsed["signature"],
            TAG_CARD,
            signed_region(parsed),
            signer=CARD_SIGNER,
        )
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 9, exc.message)
    if not ok:
        return finish(Outcome.INVALID, 9, "the issuer's signature does not verify over this document")
    passed(9, "envelope_signature", f"tag {TAG_CARD}")

    # 10. the holder's half
    try:
        bound = verify_binding(binding_of(parsed), payload["binding_sig"])
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 10, exc.message)
    if not bound:
        return finish(Outcome.INVALID, 10, "binding_sig does not verify under payload.root_key")
    passed(10, "binding", f"tag {TAG_BINDING}, five members from this card")

    # 11. devices
    wanted = None if device_ids is None else set(device_ids)
    active: list[str] = []
    revoked: list[str] = []
    try:
        for index, entry in enumerate(payload["devices"]):
            expected = keys.fingerprint(entry["sign_key"])
            if entry["id"] != expected:
                return finish(
                    Outcome.INVALID,
                    11,
                    f"devices[{index}].id is {entry['id']}, not the fingerprint of its"
                    f" sign_key ({expected})",
                )
            attestation = attestation_of(entry, ain=payload["ain"], issuer=issuer)
            if not verify_device_attestation(attestation, entry["root_sig"], payload["root_key"]):
                return finish(
                    Outcome.INVALID,
                    11,
                    f"devices[{index}].root_sig does not verify under payload.root_key",
                )
            (revoked if entry["revoked_at"] else active).append(entry["id"])
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 11, exc.message)
    state["active"] = active
    state["revoked"] = revoked
    if wanted is not None:
        unknown = sorted(wanted - set(active) - set(revoked))
        if unknown:
            return finish(Outcome.INVALID, 11, f"the card carries no device {unknown}")
        dead = sorted(wanted & set(revoked))
        if dead:
            return finish(Outcome.INVALID, 11, f"device {dead} is revoked and inactive for all purposes")
    passed(11, "devices", f"{len(active)} active, {len(revoked)} revoked")

    # 12. freshness -- online by construction
    if generation_source is None:
        skipped(
            12,
            "freshness",
            "no chain or checkpoint was consulted; this verifier MUST NOT claim to have"
            " verified revocation or rebind state",
        )
    else:
        current = generation_source(issuer, payload["ain"])
        if not isinstance(current, int) or isinstance(current, bool):
            raise PolicyError(
                f"the generation source returned {type(current).__name__}, not an integer",
                rule="freshness is established from a checkpoint or chain",
            )
        if payload["generation"] < current:
            return finish(
                Outcome.INVALID,
                12,
                f"the card is at generation {payload['generation']};"
                f" {issuer} is at {current}",
            )
        if payload["generation"] > current:
            return finish(
                Outcome.INVALID,
                12,
                f"the card claims generation {payload['generation']} above the"
                f" current {current}, which is an alarm, not a rotation",
            )
        passed(12, "freshness", f"generation {current} is current")

    # 13. policy, terminal
    if trust_store is None:
        # Not SKIPPED and not VALID. `CardVerification.__bool__` is `ok`, so
        # `if verify_card(doc): admit()` would otherwise admit a card from any
        # issuer on earth the moment a caller forgot one keyword -- the same
        # shape as v0's silent HMAC downgrade. The absence of the deciding
        # input is a deployment error, and it reads as one.
        return finish(
            Outcome.UNEVALUATED,
            13,
            "no issuer trust store was supplied; a verdict requires the deciding"
            " input and the default is deny",
        )
    policy = trust_store.get(issuer, IssuerPolicy())
    if not isinstance(policy, IssuerPolicy):
        raise PolicyError(
            f"the trust store holds {type(policy).__name__} for {issuer}, not an IssuerPolicy",
            rule="the issuer trust store",
        )
    minimum = require_stage(policy.min_stage, "min_stage")
    if policy.honor == "none":
        return finish(
            Outcome.UNHONORED, 13, f"{issuer} is honored 'none'; the default is deny"
        )
    effective = _effective_stage(
        payload,
        issuer=issuer,
        key_set=key_set,
        anchor_keys=anchor_keys,
        anchor_revocations=anchor_revocations,
        reference=reference,
        state=state,
        warnings=warnings,
        on_issuers_word=policy.honor == "full",
    )
    if not stage_at_least(effective, minimum):
        if effective != payload["stage"]:
            detail = (
                f"stage {payload['stage']} is now {effective}: its anchors score"
                f" {state.get('anchor_points')} at {reference}, below the threshold,"
                f" and this door's minimum is {minimum}"
            )
        else:
            detail = f"stage {effective} is below this door's minimum {minimum}"
        return finish(Outcome.UNHONORED, 13, detail)
    passed(13, "policy", f"honor {policy.honor}, min_stage {minimum}, stage {effective}")
    return finish(Outcome.VALID)


def _effective_stage(
    payload: Mapping[str, Any],
    *,
    issuer: str,
    key_set: IssuerKeySet,
    anchor_keys: IssuerResolver | None,
    anchor_revocations: "Callable[[str, str], Mapping[tuple[str, str, str], str]] | None",
    reference: str,
    state: dict[str, Any],
    warnings: list[str],
    on_issuers_word: bool,
) -> str:
    """Step 13's stage: `payload.stage`, lowered if the anchors no longer earn it.

    `on_issuers_word` is whether an anchor whose attester this verifier cannot
    resolve may count on the card's own signature. It may for an issuer honored
    `full`; for a `provisional` one it may not (section 8.3): counting evidence on
    the word of an issuer the operator will not take the word of is no evidence.
    """
    asserted = payload["stage"]
    if "anchors" not in payload:
        state["stage"] = asserted
        return asserted
    from . import anchors as anchors_mod

    revoked = None
    if anchor_revocations is not None:
        revoked = anchor_revocations(issuer, payload["ain"])
        state["anchors_current"] = True

    def resolve(attester: str) -> IssuerKeySet | None:
        if attester == issuer:
            return key_set
        return anchor_keys(attester) if anchor_keys is not None else None

    usable: list[Mapping[str, Any]] = []
    for index, anchor in enumerate(payload["anchors"]):
        own_key = anchor["kind"] == "vouch" or is_onion_issuer(anchor["attester"])
        if not own_key and resolve(anchor["attester"]) is None:
            if on_issuers_word:
                warnings.append(
                    f"anchors[{index}] ({anchor['kind']} from {anchor['attester']})"
                    " counted on the issuer's signature: this verifier cannot"
                    " resolve its attester"
                )
                usable.append(anchor)
            else:
                warnings.append(
                    f"anchors[{index}] ({anchor['kind']} from {anchor['attester']})"
                    " does not count: its attester is unresolvable here and the"
                    " issuer is honored provisional, so its word is not enough"
                )
            continue
        try:
            anchors_mod.verify_anchor(
                anchor,
                ain=payload["ain"],
                issuer=issuer,
                root_key=payload["root_key"],
                resolver=resolve,
            )
        except AidaIdError as exc:
            warnings.append(f"anchors[{index}] does not count: {exc.message}")
            continue
        usable.append(anchor)
    earned = anchors_mod.score(
        usable,
        at=reference,
        ain=payload["ain"],
        root_key=payload["root_key"],
        revoked=revoked,
    )
    state["anchor_points"] = earned.total
    state["anchor_score"] = earned
    if revoked is None:
        warnings.append(
            "anchor revocations were not consulted; only expiry was applied to the"
            " anchors"
        )
    effective = asserted if asserted != "real" else earned.stage
    state["stage"] = effective
    return effective


__all__ = [
    "ALGORITHMS",
    "ALG_ED25519",
    "CARD_VERSION",
    "CHANNEL_MEMBERS",
    "DEVICE_MEMBERS",
    "ENVELOPE_MEMBERS",
    "FORBIDDEN_MEMBERS",
    "HONORS",
    "HTTPS_SCHEME",
    "KEY_SET_MAX_AGE_SECONDS",
    "KEY_STATUSES",
    "KINDS",
    "MAX_CARD_BYTES",
    "MAX_CHANNELS",
    "MAX_DEVICES",
    "MAX_GENERATION",
    "MAX_ISSUER_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_LIFETIME_DAYS",
    "MAX_LIFETIME_SECONDS",
    "MIN_GENERATION",
    "NON_STAGES",
    "ONION_SUFFIX",
    "OPTIONAL_PAYLOAD_MEMBERS",
    "PAYLOAD_MEMBERS",
    "RECOMMENDED_LIFETIME_DAYS",
    "STAGES",
    "STEPS",
    "Card",
    "CardPayload",
    "CardVerification",
    "ChannelEntry",
    "Check",
    "CheckStatus",
    "DeviceEntry",
    "IssuerKey",
    "IssuerKeySet",
    "IssuerPolicy",
    "IssuerResolver",
    "Outcome",
    "attestation_of",
    "binding_of",
    "binding_statement",
    "card_signing_bytes",
    "check_counts",
    "check_json_depth",
    "check_lifetime",
    "check_no_forbidden_members",
    "device_attestation",
    "device_entry",
    "is_onion_issuer",
    "mint",
    "normalize_issuer",
    "onion_key_set",
    "onion_public_key",
    "parse_document",
    "require_ain",
    "require_alg",
    "require_card_version",
    "require_channel_kind",
    "require_bounded",
    "require_ed25519",
    "require_fingerprint",
    "require_generation",
    "require_handle",
    "require_issuer",
    "require_key_shape",
    "require_kind",
    "require_optional_ts",
    "require_signature",
    "require_signature_shape",
    "require_stage",
    "require_x25519",
    "sign_binding",
    "sign_device_attestation",
    "signed_region",
    "stage_at_least",
    "stage_rank",
    "validate_key_material",
    "validate_structure",
    "verify_binding",
    "verify_card",
    "verify_device_attestation",
    "walk_members",
]
