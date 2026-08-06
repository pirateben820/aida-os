"""
The receipt token: a compact, PASETO-shaped record of one login.

    aida-receipt.v1.<base64url-nopad(JCS(claims))>.<base64url-nopad(sig)>

Not a JWT, and the difference is the whole point. No field of the token
chooses a key and no field declares an algorithm: the prefix is a fixed
literal, the algorithm is fixed by this specification, and the verification
key is selected from request context through the `(audience -> key)` mapping
a consumer configures out of band. That removes `alg: none` and the
RS256/HS256 confusion by construction rather than by discipline -- and it
removes the same defect from the other direction, the predecessor's silent
Ed25519-to-HMAC downgrade whose only discriminator was signature length.

The prefix is *not* inside the signed bytes, so it is a parse-time gate and
never a cryptographic binding. The binding is the `aida-id.v1.receipt` domain
tag, which is why no signature produced for any other purpose in this system
can be pasted into a receipt-shaped string.

Tokens are non-malleable. Both trailing segments MUST be canonical unpadded
base64url, the decoded payload MUST already be valid JCS, and
re-canonicalizing the parsed claims MUST reproduce those bytes exactly. Two
spellings of one claim set must never both verify, because the deny-list is
keyed on the digest of the whole token string.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from . import keys
from .card import (
    require_ain,
    require_fingerprint,
    require_issuer,
    require_stage,
)
from .errors import (
    AidaIdError,
    CanonicalizationError,
    EncodingError,
    ExpiryError,
    MemberSetError,
    PolicyError,
)
from .jcs import canonicalize, nesting_depth
from .store import (
    KEEP_NOTHING,
    QUARANTINE_SUFFIX,
    RETENTION_TOLERANCE_SECONDS,
    STORE_ROOT_ENV_VARS,
    StoreLayout,
    SweepPolicy,
    bucket_path,
    default_store_root,
    digest_name,
    live_buckets,
    locate_in_buckets,
    purge_live_buckets,
    purge_quarantined,
    skip_nothing,
    sweep_expiring_buckets,
)
from .tags import REGISTRY, TAG_RECEIPT, check_members
from .timefmt import (
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
    require_canonical_ts,
)

RECEIPT_PREFIX = "aida-receipt.v1."
RECEIPT_SEGMENTS = 2

RECEIPT_CLAIMS: tuple[str, ...] = REGISTRY[TAG_RECEIPT].members
"""The nine REQUIRED claims, taken from the registry row rather than restated."""

MAX_RECEIPT_TTL_SECONDS = 24 * 3600
RECOMMENDED_RECEIPT_TTL_SECONDS = 900

DENY_TOLERANCE_SECONDS: int = RETENTION_TOLERANCE_SECONDS
"""How long past its own `expires_at` a receipt is still admitted -- and so how
long a record that it was presented MUST outlive it.

**It is `store.RETENTION_TOLERANCE_SECONDS`, not a second reading of
`SKEW_SECONDS`.** The two were written `= SKEW_SECONDS` in two modules with
nothing tying them together, which is the *exact shape* of the defect the deny
list already has a scar from: the reader's window and the store's retention
horizon were separately correct and could be separately edited, and while they
disagreed a spent single-use token was presentable twice. That two numbers
happen to be equal today is not a rule; one of them being derived from the other
is. `store` is the authority because it is the module that decides retention,
and this is the module that decides acceptance -- acceptance may never outrun
the record that guards it, so acceptance derives from retention and not the
reverse.

**One number, one rule, stated here rather than restated at each site.**
`verify_receipt` accepts a token until `expires_at + skew_seconds`. Every
deny-list expiry decision in this module used to compare against the strict
`expires_at`, and the bucket a record was filed in was keyed on the strict
boundary as well: five sites, all wrong in the same direction, none of them
wrong on its own terms. The consequence was that a receipt correctly recorded
as spent was forgotten **while it was still being accepted** -- a single-use
token presentable twice for 300 s out of every 3 600, and an explicit
revocation that lapsed at the same instant, with no race and no sweep.

The rule that replaces them: **anything recording "this token was used"
outlives every window in which that token is still accepted.** No reader may
open a wider window than this one -- `require_acceptance_tolerance` refuses a
`skew_seconds` above it -- so this is the largest tolerance any consumer of
these stores can apply, which is exactly what makes it the retention rule."""

MAX_DENY_EXPIRY_SECONDS: int = MAX_RECEIPT_TTL_SECONDS + DENY_TOLERANCE_SECONDS
"""The furthest ahead of now a deny-list entry's `expires_at` may be.

It is the furthest a *conforming* receipt reaches: `verify_receipt` admits an
`issued_at` up to `skew_seconds` in the future -- bounded by
`DENY_TOLERANCE_SECONDS`, which is why that is the term here rather than a third
independent reading of `SKEW_SECONDS` -- and the lifetime ceiling is
`MAX_RECEIPT_TTL_SECONDS`. An entry beyond it is one the store cannot keep --
it lands past the last bucket any reader consults, where `is_denied` reports
not-denied, the revocation is a silent no-op, and no sweep can reclaim the
directory -- so it is refused rather than written where nothing looks."""

DENY_HORIZON_SECONDS: int = MAX_DENY_EXPIRY_SECONDS + DENY_TOLERANCE_SECONDS
"""How far ahead a reader of these stores looks, and how long a bucket is kept.

**A store's retention horizon is the horizon its consumer accepts, not the one
its writer stamped.** Every bucket call in this module passes this one value,
so `live_buckets`, `sweep_expiring_buckets`, `purge_live_buckets` and
`locate_in_buckets` cannot disagree about which buckets are live."""

MAX_RECEIPT_BYTES: int = 8 * 1024
"""The ceiling on a compact token, checked before the base64 decode.

Every other entry point in this package caps its input; a receipt arrives on
an unauthenticated path and is parsed before anything else, so it caps its
own. The nine-claim set canonicalizes to a few hundred bytes and the token is
ASCII, so 8 KiB is generous by an order of magnitude."""

MAX_JSON_DEPTH: int = 8
"""The nesting ceiling on a claim payload. The claim set is flat -- one object
of nine scalars -- so any nesting at all is already anomalous."""

MIN_TRUST = 0
MAX_TRUST = 10

RANKS: tuple[str, ...] = ("crew", "pathfinder", "captain", "admiral")
RANK_BANDS: tuple[tuple[int, int, str], ...] = (
    (0, 2, "crew"),
    (3, 5, "pathfinder"),
    (6, 8, "captain"),
    (9, 10, "admiral"),
)
"""Four tiers and no fifth. `user` is a default that leaked into v0 cards as
if it were a tier; it is a bug, and this table is closed against it."""

_TOKEN_SHAPE = (
    "a receipt is the literal aida-receipt.v1. prefix and two base64url-nopad segments"
)
_NON_MALLEABLE = "the payload segment is canonical JCS and has exactly one spelling"
_B64URL = "base64url without padding, RFC 4648 section 5, canonical trailing bits"
_TTL = f"expires_at - issued_at MUST NOT exceed {MAX_RECEIPT_TTL_SECONDS // 3600} hours"
_CLOSED = "the receipt claim set is closed in v1"
_TRUST = f"trust is an integer {MIN_TRUST}-{MAX_TRUST}"
_KEY_SELECTION = (
    "key selection is fixed by request context, never by token content;"
    " trial verification across configured keys is non-conformant"
)
_FAIL_CLOSED = "a deny-list entry that cannot be persisted fails the operation"
_SWEEP = "a store with a TTL enforces it without an operator's help"
_ACCEPTANCE = (
    "a record that a token was used outlives every window in which that token"
    " is still accepted"
)
_KEEPABLE = "a store refuses an expiry it cannot keep"

_UNBUDGETED: int = 1 << 30
"""What an operator's full walk passes where the write path passes a budget.

`SweepPolicy` refuses a budget below 1 and repairs nothing, so "unbudgeted" is
spelled as a bound no store can reach rather than as a zero that some later
edit silently corrects. It is not a constant anybody tunes."""


def _drop(path: Path) -> int:
    """Unlink `path`, reporting 1 if it went and 0 if it could not.

    Two callers, both of which have *read* the entry first: `is_denied`, which
    removes one it found expired, and `deny`, which removes an entry it is
    about to rewrite into a different bucket. Housekeeping unlinks nothing
    through here: `store.sweep_expiring_buckets` drops whole past buckets from
    the layout, and `store.purge_live_buckets` carries the rule that a record
    whose expiry cannot be determined is never deleted.
    """
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return 0
    return 1


# ---------------------------------------------------------------------------
# ranks
# ---------------------------------------------------------------------------


def require_trust(value: object, member: str = "trust") -> int:
    """An integer trust score in `[0, 10]`; no floats anywhere in signed JSON."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{member} must be an integer, got {type(value).__name__}", rule=_TRUST
        )
    if not MIN_TRUST <= value <= MAX_TRUST:
        raise PolicyError(f"{member} is {value}, outside [{MIN_TRUST}, {MAX_TRUST}]", rule=_TRUST)
    return value


def rank_for_trust(trust: int) -> str:
    """The rank tier a trust score falls in."""
    score = require_trust(trust)
    for low, high, rank in RANK_BANDS:
        if low <= score <= high:
            return rank
    raise PolicyError(f"no rank band covers trust {score}", rule=_TRUST)


def require_rank(value: object, trust: int, member: str = "rank") -> str:
    """A rank that is one of the four tiers and is the band its `trust` falls in.

    The specification derives `rank` from `trust`, so a token whose two values
    disagree is malformed rather than merely unusual: a consumer reading one of
    them would authorize differently from a consumer reading the other.
    """
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} must be a string, got {type(value).__name__}",
            rule="rank is one of four tiers",
        )
    if value not in RANKS:
        raise PolicyError(
            f"{member} is {value!r}, not one of {list(RANKS)}",
            rule="rank is one of four tiers",
        )
    expected = rank_for_trust(trust)
    if value != expected:
        raise PolicyError(
            f"{member} is {value!r} but trust {trust} is the {expected!r} band",
            rule="rank is derived from trust",
        )
    return value


# ---------------------------------------------------------------------------
# the claim set
# ---------------------------------------------------------------------------


def receipt_claims(
    *,
    ain: str,
    issuer: str,
    audience: str,
    device_id: str,
    stage: str,
    trust: int = 0,
    rank: str | None = None,
    issued_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int = RECOMMENDED_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    """Build the nine-claim receipt set.

    `issuer` names the **card** issuer -- the party whose key satisfied the
    card's envelope check -- and is never the signer. `trust` and `rank` are
    the minting verifier's own values, and a verifier with no opinion emits
    `0` and `crew`: there is no absent-claim form.
    """
    issued = require_canonical_ts(issued_at, "issued_at") if issued_at else now_ts()
    if expires_at is None:
        if not 0 < ttl_seconds <= MAX_RECEIPT_TTL_SECONDS:
            raise ExpiryError(
                f"ttl_seconds is {ttl_seconds}, outside (0, {MAX_RECEIPT_TTL_SECONDS}]",
                rule=_TTL,
            )
        expires = _shift(issued, ttl_seconds)
    else:
        expires = require_canonical_ts(expires_at, "expires_at")
    score = require_trust(trust)
    claims = {
        "ain": require_ain(ain),
        "issuer": require_issuer(issuer),
        "audience": require_issuer(audience, "audience"),
        "device_id": require_fingerprint(device_id, "device_id"),
        "stage": require_stage(stage),
        "trust": score,
        "rank": require_rank(rank_for_trust(score) if rank is None else rank, score),
        "issued_at": issued,
        "expires_at": expires,
    }
    return check_claims(claims)


def check_claims(claims: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce the closed claim set, every claim's grammar, and the TTL ceiling.

    Closed on purpose, and deliberately the opposite of the card's extension
    rule: a card is long-lived and must survive schema evolution, while an
    unrecognized claim in a short-lived authorization artefact is likelier to
    be authority smuggled past an old consumer than a legitimate extension.
    """
    if not isinstance(claims, Mapping):
        raise MemberSetError(
            f"a claim set is a JSON object, got {type(claims).__name__}", rule=_CLOSED
        )
    check_members(TAG_RECEIPT, dict(claims))
    require_ain(claims["ain"])
    require_issuer(claims["issuer"])
    require_issuer(claims["audience"], "audience")
    require_fingerprint(claims["device_id"], "device_id")
    require_stage(claims["stage"])
    score = require_trust(claims["trust"])
    require_rank(claims["rank"], score)
    issued = require_canonical_ts(claims["issued_at"], "issued_at")
    expires = require_canonical_ts(claims["expires_at"], "expires_at")
    lifetime = duration_seconds(issued, expires)
    if lifetime <= 0:
        raise ExpiryError(
            f"expires_at {expires} does not follow issued_at {issued}", rule=_TTL
        )
    if lifetime > MAX_RECEIPT_TTL_SECONDS:
        raise ExpiryError(
            f"receipt lifetime is {lifetime}s, beyond the"
            f" {MAX_RECEIPT_TTL_SECONDS}s ceiling",
            rule=_TTL,
        )
    return dict(claims)


def _shift(instant: str, seconds: int) -> str:
    return format_ts(parse_ts(instant) + timedelta(seconds=seconds))


# ---------------------------------------------------------------------------
# the compact token codec
# ---------------------------------------------------------------------------


def b64u_decode_any(text: object, *, member: str) -> bytes:
    """Decode a canonical unpadded base64url segment of any length.

    Padding, an out-of-alphabet character, an impossible length and non-zero
    spare bits in the final character are each a rejection. The last of those
    is what makes a token non-malleable: without it one claim set has several
    accepted spellings and a digest-keyed deny-list is trivially evaded.
    """
    if not isinstance(text, str):
        raise EncodingError(
            f"{member} must be a string, got {type(text).__name__}", rule=_B64URL
        )
    if not text:
        raise EncodingError(f"{member} is empty", rule=_B64URL)
    if "=" in text:
        raise EncodingError(f"{member} carries base64url padding", rule=_B64URL)
    for char in text:
        if char not in keys.B64URL_ALPHABET:
            raise EncodingError(f"{member} has an invalid character {char!r}", rule=_B64URL)
    if len(text) % 4 == 1:
        raise EncodingError(
            f"{member} is {len(text)} characters, which no byte string encodes to",
            rule=_B64URL,
        )
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if keys.b64u_encode(raw) != text:
        raise EncodingError(
            f"{member} is not the canonical encoding of its own bytes", rule=_B64URL
        )
    return raw


def encode_receipt(claims: Mapping[str, Any], signature: str) -> str:
    """Render a validated claim set and its signature as the compact token."""
    payload = canonicalize(check_claims(claims))
    return (
        RECEIPT_PREFIX
        + keys.b64u_encode(payload)
        + "."
        + keys.format_signature(keys.parse_signature(signature))
    )


@dataclass(frozen=True)
class DecodedReceipt:
    """A token taken apart, with the exact bytes its signature covers."""

    claims: Mapping[str, Any]
    payload: bytes
    signature: str

    @property
    def digest(self) -> str:
        """SHA-256 of the payload segment's decoded bytes, hex."""
        return hashlib.sha256(self.payload).hexdigest()


def decode_receipt(token: object) -> DecodedReceipt:
    """Parse a compact token, refusing every non-canonical spelling of it.

    The prefix is checked before anything is parsed. The payload is then
    required to be canonical base64url over bytes that are already valid JCS
    of exactly the nine-claim set: re-canonicalizing the parsed claims MUST
    reproduce the received bytes, so a token that does not round-trip is
    rejected before its signature is ever considered.
    """
    if not isinstance(token, str):
        raise EncodingError(
            f"a receipt is a string, got {type(token).__name__}", rule=_TOKEN_SHAPE
        )
    if not token.isascii():
        raise EncodingError("a receipt is ASCII", rule=_TOKEN_SHAPE)
    if len(token) > MAX_RECEIPT_BYTES:
        raise EncodingError(
            f"a receipt is {len(token)} bytes, over the {MAX_RECEIPT_BYTES}-byte cap",
            rule=_TOKEN_SHAPE,
        )
    if not token.startswith(RECEIPT_PREFIX):
        raise EncodingError(
            f"a receipt begins with the literal {RECEIPT_PREFIX!r}", rule=_TOKEN_SHAPE
        )
    segments = token[len(RECEIPT_PREFIX) :].split(".")
    if len(segments) != RECEIPT_SEGMENTS:
        raise EncodingError(
            f"a receipt carries {RECEIPT_SEGMENTS} segments after its prefix,"
            f" got {len(segments)}",
            rule=_TOKEN_SHAPE,
        )
    payload = b64u_decode_any(segments[0], member="the payload segment")
    signature = segments[1]
    keys.parse_signature(signature)
    claims = _parse_claim_bytes(payload)
    check_claims(claims)
    if canonicalize(claims) != payload:
        raise CanonicalizationError(
            "the payload segment is not the canonical JCS of the claims it carries",
            rule=_NON_MALLEABLE,
        )
    return DecodedReceipt(claims=claims, payload=payload, signature=signature)


def check_depth(text: str, ceiling: int = MAX_JSON_DEPTH) -> None:
    """Refuse a payload that nests deeper than `ceiling`, before it is parsed.

    This is the primary guard and the `RecursionError` handler on `json.loads`
    is only the backstop: CPython's scanner recurses per nesting level, and
    catching a `RecursionError` raised near the stack limit is fragile because
    the handler itself can re-raise. A pre-scan costs one linear pass and
    cannot fail that way.

    The walk itself is `jcs.nesting_depth`, shared with the card parser -- one
    I-JSON rule with one implementation. The ceiling is lower here because a
    claim set is flat.

    **`ceiling` may be tightened and never widened.** It is a public keyword on
    a function reached from an unauthenticated path, and a value above
    `MAX_JSON_DEPTH` is the pre-parse guard removed by configuration -- the
    disappearing-check class arriving as a number. A conforming receipt's claim
    set is flat, so no deployment has a use for a wider one, and a caller that
    wants a stricter parse still has it.
    """
    if isinstance(ceiling, bool) or not isinstance(ceiling, int):
        raise EncodingError(
            f"ceiling must be an integer, got {type(ceiling).__name__}",
            rule=_TOKEN_SHAPE,
        )
    if not 0 < ceiling <= MAX_JSON_DEPTH:
        raise PolicyError(
            f"ceiling is {ceiling}, outside (0, {MAX_JSON_DEPTH}]; the nesting"
            " guard runs before the parser and MUST NOT be widened past the"
            " depth a conforming claim set can reach",
            rule=_TOKEN_SHAPE,
        )
    nesting_depth(text, ceiling, subject="the receipt payload")


def _parse_claim_bytes(payload: bytes) -> dict[str, Any]:
    def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for name, value in pairs:
            if name in seen:
                raise ValueError(f"duplicate claim {name!r}")
            seen[name] = value
        return seen

    def _no_float(raw: str) -> Any:
        raise ValueError(f"fractional number {raw!r}; v1 signed JSON carries integers only")

    def _no_constant(raw: str) -> Any:
        raise ValueError(f"{raw} is not an I-JSON value")

    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EncodingError(f"the payload is not valid UTF-8: {exc}", rule="I-JSON") from None
    check_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_float=_no_float,
            parse_constant=_no_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise CanonicalizationError(
            f"the payload does not parse: {exc}", rule="I-JSON"
        ) from None
    if not isinstance(parsed, dict):
        raise MemberSetError(
            f"a claim set is a JSON object, got {type(parsed).__name__}", rule=_CLOSED
        )
    return parsed


def token_digest(token: str) -> str:
    """SHA-256 of the complete token string, hex -- the deny-list key.

    Keyed on the whole token because the claim set carries no unique
    identifier: two logins by one device to one audience within the same
    second produce byte-identical tokens, so the key is coarse and cannot
    distinguish two sessions. That is a stated limitation of v1, not an
    oversight, and it is affordable only because the TTL is short.
    """
    if not isinstance(token, str):
        raise EncodingError(
            f"a receipt is a string, got {type(token).__name__}", rule=_TOKEN_SHAPE
        )
    return digest_name(token)


# ---------------------------------------------------------------------------
# the acceptance window -- the one rule every expiry decision below derives from
# ---------------------------------------------------------------------------


def require_acceptance_tolerance(value: object, member: str = "skew_seconds") -> int:
    """A clock-skew tolerance a caller may open a verification window by.

    Bounded above by `DENY_TOLERANCE_SECONDS` -- which is
    `store.RETENTION_TOLERANCE_SECONDS`, derived rather than restated -- and
    that bound is the point: a reader that holds a window open wider than the
    record guarding it is retained for reopens the replay gap by
    configuration, which is this round's defect arriving through a keyword
    argument instead of through a module boundary. A public knob with no
    ceiling is the shape T-07 found on `stale_after` and S-08 found on
    `SweepPolicy`, so it is refused rather than repaired, and a `bool` is not
    an integer here for the reason it is not one anywhere else in this package.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{member} must be an integer, got {type(value).__name__}",
            rule=_ACCEPTANCE,
        )
    if not 0 <= value <= DENY_TOLERANCE_SECONDS:
        raise PolicyError(
            f"{member} is {value}, outside the tolerance"
            f" [0, {DENY_TOLERANCE_SECONDS}]; a verifier MUST NOT hold a window"
            " open for longer than the record that guards it is retained",
            rule=_ACCEPTANCE,
        )
    return value


def acceptance_deadline(
    expires_at: str, tolerance_seconds: int = DENY_TOLERANCE_SECONDS
) -> str:
    """The last instant a receipt expiring at `expires_at` is still admitted.

    Every expiry decision about a receipt -- the reader's, the deny list's, the
    sweep's and the bucket a record is filed in -- is taken against this value
    and never against `expires_at` itself. That is the whole repair: the two
    boundaries were correct separately and 300 seconds apart.
    """
    return _shift(
        require_canonical_ts(expires_at, "expires_at"),
        require_acceptance_tolerance(tolerance_seconds, "tolerance_seconds"),
    )


def past_acceptance(
    expires_at: str, now: str, tolerance_seconds: int = DENY_TOLERANCE_SECONDS
) -> bool:
    """True once `now` is past the last instant `expires_at` is admitted at."""
    return (
        duration_seconds(
            acceptance_deadline(expires_at, tolerance_seconds),
            require_canonical_ts(now, "now"),
        )
        > 0
    )


# ---------------------------------------------------------------------------
# the replay deny-list
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeniedReceipt:
    """One deny-list row: a token digest and when it stops mattering."""

    digest: str
    expires_at: str

    def to_json(self) -> dict[str, str]:
        return {"digest": self.digest, "expires_at": self.expires_at}


class DenyList:
    """Receipt digests this node refuses, dropped at their own `expires_at`.

    Local only by construction: a federated audience cannot be compelled to
    consult another party's list, which is why the short TTL is the actual
    control and this is the belt.
    """

    def deny(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> DeniedReceipt:
        """Record a token as spent or discarded.

        `now` is the caller's reference instant, and every writer that has one
        passes it, for the reason `is_denied` already takes one: the retention
        bound and the acceptance decision are taken inside one call and MUST be
        taken against one clock. They were not -- `_retained` fell back to
        `now_ts()` while the caller decided everything else against its own
        `reference` -- so a verifier handed an instant recorded a presentation
        the reader of that record then evaluated on other terms.

        **That sentence was true of `_retained` and false of the store.**
        `FileDenyList._sweep` went on calling `now_ts()`, and it is the half
        that deletes, so the identical outcome came back through the one clock
        the unification had not reached. Every decision and every deletion in
        one call now derives from `FileDenyList._reference`, which is the single
        source of time per operation this paragraph was always describing.
        """
        raise NotImplementedError

    def is_denied(self, token: str, now: str | None = None) -> bool:
        """True if this exact token string has been recorded and has not expired.

        `now` is the reference instant, and a caller that has one -- every
        caller inside `verify_receipt` does -- passes it, so the deny-list
        decision is taken at the same instant as the TTL and skew checks
        around it rather than against a second, independent clock.
        """
        raise NotImplementedError

    def claim_once(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> bool:
        """Record a token and report whether this caller was the first to.

        Atomic, so two concurrent presentations of one token cannot both be
        told they were first. `now` is the caller's reference instant; see
        `deny` for why it is not a second clock's job.
        """
        raise NotImplementedError

    def purge(self, now: str | None = None) -> int:
        """Drop entries past their acceptance deadline; return how many went."""
        raise NotImplementedError

    def _retained(
        self, expires_at: str, *, now: str | None = None
    ) -> tuple[str, str]:
        """`(expires_at, keep_until)` for a new entry, or a refusal.

        The one place a writer's `expires_at` is turned into the instant the
        entry may first be forgotten, and the one place an expiry a store
        **cannot keep** is refused. Both implementations go through it, because
        two copies of a bound is two places for one of them to be relaxed --
        the asymmetric-sibling shape this package has now closed four times.

        Two refusals, at the two edges the bucket layout has:

        * an `expires_at` further ahead than a conforming receipt can reach is
          filed past the last bucket any reader consults, so `deny` would
          return a `DeniedReceipt` for a revocation that is a silent no-op and
          no sweep could ever reclaim the directory;
        * an `expires_at` whose acceptance deadline has **already passed** is
          filed in a bucket no reader consults either, and recording a
          presentation nothing can read is the same defect at the near edge.

        `MemoryDenyList` has no buckets and neither edge can bite it. It
        refuses anyway: a caller MUST NOT get a different answer from two
        implementations of one interface, and a deployment that swaps the
        in-process store for the durable one must not discover a new rule.
        """
        stamp = require_canonical_ts(expires_at, "expires_at")
        reference = require_canonical_ts(now, "now") if now else now_ts()
        keep_until = acceptance_deadline(stamp)
        ahead = duration_seconds(reference, stamp)
        if ahead > MAX_DENY_EXPIRY_SECONDS:
            raise ExpiryError(
                f"expires_at {stamp} is {ahead}s ahead, beyond the"
                f" {MAX_DENY_EXPIRY_SECONDS}s a conforming receipt can reach;"
                " this store cannot keep it and MUST NOT record it where no"
                " reader looks",
                rule=_KEEPABLE,
            )
        if duration_seconds(keep_until, reference) > 0:
            raise ExpiryError(
                f"expires_at {stamp} was last accepted at {keep_until}, which"
                " has passed; there is no window left for this store to keep",
                rule=_KEEPABLE,
            )
        return stamp, keep_until


class MemoryDenyList(DenyList):
    """A deny-list in this process, for a single-node verifier or a test."""

    __slots__ = ("_entries", "_lock")

    def __init__(self) -> None:
        self._entries: dict[str, DeniedReceipt] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"MemoryDenyList({len(self._entries)} entries)"

    def deny(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> DeniedReceipt:
        stamp, _keep_until = self._retained(expires_at, now=now)
        entry = DeniedReceipt(digest=token_digest(token), expires_at=stamp)
        with self._lock:
            self._entries[entry.digest] = entry
        return entry

    def is_denied(self, token: str, now: str | None = None) -> bool:
        reference = require_canonical_ts(now, "now") if now else now_ts()
        digest = token_digest(token)
        with self._lock:
            entry = self._entries.get(digest)
            if entry is None:
                return False
            # `past_acceptance`, never `expires_at` -- the token is still
            # admitted for `DENY_TOLERANCE_SECONDS` past its own expiry, and an
            # entry dropped before then un-spends a single-use receipt.
            if past_acceptance(entry.expires_at, reference):
                del self._entries[digest]
                return False
        return True

    def claim_once(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> bool:
        stamp, _keep_until = self._retained(expires_at, now=now)
        entry = DeniedReceipt(digest=token_digest(token), expires_at=stamp)
        with self._lock:
            if entry.digest in self._entries:
                return False
            self._entries[entry.digest] = entry
        return True

    def purge(self, now: str | None = None) -> int:
        reference = require_canonical_ts(now, "now") if now else now_ts()
        with self._lock:
            stale = [
                digest
                for digest, entry in self._entries.items()
                if past_acceptance(entry.expires_at, reference)
            ]
            for digest in stale:
                del self._entries[digest]
        return len(stale)


class FileDenyList(DenyList):
    """A deny-list on disk under a configurable root, bucketed by expiry.

    The root is an argument or an environment variable and never a compiled-in
    absolute path. Exclusive creation is the atomic primitive: the caller that
    creates the file is the caller that was first, and the loser of a race is
    told so rather than both being told they won.

    **The layout is `root/<bucket>/<digest>.json`** (Ruling 10(a)), where
    `<bucket>` is the entry's **acceptance deadline** -- `expires_at +
    DENY_TOLERANCE_SECONDS` -- truncated to `store.BUCKET_WINDOW_SECONDS`. It
    was the entry's own `expires_at`, and that was the bug: the reader admits
    the token for 300 s longer than the writer filed it for, so once the wall
    clock crossed into the next bucket window the store could not find an entry
    it had written, and a wholly-past bucket carrying it was swept unread while
    the receipt was still good. Filing by the deadline makes the layout state
    the acceptance rule instead of contradicting it, and every horizon below is
    `DENY_HORIZON_SECONDS`, which is derived from the same number.
    `verify_receipt` is an unauthenticated entry
    point, so the cost of one presentation may not be a function of how many
    other presentations have been made: the flat layout enumerated and sorted
    the whole directory on every write, which measured 10.9 ms at 500 entries
    and 118.1 ms at 20 000 with the budget fixed at 64. The budget bounded the
    entries *examined*; nothing bounded the enumeration.

    Under this layout the expired set is findable without enumeration -- a
    sweep lists bucket names, a set bounded by `DENY_HORIZON_SECONDS` and
    never by the request rate -- and lookup survives with no index because a
    token has exactly one `expires_at`, so exactly one acceptance deadline and
    exactly one bucket. Both readers
    consult the live buckets and no others; see `store.locate_in_buckets` for
    why they consult **all** of them rather than the one bucket the caller
    named.

    **An entry in a wholly-past bucket is deleted unread, and that does not
    un-spend anything -- now that the bucket is the acceptance deadline.** The
    rule this replaces -- an unreadable deny entry is still a presented
    receipt, so set it aside rather than delete it -- was written for a flat
    store where a sweep had to guess at expiry. Here the bucket *is* the last
    instant any reader admits the token, derived by the writer from a signed
    member, so a receipt whose bucket window has wholly passed is one no
    consumer of this package will accept again whatever this store does. That
    sentence was previously true of the *bucket* and false of the *system*,
    which is what made it authorize deleting entries that were still live. The
    set-aside rule still governs an entry in a **live** bucket, which is where
    `purge` applies it.

    `purge_every` is how many writes go by between sweeps. It is the escape
    hatch for a deployment whose list is large, and a large enough value
    disables automatic sweeping in practice, leaving the whole job to an
    operator's `purge` -- which is a legitimate configuration and the reason
    the knob is unbounded above.
    """

    __slots__ = ("root", "_purge_every", "_written", "_lock", "_sweep_policy")

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        purge_every: int = 1,
        sweep: SweepPolicy = SweepPolicy(),
    ) -> None:
        self.root = (
            Path(root).expanduser() if root is not None else StoreLayout.at().receipts
        )
        if isinstance(purge_every, bool) or not isinstance(purge_every, int):
            raise EncodingError(
                f"purge_every must be an integer, got {type(purge_every).__name__}",
                rule=_SWEEP,
            )
        if purge_every < 1:
            raise PolicyError(f"purge_every is {purge_every}, below 1", rule=_SWEEP)
        self._purge_every = purge_every
        self._written = 0
        self._lock = threading.Lock()
        self._sweep_policy = sweep

    def __repr__(self) -> str:
        return f"FileDenyList({os.fspath(self.root)!r})"

    def _record_name(self, token: str) -> str:
        return f"{token_digest(token)}.json"

    def _reference(self, now: str | None) -> str:
        """The one instant this operation decides on.

        **Every method on this store takes its reference here and nowhere
        else.** `deny`, `claim_once`, `is_denied` and `purge` all took the
        caller's `now`; `_sweep` -- the half that **deletes** -- called
        `now_ts()` itself, and `path_for` did the same. So a caller whose
        instant lagged this host's had its own live record dropped unread by the
        next unrelated write, and went on accepting the token that record was
        about: a spent single-use receipt presentable twice, and an explicit
        revocation lapsed, with no race and no truncation. That is the two-
        clocks-disagreeing defect this module's `deny` docstring already
        describes as repaired, still live in the one function that can un-spend
        a token.

        The repair is a single source of time per operation, **threaded** rather
        than fetched: whatever instant the operation was entered with reaches
        the retention bound, the lookup, the bucket and the sweep, and no
        function below reads a clock of its own. `now_ts()` remains the answer
        for a caller that genuinely has no instant -- that is one clock, not
        two.
        """
        return require_canonical_ts(now, "now") if now else now_ts()

    def _found(self, token: str, now: str | None = None) -> Path | None:
        """The entry for `token` wherever it actually is, or None.

        Consults every live bucket under both names a record can wear -- its
        own, and the name a sweep set it aside under -- because a reader that
        consults only the first has the R-02 defect back: a quarantined record
        frees the digest name the exclusive create uses to enforce single use.
        """
        name = self._record_name(token)
        return locate_in_buckets(
            self.root,
            (name, name + QUARANTINE_SUFFIX),
            now=self._reference(now),
            max_ttl_seconds=DENY_HORIZON_SECONDS,
        )

    def quarantine_path_for(self, token: str, *, now: str | None = None) -> Path:
        """Where a sweep sets aside the entry for `token` when it cannot read it.

        A quarantined record is still a *presented receipt*: setting it aside
        preserves the evidence, but it also frees the digest name that the
        exclusive create uses to enforce single use, so both readers below
        consult this name as well. Quarantining that un-spent a token would be
        the deletion R-02 measured, one rename further along.

        Reports where such an entry **is**, when one exists, and otherwise where
        one would be written for a record in the current bucket. It is a
        reporting helper for an operator and for the suite; nothing decides on
        the fallback -- but the answer is still computed on the caller's `now`
        and not on a second clock, because an operator told where a record is
        by a clock the writer never used is being told about a different store.
        """
        reference = self._reference(now)
        found = self._found(token, reference)
        if found is not None and found.name.endswith(QUARANTINE_SUFFIX):
            return found
        path = self.path_for(token, now=reference)
        return path.with_name(path.name + QUARANTINE_SUFFIX)

    def path_for(self, token: str, *, now: str | None = None) -> Path:
        """Where the entry for `token` is, or where one written now would go.

        A record's bucket is a function of its `expires_at`, which a caller
        holding only the token does not have, so this looks -- at a bounded
        number of `stat` calls -- and falls back to the bucket an entry written
        against this store's clock would land in. The fallback is a *location*,
        never an answer: `is_denied` and `claim_once` both go through `_found`,
        which reports absence as absence.
        """
        reference = self._reference(now)
        found = self._found(token, reference)
        if found is not None and not found.name.endswith(QUARANTINE_SUFFIX):
            return found
        return self.root / live_buckets(reference, 0)[0] / self._record_name(token)

    def deny(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> DeniedReceipt:
        reference = self._reference(now)
        stamp, keep_until = self._retained(expires_at, now=reference)
        entry = DeniedReceipt(digest=token_digest(token), expires_at=stamp)
        existing = self._found(token, now=reference)
        # Filed by the acceptance deadline, not by `expires_at`: the bucket a
        # record lives in is the window it must survive, and the window it must
        # survive is the one its reader accepts in.
        target = bucket_path(self.root, self._record_name(token), keep_until)
        # A non-exclusive write replaces the entry wherever it already is, so a
        # re-deny under a different `expires_at` cannot leave two records for
        # one token in two buckets and hand a later presenter the create.
        #
        # Read, decide, act, bounded for Ruling 8's reason and for one more:
        # losing this race leaves the *old* entry in place beside the new one,
        # and both deny the same token, so the failure mode is a stale record
        # rather than an un-spent one. `deny` is also not on the anonymous path
        # -- `claim_once` is -- so the race needs a second operator, not a
        # second stranger.
        if existing is not None and existing != target:
            _drop(existing)
        self._write(target, entry, exclusive=False, now=reference)
        return entry

    def is_denied(self, token: str, now: str | None = None) -> bool:
        """True only for an entry that is present **and** still within its window.

        An entry past its **acceptance deadline** -- `expires_at` plus the
        tolerance every reader of a receipt applies, never `expires_at` itself
        -- is dropped and reported not-denied, which is what gives the TTL
        member a reader outside `purge`. A record
        that cannot be read stays denied: an unreadable deny-list entry is a
        reason to refuse, never a reason to admit -- and that holds whether the
        unreadable entry is still under its own name or has been set aside by a
        sweep under the quarantine name.

        **Read, decide, act -- and why this instance of that shape is bounded.**
        Ruling 8 makes a break re-prove, immediately before the act, the fact
        it decided on, because `exclusive_lock` unlinked whatever held a name
        on the strength of a record it had read a poll earlier. The `_drop`
        below is the same shape at a glance: the entry is read, judged expired,
        and removed as a separate operation, so a rewrite could land in
        between. It is bounded, and the bound is structural rather than a
        hope. A store key is `token_digest(token)` and the expiry is
        `expires_at`, a **signed member** of the receipt that digest is taken
        over (Ruling 10(a)), so every writer of this path writes the same
        `expires_at` -- there is no second value the rewrite could carry. The
        worst a lost race costs is that one caller's `_drop` removes an entry
        another caller just rewrote with the identical content, and the token
        is expired in both readings. The residual is stated rather than fixed
        because a compare-and-swap here would buy nothing that the digest and
        the signature have not already bought.
        """
        reference = self._reference(now)
        path = self._found(token, reference)
        if path is None:
            return False
        if path.name.endswith(QUARANTINE_SUFFIX):
            return True
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            expires = require_canonical_ts(entry["expires_at"], "expires_at")
        except FileNotFoundError:
            return False
        except (OSError, ValueError, KeyError, TypeError, AidaIdError):
            return True
        if past_acceptance(expires, reference):
            _drop(path)
            return False
        return True

    def claim_once(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> bool:
        reference = self._reference(now)
        stamp, keep_until = self._retained(expires_at, now=reference)
        entry = DeniedReceipt(digest=token_digest(token), expires_at=stamp)
        # **The cross-bucket check is what preserves single use.** The exclusive
        # create is atomic within one bucket; a presenter offering one token
        # under two different `expires_at` values names two buckets, and without
        # this the second create would succeed and a single-use token would have
        # been spent twice. A set-aside entry counts too: it is a presentation
        # this store already recorded and could not re-read, and letting the
        # create win over it is exactly what deleting the unreadable entry did.
        if self._found(token, now=reference) is not None:
            return False
        return self._write(
            bucket_path(self.root, self._record_name(token), keep_until),
            entry,
            exclusive=True,
            now=reference,
        )

    def purge(self, now: str | None = None) -> int:
        """The operator's full walk: every entry, no budget, and it never raises.

        Unlike the write-path sweep this one *reads* each record, because an
        operator asking for a purge is asking for the accurate answer rather
        than the cheap one. It is still the shared sweep, so the rule about
        what may be removed is the same one: an entry whose expiry cannot be
        determined is never deleted, and one older than the grace is set aside
        instead. Two windows the size of the directory guarantee full coverage
        whatever the resume cursor was pointing at.

        **And it is the pass that reaches what every sweep excludes (S-07).**
        An entry the write-path sweep could not read is renamed to
        `<digest>.json.quarantine`; `.quarantine` is then excluded from every
        sweep in the package, correctly, because quarantining a quarantine file
        would rename it forever. Until `store.purge_quarantined` existed
        nothing else reached it either, so the store could not heal itself and
        the only recovery was a human with a shell -- R-03's own sentence about
        the defect that produced the quarantine rule, reappearing in the
        repair. The horizon is `DENY_HORIZON_SECONDS`: past it no receipt the
        entry could name is still **accepted**, so removing the evidence
        un-spends nothing. It was `MAX_RECEIPT_TTL_SECONDS`, which is the same
        boundary this round moved everywhere else -- 600 s short of the last
        instant a reader would have honoured the record. The count is included in the return so an operator
        watches a store accumulating evidence rather than discovering it by
        running out of inodes.
        """
        reference = self._reference(now)
        gone = 0
        # The whole-bucket half: unbudgeted, reads nothing, and is the same
        # primitive the write path uses. `SweepPolicy` refuses a budget below 1,
        # so "no budget" is spelled as a bound nothing can reach rather than as
        # a repaired zero.
        dropped, _examined = sweep_expiring_buckets(
            self.root,
            now=reference,
            max_ttl_seconds=DENY_HORIZON_SECONDS,
            # An operator's full walk protects nothing, and says so.
            keep=KEEP_NOTHING,
            policy=SweepPolicy(budget=_UNBUDGETED),
        )
        gone += dropped
        # The live-bucket half, and the only place the set-aside rule still has
        # work to do. An entry in a wholly-past bucket has expired by its own
        # layout and went above, unread; an entry in a **live** bucket may have
        # expired inside the current window, and that is a claim about a record
        # -- so it is read. The rule for what may then be removed is
        # `store.purge_live_buckets` and is not restated here: an entry whose
        # expiry cannot be determined is never deleted, and one older than the
        # grace is set aside rather than removed, because an unreadable deny
        # entry is still a presented receipt and deleting it hands the presenter
        # a second presentation. Two copies of a fail-closed rule is two places
        # for it to stop being fail-closed, which is the defect that gave this
        # store and the nonce store two different answers in the first place.
        gone += purge_live_buckets(
            self.root,
            expiry_of=self._expiry_of,
            now=reference,
            max_ttl_seconds=DENY_HORIZON_SECONDS,
            # Unlike the nonce store this one has no in-flight family to leave
            # alone: a deny record is written once and read, never renamed
            # mid-consumption. It states that rather than omitting the keyword.
            skip=skip_nothing,
        )
        return gone + purge_quarantined(
            self.root, older_than_seconds=DENY_HORIZON_SECONDS
        )

    def _expiry_of(self, path: Path) -> str | None:
        """The instant this entry may first be forgotten, read from the record.

        **It is the acceptance deadline and not the stored `expires_at`.**
        `store.purge_live_buckets` deletes an entry once the value returned
        here has passed, and deleting a deny-list record is the one act in this
        package that grants a permission rather than refusing one, so the value
        it decides on has to be the last instant a reader would still have
        honoured the record. Returning the raw `expires_at` had an operator's
        purge un-spend a single-use receipt with no bucket boundary involved.

        Every failure -- an unreadable file, JSON that is not an object, a
        missing member, a value that is not a string, an instant that is not
        canonical -- reports "not determined", and the caller then declines to
        delete the entry. That is the same rule `is_denied` states: an
        unreadable deny-list entry is a reason to refuse, never a reason to
        admit, and a housekeeping pass may not decide otherwise.
        """
        try:
            expires = json.loads(path.read_text(encoding="utf-8"))["expires_at"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not isinstance(expires, str):
            return None
        try:
            return acceptance_deadline(expires)
        except AidaIdError:
            return None

    def _sweep(self, keep: Path, *, now: str) -> None:
        """Drop expired entries, once every `purge_every` writes.

        **`now` is the instant of the write that triggered this pass, and it is
        threaded in rather than fetched here.** This function read `now_ts()`
        while `deny`, `claim_once`, `is_denied` and `purge` all decided against
        the caller's instant -- so the one half of the store that *deletes* ran
        on a clock the rest of the call had never seen. With the caller's `now`
        behind this host's, the entry a write had just filed sat in a bucket
        that was wholly past on the host's reading and the next unrelated write
        removed it unread, un-spending a single-use token and lapsing an
        explicit revocation. A housekeeping pass that deletes may not be the
        only thing in a call reading a second clock; see `_reference`.

        A store that only shrinks when an operator remembers to call `purge`
        grows without bound on an unauthenticated path, so the sweep is on the
        write path and needs nobody's help. `verify_receipt` is one of those
        unauthenticated paths, so the cost of one presentation is `O(buckets +
        budget)` and `O(1)` in the size of the store: the sweep lists bucket
        names, drops budgeted entries from wholly-past buckets, and reads no
        record at all. Under the flat layout it enumerated and sorted every
        entry before the budget was applied, which is the shape R-04's repair
        left behind.

        `keep` is the entry this write is about to record and is never swept.
        A sweep that could remove the caller's own key would race the caller's
        write and could hand two presenters of one token the exclusive create,
        which is the single-use guarantee `claim_once` exists to make.
        """
        with self._lock:
            self._written += 1
            due = self._written % self._purge_every == 0
        if not due:
            return
        sweep_expiring_buckets(
            self.root,
            now=now,
            max_ttl_seconds=DENY_HORIZON_SECONDS,
            keep=keep,
            policy=self._sweep_policy,
        )

    def _write(
        self, path: Path, entry: DeniedReceipt, *, exclusive: bool, now: str
    ) -> bool:
        self._sweep(keep=path, now=now)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_CREAT | os.O_WRONLY | (os.O_EXCL if exclusive else os.O_TRUNC)
            handle = os.open(path, flags)
        except FileExistsError:
            return False
        except OSError as exc:
            raise PolicyError(f"could not record {path}: {exc}", rule=_FAIL_CLOSED) from exc
        try:
            os.write(handle, canonicalize(entry.to_json()))
            os.fsync(handle)
        except OSError as exc:
            raise PolicyError(f"could not record {path}: {exc}", rule=_FAIL_CLOSED) from exc
        finally:
            os.close(handle)
        return True


__all__ = [
    "RECEIPT_PREFIX",
    "RECEIPT_SEGMENTS",
    "RECEIPT_CLAIMS",
    "DENY_HORIZON_SECONDS",
    "DENY_TOLERANCE_SECONDS",
    "MAX_DENY_EXPIRY_SECONDS",
    "MAX_JSON_DEPTH",
    "MAX_RECEIPT_BYTES",
    "MAX_RECEIPT_TTL_SECONDS",
    "RECOMMENDED_RECEIPT_TTL_SECONDS",
    "MIN_TRUST",
    "MAX_TRUST",
    "RANKS",
    "RANK_BANDS",
    "STORE_ROOT_ENV_VARS",
    "DecodedReceipt",
    "DeniedReceipt",
    "DenyList",
    "MemoryDenyList",
    "FileDenyList",
    "acceptance_deadline",
    "b64u_decode_any",
    "check_claims",
    "check_depth",
    "decode_receipt",
    "default_store_root",
    "encode_receipt",
    "past_acceptance",
    "rank_for_trust",
    "receipt_claims",
    "require_acceptance_tolerance",
    "require_rank",
    "require_trust",
    "token_digest",
]
