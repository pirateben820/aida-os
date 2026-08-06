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
    QUARANTINE_SUFFIX,
    STORE_ROOT_ENV_VARS,
    StoreLayout,
    SweepPolicy,
    default_store_root,
    digest_name,
    sweep_expiring_directory,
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


def _drop(path: Path) -> int:
    """Unlink `path`, reporting 1 if it went and 0 if it could not.

    The one remaining caller is `is_denied`, which removes an entry it has
    just *read* and found expired. Housekeeping no longer unlinks anything:
    both sweeps go through `store.sweep_expiring_directory`, which never
    deletes a record whose expiry it could not determine.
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
    """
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

    def deny(self, token: str, expires_at: str) -> DeniedReceipt:
        """Record a token as spent or discarded."""
        raise NotImplementedError

    def is_denied(self, token: str, now: str | None = None) -> bool:
        """True if this exact token string has been recorded and has not expired.

        `now` is the reference instant, and a caller that has one -- every
        caller inside `verify_receipt` does -- passes it, so the deny-list
        decision is taken at the same instant as the TTL and skew checks
        around it rather than against a second, independent clock.
        """
        raise NotImplementedError

    def claim_once(self, token: str, expires_at: str) -> bool:
        """Record a token and report whether this caller was the first to.

        Atomic, so two concurrent presentations of one token cannot both be
        told they were first.
        """
        raise NotImplementedError

    def purge(self, now: str | None = None) -> int:
        """Drop entries whose `expires_at` has passed; return how many went."""
        raise NotImplementedError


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

    def deny(self, token: str, expires_at: str) -> DeniedReceipt:
        entry = DeniedReceipt(
            digest=token_digest(token),
            expires_at=require_canonical_ts(expires_at, "expires_at"),
        )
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
            if duration_seconds(entry.expires_at, reference) > 0:
                del self._entries[digest]
                return False
        return True

    def claim_once(self, token: str, expires_at: str) -> bool:
        entry = DeniedReceipt(
            digest=token_digest(token),
            expires_at=require_canonical_ts(expires_at, "expires_at"),
        )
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
                if duration_seconds(entry.expires_at, reference) > 0
            ]
            for digest in stale:
                del self._entries[digest]
        return len(stale)


class FileDenyList(DenyList):
    """A deny-list on disk under a configurable root, one file per digest.

    The root is an argument or an environment variable and never a compiled-in
    absolute path. Exclusive creation is the atomic primitive: the caller that
    creates the file is the caller that was first, and the loser of a race is
    told so rather than both being told they won.

    Writing sweeps. An entry stops mattering at its own `expires_at`, and a
    store that only shrinks when an operator remembers to call `purge` keeps
    every digest it has ever seen. The sweep is the one in `store`, and this
    module keeps no copy of the rule: an entry whose expiry cannot be
    determined is never deleted, one younger than the grace is a write in
    flight and is left alone, and one older is set aside rather than removed.

    `purge_every` is how many writes go by between sweeps. It is the escape
    hatch for a deployment whose list is large, and a large enough value
    disables automatic sweeping in practice, leaving the whole job to an
    operator's `purge` -- which is a legitimate configuration and the reason
    the knob is unbounded above. The per-write cost is bounded whatever it is
    set to, because the sweep examines at most `sweep.budget` entries and
    resumes where the last one stopped.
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

    def quarantine_path_for(self, token: str) -> Path:
        """Where a sweep sets aside the entry for `token` when it cannot read it.

        A quarantined record is still a *presented receipt*: setting it aside
        preserves the evidence, but it also frees the digest name that the
        exclusive create uses to enforce single use, so both readers below
        consult this name as well. Quarantining that un-spent a token would be
        the deletion R-02 measured, one rename further along.
        """
        path = self.path_for(token)
        return path.with_name(path.name + QUARANTINE_SUFFIX)

    def path_for(self, token: str) -> Path:
        return self.root / f"{token_digest(token)}.json"

    def deny(self, token: str, expires_at: str) -> DeniedReceipt:
        entry = DeniedReceipt(
            digest=token_digest(token),
            expires_at=require_canonical_ts(expires_at, "expires_at"),
        )
        self._write(self.path_for(token), entry, exclusive=False)
        return entry

    def is_denied(self, token: str, now: str | None = None) -> bool:
        """True only for an entry that is present **and** unexpired.

        An entry past its own `expires_at` is dropped and reported not-denied,
        which is what gives the TTL member a reader outside `purge`. A record
        that cannot be read stays denied: an unreadable deny-list entry is a
        reason to refuse, never a reason to admit -- and that holds whether the
        unreadable entry is still under its own name or has been set aside by a
        sweep under the quarantine name.
        """
        reference = require_canonical_ts(now, "now") if now else now_ts()
        if self.quarantine_path_for(token).exists():
            return True
        path = self.path_for(token)
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            expires = require_canonical_ts(entry["expires_at"], "expires_at")
        except FileNotFoundError:
            return False
        except (OSError, ValueError, KeyError, TypeError, AidaIdError):
            return True
        if duration_seconds(expires, reference) > 0:
            _drop(path)
            return False
        return True

    def claim_once(self, token: str, expires_at: str) -> bool:
        entry = DeniedReceipt(
            digest=token_digest(token),
            expires_at=require_canonical_ts(expires_at, "expires_at"),
        )
        if self.quarantine_path_for(token).exists():
            # A set-aside entry is a presentation this store already recorded
            # and could not re-read. Letting the exclusive create win here
            # would grant the token a second presentation, which is exactly
            # what deleting the unreadable entry used to do.
            return False
        return self._write(self.path_for(token), entry, exclusive=True)

    def purge(self, now: str | None = None) -> int:
        """The operator's full walk: every entry, no budget, and it never raises.

        Unlike the write-path sweep this one *reads* each record, because an
        operator asking for a purge is asking for the accurate answer rather
        than the cheap one. It is still the shared sweep, so the rule about
        what may be removed is the same one: an entry whose expiry cannot be
        determined is never deleted, and one older than the grace is set aside
        instead. Two windows the size of the directory guarantee full coverage
        whatever the resume cursor was pointing at.
        """
        reference = require_canonical_ts(now, "now") if now else now_ts()
        policy = SweepPolicy(budget=max(self._entry_count(), 1))
        gone = 0
        for _ in range(2):
            dropped, examined = sweep_expiring_directory(
                self.root, expiry_of=self._expiry_of, now=reference, policy=policy
            )
            gone += dropped
            if examined == 0:
                break
        return gone

    def _entry_count(self) -> int:
        try:
            with os.scandir(self.root) as entries:
                return sum(1 for _ in entries)
        except OSError:
            return 0

    def _expiry_of(self, path: Path) -> str | None:
        """The `expires_at` this entry states, read from the record itself.

        Every failure -- an unreadable file, JSON that is not an object, a
        missing member, a value that is not a string -- is raised or reported
        as "not determined", and `sweep_expiring_directory` then declines to
        delete the entry. That is the same rule `is_denied` states: an
        unreadable deny-list entry is a reason to refuse, never a reason to
        admit, and a housekeeping pass may not decide otherwise.
        """
        expires = json.loads(path.read_text(encoding="utf-8"))["expires_at"]
        return expires if isinstance(expires, str) else None

    def _sweep(self, keep: Path) -> None:
        """Drop expired entries, once every `purge_every` writes.

        A store that only shrinks when an operator remembers to call `purge`
        grows without bound on an unauthenticated path, so the sweep is on the
        write path and needs nobody's help. `verify_receipt` is one of those
        unauthenticated paths, so the sweep is also *budgeted*: it examines at
        most `sweep.budget` entries and resumes where the last call stopped, so
        the marginal cost of presenting one receipt does not grow with the
        number of receipts presented at that audience.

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
        sweep_expiring_directory(
            self.root,
            expiry_of=self._expiry_of,
            now=now_ts(),
            keep=keep,
            policy=self._sweep_policy,
        )

    def _write(self, path: Path, entry: DeniedReceipt, *, exclusive: bool) -> bool:
        self._sweep(keep=path)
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
    "b64u_decode_any",
    "check_claims",
    "check_depth",
    "decode_receipt",
    "default_store_root",
    "encode_receipt",
    "rank_for_trust",
    "receipt_claims",
    "require_rank",
    "require_trust",
    "token_digest",
]
