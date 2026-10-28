"""
Login and receipts: the challenge-response protocol and what it hands back.

The exchange is WebAuthn-shaped. A verifier mints a challenge; a wallet
returns a device-key signature over the six-member `.login` object and the
card that names that device; the verifier walks the chain *challenge -> device
key -> root attestation -> binding -> issuer signature -> issuer trust store*
and, if every link holds, mints a receipt.

Two asymmetries carry the security of the exchange.

*The nonce is echoed; the audience is never echoed.* A wallet sets `audience`
from its own connection context and MUST NOT copy the challenge's value. That
single rule is what stops a relay: a page at `evil.example` can forward a
genuine challenge from `members.example.org`, but a wallet that signs the name
of the party it is actually talking to produces a signature `members.example.org`
rejects, because the audience it verifies is its *own* identity and not the one
the challenge asserted. An echoed audience checks the attacker's assertion
against itself, which is a circular check. The verifier half of this rule is
`verify_response`; the wallet half is `respond`, and both say so.

*The nonce is burned before the signature is checked.* This inverts the claim
path, where a failed signature must not consume a scarce human-delivered code.
A login nonce is machine-minted, free and seconds old, so burning it first
costs an honest wallet one round trip and removes the window in which one
signed response is accepted twice.

Login is an online operation by construction: generation-awareness is
REQUIRED, so a card superseded by a rebind stops working at the next login
even though it remains offline-valid until it expires. Card *validity* is the
offline procedure of `card.verify_card`, which this module reuses rather than
restating -- there is one canonical card-verification order and it lives there.
"""
from __future__ import annotations

import itertools
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from . import keys
from . import ledger as ledger_module
from .card import (
    MAX_CARD_BYTES,
    CardVerification,
    Check,
    CheckStatus,
    IssuerKeySet,
    IssuerPolicy,
    IssuerResolver,
    Outcome,
    normalize_issuer,
    parse_document,
    require_ain,
    require_fingerprint,
    require_issuer,
    verify_card,
)
from .errors import AidaIdError, EncodingError, ExpiryError, PolicyError, SignatureError
from .jcs import canonicalize
from .receipts import (
    DENY_TOLERANCE_SECONDS,
    DecodedReceipt,
    DeniedReceipt,
    DenyList,
    MAX_RECEIPT_TTL_SECONDS,
    RECOMMENDED_RECEIPT_TTL_SECONDS,
    b64u_decode_any,
    check_claims,
    decode_receipt,
    encode_receipt,
    past_acceptance,
    rank_for_trust,
    receipt_claims,
    require_acceptance_tolerance,
    token_digest,
)
from .store import (
    KEEP_NOTHING,
    MINT_GRACE_SECONDS,
    QUARANTINE_SUFFIX,
    STORE_ROOT_ENV_VARS,
    StoreLayout,
    SweepPolicy,
    bucket_path,
    digest_name,
    entry_is_older_than,
    live_buckets,
    locate_in_buckets,
    purge_live_buckets,
    purge_quarantined,
    sweep_expiring_buckets,
)
from .tags import (
    TAG_LOGIN,
    TAG_RECEIPT,
    Signer,
    check_members,
    check_signer,
    signing_bytes,
)

LOGIN_SIGNER = Signer.DEVICE_KEY
RECEIPT_SIGNER = Signer.VERIFIER_ISSUER_KEY
"""The one role each of these two tags is signed by. A login response proves
possession of a *device* key -- never the root key, which is why the registry
row names one member -- and a receipt is the verifying issuer's own statement
about what it just checked (D-2/N5)."""
from .timefmt import (
    SKEW_SECONDS,
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
    require_bounded,
    require_canonical_ts,
)

PURPOSE_LOGIN = "login"
PURPOSES: tuple[str, ...] = ("login", "device_revoke", "cancel", "onion_proof")
"""Every purpose a nonce may be minted for. One store serves all of them, so a
record carries the purpose it was minted for and a response whose purpose does
not match the record's is rejected -- belt as well as the braces of the tag."""

NONCE_BITS = 128
NONCE_BYTES = NONCE_BITS // 8
CHALLENGE_TTL_SECONDS = 120

CHALLENGE_MEMBERS: tuple[str, ...] = (
    "purpose",
    "audience",
    "nonce",
    "issued_at",
    "expires_at",
)
ENVELOPE_MEMBERS: tuple[str, ...] = ("response", "signature", "card")

MAX_ENVELOPE_BYTES = MAX_CARD_BYTES + 8 * 1024
FRESHNESS_MAX_AGE_SECONDS = 24 * 3600

_ENTROPY = f"a nonce is at least {NONCE_BITS} bits from a CSPRNG and is single-use"
_SINGLE_USE = "single use cannot be enforced without server-side state"
_ATOMIC = "consumption is one atomic compare-and-delete, never read-then-delete"
_TTL = f"expires_at - issued_at MUST NOT exceed {CHALLENGE_TTL_SECONDS} seconds"
_AUDIENCE = (
    "the audience is the verifier's own identity, never the one the challenge asserted"
)
_CANONICAL_IN = "canonical-in, normalize-out"
_ENVELOPE = "the wire envelope carries the response, its signature and the card"
_ONLINE = "login is generation-aware; a superseded card MUST stop working"
_FAIL_CLOSED = "a nonce that cannot be persisted fails the operation"
_NO_TRIAL = (
    "key selection is fixed by request context; trial verification across"
    " configured keys is non-conformant"
)
_ACCEPTED_ISSUERS = "a consumer binds the accepted issuer values per audience"
_DECIDING_INPUTS = "a verdict requires the deciding inputs"
_SWEEP = "a store with a TTL enforces it without an operator's help"

_UNBUDGETED: int = 1 << 30
"""What an operator's full walk passes where the mint path passes a budget.

`SweepPolicy` refuses a budget below 1 and repairs nothing, so "unbudgeted" is
spelled as a bound no store can reach rather than as a zero that some later
edit silently corrects. It is not a constant anybody tunes."""
_STAMPED_NOW = (
    "a caller may stamp its own record, never an instant the wall clock"
    " disagrees with"
)
_WITHDRAWN = (
    "charter section 9.13: a verifier holding a valid withdrawal notice for"
    " (issuer, ain) MUST NOT complete a login for that pair thereafter"
)

WithdrawalIndex = Callable[[str, str], bool]
"""True when this verifier holds a valid §9.13 withdrawal notice for `(issuer,
ain)`. The intended provider is `ledger.PinStore.is_withdrawn`, which is where
a verified notice is recorded; anything answering the pair is accepted, because
this module does not own where a deployment keeps its notices.

**A verifier that holds no notices states so, and that is a configured state
rather than an omission** -- `no_withdrawal_notices` is that statement, and
`verify_response` REFUSES the argument's absence. The earlier reading of this
paragraph recorded the defect instead of closing it: *a deployment that does
hold notices and forgets to wire this argument gets the old behaviour with no
error.* Recording a defect is not closing one, and §9.13's login rule is a
normative MUST, so the remedy is the one `verify_receipt` already applies to
`accepted_issuers` a hundred lines below -- keep the `None` default so the
omission is reported as the deployment error it is, and make `None` raise."""


# `require_bounded` is imported from `timefmt` and re-exported here. It was
# defined in this module and again in `card`, which is the asymmetric-sibling
# shape one function below refuses in `MemoryDenyList`. One copy now, below
# every module that needs it.


def no_withdrawal_notices(_issuer: str, _ain: str) -> bool:
    """The explicit "this verifier holds no §9.13 notices" answer.

    A named function rather than a `None` default and rather than an anonymous
    lambda at each call site, so that a deployment's answer to §9.13 is a thing
    a reader of that deployment's code can *see*. Passing it is a decision;
    omitting the argument is not, and is refused.
    """
    return False

_NO_REPLAY = (
    "single use is a property of the store that remembers the presentation,"
    " never of the flag; a consumer that keeps no such store states so"
)


class _NoReplayProtection(DenyList):
    """The explicit "this consumer keeps no replay record" answer.

    `verify_receipt(deny_list=None, single_use=False)` ran **no replay check at
    all and nothing said so**: the most permissive handling of a bearer token
    arrived by omitting a keyword. That is the shape this function already
    refuses one argument up, on `accepted_issuers`, and that `verify_response`
    refuses on `freshness`, `trust_store` and `withdrawn` -- and the last round
    could not close it here only because the reachable call sites were in
    another module.

    A consumer that genuinely keeps none passes this. It is a real `DenyList`,
    so nothing downstream branches on a sentinel: `is_denied` answers False,
    which is the honest answer for a store holding nothing. The two write paths
    raise, because a caller reaching them has asked this object to remember
    something and it cannot -- and `verify_receipt` refuses the pairing with
    `single_use=True` before it gets that far, with the better message.

    **What passing it costs, said where the caller can read it.** A receipt is
    then replayable until `expires_at + DENY_TOLERANCE_SECONDS` by anyone who
    obtains the token, and an explicit `deny` has nowhere to be recorded. That
    is a legitimate configuration for a consumer whose own audience is
    idempotent; it is not a default.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - a debugging affordance
        return "login.no_replay_protection"

    def deny(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> DeniedReceipt:
        raise PolicyError(
            "this consumer declared that it keeps no replay record, so there is"
            " nowhere to record a revocation; configure a DenyList instead",
            rule=_NO_REPLAY,
        )

    def is_denied(self, token: str, now: str | None = None) -> bool:
        return False

    def claim_once(
        self, token: str, expires_at: str, *, now: str | None = None
    ) -> bool:
        raise PolicyError(
            "this consumer declared that it keeps no replay record, so a token"
            " cannot be claimed once; configure a DenyList instead",
            rule=_NO_REPLAY,
        )

    def purge(self, now: str | None = None) -> int:
        return 0


no_replay_protection = _NoReplayProtection()
"""See `_NoReplayProtection`. The statement a receipt consumer makes when it
keeps no record of what it has already accepted."""

_CLAIM_ATTEMPTS = 8
_CLAIM_BACKOFF_SECONDS = 0.005

LEFTOVER_GRACE_SECONDS: float = 60.0
"""How long a consumed-nonce leftover is left alone before a sweep removes it.

The window a `burn` needs between its rename and its read is microseconds;
this is four orders of magnitude more, and still bounds the leak."""


def _drop(path: Path) -> int:
    """Unlink `path`, reporting 1 if it went and 0 if it could not.

    Sweeping happens on the mint path, so it must never convert a mint that
    would have succeeded into a failure. A file another thread holds open --
    routine on Windows -- is left for the next sweep rather than raised.
    """
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return 0
    return 1


def _claim(path: Path, claimed: Path) -> bool:
    """Rename `path` onto `claimed`, reporting whether this caller won it.

    The rename is the linearization point and stays exactly one operation:
    only one caller can ever move a given name, so retrying a *failed* attempt
    cannot let two callers both consume one record.

    Retrying matters because sweeping now happens on the mint path, and on
    Windows a reader holding a file open makes a concurrent rename fail with a
    sharing violation. Treating that as "not outstanding" would let one
    verifier's housekeeping reject another's valid login. A record that is
    genuinely absent raises `FileNotFoundError` and is refused at once.
    """
    for attempt in range(_CLAIM_ATTEMPTS):
        try:
            os.replace(path, claimed)
        except FileNotFoundError:
            return False
        except OSError:
            if attempt == _CLAIM_ATTEMPTS - 1:
                return False
            time.sleep(_CLAIM_BACKOFF_SECONDS)
            continue
        return True
    return False


_older_than = entry_is_older_than
"""`store.entry_is_older_than` under this module's original private name.

This function was the only correct copy of the grace rule in the tree and is
now published in `store`, so the deny list, the nonce store and the lock share
one implementation instead of three. The alias is kept so no call site here
moves; there is no second copy of the rule."""

# `_stamp_expiry` and `_expiry_from_stamp` were deleted with the flat layout
# (Ruling 10(a)). They made the mint-path sweep free by writing each record's
# `expires_at` into its own mtime so that a sweep could decide from the
# directory entry without opening anything. The bucket layout does the same job
# in the path, which is strictly better: a path is not rewritten by a restore,
# a backup or a `touch`, and it cannot be capped, rounded or refused by a
# filesystem. Keeping the stamp as well would leave two sources of truth for one
# record's expiry, and a mtime that means "expiry" in a store where the path
# already means expiry is the second answer this package keeps having to remove.
# The mtime now means what a mtime means, which is what `entry_is_older_than`
# and the leftover grace both read it as.


_UNREADABLE_RECORD = (OSError, ValueError, KeyError, TypeError, AidaIdError)
"""Every way a stored record can fail to become a `NonceRecord`.

`json.loads` raises `ValueError`; indexing a list or a string with a member
name raises `TypeError`; a missing member raises `KeyError`; the timestamp and
identifier guards raise `AidaIdError`. All five mean the same thing to a
caller -- that nonce is not outstanding -- and none of them may leave this
module as an untyped exception on the login path."""


# ---------------------------------------------------------------------------
# the challenge and its nonce store
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NonceRecord:
    """The server-side state one outstanding nonce carries.

    A stateless self-authenticating challenge -- an HMAC over audience and
    expiry -- is non-conformant, because single use cannot be enforced without
    state. This is that state.
    """

    nonce: str
    audience: str
    purpose: str
    issued_at: str
    expires_at: str

    def to_json(self) -> dict[str, str]:
        return {
            "nonce": self.nonce,
            "audience": self.audience,
            "purpose": self.purpose,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "NonceRecord":
        return cls(
            nonce=require_nonce(raw["nonce"]),
            audience=require_issuer(raw["audience"], "audience"),
            purpose=require_purpose(raw["purpose"]),
            issued_at=require_canonical_ts(raw["issued_at"], "issued_at"),
            expires_at=require_canonical_ts(raw["expires_at"], "expires_at"),
        )

    def expired(self, now: str, tolerance_seconds: int = 0) -> bool:
        """True if `expires_at` has passed by more than the tolerance.

        `tolerance_seconds` is bounded by the package's declared clock skew, for
        the reason every acceptance tolerance in this package is: a public knob
        that widens a window without limit is the expiry check removed rather
        than relaxed, and this one decides whether a challenge is still
        outstanding.
        """
        require_acceptance_tolerance(tolerance_seconds, "tolerance_seconds")
        return duration_seconds(self.expires_at, now) > tolerance_seconds


@dataclass(frozen=True)
class Challenge:
    """The unsigned message a verifier sends, and the wallet mostly ignores.

    Exactly one member is authoritative to a wallet: `nonce`, which is opaque
    to it. `audience` is here so the wallet can *compare* it against what it
    derived independently and abort loudly on mismatch -- a user-interface
    signal, not a security input.
    """

    purpose: str
    audience: str
    nonce: str
    issued_at: str
    expires_at: str

    def to_json(self) -> dict[str, str]:
        """The five-member wire message."""
        return {
            "purpose": self.purpose,
            "audience": self.audience,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @property
    def record(self) -> NonceRecord:
        """The store row this challenge was minted against."""
        return NonceRecord(
            nonce=self.nonce,
            audience=self.audience,
            purpose=self.purpose,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
        )


def require_purpose(value: object, member: str = "purpose") -> str:
    """One of the four purposes a nonce may be minted for."""
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} must be a string, got {type(value).__name__}",
            rule="a nonce record carries the purpose it was minted for",
        )
    if value not in PURPOSES:
        raise PolicyError(
            f"{member} is {value!r}, not one of {list(PURPOSES)}",
            rule="a nonce record carries the purpose it was minted for",
        )
    return value


def require_nonce(value: object, member: str = "nonce") -> str:
    """A canonical base64url-nopad nonce of at least 128 bits."""
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} must be a string, got {type(value).__name__}", rule=_ENTROPY
        )
    raw = b64u_decode_any(value, member=member)
    if len(raw) * 8 < NONCE_BITS:
        raise PolicyError(
            f"{member} carries {len(raw) * 8} bits, below the {NONCE_BITS}-bit floor",
            rule=_ENTROPY,
        )
    return value


def new_nonce(entropy_bytes: int = NONCE_BYTES) -> str:
    """A fresh nonce from the system CSPRNG, canonically encoded."""
    if entropy_bytes * 8 < NONCE_BITS:
        raise PolicyError(
            f"{entropy_bytes * 8} bits is below the {NONCE_BITS}-bit floor", rule=_ENTROPY
        )
    return keys.b64u_encode(secrets.token_bytes(entropy_bytes))


class NonceStore:
    """Outstanding nonces, consumed atomically and exactly once.

    `burn` is the only read: it removes and returns in one operation, so two
    concurrent presentations of one response cannot both find the record. The
    measured predecessor's claim path read a code, checked a signature and
    unlinked afterwards, and two concurrent redemptions both succeeded.

    **A store owns exactly one clock and it is not the caller's.** Two things
    read it: the housekeeping sweep, which decides which *other* callers'
    records have expired, and the bound on `issued_at`, which decides whether
    the instant this caller stamped is one the store believes. Both were the
    minting caller's to choose, and R-08 is what that cost: one challenge
    stamped ten years out expired every other outstanding challenge and stayed
    redeemable for a decade.

    `clock` is a *construction* argument, so a deployment can wire a simulated
    timeline (the demo runs a three-day recovery delay in no wall time) while
    an anonymous request still cannot move it. It defaults to `now_ts`, and a
    verifier that never passes it is bounded by the wall clock exactly as
    FIX-ORDERS-2 B-3 requires. This parameter is not in E-2's declaration; it
    is the integrator's addition and it is reported as one.
    """

    clock: Callable[[], str] = staticmethod(now_ts)

    def now(self) -> str:
        """This store's own instant. Never a value a caller passed in."""
        return require_canonical_ts(self.clock(), "now")

    def mint(
        self,
        *,
        audience: str,
        purpose: str = PURPOSE_LOGIN,
        issued_at: str | None = None,
        expires_at: str | None = None,
        ttl_seconds: int = CHALLENGE_TTL_SECONDS,
        nonce: str | None = None,
    ) -> NonceRecord:
        """Mint and store one nonce record."""
        raise NotImplementedError

    def burn(self, nonce: str) -> NonceRecord | None:
        """Remove and return the record, or None if it is not outstanding."""
        raise NotImplementedError

    def purge(self, now: str | None = None) -> int:
        """Drop records past `expires_at`; return how many went."""
        raise NotImplementedError

    def _record(
        self,
        *,
        audience: str,
        purpose: str,
        issued_at: str | None,
        expires_at: str | None,
        ttl_seconds: int,
        nonce: str | None,
    ) -> NonceRecord:
        # **One reading of this store's clock, used for both decisions below.**
        # `issued` defaulted from `self.now()` and the drift bound then read
        # `self.now()` a second time, so the value being judged and the value it
        # was judged against came from two samples. Sub-second here rather than
        # U-01's hours -- but it is the same shape, and a mint straddling a
        # second was comparing a stamp against a clock it had not been taken
        # from. One operation, one instant.
        reference = self.now()
        issued = (
            require_canonical_ts(issued_at, "issued_at") if issued_at else reference
        )
        # R-08, second half. `issued_at` is a public parameter of `mint` and of
        # `challenge()`, and until now nothing bounded it against the wall
        # clock: a challenge stamped ten years out lived ten years and stayed
        # redeemable for ten years, which is the one thing CHALLENGE_TTL_SECONDS
        # exists to stop. Taking the housekeeping clock back off the caller
        # (`_sweep`) fixes who gets to delete other people's records; this fixes
        # what a caller may stamp on its own. A challenge ten years out is not a
        # clock difference, so the ordinary skew tolerance is the bound.
        drift = duration_seconds(reference, issued)
        if abs(drift) > SKEW_SECONDS:
            raise PolicyError(
                f"issued_at {issued} is {drift}s from this verifier's clock,"
                f" outside the +/-{SKEW_SECONDS}s tolerance",
                rule=_STAMPED_NOW,
            )
        if expires_at is None:
            if not 0 < ttl_seconds <= CHALLENGE_TTL_SECONDS:
                raise ExpiryError(
                    f"ttl_seconds is {ttl_seconds}, outside (0, {CHALLENGE_TTL_SECONDS}]",
                    rule=_TTL,
                )
            expires = format_ts(parse_ts(issued) + timedelta(seconds=ttl_seconds))
        else:
            expires = require_canonical_ts(expires_at, "expires_at")
            lifetime = duration_seconds(issued, expires)
            if not 0 < lifetime <= CHALLENGE_TTL_SECONDS:
                raise ExpiryError(
                    f"challenge lifetime is {lifetime}s, outside"
                    f" (0, {CHALLENGE_TTL_SECONDS}]",
                    rule=_TTL,
                )
        return NonceRecord(
            nonce=require_nonce(nonce) if nonce else new_nonce(),
            audience=normalize_issuer(audience),
            purpose=require_purpose(purpose),
            issued_at=issued,
            expires_at=expires,
        )


class MemoryNonceStore(NonceStore):
    """A nonce store in this process, for a single-node verifier or a test."""

    __slots__ = ("_records", "_lock", "clock")

    def __init__(self, *, clock: Callable[[], str] = now_ts) -> None:
        self._records: dict[str, NonceRecord] = {}
        self._lock = threading.Lock()
        self.clock = clock

    def __len__(self) -> int:
        return len(self._records)

    def __repr__(self) -> str:
        return f"MemoryNonceStore({len(self._records)} outstanding)"

    def mint(
        self,
        *,
        audience: str,
        purpose: str = PURPOSE_LOGIN,
        issued_at: str | None = None,
        expires_at: str | None = None,
        ttl_seconds: int = CHALLENGE_TTL_SECONDS,
        nonce: str | None = None,
    ) -> NonceRecord:
        record = self._record(
            audience=audience,
            purpose=purpose,
            issued_at=issued_at,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            nonce=nonce,
        )
        with self._lock:
            if record.nonce in self._records:
                raise PolicyError("that nonce is already outstanding", rule=_SINGLE_USE)
            self._records[record.nonce] = record
        return record

    def burn(self, nonce: str) -> NonceRecord | None:
        if not isinstance(nonce, str):
            return None
        with self._lock:
            return self._records.pop(nonce, None)

    def purge(self, now: str | None = None) -> int:
        reference = require_canonical_ts(now, "now") if now else self.now()
        with self._lock:
            stale = [key for key, row in self._records.items() if row.expired(reference)]
            for key in stale:
                del self._records[key]
        return len(stale)


class FileNonceStore(NonceStore):
    """A nonce store on disk under a configurable root, one file per nonce.

    The root is an argument or an environment variable and never a compiled-in
    absolute path. The file is named by the hex digest of the nonce rather than
    by the nonce itself, because base64url is case-sensitive and a
    case-insensitive filesystem would collapse two distinct nonces onto one
    record. Consumption is a single rename onto a private name: the caller that
    wins the rename is the caller that consumed it, and the loser sees nothing.

    Minting sweeps, and the sweep is free. `challenge()` is the
    unauthenticated front of the login protocol, so two things have to hold at
    once: a store that only shrinks when an operator remembers to call `purge`
    is one file per anonymous request forever, and a mint that walks the whole
    directory makes the cost of one anonymous request grow with the number of
    other anonymous requests in flight. The second is the worse of the two -- a
    disk leak is cheap, offline to clean and visible, where a linear sweep on
    that path is a service outage.

    Both are closed by not reading records at all. Each record's file carries
    its own `expires_at` as its mtime, stamped at mint, so a sweep decides from
    the directory entry alone and `NonceRecord.from_json` is called exactly
    zero times by it. The sweep is budgeted on top of that, examining at most
    `sweep.budget` entries per call and resuming where the last one stopped, so
    the whole directory is still covered and the per-mint cost is a constant.

    `purge_every` is how many mints go by between sweeps. It is an escape
    hatch: a large enough value disables automatic sweeping in practice and
    leaves the whole job to an operator's `purge`, which is a legitimate
    configuration for a deployment that sweeps out of band.
    """

    __slots__ = (
        "root",
        "_purge_every",
        "_minted",
        "_lock",
        "_sweep_policy",
        "clock",
    )

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        purge_every: int = 1,
        sweep: SweepPolicy = SweepPolicy(),
        clock: Callable[[], str] = now_ts,
    ) -> None:
        self.root = (
            Path(root).expanduser() if root is not None else StoreLayout.at().nonces
        )
        if isinstance(purge_every, bool) or not isinstance(purge_every, int):
            raise EncodingError(
                f"purge_every must be an integer, got {type(purge_every).__name__}",
                rule=_SWEEP,
            )
        if purge_every < 1:
            raise PolicyError(f"purge_every is {purge_every}, below 1", rule=_SWEEP)
        self._purge_every = purge_every
        self._minted = 0
        self._lock = threading.Lock()
        self._sweep_policy = sweep
        self.clock = clock

    def __repr__(self) -> str:
        return f"FileNonceStore({os.fspath(self.root)!r})"

    def _record_name(self, nonce: str) -> str:
        return f"{digest_name(nonce)}.json"

    def _found(self, nonce: str) -> Path | None:
        """The record for `nonce` wherever it actually is, or None.

        Consults every live bucket under both names a record can wear -- its
        own and the name a sweep set it aside under -- at a bounded number of
        `stat` calls, and never enumerates the store. Two buckets, here:
        `CHALLENGE_TTL_SECONDS` is two minutes and a bucket window is an hour.
        """
        name = self._record_name(nonce)
        return locate_in_buckets(
            self.root,
            (name, name + QUARANTINE_SUFFIX),
            now=self.now(),
            max_ttl_seconds=CHALLENGE_TTL_SECONDS,
        )

    def path_for(self, nonce: str) -> Path:
        """Where the record for `nonce` is, or where one minted now would go.

        A record's bucket is a function of its `expires_at`, which a caller
        holding only the nonce does not have, so this looks and falls back to
        the bucket a mint against this store's clock would land in. The fallback
        is a *location*, never an answer: `burn` goes through `_found`, which
        reports absence as absence.
        """
        found = self._found(nonce)
        if found is not None and not found.name.endswith(QUARANTINE_SUFFIX):
            return found
        return self.root / live_buckets(self.now(), 0)[0] / self._record_name(nonce)

    def mint(
        self,
        *,
        audience: str,
        purpose: str = PURPOSE_LOGIN,
        issued_at: str | None = None,
        expires_at: str | None = None,
        ttl_seconds: int = CHALLENGE_TTL_SECONDS,
        nonce: str | None = None,
    ) -> NonceRecord:
        record = self._record(
            audience=audience,
            purpose=purpose,
            issued_at=issued_at,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            nonce=nonce,
        )
        path = bucket_path(self.root, self._record_name(record.nonce), record.expires_at)
        self._sweep(keep=path)
        # **The cross-bucket check is what preserves single use.** The exclusive
        # create below is atomic within one bucket; one nonce minted twice under
        # two different `expires_at` values names two buckets, and without this
        # the second create would succeed and one nonce would be outstanding
        # twice. A set-aside record counts: it is a mint this store recorded and
        # could not re-read, and letting the create win over it un-burns it.
        if self._found(record.nonce) is not None:
            raise PolicyError("that nonce is already outstanding", rule=_SINGLE_USE)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise PolicyError("that nonce is already outstanding", rule=_SINGLE_USE) from None
        except OSError as exc:
            raise PolicyError(f"could not mint into {path}: {exc}", rule=_FAIL_CLOSED) from exc
        try:
            os.write(handle, canonicalize(record.to_json()))
            os.fsync(handle)
        except OSError as exc:
            raise PolicyError(f"could not mint into {path}: {exc}", rule=_FAIL_CLOSED) from exc
        finally:
            os.close(handle)
        return record

    def burn(self, nonce: str) -> NonceRecord | None:
        if not isinstance(nonce, str) or not nonce:
            return None
        path = self._found(nonce)
        if path is None or path.name.endswith(QUARANTINE_SUFFIX):
            # A set-aside record is a mint this store could not re-read. It is
            # not burnable -- there is nothing to return -- and it stays where
            # it is so that a re-mint of the same nonce still loses.
            return None
        claimed = path.with_name(f"{path.name}.{secrets.token_hex(8)}.burned")
        if not _claim(path, claimed):
            return None
        try:
            raw = json.loads(claimed.read_text(encoding="utf-8"))
        except _UNREADABLE_RECORD:
            return None
        finally:
            try:
                claimed.unlink()
            except OSError:
                pass
        try:
            return NonceRecord.from_json(raw)
        except _UNREADABLE_RECORD:
            return None

    def purge(self, now: str | None = None) -> int:
        """Drop expired records and every abandoned leftover; return how many went.

        `burn` consumes by renaming to `<digest>.json.<hex>.burned` and
        unlinking that; a failed unlink -- routine on Windows with a
        concurrent reader -- used to leak permanently, because the old sweep
        globbed `*.json` and never saw the leftovers. A `.burned` file is
        already consumed, so it goes.

        Not instantly, though. Between the rename and the read, that file *is*
        the burn in flight, and a sweep that removed it would make the burning
        caller lose the record it just won -- turning a valid login into "that
        nonce is not outstanding". Only a leftover older than
        `LEFTOVER_GRACE_SECONDS` is swept: by then no caller is still reading
        it, and the leak this closes is measured in hours, not milliseconds.

        **Two passes reach a leftover and they do not conflict**, which is the
        kind of thing that reads as a defect until someone works it out, so it
        is worked out here once. `LEFTOVER_GRACE_SECONDS` (60 s) is this
        method's rule, and it is measured on the file's own mtime, which since
        Ruling 10(a) means what a mtime means -- the record is no longer stamped
        with its expiry, because the bucket in its path carries that now. The
        mint-path sweep reaches a leftover by a different route: `.burned` is
        deliberately **not** in `store._NOT_A_RECORD_SUFFIXES`, so a leftover
        goes when its whole bucket window has passed, unread and with everything
        else in that bucket. A burn in flight is therefore never a candidate
        there either -- its bucket is live by construction, since the nonce it
        names has not expired -- and the automatic path is not blind to the leak
        this method's first paragraph exists to close.

        The expiring half is `store.sweep_expiring_buckets` for the past buckets
        and `store.purge_live_buckets` for the rest -- this module walks no store
        directory and decides no expiry on its own, which is how the deny list
        and the nonce store ended up with two different answers to "may I delete
        a record I cannot read". Unlike the mint path this is the operator's
        call, so it is unbudgeted and it reads each live record rather than
        trusting the layout for the window that has not closed yet. It still
        never raises.
        """
        reference = require_canonical_ts(now, "now") if now else self.now()
        gone = 0
        for path in self._leftovers():
            if not _older_than(path, LEFTOVER_GRACE_SECONDS):
                continue
            gone += _drop(path)
        # The whole-bucket half: unbudgeted, reads nothing, same primitive the
        # mint path uses. `SweepPolicy` refuses a budget below 1 and repairs
        # nothing, so "no budget" is a bound no store can reach, never a zero.
        dropped, _examined = sweep_expiring_buckets(
            self.root,
            now=reference,
            max_ttl_seconds=CHALLENGE_TTL_SECONDS,
            # An operator's full walk protects nothing, and says so.
            keep=KEEP_NOTHING,
            policy=SweepPolicy(budget=_UNBUDGETED),
        )
        gone += dropped
        # The live-bucket half, and the only place the set-aside rule still has
        # work to do. A record in a wholly-past bucket expired by its own layout
        # and went above, unread; one in a **live** bucket may have expired
        # inside the current window, and that is a claim about a record, so it
        # is read. The rule for what may then be removed is
        # `store.purge_live_buckets` and is not restated here -- this module
        # keeps no copy of it, which is how the deny list and the nonce store
        # stopped having two different answers to "may I delete a record I
        # cannot read". `.burned` is skipped because it belongs to the leftover
        # pass above, on its own sixty-second grace: a burn in flight is exactly
        # that file, and removing it makes the burning caller lose the record it
        # just won.
        gone += purge_live_buckets(
            self.root,
            expiry_of=self._stated_expiry,
            now=reference,
            max_ttl_seconds=CHALLENGE_TTL_SECONDS,
            skip=lambda path: path.name.endswith(".burned"),
        )
        # S-07 / D-11. A record a pass could not read is set aside as
        # `<digest>.json.quarantine`, and `.quarantine` is excluded from every
        # sweep in the package -- so until `purge_quarantined` existed, nothing
        # in the package could ever reach one again. The `.burned` family is
        # collected above on its own 60 s grace; this reaches the record family,
        # and the staging file of a writer that died, on the horizon past which
        # no receipt an entry could name is still valid.
        return gone + purge_quarantined(
            self.root, older_than_seconds=MAX_RECEIPT_TTL_SECONDS
        )

    @staticmethod
    def _stated_expiry(path: Path) -> str:
        """The `expires_at` the stored record itself states.

        The operator's reading, as opposed to the layout's: it opens the record,
        so it is accurate for the one window the layout cannot decide -- the
        bucket that has not closed yet, where a record may have expired inside
        it -- and it is why `purge` costs one read per live entry where a mint
        costs none. Every failure -- unreadable, not an object, missing member,
        malformed instant -- propagates into `store.purge_live_buckets`, which
        treats it as "expiry not determined" and declines to delete. A record is
        created and only then written, so a file this cannot parse may simply be
        a mint in progress.
        """
        return NonceRecord.from_json(
            json.loads(path.read_text(encoding="utf-8"))
        ).expires_at

    def _sweep(self, *, keep: Path) -> None:
        """Sweep once every `purge_every` mints, against this machine's clock.

        **The reference is `now_ts()` and never a caller-supplied value.** The
        earlier reading -- the new record's own `issued_at`, on the argument
        that two clock readings would make the sweep depend on which one the
        caller controls -- had it exactly backwards: `issued_at` is a public
        parameter of `mint` and of `challenge`, so taking the reference from it
        made the sweep depend on the *only* clock a caller does control. One
        request stamped ten years out expired every other outstanding
        challenge, and every login in flight failed with "that nonce is not
        outstanding". A housekeeping pass belongs to the store, not to whoever
        happened to mint last.

        Bounded and free by construction: at most `sweep.budget` directory
        entries per call, no record read, nothing raised. A sweep can never
        turn a mint that would have succeeded into a failure.

        `keep` is the entry this mint is about to create and is never touched.
        """
        with self._lock:
            self._minted += 1
            due = self._minted % self._purge_every == 0
        if not due:
            return
        sweep_expiring_buckets(
            self.root,
            now=self.now(),
            max_ttl_seconds=CHALLENGE_TTL_SECONDS,
            keep=keep,
            policy=self._sweep_policy,
        )

    def _leftovers(self) -> Iterator[Path]:
        """Every abandoned consumption record, under both names it can wear.

        A leftover is `<digest>.json.<hex>.burned`, and `.burned` is **not** in
        `store._NOT_A_RECORD_SUFFIXES`, so the mint-path sweep examines one
        like any other entry -- deliberately, because ignoring it would make
        the automatic pass blind to exactly the leak `purge` exists to close.
        The consequence is that a leftover the sweep cannot date is renamed to
        `<digest>.json.<hex>.burned.quarantine`, and from that moment the
        `*.burned` glob missed it while the shared sweep skipped `.quarantine`:
        an entry no pass in the package could reach, accumulating on an
        unauthenticated path. Both names are collected here (S-07 / D-11).

        A quarantined leftover is *already-consumed* evidence, so removing it
        outside the grace un-spends nothing -- which is what distinguishes it
        from a quarantined deny-list entry, where the record is the whole
        proof that a single-use token was presented and deleting it hands the
        presenter a second presentation.
        """
        if not self.root.exists():
            return iter(())
        # `rglob` rather than `glob`: a record lives in `root/<bucket>/` since
        # Ruling 10(a), and its leftover is renamed beside it. A `glob` here
        # would have found nothing at all and reported a clean store.
        return itertools.chain(
            self.root.rglob("*.burned"),
            self.root.rglob(f"*.burned{QUARANTINE_SUFFIX}"),
        )


def challenge(
    *,
    audience: str,
    store: NonceStore,
    purpose: str = PURPOSE_LOGIN,
    issued_at: str | None = None,
    ttl_seconds: int = CHALLENGE_TTL_SECONDS,
    entropy_bytes: int = NONCE_BYTES,
) -> Challenge:
    """Mint a challenge and record its nonce server-side.

    `audience` is the verifier's own canonical identifier and arrives from
    local configuration, so it is normalized here -- once, at the boundary --
    and every later comparison is byte equality against the normalized form.

    The nonce is at least 128 bits: twice NIST SP 800-63B's 64-bit floor,
    because it is also the deduplication key of the burn store and at 128 bits
    an accidental collision is not a case an implementation has to handle.
    """
    record = store.mint(
        audience=audience,
        purpose=purpose,
        issued_at=issued_at,
        ttl_seconds=ttl_seconds,
        nonce=new_nonce(entropy_bytes),
    )
    return Challenge(
        purpose=record.purpose,
        audience=record.audience,
        nonce=record.nonce,
        issued_at=record.issued_at,
        expires_at=record.expires_at,
    )


# ---------------------------------------------------------------------------
# the wallet's half
# ---------------------------------------------------------------------------


def login_object(
    *,
    nonce: str,
    audience: str,
    issuer: str,
    ain: str,
    device_id: str,
    signed_at: str,
) -> dict[str, Any]:
    """Build the six-member `.login` object.

    `issuer` is a member so the subject pair `(issuer, ain)` is reachable from
    the signed bytes alone; an AIN is not a global identifier and a receipt
    whose subject came from an unsigned association is not an authentication
    decision reachable from signed bytes.

    There is no `purpose` member. The domain tag *is* the purpose and it is
    inside the signed bytes, so a `.login` signature can never be presented as
    a `.claim`, `.device_revoke` or `.cancel` signature.
    """
    statement = {
        "nonce": require_nonce(nonce),
        "audience": require_issuer(audience, "audience"),
        "issuer": require_issuer(issuer),
        "ain": require_ain(ain),
        "device_id": require_fingerprint(device_id, "device_id"),
        "signed_at": require_canonical_ts(signed_at, "signed_at"),
    }
    check_members(TAG_LOGIN, statement)
    return statement


def sign_login(device_key: keys.SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign a login object with the device key the card attests."""
    check_members(TAG_LOGIN, statement)
    if device_key.fingerprint != statement["device_id"]:
        raise SignatureError(
            "the signing key is not the device_id the object names",
            rule="a device id is the fingerprint of that device's sign_key",
        )
    check_signer(TAG_LOGIN, LOGIN_SIGNER)
    return device_key.sign(TAG_LOGIN, dict(statement), signer=LOGIN_SIGNER)


def verify_login_signature(
    statement: Mapping[str, Any], signature: str, sign_key: str
) -> bool:
    """True if `signature` is that device signing key's signature over the object."""
    check_members(TAG_LOGIN, statement)
    check_signer(TAG_LOGIN, LOGIN_SIGNER)
    return keys.verify(
        sign_key, signature, TAG_LOGIN, dict(statement), signer=LOGIN_SIGNER
    )


def respond(
    device_key: keys.SigningKey,
    *,
    card: Mapping[str, Any],
    nonce: str,
    audience: str,
    signed_at: str | None = None,
    include_card: bool = True,
) -> dict[str, Any]:
    """The wallet's half of the exchange: sign the challenge, return the envelope.

    **`audience` MUST come from the wallet's own connection context** -- the
    origin it dialled or the onion address it resolved for itself -- and MUST
    NOT be copied out of the challenge. If the challenge's `audience` differs
    from the value determined here, the wallet MUST abort and surface the
    mismatch rather than signing either one. Echoing the challenge's value
    would have the wallet check the relaying party's assertion against itself,
    and that check is circular: only a value the wallet sources independently
    breaks the loop and makes the resulting signature useless at any party
    other than the one the wallet is actually talking to.

    `nonce` is the one field taken from the challenge, verbatim and opaque.
    """
    device_id = device_key.fingerprint
    entry = device_entry_of(card, device_id)
    if entry is None:
        raise PolicyError(
            f"this card carries no device {device_id}",
            rule="a wallet signs with a device the card attests",
        )
    payload = card["payload"]
    if entry["revoked_at"]:
        raise PolicyError(
            f"device {device_id} is revoked and inactive for all purposes",
            rule="a revoked device signs nothing",
        )
    statement = login_object(
        nonce=nonce,
        audience=normalize_issuer(audience),
        issuer=card["issuer"],
        ain=payload["ain"],
        device_id=device_id,
        signed_at=require_canonical_ts(signed_at, "signed_at") if signed_at else now_ts(),
    )
    envelope: dict[str, Any] = {
        "response": statement,
        "signature": sign_login(device_key, statement),
    }
    if include_card:
        envelope["card"] = dict(card)
    return envelope


def device_entry_of(
    card: Mapping[str, Any], device_id: str
) -> Mapping[str, Any] | None:
    """The card's device entry for `device_id`, or None.

    Reads only what a well-formed card would carry and refuses a card naming
    one device twice: two entries under one identifier make "which key signed
    this" a question the document cannot answer.
    """
    if not isinstance(card, Mapping):
        return None
    payload = card.get("payload")
    if not isinstance(payload, Mapping):
        return None
    devices = payload.get("devices")
    if not isinstance(devices, list):
        return None
    found = [
        entry
        for entry in devices
        if isinstance(entry, Mapping) and entry.get("id") == device_id
    ]
    if len(found) > 1:
        raise PolicyError(
            f"the card carries {len(found)} entries for device {device_id}",
            rule="one attestation per device identifier",
        )
    return found[0] if found else None


# ---------------------------------------------------------------------------
# freshness: the generation the chain says is current
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Freshness:
    """What a verifier learned about `(issuer, ain)`, and when it learned it.

    `observed_at` is load-bearing. Offline verification is stale verification,
    and the whole point of this step is that the staleness is bounded: an
    observation older than the deployment's freshness bound is not evidence
    that a card at generation N has not been superseded at N+1.
    """

    issuer: str
    ain: str
    generation: int
    observed_at: str
    source: str = "chain"

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(self, "ain", require_ain(self.ain))
        object.__setattr__(
            self, "observed_at", require_canonical_ts(self.observed_at, "observed_at")
        )
        if isinstance(self.generation, bool) or not isinstance(self.generation, int):
            raise EncodingError(
                f"generation must be an integer, got {type(self.generation).__name__}",
                rule="integers only in signed JSON",
            )

    def age_seconds(self, now: str) -> int:
        """How long ago this observation was made, in whole seconds."""
        return duration_seconds(self.observed_at, now)

    def covers(self, issuer: str, ain: str) -> bool:
        """True if this observation is about that subject pair."""
        return self.issuer == issuer and self.ain == ain


FreshnessSource = Callable[[str, str], "Freshness | None"]
"""Resolve `(issuer, ain)` to the generation a recent chain or checkpoint says
is current, or None when nothing recent enough is available."""


def freshness_from_chain(
    blocks: Sequence[Mapping[str, Any]],
    *,
    key_set: ledger_module.KeySet,
    issuer: str,
    checkpoint: Mapping[str, Any] | None = None,
    observed_at: str | None = None,
    **options: Any,
) -> Freshness:
    """Establish the current generation from a verified chain, or a checkpoint over it.

    The chain is verified whole -- a failed chain MUST NOT enrich a decision,
    so there is no partial result. When a checkpoint is supplied it is verified
    under the same key set and MUST commit to a prefix of these blocks, which
    is the only reason tail truncation is detectable at all; its own `ts` then
    becomes the observation time, because a checkpoint is evidence as of when
    the issuer signed it and not as of when this verifier read it.
    """
    locator = require_issuer(issuer)
    verdict = ledger_module.verify_chain(blocks, key_set=key_set, **options)
    if checkpoint is None:
        observed = require_canonical_ts(observed_at, "observed_at") if observed_at else now_ts()
        return Freshness(
            issuer=locator,
            ain=verdict.subject,
            generation=verdict.generation,
            observed_at=observed,
            source="chain",
        )
    ledger_module.verify_checkpoint(checkpoint, key_set=key_set, subject=verdict.subject)
    if checkpoint["issuer"] != locator:
        raise PolicyError(
            f"the checkpoint names {checkpoint['issuer']}, not {locator}",
            rule="a checkpoint a verifier cannot attribute is not evidence",
        )
    index = checkpoint["index"]
    if not 0 <= index < len(blocks) or blocks[index]["hash"] != checkpoint["tip_hash"]:
        raise PolicyError(
            f"the checkpoint at index {index} does not commit to this chain",
            rule="a checkpoint commits to a prefix of the chain it covers",
        )
    return Freshness(
        issuer=locator,
        ain=verdict.subject,
        generation=verdict.generation,
        observed_at=require_canonical_ts(observed_at, "observed_at")
        if observed_at
        else checkpoint["ts"],
        source="checkpoint",
    )


# ---------------------------------------------------------------------------
# the ordered login verification
# ---------------------------------------------------------------------------


LOGIN_STEPS: tuple[tuple[int, str], ...] = (
    (1, "nonce"),
    (2, "audience"),
    (3, "skew"),
    (4, "subject"),
    (5, "device_signature"),
    (6, "freshness_source"),
    (7, "card"),
)
"""The seven steps, in the one order this specification fixes.

Cheap stateful checks that also stop replay come first; the chain is then
walked from the challenge outwards -- device signature, then the card, whose
own procedure resolves the issuer key before verifying with it, verifies the
attestation under the root key and the binding under the root key, and
consults the trust store as its terminal step. Step 7 is the canonical
card-verification procedure and this module does not restate its order.
"""


@dataclass(frozen=True)
class LoginResult:
    """What a verifier did, and what it therefore may mint a receipt for.

    `checks` covers all seven steps whatever happened. The detail on each is
    for a local log: on the wire every rejection here is one indistinguishable
    error, because distinguishing "no such AIN" from "bad signature" turns the
    endpoint into an enumeration oracle over a 60-bit namespace.
    """

    outcome: Outcome
    checks: tuple[Check, ...]
    card: CardVerification | None = None
    response: Mapping[str, Any] | None = None
    issuer: str | None = None
    ain: str | None = None
    device_id: str | None = None
    stage: str | None = None
    audience: str | None = None
    nonce: NonceRecord | None = None
    freshness: Freshness | None = None
    withdrawn: bool = False
    """True when this login was refused because §9.13's notice covers the pair.

    It is a member rather than a string match on `detail`, so a caller can act
    on the one refusal that is neither an attack nor a misconfiguration: the
    subject exercised a lawful erasure and this verifier is obeying it."""

    @property
    def ok(self) -> bool:
        return self.outcome is Outcome.VALID

    def __bool__(self) -> bool:
        return self.ok

    @property
    def subject(self) -> tuple[str, str] | None:
        """The pair `(issuer, ain)`; an AIN alone is not a subject."""
        if self.issuer is None or self.ain is None:
            return None
        return self.issuer, self.ain

    @property
    def failure(self) -> Check | None:
        """The login step that failed, or None."""
        return next((c for c in self.checks if c.status is CheckStatus.FAILED), None)

    def check(self, name: str) -> Check:
        """One login step by name."""
        for item in self.checks:
            if item.name == name:
                return item
        raise KeyError(name)

    @property
    def wire_error(self) -> str:
        """The one error a rejection is allowed to disclose on the wire."""
        if self.ok:
            return ""
        if self.outcome is Outcome.UNSUPPORTED_VERSION:
            return "unsupported_version"
        return "rejected"

    def raise_for_status(self) -> "LoginResult":
        """Return self, or raise the typed failure the outcome names."""
        if self.ok:
            return self
        failed = self.failure
        detail = failed.detail if failed else self.outcome.value
        # `Outcome.UNEVALUATED` -- *a deciding input was not supplied, so no
        # verdict was reached* -- is referenced directly and never resolved by
        # name with a default. A `getattr` here would let a rename turn a
        # missing deciding input into a `SignatureError`: "the signature was
        # bad" instead of "the verifier was not configured", with no import
        # error and no test failure. An ImportError is the alarm.
        if self.outcome is Outcome.UNEVALUATED:
            raise PolicyError(detail, rule=_DECIDING_INPUTS)
        # §9.13 before the trust-store rule below it: both refusals are
        # `UNHONORED` -- a store was consulted and said no -- and an operator
        # reading "the issuer trust store defaults to deny" against a lawful
        # erasure would debug the wrong thing entirely.
        if self.withdrawn:
            raise PolicyError(detail, rule=_WITHDRAWN)
        if self.outcome is Outcome.UNHONORED:
            raise PolicyError(detail, rule="the issuer trust store defaults to deny")
        if self.outcome is Outcome.UNSUPPORTED_VERSION:
            raise PolicyError(detail, rule="card is the literal aida-id/v1")
        raise SignatureError(detail, rule="the ordered login verification")

    def summary(self) -> str:
        """A transcript of the login steps, then the card's own thirteen."""
        head = f"{self.outcome.value} ({self.issuer or '?'} / {self.ain or '?'})"
        body = "\n".join(str(item) for item in self.checks)
        tail = f"\n-- card --\n{self.card.summary()}" if self.card else ""
        return f"{head}\n{body}{tail}"


def verify_response(
    envelope: bytes | str | Mapping[str, Any],
    *,
    audience: str,
    nonce_store: NonceStore,
    freshness: Freshness | FreshnessSource | None = None,
    issuer_keys: IssuerKeySet | IssuerResolver | None = None,
    trust_store: Mapping[str, IssuerPolicy] | None = None,
    card_resolver: Callable[[str, str], Mapping[str, Any] | None] | None = None,
    withdrawn: WithdrawalIndex | None = None,
    now: str | None = None,
    purpose: str = PURPOSE_LOGIN,
    skew_seconds: int = SKEW_SECONDS,
    freshness_max_age_seconds: int = FRESHNESS_MAX_AGE_SECONDS,
    max_bytes: int = MAX_CARD_BYTES,
    max_envelope_bytes: int = MAX_ENVELOPE_BYTES,
) -> LoginResult:
    """Verify a login response in the one order this specification fixes.

    `audience` is **this verifier's own identity**, taken from its own
    configuration and never from the challenge, the envelope or the response.
    Step 2 compares the audience the wallet signed against it, and that
    comparison is the whole of the relay defence: a response a wallet minted
    for the party it was actually connected to is useless anywhere else, so a
    relay that forwards a genuine challenge collects a signature naming its own
    name. The wallet half of the rule is documented on `respond`.

    Generation-awareness is REQUIRED, so `freshness` is not optional: a
    verifier with no chain or checkpoint to consult cannot tell a live card
    from one superseded by a rebind, and accepting the second is the failure
    the recovery protocol exists to prevent. A missing source is a deployment
    error and raises rather than quietly passing.

    `withdrawn` is charter §9.13's pin rule, at the one place a login can obey
    it, and it is **REQUIRED**: omitting it raises, exactly as a missing
    `freshness` source does, because the check it would remove is a normative
    MUST and an omitted argument MUST NOT silently remove a check. A verifier
    that holds no notices passes `no_withdrawal_notices`, which is a configured
    answer and stays distinguishable from having configured nothing. A verifier
    holding a valid withdrawal notice for `(issuer, ain)` MUST
    NOT complete a login for that pair, and the refusal is `UNHONORED` -- a
    store was consulted and said no -- rather than `INVALID`, because the card
    is exactly what it claims and every signature on it verifies. It is asked
    at the top of step 4, before the card is resolved and before any signature
    work, so an erased subject costs a verifier nothing: the pair comes from
    the presenter's own signed statement, and refusing on it asserts nothing
    about anybody. §9.13's note applies -- refusing grants an issuer no denial
    power it lacks, since an issuer that will not serve a chain already fails
    step 6.

    **Every numeric knob here has a ceiling, and each one names the check it
    would otherwise remove.** `skew_seconds` got one last round with the
    argument written out; the three declared beside it did not, and each is a
    single keyword that turns off a check an earlier finding put here --
    `freshness_max_age_seconds` removes step 6's generation-awareness,
    `max_bytes` and `max_envelope_bytes` remove the parse bounds an
    unauthenticated presenter is charged against. They go through
    `require_bounded`, which refuses rather than clamps.

    Steps run in order and abort at the first failure; the nonce is burned at
    step 1 whatever happens afterwards.
    """
    if withdrawn is None:
        raise PolicyError(
            "a login verifier MUST state whether it holds section 9.13"
            " withdrawal notices; pass ledger.PinStore.is_withdrawn, or"
            " login.no_withdrawal_notices to declare that this verifier holds"
            " none",
            rule=_WITHDRAWN,
        )
    if not callable(withdrawn):
        raise PolicyError(
            f"withdrawn resolves (issuer, ain) to a bool, got"
            f" {type(withdrawn).__name__}",
            rule=_WITHDRAWN,
        )
    if freshness is None:
        raise PolicyError(
            "a login verifier MUST establish the current generation from a recent"
            " checkpoint or chain; there is no offline login",
            rule=_ONLINE,
        )
    # A public knob with no ceiling is a check that a caller can widen into
    # nothing: `skew_seconds` decides step 1's challenge expiry, step 3's
    # signing instant and every timestamp comparison `verify_card` makes at
    # step 7, and a large enough value removes all of them silently. It is the
    # shape T-07 found on `stale_after`; the bound is the package's declared
    # clock skew and it is shared with the receipt reader rather than restated.
    require_acceptance_tolerance(skew_seconds)
    # The three bounds declared beside it, which the same edit left open. Each
    # is one keyword and each removes a check an earlier finding put here.
    require_bounded(
        freshness_max_age_seconds,
        "freshness_max_age_seconds",
        FRESHNESS_MAX_AGE_SECONDS,
        why=(
            "step 6 is generation-awareness, which this function's own docstring"
            " calls REQUIRED; widened, a ten-year-old observation satisfies it and"
            " a card superseded by a rebind goes on logging in"
        ),
    )
    require_bounded(
        max_bytes,
        "max_bytes",
        MAX_CARD_BYTES,
        why=(
            "a card over the conformance cap is not a card this verifier may"
            " accept, so raising the cap buys only the parse cost F-11 bounded"
        ),
    )
    require_bounded(
        max_envelope_bytes,
        "max_envelope_bytes",
        MAX_ENVELOPE_BYTES,
        why=(
            "the envelope cap is what stops an unauthenticated presenter"
            " choosing how much of this verifier's memory to spend"
        ),
    )
    reference = require_canonical_ts(now, "now") if now else now_ts()
    expected_audience = normalize_issuer(audience)
    checks: list[Check] = []
    state: dict[str, Any] = {"audience": expected_audience}

    def passed(step: int, name: str, detail: str = "") -> None:
        checks.append(Check(step, name, CheckStatus.PASSED, detail))

    def finish(outcome: Outcome, step: int | None = None, detail: str = "") -> LoginResult:
        if step is not None:
            checks.append(Check(step, dict(LOGIN_STEPS)[step], CheckStatus.FAILED, detail))
        done = {item.step for item in checks}
        for number, name in LOGIN_STEPS:
            if number not in done:
                note = f"not reached; aborted at step {step}" if step else ""
                checks.append(Check(number, name, CheckStatus.SKIPPED, note))
        return LoginResult(
            outcome=outcome,
            checks=tuple(sorted(checks, key=lambda item: item.step)),
            card=state.get("verification"),
            response=state.get("response"),
            issuer=state.get("issuer"),
            ain=state.get("ain"),
            device_id=state.get("device_id"),
            stage=state.get("stage"),
            audience=expected_audience,
            nonce=state.get("record"),
            freshness=state.get("freshness"),
            withdrawn=bool(state.get("withdrawn")),
        )

    try:
        parsed = _parse_envelope(envelope, max_envelope_bytes)
        response = _require_response(parsed)
    except AidaIdError as exc:
        return finish(
            Outcome.INVALID, 1, f"no nonce could be read from the response: {exc.message}"
        )
    state["response"] = response

    # 1. nonce fresh, then burned -- burned first, and gone either way
    record = nonce_store.burn(response["nonce"])
    if record is None:
        return finish(Outcome.INVALID, 1, "that nonce is not outstanding")
    state["record"] = record
    if record.purpose != require_purpose(purpose, "expected purpose"):
        return finish(
            Outcome.INVALID,
            1,
            f"the nonce was minted for {record.purpose!r}, not {purpose!r}",
        )
    if record.expired(reference, skew_seconds):
        return finish(
            Outcome.INVALID, 1, f"the challenge expired at {record.expires_at}"
        )
    passed(1, "nonce", f"burned, minted for {record.purpose}")

    # 2. the audience is this verifier's own identity
    if response["audience"] != expected_audience:
        return finish(
            Outcome.INVALID,
            2,
            f"the wallet signed audience {response['audience']}, not this verifier",
        )
    if record.audience != expected_audience:
        return finish(
            Outcome.INVALID,
            2,
            f"the nonce was minted for {record.audience}, not this verifier",
        )
    passed(2, "audience", expected_audience)

    # 3. clock skew
    drift = duration_seconds(reference, response["signed_at"])
    if abs(drift) > skew_seconds:
        return finish(
            Outcome.INVALID,
            3,
            f"signed_at is {drift}s from this clock, beyond +/-{skew_seconds}s",
        )
    passed(3, "skew", f"{drift:+d}s")

    # 4. the subject: resolve the card and bind it to the signed bytes
    #
    # §9.13 first, because it is the cheapest rejection on this step and
    # because a pair this verifier has been told was erased must not buy a
    # card resolution, a canonicalization or a signature check. The pair is
    # the presenter's own signed statement, so this refuses the request and
    # asserts nothing about anyone.
    if withdrawn(response["issuer"], response["ain"]):
        state["withdrawn"] = True
        state["issuer"] = response["issuer"]
        state["ain"] = response["ain"]
        return finish(
            Outcome.UNHONORED,
            4,
            f"this verifier holds a withdrawal notice for {response['issuer']}"
            f" / {response['ain']}; the subject's chain was lawfully erased and"
            " its absence is not a fork",
        )
    try:
        document = _resolve_card(parsed, response, card_resolver, trust_store)
        size = len(canonicalize(document))
        if size > max_bytes:
            raise PolicyError(
                f"the card is {size} canonical bytes, over the {max_bytes}-byte cap",
                rule="an inline card MUST NOT get a weaker parse than a standalone one",
            )
        if document.get("issuer") != response["issuer"]:
            raise PolicyError(
                f"the card is issued by {document.get('issuer')!r}, not"
                f" {response['issuer']!r}",
                rule="the subject pair comes from the signed bytes",
            )
        payload = document.get("payload")
        if not isinstance(payload, Mapping) or payload.get("ain") != response["ain"]:
            raise PolicyError(
                "the card's ain is not byte-equal to the ain the wallet signed",
                rule=_CANONICAL_IN,
            )
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 4, exc.message)
    state["document"] = document
    state["issuer"] = response["issuer"]
    state["ain"] = response["ain"]
    passed(4, "subject", f"{response['issuer']} / {response['ain']}")

    # 5. the device signature, under the key the card names for that device
    device_id = response["device_id"]
    state["device_id"] = device_id
    try:
        entry = device_entry_of(document, device_id)
        if entry is None:
            return finish(Outcome.INVALID, 5, f"the card carries no device {device_id}")
        # `entry.get("revoked_at")` was falsy for an entry that carries no such
        # member at all, so the revocation check passed on the *absence* of the
        # thing it checks -- F4-06's shape, one module over. Step 7's card
        # procedure would reject that card, but this step runs before it and on
        # a document nothing has verified yet.
        if "revoked_at" not in entry:
            return finish(
                Outcome.INVALID,
                5,
                f"the card's entry for {device_id} carries no revoked_at member,"
                " so whether that device is revoked cannot be decided",
            )
        if entry["revoked_at"]:
            return finish(
                Outcome.INVALID,
                5,
                f"device {device_id} is revoked and inactive for all purposes",
            )
        verified = verify_login_signature(response, parsed["signature"], entry["sign_key"])
    except AidaIdError as exc:
        return finish(Outcome.INVALID, 5, exc.message)
    if not verified:
        return finish(
            Outcome.INVALID, 5, f"the login signature does not verify under {device_id}"
        )
    passed(5, "device_signature", f"tag {TAG_LOGIN}")

    # 6. the freshness observation, and how old it is allowed to be
    observed = freshness(response["issuer"], response["ain"]) if callable(freshness) else freshness
    if observed is None:
        return finish(
            Outcome.INVALID,
            6,
            "no chain or checkpoint establishes the current generation for this subject",
        )
    if not isinstance(observed, Freshness):
        raise PolicyError(
            f"the freshness source returned {type(observed).__name__}, not a Freshness",
            rule=_ONLINE,
        )
    if not observed.covers(response["issuer"], response["ain"]):
        return finish(
            Outcome.INVALID,
            6,
            f"the observation is about {observed.issuer} / {observed.ain},"
            " not this subject",
        )
    age = observed.age_seconds(reference)
    if age > freshness_max_age_seconds:
        return finish(
            Outcome.INVALID,
            6,
            f"the generation was last established {age}s ago, beyond"
            f" {freshness_max_age_seconds}s",
        )
    if age < -skew_seconds:
        return finish(
            Outcome.INVALID, 6, f"the observation is {-age}s in the future"
        )
    state["freshness"] = observed
    passed(6, "freshness_source", f"generation {observed.generation} from a {observed.source}")

    # 7. the canonical card-verification procedure, in its own order
    verification = verify_card(
        document,
        issuer_keys=issuer_keys,
        trust_store=trust_store,
        generation_source=lambda _issuer, _ain: observed.generation,
        now=reference,
        device_ids=(device_id,),
        max_bytes=max_bytes,
        skew_seconds=skew_seconds,
    )
    state["verification"] = verification
    if isinstance(document.get("payload"), Mapping):
        # The effective stage (charter v1.7), which a lapsed anchor can lower
        # below the card's own word and nothing can raise above it. It is what
        # the receipt carries, so a receipt never says `real` for a card whose
        # anchors no longer earn it.
        state["stage"] = verification.stage or document["payload"].get("stage")
    if not verification.ok:
        failed = verification.failure
        if trust_store is None and failed is not None and failed.name == "policy":
            # Name the cause rather than letting it arrive as a generic card
            # rejection: an operator has to be able to tell a verifier that
            # was never configured from a card that failed a check.
            detail = (
                "card step 13 (policy): no issuer trust store was supplied;"
                " a verdict requires the deciding input and the default is deny"
            )
        elif failed:
            detail = f"card step {failed.step} ({failed.name}): {failed.detail}"
        else:
            detail = verification.outcome.value
        # The outcome is propagated, never collapsed: UNEVALUATED is a
        # misconfiguration and INVALID is an attack, and an operator who
        # cannot tell them apart debugs the wrong one.
        return finish(verification.outcome, 7, detail)
    passed(7, "card", f"generation {observed.generation}, {len(verification.active_devices)} active")
    return finish(Outcome.VALID)


def _parse_envelope(
    envelope: bytes | str | Mapping[str, Any], max_envelope_bytes: int
) -> dict[str, Any]:
    if isinstance(envelope, (bytes, bytearray, str)):
        raw = envelope.encode("utf-8") if isinstance(envelope, str) else bytes(envelope)
        if len(raw) > max_envelope_bytes:
            raise PolicyError(
                f"the envelope is {len(raw)} bytes, over the {max_envelope_bytes}-byte cap",
                rule=_ENVELOPE,
            )
        parsed = parse_document(raw)
    elif isinstance(envelope, Mapping):
        parsed = dict(envelope)
    else:
        raise EncodingError(
            f"a login envelope is a JSON object, got {type(envelope).__name__}",
            rule=_ENVELOPE,
        )
    unknown = sorted(set(parsed) - set(ENVELOPE_MEMBERS))
    if unknown:
        raise PolicyError(f"the envelope carries unregistered members {unknown}", rule=_ENVELOPE)
    for name in ("response", "signature"):
        if name not in parsed:
            raise PolicyError(f"the envelope is missing {name!r}", rule=_ENVELOPE)
    return parsed


def _require_response(parsed: Mapping[str, Any]) -> dict[str, Any]:
    response = parsed["response"]
    if not isinstance(response, Mapping):
        raise EncodingError(
            f"response is a JSON object, got {type(response).__name__}", rule=_ENVELOPE
        )
    statement = dict(response)
    check_members(TAG_LOGIN, statement)
    return login_object(
        nonce=statement["nonce"],
        audience=statement["audience"],
        issuer=statement["issuer"],
        ain=statement["ain"],
        device_id=statement["device_id"],
        signed_at=statement["signed_at"],
    )


def _resolve_card(
    parsed: Mapping[str, Any],
    response: Mapping[str, Any],
    card_resolver: Callable[[str, str], Mapping[str, Any] | None] | None,
    trust_store: Mapping[str, IssuerPolicy] | None,
) -> dict[str, Any]:
    document = parsed.get("card")
    if document is not None:
        if not isinstance(document, Mapping):
            raise EncodingError(
                f"card is a JSON object, got {type(document).__name__}", rule=_ENVELOPE
            )
        return dict(document)
    if card_resolver is None:
        raise PolicyError(
            "the response carries no card and this verifier resolves none",
            rule="a verifier honouring more than one issuer MUST refuse a response with no card",
        )
    # The single-issuer rule is counted over the trust store, so with no trust
    # store there was nothing to count and the rule silently did not run --
    # a check that disappears rather than fails when its input is missing. It
    # now refuses: `trust_store=None` already makes the login UNEVALUATED at
    # step 7, so nothing reachable is lost, and the rule stops depending on a
    # later step happening to be strict.
    if trust_store is None:
        raise PolicyError(
            "a verifier that resolves cards out of band MUST supply its issuer"
            " trust store; with none there is no honoured-issuer set to count"
            " and the single-issuer rule does not run at all",
            rule="a verifier honouring more than one issuer MUST refuse a response with no card",
        )
    honoured = [name for name, policy in trust_store.items() if policy.honor != "none"]
    if len(honoured) != 1:
        raise PolicyError(
            f"this verifier honours {len(honoured)} issuers; only a single-issuer"
            " verifier may accept a response with no card",
            rule="a verifier honouring more than one issuer MUST refuse a response with no card",
        )
    resolved = card_resolver(response["issuer"], response["ain"])
    if not isinstance(resolved, Mapping):
        raise PolicyError(
            f"no card is on file for {response['issuer']} / {response['ain']}",
            rule="the subject pair comes from the signed bytes",
        )
    return dict(resolved)


# ---------------------------------------------------------------------------
# receipts
# ---------------------------------------------------------------------------


def mint_receipt(
    key: keys.SigningKey,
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
) -> str:
    """Mint the compact receipt token for a login that verified.

    `key` is **the minting verifier's own issuer-form key**, which is generally
    not the key that signed the card. The `issuer` claim names the *card*
    issuer instead, so when the two parties differ nothing in the token names
    the signer -- by design, because a consumer selects its verification key
    from request context and never from token content.

    `trust` and `rank` are this verifier's own values and are REQUIRED: a
    verifier with no opinion emits `0` and `crew`. They live here and never in
    a card, because a card carrying its own reputation is self-assertion and
    anyone who can run an issuer could mint one.
    """
    claims = receipt_claims(
        ain=ain,
        issuer=issuer,
        audience=audience,
        device_id=device_id,
        stage=stage,
        trust=trust,
        rank=rank,
        issued_at=issued_at,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
    )
    check_signer(TAG_RECEIPT, RECEIPT_SIGNER)
    return encode_receipt(
        claims, key.sign(TAG_RECEIPT, claims, signer=RECEIPT_SIGNER)
    )


def receipt_for(
    result: LoginResult,
    key: keys.SigningKey,
    *,
    trust: int = 0,
    rank: str | None = None,
    issued_at: str | None = None,
    ttl_seconds: int = RECOMMENDED_RECEIPT_TTL_SECONDS,
) -> str:
    """Mint the receipt a successful `verify_response` earned.

    `stage` is the card's effective stage (charter v1.7: its own `stage`,
    lowered if its anchors have lapsed) and a verifier MUST NOT raise it; the
    audience is the one step 2 verified, not one supplied again here.

    `result.ok` alone is not enough. A `LoginResult` is an ordinary dataclass a
    caller can hand-build, and the receipt is the artifact that travels: it
    leaves this process, names a trust score and a rank, and is honoured by
    parties that never see the card. So the card's terminal policy step is
    required to have actually **run and passed**, not merely to have left the
    outcome VALID.
    """
    if not result.ok:
        raise PolicyError(
            "a receipt is minted only for a login that verified",
            rule="the ordered login verification",
        )
    if result.card is None:
        raise PolicyError(
            "a receipt is minted only for a login whose policy step ran and passed;"
            " this result carries no card verification at all",
            rule="the ordered login verification",
        )
    policy = result.card.check("policy")
    if policy.status is not CheckStatus.PASSED:
        raise PolicyError(
            "a receipt is minted only for a login whose policy step ran and passed;"
            f" step {policy.step} is {policy.status.value}",
            rule="the ordered login verification",
        )
    return mint_receipt(
        key,
        ain=result.ain or "",
        issuer=result.issuer or "",
        audience=result.audience or "",
        device_id=result.device_id or "",
        stage=result.stage or "",
        trust=trust,
        rank=rank,
        issued_at=issued_at,
        ttl_seconds=ttl_seconds,
    )


@dataclass(frozen=True)
class ReceiptVerification:
    """A receipt that verified, and the exact bytes its signature covered."""

    claims: Mapping[str, Any]
    payload: bytes
    signature: str
    digest: str

    @property
    def ok(self) -> bool:
        """Whether this is a verification that passed. Symmetric with `LoginResult.ok`.

        **It is always True, and it exists precisely because it is.**
        `verify_receipt` raises rather than returning a failed verification, so
        an instance of this type only exists when it passed -- which is correct,
        and which made `door.proof_failure` safe for the wrong reason: its
        `LoginResult` branch asked `if not proof.ok` and its
        `ReceiptVerification` branch asked nothing, because there was nothing to
        ask. Safety resting on a neighbouring module's choice of failure mode is
        the asymmetric-sibling shape that produced R-01, R-02 and R-05, and the
        cheapest way to stop resting on it is to give the two siblings the same
        question. If this type ever gains a failing form, every caller that asks
        `proof.ok` starts refusing it without a second edit, which is the whole
        point; a caller that had to know which sibling it held would not.
        """
        return True

    @property
    def subject(self) -> tuple[str, str]:
        """The pair `(issuer, ain)`; authorization is never on the AIN alone."""
        return self.claims["issuer"], self.claims["ain"]

    @property
    def trust(self) -> int:
        return self.claims["trust"]

    @property
    def rank(self) -> str:
        return self.claims["rank"]


def verify_receipt(
    token: str,
    *,
    key: str,
    expected_audience: str,
    accepted_issuers: Sequence[str] | None = None,
    deny_list: DenyList | None = None,
    withdrawn: WithdrawalIndex | None = None,
    single_use: bool = False,
    now: str | None = None,
    skew_seconds: int = SKEW_SECONDS,
) -> ReceiptVerification:
    """Verify a receipt against exactly one key fixed by request context.

    `key` is a single public key and `expected_audience` a single identifier,
    both fixed before the token is parsed, from the context the request arrived
    on -- the endpoint, virtual host or configured service identity. **Trial
    verification across configured keys is non-conformant**, which is why this
    function takes one key and not a set: no field of the token may choose it.

    The token is re-canonicalized before its signature is considered, so a
    payload segment that is not byte-exactly the JCS of the claims it carries
    is rejected. That is what makes the digest-keyed deny-list meaningful: one
    claim set has exactly one token string.

    `accepted_issuers` is REQUIRED in effect. It keeps a `None` default so the
    omission is reported as the deployment error it is rather than as a
    `TypeError`, but `None` **raises**: an omitted argument MUST NOT silently
    remove a check, and the check it would remove is the one that stops
    reputation laundering through the receipt. Spin up an issuer, self-grant a
    high trust score, present the receipt: the card-side defence that trust
    never transfers across issuers does not reach a token that has already
    been minted. `()` is a configured answer -- accept no issuer at all -- and
    stays distinguishable from having configured nothing.

    **`skew_seconds` is the acceptance tolerance, and it is bounded by what a
    deny list retains.** A receipt is admitted until `expires_at +
    skew_seconds`; `receipts.DENY_TOLERANCE_SECONDS` is how long past its own
    expiry a deny-list entry is kept, and every expiry decision in that module
    derives from it. The two used to be written down separately, 300 seconds
    apart, and the gap was a spent single-use receipt presentable a second time
    and an explicit revocation that lapsed while the token was still good. They
    are now one rule: this function asks `receipts.past_acceptance`, and a
    `skew_seconds` wider than the store keeps is refused rather than quietly
    reopening the gap by configuration.

    `single_use=True` REQUIRES a `deny_list`. Single use is a property of the
    store that remembers the presentation, not of the flag: with no store there
    is nowhere to record that the token was seen, so the flag asking for the
    strictest handling would otherwise get the most permissive -- the same
    receipt accepted an unbounded number of times, silently. An omitted
    argument MUST NOT remove the check the caller just asked for.

    **And `deny_list` is REQUIRED whether or not that flag is set**, which is
    the other half of the same sentence and was missing. With `single_use=False`
    and no store, *no replay check ran and nothing said so*: a bearer token was
    honoured an unbounded number of times because a keyword was absent, which is
    precisely the state `accepted_issuers` is refused in three paragraphs above
    and `withdrawn` is refused in one function up. `no_replay_protection` is the
    explicit "this consumer keeps none" answer, it is a configured state rather
    than an omission, and it stays distinguishable from having configured
    nothing.

    **`withdrawn` is charter section 9.13, and this was the last site in the
    package that had not heard of it.** The MUST is *a verifier holding a valid
    withdrawal notice for `(issuer, ain)` MUST NOT complete a login for that
    pair*; a consumer honouring a bearer token minted for that pair before the
    notice arrived is the same act under a different function name, and the
    window is `MAX_RECEIPT_TTL_SECONDS` -- up to twenty-four hours of a
    withdrawal that has already taken effect on every new login. `verify_response`
    implemented the rule exactly right and was the only place in the package
    that had heard of it, which is what "a rule enforced at one call site is
    advice" means in practice.

    It is REQUIRED on the same discipline as `accepted_issuers` and
    `deny_list`: `None` raises rather than skipping the check, and a consumer
    that holds no notices passes `no_withdrawal_notices`, which is a configured
    answer a reader of that deployment's code can see. The question is asked
    **after** the signature verifies, so the pair it is asked about is one this
    verifier's own key attested rather than one a presenter chose, and before
    the deny-list write, so a withdrawn subject's presentation is refused
    without spending a single-use record.

    Raises on every rejection; a caller that wants the uniform wire error
    catches `AidaIdError` and returns it.
    """
    if accepted_issuers is None:
        raise PolicyError(
            "a consumer MUST bind the accepted card issuers for this audience;"
            " pass the configured sequence, or () to accept none",
            rule=_ACCEPTED_ISSUERS,
        )
    if deny_list is None:
        raise PolicyError(
            "a receipt consumer MUST state where a presentation is recorded;"
            " pass a receipts.DenyList, or login.no_replay_protection to declare"
            " that this consumer keeps none",
            rule=_NO_REPLAY,
        )
    if withdrawn is None:
        raise PolicyError(
            "a receipt consumer MUST state whether it holds section 9.13"
            " withdrawal notices; pass ledger.PinStore.is_withdrawn, or"
            " login.no_withdrawal_notices to declare that this consumer holds"
            " none",
            rule=_WITHDRAWN,
        )
    if not callable(withdrawn):
        raise PolicyError(
            f"withdrawn resolves (issuer, ain) to a bool, got"
            f" {type(withdrawn).__name__}",
            rule=_WITHDRAWN,
        )
    if single_use and deny_list is no_replay_protection:
        raise PolicyError(
            "single_use=True requires a deny_list to record the presentation in;"
            " this consumer declared that it keeps none, so the strictest"
            " handling would silently get the most permissive",
            rule=_SINGLE_USE,
        )
    # Bounded here, before any tolerance is applied to anything, so an
    # out-of-range value cannot decide the `issued_at` comparison below on its
    # way to being refused by the `expires_at` one.
    require_acceptance_tolerance(skew_seconds)
    reference = require_canonical_ts(now, "now") if now else now_ts()
    audience = normalize_issuer(expected_audience)
    decoded: DecodedReceipt = decode_receipt(token)
    claims = dict(decoded.claims)
    if claims["audience"] != audience:
        raise PolicyError(
            f"the receipt is scoped to {claims['audience']}, not {audience}",
            rule="a service MUST NOT accept a receipt naming a different service",
        )
    if claims["issuer"] not in tuple(accepted_issuers):
        raise PolicyError(
            f"{claims['issuer']} is not an accepted card issuer for {audience}",
            rule=_ACCEPTED_ISSUERS,
        )
    if canonicalize(claims) != decoded.payload:
        raise SignatureError(
            "the payload segment is not the canonical JCS of its own claims",
            rule="two encodings of one claim set must never both verify",
        )
    check_signer(TAG_RECEIPT, RECEIPT_SIGNER)
    if not keys.verify(
        key, decoded.signature, TAG_RECEIPT, dict(claims), signer=RECEIPT_SIGNER
    ):
        raise SignatureError(
            "the receipt signature does not verify under the key this context selected",
            rule=_NO_TRIAL,
        )
    if duration_seconds(reference, claims["issued_at"]) > skew_seconds:
        raise ExpiryError(
            f"issued_at {claims['issued_at']} is in the future beyond"
            f" +/-{skew_seconds}s",
            rule="clock skew tolerance",
        )
    if past_acceptance(claims["expires_at"], reference, skew_seconds):
        raise ExpiryError(
            f"the receipt expired at {claims['expires_at']}", rule="the receipt TTL"
        )
    # Charter section 9.13, asked on the pair this verifier's own signature
    # just attested and before any deny-list record is written: a refusal here
    # MUST NOT spend the single-use presentation of a token the subject is no
    # longer entitled to use anyway.
    if withdrawn(claims["issuer"], claims["ain"]):
        raise PolicyError(
            f"this consumer holds a withdrawal notice for {claims['ain']} at"
            f" {claims['issuer']}",
            rule=_WITHDRAWN,
        )
    digest = token_digest(token)
    # `reference`, not the store's own clock. Every decision in this call is
    # taken at one instant: the acceptance window above, the deny-list read
    # below, and the retention bound the write applies. They were taken at
    # two, and two clocks inside one call is the shape T-01 was -- and the
    # shape U-01 found again in the one half of `FileDenyList` this argument
    # did not reach.
    #
    # No `is not None` guard: the store is REQUIRED, and a consumer that keeps
    # none passes `no_replay_protection`, whose `is_denied` answers False. The
    # branch that skipped the check entirely is gone, so there is no longer a
    # path through this function on which no replay question is asked.
    if single_use:
        if not deny_list.claim_once(token, claims["expires_at"], now=reference):
            raise PolicyError(
                "this receipt has already been presented", rule="the replay deny-list"
            )
    elif deny_list.is_denied(token, reference):
        raise PolicyError(
            "this receipt is on the deny-list", rule="the replay deny-list"
        )
    return ReceiptVerification(
        claims=claims, payload=decoded.payload, signature=decoded.signature, digest=digest
    )


def receipt_signing_bytes(claims: Mapping[str, Any]) -> bytes:
    """`UTF8("aida-id.v1.receipt") || 0x00 || JCS(claims)`."""
    return signing_bytes(TAG_RECEIPT, check_claims(claims))


__all__ = [
    "CHALLENGE_MEMBERS",
    "CHALLENGE_TTL_SECONDS",
    "ENVELOPE_MEMBERS",
    "FRESHNESS_MAX_AGE_SECONDS",
    "require_bounded",
    "LOGIN_STEPS",
    "MAX_ENVELOPE_BYTES",
    "MAX_RECEIPT_TTL_SECONDS",
    "NONCE_BITS",
    "NONCE_BYTES",
    "PURPOSES",
    "PURPOSE_LOGIN",
    "RECOMMENDED_RECEIPT_TTL_SECONDS",
    "STORE_ROOT_ENV_VARS",
    "Challenge",
    "FileNonceStore",
    "Freshness",
    "FreshnessSource",
    "WithdrawalIndex",
    "LoginResult",
    "MemoryNonceStore",
    "NonceRecord",
    "NonceStore",
    "ReceiptVerification",
    "challenge",
    "device_entry_of",
    "freshness_from_chain",
    "login_object",
    "mint_receipt",
    "new_nonce",
    "no_replay_protection",
    "no_withdrawal_notices",
    "rank_for_trust",
    "receipt_for",
    "receipt_signing_bytes",
    "require_nonce",
    "require_purpose",
    "respond",
    "sign_login",
    "verify_login_signature",
    "verify_receipt",
    "verify_response",
]
