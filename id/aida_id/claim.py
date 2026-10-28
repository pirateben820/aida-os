"""
Enrollment -- the two-phase claim that creates a card.

Enrollment joins two independent proofs: a **channel proof** that some party
controls an account on an external system, and a **key proof** that a wallet
controls a freshly generated root key. Neither alone produces anything, and
the artifact welding them together is the holder's binding statement over an
AIN the issuer assigns.

That ordering is why enrollment cannot be one round trip. The AIN does not
exist until the issuer has verified the claim, so the holder cannot sign a
binding over it in the same message. Phase 1 consumes the code and returns an
*issuer-signed* binding offer; phase 2 returns the holder's signature over the
statement the offer named. No card and no genesis ledger block exist until
phase 2 verifies, so an abandoned enrollment leaves nothing behind but a
retired AIN.

Four defects of the predecessor shape this module.

*The code was consumed last.* v0 unlinked the claim file after the card had
been issued, so two concurrent redemptions both passed every check and both
minted a card -- a textbook time-of-check-to-time-of-use race. Here
verification precedes consumption (so a fumbled signature does not burn a
code), consumption is a single exclusive-create that exactly one caller can
win, and its outcome is observed before any state that depends on it exists.

*The wallet signed a bare code string.* A signature over a bare code proves
only that some root key once signed some string, which is a relay. The signed
claim names the issuer as the wallet itself believes it, plus a timestamp, and
carries the `.claim` tag, so it is neither portable between issuers nor
replayable as a login.

*The anti-rebind rule was a deletable JSON file.* Deleting `citizens.json`
let a second claim bind the same AIN to a different root key. Here liveness is
evaluated against the signed, hash-chained ledger; the per-account record is
an index, not the invariant. Deleting it costs the attacker a new AIN and
cannot touch a live binding.

*The claim store held the codes.* A store that keeps `code_id` and never the
code discloses nothing when it leaks -- at 140 bits the stored digest is not
invertible, which is the whole reason the code is not 60 bits.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from collections import deque
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Protocol, runtime_checkable

from . import card as card_mod
from . import crockford
from . import keys
from .ain import damm
from .ain import generate as generate_ain
from .ain import normalize as normalize_ain
from .crockford import ALPHABET
from .errors import AidaIdError, EncodingError, ExpiryError, PolicyError, SignatureError
from .jcs import canonicalize
from .keys import SigningKey
from .ledger import IssuerKey, KeySet, LedgerStore
from .ledger import verify_chain as verify_ledger_chain
from .store import (
    SWEEP_BUDGET,
    StoreLayout,
    create_exclusive,
    digest_name,
    require_count,
    unique_temp_name,
)
from .tags import (
    LABEL_CLAIM_CODE,
    TAG_BINDING,
    TAG_CLAIM,
    TAG_OFFER,
    Signer,
    check_members,
    check_signer,
    label_preimage,
    require_unkeyed,
)

CLAIM_SIGNER = Signer.ROOT_KEY
OFFER_SIGNER = Signer.ISSUER_KEY
"""The one role each of these two tags is signed by, fixed by this module's
own construction: a claim offers the root key it is signed with, and an offer
is what an issuer says. Named here so `keys.verify` and `SigningKey.sign` can
be told, and so the registry row governs this path as it governs the ledger's
(D-2/N5)."""
from .timefmt import (
    SKEW_SECONDS,
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
    require_bounded,
    require_canonical_ts,
)

CLAIM_VERSION = "aida-id/v1"
BINDING_OFFER_VERSION = "aida-id/v1"
BINDING_VERSION = "aida-id/v1"
ALG_ED25519 = "ed25519"

CODE_PREFIX = "CLAIM"
CODE_VERSION_TOKEN = "C1"
CODE_BODY_LENGTH = 28
CODE_KEY_FORM_LENGTH = len(CODE_VERSION_TOKEN) + CODE_BODY_LENGTH + 1
CODE_GROUP_SIZE = 4
CODE_LENGTH = 45
CODE_ENTROPY_BITS = CODE_BODY_LENGTH * 5
MIN_CODE_ENTROPY_BITS = 128

MAX_CODE_INPUT_LENGTH = 128
"""The longest raw string `normalize_code` will look at twice.

The canonical form is 45 characters and every sloppy form of it is shorter or
a little longer; 128 leaves room for any spacing a human types and nothing
legitimate comes near it. `require_canonical_code` is called from
`_parse_claim_message` *before* any signature is checked, so the cost of
rejecting a long string is paid on an anonymous caller's word alone.
"""

CODE_TTL_SECONDS = 600
MAX_OFFER_TTL_SECONDS = 600
ACCOUNT_SECRET_BYTES = 32
ACCOUNT_SECRET_ENV_VAR = "AIDA_ID_ACCOUNT_SECRET"

PENDING = "pending"
CONSUMED = "consumed"
RESERVED = "reserved"
BOUND = "bound"
RETIRED = "retired"
EXPIRED = "expired"

UNIFORM_REFUSAL = "the claim could not be completed"
"""The one wire error. Which condition failed is a log fact, never a response."""

_STORE_FAULT = "the claim store could not be used"
"""What a store fault says on an endpoint. The rest is a log fact too."""

_CODE_SHAPE = (
    f"a claim code is {CODE_PREFIX}-{CODE_VERSION_TOKEN} and"
    f" {CODE_BODY_LENGTH} body symbols and 1 check character"
)
_CODE_LENGTH = f"a claim code has {CODE_KEY_FORM_LENGTH} significant symbols"
_CODE_VERSION = f"a {CODE_VERSION_TOKEN} reader fails on a future version token"
_CODE_CHECK = "the claim-code check character holds"
_NEVER_FILTER = "normalization fails on a character outside the alphabet, it never filters"
_CANONICAL_IN = "canonical-in, normalize-out"
_SINGLE_USE = "a claim code is consumed exactly once, atomically, before issuance"
_VERIFY_FIRST = "verification precedes consumption; consumption precedes issuance"
_IDEMPOTENT = "issuance idempotency is keyed on (code_id, root_key)"
_ONE_OUTSTANDING = "at most one outstanding enrollment per channel account (AR-4)"
_NO_REBIND = "the claim endpoint refuses any AIN with a live binding (AR-1)"
_FROM_CHAIN = "liveness is evaluated against the signed chain, not a side file (AR-3)"
_FAIL_CLOSED = "an unreadable or malformed claim store refuses issuance (AR-5)"
_NO_DOWNGRADE = "a missing or unreadable key is a fatal error, never a downgrade"
_RETIRE = "an AIN offered and not bound is retired, never re-offered"
_OFFER_SIGNED = "a wallet verifies the offer signature before it signs the binding"
_GENESIS_LAST = "no card and no genesis block exist until the binding signature verifies"


class ClaimError(AidaIdError):
    """An enrollment was refused. Every rendering is uniform; `reason` is not.

    Every refusal on the claim path presents the same string, because the
    difference between "unknown code", "already consumed" and "wrong key" is
    an oracle for anyone holding a stolen code. The machine-readable `reason`
    is for the issuer's own log and for tests.

    It does not delegate to `AidaIdError.__init__`, and that is the whole
    point of the class. That constructor renders `str(exc)` as
    `"<message> [rule: <rule>]"`, so fixing `message` to `UNIFORM_REFUSAL` and
    then passing the reason through as `rule` reinstated the oracle in the one
    place a server is most likely to read it: five refusals rendered five
    different strings. `args`, `str` and `repr` all carry the uniform string
    and nothing else.
    """

    def __init__(self, reason: str, *, rule: str) -> None:
        Exception.__init__(self, UNIFORM_REFUSAL)
        self.message = UNIFORM_REFUSAL
        self.rule = rule
        self.reason = reason

    def __str__(self) -> str:
        return UNIFORM_REFUSAL

    def __repr__(self) -> str:
        return f"ClaimError({UNIFORM_REFUSAL!r})"

    @property
    def detail(self) -> str:
        """The refusal with its reason, for an issuer-side log only."""
        return f"{UNIFORM_REFUSAL} ({self.reason})"


class ClaimStoreError(AidaIdError):
    """The claim store could not be read or written, so issuance fails.

    Never a soft "no record found": an absent, unreadable or malformed store
    defaulting to "no binding" is how the predecessor's strongest rule became
    a deletable file.

    It stays a type of its own because it is a server fault and not a refusal,
    and a deployment must be able to answer 500 rather than 4xx. On the three
    enrollment endpoints its *message* is redacted all the same: the natural
    one names a filesystem path and the AIN, which hands an anonymous caller
    the issuer's layout and confirms the subject exists -- the same oracle
    `UNIFORM_REFUSAL` closes, arriving under a different type. `detail` keeps
    the whole thing for the issuer's own log.
    """

    def __init__(self, message: str, *, rule: str, detail: str | None = None) -> None:
        super().__init__(message, rule=rule)
        self.detail = message if detail is None else detail

    @classmethod
    def redacted(cls, exc: "ClaimStoreError") -> "ClaimStoreError":
        """The same fault with nothing in it a caller may not see."""
        return cls(_STORE_FAULT, rule=exc.rule, detail=exc.detail)


# --------------------------------------------------------------------------
# the claim code
# --------------------------------------------------------------------------


def code_check_char(body: str) -> str:
    """The check character over `INDEX('C'), INDEX('1')` and the body symbols.

    The version token is inside the checked run, which is what makes a `C1`
    reader fail locally on a future `C2` code instead of mis-parsing it.
    """
    if len(body) != CODE_BODY_LENGTH:
        raise EncodingError(
            f"claim-code body must be {CODE_BODY_LENGTH} symbols, got {len(body)}",
            rule=_CODE_SHAPE,
        )
    symbols = crockford.symbol_values(CODE_VERSION_TOKEN + body)
    return ALPHABET[damm(symbols)]


def code_from_body(body: str) -> str:
    """Render 28 canonical body symbols as the 45-character canonical code."""
    canonical = crockford.ascii_upper(body)
    check = code_check_char(canonical)
    groups = crockford.group(canonical, CODE_GROUP_SIZE)
    return f"{CODE_PREFIX}-{CODE_VERSION_TOKEN}-{groups}-{check}"


def generate_code() -> str:
    """Mint a claim code from a CSPRNG: 28 symbols, 140 bits.

    No part of the body may be derived from an account identifier, a handle,
    a timestamp or a counter. The requirement is not about online guessing --
    a 600 s TTL already defeats that -- but about the store: `code_id` is a
    digest of the code, and a 60-bit code is exhaustively invertible offline
    from one, so a read-only store leak would yield live, redeemable codes.
    """
    body = "".join(secrets.choice(ALPHABET) for _ in range(CODE_BODY_LENGTH))
    return code_from_body(body)


def normalize_code(value: str) -> str:
    """Map sloppy input to the 45-character canonical form, or fail.

    The output is `"CLAIM-C1-"`, the 28 body symbols in seven hyphen-separated
    groups of four, `"-"` and the check character -- **not** the 31-symbol key
    form. Both readings were available once and they produce different
    `code_id` values, so two conforming issuers keyed their claim stores
    differently and never found each other's records.

    The step order matters for the same reason it does for an AIN: the literal
    prefix is stripped before the confusable folding, because `C`, `A` and `M`
    are alphabet members while `I` and `L` are not, so an unstripped prefix
    contributes phantom body symbols.
    """
    if not isinstance(value, str):
        raise EncodingError(
            f"a claim code is a string, got {type(value).__name__}", rule=_CODE_SHAPE
        )
    if len(value) > MAX_CODE_INPUT_LENGTH:
        raise EncodingError(
            f"claim code input is {len(value)} characters, more than the"
            f" {MAX_CODE_INPUT_LENGTH} any form of a claim code can need",
            rule=_CODE_LENGTH,
        )
    text = crockford.strip_separators(crockford.ascii_upper(value.strip()))
    if text.startswith(CODE_PREFIX):
        text = text[len(CODE_PREFIX):]
    text = crockford.fold_confusables(text)
    folded_prefix = crockford.fold_confusables(CODE_PREFIX)
    if len(text) == CODE_KEY_FORM_LENGTH + len(CODE_PREFIX) and text.startswith(
        folded_prefix
    ):
        text = text[len(CODE_PREFIX):]
    crockford.symbol_values(text)
    if len(text) != CODE_KEY_FORM_LENGTH:
        raise EncodingError(
            f"claim code has {len(text)} significant symbols,"
            f" expected {CODE_KEY_FORM_LENGTH}",
            rule=_CODE_LENGTH,
        )
    version = text[: len(CODE_VERSION_TOKEN)]
    if version != CODE_VERSION_TOKEN:
        raise EncodingError(
            f"claim code version token is {version!r}, and this reader is"
            f" {CODE_VERSION_TOKEN!r}",
            rule=_CODE_VERSION,
        )
    body = text[len(CODE_VERSION_TOKEN):-1]
    check = text[-1]
    groups = crockford.group(body, CODE_GROUP_SIZE)
    return f"{CODE_PREFIX}-{CODE_VERSION_TOKEN}-{groups}-{check}"


def code_key_form(value: str) -> str:
    """The 31-symbol reading `normalize_code` explicitly does not return.

    Kept so the two readings can be shown to differ, and used as a store key
    nowhere.
    """
    return normalize_code(value).replace(f"{CODE_PREFIX}-", "", 1).replace("-", "")


def validate_code(value: object) -> bool:
    """True if `value` normalizes and its check character holds."""
    if not isinstance(value, str):
        return False
    try:
        symbols = crockford.symbol_values(code_key_form(value))
    except EncodingError:
        return False
    return damm(symbols) == 0


def require_canonical_code(value: object, member: str = "claim_code") -> str:
    """A claim code that is already canonical and whose check character holds.

    A code inside a signed object was covered by the signature in the form it
    arrived, so it is compared, never repaired.
    """
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} is a string, got {type(value).__name__}", rule=_CODE_SHAPE
        )
    canonical = normalize_code(value)
    if canonical != value:
        raise EncodingError(
            f"{member} is not the canonical form {canonical!r} and MUST NOT be"
            " normalized into validity inside a signed object",
            rule=_CANONICAL_IN,
        )
    if not validate_code(canonical):
        raise EncodingError(f"{member} fails its check character", rule=_CODE_CHECK)
    return canonical


def code_id(value: str) -> str:
    """`base64url(SHA-256(UTF8("aida-id.v1.claim-code") || 0x00 || code))`.

    The preimage is the 45-character canonical form. A conforming store holds
    this and never the code.

    `require_unkeyed` is not decoration here. Two of the five domain labels of
    charter §3.2 are **keyed**, and a plain digest under one of those is a
    lookup table rather than a pseudonym; this is the construction saying, at
    the one place it builds a preimage, which kind of label it is entitled to.
    A registry column that is written and never read is how the wrong one gets
    used at the call site nobody re-checked.
    """
    require_unkeyed(LABEL_CLAIM_CODE)
    preimage = label_preimage(LABEL_CLAIM_CODE, normalize_code(value))
    return keys.b64u_encode(hashlib.sha256(preimage).digest())


# --------------------------------------------------------------------------
# the channel-proof interface
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ChannelAssertion:
    """One channel verifier's assertion of control over one account.

    `account_id` is the opaque, stable identifier inside the channel and
    reaches neither the card nor any published ledger block: an issuer that
    publishes a value from which a channel account can be *confirmed* has
    published the account. Only `kind` and `handle` ever reach a card.
    """

    kind: str
    account_id: str
    handle: str
    asserted_at: str
    verifier: str

    def __post_init__(self) -> None:
        card_mod.require_channel_kind(self.kind)
        card_mod.require_handle(self.handle)
        require_canonical_ts(self.asserted_at, "asserted_at")
        if not isinstance(self.account_id, str) or not self.account_id:
            raise EncodingError(
                "account_id is a non-empty string", rule="CP-4: account_id is stable and not the handle"
            )
        if not isinstance(self.verifier, str) or not self.verifier:
            raise EncodingError("verifier is a non-empty string", rule="CP-1")

    def to_json(self) -> dict[str, str]:
        """The assertion as it travels the authenticated verifier-issuer link."""
        return {
            "kind": self.kind,
            "account_id": self.account_id,
            "handle": self.handle,
            "asserted_at": self.asserted_at,
            "verifier": self.verifier,
        }


@runtime_checkable
class ChannelProof(Protocol):
    """The named sub-protocol an enrollment channel implements.

    Discord is one implementation, not a special case wired into the protocol.
    An implementation is conformant only if the deployment satisfies all of:

    * **CP-1** the verifier authenticates to the issuer's minting endpoint; an
      unauthenticated minting endpoint is non-conformant.
    * **CP-2** the assertion is evidence of *current control* of the account by
      the party that will receive the code, not knowledge of a handle.
    * **CP-3** the code is delivered over a path private to that account and
      attributable to `account_id`; never a multi-party or public channel.
    * **CP-4** `account_id` is stable across renames and is not the display
      handle. Handles are display strings and are never keys.
    * **CP-5** a code is bound to exactly one `account_id`; redeeming it
      asserts *that* account, not any account of that kind.
    * **CP-6** the channel has no recovery authority, ever.
    * **CP-7** the channel can deliver an unsolicited confirmation to
      `account_id` after enrollment, so the account owner learns their account
      was used even when the wallet session was not theirs.
    * **CP-8** the issuer rate-limits minting and redemption per `account_id`
      and per source.

    CP-1 and CP-8 are properties of the deployment rather than of the channel
    library, and no channel supplies personhood, uniqueness or account age.

    The confirmation is addressed by the issuer's opaque `reference`, never by
    `account_id`: the channel verifier is the only party that holds account
    identifiers, and an issuer that has to keep one in order to send a
    confirmation months later has kept it.
    """

    @property
    def kind(self) -> str:
        """The channel kind that reaches the card's `channels[]`."""

    def assert_control(self, account_id: str) -> ChannelAssertion:
        """Assert current control of `account_id` (CP-2, CP-4)."""

    def deliver_code(self, assertion: ChannelAssertion, code: str) -> None:
        """Deliver a claim code privately to one account (CP-3, CP-5)."""

    def bind_reference(self, assertion: ChannelAssertion, reference: str) -> None:
        """Learn the issuer's opaque reference for this account (CP-7)."""

    def confirm_enrollment(self, reference: str, notice: Mapping[str, Any]) -> None:
        """Deliver the unsolicited post-enrollment confirmation (CP-7)."""


class InMemoryChannel:
    """A `ChannelProof` that keeps its messages in a list. Tests only.

    It satisfies CP-3 through CP-7 trivially -- delivery is a dictionary
    lookup -- and satisfies **neither CP-1 nor CP-2**: nothing authenticates
    to it and it proves no control of anything. It exists so the issuer's
    ordering, atomicity and refusal rules can be exercised without a network,
    and a deployment that ships it has an unauthenticated premise underneath
    sound cryptography, which is the predecessor's exact failure.
    """

    def __init__(
        self,
        *,
        kind: str = "memory",
        verifier: str = "urn:aida-id:in-memory-channel",
    ) -> None:
        self._kind = card_mod.require_channel_kind(kind)
        self.verifier = verifier
        self.accounts: dict[str, str] = {}
        self.references: dict[str, str] = {}
        self.direct_messages: list[tuple[str, str]] = []
        self.notices: list[tuple[str, dict[str, Any]]] = []

    @property
    def kind(self) -> str:
        return self._kind

    def register(self, account_id: str, handle: str) -> ChannelAssertion:
        """Record an account and return an assertion of control over it."""
        self.accounts[account_id] = card_mod.require_handle(handle)
        return self.assert_control(account_id)

    def assert_control(self, account_id: str) -> ChannelAssertion:
        if account_id not in self.accounts:
            raise PolicyError(
                f"{account_id!r} is not an account of this channel",
                rule="CP-2: the assertion is evidence of current control",
            )
        return ChannelAssertion(
            kind=self._kind,
            account_id=account_id,
            handle=self.accounts[account_id],
            asserted_at=now_ts(),
            verifier=self.verifier,
        )

    def deliver_code(self, assertion: ChannelAssertion, code: str) -> None:
        self.direct_messages.append((assertion.account_id, code))

    def bind_reference(self, assertion: ChannelAssertion, reference: str) -> None:
        self.references[reference] = assertion.account_id

    def confirm_enrollment(self, reference: str, notice: Mapping[str, Any]) -> None:
        account_id = self.references.get(reference)
        if account_id is None:
            raise PolicyError(
                "the issuer's reference names no account of this channel",
                rule="CP-7: the channel can reach the account after enrollment",
            )
        self.notices.append((account_id, dict(notice)))

    def codes_for(self, account_id: str) -> tuple[str, ...]:
        """Every code privately delivered to one account, oldest first."""
        return tuple(code for target, code in self.direct_messages if target == account_id)

    def notices_for(self, account_id: str) -> tuple[dict[str, Any], ...]:
        return tuple(notice for target, notice in self.notices if target == account_id)


def account_ref(secret: bytes, kind: str, account_id: str) -> str:
    """A keyed, issuer-local index for one channel account.

    Keyed with an issuer-local secret so the stored value is not a confirmable
    pseudonym: an unkeyed digest of a Discord snowflake is confirmed or refuted
    by one hash, which is what the predecessor published in its genesis blocks.
    This is a storage index and never a signature; nothing in the protocol
    verifies it, and no signature in this specification is a MAC.
    """
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < ACCOUNT_SECRET_BYTES:
        raise ClaimStoreError(
            f"the account secret is at least {ACCOUNT_SECRET_BYTES} bytes",
            rule=_FAIL_CLOSED,
        )
    message = f"{kind}:{account_id}".encode("utf-8")
    return hmac.new(bytes(secret), message, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# the signed objects
# --------------------------------------------------------------------------


def claim_statement(
    *, claim_code: str, issuer: str, root_key: str, requested_at: str
) -> dict[str, Any]:
    """Build the four-member claim of tag `aida-id.v1.claim`.

    `issuer` is the security-relevant member and the wallet MUST populate it
    from its own record of the party it is connected to -- the origin it
    opened or the onion address it resolved -- never from a link or a QR code
    supplied beside the code. A signature over a bare code names no issuer and
    is a relay: the adversary requests a code at H, presents it to the victim
    as an enrollment code for E, and forwards the victim's triple to H, which
    binds the adversary's handle to the victim's root key.
    """
    statement = {
        "claim_code": require_canonical_code(claim_code),
        "issuer": card_mod.require_issuer(issuer),
        "root_key": card_mod.require_ed25519(root_key, "root_key"),
        "requested_at": require_canonical_ts(requested_at, "requested_at"),
    }
    check_members(TAG_CLAIM, statement)
    return statement


def sign_claim(root_key: SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign a claim with the root key the statement names."""
    check_members(TAG_CLAIM, statement)
    if root_key.public_key != statement["root_key"]:
        raise SignatureError(
            "the signing key is not the root_key the claim names",
            rule="a claim is signed by the key it offers",
        )
    check_signer(TAG_CLAIM, CLAIM_SIGNER)
    return root_key.sign(TAG_CLAIM, dict(statement), signer=CLAIM_SIGNER)


def verify_claim(statement: Mapping[str, Any], signature: str) -> bool:
    """True if `signature` is the claim's own `root_key`'s signature over it."""
    check_members(TAG_CLAIM, statement)
    check_signer(TAG_CLAIM, CLAIM_SIGNER)
    return keys.verify(
        statement["root_key"],
        signature,
        TAG_CLAIM,
        dict(statement),
        signer=CLAIM_SIGNER,
    )


def claim_message(
    root_key: SigningKey,
    *,
    claim_code: str,
    issuer: str,
    requested_at: str | None = None,
) -> dict[str, Any]:
    """The phase-1 request as it goes on the wire, signed by the root key."""
    statement = claim_statement(
        claim_code=claim_code,
        issuer=issuer,
        root_key=root_key.public_key,
        requested_at=requested_at or now_ts(),
    )
    return {
        "claim": CLAIM_VERSION,
        "alg": ALG_ED25519,
        "payload": statement,
        "signature": sign_claim(root_key, statement),
    }


def offer_statement(
    *,
    ain: str,
    issuer: str,
    root_key: str,
    generation: int,
    bound_at: str,
    expires_at: str,
    code_id: str,
) -> dict[str, Any]:
    """Build the seven-member binding offer of tag `aida-id.v1.offer`."""
    statement = {
        "ain": card_mod.require_ain(ain),
        "issuer": card_mod.require_issuer(issuer),
        "root_key": card_mod.require_ed25519(root_key, "root_key"),
        "generation": card_mod.require_generation(generation),
        "bound_at": require_canonical_ts(bound_at, "bound_at"),
        "expires_at": require_canonical_ts(expires_at, "expires_at"),
        "code_id": _require_code_id(code_id),
    }
    check_members(TAG_OFFER, statement)
    return statement


def sign_offer(issuer_key: SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign a binding offer with the issuer key."""
    check_members(TAG_OFFER, statement)
    check_signer(TAG_OFFER, OFFER_SIGNER)
    return issuer_key.sign(TAG_OFFER, dict(statement), signer=OFFER_SIGNER)


def verify_offer(
    statement: Mapping[str, Any], signature: str, issuer_public_key: str
) -> bool:
    """True if `signature` is the issuer key's signature over the offer."""
    check_members(TAG_OFFER, statement)
    check_signer(TAG_OFFER, OFFER_SIGNER)
    return keys.verify(
        issuer_public_key, signature, TAG_OFFER, dict(statement), signer=OFFER_SIGNER
    )


BINDING_MEMBERS: tuple[str, ...] = ("ain", "issuer", "root_key", "generation", "bound_at")
"""The five members of the binding statement, in the order §6 states them."""


@dataclass(frozen=True)
class BindingOffer:
    """The phase-1 response: what the issuer offers to bind, and its signature.

    The wire document carries the five-member *binding* statement the holder
    will sign, with `code_id` and `expires_at` beside it; the seven-member
    *offer* object those two members join is what `offer_sig` covers.
    """

    statement: Mapping[str, Any]
    issuer_key_id: str
    code_id: str
    expires_at: str
    offer_sig: str

    def signed_object(self) -> dict[str, Any]:
        """The seven-member object `offer_sig` covers."""
        return offer_statement(
            **{name: self.statement[name] for name in BINDING_MEMBERS},
            expires_at=self.expires_at,
            code_id=self.code_id,
        )

    def to_document(self) -> dict[str, Any]:
        """The phase-1 response document."""
        return {
            "binding_offer": BINDING_OFFER_VERSION,
            "statement": dict(self.statement),
            "issuer_key_id": self.issuer_key_id,
            "code_id": self.code_id,
            "expires_at": self.expires_at,
            "offer_sig": self.offer_sig,
        }

    @classmethod
    def from_document(cls, document: Mapping[str, Any]) -> "BindingOffer":
        """Parse a phase-1 response, refusing a shape it does not recognise."""
        if not isinstance(document, Mapping):
            raise EncodingError(
                f"a binding offer is a JSON object, got {type(document).__name__}",
                rule="the phase-1 response document",
            )
        if document.get("binding_offer") != BINDING_OFFER_VERSION:
            raise PolicyError(
                f"binding_offer is {document.get('binding_offer')!r},"
                f" not {BINDING_OFFER_VERSION!r}",
                rule="the phase-1 response document",
            )
        statement = document.get("statement")
        check_members(TAG_BINDING, statement)
        return cls(
            statement=dict(statement),
            issuer_key_id=card_mod.require_fingerprint(
                document.get("issuer_key_id"), "issuer_key_id"
            ),
            code_id=_require_code_id(document.get("code_id")),
            expires_at=require_canonical_ts(document.get("expires_at"), "expires_at"),
            offer_sig=card_mod.require_signature(document.get("offer_sig"), "offer_sig"),
        )


def accept_offer(
    document: Mapping[str, Any],
    *,
    root_key: SigningKey,
    issuer: str,
    issuer_public_key: str,
    device_key: SigningKey,
    device_dh_key: str,
    added_at: str | None = None,
    kind: str = "human",
    now: str | None = None,
) -> dict[str, Any]:
    """The wallet's phase-2 request: verify the offer, then sign the binding.

    The holder's binding signature is permanent and irreversible, so it is
    never taken over transport-supplied data. The wallet resolves the issuer
    key itself, checks `issuer_key_id` is that key's fingerprint, verifies
    `offer_sig`, and only then signs -- otherwise its sole integrity source is
    TLS, and every authentication decision in this specification must be
    reachable from signed bytes alone.

    It also refuses an offer at a generation other than 1: only recovery
    increments the generation, so an issuer offering more at enrollment is
    either buggy or laundering a rebind through the claim path.
    """
    offer = BindingOffer.from_document(document)
    instant = require_canonical_ts(now, "now") if now else now_ts()
    expected_key_id = keys.fingerprint(
        card_mod.require_ed25519(issuer_public_key, "issuer_public_key")
    )
    if offer.issuer_key_id != expected_key_id:
        raise SignatureError(
            "issuer_key_id does not name the issuer key the wallet resolved",
            rule=_OFFER_SIGNED,
        )
    if not verify_offer(offer.signed_object(), offer.offer_sig, issuer_public_key):
        raise SignatureError("offer_sig does not verify", rule=_OFFER_SIGNED)
    statement = offer.statement
    if statement["root_key"] != root_key.public_key:
        raise SignatureError(
            "the offer names a root key this wallet does not hold",
            rule="the binding statement is signed by the key it binds",
        )
    if statement["issuer"] != card_mod.require_issuer(issuer):
        raise PolicyError(
            "the offer names an issuer other than the one the wallet connected to",
            rule="the wallet populates `issuer` from its own connection",
        )
    if statement["generation"] != card_mod.MIN_GENERATION:
        raise PolicyError(
            f"an enrollment offer is generation {card_mod.MIN_GENERATION},"
            f" got {statement['generation']}",
            rule="only recovery increments the generation",
        )
    if duration_seconds(offer.expires_at, instant) > SKEW_SECONDS:
        raise ExpiryError("the binding offer has expired", rule="offer TTL")

    binding_sig = card_mod.sign_binding(root_key, statement)
    attestation = card_mod.device_attestation(
        ain=statement["ain"],
        issuer=statement["issuer"],
        sign_key=device_key.public_key,
        dh_key=device_dh_key,
        added_at=require_canonical_ts(added_at, "added_at") if added_at else instant,
    )
    root_sig = card_mod.sign_device_attestation(root_key, attestation)
    return {
        "binding": BINDING_VERSION,
        "alg": ALG_ED25519,
        "kind": card_mod.require_kind(kind),
        "statement": dict(statement),
        "binding_sig": binding_sig,
        "device": {
            "id": attestation["id"],
            "sign_key": attestation["sign_key"],
            "dh_key": attestation["dh_key"],
            "added_at": attestation["added_at"],
            "root_sig": root_sig,
        },
    }


def _require_code_id(value: object, member: str = "code_id") -> str:
    """A `code_id` in the canonical base64url-nopad encoding of a SHA-256."""
    if not isinstance(value, str):
        raise EncodingError(
            f"{member} is a string, got {type(value).__name__}", rule="code_id encoding"
        )
    keys.b64u_decode(value, expect=hashlib.sha256().digest_size)
    return value


# --------------------------------------------------------------------------
# the claim store
# --------------------------------------------------------------------------


_create_exclusive = create_exclusive
"""The one exclusive create, published by `store` and used unchanged here.

This module had its own copy, byte for byte the same idea and one of three.
The private name stays as an alias because it is the linearization point every
call site in this file names, and because a second implementation of a
fail-closed primitive is a second place for it to stop being fail-closed.
"""


def _replace(path: Path, record: Mapping[str, Any]) -> None:
    """Overwrite an existing record durably, or fail the operation."""
    temporary = unique_temp_name(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(temporary, "wb") as stream:
            stream.write(canonicalize(record))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise ClaimStoreError(f"could not write {path}: {exc}", rule=_FAIL_CLOSED) from exc


def _read(path: Path) -> dict[str, Any] | None:
    """One record, `None` when it does not exist, fatal when it is damaged."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ClaimStoreError(f"could not read {path}: {exc}", rule=_FAIL_CLOSED) from exc
    if not raw.strip():
        raise ClaimStoreError(
            f"{path} is empty, which is an interrupted write and never"
            " 'no record found'",
            rule=_FAIL_CLOSED,
        )
    try:
        record = json.loads(raw)
    except ValueError as exc:
        raise ClaimStoreError(f"{path} is not JSON: {exc}", rule=_FAIL_CLOSED) from exc
    if not isinstance(record, dict):
        raise ClaimStoreError(f"{path} is not a JSON object", rule=_FAIL_CLOSED)
    return record


def _unlink(path: Path) -> None:
    """Remove a record, failing the operation if it cannot be removed."""
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ClaimStoreError(f"could not remove {path}: {exc}", rule=_FAIL_CLOSED) from exc


def _unlink_stale(path: Path) -> None:
    """Remove an index entry whose meaning has already been decided elsewhere.

    Only ever called *after* a linearization point has passed, which is what
    makes the difference from `_unlink`: the consumed marker is what makes a
    code single-use, and the pending record is an index that has just become
    meaningless. A concurrent reader holding the file open -- which Windows
    enforces and POSIX does not -- must not turn the winner of a race into a
    loser, and the sweeper removes what is left behind. This is not the
    predecessor's swallow-and-continue: nothing that establishes a property is
    being discarded here.
    """
    try:
        path.unlink()
    except OSError:
        return


class ClaimStore:
    """Pending codes, consumed claims, account guards and AIN reservations.

    It lives in the `claims` directory of the one configured store root; see
    `store` for where that root comes from and why none of it is compiled in.

    Four record families, each keyed so that the operation that must happen
    once is a single exclusive create:

    * `codes/` a minted, unredeemed code -- `code_id` and never the code;
    * `consumed/` the linearization record of one redemption, later carrying
      the offer it produced;
    * `accounts/` one keyed account reference, holding at most one outstanding
      enrollment;
    * `ains/` every AIN this issuer has reserved, bound or retired.
    """

    __slots__ = ("root", "_secret", "_sweep_queue")

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.root = StoreLayout.at(root).claims
        self._secret: bytes | None = None
        self._sweep_queue: deque[str] = deque()
        """Account names a budgeted sweep has harvested and not yet examined.

        The resume *cursor* it replaces was correct about coverage and wrong
        about cost: it re-listed and re-sorted the whole `accounts` directory
        on every budgeted call and then threw all but `budget` names away, so
        the work one caller paid grew with how many other enrolments were
        outstanding -- S-03's mechanism, at the third of the three automatic
        sweeps in this package. A harvest is taken once and drained over the
        `ceil(entries / budget)` calls that consume it, so the amortized
        enumeration per call is the budget and the whole directory is still
        covered. `Issuer.sweep()` passes no budget and still walks all of it.
        """

    def __repr__(self) -> str:
        return f"ClaimStore({os.fspath(self.root)!r})"

    # -- locations ---------------------------------------------------------

    def code_path(self, identifier: str) -> Path:
        return self.root / "codes" / f"{digest_name(identifier)}.json"

    def consumed_path(self, identifier: str) -> Path:
        return self.root / "consumed" / f"{digest_name(identifier)}.json"

    def account_path(self, reference: str) -> Path:
        return self.root / "accounts" / f"{reference}.json"

    def ain_path(self, ain: str) -> Path:
        return self.root / "ains" / f"{normalize_ain(ain)}.json"

    def binding_path(self, ain: str) -> Path:
        return self.root / "bindings" / f"{normalize_ain(ain)}.json"

    def secret_path(self) -> Path:
        return self.root / "account.key"

    # -- the issuer-local account secret -----------------------------------

    def account_secret(self) -> bytes:
        """The issuer-local secret that keys `account_ref`, created once.

        It must survive a restart: a per-process secret would lose every
        account guard on every deploy, which is the anti-rebind rule
        evaporating on a schedule.
        """
        if self._secret is not None:
            return self._secret
        from_env = os.environ.get(ACCOUNT_SECRET_ENV_VAR)
        if from_env:
            secret = from_env.encode("utf-8")
            if len(secret) < ACCOUNT_SECRET_BYTES:
                raise ClaimStoreError(
                    f"{ACCOUNT_SECRET_ENV_VAR} is shorter than"
                    f" {ACCOUNT_SECRET_BYTES} bytes",
                    rule=_FAIL_CLOSED,
                )
            self._secret = secret
            return secret
        path = self.secret_path()
        record = _read(path)
        if record is None:
            _create_exclusive(path, {"secret": secrets.token_hex(ACCOUNT_SECRET_BYTES)})
            record = _read(path)
        if record is None or not isinstance(record.get("secret"), str):
            raise ClaimStoreError(
                f"{path} does not hold an account secret", rule=_FAIL_CLOSED
            )
        self._secret = bytes.fromhex(record["secret"])
        return self._secret

    def reference_for(self, assertion: ChannelAssertion) -> str:
        """The keyed store index for one channel account."""
        return account_ref(self.account_secret(), assertion.kind, assertion.account_id)

    # -- minting -----------------------------------------------------------

    def mint(
        self,
        assertion: ChannelAssertion,
        *,
        code: str,
        minted_at: str,
        expires_at: str,
    ) -> dict[str, Any]:
        """Claim the account guard and store the pending code, atomically.

        Minting a code and creating the enrollment slot are one operation
        conditioned on there being no live binding and no outstanding
        reservation for this account. Two operations would let two codes exist
        for one account, and a code is a bearer credential.
        """
        reference = self.reference_for(assertion)
        identifier = code_id(code)
        record = {
            "account_ref": reference,
            "ain": "",
            "code_id": identifier,
            "expires_at": expires_at,
            "handle": assertion.handle,
            "kind": assertion.kind,
            "minted_at": minted_at,
            "state": PENDING,
        }
        if not _create_exclusive(self.account_path(reference), record):
            raise ClaimError("account_slot_taken", rule=_ONE_OUTSTANDING)
        if not _create_exclusive(self.code_path(identifier), record):
            _unlink(self.account_path(reference))
            raise ClaimError("code_id_collision", rule=_SINGLE_USE)
        return record

    # -- reading -----------------------------------------------------------

    def pending(self, identifier: str) -> dict[str, Any] | None:
        return _read(self.code_path(identifier))

    def consumed(self, identifier: str) -> dict[str, Any] | None:
        return _read(self.consumed_path(identifier))

    def account(self, reference: str) -> dict[str, Any] | None:
        return _read(self.account_path(reference))

    def ain_record(self, ain: str) -> dict[str, Any] | None:
        return _read(self.ain_path(ain))

    # -- consumption -------------------------------------------------------

    def consume(self, identifier: str, root_key: str, consumed_at: str) -> dict[str, Any]:
        """Consume one pending code. Exactly one caller can succeed.

        The pending record is read first so a wallet that fumbles a signature
        can retry rather than burn its code, but the read is not the decision:
        the decision is the exclusive create below, and its outcome is
        observed before any state that depends on it is created. That ordering
        is the whole fix -- the predecessor unlinked the claim file *after*
        issuing the card, so two concurrent requests both minted one.

        A writer that dies between creating the marker and filling it leaves a
        code that can never be redeemed and never be re-served. That is the
        intended direction of failure: a code that may have been consumed is
        not a code to hand out again.
        """
        pending = self.pending(identifier)
        if pending is None:
            raise ClaimError("unknown_code", rule=_SINGLE_USE)
        record = {
            "account_ref": pending["account_ref"],
            "ain": "",
            "code_id": identifier,
            "consumed_at": consumed_at,
            "handle": pending["handle"],
            "kind": pending["kind"],
            "offer": {},
            "root_key": root_key,
            "state": CONSUMED,
        }
        if not _create_exclusive(self.consumed_path(identifier), record):
            raise ClaimError("code_already_consumed", rule=_SINGLE_USE)
        _unlink_stale(self.code_path(identifier))
        return record

    def record_offer(
        self, identifier: str, *, ain: str, offer: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Attach the reservation and its offer to a consumed claim."""
        record = self.consumed(identifier)
        if record is None:
            raise ClaimStoreError(
                f"consumed claim {identifier} vanished between consumption and offer",
                rule=_FAIL_CLOSED,
            )
        record = {**record, "ain": ain, "offer": dict(offer), "state": RESERVED}
        _replace(self.consumed_path(identifier), record)
        return record

    def set_state(self, identifier: str, state: str) -> dict[str, Any]:
        record = self.consumed(identifier)
        if record is None:
            raise ClaimStoreError(f"consumed claim {identifier} is absent", rule=_FAIL_CLOSED)
        record = {**record, "state": state}
        _replace(self.consumed_path(identifier), record)
        return record

    # -- AIN reservations --------------------------------------------------

    def reserve_ain(
        self, ain: str, *, identifier: str, reserved_at: str, expires_at: str
    ) -> bool:
        """Reserve one AIN for one pending enrollment, or lose the race."""
        return _create_exclusive(
            self.ain_path(ain),
            {
                "ain": ain,
                "code_id": identifier,
                "expires_at": expires_at,
                "reserved_at": reserved_at,
                "state": RESERVED,
            },
        )

    def claim_binding(self, ain: str, *, identifier: str, at: str) -> bool:
        """The RESERVED -> BOUND linearization point. Exactly one caller wins.

        Phase 2 is a plain bearer document, so anyone who can replay it can run
        the race, and every check in `phase_two` is a read: the reservation's
        state, the absence of a live binding, the three signatures. Without a
        write that makes those reads false, N concurrent copies of one valid
        request all pass and all mint a card, and the chain ends up carrying
        one `binding` block per winner -- which `verify_chain` then refuses at
        block 1, so `live_binding` fails closed on that AIN forever and the
        identity can never be enrolled, logged in with, or checked again.

        `ain_path` cannot be this point: phase 1 created it, so it exists
        before phase 2 begins and an exclusive create on it always loses. This
        marker is created by phase 2 alone.

        A failure *after* the marker is taken leaves the marker in place and
        the AIN dead. That is the intended direction of failure and it matches
        the posture of every other consumption primitive here: a code that may
        have been consumed is not a code to hand out again, and an AIN whose
        binding may have been written is not an AIN to offer again.
        """
        return _create_exclusive(
            self.binding_path(ain),
            {"ain": normalize_ain(ain), "claimed_at": at, "code_id": identifier},
        )

    def set_ain_state(self, ain: str, state: str) -> dict[str, Any]:
        record = self.ain_record(ain)
        if record is None:
            raise ClaimStoreError(f"{ain} is not reserved", rule=_FAIL_CLOSED)
        record = {**record, "state": state}
        _replace(self.ain_path(ain), record)
        return record

    def ain_taken(self, ain: str) -> bool:
        """True if this issuer has ever reserved, bound or retired this AIN.

        A retired AIN stays taken forever. Retirement rather than release is
        cheap at 2^60 and removes any question of a signed-but-unsubmitted
        binding statement arriving against an AIN since offered to someone
        else.
        """
        return self.ain_path(ain).exists()

    def release_account(self, reference: str) -> None:
        _unlink(self.account_path(reference))

    def bind_account(self, reference: str, ain: str) -> dict[str, Any]:
        record = self.account(reference)
        if record is None:
            raise ClaimStoreError(f"account {reference} is absent", rule=_FAIL_CLOSED)
        record = {**record, "ain": ain, "state": BOUND}
        _replace(self.account_path(reference), record)
        return record

    # -- sweeping ----------------------------------------------------------

    def accounts(self) -> Iterator[dict[str, Any]]:
        directory = self.root / "accounts"
        if not directory.is_dir():
            return
        for path in sorted(directory.glob("*.json")):
            record = _read(path)
            if record is not None:
                yield record

    def _sweepable_accounts(
        self, budget: int | None = None, first: str | None = None
    ) -> Iterator[dict[str, Any]]:
        """`accounts()`, but one damaged record does not end the walk.

        `accounts()` is fail-closed by design -- a record it cannot read is a
        refusal, and every *decision* path wants exactly that. Housekeeping is
        the one caller for which it is wrong, and this is R-03's class, found
        by the sweep rather than named in an order: one account record that is
        empty or not JSON made `sweep` raise, and `sweep` runs inside
        `phase_one`, so a single damaged file failed **every later
        enrolment at that issuer**, permanently, with an untyped store error.

        The rule B-1 fixed for the deny list is the rule here: an entry whose
        meaning cannot be determined is skipped and left alone. Nothing is
        deleted on the strength of being unreadable, and nothing propagates.
        """
        directory = self.root / "accounts"
        if not directory.is_dir():
            return
        if budget is None:
            names = sorted(path.name for path in directory.glob("*.json"))
        else:
            names = self._budgeted_names(directory, budget, first)
        for name in names:
            try:
                record = _read(directory / name)
            except ClaimStoreError:
                continue
            if record is not None:
                yield record

    def _budgeted_names(
        self, directory: Path, budget: int, first: str | None
    ) -> list[str]:
        """At most `budget` account names, plus the caller's own, without
        re-listing the directory.

        **Why the account store does not get Ruling 10(a)'s bucket layout, and
        this is a reasoned refusal rather than an omission.** The two
        expiry-keyed stores -- the nonce store and the deny list -- may live
        under `root/<expiry bucket>/<digest>.json` because a record's bucket is
        a function of the record's *own key*: a token has exactly one
        `expires_at`, and it is a signed member of the token. An account slot
        is not like that. Its path is `accounts/<account_ref>.json` and the
        exclusive create on that one path **is** the one-outstanding-enrolment
        guarantee. `expires_at` here is a function of *when* a slot was minted,
        not of *which* account it names, so under a bucketed layout two mints
        for one account at two instants would address two different files and
        both exclusive creates would win. The layout would trade a bounded
        sweep for a lost uniqueness guarantee, and that is not a trade this
        store may make.

        What is fixed instead is the measured defect: `sorted(glob("*.json"))`
        ran on **every** budgeted call and then discarded all but `budget`
        names, so the enumeration -- not the budget -- was what a caller paid,
        and it grew with the number of outstanding enrolments. A harvest is now
        taken once and drained across the calls that consume it.

        **The residual, stated rather than hidden.** This is amortized, not
        constant: one call in every `ceil(entries / budget)` pays for the
        harvest, where the two expiry-keyed stores pay `O(buckets + budget)`
        every time. An entry created after a harvest waits at most one full
        drain to be seen, which is the same bound the resume cursor gave.

        `first` is the caller's own account slot and is examined whatever the
        queue holds. The budget is a *housekeeping* bound: it may make another
        caller's cleanup arrive a request later, and it must never make the
        caller's own lapsed reservation invisible to the request waiting on it.
        A name that no longer exists reads as `None` and is skipped, so a
        harvested name that another caller has since swept costs one `stat`.
        """
        window: list[str] = []
        harvested = False
        while len(window) < budget:
            if not self._sweep_queue:
                if harvested:
                    break
                harvested = True
                self._sweep_queue.extend(
                    sorted(path.name for path in directory.glob("*.json"))
                )
                if not self._sweep_queue:
                    break
            window.append(self._sweep_queue.popleft())
        required = [] if first is None else [first]
        return required + [one for one in window if one not in required]

    def sweep(
        self,
        now: str,
        tolerance_seconds: int = SKEW_SECONDS,
        *,
        budget: int | None = None,
        account_ref: str | None = None,
    ) -> tuple[str, ...]:
        """Discard every expired enrollment and retire the AINs it reserved.

        An enrollment whose phase 2 never arrives leaves nothing in the public
        chain -- no genesis block was ever written -- so the only cleanup is
        issuer-side: the code is gone, the account slot is released so the
        holder can start again, and the AIN is retired.

        A record this cannot read or cannot date is skipped, never removed, and
        never allowed to end the pass: see `_sweepable_accounts`.

        **`budget` is refused, never repaired.** `None` means the operator's
        full walk and is a configured answer; anything else is a count of at
        least one, checked by the same `store.require_count` that guards
        `SweepPolicy`. It used to reach `max(budget, 1)`, so `0` and `-3` were
        silently corrected and `True` was accepted as a budget of one -- S-08's
        defect exactly, at the third of this package's three automatic sweeps,
        which A-10's sweep did not reach because that order was scoped to
        `store.py`. A string budget was worse than silent: it reached
        `max("64", 1)` and raised a bare `TypeError` out of `mint_code`, which
        is not an `AidaIdError` and so walked through every `except AidaIdError`
        a caller wrote -- breaking the one requirement stated as un-tradeable,
        that a sweep can never turn a write that would have succeeded into a
        failure.
        """
        if budget is not None:
            require_count(budget, "budget", minimum=1)
        retired: list[str] = []
        first = None if account_ref is None else self.account_path(account_ref).name
        for record in self._sweepable_accounts(budget, first):
            if record.get("state") != PENDING:
                continue
            try:
                age = duration_seconds(record.get("expires_at", now), now)
            except AidaIdError:
                continue
            if age <= tolerance_seconds:
                continue
            identifier = record.get("code_id")
            if not isinstance(identifier, str) or not identifier:
                continue
            _unlink_stale(self.code_path(identifier))
            consumed = self.consumed(identifier)
            if consumed is not None and consumed.get("state") != BOUND:
                self.set_state(identifier, EXPIRED)
                ain = consumed.get("ain") or ""
                if ain and self.ain_record(ain) is not None:
                    self.set_ain_state(ain, RETIRED)
                    retired.append(ain)
            reference = record.get("account_ref")
            if isinstance(reference, str) and reference:
                self.release_account(reference)
        return tuple(retired)


# --------------------------------------------------------------------------
# the issuer
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class MintedCode:
    """A freshly minted code, its store index and its expiry.

    `code` is held by the issuer only long enough to hand it to the channel
    for private delivery. It is never stored and never returned on a
    wallet-facing path.
    """

    code: str
    code_id: str
    expires_at: str
    account_ref: str


@dataclass(frozen=True)
class Enrollment:
    """What phase 2 produced: a card, its genesis block and the device block."""

    card: dict[str, Any]
    genesis: dict[str, Any]
    device_block: dict[str, Any]

    @property
    def ain(self) -> str:
        return self.card["payload"]["ain"]


class Issuer:
    """One issuer's enrollment endpoint: mint, phase 1, phase 2.

    The ordering is normative and is the reason this class exists rather than
    three loose functions: all verification, then atomic consumption, then AIN
    assignment and everything downstream. Verification before consumption so a
    wallet may retry; consumption before issuance so a race cannot yield two
    cards; and because consumption precedes issuance, issuance is idempotent
    keyed on `(code_id, root_key)`.
    """

    def __init__(
        self,
        *,
        issuer: str,
        issuer_key: SigningKey,
        store: ClaimStore | str | os.PathLike[str] | None = None,
        ledger: LedgerStore | str | os.PathLike[str] | None = None,
        channel: ChannelProof | None = None,
        clock: Callable[[], str] | None = None,
        code_ttl_seconds: int = CODE_TTL_SECONDS,
        offer_ttl_seconds: int | None = None,
        card_lifetime_days: int = card_mod.RECOMMENDED_LIFETIME_DAYS,
        report_path: str = "",
    ) -> None:
        if not isinstance(issuer_key, SigningKey):
            raise SignatureError(
                f"an issuer signs with an Ed25519 SigningKey, got"
                f" {type(issuer_key).__name__}",
                rule=_NO_DOWNGRADE,
            )
        self.issuer = card_mod.require_issuer(issuer)
        if card_mod.is_onion_issuer(self.issuer) and (
            issuer_key.public_key != card_mod.onion_public_key(self.issuer)
        ):
            raise SignatureError(
                "an onion issuer's signing key MUST be the key its address encodes",
                rule="a Tor v3 address is self-certifying",
            )
        self.issuer_key = issuer_key
        self.store = store if isinstance(store, ClaimStore) else ClaimStore(store)
        self.ledger = ledger if isinstance(ledger, LedgerStore) else LedgerStore(ledger)
        self.channel = channel
        self._clock = clock or now_ts
        # Both enrollment clocks have ceilings, and the second one used to
        # *clamp*. `_offer_expiry`'s own docstring reasons that an offer "can
        # never exceed 600 s from now because the code was minted earlier" --
        # which was true only if `code_ttl_seconds` is bounded, and it was not:
        # 10**9 was accepted and produced an enrollment code good for thirty
        # years. The offer knob was bounded by `min(...)`, a silent repair of a
        # configured value, which is the handling this project has ruled
        # against twice (`SweepPolicy`, `stale_after`). Refused now, at the
        # constructor, so the invariant the expiry helper reasons from is one
        # the object actually has.
        require_bounded(
            code_ttl_seconds,
            "code_ttl_seconds",
            CODE_TTL_SECONDS,
            why=(
                "an enrollment code is a bearer secret delivered over a channel"
                " the issuer does not control; widened, it never expires and"
                " `_offer_expiry` inherits the same unbounded deadline"
            ),
        )
        if offer_ttl_seconds is not None:
            require_bounded(
                offer_ttl_seconds,
                "offer_ttl_seconds",
                MAX_OFFER_TTL_SECONDS,
                why=(
                    "it is how long a reserved AIN is held against a wallet"
                    " that may never return; it was clamped rather than"
                    " refused, and a silently repaired configuration value is"
                    " a deployment running a rule nobody chose"
                ),
            )
        self.code_ttl_seconds = code_ttl_seconds
        self.offer_ttl_seconds = offer_ttl_seconds
        self.card_lifetime_days = card_lifetime_days
        self.report_path = report_path

    def __repr__(self) -> str:
        return f"Issuer({self.issuer!r})"

    @property
    def issuer_key_id(self) -> str:
        return self.issuer_key.fingerprint

    @property
    def key_set(self) -> KeySet:
        """This issuer's own key set, for verifying its own chains."""
        return KeySet(
            [
                IssuerKey(
                    key_id=self.issuer_key_id,
                    public_key=self.issuer_key.public_key,
                )
            ]
        )

    def now(self) -> str:
        return require_canonical_ts(self._clock(), "now")

    # -- liveness ----------------------------------------------------------

    def live_binding(self, ain: str) -> dict[str, Any] | None:
        """The live binding for `ain`, taken from the signed chain.

        Evaluated against the hash-chained ledger and not against a mutable
        side file: deleting the predecessor's registry let a second claim bind
        the same AIN to a different root key, with no rotation event and no
        revocation, because the strongest rule in the design was enforced by a
        deletable JSON file. A chain that exists and does not verify is fatal
        and refuses issuance -- never "no binding found".
        """
        path = self.ledger.chain_path(ain)
        if not path.exists():
            return None
        try:
            blocks = self.ledger.read(ain)
            if not blocks:
                raise ClaimStoreError(
                    f"{path} exists and holds no blocks", rule=_FAIL_CLOSED
                )
            verdict = verify_ledger_chain(
                blocks, key_set=self.key_set, subject=normalize_ain(ain)
            )
        except ClaimStoreError:
            raise
        except AidaIdError as exc:
            raise ClaimStoreError(
                f"the chain for {ain} does not verify: {exc}", rule=_FAIL_CLOSED
            ) from exc
        if verdict.root_key is None:
            return None
        return {"generation": verdict.generation, "root_key": verdict.root_key}

    # -- minting -----------------------------------------------------------

    @staticmethod
    def wire_error(exc: AidaIdError) -> str:
        """The one string an enrollment endpoint returns, whatever failed.

        A server has exactly one call to make here, mirroring
        `LoginResult.wire_error`. Everything else about the failure -- the
        reason, the rule, the store detail -- belongs in the issuer's own log,
        where telling refusals apart is the point rather than an oracle.
        """
        return UNIFORM_REFUSAL

    def mint_code(self, assertion: ChannelAssertion) -> MintedCode:
        """Mint one claim code for one channel account and deliver it privately.

        Refused when the account already carries a live binding -- channels are
        structurally incapable of rebinding, so the answer there is recovery,
        not a second code -- and refused when an enrollment is already
        outstanding for the account.

        Every refusal leaves by one of two doors: a `ClaimError`, whose whole
        rendering is `UNIFORM_REFUSAL`, or a redacted `ClaimStoreError`, which
        is a server fault. An `EncodingError` or a `PolicyError` carrying a
        detailed message is neither, and letting one out of an enrollment
        endpoint hands back exactly the distinction the uniform refusal exists
        to withhold.
        """
        try:
            return self._mint_code(assertion)
        except ClaimError:
            raise
        except ClaimStoreError as exc:
            raise ClaimStoreError.redacted(exc) from exc
        except AidaIdError as exc:
            raise ClaimError(type(exc).__name__, rule=_ONE_OUTSTANDING) from exc

    def _mint_code(self, assertion: ChannelAssertion) -> MintedCode:
        if not isinstance(assertion, ChannelAssertion):
            raise PolicyError(
                f"a channel assertion is required, got {type(assertion).__name__}",
                rule="CP-2: the assertion is evidence of current control",
            )
        minted_at = self.now()
        expires_at = _plus(minted_at, self.code_ttl_seconds)
        reference = self.store.reference_for(assertion)
        self._refuse_if_slot_taken(reference, minted_at)
        code = generate_code()
        self.store.mint(
            assertion, code=code, minted_at=minted_at, expires_at=expires_at
        )
        if self.channel is not None:
            self.channel.bind_reference(assertion, reference)
            self.channel.deliver_code(assertion, code)
        return MintedCode(
            code=code,
            code_id=code_id(code),
            expires_at=expires_at,
            account_ref=reference,
        )

    def _refuse_if_slot_taken(self, reference: str, now: str) -> None:
        record = self.store.account(reference)
        if record is None:
            return
        if record.get("state") == BOUND:
            ain = record.get("ain") or ""
            if not ain or self.live_binding(ain) is None:
                raise ClaimStoreError(
                    f"account {reference} is bound to {ain!r} with no live binding"
                    " on the chain",
                    rule=_FROM_CHAIN,
                )
            raise ClaimError("live_binding", rule=_NO_REBIND)
        if duration_seconds(record.get("expires_at", now), now) <= SKEW_SECONDS:
            raise ClaimError("outstanding_reservation", rule=_ONE_OUTSTANDING)
        self.store.sweep(now, budget=SWEEP_BUDGET, account_ref=reference)
        if self.store.account(reference) is not None:
            raise ClaimError("outstanding_reservation", rule=_ONE_OUTSTANDING)

    # -- phase 1 -----------------------------------------------------------

    def phase_one(self, message: Mapping[str, Any]) -> dict[str, Any]:
        """Verify the claim, consume the code, reserve an AIN, offer a binding.

        Returns the phase-1 response document. No card and no ledger block
        exist yet, and none will until the holder's binding signature arrives
        and verifies. The refusal surface is the uniform one; see `mint_code`.
        """
        try:
            return self._phase_one(message)
        except ClaimError:
            raise
        except ClaimStoreError as exc:
            raise ClaimStoreError.redacted(exc) from exc
        except AidaIdError as exc:
            raise ClaimError(type(exc).__name__, rule=_VERIFY_FIRST) from exc

    def _phase_one(self, message: Mapping[str, Any]) -> dict[str, Any]:
        statement, signature = _parse_claim_message(message)
        now = self.now()

        if statement["issuer"] != self.issuer:
            raise ClaimError("issuer_mismatch", rule="the issuer verifies it is named")
        if abs(duration_seconds(now, statement["requested_at"])) > SKEW_SECONDS:
            raise ClaimError("requested_at_skew", rule="clock skew tolerance +/-5 min")
        card_mod.require_ed25519(statement["root_key"], "root_key")
        if not verify_claim(statement, signature):
            raise ClaimError("claim_signature", rule=_VERIFY_FIRST)

        identifier = code_id(statement["claim_code"])
        root_key = statement["root_key"]

        consumed = self.store.consumed(identifier)
        if consumed is not None:
            return self._replay(consumed, root_key, now)

        pending = self.store.pending(identifier)
        if pending is None:
            raise ClaimError("unknown_code", rule=_SINGLE_USE)
        if duration_seconds(pending["expires_at"], now) > SKEW_SECONDS:
            self._discard_expired(pending, now)
            raise ClaimError("code_expired", rule="claim codes expire after 600 s")

        self.store.consume(identifier, root_key, now)

        ain = generate_ain(is_taken=self._ain_taken)
        expires_at = self._offer_expiry(pending["expires_at"], now)
        if not self.store.reserve_ain(
            ain, identifier=identifier, reserved_at=now, expires_at=expires_at
        ):
            raise ClaimStoreError(f"{ain} was reserved concurrently", rule=_RETIRE)
        offer = self._offer(
            ain=ain,
            root_key=root_key,
            bound_at=now,
            expires_at=expires_at,
            identifier=identifier,
        )
        self.store.record_offer(identifier, ain=ain, offer=offer.to_document())
        return offer.to_document()

    def _replay(
        self, consumed: Mapping[str, Any], root_key: str, now: str
    ) -> dict[str, Any]:
        """Serve, refuse or fail a repeat of an already-consumed code.

        A repeat with the same `code_id` and the same `root_key` returns the
        same pending enrollment and is not a replay -- it is what makes
        consuming before issuing safe. A repeat with a different `root_key`
        takes the uniform refusal: serving the stored offer would disclose the
        first holder's root key and AIN to a second caller.
        """
        state = consumed.get("state")
        if state == EXPIRED:
            raise ClaimError("code_expired", rule="claim codes expire after 600 s")
        if consumed.get("root_key") != root_key:
            raise ClaimError("code_bound_to_another_key", rule=_IDEMPOTENT)
        offer = consumed.get("offer") or {}
        if state == CONSUMED or not offer:
            raise ClaimError("enrollment_in_flight", rule=_SINGLE_USE)
        if state != RESERVED:
            raise ClaimError("enrollment_closed", rule=_SINGLE_USE)
        parsed = BindingOffer.from_document(offer)
        if duration_seconds(parsed.expires_at, now) > SKEW_SECONDS:
            raise ClaimError("offer_expired", rule=_RETIRE)
        return parsed.to_document()

    def _discard_expired(self, pending: Mapping[str, Any], now: str) -> None:
        """Consume and clean up a code that ran out of time."""
        identifier = pending["code_id"]
        self.store.consume(identifier, "", now)
        self.store.set_state(identifier, EXPIRED)
        self.store.release_account(pending["account_ref"])

    def _offer_expiry(self, code_expiry: str, now: str) -> str:
        """When the reservation lapses and its AIN is retired.

        By default the offer inherits the code's own deadline, which can never
        exceed 600 s from now because the code was minted earlier and
        `code_ttl_seconds` is bounded at the constructor. An issuer that would
        rather give every wallet the full window sets `offer_ttl_seconds`,
        which is bounded there too; the ceiling holds either way.

        It used to hold by `min(...)` here, on an unbounded constructor
        argument -- a clamp, and a clamp is a configured value silently
        replaced by a different one. Both numbers are refused at the boundary
        now, so this function does arithmetic on values that are already in
        range rather than repairing them.
        """
        if self.offer_ttl_seconds is None:
            return code_expiry
        return _plus(now, self.offer_ttl_seconds)

    def _offer(
        self, *, ain: str, root_key: str, bound_at: str, expires_at: str, identifier: str
    ) -> BindingOffer:
        signed = offer_statement(
            ain=ain,
            issuer=self.issuer,
            root_key=root_key,
            generation=card_mod.MIN_GENERATION,
            bound_at=bound_at,
            expires_at=expires_at,
            code_id=identifier,
        )
        return BindingOffer(
            statement={name: signed[name] for name in BINDING_MEMBERS},
            issuer_key_id=self.issuer_key_id,
            code_id=identifier,
            expires_at=expires_at,
            offer_sig=sign_offer(self.issuer_key, signed),
        )

    def _ain_taken(self, candidate: str) -> bool:
        return self.store.ain_taken(candidate) or self.ledger.chain_path(candidate).exists()

    # -- phase 2 -----------------------------------------------------------

    def phase_two(self, request: Mapping[str, Any]) -> Enrollment:
        """Verify the binding signature, take the marker, then open the chain.

        Nothing here mutates state before every signature has verified, so a
        phase 2 that fails on a signature does not consume the offer and the
        wallet may retry until the offer expires. The order after that is
        normative and is the fix for F-01: the RESERVED -> BOUND marker is
        taken before anything durable is written, the card is minted before
        the chain is opened, and only then do the two blocks land.
        """
        try:
            return self._phase_two(request)
        except ClaimError:
            raise
        except ClaimStoreError as exc:
            raise ClaimStoreError.redacted(exc) from exc
        except AidaIdError as exc:
            raise ClaimError(type(exc).__name__, rule=_GENESIS_LAST) from exc

    def _phase_two(self, request: Mapping[str, Any]) -> Enrollment:
        statement, binding_sig, device, kind = _parse_binding_request(request)
        now = self.now()
        ain = statement["ain"]

        reservation = self.store.ain_record(ain)
        if reservation is None or reservation.get("state") != RESERVED:
            raise ClaimError("no_reservation", rule=_RETIRE)
        identifier = reservation["code_id"]
        consumed = self.store.consumed(identifier)
        if consumed is None or consumed.get("state") != RESERVED:
            raise ClaimError("no_reservation", rule=_RETIRE)
        offer = BindingOffer.from_document(consumed["offer"])
        if duration_seconds(offer.expires_at, now) > SKEW_SECONDS:
            raise ClaimError("offer_expired", rule=_RETIRE)
        if canonicalize(statement) != canonicalize(offer.statement):
            raise ClaimError("statement_not_offered", rule=_GENESIS_LAST)
        if self.live_binding(ain) is not None:
            raise ClaimError("live_binding", rule=_NO_REBIND)

        if not card_mod.verify_binding(statement, binding_sig):
            raise ClaimError("binding_signature", rule=_GENESIS_LAST)
        attestation = card_mod.attestation_of(
            device, ain=ain, issuer=statement["issuer"]
        )
        if attestation["id"] != keys.fingerprint(attestation["sign_key"]):
            raise ClaimError("device_id_not_fingerprint", rule=_GENESIS_LAST)
        if not card_mod.verify_device_attestation(
            attestation, device["root_sig"], statement["root_key"]
        ):
            raise ClaimError("device_signature", rule=_GENESIS_LAST)

        if not self.store.claim_binding(ain, identifier=identifier, at=now):
            raise ClaimError("enrollment_in_flight", rule=_SINGLE_USE)

        # The card consumes nothing the blocks produce, so it is minted first.
        # With the appends ahead of it, a mint failure -- an out-of-range
        # `card_lifetime_days`, say -- left a live binding on the chain with
        # the reservation still RESERVED, and that AIN could never be enrolled
        # again by any path.
        card = card_mod.mint(
            issuer_key=self.issuer_key,
            issuer=self.issuer,
            ain=ain,
            root_key=statement["root_key"],
            bound_at=statement["bound_at"],
            binding_sig=binding_sig,
            generation=statement["generation"],
            kind=kind,
            stage="verified",
            devices=[card_mod.device_entry(attestation, device["root_sig"])],
            channels=[{"kind": consumed["kind"], "handle": consumed["handle"]}],
            issued_at=now,
            lifetime_days=self.card_lifetime_days,
        )
        genesis = self.ledger.append(
            ain,
            "binding",
            {
                "issuer": statement["issuer"],
                "root_key": statement["root_key"],
                "generation": statement["generation"],
                "bound_at": statement["bound_at"],
                "binding_sig": binding_sig,
            },
            key=self.issuer_key,
            ts=now,
        )
        device_block = self.ledger.append(
            ain,
            "device_added",
            {
                "issuer": statement["issuer"],
                "device_id": attestation["id"],
                "sign_key": attestation["sign_key"],
                "dh_key": attestation["dh_key"],
                "added_at": attestation["added_at"],
                "root_sig": device["root_sig"],
            },
            key=self.issuer_key,
            ts=now,
        )
        self.store.set_state(identifier, BOUND)
        self.store.set_ain_state(ain, BOUND)
        self.store.bind_account(consumed["account_ref"], ain)
        self._confirm(consumed, ain, now, statement["root_key"])
        return Enrollment(card=card, genesis=genesis, device_block=device_block)

    def _confirm(
        self, consumed: Mapping[str, Any], ain: str, now: str, root_key: str
    ) -> None:
        """Tell the channel account its account was used, out of band.

        A *detection* control and nothing more: it is defeated by an adversary
        who has compromised the account and suppresses the message. It carries
        no secret and never the claim code.
        """
        if self.channel is None:
            return
        self.channel.confirm_enrollment(
            consumed["account_ref"],
            {
                "ain": ain,
                "issuer": self.issuer,
                "issued_at": now,
                "root_key_fingerprint": keys.fingerprint(root_key),
                "report_path": self.report_path,
            },
        )

    # -- anchors: how a card earns `real` (charter v1.7) ------------------

    def chain_verdict(self, ain: str):
        """The verified chain for `ain`; a missing or broken chain is a refusal."""
        subject = normalize_ain(ain)
        blocks = self.ledger.read(subject)
        if not blocks:
            raise ClaimStoreError(f"no chain for {subject}", rule=_FAIL_CLOSED)
        return verify_ledger_chain(blocks, key_set=self.key_set, subject=subject)

    def _append_checked(self, ain: str, event: str, detail: Mapping[str, Any], now: str):
        """Append one block only after the whole chain *with it* verifies.

        `LedgerStore.append` checks a block's own row; the score an anchor
        block records is a chain rule, so the candidate is sealed, run through
        `verify_chain` on top of the current chain, and only then appended --
        a writer that cannot produce what its own reader refuses. A concurrent
        append in between makes `append_block` refuse rather than fork.
        """
        from .ledger import ZERO_HASH, make_block, seal_block

        subject = normalize_ain(ain)
        blocks = self.ledger.read(subject)
        body = make_block(
            index=len(blocks),
            subject=subject,
            issuer_key_id=self.issuer_key_id,
            event=event,
            detail=detail,
            ts=now,
            prev_hash=blocks[-1]["hash"] if blocks else ZERO_HASH,
        )
        block = seal_block(body, self.issuer_key)
        verify_ledger_chain(blocks + [block], key_set=self.key_set, subject=subject)
        return self.ledger.append_block(block)

    def add_anchor(
        self,
        ain: str,
        anchor: Mapping[str, Any],
        *,
        anchor_keys: Any = None,
    ) -> dict[str, Any]:
        """Verify one anchor against this subject's live root key and record it.

        The `anchor_added` block carries the score and stage the chain has
        after it, which `verify_chain` recomputes. A vouch must already have
        been through `anchors.accept_vouch`; this checks its signature, not the
        voucher's standing, because the voucher's card is not on this chain.
        """
        from . import anchors as anchors_mod

        now = self.now()
        verdict = self.chain_verdict(ain)
        subject = normalize_ain(ain)

        def resolve(attester: str):
            found = anchor_keys(attester) if anchor_keys is not None else None
            if found is None and attester == self.issuer:
                found = card_mod.IssuerKeySet(
                    issuer=self.issuer,
                    keys=(card_mod.IssuerKey.from_public_key(self.issuer_key.public_key),),
                    resolved_at=now,
                )
            return found

        checked = anchors_mod.verify_anchor(
            anchor,
            ain=subject,
            issuer=self.issuer,
            root_key=verdict.root_key,
            resolver=resolve,
        )
        after = anchors_mod.score(
            [*verdict.anchors, checked],
            at=now,
            ain=subject,
            root_key=verdict.root_key,
            revoked=verdict.anchor_revocations,
        )
        detail = anchors_mod.added_detail(
            checked, issuer=self.issuer, root_key=verdict.root_key, after=after
        )
        return self._append_checked(subject, "anchor_added", detail, now)

    def revoke_anchor(
        self,
        ain: str,
        *,
        kind: str,
        attester: str,
        evidence: str,
        reason: str,
    ) -> dict[str, Any]:
        """Stop one active anchor counting. Its `stage` says whether REAL was lost."""
        from . import anchors as anchors_mod

        now = self.now()
        verdict = self.chain_verdict(ain)
        key = (kind, attester, evidence)
        active = {anchors_mod.natural_key(a): a for a in verdict.anchors}
        if key not in active:
            raise PolicyError(
                f"{key} is not an active anchor of {verdict.subject}",
                rule="a revocation names something the chain added",
            )
        remaining = [a for k, a in active.items() if k != key]
        after = anchors_mod.score(
            remaining,
            at=now,
            ain=verdict.subject,
            root_key=verdict.root_key,
            revoked={**verdict.anchor_revocations, key: now},
        )
        detail = anchors_mod.revoked_detail(
            active[key], reason=reason, revoked_at=now, after=after
        )
        return self._append_checked(verdict.subject, "anchor_revoked", detail, now)

    def expire_anchors(self, ain: str) -> list[dict[str, Any]]:
        """Record every active anchor whose `expires_at` has passed.

        Expiry already stops an anchor counting at every verifier without any
        block; this writes the drop into the chain so a reader sees *when* a
        card fell back to LOCAL and why.
        """
        now = self.now()
        blocks = []
        for anchor in self.chain_verdict(ain).anchors:
            if anchor["expires_at"] and duration_seconds(anchor["expires_at"], now) >= 0:
                blocks.append(
                    self.revoke_anchor(
                        ain,
                        kind=anchor["kind"],
                        attester=anchor["attester"],
                        evidence=anchor["evidence"],
                        reason="expired",
                    )
                )
        return blocks

    def revoke_for_abuse(self, ain: str, trust_store: Any) -> tuple[list, list]:
        """Revoke every anchor of a holder found abusive, and charge the vouchers.

        Returns `(anchor_revoked blocks, voucher trust events)`. Each voucher's
        row at `trust_store` takes `anchors.VOUCH_ABUSE_DELTA` and the event is
        also appended to the voucher's own chain as a `trust_event`, so who
        vouched for an abuser is answerable from the ledger, on both sides.
        """
        from . import anchors as anchors_mod

        verdict = self.chain_verdict(ain)
        vouches = [a for a in verdict.anchors if a["kind"] == "vouch"]
        blocks = [
            self.revoke_anchor(
                ain,
                kind=a["kind"],
                attester=a["attester"],
                evidence=a["evidence"],
                reason="abuse",
            )
            for a in verdict.anchors
        ]
        events = anchors_mod.penalize_vouchers(
            trust_store, issuer=self.issuer, anchors=vouches, at=self.now()
        )
        for event in events:
            if self.ledger.read(event.ain):
                self._append_checked(event.ain, "trust_event", event.detail(), event.at)
        return blocks, events

    # -- housekeeping ------------------------------------------------------

    def sweep(self) -> tuple[str, ...]:
        """Retire the AINs of enrollments whose phase 2 never arrived."""
        return self.store.sweep(self.now())


def _parse_claim_message(
    message: Mapping[str, Any],
) -> tuple[dict[str, Any], str]:
    """Split a phase-1 request into its signed object and its signature."""
    if not isinstance(message, Mapping):
        raise EncodingError(
            f"a claim message is a JSON object, got {type(message).__name__}",
            rule="the phase-1 request document",
        )
    if message.get("claim") != CLAIM_VERSION:
        raise PolicyError(
            f"claim is {message.get('claim')!r}, not {CLAIM_VERSION!r}",
            rule="the phase-1 request document",
        )
    card_mod.require_alg(message.get("alg"))
    payload = message.get("payload")
    check_members(TAG_CLAIM, payload)
    statement = {
        "claim_code": require_canonical_code(payload["claim_code"]),
        "issuer": card_mod.require_issuer(payload["issuer"]),
        "root_key": card_mod.require_ed25519(payload["root_key"], "root_key"),
        "requested_at": require_canonical_ts(payload["requested_at"], "requested_at"),
    }
    signature = card_mod.require_signature(message.get("signature"), "signature")
    return statement, signature


def _parse_binding_request(
    request: Mapping[str, Any],
) -> tuple[dict[str, Any], str, dict[str, Any], str]:
    """Split a phase-2 request into statement, signature, device and kind."""
    if not isinstance(request, Mapping):
        raise EncodingError(
            f"a binding request is a JSON object, got {type(request).__name__}",
            rule="the phase-2 request document",
        )
    if request.get("binding") != BINDING_VERSION:
        raise PolicyError(
            f"binding is {request.get('binding')!r}, not {BINDING_VERSION!r}",
            rule="the phase-2 request document",
        )
    card_mod.require_alg(request.get("alg"))
    statement = request.get("statement")
    check_members(TAG_BINDING, statement)
    statement = {
        "ain": card_mod.require_ain(statement["ain"]),
        "issuer": card_mod.require_issuer(statement["issuer"]),
        "root_key": card_mod.require_ed25519(statement["root_key"], "root_key"),
        "generation": card_mod.require_generation(statement["generation"]),
        "bound_at": require_canonical_ts(statement["bound_at"], "bound_at"),
    }
    binding_sig = card_mod.require_signature(request.get("binding_sig"), "binding_sig")
    device = request.get("device")
    if not isinstance(device, Mapping):
        raise EncodingError(
            "a phase-2 request carries the first device attestation",
            rule="the phase-2 request document",
        )
    expected = ("id", "sign_key", "dh_key", "added_at", "root_sig")
    if frozenset(device) != frozenset(expected):
        raise EncodingError(
            f"a phase-2 device is exactly {list(expected)}",
            rule="the phase-2 request document",
        )
    entry = {
        "id": card_mod.require_fingerprint(device["id"], "id"),
        "sign_key": card_mod.require_ed25519(device["sign_key"], "sign_key"),
        "dh_key": card_mod.require_x25519(device["dh_key"], "dh_key"),
        "added_at": require_canonical_ts(device["added_at"], "added_at"),
        "root_sig": card_mod.require_signature(device["root_sig"], "root_sig"),
    }
    kind = card_mod.require_kind(request.get("kind", "human"))
    return statement, binding_sig, entry, kind


def _plus(instant: str, seconds: int) -> str:
    return format_ts(parse_ts(instant) + timedelta(seconds=seconds))


__all__ = [
    "CLAIM_VERSION",
    "BINDING_OFFER_VERSION",
    "BINDING_VERSION",
    "CODE_PREFIX",
    "CODE_VERSION_TOKEN",
    "CODE_BODY_LENGTH",
    "CODE_KEY_FORM_LENGTH",
    "CODE_LENGTH",
    "CODE_ENTROPY_BITS",
    "MIN_CODE_ENTROPY_BITS",
    "CODE_TTL_SECONDS",
    "MAX_CODE_INPUT_LENGTH",
    "MAX_OFFER_TTL_SECONDS",
    "ACCOUNT_SECRET_ENV_VAR",
    "UNIFORM_REFUSAL",
    "PENDING",
    "CONSUMED",
    "RESERVED",
    "BOUND",
    "RETIRED",
    "EXPIRED",
    "BINDING_MEMBERS",
    "ClaimError",
    "ClaimStoreError",
    "code_check_char",
    "code_from_body",
    "generate_code",
    "normalize_code",
    "code_key_form",
    "validate_code",
    "require_canonical_code",
    "code_id",
    "ChannelAssertion",
    "ChannelProof",
    "InMemoryChannel",
    "account_ref",
    "claim_statement",
    "sign_claim",
    "verify_claim",
    "claim_message",
    "offer_statement",
    "sign_offer",
    "verify_offer",
    "BindingOffer",
    "accept_offer",
    "ClaimStore",
    "MintedCode",
    "Enrollment",
    "Issuer",
]
