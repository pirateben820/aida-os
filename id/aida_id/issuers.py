"""
Issuer identity, discovery and key rollover for AIDA-ID v1.

An issuer *is* an Ed25519 signing key. The card's `issuer` member is a locator
for that key and nothing more, in one of exactly two grammars: an https origin
with no path, or a 56-character Tor v3 onion address. The predecessor system
put the literal constant `"aida-os/local"` in that position on every card it
ever produced, so a relying party could not answer "who signed this and where
do I get the key to check it". This module answers it.

The two forms differ in where the answer comes from and the difference is the
point. An https issuer publishes `/.well-known/aida-id`, a document that is
*not signed* and confers no authority: it transports key material whose
authenticity comes from TLS on the first fetch and from the key-history chain
thereafter. An onion issuer publishes nothing, because the address is a
deterministic encoding of the key -- `base32(PUBKEY || CHECKSUM || VERSION)` --
so "does this name belong to this key" is arithmetic anyone can perform
offline, forever, with no registrar and no round trip.

Everything here fails closed. A malformed well-known document makes the issuer
*unresolvable* rather than partially usable, because partial acceptance is how
an attacker with write access to one entry of a document root promotes that
entry. A fetch failure is never answered from a stale cache. A key the verifier
cannot reach from its pin by an unbroken chain of `issuer_key_added` blocks is
an alarm, not a routine re-pin.

Ownership of an onion locator is proved by a *signature*, never by a fetch. The
audited proof served a nonce at `http://<addr>.onion/.aida/proof`, which
establishes write access to a document root -- something a hosting provider
also has -- while the key the address encodes was sitting there unused. The
charter registers `aida-id.v1.onion_proof` for the real thing.

Discovery is pluggable: `IssuerDirectory` takes a fetcher, so a test never
touches the network and a deployment chooses its own transport.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from contextlib import nullcontext
from functools import partial
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import card as card_mod
from . import keys as keys_mod
from . import store as store_mod
from .card import (
    HTTPS_SCHEME,
    IssuerKey,
    IssuerKeySet,
    ONION_SUFFIX,
    is_onion_issuer,
    normalize_issuer,
    onion_key_set,
    onion_public_key,
    require_issuer,
)
from .errors import AidaIdError, EncodingError, ExpiryError, PolicyError, SignatureError
from .jcs import canonicalize
from .keys import SigningKey
from .ledger import KeychainVerdict, verify_keychain
from .ledger import IssuerKey as ChainKey
from .ledger import KeySet as ChainKeySet
from .login import (
    CHALLENGE_TTL_SECONDS,
    NONCE_BITS,
    MemoryNonceStore,
    NonceRecord,
    require_purpose,
)
from .store import StoreLayout, require_member, store_root, store_slug
from .tags import TAG_ONION_PROOF, Signer, check_members, check_signer

ONION_PROOF_SIGNER = Signer.ONION_ADDRESS_KEY
"""The only role this tag has: a v3 onion address *is* an Ed25519 public key,
so the proof is signed by the address itself and by nothing else (D-2/N5)."""
from .timefmt import (
    SKEW_SECONDS,
    check_fresh,
    now_ts,
    require_bounded,
    require_canonical_ts,
)

SPEC_VERSION = "aida-id/v1"

WELL_KNOWN_PATH = "/.well-known/aida-id"
MAX_DOCUMENT_BYTES = 65_536
KEY_SET_MAX_AGE_SECONDS = card_mod.KEY_SET_MAX_AGE_SECONDS

DOCUMENT_MEMBERS: tuple[str, ...] = ("aida_id", "issuer", "keys")
DOCUMENT_OPTIONAL: tuple[str, ...] = ("key_chain_tip", "checkpoints")
KEY_ENTRY_MEMBERS: tuple[str, ...] = (
    "alg",
    "key_id",
    "not_after",
    "not_before",
    "public_key",
    "status",
)

ONION_CHECKSUM_LABEL = b".onion checksum"
ONION_VERSION = 3
ONION_BODY_LENGTH = 56
ONION_ADDRESS_LENGTH = ONION_BODY_LENGTH + len(ONION_SUFFIX)

NONCE_TTL_SECONDS = CHALLENGE_TTL_SECONDS
PURPOSE_ONION_PROOF = "onion_proof"

KEYCHAIN_ADD = "issuer_key_added"

_UNRESOLVABLE = "a malformed well-known document makes its issuer unresolvable"
_FAIL_CLOSED = "fetch failure is fail-closed, never a stale-cache fallback"
_KEY_ID_DERIVED = "a key_id is the fingerprint of its own public key"
_ONION_IS_KEY = "a Tor v3 address is a deterministic encoding of its own key"
_PIN_REACHABLE = (
    "a verifier MUST refuse any issuer key it cannot reach from its pin by an"
    " unbroken chain of issuer_key_added blocks"
)
_SIGNATURE_PROOF = "onion ownership is proved by a signature, never by a fetch"
_SINGLE_USE = "a challenge nonce is single-use and burned atomically"
_PURPOSE = "a nonce record carries the purpose it was minted for"


class UnresolvableIssuer(PolicyError):
    """The issuer's key set could not be established, so its cards are rejected."""


class PinAlarm(PolicyError):
    """A key was presented that the pin cannot reach. Never a silent re-pin."""


# --------------------------------------------------------------------------
# locators
# --------------------------------------------------------------------------


def well_known_url(issuer: str) -> str:
    """The discovery URL of an https issuer, under RFC 8615."""
    locator = require_issuer(issuer)
    if is_onion_issuer(locator):
        raise PolicyError(
            f"{locator} publishes no well-known document; the address is the key",
            rule=_ONION_IS_KEY,
        )
    return locator + WELL_KNOWN_PATH


def same_origin(url: str, issuer: str) -> bool:
    """True if `url` lies under the issuer's own origin.

    A redirect that leaves the origin is refused rather than followed: the
    document's only pre-pin authority is the TLS connection to the origin the
    locator names, and a cross-origin hop discards it.
    """
    locator = require_issuer(issuer)
    if not isinstance(url, str) or not url:
        return False
    return url == locator or url.startswith(locator + "/")


def onion_address(public_key: str) -> str:
    """Build the Tor v3 locator that encodes `public_key`.

    `base32(PUBKEY || CHECKSUM || VERSION) || ".onion"`, where `CHECKSUM` is
    the first two bytes of `SHA3-256(".onion checksum" || PUBKEY || VERSION)`.
    Thirty-five bytes encode to exactly 56 unpadded base32 characters.
    """
    raw = keys_mod.parse_ed25519(public_key)
    checksum = hashlib.sha3_256(
        ONION_CHECKSUM_LABEL + raw + bytes([ONION_VERSION])
    ).digest()[:2]
    body = base64.b32encode(raw + checksum + bytes([ONION_VERSION])).decode("ascii")
    return body.lower() + ONION_SUFFIX


def validate_onion_address(value: object) -> str:
    """Return `value` if it is a well-formed v3 onion locator, else raise.

    Length, alphabet, checksum, version byte and the embedded point are all
    checked. "Ends in `d`" is necessary and not sufficient: an address can end
    in `d` and still carry a wrong version byte.
    """
    locator = require_issuer(value, "issuer")
    if not is_onion_issuer(locator):
        raise EncodingError(
            f"{locator!r} is not an onion locator", rule=_ONION_IS_KEY
        )
    onion_public_key(locator)
    return locator


def onion_issuer_key(issuer: str) -> IssuerKey:
    """The single-key set entry an onion locator carries in its own name."""
    return IssuerKey.from_public_key(onion_public_key(issuer))


# --------------------------------------------------------------------------
# the well-known document
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WellKnownDocument:
    """A parsed, fully validated `/.well-known/aida-id` document.

    The document is a transport for key material and is not itself a signed
    artifact, so it confers no authority of its own. Its authenticity is TLS
    on the first fetch and the key-history chain of `key_chain_tip` after that.
    """

    issuer: str
    keys: tuple[IssuerKey, ...]
    aida_id: str = SPEC_VERSION
    key_chain_tip: str = ""
    checkpoints: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict)

    def key_set(self, *, resolved_at: str | None = None) -> IssuerKeySet:
        """The issuer key set this document attests, as of `resolved_at`."""
        return IssuerKeySet(
            issuer=self.issuer, keys=self.keys, resolved_at=resolved_at
        )

    def select(self, key_id: str) -> IssuerKey | None:
        """The entry whose fingerprint is `key_id`, or None."""
        for key in self.keys:
            if key.key_id == key_id:
                return key
        return None

    @property
    def active(self) -> tuple[IssuerKey, ...]:
        """Entries a card may currently be signed by."""
        return tuple(key for key in self.keys if key.status == "active")


def _parse_json_object(raw: bytes | str, issuer: str) -> dict[str, Any]:
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UnresolvableIssuer(
                f"{issuer}: the well-known document is not valid UTF-8: {exc}",
                rule=_UNRESOLVABLE,
            ) from None
    else:
        text = raw

    def _no_duplicates(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for name, value in pairs:
            if name in seen:
                raise ValueError(f"duplicate member {name!r}")
            seen[name] = value
        return seen

    try:
        document = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as exc:
        raise UnresolvableIssuer(
            f"{issuer}: the well-known document does not parse: {exc}",
            rule=_UNRESOLVABLE,
        ) from None
    if not isinstance(document, dict):
        raise UnresolvableIssuer(
            f"{issuer}: the well-known document is not a JSON object",
            rule=_UNRESOLVABLE,
        )
    return document


def parse_well_known(
    raw: bytes | str | Mapping[str, Any],
    *,
    issuer: str,
    max_bytes: int = MAX_DOCUMENT_BYTES,
) -> WellKnownDocument:
    """Parse and validate a well-known document, or make the issuer unresolvable.

    Every rule here is fatal for the whole document rather than for the
    offending entry: a duplicate `key_id`, an `alg` that is not `ed25519`, a
    `key_id` that does not recompute from its own `public_key`, an empty `keys`
    array, an unrecognised `status`, an `issuer` that is not the one the URL
    was built from, or a body beyond the 64 KiB cap.

    `max_bytes` may be tightened and not widened: the cap is what bounds the
    parse an unauthenticated fetch charges this verifier for, and a document
    over it is non-conforming anyway.
    """
    require_bounded(
        max_bytes,
        "max_bytes",
        MAX_DOCUMENT_BYTES,
        why=(
            "the cap bounds the parse an unresolved issuer charges this"
            " verifier for, and a document over it is non-conforming"
        ),
    )
    locator = require_issuer(issuer)
    if isinstance(raw, Mapping):
        document = dict(raw)
    else:
        size = len(raw if isinstance(raw, (bytes, bytearray)) else raw.encode("utf-8"))
        if size > max_bytes:
            raise UnresolvableIssuer(
                f"{locator}: the well-known document is {size} bytes, beyond the"
                f" {max_bytes}-byte cap",
                rule=_UNRESOLVABLE,
            )
        document = _parse_json_object(raw, locator)

    missing = [name for name in DOCUMENT_MEMBERS if name not in document]
    if missing:
        raise UnresolvableIssuer(
            f"{locator}: the well-known document is missing {missing}",
            rule=_UNRESOLVABLE,
        )
    if document["aida_id"] != SPEC_VERSION:
        raise UnresolvableIssuer(
            f"{locator}: aida_id is {document['aida_id']!r}, not {SPEC_VERSION!r}",
            rule=_UNRESOLVABLE,
        )
    if document["issuer"] != locator:
        raise UnresolvableIssuer(
            f"the document names issuer {document['issuer']!r}, not the {locator!r}"
            " its URL was built from",
            rule="a resolved document MUST name the issuer that was resolved",
        )

    entries = document["keys"]
    if not isinstance(entries, list) or not entries:
        raise UnresolvableIssuer(
            f"{locator}: an empty or non-array keys member is fatal",
            rule=_UNRESOLVABLE,
        )

    parsed: list[IssuerKey] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"{locator}: keys[{index}]"
        if not isinstance(entry, Mapping):
            raise UnresolvableIssuer(f"{where} is not a JSON object", rule=_UNRESOLVABLE)
        shape = frozenset(entry)
        if shape != frozenset(KEY_ENTRY_MEMBERS):
            raise UnresolvableIssuer(
                f"{where} carries {sorted(shape)}, not {list(KEY_ENTRY_MEMBERS)}",
                rule=_UNRESOLVABLE,
            )
        try:
            key = IssuerKey(
                key_id=entry["key_id"],
                public_key=entry["public_key"],
                alg=entry["alg"],
                status=entry["status"],
                not_before=entry["not_before"],
                not_after=entry["not_after"],
            )
        except AidaIdError as exc:
            raise UnresolvableIssuer(f"{where}: {exc.message}", rule=exc.rule) from None
        if key.key_id in seen:
            raise UnresolvableIssuer(
                f"{where} repeats key_id {key.key_id}", rule=_UNRESOLVABLE
            )
        seen.add(key.key_id)
        parsed.append(key)

    tip = document.get("key_chain_tip", "")
    if tip and (not isinstance(tip, str) or len(tip) != 64 or any(c not in "0123456789abcdef" for c in tip)):
        raise UnresolvableIssuer(
            f"{locator}: key_chain_tip is not a lowercase SHA-256 hex digest",
            rule=_UNRESOLVABLE,
        )
    checkpoints = document.get("checkpoints", "")
    if checkpoints and not isinstance(checkpoints, str):
        raise UnresolvableIssuer(
            f"{locator}: checkpoints is not a URL string", rule=_UNRESOLVABLE
        )

    return WellKnownDocument(
        issuer=locator,
        keys=tuple(parsed),
        aida_id=document["aida_id"],
        key_chain_tip=tip,
        checkpoints=checkpoints,
        raw=document,
    )


def build_well_known(
    *,
    issuer: str,
    keys: Iterable[IssuerKey],
    key_chain_tip: str = "",
    checkpoints: str = "",
) -> dict[str, Any]:
    """Render the document an issuer publishes, in the shape `parse_well_known` accepts."""
    locator = require_issuer(issuer)
    document: dict[str, Any] = {
        "aida_id": SPEC_VERSION,
        "issuer": locator,
        "keys": [
            {
                "alg": key.alg,
                "key_id": key.key_id,
                "not_after": key.not_after,
                "not_before": key.not_before,
                "public_key": key.public_key,
                "status": key.status,
            }
            for key in keys
        ],
    }
    if key_chain_tip:
        document["key_chain_tip"] = key_chain_tip
    if checkpoints:
        document["checkpoints"] = checkpoints
    return document


# --------------------------------------------------------------------------
# fetching
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class FetchResult:
    """One transport response, reduced to what resolution actually reads."""

    url: str
    body: bytes
    final_url: str = ""
    status: int = 200
    content_type: str = "application/json"

    @property
    def landed_at(self) -> str:
        """Where the response really came from, after any redirects."""
        return self.final_url or self.url


Fetcher = Callable[[str], FetchResult]
"""Resolve a discovery URL to a response. Raising is a fetch failure."""

KeychainSource = Callable[[str], Sequence[Mapping[str, Any]]]
"""Produce an issuer's attested key-history blocks, so a rollover can be walked.

A directory with no keychain source cannot reach a newly presented key from
its pin, and therefore cannot accept it: that is the alarm, not a shortcoming
of the transport."""


class StaticFetcher:
    """A fetcher backed by an in-memory map, so a test never leaves the process.

    Discovery is pluggable precisely so the network is an argument rather than
    an assumption; this is the argument the suite passes.
    """

    __slots__ = ("responses", "calls")

    def __init__(self, responses: Mapping[str, FetchResult] | None = None) -> None:
        self.responses: dict[str, FetchResult] = dict(responses or {})
        self.calls: list[str] = []

    def publish(
        self,
        issuer: str,
        document: Mapping[str, Any] | bytes | str,
        *,
        final_url: str | None = None,
        status: int = 200,
        content_type: str = "application/json",
    ) -> str:
        """Serve `document` at an issuer's discovery URL."""
        url = well_known_url(issuer)
        if isinstance(document, Mapping):
            body = canonicalize(document)
        elif isinstance(document, str):
            body = document.encode("utf-8")
        else:
            body = bytes(document)
        self.responses[url] = FetchResult(
            url=url,
            body=body,
            final_url=final_url or url,
            status=status,
            content_type=content_type,
        )
        return url

    def withdraw(self, issuer: str) -> None:
        """Stop serving an issuer, so the next resolution is a fetch failure."""
        self.responses.pop(well_known_url(issuer), None)

    def __call__(self, url: str) -> FetchResult:
        self.calls.append(url)
        try:
            return self.responses[url]
        except KeyError:
            raise UnresolvableIssuer(
                f"nothing is published at {url}", rule=_FAIL_CLOSED
            ) from None


class IssuerDirectory:
    """Resolves issuer locators to key sets, and remembers when it last did.

    Key *material* is immutable once pinned and is not re-fetched per
    verification. The key *set* is not immutable: a status that has become
    `revoked` must take effect, so a set older than the maximum age is refused
    and re-resolved. A fetch that fails raises; the stale set is never served
    in its place, which is the whole content of "fail closed".

    **Pinning is on the resolution path and is not optional.** `_accepted` is
    an in-memory pin kept unconditionally, so a directory built with nothing
    but a fetcher still pins on first contact and still raises `PinAlarm` when
    a document later carries a key it cannot reach. `pins` makes that pin
    durable across a restart and `keychain` supplies the attested history a
    rollover is walked over; neither of them *enables* the check, because an
    omitted argument that removes a check is the defect this whole round exists
    to remove.
    """

    __slots__ = (
        "fetcher",
        "max_age_seconds",
        "max_bytes",
        "pins",
        "keychain",
        "_sets",
        "_documents",
        "_accepted",
    )

    def __init__(
        self,
        fetcher: Fetcher | None = None,
        *,
        pins: "PinStore | None" = None,
        keychain: KeychainSource | None = None,
        max_age_seconds: int = KEY_SET_MAX_AGE_SECONDS,
        max_bytes: int = MAX_DOCUMENT_BYTES,
    ) -> None:
        self.fetcher = fetcher
        self.pins = pins
        self.keychain = keychain
        # F-06's ceiling, one layer up from `card.verify_card`. `verify_card`
        # refuses a `key_set_max_age_seconds` past `KEY_SET_MAX_AGE_SECONDS`;
        # this constructor holds the number `is_stale` decides on, and it took
        # 10**9 silently -- so the ceiling landed on the argument and not on
        # the field the argument exists to configure. Widened, a key set
        # resolved once is never refetched and an issuer's revocation never
        # propagates to this verifier, which is the whole purpose of the bound.
        require_bounded(
            max_age_seconds,
            "max_age_seconds",
            KEY_SET_MAX_AGE_SECONDS,
            why=(
                "this is what `is_stale` decides on; widened, a cached key set"
                " is never refetched and an issuer's revocation never reaches"
                " this verifier"
            ),
        )
        require_bounded(
            max_bytes,
            "max_bytes",
            MAX_DOCUMENT_BYTES,
            why=(
                "a well-known document over the conformance cap is not one a"
                " verifier may accept, so raising it buys only parse cost"
            ),
        )
        self.max_age_seconds = max_age_seconds
        self.max_bytes = max_bytes
        self._sets: dict[str, IssuerKeySet] = {}
        self._documents: dict[str, WellKnownDocument] = {}
        self._accepted: dict[str, set[str]] = {}

    def __repr__(self) -> str:
        return f"IssuerDirectory({sorted(self._sets)})"

    def cached(self, issuer: str) -> IssuerKeySet | None:
        """The key set last resolved for `issuer`, however old."""
        return self._sets.get(require_issuer(issuer))

    def document(self, issuer: str) -> WellKnownDocument | None:
        """The last well-known document parsed for an https issuer."""
        return self._documents.get(require_issuer(issuer))

    def is_stale(self, issuer: str, *, now: str | None = None) -> bool:
        """True if the cached set is absent or older than the maximum age."""
        cached = self.cached(issuer)
        if cached is None:
            return True
        age = cached.age_seconds(now or now_ts())
        return age is None or age > self.max_age_seconds

    def forget(self, issuer: str) -> None:
        """Drop a cached set, so the next resolution refetches.

        The pin is *not* dropped. Forgetting is a cache operation; un-pinning
        would be a trust decision, and a cache flush that quietly performed one
        would hand an attacker the silent re-pin by another name.
        """
        locator = require_issuer(issuer)
        self._sets.pop(locator, None)
        self._documents.pop(locator, None)

    # -- the pin, which every https resolution goes through ----------------

    def accepted(self, issuer: str) -> frozenset[str]:
        """The key ids this directory has pinned for an issuer, so far."""
        return frozenset(self._accepted.get(require_issuer(issuer), ()))

    def _pinned(self, locator: str) -> set[str] | None:
        """The pin set, restored from the durable store on first use, or None.

        The whole set comes back, not the anchor alone: the comparison below is
        against everything this verifier accepted, so restoring a projection of
        it made a restart read an unchanged issuer as an attack (R-06).
        """
        known = self._accepted.get(locator)
        if known is not None:
            return known
        if self.pins is not None:
            stored = self.pins.read(locator)
            if stored is not None:
                restored = set(stored.key_ids)
                self._accepted[locator] = restored
                return restored
        return None

    def _record_pin(self, pin: "KeyPin", accepted: Iterable[str]) -> None:
        """Persist the anchor *and* the accepted set, which is what is compared."""
        if self.pins is not None:
            self.pins.write(
                KeyPin(
                    issuer=pin.issuer,
                    key_id=pin.key_id,
                    pinned_at=pin.pinned_at,
                    key_ids=tuple(accepted),
                )
            )

    def _pin_lock(self, locator: str):
        """Serialize the read-decide-write of one issuer's durable pin.

        `_pinned` reads the stored pin and `_record_pin` writes it back with
        the whole rollover decision in between, so two processes resolving one
        issuer concurrently can lose a pin advance. A memory-only directory has
        no file to serialize on and needs no lock.
        """
        if self.pins is None:
            return nullcontext()
        return store_mod.exclusive_lock(self.pins.path_for(locator))

    def _pin_candidates(
        self, locator: str, accepted: set[str], stamp: str
    ) -> list["KeyPin"]:
        """Every key already accepted, as a pin a rollover may be walked from."""
        candidates: list[KeyPin] = []
        if self.pins is not None:
            stored = self.pins.read(locator)
            if stored is not None:
                candidates.append(stored)
        for key_id in sorted(accepted):
            if all(pin.key_id != key_id for pin in candidates):
                candidates.append(
                    KeyPin(issuer=locator, key_id=key_id, pinned_at=stamp)
                )
        return candidates

    def _check_pin(self, locator: str, resolved: IssuerKeySet, stamp: str) -> None:
        """Refuse a key set carrying a key this verifier cannot reach from its pin.

        First contact is trust-on-first-use and seeds the pin from the document
        it just fetched. Every contact after that compares: a key already
        accepted is quiet, a key that is new is reachable or it is an alarm. A
        key that *disappears* is a retirement rather than an alarm -- the pin is
        monotonic -- and it can no longer sign anything either way, because it
        is no longer in the key set a card is checked against.
        """
        # The read of the durable pin, the rollover decision and the write back
        # are one operation; without the lock two processes resolving one
        # issuer can lose a pin advance between them.
        with self._pin_lock(locator):
            self._check_pin_locked(locator, resolved, stamp)

    def _check_pin_locked(
        self, locator: str, resolved: IssuerKeySet, stamp: str
    ) -> None:
        """The body of `_check_pin`. **Lock-required:** callers hold `_pin_lock`."""
        offered = {key.key_id for key in resolved.keys}
        accepted = self._pinned(locator)
        if accepted is None:
            self._accepted[locator] = set(offered)
            first = next(
                (key for key in resolved.keys if key.status == "active"),
                resolved.keys[0],
            )
            self._record_pin(
                KeyPin(issuer=locator, key_id=first.key_id, pinned_at=stamp),
                offered,
            )
            return

        new = offered - accepted
        if not new:
            return
        if self.keychain is None:
            raise PinAlarm(
                f"{locator} now presents {sorted(new)}, which this verifier has not"
                " pinned, and no key history is available to reach them from the pin;"
                " installing them anyway would be the silent re-pin this module refuses",
                rule=_PIN_REACHABLE,
            )
        blocks = self.keychain(locator)
        for key_id in sorted(new):
            advanced: KeyPin | None = None
            alarm: PinAlarm | None = None
            for pin in self._pin_candidates(locator, accepted, stamp):
                try:
                    advanced = accept_rollover(pin, blocks, key_id=key_id, now=stamp)
                except PinAlarm as exc:
                    alarm = alarm if alarm is not None else exc
                    continue
                break
            if advanced is None:
                raise alarm if alarm is not None else PinAlarm(
                    f"{locator}: key {key_id} is unreachable from this verifier's pin",
                    rule=_PIN_REACHABLE,
                )
            accepted.add(key_id)
            self._record_pin(advanced, accepted)

    def adopt(self, key_set: IssuerKeySet, *, now: str | None = None) -> IssuerKeySet:
        """Install a key set resolved by some other route.

        **This bypasses the pin entirely**: `_check_pin` is not consulted, no
        `PinAlarm` can be raised, and nothing is written to the durable pin
        store. A caller using it is taking the pin decision itself and is
        responsible for having established the key set by a route it trusts at
        least as much -- which is the route the pin exists to close.
        """
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        resolved = IssuerKeySet(
            issuer=key_set.issuer, keys=key_set.keys, resolved_at=stamp
        )
        self._sets[resolved.issuer] = resolved
        return resolved

    def resolve(
        self, issuer: str, *, now: str | None = None, force: bool = False
    ) -> IssuerKeySet:
        """The issuer's current key set, fetching when the cache is stale."""
        locator = require_issuer(issuer)
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        if is_onion_issuer(locator):
            resolved = onion_key_set(locator, resolved_at=stamp)
            self._sets[locator] = resolved
            return resolved
        if not force and not self.is_stale(locator, now=stamp):
            return self._sets[locator]
        if self.fetcher is None:
            raise UnresolvableIssuer(
                f"{locator} needs a well-known fetch and this directory has no fetcher",
                rule=_FAIL_CLOSED,
            )
        url = well_known_url(locator)
        try:
            response = self.fetcher(url)
        except UnresolvableIssuer:
            raise
        except Exception as exc:
            raise UnresolvableIssuer(
                f"{locator}: fetching {url} failed: {exc}", rule=_FAIL_CLOSED
            ) from exc
        if response.status != 200:
            raise UnresolvableIssuer(
                f"{locator}: {url} answered {response.status}", rule=_FAIL_CLOSED
            )
        if not same_origin(response.landed_at, locator):
            raise UnresolvableIssuer(
                f"{locator}: {url} redirected to {response.landed_at},"
                " which is a different origin",
                rule="a verifier MUST NOT follow a cross-origin redirect",
            )
        document = parse_well_known(
            response.body, issuer=locator, max_bytes=self.max_bytes
        )
        resolved = document.key_set(resolved_at=stamp)
        self._check_pin(locator, resolved, stamp)
        self._documents[locator] = document
        self._sets[locator] = resolved
        return resolved

    def __call__(self, issuer: str) -> IssuerKeySet | None:
        """Resolver form, for the card-verification procedure's step 8.

        Returns None when the issuer is unresolvable, because that step reports
        an unresolvable issuer as a failed check rather than an exception. The
        reason is not discarded: `resolve` raises it for a caller who wants it.

        A `PinAlarm` is the one exception, and it propagates. An unreachable key
        is a security event about an issuer this verifier already knows, not a
        transport problem, and flattening it into "unresolvable" would hide the
        one signal the pin exists to raise.
        """
        try:
            return self.resolve(issuer)
        except PinAlarm:
            raise
        except AidaIdError:
            return None


def chain_key_set(key_set: IssuerKeySet) -> ChainKeySet:
    """Carry a resolved well-known key set over to the chain verifier.

    Two representations exist because they answer different questions: the
    card side asks *which key signed this card, and is that key still good*,
    the chain side asks *which key signed this block, and was it good at that
    block's `ts`*. They are the same keys either way, and a verifier that has
    resolved an issuer should not have to rebuild them by hand to read that
    issuer's ledger -- which is exactly where a second, subtly different key
    set gets invented.
    """
    if not isinstance(key_set, IssuerKeySet):
        raise PolicyError(
            f"a resolved key set is required, got {type(key_set).__name__}",
            rule=_KEY_ID_DERIVED,
        )
    return ChainKeySet(
        ChainKey(
            key_id=key.key_id,
            public_key=key.public_key,
            alg=key.alg,
            status=key.status,
            not_before=key.not_before or None,
            not_after=key.not_after,
        )
        for key in key_set.keys
    )


# --------------------------------------------------------------------------
# pins and key rollover
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyPin:
    """What a verifier decided about an issuer's keys at first contact.

    Two members, two jobs. `key_id` is the **rollover anchor**: the key an
    `issuer_key_added` walk starts from, and the one `accept_rollover`
    advances. `key_ids` is the **whole accepted set**, which is what a later
    comparison uses in full.

    Persisting only the anchor was R-06: every other key an issuer publishes
    then reads as new after a restart, and for an issuer publishing an active
    key beside a retiring one -- the ordinary state during any rotation --
    "new" with no keychain means `PinAlarm`, at every door, for every card.
    """

    issuer: str
    key_id: str
    pinned_at: str
    key_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", require_issuer(self.issuer))
        object.__setattr__(
            self, "key_id", card_mod.require_fingerprint(self.key_id, "key_id")
        )
        object.__setattr__(
            self, "pinned_at", require_canonical_ts(self.pinned_at, "pinned_at")
        )
        members = {
            card_mod.require_fingerprint(one, "key_ids")
            for one in tuple(self.key_ids or ())
        }
        members.add(self.key_id)
        object.__setattr__(self, "key_ids", tuple(sorted(members)))

    def to_json(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "key_id": self.key_id,
            "key_ids": list(self.key_ids),
            "pinned_at": self.pinned_at,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "KeyPin":
        """Read a stored pin, tolerating a record written before `key_ids`.

        An absent `key_ids` is a pre-repair record, and the fallback
        `(key_id,)` is the **stricter** reading of it: it alarms on a key this
        verifier really had accepted rather than admitting one it had not. So
        the migration costs a one-time false alarm for an issuer publishing
        more than one key instead of silently widening a pin, and standing rule
        1 -- an omitted value never weakens a check -- is satisfied.

        `raw` is checked for its object shape first. `require_member` types a
        non-mapping through the `TypeError` its own `raw[name]` raises, but the
        `key_ids` read below was added ahead of the first `member(...)` call,
        so a stored pin that is valid JSON and not an object reached `raw.get`
        with nothing guarding it and raised a bare `AttributeError` out of
        `PinStore.get` -- not an `AidaIdError`, so it escaped every caller's
        `except AidaIdError`. The guard runs first rather than the read being
        moved, so a later reordering cannot reintroduce it.
        """
        if not isinstance(raw, Mapping):
            raise EncodingError(
                "a stored issuer key pin is a JSON object, got"
                f" {type(raw).__name__}",
                rule=_PIN_REACHABLE,
            )
        member = partial(require_member, raw, record="issuer key pin")
        stored = raw.get("key_ids")
        if stored is not None and (
            isinstance(stored, (str, bytes)) or not isinstance(stored, Iterable)
        ):
            # `tuple("ABCDE-...")` is twenty-nine single-character key ids.
            # They all fail `require_fingerprint`, so this fails closed either
            # way -- but it fails closed with the wrong message, and it is the
            # same construction C-1 refused at `door.py:338`.
            raise EncodingError(
                "a stored key pin's key_ids is a list of fingerprints, got"
                f" {type(stored).__name__}",
                rule=_PIN_REACHABLE,
            )
        return cls(
            issuer=member("issuer"),
            key_id=member("key_id"),
            pinned_at=member("pinned_at"),
            key_ids=() if stored is None else tuple(stored),
        )


def _walk_forward(
    blocks: Sequence[Mapping[str, Any]], pinned: str
) -> frozenset[str]:
    reached = {pinned}
    for block in blocks:
        if block.get("event") != KEYCHAIN_ADD or block.get("index") == 0:
            continue
        if block.get("issuer_key_id") in reached:
            reached.add(block["detail"]["key_id"])
    return frozenset(reached)


def reachable_key_ids(
    blocks: Sequence[Mapping[str, Any]], *, pin: KeyPin
) -> frozenset[str]:
    """Key ids reachable forward from `pin` along the attested key history.

    Old key signs new. A key is reachable when it is the pinned key itself, or
    when an `issuer_key_added` block introducing it was signed by a key already
    reachable. Keys added *before* the pin are not reachable, which is the
    asymmetry that makes a pin mean anything: a verifier walks forward from
    what it decided to trust and never backward into what it did not.
    """
    follow_key_history(blocks, pin=pin)
    return _walk_forward(blocks, pin.key_id)


def follow_key_history(
    blocks: Sequence[Mapping[str, Any]], *, pin: KeyPin
) -> KeychainVerdict:
    """Verify an issuer's key-history chain and confirm the pin appears in it."""
    verdict = verify_keychain(blocks, subject=pin.issuer)
    if pin.key_id not in verdict.key_set:
        raise PinAlarm(
            f"{pin.issuer}: the pinned key {pin.key_id} does not appear in the"
            " attested key history",
            rule=_PIN_REACHABLE,
        )
    return verdict


def accept_rollover(
    pin: KeyPin,
    blocks: Sequence[Mapping[str, Any]],
    *,
    key_id: str,
    now: str | None = None,
) -> KeyPin:
    """Advance a pin to `key_id`, or raise the alarm a silent re-pin would hide.

    An unattested key -- one the chain never introduced, or one introduced only
    by a key the pin cannot reach -- is refused. A revoked key is refused
    whatever the chain says: a revoked key verifies nothing, ever.
    """
    target = card_mod.require_fingerprint(key_id, "key_id")
    verdict = follow_key_history(blocks, pin=pin)
    if target not in verdict.key_set:
        raise PinAlarm(
            f"{pin.issuer}: key {target} is not in the attested key history;"
            " this is a security alarm, not a routine fetch error",
            rule=_PIN_REACHABLE,
        )
    if target not in _walk_forward(blocks, pin.key_id):
        raise PinAlarm(
            f"{pin.issuer}: key {target} is attested but unreachable from the pin"
            f" {pin.key_id} by an unbroken chain of {KEYCHAIN_ADD} blocks",
            rule=_PIN_REACHABLE,
        )
    key = verdict.key_set.select(target)
    if key.status == "revoked":
        raise PinAlarm(
            f"{pin.issuer}: key {target} is revoked and verifies nothing, ever",
            rule="a revoked key verifies nothing, ever",
        )
    stamp = require_canonical_ts(now, "now") if now else now_ts()
    return KeyPin(issuer=pin.issuer, key_id=target, pinned_at=stamp)


# --------------------------------------------------------------------------
# the pin store
# --------------------------------------------------------------------------


read_store_file = store_mod.read_json
write_store_file = store_mod.write_json
append_store_line = store_mod.append_line
read_store_lines = store_mod.read_lines
"""The durable-store primitives under the names the verifier-side stores use.

They live in `store` so the root, the layout and the fail-closed write rule
are one thing; these aliases keep the reading side of `trust` and `door`
spelled the way those modules talk about a store."""


class PinStore:
    """Per-issuer key pins on disk, under a configurable root."""

    __slots__ = ("layout",)

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.layout = StoreLayout.at(root)

    def __repr__(self) -> str:
        return f"PinStore({os.fspath(self.root)!r})"

    @property
    def root(self) -> Path:
        return self.layout.root

    def path_for(self, issuer: str) -> Path:
        return self.layout.issuers / f"{store_slug(require_issuer(issuer))}.pin.json"

    def read(self, issuer: str) -> KeyPin | None:
        raw = read_store_file(self.path_for(issuer))
        return None if raw is None else KeyPin.from_json(raw)

    def write(self, pin: KeyPin) -> Path:
        return write_store_file(self.path_for(pin.issuer), pin.to_json())

    def pinned(self) -> tuple[str, ...]:
        """Every issuer this verifier has pinned, by locator."""
        directory = self.layout.issuers
        if not directory.exists():
            return ()
        found: list[str] = []
        for path in sorted(directory.glob("*.pin.json")):
            raw = read_store_file(path)
            if raw is None:
                continue
            locator = raw.get("issuer")
            # `str(...)` here would hand back the repr of whatever a corrupt
            # record holds as though it were a locator this verifier pinned.
            if isinstance(locator, str) and locator:
                found.append(locator)
        return tuple(sorted(set(found)))


# --------------------------------------------------------------------------
# challenges
# --------------------------------------------------------------------------


class NonceStore:
    """Server-side state for the issuer-side challenges, consumed atomically.

    The record type, the purpose vocabulary and the entropy floor all come
    from `login`: one nonce is one nonce wherever it was minted, and two
    definitions of "the purpose it was minted for" would be two rules. What
    this adds is a burn that refuses a nonce minted for another purpose
    outright, rather than handing the record back for the caller to inspect --
    the endpoints here have exactly one purpose each.

    A stateless self-authenticating challenge is not conformant: single use
    cannot be enforced without state. Consumption is one compare-and-delete,
    never read-then-later-delete, because the interval between the two is
    exactly the window in which one signed response is accepted twice.
    """

    __slots__ = ("_inner", "ttl_seconds", "bits")

    def __init__(
        self,
        *,
        ttl_seconds: int = NONCE_TTL_SECONDS,
        bits: int = NONCE_BITS,
        clock: Callable[[], str] = now_ts,
    ) -> None:
        if bits < NONCE_BITS:
            raise PolicyError(
                f"a challenge nonce is at least {NONCE_BITS} bits, not {bits}",
                rule="challenge nonces carry at least 128 bits of entropy",
            )
        # `bits` has a floor because narrowing it removes entropy; `ttl_seconds`
        # has a ceiling because widening it removes expiry. Both directions of
        # the same rule, on one constructor, and only one of them was written.
        require_bounded(
            ttl_seconds,
            "ttl_seconds",
            NONCE_TTL_SECONDS,
            why=(
                "a challenge outstanding for longer than the declared lifetime"
                " is a challenge whose expiry check cannot fire; single use"
                " bounds how often it is answered, never for how long"
            ),
        )
        # One clock, and it is the store's. `now=` on `mint` and `burn` stays a
        # caller argument for the *record* being minted or burned; the bound
        # `login.NonceStore._record` measures it against belongs here (R-08).
        self._inner = MemoryNonceStore(clock=clock)
        self.ttl_seconds = ttl_seconds
        self.bits = bits

    def __len__(self) -> int:
        return len(self._inner)

    def __repr__(self) -> str:
        return f"NonceStore({len(self._inner)} outstanding)"

    def mint(
        self,
        *,
        purpose: str,
        audience: str,
        now: str | None = None,
        ttl_seconds: int | None = None,
    ) -> NonceRecord:
        """Mint and record a single-use challenge for one purpose.

        A per-call `ttl_seconds` goes through the same ceiling the constructor
        applies, because a bound that only the constructor enforces is a bound
        one keyword walks past.
        """
        if ttl_seconds is not None:
            require_bounded(
                ttl_seconds,
                "ttl_seconds",
                NONCE_TTL_SECONDS,
                why=(
                    "a challenge outstanding for longer than the declared"
                    " lifetime is a challenge whose expiry check cannot fire"
                ),
            )
        return self._inner.mint(
            audience=audience,
            purpose=require_purpose(purpose),
            issued_at=require_canonical_ts(now, "now") if now else None,
            ttl_seconds=self.ttl_seconds if ttl_seconds is None else ttl_seconds,
            nonce=keys_mod.b64u_encode(secrets.token_bytes(self.bits // 8)),
        )

    def burn(
        self, nonce: str, *, purpose: str, now: str | None = None
    ) -> NonceRecord:
        """Consume a nonce, refusing an unknown, expired or mispurposed one."""
        stamp = require_canonical_ts(now, "now") if now else now_ts()
        record = self._inner.burn(nonce)
        if record is None:
            raise PolicyError(
                "the nonce is not outstanding at this verifier", rule=_SINGLE_USE
            )
        if record.purpose != require_purpose(purpose, "expected purpose"):
            raise PolicyError(
                f"the nonce was minted for {record.purpose!r}, not {purpose!r}",
                rule=_PURPOSE,
            )
        if record.expired(stamp, SKEW_SECONDS):
            raise ExpiryError(
                f"the nonce expired at {record.expires_at}", rule=_SINGLE_USE
            )
        return record

    def purge(self, *, now: str | None = None) -> int:
        """Drop expired records; the store is bounded by construction."""
        return self._inner.purge(require_canonical_ts(now, "now") if now else None)


# --------------------------------------------------------------------------
# the onion ownership proof
# --------------------------------------------------------------------------


def onion_proof_statement(*, issuer: str, nonce: str, proved_at: str) -> dict[str, Any]:
    """Build the three-member object of tag `aida-id.v1.onion_proof`."""
    if not isinstance(nonce, str) or not nonce:
        raise EncodingError("nonce is a non-empty string", rule=_SIGNATURE_PROOF)
    statement = {
        "issuer": validate_onion_address(issuer),
        "nonce": nonce,
        "proved_at": require_canonical_ts(proved_at, "proved_at"),
    }
    check_members(TAG_ONION_PROOF, statement)
    return statement


def sign_onion_proof(key: SigningKey, statement: Mapping[str, Any]) -> str:
    """Sign an ownership proof with the key the statement's address encodes."""
    check_members(TAG_ONION_PROOF, statement)
    if key.public_key != onion_public_key(statement["issuer"]):
        raise SignatureError(
            "the signing key is not the key the onion address encodes",
            rule=_ONION_IS_KEY,
        )
    check_signer(TAG_ONION_PROOF, ONION_PROOF_SIGNER)
    return key.sign(TAG_ONION_PROOF, dict(statement), signer=ONION_PROOF_SIGNER)


def verify_onion_proof(
    statement: Mapping[str, Any],
    signature: str,
    *,
    issuer: str | None = None,
    nonce: str | None = None,
    now: str | None = None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> bool:
    """True if the proof verifies under the key its own address encodes, and
    answers the challenge this verifier minted, for the locator it asked about.

    No fetch of the hidden service's content is involved, and none would be
    evidence: serving a nonce at a well-known path proves write access to a
    document root, which a hosting provider also has.

    **`issuer` and `nonce` are REQUIRED, and omitting either raises.** They kept
    a `None` default so the omission is reported as the deployment error it is
    rather than as a `TypeError`, exactly as `login.verify_response`'s
    `withdrawn` and `login.verify_receipt`'s `accepted_issuers` do. There is no
    conforming call without them: charter section 8.2.2 makes the proof an
    answer to a single-use nonce the verifier minted and recorded with purpose
    `onion_proof`, and section 3.1 registers the tag on that basis. With `nonce`
    omitted the single-use check did not run and a proof captured from any
    earlier exchange verified forever; with `issuer` omitted the proof was not
    bound to the locator it was requested for. A signature that verifies is not
    a proof of anything until it is tied to a challenge and an addressee, and an
    omitted argument MUST NOT be the thing that unties it.

    `check_onion_ownership` is the driver: it mints, burns and passes both.

    `tolerance_seconds` is the freshness grace on `proved_at` and has a
    ceiling. The argument that made `nonce` REQUIRED applies to it unchanged:
    a proof is an answer to a challenge minted a moment ago, and a caller who
    can widen the grace to ten years has removed by keyword the freshness the
    single-use nonce was made REQUIRED to establish.
    """
    require_bounded(
        tolerance_seconds,
        "tolerance_seconds",
        SKEW_SECONDS,
        why=(
            "it is the freshness grace on proved_at; widened, a proof signed"
            " years ago satisfies a challenge minted a moment ago"
        ),
    )
    check_members(TAG_ONION_PROOF, statement)
    if issuer is None or nonce is None:
        missing = " and ".join(
            name
            for name, value in (("issuer", issuer), ("nonce", nonce))
            if value is None
        )
        raise PolicyError(
            f"an onion ownership proof is verified against the challenge this"
            f" verifier minted and the locator it asked about; {missing} was not"
            " supplied. Drive the proof through check_onion_ownership, which"
            " burns the nonce and passes both",
            rule=_SINGLE_USE,
        )
    locator = validate_onion_address(statement["issuer"])
    if locator != require_issuer(issuer):
        raise PolicyError(
            f"the proof names {locator}, not the {issuer} it was requested for",
            rule=_SIGNATURE_PROOF,
        )
    if statement["nonce"] != nonce:
        raise PolicyError(
            "the proof answers a different challenge than the one minted",
            rule=_SINGLE_USE,
        )
    check_fresh(
        require_canonical_ts(statement["proved_at"], "proved_at"),
        now,
        tolerance_seconds,
    )
    check_signer(TAG_ONION_PROOF, ONION_PROOF_SIGNER)
    return keys_mod.verify(
        onion_public_key(locator),
        signature,
        TAG_ONION_PROOF,
        dict(statement),
        signer=ONION_PROOF_SIGNER,
    )


def challenge_onion_issuer(
    store: NonceStore, issuer: str, *, now: str | None = None
) -> NonceRecord:
    """Mint the single-use challenge an onion ownership proof answers."""
    return store.mint(
        purpose=PURPOSE_ONION_PROOF, audience=validate_onion_address(issuer), now=now
    )


def check_onion_ownership(
    statement: Mapping[str, Any],
    signature: str,
    *,
    store: NonceStore,
    now: str | None = None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> str:
    """Burn the challenge, verify the proof, and return the proved locator.

    `tolerance_seconds` is bounded **here** as well as inside
    `verify_onion_proof`, and not only forwarded, because the burn below is
    irreversible: a value that is going to be refused must be refused before it
    can consume a single-use nonce. Same rule as `verify_receipt` bounding its
    skew before any tolerance is applied to anything.
    """
    require_bounded(
        tolerance_seconds,
        "tolerance_seconds",
        SKEW_SECONDS,
        why=(
            "it is the freshness grace on the proof, and the burn below is"
            " irreversible, so an out-of-range value must not spend a nonce on"
            " its way to being refused"
        ),
    )
    check_members(TAG_ONION_PROOF, statement)
    record = store.burn(
        statement["nonce"], purpose=PURPOSE_ONION_PROOF, now=now
    )
    if not verify_onion_proof(
        statement,
        signature,
        issuer=record.audience,
        nonce=record.nonce,
        now=now,
        tolerance_seconds=tolerance_seconds,
    ):
        raise SignatureError(
            "the ownership proof does not verify under the address's own key",
            rule=_SIGNATURE_PROOF,
        )
    return statement["issuer"]


__all__ = [
    "SPEC_VERSION",
    "WELL_KNOWN_PATH",
    "MAX_DOCUMENT_BYTES",
    "KEY_SET_MAX_AGE_SECONDS",
    "DOCUMENT_MEMBERS",
    "DOCUMENT_OPTIONAL",
    "KEY_ENTRY_MEMBERS",
    "ONION_CHECKSUM_LABEL",
    "ONION_VERSION",
    "ONION_BODY_LENGTH",
    "ONION_ADDRESS_LENGTH",
    "ONION_SUFFIX",
    "HTTPS_SCHEME",
    "NONCE_BITS",
    "NONCE_TTL_SECONDS",
    "PURPOSE_ONION_PROOF",
    "UnresolvableIssuer",
    "PinAlarm",
    "IssuerKey",
    "IssuerKeySet",
    "WellKnownDocument",
    "FetchResult",
    "Fetcher",
    "KeychainSource",
    "StaticFetcher",
    "IssuerDirectory",
    "KeyPin",
    "PinStore",
    "NonceRecord",
    "NonceStore",
    "require_issuer",
    "normalize_issuer",
    "is_onion_issuer",
    "well_known_url",
    "same_origin",
    "onion_address",
    "validate_onion_address",
    "onion_public_key",
    "onion_issuer_key",
    "onion_key_set",
    "parse_well_known",
    "build_well_known",
    "follow_key_history",
    "reachable_key_ids",
    "accept_rollover",
    "store_root",
    "store_slug",
    "read_store_file",
    "write_store_file",
    "append_store_line",
    "read_store_lines",
    "onion_proof_statement",
    "sign_onion_proof",
    "verify_onion_proof",
    "challenge_onion_issuer",
    "check_onion_ownership",
    "chain_key_set",
]
