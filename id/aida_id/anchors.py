"""
Anchors: how a card earns `stage: "real"`.

**The rule (Ben, 2026-10-28).** A card starts LOCAL -- `stage: "verified"` in
v1's ladder, the stage a channel proof reaches -- and becomes REAL once it has
earned enough trust from its anchors. The old rule was one anchor: a proven Tor
onion address. The new rule has six kinds, each worth trust points with a cap
per kind, and REAL is a point total at or above `THRESHOLD`:

| kind             | strength      | points | cap  | lifetime ceiling |
|------------------|---------------|--------|------|------------------|
| `countersign`    | strong        | 100    | 100  | 365 days         |
| `onion`          | strong        | 100    | 100  | none             |
| `vouch`          | weak/medium   | 40     | 100  | 365 days         |
| `linked_account` | medium        | 50     | 75   | 180 days         |
| `play_history`   | medium        | 50     | 50   | 180 days         |
| `passkey`        | weak          | 25     | 25   | none             |

`THRESHOLD = 100`. One strong anchor reaches it alone; two medium ones do
(linked account + play history = 100); two vouches do not (80) and need a
third (capped at 100) or a passkey (105); a passkey alone is 25; two linked
accounts are capped at 75, so a handful of throwaway accounts never makes a
card REAL by themselves.

**An anchor is a signed statement by its attester.** The node that ran the
check -- an admin check, a Tor challenge, a fetch of a signed post, a WebAuthn
ceremony, a play-history tally -- signs the nine-member statement under
`aida-id.v1.anchor`; a vouch is signed by the vouching member's own root key.
The card carries the anchors as an OPTIONAL `anchors` array, so the card's own
signature covers them, and every anchor also verifies on its own wherever its
attester's key is known.

**The stage is computed, never trusted as a flag.** `effective_stage` is what
every reader uses: a card that says `real` and carries `anchors` is REAL only
while its unexpired, unrevoked anchors still score at least `THRESHOLD`; an
expired or revoked anchor drops it back to `verified` at every verifier, with
no reissue and no network. A verifier never *raises* a stage, so a card that
says `verified` stays `verified` whatever it carries.

**Backward compatibility.** A card with no `anchors` member was minted under
the onion-era rule, and its `stage` is read exactly as before -- the issuer's
assertion that an onion anchor was proven. Every card that was REAL is REAL.
A writer conforming to this revision does not mint that shape any more except
on request (`card.mint(..., legacy_real=True)`), and migrates a subject by
recording an `onion` anchor for the address it already proved.

The ledger records every gain and loss (`anchor_added`, `anchor_revoked`, each
carrying the score and stage after it, recomputed by the chain verifier), and a
vouch for a holder later revoked for abuse costs each voucher trust
(`penalize_vouchers`) and bars them from vouching for a year.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import card as card_mod
from . import keys
from .errors import AidaIdError, EncodingError, MemberSetError, PolicyError, SignatureError
from .jcs import canonicalize
from .tags import (
    TAG_ANCHOR,
    TAG_LINK_PROOF,
    TAG_ONION_PROOF,
    TAG_PLAY,
    Signer,
)
from .timefmt import (
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
    require_canonical_ts,
)

# --------------------------------------------------------------------------
# the table
# --------------------------------------------------------------------------

KINDS: tuple[str, ...] = (
    "countersign",
    "onion",
    "vouch",
    "linked_account",
    "play_history",
    "passkey",
)
"""The six anchor kinds, strongest first. Closed: an unknown kind is refused."""

THRESHOLD = 100
"""A card is REAL when its counted anchor points reach this total."""

MAX_ANCHORS = 32
"""The most anchors a card may carry; bounds the per-entry work of step 5."""

ANCHOR_MEMBERS: tuple[str, ...] = (
    "kind",
    "attester",
    "key_id",
    "evidence",
    "verified_at",
    "expires_at",
    "sig",
)
"""The anchor object as a card and an `anchor_added` block carry it."""

STATEMENT_MEMBERS: tuple[str, ...] = (
    "ain",
    "issuer",
    "root_key",
    "kind",
    "attester",
    "key_id",
    "evidence",
    "verified_at",
    "expires_at",
)
"""What the attester signs: the anchor minus `sig`, bound to the card's subject.

`issuer` is the *card's* issuer, as in every other v1 statement; the party
that signs is `attester`. Binding `root_key` means an anchor does not survive a
recovery: a rebound identity starts LOCAL again and re-earns REAL, which is the
conservative reading of an event that may itself be the attack.
"""


@dataclass(frozen=True)
class KindRule:
    """One row of the weights table. Every member is read by code."""

    kind: str
    points: int
    cap: int
    strength: str
    max_lifetime_days: int | None
    signer: Signer
    attester_form: str
    dedupe: str
    todo: str

    @property
    def needs_expiry(self) -> bool:
        return self.max_lifetime_days is not None


PLAY_MIN_ACTIVE_MINUTES = 600
"""Ten hours of active play, in all, before a place may attest play history."""

PLAY_MIN_DISTINCT_DAYS = 5
"""...spread over at least five distinct UTC days..."""

PLAY_WINDOW_DAYS = 90
"""...all inside the ninety days before the attestation."""

RULES: Mapping[str, KindRule] = {
    rule.kind: rule
    for rule in (
        KindRule(
            kind="countersign",
            points=100,
            cap=100,
            strength="strong",
            max_lifetime_days=365,
            signer=Signer.ATTESTER_KEY,
            attester_form="locator",
            dedupe="attester",
            todo=(
                "get a countersign from an official node after an admin check"
                " (a voice check on Discord, or being a known tester)"
            ),
        ),
        KindRule(
            kind="onion",
            points=100,
            cap=100,
            strength="strong",
            max_lifetime_days=None,
            signer=Signer.ATTESTER_KEY,
            attester_form="locator",
            dedupe="evidence",
            todo="prove you own a Tor onion address",
        ),
        KindRule(
            kind="vouch",
            points=40,
            cap=100,
            strength="weak/medium",
            max_lifetime_days=365,
            signer=Signer.VOUCHER_ROOT_KEY,
            attester_form="ain",
            dedupe="attester",
            todo="ask REAL members who know you to vouch for you",
        ),
        KindRule(
            kind="linked_account",
            points=50,
            cap=75,
            strength="medium",
            max_lifetime_days=180,
            signer=Signer.ATTESTER_KEY,
            attester_form="locator",
            dedupe="evidence",
            todo=(
                "link an account you own (GitHub, Discord, Steam or a website) by"
                " posting a short message signed with your card key"
            ),
        ),
        KindRule(
            kind="play_history",
            points=50,
            cap=50,
            strength="medium",
            max_lifetime_days=180,
            signer=Signer.ATTESTER_KEY,
            attester_form="locator",
            dedupe="evidence",
            todo=(
                "play on an official place (first: OpenMAG's official game server)"
                f" for {PLAY_MIN_ACTIVE_MINUTES // 60} hours over"
                f" {PLAY_MIN_DISTINCT_DAYS} different days, with no abuse flags"
            ),
        ),
        KindRule(
            kind="passkey",
            points=25,
            cap=25,
            strength="weak",
            max_lifetime_days=None,
            signer=Signer.ATTESTER_KEY,
            attester_form="locator",
            dedupe="evidence",
            todo=(
                "hold your card key in a passkey (Windows Hello, a phone passkey or"
                " a security key) so it cannot be copied"
            ),
        ),
    )
}
"""The weights table. `tests_v1/test_anchors.py` asserts every combination
the rule names: one strong anchor alone, vouches x2 + passkey, linked account +
play history all reach `THRESHOLD`; one weak or medium anchor alone does not."""

COUNTERSIGN_CHECKS: frozenset[str] = frozenset(
    {"admin_review", "voice_check", "known_tester", "in_person"}
)
"""`countersign.evidence`: which admin check the node performed. Closed."""

PLAY_FLAGS: frozenset[str] = frozenset(
    {"cheating", "harassment", "griefing", "ban_evasion", "exploit"}
)
"""Abuse flags a place may record on a play event. Any flag in the window
means the place does not attest play history at all."""

REVOKE_REASONS: frozenset[str] = frozenset(
    {"expired", "abuse", "holder_request", "evidence_withdrawn", "attester_untrusted"}
)
"""`anchor_revoked.detail.reason`. Closed."""

VOUCH_ABUSE_EVENT = "vouch_abuse"
"""The trust event a voucher's row takes when a holder they vouched for is
revoked for abuse."""

VOUCH_ABUSE_DELTA = -3
"""What it costs. Three points is a rank tier at most trust levels."""

VOUCH_BAR_DAYS = 365
"""A voucher who took a `vouch_abuse` event in this window may not vouch."""

LINK_PROOF_HEADER = "aida-id link proof"
"""First line of the message a holder posts on a linked account."""

ONION_PROOF_MAX_AGE_SECONDS = 600
"""An onion proof older than ten minutes is refused (the v0 challenge TTL)."""

_SERVICE_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,31}\Z")
_ACCOUNT_RE = re.compile(r"\A[\x21-\x7e]{1,128}\Z")
_PLACE_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63}\Z")
_DAY_RE = re.compile(r"\A\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\Z")
_WEBAUTHN_PREFIX = "webauthn:"
_FORBIDDEN_SERVICES = frozenset({"email", "mailto", "phone", "tel", "sms"})
_MAX_CREDENTIAL_ID_BYTES = 128

_TABLE = "REAL is anchor points at or above the threshold, capped per kind"
_CLOSED_KIND = "the anchor kinds are closed at six"
_EVIDENCE = "each anchor kind has one evidence grammar"
_LIFETIME = "an anchor kind with a lifetime ceiling MUST expire within it"
_VERIFIES_FIRST = "an issuer verifies every anchor before it signs a card carrying it"
_NEVER_RAISES = "a verifier MUST NOT raise a card's stage"
_UNRESOLVED = "an anchor whose attester key cannot be resolved verifies nothing"


# --------------------------------------------------------------------------
# structure
# --------------------------------------------------------------------------


def require_kind(value: object, member: str = "kind") -> str:
    if not isinstance(value, str) or value not in RULES:
        raise EncodingError(
            f"{member} is {value!r}, not one of {list(KINDS)}", rule=_CLOSED_KIND
        )
    return value


def require_account(value: object, member: str = "evidence") -> str:
    """`<service>:<account>` for a linked account, never an email or a phone."""
    if not isinstance(value, str):
        raise EncodingError(f"{member} must be a string", rule=_EVIDENCE)
    service, separator, account = value.partition(":")
    if not separator or not _SERVICE_RE.match(service) or not _ACCOUNT_RE.match(account):
        raise EncodingError(
            f"{member} {value!r} is not '<service>:<account>' (a lowercase service"
            " name, then 1-128 printable characters with no spaces)",
            rule=_EVIDENCE,
        )
    if service in _FORBIDDEN_SERVICES:
        raise EncodingError(
            f"{member} names {service!r}; a card carries no email address and no"
            " phone number, as an anchor or otherwise",
            rule="what a card MUST NOT carry",
        )
    return value


def require_place(value: object, member: str = "place") -> str:
    """`<game>:<place>`, lowercase, e.g. `openmag:official`."""
    if not isinstance(value, str) or not _PLACE_RE.match(value):
        raise EncodingError(
            f"{member} {value!r} is not '<game>:<place>' in lowercase", rule=_EVIDENCE
        )
    return value


def passkey_evidence(credential_id: bytes) -> str:
    """The evidence string for a WebAuthn credential: its id, base64url."""
    if not isinstance(credential_id, (bytes, bytearray)):
        raise EncodingError("a credential id is bytes", rule=_EVIDENCE)
    if not 16 <= len(credential_id) <= _MAX_CREDENTIAL_ID_BYTES:
        raise EncodingError(
            f"a credential id is 16-{_MAX_CREDENTIAL_ID_BYTES} bytes here, got"
            f" {len(credential_id)}",
            rule=_EVIDENCE,
        )
    return _WEBAUTHN_PREFIX + keys.b64u_encode(bytes(credential_id))


def _require_passkey(value: object, member: str) -> str:
    if not isinstance(value, str) or not value.startswith(_WEBAUTHN_PREFIX):
        raise EncodingError(
            f"{member} {value!r} is not 'webauthn:<credential id, base64url>'",
            rule=_EVIDENCE,
        )
    body = value[len(_WEBAUTHN_PREFIX) :]
    try:
        raw = keys.b64u_decode(body, expect=_decoded_length(body))
    except (AidaIdError, ValueError):
        raise EncodingError(
            f"{member} carries a credential id that is not canonical base64url",
            rule=_EVIDENCE,
        ) from None
    if passkey_evidence(raw) != value:
        raise EncodingError(f"{member} is not canonical", rule=_EVIDENCE)
    return value


def _decoded_length(body: str) -> int:
    remainder = len(body) % 4
    if remainder == 1:
        raise ValueError("impossible base64url length")
    return len(body) // 4 * 3 + {0: 0, 2: 1, 3: 2}[remainder]


def require_evidence(kind: str, value: object, member: str = "evidence") -> str:
    """The evidence member against its kind's grammar. Never repaired."""
    if kind == "countersign":
        if not isinstance(value, str) or value not in COUNTERSIGN_CHECKS:
            raise EncodingError(
                f"{member} is {value!r}, not one of {sorted(COUNTERSIGN_CHECKS)}",
                rule=_EVIDENCE,
            )
        return value
    if kind == "onion":
        locator = card_mod.require_issuer(value, member)
        if not card_mod.is_onion_issuer(locator):
            raise EncodingError(
                f"{member} is not a v3 onion address", rule=_EVIDENCE
            )
        card_mod.onion_public_key(locator)  # checksum and version byte
        return locator
    if kind == "vouch":
        return card_mod.require_ed25519(value, member)
    if kind == "linked_account":
        return require_account(value, member)
    if kind == "play_history":
        return require_place(value, member)
    if kind == "passkey":
        return _require_passkey(value, member)
    raise EncodingError(f"{member}: unknown kind {kind!r}", rule=_CLOSED_KIND)


def require_anchor(value: object, where: str = "anchor") -> dict[str, Any]:
    """One anchor object, structurally: members, grammar, lifetime. No crypto.

    Unknown members are preserved and inert, exactly as on a device or a
    channel entry; the seven defined ones are REQUIRED.
    """
    if not isinstance(value, Mapping):
        raise MemberSetError(f"{where} is a JSON object", rule="the anchor object")
    missing = [name for name in ANCHOR_MEMBERS if name not in value]
    if missing:
        raise MemberSetError(f"{where} is missing {missing}", rule="the anchor object")
    kind = require_kind(value["kind"], f"{where}.kind")
    rule = RULES[kind]
    if rule.attester_form == "ain":
        card_mod.require_ain(value["attester"], f"{where}.attester")
    else:
        card_mod.require_issuer(value["attester"], f"{where}.attester")
    card_mod.require_fingerprint(value["key_id"], f"{where}.key_id")
    require_evidence(kind, value["evidence"], f"{where}.evidence")
    verified = require_canonical_ts(value["verified_at"], f"{where}.verified_at")
    expires = card_mod.require_optional_ts(value["expires_at"], f"{where}.expires_at")
    card_mod.require_signature_shape(value["sig"], f"{where}.sig")
    if expires and duration_seconds(verified, expires) <= 0:
        raise EncodingError(
            f"{where}.expires_at is not after verified_at", rule=_LIFETIME
        )
    if rule.needs_expiry:
        if not expires:
            raise EncodingError(
                f"{where}: a {kind} anchor MUST expire, within"
                f" {rule.max_lifetime_days} days",
                rule=_LIFETIME,
            )
        if duration_seconds(verified, expires) > rule.max_lifetime_days * 86_400:
            raise EncodingError(
                f"{where}: a {kind} anchor lives at most {rule.max_lifetime_days}"
                " days",
                rule=_LIFETIME,
            )
    if kind == "vouch" and value["key_id"] != keys.fingerprint(value["evidence"]):
        raise EncodingError(
            f"{where}.key_id is not the fingerprint of the voucher's root key",
            rule="a key_id is the fingerprint of its own public key",
        )
    if kind != "vouch" and card_mod.is_onion_issuer(value["attester"]):
        expected = keys.fingerprint(card_mod.onion_public_key(value["attester"]))
        if value["key_id"] != expected:
            raise EncodingError(
                f"{where}.key_id is not the fingerprint of the key its onion"
                " attester's address encodes",
                rule="a Tor v3 address is self-certifying",
            )
    return dict(value)


def require_anchors(value: object, where: str = "payload.anchors") -> list[dict[str, Any]]:
    """The `anchors` array: a list, at most `MAX_ANCHORS`, each entry valid,
    and no natural key twice (one anchor per kind, attester and evidence)."""
    if not isinstance(value, list):
        raise MemberSetError(
            f"{where} is an array, got {type(value).__name__}", rule="the card payload"
        )
    if len(value) > MAX_ANCHORS:
        raise MemberSetError(
            f"{where} carries {len(value)} entries, over the {MAX_ANCHORS}-entry cap",
            rule="a verifier bounds the entries it walks",
        )
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for index, entry in enumerate(value):
        anchor = require_anchor(entry, f"{where}[{index}]")
        key = natural_key(anchor)
        if key in seen:
            raise MemberSetError(
                f"{where}[{index}] repeats the anchor {key}",
                rule="one anchor per kind, attester and evidence",
            )
        seen.add(key)
        entries.append(anchor)
    return entries


def natural_key(anchor: Mapping[str, Any]) -> tuple[str, str, str]:
    """`(kind, attester, evidence)`: how an anchor is named in a revocation."""
    return (anchor["kind"], anchor["attester"], anchor["evidence"])


def _dedupe_key(anchor: Mapping[str, Any]) -> tuple[str, str]:
    rule = RULES[anchor["kind"]]
    return (anchor["kind"], anchor["attester"] if rule.dedupe == "attester" else anchor["evidence"])


def sort_anchors(anchors: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The order an issuer writes them in, so an unchanged reissue is unchanged bytes."""
    return sorted(
        (dict(a) for a in anchors),
        key=lambda a: (a["verified_at"], a["kind"], a["attester"], a["evidence"]),
    )


# --------------------------------------------------------------------------
# signing and verifying one anchor
# --------------------------------------------------------------------------


def anchor_statement(
    anchor: Mapping[str, Any], *, ain: str, issuer: str, root_key: str
) -> dict[str, Any]:
    """The nine members the attester signs, taken from the anchor and the card."""
    return {
        "ain": card_mod.require_ain(ain),
        "issuer": card_mod.require_issuer(issuer),
        "root_key": card_mod.require_ed25519(root_key, "root_key"),
        "kind": anchor["kind"],
        "attester": anchor["attester"],
        "key_id": anchor["key_id"],
        "evidence": anchor["evidence"],
        "verified_at": anchor["verified_at"],
        "expires_at": anchor["expires_at"],
    }


def _expiry(verified_at: str, kind: str, lifetime_days: int | None) -> str:
    rule = RULES[kind]
    if lifetime_days is None:
        lifetime_days = rule.max_lifetime_days
    if lifetime_days is None:
        return ""
    if rule.max_lifetime_days is not None and lifetime_days > rule.max_lifetime_days:
        raise PolicyError(
            f"a {kind} anchor lives at most {rule.max_lifetime_days} days, not"
            f" {lifetime_days}",
            rule=_LIFETIME,
        )
    if lifetime_days <= 0:
        raise PolicyError("an anchor lifetime is a positive number of days", rule=_LIFETIME)
    return format_ts(parse_ts(verified_at) + timedelta(days=lifetime_days))


def make_anchor(
    signing_key: keys.SigningKey,
    *,
    kind: str,
    attester: str,
    evidence: str,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    """Sign one anchor. The kind-specific ceremonies below call this after
    their own check; calling it directly is asserting that check was done.

    `lifetime_days` defaults to the kind's ceiling (none for `onion` and
    `passkey`). A lifetime over the ceiling is refused, not clamped.
    """
    kind = require_kind(kind)
    rule = RULES[kind]
    verified = require_canonical_ts(verified_at, "verified_at") if verified_at else now_ts()
    anchor = {
        "kind": kind,
        "attester": attester,
        "key_id": signing_key.fingerprint,
        "evidence": evidence,
        "verified_at": verified,
        "expires_at": _expiry(verified, kind, lifetime_days),
        "sig": keys.b64u_encode(bytes(keys.SIGNATURE_BYTES)),
    }
    if kind == "vouch" and signing_key.public_key != evidence:
        raise SignatureError(
            "a vouch is signed by the voucher's own root key, which is its evidence",
            rule=_VERIFIES_FIRST,
        )
    if kind != "vouch" and card_mod.is_onion_issuer(attester):
        if signing_key.public_key != card_mod.onion_public_key(attester):
            raise SignatureError(
                "an onion attester signs with the key its address encodes",
                rule="a Tor v3 address is self-certifying",
            )
    require_anchor(anchor)  # the writer runs the reader's structural predicate
    statement = anchor_statement(anchor, ain=ain, issuer=issuer, root_key=root_key)
    anchor["sig"] = signing_key.sign(TAG_ANCHOR, statement, signer=rule.signer)
    return anchor


AttesterResolver = Callable[[str], "card_mod.IssuerKeySet | None"]
"""Resolve an attester locator to its key set (`card.IssuerResolver`'s shape)."""


def attester_public_key(
    anchor: Mapping[str, Any], resolver: AttesterResolver | None
) -> str:
    """The key an anchor's `sig` must verify under, selected by `key_id`.

    A vouch carries it (`evidence`); an onion attester's address encodes it;
    an https attester's comes from its key set, by `key_id` and never by
    trial, and the key must not be revoked and must cover `verified_at`.
    Anything unresolvable is a refusal, never a pass.
    """
    if anchor["kind"] == "vouch":
        return anchor["evidence"]
    attester = anchor["attester"]
    if card_mod.is_onion_issuer(attester):
        return card_mod.onion_public_key(attester)
    key_set = resolver(attester) if resolver is not None else None
    if key_set is None:
        raise PolicyError(
            f"no key set was resolved for the attester {attester}", rule=_UNRESOLVED
        )
    key = key_set.select(anchor["key_id"])
    if key is None:
        raise PolicyError(
            f"{attester} publishes no key {anchor['key_id']}", rule=_UNRESOLVED
        )
    if key.status == "revoked":
        raise SignatureError(
            f"{attester}'s key {key.key_id} is revoked and verifies nothing",
            rule="a revoked key verifies nothing, ever",
        )
    if not key.covers(anchor["verified_at"]):
        raise SignatureError(
            f"{attester}'s key {key.key_id} did not cover {anchor['verified_at']}",
            rule="a signature falls inside its key's validity window",
        )
    return key.public_key


def verify_anchor(
    anchor: Mapping[str, Any],
    *,
    ain: str,
    issuer: str,
    root_key: str,
    resolver: AttesterResolver | None = None,
) -> dict[str, Any]:
    """Verify one anchor's structure and signature, or raise. Returns it."""
    checked = require_anchor(anchor)
    public = attester_public_key(checked, resolver)
    if keys.fingerprint(public) != checked["key_id"]:
        raise SignatureError(
            "the anchor's key_id is not the fingerprint of the key it names",
            rule="key selection is by key_id, never by trial",
        )
    statement = anchor_statement(checked, ain=ain, issuer=issuer, root_key=root_key)
    if not keys.verify(
        public, checked["sig"], TAG_ANCHOR, statement, signer=RULES[checked["kind"]].signer
    ):
        raise SignatureError(
            f"the {checked['kind']} anchor from {checked['attester']} does not verify",
            rule="an anchor is a signed statement by its attester",
        )
    if checked["kind"] == "vouch" and (
        checked["attester"] == ain or checked["evidence"] == root_key
    ):
        raise PolicyError(
            "a holder cannot vouch for themself", rule="a vouch is someone else's word"
        )
    return checked


# --------------------------------------------------------------------------
# scoring
# --------------------------------------------------------------------------

Revocations = Mapping[tuple[str, str, str], str]
"""Natural key -> `revoked_at`. An anchor verified at or before the instant
its natural key was revoked does not count; one re-attested later does."""


@dataclass(frozen=True)
class AnchorScore:
    """What a card's anchors are worth at one instant."""

    total: int
    by_kind: Mapping[str, int]
    counted: tuple[Mapping[str, Any], ...]
    ignored: tuple[tuple[Mapping[str, Any], str], ...] = ()
    threshold: int = THRESHOLD

    @property
    def real(self) -> bool:
        return self.total >= self.threshold

    @property
    def stage(self) -> str:
        return "real" if self.real else "verified"

    @property
    def needed(self) -> int:
        return max(0, self.threshold - self.total)

    def room(self, kind: str) -> int:
        """How many more points anchors of `kind` could add before their cap."""
        return RULES[require_kind(kind)].cap - self.by_kind.get(kind, 0)


def _revoked(anchor: Mapping[str, Any], revoked: Revocations | None) -> bool:
    if not revoked:
        return False
    at = revoked.get(natural_key(anchor))
    return at is not None and duration_seconds(anchor["verified_at"], at) >= 0


def score(
    anchors: Sequence[Mapping[str, Any]],
    *,
    at: str,
    ain: str,
    root_key: str,
    revoked: Revocations | None = None,
) -> AnchorScore:
    """Score already-validated anchors at the instant `at`.

    An anchor counts while `verified_at <= at < expires_at` (no skew allowance:
    a tolerance that widens a window MUST NOT widen a grant), it is not
    revoked, and it is not the holder vouching for themself. Anchors of one
    kind count once per attester (`countersign`, `vouch`) or once per evidence
    (the rest), and each kind's total stops at its cap.
    """
    instant = require_canonical_ts(at, "at")
    counted: list[Mapping[str, Any]] = []
    ignored: list[tuple[Mapping[str, Any], str]] = []
    seen: set[tuple[str, str]] = set()
    raw: dict[str, int] = {kind: 0 for kind in KINDS}
    for anchor in anchors:
        kind = anchor["kind"]
        if duration_seconds(anchor["verified_at"], instant) < 0:
            ignored.append((anchor, "not yet verified at this instant"))
            continue
        if anchor["expires_at"] and duration_seconds(anchor["expires_at"], instant) >= 0:
            ignored.append((anchor, "expired"))
            continue
        if _revoked(anchor, revoked):
            ignored.append((anchor, "revoked"))
            continue
        if kind == "vouch" and (anchor["attester"] == ain or anchor["evidence"] == root_key):
            ignored.append((anchor, "a holder cannot vouch for themself"))
            continue
        key = _dedupe_key(anchor)
        if key in seen:
            ignored.append((anchor, "already counted for this attester or evidence"))
            continue
        seen.add(key)
        counted.append(anchor)
        raw[kind] += RULES[kind].points
    by_kind = {kind: min(points, RULES[kind].cap) for kind, points in raw.items() if points}
    return AnchorScore(
        total=sum(by_kind.values()),
        by_kind=by_kind,
        counted=tuple(counted),
        ignored=tuple(ignored),
    )


def score_payload(
    payload: Mapping[str, Any], *, at: str, revoked: Revocations | None = None
) -> AnchorScore:
    """`score` over a card payload's own `anchors` (empty if it has none)."""
    anchors = require_anchors(payload.get("anchors", []))
    return score(
        anchors, at=at, ain=payload["ain"], root_key=payload["root_key"], revoked=revoked
    )


def has_anchors(payload: Mapping[str, Any]) -> bool:
    """True for a card minted under the anchor rule, even with an empty list."""
    return isinstance(payload, Mapping) and "anchors" in payload


def effective_stage(
    payload: Mapping[str, Any], *, at: str, revoked: Revocations | None = None
) -> str:
    """The stage every reader acts on.

    * no `anchors` member: the onion-era card, read as the issuer asserted it;
    * `stage: "verified"`: verified, whatever it carries (a verifier never raises);
    * `stage: "real"` with `anchors`: real only while the anchors still score
      at least `THRESHOLD` at `at` -- an expiry or a known revocation drops it.
    """
    asserted = card_mod.require_stage(payload.get("stage"))
    if not has_anchors(payload) or asserted != "real":
        return asserted
    return score_payload(payload, at=at, revoked=revoked).stage


# --------------------------------------------------------------------------
# the to-do list
# --------------------------------------------------------------------------


def todo(current: AnchorScore | None) -> list[str]:
    """What a holder could add to reach REAL, strongest anchor first.

    The first line says where the card stands; every following line is one
    anchor kind that still has room under its cap, with what it is worth. A
    card that is already REAL gets an empty list.
    """
    have = current.total if current is not None else 0
    if current is not None and current.real:
        return []
    lines = [
        f"earn REAL trust from anchors: you have {have} of {THRESHOLD} points;"
        " any of these adds to it"
    ]
    for kind in KINDS:
        rule = RULES[kind]
        room = rule.cap - (current.by_kind.get(kind, 0) if current is not None else 0)
        if room <= 0:
            continue
        if rule.cap > rule.points:
            worth = f"+{rule.points} each, up to {rule.cap}"
        else:
            worth = f"+{rule.points}"
        lines.append(f"{rule.todo} ({worth})")
    return lines


# --------------------------------------------------------------------------
# the six ceremonies
# --------------------------------------------------------------------------


def countersign(
    node_key: keys.SigningKey,
    *,
    attester: str,
    check: str,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    """An official node's countersign after an admin check (`COUNTERSIGN_CHECKS`)."""
    return make_anchor(
        node_key,
        kind="countersign",
        attester=attester,
        evidence=require_evidence("countersign", check),
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=verified_at,
        lifetime_days=lifetime_days,
    )


def link_statement(*, ain: str, issuer: str, root_key: str, account: str) -> dict[str, Any]:
    """What the holder signs and posts on an account they own."""
    return {
        "ain": card_mod.require_ain(ain),
        "issuer": card_mod.require_issuer(issuer),
        "root_key": card_mod.require_ed25519(root_key, "root_key"),
        "account": require_account(account, "account"),
    }


def link_proof_text(root_signing_key: keys.SigningKey, *, ain: str, issuer: str, account: str) -> str:
    """The message a holder posts: a header, the JCS statement, its signature.

    Keybase-style: anyone can fetch the post and check it against the card's
    `root_key` without asking the node.
    """
    statement = link_statement(
        ain=ain, issuer=issuer, root_key=root_signing_key.public_key, account=account
    )
    sig = root_signing_key.sign(TAG_LINK_PROOF, statement, signer=Signer.ROOT_KEY)
    return f"{LINK_PROOF_HEADER}\n{canonicalize(statement).decode('utf-8')}\n{sig}\n"


def verify_link_proof(
    text: str, *, ain: str, issuer: str, root_key: str, account: str
) -> None:
    """Check a fetched post. The proof must appear verbatim, three lines, in
    the fetched body; anything else around it (a gist's title, a profile's
    other text) is ignored. Raises on any mismatch."""
    import json

    if not isinstance(text, str):
        raise EncodingError("a link proof is text", rule=_EVIDENCE)
    lines = [line.strip() for line in text.splitlines()]
    try:
        start = lines.index(LINK_PROOF_HEADER)
        body, sig = lines[start + 1], lines[start + 2]
    except (ValueError, IndexError):
        raise EncodingError(
            f"no {LINK_PROOF_HEADER!r} block in the fetched text", rule=_EVIDENCE
        ) from None
    expected = link_statement(ain=ain, issuer=issuer, root_key=root_key, account=account)
    if body != canonicalize(expected).decode("utf-8"):
        try:
            posted = json.loads(body)
        except ValueError:
            posted = body
        raise SignatureError(
            f"the posted statement is {posted!r}, not this card's link to {account}",
            rule="a link proof names this card and this account",
        )
    if not keys.verify(root_key, sig, TAG_LINK_PROOF, expected, signer=Signer.ROOT_KEY):
        raise SignatureError(
            "the posted link proof does not verify under the card's root key",
            rule="a link proof is signed with the card key",
        )


def link_account(
    node_key: keys.SigningKey,
    *,
    attester: str,
    account: str,
    fetched_text: str,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    """A node that fetched the holder's post, checked it, and attests the link."""
    verify_link_proof(fetched_text, ain=ain, issuer=issuer, root_key=root_key, account=account)
    return make_anchor(
        node_key,
        kind="linked_account",
        attester=attester,
        evidence=account,
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=verified_at,
        lifetime_days=lifetime_days,
    )


def sign_vouch(
    voucher_root_key: keys.SigningKey,
    *,
    voucher_ain: str,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    """The voucher's wallet signs a vouch for the holder `(issuer, ain, root_key)`."""
    if card_mod.require_ain(voucher_ain) == card_mod.require_ain(ain):
        raise PolicyError(
            "a holder cannot vouch for themself", rule="a vouch is someone else's word"
        )
    return make_anchor(
        voucher_root_key,
        kind="vouch",
        attester=voucher_ain,
        evidence=voucher_root_key.public_key,
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=verified_at,
        lifetime_days=lifetime_days,
    )


def accept_vouch(
    anchor: Mapping[str, Any],
    *,
    voucher_payload: Mapping[str, Any],
    voucher_issuer: str,
    ain: str,
    issuer: str,
    root_key: str,
    at: str,
    barred: bool,
    voucher_revoked: Revocations | None = None,
) -> dict[str, Any]:
    """The node's check before a vouch enters a card or a chain.

    The voucher must be a member of this issuer whose own card (already
    verified by the caller) names the key that signed, and is REAL *now* by
    `effective_stage`. `barred` is `vouch_barred(...)`'s answer and is a
    required argument: whether this voucher may vouch is not a default.
    """
    checked = verify_anchor(anchor, ain=ain, issuer=issuer, root_key=root_key)
    if checked["kind"] != "vouch":
        raise PolicyError("accept_vouch takes a vouch", rule=_CLOSED_KIND)
    if card_mod.require_issuer(voucher_issuer) != card_mod.require_issuer(issuer):
        raise PolicyError(
            "a voucher is a member of the holder's own issuer",
            rule="the node that records a vouch can see the voucher's standing",
        )
    if voucher_payload.get("ain") != checked["attester"]:
        raise PolicyError("the voucher's card is for another AIN", rule=_VERIFIES_FIRST)
    if voucher_payload.get("root_key") != checked["evidence"]:
        raise SignatureError(
            "the vouch was not signed by the voucher card's current root key",
            rule=_VERIFIES_FIRST,
        )
    if effective_stage(voucher_payload, at=at, revoked=voucher_revoked) != "real":
        raise PolicyError(
            f"{checked['attester']} is not REAL, and only REAL members vouch",
            rule="REAL members sign that they know the holder",
        )
    if barred:
        raise PolicyError(
            f"{checked['attester']} vouched for a holder revoked for abuse within"
            f" {VOUCH_BAR_DAYS} days and may not vouch",
            rule="a vouch for an abuser costs the voucher",
        )
    return checked


def play_event(
    place_key: keys.SigningKey,
    *,
    ain: str,
    issuer: str,
    place: str,
    day: str,
    active_minutes: int,
    flags: Sequence[str] = (),
) -> dict[str, Any]:
    """One day of play, signed by the place (`aida-id.v1.play`)."""
    event = {
        "ain": card_mod.require_ain(ain),
        "issuer": card_mod.require_issuer(issuer),
        "place": require_place(place),
        "day": _require_day(day),
        "active_minutes": _require_minutes(active_minutes),
        "flags": _require_flags(flags),
    }
    return {"event": event, "sig": place_key.sign(TAG_PLAY, event, signer=Signer.ATTESTER_KEY)}


def _require_day(value: object) -> str:
    if not isinstance(value, str) or not _DAY_RE.match(value):
        raise EncodingError(f"day {value!r} is not YYYY-MM-DD", rule=_EVIDENCE)
    parse_ts(f"{value}T00:00:00Z")
    return value


def _require_minutes(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1440:
        raise EncodingError(
            f"active_minutes {value!r} is not an integer in [1, 1440]", rule=_EVIDENCE
        )
    return value


def _require_flags(value: object) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise EncodingError("flags is an array of strings", rule=_EVIDENCE)
    flags = list(value)
    unknown = [flag for flag in flags if flag not in PLAY_FLAGS]
    if unknown:
        raise EncodingError(
            f"flags {unknown} are not in {sorted(PLAY_FLAGS)}", rule=_EVIDENCE
        )
    if len(set(flags)) != len(flags):
        raise EncodingError("flags repeats a value", rule=_EVIDENCE)
    return sorted(flags)


@dataclass(frozen=True)
class PlayTally:
    active_minutes: int
    distinct_days: int
    flagged: tuple[str, ...]

    @property
    def enough(self) -> bool:
        return (
            not self.flagged
            and self.active_minutes >= PLAY_MIN_ACTIVE_MINUTES
            and self.distinct_days >= PLAY_MIN_DISTINCT_DAYS
        )


def tally_play(
    events: Sequence[Mapping[str, Any]],
    *,
    place_public_key: str,
    ain: str,
    issuer: str,
    place: str,
    at: str,
) -> PlayTally:
    """Verify every signed play event and add up the window before `at`.

    Every event must verify under the place's key and name this subject and
    this place; one that does not is a refusal of the whole tally, not a skip,
    because a tally with a forged day in it is a forged tally.
    """
    instant = parse_ts(require_canonical_ts(at, "at"))
    earliest = instant - timedelta(days=PLAY_WINDOW_DAYS)
    minutes = 0
    days: set[str] = set()
    flagged: list[str] = []
    for position, signed in enumerate(events):
        if not isinstance(signed, Mapping) or set(signed) != {"event", "sig"}:
            raise MemberSetError(
                f"play event {position} is not {{event, sig}}", rule=_EVIDENCE
            )
        event = signed["event"]
        if not keys.verify(
            place_public_key, signed["sig"], TAG_PLAY, event, signer=Signer.ATTESTER_KEY
        ):
            raise SignatureError(
                f"play event {position} does not verify under the place's key",
                rule="play history is recorded as signed events from the place",
            )
        if (event["ain"], event["issuer"], event["place"]) != (ain, issuer, place):
            raise PolicyError(
                f"play event {position} is for another subject or place",
                rule="play history is one subject at one place",
            )
        _require_day(event["day"])
        _require_minutes(event["active_minutes"])
        _require_flags(event["flags"])
        day = parse_ts(f"{event['day']}T00:00:00Z")
        if day < earliest.replace(hour=0, minute=0, second=0) or day > instant:
            continue
        if event["day"] in days:
            raise PolicyError(
                f"play event {position} repeats {event['day']}",
                rule="one signed play event per subject, place and day",
            )
        days.add(event["day"])
        minutes += event["active_minutes"]
        flagged.extend(event["flags"])
    return PlayTally(active_minutes=minutes, distinct_days=len(days), flagged=tuple(sorted(set(flagged))))


def play_history(
    place_key: keys.SigningKey,
    *,
    attester: str,
    place: str,
    events: Sequence[Mapping[str, Any]],
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    """The place attests play history once its own signed events add up."""
    stamp = require_canonical_ts(verified_at, "verified_at") if verified_at else now_ts()
    tally = tally_play(
        events,
        place_public_key=place_key.public_key,
        ain=ain,
        issuer=issuer,
        place=place,
        at=stamp,
    )
    if tally.flagged:
        raise PolicyError(
            f"the window carries abuse flags {list(tally.flagged)}; the place"
            " attests nothing",
            rule="play history counts only with no abuse flags",
        )
    if not tally.enough:
        raise PolicyError(
            f"{tally.active_minutes} active minutes over {tally.distinct_days} days;"
            f" needs {PLAY_MIN_ACTIVE_MINUTES} over {PLAY_MIN_DISTINCT_DAYS}",
            rule="enough active time over enough distinct days",
        )
    return make_anchor(
        place_key,
        kind="play_history",
        attester=attester,
        evidence=place,
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=stamp,
        lifetime_days=lifetime_days,
    )


def passkey(
    node_key: keys.SigningKey,
    *,
    attester: str,
    credential_id: bytes,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
) -> dict[str, Any]:
    """A node that ran a WebAuthn registration with user verification for
    this identity's key attests that the key is hardware-held. The WebAuthn
    ceremony itself is the node's (the browser's API, not this library's)."""
    return make_anchor(
        node_key,
        kind="passkey",
        attester=attester,
        evidence=passkey_evidence(credential_id),
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=verified_at,
    )


def onion_proof(onion_key: keys.SigningKey, *, onion: str, nonce: str, proved_at: str | None = None) -> dict[str, Any]:
    """The holder's answer to a node's nonce, signed by the onion address key.

    The same object and tag as an onion issuer's proof (§8.2.2, CA/B Forum
    Ballot 144): "the holder of this onion key answered this nonce at this
    instant" is one fact whoever is asking, so no new tag (§3.3).
    """
    locator = card_mod.require_issuer(onion, "onion")
    if onion_key.public_key != card_mod.onion_public_key(locator):
        raise SignatureError(
            "the onion proof is signed by the key the address encodes",
            rule="a Tor v3 address is self-certifying",
        )
    body = {
        "issuer": locator,
        "nonce": nonce,
        "proved_at": require_canonical_ts(proved_at, "proved_at") if proved_at else now_ts(),
    }
    return {"proof": body, "sig": onion_key.sign(TAG_ONION_PROOF, body, signer=Signer.ONION_ADDRESS_KEY)}


def onion(
    node_key: keys.SigningKey,
    *,
    attester: str,
    onion_address: str,
    proof: Mapping[str, Any],
    nonce: str,
    ain: str,
    issuer: str,
    root_key: str,
    verified_at: str | None = None,
) -> dict[str, Any]:
    """A node that minted `nonce`, got `proof` back, and attests the onion."""
    locator = require_evidence("onion", onion_address)
    if not isinstance(proof, Mapping) or set(proof) != {"proof", "sig"}:
        raise MemberSetError("an onion proof is {proof, sig}", rule=_EVIDENCE)
    body = proof["proof"]
    if body.get("issuer") != locator or body.get("nonce") != nonce:
        raise PolicyError(
            "the onion proof answers another address or another nonce",
            rule="the node's own nonce, for this address",
        )
    stamp = require_canonical_ts(verified_at, "verified_at") if verified_at else now_ts()
    age = duration_seconds(body["proved_at"], stamp)
    if not -300 <= age <= ONION_PROOF_MAX_AGE_SECONDS:
        raise PolicyError(
            f"the onion proof is {age}s old; it is good for {ONION_PROOF_MAX_AGE_SECONDS}s",
            rule="an onion challenge expires",
        )
    if not keys.verify(
        card_mod.onion_public_key(locator),
        proof["sig"],
        TAG_ONION_PROOF,
        body,
        signer=Signer.ONION_ADDRESS_KEY,
    ):
        raise SignatureError(
            "the onion proof does not verify under the key the address encodes",
            rule="a Tor v3 address is self-certifying",
        )
    return make_anchor(
        node_key,
        kind="onion",
        attester=attester,
        evidence=locator,
        ain=ain,
        issuer=issuer,
        root_key=root_key,
        verified_at=stamp,
    )


# --------------------------------------------------------------------------
# what an issuer does before it signs a card
# --------------------------------------------------------------------------


def check_for_mint(
    anchors: Sequence[Mapping[str, Any]],
    *,
    ain: str,
    issuer: str,
    root_key: str,
    issued_at: str,
    resolver: AttesterResolver | None,
) -> tuple[list[dict[str, Any]], AnchorScore]:
    """Every anchor verified, none from the future, sorted; and their score.

    Called by `card.mint` with the card's own members, so an issuer cannot sign
    a card whose anchors it has not checked (the issuer verifies before it
    signs), nor one whose `stage` disagrees with them (the writer runs the
    reader's predicate).
    """
    entries = require_anchors(list(anchors), "anchors")
    checked: list[dict[str, Any]] = []
    for index, anchor in enumerate(entries):
        if duration_seconds(anchor["verified_at"], issued_at) < 0:
            raise PolicyError(
                f"anchors[{index}] was verified after this card's issued_at",
                rule="an anchor in a card was verified before the card was issued",
            )
        try:
            checked.append(
                verify_anchor(anchor, ain=ain, issuer=issuer, root_key=root_key, resolver=resolver)
            )
        except AidaIdError as exc:
            raise type(exc)(f"anchors[{index}]: {exc.message}", rule=exc.rule) from None
    ordered = sort_anchors(checked)
    return ordered, score(ordered, at=issued_at, ain=ain, root_key=root_key)


# --------------------------------------------------------------------------
# ledger detail, and the vouch-abuse penalty
# --------------------------------------------------------------------------


def added_detail(
    anchor: Mapping[str, Any], *, issuer: str, root_key: str, after: AnchorScore
) -> dict[str, Any]:
    """`anchor_added.detail`, exact member set (§9.5)."""
    return {
        "issuer": card_mod.require_issuer(issuer),
        "root_key": root_key,
        "anchor": dict(anchor),
        "score": after.total,
        "stage": after.stage,
    }


def revoked_detail(
    anchor: Mapping[str, Any], *, reason: str, revoked_at: str, after: AnchorScore
) -> dict[str, Any]:
    """`anchor_revoked.detail`, exact member set (§9.5)."""
    if reason not in REVOKE_REASONS:
        raise PolicyError(
            f"reason {reason!r} is not one of {sorted(REVOKE_REASONS)}",
            rule="anchor_revoked.reason is closed",
        )
    return {
        "kind": anchor["kind"],
        "attester": anchor["attester"],
        "evidence": anchor["evidence"],
        "revoked_at": require_canonical_ts(revoked_at, "revoked_at"),
        "reason": reason,
        "score": after.total,
        "stage": after.stage,
    }


def vouchers_of(anchors: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    """The AINs that vouched in `anchors`, once each, in order."""
    seen: list[str] = []
    for anchor in anchors:
        if anchor.get("kind") == "vouch" and anchor["attester"] not in seen:
            seen.append(anchor["attester"])
    return tuple(seen)


def vouch_barred(trust_store: Any, *, issuer: str, voucher_ain: str, at: str) -> bool:
    """True if this voucher took a `vouch_abuse` event in the last `VOUCH_BAR_DAYS`."""
    instant = require_canonical_ts(at, "at")
    for event in trust_store.events(issuer, voucher_ain):
        if event.event != VOUCH_ABUSE_EVENT:
            continue
        age = duration_seconds(event.at, instant)
        if 0 <= age < VOUCH_BAR_DAYS * 86_400:
            return True
    return False


def penalize_vouchers(
    trust_store: Any,
    *,
    issuer: str,
    anchors: Sequence[Mapping[str, Any]],
    at: str,
) -> list[Any]:
    """Charge every voucher of a holder revoked for abuse. Returns the events.

    Each voucher's `(issuer, ain)` row moves by `VOUCH_ABUSE_DELTA`, provenance
    `automatic`; a clamped move is still recorded (§9.5), and the event is what
    `vouch_barred` reads. A voucher this verifier has no row for gets one first:
    the penalty is not a thing an absent row lets someone skip.
    """
    from .trust import AUTOMATIC  # trust imports card; this module is below it

    stamp = require_canonical_ts(at, "at")
    events = []
    for voucher in vouchers_of(anchors):
        if trust_store.row(issuer, voucher) is None:
            trust_store.open_row(issuer, voucher, now=stamp)
        _, event = trust_store.apply(
            issuer,
            voucher,
            event=VOUCH_ABUSE_EVENT,
            granted_by=AUTOMATIC,
            delta=VOUCH_ABUSE_DELTA,
            now=stamp,
        )
        events.append(event)
    return events


def weights_table() -> list[dict[str, Any]]:
    """The table as data, for a page or a document to render."""
    return [
        {
            "kind": rule.kind,
            "strength": rule.strength,
            "points": rule.points,
            "cap": rule.cap,
            "max_lifetime_days": rule.max_lifetime_days,
        }
        for rule in (RULES[kind] for kind in KINDS)
    ]


__all__ = [
    "ANCHOR_MEMBERS",
    "AnchorScore",
    "AttesterResolver",
    "COUNTERSIGN_CHECKS",
    "KINDS",
    "KindRule",
    "LINK_PROOF_HEADER",
    "MAX_ANCHORS",
    "PLAY_FLAGS",
    "PLAY_MIN_ACTIVE_MINUTES",
    "PLAY_MIN_DISTINCT_DAYS",
    "PLAY_WINDOW_DAYS",
    "PlayTally",
    "REVOKE_REASONS",
    "RULES",
    "Revocations",
    "STATEMENT_MEMBERS",
    "THRESHOLD",
    "VOUCH_ABUSE_DELTA",
    "VOUCH_ABUSE_EVENT",
    "VOUCH_BAR_DAYS",
    "accept_vouch",
    "added_detail",
    "anchor_statement",
    "attester_public_key",
    "check_for_mint",
    "countersign",
    "effective_stage",
    "has_anchors",
    "link_account",
    "link_proof_text",
    "link_statement",
    "make_anchor",
    "natural_key",
    "onion",
    "onion_proof",
    "passkey",
    "passkey_evidence",
    "penalize_vouchers",
    "play_event",
    "play_history",
    "require_account",
    "require_anchor",
    "require_anchors",
    "require_evidence",
    "require_kind",
    "require_place",
    "revoked_detail",
    "score",
    "score_payload",
    "sign_vouch",
    "sort_anchors",
    "tally_play",
    "todo",
    "verify_anchor",
    "verify_link_proof",
    "vouch_barred",
    "vouchers_of",
    "weights_table",
]
