"""
The AIDA-ID v1 domain-separation registry.

Every signature in the system is over `UTF8(tag) || 0x00 || JCS(object)`.
No signature exists without a tag, no tag covers two message shapes, and no
module may reach the signing bytes by any other route -- which is why
`signing_bytes` is the only constructor here and why nothing public accepts
raw bytes to sign.

Seventeen signature tags and three non-signature domain labels. The tables
are complete for v1: a new signed object type, or a new message shape for an
existing tag, needs a new tag and a specification version bump. An
implementation MUST reject a signature it cannot attribute to exactly one
row, and MUST know from context alone which tag it expects.

Member sets are closed. A signed object whose member set is not byte-exactly
its row is rejected even when the signature verifies, because a valid
signature over the wrong shape is exactly the cross-protocol confusion the
registry exists to make unconstructible. The card is the one row that
extends: unknown members are preserved verbatim and covered by the issuer's
signature, so the row records what a card MUST carry rather than all it may.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from .errors import MemberSetError, PolicyError
from .jcs import canonicalize

TAG_CARD = "aida-id.v1.card"
TAG_BINDING = "aida-id.v1.binding"
TAG_OFFER = "aida-id.v1.offer"
TAG_DEVICE = "aida-id.v1.device"
TAG_DEVICE_REVOKE = "aida-id.v1.device_revoke"
TAG_CLAIM = "aida-id.v1.claim"
TAG_LOGIN = "aida-id.v1.login"
TAG_AGREEMENT = "aida-id.v1.agreement"
TAG_GUARDIANS = "aida-id.v1.guardians"
TAG_REBIND = "aida-id.v1.rebind"
TAG_CANCEL = "aida-id.v1.cancel"
TAG_LEDGER = "aida-id.v1.ledger"
TAG_CHECKPOINT = "aida-id.v1.checkpoint"
TAG_KEYCHAIN = "aida-id.v1.keychain"
TAG_KEYCHAIN_CHECKPOINT = "aida-id.v1.keychain_checkpoint"
TAG_RECEIPT = "aida-id.v1.receipt"
TAG_ONION_PROOF = "aida-id.v1.onion_proof"

LABEL_FPR = "aida-id.v1.fpr"
LABEL_CLAIM_CODE = "aida-id.v1.claim-code"
LABEL_SESSION = "aida-msg.v1.session"

SEPARATOR = b"\x00"


class Signer(str, Enum):
    """The key role a row's signature must be attributed to."""

    ISSUER_KEY = "issuer key"
    PRIOR_ISSUER_KEY = "the issuer key active immediately before the block"
    VERIFIER_ISSUER_KEY = "the minting verifier's own issuer-form key"
    ROOT_KEY = "root key"
    NEW_ROOT_KEY = "the new root key, as proof of possession"
    DEVICE_KEY = "device key"
    GUARDIAN_ROOT_KEY = "a guardian's own root key"
    ONION_ADDRESS_KEY = "the key the onion address encodes"


@dataclass(frozen=True)
class TagRow:
    """One row of the signature-tag registry.

    Every member of this row is read by code except `purpose` and `section`,
    and those two are documentation *by design*: `purpose` is the sentence that
    says what a verifier is deciding, `section` is the charter clause it comes
    from, and neither is a constraint an implementation could enforce. They are
    checked for being non-empty by the suite so a new row cannot arrive
    unattributed. Every other member governs: `signers` by `check_signer`,
    `members`, `closed`, `forbidden` and `literals` by `check_members`, and
    `tag` by `row`. A registry column that is written and never read is how a
    second signer role gets added to a path nobody re-checks.
    """

    tag: str
    signers: tuple[Signer, ...]
    members: tuple[str, ...]
    purpose: str
    section: str
    closed: bool = True
    forbidden: tuple[str, ...] = ()
    literals: Mapping[str, str] = field(default_factory=dict)

    @property
    def member_set(self) -> frozenset[str]:
        return frozenset(self.members)


@dataclass(frozen=True)
class LabelRow:
    """One row of the hash/AEAD domain-label table. Never a signature."""

    label: str
    purpose: str
    section: str


_ROWS: tuple[TagRow, ...] = (
    TagRow(
        tag=TAG_CARD,
        signers=(Signer.ISSUER_KEY,),
        members=("card", "alg", "issuer", "issuer_key_id", "payload"),
        purpose="the card envelope, everything except `signature`",
        section="4",
        closed=False,
        forbidden=("signature",),
    ),
    TagRow(
        tag=TAG_BINDING,
        signers=(Signer.ROOT_KEY,),
        members=("ain", "issuer", "root_key", "generation", "bound_at"),
        purpose="the holder's half of the dual-signed identity: this root key owns this AIN",
        section="6",
    ),
    TagRow(
        tag=TAG_OFFER,
        signers=(Signer.ISSUER_KEY,),
        members=(
            "ain",
            "issuer",
            "root_key",
            "generation",
            "bound_at",
            "expires_at",
            "code_id",
        ),
        purpose="the issuer's phase-1 offer, so a wallet never binds over transport-supplied data",
        section="6.6",
    ),
    TagRow(
        tag=TAG_DEVICE,
        signers=(Signer.ROOT_KEY,),
        members=("ain", "issuer", "id", "sign_key", "dh_key", "added_at"),
        purpose="the root key attests a device's signing and key-agreement keys",
        section="5.4",
    ),
    TagRow(
        tag=TAG_DEVICE_REVOKE,
        signers=(Signer.ROOT_KEY, Signer.DEVICE_KEY),
        members=("ain", "issuer", "target_device_id", "nonce", "requested_at"),
        purpose="authenticated revocation of one device, by the root key or an unrevoked non-target device key",
        section="5.5.2",
    ),
    TagRow(
        tag=TAG_CLAIM,
        signers=(Signer.ROOT_KEY,),
        members=("claim_code", "issuer", "root_key", "requested_at"),
        purpose="enrollment redemption, bound to an issuer so a code is not portable between them",
        section="6.4",
    ),
    TagRow(
        tag=TAG_LOGIN,
        signers=(Signer.DEVICE_KEY,),
        members=("nonce", "audience", "issuer", "ain", "device_id", "signed_at"),
        purpose="the wallet's challenge response; the subject pair is reachable from the signed bytes alone",
        section="7.4.1",
    ),
    TagRow(
        tag=TAG_AGREEMENT,
        signers=(Signer.ROOT_KEY,),
        members=("type", "ain", "issuer", "agreement_id", "doc_sha256", "signed_at"),
        purpose="provable acceptance of an exact document, typed so it cannot double as a policy",
        section="8.6.2",
        literals={"type": "agreement"},
    ),
    TagRow(
        tag=TAG_GUARDIANS,
        signers=(Signer.ROOT_KEY,),
        members=(
            "ain",
            "issuer",
            "policy_seq",
            "threshold",
            "n",
            "effective_at",
            "policy_hash",
        ),
        purpose="the public guardian-policy statement; the membership stays behind policy_hash",
        section="10.3.2",
    ),
    TagRow(
        tag=TAG_REBIND,
        signers=(Signer.GUARDIAN_ROOT_KEY, Signer.NEW_ROOT_KEY),
        members=(
            "ain",
            "issuer",
            "new_root_key",
            "generation",
            "requested_at",
            "expires_at",
            "recovery_id",
        ),
        purpose="a guardian approval, scoped to one issuer and one recovery so it cannot be harvested",
        section="10.4",
    ),
    TagRow(
        tag=TAG_CANCEL,
        signers=(Signer.DEVICE_KEY, Signer.GUARDIAN_ROOT_KEY),
        members=("ain", "issuer", "recovery_id", "cancelled_at", "nonce"),
        purpose="a signed veto of a pending recovery or policy publication, never a bearer token",
        section="10.5.3",
    ),
    TagRow(
        tag=TAG_LEDGER,
        signers=(Signer.ISSUER_KEY,),
        members=("index", "ain", "issuer_key_id", "event", "detail", "ts", "prev_hash"),
        purpose="a per-AIN chain block, so the chain constrains its own owner",
        section="9.3",
    ),
    TagRow(
        tag=TAG_CHECKPOINT,
        signers=(Signer.ISSUER_KEY,),
        members=("ain", "index", "issuer", "issuer_key_id", "tip_hash", "ts"),
        purpose="a signed commitment to a chain prefix, which is what makes truncation detectable",
        section="9.9",
    ),
    TagRow(
        tag=TAG_KEYCHAIN,
        signers=(Signer.PRIOR_ISSUER_KEY,),
        members=(
            "index",
            "subject",
            "issuer_key_id",
            "event",
            "detail",
            "ts",
            "prev_hash",
        ),
        purpose="an issuer key-history block; old key signs new, and the subject is a locator not an AIN",
        section="8.2.3",
    ),
    TagRow(
        tag=TAG_KEYCHAIN_CHECKPOINT,
        signers=(Signer.ISSUER_KEY,),
        members=("subject", "index", "issuer_key_id", "tip_hash", "ts"),
        purpose="a signed commitment to a key-history prefix, published beside the well-known document",
        section="8.2.3",
    ),
    TagRow(
        tag=TAG_RECEIPT,
        signers=(Signer.VERIFIER_ISSUER_KEY,),
        members=(
            "ain",
            "issuer",
            "audience",
            "device_id",
            "stage",
            "trust",
            "rank",
            "issued_at",
            "expires_at",
        ),
        purpose="the node-local login record; `issuer` names the card issuer and is not the signer",
        section="7.6",
    ),
    TagRow(
        tag=TAG_ONION_PROOF,
        signers=(Signer.ONION_ADDRESS_KEY,),
        members=("issuer", "nonce", "proved_at"),
        purpose="ownership of an onion locator proved against the key the address encodes, not by a fetch",
        section="8.2.2",
    ),
)

_LABEL_ROWS: tuple[LabelRow, ...] = (
    LabelRow(
        label=LABEL_FPR,
        purpose="key fingerprint preimage, over the raw 32 key bytes",
        section="4.11",
    ),
    LabelRow(
        label=LABEL_CLAIM_CODE,
        purpose="`code_id` claim-store index, over the normalized claim code",
        section="6.3",
    ),
    LabelRow(
        label=LABEL_SESSION,
        purpose="AEAD associated data for a messaging session",
        section="11.4.3",
    ),
)

REGISTRY: Mapping[str, TagRow] = {row.tag: row for row in _ROWS}
DOMAIN_LABELS: Mapping[str, LabelRow] = {row.label: row for row in _LABEL_ROWS}
SIGNATURE_TAGS: tuple[str, ...] = tuple(REGISTRY)


def row(tag: str) -> TagRow:
    """Return the registry row for `tag`, or refuse an unattributable tag."""
    try:
        return REGISTRY[tag]
    except (KeyError, TypeError):
        raise PolicyError(
            f"{tag!r} is not one of the {len(REGISTRY)} v1 signature tags",
            rule="a signature MUST be attributable to exactly one registry row",
        ) from None


def check_members(tag: str, obj: Any) -> None:
    """Enforce the closed member set (and required members) of `tag`'s row."""
    registry_row = row(tag)
    if not isinstance(obj, dict):
        raise MemberSetError(
            f"a {tag} object must be a JSON object, got {type(obj).__name__}",
            rule=f"closed member set of {tag}",
        )
    present = frozenset(obj)
    if registry_row.closed:
        expected = registry_row.member_set
        if present != expected:
            missing = sorted(expected - present)
            extra = sorted(present - expected)
            raise MemberSetError(
                f"{tag} member set is not its registry row"
                f" (missing: {missing or 'none'}; unregistered: {extra or 'none'})",
                rule=f"closed member set of {tag}",
            )
    else:
        missing = sorted(registry_row.member_set - present)
        if missing:
            raise MemberSetError(
                f"{tag} is missing required members: {missing}",
                rule=f"required members of {tag}",
            )
        forbidden = sorted(present & frozenset(registry_row.forbidden))
        if forbidden:
            raise MemberSetError(
                f"{tag} signing input must not carry {forbidden}",
                rule=f"the signed region of {tag}",
            )
    for member, literal in registry_row.literals.items():
        if obj.get(member) != literal:
            raise MemberSetError(
                f"{tag} requires {member!r} to be the literal {literal!r},"
                f" got {obj.get(member)!r}",
                rule=f"fixed literal {member} of {tag}",
            )


def check_signer(tag: str, *signers: Signer) -> None:
    """Refuse a signature the tag's registry row does not attribute to these roles.

    Raises `PolicyError` when `signers` is empty or is not a subset of the
    row's. The `signers` column was written for every row and read by exactly
    one function, so on nine paths it governed and on roughly twenty it was
    documentation -- the same latent condition that produced F3, where a
    registry column stops being load-bearing the moment a second role is added
    to a path nobody re-checked.

    An empty role set is a refusal, not a pass. `keys.verify` and
    `SigningKey.sign` take the role as a *required keyword-only* argument for
    the same reason: a check that can be omitted at the twenty-first call site
    is standing rule 1's exact defect, the omitted argument removing the check,
    in the module whose registry row this exists to make load-bearing.

    A bare string is refused even when it equals a member's value. `Signer` is
    a `str` enum, so `"issuer key" in row.signers` is True; accepting that
    would let a caller that never imported `Signer` pass a value it invented.
    """
    registry_row = row(tag)
    if not signers:
        raise PolicyError(
            f"a {tag} signature must name the key role it is attributed to;"
            f" the row names {[member.name for member in registry_row.signers]}",
            rule=f"the signer roles of {tag}",
        )
    for candidate in signers:
        if not isinstance(candidate, Signer):
            raise PolicyError(
                f"a signer role is a tags.Signer, got {candidate!r}",
                rule=f"the signer roles of {tag}",
            )
    unnamed = [member.name for member in signers if member not in registry_row.signers]
    if unnamed:
        raise PolicyError(
            f"{tag} is not signed by {unnamed}; its row names"
            f" {[member.name for member in registry_row.signers]}",
            rule=f"the signer roles of {tag}",
        )


def signing_bytes(tag: str, obj: Any) -> bytes:
    """Return `UTF8(tag) || 0x00 || JCS(obj)` after checking the member set."""
    check_members(tag, obj)
    return tag.encode("utf-8") + SEPARATOR + canonicalize(obj)


def label_preimage(label: str, payload: bytes | str | dict[str, Any] | list) -> bytes:
    """
    Return `UTF8(label) || 0x00 || payload` for a hash or AEAD domain label.

    These three labels are never signature inputs. A mapping or list payload
    is canonicalized; a string is encoded UTF-8; raw bytes (the fingerprint
    preimage's 32 key bytes) pass through.
    """
    if label not in DOMAIN_LABELS:
        raise PolicyError(
            f"{label!r} is not one of the {len(DOMAIN_LABELS)} v1 domain labels",
            rule="a domain label MUST be attributable to exactly one registry row",
        )
    if isinstance(payload, (bytes, bytearray)):
        body = bytes(payload)
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = canonicalize(payload)
    return label.encode("utf-8") + SEPARATOR + body


__all__ = [
    "Signer",
    "TagRow",
    "LabelRow",
    "REGISTRY",
    "DOMAIN_LABELS",
    "SIGNATURE_TAGS",
    "SEPARATOR",
    "row",
    "check_members",
    "check_signer",
    "signing_bytes",
    "label_preimage",
    "TAG_CARD",
    "TAG_BINDING",
    "TAG_OFFER",
    "TAG_DEVICE",
    "TAG_DEVICE_REVOKE",
    "TAG_CLAIM",
    "TAG_LOGIN",
    "TAG_AGREEMENT",
    "TAG_GUARDIANS",
    "TAG_REBIND",
    "TAG_CANCEL",
    "TAG_LEDGER",
    "TAG_CHECKPOINT",
    "TAG_KEYCHAIN",
    "TAG_KEYCHAIN_CHECKPOINT",
    "TAG_RECEIPT",
    "TAG_ONION_PROOF",
    "LABEL_FPR",
    "LABEL_CLAIM_CODE",
    "LABEL_SESSION",
]
