"""
AIDA-ID v1 — reference implementation.

A card is a signed JSON object anyone can verify offline; a wallet holds the
keys that sign claims and logins; a verifier reads cards, runs login and
issues receipts. This package is the floor underneath all three: canonical
bytes, the domain-separation registry, and the timestamp profile.

The v0 system in `identity/` stays where it is; this package is the v1
specification and shares no code with it. Real Ed25519 only — a missing key
is a fatal error, never a downgrade.
"""
from __future__ import annotations

from .errors import (
    AidaIdError,
    CanonicalizationError,
    EncodingError,
    ExpiryError,
    MemberSetError,
    PolicyError,
    SignatureError,
)
from .jcs import canonicalize
from .tags import (
    DOMAIN_LABELS,
    REGISTRY,
    SIGNATURE_TAGS,
    LabelRow,
    Signer,
    TagRow,
    check_members,
    label_preimage,
    row,
    signing_bytes,
)
from .store import (
    STORE_ROOT_ENV_VARS,
    SUBDIRECTORIES,
    StoreLayout,
    default_store_root,
    store_root,
    store_slug,
)
from .timefmt import (
    SKEW,
    SKEW_SECONDS,
    check_fresh,
    check_not_expired,
    duration_seconds,
    format_ts,
    is_canonical_ts,
    now_ts,
    parse_ts,
    require_canonical_ts,
    within_skew,
    within_window,
)

SPEC_VERSION = "aida-id/v1"
VERSION = SPEC_VERSION
__version__ = SPEC_VERSION

__all__ = [
    "SPEC_VERSION",
    "VERSION",
    "AidaIdError",
    "CanonicalizationError",
    "EncodingError",
    "ExpiryError",
    "MemberSetError",
    "PolicyError",
    "SignatureError",
    "canonicalize",
    "REGISTRY",
    "DOMAIN_LABELS",
    "SIGNATURE_TAGS",
    "Signer",
    "TagRow",
    "LabelRow",
    "row",
    "check_members",
    "signing_bytes",
    "label_preimage",
    "STORE_ROOT_ENV_VARS",
    "SUBDIRECTORIES",
    "StoreLayout",
    "default_store_root",
    "store_root",
    "store_slug",
    "SKEW",
    "SKEW_SECONDS",
    "parse_ts",
    "format_ts",
    "now_ts",
    "is_canonical_ts",
    "require_canonical_ts",
    "duration_seconds",
    "within_skew",
    "within_window",
    "check_fresh",
    "check_not_expired",
]
