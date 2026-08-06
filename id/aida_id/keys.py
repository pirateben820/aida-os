"""
Key material, signatures and fingerprints for AIDA-ID v1.

Real Ed25519, through `cryptography`, and nothing else. There is no HMAC
fallback and no dev mode: the v0 issuer silently downgraded to a machine-local
MAC keyed on `SHA-256(hostname || uid)` whenever its key file was absent, and
no field in the resulting card said so. Here a missing or unreadable key is a
fatal error. `cryptography` is imported unguarded for the same reason -- a
missing library is a broken node, not a failed signature.

Every signature this module produces or checks goes through the tag registry:
the preimage is `UTF8(tag) || 0x00 || JCS(object)` and there is no entry point
that signs arbitrary bytes. Encoding, length, canonical-encoding and
point-validity checks all run *before* the signature primitive is invoked, and
a failure of any of them is a rejection of the object rather than a failed
signature -- so `verify()` raises on malformed material and returns False only
for a signature that is genuinely wrong.

X25519 keys do key agreement; the Ed25519 root key never does. There is no
conversion function here, and there is no way to reach a `SigningKey`'s private
bytes, so the birational map onto Curve25519 is unreachable through this API
rather than merely discouraged.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from . import crockford
from .errors import EncodingError, SignatureError
from .tags import (
    LABEL_FPR,
    LABEL_GFPR,
    Signer,
    check_signer,
    label_preimage,
    require_keyed,
    require_unkeyed,
    signing_bytes,
)

B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

ED25519_PREFIX = "ed25519:"
X25519_PREFIX = "x25519:"
KEY_BYTES = 32
SIGNATURE_BYTES = 64

FINGERPRINT_BITS = 125
FINGERPRINT_SYMBOLS = 25
FINGERPRINT_GROUP = 5
FINGERPRINT_LENGTH = FINGERPRINT_SYMBOLS + FINGERPRINT_SYMBOLS // FINGERPRINT_GROUP - 1

GFPR_BITS = FINGERPRINT_BITS
"""Charter v1.6 §4.11: the keyed guardian fingerprint is 125 bits and renders
exactly as the unkeyed one -- 25 Crockford symbols, five groups of five, 29
characters -- so nothing downstream changes shape."""

GFPR_KEY_MIN_BYTES = 32
"""§4.11: `gfpr_key` is at least 256 bits from a CSPRNG."""

ED25519_FIELD_PRIME = 2 ** 255 - 19
ED25519_GROUP_ORDER = 2 ** 252 + 27742317777372353535851937790883648493

_LOCAL_X25519_DERIVATION = b"aida-id/v1 local x25519 derivation"

_B64URL = "base64url without padding, RFC 4648 section 5"
_CANONICAL_B64URL = "spare low-order bits of the final base64url character MUST be zero"
_ED25519_SHAPE = "an Ed25519 public key is `ed25519:` and 32 base64url-nopad bytes"
_X25519_SHAPE = "an X25519 public key is `x25519:` and 32 base64url-nopad bytes"
_SIG_SHAPE = "a signature is 64 base64url-nopad bytes, no prefix"
_POINT = "reject small-order and non-canonical Ed25519 point encodings"
_LOW_ORDER = "reject low-order X25519 public keys"
_SCALAR = "reject a signature whose scalar S is not canonical"
_NO_DOWNGRADE = "a missing or unreadable key is a fatal error, never a downgrade"
_FPR_INPUT = "the fingerprint is defined over Ed25519 keys only"
_FPR_SHAPE = f"a fingerprint is {FINGERPRINT_SYMBOLS} Crockford symbols in five groups of five"
_SEED = "a derivation seed is exactly 32 bytes"
_GFPR_KEY = (
    f"gfpr_key is REQUIRED and at least {GFPR_KEY_MIN_BYTES * 8} bits;"
    " a guardian fingerprint has no unkeyed form"
)

# The fourteen small-order Ed25519 point encodings of *Taming the Many EdDSAs*
# section 3. A signature under any of them is forgeable by anyone.
SMALL_ORDER_ED25519 = frozenset(
    bytes.fromhex(encoding)
    for encoding in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)

# The libsodium `crypto_scalarmult` blocklist: the twelve X25519 encodings whose
# shared secret is independent of the peer's scalar (RFC 7748 section 6.1).
LOW_ORDER_X25519 = frozenset(
    bytes.fromhex(encoding)
    for encoding in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
        "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)


def encoded_length(raw_length: int) -> int:
    """Length of the unpadded base64url encoding of `raw_length` bytes."""
    return (raw_length * 8 + 5) // 6


def tail_alphabet(raw_length: int) -> frozenset[str]:
    """The final characters a canonical encoding of `raw_length` bytes may end in.

    Derived, not tabulated: an encoding whose byte count is not a multiple of
    three has spare low-order bits in its last character, and those bits MUST
    be zero, so only every 2^spare-th alphabet character can appear there.
    """
    spare = encoded_length(raw_length) * 6 - raw_length * 8
    return frozenset(B64URL_ALPHABET[:: 1 << spare])


KEY_BODY_LENGTH = encoded_length(KEY_BYTES)
SIGNATURE_LENGTH = encoded_length(SIGNATURE_BYTES)
KEY_TAIL = tail_alphabet(KEY_BYTES)
SIGNATURE_TAIL = tail_alphabet(SIGNATURE_BYTES)


def b64u_encode(raw: bytes) -> str:
    """Canonical base64url of `raw`, no padding."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64u_decode(text: str, *, expect: int) -> bytes:
    """Decode canonical unpadded base64url to exactly `expect` bytes.

    Rejects padding, any character outside the alphabet (whitespace included),
    the wrong length, and a final character carrying non-zero spare bits. The
    last of those matters because without it one key has several accepted
    spellings, and the encoded string is used as a map and deduplication key.
    """
    if not isinstance(text, str):
        raise EncodingError(
            f"expected a string, got {type(text).__name__}", rule=_B64URL
        )
    if "=" in text:
        raise EncodingError("base64url padding is not accepted", rule=_B64URL)
    for char in text:
        if char not in B64URL_ALPHABET:
            raise EncodingError(f"invalid character {char!r}", rule=_B64URL)
    want = encoded_length(expect)
    if len(text) != want:
        raise EncodingError(
            f"expected {want} characters for {expect} bytes, got {len(text)}",
            rule=_B64URL,
        )
    if text[-1] not in tail_alphabet(expect):
        raise EncodingError(
            f"final character {text[-1]!r} carries non-zero spare bits",
            rule=_CANONICAL_B64URL,
        )
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if len(raw) != expect:
        raise EncodingError(
            f"decoded to {len(raw)} bytes, expected {expect}", rule=_B64URL
        )
    if b64u_encode(raw) != text:
        raise EncodingError("encoding is not canonical", rule=_CANONICAL_B64URL)
    return raw


def _check_ed25519_point(raw: bytes) -> None:
    if raw in SMALL_ORDER_ED25519:
        raise SignatureError("small-order Ed25519 public key", rule=_POINT)
    if int.from_bytes(raw, "little") & ((1 << 255) - 1) >= ED25519_FIELD_PRIME:
        raise SignatureError("non-canonical Ed25519 point encoding", rule=_POINT)
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise SignatureError(f"unusable Ed25519 point: {exc}", rule=_POINT) from exc


def parse_ed25519(value: str) -> bytes:
    """Raw 32 bytes of a canonical `ed25519:` key value."""
    if not isinstance(value, str) or not value.startswith(ED25519_PREFIX):
        raise EncodingError(f"missing {ED25519_PREFIX!r} prefix", rule=_ED25519_SHAPE)
    raw = b64u_decode(value[len(ED25519_PREFIX):], expect=KEY_BYTES)
    _check_ed25519_point(raw)
    return raw


def format_ed25519(raw: bytes) -> str:
    """The canonical `ed25519:` value for 32 raw key bytes."""
    if len(raw) != KEY_BYTES:
        raise EncodingError(
            f"an Ed25519 key is {KEY_BYTES} bytes, got {len(raw)}", rule=_ED25519_SHAPE
        )
    _check_ed25519_point(raw)
    return ED25519_PREFIX + b64u_encode(raw)


def parse_x25519(value: str) -> bytes:
    """Raw 32 bytes of a canonical `x25519:` key value, low-order rejected."""
    if not isinstance(value, str) or not value.startswith(X25519_PREFIX):
        raise EncodingError(f"missing {X25519_PREFIX!r} prefix", rule=_X25519_SHAPE)
    raw = b64u_decode(value[len(X25519_PREFIX):], expect=KEY_BYTES)
    if raw in LOW_ORDER_X25519:
        raise SignatureError("low-order X25519 public key", rule=_LOW_ORDER)
    try:
        X25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise SignatureError(f"unusable X25519 point: {exc}", rule=_LOW_ORDER) from exc
    return raw


def format_x25519(raw: bytes) -> str:
    """The canonical `x25519:` value for 32 raw key bytes."""
    if len(raw) != KEY_BYTES:
        raise EncodingError(
            f"an X25519 key is {KEY_BYTES} bytes, got {len(raw)}", rule=_X25519_SHAPE
        )
    if raw in LOW_ORDER_X25519:
        raise SignatureError("low-order X25519 public key", rule=_LOW_ORDER)
    return X25519_PREFIX + b64u_encode(raw)


def parse_signature(value: str) -> bytes:
    """Raw 64 bytes of a canonical signature value, with S checked."""
    raw = b64u_decode(value, expect=SIGNATURE_BYTES)
    if int.from_bytes(raw[32:], "little") >= ED25519_GROUP_ORDER:
        raise SignatureError("signature scalar S is not canonical", rule=_SCALAR)
    return raw


def format_signature(raw: bytes) -> str:
    """The canonical base64url-nopad value for 64 raw signature bytes."""
    if len(raw) != SIGNATURE_BYTES:
        raise EncodingError(
            f"a signature is {SIGNATURE_BYTES} bytes, got {len(raw)}", rule=_SIG_SHAPE
        )
    return b64u_encode(raw)


def fingerprint(public_key: str) -> str:
    """The short human-transcribable name of an Ed25519 public key.

    The first 125 bits of `SHA-256(UTF8("aida-id.v1.fpr") || 0x00 || K)` over
    the raw 32 key bytes, rendered as 25 Crockford symbols in five groups of
    five. 125 bits clears the 112-bit floor of NIST SP 800-57 Part 1 Rev. 5 and
    replaces a 48-bit predecessor that was simultaneously proposed as the
    *social* verification primitive.

    Ed25519 keys only. The preimage is raw bytes, so an X25519 key with
    identical bytes would fingerprint identically, and v1 defines no separate
    label because it has no use for one.
    """
    if isinstance(public_key, str) and public_key.startswith(X25519_PREFIX):
        raise EncodingError(
            "X25519 keys MUST NOT be fingerprinted with this function", rule=_FPR_INPUT
        )
    require_unkeyed(LABEL_FPR)
    raw = parse_ed25519(public_key)
    digest = hashlib.sha256(label_preimage(LABEL_FPR, raw)).digest()
    return _render_fingerprint(digest)


def _render_fingerprint(digest: bytes) -> str:
    """The one rendering both fingerprint constructions share.

    First `FINGERPRINT_BITS` of `digest`, as 25 Crockford symbols in five
    groups of five. It is a single function so that the keyed and the unkeyed
    fingerprint cannot drift in shape: they differ in preimage and primitive
    and in nothing else, which is what lets `guardian_fingerprint` be dropped
    into `guardian_sigs[].fpr` with no consumer downstream changing.
    """
    value = int.from_bytes(digest[:16], "big") >> (128 - FINGERPRINT_BITS)
    return crockford.group(
        crockford.encode_int(value, FINGERPRINT_SYMBOLS), FINGERPRINT_GROUP
    )


def require_gfpr_key(gfpr_key: bytes | str) -> bytes:
    """The policy's `gfpr_key` as raw bytes, or a typed refusal.

    Charter v1.6 §4.11 makes the key REQUIRED and at least 256 bits from a
    CSPRNG. There is no default, no derived fallback and no unkeyed form: a
    guardian fingerprint computed without its key is the dictionary attack the
    construction exists to close, arriving by the other door, so an omitted or
    short key is refused here rather than repaired.

    What this cannot check, and does not pretend to: §4.11 also requires that
    `gfpr_key` is **not** derived from the recovery seed or the root key, and
    is fresh on every `policy_seq`. Those are properties of how the value was
    produced, they are invisible in the 32 bytes, and no assertion below
    implies otherwise.
    """
    if isinstance(gfpr_key, str):
        raw = gfpr_key.encode("utf-8")
    elif isinstance(gfpr_key, (bytes, bytearray)):
        raw = bytes(gfpr_key)
    else:
        raise EncodingError(
            f"gfpr_key is bytes, got {type(gfpr_key).__name__}", rule=_GFPR_KEY
        )
    if len(raw) < GFPR_KEY_MIN_BYTES:
        raise SignatureError(
            f"gfpr_key carries {len(raw) * 8} bits, below the"
            f" {GFPR_KEY_MIN_BYTES * 8}-bit floor",
            rule=_GFPR_KEY,
        )
    return raw


def guardian_fingerprint(gfpr_key: bytes | str, public_key: str) -> str:
    """`GFPR(k, K)` -- charter v1.6 §4.11, the **keyed** guardian fingerprint.

    The first 125 bits of `HMAC-SHA256(k, UTF8("aida-id.v1.gfpr") || 0x00 || K)`
    over the raw 32 key bytes, rendered exactly as `fingerprint` renders: 25
    Crockford symbols, five groups of five, 29 characters. `k` is the
    `gfpr_key` of the guardian policy in force at that block, a member of the
    withheld membership object and therefore already committed by
    `policy_hash` -- no new commitment and no new published member.

    Used in exactly two places and nowhere else: `rebind.detail.guardian_sigs[].fpr`
    and a guardian-class `rebind_cancelled.detail.actor_fpr`. `fingerprint` is
    unchanged and stays correct for every other member -- `issuer_key_id`,
    `device_id`, `revoked_by`, `old_root_fpr` and a device-class `actor_fpr`.
    A label is added rather than a mode bolted onto the existing one, because
    one label covering a keyed and an unkeyed construction is the same defect
    as one tag covering two message shapes.

    Why it is keyed at all: §4.11's fingerprint is an unsalted digest of a
    published key, and §9.4 publishes every identity's `root_key` in the clear
    in genesis. One table over an issuer's chains resolved every guardian
    fingerprint to an AIN with no cryptanalysis. 125 bits of preimage
    resistance is irrelevant against a dictionary over a published candidate
    set; what dies here is the dictionary, not the preimage bound.

    What it does **not** close, said here rather than implied: the executing
    issuer holds the membership object in the clear and therefore holds `k`,
    so it can resolve every entry. The claim this construction supports is
    *the roster is not resolvable by a third party*, never *the issuer does
    not know*.
    """
    key = require_gfpr_key(gfpr_key)
    if isinstance(public_key, str) and public_key.startswith(X25519_PREFIX):
        raise EncodingError(
            "X25519 keys MUST NOT be fingerprinted with this function", rule=_FPR_INPUT
        )
    require_keyed(LABEL_GFPR)
    raw = parse_ed25519(public_key)
    digest = hmac.new(key, label_preimage(LABEL_GFPR, raw), hashlib.sha256).digest()
    return _render_fingerprint(digest)


def fingerprint_key_form(value: str, *, lenient: bool = False) -> str:
    """The 25-symbol comparison form: hyphens removed, ASCII-uppercased.

    `lenient` additionally applies Crockford's input mapping and is for a
    hand-typed fingerprint only. A parser reading a fingerprint out of a signed
    object MUST NOT use it: a value inside a signed object is already canonical
    or it is rejected, never normalized into validity.
    """
    if not isinstance(value, str):
        raise EncodingError(
            f"a fingerprint is a string, got {type(value).__name__}", rule=_FPR_SHAPE
        )
    text = crockford.ascii_upper(value.strip()).replace("-", "")
    if lenient:
        text = crockford.fold_confusables(text)
    crockford.symbol_values(text)
    if len(text) != FINGERPRINT_SYMBOLS:
        raise EncodingError(
            f"a fingerprint is {FINGERPRINT_SYMBOLS} symbols, got {len(text)}",
            rule=_FPR_SHAPE,
        )
    return text


def normalize_fingerprint(value: str, *, lenient: bool = False) -> str:
    """The canonical hyphenated rendering of a fingerprint."""
    return crockford.group(
        fingerprint_key_form(value, lenient=lenient), FINGERPRINT_GROUP
    )


def verify(
    public_key: str, signature: str, tag: str, obj: object, *, signer: Signer
) -> bool:
    """True if `signature` is `public_key`'s signature over `tag` and `obj`.

    Raises on malformed key material, a malformed signature encoding, an
    unregistered tag, a member set that is not the tag's row, or a `signer`
    role the tag's row does not name -- each of those is a rejection of the
    object, not a failed signature. Returns False only when the cryptographic
    check itself fails.

    `signer` is **required and keyword-only**. The registry's `signers` column
    was read by exactly one function before this, so it governed nine paths and
    documented roughly twenty; a `check_signer(...)` sprinkled at twenty call
    sites is forgotten at the twenty-first, and a default value would be
    standing rule 1's exact defect -- the omitted argument removing the check --
    in the module the registry exists to make load-bearing. Omission is a
    `TypeError` at the call site, which the suite sees immediately.
    """
    check_signer(tag, signer)
    raw_key = parse_ed25519(public_key)
    raw_signature = parse_signature(signature)
    message = signing_bytes(tag, obj)
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(raw_signature, message)
    except InvalidSignature:
        return False
    return True


class SigningKey:
    """An Ed25519 private key that can only ever sign a registered tag.

    Exposes no private bytes: there is no accessor a caller could feed to
    `X25519PrivateKey`, which is what makes converting a root key for key
    agreement unreachable rather than merely forbidden in prose.
    """

    __slots__ = ("_key",)

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise SignatureError(
                f"expected an Ed25519 private key, got {type(private_key).__name__}",
                rule="alg is ed25519 and there is no fallback",
            )
        self._key = private_key

    @classmethod
    def generate(cls) -> "SigningKey":
        """A fresh key from the system CSPRNG."""
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        """The key for a 32-byte RFC 8032 seed."""
        if len(seed) != KEY_BYTES:
            raise SignatureError(
                f"an Ed25519 seed is {KEY_BYTES} bytes, got {len(seed)}", rule=_SEED
            )
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_pem_file(
        cls, path: str | os.PathLike[str], *, password: bytes | None = None
    ) -> "SigningKey":
        """Load a PKCS#8 PEM private key from an explicit path.

        There is no default path and no environment fallback, and a missing or
        unreadable file raises. The predecessor treated that case as a signal to
        sign with a machine-local MAC instead.
        """
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            raise SignatureError(
                f"cannot read the signing key at {os.fspath(path)!r}: {exc}",
                rule=_NO_DOWNGRADE,
            ) from exc
        try:
            key = load_pem_private_key(data, password=password)
        except Exception as exc:
            raise SignatureError(
                f"cannot load the signing key at {os.fspath(path)!r}: {exc}",
                rule=_NO_DOWNGRADE,
            ) from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise SignatureError(
                f"{os.fspath(path)!r} holds a {type(key).__name__}, not an Ed25519 key",
                rule=_NO_DOWNGRADE,
            )
        return cls(key)

    @property
    def public_bytes(self) -> bytes:
        """The raw 32 public key bytes."""
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key(self) -> str:
        """The canonical `ed25519:` value that appears in a card."""
        return format_ed25519(self.public_bytes)

    @property
    def fingerprint(self) -> str:
        """This key's canonical fingerprint."""
        return fingerprint(self.public_key)

    def sign(self, tag: str, obj: object, *, signer: Signer) -> str:
        """Sign `obj` under `tag` as `signer`, returning the signature value.

        The preimage is built by the tag registry, so a bare string, a bare
        digest or an object whose member set is not the tag's row cannot be
        signed by any route through this class.

        `signer` is **required and keyword-only**, for the reason `verify`
        gives: the role a key is playing is the one thing the registry row
        knows and the call site was allowed to leave unsaid.
        """
        check_signer(tag, signer)
        return format_signature(self._key.sign(signing_bytes(tag, obj)))

    def __repr__(self) -> str:
        return f"SigningKey({self.fingerprint})"


class AgreementKey:
    """An X25519 private key, for key agreement only.

    It is never derived from an Ed25519 key: `derive_x25519_from_seed` mixes a
    domain-separated label into its input, so even the same seed bytes yield a
    key that is not the birational image of the Ed25519 key those bytes make.
    """

    __slots__ = ("_key",)

    def __init__(self, private_key: X25519PrivateKey) -> None:
        if not isinstance(private_key, X25519PrivateKey):
            raise SignatureError(
                f"expected an X25519 private key, got {type(private_key).__name__}",
                rule="only X25519 keys do key agreement",
            )
        self._key = private_key

    @classmethod
    def generate(cls) -> "AgreementKey":
        """A fresh key from the system CSPRNG."""
        return cls(X25519PrivateKey.generate())

    @property
    def public_bytes(self) -> bytes:
        """The raw 32 public key bytes."""
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key(self) -> str:
        """The canonical `x25519:` value that appears in a device entry."""
        return format_x25519(self.public_bytes)

    def exchange(self, peer_public_key: str) -> bytes:
        """The shared secret with a peer's `x25519:` public key.

        The peer key is parsed and its low-order encodings rejected before the
        scalar multiplication, and an all-zero result is refused as well.
        """
        peer = parse_x25519(peer_public_key)
        secret = self._key.exchange(X25519PublicKey.from_public_bytes(peer))
        if secret == bytes(KEY_BYTES):
            raise SignatureError(
                "non-contributory key agreement: the shared secret is all zero",
                rule=_LOW_ORDER,
            )
        return secret

    def __repr__(self) -> str:
        return f"AgreementKey({self.public_key})"


def derive_x25519_from_seed(seed: bytes, *, label: str) -> AgreementKey:
    """Derive a device's X25519 key from 32 bytes of local seed material.

    The scalar is `SHA-256(local prefix || 0x00 || UTF8(label) || 0x00 || seed)`.
    The label is REQUIRED, so a caller who passes an Ed25519 seed still gets an
    independent key rather than that key's Curve25519 image: converting an
    Ed25519 root key for key agreement is not something this module can be
    talked into doing.

    This derivation is local key management. It never appears in a signed or
    hashed protocol value -- only the resulting public key reaches the wire --
    which is why it is deliberately not one of the three registered domain
    labels.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != KEY_BYTES:
        raise SignatureError(
            f"a derivation seed is {KEY_BYTES} bytes, got {len(seed) if seed else 0}",
            rule=_SEED,
        )
    if not isinstance(label, str) or not label:
        raise SignatureError(
            "a derivation label is REQUIRED", rule="X25519 keys are independent of the root key"
        )
    scalar = hashlib.sha256(
        _LOCAL_X25519_DERIVATION + b"\x00" + label.encode("utf-8") + b"\x00" + bytes(seed)
    ).digest()
    return AgreementKey(X25519PrivateKey.from_private_bytes(scalar))


__all__ = [
    "B64URL_ALPHABET",
    "ED25519_PREFIX",
    "X25519_PREFIX",
    "KEY_BYTES",
    "SIGNATURE_BYTES",
    "KEY_BODY_LENGTH",
    "SIGNATURE_LENGTH",
    "KEY_TAIL",
    "SIGNATURE_TAIL",
    "FINGERPRINT_BITS",
    "FINGERPRINT_SYMBOLS",
    "FINGERPRINT_LENGTH",
    "GFPR_BITS",
    "GFPR_KEY_MIN_BYTES",
    "ED25519_FIELD_PRIME",
    "ED25519_GROUP_ORDER",
    "SMALL_ORDER_ED25519",
    "LOW_ORDER_X25519",
    "SigningKey",
    "AgreementKey",
    "encoded_length",
    "tail_alphabet",
    "b64u_encode",
    "b64u_decode",
    "parse_ed25519",
    "format_ed25519",
    "parse_x25519",
    "format_x25519",
    "parse_signature",
    "format_signature",
    "fingerprint",
    "guardian_fingerprint",
    "require_gfpr_key",
    "fingerprint_key_form",
    "normalize_fingerprint",
    "verify",
    "derive_x25519_from_seed",
]
