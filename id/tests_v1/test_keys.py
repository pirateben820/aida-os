"""
Key handling is where the predecessor's two structural failures lived: a
signature that silently became a machine-local MAC when a key file was
missing, and a `parse_public_key` that checked length and nothing else, so a
small-order key -- one under which anyone can forge -- could be written into a
card.

These tests hold the replacement to §4.10 and §4.11: exact lengths, one
spelling per key, point validity checked before the primitive is invoked, and
a fingerprint wide enough to be the social verification primitive its
predecessor was already being used as at 48 bits.
"""
from __future__ import annotations

import base64
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from aida_id import ain as ain_mod
from aida_id import crockford, keys
from aida_id.errors import EncodingError, MemberSetError, PolicyError, SignatureError
from aida_id.tags import TAG_BINDING, TAG_ONION_PROOF, Signer

import vectors

SAMPLE = 128
RNG_SEED = 20260805

SOME_AIN = ain_mod.normalize("AIDA" + "TESTKEYS0001" + ain_mod.check_char("TESTKEYS0001"))
"""An AIN built here rather than transcribed; the check character is computed."""

PROOF = {
    "issuer": "aidaidv1exampleonionaddressaidaidv1exampleonionaddressaa.onion",
    "nonce": "cw6dm38FSJmYyq3G_p6xTQ",
    "proved_at": "2026-08-05T09:00:00Z",
}


def _rng() -> random.Random:
    return random.Random(RNG_SEED)


def _seeds(count: int) -> list[bytes]:
    rng = _rng()
    return [bytes(rng.randrange(256) for _ in range(32)) for _ in range(count)]


def _key(index: int = 0) -> keys.SigningKey:
    return keys.SigningKey.from_seed(_seeds(index + 1)[index])


def _raw_value(prefix: str, raw: bytes) -> str:
    """A key value built without the module's own guards, for negative cases."""
    return prefix + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# -- encodings --------------------------------------------------------------


def test_tail_alphabets_are_derived_from_the_spare_bits():
    assert keys.KEY_BODY_LENGTH == 43
    assert keys.SIGNATURE_LENGTH == 86
    assert len(keys.KEY_TAIL) == 16
    assert len(keys.SIGNATURE_TAIL) == 4

    rng = _rng()
    for _ in range(SAMPLE):
        raw32 = bytes(rng.randrange(256) for _ in range(keys.KEY_BYTES))
        raw64 = bytes(rng.randrange(256) for _ in range(keys.SIGNATURE_BYTES))
        assert keys.b64u_encode(raw32)[-1] in keys.KEY_TAIL
        assert keys.b64u_encode(raw64)[-1] in keys.SIGNATURE_TAIL


def test_ed25519_values_round_trip():
    for seed in _seeds(SAMPLE):
        key = keys.SigningKey.from_seed(seed)
        value = key.public_key

        assert value.startswith(keys.ED25519_PREFIX)
        assert len(value) == len(keys.ED25519_PREFIX) + keys.KEY_BODY_LENGTH
        assert keys.parse_ed25519(value) == key.public_bytes
        assert keys.format_ed25519(key.public_bytes) == value


def test_x25519_values_round_trip():
    for index, seed in enumerate(_seeds(16)):
        key = keys.derive_x25519_from_seed(seed, label=f"device {index}")
        value = key.public_key

        assert value.startswith(keys.X25519_PREFIX)
        assert len(value) == len(keys.X25519_PREFIX) + keys.KEY_BODY_LENGTH
        assert keys.parse_x25519(value) == key.public_bytes
        assert keys.format_x25519(key.public_bytes) == value


def test_key_length_is_exact():
    for length in (0, 1, 31, 33, 64):
        with pytest.raises(EncodingError):
            keys.parse_ed25519(_raw_value(keys.ED25519_PREFIX, bytes(length)))
        with pytest.raises(EncodingError):
            keys.parse_x25519(_raw_value(keys.X25519_PREFIX, bytes(length)))
        with pytest.raises(EncodingError):
            keys.format_ed25519(bytes(length))


def test_padding_is_rejected():
    key = _key()
    padded = keys.ED25519_PREFIX + base64.urlsafe_b64encode(key.public_bytes).decode()

    assert padded.endswith("=")
    with pytest.raises(EncodingError):
        keys.parse_ed25519(padded)


def test_characters_outside_the_base64url_alphabet_are_rejected():
    body = _key().public_key[len(keys.ED25519_PREFIX):]

    for junk in ("+", "/", " ", "\n", "\t", "é"):
        mutated = keys.ED25519_PREFIX + junk + body[1:]
        with pytest.raises(EncodingError):
            keys.parse_ed25519(mutated)

    with pytest.raises(EncodingError):
        keys.parse_ed25519(_key().public_key + "\n")
    with pytest.raises(EncodingError):
        keys.parse_ed25519(" " + _key().public_key)


def test_non_canonical_trailing_bits_are_rejected():
    """A 43-character body has two spare bits; four spellings decode alike."""
    key = _key()
    body = key.public_key[len(keys.ED25519_PREFIX):]
    index = keys.B64URL_ALPHABET.index(body[-1])
    checked = 0

    for offset in (1, 2, 3):
        alias = body[:-1] + keys.B64URL_ALPHABET[index + offset]
        decoded = base64.urlsafe_b64decode(alias + "=")
        assert decoded == key.public_bytes
        assert alias != body
        checked += 1
        with pytest.raises(EncodingError):
            keys.parse_ed25519(keys.ED25519_PREFIX + alias)
        with pytest.raises(EncodingError):
            keys.b64u_decode(alias, expect=keys.KEY_BYTES)

    assert checked == 3


def test_prefixes_are_not_interchangeable():
    signing = _key()
    agreement = keys.derive_x25519_from_seed(_seeds(1)[0], label="device 1")

    with pytest.raises(EncodingError):
        keys.parse_ed25519(agreement.public_key)
    with pytest.raises(EncodingError):
        keys.parse_x25519(signing.public_key)
    with pytest.raises(EncodingError):
        keys.parse_ed25519(signing.public_key[len(keys.ED25519_PREFIX):])
    with pytest.raises(EncodingError):
        keys.parse_ed25519("ED25519:" + signing.public_key[len(keys.ED25519_PREFIX):])
    for bad in (None, 42, b"ed25519:abc"):
        with pytest.raises(EncodingError):
            keys.parse_ed25519(bad)


# -- point validity ---------------------------------------------------------


def test_every_small_order_ed25519_encoding_is_rejected():
    assert len(keys.SMALL_ORDER_ED25519) == 14
    assert all(len(raw) == keys.KEY_BYTES for raw in keys.SMALL_ORDER_ED25519)

    for raw in keys.SMALL_ORDER_ED25519:
        value = _raw_value(keys.ED25519_PREFIX, raw)
        with pytest.raises(SignatureError):
            keys.parse_ed25519(value)
        with pytest.raises(SignatureError):
            keys.format_ed25519(raw)


def test_every_low_order_x25519_encoding_is_rejected():
    assert len(keys.LOW_ORDER_X25519) == 12
    assert all(len(raw) == keys.KEY_BYTES for raw in keys.LOW_ORDER_X25519)

    for raw in keys.LOW_ORDER_X25519:
        value = _raw_value(keys.X25519_PREFIX, raw)
        with pytest.raises(SignatureError):
            keys.parse_x25519(value)
        with pytest.raises(SignatureError):
            keys.format_x25519(raw)


def test_non_canonical_ed25519_point_encodings_are_rejected():
    prime = keys.ED25519_FIELD_PRIME
    checked = 0

    for coordinate in (prime, prime + 1, prime + 7, (1 << 255) - 1):
        for sign in (0, 1 << 255):
            raw = ((coordinate & ((1 << 255) - 1)) | sign).to_bytes(32, "little")
            if raw in keys.SMALL_ORDER_ED25519:
                continue
            checked += 1
            with pytest.raises(SignatureError):
                keys.parse_ed25519(_raw_value(keys.ED25519_PREFIX, raw))

    assert checked > 0


def test_a_real_key_survives_every_check():
    for seed in _seeds(SAMPLE):
        key = keys.SigningKey.from_seed(seed)
        assert keys.parse_ed25519(key.public_key) == key.public_bytes


# -- signatures -------------------------------------------------------------


def test_signature_encoding_is_exactly_sixty_four_bytes():
    signature = _key().sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)

    assert len(signature) == keys.SIGNATURE_LENGTH
    assert signature[-1] in keys.SIGNATURE_TAIL
    assert len(keys.parse_signature(signature)) == keys.SIGNATURE_BYTES
    assert keys.format_signature(keys.parse_signature(signature)) == signature

    for length in (0, 32, 63, 65):
        with pytest.raises(EncodingError):
            keys.parse_signature(keys.b64u_encode(bytes(length)))
        with pytest.raises(EncodingError):
            keys.format_signature(bytes(length))


def test_signature_with_non_canonical_trailing_bits_is_rejected():
    signature = _key().sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)
    index = keys.B64URL_ALPHABET.index(signature[-1])
    alias = signature[:-1] + keys.B64URL_ALPHABET[index + 1]

    assert base64.urlsafe_b64decode(alias + "==") == keys.parse_signature(signature)
    with pytest.raises(EncodingError):
        keys.parse_signature(alias)


def test_signature_with_non_canonical_scalar_is_rejected():
    raw = keys.parse_signature(_key().sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY))

    for scalar in (keys.ED25519_GROUP_ORDER, keys.ED25519_GROUP_ORDER + 1):
        forged = raw[:32] + scalar.to_bytes(32, "little")
        with pytest.raises(SignatureError):
            keys.parse_signature(keys.b64u_encode(forged))


def test_sign_and_verify_round_trip():
    key = _key()
    signature = key.sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)

    assert keys.verify(key.public_key, signature, TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY) is True


def test_verify_is_false_for_the_wrong_key_object_or_tag():
    key, other = _key(0), _key(1)
    signature = key.sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)
    binding = {
        "ain": SOME_AIN,
        "issuer": "https://id.example.org",
        "root_key": key.public_key,
        "generation": 1,
        "bound_at": "2026-08-04T12:19:52Z",
    }

    assert keys.verify(other.public_key, signature, TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY) is False
    assert (
        keys.verify(
            key.public_key, signature, TAG_ONION_PROOF, dict(PROOF, nonce="AA"),
            signer=Signer.ONION_ADDRESS_KEY,
        )
        is False
    )
    assert keys.verify(key.public_key, key.sign(TAG_BINDING, binding, signer=Signer.ROOT_KEY), TAG_BINDING, binding, signer=Signer.ROOT_KEY)
    assert keys.verify(key.public_key, signature, TAG_BINDING, binding, signer=Signer.ROOT_KEY) is False


def test_malformed_material_is_a_rejection_not_a_failed_signature():
    key = _key()
    signature = key.sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)

    with pytest.raises(EncodingError):
        keys.verify(key.public_key[8:], signature, TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)
    with pytest.raises(EncodingError):
        keys.verify(key.public_key, signature[:-1], TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)
    with pytest.raises(SignatureError):
        keys.verify(
            _raw_value(keys.ED25519_PREFIX, bytes(keys.KEY_BYTES)),
            signature,
            TAG_ONION_PROOF,
            PROOF,
            signer=Signer.ONION_ADDRESS_KEY,
        )


def test_signing_only_ever_goes_through_the_registry():
    key = _key()

    with pytest.raises(PolicyError):
        key.sign("aida-id.v1.not_a_tag", PROOF, signer=Signer.ROOT_KEY)
    with pytest.raises(PolicyError):
        keys.verify(key.public_key, key.sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY), "login", PROOF, signer=Signer.ONION_ADDRESS_KEY)
    with pytest.raises(MemberSetError):
        key.sign(TAG_ONION_PROOF, dict(PROOF, extra="unregistered"), signer=Signer.ONION_ADDRESS_KEY)
    with pytest.raises(MemberSetError):
        key.sign(TAG_ONION_PROOF, {"issuer": PROOF["issuer"]}, signer=Signer.ONION_ADDRESS_KEY)

    # No entry point signs bytes a caller chose: the preimage is always built
    # from a registered tag and a member-checked object.
    for escape_hatch in ("sign_bytes", "sign_raw", "sign_message", "sign_digest"):
        assert not hasattr(keys.SigningKey, escape_hatch)
        assert escape_hatch not in keys.__all__


def test_signatures_are_never_thirty_two_bytes():
    """The predecessor's undeclared HMAC downgrade was 32 bytes and unlabelled."""
    for seed in _seeds(16):
        signature = keys.SigningKey.from_seed(seed).sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)
        assert len(keys.parse_signature(signature)) == 64


# -- private key loading ----------------------------------------------------


def test_a_missing_key_file_is_fatal(tmp_path):
    with pytest.raises(SignatureError) as excinfo:
        keys.SigningKey.from_pem_file(tmp_path / "absent.key")

    assert "downgrade" in excinfo.value.rule


def test_an_unreadable_or_wrong_key_file_is_fatal(tmp_path):
    garbage = tmp_path / "garbage.key"
    garbage.write_bytes(b"not a pem file")
    with pytest.raises(SignatureError):
        keys.SigningKey.from_pem_file(garbage)

    directory = tmp_path / "a_directory"
    directory.mkdir()
    with pytest.raises(SignatureError):
        keys.SigningKey.from_pem_file(directory)

    rsa = tmp_path / "rsa.key"
    rsa.write_bytes(
        generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
    )
    with pytest.raises(SignatureError):
        keys.SigningKey.from_pem_file(rsa)


def test_a_real_pem_key_loads_and_signs(tmp_path):
    private = Ed25519PrivateKey.from_private_bytes(_seeds(1)[0])
    path = tmp_path / "system_private.key"
    path.write_bytes(
        private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )

    loaded = keys.SigningKey.from_pem_file(path)
    signature = loaded.sign(TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)

    assert loaded.public_key == keys.SigningKey.from_seed(_seeds(1)[0]).public_key
    assert keys.verify(loaded.public_key, signature, TAG_ONION_PROOF, PROOF, signer=Signer.ONION_ADDRESS_KEY)


def test_from_seed_requires_thirty_two_bytes():
    for length in (0, 16, 31, 33, 64):
        with pytest.raises(SignatureError):
            keys.SigningKey.from_seed(bytes(length))


# -- fingerprints -----------------------------------------------------------


def test_fingerprint_shape_and_length():
    value = _key().fingerprint
    groups = value.split("-")

    assert len(value) == keys.FINGERPRINT_LENGTH == 29
    assert len(groups) == keys.FINGERPRINT_SYMBOLS // keys.FINGERPRINT_GROUP == 5
    assert all(len(group) == keys.FINGERPRINT_GROUP for group in groups)
    assert set(value.replace("-", "")) <= set(crockford.ALPHABET)


def test_fingerprint_carries_exactly_one_hundred_and_twenty_five_bits():
    assert keys.FINGERPRINT_BITS == 125
    assert keys.FINGERPRINT_SYMBOLS * 5 == keys.FINGERPRINT_BITS

    leading = {
        crockford.decode_int(keys.SigningKey.from_seed(seed).fingerprint.replace("-", ""))
        >> (keys.FINGERPRINT_BITS - 3)
        for seed in _seeds(SAMPLE)
    }

    assert leading == set(range(8))


def test_fingerprint_is_stable():
    seed = _seeds(1)[0]
    first = keys.SigningKey.from_seed(seed)
    second = keys.SigningKey.from_seed(seed)

    assert first.fingerprint == second.fingerprint
    assert first.fingerprint == first.fingerprint
    assert keys.fingerprint(first.public_key) == first.fingerprint


def test_fingerprints_separate_distinct_keys():
    fingerprints = {keys.SigningKey.from_seed(seed).fingerprint for seed in _seeds(SAMPLE)}

    assert len(fingerprints) == SAMPLE


def test_a_one_bit_key_change_moves_the_fingerprint():
    key = _key()
    raw = bytearray(key.public_bytes)
    raw[0] ^= 0x01
    try:
        other = keys.format_ed25519(bytes(raw))
    except SignatureError:
        pytest.skip("the flipped encoding is not a usable point")

    assert keys.fingerprint(other) != key.fingerprint


def test_x25519_keys_are_never_fingerprinted():
    agreement = keys.derive_x25519_from_seed(_seeds(1)[0], label="device 1")

    with pytest.raises(EncodingError) as excinfo:
        keys.fingerprint(agreement.public_key)

    assert "X25519" in str(excinfo.value)


def test_fingerprint_comparison_form_removes_hyphens_and_upper_cases():
    value = _key().fingerprint

    assert keys.fingerprint_key_form(value) == value.replace("-", "")
    assert keys.fingerprint_key_form(value.lower()) == value.replace("-", "")
    assert keys.fingerprint_key_form(f"  {value}  ") == value.replace("-", "")
    assert keys.normalize_fingerprint(value.lower()) == value


def test_lenient_folding_is_opt_in_only():
    """A hand-typed fingerprint may be folded; a parsed one MUST NOT be."""
    key = next(
        keys.SigningKey.from_seed(seed)
        for seed in _seeds(SAMPLE)
        if {"0", "1"} & set(keys.SigningKey.from_seed(seed).fingerprint)
    )
    value = key.fingerprint
    typed = value.replace("0", "O").replace("1", "I")

    assert typed != value
    assert keys.normalize_fingerprint(typed, lenient=True) == value
    with pytest.raises(EncodingError):
        keys.normalize_fingerprint(typed)


def test_fingerprint_rejects_the_wrong_shape():
    value = _key().fingerprint

    for bad in ("", value[:-1], value + "0", value.replace("-", "", 1) + "0", None, 42):
        with pytest.raises(EncodingError):
            keys.fingerprint_key_form(bad)


# -- key agreement, and the conversion that must not exist ------------------


def test_key_agreement_round_trip():
    alice = keys.derive_x25519_from_seed(_seeds(2)[0], label="device 1")
    bob = keys.AgreementKey.generate()

    shared = alice.exchange(bob.public_key)

    assert len(shared) == keys.KEY_BYTES
    assert shared == bob.exchange(alice.public_key)
    assert shared != alice.exchange(keys.AgreementKey.generate().public_key)


def test_key_agreement_refuses_a_low_order_peer():
    alice = keys.AgreementKey.generate()

    for raw in keys.LOW_ORDER_X25519:
        with pytest.raises(SignatureError):
            alice.exchange(_raw_value(keys.X25519_PREFIX, raw))

    with pytest.raises(EncodingError):
        alice.exchange(keys.SigningKey.generate().public_key)


def test_derivation_is_deterministic_and_separated_by_label():
    seed = _seeds(1)[0]

    assert (
        keys.derive_x25519_from_seed(seed, label="device 1").public_key
        == keys.derive_x25519_from_seed(seed, label="device 1").public_key
    )
    assert (
        keys.derive_x25519_from_seed(seed, label="device 1").public_key
        != keys.derive_x25519_from_seed(seed, label="device 2").public_key
    )
    for bad_label in ("", None, 7):
        with pytest.raises(SignatureError):
            keys.derive_x25519_from_seed(seed, label=bad_label)
    for bad_seed in (b"", bytes(31), bytes(64), None):
        with pytest.raises(SignatureError):
            keys.derive_x25519_from_seed(bad_seed, label="device 1")


def _montgomery_image(ed25519_public: bytes) -> bytes:
    """The Curve25519 key an Ed25519 key maps to. Never used by the module."""
    prime = keys.ED25519_FIELD_PRIME
    y = int.from_bytes(ed25519_public, "little") & ((1 << 255) - 1)
    u = (1 + y) * pow(1 - y, -1, prime) % prime
    return u.to_bytes(32, "little")


def test_a_root_key_is_never_converted_for_key_agreement():
    """The birational map is unreachable, not merely undocumented."""
    seed = _seeds(1)[0]
    signing = keys.SigningKey.from_seed(seed)
    agreement = keys.derive_x25519_from_seed(seed, label="device 1")

    assert agreement.public_bytes != _montgomery_image(signing.public_bytes)

    forbidden = ("to_x25519", "to_curve", "convert", "birational", "montgomery")
    surface = set(keys.__all__) | {
        name for name in dir(keys) if not name.startswith("_")
    }
    assert not [
        name for name in surface if any(word in name.lower() for word in forbidden)
    ]

    accessors = [
        name
        for name in dir(signing)
        if not name.startswith(("_", "from_"))
        and ("private" in name or "seed" in name)
    ]
    assert accessors == []

    leaks = []
    for name in dir(signing):
        if name.startswith(("_", "from_", "generate")):
            continue
        value = getattr(signing, name)
        if isinstance(value, (bytes, bytearray)) and bytes(value) == seed:
            leaks.append(name)
    assert leaks == []


# -- against the published vectors ------------------------------------------


def test_published_key_material_reproduces_its_fingerprints():
    published = vectors.skip_if_missing()
    if not published.key_material:
        pytest.skip(f"{published.path} publishes no key-material table")

    checked = 0
    for row in published.key_material:
        value, expected = row.get("public_key"), row.get("fingerprint")
        if not value or not expected:
            continue
        checked += 1
        assert keys.parse_ed25519(value)
        assert keys.fingerprint(value) == expected, row
        assert keys.normalize_fingerprint(expected) == expected, row

    assert checked > 0


def test_published_x25519_keys_parse_and_are_not_low_order():
    published = vectors.skip_if_missing()
    if not published.x25519_keys:
        pytest.skip(f"{published.path} publishes no X25519 table")

    checked = 0
    for row in published.x25519_keys:
        value = next(
            (
                cell
                for cell in row.values()
                if isinstance(cell, str) and cell.startswith(keys.X25519_PREFIX)
            ),
            None,
        )
        if not value:
            continue
        checked += 1
        raw = keys.parse_x25519(value)
        assert keys.format_x25519(raw) == value, row

    assert checked > 0


# -- the keyed guardian fingerprint (charter v1.6 section 4.11) --------------


def _published_guardian_key(published, number: int = 1) -> str:
    """Guardian `number`'s published root key, by role, never by literal."""
    wanted = f"guardian {number} root key"
    for row in published.key_material:
        if wanted in (row.get("label") or "").lower():
            return row["public_key"]
    pytest.skip(f"{published.path} publishes no {wanted}")


def _published_gfpr_key(published) -> bytes:
    secret = published.keyed_secrets.get("gfpr_key")
    if not secret:
        pytest.skip(f"{published.path} publishes no gfpr_key in its section 0.4 table")
    return secret


def test_a_guardian_fingerprint_renders_like_a_fingerprint():
    """Charter v1.6 [A17]: 29 characters, five groups of five, Crockford.

    A keyed construction that rendered differently would move every consumer of
    a fingerprint downstream. It does not: only the preimage and the primitive
    change, and the rendering is `fingerprint`'s own.
    """
    key = _key()
    value = keys.guardian_fingerprint(b"\x11" * 32, key.public_key)

    assert len(value) == keys.FINGERPRINT_LENGTH == 29
    groups = value.split("-")
    assert len(groups) == 5
    assert all(len(group) == 5 for group in groups)
    assert set(value.replace("-", "")) <= set(crockford.ALPHABET)
    assert keys.normalize_fingerprint(value) == value
    assert keys.GFPR_BITS == keys.FINGERPRINT_BITS


def test_a_guardian_fingerprint_changes_with_its_key():
    """Fresh `gfpr_key` per `policy_seq` means the same guardian reads differently.

    That is the property charter §4.11 buys with freshness: a reader cannot
    correlate a roster across a policy change, because the same public key
    fingerprints to two unrelated values under two policies.
    """
    key = _key().public_key
    first = keys.guardian_fingerprint(b"\x01" * 32, key)
    second = keys.guardian_fingerprint(b"\x02" * 32, key)

    assert first != second
    assert first == keys.guardian_fingerprint(b"\x01" * 32, key)
    # And it is not the unkeyed value under either key.
    assert keys.fingerprint(key) not in {first, second}


def test_a_guardian_fingerprint_refuses_a_missing_or_short_key():
    """Standing rule 1: an omitted or malformed argument weakens no check."""
    key = _key().public_key
    for bad in (None, "", b"", b"\x00" * 31, 32, b"  "):
        with pytest.raises((SignatureError, EncodingError)):
            keys.guardian_fingerprint(bad, key)


def test_the_unkeyed_fingerprint_is_unchanged():
    """Over the published key material, no unkeyed value moves.

    This is the test that stops an over-broad edit. Exactly two members in the
    specification move to `GFPR`; `issuer_key_id`, every `device_id`,
    `revoked_by`, `old_root_fpr` and a device-class `actor_fpr` all keep
    `aida-id.v1.fpr`, and §0.1's key table still publishes the unkeyed value
    for every key including the three guardians'.
    """
    published = vectors.skip_if_missing()
    if not published.key_material:
        pytest.skip(f"{published.path} publishes no key-material table")

    checked = 0
    for row in published.key_material:
        value, expected = row.get("public_key"), row.get("fingerprint")
        if not value or not expected:
            continue
        checked += 1
        assert keys.fingerprint(value) == expected, row
    assert checked > 0

    # And the two constructions are genuinely different functions over one key.
    guardian = _published_guardian_key(published)
    assert keys.guardian_fingerprint(_published_gfpr_key(published), guardian) != (
        keys.fingerprint(guardian)
    )


def test_the_published_guardian_fingerprint_is_the_keyed_one():
    """[A17], on the published set: V15 block 11's `fpr` is `GFPR(gfpr_key, K)`.

    Both inputs come out of `VECTORS.md` -- the secret from §0.4's keyed-secret
    table, the guardian key from §0.1's key table, the expected value from the
    published block -- so nothing here is a literal, and the assertion is the
    one the two red ledger tests are waiting on.
    """
    published = vectors.skip_if_missing("V15")
    whole = vectors.load_vectors()
    gfpr_key = _published_gfpr_key(whole)
    guardian = _published_guardian_key(whole)

    entries = [
        signature
        for part in published.parts
        for block in part.objects
        if isinstance(block, dict) and block.get("event") == "rebind"
        for signature in block.get("detail", {}).get("guardian_sigs", [])
        if isinstance(signature, dict)
    ]
    if not entries:
        pytest.skip(f"{whole.path} publishes no rebind guardian_sigs")

    published_fprs = {entry.get("fpr") for entry in entries}
    assert keys.guardian_fingerprint(gfpr_key, guardian) in published_fprs
    # The unkeyed value is the one the dictionary attack resolved, and it is
    # gone from the chain.
    assert keys.fingerprint(guardian) not in published_fprs
