"""Smoke test for the conformance-vector loader.

The paper's `VECTORS.md` is regenerated as the specification changes, so this
module holds no value from it. Every assertion is either a shape check or a
recomputation of something the file itself publishes — the SHA-256 of the
signing bytes against the digest printed beside them, the signing bytes
against `UTF8(tag) || 0x00 || JCS(object)`, a signature against its declared
length. If a regenerated file breaks the parser, these fail loudly rather
than letting the rest of the suite skip its way to green.
"""
from __future__ import annotations

import base64
import hashlib
import re

import pytest

import vectors as vectors_module

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
FINGERPRINT_RE = re.compile(rf"^[{CROCKFORD}]{{5}}(?:-[{CROCKFORD}]{{5}}){{4}}$")
AIN_RE = re.compile(rf"^AIDA(?:-[{CROCKFORD}]{{4}}){{3}}-[{CROCKFORD}]$")
KEY_RE = re.compile(r"^(ed25519|x25519):[A-Za-z0-9_-]{43}$")
VECTOR_ID_RE = re.compile(r"^V\d+(?:[a-z]|-[a-z]+)?$")

MIN_NUMBERED = 20
"""The published set runs V0 upward; fewer than this means a broken parse."""


def _regions(vector_set):
    """Every region that can carry signing bytes: vectors and their parts."""
    for vector in vector_set.values():
        yield vector.id, vector
        for part in vector.parts:
            yield part.id or f"{vector.id}.?", part


# -- the file itself --------------------------------------------------------


def test_vector_file_is_located(vector_set):
    assert vector_set.path.is_file()
    assert vector_set.text.strip()


def test_parse_produced_no_hard_warnings(vector_set):
    broken = [w for w in vector_set.warnings if "did not parse" in w]
    assert not broken, broken


# -- the shape of the set ---------------------------------------------------


def test_numbered_vectors_are_a_contiguous_run_from_zero(vector_set):
    numbered = vector_set.numbered
    assert len(numbered) >= MIN_NUMBERED, [v.id for v in numbered]
    numbers = [v.number for v in numbered]
    assert numbers[0] == 0
    assert numbers == list(range(numbers[0], numbers[-1] + 1)), numbers


def test_every_identifier_matches_the_published_grammar(vector_set):
    bad = [v.id for v in vector_set.values() if not VECTOR_ID_RE.match(v.id)]
    assert not bad, bad


def test_suffixed_variants_are_published(vector_set):
    variants = vector_set.variants
    assert len(variants) >= 3, [v.id for v in variants]
    for variant in variants:
        assert variant.number in vector_set.numbers


def test_every_vector_carries_a_label(vector_set):
    unlabelled = [v.id for v in vector_set.values() if not v.label.strip()]
    assert not unlabelled, unlabelled


def test_no_identifier_is_published_twice(vector_set):
    assert not vector_set.duplicates, vector_set.duplicates


def test_the_index_and_the_published_set_agree(vector_set):
    if not vector_set.index:
        pytest.skip(f"{vector_set.path} publishes no vector index")
    indexed = set(vector_set.indexed_ids)
    published = set(vector_set.keys())
    assert not indexed - published, f"indexed but not parsed: {sorted(indexed - published)}"
    assert not published - indexed, f"parsed but not indexed: {sorted(published - indexed)}"


# -- the cast ---------------------------------------------------------------


def test_published_signing_keys_are_well_formed(vector_set):
    rows = vector_set.key_material
    assert len(rows) >= 10, rows
    for row in rows:
        assert row["label"], row
        assert KEY_RE.match(row["public_key"]), row
        assert row["public_key"].startswith("ed25519:"), row
        assert FINGERPRINT_RE.match(row["fingerprint"]), row
    fingerprints = [r["fingerprint"] for r in rows]
    assert len(set(fingerprints)) == len(fingerprints)


def test_published_x25519_keys_are_well_formed(vector_set):
    rows = vector_set.x25519_keys
    assert rows
    for row in rows:
        assert KEY_RE.match(row["public_key"]), row
        assert row["public_key"].startswith("x25519:"), row


def test_published_identities_carry_canonical_ains(vector_set):
    rows = vector_set.identities
    assert rows
    for row in rows:
        assert AIN_RE.match(row["ain"]), row
        assert row["issuer"].startswith("https://") or row["issuer"].endswith(".onion"), row


# -- the vectors themselves -------------------------------------------------


def test_signing_bytes_hash_to_their_published_digest(vector_set):
    checked = 0
    for name, region in _regions(vector_set):
        if region.signing_bytes is None or region.digest is None:
            continue
        checked += 1
        assert hashlib.sha256(region.signing_bytes).hexdigest() == region.digest, name
    assert checked >= 15, f"only {checked} regions published both bytes and a digest"


def test_signing_bytes_are_the_tag_a_nul_and_the_jcs(vector_set):
    checked = 0
    for name, region in _regions(vector_set):
        tag = region.get("tag")
        if not tag or region.jcs is None or region.signing_bytes is None:
            continue
        checked += 1
        expected = tag.encode("utf-8") + b"\x00" + region.jcs.encode("utf-8")
        assert expected == region.signing_bytes, name
    assert checked >= 10, f"only {checked} regions published a tag, a JCS and bytes"


def test_published_lengths_match_the_published_bytes(vector_set):
    checked = 0
    for name, region in _regions(vector_set):
        for field in ("signing_bytes_len", "preimage_len", "ad_bytes_len"):
            declared = region.get(field)
            if declared is None or region.signing_bytes is None:
                continue
            checked += 1
            assert int(declared) == len(region.signing_bytes), f"{name}.{field}"
        declared_jcs = region.get("jcs_bytes")
        if declared_jcs is not None and region.jcs is not None:
            checked += 1
            assert int(declared_jcs) == len(region.jcs_bytes), f"{name}.jcs_bytes"
    assert checked >= 15, f"only {checked} declared lengths were checkable"


def test_every_published_signature_is_sixty_four_bytes(vector_set):
    checked = 0
    for name, region in _regions(vector_set):
        for key, value in region.signatures.items():
            checked += 1
            raw = base64.urlsafe_b64decode(value + "==")
            assert len(raw) == 64, f"{name}.{key}"
            assert base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == value
    assert checked >= 15, f"only {checked} signatures were found"


def test_signed_vectors_name_a_registered_tag(vector_set):
    checked = 0
    for vector in vector_set.values():
        if not vector.signature and not vector.parts:
            continue
        if vector.tag is None:
            continue
        checked += 1
        assert re.match(r"^aida-(id|msg)\.v1\.[a-z_]+$", vector.tag), vector.id
    assert checked >= 10


def test_json_objects_parse_and_carry_members(vector_set):
    checked = 0
    for name, region in _regions(vector_set):
        if region.object is None:
            continue
        checked += 1
        assert isinstance(region.object, dict), name
        assert region.object, name
    assert checked >= 20, f"only {checked} regions published a JSON object"


def test_chain_vectors_expose_their_blocks(vector_set):
    with_parts = [v for v in vector_set.values() if v.parts]
    assert with_parts, "no vector published sub-parts"
    assert any(len(v.parts) >= 3 for v in with_parts), [
        (v.id, len(v.parts)) for v in with_parts
    ]
    for vector in with_parts:
        for part in vector.parts:
            assert part.parent == vector.id
            assert part.objects or part.fields, f"{vector.id}: empty part {part.label!r}"


# -- the generator's own report ---------------------------------------------


def test_the_generator_reported_no_failures(vector_set):
    assert len(vector_set.report) >= 100, len(vector_set.report)
    assert not vector_set.failures, vector_set.failures[:5]


# -- degrading to skips, never to false passes ------------------------------


def test_an_unpublished_vector_skips_rather_than_passing():
    assert vectors_module.has("V9999") is False
    with pytest.raises(pytest.skip.Exception):
        vectors_module.skip_if_missing("V9999")


def test_a_missing_field_skips_rather_than_passing(vector_set):
    unsigned = next(
        (v for v in vector_set.values() if v.signature is None and v.object is not None),
        None,
    )
    if unsigned is None:
        pytest.skip("every published vector carries a signature")
    with pytest.raises(pytest.skip.Exception):
        vectors_module.skip_if_missing(unsigned.id, requires=("signature",))


def test_a_missing_file_skips_rather_than_passing(tmp_path):
    absent = tmp_path / "no-such-VECTORS.md"
    assert vectors_module.load_vectors(absent).path is None
    with pytest.raises(pytest.skip.Exception):
        vectors_module.skip_if_missing(path=absent)


# -- what the loader found --------------------------------------------------


def test_report_what_the_loader_found(vector_set, record_property, capsys):
    summary = vectors_module.describe()
    record_property("vector_set", summary)
    with capsys.disabled():
        print("\n" + summary)
    assert str(vector_set.path) in summary
