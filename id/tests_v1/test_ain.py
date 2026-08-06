"""
The AIN's check character is the one place the deployed system was measurably
wrong: a mod-32 weighted sum missed 4.30% of single-character substitutions.
These tests hold the replacement to the standard the paper claims for it --
the quasigroup's three properties proved by enumeration rather than asserted,
and zero misses over a simulated sample rather than a spot check.

The normalization tests exercise the other half: v0 filtered unknown
characters out of its input, so garbage containing thirteen alphabet symbols
normalized into a valid AIN. Every one of those inputs must now fail.
"""
from __future__ import annotations

import random

import pytest

from aida_id import ain, crockford
from aida_id.errors import EncodingError

import vectors

SAMPLE = 200
RNG_SEED = 20260805


def _rng() -> random.Random:
    """A deterministic generator, so a failure is reproducible verbatim."""
    return random.Random(RNG_SEED)


def _bodies(count: int) -> list[str]:
    rng = _rng()
    return [
        "".join(rng.choice(crockford.ALPHABET) for _ in range(ain.BODY_LENGTH))
        for _ in range(count)
    ]


def _ain_of(body: str) -> str:
    return ain.normalize(ain.PREFIX + body + ain.check_char(body))


def _v0_check_char(body: str) -> str:
    """The deployed rule, re-implemented from the audit rather than imported."""
    total = sum(
        (position + 1) * crockford.INDEX[char] for position, char in enumerate(body)
    )
    return crockford.ALPHABET[total % 32]


# -- the quasigroup ---------------------------------------------------------


def test_quasigroup_has_every_property_the_construction_needs():
    report = ain.verify_quasigroup()

    assert report.triples_checked == 32 ** 3
    assert report.distinct_triples_checked == 32 ** 3 - 32 ** 2
    assert report.latin_square_rows
    assert report.latin_square_columns
    assert report.zero_diagonal
    assert report.anti_symmetry_violations == 0
    assert report.weak_total_anti_symmetry
    assert report.ok


def test_the_anti_symmetry_checker_is_capable_of_failing():
    """The negative control: a Latin square with a zero diagonal that is not WTA.

    Without this the WTA result above is a program that always says PASS.
    """
    violations, triples, distinct = ain.anti_symmetry_violations(
        lambda x, y: (x - y) % 32
    )

    assert triples == 32 ** 3
    assert violations == distinct


def test_the_negative_control_really_is_a_latin_square_with_a_zero_diagonal():
    table = [[(row - column) % 32 for column in range(32)] for row in range(32)]

    assert all(sorted(row) == list(range(32)) for row in table)
    assert all(
        sorted(table[row][column] for row in range(32)) == list(range(32))
        for column in range(32)
    )
    assert all(table[value][value] == 0 for value in range(32))


def test_quasigroup_table_agrees_with_the_field_operation():
    assert all(
        ain.QUASIGROUP[row][column] == ain.q32(row, column)
        for row in range(32)
        for column in range(32)
    )


def test_generator_has_order_thirty_one_so_every_weight_is_distinct():
    weights = ain.POWERS[1:ain.KEY_FORM_LENGTH + 1]

    assert len(set(weights)) == len(weights)
    assert 0 not in weights


# -- the check character ----------------------------------------------------


def test_iteration_and_closed_form_agree():
    for body in _bodies(SAMPLE * 5):
        assert ain.check_char(body) == ain.check_char_closed_form(body)


def test_check_char_refuses_a_body_that_is_not_twelve_symbols():
    body = _bodies(1)[0]

    with pytest.raises(EncodingError):
        ain.check_char(body[:-1])
    with pytest.raises(EncodingError):
        ain.check_char(body + "0")
    with pytest.raises(EncodingError):
        ain.check_char(body[:-1] + "U")


def test_single_substitution_is_always_detected():
    """Every substitution in every position of a large sample, zero misses.

    The deployed scheme misses 16 of 372 here; the closed form is
    sum over w of (gcd(w, 32) - 1), and positions 2, 4, 6, 8, 10 and 12 all
    have blind spots.
    """
    misses = []
    cases = 0
    for body in _bodies(SAMPLE):
        canonical = _ain_of(body)
        key_form = ain.key_form(canonical)
        for position in range(ain.KEY_FORM_LENGTH):
            for symbol in crockford.ALPHABET:
                if symbol == key_form[position]:
                    continue
                cases += 1
                mutated = key_form[:position] + symbol + key_form[position + 1:]
                if ain.validate(ain.PREFIX + mutated):
                    misses.append((canonical, position, symbol))

    assert cases == SAMPLE * ain.KEY_FORM_LENGTH * 31
    assert misses == []


def test_transposition_at_any_distance_is_detected():
    misses = []
    cases = 0
    for body in _bodies(SAMPLE):
        key_form = ain.key_form(_ain_of(body))
        for left in range(ain.KEY_FORM_LENGTH):
            for right in range(left + 1, ain.KEY_FORM_LENGTH):
                if key_form[left] == key_form[right]:
                    continue
                cases += 1
                swapped = list(key_form)
                swapped[left], swapped[right] = swapped[right], swapped[left]
                if ain.validate(ain.PREFIX + "".join(swapped)):
                    misses.append((key_form, left, right))

    assert cases > 0
    assert misses == []


def test_twin_errors_are_detected():
    """`aa` mistyped as `bb`, the error a weighted sum with even weights misses."""
    misses = []
    cases = 0
    rng = _rng()
    for body in _bodies(SAMPLE):
        for position in range(ain.BODY_LENGTH - 1):
            original = rng.choice(crockford.ALPHABET)
            twin = rng.choice(crockford.ALPHABET)
            if twin == original:
                continue
            seeded = (
                body[:position] + original * 2 + body[position + 2:]
            )
            mutated = (
                body[:position] + twin * 2 + body[position + 2:]
            )
            cases += 1
            valid = _ain_of(seeded)
            if ain.validate(ain.PREFIX + mutated + ain.key_form(valid)[-1]):
                misses.append((seeded, mutated))

    assert cases > 0
    assert misses == []


# -- generation -------------------------------------------------------------


def test_generated_ains_are_canonical_and_valid():
    hyphens = ain.BODY_LENGTH // ain.GROUP_SIZE + 1
    canonical_length = len(ain.PREFIX) + ain.KEY_FORM_LENGTH + hyphens

    for _ in range(SAMPLE):
        value = ain.generate()
        assert ain.validate(value)
        assert ain.normalize(value) == value
        assert len(value) == canonical_length
        assert value.count("-") == hyphens
        assert set(ain.key_form(value)) <= set(crockford.ALPHABET)


def test_generate_redraws_until_the_registry_is_free():
    seen: list[str] = []

    def is_taken(candidate: str) -> bool:
        seen.append(candidate)
        return len(seen) < 3

    value = ain.generate(is_taken)

    assert len(seen) == 3
    assert value == seen[-1]


def test_generate_gives_up_rather_than_looping_forever():
    with pytest.raises(EncodingError):
        ain.generate(lambda candidate: True, attempts=4)


def test_generated_ains_do_not_repeat():
    values = {ain.generate() for _ in range(SAMPLE)}

    assert len(values) == SAMPLE


# -- normalization ----------------------------------------------------------


def test_normalize_accepts_sloppy_input():
    canonical = _ain_of(_bodies(1)[0])
    key_form = ain.key_form(canonical)
    sloppy = [
        canonical,
        canonical.lower(),
        f"  {canonical}\t",
        key_form,
        ain.PREFIX + key_form,
        (ain.PREFIX + key_form).lower(),
        f"{ain.PREFIX} {key_form[:6]} {key_form[6:]}",
        f"{ain.PREFIX}_{key_form}",
        f"{ain.PREFIX} {key_form}",
        f"{ain.PREFIX}-{key_form[:6]}-{key_form[6:9]}-{key_form[9:]}",
    ]

    for value in sloppy:
        assert ain.normalize(value) == canonical, value
        assert ain.validate(value), value


def test_normalize_accepts_the_confusables_crockford_folds():
    body = "1" + "0" + _bodies(1)[0][2:]
    canonical = _ain_of(body)
    typed = canonical.replace("1", "I", 1).replace("0", "O", 1)

    assert typed != canonical
    assert ain.normalize(typed) == canonical
    assert ain.normalize(canonical.replace("1", "L", 1)) == canonical


def test_normalize_accepts_a_mistyped_prefix_by_length_not_by_pattern():
    canonical = _ain_of(_bodies(1)[0])
    key_form = ain.key_form(canonical)

    assert ain.normalize("A1DA-" + key_form) == canonical
    assert ain.normalize("ALDA-" + key_form) == canonical
    # Thirteen significant symbols are a bare key form, never a prefix to eat.
    prefixed_body = "A1DA" + key_form[4:]
    assert ain.normalize(prefixed_body) == ain.normalize(ain.PREFIX + prefixed_body)


def test_normalize_fails_on_unknown_characters_and_never_filters():
    canonical = _ain_of(_bodies(1)[0])
    key_form = ain.key_form(canonical)

    for junk in ("U", "u", "!", "é", "\U0001f600", "/", "."):
        with pytest.raises(EncodingError):
            ain.normalize(ain.PREFIX + junk + key_form)
        with pytest.raises(EncodingError):
            ain.normalize(ain.PREFIX + key_form + junk)
        with pytest.raises(EncodingError):
            ain.normalize(ain.PREFIX + key_form[:5] + junk + key_form[5:])


def test_the_v0_filtering_bug_cannot_recur():
    """Thirteen good symbols hidden in junk used to normalize into a valid AIN."""
    key_form = ain.key_form(_ain_of(_bodies(1)[0]))
    smuggled = "!" + "?".join(key_form) + "!"

    assert sum(1 for char in smuggled if char in crockford.INDEX) == len(key_form)
    with pytest.raises(EncodingError):
        ain.normalize(smuggled)
    assert ain.validate(smuggled) is False


def test_normalize_rejects_the_wrong_number_of_symbols():
    key_form = ain.key_form(_ain_of(_bodies(1)[0]))

    for bad in ("", key_form[:-1], key_form + "0", ain.PREFIX, key_form * 2):
        with pytest.raises(EncodingError):
            ain.normalize(bad)


def test_normalize_rejects_a_non_string():
    for bad in (None, 13, b"AIDA-0000-0000-0000-0", ["AIDA"]):
        with pytest.raises(EncodingError):
            ain.normalize(bad)


def test_an_oversized_ain_is_refused_before_any_transformation():
    """The raw length is checked first, on the unauthenticated edge.

    `normalize` ASCII-uppercases the whole string with a per-character
    generator, runs five `str.replace` passes, folds confusables over every
    character and builds a complete symbol-value list -- and only then compares
    the length against thirteen. A multi-megabyte string therefore cost about
    a second of CPU to reject, before any signature had been checked.
    """
    import time

    oversized = "A" * 5_000_000
    started = time.monotonic()
    with pytest.raises(EncodingError) as caught:
        ain.normalize(oversized)
    elapsed = time.monotonic() - started
    assert elapsed < 0.02, f"rejecting one oversized AIN took {elapsed:.3f}s"
    assert caught.value.rule == ain._LENGTH


def test_the_length_ceiling_absorbs_any_human_padding():
    """No valid input comes near the ceiling, so nothing legitimate is lost."""
    assert ain.MAX_INPUT_LENGTH > ain.KEY_FORM_LENGTH + len(ain.PREFIX)
    canonical = _ain_of(_bodies(1)[0])
    assert len(canonical) <= ain.MAX_INPUT_LENGTH
    padded = f"   {canonical.lower().replace('-', ' - ')}   "
    assert len(padded) <= ain.MAX_INPUT_LENGTH
    assert ain.normalize(padded) == canonical


def test_normalize_is_idempotent():
    for body in _bodies(SAMPLE):
        canonical = _ain_of(body)
        assert ain.normalize(canonical) == canonical
        assert ain.normalize(ain.normalize(canonical)) == canonical


def test_case_folding_is_ascii_only():
    assert crockford.ascii_upper("aida") == "AIDA"
    for untouched in ("ı", "é", "ß", "σ", "İ"):
        assert crockford.ascii_upper(untouched) == untouched
    with pytest.raises(EncodingError):
        ain.normalize("İDA-0000-0000-0000-0")


def test_validate_is_defined_through_normalize():
    canonical = _ain_of(_bodies(1)[0])
    key_form = ain.key_form(canonical)
    grouped_oddly = f"{ain.PREFIX}-{key_form[:6]}-{key_form[6:9]}-{key_form[9:]}"

    assert ain.validate(grouped_oddly) is True
    assert ain.validate(key_form) is True
    assert ain.normalize(grouped_oddly) == canonical


def test_validate_returns_false_and_never_raises():
    for bad in ("", "nonsense", None, 42, "AIDA-????-????-????-?"):
        assert ain.validate(bad) is False


def test_symbol_values_and_render_are_inverses():
    for body in _bodies(16):
        assert crockford.render(crockford.symbol_values(body)) == body
        assert crockford.encode_int(crockford.decode_int(body), len(body)) == body

    with pytest.raises(EncodingError):
        crockford.render([0, 32])
    with pytest.raises(EncodingError):
        crockford.render([-1])


def test_key_form_and_body_are_the_indexable_parts():
    canonical = _ain_of(_bodies(1)[0])

    assert len(ain.key_form(canonical)) == ain.KEY_FORM_LENGTH
    assert len(ain.body_of(canonical)) == ain.BODY_LENGTH
    assert ain.key_form(canonical).startswith(ain.body_of(canonical))
    assert "-" not in ain.key_form(canonical)


# -- v0 detection and migration ---------------------------------------------


def test_v0_check_char_matches_the_deployed_rule():
    for body in _bodies(SAMPLE):
        assert ain.v0_check_char(body) == _v0_check_char(body)


def test_is_v0_form_detects_a_legacy_ain():
    detected = 0
    differing = 0
    for body in _bodies(SAMPLE * 2):
        legacy = ain.PREFIX + body + _v0_check_char(body)
        assert ain.is_v0_form(legacy)
        detected += 1
        if _v0_check_char(body) != ain.check_char(body):
            differing += 1
            assert ain.validate(legacy) is False

    assert detected == SAMPLE * 2
    assert differing > 0


def test_is_v0_form_is_false_for_a_freshly_minted_ain():
    coincidences = 0
    for _ in range(SAMPLE * 2):
        value = ain.generate()
        if ain.is_v0_form(value):
            coincidences += 1
            body = ain.body_of(value)
            assert _v0_check_char(body) == ain.check_char(body)

    assert coincidences < SAMPLE


def test_is_v0_form_is_false_for_garbage():
    for bad in ("", "nonsense", None, "AIDA-????-????-????-?"):
        assert ain.is_v0_form(bad) is False


def test_migration_is_recomputation_and_preserves_the_body():
    for body in _bodies(SAMPLE):
        legacy = ain.PREFIX + body + _v0_check_char(body)
        migrated = ain.recheck_v0(legacy)

        assert ain.validate(migrated)
        assert ain.body_of(migrated) == body
        assert ain.normalize(migrated) == migrated


# -- against the published vectors ------------------------------------------


def test_published_identities_are_valid_v1_ains():
    published = vectors.skip_if_missing()
    if not published.identities:
        pytest.skip(f"{published.path} publishes no identity table")

    checked = 0
    for row in published.identities:
        value = row.get("ain")
        if not value:
            continue
        checked += 1
        assert ain.validate(value), row
        assert ain.normalize(value) == value, row
        assert ain.check_char(ain.body_of(value)) == ain.key_form(value)[-1], row

    assert checked > 0
