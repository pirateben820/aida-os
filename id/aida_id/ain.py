"""
The v1 AIN -- `AIDA-XXXX-XXXX-XXXX-C`.

Twelve Crockford base32 body symbols (60 random bits) and one check character.
The check character is a Damm system over `Q32`, the order-32 quasigroup

    Q32(c, s) = K (x) (c (+) s)

on GF(2^5) in polynomial basis with reduction polynomial x^5 + x^2 + 1 and
K = 2, the field generator. `Q32` has a zero diagonal, is a Latin square, and
is weakly totally anti-symmetric. `verify_quasigroup()` proves all three by
enumerating every one of the 32^3 triples; it is a test, never an import side
effect.

This replaces v0's mod-32 weighted sum, which missed 4.30% of single-character
substitutions because the modulus 32 and the weights 1..12 share factors. K has
multiplicative order 31, so the thirteen positional weights are distinct and
non-zero and every single-symbol substitution and every transposition at any
distance moves the check character.

The AIN is a handle, not an identity. It is scoped to `(issuer, ain)`,
cross-issuer collisions are possible and harmless, and a bare AIN is never a
global identifier: verification always resolves through the root key.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Callable, Sequence

from . import crockford
from .crockford import ALPHABET
from .errors import EncodingError

PREFIX = "AIDA"
BODY_LENGTH = 12
KEY_FORM_LENGTH = 13
GROUP_SIZE = 4

MAX_INPUT_LENGTH = 64
"""The longest raw string `normalize` will look at twice.

The canonical form is 21 characters and the longest sloppy form anyone types
is a little longer; 64 absorbs any human padding and nothing legitimate comes
near it. The ceiling exists because `normalize` sits on the unauthenticated
edge -- `require_canonical_ain` runs before any signature is checked -- and
every transformation below is linear in the input, so without it a caller
buys a second of CPU with one request.
"""

GF_POLY = 0b100101
GF_GENERATOR = 2

_SHAPE = "an AIN is 12 body symbols and 1 check character"
_LENGTH = "an AIN has 13 significant symbols after normalization"
_TYPE = "an AIN is a string"


def gf_mul(a: int, b: int) -> int:
    """Carry-less multiplication in GF(2^5) modulo x^5 + x^2 + 1."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        b >>= 1
        a <<= 1
        if a & 0b100000:
            a ^= GF_POLY
    return product


def q32(interim: int, symbol: int) -> int:
    """The quasigroup operation: K (x) (interim (+) symbol)."""
    return gf_mul(GF_GENERATOR, interim ^ symbol)


QUASIGROUP: tuple[tuple[int, ...], ...] = tuple(
    tuple(q32(row, column) for column in range(32)) for row in range(32)
)


def _generator_powers(highest: int) -> tuple[int, ...]:
    powers = [1]
    for _ in range(highest):
        powers.append(gf_mul(powers[-1], GF_GENERATOR))
    return tuple(powers)


POWERS: tuple[int, ...] = _generator_powers(KEY_FORM_LENGTH)


def damm(symbols: Sequence[int]) -> int:
    """Fold symbol indices through Q32 from the interim 0."""
    interim = 0
    for symbol in symbols:
        interim = QUASIGROUP[interim][symbol]
    return interim


def _body_values(body: str) -> list[int]:
    if len(body) != BODY_LENGTH:
        raise EncodingError(
            f"AIN body must be {BODY_LENGTH} symbols, got {len(body)}", rule=_SHAPE
        )
    return crockford.symbol_values(body)


def check_char(body: str) -> str:
    """The check character over the twelve canonical body symbols."""
    return ALPHABET[damm(_body_values(body))]


def check_char_closed_form(body: str) -> str:
    """The same value as a weighted sum: XOR over i of K^(13-i) (x) v_i.

    Q32 is affine over GF(32), so the iteration collapses. Kept as an
    independent second implementation of one construction.
    """
    accumulator = 0
    for position, value in enumerate(_body_values(body)):
        accumulator ^= gf_mul(POWERS[BODY_LENGTH - position], value)
    return ALPHABET[accumulator]


def normalize(value: str) -> str:
    """Map sloppy input to the canonical hyphenated form, or fail.

    The step order is load-bearing. The literal prefix is stripped before the
    confusable folding, because `A` and `D` are alphabet members while `I` is
    not, so an unstripped prefix contributes phantom body symbols -- a shipped
    bug that broke every input. A prefix mistyped as `A1DA` or `ALDA` survives
    folding as four real symbols and is disambiguated by length, never by
    pattern: seventeen significant symbols can only be a prefixed AIN.
    """
    if not isinstance(value, str):
        raise EncodingError(f"AIN must be a string, got {type(value).__name__}", rule=_TYPE)
    if len(value) > MAX_INPUT_LENGTH:
        raise EncodingError(
            f"AIN input is {len(value)} characters, more than the"
            f" {MAX_INPUT_LENGTH} any form of an AIN can need",
            rule=_LENGTH,
        )
    text = crockford.strip_separators(crockford.ascii_upper(value.strip()))
    if text.startswith(PREFIX):
        text = text[len(PREFIX):]
    text = crockford.fold_confusables(text)
    folded_prefix = crockford.fold_confusables(PREFIX)
    if len(text) == KEY_FORM_LENGTH + len(PREFIX) and text.startswith(folded_prefix):
        text = text[len(PREFIX):]
    crockford.symbol_values(text)
    if len(text) != KEY_FORM_LENGTH:
        raise EncodingError(
            f"AIN has {len(text)} significant symbols, expected {KEY_FORM_LENGTH}",
            rule=_LENGTH,
        )
    body, check = text[:BODY_LENGTH], text[BODY_LENGTH]
    return f"{PREFIX}-{crockford.group(body, GROUP_SIZE)}-{check}"


def key_form(value: str) -> str:
    """The thirteen significant symbols of an AIN, prefix and hyphens gone.

    Every index, lookup key and path component is built from this, never from
    raw input.
    """
    return normalize(value).split("-", 1)[1].replace("-", "")


def body_of(value: str) -> str:
    """The twelve body symbols -- the 60 bits that identify."""
    return key_form(value)[:BODY_LENGTH]


def validate(value: str) -> bool:
    """True if `value` normalizes and its check character holds.

    Validity is defined through normalization, which removes the ordering
    question that made the two deployed nodes disagree: one normalized then
    validated, the other validated then normalized, and the same input was
    accepted by one endpoint and rejected by the other.
    """
    try:
        symbols = crockford.symbol_values(key_form(value))
    except EncodingError:
        return False
    return damm(symbols) == 0


def generate(is_taken: Callable[[str], bool] | None = None, attempts: int = 32) -> str:
    """Mint an AIN from a CSPRNG, redrawing on registry collision.

    No part of the body may be derived from a channel account identifier,
    username, timestamp or counter. `is_taken` is the issuer's own registry
    lookup: an AIN is unique by construction within one issuer, and only
    within one issuer.
    """
    for _ in range(attempts):
        body = "".join(secrets.choice(ALPHABET) for _ in range(BODY_LENGTH))
        candidate = normalize(PREFIX + body + check_char(body))
        if is_taken is None or not is_taken(candidate):
            return candidate
    raise EncodingError(
        f"no free AIN after {attempts} draws", rule="an issuer redraws on collision"
    )


def v0_check_char(body: str) -> str:
    """The deployed v0 check character: sum of (i+1)*INDEX(body[i]) mod 32.

    Published for migration detection only. A v1 implementation MUST NOT accept
    it on any live protocol path -- dual acceptance reinstates v0's blind spots
    across the whole namespace and makes the failures invisible in the logs.
    """
    total = sum(
        (position + 1) * value for position, value in enumerate(_body_values(body))
    )
    return ALPHABET[total % 32]


def is_v0_form(value: str) -> bool:
    """True if `value`'s thirteenth character is the v0 check character.

    Migration detection. v0 and v1 AINs have identical shape and differ only in
    that character, so the two schemes agree by coincidence on 1 body in 32 and
    this predicate can be true at the same time as `validate()`. Neither fact
    licenses accepting a v0 AIN: an issuer recomputes the check character over
    the stored body with `recheck_v0` and records an `ain_recheck` ledger event.
    """
    try:
        symbols = key_form(value)
    except EncodingError:
        return False
    return v0_check_char(symbols[:BODY_LENGTH]) == symbols[BODY_LENGTH]


def recheck_v0(value: str) -> str:
    """Recompute a v0 AIN's check character under v1, preserving the body.

    Migration is recomputation, not reissue: the 60-bit body is the part that
    identifies, so no binding, chain, trust row or registry key is invalidated.
    """
    body = body_of(value)
    return normalize(PREFIX + body + check_char(body))


@dataclass(frozen=True)
class QuasigroupReport:
    """The outcome of the exhaustive check of Q32's required properties."""

    latin_square_rows: bool
    latin_square_columns: bool
    zero_diagonal: bool
    weak_total_anti_symmetry: bool
    triples_checked: int
    distinct_triples_checked: int
    anti_symmetry_violations: int

    @property
    def ok(self) -> bool:
        return (
            self.latin_square_rows
            and self.latin_square_columns
            and self.zero_diagonal
            and self.weak_total_anti_symmetry
        )


def anti_symmetry_violations(
    operation: Callable[[int, int], int] = q32,
) -> tuple[int, int, int]:
    """Count weak-total-anti-symmetry violations over all 32^3 triples.

    WTA is `(z * x) * y = (z * y) * x  =>  x = y`, exactly the condition under
    which transposing two symbols changes the running interim. `operation` is a
    parameter so the same checker can be pointed at a table that is a Latin
    square with a zero diagonal but is *not* WTA: a checker that cannot report
    a failure is not evidence.

    Returns (violations, triples examined, triples with x != y).
    """
    table = tuple(
        tuple(operation(row, column) for column in range(32)) for row in range(32)
    )
    violations = 0
    triples = 0
    distinct = 0
    for z in range(32):
        row = table[z]
        for x in range(32):
            left = table[row[x]]
            for y in range(32):
                triples += 1
                if x == y:
                    continue
                distinct += 1
                if left[y] == table[row[y]][x]:
                    violations += 1
    return violations, triples, distinct


def verify_quasigroup() -> QuasigroupReport:
    """Prove Q32's Latin-square, zero-diagonal and WTA properties by enumeration.

    Never run at import. The construction is either verified by a test that is
    capable of failing, or it is merely asserted.
    """
    rows = all(sorted(QUASIGROUP[row]) == list(range(32)) for row in range(32))
    columns = all(
        sorted(QUASIGROUP[row][column] for row in range(32)) == list(range(32))
        for column in range(32)
    )
    diagonal = all(QUASIGROUP[value][value] == 0 for value in range(32))
    violations, triples, distinct = anti_symmetry_violations()
    return QuasigroupReport(
        latin_square_rows=rows,
        latin_square_columns=columns,
        zero_diagonal=diagonal,
        weak_total_anti_symmetry=violations == 0,
        triples_checked=triples,
        distinct_triples_checked=distinct,
        anti_symmetry_violations=violations,
    )


__all__ = [
    "PREFIX",
    "BODY_LENGTH",
    "KEY_FORM_LENGTH",
    "MAX_INPUT_LENGTH",
    "GF_POLY",
    "GF_GENERATOR",
    "QUASIGROUP",
    "POWERS",
    "QuasigroupReport",
    "gf_mul",
    "q32",
    "damm",
    "check_char",
    "check_char_closed_form",
    "normalize",
    "key_form",
    "body_of",
    "validate",
    "generate",
    "v0_check_char",
    "is_v0_form",
    "recheck_v0",
    "anti_symmetry_violations",
    "verify_quasigroup",
]
