"""
Crockford base32, with the normalization discipline v1 requires.

The alphabet is Crockford's: RFC 4648 base32 without `I`, `L`, `O` and `U`.
`I`/`L` fold to `1` and `O` folds to `0` on input, so a value can be read
aloud and typed back.

One rule separates this module from the deployed v0 implementation, and it is
the reason the module exists: **an unknown character is an error.** v0 filtered
its input down to alphabet members, so arbitrary junk containing thirteen good
symbols normalized into a valid identifier. Every function here fails instead.

Case folding is ASCII-only. Locale-sensitive mapping turns `i` into U+0130 in
`tr-TR` and `az`, after which a published MUST-accept value is rejected.
"""
from __future__ import annotations

from .errors import EncodingError

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
INDEX = {char: value for value, char in enumerate(ALPHABET)}

CONFUSABLES = {"I": "1", "L": "1", "O": "0"}
SEPARATORS = ("-", " ", "_", "\t", "\u00a0")

_NEVER_FILTER = "normalization fails on a character outside the alphabet, it never filters"
_SYMBOL_RANGE = "a Crockford symbol is an index in 0..31"
_FITS = "a rendered value must fit the symbol count it is rendered into"


def ascii_upper(text: str) -> str:
    """Uppercase U+0061-U+007A and leave every other code point unchanged."""
    return "".join(
        chr(ord(char) - 32) if "a" <= char <= "z" else char for char in text
    )


def fold_confusables(text: str) -> str:
    """Apply Crockford's lenient input mapping: `I`, `L` to `1` and `O` to `0`."""
    return "".join(CONFUSABLES.get(char, char) for char in text)


def strip_separators(text: str) -> str:
    """Delete the separator characters a human may type between groups."""
    for separator in SEPARATORS:
        text = text.replace(separator, "")
    return text


def symbol_values(text: str) -> list[int]:
    """Alphabet indices of `text`, refusing the first character outside it."""
    values = []
    for char in text:
        try:
            values.append(INDEX[char])
        except KeyError:
            raise EncodingError(
                f"invalid character {char!r}", rule=_NEVER_FILTER
            ) from None
    return values


def render(values: list[int]) -> str:
    """Alphabet characters for a sequence of indices."""
    for value in values:
        if not 0 <= value < 32:
            raise EncodingError(f"symbol value {value} is out of range", rule=_SYMBOL_RANGE)
    return "".join(ALPHABET[value] for value in values)


def encode_int(value: int, length: int) -> str:
    """Render `value` as exactly `length` symbols, most significant first."""
    if length <= 0:
        raise EncodingError("symbol count must be positive", rule=_FITS)
    if value < 0:
        raise EncodingError("value must not be negative", rule=_FITS)
    if value >= 1 << (5 * length):
        raise EncodingError(f"value does not fit in {length} symbols", rule=_FITS)
    return "".join(
        ALPHABET[(value >> (5 * (length - 1 - position))) & 31]
        for position in range(length)
    )


def decode_int(text: str) -> int:
    """Integer value of a symbol string, most significant symbol first."""
    value = 0
    for symbol in symbol_values(text):
        value = (value << 5) | symbol
    return value


def group(text: str, size: int) -> str:
    """Hyphenate `text` into groups of `size`."""
    if size <= 0:
        raise EncodingError("group size must be positive", rule=_FITS)
    return "-".join(text[start:start + size] for start in range(0, len(text), size))


__all__ = [
    "ALPHABET",
    "INDEX",
    "CONFUSABLES",
    "SEPARATORS",
    "ascii_upper",
    "fold_confusables",
    "strip_separators",
    "symbol_values",
    "render",
    "encode_int",
    "decode_int",
    "group",
]
