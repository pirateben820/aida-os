"""
RFC 8785 JSON Canonicalization Scheme for AIDA-ID v1.

The signed bytes of every object in this specification end in `JCS(object)`,
so canonicalization is the one place where a divergence between two
implementations becomes a signature that verifies on one node and fails on
another. This module wraps the `rfc8785` reference library rather than
re-deriving the scheme.

On top of RFC 8785 it enforces the specification's integers-only rule.
The library will happily serialise `1.0` as `1` and `1.5` as `1.5`; both are
valid RFC 8785 and both are a rejection here. A float in a to-be-signed
object is a defect in the producer, and rounding it into a valid signature
hides the defect behind bytes the producer never meant to sign. Numbers
outside the IEEE 754 safe-integer range are refused for the same reason:
Python and ECMAScript disagree about them and the disagreement is silent.
"""
from __future__ import annotations

from typing import Any

import rfc8785

from .errors import CanonicalizationError

MAX_SAFE_INTEGER = 2 ** 53 - 1
MIN_SAFE_INTEGER = -(2 ** 53 - 1)

_INTEGERS_ONLY = "integers only in signed JSON, no floats"
_SAFE_RANGE = "integers within the IEEE 754 safe range"
_JSON_TYPES = "RFC 8785 value types"
_STRING_KEYS = "RFC 8785 object keys are strings"


def canonicalize(obj: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 serialization of a JSON value."""
    _check(obj, "$")
    try:
        return rfc8785.dumps(obj)
    except rfc8785.CanonicalizationError as exc:
        raise CanonicalizationError(str(exc), rule="RFC 8785") from exc


def is_canonical(raw: bytes, obj: Any) -> bool:
    """True if `raw` is exactly the canonical serialization of `obj`."""
    return raw == canonicalize(obj)


def nesting_depth(text: str, maximum: int, *, subject: str) -> int:
    """The deepest nesting in `text`, or a rejection past `maximum`.

    One pass tracking string and escape state, so a bracket inside a string
    literal is not counted as structure. This runs *before* `json.loads`,
    because CPython's scanner answers deep nesting with `RecursionError` -- an
    untyped `RuntimeError` raised near the stack limit, where even the handler
    is unreliable. Every other rejection in this package is an `AidaIdError`
    and this one is too; the `RecursionError` catch stays only as a backstop.

    It lives here, beside `canonicalize`, because it is one I-JSON rule. Cards
    and receipts set different ceilings -- a card nests five levels, a claim
    set is flat -- but they do not get to disagree about what a level *is*,
    which is what two copies of this walk would eventually mean.
    """
    depth = 0
    deepest = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if depth > maximum:
                    raise CanonicalizationError(
                        f"{subject} nests {depth} levels deep, beyond the"
                        f" {maximum}-level ceiling",
                        rule="I-JSON",
                    )
        elif character in "]}":
            depth -= 1
    return deepest


def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, float):
        raise CanonicalizationError(
            f"{path} is a float ({value!r}); express it as an integer or a string",
            rule=_INTEGERS_ONLY,
        )
    if isinstance(value, int):
        if not MIN_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalizationError(
                f"{path} is {value}, outside +/-(2^53 - 1); express it as a string",
                rule=_SAFE_RANGE,
            )
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    f"{path} has a non-string key {key!r}", rule=_STRING_KEYS
                )
            _check(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    raise CanonicalizationError(
        f"{path} is {type(value).__name__}, which is not a JSON value type",
        rule=_JSON_TYPES,
    )


__all__ = [
    "canonicalize",
    "is_canonical",
    "nesting_depth",
    "MAX_SAFE_INTEGER",
    "MIN_SAFE_INTEGER",
]
