"""
Typed failures for AIDA-ID v1.

Every rejection in this package raises one of these and names the rule it
violated. A caller therefore never has to parse a message to learn what
failed, and no rejection can be mistaken for a soft "returned False".
"""
from __future__ import annotations


class AidaIdError(Exception):
    """Base for every AIDA-ID v1 rejection."""

    def __init__(self, message: str, *, rule: str) -> None:
        super().__init__(f"{message} [rule: {rule}]")
        self.message = message
        self.rule = rule


class CanonicalizationError(AidaIdError):
    """RFC 8785 canonicalization refused the value, or the value is a float."""


class EncodingError(AidaIdError):
    """A value is not in the canonical encoding its rule fixes."""


class SignatureError(AidaIdError):
    """A key, an algorithm, or a signature verification failed."""


class MemberSetError(AidaIdError):
    """A signed object's member set is not byte-exactly its registry row."""


class ExpiryError(AidaIdError):
    """A timestamp lies outside its window or outside the skew tolerance."""


class PolicyError(AidaIdError):
    """A registry, configuration, or trust rule refused the operation."""


__all__ = [
    "AidaIdError",
    "CanonicalizationError",
    "EncodingError",
    "SignatureError",
    "MemberSetError",
    "ExpiryError",
    "PolicyError",
]
