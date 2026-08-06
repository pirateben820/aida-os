"""
The one timestamp profile: RFC 3339, UTC, `Z`, second precision.

No fractional seconds, no numeric offset, no lowercase separators. The
predecessor system carried three profiles at once and compared them as
strings, so this module has exactly one canonical form and refuses every
near-miss rather than repairing it.

Canonical-in, normalize-out applies here as everywhere: `parse_ts` rejects a
non-canonical string outright, because a timestamp inside a signed object was
covered by the signature in whatever form it arrived and repairing it into
validity would verify bytes nobody signed. `format_ts` is the outbound
direction and is where a `datetime` becomes canonical.

Clock skew tolerance is +/-5 minutes on all verifications.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .errors import EncodingError, ExpiryError, PolicyError

SKEW_SECONDS = 300
SKEW = timedelta(seconds=SKEW_SECONDS)

_PATTERN = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z")
_PROFILE = "RFC 3339 UTC, Z suffix, second precision, no fractional seconds"

_CEILING = "a public knob may tighten a check and MUST NOT widen it away"


def require_bounded(value: object, member: str, ceiling: int, *, why: str) -> int:
    """An integer bound a caller may tighten and never widen past `ceiling`.

    **The class, not the instance.** A knob that can be set to a value which
    disables a security property is the disappearing-check class wearing a
    number: `card.verify_card`'s `skew_seconds` is step 7's entire validity
    window and the card lifetime is the only expiry an offline door has;
    `key_set_max_age_seconds` is the ceiling whose whole purpose is that a key
    whose status has become `revoked` takes effect; `verify_withdrawal`'s
    `tolerance_seconds` is the refusal of a notice dated a year ahead. Ten
    years of any of them was accepted, silently, through a `**verify_options`
    or a constructor keyword -- the places an operator is least likely to be
    reading a signature.

    `why` names, in the message, the check the widened value would have
    removed, because a refusal that does not say what it protects is a refusal
    an operator raises the ceiling to get past.

    Refused, never clamped: a silently repaired configuration value is a
    deployment running a rule nobody chose. `SweepPolicy`'s ruling,
    `stale_after`'s, and now this.

    **It lives here, and there is exactly one copy.** It was written twice --
    once in `card` and once in `login`, one line apart in intent and in two
    modules in fact -- with a test that ran both against the same inputs and a
    docstring recording that a shared home was impossible because `login`
    imports `card` and not the reverse. That reasoning was right about those
    two and wrong about the package: `ledger` imports neither, and the third
    copy would have gone there. `timefmt` is below every module that needs the
    rule, it already owns `SKEW_SECONDS` and every tolerance these ceilings are
    expressed against, and two implementations of one rule is the
    asymmetric-sibling shape this package has now closed five times.
    `card.require_bounded` and `login.require_bounded` are re-exports of this
    function and are the same object.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError(
            f"{member} must be an integer, got {type(value).__name__}", rule=_CEILING
        )
    if not 0 <= value <= ceiling:
        raise PolicyError(
            f"{member} is {value}, outside [0, {ceiling}]; {why}", rule=_CEILING
        )
    return value


def parse_ts(value: str) -> datetime:
    """Parse a canonical timestamp into a timezone-aware UTC datetime."""
    if not isinstance(value, str):
        raise EncodingError(
            f"a timestamp must be a string, got {type(value).__name__}", rule=_PROFILE
        )
    match = _PATTERN.match(value)
    if match is None:
        raise EncodingError(f"{value!r} is not in the canonical form", rule=_PROFILE)
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as exc:
        raise EncodingError(f"{value!r} is not a real instant: {exc}", rule=_PROFILE) from exc


def format_ts(value: datetime) -> str:
    """Render a timezone-aware datetime as a canonical timestamp, in UTC."""
    if not isinstance(value, datetime):
        raise EncodingError(
            f"expected a datetime, got {type(value).__name__}", rule=_PROFILE
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise EncodingError("a naive datetime has no defined instant", rule=_PROFILE)
    utc = value.astimezone(timezone.utc)
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}Z"
    )


def now_ts() -> str:
    """The current instant as a canonical timestamp."""
    return format_ts(datetime.now(timezone.utc))


def is_canonical_ts(value: object) -> bool:
    """True if `value` is already a canonical timestamp string."""
    if not isinstance(value, str):
        return False
    try:
        parse_ts(value)
    except EncodingError:
        return False
    return True


def require_canonical_ts(value: object, member: str) -> str:
    """Return `value` unchanged if canonical; a signed value is never repaired."""
    if not isinstance(value, str) or not is_canonical_ts(value):
        raise EncodingError(
            f"{member} is {value!r}, which is not canonical and MUST NOT be normalized"
            " into validity inside a signed object",
            rule="canonical-in, normalize-out",
        )
    return value


def duration_seconds(start: str | datetime, end: str | datetime) -> int:
    """Whole seconds from `start` to `end`; negative if `end` precedes `start`."""
    return int((_coerce(end) - _coerce(start)).total_seconds())


def within_skew(
    left: str | datetime,
    right: str | datetime,
    tolerance_seconds: int = SKEW_SECONDS,
) -> bool:
    """True if two instants agree to within the clock-skew tolerance."""
    return abs(duration_seconds(left, right)) <= tolerance_seconds


def within_window(
    instant: str | datetime,
    not_before: str | datetime | None,
    not_after: str | datetime | None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> bool:
    """The one validity-window predicate: `nb - skew <= t < na + skew`.

    Stated once because it governs three places that must agree -- an issuer
    key in the well-known document, the same key in its key-history chain, and
    a ledger block evaluated against it. Without the tolerance a hand-off block
    signed by the outgoing key at exactly its `not_after` -- the common case at
    every rotation -- falls outside a window it is meant to be inside, and a
    verifier applying the strict reading rejects a conforming chain.

    An empty string or None on either side means unbounded on that side.
    """
    if not_before:
        if duration_seconds(not_before, instant) < -tolerance_seconds:
            return False
    if not_after:
        if duration_seconds(not_after, instant) >= tolerance_seconds:
            return False
    return True


def check_fresh(
    claimed: str | datetime,
    reference: str | datetime | None = None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> None:
    """Refuse a claimed instant that is not within skew of the reference clock."""
    now = _coerce(reference) if reference is not None else datetime.now(timezone.utc)
    drift = duration_seconds(now, claimed)
    if abs(drift) > tolerance_seconds:
        raise ExpiryError(
            f"timestamp is {drift}s from the reference clock,"
            f" beyond the +/-{tolerance_seconds}s tolerance",
            rule=f"clock skew tolerance +/-{tolerance_seconds}s",
        )


def check_not_expired(
    expires_at: str | datetime,
    reference: str | datetime | None = None,
    tolerance_seconds: int = SKEW_SECONDS,
) -> None:
    """Refuse an instant that has passed, allowing the skew tolerance."""
    now = _coerce(reference) if reference is not None else datetime.now(timezone.utc)
    overdue = duration_seconds(expires_at, now)
    if overdue > tolerance_seconds:
        raise ExpiryError(
            f"expired {overdue}s ago, beyond the +/-{tolerance_seconds}s tolerance",
            rule=f"expiry with +/-{tolerance_seconds}s skew tolerance",
        )


def _coerce(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise EncodingError("a naive datetime has no defined instant", rule=_PROFILE)
        return value.astimezone(timezone.utc)
    return parse_ts(value)


__all__ = [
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
    "require_bounded",
]
