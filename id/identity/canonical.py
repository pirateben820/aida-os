"""
Canonical serialisation — the exact bytes every signature covers.

Every signed document in this system (.id payload, member card, ledger
block, attestation, presentation) is signed over the SAME canonical
form: JSON with sorted keys, no whitespace, ASCII-escaped. Two parties
that disagree about these bytes will disagree about every signature, so
there is exactly one implementation and everything calls it.

Stdlib only, on purpose — a verifier must be able to check a signature
without pydantic, without the rest of AIDA OS, and ideally without this
package at all (the format is 4 lines to reimplement).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Iterable, Mapping


def canonical_bytes(doc: Mapping, *, exclude: Iterable[str] = ()) -> bytes:
    """
    Stable bytes for a document.

    `exclude` drops top-level keys before serialising — used for fields
    that are computed FROM the canonical bytes and therefore cannot be
    inside them (a block's own `hash` and `sig`).
    """
    skip = set(exclude)
    body = {k: v for k, v in doc.items() if k not in skip}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def digest(doc: Mapping, *, exclude: Iterable[str] = ()) -> str:
    """SHA-256 (hex) of the canonical bytes."""
    return hashlib.sha256(canonical_bytes(doc, exclude=exclude)).hexdigest()


# ---------------------------------------------------------------------------
# Timestamps
#
# Timestamps live inside the signed bytes, so two implementations that
# format them differently produce different signatures over the same
# logical document. One writer, one reader, one format: RFC 3339 UTC
# with a trailing Z and no sub-second part.
# ---------------------------------------------------------------------------

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utcnow() -> datetime:
    """Timezone-aware current UTC time, truncated to whole seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(moment: datetime) -> str:
    """Render a datetime as the canonical timestamp string."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime(ISO_FORMAT)


def parse_iso(text: str) -> datetime:
    """
    Parse a canonical timestamp, tolerating the older `+00:00` form.

    Existing .id files were written with `datetime.isoformat()`, so the
    reader accepts both spellings even though the writer emits only one.
    Always returns a timezone-aware UTC datetime.
    """
    if not text:
        raise ValueError("empty timestamp")
    normalised = text.strip()
    if normalised.endswith("Z"):
        normalised = normalised[:-1] + "+00:00"
    moment = datetime.fromisoformat(normalised)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def expiry(days: int, *, now: datetime | None = None) -> str:
    """Canonical timestamp `days` in the future."""
    return to_iso((now or utcnow()) + timedelta(days=days))
