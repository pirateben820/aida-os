"""
The identity store — and the wall down the middle of it.

Three kinds of thing live here and they must never be confused:

    local_members         people THIS instance has admitted. The only
                          table that grants anything.
    known_identities      cards we have seen. Who exists. Evidence.
    foreign_attestations  what other instances claim. Evidence.

Rank and permissions are ALWAYS computed locally, from `local_members`
alone. Importing a stranger's card must not be able to grant them
anything, and the way to be sure of that is not to write careful code —
it is to make the careless code impossible.

So the rule is enforced by SQLite. `permission_view()` runs under an
authorizer callback that returns SQLITE_DENY for any read of an
evidence table. A future edit that joins `known_identities` into the
permission query does not produce a subtle privilege bug; it raises
`sqlite3.DatabaseError: access denied` the first time it runs, in the
test suite, before review.

The wall is one-way
-------------------
Evidence may SUBTRACT authority and never add it. `record_revocation()`
suspends a matching local member, because a signal that a key is burnt
should reach the permission check immediately. Nothing in this module
moves in the other direction: the only way into `local_members` is
`admit_local_member()`, which takes explicit named arguments so no
foreign dict can ever be splatted into a grant.

Column names carry the same defence. Foreign claims are stored as
`home_rank` / `home_trust`; local authority is `rank` / `trust_score`.
The two sets are disjoint, so an `INSERT ... SELECT` between the tables
fails on unknown columns rather than silently promoting somebody.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterable

from . import canonical
from .attest import Attestation, verify_attestation
from .card import EquivocationError, MemberCard, verify_card

DEFAULT_DB_PATH = Path("/var/lib/aida/identity.db")

#: The only table a permission decision may read.
PERMISSION_TABLES = frozenset({"local_members"})

#: Tables that hold other people's claims. Never consulted for authority.
EVIDENCE_TABLES = frozenset({
    "known_identities",
    "foreign_attestations",
    "revoked_keys",
    "issuer_allowlist",
    "seen_tips",
})

#: Allowed provenances for a revocation. Both are deliberate acts.
REVOCATION_SOURCES = frozenset({"self-signed", "admin"})


class RevokedIdentity(Exception):
    """Raised when a card is presented for a key already known to be revoked."""


class BoundaryViolation(Exception):
    """Raised when foreign field names reach a local-authority write path."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS local_members (
    ain          TEXT PRIMARY KEY,
    public_key   TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    rank         TEXT NOT NULL DEFAULT 'crew',
    trust_score  INTEGER NOT NULL DEFAULT 0,
    suspended    INTEGER NOT NULL DEFAULT 0,
    approved_by  TEXT NOT NULL DEFAULT '',
    admitted_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS known_identities (
    public_key   TEXT PRIMARY KEY,
    ain          TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    seq          INTEGER NOT NULL,
    ledger_tip   TEXT NOT NULL DEFAULT '',
    card_sha256  TEXT NOT NULL,
    card_json    TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT '',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS known_identities_ain ON known_identities (ain);

CREATE TABLE IF NOT EXISTS foreign_attestations (
    id                TEXT PRIMARY KEY,
    subject_key       TEXT NOT NULL,
    issuer_key        TEXT NOT NULL,
    membership        TEXT NOT NULL DEFAULT '',
    home_rank         TEXT NOT NULL DEFAULT '',
    home_trust        INTEGER NOT NULL DEFAULT 0,
    expires_at        TEXT NOT NULL,
    attestation_json  TEXT NOT NULL,
    seen_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS foreign_attestations_subject
    ON foreign_attestations (subject_key);

CREATE TABLE IF NOT EXISTS revoked_keys (
    public_key  TEXT PRIMARY KEY,
    revoked_at  TEXT NOT NULL,
    source      TEXT NOT NULL,
    evidence    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS issuer_allowlist (
    issuer_key  TEXT PRIMARY KEY,
    label       TEXT NOT NULL DEFAULT '',
    added_by    TEXT NOT NULL DEFAULT '',
    added_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seen_tips (
    public_key   TEXT PRIMARY KEY,
    seq          INTEGER NOT NULL,
    ledger_tip   TEXT NOT NULL DEFAULT '',
    card_sha256  TEXT NOT NULL,
    seen_at      TEXT NOT NULL
);
"""


def open_db(path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open (creating if needed) the identity database."""
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# The wall
# ---------------------------------------------------------------------------

# Bound at import so a Python without these constants fails here, loudly,
# instead of leaving an authorizer that quietly never denies anything.
# A security control that can silently no-op is worse than none.
_SQLITE_READ = sqlite3.SQLITE_READ
_SQLITE_DENY = sqlite3.SQLITE_DENY
_SQLITE_OK = sqlite3.SQLITE_OK


def _permission_authorizer(action, arg1, arg2, db_name, trigger):
    """
    Deny every read of an evidence table.

    SQLite calls this while preparing each statement, so a query that
    touches `known_identities` fails at prepare time — it cannot even
    run and return a wrong answer.
    """
    if action == _SQLITE_READ and arg1 in EVIDENCE_TABLES:
        return _SQLITE_DENY
    return _SQLITE_OK


@contextmanager
def permission_scope(conn: sqlite3.Connection):
    """
    Run a block where evidence tables are unreadable.

    Any code path that decides what somebody is allowed to do belongs
    inside this. It is cheap, and it converts an invariant that would
    otherwise rely on everyone remembering it into one the database
    refuses to break.
    """
    conn.set_authorizer(_permission_authorizer)
    try:
        yield conn
    finally:
        conn.set_authorizer(None)


def permission_view(conn: sqlite3.Connection, ain: str) -> dict | None:
    """
    Everything the permission check is allowed to know about someone.

    Returns None for anyone this instance has not admitted — including
    members whose cards we hold, whose attestations we have verified,
    and whose home instance calls them Admiral. Not being local means
    having no local authority, which is the whole design.
    """
    with permission_scope(conn):
        row = conn.execute(
            "SELECT ain, public_key, display_name, rank, trust_score, suspended "
            "FROM local_members WHERE ain = ?",
            (ain,),
        ).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["suspended"] = bool(out["suspended"])
    if out["suspended"]:
        # A suspended member keeps their row (history is evidence) but
        # carries no authority.
        out["rank"] = "crew"
        out["trust_score"] = 0
    return out


def _reject_foreign_keys(values: dict) -> None:
    """Refuse anything spelled the way a foreign claim is spelled."""
    bad = sorted(k for k in values if k.startswith("home_"))
    if bad:
        raise BoundaryViolation(
            f"foreign claim fields {bad} cannot be written to local authority. "
            "An attestation is evidence for an admin decision, not the decision."
        )


# ---------------------------------------------------------------------------
# local_members — the only grant path
# ---------------------------------------------------------------------------

def admit_local_member(
    conn: sqlite3.Connection,
    *,
    ain: str,
    public_key: str,
    display_name: str = "",
    rank: str = "crew",
    trust_score: int = 0,
    approved_by: str = "",
    now: datetime | None = None,
) -> dict:
    """
    Admit somebody as a local member. Explicit arguments only.

    There is no `**kwargs` and no dict-shaped overload here on purpose:
    the signature itself makes `admit_local_member(**foreign_claim)`
    a TypeError rather than a privilege escalation.
    """
    stamp = canonical.to_iso(now or canonical.utcnow())
    conn.execute(
        "INSERT INTO local_members "
        "(ain, public_key, display_name, rank, trust_score, suspended, approved_by, admitted_at) "
        "VALUES (?, ?, ?, ?, ?, 0, ?, ?) "
        "ON CONFLICT(ain) DO UPDATE SET "
        "  public_key=excluded.public_key,"
        "  display_name=excluded.display_name,"
        "  rank=excluded.rank,"
        "  trust_score=excluded.trust_score,"
        "  approved_by=excluded.approved_by",
        (ain, public_key, display_name, rank, int(trust_score), approved_by, stamp),
    )
    conn.commit()
    return {"ain": ain, "rank": rank, "trust_score": int(trust_score)}


def admit_from_review(
    conn: sqlite3.Connection, review: dict, *, approved_by: str
) -> dict:
    """
    Admit somebody from an admin's reviewed decision.

    This is the one dict-shaped entrance, and it is guarded: pasting a
    raw attestation payload in here raises `BoundaryViolation` on the
    `home_*` fields instead of granting whatever a foreign instance
    claimed. The admin states the rank in local terms or gets the
    default; the suggested value is never copied across.
    """
    _reject_foreign_keys(review)
    return admit_local_member(
        conn,
        ain=review["ain"],
        public_key=review["public_key"],
        display_name=review.get("display_name", ""),
        rank=review.get("rank", "crew"),
        trust_score=int(review.get("trust_score", 0)),
        approved_by=approved_by,
    )


def set_local_rank(
    conn: sqlite3.Connection, ain: str, rank: str, *, approved_by: str
) -> bool:
    """
    Change a local member's rank. Requires a named human approver.

    `attest.suggest_local_rank()` produces candidates for this call; it
    never makes the call itself.
    """
    if not approved_by:
        raise BoundaryViolation("a rank change must name the human who approved it")
    cur = conn.execute(
        "UPDATE local_members SET rank = ?, approved_by = ? WHERE ain = ?",
        (rank, approved_by, ain),
    )
    conn.commit()
    return cur.rowcount > 0


# ---------------------------------------------------------------------------
# known_identities — evidence
# ---------------------------------------------------------------------------

def is_revoked(conn: sqlite3.Connection, public_key: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM revoked_keys WHERE public_key = ?", (public_key,)
    ).fetchone()
    return row is not None


def record_revocation(
    conn: sqlite3.Connection,
    public_key: str,
    *,
    source: str,
    evidence: str = "",
    now: datetime | None = None,
) -> None:
    """
    Mark a key revoked here, permanently.

    Sticky and monotone: this instance will never accept a card for
    this key again, no matter how high its `seq`. That asymmetry is the
    fix for the revocation race — whoever holds a stolen key can always
    sign something newer, but they cannot unsay what a verifier has
    already recorded.

    Only two provenances are accepted, because an unsigned "please
    revoke X" from anywhere would be a denial-of-service primitive: a
    self-signed member ledger event, or a named local admin.
    """
    if source not in REVOCATION_SOURCES:
        raise BoundaryViolation(
            f"revocation source must be one of {sorted(REVOCATION_SOURCES)}, "
            f"got {source!r}"
        )
    stamp = canonical.to_iso(now or canonical.utcnow())
    conn.execute(
        "INSERT INTO revoked_keys (public_key, revoked_at, source, evidence) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(public_key) DO NOTHING",
        (public_key, stamp, source, evidence),
    )
    # One-way wall: evidence may remove authority, never grant it.
    conn.execute(
        "UPDATE local_members SET suspended = 1 WHERE public_key = ?", (public_key,)
    )
    conn.commit()


def revoked_keys(conn: sqlite3.Connection) -> set[str]:
    """The deny list, for passing into `verify_card(revoked_keys=...)`."""
    return {r[0] for r in conn.execute("SELECT public_key FROM revoked_keys")}


def remember_identity(
    conn: sqlite3.Connection,
    card: MemberCard,
    *,
    source: str = "",
    now: datetime | None = None,
    allow_expired: bool = False,
) -> str:
    """
    Cache a verified card as evidence. Grants nothing.

    Returns "new", "updated", or "stale". Any instance that has seen a
    member keeps a copy, so cards mirror themselves around the network
    as a side effect of people using them — no gossip protocol, no
    replication, no coordination.

    Raises `EquivocationError` if this key has already been seen
    signing a *different* card at the same sequence number, which is
    the one thing a single-writer log genuinely cannot prevent. Storing
    the last tip per key is Certificate Transparency's trick and costs
    one column.
    """
    moment = now or canonical.utcnow()
    verdict = verify_card(card, now=moment, revoked_keys=revoked_keys(conn))

    if verdict.revoked:
        raise RevokedIdentity(f"{card.payload.ain} was revoked on this instance")
    if not verdict.signature_valid:
        raise ValueError("refusing to store a card whose signature does not verify")
    if verdict.expired and not allow_expired:
        raise ValueError(f"refusing to store a card that expired at {card.payload.expires_at}")

    p = card.payload
    card_hash = card.sha256()
    stamp = canonical.to_iso(moment)

    tip = conn.execute(
        "SELECT seq, ledger_tip, card_sha256 FROM seen_tips WHERE public_key = ?",
        (p.public_key,),
    ).fetchone()

    if tip is not None:
        if p.seq < tip["seq"]:
            return "stale"
        if p.seq == tip["seq"] and card_hash != tip["card_sha256"]:
            raise EquivocationError(
                f"key {p.public_key} signed two different cards at seq {p.seq} "
                f"({tip['card_sha256'][:8]} and {card_hash[:8]}) — either the "
                "master key exists in two places or someone is equivocating"
            )
        if p.seq == tip["seq"]:
            return "stale"

    conn.execute(
        "INSERT INTO known_identities "
        "(public_key, ain, display_name, seq, ledger_tip, card_sha256, card_json,"
        " source, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(public_key) DO UPDATE SET "
        "  ain=excluded.ain,"
        "  display_name=excluded.display_name,"
        "  seq=excluded.seq,"
        "  ledger_tip=excluded.ledger_tip,"
        "  card_sha256=excluded.card_sha256,"
        "  card_json=excluded.card_json,"
        "  source=excluded.source,"
        "  last_seen=excluded.last_seen",
        (p.public_key, p.ain, p.display_name, p.seq, p.ledger_tip, card_hash,
         card.to_json(), source, stamp, stamp),
    )
    conn.execute(
        "INSERT INTO seen_tips (public_key, seq, ledger_tip, card_sha256, seen_at) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(public_key) DO UPDATE SET "
        "  seq=excluded.seq, ledger_tip=excluded.ledger_tip,"
        "  card_sha256=excluded.card_sha256, seen_at=excluded.seen_at",
        (p.public_key, p.seq, p.ledger_tip, card_hash, stamp),
    )
    conn.commit()
    return "updated" if tip is not None else "new"


def known_card(conn: sqlite3.Connection, ain: str) -> MemberCard | None:
    """The freshest cached card for an AIN, or None."""
    row = conn.execute(
        "SELECT card_json FROM known_identities WHERE ain = ? ORDER BY seq DESC LIMIT 1",
        (ain,),
    ).fetchone()
    return MemberCard.from_json(row["card_json"]) if row else None


# ---------------------------------------------------------------------------
# Attestations & the issuer allowlist
# ---------------------------------------------------------------------------

def allowlist(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT issuer_key FROM issuer_allowlist")}


def allowlist_add(
    conn: sqlite3.Connection,
    issuer_key: str,
    *,
    label: str = "",
    added_by: str,
    now: datetime | None = None,
) -> None:
    """
    Decide to take an issuer's word. A human decision, always.

    This list is the permanent non-technical cost of the design. It
    does not converge, it cannot be derived, and it has to be curated
    the way a moderation queue is curated.
    """
    if not added_by:
        raise BoundaryViolation("an allowlist entry must name the human who added it")
    conn.execute(
        "INSERT INTO issuer_allowlist (issuer_key, label, added_by, added_at) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(issuer_key) DO UPDATE SET "
        "  label=excluded.label, added_by=excluded.added_by",
        (issuer_key, label, added_by, canonical.to_iso(now or canonical.utcnow())),
    )
    conn.commit()


def allowlist_remove(conn: sqlite3.Connection, issuer_key: str) -> bool:
    cur = conn.execute(
        "DELETE FROM issuer_allowlist WHERE issuer_key = ?", (issuer_key,)
    )
    conn.commit()
    return cur.rowcount > 0


def store_attestation(
    conn: sqlite3.Connection,
    att: Attestation,
    *,
    now: datetime | None = None,
) -> bool:
    """
    Cache an attestation as evidence. Grants nothing, ever.

    Stored regardless of whether the issuer is allowlisted — an
    unrecognised issuer's claim is still a fact about what was claimed,
    and it is worth zero at read time either way.
    """
    moment = now or canonical.utcnow()
    verdict = verify_attestation(att, now=moment)
    if not verdict.signature_valid:
        raise ValueError("refusing to store an attestation with an invalid signature")

    p = att.payload
    conn.execute(
        "INSERT INTO foreign_attestations "
        "(id, subject_key, issuer_key, membership, home_rank, home_trust,"
        " expires_at, attestation_json, seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET seen_at=excluded.seen_at",
        (att.sha256(), p.subject, p.issuer, p.membership, p.home_rank,
         p.home_trust, p.expires_at, att.to_json(),
         canonical.to_iso(moment)),
    )
    conn.commit()
    return True


def attestations_for(conn: sqlite3.Connection, subject_key: str) -> list[Attestation]:
    rows = conn.execute(
        "SELECT attestation_json FROM foreign_attestations WHERE subject_key = ?",
        (subject_key,),
    ).fetchall()
    return [Attestation.from_json(r["attestation_json"]) for r in rows]


# ---------------------------------------------------------------------------
# Import — Phase 3: read-only, zero rank transfer
# ---------------------------------------------------------------------------

def import_card(
    conn: sqlite3.Connection,
    card: MemberCard,
    *,
    attestations: Iterable[Attestation] = (),
    source: str = "import",
    now: datetime | None = None,
) -> dict:
    """
    Take in a foreign identity. Safe by construction: no write path
    exists from here to `local_members`.

    This is the first point at which "works across more than one
    computer" is literally true, and the reason it can ship without an
    audit is that the dangerous operation is not implemented rather
    than guarded.
    """
    moment = now or canonical.utcnow()
    attestations = list(attestations)   # walked twice below
    state = remember_identity(conn, card, source=source, now=moment)

    stored, rejected = 0, 0
    for att in attestations:
        try:
            store_attestation(conn, att, now=moment)
            stored += 1
        except ValueError:
            rejected += 1

    known = allowlist(conn)
    return {
        "ain": card.payload.ain,
        "public_key": card.payload.public_key,
        "state": state,
        "attestations_stored": stored,
        "attestations_rejected": rejected,
        "recognised_issuers": sum(
            1 for a in attestations if a.payload.issuer in known
        ),
        "rank_transferred": False,   # structurally, not aspirationally
        "local_member": permission_view(conn, card.payload.ain) is not None,
    }


def stats(conn: sqlite3.Connection) -> dict:
    def count(table: str) -> int:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    return {
        "local_members": count("local_members"),
        "known_identities": count("known_identities"),
        "foreign_attestations": count("foreign_attestations"),
        "revoked_keys": count("revoked_keys"),
        "allowlisted_issuers": count("issuer_allowlist"),
    }
