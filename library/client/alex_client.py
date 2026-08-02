"""Alex client — a thin Python wrapper over Supabase's REST API (PostgREST).

Alex is the Pantheon's shared knowledge database. Everything it knows lives in
Postgres on the Pi; there is no files-in-git vault. Markdown is only the body
format of a page, and OKF is only the field schema, expressed as columns plus a
JSONB ``extra``. The only files on disk are the two Supabase Storage buckets,
``scan`` and ``pending``.

This module is what agents and scripts use *today*. The Alex service — the full
ask loop with research behind it — is a later layer that will sit in front of
the same database. Until then, callers talk to PostgREST directly and row level
security is the permission gate.

Design constraints, all deliberate:

* **stdlib only.** ``urllib.request``. No ``supabase-py``, no ``requests``.
  This gets copied onto a Pi, a Jetson and a Dell; it must not need a wheel.
* **Nothing is inferred about permissions.** The client never decides what a
  caller may read. It asks, and the database answers. A page the caller cannot
  read simply does not come back.
* **Writes land as drafts.** The client always writes ``status = 'draft'``. A
  database trigger enforces the same thing, so neither side can launder a guess
  into fact on its own.

Configuration comes from the environment:

===============  ==========================================================
``ALEX_URL``     Base URL of the Supabase project, e.g. ``http://192.168.88.9:8000``.
                 A trailing ``/rest/v1`` is accepted and stripped.
``ALEX_KEY``     Supabase API key (anon or service role) for this caller.
``ALEX_SPACE``   The caller's own space: ``commons``, ``people/<user>`` or
                 ``agents/<agent>``. Used as the default write target.
``ALEX_ACTOR``   Optional. Who to stamp into ``generated_by`` / ``asked_by``.
                 Defaults to ``ALEX_SPACE``.
``ALEX_TIMEOUT`` Optional. Seconds per HTTP request. Default 15.
===============  ==========================================================

Quick use::

    from alex_client import AlexClient

    alex = AlexClient.from_env()
    for hit in alex.search("flash jetpack"):
        print(hit.path, hit.title)

    page = alex.get("commons", "answers/jetpack-flash-orin-nano")
    print(page.body)

The dedupe guards, added with ``005_inventory.sql``, answer two more questions.
They exist because the Pi runs Sonarr, Radarr, qBittorrent, jdownloader, Immich
and Jellyfin, and none of them knows what the others already pulled::

    if alex.have_we_got_file("/srv/downloads/thing.iso"):
        print("we already have this — do not download it again")

    go, why = alex.should_fetch("https://example.com/thing.iso")
    if not go:
        print(why)          # "already fetched on 2026-07-28"

Those are meant to be exactly as usable by a person as by an agent. There is a
command line at the bottom of this file, and the same questions can be asked at
a psql prompt — see the checks at the end of ``005_inventory.sql``.

Deployment note: the database is plain Postgres 16 + pgvector on the Pi, not a
Supabase install. "Supabase" below means the same PostgREST API over the same
schema; PostgREST is what this client talks to, whoever ships it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

__all__ = [
    "AlexClient",
    "Page",
    "Hit",
    "AskResult",
    "PendingFile",
    "Source",
    "Holding",
    "Place",
    "FetchDecision",
    "FetchRecord",
    "InventoryItem",
    "normalize_question",
    "normalize_url",
    "sha256_file",
    "AlexError",
    "AlexConfigError",
    "AlexUnavailable",
    "NotAuthenticated",
    "Forbidden",
    "NotFound",
    "Conflict",
    "InvalidPage",
    "NotADigest",
    "NotAURL",
    "AlexHTTPError",
    "PAGE_TYPES",
    "SHELF_LIFE_DAYS",
    "HOLDING_KINDS",
    "FETCH_STATUSES",
]


# ---------------------------------------------------------------------------
# Constants from the contract
# ---------------------------------------------------------------------------

#: The page types the ``page_type`` enum accepts. Anything else is rejected by
#: the database, so the client checks first and says so in plain words.
PAGE_TYPES: tuple[str, ...] = (
    "Answer",
    "Reference",
    "Note",
    "Decision",
    "Project",
    "Person",
)

#: Shelf life by kind of content, from DECISIONS.md. ``None`` means never
#: stale. Pass one of these keys as ``shelf_life=`` to :meth:`AlexClient.write`
#: and it computes ``stale_after`` for you.
SHELF_LIFE_DAYS: dict[str, int | None] = {
    # Software versions, prices, model names, anything a vendor publishes.
    "vendor-fact": 30,
    # How-to and install steps.
    "how-to": 180,
    # People, roles, decisions, project state.
    "state": 365,
    # Concepts, definitions, maths.
    "concept": None,
}

#: Shelf life by page type, mirroring ``shelf_life()`` in ``003_search.sql``.
#: This is the fallback the database applies to a page with no explicit
#: ``stale_after``, and the client needs the same table to tell whether a page
#: it is holding has expired. ``None`` means never.
_SHELF_LIFE_DAYS_BY_TYPE: dict[str, int | None] = {
    "Answer": 30,
    "Reference": 180,
    "Person": 365,
    "Decision": 365,
    "Project": 365,
    "Note": None,
}

#: Applied to an ``Answer`` written with no explicit ``stale_after`` and no
#: ``shelf_life``. Thirty days, matching ``shelf_life('Answer')`` in the
#: database — an Answer may be a version number or it may be an install
#: procedure, and the type alone cannot tell you which, so the default is the
#: strict one. A how-to Answer says so by passing ``shelf_life="how-to"``.
#:
#: An earlier version of this file defaulted to six months, which quietly
#: overrode the database's 30 day clock on every Answer the client wrote.
_DEFAULT_ANSWER_SHELF_LIFE = "vendor-fact"

#: The ``holding_kind`` enum from ``005_inventory.sql``. A rough class for
#: browsing, not a mime type — ``media_type`` carries that. ``other`` is the
#: "nobody said" value, and the database will fill it in later if a caller that
#: does know comes along, so guessing here is worse than leaving it.
HOLDING_KINDS: tuple[str, ...] = (
    "document",
    "media",
    "archive",
    "dataset",
    "other",
)

#: The ``fetch_status`` enum from ``005_inventory.sql``.
#:
#: ``failed`` and ``skipped`` are not the same thing and the difference is the
#: whole retry policy: ``failed`` is tried again on a backoff, ``skipped`` is
#: never tried again. Say ``skipped`` when a person has decided we do not want
#: the thing, not when the download broke.
FETCH_STATUSES: tuple[str, ...] = (
    "fetched",
    "failed",
    "skipped",
    "pending",
)

_DEFAULT_TIMEOUT = 15.0

#: The single-transaction write function in ``003_search.sql``. See
#: :meth:`AlexClient.write` for why a page and its sources cannot be written
#: as two HTTP requests.
_WRITE_FUNCTION = "alex_write_page"

#: The function in ``003_search.sql`` that logs an ask and bumps usage_count.
#: It is SECURITY DEFINER because reading a page does not imply the right to
#: write to it, and it takes the caller's identity from the token rather than
#: from an argument.
_RECORD_ASK_FUNCTION = "internal_record_ask"

# Columns fetched for a full page read. ``search`` (the tsvector) is skipped on
# purpose — it is large, generated, and of no use to a caller.
_PAGE_COLUMNS = (
    "id,space,slug,type,title,description,body,status,tags,extra,"
    "generated_by,generated_at,verified_by,verified_at,stale_after,"
    "usage_count,version,created_at,updated_at"
)

#: Named in every "that is not there yet" error, because the fix is always the
#: same one file and a caller should not have to guess which.
_INVENTORY_MIGRATION = "library/sql/005_inventory.sql"

# Columns of the `inventory` view. Listed rather than selecting * so a column
# added to the view later cannot change what this client returns underneath a
# caller that is already unpacking it.
_INVENTORY_COLUMNS = (
    "what,kind,size,host,path,present,read_into_a_page,page,media_type,"
    "short_hash,sha256,size_bytes,last_checked_at,first_seen_at,last_seen_at,"
    "holding_id"
)


# ---------------------------------------------------------------------------
# Question normalisation
# ---------------------------------------------------------------------------

#: Unicode general categories that count as "alphanumeric" here. These are the
#: POSIX ``alpha`` and ``digit`` classes as glibc builds them for a UTF-8
#: locale, which is what Postgres ``[[:alnum:]]`` resolves to.
#:
#: Deliberately NOT ``str.isalnum()``. That also accepts ``No`` (½, ②, ¾) and
#: ``Nl`` (Ⅷ), which glibc's ``alnum`` does not, so the two rules would disagree
#: on any question containing one of those characters — and a disagreement here
#: means a cached answer that exists and can never be found again.
_ALNUM_CATEGORIES = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Nd"})


def normalize_question(question: str) -> str:
    """Reduce a question to the form stored in ``questions.normalized``.

    The rule is: **lowercase, every run of non-alphanumeric characters becomes
    a single space, then trim.** Nothing else. No stemming, no stopword
    removal, no spell correction — those belong to full-text search, not to
    this.

    This must stay identical to the SQL side, which ``003_search.sql`` defines
    as::

        create function normalize_question(q text)
        returns text language sql immutable parallel safe as $$
          select btrim(regexp_replace(lower(coalesce(q, '')),
                                      '[^[:alnum:]]+', ' ', 'g'))
        $$;

    Why it matters: cached answers are found by matching this string. If the
    Python rule and the SQL rule drift by so much as a hyphen, every phrasing
    recorded by one side stops being found by the other, and the library
    quietly starts re-researching things it already knows.

    Two things guard against that drift. This function matches POSIX
    ``[:alnum:]`` by Unicode category rather than by ``str.isalnum()``, and the
    database recomputes ``normalized`` from the raw text on every write, so a
    divergent client can fail to find a cached answer but can never store one
    that nobody else can find.

    The one difference that cannot be fixed from here: Postgres resolves
    ``[:alnum:]`` through the database's ``LC_CTYPE``. On a UTF-8 locale it is
    Unicode aware and agrees with this function; on a database created with
    ``LC_CTYPE=C`` it is ASCII only and every accented letter becomes a space.
    ``library/sql/README.md`` has the query that checks which one you have.

    ``str.lower()`` is used rather than ``str.casefold()`` because Postgres
    ``lower()`` is not a case fold either.

    Worked examples, all taken from ``004_seed.sql``:

    >>> normalize_question("how do I flash JetPack on the Jetson?")
    'how do i flash jetpack on the jetson'
    >>> normalize_question("Jetson Orin Nano SD image")
    'jetson orin nano sd image'
    >>> normalize_question("  what JetPack version   for the Orin Nano?  ")
    'what jetpack version for the orin nano'

    And the case that decides the rule — punctuation becomes a space, it is not
    deleted, so version numbers and hyphenated names stay legible:

    >>> normalize_question("JetPack 6.2 on the orin-nano")
    'jetpack 6 2 on the orin nano'

    Underscore is punctuation, like everything else that is not a letter or a
    digit. Python's ``\\w`` would keep it; ``[:alnum:]`` does not:

    >>> normalize_question("nv_tegra_release")
    'nv tegra release'

    :param question: The question exactly as it was asked.
    :returns: The normalised form. May be empty if the input had no
        alphanumeric characters at all.
    """
    if not question:
        return ""
    out: list[str] = []
    at_gap = True  # True while the next character would start a new word.
    for ch in question.lower():
        if ("a" <= ch <= "z") or ("0" <= ch <= "9") or (
            not ch.isascii() and unicodedata.category(ch) in _ALNUM_CATEGORIES
        ):
            out.append(ch)
            at_gap = False
        elif not at_gap:
            out.append(" ")
            at_gap = True
    return "".join(out).strip()


def question_tokens(question: str) -> list[str]:
    """Split a question into the words used to build a fallback tsquery.

    Same normalisation, then split on spaces. Every token is alphanumeric, so
    tokens are always safe to paste into a ``to_tsquery`` expression without
    escaping.
    """
    normalized = normalize_question(question)
    return normalized.split() if normalized else []


# ---------------------------------------------------------------------------
# File digests
# ---------------------------------------------------------------------------

#: A sha256 anywhere in a piece of text, lowercase hex, on word boundaries.
#:
#: The word boundaries are the point: without them a sha512 would be silently
#: truncated to its first 64 characters and answered about, which is a wrong
#: answer rather than a missing one. Mirrors ``\m[0-9a-f]{64}\M`` in the
#: ``have_we_got()`` and ``record_holding()`` functions.
_SHA256 = re.compile(r"\b[0-9a-f]{64}\b")


def _find_sha256(value: str | None) -> str | None:
    """Pull a sha256 out of whatever was pasted in. ``None`` if there is none.

    Deliberately forgiving, the same way the database side is: a person should
    be able to pipe ``sha256sum`` output straight in — brackets, filename and
    all — and ``sha256:abc…`` out of a manifest should work too.
    """
    if not value:
        return None
    found = _SHA256.search(value.strip().lower())
    return found.group(0) if found else None


def sha256_file(path: str | os.PathLike[str], *, chunk_bytes: int = 1 << 20) -> str:
    """Hash a local file the way the library identifies things.

    Read in one-megabyte blocks rather than whole: this runs on a Pi with about
    three gigabytes free, and the files it is asked about are films and disk
    images.

    The result is the same string ``sha256sum`` prints, so a person can check
    the client's answer by hand.

    :param path: The file to hash.
    :returns: Lowercase hex, 64 characters.
    :raises OSError: The usual — no such file, no permission. Not wrapped,
        because the operating system's message is already the clearest one.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(chunk_bytes), b""):
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# URL normalisation
# ---------------------------------------------------------------------------
#
# These five patterns and the two sets below are one half of a contract whose
# other half is normalize_url() in 005_inventory.sql. Change one and you must
# change the other in the same commit. The full rule, with the reasoning for
# every clause, is written out in the header of that file; what is here is the
# implementation and the examples that prove the two still agree.

_HAS_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

# "localhost:8080/x" satisfies _HAS_SCHEME — read strictly the scheme is
# "localhost" — so it needs catching separately or it normalises to itself and
# matches nothing anyone else will ever write.
_HOST_PORT = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:[0-9]+([/?#]|\Z)")

# The RFC 3986 reference regex. Two flags-worth of difference from the obvious
# spelling, both of them there to match Postgres rather than Python's defaults:
#
#   \Z rather than $, because Python's $ also matches before a trailing newline
#   and Postgres's does not.
#
#   DOTALL, because Postgres runs this newline-insensitively, so its `.` matches
#   a newline and Python's does not. Without it "https://x/y#/a\nb" is a URL to
#   the database and not-a-URL to the client, and one of them stores a key the
#   other will never produce.
_URI = re.compile(
    r"^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\Z",
    re.DOTALL,
)

# Host and port. The first alternative keeps an IPv6 literal whole, brackets,
# internal colons and all.
_AUTHORITY = re.compile(r"^(\[[^\]]*\]|[^:]*)(?::([0-9]*))?\Z")

_CREDENTIALS = re.compile(r"^[^@]*@")

# ASCII only, to match POSIX [[:space:]] as Postgres resolves it. Python's bare
# \s also matches non-breaking space and friends, which would make the client
# refuse URLs the database accepts.
_HOST_SPACE = re.compile(r"\s", re.ASCII)

_DEFAULT_PORT = frozenset(
    {("http", "80"), ("https", "443"), ("ftp", "21"), ("ws", "80"), ("wss", "443")}
)

#: Query parameters dropped as tracking noise, alongside anything starting
#: ``utm_``. This list is the contract — add to it here and in the SQL at the
#: same time, or the two stop agreeing silently.
#:
#: ``ref`` is genuinely load-bearing on a few sites (a Gitea or GitHub tree URL
#: uses it) and dropping it is a deliberate trade, taken in the SQL first.
_TRACKING = frozenset({"fbclid", "gclid", "ref", "si"})


def normalize_url(url: str | None) -> str | None:
    """Reduce a URL to the form stored in ``fetches.url_normalized``.

    This is the key the whole "nothing gets downloaded twice" promise hangs on.
    ``fetches`` is unique on the normalised URL, so two spellings of the same
    page must collapse to one string here and in the database identically. If
    the two rules drift, this client asks "have we already pulled this" about a
    URL nobody else will ever spell that way, is told no, and pulls it again —
    which is the exact bug the table exists to prevent.

    The rule, in order: assume ``https`` when there is no scheme; lowercase the
    scheme and the host; drop ``user:password@``; drop one trailing dot and a
    leading ``www.`` from the host; drop the default port for the scheme; make
    an empty path ``/`` and strip one trailing slash from a longer one; drop
    tracking parameters and sort the rest bytewise; keep a fragment only when it
    is being used as a route. ``None`` for anything that is not a URL. Every
    clause is argued out in the header of ``005_inventory.sql``; this docstring
    is the check, not the specification.

    ``None`` is returned rather than a guess, and that matters more than it
    looks. Because a missing scheme is assumed to be ``https``, without the host
    checks ``should_fetch("some notes")`` would answer "yes, go and download
    https://some notes/" — a downloader being handed a shopping list.

    The worked examples from ``005_inventory.sql``, which are the drift check.
    Run ``python -m doctest alex_client.py`` after touching either side:

    >>> normalize_url('HTTPS://WWW.Example.COM:443/Docs/')
    'https://example.com/Docs'
    >>> normalize_url('http://example.com')
    'http://example.com/'
    >>> normalize_url('example.com/a/')
    'https://example.com/a'
    >>> normalize_url('https://example.com/a?b=2&a=1&utm_source=x')
    'https://example.com/a?a=1&b=2'
    >>> normalize_url('https://example.com/?fbclid=abc')
    'https://example.com/'
    >>> normalize_url('https://user:pw@example.com/x')
    'https://example.com/x'
    >>> normalize_url('https://Example.com./x')
    'https://example.com/x'
    >>> normalize_url('https://example.com:8443/x')
    'https://example.com:8443/x'
    >>> normalize_url('https://[2001:db8::1]:8080/x/')
    'https://[2001:db8::1]:8080/x'

    A fragment is a scroll position on most pages and the real path in a
    single-page app, so it is kept only in the two shapes apps actually use for
    routing:

    >>> normalize_url('https://news.site/story#section-2')
    'https://news.site/story'
    >>> normalize_url('https://app.site/#/library/holdings')
    'https://app.site/#/library/holdings'
    >>> normalize_url('https://old.site/page#!/thread/12')
    'https://old.site/page#!/thread/12'

    Not everything is http. A file on a disk and a service on the fleet's own
    short names both have to survive this:

    >>> normalize_url('file:///srv/media/film.mkv')
    'file:///srv/media/film.mkv'
    >>> normalize_url('http://plabs-pi:3002/pantheon/library')
    'http://plabs-pi:3002/pantheon/library'
    >>> normalize_url('localhost:8080/x')
    'https://localhost:8080/x'
    >>> normalize_url('plabs-pi:3002/x')
    'https://plabs-pi:3002/x'
    >>> normalize_url('192.168.88.9:3002/x')
    'https://192.168.88.9:3002/x'

    And the refusals, which are the half that stops a downloader being pointed
    at prose. A bare short name is indistinguishable from a relative path, so it
    is refused; an explicit scheme is the caller saying "this is a URL" and is
    taken at its word:

    >>> normalize_url('   ') is None
    True
    >>> normalize_url('not a url at all !!') is None
    True
    >>> normalize_url('some notes') is None
    True
    >>> normalize_url('somenotes') is None
    True
    >>> normalize_url('plabs-pi/thing.iso') is None
    True
    >>> normalize_url('http://plabs-pi/thing.iso')
    'http://plabs-pi/thing.iso'

    One difference that cannot be fixed from here: ``str.lower()`` is Unicode
    aware and Postgres ``lower()`` follows the database's ``LC_CTYPE``. Every
    host in practice is ASCII, where the two agree; an internationalised domain
    should be punycoded before it reaches either side.

    :param url: The URL as it was written, or ``None``.
    :returns: The normalised form, or ``None`` when the input is not a URL.
    """
    # strip(" ") and not strip(). The SQL says btrim(), and Postgres btrim with
    # one argument removes spaces only — a tab or a newline on the end survives
    # it. Python's bare .strip() removes all whitespace, which would hand the
    # database a URL it trims differently and key the row under a string this
    # client will never produce again. The reference snippet in the header of
    # 005_inventory.sql says .strip(); the SQL below it is what actually runs,
    # and this follows the SQL.
    raw = (url or "").strip(" ")
    if not raw:
        return None

    # A bare host is https. Done before parsing, because without a scheme the
    # RFC 3986 regex reads "example.com/x" as a path and there is no host left
    # to lowercase. Remembered, because a guess has to be paid for below.
    guessed_scheme = (not _HAS_SCHEME.match(raw)) or bool(_HOST_PORT.match(raw))
    if guessed_scheme:
        raw = "https://" + raw

    match = _URI.match(raw)
    if not match:
        # Not URI-shaped at all — a newline in the middle, most likely. None
        # rather than a guess: the caller keeps the raw text and nothing gets a
        # key nobody else will produce.
        return None

    scheme, authority, path, query, fragment = match.groups()
    scheme = (scheme or "").lower()

    host: str | None = None
    port: str | None = None

    # An authority that is present but empty is legitimate: file:///srv/x has
    # one. Test against None, never against "".
    if authority is not None:
        authority = _CREDENTIALS.sub("", authority)

        parts = _AUTHORITY.match(authority)
        host, port = (parts.group(1), parts.group(2)) if parts else (authority, None)

        host = host.lower()
        if host.endswith("."):
            host = host[:-1]              # one dot, not rstrip('.')
        if host.startswith("www.") and "." in host[4:]:
            host = host[4:]               # the dot test stops www.com becoming com

        # Both of these are the price of guessing a scheme above.
        if _HOST_SPACE.search(host):
            return None
        if guessed_scheme and "." not in host and not port and host != "localhost":
            return None

        if not port or (scheme, port) in _DEFAULT_PORT:
            port = None

    path = path or ""
    if authority is not None and path == "":
        path = "/"
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]

    if query is not None:
        keep: list[str] = []
        for part in query.split("&"):
            if not part:
                continue
            key = part.split("=", 1)[0].lower()
            if key.startswith("utm_") or key in _TRACKING:
                continue
            keep.append(part)
        # Codepoint order, which on UTF-8 is byte order, which is what the SQL
        # side gets from `collate pg_catalog."C"`.
        query = "&".join(sorted(keep)) if keep else None

    if not fragment or fragment[0] not in "!/":
        fragment = None

    out = scheme + ":"
    if authority is not None:
        out += "//" + (host or "") + (":" + port if port else "")
    out += path
    if query:
        out += "?" + query
    if fragment:
        out += "#" + fragment
    return out


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class AlexError(Exception):
    """Base class for every error this client raises."""


class AlexConfigError(AlexError):
    """The environment is not configured — missing URL, key or space."""


class AlexUnavailable(AlexError):
    """The database could not be reached at all.

    A DNS failure, a refused connection, a timeout. The Pi is off, the tunnel
    is down, or ``ALEX_URL`` is wrong. Nothing was written.
    """


class NotAuthenticated(AlexError):
    """The API key was rejected (HTTP 401).

    ``ALEX_KEY`` is missing, expired or belongs to a different project. This is
    not a permission problem — the request never got as far as a policy.
    """


class Forbidden(AlexError):
    """No grant for that space (HTTP 403).

    Row level security refused the request. The fix is a row in ``grants``,
    added by a person; there is nothing the caller can do by retrying, and
    denials are logged.

    An agent that hits this while writing should write the page into its own
    space instead and say, in the page, that a promotion into commons is
    needed.
    """

    def __init__(self, message: str, *, space: str | None = None, verb: str | None = None) -> None:
        super().__init__(message)
        self.space = space
        self.verb = verb


class NotFound(AlexError):
    """No such page, or none the caller is allowed to see.

    These two cases are deliberately indistinguishable. A caller must never be
    able to learn that a page exists in a space it cannot read, so an empty
    result is not proof that a topic is absent from the library.
    """


class Conflict(AlexError):
    """Someone else edited the page first (HTTP 409, or a lost update).

    Re-read the page, merge your change into *their* version, and write again
    with the version you just read. Never force, and never retry the same body
    unchanged — that is how one writer silently erases another.
    """

    def __init__(self, message: str, *, space: str | None = None, slug: str | None = None,
                 base_version: int | None = None) -> None:
        super().__init__(message)
        self.space = space
        self.slug = slug
        self.base_version = base_version


class InvalidPage(AlexError):
    """The header does not satisfy the contract (HTTP 422, or a check failed).

    Almost always an ``Answer`` with no sources. An Answer with no sources is a
    guess wearing a date, and both this client and a database trigger refuse
    it. Add at least one source — a URL you actually read, or an internal
    ``alex://<space>/<slug>`` reference — and write again.
    """


class NotADigest(AlexError):
    """There is no sha256 in what you passed.

    A holding's identity is its bytes and nothing else — not its filename, not
    where it sits, not which app pulled it. So there is no way to ask "have we
    got this" without a digest.

    Get one with ``sha256sum <file>`` and paste the whole line in if you like;
    the digest is pulled out of it. Or call
    :meth:`AlexClient.have_we_got_file` and let the client hash the file for
    you, which is the call to make when you have the file in front of you.
    """


class NotAURL(AlexError):
    """That text does not normalise to a URL, so it cannot be recorded.

    ``fetches`` is keyed on the normalised URL. Something with no usable URL has
    no key, cannot be deduplicated, and would be pulled again every time — so it
    is refused rather than stored.

    Check what the rule makes of your string with :func:`normalize_url`. The
    usual cause is a bare short name: ``plabs-pi/thing.iso`` is refused because
    it cannot be told apart from a relative path. Write ``http://plabs-pi/thing.iso``
    if that is what you mean.
    """


class AlexHTTPError(AlexError):
    """Any other non-2xx response, with whatever PostgREST said about it."""

    def __init__(self, message: str, *, status: int, body: str = "",
                 code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body
        self.code = code


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Source:
    """One thing a page was built from.

    ``resource`` is either an external URL or an internal reference of the form
    ``alex://<space>/<slug>``. ``last_modified`` is the date the source itself
    reported, when it reported one — it is what makes re-verification cheap.
    """

    resource: str
    title: str | None = None
    last_modified: str | None = None

    def to_row(self, page_id: str) -> dict[str, Any]:
        row: dict[str, Any] = {"page_id": page_id, "resource": self.resource}
        if self.title:
            row["title"] = self.title
        if self.last_modified:
            row["last_modified"] = _as_date_string(self.last_modified)
        return row

    def to_json(self) -> dict[str, Any]:
        """The shape ``alex_write_page(p_sources => ...)`` reads.

        No ``page_id``: the function knows which page it just wrote.
        """
        row: dict[str, Any] = {"resource": self.resource}
        if self.title:
            row["title"] = self.title
        if self.last_modified:
            row["last_modified"] = _as_date_string(self.last_modified)
        return row

    @classmethod
    def coerce(cls, value: "Source | dict[str, Any] | str") -> "Source":
        """Accept a Source, a dict, or a bare URL string."""
        if isinstance(value, Source):
            return value
        if isinstance(value, str):
            return cls(resource=value)
        if isinstance(value, dict):
            resource = value.get("resource") or value.get("url")
            if not resource:
                raise InvalidPage(
                    "A source needs a 'resource' — the URL or alex:// path it came "
                    f"from. Got: {value!r}"
                )
            return cls(
                resource=str(resource),
                title=value.get("title"),
                last_modified=value.get("last_modified"),
            )
        raise InvalidPage(f"Cannot read {value!r} as a source. Use a URL string or "
                          "{'resource': ..., 'title': ..., 'last_modified': ...}.")


@dataclass
class Page:
    """A full page: header fields, markdown body, sources and phrasings."""

    id: str
    space: str
    slug: str
    type: str
    title: str
    body: str
    status: str
    description: str | None = None
    tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    generated_by: str | None = None
    generated_at: str | None = None
    verified_by: str | None = None
    verified_at: str | None = None
    stale_after: str | None = None
    usage_count: int = 0
    version: int = 1
    created_at: str | None = None
    updated_at: str | None = None
    sources: list[Source] = field(default_factory=list)
    questions: list[str] = field(default_factory=list)

    @property
    def path(self) -> str:
        """``<space>/<slug>`` — what the UI shows as a folder path."""
        return f"{self.space}/{self.slug}"

    @property
    def is_stale(self) -> bool:
        """Same rule as ``is_stale(pages)`` in the database.

        ``stale_after`` if it is set, otherwise last verification plus the
        shelf life for the page type. See :func:`_is_stale`.
        """
        return _is_stale(
            self.type, self.stale_after, self.verified_at,
            self.generated_at, self.created_at,
        )

    @property
    def freshness(self) -> str:
        return "stale" if self.is_stale else "fresh"

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Page":
        sources = [
            Source(
                resource=s["resource"],
                title=s.get("title"),
                last_modified=s.get("last_modified"),
            )
            for s in row.get("sources") or []
        ]
        questions = [q["text"] for q in row.get("questions") or [] if q.get("text")]
        return cls(
            id=row["id"],
            space=row["space"],
            slug=row["slug"],
            type=row["type"],
            title=row["title"],
            body=row.get("body") or "",
            status=row.get("status") or "draft",
            description=row.get("description"),
            tags=list(row.get("tags") or []),
            extra=dict(row.get("extra") or {}),
            generated_by=row.get("generated_by"),
            generated_at=row.get("generated_at"),
            verified_by=row.get("verified_by"),
            verified_at=row.get("verified_at"),
            stale_after=row.get("stale_after"),
            usage_count=row.get("usage_count") or 0,
            version=row.get("version") or 1,
            created_at=row.get("created_at"),
            updated_at=row.get("updated_at"),
            sources=sources,
            questions=questions,
        )


@dataclass
class Hit:
    """One search result: enough to decide whether to open the page."""

    id: str
    space: str
    slug: str
    type: str
    title: str
    status: str
    description: str | None = None
    snippet: str = ""
    tags: list[str] = field(default_factory=list)
    verified_at: str | None = None
    stale_after: str | None = None
    usage_count: int = 0
    #: Set by the hybrid search function, which works it out in SQL. When it is
    #: None the client falls back to computing it, which is what happens on the
    #: PostgREST path.
    stale: bool | None = None
    created_at: str | None = None
    generated_at: str | None = None

    @property
    def path(self) -> str:
        return f"{self.space}/{self.slug}"

    @property
    def is_stale(self) -> bool:
        if self.stale is not None:
            return self.stale
        return _is_stale(
            self.type, self.stale_after, self.verified_at,
            self.generated_at, self.created_at,
        )

    @property
    def freshness(self) -> str:
        return "stale" if self.is_stale else "fresh"


@dataclass
class AskResult:
    """What :meth:`AlexClient.ask` returns.

    ``source`` is ``"cache"`` when a stored page answered, ``"miss"`` when
    nothing did. There is no ``"researched"`` yet — research is the Alex
    service's job, not this client's. A miss is the caller's cue to go and find
    out, then :meth:`AlexClient.write` the result so the next caller gets it
    free.
    """

    question: str
    normalized: str
    source: str  # "cache" | "miss"
    page: Page | None = None
    freshness: str | None = None  # "fresh" | "stale" | None
    matched_on: str | None = None  # "phrasing" | "search" | None
    candidates: list[Hit] = field(default_factory=list)

    @property
    def hit(self) -> bool:
        return self.page is not None


@dataclass
class PendingFile:
    """A row from ``uploads`` sitting in the ``pending`` bucket.

    Failed extractions and things held back on purpose. Nothing here is ever
    auto-deleted — the whole point of the bucket is "don't delete yet, we might
    need to fix it".
    """

    id: int
    filename: str
    bucket: str
    status: str
    hash: str
    error: str | None = None
    bytes: int | None = None
    content_type: str | None = None
    page_id: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True)
class Place:
    """One place a thing actually sits: a machine and a path on it.

    ``present`` false means we looked and it was gone. That row is kept on
    purpose — knowing a thing used to be at a path is what stops a sweeper
    rediscovering the gap and downloading it all over again.
    """

    host: str | None = None
    path: str | None = None
    present: bool | None = None
    last_checked_at: str | None = None

    def __str__(self) -> str:
        where = f"{self.host}:{self.path}"
        return where if self.present is not False else where + " (gone)"


@dataclass
class Holding:
    """The answer to "do we already have this exact file?".

    ``found`` is the answer. The object is falsey when we do not have it, so
    the check reads the way it is meant to::

        if alex.have_we_got_file(path):
            print("already here — do not download it again")

    ``sha256`` is filled in either way: on a miss it is the digest that was
    asked about, which is what you pass to
    :meth:`AlexClient.record_fetch` once you have actually pulled the thing.

    One :class:`Place` per location. The same file on two disks is one holding
    with two places, and a holding with no places at all is bytes we know about
    but cannot currently point at.
    """

    sha256: str
    found: bool
    title: str | None = None
    kind: str | None = None
    size_bytes: int | None = None
    media_type: str | None = None
    #: ``<space>/<slug>`` of the Reference page made from this, if there is one.
    #: Null also means "a page you are not allowed to read" — the view runs as
    #: the caller, so it declines to name it rather than leaking it.
    page: str | None = None
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    places: list[Place] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.found

    @property
    def here(self) -> list[Place]:
        """Only the places it is still supposed to be. Use this to go and get it."""
        return [p for p in self.places if p.present is not False]

    @classmethod
    def from_rows(
        cls,
        digest: str,
        rows: Sequence[dict[str, Any]],
        *,
        size_bytes: int | None = None,
    ) -> "Holding":
        """Collapse ``have_we_got()``'s one-row-per-place result into one object.

        :param size_bytes: What the caller already knows, used only on a miss —
            :meth:`AlexClient.have_we_got_file` has just hashed the file and
            knows how big it is.
        """
        if not rows:
            return cls(sha256=digest, found=False, size_bytes=size_bytes)
        first = rows[0]
        return cls(
            sha256=first.get("sha256") or digest,
            found=True,
            title=first.get("title"),
            kind=first.get("kind"),
            size_bytes=first.get("size_bytes"),
            media_type=first.get("media_type"),
            page=first.get("page"),
            first_seen_at=first.get("first_seen_at"),
            last_seen_at=first.get("last_seen_at"),
            places=[
                Place(
                    host=row.get("host"),
                    path=row.get("path"),
                    present=row.get("present"),
                    last_checked_at=row.get("last_checked_at"),
                )
                for row in rows
                if row.get("host")
            ],
        )

    def __str__(self) -> str:
        if not self.found:
            return f"No — nothing here with digest {self.sha256[:12]}…"
        head = f"Yes — {self.title or 'untitled'} ({_pretty_size(self.size_bytes)})"
        if not self.places:
            return head + ", but nothing has recorded where it is."
        return head + ", at " + ", ".join(str(p) for p in self.places)


@dataclass(frozen=True)
class FetchDecision:
    """Whether to pull a URL, and why not when the answer is no.

    Unpacks as ``(fetch_it, reason)``, which is how it is meant to be read::

        go, why = alex.should_fetch(url)
        if not go:
            log.info("skipping %s: %s", url, why)

    ``url_normalized`` is on the object rather than in the tuple because it is
    the key the row is stored under, and useful when two spellings turn out to
    be one thing — but it is not part of the decision.
    """

    fetch_it: bool
    reason: str
    url_normalized: str | None = None

    def __bool__(self) -> bool:
        return self.fetch_it

    def __iter__(self):
        """Exactly two items, so ``go, why = should_fetch(url)`` works."""
        yield self.fetch_it
        yield self.reason

    def __str__(self) -> str:
        return ("fetch it — " if self.fetch_it else "do not fetch — ") + self.reason


@dataclass
class FetchRecord:
    """What we know about a URL: have we pulled it, when, and what came out.

    Falsey until it has actually been fetched. ``known`` false means the URL has
    never been seen at all, which is different from having been seen and failed
    — a URL that five-hundred'd four times is exactly as important to remember
    as one that worked, because otherwise every crawl re-walks the same dead
    links.

    Read-only. It is :meth:`AlexClient.should_fetch` that decides and
    :meth:`AlexClient.claim_fetch` that books it.
    """

    fetched: bool
    known: bool
    status: str | None = None
    fetched_at: str | None = None
    attempts: int = 0
    error: str | None = None
    #: The digest of what the fetch produced, once something has hashed it.
    #: Pass it to :meth:`AlexClient.have_we_got` to find out where it landed.
    sha256: str | None = None
    page: str | None = None
    url_normalized: str | None = None

    def __bool__(self) -> bool:
        return self.fetched

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "FetchRecord":
        return cls(
            fetched=bool(row.get("fetched")),
            known=bool(row.get("known")),
            status=row.get("status"),
            fetched_at=row.get("fetched_at"),
            attempts=row.get("attempts") or 0,
            error=row.get("error"),
            sha256=row.get("sha256"),
            page=row.get("page"),
            url_normalized=row.get("url_normalized"),
        )

    def __str__(self) -> str:
        if not self.known:
            return f"Never fetched: {self.url_normalized or 'not a URL'}"
        if self.fetched:
            when = (self.fetched_at or "")[:10] or "a date nobody recorded"
            return f"Already fetched on {when}"
        line = f"{self.status}, {self.attempts} attempt(s)"
        return line + (f": {self.error}" if self.error else "")


@dataclass
class InventoryItem:
    """One row of "what have we got" — a thing, and one place it lives.

    Straight off the ``inventory`` view, which is the shape a person gets at a
    psql prompt. A holding with no known location still appears, with nulls for
    where.
    """

    what: str | None = None
    kind: str | None = None
    #: Already formatted for reading, by ``pg_size_pretty``. Sort on
    #: ``size_bytes`` instead — this one sorts as text.
    size: str | None = None
    host: str | None = None
    path: str | None = None
    present: bool | None = None
    read_into_a_page: bool = False
    page: str | None = None
    media_type: str | None = None
    short_hash: str | None = None
    sha256: str | None = None
    size_bytes: int | None = None
    last_checked_at: str | None = None
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    holding_id: str | None = None

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "InventoryItem":
        return cls(
            what=row.get("what"),
            kind=row.get("kind"),
            size=row.get("size"),
            host=row.get("host"),
            path=row.get("path"),
            present=row.get("present"),
            read_into_a_page=bool(row.get("read_into_a_page")),
            page=row.get("page"),
            media_type=row.get("media_type"),
            short_hash=row.get("short_hash"),
            sha256=row.get("sha256"),
            size_bytes=row.get("size_bytes"),
            last_checked_at=row.get("last_checked_at"),
            first_seen_at=row.get("first_seen_at"),
            last_seen_at=row.get("last_seen_at"),
            holding_id=row.get("holding_id"),
        )

    def __str__(self) -> str:
        where = f"{self.host}:{self.path}" if self.host else "nowhere recorded"
        gone = "" if self.present is not False else "  (gone)"
        size = self.size or _pretty_size(self.size_bytes)
        return f"{self.what or self.short_hash}  [{self.kind}]  {size}  {where}{gone}"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_date(value: str | date) -> date:
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def _as_date_string(value: str | date) -> str:
    return _as_date(value).isoformat()


def _is_stale(
    page_type: str | None,
    stale_after: str | date | None,
    verified_at: str | None,
    generated_at: str | None,
    created_at: str | None,
) -> bool:
    """Has this page passed its date? Mirrors ``is_stale(pages)`` in SQL.

    An explicit ``stale_after`` always wins. With no explicit date the clock
    runs from the last time someone confirmed the page, falling back to when it
    was generated and then to when the row was created — an AI draft has no
    ``verified_at``, and without that fallback it would never expire, which is
    exactly backwards.

    The earlier version of this checked ``stale_after`` and nothing else, so a
    page with no explicit date read as fresh here and stale in the database.
    That disagreement matters: the client would serve, uncited, a page the
    database had already dropped from search results.
    """
    if stale_after:
        return _as_date(stale_after) <= date.today()
    days = _SHELF_LIFE_DAYS_BY_TYPE.get(page_type or "", 30)
    if days is None:
        return False  # Concepts and maths do not expire.
    anchor = verified_at or generated_at or created_at
    if not anchor:
        return False  # Nothing to measure from. Treat as fresh, not as broken.
    try:
        return _as_date(anchor) + timedelta(days=days) < date.today()
    except ValueError:
        return False


def _snippet(body: str, terms: Sequence[str], width: int = 220) -> str:
    """Cut a readable window out of the body, centred on the first term hit.

    Not a real highlighter. PostgREST cannot run ``ts_headline``, so until the
    search function in ``003_search.sql`` exists the client makes its own.
    """
    text = " ".join(body.split())
    if not text:
        return ""
    lowered = text.lower()
    at = -1
    for term in terms:
        found = lowered.find(term)
        if found != -1 and (at == -1 or found < at):
            at = found
    if at <= 0:
        return text[:width] + ("…" if len(text) > width else "")
    start = max(0, at - width // 3)
    end = min(len(text), start + width)
    return ("…" if start > 0 else "") + text[start:end] + ("…" if end < len(text) else "")


def _pretty_size(size_bytes: int | None) -> str:
    """A size a person can read. Close to ``pg_size_pretty``, not identical to it.

    Only ever used for printing. Anything comparing sizes uses ``size_bytes``.
    """
    if size_bytes is None:
        return "size unknown"
    size = float(size_bytes)
    for unit in ("bytes", "kB", "MB", "GB"):
        if size < 1024:
            return f"{int(size)} bytes" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _as_interval(value: str | timedelta | None) -> str | None:
    """Turn a max-age into something Postgres reads as an ``interval``.

    Accepts a ``timedelta`` or a string Postgres already understands
    (``'30 days'``, ``'6 hours'``). ``None`` means "never re-fetch something we
    already have", which is the default everywhere and the right one — a
    max-age is for a deliberate re-verify sweep, not for ordinary downloading.
    """
    if value is None:
        return None
    if isinstance(value, timedelta):
        # Seconds, so no calendar arithmetic happens on the way across.
        return f"{int(value.total_seconds())} seconds"
    text = str(value).strip()
    return text or None


def _scalar(value: Any) -> Any:
    """Unwrap whatever PostgREST returned for a function returning one value.

    A scalar function comes back bare, a set-returning one comes back as a list
    of single-key objects, and which you get depends on how the function was
    declared. Rather than depend on that, take the first value out of whatever
    arrived.
    """
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, dict):
        value = next(iter(value.values()), None)
    return value


def _quote_in(values: Iterable[str]) -> str:
    """Build a PostgREST ``in.(a,b,c)`` value with each item quoted."""
    escaped = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values]
    return "in.(" + ",".join(f'"{v}"' for v in escaped) + ")"


def _quote_in_array(values: Iterable[str]) -> str:
    """Build a PostgREST ``cs.{a,b}`` array-contains value, items quoted.

    Tags are user data. Unquoted, a tag containing a comma or a brace would be
    read as two tags or as a broken literal, and the filter would quietly match
    the wrong rows rather than fail.
    """
    escaped = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values]
    return "cs.{" + ",".join(f'"{v}"' for v in escaped) + "}"


# ---------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------

class AlexClient:
    """Read and write the Alex database over PostgREST.

    Every method maps onto one or a few HTTP calls. Permission checks are not
    done here — they happen in Postgres, under row level security — so this
    class is safe to hand to an agent: the worst it can do is get a 403.
    """

    def __init__(
        self,
        url: str,
        key: str,
        space: str,
        *,
        actor: str | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
        search_function: str | None = "search_pages",
        rest_path: str | None = None,
    ) -> None:
        """
        :param url: Supabase base URL. ``/rest/v1`` is appended if absent.
        :param rest_path: Where PostgREST is mounted under ``url``. Defaults
            to ``ALEX_REST_PATH``, or ``/rest/v1`` (Supabase's mount point).
            Pass ``""`` for a bare PostgREST, which serves the API at the
            root — that is what Alex runs today.
        :param key: Supabase API key sent as both ``apikey`` and bearer token.
        :param space: The caller's own space — the default write target.
        :param actor: Name stamped into ``generated_by``. Defaults to ``space``.
            It does **not** set ``asked_by``: the database takes that from the
            caller's token, because the asks policies filter on it.
        :param timeout: Seconds per request.
        :param search_function: Name of the hybrid search RPC defined in
            ``003_search.sql``. When that function does not exist yet, the
            client falls back to Postgres full-text search over the ``pages``
            table and remembers not to try the RPC again. Pass ``None`` to skip
            the RPC entirely.

            This defaulted to ``"alex_search"`` in an earlier version — a name
            no migration ever creates — so every client silently 404'd once and
            then used the fallback for the rest of its life. Hybrid search was
            never reached.
        """
        if not url:
            raise AlexConfigError("ALEX_URL is not set. Point it at the Pi's Supabase, "
                                  "e.g. http://192.168.88.9:8000")
        if not key:
            raise AlexConfigError("ALEX_KEY is not set. Use the Supabase API key issued "
                                  "for this caller.")
        if not space:
            raise AlexConfigError("ALEX_SPACE is not set. Use your own space: 'commons', "
                                  "'people/<user>' or 'agents/<agent>'.")

        base = url.rstrip("/")
        if base.endswith("/rest/v1"):
            base = base[: -len("/rest/v1")]
        self.base_url = base
        # Supabase mounts PostgREST under /rest/v1; a bare PostgREST serves
        # the same API at the root. Alex runs the bare one (DECISIONS.md
        # "where it actually runs" -- one container instead of ten on a Pi
        # already running Immich and Jellyfin), so the prefix has to be
        # settable or every call 404s against a server that is working
        # perfectly.
        #
        # Default stays /rest/v1 so a real Supabase needs no configuration,
        # and moving to one later is deleting an env var rather than
        # editing code.
        if rest_path is None:
            rest_path = os.environ.get("ALEX_REST_PATH", "/rest/v1")
        rest_path = rest_path.strip()
        if rest_path and not rest_path.startswith("/"):
            rest_path = "/" + rest_path
        self.rest_url = base + rest_path.rstrip("/")
        self.key = key
        self.space = space
        self.actor = actor or space
        self.timeout = timeout
        self._search_function = search_function
        self._search_rpc_missing = search_function is None

    # -- construction -------------------------------------------------------

    @classmethod
    def from_env(cls, **overrides: Any) -> "AlexClient":
        """Build a client from ``ALEX_URL``, ``ALEX_KEY`` and ``ALEX_SPACE``.

        Raises :class:`AlexConfigError` naming the variable that is missing.
        """
        timeout_raw = os.environ.get("ALEX_TIMEOUT", "").strip()
        try:
            timeout = float(timeout_raw) if timeout_raw else _DEFAULT_TIMEOUT
        except ValueError:
            raise AlexConfigError(
                f"ALEX_TIMEOUT is not a number: {timeout_raw!r}. Give it seconds, e.g. 15"
            ) from None
        kwargs: dict[str, Any] = {
            "url": os.environ.get("ALEX_URL", "").strip(),
            "key": os.environ.get("ALEX_KEY", "").strip(),
            "space": os.environ.get("ALEX_SPACE", "").strip(),
            "actor": os.environ.get("ALEX_ACTOR", "").strip() or None,
            "timeout": timeout,
        }
        kwargs.update(overrides)
        return cls(**kwargs)

    # -- transport ----------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Sequence[tuple[str, str]] | None = None,
        body: Any = None,
        prefer: str | None = None,
    ) -> Any:
        """Make one PostgREST call and turn failures into named exceptions."""
        url = f"{self.rest_url}/{path.lstrip('/')}"
        if params:
            url += "?" + urllib.parse.urlencode(list(params), quote_via=urllib.parse.quote)

        data = None
        headers = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
            "Accept": "application/json",
            "Accept-Profile": "public",
        }
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Profile"] = "public"
        if prefer:
            headers["Prefer"] = prefer

        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:  # noqa: PERF203 — one branch per status
            raise self._http_error(exc, method, path) from None
        except urllib.error.URLError as exc:
            raise AlexUnavailable(
                f"Could not reach Alex at {self.base_url} ({exc.reason}). "
                "Check the Pi is up, the tunnel is open, and ALEX_URL is right. "
                "Nothing was written."
            ) from None
        except TimeoutError:
            raise AlexUnavailable(
                f"Alex at {self.base_url} did not answer within {self.timeout:g}s. "
                "Nothing was written; retry, or raise ALEX_TIMEOUT."
            ) from None

        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AlexHTTPError(
                "Alex returned something that is not JSON. That usually means "
                "ALEX_URL points at a web page rather than at Supabase's REST API.",
                status=200,
                body=raw[:400].decode("utf-8", "replace"),
            ) from None

    def _http_error(self, exc: urllib.error.HTTPError, method: str, path: str) -> AlexError:
        """Map a PostgREST failure onto an exception that says what to do."""
        try:
            payload = exc.read().decode("utf-8", "replace")
        except Exception:  # pragma: no cover — the body is best-effort
            payload = ""
        detail: dict[str, Any] = {}
        try:
            parsed = json.loads(payload)
            if isinstance(parsed, dict):
                detail = parsed
        except json.JSONDecodeError:
            pass
        code = str(detail.get("code") or "") or None
        message = str(detail.get("message") or "").strip()
        hint = str(detail.get("hint") or "").strip()
        said = f" Postgres said: {message}" if message else ""
        if hint:
            said += f" Hint: {hint}"

        status = exc.code

        if status == 401:
            return NotAuthenticated(
                "Alex rejected the API key. Set ALEX_KEY to the Supabase key issued "
                f"for {self.actor!r}, and check it belongs to the project at "
                f"{self.base_url}." + said
            )
        if status == 403:
            return Forbidden(
                "No grant for that space. Row level security refused the request, so "
                "nothing was read or written. Ask a person to add a row to `grants` "
                f"for {self.actor!r}; if you are an agent, write into your own space "
                f"({self.space!r}) instead and note in the page that a promotion is "
                "needed. Do not retry." + said,
                space=self.space,
            )
        if status == 404:
            if code == "PGRST202":
                return NotFound(
                    "That database function does not exist yet — 003_search.sql has "
                    "probably not been applied to this Supabase." + said
                )
            return NotFound(
                f"Alex has no {path!r} endpoint. Either the schema has not been applied "
                "to this Supabase, or ALEX_URL is pointing somewhere else." + said
            )
        if status == 409:
            return Conflict(
                "Someone else changed this page first. Re-read it, merge your change "
                "into their version, and write again with the version you just read. "
                "Never force." + said
            )
        if status in (400, 422):
            lowered = (message + " " + hint).lower()
            if "source" in lowered or "answer" in lowered:
                return InvalidPage(
                    "The page header is invalid: an Answer must cite at least one "
                    "source. An Answer with no sources is a guess wearing a date. Add "
                    "a source you actually read and write again." + said
                )
            if status == 422:
                return InvalidPage(
                    "The page header is invalid. Check `type` is one of "
                    f"{', '.join(PAGE_TYPES)}, that `title` is not empty, and that an "
                    "Answer has sources." + said
                )
            return AlexHTTPError(
                f"Alex refused the request ({method} {path})." + said,
                status=status,
                body=payload,
                code=code,
            )
        return AlexHTTPError(
            f"Alex returned HTTP {status} for {method} {path}." + said,
            status=status,
            body=payload,
            code=code,
        )

    # -- search -------------------------------------------------------------

    def search(
        self,
        query: str,
        types: Sequence[str] | None = None,
        *,
        spaces: Sequence[str] | None = None,
        status: str | Sequence[str] | None = None,
        tags: Sequence[str] | None = None,
        include_stale: bool = False,
        limit: int = 10,
    ) -> list[Hit]:
        """Find pages. Always the first thing an agent does.

        Results are already filtered to what the caller may read — row level
        security does that, not this method. An empty list therefore does not
        prove a topic is absent from the library; it proves nothing came back
        for *you*.

        Stale pages are dropped rather than down-ranked. Expired content is
        removed before a model ever sees it, because a confidently wrong old
        answer is worse than no answer. Pass ``include_stale=True`` when you
        are the one doing the re-verifying.

        Ranking today is by usage then recency of verification: the question
        asked twenty times outranks the one asked once. Real relevance ranking
        arrives with the hybrid search function in ``003_search.sql``, which
        this method uses automatically once it exists.

        :param query: Free text. Normalised the same way questions are.
        :param types: Restrict to these page types, e.g. ``["Answer"]``.
        :param spaces: Restrict to these spaces.
        :param status: ``"stable"``, ``"draft"``, ``"deprecated"``, or a list.
            Defaults to stable and draft — deprecated pages are excluded. Note
            that asking for ``"deprecated"`` also needs ``include_stale=True``:
            the database treats "no longer true" and "expired" as the same
            hazard and drops both on the same switch.
        :param tags: Only pages carrying all of these tags.
        :param include_stale: Keep pages that have passed their date.
        :param limit: Maximum rows.
        :returns: Ranked :class:`Hit` objects, best first.
        """
        types = self._check_types(types)
        terms = question_tokens(query)

        rpc_hits = self._search_via_rpc(
            query, types=types, spaces=spaces, status=status,
            include_stale=include_stale, limit=limit, terms=terms,
        )
        if rpc_hits is not None:
            return rpc_hits

        # Fallback: plain full-text over `pages`, no vector arm, no fusion.
        #
        # Freshness is the awkward part. PostgREST can filter on `stale_after`
        # but it cannot express "verified_at plus the shelf life for this page
        # type", so the filter sent to the server is deliberately the loose
        # half — it drops pages with an explicit expiry date that has passed —
        # and the full rule is applied here afterwards. Over-fetch to leave
        # room for what the second pass removes.
        wanted = max(1, limit)
        params: list[tuple[str, str]] = [
            ("select", _PAGE_COLUMNS),
            ("order", "usage_count.desc,verified_at.desc.nullslast"),
            ("limit", str(wanted if include_stale else wanted * 4)),
        ]
        if types:
            params.append(("type", _quote_in(types)))
        if spaces:
            params.append(("space", _quote_in(spaces)))
        params.append(("status", _quote_in(self._status_list(status))))
        if tags:
            params.append(("tags", _quote_in_array(tags)))
        if not include_stale:
            params.append(("or", f"(stale_after.is.null,stale_after.gt.{date.today().isoformat()})"))

        rows: list[dict[str, Any]] = []
        if terms:
            # websearch_to_tsquery: forgiving about punctuation and quoted phrases.
            rows = self._request(
                "GET", "pages", params=params + [("search", f"wfts(english).{query}")]
            ) or []
            if not rows:
                # Every word ANDed found nothing. Widen to any word, which is
                # what a human means by "search" far more often than not.
                any_word = " | ".join(terms)
                rows = self._request(
                    "GET", "pages", params=params + [("search", f"fts(english).{any_word}")]
                ) or []
        else:
            rows = self._request("GET", "pages", params=params) or []

        hits = [self._row_to_hit(row, terms) for row in rows]
        if not include_stale:
            hits = [h for h in hits if not h.is_stale]
        return hits[:wanted]

    def _search_via_rpc(
        self,
        query: str,
        *,
        types: Sequence[str] | None,
        spaces: Sequence[str] | None,
        status: str | Sequence[str] | None,
        include_stale: bool,
        limit: int,
        terms: Sequence[str],
    ) -> list[Hit] | None:
        """Try the hybrid search function. ``None`` means it is not there yet.

        Once ``003_search.sql`` is applied, this is the real search: full-text
        and vector fused in one query, freshness applied inside the database.
        Until then it 404s once and the client stops asking.

        The keys below are the parameter names of ``search_pages`` and nothing
        else. PostgREST matches an RPC by the exact set of names in the body,
        so one wrong key is not a warning — it is a 404 that looks identical to
        "the migration has not been applied", and the client quietly degrades
        to plain full-text forever.

        ``q_embedding`` is not sent. Producing one means a round trip to Ollama
        on the Jetson; a service that has an embedding should call the function
        directly rather than through this client.
        """
        if self._search_rpc_missing or not self._search_function:
            return None
        payload = {
            "q": query,
            "want_types": list(types) if types else None,
            "want_spaces": list(spaces) if spaces else None,
            "want_statuses": self._status_list(status),
            "include_stale": include_stale,
            "max_rows": max(1, limit),
        }
        try:
            rows = self._request("POST", f"rpc/{self._search_function}", body=payload) or []
        except NotFound:
            # The function is not defined on this database. Expected before
            # 003_search.sql is applied; fall through to full-text.
            self._search_rpc_missing = True
            return None
        except AlexHTTPError as exc:
            # Function exists but the arguments do not line up. Do not silently
            # degrade to a worse search — that hides a real mismatch.
            if exc.code == "PGRST202":
                self._search_rpc_missing = True
                return None
            raise
        return [self._row_to_hit(row, terms) for row in rows]

    def _row_to_hit(self, row: dict[str, Any], terms: Sequence[str]) -> Hit:
        return Hit(
            id=row["id"],
            space=row["space"],
            slug=row["slug"],
            type=row["type"],
            title=row["title"],
            status=row.get("status") or "draft",
            description=row.get("description"),
            snippet=row.get("snippet") or _snippet(row.get("body") or "", terms),
            tags=list(row.get("tags") or []),
            verified_at=row.get("verified_at"),
            stale_after=row.get("stale_after"),
            usage_count=row.get("usage_count") or 0,
            stale=row.get("stale"),
            created_at=row.get("created_at"),
            generated_at=row.get("generated_at"),
        )

    @staticmethod
    def _status_list(status: str | Sequence[str] | None) -> list[str]:
        if status is None:
            return ["stable", "draft"]
        if isinstance(status, str):
            return [status]
        return list(status)

    @staticmethod
    def _check_types(types: Sequence[str] | None) -> list[str] | None:
        if not types:
            return None
        unknown = [t for t in types if t not in PAGE_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown page type(s): {', '.join(unknown)}. Valid types are "
                f"{', '.join(PAGE_TYPES)}."
            )
        return list(types)

    # -- read ---------------------------------------------------------------

    def get(self, space: str, slug: str) -> Page:
        """Fetch one page whole — header, body, sources and phrasings.

        Keep the ``version`` from what you read. You need it to write back
        without clobbering whoever edits the page while you are thinking.

        :raises NotFound: No such page, or none you may read. The two cases are
            indistinguishable on purpose.
        """
        rows = self._request(
            "GET",
            "pages",
            params=[
                ("select", f"{_PAGE_COLUMNS},sources(resource,title,last_modified),questions(text)"),
                ("space", f"eq.{space}"),
                ("slug", f"eq.{slug}"),
                ("limit", "1"),
            ],
        ) or []
        if not rows:
            raise NotFound(
                f"No page at {space}/{slug} that you may read. Either it does not "
                "exist, or you have no read grant for that space — you cannot tell "
                "which, by design. Search first, then write it if it is genuinely "
                "missing."
            )
        return Page.from_row(rows[0])

    def get_by_id(self, page_id: str) -> Page:
        """Fetch one page by its uuid. Same rules as :meth:`get`."""
        rows = self._request(
            "GET",
            "pages",
            params=[
                ("select", f"{_PAGE_COLUMNS},sources(resource,title,last_modified),questions(text)"),
                ("id", f"eq.{page_id}"),
                ("limit", "1"),
            ],
        ) or []
        if not rows:
            raise NotFound(f"No page with id {page_id} that you may read.")
        return Page.from_row(rows[0])

    # -- write --------------------------------------------------------------

    def write(
        self,
        space: str,
        slug: str,
        type: str,  # noqa: A002 — matches the column name and the tool contract
        title: str,
        body: str,
        sources: Sequence[Source | dict[str, Any] | str] | None = None,
        questions: Sequence[str] | None = None,
        description: str | None = None,
        tags: Sequence[str] | None = None,
        *,
        base_version: int | None = None,
        shelf_life: str | None = None,
        stale_after: str | date | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Page:
        """Create or update a page. It lands as a draft.

        This is a whole-page write, not a patch. ``title``, ``body``,
        ``description`` and ``tags`` are replaced by what you pass, so anything
        you leave out is cleared — read the page first and pass back the parts
        you are not changing. ``extra`` is the one exception: it is merged over
        what is already there, because it carries bookkeeping such as
        ``supersedes`` that a content edit has no business dropping.

        The page and its sources go in **one transaction**, through the
        ``alex_write_page`` function in ``003_search.sql``. That is not an
        optimisation. "An Answer must cite at least one source" is enforced by
        a deferred constraint trigger, checked when the transaction commits,
        and PostgREST gives every HTTP request its own transaction — so a
        client that POSTs the page and then POSTs the sources commits an Answer
        with nothing behind it and is correctly refused. Writing an Answer over
        the REST API without that function is not slow, it is impossible.

        Every write from this client sets ``status = 'draft'`` on creation, and
        never sets status at all on update. A database trigger enforces the
        same rule from the other side. Only a person promotes to ``stable`` —
        see :meth:`promote`.

        An ``Answer`` must cite at least one source. That is checked here
        before anything is sent, and again by a trigger in the database.

        Concurrency: pass ``base_version`` — the ``version`` you read — when
        updating. If the row has moved on since, nothing is written and
        :class:`Conflict` is raised. Omitting it re-reads the page and uses
        whatever version is current, which is fine for a single writer and
        wrong for two.

        :param space: Target space. Yours unless a person granted you more.
        :param slug: Path within the space, e.g. ``answers/jetpack-flash``.
            Lowercase, and slashes are what the UI draws as folders.
        :param type: One of :data:`PAGE_TYPES`.
        :param title: Human-readable name. Required, non-empty.
        :param body: Markdown. Vault-absolute links only; no wikilinks.
        :param sources: URLs or ``alex://<space>/<slug>`` references. Required
            for an ``Answer``, expected for a ``Reference``.
        :param questions: Phrasings that should land on this page. Answer pages
            only — this is the cheap half of dedupe.
        :param description: One sentence.
        :param tags: Cross-cutting labels.
        :param base_version: The version you read, for optimistic locking.
        :param shelf_life: One of :data:`SHELF_LIFE_DAYS` — ``vendor-fact``,
            ``how-to``, ``state``, ``concept`` — used to compute
            ``stale_after``.
        :param stale_after: Explicit expiry date, overrides ``shelf_life``.
        :param extra: Any OKF header key without a column of its own, such as
            ``resource`` or ``supersedes``.
        :returns: The page as stored.
        :raises InvalidPage: Bad type, empty title, or an Answer with no sources.
        :raises Forbidden: No write grant for that space.
        :raises Conflict: Someone else wrote first.
        """
        if type not in PAGE_TYPES:
            raise InvalidPage(
                f"{type!r} is not a page type. Use one of: {', '.join(PAGE_TYPES)}."
            )
        if not title or not title.strip():
            raise InvalidPage("A page needs a non-empty title.")

        source_list = [Source.coerce(s) for s in (sources or [])]
        question_list = [q for q in (questions or []) if q and q.strip()]

        existing = self._find_page(space, slug)

        if type == "Answer" and not source_list and not existing:
            raise InvalidPage(
                "An Answer must cite at least one source. An Answer with no sources "
                "is a guess wearing a date. Save what you read as a Reference page "
                "and point at it, or cite the URL directly. If you could not verify "
                "it, do not write the page — say you do not know."
            )
        if type == "Answer" and not question_list and not existing:
            raise InvalidPage(
                "An Answer must record at least one phrasing in `questions` — the "
                "wording that was actually asked. That is how the library learns to "
                "be asked, with no model involved."
            )

        # `extra` is merged server-side too, but doing it here as well keeps
        # the behaviour identical on the legacy path below.
        merged_extra = dict((existing or {}).get("extra") or {})
        merged_extra.update(extra or {})

        expiry = self._resolve_stale_after(type, shelf_life, stale_after)

        payload: dict[str, Any] = {
            "p_space": space,
            "p_slug": slug,
            "p_type": type,
            "p_title": title.strip(),
            "p_body": body,
            "p_description": (description or "").strip() or None,
            "p_tags": list(tags or []),
            "p_extra": merged_extra,
            "p_sources": [s.to_json() for s in source_list],
            "p_questions": question_list,
            "p_stale_after": expiry,
            "p_base_version": (
                base_version if base_version is not None
                else (int(existing["version"]) if existing else None)
            ),
            "p_generated_by": self.actor,
        }

        try:
            self._request("POST", f"rpc/{_WRITE_FUNCTION}", body=payload)
        except NotFound as exc:
            # 003_search.sql not applied. Fall back to the multi-request path,
            # which works for everything except an Answer.
            if type == "Answer":
                raise InvalidPage(
                    "Cannot write an Answer: the database function "
                    f"`{_WRITE_FUNCTION}` is missing, so the page and its "
                    "sources cannot be committed together, and an Answer with "
                    "no sources is refused at commit. Apply "
                    "library/sql/003_search.sql to this Supabase."
                ) from exc
            self._write_in_pieces(
                existing, space, slug, type, title, body, description,
                tags, merged_extra, expiry, base_version,
                source_list, question_list,
            )

        return self.get(space, slug)

    def _write_in_pieces(
        self,
        existing: dict[str, Any] | None,
        space: str,
        slug: str,
        type: str,  # noqa: A002
        title: str,
        body: str,
        description: str | None,
        tags: Sequence[str] | None,
        merged_extra: dict[str, Any],
        expiry: str | None,
        base_version: int | None,
        source_list: Sequence[Source],
        question_list: Sequence[str],
    ) -> None:
        """The old write path: page, then sources, then phrasings.

        Three transactions, so it cannot write an Answer — see :meth:`write`.
        It is kept for databases that only have ``001`` and ``002`` applied,
        and for the page types the source rule does not touch.
        """
        header: dict[str, Any] = {
            "space": space,
            "slug": slug,
            "type": type,
            "title": title.strip(),
            "body": body,
            "description": (description or "").strip() or None,
            "tags": list(tags or []),
            "extra": merged_extra,
        }
        if expiry is not None:
            header["stale_after"] = expiry

        if existing is None:
            page = self._insert_page(header, space, slug)
            created = True
        else:
            page = self._update_page(existing, header, base_version, space, slug)
            created = False

        try:
            if source_list:
                self.add_sources(page["id"], source_list)
            for phrasing in question_list:
                self.record_phrasing(page["id"], phrasing)
        except AlexError:
            if created:
                # A page created seconds ago that could not get its sources is a
                # half-write, not knowledge. Take it back out rather than leave
                # an Answer standing with nothing behind it.
                self._delete_page(page["id"])
            raise

    def _insert_page(self, header: dict[str, Any], space: str, slug: str) -> dict[str, Any]:
        payload = dict(header)
        payload.update(
            {
                "status": "draft",  # always. Only a person promotes.
                "generated_by": self.actor,
                "generated_at": _now_iso(),
                "version": 1,
            }
        )
        try:
            rows = self._request(
                "POST", "pages", body=payload, prefer="return=representation"
            ) or []
        except AlexHTTPError as exc:
            if exc.code == "23505":  # unique_violation on (space, slug)
                raise Conflict(
                    f"{space}/{slug} was created by someone else while you were "
                    "writing. Re-read it, merge your version into theirs, and write "
                    "again.",
                    space=space,
                    slug=slug,
                ) from None
            raise
        if not rows:
            raise AlexHTTPError(
                f"Alex accepted the write to {space}/{slug} but returned no row. "
                "Re-read the page to check what landed.",
                status=200,
            )
        return rows[0]

    def _update_page(
        self,
        existing: dict[str, Any],
        header: dict[str, Any],
        base_version: int | None,
        space: str,
        slug: str,
    ) -> dict[str, Any]:
        base = base_version if base_version is not None else int(existing["version"])
        payload = dict(header)
        payload.pop("space", None)
        payload.pop("slug", None)
        payload["version"] = base + 1
        # `status` is deliberately absent. If the page is stable and an agent
        # edits it, the database decides what happens — not the client.
        rows = self._request(
            "PATCH",
            "pages",
            params=[("id", f"eq.{existing['id']}"), ("version", f"eq.{base}")],
            body=payload,
            prefer="return=representation",
        ) or []
        if not rows:
            current = self._find_page(space, slug)
            current_version = current["version"] if current else "unknown"
            raise Conflict(
                f"{space}/{slug} is at version {current_version}, you wrote against "
                f"version {base}. Someone edited it while you worked. Re-read the "
                "page, merge your change into their version, and write again with "
                "the version you just read. Never force.",
                space=space,
                slug=slug,
                base_version=base,
            )
        return rows[0]

    def _find_page(self, space: str, slug: str) -> dict[str, Any] | None:
        rows = self._request(
            "GET",
            "pages",
            params=[
                ("select", "id,version,type,status,extra"),
                ("space", f"eq.{space}"),
                ("slug", f"eq.{slug}"),
                ("limit", "1"),
            ],
        ) or []
        return rows[0] if rows else None

    def _delete_page(self, page_id: str) -> None:
        """Try to remove a page created moments ago that failed to complete.

        This is the only delete in the client, and it is cleanup of the
        client's own half-finished write. Real pages are never deleted — they
        are marked ``deprecated``. See :meth:`deprecate`.

        It usually fails, and that is correct: ``002_rls.sql`` grants no DELETE
        on ``pages`` to any client role and writes no delete policy, because
        pages are deprecated rather than removed. So this is a best-effort
        tidy-up that only works with the service key, and the half-written page
        is left as a draft otherwise. The way to not need it is
        :data:`_WRITE_FUNCTION`, which cannot half-write in the first place.
        """
        try:
            self._request("DELETE", "pages", params=[("id", f"eq.{page_id}")])
        except AlexError:
            pass  # Best effort. The original failure is the one worth raising.

    @staticmethod
    def _resolve_stale_after(
        page_type: str,
        shelf_life: str | None,
        stale_after: str | date | None,
    ) -> str | None:
        if stale_after is not None:
            return _as_date_string(stale_after)
        key = shelf_life
        if key is None and page_type == "Answer":
            key = _DEFAULT_ANSWER_SHELF_LIFE
        if key is None:
            return None
        if key not in SHELF_LIFE_DAYS:
            raise ValueError(
                f"Unknown shelf life {key!r}. Use one of: "
                f"{', '.join(SHELF_LIFE_DAYS)}."
            )
        days = SHELF_LIFE_DAYS[key]
        if days is None:
            return None  # Concepts and maths do not expire.
        return (date.today() + timedelta(days=days)).isoformat()

    # -- sources and phrasings ---------------------------------------------

    def add_sources(
        self, page_id: str, sources: Sequence[Source | dict[str, Any] | str]
    ) -> int:
        """Attach sources to a page. Re-adding the same resource is a no-op.

        :returns: How many rows were sent.
        """
        rows = [Source.coerce(s).to_row(page_id) for s in sources]
        if not rows:
            return 0
        self._request(
            "POST",
            "sources",
            params=[("on_conflict", "page_id,resource")],
            body=rows,
            prefer="resolution=merge-duplicates,return=minimal",
        )
        return len(rows)

    def record_phrasing(self, page_id: str, phrasing: str) -> str:
        """Record that this exact wording landed on this page.

        This is the whole dedupe mechanism, and it costs nothing: the next
        person to phrase the question that way gets a direct hit with no
        embedding, no search and no model call. Every agent that answers from a
        page should call this with the words the user actually used.

        Re-recording the same normalised phrasing does nothing.

        :param page_id: The page's uuid.
        :param phrasing: The question exactly as asked — punctuation, casing,
            typos and all. The normalised form is derived here.
        :returns: The normalised form that was stored.
        :raises ValueError: The phrasing has no alphanumeric characters.
        """
        normalized = normalize_question(phrasing)
        if not normalized:
            raise ValueError(
                f"{phrasing!r} normalises to nothing, so it can never be matched. "
                "Record the question as it was actually asked."
            )
        self._request(
            "POST",
            "questions",
            params=[("on_conflict", "page_id,normalized")],
            body=[{"page_id": page_id, "text": phrasing, "normalized": normalized}],
            prefer="resolution=merge-duplicates,return=minimal",
        )
        return normalized

    # -- ask ----------------------------------------------------------------

    def ask(
        self,
        question: str,
        *,
        spaces: Sequence[str] | None = None,
        include_stale: bool = False,
        limit: int = 5,
    ) -> AskResult:
        """The cheap half of the ask loop: look it up, and log that it was asked.

        Order of attempts:

        1. Exact phrasing. If anyone has ever asked this question in these
           words, ``questions.normalized`` matches and the page comes straight
           back — one query, zero tokens. This is meant to be the common path.
        2. Full-text search over titles, descriptions and bodies.
        3. Miss. The ask is recorded with a null ``page_id``, which *is* the
           miss list — the standing record of what the library still needs to
           learn.

        This client does not research. On a miss, go and find out, then
        :meth:`write` the answer so the next caller gets it for free. On a
        stale hit, check the page's sources first: if none of them moved,
        :meth:`reverify` and serve. Re-verification should be cheap far more
        often than it is expensive.

        Every call appends a row to ``asks`` whether it hit or missed, and a
        hit bumps ``usage_count`` and re-records the phrasing. Those
        side-effects are best-effort — a failure to log never fails an ask.

        Note that ``ask()`` also exists as a database function, in
        ``003_search.sql``. That one is a single round trip and normalises
        server-side, so nothing can drift; this one returns the whole page with
        its sources and the runners-up, which is what an agent usually wants.
        Use whichever fits, but do not maintain a third.

        :returns: An :class:`AskResult`. Check ``.hit`` and ``.freshness``.
        """
        normalized = normalize_question(question)
        page: Page | None = None
        matched_on: str | None = None
        candidates: list[Hit] = []

        if normalized:
            page = self._page_by_phrasing(normalized, include_stale=include_stale)
            if page is not None:
                matched_on = "phrasing"

        if page is None:
            candidates = self.search(
                question, spaces=spaces, include_stale=include_stale, limit=limit
            )
            if candidates:
                best = candidates[0]
                page = self.get(best.space, best.slug)
                matched_on = "search"

        # Logs the ask and, on a hit, increments usage_count in the same call.
        self._record_ask(question, normalized, page.id if page else None)

        if page is None:
            return AskResult(
                question=question,
                normalized=normalized,
                source="miss",
                candidates=candidates,
            )

        if normalized:
            try:
                self.record_phrasing(page.id, question)
            except AlexError:
                pass  # Learning the phrasing is a bonus, not the point.

        return AskResult(
            question=question,
            normalized=normalized,
            source="cache",
            page=page,
            freshness=page.freshness,
            matched_on=matched_on,
            candidates=candidates,
        )

    def _page_by_phrasing(self, normalized: str, *, include_stale: bool) -> Page | None:
        params = [
            (
                "select",
                "page_id,pages!inner("
                f"{_PAGE_COLUMNS},sources(resource,title,last_modified),questions(text))",
            ),
            ("normalized", f"eq.{normalized}"),
            ("limit", "5"),
        ]
        rows = self._request("GET", "questions", params=params) or []
        for row in rows:
            nested = row.get("pages")
            if isinstance(nested, list):
                nested = nested[0] if nested else None
            if not nested:
                continue
            page = Page.from_row(nested)
            if page.status == "deprecated":
                continue
            if page.is_stale and not include_stale:
                # Expired content is removed before the model sees it, not
                # merely ranked lower. Fall through to search.
                continue
            return page
        return None

    def _record_ask(self, question: str, normalized: str, page_id: str | None) -> None:
        """Log the ask and, on a hit, bump the page's ``usage_count``.

        Both go through ``internal_record_ask`` in ``003_search.sql``, and both
        have to: reading a page carries no right to write to it, so a direct
        ``PATCH pages`` from a reader matches zero rows under row level
        security and every counter stays at zero forever. The function is
        SECURITY DEFINER for exactly that reason, and it checks the caller can
        read the page before crediting it.

        ``asked_by`` is not sent. The database fills it in from the caller's
        token, because the asks policies compare that column against the
        caller's space — a client-supplied name would write rows its own author
        could never read back, and a miss list that looks empty to the person
        who filled it.

        Best-effort throughout. A failure to log never fails an ask.
        """
        try:
            self._request(
                "POST",
                f"rpc/{_RECORD_ASK_FUNCTION}",
                body={
                    "p_page_id": page_id,
                    "p_question": question,
                    "p_normalized": normalized,
                },
                prefer="return=minimal",
            )
            return
        except NotFound:
            pass  # 003_search.sql not applied; fall through.
        except AlexError:
            return

        try:
            self._request(
                "POST",
                "asks",
                body=[
                    {
                        "question": question,
                        "normalized": normalized,
                        # The space, not self.actor: this column is what the
                        # asks policies filter on.
                        "asked_by": self.space,
                        "page_id": page_id,
                    }
                ],
                prefer="return=minimal",
            )
        except AlexError:
            pass

    # -- freshness ----------------------------------------------------------

    def reverify(self, space: str, slug: str, *, shelf_life: str | None = None) -> Page:
        """Re-stamp a page whose sources have not changed.

        This is the cheap branch of the freshness loop and should be the one
        taken most often. Only call it after actually comparing the page's
        sources against what they say now. Re-stamping a page you did not
        check is worse than letting it go stale, because it launders an old
        answer as a fresh one.

        ``stale_after`` moves too, and it has to. Freshness is measured from
        ``stale_after`` whenever a page has one, so re-stamping only
        ``verified_at`` would leave the page just as expired as before —
        re-verification that changes nothing. The new date keeps the *same
        window the page already had*: a page verified in January with an expiry
        in July had a six month shelf life, and re-verifying today gives it six
        months from today, not the thirty days its type would default to. That
        is the point of setting an explicit date in the first place.

        Neither stamp counts as a content change, so this does not create a
        version, does not touch ``updated_at``, and does not demote a stable
        page — including when an agent does it. See
        ``alex_page_content_changed`` in ``002_rls.sql``.

        :param shelf_life: Recompute ``stale_after`` from today using this key
            instead of keeping the page's own window.
        """
        page = self.get(space, slug)
        now = _now_iso()
        payload: dict[str, Any] = {
            "verified_by": self.actor,
            "verified_at": now,
        }

        if shelf_life is not None:
            payload["stale_after"] = self._resolve_stale_after(
                page.type, shelf_life, None
            )
        elif page.stale_after:
            payload["stale_after"] = self._same_window_from_today(page)

        self._request(
            "PATCH",
            "pages",
            params=[("id", f"eq.{page.id}")],
            body=payload,
            prefer="return=minimal",
        )
        return self.get(space, slug)

    @staticmethod
    def _same_window_from_today(page: Page) -> str:
        """Today plus however long this page's expiry window originally was.

        Measured from whatever the old expiry was measured from: the previous
        verification, else when it was generated, else when it was created. If
        none of those parse, fall back to the shelf life for the page type.
        """
        anchor = page.verified_at or page.generated_at or page.created_at
        days: int | None = None
        if anchor and page.stale_after:
            try:
                days = (_as_date(page.stale_after) - _as_date(anchor)).days
            except ValueError:
                days = None
        if days is None or days <= 0:
            days = _SHELF_LIFE_DAYS_BY_TYPE.get(page.type, 30)
        if days is None:
            days = 365
        return (date.today() + timedelta(days=days)).isoformat()

    def deprecate(self, space: str, slug: str, reason: str) -> Page:
        """Mark a page as no longer true. Nothing is ever hard-deleted.

        A dead source is information. Say what happened in ``reason``; it is
        stored in ``extra.deprecated_reason`` alongside who did it and when.

        People only, in practice. Changing ``status`` and ``extra`` counts as a
        content change, so for a caller in an ``agents/`` space the trigger in
        ``002_rls.sql`` rewrites the status to ``draft`` — the page ends up
        edited and un-deprecated. An agent that thinks a page is wrong should
        say so in its own space and leave the deprecation to a person.
        """
        page = self.get(space, slug)
        extra = dict(page.extra)
        extra["deprecated_reason"] = reason
        extra["deprecated_by"] = self.actor
        extra["deprecated_at"] = _now_iso()
        self._request(
            "PATCH",
            "pages",
            params=[("id", f"eq.{page.id}")],
            body={"status": "deprecated", "extra": extra, "updated_at": _now_iso()},
            prefer="return=minimal",
        )
        return self.get(space, slug)

    # -- holding areas ------------------------------------------------------

    def list_pending(self, *, limit: int = 50) -> list[PendingFile]:
        """List the files sitting in the ``pending`` bucket.

        ``pending`` holds failed extractions and anything parked on purpose —
        "don't delete yet, we might need to fix it". Nothing in it is ever
        auto-deleted, so this list only shrinks when a person deals with an
        item.

        For pages waiting on a human to promote them, see :meth:`list_drafts`.
        The two are different queues and get confused constantly: this one is
        files, that one is knowledge.

        Operator only. ``uploads`` has row level security on and no policy at
        all, and no privileges for ``anon`` or ``authenticated``: a file in
        ``scan`` or ``pending`` has not been read yet, so it has no space and
        no owner to check against. With an anon key this raises
        :class:`Forbidden`; with the service key it works.
        """
        rows = self._request(
            "GET",
            "uploads",
            params=[
                ("select", "id,hash,filename,bucket,status,page_id,error,bytes,"
                           "content_type,created_at,updated_at"),
                ("bucket", "eq.pending"),
                ("order", "created_at.desc"),
                ("limit", str(max(1, limit))),
            ],
        ) or []
        return [
            PendingFile(
                id=row["id"],
                filename=row["filename"],
                bucket=row["bucket"],
                status=row["status"],
                hash=row["hash"],
                error=row.get("error"),
                bytes=row.get("bytes"),
                content_type=row.get("content_type"),
                page_id=row.get("page_id"),
                created_at=row.get("created_at"),
                updated_at=row.get("updated_at"),
            )
            for row in rows
        ]

    def list_drafts(self, space: str | None = None, *, limit: int = 50) -> list[Hit]:
        """List pages waiting for a person to promote them.

        Every AI write lands here. This is the review queue that makes that
        rule safe: drafts are visible, countable, and someone can work through
        them.
        """
        params: list[tuple[str, str]] = [
            ("select", _PAGE_COLUMNS),
            ("status", "eq.draft"),
            ("order", "updated_at.desc"),
            ("limit", str(max(1, limit))),
        ]
        if space:
            params.append(("space", f"eq.{space}"))
        rows = self._request("GET", "pages", params=params) or []
        return [self._row_to_hit(row, ()) for row in rows]

    # -- what we already have -----------------------------------------------
    #
    # The dedupe guards from 005_inventory.sql. Two unique constraints do all
    # the real work — holdings.sha256 and fetches.url_normalized — and every
    # method below is one index lookup against one of them.
    #
    # These are not an AI feature. A person with a file in front of them and a
    # person at a psql prompt must be able to ask the same three questions as
    # easily as an agent can, and get the same answers. That is why the results
    # print as sentences and why there is a command line at the bottom of this
    # file.

    def _inventory_rpc(self, function: str, payload: dict[str, Any]) -> Any:
        """Call one of the guard functions, and say what to do if it is missing.

        A 404 here does not mean "no", it means "nobody can tell you". Those two
        must never be confused: answering "no, we have not got it" because the
        migration is missing is how the same film gets downloaded twice.
        """
        try:
            return self._request("POST", f"rpc/{function}", body=payload)
        except NotFound as exc:
            raise NotFound(
                f"This database has no `{function}` function, so it cannot tell "
                "you whether anything has already been downloaded. Apply "
                f"{_INVENTORY_MIGRATION}. Until then, treat the question as "
                "unanswered rather than as a no — a missing guard is not "
                "permission to pull the file again."
            ) from exc

    def have_we_got(self, sha256: str) -> Holding:
        """Do we already have this exact file, and where is it?

        The identity of a holding is its bytes and nothing else: not its
        filename, not where it sits, not which app pulled it. The same film
        ripped twice under two names is one holding; the same PDF mailed to two
        people is one holding. So this takes a digest, not a name.

        Forgiving about how the digest arrives. Paste ``sha256sum`` output
        straight in, filename and all, or ``sha256:abc…`` out of a manifest.

        When you have the file itself, use :meth:`have_we_got_file` instead and
        let the client hash it.

        :param sha256: Anything with a sha256 somewhere in it.
        :returns: A :class:`Holding`. Falsey when we do not have it.
        :raises NotADigest: There is no sha256 in what you passed. Not treated
            as "no" — a question that could not be asked has no answer.
        :raises NotFound: ``005_inventory.sql`` has not been applied.
        """
        digest = _find_sha256(sha256)
        if digest is None:
            raise NotADigest(
                f"{sha256!r} has no sha256 in it, so there is nothing to look up. "
                "Sixty-four hex characters — get one with `sha256sum <file>`, or "
                "call have_we_got_file() with the path and let the client hash it. "
                "Do not read this as 'we have not got it'."
            )
        rows = self._inventory_rpc("have_we_got", {"p_sha256": digest}) or []
        return Holding.from_rows(digest, rows)

    def have_we_got_file(self, path: str | os.PathLike[str]) -> Holding:
        """Hash a local file and ask whether we already have those bytes.

        **This is the call a person makes before downloading something again.**
        Point it at the file you are about to fetch a second copy of, or at one
        you just found in a downloads folder and are not sure about::

            got = alex.have_we_got_file("/srv/downloads/thing.iso")
            print(got)
            # Yes — thing.iso (4.0 GB), at plabs-pi:/srv/media/thing.iso

        A miss still comes back with the digest filled in, so the natural next
        step is to pass ``got.sha256`` to :meth:`record_fetch` or
        :meth:`record_holding` once you have the thing.

        Hashing is done here, in one-megabyte blocks; the file is never sent
        anywhere. On a Pi, hashing a large file is disk-bound and takes real
        seconds — which is still nothing next to downloading it twice.

        :param path: The local file to hash.
        :returns: A :class:`Holding`. Falsey when we do not have it.
        :raises OSError: No such file, or no permission to read it.
        """
        digest = sha256_file(path)
        try:
            size = os.stat(path).st_size
        except OSError:
            size = None  # We hashed it, so it was readable a moment ago. Not fatal.
        rows = self._inventory_rpc("have_we_got", {"p_sha256": digest}) or []
        return Holding.from_rows(digest, rows, size_bytes=size)

    def have_we_fetched(self, url: str) -> FetchRecord:
        """Have we already pulled this URL, when, and what did it produce?

        Read-only, and always answers — there is no "no rows" case to handle.
        ``known`` false means the URL has never been seen at all.

        This reports. It does not decide: a URL that failed twice yesterday is
        *known* and *not fetched*, and whether to try it again is
        :meth:`should_fetch`'s call, not yours.

        :param url: The URL, in whatever spelling you have. Normalised first, so
            it does not matter which spelling.
        :returns: A :class:`FetchRecord`. Falsey until it has been fetched.
        """
        rows = self._inventory_rpc("have_we_fetched", {"p_url": url}) or []
        if not rows:
            # The database function always returns exactly one row, so this only
            # happens if something in front of it swallowed it. Answer honestly
            # rather than inventing a "no".
            return FetchRecord(
                fetched=False, known=False, url_normalized=normalize_url(url)
            )
        return FetchRecord.from_row(rows[0])

    def should_fetch(
        self, url: str, *, max_age: str | timedelta | None = None
    ) -> FetchDecision:
        """**The call to make before downloading or crawling anything.**

        True only when we have never successfully fetched it, or a previous
        fetch failed and is worth another try, or somebody's claim on it went
        stale. Everything else is already ours::

            go, why = alex.should_fetch("https://example.com/thing.iso")
            if not go:
                print(why)          # "already fetched on 2026-07-28"
                return
            download(...)
            alex.record_fetch("https://example.com/thing.iso", "fetched", sha256=...)

        The reason is written for a person, and it is the useful half — "failed
        3 times, next try after 2026-07-28 19:00" tells you what is happening in
        a way a bare False does not.

        Read-only, so it does not reserve anything. Two downloaders asking in
        the same second are both told yes and both pull. The Pi runs Sonarr,
        Radarr, qBittorrent and jdownloader at once, so anything automated
        should use :meth:`claim_fetch` instead, which asks the same question and
        takes the row in one step.

        :param url: What you are about to pull.
        :param max_age: Re-fetch anyway if what we have is older than this — a
            ``timedelta`` or a Postgres interval string such as ``'30 days'``.
            Default ``None``, meaning never re-pull something we already have.
            This is for a deliberate re-verify sweep, not for ordinary work.
        :returns: A :class:`FetchDecision`, which unpacks as
            ``(fetch_it, reason)``.
        """
        rows = self._inventory_rpc(
            "should_fetch", {"p_url": url, "p_max_age": _as_interval(max_age)}
        ) or []
        if not rows:
            return FetchDecision(
                fetch_it=False,
                reason="the database did not answer; do not pull anything on a "
                       "non-answer",
                url_normalized=normalize_url(url),
            )
        row = rows[0]
        return FetchDecision(
            fetch_it=bool(row.get("fetch_it")),
            reason=row.get("reason") or "",
            url_normalized=row.get("url_normalized"),
        )

    def claim_fetch(
        self, url: str, *, max_age: str | timedelta | None = None
    ) -> bool:
        """:meth:`should_fetch`, and take the URL, in one atomic step.

        "Nothing gets downloaded twice" does not survive check-then-act. Two
        workers call ``should_fetch`` in the same second, both are told yes, and
        the file comes down twice. This does both halves under one row lock.

        True means the URL is now yours and marked pending. False means somebody
        else has it, or it is already done.

        Keep the transaction short and do not hold the claim across the
        download: claim, then download, then :meth:`record_fetch`. A claim that
        is never closed out releases itself after six hours.

        :returns: True if it is yours to fetch.
        """
        return bool(
            _scalar(
                self._inventory_rpc(
                    "claim_fetch", {"p_url": url, "p_max_age": _as_interval(max_age)}
                )
            )
        )

    def record_fetch(
        self,
        url: str,
        status: str = "fetched",
        *,
        sha256: str | None = None,
        holding_id: str | None = None,
        host: str | None = None,
        path: str | None = None,
        size_bytes: int | None = None,
        media_type: str | None = None,
        kind: str | None = None,
        title: str | None = None,
        page_id: str | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
        error: str | None = None,
    ) -> str | None:
        """Write back what a fetch did. **Call this even when it failed.**

        A failed fetch that nobody records is retried forever, by every crawl,
        for as long as the URL exists. A row for a dead link is worth exactly as
        much as a row for a good one.

        Pass a ``sha256`` and the holding is registered in the same call, so the
        next caller asking either question — "have we pulled this URL" or "have
        we got this file" — gets the right answer. Give ``host`` and ``path``
        too and it also records where the thing landed.

        Only ``fetched`` and ``failed`` count as attempts, so closing out a
        claim does not burn the retry budget.

        :param url: The URL you pulled. Any spelling; it is normalised.
        :param status: One of :data:`FETCH_STATUSES`. ``fetched`` = we have it.
            ``failed`` = it broke and may be worth retrying. ``skipped`` = we
            have decided not to pull this, ever. ``pending`` = claimed and in
            flight.
        :param sha256: Digest of what came down. This is what links the fetch to
            the file.
        :param holding_id: An existing holding's uuid, if you have one instead
            of a digest. Resolved back to its digest with one extra read: the
            database keys holdings by their bytes, so the digest is the only way
            in, and there is deliberately only one write path.
        :param host: Machine the file landed on, as a person names it —
            ``plabs-pi``, ``zeus``, ``jetson``. Not an IP; addresses move.
        :param path: Absolute path on that host.
        :param size_bytes: Size of what came down.
        :param media_type: Mime type, if the server gave one.
        :param kind: One of :data:`HOLDING_KINDS`. Leave it out rather than
            guessing — ``other`` is the "nobody said" value and a later caller
            that does know will fill it in.
        :param title: What a person would call it. Usually the filename.
        :param page_id: The page this produced, if a crawl went straight to one.
        :param etag: The ``ETag`` header verbatim.
        :param last_modified: The ``Last-Modified`` header verbatim, as text. It
            goes straight back out as ``If-Modified-Since``; do not reformat it.
        :param error: What went wrong. Only kept for a non-``fetched`` status.
        :returns: The ``fetches`` row id.
        :raises NotAURL: The URL does not normalise, so it has no key.
        :raises ValueError: Unknown status or kind.
        """
        if status not in FETCH_STATUSES:
            raise ValueError(
                f"{status!r} is not a fetch status. Use one of: "
                f"{', '.join(FETCH_STATUSES)}."
            )
        if kind is not None and kind not in HOLDING_KINDS:
            raise ValueError(
                f"{kind!r} is not a holding kind. Use one of: "
                f"{', '.join(HOLDING_KINDS)}."
            )
        normalized = normalize_url(url)
        if normalized is None:
            raise NotAURL(
                f"{url!r} does not normalise to a URL, so there is no key to record "
                "it under and it cannot be deduplicated. Check it with "
                "normalize_url(). A bare short name such as 'plabs-pi/thing.iso' is "
                "refused on purpose — write 'http://plabs-pi/thing.iso' if that is "
                "what you mean."
            )
        if sha256 is None and holding_id is not None:
            sha256 = self._digest_of(holding_id)

        return _scalar(
            self._inventory_rpc(
                "record_fetch",
                {
                    "p_url": url,
                    "p_status": status,
                    "p_sha256": sha256,
                    "p_host": host,
                    "p_path": path,
                    "p_size_bytes": size_bytes,
                    "p_media_type": media_type,
                    "p_kind": kind,
                    "p_title": title,
                    "p_page_id": page_id,
                    "p_etag": etag,
                    "p_last_modified": last_modified,
                    "p_error": error,
                },
            )
        )

    def _digest_of(self, holding_id: str) -> str:
        """Look a holding's uuid back up to its digest.

        ``record_fetch`` in the database takes a sha256 and not a holding id, on
        purpose: the bytes are a holding's only identity, and one write path
        means one place where that is checked. So a caller holding an id pays
        one extra read rather than getting a second door.
        """
        rows = self._request(
            "GET",
            "holdings",
            params=[("select", "sha256"), ("id", f"eq.{holding_id}"), ("limit", "1")],
        ) or []
        if not rows:
            raise NotFound(
                f"No holding with id {holding_id}. Pass the file's sha256 instead — "
                "that is what a holding is keyed on, and it is the only identity it "
                "has."
            )
        return rows[0]["sha256"]

    def record_holding(
        self,
        sha256: str,
        *,
        host: str | None = None,
        path: str | None = None,
        size_bytes: int | None = None,
        media_type: str | None = None,
        kind: str | None = None,
        title: str | None = None,
        page_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str | None:
        """We have this file, and optionally it is at this host and path.

        This is how the library comes to know what is already on the machines.
        A scanner walking a disk calls this for everything it finds, and
        :meth:`record_missing` for everything it expected and did not.

        Idempotent by construction: calling it again with the same digest moves
        ``last_seen_at`` and nothing else of consequence, so running it nightly
        is fine. Nothing already known is overwritten with a null.

        The same file at two paths is one holding with two locations. The same
        path holding a different file replaces that location's link, because
        that is what "the file at /data/x.iso changed" means.

        :param sha256: Anything with a sha256 in it. Get one with
            :func:`sha256_file`.
        :param extra: Anything a scanner knows that has no column — duration,
            page count, resolution, which app pulled it, a torrent infohash.
            Kept, never rejected.
        :returns: The holding's id.
        :raises NotADigest: No sha256 in what you passed.
        :raises ValueError: Unknown kind.
        """
        digest = _find_sha256(sha256)
        if digest is None:
            raise NotADigest(
                f"{sha256!r} has no sha256 in it. A holding is keyed on the digest of "
                "its contents and has no other identity, so there is nothing to "
                "record. Get one with `sha256sum <file>` or sha256_file(path)."
            )
        if kind is not None and kind not in HOLDING_KINDS:
            raise ValueError(
                f"{kind!r} is not a holding kind. Use one of: "
                f"{', '.join(HOLDING_KINDS)}."
            )
        return _scalar(
            self._inventory_rpc(
                "record_holding",
                {
                    "p_sha256": digest,
                    "p_host": host,
                    "p_path": path,
                    "p_size_bytes": size_bytes,
                    "p_media_type": media_type,
                    "p_kind": kind,
                    "p_title": title,
                    "p_page_id": page_id,
                    "p_extra": extra,
                },
            )
        )

    def record_missing(self, host: str, path: str) -> bool:
        """We looked at this host and path and the file was not there.

        The row is kept, not deleted. "We used to have this and it is gone" is
        information, and throwing it away is an invitation to download the thing
        again on the next pass.

        :returns: False when we had no such location recorded in the first place.
        """
        return bool(
            _scalar(
                self._inventory_rpc(
                    "record_missing", {"p_host": host, "p_path": path}
                )
            )
        )

    def inventory(
        self,
        kind: str | None = None,
        host: str | None = None,
        *,
        present: bool | None = None,
        limit: int = 50,
    ) -> list[InventoryItem]:
        """Browse what we have. The answer to "what have we got".

        Largest first, because the question an operator actually asks is what is
        eating the disk. One row per place a thing lives, so a file on two disks
        appears twice; a holding with no known location appears once with nulls
        for where.

        Filtered to nothing by default — this is operational knowledge, readable
        by anyone who can reach the database, which is the only way the download
        clients can consult it. The page a thing was read into is still behind
        the usual permissions and comes back null rather than named when you may
        not read it.

        :param kind: One of :data:`HOLDING_KINDS`.
        :param host: A machine, as a person names it: ``plabs-pi``, ``zeus``.
        :param present: ``False`` for the gone list — things we looked for and
            did not find. ``None`` for everything.
        :param limit: Maximum rows. The view is an unfiltered three-way join, so
            do not ask for everything once this gets into the millions; filter
            by host or kind instead.
        :returns: :class:`InventoryItem` rows, largest first.
        """
        if kind is not None and kind not in HOLDING_KINDS:
            raise ValueError(
                f"{kind!r} is not a holding kind. Use one of: "
                f"{', '.join(HOLDING_KINDS)}."
            )
        params: list[tuple[str, str]] = [
            ("select", _INVENTORY_COLUMNS),
            ("order", "size_bytes.desc.nullslast"),
            ("limit", str(max(1, limit))),
        ]
        if kind:
            params.append(("kind", f"eq.{kind}"))
        if host:
            params.append(("host", f"eq.{host}"))
        if present is not None:
            params.append(("present", "is.true" if present else "is.false"))

        try:
            rows = self._request("GET", "inventory", params=params) or []
        except NotFound as exc:
            raise NotFound(
                "This database has no `inventory` view, so it does not yet know "
                f"what we have. Apply {_INVENTORY_MIGRATION}."
            ) from exc
        return [InventoryItem.from_row(row) for row in rows]

    # -- promotion ----------------------------------------------------------

    def promote(
        self,
        space: str,
        slug: str,
        *,
        to_space: str | None = None,
        to_slug: str | None = None,
    ) -> Page:
        """Publish a draft as ``stable``. People only.

        Two shapes, both called promotion because both are the same act — a
        person taking responsibility for something being true:

        * ``promote(space, slug)`` flips the page to ``stable`` where it is and
          stamps ``verified_by`` / ``verified_at``.
        * ``promote(space, slug, to_space="commons")`` copies it into the
          commons as ``stable`` and marks the original ``deprecated`` with a
          ``supersedes`` pointer, so the trail stays intact.

        Two database rules make this a person's job and not a client's:

        * a caller in an ``agents/`` space has its status rewritten to
          ``draft``, so an agent's promotion is a no-op that leaves the page
          exactly as it was;
        * anyone else needs the ``promote`` verb on the target space, or
          ownership of it, and gets an error rather than a silent downgrade.

        Both live in ``002_rls.sql``. Neither is checked here — the client does
        not decide permissions.

        :raises Forbidden: No ``promote`` grant on the space.
        :raises Conflict: The page moved while you were promoting it.
        """
        page = self.get(space, slug)

        if to_space is None or (to_space == space and (to_slug or slug) == slug):
            rows = self._request(
                "PATCH",
                "pages",
                params=[("id", f"eq.{page.id}"), ("version", f"eq.{page.version}")],
                body={
                    "status": "stable",
                    "verified_by": self.actor,
                    "verified_at": _now_iso(),
                    "updated_at": _now_iso(),
                    "version": page.version + 1,
                },
                prefer="return=representation",
            ) or []
            if not rows:
                raise Conflict(
                    f"{space}/{slug} changed while you were promoting it — it is no "
                    f"longer at version {page.version}. Re-read it, check you still "
                    "want to stand behind what it now says, and promote again.",
                    space=space,
                    slug=slug,
                    base_version=page.version,
                )
            return self.get(space, slug)

        target_slug = to_slug or slug
        copy_extra = dict(page.extra)
        copy_extra["supersedes"] = page.path

        copy = self.write(
            to_space,
            target_slug,
            page.type,
            page.title,
            page.body,
            sources=page.sources,
            questions=page.questions,
            description=page.description,
            tags=page.tags,
            stale_after=page.stale_after,
            extra=copy_extra,
        )
        self._request(
            "PATCH",
            "pages",
            params=[("id", f"eq.{copy.id}")],
            body={
                "status": "stable",
                "verified_by": self.actor,
                "verified_at": _now_iso(),
                "updated_at": _now_iso(),
            },
            prefer="return=minimal",
        )
        self.deprecate(space, slug, f"Promoted to {to_space}/{target_slug}.")
        return self.get(to_space, target_slug)

    # -- misc ---------------------------------------------------------------

    def spaces(self) -> list[dict[str, Any]]:
        """The spaces this caller can see, with owner and kind."""
        return self._request(
            "GET",
            "spaces",
            params=[("select", "id,kind,owner,title"), ("order", "id.asc")],
        ) or []

    def misses(self, *, limit: int = 25) -> list[dict[str, Any]]:
        """What keeps getting asked that Alex cannot answer.

        Rows in ``asks`` with a null ``page_id``, most recently asked first.
        This is the reading list: the questions worth researching next, in the
        order use says they matter.
        """
        return self._request(
            "GET",
            "asks",
            params=[
                ("select", "question,normalized,asked_by,asked_at"),
                ("page_id", "is.null"),
                ("order", "asked_at.desc"),
                ("limit", str(max(1, limit))),
            ],
        ) or []


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def _demo(argv: Sequence[str]) -> int:
    """Run one search and print what came back.

    Usage::

        ALEX_URL=http://192.168.88.9:8000 \\
        ALEX_KEY=... ALEX_SPACE=agents/hermes \\
        python alex_client.py "flash jetpack"
    """
    query = " ".join(argv[1:]) or "flash jetpack"

    try:
        alex = AlexClient.from_env()
    except AlexConfigError as exc:
        print(f"Not configured: {exc}", file=sys.stderr)
        print(
            "\nSet these and try again:\n"
            "  ALEX_URL    http://192.168.88.9:8000\n"
            "  ALEX_KEY    the Supabase API key for this caller\n"
            "  ALEX_SPACE  commons | people/<user> | agents/<agent>",
            file=sys.stderr,
        )
        return 2

    print(f"alex   {alex.base_url}  as {alex.actor}")
    print(f"query  {query!r}")
    print(f"norm   {normalize_question(query)!r}")
    print()

    try:
        hits = alex.search(query, limit=10)
    except AlexError as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if not hits:
        print("No results. That is not proof the topic is absent — it is proof")
        print("nothing came back for you. Check the miss list, then research it.")
        return 0

    width = max(len(hit.path) for hit in hits)
    for hit in hits:
        print(f"{hit.path:<{width}}  {hit.type:<9} {hit.status:<10} {hit.freshness:<6} "
              f"used {hit.usage_count}")
        print(f"{'':<{width}}  {hit.title}")
        if hit.snippet:
            print(f"{'':<{width}}  {hit.snippet}")
        print()

    print(f"{len(hits)} result(s).")
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
#
# "We aren't AI." The dedupe guards are no use if checking them needs an agent,
# so here they are as four flags and an exit code you can put in an `if`.

_USAGE = """\
alex_client.py — ask the library what we already have

  python alex_client.py <words>                 search the library
  python alex_client.py --have <file|sha256>    have we got this file already?
  python alex_client.py --fetched <url>         have we already pulled this URL?
  python alex_client.py --should-fetch <url>    should I pull it? and why not
  python alex_client.py --inventory [host]      what have we got, largest first
  python alex_client.py --norm <url> ...        show the normalised form

Exit codes for the three questions: 0 means yes, 1 means no, 2 means the
question could not be answered. So this is safe in a shell:

  if python alex_client.py --have /srv/downloads/thing.iso; then
      echo "already here, not downloading it again"
  fi

--norm needs no database. It is the drift check: every answer must match
`select normalize_url('...')` on the Pi, or the same URL gets fetched twice.

Environment: ALEX_URL, ALEX_KEY, ALEX_SPACE. See the top of this file.
"""


def _main(argv: Sequence[str]) -> int:
    args = list(argv[1:])

    if args and args[0] in ("-h", "--help"):
        print(_USAGE)
        return 0

    # No database, no key, no network. Just the rule.
    if args and args[0] == "--norm":
        if len(args) < 2:
            print("--norm needs at least one URL.", file=sys.stderr)
            return 2
        for raw in args[1:]:
            print(f"{raw!r}\n  -> {normalize_url(raw)!r}")
        return 0

    # A bare query is still a search, exactly as before.
    if not args or not args[0].startswith("--"):
        return _demo(argv)

    command, rest = args[0], args[1:]
    if command not in ("--have", "--fetched", "--should-fetch", "--inventory"):
        print(f"Unknown option {command!r}.\n\n{_USAGE}", file=sys.stderr)
        return 2
    if not rest and command != "--inventory":
        print(f"{command} needs an argument.\n\n{_USAGE}", file=sys.stderr)
        return 2

    try:
        alex = AlexClient.from_env()
    except AlexConfigError as exc:
        print(f"Not configured: {exc}", file=sys.stderr)
        return 2

    try:
        if command == "--have":
            target = rest[0]
            # A path if it is one, a digest otherwise. Hashing the file is the
            # honest answer to "do we already have this", so prefer it.
            got = (
                alex.have_we_got_file(target)
                if os.path.isfile(target)
                else alex.have_we_got(target)
            )
            print(got)
            if got and got.page:
                print(f"  read into {got.page}")
            print(f"  sha256 {got.sha256}")
            return 0 if got else 1

        if command == "--fetched":
            record = alex.have_we_fetched(rest[0])
            print(record)
            if record.url_normalized:
                print(f"  as {record.url_normalized}")
            if record.sha256:
                print(f"  produced {record.sha256}")
            return 0 if record else 1

        if command == "--should-fetch":
            decision = alex.should_fetch(rest[0])
            print(decision)
            if decision.url_normalized:
                print(f"  as {decision.url_normalized}")
            return 0 if decision else 1

        items = alex.inventory(host=rest[0] if rest else None)
        for item in items:
            print(item)
        print(f"\n{len(items)} row(s).")
        return 0
    except AlexError as exc:
        # 2, never 1. "We have not got it" and "nobody could tell me" are
        # different answers, and a shell script must not read one as the other.
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Could not read that file: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
