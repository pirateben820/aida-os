#!/usr/bin/env python3
"""Alex -- push the staged page bundles in this directory into the library.

A bundle is one JSON file holding pages that were written while the Pi was
unreachable: research that had already been done, saved in the exact shape
``AlexClient.write()`` takes rather than thrown away. This script is how they
get in. See README.md in this directory for where they came from.

It is a loader, not a researcher. It never calls a model and never fetches a
URL. Everything it sends was written by hand into the bundles, and every rule
in ``docs/alex/manual-agent.md`` that a loader can honour mechanically, it
honours mechanically:

* **Rule 1 -- search before you write.** Every page is looked up before it is
  created: first by ``(space, slug)``, then by a search on its title and on the
  wordings in its ``questions``. If a page already answers the question, no
  duplicate is created; the new phrasings are added to the page that already
  answers it, which is the whole point of ``questions``.
* **Rule 2 -- cite everything.** An ``Answer`` with no sources is refused here,
  before the request is sent, naming the page and the reason. The database would
  refuse it anyway at commit; failing locally means failing with an explanation
  instead of a 400.
* **Rule 3 -- stay in your space.** The space comes from the bundle and is never
  rewritten. If it is not the caller's own space the run says so up front, and
  the database decides.
* **Rule 4 -- your writes are drafts.** Nothing here sets ``status``. Everything
  lands as ``draft`` and waits for a person. There is no promote path in this
  file on purpose.
* **Rule 5 -- record the phrasing.** Every ``questions`` entry in a bundle is
  passed through, and phrasings are the one thing this script will add to a page
  it did not write.

Design constraints, all deliberate:

* **Standard library only, Python 3.10+.** This gets copied onto the Pi next to
  ``alex_client.py``, which is also stdlib-only. No wheel, no virtualenv.
* **Dry run is the default.** Writing needs ``--commit``, spelled out. A dry run
  prints the exact plan -- created, updated, skipped, refused, with reasons.
* **Idempotent.** Re-running changes nothing. Pages are matched on
  ``(space, slug)``, compared field by field, and written through the
  version-checked update path. On a conflict the page is re-read and reported;
  it is never clobbered.
* **Everything is validated before anything is sent.** A bundle that would be
  rejected by the database is rejected here, by name, with the reason.
* **References first, then Answers.** An ``alex://`` citation must point at a
  page that exists by the time it is written. An Answer citing a page that is
  neither in the bundles nor in the library is skipped rather than written with
  a dangling citation.

Quick use::

    # look, change nothing (this is also what you get with no arguments)
    python3 library/ingest/load_pages.py --dry-run

    # do it
    python3 library/ingest/load_pages.py --commit

Connection settings are the ones ``alex_client`` reads: ``ALEX_URL``,
``ALEX_KEY``, ``ALEX_SPACE``, and optionally ``ALEX_ACTOR``, ``ALEX_TIMEOUT``
and ``ALEX_REST_PATH``. If the library cannot be reached, a dry run still
validates the bundles offline and says what it could not check; a ``--commit``
stops before writing anything.

Exit codes::

    0   nothing refused, nothing conflicted
    1   at least one page was refused, or lost a version check
    2   configuration missing, library unreachable on --commit, or the run
        could not finish
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Iterable, Sequence

# ---------------------------------------------------------------------------
# The client lives one directory over. It is not installed as a package, and it
# is not going to be -- both files are copied onto the Pi side by side.
# ---------------------------------------------------------------------------

_HERE = Path(__file__).resolve().parent
_CLIENT_DIR = _HERE.parent / "client"

if str(_CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(_CLIENT_DIR))

try:
    from alex_client import (  # noqa: E402 -- path has to be set first
        PAGE_TYPES,
        SHELF_LIFE_DAYS,
        AlexClient,
        AlexConfigError,
        AlexError,
        AlexUnavailable,
        Conflict,
        Forbidden,
        Hit,
        InvalidPage,
        NotAuthenticated,
        NotFound,
        Page,
        normalize_question,
    )
except ImportError as _exc:  # pragma: no cover -- a broken checkout, not a bug
    sys.stderr.write(
        f"Cannot import alex_client from {_CLIENT_DIR}: {_exc}\n"
        "This script needs library/client/alex_client.py next to it in the "
        "same checkout. Copy both, or run it from the repository.\n"
    )
    raise SystemExit(2) from None


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Where the bundles live by default: the directory this script is in.
DEFAULT_BUNDLE_DIR = _HERE / "pim-research"

#: The CHECK constraints on ``pages.slug`` and ``spaces.id`` in
#: ``library/sql/001_schema.sql``. Checked here so a bad slug is a sentence
#: rather than a 400.
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
SPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")

#: Internal citations, per ``sources.resource`` in the schema.
ALEX_SCHEME = "alex://"

#: Load order. A Reference has to exist before an Answer cites it, so
#: References go first and Answers go last; everything else sits between.
_TYPE_ORDER = {
    "Reference": 0,
    "Note": 1,
    "Decision": 1,
    "Project": 1,
    "Person": 1,
    "Answer": 2,
}

#: Plan actions. These are also the labels printed in the plan.
CREATE = "create"
UPDATE = "update"
TOP_UP = "top up"
UNCHANGED = "unchanged"
DUPLICATE = "duplicate"
DANGLING = "dangling"
BLOCKED = "blocked"
REFUSED = "refused"
CONFLICT = "conflict"
FAILED = "failed"

#: Which bucket each action counts towards in the summary.
_BUCKET = {
    CREATE: "created",
    UPDATE: "updated",
    TOP_UP: "updated",
    UNCHANGED: "skipped",
    DUPLICATE: "skipped",
    DANGLING: "skipped",
    BLOCKED: "skipped",
    CONFLICT: "skipped",
    REFUSED: "refused",
    FAILED: "refused",
}


# ---------------------------------------------------------------------------
# The staged page
# ---------------------------------------------------------------------------


@dataclass
class StagedPage:
    """One page out of a bundle, as read from disk. Not yet trusted."""

    bundle: str
    index: int
    space: str
    slug: str
    type: str
    title: str
    description: str | None
    body: str
    tags: list[str]
    shelf_life: str | None
    stale_after: str | None
    sources: list[dict[str, Any]]
    questions: list[str]

    @property
    def key(self) -> tuple[str, str]:
        return (self.space, self.slug)

    @property
    def path(self) -> str:
        return f"{self.space}/{self.slug}"

    @property
    def where(self) -> str:
        """Where in the bundle set this page came from, for error messages."""
        return f"{self.bundle} page {self.index + 1}"

    @property
    def alex_refs(self) -> list[str]:
        """The ``alex://`` resources this page cites, without the scheme."""
        out = []
        for source in self.sources:
            resource = str(source.get("resource") or "")
            if resource.startswith(ALEX_SCHEME):
                out.append(resource[len(ALEX_SCHEME):].strip("/"))
        return out

    def sort_key(self) -> tuple[int, str, int]:
        return (_TYPE_ORDER.get(self.type, 1), self.bundle, self.index)


@dataclass
class Bundle:
    """One JSON file: a topic, the file it was distilled from, and its pages."""

    path: Path
    topic: str
    source_file: str
    pages: list[StagedPage] = field(default_factory=list)
    error: str | None = None

    @property
    def name(self) -> str:
        return self.path.name

    def count(self, page_type: str) -> int:
        return sum(1 for page in self.pages if page.type == page_type)


@dataclass
class Plan:
    """What is going to happen to one page, and why."""

    page: StagedPage
    action: str
    reason: str = ""
    existing: Page | None = None
    duplicate_of: Hit | Page | None = None
    diffs: list[str] = field(default_factory=list)
    add_sources: list[dict[str, Any]] = field(default_factory=list)
    add_phrasings: list[str] = field(default_factory=list)
    checked: bool = True  # False when the library could not be consulted

    @property
    def bucket(self) -> str:
        return _BUCKET.get(self.action, "skipped")


# ---------------------------------------------------------------------------
# Reading bundles
# ---------------------------------------------------------------------------


def _as_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def read_bundle(path: Path) -> Bundle:
    """Read one bundle file. A broken file is an error, not an exception."""
    bundle = Bundle(path=path, topic="", source_file="")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        bundle.error = "no such file"
        return bundle
    except UnicodeDecodeError as exc:
        bundle.error = f"not UTF-8 text ({exc})"
        return bundle
    except json.JSONDecodeError as exc:
        bundle.error = f"not valid JSON: line {exc.lineno} column {exc.colno}: {exc.msg}"
        return bundle
    except OSError as exc:
        bundle.error = f"could not be read: {exc}"
        return bundle

    if not isinstance(raw, dict):
        bundle.error = (
            f"top level is a {type(raw).__name__}, expected an object with "
            "'topic', 'source_file' and 'pages'"
        )
        return bundle

    bundle.topic = _as_str(raw.get("topic")) or path.stem
    bundle.source_file = _as_str(raw.get("source_file")) or ""

    pages = raw.get("pages")
    if not isinstance(pages, list):
        bundle.error = "no 'pages' list"
        return bundle
    if not pages:
        bundle.error = "'pages' is empty"
        return bundle

    for index, item in enumerate(pages):
        if not isinstance(item, dict):
            # Keep a placeholder so the page is counted and refused by name.
            bundle.pages.append(
                StagedPage(
                    bundle=path.name, index=index, space="", slug="",
                    type="", title="", description=None, body="",
                    tags=[], shelf_life=None, stale_after=None,
                    sources=[], questions=[],
                )
            )
            continue
        sources = item.get("sources")
        questions = item.get("questions")
        tags = item.get("tags")
        bundle.pages.append(
            StagedPage(
                bundle=path.name,
                index=index,
                space=(_as_str(item.get("space")) or "").strip(),
                slug=(_as_str(item.get("slug")) or "").strip(),
                type=(_as_str(item.get("type")) or "").strip(),
                title=(_as_str(item.get("title")) or "").strip(),
                description=_as_str(item.get("description")),
                body=_as_str(item.get("body")) or "",
                tags=[str(t) for t in tags] if isinstance(tags, list) else [],
                shelf_life=(_as_str(item.get("shelf_life")) or "").strip() or None,
                stale_after=(_as_str(item.get("stale_after")) or "").strip() or None,
                sources=[s for s in sources if isinstance(s, dict)] if isinstance(sources, list) else [],
                questions=[str(q) for q in questions] if isinstance(questions, list) else [],
            )
        )
    return bundle


def find_bundles(directory: Path, named: Sequence[str]) -> list[Path]:
    """Bundle files to read: the ones named, or every .json in the directory."""
    if named:
        out = []
        for name in named:
            candidate = Path(name)
            if not candidate.is_absolute() and not candidate.exists():
                candidate = directory / name
            if candidate.suffix != ".json" and not candidate.exists():
                candidate = candidate.with_suffix(".json")
            out.append(candidate)
        return out
    return sorted(p for p in directory.glob("*.json") if p.is_file())


# ---------------------------------------------------------------------------
# Validation -- everything that can be checked without the database
# ---------------------------------------------------------------------------


def _parses_as_date(value: str) -> bool:
    try:
        date.fromisoformat(value[:10])
    except (ValueError, TypeError):
        return False
    return True


def validate(page: StagedPage) -> list[str]:
    """Every reason this page must not be sent. Empty list means send it.

    These are the database's own rules, checked here so that a bad page names
    itself instead of coming back as a 400 from PostgREST.
    """
    problems: list[str] = []

    if not page.space:
        problems.append("no space")
    elif not SPACE_RE.match(page.space):
        problems.append(
            f"space {page.space!r} is not a legal space id -- lowercase, and "
            "only letters, digits, dot, dash, underscore and slash"
        )

    if not page.slug:
        problems.append("no slug")
    elif not SLUG_RE.match(page.slug):
        problems.append(
            f"slug {page.slug!r} is not a legal slug -- lowercase, starting with "
            "a letter or digit, and only letters, digits, dot, dash, underscore "
            "and slash (the CHECK on pages.slug)"
        )

    if not page.type:
        problems.append("no type")
    elif page.type not in PAGE_TYPES:
        problems.append(
            f"type {page.type!r} is not a page type -- use one of "
            f"{', '.join(PAGE_TYPES)}"
        )

    if not page.title.strip():
        problems.append("no title (pages.title must not be blank)")

    if not page.body.strip():
        problems.append("body is empty -- an empty page is not knowledge")

    if page.shelf_life is not None and page.shelf_life not in SHELF_LIFE_DAYS:
        problems.append(
            f"shelf_life {page.shelf_life!r} is not one of the four: "
            f"{', '.join(SHELF_LIFE_DAYS)}"
        )

    if page.stale_after is not None and not _parses_as_date(page.stale_after):
        problems.append(
            f"stale_after {page.stale_after!r} is not a date -- use YYYY-MM-DD"
        )

    for position, source in enumerate(page.sources, start=1):
        resource = (_as_str(source.get("resource")) or "").strip()
        if not resource:
            problems.append(f"source {position} has no resource")
            continue
        if resource.startswith(ALEX_SCHEME):
            rest = resource[len(ALEX_SCHEME):].strip("/")
            if rest.count("/") < 1:
                problems.append(
                    f"source {position} {resource!r} is not a page reference -- "
                    "the form is alex://<space>/<slug>"
                )
        elif not re.match(r"^[a-z][a-z0-9+.-]*://", resource):
            problems.append(
                f"source {position} {resource!r} is neither a URL nor an "
                "alex://<space>/<slug> reference"
            )
        last_modified = _as_str(source.get("last_modified"))
        if last_modified and not _parses_as_date(last_modified):
            problems.append(
                f"source {position} last_modified {last_modified!r} is not a date"
            )

    # Rule 2. The deferrable trigger in 002_rls.sql refuses this at commit; the
    # client refuses it before sending. Saying it here means saying which page.
    if page.type == "Answer" and not page.sources:
        problems.append(
            "an Answer with no sources -- rule 2. The database refuses this at "
            "commit and the client refuses it before sending. Cite what it was "
            "built from, or drop the page"
        )

    # Rule 5, as the client enforces it on a new Answer: a page nobody can ask
    # for is a page nobody will find.
    if page.type == "Answer" and not [q for q in page.questions if q.strip()]:
        problems.append(
            "an Answer with no questions -- record the wording that was actually "
            "asked, or the page can only ever be found by full-text luck"
        )

    return problems


def check_duplicate_keys(pages: Sequence[StagedPage]) -> dict[int, str]:
    """Two staged pages claiming one ``(space, slug)``. The second one loses."""
    seen: dict[tuple[str, str], StagedPage] = {}
    refusals: dict[int, str] = {}
    for page in pages:
        if not page.space or not page.slug:
            continue
        first = seen.get(page.key)
        if first is None:
            seen[page.key] = page
            continue
        refusals[id(page)] = (
            f"another staged page already claims {page.path} "
            f"({first.where}) -- one page per (space, slug)"
        )
    return refusals


# ---------------------------------------------------------------------------
# The library
# ---------------------------------------------------------------------------


@dataclass
class Library:
    """The client, plus whether it is actually answering."""

    client: AlexClient | None = None
    online: bool = False
    why: str = ""
    spaces: list[str] = field(default_factory=list)


def connect() -> Library:
    """Build a client from the environment and see whether the Pi answers."""
    try:
        client = AlexClient.from_env()
    except AlexConfigError as exc:
        return Library(why=str(exc))

    library = Library(client=client)
    try:
        rows = client.spaces() or []
        library.spaces = [str(r.get("id")) for r in rows if isinstance(r, dict) and r.get("id")]
        library.online = True
    except AlexUnavailable as exc:
        library.why = str(exc)
    except NotAuthenticated as exc:
        library.why = str(exc)
    except AlexError as exc:
        # Reachable, but that endpoint said no -- row level security, or a
        # schema that has not been applied. Reads of `pages` may still work,
        # so this is not a reason to stop.
        library.online = True
        library.why = f"reachable, but /spaces said: {exc}"
    return library


def _get_page(client: AlexClient, space: str, slug: str) -> Page | None:
    try:
        return client.get(space, slug)
    except NotFound:
        return None


def resolve_alex_ref(
    rest: str,
    staged: dict[tuple[str, str], StagedPage],
    library: Library,
    cache: dict[str, bool],
) -> bool:
    """Does ``alex://<rest>`` point at a page that exists, or will?

    ``<space>/<slug>`` cannot be split on the first slash -- a space is itself
    ``agents/claude``. So the staged set is matched whole, and the library is
    asked only for the splits that line up with a space it knows about.
    """
    if rest in cache:
        return cache[rest]

    for space, slug in staged:
        if f"{space}/{slug}" == rest:
            cache[rest] = True
            return True

    found = False
    if library.online and library.client is not None:
        candidates = [s for s in library.spaces if rest.startswith(s + "/")]
        if not candidates:
            # No space list to narrow it down: try every slash boundary. There
            # are two or three in a real slug, so this is cheap.
            parts = rest.split("/")
            candidates = ["/".join(parts[:i]) for i in range(1, len(parts))]
        for space in candidates:
            slug = rest[len(space) + 1:]
            if not slug:
                continue
            try:
                if _get_page(library.client, space, slug) is not None:
                    found = True
                    break
            except AlexError:
                break

    cache[rest] = found
    return found


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def _norm(value: str | None) -> str:
    return (value or "").replace("\r\n", "\n").strip()


def content_differences(page: StagedPage, existing: Page) -> list[str]:
    """Which fields the bundle would change on a page that already exists.

    ``stale_after`` is only compared when the bundle states one outright. A
    date computed from ``shelf_life`` moves every day by definition, and
    treating that as a change would rewrite the whole library every morning.
    """
    diffs: list[str] = []
    if existing.type != page.type:
        diffs.append(f"type ({existing.type} -> {page.type})")
    if _norm(existing.title) != _norm(page.title):
        diffs.append("title")
    if _norm(existing.description) != _norm(page.description):
        diffs.append("description")
    if _norm(existing.body) != _norm(page.body):
        diffs.append("body")
    if list(existing.tags) != list(page.tags):
        diffs.append("tags")
    if page.stale_after and (existing.stale_after or "")[:10] != page.stale_after[:10]:
        diffs.append("stale_after")
    return diffs


def missing_sources(page: StagedPage, existing: Page) -> list[dict[str, Any]]:
    have = {s.resource for s in existing.sources}
    return [s for s in page.sources if str(s.get("resource")) not in have]


def missing_phrasings(page: StagedPage, existing_questions: Iterable[str]) -> list[str]:
    have = {normalize_question(q) for q in existing_questions}
    out: list[str] = []
    for question in page.questions:
        normalized = normalize_question(question)
        if normalized and normalized not in have:
            out.append(question)
            have.add(normalized)
    return out


def find_duplicate(
    client: AlexClient,
    page: StagedPage,
    probe: int,
    page_cache: dict[tuple[str, str], Page | None],
) -> tuple[Hit | None, str]:
    """Rule 1, mechanically: is this question already answered somewhere else?

    Two signals, both deterministic, neither of them a model:

    1. A page of the same type whose title normalises to the same string.
    2. A page that already carries one of this page's exact phrasings in its
       ``questions`` -- the strongest possible evidence that the question has
       landed there before.

    Anything looser is left alone. A fuzzy full-text hit is not proof of a
    duplicate, and refusing to write over one guess is how a library ends up
    with a hole in it.
    """
    queries = [page.title]
    if probe > 0:
        queries.extend(page.questions[:probe])

    ours = {normalize_question(q) for q in page.questions if normalize_question(q)}
    our_title = normalize_question(page.title)
    seen: set[tuple[str, str]] = set()

    for query in queries:
        if not query.strip():
            continue
        hits = client.search(query, types=[page.type], limit=5)
        for hit in hits[:3]:
            if (hit.space, hit.slug) == page.key or (hit.space, hit.slug) in seen:
                continue
            seen.add((hit.space, hit.slug))
            if our_title and normalize_question(hit.title) == our_title:
                return hit, "same title, different page"
            if not ours:
                continue
            other = page_cache.get((hit.space, hit.slug))
            if other is None and (hit.space, hit.slug) not in page_cache:
                other = _get_page(client, hit.space, hit.slug)
                page_cache[(hit.space, hit.slug)] = other
            if other is None:
                continue
            shared = ours & {normalize_question(q) for q in other.questions}
            if shared:
                return hit, f"already answers {sorted(shared)[0]!r}"
    return None, ""


def plan_run(
    pages: Sequence[StagedPage],
    library: Library,
    *,
    probe: int,
    update_stable: bool,
) -> list[Plan]:
    """Decide what happens to every page, without writing anything."""
    plans: list[Plan] = []
    page_cache: dict[tuple[str, str], Page | None] = {}
    client = library.client if library.online else None

    for page in pages:
        if client is None:
            plans.append(Plan(page=page, action=CREATE, checked=False))
            continue

        try:
            existing = _get_page(client, page.space, page.slug)
        except AlexError as exc:
            plans.append(Plan(page=page, action=BLOCKED,
                              reason=f"could not read it: {exc}"))
            continue

        if existing is not None:
            page_cache[page.key] = existing
            diffs = content_differences(page, existing)
            sources = missing_sources(page, existing)
            phrasings = missing_phrasings(page, existing.questions)
            if diffs and existing.status == "stable" and not update_stable:
                plans.append(Plan(
                    page=page, action=UNCHANGED, existing=existing, diffs=diffs,
                    reason=("a person promoted this page to stable; an agent edit "
                            "would send it back to draft. Pass --update-stable if "
                            "that is what you want"),
                ))
            elif diffs:
                plans.append(Plan(page=page, action=UPDATE, existing=existing,
                                  diffs=diffs, add_sources=sources,
                                  add_phrasings=phrasings,
                                  reason=f"version {existing.version} -> "
                                         f"{existing.version + 1}"))
            elif sources or phrasings:
                bits = []
                if sources:
                    bits.append(f"{len(sources)} source(s)")
                if phrasings:
                    bits.append(f"{len(phrasings)} phrasing(s)")
                plans.append(Plan(page=page, action=TOP_UP, existing=existing,
                                  add_sources=sources, add_phrasings=phrasings,
                                  reason="same text, adding " + " and ".join(bits)))
            else:
                plans.append(Plan(page=page, action=UNCHANGED, existing=existing,
                                  reason="already there, byte for byte"))
            continue

        # Nothing at this (space, slug). Rule 1: look before writing.
        try:
            duplicate, why = find_duplicate(client, page, probe, page_cache)
        except AlexError as exc:
            plans.append(Plan(
                page=page, action=BLOCKED,
                reason=(f"search failed ({exc}) -- not writing a page without "
                        "looking first"),
            ))
            continue

        if duplicate is not None:
            other = page_cache.get((duplicate.space, duplicate.slug))
            existing_questions = other.questions if other is not None else []
            plans.append(Plan(
                page=page, action=DUPLICATE, duplicate_of=duplicate,
                add_phrasings=missing_phrasings(page, existing_questions),
                reason=f"{duplicate.space}/{duplicate.slug} {why}",
            ))
            continue

        plans.append(Plan(page=page, action=CREATE, reason="new page"))

    return plans


def check_citations(plans: Sequence[Plan], library: Library) -> tuple[int, int]:
    """Refuse to write an Answer whose ``alex://`` citation goes nowhere.

    A page counts as existing if this run will leave one at that
    ``(space, slug)`` -- created, updated or already there -- or if the library
    already has one. A page that is being skipped as a duplicate does *not*
    count: its slug will not exist, so a citation to it would dangle.
    """
    will_exist = {
        plan.page.key: plan.page
        for plan in plans
        if plan.action in (CREATE, UPDATE, TOP_UP, UNCHANGED)
    }
    cache: dict[str, bool] = {}
    checked = resolved = 0
    for plan in plans:
        if plan.action not in (CREATE, UPDATE, TOP_UP):
            continue
        dangling = []
        for ref in plan.page.alex_refs:
            checked += 1
            if resolve_alex_ref(ref, will_exist, library, cache):
                resolved += 1
            else:
                dangling.append(ref)
        if not dangling:
            continue
        if not library.online:
            # Offline we can only see the bundles. Say so rather than refuse
            # a page over a check that could not be made.
            plan.reason = (
                f"cites {dangling[0]} which is not in the bundles; "
                "offline, so the library could not be asked"
            )
            continue
        plan.action = DANGLING
        plan.reason = (
            "cites " + ", ".join(f"alex://{ref}" for ref in dangling[:2])
            + " which is neither staged nor in the library -- writing it would "
            "leave a citation pointing at nothing"
        )
    return checked, resolved


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


@dataclass
class Result:
    plan: Plan
    action: str
    detail: str = ""

    @property
    def bucket(self) -> str:
        return _BUCKET.get(self.action, "skipped")


def write_page(client: AlexClient, plan: Plan) -> Page:
    """One page, through the version-checked path. Lands as a draft."""
    page = plan.page
    return client.write(
        page.space,
        page.slug,
        page.type,
        page.title,
        page.body,
        sources=page.sources,
        questions=page.questions,
        description=page.description,
        tags=page.tags,
        base_version=plan.existing.version if plan.existing is not None else None,
        shelf_life=page.shelf_life,
        stale_after=page.stale_after,
    )


def execute(
    client: AlexClient,
    plans: Sequence[Plan],
    library: Library,
    report: "Report",
) -> list[Result]:
    """Do it. References first -- ``plans`` is already in load order."""
    results: list[Result] = []
    landed: set[tuple[str, str]] = {
        plan.page.key for plan in plans if plan.action == UNCHANGED
    }
    cache: dict[str, bool] = {}

    for plan in plans:
        page = plan.page

        if plan.action in (UNCHANGED, DANGLING, BLOCKED):
            results.append(Result(plan, plan.action, plan.reason))
            continue

        if plan.action == DUPLICATE:
            added = 0
            target = plan.duplicate_of
            for phrasing in plan.add_phrasings:
                try:
                    client.record_phrasing(target.id, phrasing)
                    added += 1
                except (ValueError, AlexError) as exc:
                    report.note(f"  could not record {phrasing!r}: {exc}")
            results.append(Result(
                plan, DUPLICATE,
                f"{plan.reason}; {added} phrasing(s) added there",
            ))
            continue

        # A citation can only be checked properly now: an earlier page in this
        # same run may have failed, and an Answer must not be written pointing
        # at a page that did not land.
        staged_present = {key: None for key in landed}
        dangling = [
            ref for ref in page.alex_refs
            if not resolve_alex_ref(ref, staged_present, library, cache)
        ]
        if dangling:
            results.append(Result(
                plan, DANGLING,
                "cites " + ", ".join(f"alex://{r}" for r in dangling[:2])
                + " which did not land in this run",
            ))
            continue

        try:
            if plan.action == TOP_UP:
                if plan.add_sources:
                    client.add_sources(plan.existing.id, plan.add_sources)
                for phrasing in plan.add_phrasings:
                    client.record_phrasing(plan.existing.id, phrasing)
                landed.add(page.key)
                results.append(Result(plan, TOP_UP, plan.reason))
            else:
                written = write_page(client, plan)
                landed.add(page.key)
                results.append(Result(
                    plan, plan.action,
                    f"version {written.version}, status {written.status}",
                ))
        except Conflict:
            current = _get_page(client, page.space, page.slug)
            if current is None:
                detail = "someone wrote first and it is no longer readable"
            else:
                detail = (
                    f"someone wrote first -- it is at version {current.version}, "
                    f"last changed by {current.generated_by or 'unknown'} "
                    f"at {current.updated_at or 'unknown'}. Not clobbered; "
                    "re-read it, merge, and run again"
                )
                landed.add(page.key)  # the page exists, just not our version
            results.append(Result(plan, CONFLICT, detail))
        except (InvalidPage, Forbidden) as exc:
            results.append(Result(plan, FAILED, str(exc)))
        except AlexUnavailable as exc:
            results.append(Result(plan, FAILED, str(exc)))
            report.note("")
            report.note(f"STOPPED: {exc}")
            report.note("Everything above this line landed; nothing below was sent.")
            break
        except AlexError as exc:
            results.append(Result(plan, FAILED, str(exc)))

    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


class Report:
    """Everything printed, in one place, so the shape stays consistent."""

    def __init__(self, brief: bool = False) -> None:
        self.brief = brief
        self.path_width = 58

    def fit(self, paths: Iterable[str]) -> None:
        """Size the path column to the longest path actually being printed."""
        widths = [len(p) for p in paths]
        self.path_width = min(78, max(widths + [24])) if widths else 24

    def note(self, text: str = "") -> None:
        print(text)

    def rule(self, title: str) -> None:
        print()
        print(title)
        print("-" * len(title))

    def row(self, action: str, path: str, detail: str = "") -> None:
        print(f"  {action:<14} {path:<{self.path_width}} {detail}".rstrip())


def print_bundle_table(report: Report, bundles: Sequence[Bundle]) -> None:
    report.rule("Bundles")
    name_w = max([len(b.name) for b in bundles] + [6])
    topic_w = max([len(b.topic) for b in bundles] + [5])
    header = (f"  {'file':<{name_w}}  {'topic':<{topic_w}}  "
              f"{'Reference':>9}  {'Answer':>6}  {'total':>5}")
    print(header)
    print("  " + "-" * (len(header) - 2))
    refs = answers = total = 0
    for bundle in bundles:
        if bundle.error:
            print(f"  {bundle.name:<{name_w}}  {'-- ' + bundle.error}")
            continue
        r, a, t = bundle.count("Reference"), bundle.count("Answer"), len(bundle.pages)
        refs, answers, total = refs + r, answers + a, total + t
        print(f"  {bundle.name:<{name_w}}  {bundle.topic:<{topic_w}}  "
              f"{r:>9}  {a:>6}  {t:>5}")
    print("  " + "-" * (len(header) - 2))
    print(f"  {'':<{name_w}}  {'':<{topic_w}}  {refs:>9}  {answers:>6}  {total:>5}")


def print_plan(report: Report, plans: Sequence[Plan], commit: bool) -> None:
    verb = "" if commit else "would "
    report.rule("Plan" + ("" if commit else " (dry run -- nothing is written)"))
    if not plans:
        report.note("  nothing to do")
        return
    for plan in plans:
        label = f"{verb}{plan.action}"
        detail = plan.reason
        if plan.diffs and plan.action == UPDATE:
            detail = f"{detail}; changes: {', '.join(plan.diffs)}"
        if not plan.checked:
            detail = f"{detail} (offline: not checked against the library)"
        if report.brief and plan.action in (UNCHANGED, CREATE):
            continue
        report.row(label, plan.page.path, detail)
    if report.brief:
        report.note("  (--brief: only the interesting rows are listed)")


def summarise(
    report: Report,
    plans: Sequence[Plan],
    results: Sequence[Result] | None,
    refusals: Sequence[tuple[StagedPage, list[str]]],
    commit: bool,
) -> tuple[dict[str, int], int]:
    """Counts, reasons, and the exit code."""
    buckets = {"created": 0, "updated": 0, "skipped": 0, "refused": len(refusals)}
    conflicts = 0

    source = results if results is not None else plans
    for item in source:
        buckets[item.bucket] = buckets.get(item.bucket, 0) + 1
        if item.action == CONFLICT:
            conflicts += 1

    report.rule("Summary" if commit else "Summary (dry run)")
    verb = "" if commit else "would be "
    report.note(f"  created   {buckets['created']:>4}  {verb}written as new pages")
    report.note(f"  updated   {buckets['updated']:>4}  {verb}rewritten or topped up")
    report.note(f"  skipped   {buckets['skipped']:>4}  already right, duplicate, "
                "blocked or conflicted")
    report.note(f"  refused   {buckets['refused']:>4}  never sent -- see above")

    if conflicts:
        report.note(f"  conflicts {conflicts:>4}  someone edited first; nothing "
                    "was overwritten")

    exit_code = 1 if (buckets["refused"] or conflicts) else 0
    return buckets, exit_code


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="load_pages.py",
        description=(
            "Load the staged Alex page bundles into the library. Dry run by "
            "default; --commit is the only thing that writes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Environment: ALEX_URL, ALEX_KEY, ALEX_SPACE (and optionally "
            "ALEX_ACTOR, ALEX_TIMEOUT, ALEX_REST_PATH). Exit codes: 0 clean, "
            "1 something was refused or conflicted, 2 could not run at all."
        ),
    )
    parser.add_argument(
        "bundles", nargs="*",
        help="Bundle files to load. Default: every .json in --dir.",
    )
    parser.add_argument(
        "--dir", type=Path, default=DEFAULT_BUNDLE_DIR,
        help=f"Where the bundles live (default: {DEFAULT_BUNDLE_DIR}).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print the plan and write nothing. This is the default.",
    )
    parser.add_argument(
        "--commit", action="store_true",
        help="Actually write. Everything still lands as a draft.",
    )
    parser.add_argument(
        "--probe", type=int, default=2, metavar="N",
        help=("How many of a page's own phrasings to search for before creating "
              "it (default 2). 0 searches on the title only."),
    )
    parser.add_argument(
        "--update-stable", action="store_true",
        help=("Rewrite pages a person has promoted to stable. Off by default: "
              "an agent edit sends a stable page back to draft."),
    )
    parser.add_argument(
        "--brief", action="store_true",
        help="Only list the rows that need a decision, not every page.",
    )
    return parser


def _force_utf8() -> None:
    """Page titles have em dashes in them; Windows consoles do not, by default."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):  # pragma: no cover
            pass


def main(argv: Sequence[str]) -> int:
    _force_utf8()
    args = build_parser().parse_args(list(argv[1:]))

    if args.commit and args.dry_run:
        print("Pick one: --dry-run (the default) or --commit.")
        return 2
    commit = bool(args.commit)
    report = Report(brief=args.brief)

    report.note("Alex page loader -- " + ("COMMIT" if commit else "dry run, nothing will be written"))

    # -- read ---------------------------------------------------------------
    paths = find_bundles(args.dir, args.bundles)
    if not paths:
        print(f"No bundles found in {args.dir}. Nothing to load.")
        return 2
    bundles = [read_bundle(path) for path in paths]
    print_bundle_table(report, bundles)

    broken = [b for b in bundles if b.error]
    pages = [page for bundle in bundles for page in bundle.pages]
    if not pages:
        report.rule("Nothing to load")
        for bundle in broken:
            report.row(REFUSED, bundle.name, bundle.error or "")
        return 1 if broken else 2

    # -- validate -----------------------------------------------------------
    refusals: list[tuple[StagedPage, list[str]]] = []
    duplicate_keys = check_duplicate_keys(pages)
    good: list[StagedPage] = []
    for page in pages:
        problems = validate(page)
        if id(page) in duplicate_keys:
            problems.append(duplicate_keys[id(page)])
        if problems:
            refusals.append((page, problems))
        else:
            good.append(page)

    report.fit([page.path for page in pages])
    report.rule("Validation")
    report.note(f"  {len(pages)} staged page(s), {len(good)} valid, "
                f"{len(refusals)} refused, {len(broken)} unreadable bundle(s)")
    for bundle in broken:
        report.row(REFUSED, bundle.name, bundle.error or "")
    for page, problems in refusals:
        where = page.path if page.space and page.slug else f"({page.where})"
        report.row(REFUSED, where, f"[{page.where}] {problems[0]}")
        for extra in problems[1:]:
            report.row("", "", f"  and {extra}")
    if not refusals and not broken:
        report.note("  every page has a legal slug, a body, a shelf life that "
                    "parses, and -- where it is an Answer -- sources and phrasings.")

    # -- connect ------------------------------------------------------------
    library = connect()
    report.rule("Library")
    if library.online:
        assert library.client is not None
        report.note(f"  ONLINE  {library.client.base_url} as "
                    f"{library.client.actor!r} into space "
                    f"{library.client.space!r}")
        if library.why:
            report.note(f"  note: {library.why}")
        target_spaces = sorted({p.space for p in good})
        foreign = [s for s in target_spaces if s != library.client.space]
        if foreign:
            report.note(f"  these pages are addressed to {', '.join(foreign)}, "
                        f"not to {library.client.space}. Rule 3: the database "
                        "decides whether that is allowed.")
    else:
        report.note("  OFFLINE -- " + (library.why or "no connection"))
        report.note("  Not checked: pages that already exist, duplicate "
                    "questions, alex:// targets already in the library.")
        if commit:
            report.note("")
            report.note("  Nothing was written. Fix the connection and run "
                        "again; a --commit against an unreachable library is "
                        "not a partial write, it is no write at all.")
            return 2

    # -- plan ---------------------------------------------------------------
    ordered = sorted(good, key=lambda p: p.sort_key())
    plans = plan_run(ordered, library, probe=args.probe,
                     update_stable=args.update_stable)
    checked, resolved = check_citations(plans, library)
    report.fit([plan.page.path for plan in plans])
    print_plan(report, plans, commit)
    if checked:
        where = "the staged set" if not library.online else "the staged set or the library"
        report.note(f"  alex:// citations: {resolved} of {checked} resolve inside "
                    f"{where}.")

    # -- execute ------------------------------------------------------------
    results: list[Result] | None = None
    if commit:
        assert library.client is not None
        report.rule("Writing (References first, then Answers)")
        results = execute(library.client, plans, library, report)
        for result in results:
            if report.brief and result.action in (CREATE, UNCHANGED):
                continue
            report.row(result.action, result.plan.page.path, result.detail)

    # -- summarise ----------------------------------------------------------
    _, exit_code = summarise(report, plans, results, refusals, commit)

    report.rule("What happens next")
    if commit:
        report.note("  Every page written above is a DRAFT. `agents/...` is an "
                    "agent space and 002_rls.sql rewrites status on the way in;")
        report.note("  nothing here can promote itself. A person reviews them "
                    "-- alex.list_drafts('agents/claude') -- and promotes.")
    else:
        report.note("  This was a dry run. Nothing was sent. Run it again with "
                    "--commit to write.")
        report.note("  Everything will land as a DRAFT: an agent space cannot "
                    "produce a stable page, and a person has to promote them.")

    return exit_code


if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main(sys.argv))
    except KeyboardInterrupt:  # pragma: no cover
        sys.stderr.write("\nInterrupted. Anything already written stayed written.\n")
        raise SystemExit(2) from None
