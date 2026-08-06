"""Loader for the conformance vectors the paper publishes in ``VECTORS.md``.

The vector file is machine-generated and is regenerated whenever the
specification changes, so neither this module nor any test that uses it may
hold a literal taken from it.

Two parsing strategies are tried in order. The generator emits HTML-comment
markers — ``<!-- vector: V3 -->``, ``<!-- field: signing_bytes_hex -->``,
``<!-- block: V15.7 -->``, ``<!-- endvector -->`` — and those are the primary
structure. If a regenerated file drops them, the loader falls back to
locating vectors by their identifier at the head of a heading and classifying
the fenced code blocks beneath it by shape. Either way a vector the paper has
not published yet is reported as absent, so the suite skips rather than
passing vacuously.

Typical use from a test::

    from vectors import skip_if_missing

    def test_card_signing_bytes():
        v = skip_if_missing("V3", requires=("signing_bytes", "digest"))
        assert sha256(v.signing_bytes).hexdigest() == v.digest
"""

from __future__ import annotations

import functools
import json
import os
import base64
import binascii
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

__all__ = [
    "VECTORS_ENV_VAR",
    "Vector",
    "Part",
    "Table",
    "VectorSet",
    "VectorNotFound",
    "resolve_path",
    "load_vectors",
    "get",
    "has",
    "skip_if_missing",
    "describe",
]

VECTORS_ENV_VAR = "AIDA_ID_VECTORS"
"""Environment variable naming the vector file, overriding the search."""

_FILENAME = "VECTORS.md"

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([\w.+-]*)\s*$")
_MARKER_RE = re.compile(r"^\s*<!--\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+?)\s*-->\s*$")
_END_MARKER_RE = re.compile(r"^\s*<!--\s*end([A-Za-z]+)\s*-->\s*$")
_BOLD_LABEL_RE = re.compile(r"^\*\*(.+?)\*\*")
_VECTOR_ID_RE = re.compile(r"^V(\d+)((?:-[A-Za-z][A-Za-z0-9]*)|[a-z])?(?![\w-])")
_PART_ID_RE = re.compile(r"^(V\d+[A-Za-z0-9-]*)\.(\d+)$")
_HEX_LINE_RE = re.compile(r"^[0-9a-fA-F]+$")
_FIELD_RE = re.compile(r"^(\S.*?)\s{2,}(\S.*)$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TAG_RE = re.compile(r"[Tt]ag\s+[`\"]([a-z0-9][a-z0-9.:_-]*)[`\"]")
_LABEL_RE = re.compile(r"UTF8\(\s*[`\"]([a-z0-9][a-z0-9.:_-]*)[`\"]\s*\)")
_SIGNER_RE = re.compile(r"signer:\s*([^·\n]+)")
_NEGATIVE_RE = re.compile(r"\bnegative\b|\bMUST be rejected\b", re.I)
_SIGNING_INTRO_RE = re.compile(
    r"signing\s*(?:/\s*hashing\s*)?(?:bytes|preimage)|preimage|AD_bytes", re.I
)
_CANONICAL_INTRO_RE = re.compile(r"\bJCS\b|canonical", re.I)
_TABLE_SPLIT_RE = re.compile(r"(?<!\\)\|")
_SEPARATOR_CELL_RE = re.compile(r"^:?-{2,}:?$")
_EMPTY_VALUES = {"", "-", "—", "–", "n/a", "none"}

_SIGNATURE_LENGTH = 86
"""An Ed25519 signature is 64 bytes, i.e. 86 base64url characters unpadded."""

_PART_MARKERS = ("block", "checkpoint", "part", "case")
"""Marker names that open a subordinate region inside a vector."""


class VectorNotFound(LookupError):
    """Raised when a vector identifier is not published in the vector file."""


# --------------------------------------------------------------------------
# locating the file
# --------------------------------------------------------------------------


def _candidate_paths() -> Iterator[Path]:
    """Yield every place the vector file is plausibly published."""
    seen: set[Path] = set()
    bases: list[Path] = []
    here = Path(__file__).resolve()
    bases.extend(here.parents)
    try:
        cwd = Path.cwd().resolve()
    except OSError:  # pragma: no cover - unreachable on a sane filesystem
        cwd = None
    if cwd is not None:
        bases.append(cwd)
        bases.extend(cwd.parents)
    for base in bases:
        for candidate in (
            base / _FILENAME,
            base / "paper" / _FILENAME,
            base / "docs" / _FILENAME,
            base / "spec" / _FILENAME,
        ):
            if candidate not in seen:
                seen.add(candidate)
                yield candidate


def resolve_path(path: str | os.PathLike[str] | None = None) -> Path | None:
    """Return the vector file's location, or ``None`` when it is not present.

    An explicit argument wins, then the ``AIDA_ID_VECTORS`` environment
    variable, then a search upward from this file and from the working
    directory. No absolute location is compiled in.
    """
    if path is not None:
        candidate = Path(path).expanduser()
        return candidate if candidate.is_file() else None
    from_env = os.environ.get(VECTORS_ENV_VAR)
    if from_env:
        candidate = Path(from_env).expanduser()
        return candidate if candidate.is_file() else None
    for candidate in _candidate_paths():
        if candidate.is_file():
            return candidate
    return None


# --------------------------------------------------------------------------
# document model
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Fence:
    """One fenced code block, with the marker or prose that introduced it."""

    lang: str
    text: str
    line_no: int
    intro: str = ""
    name: str = ""

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass(frozen=True)
class HexBlob:
    """A wrapped hexadecimal payload, unwrapped into one string."""

    hex: str
    intro: str
    line_no: int
    name: str = ""

    def __len__(self) -> int:
        return len(self.hex)


@dataclass(frozen=True)
class Table:
    """A markdown table, cells stripped of emphasis and code ticks."""

    headers: tuple[str, ...]
    rows: tuple[dict[str, str], ...]
    line_no: int
    name: str = ""

    @property
    def header_text(self) -> str:
        return " | ".join(h.lower() for h in self.headers)

    def column(self, needle: str) -> list[str]:
        """Every value in the first column whose header contains ``needle``."""
        lowered = needle.lower()
        for header in self.headers:
            if lowered in header.lower():
                return [row[header] for row in self.rows]
        return []


@dataclass
class Content:
    """The parsed contents of one labelled region of the vector file."""

    label: str = ""
    line_no: int = 0
    body: str = ""
    fences: list[Fence] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    objects: list[Any] = field(default_factory=list)
    companions: list[Any] = field(default_factory=list)
    fields: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    hex_blobs: list[HexBlob] = field(default_factory=list)
    jcs_blocks: list[str] = field(default_factory=list)
    text_lines: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)
    named: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    # -- objects ----------------------------------------------------------

    @property
    def object(self) -> Any | None:
        """The signed or published JSON object, when the region has one."""
        return self.objects[0] if self.objects else None

    @property
    def companion(self) -> Any | None:
        """An accompanying wire document, e.g. V6's phase-1 response."""
        return self.companions[0] if self.companions else None

    # -- canonical serialisation ------------------------------------------

    @property
    def jcs(self) -> str | None:
        """The published JCS serialisation, unwrapped to one line."""
        return self.jcs_blocks[0] if self.jcs_blocks else None

    @property
    def jcs_bytes(self) -> bytes | None:
        return self.jcs.encode("utf-8") if self.jcs is not None else None

    @property
    def signing_bytes_hex(self) -> str | None:
        """Hex of the signing bytes, named by its marker or by its prose."""
        if not self.hex_blobs:
            return None
        for blob in self.hex_blobs:
            if blob.name in ("signing_bytes_hex", "ad_bytes_hex", "preimage_hex"):
                return blob.hex
        for blob in self.hex_blobs:
            if _SIGNING_INTRO_RE.search(blob.intro):
                return blob.hex
        return max(self.hex_blobs, key=len).hex

    @property
    def signing_bytes(self) -> bytes | None:
        raw = self.signing_bytes_hex
        return bytes.fromhex(raw) if raw else None

    # -- scalar values -----------------------------------------------------

    def get(self, name: str, default: str | None = None) -> str | None:
        """Look up a published scalar by its normalised name."""
        return self.fields.get(_norm_field(name), default)

    def has(self, name: str) -> bool:
        return _norm_field(name) in self.fields

    @property
    def digests(self) -> dict[str, str]:
        """Every published SHA-256 value, keyed by its normalised name."""
        return {
            key: value
            for key, value in self.fields.items()
            if "sha" in key and _HEX64_RE.match(value)
        }

    @property
    def digest(self) -> str | None:
        """The published SHA-256 of the signing bytes, when there is one."""
        digests = self.digests
        if "sha256" in digests:
            return digests["sha256"]
        for key, value in digests.items():
            if "signing" in key:
                return value
        for key, value in digests.items():
            if not key.startswith("jcs"):
                return value
        for value in digests.values():
            return value
        return None

    @property
    def signatures(self) -> dict[str, str]:
        """Every published value shaped like an Ed25519 signature."""
        return {k: v for k, v in self.fields.items() if _is_signature(v)}

    @property
    def signature(self) -> str | None:
        """The region's primary signature, when it publishes one."""
        signatures = self.signatures
        for key in ("signature", "sig"):
            if key in signatures:
                return signatures[key]
        for key, value in signatures.items():
            if key.endswith("_sig"):
                return value
        for value in signatures.values():
            return value
        return None

    @property
    def verifying_key(self) -> str | None:
        """The published public key the signature verifies under."""
        return self.get("verifying_key")

    # -- escape hatches ----------------------------------------------------

    def search(self, pattern: str, flags: int = 0) -> str | None:
        """First capture (or whole match) of ``pattern`` in the raw markdown."""
        match = re.search(pattern, self.body, flags)
        if match is None:
            return None
        return match.group(1) if match.groups() else match.group(0)

    def findall(self, pattern: str, flags: int = 0) -> list[str]:
        return re.findall(pattern, self.body, flags)


@dataclass
class Part(Content):
    """A subordinate region: a chain block, a checkpoint, a negative case."""

    id: str = ""
    kind: str = ""
    parent: str = ""

    @property
    def index(self) -> int | None:
        raw = self.get("index")
        if raw is not None and raw.isdigit():
            return int(raw)
        match = _PART_ID_RE.match(self.id)
        return int(match.group(2)) if match else None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Part {self.id or self.label!r}>"


@dataclass
class Vector(Content):
    """One numbered vector, e.g. ``V3``, ``V5b`` or ``V2-neg``."""

    id: str = ""
    number: int = -1
    suffix: str = ""
    heading: str = ""
    tag: str | None = None
    signer: str | None = None
    parts: list[Part] = field(default_factory=list)

    @property
    def kind(self) -> str | None:
        """The generator's own classification: signed, chain, negative, ..."""
        return self.get("kind")

    def part(self, needle: str) -> Part | None:
        """First part whose id or label contains ``needle``."""
        lowered = needle.lower()
        for item in self.parts:
            if item.id.lower() == lowered:
                return item
        for item in self.parts:
            if lowered in item.id.lower() or lowered in item.label.lower():
                return item
        return None

    @property
    def blocks(self) -> list[Part]:
        """Parts that publish a JSON object, in document order."""
        return [p for p in self.parts if p.objects]

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Vector {self.id}: {self.label!r}>"


class VectorSet(dict):
    """Mapping of vector id to :class:`Vector`, plus the file's own tables.

    Subclasses ``dict`` so ``load_vectors()`` returns a plain mapping, with
    the published key material, identities, index and verification report
    attached as attributes.
    """

    def __init__(
        self,
        vectors: dict[str, Vector],
        *,
        path: Path | None = None,
        text: str = "",
        tables: Sequence[Table] = (),
        named_tables: dict[str, Table] | None = None,
        key_material: Sequence[dict[str, str]] = (),
        x25519_keys: Sequence[dict[str, str]] = (),
        identities: Sequence[dict[str, str]] = (),
        index: Sequence[dict[str, str]] = (),
        report: Sequence[dict[str, str]] = (),
        warnings: Sequence[str] = (),
        duplicates: Sequence[str] = (),
        marked: bool = False,
    ) -> None:
        super().__init__(vectors)
        self.path = path
        self.text = text
        self.tables = list(tables)
        self.named_tables = dict(named_tables or {})
        self.key_material = list(key_material)
        self.x25519_keys = list(x25519_keys)
        self.identities = list(identities)
        self.index = list(index)
        self.report = list(report)
        self.warnings = list(warnings)
        self.duplicates = list(duplicates)
        self.marked = marked

    # -- lookup ------------------------------------------------------------

    def lookup(self, vector_id: str) -> Vector | Part | None:
        """Resolve ``V5b``, ``v5B`` or a part id such as ``V15.7``."""
        wanted = _norm_vector_id(vector_id)
        part_match = _PART_ID_RE.match(wanted)
        if part_match:
            parent = self.get(part_match.group(1))
            return parent.part(wanted) if parent else None
        return self.get(wanted)

    def require(self, vector_id: str) -> Vector | Part:
        found = self.lookup(vector_id)
        if found is None:
            raise VectorNotFound(
                f"vector {vector_id} is not published in {self.path or '<no file>'}"
            )
        return found

    def has_vector(self, vector_id: str) -> bool:
        return self.lookup(vector_id) is not None

    # -- views -------------------------------------------------------------

    @property
    def numbered(self) -> list[Vector]:
        """Base vectors (no suffix), in numeric order."""
        return sorted((v for v in self.values() if not v.suffix), key=lambda v: v.number)

    @property
    def variants(self) -> list[Vector]:
        """Suffixed variants such as ``V2b`` or ``V5-neg``."""
        return sorted(
            (v for v in self.values() if v.suffix), key=lambda v: (v.number, v.suffix)
        )

    @property
    def numbers(self) -> list[int]:
        return sorted({v.number for v in self.values() if v.number >= 0})

    @property
    def signed(self) -> list[Vector]:
        """Vectors that publish a signature at the top level."""
        return [v for v in self.values() if v.signature]

    @property
    def keyed_secrets(self) -> dict[str, bytes]:
        """The MAC keys of §0.4's keyed-secret table, decoded, by member name.

        Charter v1.6 §3.2 adds two **keyed** domain labels, and the secret each
        is keyed under is published in `VECTORS.md` §0.4 and nowhere else --
        never in the manuscript, and never as a literal in this package. A row
        whose value is prose rather than a base64url secret (`actor_key`, which
        produces no literal in this set) is absent from the mapping rather than
        present and wrong.
        """
        table = self.named_tables.get("keyed_secret_table")
        if table is None:
            return {}
        out: dict[str, bytes] = {}
        for row in table.rows:
            name = _clean_cell(row.get("Secret", "") or "")
            value = _clean_cell(row.get("Value", "") or "")
            if not name or not value or not re.fullmatch(r"[A-Za-z0-9_-]{16,}", value):
                continue
            padded = value + "=" * (-len(value) % 4)
            try:
                out[name] = base64.urlsafe_b64decode(padded)
            except (ValueError, binascii.Error):
                continue
        return out

    @property
    def key_by_fingerprint(self) -> dict[str, dict[str, str]]:
        return {row["fingerprint"]: row for row in self.key_material if row.get("fingerprint")}

    @property
    def failures(self) -> list[dict[str, str]]:
        """Verification-report rows the generator did not pass."""
        return [r for r in self.report if r.get("result", "").upper() != "PASS"]

    @property
    def indexed_ids(self) -> list[str]:
        """Vector ids the file's own index table announces."""
        out: list[str] = []
        for row in self.index:
            identity = _vector_id_of(row.get("vector", ""))
            if identity:
                out.append(identity[0])
        return out


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def _norm_field(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def _norm_vector_id(vector_id: str) -> str:
    text = vector_id.strip()
    text = text[1:] if text[:1] in "vV" else text
    match = re.match(r"^(\d+)((?:-[A-Za-z][A-Za-z0-9]*)|[A-Za-z])?(\.\d+)?$", text)
    if not match:
        return vector_id.strip()
    number = int(match.group(1))
    suffix = match.group(2) or ""
    if suffix.startswith("-"):
        suffix = "-" + suffix[1:].lower()
    else:
        suffix = suffix.lower()
    return f"V{number}{suffix}{match.group(3) or ''}"


def _is_signature(value: str) -> bool:
    return len(value) == _SIGNATURE_LENGTH and bool(_B64URL_RE.match(value))


def _clean_cell(cell: str) -> str:
    text = cell.replace("\\|", "|").strip()
    text = re.sub(r"\*\*(.*?)\*\*", r"\1", text).strip()
    if text.startswith("`") and text.endswith("`") and len(text) > 1:
        text = text[1:-1]
    return text.strip()


def _clean_scalar(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip().strip("`").strip()
    return None if text.lower() in _EMPTY_VALUES else text


def _vector_id_of(label: str) -> tuple[str, int, str] | None:
    text = label.strip().lstrip("*_# ").strip().strip("`").lstrip("*")
    match = _VECTOR_ID_RE.match(text)
    if not match:
        return None
    return f"V{int(match.group(1))}{match.group(2) or ''}", int(match.group(1)), match.group(2) or ""


def _label_after_id(label: str) -> str:
    text = label.strip().lstrip("*_# ").strip()
    return re.sub(r"^V\d+[A-Za-z0-9-]*\s*[—:\-–]?\s*", "", text).strip()


# --------------------------------------------------------------------------
# tokenizing
# --------------------------------------------------------------------------


@dataclass
class _Item:
    kind: str  # text | heading | fence | marker | endmarker
    text: str = ""
    level: int = 0
    lang: str = ""
    name: str = ""
    lines: tuple[str, ...] = ()
    line_no: int = 0


def _tokenize(text: str) -> list[_Item]:
    """Split the document into headings, markers, fences and prose lines."""
    items: list[_Item] = []
    fence_char: str | None = None
    fence_lang = ""
    fence_lines: list[str] = []
    fence_start = 0
    for number, line in enumerate(text.splitlines(), start=1):
        marker = _FENCE_RE.match(line)
        if fence_char is None:
            if marker:
                fence_char = marker.group(1)[0]
                fence_lang = marker.group(2)
                fence_lines = []
                fence_start = number
                continue
            comment = _MARKER_RE.match(line)
            if comment:
                items.append(
                    _Item(
                        kind="marker",
                        name=comment.group(1).lower(),
                        text=comment.group(2),
                        line_no=number,
                    )
                )
                continue
            end = _END_MARKER_RE.match(line)
            if end:
                items.append(
                    _Item(kind="endmarker", name=end.group(1).lower(), line_no=number)
                )
                continue
            heading = _HEADING_RE.match(line)
            if heading:
                items.append(
                    _Item(
                        kind="heading",
                        text=heading.group(2),
                        level=len(heading.group(1)),
                        line_no=number,
                    )
                )
            else:
                items.append(_Item(kind="text", text=line, line_no=number))
            continue
        if marker and marker.group(1)[0] == fence_char and not marker.group(2):
            items.append(
                _Item(
                    kind="fence",
                    lang=fence_lang,
                    lines=tuple(fence_lines),
                    line_no=fence_start,
                )
            )
            fence_char = None
            continue
        fence_lines.append(line)
    if fence_char is not None:
        items.append(
            _Item(kind="fence", lang=fence_lang, lines=tuple(fence_lines), line_no=fence_start)
        )
    return items


# --------------------------------------------------------------------------
# absorbing content
# --------------------------------------------------------------------------


def _paragraphs(lines: Sequence[str]) -> Iterator[list[str]]:
    current: list[str] = []
    for line in lines:
        if line.strip():
            current.append(line)
        elif current:
            yield current
            current = []
    if current:
        yield current


def _absorb_fence(content: Content, fence: Fence) -> None:
    """Route one fenced block by its marker name, or classify it by shape."""
    if fence.name:
        content.named[fence.name] = fence.text
    name = fence.name
    if name in ("object", "objects"):
        if _absorb_json(content, fence, content.objects):
            return
    elif name in ("companion", "wire", "document"):
        if _absorb_json(content, fence, content.companions):
            return
    elif name == "jcs":
        content.jcs_blocks.append("".join(fence.lines))
        return
    elif name.endswith("_hex") or name.endswith("_bytes"):
        blob = "".join(line.strip() for line in fence.lines)
        if _HEX_LINE_RE.match(blob or "x"):
            content.hex_blobs.append(
                HexBlob(hex=blob.lower(), intro=fence.intro, line_no=fence.line_no, name=name)
            )
            return
    declared = fence.lang.lower() in ("json", "jsonc")
    looks_like_json = fence.text.lstrip().startswith(("{", "["))
    unwrapped = not _CANONICAL_INTRO_RE.search(fence.intro)
    if declared or (looks_like_json and unwrapped):
        if _absorb_json(content, fence, content.objects):
            return
        if declared:
            content.warnings.append(f"line {fence.line_no}: json block did not parse")
            return
    for paragraph in _paragraphs(fence.lines):
        _absorb_paragraph(content, paragraph, fence)


def _absorb_json(content: Content, fence: Fence, sink: list[Any]) -> bool:
    try:
        sink.append(json.loads(fence.text))
    except json.JSONDecodeError:
        return False
    return True


def _absorb_paragraph(content: Content, paragraph: list[str], fence: Fence) -> None:
    stripped = [line.strip() for line in paragraph]
    if all(_HEX_LINE_RE.match(line) for line in stripped):
        blob = "".join(stripped)
        if len(blob) >= 16 and len(blob) % 2 == 0:
            content.hex_blobs.append(
                HexBlob(
                    hex=blob.lower(),
                    intro=fence.intro,
                    line_no=fence.line_no,
                    name=fence.name,
                )
            )
            return
    if stripped[0].startswith('{"'):
        content.jcs_blocks.append("".join(paragraph))
        return
    for line in paragraph:
        if line[:1].isspace():
            continue
        match = _FIELD_RE.match(line.rstrip())
        if match:
            key = _norm_field(match.group(1))
            value = match.group(2).strip()
            halves = re.split(r"\s{2,}", value, maxsplit=1)
            if len(halves) == 2:
                value = halves[0].strip()
                content.annotations.setdefault(key, halves[1].strip())
            value = re.sub(r"^=\s*", "", value)
            content.fields.setdefault(key, value)
            continue
        text = line.strip()
        content.text_lines.append(text)
        if len(text) >= 8 and not re.search(r"\s", text):
            content.tokens.append(text)


def _fill(content: Content, items: Sequence[_Item]) -> None:
    """Populate a region from the items that belong to it."""
    body: list[str] = []
    intro = ""
    pending = ""
    for item in items:
        if item.kind == "text":
            body.append(item.text)
            if item.text.strip():
                intro = item.text.strip()
        elif item.kind == "heading":
            body.append("#" * item.level + " " + item.text)
            intro = item.text.strip()
        elif item.kind == "marker":
            if item.name == "field":
                pending = _norm_field(item.text)
        elif item.kind == "endmarker":
            continue
        else:
            fence = Fence(
                lang=item.lang,
                text="\n".join(item.lines),
                line_no=item.line_no,
                intro=intro,
                name=pending,
            )
            content.fences.append(fence)
            body.append("```" + item.lang)
            body.extend(item.lines)
            body.append("```")
            _absorb_fence(content, fence)
            pending = ""
            intro = ""
    content.body = "\n".join(body)
    for table in _parse_tables(items):
        content.tables.append(table)


# --------------------------------------------------------------------------
# tables
# --------------------------------------------------------------------------


def _parse_tables(items: Sequence[_Item]) -> list[Table]:
    tables: list[Table] = []
    rows: list[list[str]] = []
    start = 0
    name = ""
    pending = ""
    for item in items:
        if item.kind == "marker" and item.name == "field":
            pending = _norm_field(item.text)
            continue
        if item.kind == "text" and item.text.strip().startswith("|"):
            if not rows:
                start = item.line_no
                name = pending
            cells = [_clean_cell(c) for c in _TABLE_SPLIT_RE.split(item.text.strip())]
            if cells and not cells[0]:
                cells = cells[1:]
            if cells and not cells[-1]:
                cells = cells[:-1]
            rows.append(cells)
            continue
        if rows:
            table = _finish_table(rows, start, name)
            if table is not None:
                tables.append(table)
            rows, name = [], ""
            pending = ""
        elif item.kind == "fence":
            pending = ""
    if rows:
        table = _finish_table(rows, start, name)
        if table is not None:
            tables.append(table)
    return tables


def _finish_table(rows: list[list[str]], line_no: int, name: str) -> Table | None:
    if len(rows) < 2:
        return None
    headers = rows[0]
    if not all(_SEPARATOR_CELL_RE.match(c) for c in rows[1] if c):
        return None
    body = []
    for raw in rows[2:]:
        cells = list(raw) + [""] * (len(headers) - len(raw))
        body.append({headers[i]: cells[i] for i in range(len(headers))})
    return Table(headers=tuple(headers), rows=tuple(body), line_no=line_no, name=name)


_HEADER_HINTS: dict[str, tuple[str, ...]] = {
    "role": ("role",),
    "label": ("published label", "label"),
    "public_key": ("public key",),
    "fingerprint": ("fingerprint", "fpr"),
    "identity": ("identity",),
    "ain": ("ain",),
    "issuer": ("issuer",),
    "vector": ("vector",),
    "description": ("what it is", "description"),
    "tag": ("tag",),
    "appendix": ("appendix",),
    "result": ("result",),
    "check": ("check",),
    "detail": ("detail",),
}


def _column_for(table: Table, name: str, position: int) -> str | None:
    """Find the header a target name refers to, falling back to position."""
    for hint in _HEADER_HINTS.get(name, (name,)):
        for header in table.headers:
            if hint in header.lower():
                return header
    return table.headers[position] if position < len(table.headers) else None


def _remap(table: Table, names: Sequence[str]) -> list[dict[str, str]]:
    """Project a table onto stable key names, matching headers by content."""
    columns = {name: _column_for(table, name, i) for i, name in enumerate(names)}
    out: list[dict[str, str]] = []
    for row in table.rows:
        mapped = {
            name: row.get(column, "") for name, column in columns.items() if column
        }
        mapped["_raw"] = " | ".join(row[h] for h in table.headers)
        out.append(mapped)
    return out


def _classify_tables(tables: Sequence[Table]) -> dict[str, list[dict[str, str]]]:
    """Pick out the cast, the identities, the index and the report."""
    out: dict[str, list[dict[str, str]]] = {
        "key_material": [],
        "x25519_keys": [],
        "identities": [],
        "index": [],
        "report": [],
    }
    for table in tables:
        head = table.header_text
        name = table.name
        if name == "key_table" or ("fingerprint" in head and "public key" in head):
            out["key_material"].extend(_remap(table, ("role", "label", "public_key", "fingerprint")))
        elif name == "dh_table" or "x25519 public key" in head:
            out["x25519_keys"].extend(_remap(table, ("role", "label", "public_key")))
        elif name == "identity_table" or ("ain" in head and "issuer" in head and "identity" in head):
            out["identities"].extend(_remap(table, ("identity", "ain", "issuer")))
        elif name == "vector_index" or head.startswith("vector | what it is"):
            out["index"].extend(_remap(table, ("vector", "description", "tag", "appendix")))
        elif name == "report" or head.startswith("result | check"):
            out["report"].extend(_remap(table, ("result", "check", "detail")))
    return out


# --------------------------------------------------------------------------
# parsing — marker-driven, with a heading-driven fallback
# --------------------------------------------------------------------------


def _parse(text: str, path: Path | None) -> VectorSet:
    items = _tokenize(text)
    tables = _parse_tables(items)
    classified = _classify_tables(tables)
    named_tables = {t.name: t for t in tables if t.name}

    warnings: list[str] = []
    duplicates: list[str] = []
    vectors = _parse_marked(items, warnings, duplicates)
    marked = bool(vectors)
    if not marked:
        vectors = _parse_headings(items, warnings, duplicates)
        warnings.append("no <!-- vector: --> markers found; parsed by heading")
    _apply_index_tags(vectors, classified["index"])

    return VectorSet(
        vectors,
        path=path,
        text=text,
        tables=tables,
        named_tables=named_tables,
        key_material=classified["key_material"],
        x25519_keys=classified["x25519_keys"],
        identities=classified["identities"],
        index=classified["index"],
        report=classified["report"],
        warnings=warnings,
        duplicates=duplicates,
        marked=marked,
    )


def _apply_index_tags(vectors: dict[str, Vector], index: Sequence[dict[str, str]]) -> None:
    """Fill a missing tag from the file's own index, then from a sub-part."""
    from_index: dict[str, str | None] = {}
    for row in index:
        identity = _vector_id_of(row.get("vector", ""))
        if identity:
            from_index[identity[0]] = _clean_scalar(row.get("tag"))
    for vector_id, vector in vectors.items():
        if vector.tag:
            continue
        vector.tag = from_index.get(vector_id) or next(
            (p.get("tag") for p in vector.parts if p.get("tag")), None
        )


def _parse_marked(
    items: Sequence[_Item], warnings: list[str], duplicates: list[str]
) -> dict[str, Vector]:
    """Parse regions delimited by the generator's HTML-comment markers."""
    vectors: dict[str, Vector] = {}
    regions: list[tuple[str, int, list[_Item], list[tuple[str, str, int, list[_Item]]]]] = []
    open_vector: tuple[str, int, list[_Item], list] | None = None
    open_part: tuple[str, str, int, list[_Item]] | None = None

    for item in items:
        if item.kind == "marker" and item.name == "vector":
            if open_vector is not None:
                regions.append(open_vector)  # type: ignore[arg-type]
            open_vector = (item.text.strip(), item.line_no, [], [])
            open_part = None
            continue
        if open_vector is None:
            continue
        if item.kind == "endmarker" and item.name == "vector":
            regions.append(open_vector)  # type: ignore[arg-type]
            open_vector = None
            open_part = None
            continue
        if item.kind == "marker" and item.name in _PART_MARKERS:
            open_part = (item.text.strip(), item.name, item.line_no, [])
            open_vector[3].append(open_part)
            continue
        if open_part is not None:
            open_part[3].append(item)
        else:
            open_vector[2].append(item)
    if open_vector is not None:
        regions.append(open_vector)  # type: ignore[arg-type]

    for raw_id, line_no, own_items, part_regions in regions:
        identity = _vector_id_of(raw_id)
        if identity is None:
            warnings.append(f"line {line_no}: unrecognised vector id {raw_id!r}")
            continue
        vector_id, number, suffix = identity
        heading = next((i.text for i in own_items if i.kind == "heading"), raw_id)
        vector = Vector(
            id=vector_id,
            number=number,
            suffix=suffix,
            label=_label_after_id(heading),
            heading=heading,
            line_no=line_no,
        )
        _fill(vector, own_items)
        for part_id, kind, part_line, part_items in part_regions:
            part_heading = next((i.text for i in part_items if i.kind == "heading"), part_id)
            part = Part(
                id=_norm_vector_id(part_id),
                kind=kind,
                parent=vector_id,
                label=part_heading,
                line_no=part_line,
            )
            _fill(part, part_items)
            vector.parts.append(part)
        _finish_vector(vector)
        _register(vectors, vector, warnings, duplicates)
    return vectors


def _parse_headings(
    items: Sequence[_Item], warnings: list[str], duplicates: list[str]
) -> dict[str, Vector]:
    """Fallback: locate vectors by identifier at the head of a heading."""
    vectors: dict[str, Vector] = {}
    sections: list[list[_Item]] = []
    current: list[_Item] = []
    for item in items:
        if item.kind == "heading" and item.level <= 3:
            if current:
                sections.append(current)
            current = [item]
        else:
            current.append(item)
    if current:
        sections.append(current)

    for section in sections:
        if not section or section[0].kind != "heading":
            continue
        head = section[0]
        identity = _vector_id_of(head.text)
        if identity is None:
            continue
        vector_id, number, suffix = identity
        units = _split_units(section[1:])
        vector = Vector(
            id=vector_id,
            number=number,
            suffix=suffix,
            label=_label_after_id(head.text),
            heading=head.text,
            line_no=head.line_no,
        )
        _fill(vector, units[0][1] if units else [])
        for label, unit_items in units[1:]:
            sub_identity = _vector_id_of(label)
            if sub_identity is not None and sub_identity[0] != vector_id:
                sub = Vector(
                    id=sub_identity[0],
                    number=sub_identity[1],
                    suffix=sub_identity[2],
                    label=_label_after_id(label),
                    heading=label,
                    line_no=unit_items[0].line_no if unit_items else head.line_no,
                )
                _fill(sub, unit_items)
                _finish_vector(sub)
                _register(vectors, sub, warnings, duplicates)
                continue
            part = Part(
                id=f"{vector_id}.{len(vector.parts)}",
                kind="part",
                parent=vector_id,
                label=label,
                line_no=unit_items[0].line_no if unit_items else head.line_no,
            )
            _fill(part, unit_items)
            vector.parts.append(part)
            if not suffix and _NEGATIVE_RE.search(label):
                alias_id = f"{vector_id}-neg"
                if alias_id not in vectors:
                    alias = Vector(
                        id=alias_id,
                        number=number,
                        suffix="-neg",
                        label=part.label,
                        heading=label,
                        line_no=part.line_no,
                        body=part.body,
                        fences=list(part.fences),
                        objects=list(part.objects),
                        fields=dict(part.fields),
                        annotations=dict(part.annotations),
                        hex_blobs=list(part.hex_blobs),
                        jcs_blocks=list(part.jcs_blocks),
                        text_lines=list(part.text_lines),
                        tokens=list(part.tokens),
                    )
                    _finish_vector(alias)
                    _register(vectors, alias, warnings, duplicates)
        _finish_vector(vector)
        _register(vectors, vector, warnings, duplicates)
    return vectors


def _split_units(items: Sequence[_Item]) -> list[tuple[str, list[_Item]]]:
    """Split a section at deeper headings and at bold inline labels."""
    units: list[tuple[str, list[_Item]]] = [("", [])]
    for item in items:
        if item.kind == "heading":
            units.append((item.text, [item]))
            continue
        if item.kind == "text":
            label = _BOLD_LABEL_RE.match(item.text.strip())
            if label and units[-1][1]:
                units.append((label.group(1).strip(), [item]))
                continue
        units[-1][1].append(item)
    return [unit for unit in units if unit[1] or unit[0]]


def _finish_vector(vector: Vector) -> None:
    vector.tag = _clean_scalar(vector.get("tag")) or _clean_scalar(vector.get("label"))
    if vector.tag is None:
        match = _TAG_RE.search(vector.body) or _LABEL_RE.search(vector.body)
        vector.tag = match.group(1) if match else None
    signer = vector.get("signer") or vector.get("signer_label")
    if signer is None:
        match = _SIGNER_RE.search(vector.body)
        signer = match.group(1).strip() if match else None
    vector.signer = _clean_scalar(signer)
    for part in vector.parts:
        if not part.get("tag") and vector.tag:
            part.fields.setdefault("tag", vector.tag)


def _register(
    vectors: dict[str, Vector], vector: Vector, warnings: list[str], duplicates: list[str]
) -> None:
    """Keep the richer of two vectors sharing an id, and record the clash."""
    existing = vectors.get(vector.id)
    if existing is None:
        vectors[vector.id] = vector
        return
    duplicates.append(vector.id)
    warnings.append(
        f"{vector.id} is published twice (lines {existing.line_no} and {vector.line_no})"
    )
    if _weight(vector) > _weight(existing):
        vectors[vector.id] = vector


def _weight(vector: Vector) -> int:
    return (
        len(vector.fences) * 10
        + len(vector.objects) * 5
        + len(vector.parts) * 5
        + len(vector.fields)
    )


# --------------------------------------------------------------------------
# public entry points
# --------------------------------------------------------------------------


@functools.lru_cache(maxsize=8)
def _load_cached(path_str: str, stamp: tuple[float, int]) -> VectorSet:
    path = Path(path_str)
    return _parse(path.read_text(encoding="utf-8"), path)


def load_vectors(path: str | os.PathLike[str] | None = None) -> VectorSet:
    """Parse the published vector file into a mapping of id to vector.

    Returns an empty :class:`VectorSet` when the file cannot be found, so a
    caller can tell "not published" from "wrong". The parse is cached on the
    file's size and modification time, so a regenerated file is picked up on
    the next call.
    """
    resolved = resolve_path(path)
    if resolved is None:
        return VectorSet({}, path=None)
    stat = resolved.stat()
    return _load_cached(str(resolved), (stat.st_mtime, stat.st_size))


def get(vector_id: str, path: str | os.PathLike[str] | None = None) -> Vector | Part:
    """Return one vector or part, raising :class:`VectorNotFound` if absent."""
    return load_vectors(path).require(vector_id)


def has(vector_id: str, path: str | os.PathLike[str] | None = None) -> bool:
    """Whether the paper currently publishes ``vector_id``."""
    return load_vectors(path).has_vector(vector_id)


def skip_if_missing(
    vector_id: str | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
    requires: Iterable[str] = (),
) -> Any:
    """Return the vector (or the whole set), skipping the test when absent.

    ``requires`` names attributes or published scalars the test depends on; a
    vector that does not carry one of them yields a skip rather than a
    failure, so an unpublished value can never be mistaken for a pass.
    """
    import pytest

    vectors = load_vectors(path)
    if vectors.path is None:
        pytest.skip(
            f"{_FILENAME} not found; set {VECTORS_ENV_VAR} to the published vector file"
        )
    if vector_id is None:
        return vectors
    vector = vectors.lookup(vector_id)
    if vector is None:
        pytest.skip(f"vector {vector_id} is not published in {vectors.path}")
    missing = [name for name in requires if _absent(vector, name)]
    if missing:
        pytest.skip(
            f"vector {vector_id} does not publish {', '.join(missing)} in {vectors.path}"
        )
    return vector


def _absent(vector: Content, name: str) -> bool:
    value = getattr(vector, name, None)
    if value is None:
        value = vector.get(name)
    if value is None:
        return True
    return isinstance(value, (list, dict, str, bytes)) and len(value) == 0


def describe(path: str | os.PathLike[str] | None = None) -> str:
    """A one-paragraph summary of what the loader found, for test output."""
    vectors = load_vectors(path)
    if vectors.path is None:
        return f"{_FILENAME}: not found (set {VECTORS_ENV_VAR} to point at it)"
    numbered = vectors.numbered
    variants = vectors.variants
    with_hex = [v for v in vectors.values() if v.signing_bytes_hex]
    parts = sum(len(v.parts) for v in vectors.values())
    signed_parts = sum(1 for v in vectors.values() for p in v.parts if p.signature)
    span = f"V{numbered[0].number}-V{numbered[-1].number}" if numbered else "none"
    return (
        f"{vectors.path}\n"
        f"  structure      : {'markers' if vectors.marked else 'headings (fallback)'}\n"
        f"  numbered       : {len(numbered)} ({span})\n"
        f"  variants       : {len(variants)} ({', '.join(v.id for v in variants) or 'none'})\n"
        f"  sub-parts      : {parts} ({signed_parts} signed)\n"
        f"  signing bytes  : {len(with_hex)} vectors\n"
        f"  signatures     : {len(vectors.signed)} vectors\n"
        f"  key material   : {len(vectors.key_material)} ed25519, "
        f"{len(vectors.x25519_keys)} x25519, {len(vectors.identities)} identities\n"
        f"  index rows     : {len(vectors.index)}\n"
        f"  report         : {len(vectors.report)} rows, {len(vectors.failures)} not PASS\n"
        f"  parse warnings : {len(vectors.warnings)}"
    )


if __name__ == "__main__":  # pragma: no cover - manual inspection
    print(describe())
    for item in load_vectors().values():
        parts = f" +{len(item.parts)} parts" if item.parts else ""
        print(
            f"  {item.id:<8} tag={str(item.tag):<26} "
            f"obj={'y' if item.objects else '-'} "
            f"hex={'y' if item.signing_bytes_hex else '-'} "
            f"sig={'y' if item.signature else '-'}{parts}  {item.label[:44]}"
        )
