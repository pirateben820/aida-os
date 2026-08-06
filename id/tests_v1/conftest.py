"""
Test configuration for the AIDA-ID v1 package.

Puts `id/` on the path so `aida_id` imports as a package without an install
step, exactly as the v0 suite does for `identity`, and puts this directory on
the path so `vectors` imports as a plain module. Nothing here touches the
v0 system.

Two things every test gets:

* `store_root` — an isolated temporary directory, exported under every
  spelling a store module might read, and used as the home directory for the
  duration of the test. It is autouse, so a module that falls back to a
  default location still cannot write outside its own tmp_path.
* the vector fixtures — the published conformance set, loaded at runtime from
  `VECTORS.md`. No value from that file is ever written down here; a vector
  the paper has not published yet produces a skip, never a pass.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PACKAGE_ROOT = str(Path(__file__).resolve().parents[1])
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

_SUITE_ROOT = str(Path(__file__).resolve().parent)
if _SUITE_ROOT not in sys.path:
    sys.path.insert(0, _SUITE_ROOT)

import vectors as vectors_module  # noqa: E402  (path setup must come first)

STORE_ROOT_ENV_VARS = (
    "AIDA_ID_HOME",
    "AIDA_ID_ROOT",
    "AIDA_ID_STORE_ROOT",
    "AIDA_ID_DATA_DIR",
)
"""Every spelling a store may read for its root directory.

The specification requires a configurable root with no compiled-in POSIX
path. The fixture exports all of these so a store that honours any one of
them lands inside the test's own directory.
"""

_HOME_ENV_VARS = ("HOME", "USERPROFILE", "XDG_DATA_HOME", "XDG_CONFIG_HOME")


# --------------------------------------------------------------------------
# isolation
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def store_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An isolated store root for one test; nothing escapes it."""
    root = tmp_path / "aida-id"
    root.mkdir(parents=True, exist_ok=True)
    for name in STORE_ROOT_ENV_VARS:
        monkeypatch.setenv(name, str(root))
    for name in _HOME_ENV_VARS:
        monkeypatch.setenv(name, str(tmp_path / "home"))
    (tmp_path / "home").mkdir(parents=True, exist_ok=True)
    return root


# --------------------------------------------------------------------------
# the published vector set
# --------------------------------------------------------------------------


@pytest.fixture(scope="session")
def published() -> vectors_module.VectorSet:
    """The whole parsed vector set, empty when the paper is not present."""
    return vectors_module.load_vectors()


@pytest.fixture
def vector_set(published: vectors_module.VectorSet) -> vectors_module.VectorSet:
    """The vector set, skipping the test when the vector file is absent.

    Named `vector_set` rather than `vectors` so it cannot shadow the
    `vectors` module in a test that imports it directly.
    """
    if published.path is None:
        pytest.skip(
            "VECTORS.md not found; set "
            f"{vectors_module.VECTORS_ENV_VAR} to the published vector file"
        )
    return published


@pytest.fixture
def vector():
    """Factory: ``vector("V3", requires=("signing_bytes",))``, else skip."""

    def _vector(vector_id: str, *, requires=()):
        return vectors_module.skip_if_missing(vector_id, requires=requires)

    return _vector


@pytest.fixture(scope="session")
def vectors_path(published: vectors_module.VectorSet) -> Path | None:
    """Where the vector set was loaded from, for diagnostics."""
    return published.path


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------


def pytest_report_header(config) -> str:
    """One line at the top of the run naming the vector set in use."""
    loaded = vectors_module.load_vectors()
    if loaded.path is None:
        return f"aida-id vectors: not found (set {vectors_module.VECTORS_ENV_VAR})"
    return (
        f"aida-id vectors: {loaded.path} "
        f"({len(loaded.numbered)} numbered, {len(loaded.variants)} variants, "
        f"{len(loaded.report)} generator checks, "
        f"{len(loaded.warnings)} parse warnings)"
    )
