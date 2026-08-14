"""
Shared test bootstrap.

Puts the package root on sys.path and reports which optional
dependencies are installed. Named with a leading underscore so
`unittest discover` does not collect it as a test module.

The suite is split so that the parts which need nothing but the stdlib
— AIN derivation, canonical bytes, the instance log, the SQLite
boundary — always run. A bare checkout without pydantic or
`cryptography` still gets a meaningful signal instead of a pile of
import errors.
"""
import os
import sys
import unittest

ID_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ID_ROOT not in sys.path:
    sys.path.insert(0, ID_ROOT)

try:
    import pydantic  # noqa: F401
    HAVE_PYDANTIC = True
except ImportError:
    HAVE_PYDANTIC = False

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

HAVE_FULL = HAVE_PYDANTIC and HAVE_CRYPTO

requires_full = unittest.skipUnless(
    HAVE_FULL,
    "needs pydantic + cryptography — install with: pip install -e '.[full]'",
)

requires_pydantic = unittest.skipUnless(HAVE_PYDANTIC, "needs pydantic")
