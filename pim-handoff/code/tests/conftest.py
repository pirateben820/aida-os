"""
Shared test fixtures.

Every fixture redirects the identity system's hardcoded Linux paths
(/etc/aida, /run/aida, /var/lib/aida) into a pytest tmp_path. Nothing in
this suite touches anything outside its temp directory.
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


class Wallet:
    """A stand-in for the browser wallet: holds a key, signs things."""

    def __init__(self, label: str = "test wallet"):
        self._key = Ed25519PrivateKey.generate()
        self.label = label

    @property
    def public_key(self) -> str:
        raw = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return "ed25519:" + base64.b64encode(raw).decode()

    def sign(self, data: bytes) -> str:
        return self._key.sign(data).hex()


@pytest.fixture
def wallet() -> Wallet:
    return Wallet()


@pytest.fixture
def other_wallet() -> Wallet:
    """A second, unrelated wallet — the attacker in most of these tests."""
    return Wallet("attacker")


@pytest.fixture
def paths(tmp_path: Path) -> dict:
    """Every filesystem location the identity system writes to."""
    return {
        "session_dir": tmp_path / "sessions",
        "claim_dir": tmp_path / "claims",
        "ledger_dir": tmp_path / "ledger",
        "citizen_registry": tmp_path / "citizens.json",
        "ain_registry_path": tmp_path / "ain_registry.json",
        "private_key_path": tmp_path / "system_private.key",
        "public_key_path": tmp_path / "system_public.key",
    }


@pytest.fixture
def system_keys(paths: dict) -> dict:
    """
    A real Ed25519 system keypair on disk, in the PEM format issuer and
    verify expect. Without this the code silently uses the HMAC dev
    fallback, so this fixture is what exercises real signing at all.
    """
    key = Ed25519PrivateKey.generate()
    paths["private_key_path"].parent.mkdir(parents=True, exist_ok=True)
    paths["private_key_path"].write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    paths["public_key_path"].write_bytes(
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    return paths


@pytest.fixture
def claim_args(paths: dict) -> dict:
    """The path kwargs shared by claim.create_claim and claim.redeem."""
    return {
        "claim_dir": paths["claim_dir"],
        "citizen_registry": paths["citizen_registry"],
    }


@pytest.fixture
def redeem_args(paths: dict) -> dict:
    return {
        "claim_dir": paths["claim_dir"],
        "citizen_registry": paths["citizen_registry"],
        "session_dir": paths["session_dir"],
        "private_key_path": paths["private_key_path"],
        "ain_registry_path": paths["ain_registry_path"],
        "ledger_dir": paths["ledger_dir"],
    }
