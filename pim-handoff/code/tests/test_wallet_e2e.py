"""
End-to-end: the wallet talking to a node over real HTTP.

The Python client here mimics the browser exactly — same code
normalisation, same canonical JSON for the device signature, same
encodings. If these pass and the browser fails, the difference is in the
JavaScript, not the contract.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

WALLET_DIR = Path(__file__).resolve().parents[1] / "wallet"


def _load_server_module():
    spec = importlib.util.spec_from_file_location("wallet_server", WALLET_DIR / "server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def node(tmp_path):
    """A running dev node on a random port, with all state in tmp_path."""
    server_mod = _load_server_module()
    server_mod.STATE = tmp_path
    server_mod.PATHS = {
        "claim_dir": tmp_path / "claims",
        "citizen_registry": tmp_path / "citizens.json",
        "session_dir": tmp_path / "sessions",
        "private_key_path": tmp_path / "system_private.key",
        "ain_registry_path": tmp_path / "ain_registry.json",
        "ledger_dir": tmp_path / "ledger",
    }
    server_mod._ensure_system_key()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()


def call(base, path, body=None):
    url = f"{base}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method="POST" if data else "GET",
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, json.loads(res.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


class BrowserWallet:
    """Mirrors what index.html does, using the same byte formats."""

    def __init__(self):
        self.root = Ed25519PrivateKey.generate()
        self.device = Ed25519PrivateKey.generate()
        self.device_id = "11111111-2222-4333-8444-555555555555"
        self.device_added_at = "2026-07-30T12:00:00.000Z"

    @staticmethod
    def _pub(key) -> str:
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return "ed25519:" + base64.b64encode(raw).decode()

    @property
    def root_public_key(self) -> str:
        return self._pub(self.root)

    @property
    def device_public_key(self) -> str:
        return self._pub(self.device)

    @staticmethod
    def normalize_code(text: str) -> str:
        alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        raw = "".join(c for c in text.upper() if c in alphabet)
        assert len(raw) == 12, f"expected 12 significant chars, got {len(raw)}"
        return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"

    def device_signing_bytes(self) -> bytes:
        """What JSON.stringify({added_at, id, public_key}) produces."""
        return json.dumps(
            {
                "added_at": self.device_added_at,
                "id": self.device_id,
                "public_key": self.device_public_key,
            },
            separators=(",", ":"),
        ).encode()

    def claim_body(self, code: str) -> dict:
        normalized = self.normalize_code(code)
        return {
            "code": normalized,
            "root_public_key": self.root_public_key,
            "signature": self.root.sign(normalized.encode()).hex(),
            "device_id": self.device_id,
            "device_public_key": self.device_public_key,
            "device_added_at": self.device_added_at,
            "device_root_signature": self.root.sign(self.device_signing_bytes()).hex(),
            "device_label": "Ben's phone",
        }


# ---------------------------------------------------------------------------

def test_full_claim_over_http(node):
    status, minted = call(node, "/dev/claim", {"handle": "pirateben", "role": "member"})
    assert status == 200, minted
    code = minted["code"]

    wallet = BrowserWallet()
    status, card = call(node, "/identity/claim", wallet.claim_body(code))
    assert status == 200, card

    assert card["ain"].startswith("AIDA-")
    assert card["username"] == "pirateben"
    assert card["kind"] == "human"
    assert "pim_message" in card["capabilities"]["can"]
    assert len(card["devices"]) == 1
    assert card["devices"][0]["label"] == "Ben's phone"
    assert card["fingerprint"]


def test_device_canonical_json_matches_the_python_model(node):
    """
    The browser builds the device signing bytes by hand. If that string
    ever drifts from Device.signing_bytes(), every device silently fails
    to verify — so pin it here.
    """
    from identity.model import Device

    wallet = BrowserWallet()
    model_bytes = Device(
        id=wallet.device_id,
        label="ignored — deliberately excluded from the signature",
        public_key=wallet.device_public_key,
        added_at=wallet.device_added_at,
    ).signing_bytes()

    assert wallet.device_signing_bytes() == model_bytes


def test_code_accepted_without_hyphens(node):
    """The wallet normalises before signing, so sloppy paste must work."""
    _, minted = call(node, "/dev/claim", {"handle": "sloppy", "role": "member"})
    wallet = BrowserWallet()
    body = wallet.claim_body(minted["code"].replace("-", "").lower())
    status, card = call(node, "/identity/claim", body)
    assert status == 200, card


def test_lookup_returns_public_record_only(node):
    _, minted = call(node, "/dev/claim", {"handle": "pirateben", "role": "member"})
    wallet = BrowserWallet()
    _, card = call(node, "/identity/claim", wallet.claim_body(minted["code"]))

    status, record = call(node, f"/identity/lookup/{card['ain']}")
    assert status == 200, record
    assert record["ain"] == card["ain"]
    assert record["public_key"] == wallet.root_public_key
    assert record["devices"][0]["public_key"] == wallet.device_public_key

    blob = json.dumps(record)
    for secret in ("session_id", "capabilities", "email", "Ben's phone"):
        assert secret not in blob, f"public record leaked {secret}"


def test_ledger_endpoint_reports_a_valid_chain(node):
    _, minted = call(node, "/dev/claim", {"handle": "pirateben", "role": "member"})
    wallet = BrowserWallet()
    _, card = call(node, "/identity/claim", wallet.claim_body(minted["code"]))

    status, chain = call(node, f"/identity/ledger/{card['ain']}")
    assert status == 200
    assert chain["valid"] is True
    events = [b["event"] for b in chain["blocks"]]
    assert "card_claimed" in events and "device_added" in events


def test_replayed_code_is_refused_over_http(node):
    _, minted = call(node, "/dev/claim", {"handle": "pirateben", "role": "member"})
    wallet = BrowserWallet()
    body = wallet.claim_body(minted["code"])

    assert call(node, "/identity/claim", body)[0] == 200
    status, err = call(node, "/identity/claim", body)
    assert status == 400 and "not found" in err["error"]


def test_stolen_code_with_attacker_key_is_refused(node):
    """Someone who sees the DM still cannot bind their own key to it."""
    _, minted = call(node, "/dev/claim", {"handle": "pirateben", "role": "member"})
    victim, attacker = BrowserWallet(), BrowserWallet()

    body = victim.claim_body(minted["code"])
    body["signature"] = attacker.root.sign(
        BrowserWallet.normalize_code(minted["code"]).encode()).hex()

    status, err = call(node, "/identity/claim", body)
    assert status == 400 and "signature" in err["error"]


def test_guest_role_gets_no_pim_capability(node):
    _, minted = call(node, "/dev/claim", {"handle": "newbie", "role": "guest"})
    wallet = BrowserWallet()
    _, card = call(node, "/identity/claim", wallet.claim_body(minted["code"]))
    assert card["capabilities"]["can"] == []


def test_bad_ain_is_rejected_by_lookup(node):
    assert call(node, "/identity/lookup/AIDA-XXXX")[0] == 400
    assert call(node, "/identity/lookup/AIDA-0000-0000-0000-0")[0] in (400, 404)


def test_wallet_page_is_served(node):
    with urllib.request.urlopen(f"{node}/", timeout=10) as res:
        html = res.read().decode()
    assert res.status == 200
    assert "PIM Wallet" in html
    assert "Ed25519" in html


def test_install_assets_are_served(node):
    """Without these the app opens in a tab instead of installing."""
    expected = {
        "/manifest.webmanifest": "application/manifest+json",
        "/icon.svg": "image/svg+xml",
        "/icon-192.png": "image/png",
        "/icon-512.png": "image/png",
        "/icon-180.png": "image/png",
    }
    for path, ctype in expected.items():
        with urllib.request.urlopen(f"{node}{path}", timeout=10) as res:
            assert res.status == 200, path
            assert res.headers["Content-Type"] == ctype, path
            assert len(res.read()) > 200, f"{path} looks empty"


def test_manifest_is_installable(node):
    with urllib.request.urlopen(f"{node}/manifest.webmanifest", timeout=10) as res:
        manifest = json.loads(res.read())
    assert manifest["display"] == "standalone"
    assert manifest["start_url"] == "/"
    sizes = {i["sizes"] for i in manifest["icons"]}
    assert "192x192" in sizes and "512x512" in sizes, "Android needs both"
    assert any(i.get("purpose") == "maskable" for i in manifest["icons"])


def test_server_serves_nothing_it_was_not_asked_to(node):
    """The static allow-list must not become a file server."""
    for path in ("/server.py", "/make_icons.py", "/.devstate/citizens.json",
                 "/..%2fserver.py"):
        status, _ = call(node, path)
        assert status == 404, f"{path} should not be reachable, got {status}"
