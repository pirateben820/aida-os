"""
Dev node for the wallet — stdlib only, no dependencies beyond aida-id.

This is NOT the real node. `aidad` owns the production endpoints. This
exists so the wallet can be developed and tested end to end without
standing up the whole daemon, and so the claim flow has something real
to talk to.

    python id/wallet/server.py            # http://127.0.0.1:8421

State goes under id/wallet/.devstate/ — never /var or /run, so it is
safe to run on any machine and safe to delete.

Endpoints
---------
GET  /                          the wallet app
POST /dev/claim                 stands in for the Discord bot: mints a code
POST /identity/claim            wallet redeems a code -> a card
GET  /identity/lookup/{ain}     public record (what a roster reads)
GET  /identity/ledger/{ain}     the full hash chain
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from identity import ain as ain_mod
from identity import claim as claim_mod
from identity import ledger as ledger_mod
from identity.model import CapabilityGrant

STATE = HERE / ".devstate"
PATHS = {
    "claim_dir": STATE / "claims",
    "citizen_registry": STATE / "citizens.json",
    "session_dir": STATE / "sessions",
    "private_key_path": STATE / "system_private.key",
    "ain_registry_path": STATE / "ain_registry.json",
    "ledger_dir": STATE / "ledger",
}

# Static assets for the installable-app side. Explicit allow-list rather
# than a static file handler — this server sits next to identity
# endpoints and has no business serving anything it was not asked to.
STATIC = {
    "manifest.webmanifest": "application/manifest+json",
    "icon.svg": "image/svg+xml",
    "icon-192.png": "image/png",
    "icon-512.png": "image/png",
    "icon-180.png": "image/png",
}

# Discord roles -> what the card is granted. This is the "if roles and
# level" decision, and it lives with whatever knows the roles.
ROLE_GRANTS = {
    "member": CapabilityGrant(can=["pim_message"]),
    "guest": CapabilityGrant(),
}


def _ensure_system_key() -> None:
    """Generate a dev system keypair once, so signatures are real Ed25519."""
    if PATHS["private_key_path"].exists():
        return
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding, NoEncryption, PrivateFormat, PublicFormat,
        )
    except ImportError:
        print('!! cryptography missing — signatures will use the HMAC dev stub.')
        print('   pip install -e "./id[full]"')
        return
    STATE.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    PATHS["private_key_path"].write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    (STATE / "system_public.key").write_bytes(
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    print(f"   generated dev system keypair in {STATE}")


def _find_card(ain: str) -> dict | None:
    """Look up an issued card by AIN across the dev session files."""
    from identity.model import IdentityFile
    if not PATHS["session_dir"].exists():
        return None
    for p in sorted(PATHS["session_dir"].glob("*.id"), reverse=True):
        try:
            card = IdentityFile.from_file(p)
        except Exception:
            continue
        if card.payload.ain == ain:
            return card.public_record()
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "aida-wallet-dev"

    # -- plumbing ---------------------------------------------------------
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, indent=2).encode(), "application/json")

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        return json.loads(self.rfile.read(length) or b"{}")

    def log_message(self, fmt, *args):
        print(f"  {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")

    # -- routes -----------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]

        if path in ("/", "/index.html"):
            page = HERE / "index.html"
            if not page.exists():
                return self._json(404, {"error": "index.html missing"})
            return self._send(200, page.read_bytes(), "text/html; charset=utf-8")

        if path.lstrip("/") in STATIC:
            name = path.lstrip("/")
            asset = HERE / name
            if not asset.exists():
                hint = " — run: python id/wallet/make_icons.py" if name.endswith(".png") else ""
                return self._json(404, {"error": f"{name} missing{hint}"})
            return self._send(200, asset.read_bytes(), STATIC[name])

        if path.startswith("/identity/lookup/"):
            raw = path.rsplit("/", 1)[-1]
            try:
                a = ain_mod.normalize(raw)
            except Exception:
                return self._json(400, {"error": "malformed AIN"})
            if not ain_mod.validate(a):
                return self._json(400, {"error": "AIN checksum failed"})
            record = _find_card(a)
            if record is None:
                return self._json(404, {"error": "no such AIN"})
            return self._json(200, record)

        if path.startswith("/identity/ledger/"):
            raw = path.rsplit("/", 1)[-1]
            try:
                a = ain_mod.normalize(raw)
            except Exception:
                return self._json(400, {"error": "malformed AIN"})
            blocks = ledger_mod.read(a, ledger_dir=PATHS["ledger_dir"])
            ok, bad = ledger_mod.verify_chain(a, ledger_dir=PATHS["ledger_dir"])
            return self._json(200, {"ain": a, "valid": ok, "first_bad": bad,
                                    "blocks": blocks})

        return self._json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json()
        except json.JSONDecodeError:
            return self._json(400, {"error": "body is not valid JSON"})

        # Stands in for the Discord bot's /card command.
        if path == "/dev/claim":
            handle = body.get("handle") or "tester"
            role = body.get("role") or "member"
            try:
                code = claim_mod.create_claim(
                    channel_kind="discord",
                    channel_id=body.get("channel_id") or f"dev-{handle}",
                    handle=handle,
                    display_name=body.get("display_name") or handle,
                    username=handle,
                    roles=[role],
                    capabilities=ROLE_GRANTS.get(role, CapabilityGrant()),
                    claim_dir=PATHS["claim_dir"],
                    citizen_registry=PATHS["citizen_registry"],
                )
            except claim_mod.ClaimError as exc:
                return self._json(409, {"error": str(exc)})
            return self._json(200, {"code": code, "handle": handle, "role": role})

        if path == "/identity/claim":
            try:
                card = claim_mod.redeem(
                    code=body.get("code", ""),
                    root_public_key=body.get("root_public_key", ""),
                    signature=body.get("signature", ""),
                    device_id=body.get("device_id", ""),
                    device_public_key=body.get("device_public_key", ""),
                    device_added_at=body.get("device_added_at", ""),
                    device_root_signature=body.get("device_root_signature", ""),
                    device_label=body.get("device_label", ""),
                    **PATHS,
                )
            except claim_mod.ClaimError as exc:
                return self._json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001 - dev server, surface it
                return self._json(500, {"error": f"{type(exc).__name__}: {exc}"})

            p = card.payload
            return self._json(200, {
                "ain": p.ain,
                "display_name": p.display_name,
                "username": p.username,
                "kind": p.kind,
                "rank": p.rank,
                "trust_score": p.trust_score,
                "grade": card.grade(),
                "fingerprint": p.public_key_fingerprint,
                "roles": p.roles,
                "capabilities": p.capabilities.model_dump(),
                "verified_channels": [c.model_dump() for c in p.verified_channels],
                "devices": [d.model_dump() for d in card.active_devices()],
                "session_id": p.session_id,
                "expires_at": p.expires_at,
            })

        return self._json(404, {"error": "not found"})


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8421
    STATE.mkdir(parents=True, exist_ok=True)
    _ensure_system_key()
    claim_mod.purge_expired(PATHS["claim_dir"])
    print(f"\n  AIDA wallet dev node   http://127.0.0.1:{port}")
    print(f"  state: {STATE}    (safe to delete)\n")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
