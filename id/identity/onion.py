"""
Onion identity anchor — one of the six anchors that make an ID REAL.

Since 2026-10-28 a card becomes REAL once it earns 100 trust points from
its anchors (identity/anchors.py). A proven onion is a strong anchor worth
100 on its own, so it still makes a card REAL by itself -- it is just no
longer the only way. Countersigns, linked accounts, vouches, play history
and passkeys are the others.

Why an onion address?
---------------------
A v3 .onion address IS an Ed25519 public key (base32-encoded, plus a
checksum and version byte). Proving you control the onion service =
proving you hold its private key. That gives every AIDA identity a
decentralized root that:

  - costs nothing (Tor is free)
  - can't be confiscated, no registrar, no company in the loop
  - is globally reachable and verifiable by ANY node on the network
  - doubles as the user's contact point ("message me here")

An .id file with a verified onion anchor is a REAL (network-grade) id —
other nodes will trust it because they can independently challenge the
onion address. Without one it is REAL only if its other anchors add up.

Verification flow (challenge–response)
--------------------------------------
1. Node generates a random 32-byte challenge, stores it with a 10-min TTL.
2. User places the challenge at:  http://<addr>.onion/.aida/proof
   (their onion service serves this one file — a tiny static server or
   `aida-id prove` does it automatically)
3. Node fetches the URL over Tor (SOCKS5 127.0.0.1:9050).
4. Match -> onion anchor verified; recorded to the ledger as
   `onion_verified`, and, when the caller passes the holder's .id, added
   to it as an `onion` anchor (`anchor_added` in the ledger).

Address validation
------------------
v3 onion = base32( pubkey[32] || checksum[2] || version[1] ) = 56 chars.
checksum = sha3_256(".onion checksum" || pubkey || version)[:2]
We validate this OFFLINE — a fake address fails before any network I/O.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import time
from pathlib import Path

log = logging.getLogger(__name__)

_CHALLENGE_DIR = Path("/run/aida/onion_challenges")
_CHALLENGE_TTL = 600  # seconds
_TOR_SOCKS = ("127.0.0.1", 9050)


# ---------------------------------------------------------------------------
# Offline address validation
# ---------------------------------------------------------------------------

def validate_address(addr: str) -> bool:
    """
    Validate a v3 onion address offline (length, base32, checksum, version).
    Accepts with or without the ".onion" suffix.
    """
    addr = addr.strip().lower().removesuffix(".onion")
    if len(addr) != 56:
        return False
    try:
        raw = base64.b32decode(addr.upper())
    except Exception:
        return False
    if len(raw) != 35:
        return False
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != b"\x03":
        return False
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return checksum == expected


def pubkey_from_address(addr: str) -> bytes:
    """Extract the raw Ed25519 public key embedded in a v3 onion address."""
    addr = addr.strip().lower().removesuffix(".onion")
    if not validate_address(addr):
        raise ValueError("invalid v3 onion address")
    return base64.b32decode(addr.upper())[:32]


# ---------------------------------------------------------------------------
# Challenge–response ownership proof
# ---------------------------------------------------------------------------

def create_challenge(ain: str, onion_addr: str) -> str:
    """
    Step 1: generate a challenge the user must publish on their onion
    service at /.aida/proof. Returns the challenge string.
    """
    if not validate_address(onion_addr):
        raise ValueError("invalid v3 onion address")
    challenge = secrets.token_hex(32)
    _CHALLENGE_DIR.mkdir(parents=True, exist_ok=True)
    (_CHALLENGE_DIR / f"{ain.replace('-', '')}.json").write_text(json.dumps({
        "ain": ain,
        "onion": onion_addr.lower().removesuffix(".onion"),
        "challenge": challenge,
        "created": time.time(),
    }), encoding="utf-8")
    return challenge


def verify_ownership(ain: str, *, id_file=None, session_dir: Path | None = None) -> bool:
    """
    Steps 3–4: fetch http://<onion>/.aida/proof over Tor and compare
    with the stored challenge. Requires a local Tor daemon (SOCKS5 9050).

    On success the proof is recorded to the AIN's ledger and the
    challenge file is consumed. With `id_file` (the holder's .id, same
    AIN) the onion is also added to it as an `onion` anchor -- 100
    points, REAL on its own -- and the file is re-signed.
    """
    path = _CHALLENGE_DIR / f"{ain.replace('-', '')}.json"
    if not path.exists():
        raise ValueError("no pending challenge for this AIN")
    data = json.loads(path.read_text(encoding="utf-8"))

    if time.time() - data["created"] > _CHALLENGE_TTL:
        path.unlink()
        raise TimeoutError("challenge expired — request a new one")

    served = _fetch_over_tor(data["onion"], "/.aida/proof")
    ok = served is not None and served.strip() == data["challenge"]

    if ok:
        path.unlink()
        from . import ledger
        ledger.append(ain, "onion_verified", detail={"onion": data["onion"]})
        log.info("Onion anchor verified for %s: %s.onion", ain, data["onion"])
        if id_file is not None and id_file.payload.ain == ain:
            from . import anchors
            # Set before the anchor is added: add_anchor re-signs the file.
            id_file.payload.onion_address = data["onion"]
            anchors.add_anchor(id_file, "onion", data["onion"], session_dir=session_dir)
    return ok


def _fetch_over_tor(onion_addr: str, url_path: str) -> str | None:
    """Minimal GET over Tor SOCKS5. Returns body text or None."""
    try:
        import socks  # PySocks — declared in requirements
        import socket as _socket

        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, *_TOR_SOCKS)
        s.settimeout(30)
        host = f"{onion_addr}.onion"
        s.connect((host, 80))
        req = (
            f"GET {url_path} HTTP/1.1\r\n"
            f"Host: {host}\r\nConnection: close\r\n\r\n"
        )
        s.sendall(req.encode())
        chunks = []
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        raw = b"".join(chunks)
        header, _, body = raw.partition(b"\r\n\r\n")
        if b" 200 " not in header.split(b"\r\n", 1)[0]:
            return None
        return body.decode(errors="replace")
    except Exception as exc:
        log.warning("Tor fetch failed for %s: %s", onion_addr, exc)
        return None
