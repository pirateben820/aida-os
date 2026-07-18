# aida-id — AI Developer Reference

You are looking at the AIDA OS identity system. It is self-contained:
nothing here imports from the rest of AIDA OS. Read this file first,
then `CODEBASE.txt` for every line of source in one place.

## What this system is

A signed digital identity ("`.id` file") for users of AIDA OS — like a
passport + SSN + login cookie in one. Users get a **visual card**
(identity/assets/card.html) and a permanent **AIN** citizen number that
external services (Discord bots, websites) use to check rank and
privileges without ever seeing private data.

## Core concepts — read in this order

1. **`.id` file** (`identity/model.py`) — signed JSON at
   `/run/aida/sessions/<session_id>.id`. Payload holds all claims;
   Ed25519 signature makes it tamper-evident. `IdentityFile` is the
   top-level object; `IdPayload` is the claims.

2. **AIN** (`identity/ain.py`) — `AIDA-XXXX-XXXX-XXXX-C`, permanent
   citizen number. Crockford base-32, last char is a checksum so bots
   validate format OFFLINE. Assigned once (`issuer._ain_for_uid`),
   survives reinstalls via `/var/lib/aida/ain_registry.json`.

3. **Trust score** (`identity/trust.py`) — 0–10, moved by events
   (`EVENTS` dict: first_login +2, capability_violation -2, ...).
   Score maps to rank tiers: crew 0–2, pathfinder 3–5, captain 6–8,
   admiral 9–10 (`rank_for_score`). Every change re-signs the file.

4. **Ledger** (`identity/ledger.py`) — per-AIN hash chain (blockchain
   without the blockchain) at `/var/lib/aida/ledger/<ain>.chain`.
   JSON-lines; each block holds sha256 of the previous. Append-only,
   `verify_chain()` detects tampering, `anchor()` returns tip hash for
   free external timestamping.

5. **Onion anchor** (`identity/onion.py`) — what makes an id REAL
   instead of LOCAL. A v3 .onion address IS an Ed25519 pubkey. Owner
   proves control via challenge-response: node gives a random string,
   user serves it at `http://<onion>/.aida/proof`, node fetches over
   Tor (SOCKS5 127.0.0.1:9050). `IdentityFile.grade()` returns
   "real"/"local" — computed from proofs, never stored as a flag.

6. **Enrollment funnel** (`identity/enroll.py`) —
   `guest → local → verified → real`, then per-place membership.
   `PlaceRequirement` = a community's door policy (min stage, required
   signed agreements, min trust). `check_admission()` returns
   (ok, missing-steps list). The missing list is shown to users as
   their to-do list.

7. **Agreements** (`model.SignedAgreement`) — user signs sha256 of the
   exact terms text with their own key. Provable acceptance; services
   gate on agreement ids.

## API surface (implemented in the host daemon, aidad/api.py)

- `GET  /identity/lookup/{ain}` → `IdentityFile.public_record()` only
- `POST /identity/admission` → ok / missing list
- `POST /identity/onion/challenge` + `/verify` → REAL upgrade
- `GET  /identity/ledger/{ain}` → full chain + validity

## Invariants — do not break these

- **Default deny**: a capability must be in `capabilities.can`;
  `cannot` beats `can` (`IdentityFile.can()`).
- **`public_record()` must never leak** email, capabilities,
  session_id, or keys. That is the entire privacy model.
- **AIN is permanent** — never regenerate for an existing uid.
- **Ledger is append-only** — never rewrite blocks; fixes are new blocks.
- **Grade is computed** (`grade()`, `enroll.stage_of()`) — never store
  a "real" boolean anyone could flip.
- **Signature covers canonical bytes** — sorted keys, no whitespace
  (`canonical_bytes()`). Any payload change requires re-signing.
- Dev fallback (no `cryptography` installed) signs with HMAC — fine
  for dev, NOT verifiable across machines. `[full]` extra fixes that.

## Install & test

```bash
pip install -e ".[full]"     # from this folder
aida-id new tester           # issue a dev id (needs writable /run/aida)
aida-id validate AIDA-7K3M-XR9P-2QW4-J
aida-id card                 # open the visual card
```

Pass `--session-dir ./tmp` to any command on non-Linux machines.

## The card (identity/assets/card.html)

Self-contained HTML — all art embedded as base64. Four tier
backgrounds and four default avatars (AI-generated, anonymous).
Front: photo, name, AIN, rank badge, LOCAL/REAL grade seal, trust bar,
stamps. Back: capabilities, agreement chips, onion address, key
fingerprint. `card/` folder holds the art pipeline (prompts.yaml +
generate.py, Pollinations.ai, free).
