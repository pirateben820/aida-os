# code/

Self-contained. Nothing here imports from the rest of AIDA OS.

```bash
pip install pydantic cryptography pytest
python -m pytest tests -q          # 56 tests
cd wallet && python server.py      # http://127.0.0.1:8421
```

`cryptography` is not optional in practice. Without it, signing silently
falls back to an HMAC stub keyed to the local machine — it works, and the
tamper tests still pass, but the signatures are **not verifiable across
machines**. Nothing signed without it is real. Don't carry dev-signed
identities forward.

## Layout

| Path | What it is |
|---|---|
| `identity/model.py` | The card format — payload, capabilities, devices, agreements, stamps |
| `identity/claim.py` | **The Discord → wallet claim flow.** Start here. |
| `identity/keys.py` | Ed25519 verification for keys the node doesn't own. No fallback, on purpose. |
| `identity/issuer.py` | Issues and signs cards; permanent AIN registry |
| `identity/verify.py` | Signature and expiry checking |
| `identity/ain.py` | The citizen number — Crockford base-32, offline checksum |
| `identity/trust.py` | Trust score 0–10, event deltas, rank tiers |
| `identity/ledger.py` | Append-only hash chain per AIN |
| `identity/enroll.py` | The funnel and `PlaceRequirement` door policies |
| `identity/onion.py` | Tor onion anchor — what would make a card REAL. Unwired. |
| `identity/assets/` | Card art and `card.html`. **Not connected to the wallet.** |
| `wallet/index.html` | The browser wallet — one file, no build step |
| `wallet/server.py` | Dev node. Not production — replace with your backend. |
| `tests/` | 56 tests. Run them before and after changes. |

## Invariants — don't break these

- **Default deny.** A capability must be in `capabilities.can`; `cannot`
  beats `can`.
- **`public_record()` must never leak** email, capabilities, session ids,
  or device labels. That exclusion is the entire privacy model, and
  there's a test asserting it.
- **AIN is permanent.** Never regenerate one for an existing uid.
- **The ledger is append-only.** Fixes are new blocks, never rewrites.
- **Grade is computed**, never stored as a flag anyone could flip.
- **Any payload edit requires re-signing** — `issuer.resign()`.
- **Nothing proves a public key is yours except a signature.**
  `issue()` writes whatever key it's handed; `claim.redeem()` is the only
  thing that checks. Don't add a second path into `issue()`.
