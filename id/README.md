# id/ — the AIDA identity system

Everything identity lives in this folder. Installable on its own:

```bash
pip install -e ./id            # lite — AIN validation, ledger, enrollment logic
pip install -e "./id[full]"    # + Ed25519 signing, Tor onion proofs (one of six anchors)
```

## Layout

| Path | What it is |
|---|---|
| `identity/` | The Python package (`import identity`) |
| `identity/model.py` | `.id` file format — payload, capabilities, agreements, stamps |
| `identity/issuer.py` | Issue/revoke sessions, permanent AIN registry |
| `identity/ain.py` | AIDA Identity Number — the citizen number, offline checksum |
| `identity/ledger.py` | Hash-chain audit trail (blockchain-style, free, local) |
| `identity/trust.py` | Trust score 0–10, event deltas, rank tiers |
| `identity/anchors.py` | Anchors and their weights — what makes an id REAL (100 points) |
| `identity/onion.py` | Tor onion proof — one anchor kind (100 points, REAL on its own) |
| `identity/enroll.py` | The funnel: guest → local → verified → real → member |
| `aida_id/anchors.py` | The v1 anchor rule: signed anchors, scoring, the six ceremonies, vouch penalty |
| `identity/verify.py` | Signature + expiry verification |
| `identity/cli.py` | `aida-id` command |
| `identity/assets/` | card.html + tier backgrounds + default avatars |
| `card/` | Card dev workspace — art prompts, generator, local server |
| `docs/identity.md` | Full format spec |
| `examples/` | Discord bot gate, website checks |

## The 30-second tour

```python
from identity import ain, ledger, load
from identity.enroll import PlaceRequirement, check_admission

id_file = load()                      # reads $AIDA_SESSION
print(id_file.payload.ain)            # AIDA-7K3M-XR9P-2QW4-J
print(id_file.grade())                # "real" (anchors >= 100 points) or "local"
print(id_file.anchor_points())        # e.g. 75 — and the to-do list says what to add

ain.validate("AIDA-7K3M-XR9P-2QW4-J") # offline checksum — no network

ok, missing = check_admission(id_file, PlaceRequirement(
    place_id="discord:guild/123", min_stage="real",
    required_agreements=["discord-conduct-v1"],
))
```

## Node API (what bots and websites call)

| Endpoint | Purpose |
|---|---|
| `GET /identity/lookup/{ain}` | Public record — rank, trust, agreements. Never email/capabilities. |
| `POST /identity/admission` | "Can this AIN enter my place?" → ok or exact to-do list |
| `POST /identity/onion/challenge` | Start proving you own an onion address |
| `POST /identity/onion/verify` | Node fetches proof over Tor → an `onion` anchor (100 points) |
| `GET /identity/ledger/{ain}` | Full tamper-evident history |

## View the card

```bash
aida-id card        # opens identity/assets/card.html in your browser
```

Rank tiers: **Crew** (0–2) → **Pathfinder** (3–5) → **Captain** (6–8) → **Admiral** (9–10).
Grades: **LOCAL** → **REAL** once the card's anchors earn **100 trust points** (since 2026-10-28):

| Anchor | Points | Cap | Expires |
|---|---|---|---|
| Official node countersign (admin check, voice check, known tester) | 100 | 100 | 365 days |
| Tor onion address | 100 | 100 | never |
| Vouch from a REAL member | 40 each | 100 | 365 days |
| Linked account (signed post on GitHub, Discord, Steam, a website) | 50 each | 75 | 180 days |
| Play history on an official place (OpenMAG's official server) | 50 | 50 | 180 days |
| Passkey / hardware-held key | 25 | 25 | never |

One strong anchor, or two weaker ones together, reach REAL; a passkey alone, two vouches, or any
number of linked accounts do not. An anchor that expires or is revoked drops the card back to
LOCAL. A pre-2026-10-28 id with a proven onion is still REAL. Specification: §6.11 of the paper.
