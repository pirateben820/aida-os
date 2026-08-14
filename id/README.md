# id/ — the AIDA identity system

Everything identity lives in this folder. Installable on its own:

```bash
pip install -e ./id            # lite — AIN validation, ledger, enrollment logic
pip install -e "./id[full]"    # + Ed25519 signing, Tor onion proofs
```

## Layout

| Path | What it is |
|---|---|
| `identity/` | The Python package (`import identity`) |
| `identity/card.py` | **The portable card** — self-signed by the member |
| `identity/keys.py` | Member Ed25519 keys. No dev fallback, on purpose |
| `identity/attest.py` | Instance-signed claims + the server background art |
| `identity/presentation.py` | Choosing which version of yourself to hand over |
| `identity/store.py` | SQLite, and the wall between evidence and authority |
| `identity/canonical.py` | The exact bytes every signature covers |
| `identity/model.py` | `.id` session token — payload, capabilities, agreements |
| `identity/issuer.py` | Issue/revoke sessions |
| `identity/ain.py` | AIDA Identity Number — derived from the key, offline checksum |
| `identity/ledger.py` | Two chains: the member's signed history, this node's log |
| `identity/trust.py` | Trust score 0–10, event deltas, rank tiers. Local only |
| `identity/onion.py` | Tor onion anchor — what makes an id REAL |
| `identity/enroll.py` | The funnel: guest → local → verified → real → member |
| `identity/verify.py` | Session signature + expiry verification |
| `identity/cli.py` | `aida-id` command |
| `identity/assets/` | card.html + tier backgrounds + default avatars |
| `card/` | Card dev workspace — art prompts, generator, local server |
| `docs/federation.md` | **Why it is built this way.** Read this first |
| `docs/identity.md` | Full format spec |
| `examples/` | Discord bot gate, website checks |

## The 30-second tour

```python
from identity import ain, card, keys

# Your key IS your identity. Nothing else is.
private_key, public_key = keys.load_or_create()
my_card = card.issue_card(private_key, display_name="Ben")

print(my_card.payload.ain)              # AIDA-7K3M-XR9P-2QW4-J
print(ain.derive(public_key))           # ...the same number, from the key alone

# Someone else, on a machine that has never heard of you, offline:
verdict = card.verify_card(card.MemberCard.from_file("card.json"))
verdict.ok          # signature, expiry, checksum, key↔AIN binding
verdict.ain_bound   # the number really does belong to that key
```

No system key, no registry, no network. That is the whole point: a card
that only works where it was issued is a session cookie, not an
identity.

```python
from identity import load
from identity.enroll import PlaceRequirement, check_admission

id_file = load()                        # local session; reads $AIDA_SESSION
ok, missing = check_admission(id_file, PlaceRequirement(
    place_id="discord:guild/123", min_stage="real",
    required_agreements=["discord-conduct-v1"],
))
```

## Node API (what bots and websites call)

| Endpoint | Purpose |
|---|---|
| `GET /identity/lookup/{ain}` | Public record. Emits `home_rank`/`home_trust` — never email, capabilities or keys |
| `GET /.well-known/aida/{ain}.json` | The member's card. Self-verifying, so any mirror may serve it |
| `POST /identity/import` | Cache a foreign card. Grants nothing |
| `POST /identity/admission` | "Can this AIN enter my place?" → ok or exact to-do list |
| `POST /identity/onion/challenge` | Start proving you own an onion address |
| `POST /identity/onion/verify` | Node fetches proof over Tor → id becomes REAL |
| `GET /identity/ledger/{ain}` | The member's **signed** history. This node's observations stay private |

## The one rule to remember

Rank is always computed locally. `local_members` is the only table a
permission check reads, and `store.permission_scope()` makes the others
literally unreadable while it runs. An attestation from an issuer you
have not allowlisted is worth **exactly zero** — so anyone can run an
instance and declare themselves Admiral, and it buys them nothing
anywhere but their own box.

## View the card

```bash
aida-id card        # opens identity/assets/card.html in your browser
```

Rank tiers: **Crew** (0–2) → **Pathfinder** (3–5) → **Captain** (6–8) → **Admiral** (9–10).
Grades: **LOCAL** (this node only) → **REAL** (Tor onion anchor verified — network-wide trust).
