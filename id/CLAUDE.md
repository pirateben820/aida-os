# aida-id — AI Developer Reference

You are looking at the AIDA OS identity system. It is self-contained:
nothing here imports from the rest of AIDA OS. Read this file first,
then `docs/federation.md`.

`CODEBASE.txt` is a concatenated source dump for AI reading. **It is
stale as of 2026-08-14** — it predates the federation pass and still
contains the buggy `ledger.py` and `issuer.py`. Read the real files
under `identity/` until it is regenerated.

## What this system is

A signed digital identity ("`.id` file") for users of AIDA OS — like a
passport + SSN + login cookie in one. Users get a **visual card**
(identity/assets/card.html) and a permanent **AIN** citizen number that
external services (Discord bots, websites) use to check rank and
privileges without ever seeing private data.

**Read [docs/federation.md](docs/federation.md) before touching cards,
the ledger, attestations, or the store.** It covers the three bugs that
were fixed, why there is no blockchain, and what the security boundary
is for.

## Core concepts — read in this order

0. **Which document travels how far.** This is the distinction
   everything else hangs off:

   | document | signed by | travels | carries rank? |
   |---|---|---|---|
   | `IdentityFile` (`model.py`) | the instance | never | yes |
   | `MemberCard` (`card.py`) | the **member** | anywhere | **no** |
   | `Attestation` (`attest.py`) | an instance | anywhere | as `home_rank` |
   | `Presentation` (`presentation.py`) | the member | anywhere | no |

1. **`.id` file** (`identity/model.py`) — a **session token**, not an
   identity. Signed by the instance, valid on this machine only.
   `member_signature` lets the member countersign, which is what makes
   `payload.public_key` load-bearing instead of decorative. The
   portable document is `MemberCard`.

2. **Member card** (`identity/card.py`) — self-signed, verified against
   the key in its own payload, so it works on a machine that has never
   heard of you. `seq` + ~90-day expiry. Carries no rank, no trust, no
   capabilities; `FORBIDDEN_FIELDS` enforces that at import time.

3. **AIN** (`identity/ain.py`) — `AIDA-XXXX-XXXX-XXXX-C`, Crockford
   base-32, last char a checksum so bots validate OFFLINE. **Derived
   from the public key** (`ain.derive`), so it is recomputable on any
   machine and two instances handed the same key agree. Pre-derivation
   numbers are grandfathered via a signed genesis block and marked
   `ain_derivation: "legacy"`. `ain_registry.json` is now a cache, not
   the thing identity depends on.

4. **Trust score** (`identity/trust.py`) — 0–10, moved by events
   (`EVENTS` dict: first_login +2, capability_violation -2, ...).
   Score maps to rank tiers: crew 0–2, pathfinder 3–5, captain 6–8,
   admiral 9–10 (`rank_for_score`). **Local, and it stays local** — it
   is this instance's opinion about what it watched. It is not on the
   card, and when it crosses a boundary at all it is `home_trust`.

5. **Ledger** (`identity/ledger.py`) — **two** chains, JSON-lines:

   - `<ledger>/member/<AIN>.chain` — signed by the member's key, one
     writer, portable, published. Every block carries a signature, so
     rebuilding the file from block 0 no longer verifies.
   - `<ledger>/instance/<id>/<AIN>.log` — what this machine observed
     (login, lookup, trust events). Unsigned, many writers, **never
     served over HTTP**.

   `append()` routes by event name, so old callers still work and none
   of them can forge a member event. `anchor()` returns the tip hash,
   which is what the card's `ledger_tip` commits to.

6. **Attestations** (`identity/attest.py`) — signed by an instance
   about a member, 30-day expiry, the only way rank travels. Weight is
   **exactly 0.0** unless the issuer is allowlisted. Carries
   `AttestationArt` — a server's card background, which is the visible
   form of the attestation and the reason anybody cares about one.

7. **Presentations** (`identity/presentation.py`) — a member-signed
   bundle choosing which card, which art, which attestations, and which
   optional fields to reveal. Selective disclosure, framed as picking a
   card.

8. **Store** (`identity/store.py`) — SQLite. `local_members` grants;
   `known_identities` and `foreign_attestations` are evidence and are
   **unreadable** during a permission check (enforced by a SQLite
   authorizer, not by convention).

9. **Onion anchor** (`identity/onion.py`) — what makes an id REAL
   instead of LOCAL. A v3 .onion address IS an Ed25519 pubkey. Owner
   proves control via challenge-response: node gives a random string,
   user serves it at `http://<onion>/.aida/proof`, node fetches over
   Tor (SOCKS5 127.0.0.1:9050). `IdentityFile.grade()` returns
   "real"/"local" — computed from proofs, never stored as a flag.

10. **Enrollment funnel** (`identity/enroll.py`) —
    `guest → local → verified → real`, then per-place membership.
    `PlaceRequirement` = a community's door policy (min stage, required
    signed agreements, min trust). `check_admission()` returns
    (ok, missing-steps list). The missing list is shown to users as
    their to-do list.

11. **Agreements** (`model.SignedAgreement`) — user signs sha256 of the
    exact terms text with their own key. Provable acceptance; services
    gate on agreement ids.

## API surface (implemented in the host daemon, aidad/api.py)

- `GET  /identity/lookup/{ain}` → store first, live sessions second.
  Emits `home_rank`/`home_trust`, never `rank`/`trust_score`.
- `GET  /.well-known/aida/{ain}.json` → the member's card. Discovery
  tier 2; tier 1 is the member handing you the file and must keep
  working forever.
- `POST /identity/import` → cache a foreign card. Grants nothing —
  there is no code path from it to `local_members`.
- `POST /identity/admission` → ok / missing list
- `POST /identity/onion/challenge` + `/verify` → REAL upgrade
- `GET  /identity/ledger/{ain}` → the **member-signed** chain only.
  This node's observation log is deliberately not served.

## Invariants — do not break these

- **Default deny**: a capability must be in `capabilities.can`;
  `cannot` beats `can` (`IdentityFile.can()`).
- **Permission checks read `local_members` and nothing else.** Enforced
  by `store.permission_scope()`, which makes the evidence tables
  unreadable. Do not work around it.
- **Weight is zero, not low.** A non-allowlisted issuer's attestation
  is worth exactly `0.0`. Any nonzero floor makes "spin up your own
  instance" a strategy.
- **Namespaced names leave, local names stay.** Anything crossing an
  instance boundary is `home_rank`/`home_trust`. Never emit `rank` or
  `trust_score`, and never assign a `home_*` value into a local field.
- **A self-signed document carries no authority claim.** No rank, no
  trust, no capabilities on a card — `card.FORBIDDEN_FIELDS` raises at
  import if someone adds one.
- **The member chain is written only with the member's key.** Use
  `ledger.append_member()`. Instances use `append_local()`; `append()`
  routes and refuses to forge.
- **Nothing that identifies a lookup ever reaches the member chain.**
  Observations belong to the observer, and the member chain is public.
- **AIN is derived** (`ain.derive`) — recomputable from the key, never
  regenerated for an existing key. Legacy numbers are grandfathered by
  a signed genesis block, never quietly re-minted.
- **Revocation is sticky and monotone** — once seen revoked, no higher
  `seq` un-revokes it. That is what closes the revocation race.
- **Grade is computed** (`grade()`, `enroll.stage_of()`) — never store
  a "real" boolean anyone could flip.
- **Signature covers canonical bytes** — `canonical.canonical_bytes()`,
  one implementation for every document type. Any payload change
  requires re-signing.
- The HMAC dev fallback is for **session tokens only**. `keys.py` has
  no fallback and `issuer._sign(strict=True)` raises, because a
  document that looks signed and is not is worse than one that failed.

## Install & test

```bash
pip install -e ".[full]"     # from this folder
python -m unittest discover -s tests -t .
```

The suite is split so the stdlib-only parts (AIN derivation, canonical
bytes, timestamps) always run; card, ledger, attestation, presentation
and store tests skip without pydantic + `cryptography`. If you see a
pile of skips, you installed without the `[full]` extra.

```bash
aida-id keygen                          # your key — back it up
aida-id issue-card --display-name Ben --out card.json
aida-id verify card.json                # offline, no network, no registry
aida-id present card.json --disclose display_name --out pres.json
aida-id new tester                      # dev session (needs writable /run/aida)
aida-id validate AIDA-7K3M-XR9P-2QW4-J
aida-id card                            # open the visual card
```

Pass `--session-dir ./tmp` to any command on non-Linux machines, and
`AIDA_IDENTITY_HOME=./tmp` to keep test keys out of `~/.aida`.

## The card (identity/assets/card.html)

Self-contained HTML — all art embedded as base64. Four tier
backgrounds and four default avatars (AI-generated, anonymous).
Front: photo, name, AIN, rank badge, LOCAL/REAL grade seal, trust bar,
stamps. Back: capabilities, agreement chips, onion address, key
fingerprint. `card/` folder holds the art pipeline (prompts.yaml +
generate.py, Pollinations.ai, free).
