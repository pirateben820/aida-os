# State of the identity system

Audited by running it, not by reading the docs. Everything below was
verified against `id/` on 2026-07-30.

Short version: **the foundation is real and it works.** The identity
system is further along than the wallet plans assumed. What's missing is
a specific, short list — and the one thing that mattered most is already
half-built.

---

## What actually works

Round-tripped end to end:

| Component | Verified |
|---|---|
| AIN generate / validate / normalize | Checksum rejects typos offline. 2000 AINs × 5 sloppy input forms all normalize back to canonical. |
| `issue()` → signed `.id` file | Writes, signs, assigns a permanent AIN |
| `verify.load()` | Round-trips, enforces expiry |
| **Tamper detection** | Edited a `trust_score` from 0 to 10 in the file — correctly rejected |
| Capabilities | Default deny holds; `cannot` beats `can` |
| Ledger | Chain appends and verifies; **edited a block and it was caught at index 0** |
| `check_admission()` | Returns the exact to-do list, in plain language |
| `trust.apply_event()` | Moves the score, re-signs, maps to rank tiers |

The two tamper tests are the ones that matter, and both behaved. The
security model isn't aspirational — it's working.

---

## One bug, fixed

`ain.normalize()` raised `ValueError` on **every valid AIN**, including
its own generated output.

It filtered input against the Crockford alphabet without stripping the
`AIDA` prefix. `I` isn't in the alphabet but `A`, `D`, and `A` are — so
three phantom characters survived and every AIN came out 16 chars instead
of 13.

Impact: [discord_gate.py:32](../../id/examples/discord_gate.py) calls
`ain.normalize(user_ain)` on the way in, so the Discord `/join` example
crashed on every input — the exact enrollment path PIM is built on.

Fixed in `identity/ain.py`. The prefix strip is unambiguous, because `I`
is excluded from the alphabet and so a body can never itself begin with
`AIDA`.

---

## The good news for the wallet

`issue()` already takes a `public_key_b64` parameter. Nothing calls it
with one — it defaults to the empty string `"ed25519:"` — but the
parameter is there.

That means **wallet-holds-the-key is additive, not a rewrite.** The
inversion in [architecture.md](architecture.md) mostly amounts to filling
in a field the format already reserved.

The catch: `public_key` is written in by whoever calls `issue()`, and
nothing proves that caller holds the matching private key. Anyone can
claim any public key. That gap is precisely what `claim()` has to close —
verify a signature over the claim code *before* writing the key into the
payload. See [enrollment.md](enrollment.md).

---

## What was missing — and what has since been built

| Gap | Status |
|---|---|
| No `devices` field on `IdPayload` | **Built.** `Device` model, root-signed, revoke by timestamp rather than deletion |
| No `kind` (`human` / `agent`) field | **Built.** Defaults to `human`, surfaced in `public_record()` |
| No `claim()` entry point | **Built.** `identity/claim.py` — the whole Discord → wallet flow |
| Root public key absent from `public_record()` | **Built.** A roster can't verify device keys without it |
| No user-key agreement signing | Still open. `SignedAgreement.user_signature` exists and nothing populates it. Needed when `pim-terms-v1` is written. |
| No user keypair generation | Deliberately not server-side — the wallet does this in the browser |
| `PlaceRequirement` has no capability check | Not needed. Trust is the gate; the capability is a moderation override. |

Also fixed along the way: `issue()` now accepts `ain_registry_path` and
`ledger_dir`, so the registry is no longer stranded behind a default
argument, and `issuer.resign()` exists for any path that edits a payload.

---

## Two environment problems worth knowing

**1. `cryptography` is not installed, so everything is running on the
HMAC dev fallback.** It works, and tamper detection still passes — but
those signatures are keyed to a machine-local secret and are *not*
verifiable across machines. Nothing signed today is real. `pip install -e
"./id[full]"` before anything is trusted, and don't carry dev-signed
identities forward.

**2. Hardcoded Linux paths, partially overridable.** `/etc/aida/`,
`/run/aida/sessions`, `/var/lib/aida/`. `issue()` lets you override
`session_dir` and `private_key_path` — but **not** the AIN registry:
`_ain_for_uid` binds `_AIN_REGISTRY` as a default argument, so it's
unreachable from `issue()`. On Windows that resolves to `C:\var\lib\aida\`
and silently creates it.

Not urgent for a Linux node. It does mean the test suite has to
monkeypatch to avoid writing outside its temp directory, which is a smell
worth fixing when the claim endpoint gets written.

**3. There were no tests.** Now `id/tests/` — 52 of them, covering the
core system, the claim flow, and the wallet over real HTTP:

```bash
python -m pytest id/tests -q
```

---

## Build order

Matching the order you gave — wallet, then card, then wallet holds cards:

### 1. Wallet exists, holds a key — **built**

`id/wallet/index.html`. Generates an Ed25519 root key in the browser,
shows the recovery code once, stores keys in IndexedDB. The node never
sees a private key.

### 2. Card issued, if roles and level pass — **built**

`identity/claim.py` plus `id/wallet/server.py`. The wallet signs the
Discord claim code; the node verifies that signature before writing the
key into a card. Roles decide what the card is granted, which is where
"if roles and level" lives, because Discord is what knows them.

Verified end to end over real HTTP, including the attacks: replayed
codes, expired codes, stolen codes signed with someone else's key,
devices not signed by the root, and Discord trying to re-issue a card it
already issued.

### 3. The wallet holds cards — **partly**

Your own card renders. The roster — everyone else's cards behind yours —
is the next piece, and `GET /identity/lookup/{ain}` already returns
exactly the public subset it needs.

Only after that does any chat code get written. The wallet is the part
that has to be right.
