# Messaging readiness — what's built, what's missing, what to fetch

Audited 2026-08-03 by reading the **live** code in
`C:\Users\pirat\Desktop\community` (where the wallet actually lives now —
see [state-of-id.md](state-of-id.md) for how it got there), not by
re-reading these plans. Grep for `vodozemac|prosody|xmpp|ratchet` across
that entire repo: zero hits. Nothing in this section has been started.

This doc is the "outside stuff" — dependencies, gaps, and a difficulty
read — so whoever picks up messaging isn't starting a research project on
day one. It does not change any decision already made in
[crypto.md](crypto.md) or [messaging.md](messaging.md).

---

## What's live today (checked, not assumed)

`identity/cards.py`'s `Device` model has exactly one key:

```python
class Device(BaseModel):
    id: str
    label: str = ""
    public_key: str        # Ed25519 only
    added_at: str
    root_signature: str = ""
    revoked_at: str = ""
```

The wallet (`web/static/wallet/index.html`) generates Ed25519 only, via
`crypto.subtle.generateKey({ name: "Ed25519" }, ...)` — both the root key
and every device key. No X25519 key exists anywhere, client or server. No
JID. No chat server. No ratchet wrapper. This matches
[crypto.md](crypto.md)'s plan exactly — the signing key is built, the
*agreement* key is the entire gap.

---

## What the wallet needs to add, in order

1. **A second keypair per device: X25519, for key agreement.**
   `crypto.subtle.generateKey({ name: "X25519" }, ...)` alongside the
   existing Ed25519 call. Verify browser support before relying on it —
   the wallet already has a feature-detect fallback message for Ed25519
   ("This browser does not support Ed25519 keys yet"); X25519 WebCrypto
   support may lag further on some browsers/versions and needs the same
   check, not an assumption.

2. **`Device.signing_bytes()` gains a field.** That method is explicitly
   byte-pinned — comment says *"DO NOT CHANGE... the wallet builds this
   same JSON in JavaScript before signing; if the two ever disagree by a
   single byte, every device on every card stops verifying."* Adding
   `x25519_key` to what the root key signs is exactly the kind of change
   [DECISIONS.md](../DECISIONS.md) says is free **today** and a migration
   the moment one real card exists. Do it before that moment, not after.

3. **`public_record()` exposes the new key.** It already exposes
   `public_key`; the X25519 key needs the same treatment — that's the "key
   directory other people need in order to message you" from
   [architecture.md](architecture.md). Check what else is near that method
   before touching it — it has a "NEVER add to this without checking what
   it leaks" comment for a reason.

4. **JID derivation from AIN gets decided and implemented.**
   [messaging.md](messaging.md) proposes `aida-<ain>@pim.<domain>`. This
   needs one canonical function, shared between whatever signs the site's
   view of a card and Prosody's auth module — the same
   "two implementations must agree byte-for-byte" risk as step 2, just at
   the protocol layer instead of the signature layer.

None of this is server-side messaging work yet — it's the wallet/card
prep that has to land *before* a chat server has anything to talk to.

---

## What doesn't exist at all yet

- **Prosody** (or any XMPP server) — no compose service, no config.
- **The auth bridge** — messaging.md calls this "roughly 100 lines of
  Lua": a Prosody module that takes a connecting client's signed
  challenge and calls back into the site's admission check instead of
  checking a password. This is real integration code, not a config file.
- **A second exposed protocol.** The site today is fronted by cloudflared
  on one HTTPS port (8420). XMPP needs its own port(s) (5222/5223)
  reaching the Pi from outside — nothing in `deploy/DEPLOY.md` or the
  compose file handles a non-HTTP service yet. This is an open plumbing
  question, not something this doc resolves.
- **The ratchet wrapper.** Pure client-side JS per crypto.md's rule —
  "nothing above the wrapper should know the word vodozemac" — not
  written anywhere yet.

---

## Dependencies to have ready (so this isn't a research task later)

| Piece | What | Footprint | Note |
|---|---|---|---|
| **Ratchet** | `@matrix-org/matrix-sdk-crypto-wasm` (npm) | WASM binary, browser-cached by the PWA's service worker after first load — one-time cost, not per-session | Actively maintained (v18.2.0 as of this check), built by the Matrix team, includes vodozemac. Exact KB size wasn't confirmed by search — check `du -h` on the installed package once it's actually pulled rather than trust an estimate here. |
| **Chat server** | `prosody/prosody` (official Docker image) | ~45–50 MB image | Small next to Lavalink's JVM image already in the stack. Pin an exact tag in `deploy/docker-compose.yml` the same way Lavalink is pinned, so it's a one-time pull cached on the Pi, not refetched per deploy. |
| **Pi headroom** | — | 837 GB free of 918 GB (4% used), checked live via `ssh pi` | Not a constraint. Disk was never the risk here — the two integration pieces above are. |

---

## Is this hard?

The cryptography itself: no — that's the point of adopting vodozemac
instead of writing a ratchet. It's audited and already running Element
Web in production. Low risk on "does the encryption work."

The actually hard parts, honestly:

- **Byte-pinned formats.** `Device.signing_bytes()` and the revocation
  bytes are exactly the class of bug that has already shipped broken
  twice on the wallet side (see `community`'s
  `test(wallet): cover the failure class that shipped broken twice`).
  Adding a second key to a signed struct is precisely where that bites
  again if the JS and Python sides drift by one byte or one key order.
- **The Prosody auth bridge** is genuine integration work — a service
  that has never existed, calling into a check that has.
- **A second protocol through the tunnel** is new deploy plumbing, not a
  variable to set.
- **Browser X25519 support** needs verifying, not assuming — Ed25519
  already needed a runtime fallback message; treat X25519 the same way.

None of this blocks starting. It also doesn't change the next step
[DECISIONS.md](../DECISIONS.md) already named: the one-day vodozemac
spike, two browser tabs, one encrypted message, confirm the WASM loads
and the API survives contact with the device model above — before the
card format changes at all.
