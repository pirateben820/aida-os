# The wallet side

This part is built and working. The main thing you need from this
document is **what not to change**.

```bash
cd code/wallet && python server.py     # http://127.0.0.1:8421
```

**Create a wallet** → **Dev: mint a code** → **Claim**.

---

## What it is

`code/wallet/index.html` — one self-contained file. No build step, no
dependencies, no framework. It is the whole client.

| It does | How |
|---|---|
| Generates an Ed25519 root key | WebCrypto, in the browser. The private key never leaves the device. |
| Shows a recovery code | The 32-byte seed as Crockford base-32, once |
| Claims a card | Signs the claim code; the node verifies before issuing |
| Renders the card | Rank colour, trust bar, grade seal, key fingerprint |
| Holds other people's cards | A roster is a wallet full of cards |
| **Verifies their devices** | Checks each device key against that person's root key, client-side |
| Restores | Rebuilds the key from the recovery code and proves it matches |

`code/wallet/server.py` is a **dev node**, not production. It exists so
the wallet has something real to talk to. Replace it with your backend;
keep the endpoint shapes in [CONTRACT.md](CONTRACT.md).

---

## Do not change these without understanding the cost

- **The recovery code format.** Change it and every code already written
  down is dead.
- **`normalizeCode()`** — mirrors `claim.normalize_code()`. If they drift,
  claims fail with an unhelpful "signature does not match".
- **The device signing bytes** — sorted keys, no whitespace, no label.
  Mirrors `Device.signing_bytes()`. Drift here silently invalidates every
  device.
- **Input font size is 16px.** Anything smaller makes iOS Safari zoom on
  focus and never zoom back. It looks like a style nit; it isn't.

`code/tests/test_wallet_e2e.py` pins the browser's byte formats against
the Python model. If those tests pass and the browser fails, the bug is
in the JavaScript, not the contract. Keep that test.

---

## Layout

Mobile first. Nothing depends on a media query having matched.

| Width | Layout |
|---|---|
| < 640px | One column, edge to edge |
| 640–959 | Caps at 540px, centred |
| 960–1279 | Two columns — card sticky left, panels scroll right |
| ≥ 1280 | Wider, roster two abreast |

Verified at 360 / 414 / 768 / 1024 / 1440 with no horizontal overflow.
44px minimum touch targets, `env(safe-area-inset-*)` padding for
notches.

Installs as an app via `manifest.webmanifest` + icons. Regenerate icons
after editing `icon.svg`:

```bash
python code/wallet/make_icons.py
```

---

## HTTPS is a hard blocker for phones

WebCrypto requires a secure context. `localhost` counts; a LAN IP does
not. **The wallet will not work on a phone over plain HTTP** — not
degraded, it simply won't generate a key.

Anything involving a real device needs HTTPS first. Since this is likely
folding into your existing website, that may already be solved — if the
site is served over TLS, put the wallet on the same origin and it's done.

---

## Not built yet, in rough priority order

| Gap | Notes |
|---|---|
| Signing agreements | `SignedAgreement.user_signature` has never been populated. Needed before any terms can gate a door. |
| Second device / revocation | Model supports it; no flow exists |
| Card art | `card_art_url`, `avatar_url` empty. The art pipeline in `code/identity/assets/` is not connected. |
| Onion anchor | Every card is LOCAL; nothing is REAL |
| Social recovery | Recovery code only; no guardians |
| Roster surviving a wipe | Contacts are local data, by design |
| Chat | Deliberately not started — the wallet has to be right first |

Restore currently needs the node reachable: WebCrypto can't derive a
public key from a private one, so the public half comes back from
`/identity/lookup/{ain}`. Fine in practice, since restoring also means
re-registering the device — but worth knowing.
