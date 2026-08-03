# PIM Wallet

The wallet holds your identity. Chat comes later — this is the part that
has to be right first.

```bash
python "id/wallet/server.py"
```

Then open http://127.0.0.1:8421 and press **Create a wallet**.

Use the *Dev: mint a code* button in place of the Discord bot, paste the
code, and claim. State lands in `id/wallet/.devstate/` and is safe to
delete.

---

## What it does

| Step | What happens |
|---|---|
| Create wallet | Generates an Ed25519 root key **in the browser**. The node never sees it. |
| Recovery code | The 32-byte seed, shown once as Crockford base-32. Written down, it restores who you are. |
| Claim | Signs the claim code with the root key. The node verifies that signature before issuing a card. |
| Card | Rendered from the payload — rank colour, trust bar, grade seal, key fingerprint. |
| Restore | Rebuilds the key from the recovery code, fetches the public half back by AIN, and proves the match before trusting it. |

## Layout

Mobile first, and nothing depends on a media query having matched — a
browser that ignores them all still gets a usable app.

| Width | Layout |
|---|---|
| < 640px | One column, edge to edge. Buttons stack. |
| 640–959px | Column caps at 540px and centres. Buttons pair up. |
| 960–1279px | Two columns — card on the left and **sticky**, panels scroll beside it. |
| ≥ 1280px | Same, wider, and the roster goes two abreast. |

Verified at 360, 414, 768, 1024 and 1440 wide with no horizontal
overflow at any of them. Short landscape phones drop the sticky card,
since it would otherwise eat the whole viewport.

Details that matter more than they look:

- **Inputs are 16px.** Anything smaller and iOS Safari zooms the page
  when you focus a field, and it never zooms back out.
- **44px minimum on every button** — the accessible touch-target floor.
- **`env(safe-area-inset-*)` padding** so nothing hides under a notch or
  the home indicator.
- `touch-action: manipulation` to drop the 300ms tap delay.
- Installed as an app, the extra bottom padding for browser chrome is
  removed, because there is no browser chrome.

## Installing it

`manifest.webmanifest` plus `icon.svg` and three PNGs make it installable
to a phone home screen or a desktop dock. Regenerate the PNGs after
editing the SVG:

```bash
python id/wallet/make_icons.py
```

The PNGs exist because iOS needs a raster home-screen icon and maskable
icons can't be SVG — Chrome is happy with the SVG on its own.

## What makes the card trustworthy

`issuer.issue()` writes whatever public key it is handed, with nothing
proving the caller holds the private half. `identity/claim.py` is the
thing that closes that: the wallet must sign the claim code — a value
only that Discord DM contained — and the node checks it before the key
is ever written into a card.

Same for devices: a device key is only accepted if the **root key**
signed it, so a device can be trusted without trusting the server.

## Verified in a real browser

Every path below was driven end to end against the dev node, not just
unit-tested:

- Ed25519 keypair generated in-browser via WebCrypto
- Claim code minted, signed, and redeemed → card issued at **crew, 2/10**
- Device key registered and root-signed
- Another person added to the roster, **their device key verified against
  their root key client-side** — the whole trust model, checked locally
- Wallet wiped, then **restored from the recovery code alone** — same AIN,
  same fingerprint
- A recovery code with one character changed → **refused**

No console errors at any point.

## Known limits

- **Restore needs the node reachable.** WebCrypto cannot derive a public
  key from a private one, so the public half comes back from
  `/identity/lookup/{ain}`. Fine in practice — restoring also means
  re-registering the device — but it means the recovery code alone is not
  enough while offline.
- **The recovery code is 52 characters, not words.** A BIP39 word list is
  friendlier and is the obvious upgrade; this ships without one so there
  is no 2000-word blob to embed.
- **`server.py` is a dev node.** `aidad` owns the real endpoints. This
  exists so the wallet has something real to talk to.
- **The roster is local and does not survive a wipe.** Contacts are your
  own data, not part of your identity, so the recovery code does not
  bring them back. Restoring shows other people's devices with a generic
  label, because labels are deliberately excluded from the public record.
- **Message history and chat are not here.** By design — see
  `docs/pim/roadmap.md`.

## Tests

```bash
python -m pytest id/tests -q
```

`test_wallet_e2e.py` drives the real HTTP endpoints with a Python client
that mimics the browser byte for byte — same code normalisation, same
canonical JSON for device signatures. If those pass and the browser
fails, the bug is in the JavaScript, not the contract.
