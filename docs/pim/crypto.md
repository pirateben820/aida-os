# PIM cryptography — what we adopt, what we must not write

## The one rule

**We do not implement a ratchet.** Not a simplified one, not "just for
alpha", not "we'll swap it later". Every part of this that involves
key agreement, forward secrecy, or message key derivation comes from a
library that other people already attack for a living.

What we write: the wallet, the key hierarchy plumbing, the UI, the door
policy. All of that is ours and none of it is novel cryptography.

---

## The card key already fits

The card carries an Ed25519 key and prints its fingerprint on the back.
Ed25519 is a signing key — it can't do key agreement on its own. But
Ed25519 and X25519 are the same curve in different coordinates, and the
conversion is standard and well-supported (libsodium ships
`crypto_sign_ed25519_pk_to_curve25519`).

So:

| Need | Key |
|---|---|
| Prove who you are | Ed25519 root key — the one already on the card |
| Agree on a shared secret with someone | X25519, derived per device |

We do **not** convert the root key itself for encryption. Using one key
for both signing and key agreement is a known footgun. Instead the root
key *signs* a device's X25519 key, which is what actually does the key
agreement. The root stays a pure signing key, exactly as it is today.

---

## Ratchet: vodozemac — decided

We're building a web app, which rules out some of the usual answers.
Options as weighed, kept here so the reasoning survives:

| Option | Case for | Case against |
|---|---|---|
| **vodozemac** (Rust → WASM) | Olm/Megolm implementation maintained by the Matrix team, audited, runs in production in Element Web today. Built for exactly our situation: browser, double ratchet, group sessions. | Ties our mental model to Matrix's session semantics even though we're not using Matrix. |
| **OpenMLS** (Rust → WASM) | MLS is a real RFC (9420) and is the actual future of group messaging. Group crypto is *designed in* rather than bolted on. | Younger. Fewer worked examples. Group-first design is more machinery than a two-person DM needs on day one. |
| **libsignal-protocol-javascript** | The classic OMEMO pairing, most tutorials assume it | Long unmaintained. Would be an irresponsible foundation for something we intend to keep. |
| **libsodium sealed boxes only** | Trivial, tiny, obviously correct | No forward secrecy — one stolen key retroactively opens every message ever sent. Not acceptable for the real thing. |

**Decided: vodozemac.** It is the least exciting choice, which is the
correct property here — maintained, audited, and already proven in a
browser at scale.

The Phase 0 spike still runs, but it is now a confirmation rather than a
comparison: establish a session between two tabs, send one encrypted
message, check the WASM bundle size and that the API survives contact
with our device model. If it fights us badly, OpenMLS is the fallback —
and that fallback must stay cheap.

> Keeping it cheap is a build rule, not a hope: **wrap the ratchet behind
> our own thin interface from day one.** Nothing above the wrapper should
> know the word "vodozemac". If that holds, swapping it is a week; if it
> leaks into the client, swapping it is a rewrite.

---

## Key storage in a browser

The weakest point of the web-app choice, so be deliberate:

| Key | Storage | Notes |
|---|---|---|
| Device keys | WebCrypto `CryptoKey` with `extractable: false`, held in IndexedDB | The browser will hand back a handle that signs and decrypts but never yields the raw bytes. Best available in a browser. |
| Root key | Generated once, shown once as a recovery phrase, then stored the same way | See [recovery.md](recovery.md) — the phrase is the real backup |
| Message history | Encrypted at rest with a key wrapped by the device key | Plaintext never sits in IndexedDB |

Honest limitations, written down so nobody is surprised later:

- A compromised browser or a malicious extension can use the key handles
  even without extracting them. Native apps are better here; that's the
  trade we accepted for one codebase.
- The app must be served over HTTPS from an origin we control, with a
  strict CSP and no third-party scripts. Not a nice-to-have — the whole
  security model rests on the page being what we shipped.
- Clearing site data destroys the device key. The recovery phrase is
  what makes that survivable rather than fatal.

---

## What the server can and cannot see

| Server sees | Server never sees |
|---|---|
| Who is online | Message contents |
| That A sent something to B, and when | Message length beyond the padded ciphertext |
| Message size (padded) | Any private key |
| The encrypted blob | Group membership *of the encryption*, only of the room |

Metadata is not protected. Saying so plainly: the Pi knows who talks to
whom and how often. For an internal messenger among trusted members that
is an acceptable trade — but it should be stated in the terms people
sign, not discovered later.

---

## Threat model

What PIM defends against:

- Someone reading the message store on the Pi. Ciphertext only.
- The server operator (us) reading members' messages.
- A stolen or seized server disclosing history.
- Silent key substitution — device keys are root-signed and ledger-logged.
- A stolen laptop reading *past* messages, once forward secrecy is in.

What PIM does not defend against, and should not claim to:

- A compromised endpoint. If your device is owned, your messages are read.
- Metadata analysis by the server operator.
- A member screenshotting a conversation.
- Anyone AIDA is talking to, seeing what AIDA sees. See
  [ai-member.md](ai-member.md).
