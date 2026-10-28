# AIDA-ID v1 — Implementer's Brief

**For the team building the wallet.** A working summary of the AIDA-ID v1 specification, so you can build without reading the
7,000-line paper. This brief is *derived*, not authoritative: where it and the paper disagree, the paper wins; where the paper
and the generated vector set disagree, that is a specification defect and neither side may be quietly followed (§7). Authority
chain: `DECISIONS.md` v1.2 (charter) → the paper's sections → the generated vectors. Version string `aida-id/v1`, algorithm
Ed25519, declared, no fallbacks. RFC 2119 keywords are the paper's.

## 1. What you are building

Three conformance classes. An implementation MUST publish which class(es) it claims and MUST NOT claim a class whose checklist
it does not satisfy in full. There is no partial tier and no fallback tier — deliberately, because the worst defect measured in
the predecessor was a silent downgrade path.

| Class | Owns | Signs with |
|---|---|---|
| **ISSUER** | AIN namespace, the card, the per-AIN ledger, the issuer key-history chain | its issuer Ed25519 key |
| **WALLET** | root key, recovery phrase, device keys, the card as a held artifact | root key and device keys |
| **VERIFIER** | nonce store, issuer trust store, per-`(issuer, ain)` trust rows, receipts | its **own** issuer-form key |

**You are building the WALLET.** You never mint a card, never write a ledger block, never issue a receipt. You hold secrets,
sign six kinds of object, and verify two things arriving from outside: the binding offer, and any card you display. One
deployment MAY be both ISSUER and VERIFIER; a wallet MUST NOT assume they are the same party.

```
        ┌──────────────────────────────────────┐     Chain the verifier walks,
        │ ISSUER  https://id.example.org       │     right to left:
        │ mints the card · owns the ledger     │       receipt ← verifier key
        │ publishes /.well-known/aida-id       │       device sig ← sign_key
        └──┬─────────────────────────┬─────────┘       ← root_sig ← root_key
 2-phase   │                         │ keys, chain,    ← binding_sig
 enrollment▼                         ▼ checkpoints     ← card signature
 ┌──────────────────────┐ login ┌──────────────────────┐ ← issuer key
 │ WALLET  (you)        │──────▶│ VERIFIER             │ ← issuer trust store
 │ root key, 24-word    │.login │ mints + burns nonce  │
 │ phrase, device keys, │◀──────│ runs CARD_VERIFY §5  │
 │ holds the card       │receipt│ owns trust + rank    │
 └──────────────────────┘       └──────────────────────┘
```

The card is *self-authenticating*: it proves what it says and who signed it without the issuer online, once the issuer's key is
held. It does **not** prove the issuer is honest, that the AIN is globally unique, or that the state it asserts is still current.

## 2. The card

One JSON object. The issuer's signature covers **everything except `signature`**.

### 2.1 Envelope

| Member | Type | Presence | Constraint |
|---|---|---|---|
| `card` | string | REQUIRED | Exactly `"aida-id/v1"`. Any other value → distinguishable `unsupported_version` outcome, never "invalid signature". |
| `alg` | string | REQUIRED | `"ed25519"`, inside the signed region. Checked against the verifier's configured set. |
| `issuer` | string | REQUIRED | An **origin with no path**. https form: `https://` + lowercase host + OPTIONAL non-default `:port`; no userinfo, path, query, fragment, trailing `/`. Onion form: exactly 56 lowercase base32 chars + `.onion`, nothing else. |
| `issuer_key_id` | string | REQUIRED | 29 chars: fingerprint (§2.5) of the issuer key, canonical rendering. |
| `payload` | object | REQUIRED | Below. |
| `signature` | string | REQUIRED | 86 chars / 64 bytes, base64url-nopad. Tag `aida-id.v1.card`. |

### 2.2 Payload

| Member | Type | Presence | Constraint |
|---|---|---|---|
| `ain` | string | REQUIRED | `AIDA-XXXX-XXXX-XXXX-C`, 21 chars, Crockford base32 body + Damm check char. MUST already be canonical; MUST NOT be normalized into validity. |
| `generation` | number | REQUIRED | Integer, `1 ≤ n ≤ 2147483647`. Starts at 1; only recovery increments it. The only JSON number in a v1 payload. |
| `kind` | string | REQUIRED | `"human"` or `"agent"`. v1 attaches **no** further semantics to `agent` — it is the seam, not the feature. |
| `root_key` | string | REQUIRED | `"ed25519:"` + 43 base64url chars (32 bytes). |
| `bound_at` | string | REQUIRED | Timestamp, MUST be ≤ `issued_at`. Fifth member of the binding statement; without it `binding_sig` is unverifiable offline. |
| `binding_sig` | string | REQUIRED | 86 chars. Root-key signature, tag `.binding`, over `{ain, issuer, root_key, generation, bound_at}`, **all five taken from this card**. |
| `devices` | array | REQUIRED | Device objects; MAY be empty. Accept ≥ 32 entries. |
| `channels` | array | REQUIRED | Channel objects; MAY be empty. Accept ≥ 8 entries. |
| `stage` | string | REQUIRED | `"verified"` or `"real"` only, totally ordered `verified < real`. `guest`/`local` describe a subject with **no** card, MUST NOT appear, and MUST NOT be used as `min_stage`. With `anchors`, the stage the anchors earn at `issued_at`; readers recompute it and never raise it (spec §6.11.7). |
| `anchors` | array | OPTIONAL | Anchor objects `{kind, attester, key_id, evidence, verified_at, expires_at, sig}` (spec §4.5.1). REAL = 100 points: countersign 100, onion 100, vouch 40 (cap 100), linked_account 50 (cap 75), play_history 50, passkey 25. Absent = onion-era card, `stage` read as asserted. |
| `issued_at` | string | REQUIRED | Timestamp. |
| `expires_at` | string | REQUIRED | Strictly greater than `issued_at`. `expires_at − issued_at` MUST NOT exceed **90 days**, SHOULD NOT exceed 30. |

`devices` and `channels` are REQUIRED even when empty, so a card's canonical shape does not depend on whether the subject owns
a device.

### 2.3 Device object

| Member | Constraint |
|---|---|
| `id` | Exactly 29 chars: the fingerprint of **this entry's own** `sign_key`. Not a UUID, not opaque. A verifier MUST recompute it and reject the entry on mismatch. |
| `sign_key` | `"ed25519:"` + 43 chars. Login. |
| `dh_key` | `"x25519:"` + 43 chars. Messaging. MUST NOT equal `sign_key`; neither MUST equal `root_key`. |
| `added_at` | Timestamp. **MUST be supplied by the wallet** — it is inside the root-signed region, so an issuer that invents it produces an unverifiable attestation. |
| `revoked_at` | Timestamp or `""`. Always present, issuer-authored. Non-empty ⇒ inactive for all purposes. |
| `root_sig` | 86 chars. Root-key signature, tag `.device`, over the six-member attestation (§4.3). |

`revoked_at` and `root_sig` sit **outside** the attestation preimage — the first because it is issuer-authored (if it were
signed, no revoked device could ever be rendered in a conforming card), the second because a signature cannot cover itself.
`ain` and `issuer` are not repeated in the entry: reconstruct them from the card's own `payload.ain` and `issuer`, from nowhere
else. Entries SHOULD be ordered by `added_at` then `id` so an unchanged reissue produces unchanged bytes; verifiers MUST NOT
depend on that order but MUST note the signature covers it, since JCS preserves array order.

### 2.4 Channel object

`{ "kind": "discord", "handle": "<public handle, 1–128 chars>" }` — exactly these two members in v1. A channel object MUST NOT
carry the channel's internal account identifier.

### 2.5 Fingerprints, keys, timestamps

```
FPR(K) = first 125 bits of SHA-256( UTF8("aida-id.v1.fpr") || 0x00 || K )
```

`K` is the **raw 32 key bytes**. Rendered as 25 Crockford base32 chars, most significant first, no check character, five groups
of five separated by `-` — 29 chars, e.g. `VSGEZ-DF5CQ-3GFJ8-4YBD9-2T254`. Compare after removing hyphens and ASCII-uppercasing.
A UI taking a hand-typed fingerprint SHOULD apply Crockford's lenient mapping (`I`,`L`→`1`; `O`→`0`); a card parser MUST NOT.
Never fingerprint an X25519 key with this function.

Key material — every one of these checks MUST precede any signature primitive, and a failure rejects the *card*, not the
signature. Ed25519 public key: `ed25519:` + 43 chars (51 total), exactly 32 bytes, rejecting non-canonical point encodings
(`y ≥ 2²⁵⁵−19`) and the 14 small-order encodings. X25519 public key: `x25519:` + 43 chars (50 total), 32 bytes, rejecting
low-order points. Signature: 86 chars, 64 bytes, rejecting non-canonical `S` (`S ≥ L`); verification MUST be **cofactorless**
(RFC 8032 §5.1.7 without cofactor multiplication). Timestamps: RFC 3339 UTC, literal uppercase `Z`, **second precision, no
fractional part**, exactly 20 characters — reject numeric offsets including `+00:00`, lowercase `t`/`z`, and fractional
seconds. Skew tolerance is ±5 minutes everywhere.

### 2.6 What a card MUST NOT carry

At any nesting level, under any member name:

- **A trust score or a rank.** Trust is per-verifier, earned locally, stored per `(issuer, ain)`. A card asserting its own
  reputation is self-assertion and enables reputation laundering: stand up an issuer, mint yourself an admiral, walk in.
- **A machine or host identifier** — observed as `machine_id: "LAPTOP-2N5UGSDF"` inside the signed payload, a portable object
  welded to one hostname — or **any internal user identifier** (`uid`, `session_id`).
- **`display_name` or `username`**, including as an unregistered extension member. A signed label is an issuer assertion about a
  person no verifier can contest; a human-readable label is **verifier-local state** keyed on `(issuer, ain)`, set by the holder
  at the verifier or the operator, and MUST be escaped wherever rendered.
- **Email, legal name, postal address, phone number, date of birth. Device labels, avatars, card artwork or artwork prompts**
  (device names are wallet-local UI text). **Capability grants** — capabilities are a verifier-side policy decision.

**Unknown members are the extension mechanism**: preserved verbatim and covered by the signature. Canonicalize the *raw parsed
JSON* minus `signature`, never a re-dump of a typed model — round-tripping through your struct drops the unknown member and
breaks the signature.

### 2.7 What to call a card on disk and on the wire

| Thing | Value |
|---|---|
| File extension | `.aid` |
| Media type | `application/aida-id+json` |
| Receipt media type | `application/aida-receipt` (the compact `aida-receipt.v1.…` token, which is not JSON) |
| Character encoding | UTF-8, always |

The card's extension is `.aid`, **not** `.id` — `.id` is the v0 node-local session file, re-scoped in v1 as the receipt, and the
two objects have different signers, lifetimes and trust boundaries. A `.aid` file holds exactly one card, in UTF-8, with no
byte-order mark and nothing after it; there is no bundle or multi-card container in v1.

A server publishing a card MUST serve it as `application/aida-id+json`. Everything else in the HTTP binding stays
`application/json`, including error bodies and the login response that carries a receipt as a JSON member — in v1 exactly two
responses are a bare card, `POST /identity/binding` and `GET /identity/lookup/{AIN}`. Cards are UTF-8 by construction (JCS emits
UTF-8), so the `charset` parameter is redundant and SHOULD be omitted; ignore it if it arrives and never accept another encoding
on its authority.

**Then ignore all of it when deciding what an object is.** The extension and the media type are unsigned labels anyone in the
path can set. The `card` member inside the signed envelope is the authority, and §5 step 3 is where you read it: a body served as
`application/aida-id+json` whose `card` member is missing or is not `"aida-id/v1"` is not a v1 card, and that mismatch is a
**transport error, not a verification result** — report it as `unsupported_version` or `invalid_request`, never as a bad
signature. The `+json` suffix only means a generic JSON parser may read the bytes; it grants nothing about validity.

**Neither media type is registered with IANA.** The specification says so plainly rather than implying an authority it does not
have; registration under RFC 6838 (https://www.rfc-editor.org/rfc/rfc6838) is named as future work. Expect a strict intermediary
to treat both as unknown types rather than as JSON, and do not build a code path that depends on either being recognised.

## 3. Signing anything

### 3.1 The one rule

> **The signed bytes are `UTF8(tag) || 0x00 || JCS(object)`.**

`JCS` is RFC 8785 over UTF-8. No signature exists without a tag; no tag covers two message shapes. A verifier MUST know from
context alone which tag it expects and MUST reject a signature that verifies under any other. A v1 implementation MUST reject a
signature it cannot attribute to exactly one registry row.

### 3.2 The tag registry — all eighteen signature tags

| Tag | Signer | Signed object (exact, closed member set) |
|---|---|---|
| `aida-id.v1.card` | issuer key | the card envelope, everything except `signature` |
| `aida-id.v1.binding` | root key | `{ain, issuer, root_key, generation, bound_at}` |
| `aida-id.v1.offer` | issuer key | `{ain, issuer, root_key, generation, bound_at, expires_at, code_id}` |
| `aida-id.v1.device` | root key | `{ain, issuer, id, sign_key, dh_key, added_at}` |
| `aida-id.v1.device_revoke` | root key, or an unrevoked device key other than the target | `{ain, issuer, target_device_id, nonce, requested_at}` |
| `aida-id.v1.claim` | root key | `{claim_code, issuer, root_key, requested_at}` |
| `aida-id.v1.login` | **device** key | `{nonce, audience, issuer, ain, device_id, signed_at}` |
| `aida-id.v1.agreement` | root key | `{type, ain, issuer, agreement_id, doc_sha256, signed_at}`, `type` the literal `"agreement"` |
| `aida-id.v1.guardians` | root key | the guardian policy object |
| `aida-id.v1.rebind` | each guardian's own root key, **and** the new root key as proof of possession | `{ain, issuer, new_root_key, generation, requested_at, expires_at, recovery_id}` |
| `aida-id.v1.cancel` | an unrevoked device key on the AIN, or a guardian's root key | `{ain, issuer, recovery_id, cancelled_at, nonce}` |
| `aida-id.v1.ledger` | issuer key | a per-AIN ledger block minus `hash` and `sig` |
| `aida-id.v1.checkpoint` | issuer key | a per-AIN checkpoint minus `sig` |
| `aida-id.v1.keychain` | the issuer key active immediately before the block | an issuer key-history block minus `hash` and `sig` |
| `aida-id.v1.keychain_checkpoint` | issuer key | an issuer key-history checkpoint minus `sig` |
| `aida-id.v1.receipt` | **the minting verifier's own issuer-form key** — generally *not* the card issuer's | the receipt claim set |
| `aida-id.v1.onion_proof` | the key the onion address encodes | `{issuer, nonce, proved_at}`, `issuer` the full `<56>.onion` locator |
| `aida-id.v1.withdrawal` | issuer key — the key active at `withdrawn_at` | `{ain, issuer, issuer_key_id, withdrawn_at}` — four members, closed |

Five non-signature domain labels exist and MUST NOT be used as signature tags: `aida-id.v1.fpr` (unkeyed fingerprint
preimage), `aida-id.v1.claim-code` (`code_id` index), `aida-msg.v1.session` (AEAD associated data), and two that are
**keyed**: `aida-id.v1.gfpr` (guardian fingerprint, under the in-force policy's `gfpr_key`) and `aida-id.v1.actor`
(trust-event provenance, under the issuer's `actor_key`). An unkeyed digest under either of the last two is a lookup
table over a candidate set the chain publishes, not a pseudonym. Both tables are **complete for v1**; a
new object type, or a new shape for an existing tag, requires a new tag and a version bump.

### 3.3 Closed member sets

Every signed object **other than the card** has an exact, closed member set. A verifier MUST reject a signed object whose member
set is not byte-exactly the set its registry row names — **even if the signature verifies**. Only the card extends. A wallet
MUST refuse to sign an object whose member set it does not recognise; "sign this opaque JSON" is not a conforming wallet
operation.

### 3.4 The three encoding rules that bite hardest

1. **Canonical base64url with exact lengths.** Base64url without padding (RFC 4648 §5), alphabet `A–Z a–z 0–9 - _`. Reject any
   `=`, any character outside the alphabet, any whitespace. Spare low-order bits in the final character MUST be zero: a 43-char
   encoding of 32 bytes has 2 spare bits, so its final character MUST be one of `AEIMQUYcgkosw048`; an 86-char encoding of 64
   bytes has 4, so its final character MUST be one of `AQgw`. Without this, one key has several accepted spellings and every use
   of the encoded string as a map or dedup key breaks.
2. **Integers only.** `generation` is the only JSON number in a v1 payload; every other scalar is a string. Extensions MUST NOT
   introduce fractional numbers and MUST carry any integer outside `[-(2^53−1), 2^53−1]` as a string. This dodges the
   Python/ECMAScript number-serialization divergence JCS Appendix D documents.
3. **RFC 3339 at second precision**, one profile everywhere (§2.5). The predecessor carried three incompatible profiles at once
   — `…T12:19:48.181675+00:00` in the payload, `…T12:19:48Z` in the ledger, `…T10:00:00.000Z` from the browser.

Two supporting rules you will trip over. **ASCII case folding only:** "uppercase" maps U+0061–U+007A to U+0041–U+005A and leaves
every other code point alone; locale-sensitive mapping MUST NOT be used, since a Turkish-locale `i`→`İ` rejects published
MUST-accept vectors. **Canonical-in, normalize-out:** a value *inside a signed object* MUST already be canonical and MUST NOT be
normalized into validity; a value from user input or an unsigned envelope field is normalized first, then compared byte for
byte. Normalization **fails, it never filters** — any character outside the alphabet after the defined folding (`I`,`L`→`1`;
`O`→`0`) MUST cause rejection.

## 4. What a wallet must do

### 4.1 Root key and recovery phrase

The phrase comes **first**: the root key is a function of the phrase, so the phrase is generated, displayed and confirmed
*before* the root key is used for anything. A wallet MUST NOT transmit a claim under a root key whose phrase has not been
confirmed.

```
ENT = 256 bits CSPRNG
 → BIP-39, English wordlist, 24 words     (exactly one tier; reject any other length)
 → seed = PBKDF2(HMAC-SHA512, NFKD(mnemonic), NFKD("mnemonic"||passphrase), c=2048, 64 B)
 → SLIP-0010 ed25519, hardened-only, fixed path   m / 8301' / 0' / 0'
 → k_i (32 bytes) = the RFC 8032 Ed25519 private key
 → public half computed per RFC 8032 §5.1.5 — OFFLINE, never fetched from the issuer
```

`8301'` is the AIDA-ID application constant, frozen; it is **not** a SLIP-44 coin type. A wallet MUST NOT expose the path as a
configurable option — a phrase that derives different keys in different wallets is not a recovery mechanism. On restore it MUST
verify the 8 BIP-39 checksum bits and MUST report failure as a transcription error rather than proceeding, validating each word
against the list as typed and never silently coercing an unrecognised one. Honest bound: an 8-bit checksum detects, it does not
correct — a corrupted phrase passes with probability ≈ 2⁻⁸. If the optional passphrase is offered, the wallet MUST state that it
is part of the secret, is not stored, is not recoverable, and produces a *different root key* rather than an error when
mistyped; it MUST NOT be presented as a convenience feature. The phrase MUST NOT be transmitted, uploaded, screenshotted by the
application, synchronised, or offered for cloud backup; after confirmation the in-memory seed and mnemonic MUST be zeroised. The
UI MUST state plainly: *this restores who you are; it does not restore your messages.*

### 4.2 Key storage

| Key | Storage | Extractable |
|---|---|---|
| root private | `CryptoKey` handle in IndexedDB, imported from the derived bytes | MUST be `false` |
| device `sign_key` private | `generateKey({name:"Ed25519"}, false, ["sign"])` | MUST be `false` |
| device `dh_key` private | inside the ratchet library's own state | not a WebCrypto handle |
| ratchet state | library-pickled, encrypted at rest under a key wrapped by a non-extractable device key | n/a |

A wallet MUST NOT write private key material to `localStorage`, `sessionStorage`, cookies, the DOM, or the network. Raw root
private bytes exist in JS memory only for the duration of derivation and MUST be discarded immediately after the non-extractable
handle is imported. The root key MUST NOT be converted to X25519 for key agreement, ever.

Two limits stated rather than hidden. The private half of `dh_key` cannot be a non-extractable handle, because the adopted
ratchet is a WASM library managing its own scalars — the acknowledged cost of adopting an audited ratchet. And
`extractable: false` prevents exfiltration of key *bytes*, not *use* of the key: a compromised origin can sign with a handle it
cannot export. HTTPS from a controlled origin, a strict CSP and no third-party scripts are preconditions of the security
argument, not hardening extras.

### 4.3 Device keys and attestations

Each device MUST have its own Ed25519 `sign_key` **and** its own X25519 `dh_key`. To add one, generate both, derive
`id = FPR(sign_key)`, build the attested object, sign it with the **root** key — tag `aida-id.v1.device`, exactly six members
`{added_at, ain, dh_key, id, issuer, sign_key}`.

`ain` and `issuer` are in the signed bytes because AINs are issuer-scoped: without the pair, a genuine attestation can be lifted
out of one card and pasted into another card the same root key holds at a different issuer, and it still verifies. That is
cross-identity device transplant, and the predecessor had exactly this hole — its device signing bytes were
`{added_at, id, public_key}` only.

### 4.4 The two-phase enrollment exchange

The AIN does not exist until the issuer has verified the claim, so one round trip cannot produce `binding_sig`. **No card and no
genesis ledger block exist until phase 2 verifies.**

```
E5  generate phrase → display → confirm sample → derive root key
E6  POST /identity/claim — signed, tag .claim, over
      {claim_code, issuer, root_key, requested_at}
      `issuer` MUST be the locator the WALLET resolved from its OWN connection
E9  ← 200 binding offer { binding_offer, issuer_key_id, code_id, expires_at,
      statement{ain,issuer,root_key,generation,bound_at}, offer_sig }
      offer_sig: issuer key, tag .offer, over the seven members
        {ain, issuer, root_key, generation, bound_at, expires_at, code_id}
--- wallet checks BEFORE signing anything -----------------------------------
    (a) resolve issuer_key_id (key discovery) and VERIFY offer_sig
    (b) statement.root_key byte-identical to its own root key
    (c) statement.issuer equals the issuer it believes it is connected to
    (d) statement.generation == 1 — an offer above 1 is a rebind laundered
        through the claim path; refuse it
    (e) statement.ain well-formed
E10 POST /identity/binding { binding, alg, statement (verbatim),
      binding_sig, device{…} }
      binding_sig    : root key, tag .binding, over the five-member statement
      device.root_sig: root key, tag .device, over the six-member attestation
E11 ← 200 the card
```

The offer TTL MUST NOT exceed 600 s. A *failed* phase 2 does not consume the offer — the wallet MAY retry until `expires_at`; on
expiry the issuer permanently retires the reserved AIN. The holder's binding signature is permanent and irreversible, which is
why it MUST NOT be taken over transport-supplied data: verifying `offer_sig` is what stops TLS or the Tor circuit being the
wallet's only integrity source.

The wallet MUST display `channels[].handle` from the issued card and MUST require the holder to acknowledge it as their own
before treating enrollment as complete — this *detects* a substituted claim code, it does not prevent it, because the card is
issued first. The wallet MUST prompt for guardian designation in the same ceremony; designation MAY be deferred, but only as an
explicit holder choice, never a default.

### 4.5 The login response — and the audience rule

The verifier mints the challenge; the wallet never proposes one. The challenge is **not signed** and does not need to be:
`{purpose: "login", audience, nonce (≥128 bits, base64url-nopad), issued_at, expires_at}`, with
`expires_at − issued_at` MUST NOT exceeding 120 seconds. The wallet treats exactly one field as authoritative: `nonce`, which is
opaque to it. It then signs, with the **device** key, tag `aida-id.v1.login`:

```json
{ "nonce": "<echoed exactly>",
  "audience": "<the WALLET'S OWN determination>",
  "issuer": "<from the card being presented>",
  "ain": "<canonical, from the card>",
  "device_id": "<29-char fingerprint of that device's sign_key>",
  "signed_at": "…Z" }
```

Wire envelope `{ "response": {…}, "signature": "<86 chars>", "card": {…} }`; `card` MUST be present unless the verifier honours
exactly one issuer.

> **The nonce is echoed exactly. The audience is NEVER echoed.** That asymmetry is the entire security argument of this exchange.

The wallet MUST set `audience` to the identifier of the party it believes it is talking to, derived from its **own connection
context** — the origin it dialled, or the onion address it independently resolved. It MUST NOT copy the value out of the
challenge; if the two differ it MUST abort and surface the mismatch rather than signing either value. Why: a relay at
`evil.example` requests a real challenge from `members.example.org` and forwards it verbatim. If only the nonce were signed, the
signature is valid at the real verifier and the relay logs in as the victim. An *echoed* audience does not help — the relay
controls the challenge and writes the real verifier's name into it, so the wallet checks the attacker's assertion against
itself. Only an independently sourced value breaks the loop: the wallet signs `audience: "https://evil.example"` and the real
verifier rejects it. TLS does not close this; both hops are well-formed connections, so the defence must live in the bytes.

The signed object carries **no `purpose` member** — the domain tag *is* the purpose, and it is inside the signed bytes. Other
authorizations use their own tags (`.device_revoke`, `.cancel`). Audience values are issuer-shaped: an https origin (scheme,
host, non-default port, lowercased, no path, no trailing slash) or a 56-char v3 onion address, lowercased. All comparisons are
byte equality after that normalization — **no suffix matching, no wildcards, no registrable-domain rule.**

### 4.6 What the wallet must persist

- The **root private key** as a non-extractable handle. Never the phrase.
- Per device: the `sign_key` handle, the ratchet-held `dh_key` state, `id`, `added_at`, and the `root_sig` it produced.
- The **card exactly as received**, byte for byte, so it can be re-canonicalized without re-dumping a typed model — unknown
  members included.
- The **binding offer and its `offer_sig`**: a signed artifact naming what the issuer offered is what makes equivocation
  detection symmetric. Also the issuer locator it resolved and the `issuer_key_id` it verified against.
- Wallet-local UI text (device names, labels), clearly marked local and never signed.
- Guardian policy objects it signed, with their salts — only a salted commitment reaches the ledger, so a third party cannot
  reconstruct the set.

### 4.7 Also in the wallet's job description

`.agreement` (root key, six members with the `type` discriminator), `.device_revoke` (root key or another unrevoked device key),
`.cancel`, `.guardians`, and `.rebind` when acting as somebody else's guardian. A guardian wallet MUST display `issuer` and
`ain` together before signing a `.rebind`: without both, a signature harvested at one issuer is a remote takeover primitive at
any other issuer holding the same AIN. A wallet that displays another party's card MUST run the §5 procedure before displaying
anything derived from it.

## 5. What a verifier must do

The **single ordered card-verification procedure**. Perform the steps in order, aborting on the first failure. Nothing else in
the specification defines a second order. Every step below rejects the card on failure, except step 3 and step 11 as noted.

```
CARD_VERIFY(card_bytes, expectations):
 1. Reject if card_bytes exceeds 65 536 bytes.
 2. Parse as JSON. Reject duplicate member names, invalid UTF-8, any I-JSON violation.
 3. card == "aida-id/v1". Otherwise a DISTINGUISHABLE "unsupported_version" outcome —
    never "invalid signature".
 4. alg is in the configured algorithm set.
 5. Validate every member: presence, type, length, alphabet, canonical encodings,
    timestamp profile, canonical AIN form. `ain` MUST already be canonical — do NOT
    normalize it into validity.
 6. Validate key material: 32-byte decode, canonical point encoding, small-order
    rejection. ALL encoding checks precede any primitive, and a failure rejects the
    CARD, not the signature.
 7. issued_at < expires_at; expires_at not passed by more than ±5 min;
    bound_at ≤ issued_at; expires_at − issued_at ≤ 90 days.
 8. RESOLVE the issuer. Select the key whose fingerprint equals issuer_key_id; reject
    if its status is `revoked` or issued_at falls outside [not_before, not_after);
    for an onion issuer the key IS the address, no fetch. No match → reject.
 9. VERIFY the envelope signature: recompute
    UTF8("aida-id.v1.card") || 0x00 || JCS(RAW PARSED card minus "signature").
10. VERIFY binding_sig under payload.root_key, tag .binding, over
    {ain, issuer, root_key, generation, bound_at} — all five from THIS card.
    This is what makes the card dual-signed.
11. Per device relied upon: recompute id from sign_key and REJECT THAT ENTRY on
    mismatch; verify root_sig under payload.root_key, tag .device, over the
    six-member attestation; non-empty revoked_at ⇒ inactive.
12. FRESHNESS (online; REQUIRED for login). From a checkpoint or chain no older than
    the deployment's freshness bound, establish that payload.generation is the
    CURRENT generation for (issuer, ain); reject a lower generation. A verifier that
    skips this MUST record that it skipped it and MUST NOT claim to have verified
    revocation or rebind state.
13. POLICY, terminal. Consult the issuer trust store. Default `none`: an unknown
    issuer's card is syntactically valid and carries no authority. A policy rejection
    MUST be reported distinguishably from a cryptographic one.
```

Steps 1–7 and 10–11 are pure functions of the card; step 8 is offline for an onion issuer and one cached fetch otherwise, and
step 9 is offline exactly when step 8 is. **Login wraps that procedure**, in this order: (1) nonce fresh, then **burned atomically before the signature is checked**, with
purpose matching the record's; (2) `response.audience` equals the verifier's own identifier byte for byte *and* the audience
recorded with the nonce — this is the relay stop; (3) `signed_at` within ±5 min; (4) resolve the card — `response.ain` MUST
already be canonical and MUST be rejected otherwise, then `card.payload.ain` MUST equal `response.ain` **byte for byte**, and
`card.issuer` MUST equal `response.issuer` byte for byte; (5) CARD_VERIFY steps 1–11, with the same size cap and I-JSON parse a
standalone card gets; (6) `response.device_id` present in `card.payload.devices` with empty `revoked_at`, that entry's
`sign_key` verifying the signature under tag `.login`; (7) CARD_VERIFY step 12; (8) CARD_VERIFY step 13, terminal.

**Failure behaviour.** Return one indistinguishable failure for every rejection — on the wire, HTTP 401 with
`{"error":"rejected"}`. Distinguishing "no such AIN" from "bad signature" turns the endpoint into an enumeration oracle over a
namespace with 60 bits of body entropy. The one distinguishable outcome is `unsupported_version` (HTTP 400), a version-skew
signal rather than an authentication result. Detail belongs in local logs. The error object is exactly `{"error": "<reason>"}`
from the closed set `invalid_request` · `unsupported_version` · `rejected` · `not_found` · `rate_limited` · `server_error` — no
other member, no free text.

**Issuer key sets go stale.** A verifier MUST NOT honour a card whose issuer key set it last resolved more than 24 hours ago. On
re-resolution it MUST walk the key-history chain from its pin and MUST immediately stop honouring any key whose status has
become `revoked`, retroactively, for all cards, regardless of `issued_at`. A revoked key verifies nothing, ever. Fetch failure is
fail-closed; a stale cache is not a fallback.

## 6. The five mistakes that will cost you a week

Each is a defect this system's own review process found, in the paper or its predecessor.

1. **Canonicalization divergence between languages.** The predecessor ran two independent canonicalizers — CPython's
   `json.dumps` on the node, a hand-assembled string in the browser — whose agreement rested on one pinning test, and which
   diverge on non-ASCII input because one escapes to `\uXXXX` and the other emits raw UTF-8. Two implementations that agree on
   ASCII and disagree on one emoji produce signatures that verify in dev and fail in the field. Use a real RFC 8785
   implementation on both sides, run the same vectors in CI, keep a non-ASCII string in `payload` in your test set.
2. **Normalizing a value inside a signed object.** A draft of the login procedure read "`card.payload.ain` MUST equal
   `normalize(response.ain)`" — and `response.ain` is a member of the signed `.login` object, so the verifier repairs an
   attacker-supplied value into validity and compares the repaired version, which is not what was signed. The corrected rule:
   **require the value to be already canonical, reject it otherwise, compare byte for byte.** Normalization belongs on user
   input and unsigned envelope fields only, and MUST fail rather than filter — the predecessor's decoder silently dropped
   out-of-alphabet characters, so a mistyped recovery code decoded to a *different, equally valid* private key, silently.
3. **Using one signature's bytes for another purpose.** Every signature is over `UTF8(tag) || 0x00 || JCS(msg)` precisely so a
   `.login` signature can never be presented as a `.claim`, `.device`, `.agreement` or `.rebind` signature. Drop the tag, reuse
   a preimage shape across two message types, or let one tag cover two shapes, and you have rebuilt the Filecoin bug in which a
   payment-channel voucher was replayed as a consensus-fault proof. Corollary: trial verification across tags is non-conformant,
   and so is trial verification across keys when parsing a receipt — fix the expected audience from the request context, select
   exactly one key, reject if `claims.audience` is not byte-equal to it.
4. **Treating a bare identity number as globally unique.** The AIN body carries 60 random bits and is scoped to
   `(issuer, ain)`. Cross-issuer collisions are possible and harmless *because verification always resolves through the root
   key* — but only if you key everything on the pair. A trust row, a session, a database index or an ACL keyed on the AIN alone
   is a cross-issuer confusion bug waiting for someone to stand up an issuer and mint your admiral's AIN. This is also why
   `issuer` sits inside the `.login`, `.device`, `.binding` and `.rebind` preimages.
5. **Accepting a card without checking freshness.** Steps 1–11 are offline-checkable and *stale by construction*: the binding,
   device set and revocation state a card asserts are true as of `issued_at`, and v1 has no status assertion and no push
   channel. Skip step 12 and a card at generation N verifies perfectly after the AIN has been rebound at N+1, for the card's
   whole remaining life — defeating device revocation and the whole recovery protocol in exactly the scenario recovery exists
   for. Login is online by construction; if you skip the check anyway you MUST record that you skipped it and MUST NOT claim to
   have verified revocation or rebind state.

## 7. Conformance

### 7.1 The vector set

A **generated** set of test vectors ships with the specification. Each case publishes the exact object, its canonical JCS
serialization, the signing bytes in hexadecimal, the SHA-256 of those signing bytes, and the signature. It is machine-produced
and re-checked by a second independent code path before it ships; nothing in it is hand-typed. Keys derive from published labels
(`seed = SHA-256(UTF8(label))`), so any implementer can regenerate the whole set — no seeds are printed, and each record names
its `signing_key_label`, never a seed.

It opens with a **key-material table** (every role with its label, public key and fingerprint, plus the X25519 table) and an
**identity table** (every AIN with its issuer and computed check character). Then the **numbered vectors** `V0`–`V22` with
suffixed variants (`V2-neg`, `V2b`, `V5-neg`, `V5b`, `V7b`), covering fingerprints and the canonical base64url tail sets; the
binding statement; device attestations; complete cards including an extension card and a non-ASCII case; claim code and
`code_id`; the binding offer; login challenge and response; a complete receipt token signed by a verifier key distinct from the
card issuer's; an agreement; device revocation; guardian policy; rebind statement and quorum; cancellation; a multi-block
per-AIN ledger chain with its checkpoints; the issuer key-history chain; the well-known discovery document; an onion issuer and
its ownership proof; and messaging session associated data. It closes with the generator's own pass/fail verification report.

**Negatives are mandatory** and part of the set: a device `id` that does not recompute from its `sign_key`, a claim code with a
non-alphabet character that MUST be rejected and MUST NOT be filtered, low-order X25519 points, non-canonical Ed25519 encodings,
wrong-length keys and signatures, wrong audience, stale nonce, out-of-skew `signed_at`, a truncated chain, a block signed by a
revoked key. A green suite proves nothing about untested properties: 56 tests passed in the predecessor while tail truncation,
concurrent redemption, non-ASCII canonicalization and envelope tampering all failed or were absent.

**Where it lives.** `C:\Users\pirat\Desktop\paper\VECTORS.md` is the generator's output and the canonical numbering; the paper's
Appendix B is assembled mechanically from the same run, so the two cannot drift. Take values from the generated file, never from
prose quoting it. The set is **being regenerated as this brief is written** — treat the identifiers and shape above as stable,
and re-pull literal values before freezing any test fixture.

### 7.2 The rule

> **Every vector MUST be exercised by two independent implementations — the Python node and the JavaScript wallet — in CI, in
> both directions: each MUST reproduce the vector's signing bytes from the vector's input, and each MUST verify a signature
> produced by the other. CI MUST fail on any divergence, byte for byte.**

An implementation that shares a canonicalization library with the other **does not satisfy this obligation**: the point is that
the two were written from the prose, and a shared library makes the test tautological, hiding exactly the divergence class the
vectors exist to catch.

Two obligations come with it. **Vectors are normative:** where prose and a vector disagree that is a specification defect,
resolved by erratum, never by an implementation quietly following one of them, and vector files MUST carry the spec version they
were generated against. And you SHOULD **publish a conformance profile** naming your class (WALLET), the vector suite version
you pass, and any checklist item you do not satisfy.

## 8. Known open points

Genuinely unresolved or deliberately deferred. Do not invent answers; design so a later ruling does not force a rewrite.

1. **Offline verification is stale verification (residual R12).** v1 has no card status mechanism and no push channel, so the
   card's `expires_at` *is* the revocation window, bounded to 90 days. Detecting supersession requires a chain or checkpoint
   fetch. A card-level status mechanism is named as a v2 change.
2. **Rebind detection is conditional.** Equivocation is detectable only by a party that retained the earlier card, binding or
   checkpoint; v1 specifies no monitors, so detection is not automatic. Full key transparency (Merkle inclusion/consistency
   proofs, monitors) is future work. v1 claims tamper-evident and truncation-evident only — the latter only once a checkpoint
   covering the truncated tip has been published and compared.
3. **Quorum is not a chain event, and issuer-side denial of recovery is unresolved.** A chain reader can see an *unresolved
   recovery* — a `rebind_requested` with no `rebind` and no `rebind_cancelled` under the same `recovery_id` after
   `expires_at + 72 h + skew` — but cannot see that quorum was reached. Guardians can demonstrate quorum out of band; nothing
   in v1 compels an issuer to execute a matured recovery.
4. **`recovery_id` naming a pending guardian-policy publication is an acknowledged naming wart.** The member is reused rather
   than renamed so `.cancel`'s closed member set survives; renaming is deferred to v1.1. Do not assume a `recovery_id` always
   denotes a rebind.
5. **The HTTP binding is minimal on purpose.** Media types, paths, size caps, the closed error object, status codes and the
   chain/keychain retrieval paths are normative. Pagination beyond the `from`/`to` range parameter, authentication of the
   channel-verifier link, and transport compression are explicitly out of scope and MUST be agreed bilaterally. The card and
   receipt media types of §2.7 are **not registered with IANA**; the registration is deferred future work under RFC 6838, and
   nothing in v1 depends on it, since no verifier may decide what an object is from its type.
6. **Peer verification** (one holder attesting another, the Matrix user-signing analog) is out of scope for v1 and named in
   future work, as are shared allow/blocklists, which are non-authoritative by protocol.
7. **The messaging layer is adopted, not invented.** The ratchet is vodozemac (Olm/Megolm) behind a thin wrapper, OpenMLS the
   designated fallback; nothing above the wrapper names the library. Forward secrecy and post-compromise security are the
   adopted ratchet's properties, with its conditions, and this specification claims no improvement on them.
8. **`ain_recheck` has no printed vector.** The v0→v1 check-character migration is normative — recomputation, not reissue,
   recorded as an `ain_recheck` ledger event — but no example block is published, since printing one would require a v0 check
   character inside a published block. Implement from the prose.
