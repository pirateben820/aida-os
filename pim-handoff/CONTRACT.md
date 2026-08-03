# The API contract

Everything the bot and the wallet need from the node, and which parts
exist already.

| Endpoint | Called by | State |
|---|---|---|
| `POST /identity/claim/new` | Bot | **Build this.** Logic exists (`claim.create_claim`), no endpoint. |
| `POST /identity/claim` | Wallet | **Works.** See `code/wallet/server.py`. Port it to your backend. |
| `POST /identity/trust/grant` | Bot | **Build this.** Logic exists (`trust.apply_event`), no endpoint. |
| `GET /identity/lookup/{ain}` | Wallet, bot | **Works.** Also already in `aidad/api.py`. |
| `GET /identity/ledger/{ain}` | Anyone | **Works.** |
| `POST /dev/claim` | Nothing, ideally | **Delete or auto-disable.** See bottom. |

All request and response bodies are JSON.

---

## POST /identity/claim/new — bot mints a code

**Authenticated.** This mints identity credentials; it must never be
reachable without the shared secret.

```http
POST /identity/claim/new
X-Bot-Token: <shared secret>

{
  "channel_kind": "discord",
  "channel_id":   "198472627364829184",   // the SNOWFLAKE, not the handle
  "handle":       "pirateben",
  "display_name": "Ben",
  "roles":        ["member"]
}
```

```json
{ "code": "PWXB-67Z4-67NR", "expires_in": 600 }
```

Backed by `identity.claim.create_claim()`. It already:

- derives a stable uid from `channel_kind:channel_id` via `uuid5`
- refuses if that account already holds a live identity (`ClaimError`)
- writes a single-use claim file with a TTL

**Errors:** `409` if they already have a card — pass the message through
to the user, it explains that Discord can't re-issue. `401` on a bad
token.

---

## POST /identity/claim — wallet redeems the code

**Unauthenticated by design.** The signature *is* the authentication.

```http
POST /identity/claim

{
  "code":                  "PWXB-67Z4-67NR",
  "root_public_key":       "ed25519:<base64>",
  "signature":             "<hex sig over the NORMALIZED code string>",
  "device_id":             "<uuid4>",
  "device_public_key":     "ed25519:<base64>",
  "device_added_at":       "2026-07-31T12:00:00.000Z",
  "device_root_signature": "<hex sig over the device signing bytes>",
  "device_label":          "Ben's phone"
}
```

Returns the card. Backed by `identity.claim.redeem()` — already written
and heavily tested.

### Two byte-exactness traps

Both of these were bugs during the build. They fail *silently* — the
signature simply doesn't verify — so pin them with a test.

**1. Sign the normalized code, not what the user typed.** The node
verifies against `XXXX-XXXX-XXXX`. Someone pasting without hyphens would
otherwise fail. `normalizeCode()` in the wallet mirrors
`claim.normalize_code()` in Python.

**2. Device signing bytes are exact.** Sorted keys, no whitespace, and
`label` deliberately excluded (it's local UI, and keeping it unsigned
keeps it out of the public record):

```json
{"added_at":"…","id":"…","public_key":"ed25519:…"}
```

`Device.signing_bytes()` is the authority. `test_wallet_e2e.py` pins the
browser's version against it — keep that test.

**3. Fields the signature covers must come from the wallet.** The node
must not stamp `device_added_at` itself; the wallet signed a specific
value and can't know what the server would invent. Learned the hard way.

---

## POST /identity/trust/grant — mod raises a member

**Authenticated**, same shared secret, and your bot must additionally
check the caller holds the mod role.

```http
POST /identity/trust/grant
X-Bot-Token: <shared secret>

{
  "ain":       "AIDA-JRDM-9XSH-3TX5-5",
  "event":     "first_login",          // or an explicit target rank
  "granted_by": "<mod AIN or discord id>",
  "reason":    "vouched in #introductions"
}
```

Backed by `trust.apply_event()`, which clamps 0–10, re-signs the card,
and writes a ledger block. **Record `granted_by`** — that's the vouching
graph, and it can't be reconstructed later if skipped.

---

## GET /identity/lookup/{ain} — the public record

The only thing external services ever see. Used by the wallet to render a
roster, and by the bot for `/whoami`.

```json
{
  "ain": "AIDA-…", "username": "…", "display_name": "…",
  "kind": "human", "rank": "crew", "trust_score": 2,
  "agreements": [], "verified_channels": [{"kind":"discord","handle":"…"}],
  "public_key": "ed25519:…", "public_key_fingerprint": "68A9 8AA8 CE9B",
  "devices": [{"id":"…","public_key":"ed25519:…","added_at":"…","root_signature":"…"}],
  "grade": "local", "onion_address": ""
}
```

**Never add to this without checking `public_record()`.** It must never
leak email, capabilities, session ids, or device labels — that exclusion
*is* the privacy model, and there's a test asserting it.

`public_key` and `devices` are in there on purpose: they're what lets one
member verify another's device keys locally, without trusting the server
that served them.

---

## Auth

One shared secret between bot and node, in an env var on both sides.
Never in the repo.

```
PIM_BOT_TOKEN=<random, 32+ bytes>
```

Compare with a constant-time comparison, not `==`.

The wallet has no token and needs none — it authenticates by signature.

---

## Killing the fake door

`POST /dev/claim` mints a code for any handle, unauthenticated. It exists
so the wallet is testable with no bot. It must not survive contact with a
network.

Suggested rule, so it can't be forgotten: **enable it only when
`PIM_BOT_TOKEN` is unset.** Configure a real bot and the fake door closes
itself. Serve a `GET /config.json` with `{"devMode": false}` so the
wallet hides its "Dev: mint a code" button to match.
