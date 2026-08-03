# PIM architecture — the wallet is the root

## What's true today

Worth being exact, because the plan is mostly about changing it.

| Today | Where |
|---|---|
| The `.id` file is signed by the **system** key at `/etc/aida/identity/private.key` | `identity/issuer.py: _sign` |
| The **user** key signs only agreements (`SignedAgreement.user_signature`) | `identity/model.py` |
| The payload carries **one** `public_key` — no device concept | `IdPayload.public_key` |
| The file is bound to a node via `machine_id` and `issuer: "aida-os/local"` | `IdPayload` |
| It lives in RAM at `/run/aida/sessions/<sid>.id` and dies at logout | `docs/identity.md` |
| Trust changes are applied by the node and **re-signed by the system key** | `identity/trust.py: apply_event` |

So identity is currently something a node issues you. Portable identity
is something you bring to a node. That's the inversion.

---

## The inversion

```
BEFORE                          AFTER
node has the authority          you have the authority
  │                               │
  ├─ issues .id, signs it         ├─ wallet holds root key + AIN
  ├─ you borrow it                ├─ you present it to a node
  └─ dies with the session        └─ node verifies, issues a receipt
                                     (short-lived .id, node-countersigned)
```

The `.id` file does not disappear. It changes job: it stops being your
identity and becomes a **receipt** — "this node saw this wallet at this
time and agreed it was who it claimed." Still signed by the system key,
still short-lived, still fine for agents to check. It just isn't the
original any more.

---

## Key hierarchy

Three levels. Only the top one is precious.

| Key | Lives | Lifetime | Job |
|---|---|---|---|
| **Root identity key** (Ed25519) | The wallet, and nowhere else | Forever | *Is* your identity. Signs device keys and agreements. Its fingerprint is already printed on the card back. |
| **Device key** (Ed25519 + X25519) | Per device, in that device's secure key store | Until the device is removed | Signs and decrypts on that device's behalf. Signed by the root key. |
| **Message keys** | Derived, ephemeral | Seconds | The ratchet's business. See [crypto.md](crypto.md). |

The root key signs each device key. So "is this really Ben's laptop?"
is answerable by anyone holding Ben's card, with no server involved.

### Why devices need to exist

`IdPayload` has one `public_key` today. Phone and laptop can't share a
private key (that's how key material leaks), so the payload needs a
device list:

```python
class Device(BaseModel):
    id: str                 # stable device id
    label: str              # "Ben's phone" — shown in the wallet UI
    public_key: str         # "ed25519:<base64>"
    x25519_key: str         # "x25519:<base64>" — for key agreement
    added_at: str           # ISO-8601 UTC
    root_signature: str     # hex Ed25519 sig by the ROOT key over this device's keys
    revoked_at: str = ""    # set on removal, never deleted
```

Added to `IdPayload` as `devices: list[Device]`, and to `public_record()`
as the device public keys only — that's the key directory other people
need in order to message you.

`public_key` stays as-is and becomes the **root** key. That keeps the
existing card, fingerprint, and signature checks working unchanged.

### Device add/remove is public history

Every device event is a ledger block (`ledger.append(ain, "device_added",
...)`). This matters more than it sounds: silent key substitution is the
classic attack on every encrypted messenger, and the usual defence is a
warning banner nobody reads. Here it's an append-only chain entry against
a permanent citizen number. "Ben added a device on Tuesday" is checkable
by anyone, forever.

---

## Presenting the card to a node

Replaces password login. Four steps, no OAuth, no bot-link dance:

```
1. wallet → node    "I am AIDA-7K3M-XR9P-2QW4-J, here is my card"
2. node  → wallet   random challenge nonce
3. wallet → node    challenge signed by the device key
                    + the root signature over that device key
4. node             verifies chain: challenge ← device key ← root key ← AIN
                    issues a short-lived .id receipt, logs to the ledger
```

The node needs the root public key for that AIN, which it gets from
`GET /identity/lookup/{ain}` — a public endpoint that already exists.

This is the same gesture that gets you into the member site and into a
chat room. One login for everything.

---

## Trust score, when the node isn't the authority any more

Awkward corner, worth naming now. `trust.apply_event()` mutates the
score and re-signs with the **system** key. If the wallet is the root,
who owns your trust score?

The node does, and that's correct. Trust is a *reputation the community
holds about you*, not a claim you make about yourself — a self-asserted
trust score is worthless. So:

- **Root key** — yours. Proves you are you.
- **Trust score, rank, stamps** — the network's. Signed by the node,
  looked up by AIN, never editable in the wallet.

The wallet displays them. It does not own them. The card already splits
this correctly; the plan just makes it explicit.

---

## Where the pieces run

| Piece | Runs on | Notes |
|---|---|---|
| PIM client | The user's device (installed web app) | The only new code we write |
| Chat server | Pi, alongside Gitea | Roster, presence, offline message queue. Never sees plaintext. |
| Identity API | Existing `aidad` endpoints | `lookup`, `admission`, `ledger`, onion challenge |
| Ledger | Existing, per-AIN hash chain | Gains device and PIM-membership events |
