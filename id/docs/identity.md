# Identity File Format (.id)

An `.id` file is a signed JSON document that represents a logged-in user
in AIDA OS. It is the in-system answer to "who are you?" — like a badge
you show at the door, except every agent can verify it cryptographically.

---

## When it exists

An `.id` file is created when a user logs in and destroyed when they log out
or when the session expires. It lives in RAM:

```
/run/aida/sessions/<session_id>.id
```

`aidad` sets `AIDA_SESSION=<session_id>` in the environment of every agent
process it spawns, so agents can find the file without extra configuration.

---

## File structure

```json
{
  "version": 1,
  "payload": {
    "uid": "a1b2c3d4-...",
    "username": "pirat",
    "display_name": "Pirat",
    "email": "",
    "session_id": "f7e3b2a1-...",
    "issued_at": "2026-06-24T12:00:00+00:00",
    "expires_at": "2026-06-25T12:00:00+00:00",
    "public_key": "ed25519:BASE64...",
    "roles": ["user"],
    "capabilities": {
      "can": ["read_files", "send_notifications"],
      "cannot": ["manage_secrets", "execute_shell"]
    },
    "issuer": "aida-os/local",
    "machine_id": "my-aida-box",
    "schema_version": 1
  },
  "signature": "HEX-ENCODED-ED25519-SIG"
}
```

---

## Fields

### Identity

| Field | Description |
|---|---|
| `uid` | Stable UUID4 per user account. Never changes, no PII. |
| `ain` | **AIDA Identity Number** — permanent citizen number, format `AIDA-XXXX-XXXX-XXXX-C` (Crockford base-32 + checksum). Assigned once at enrollment (`identity/ain.py`), stored in `/var/lib/aida/ain_registry.json`, survives re-installs. This is what Discord bots and websites use to look up rank + privileges. |
| `username` | Login name (e.g. `pirat`). |
| `display_name` | Human-readable name shown in the UI. |
| `email` | Optional. Only present if the user provided it. |

### Session

| Field | Description |
|---|---|
| `session_id` | UUID4 — unique per login. The filename is `<session_id>.id`. |
| `issued_at` | ISO-8601 UTC — when this file was created (login time). |
| `expires_at` | ISO-8601 UTC — when this file becomes invalid (default: 24 h). |

### Cryptography

| Field | Description |
|---|---|
| `public_key` | `"ed25519:<base64>"` — the user's public half. Private key never stored here. |
| `signature` | Hex-encoded Ed25519 signature by the system key over the canonical JSON of `payload`. |

The **system keypair** lives at `/etc/aida/identity/{private,public}.key`.  
The **user keypair** lives at `~/.aida/identity/{private,public}.key`.  
Both are generated at first boot / account creation by `aida-keygen`.

### Roles & permissions

| Field | Description |
|---|---|
| `roles` | List of role strings. Roles are checked by higher-level policy; they do not bypass `capabilities`. |
| `capabilities.can` | Explicit allow list. An agent calls `id_file.can("capability")` to check. |
| `capabilities.cannot` | Explicit deny list. Takes precedence over `can`. |

Default is **deny** — a capability must appear in `can` to be granted, matching the agent capability model in `capabilities/model.py`.

### Agreements & verified channels

| Field | Description |
|---|---|
| `agreements` | Terms/contracts the user cryptographically signed. Each entry holds the SHA-256 of the exact document text plus the user's Ed25519 signature over it — provable acceptance, not a checkbox. Services gate on agreement ids (e.g. a Discord server requires `discord-conduct-v1`). |
| `verified_channels` | External accounts proven at enrollment (Discord, email, GitHub...). Public handles only — raw emails are masked. |

### Public lookup & ledger (external services)

Discord bots and websites never read `.id` files directly. They use:

- `GET /identity/lookup/{ain}` — the public subset only: display name, public key, and `home_rank`/`home_trust`. Never email, capabilities, or session data. The `home_` prefix is deliberate: what leaves this node is one node's opinion, and the namespacing means a receiving system that does `local.update(remote)` raises instead of promoting somebody.
- `GET /.well-known/aida/{ain}.json` — the member's self-signed card. Self-verifying, so it does not matter who served it.
- `GET /identity/ledger/{ain}` — the member's own signed history.

The **ledger** (`identity/ledger.py`) is two hash chains, not one.

`/var/lib/aida/ledger/member/<AIN>.chain` is the member's own history — genesis, device changes, key rotations, signed agreements. Every block carries the member's Ed25519 signature as well as the SHA-256 of the previous block, so history cannot be edited, truncated, *or rebuilt from scratch* without the member's key. This is the chain that travels with a card and the one served over HTTP. `ledger.verify_chain(ain)` re-links, re-hashes and re-checks every signature; `ledger.anchor(ain)` returns the tip hash for free external timestamping (post it to a gist, Discord, or an on-chain tx).

`/var/lib/aida/ledger/instance/<id>/<AIN>.log` is what this node observed — logins, lookups, trust events, rank changes. Unsigned, many writers, and **never served**. Lookups live here specifically because they used to live in the member's chain, which is published: asking who somebody was also published everyone who had ever asked. Observations belong to the observer.

See [federation.md](federation.md) for why the split exists and what else it fixed.

### Identity grades & the enrollment funnel

```
FIND → GUEST → LOCAL → VERIFIED → REAL → MEMBER(place)
```

| Stage | Requirement | What unlocks |
|---|---|---|
| `guest` | nothing | look around |
| `local` | username + password | AIN assigned, `.id` issued, basic features |
| `verified` | ≥1 external channel proven (email/Discord) | stamps, more features |
| `real` | Tor onion anchor verified (`identity/onion.py`) | full network identity — other nodes trust it |
| member | present id to a place + sign its agreements | that community's features |

A v3 `.onion` address *is* an Ed25519 public key, so proving control of the onion service (challenge published at `http://<addr>.onion/.aida/proof`, fetched by the node over Tor) is a free, decentralized, unconfiscatable identity root. `IdentityFile.grade()` returns `"real"` or `"local"`.

Places declare their door policy (`identity/enroll.py: PlaceRequirement`) — minimum stage, required signed agreements, minimum trust — and query `POST /identity/admission`, which answers `ok` or the exact to-do list the user is missing. Admissions and denials are ledger events.

Onion verification endpoints: `POST /identity/onion/challenge` then `POST /identity/onion/verify`.

### System context

| Field | Description |
|---|---|
| `issuer` | Always `"aida-os/local"` for on-device logins. Future: federated issuer URL. |
| `machine_id` | Hostname or system UUID. Agents can reject files issued on a different machine. |
| `schema_version` | Format version for forward-compatibility parsing. Currently `1`. |

---

## Using it in an agent

```python
from identity import load, IdentityError

try:
    user = load()                          # reads AIDA_SESSION from env
except IdentityError as exc:
    # session missing, expired, or tampered
    raise

if not user.can("read_files"):
    raise PermissionError("user cannot read_files")

print(user.summary())
# → Pirat (pirat) | session=f7e3b2a1 | roles=user | expires=2026-06-25T12:00:00+00:00
```

---

## Issuing an .id file (login flow)

```python
from identity.issuer import issue
from identity.model import CapabilityGrant

id_file = issue(
    username="pirat",
    display_name="Pirat",
    roles=["user", "admin"],
    capabilities=CapabilityGrant(
        can=["read_files", "send_notifications", "read_system_metrics"],
        cannot=["manage_secrets"],
    ),
    ttl_hours=24,
)
print(id_file.summary())
```

---

## Revoking a session (logout)

```python
from identity.issuer import revoke

revoke(session_id)   # deletes /run/aida/sessions/<session_id>.id
```

---

## Security properties

- **Tamper-evident** — any edit to the payload invalidates the Ed25519 signature.
- **Ephemeral** — files live in `/run` (RAM), not on disk. A reboot clears all sessions.
- **No secrets in the file** — public keys only. Private keys stay with their owners.
- **Default deny** — a capability absent from `can` is forbidden, matching the rest of AIDA OS.
- **Expiry enforced** — `verify.load()` always checks `expires_at` before returning.

---

## File lifecycle

```
login
  └─ issuer.issue() ──► /run/aida/sessions/<sid>.id   (signed, 24 h TTL)
        │
        ├─ aidad sets AIDA_SESSION=<sid> for child processes
        │
        ├─ agents call verify.load() any time they need user context
        │
        └─ logout / expiry
              └─ issuer.revoke(<sid>) ──► file deleted
```
