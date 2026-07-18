# The aida-id Handbook

How everything works, and how to change everything.
Read `CLAUDE.md` for the AI-oriented summary; this is the human manual.

---

## Part 1 — How the system works

### 1.1 The big picture

```
                    enrollment                        the world
 ┌─────────┐   username/password    ┌──────────┐   AIN lookup   ┌─────────────┐
 │  user   │ ─────────────────────► │ .id file │ ◄───────────── │ Discord bot │
 └─────────┘                        │ (signed) │                │  website    │
      │  verify email/discord       └──────────┘                │ other node  │
      │  prove tor onion                  │                     └─────────────┘
      ▼                                   ▼
  more trust,                    ┌──────────────────┐
  higher grade                   │ ledger (per AIN) │  every event, hash-chained
                                 └──────────────────┘
```

- At **login** the system issues a signed `.id` file (`identity/issuer.py`).
- The file holds all claims: who you are, your **AIN** (permanent citizen
  number), rank, trust score, capabilities, signed agreements, stamps.
- **External services** never read the file — they call your node's API
  with your AIN and get only the public subset.
- **Everything that happens** is appended to a per-AIN hash chain
  (`identity/ledger.py`). Nobody can edit history unnoticed.

### 1.2 The trust loop

`aidad` (the daemon) watches the system and fires events
(`aidad/trust_watcher.py` in the main repo):

| Event | Δ | Fired when |
|---|---|---|
| first_login | +2 | first ever login on this machine |
| uptime_7d | +2 | node online 7 consecutive days |
| clean_session | +1 | session expired naturally |
| stamp_earned | +1 | new achievement stamp |
| log_streak_30 | +1 | 30-day unbroken log stream |
| config_write_ok | +1 | successful config change |
| session_force_killed | -1 | session revoked early |
| log_gap | -1 | log stream broke |
| capability_violation | -2 | denied capability attempted |
| signature_tamper | -3 | .id signature check failed |

Score is clamped 0–10 and maps to rank:
**crew** 0–2 · **pathfinder** 3–5 · **captain** 6–8 · **admiral** 9–10.

### 1.3 Grades: LOCAL vs REAL

- **LOCAL** — valid on the issuing node only.
- **REAL** — the user proved they own a Tor v3 onion address
  (challenge-response, `identity/onion.py`). Because a v3 address *is*
  an Ed25519 public key, any node on Earth can independently re-verify.
  `IdentityFile.grade()` computes this — it is never a stored flag.

### 1.4 The enrollment funnel

```
guest → local → verified → real → member(place)
```

Communities ("places") declare requirements (`identity/enroll.py`):
minimum stage, required signed agreements, minimum trust. The
admission API answers ok/not-ok **plus the exact missing steps** —
show that list to the user as their quest log.

### 1.5 The card

`identity/assets/card.html` — self-contained visual renderer.
Six designs: 4 rank tiers + Founder + Agent. Front: photo, name, AIN,
rank badge, LOCAL/REAL seal, trust bar, stamps, barcode. Back:
capabilities, agreement chips, key fingerprint, onion anchor, QR code.

---

## Part 2 — How to change everything

### 2.1 Per-person customization

Each person's card is driven entirely by their `.id` payload. Set
these at issue time (`issuer.issue(...)`) or store per-user defaults
in your user database:

| What | Field | Notes |
|---|---|---|
| Name on card | `display_name` | anything, shown big on front |
| Subtitle/title | `title` | e.g. "Systems Navigator" — pure flavor, pick per person |
| Photo | `avatar_url` | path to their image; empty = tier default avatar |
| Card background | `card_art_url` | per-user art; empty = tier default background |
| Art prompt | `card_art_prompt` | store the prompt used, regenerate any time |
| Home node label | `node` | shown top-left, e.g. "NODE-B7C1" |
| Rank label | `rank` | normally derived from trust score — override for special ranks |
| Roles | `roles` | freeform list, checked by your own policy |
| Capabilities | `capabilities.can / cannot` | THE permission system — see 2.2 |

**Personal AI-generated portraits**: `card/generate.py` shows the
pattern — Pollinations.ai is free, no key. Seed with the user's AIN
for a reproducible, unique portrait:

```python
seed = int(hashlib.sha256(ain.encode()).hexdigest()[:8], 16) % 100000
url = f"https://image.pollinations.ai/prompt/{quote(user_prompt)}?width=256&height=256&seed={seed}&model=flux&nologo=true"
```

### 2.2 Changing capabilities per person

Default deny: a capability works only if it's in `can` and not in
`cannot`. Grant at issue time:

```python
from identity.issuer import issue
from identity.model import CapabilityGrant

issue(
    username="alice",
    display_name="Alice",
    capabilities=CapabilityGrant(
        can=["read_system_status", "view_logs", "write_config"],
        cannot=["system_commands"],
    ),
)
```

Checking anywhere: `id_file.can("write_config")`.
Names are freeform strings — define your own vocabulary and keep it
consistent with `config/agents.yaml` in the main repo.

### 2.3 Changing trust events and rank thresholds

- Add/remove/re-weight events: edit `EVENTS` in `identity/trust.py`.
- Change tier boundaries: edit `rank_for_score()` in the same file.
- Fire an event from your own code:

```python
from identity.trust import apply_event
apply_event(id_file, "config_write_ok")      # +1, re-signs, ledgers
```

### 2.4 Adding a new achievement stamp

Stamps are data, not code:

```python
from identity.model import AchievementStamp
id_file.payload.stamps.append(AchievementStamp(
    id="night_watch", label="Night Watch", icon="moon",
    earned_at=datetime.now(timezone.utc).isoformat(),
))
# then re-sign + write (see trust.apply_event for the pattern)
```

On the card, stamps render automatically from the payload.

### 2.5 Adding a new agreement (terms/contract)

1. Write the terms document. Hash it: `sha256(document_text)`.
2. User signs the hash with their key → `SignedAgreement` entry.
3. Any place can now require it by id (`required_agreements=["my-terms-v1"]`).

Never edit a published document — publish `-v2` instead (the hash
would change, invalidating existing signatures — that's by design).

### 2.6 Changing what a place requires

```python
from identity.enroll import PlaceRequirement
PlaceRequirement(
    place_id="discord:guild/999",
    min_stage="verified",          # guest | local | verified | real
    required_agreements=["tos-v2"],
    min_trust=2,
)
```

See `examples/discord_gate.py` for the full bot pattern.

### 2.7 Customizing the card visuals

Open `identity/assets/card.html`. Everything lives in two JS objects:

- **`TIERS`** — one entry per card design. Each has: `overlay`
  (gradient over the art), `holoBg` (holo strip color), `badge`
  (rank pill style), `trustColor`, `title`, capabilities, stamps,
  `magBits` (mag-strip density). Copy an entry to create a new design.
- **`IMGS` / `AVATARS`** — base64 backgrounds and default photos.
  Replace with your own: any 280×420 (bg) / 96×96 (avatar) JPEG,
  base64-encoded.

New art via the pipeline: add a prompt to `card/prompts.yaml`, run
`card/generate.py` (or fetch the Pollinations URL with anything),
then embed.

Effects you can tune (CSS in the same file): `.tilt` transition speed,
glare intensity (rgba alpha in the JS), `holoSweep` duration, QR size
(`.qr-tile`).

### 2.8 Changing the AIN format

`identity/ain.py`. The format is `AIDA-` + 12 Crockford base-32 chars
+ 1 checksum char. To rebrand the prefix, change it in `generate()`,
`validate()`, `normalize()` — but do it **before** issuing any real
AINs; they're permanent.

### 2.9 Where state lives (move/back up these paths)

| Path | What |
|---|---|
| `/run/aida/sessions/*.id` | live session files (ephemeral) |
| `/var/lib/aida/ain_registry.json` | uid → AIN (permanent — BACK UP) |
| `/var/lib/aida/ledger/*.chain` | audit chains (append-only — BACK UP) |
| `/etc/aida/identity/private.key` | node signing key (SECRET — BACK UP) |
| `~/.aida/identity/private.key` | each user's key (theirs to back up) |

All paths are parameters on the relevant functions — override
`session_dir` / `ledger_dir` / `private_key_path` for tests or
non-Linux machines.

### 2.10 API endpoints (host daemon)

Implemented in the main repo's `aidad/api.py`, port **8421**:

| Endpoint | Purpose |
|---|---|
| `GET /identity/lookup/{ain}` | public record (never email/caps/session) |
| `POST /identity/admission` | door check → ok or missing-steps list |
| `POST /identity/onion/challenge` | start onion ownership proof |
| `POST /identity/onion/verify` | complete proof → REAL grade |
| `GET /identity/ledger/{ain}` | full audit chain + validity |

To host identity on a different service, copy those ~120 lines into
any FastAPI app — the `identity` package does all the work.

---

## Part 3 — Install anywhere

```bash
unzip aida-id-export.zip && cd id
pip install -e ".[full]"        # or plain -e . for the lite version
aida-id new alice --session-dir ./sessions   # works on any OS
aida-id card                     # open the visual card
```

Requirements: Python ≥ 3.11. `[full]` adds `cryptography` (real
Ed25519) and `pysocks` (Tor). Tor proofs need a Tor daemon on
127.0.0.1:9050.
