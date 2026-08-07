# Recon: the data underneath, and what identity would have to fit into

Read-only survey of the Pi (`192.168.88.7`), 2026-08-06. Nothing was changed, restarted or installed.

**The single most important finding, up front:** the site is *already an issuer*. It already mints signed
cards, already runs a challenge/response passwordless login, already keeps a per-AIN hash-chained ledger,
and already has a wallet PWA served at `/wallet`. A v0 of AIDA-ID is deployed and working, with three live
cards on it. The integration question is therefore **not** "how do we give the site an identity system" —
it is "how does the deployed v0 issuer become a v1 issuer without breaking the three cards and the two
password/link login paths already in use". That reframes everything downstream.

---

## 1. Every database on the box, and who owns which

| Container | Engine | Databases | Owned by |
|---|---|---|---|
| `alex-db` | Postgres 16 + pgvector, `127.0.0.1:5433` | `alex`, `alex_test`, `postgres`, `template0/1` | The Alex library. **Nothing else.** |
| `immich-postgres` | pgvecto-rs pg14, no published port | `immich` | Immich photos. Unrelated. |
| *(none)* | SQLite file | `/data/community.db` | **The site and the bot, together.** |
| `gitea`, `vaultwarden`, `jellyfin`, `*arr`, `crafty` | their own embedded SQLite | — | Themselves. Out of scope; no person model shared with the site. |

There is **no Postgres database for the community stack**. That was the biggest surprise of the survey and
it changes the shape of any proposal: there is no "add a table to the members DB" that means a Postgres
migration. It means an Alembic revision against SQLite.

### Do the site and the bot share a database?

**Yes — completely, and by the same file, not by an API.** Both containers mount the same Docker volume:

```
volume  community_community-data
  → /var/lib/docker/volumes/community_community-data/_data
  → mounted at /data in BOTH community-site-1 and community-bot-1
```

and both carry the identical `DATABASE_URL=sqlite:////data/community.db`. The bot writes `role_cache` and
`events_log` rows; the site reads them. There is no HTTP hop between them for identity or rank data — the
join is the file. On-disk: `community.db` 340 KB, plus a 4 MB WAL (WAL mode is on, which matters: any new
writer must respect it, and a second process opening the file is already normal here).

The two are on *different* Docker networks on purpose — the bot is on `community_internal`, the site is
not a member of it — so the site cannot reach the bot's port. Their only channel is the database file.
Secrets are also deliberately split per service in `deploy/docker-compose.yml`: `SESSION_SECRET_KEY` and
`IP_HASH_SALT` never reach the bot; `DISCORD_BOT_TOKEN` and the Lavalink password never reach the site.
Any new component that needs both sides must respect that split rather than collapse it.

**Deploy location:** `/DATA/AppData/community/deploy/` on the Pi (`docker-compose.yml`, `Dockerfile`,
`transcode.Dockerfile`, `DEPLOY.md`). Compose project name `community`. Application source lives at `/app`
inside the containers.

> Housekeeping note, not a finding: `sudo docker inspect community-site-1` prints
> `SESSION_SECRET_KEY`, `IP_HASH_SALT` and `IDENTITY_SIGNING_KEY` in the clear, and the bot's inspect
> prints `DISCORD_BOT_TOKEN`. That is normal Docker behaviour, but it means anyone with sudo on the Pi has
> the site's card-signing key. Worth knowing before the signing key becomes load-bearing for more.

---

## 2. What a person *is* today

### 2.1 `members` — the account (primary key `id`, `CHAR(32)`)

The canonical person row. `id` is a UUID4 hex with dashes stripped (32 chars); every other table's
`member_id` foreign-keys to it.

```sql
CREATE TABLE members (
  id                    CHAR(32) NOT NULL PRIMARY KEY,   -- uuid4().hex
  discord_id            VARCHAR(32) NOT NULL,            -- UNIQUE INDEX ix_members_discord_id
  discord_username      VARCHAR(64) NOT NULL,
  display_name          VARCHAR(64) NOT NULL,
  avatar_url            VARCHAR(512),
  title                 VARCHAR(128),
  trust_score_raw       FLOAT NOT NULL,
  trust_score           INTEGER NOT NULL,
  tier_slug             VARCHAR(32) REFERENCES tiers(slug),
  password_hash         VARCHAR(256),                    -- NULLABLE: password is optional
  password_algo_version INTEGER,
  last_login_at         DATETIME,
  joined_at, created_at, updated_at  DATETIME NOT NULL,
  ain                   VARCHAR(128),                    -- denormalised copy, NOT unique, NOT indexed
  identity_uid          VARCHAR(128),
  identity_grade        VARCHAR(32),                     -- 'discord' on all live rows
  onion_address         VARCHAR(128),                    -- NULL on all live rows
  public_key            TEXT,                            -- the member's ROOT key, 'ed25519:<base64>'
  encryption_public_key TEXT,                            -- NULL on all live rows
  password_reset_at     DATETIME,
  reset_banner_pending  BOOLEAN NOT NULL DEFAULT 0,
  manual_rank           VARCHAR(32),                     -- admin override, beats role_cache
  manual_rank_set_at    DATETIME,
  bio, theme, music_skin, music_skin_mode                -- profile chrome
);
```

**How a Discord identity is stored — three places, one anchor.**

1. `members.discord_id` — the raw Discord snowflake, with a **UNIQUE** index. This is the hard anchor:
   one Discord account, one member row, enforced by the database.
2. `role_cache.discord_id` — primary key of the rank cache the bot writes. Keyed on the snowflake, *not*
   on `members.id`, so a rank can exist for a Discord account that has never registered on the site.
3. `identity_cards.uid` and `members.identity_uid` — a **uuid5** derived deterministically from the
   snowflake, in `/app/identity/claimcodes.py`:

   ```python
   _UID_NAMESPACE = uuid.UUID("a1da0000-0000-4000-8000-000000000001")
   uid_for_channel(kind, channel_id) -> str(uuid.uuid5(_UID_NAMESPACE, f"{kind}:{channel_id}"))
   # e.g. discord:355990755422109704 -> 27a35dce-b1cc-5eb7-b4c6-74ffc53545e8
   ```

   This is the mechanism that makes an AIN survive a reinstall, and it means the raw snowflake never has
   to appear in the card. The card carries only `verified_channels: [{kind: "discord", handle: "..."}]`.
   That is already very close to the v1 §2.4 channel object.

Live data: **3 member rows** (`pirateben`, plus `testcard` and `mctesty` — the two synthetic specimens
with `discord_id` `"1"` and `"2"`, which `bot/sync.py:is_synthetic()` deliberately excludes from role
sync). Exactly **one** has a `password_hash`. All three have a `public_key` and an `ain`.

### 2.2 The identity tables — a working v0 issuer

Six tables, all with an Alembic migration behind them (`alembic_version = b7c2e04d9a13`).

| Table | PK | Purpose | Rows |
|---|---|---|---|
| `identity_cards` | `ain` | The issued card. `member_id` UNIQUE FK→members, `uid` UNIQUE, `root_public_key`, `payload` JSON, `signature`, `issued_at`, `updated_at` | 3 |
| `identity_claims` | `id` | Claim codes. `code_hash` UNIQUE, `discord_id` (indexed), `uid`, `username`, `display_name`, `rank`, `expires_at`, `consumed_at`, `attempts` | 3 |
| `identity_ledger` | `id` | Per-AIN hash chain. `(ain, block_index)` indexed, `prev_hash`, `ts`, `event`, `actor`, `detail` JSON, `block_hash` | 50 |
| `identity_login_challenges` | `id` | Login nonces. `challenge_hash` UNIQUE, `expires_at`, `consumed_at` | 4 |
| `identity_pairings` | `id` | Device pairing offers. `code_hash` UNIQUE, `ain` indexed, `device_id`, `device_public_key`, `device_added_at`, `device_label` | 3 |
| `identity_backups` | `ain` | Client-encrypted wallet blob, ≤8 KiB | 3 |

Ledger events actually in use: `card_claimed` (13), `channel_verified` (13), `device_added` (13),
`device_revoked` (4), `rank_changed` (3), `backup_stored` (3), `agreement_signed` (1). Genesis
`prev_hash` is 64 zeros. Deliberately **absent**: login. `verify_card_login()` writes to `events_log`
instead, because `GET /identity/ledger/{ain}` is public and a block per login would publish sign-in times.

### 2.3 The card the site signs today

Real payload from `identity_cards`, AIN `AIDA-FH1N-25W8-QP5Y-Y` (abridged):

```json
{ "schema_version": 1,
  "uid": "27a35dce-…", "ain": "AIDA-FH1N-25W8-QP5Y-Y",
  "username": "pirateben", "display_name": "pirateben", "kind": "human",
  "rank": "owner", "rank_label": "Olympian", "trust_score": 10, "title": "",
  "accent_color": "#d4af37", "card_art_url": "/static/img/tiers/admiral-bg.png",
  "avatar_url": "https://cdn.discordapp.com/avatars/355990755422109704/….png",
  "public_key": "ed25519:VoQAXcblJUtcSvOV7hQ3SrTpJFF4kiDBhxLNyyJu9NI=",
  "public_key_fingerprint": "83E0 5988 0E2E",
  "devices": [{ "id": "8893383c-784a-4c23-ad2c-962a9d5a88b1", "label": "Win32",
                "public_key": "ed25519:9fyE…", "added_at": "2026-08-02T12:50:02.743Z",
                "root_signature": "16aa65ff…", "revoked_at": "" }],
  "grade": "discord",
  "capabilities": { "can": ["admin_panel","dashboard","mod_queue","music_dj",…], "cannot": [] },
  "stamps": [...], "agreements": [], "verified_channels": [{"kind":"discord","handle":"pirateben"}],
  "issuer": "https://olympus.plabs.cloud",
  "issuer_public_key": "ed25519:sJeT9WpWXaVXZanxQ6o8bswLsDkZH95S9/8BkEkF5iw=",
  "issued_at": "2026-08-02T13:28:07.321652Z", "updated_at": "2026-08-02T13:28:07.338879Z" }
```

Signed with the site key from `IDENTITY_SIGNING_KEY` (`/app/identity/nodekey.py`); canonicalisation is
`json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=True)`.

### 2.4 Rank, trust, roles, permissions — who owns what

**Rank has one canonical resolver**, `shared/ranks.py:resolve_member_rank()`, and its precedence is
documented as *the* function for the question:

```
members.manual_rank            (admin override; survives Discord re-sync)
  > role_cache.rank            (row exists at all — including rank=None, an explicit deny)
  > members.tier_slug          (only if never synced)
  > None                       (default deny)
```

- **Roles → rank** is owned by the **bot** (`bot/sync.py`), mapping Discord role IDs through
  `config/rank_map.yaml` onto the ladder in `config/tiers.yaml`, writing `role_cache`. The site
  authorises off `role_cache` alone and never makes a live Discord call.
- **The ladder** is `guest < member < regular < trusted < dj < mod < admin < owner` (file order in
  `config/tiers.yaml`; display labels are the Olympus ones — Mortal, Initiate, Acolyte, Demigod, Muse, …).
  The `tiers` **table has 0 rows** — the ladder is config, not data.
- **Permissions** are the `entitlements` table, PK `(rank, feature_key)`, 35 rows, 7 ranks × feature keys
  `admin_panel, dashboard, mod_queue, music_dj, music_play, profile, upload`. Default deny: no rank, no
  grants. `source` is `'seed'` or `'admin'`; admins toggle rows at `/admin/entitlements`.
- **Trust is, today, not a second system.** `trust` table: **0 rows**. `vouches`: **0 rows**.
  `members.trust_score` is 0 on all three rows. The `trust_score: 10` on the card comes from
  `shared/identity.py:trust_projection(rank, ladder)` — ladder position scaled 0–10, whose own docstring
  says "NOT a second trust system … nothing in this app reads it to make a decision". There are empty
  tables for a real trust system and a scoring ladder that was never turned on.

### 2.5 Sessions, tokens, keys

| Table | Shape | Notes |
|---|---|---|
| `sessions` | `id VARCHAR(64) PK`, `member_id` FK, `created_at`, `last_seen_at`, `expires_at`, `ua_hash`, `ip_hash` | `id` **is** the bearer credential — `secrets.token_urlsafe(32)`, stored unhashed, carried in the `__Host-sid` HttpOnly cookie. Sliding 14-day idle, 60-day cap. Revocation is a DELETE. 4 live rows. |
| `link_requests` | `code_hash` UNIQUE, `ip_hash`, `status`, `attempts` | Discord `/link` codes. 10 rows. |
| `register_tokens` | `token_hash` PK, `discord_id`, `purpose`, `expires_at`, `consumed_at` | Register/reset, DM'd. 2 rows. |
| `webhook_subscriptions` | `url`, `event_types` JSON, `secret`, `active` | 0 rows. Only per-integration shared secret in the schema. |

**There is no API-key table.** The one machine-to-machine auth concept is the bot's `AI_SEAM_TOKEN_READ` /
`AI_SEAM_TOKEN_FULL` environment variables — both **blank**, with `AI_SEAM_ENABLED=false`, so the seam is
a no-op. If AIDA-ID ever needs service-to-service auth, there is currently no table to hang it on.

### 2.6 Does `alex-db` hold anything beyond the Alex library?

**No.** 15 tables, all library: `pages`, `page_versions`, `chunks`, `sources`, `fetches`, `spaces`,
`grants`, `holdings`, `holding_locations`, `inventory`, `asks`, `questions`, `uploads`,
`capacity_policy`, `capacity_samples`. 72 pages. Two login roles: `postgres` and `authenticator`
(PostgREST). **No person, member, user or account table anywhere in it.**

One thing there *is* worth noting, because it is the closest existing analogue to a per-verifier trust row:

```sql
CREATE TABLE grants (
  space text NOT NULL REFERENCES spaces(id),
  who   text NOT NULL,
  verbs text[] NOT NULL DEFAULT '{}' CHECK (verbs <@ ARRAY['read','write','promote']),
  granted_by text, granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (space, who)
);
```

A composite-key row saying "this principal has these verbs here, granted by that party, at that time",
enforced with row-level-security policies keyed on `alex_current_principal()`. `who` is an opaque text
principal — **an AIN would drop straight into it** with no schema change. That is a seam, not a plan; the
Alex library is a separate service and nothing about it currently touches the community DB.

---

## 3. The design question: portable identity, non-portable reputation

### 3.1 Where the current model already agrees

This is the encouraging part, and it is a longer list than expected.

1. **A person already is a keypair.** `members.public_key` holds the root key; the private half has never
   been on the server. `identity_cards.root_public_key` is the same value on the card.
2. **Reputation already is a row the server keeps.** Rank lives in `role_cache` / `members.manual_rank`,
   permissions live in `entitlements` — all server-side, none of it supplied by the holder. The
   architecture is already "the server decides what you are worth here".
3. **Passwordless login already works, and already uses a device key, not the root key.**
   `POST /identity/login/start` mints a nonce; `POST /identity/login/finish` verifies a device signature
   over `login_signing_bytes(ain, challenge)` and mints **the same session row the password form mints**,
   through the same `rotate_session()` helper. The comment in `web/identity.py` says it outright: *"Password
   login is untouched and stays; this is a second door, not a replacement."* That is precisely the posture
   this task asks for, already implemented and already load-bearing.
4. **Revocation already means something.** A revoked device cannot log in — checked in `verify_card_login()`
   before the signature, deliberately.
5. **The nonce is already burned with a conditional UPDATE**, so concurrent finishes mint one session.
6. **Discord handle already lives on the card as a channel**, and the snowflake already does not.
7. **Default deny is already the house rule** for rank and entitlements alike.
8. **The ledger already exists** — hash-chained, per-AIN, with genesis at 64 zeros — and already
   deliberately excludes login events for the privacy reason v1 would give.

### 3.2 Where it conflicts

| # | Conflict | Where | Severity |
|---|---|---|---|
| 1 | **The card carries its own reputation.** `rank`, `rank_label`, `trust_score`, `capabilities.can/cannot`, `title`, `stamps` are all inside the signed payload. v1 §2.6 forbids every one of them — that is the reputation-laundering rule, and it is the single deepest disagreement. | `identity/cards.py:CardPayload` | **Structural** |
| 2 | **The card carries `display_name`, `username`, `avatar_url`, `card_art_url`, `accent_color`, and device `label`.** v1 §2.6 forbids all of these too; they are verifier-local state. | same | **Structural** |
| 3 | **Everything is keyed on the AIN alone.** `identity_cards` PK is `ain`; `identity_pairings`, `identity_ledger`, `identity_backups` all key on bare `ain`; `members.ain` is a loose unindexed copy. v1 mistake #4 is exactly this: a trust row, session, index or ACL keyed on the AIN alone is a cross-issuer confusion bug. There is **no `issuer` column anywhere in the schema** — the site assumes it is the only issuer in the world, and `issuer` is a hardcoded parameter passed in from the route. | schema-wide | **Structural** |
| 4 | **No `binding_sig`.** The card is signed by the issuer only; the holder's root key never signs a statement binding itself to the AIN. v1 cards are dual-signed (§5 step 10). | `CardPayload` | High |
| 5 | **No `expires_at` on the card, and no `generation`.** Nothing bounds staleness; there is no rebind/recovery concept, so v1's freshness check (§5 step 12) has nothing to check against. | `CardPayload` | High |
| 6 | **Device `id` is a random UUID4, not `FPR(sign_key)`.** v1 requires the verifier to recompute the id from the key and reject on mismatch. | `cards.py:Device` | High |
| 7 | **Device attestation signs the wrong bytes.** No `ain`/`issuer` in the preimage — this is verbatim the cross-identity device-transplant hole the brief names in §4.3. | `cards.py` | High |
| 8 | **One device key, not two.** No X25519 `dh_key`; `encryption_public_key` on `members` is NULL everywhere. Messaging is unbuilt. | schema + cards | Medium |
| 9 | **Login signs `{action, ain, challenge}` — there is no `audience`.** The relay attack of §4.5 is open by construction: a relay can forward a real challenge and replay the signature at the real verifier. | `cards.py:login_signing_bytes` | **High — this is a live security gap, not a spec mismatch** |
| 10 | **Encodings diverge throughout.** Signatures are hex, not 86-char base64url. Timestamps carry fractional seconds (`…T13:28:07.321652Z`) against v1's exact 20-char second precision. Canonicalisation is `json.dumps(sort_keys)` with `ensure_ascii=True`, not RFC 8785 JCS — and `ensure_ascii=True` is precisely the non-ASCII divergence the brief's mistake #1 describes. Fingerprints are `"83E0 5988 0E2E"`, not the 29-char Crockford form. | `cards.py`, `identity/keys.py` | Medium (mechanical, but wide) |
| 11 | **Login returns a session cookie, not a receipt.** No `aida-receipt.v1.…` token, no verifier-key signing. | `web/identity.py` | Medium |
| 12 | **No issuer trust store.** No table of `issuer → {honor, min_stage, initial_trust}`; no `/.well-known/aida-id`; no key-history chain. The site can only ever trust itself. | schema | Structural, for multi-issuer |
| 13 | **`grade: "discord"` vs v1 `stage: "verified"|"real"`.** Different vocabulary for a related idea. | `CardPayload` | Low |

The honest summary of §3.2: **conflicts 1, 2, 3 and 12 are one conflict wearing four hats.** The v0 card
is a *membership card issued by the only issuer that exists* — so putting rank on it was reasonable, and
keying on the bare AIN was reasonable. v1's card is a *portable identity that any verifier may read* — so
rank must come off it, and every key must become `(issuer, ain)`. That is the actual gap.

Conflict 9 is different in kind and worth separating: the missing `audience` is a real, exploitable relay
weakness in code running right now, independent of any v1 adoption. It is the one finding here that would
be worth fixing even if AIDA-ID were abandoned tomorrow.

### 3.3 The smallest change that lets a card-holder log in without disturbing anyone

The premise of the question is already half-satisfied — a card-holder *can* log in today, at
`POST /identity/login/finish`, and password login is already untouched by it. So the real question is the
narrower one: **what is the smallest change that lets a holder of a v1 card, from a v1 wallet, log in to
this site, while the v0 card-holders and the one password user carry on unchanged?**

The answer is: **add a second verifier path beside the existing one, keyed on `(issuer, ain)`, and change
nothing about the v0 path.** Concretely, and in dependency order:

**Step 1 — one new table. No changes to any existing table.**

```sql
CREATE TABLE identity_subjects (              -- the per-(issuer, ain) trust row v1 §8.5 describes
  issuer      VARCHAR(255) NOT NULL,          -- origin, no path: 'https://olympus.plabs.cloud'
  ain         VARCHAR(32)  NOT NULL,          -- canonical AIDA-XXXX-XXXX-XXXX-C
  member_id   CHAR(32)     NOT NULL REFERENCES members(id),
  stage       VARCHAR(16)  NOT NULL,          -- 'verified' | 'real'
  generation  INTEGER      NOT NULL,          -- freshness: reject a card below this
  first_seen_at DATETIME   NOT NULL,
  last_login_at DATETIME,
  PRIMARY KEY (issuer, ain)
);
CREATE UNIQUE INDEX ix_identity_subjects_member ON identity_subjects(member_id);
```

That composite primary key is the whole point, and it is the one thing that must be right from the first
line: it is what makes rank non-portable and what closes the cross-issuer confusion of conflict 3. Rank
does **not** go in this table — rank stays exactly where it is, in `role_cache` and `members.manual_rank`,
resolved by the untouched `resolve_member_rank()`. `member_id` is the join, and it is what makes a v1
login land on the same person, with the same rank, as their password login.

**Step 2 — a second login endpoint, alongside the first.**

`POST /identity/v1/login/start` and `/finish`, reusing the existing `identity_login_challenges` table
as-is (add a nullable `audience VARCHAR(255)` column so the finish step can compare against the value
recorded with the nonce — that is the only alteration to an existing table, and it is nullable, so every
v0 row and every v0 code path is unaffected). `/finish` runs `CARD_VERIFY` from
`C:/Users/pirat/Desktop/aida os/id/aida_id/`, resolves `(card.issuer, card.payload.ain)` in
`identity_subjects`, and — on success — calls the **existing** `rotate_session()` and
`set_session_cookie()`. Same session row, same `__Host-sid` cookie, same 14-day window, same
`/portal` redirect. The site's authorisation layer never learns there was a second door.

`/identity/login/finish` (v0) keeps working, byte for byte, for the three cards already issued.

**Step 3 — an issuer trust store, seeded with one row.**

```sql
CREATE TABLE identity_issuers (
  issuer        VARCHAR(255) PRIMARY KEY,
  honor         VARCHAR(16) NOT NULL DEFAULT 'none',  -- full | provisional | none
  min_stage     VARCHAR(16) NOT NULL DEFAULT 'real',
  initial_trust INTEGER     NOT NULL DEFAULT 0,
  keys_json     JSON        NOT NULL,                 -- resolved /.well-known key set
  resolved_at   DATETIME    NOT NULL                  -- fail closed past 24h (v1 §5)
);
```

Seeded with `('https://olympus.plabs.cloud', 'full', …)` and nothing else. Default `none` means an
unknown issuer's card is syntactically valid and carries zero authority — which is the same default-deny
rule `shared/ranks.py` and `entitlements` already follow, so it is consistent with the house style rather
than new policy.

**What is explicitly *not* in the smallest change:**

- No migration of `members`, `sessions`, `role_cache`, `entitlements`, or any existing identity table
  (beyond one nullable column on `identity_login_challenges`).
- No touching password login, `/link`, `/register`, `/reset`, or the bot's role sync.
- No reissuing the three live v0 cards. A v0 card and a v1 card can coexist for the same member —
  `identity_cards` keeps the v0 row, `identity_subjects` gains a v1 row, both point at the same
  `members.id`.
- No change to how rank is computed or where it is stored. **The v1 card must simply stop carrying it** —
  and since nothing in the site *reads* rank from the card (the site reads `role_cache`; the card's rank
  is a rendering copy), removing it from a v1 card costs the site nothing. That is a genuinely lucky
  property of how Ben built it, and it is what makes this integration small.

**The one thing worth doing regardless:** add `audience` to the v0 login signing bytes (conflict 9). That
is a coordinated change across `identity/cards.py:login_signing_bytes()` and the wallet's mirror of it, so
it is not free — but it closes a live relay weakness, and doing it now means the v0 and v1 login paths
agree on the security property that matters most.

---

## 4. Where I am guessing

- I read the site's code from inside the running container (`/app`), not from a git checkout. If Ben's
  working tree is ahead of the deployed image, my reading of the code is of what is *running*, which is
  what I was asked for, but may not be what is *current*.
- I did not read the wallet PWA's JavaScript (`/wallet`, `/app/web/static/`). Claims about what the wallet
  signs are inferred from the server-side verifier and from `login_signing_bytes()`, which is the
  authoritative half of the pair — but the client's exact behaviour is unverified.
- `members.id` being `uuid4().hex` is inferred from the `CHAR(32)` type and the three live values; I did
  not read the default in `models/tables.py`.
- The proposed table and column names in §3.3 are mine, not Ben's, and not drawn from any existing naming
  convention in the identity module. They are a sketch to make the shape concrete, not a specification.
- I did not inspect the SQLite databases inside Gitea, Vaultwarden or Jellyfin. I am confident none shares
  a person model with the community site — nothing in the site's code or config references them — but I
  confirmed that by absence of evidence, not by opening them.
- Row counts are as of the moment of the survey and include an active 4 MB WAL, so a few very recent
  writes may not be reflected in the main database file.
