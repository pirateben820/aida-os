# Recon: `community-site-1` — the member site

Read-only survey, 2026-08-06, Pi 5 at `192.168.88.7`. Nothing was changed, restarted or installed.

**Headline finding, before anything else: card login already exists and is deployed.** The site
ships a wallet, mints challenges, verifies device-key signatures and issues the same session cookie
the password form does. The work is not "attach a card login". It is "decide what, if anything,
AIDA-ID v1 changes about the one that is already running."

---

## 1. What the container is

| | |
|---|---|
| Container | `community-site-1`, image `community-site` (`sha256:bf40e4a0e538…`), built locally — not from a registry |
| Compose project | `community`, file `/DATA/AppData/community/deploy/docker-compose.yml`, env file `deploy/.env` |
| Command | `uvicorn web.app:app --host 0.0.0.0 --port 8420 --proxy-headers --forwarded-allow-ips 127.0.0.1,::1,172.28.0.1` |
| Runs as | user `community` (uid 1000), restart `unless-stopped`, healthy |
| Language | Python 3 (`python:*-slim` base), **FastAPI + Starlette**, SQLAlchemy 2.x + Alembic, Jinja2 server-rendered templates, Argon2 passwords |
| State | one Docker volume `community_community-data` → `/data`. No bind mount of the source: the image is baked |
| Sibling services | `bot` (same image, `python -m bot.main`), `transcoder` (own image, `network_mode: none`), `lavalink` |

**Source on disk:** `/DATA/AppData/community/` (owned by `pirateben`). It is a git repo.

- remote `origin` = `/DATA/AppData/gitea/data/git/repositories/pantheon/community.git` — a **local filesystem path into the Pi's own Gitea**, not an HTTP remote.
- checked-out branch **`deployed`**, HEAD `4499980 feat(wallet): the share QR follows the ticks`.
- other branches: `master`, `origin/main`, `origin/feat/identity-wallet`, `origin/feat/identity-device-revoke`, `origin/feat/wallet-tests-js`, `origin/feat/levelup-notice`, `origin/feat/olympus-naming`, `origin/feat/transcode-worker-portal-presence`.
- `~/community-preview` and `~/community-buildtest` are separate older checkouts in the home directory; the deployed one is the `/DATA/AppData/community` tree.

**The running image matches the working tree exactly.** `md5sum` of `web/app.py`, `web/identity.py`
and `shared/identity.py` inside the container is identical to the same files on disk. So reading
`/DATA/AppData/community` is reading what is actually serving.

**Layout** (~15,300 lines of Python across these four packages):

```
web/      app.py 1964  identity.py 1183  uploads.py 1194  admin.py 986
          portal.py 528  music.py 511  qr.py 466  card.py 205
          security.py 174  templating.py 109  admin_auth.py 79
          templates/*.html   static/{css,img,wallet}/
identity/ cards.py 572  nodekey.py 133  ain.py 124  keys.py 121  claimcodes.py 79
shared/   identity.py 1758  uploads.py 817  themes.py 326  sessions.py 268
          badges.py 214  ranks.py 118  passwords.py 111  linkcodes.py 88 …
models/   tables.py 777  + 17 Alembic migrations
bot/      main.py 526  sync.py 265  commands/{music,link,card,reset}.py  internal/ (AI seam, off)
tests/    ~45 files including test_card_login.py, test_identity_web.py, test_identity_pairing.py
```

## 2. Ports and proxying

- Container listens on **8420**, published to the host as `0.0.0.0:8420` (so it is reachable on the LAN directly, unproxied).
- **cloudflared** (`plabs-tunnel`, config `/DATA/AppData/cloudflared-tunnel/config.yml`) maps
  `olympus.plabs.cloud → http://localhost:8420`. That is the public front door.
- No nginx/Caddy in front. The site itself does the TLS-awareness via `--proxy-headers`; `web/security.py::trusted_client_ip()` reads `CF-Connecting-IP` only when the peer is in `TRUSTED_PROXY_IPS`, which is deliberately kept byte-identical to `--forwarded-allow-ips` (the compose file explains why at length: a wider uvicorn list would let a LAN client spoof its way past the login throttles).
- Site is on the `web` docker network only. It **cannot** reach the bot or Lavalink (they are on `internal`). Site↔bot communication is via the shared SQLite file, not HTTP.

## 3. Routes

**Auth / account (all in `web/app.py::create_app`)**

`GET /` landing · `GET /health` · `GET /link` · `GET /link/status/{id}` ·
`GET|POST /register` · `GET|POST /reset` · `GET|POST /login` · `POST /logout` ·
`GET /dashboard` · `GET /sessions` · `POST /sessions/{handle}/revoke` ·
`POST /sessions/revoke-all-others` · `GET /progress` · `GET|POST /profile` ·
`GET /u/{discord_username}` · `GET|POST /settings/theme`

**Identity / wallet (`web/identity.py`, `web/card.py`)**

`POST /identity/claim` · `POST /identity/device` · `POST /identity/revoke` ·
`POST /identity/login/start` · `POST /identity/login/finish` ·
`GET /identity/agreements` · `POST /identity/agreements/sign` ·
`GET /identity/lookup/{ain}` · `POST /identity/backup` · `GET /identity/backup/{ain}` ·
`POST /identity/share/qr` · `GET /identity/presentation/{ain}` · `GET /identity/ledger/{ain}` ·
`POST /identity/pair/start` · `POST /identity/pair/offer` · `GET /identity/pair/{token}` ·
`GET /identity/pair/{token}/qr` · `POST /identity/pair/close` ·
`GET /wallet` · `GET /wallet/sw.js` · `GET /wallet/manifest.webmanifest` · `GET /v` (verify page) ·
`GET /guide` · `GET /card` · `GET /card/{discord_username}`

**Rest:** `/uploads*`, `/mod/queue*`, `/music*`, `/portal*`, `/admin/*`.

OpenAPI is off (`openapi_url=None`) — no `/docs`, deliberately, so the admin route map is not published.

## 4. How a user authenticates today

There are **two** working login doors.

### Door 1 — password, bootstrapped by a bot-issued link code

1. Member runs `/link` in Discord. `bot/commands/link.py` mints a single-use `link_requests` row (code stored hashed, `shared/linkcodes.py`) and DMs the code.
2. Member visits `GET /link` (`web/app.py::_handle_link_start`), enters the code; the site issues a `register_tokens` row (purpose `register` or `reset`).
3. `POST /register` (`_handle_register_post`) sets an Argon2 hash in `members.password_hash`.
4. `POST /login` (`web/app.py::_handle_login_post`, line 1243) — the canonical password path.

`_handle_login_post` does, in order: CSRF check (`__Host-csrf` double-submit, `shared/csrf.py`) →
per-IP rate limit on hashed IP → per-identifier lockout counted out of `events_log` →
resolve `Member` by `discord_id` if the identifier is all digits, else case-insensitively by
`discord_username` (an ambiguous username is denied generically, never a 500) → Argon2 verify with a
`dummy_verify()` on the miss so timing does not enumerate → `rotate_session()` →
`log_event(…, "login_succeeded")` → `303 → /portal` with the session cookie set.

There is **no Discord OAuth anywhere**. Discord is used only as an out-of-band DM channel for codes.

### Door 2 — the card (already live)

`POST /identity/login/start` mints a challenge (row in `identity_login_challenges`, stored hashed,
TTL `LOGIN_CHALLENGE_TTL`, per-IP rate limited, and deliberately takes no AIN so it leaks nothing).

`POST /identity/login/finish` (`web/identity.py`, line 446) requires `Content-Type: application/json`
— stated as a login-CSRF defence, since a cross-site form POST cannot set that type and the
preflight dies on the site's absent CORS headers. Body is `{ain, challenge, device_id, signature}`.
It calls `shared/identity.py::verify_card_login()` (line 908), then mints the session through the
**same** `shared/sessions.rotate_session` and `set_session_cookie` the password path uses, logs
`card_login_succeeded` into `events_log` (explicitly *not* onto the public ledger, so sign-in times
stay private), and returns `{"ok": true, "redirect": "/portal"}`.

`verify_card_login` checks, in this order: challenge exists / unexpired / unconsumed → AIN
normalizes and a card row exists → the named device is on the card and **active** → Ed25519 verify
against *that device's* key over `identity/cards.py::login_signing_bytes(canonical_ain, challenge)`
→ only then consume the challenge with a conditional UPDATE (so two concurrent finishes mint one
session). Device key, not root key, on purpose: a paired phone may never have held the root key, and
revoking a phone must kill its logins.

Signed bytes today:

```json
{"action":"login","ain":"AIDA-....","challenge":"<urlsafe token>"}
```

sorted keys, no whitespace, ASCII. `device_id` is named in the request but not in the bytes.

### Sessions (both doors)

`shared/sessions.py`. Opaque `secrets.token_urlsafe(32)` **is** the `sessions.id` primary key —
never a JWT, so revocation is a DELETE. Cookie `__Host-sid`, HttpOnly, Secure, SameSite=Lax, path
`/`. Sliding 14-day idle window, hard 60-day cap. Rotated on every login/reset. The `/sessions` page
shows sessions by `sha256` **handle**, never the id. `get_current_member` is the FastAPI dependency
every authenticated route takes via `Depends`; it returns `None` rather than raising, and routes
redirect to `/login` themselves. Routes that return their own Response must call `copy_cookies()` or
the slid cookie is silently dropped.

## 5. Where user records live

**SQLite**, `sqlite:////data/community.db` on the `community-data` volume — shared read-write by the
site, the bot and the transcoder. Alembic-migrated. Currently tiny: **3 members, 4 sessions,
3 identity cards, 50 ledger blocks** — this is a live but pre-launch instance.

27 tables. `members` (PK `id` CHAR(32) uuid):

```
discord_id, discord_username, display_name, avatar_url, title,
trust_score_raw, trust_score, tier_slug,
password_hash, password_algo_version, last_login_at, password_reset_at, reset_banner_pending,
joined_at, created_at, updated_at,
ain, identity_uid, identity_grade, onion_address, public_key, encryption_public_key,
manual_rank, manual_rank_set_at, bio, theme, music_skin, music_skin_mode
```

Note `members` **already carries `ain`, `identity_uid`, `identity_grade`, `onion_address`,
`public_key`, `encryption_public_key`** — the v0 identity columns, mostly superseded by the
`identity_*` tables below but still present.

Identity tables: `identity_cards` (PK `ain`, → `member_id`, `uid`, `root_public_key`, `payload`
JSON, `signature`), `identity_claims` (hashed claim codes minted by the bot's `/card`),
`identity_ledger` (`ain`, `block_index`, `prev_hash`, `ts`, `event`, `actor`, `detail`,
`block_hash` — a real hash chain), `identity_login_challenges`, `identity_pairings`,
`identity_backups` (PK `ain`, passphrase-encrypted keystore blob), `member_agreements`.

Others: `sessions`, `role_cache`, `link_requests`, `register_tokens`, `trust`, `vouches`,
`member_stamps`, `promotion_log`, `events_log`, `entitlements`, `tiers`, `uploads`,
`transcode_jobs`, `playlist_entries`, `presence`, `newsfeed`, `site_settings`,
`webhook_subscriptions`, `alembic_version`.

## 6. How it learns about Discord roles

`role_cache` (PK `discord_id`, columns `rank`, `role_ids` JSON, `synced_at`). Written **only** by
the bot — `bot/sync.py::upsert_role_cache()`, fed by two mechanisms: gateway events
(`on_member_update`, `on_member_remove`) for immediacy, and a 15-minute full-guild
`reconcile()` pass in `bot/main.py` for what the gateway missed. `GUILD_ID` unset silently disables
the reconcile half.

The site **never calls Discord**; it authorizes off `role_cache` alone. Resolution is
`shared/ranks.py::resolve_member_rank(member, role_cache_row)` with precedence
`members.manual_rank > role_cache.rank > members.tier_slug > None`, returning `(rank, source)`.
Unmapped roles grant nothing (default deny). Ladder order comes from `config/tiers.yaml`
(guest → member → regular → trusted → dj → mod → admin → owner); `config/rank_map.yaml` maps
Discord role ids to rank slugs. `ADMIN_RANKS = {admin, owner}` gates `web/admin_auth.py`.

Card rank is a **snapshot**: `identity/cards.py::CardPayload` carries `rank`, `rank_label`,
`trust_score`, `title`, refreshed by `shared/identity.py::refresh_card()`.

## 7. Environment variables (names and purpose; no values read out)

Reaching the **site** container: `DATABASE_URL` (sqlite path on the volume) · `UPLOADS_DIR` ·
`UPLOADS_SPOOL_DIR` (handoff dir to the transcoder, kept outside the backed-up tree) ·
`SESSION_SECRET_KEY` · `IP_HASH_SALT` (salts login/link IP hashing; **fails closed** — `/link` and
`/login` refuse to serve if unset) · `IDENTITY_SIGNING_KEY` (Ed25519 seed the site signs cards with,
`identity/nodekey.py`; blank ⇒ `/identity/claim` answers 503 rather than issue an unsigned card;
site-only, deliberately withheld from the bot) · `BOT_USERNAME` (anti-phishing text on `/link`) ·
`SITE_NAME` · `FOUNDING_MEMBER_LIMIT` · `TRUSTED_PROXY_IPS`.

Bot-only (never given to the site): `DISCORD_BOT_TOKEN`, `DISCORD_APPLICATION_ID`, `GUILD_ID`,
`SITE_BASE_URL` (default `https://olympus.plabs.cloud`), `LAVALINK_*`, `RADIO_FALLBACK_URLS`,
`SONG_OF_THE_DAY_*`, `AI_SEAM_ENABLED` / `AI_SEAM_TOKEN_READ` / `AI_SEAM_TOKEN_FULL` (an HTTP seam
for a future AI, currently off), `ALERT_CHANNEL_ID`. Transcoder: `COMMUNITY_TRANSCODE_*`,
`COMMUNITY_MEDIA_UID/GID` (documented as "do not turn on yet"). Backups: `RESTIC_*`, `AWS_*`.

The secret split is enforced per-service in the compose file on purpose and is worth preserving.

---

## 8. The integration question

### Where would "log in by presenting a card" attach?

**It is already attached.** The exact seam AIDA-ID is looking for is:

- **File:** `/DATA/AppData/community/web/identity.py`
- **Functions:** `login_start()` (line 406) and `login_finish()` (line 446)
- **Verifier:** `/DATA/AppData/community/shared/identity.py::verify_card_login()` (line 908)
- **Signed bytes:** `/DATA/AppData/community/identity/cards.py::login_signing_bytes()` (line 229)
- **Session mint (shared with password login):** `/DATA/AppData/community/shared/sessions.py::rotate_session()` + `set_session_cookie()`
- **Password door it parallels:** `/DATA/AppData/community/web/app.py::_handle_login_post()` (line 1243)
- **Wallet client:** `web/static/wallet/index.html` (109 KB, a PWA with `sw.js` + `manifest.webmanifest`), verify page `verify.html` + `verify-lib.js`
- **Tests:** `tests/test_card_login.py` (asserts the card and password paths land on the same redirect), `test_identity_web.py`, `test_identity_pairing.py`, `test_identity_revoke.py`, `test_identity_presentation.py`, `test_identity_backup.py`, `test_identity_agreements.py`, `test_identity_core.py`

So the honest framing of the work is not integration but **reconciliation**: this site is a second,
independently-written implementation of the same idea, and the reference library in
`C:/Users/pirat/Desktop/aida os/id/aida_id/` is the one with no network surface. The site has the
network surface and no library; the library has the spec-grade core and no server.

### If a *second, parallel* route were wanted anyway

A `POST /identity/v1/login/{start,finish}` speaking AIDA-ID v1 would need to touch exactly four
things, all of which the existing route already demonstrates:

1. **A challenge store.** `identity_login_challenges` exists but stores only `challenge_hash`,
   `expires_at`, `consumed_at`. AIDA-ID's `NonceRecord` also carries `audience` and `purpose`, so a
   v1 route needs either two new columns (a migration) or its own table.
2. **A card lookup.** `identity_cards.payload` is a `CardPayload`, not an `aida-id/v1` document —
   see the mismatch list below. A v1 verifier would need either a translation layer or a second
   card column.
3. **Session mint.** Reuse `rotate_session()` + `set_session_cookie()` verbatim. Do not build a
   second session system; the existing card route's own comment says so and is right.
4. **Router registration.** One `include_router()` line in `web/app.py::create_app()` (~line 350,
   next to `include_router(identity_router)`).

### What makes it hard

- **The two card formats are not the same document, and the difference is not cosmetic.**
  - Site signed-login bytes: `{"action":"login","ain":…,"challenge":…}`.
    AIDA-ID v1 login object: six members — `nonce`, `audience`, `issuer`, `ain`, `device_id`,
    `signed_at` — signed under a **domain tag** (`TAG_LOGIN`) rather than an inline `action` string.
    These will never cross-verify. Any wallet is bound to exactly one of them.
  - **`audience` and `issuer` are absent from the site's signed bytes.** AIDA-ID treats the subject
    pair `(issuer, ain)` as reachable-from-signed-bytes and requires the wallet to source `audience`
    from its own connection context, specifically so a signature is useless at any other party. The
    site's signature is bound to the AIN and the challenge but **not** to which site it was made
    for. With a single node that is currently unobservable; with a second node issuing cards it
    becomes a real cross-site replay. This is the single most substantive divergence.
  - **`device_id` is in the site's request but not its signed bytes.** The site argues the binding
    is total because verification is against that device's key; AIDA-ID includes it and additionally
    requires `device_id == fingerprint(device sign_key)`.
  - Site cards have no `version: "aida-id/v1"`, no `generation`, no `stage`, no `expires_at`
    lifetime check, no `alg` member, and no separate `dh_key`/X25519 per device
    (`members.encryption_public_key` is a leftover v0 column, not a per-device DH key).
  - AIN format **does** agree: Crockford base-32, `AIDA` prefix, 12-char body plus one checksum
    character (`identity/ain.py`). Mc Testy's `AIDA-FPNX-0BWB-3BM3-N` parses under both.
- **Rotating `IDENTITY_SIGNING_KEY` invalidates every card already in a wallet.** The compose file
  notes cards re-sign on next read so it self-heals, but if a migration implies a re-issue this is a
  deliberate operation, not a redeploy.
- **Three real cards and one signed agreement already exist in production**, plus 50 ledger blocks
  and 3 stored encrypted backups. Any format change is a migration of live holder-side state, and
  the holder-side half lives in browsers you cannot reach.
- **SQLite, one file, three writers.** Fine at this size, but a v1 nonce store with its own
  concurrency assumptions should use the same session factory rather than open its own handle.
- **The wallet is a 109 KB hand-written PWA with a service worker.** Changing the signed bytes means
  changing the JS that builds them *and* getting the service worker to let go of the cached copy
  (`_REVALIDATE = {"Cache-Control": "no-cache"}` is already applied to `/wallet`, `sw.js` and the
  manifest for exactly this reason).
- **The bot writes identity rows directly to the shared DB and does not speak HTTP to the site.**
  `bot/commands/card.py` explains this as a deliberate rejection of the handoff contract's
  `X-Bot-Token` endpoints. Any AIDA-ID design that assumes an issuer HTTP API between bot and node
  is designing a trust boundary that is not there.

### Where I am guessing

- I read the code and the schema, but did not exercise any endpoint — no request was made to
  `/identity/login/start` or anything else. That the flow *works* is inferred from the deployed code
  matching the tree, the test file existing, and 3 cards + 4 consumed challenges being in the DB.
- I did not read all 1,758 lines of `shared/identity.py` or all 1,964 of `web/app.py`; the
  auth-relevant functions were read in full, the rest by structure and grep.
- I did not read the wallet's JavaScript, so the client-side signing bytes are assumed to match
  `login_signing_bytes()` on the strength of that function's docstring and `tests/test_card_login.py`.
- `~/community-preview` and `~/community-buildtest` were not examined beyond their existence; I
  assume they are stale and not serving anything.
