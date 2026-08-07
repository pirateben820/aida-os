# Recon: `community-bot-1`

Read-only survey, 2026-08-06, Pi 5 at 192.168.88.7. Nothing was changed, restarted or installed.

**Headline: `/card` already exists.** So does a whole v0 identity system, wired end to end — bot mints a
claim code, DMs it, wallet signs it, site issues a signed card. The question "where would a `/card`
command attach" has already been answered by Ben, in `bot/commands/card.py`. The v1 work is to change
what that command's claim row and the wallet's POST *contain*, not to add a command.

---

## 1. Image, build, source

| Thing | Value |
|---|---|
| Container | `community-bot-1`, compose project `community`, service `bot` |
| Image | `community-bot`, local build `sha256:019152ae84b7…`, created `2026-08-04T05:46:07-07:00` |
| Compose file | `/DATA/AppData/community/deploy/docker-compose.yml` |
| Env file | `/DATA/AppData/community/deploy/.env` (mode 0600) |
| Dockerfile | `/DATA/AppData/community/deploy/Dockerfile`, build context `..` |
| Command | `python -m bot.main`, WORKDIR `/app`, `PYTHONPATH=/app`, user `community` (uid 1000) |
| Bind mounts | **none.** One volume only: `community_community-data` → `/data` (rw) |
| Networks | `internal` **only** — deliberately not on `web`, so the site cannot reach port 8421 |
| State | running, health `healthy`, `RestartCount=3`, started `2026-08-06T09:43:41Z` |

**The site and the bot are the same image.** `deploy/Dockerfile` builds one image containing
`models/ web/ bot/ shared/ identity/ scripts/ config/`; compose picks the process per service
(`uvicorn web.app:app` vs `python -m bot.main`). There is no separate bot image and no bot-only build.

**Source** lives on the Pi at `/DATA/AppData/community` — a git repo whose `origin` is the Gitea repo
`pantheon/community` (`/DATA/AppData/gitea/data/git/repositories/pantheon/community.git`). HEAD is
`4499980 feat(wallet): the share QR follows the ticks` (2026-08-04 05:44 -0700).

I md5-compared the running container against that working tree for `bot/main.py`,
`bot/commands/card.py`, `bot/commands/link.py`, `bot/sync.py`, `shared/identity.py`,
`identity/cards.py`, `models/tables.py` — **all identical**. Reading the host source is reading what is
actually running. (There is no bind mount, so a source edit needs a rebuild; the image is built by hand
on the Pi, no CI push observed.)

## 2. Language and library

Python 3.12 on `python:3.12-slim`. **py-cord 2.8.1** (`import discord`, `discord.Bot`,
`@bot.slash_command`) — *not* discord.py, though the import name is the same. Also: `mafic` 2.11.0
(Lavalink client), APScheduler 3.11, SQLAlchemy 2.0 + alembic, FastAPI/uvicorn (for the AI seam only),
`cryptography` 50, `qrcode`.

Intents (`bot/main.py`): `Intents.default()` plus `members=True` and `presences=True`;
`message_content=False`. **Both privileged intents are enabled in the Developer Portal** — the bot
connects (`logged in as Olympus_Oracle#1029`), and `main()` has a dedicated `PrivilegedIntentsRequired`
handler naming both toggles if they are not.

## 3. Commands and event handlers

All registered at import time via `_register_commands()` in `bot/main.py`, guild-scoped to
`guild_ids=[GUILD_ID]` (`GUILD_ID=1503391228958343228`). Every reply is `ephemeral=True`.

| Command | File | Notes |
|---|---|---|
| `/ping` | `bot/main.py:105` | health check, inline decorator |
| `/link <code>` | `bot/commands/link.py:70` | the Discord↔site account link, see §4 |
| `/reset-password` | `bot/commands/reset.py:83` | rate-limited; admin/owner exempt |
| **`/card`** | `bot/commands/card.py:84` | **mints a claim code and DMs it** — see §5 |
| `/whoami` | `bot/commands/card.py:189` | reads back AIN, rank label, key fingerprint, device count |
| `/play <query>` `/skip` `/queue` `/pause` `/resume` `/stop` `/nowplaying` `/volume <0-150>` `/radio <on\|off>` `/songoftheday` | `bot/commands/music.py` | Lavalink; uploads-only sources |

Events: `on_member_update`, `on_member_remove`, `on_presence_update`, `on_track_end`, `on_ready`.
Plus `bot.close` is monkey-patched (`bot/main.py:~470`) to mark presence rows offline on shutdown —
py-cord has no `on_close` event, so that assignment is the only seam.

Scheduled jobs (APScheduler, started in `on_ready`): heartbeat touch (30 s → `/tmp/bot-heartbeat`,
which is what the container healthcheck reads), role reconcile (15 min), presence sweep (60 s),
song-of-the-day (daily cron).

## 4. How a Discord account is linked to a site account **today**

A two-token flow, and **no HTTP between bot and site** — they share one SQLite file.

1. Logged-out visitor hits the site's `/link` page → site mints a short code into `link_requests`
   (stores `code_hash` only), rate-limited per hashed IP using `IP_HASH_SALT`.
2. Member runs `/link <code>` in Discord. `bot/commands/link.py handle_link()`:
   - per-`discord_id` rate limit, 5 per hour, via `shared.ratelimit.check_and_note` counting rows in
     `events_log`;
   - lookup by `hash_code(normalize(code))` (`shared/linkcodes.py`); miss → generic deny, no enumeration;
   - **live rank recheck** from `ctx.author.roles` against `config/rank_map.yaml`, not from the cache —
     a demotion between mint and redeem cannot ride an old code through;
   - atomic single-use claim: `UPDATE link_requests … WHERE id=? AND consumed_at IS NULL AND
     status='pending'`, and only `rowcount==1` wins;
   - upserts the `members` row (`discord_id`, `discord_username`, `display_name`, `avatar_url`);
   - awards the `welcome_aboard` badge (idempotent);
   - mints a `RegisterToken` (hash stored, 30-min TTL, one-time);
   - replies ephemerally with `{SITE_BASE_URL}/register?t=<raw token>` and **attempts a DM receipt**;
     on `Forbidden`/`HTTPException` it appends a named "turn on DMs from server members" note.
3. Member opens the register link on the site and sets a password.

`shared/tokens.py` mints, `models/tables.py` holds `LinkRequest` / `RegisterToken`. Failure copy is one
generic message for wrong/expired/consumed/burned (`GENERIC_DENY_MESSAGE`), plus a separate
`INSUFFICIENT_RANK_MESSAGE`. `MAX_CODE_ATTEMPTS` burns a found-but-wrong row.

**This is exactly the shape the new enrolment needs**, and Ben has already generalised it once — see §5.

## 5. The identity path that already exists

`/card` (`bot/commands/card.py`) → `shared.identity.create_claim()` → row in `identity_claims`.
Its module docstring is explicit that it deliberately *rejects* `pim-handoff/CONTRACT.md`'s
`POST /identity/claim/new` behind `X-Bot-Token`: the bot and site share a database, so an authenticated
HTTP hop would be a second copy of a trust boundary that is not there, and one more secret to leak.

Flow:

- live rank read from `ctx.author.roles`, gated on `rank_map.link_minimum_rank`;
- `create_claim()` refuses if a card already exists for this uid ("Discord can't re-issue it — use your
  recovery code"), supersedes any earlier unconsumed claim for the same `discord_id`, and writes
  `code_hash`, `discord_id`, `uid`, `username`, `display_name`, `rank`, `expires_at` (10 min), `attempts`;
- code is 12 Crockford base-32 chars in 3 groups, 60 bits (`identity/claimcodes.py generate_code()`);
- `uid = uuid5(a1da0000-0000-4000-8000-000000000001, "discord:<snowflake>")` — snowflake, never the
  handle, because the AIN hangs off this uid forever;
- **DM only.** `_dm_code()` at `bot/commands/card.py:169`. If the DM fails the command says so and
  refuses to fall back to a channel — "a claim code in a public channel is a code somebody else can race
  the owner for";
- the wallet at `{SITE_BASE_URL}/wallet` signs the **normalized** code with its root key and POSTs
  `/identity/claim` on the site, which verifies the signature and issues the card. The bot never signs.

Site-side identity routes already in `web/identity.py`: `POST /identity/claim`, `/identity/device`,
`/identity/revoke`, `/identity/login/start`, `/identity/login/finish`, `/identity/agreements(/sign)`,
`GET /identity/lookup/{ain}`, `/identity/backup`, `/identity/share/qr`, `/identity/presentation/{ain}`,
`/identity/ledger/{ain}`, `/identity/pair/*`, `GET /wallet`, `/v`, `/guide`, plus a service worker and
webmanifest. `web/card.py` serves `GET /card` and `GET /card/{discord_username}`.

Live data (SELECT only): 3 members, 3 `identity_cards` (including Mc Testy `AIDA-FPNX-0BWB-3BM3-N`),
3 `identity_claims` all consumed, 50 `identity_ledger` blocks, 4 login challenges, and `events_log` rows
for `identity_claim_minted`, `identity_card_claimed` (13), `identity_login_attempted`,
`card_login_succeeded` (2), `identity_device_revoked`, `identity_backup_stored`, `identity_agreement_signed`.
Card login by device signature **already works here.**

## 6. Roles, rank and trust

**The bot reads roles and never writes them.** No `add_roles`, `remove_roles` or `Member.edit(` anywhere
under `bot/`.

- `config/rank_map.yaml` maps Discord role id → rank slug. Real ids are filled in: Olympian→`owner`,
  Titan→`admin`, Aegis→`mod`, Muse→`dj`, Demigod→`trusted`, Acolyte→`regular`, and `@everyone`
  (id == guild id) →`member`. `link_minimum_rank: member`.
- `config/tiers.yaml` is the ladder order (guest → member → regular → trusted → dj → mod → admin → owner);
  slugs are permanent, labels are display-only.
- `bot/sync.py` is **the only writer** of `role_cache` (`discord_id`, `rank`, `role_ids`, `synced_at`),
  fed by `on_member_update`/`on_member_remove` (real-time) and the 15-min reconcile (safety net). It
  refuses to treat an empty member page as "everyone left".
- Canonical resolution is `shared/ranks.py resolve_member_rank()`:
  `members.manual_rank` > `role_cache.rank` (including an explicit `None` deny) > `members.tier_slug` > `None`.
- There is **no separate trust ladder in use**. A `trust` table exists (`member_id`, `score_raw`,
  `streak_days`, `updated_at`) with **0 rows**, and `vouches` exists unused. `shared/identity.py` says the
  aida-id 0–10 trust ladder "is gone"; `trust_score` on a card is a projection of ladder position and
  nothing gates on it. Rank == Discord role, one ladder, and `card.py` notes there is deliberately no
  `/grant` because a second promotion path would be a second answer to "what rank is this person".

## 7. Database and credentials

**SQLite**, not Postgres, and nothing to do with `alex-db`/`alex-api`.
`DATABASE_URL=sqlite:////data/community.db` — the same file, on the same
`community_community-data` volume, mounted into `site`, `bot` and `transcoder`. 27 tables; the identity
ones are `identity_cards` (`ain` PK, `member_id`, `uid`, `root_public_key`, `payload` JSON, `signature`,
`issued_at`, `updated_at`), `identity_claims`, `identity_login_challenges`, `identity_pairings`,
`identity_backups`, `identity_ledger`, `member_agreements`, `member_stamps`; plus `members`,
`role_cache`, `presence`, `link_requests`, `register_tokens`, `sessions`, `events_log`, `uploads`,
`trust`, `vouches`, `entitlements`.

Env **names** given to the bot (values not read): `DISCORD_BOT_TOKEN`, `DISCORD_APPLICATION_ID`,
`GUILD_ID`, `SITE_BASE_URL`, `DATABASE_URL`, `LAVALINK_HOST/PORT/PASSWORD`, `RADIO_FALLBACK_URLS`,
`SONG_OF_THE_DAY_CHANNEL_ID/HOUR`, `HEARTBEAT_PATH`, `AI_SEAM_ENABLED`, `AI_SEAM_TOKEN_READ`,
`AI_SEAM_TOKEN_FULL`.

Deliberately **withheld** from the bot (site-only, commented at length in the compose file):
`IDENTITY_SIGNING_KEY`, `SESSION_SECRET_KEY`, `IP_HASH_SALT`, `TRUSTED_PROXY_IPS`. The reasoning is
stated: the bot mints claim codes and never signs a card, so a bot compromise must not be able to forge
one that verifies in a member's wallet. **Any v1 design must preserve this** — the bot stays keyless.

## 8. Direct messages

Yes, and four things already DM:

| Call site | What |
|---|---|
| `bot/commands/card.py:169` | the claim code (DM-or-nothing; never a channel) |
| `bot/commands/link.py:322` | register-link receipt (best effort; ephemeral reply is primary) |
| `bot/commands/reset.py:216` | password-reset link |
| `bot/levelup.py:90` | promotion announcement + level-up song |

Every one wraps `author.send()` in `except (discord.Forbidden, discord.HTTPException)` and degrades to a
named message telling the member to enable "Allow direct messages from server members". `events_log`
records `register_dm_receipt_sent` / `register_dm_receipt_failed`.

## 9. The AI seam (the bot's only network surface)

`bot/internal/` — FastAPI + uvicorn on `0.0.0.0:8421`, started from `on_ready` **only if
`AI_SEAM_ENABLED` is truthy**. It is currently `false`; nothing binds. Routes: `GET /health`,
`GET /internal/v1/events`, `GET /internal/v1/state/{resource}`, `GET /internal/v1/uploads/{id}/content`,
`WS /internal/v1/events/stream`, and 501 stubs for `POST /internal/v1/messages`, `/dm`, `/commands`,
`/uploads/{id}/review`. Auth is two capability-scoped bearer tokens (`AI_SEAM_TOKEN_READ` → read,
`AI_SEAM_TOKEN_FULL` → read+full) checked in an auth-before-anything middleware
(`bot/internal/auth.py`). The port is unpublished and the `site` service is not on the `internal`
network, on purpose.

## 10. Where a `/card` command attaches — and what would be awkward

**It attaches where it already is: `bot/commands/card.py`, registered by
`register_card_command(bot, session_factory=…, rank_map=…, ladder=…, site_base_url=…, guild_id=…)`
called from `_register_commands()` in `bot/main.py`.**

The pattern every command in this repo follows, and which a v1 change must keep:

1. A module in `bot/commands/` exporting a `register_<x>_command(bot, *, session_factory, …, guild_id)`.
2. Inside it, a thin `@bot.slash_command(name=…, description=…, guild_ids=guild_ids)` wrapper that does
   nothing but call an async `handle_<x>(ctx, *, …)` taking a **duck-typed ctx** (`.author` with
   `id/name/display_name/roles/send`, and an async `.respond(content, ephemeral=…)`). That split is what
   makes the commands unit-testable without Discord — see `tests/test_card_bot.py`, `test_link_bot.py`,
   `test_bot_main.py`.
3. Add the `register_…` call to `_register_commands()` in `bot/main.py`.
4. Open a session with `session_factory()`, do the work, `log_event(session, "bot", "user", discord_id,
   …)`, `session.commit()` — **then** do any Discord I/O. Never DM inside an open transaction.
5. Reply ephemerally; put anything secret in a DM only.

For AIDA-ID v1 the realistic change surface is: `shared/identity.py create_claim()` (what the claim row
holds and what the offer will need), the site's `POST /identity/claim` → the two-phase
claim → binding-offer → binding exchange, and the wallet. `bot/commands/card.py` itself may need almost
nothing beyond wording.

### Things that would make it awkward

1. **No rate limit on `/card`.** `/link` and `/reset-password` both call
   `shared.ratelimit.check_and_note`; `/card` does not. Its only brake is `create_claim()` superseding
   the previous unconsumed claim. A v1 flow with a 600 s offer TTL and retryable phase 2 should add one,
   using the existing `events_log`-backed helper.
2. **DNS is broken in these containers right now.** `socket.gethostbyname("discord.com")` fails inside
   both `community-bot-1` and `community-site-1` — Docker's embedded resolver at `127.0.0.11` has a
   link-local IPv6 upstream (`ExtServers: [host(fe80::8e86:ddff:fe99:2fcc%eth0)]`). The 15-min role
   reconcile has been raising `ClientConnectorDNSError` in a loop since ~2026-08-04T16:45Z; the last
   successful `logged in as Olympus_Oracle#1029` is `2026-08-04T16:45:51Z`; `RestartCount=3`. The
   container still reports **healthy**, because the healthcheck only tests the age of
   `/tmp/bot-heartbeat`. Observed, not touched — but anything new that makes an outbound call will hit
   this, and the health signal will not tell you.
3. **The bot cannot reach the site over HTTP.** It is on the `internal` network only, and `site` is not a
   member. The shared SQLite file is the whole interface. A design that assumes the bot POSTs to the
   issuer would require a compose networks change and would reintroduce the trust boundary Ben removed on
   purpose.
4. **The bot has no signing key, by design.** Do not hand it `IDENTITY_SIGNING_KEY` to make a v1 offer
   easier to build.
5. **py-cord option annotations are a real trap.** Both `link.py` and `card.py` open with a loud
   "NO `from __future__ import annotations` IN THIS MODULE" banner: PEP 563 turns
   `code: discord.Option(str, …)` into a string, py-cord dies inside its own dispatcher, and the symptom
   is a command that registers, appears in Discord, and answers every use with "The application did not
   respond". Any new command file taking options must obey this.
6. **Guild-scoped registration.** `_guild_id()` uses `optional_int_env`; an unset or unparseable
   `GUILD_ID` silently degrades to **global** command registration and a no-op role reconcile, with only
   a stderr warning.
7. **`/whoami` reads the v0 payload shape directly** — `payload["rank_label"]`, `["display_name"]`,
   `["public_key_fingerprint"]`, `["devices"]` (`bot/commands/card.py handle_whoami`). AIDA-ID v1 §2.6
   forbids `display_name` and any rank inside a card payload, so the v1 card cannot carry those members.
   Whatever replaces them, `/whoami` must be updated in the same change or it will render blanks. My
   guess, not verified against the site's renderer: the same three keys are read in `web/card.py` and the
   wallet templates too.
8. **Discord DM rate limits are the enrolment ceiling.** Every claim code is one DM; Discord throttles
   DM opens to new recipients hard. Fine at this community's size (3 members, 7 role-cache rows) —
   worth remembering only if enrolment is ever run as a bulk campaign.
9. Not a blocker, but worth knowing: the running container is `USER community` on a **read-write** `/data`
   volume shared with the site and Lavalink (Lavalink mounts it `:ro`), and the image has no shell tooling
   beyond `python:3.12-slim`.
