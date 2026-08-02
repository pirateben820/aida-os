# The plan

Where everything actually is, and what happens next. Written 2026-08-01.

Read this before starting work. If something here is wrong, fix this file
in the same change — a stale plan is worse than no plan, because it gets
believed.

---

## The three things being built

| | What it is | State |
|---|---|---|
| **Olympus** (`pantheon/community`) | Discord bot + member site. Ranks, cards, music, uploads. | **Live on the Pi.** Site, bot, lavalink, transcoder — all healthy. |
| **Alex** (`library/`, `docs/alex/`) | The library — shared memory for people and AI. Postgres + pgvector + PostgREST. | **Running on the Pi**, now with an API. Intake not built. |
| **The Pantheon** (`agents/`, `souls/`) | The agents themselves — AIDA, Hermes, Archon. | Deferred. Seams left open, nothing AI-facing built. |

Alex is the layer underneath. The agents use it as long-term memory; the
site and bot read out of it. Keeping them separate is what lets an agent
get a personality transplant without touching the library.

---

## Done

**The wallet merge** (`feat/identity-wallet`, pushed to Gitea, not merged)

Members hold their own Ed25519 keypair, generated in their browser. `/card`
in Discord DMs a claim code; the wallet signs it; the site issues a signed
card. The private key never reaches the server.

The Discord role **is** the rank — `config/tiers.yaml` is the only ladder.
The wallet's separate 0-10 trust ladder is gone.

Also in that branch: level-up song DMs, and two pre-existing bugs fixed —
the tier art never rendered on the front of the card (a `z-index` mistake
that hid it on the website too), and `/static` was cached for an hour so
CSS fixes went invisible after a deploy.

**Alex has an API**

PostgREST on `127.0.0.1:3010` — the same component Supabase uses, adopted
on its own rather than pulling in nine more containers onto a Pi already
running twenty-six. The schema did not change. Reads, RPC and JWT-scoped
writes all verified end to end, including that anonymous writes are
refused.

**Alex knows its own size** (`library/sql/007_capacity.sql`)

Three tiers — `solo`, `shared`, `house` — and `needs_room()`, which
returns null when comfortable and one plain sentence when not. Honest
about what it cannot see: free disk space is `unknown` until something
outside reports it, never a comforting zero.

---

## Next, in order

Additive first, live systems last. Three simultaneous changes to one Pi is
how you end up unable to tell which one broke it.

### 1. Rebase `feat/identity-wallet` onto `origin/main`

**Blocking the deploy.** The branch was cut from a `main` that is now 10
commits behind. Two of those collide:

- `fix(ui): bust the CSS cache on deploy` — the same problem solved a
  different way. One approach has to win.
- `feat(ui): Olympus visual identity` — almost certainly touches
  `card.css`, the exact file changed to make the tier art render.

### 2. Deploy Olympus to the Pi

Only after (1). The deployment at `/DATA/AppData/community` is now a real
git checkout, so this is `git fetch && git checkout && rebuild` rather
than copying a directory around.

Before doing it:
- `IDENTITY_SIGNING_KEY` must be generated into `deploy/.env`
  (`python -m identity.nodekey`). Site container only — the bot must never
  hold it.
- `deploy/docker-compose.yml` carries both an uncommitted `UPLOADS_DIR`
  fix and the new `IDENTITY_SIGNING_KEY` line. Resolve before deploying.
- **The backup scripts are `+x` on disk and non-executable in git.** A
  plain `git checkout -- .` strips the bit and silently breaks cron
  backups. `core.fileMode false` is set; preserve the bits explicitly.

### 3. Alex intake — Storage for `scan` / `pending`

The last Supabase-shaped gap. Read `docs/alex/SPEC.md` §12 first: these
are holding areas explicitly "not a source of truth", and a file leaves
`scan` by becoming a page. A directory plus the existing `uploads` table
may do the whole job without another service.

### 4. MCP tools onto the Alex API

Unblocked by PostgREST. This is what makes Alex reachable by an agent
rather than by `curl`, and it is the thing standing between Alex and
actually filling up.

### 5. Forgejo

Migrate off Gitea. **Gitea 1.22 is the last version that migrates
transparently and the Pi runs 1.24.7**, so an in-place swap is out. The
inventory is tiny — 1 user, 1 org, 10 repos, 6 issues, 0 PRs — so the safe
path is a fresh Forgejo alongside, repos pulled in over its own migration
feature, Gitea left running until it is verified.

Set up at the same time: Ben as instance admin and `pantheon` owner, and a
separate **AI account** with write on specific repos and its own token —
so what the AI does is attributable and revocable without touching Ben's
access.

### 6. Atlas — distributed backup between trusted homelabs

Its own project, its own session. See [atlas/README.md](atlas/README.md).
Built on the ID card: the keys, the device verification and the trust
ladder already exist, which is why it belongs next to that work rather
than starting from nothing.

---

## Owed

- `library/sql/tests/selftest_capacity.sql` — every other migration ships
  a self-test; `007` does not yet.
- The `community` branch is pushed but **not merged and not deployed**.

---

## Where things run

| Machine | Runs |
|---|---|
| Windows PC | editing, `pytest`, `ruff`, git. **No servers.** |
| Pi (`192.168.88.9`) | the web stack, Gitea, Alex, CasaOS apps |
| Jetson | AI / inference. **AI does not go on the Pi.** |

Code goes to Gitea at `ssh://git@192.168.88.9:222/pantheon/<repo>.git`.
Not GitHub, unless something is deliberately being made public.
