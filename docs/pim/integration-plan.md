# Putting AIDA-ID v1 into Olympus

**Written for Ben, 2026-08-06.** Sources: the three reconnaissance files in this
directory, `IMPLEMENTERS-BRIEF.md`, `v1-implementation-status.md`, and
`DECISIONS.md` §§6–7. Every measurement quoted here comes from one of those or
from running the library on this laptop; where I ran something myself I say so.

**The rule this plan is written under:** the site and the bot work. Nothing here
rewrites either. Every step is additive, leaves password login and the existing
card login running byte for byte, and can be undone by removing what it added.
Two places where that rule strains are named in §3 and §5 rather than smuggled
past you.

---

## 1. What exists

### The site

`community-site-1`, a FastAPI app, `uvicorn web.app:app` on port 8420, published
to the LAN and fronted publicly by cloudflared at `olympus.plabs.cloud`. No
nginx. Source at `/DATA/AppData/community` on the Pi, branch `deployed`, HEAD
`4499980`. About 15,300 lines of Python across `web/`, `identity/`, `shared/`,
`models/`. The running image and the working tree were md5-compared file by file
for the auth-relevant modules and are identical, so reading the tree is reading
what serves.

**It already has two working front doors.** Password (`web/app.py`
`_handle_login_post`, line 1243) and card (`web/identity.py` `login_start` line
406, `login_finish` line 446, verifier `shared/identity.py::verify_card_login`
line 908). Both mint the same session through the same
`shared/sessions.rotate_session()` and set the same `__Host-sid` cookie. The
card door's own comment says password login is untouched and this is a second
door, not a replacement. That is exactly the posture this plan needs, and it is
already in production.

There is no Discord OAuth anywhere. Discord is a DM channel for codes, nothing
more.

### The bot

`community-bot-1`, **the same image as the site**, running `python -m bot.main`
instead of uvicorn. py-cord 2.8.1. On the `internal` Docker network only; the
site is not a member of it, so the two cannot reach each other over HTTP. Their
only channel is the shared database file, deliberately.

`/card` already exists (`bot/commands/card.py:84`): it reads live Discord roles,
mints a claim code into `identity_claims`, and DMs it — DM or nothing, never a
channel. The bot has no signing key and never signs a card; `IDENTITY_SIGNING_KEY`
is withheld from it on purpose so a bot compromise cannot forge a card that
verifies in a member's wallet. **Preserve that.**

### The data

One SQLite file, `sqlite:////data/community.db`, on volume
`community_community-data`, mounted read-write into the site, the bot and the
transcoder. WAL mode is on. 340 KB plus a 4 MB WAL. 27 tables. There is no
Postgres anywhere in the community stack — `alex-db` is the Alex library and
holds no person, member or account table.

Live: **3 members, 3 identity cards, 3 claims (all consumed), 50 ledger blocks,
4 login challenges, 3 pairings, 3 encrypted backups, 4 sessions.** One member has
a password. This is a live but pre-launch instance.

Rank resolves through exactly one function, `shared/ranks.py::resolve_member_rank()`,
precedence `members.manual_rank > role_cache.rank > members.tier_slug > None`.
The bot is the only writer of `role_cache`. The site never calls Discord.
Entitlements are 35 rows keyed `(rank, feature_key)`, default deny. The `trust`
and `vouches` tables exist with **zero rows** — there is no second trust ladder
in use.

### Where the three files disagree, and one place all three are wrong

They agree on almost everything, which is unusual and reassuring. Three notes:

1. **recon-data** read the code from inside the running container and warns its
   reading may be behind your working tree. **recon-site** md5-compared the
   container against the tree and found them identical — but only for the
   auth-relevant files it named. So the caveat is answered for `web/app.py`,
   `web/identity.py`, `shared/identity.py`, `identity/cards.py`, `bot/*`,
   `models/tables.py`, and stands for everything else.

2. **recon-site** says the bot's `/card` has no rate limit and recon-bot agrees;
   recon-data does not mention it. Not a conflict, just a gap in one file. It is
   real: `/link` and `/reset-password` both call `shared.ratelimit.check_and_note`
   and `/card` does not.

3. **All three say the AIN format agrees between v0 and v1. It does not, and I
   checked.** The shape agrees — `AIDA` prefix, Crockford base-32, 12-char body,
   one check character. The *check character algorithm* does not: v0 uses a
   mod-32 weighted sum, v1 uses Damm. Run against the library on this laptop:

   ```
   AIDA-FPNX-0BWB-3BM3-N  (Mc Testy)  -> v1 validate: False, v1 form: AIDA-FPNX-0BWB-3BM3-7
   AIDA-FH1N-25W8-QP5Y-Y  (yours)     -> v1 validate: False, v1 form: AIDA-FH1N-25W8-QP5Y-S
   ```

   recon-site's line "Mc Testy's `AIDA-FPNX-0BWB-3BM3-N` parses under both" is
   wrong. Both live AINs change their last character under v1. `DECISIONS.md` §5
   calls this out and rules that the migration is **recomputation, not reissue**
   — the 60-bit body is preserved, no binding or trust row is invalidated, only
   the thirteenth character moves, recorded as an `ain_recheck` ledger event. But
   every printed card, every QR, every tutorial that quotes Mc Testy's AIN moves
   by one character. That is not a code problem. It is a documentation and
   demo-asset problem, and it is the one thing in this whole plan that is not
   purely additive at the presentation layer.

---

## 2. The gap

The library at `C:\Users\pirat\Desktop\aida os\id\aida_id\` is 18 modules,
21,897 lines, 1142 passing tests. It implements the card, the AIN, the eighteen
signature tags, the chain, two-phase enrolment, login, receipts, the door, trust,
issuers and withdrawal. Its own status document is blunt about what it is not:

> **No network surface at all.** No server, no client, no route table, no TLS,
> no rate limiting, no request logging.

Every cost measurement in five review rounds was taken by calling a Python
function directly. There is nothing between a stranger and the verifier, because
there is no transport.

Also absent, not stubbed: **recovery phrase derivation** (BIP-39 → PBKDF2 →
SLIP-10 at `m/8301'/0'/0'` has no code), **a wallet** of any kind, **a v1 card
renderer**, and **messaging**. The issuer-side half of guardian recovery does not
exist.

The library also does not use SQL. It persists to a **filesystem directory tree**
(`store.StoreLayout` — bucketed expiring directories, `os.link` staging, advisory
file locks, `fsync` per durable write) under a root taken from an environment
variable or the platform default. That is a second storage system beside your
SQLite file, not a set of tables in it.

### What has to be built for anything to call it

A small HTTP service that wraps the library. `DECISIONS.md` §7.1 and the paper's
§7.11 table make the endpoint set normative and closed — everything not in the
table is out of scope for v1. Split by role:

**The ISSUER half** (mints cards, owns the chain):

| Endpoint | Takes | Returns | Library call |
|---|---|---|---|
| `POST /identity/claim` | `{claim_code, issuer, root_key, requested_at}` + root-key signature, tag `.claim` | 200 + a signed binding offer: `{binding_offer, issuer_key_id, code_id, expires_at, statement{ain,issuer,root_key,generation,bound_at}, offer_sig}` | `claim.ClaimStore.mint/consume`, `claim.verify_claim`, `claim.offer_statement`, `claim.sign_offer` |
| `POST /identity/binding` | `{binding, alg, statement (verbatim), binding_sig, device{...}}` | 200 + **the card**, media type `application/aida-id+json` | `card.verify_binding`, `card.verify_device_attestation`, `card.mint`, `ledger.append` (genesis block) |
| `GET /identity/lookup/{AIN}` | nothing | the card, `application/aida-id+json` | read from the store |
| `POST /identity/device/revoke` | a `.device_revoke` artifact | 200 | `ledger.append` |
| `GET /.well-known/aida-id` | nothing | the issuer key set | `issuers.parse_well_known` inverse |
| `GET /.well-known/aida-id/chain/{AIN}` | optional `from`/`to` | the per-AIN block chain | `ledger` |
| `GET /.well-known/aida-id/checkpoints/{AIN}` | nothing | a signed checkpoint, or a withdrawal notice | `ledger` |
| `GET /.well-known/aida-id/keychain` · `/keychain/checkpoint` | nothing | the issuer key-history chain and its checkpoint | `ledger` |

**The VERIFIER half** (mints nonces, checks logins, issues receipts):

| Endpoint | Takes | Returns | Library call |
|---|---|---|---|
| `POST /identity/login/challenge` | the AIN (or nothing) | `{purpose:"login", audience, nonce, issued_at, expires_at}`, TTL ≤ 120 s | `login.challenge` + `login.FileNonceStore` |
| `POST /identity/login` | `{response{nonce,audience,issuer,ain,device_id,signed_at}, signature, card}` | 200 + a receipt token `aida-receipt.v1.<claims>.<sig>` | `login.verify_response` → `LoginResult`, then `login.mint_receipt` |

Guardian recovery endpoints (`/identity/recovery/*`) are **not built** and must
not be served. The library's own author would deploy with guardian recovery
switched off; the issuer-side half does not exist.

Errors are a closed object: `{"error": "<reason>"}` from exactly
`invalid_request · unsupported_version · rejected · not_found · rate_limited ·
server_error`. Every rejection is one indistinguishable 401 `{"error":"rejected"}`,
because distinguishing "no such AIN" from "bad signature" makes the endpoint an
enumeration oracle over 60 bits.

### Where it should run

**A new container in the existing `community` compose project**, on the `web`
Docker network only, port unpublished. The site reaches it at `http://identity:8430`.
It gets its own Docker volume for the library's filesystem store. It does **not**
join `internal`, so the bot still cannot reach it — which preserves the split you
built on purpose.

It needs the shared `community-data` volume mounted too, but only so it can read
the claim rows the bot writes. That makes it a **fourth writer on a WAL SQLite
file** that already has three. Small, and the surface is one table, but it is a
real cost and it is listed in §5.

Its issuer signing key is a **new secret**, distinct from `IDENTITY_SIGNING_KEY`,
and it goes to the identity service only. The bot must not get it. The site does
not need it either — the site is a verifier and verifies with a public key.

---

## 3. The steps

Five steps. Each is useful on its own, each leaves everything before it running,
each is undone by removing what it added.

---

### Step 1 — Stand up the identity service beside the site

**What changes.** One new service block in `deploy/docker-compose.yml`, one new
Dockerfile (or a second target in the existing one — the library is a pip package,
`pip install -e ./id[full]`), one new named volume, one new secret in
`deploy/.env`. The service serves the ISSUER endpoints and the two VERIFIER
endpoints. It mints its own issuer key on first boot and publishes
`/.well-known/aida-id`.

**What does not change.** Nothing in `web/`, nothing in `bot/`, nothing in the
database schema. The site does not know this container exists. Both existing
login doors are untouched because no code path reaches the new one.

**How to test it.** From the site container: `curl http://identity:8430/.well-known/aida-id`
returns a key set. Then run the library's own end-to-end path against it —
`py -m aida_id.demo` completes offline with exit 0 and no arguments, which proves
enrolment → card → login → receipt interlock; the service test is the same
sequence over HTTP. Then the negative half: a card with a tampered byte gets
401 `{"error":"rejected"}`, a card with `"card": "aida-id/v2"` gets 400
`unsupported_version`, and the two are distinguishable in exactly that one place.

**How to undo it.** `docker compose stop identity && docker compose rm identity`,
delete the service block, delete the volume. Nothing else referenced it.

---

### Step 2 — Add the bot's v1 claim command

**What changes.** A new module `bot/commands/card_v1.py` following the house
pattern exactly: `register_card_v1_command(bot, *, session_factory, rank_map,
ladder, guild_id)`, a thin `@bot.slash_command` wrapper over an async
`handle_card_v1(ctx, ...)` taking a duck-typed ctx so it unit-tests without
Discord. One line added to `_register_commands()` in `bot/main.py`. One Alembic
revision adding one new table, `identity_v1_claims`, with the v1 code shape
(`CLAIM-C1-XXXX-…-0`, 45 chars, ≥128-bit entropy, `code_id` stored, 10-minute
TTL, single-use).

**Do add the rate limit `/card` never got** — `shared.ratelimit.check_and_note`,
same `events_log` backing every other command uses. A v1 flow has a 600 s offer
TTL and a retryable phase 2; it needs a brake.

**What does not change.** `/card` itself, byte for byte. `identity_claims` is
untouched, so the v0 enrolment path still works. The bot still has no signing key
and still writes to SQLite rather than speaking HTTP to anything.

**Two traps from the recon, both real.** No `from __future__ import annotations`
in a py-cord command module — PEP 563 turns the option annotation into a string,
py-cord dies inside its dispatcher, and the symptom is "The application did not
respond". And `GUILD_ID` unset silently degrades to global command registration.

**How to test it.** `tests/test_card_bot.py` is the template; the command is
testable without Discord because of the ctx split. Then in the guild: `/card-v1`
DMs a code, the row appears in `identity_v1_claims`, a second invocation within
the window is refused by the rate limiter, and the code is single-use.

**How to undo it.** Remove the one line from `_register_commands()`, rebuild,
restart the bot. The Alembic downgrade drops the table. `/card` never noticed.

---

### Step 3 — Make a wallet able to complete enrolment

**What changes.** A **new** wallet, served at a **new** path — `/wallet/v1/`,
with its own service worker scope and its own manifest. It is not a change to
`web/static/wallet/index.html`.

This is the largest single piece of work in the plan, and it is the piece the
library does not help with at all: there is no wallet in the reference
implementation, and **recovery phrase derivation has no code**. BIP-39 → PBKDF2
→ SLIP-10 ed25519 at the frozen path `m/8301'/0'/0'` has to be written, in
JavaScript, and it has to agree byte for byte with a Python implementation that
does not exist yet either. The conformance rule is that both must pass the
published vectors in `VECTORS.md`, in both directions, in CI, and **must not
share a canonicalization library** — a shared library makes the test tautological
and hides exactly the divergence class the vectors exist to catch.

**What does not change.** The deployed wallet at `/wallet`. Its service worker
already carries `Cache-Control: no-cache` on `/wallet`, `sw.js` and the manifest,
but a new path with a new scope avoids the question entirely. The three live v0
cards keep working in the old wallet; a v1 card lives in the new one. A member
may hold both.

**How to test it.** The vector harness first — 1692 rows, and the wallet must
reproduce every signing byte the Python side produces and verify every signature
it makes. Keep a non-ASCII string in the test payload; that is where two
canonicalizers diverge and where the predecessor broke. Then the live path: run
`/card-v1`, paste the code into the new wallet, and confirm you get a card whose
`channels[0].handle` the wallet displays and makes you acknowledge before it
calls enrolment complete.

**How to undo it.** Remove the `/wallet/v1/` static route. Any card already
issued stays in the store and stays valid; nothing else reads it yet.

---

### Step 4 — A third login door on the site, accepting a receipt

**What changes.** A new module `web/identity_v1.py` exporting one router, and one
`include_router()` line in `web/app.py::create_app()` next to the existing
`include_router(identity_router)`. The router serves two paths that proxy to the
identity service, plus the session mint:

- `POST /identity/v1/login/challenge` → forwards to the identity service, returns
  the challenge.
- `POST /identity/v1/login` → forwards the signed response, gets back a receipt,
  verifies it with `login.verify_receipt`, resolves `(issuer, ain)` to a
  `members.id`, and then calls **the existing** `rotate_session()` and
  `set_session_cookie()`.

Keep the existing route's `Content-Type: application/json` requirement — it is a
sound login-CSRF defence given the site has no CORS headers, and it costs
nothing.

One Alembic revision adds one new table and touches nothing existing:

```sql
CREATE TABLE identity_subjects (
  issuer        VARCHAR(255) NOT NULL,
  ain           VARCHAR(32)  NOT NULL,
  member_id     CHAR(32)     NOT NULL REFERENCES members(id),
  stage         VARCHAR(16)  NOT NULL,
  generation    INTEGER      NOT NULL,
  first_seen_at DATETIME     NOT NULL,
  last_login_at DATETIME,
  PRIMARY KEY (issuer, ain)
);
CREATE UNIQUE INDEX ix_identity_subjects_member ON identity_subjects(member_id);
```

**The composite primary key is the whole point and it must be right from the
first line.** Every identity table you have today keys on the bare AIN, with no
`issuer` column anywhere — which was reasonable when the site was the only issuer
in the world, and becomes a cross-issuer confusion bug the moment a second issuer
exists. This table is the fix, and it is additive.

**Rank does not go in this table.** Rank stays in `role_cache` and
`members.manual_rank`, resolved by the untouched `resolve_member_rank()`.
`member_id` is the join, and it is what makes a v1 login land on the same person
with the same rank as their password login.

**Audience, and the one configuration line that matters.** The wallet sets
`audience` from the origin it dialled — `https://olympus.plabs.cloud`. Because
the site proxies, the identity service must be **configured** with that audience
string, not infer it from its own address. Get this wrong and every login fails
closed, which is the right direction, but the error will not say why.

**What does not change.** Password login. The v0 card login. The session table,
the cookie, the 14-day sliding window, the 60-day cap, `/portal`. Neither
existing door shares a line of code with the new one.

**How to test it.** `tests/test_card_login.py` already asserts that the card and
password paths land on the same redirect; write its sibling. Then the two
attacks the design exists to stop: replay a captured login response (the nonce is
burned before the signature is checked, so the second attempt must fail), and
sign a response with `audience: "https://evil.example"` (must be rejected —
that is the relay defence, and it is the one live security gap your v0 signing
bytes have, since `{"action":"login","ain":…,"challenge":…}` binds to the AIN and
the challenge but not to *which site the signature was made for*).

**How to undo it.** Delete the one `include_router()` line, rebuild, restart.
The Alembic downgrade drops `identity_subjects`. Both existing doors never saw
the new one.

---

### Step 5 — Rank and trust, and why this one is not what it says on the tin

The step as briefed was "let a card carry rank and trust." **A v1 card cannot
carry either, and this is deliberate, not an oversight.** §2.6 of the spec forbids
a rank or a trust score at any nesting level under any member name, because a
card asserting its own reputation is self-assertion and enables reputation
laundering: stand up an issuer, mint yourself an admiral, walk in. The same
section forbids `display_name`, `username`, `avatar_url`, device labels and card
artwork — all of which your v0 card carries today.

`DECISIONS.md` §7 puts rank and trust in the **receipt** instead: nine required
claims, `{ain, issuer, audience, device_id, stage, trust, rank, issued_at,
expires_at}`, short-lived (≤24 h), signed with the *verifier's* own key, never the
card's. "Trust/rank appear here — node-local, short-lived — never in the card."

So the shape of the step is: **the receipt carries rank and trust, and the site
fills them in from `resolve_member_rank()`.**

**But the receipt's rank vocabulary is not yours, and I checked.** The library's
closed set is four values, derived from a 0–10 trust score:

```
RANKS: ('crew', 'pathfinder', 'captain', 'admiral')
trust 0-2 -> crew, 3-5 -> pathfinder, 6-8 -> captain, 9-10 -> admiral
```

That is not `guest → member → regular → trusted → dj → mod → admin → owner`, and
`receipts.require_rank` checks the rank against the trust value, so you cannot
just write "Muse" into it.

**Which means the honest version of this step is: do nothing.** The receipt
carries a coarse four-value rank that the site ignores. The site resolves the
real rank exactly as it does today, from `role_cache`, through the one canonical
resolver, and grants entitlements exactly as it does today. Nothing in the site
currently *reads* rank from a card — the card's rank is a rendering copy — so
removing it from a v1 card costs the site nothing. That is a genuinely lucky
property of how you built it and it is what makes this whole integration small.

The one thing that does need doing: `/whoami` in `bot/commands/card.py` reads
`payload["rank_label"]`, `["display_name"]`, `["public_key_fingerprint"]` and
`["devices"]` straight off the v0 payload. A v1 card has none of the first three.
If `/whoami` is ever pointed at a v1 card it renders blanks. Point it at the
right one, or leave it on v0 and add a sibling.

**What changes.** Nothing in the rank system. `identity_subjects.stage` records
`verified` or `real` per subject; the receipt gets `trust: 0, rank: "crew"` for
everyone until you decide otherwise.

**How to undo it.** There is nothing to undo.

---

## 4. What you have to decide

**1. Where identity data lives.** The library persists to a filesystem tree, not
SQL. Three options: give the identity service its own Docker volume and let it
keep its own store (cleanest, matches how the library was built and tested);
write an SQL-backed implementation of its store interfaces (more work, one
backup story, and it re-opens code paths that took five review rounds to
stabilise); or run it on the same SQLite file (a fourth writer, and the library's
concurrency assumptions are filesystem locks, not WAL). **My read: its own
volume, and add it to the `RESTIC_*` backup set on day one.** But it is your box
and your backup story.

**2. Does the site trust the identity service directly, or over the network?**
Two sub-questions, and they are separable:

- *Same origin or two?* Serving the identity service under
  `olympus.plabs.cloud/identity/v1/*` means one hostname, one tunnel route, no
  new DNS — and `issuer == audience`, which hides the `(issuer, ain)` pair-keying
  bug class you are trying to fix. A separate `id.plabs.cloud` makes the site a
  verifier of a genuinely foreign issuer, which is what forces the pair to be
  real. It costs one cloudflared route.
- *Proxy or in-process?* Proxying keeps the two revertible and independently
  restartable, and keeps the issuer signing key out of the site container. The
  alternative — importing `aida_id` into the site process — is faster and removes
  a hop, but it puts the library's file locks and fsyncs inside your request
  handlers and makes step 1 and step 4 one step instead of two. **Proxy, for the
  revertibility this plan is built on.**

**3. What happens to the accounts that already exist.** You have 3 members, 3 v0
cards, 50 ledger blocks and 3 encrypted wallet backups in browsers you cannot
reach. The options:

- *Coexist.* A member holds a v0 card and a v1 card at once. `identity_cards`
  keeps the v0 row, `identity_subjects` gains a v1 row, both point at the same
  `members.id`. Nothing migrates. This is the only fully additive answer.
- *Migrate.* Every v0 card is re-issued as v1, the AIN check character is
  recomputed (`ain_recheck`), the old wallet is retired. Cheap at three cards,
  expensive at three hundred, and the holder-side half lives in browsers.
- *Freeze v0.* Keep it running for existing holders, issue only v1 to new ones.

The AIN check-character change (§1) forces a small version of this decision
regardless: Mc Testy's demo card is `…-3BM3-N` today and `…-3BM3-7` under v1, and
that string is in the tutorials.

**4. Is Discord still the only way in?** Today it is, structurally: `/link` and
`/card` are both Discord commands and the site has no other bootstrap. AIDA-ID is
channel-agnostic by design — `channels[]` takes any `{kind, handle}` pair, and
`DECISIONS.md` §7 calls Discord "one channel implementation". Adding a second
channel is a new `ChannelProof` implementation, not a redesign. But note what
Discord-only currently buys you: the claim code is DM'd, which is an
out-of-band channel that already proves control of the account. A second channel
needs its own proof story, and "channel proof is a named sub-protocol with its own
security requirements" is the spec's way of saying that is not free.

Also worth knowing: Discord throttles DM opens to new recipients hard. Fine at 3
members; a ceiling if enrolment is ever run as a campaign.

---

## 5. What could go wrong

**The library has never faced a network.** This is the headline risk and its own
authors say so:

> Behind a real identity system, exposed to the open internet: **no.** ... There
> is no network surface, so nothing between a stranger and a verifier has ever
> been reviewed. Every cost bound in this document was measured by calling a
> function. Rate limiting, connection handling, TLS termination, request timeouts
> and the fetcher's own behaviour against a hostile server are all unwritten.

What it *would* deploy: the card, the chain verifier, enrolment, login, the
receipt, the door and withdrawal, **behind a network layer somebody else has
hardened**, in a VM-only alpha, **with guardian recovery switched off**. That is
the shape of step 1: cloudflared and your existing FastAPI/uvicorn stack are the
hardened layer, and the endpoints are narrow.

**The defect rate is documented, measured, and not converging.** Five adversarial
review rounds found **75 defects** — 24, 13, 15, 13, 10 — against 21,897 lines.
That is ≈3.4 per thousand lines, and **every one was found after the code passed
its own suite.** The suite was green at 734, 847, 947, 1062, 1105 and 1131 tests
while each round's defects were live inside it. It is 1142 tests now. A sixth
round finds more; planning on anything else is the one thing that document exists
not to do.

Two patterns from those rounds worth carrying into this work:

- **Repairs are the largest single source of new defects.** Round four's two
  blocking majors and both of round five's criticals were introduced by the
  previous round's fixes. The review *after* a repair is worth more than the one
  before it.
- **Programs find what reading does not.** The two oldest defects round five
  found had sat in modules four rounds had read. An AST sweep found them in under
  a second.

**What that implies about exposure.** Serve the narrowest possible endpoint set;
do not serve the recovery endpoints at all; put per-IP rate limits in front of
`POST /identity/login/challenge` and `POST /identity/claim` in *your* code, not
the library's, because the library has none; keep the size caps (65,536 bytes for
a card) enforced at the edge as well as inside; and treat every measured
per-request cost in the status document as a floor, not a budget, because none of
it was measured through a socket.

**DNS is broken in both containers right now.** `socket.gethostbyname("discord.com")`
fails inside `community-bot-1` and `community-site-1` — Docker's embedded resolver
has a link-local IPv6 upstream. The 15-minute role reconcile has been raising
`ClientConnectorDNSError` in a loop since ~2026-08-04T16:45Z. **The container
still reports healthy**, because the healthcheck only reads the age of
`/tmp/bot-heartbeat`. Anything new that makes an outbound call hits this, and
nothing in the health signal will tell you. Fix this before step 1, not during it.

**A fourth writer on the SQLite file.** WAL handles it, three writers already do
it, and the identity service touches one table. But the library's own concurrency
model is filesystem locks with a documented weakness: a VM image cloned after
install copies `/etc/machine-id` and silently reproduces a lock-liveness bug where
a live holder reads as dead. Not applicable to one Pi; applicable the moment
anything is cloned.

**Two canonicalizers.** The wallet is JavaScript, the service is Python, and they
must produce identical bytes. The predecessor ran CPython's `json.dumps` on one
side and a hand-assembled string on the other; they agreed on ASCII and diverged
on one emoji, which means signatures that verify in dev and fail in the field.
Real RFC 8785 on both sides, same vectors in CI, a non-ASCII string in the test
payload.

**Two operational chores with no tooling.** `purge()` on both expiring stores has
to be scheduled by somebody and there is no alert if it stops. Put it in the same
place your other cron lives, and make its failure visible.

**Nothing has ever run against a second implementation.** Every conformance claim
in the status document is the implementation agreeing with the paper's vectors and
with itself. The wallet in step 3 is that second implementation, and it will find
things.

**One thing worth fixing whether or not any of this happens.** Your v0 login
signing bytes are `{"action":"login","ain":…,"challenge":…}` — bound to the AIN
and the challenge, but **not to which site the signature was made for**. With one
node that is unobservable. With a second issuer it is a cross-site replay: a relay
forwards a genuine challenge and replays the signature at the real verifier. It is
a coordinated change across `identity/cards.py::login_signing_bytes()` and the
wallet's mirror of it, so it is not free — but it is a live weakness in code
running right now, independent of AIDA-ID entirely.

---

## 6. The smallest useful first step

**An afternoon: stand up the identity service on the Pi, on the `web` network,
unpublished, and drive one enrolment and one login end to end from a script —
no wallet, no bot, no site changes.**

Concretely:

1. New compose service `identity`, built from the existing Dockerfile plus
   `pip install -e ./id[full]`, on the `web` network, port 8430 unpublished, its
   own volume for the store, its own issuer key in `deploy/.env`.
2. A single FastAPI file with five routes: `GET /.well-known/aida-id`,
   `POST /identity/claim`, `POST /identity/binding`, `POST /identity/login/challenge`,
   `POST /identity/login`. Each one is a thin wrapper over the library calls named
   in §2 — no new logic, no new checks, no new storage code.
3. A Python script that acts as the wallet: it already can, because
   `py -m aida_id.demo` does the whole ceremony offline with exit 0. Point the
   same sequence at the HTTP service instead of at function calls.

**What that proves, in one run:** enrolment produces a real card, the card is
dual-signed, login produces a real receipt, and the whole chain the verifier walks
— receipt ← verifier key ← device signature ← root attestation ← binding ← card
signature ← issuer key ← trust store — holds over a network. That is the entire
idea, demonstrated, with nothing on the Pi changed that a `docker compose rm`
does not undo.

**What it does not prove**, and say so out loud when it works: nothing about the
JavaScript wallet, nothing about the two canonicalizers agreeing, nothing about
hostile input, and nothing about your members. Those are steps 2 through 4.

**Before you start it:** fix the container DNS. Everything above assumes the
network works, and right now the bot has been failing its role reconcile in a loop
for two days while reporting healthy.
