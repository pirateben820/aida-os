# The plan

Where everything is, and what happens next. Updated 2026-08-03.

Fix this file in the same change as the work. A stale plan is worse than
no plan, because it gets believed.

---

## The three things

| | What | State |
|---|---|---|
| **Olympus** (`pantheon/community`) | Discord bot + member site + the wallet | **Live on the Pi.** Site, bot, lavalink, transcoder healthy. |
| **Alex** (`library/`, `docs/alex/`) | The library — shared memory for people and AI | **Running**, with an API. Intake not built. |
| **Atlas** (`docs/atlas/`) | Distributed backup between trusted homelabs | Idea only, written down, parked. |

---

## Where the code lives

- Everything goes to **Gitea on the Pi**, never GitHub:
  `ssh://git@192.168.88.9:222/pantheon/community.git` (SSH, port 222 —
  HTTP push fails auth).
- Working branch: **`feat/identity-device-revoke`** — despite the name it
  now carries all the wallet work (several coders committed onto it).
- The Pi deploys from a local branch called `deployed`, checked out from
  that branch. Rollback is `git checkout -f -B deployed origin/main` +
  rebuild.
- Site is **https://olympus.plabs.cloud** — NOT community.plabs.cloud,
  which does not resolve and cost an afternoon.

## Done and deployed

The wallet: members hold their own Ed25519 key, generated in the browser,
never sent to the server. `/card` in Discord DMs a claim code; the wallet
signs it and gets a signed card back. The Discord role IS the rank —
`config/tiers.yaml` is the only ladder.

Also live: the save-your-recovery-code step (claim → code → card), level-up
notices, device revoke **and** add (root-key signed, 16 attack tests), QR
device pairing (server + wallet, 13 tests), 7 wallet JS structure tests, a
throwaway test card, and Alex's capacity reporting.

## Deployed 2026-08-03, overnight

Issues #1–#6, #8, #9 are ALL BUILT and **live on the Pi, deployed from
`main`** (`a6e8507`; the Pi's `deployed` branch now tracks `origin/main`
— issue #4 done, the feature-branch era is over). Each issue has a
comment saying exactly what shipped. New since the last plan update:

- **#2 wallet half** — devices panel: list, revoke with the root key,
  hard warning on the last device.
- **#5 agreements, BUILT and LIVE** — root key signs the SHA-256 of the
  exact text; docs in `config/agreements/`, hash over LF-normalized
  text. **`pim-terms-v1.md` is DRAFT text Ben has not reviewed, and it
  is signable in production right now.** The hash freezes the moment a
  real member signs. REVIEW IT FIRST.
- **#9, both halves** — SD-JWT-style presentation shape
  (`GET /identity/presentation/{ain}`) plus the wallet share screen
  (checkbox per claim → `OLYMPUS-CARD.v1.` code) and verify screen
  (all-local verification; canonical-JSON port pinned against Python).
- **#6 passphrase backup** — PBKDF2-SHA256 800k + AES-GCM in the
  browser, ciphertext stored by AIN, root-signed over its hash,
  verify-before-store, restore = AIN + passphrase. Recovery code still
  works beside it.
- **The +x trap is dead** — executable bits are committed; a plain
  checkout produces runnable backup scripts (verified on the Pi).

**1,175 tests pass** (~8 min). Live smoke on production: 14/14 checks
(claim → agreements → presentation subset-verify → backup → revoke).

## Also live (2026-08-04, after the browser test pass)

- **Mc Testy, the specimen card** — `AIDA-FPNX-0BWB-3BM3-N`, rank dj
  ("Muse"), kind `specimen`. The fake card in the ad: minted once, keys
  destroyed at mint, permanently viewable/shareable/verifiable, can
  never act. `scripts/specimen.py`, idempotent.
- **Sharing is a link now** — `/v#<code>` opens a public verify page
  that checks everything in-browser (no wallet needed, zero server
  knowledge). Share screen has a live preview. One shared verify-lib.js
  for both pages. Issues #13 and #16 fixed; #11, #12, #14, #15 still
  open (filed from the test pass).
- **The walkthrough** (docs/tutorial/wallet-walkthrough.html, also a
  claude.ai artifact) stars Mc Testy with his real permanent link.

## Next, in order

1. **Ben reviews `config/agreements/pim-terms-v1.md`** — before anyone
   real signs it.
2. **A human clicks through the wallet once** — devices, agreements,
   backup, share/verify are all structurally tested but nobody has used
   them in a real browser. Test card: `scripts/test_identity.py`.
3. **#7 card art** — Ben's job, not a coder's. Eight images against
   `OLYMPUS-ART-BRIEF.md`, then four lines of config. Half the ladder
   currently looks identical. Now the only open issue with no code.
4. **Federation** — see below.
5. **Alex intake** (Storage for `scan`/`pending`) and **MCP tools** onto
   the Alex API, so agents can use it instead of curl.

## Federation — decided, not built

If other people run servers: **do not build a four-character prefix
registry.** Who arbitrates who gets "AIDA" and who keeps that list running
are ICANN-shaped problems. The card already carries `issuer` (a domain the
operator owns) and `issuer_public_key`. The real identity is the PAIR
(issuer, AIN) — the same shape as email, Matrix and XMPP.

Two cards on two servers should be **separate identities by default,
linkable only opt-in**. Note the accidental case: reusing one wallet on a
second server gives both cards the same public key, which links them
whether or not that was wanted.

---

## Traps that have already cost time

- **`config/` is baked into the image.** Editing `tiers.yaml` etc. needs
  `up -d --build`, not a restart.
- **A new top-level directory needs a `COPY` line in `deploy/Dockerfile`.**
  It copies named directories. `identity/` and `scripts/` were both missed
  — the build succeeds and it fails at runtime.
- **The backup scripts are `+x` on disk and non-executable in git.** A
  plain `git checkout -- .` on the Pi strips the bit and silently breaks
  the restic cron. Save the list and re-apply after every checkout.
- **The wallet needs HTTPS or localhost.** WebCrypto has no secure context
  on a LAN IP — it fails totally, not partially.
- **Never test with a real member's card.** One Discord account gets one
  card, so testing burns their identity:
  `ssh pi "sudo docker exec community-site-1 python scripts/test_identity.py"`
- **One coder per file.** Six of nine issues want
  `web/static/wallet/index.html`; parallel agents in one checkout also
  switch each other's branch underneath them.

## Where things run

| Machine | Runs |
|---|---|
| Windows PC | editing, `pytest`, `ruff`, git. **No servers.** |
| Pi (192.168.88.9) | the web stack, Gitea, Alex, CasaOS apps |
| Jetson | AI / inference. **AI does not go on the Pi.** |
