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

## On the branch, not yet deployed (2026-08-03)

Pushed to `feat/identity-device-revoke`, awaiting review + deploy:

- **AIN prefix configurable** (`AIN_PREFIX`) — the "uncommitted" change
  from last session, committed after all.
- **#2 wallet half** — the devices panel lists every device on the card
  and revokes one with the root key, inline two-step confirm, hard
  warning on the last device.
- **#5 agreements, BUILT** (Ben decided: build signing). Documents in
  `config/agreements/` (one file per version, filename is the slug,
  hash over LF-normalized text — raw bytes would hash differently on
  Windows vs the Pi). Root key signs the SHA-256 of the exact text;
  server refuses a hash that isn't its own copy's. Wallet has a
  read-and-sign screen. **`pim-terms-v1.md` is DRAFT text Ben has not
  reviewed** — review before deploy; the hash freezes the moment a real
  member signs it.
- **#9 payload-shape half, BUILT** (Ben decided: shared subsets must
  verify). SD-JWT-style: issuer signs a presentation core of salted
  claim hashes; `GET /identity/presentation/{ain}` serves core +
  signature + disclosures; any subset verifies offline. Salts carried
  across rebuilds, never published. NOT built: the wallet share UI
  (field picker, QR) and roster presentation storage — follow-up, no
  migration attached.
- Coder briefs split into `docs/coders/` (plain slugs, not god names).

**1,163 tests pass.** Full suite takes ~7 minutes.

---

## Next, in order

Issues are at http://192.168.88.9:3002/pantheon/community/issues (#1–#9),
each with a full brief.

1. **Review + deploy the branch above**, then **#4 merge to main** — the
   Pi runs a feature branch; `main` does not describe what is serving.
   Ben must review the draft `pim-terms-v1` text first.
2. **#9 share UI** — the wallet half of selective disclosure: pick
   fields, produce a presentation, maybe QR. The crypto shape is done.
3. **#6 passphrase-encrypted key backup** — "keys behind a login, still
   local".
4. **#7 card art** — Ben's job, not a coder's. Eight images against
   `OLYMPUS-ART-BRIEF.md`, then four lines of config. Half the ladder
   currently looks identical.
5. **Federation** — see below.
6. **Alex intake** (Storage for `scan`/`pending`) and **MCP tools** onto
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
