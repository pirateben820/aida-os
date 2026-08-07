# Handoff — putting AIDA-ID into the live site

Written 2026-08-06 at the end of a long session, for a fresh session that starts
cold. Everything below was verified by running it, not by remembering it.

Read this, then `integration-plan.md` for the longer reasoning.

---

## 1. The one thing to understand first

**Ben already built a card system, and it is deployed and working.** This is not a
greenfield integration. The site issues cards, keeps a per-identity hash chain, and
lets people log in by signing a challenge with a device key. There are 3 members,
3 cards and 50 ledger blocks in the live database right now.

The specification written this week (`C:\Users\pirat\Desktop\paper\PAPER.md`) is the
*best version of that same system*. So the job is **reconciliation, not replacement**,
and every step must leave the working thing working.

A plan that begins "migrate the site to…" is the wrong plan.

---

## 2. Where everything is

| Thing | Where | State |
|---|---|---|
| The specification | `C:\Users\pirat\Desktop\paper\PAPER.md` | draft v1.0, ~12,800 lines, 11/11 build checks pass |
| Its source + tools | same folder: `sections/`, `tools/`, `VECTORS.md` | build is reproducible; run `py tools/build_checks.py` |
| Reference implementation | `C:\Users\pirat\Desktop\aida os\id\aida_id\` | 1142 tests pass; **a library — nothing listens on a port** |
| Its status + gaps | `docs\pim\v1-implementation-status.md` | honest list of what is not built |
| Implementer's brief | `docs\pim\IMPLEMENTERS-BRIEF.md` | short version for someone building against the spec |
| The live site + bot | Pi: `/DATA/AppData/community` | git repo, branch `deployed`, remote = Pi's own Gitea `pantheon/community` |
| Recon of the live system | `docs\pim\recon-site.md`, `recon-bot.md`, `recon-data.md` | read these before touching anything |
| Integration plan | `docs\pim\integration-plan.md` | the longer version of §4 below |
| Working-method skill | `.claude\skills\code-that-holds\SKILL.md` | the 14 defect shapes 5 review rounds found |

**Repos.** Code: Gitea `pirateben/aida-os` branch `feat/aida-id-v1`, mirrored private
on GitHub `pirateben820/aida-id-reference`. Paper: Gitea `pirateben/aida-id-spec`,
mirrored private on GitHub `pirateben820/aida-id-spec`.
**`pirateben820/aida-os` on GitHub is PUBLIC — never push spec work there.**

---

## 3. Access

The Pi is at **192.168.88.7** (it moved from `.9`; it is on WiFi, its ethernet is dead):

```bash
ssh -o BatchMode=yes -i ~/.ssh/id_ed25519 pirateben@192.168.88.7 "<command>"
```

`sudo` needs no password. Several services still point at the old `.9` and are broken
because of it — Gitea's own base URL among them. See `docs\hardware\FIX-LIST.md`.

Site: `http://127.0.0.1:8420` on the Pi, public at `https://olympus.plabs.cloud`.
Database: one SQLite file at `/data/community.db` inside `community-site-1` and
`community-bot-1` — they share it via a volume, not an API.

---

## 4. What the live system already does, and where it differs

Verified by reading the deployed code, not by assuming.

**Already correct, and matching the specification's intent:**

- a person is a keypair; the wallet generates it and the server never sees the private half
- reputation lives on the server, not in the card
- card login sits *beside* password login and mints the same session
- revocation actually takes effect
- the bot never generates keys — `/card` issues a claim code and nothing more
- `members` already carries `ain`, `public_key`, `identity_grade`

**Where it differs from the specification** (`recon-data.md` has the full list):

1. **The login signature omits the audience.** The site signs
   `{action, ain, challenge}` — nothing says *which site the signature was made for*.
   With one server this is invisible. With two, a signature made for one is replayable
   at the other. **This is the most valuable single change in this document.**
2. The card carries `rank`, `trust_score`, `capabilities`, `display_name`. The
   specification keeps reputation out of the card. Nothing on the site reads rank *from*
   the card, so removing it costs nothing.
3. Everything is keyed on a bare `ain`, with no `issuer` column anywhere — so a second
   issuer cannot be represented at all.
4. No `binding_sig`, `expires_at` or `generation` on cards.
5. Mechanical drift: hex signatures rather than base64url, fractional timestamps,
   `json.dumps` rather than canonical JSON, UUID device identifiers.

---

## 5. The plan

Each step is useful alone, leaves the current login untouched, and is revertible.

### Step 1 — bind the login to its audience *(do this first)*

The only step that changes deployed code, and the only one that fixes a live weakness.

- add `audience` to the signed login object, and have the site verify it equals its own
  identity — taking it from its **own** configuration, never echoing what the client sent
- keep accepting the old shape for a transition window, logging when it is used, so
  existing wallets do not break
- the wallet must take the audience from *its own connection*, not from the challenge

Files: `shared/identity.py::verify_card_login()`, `identity/cards.py::login_signing_bytes()`,
and the wallet at `/wallet`. Test: an old-shape login still works; a new-shape login
works; a signature minted for a different audience is refused.

### Step 2 — stand the new service up beside the site *(changes nothing)*

- a new `identity` container in the existing compose project, on the `web` network
- port **not** published — reachable only from inside
- its own volume and its own issuer key
- five thin routes over the library: the well-known document, claim, binding,
  login challenge, login

`aida_id.demo` already performs the whole ceremony offline; point it at HTTP instead of
function calls and it becomes the test. `docker compose rm` undoes the whole step.

### Step 3 — teach the database about issuers

- one new table keyed `(issuer, ain)` with a foreign key to `members`
- one nullable `audience` column on the login challenges table
- rank stays exactly where it is, owned by the bot

Nothing reads these yet. Purely additive.

### Step 4 — a second login route

- `/identity/v1/login/*` alongside the existing pair, calling the same `rotate_session()`
- the old route is untouched and stays the default

### Step 5 — retire the differences

Only once the above is proven: drop `rank`/`trust_score` from newly issued cards, move to
canonical JSON and base64url, add `binding_sig` and `generation`.

---

## 6. Traps — read before writing code

From five review rounds that found 75 defects in the reference implementation. The full
list is in `.claude\skills\code-that-holds\SKILL.md`; these are the ones that will bite
*this* work:

- **An omitted argument must never weaken a check.** Four separate defects were a missing
  parameter defaulting to permissive. If a verifier is not given a trust store, that is a
  refusal, not "allow".
- **Never normalize a value inside a signed object.** Repairing it into validity is the
  bug; rejecting it is the behaviour.
- **A writer must not produce what its own reader refuses.** Run the reader's rule inside
  the writer.
- **A check that cannot fail is worse than none.** The bot's health check reported healthy
  through a two-day outage. Watch every new check fail before trusting it.
- **Fix the class, not the site.** Every round, a fix applied to the named line left its
  siblings broken. After each fix, search for the same shape and report what you found.

---

## 7. Open, as of this handoff

**Running:** the paper's final cycle — verifying the cancellation signature and repairing
the assertion that missed it. Check `review/25-final-math.md` and `26-final-consistency.md`
for the verdicts.

**Not started:** everything in §5. Hand the implementer's brief to whoever builds the
wallet. Publishing beyond Gitea (own domain, then a GitHub mirror) is staged and waiting.

**The Pi needs attention independently of this work** — see `docs\hardware\FIX-LIST.md`.
Highest: there are **no working backups** and never were any off-site copies; an emergency
copy of all four irreplaceable datasets is at `/DATA/emergency-backup-20260806-2150/` on
the Pi and needs to be moved *off* the machine. JDownloader is an unauthenticated remote
desktop on the LAN.
