# Decisions

Settled ones first, so nobody spends a session re-arguing them. Open ones
at the bottom — those need a human, not a guess.

---

## Settled

| Decision | Reasoning |
|---|---|
| **Installable web app (PWA)** | One codebase shared with the member site. Installs to phone and desktop. Fastest route to something real. |
| **We build the client only** | Server, transport, and ratchet are all adopted. The wallet shell is the only original code, because the wallet is the only original idea. |
| **The wallet is the root of trust** | Your keypair lives in the app; a node issues a short-lived `.id` *receipt* when you show up. Identity stops being something a node grants you and starts being something you bring. |
| **Ratchet: vodozemac** | Maintained by the Matrix team, audited, in production in Element Web. Wrap it behind our own interface so swapping is a week, not a rewrite. |
| **XMPP as a dumb pipe** | Roster, presence, and delivery from XMPP; message bodies are opaque ciphertext. Deliberately **not** compatible with third-party clients — a client that can't show a card can't be PIM. |
| **Discord is the bottom rung** | Where members are *found*, not trusted. Claiming a card there makes you crew — one step short of PIM's door, on purpose. |
| **Trust drop mutes, never ejects** | Fall below the bar and you go read-only. Only a deliberate human action removes someone. Automatic scoring must not be able to throw people out. |
| **No message-history backup at launch** | Forward secrecy stays absolute. Adding history later is a feature; removing it later is a betrayal. |
| **AIDA / AI deferred entirely** | Build nothing AI-facing. But leave the six seams in [plans/ai-member.md](plans/ai-member.md) open — especially the `kind` field and *a message is never authority*. |
| **Mods grant rank by hand, for now** | Agreed 2026-07-31 as an explicit stopgap. See the open question below. |

Full reasoning for each is in `plans/`.

---

## The rule that constrains changes

A card's payload is covered by a signature. These are free to change
**today** and become migrations the moment one real person holds a card:

- the card payload shape
- the device signing bytes
- uid derivation (`uuid5` of `discord:<snowflake>`)
- the AIN format
- the recovery code format

Nothing has shipped. If any need changing, now is the moment.

---

## Open — needs a human answer

### 1. What replaces hand-granted rank?

**The situation:** a claimed card lands at crew (trust 2). The PIM door
asks for 3. The only automatic trust events (`uptime_7d`,
`log_streak_30`) reward running an AIDA OS node — which a Discord member
with a phone never will. So the ladder measures *"do you run a box"*, not
*"are you a good member"*, and the door is shut to exactly the people
PIM is for.

**Decided for now:** mods grant it by hand (`/grant`), with the granting
mod recorded in the ledger.

**Still open:** what members can *earn*. Candidates raised but not
chosen — vouched-by-a-captain, time since enrolment, a second verified
channel, agreement signed. Ben's intent is to add these "when we get good
mods or at a level they can use". Don't design this alone; the thresholds
are a community decision.

### 2. Agreements — build, or drop from the door?

`pim-terms-v1` is listed as required at the PIM door and **cannot be
signed**, because agreement signing was never implemented. As it stands
it's a requirement that guarantees failure.

Either implement signing (wallet signs the SHA-256 of the terms text with
the root key) or take it off the door until it exists. Do not leave it
listed and unsignable.

Related: when AI presence eventually happens, it gets its **own**
agreement that everyone re-signs — never a quiet `pim-terms-v2` bump.
The re-consent is the point.

### 3. Is the first real run on a phone?

If yes, HTTPS first — WebCrypto will not work on a LAN IP over plain
HTTP, and that's total rather than degraded. If desktop-to-desktop over
localhost, it can wait.

### 4. Which Discord role is the mod role?

Needed to gate `/grant`. A role name, or a list of user ids.

---

## Deliberately not doing

- Voice and video — different problem, different stack, not AIM
- File transfer — wanted eventually, a distraction before the basics
- Federation between PIM servers — the onion anchor makes it possible
  later
- Third-party XMPP client support — see the dumb-pipe decision; probably
  never, on purpose
- A general assistant in chat — out of scope, and should stay out until
  the rest is solid
