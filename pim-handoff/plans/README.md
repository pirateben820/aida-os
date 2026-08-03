# PIM — the wallet you can chat with

PIM is one installable app that holds your identity and talks to other
people holding theirs. Wallet first, messenger second — the messaging
works *because* the wallet does.

Think AIM: buddy list, presence, away messages, direct messages. Except
the buddy list is a list of identity cards, and the reason a message can
be end-to-end encrypted is that both ends are holding a card with a key
in it.

> Name: "PIM" is fixed, what it stands for is not. Placeholder here is
> **Personal Identity & Messaging**.

---

## The one-paragraph version

Today your identity lives on a node — `/run/aida/sessions/<sid>.id`,
signed by that node's system key, stamped with that node's `machine_id`.
PIM inverts it. Your keypair and AIN live in the app on your own device.
A node no longer *grants* you an identity; it *checks* the one you
brought and hands you a short-lived receipt. That inversion is what
"take it anywhere" means, and it is the single biggest change in these
plans.

---

## Read in this order

| Doc | What it settles |
|---|---|
| [test-run.md](test-run.md) | **Start here.** Card-to-wallet walked end to end — what's real, what's fake, what's missing |
| [state-of-id.md](state-of-id.md) | What in `id/` actually works, verified by running it — plus the build order |
| [enrollment.md](enrollment.md) | Where cards come from — Discord as the bottom rung, and the climb out of it |
| [architecture.md](architecture.md) | Wallet as root of trust, device subkeys, what changes in `id/` |
| [crypto.md](crypto.md) | Which keys do what, what we adopt, what we must not write ourselves |
| [messaging.md](messaging.md) | Server and protocol choice, how AIM's feel is reproduced |
| [readiness.md](readiness.md) | Audit of the *live* wallet code — what messaging still needs, what to fetch, how hard it actually is |
| [access.md](access.md) | The door — who gets in, what happens when trust drops |
| [recovery.md](recovery.md) | Lost phone. The thing that kills wallets |
| [ai-member.md](ai-member.md) | AIDA as a real account, and the consent problem that comes with it |
| [roadmap.md](roadmap.md) | Phases, and what "done" looks like for each |

---

## Decisions already made

| Decision | Why |
|---|---|
| Installable web app (PWA) | One codebase shared with the member site rebuild. Installs to phone and desktop. Fastest route to something real. |
| We build the client, we adopt everything else | Server, transport, and ratchet are all off-the-shelf. The wallet shell is the only original code, because the wallet is the only original idea. |
| Trust-gated, not open | PIM is a place with a door policy, using the `PlaceRequirement` machinery that already exists. |
| Discord is the bottom rung | It's where people are found, not where they're trusted. Claiming a card there makes you crew — one step short of PIM's door, deliberately. You climb the rest. |
| **Ratchet: vodozemac** | Maintained by the Matrix team, audited, in production in Element Web. The boring choice, which is the right property here. See [crypto.md](crypto.md). |
| **Not XMPP-compatible, on purpose** | XMPP carries roster, presence, and delivery. Message bodies are opaque ciphertext from our own ratchet. No third-party client will ever work — a client that can't show a card can't be PIM. See [messaging.md](messaging.md). |
| **Trust drop mutes, it never ejects** | Fall below the bar and you go read-only. Only a deliberate human action removes someone. See [access.md](access.md). |
| **No message-history backup at launch** | Forward secrecy stays absolute. Revisit later — adding history is a feature, removing it is a betrayal. See [recovery.md](recovery.md). |

## AIDA is deferred — the holes stay plugged

The AI isn't online yet, so nothing in the first release talks to it. But
AIDA joining later must be *a new member appearing*, not a refactor.
[ai-member.md](ai-member.md) is now a list of seams to leave open plus
policy decided in advance. Nothing to build — a few things not to
accidentally rule out.
