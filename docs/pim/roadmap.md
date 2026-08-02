# PIM roadmap

Ordered so that each phase is useful on its own, and so the risky parts
get proved early rather than discovered late.

No dates. Sizes are relative.

---

## Phase 0 — confirm the ratchet

**Small. Do this first, before any other code.**

One page, two browser tabs, one encrypted message between them using
vodozemac compiled to WASM.

The library is chosen, so this is a confirmation, not a comparison:
bundle size, does its session model fit our device model, is the API
tolerable. If it fights us badly we fall back to OpenMLS — and we find
that out in a day rather than a month.

Build the thin wrapper interface here, in this spike, and never let the
word "vodozemac" appear above it.

**Done when:** tab A sends, tab B decrypts, through an interface that
doesn't name the library.

---

## Phase 1 — the wallet, no chat at all

**Medium.**

An installable web app that holds an identity and nothing else.

- Generate a root keypair, or import one from a recovery phrase
- Show the recovery phrase once, with confirm-back
- Render the card — the existing `card.html` is the design, reused
- Claim a card from Discord — bot DMs a code, wallet signs it, node
  assigns the AIN ([enrollment.md](enrollment.md))
- Add and name a device; show the device list
- Installs to a phone home screen and a desktop
- *Seam:* add `kind: "human" | "agent"` to the payload and the public
  record, and leave a slot for it in the card layout

**Done when:** you can install it on your phone, see your card, wipe the
app, and restore from the phrase.

Already valuable without a single message sent — this is the card, in
your pocket, which didn't exist before.

---

## Phase 2 — login by card

**Small.**

The challenge-response from [architecture.md](architecture.md), wired
into the member site.

- Node issues a challenge, wallet signs it with a device key
- Node verifies device ← root ← AIN, issues a short-lived `.id` receipt
- Ledger records the login

**Done when:** you log into the member site by tapping your card, with no
password and no OAuth.

This is where the web platform work and PIM stop being two projects. It
also settles the no-OAuth login question that's been open on the member
site rebuild.

---

## Phase 3 — two people, one conversation

**Large. The real work.**

- Prosody on the Pi, with the custom auth module doing the door check
- JIDs derived from AINs
- Roster from `GET /identity/lookup/{ain}`, rendered as cards
- Encrypted DM between two members, through the Phase 0 wrapper
- Offline delivery
- *Seams:* conversations n-party in the data model even though the UI
  allows two; the message store's wrapping key kept a separate,
  replaceable layer; no code path where message content grants permission

**Done when:** two people on two devices hold a conversation the Pi
cannot read, and both can see the other's fingerprint on their card.

---

## Phase 4 — the AIM feel

**Medium.**

The layer that makes it pleasant instead of merely functional.

- Presence: online, away, idle, invisible
- Away messages — non-negotiable, it's half the personality of AIM
- Typing indicators
- Buddy requests as presence subscriptions
- Push notifications, content-free payloads
- The door sounds. Yes, really. It's what made AIM feel like a place.

**Done when:** it feels like something you leave running, not something
you open when you need it.

---

## Phase 5 — actually portable

**Large.**

- Second device on the same identity, root-signed, ledger-logged
- Device revocation
- Onion anchor from the wallet — REAL grade without a node holding your hand
- Social recovery with the 72-hour delay
- Group chat with per-room door policies

**Done when:** you can lose your phone, recover on a new one with three
guardians, and pick the conversation back up.

---

## Later — AIDA joins. Not scheduled.

The AI isn't online, so this is not in the plan yet. When it is:

- AIDA enrolled with its own AIN, card, and keypair
- `pim-ai-presence-v1` written, added to the door, and **re-signed by
  every existing member**
- The client side of the agent
- Alpha scope only: system state, alerts, explanations
- Per-person memory, viewable and deletable

**Done when:** you can ask from your phone why a service restarted, and
the answer comes from a member of your buddy list.

**What the earlier phases owe this one:** the six seams in
[ai-member.md](ai-member.md). They're small enough to be invisible while
building and painful enough to be a rewrite if skipped — especially the
`kind` field on the card and *a message is not authority*. Nothing else
about AIDA needs thinking about until it's actually running.

---

## What's deliberately not here

- Voice and video. Different problem, different stack, not AIM.
- File transfer. Wanted eventually; a distraction before Phase 4.
- Federation between PIM servers. The onion anchor makes it possible
  later. Not now.
- Third-party XMPP client support. See the Option A/B decision in
  [messaging.md](messaging.md) — probably never, on purpose.
- A general-purpose assistant in chat. Out of alpha scope per `CLAUDE.md`,
  and it should stay out until the rest is solid.

---

## The order is the argument

Phase 0 kills the biggest unknown in a day. Phases 1 and 2 ship real
value with no chat code at all, and hand the member site its login. Only
then does the hard part start — by which point the wallet, the card, the
identity plumbing, and the login flow are all proven. Chat is the last
risky thing added, not the first.
