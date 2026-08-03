# PIM messaging — server, transport, and the AIM feel

## Why XMPP

The features you described as "like AIM" are not features we'd have to
build on XMPP — they're the protocol's core, and have been since 1999:

| AIM thing | XMPP thing | Build cost |
|---|---|---|
| Buddy list | Roster | Free |
| Online / away / idle | Presence | Free |
| Away message | Presence status text | Free |
| Direct message | Message stanza | Free |
| Messages while you were offline | Offline queue / MAM (XEP-0313) | Free |
| Typing indicator | Chat states (XEP-0085) | Free |
| Buddy request | Presence subscription | Free |

Server: **Prosody**. Lua, single small process, comfortable next to Gitea
on the Pi. Custom authentication is a module, not a fork — which is what
we need, since the door is our card check.

Alternatives were considered and rejected in
[README.md](README.md#the-shortlist); Matrix is the credible runner-up
and is much heavier for a buddy-list messenger.

---

## Decided: XMPP is a dumb pipe

> **PIM speaks XMPP but is not an XMPP client.** No third-party client
> will ever connect. This is deliberate and permanent — build accordingly.

Two ways this could have gone, kept here so the reasoning survives.

### Option A — proper OMEMO (XEP-0384)

Encrypt the way the XMPP world already does.

- Any standard client (Gajim, Conversations) could in principle join.
- Well-specified, reviewed, understood.
- But it assumes libsignal semantics, and the healthy browser libraries
  aren't libsignal (see [crypto.md](crypto.md)). We'd be bending our
  chosen ratchet to fit a spec written for a different one.

### Option B — XMPP as an opaque transport

Use XMPP for roster, presence, delivery, and offline queueing. Message
bodies are ciphertext blobs from our own ratchet, wrapped in a custom
element. The server routes them and understands nothing.

- Free choice of ratchet — we take the healthy library, not the one the
  spec assumes.
- Simpler: no OMEMO device-list bookkeeping, because our card *is* the
  device list.
- Cost: no third-party client will ever work. PIM is the only way in.

**Chose Option B.** The premise is that the client *is* the wallet — a
third-party client can't show a card, gate on trust, or present an
identity, so interoperability would buy something we couldn't use.

What that frees us from, concretely: no OMEMO device-list bookkeeping
(the card is the device list), no bending vodozemac to fit a spec written
for libsignal, and no compatibility surface to maintain forever.

What it costs: if PIM the client dies, the messages are unreachable by
any other software. That's the accepted price, and it raises the stakes
on the client being ours and maintained.

---

## The door, at the protocol level

Prosody must not accept passwords. Authentication is the card
challenge-response from [architecture.md](architecture.md):

```
client connects
  └─ SASL EXTERNAL (or a small custom mechanism)
       └─ prosody module → POST /identity/admission { ain, place_id: "pim" }
            └─ aidad runs check_admission() against the PIM PlaceRequirement
                 ├─ ok      → session opens, ledger records the login
                 └─ missing → connection refused, client shows the to-do list
```

The JID is derived from the AIN — `aida-7k3m-xr9p-2qw4-j@pim.<domain>` —
so the chat address and the citizen number are the same thing. No
separate username namespace to keep in sync, and no way to squat someone
else's handle.

A Prosody auth module is roughly 100 lines of Lua. This is the main
piece of server-side glue in the whole project.

---

## Roster = cards

The buddy list is the visible payoff of the wallet idea. Each roster
entry renders as the person's card, not a grey text row:

- Their art, avatar, and rank tier from the card
- LOCAL / REAL grade seal
- Trust bar
- Key fingerprint, so verification is a glance rather than a menu dive
- Presence and away message over the top

Card data comes from `GET /identity/lookup/{ain}` — already public, already
exactly this subset, already excludes everything private. The endpoint was
built for Discord bots and happens to be precisely what a roster needs.

**Verification becomes social.** The fingerprint is on the card, the card
is in the roster, and device changes are ledger events. "Verify safety
number" — the step everyone skips in every other messenger — is just
looking at someone's card.

---

## Group chat

Deliberately phase two. Two-person DMs are most of AIM and all of the
initial value; group crypto is where messengers go to die.

When it comes:

- MUC (XEP-0045) for the room, membership gated by the same door check
- Group ratchet from the same library (Megolm if vodozemac, native groups
  if OpenMLS)
- Room membership is a `PlaceRequirement` — a room can demand higher trust
  than PIM itself. An Admiral-only room is a config line, not a feature.

---

## Notifications

An installed web app can use the Push API and show notifications. Caveat
worth planning around: push goes through the browser vendor's push
service, so the *payload* must be encrypted — send a content-free wake-up
("you have a message"), then have the client fetch and decrypt locally.
Never put message text in a push payload.

iOS supports web push only for apps actually added to the home screen.
That's a real onboarding step, not a detail — the install prompt has to be
part of the first-run flow, not buried.
