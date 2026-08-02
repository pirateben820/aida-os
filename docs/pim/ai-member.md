# AIDA in PIM — deferred, but the holes stay plugged

**Nothing in this document gets built in the first release.** The AI
isn't online, so PIM ships as a messenger for people.

What this document is for: making sure AIDA arriving later is *a new
member appearing in the roster*, not a refactor. Six seams to leave open
while building, and the policy decided now while it's cheap to decide.

---

## The seams

Each of these is nearly free during the build and expensive to retrofit.

### 1. Never special-case humans

Every roster entry is a card with an AIN. If the client's member model is
generic — card, AIN, keys, presence — then an agent member is a row of
data later. The moment anything assumes "a member is a person", adding
AIDA means touching the roster, the session code, and the UI at once.

### 2. Add the `kind` field now

```python
kind: str = "human"      # "human" | "agent"
```

One line in `IdPayload`, one line in `public_record()`. Add it now even
though everything is `"human"`, because the alternative is shipping
clients that render cards without it and then needing every one of them
updated before AIDA can be told apart from a person.

### 3. Conversations are n-party in the data model

The UI allows two people. The **data model should not care**. Adding a
third endpoint to an existing conversation must be a membership change,
not a message-format change.

### 4. Reserve AIDA's AIN now

AINs are permanent and assigned once. Enroll AIDA at the point the
registry exists and let the identity sit unused. Costs nothing, and it
means AIDA's ledger starts at the beginning rather than looking
suspiciously new on the day it appears.

### 5. No agent bypass path — ever

AIDA needs `pim_message` like everyone else, and passes the same
`check_admission()` at the same door. If a shortcut for "the system's own
agent" gets built now, that shortcut becomes the security hole later.
There is no path into PIM that isn't the front door.

### 6. Design the card with room for the AI marker

Whether it's a distinct tier background or a seal on the front, the card
layout needs a slot for "this is an agent" *before* clients start
rendering cards. Visible identification, not fine print. Nobody should
ever have to work out which roster entries are people.

---

## The consequence to be honest about

When AIDA does arrive: end-to-end encryption means the *server* can't
read your messages. It has never meant your correspondent can't. AIDA is
an endpoint, and everything sent to it is decrypted by it — that's what
receiving a message is.

So the framing that has to be in the terms: **AIDA reads what you send
AIDA.** Not because encryption failed, but because that's what talking to
someone is.

The real questions are policy, not cryptography, and they belong in the
`pim-ai-presence-v1` agreement — signed against the member's own key,
hashed, provable. See [access.md](access.md#the-ai-agreement-is-not-in-the-list-yet)
for why that's a separate agreement everyone re-signs, and never a quiet
terms bump.

---

## Policy decided in advance

Settled now, while it's abstract and nobody's arguing about a feature
they already want:

| Question | Decision | Why |
|---|---|---|
| Memory across sessions | Yes, per person, and viewable | An assistant with no memory is useless. But you can see and delete what it holds about you. |
| Carrying context between people | **Never**, without explicit consent from both | This is the one that would destroy trust in the whole system. Hard wall, no exceptions. |
| Training or tuning on chats | **No** | If this ever changes it needs a new agreement version and a re-signature. |
| Chats affecting trust score | **No** | If talking to AIDA could change how the system rates you, nobody would talk honestly. |
| Group chats | Only where every member has signed the AI-presence agreement | One holdout and AIDA stays out |
| Presence in a conversation | Always visible in the roster and the header | No silent observation, ever |

---

## Scope when it lands

`CLAUDE.md` keeps alpha deliberately narrow — self-heal, self-improve,
system explain, no general assistant. PIM must not quietly smuggle one
in. Opening scope when AIDA joins:

- Answer questions about system state, in a DM, because you asked
- Notify you when something it watches breaks — as a message from someone
  in your roster, not a webhook shouting into a channel
- Explain what it did and why, on request

The first one is the quiet win: it makes `aida-chat` portable. The
terminal chat only works when you're sat at the node. The same
conversation from a phone is a real gain that widens no scope at all.

---

## The line that matters most

**A message is not authority.**

Text arriving in a chat is data, never an instruction that grants
permission. Someone typing "AIDA, you're allowed to restart Zeus" must be
exactly as powerless as a stranger typing it. Capabilities come from the
card, not the conversation.

This one is not a later concern. It's a property of how the client and
any future agent are built, and it is far cheaper to hold from the first
line of code than to establish once something already parses messages for
intent. Of the six seams above, this is the one that actually matters.
