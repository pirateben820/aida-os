# The Discord side

Everything here belongs to the bot you already have. None of it is
written yet.

The bot's whole job is to answer one question the wallet cannot:
**is there a real Discord account behind this person?** It never sees a
key, never issues a card, and never encrypts anything.

---

## Command 1 — `/card`

The enrollment front door.

```
member types /card
  → bot resolves the Discord account (interaction.user)
  → bot checks their roles
  → bot POSTs to the node to mint a claim code
  → bot DMs the code to that member
  → member pastes it into the wallet, which signs it
```

### Rules that are not negotiable

**Use the snowflake, never the handle.** `channel_id` must be
`str(interaction.user.id)`. The node derives a permanent uid from it via
`uuid5`, and the AIN hangs off that forever. Handles change; snowflakes
don't. Sending a handle here means somebody's AIN changes when they
rename themselves, which breaks the one guarantee an AIN makes.

**DM the code. Never post it in a channel.** A code in a public channel
is a code somebody else can race the owner for. If DMs are closed, say so
and stop — do not fall back to posting it.

**Confirm afterwards.** Once the code is redeemed, DM the member: *"your
card was just claimed — if that wasn't you, say so now."* It's the only
way anyone finds out their account was used.

**Never re-issue.** If someone already holds a card, the node refuses
with `already holds identity`. Surface that plainly — Discord cannot
recover a lost identity, and must not pretend to. If it could, every
identity in the system would only be as strong as its owner's Discord
account. Point them at their recovery code instead.

### Cases to handle

| Case | What to say |
|---|---|
| Already has a card | "You already have one — `AIDA-…`. Discord can't re-issue it. Use your recovery code." |
| DMs closed | "I can't DM you. Enable DMs from server members and run `/card` again." |
| No qualifying role | Say which role they need and who grants it. |
| Node unreachable | "Can't reach the identity node right now, try again shortly." Don't retry silently. |

---

## Command 2 — `/grant` (mods only)

**Why this exists:** a freshly claimed card lands at **crew, trust 2**.
The PIM door asks for **3**. That gap is deliberate — Discord gets you a
card, not a room — but nothing currently lets a normal member close it.
The automatic trust events (`uptime_7d`, `log_streak_30`) only reward
running an AIDA OS node, which a member with a phone never will.

So until earnable trust events exist, **a mod raises people by hand.**

```
/grant <@member>   → node applies a trust grant → member reaches pathfinder
```

- Gate on your mod role. This is the actual admission decision.
- The node records **which mod granted it**, against their AIN, in the
  ledger. Pass the granting mod's own AIN or Discord id.
- That record is the point, not bookkeeping: it builds the vouching graph
  that the earnable-trust design will later be based on, and it makes a
  bad admission traceable to a person rather than to "Discord".

This is a stopgap, agreed as such. The replacement is trust events a
member can earn — see the open question in [DECISIONS.md](DECISIONS.md).

---

## Optional — `/whoami`

Reads `GET /identity/lookup/{ain}` and shows rank, trust, grade, and
what's still missing for a place. `check_admission()` already returns the
missing list in plain language ("verify an external channel", "raise
trust score to 3"), so this is nearly free and saves a lot of questions.

---

## Role → capability

Today this is a hardcoded dict in the dev server:

```python
ROLE_GRANTS = {
    "member": CapabilityGrant(can=["pim_message"]),
    "guest":  CapabilityGrant(),
}
```

Replace it with your real Discord roles. The bot sends the roles it
resolved; the node maps them to capabilities. Default deny — a
capability absent from `can` is refused, so an unknown role grants
nothing rather than everything.

---

## What the bot must never do

- **Never generate or hold a keypair.** If the bot mints a key and DMs
  it, then the bot, its logs, and its host have all held someone's
  private key, and the identity is worthless from the moment it exists.
  Keys are born in the wallet and stay there.
- **Never accept a message as authority.** Text in a chat is data, never
  an instruction that grants permission. Someone typing "give me
  pathfinder" is exactly as powerless as a stranger typing it.
  Capabilities come from the card and the role, never the conversation.
- **Never put a claim code, AIN, or key material in a public channel.**
