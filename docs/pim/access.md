# PIM access — the door

Only trusted members get in. The machinery for that already exists in
`identity/enroll.py`; PIM is just another place with a door policy.

---

## PIM as a place

```python
PIM = PlaceRequirement(
    place_id="pim",
    label="PIM",
    min_stage="verified",              # local account + one proven channel
    required_agreements=[
        "pim-terms-v1",                # what PIM is, what the server can see
    ],
    min_trust=3,                       # pathfinder — you have to climb to get here
)
```

`check_admission()` already returns the exact list of what someone is
missing, in plain language ("verify an external channel (email or
Discord)"). That list *is* the onboarding screen — no separate copy to
write and keep in sync.

### Why these numbers

| Setting | Value | Reasoning |
|---|---|---|
| `min_stage` | `verified` | `local` is username + password, which is nothing. One proven external channel means a real person stood behind the account — and claiming a card in Discord lands you here automatically. See [enrollment.md](enrollment.md). |
| `min_trust` | 3 — Pathfinder | The whole gate. Claiming a card in Discord leaves you at trust 2 (crew), one short — deliberately. Discord gets you a card, not a room. You climb the last step. |
| `real` not required | — | REAL needs 100 points of anchors (a node countersign, linked accounts, vouches, play history, a passkey, or a Tor onion — since 2026-10-28). Correct for full network identity, too much friction for "let me chat". Individual rooms can demand it. |

Nothing here is load-bearing on the numbers — they're config, and the
first month of real use should be expected to change them.

### The AI agreement is not in the list yet

AIDA isn't online, so requiring people to consent to something that
cannot happen would be noise. When AIDA does join, the door policy gains
`pim-ai-presence-v1` and **every existing member has to sign it** —
`check_admission()` will list it as missing until they do.

That re-signature is a feature, not friction. It's the difference between
members consenting to an AI in their conversations and members having one
appear in a changelog. Plan the re-consent flow as part of AIDA's arrival,
not as an afterthought — and never fold AI presence into a silent
`pim-terms-v2` bump.

---

## A new capability, for moderation only

Add `pim_message` to the capability vocabulary. Default deny, as
everything is (`IdentityFile.can()` — `cannot` beats `can`, absence means
no).

This is **not** the gate — trust is. It's the override: putting
`pim_message` in someone's `cannot` bars them from PIM alone, without
touching their rank, their trust, or anything else they have access to.
Targeted, reversible, and it leaves a ledger entry with a name on it.

The right shape for "this one person, out of this one room" — and nothing
more than that.

---

## Decided: dropping below the bar mutes, it never ejects

Trust is not a ratchet. `capability_violation` is −2, `signature_tamper`
is −3, so a member who climbed to 3 can be back at 0 in one bad
afternoon and fall out the bottom of the door policy. Three ways that
could have been handled:

| Option | Behaviour | Trade |
|---|---|---|
| **Hard kick** | Below the bar, session ends, roster gone | Consistent and honest, but brutal — a bug in trust scoring silently evicts people, and they'll blame the app |
| **Read-only** | Can read history, can't send | Gentler, gives a chance to recover, but "why can't I type" needs a clear explanation in the UI |
| **Grandfathered** | The door is checked at join only; once in, you stay unless explicitly removed | Kindest, closest to how a real community works, but then trust isn't really gating anything after day one |

**Read-only, plus an explicit removal action for moderation.** Automatic
scoring must never be able to throw someone out — it can quiet them while
a human looks. Explicit removal is the only thing that ejects, and it's a
deliberate act with a name attached to it in the ledger.

Two things that follow, and both are requirements, not polish:

- **The UI says which state you're in and why.** "You're read-only
  because your trust dropped to 1" — not a send button that silently
  does nothing. Silent degradation is worse than any of the three options.
- **Recovery is possible.** Trust rises again (`clean_session`,
  `uptime_7d`), so muted is a state you can leave without asking anyone.
  A mute that only a human can lift is a removal wearing a disguise.

---

## Everything lands in the ledger

Already-supported event kinds plus the new ones PIM needs:

| Event | When |
|---|---|
| `member_joined` / `admission_denied` | Existing — fires from `admit()` |
| `device_added` / `device_revoked` | New — wallet key events |
| `pim_login` | New — a wallet presented a card to the chat server |
| `pim_muted` / `pim_removed` | New — moderation actions |

Append-only hash chain, verifiable with `verify_chain()`. Moderation in
particular benefits: "who removed whom and when" is not editable by
whoever did the removing.

---

## Getting in the door in the first place

Discord. See [enrollment.md](enrollment.md) — that's where the card comes
from, and it's the bottom of the ladder, not a shortcut past it.
