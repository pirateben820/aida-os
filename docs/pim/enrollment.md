# Enrollment — Discord is where people come from

You're in the Discord. You ask for a card. You add it to your wallet.
That's the whole flow, and it's the first thing anyone ever does.

Discord is the bottom rung on purpose. It's open, it's noisy, and anyone
can be in it — which makes it a good place to *find* people and a bad
place to trust them. The card is how somebody climbs out of it.

---

## The one rule that shapes everything

**The bot never generates your keys.**

If the bot mints a keypair and DMs it to you, then the bot — and its
logs, and its host, and anyone who ever reads that DM — has held your
private key. The identity would be worthless from the moment it existed.

So you don't *receive* a card. You **claim** one:

- Discord proves you're a person who holds that account.
- The wallet proves you hold a key.
- Neither one alone makes a card. The node issues one when it sees both
  in the same exchange.

---

## The flow

```
DISCORD                                    PIM WALLET
(proves the human)                         (proves the key)

/card
  └─► bot DMs a claim code ─────────────►  install PIM
      single use, 10 min TTL               generate root keypair
                                           (never leaves the device)
                                                  │
                                           paste the code
                                                  │
                                           POST /identity/claim
                                           { claim_code,
                                             root_public_key,
                                             signature over the code }
                                                  ▼
                                    ┌──────────────────────────┐
                                    │ NODE                     │
                                    │ • verify the signature   │
                                    │ • redeem code → discord  │
                                    │ • assign AIN (permanent) │
                                    │ • record VerifiedChannel │
                                    │ • open the ledger chain  │
                                    │ • queue card art         │
                                    └──────────────────────────┘
                                                  │
  bot syncs your role ◄───────────────────  card appears in wallet
```

Signing the claim code with the brand-new root key is what ties the two
halves together. The node learns your public key from someone who
demonstrably holds the matching private key, in the same request that
redeems a code only your Discord DMs contained.

### Why the code travels Discord → wallet

The other direction (wallet generates something, you paste it into
Discord) works too, but it means pasting a key fragment into a chat box,
where it can be scrolled back, screenshotted, or pasted into the wrong
window. A short-lived claim code is harmless if seen and useless twice.

### Claim code rules

| Rule | Why |
|---|---|
| DM only, never a channel | A code posted in public is a code someone else can race you for |
| Single use | Second attempt fails even inside the TTL |
| 10 minutes | Long enough to install the app, short enough not to linger |
| Bound to one Discord id | Redeeming proves *that* account, not any account |
| Confirmation DM after redemption | "Your card was just claimed — wasn't you? Tell us now." Cheap, and the only way someone learns their Discord was used |

---

## What you get at the end

Straight out of the existing identity system, nothing new:

| Thing | Value |
|---|---|
| AIN | Permanent citizen number. Assigned once, survives everything. |
| Stage | `verified` — a Discord channel is proven, which is exactly PIM's `min_stage` |
| Trust | 0, plus `first_login` +2 → **crew** |
| Ledger | Chain opens with the enrollment block |
| Card art | Queued for generation; the card is real before the art lands |
| `VerifiedChannel` | `kind="discord"`, public handle only — never the raw account |

The Discord verification landing you at `verified` is a genuinely neat
fit: it's the stage PIM's door already asks for, reached by doing the
thing you were going to do anyway.

---

## A card is not a room

Claiming lands you at trust 2 — crew. PIM's door asks for 3. That one
step short is the whole design, not an oversight:

```
Discord          card claimed         PIM
(anyone)   ───►  crew, trust 2  ───►  pathfinder, trust 3+
                 verified stage       and up from there
```

Discord gets you an identity. It doesn't get you in anywhere. You show up
somewhere open, you get a card, and then you climb — and every rung up
opens something the one below didn't.

The ladder already exists in the identity system and needs no new
machinery: `first_login` +2, `clean_session` +1, `uptime_7d` +2, stamps,
streaks. Crew → pathfinder → captain → admiral, with the door for each
place set wherever it belongs. PIM sits at pathfinder. A room inside PIM
can ask for captain. REAL is up there too, for anything that needs a
REAL identity rather than a local one — since 2026-10-28 it is earned
from anchors (a node's countersign, linked accounts, vouches, play
history, a passkey, or a Tor onion; 100 points), not from the onion
alone. See `real-anchors-2026-10-28.md`.

That's the shape to keep going with: one funnel, many doors set at
different heights, and the same card opening more of them over time.

---

## Discord is a door, not the only door

Two things worth not hard-wiring:

- **Other channels should work.** The funnel takes any `VerifiedChannel`
  — email, GitHub, Matrix. Discord is first because that's where the
  members already are, not because it's special. Keep the claim endpoint
  channel-agnostic and Discord becomes one implementation of it.
- **Discord is not device management.** Adding a laptop later happens in
  the wallet, signed by your root key. Never through the bot.

---

## Discord can never recover an identity

The most important line in this document.

If someone loses their wallet and their recovery phrase, **re-running
`/card` in Discord must not rebind their AIN to a new key.** If it did,
then every identity in the system would be exactly as strong as its
owner's Discord account — and Discord accounts get compromised all the
time. It would quietly undo the entire point of holding your own key.

So the claim endpoint refuses to issue a second card for an AIN that
already has a live root key. The correct paths back in are the recovery
phrase or social recovery, both in [recovery.md](recovery.md).

Which means claim-time onboarding has real work to do, and it can't be
skippable:

1. Write down the recovery phrase. Confirm words back.
2. **Pick guardians now**, while there are people around you in a Discord
   server who obviously qualify.
3. Say plainly: *Discord got you your card. It cannot get it back.*

Setting up guardians is normally the step nobody does, because it happens
in a settings screen months later when you don't know who to ask. Doing
it at claim time — in the server, surrounded by the exact people you'd
choose — is the one moment it's easy.
