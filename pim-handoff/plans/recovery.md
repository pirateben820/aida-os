# PIM recovery — the thing that kills wallets

If the wallet is the only place the root key lives, a lost phone is a
lost identity: AIN, trust score, rank, stamps, memberships, all of it.
Every wallet ever built has run into this, and most handled it badly.

This needs to be designed now, not after the first person loses a device.

---

## What is actually at risk

Not all of it is equally gone. Worth separating, because the fixes differ:

| Thing | Where it lives | Recoverable? |
|---|---|---|
| AIN | `/var/lib/aida/ain_registry.json` on the node | Yes — never left the node |
| Trust score, rank, stamps | Node-side, re-embedded at login | Yes — the node owns these |
| Ledger history | Per-AIN hash chain on the node | Yes — append-only, independent of you |
| Signed agreements | In the `.id` payload, node-side copy | Yes |
| **Root identity key** | The wallet, and nowhere else | **Only via recovery phrase** |
| **Message history** | Encrypted on the device | Depends — see below |

So the disaster is narrower than it first looks. Everything the community
knows about you survives, because the community holds it. What's at risk
is the key that proves you're the one who owns it.

---

## Layer one — the recovery phrase

At wallet creation, the root key's seed is shown once as a word list
(BIP39 wordlist, standard, translated, well-tested by a decade of use
elsewhere). The user writes it down. It never touches the network.

Onboarding rules, learned from everyone who got this wrong:

- Show it **during** setup, not in a settings screen nobody opens.
- Make them confirm a few words back before continuing. Friction here is
  the entire point.
- Say plainly what it does and what it can't: *this restores who you are.
  It does not restore your messages.*
- Never offer to email, screenshot, or cloud-back-up the phrase. If the
  app can move it, so can malware.

This covers the ordinary case: lost or wiped device, phrase in a drawer,
restore in two minutes.

---

## Layer two — social recovery

The phrase covers people who kept the phrase. Social recovery covers
everyone else, and we're unusually well set up for it: there's already a
trust graph, permanent citizen numbers, and a tamper-evident ledger.

Shape:

1. At setup, the wallet splits a recovery secret into shares (Shamir,
   3-of-5) and hands one each to five members the user picks — Captain
   (6+) or above.
2. Guardians hold their share in their own wallet. It's inert on its own
   and reveals nothing about the holder or the user.
3. To recover, the user asks three guardians. Each approves in their own
   PIM. Three shares reconstruct the secret, which unlocks a new root key
   bound to the same AIN.
4. The rotation is a ledger event naming the guardians who approved.

Safeguards, because this is also the obvious attack path — talk three
people into approving and you've stolen an identity:

- **Delay.** Recovery completes after 72 hours, not instantly.
- **Loud notice.** Every device on the account, plus all five guardians,
  are told the moment recovery starts.
- **Veto.** Any single guardian, or the original device if it's still
  alive, can cancel during the delay.
- **Public record.** The rotation is permanently on the ledger. A stolen
  identity leaves a trail naming everyone who helped.

The delay is what makes this safe. Instant social recovery is a
phishing tool.

---

## Decided: message history does not survive — revisit later

Lose your device, lose your messages. The options, kept for when this is
revisited:

| Option | Result |
|---|---|
| **No backup** | Forward secrecy is absolute. Lose the device, lose the messages. Honest, simple, and users will hate it the first time it happens. |
| **Encrypted history backup** | Server holds an encrypted archive; the key is derived from the recovery phrase. Restore and your history comes back. Weakens forward secrecy — the archive is a standing target, and its key is only as strong as the phrase. |
| **Per-conversation choice** | Default off, opt in per chat. Most flexible, most UI, and both parties have to agree since either end can archive. |

**No backup at launch.** Smallest thing to build, strongest security
position, and it sets the expectation early — PIM messages are ephemeral
by nature, like a conversation. Adding backup later is a feature; taking
it away later is a betrayal, so this is the right order.

Say it clearly in onboarding, in the terms, and once more when someone
adds their first device. Nobody should learn this by losing a phone.

**The one seam to leave open:** don't let anything assume history is
permanent. Messages are already stored encrypted at rest under a
device-wrapped key — keep that wrapping key a separate, replaceable layer
so an opt-in archive can be added later without touching the ratchet or
the message store format.

---

## Multiple devices is not recovery

Worth stating because it gets conflated. Adding a laptop alongside a
phone is convenience, and it does mean losing one device isn't a
catastrophe. But two devices in one bag is one loss event. The phrase is
the backup. Devices are not.
