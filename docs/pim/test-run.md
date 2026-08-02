# Test run — card to wallet, and what's actually behind it

Clean run on 2026-07-30: dev state wiped, node restarted, whole journey
walked from an empty device. Everything below is what happened, not what
was intended.

**Result: the flow completes.** A wallet is created, a card is claimed,
and it lands in the wallet with a key only that device holds. The
cryptography is real. The *membership* around it mostly is not.

---

## The run

| Step | Result |
|---|---|
| 1. Create wallet | Ed25519 root key generated in-browser. Fingerprint `68A9 8AA8 CE9B`. Private key never sent anywhere. |
| 2. "Bot" mints a code | `PWXB-67Z4-67NR` for handle `pirateben`, role `member` |
| 3. Claim | `AIDA-JRDM-9XSH-3TX5-5` — crew, trust 2, LOCAL, 1 device, `pim_message` granted. Card fingerprint matches the wallet key. |
| 4. PIM door check | **Refused.** Trust 2, needs 3. No agreements signed. |

Ledger for that AIN: `enrolled → trust_event → card_claimed →
channel_verified → device_added`, chain verified valid.

---

## Real — verified by running it

Not "written and looks right". Exercised, including the failure cases.

| Thing | Evidence |
|---|---|
| Ed25519 keys generated in the browser | WebCrypto, key non-extractable after setup, never transmitted |
| **Claim is signature-gated** | A stolen code signed with an attacker's key is refused. This is the one that matters — `issue()` alone would write any key handed to it. |
| Replay / expiry / malformed keys | All refused, tested |
| AIN assignment, checksum, permanence | Bound to uid, survives reissue, offline checksum rejects typos |
| Device keys signed by the root key | And **verified client-side** when adding someone to the roster — no server trust needed |
| Ledger hash chain | Append-only, edited block detected at index 0, dropped block detected |
| `.id` tamper detection | Editing `trust_score` or `capabilities` invalidates the signature |
| `public_record()` privacy | Session id, capabilities, email, device labels all excluded |
| Recovery code | Full round trip; one character changed → refused |
| Responsive + installable | 360→1440 with no overflow; manifest + icons served |

56 tests. `python -m pytest id/tests -q`

---

## Fake — in order of how much it matters

### 1. Discord does not exist. At all.

There is no bot, no DM, no OAuth, no account check. `/dev/claim` is a
button *in the wallet* that mints a code for whatever handle you type.

Demonstrated in the run:

```
minted a code for handle "definitely-not-me" — nothing checked anything
```

That handle then gets written onto the card as a `verified_channel`. So
**the card claims Discord verification that never happened.** Everything
downstream inherits it: `stage_of()` returns `verified`, which is PIM's
`min_stage`, on the strength of an assertion nobody tested.

This is the single biggest gap. The crypto around it is sound and it is
protecting a claim that is currently made up.

**Needs:** a real Discord bot with a `/card` command that DMs the code to
a resolved account id, and a claim record bound to that id rather than to
a string typed into a form.

### 2. The dev node is not the real node

`aidad/api.py` has `/identity/lookup`, `/admission`, `/onion/*`, and
`/ledger` — but **no `/identity/claim`**. The whole claim flow lives in
`id/wallet/server.py`, which is a stdlib dev server.

**Needs:** port `claim.redeem` into `aidad/api.py`, with the state paths
pointed at `/run` and `/var` instead of `.devstate`.

### 3. The trust ladder is unreachable for the people it's for

This one is worse than it looks. `aidad/trust_watcher.py` is real and
does apply trust events — but look at what it rewards:
`uptime_7d`, `log_streak_30`, `log_gap`. It measures **whether you run an
AIDA OS node**.

A member who came from Discord with a phone has no path from crew (2) to
pathfinder (3). So the PIM door is currently closed to exactly the
audience PIM is for, and no amount of good behaviour opens it.

**Needs a decision, not just code.** Either the door drops to trust 2,
or there are trust events that a wallet-only member can actually earn.
Flagging rather than choosing — it changes what the ladder *means*.

### 4. Agreements are not implemented

`pim-terms-v1` doesn't exist as a document. Nothing signs anything —
`SignedAgreement.user_signature` is a field that has never been
populated, on any card, ever. The door requires an agreement that cannot
currently be signed.

**Needs:** the terms text written, a `sign_agreement()` using the wallet
key, and a screen to show and accept it.

### 5. Role → capability is a hardcoded dict

`ROLE_GRANTS` in `server.py` maps `member → pim_message`. Nothing reads
Discord roles, because nothing reads Discord.

### 6. Card art is not wired up

`card_art_url`, `avatar_url`, `card_art_prompt` — all empty. The wallet
renders a CSS card, not generated art. `identity/assets/card.html` and
the `card/` art pipeline exist and are **not connected to any of this**.

Empty on every card issued: `node`, `title`, `stamps`, `onion_address`,
`agreements`, `email`. `enrolled_year` is the default `1`.

---

## Missing — known, not yet started

| Gap | Consequence |
|---|---|
| **No HTTPS** | WebCrypto needs a secure context. Works on localhost; a phone on the LAN will not work until this is solved. Blocks any real-device testing. |
| No rate limiting on claim | Codes are 60 bits and single-use, so not urgent, but the endpoint is unprotected |
| Onion anchor unwired | Every card is LOCAL. Nothing is REAL. |
| Second device / revocation | Model supports it; no flow exists |
| Social recovery | Recovery code only. No guardians. |
| Restore needs the node | WebCrypto can't derive a public key from a private one |
| Roster doesn't survive a wipe | Contacts are local data, by design |
| Chat | Deliberately not started |

---

## What I'd do next

1. **Decide the trust ladder question** (#3). It gates everything and
   it's a judgement call, not a task.
2. **Build the Discord bot** (#1). Until it exists, "verified" is a
   decoration and the strongest part of the system is guarding nothing.
3. **HTTPS**, so this can be tested on an actual phone rather than a
   desktop pretending to be one.
4. Then agreements, then port into `aidad`.

Card art (#6) looks like the fun one and is the least load-bearing —
worth doing after the door actually works.
