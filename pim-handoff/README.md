# PIM — handoff

**Read this file completely before writing any code.** It exists so you
don't rebuild what works or trust what doesn't.

Handed over 2026-07-31.

---

## What PIM is

One installable app that holds your identity **and** talks to other
people holding theirs. Wallet first, messenger second — the messaging
works *because* the wallet does.

Think AIM: buddy list, presence, away messages, direct messages. The
buddy list is a list of identity cards, and messages can be end-to-end
encrypted because both ends hold a card with a key in it.

Members only. You get a card from the Discord server, and the card is how
you climb out of Discord into everything else.

---

## Three components. Know which one you're touching.

| Component | Owner | State |
|---|---|---|
| **Discord bot** | You — it already exists in your project | Needs two new commands. Nothing written yet. See [DISCORD-SIDE.md](DISCORD-SIDE.md). |
| **Node / API** | You — folds into your website backend | Claim logic is **written and tested**; three endpoints still need building. See [CONTRACT.md](CONTRACT.md). |
| **Wallet** (browser app) | Built here | Working. Don't rewrite it. See [WALLET-SIDE.md](WALLET-SIDE.md). |

The wallet never talks to Discord. The bot never touches a key. They meet
at exactly one point: a claim code.

---

## What is real

Built, and verified by running it — including the attacks, not just the
happy path:

- Ed25519 keys generated **in the browser**; the private key never leaves
  the device and the server never sees it
- **Claim is signature-gated** — a stolen claim code signed with somebody
  else's key is refused
- Replayed codes, expired codes, malformed keys — all refused
- AIN citizen numbers: permanent per user, offline checksum
- Device keys signed by the owner's root key, and **verified in the
  browser** when you add someone to your roster
- Ledger: append-only hash chain; edited and dropped blocks both detected
- Card tamper detection: editing `trust_score` or `capabilities`
  invalidates the signature
- `public_record()` privacy: no session id, capabilities, email, or
  device labels ever leave the node
- Recovery code round trip; one character wrong → refused
- Wallet is responsive 360→1440px and installs as an app

**56 tests.** Run them before and after you change anything:

```bash
cd code && python -m pytest tests -q
```

## What is fake

Do not build on these believing they work.

1. **Discord verification does not exist.** The current code-minting
   endpoint (`POST /dev/claim`) is a button *inside the wallet* that
   mints a code for any handle you type. A card can currently claim
   `discord:anyone` with nothing checking it. **This is the main thing
   you are here to fix.**
2. **`aidad/api.py` has no claim endpoint.** The working claim flow lives
   in `code/wallet/server.py`, which is a stdlib dev server, not
   production.
3. **Role → capability is a hardcoded dict** (`ROLE_GRANTS` in
   `server.py`). Nothing reads real Discord roles.
4. **Agreements are not implemented.** `SignedAgreement.user_signature`
   is a field that has never been populated on any card.
5. **Card art is not wired.** `card_art_url`, `avatar_url`, `stamps`,
   `node`, `title`, `onion_address` are empty on every card. The wallet
   draws a CSS card; the real art pipeline in `code/identity/assets/` is
   not connected to it.

Full detail: [plans/test-run.md](plans/test-run.md).

---

## Decisions already made — do not relitigate

See [DECISIONS.md](DECISIONS.md) for the reasoning. Summary:

- Installable web app (PWA), sharing a codebase with the member site
- We build the client only — server, transport, and ratchet are adopted
- Ratchet will be **vodozemac**, behind our own wrapper
- XMPP as a **dumb pipe**; deliberately not compatible with third-party
  XMPP clients
- Discord is the **bottom rung** — where members are found, not trusted
- Trust dropping below the bar **mutes**, never ejects
- No message-history backup at launch
- **AIDA/AI is deferred entirely** — build nothing AI-facing, but leave
  the seams in [plans/ai-member.md](plans/ai-member.md) open

---

## The one rule that constrains everything

**A card's payload is covered by a signature.** Changing the shape of it,
the device signing bytes, the uid derivation, the AIN format, or the
recovery code format is free *today* and a migration the moment one real
person holds a card.

Nothing has shipped yet. If any of those need changing, now is the time.

---

## Where to start

1. Read [DISCORD-SIDE.md](DISCORD-SIDE.md) and [CONTRACT.md](CONTRACT.md).
2. Run the wallet locally so you can see the thing working:
   ```bash
   cd code/wallet && python server.py
   ```
   Open http://127.0.0.1:8421 → **Create a wallet** → **Dev: mint a code**
   → **Claim**.
3. Build the three endpoints in CONTRACT.md against your real backend.
4. Add the two bot commands in DISCORD-SIDE.md.
5. Delete `/dev/claim` — or leave it auto-disabled, as described there.

Open questions that need a human answer before a real run are listed at
the bottom of [DECISIONS.md](DECISIONS.md). Ask; don't guess.
