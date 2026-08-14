# Portable self-hosted identity

Ben's question: *self-hosted identity that isn't Discord or Gmail, easy
to run, works across more than one computer, no blockchain.*

This is the architecture that answers it, what was wrong with the code
before, what shipped in this pass, and what is left.

---

## The problem with what existed

Three bugs, and they all had the same shape: something that looked like
the member's was actually the instance's.

**1. Cards were signed by the instance, not the member.**
`issuer.py` signed with `/etc/aida/identity/private.key` and `verify.py`
checked against the system public key. `payload.public_key` was
decoration — nothing ever verified against it. A card was a
server-custodied session cookie: worthless on another instance, gone if
the Pi died. That is precisely the Mastodon failure the design set out
to avoid.

**2. The ledger was unsigned AND multi-writer.**
Blocks carried no signature, so `verify_chain()` only re-linked SHA-256
hashes. Anyone with disk write access could rebuild from block 0 and it
verified clean. Meanwhile `trust.apply_event()`, `enroll.admit()` and
`aidad/api.py` all appended *into the member's* chain — single-writer
was an intention, not a property.

**3. AINs were random and registry-bound.**
`ain.generate()` used `secrets.choice`; the uid→AIN map lived in
`/var/lib/aida/ain_registry.json`. Delete that file and every
"permanent" number was gone. Two instances could mint the same one,
because neither knew what the other had issued.

Plus two smaller ones. `GET /identity/ledger/{ain}` published the
member's chain, and lookups were appended to that chain — so asking who
somebody was also published the list of everyone who had ever asked.
And `aidad/api.py` resolved AINs by scanning live RAM sessions, so a
public lookup 404'd whenever the member happened to be logged out. An
identity that exists only while its owner is at the keyboard is not an
identity.

---

## The design

### Card — self-signed by the member

`identity/card.py`. Ed25519, signed by the member's key, verified
against the public key inside its own payload. Carries the AIN, the
public key, a display name, device subkeys, a ledger tip, a monotonic
`seq`, and a ~90-day `expires_at`.

**No rank, no trust score, no capabilities, no roles.** A self-signed
document is exactly the wrong place for a claim the signer benefits
from. `card.FORBIDDEN_FIELDS` is checked at import time, so adding one
of those fields raises before a single card is issued rather than
waiting for someone to notice in review.

### Two ledgers

`<ledger>/member/<AIN>.chain` is written only by the member's key —
genesis, `device_added`, `device_revoked`, `key_rotated`,
`agreement_signed`, `revoked`. Signed per block, portable, published.

`<ledger>/instance/<id>/<AIN>.log` is what this machine observed —
login, lookup, trust events, rank changes. Unsigned, many writers,
local, never served.

Splitting them fixes the forgery and the privacy leak at once, because
both came from two kinds of fact sharing one file. `ledger.append()`
still exists and routes by event name, so every existing caller keeps
working and none of them can forge a member event.

`hash` covers `sig`, so a block cannot be re-signed without rewriting
every block after it.

### Attestation — the only way rank travels

`identity/attest.py`. Signed by an instance, about a member, ~30-day
expiry. Field names borrowed from W3C Verifiable Credentials
(`issuer`/`subject`/`issued_at`/`expires_at`) because they are good
names and cost nothing. The JSON-LD context, DID resolution and proof
suites are not borrowed — that machinery is disproportionate for a Pi
and buys interoperability with an ecosystem this network does not
touch.

Bound to the subject's **key**, not their AIN, so a stolen document
cannot be re-pointed at somebody else.

### Discovery, three tiers

1. **The member hands it over** — paste, QR, file, USB stick. Works
   fully offline. This must never stop working, so nothing else is
   allowed to become a dependency.
2. **`GET /.well-known/aida/<AIN>.json`** from the local store.
3. Optional onion mirror.

Any instance that has seen a member caches the card, so cards mirror
themselves around the network as a side effect of people using them.
Organic mirroring, zero protocol. Safe because the signature decides,
not the hostname — which is why any mirror can serve it.

### Revocation, honestly

You cannot push revocation to offline independent instances. PGP failed
at this for thirty years and the maths has not changed. So:

- **Everything expires.** A card the member stops renewing dies on its
  own. This is the only revocation signal that reliably reaches a
  verifier that has been offline for a month.
- **Revocation is a signed ledger event.**
- **Revocation is monotone and sticky per verifier.** Once a verifier
  has seen a key revoked, no higher-`seq` card un-revokes it. This is
  what closes the revocation race: whoever stole the key can always
  sign something newer, but they can never take back what you already
  saw.
- Plus a local deny list, and `record_revocation()` only accepts a
  self-signed member event or a named admin — otherwise "please revoke
  X" from anywhere would be a denial-of-service primitive.

### Device keys

The OpenPGP master-signs-subkeys *pattern*, not OpenPGP itself. Each
device holds its own key; the master signs the card that lists them.
Losing a phone revokes one subkey instead of burning the identity.

---

## The security boundary

Rank and permissions are **always** computed locally.

This is enforced in the schema, not by code review. `identity/store.py`
keeps three separate things:

| table | what it is | read by the permission check |
|---|---|---|
| `local_members` | people this instance admitted | **yes — only this** |
| `known_identities` | cards we have seen. Who exists. | never |
| `foreign_attestations` | what other instances claim | never |

`permission_view()` runs under a SQLite authorizer that returns
`SQLITE_DENY` for any read of an evidence table. A future edit that
joins `known_identities` into the permission query does not produce a
subtle privilege bug — it raises `sqlite3.DatabaseError: access denied`
the first time it runs, in the test suite, before review.

The wall is **one-way**: evidence may subtract authority and never add
it. `record_revocation()` suspends a matching local member, because a
signal that a key is burnt should reach the permission check
immediately. Nothing moves the other way. The only entrance to
`local_members` is `admit_local_member()`, which takes explicit named
arguments, so `admit_local_member(**foreign_claim)` is a `TypeError`
rather than a privilege escalation.

Column names carry the same defence. Foreign claims are `home_rank` /
`home_trust`; local authority is `rank` / `trust_score`. The two sets
are disjoint, so an `INSERT ... SELECT` between the tables fails on
unknown columns instead of silently promoting somebody. Anything
leaving over HTTP is renamed on the way out for the same reason.

### Weight is zero, not low

**An attestation from a non-allowlisted issuer has weight exactly
`0.0`.** Not "low", not "provisional", not "0.1 pending review".

That single rule kills self-promotion. Anyone can run an instance,
declare themselves Admiral, and sign a perfectly valid attestation
saying so. With a zero floor, what they have produced is a real
document that is inert everywhere but their own box — the effort buys
nothing, so nobody bothers. Any nonzero default, however small, turns
"spin up instances" into a strategy.

Weight 1 is not a grant either. It makes the claim a *suggestion* for a
human admin: `suggest_local_rank()` returns dicts keyed
`suggested_home_rank`, with no shape that could be splatted into a row.

---

## Ben's two ideas

These are the product answer the crypto was missing.

### Server background art is the visible form of an attestation

> *"the background art from the cards — if you joined you can have it,
> if you display it. So if you are part of X server you have your card
> with their background."*

An "attestation" is an abstract signed statement nobody outside a
design document cares about. Give it a face and it explains itself: if
you joined, you get to wear that server's background. Nobody has to
learn what a signature is.

`AttestationArt` pins `background_sha256` inside the signed payload, so
the art a member displays is the art the issuer granted — swapping the
file for a fancier one breaks the signature. `asset_url` is only a hint
about where to fetch the bytes; the hash decides whether they are the
right bytes.

Somebody can absolutely mint a background labelled "Pantheon" — signed
by their own key, so it renders as *their* server's art, attributed to
a key nobody recognises. Forging the label is possible and pointless.
Forging the key is not possible.

Crucially, **art does not require the allowlist.** Letting an unknown
instance grant a background costs nothing; letting it grant rank would
cost everything. A background is decoration, a rank is authority, and
keeping those on separate tracks is what makes the next idea safe.

### Curated presentations — you choose which version of yourself to hand over

> *"you give someone a card with x background, you can kinda show what
> you want to show — maybe you're a billionaire but want to look
> normal, or you're in a pinch and want some help. you can pick the
> card art but still have control of what they can do."*

This is selective disclosure, framed as picking a card. Nobody wants a
checklist of claim predicates; everybody understands handing over one
card instead of another.

`identity/presentation.py` bundles the card, whichever attestations the
member chose, which background to wear, which optional fields to
reveal, an audience, and a short expiry — all signed by the member.
"Look normal" is a presentation with `disclose=[]` and no attestations,
and it still verifies.

Two things the member does not get to choose:

1. **The anchor always shows.** AIN, public key and `seq` are in
   `ALWAYS_DISCLOSED`. A presentation that hid the key would be
   unverifiable. You can withhold your name, never your identity.
2. **"What they can do" is not in the bundle at all.** The second half
   of Ben's sentence is handled by the security boundary, not by the
   presentation format: rank is computed from `local_members`, so a
   presentation can look as impressive as the member likes without
   moving a single permission. Choosing the fanciest art and choosing
   your privileges are simply different systems — which is exactly what
   makes it safe to let people pick freely.

---

## Why not blockchain

Consensus buys ordering when multiple untrusting parties write the same
record. **Every record here has exactly one legitimate author.** Two
cards? Verify the signature, take the higher `seq` — milliseconds,
offline, no peers. `ledger.py`'s `index` was already the counter; what
it needed was a signature per block.

Five places single-writer genuinely breaks, all with non-blockchain
fixes:

| break | fix | status |
|---|---|---|
| the multi-writer code itself (bug #2) | split the chain, sign every member block | done |
| two copies of the master key fork the chain | detected as equivocation | detected |
| revocation races | sticky, monotone revocation per verifier | done |
| equivocation | verifiers store the last-seen tip per key (Certificate Transparency's trick, one extra column) | done |
| global name uniqueness | derive the AIN from the public key | done |

Equivocation is *detected*, not prevented, which is the honest trade.
The member is the only party harmed and the evidence is self-proving:
two signatures by one key over conflicting claims.

---

## Rejected, with reasons

**Torrents / BEP 44 DHT.** Values cap at **1000 bytes** — a card does
not fit — and items expire in ~2 hours, requiring constant re-announce.
It is the one storage layer that *requires staying online*, exactly
backwards from "survives a machine going offline". "A chain of signed
files over torrents" is a trap: torrents are an immutable primitive, so
each update is a new infohash and you still need a mutable pointer —
back to the DHT problem one layer up. And one person's ledger will
never have organic seeders.

**Nostr as the root.** NIP-01 mandates secp256k1, so Ed25519 keys
cannot be reused. That means a second keypair per member, which doubles
the only part of this that normal humans actually fail at.

**`did:web` as mandatory.** Requires a domain. Bluesky found that
losing the domain means losing the identity.

**ActivityPub / Matrix.** Identity dies with the server. This is the
thing being fixed.

**The full W3C VC stack.** Disproportionate for a Pi. The good field
names were taken; the machinery was not.

---

## Phases

1. **Self-signed card + offline verify** — sign with the member's key,
   verify against `payload.public_key`, add `seq` and expiry, ship
   `aida-id verify card.json`. *Shipped.*
2. **Make history real** — split the chain, sign every member block,
   derive AINs from the public key, grandfather existing AINs via a
   signed genesis block. *Shipped.*
3. **Import a foreign card, read-only, zero rank transfer** —
   `.well-known` route, `known_identities` keyed on public key, revoked
   deny list. *Shipped.* Safe by construction: the dangerous operation
   is not implemented rather than guarded.
4. **Attestations + issuer allowlist** — suggestions to a human admin,
   never auto-grants. *Shipped as library + CLI; the admin review UI is
   not built.*
5. **Device subkeys + revocation + key-backup UX.** Subkeys and
   revocation are in the format and the store. **The backup UX is
   not built, and it is the one that decides whether this works.**
6. **Optional anchors** — onion mirror; Nostr only if passive discovery
   becomes a real complaint.

---

## Open question for Ben

**"Works across more than one computer" — which one?**

**(a)** your laptop and your phone, same person; or
**(b)** your card working on someone else's instance?

Both are covered, but they pull different work forward. (a) makes
device subkeys and key-backup UX the next thing to build — the format
is there, the experience is not. (b) is already handled: import,
`.well-known` and the read-only boundary all shipped in this pass.

Other dials:

- **How many AINs are already issued to real people?** Under ~50, the
  cleanest move is to regenerate them all as key-derived and skip the
  legacy path entirely. Above that, grandfathering via signed genesis
  is already implemented and works.
- **Attestation expiry: 30 or 90 days?** Currently 30. Shorter means
  revocation-by-lapse actually bites; longer means fewer renewals for
  members who are offline a lot.
- **Opt-in encrypted custodial key backup?** Recommended yes,
  defaulting to self-custody. Pure self-custody has a thirty-year
  record of failing normal humans. `keys.save_private()` already takes
  a passphrase, so the encrypted-export half exists.
- **The dev HMAC fallback** now hard-fails on any portable path
  (`issuer._sign(strict=True)`, and `keys.py` has no fallback at all).
  Session tokens still degrade gracefully, which is safe because they
  never leave the machine.

---

## Breaking changes in this pass

- **`GET /identity/lookup/{ain}` now emits `home_rank` / `home_trust`,
  not `rank` / `trust_score`.** Deliberate, and the point: the two
  spellings are what stop `local.update(remote)` from granting
  authority. `examples/discord_gate.py` is updated. The Pantheon site's
  card-gate v1 (shipped 2026-08-13) uses only the offline AIN checksum
  and an AIN-on-file match, so it is unaffected — but anything else
  reading `rank` from that endpoint needs the rename.
- **`GET /identity/ledger/{ain}` returns the member chain only.**
  Callers that were reading logins or lookups from it will now see
  nothing, which is the privacy fix rather than a regression. Operators
  get the observation log via `aida-id ledger <ain> --local`.
- **`ledger.append()` raises on member events.** Every in-tree caller
  writes observations and is unaffected; anything out of tree trying to
  append `agreement_signed` must use `append_member()` with the
  member's key.
- **Pre-split ledger files** at `/var/lib/aida/ledger/<AIN>.chain` are
  read back as instance observations. They were unsigned and
  multi-writer, so promoting them into the member chain would assert
  the member authored things they never signed.

## Two permanent non-technical costs

**Maintaining the issuer allowlist is an ongoing human judgement call.**
It does not converge, it cannot be derived, and it needs curating the
way a moderation queue is curated. Budget it like moderation.

**Key-backup UX is the difference between this working and this being
PGP.** Everything else here is tractable engineering. This one is not
an engineering problem, and it is the one that decides the outcome.
