# Atlas — your data, kept alive on other people's machines

**Status: idea, not a design.** Nothing is built. This exists so a new
session can pick the idea up without Ben having to explain it again.

Handed over 2026-08-01.

---

## The idea, in Ben's words

> If you trust people you add a pool of data that you want to be saved at
> other homelabs. There's a board of trusted and not trusted people who
> can host your pool, and you host other people's pools. Infinite data
> recovery.

So: a friend-to-friend backup network. You nominate data. People you
trust hold an encrypted copy. You hold theirs. Nobody can read what they
hold. If your house burns down, your data is on four other homelabs.

## It is not a torrent client, and that is the whole point

The mechanics are swarm mechanics — many sources, pieces in parallel,
fast. The *purpose* is the opposite of what those mechanics are known
for. Nobody here is downloading films. Two people are keeping a
photograph safe, and a father and son are sending a video to grandma
faster than anything else would manage.

That distinction is not marketing. It decides the design:

- **The swarm is private.** Peers come from your card's roster, not a
  public DHT. There is no discovery, no strangers, nothing to crawl. A
  peer you did not choose cannot join.
- **The client looks like a safekeeping app**, not a downloader. Backups
  loading. Files sending. Who is holding your things. No ratios, no
  trackers, no leech tables — that vocabulary belongs to a different
  activity and would make this feel like one.
- **Everything is encrypted before it enters the swarm.** A host holds
  ciphertext it cannot read, which means it never has to care what it is
  holding.

## Two jobs sharing one transport

Worth naming separately, because blurring them is how the UI gets
confusing:

| | **Keep it safe** | **Send it now** |
|---|---|---|
| Example | your photos, on four friends' machines | a video from you and your son, to grandma |
| Lives | indefinitely, until you remove it | until she has it |
| Encrypted to | you (see question 2) | her |
| Success is | it is still there in three years | it arrived in seconds |

Same peers, same identity, same transport. Different promises, and a user
should never have to think about which machinery is involved.

## Why it belongs next to the card

The identity work already built the hard part, and it built it for
different reasons:

- **Every member holds an Ed25519 keypair** whose private half never
  leaves their device. That is the key a pool would be encrypted to.
- **Devices are signed by the root key** and verified *in the browser*
  against a card, with no server trusted in the middle. That is already
  how you answer "is this really their machine?"
- **There is a trust ladder** (`config/tiers.yaml`) and a rank that comes
  from a real Discord account. That is the "board of trusted and not
  trusted people", and it already exists.
- **There is an append-only, checkable ledger per AIN.** That is where
  "who agreed to hold what, and when" belongs.

None of that was built for backup, which is the point: if the identity
layer is right, this becomes an application of it rather than a new
system with its own key management. **Key management is where projects
like this die.** This one starts with it solved.

---

## The questions that decide everything

Answer these before writing code. Each one changes the shape.

**1. What is a pool?** A directory? A set of `holdings` rows from Alex? A
snapshot? Alex already tracks every file it knows by sha256
(`005_inventory.sql`) — a pool might be a *selection* over that register
rather than a new thing to track.

**2. How is it encrypted, and who can decrypt it?** Encrypt to your own
key and you can restore alone — but lose the key and it is gone forever,
and no friend can help. Encrypt so that *k of n* trusted people can
cooperate to recover, and you survive losing your key but can be
outvoted by a quorum of friends. That is a values decision, not a
technical one, and it is the single most important question here.

**3. How do you know a host still has your data?** "They said they would"
is not storage. A host must be able to prove it still holds the bytes
without sending them back — periodic challenge over random ranges, hashed
with a nonce. Without this, pools rot silently and you find out at
exactly the wrong moment.

**4. What stops someone taking and not giving?** Reciprocity needs
accounting: how much you store for others versus how much they store for
you. That number is social as much as technical.

Ben's framing — *"you just lose half of what you want to keep"* — is the
honest economics, and it is worth being precise about, because the naive
version is much worse than it needs to be. Whole copies on three friends
costs **3×** your data in contributed space. Reed-Solomon **k of n**
shards get the same survival for roughly **1.5–2×**: split into 6 pieces,
any 4 rebuild the file, and you can lose two friends permanently without
noticing. Same safety, half the rent.

That is the difference between "I can protect my photos" and "I can
protect a third of my photos", and it is one library, not a research
project. **Decide this early** — it changes the on-disk format, so it is
cheap now and a migration later.

**5. What happens when trust drops?** PIM already decided the shape for
membership: *trust drop mutes, it never ejects*. The equivalent here is
probably "you stop being sent new data, and your existing shards are
re-replicated elsewhere before anything is removed from you."

**6. Is a homelab actually up?** A Pi behind a domestic connection is not
a storage provider. Availability targets have to be honest — enough
replicas that several being offline is normal, not an incident.

---

**7. Who picks the peers — you, or the system?** Ben's answer is *you*:
"I'll pick this person." That is a real decision and it is the right one
for this. Automatic placement is more efficient and completely
impersonal; choosing by name is what makes it mutual aid rather than a
storage product, and it means a person can be asked before they are
relied on. The cost is that a member with two friends is less safe than
one with eight, and the UI has to say so without nagging.

## The client is not a detail

Most of this project's risk is not in the crypto. It is that a backup
tool nobody opens is a backup nobody has. The screens that matter:

- **Who holds my things** — faces or names, not peer ids. "Ben, Sarah and
  two others are holding your photos. All four checked in today."
- **What am I holding** — how much space you have given, for whom. This
  is the reciprocity number made visible, and it is what makes the trade
  feel fair rather than extractive.
- **Am I actually safe** — one honest line. Not a percentage. "Everything
  you asked me to keep is on at least three machines" or "Two of your
  files are only in one place." Same discipline as Alex's `needs_room()`:
  say nothing when fine, say one clear sentence when not.
- **Send this to someone** — pick a person, pick a file, done. This is
  the screen that gets used weekly and earns the trust for everything
  else.

Nothing here should require understanding shards, swarms or keys. A
person who wants their photos safe should never meet the word "erasure".

## Read the prior art first

This has been built before, more than once, and the failure modes are
known. Do not rediscover them.

- **Tahoe-LAFS** — the closest match: encrypted, erasure-coded storage
  across semi-trusted peers, with a capability model instead of accounts.
  Decades of thinking about exactly question 2.
- **Erasure coding** (Reed-Solomon) — why *k of n* shards beats whole
  copies: survive losing several hosts while storing far less than n
  times the data.
- **Proofs of retrievability** — the formal version of question 3.
- **Syncthing** — what friend-to-friend replication feels like when the
  UX is good, and where it stops (it is sync, not backup, and it has no
  trust board).
- **`seeder/` in this repo** — you have already written a libtorrent
  component, for distributing models P2P. Read it before choosing a
  transport: the swarm half of this may be less new work than it looks,
  and whatever it got wrong is worth knowing before repeating it.
- **BitTorrent v2 / BEP 52** — merkle-tree piece hashing, which gives
  per-piece verification for free. Relevant to question 3: a host proving
  it still holds a piece is much easier when the format already commits
  to every piece.

## Deliberately not

- **A cryptocurrency.** Storj and Filecoin solve the trust problem with
  payment because their peers are strangers. Yours are friends with a
  rank on a card. Money is the wrong tool for a problem you have already
  solved socially, and it would make this project ten times larger.
- **Hosting anything unencrypted.** A host must never be able to read what
  it holds — not as a policy, as a property. Anything less makes every
  participant liable for every other participant's contents.

---

## Where to start

Not with code. With question 2, answered by Ben, because everything else
follows from it. Then a written design in this folder, in the same shape
as `docs/pim/` — which worked well precisely because the decisions were
argued out on paper before anything was built.

Related: [../alex/SPEC.md](../alex/SPEC.md) §12 (the holdings register),
[../pim/architecture.md](../pim/architecture.md) (wallet as root of
trust), [../PLAN.md](../PLAN.md).
