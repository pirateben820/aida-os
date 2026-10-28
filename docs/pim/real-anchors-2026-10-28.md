# REAL from anchors — 2026-10-28

Ben's ruling, "all of them": **a card starts as LOCAL and becomes REAL once it has earned enough
trust from its anchors** — an official node's countersign, linked accounts, vouches, play
history, a passkey, or a Tor onion. Until today the one way to REAL was a proven onion; it is now
one anchor of six, and still enough on its own.

## The rule

Each anchor is a signed statement by its **attester** (the node that ran the check; for a vouch,
the vouching member) that one check passed for one card. Each kind is worth trust points, capped
per kind. **REAL = 100 points or more.**

| Anchor | Strength | Points | Cap | Expires after |
|---|---|---|---|---|
| `countersign` — an official node, after an admin check (`admin_review`, `voice_check`, `known_tester`, `in_person`) | strong | 100 | 100 | 365 days |
| `onion` — the holder's Tor onion, signed answer to the node's nonce | strong | 100 | 100 | never |
| `vouch` — a REAL member of the same issuer signs with their root key | weak/medium | 40 each | 100 | 365 days |
| `linked_account` — a 3-line signed post on GitHub, Discord, Steam, a website (Keybase-style) | medium | 50 each | 75 | 180 days |
| `play_history` — ≥ 600 active minutes on ≥ 5 distinct days in 90, no abuse flags, from the place's own signed days (first: OpenMAG's official server) | medium | 50 | 50 | 180 days |
| `passkey` — the key held by a WebAuthn authenticator (Windows Hello, phone, security key) | weak | 25 | 25 | never |

So: countersign alone = 100 REAL · onion alone = 100 REAL · two vouches + passkey = 105 REAL ·
linked account + play history = 100 REAL · three vouches = 100 REAL. Not REAL: passkey alone 25,
one vouch 40, two vouches 80, linked account + vouch 90, any number of linked accounts (cap 75).
Countersigns and vouches count once per attester, the rest once per evidence.

- **Computed, never stored.** The issuer computes `stage` from the anchors when it signs a card
  (and refuses a stage they don't earn); every reader recomputes the **effective stage** at its
  own clock and never raises it. An expired anchor drops a card to LOCAL at every verifier with no
  network; a revoked one does so for anyone reading the chain, and everywhere at the next reissue.
- **Recorded in the ledger.** `anchor_added` / `anchor_revoked` blocks carry the score and stage
  after them; the chain verifier recomputes them and rejects a block that disagrees. A drop from
  REAL to LOCAL is the `stage` of the block that caused it.
- **Vouches are stakes.** When a holder is revoked for abuse, each voucher takes a `vouch_abuse`
  trust event (−3) and may not vouch for a year. Who vouched is on the holder's chain.
- **Doors keep working.** `min_stage` and `check_admission` compare the effective stage. A refusal
  for want of REAL now lists the anchors the card could still add, with what each is worth,
  instead of "prove ownership of a Tor onion address". A `provisional` issuer's word does not count
  toward REAL: the door counts only anchors it can verify itself.
- **Backward compatible.** A card without an `anchors` member is an onion-era card and reads as
  before — every card that was REAL is REAL; old files load unchanged (v0 `.id` files without
  `anchors` default to an empty list, and a proven onion counts as an onion anchor).

## Data formats

- Card payload: OPTIONAL `anchors` array (≤ 32) of
  `{kind, attester, key_id, evidence, verified_at, expires_at, sig}`. `attester` is the "issuer" of
  the anchor — named `attester` because `issuer` already means the card's issuer; `key_id` was added
  so the attester's key is selected, never tried.
- The attester signs `{ain, issuer, root_key, kind, attester, key_id, evidence, verified_at,
  expires_at}` under the new tag `aida-id.v1.anchor` (binding `root_key`: an anchor does not
  survive a recovery).
- New tags `aida-id.v1.link_proof` (`{ain, issuer, root_key, account}`, the posted proof) and
  `aida-id.v1.play` (`{ain, issuer, place, day, active_minutes, flags}`, one play day). A holder's
  onion proof reuses `aida-id.v1.onion_proof`. Registry: 21 tags.
- New endpoint `POST /identity/anchors` (submit a signed anchor, a linked account to fetch, a
  place's signed days, or the two onion steps). Ledger vocabulary: 13 events.

## What changed

**Specification** — `pirateben/aida-id-spec`, branch `feat/real-anchors` (charter v1.7, draft
v0.9): `DECISIONS.md` (v1.7), new `FIXES-7.md` (rulings, edit orders, record), sections §1, §4
(new §4.5.1 anchor object, §4.3, §4.12, §4.13, §4.14), §5.7 (three tags), §6 (new §6.11, §6.8,
§6.9), §7 (receipt stage, §7.11 endpoint), §8 (§8.2.2, §8.3, §8.6, §8.6.1), §9 (§9.5 rows, §9.6,
§9.8, §9.13), §10, §12 (new §12.2.13, R15), §13 (conformance items, §13.1.4, §13.4); tools
`veccast.py`, `vecmath.py`, `genlib.py`, `genverify.py` (new assertion A19), `check_vectors.py`
(an independent scorer reading §6.11.1 itself), `gen_vectors.py`, `assemble.py`; regenerated
`VECTORS.md` and `PAPER.md`. New vectors **V28–V34**: a countersign, a vouch, the link proof, a
play day, a card made REAL by three anchors and read LOCAL after one expires, the weights and the
rule's combinations, and the anchored holder's chain (anchors in, REAL, one out). Nothing in
V0–V27 moved.

**Reference implementation** — `pirateben/aida-os`, branch `feat/real-anchors` (from 84d7840):
- v1 `id/aida_id/`: new `anchors.py` (table, structure, signing, scoring, effective stage, to-do
  list, the six ceremonies, vouch acceptance and abuse penalty); `card.py` (`anchors` member,
  `mint` earns the stage, `verify_card` step 13 uses the effective stage, `anchor_keys`,
  `anchor_revocations`); `door.py` (to-do names anchors, effective stage); `ledger.py` (two
  events, chain-state rules recomputing score/stage, `revocations_for`, `anchor_score`);
  `tags.py` (three tags, two signer roles); `login.py` (receipt carries the effective stage);
  `claim.py` (`Issuer.add_anchor`, `revoke_anchor`, `expire_anchors`, `revoke_for_abuse`).
- v0 `id/identity/`: new `anchors.py`; `model.py` (`Anchor`, `anchors`, `grade()` from points,
  `anchor_points()`, public record); `enroll.py` (stage and to-do from anchors); `onion.py`
  (records an onion anchor); `trust.py` (`vouch_abuse` −3); `ledger.py` (event names);
  `cli.py` (`aida-id anchors`, help text); `assets/card.html` (seal wording); `aidad/api.py`
  (onion verify records the anchor and returns the computed grade).
- Tests: new `id/tests_v1/test_anchors.py`, `id/tests_v1/test_anchor_vectors.py` (V28–V34),
  `id/tests/test_anchors.py`; updated `test_door.py`, `test_ledger.py`, `test_tags.py`,
  `federation.py`. Docs: `id/CLAUDE.md`, `id/README.md`, `docs/pim/` (this file, status,
  enrollment, access, implementer's brief).

## Tests

| Suite | Before (84d7840) | After |
|---|---|---|
| `pytest id/tests_v1` | 1142 passed | **1209 passed** |
| `pytest id/tests` (v0) | 56 passed | **74 passed** |
| spec `build_checks.py` | 11/11 PASS (938 + 754 checks) | **11/11 PASS** (1136 + 806 checks), fixpoint over two passes |

Run on Harbor (WSL, Python 3.12.3) against the regenerated `VECTORS.md`. Eight mutations of the
new code (score check off, expiry ignored, verifier may raise a stage, self-vouch counted, caps
removed, old to-do text, legacy onion ignored, zero vouch penalty) were each caught by the new
tests; a one-cell change to the spec's weights table fails the generator's A19 and the independent
checker. The first baseline spec run showed 16 "stale records" — a CRLF artifact of
`core.autocrlf=true`, not a real defect; on LF files the baseline passes 11/11 (recorded in
`FIXES-7.md` §5).

## The live site

The cards stack on the Pi (`/DATA/AppData/community`) is up (site 200, `community-site-1`
healthy; `community-bot-1` exited two weeks ago; checked-out branch `feat/church-page`, not
`deployed`). It vendors `aida_id` at 84d7840, issues every v1 card at `stage: "verified"`, has no
onion route and no anchor route — so today no live card can become REAL. Nothing there was
changed. The owner of the community stack has Alexandria task **2026-10-28-003** (assigned `unassigned`,
titled for the community-stack (cards) owner, who has no Alexandria name) to adopt the rule.
