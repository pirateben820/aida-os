# AIDA-ID v1 reference implementation — spec-conformance re-review (round 4)

**Scope.** `id/aida_id/*.py` (23 modules) and `id/tests_v1/*.py` (19 files), read against
`C:/Users/pirat/Desktop/paper/DECISIONS.md` — **charter v1.6**, amended 2026-08-06 — and
against `id/aida_id/FIX-ORDERS-3.md` (Rulings 7–15, Clusters A–D), `PENDING-FIXES.md`,
and the three prior reviews: `review-v1-conformance.md` (F1–F9),
`-2.md` (N1–N5) and `-3.md` (F-01–F-06).

**Method.** Every claim below was produced by running the code. All twenty prior findings
were re-attacked with the chain, card, receipt or call that produced the original
observation — not read off a diff. Where a repair claims to close a hole, the check was
disabled or the boundary was crossed to confirm what happens on the other side.

**Suites, measured on this tree, 2026-08-06.**

```
py -m pytest id/tests_v1 -q   1062 passed, 0 failed, 0 skipped, 0 xfailed   in 245.5 s
                              [09:00, at the start of this review]
py -m pytest id/tests_v1 -q   1062 passed, 7 xfailed                        in 198.3 s
                              [after 07:43, see the note below]
py -m pytest id/tests    -q     56 passed                                   in  9.6 s
py -m aida_id.demo              exit 0
vector harness                  V0-V27, 33 index rows, 1692 report rows, 0 not PASS,
                                0 parse warnings
git status --porcelain id/identity   empty
```

**The baseline moved under this review and that is reported rather than smoothed over.**
`tests_v1/test_security_findings.py` was rewritten at 07:43 today, mid-review, by a
**concurrent round-four security review**, which added seven `xfail(strict=True)` tests
(T-01…T-07) under the heading *"Round four — defects introduced or left behind by the
round-three repairs."* I re-ran all seven with `--runxfail`: **7 failed**, each for the
reason its marker gives. Two of them are the same defects this review reached
independently and by a different route — T-01 is F4-01 below (I found it by asking what
`sweep_expiring_buckets` does at a bucket boundary; the security review found it by
reading `live_buckets`) and T-04 is F4-02. That convergence is worth stating: two
reviewers working the same tree from opposite ends arrived at the same two defects, which
is the strongest signal available here that they are real. T-03 I verified independently
after seeing it, and report as F4-03 because it is the direct answer to this brief's
standing question. T-02, T-05, T-06 and T-07 are the security review's and are not
re-litigated here.

**Verdict: blocking issues.** All twenty prior findings are closed, and closed for the
right reasons — including every one of Ruling 14's seven bullets, which is the most
complete implementation of an order this project has produced. What blocks is not a
partial repair this time. It is a **constant**: the deny list expires an entry at
`expires_at`, and the only reader of that entry accepts a receipt until
`expires_at + skew_seconds`. Five sites drop the entry inside that 300-second gap, and in
the gap a single-use receipt is presentable twice. That is R-02 — *"a deleted deny entry
is a spent receipt made presentable again"* — arriving through the front door instead of
through an unreadable file, in a store whose own docstring asserts the property that
would make it safe. Beside it, all three of round three's door protections are switched
off by one boolean nobody re-read them against.

---

## 1. The twenty prior findings, re-attacked

| # | Finding | Status | What the attack now returns |
|---|---|---|---|
| F1 | Issuer-authority revocation is total, not advisory | **CLOSED** | `active_devices == (device,)`, `revoked_at is None`, `advisory_revocations[id] = AdvisoryRevocation(reason='operational', index=2)`; re-attesting the same key is accepted. The guard still holds: after an `authority: "root"` revocation, `ChainError: … was revoked and MUST NOT be re-added`. |
| F2 | A revoked device key authorizes further revocations | **CLOSED** | `ChainError block 4: device_revoked.detail.revoke_sig names device key QCQ66-…, revoked at index 3; a revoked device key authorizes nothing`. |
| F3 | `TagRow.signers` is dead metadata | **CLOSED** | `.device_revoke.signers == (ROOT_KEY, DEVICE_KEY)`; `sign(TAG_DEVICE_REVOKE, …, signer=GUARDIAN_ROOT_KEY)` → `PolicyError: … its row names ['ROOT_KEY', 'DEVICE_KEY']`. |
| F4 | `unresolved_recoveries` drops the maturity condition | **CLOSED** | `(blocks, *, now, delay_seconds=259200, tolerance_seconds=300)`. Immature → `()`; matured → `('R1R1R1R1R1R1R1R1',)`; omitted clock → `TypeError`. |
| F5 | Key set with no `resolved_at` honored on a warning | **CLOSED** | `Outcome.INVALID`, step 8 FAILED, **0 warnings**, message names the 86400 s ceiling. `>24 h` INVALID; fresh VALID. |
| F6 | Per-audience issuer binding is opt-in | **CLOSED** | Argument omitted → `PolicyError: a consumer MUST bind the accepted card issuers for this audience; pass the configured sequence, or () to accept none`. |
| F7 | The door normalizes an AIN from inside a signed card | **CLOSED** | `door.require_canonical_ain is card.require_ain` → True; `door.normalize_ain_key is trust.require_ain` → True. `card.require_ain` on a lowercase AIN → `EncodingError: … MUST NOT be normalized into validity inside a signed object`. |
| F8 | Two chain-level recovery invariants unenforced | **CLOSED** | `policy_seq` 5→2 → `ChainError: policy_seq 2 does not advance the current 5`. Cancel with no opener → `ChainError: recovery 'never-opened' was never opened by a rebind_requested **or guardian_policy** block` — the message itself now carries F-02's repair. |
| F9 | `verify_card(trust_store=None)` returns VALID | **CLOSED** | omitted → `UNEVALUATED`, `bool()` False; `{}` → `UNHONORED`; honored → `VALID`. Three outcomes, kept apart. |
| N1 | `authority: "guardians"` retires on unverified signatures | **CLOSED** | Writer and verifier alike: `ChainError block 2: device_revoked.detail.authority is 'guardians', not one of ['issuer', 'root']`, including on a block forged past `make_block`. |
| N2 | A `rebind` proves its quorum against its own number | **CLOSED** | Foreign `policy_hash` → `ChainError: policy_hash bbbb… is not the commitment 9c9294… published at index 2`. |
| N3 | The door's deny list built with `getattr` | **CLOSED** | `door._NOT_A_VERDICT == (INVALID, UNSUPPORTED_VERSION, UNEVALUATED)`, every member named directly. `grep -rn "getattr(" aida_id/*.py` returns two hits, both `os.O_BINARY` platform probes. |
| N4 | A `login` block may name a revoked device | **CLOSED** | `ChainError block 3: SHTK8-… logged in after it was revoked`. |
| N5 | `signers` load-bearing on the ledger path only | **CLOSED** | `check_signer` is inside `keys.verify` and `SigningKey.sign`, `signer` keyword-only and required on both. Proved by disabling: emptying `.card`'s `signers` at runtime makes `verify_card` INVALID at step 9 (*"aida-id.v1.card is not signed by ['ISSUER_KEY']; its row names []"*), and restoring it returns VALID. |
| F-01 | The unverifiable-quorum class has a third site | **CLOSED** (checkable half) | A guardian veto on a chain with no policy → `ChainError block 3: a guardian veto on a chain with no guardian policy in force at 2026-03-01T09:03:00Z`. Against a policy in force the veto still cancels and its signature lands in `unverified` — the guard against over-correcting. The unclosable half is `PENDING-FIXES.md` **P6d addendum four**, which exists, names `rebind_cancelled` with `actor_class: "guardian"` explicitly, and states the `unresolved_recoveries` consequence in terms. |
| F-02 | `guardian_policy.recovery_id` governs nothing | **CLOSED**, and all seven of Ruling 14's bullets verified by execution — see §2. |
| F-03 | `rebind.detail.method` is an uncontrolled vocabulary | **CLOSED** | `guardian_recovery` accepted; `guardians`, `channel_recovery`, `enrollment` and an arbitrary string each `ChainError: rebind.detail.method is …, not one of ['guardian_recovery']`. |
| F-04 | The tree is at charter v1.5; `DECISIONS.md` is v1.6 | **CLOSED for the four items named**, one disclosed deferral — and see F4-03 for the fifth item nobody counted. `len(SIGNATURE_TAGS) == 18`, `len(DOMAIN_LABELS) == 5`, `keys.guardian_fingerprint(gfpr_key, public_key)` exists with the keyed index kept separate from the unkeyed one, §9.13's notice and pin store exist, `method`'s enum exists, and §8.5's `granted_by` refusal lands in `ledger._actor` **and** in `trust.TrustEvent.detail` — the third site, reached by the fixer's own sweep and not by an order. |
| F-05 | `reconstruct_preimages` answers `()` for a row-invalid block | **CLOSED** | Handed the forged `authority: "guardians"` block it now raises the same `ChainError` `verify_chain` and `detail_conforms` raise. The advisory branch still returns `()`, which is the one remaining meaning of the empty tuple and is documented as such. |
| F-06 | A census that is wrong by one | **CLOSED** | `claim.ClaimStore.sweep` is now counted as the third automatic sweep and carries a **reasoned refusal** of Ruling 10(a)'s bucket layout — an account slot's path is its uniqueness guarantee and its expiry is a function of *when* it was minted, not of *which* account it names — with the amortized residual stated rather than hidden. That is the right answer and the right way to write it down. |

Nothing in the round-one "what holds" list regressed. Spot-re-checked by execution: the
90-day ceiling, trust and rank absent from a card at every nesting depth, the door's
proof requirement, the receipt audience binding, and the count caps `mint` now enforces
(65 devices and 33 channels both `PolicyError`, 64 and 32 accepted).

---

## 2. The three things the brief asked to be verified specifically

### (a) Was the charter → code closed-set sweep run, and what did it find? **Its result is reported nowhere.**

Ruling 12 is explicit: *"the closed-set sweep is re-run in the charter → code direction …
Re-run the table after landing. **The table is the disposition file, not a memory**."*
B-7 repeats it: *"Ruling 12's charter → code table, re-run in that direction and reported
in full."* Rule 0's closing line is *"a sweep with no reported result did not happen"*,
and F-06 sharpens it: *"a census that is wrong by one is worse than none, because the next
round reads it and does not look."*

`grep -rn "charter → code" --include=*.md .` returns three hits, **all three in
`FIX-ORDERS-3.md`** — the orders author's own pre-landing run. `docs/pim/v1-implementation-status.md`,
which is the round's report, contains no such table and the string "sweep" appears in it
only in round-two narrative. So the disposition file the ruling ordered does not exist,
and the next round will read the orders, find the pre-landing table, and not know whether
it was re-run.

**I re-ran it, in the charter → code direction, and it finds nothing outstanding.** That is
the honest result and it is why this is a MINOR:

| Charter site | Declared vocabulary | Code | Verdict |
|---|---|---|---|
| §1 | `card` = the literal `"aida-id/v1"` | `card.CARD_VERSION`, step 3 | agree |
| §1 / §4 | `alg` ∈ {`ed25519`} | `card.ALGORITHMS`, keychain `enums` | agree |
| §1 | `kind` ∈ {`human`, `agent`} | `card.KINDS` | agree |
| §1 | `stage` ∈ {`verified`, `real`}; non-stages {`guest`, `local`} | `card.STAGES` / `NON_STAGES` | agree |
| §1 | `channels[].kind` | example only, no closed set declared | correctly `_text` |
| §3.1 | **eighteen** signature tags | `len(REGISTRY) == 18` | agree (was the v1.6 divergence) |
| §3.2 | **five** domain labels | `len(DOMAIN_LABELS) == 5`, both new rows carrying `keyed=True` and their key name | agree |
| §7.6 | `rank`, four values, `"user"` MUST NOT appear | `receipts.RANKS` | agree |
| §8 | honor ∈ {`full`, `provisional`, `none`} | `card.HONORS` | agree |
| §8.2.1 | `status` ∈ {`active`, `retired`, `revoked`} | `KEY_STATUSES` | agree |
| §8.2.3 | three keychain events | `_KEYCHAIN_ROWS` (3) | agree |
| §8.5 | `granted_by` = `"automatic"` or a keyed 128-bit tag, never an AIN | `ledger._actor` **and** `trust.require_actor_tag` | agree; lifecycle deferred and disclosed |
| §8.6.2 | `.agreement`'s `type` is the **literal** `"agreement"` | `TagRow.literals={"type": "agreement"}` | agree — `type: "AGREEMENT"` → `PolicyError: … requires 'type' to be the literal 'agreement'`. This is the same shape as `method` and it was already closed. |
| §8.5 | `trust_event.event` | **no** closed vocabulary in the charter | correctly `_text`; recorded so the next round does not re-derive it |
| §9.5 | eleven `event` strings | `EVENTS` (11) | agree |
| §9.5 | `authority` ∈ {`root`, `issuer`} | `device_revoked.enums` | agree |
| §9.5 | `reason`, four values | `_REVOKE_REASONS` | agree |
| §9.13 | withdrawal notice, four members, closed | `WITHDRAWAL_MEMBERS`, `is_withdrawal` | agree |
| §10.4 | `method` ∈ {`guardian_recovery`} | `EVENTS["rebind"].enums` | agree |
| §10.5.3 | `actor_class` ∈ {`device`, `guardian`} | `rebind_cancelled.enums` | agree |
| §7.11 | error `reason`, closed set | no HTTP surface in this library | out of scope |

**Nothing else.** The one v1.6 normative sentence this direction *does* surface is not an
enum and so does not appear in the table: §9.5's `login` MUST NOT, which is F4-03.

### (b) Is the version lag to v1.6 closed, or honestly deferred? **Closed for four items, deferred honestly for one, and silently unimplemented for a fifth.**

`docs/pim/v1-implementation-status.md` now says *"Verified … against charter v1.6"* and
carries a five-row table: registry counts, GFPR, withdrawal, `method`, and `granted_by`.
Four are implemented and I confirmed each by execution. The fifth, §8.5's `actor_key`
lifecycle, is split — the refusal lands, the key lifecycle is deferred — and the deferral
is disclosed by name in the status document, in `ledger._actor`'s docstring, and in
`trust.TrustEvent.detail`'s docstring, which raises a typed error naming §8.5 rather than
emitting an AIN. That is §0.5's *"an unapplied ruling is a deferral and is disclosed as
one; there is no third state"*, done properly.

The table's own lead sentence is **"Four items had a code surface."** There are five.
Charter v1.6 §9.5 (`DECISIONS.md:1295`) upgrades the `login` block rule from SHOULD NOT to
**MUST NOT** where publication is in play, and the tree still carries the superseded
sentence — see F4-03.

### (c) Did a fix this round reach one site of its class and not the rest? **Yes, once — and it is one boolean, not one site.**

I walked the classes each ruling named:

* **Ruling 9 / 10(b) / 10(c)** are each individually complete *on the path they were
  measured on*. `_unbound_refusal` cannot reach `honor`/`row` because the reads happen
  below the gate; `login.LoginResult` carries no trust row or rank on a failure; and
  `ReceiptVerification.ok` was made to exist *precisely because it is always True*, so
  `door.proof_failure` stops resting on a neighbouring module's choice of failure mode.
  That last one is the asymmetric-sibling class closed at the shape rather than at the
  site, and it is the best edit in the round.

  But all three hang off the same line — `if proof is None and not place.allow_card_only`
  — and **`allow_card_only` was not re-read against any of them.** That is F4-03.
* **Ruling 13 / §8.5** reached three sites when the order named one.
* **Ruling 14** reached all seven bullets. Measured: a `rebind` naming a policy opener →
  `ChainError: recovery 'policy-1' was opened at index 2 as a policy opener, which this
  block may not close`; a veto of an already-effective policy → refused with the
  pending-publication rule; `policy_seq` does **not** roll back on a cancel (republishing
  at the cancelled sequence is refused, and the next sequence works); a
  `rebind_requested` reusing a policy's `recovery_id` → refused; `unresolved_recoveries`
  never reports a policy opener; veto standing on a policy opener uses the **publication
  instant**, so a device attested after it is refused; and a cancelled pending policy
  never comes into force while the *prior* policy correctly survives and a later `rebind`
  still executes against it.
* **Ruling 15(a)** (a public export that answers neutrally where every other entry point
  refuses) reached `reconstruct_preimages`; the other instance,
  `unresolved_recoveries` returning `()`, is Ruling 11's recorded residual and is in
  `PENDING-FIXES.md`.

And what the sweeps did not reach at all is a boundary rather than a site: the tolerance
`verify_receipt` applies to `expires_at`. Every deny-list expiry decision in the package
uses the strict boundary. That is F4-01, and it is five sites in one class, all of them
wrong in the same direction.

---

## 3. Findings

### F4-01 — MAJOR (blocking). A single-use receipt is presentable twice, in a 300-second window that recurs every hour.

**`aida_id/store.py` (`sweep_expiring_buckets`, `purge_live_buckets`), `aida_id/receipts.py`
(`FileDenyList.is_denied`, `MemoryDenyList.is_denied`, `MemoryDenyList.purge`)**

`login.verify_receipt` accepts a receipt until `expires_at + skew_seconds`:

```python
if duration_seconds(claims["expires_at"], reference) > skew_seconds:
    raise ExpiryError(f"the receipt expired at {claims['expires_at']}", ...)
```

`skew_seconds` defaults to 300. **Nothing in `receipts.py` or in the bucket layout knows
that number exists** — `grep -n "skew" aida_id/receipts.py` returns nothing. Every deny
entry is dropped at exactly `expires_at`, or at the end of the hour bucket `expires_at`
falls in. In the gap between the two boundaries the entry is gone and the receipt is
still good.

**Site 1 — the automatic write-path sweep.** `store.sweep_expiring_buckets` drops a whole
bucket the instant `now >= bucket_end`, reading nothing. Measured, with the receipt's
`expires_at` 60 s before the end of its bucket and `sweep_expiring_buckets` run at exactly
the instant the wall clock would fire it:

```
expires_at      : 2026-03-01T10:59:00Z
bucket ends     : 2026-03-01T11:00:00Z
1st presentation @10:58:50  -> ACCEPTED
2nd presentation @11:01:00, no sweep in between
                            -> REFUSED PolicyError: this receipt has already been presented
sweep at 2026-03-01T11:00:00Z: dropped=1 examined=1
3rd presentation @11:01:00 of the SAME token, after the sweep
                            -> ACCEPTED
```

**Site 2 — the operator's purge.** `store.purge_live_buckets` decides on
`duration_seconds(expires_at, now) > 0`, with no tolerance. A mid-bucket receipt needs no
bucket boundary at all:

```
expires_at 10:30:00Z; 1st presentation @10:29:50 -> ACCEPTED
operator purge at 10:30:10Z removed: 1
2nd presentation @10:32:00 (inside the 300 s skew) -> ACCEPTED
```

**Site 3 — the read path, which needs no sweep and no operator.**
`FileDenyList.is_denied` drops the entry itself when `duration_seconds(expires, reference) > 0`
and returns False. So an *explicitly denied* receipt — the revocation case, `single_use=False` —
is admitted for 300 s past its expiry:

```
operator calls deny(token, expires_at="2026-03-01T10:30:00Z")
present @10:29:50 -> REFUSED PolicyError: this receipt is on the deny-list
is_denied @10:32:00 -> False        (and the entry is deleted by the read)
present  @10:32:00 -> ACCEPTED
```

**Sites 4 and 5 — the same two in `MemoryDenyList`**, which is the reference
implementation the suite uses and a single-node deployment ships with. Measured:
`purge(now="10:30:10Z")` removes the claimed entry and the receipt is ACCEPTED again at
10:32:00Z.

Two things make this worse than an off-by-one.

1. **`FileDenyList`'s own docstring asserts the property that would make it safe** —
   *"a receipt whose bucket window has wholly passed has expired and cannot be presented
   again whatever this store does."* It cannot be presented again **only if** the reader's
   boundary is `expires_at`, and the reader's boundary is `expires_at + 300`. This is
   A-12(b)'s sweep class (*a docstring that asserts a property the code does not have*)
   landing on the sentence that authorized deleting entries unread.
2. **The neighbouring store gets it right, which shows the rule was known.**
   `claim.ClaimStore.sweep` computes `age = duration_seconds(record["expires_at"], now)`
   and does nothing until `age > tolerance_seconds`, holding a record for the whole skew
   before releasing the slot. The nonce store is safe for a different reason and it is
   worth stating so the fix is not over-applied: removing a nonce record is a **refusal**
   (`burn` returns None → step 1 INVALID), so its sweep errs closed. The deny list is the
   one store where removal means **permission**, and it is the one that took the strict
   boundary.

Round two closed R-02 — *a deleted deny entry is a spent receipt made presentable again* —
for the unreadable-entry case, by quarantining instead of deleting. Round three's bucket
layout reopened the same sentence for the expired-entry case, and reasoned its way there
in the docstring quoted above.

**No test crosses the boundary.** `test_single_use_with_a_deny_list_admits_exactly_one_presentation`
uses `MemoryDenyList` and passes the same `now` to both presentations; nothing in
`tests_v1/` presents a receipt after its `expires_at`, and `grep -rn "skew"
tests_v1/test_login.py` finds no hit joining the skew to the deny list.

**Fix.** One constant, in one place, consumed by all five sites: a deny-list entry is
retained until `expires_at + tolerance`, where `tolerance` is the largest
`skew_seconds` any reader of that store will apply (the default belongs beside
`MAX_RECEIPT_TTL_SECONDS`). Concretely: `live_buckets` gains the bucket *before* `now`'s
so a reader still consults it; `sweep_expiring_buckets` treats a bucket as past only when
`bucket_end + tolerance <= now`; `purge_live_buckets` and both `is_denied`
implementations compare `duration_seconds(expires, now) > tolerance`. Regression tests:
present a receipt at `expires_at + 120` after (a) the automatic sweep, (b) `purge`, and
(c) an explicit `deny`, and require a refusal in all three — and watch each fail first.

---

### F4-02 — MAJOR. Charter §9.13's login MUST is opt-in, and the test that names standing rule 1 covers only the other half.

**`aida_id/login.py:1297` (`verify_response(..., withdrawn: WithdrawalIndex | None = None)`),
`:1437`**

§9.13 is a sequence of normative MUSTs about what a verifier does after a lawful erasure,
and the one this library can enforce is *"a verifier holding a valid withdrawal notice for
`(issuer, ain)` MUST NOT complete a login for that pair thereafter."* B-8 built the whole
apparatus for it — `verify_withdrawal`, `WithdrawalNotice`, `PinStore.withdraw`,
`PinStore.is_withdrawn` — and D-12 wired the login half behind an argument that defaults
to `None`.

Measured, with the verifier really holding a valid notice, recorded through the only path
that can record one (`verify_withdrawal` → `PinStore.withdraw`, `is_withdrawn` True):

```
PROBE withdrawn omitted -> Outcome.VALID     | ok: True  | result.withdrawn: False
PROBE withdrawn wired   -> Outcome.UNHONORED | ok: False | result.withdrawn: True
```

This is the shape this project has closed three times. `freshness` raises when absent.
`accepted_issuers` raises when absent, with the exact remedy this argument wants — *"pass
the configured sequence, or `()` to accept none."* `trust_store` omitted yields
`UNEVALUATED` rather than `VALID`, so an omission cannot read as a pass. `withdrawn`
omitted yields `VALID`.

The module knows. `WithdrawalIndex`'s docstring says in terms: *"a deployment that does
hold notices and forgets to wire this argument gets the old behaviour with no error."*
And the regression test beside it is titled
`test_a_withdrawal_index_that_is_not_callable_is_a_deployment_error`, whose docstring
opens *"Standing rule 1: an omitted **or malformed** argument weakens no check"* — and
tests only the malformed half. The omitted half is the half that is a normative MUST.

The counter-argument the docstring offers — that a verifier holding no notices passes
nothing, and that is a configured state — is right, and it is exactly why F6's remedy
applies: make the argument required and let an explicit `lambda _i, _a: False` (or a
`NO_NOTICES` sentinel) be the configured answer. A verifier that has not thought about
§9.13 then cannot accidentally be one that ignores it.

**Fix.** `withdrawn` becomes required: `PolicyError` when absent, naming §9.13 and naming
`ledger.PinStore.is_withdrawn` as the intended provider. Regression test: `verify_response`
with the argument omitted raises; with an explicit "no notices" callable it passes;
with a real `PinStore` holding a notice it is `UNHONORED`.

---

### F4-03 — MAJOR. One boolean switches off all three of round three's door protections, and `_journal` still claims the bound it just lost.

**`aida_id/door.py:764` (`_refusal_before_verification`), `:907–908`, `:1250` (`_journal`)**

*(Reached independently by the concurrent security review as T-01's neighbour T-03;
verified here by execution before it was read.)*

Ruling 9, Ruling 10(b)2 and Ruling 10(c) are three different protections with three
different arguments — a refusal discloses no policy result, an anonymous caller does not
buy the thirteen-step procedure, and an audit trail a stranger can write to is not an
audit trail. All three were implemented by hoisting one gate:

```python
if proof is None and not place.allow_card_only:
    return _unbound_refusal(place, Admission.DENIED, (NEEDS_PROOF,),
                            "no proof of key possession was presented")
```

Set `allow_card_only` and the gate returns `None`, so `verify_for` runs, the membership
read and both trust-store reads run, `_admission` returns `reached=True`, and `Door.admit`
writes a journal row with an `fsync`. Measured on a byte-for-byte copy of a public card
presented by a party holding no key:

```
allow_card_only=True : decision=admitted trust=0 rank=crew honor=full stage=verified refusals=0
allow_card_only=False: decision=denied   trust=None rank=None honor=none stage=None refusals=1
```

and 20 anonymous presentations at that door produced **20 journal rows**.

Admission on a card alone is the operator's documented opt-in and is not the finding. The
finding is that the flag silently carries three unrelated consequences the operator did
not opt into — the door's private opinion of a holder becomes readable by anyone who
obtains that holder's card, the full procedure becomes purchasable by a stranger, and the
journal becomes stranger-writable — and that `_journal`'s docstring still states the bound
that no longer holds: *"every journal row corresponds to a presentation that carried a
valid proof of key possession, so the journal's growth is bounded by authenticated use…
which is why no rotation is ordered."* On an `allow_card_only` door that sentence is
false, and it is the sentence that decided against rotation.

This is FIX-ORDERS-3's Rule 0 at its own scale: the order named the anonymous path, the
repair fixed the anonymous path, and the *configured* path that reaches the identical
outcome was not asked about. It is the same shape as N1 (Ruling 1 applied to the branch
the probe landed on) and F-01 (a class counted at two sites with three), one abstraction
level up — the sibling here is not a branch or a call site but a flag.

**Fix.** `allow_card_only` decides *admission*, not disclosure, cost or journalling.
Separate them: a card-only presentation still gets the unbound result shape unless
something binds the presenter to the subject (`claims_current_state` is a card property,
not a proof of possession, and should not unlock `trust`/`rank`); `Door.admit` journals a
card-only admission but counts a card-only *refusal*; and `_journal`'s docstring says what
is true on both kinds of door — or rotation is ordered for the door that needs it.
Regression tests: the three assertions above, each run at a door with `allow_card_only`
set, each watched failing first.

---

### F4-04 — MINOR. Charter v1.6 §9.5's `login` MUST NOT is unimplemented and undisclosed, and the tree's own v1.6 census says four items when there are five.

**`aida_id/ledger.py:285`, `docs/pim/v1-implementation-status.md` ("Charter v1.6 — what is
implemented and what is deferred")**

`DECISIONS.md:1295` (v1.6): *"A permanent, world-readable, per-person record of where
somebody logged in and from which device is not defensible … **An issuer MUST NOT record
`login` blocks on a chain it serves to unauthenticated readers.** The event survives for
chains that are not publicly served."* The `login` `EventRow` still carries the v1.5
sentence:

```python
note="OPTIONAL to emit, and SHOULD NOT reach a publicly readable chain",
```

`grep -rni "unauthenticated readers\|publicly served\|serves to unauth" id/aida_id/
id/tests_v1/ docs/pim/v1-implementation-status.md` returns nothing.

I am not claiming the MUST NOT is fully implementable here: this library models no serving
mode, and adding one (a `serving` member on `LedgerStore` that refuses a `login` append
when public) is a design decision, not a line. **That is precisely why it needs a row.**
§0.5 admits two states, applied and disclosed-deferral, and this item is in neither: the
v1.6 table's lead sentence is *"Four items had a code surface"*, and this is the fifth.
The `note=` string is the visible symptom — a reader of the row learns a SHOULD NOT that
the charter has replaced.

This is F-06's ruling reproduced against the charter instead of against the orders file: a
census that is wrong by one is worse than none, because the next round reads "four" and
does not look for a fifth.

**Fix.** Correct `ledger.py:285` to the v1.6 sentence. Add the row to the v1.6 table with
one of the two honest dispositions — implemented (a serving mode on the store, refusing the
append) or deferred with the reason — and correct the lead sentence to five.

---

### F4-05 — MINOR. Ruling 12's charter → code sweep was ordered re-run and reported after landing; no report of it exists.

**`docs/pim/v1-implementation-status.md`**

Covered in §2(a) above with the table I re-ran. The sweep finds nothing outstanding today,
which is why this is minor — but a sweep whose result exists only in a reviewer's file is
the state Rule 0 was written to end, and the ruling asked specifically for the table to be
the disposition file so that the next round inherits it rather than re-derives it. The
table in §2(a) is offered for that purpose; it belongs in the tree, not here.

The same applies, more narrowly, to Ruling 7's `time.time()` classification, Ruling 8's
read-decide-act table, Ruling 10's per-entry-point cost table and Ruling 11's eight-handler
walk. The status document reports the *measurements* those orders produced (and they are
good measurements — the before/after table in its opening section is the best evidence in
the tree that the round landed), but not the *walks*, and it is the walks that Rule 0
makes the deliverable.

---

### F4-06 — MINOR. The break's ownership proof is satisfied by the absence of the thing it proves.

**`aida_id/store.py:1327` (`_unlink_if_token`), `:1514`**

Ruling 8 made one function serve the release and the break so *"the release and the break
cannot disagree, because they are the same three lines"*, and that is right. The release
always passes a real token. The break passes `record.get("token")`, which is `None` for any
lock record that parses as a JSON object without that member — and

```python
if held.get("token") != token:
    return False
```

compares `None` against `None` and proceeds. Measured:

```
tokenless record, break with token=None  -> True   (file removed)
tokened record,   break with token=None  -> False  (file intact)
tokened record,   break with token='abc' -> True
```

Every record `publish_lock` writes in this tree carries a token, so this is a hazard rather
than a live defect — but `UNREADABLE_LOCK` was carefully made to authorize nothing, and a
record that is readable and simply has no owner field currently authorizes *more* than one
that cannot be read at all. One line: refuse when `token` is not a non-empty string, on
both sides.

---

## 4. The tests

**Does any test assert behaviour the charter forbids?** No. The v1.6 counts moved in the
same commit as the registry, and `test_tags.py` additionally asserts the superseded counts
are absent from the module text, so the check survives the next edit rather than pinning
one number.

**Does any test pass for the wrong reason?** No skip fired (1062 passed, 0 skipped), and
the vector harness reports V0–V27 with 0 not-PASS rows against
`C:/Users/pirat/Desktop/paper/VECTORS.md`, so no vector-guarded `pytest.skip` masked
anything on this run. The CI gate asserting `published.path is not None`, recommended in
rounds one, two and three, is still worth taking — as is the corrected v0 gate
(`py -m pytest id/tests -q`, asserting **56**, not the exit code), which this round found
and fixed and which had been failing open in three prior orders files.

Three tests pass for a true reason and cannot detect this round's findings:

* `test_single_use_with_a_deny_list_admits_exactly_one_presentation` presents twice at the
  same `now`, so it cannot reach F4-01's window; and it uses `MemoryDenyList`, so it never
  exercises the bucket layout at all.
* `test_a_withdrawal_index_that_is_not_callable_is_a_deployment_error` asserts the
  malformed half of the rule its own docstring states in full (F4-02).
* Every door test written for Ruling 9, 10(b) and 10(c) runs against a door with
  `allow_card_only` unset, which is the one setting on which all three protections exist
  (F4-03).

**Coverage gaps matching the findings** — each reachable, schema-valid and untested until
the concurrent security review's T-block landed at 07:43:

1. Any presentation of a receipt after its `expires_at` and inside `skew_seconds`, against
   a `FileDenyList` (F4-01, sites 1–3). *Now covered red by T-01, for sites 1 and 3.*
2. The same against a `MemoryDenyList` after `purge` (F4-01, sites 4–5). **Still
   uncovered** — T-01 exercises the file store only, and `MemoryDenyList` is what the
   suite and a single-node deployment use.
3. `store.purge_live_buckets` dropping a still-presentable entry (F4-01, site 2). **Still
   uncovered.**
4. `verify_response` with `withdrawn` **omitted** against a verifier that holds a notice
   (F4-02). *Now covered red by T-04.*
5. Anything at an `allow_card_only` door touching disclosure, cost or the journal
   (F4-03). *Now covered red by T-03 for the journal; the disclosure half is still
   uncovered.*
6. Any assertion about `login` blocks and a chain's serving mode (F4-04).
7. `_unlink_if_token` against a record with no `token` member (F4-06).

---

## 5. Summary

This is the first round whose repairs were not the source of the next round's findings.
Twenty findings closed across three rounds and every one of them stayed closed under a
fresh attack; Ruling 14 was implemented to all seven bullets, including the two
(`policy_seq` does not roll back, the veto window closes at `effective_at`) that no
finding had asked for; the `granted_by` refusal found its own third site; and the one
thing that cannot be closed in code — a guardian quorum whose members are published
nowhere — is stated in `PENDING-FIXES.md` P6d addendum four, in the docstring of the
function it silences, and in the demo's output, in the same words each time. The v1.6 lag
is genuinely closed for the items it named, and the item that could not be finished is
disclosed as a deferral rather than carried silently, which is what §0.5 asks for.

What blocks is smaller than any of that and worse than most of it. The deny list is the
one store in this package where deleting a record grants a permission rather than
refusing one, and it is the one store that took the strict expiry boundary while its only
reader took a 300-second one. Five call sites make the same subtraction. A single-use
receipt — the artifact the whole login protocol exists to produce — is presentable twice
for any receipt whose expiry lands in the last five minutes of an hour, which on a busy
verifier is about one in twelve, and an explicitly revoked receipt is presentable for five
minutes after it expires with no sweep and no operator involved. The store's own docstring
argues that this is safe, and the argument is a sentence about the reader that the reader
does not honour.

Beside it, §9.13's login MUST is behind an argument that defaults to off, in a package
that has three times made exactly this argument required and once wrote the remedy out in
full — *"pass the configured sequence, or `()` to accept none."* And the answer to the
standing question — *did a fix reach one site of its class and not the rest* — is yes,
once, in the shape nobody has looked for yet: not a branch and not a call site, but a
**configuration flag**. `allow_card_only` turns off Ruling 9, Ruling 10(b) and Ruling
10(c) together, and the docstring that decided against journal rotation still asserts the
bound that flag removes. Three rounds have taught this project to sweep for sibling
branches and sibling call sites. The sibling here was a boolean, and it was in the file
the orders were written for.

One further thing the round should hear plainly: **the previous round's own report is
missing the walks it was ordered to publish.** The measurements are there, and they are
excellent — the before/after table at the top of `v1-implementation-status.md` is the
best evidence in the tree that the repair landed. The *sweeps* are not: Ruling 12's
charter → code table, Ruling 7's `time.time()` classification, Ruling 8's read-decide-act
table, Ruling 10's per-entry-point cost walk and Ruling 11's eight-handler walk each end
in "report what you found, including nothing else", and none of the five results exists
outside the orders file. I re-ran the first and it is clean, which is why it is a MINOR
and not the headline. But F4-01 and F4-03 are both exactly what a walk of *"which callers
honour a wider window than this store does"* and *"which flags reach the state this gate
protects"* would have surfaced, and neither walk was written down.

**Would I put this behind a real identity system?** Not yet. The chain, the card, the
recovery path and the door are in good shape — §10 has stopped being the frightening part
and the ledger is now the strictest thing in the tree. The receipt is where I would not
sign off: it is the object every downstream service actually holds, single use is the
property it is sold on, and today that property has a recurring hole with a clock on it.
Close F4-01 and F4-02 and I would.
