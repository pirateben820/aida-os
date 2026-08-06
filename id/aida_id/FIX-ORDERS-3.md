# FIX-ORDERS-3 — AIDA-ID v1 reference implementation, repair round 3

**Authority.** `C:/Users/pirat/Desktop/paper/DECISIONS.md` is the specification and it is now
**charter v1.6**, amended 2026-08-06 after the legal and prior-art research pass.
`docs/pim/review-v1-conformance-3.md` (F-01…F-06) and `docs/pim/review-v1-security-3.md`
(S-01…S-09) are this round's findings. `FIX-ORDERS.md` (round 1) and `FIX-ORDERS-2.md`
(round 2, Parts I and II) still stand wherever this file is silent; where two touch the same
text, **this file wins**. Where all three are silent, the charter wins.

---

## Part 0 — the measured baseline, and what the two red tests mean

**Run by me, on this tree, 2026-08-06, before any repair of this round:**

```
py -m pytest id/tests_v1 -q
  -> 945 passed, 2 failed, 9 xfailed   in 128.0 s

py -m pytest id/tests_v1/test_security_findings.py -q --runxfail
  -> 28 passed, 8 failed               in 50.1 s
```

Those are the real counts. Three things about them are load-bearing and none of them is
what the reviews predicted.

**(1) The suite is not at 947. It is at 945 passed / 2 failed.** The two failures are

```
test_ledger.py::test_the_published_chain_verifies_under_the_published_key_history
test_ledger.py::test_every_published_block_rebuilds_its_holder_preimages
  ChainError: block 11: rebind.detail.guardian_sigs[0] names a key
  (J3ZQX-166GK-GCQS3-G89M7-9K7MY) that does not resolve
```

**The security review calls this "paper-to-implementation drift" belonging "to whoever is
editing V27". That reading is wrong and this ruling corrects it.** I read
`C:/Users/pirat/Desktop/paper/VECTORS.md` as it stands: it is **finished at v1.6**. It
publishes V0–V27, it records `policy_hash` moving from `b2584695…` to `077127ee…`, it records
`guardian_sigs[0].fpr` moving from `NGT5X-TR2GF-8D629-NGYRM-HDE66` to
`J3ZQX-166GK-GCQS3-G89M7-9K7MY`, it publishes `gfpr_key` in §0.4 and in V11, and its own
assertion **[A17]** runs the dictionary attack and shows the new fingerprint resisting it.
The paper's regeneration is **not in flight. It landed.** The two red tests are not drift to
be waited out — they are **charter v1.6 §4.11 arriving in our suite**, and the tree failing
it, exactly as §0.5 says a ruling arrives: the text changed and no program says so.

The consequence for this round is a sequencing rule, not an excuse (Ruling 13, §Sequencing):
the keyed guardian fingerprint is **not deferrable**, it lands first, and those two tests are
the acceptance gate for it. Nothing in this round may be reported green while they are red.

**(2) Nine `xfail(strict=True)` markers exist and eight of them fail under `--runxfail`.**
I ran them and watched them fail, each with the finding's own assertion. The ninth,
`test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory`, **passed in the whole-file
run and failed when run alone**:

```
py -m pytest ...::test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory -q --runxfail
  -> AssertionError: a sweep with a fixed budget of 64 cost 12.9 ms over 400 entries
     and 51.7 ms over 8000: the enumeration, not the budget, is what a caller pays
     assert 0.0516... < (0.0128... * 4)
```

The assertion is `large < small * 4` on a 20× directory, and the measured ratio was 4.02 —
it flips on cache warmth. **A gate that reports the defect closed when the machine is warm is
not a gate**, and A-9's regression test is therefore ordered to assert the *mechanism*
(entries yielded by the enumeration) and not a wall-clock ratio. That is the same standard
this project applied to `TagRow.signers`: a check that can be satisfied by accident is
decoration.

**(3) v0 is untouched and stays untouched.** `id/identity/` is not in any cluster, and
`git status --porcelain id/identity` must be empty at the gate.

**The v0 gate command was wrong in every prior orders file and it fails open.** `py -m pytest
id/identity -q` reports `no tests ran in 0.02s` and **exits 0** — v0's suite lives in
`id/tests/`, not beside its package. A gate that runs nothing and reports success is the
`TagRow.signers` defect wearing a test runner. The command is:

```
py -m pytest id/tests -q      ->  56 passed        [measured, 2026-08-06, 9.5 s]
```

and the gate asserts the **count**, not the exit code. If it prints `no tests ran`, the gate has
not run.

### Part 0b — the mid-round count, measured after the first orders landed

Re-run by me on this tree after `tags.py` (D-7), part of `keys.py` (D-8), `ledger.py`'s B-7,
B-10 and B-11, and `demo.py`'s one line had landed, and after the C-6 and D-8 regression tests
were written:

```
py -m pytest id/tests_v1 -q
  -> 18 failed, 932 passed, 8 xfailed, 29 errors   in 143.1 s
```

**That is the real count and it is worse than the baseline. It is also the expected shape of a
half-landed round, and the distinction is the whole reason this section exists.** Sorted:

| Red | Count | Reading |
|---|---|---|
| `test_door.py` C-6 regression tests | 8 | **Correct.** Written first, watched failing, `door.py` not yet edited |
| `test_keys.py` D-8 regression tests | 5 | **Correct.** `AttributeError: module 'aida_id.keys' has no attribute 'guardian_fingerprint'` — written first, primitive not yet written |
| `test_ledger.py` V27/GFPR vector gate | 2 | **Expected until B-9 lands.** These are the two Part 0 named as B-9's acceptance |
| `test_ledger.py:2295` `assert len(REGISTRY) == 17` | 1 | **A miss in D-7's own site table**, now added to it |
| `test_a_device_revoked_block_names_no_guardian_preimage` | 1 | **B-10 working**, against a Ruling-5 test that pins the old `()`. Converted, not weakened — see B-10 |
| `test_end_to_end.py` 29 errors + its failures | 29+ | **A miss in B-7's own order**, which named two writers of `method` and there are three. Now in B-7 |

**Two of those rows are this file's own orders being incomplete, found by executing them.** They
are recorded here rather than silently corrected, because the correction that matters is the
sweep and not the line — and because a round that reports only its final green number has
destroyed the evidence that its orders needed two passes.

**Nothing here is a reason to relax an order.** No red row is closed by lowering an assertion.

---

## Standing rules (unchanged; each is here because it was bent again)

1. **An omitted or malformed argument MUST NOT silently weaken a check.** This round it is
   bent by `SweepPolicy` (S-08: `budget="64"` raises out of a mint; `budget=0` and
   `budget=-3` are silently corrected; `grace_seconds=-1` disables the grace), and by
   `_lock_is_broken` reading a `taken_at` it never validates (S-01).
2. Real Ed25519 only. No fallbacks, no dev mode.
3. Every signature goes through `tags.py`. Closed member sets are enforced.
4. Canonical-in, normalize-out: never normalize a value that sits inside a signed object.
5. **No hardcoded paths. No hardcoded vector literals in code or tests.** This round that rule
   is under unusual pressure: `gfpr_key`, `policy_hash` and two fingerprints all move.
   **Not one of them may appear as a literal in `aida_id/` or `tests_v1/`.** They are read
   from `VECTORS.md` through the existing harness or they are not used.
6. **Do NOT touch anything under `id/identity/`.** The v0 suite stays at 56 passing.

**Fail closed by outcome, not by exception** (rounds 1 and 2, restated): `verify_card` and
`verify_response` return a verdict for every input; `verify_receipt`, `mint`, `floor_for`,
`verify_chain` raise. Do not convert one into the other. **A new one this round:**
`reconstruct_preimages` returns a tuple for every input, and F-05 is what that costs when the
empty tuple has to mean two different things.

---

## Rule 0 — an order names an example; you are responsible for the class

Three rounds have now produced the next round out of the previous round's own repair, and
round three did it twice more:

* Ruling 6(b) applied Rule 0 to the charter and counted a class at **two** sites. It has
  **three** (F-01) — and the third is the one that suppresses the signal.
* F8's "a cancel names a recovery a `rebind_requested` opened" was implemented as the sentence
  the finding wrote, against **one** of the charter's **two** openers of a `recovery_id`, and
  the artifact charter v1.2 added a member to `guardian_policy` to make constructible is now
  unconstructible (F-02).
* D-4 fixed a one-sided timestamp test in `card.py` step 8 and the sweep did not reach
  `store._lock_is_broken`, twenty lines from D-1's own repair (S-01).
* D-1 gave the lock's **release** an ownership token and left the **break** — the same act on
  the same file in the same function — with no proof at all (S-02).
* B-2's sweep of "unauthenticated entry points" reached the nonce store and the deny list and
  did not reach `door.admit` (S-09) or `claim.ClaimStore.sweep` (F-06).

Therefore, for **every** order below:

1. Fix the site named.
2. **Search the tree for the same shape.** The grep or the reading is part of the work.
3. Fix every other instance, or record in your report why an instance is genuinely different.
4. **Say in your report what the sweep found, including "nothing else".** A sweep with no
   reported result did not happen — and, as F-06 establishes, **a sweep whose reported result
   is a census that is wrong by one is worse than none**, because the next round reads it and
   does not look.

Each order carries a **Sweep** paragraph naming the class and the search that finds it. Where
I have run the sweep, its result is stated; you re-run it, because the tree changes under you.

---

## Ruling 7 — a lock's liveness is not decided by a clock two machines merely hope agrees

### The question

`store._lock_is_broken` decides whether a lock may be broken with one line:

```python
return time.time() - taken_at > stale_after
```

`taken_at` is the **wall clock of another process**, and the subtraction is against **this**
process's wall clock. `exclusive_lock` uses `time.monotonic()` for its own deadline forty
lines away, so the module already knows the two clocks are different objects.

Measured by the reviewer, by ageing a live holder's own `taken_at` by 61 s — byte for byte
what an NTP correction, a VM resume or a hypervisor catch-up produces:

```
trace = ['holder in', 'second writer in', 'second writer out', 'holder out']
LedgerStore.append(...) -> appended index 1 while another writer held the lock
```

Two writers computing `prev_hash` from one tip. That is the unrecoverable fork F-01 and F-02
were written to prevent, on an append-only structure, **with no attacker at all**. The same
lock serializes `TrustStore.apply`, `open_row`, `set_honor`, `Door.admit` and
`IssuerDirectory._check_pin`.

Three properties of the defect matter for the fix:

* **A forward step breaks every live lock in the deployment at the same instant.** It is not
  one unlucky lock; it is all of them, simultaneously, on the step.
* **A backward step makes every lock unbreakable**, because the age goes negative and the test
  is one-sided. D-4 fixed exactly this shape in `card.py` step 8 and D-1's own file did not
  get it. **These are not two bugs.** They are one bug — the subtraction — and a fix that adds
  a future-skew guard to the same subtraction fixes half of one bug and leaves the other half
  as an attack surface for anything that can nudge a clock forward.
* **The noisy-break guarantee is unreachable.** `exclusive_lock`'s docstring promises the
  caller "is told which lock it broke and what was in it"; `grep -rn "on_broken" aida_id/`
  returns **only `store.py`**. No caller passes one. That is `TagRow.signers` before D-2:
  written, never read.

### The ruling

**A lock's liveness is established by evidence the deciding process can itself produce, and
by nothing else. `time.time()` is never subtracted from a timestamp another process wrote.**

Two kinds of evidence qualify, in this order:

1. **An affirmative proof that the holding process is gone.** The lock record names the host
   and the pid **and a process start token** — a value that changes when a pid is reused. When
   the record names *this* host and the probe can answer, `pid absent` or
   `start token differs` is `DEAD`, and a `DEAD` lock is debris immediately, with no waiting
   and no clock. When the record names another host, or the platform probe is unavailable, the
   answer is `UNKNOWN` and this evidence is simply absent.
2. **The breaker's own monotonic observation of a byte-identical record.** A lock is stale
   only when *this process* has watched the lock file hold the same bytes for at least
   `stale_after` seconds on its own `time.monotonic()`. Monotonic clocks do not step. The
   observation accumulates in a process-global watch map keyed by lock path, so it survives
   across successive `exclusive_lock` calls and a caller keeps its 10 s acquire timeout while
   the deployment still reclaims an abandoned cross-host lock within `stale_after` of
   continuous contention. **Any change to the record's bytes resets the watch**, which is what
   makes it sound: a holder that released and a new holder that took the name produce
   different bytes, so no observation carries across an ownership change.

`taken_at` **stays in the record** and becomes what it should always have been: evidence for
an operator reading a broken lock, read by nothing that decides. The forward-step and
backward-step defects both disappear because the quantity that produced them is no longer
computed.

`on_broken` becomes **reachable**: `ledger._exclusive`, `trust._row_lock` / `_honors_lock` /
`_issuer_lock`, `door._membership_lock` and `issuers`' pin lock all pass one, and the default
handler records the break where an operator will find it. A guarantee no caller can exercise
is not a guarantee.

### What is rejected, and why

* **Adding a future-skew guard to the existing subtraction is rejected.** It closes the
  backward step and leaves the forward step, which is the one that was measured writing a
  block at a tip another writer held. The reviewer offers it as a *minimum*; a minimum that
  leaves the measured failure reachable is not a fix.
* **Shortening `STALE_LOCK_SECONDS` is rejected.** It trades the size of the window for the
  frequency of the wrong answer and decides nothing.
* **A refresher thread per held lock is rejected for this round.** It is the textbook lease
  and it is the right answer for a service; it is also a background thread inside a
  `contextmanager` that callers hold across `fsync`s and chain verification, and introducing a
  thread lifecycle into the one primitive every store linearizes on is a larger regression
  surface than the two mechanisms above, which need no threads. **Recorded as the successor
  design in the docstring, not smuggled in as a comment.**
* **Deleting the staleness path entirely is rejected.** It makes a crashed writer a permanent
  denial of service on that key, which is the defect the owner record was added to prevent.

### Sweep — the class

**Every comparison of a local clock against a timestamp another process, another host or a
filesystem wrote, used to decide liveness, ownership or authority** — as distinct from a
*validity window on a signed object*, where the charter fixes the rule and the skew. My sweep,
to be re-run:

| Site | Reads | Verdict |
|---|---|---|
| `store._lock_is_broken` | `time.time() - taken_at` | **this order** |
| `store.exclusive_lock`'s `debris` condition | `entry_is_older_than(lock_path, …)` — a filesystem mtime against `time.time()` | **this order**: the monotonic `unusable_since` watch beside it carries the identical argument and is immune; the mtime term goes |
| `store.entry_is_older_than` (sweep callers) | mtime vs `time.time()` | **housekeeping only** and its docstring says a misread costs one delayed sweep — correct as a sweep input, wrong as a lock input, hence the row above |
| `login._older_than` (alias), `receipts` grace, `claim` sweep | same | same; housekeeping, correct |
| `card.py` step 7 (`issued_at` / `expires_at`), step 8 (`resolved_at`) | signed / resolved values, charter-fixed ±skew, bounded on **both** sides since D-4 | correct |
| `ledger` `ts` monotonicity, `policy_in_force` | chain-internal, charter-fixed, no skew by charter v1.5 §9 | correct |
| `login._record` `issued_at` bound (B-3) | caller-supplied, bounded ±skew | correct |

Report every row you classify as benign and why.

---

## Ruling 8 — the break gets the proof the release already has

### The question

D-1 part 2 gave the release an ownership token, and it is exactly right:

```python
held = _lock_record(lock_path)
if held is UNREADABLE_LOCK or not isinstance(held, dict):  return False
if held.get("token") != token:                             return False
return _unlink_durably(lock_path)
```

Twenty lines above, in the same function, the acquire loop's recovery performs the same act
with no proof whatsoever:

```python
if stale or debris:
    _unlink_durably(lock_path)
```

It removes **whatever currently holds the name**, having established only that a record it
read one poll ago looked old, or that the file looked empty for a while. Same file, same
round, same class, one site fixed.

**It currently fails to cause harm only because of a Windows file-sharing rule.** Python opens
without `FILE_SHARE_DELETE`, so while the holder's descriptor is open the waiter's
`_unlink_durably` exhausts its hundred retries and gives up. On POSIX `unlink` succeeds on an
open file and the holder writes on into an orphaned inode with `create_exclusive` still
returning True. **AIDA OS ships on Arch Linux.** The reviewer's faithful POSIX model — and it
is *weaker* than what POSIX permits — measured:

```
trace = [('waiter in', 5.12), ('holder in', 7.02), ('holder out', 9.02), ('waiter out', 9.12)]
```

Two writers holding one store key for two seconds.

### The ruling

**A break re-proves, immediately before the unlink, the same fact the judgement was made on.**
There are exactly two judgements and each gets its own proof:

* **Stale** — the breaker read a record and judged its holder gone. The break is
  `_unlink_if_token(lock_path, token)` with the token **from that record**. This is
  `_release_own_lock` with its parameter renamed; **it is one function serving both sites**,
  which is the point: after this edit the release and the break cannot disagree, because
  there is nothing left to disagree.
* **Debris** — the breaker judged that the file holds nothing a live holder would have left.
  The break re-reads and unlinks only if `_lock_record` **still** returns the decided `None`
  (opened, and what came out was empty, not JSON, or not an object). The `UNREADABLE_LOCK`
  sentinel is not a decision and never authorizes an unlink, exactly as it does not for the
  release.

**The residual is stated, not hidden.** Neither construction is a compare-and-swap: a third
party can replace the file between the re-read and the `unlink`. What the ruling removes is
the *interval* — from "the whole poll cycle plus the grace" down to two adjacent syscalls —
and what it removes completely is the asymmetry, which is the defect. `store.py` gains a
docstring paragraph saying so, **and saying in terms that R-07's passing test owes its pass to
a Windows file-sharing rule and that this system ships on Arch Linux**, so a reader of a green
suite does not conclude R-07 is closed on every platform. A note that only exists in a review
file is a note; a note in the module is a control.

### Sweep — the class

**Read, decide, act — with no re-proof at the act.** My sweep, to be re-run:

| Site | Shape | Verdict |
|---|---|---|
| `store.exclusive_lock` break path | reads a record, unlinks whatever holds the name | **this order** |
| `store._release_own_lock` | reads, compares token, unlinks | already correct; becomes the shared primitive |
| `store.sweep_expiring_directory` | `expiry_of(path)` then `_remove_quietly(path)` | **same shape.** A record could be rewritten between the two. Bounded, because a store key is a digest of a token and the expiry is a signed member of that token (Ruling 10(a)) — so the value read and the value at the unlink cannot differ. **State that reason in the docstring or fix it**; do not leave it unexamined |
| `receipts.FileDenyList.is_denied` | reads the entry, then `_drop(path)` on expiry | same shape, same bound, same treatment |
| `store.quarantine` | `os.replace` — decision and act are one operation | correct, and it is the model |
| `issuers._check_pin` | reads pin, decides rollover, writes | inside `exclusive_lock` since C-3; correct |

---

## Ruling 9 — a refusal that reached no policy step carries no policy result

### The question

F-09's repair is right: a card alone is refused with `NEEDS_PROOF`, because a card is a public
document served by lookup and a copy of one is evidence of nothing. But `check_admission`
reaches that refusal having already run

```python
honor = trust_store.honor(issuer)
row   = trust_store.row(issuer, subject_ain)
```

and `refuse()` — the closure that builds **every** refusal — puts both on the result:

```python
trust=None if row is None else row.trust,
rank=None if row is None else row.rank,
```

Measured, on a byte-for-byte copy of a public card with `proof=None`, at a door that has never
seen the presenter:

```
decision='denied'  trust=9  rank='admiral'  honor='full'  stage='verified'
detail='no proof of key possession was presented'
```

**The door's private opinion of any holder is readable by anyone who can obtain that holder's
card** — no key, no signature, no nonce. `trust.py`'s own rationale for keeping labels local is
that a verifier's opinion of a person is not the issuer's to publish; a trust score is the same
kind of object and this publishes it. It is worse than the F-03 exception-string oracle round
one closed, because `todo` is documented as *"prose meant to be shown to a person verbatim"* —
a deployment is actively encouraged to render the object, and `trust`, `rank`, `honor` and
`stage` are public attributes beside it.

### The ruling

**A refusal that reached no policy step carries no policy result — and the way that is
guaranteed is that the policy inputs are not read yet.**

Filtering the four members out of `refuse()` is rejected as the fix. It leaves the reads on the
anonymous path, it leaves a closure one edit away from putting them back, and it does nothing
for the two store reads (and two `exclusive_lock` acquisitions) an anonymous caller is
currently driving. **The reads move below the gate.** After the edit:

* `honor` and `row` are computed **after** the presenter has bound themselves to the subject —
  that is, after `proof_failure` returned `None`, or after the `allow_card_only` +
  `claims_current_state` path has been satisfied.
* The refusals above that point are built by a **separate constructor** that has no access to
  them: `place_id`, `decision`, `todo`, `detail`, and the `issuer`/`ain` the presenter supplied
  in the document they themselves handed over. `stage`, `honor`, `trust` and `rank` are absent.
* `stage` is card content and is not secret; it is stripped anyway, so that the rule is one
  sentence with no exception a later reader has to remember. **Say that in the docstring** —
  the honest reason for the fourth member is uniformity, not confidentiality, and this project
  does not launder a tidiness argument as a security one.

This composes with Ruling 10(b): once the door refuses for want of proof **before** it verifies
the card, the unbound refusal knows nothing at all, and the disclosure becomes unconstructible
rather than filtered.

### Sweep — the class

**Every result object populated before the check that would justify it.** My sweep, to be
re-run:

| Object | Populated before | Verdict |
|---|---|---|
| `door.AdmissionResult` via `refuse()` | the proof gate | **this order** |
| `door.AdmissionResult` for `subject is None` | — | carries nothing; correct, and it is the model |
| `door.AdmissionResult` for `Admission.INVALID` (card failed) | — | carries `issuer`/`ain` from the presented document only; correct |
| `card.CardVerification.finish()` | populates `document`, `issuer`, `ain`, `issuer_key`, `active_devices` on **every** outcome, including a step-2 failure | **same shape, different content**: every member derives from the document the caller supplied or from a public issuer key. Not a disclosure. **Record the reasoning; do not "fix" it** — `checks` and `skipped` are the whole point of the type |
| `login.LoginResult` | `issuer`, `ain`, `device_id`, `stage`, `audience` on a failed login | all card- or request-derived; **no trust row, no rank**. Correct — and check it stays correct after C-6 |
| `receipts.ReceiptVerification` | — | `verify_receipt` raises rather than returning a failed verification, so the type only exists when it passed. Correct **and fragile**: see the note on `proof_failure` below |
| `claim` refusals | — | one exception type, one rendered string, no timing oracle (F-03, measured closed). Correct, and it is the standard |
| `AdmissionResult.summary()` / `__str__` | renders `detail` + `todo` | confirm it does not render `trust`/`rank`; it must not gain them |

**One observation the security review made and did not raise, folded in here because it is this
class:** `door.proof_failure` refuses a `LoginResult` whose `ok` is False and never asks the
`ReceiptVerification` branch whether the receipt verified. It is safe today only because
`verify_receipt` raises. That is the asymmetric-sibling shape that produced R-01, R-02 and
R-05. **Make it symmetric** — one line — and do not leave the safety resting on a neighbouring
module's choice of failure mode.

---

## Ruling 10 — work proportional to attacker-supplied input, performed before the cheapest rejection

### The question

Three measurements, all on paths an anonymous caller reaches with no credential of any kind:

| Finding | Cost | Site |
|---|---|---|
| S-03 | 118.1 ms per sweep at 20 000 entries; ≈5.9 µs/entry; saturates a core at ≈37 challenges/s | `store.sweep_expiring_directory` enumerates and **sorts the whole directory** before applying its budget |
| S-05 | 145.8 ms per anonymous door check on a copied card; 62.8 ms to reject a card with **no valid material at all** | `Door.check` runs the whole thirteen-step procedure before it asks for proof; steps 5 and 6 walk every key in `payload.devices`; nothing bounds how many there are |
| S-09 | 302 bytes and one `fsync` per refusal, unbounded | `Door.admit` journals every decision, refusals included |

R-04's repair took the constant down by an order of magnitude and **left the shape**. B-2's
acceptance was stated as a property — *the marginal cost of one anonymous request MUST NOT
depend on how many other anonymous requests are in flight* — and the property is the thing that
was not delivered.

### The ruling

**The cost of one anonymous request is a constant, or the entry point does not exist.** Three
mechanisms, and each is required:

**(a) A sweep's cost is its budget, not its directory.** `sweep_expiring_directory`'s flat
`os.scandir` + `names.sort()` is replaced by a **layout that makes the expired set findable
without enumeration**: records live in `root/<bucket>/<digest>.json`, where `<bucket>` is the
record's own `expires_at` truncated to a fixed window. A sweep then lists **bucket names**
— a set bounded by the retention horizon, never by the request rate — drops entries from
buckets whose whole window is past, and `rmdir`s an emptied bucket. Marginal cost: one
`scandir` of one bucket, `budget` entries, `O(1)` in the size of the store.

Lookup by token survives without an index and without a second file: a token has **exactly
one** `expires_at`, because `expires_at` is a member of the receipt's signed object under
`aida-id.v1.receipt` and of the nonce record the store itself wrote. So `is_denied(token)` and
`claim_once(token)` `stat` the ≤ `ceil(max_ttl / window) + 1` **live** buckets and no others.
**That reasoning is load-bearing and is pinned by a test**: a caller presenting one token with
two different `expires_at` values must not get two presentations.

`claim_once`'s exclusive-create single-use guarantee is unchanged *within* a bucket, and the
cross-bucket check above is what preserves it. `purge()` stays the operator's full unbudgeted
walk and stays unable to raise.

FIX-ORDERS-2 B-2 permitted exactly one edit to `test_an_expired_nonce_does_not_survive_the_next_mint`
— `glob` → `rglob` — "and you justify it in your report". **This is that layout change and this
paragraph is the justification.** Both B-2 acceptance tests pass unmodified otherwise.

**(b) The expensive work gets a ceiling that is not the byte cap, and the door stops doing it
for strangers.** Two independent edits:

1. **A count bound.** `payload.devices` and `payload.channels` get `max_devices` /
   `max_channels` keyword arguments on `verify_card`, defaulted, checked **first inside step
   5** before any member walking, and enforced in `mint` as well. `MAX_CARD_BYTES` alone bounds
   the work only by the cheapest possible entry, which is how 60 KB bought 63 ms.
   `payload.agreements` does not exist in this tree — S-05 names it and `PAYLOAD_MEMBERS` has
   eleven members and no such one. **Report that rather than inventing the member.**
2. **The door asks for proof before it verifies.** `Door.check` and `check_admission` hoist the
   `proof is None and not place.allow_card_only` refusal **above** `verify_for` and above the
   membership lookup. This is the fix for the measured 145.8 ms, and it is the same edit as
   Ruling 9: a refusal that ran no step can disclose nothing, because there is nothing to
   disclose.

**The charter's step order is NOT touched, and this is the part to get right.** §4.12 fixes
thirteen steps in one order and step 9 is the envelope signature; issuer-key resolution is
step 8 precisely so that a signature is never checked against a key the verifier has not yet
decided it trusts. **Moving step 9 above steps 5 and 6 is non-conformant**, it would break the
one property the ordering exists for, and it is rejected. The reviewer's second suggestion —
"check the envelope signature before the per-device work" — is the correct instinct applied to
the wrong layer: the layer that may refuse early is the **door's admission policy**, which the
specification does not order, and that is where it goes.

**The residual is stated.** After the count bound a *genuine* 64-device card still costs
≈27 ms of steps 5–6 to a caller who supplies a valid proof. That is bounded, it is charged to
an authenticated party, and it is not closed by this round. Say so; do not claim a constant
you did not deliver.

**(c) An audit trail an anonymous party writes to is not an audit trail.** `Door.admit`
journals a decision only where a decision was made: `ADMITTED`, `MUTED`, and any refusal that
reached the policy evaluation. A refusal that reached no policy step — no card, no proof, card
invalid — is **counted, not written**, and `Door` exposes the count so an operator can see that
refusals are happening. After this edit every journal row corresponds to a presentation that
carried a valid proof of key possession, so the journal's growth is bounded by authenticated
use and **needs no rotation** — which is a stronger statement than adding one, and it is why no
rotation is ordered.

### Sweep — the class

**An entry point reachable without authentication whose work is a function of input the caller
chooses, or of state other unauthenticated callers created.** Walk every one and report the
per-request cost:

| Entry point | Walks / scales with | Verdict |
|---|---|---|
| `login.challenge` → `NonceStore.mint` | the nonce directory | **A-9 / D-9** |
| `receipts.verify_receipt` → `FileDenyList._write` | the deny directory, plus up to 64 record opens via `expiry_of` | **A-9 / D-9** — the twin, and it is not enough to fix the nonce store |
| `claim.mint_code` → `_refuse_if_slot_taken` → `sweep` → `_sweepable_accounts` | **re-lists and re-sorts the whole `accounts` directory on every budgeted call** — the identical mechanism, in the sweep FIX-ORDERS-2 said did not exist (F-06) | **D-10** |
| `card.verify_card` | `payload.devices`, unbounded | **C-7** |
| `door.Door.check` / `check_admission` | the full procedure + a membership read + two trust-store reads, before proof | **C-6** |
| `door.Door.admit` → `_journal` | one `fsync` per refusal, unbounded | **C-9** |
| `claim.phase_one` / `phase_two` | uniform in type, string and timing (F-03, measured) | correct; confirm the sweep edit does not disturb it |
| `login.verify_response` | one nonce record, bounded | correct |
| `store._SWEEP_CURSORS` | a module global keyed by directory string, never pruned; 300 sweeps of 300 directories leave 300 entries | **process state that only grows.** Bound it in A-9 while you are in the file — the bucket layout gives you a natural key set — or state why not |

---

## Ruling 11 — the unverifiable-quorum class has three sites, and the third suppresses the signal

### The question

Ruling 6(b) named the class and counted it at two. `rebind_cancelled` with
`actor_class: "guardian"` is the third, and it is bound by **nothing at all**:

```python
def _state_rebind_cancelled(block, detail, holder, state, position):
    _opened_at, requested_at = _close_recovery(detail, state, position)
    if detail["actor_class"] != "device":
        return
    ...
```

The `device` branch below that line is properly constrained — the actor must be an unrevoked
device the chain introduced, and it must not have been attested after the request. The
`guardian` branch returns before any of it. Measured by the reviewer:

```
ONE self-minted 'guardian' veto -> ACCEPTED
   unverified: ('4.cancel_sig',)   open_recoveries: ()   unresolved_recoveries at +30d: ()
same veto, on a chain that has published NO guardian_policy at all -> ACCEPTED
```

Two things separate this from "another instance of a known residual".

1. **It suppresses the only signal the charter says a third party has.**
   `unresolved_recoveries`' own docstring is *"the whole of what a third party reading the
   chain can see about a stalled recovery"*, and charter §12.3 R13 leans on
   `rebind_requested` being visible from request time. A fabricated guardian veto makes a
   stalled recovery read as **resolved**, so the function returns `()`. The compensating
   control survives as prose; the machine-readable predicate the charter defines for it does
   not.
2. **It is a denial primitive the issuer holds unilaterally**, at one keypair per veto, on a
   chain that need never have published a guardian policy.

And note what the reviewer emphasises: this branch is not merely missing the *membership*
check that cannot be performed. It is missing **the policy-in-force rule that Rulings 3 and 4
established, that the other two sites enforce today, and that is implementable here in three
lines**. A guardians-authority act on a chain with no published guardian set asserts approval
by a set that provably does not exist — which is N1's own argument, unanswered on this branch.

### The ruling

**The checkable half goes into the code. The unclosable half goes into `PENDING-FIXES.md`
under P6d, by name, together with its consequence.**

Checkable: on the `guardian` branch of `_state_rebind_cancelled`, and **before**
`_close_recovery` takes effect, `state.policy_in_force(block["ts"])` MUST be non-`None`, with
the same `ChainError` shape, the same rule constant and the same message family as
`_state_rebind`'s. Same predicate, same no-skew boundary, same charter citation.

Unclosable: whether the entries came from the committed set. That is charter §10 P6d part 4's
own sentence and no code in this tree may say more. It goes to `PENDING-FIXES.md` P6d
**addendum four** with the `unresolved_recoveries` consequence stated in terms, because
nothing states it today — not the charter, not P6d, not the docstring of the function it
silences.

### What is rejected

* **Requiring guardian keys here is rejected**, for the reason it is rejected everywhere: v1
  publishes none. Every guardian signature keeps landing in `ChainVerdict.unverified`.
* **Refusing a guardian veto outright is rejected.** Charter §10 gives a guardian the veto and
  an implementation may not delete an authority the charter grants.
* **Treating a guardian veto as suspensive (the device rule) is rejected.** §10 makes the
  asymmetry deliberate: a guardian veto cancels, a device veto suspends. Do not smooth it.

### Sweep — the class

**Every branch of a conditional handler that reaches a state change its sibling branches are
constrained out of.** `grep -n "_STATE_RULES" -A 15 ledger.py`, and for each of the eight
handlers read **every** branch and ask what constrains it — not what constrains the branch a
test exercises. FIX-ORDERS-2 A-1 ran this sweep and reported `rebind_cancelled`'s guardian
branch as *"correctly unconstrained"* because it reaches only `_close_recovery`, "which is not
a device-state change". **That reasoning is the defect**: closing a recovery is a state change,
and it is the state change the charter's own detection story reads. Re-run the sweep with the
question restated as *what does this branch change, and who could have written it* — and
report the answer for all eight.

---

## Ruling 12 — a controlled vocabulary the code does not control is not a vocabulary, and the sweep runs charter → code

### The question

§10.4: *"`method` is a controlled vocabulary. v1 defines exactly one value,
`guardian_recovery`. No other value exists, and in particular no enrollment or channel value is
definable."* §10.6's disjoint-evidence argument leans on it in terms: *"`method` has no value a
channel could ever write."*

`EVENTS["rebind"].enums` is `{}` and `_DETAIL_TYPES["method"]` is `_text`. Measured:
`guardian_recovery`, `guardians`, `channel_recovery`, `claim_code`, `enrollment` and
`ANYTHING AT ALL` are all ACCEPTED; only `""` is refused, by the non-empty-string check that
is all there is.

**The proof that this bites is inside the package.** `demo.py:596` writes
`"method": "guardians"` into the worked example's rebind block while
`tests_v1/test_ledger.py` writes `"guardian_recovery"`, and **both verify**. One of them is
non-conforming and nothing in the tree can say which.

Nothing is forged — `pop_sig`, `binding_sig`, the quorum count and the policy binding are all
still checked — so this is auditability, not takeover. But §10.7's detection story reads
`method` as the record of *which* recovery path executed, and a chain recording
`method: "channel_recovery"` on a guardian recovery is a record the chain contradicts. That is
the class `verify_chain` rejects for `device_added`, `device_revoked`, `rebind_cancelled` and,
since N4, `login`.

### The ruling

`enums={"method": frozenset({"guardian_recovery"})}` on the `rebind` row. `demo.py:596`
corrects to `guardian_recovery`.

**And the closed-set sweep is re-run in the charter → code direction.** A-4's sweep table was a
table of *the enums the code already has*, walked outward to the charter. A closed set the
specification declares and the code never made an enum **is invisible to a sweep run in that
direction**, by construction, and this is what it missed. The sweep the code owes is: walk the
specification's declared vocabularies, and for each ask *which enum enforces it*.

**I ran it. Two divergences, and neither is findable from the code side:**

| Charter site | Declared vocabulary | Code | Verdict |
|---|---|---|---|
| §9.5 | eleven `event` strings, closed | `_LEDGER_ROWS` (11) | agree |
| §8.2.3 | three keychain events, closed | `_KEYCHAIN_ROWS` (3) | agree |
| §3.1 | **eighteen** signature tags | `tags._ROWS` = **17** | **DIVERGES — Ruling 13** |
| §3.2 | **five** domain labels | `tags._LABEL_ROWS` = **3** | **DIVERGES — Ruling 13** |
| §9.5 | `authority` ∈ {`root`, `issuer`} | `device_revoked.enums` | agree |
| §9.5 | `reason`, four values | `_REVOKE_REASONS` | agree |
| §10.5.3 | `actor_class` ∈ {`device`, `guardian`} | `rebind_cancelled.enums` | agree |
| §8.2.1 | `status` ∈ {`active`, `retired`, `revoked`} | `KEY_STATUSES` | agree |
| §4 | `alg` ∈ {`ed25519`} | `card.ALGORITHMS`, keychain `enums` | agree |
| §1 | `stage` ∈ {`verified`, `real`}; non-stages {`guest`, `local`} | `card.STAGES` / `NON_STAGES` | agree |
| §1 | `kind` ∈ {`human`, `agent`} | `card.KINDS` | agree |
| §8 | honor ∈ {`full`, `provisional`, `none`} | `card.HONORS` | agree |
| §7.6 | `rank`, four values, `"user"` MUST NOT appear | `receipts.RANKS` | agree |
| **§10.4** | **`method` ∈ {`guardian_recovery`}** | **no enum** | **DIVERGES — this order** |
| **§8.5** | **`granted_by` is `"automatic"` or a keyed 128-bit actor tag — never an AIN, a fingerprint or a channel handle** | **`_text`: any string** | **DIVERGES — Ruling 13 / B-11** |
| §7.11 | error `reason`, closed set | this library serves no HTTP surface | out of scope; recorded so the next round does not re-derive it |

Re-run the table after landing. **The table is the disposition file, not a memory** — and it is
now keyed on the charter, which is the direction that finds things.

---

## Ruling 13 — how far v1.6 is closed this round, and what is honestly deferred

### The question

`DECISIONS.md` declares **Version 1.6**; `docs/pim/v1-implementation-status.md` declares the
tree *"against charter v1.5"*. The tree is honest about which charter it implements and a
conformance review still has to read it against the charter that exists. The gap has four
items, three with a code surface.

### The ruling — closed this round

**1. The registry moves to eighteen signature tags and five domain labels.** `aida-id.v1.withdrawal`
(§9.13), `aida-id.v1.gfpr` (§4.11) and `aida-id.v1.actor` (§8.5) are registered.
Charter §3.1 is explicit that *"every site stating them moves in the same round"*, so
`tags.py`'s module docstring, `test_tags.py:50`'s name **and** its assertion,
`docs/pim/v1-implementation-status.md` (three sites: `:273`, `:460`, `:556`) and
`id/aida_id/README.md` all move together or the order is not landed. A published count that
moves in one file and not another is the defect §0.5 exists to catch, reproduced inside our own
repair.

**2. The keyed guardian fingerprint (GFPR) — and it is not deferrable.**

```
GFPR(k, K) = first 125 bits of HMAC-SHA256(k, UTF8("aida-id.v1.gfpr") || 0x00 || raw 32 key bytes)
```

rendered identically to `FPR`: 25 Crockford base32 characters, five groups of five, 29
characters. Exactly two members change construction — `rebind.detail.guardian_sigs[].fpr`, and
`rebind_cancelled.detail.actor_fpr` when `actor_class` is `guardian`. **Every other
fingerprint in the specification is unchanged**, and `aida-id.v1.fpr` stays exactly as it is
for `issuer_key_id`, `device_id`, `revoked_by`, `old_root_fpr` and a device-class `actor_fpr`.

This is the item the whole round turns on, for a reason no review states: **the published
vectors have already moved.** `VECTORS.md` is at v1.6, `policy_hash` is `077127ee…`, the
guardian fingerprint is the keyed value, `gfpr_key` is published in §0.4 and V11, and our two
red tests are the tree meeting that. **The GFPR lands or the suite stays red.** F-04's
"no published vector is violated" was true when it was written and is false now.

**3. The withdrawal notice, and above all its pin rule.** The tag, the four-member closed
signed object `{ain, issuer, issuer_key_id, withdrawn_at}`, a builder, a verifier under §8.2.1.1's
window rule and §9.3's status rule, and — the part that matters — the **discipline**:
on a valid notice for `(issuer, ain)` a verifier **MUST** discard its pinned checkpoint,
**MUST NOT** treat the subsequent absence, shortening or disappearance of that chain as a fork
or a rollback, **MUST NOT** re-pin on any later chain for that AIN and MUST alarm if one
appears, and **MUST NOT** complete a login for that pair thereafter.

`grep -rn "withdraw" aida_id/` returns one unrelated test fetcher. **A verifier built on this
library today reads a lawful erasure as issuer misbehaviour and fires a fork alarm — which is
precisely the defect §9.13 was added to fix.** A normative MUST with no code behind it is the
one category §0.5 exists to catch, and it is the item on this list an operator feels.

**4. `method`'s enum** (Ruling 12) and **`granted_by`'s refusal** (below).

### The ruling — deferred, with the reason said out loud

**§8.5's keyed `granted_by` actor tag is split, and only half lands.**

* **Lands now: the refusal.** `granted_by` MUST be the reserved literal `"automatic"` or a
  base64url-nopad 128-bit tag. An AIN, a fingerprint or a channel handle is refused — which is
  exactly what the paper's own generator assertion **[A18]** enforces on its side. The
  refusal costs nothing, it stops a non-conforming block being written, and it is the half that
  protects a third party who is not the subject of the record.
* **Defers: the `actor_key` lifecycle.** Generating a ≥256-bit per-issuer secret, giving it a
  place in `StoreLayout`, and specifying what happens on rotation (charter §9.13: an issuer that
  rotates it anyway MUST treat pre- and post-rotation tags as distinct actors) is a new secret in
  the store with its own storage and migration contract. It moves **no published literal** —
  the chain's only `trust_event` carries `"automatic"`, and `VECTORS.md` says so in terms — so
  nothing is red while it waits. **It is a deferral and it is disclosed as one** (§0.5: there is
  no third state), in `docs/pim/v1-implementation-status.md`, named.

**No code surface, therefore not this round:** §12.2's observer adversary, the onion prior-art
correction (CA/Browser Forum Ballot 144 / ACME `onion-csr-01`), and §0.6's front matter. The
implementation's own prose must nevertheless not claim onion-proof novelty; check `README.md`
and the module docstrings and report.

### Sequencing — what must be ordered, and why

1. **`VECTORS.md`'s regeneration is not in flight. It is done.** Do not wait on it, do not
   "expect it to settle", and do not report a green gate that excludes the two red tests.
2. **`tags.py` + `keys.py` land first** (D-7, D-8): the registry rows and the GFPR primitive.
   `ledger.py` (B-9) consumes them the same day. Splitting them leaves the tree with a chain
   the verifier cannot resolve and a row naming a label no call site can produce.
3. **No literal.** `gfpr_key`, `policy_hash`, `J3ZQX-…` and `077127ee…` are read from
   `VECTORS.md` through the existing harness. Standing rule 5 is not relaxed because a value is
   inconvenient to obtain; if the harness cannot reach §0.4's MAC-key table, **extend the
   harness** and say so in the report.
4. **`store.py` (Cluster A) lands before `login.py` / `receipts.py` / `claim.py`** (D-9, D-10,
   D-11), which consume its bucket primitives — the same discipline as E-0 last round.
5. `door.py` and `card.py` (Cluster C) consume only `store.py` and land last.
6. **The gate reports real counts.** The number will move as tests convert; report what pytest
   printed, not what this file predicted.

---

## Ruling 14 — a `recovery_id` has two openers, and the veto the charter calls the one bullet has no artifact

### The question

Charter §10 (v1.2): *"§10.3.2 lets any existing guardian or unrevoked device cancel a pending
policy change by the mechanism of §10.5.3; that mechanism is a `.cancel` statement scoped to a
`recovery_id`, and a pending policy had none — so **the one bullet that stops 'steal the
phrase, quietly swap in your own guardians' had no conforming artifact behind it.** The issuer
therefore mints a `recovery_id` for a pending policy publication as it does for a pending
rebind, and records it in the `guardian_policy` block."*

The member is REQUIRED on the row, is stored on `GuardianPolicy`, and **is read by nothing**.
`state.open_recoveries` is populated by `_state_rebind_requested` alone. Measured:

```
device veto of a PENDING POLICY  -> ChainError: recovery 'policy-1' was never opened
                                    by a rebind_requested block
guardian veto of the same        -> identical refusal
```

Both forms refused, so the control has no conforming artifact in this implementation — which
is the exact condition charter v1.2 amended the schema to remove. A vetoed policy also comes
into force anyway, because `state.policies` is append-only and nothing can reference it.

This is F8's repair applied to **one** of the charter's **two** openers. The finding, the
order and the regression test all said *"a `rebind_cancelled` naming a `recovery_id` that no
`rebind_requested` ever opened"*, and the code implemented that sentence literally. The other
opener is in the charter, one member away, on the row this same round extended.

### The ruling

**`state.open_recoveries` holds openers of both kinds, and a closer must name the kind it
closes.**

* `_state_guardian_policy` registers its `recovery_id` as a **policy** opener, at its own
  index, carrying the block's `ts` as the request instant and the policy's `effective_at`.
* `_state_rebind_cancelled` closes **either** kind, because §10.3.2 gives the veto over both.
* `_state_rebind` closes a **recovery** opener only. A `rebind` naming a policy's `recovery_id`
  is a `ChainError` — it would otherwise close a policy opener and rotate the root key.
* **A cancelled policy never comes into force.** `state.policies` stays append-only; the
  `GuardianPolicy` is marked cancelled and `policy_in_force` skips it. Append-only is a
  property worth keeping and there is no reason to spend it here.
* **A veto lands only while the policy is pending.** Closing a policy opener requires the
  cancel block's `ts` to be strictly before that policy's `effective_at`; an already-effective
  policy is not pending and its veto is refused.
* **`policy_seq` does not roll back on a cancel.** The charter's rule is that publication of a
  policy whose `policy_seq` is not greater than the current one is rejected; a cancelled policy
  still consumed its sequence number, and the holder republishes higher. Pin it with a test —
  a rollback would hand the phrase thief the race §10 says supersession loses.
* The device-branch veto-standing check (*a device attested after the request MUST NOT veto*)
  uses the opener's **request instant**: `detail["requested_at"]` for a rebind, the block's
  `ts` for a policy publication — not `effective_at`, which is when it takes effect and not
  when it was asked for.
* `_state_rebind_requested`'s duplicate-id refusal now covers both namespaces for free, so the
  two cannot collide.

`unresolved_recoveries` continues to read `rebind_requested` alone, so a policy opener never
appears there. Confirm it and say so.

---

## Ruling 15 — two minor rulings that are the same defect as two major ones

**(a) `reconstruct_preimages` returns `()` for a block the rules forbid (F-05).**
It is a **public export**, documented as the primitive by which *"a third party holding only
the block can perform the check"*. Handed a `device_revoked` block carrying `authority:
"guardians"` and a `guardian_sigs` array — the exact block N1 attacked and Ruling 5 deleted —
it returns `()`: *nothing to verify*, not *this is not a block*. `verify_chain` and
`detail_conforms` both refuse it. It is masked in-tree only because `detail_conforms` calls
`check_detail_members` first.

**Ruling: it refuses.** The row's enum and member checks run before any builder does. The
alternative the reviewer offers — document the precondition and name the function that
establishes it — is rejected: this is F-09's shape (*an omitted validation step silently
turning "refused" into "nothing to check"*) on a function whose whole documented purpose is to
be used by an auditor or a mirror **on its own**. A precondition that must be satisfied by a
caller outside this package is not a precondition, it is a hazard.

The advisory (`issuer`) branch keeps returning `()` and that stays correct: the row names no
signature there, and "this block names no holder signature" is a different answer from "this
is not a block". **Say which is which in the docstring**, because after this edit the empty
tuple has exactly one meaning and it is worth naming.

*Sweep — the class: a public export that answers neutrally where every other entry point
refuses.* `unresolved_recoveries` returning `()` is the other instance and it is Ruling 11's
suppression. `door.check_admission(subject=None)` → DENIED and `card.verify_card` recording
SKIPPED rather than passing are both correct and are the model. Report the walk.

**(b) A census that is wrong by one is worse than none (F-06).**
`FIX-ORDERS-2` Part II, Cluster B: *"every automatic directory sweep in the package … Both
stores satisfy all three today. **No third sweep exists**."* There is a third:
`claim.ClaimStore._sweepable_accounts` / `sweep` (`claim.py:1190`, `:1241`), which runs inside
`_refuse_if_slot_taken` inside `mint_code` — an entry point B-2 itself names.

The sweep is **correct** on all three of Part II's properties — budget, resume cursor, skip
rather than delete, `AidaIdError` caught around `duration_seconds` — arrived at by its author's
own reading of R-03's class rather than by an order, which is the discipline working. It is
**not** correct on Ruling 10(a): it re-lists and re-sorts the whole `accounts` directory on
every budgeted call, exactly as `sweep_expiring_directory` does, and the same fix closes both.

**Ruling: the census is corrected here, by name, in the file the next round will read.**
`FIX-ORDERS-2` Part II Cluster B's sentence is superseded by this paragraph. **There are three
automatic directory sweeps** — `login.FileNonceStore`, `receipts.FileDenyList`, and
`claim.ClaimStore` — and every one of them inherits the bucket rule of A-9 or states why it
cannot. A fourth inherits all four properties or it is not landed.

---

## API change declaration

Every fixer implements against this section. Nothing here may be varied without changing this
file first. Landing order is Ruling 13 §Sequencing: **D-7/D-8 (`tags.py`, `keys.py`) → A
(`store.py`) → B (`ledger.py`) → D-9…D-12 → C**.

**`keys.py` is in Cluster D and the brief did not name it.** `tags.py` and `keys.py` are one
edit — the label row and the construction that uses it — exactly as E-4 was last round.
Splitting them leaves a registered label no function can compute. This is Rule 0 applied to
the cluster list: the brief named the file the finding landed in, and the class is the pair.

### E-6 — `tags.py`: three rows, and every published count

```python
TAG_WITHDRAWAL = "aida-id.v1.withdrawal"          # NEW, the eighteenth tag
LABEL_GFPR     = "aida-id.v1.gfpr"                # NEW, keyed
LABEL_ACTOR    = "aida-id.v1.actor"               # NEW, keyed

# _ROWS gains, in charter order (last):
TagRow(
    tag=TAG_WITHDRAWAL,
    signers=(Signer.ISSUER_KEY,),
    members=("ain", "issuer", "issuer_key_id", "withdrawn_at"),
    purpose="a lawful erasure, so a verifier drops its pin instead of reading a fork",
    section="9.13",
)

# _LABEL_ROWS gains two, each recording that it is KEYED and under whose key.
```

`REGISTRY` reports **18**; `DOMAIN_LABELS` reports **5**. The module docstring's opening
sentence moves in the same commit.

### E-7 — `keys.py`: the keyed fingerprint, beside the unkeyed one

```python
GFPR_BITS = FPR_BITS        # 125, unchanged: same rendering, same 29 characters

def guardian_fingerprint(gfpr_key: bytes | str, public_key: str) -> str:
    """GFPR(k, K) -- charter v1.6 section 4.11. HMAC-SHA256 under the policy's
    `gfpr_key`, over `label_preimage(LABEL_GFPR, raw 32 key bytes)`, first 125
    bits, rendered exactly as `fingerprint` renders.

    Used in exactly two places and nowhere else: `rebind.detail.guardian_sigs[].fpr`
    and a guardian-class `rebind_cancelled.detail.actor_fpr`. `fingerprint` is
    unchanged and stays correct for every other member -- a label is added rather
    than a mode bolted onto the existing one, because one label covering a keyed
    and an unkeyed construction is the same defect as one tag covering two
    message shapes."""
```

`gfpr_key` is required, ≥32 bytes, refused otherwise with a typed error. It MUST NOT be
derivable from a root key or a recovery seed; the code cannot check that and **the docstring
says so rather than implying a check**.

### E-8 — `store.py`: the lock, and the bucketed sweep

```python
LOCK_WATCH_SECONDS: float = STALE_LOCK_SECONDS
"""How long ONE process must watch a byte-identical lock record, on its own
monotonic clock, before it may call that lock stale. Never a wall clock."""

def process_identity() -> dict[str, Any]:
    """`{"host": ..., "pid": ..., "start": ...}` for this process.
    `start` is a monotonic, boot-relative process start token, or None where the
    platform cannot supply one -- in which case liveness is UNKNOWN, never DEAD."""

def holder_liveness(record: Mapping[str, Any]) -> str:
    """"alive" | "dead" | "unknown". "dead" requires the record to name THIS host
    and the probe to answer; a pid whose start token differs is a reused pid and
    is dead. Anything else is "unknown" and the caller falls back to observation."""

def _unlink_if_token(lock_path: Path, token: str) -> bool: ...   # was _release_own_lock
def _unlink_if_unusable(lock_path: Path) -> bool: ...            # the debris twin

# exclusive_lock: signature unchanged. `stale_after` keeps its name and now means
# "how long this process must WATCH", not "how old the foreign timestamp may be".

BUCKET_WINDOW_SECONDS: int = 3600
def expiry_bucket(expires_at: str) -> str: ...
def live_buckets(now: str, max_ttl_seconds: int) -> tuple[str, ...]: ...
def sweep_expiring_buckets(
    root: Path, *, now: str, max_ttl_seconds: int,
    keep: Path | None = None, policy: SweepPolicy = SweepPolicy(),
) -> tuple[int, int]:
    """Drop whole expired buckets and budgeted entries from the oldest live one.
    Cost is O(buckets + budget) and buckets are bounded by the retention horizon,
    never by the request rate. Never raises. Unreadable entries are quarantined
    outside the grace and left alone inside it, exactly as before."""

@dataclass(frozen=True)
class SweepPolicy:
    grace_seconds: float = MINT_GRACE_SECONDS
    budget: int = SWEEP_BUDGET
    def __post_init__(self) -> None: ...   # S-08: typed, and refused, not repaired

_NOT_A_RECORD_SUFFIXES  # loses nothing; `purge_quarantined` is the new reader
def purge_quarantined(root: Path, *, older_than_seconds: float) -> int: ...
```

`sweep_expiring_directory` **stays** for one release as a thin wrapper over the bucketed form
so no caller breaks mid-landing, marked superseded, and is removed by the integrator once
`login`, `receipts` and `claim` are on the new primitive. Do not leave two sweeps.

### E-9 — `ledger.py`

```python
@dataclass(frozen=True)
class GuardianPolicy:
    # ... existing members unchanged, in their existing order ...
    cancelled_at_index: int | None = None      # NEW; policy_in_force skips a cancelled policy

@dataclass(frozen=True)
class WithdrawalNotice:                        # NEW, exported
    ain: str; issuer: str; issuer_key_id: str; withdrawn_at: str; sig: str

def withdrawal_statement(*, ain, issuer, issuer_key_id, withdrawn_at) -> dict[str, Any]: ...
def sign_withdrawal(issuer_key, statement) -> str: ...
def verify_withdrawal(document, *, key_set, now=None) -> WithdrawalNotice: ...
    # raises; window rule + status rule + key reachable from the pin, per section 9.13

class HolderKeys:
    gfpr_key: bytes | None = None              # NEW: the in-force policy's, when a caller has it
    def learn_guardian(self, public_key: str, gfpr_key: bytes) -> str: ...   # indexes under GFPR

class PinStore:                                 # the CHECKPOINT pin, not issuers.PinStore
    def withdraw(self, issuer: str, ain: str, notice: WithdrawalNotice) -> None: ...
    def is_withdrawn(self, issuer: str, ain: str) -> bool: ...
```

`_ChainState.open_recoveries` values gain a kind discriminator (Ruling 14). `_close_recovery`
takes the kind it expects. `ChainVerdict` is unchanged.

### E-10 — `door.py`

No public signature changes. `check_admission` gains an internal unbound-refusal constructor;
`Door` gains a read-only `refusals` counter. `AdmissionResult`'s members are unchanged — what
changes is which of them a pre-policy refusal populates.

### E-11 — `card.py`

```python
MAX_DEVICES: int = 64
MAX_CHANNELS: int = 32
def verify_card(..., max_devices: int = MAX_DEVICES, max_channels: int = MAX_CHANNELS) -> CardVerification: ...
def mint(...) -> dict[str, Any]: ...   # same signature; refuses over the caps, over
                                       # MAX_CARD_BYTES canonicalized, and on a repeated device id
```

**These are implementation limits, not charter values, and they are keyword-overridable and
documented as such.** The specification fixes a byte cap and no count cap; that gap is recorded
in `PENDING-FIXES.md` (see the end of this file) rather than papered over with a number the
paper never chose.

### E-12 — nothing else changes

No new ledger event (the vocabulary stays at **eleven**; §9.13 is explicit that a withdrawal is
**not** a tombstone block). No new endpoint — the notice is published at the existing checkpoint
path. No new `Outcome` member. No change to any vector, which are already regenerated and are
the target, not the output.

---

## Cluster A — `store.py`

Owns `id/aida_id/store.py`. Nothing else. Lands after D-7/D-8, before Clusters B, C and the rest
of D.

### A-7 — MAJOR. A wall-clock step breaks every live lock in the deployment (S-01)

**File:** `store.py:553-565` (`_lock_is_broken`), `:665`, `:678-698`.

**Defect.** `time.time() - taken_at > stale_after`, where `taken_at` is another process's wall
clock. Measured: a live holder's `taken_at` aged by 61 s produced
`['holder in', 'second writer in', 'second writer out', 'holder out']` and
`LedgerStore.append(...) -> appended index 1 while another writer held the lock`. The backward
step is the same subtraction and makes locks unbreakable. `on_broken` has no caller in the
package.

**Required behaviour — implement Ruling 7.**

1. The lock record becomes `{"pid", "host", "start", "taken_at", "token"}`. `taken_at` stays an
   int (`jcs.canonicalize` refuses floats) and is **evidence only**: no code path may read it to
   decide anything. Put that sentence in the record's own docstring.
2. `holder_liveness(record)` → `"dead"` only on an affirmative probe of **this** host; `"alive"`
   when the probe says the process is there with the recorded start token; `"unknown"` for a
   foreign host or an unavailable probe. The probe degrades to `"unknown"`; it never raises and
   never guesses.
3. `_lock_is_broken` is **deleted**. Staleness is decided in the acquire loop from
   `_LOCK_WATCH[str(lock_path)] = (first_seen_monotonic, record_bytes)`: a lock is stale when
   the bytes have been identical for `LOCK_WATCH_SECONDS` on `time.monotonic()`, or when
   liveness is `"dead"`. **Any change in the bytes resets the watch entry.** Acquiring the lock
   clears it.
4. The `debris` condition keeps `unusable`/`unusable_since` and **loses**
   `entry_is_older_than(lock_path, MINT_GRACE_SECONDS)`: a filesystem mtime is a foreign
   timestamp and the monotonic watch beside it makes the same argument without one.
5. `on_broken` is passed by every in-tree caller (Cluster B and Cluster C do their own files;
   `store.py` provides the default handler and the docstring stops promising something no
   caller exercises).
6. The refresher-lease successor design goes in the docstring, named as the successor, with the
   reason it is not this round.

**Sweep.** Ruling 7's table. Re-run `grep -rn "time.time()" aida_id/` and classify every hit as
*housekeeping*, *charter-governed validity window*, or *liveness/authority decision*. Report all
three lists, including "nothing else".

**Regression tests** (`tests_v1/test_security_findings.py`, `tests_v1/test_store.py`) — the
first exists and **I watched it fail**:

* `test_a_clock_step_does_not_break_a_lock_someone_is_holding` — un-xfail. **Watched failing**
  (`--runxfail`, 2026-08-06).
* `test_a_backward_clock_step_does_not_make_a_lock_unbreakable` — NEW. A lock whose `taken_at`
  is an hour in the future is still reclaimable by observation. Watch it fail: today the
  negative age makes it permanent.
* `test_a_broken_lock_is_reported_to_its_caller` — NEW. `on_broken` fires with the path and the
  record from `ledger._exclusive`. Watch it fail: no caller passes one today.

### A-8 — MAJOR. The break unlinks a lock it never proved was debris (S-02)

**File:** `store.py:568-586`, `:692-693`.

**Defect.** `if stale or debris: _unlink_durably(lock_path)` — no ownership proof, while the
release twenty lines below has one. The mitigation is a Windows file-sharing rule; on POSIX the
reviewer's faithful model produced two writers holding one key for two seconds.

**Required behaviour — implement Ruling 8.** `_release_own_lock` becomes `_unlink_if_token` and
serves **both** sites. The debris path gets `_unlink_if_unusable`, which re-reads and requires
the decided `None`. `UNREADABLE_LOCK` authorizes nothing, anywhere. Add the `store.py` paragraph
naming the Windows dependency and Arch Linux by name.

**Sweep.** Ruling 8's table — read/decide/act with no re-proof at the act. Report every row.

**Regression test.** `test_breaking_a_lock_removes_only_a_lock_that_is_really_debris` — un-xfail.
**Watched failing** (`--runxfail`, 2026-08-06).

### A-9 — MAJOR. One anonymous request still costs O(directory) (S-03)

**File:** `store.py:407-496`.

**Defect.** The whole directory is enumerated and `names.sort()`ed on **every** call; the budget
is applied to the window afterwards. 10.9 ms at 500 entries, 40.0 at 5 000, **118.1 at 20 000**,
≈5.9 µs/entry. R-04's property was not delivered.

**Required behaviour — implement Ruling 10(a).** The bucketed layout, `sweep_expiring_buckets`,
`live_buckets`, `expiry_bucket`. `sweep_expiring_directory` survives one release as a wrapper
and the integrator deletes it. **Bound `_SWEEP_CURSORS`** while you are here (§3's measured
observation: 300 sweeps of 300 directories leave 300 entries, never pruned) or state why not.

**Acceptance.** Both B-2 tests pass, `test_an_expired_nonce_does_not_survive_the_next_mint` with
the single permitted `glob` → `rglob` edit (justified in Ruling 10(a)) and
`test_a_challenge_does_not_read_every_outstanding_nonce` unmodified.

**Sweep.** Ruling 10's table. Report the per-request cost of every entry point you checked.

**Regression test.** `test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory` — un-xfail
**and rewrite its assertion**. As written it is `large < small * 4` on wall time and it measured
4.02: it passed in the whole-file run and failed alone, on cache warmth. **Assert the mechanism:
count the directory entries the sweep yields** (monkeypatch `os.scandir`, or instrument the
primitive) and require it to be bounded by `budget + bucket_count` regardless of store size. A
timing ratio is not a gate. Say in your report that you changed it and why.

### A-10 — MINOR. `SweepPolicy` is the one new knob with no validation (S-08)

**File:** `store.py:378-383`, `:453`, `:491`.

**Defect.** `purge_every` is guarded twice over in both stores — `isinstance(value, bool)` first,
because a bool is an int, then a range check, each with its own typed error. The two knobs
published beside it in the same round reach the mechanism unchecked:

```
SweepPolicy(budget="64")      -> FileNonceStore.mint RAISES TypeError
SweepPolicy(budget=0)         -> silently becomes 1
SweepPolicy(budget=-3)        -> silently becomes 1
SweepPolicy(grace_seconds=-1) -> quarantined an entry zero seconds old
```

The first breaks the one requirement D-3 wrote down as un-tradeable — *a sweep can never turn a
write that would have succeeded into a failure* — out of a mint, on an exception that is not
even an `AidaIdError`. The last disables the grace and quarantines a write in flight, which is
the exact window the grace was added to hold open. The silent corrections are C-5's class: *a
configuration value that is silently repaired instead of refused.*

**Required behaviour.** `SweepPolicy.__post_init__`: `budget` is an `int`, not a `bool`, at
least 1; `grace_seconds` is a real number, not a `bool`, not negative. `EncodingError` for the
type and `PolicyError` for the range, matching `purge_every` beside it. **No repair, ever** —
`budget = value if value > 0 else 1` is the defect, not the guard.

**Sweep — the class: a configuration value that is repaired rather than refused.**
`grep -rnE "if .* (<|<=|>|>=) [0-9]+ else|max\(|min\(" aida_id/` and for each ask *would a
refusal have been correct here?* `trust.py`'s `max(MIN_TRUST, min(MAX_TRUST, ...))` clamp is
**correct** — the charter clamps a trust score — and C-5b already put `require_trust` in front
of it; confirm that is still true. Report every hit.

**Regression test.** `test_a_sweep_policy_refuses_a_member_that_is_not_a_number` — un-xfail.
**Watched failing** (`--runxfail`, 2026-08-06).

### A-11 — MINOR. A quarantined entry is invisible to every sweep, including the operator's (S-07)

**File:** `store.py:119-122`, `:490-493`.

**Defect.** `_NOT_A_RECORD_SUFFIXES` excludes `.quarantine` from the `os.scandir`, so the
operator's own `purge()` — the repair path R-03 exists to keep working — cannot see one either.
Measured: a set-aside entry survives five `purge()` calls long after its own `expires_at`,
`is_denied` reports it denied forever, `claim_once` refuses forever, and the count only grows.
R-03's own words were that the store *"cannot heal itself and the only recovery is a human with
a shell"*. That is again true, narrowly, and fail-closed — hence minor, not major.

**Required behaviour.** `store.purge_quarantined(root, *, older_than_seconds)`: removes a
quarantined entry older than a stated horizon and **returns the count**, so an operator can see
the store accumulating evidence. `.quarantine` stays out of the *expiry* sweep — quarantining a
quarantine file would rename it forever, and that reasoning is correct and stays. **The
`.burned` twin goes with it**: `<digest>.json.<hex>.burned.quarantine` is invisible to
`FileNonceStore._leftovers`' `*.burned` glob as well, which is the same root cause one directory
over. Cluster D wires both callers (D-11).

**Sweep — the class: a name a sweep excludes with nothing else that ever looks at it.**
`grep -rn "_NOT_A_RECORD_SUFFIXES\|\.tmp\|\.burned\|QUARANTINE_SUFFIX" aida_id/` and for each
excluded name ask *what reads it?* `.tmp` is drawn per write and cleaned by its own writer —
confirm, and confirm a crashed writer's `.tmp` is reachable by something. Report.

**Regression test.** `test_purge_can_clear_an_entry_a_sweep_set_aside` — un-xfail. **Watched
failing** (`--runxfail`, 2026-08-06).

### A-12 — MINOR. Two observations the reviews recorded and no order carried

**File:** `store.py:592-700` (`exclusive_lock`), `:386` (`_SWEEP_CURSORS`), `:440-471`.

Neither of these became a finding. Both are in the security review's §3, both are measured, and
**neither had a disposition anywhere in this file until now** — which is F-06's defect exactly:
the next round reads the orders, finds no row, and re-derives them at cost. They are carried
here so that the answer is written down, whichever way it goes.

**(a) The reclaim floor is deliberate, and the argument that makes it safe is not enforced.**
Measured: default `timeout=10.0` reclaims an abandoned empty lock in 5 095 ms; `timeout=4.0`
raises `PolicyError` after 4 004 ms **every time**, so below `MINT_GRACE_SECONDS` the debris path
is dead and a crashed writer is a permanent denial of service on that key — the outcome the owner
record exists to prevent. `exclusive_lock`'s own docstring already reasons about this and
concludes *"a caller willing to wait longer than the grace still reclaims an abandoned empty
lock, so this is not the permanent denial of service the owner record was added to prevent."*

**That reasoning is correct and it rests on a fact about callers that nothing checks.** It is
true only while no caller passes a short timeout, and `timeout` is a public keyword argument.
Standing rule 1: *an omitted or malformed argument MUST NOT silently weaken a check.* A
`timeout` below `MINT_GRACE_SECONDS` silently removes the entire recovery path.

**Ruling: refuse it.** `exclusive_lock` raises `PolicyError` on
`timeout < MINT_GRACE_SECONDS`, naming the grace and the reason, so the docstring's premise is
enforced rather than hoped for. Shortening the grace is rejected for the reason the docstring
gives — the create-then-write window is real and two samples 20 ms apart is a probability
argument, not a rule. **Do not weaken the grace to make a short timeout work.**

**(b) The two `purge()` walks share the automatic sweep's cursor, and are documented as
independent.** `FileDenyList.purge` and `FileNonceStore.purge` both move `_SWEEP_CURSORS`, so an
operator's full walk relocates the write path's resume point. Harmless today — both wrap — and
**the documentation is wrong, which is the part that is not harmless**, because the next reader
tunes one believing it does not touch the other.

**Ruling: an unbudgeted full walk needs no cursor at all.** Under A-9's bucket layout `purge()`
enumerates live buckets and returns; it neither reads nor writes `_SWEEP_CURSORS`. The
docstrings' independence claim then becomes true instead of aspirational. If you find a reason
`purge()` must keep a cursor, give it **its own key namespace** and say so in both docstrings —
what is not permitted is leaving the claim and the behaviour disagreeing.

**Sweep — the class: a docstring that asserts a property the code does not have.** This is A-6's
sweep re-pointed. `grep -rn "independent\|does not affect\|never touches\|unaffected" aida_id/`
and for each claim name the line that makes it true. Report the walk, including "nothing else" —
A-6 ran the `third party` / `verifiable` / `proves` vocabulary and this is the adjacent one it
did not run.

**Regression tests** (`tests_v1/test_store.py`), **watch each fail first**:

* `test_a_lock_timeout_below_the_grace_is_refused` — fails today: it returns a `PolicyError`
  about acquisition, not about the argument, after burning the whole timeout.
* `test_an_operator_purge_does_not_move_the_sweep_cursor` — fails today.

---

## Cluster B — `ledger.py`

Owns `id/aida_id/ledger.py`. Consumes E-6 and E-7 from Cluster D; lands after them.

### B-5 — MAJOR. The third site of the unverifiable-quorum class (F-01)

**File:** `ledger.py:2214-2238` (`_state_rebind_cancelled`), `:1061-1073` (`_cancel_preimages`).

**Defect.** `if detail["actor_class"] != "device": return` — the guardian branch is bound by
nothing: not by membership (the recorded residual) and **not by the policy-in-force rule the
other two sites enforce**. Measured: one self-minted guardian veto ACCEPTED against a genuine
`threshold: 3, n: 5` policy, and ACCEPTED on a chain that has published no policy at all; in
both cases `unresolved_recoveries` at +30 d returns `()`.

**Required behaviour — implement Ruling 11.** On the `guardian` branch, before `_close_recovery`
takes effect: `state.policy_in_force(block["ts"])` MUST be non-`None`, else `ChainError` with the
same rule constant and message family as `_state_rebind`'s. Nothing else changes: the signature
stays in `ChainVerdict.unverified`, the veto still cancels, and no docstring may claim more than
charter §10 P6d part 4's sentence.

**Sweep.** Ruling 11's class — every branch of every one of the eight `_STATE_RULES` handlers,
with the question restated as *what does this branch change, and who could have written it*.
FIX-ORDERS-2 A-1's sweep answered "not a device-state change, correctly unconstrained" for this
exact branch; report why that answer was wrong and whether it is wrong anywhere else.

**Regression tests** (`tests_v1/test_ledger.py`) — **watch each fail first**:

* `test_a_guardian_veto_needs_a_policy_in_force` — the reviewer's chain: genuine policy,
  `rebind_requested`, guardian veto whose `ts` precedes `effective_at`. `ChainError`. Fails
  today with ACCEPTED.
* `test_a_guardian_veto_on_a_chain_with_no_policy_is_refused`. Fails today with ACCEPTED.
* `test_a_fabricated_veto_does_not_silence_unresolved_recoveries` — the consequence, asserted
  directly: a chain that would report the recovery unresolved must still report it, because the
  veto is refused. Fails today with `()`.
* `test_a_guardian_veto_against_a_policy_in_force_still_cancels` — the guard against
  over-correcting into "guardians can never veto", and it asserts the signature comes back in
  `verdict.unverified`.

### B-6 — MAJOR. `guardian_policy.recovery_id` governs nothing (F-02)

**File:** `ledger.py:2137-2173` (`_state_guardian_policy`), `:2200-2211` (`_close_recovery`),
`:2214` (`_state_rebind_cancelled`), `:2241` (`_state_rebind`), `:1914` (`policy_in_force`).

**Defect.** The member is REQUIRED, stored on `GuardianPolicy`, and read by nothing. Both the
device and the guardian veto of a pending policy are refused with *"recovery 'policy-1' was
never opened by a rebind_requested block"*, so the charter's anti-guardian-swap control has no
conforming artifact — the exact condition charter v1.2 amended the schema to remove. A vetoed
policy comes into force anyway.

**Required behaviour — implement Ruling 14**, all seven bullets. Note especially: `policy_seq`
does **not** roll back; the veto window closes at `effective_at`; and a `rebind` naming a policy
opener is refused.

**Sweep — the class: a REQUIRED member with no reader.** For every `EventRow.required` tuple in
`_LEDGER_ROWS` and `_KEYCHAIN_ROWS`, `grep` the member name and ask what consumes it beyond the
type table. My partial sweep found `guardian_policy.recovery_id` (this order) and
`rebind_requested.guardian_count` (declared, typed, and read by nothing — charter §9.5 makes it
a published count, and there is nothing on the chain to check it against; **that may be correct
and it must be stated, not left silent**). Walk all eleven rows and report each member's reader
or its stated reason for having none.

**Regression tests** (`tests_v1/test_ledger.py`) — **watch each fail first**:

* `test_a_device_may_veto_a_pending_guardian_policy` — verifies, and the policy never comes into
  force. Fails today with `ChainError: never opened`.
* `test_a_guardian_may_veto_a_pending_guardian_policy`. Same.
* `test_a_veto_of_an_already_effective_policy_is_refused`.
* `test_a_rebind_may_not_close_a_policy_opener`.
* `test_a_cancelled_policy_does_not_release_its_policy_seq` — the phrase-thief race.
* `test_the_two_recovery_id_namespaces_cannot_collide`.

### B-7 — MAJOR. `rebind.detail.method` is an uncontrolled controlled vocabulary (F-03)

**File:** `ledger.py:301-325` (the `rebind` `EventRow`), `demo.py:596`.

**Defect.** `enums` is `{}`; every string but `""` is accepted. `demo.py` writes `"guardians"`
and `tests_v1/test_ledger.py` writes `"guardian_recovery"`, and **both verify**.

**Required behaviour — implement Ruling 12.** `enums={"method": frozenset({"guardian_recovery"})}`;
correct **every writer of the value**. `demo.py` is Cluster B's for its one line only.

**There are three writers, not two, and this order named two.** The finding said *"the demo
writes one value and the tests another"* and this order was first written as *"correct
`demo.py:596`"*. Landing exactly that produced, on this tree, **29 errors**:

```
ChainError: block 7: rebind.detail.method is 'guardians', not one of ['guardian_recovery']
  tests_v1/test_end_to_end.py:526
```

`aida_id/demo.py:596`, `tests_v1/test_ledger.py:2209` and **`tests_v1/test_end_to_end.py:526`**
all write a rebind `method`. That is Rule 0 reproduced inside this file's own order, at the
smallest possible scale, and it is left in the record rather than quietly corrected: **the
correction is the sweep, not the line.**

**Sweep.** Ruling 12's charter → code table, re-run in that direction and reported in full.
Do not re-run the code → charter version; it is the direction that missed this. **And**
`grep -rn '"method"' id/aida_id/ id/tests_v1/` — every writer, in the package *and* in the
suite, for **every** enum this round adds or tightens, not only `method`.

**Regression tests** (`tests_v1/test_ledger.py`):

* `test_a_rebind_method_outside_the_vocabulary_is_refused` — `guardians`, `channel_recovery`,
  `enrollment` and an arbitrary string, each `ChainError`. **Watch it fail: all four are
  accepted today.**
* `test_the_demo_chain_and_the_test_chain_agree_on_method` — a structural pin, reading the value
  out of the sources rather than restating it, so the pin cannot be satisfied by editing its own
  line. **It MUST scan every `.py` under `aida_id/` and `tests_v1/`, not `demo.py` alone.** As
  first written it globbed `demo.py` and passed green while `test_end_to_end.py` errored out
  twenty-nine tests — a pin that covers one of three writers is decoration, which is the same
  sentence this file applies to `TagRow.signers` and to a wall-clock ratio.

### B-8 — MAJOR. §9.13's withdrawal notice does not exist, and its pin rule is the missing MUST (F-04.2)

**File:** `ledger.py` (new section beside the checkpoint), the checkpoint `PinStore`.

**Defect.** `grep -rn "withdraw" aida_id/` returns one unrelated test fetcher. A verifier built
on this library reads a lawful erasure as issuer misbehaviour and fires a fork alarm — the exact
defect §9.13 was added to fix. A normative MUST with no code behind it is §0.5's category.

**Required behaviour.** E-9's objects, plus the discipline. Specifically:

1. `verify_withdrawal` checks the four-member closed set under `TAG_WITHDRAWAL`, the signature
   under an issuer key **reachable from the verifier's pin through the key-history chain**, the
   key's status (a `revoked` key verifies nothing, ever) and its window with ±5 min skew.
2. **The notice carries no chain-derived value** — no `tip_hash`, no `index`, no block hash —
   and the docstring gives §9.13's reason: a block hash is an unsalted commitment to the very
   data being erased. **Do not add one for convenience.**
3. On a valid notice: discard the pinned checkpoint for `(issuer, ain)`; record the AIN as
   **withdrawn, which is retired and not released**; never re-pin; raise on a later chain for
   that AIN; and refuse a login for that pair (D-12 wires the login half).
4. Told apart from a checkpoint **by member set** (§2's closure rule makes it decidable — they
   share only `ain` and `issuer_key_id`), verified under the tag matching the member set found,
   and an object matching neither is rejected.
5. **Withdrawal is final in v1.** No un-withdrawal, no reversal, and the docstring gives the
   reason that refused `device_reinstated`, `rebind_matured` and `logout`.
6. The event vocabulary stays at **eleven**. A withdrawal is not a tombstone block and
   `_LEDGER_ROWS` does not grow. Put §9.13's sentence in the docstring so nobody adds one.

**Sweep — the class: a normative MUST in the charter with no code that can honour it.** Walk
charter §9 and §8.2 for every `MUST` a verifier is the subject of, and for each name the
function that performs it or record that it is unimplemented. Report the list. This is the sweep
F-04 is asking for and no round has run it.

**Regression tests** (new, `tests_v1/test_ledger.py`) — **watch each fail first** (they cannot
even import today):

* `test_a_withdrawal_notice_verifies_under_the_published_vector` — against **V27**, read from
  `VECTORS.md`, no literal.
* `test_a_withdrawal_notice_is_not_a_checkpoint` — the two are told apart by member set in both
  directions, and an object matching neither is rejected.
* `test_a_withdrawn_ain_does_not_read_as_a_fork` — pin a checkpoint, present a notice, then
  present nothing: no alarm.
* `test_a_later_chain_for_a_withdrawn_ain_is_an_alarm` — retired, not released.
* `test_a_withdrawal_signed_by_a_revoked_issuer_key_is_refused`.

### B-9 — MAJOR. The keyed guardian fingerprint, and the two red tests (F-04.3)

**File:** `ledger.py:1206-1239` (`HolderKeys.learn` / `resolve`), `:1061-1073`
(`_cancel_preimages`), `_rebind_preimages`.

**Defect.** `HolderKeys.learn` indexes every key under the unkeyed `fingerprint`. The published
chain now carries `guardian_sigs[0].fpr = J3ZQX-…`, a **GFPR** under the policy's `gfpr_key`, so
resolution fails and two tests are red. **This is charter v1.6 §4.11 arriving, not drift.**

**Required behaviour.** `HolderKeys.learn_guardian(public_key, gfpr_key)` indexes under
`keys.guardian_fingerprint`. `resolve` selects the keyed index for `role == "guardian"` and the
unkeyed one for everything else — `revoked_by`, `device_id`, `old_root_fpr` and a **device**-class
`actor_fpr` are all unchanged and MUST stay unchanged. Where a caller supplies no `gfpr_key`, a
guardian fingerprint resolves to nothing and lands in `unverified`, exactly as today: **the
absence of the key is not a downgrade to the unkeyed construction.** That fallback would rebuild
the dictionary attack v1.6 exists to close, and it is refused by name in the docstring.

**Sweep — the class: a fingerprint computed under the wrong label.** `grep -rn "fingerprint("
aida_id/` and for each call site name which of the two constructions the charter assigns it.
Charter §3.2 is explicit: `aida-id.v1.fpr` keeps `issuer_key_id`, `device_id`, `revoked_by`,
`old_root_fpr` and a device-class `actor_fpr`; `aida-id.v1.gfpr` takes exactly two members.
**Exactly two sites change. Report the count and the list.**

**Regression tests:**

* `test_the_published_chain_verifies_under_the_published_key_history` — **already exists and I
  watched it fail today.** It is the gate.
* `test_every_published_block_rebuilds_its_holder_preimages` — same.
* `test_a_guardian_fingerprint_is_not_reproducible_from_a_published_root_key` — the paper's own
  assertion [A17] as a library test: build `FPR` over every public key the vector set publishes
  and assert it resolves **none** of the on-chain guardian fingerprints, and that it still
  resolves the ones that are supposed to resolve. Watch it fail: today it resolves the guardian
  one immediately, which is the security defect.
* `test_a_missing_gfpr_key_does_not_fall_back_to_the_unkeyed_fingerprint`.

### B-10 — MINOR. `reconstruct_preimages` returns `()` for a block the row forbids (F-05)

**File:** `ledger.py:945-975`.

**Required behaviour — implement Ruling 15(a).** The row's enum and member checks run before any
builder. The advisory branch keeps `()` and the docstring says what the empty tuple means now
that it means one thing.

**Sweep.** Ruling 15(a)'s class. Report the walk.

**One existing test asserts the behaviour this order removes, and it must be converted, not
deleted.** `tests_v1/test_ledger.py::test_a_device_revoked_block_names_no_guardian_preimage` is a
Ruling-5 test that pins *no guardian fan-out survives*, and it does so by asserting
`reconstruct_preimages(...) == ()` on exactly the forbidden block. After this order that call
raises. **Rewrite the assertion to require the refusal** — the property it exists to pin (no
guardian preimage is ever produced) is preserved and strengthened, because *refused* is a
stronger answer than *empty*. **Do not weaken B-10 to keep the old assertion green**, and do not
delete the test: it is one of the two that prove Ruling 5 did not regress.

**Regression test** (new): `test_reconstruct_preimages_refuses_a_block_the_row_forbids` — the
`device_revoked` + `authority: "guardians"` + `guardian_sigs` block, built past the writer.
`ChainError`. **Watch it fail: it returns `()` today.**

### B-11 — MINOR. `granted_by` accepts a value §8.5 forbids

**File:** `ledger.py:255` (the `trust_event` row), `:600` (`_DETAIL_TYPES`).

**Defect.** Charter §8.5 (v1.6): `granted_by` MUST be the reserved literal `"automatic"` or a
keyed 128-bit actor tag, and **MUST NOT** be an AIN, a fingerprint or a channel handle — because
sorting an issuer's chains by it would yield every decision a moderator ever made, permanently,
publicly, with timestamps. The code types it `_text`.

**Required behaviour — Ruling 13's split.** The **refusal** lands: `"automatic"`, or 22
base64url-nopad characters decoding to 16 bytes. An AIN, a 29-character fingerprint, or anything
carrying `@`, `#` or a space is refused with a typed error naming §8.5. The `actor_key`
lifecycle is deferred and is disclosed as a deferral in
`docs/pim/v1-implementation-status.md`.

**Regression test:** `test_granted_by_refuses_an_ain_a_fingerprint_and_a_handle` — **watch it
fail: all three are accepted today.**

---

## Cluster C — `door.py`, `card.py`

Owns `id/aida_id/door.py` and `id/aida_id/card.py`. Consumes Cluster A. Lands last.

### C-6 — MAJOR. The refusal for want of proof discloses the door's private trust row, and pays for it in CPU (S-04, S-05, S-09 door half)

**File:** `door.py:681-847` (`check_admission`), `:744-776` (`refuse`, the two gates),
`:914-949` (`Door.check`), `:951-979` (`admit`), `:1067-1079` (`_journal`), `:638-678`
(`proof_failure`).

**Defect, three faces of one ordering mistake.** `honor` and `row` are read before the proof
gate and land on the refusal (S-04: `trust=9 rank='admiral' honor='full'` to an anonymous
holder of a copied card). `Door.check` runs the whole thirteen-step procedure and a membership
lookup before the proof gate (S-05: 145.8 ms per anonymous request, ≈6/s to saturate a core).
`admit` journals the refusal (S-09: 302 bytes and one `fsync`, unbounded).

**Required behaviour — Rulings 9 and 10(b)/(c) together, because they are one edit.**

1. **The proof gate moves to the top.** In both `Door.check` and `check_admission`,
   `proof is None and not place.allow_card_only` refuses **before** `verify_for`, before the
   membership lookup, and before any trust-store read. The refusal carries `place_id`,
   `decision`, the `NEEDS_PROOF` todo line and `detail` — nothing else.
2. **The trust reads move below the gate.** `honor` and `row` are computed only where a policy
   decision is actually about to be made. The pre-gate refusal constructor cannot reach them
   because they do not exist yet — a filter is rejected, per Ruling 9.
3. **`NEEDS_CURRENT_STATE` is the same shape** and gets the same constructor.
4. **`_journal` records decisions, not presentations.** No row for a refusal that reached no
   policy step. `Door.refusals` counts them so an operator sees the traffic. State in the
   docstring that the journal is now bounded by authenticated use and therefore needs no
   rotation.
5. **`proof_failure`'s `ReceiptVerification` branch checks `ok`**, symmetric with the
   `LoginResult` branch, and stops resting on a neighbouring module's failure mode.

**Sweep.** Ruling 9's table (result objects populated before their justification) **and**
Ruling 10's table (anonymous entry points). Both, both reported. Also `grep -rn "trust_store\.\|\.row(\|\.honor(" aida_id/`
and for each call ask *what had the caller proved when this ran?*

**Regression tests:**

* `test_a_refusal_for_want_of_proof_discloses_nothing_about_the_subject` — un-xfail. **Watched
  failing** (`--runxfail`, 2026-08-06).
* `test_a_refused_anonymous_presentation_does_not_grow_the_door_journal` — un-xfail. **Watched
  failing** (`--runxfail`, 2026-08-06: 20 journal rows).
* `test_an_anonymous_presentation_does_not_reach_card_verification` — NEW. Instrument
  `verify_card` (a counter, not a timer) and assert it is called **zero** times for a no-proof
  presentation at a door without `allow_card_only`. **Watch it fail.** This is the mechanism
  test that S-05's timing test cannot be.
* `test_a_door_that_admits_on_a_card_alone_still_verifies_it` — the guard against
  over-correcting: `allow_card_only` must still run the procedure and still demand
  `claims_current_state`.

### C-7 — MAJOR. An anonymous presentation buys verifier CPU per kilobyte (S-05, card half)

**File:** `card.py:1784-1798` (steps 5 and 6), `:1672-1683` (signature), `:102`.

**Defect.** Steps 5 and 6 walk every member and apply the low-order-point and canonical-encoding
rules to every key in `payload.devices`. Nothing bounds how many there are; `MAX_CARD_BYTES` is
the only bound and it is **skipped entirely when the card arrives already parsed**. Measured on
a 60 651-byte card with 190 devices: 153.0 ms for a replayed genuine copy, **62.8 ms for one
whose signature is 86 `A`s** — an attacker with no valid material at all.

**Required behaviour — Ruling 10(b) item 1.** `max_devices` / `max_channels` keyword arguments,
checked **first inside step 5**, before `validate_structure` walks anything. Enforced in `mint`
as well (C-8). Refusal is `Outcome.INVALID` at step 5 with a message naming the cap.

**Do not reorder the steps.** §4.12 fixes thirteen steps in one order and step 8-before-9 is the
property the ordering exists for. Ruling 10(b) explains at length why the reviewer's
"check the envelope signature first" is the right instinct at the wrong layer, and C-6 is where
it lands. **If you find yourself moving step 9, stop and re-read Ruling 10(b).**

`payload.agreements` does not exist in this tree — `PAYLOAD_MEMBERS` has eleven members and no
such one. **Report that the reviewer named a third member the card does not have**, rather than
adding one.

**Sweep — the class: a bound expressed in bytes where the work is per element.**
`grep -rn "MAX_\|_max\b" aida_id/` and for each cap ask *what does it actually bound?*
`MAX_CARD_BYTES`, `MAX_RECEIPT_BYTES`, the ledger's block and chain caps, `MAX_TRUST`. Report
each as *bounds the work* or *bounds only the transport*.

**Regression test.** `test_a_card_that_fails_its_signature_is_refused_before_the_expensive_work`
— un-xfail. **Watched failing** (`--runxfail`, 2026-08-06). It builds 150 devices and requires
rejection under 20 ms, so `MAX_DEVICES` must be below 150; 64 is the declared default and the
test does not pin the number.

### C-8 — MINOR. `mint` builds cards its own verifier refuses (S-06)

**File:** `card.py:1224-1346`.

**Defect.** F-02 was *the ledger writer builds chains its own verifier rejects*, and the repair
put the verifier's genesis predicate inside `append`. `mint` never got the same treatment.
Measured: 400 devices produced a **131 842-byte** card against a 65 536 cap — `Outcome.INVALID`
as bytes, `Outcome.UNHONORED` as a mapping, so whether a freshly signed artifact is verifiable
depends on which argument type the verifier is handed. The same call accepts **300 entries
naming one device identifier**, which `login.device_entry_of` refuses by name (*"two entries
under one identifier make 'which key signed this' a question the document cannot answer"*) while
`verify_card` step 11 appends the identifier three hundred times.

**Required behaviour.** `mint` canonicalizes what it is about to sign anyway: measure it and
refuse a document over `MAX_CARD_BYTES`; refuse a `devices` list with a repeated `id`; enforce
`MAX_DEVICES` / `MAX_CHANNELS`. **A writer that cannot produce an unverifiable artifact is the
rule F-02 settled**, and this is its second site.

**Sweep — the class: a writer whose output its own verifier rejects.** For every producing
function in the package — `card.mint`, `ledger.make_block`, `ledger.checkpoint`,
`receipts.mint_receipt`, `login.challenge`, `claim.mint_code`, the new `withdrawal` builder —
name the verifier and say which of the verifier's predicates the writer enforces. Report the
matrix. `make_block` is the model since F-02; the rest are the question.

**Regression test.** `test_mint_does_not_build_a_card_its_own_verifier_rejects` — un-xfail.
**Watched failing** (`--runxfail`, 2026-08-06).

### C-9 — folded into C-6

S-09 is one of the three faces of C-6's ordering mistake and is fixed there. Recorded as its own
number so the next round can find it, and so nobody lands C-6 and reports S-09 unaddressed.

---

## Cluster D — `tags.py`, `keys.py`, `login.py`, `receipts.py`, `claim.py`

Owns those five. `keys.py` is here and the brief did not name it — see the API declaration for
why the pair is one edit. **D-7 and D-8 land first in the whole round.**

### D-7 — CRITICAL. The registry closes at eighteen tags and five domain labels (F-04.1)

**File:** `tags.py:10` (docstring), `:32-52`, `:108-291`; and every published count.

**Required behaviour.** E-6's three rows. Then **every site stating a count moves in the same
round**, which charter §3.1 requires in terms:

| Site | Today | After |
|---|---|---|
| `tags.py:10` | "Seventeen signature tags and three non-signature domain labels" | eighteen / five |
| `tests_v1/test_tags.py:50` | `test_registry_is_seventeen_tags_and_three_labels` | renamed **and** re-asserted |
| `docs/pim/v1-implementation-status.md:273` | "seventeen tags, three domain labels" | eighteen / five |
| `docs/pim/v1-implementation-status.md:460` | "stays closed at seventeen tags" | superseded, with the reason |
| `docs/pim/v1-implementation-status.md:556` | "still reports seventeen tags and three domain labels" | eighteen / five |
| `id/aida_id/README.md` | check and move | — |
| **`tests_v1/test_ledger.py:2295`** | **`assert len(REGISTRY) == 17`** — inside `test_the_device_revoke_row_no_longer_names_the_guardian_role`, a Ruling-5 test about something else entirely | **eighteen** |

**That last row is why this table is a table.** It was **not** in this order as first written, and
landing the rest turned a passing Ruling-5 test red on `assert 18 == 17` — a published count
asserted inside a test whose subject is the `.device_revoke` signer column. A count sweep that
greps only for the *word* misses every site that spells it as an integer. **Run both**:
`grep -rniE "seventeen|eighteen|three domain|five domain"` **and**
`grep -rnE "REGISTRY\)? *== *[0-9]+|DOMAIN_LABELS\)? *== *[0-9]+|len\(_ROWS\)"` over `id/` and
`docs/`. Report both lists.

**The registry closure sentence must also carry §3.3's reason the eighteenth exists**: a
withdrawal notice is a new signed object type with a member set no existing row names, which is
§3.3's trigger met — as distinct from the `.device_revoke` widening of v1.4, which was refused a
tag because the trigger was **not** met. Both halves of that rule held, and a reader of the
registry should be able to see that from the module.

**Sweep — the class: a published count stated in more than one place.** `grep -rniE
"seventeen|eighteen|three domain|five domain|17 tags|18 tags" id/ docs/` and move every hit or
record why one is about something else (`ain.py:133`'s "seventeen significant symbols" is about
an AIN, not the registry — confirm and report it as a false positive so the next round does not
re-check it).

**Regression test.** `test_the_registry_is_eighteen_tags_and_five_labels` — replaces the old
name and asserts both counts, the three new identifiers, and that `LABEL_FPR` is **still
unkeyed**. **Watch it fail: it is red today.**

### D-8 — CRITICAL. The keyed guardian fingerprint (F-04.3, with B-9)

**File:** `keys.py`.

**Required behaviour.** E-7's `guardian_fingerprint`. `fingerprint` is untouched. The two
constructions live side by side and the docstring of each names exactly which members it serves,
citing charter §3.2 — because one label covering a keyed and an unkeyed construction is the same
defect as one tag covering two message shapes, and that sentence is the charter's.

**Regression tests** (`tests_v1/test_keys.py`):

* `test_a_guardian_fingerprint_renders_like_a_fingerprint` — 29 characters, five groups of five,
  Crockford alphabet, so nothing downstream changes shape. It is the paper's [A17] row.
* `test_a_guardian_fingerprint_changes_with_its_key` — two `gfpr_key`s over one public key give
  two fingerprints, which is the per-`policy_seq` freshness property.
* `test_the_unkeyed_fingerprint_is_unchanged` — over the published key material, no value moves.
  **This is the test that stops an over-broad edit**, and it will catch anyone who "simplifies"
  the two constructions into one.

### D-9 — MAJOR. The nonce store and the deny list move to buckets (S-03, with A-9)

**File:** `login.py` (`FileNonceStore`), `receipts.py` (`FileDenyList`).

**Required behaviour.** Both consume `store.sweep_expiring_buckets`, `expiry_bucket` and
`live_buckets`. Neither keeps a private sweep, a private grace or a private unlink. `purge()` on
both stays the operator's full unbudgeted walk and stays unable to raise. `is_denied` and
`claim_once` `stat` the live buckets only, and the single-use guarantee rests on
`expires_at` being a signed member of the token (Ruling 10(a)) — **state that in the docstring
and pin it**.

`FileDenyList._write`'s `expiry_of` opening up to 64 records per presentation goes with the
layout: a bucket's name **is** the expiry, so a sweep reads no record at all, which is the
property R-04 asked for and B-2 half delivered.

**Regression tests.**

* `test_an_expired_nonce_does_not_survive_the_next_mint` — the only permitted edit is
  `glob` → `rglob`. Justify it by citing Ruling 10(a).
* `test_a_challenge_does_not_read_every_outstanding_nonce` — unmodified.
* `test_a_deny_list_write_does_not_read_every_outstanding_entry` — unmodified.
* `test_one_token_with_two_expiries_gets_one_presentation` — NEW, and it is the load-bearing one
  for the layout. Watch it pass before and after; if it can be made to fail by the layout, the
  layout is wrong.

### D-10 — MAJOR. The third sweep, and the census that said there were two (F-06, S-03's third site)

**File:** `claim.py:1190-1240` (`_sweepable_accounts`), `:1241` (`sweep`).

**Defect.** It exists — `FIX-ORDERS-2` Part II Cluster B says it does not — and it re-lists and
re-sorts the whole `accounts` directory on every budgeted call, the same mechanism as S-03. §3's
own measurement notes it grew sub-linearly only because the `fsync` dominates, which is not a
property, it is a coincidence of the current constant.

**Required behaviour.** The account store inherits Ruling 10(a) or **states, in the module, why
it genuinely cannot** — an account slot is keyed by a subject, not by an expiry, so the bucket
argument is not automatic and a reasoned "no" is an acceptable answer here where it is not for
the two expiry-keyed stores. Whichever you choose, the three Part II properties (bounded work,
grace before deleting an unparseable entry, `AidaIdError` in the except tuple) stay satisfied —
they are today, and that is the part that is right.

**And the census is corrected**: Ruling 15(b)'s paragraph supersedes Part II Cluster B's
sentence. Say in your report that there are **three**.

**Regression test.** `test_mint_code_does_not_read_every_outstanding_enrolment` — the twin of
B-2's test, which does not exist. **Watch it fail.**

### D-11 — MINOR. Quarantined entries become reachable (S-07, with A-11)

**File:** `receipts.py:616-627` (`quarantine_path_for`), `:678-700` (`purge`), `login.py`
(`_leftovers`).

**Required behaviour.** `purge()` on both stores also calls `store.purge_quarantined` with
`MAX_RECEIPT_TTL_SECONDS` as the horizon — past it, no receipt the entry could name is still
valid — and **returns or reports the count** so an operator sees the store accumulating
evidence. `FileNonceStore._leftovers`' `*.burned` glob picks up
`<digest>.json.<hex>.burned.quarantine` as well, which is the same root cause one directory
over and is folded here rather than counted twice.

`is_denied` and `claim_once` keep consulting the quarantine name, and that stays correct: an
unreadable deny-list entry is a reason to refuse, never a reason to admit.

**Regression test.** `test_purge_can_clear_an_entry_a_sweep_set_aside` — un-xfail (shared with
A-11). **Watched failing** (`--runxfail`, 2026-08-06). Add
`test_a_quarantined_burned_nonce_is_reachable`.

### D-12 — MINOR. The login half of §9.13's pin rule (with B-8)

**File:** `login.py`.

**Required behaviour.** A login for an `(issuer, ain)` the verifier holds a valid withdrawal
notice for is refused, with a distinguishable outcome — **not** `INVALID` and **not** a
signature failure, because it is neither. Charter §9.13's own note applies: refusing grants an
issuer no denial power it lacks, since an issuer that will not serve a chain already fails the
generation-freshness check.

**Regression test.** `test_a_login_for_a_withdrawn_ain_is_refused` — **watch it fail; it cannot
even be written today.**

---

## Observations disposed — the security review's §3 list, every row

Nine findings got orders. The security review's §3 carries seven further measurements that *did
not* become findings, and a review's leftovers are exactly what the next round re-derives if
nobody writes the answer down. **This is the census F-06 says a round owes**, and it is stated
here in full rather than by the absence of a row.

| §3 observation | Disposition |
|---|---|
| `proof_failure` checks `ok` on the `LoginResult` branch and not the `ReceiptVerification` one | **Ordered** — Ruling 9, C-6 item 5. Safe today only because `verify_receipt` raises; that is a neighbouring module's failure mode, not a property of this one |
| `_SWEEP_CURSORS` is a module global, keyed by directory string, never pruned (300 sweeps → 300 entries) | **Ordered** — A-9, bounded under the bucket layout |
| An abandoned empty lock costs 5 s to reclaim, and a caller with `timeout < MINT_GRACE_SECONDS` cannot reclaim one at all | **Ordered** — **A-12(a)**. The grace stays; the argument that makes it safe becomes enforced |
| `FileDenyList.purge` and `FileNonceStore.purge` share the automatic sweep's cursor while documented as independent | **Ordered** — **A-12(b)** |
| `is_denied` is measurably slower for a token that is present (768 µs vs 235 µs) | **No order, and the reason is the review's own**: the caller is the party holding the token and already knows whether it spent it. There is no party the timing informs. **Re-check after D-9** — the bucket layout changes which files are `stat`ed, and a `stat` count that differs by presence across *buckets* would be a different statement. Report the measurement, do not assume it carries |
| A `.burned` leftover that gets quarantined leaks past `purge` (`*.burned` glob misses `…burned.quarantine`) | **Ordered** — A-11 / D-11, folded rather than counted twice, as the review folded it |
| `ClaimStore._sweepable_accounts` re-lists and re-sorts the whole `accounts` directory | **Ordered** — D-10, and it is also F-06's third sweep |

**Nothing else in §3 is left undisposed.** If you find a measurement in either review with no row
in this file and no order above, that is a defect in this file and it is reported as one.

---

## What is explicitly NOT changed

* **The thirteen-step card procedure keeps its order.** §4.12 fixes it and step 8 before step 9
  is the property the order exists for. Ruling 10(b).
* **No new ledger event.** The vocabulary stays at **eleven**; a withdrawal is not a tombstone
  block (§9.13, in terms).
* **No new endpoint and no new path literal.** The notice is published at the existing
  checkpoint path.
* **`card.py` step 11 still honours an issuer-written `payload.devices[i].revoked_at`.** Round
  one gave the reasoning, `PENDING-FIXES.md` P6d addendum three carries the specification
  sentence. **Do not "fix" it into consistency with Ruling 1.**
* **`IssuerDirectory.adopt` still bypasses `_check_pin`.** Documented, not removed. That stands.
* **No guardian set is published, and no code claims a guardian quorum is verifiable.** Charter
  §10 P6d part 4 fixes the only sentence that may be made and A-6's discipline holds.
* **No skew allowance on "the policy in force".** Charter v1.5 §9 settled it and Ruling 11's new
  site inherits the settled rule.
* **`aida-id.v1.fpr` is unchanged** for `issuer_key_id`, `device_id`, `revoked_by`,
  `old_root_fpr` and a device-class `actor_fpr`. Exactly two members move to GFPR.
* **`id/identity/` is untouched.** The v0 suite stays at **56 passed**.

---

## Sent to `PENDING-FIXES.md` (specification matters, not code)

**P6d addendum four** — the third site of the unverifiable-quorum class, `rebind_cancelled` with
`actor_class: "guardian"`, named explicitly; the checkable half is implemented here (B-5) and
the membership half is not closable in code; **and the consequence for `unresolved_recoveries`**,
which charter §12.3 R13 leans on and which nothing states today.

**One further item, clearly marked as smaller and separable:** §4 fixes no bound on
`payload.devices` or `payload.channels`. A byte cap bounds the work only by the cheapest
possible entry, and two conforming implementations will pick two different device caps and
reject each other's cards. This round picks 64 and 32, **as implementation limits, exposed as
keyword arguments, and not as a claim about the specification** — which is what the gap costs
until §4 states one.

---

## Integrator notes

1. **Land `tags.py` + `keys.py` (D-7, D-8) first**, in one branch. Then `ledger.py`'s B-9 the
   same day: splitting them leaves a chain the verifier cannot resolve.
2. **Then `store.py` (A-7…A-12).** Clusters B, C and D-9…D-11 consume it.
3. `ledger._STATE_RULES` handler shapes do not change this round. `_close_recovery` gains a
   parameter; confirm with `grep -rn "_close_recovery" id/`.
4. `GuardianPolicy` gains a member with a default at the end; any test enumerating its fields
   needs updating.
5. `demo.py` needs one line for B-7 and will need its guardian-fingerprint computation moved to
   GFPR once B-9 lands. **Advance the demo to the new construction; do not lower anything to
   make it pass.**
6. `docs/pim/v1-implementation-status.md` moves from "against charter v1.5" to "against charter
   v1.6, with §8.5's `actor_key` lifecycle deferred and disclosed" — §0.5 permits a deferral and
   permits no third state.
7. Re-run the v0 suite: **`py -m pytest id/tests -q`** MUST still report **56 passed**, and
   `git status --porcelain id/identity` MUST be empty. **Not `id/identity` — that path collects
   zero tests and exits 0**, which is a gate that passes by running nothing (Part 0(3)).
8. **Final gate:** `py -m pytest id/tests_v1 -q`. Expect **0 failed** — including the two
   vector tests that are red today, which are B-9's acceptance — and **0 xfailed**, all nine
   markers removed. The vector harness must report 0 not-PASS against V0–**V27**.
   **Report real counts, not expected ones.** The baseline this round starts from is
   **945 passed, 2 failed, 9 xfailed**, and any report that quotes 947 is quoting a number that
   was true before the paper moved.
9. **Say what each sweep found, including "nothing else".** A sweep with no reported result did
   not happen, and a census that is wrong by one is worse than none — F-06 is in this round
   because the last one was.
