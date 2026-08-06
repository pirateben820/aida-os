# Adversarial security review, round three — AIDA-ID v1 after two repair rounds

**Scope.** Every file under `id/aida_id/` (16,868 lines across 18 modules) and every file
under `id/tests_v1/`, read against `docs/pim/review-v1-security.md` (F-01…F-15),
`docs/pim/review-v1-security-2.md` (R-01…R-08) and `id/aida_id/FIX-ORDERS-2.md`
(Rulings 3–6, Clusters A–D, Parts I and II).

**Method.** Three passes, all executed on 2026-08-06, Python 3.12, Windows 11.

1. **All twenty-three prior findings re-run as independent attack scripts**, written from
   the defect descriptions rather than from the shipped tests, in a harness that imports
   nothing from `tests_v1/`. Every row in §1 is a measurement, not a diff reading.
2. A fresh pass aimed where a repair round breaks things: new locking, new sweeps and
   graces, fail-closed checks reachable through an unexpected input shape, error paths,
   costs an anonymous caller can drive, and pairs of controls added by different clusters.
3. A specific hunt for timing-dependent behaviour, prompted by the note that one round-two
   defect only surfaced when the suite ran slowly.

Baseline before this review: `py -m pytest id/tests_v1 -q` → **947 passed, 0 failed,
0 xfailed** in 97.5 s; vector harness 1569 rows, 0 not-PASS, 0 parse warnings, V0–V26.

**One caveat on the numbers, and it is not this package's fault.** `C:/Users/pirat/Desktop/
paper/VECTORS.md` was rewritten *during* this review — it went from 27 numbered vectors
(V0–V26) to 28 (V0–V27, "the withdrawal notice", §9.13) while the attacks were running. The
published chain now carries a `rebind` whose `guardian_sigs[0]` names a fingerprint that is
not in the file's own `key_material` block, so two vector tests that passed at the start of
this review fail at the end of it:

```
test_ledger.py::test_the_published_chain_verifies_under_the_published_key_history
test_ledger.py::test_every_published_block_rebuilds_its_holder_preimages
  ChainError: block 11: rebind.detail.guardian_sigs[0] names a key
  (J3ZQX-166GK-GCQS3-G89M7-9K7MY) that does not resolve
```

Nothing under `id/aida_id/` changed between the two runs. This is paper-to-implementation
drift and belongs to whoever is editing V27, but it should be closed before the next gate
is quoted as green — and it is a live demonstration of why FIX-ORDERS' "report real counts,
not expected ones" rule exists.

**Verdict: blocking issues.** All twenty-three prior findings are closed, and several of
the repairs are better than the orders required. Nine new findings, five of them major.
The most serious (S-01) is a mutual-exclusion failure reachable by an ordinary
wall-clock step on a VM — measured writing a ledger block at a tip another writer held,
which is the unrecoverable fork F-01 and F-02 established. S-04 turns the *refusal* that
F-09 exists to produce into a disclosure of the door's private trust row.

---

## 1. The twenty-three prior findings, re-attacked

Every row was executed. `CLOSED` means the attack was run against this tree and failed to
land.

| # | Finding | Status | What the attack did now |
|---|---|---|---|
| F-01 | `phase_two` race | **CLOSED** | 24 concurrent copies of one valid phase-2 request behind a barrier: **1** card, blocks `['binding','device_added']`, `verify_chain` clean, `live_binding` non-None, 23 losers all `ClaimError`. |
| F-02 | writer builds chains its verifier rejects | **CLOSED** | Two sequential `append(ain,"binding",…)`: the second raises `ChainError: block 1 is a binding event and only block 0 may be`. |
| F-03 | uniform refusal discloses the reason | **CLOSED** | Ten refusals driven through the live `mint_code`/`phase_one`/`phase_two` endpoints — unknown code, wrong issuer, replay, non-object, a bare string, a hand-built statement, a garbage phase-2 request: **one** exception type (`ClaimError`), **one** rendered string. Also **no timing oracle**: medians 1118 µs (never existed) / 1368 µs (consumed) / 1461 µs (live, wrong key), spread ×1.31 over 60 trials each. |
| F-04 | no trust store → VALID | **CLOSED** | `https://evil.example.test` card with the argument omitted → `Outcome.UNEVALUATED`, `ok` False. |
| F-05 | login inherits F-04 → bearer token | **CLOSED** | Full enrol → challenge → respond with `trust_store=None`: `ok` False, `outcome=unevaluated`, `receipt_for` raises `PolicyError`. |
| F-06 | undated key set skips the ceiling | **CLOSED** | `resolved_at=None` → `Outcome.INVALID`, no warning branch. |
| F-07 | `mint` signs members it never verified | **CLOSED** | Five collisions (`payload_extensions` naming `root_key`, `devices`, `ain`; `extensions` naming `issuer`, `signature`) → five `PolicyError`. |
| F-08 | issuer key swapped silently | **CLOSED** | TOFU pin, publish an unrelated key, `resolve(force=True)` → `PinAlarm`. |
| F-09 | door admits on a copied card | **CLOSED** *(but see S-04, S-05)* | Byte-for-byte copy, `proof=None` → `Admission.DENIED`, todo *"log in from a device this card names…"*. |
| F-10 | issuer revocation is a permanent lockout | **CLOSED** | `device_revoked(authority="issuer")` leaves the device in `active_devices` and records an `AdvisoryRevocation`. |
| F-11 | deep nesting / no receipt cap | **CLOSED** | 20 000-deep card → `Outcome.INVALID`, no `RecursionError`; a 4 MB token → `EncodingError` in 2.7 ms. |
| F-12 | lax per-issuer trust floor | **CLOSED** | `min_trust=8` with `IssuerFloor(min_trust=0)` → `PolicyError`. |
| F-13 | lost concurrent trust update | **CLOSED** | Two concurrent −3 penalties from 10 → **4**, no exceptions. |
| F-14 | stores that only shrink on request | **CLOSED** | Five 1-second nonces, wait 7 s, one fresh mint → exactly **1** file. |
| F-15 | normalisation before the length check | **CLOSED** | Two 5 000 000-character rejections in **0.078 ms**. |
| R-01 | `"false"` builds a card-only door | **CLOSED** | `from_json` with `allow_card_only: "false"` → `PolicyError`, no coercion. |
| R-02 | deny sweep deletes what it cannot read | **CLOSED** *(but see S-07)* | Spend a token, truncate its entry to zero bytes, wait past the grace, three unrelated writes: `is_denied` still True and `claim_once` still False; the entry is **quarantined**, not deleted. |
| R-03 | one malformed entry bricks an audience | **CLOSED** | `'2026-13-45T99:99:99Z'` in the directory: `claim_once`, `deny`, `purge` and `is_denied` all return normally. |
| R-04 | challenge is O(outstanding) | **PARTLY CLOSED — see S-03** | Record reads for one mint with 40 outstanding: **0** (was 40). The property the order actually required does not hold. |
| R-05 | `set_honor` unlocked | **CLOSED** | 16 threads, 16 issuers → **16/16** honors on disk, 16 journal rows, no exceptions. Extended to 32 threads mixing `first_contact` and `set_honor` → 32/32, no deadlock, 2.1 s. |
| R-06 | durable pin persists one key | **CLOSED** | Issuer publishing two keys, resolve, restart with a fresh directory over the same pin store → clean, no `PinAlarm`. |
| R-07 | the lock's recovery admits a second holder | **CLOSED on Windows — see S-02** | The reviewer's own construction now yields `['holder in','holder out','waiter in','waiter out']`. The waiter is stopped by Windows refusing to unlink an open file, not by the token check; see S-02. |
| R-08 | the housekeeping clock is the caller's | **CLOSED** | Five outstanding challenges, then `challenge(issued_at=now+10y)` → `PolicyError` at the door, **5/5** survivors redeemable. |

Three repairs are worth naming as better than ordered. `claim`'s refusal surface is uniform
in *type* and in *timing*, which is the part a server actually needs.
`store.sweep_expiring_directory` is one shared rule with a real cursor and a wrap
correction, and its "never delete what you cannot read" is stated and implemented in one
place. `_release_own_lock`'s token check is exactly the right primitive — which is what
makes S-02 a sweep failure rather than a design failure.

---

## 2. New findings

Severity is about the deployed consequence.

### S-01 — MAJOR — a wall-clock step breaks every live lock, and two writers append to one chain

`id/aida_id/store.py:553-565` (`_lock_is_broken`), `:665`, `:692-698`

`exclusive_lock` uses `time.monotonic()` for its own deadline — so the module knows the
difference between the two clocks. A *holder's* age is measured differently:

```python
return time.time() - taken_at > stale_after
```

`taken_at` is another process's wall clock, which is the only clock two processes share.
Any forward step larger than `STALE_LOCK_SECONDS` (60 s) therefore makes **every live lock
in the deployment read as abandoned at once**. On an alpha that runs in VMs only, the three
routine sources are an NTP correction after a long-running clock drift, a suspend and
resume, and a hypervisor catch-up.

**[measured]** ageing a live holder's own `taken_at` by 61 s — byte-for-byte what the step
produces — and then acquiring:

```
trace = ['holder in', 'second writer in', 'second writer out', 'holder out']
```

and against a real chain:

```
LedgerStore.append(...) -> appended index 1 while another writer held the lock
```

Two writers computing `prev_hash` from one tip is the fork `_exclusive`'s own docstring
names, and it is unrecoverable because the ledger is append-only. The same lock is what
`TrustStore.apply`, `TrustStore.open_row`, `TrustStore.set_honor`, `Door.admit` and
`IssuerDirectory._check_pin` all serialize on.

Two aggravating details, both of the class the orders keep naming:

* **The break is silent everywhere it matters.** `exclusive_lock`'s docstring: *"Breaking a
  stale lock is deliberately noisy rather than silent: the caller is told which lock it
  broke and what was in it, because a lock that had to be broken means a writer died
  mid-operation."* `grep -rn "on_broken" id/aida_id/` returns **only `store.py`**. No
  caller in the package passes one. The noisy-break guarantee is unreachable, which is
  `TagRow.signers` before D-2 — written, never read.
* **The staleness test is one-sided.** A `taken_at` in the *future* (a backward step)
  yields a negative age, so the lock can never be broken and every writer on that key waits
  out its full timeout until the clock catches up. D-4 fixed exactly this shape in
  `card.py` step 8 and the sweep did not reach here.

**Fix.** A lock's liveness cannot rest on a shared wall clock alone. Refresh the record
periodically and treat an unrefreshed lock as stale (a lease), or record a monotonic
process start token alongside the pid and require the pid to be *gone* before a break; at
minimum, refuse a `taken_at` more than `SKEW_SECONDS` in the future and pass `on_broken`
from `ledger._exclusive`, `trust`, `door` and `issuers` so an operator learns that a lock
was broken under a live writer.

Test: `test_a_clock_step_does_not_break_a_lock_someone_is_holding`.

### S-02 — MAJOR — the break path unlinks a lock it never proved was debris

`id/aida_id/store.py:568-586` (`_release_own_lock`), `:692-693`

D-1 part 2 gave the **release** an ownership token and it is right:

```python
if held.get("token") != token:
    return False
return _unlink_durably(lock_path)
```

The acquire loop's recovery, twenty lines above, is the same act with no such proof:

```python
if stale or debris:
    _unlink_durably(lock_path)
```

It unlinks whatever holds the name having established only that the file looked empty for
a while, or that a record it read one poll ago was old. Same file, same round, same class,
one site fixed.

The window is the one the module documents and deliberately does not remove:
`create_exclusive` publishes the name and *then* writes the record. R-07's own construction
now fails to land — but it fails because of Windows, not because of the code. Python opens
without `FILE_SHARE_DELETE`, so while the holder's descriptor is open the waiter's
`_unlink_durably` exhausts its hundred retries and gives up. On POSIX `unlink` succeeds on
an open file and the holder writes on into an orphaned inode with `create_exclusive` still
returning True. **AIDA OS ships on Arch Linux.**

**[measured]** with the descriptor closed — a faithful model of POSIX unlink semantics, and
strictly *weaker* than what POSIX actually permits:

```
trace = [('waiter in', 5.12), ('holder in', 7.02), ('holder out', 9.02), ('waiter out', 9.12)]
```

Two writers held one store key at once, for two seconds.

**Fix.** The break needs the same proof the release has. Read the record and remember what
was read; unlink only if the file still holds byte-identical content at the moment of the
unlink (or, better, `os.replace` a tombstone so the decision and the act are one
operation). And note in `store.py` that the mitigation currently depends on a Windows file
sharing rule, because a reader of the passing suite will otherwise conclude R-07 is closed
on every platform.

Test: `test_breaking_a_lock_removes_only_a_lock_that_is_really_debris`.

### S-03 — MAJOR — R-04's requirement is not met: one anonymous request still costs O(directory)

`id/aida_id/store.py:434-451`

B-2's acceptance was stated as a property, and it is the right property: *"The marginal
cost of one anonymous request MUST NOT depend on how many other anonymous requests are in
flight."* The mechanism delivered half of it. Record reads are genuinely at **zero** — the
mtime stamping is elegant and `NonceRecord.from_json` is called no times by a sweep. What
the budget does not bound is what runs before it:

```python
with os.scandir(directory) as entries:
    for entry in entries:
        ...
        names.append(entry.name)
...
names.sort()
budget = policy.budget if policy.budget > 0 else 1
```

The whole directory is enumerated and sorted on **every** call; the budget is applied to
the window afterwards.

**[measured]**, budget fixed at 64 entries examined throughout:

| entries in the directory | per sweep |
|---|---|
| 500 | 10.9 ms |
| 5 000 | 40.0 ms |
| 20 000 | 118.1 ms |

≈5.9 µs per entry. The nonce store's steady state is `rate × CHALLENGE_TTL_SECONDS`, so the
work per second is still `5.9 µs × 120 × rate²` and a single-threaded verifier saturates at
roughly **thirty-seven challenges a second**, doing nothing but enumerating. R-04 measured
six. The constant improved by an order of magnitude; the shape did not change, and the
shape is what the order asked for.

End-to-end, `FileNonceStore.mint` measured 18.8 ms at 250 outstanding and 32.2 ms at
10 000; the fixed part is the `fsync`, the growing part is this.
`FileDenyList._write` is the twin and additionally reads up to 64 records per presentation,
because its `expiry_of` opens each one.

**Fix.** The cost of one request must not be a function of the directory. Either partition
the store by expiry bucket (a subdirectory per TTL window, so a sweep opens one bucket and
the rest are `rmdir`), or keep a time-ordered index the sweep reads instead of the
directory. `os.scandir` without materializing and sorting all names would also cut it —
take the first `budget` entries after the cursor from the iterator itself.

Test: `test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory`.

### S-04 — MAJOR — the refusal for want of proof discloses the door's private trust row

`id/aida_id/door.py:744-758`, `:759-764`

F-09's repair is correct: a card alone is refused with `NEEDS_PROOF`. But
`check_admission` reaches that refusal having already read `trust_store.honor(issuer)` and
`trust_store.row(issuer, ain)`, and `refuse()` — the closure that builds every refusal —
puts both on the result:

```python
trust=None if row is None else row.trust,
rank=None if row is None else row.rank,
```

**[measured]** a byte-for-byte copy of a public card, `proof=None`, at a door that has
never seen the presenter:

```
decision='denied'  trust=9  rank='admiral'  honor='full'  stage='verified'
ain='AIDA-TEST-CHAR-M014-K'  issuer='https://id.example.test'
detail='no proof of key possession was presented'
```

A card is public, served by lookup and copyable — that is the premise of F-09 and of this
very refusal. So the door's local reputation for **any** holder is readable by anyone who
can obtain that holder's card, with no key, no signature and no nonce. `trust.py`'s own
rationale for keeping labels local is that a verifier's opinion of a person is not the
issuer's to publish; the score is the same kind of object and this publishes it.

Round one closed F-03 because *"a server that returns `str(exc)` — the obvious thing to do
with an exception whose entire documented purpose is to be uniform — reinstates the
oracle."* `AdmissionResult` is worse than an exception string: `todo` is documented as
*"prose meant to be shown to a person verbatim"*, so a deployment is actively encouraged to
render the object, and `trust`, `rank`, `honor` and `stage` are public attributes beside it.

**Fix.** A refusal that reaches no policy step must carry no policy result. Populate
`trust`, `rank`, `honor` and `stage` only from the point at which the presenter has bound
themselves to the subject — that is, only after `proof_failure` returned None. The
`NEEDS_PROOF` and `NEEDS_CURRENT_STATE` refusals should carry `place_id`, `decision` and
the todo line and nothing else.

Test: `test_a_refusal_for_want_of_proof_discloses_nothing_about_the_subject`.

### S-05 — MAJOR — an anonymous presentation buys about a millisecond of verifier CPU per kilobyte

`id/aida_id/card.py:1224-1300` (`mint`), `:1402-1415` (`STEPS`), `door.py:781-783`

`Door.check` runs `verify_for` **before** it asks for proof, so the whole thirteen-step
procedure is reachable by anyone who can open a connection. The cheap rejection — the
envelope signature — is step 9. Steps 5 and 6 run first, walking every member and applying
the low-order-point and canonical-encoding rules to every key in `payload.devices`. Nothing
bounds how many there are: `mint` takes the list as given, and `MAX_CARD_BYTES` is the only
bound on the document.

**[measured]** on a 60 651-byte card carrying 190 devices:

| input | cost per call | outcome |
|---|---|---|
| replayed genuine copy | **153.0 ms** | `UNHONORED` |
| same card, `signature` replaced with 86 `A`s | **62.8 ms** | `INVALID` |
| `{"junk":"x"}` | 0.07 ms | `INVALID` |

and through the door, on the F-09 path that refuses:

```
anonymous no-proof door check on a copied card: 145.8 ms each -> Admission.DENIED
6 requests/second saturates one core
```

The forged-signature figure is the one that matters: an attacker with **no valid material
at all** — no key, no issuer, no genuine card — pays for 60 KB of upload and buys 63 ms of
verifier CPU. The replayed-copy figure is worse and needs only a public document.

**Fix.** Two things, and both are cheap. Put a count bound on `payload.devices` (and on
`channels` and `agreements`) in `mint` and in step 5, so the expensive work has a ceiling
that is not the byte cap. And check the envelope signature before the per-device work: a
card whose issuer signature does not verify has nothing worth walking.

Test: `test_a_card_that_fails_its_signature_is_refused_before_the_expensive_work`.

### S-06 — MINOR — `card.mint` builds cards its own verifier refuses

`id/aida_id/card.py:1224-1300`

F-02 was *the ledger writer builds chains its own verifier rejects*, and the repair put the
verifier's genesis predicate inside `append`. `mint` has the same shape and never got the
same treatment.

**[measured]** 400 devices produced a **131 842-byte** card against `MAX_CARD_BYTES =
65 536`. `verify_card` refuses it at step 1 as bytes (`Outcome.INVALID`) and reaches the
policy step as a mapping (`Outcome.UNHONORED`) — so whether the artifact an issuer has just
signed is verifiable at all depends on which argument type the verifier is handed. Round
one recorded that asymmetry as an observation on the reading side; with an unbounded writer
it now has a producer.

**[measured]** the same call accepts **300 entries naming one device identifier**.
`login.device_entry_of` refuses exactly that and says why — *"two entries under one
identifier make 'which key signed this' a question the document cannot answer"* — and
`verify_card` step 11 appends the identifier to `active` three hundred times and reports
`active_devices` of length 300. No decision path in the tree is currently fooled (step 11's
`device_ids` comparison is set-based and revocation wins), but a caller counting
`active_devices`, or a future rule reading `active[0]`, is one line from being wrong.

**Fix.** `mint` canonicalizes what it is about to sign anyway; measure it and refuse a
document over `MAX_CARD_BYTES`, and refuse a `devices` list with a repeated `id`. A writer
that cannot produce an unverifiable artifact is the rule F-02 settled.

Test: `test_mint_does_not_build_a_card_its_own_verifier_rejects`.

### S-07 — MINOR — a quarantined entry is invisible to every sweep, including the operator's

`id/aida_id/store.py:119-122`, `:490-493`; `receipts.py:616-627` (`quarantine_path_for`), `:678-700` (`purge`)

Quarantining rather than deleting is the right call and closes R-02 properly. What it does
not do is leave a way out. `_NOT_A_RECORD_SUFFIXES` excludes `.quarantine` from the
`os.scandir`, so the operator's own `purge()` — the repair path R-03 exists to keep
working — cannot see one either.

**[measured]** a spent token whose entry was truncated and set aside: it survives five
`purge()` calls long after its own `expires_at`, `is_denied` reports it denied forever, and
`claim_once` refuses forever. The count only ever grows and nothing in the package removes
one.

R-03's own words were that the store *"cannot heal itself and the only recovery is a human
with a shell"*. That is again true — narrowly, for the entries the R-02 repair creates, and
fail-closed rather than fail-open, which is why this is minor rather than major.

**Fix.** `purge()` should walk quarantined entries too and remove one whose *stated* expiry
has passed, or — since the whole point is that the expiry is unreadable — remove one older
than a long horizon (the receipt TTL ceiling, `MAX_RECEIPT_TTL_SECONDS`, is the natural
bound: past it, no receipt the entry could name is still valid). Report the count so an
operator can see the store is accumulating evidence.

Test: `test_purge_can_clear_an_entry_a_sweep_set_aside`.

### S-08 — MINOR — `SweepPolicy` is the one new knob with no validation, and a bad member makes a sweep raise

`id/aida_id/store.py:378-383`, `:453`, `:491`

`purge_every` is guarded twice over in both stores — `isinstance(value, bool)` first,
because a bool is an int, then a range check, each with its own typed error. The two knobs
published beside it in the same round, in the same contract (E-0), reach the mechanism
completely unchecked.

**[measured]**

```
SweepPolicy(budget="64")     -> FileNonceStore.mint RAISES TypeError:
                                '>' not supported between instances of 'str' and 'int'
SweepPolicy(budget=0)        -> silently becomes 1
SweepPolicy(budget=-3)       -> silently becomes 1
SweepPolicy(grace_seconds=-1)-> quarantined an entry zero seconds old
```

The first breaks the one requirement D-3 wrote down as un-tradeable: *"`sweep_expiring_
directory` **never raises**… a sweep can never turn a write that would have succeeded into
a failure."* It does, out of a mint, on a `TypeError` that is not even an `AidaIdError`. The
last one disables the grace and quarantines a write in flight — the exact window the grace
was added to hold open, reachable by configuring the object that holds it.

The silent corrections are C-5's class as well: *"a configuration value that is silently
repaired instead of refused."*

**Fix.** `SweepPolicy.__post_init__`: `budget` is an `int`, not a `bool`, and at least 1;
`grace_seconds` is a real number, not a `bool`, and not negative. `EncodingError` for the
type and `PolicyError` for the range, matching `purge_every` beside it.

Test: `test_a_sweep_policy_refuses_a_member_that_is_not_a_number`.

### S-09 — MINOR — an anonymous presenter grows the door journal without bound

`id/aida_id/door.py:951-979` (`admit`), `:1067-1078` (`_journal`)

`Door.admit` journals **every** decision, refusals included, through
`store.append_store_line` — which opens, writes and `fsync`s. There is no bound, no
rotation, no TTL and no sweep, on the only store in the package with none: F-14 put one on
the nonce store and R-04 rebuilt it, R-02 and R-03 put one on the deny list, and B-2's
sweep of "unauthenticated entry points" did not reach `door.admit`.

**[measured]** 50 refused presentations of one copied card → 50 journal rows, 15 100 bytes,
about 302 bytes and one `fsync` per request. The presenter needs nothing but a copy of
somebody's public card.

Combined with S-05 the two multiply: each request costs the door 145 ms of CPU *and* a
synchronous 302-byte disk write.

**Fix.** Journal admissions and mutes; do not journal a refusal that reached no policy step
(the `NEEDS_PROOF` and `INVALID` paths), or rate-limit and rotate the journal. An audit
trail an anonymous party writes to is not an audit trail.

Test: `test_a_refused_anonymous_presentation_does_not_grow_the_door_journal`.

---

## 3. Observations that did not become findings

- **`proof_failure` checks `ok` on one branch and not the other.** `door.py:653` refuses a
  `LoginResult` whose `ok` is False; the `ReceiptVerification` branch below it checks the
  subject and the audience and never asks whether the receipt verified. It is safe today
  because `verify_receipt` raises rather than returning a failed verification, so the type
  only exists when it passed — but it is the asymmetric-sibling shape that produced R-01,
  R-02 and R-05, and one line makes it symmetric.
- **`store._SWEEP_CURSORS` is a module global, keyed by directory string, never pruned.**
  **[measured]** 300 sweeps of 300 distinct directories left 300 entries. Bounded by the
  number of store directories a process ever touches, which for a multi-tenant verifier is
  a per-issuer count. Small, but it is process state that only grows.
- **An abandoned empty lock costs 5 s to reclaim, and cannot be reclaimed at all by a
  caller whose timeout is under `MINT_GRACE_SECONDS`.** **[measured]** default
  `timeout=10.0` acquires in 5 095 ms; `timeout=4.0` raises `PolicyError` after 4 004 ms
  every time. No in-tree caller passes a short timeout (`ledger._exclusive` defaults to
  10 s), so this is a note for anyone who tunes it: below five seconds the debris path is
  dead and a crashed writer is a permanent denial of service on that key, which is the
  outcome the owner record was added to prevent.
- **`FileDenyList.purge` and `FileNonceStore.purge` share the automatic sweep's global
  cursor**, so an operator's full walk moves the write path's resume point. Harmless — both
  wrap — but the two are documented as independent and are not.
- **`is_denied` is measurably slower for a token that is present** (768 µs vs 235 µs,
  **[measured]**). Not an oracle: the caller is the party holding the token and already
  knows whether it spent it.
- **A `.burned` leftover that gets quarantined leaks past `purge`.**
  `FileNonceStore._leftovers` globs `*.burned`, so `<digest>.json.<hex>.burned.quarantine`
  is invisible to it as well as to the shared sweep. Same root cause as S-07, one directory
  over; folded into that finding rather than counted twice.
- **`ClaimStore._sweepable_accounts` re-lists and re-sorts the whole `accounts` directory
  on every budgeted call**, exactly as `sweep_expiring_directory` does. **[measured]**
  `mint_code` at 200 / 800 / 3 000 outstanding enrolments grew sub-linearly here because
  the `fsync` dominates, so it did not clear the bar for a finding on its own — but it is
  the same mechanism as S-03 and the same fix closes both.

---

## 4. Running the tests

```
py -m pytest id/tests_v1 -q
# 945 passed, 2 failed, 9 xfailed
# the two failures are the V27 vector drift described at the top of this file,
# not the nine findings below; at the start of this review the same command
# reported 947 passed, 0 failed, 0 xfailed

py -m pytest id/tests_v1/test_security_findings.py -q --runxfail \
    -k "clock_step or really_debris or size_of_the_directory or discloses_nothing \
        or expensive_work or own_verifier_rejects or set_aside or not_a_number \
        or door_journal"
# 9 failed -- each with the finding's own assertion
```

The nine new tests use `xfail(strict=True)` on the contract the earlier rounds set: a fix
produces XPASS and this file stops passing until the marker is removed. Every one of them
was watched failing, for the reason its docstring gives, against the tree that reported
947 passed and 0 xfailed.

**Would I put this behind a real identity system? Not yet.** The cryptographic core is in
good shape — three rounds of attack have not moved a signature, a canonicalization, a
domain separation or a key check, and the claim endpoint is now uniform in string, type and
timing, which is rare. What is not in good shape is the layer underneath: mutual exclusion
rests on a shared wall clock (S-01), the recovery path can still take a live lock (S-02),
and every anonymous-facing entry point has a cost an attacker chooses (S-03, S-05, S-09).
S-01 alone produces the unrecoverable ledger fork that F-01 and F-02 were written to
prevent, and it needs no attacker at all — a VM resume is enough.
