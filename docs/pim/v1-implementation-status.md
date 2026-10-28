# AIDA-ID v1 — implementation status

The reference implementation of the v1 specification lives in
`id/aida_id/`, with its tests in `id/tests_v1/`. It is **additive**: the v0
system in `id/identity/` is untouched and its 56 tests still pass.

Verified by running it on Windows, 2026-08-06, **after round five's repair and
the integration pass that landed it, against charter v1.6**.

```
py -m pytest id/tests_v1 -q    1142 passed, 0 failed, 0 skipped, 0 xfailed
                               (three consecutive runs: 216.2 s, 231.2 s, 228.8 s)
py -m pytest id/tests    -q      56 passed
py -m aida_id.demo               completes, exit 0, no arguments, no network
vector harness                   1692 rows, 0 not PASS, 0 parse warnings, V0-V27
git status --porcelain id/identity   empty
```

## 2026-10-28 — REAL from anchors (branch `feat/real-anchors`)

The rule changed: a card starts LOCAL (`verified`) and becomes REAL once its anchors earn 100
trust points (countersign 100, onion 100, vouch 40 cap 100, linked account 50 cap 75, play
history 50, passkey 25). `aida_id/anchors.py` carries it; `card`, `door`, `ledger`, `tags`,
`login` and `claim` read it; the v0 package gained `identity/anchors.py`, so **v0 is no longer
untouched** — its grade, funnel and to-do list follow the same rule, and a pre-rule onion still
counts. Spec: charter v1.7, `FIXES-7.md`, §6.11, vectors V28–V34. Full write-up:
`docs/pim/real-anchors-2026-10-28.md`.

```
pytest id/tests_v1 -q    1209 passed   (Harbor WSL, Python 3.12.3, vectors V0-V34)
pytest id/tests    -q      74 passed
python -m aida_id.demo     completes, exit 0
spec build_checks.py       11/11 PASS, fixpoint over two passes
```

Not built: an HTTP process serving `POST /identity/anchors` (the semantics are `Issuer.add_anchor`
and friends); the live site still issues every card at `verified`.

**If you are inheriting this cold, read [The final word on this
implementation](#the-final-word-on-this-implementation) first.** It states what
is built, what is not, what five review rounds found, and what this code is and
is not fit for. Everything below it is the detail behind those claims.

**What the integration pass added on top of round five's repairs.** Two fixers
landed U-01…U-07 and F5-01…F5-03 on disjoint modules; the pass that put them
together re-walked the package for both of round five's classes independently
of what either reported, and found **eight more instances of class (b), one of
class (a), one duplicated rule, and one unenforced MUST**. All are closed and
all are in [the sweep report](#the-integration-pass-the-two-round-five-classes-swept-independently).
The one worth naming here is §9.13: `login.verify_receipt` had no `withdrawn`
parameter at all, so a consumer holding a withdrawal notice went on honouring a
receipt minted before it arrived for up to `MAX_RECEIPT_TTL_SECONDS`. The
census in `door.require_withdrawal_index` recorded that site as knowingly open;
it is closed now, on the same REQUIRED discipline `accepted_issuers` and
`deny_list` already had there, and the census is complete.

**The suite has no skips again, and the one it had is worth naming.** Round
four's repair to the lock's machine identity made a `DEAD` verdict require the
record to name *this machine* — the whole point of the fix, since two VMs
booted from one ISO share a hostname. `test_trust.py`'s dead-holder test builds
its record by hand and was never updated, so `holder_liveness` returned
`UNKNOWN` and the test took its `pytest.skip` branch — **on every platform**,
with a message that said *"this platform cannot affirmatively probe a departed
process"*, which was not the reason. A repair silently disabled the test that
asserts the property the repair exists to deliver, and a green report could not
tell the difference. It is fixed by adding the `machine` member the record now
needs: **skipped → passed**, observed.

**The v0 gate command in every prior orders file failed open and is corrected
here.** `py -m pytest id/identity -q` reports `no tests ran in 0.02s` and
**exits 0** — v0's suite lives in `id/tests/`, not beside its package. A gate
that runs nothing and reports success is the `TagRow.signers` defect wearing a
test runner. The gate is `py -m pytest id/tests -q` and it asserts the **count**
(56), not the exit code.

**Round three closed 15 findings and the character of the round changed.** The
identity-forgery defects were gone; what remained was concurrency, information
disclosure, and unbounded cost to anonymous callers — the defects of a system
that works and is not yet safe to expose. The measurements the reviewers took,
re-run on this tree after the repair:

| Measurement | Before | After |
|---|---|---|
| One anonymous `challenge` (nonce mint), 500 / 5 000 / 20 000 outstanding | 10.9 / 40.0 / 118.1 ms | **1.97 / 2.01 / 2.11 ms**; directory entries enumerated per request: **1, at every size** |
| One anonymous receipt presentation, same sizes | same shape | **5.26 / 5.16 / 5.10 ms**; **1 entry enumerated** |
| One anonymous door check on a copied card | 145.8 ms (190 devices) | **0.009 ms**, at 1 device and at the 64-device cap alike |
| What that refusal discloses | `trust=9 rank='admiral' honor='full' stage='verified'` | **`trust=None rank=None honor='none' stage=None`** |
| Journal growth per refused presentation | 50 rows, 15 100 bytes, one `fsync` each | **0 rows, 0 bytes**; `Door.refusals` counts 50 |
| Lock: holder's `taken_at` aged 61 s (an NTP step) | `['holder in', 'second writer in', 'second writer out', 'holder out']` | **`['holder in', 'holder out', 'second writer in', 'second writer out']`** |
| Lock: holder descheduled inside publication | `[('waiter in',5.12),('holder in',7.02),('holder out',9.02),('waiter out',9.12)]` | **unreachable**: the record is `os.link`-ed into place already complete — 113 bytes staged, target absent, one operation |

The per-request milliseconds that remain are `fsync`, not enumeration. That is
the point of the number beside them: the entries a request pulls out of the
filesystem no longer move with the size of the store, which is the property
B-2 stated and R-04 did not deliver.

## Round four and round five — what the reviewers measured, re-measured

Round four returned **not shippable** from both reviewers against a suite that
was green at 1062. Two blocking majors, and both were a round-three repair
producing the failure it was written to prevent, in a place the repair's own
docstring asserted it could not happen. Every number below was produced by
running the code on this tree, not read off a diff.

| Measurement | Round four | Now |
|---|---|---|
| **T-01 / F4-01** single-use receipt, spent at `:59:10`, presented again at `:00:01` | `ok=True` — **replay accepted** | `claim_once` → **False**, both `FileDenyList` and `MemoryDenyList` |
| **T-01 / F4-01** explicit `deny`, then `is_denied` at `:59:15` / at `:00:01` | `True` / **`False` — the revocation lapsed** | **`True` / `True`** |
| **F4-01 site 2** operator `purge` 10 s past `expires_at`, then present inside the skew | removed 1, receipt **ACCEPTED again** | **removed 0**, still denied |
| **F4-01 sites 4/5** the same against `MemoryDenyList` | removed 1, **ACCEPTED again** | **removed 0**, still denied |
| **T-05** `deny` at an expiry past the last bucket any reader consults | wrote a record nothing reads; 200 buckets survived 20 sweeps | **`ExpiryError`** — a store refuses an expiry it cannot keep |
| **T-02** liveness of a lock held by a same-hostname second machine | **`dead`** → lock broken, second writer appended | **`unknown`** → the full watch runs; `machine_identity()` resolves and this process still reads `alive` |
| **T-03** 20 anonymous presentations at an `allow_card_only` door | 20 journal rows, `trust=0 rank='crew' honor='full' stage='verified'` | **0 journal rows**, `trust=None rank=None honor='none' stage=None`; 25.7 ms each, which is the documented and unavoidable price of admitting on a card |
| **T-04 / F4-02** `verify_response` with `withdrawn` omitted | `VALID`, receipt minted for an erased subject | **`PolicyError`** naming §9.13 and `ledger.PinStore.is_withdrawn` |
| **T-06** 1.0 s polling a held lock | 44 `os.open`, 44 `os.fsync` | 48 polls, **0 `os.open`, 0 `os.fsync`** |
| **T-07** `exclusive_lock(stale_after=0.001)` | accepted; two writers in one critical section | **`PolicyError`** |
| **F4-06** break a tokenless lock record with `token=None` | **True** — the file was removed | **False**, file intact |
| **F4-04** `login` block on a chain with no declared serving mode | `note=` still carried the superseded SHOULD NOT | `refuse_public_login_blocks(blocks, serving)` — `serving` positional and required, `None` refused |

### Round five's own ten, before and after

The reviewers' round-five findings, re-measured on this tree after the repair
and the integration pass.

| Finding | Round five measured | Now |
|---|---|---|
| **U-01** `FileDenyList._sweep` deletes on the host clock while everything else decides on the caller's | caller lag 3 900 s: a spent single-use receipt **accepted a second time**, and an explicit revocation **lapsed** after one unrelated `deny`. Smallest skew that destroyed a live record: **2 576 s** | caller lag 7 200 s: first `claim_once` True, replay **False**; the revocation survives. `_sweep(self, keep, *, now)` — the instant is threaded, and `path_for` / `quarantine_path_for` answer on it too |
| **U-02** three unbounded staleness knobs | `freshness_max_age_seconds=10⁹` → `VALID`; `skew_seconds=60 d` on an expired card → `VALID`; `key_set_max_age_seconds=10⁹` → `VALID` | all three **`PolicyError`**, and the ceiling itself still verifies. Plus eight more knobs found by the integration sweep, all bounded |
| **U-03** the anonymous cost moved, not removed | 50 anonymous presentations → 50 durable writes, 50 lock acquisitions, 21.6 ms each (47.1 ms at 64 devices); disclosed price said 24/30 ms | a repeat presentation of an unchanged member is **a read**: no durable write and no lock. The two disclosed numbers are re-measured (**5.0 ms / 46–48 ms**) and say how they were taken |
| **U-04** §9.13 enforced at exactly one call site | `verify_receipt` accepted a pre-notice receipt for a withdrawn subject; `grep withdraw door.py receipts.py` → nothing | asked at **seven** sites, with the census in `door.require_withdrawal_index` and one entry (`card.verify_card`) recorded as deliberately not asking and why |
| **U-05** the lock watch evicts oldest-first | 300 concurrent contended waiters evicted the entry closest to maturing; the abandoned lock is then never reclaimed | eviction is by **recency of observation** — the lock a waiter is still watching survives, the one nobody has looked at is dropped |
| **U-06** two logins in one second mint one token | `t1 == t2` is `True` | **unchanged, and deliberately deferred.** A `jti` is a wire-format change to a closed member set with published vectors behind it. Availability only; the consequence is stated in gap-list item 6 |
| **U-07** `exclusive_lock`'s `timeout` has a floor and no ceiling | `timeout=10⁹` accepted | **`PolicyError`**, ceiling `MAX_LOCK_TIMEOUT_SECONDS` |
| **F5-01** `effective_at = quorum_at + 259 200 s` unchecked | a `rebind` declaring quorum and execution at the same instant was **ACCEPTED** | `ChainError` naming §10.5.2, with no tolerance — it is a relation between two members of one signed block, not a clock comparison |
| **F5-02** a docstring asserting an asymmetry the function does not have | the paragraph claimed the device/guardian veto difference was implemented | rewritten to what is true: the two differ in what *authorizes* them; the charter's suspends/cancels distinction is issuer-side and is gap-list item 1 |
| **F5-03** one `gfpr_key` per chain, where §4.11 makes it fresh per `policy_seq` | a chain spanning two policies could not be verified whole in one call | `verify_chain(gfpr_key=...)` takes `bytes` **or** `Mapping[int, bytes]` keyed by `policy_seq`, selected per block through the policy in force |

### Round five: the class that would not die, swept as a class

Three findings in round four were the same shape as four findings two rounds
earlier, reintroduced by the code written to fix them: **a check that
disappears rather than fails when its input is missing.** Those three are
closed above. The instruction this round was the one that has ever worked —
*an order names an example; you are responsible for the class* — so the whole
package was swept for the shape by a program rather than by reading.

**A note on numbering, because two different things wear a `U`.** The
reviewers' round-five security findings are **U-01…U-07** and are tabulated in
["Round five's own ten"](#round-fives-own-ten-before-and-after). The five
defects *this tree's own sweep* found are numbered **SW-01…SW-05** below. They
were originally both called `U`, which is exactly the kind of collision a
census cannot survive.

The sweep is an AST pass over all 18 modules with three probes: a parameter
whose default is `None`/`False`/`()`/`{}` and whose body gates a check on that
parameter being present; a mapping lookup whose absent value feeds a
comparison in a deciding context; and a conditional whose body performs a check
and whose test is satisfied only by presence. It returned **11 candidate sites**,
plus 153 `.get(` lookups and 2 `getattr(` calls read by hand. Every one is
dispositioned here — including the ones that are fine, because a census that is
wrong by one is worse than none.

| Site | Absent means | Disposition |
|---|---|---|
| `issuers.verify_onion_proof(nonce=None)` | the single-use challenge check does not run | **DEFECT — fixed (SW-01).** Measured: a captured proof re-verified `True` with the argument omitted, while the same proof against a wrong nonce raised. Charter §8.2.2 makes the proof an answer to a minted nonce; there is no conforming call without one. `issuer` and `nonce` now raise when absent, naming `check_onion_ownership` as the driver. |
| `issuers.verify_onion_proof(issuer=None)` | the proof is not bound to the locator it was requested for | **DEFECT — fixed (SW-01).** Same raise. |
| `ledger.verify_withdrawal(now=None)` | the future-dating refusal does not run | **DEFECT — fixed (SW-02).** Measured: a notice dated a year ahead verified clean. A clock is not a policy input — there is always a real one — so the safe form is a **default to `now_ts()`**, not a raise: the check now runs on every call and refuses nothing a past-dated notice can do. |
| `ledger.Pin.from_checkpoint(issuer=None)` | `checkpoint.get("issuer", issuer)` — the document silently overrules the caller | **DEFECT — fixed (SW-03).** Measured: a checkpoint naming `https://evil.example.test`, passed with `issuer="https://good.example.org"`, produced a pin whose issuer was the evil one, no error. A stated expectation is a check, not a fallback. |
| `ledger.check_consistency(...)` | no observation is bound to the pin's own subject | **DEFECT — fixed (SW-05).** A false *pass* was unreachable (the hash chain binds `EXTENDED`), but a checkpoint for another AIN reached `ALARM_FORK` — an accusation of equivocation recorded against an issuer that had done nothing. |
| `receipts.DenyList.deny` / `.claim_once` (no `now`) | the retention bound is decided on a second clock | **DEFECT — fixed (SW-04).** `is_denied` took the caller's `now` (R-08's rule) and its two siblings did not, so one `verify_receipt` call decided acceptance at `reference` and retention at `now_ts()`. |
| `card.device_attestation(device_id=None)` | the id is **derived** from `sign_key` | **Not the class.** Absence computes the value the check would compare against; a supplied value is checked and never trusted. |
| `claim.ClaimStore.sweep(budget=None)` | falls to the policy budget | **Not the class.** A resource bound, not a check, and `SweepPolicy` refuses a budget below 1 (S-08). |
| `ledger.verify_chain(subject=None)` / `verify_checkpoint(subject=None)` / `verify_withdrawal(subject=None)` | no caller expectation is stated | **Not the class.** The check that matters — every block names one subject — always runs, and the verdict *carries* the subject, so a caller cannot read absence as agreement. Every in-tree consumer binds it: `freshness_from_chain` passes `verdict.subject` down to the checkpoint and `login.verify_response` puts `Freshness.covers(issuer, ain)` between the chain and the decision. |
| `login.freshness_from_chain(checkpoint=None)` | no truncation evidence | **Not the class.** Absence selects a *declared, recorded* evidence mode: `Freshness.source` reads `"chain"` rather than `"checkpoint"`, and the chain is still verified whole. |
| `login.verify_receipt(deny_list=None, single_use=False)` | no store to record a presentation in | **Closed in round four.** `single_use=True` with no `deny_list` raises; with no store there is no revocation state to consult, so there is no check to skip. |

**153 `.get(` lookups and 2 `getattr(` calls, read by hand.** Both `getattr`
calls are `getattr(os, "O_BINARY", 0)` platform probes. Of the `.get(`
lookups, every one in a deciding position fails closed by construction —
`document.get(x) != EXPECTED` refuses when the member is absent, because
`None` equals nothing the code expects. The two that did not are SW-03 and
SW-05 above. `door.PlaceRequirement.from_json` defaults `allow_card_only` to
`False` and `accepted_issuers` to `{}`, and **an absent or empty
`accepted_issuers` denies everyone**, so a door record missing everything
admits nobody.

### The integration pass: the two round-five classes swept independently

Round five's two criticals were both a *class*, not a site, so after the two
fixers landed U-01…U-07 and F5-01…F5-03 the whole package was walked again for
both shapes, from the code rather than from what the fixers reported. Every
candidate below is dispositioned, including the ones that are fine.

#### (a) A decision taken against a clock other than the one threaded into the operation

Probe: every call to `now_ts()`, `time.time()`, `time.monotonic()` and
`datetime.now()` in `aida_id/`, and for each, whether the enclosing operation
already had an instant.

| Site | Disposition |
|---|---|
| `FileDenyList` — `deny`, `claim_once`, `is_denied`, `purge`, `_found`, `path_for`, `quarantine_path_for`, `_write`, `_sweep` | **Fixed by round five (U-01).** All nine take their instant from `_reference`, and `_sweep` — the half that deletes — takes the `now` of the write that triggered it. Re-measured: caller lagging the host by 7 200 s, first `claim_once` True, replay after an unrelated write **False** |
| `Door.admit` | **DEFECT — fixed in this pass.** `admit` read `now_ts()` for the record it writes while `_admission` read `now_ts()` again for the verdict, so with `now` omitted one call could stamp a membership and a journal row at an instant the verification never saw. Measured: one `admit(None)` consumed **2** clock reads; it consumes **1** now. Not a replay — it costs an audit trail — but it is the same shape one module over |
| `card.verify_card`, `login.verify_response`, `login.verify_receipt`, `door.check_admission`, `claim.*`, `trust.*`, `issuers.*`, `ledger.append` | **Not the class.** One `X if X else now_ts()` at the public boundary, threaded to everything below it. That is one clock per operation, which is the rule |
| `ledger.verify_withdrawal(now=None)` | **Not the class, and deliberately a default rather than a raise.** A clock is not a policy input — there is always a real one — so defaulting makes the future-dating refusal run on every call. Round five's own reasoning, unchanged |
| `store.entry_is_older_than` (`time.time()` against `st_mtime`) | **Cannot occur.** It compares a filesystem timestamp against the host clock that wrote it — the same clock domain. Threading a caller's canonical instant in here would *introduce* the mismatch, not remove it. Housekeeping only; nothing signed reads it |
| `store.exclusive_lock` (`time.monotonic()`) | **Cannot occur.** Deliberately monotonic and process-local: S-01's whole repair was that a wall-clock step must not break a live lock. The wall clock in `taken_at` decides nothing |
| `FileNonceStore._sweep` (`self.now()`) | **Already correct**, and it is the sibling that showed U-01 what right looked like: the store owns a clock and the constructor takes it |

#### (b) A public bound, limit or tolerance with no ceiling, where widening it removes a check

Probe: an AST pass over all 18 modules for every parameter named `*_seconds`,
`*_bytes`, `*_days`, `max_*`, `budget`, `purge_every` or `entropy_bytes` with a
default, cross-referenced against whether the body reaches a bounding call or an
inline range refusal. 42 candidates, all dispositioned.

| Site | Before | Disposition |
|---|---|---|
| `verify_response(skew_seconds, freshness_max_age_seconds, max_bytes, max_envelope_bytes)` | 10⁹ accepted → `VALID` on a ten-year-old freshness observation | **Fixed by round five (U-02)** |
| `verify_card(skew_seconds, key_set_max_age_seconds, max_bytes, max_devices, max_channels)` | 60-day skew → an expired card `VALID` | **Fixed by round five (U-02)** |
| `exclusive_lock(timeout)` | `timeout=10⁹` accepted — a request handler that never returns | **Fixed by round five (U-07)**, ceiling `MAX_LOCK_TIMEOUT_SECONDS` |
| `card.IssuerKey.covers(tolerance_seconds)` | a key whose `not_after` passed in 2020 answered **True** for 2026 at 10⁹ | **DEFECT — fixed in this pass.** It *is* the key's validity window, and step 8 decides a signature's key on it |
| `ledger.IssuerKey.covers(tolerance_seconds)` | same | **DEFECT — fixed in this pass.** `KeySet.check` is what stops a block verifying under a key already retired at its own `ts` |
| `ledger.unresolved_recoveries(delay_seconds, tolerance_seconds)` | default `('R1',)`; at 10⁹ either one → `()` | **DEFECT — fixed in this pass.** This is the whole of §9.11's third-party stall signal. Not an alarm that fires late — an alarm that does not fire |
| `ledger.verify_withdrawal(tolerance_seconds)` | 10⁹ accepted — the future-dating refusal off by keyword, one round after the clock got a default so it would always run | **DEFECT — fixed in this pass** |
| `issuers.IssuerDirectory(max_age_seconds, max_bytes)` | 10⁹ accepted | **DEFECT — fixed in this pass.** F-06's ceiling one layer up: `verify_card`'s *argument* was bounded and the field `is_stale` actually decides on was not. Widened, a key set is never refetched and an issuer's revocation never propagates |
| `issuers.NonceStore(ttl_seconds)` and `.mint(ttl_seconds)` | 10⁹ accepted; `bits` had a floor | **DEFECT — fixed in this pass.** Two directions of one rule on one constructor, and only one was written down |
| `issuers.verify_onion_proof` / `check_onion_ownership(tolerance_seconds)` | 10⁹ accepted | **DEFECT — fixed in this pass.** Bounded in `check_onion_ownership` *before* the burn, because the burn is irreversible |
| `issuers.parse_well_known(max_bytes)` | 10⁹ accepted | **DEFECT — fixed in this pass** |
| `claim.Issuer(code_ttl_seconds)` | 10⁹ accepted — an enrollment code good for thirty years | **DEFECT — fixed in this pass.** `_offer_expiry`'s own docstring reasoned from a bound this knob did not have |
| `claim.Issuer(offer_ttl_seconds)` | **clamped** by `min(..., MAX_OFFER_TTL_SECONDS)` | **DEFECT — fixed in this pass.** A clamp is a configured value silently replaced by a different one, which `SweepPolicy` and `stale_after` were both ruled against. Refused now |
| `login.challenge` / `NonceStore.mint(ttl_seconds)` | — | **Already bounded**, inline, at `(0, CHALLENGE_TTL_SECONDS]`, and pinned by a test |
| `login.mint_receipt` / `receipt_for(ttl_seconds)` | — | **Already bounded** transitively: `receipts.receipt_claims` refuses outside `(0, MAX_RECEIPT_TTL_SECONDS]` |
| `card.mint(lifetime_days)` | — | **Already bounded** at `MAX_LIFETIME_DAYS`, pinned by a test at the ceiling and one past it |
| `receipts.acceptance_deadline` / `past_acceptance(tolerance_seconds)` | — | **Already bounded** by `require_acceptance_tolerance`, transitively for `past_acceptance` |
| `login.new_nonce(entropy_bytes)` | — | **Not the class.** Its dangerous direction is *narrowing*, and it has a floor at `NONCE_BITS` |
| `FileDenyList` / `FileNonceStore(purge_every)` | — | **Not the class, deliberately.** Documented as the operator-driven-purge escape hatch; widening it never widens a *check*, only defers housekeeping, and expiry is enforced at read time |
| `store.retained_buckets` / `sweep_expiring_buckets` / `locate_in_buckets` / `bucket_entries(tolerance_seconds)` | — | **Not the class.** Widening *retains more* — the fail-safe direction. The dangerous direction is narrowing, and every in-package caller passes the derived `RETENTION_TOLERANCE_SECONDS`. `purge_live_buckets` additionally validates through `_require_seconds` |
| `store.purge_quarantined(older_than_seconds)` | — | **Not the class.** Required keyword, no default, and widening only keeps evidence longer |
| `timefmt.within_skew` / `within_window` / `check_fresh` / `check_not_expired(tolerance_seconds)` | — | **Cannot be bounded here.** These are the primitives every ceiling above is *expressed in*; a ceiling on them would be circular. They are bounded at each decision site instead, which is where a caller with a policy actually is |
| `door._declared_issuer` / `_declared_document(max_bytes)` | — | **Not the class.** Private, and both call sites pass `card.MAX_CARD_BYTES` |
| `card.check_counts(max_devices, max_channels)` | — | **Not the class.** Internal to `verify_card`, which bounds both before calling it |
| `claim.ClaimStore.sweep(budget, tolerance_seconds)` / `_sweepable_accounts(budget)` | — | **Not the class.** `budget` is a resource bound refused below 1 by `SweepPolicy` (S-08); the tolerance holds an account slot *longer*, which is the fail-safe direction |

One further defect fell out of the same walk and is not a knob:
**`require_bounded` was written twice**, in `card` and in `login`, with a drift
test and a docstring stating that a shared home was impossible because `login`
imports `card` and not the reverse. That was true of those two and wrong about
the package — `ledger` imports neither and needed the same rule, so the third
copy would have been the one that drifted. There is now one implementation, in
`timefmt`, below everything that needs it; `card.require_bounded` and
`login.require_bounded` are the same object and a test asserts it.

Every fix above landed with a regression test that was **watched failing** on a
tree with the guard removed, and then watched passing. Nine of the ten new
ceiling and clock tests were re-run against a reverted tree and went red;
the tenth (`test_the_ceiling_rule_has_exactly_one_implementation`) is red by
construction on the two-copy tree and cannot be reverted into a single file.

### The two window classes

The brief named a second and third shape: a pair of boundaries that must agree
and are written down separately, and a record whose lifetime is shorter than
the window in which the thing it records is still accepted. Both were swept.

1. **The deny list's retention against `verify_receipt`'s acceptance** — T-01
   and F4-01, five sites in one class. Closed at the layer where it belongs:
   `store.RETENTION_TOLERANCE_SECONDS` is **derived from** `timefmt.SKEW_SECONDS`
   rather than restated, `retained_buckets` widens the window at *both* ends,
   and `receipts.DENY_TOLERANCE_SECONDS`, `MAX_DENY_EXPIRY_SECONDS` and
   `DENY_HORIZON_SECONDS` all derive from it. `verify_receipt` refuses a
   `skew_seconds` wider than the store keeps, so the gap cannot be reopened by
   configuration.
2. **The nonce store, the same shape, and it inherits the fix.**
   `verify_response` accepts a challenge until `expires_at + skew_seconds`,
   and the record that makes the nonce single-use was filed and swept at the
   strict boundary — the identical disagreement. It was never the replay the
   deny list was, because removing a nonce record is a **refusal** (`burn`
   returns `None` → step 1 `INVALID`), so it errs closed. It is one number
   anyway, because two numbers is how the deny list got it wrong. The
   consequence is visible and is reported rather than smoothed: the F-14
   retention test's asserted horizon moved from one bucket window to one bucket
   window **plus the retention tolerance**, and it was rewritten to pin its
   clock, because on the wall clock it would have passed or failed by the
   minute of the hour the suite ran in.
3. **The claim store** already held a record for the whole skew before
   releasing the slot (F4-01 named it as the store that got it right), and the
   issuer key window (`IssuerKey.covers`) is a read-side tolerance over a
   static document with no retention decision behind it. Nothing else in the
   package retains a record whose removal grants a permission.

### The running count, and what it says about the base rate

| Round | Conformance | Security | Total | Of which were introduced by the previous round's repairs |
|---|---:|---:|---:|---|
| 1 | F1–F9 (9) | F-01…F-15 (15) | **24** | — |
| 2 | N1–N5 (5) | R-01…R-08 (8) | **13** | several, including the asymmetric-sibling group R-01/R-02/R-03/R-05 |
| 3 | F-01…F-06 (6) | S-01…S-09 (9) | **15** | S-01, S-02, S-03 all sit on round-two repairs |
| 4 | F4-01…F4-06 (6) | T-01…T-07 (7) | **13** (10 unique — T-01=F4-01, T-03=F4-03, T-04=F4-02) | **both blocking majors**, in the reviewer's own words *"a repair introducing the very failure it was written to prevent"* |
| 5 | F5-01…F5-03 (3) | U-01…U-07 (7) | **10** | **both criticals** — U-01 is T-01's outcome through the one clock the unification did not reach, U-02 is a ceiling landed on one argument and not on the one declared beside it |

**Total across five rounds: 75.** Against 21 897 lines in 18 modules that is
roughly **3.4 defects per thousand lines, every one of them found after the
code passed its own suite**, and the suite was green at 734, 847, 947, 1062,
1105 and 1131 while each round's defects were live in it.

**This row is the reviewers' count and nothing else.** The tree's own AST
sweeps additionally self-found ten defects across rounds four and five (five
from the disappearing-check probe, five from the integration walk) and the
integration pass that closed round five found eight more of its own — the
unbounded knobs on `IssuerKey.covers`, `unresolved_recoveries`,
`verify_withdrawal`, `IssuerDirectory`, `NonceStore` and `parse_well_known`,
the enrollment lifetimes that were *clamped* rather than refused, and the two
clocks inside one `Door.admit`. They are not added to the 75 because 75 is the
number a reader wants — *what did somebody else find in code we thought was
finished* — and mixing the two makes both meaningless. Both counts point the
same way: the defects are still there and the finding rate is set by how hard
somebody looks.

Three things that number says, plainly.

* **It is not converging.** Rounds have found 24, 13, 15, 13 and 10. The trend
  is downward and it is not steep, and the *class* has moved further than the
  count: identity forgery (round one) → concurrency and anonymous cost (round
  three) → composition, where a rule holds inside every function and fails
  between them (rounds four and five). A sixth round finds defects. Planning on
  anything else is the thing this document exists not to do.
* **Repairs are the largest single source.** Every round from the second on has
  had repair-induced findings, and round four's two blocking majors and all five
  of round five's integration defects were of that kind. The five sweep findings
  were *not*: `verify_onion_proof` and `verify_withdrawal` have carried their
  defaults since they were written. So the honest split is that reading finds
  old defects slowly and a repair round manufactures new ones quickly, which
  means the review after a repair is worth more than the review before it.
* **A program found what three rounds of reading did not.** U-01 and U-02 are
  in modules four reviews have read. The AST sweep found them in under a second
  because it did not have to be careful. Every invariant this project cares
  about that can be expressed as a program should be one; the ones that cannot
  are known weaknesses, not solved problems.

**Nothing else was found by these sweeps.** That sentence is the deliverable,
not a courtesy: a sweep with no reported result did not happen.

### Ruling 12's charter → code closed-set sweep, run in that direction and reported here

F4-05: the sweep was ordered re-run after landing and its result existed only
in the orders file and in a reviewer's notes. **The table is the disposition
file, not a memory**, so it lives here now. Re-run in the charter → code
direction against `DECISIONS.md` v1.6 on this tree.

| Charter site | Declared vocabulary | Code | Verdict |
|---|---|---|---|
| §1 | `card` = the literal `"aida-id/v1"` | `card.CARD_VERSION`, step 3 | agree |
| §1 / §4 | `alg` ∈ {`ed25519`} | `card.ALGORITHMS`, keychain `enums` | agree |
| §1 | `kind` ∈ {`human`, `agent`} | `card.KINDS` | agree |
| §1 | `stage` ∈ {`verified`, `real`}; non-stages {`guest`, `local`} | `card.STAGES` / `NON_STAGES` | agree |
| §1 | `channels[].kind` | example only, no closed set declared | correctly `_text` |
| §3.1 | **eighteen** signature tags | `len(REGISTRY) == 18` | agree |
| §3.2 | **five** domain labels | `len(DOMAIN_LABELS) == 5`, both new rows `keyed=True` with their key name | agree |
| §7.6 | `rank`, four values, `"user"` MUST NOT appear | `receipts.RANKS` | agree |
| §8 | honor ∈ {`full`, `provisional`, `none`} | `card.HONORS` | agree |
| §8.2.1 | `status` ∈ {`active`, `retired`, `revoked`} | `KEY_STATUSES` | agree |
| §8.2.3 | three keychain events | `_KEYCHAIN_ROWS` (3) | agree |
| §8.5 | `granted_by` = `"automatic"` or a keyed 128-bit tag, never an AIN | `ledger._actor` **and** `trust.require_actor_tag` | agree; `actor_key` lifecycle deferred and disclosed above |
| §8.5 | `trust_event.event` | **no** closed vocabulary in the charter | correctly `_text` — recorded so the next round does not re-derive it |
| §8.6.2 | `.agreement`'s `type` is the literal `"agreement"` | `TagRow.literals` | agree |
| §9.5 | eleven `event` strings | `EVENTS` (11) | agree |
| §9.5 | `authority` ∈ {`root`, `issuer`} | `device_revoked.enums` | agree |
| §9.5 | `reason`, four values | `_REVOKE_REASONS` | agree |
| §9.5 | serving mode governing `login` blocks | `require_serving`, `refuse_public_login_blocks` | agree (added round four) |
| §9.13 | withdrawal notice, four members, closed | `WITHDRAWAL_MEMBERS`, `is_withdrawal` | agree |
| §10.4 | `method` ∈ {`guardian_recovery`} | `EVENTS["rebind"].enums` | agree |
| §10.5.3 | `actor_class` ∈ {`device`, `guardian`} | `rebind_cancelled.enums` | agree |
| §7.11 | error `reason`, closed set | no HTTP surface in this library | out of scope |

**Nothing outstanding.** The one v1.6 normative sentence this direction
surfaces that is not an enum is §9.5's `login` MUST NOT, which is the row above
and was F4-04.

**One of those three runs took 100.7 s, and that number used to be the
deadline.** `test_login.py` reads `NOW = now_ts()` once at collection and
`test_expired_challenges_are_purged` spends 200 s of the ±300 s skew
tolerance, so while the fixture store ran on the wall clock this file carried
an undeclared deadline of 100 s of elapsed suite runtime — it passed at the
85 s the round-two orders recorded and failed at 173 s, with a message about
clock skew that named nothing about the suite's speed. The repair is one
clock, not a wider tolerance: the fixture stores now take the fixture clock,
and the wall-clock bound R-08 bought is asserted separately against a store
that still has it.

That the class is *closed* rather than *moved* was checked by making the suite
arbitrarily slow rather than by reading it. A plugin sleeping 330 s between
collection and execution — past `SKEW_SECONDS` — was run against the whole
suite:

```
SLOWSUITE_DELAY=330 py -m pytest id/tests_v1 -q -p slowsuite
                                947 passed in 427.49 s
```

No test in the suite now depends on how fast the suite runs. This is worth
stating as a method and not just a result: a test whose correctness depends on
elapsed runtime cannot be found by running the suite, only by running it
*slowly*, and nothing in a green report distinguishes the two.

Short version: **the card, the chain, enrollment, login and the receipt are
real and they interlock.** Recovery is real only along the path the
implementation actually walks — the rebind, which is now bound to a published
guardian policy, and whose quorum is **counted, never verified**. Messaging
and the HTTP surface are not built at all, and this document says which is
which rather than letting a reader assume.

## The final word on this implementation

*Written at the end of round five's integration pass, for someone who inherits
this cold and has to decide what to do with it. Everything in this section is
measured on this tree. Nothing in it is a plan.*

### What this code is

**A reference implementation of the AIDA-ID v1 specification: an executable
statement of what the paper means, with a test suite that pins the meaning.**
It is the thing you read and run when you want to know what a conforming card,
chain, login, receipt or door actually does, byte for byte, and it is what a
second implementation would be checked against.

**It is not a product, and it is not hardened for exposure to the open
internet.** Five adversarial rounds have moved it a long way — no signature,
canonicalization, domain separation, key check, low-order-point rule or
verification-step order has been broken in any round — but the reasons not to
put it behind a public endpoint today are specific and are listed below, not
hedging.

### What is implemented and tested

Each of these is exercised end to end by the suite and by `aida_id.demo`, and
every signed object in it is pinned to the published vectors in `VECTORS.md`
through the harness rather than to a literal in a test.

| Area | State |
|---|---|
| **The card** | Mint, the thirteen-step verification procedure in the fixed order, closed member sets, device and channel entries, the count and byte caps, the trust-store step as terminal, and `claims_current_state` so a verifier says which checks it actually ran |
| **The AIN** | Generation, the Damm check character, Crockford base-32, canonical form, and the rule that a non-canonical AIN inside a signed object is refused rather than normalized |
| **Signatures and tags** | Ed25519 through one chokepoint (`tags.py`), eighteen registered tags, five domain labels, the `signers` column enforced on every path, and refusal of a tag/signer pair no row names |
| **The chain** | Append-only hash chain, eleven events, per-block member-set conformance, issuer key windows, `device_added` / `device_revoked` / `login` / `rebind` / `rebind_cancelled` / `guardian_policy` state machines, the burned-identifier rule, and `verify_chain` producing one verdict a third party can act on |
| **Enrollment** | The two-phase claim, single-use codes, account binding, reservation and release, and the ordering that makes a mint failure leave nothing on the chain |
| **Login** | Challenge / response / verification in the fixed step order, audience binding as the relay defence, generation-awareness as REQUIRED, single-use nonces, and charter §9.13's withdrawal rule |
| **Receipts** | Mint, verify against exactly one key fixed by request context, the acceptance window derived from one constant, single use through a deny list, and — as of this pass — the §9.13 question |
| **The door** | Place policy, per-issuer floors, proof-of-possession gating, the offline `allow_card_only` opt-in with its price disclosed and measured, membership records written only on a state change, and a journal a stranger cannot write to |
| **Trust** | Scores, ranks, honor, per-issuer floors, and the rule that trust never transfers across issuers |
| **Issuers** | Well-known documents, key sets and their windows, key-history chains, TOFU pinning with alarms, and the onion ownership proof |
| **Withdrawal** | §9.13's notice, its signature, its finality, the pin discipline around it, and the census of every site that asks |
| **Stores** | Bucketed expiring directories with one retention rule, an advisory file lock whose liveness rests on evidence a process can produce for itself, quarantine rather than deletion for anything unreadable, and one sweep primitive shared by every store |

### What is specified and **not built**

Absent, not stubbed. Code that needs any of it will not find it.

* **No network surface at all.** No server, no client, no route table, no TLS,
  no rate limiting, no request logging. `parse_well_known` takes bytes and
  where those bytes came from is the caller's problem. Every "unauthenticated
  caller" cost measured in five rounds was measured by calling a Python
  function directly — there is no transport in front of it to also measure.
* **Recovery phrase derivation.** BIP-39 → PBKDF2 → SLIP-10 at the frozen path
  `m/8301'/0'/0'` has no code. `SigningKey.from_seed` takes a seed; nothing in
  this tree produces one from a mnemonic.
* **The recovery state machine.** The `rebind` path exists and is verified
  against a published guardian policy, and the fixed `effective_at =
  quorum_at + 259 200 s` relation is now checked. The 72-hour timer as an
  enforced process, the asymmetric device/guardian veto (*a device veto
  suspends and forces a second quorum round; a guardian veto cancels*), the
  lapse rule, and the second-quorum round are issuer-side and have no code.
* **Messaging.** The `aida-msg.v1.session` domain label is registered and
  unused. The ratchet is to be adopted, never invented; no wrapper exists.
* **A wallet.** Key storage, the phrase confirmation ceremony, and the "refuse
  to sign an agreement whose members you do not recognise" rule are wallet
  responsibilities with no wallet to hold them.
* **The visual card renderer for v1.** v0's `identity/assets/card.html` renders
  a v0 `.id` file. Nothing renders a v1 card.

### What is deliberately deferred, and why

These are decisions, not omissions. Each is recorded at its own declaration in
the code as well as here.

| Deferred | Why | Cost of the deferral |
|---|---|---|
| **§8.5's `actor_key` lifecycle** | A new ≥256-bit per-issuer secret needs a place in `StoreLayout`, a rotation contract and a migration story | **A trust event with a human actor has no conforming published form in this release.** `TrustEvent.detail()` raises a typed error naming §8.5 rather than emitting an AIN, so the deferral is visible at the boundary |
| **A unique identifier (`jti`) in receipt claims** | It is a wire-format change: `RECEIPT_CLAIMS` is a closed member set and the published vectors carry the current nine | Two logins by one device to one audience **inside one second mint a byte-identical token**. With `single_use=True` the second login's receipt arrives already spent; `deny()` on one revokes the other. Availability only — a forger still needs the verifier's signing key |
| **The lock's lease/refresher design** | A background thread inside a `contextmanager` that callers hold across `fsync`s and whole-chain verification is a larger regression surface than the two mechanisms that shipped | An abandoned cross-machine lock is reclaimed by watched-observation time rather than by a heartbeat. Recorded in `store.py`'s own docstring as the successor design |
| **Merkle inclusion/consistency proofs and monitors** | Out of v1's scope | The chain is **tamper-evident, not transparent**: truncation is detectable only once a checkpoint covering the truncated tip has been published and compared |
| **A card status/revocation endpoint** | There is no network surface to put it on | **Card lifetime is the revocation window.** A revoked device is caught only by a verifier that runs the online freshness check, which login does and offline card verification by construction cannot |

### The review history, stated plainly

Five adversarial rounds, each a conformance review against the charter and a
security review against the tree, each executed rather than read.

| Round | Conformance | Security | New defects | Notes |
|---|---|---:|---:|---|
| 1 | F1–F9 | F-01…F-15 | **24** | Identity forgery, missing trust-store gating, unbounded parse |
| 2 | N1–N5 | R-01…R-08 | **13** | Mostly round one's own repairs; the asymmetric-sibling group R-01/R-02/R-03/R-05 |
| 3 | F-01…F-06 | S-01…S-09 | **15** | Concurrency, disclosure, anonymous cost. S-01/S-02/S-03 all sit on round-two repairs |
| 4 | F4-01…F4-06 | T-01…T-07 | **13** (10 unique) | **Both blocking majors were introduced by round three's repairs** |
| 5 | F5-01…F5-03 | U-01…U-07 | **10** | Two criticals, both a rule enforced where the fixer was looking and nowhere else |

**Total: 75 defects, every one found after the code passed its own suite.**
Against 21 897 lines across 18 modules that is **≈3.4 defects per thousand
lines**. The suite was green at 734, 847, 947, 1062, 1105 and 1131 tests while
each round's defects were live inside it.

Four things that number says, and none of them are comfortable.

1. **It is not converging.** 24, 13, 15, 13, 10. The trend is downward and it
   is not steep. A sixth round finds defects. Planning on anything else is the
   single thing this document exists not to do.
2. **Repairs are the largest single source of new defects.** Every round from
   the second on has had repair-induced findings; round four's two blocking
   majors and both of round five's criticals were of that kind. The corollary
   is operational: **the review *after* a repair round is worth more than the
   review before it**, and a repair round that is not re-reviewed is not
   finished.
3. **A green suite has never once been evidence.** It was green every morning
   a review started. What a passing suite establishes is that the code agrees
   with the questions somebody already thought to ask; the entire yield of five
   rounds was questions nobody had.
4. **Programs find what reading does not.** The two oldest defects round five
   found had been in modules four rounds had read since the day they were
   written; an AST sweep found them in under a second because it did not have
   to be careful. Every invariant this project cares about that *can* be
   expressed as a program should be one.

### The classes that recurred — what the next person should look for

These are not five bugs. They are five shapes, each of which produced findings
in more than one round, and each of which will produce more.

1. **A check that disappears rather than fails when its input is absent.** A
   keyword defaulting to `None`/`False`/`()` whose presence is what makes a
   check run: omit it and the check silently does not happen.
   *Where it landed:* `trust_store=None` → VALID (F-04), `accepted_issuers`,
   `deny_list`, `freshness`, `withdrawn`, `verify_onion_proof(nonce=None)`,
   `verify_withdrawal(now=None)`.
   *The rule now:* absence raises, and a deployment that genuinely has nothing
   passes a **named** answer — `no_withdrawal_notices`, `no_replay_protection`,
   `()` — so "configured none" stays distinguishable from "configured nothing".
2. **The same class wearing a number: a public bound with no ceiling.**
   Widening a tolerance, a staleness bound, a byte cap or a lock timeout
   removes the check it bounds, by one keyword, usually through a
   `**verify_options` an operator never reads.
   *Where it landed:* `stale_after` (T-07), `skew_seconds`,
   `freshness_max_age_seconds`, `key_set_max_age_seconds`, `exclusive_lock`'s
   `timeout` (U-02/U-07), and in this pass `IssuerKey.covers`,
   `unresolved_recoveries`, `verify_withdrawal`, `IssuerDirectory`,
   `NonceStore`, `parse_well_known` and the two enrollment clocks.
   *The rule now:* one `timefmt.require_bounded`, a ceiling with a written
   reason naming the check the widened value would remove, and **refused, never
   clamped** — a silently repaired configuration value is a deployment running
   a rule nobody chose.
3. **Two clocks inside one operation.** One half of a call decides against the
   caller's instant and another half fetches its own, so the record a call
   writes and the decision it takes disagree.
   *Where it landed:* the deny list's acceptance versus its retention (T-01,
   F4-01), then `FileDenyList._sweep` — the half that *deletes* — still reading
   `now_ts()` (U-01), which un-spent a single-use receipt and lapsed an explicit
   revocation with no race and no truncation; and `Door.admit` stamping a
   durable record on a second clock.
   *The rule now:* a single source of time per operation, **threaded, not
   fetched**. `now_ts()` remains the answer for a caller that genuinely has no
   instant — that is one clock, not two.
4. **A rule enforced where the fixer was looking and nowhere else, in a
   function that asserts the rule as if it held globally.** This is the class
   that produced every major in rounds four and five.
   *Where it landed:* §9.13 implemented in `verify_response` and in nothing
   else that grants on a bearer token (U-04); the journal gated and the
   membership write beside it left open (U-03); a ceiling landed on one
   argument and not on the one declared on the next line (U-02).
   *The rule now:* every rule this package states gets a **census of its call
   sites** — not a grep for the word, a walk of every place the rule could be
   asked with an explicit disposition for each, including "asked here,
   deliberately not asked there, because —". `door.require_withdrawal_index`'s
   docstring is that census for §9.13 and it is closed.
5. **Asymmetric siblings: one rule, two implementations.** Two objects
   implementing one interface, or one rule written down twice, drift — and only
   one of them gets the next fix.
   *Where it landed:* `MemoryDenyList` versus `FileDenyList` (R-01/R-02/R-03),
   `append_block` versus `append`, and in this pass `require_bounded` defined
   in both `card` and `login` with a drift test and a docstring explaining why
   a shared home was impossible — which was true of those two and wrong about
   the package, since `ledger` imports neither and would have been the third
   copy.
   *The rule now:* one implementation, placed below everything that needs it,
   and where two really are unavoidable they are run against the same inputs by
   a test that fails on divergence.

A sixth shape is worth naming even though it produced only one finding, because
it is the one this project is now most likely to repeat: **a census that is
wrong.** F-06 ruled that *a census that is wrong by one is worse than none,
because the next round reads it and does not look.* Round five then found a
control declined on a written cost estimate that was wrong by two in the
direction that made the work look larger than it was. Every table in this
document is a census, and every one of them can rot.

### Would I deploy this as it stands?

**Behind a real identity system, exposed to the open internet: no.** Not
because of the cryptography or the specification — five rounds have not moved
a signature, a canonicalization, a domain separation, a key check, a low-order
point rule, the claim endpoint's uniformity in string, type and timing, or the
thirteen-step order. The reasons are these, and they are specific:

1. **There is no network surface, so nothing between a stranger and a verifier
   has ever been reviewed.** Every cost bound in this document was measured by
   calling a function. Rate limiting, connection handling, TLS termination,
   request timeouts and the fetcher's own behaviour against a hostile server
   are all unwritten, and the fetcher is the one place this code would talk to
   somebody else's machine.
2. **The defect curve has not reached zero.** Ten findings in the most recent
   round, on a tree that had already survived four. The honest prediction is
   that a sixth round finds more, and the last two rounds' criticals were both
   introduced by the repairs of the round before.
3. **§10 recovery is half a system.** The chain half is real and verified; the
   issuer-side half — the timer, the veto semantics, the second quorum round —
   does not exist, and a guardian quorum is *counted, never verified* by any
   third party. **A deployment that enables guardian recovery today is enabling
   a feature whose issuer-side half is absent by this implementation's own
   account.**
4. **Nothing has ever run against a second implementation.** Every conformance
   claim here is this implementation agreeing with the paper's vectors and with
   itself.
5. **Operational gaps that are cheap in a lab and not in production:**
   `purge()` on both expiring stores must be scheduled by somebody and there is
   no tooling or alert; a VM image cloned after install copies
   `/etc/machine-id` and silently reproduces T-02, with `holder_liveness`
   returning `DEAD` for a live holder, and nothing detects it.

**What I would deploy, today, and mean it:** the card, the chain verifier,
enrollment, login, the receipt, the door and the withdrawal mechanism, behind a
network layer somebody else has hardened, in a VM-only alpha, **with guardian
recovery switched off**. That is the strictest and most heavily attacked part
of this tree: twenty-six conformance findings and thirty-nine security findings
were re-attacked against it in round five and every one held.

The distance between those two answers is the honest shape of this work. It is
not a system-wide gap any more. It is a network surface this project has not
written, and one feature whose other half lives outside this repository.

---

## Read this before the rest of the document

**Two review rounds found thirty-seven defects — twenty-four, then thirteen —
in a suite that was passing every test it had, both times.** That is the fact
this document has to lead with, because it is the only honest calibration of
every confidence claim below it. Round one closed twenty-four findings; round
two then found thirteen more, and most of them were round one's own repairs.

The number that matters is not thirty-seven. It is that **the suite was green
on the morning of each review.** 734 tests passed while twenty-four defects
were live; 847 passed while thirteen more were. A passing suite established,
on both occasions, only that the code agreed with the questions somebody had
already thought to ask — and the reviews' whole yield was questions nobody
had. Three of round two's thirteen were a *correct* round-one fix applied to
the one site an order named and not to the class it belonged to, which means
even a defect that has been found, understood and repaired is not thereby
closed.

**What that means for confidence, stated as a prediction rather than a
posture:** a third adversarial review of this tree is more likely than not to
find defects, and the base rate says roughly one per thirty tests. Nothing
below should be read as "verified" in any sense stronger than "this
implementation agrees with the paper's published vectors and with itself".

| | round one | round two |
|---|---:|---:|
| Findings against the tree | 24 | 13 |
| Of those, **introduced by the previous round's repair** | — | 8 of 13 |
| Of those, **the previous round's fix applied to part of its class** | — | 3 of 13 |
| Reviews returning BLOCKING | 2 of 2 | 2 of 2 |
| Tests passing when the review started | 734 | 847 |

The eight repair-introduced defects were not careless. Each was a correct fix
with a consequence its author did not walk one step further:

- The F-14 disk leak was closed by sweeping the nonce store on every mint.
  The sweep read every record, so `challenge()` — the *unauthenticated* front
  of the login protocol — became O(outstanding): 427 ms at 2000 nonces, a
  single-threaded verifier saturating at about six challenges a second. A
  bounded disk leak was traded for an unbounded processing cost on the same
  anonymous path.
- That same sweep took its clock from the record being minted. `issued_at` is
  a public parameter, so one challenge stamped ten years out emptied the store
  and made every login in flight unredeemable.
- The mtime grace that makes a "created then written" record safe was written
  for `FileNonceStore.purge` and not for `FileDenyList._sweep` beside it, so
  the deny list deleted entries it could not read — and a deleted deny entry
  is a **spent receipt made presentable again**.

**Three of the thirteen were the previous round's fix applied to the site the
order named and not to the class it belonged to.** That is the finding of
round two and the reason this round's method changed: an issuer-authority
device revocation was made inert on the `issuer` branch and the `guardians`
branch beside it still reached the same permanent state change; the
not-laxer rule was enforced for `min_trust` and not for its sibling
`initial_trust`; the concurrency lock was applied to four trust writers and
not to the fifth, which happens to be the one an operator uses to revoke a
compromised issuer.

**What that says about the remaining confidence.** Two review rounds have now
found a defect roughly every thirty tests, in a suite that was green each
time. The suite is a floor, not a ceiling: it says the code agrees with what
somebody already thought to ask. Nothing here has been run against another
implementation, and no round has yet ended without a review finding something
the previous round's repair created. **Treat the next round as more likely to
find defects than not**, and treat "all tests pass" as the beginning of a
review rather than its conclusion.

Three further calibrations, each of which cost this round something:

- **A green suite did not stop round two's repairs from being wrong twice.**
  Round two's own orders (`FIX-ORDERS-2.md`, Part I) recorded thirteen
  findings as LANDED against 930 passing tests. The re-triage against charter
  v1.5 then deleted one of those repairs outright (Ruling 5 below) and found
  that another had implemented a bullet the specification does not ask for
  and that would reject the paper's own worked example (Ruling 4's
  `effective_at`, below). Passing tests measured that the repairs were
  *internally consistent*, not that they were *right*.
- **The orders are not the authority; the charter is.** Both corrections came
  from reading `DECISIONS.md` and `VECTORS.md` rather than the order file. An
  order names an example and states a reading; where the reading and the
  charter disagree, the code follows the charter and says so in a docstring.
- **The class sweeps found more than the orders did.** Of the defects closed
  in files no order named, every one came from asking "where else does this
  shape occur" rather than from a review finding. That ratio is the argument
  for the method, and it is also the reason to assume the sweep is not
  finished: a sweep finds the shapes someone has already learned to see.

### What round two changed in the method, not just the code

Every order in `FIX-ORDERS-2.md` carries a **sweep** paragraph naming the
defect's *class* and the search that finds every instance of it, and the
report has to say what the sweep found — including "nothing else". A sweep
with no reported result did not happen. Five class sweeps were run
independently of what the four repair clusters reported, and they turned up
four defects no order named:

- **`from_json` read required members with `raw["x"]` in seven store
  readers.** A record that is valid JSON, is an object, and is missing a
  member raised a bare `KeyError` — not an `AidaIdError`, so it walked
  straight through every `except AidaIdError` a caller wrote. Exactly the
  shape the round *did* name at `door.py:420`, where a corrupt record reached
  `MembershipState(...)` and raised a bare `ValueError`. Now one
  `store.require_member` helper, used by `Membership`, `TrustRow`,
  `TrustEvent`, `FirstContactRecord`, `IssuerHonor`, `KeyPin` and
  `ledger.Pin`.
- **`ClaimStore.sweep` raised on a record it could not parse**, and it runs
  inside `mint_code`, so one damaged account file failed *every later
  enrolment at that issuer*, permanently. R-03's defect in a file no cluster
  owned.
- **`ClaimStore.sweep` read every account record on that same path**: measured
  at 402 reads with 200 outstanding enrolments. R-04's defect at an entry
  point R-04's own sweep paragraph named. Budgeted and resuming now, measured
  at 130.
- **The shared sweep's resume cursor could shrink the work below its budget.**
  `names[start : start + budget]` returns only what sorts after the cursor, so
  a directory smaller than the budget was swept a slice at a time however much
  budget was left. Measured: five expired nonce records, a budget of
  sixty-four, **one** dropped per mint. This is why round two's own acceptance
  test for F-14 passed about half the time — the wrap is the fix and it has
  its own regression test.

Every one of the four was watched failing against the tree that carried it
before its repair landed.

The reviewer tests in `test_security_findings.py` were written as
`xfail(strict=True)`. All markers are removed and the bodies are unchanged
except for two, each of which says so in its own docstring: R-01 now asserts
that a stringly-typed policy is *refused* rather than corrected (the ruling
made it a configuration error), and R-08 now asserts that a future-dated
challenge is refused at the door as well as being unable to expire anyone
else's. In both cases the property the reviewer measured is still asserted.

### The integration round: one escalation settled, four class sweeps re-run

Four repair clusters edited disjoint modules and one of them escalated a
question rather than deciding it. It is decided here.

**The escalation: a `rebind`'s `effective_at` is NOT compared to the guardian
policy's, and the cluster that refused the comparison was right.** Charter
v1.5 §9 names two members the block must match byte for byte — `policy_hash`
and `threshold` — and does not name `effective_at`. The two members share a
spelling and nothing else: §10.5.2 fixes the `rebind`'s as `quorum_at +
259200 s`, the maturation instant of *this recovery*, while the policy's is
when *that policy* took effect. The evidence is not interpretive. In the
published `VECTORS.md` V15, the `guardian_policy` at block 2 states
`effective_at 2026-08-07T12:19:52Z` and the `rebind` at index 11 states
`2026-09-04T15:30:00Z` — **a month apart, in the specification's own worked
example.** A verifier requiring them equal would reject the chain the paper
publishes as conformant. `FIX-ORDERS-2.md` Ruling 4's fourth bullet asks for
the comparison and Part II records it as implemented, stricter than the
charter, and unable to reject a conforming chain; all three are wrong, and the
docstring in `_state_rebind` now says so instead of reporting the conflict
unresolved. Ruling 4's other three bullets stand and are enforced.

Six defect classes were then swept across the whole tree, independently of
what the clusters reported. What that turned up:

- **A comment describing a question the charter had since answered — one
  function above the one the sweep checked.** `reconstruct_preimages`'s
  docstring still read *"`guardian_policy` returns nothing: its `root_sig` is
  the single declared exception, whose preimage is the guardian policy itself
  and is deliberately withheld."* Charter v1.5 deleted that exception,
  `_guardian_policy_preimages` has been in `_PREIMAGE_BUILDERS` ever since,
  and every word of the sentence was false about the function it documented.
  It survived because the ordered sweep grepped the phrasings the order
  listed (`not settled`, `is a reading`, `v1.4`, `PENDING-FIXES`) and this
  site spells the same superseded ruling differently. **A sweep keyed on
  phrasings finds phrasings, not the class.**
- **Two named bounds that no check read.** `MAX_CHANNEL_KIND_LENGTH = 32` and
  `ONION_LENGTH` were defined, exported nowhere, referenced nowhere, while the
  numbers they name sat spelled out inside `_CHANNEL_KIND_RE` and
  `_ONION_RE`. Nothing was wrong today; raising the constant tomorrow would
  have moved no check, silently. The tell is the twin one function away —
  `require_handle` reads `MAX_HANDLE_LENGTH` and `require_channel_kind` read a
  regex literal. Both patterns are now built from the constants (verified
  byte-identical), and `ONION_LENGTH`, a pure restatement with no reader, is
  deleted. A constant no check consults is not a check, and the fix is a
  reader or a removal — never a comment.
- **Per-request cost on the anonymous paths, re-measured rather than
  re-read.** A challenge mint reads **0** records at 50, 250 and 1000
  outstanding nonces (16.9 / 16.3 / 21.3 ms). A deny-list write — the
  `verify_receipt` path — caps at **64** reads, the sweep budget, at 250 and
  at 1000. Both are constants; the class holds. The honest residual is that
  both sweeps still `scandir` and sort the whole directory before windowing to
  the budget, so a listing cost of roughly 4 µs per outstanding entry
  survives, against the 0.21 ms per entry the original finding measured.
  Stated rather than claimed away.
- **Two graces cover one nonce-store leftover.** `purge` applies
  `LEFTOVER_GRACE_SECONDS` (60 s); the mint-path sweep reaches the same
  `.burned` files through the shared primitive at `MINT_GRACE_SECONDS` (5 s),
  because a rename preserves the mtime `_stamp_expiry` wrote. Judged safe and
  documented rather than changed: for a live nonce the stamp is in the future,
  so no burn in flight is ever a candidate, and the only reachable race is on
  a nonce that had already expired — where the caller is refused either way,
  with a different message. Adding `.burned` to the shared ignore list was
  rejected: it would blind the automatic path to the leak `purge` exists to
  close.
- **Nothing found** for the coercion class (every configuration member reaches
  its dataclass uncoerced; every numeric guard refuses `bool`, which is an
  `int`), the disappearing-attribute class (two `getattr` calls remain,
  `os.O_BINARY` and `os.O_DIRECTORY`, both genuine platform probes), or the
  lock-coverage class (every read-modify-write of a store file is inside
  `exclusive_lock`, and the three lock-required bodies say so in their
  docstrings).

Six further module-scope constants are defined and never read —
`door._READS_NO_ROW`, `ledger._NO_PARTIAL`, `ledger._ADVISORY_ONLY`,
`login._ATOMIC`, `login._AUDIENCE`, `trust._NO_DELETE`. All six are `rule=`
prose strings that no rejection currently carries, not bounds that a check
would consult, so none of them is a check that looks present and is not.
They are recorded here rather than deleted, because the next reviewer will
find them and should not have to re-derive the distinction.

---

## What is real

| Module | Lines | What it implements |
|---|---:|---|
| `jcs.py` | 133 | RFC 8785 canonicalization; refuses floats and non-finite numbers before they reach signed bytes |
| `tags.py` | 453 | The complete signature-tag registry — eighteen tags, five domain labels (charter v1.6) — and `signing_bytes`, the only constructor of `UTF8(tag) ‖ 0x00 ‖ JCS(obj)` in the package |
| `timefmt.py` | 181 | RFC 3339 UTC `Z` at second precision, the ±5 min skew, and the one validity-window predicate |
| `crockford.py` | 113 | Crockford base-32, ASCII case folding only |
| `ain.py` | 350 | The AIN, the Damm check character over Q32, and the v0 → v1 recomputation |
| `keys.py` | 557 | Real Ed25519 and X25519 only. Exact lengths, non-canonical points rejected, low-order X25519 rejected, 125-bit fingerprints |
| `card.py` | 2077 | The card object, the binding statement, device attestations, and the one canonical thirteen-step verification procedure |
| `claim.py` | 1904 | Claim codes, the channel sub-protocol, and two-phase enrollment with atomic single-use consumption |
| `ledger.py` | 3122 | The per-AIN chain and the issuer key-history chain: eleven and three closed events, signed blocks, holder-signature preimages rebuilt from the block alone, checkpoints, pins, consistency |
| `issuers.py` | 1283 | The well-known document, key resolution and staleness, onion addresses, the signature-form onion ownership proof, key rollover and pins |
| `login.py` | 1781 | The challenge, the seven-step ordered verification, generation-aware freshness, and receipt minting and checking |
| `receipts.py` | 799 | The compact receipt token, its closed nine-claim set, and the replay deny-list |
| `trust.py` | 1120 | Per-verifier issuer honor, trust rows keyed on `(issuer, ain)`, the event history, and trust-on-first-use |
| `door.py` | 1053 | `PlaceRequirement` with `accepted_issuers`, admission, and mute-not-eject review |
| `store.py` | 814 | One configurable store root with a fixed subdirectory per purpose, and the durable-write primitives |
| `demo.py` | 770 | The whole life cycle, narrated, runnable with no arguments |

### What round one newly enforces

Twenty-four findings closed, each with a regression test that fails against
the old behaviour. The single largest class — **four of the twenty-four** —
was one shape: *an omitted argument silently removed a check*, which is v0's
HMAC-downgrade defect reappearing in the code written to eliminate it.

| Input that used to be optional-in-effect | What its absence does now |
|---|---|
| `verify_card(trust_store=…)` | step 13 records **FAILED** and the verdict is `Outcome.UNEVALUATED`, never `VALID`. `{}` remains legal and means default-deny |
| `verify_response(trust_store=…)` | inherits the above at step 7 and propagates `UNEVALUATED`; `receipt_for` additionally refuses a result whose policy step did not pass |
| `verify_receipt(accepted_issuers=…)` | raises `PolicyError`. `()` is legal and denies every issuer |
| `verify_receipt(single_use=True)` with no `deny_list` | raises `PolicyError` — found during integration, not by either reviewer. Asking for one presentation and getting unlimited presentations is the same defect wearing a different argument |
| `IssuerKeySet` with no `resolved_at` | step 8 refuses: no age, no ceiling, no verdict. Onion issuers are the one exemption, because the address *is* the key |
| `unresolved_recoveries(…)` with no `now` | `TypeError` — it is a predicate about maturity and cannot answer without a clock |
| `IssuerDirectory(fetcher)` with no `pins` | pinning still happens; `_accepted` is an unconditional in-memory pin. `pins` only makes it survive a restart |
| `check_admission(…)` with no `proof` | denied unless the door set `allow_card_only=True`. A card is public and proves nothing on its own |

`Outcome.UNEVALUATED` is new and is deliberately kept apart from `UNHONORED`
(a store was consulted and said no) and `INVALID` (the card is not what it
claims), for the reason the charter keeps policy and cryptographic rejections
apart: an operator must be able to tell a misconfiguration from an attack.

Also newly enforced, and previously not enforced anywhere: `policy_seq` never
goes backwards; a `rebind_cancelled` must name a recovery some
`rebind_requested` opened; a device attested after `requested_at` may not veto
that recovery; `LedgerStore.append` runs the genesis predicate so the writer
can no longer build a chain its own verifier rejects; a per-issuer `min_trust`
floor laxer than the door's own raises instead of silently lowering the bar;
and every claim-endpoint refusal leaves by one of two doors — a `ClaimError`
whose entire rendering is the uniform string, or a **redacted**
`ClaimStoreError` carrying no path, AIN or `code_id`.

### What round two newly enforces

| Was | Is |
|---|---|
| `PlaceRequirement.from_json` called `bool()` on `allow_card_only`, so `"false"`, `"no"`, `"0"` and `"off"` all became **True** and built an offline door that admitted a copied card with no proof of possession | the value goes through uncoerced and `__post_init__`'s type guard refuses it. A policy file with a string there is a configuration error and reads as one. `required_agreements`, `accepted_issuers` and `MembershipState` got the same treatment, and `trust.apply` guards `delta` and `to` with `require_delta` / `require_trust` instead of `int()` |
| `keys.verify` and `SigningKey.sign` took no signer role, so the registry's `signers` column governed nine paths and documented twenty | `signer: Signer` is **required and keyword-only** on both. Omission is a `TypeError` at the call site. A default would be the very defect the column exists to prevent |
| `FileDenyList._sweep` deleted an entry it could not parse, and caught a narrower exception family than `duration_seconds` can raise | both stores go through one `store.sweep_expiring_directory`. An entry whose expiry cannot be determined **for any reason** is never deleted: younger than the grace it is left alone, older it is **quarantined**. Nothing propagates out of a sweep |
| `challenge()` cost one record read per outstanding nonce | the record's mtime is stamped with its own `expires_at`, so a sweep decides from the directory entry and reads nothing; and the sweep is budgeted and resumes across calls. Measured: 0 record parses with 40 outstanding |
| the nonce sweep's clock was the minting caller's `issued_at` | a store owns exactly one clock, injectable at construction and defaulting to `now_ts`. `_record` also refuses an `issued_at` outside ±`SKEW_SECONDS` of it |
| `TrustStore.set_honor` was an unlocked read-modify-write on the one file every issuer shares, and `first_contact` called it outside its own lock. Measured: an operator revoking a compromised issuer lost the revocation in 15 of 40 rounds | `_honors_lock` around the read, the write and the journal append. Lock ordering is stated: `_issuer_lock` first, `_honors_lock` second, never reversed. `Door._store` and `IssuerDirectory._check_pin` got the same treatment |
| `PinStore` persisted one key id and `_check_pin` compared the whole offered set against it, so a restarted verifier read every other published key as an attack — and `PinAlarm` propagates out of `verify_card` | `KeyPin.key_ids` persists the accepted set. An absent `key_ids` falls back to `(key_id,)`, which is the *stricter* reading, so the migration is a one-time false alarm rather than a silent widening |
| `exclusive_lock` declared an empty lock file debris on poll count alone, and a departing holder unlinked whoever's lock file was there | the mtime must also be outside the grace, and the record carries a token the release checks. A holder releases only its own lock |
| a per-issuer `initial_trust` above the trust store's ceiling was silently clamped | it raises, like `min_stage` and `min_trust`. `honor.initial_trust` above the ceiling is still clamped, because that is the trust store's own deliberate row and a comment says which is which |
| `login._UNEVALUATED` and `door._NOT_A_VERDICT` were built with `getattr(Outcome, "UNEVALUATED", None)`, so a rename would silently shorten a deny list and reclassify a missing input as a bad signature | both name the member directly and an `ImportError` is the alarm. The two *tests* that pinned it used the same `getattr` and would have skipped rather than failed; they name it directly too. The only surviving `getattr` and `hasattr` in the package are `os.O_BINARY` and `os.O_DIRECTORY`, which are genuine platform probes |
| a `login` block could name a device the chain had revoked | refused, with a message distinct from "never introduced", because they are different chains and an operator needs to know which |

### The four rules that do not bend

- **Real Ed25519 only.** There is no HMAC path and no dev mode. A missing or
  unreadable key raises; it never downgrades. This is the v0 defect that
  mattered most, and it is gone rather than deprecated.
- **Every signature goes through the tag registry.** No module signs or
  verifies by any other route. `keys.SigningKey.sign` and `keys.verify` are
  the only two call sites of `tags.signing_bytes` that produce or check a
  signature, and everything else calls them.
- **Closed member sets.** A signed object whose member set is not exactly its
  registry row is rejected even when the signature verifies. Only the card
  extends, and the card is verified against the *raw parsed JSON*, never a
  re-dump of a typed model.
- **No compiled-in POSIX path.** Every store takes a root; the default comes
  from `AIDA_ID_HOME` (or three other spellings), then the platform's own
  per-user data directory. The v0 system silently created `C:\var\lib\aida`
  on Windows. Nothing here can.

---

## What is tested

**1142 tests**, all of them running against real keys, **none of them xfailed
and none of them skipped**. The counts below are `pytest --collect-only`, not a
memory of them.

| Suite | Tests | What it holds |
|---|---:|---|
| `test_ledger.py` | 208 | Tamper at genesis, tamper in the middle, truncation, an event outside the vocabulary, a block signed outside its key's window; advisory vs holder revocation, a revoked device key authorizing nothing, `policy_seq` monotonicity, the withdrawal notice and its pin rule, and the serving-mode refusal for `login` blocks |
| `test_card.py` | 117 | The thirteen steps, in order, each with its own failure; the undated key set, the absent trust store, extension collisions, the depth ceiling, the device and channel caps |
| `test_login.py` | 106 | The seven steps, the relay defence, the receipt, key selection by context, the accepted-issuer binding, `single_use` without a deny-list, and §9.13's withdrawal index — required, malformed and holding a real notice |
| `test_tags.py` | 89 | The registry itself: eighteen rows, five domain labels, every closed member set, every cross-tag confusion, every named signature's role against its row, and the superseded counts asserted *absent* from the module text |
| `test_door.py` | 87 | Admission, the missing-steps list, mute-not-eject, proof of key possession, and the offline door — including that `allow_card_only` buys admission and nothing else |
| `test_issuers.py` | 79 | Well-known parsing and its fail-closed cases, staleness, rollover, the onion proof and its required challenge, the pin alarm on the resolution path |
| `test_claim.py` | 72 | The exchange, then the attacks on it — replay, expiry, a stolen code, a thundering herd, a re-claim against a live binding, the uniform refusal |
| `test_trust.py` | 69 | Default deny, no cross-issuer transfer, no first-login bonus, concurrent read-modify-write under one lock, and a provably dead holder reclaimed at once |
| `test_store.py` | 52 | Unique temp names, exclusive create under contention, the machine identity, liveness, token-scoped release and break, the bucketed sweep and its retention tolerance |
| `test_security_findings.py` | 60 | All five reviews' own tests: F-01…F-15, R-01…R-08, S-01…S-09, T-01…T-07 and round five's U-01…U-07, plus the integration pass's own eleven — each written red and watched failing before the repair it names |
| `test_timefmt.py` | 44 | The timestamp profile and the skew |
| `test_keys.py` | 44 | Lengths, canonical points, small-order rejection, fingerprint width, the keyed guardian fingerprint |
| `test_ain.py` | 35 | The Damm quasigroup verified exhaustively, normalization that fails rather than filters |
| `test_end_to_end.py` | 30 | The whole life cycle in one run — see below |
| `test_jcs.py` | 27 | Canonicalization, including what must never be canonicalized |
| `test_vectors_smoke.py` | 23 | The vector loader itself, so the rest cannot skip its way to green |

### The end-to-end test

One identity, from nothing to recovered, in one fixture:

1. An issuer comes into existence — a key, a self-signed key-history genesis
   block, and a well-known document whose `key_chain_tip` is the hash of that
   history.
2. A claim code is minted and delivered over a channel.
3. Two-phase enrollment produces a card, a genesis block and a device block.
4. A second device is attested by the root key and recorded on the chain.
5. The holder logs in; the verifier opens a trust row at 0 / `crew` and mints
   a receipt.
6. A fourth party verifies the receipt against a key it fixed from request
   context before parsing the token.
7. A device is revoked by the **root key**. The revoked key signs a perfectly
   valid login anyway and the verifier refuses it at step 5.
8. The **issuer** asserts a device is bad. Under Ruling 1 this changes no
   state: the device stays active, its identifier is not retired, and the
   holder clears the assertion by re-attesting the same key on the chain.
9. A `guardian_policy` block is published — 2-of-3, signed by the holder's
   own root key over the seven-member public statement charter v1.5 fixed.
   Only the salted commitment reaches the chain, so no guardian identity does.
10. Recovery rebinds the AIN to a new root key at generation 2 with an empty
    device set, and it is refused unless it names that policy and carries its
    published threshold. Raising the quorum in this fixture means **advancing
    the policy**, never lowering the number the rebind writes about itself.
11. The pre-rebind card now fails the generation check — while still passing
    offline verification, and saying so about itself.
12. The whole chain verifies, both checkpoints commit to a prefix of it, and
    a truncated chain trips the pin.

`test_the_demo_script_completes` runs `demo.py` too, so the human-facing
version cannot rot quietly. The demo carries step 8 as well, because the
advisory rule is the one correction a reader is most likely to assume works
the other way.

### No test vector is written down

The paper's `VECTORS.md` is regenerated as the specification changes. The
tests load it at runtime through `tests_v1/vectors.py`; a vector the paper has
not published yet produces a **skip**, never a pass. No AIN, key, signature,
fingerprint or digest from the vector file appears as a literal anywhere in
the package or the suite.

---

## What the four spec rulings changed

Rulings 1 and 2 are recorded in `id/aida_id/FIX-ORDERS.md`, Rulings 3 and 4 in
`FIX-ORDERS-2.md`. The charter edits Rulings 1 and 2 imply are queued under
`PENDING-FIXES.md` P6a and P6b and are **not** applied here; Rulings 3 and 4
were subsequently adopted by charter v1.5, which also went further than
Ruling 3 could (see below).

### Ruling 1 — an issuer-authority `device_revoked` is advisory, and is not a state change

Before: `_advance_state` never read `detail["authority"]`, so all three
authorities took one path — `revoked_at` set, the device dropped out of
`active_devices`, the identifier added to `retired_device_ids`. Because a
device identifier **is** the fingerprint of its own `sign_key`, that made
re-attesting the key permanently impossible. A malicious issuer held a
conforming total-lockout primitive over every identity it had ever issued.

Now: `authority: "issuer"` records an `AdvisoryRevocation` in the new
`ChainVerdict.advisory_revocations` map and touches nothing else. Only
`authority == "root"` moves device state or retires an identifier — that read
`{root, guardians}` until Ruling 5 below deleted the third value from the enum.
A twelfth `device_reinstated` event was **refused** — an advisory that changes
no state needs no undo, and §9.5's vocabulary stays closed at eleven. Nothing
in the package acts on the advisory on a deployment's behalf; that is the
verifier's own policy, and `verify_chain` reports rather than decides.

### Ruling 2 — who may sign `aida-id.v1.device_revoke`

Three parts, all landed:

- **A.** `tags.REGISTRY["aida-id.v1.device_revoke"].signers` gains
  `Signer.GUARDIAN_ROOT_KEY`. The guardian path signs the byte-identical
  five-member object under the identical tag, so it is a signer-column edit,
  not a new tag. **The registry stayed closed at seventeen tags** and no
  published count changed. *(Superseded by charter v1.6 and FIX-ORDERS-3 D-7:
  the registry is now **eighteen** tags and **five** domain labels. The
  disposition above is not reversed — it is the record of a tag correctly
  refused, because §3.3's trigger was not met there. `aida-id.v1.withdrawal`
  meets it: a new signed object type with a member set no existing row names.)*
- **B.** A device key revoked at or before a block's index authorizes nothing
  on that block or any later one. `HolderKeys` gained `revoked_at_index` and
  `resolve` now raises rather than returning None, because "does not resolve"
  is a different and misleading failure. The same rule covers
  `rebind_cancelled.actor_fpr`. Before this, a device revoked at index 3
  successfully revoked another device at index 4 on a chain that verified
  clean.
- **C.** `TagRow.signers` stopped being dead metadata. `NamedSignature` now
  carries the roles its call site claims and `detail_conforms` asserts they
  are a subset of the registry row before verifying anything — so a row and a
  call site can no longer drift apart in silence, which is how A and B both
  happened.

### Ruling 3 — a `guardians`-authority revocation is bound to the policy the chain published — **SUPERSEDED by Ruling 5, and the code no longer does this**

*Kept because deleting it would erase the record that this branch once existed
and was once reachable. Read Ruling 5 for what the tree does today.*


Ruling 1 made an `issuer`-authority `device_revoked` inert. The `guardians`
branch beside it was left alone, and it reached the identical permanent state
change: `revoked_at` set, the device out of `active_devices`, the identifier
in `retired_device_ids` forever. The only constraint was a non-empty array of
well-formed `{fpr, sig}` pairs — and guardian keys are unpublished in v1, so
every one of those signatures lands in `ChainVerdict.unverified` and the block
proceeds anyway. Measured by the reviewer: a chain with **no guardian policy
anywhere** and **one** signature from a keypair generated inside the probe
permanently retired a device identifier. The issuer signs every block, so the
total-lockout primitive Ruling 1 removed was reachable by changing one field's
value.

Ruling 3's answer was to require a `guardian_policy` block in force at the
block's `ts` and `len(guardian_sigs) >= threshold`. **The policy in force at
time T is the published policy with the highest `policy_seq` whose
`effective_at` is at or before T** — inclusive at the instant, with no skew
allowance. That last was written as a reading and not a derivation; charter
v1.5 §9 then settled it in those exact terms, so the docstring now states it
as ruled rather than as a reading. The predicate survives; its
`device_revoked` caller does not.

### Ruling 4 — a `rebind` proves its quorum against the policy in force

`_check_rebind` compared `len(approvals)` against `detail["threshold"]` — a
number the same issuer wrote into the same block. Measured: on a chain whose
live policy was `threshold: 3`, a `rebind` naming a `policy_hash` no block on
that chain ever published, declaring `threshold: 1` and carrying one guardian
entry, replaced the identity's root key and advanced to generation 2.

Now `_state_rebind` requires a policy in force, and `detail["policy_hash"]` and
`detail["threshold"]` must equal that policy's byte for byte before the root
key moves. The old count stays as a cheap self-consistency check on a malformed
block, and its docstring says that is all it is.

**One bullet of Ruling 4 is not implemented, deliberately, and the charter
agrees with the code rather than with the order.** The order asked that
`rebind.detail["effective_at"]` be byte-equal to the policy's, and
`FIX-ORDERS-2.md` Part II records that as implemented and harmless. It is
neither. The two members share a name and nothing else: §10.5.2 fixes the
`rebind` member as `quorum_at + 259200 s`, the execution instant of *this
recovery*, while the policy's is when *that policy* took effect. The published
chain carries them a month apart — `VECTORS.md` has the V15 policy at
`2026-08-07T12:19:52Z` and the rebind at `2026-09-04T15:30:00Z` — so the
comparison would reject the specification's own worked example. Charter v1.5
§9's normative sentence, and assertion **[A13]** in the vector harness, name
`policy_hash` and `threshold` and not `effective_at`. That is what the code
does, `test_a_rebind_may_carry_its_own_recovery_timeline_effective_at` pins
it, and the conflict is reported in the docstring rather than resolved
silently.

**A rule the sweep of Ruling 4's class turned up, which no order named.**
`_close_recovery` has always returned the `requested_at` the chain published
and `_state_rebind` discarded it, so the executing block could restate that
instant differently. It is Ruling 4's own shape one member over — a value the
issuer would restate is a value it could restate differently — and
`_state_rebind_cancelled` already read the published one for veto standing, so
this was the asymmetric half. A `rebind` whose `requested_at` is not the one
the chain opened the recovery at is now refused.

### Ruling 5 — the `guardians` authority leaves `device_revoked` entirely

Ruling 3 made the forgery expensive. **Charter v1.5 makes it unreachable**, and
the charter is the authority: §1 narrows retirement to `authority: "root"`,
§3.1 removes the `guardians` value from the enum and `guardian_sigs` from the
row, and §9 narrows every site that spelled the scope as "`root` or
`guardians`". The reason is the one Ruling 3 had recorded as its own residual:
a guardians block's approvals are verifiable by nobody outside the guardian
set, so "holder-authorized" was, to a third party, a word the issuer wrote.

Implemented: `device_revoked.enums["authority"]` is the closed two-value set
`{root, issuer}`; the `"guardians"` key is gone from the row's `conditional`
and `guardian_sigs` from its `signs`, so §9.6's member whitelist rejects a
block carrying it on sight; `_GUARDIAN_AUTHORITY` and `_HOLDER_AUTHORITIES` are
deleted; `TAG_DEVICE_REVOKE.signers` returns to `(ROOT_KEY, DEVICE_KEY)`.
`Signer.GUARDIAN_ROOT_KEY` stays in the enum and on `.rebind` and `.cancel`;
the registry reported **seventeen tags and three domain labels** at that round
and no published count moved then. *(Superseded: charter v1.6 moves the counts to
**eighteen tags and five domain labels**; see D-7.)* No vector moves either — `VECTORS.md` has exactly one
`"authority"` occurrence and its value is `"root"`.

Two things were deliberately *not* done. The branch was **not** kept and
demoted to advisory: that would silently accept a block the specification
forbids and then reinterpret it, which is the fail-soft shape the standing
rules exist to forbid. An authority the charter deleted is an unknown
authority, and an unknown value in a closed set is a refusal. And the quorum
check was **not** kept "in case the charter changes back": dead enforcement on
an unreachable branch is written, never read, and wrong the day someone
re-enables the path. `GuardianPolicy`, `_ChainState.policies` and
`policy_in_force` all stay, because `rebind` needs every one of them.

One consequence found while landing it, and it is standing rule 1's exact
shape: `revoked_by` was read as `detail.get("revoked_by")` and guarded with
`if revoked_by is not None`, because the `guardians` branch carried no
`revoked_by`. With that branch gone, the same guard could only ever remove the
check that decides whether the revoking key was live. `revoked_by` is now
REQUIRED on the one branch that reaches there and its absence is a refusal.

### Ruling 6 — the charter's own fix closes one site of a two-site class

This is the finding of the v1.5 re-triage and it is **not closed in code**.

Removing `guardians` from `device_revoked` removes one site of a class with
two. The other is `rebind`, and its outcome is a **superset** of the one that
was closed: a rebind rotates the root key and §10.5.4 retires every device
with it. The construction is unchanged — guardian public keys are published
nowhere, so a verifier verifies **zero** of the approvals and can only count
them.

Measured in this tree, by a test that ships and passes:
`test_a_rebind_against_the_policy_in_force_is_accepted` builds three keypairs
inside the test, related to no guardian, against a published `threshold: 3`,
and `verify_chain` returns generation 2, the new root key and an empty device
set. That is the happy path and it is also the whole attack.

What v1.5 genuinely removed from it is the fabricated *policy*: with §9.5's
preimage exception gone, `guardian_policy.root_sig` MUST verify under the
holder's root key over the seven-member public statement, so an issuer can no
longer mint a `threshold: 1` policy of its own. The residual is therefore
precisely: **on any chain carrying a genuine, holder-signed guardian policy,
the issuer can execute a `rebind` with `threshold` self-minted `{fpr, sig}`
entries and take the identity, and no third party can tell that chain from a
real recovery.** §3.1's sentence *"there is no residual to state because there
is no gap left"* is true of `device_revoked` and false of the class. It goes
to `PENDING-FIXES.md` P6d addendum three. Every docstring on the `rebind` path
now says the approvals are **counted, not verified**, and no docstring,
message or test in the package claims a guardian quorum is verifiable.

### Charter v1.5 landed mid-round, and it closes Ruling 3's stated residual

Ruling 3 was explicit that it did **not** close the lockout against the issuer:
after it, the primitive still cost one self-minted keypair plus one
`guardian_policy` block, because §9.5 made `guardian_policy.detail.root_sig`
the one declared preimage exception — its preimage was the withheld guardian
membership object, so a third party could check `policy_hash` was well-formed
hex and nothing else. An issuer could publish `policy_seq: 1, threshold: 1,
n: 1` under a signature no reader can check and then retire any identifier with
one fabricated approval. The order said to write that down and not to claim
otherwise.

**Charter v1.5 removed the exception**, reversing v1.2. The tag
`aida-id.v1.guardians` now signs a seven-member **public statement**
`{ain, issuer, policy_seq, threshold, n, effective_at, policy_hash}` which
every reader can rebuild from the block and MUST verify, and it separately
prefixes the *commitment preimage* of the withheld membership object. No
signature over the membership object exists in v1; the two are told apart by
member set. `policy_hash` still discloses nothing about who is in the set, so
the privacy the exception defended is intact and the forgery it enabled is not.

Implemented here: `TAG_GUARDIANS`'s member set is the seven public members;
`guardian_policy.detail` gains REQUIRED `issuer` (a mirror reader has only the
block, and the statement needs it, which is the same reason `binding` carries
it); the row's `exempt` is gone and `root_sig` is in `signs`, so
`detail_conforms` verifies it like every other holder signature. **There is now
no declared preimage exception anywhere in the vocabulary**, and a test asserts
that as a property of the whole event table rather than of one row.

This arrived while the round was in flight. `FIX-ORDERS-2.md` is written
against charter v1.4, and where the two disagree the charter wins — E-5's "no
change to any published literal or vector" is superseded for this one object.

---

## What is deliberately not built

This is the honest half. None of the following is stubbed, mocked or
half-present — it is absent, and code that needs it will not find it.

| Not built | What exists instead | Why it stopped there |
|---|---|---|
| **Recovery guardians beyond the rebind path** | The `rebind` ledger event, the `.rebind` and `.cancel` tags, `guardian_sigs` as fingerprints only, the now-clocked `unresolved_recoveries` predicate, chain-level tracking of which recoveries are open, and — new in round two — the `guardian_policy` block as *enforced state*: `policy_seq`, `effective_at`, the policy in force, and a root-key signature over the public statement that every reader must verify | The 72-hour timer as an enforced state machine, the asymmetric device/guardian veto, and the second-quorum round are specified and not implemented. The end-to-end test executes a rebind by constructing the block; the quorum is now measured against the published policy, but nothing enforces the delay or the veto |
| **Recovery phrase derivation** | Nothing | BIP-39 → PBKDF2 → SLIP-10 at the frozen path `m/8301'/0'/0'` is specified in the paper and has no code here. `keys.SigningKey.from_seed` takes a seed; nothing produces one from a mnemonic |
| **Messaging** | The `aida-msg.v1.session` domain label, registered and unused | The ratchet is adopted, never invented — vodozemac behind a thin wrapper, OpenMLS as fallback. No wrapper exists yet |
| **The HTTP surface** | `issuers.StaticFetcher`, a `Fetcher` protocol, and every object the endpoints would carry | There is no server, no client, no route table. `parse_well_known` takes bytes; where those bytes came from is the caller's problem. The one endpoint added in charter v1.3, `POST /identity/onion-proof`, has its signed object and its verification but no transport |
| **A wallet** | `SigningKey`, `AgreementKey`, and every signing function they call | Key storage, the phrase confirmation ceremony, and the "refuse to sign an agreement whose members you do not recognise" rule are wallet responsibilities with no wallet to hold them |
| **Agreements** | The `.agreement` tag, its closed member set, and the `agreement_signed` ledger event | The object can be built, signed, recorded and verified. Nothing gates a door on one yet — `PlaceRequirement` has the field, and `check_admission` reports it as missing, but no agreement store exists |
| **The visual card** | Nothing | v0's `identity/assets/card.html` renders a v0 `.id` file. Nothing renders a v1 card |

---

## The gap list

Things that are built, and are still not finished. In the order they would
hurt.

1. **The recovery state machine does not exist, and the 72-hour delay is
   still a convention rather than a control.** This is the largest remaining
   gap and neither repair round closed it. Round two bound both guardian
   authorities to a published policy — a `rebind` and a guardians-authority
   revocation are now measured against the `guardian_policy` block in force,
   and charter v1.5 made that policy's own signature verifiable — but the
   *timer* is still unenforced. `unresolved_recoveries` now
   takes a clock and correctly reports a recovery only once
   `expires_at + 72 h + skew` has passed, and `_advance_state` now tracks open
   recoveries well enough to reject a cancellation of a recovery that was
   never opened and a veto by a device attested after the request. But the
   ledger will still accept a `rebind` block whose `executed_at` is one second
   after its `rebind_requested`: nothing enforces the delay, the second-quorum
   round, or the guardian policy object (`.guardians`, the salted
   `policy_hash` commitment). Those belong in an issuer-side state machine
   that has no code.
2. **Guardian identities are unverifiable by design, and unverified in
   practice.** `rebind.detail.guardian_sigs` carries fingerprints only, so a
   third party can confirm that *k* valid signatures exist and not that they
   came from the enrolled guardians. `verify_chain` takes `guardian_keys` for
   a party that holds them out of band; nothing supplies them. What round two
   and charter v1.5 changed is the *number* k is measured against: it is now
   the holder's own root-key-signed `threshold`, not one the issuer wrote into
   the block. The honest statement is that a guardians-authority block is
   holder-authorized to the holder and to the guardians, and issuer-asserted
   to everyone else, and that is a specification matter recorded in
   `PENDING-FIXES.md` P6d rather than something code can close.
3. **Card lifetime is the revocation window.** There is no status endpoint. A
   card is valid until it expires, and a revoked device is caught only by a
   verifier that runs the online freshness check — which login does and
   offline card verification, by construction, cannot. `claims_current_state`
   on a verification result is how a verifier says which it did.
4. **Quorum is not visible on the chain.** A reader can see a recovery opened
   and never resolved. It cannot see that quorum was reached, because nothing
   is appended between the request and the execution, and the party who would
   append it is the party who would withhold it.
5. **Tamper-evident, not transparent.** Truncation is detectable only once a
   checkpoint covering the truncated tip has been published and compared.
   There are no Merkle inclusion or consistency proofs and no monitors.
6. **The receipt deny-list key is coarse, and this is a deliberate deferral
   (U-06).** It is the SHA-256 of the whole token, and the claim set carries no
   unique identifier, so two logins by one device to one audience within the
   same second produce **byte-identical** tokens — measured. With
   `single_use=True` the second login's receipt is already spent on arrival and
   the holder is refused for a request they made legitimately; `deny()` on one
   revokes the other. All availability, never authenticity: a forger still
   needs the verifier's signing key. The fix is a `jti` of 16 random bytes or
   millisecond `issued_at`, and both are wire-format changes to a closed member
   set with published vectors behind it, which is why it is deferred rather
   than done. Affordable meanwhile only because the TTL is short.
7. **`_unlink_stale` in the claim store can leave an index behind.** On
   Windows a concurrent reader holding the file open defeats the unlink. The
   consumed marker is what makes a code single-use, so nothing is unsafe, but
   the pending index survives until the sweeper runs.
8. **Nothing has run against another implementation.** Every conformance
   claim here is this implementation agreeing with the paper's vectors and
   with itself. Five adversarial rounds have now found **75** defects in code
   that was passing every test it had on the morning of each review — 24, 13,
   15, 13 and 10, at 734, 847, 947, 1062 and 1105 passing tests. That is the
   honest measure of what a self-agreeing suite is worth, and it has now been
   measured five times with the same answer.
9. **Recovery phrase derivation is still absent.** BIP-39 → PBKDF2 → SLIP-10
   at the frozen path `m/8301'/0'/0'` has no code. `SigningKey.from_seed`
   takes a seed; nothing produces one from a mnemonic. Unchanged by this
   round.
10. **The HTTP surface is still absent.** No server, no client, no route
    table. `parse_well_known` takes bytes and where they came from is the
    caller's problem — which is exactly why `IssuerDirectory` had no pinning
    on its resolution path until this round, and why `PinAlarm` propagating
    out of `verify_card` is now covered by a test rather than by prose.
11. **Messaging is still absent.** The `aida-msg.v1.session` domain label is
    registered and unused. The ratchet is adopted, never invented, and no
    wrapper exists yet.
12. **A bucketed sweep is a bound on work, not a guarantee of promptness, and
    the bound is now a number.** A record lives at `root/<bucket>/<digest>.json`
    where `<bucket>` is its own `expires_at` truncated to
    `store.BUCKET_WINDOW_SECONDS` (3600 s), so the automatic sweep drops
    **wholly-past buckets** and reads nothing. That is what makes an anonymous
    request's cost constant in the size of the store. The cost is that a record
    which expires *inside* the current window stays on disk until that window
    closes — at most one bucket window past its expiry. Steady-state footprint
    is therefore `rate × (TTL + BUCKET_WINDOW_SECONDS)` rather than
    `rate × TTL`. Nothing is unsafe: expiry is enforced at `burn` and at
    `is_denied` against the caller's own clock, never by the sweep.
    **No choice of bucket width removes this.** A window narrow enough to drop
    a one-second nonce promptly puts thousands of buckets in front of every
    lookup, which is the cost the layout exists to remove. Ruling 10(a) states
    both "no record is opened" and "both B-2 acceptance tests pass unmodified";
    executed, those are not jointly satisfiable, and
    `test_an_expired_nonce_does_not_survive_the_next_mint` carries the report of
    that rather than a quietly relaxed assertion.
13. **An entry a sweep cannot read is quarantined; `purge_quarantined` collects
    them, and an operator still has to call it.** `store.purge_quarantined` is
    wired into both stores' `purge()` and reclaims a set-aside record and the
    staging file of a writer that died, past a horizon the caller states — for
    both stores `MAX_RECEIPT_TTL_SECONDS`, past which no receipt an entry could
    name is still valid, so removing the evidence un-spends nothing. What is
    *not* automatic is `purge()` itself. There is no tooling and no alert, and a
    deployment that never runs it accumulates quarantines. Under the bucket
    layout the write path no longer reads records, so `purge()` is also the pass
    that *creates* a quarantine, which is why it is the pass an operator must
    schedule.
14. **`ChainVerdict` reports the advisory; nothing consumes it.** Ruling 1
    deliberately leaves the decision to the deployment, so
    `advisory_revocations` has no reader in `login`, `door` or `trust`. That
    is correct, and it also means no code path demonstrates what acting on an
    advisory should look like.
15. **A card at the device cap still costs an authenticated caller steps 5–6.**
    The count bound (`MAX_DEVICES` 64, `MAX_CHANNELS` 32) gives the per-element
    work a ceiling that is not the byte cap, and the door's proof gate stops a
    stranger buying any of it. A caller who *does* supply a valid proof still
    pays roughly 27 ms of steps 5 and 6 on a genuine 64-device card. That is
    bounded, it is charged to an authenticated party, and this round does not
    close it. **`MAX_DEVICES` and `MAX_CHANNELS` are implementation limits, not
    charter values** — the specification fixes a byte cap and no count cap — so
    they are keyword-overridable on `verify_card` and the gap is recorded in
    `PENDING-FIXES.md` rather than papered over with a number the paper never
    chose.
16. **Breaking a lock is not a compare-and-swap.** Both judgements re-prove
    themselves immediately before the unlink — `_unlink_if_token` serves the
    release *and* the stale break, `_unlink_if_unusable` re-reads and requires
    the decided `None` — but a third party can still replace the file between
    the re-read and the `unlink`. What the repair removes is the *interval*,
    from a whole poll cycle plus the grace down to two adjacent syscalls, and
    the asymmetry, which was the defect. Separately: `publish_lock` falls back
    to `create_exclusive` on a filesystem without hard links (FAT, exFAT, some
    network mounts), and **on those volumes only** the create-then-write window
    and its residual are what they were.
17. **The lock's successor design is a lease and is deliberately not this
    round.** A refresher thread per held lock is the textbook answer and the
    right one for a long-running service. It is also a background thread inside
    a `contextmanager` that callers hold across `fsync`s and whole-chain
    verification, and putting a thread lifecycle inside the one primitive every
    store linearizes on is a larger regression surface than the two mechanisms
    that shipped, which need no threads. Recorded in `store.py`'s own docstring
    as the successor, not smuggled in as a comment.

---

## Charter v1.6 — what is implemented and what is deferred

The tree is built to **charter v1.6**. **Six** items had a code surface. The
count said four while the table carried five rows, and the sixth (§9.5's
`login` MUST NOT) had no row at all — F4-04, which is F-06's ruling applied to
the charter instead of to the orders file: *a census that is wrong by one is
worse than none, because the next round reads it and does not look.*

| v1.6 item | State |
|---|---|
| **§3.1 — eighteen signature tags, five domain labels** | **Implemented.** `tags.REGISTRY` reports 18 and `tags.DOMAIN_LABELS` reports 5. `aida-id.v1.withdrawal`, `aida-id.v1.gfpr` and `aida-id.v1.actor` are registered, and every site stating a count moved in the same round — `tags.py`'s module docstring, `test_tags.py`'s name *and* its assertion, and this file. `id/aida_id/README.md` states **no** count: it points at the registry in `tags.py` rather than restating its size, which is why it needed no edit, and that is worth recording so the next reader does not go looking for a change that correctly is not there. A published count that moves in one file and not another is the defect §0.5 exists to catch; `test_tags.py` additionally asserts the superseded counts are absent from the module text, so the check survives the next edit. |
| **§4.11 — the keyed guardian fingerprint (GFPR)** | **Implemented.** `keys.guardian_fingerprint(gfpr_key, public_key)`: HMAC-SHA256 under the in-force policy's `gfpr_key`, first 125 bits, rendered exactly as `fingerprint` renders. Exactly two members change construction — `rebind.detail.guardian_sigs[].fpr` and a guardian-class `rebind_cancelled.detail.actor_fpr`. `aida-id.v1.fpr` is unchanged everywhere else. `gfpr_key`, `policy_hash` and both fingerprints are read from `VECTORS.md` through the harness; **not one appears as a literal** in `aida_id/` or `tests_v1/`. |
| **§9.13 — the withdrawal notice and its pin rule** | **Implemented.** `withdrawal_statement`, `sign_withdrawal`, `verify_withdrawal`, `WithdrawalNotice`, and the discipline that is the actual point: on a valid notice a verifier discards its pinned checkpoint, never re-pins, alarms on a later chain for that AIN, and refuses a login for that pair. The notice carries **no chain-derived value** — no `tip_hash`, no `index`, no block hash — because a block hash is an unsalted commitment to the data being erased. Withdrawal is **final in v1**. The event vocabulary stays at **eleven**: a withdrawal is not a tombstone block. |
| **§10.4 — `method` is a controlled vocabulary** | **Implemented.** `enums={"method": frozenset({"guardian_recovery"})}` on the `rebind` row. All three writers were corrected — `demo.py`, `test_ledger.py` and `test_end_to_end.py` — and the structural pin scans every `.py` under `aida_id/` and `tests_v1/`, not `demo.py` alone. |
| **§8.5 — `granted_by` is `"automatic"` or a keyed 128-bit actor tag** | **Half implemented, and the split is deliberate.** The **refusal** lands: `ledger._actor` and `trust.require_actor_tag` both refuse an AIN, a fingerprint or a channel handle, on the reading side and the writing side of one rule. The **`actor_key` lifecycle is deferred** — generating a ≥256-bit per-issuer secret, giving it a place in `StoreLayout`, and specifying rotation (an issuer that rotates it anyway MUST treat pre- and post-rotation tags as distinct actors) is a new secret in the store with its own storage and migration contract. It moves **no published literal**: the chain's only `trust_event` carries `"automatic"`. **Consequence, stated rather than implied: a trust event with a human actor has no conforming published form in this release.** `TrustEvent.detail()` raises a typed error naming §8.5 rather than emitting the AIN, so the deferral is visible at the boundary instead of surfacing as a `ChainError` from an append the caller has already committed to. |

| **§9.5 — an issuer MUST NOT record `login` blocks on a chain it serves to unauthenticated readers** | **Implemented (round four).** v1.6 upgrades the rule from SHOULD NOT to MUST NOT and the `login` `EventRow` still carried the superseded sentence. `LedgerStore` now takes a `serving` declaration; `require_serving` refuses a mode nobody wrote, and `refuse_public_login_blocks(blocks, serving)` takes it **positionally and required**, so an undeclared serving mode is a refusal and not a permission. The rule runs on the write path one block at a time and on the read path over a whole chain, so a writer cannot build what its own reader rejects. |

**No code surface, therefore not this round:** §12.2's observer adversary, the
onion prior-art correction (CA/Browser Forum Ballot 144 / ACME `onion-csr-01`),
and §0.6's front matter. The implementation's own prose was checked for
novelty language against the charter's own `novelty` vocabulary (`novel`,
`unprecedented`, `for the first time`, `no prior`, `no existing`, `nobody has`,
`we invent`, `original contribution`, `the only specification`). Two hits, both
benign and both left alone: `tags.py`'s *"a member set no existing row names"*,
which states §3.3's registration test rather than a priority claim, and
`trust.py`'s *"meet an issuer for the first time"*, which is first contact with
an issuer. **`README.md` does not mention the onion proof at all**, so there was
no onion-novelty sentence in the package to retract.

---

## Where things are

| | |
|---|---|
| Package | `C:\Users\pirat\Desktop\aida os\id\aida_id` (import name `aida_id`) |
| Tests | `C:\Users\pirat\Desktop\aida os\id\tests_v1` |
| Demo | `python -m aida_id.demo` from `C:\Users\pirat\Desktop\aida os\id` |
| Spec | `C:\Users\pirat\Desktop\paper\DECISIONS.md` — the binding charter |
| Vectors | `C:\Users\pirat\Desktop\paper\VECTORS.md`, loaded at runtime |
| v0 system | `C:\Users\pirat\Desktop\aida os\id\identity` — untouched, still passing |

Set `AIDA_ID_HOME` to choose where a deployment keeps its stores. Everything
lands under it: `ledger/`, `keychain/`, `checkpoints/`, `pins/`, `issuers/`,
`claims/`, `trust/`, `doors/`, `nonces/`, `receipts/`.
