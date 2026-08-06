# Adversarial security review, round five — AIDA-ID v1 after four repair rounds

**Scope.** Every file under `id/aida_id/` (21 000 lines across 18 modules) and every file
under `id/tests_v1/`, read against `docs/pim/review-v1-security.md` (F-01…F-15), `-2.md`
(R-01…R-08), `-3.md` (S-01…S-09), `-4.md` (T-01…T-07) and `id/aida_id/FIX-ORDERS-3.md`.

**Method.** Executed on 2026-08-06, Python 3.12.10, Windows 11, against the working tree.

1. **All thirty-nine prior findings re-run as independent attack scripts** (`harness.py`,
   `a1_f` … `a5_t`), written from the defect descriptions and importing nothing from
   `tests_v1/`. Every row in §1 is a measurement, not a reading of the suite.
2. A fresh pass aimed where the brief said to aim: windows opened by the new window rules,
   contention introduced by the new lock identity, what an unauthenticated caller can still
   cost the verifier, and combinations of the three fixers' controls.
3. **POSIX modelled explicitly** wherever a defect might fail to reproduce only because of a
   Windows behaviour (§3). This ships on Arch Linux.

Baseline: `py -m pytest id/tests_v1 -q` → **1105 passed, 0 failed, 0 xfailed** in 312.8 s;
the vector harness reports 28 numbered vectors, 1692 rows, 0 not-PASS, 0 parse warnings.
The seven round-four `xfail` markers are gone, so the suite is green with no deferred red.

**Verdict: blocking issues.** All thirty-nine prior findings are closed on their own
mechanisms, and four of the repairs are better than the orders asked for. Seven new
findings, four of them major. The two most serious are the two that matter most:
**U-01** re-opens T-01's exact outcome — a spent single-use receipt replays and an explicit
revocation lapses — through the one clock the unification did not reach, and **U-02** finds
three unbounded staleness knobs, one of them on the line directly below the knob this round
bounded, each of which turns off a check an earlier finding put there.

---

## 1. The thirty-nine prior findings, re-attacked

`CLOSED` means the attack was executed against this tree and failed to land.

| # | Finding | Status | What the attack measured now |
|---|---|---|---|
| F-01 | `phase_two` race | **CLOSED** | 24 concurrent copies of one valid phase-2 request behind a barrier → **1** card, blocks `['binding','device_added']`, `verify_chain` clean, root key bound, 23 losers all `ClaimError` |
| F-02 | writer builds chains its verifier rejects | **CLOSED** | A second `binding` append → `ChainError: block 2: binding.detail is not its row` |
| F-03 | uniform claim refusal | **CLOSED** | Six refusals through the live `mint_code`/`phase_one`/`phase_two` endpoints — foreign issuer's code, bare string, `{"a":1}`, garbage phase-2, live code under a foreign root key, a never-minted well-formed code: **1** exception type (`ClaimError`), **1** rendered string (`'the claim could not be completed'`) |
| F-04 | no trust store → VALID | **CLOSED** | Argument omitted → `UNEVALUATED`, `ok` False; `trust_store={}` → `UNHONORED`. Absent and empty stay distinguishable |
| F-05 | login inherits F-04 | **CLOSED** | `trust_store=None` → `ok=False`, `UNEVALUATED`; `receipt_for` → `PolicyError` |
| F-06 | undated key set skips the ceiling | **CLOSED** | `resolved_at=None` → `INVALID`, `warnings=()`. *But see U-02 for the same ceiling switched off by a keyword* |
| F-07 | `mint` signs members it never verified | **CLOSED** | Five extension collisions → five `PolicyError` |
| F-08 | key-pin machinery off the resolution path | **CLOSED** | TOFU pin, republish an unrelated key, `resolve(force=True)` → `PinAlarm` |
| F-09 | door admits on a copied card | **CLOSED** | Byte-for-byte copy, `proof=None` → `DENIED`, *"no proof of key possession was presented"* |
| F-10 | issuer revocation is a permanent lockout | **CLOSED** | `authority="issuer"` leaves the device in `active_devices`, records an `AdvisoryRevocation`, and re-attesting the **same** key later is accepted |
| F-11 | deep nesting / no receipt cap | **CLOSED** | 20 000-deep card → `INVALID` in 2.14 ms, no `RecursionError`; 4 MB token → `EncodingError` in 0.31 ms |
| F-12 | lax per-issuer trust floor | **CLOSED** | `min_trust=8` with `IssuerFloor(min_trust=0)` → `PolicyError` from `floor_for` |
| F-13 | lost concurrent trust update | **CLOSED** | Two concurrent −3 from 10 → **4**, no exceptions |
| F-14 | stores that only shrink on request | **CLOSED**, with a **wider** disclosed bound | 5 one-second nonces + 1 fresh leave 6 records; **7** one bucket window later and **2** two windows later. The reader's window is now `retained_buckets`, so the steady state is `rate × 7200 s`, not `rate × 3600 s` as round four measured. Disk only |
| F-15 | normalisation before the length check | **CLOSED** | Two 5 000 000-character rejections in 0.029 ms and 1.29 ms |
| R-01 | `"false"` builds a card-only door | **CLOSED** | `from_json` with `allow_card_only: "false"` → `PolicyError` |
| R-02 | deny sweep deletes what it cannot read | **CLOSED on its mechanism** | Host clock and caller clock agreeing: truncate a spent entry to 0 bytes, wait past the grace, three unrelated writes → `is_denied` **True**, `claim_once` **False**, the entry **quarantined**, and `purge()` sets it aside rather than deleting it. **The outcome is reachable again through a different door — see U-01** |
| R-03 | one malformed entry bricks an audience | **CLOSED** | `'2026-13-45T99:99:99Z'` in the store: `claim_once`, `deny`, `purge`, `is_denied` all return normally |
| R-04 | challenge is O(outstanding) | **CLOSED** | Record reads for one mint with 40 outstanding: **0** |
| R-05 | `set_honor` unlocked | **CLOSED** | 64 threads → **64/64** honors on disk, no exceptions, 4.30 s |
| R-06 | a durable pin alarms on every restart | **CLOSED** | Two-key issuer, resolved, then a fresh directory over the same pin store → clean, no `PinAlarm` |
| R-07 | the lock's recovery admits a second holder | **CLOSED** | An empty lock file is reclaimed only after **5.01 s**, the full `MINT_GRACE_SECONDS`, on the breaker's monotonic clock |
| R-08 | the housekeeping clock is the caller's | **CLOSED** | `challenge(issued_at=now+10y)` → `PolicyError`; **5/5** outstanding survivors still redeemable |
| S-01 | a clock step breaks every live lock | **CLOSED** | A live holder's `taken_at` aged by 3 600 s: trace `['holder in','second writer in','holder out','second writer holds','second writer out']`. `taken_at` decides nothing |
| S-02 | the break unlinks unproved debris | **CLOSED, and closed on POSIX** | `publish_lock` measured: **1** `os.link`, **0** `create_exclusive` fallbacks. See §3 |
| S-03 | one anonymous request costs O(directory) | **CLOSED** | `is_denied` per lookup: **3.65 ms** at 500 entries, **3.75 ms** at 5 000, **4.01 ms** at 20 000. Flat |
| S-04 | the refusal discloses the door's trust row | **CLOSED** | Copied card, `proof=None`, at a door holding `trust=9`: `trust=None rank=None stage=None ain=None issuer=None` |
| S-05 | an anonymous presentation buys verifier CPU | **CLOSED** *(online)* | **0.127 ms** per anonymous door check. *Card-only doors: see U-03* |
| S-06 | `mint` builds cards its verifier refuses | **CLOSED** | 65 devices → `PolicyError`; 300 entries under one identifier → `PolicyError` |
| S-07 | a quarantined entry is invisible to every sweep | **CLOSED** | Truncate, wait the grace, `purge()` sets aside; `purge_quarantined(older_than_seconds=1)` removes **1** and `is_denied` goes False |
| S-08 | `SweepPolicy` is unvalidated | **CLOSED** | `budget="64"`/`budget=True` → `EncodingError`; `budget=0`/`-3`/`grace_seconds=-1` → `PolicyError` |
| S-09 | an anonymous presenter grows the door journal | **CLOSED** | 50 refused presentations grew the journal by **0 bytes**; `door.refusals` counted **50** |
| T-01 | replay/revocation lapse at a bucket boundary | **CLOSED on its mechanism** | Receipt expiring at `:59:59`, presented at `:59:10` then at `:00:01` across the boundary with an intervening write: second presentation **refused**; the deny form also **refused**. `retained_buckets` and the acceptance-deadline bucket both hold. **U-01 reaches the same outcome by the clock the fix did not unify** |
| T-02 | "this host" is a hostname | **CLOSED** | `machine_identity()` resolves; a record naming another machine but this hostname is **`unknown`**, even when it names a pid absent here; a planted foreign lock was **refused after the full 6 s timeout**, `broken_locks()` empty. *See U-05 for what carries the recovery now* |
| T-03 | an offline door gets none of round three's repairs | **CLOSED for the journal and the disclosure** | 50 anonymous presentations at an `allow_card_only` door: journal **0 bytes, 0 rows**; `trust=None rank=None stage=None`; `unproved` counted 50. **The CPU and the durable write are not closed — U-03** |
| T-04 | the §9.13 withdrawal rule is opt-in | **CLOSED on the argument** | `withdrawn` omitted → `PolicyError` naming `ledger.PinStore.is_withdrawn`; `withdrawn` positive → `UNHONORED`. **The two gaps recorded inside T-04 are open and got no order — U-04** |
| T-05 | a deny entry written where no reader looks | **CLOSED** | `expires_at` beyond `MAX_DENY_EXPIRY_SECONDS` → `ExpiryError`; already past acceptance → `ExpiryError`; and `MemoryDenyList` refuses identically, so the two implementations cannot diverge |
| T-06 | a contended lock costs a durable write per poll | **CLOSED** | One waiter polling a held lock for 3.04 s: **1** `os.open`, **1** `os.fsync` (was 44 and 44) |
| T-07 | `stale_after` had no floor | **CLOSED** | `stale_after=0.001` and `stale_after=1.0` → `PolicyError`; `timeout=1.0` → `PolicyError` |

Four repairs are better than ordered and worth naming. `RETENTION_TOLERANCE_SECONDS` is a
single published constant with the defect that produced it written into its own docstring,
and `sweep_expiring_buckets` carries a `if name in still_read: continue` branch that is
unreachable today *and says so*, precisely so the two horizons cannot drift apart under a
later edit — that is the right way to make a rule survive its author. `_retained` refuses at
**both** edges and `MemoryDenyList` refuses identically "so a caller MUST NOT get a different
answer from two implementations of one interface", which closes the asymmetric-sibling shape
by construction rather than by discipline. `machine_identity()` correctly rejects the
review's own suggestion of a file under the shared store root, and gives the reason. And
`purge_live_buckets` grew a `tolerance_seconds` that defaults to the retention horizon, with
the rule stated as *"a store that can show removing its record is a refusal may pass a
smaller tolerance, and should say why where it passes it"*.

---

## 2. New findings

Severity is about the deployed consequence.

### U-01 — MAJOR — the deny list deletes against the host clock and decides everything else against the caller's

`id/aida_id/receipts.py:1090` (`FileDenyList._sweep`), `:880` (`path_for`); against
`:597-612` (`DenyList.deny`'s own docstring), `:882` (`FileDenyList.deny`),
`:907` (`is_denied`), `:954` (`claim_once`)

`deny`, `claim_once`, `is_denied` and `purge` all take a `now` and use it for every decision.
`_sweep` — the pass that **deletes** — does not:

```python
sweep_expiring_buckets(self.root, now=now_ts(), max_ttl_seconds=DENY_HORIZON_SECONDS, ...)
```

`deny`'s docstring states the rule this breaks, about this exact function, in these words:

> *"the retention bound and the acceptance decision are taken inside one call and MUST be
> taken against one clock. They were not — `_retained` fell back to `now_ts()` while the
> caller decided everything else against its own `reference` — so a verifier handed an
> instant recorded a presentation the reader of that record then evaluated on other terms."*

That was repaired in `_retained` and left in place in `_sweep`, which is the half that can
un-spend a token. The sibling store got it right: `FileNonceStore._sweep` uses
`self.now()` — a clock the store owns and the constructor takes. `FileDenyList` has no clock
parameter at all.

A bucket is dropped when `bucket_start + BUCKET_WINDOW + tolerance <= now_ts()`, and the
bucket was placed from the *caller's* `expires_at`. So whenever the caller's `now` lags the
host clock far enough that the entry's own bucket is wholly past on the host's reading, the
next unrelated write deletes it **unread**, and the reader that is still accepting the token
cannot find it.

**[measured]**, through `verify_receipt`, caller `now` lagging the host by 1 h 10 m:

```
presentation 1 (single_use=True)                 -> ok=True     entry written
one ordinary later presentation of another token (this drives the sweep)
presentation 2 of the SAME token                 -> ok=True     REPLAY ACCEPTED
```

and the explicit-revocation form, which needs no truncation, no race and no other traffic
beyond one write:

```
deny(token, ...);  verify_receipt(...)           -> PolicyError  (correct)
one unrelated deny()
verify_receipt(...)                              -> ok=True     THE REVOCATION LAPSED
```

Smallest skew measured to destroy a live record, driving `deny` directly with the expiry
placed at the end of a bucket: **2 576 s — 43 minutes.** The analytic floor is
`BUCKET_WINDOW + tolerance − (window remaining after the deadline)`, which at a short receipt
TTL is about ten minutes. Threshold scan at the default 900 s TTL and this host's phase:

```
caller lag     0 s ... 3600 s   -> still spent, second presentation refused
caller lag  3900 s and beyond   -> not spent,   second presentation ACCEPTED
```

Two reachable configurations, and the module's own instructions produce the first:

* **A verifier that passes `now`.** `deny`'s docstring tells every caller with an instant to
  pass one, `demo.py` passes one at every call site, and the suite passes one everywhere. Any
  deployment whose `now` comes from a request-scoped or coordinated timestamp rather than
  from `time.time()` on this host at this instant is exposed by the difference.
* **Two nodes sharing one receipts root.** That is the configuration `FileDenyList` exists
  for — `MemoryDenyList` is the single-node store. Node A's clock 45 minutes ahead of node B's
  deletes B's live deny records unread on A's next write, permanently, and B goes on
  accepting the tokens they recorded. The alpha is VM-only and VM clocks step.

The same fallback is in `path_for` (`live_buckets(now_ts(), 0)[0]`) and therefore in
`quarantine_path_for`, so an operator asking where a record is gets an answer computed on a
clock the writer never used. Those are reporting helpers and decide nothing; they are named
because they are the same root and should move in the same edit.

**Fix.** `FileDenyList` takes a `clock` exactly as `FileNonceStore` does, `_sweep` uses it,
and `path_for`/`quarantine_path_for` take the `now` they already have available. If a store
clock is refused, then `_sweep` must take the `now` of the write that triggered it — the
value is in hand at both call sites — because a housekeeping pass that deletes must not be
the only thing in the call reading a different clock. Pin it with a test that writes an entry
at one instant and sweeps at another, on both sides of a bucket boundary.

Test: `test_the_deny_list_sweeps_against_the_clock_its_writer_used`.

### U-02 — MAJOR — three unbounded staleness knobs, one of them on the line below the knob this round bounded

`id/aida_id/login.py:1316` (`freshness_max_age_seconds`), `id/aida_id/card.py:1799`
(`skew_seconds`), `:1798` (`key_set_max_age_seconds`); reachable through
`door.py:1222` / `:1321`'s `**verify_options`

This round added a ceiling to `verify_response`'s `skew_seconds`, with the reasoning written
out at `login.py:1376-1382`:

> *"A public knob with no ceiling is a check that a caller can widen into nothing … a large
> enough value removes all of them silently. It is the shape T-07 found on `stale_after`."*

The argument declared on the **next line** did not get one, and neither did the two on
`verify_card` that `verify_response` itself delegates to.

**[measured]**, each against a card and a key set that are refused at the defaults:

```
verify_response(freshness_max_age_seconds=10**9)   a 10-year-old freshness observation
    default   -> Outcome.INVALID
    widened   -> Outcome.VALID   ok=True

verify_card(skew_seconds=60 days)                  a card one month past expires_at
    default   -> Outcome.INVALID  (step 7, 'window')
    widened   -> Outcome.VALID   ok=True

verify_card(key_set_max_age_seconds=10**9)         a key set resolved 10 years ago
    default   -> Outcome.INVALID
    widened   -> Outcome.VALID   ok=True

Door.check(card, proof=<valid login>, skew_seconds=60 days) on the expired card
    default   -> Admission.INVALID  'the card expired at 2026-09-03T12:00:00Z'
    widened   -> the expiry check does not fire
```

Each removes a check an earlier finding put there, and each is one keyword:

* `freshness_max_age_seconds` removes generation-awareness, which the same function's
  docstring calls REQUIRED — *"a verifier with no chain or checkpoint to consult cannot tell
  a live card from one superseded by a rebind, and accepting the second is the failure the
  recovery protocol exists to prevent"*. Ten years of staleness now satisfies it.
* `key_set_max_age_seconds` is **F-06's ceiling**, whose whole purpose is that a key whose
  status has become `revoked` takes effect. Widened, an issuer's revocation never propagates.
* `skew_seconds` on `verify_card` is step 7's entire validity window, so the card lifetime —
  the only expiry an offline door has — becomes advisory.

`Door.check` and `Door.admit` forward `**verify_options` unfiltered, so all three reach the
door, which is where an operator is least likely to be reading `card.verify_card`'s
signature. `require_acceptance_tolerance` already exists, is exported, and is the right
primitive; it is applied at `login.py:1382` and `:1922` and nowhere else.

This is the asymmetric-sibling pattern at its smallest possible scale: the bounded argument
and the unbounded one are declared one line apart, by the same edit, in the same function.

**Fix.** Bound all three against the constant each defaults to — `SKEW_SECONDS`,
`FRESHNESS_MAX_AGE_SECONDS`, `KEY_SET_MAX_AGE_SECONDS` — refusing anything larger with the
message `require_acceptance_tolerance` already carries. Then run the sweep the pattern
deserves: `grep -n "_seconds: int = \|_bytes: int = \|max_.*: int = " aida_id/*.py`, and for
every public keyword that widens a check, either bound it or write down at its declaration
why it cannot be widened into nothing. Report the whole walk, including the ones that are
already fine.

Test: `test_a_verifier_cannot_widen_a_staleness_check_into_nothing`.

### U-03 — MAJOR — T-03's repair moved the anonymous cost, it did not remove it

`id/aida_id/door.py:1332` (`admit`'s membership write), `:1438-1470` (`_journal`'s docstring),
`:293-309` (`PlaceRequirement`'s disclosed price)

Round four's T-03 fix put the journal behind `reached and proof is not None`, and the
journal is genuinely clean: 50 anonymous presentations at an `allow_card_only` door wrote
**0 bytes and 0 rows**. Eleven lines above it, the membership write is not behind that gate:

```python
if result.ok and result.issuer and result.ain:
    with self._membership_lock(result.issuer, result.ain):
        ... self._store(member)
```

`_journal`'s own docstring names this as the safe alternative:

> *"A card-only admission is still recorded, in the place that is bounded by the roster
> rather than by the request rate: the membership record. One record per member, rewritten
> rather than appended."*

The **roster** is bounded by the roster. The **write rate** is bounded by the request rate,
and the write rate is what the verifier pays. `_store` goes through `write_store_file`, which
stages, writes and `fsync`s, published under `exclusive_lock` — the primitive every store in
this package linearizes on.

**[measured]**, at a door configured exactly as the module documents an offline door, with a
byte-for-byte copy of a public card, by a party holding no key, against a subject who has
logged in once (so a trust row exists — one login by the real holder, ever):

```
50 presentations -> Admission.ADMITTED
   21.59 ms of verifier CPU each                (S-05: 0.127 ms at an online door)
   1 os.open, 2 os.fsync, 1 os.link per presentation, every one of them anonymous
   journal rows 0, roster 1                     (T-03's repair, working)
a 64-device card at the same door: 47.06 ms each
160 concurrent anonymous presentations: 4.95 s
```

The membership record's content does not change between presentations; only `changed_at` and
`reason` move. So this is a durable, lock-serialized, unbounded-rate write whose entire
output is a timestamp, driven by anyone who can fetch a card.

It is worse than the journal it replaced in one respect. The journal was an append to one
file. This takes `exclusive_lock` on `(issuer, ain)`, which is the same key
`TrustStore.apply`, `open_row` and `Door.review` serialize on for that subject, so an
anonymous flood does not merely cost disk — it contends the holder's own writes. T-06's
argument applies unchanged and it was accepted as a reason to act: *"on a VM with slow
virtual storage — and the alpha is VM-only — an `fsync` is milliseconds."*

The disclosed price is also wrong. `PlaceRequirement`'s docstring, added by this round's
repair, says the operator is buying *"roughly 24 ms, 30 ms for a full 64-device card"*.
Measured: **21.6 ms and 47.1 ms** — the 64-device figure is 57 % low, and it is the one
number an operator has to decide on.

**Fix.** Three lines, and they are independent. (a) Write the membership record only when it
**changes state** — a new member, or an unmute — so a repeat presentation of an unchanged
member is a read and nothing else; `changed_at` moving is not a state change. (b) Rate-limit
or coalesce per `(issuer, ain)` if a heartbeat is genuinely wanted, and say so. (c) Correct
the two numbers in `PlaceRequirement`'s docstring and add the write and the lock to what the
flag buys, because that paragraph exists so an operator knows the price.

Test: `test_a_repeat_anonymous_presentation_does_not_rewrite_a_membership`.

### U-04 — MAJOR — §9.13's withdrawal MUST is enforced at exactly one call site

`id/aida_id/login.py:1472` (the only enforcement); `login.py:1852-1970` (`verify_receipt`),
`door.py` (whole file), `receipts.py` (whole file)

Round four's T-04 closed the headline — `withdrawn=None` now raises — and recorded the rest
in two sentences at the end of the finding: *"no door consults it … a withdrawn subject is
still admitted on a receipt minted before the notice (up to 24 h) and at an offline door on a
card alone (up to 90 days)."* No order carried it. FIX-ORDERS-3's own closing rule is the
one this violates: *"If you find a measurement in either review with no row in this file and
no order above, that is a defect in this file and it is reported as one."*

**[measured]**, one subject, one verifier holding a notice for it:

```
verify_response(withdrawn=<holds a notice>)      -> ok=False  UNHONORED       (correct)
verify_receipt(<receipt minted before the notice>) -> ok=True  subject=(issuer, ain)
    verify_receipt has no `withdrawn` parameter at all;  MAX_RECEIPT_TTL_SECONDS = 86400
Door.admit(<copy of the card>, proof=None) at an allow_card_only door -> ADMITTED
    the card's own expires_at is 2026-09-03, thirty days out
Door.admit(<the copy>, proof=<the pre-notice receipt>) at an ONLINE door -> ADMITTED
grep 'withdraw' aida_id/door.py aida_id/receipts.py  -> nothing
```

So the erasure a holder is entitled to takes effect on new logins immediately and on
everything else after up to **24 hours** (receipts) or **30 days** (a card at an offline
door). The charter's MUST is *"a verifier holding a valid withdrawal notice for `(issuer,
ain)` MUST NOT complete a login for that pair"*; a door admitting that pair on a stale bearer
token is the same act under a different function name.

This is also the pattern the round-four report closed with, one turn on: `verify_response`'s
rule is true of `verify_response` and false of the system.

**Fix.** Decide the scope in the spec first, then implement it uniformly. `verify_receipt`
takes a `withdrawn` argument with the same REQUIRED discipline `accepted_issuers` and
`withdrawn` already have on `verify_response` — omitted raises, `no_withdrawal_notices` is the
explicit "this verifier holds none". `Door.check`/`admit` ask the same question before
`verify_for`, which is also the cheapest possible refusal and asserts nothing about anybody.
If the answer is that receipts and offline doors are deliberately allowed to lag, that
sentence belongs in the charter and in `WithdrawalNotice`'s docstring with the two windows
named in hours and days.

Test: `test_a_withdrawn_subject_is_refused_at_every_door_that_can_ask`.

### U-05 — MINOR — after T-02, only the monotonic watch can break a cross-machine lock, and the watch is evicted oldest-first

`id/aida_id/store.py:504` (`WATCH_MEMORY`), `:1466-1478` (`_watch_seconds`),
`:1412-1445` (`holder_liveness`)

T-02's repair is correct and this is its cost. `holder_liveness` returns `DEAD` only when the
record names **this** machine, and by construction it can never do so for a record another
machine wrote. So for exactly the configuration T-02 was written about — two machines sharing
one store root — the affirmative fast path is gone and the whole recovery of an abandoned
lock rests on `_watch_seconds`. The same is true on any platform where `machine_identity()`
returns `None`: every record is `unknown`, including this machine's own.

That map is bounded at 256 and evicted by **first insertion**:

```python
_LOCK_WATCH[key] = (now, raw)
while len(_LOCK_WATCH) > WATCH_MEMORY:
    _LOCK_WATCH.pop(next(iter(_LOCK_WATCH)))
```

A key whose bytes have not changed is *not* re-inserted, so it keeps its position — which
means the entry closest to reaching `stale_after` is always the first one evicted. The lock
the process has watched longest is the lock it forgets first.

**[measured]**:

```
a planted cross-machine lock:  holder_liveness -> 'unknown'
stale_after=6 s, no other traffic   -> reclaimed after 6.00 s          (the watch working)
one waiter enters the watch, then 300 concurrent contended waiters:
   watch size 256, victim present: False        (evicted in under one second)
final: victim still absent
```

An entry only enters `_LOCK_WATCH` under contention — an uncontended acquire calls
`_forget_watch` — so this needs `WATCH_MEMORY` *concurrently contended* lock paths inside the
60 s window, which is why it is minor rather than major. But when it happens the abandoned
lock is never reclaimed at all, and that is the permanent denial of service on one identity's
chain, trust row and membership that the owner record was added to prevent, reintroduced
through the mechanism that replaced the wall clock. Round four recorded the eviction order as
*"only ever a delay"*; after T-02 it is not a delay, it is the whole path.

**Fix.** Evict by **recency of observation**, not by insertion — move the key to the end on
every read as well as every write, so the hot lock survives and a lock nobody is waiting on
is the one dropped. That is a one-line `move_to_end` on an `OrderedDict` and it makes the
bound do what its own docstring says it costs (*"one lock that must be observed again from
zero"*). Optionally, persist the first-observation instant beside the lock file so the watch
survives eviction and process restart.

Test: `test_a_watched_lock_is_not_evicted_by_locks_nobody_is_waiting_on`.

### U-06 — MINOR — a receipt has no unique identifier, so two independent logins mint one token

`id/aida_id/receipts.py:251` (`receipt_claims`), `login.py:1757` (`receipt_for`)

The claims are `{ain, audience, device_id, expires_at, issued_at, issuer, rank, stage,
trust}` and nothing else. Timestamps are whole seconds, so two independent logins by one
device to one audience inside one second produce a **byte-identical token**.

**[measured]**: two full `verify_response` runs, two fresh nonces, two `receipt_for` calls →
`t1 == t2` is `True`.

Consequences, all availability rather than authenticity — a forger still needs the verifier's
signing key:

* with `single_use=True`, the second login's receipt is already spent on arrival and the
  holder is refused for a request they made legitimately;
* `deny()` on one revokes the other, which is arguably right and is nowhere written down;
* a receipt is a stable identifier for `(subject, audience, second)`, so holding one tells
  you the exact bytes of any other minted in the same second — useless without the key, but it
  removes the unlinkability a fresh token would have had.

**Fix.** A `jti` of 16 random bytes in the claims, or `issued_at` at millisecond resolution
if the wire format cannot grow a member. Either way say in `receipt_claims`' docstring which
one was chosen and why, because "two logins, one token" is a property a reader will assume
is impossible.

Test: `test_two_logins_in_one_second_mint_two_receipts`.

### U-07 — MINOR — `exclusive_lock`'s `timeout` has a floor and no ceiling

`id/aida_id/store.py:1741-1749`

T-07's repair gave `timeout` and `stale_after` floors, both `MINT_GRACE_SECONDS`, with good
reasons written out. Neither has a ceiling. **[measured]** `exclusive_lock(timeout=10**9)` is
accepted, which is a request handler that never returns rather than one that fails closed —
and `Door.admit`, `TrustStore.apply` and `LedgerStore.append` all take this lock inside a
request. No in-tree caller passes one, which is exactly what was true of `purge_every` before
R-01, of `SweepPolicy` before S-08 and of `stale_after` before T-07.

**Fix.** A ceiling in the tens of seconds, refused with the same message style as the floor.
Standing rule 1, third time.

---

## 3. The POSIX model, stated explicitly

Every place a defect might fail to reproduce only because of a Windows rule, checked rather
than assumed.

| Mechanism | Windows behaviour | POSIX behaviour | Verdict |
|---|---|---|---|
| `publish_lock` publication | **[measured]** 1 `os.link`, 0 `create_exclusive` fallbacks on NTFS | `link` is the same primitive on ext4/xfs/btrfs and, unlike `replace`, fails on an existing target | The create-then-write window is removed, not hidden. Not a platform mitigation |
| `_this_host()` disambiguator | none (no `/proc`) | `/proc/self/ns/pid` inode — separates containers, constant across hosts | Irrelevant now: `machine_identity()` decides and `_this_host` only narrows. **[measured]** a foreign-machine record is `unknown` on both readings |
| `machine_identity()` source | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | `/etc/machine-id`, then `/var/lib/dbus/machine-id` | Sound on the shipping platform. `archiso/airootfs` ships **no** `/etc/machine-id`, so systemd generates one per first boot and every VM booted from the ISO gets a distinct id — checked, and it is the property T-02's repair needs. The residual is in §4 |
| `machine_identity()` absent | returns None → every liveness `unknown` | same | Fail-safe in direction, and it is what makes U-05 reachable on a minimal Arch container with no `/etc/machine-id` |
| U-01's sweep | deletes on `now_ts()` | deletes on `now_ts()` | **Platform-independent.** Nothing about this defect is a Windows behaviour; the reproduction above uses only clock values and would be identical on Arch |
| U-03's membership write | `write_store_file` stages + `fsync` + `os.replace` | identical, and `fsync` is the more expensive of the two on typical VM storage | **Worse on POSIX**, if anything: the measured 2 `fsync` per anonymous presentation is a floor |
| U-05's watch eviction | pure in-process dict | identical | Platform-independent |
| `_unlink_if_token` / `_unlink_if_unusable` | re-read then unlink | the unlink cannot be refused, so the residual window is **wider** | Disclosed in the module docstring in those terms; unchanged this round |
| `login._claim` (nonce consumption) | `os.replace` fails on a locked target, retried | `os.replace` silently overwrites | Safe because the target name carries 8 random bytes per burn; unchanged |

**No finding in this review depends on a Windows behaviour, and none of them is hidden by
one.** U-01, U-02, U-03, U-05 and U-06 are all reproducible from values and in-process state.

---

## 4. Observations that did not become findings

* **The T-02 repair's premise is a deployment property nothing checks.** `archiso` ships no
  `/etc/machine-id`, so a booted ISO is fine — but the alpha's likely workflow is *install
  once into a VM, then clone the disk*, which copies `/etc/machine-id` and reproduces T-02
  exactly, silently, with `holder_liveness` returning `DEAD` for a live holder.
  `MACHINE_ID_ENV_VAR`'s docstring says *"nothing here can detect that"* about the env var,
  and the same sentence is true of the file and is not written anywhere near it. A cheap
  detector exists: register `{machine_id: per-boot random token}` under the store root on
  first write, and a second boot token arriving under a live machine id is a collision worth
  raising on. Recorded rather than filed because it is a documentation-and-ops gap, not a
  code defect.
* **F-14's steady state doubled.** The nonce store now holds records for two bucket windows
  rather than one (**[measured]** 7 records after +1 h 01 m, 2 after +2 h 01 m), because
  `retained_buckets` widens the reader's window at both ends. It is disk only, it is the
  correct trade, and `RETENTION_TOLERANCE_SECONDS`' docstring says so — but the number in the
  round-four report (`rate × 3600 s`) is now wrong and somebody sizing a deployment will read
  it.
* **`allow_card_only` composes with the wildcard issuer entry.** A door setting both admits
  anonymously on a copy of *any* honored issuer's card, at U-03's price each. Nothing in
  either docstring mentions the other. Not filed separately because fixing U-03 removes the
  cost and the composition is then merely surprising.
* **The door journal still has no rotation, and now it is entitled to none.**
  **[measured]** one proved admission writes one row; 50 anonymous ones write zero. The
  bound `_journal` claims is real for the journal. It is U-03's membership store where the
  claim silently moved.
* **Door refusal timing is uniform.** **[measured]** medians over 200 trials: a card the door
  holds `trust=9` for, 101 µs; a stranger's card, 109 µs; no card at all, 115 µs. No usable
  signal, and the third case is one the presenter already knows.
* **An anonymous flood cannot create bucket directories without bound.** **[measured]** 25
  directories against a horizon/window ratio of 24.2, and one receipt presentation costs
  3.87 ms with the bucket set full versus 4.40 ms empty. T-05's enumeration cost is gone.
* **`FileDenyList(purge_every=10**9)` is still accepted**, and correctly — the docstring
  explains it as the deliberate escape hatch for an operator-driven purge. Recorded so the
  next round does not re-derive it.
* **`card.verify_card(max_devices=10**6)` is accepted**, but `MAX_CARD_BYTES` (65 536) bounds
  a signed card to a few hundred device entries, so the S-05 CPU bound survives the widened
  knob. Folded into U-02 as a knob to bound, not counted as its own defect.

---

## 5. Running the tests

```
py -m pytest id/tests_v1 -q
# 1105 passed in 312.78 s          [before this review; no xfailed, no deferred red]

# the attack harness, which imports nothing from tests_v1:
py a1_f.py a2_f.py a3_r.py a4_s.py a5_t.py    # the 39 prior findings
py n1_denyclock.py                            # U-01
py n2_lockwatch.py                            # U-05
py n3_cardonly.py                             # U-03
py n4_withdraw.py                             # U-04
py n5_misc.py                                 # U-02, U-07 and §4
```

Every measurement quoted above was produced by those scripts against this tree.

---

## 6. Would I put this behind a real identity system?

**Not yet — but the distance has closed, and for the first time the reason is not the
cryptography or the specification.**

Five rounds of attack have not moved a signature, a canonicalization, a domain separation, a
key check, a low-order point rule, the claim endpoint's uniformity in string, type and
timing, or the thirteen-step order. The lock's liveness now rests on evidence a process can
produce for itself, and the store's retention horizon is one published constant with the
defect that produced it written into its docstring. The two mechanisms that produced the
round-four blockers — a hostname standing in for a machine, and two horizons in two modules —
are genuinely gone, and gone in the strong form, verified on POSIX rather than hoped for.

What blocks is a single, now very well-characterised class, and every one of this round's
four majors is an instance of it:

> **A rule is enforced everywhere the fixer was looking and nowhere else, and the function
> that enforces it asserts the rule as if it held globally.**

* **U-01** — `deny`'s docstring states "one clock per call" as a defect it has repaired,
  eleven lines above the function that still reads a second clock, and the half it reads it
  in is the half that deletes.
* **U-02** — the ceiling landed on `skew_seconds` and not on the argument declared on the
  next line, nor on the two in the module it delegates to.
* **U-03** — `_journal` names the membership record as the bounded alternative, and the
  membership record is bounded in the dimension that was not the problem.
* **U-04** — `verify_response` implements the charter MUST exactly right and is the only
  place in the package that has heard of it.

That is not four defects with four fixes. It is one discipline gap with four symptoms, and
the round-four report predicted it in terms: *"a rule that holds locally and fails in
composition is the only defect class still producing majors here, and no amount of care
inside a single function will find the next one."* It was right, and the next round's orders
should be written to that shape: every rule this package states gets a **census of its call
sites** — not a grep for the word, a walk of every place the rule could be asked and an
explicit disposition for each, recorded, including "asked here, deliberately not asked
there, because —". FIX-ORDERS-3 already invented that instrument for observations; U-04 is
what happens when it is not run for rules.

The three minors (U-05, U-06, U-07) are cheap and none of them blocks.

One more thing is worth saying plainly, because it is unusual. The repairs in this tree
consistently record what they gave up and why, in the place a later reader will find it — the
unreachable `still_read` guard kept deliberately so two horizons cannot drift, the
`RETENTION_TOLERANCE_SECONDS` docstring, `MemoryDenyList` refusing an expiry it does not need
to refuse so two implementations cannot diverge, `machine_identity()` rejecting this
review's own suggested fix and giving the reason. That habit is why five rounds have found
composition bugs rather than crypto bugs, and it is the thing to keep when the orders for
round five are written.
