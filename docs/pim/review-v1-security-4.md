# Adversarial security review, round four — AIDA-ID v1 after three repair rounds

**Scope.** Every file under `id/aida_id/` (19,491 lines across 18 modules) and every file
under `id/tests_v1/`, read against `docs/pim/review-v1-security.md` (F-01…F-15),
`-2.md` (R-01…R-08), `-3.md` (S-01…S-09) and `id/aida_id/FIX-ORDERS-3.md`
(Rulings 7–15).

**Method.** Executed on 2026-08-06, Python 3.12, Windows 11.

1. **All thirty-two prior findings re-run as independent attack scripts**, written from the
   defect descriptions in a harness (`harness.py` + `a2`…`a12`, `posix_model.py`) that
   imports nothing from `tests_v1/`. Every row in §1 is a measurement.
2. A fresh pass aimed where the brief said to aim: new locking causing new contention, the
   bucket layout creating new unbounded growth, bounds trippable by a legitimate large
   input, refusal paths leaking timing instead of data, and combinations of controls added
   by different fixers.
3. **An explicit POSIX model** wherever a defect might fail to reproduce only because of a
   Windows file-sharing rule (§3). AIDA OS ships on Arch Linux; a Windows-only mitigation
   is not a fix, and this round checked rather than assumed.

Baseline before this review: `py -m pytest id/tests_v1 -q` → **1062 passed, 0 failed,
0 xfailed** in 248.1 s; the vector harness reports 28 numbered vectors (V0–V27), 1692
rows, 0 not-PASS, 0 parse warnings. The V27 drift that reddened round three is closed.

**Verdict: blocking issues.** All thirty-two prior findings are closed — several of them
better than the orders required, and S-02 is closed *on POSIX*, not merely on Windows,
which this round verified by construction rather than by hope. Seven new findings, four of
them major. The most serious (T-01) is a deterministic replay of a single-use receipt and
a lapse of an explicit revocation, needing no race and no attacker skill. The second
(T-02) reaches S-01's own measured outcome — a second writer appending to a chain another
writer holds — through the mechanism S-01's repair introduced to prevent it.

---

## 1. The thirty-two prior findings, re-attacked

Every row was executed against this tree. `CLOSED` means the attack was run and failed to
land.

| # | Finding | Status | What the attack did now |
|---|---|---|---|
| F-01 | `phase_two` race | **CLOSED** | 24 concurrent copies of one valid phase-2 request behind a barrier: **1** card, blocks `['binding','device_added']`, `verify_chain` clean, `live_binding` non-`None`, 23 losers all `ClaimError`. |
| F-02 | writer builds chains its verifier rejects | **CLOSED** | Two sequential `append(ain,"binding",…)`: the second raises `ChainError: block 1: block 0 is the binding event and no later block carries it`. |
| F-03 | uniform claim refusal discloses the reason | **CLOSED** | Six refusals driven through the live `mint_code`/`phase_one`/`phase_two` endpoints — a code minted by a different issuer, a bare string, a `{"a":1}` mapping, a garbage phase-2 request, a live code presented under a foreign root key: **one** type (`ClaimError`), **one** rendered string (`'the claim could not be completed'`). |
| F-04 | no trust store → VALID | **CLOSED** | A card from `https://evil.example.test` with the argument omitted → `Outcome.UNEVALUATED`, `ok` False; `trust_store={}` still `UNHONORED`, so absent and empty stay distinguishable. |
| F-05 | login inherits F-04 → bearer token | **CLOSED** | Enrol → challenge → respond with `trust_store=None`: `ok` False, `outcome=unevaluated`, `receipt_for` raises `PolicyError`. |
| F-06 | undated key set skips the ceiling | **CLOSED** | `resolved_at=None` → `Outcome.INVALID`, `warnings=()`. |
| F-07 | `mint` signs members it never verified | **CLOSED** | Five collisions (`payload_extensions` naming `root_key`, `devices`, `ain`; `extensions` naming `issuer`, `signature`) → five `PolicyError`. |
| F-08 | issuer key swapped silently | **CLOSED** | TOFU pin, republish an unrelated key, `resolve(force=True)` → `PinAlarm`. |
| F-09 | door admits on a copied card | **CLOSED** *(online; see T-03 for `allow_card_only`)* | Byte-for-byte copy, `proof=None` → `Admission.DENIED`, detail *"no proof of key possession was presented"*. |
| F-10 | issuer revocation is a permanent lockout | **CLOSED** | `device_revoked(authority="issuer")` leaves the device in `active_devices`, records an `AdvisoryRevocation`, and a later `device_added` re-attesting the **same** key is accepted. |
| F-11 | deep nesting / no receipt cap | **CLOSED** | A 20 000-deep card → `Outcome.INVALID`, no `RecursionError`; a 4 MB token → `EncodingError` in **2.70 ms**. |
| F-12 | lax per-issuer trust floor | **CLOSED** | `min_trust=8` with `IssuerFloor(min_trust=0)` → `PolicyError`. |
| F-13 | lost concurrent trust update | **CLOSED** | Two concurrent −3 penalties from 10 → **4**, no exceptions. |
| F-14 | stores that only shrink on request | **CLOSED**, with a disclosed bound | Five 1-second nonces plus one fresh mint leave **6** records, and all five are gone one bucket window later. The relaxation is structural (a read-free sweep decides expiry from the path, so it can only drop a *wholly past* bucket) and the shipped regression test states it in its own docstring rather than quietly weakening the assertion. That is the right way to report it; the cost is that the nonce store's steady state is `rate × 3600 s` rather than `rate × 120 s`. |
| F-15 | normalisation before the length check | **CLOSED** | Two 5 000 000-character rejections in **0.027 ms** and **0.010 ms**. |
| R-01 | `"false"` builds a card-only door | **CLOSED** | `from_json` with `allow_card_only: "false"` → `PolicyError`. |
| R-02 | deny sweep deletes what it cannot read | **CLOSED** | Spend a token, truncate its entry to zero bytes, three unrelated writes: `is_denied` still True, `claim_once` still False, the entry quarantined rather than deleted. |
| R-03 | one malformed entry bricks an audience | **CLOSED** | `'2026-13-45T99:99:99Z'` in the store: `claim_once`, `deny`, `purge` and `is_denied` all return normally. |
| R-04 | challenge is O(outstanding) | **CLOSED** | Record reads for one mint with 40 outstanding: **0**. |
| R-05 | `set_honor` unlocked | **CLOSED** | 16 threads → 16/16 honors on disk; pushed to **64 threads → 64/64**, no exceptions (4.60 s; see T-06 on why it takes that long). |
| R-06 | durable pin persists one key | **CLOSED** | An issuer publishing two keys, resolved, then a fresh directory over the same pin store → clean, no `PinAlarm`. |
| R-07 | the lock's recovery admits a second holder | **CLOSED** | An empty lock file — exactly what a holder descheduled inside `create_exclusive` leaves — is reclaimed only after **5.01 s**, the full `MINT_GRACE_SECONDS`, on the breaker's own monotonic clock. |
| R-08 | the housekeeping clock is the caller's | **CLOSED** | Five outstanding challenges, then `challenge(issued_at=now+10y)` → `PolicyError` at the door; **5/5** survivors redeemable. |
| S-01 | a clock step breaks every live lock | **CLOSED** | A live holder's own `taken_at` aged by 3 600 s — a full hour's forward step: trace `['holder in','holder out','second writer in','second writer out']`. The subtraction is gone and `taken_at` decides nothing. |
| S-02 | the break unlinks unproved debris | **CLOSED, and closed on POSIX** | See §3. `publish_lock` genuinely uses `os.link` (measured: 1 link, 0 fallbacks), so the create-then-write window is removed rather than hidden; no descriptor is held open across a lock decision, so `_unlink_durably`'s Windows retry loop is not load-bearing; and on the hard-link-less fallback the window is bounded by the 5 s grace, not by a platform rule. |
| S-03 | one anonymous request costs O(directory) | **CLOSED** | Per-sweep cost with the budget fixed at 64: **0.26 ms** at 500 entries, **0.25 ms** at 5 000, **0.33 ms** at 20 000. Flat. |
| S-04 | the refusal discloses the door's trust row | **CLOSED** *(online; see T-03)* | A byte-for-byte copy of a public card, `proof=None`, at a door holding `trust=9, rank='admiral'` for that subject: `trust=None rank=None stage=None ain=None issuer=None`. |
| S-05 | an anonymous presentation buys verifier CPU | **CLOSED** *(online; see T-03)* | `MAX_DEVICES=64` / `MAX_CHANNELS=32` are enforced in `mint` and inside step 5, and the door's proof gate is above `verify_for`: an anonymous door check costs **0.02 ms**, down from 145.8. |
| S-06 | `mint` builds cards its own verifier refuses | **CLOSED** | 65 devices → `PolicyError`; 300 entries under one device identifier → `PolicyError`. |
| S-07 | a quarantined entry is invisible to every sweep | **CLOSED** | Truncate a spent entry, wait out the grace, `purge()` sets it aside, `purge_quarantined` removes it and `is_denied` goes False. |
| S-08 | `SweepPolicy` is unvalidated | **CLOSED** | `budget="64"` → `EncodingError`; `budget=True` → `EncodingError`; `budget=0`, `budget=-3`, `grace_seconds=-1` → `PolicyError`. |
| S-09 | an anonymous presenter grows the door journal | **CLOSED** *(online; see T-03)* | 50 refused presentations of a copied card grew the journal by **0 bytes**; `door.refusals` counted them instead. |

Four repairs are worth naming as better than ordered. `holder_liveness` is a genuinely
affirmative liveness proof rather than a clock, and the monotonic watch beside it is the
right primitive. `publish_lock`'s `os.link` publication removes the create-then-write
window instead of mitigating it, and correctly rejects `os.replace` for destroying the
exclusion. `_unlink_if_token` serving both the release and the break means the two cannot
disagree, because they are the same three lines. And the shipped F-14 regression test
*reports* the property it had to relax and why, rather than quietly weakening the
assertion — that is the discipline this project keeps asking for, working.

---

## 2. New findings

Severity is about the deployed consequence.

### T-01 — MAJOR — a spent receipt replays, and an explicit revocation lapses, at every bucket boundary

`id/aida_id/store.py:604` (`live_buckets`), `:633` (`sweep_expiring_buckets`);
`receipts.py:579-780` (`FileDenyList`); `login.py:1885` (`verify_receipt`'s expiry rule)

Two horizons that have to agree do not.

* `verify_receipt` accepts a token until `expires_at + SKEW_SECONDS` — **300 s past its
  own expiry** (`login.py:1885`).
* `store.live_buckets(now, max_ttl)` starts at the bucket containing `now` and **never
  looks back**, so the moment the wall clock crosses into the next bucket window the store
  cannot find an entry it wrote in the previous one.
* `sweep_expiring_buckets` drops a bucket as soon as `start + BUCKET_WINDOW <= now`, with
  no skew allowance, so the entry is physically gone as well.

`FileDenyList`'s own docstring states the premise this breaks:

> *"An entry in a wholly-past bucket is deleted unread, and that does not un-spend
> anything… a receipt whose bucket window has wholly passed has expired and cannot be
> presented again whatever this store does."*

It can, for 300 s out of every 3 600 — one presentation in twelve at the default 900 s
TTL, and the presenter needs only to be holding the token when the hour turns.

**[measured]** end to end through `verify_receipt`, receipt expiring at `:59:59`:

```
single_use=True
  presentation 1 at :59:10          -> ok=True
  one ordinary later login at :00:01 (this is what sweeps the bucket)
  presentation 2 at :00:01          -> ok=True     REPLAY ACCEPTED

single_use=False, deny_list wired, the deployment revokes the token
  present at :59:10                 -> ok=True
  deny(token, :59:59); present at :59:15 -> PolicyError   (correct)
  present at the following :00:01   -> ok=True     THE REVOCATION LAPSED
```

The second form needs **no sweep, no other traffic and no race at all** — `is_denied`
simply cannot see the bucket any more. The first needs one other presentation in the
300 s window, which any live service supplies.

The same disagreement exists at the far edge and is T-05.

**Fix.** The reader's window and the acceptance window are one number. `live_buckets` must
span `[now − SKEW_SECONDS, now + SKEW_SECONDS + max_ttl]`, and `sweep_expiring_buckets`
must not drop a bucket until `start + BUCKET_WINDOW + SKEW_SECONDS <= now`. Both are the
same edit: the store's retention horizon is the horizon its *consumer* accepts, not the
one its writer stamped, and the two are currently written down in different modules with
nothing tying them together. Whatever the mechanism, pin it with a test that presents a
token on both sides of a boundary.

Test: `test_a_spent_receipt_does_not_replay_across_a_bucket_boundary`.

### T-02 — MAJOR — "this host" is a hostname, so a second machine declares a live lock dead

`id/aida_id/store.py:1113-1139` (`_this_host`), `:1157-1186` (`holder_liveness`), `:1141-1155` (`process_identity`)

Ruling 7 replaced the shared wall clock with *evidence the deciding process can itself
produce*, and the first kind of evidence is an affirmative proof that the holding process
is gone: the record names a host, a pid and a start token, and

> *"When the record names **this** host and the probe can answer, `pid absent` or `start
> token differs` is `DEAD`, and a `DEAD` lock is debris immediately, with no waiting and
> no clock."*

That is sound only if `host` really names this machine. It does not:

```python
host = socket.gethostname()
try:    host = f"{host}/{os.stat('/proc/self/ns/pid').st_ino}"
except OSError: pass
```

The disambiguator is a **pid-namespace inode**, which separates two containers sharing one
kernel — the case the docstring reasons about — and adds nothing between two machines,
because the initial pid namespace's inode is a fixed kernel constant identical on every
Linux host. On Windows there is no disambiguator at all. So two machines with the same
hostname produce the same `host` string, each probes the other's pid in *its own* process
table, does not find it, and gets `DEAD`.

Two machines with the same hostname is not an exotic configuration for this system.
**AIDA OS ships as an ISO and the alpha is VM-only**: every VM booted from one image
carries the same hostname until an operator changes it. The store root is a configured
path with no rule against a shared volume.

**[measured]**, modelling a live holder on a same-named second machine (its record names a
pid absent from this process table) while a real chain is written:

```
holder_liveness(...)                    -> 'dead'
lock acquired 15 ms later               (stale_after is 60 s and was never consulted)
LedgerStore.append(...)  -> appended index 1 while another writer held the lock
broken_locks()                          -> [{'reason': 'dead', ...}]
```

That is S-01's own measured sentence, reached through the mechanism S-01's repair
introduced, and it needs no clock step at all. The same lock serializes `TrustStore.apply`,
`open_row`, `set_honor`, `Door.admit` and `IssuerDirectory._check_pin`.

The docstring's own escape clause is the part that is wrong: *"where there is no such
thing the hostname is the whole answer and liveness simply falls back to observation more
often."* It does not fall back to observation. It returns `DEAD`, which is the strongest
answer the function has, and breaks immediately.

**Fix.** The identity must be one a second machine cannot forge by coincidence. Draw a
random 128-bit id once and write it into the store root (`<root>/.machine`, created with
`create_exclusive`), or use `/etc/machine-id` where it exists, and require it to match
before any pid probe is consulted. Failing that, `DEAD` must require evidence that the
record was written by *this* process tree — a boot id plus the pid namespace — and
anything short of it is `UNKNOWN`, which is what the docstring already says it should be.

Test: `test_a_lock_held_by_another_machine_is_not_declared_dead`.

### T-03 — MAJOR — an offline door gets none of round three's three repairs

`id/aida_id/door.py:742-773` (`_refusal_before_verification`), `:705-737` (`_unbound_refusal`), `:1133-1160` (`admit`), `:1250-1290` (`_journal`)

Rulings 9, 10(b) and 10(c) are three separate repairs and all three hang off one
condition:

```python
if proof is None and not place.allow_card_only:
    return _unbound_refusal(...)
```

Set `allow_card_only` and the gate opens for a presenter holding nothing. `verify_for`
runs the whole thirteen-step procedure; the membership read and both trust-store reads
run; `_admission` returns `reached=True`, so `Door.admit` writes an `fsync`-ed journal row.

**[measured]** at a door configured exactly as the module documents an offline door —
`allow_card_only=True` with a `generation_source`, which the docstring says such a door
MUST pass — presented with a byte-for-byte copy of a public card by a party holding no
key:

```
50 presentations -> Admission.ADMITTED
   23.77 ms of verifier CPU each          (S-05: 0.02 ms at an online door)
   50 journal rows, 8 000 bytes, one fsync each   (S-09: 0 bytes at an online door)
   trust=0  rank='crew'  honor='full'  stage='verified'   (S-04: all None at an online door)
a 64-device card at the same door: 29.66 ms each
```

The operator opted into *admitting without proof*. Three other things came with it that
nobody chose, and one of them contradicts an invariant the code asserts in terms:

> `_journal`: *"After the proof gate moved to the top, every row here corresponds to a
> presentation that carried a valid proof of key possession, so the journal's growth is
> bounded by authenticated use. **That is why no rotation is ordered**: a bound is a
> stronger statement than a rotation."*

The bound does not hold, and the rotation that was declined on the strength of it is not
there. Meanwhile `Door.refusals` — the counter that exists so refusal traffic stays
visible — reads **0**, because these are not refusals.

**Fix.** Three, and they are independent. (a) Journal on `reached and (proof is not None
or decision is ADMITTED-with-membership-change)`, or give the journal a rotation, and stop
claiming a bound the configuration can remove. (b) Read `honor` and `row` only below a
gate that `allow_card_only` does not open — an offline door can decide on the card's own
`stage` and its membership without ever touching the trust row, and if it cannot, then
Ruling 9's rule needs restating as "unless the door is offline", said out loud. (c) Note
in `PlaceRequirement`'s docstring that `allow_card_only` restores an anonymous CPU and
disk cost, so an operator setting it knows what they are buying.

Test: `test_an_offline_door_does_not_journal_for_an_anonymous_presenter`.

### T-04 — MAJOR — the §9.13 withdrawal rule is opt-in, and its absence is silent

`id/aida_id/login.py:175-188`, `:1297`, `:1437`

Ruling 13 landed the withdrawal notice and *"the part that matters — the discipline"*,
including: a verifier holding a valid notice for `(issuer, ain)` **MUST NOT** complete a
login for that pair. `verify_response` implements it exactly right — at the top of step 4,
before any signature work, refusing `UNHONORED` — and then defaults the argument that
turns it on to `None`, in which case the check does not run and nothing is said.

**[measured]**, same card, same envelope, one argument apart:

```
withdrawn=<index that names this subject as erased>
    -> ok=False  outcome=UNHONORED  withdrawn=True
withdrawn omitted
    -> ok=True   outcome=VALID      withdrawn=False
    -> receipt_for(...) minted 'aida-receipt.v1.eyJhaW4iOiJBSURBLVRFU1Qt...'
```

The module knows: *"a deployment that **does** hold notices and forgets to wire this
argument gets the old behaviour with no error."* Recording a defect is not closing it, and
the whole of F-04 and F-05 was that an omitted input must not silently weaken a verdict.
The remedy is in this package already, a hundred lines below, on the same class of
argument:

```python
if accepted_issuers is None:
    raise PolicyError("a consumer MUST bind the accepted card issuers for this audience;"
                      " pass the configured sequence, or () to accept none", ...)
```

`withdrawn` has the identical shape and the identical safe explicit form —
`lambda issuer, ain: False` is "this verifier holds none" — and did not get it. This is
the asymmetric-sibling pattern that produced R-01, R-02, R-03 and R-05, on the newest
control in the tree.

Two further gaps in the same rule, worth one line each: **no door consults it.**
`grep -rn withdraw aida_id/door.py aida_id/card.py aida_id/receipts.py` returns nothing, so
a withdrawn subject is still admitted on a receipt minted before the notice (up to 24 h)
and at an offline door on a card alone (up to 90 days).

**Fix.** `withdrawn=None` raises, with the message naming the explicit "holds none" form;
`ledger.PinStore.is_withdrawn` is the intended provider and should be named in the error.
Then decide, in the spec, whether `Door.check_admission` owes the same question.

Test: `test_a_login_verifier_must_state_whether_it_holds_withdrawal_notices`.

### T-05 — MINOR — a deny entry can be written where no reader looks and no sweep reaches

`id/aida_id/receipts.py:701-726` (`deny`), `store.py:604` (`live_buckets`),
`:633` (`sweep_expiring_buckets`), `:866` (`bucket_entries`)

T-01's disagreement at the near edge; this is the far one. `bucket_path` places an entry at
`expires_at` truncated to the window. `live_buckets(now, MAX_RECEIPT_TTL_SECONDS)` stops at
`now + 24 h`. `sweep_expiring_buckets` only removes a bucket wholly in the past.
`bucket_entries(include_past=False)`, which is what `purge()` walks, only visits live
buckets. An entry past the last live bucket therefore satisfies none of the three.

**[measured]**, with `now` pinned at `:56:40` so that `now + 24 h` and
`now + 300 s + 24 h` fall in different windows — the position a conforming receipt reaches
whenever it is issued at the maximum forward skew with a full TTL:

```
deny(token, now + SKEW + MAX_RECEIPT_TTL)  -> written to bucket 20260807T150000Z
is_denied(token, now)                      -> False        the revocation is a no-op
claim_once(token, same)                    -> False        the two readers disagree
```

and, driven to scale with 200 such entries:

```
200 bucket directories created
after 20 sweeps                            -> 200 remain
purge()                                    -> removed 0
per-sweep enumeration:  6.4 ms at 50 buckets ... 57.8 ms at 500  (0.116 ms/bucket)
cost of one receipt presentation with 201 dead buckets: 6.92 ms (baseline 4.97 ms)
```

Two consequences and both matter. The revocation is a **silent no-op** — `deny` returns a
`DeniedReceipt` and the token still verifies. And the enumeration cost is back: the
`os.scandir` of the store root plus `names.sort()` runs on **every** sweep before the
budget applies, so the layout docstring's claim that bucket names are *"a set bounded by
the retention horizon and never by the request rate"* holds only while every bucket can
eventually be emptied. A bucket holding a `.quarantine` entry has the same property — it
is excluded from every sweep, so it is never emptied and never removed (**[measured]** 50
such buckets survived 30 sweeps), and only `purge_quarantined` reclaims it, which nothing
on the write path calls.

This is S-03's defect one directory level up, on the same anonymous path.

**Fix.** `deny` and `claim_once` refuse an `expires_at` beyond `now + SKEW_SECONDS +
MAX_RECEIPT_TTL_SECONDS`, exactly as `FileNonceStore.mint` already refuses a far-future
expiry with an `ExpiryError` (**[measured]**: a 10-year nonce expiry is refused; the deny
list has no such bound). And `sweep_expiring_buckets` should count the buckets it
enumerates and an operator's `purge()` should reclaim a bucket that only a sweep-excluded
name is keeping alive.

Test: `test_a_deny_entry_is_never_written_where_no_reader_looks`.

### T-06 — MINOR — a contended lock costs a durable write on every poll

`id/aida_id/store.py:1259-1320` (`publish_lock`), `:1440-1475` (the acquire loop)

`publish_lock` stages the record to a unique name, writes it, **`fsync`s it**, and only
then tries `os.link` — so a waiter discovers the lock is taken *after* paying for a
durable write. `create_exclusive`, which it replaced, returned False out of the failed
`os.open(O_EXCL)` having touched no disk at all. The acquire loop calls `publish_lock`
once per `LOCK_POLL_SECONDS`.

**[measured]**:

```
one waiter polling one held lock for 1.0 s   -> 44 os.open, 44 os.fsync
one uncontended TrustStore.set_honor          -> 34.59 ms
64 concurrent set_honor on the shared honors.json -> 4.60 s (64/64 correct)
```

Correctness is intact — R-05 is closed at 64 threads as well as 16 — and this is a cost
finding, not a race. But the cost is on the primitive every store in the package
linearizes on, it scales with the number of waiters rather than with useful work, and it
is self-amplifying: more waiters means more `fsync`s competing with the holder's own,
which lengthens the critical section, which produces more waiters. On a VM with slow
virtual storage — and the alpha is VM-only — an `fsync` is milliseconds, so a handful of
contending writers can saturate the device doing nothing.

None of the affected paths is anonymously reachable (`Door.admit` needs a proof,
`open_row`/`apply` follow a successful login, `_check_pin` runs only on a fetch), which is
why this is minor rather than major.

**Fix.** One line: return early from `publish_lock` when `lock_path` already exists, before
staging. It is not a correctness check — `os.link`'s `FileExistsError` remains the
authority — only a cheap negative, exactly as `locate_in_buckets` uses `exists()` before
opening.

Test: `test_waiting_for_a_held_lock_does_not_cost_a_durable_write_per_poll`.

### T-07 — MINOR — `timeout` got a floor and `stale_after` did not

`id/aida_id/store.py:1364-1435`

`exclusive_lock` refuses a `timeout` below `MINT_GRACE_SECONDS`, and the reason is
written down and is good: a caller that cannot outwait the grace can never reclaim an
abandoned lock, so a crashed writer would be permanent. The argument beside it is stronger
and was not made. `stale_after` decides **how long this process must watch a lock before
taking it from whoever is holding it**; the only guard is `stale_after > 0`.

**[measured]**:

```
exclusive_lock(..., stale_after=0.001)  accepted
trace = ['holder in', 'waiter in', 'waiter out', 'holder out']
exclusive_lock(..., timeout=1.0)        -> PolicyError
```

Two writers in one critical section, from a public keyword argument with no floor. No
in-tree caller passes one, so nothing is reachable through it today — which is exactly
what was true of `purge_every` before R-01 and of `SweepPolicy` before S-08.

**Fix.** A floor of `LOCK_POLL_SECONDS * LOCK_CONFIRM_POLLS` at the very least, and
realistically of `MINT_GRACE_SECONDS`, with the same style of message the `timeout` guard
already carries. Standing rule 1.

Test: `test_a_lock_refuses_a_staleness_window_shorter_than_one_poll`.

---

## 3. The POSIX model, stated explicitly

Round three ended with S-02 open on the grounds that its mitigation was a Windows
file-sharing rule. This round checked each place that could still be true and found none.

| Mechanism | Windows behaviour | POSIX behaviour | Verdict |
|---|---|---|---|
| `publish_lock` publication | `os.link` used — **[measured]** 1 link call, 0 `create_exclusive` fallbacks on NTFS | `link` is the same primitive on ext4/xfs/btrfs and, unlike `replace`, fails on an existing target | The create-then-write window is **removed**, not hidden. Not a platform mitigation. |
| `publish_lock` fallback (FAT, exFAT, some network volumes) | window returns | window returns identically | **[measured]** with `os.link` made to fail: an empty lock is reclaimed only after the full 5.01 s grace. Bounded by the grace and the monotonic watch, not by a platform rule. |
| `_unlink_durably`'s retry loop | retries `ERROR_ACCESS_DENIED` from a concurrent reader | `unlink` succeeds first attempt | Nothing holds a lock file open across a decision: `_lock_bytes` uses `read_bytes`, `publish_lock` closes before linking. The retry loop is defensive, not load-bearing. |
| `_unlink_if_token` / `_unlink_if_unusable` | re-read then unlink | re-read then unlink; the unlink cannot be refused | The residual — a third party replacing the file between the two syscalls — is **wider on POSIX**, and is disclosed in the module docstring in those terms. Two adjacent syscalls, down from a whole poll cycle. |
| `login._claim` (nonce consumption) | `os.replace` fails on a locked target; retried | `os.replace` silently overwrites an existing target | Safe because the target name carries 8 random bytes per burn, so no two burners can name one target. **[measured]** the overwrite happens and is unreachable. |

The one place where the Windows/POSIX difference still decides something is T-02, and it
decides it the other way: `_this_host()` has **no** disambiguator at all on Windows and a
useless one (a fixed kernel constant) between two Linux hosts, so the collision is
available on the platform this ships on.

---

## 4. Observations that did not become findings

* **A verifier-local resource bound reports the holder's card as forged.** **[measured]** a
  conforming 20-device card at a verifier configured `max_devices=10` → `Outcome.INVALID`,
  detail *"payload.devices carries 20 entries, over the 10-entry cap"*. `INVALID` means
  "this card is not what it claims"; this is "this verifier declines to spend the work",
  which is what F-04 introduced `UNEVALUATED` for. Unreachable at the shipped defaults (64
  on both sides) because `mint` refuses to build such a card at all, so it is a note about
  a public keyword and not a defect.
* **`publish_lock` leaks its staging file if the writer dies between the `open` and the
  `_remove_quietly`.** `purge_quarantined` reclaims `.tmp`, but it is only wired to the
  receipts and nonce roots; a `.tmp` beside `honors.json`, a chain file or a membership
  record is reached by nothing. Small, bounded by crashes, and one `purge_quarantined` call
  per store root away from closed.
* **`_LOCK_WATCH` evicts by first insertion, not by recency.** `_LOCK_WATCH[key] = (...)`
  on an existing key keeps its position in the dict, so the 257th distinct lock evicts the
  *oldest-known* entry, which on a busy verifier is the hot one. The documented cost is one
  lock observed again from zero, so it is only ever a delay — but the eviction is the
  opposite of what a bounded cache usually wants.
* **`is_denied` and `claim_once` disagree about a future-dated entry** (T-05): `is_denied`
  reports not-denied and `claim_once` reports already-claimed, for the same token in the
  same store at the same instant. Folded into T-05 rather than counted twice.
* **The door's refusal timing is uniform where it matters.** **[measured]** medians over
  200 trials: a card for a subject the door holds a `trust=9, rank='admiral'` row for,
  126 µs; a stranger's card, 145 µs; no card at all, 9 µs. The first two are
  indistinguishable in any useful sense and neither touches the trust store; the third
  differs, and the presenter already knows which of the two they sent.
* **`ClaimStore`'s sweep is flat.** **[measured]** `mint_code` at 50 / 400 / 1 500
  outstanding enrolments: 3.31 / 3.37 / 3.30 ms. Ruling 15(b)'s third sweep inherited the
  bucket rule.
* **`trust.require_granted_by` deliberately diverges from charter §8.5's published actor
  rule**, requiring a canonical AIN or `automatic` for a verifier-local row while
  `require_actor_tag` enforces the keyed tag on the far side. The split is documented with
  its reasoning in the function that makes it, and the reasoning is right: a tag nobody can
  resolve in the one store whose whole purpose is that its operator can. Recorded so the
  next round does not read it as a divergence.

---

## 5. Running the tests

```
py -m pytest id/tests_v1 -q
# 1062 passed, 0 failed, 0 xfailed          [before this review, 248.1 s]
# 1062 passed, 7 xfailed                    [after, the seven being this round's findings]

py -m pytest id/tests_v1/test_security_findings.py -q --runxfail \
    -k "bucket_boundary or another_machine or offline_door or withdrawal_notices \
        or no_reader_looks or per_poll or shorter_than_one_poll"
# 7 failed -- each with the finding's own assertion
```

The seven new tests use `xfail(strict=True)` on the contract the earlier rounds set: a fix
produces XPASS and this file stops passing until the marker is removed. Every one of them
was watched failing, for the reason its docstring gives, against the tree that reported
1062 passed and 0 xfailed. One of them (T-05) was watched XPASSing first, on a
non-deterministic offset, and was rewritten to pin the clock rather than left to flip on
the hour — the same standard FIX-ORDERS-3 §0 applied to the S-03 gate.

---

## 6. Would I put this behind a real identity system?

**Not yet, and the reason has moved.**

The cryptographic core is now very hard to fault. Four rounds of attack have not moved a
signature, a canonicalization, a domain separation, a key check, a low-order point rule or
the claim endpoint's uniformity in string, type and timing. Round three's whole class of
anonymous-cost defects is genuinely closed for an online door: 145.8 ms became 0.02 ms,
the sweep became flat, the journal stopped growing, and the trust-row disclosure became
unconstructible rather than filtered. The lock's liveness no longer rests on a clock two
machines merely hope agrees, and — checked rather than assumed — its break is sound on
POSIX and not only on Windows.

What is not ready is the same layer it was last round, one turn of the screw further in.
The two majors that block are both cases of a repair introducing the very failure it was
written to prevent, in a place the repair's own docstring asserts it cannot happen:

* **T-02** reaches S-01's measured outcome — a second writer appending to a chain another
  writer holds — because the identity underneath the new liveness proof is a hostname, and
  this system ships as an ISO to VMs that all share one.
* **T-01** breaks the single-use guarantee `claim_once` exists to make, and lapses an
  explicit revocation, because the bucket layout's retention horizon and `verify_receipt`'s
  acceptance horizon are written down in different modules with nothing tying them
  together. It needs no race, no attacker skill, and no privileged position — only the hour
  turning.

The other two majors are governance rather than mechanism, and both are cheap: an offline
door silently opts out of three separate protections at once (**T-03**), and the one
control implementing a charter MUST is a keyword argument whose absence says nothing
(**T-04**). Each is a few lines, and each is the shape this project has now closed four
times under different names.

There is a pattern worth naming for whoever writes FIX-ORDERS-4, because it is the only
one that has survived every round: **the tree's invariants are asserted in the docstring of
the function that holds them, and every finding in this review is a place where that
assertion is true of the function and false of the system.** `_journal` is right about
`Door.admit` and wrong about a door with `allow_card_only`. `FileDenyList` is right about
its bucket and wrong about `verify_receipt`'s skew. `_this_host` is right about two
containers and wrong about two VMs. A rule that holds locally and fails in composition is
the only defect class still producing majors here, and no amount of care inside a single
function will find the next one.
