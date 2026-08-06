# Adversarial security review, round two — AIDA-ID v1 after the repairs

**Scope.** Every file under `id/aida_id/` and `id/tests_v1/`, read against
`docs/pim/review-v1-security.md` (F-01…F-15) and `id/aida_id/FIX-ORDERS.md`
(Rulings 1–2, D0–D9, Clusters A–E).

**Method.** Two passes. First, each of the fifteen original findings was re-run
as an **independent attack script**, written from the defect description rather
than from the shipped test, and executed against the repaired code on
2026-08-05, Python 3.12, Windows 11. Nothing below is inferred from a diff.
Second, a fresh pass aimed at where repairs typically break: new locking, new
error paths, new sweeps, fail-closed checks reachable by an unexpected input
shape, and places where one cluster's local change contradicts another's
assumption.

Baseline: `py -m pytest id/tests_v1 -q` → **847 passed, 0 xfailed** before this
review; **847 passed, 8 xfailed** after, the eight being this round's findings.

**Verdict: blocking issues.** All fifteen original findings are closed, several
of them thoroughly. Eight new findings, six of them major. One
(R-02) is a replay bypass of the receipt single-use guarantee; one (R-01)
reinstates F-09 — a door admitting a copied card — through an ordinary
configuration path.

---

## 1. The fifteen originals, re-attacked

Each row was executed. Where the original finding had a measurement, the
counter-measurement is given.

| # | Finding | Status | What the attack did now |
|---|---|---|---|
| F-01 | `phase_two` race | **CLOSED** | 5 rounds × **24** concurrent copies of one valid phase-2 request (the original used 8): every round produced exactly **1** card, exactly `["binding","device_added"]` on the chain, `verify_chain` clean, `live_binding` non-None, and every one of the 23 losers raised an `AidaIdError`. `ClaimStore.claim_binding` is a real linearization point and `mint` now precedes both appends. |
| F-02 | writer builds chains its verifier rejects | **CLOSED** | Two sequential `append(ain,"binding",…)`: the second raises `ChainError`. `_check_genesis` now runs inside `append` against the index it computed. |
| F-03 | uniform refusal discloses the reason | **CLOSED** | Eleven distinct refusals driven through the real `mint_code` / `phase_one` / `phase_two` endpoints — unknown code, wrong issuer, bad signature, non-object, wrong version, replay, tampered `binding_sig`, a foreign issuer's request, a bad assertion. **One** exception type (`ClaimError`), **one** rendered string, one `repr`, one `args` tuple. No store path and no AIN in any of them. |
| F-04 | no trust store → VALID | **CLOSED** | A card from `https://evil.example.test` with the argument omitted → `Outcome.UNEVALUATED`, policy step **failed**, `ok` False. `trust_store={}` still reports `UNHONORED`, so absent and empty stay distinguishable. |
| F-05 | login inherits F-04 → bearer token | **CLOSED** | Full enrol → challenge → respond against `trust_store=None`: `ok` False, `outcome=unevaluated`, and `receipt_for` raises `PolicyError`. |
| F-06 | undated key set skips the ceiling | **CLOSED** | An `IssuerKeySet` with no `resolved_at` → `Outcome.INVALID`, **no** warning branch left. |
| F-07 | `mint` signs members it never verified | **CLOSED** | Five collisions tried — `payload_extensions` naming `root_key`, `devices`, `ain`; `extensions` naming `issuer`, `signature` — all five `PolicyError`. |
| F-08 | issuer key swapped silently | **CLOSED** | TOFU-pin on first resolve, then publish an unrelated key and `resolve(force=True)` → `PinAlarm`. |
| F-09 | door admits on a copied card | **CLOSED** *(but see R-01)* | A byte-for-byte copy with `proof=None` → `Admission.DENIED`, todo *"log in from a device this card names…"*. |
| F-10 | issuer-authority revocation is a permanent lockout | **CLOSED** | A chain `binding, device_added, device_revoked(authority="issuer")`: the device stays in `active_devices`, `revoked_at` is unset, `advisory_revocations` records the reason, and a fourth block re-attesting the **same** key verifies. Ruling 2 part B also holds: a device revoked at index 3 signing a revocation at index 4 is now `ChainError: … a revoked device key authorizes nothing`. |
| F-11 | deep nesting / no receipt size cap | **CLOSED** | The 20 000-deep card → `Outcome.INVALID` (no `RecursionError`); the 20 000-deep receipt → `EncodingError`; a 4 MB token refused in **0.0 ms**, i.e. before the base64 decode. |
| F-12 | lax per-issuer trust floor | **CLOSED** | `min_trust=8` with `IssuerFloor(min_trust=0)` → `PolicyError`, matching the `min_stage` branch. |
| F-13 | lost concurrent trust update | **CLOSED** | Two concurrent −3 penalties from 10 → final **4**, no exceptions. |
| F-14 | stores that only shrink on request | **CLOSED** *(but see R-04, R-08)* | Five expired mints plus one fresh one → exactly **1** record on disk. |
| F-15 | normalisation before the length check | **CLOSED** | Two 5 000 000-character rejections in **0.00 ms** (was 2.36 s). |

Three of the repairs are notably better than the order required. `phase_two`'s
new ordering is documented in the code with the reason; the claim endpoints are
uniform in *type* as well as string, which is the part that actually matters to
a server; and `jcs.nesting_depth` is one shared scanner rather than two copies.

---

## 2. New findings

Severity is about the deployed consequence.

### R-01 — MAJOR — a stored policy that says `"false"` builds a card-only door

`id/aida_id/door.py:344`

```python
allow_card_only=bool(raw.get("allow_card_only", False)),
```

`PlaceRequirement.__post_init__` correctly refuses a non-boolean
(`PolicyError`, measured) — the author knew the type mattered. `from_json`
calls `bool()` before the dataclass ever sees the value, so the guard cannot
fire. Python's `bool()` on a non-empty string is `True`:

**[measured]** `"false" → True`, `"no" → True`, `"0" → True`, `"off" → True`.
Only `0.0` and `[]` come back False.

Every configuration layer that round-trips booleans as text — JSON hand-edited
by an operator, YAML with an unquoted-then-quoted value, an environment
variable, a form post — therefore produces `allow_card_only=True`. And an
offline door is exactly F-09:

**[measured]** a door loaded from `{"allow_card_only": "false", …}` with a
`generation_source` configured (which every online door has) **ADMITTED** a
byte-for-byte copy of a valid card presented with `proof=None`.

Note the asymmetry: `min_trust`, `min_stage` and `IssuerFloor.from_json` are
all passed through uncoerced, so the type guard works for them. One member got
a convenience coercion and it is the member that switches off proof of
possession. The `from_json` docstring says *"a stored policy that predates the
member is an offline door nobody configured, and it must not become one by
omission"* — it does not become one by omission; it becomes one by mistyping.

**Fix.** Drop the `bool()`. Let `__post_init__` refuse anything that is not a
`bool`, the way it already refuses a non-`str` `audience`. A policy file with a
string there is a configuration error and must read as one.

Test: `test_a_stored_policy_saying_false_does_not_open_a_card_only_door`.

### R-02 — MAJOR — the deny-list sweep deletes the entry it cannot read, and a spent receipt replays

`id/aida_id/receipts.py:659-688` (`_sweep`), `:640-652` (`purge`)

`FileDenyList.is_denied` gets this exactly right and says so:

> *"A record that cannot be read stays denied: an unreadable deny-list entry is
> a reason to refuse, never a reason to admit."*

`_sweep` — which runs at the top of **every** write, including `claim_once` —
implements the opposite rule on the same state:

```python
try:
    expires = json.loads(path.read_text(encoding="utf-8"))["expires_at"]
except (OSError, ValueError, KeyError, TypeError):
    _drop(path)
    continue
```

**[measured]** `claim_once(spent)` → True. Truncate that entry to zero bytes.
`is_denied(spent)` → True (correct). One unrelated `claim_once` → the entry is
**gone**, and `claim_once(spent)` → **True** again: the receipt is granted a
second presentation, which is the single-use guarantee `claim_once` exists to
make.

A zero-byte entry is not hypothetical. `_write` opens the name with `O_CREAT`
and only then writes it, so every `claim_once` passes through that state; a
crash, a truncated restore or a backup taken mid-write leaves one permanently.

The sibling fix in the same round got this right. `login.FileNonceStore.purge`
drops an unparseable record **only** when `_older_than(path,
LEFTOVER_GRACE_SECONDS)`, and says why: *"a record is created empty and then
written, so a file this sweep cannot parse may simply be a mint in progress…
dropping a younger one would delete a live outstanding nonce."* Cluster D wrote
both. One of them carries the guard.

I attempted the pure race — two presenters of one token plus a churn thread,
400 rounds — and did **not** land a double grant, so the concurrent window is
narrow in practice. The crash/truncation path above is deterministic and needs
no race at all.

**Fix.** Give `_sweep` and `purge` the same mtime grace `FileNonceStore.purge`
already has, and never drop a deny entry that is younger than it. An unreadable
entry inside the grace is a write in flight; an unreadable entry outside it is
still a *presented receipt*, and quarantining it is safe where deleting it is
not.

Test: `test_an_unreadable_deny_entry_is_not_deleted_by_the_next_write`.

### R-03 — MAJOR — one malformed deny entry stops every later receipt, and poisons the recovery tool

`id/aida_id/receipts.py:640-688`

The same two `except` clauses catch `(OSError, ValueError, KeyError,
TypeError)`. `duration_seconds` raises `EncodingError`, an `AidaIdError`, which
is none of them — so a single entry whose `expires_at` is not a canonical
timestamp escapes the sweep and propagates out of the caller.

**[measured]** with one such file in the directory:

```
claim_once(new token)    -> RAISED EncodingError: '2026-13-45T99:99:99Z' is not a real instant
deny(new token)          -> RAISED EncodingError
purge()                  -> RAISED EncodingError
is_denied(good token)    -> True
```

Every receipt presentation at that audience now fails, permanently, and
`purge()` — the operator's repair path — fails on the same file. The store
cannot heal itself and the only recovery is a human with a shell.

`_sweep`'s docstring asserts the invariant the code breaks: *"purge never
raises on a file it cannot remove, so a sweep can never turn a write that would
have succeeded into a failure."*

Again the sibling got it right: `login.FileNonceStore.purge` catches
`(OSError, ValueError, KeyError, TypeError, AidaIdError)`, and **[measured]**
the identical corruption leaves the nonce store minting normally.

**Fix.** Add `AidaIdError` to both `except` tuples, and quarantine rather than
delete (see R-02). One line in each.

Test: `test_one_malformed_deny_entry_does_not_stop_every_later_receipt`.

### R-04 — MAJOR — the F-14 repair made every anonymous challenge O(outstanding)

`id/aida_id/login.py:506, 545-599`

`FileNonceStore.mint` calls `_sweep` before it creates the record, and D7 fixes
the default at `purge_every=1` because the reviewer's own test mints six
records and asserts one survives. `purge` globs the directory and JSON-parses
**every** file. `challenge()` is the unauthenticated front of the login
protocol, so the cost of one anonymous request is one read per outstanding
nonce.

**[measured]**, `CHALLENGE_TTL_SECONDS = 120`, all records fresh:

| outstanding | per challenge |
|---|---|
| 250 | 35.1 ms |
| 500 | 92.5 ms |
| 1 000 | 202.3 ms |
| 1 500 | 312.5 ms |
| 2 000 | 426.8 ms |

Linear, ≈0.21 ms per outstanding record. The steady-state store is
`rate × 120 s`, so the work per second is `0.21 ms × 120 × rate²` and a
single-threaded verifier saturates at roughly **6 challenges per second** — at
which point it is doing nothing but sweeping. **[measured]** independently:
`test_a_challenge_does_not_read_every_outstanding_nonce` counts **40** record
reads for one mint with 40 nonces outstanding.

The old defect was an unbounded *disk* leak on an anonymous path: cheap,
offline to clean, and visible. The repair traded it for an unbounded *CPU* cost
on the same anonymous path, which is a service outage. `purge_every` exists and
a deployment "may raise it", but the default is the one that ships and the
module offers no guidance on what to raise it to.

**Fix.** Sweep on a bounded budget rather than a full walk — a capped number of
candidates per mint, or a time-ordered index, or `purge_every` scaled to the
directory size. Whatever the mechanism, the *marginal* cost of one anonymous
request must not depend on how many other anonymous requests are in flight.

Test: `test_a_challenge_does_not_read_every_outstanding_nonce`.

### R-05 — MAJOR — `set_honor` is the one trust writer E-5 did not lock, and `first_contact` calls it

`id/aida_id/trust.py:644-686`, `:694-749`

E-5 put `store.exclusive_lock` around `apply`, `open_row`, `set_label` and
`first_contact`. `set_honor` has the identical read-modify-write shape —
`read_store_file(self.honors_path)` → mutate one key → `write_store_file` —
and has no lock. It is worse than the row case in two ways: `honors.json` is
**one file every issuer shares**, so *any* two concurrent honor decisions
collide rather than only two about one subject; and `first_contact` ends by
calling `set_honor` **outside** its own lock, so the concurrent adoption path
E-1 built runs straight into it.

**[measured]** 16 threads calling `set_honor` for 16 distinct issuers:
**1 of 16** honors survived on disk; the decisions journal recorded **16**.
At 24 threads: 1 of 24 kept, 20 journal rows. The audit trail and the state
disagree — which E-5's own rationale calls *"worse than either of them being
wrong, because it leaves an operator no way to tell which one to believe."*

The security-relevant shape: **[measured]** an operator revoking a compromised
issuer (`set_honor(issuer, "none")`) concurrently with any other honor decision
lost the revocation in **15 of 40 rounds**. The issuer stays honored, the
journal says it was revoked, and nothing raises.

**Fix.** `set_honor` takes `store.exclusive_lock(self.honors_path)` around the
read and the write, and `first_contact` calls it inside — or at least does not
call it from a place that guarantees contention. `_issuer_lock` already exists
and locks the wrong file for this purpose (`first_contact_path`, not
`honors_path`).

Test: `test_concurrent_honor_decisions_are_all_recorded`.

### R-06 — MAJOR — a durable pin makes an ordinary issuer alarm on every restart

`id/aida_id/issuers.py:570-653`

`_record_pin` persists exactly one `KeyPin`. `_pinned` restores exactly that
one key id (`restored = {stored.key_id}`). `_check_pin` compares the **whole**
offered set against it. So every key an issuer publishes besides the pinned one
reads as new after a restart — and with no `keychain`, new means `PinAlarm`.

**[measured]** an issuer publishing two keys (an active one and a retiring one,
the ordinary state during any rotation):

```
process 1 accepted ['298V0-…', 'S8WTQ-…']     durable pin holds 298V0-…
process 2 (same store, restarted) -> PinAlarm: … now presents ['S8WTQ-…'],
    which this verifier has not pinned …
```

D5 makes `PinAlarm` propagate out of `IssuerDirectory.__call__` and therefore
out of `verify_card` step 8 — deliberately, and correctly for a real swap. The
consequence here is that a verifier which restarts stops verifying **every**
card from that issuer, with an exception rather than a verdict, at every door
and every login. An operator's only way out is to delete the pin store, which
is the silent re-pin the module exists to prevent, learned as routine.

The in-memory-only directory does not have this problem: `_accepted` keeps the
whole set for the life of the process. So passing `pins` — documented as
"durability only; never the check itself" — makes the directory strictly worse
than omitting it, which inverts the argument's stated contract.

**Fix.** Persist the whole accepted set, not one key id: either a `KeyPin` per
accepted key, or a `key_ids` member on the record. `_pinned` then restores what
`_accepted` held, and a restart is invisible.

Test: `test_a_restarted_directory_does_not_alarm_on_an_unchanged_issuer`.

### R-07 — MINOR — the lock's own recovery path can admit a second holder

`id/aida_id/store.py:248-286` (`create_exclusive`), `:353-415` (`exclusive_lock`)

`create_exclusive` publishes the lock name with `O_EXCL` and *then* writes the
holder's record. The module documents the resulting window and mitigates it
with `LOCK_CONFIRM_POLLS = 2`: two consecutive unreadable samples, 20 ms apart,
declare the lock debris, unlink it and retry the acquire.

Two consecutive samples is a probability argument, not a rule. Nothing bounds
how long a thread may sit between the `os.open` and the `os.write` — a GC
pause, a page fault, or simply being descheduled twice on the loaded machine
that produced the contention in the first place.

**[measured]** with the window held open rather than raced for, the critical
sections overlap: `['holder in', 'waiter in', 'holder out']`. Two writers held
one store key at once — the key that `TrustStore.apply`, `TrustStore.open_row`
and `LedgerStore.append` all serialize on. Worse, when the holder finally
leaves, its `finally: _unlink_durably(lock_path)` removes the **new** holder's
lock file, so a third writer can enter behind it.

I did not land this by racing, so the odds are low; the point is that the
mechanism is a coin flip where the codebase already contains the right answer.
`login._older_than` — written in the same round, for the same "created empty
and then written" problem — refuses to drop an unparseable file until its mtime
is outside a grace.

**Fix.** Do not treat an empty lock as debris on poll count alone: require its
mtime to be older than a grace, exactly as `FileNonceStore.purge` does. Better,
remove the window: write the record to a uniquely-named file and `os.link`/
`os.replace` it into place, or write the record *before* the name is
observable.

Test: `test_a_lock_whose_record_is_not_there_yet_is_not_broken`.

### R-08 — MINOR — the nonce sweep's clock is the caller's

`id/aida_id/login.py:506, 582-599`

`_sweep(record.issued_at)` deliberately takes its reference from the record
being minted rather than from the clock, and the docstring defends the choice.
But `issued_at` is a public parameter of both `NonceStore.mint` and
`challenge()`, and nothing bounds it against now — so the housekeeping clock is
whatever the caller passes.

**[measured]** five outstanding challenges, then one
`challenge(issued_at=<now + 10 years>)`: the store drops from 5 records to 1,
and **all five** in-flight logins become unredeemable (`burn` → None). Every
one of those users sees "that nonce is not outstanding".

This is not directly attacker-reachable in a deployment that stamps
`issued_at` itself, which is the intended usage — but the parameter is public,
undocumented as a housekeeping input, and the failure is silent and total. A
proxy that echoes a client timestamp, or a test harness that pins a clock, is
enough.

**Fix.** Sweep against `now_ts()`, or refuse an `issued_at` outside
`±SKEW_SECONDS` of the wall clock at `_record`, and say in the docstring that
`issued_at` now also decides what gets deleted.

Test: `test_one_future_dated_challenge_does_not_cancel_every_other`.

---

## 3. Observations that did not become findings

- **`door._NOT_A_VERDICT` is assembled with `getattr`.** `door.py:106-114`
  builds its deny tuple as `getattr(Outcome, "UNEVALUATED", None)` filtered for
  `None`. It resolves correctly today. But a deny list whose membership depends
  on a name lookup with a silent default is the exact shape of the defect this
  round exists to remove: rename or move the member and the door stops treating
  "no verdict was reached" as invalid, with nothing failing. Import it and let
  an `ImportError` be the alarm.
- **`IssuerDirectory.adopt` bypasses `_check_pin` entirely.** It sets
  `self._sets[resolved.issuer]` directly. It has no callers in the package or
  the suite, so nothing is reachable through it today, but it is public, and it
  is documented as *"install a key set resolved by some other route"* — which
  is precisely the route the pin exists to close.
- **The card still carries an issuer-asserted device revocation.** Ruling 1
  removed the ledger's total-lockout primitive; `card.py` step 11 still treats
  `devices[i].revoked_at` — an issuer-written member — as *"revoked and
  inactive for all purposes"*, and `login` refuses a device the card marks
  revoked. This is materially weaker than the ledger version (a card expires,
  and an issuer that will not mint a card denies service anyway), so it is not
  the primitive the charter forbids. It is worth one sentence in §9 that the
  advisory rule is about the chain, and why the card is different.
- **`age_seconds` accepts a future `resolved_at`.** `duration_seconds` returns
  a negative number and step 8's `age > max_age` passes. Pre-existing, and the
  value is set by the resolver rather than by the document, so it is not
  attacker-reachable — but the ceiling is one-sided where the card's own
  `issued_at` check at step 7 is two-sided.
- **`FileDenyList._sweep` protects only its own key.** `keep=path` excludes the
  caller's entry from the sweep, which is right; every *other* concurrent
  writer's in-flight entry is still fair game. That is the concurrent half of
  R-02 and it is fixed by the same grace.
- **`purge_every` is validated but unbounded.** Both stores refuse a bool and
  refuse `< 1`, which is careful, and then accept any positive integer
  including one that disables sweeping in practice. Given R-04 that is probably
  the right escape hatch, but it should be documented as one.

---

## 4. Running the tests

```
py -m pytest id/tests_v1 -q
# 847 passed, 8 xfailed

py -m pytest id/tests_v1/test_security_findings.py -q --runxfail
# 16 passed, 8 failed -- each with the finding's own assertion
```

The sixteen passing tests in that file are the closed round-one findings with
their markers removed, as FIX-ORDERS required. The eight new ones use
`xfail(strict=True)` on the same contract: a fix produces XPASS and the file
stops passing until the marker goes, so each repair lands with its own
regression test rather than with a deleted one.
