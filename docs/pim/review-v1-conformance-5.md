# AIDA-ID v1 reference implementation — spec-conformance re-review (round 5)

**Scope.** `id/aida_id/*.py` (18 modules, 20 559 lines) and `id/tests_v1/*.py` (19 files), read
against `C:/Users/pirat/Desktop/paper/DECISIONS.md` — **charter v1.6**, amended 2026-08-06 — and
against `id/aida_id/FIX-ORDERS-3.md` (Rulings 7–15, Clusters A–D, plus the Part 0b / A-12 /
observations-disposed material appended after round four), `docs/pim/v1-implementation-status.md`,
`PENDING-FIXES.md`, and the four prior reviews: `review-v1-conformance.md` (F1–F9), `-2.md`
(N1–N5), `-3.md` (F-01–F-06), `-4.md` (F4-01–F4-06).

**Method.** Every claim below was produced by running the code. **All twenty-six prior findings
were re-attacked** with the chain, card, receipt, door or call that produced the original
observation — none read off a diff. Where a repair claims to close a hole, the check was disabled
at runtime, or the boundary was crossed second by second, to confirm what happens on the other
side.

**Suites, measured on this tree, 2026-08-06.**

```
py -m pytest id/tests_v1 -q   1105 passed, 0 failed, 0 skipped, 0 xfailed   in 312.4 s
py -m pytest id/tests    -q     56 passed                                   in   9.6 s
py -m aida_id.demo              exit 0
vector harness                  V0-V27, 5 variants, 17 sub-parts, 33 index rows,
                                1692 report rows, 0 not PASS, 0 parse warnings
git status --porcelain id/identity   empty
```

**Verdict: minor issues, and this is the first round in which nothing found is a forgery, a
replay, a lockout or an unauthorized state change.** All twenty-six prior findings are closed,
and closed for the right reasons — including F4-01, the round-four blocker, which I re-attacked
minute by minute across a full 86 400-second receipt lifetime and could not reopen at any second.
Three findings are new. All three are on the recovery path. One is a normative, free,
block-local check that the tree deliberately declined to land, **on a stated reason that is
factually wrong by two** — in the file whose own ruling is *a census that is wrong by one is
worse than none.*

---

## 1. The twenty-six prior findings, re-attacked

| # | Finding | Status | What the attack returns now |
|---|---|---|---|
| F1 | Issuer-authority revocation is total, not advisory | **CLOSED** | `active_devices == (device,)`; `devices[id].revoked` False; `advisory_revocations[id] = AdvisoryRevocation(reason='operational', index=2)`; re-attesting the same key is accepted. Guard intact: after `authority: "root"`, `ChainError: … was revoked and MUST NOT be re-added`. |
| F2 | A revoked device key authorizes further revocations | **CLOSED** | `ChainError block 4: device_revoked.detail.revoke_sig names device key 4Y7Z5-…, revoked at index 3; a revoked device key authorizes nothing`. |
| F3 | `TagRow.signers` is dead metadata | **CLOSED** | `sign(TAG_DEVICE_REVOKE, …, signer=GUARDIAN_ROOT_KEY)` → `PolicyError: … its row names ['ROOT_KEY', 'DEVICE_KEY']`. |
| F4 | `unresolved_recoveries` drops the maturity condition | **CLOSED** | `(blocks, *, now, delay_seconds=259200, tolerance_seconds=300)`. Open+immature → `()`; matured → `('R1R1R1R1R1R1R1R1',)`; omitted clock → `TypeError`. |
| F5 | Key set with no `resolved_at` honored on a warning | **CLOSED** | `Outcome.INVALID`, step 8 FAILED, **0 warnings**, message names the 86 400 s ceiling. `>24 h` INVALID, fresh VALID. |
| F6 | Per-audience issuer binding is opt-in | **CLOSED** | Omitted → `PolicyError: a consumer MUST bind the accepted card issuers for this audience; pass the configured sequence, or () to accept none`. `()` legal and distinguishable. |
| F7 | The door normalizes an AIN from inside a signed card | **CLOSED** | `door.require_canonical_ain is card.require_ain` → True; `door.normalize_ain_key is trust.require_ain` → True; lowercase AIN → `EncodingError: … MUST NOT be normalized into validity inside a signed object`. |
| F8 | Two chain-level recovery invariants unenforced | **CLOSED** | `policy_seq` 5→2 → `ChainError: policy_seq 2 does not advance the current 5`. Cancel with no opener → `ChainError: recovery 'never-opened' was never opened by a rebind_requested or guardian_policy block`. |
| F9 | `verify_card(trust_store=None)` returns VALID | **CLOSED** | omitted → `UNEVALUATED`; `{}` → `UNHONORED`; honored → `VALID`. Three outcomes, kept apart. |
| N1 | `authority: "guardians"` retires on unverified sigs | **CLOSED** | Writer, `verify_chain`, `detail_conforms` and `reconstruct_preimages` all: `ChainError block 2: device_revoked.detail.authority is 'guardians', not one of ['issuer', 'root']`, including on a block forged past `make_block`. |
| N2 | A `rebind` proves its quorum against its own number | **CLOSED** | Foreign `policy_hash` → refused against the commitment published at index 2; declared `threshold: 1` against a published 3 → refused; no policy on the chain → `a rebind on a chain that has published no guardian policy in force at …`. Honest rebind still reaches generation 2. |
| N3 | The door's deny list built with `getattr` | **CLOSED** | `door._NOT_A_VERDICT == (INVALID, UNSUPPORTED_VERSION, UNEVALUATED)`, every member named directly. |
| N4 | A `login` block may name a revoked device | **CLOSED** | `ChainError block 3: 4Y7Z5-… logged in after it was revoked`. |
| N5 | `signers` load-bearing on the ledger path only | **CLOSED** | `check_signer` is inside `keys.verify` and `SigningKey.sign`, `signer` keyword-only and required on both. Proved by disabling: emptying `.card`'s `signers` at runtime makes `verify_card` INVALID **at step 9**; restoring it returns VALID. |
| F-01 | The unverifiable-quorum class has a third site | **CLOSED** (checkable half) | Guardian veto with no policy → `ChainError block 3: a guardian veto on a chain with no guardian policy in force at …`. Against a live policy the veto still cancels and its signature lands in `unverified` — the guard against over-correcting. |
| F-02 | `guardian_policy.recovery_id` governs nothing | **CLOSED** | A device veto of a pending policy verifies, and the policy never comes into force: `guardian_policy=None` on the verdict, `policy_seq` correctly does **not** roll back. |
| F-03 | `rebind.detail.method` is an uncontrolled vocabulary | **CLOSED** | `guardian_recovery` accepted; `guardians`, `channel_recovery`, `enrollment` and an arbitrary string each `ChainError: rebind.detail.method is …, not one of ['guardian_recovery']`. |
| F-04 | The tree is at charter v1.5; `DECISIONS.md` is v1.6 | **CLOSED** | `len(SIGNATURE_TAGS) == 18`, `len(DOMAIN_LABELS) == 5`; `keys.guardian_fingerprint` exists and I re-derived it independently — HMAC-SHA256 under the key over `"aida-id.v1.gfpr" ‖ 0x00 ‖ raw32`, first 125 bits, 29 characters in five groups, distinct from the unkeyed `fingerprint`, and a sub-256-bit key raises. `WITHDRAWAL_MEMBERS`, `verify_withdrawal`, `PinStore.is_withdrawn`, `trust.require_actor_tag` all present. |
| F-05 | `reconstruct_preimages` answers `()` for a row-invalid block | **CLOSED** | Handed the forged `authority: "guardians"` block it raises the same `ChainError` `verify_chain` and `detail_conforms` raise. |
| F-06 | A census that is wrong by one | **CLOSED** | `claim.ClaimStore.sweep` is counted as the third automatic sweep, in `FIX-ORDERS-3.md`'s own disposition table and in the status document. |
| F4-01 | A single-use receipt is presentable twice | **CLOSED, exhaustively.** See §2(b) | Sites 1–5 all refuse. Sweep at the bucket boundary drops **0** entries; `purge` 10 s past expiry removes **0**; `is_denied` at `expires_at + 120` is **True**; `MemoryDenyList` matches. A `skew_seconds` wider than the store keeps raises. `deny` at an expiry past the horizon raises `ExpiryError`. |
| F4-02 | §9.13's login MUST is opt-in | **CLOSED** | `withdrawn` omitted → `PolicyError` naming §9.13 and `ledger.PinStore.is_withdrawn`; an explicit `no_withdrawal_notices` passes through to the next check. |
| F4-03 | One boolean switches off three door protections | **CLOSED** | At an `allow_card_only` door an anonymous presentation is `ADMITTED` with `trust=None rank=None honor='none' stage=None`; 20 anonymous presentations wrote **0** journal rows (the card-only admission is recorded once in the roster-bounded membership record instead); a card-only door with no `generation_source` DENIES on `NEEDS_CURRENT_STATE`; `from_json` with `allow_card_only` absent is False and with `accepted_issuers` absent admits nobody. |
| F4-04 | v1.6 §9.5's `login` MUST NOT is unimplemented | **CLOSED** | `refuse_public_login_blocks(blocks, serving)` — `serving` positional and required (omitted → `TypeError`), `None` → `PolicyError`, `"public"` → refusal naming block 2, `"authenticated"` → passes. |
| F4-05 | Ruling 12's charter → code sweep had no report | **CLOSED** | The table lives in `docs/pim/v1-implementation-status.md` §"Ruling 12's charter → code closed-set sweep", 22 rows, run in that direction, with "nothing outstanding" stated as the deliverable. |
| F4-06 | The break's ownership proof is satisfied by absence | **CLOSED** | `_unlink_if_token` now requires a non-empty string **on both sides**; a tokenless record with `token=None` returns False and the file survives. |

Nothing in the round-one "what holds" list regressed. Spot-re-checked by execution: the tag
chokepoint, the closed member sets, `rank` derived from trust with `"user"` absent from `RANKS`,
the burned-identifier rule (a `device_added` re-presenting a root-retired id is refused), and the
onion proof's challenge binding (`verify_onion_proof` with `issuer` or `nonce` omitted raises and
names `check_onion_ownership`).

---

## 2. The three things the brief asked to be verified specifically

### (a) Is the disappearing-check class genuinely swept, or fixed at three named sites? **Genuinely swept.**

The status document reports an AST pass over all 18 modules with three probes, 11 candidate
sites, and a disposition for every one including the ones that are fine. I re-ran an
**independent** AST sweep — a different query: every parameter whose default is
`None`/`False`/`()`/`{}`/`0`/`""` and whose presence gates a `raise` or a `return False`
somewhere in the body — over the same 18 modules. It returns **seven** sites:

| Site | Absent means | My disposition |
|---|---|---|
| `card.device_attestation(device_id=None)` | the id is derived from `sign_key` | Not the class; absence computes the value the check compares against |
| `ledger.verify_chain / verify_checkpoint / verify_withdrawal (subject=None)` | no caller expectation stated | Not the class; the verdict *carries* the subject and every in-tree consumer binds it |
| `login.verify_receipt(deny_list=None)` and `(single_use=False)` | no store to record in | Closed in round four: `single_use=True` with no store raises |
| `login.NonceStore.mint(nonce=None)` | one is generated | Not the class; a generator, not a check |

Every site my query found is already in their table with the same answer, and my query found
nothing theirs did not. Their five defects (U-01…U-05) were confirmed independently where they
touch a public surface — `verify_onion_proof` now raises on an omitted `issuer` *or* `nonce`, and
a captured proof re-presented against a wrong nonce raises rather than verifying.

Two things make me call this swept rather than patched. First, the sweep is a **program**, so it
covers the sites nobody thought to look at; the two oldest defects it found (`verify_onion_proof`,
`verify_withdrawal`) had carried their defaults since the modules were written and four rounds of
reading had missed them. Second, the fix for `verify_withdrawal` is the *right shape* rather than
the uniform one: a clock defaults to `now_ts()` (because there is always a real one and the check
must therefore run on every call) while a policy input raises — the tree distinguished the two
cases instead of applying one rule everywhere, which is what a swept class looks like and what a
patched one does not.

### (b) Do the receipt acceptance window and every expiry decision guarding it derive from one rule? **Yes, and I could not reopen it at any second.**

The chain of derivation is real and single-sourced:

```
timefmt.SKEW_SECONDS            300
store.RETENTION_TOLERANCE_SECONDS   = SKEW_SECONDS            300
receipts.DENY_TOLERANCE_SECONDS     = SKEW_SECONDS            300
receipts.MAX_DENY_EXPIRY_SECONDS    = MAX_RECEIPT_TTL + SKEW  86 700
receipts.DENY_HORIZON_SECONDS       = MAX_DENY_EXPIRY + DENY_TOLERANCE  87 000
```

and `login.verify_receipt` asks `receipts.past_acceptance` rather than subtracting for itself,
with `require_acceptance_tolerance` refusing a `skew_seconds` above what the store keeps
(`skew_seconds=3600` → `PolicyError: … a verifier MUST NOT hold a window open for longer than
the record that guards it is retained`). The deny-list surface no longer exposes a tolerance
knob at all: `deny`, `claim_once`, `is_denied` and `purge` take `now` and nothing else.

I tested it three ways rather than reading it.

* **A max-TTL receipt (86 400 s), spent once, then presented every 60 s for 87 300 s with
  `sweep_expiring_buckets` and `purge` run before each presentation** — 1 456 presentations,
  `FileDenyList` and `MemoryDenyList` each: **0 replays accepted**.
* **An explicit `deny`, swept the same way** — **0** admitted, over the whole lifetime.
* **The boundary itself, second by second.** Spent at `t`, expiring at `t+300`: presentations at
  `+299`, `+300`, `+301`, `+599` and `+600` are all `PolicyError: this receipt has already been
  presented`; at `+601` the token is `ExpiryError` on its own merits. The deny record outlives
  the acceptance window by construction and the two boundaries meet exactly.

**The nonce store inherits it and I measured that too**, because the status document claims it
does. A challenge minted with `expires_at = e`: `burn` succeeds at `e+0`, `e+100`, `e+299` and
`e+300`, and fails at `e+301` and `e+600`, with the write-path sweep and `purge` run in between
each time. That is `SKEW_SECONDS` to the second, on the store where removal is a refusal rather
than a permission — so it errs closed *and* agrees with the reader anyway, which is the right
answer to "two numbers is how the deny list got it wrong."

**Nothing else in the package retains a record whose removal grants a permission.** I checked:
`claim.ClaimStore.sweep` holds an account slot for `tolerance_seconds = SKEW_SECONDS` before
releasing it; `IssuerKey.covers` is a read-side tolerance over a static document with no
retention behind it; `PinStore`'s withdrawal register is append-only and final.

### (c) Is charter v1.6 fully implemented or honestly deferred? **Six items with a code surface, five implemented, one split and disclosed — and I found no seventh.**

I walked v1.6's amendments against the tree in the charter → code direction:

| v1.6 item | State, verified by execution |
|---|---|
| §3.1/§3.3 — eighteen tags, five domain labels | **Implemented.** 18 and 5, `.withdrawal`/`.gfpr`/`.actor` registered, both new labels `keyed=True` with their key name |
| §4.11 — keyed guardian fingerprint | **Implemented.** Re-derived independently; matches byte for byte, refuses a sub-256-bit key, refuses an X25519 input, and `require_keyed`/`require_unkeyed` keep the two constructions apart |
| §9.13 — withdrawal notice and its pin rule | **Implemented.** Four-member closed object told from a checkpoint by member set; key status and window checked; `withdrawn_at` in the future refused on every call; `PinStore.withdraw` refuses a notice it cannot attribute to `(issuer, ain)`; re-pinning a withdrawn AIN raises; a reappearing chain alarms; the login half raises when unwired |
| §9.5 — `login` MUST NOT on a publicly served chain | **Implemented.** `serving` positional and required |
| §10.4 — `method` is a controlled vocabulary | **Implemented.** All three writers corrected; the pin scans every `.py` in both trees |
| §8.5 — `granted_by` keyed actor tag | **Half implemented, disclosed as such** in the status table, in `ledger._actor`'s docstring and in `trust.TrustEvent.detail`, which raises a typed error naming §8.5 rather than emitting an AIN. The `actor_key` lifecycle is the deferred half and the consequence — *a trust event with a human actor has no conforming published form in this release* — is stated in terms |

The one v1.6 item I would add a row for is **"the membership object is now key material and its
delivery is normative"**: it has no code surface here (the package never constructs the membership
object; `policy_hash` and `gfpr_key` are read from `VECTORS.md` through the harness), which is the
right answer, but it is not in the "no code surface, therefore not this round" list either — that
list names §12.2, the onion prior-art correction and §0.6. That is a one-line omission in a
census, not a defect, and I record it here rather than as a finding because the tree has now been
ruled against twice for exactly this and the third instance should be a row, not a report.

**What §4.11 *does* leave open in code is F5-03 below.**

---

## 3. Findings

### F5-01 — MAJOR. §10.5.2's `effective_at = quorum_at + 259 200 s` is unchecked, and the recorded reason for not checking it is a census that is wrong by two.

**`id/aida_id/ledger.py:1049–1064` (`_check_rebind`'s docstring), `:1031` (the function), and
the three writers it names.**

`_check_rebind`'s docstring found this itself, in this round's own sweep of *"a REQUIRED member
with no reader"*, and states the case correctly:

> charter section 10.5.2 fixes `effective_at` as `quorum_at + 259200 s`, which is a relation
> between two members of *this* block and is therefore checkable with no chain state at all.
> Nothing checks it, and `quorum_at` consequently has no reader beyond its type. The published
> chain satisfies it exactly … so landing the check would reject no conforming artifact.

It then declines to land it, and the reason it gives is the whole finding:

> It is recorded and not landed because every writer in this tree (`demo.py`,
> `tests_v1/test_ledger.py`, `tests_v1/test_end_to_end.py`) writes `quorum_at == effective_at`,
> and moving three writers across two packages is a change an order should authorize rather than
> a fixer should smuggle into a sweep.

**Two of those three writers already conform, and I measured both.**

* `aida_id/demo.py:584–585, 622` — `quorum_at = clock.advance(600)`, then
  `executed_at = clock.advance(RECOVERY_DELAY_SECONDS)` where `RECOVERY_DELAY_SECONDS = 72*3600`
  (`demo.py:49`), and `"effective_at": executed_at`. So `effective_at − quorum_at = 259 200`
  exactly.
* `tests_v1/test_end_to_end.py:513–514, 544` — character for character the same construction, and
  the same 259 200.
* Only `tests_v1/test_ledger.py:1981` (`Built.rebind`) writes `quorum_at`, `effective_at` and
  `executed_at` all equal to the block's `ts`.

So the change is **one helper in one test file**, not three writers across two packages. The
`VECTORS.md` V15 rebind already carries the correct 259 200-second difference. Landing the check
would reject exactly one artifact in the tree, and that artifact is a fixture that has been
publishing a non-conforming rebind while the suite has been green at 947, 1062 and 1105.

Measured, with everything else on the chain conforming and the quorum bound to a real published
policy:

```
rebind: quorum_at 2026-03-01T09:04:00Z  effective_at 2026-03-01T09:04:00Z  delta 0.0 s
verify_chain -> generation 2, ACCEPTED
```

**Why it matters beyond tidiness.** Gap-list item 1 says *"nothing enforces the delay"*, and that
is true of the delay as a whole — the timer is issuer-side and has no state machine. But
`effective_at = quorum_at + 259 200` is the **one piece of the delay that is checkable from the
block alone, by a third party, with no chain state**, and it is the piece that makes `quorum_at`
mean anything at all. Charter §10.5.3's device-veto window is measured in that delay, and §10.7's
detection story reads these members as the record of when quorum was reached. A `rebind` that
declares quorum and execution at the same instant is a chain recording a procedure it did not
follow — which is the exact class this verifier rejects for `device_added`, `device_revoked`,
`rebind_cancelled`, `login`, `method` and `policy_hash`.

**Why the sweep reached the right conclusion and then reversed it.** *"A note in the module is a
control; a note in a report is a note"* is the correct principle and the note is genuinely in the
module. But the sentence that carries it is a **cost estimate**, and the estimate was not
executed. `FIX-ORDERS-3.md`'s own B-7 records the identical failure at the identical scale — *"the
finding said the demo writes one value and the tests another … there are three writers, not
two"* — and F-06's ruling is *a census that is wrong by one is worse than none, because the next
round reads it and does not look*. This census is wrong by two, in the opposite direction, and it
was used to decline a control rather than to schedule one.

**Fix.** In `_check_rebind`: `duration_seconds(detail["quorum_at"], detail["effective_at"]) ==
REBIND_DELAY_SECONDS`, a `ChainError` otherwise, with no skew (it is a fixed relation between two
members of one signed block, not a clock comparison). Correct `test_ledger.py:1981` to
`_shift(ts, REBIND_DELAY_SECONDS)`. Regression tests: `test_a_rebind_whose_effective_at_is_not_its_quorum_plus_the_delay_is_refused`
(watch it fail — it is accepted today) and a positive that pins V15's published pair through the
harness rather than restating it. And correct the docstring's writer census to what it is.

---

### F5-02 — MINOR. `_state_rebind_cancelled`'s docstring asserts an asymmetry the function does not have, in the paragraph the round rewrote.

**`id/aida_id/ledger.py:2631–2691` (`_state_rebind_cancelled`), `:2643`.**

```python
    Charter section 10.3.2 gives the veto to any existing guardian or unrevoked
    device, over both kinds of pending change, and section 10 makes the
    asymmetry between the two actor classes deliberate: a guardian veto
    cancels, a device veto suspends. That asymmetry is not smoothed here.
```

The asymmetry the function implements is in **authorization**: the guardian branch requires a
policy in force (F-01's repair), the device branch requires an unrevoked device with veto
standing. The asymmetry the charter is talking about is in **effect** — *"a device veto
**suspends** the rebind and forces a second, independent quorum round under a fresh `recovery_id`
rather than terminating it"*, and *"a device veto **lapses** unless that device also completes a
fresh §7 login inside the 72 h window."* Neither half is here. Both branches call the same
`_close_recovery` with the same `kinds`, and nothing anywhere in the package models a lapse
(`grep -rn "suspend\|lapse" aida_id/` returns the docstring itself and two unrelated hits).

Measured:

```
device veto of R1   -> open_recoveries ()   unresolved_recoveries at +1y ()
guardian veto of R1 -> open_recoveries ()   unresolved_recoveries at +1y ()
the same device vetoing two distinct recoveries R1 and R2 -> ACCEPTED
```

**Two things keep this at MINOR rather than higher, and both are worth stating so the next round
does not re-litigate them.**

1. **`unresolved_recoveries` is correct.** §9.11 / §12.3 R13 define the predicate literally — *a
   `rebind_requested` with no `rebind` and no `rebind_cancelled` bearing the same `recovery_id` at
   any later index* — and that predicate does not distinguish actor classes. A device veto is a
   `rebind_cancelled` with that `recovery_id`, so reporting the recovery as resolved is what the
   charter's own predicate says. I checked this specifically because the natural reading of §10's
   *suspends* is that a device-vetoed recovery is precisely a stalled one, and the two sentences
   pull against each other in the **charter**, not in the code.
2. **The gap list already discloses the missing half.** Item 1 names *"the second-quorum round"*
   among what has no code, alongside the timer and the policy object.

What is left is the docstring, and it is not nothing: this is the A-12(b) class — *a docstring
that asserts a property the code does not have* — which `FIX-ORDERS-3.md` ordered swept this
round, whose sweep is reported as run, and which missed the sentence in the paragraph the same
round rewrote. `FIX-ORDERS-3.md:618` gave the fixer the instruction (*"Do not smooth it"*) and the
docstring reports compliance with an instruction the code cannot carry out, because the effect the
instruction is about is not modelled at all.

**Fix.** Say what is true: the two classes differ in what authorizes them, the charter's
*suspends*/*cancels* distinction is issuer-side and is gap-list item 1, and this function closes
the `recovery_id` in both cases because §9.11's predicate does. One sentence, and the claim stops
being false.

---

### F5-03 — MINOR. `verify_chain` takes one `gfpr_key`; §4.11 makes `gfpr_key` fresh on every `policy_seq`.

**`id/aida_id/ledger.py:1997–2035` (`verify_chain`), `:1436` (`HolderKeys.gfpr_key`).**

Charter §4.11 (v1.6): *"`gfpr_key` is REQUIRED, ≥256 bits from a CSPRNG, and **fresh on every
`policy_seq`**. It MUST NOT be reused across policies."* The same module enforces that
`policy_seq` only ever advances, so a chain that has republished its guardian policy necessarily
has two `gfpr_key`s — and `verify_chain` accepts one, `HolderKeys` holds one, and the
`guardian_keys` loop learns every key under that single one.

Measured, on a chain carrying `guardian_policy(1)` + a guardian veto under policy 1's key, then
`guardian_policy(2)` + a guardian veto under policy 2's key, with both guardian public keys
supplied:

```
verify_chain(gfpr_key = policy 1's) -> unverified ('7.cancel_sig',)
verify_chain(gfpr_key = policy 2's) -> unverified ('4.cancel_sig',)
verify_chain(gfpr_key = None)       -> unverified ('4.cancel_sig', '7.cancel_sig')
```

A holder or an executing issuer — the parties §4.11 names as *able* to resolve the roster — holds
both membership objects and still cannot verify this chain whole in one call. It **fails closed**:
the unresolvable entries land in `ChainVerdict.unverified`, which is the answer a third party has
always had, and no signature is accepted that should not be. So nothing is forged and this is a
capability gap, not a hole.

The docstring is where it shows: *"`gfpr_key` is the `gfpr_key` of the guardian policy in force on
this chain"* — singular, and quietly assuming one policy per chain, which the neighbouring
`policy_seq` machinery exists to allow otherwise. Nothing in `PENDING-FIXES.md`, the gap list or
the v1.6 census records it.

**Fix.** Either take `gfpr_keys: Mapping[int, bytes]` keyed by `policy_seq` and select per block
through `policy_in_force` (the state that answers this is already tracked), or state in the
docstring and in the gap list that a caller holding several policies' objects verifies the chain
once per policy and unions the results. Regression test: the two-policy chain above, with both
keys supplied, resolving both.

---

## 4. The tests

**Does any test assert behaviour the charter forbids?** One does, and it is F5-01's:
`tests_v1/test_ledger.py:1981` builds every `rebind` in the ledger suite with
`quorum_at == effective_at == executed_at`, which charter §10.5.2 forbids. It is not an assertion
*about* the rule — it is a fixture that has silently made the rule untestable, and it is the sole
reason given for not landing the rule.

**Does any test pass for the wrong reason?** No skip fired (1105 passed, 0 skipped, 0 xfailed),
and the vector harness reports V0–V27 with 1 692 rows and 0 not-PASS against the published file,
so no vector-guarded `pytest.skip` masked anything on this run. Two things this round did that are
worth naming as method rather than as result:

* **The suite was made arbitrarily slow rather than just re-run.** A plugin sleeping 330 s
  between collection and execution — past `SKEW_SECONDS` — was run against the whole suite and it
  stayed green. A test whose correctness depends on elapsed runtime cannot be found by running the
  suite, only by running it slowly, and nothing in a green report distinguishes the two. That is
  the right instrument for the class and it found a real undeclared 100-second deadline in
  `test_login.py`.
* **A skip that fired for the wrong reason was found and reported rather than smoothed.**
  `test_trust.py`'s dead-holder test had been taking its `pytest.skip` branch on every platform
  because a round-four repair changed the record shape — a repair silently disabling the test that
  asserts the property the repair exists to deliver. The status document names it and the count
  moved skipped → passed. This is exactly the failure mode the CI gate on `published.path` was
  recommended for in rounds one through four, and it is still worth taking.

**Coverage gaps matching this round's findings** — each reachable, schema-valid and untested:

1. Any `rebind` whose `effective_at` is not `quorum_at + 259 200 s` (F5-01). Nothing asserts the
   relation in either direction, and the fixture that would have to change writes the violating
   value.
2. Any assertion that a device veto differs in *effect* from a guardian veto (F5-02) — there is
   nothing to assert today, which is the finding.
3. A chain spanning two `guardian_policy` publications with two `gfpr_key`s (F5-03).

---

## 5. Summary

This is the first round whose blocking finding stayed closed under an exhaustive attack rather
than a spot check. F4-01 was the whole of round four's verdict, and the repair did not patch five
call sites: it moved the number to one place, derived four constants from it, widened the bucket
window at both ends, and then **refused a caller-supplied `skew_seconds` wider than the store
keeps**, so the gap cannot be reopened by configuration. I presented a spent max-TTL receipt 1 456
times across its whole lifetime with a sweep and a purge before each one, in both store
implementations, and stepped the boundary second by second; there is no second at which it is
admitted. The nonce store was given the same number and matches it to the second. That is a class
closed at the layer it belongs to.

The disappearing-check class is swept by a program rather than by reading, and my independent
sweep found nothing theirs did not — including two defects that had been in modules four reviews
had read since the day they were written. Charter v1.6 is implemented for five of its six items
with a code surface and honestly split on the sixth, with the consequence of the deferral stated
in terms rather than implied.

What is left is smaller than any prior round and it is all in one place. **F5-01 is the one I
would insist on**, not because a rebind that lies about its quorum instant is a takeover — it is
not — but because of *how* it is open. The sweep found it. The docstring states it correctly. The
check is free, needs no chain state, and would reject nothing the paper publishes. It was declined
on a cost estimate that says *three writers across two packages* where the truth is *one helper in
one test file* — and the same file carries, forty lines earlier, this project's own ruling that a
census wrong by one is worse than none. The lesson of five rounds is that this project's defects
now live in the sentences that decide what not to do, and this is one of them.

**Would I put this behind a real identity system?** **Not as it stands — but the gap is now one
feature wide, not one system wide.** Unconditionally: no. Conditionally, and the condition is
small and nameable: **yes, with guardian recovery switched off and F5-01 landed.** The card, the
login, the receipt, the door, the chain verifier and
the withdrawal mechanism are in good shape: I attacked all twenty-six prior findings and every
one held, and nothing I found this round is a forgery, a replay, a lockout or an unauthorized
state change. §10 is a different answer, and the tree says so itself before I do: gap-list item 1
records that the recovery state machine does not exist, item 2 records that a guardian quorum is
counted and never verified, and `PENDING-FIXES.md` P6d carries the part that cannot be closed in
code. All three of my findings are on that path. A deployment that enables guardian recovery today
is enabling a feature whose issuer-side half is absent by the implementation's own account; one
that does not is running the strictest and most heavily attacked part of this tree.
