# AIDA-ID v1 reference implementation — spec-conformance re-review (round 3)

**Scope.** `id/aida_id/*.py` (22 modules) and `id/tests_v1/*.py` (19 files), read against
`C:/Users/pirat/Desktop/paper/DECISIONS.md` — which is now **charter v1.6**, amended
2026-08-06 after the legal and prior-art research pass — and against
`id/aida_id/FIX-ORDERS-2.md` (Part I, Rulings 3–4, Clusters A–D; Part II, Rulings 5–6),
`review-v1-conformance.md` (F1–F9) and `review-v1-conformance-2.md` (N1–N5).

**Method.** Every claim below was produced by running the code. The fourteen prior findings
were each re-attacked with the exact chain, card or call that produced the original
observation — not read off a diff. Where a repair claims to close a hole, the check was
disabled at runtime to confirm the hole reopens (§2, `signers`).

**Suites.**
`py -m pytest id/tests_v1 -q` → **947 passed, 0 failed, 0 skipped, 0 xfailed** in 92.3 s
(round-two baseline 847; Part II baseline 930). Vector harness: **1569 rows, 0 not-PASS,
0 parse warnings**, V0–V26 against `C:/Users/pirat/Desktop/paper/VECTORS.md`.

**Verdict: blocking issues.** All fourteen prior findings are closed, and closed for the
right reasons. What blocks is the round's own lesson landing one level down again. Rule 0
says *an order names an example; you are responsible for the class* — and Ruling 6(b)
applied that discipline to the charter, naming `rebind` as the second site of a class the
charter had closed at one site. The class has **three** sites, not two: the third is
`rebind_cancelled` with `actor_class: "guardian"`, it is bound by nothing at all, and it is
recorded in no specification question. Separately, the F8 repair — *a cancel names a
recovery a `rebind_requested` opened* — was written for one of the charter's **two**
openers, and the artifact behind §10.3.2's anti-guardian-swap control is now unconstructible
in this implementation.

---

## 1. The fourteen prior findings, re-attacked

| # | Finding | Status | What the attack now returns |
|---|---|---|---|
| F1 | Issuer-authority revocation is total, not advisory | **CLOSED** | `active_devices == (device,)`, `revoked_at is None`, `advisory_revocations[id] = AdvisoryRevocation(reason='operational', index=2)`; re-attesting the same key is accepted and clears the advisory. |
| F2 | A revoked device key authorizes further revocations | **CLOSED** | `ChainError block 4: device_revoked.detail.revoke_sig names device key 0DRGR-…, revoked at index 3; a revoked device key authorizes nothing`. The `rebind_cancelled.actor_fpr` twin: `ChainError block 4: … cancel_sig names device key R0QF8-…, revoked at index 2`. |
| F3 | `TagRow.signers` is dead metadata; one row contradicts it | **CLOSED** | `.device_revoke.signers == (ROOT_KEY, DEVICE_KEY)`; `sign(TAG_DEVICE_REVOKE, …, signer=GUARDIAN_ROOT_KEY)` → `PolicyError: … its row names ['ROOT_KEY', 'DEVICE_KEY']`. 17 tags. Load-bearing everywhere — see §2. |
| F4 | `unresolved_recoveries` drops the maturity condition | **CLOSED** | `(blocks, *, now, delay_seconds=259200, tolerance_seconds=300)`. Open+immature → `()`; matured → `('R1R1R1R1R1R1R1R1',)`; omitting `now` → `TypeError`. |
| F5 | Key set with no `resolved_at` honored on a warning | **CLOSED** | `Outcome.INVALID`, step 8 `FAILED`, **0 warnings**, message names the 86400 s ceiling. `>24 h` still `INVALID`; onion issuer with `resolved_at=None` still `VALID` (the exemption), `onion_key_set` stamps `now_ts()`. |
| F6 | Per-audience issuer binding is opt-in | **CLOSED** | Argument omitted → `PolicyError: a consumer MUST bind the accepted card issuers for this audience; pass the configured sequence, or () to accept none`. |
| F7 | The door normalizes an AIN taken from inside a signed card | **CLOSED** | `door.require_canonical_ain is card.require_ain` → True; `door.normalize_ain_key is trust.require_ain` → True. A lowercase AIN → `EncodingError: … MUST NOT be normalized into validity inside a signed object`. |
| F8 | Two chain-level recovery invariants unenforced | **CLOSED** (and see F-02 below) | `policy_seq` 5→2 → `ChainError: policy_seq 2 does not advance the current 5`. Cancel with no opener → `ChainError: recovery 'never-opened' was never opened by a rebind_requested block`. |
| F9 | `verify_card(trust_store=None)` returns `VALID` | **CLOSED** | `Outcome.UNEVALUATED`, `ok` False, `bool()` False. `trust_store={}` → `UNHONORED`; honored → `VALID`. The three stay distinguishable. |
| N1 | `authority: "guardians"` retires on unverified sigs | **CLOSED, by deletion** | Writer and verifier both: `ChainError block 2: device_revoked.detail.authority is 'guardians', not one of ['issuer', 'root']`. A block forged past `make_block` is refused identically. `authority: "root"` + a well-formed `guardian_sigs` → `ChainError: … detail is not its row (missing: none; unregistered: ['guardian_sigs'])`. An invented `authority: "holder"` → refused by the same enum. |
| N2 | `rebind` proves its quorum against its own number | **CLOSED** | Foreign `policy_hash` → `ChainError: policy_hash bbbb… is not the commitment 9c9294… published at index 1`. Declared `threshold: 1` against a published 3 → `threshold 1 is not the published 3 of policy_seq 1`. Two approvals against 3 → `2 guardian approvals for a threshold of 3`. No policy on the chain → `a rebind on a chain that has published no guardian policy in force at …`. Policy not yet effective → the same refusal. Superseded policy named while a higher `policy_seq` is in force → refused. |
| N3 | Door's deny list built with `getattr` | **CLOSED** | `door._NOT_A_VERDICT == (INVALID, UNSUPPORTED_VERSION, UNEVALUATED)`, every member named directly; the only surviving `getattr` in the package is `store.py:314`'s `O_BINARY` platform probe. `login._UNEVALUATED` is gone; `login.py` names `Outcome.UNEVALUATED` twice, directly. |
| N4 | A `login` block may name a revoked device | **CLOSED** | `ChainError block 3: N48YH-… logged in after it was revoked [rule: a revoked device key authorizes nothing]`. A never-introduced device gives the distinct message `… logged in without an attestation on this chain`. A device carrying only an *advisory* still logs in, which is Ruling 1 holding. |
| N5 | `signers` load-bearing on the ledger path only | **CLOSED** | `check_signer` now sits inside `keys.verify` and `SigningKey.sign`, with `signer` **keyword-only and required** on both — so it governs every signature the package makes or checks, not nine of twenty. Proved by disabling it: see §2. |

Nothing in the round-one "what holds" list regressed. Spot-re-checked by execution: the
onion exemption at step 8, `UNEVALUATED`/`UNHONORED`/`VALID` kept apart, `device_added`
still refused on a root-retired identifier, the advisory/holder revocation pair still
distinguished.

---

## 2. The three things the brief asked to be verified specifically

### (a) The deleted guardian authority — refused everywhere it could appear? **Almost.**

Every reachable entry point that reads a `device_revoked` block refuses `authority:
"guardians"`, and refuses it at the *row*, before any handler runs:

| Entry point | Result |
|---|---|
| `make_block` (the writer) | `ChainError: … authority is 'guardians', not one of ['issuer','root']` |
| `verify_chain` | same, at block 2, on a block forged past the writer |
| `detail_conforms` | same |
| `LedgerStore.append` | routes through `make_block` |
| `.device_revoke` registry row | `signers == (ROOT_KEY, DEVICE_KEY)`; a guardian-role signature is a `PolicyError` before a block exists |
| `_device_revoked_preimages` | no guardian fan-out; returns the single `revoke_sig` or `()` |
| `_check_device_revoked` | no `guardian_sigs` branch survives |
| `demo.py` | builds no guardians revocation |

One exception, reported as F-05 below: `reconstruct_preimages` — a *public export* — returns
`()` for that block rather than refusing.

`Signer.GUARDIAN_ROOT_KEY` correctly survives on `.rebind` and `.cancel` only, and
`GuardianPolicy` / `policy_in_force` correctly survive as Ruling 4's machinery. The registry
still reports 17 tags and 3 domain labels, and no published count moved.

### (b) Does the registry's signer column govern beyond the one function that reads it? **Yes.**

Round two's N5 was that `ledger._check_signer_roles` was the only reader. It no longer is.
`tags.check_signer` is now called from `keys.verify` and `SigningKey.sign`, and `signer` is
required and keyword-only on both — so omission is a `TypeError`, not a silent skip.

Proved by disabling the check rather than by reading it. Emptying a row's `signers` at
runtime and re-running:

```
baseline verify_card: Outcome.VALID
  aida-id.v1.card    signers emptied -> verify_card INVALID at step 9
  aida-id.v1.binding signers emptied -> verify_card INVALID at step 10
  aida-id.v1.device  signers emptied -> verify_card INVALID at step 11
  aida-id.v1.card    signers emptied -> mint    PolicyError: … its row names []
  aida-id.v1.binding signers emptied -> mint    PolicyError: … its row names []
  aida-id.v1.device  signers emptied -> mint    PolicyError: … its row names []
  aida-id.v1.receipt signers emptied -> verify_receipt PolicyError: … its row names []
```

Both directions bite, on both the signing and the verifying half, on paths in four modules.
Where a row names two roles (`.device_revoke`, `.cancel`, `.rebind`) the ledger additionally
pins the role *per member* through `NamedSignature.signers` + `_attributed_role`, so the
two-role rows cannot be cross-used. I walked all seventeen rows against charter §3.1's table:
the signer columns agree with the charter **as of v1.5** — see F-04 for what v1.6 does to the
table itself.

### (c) Is what cannot be closed in code recorded as a specification question? **For two of the three sites.**

The `rebind` residual is recorded properly and stated honestly in three places at once:
`PENDING-FIXES.md` P6d addendum three exists and is complete (round two recorded it as
*sent*; it has now been *received*); `_state_rebind`'s docstring says *"the approvals are
counted, not verified, and no sentence here may say otherwise"*; and `demo.py` now prints
`approvals verified: 0 of 2 — counted, not verified` to the operator. The A-6 sweep holds:
of 24 hits for `third party` / `verifiable` / `proves` across the package, none claims a
check the tree cannot perform.

The A-5 sweep also caught its own miss and said so — `reconstruct_preimages`' docstring
described the deleted §9.5 preimage exception and survived the grep because it spelled the
superseded ruling differently. That is the right correction, made for the right reason.

What is **not** recorded is the third site of the same class (F-01). P6d and its three
addenda name `device_revoked` and `rebind`. They are silent on the guardian veto, which
reaches chain state through the identical unverifiable construction and defeats the one
detection signal the charter says a third party has.

---

## 3. Findings

### F-01 — MAJOR. The unverifiable-quorum class has three sites; Ruling 6 named two.

**`id/aida_id/ledger.py` (`_state_rebind_cancelled`, `_cancel_preimages`)**

Ruling 6(b) is the best paragraph in `FIX-ORDERS-2`: *"Removing the `guardians` branch from
`device_revoked` removes **one site** of a class with **two**."* It named `rebind`, bound it
to the policy in force, and recorded the irreducible remainder. It did not ask whether the
class had a third member. It does.

`rebind_cancelled` with `actor_class: "guardian"` carries a `cancel_sig` under `.cancel`
attributed to `Signer.GUARDIAN_ROOT_KEY` and an `actor_fpr` that resolves against nothing,
because v1 publishes no guardian keys. Measured, on a chain carrying a genuine holder-signed
`guardian_policy` at `threshold: 3, n: 5` and an open recovery:

```
ONE self-minted 'guardian' veto -> ACCEPTED
   unverified: ('4.cancel_sig',)
   open_recoveries: ()
   unresolved_recoveries at +30d: ()
```

And on a chain that has published **no `guardian_policy` at all**:

```
same veto, no policy anywhere -> ACCEPTED. unverified: ('3.cancel_sig',)
```

The neighbouring branch of the same row is properly constrained — a `device`-class veto by a
key the chain never introduced is refused (`names a key … that does not resolve`), and F2's
revoked-device rule and the veto-standing rule both bite there. The `guardian` branch is
constrained by nothing: not by membership (which is the recorded residual), and **not by the
policy-in-force rule that Rulings 3 and 4 established and that is implementable here today**.
A guardians-authority block on a chain with no published guardian set asserts approval by a
set that provably does not exist — that is N1's own argument, and it is unanswered on this
branch.

Two consequences separate this from "another instance of a known residual":

1. **It suppresses the signal.** `unresolved_recoveries`' docstring says it is *"the whole of
   what a third party reading the chain can see about a stalled recovery"*. A fabricated
   guardian veto makes a stalled recovery *resolved*, so the function reports `()`. §12.3
   R13's compensating control — *"`rebind_requested` is on the public chain from request
   time, so the attempt is visible before it completes"* — survives (the cancel block is
   visible), but the machine-readable predicate the charter defines for it does not.
2. **It is a denial primitive the issuer holds unilaterally.** The issuer signs every block.
   One keypair per veto, and no guardian policy need ever exist.

**Fix (implementable today).** Apply Ruling 3's minimum binding to the third site: on the
`guardian` branch of `_state_rebind_cancelled`, require `state.policy_in_force(block["ts"])`
to be non-`None` before `_close_recovery` runs, with the same `ChainError` shape and the same
message family as `_state_rebind`'s. That is the checkable half and it is the same three
lines.

**Fix (charter).** The membership half is the recorded residual and belongs beside it. P6d
addendum three should name `rebind_cancelled` with `actor_class: "guardian"` explicitly, and
§10.5.3's *"so the veto is third-party verifiable"* — which charter v1.5 already flags as
*"true for a device veto … false for a guardian veto"* — should be read together with the
consequence for `unresolved_recoveries`, which nothing states today.

---

### F-02 — MAJOR. `guardian_policy.recovery_id` governs nothing, and the F8 repair makes the charter's anti-guardian-swap veto unconstructible.

**`id/aida_id/ledger.py` (`_state_guardian_policy`, `_state_rebind_cancelled`)**

Charter (DECISIONS, *"A pending guardian-policy publication is cancellable, and needs an
identifier to be cancellable with"* (v1.2)): §10.3.2 lets any existing guardian or unrevoked
device cancel a pending policy change by §10.5.3's mechanism; *"that mechanism is a `.cancel`
statement scoped to a `recovery_id`, and a pending policy had none — so **the one bullet that
stops 'steal the phrase, quietly swap in your own guardians' had no conforming artifact
behind it.** The issuer therefore mints a `recovery_id` for a pending policy publication as
it does for a pending rebind, and records it in the `guardian_policy` block."*

The member is REQUIRED on the row and is stored on `GuardianPolicy`. It is read by nothing.
`state.open_recoveries` is populated by `_state_rebind_requested` alone, and
`_state_rebind_cancelled` pops from it alone. Measured, on `binding, device_added,
guardian_policy(recovery_id='policy-1', effective_at three days out)`:

```
device veto of the PENDING POLICY   -> ChainError block 3: recovery 'policy-1' was never
                                       opened by a rebind_requested block
guardian veto of the same           -> identical refusal
```

Both the device and the guardian form are refused, so the control has no conforming artifact
in this implementation — which is the exact condition charter v1.2 amended the schema to
remove. A vetoed policy also still comes into force, because `state.policies` is append-only
and nothing can reference it.

This is F8's repair applied to one of the charter's **two** openers of a `recovery_id`. The
finding, the order and the regression test all said *"a `rebind_cancelled` naming a
`recovery_id` that no `rebind_requested` ever opened"*, and the code implemented that
sentence literally. The other opener is in the charter, one member away, on a row this same
round extended.

**Fix.** `_state_guardian_policy` registers its `recovery_id` in `state.open_recoveries`
(with the policy's index and `effective_at` in place of `requested_at`), and
`_state_rebind_cancelled` closes it. A cancelled pending policy MUST NOT then enter
`state.policies` — or, if the charter means the veto only to stop a *pending* one, it must
not enter once its `effective_at` arrives. Regression tests: a device veto of a pending
policy verifies and the policy never comes into force; a veto of an already-effective policy
is refused; the two `recovery_id` namespaces cannot collide.

---

### F-03 — MAJOR. `rebind.detail.method` is a controlled vocabulary the code does not control, and this package's own demo writes a value the specification says does not exist.

**`id/aida_id/ledger.py` (the `rebind` `EventRow`, `enums={}`), `id/aida_id/demo.py:596`**

§10.4: *"`method` is a controlled vocabulary. v1 defines exactly one value,
`guardian_recovery`. No other value exists, and in particular no enrollment or channel value
is definable."* §10.6's disjoint-evidence argument leans on it in terms: *"`method` has no
value a channel could ever write."*

`EVENTS["rebind"].enums` is `{}`. Measured, everything else on the chain conforming:

```
method='guardian_recovery'  -> ACCEPTED, generation 2
method='guardians'          -> ACCEPTED, generation 2
method='channel_recovery'   -> ACCEPTED, generation 2
method='claim_code'         -> ACCEPTED, generation 2
method='enrollment'         -> ACCEPTED, generation 2
method='ANYTHING AT ALL'    -> ACCEPTED, generation 2
method=''                   -> REFUSED  (non-empty string, which is all that is checked)
```

The proof that this bites is inside the package: `demo.py` writes `"method": "guardians"`
into the rebind block of the worked example, while `tests_v1/test_ledger.py` writes
`"guardian_recovery"`, and both verify. One of them is non-conforming and nothing tells
anybody which.

Nothing is forged — `pop_sig`, `binding_sig`, the quorum count and the policy binding are all
still checked — so the severity is auditability, not takeover. But §10.6's *"a channel
possesses no key whose signatures carry the `.rebind` tag"* is a claim about domain
separation at the signature layer, and §10.7's detection story reads `method` as the record
of *which* recovery path executed. A chain that records `method: "channel_recovery"` on a
guardian recovery is a record the chain contradicts, which is the class `verify_chain` rejects
for `device_added`, `device_revoked`, `rebind_cancelled` and (since N4) `login`.

**Why the sweep missed it.** A-4's closed-set sweep table is a table of *the enums the code
already has*: `device_revoked.authority`, `rebind_cancelled.actor_class`, `_REVOKE_REASONS`,
`KEY_STATUSES`, `card.STAGES`, `card.HONORS`, `card.ALGORITHMS`. A closed set the charter
declares and the code never made an enum is invisible to a sweep run in that direction. The
sweep must run from the charter's registries to the code, not from the code's `frozenset`s
to the charter.

**Fix.** `enums={"method": frozenset({"guardian_recovery"})}` on the `rebind` row; correct
`demo.py`. Then re-run the sweep in the charter→code direction and report what it finds.

---

### F-04 — MAJOR. The tree is conformant to charter **v1.5**; `DECISIONS.md` is **v1.6**.

**`id/aida_id/tags.py`, `ledger.py`, `issuers.py`, `tests_v1/test_tags.py:50`**

`DECISIONS.md` declares **Version 1.6**, amended 2026-08-06, and `docs/pim/v1-implementation-status.md`
declares the tree *"against charter v1.5"*. The tree is honest about which charter it
implements; a conformance review still has to read it against the charter that exists. The
delta is enumerable and three of the four items are checkable in code:

1. **The registry is closed at the wrong number.** §3.3 (v1.6): *"complete for v1 as of
   charter v1.6 — **eighteen** signature tags and **five** domain labels."*
   `len(SIGNATURE_TAGS) == 17`, `len(DOMAIN_LABELS) == 3`, and
   `test_registry_is_seventeen_tags_and_three_labels` asserts the superseded counts. Missing:
   `aida-id.v1.withdrawal` (§9.13), `aida-id.v1.gfpr` (§4.11), `aida-id.v1.actor` (§8.5).
   The registry closure count is quoted in `README.md` and `v1-implementation-status.md` too.
2. **§9.13's withdrawal notice does not exist** — no tag, no four-member signed object, no
   parser, and above all none of its pin rule: *"On retrieving a valid withdrawal notice for
   `(issuer, ain)` a verifier **MUST** discard its pinned checkpoint … **MUST NOT** treat the
   subsequent absence … as a fork."* `grep -rn "withdraw" aida_id/` returns one unrelated
   test fetcher. A verifier built on this library therefore reads a lawful erasure as issuer
   misbehaviour and fires a fork alarm — which is precisely the defect §9.13 was added to fix.
   This is a normative MUST with no code behind it, which is the one category the charter's
   own §0.5 exists to catch.
3. **§4.11's keyed guardian fingerprint (GFPR)** and **§8.5's keyed `granted_by` actor tag**
   are unimplemented. Both are format-transparent to a verifier (25 Crockford characters
   either way), so nothing rejects today — but `guardian_policy`'s withheld membership object
   gains a REQUIRED `gfpr_key`, and the charter states plainly that **`policy_hash` moves**
   and with it every chain block from index 2. A tree that mints `guardian_policy` blocks
   under the old construction mints non-conforming ones.
4. Paper-side items (§12.2's observer adversary, the onion prior-art correction, §0.6) have
   no code surface.

**Stated fairly:** `VECTORS.md` has not been regenerated at v1.6 either — the charter names
`V27` as new in this revision and the harness reports V0–V26 — so **no published vector is
violated**. The divergence is against the charter text alone, and it landed hours after the
Part II orders were written. That is not an excuse: §0.5 (v1.4) is *a ruling is not applied
until the text it names has changed and a program says so*, and the mirror image is what is
true here — the text has changed and no program says so. The correct response is a Part III
triage, not a silent one-version lag with a passing suite asserting the old count.

---

### F-05 — MINOR. `reconstruct_preimages` returns `()` for a block the row forbids.

**`id/aida_id/ledger.py:945`**

It is a public export and it is documented as the primitive by which *"a third party holding
only the block can perform the check."* Handed a `device_revoked` block carrying `authority:
"guardians"` and a `guardian_sigs` array — the exact block N1 attacked and Ruling 5 deleted —
it returns `()`: *nothing to verify*, not *this is not a block*. Every other entry point in
the tree refuses it.

```
verify_chain           : REFUSED (authority is 'guardians', not one of ['issuer','root'])
detail_conforms        : REFUSED (same)
reconstruct_preimages  : ACCEPTED -> ()
```

It is masked in-tree because `detail_conforms` calls `check_detail_members` first, so the one
caller inside `verify_chain` never reaches it with a bad row. The hazard is the same shape as
F9's: an omitted validation step silently turning "refused" into "nothing to check", for an
auditor or mirror that uses the exported function on its own. Either call `event_row`'s
enum/member check before building, or say in the docstring that this function assumes a block
that already conformed — and name the function that establishes it.

---

### F-06 — MINOR. A sweep record that undercounts is a sweep that did not happen.

**`id/aida_id/FIX-ORDERS-2.md` Part II, Cluster B**

Part II reports: *"every automatic directory sweep in the package … Both stores satisfy all
three today. **No third sweep exists**."* There is a third: `claim.ClaimStore._sweepable_accounts`
/ `sweep` (`claim.py:1190`, `:1241`), which runs inside `_refuse_if_slot_taken` inside
`mint_code` — an entry point B-2 itself names.

The finding is documentation only, because the third sweep is **correct**: it carries the
budget and the resume cursor, it skips rather than deletes what it cannot read, and `sweep`
catches `AidaIdError` around `duration_seconds` — all three of the properties Part II
enumerates, arrived at by its own author's sweep of R-03's class rather than by an order. But
Rule 0's closing line is *"a sweep with no reported result did not happen"*, and a sweep whose
reported result is a census that is wrong by one is worse than none: the next round will read
"no third sweep exists" and not look.

---

## 4. The tests

**Does any test assert behaviour the charter forbids?** One does, and it is F-04's:
`test_registry_is_seventeen_tags_and_three_labels` (`test_tags.py:50`) asserts a closure
count charter v1.6 §3.3 has superseded. It is a correct test of a superseded charter, which
is exactly the failure mode a version lag produces and the reason the lag is a finding rather
than a note.

**Does any test pass for the wrong reason?** No skips fired (947 passed, 0 skipped), so no
vector-guarded `pytest.skip` masked anything on this run; the CI gate asserting
`published.path is not None` recommended in rounds one and two is still worth taking.
The Ruling-5 conversions are the right shape: `device_revoked_by_guardians` was **kept** as a
must-reject fixture with a `forged=True` path that bypasses the writer so the *verifier* is
what is under test — which is the difference between proving the writer is careful and proving
the chain is safe, and this suite gets it right. `test_a_holder_authority_revocation_still_retires_the_identifier`
and `test_an_issuer_authority_revocation_leaves_the_device_active` both still pass, so Ruling
5 did not over-correct.

**Coverage gaps matching the findings** — each reachable, schema-valid, and untested:

1. `rebind_cancelled` with `actor_class: "guardian"` on a chain with no `guardian_policy` (F-01).
2. Any assertion that a guardian veto is bound to a policy in force (F-01).
3. Any assertion connecting a fabricated veto to `unresolved_recoveries` returning `()` (F-01).
4. A `.cancel` naming a `guardian_policy.recovery_id` (F-02) — the charter's own control has
   no test because it has no implementation.
5. `rebind.detail.method` with any value other than `guardian_recovery` (F-03).
6. `reconstruct_preimages` against a row-invalid block (F-05).

---

## 5. Summary

Fourteen findings closed in two rounds, and closed properly: the tag chokepoint now carries
the signer role as a required argument so the registry column governs everywhere rather than
on nine paths; the guardian authority is gone from `device_revoked` at the row rather than
demoted at the handler; the recovery invariants live in one `_ChainState`; the residual that
cannot be closed is stated in the docstring, in the demo's output, and in `PENDING-FIXES.md`,
in the same words each time. The canonicalization, the closed member sets, the two ordered
procedures and the preimage reconstruction remain conformant and in places stricter than the
charter — and where the tree is deliberately *less* strict than an order (`rebind.effective_at`),
it says so, gives the vector that proves the order wrong, and pins it with a test.

What blocks is the same shape, one level further down each round. Round two found Ruling 1
applied to the branch the probe landed on. Round three's Rule 0 was written to stop that, and
Ruling 6(b) applied it to the charter itself — correctly, and to a class it counted at two.
The class has three sites, and the third one is the one nobody has probed: a guardian veto
costs one keypair, needs no policy to exist, closes a recovery permanently, and erases the
only chain-visible evidence that a recovery was stalled. Beside it, F8's opener rule was
written for the one opener the finding named, and the artifact the charter added a member to
`guardian_policy` to make constructible cannot be constructed.

And the charter moved. v1.6 registers an eighteenth tag, two keyed domain labels and a
withdrawal mechanism with a MUST that this library gives a verifier no way to honour. The
tree says "v1.5" honestly and its suite asserts v1.5's counts — which means the next reader of
`test_registry_is_seventeen_tags_and_three_labels` learns a closure that is no longer true.
A ruling is not applied until the text it names has changed and a program says so; the text
has changed, and no program says so yet.

**Would I put this behind a real identity system?** Not yet — and specifically not the
recovery path. Everything on the card, login, receipt and door paths is in good shape. §10 is
where the three open findings live, it is where the acknowledged unclosable residual lives,
and it is the path that rotates a root key and retires every device with it.
