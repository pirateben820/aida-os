# AIDA-ID v1 reference implementation — spec-conformance re-review (round 2)

**Scope.** `id/aida_id/*.py` (22 modules) and `id/tests_v1/*.py` (19 files), read against
`C:/Users/pirat/Desktop/paper/DECISIONS.md` — now **charter v1.4**, which carries P6a and P6b
into §1, §3.1 and §9 — and against `id/aida_id/FIX-ORDERS.md` (Rulings 1 and 2, clusters A–E).

**Method.** Every claim below was produced by running the code, not by reading it. The nine
findings of `review-v1-conformance.md` were each re-attacked with the exact chain, card or call
that produced the original observation; where a repair claims to close a hole, the check itself
was disabled to confirm the hole reopens (see §3, `signers`).

**Suites.**
`py -m pytest id/tests_v1 -q` → **847 passed, 0 failed, 0 skipped, 0 xfailed** in 36.9 s
(baseline before repair: 734 passed, 15 xfailed). Every `xfail(strict=True)` marker in
`test_security_findings.py` is gone; `grep -rn xfail tests_v1/` finds only the module docstring.
`py -m pytest id/tests -q` → **56 passed** — the v0 suite is untouched, and
`git status --porcelain id/identity` is empty.

**Verdict: blocking issues.** All nine round-one findings are closed, and both rulings are
correctly implemented on the branches they name. Two new findings block, and they share one
cause: **the repair fixed the `authority: "issuer"` branch of `device_revoked` and left the
`authority: "guardians"` branch — which reaches the identical outcome — unconstrained.** A
malicious issuer still has the conforming total-lockout primitive charter §9 exists to forbid;
it now costs it one self-generated keypair instead of nothing. The neighbouring recovery path
has the same shape: `rebind` checks its quorum against a threshold the block itself declares
and never against the `guardian_policy` the chain published.

---

## 1. The nine round-one findings, re-attacked

| # | Finding | Status | What the attack now returns |
|---|---|---|---|
| F1 | Issuer-authority revocation is total, not advisory | **CLOSED** | `active: True`, `revoked_at: None`, `advisory_revocations[id] = AdvisoryRevocation(..., reason='operational', index=2)`; the holder's re-attestation of the same key is accepted and clears the advisory. The guard case (`authority: "root"`) still retires: re-add raises `ChainError`. |
| F2 | A revoked device key authorizes further revocations | **CLOSED** | `ChainError block 4: device_revoked.detail.revoke_sig names device key …, revoked at index 3; a revoked device key authorizes nothing`. The `rebind_cancelled.actor_fpr` twin is closed too: `ChainError block 5: … a revoked device key authorizes nothing`. |
| F3 | `TagRow.signers` is dead metadata; one row contradicts it | **CLOSED** | Ruling 2A applied: `TAG_DEVICE_REVOKE.signers == (ROOT_KEY, DEVICE_KEY, GUARDIAN_ROOT_KEY)`, registry still **17** tags + 3 domain labels. Ruling 2C applied and *load-bearing*: an empty `signers` and an out-of-row role both raise; narrowing the registry row back to `(ROOT_KEY, DEVICE_KEY)` at runtime makes the guardian chain fail with `claims ['GUARDIAN_ROOT_KEY'], which aida-id.v1.device_revoke's registry row does not list`. |
| F4 | `unresolved_recoveries` drops the maturity condition | **CLOSED** | Signature is now `(blocks, *, now, delay_seconds=259200, tolerance_seconds=300)`. Open+immature → `()`; matured → the id; omitting `now` → `TypeError`; a `rebind_requested` with no `expires_at` → `ChainError`, not a default. |
| F5 | Key set with no `resolved_at` honored on a warning | **CLOSED** | `Outcome.INVALID`, step 8 `FAILED`, **0 warnings**. `onion_key_set` stamps `now_ts()`, so the onion exemption is belt-and-braces. |
| F6 | Per-audience issuer binding is opt-in | **CLOSED** | `verify_receipt(...)` with the argument omitted raises `PolicyError: a consumer MUST bind the accepted card issuers for this audience`. `()` stays legal and distinguishable. |
| F7 | The door normalizes an AIN taken from inside a signed card | **CLOSED** | `door.require_canonical_ain is card.require_ain` and `door.normalize_ain_key is trust.require_ain`. A hand-built `CardVerification` carrying a lowercase AIN is refused: `EncodingError: … MUST NOT be normalized into validity`. |
| F8 | Two chain-level recovery invariants unenforced | **CLOSED** | `policy_seq` 5→2 → `ChainError: policy_seq 2 does not advance the current 5`. `rebind_cancelled` with no opening request → `ChainError: recovery … was never opened`. Bonuses: first `policy_seq` must be ≥ 1; veto standing is enforced (`… was attested at …, after the recovery was requested …, and MUST NOT veto it`); `policy_seq` and `open_recoveries` reach `ChainVerdict`. |
| F9 | `verify_card(trust_store=None)` returns `VALID` | **CLOSED** | `Outcome.UNEVALUATED`, `ok` False, `bool()` False, step 13 `FAILED`. `trust_store={}` stays `UNHONORED` — the two remain distinguishable, which was the point. |

Nothing in the repair regressed the round-one "what holds" list. Re-checked by execution:
the 90-day card ceiling (91 days refused), trust/rank never carried in a card at any nesting
depth (`x-meta.a.RANK` refused, `x-meta.b` passes through), `mint` extension collisions
(`payload_extensions={"root_key": …}` and `extensions={"issuer": …}` both `PolicyError`,
`x-experiment` still survives into the signature), the door's proof requirement
(`Admission.DENIED`, *"a card is public and proves nothing on its own"*), receipt audience
binding at the door (wrong audience → `INVALID`; a door with no `audience` given a receipt →
`PolicyError`), and the per-issuer trust floor (a laxer `min_trust` now raises, a stricter one
applies).

---

## 2. Findings

### N1 — MAJOR. `authority: "guardians"` is the total-lockout primitive Ruling 1 removed, one enum value over.

**`id/aida_id/ledger.py:1762–1811` (`_state_device_revoked`), `:712–742` (`_check_device_revoked`), `:601–620` (`_check_guardian_sigs`)**

Ruling 1 was implemented exactly as ordered on the branch it names. The branch beside it reaches
the identical outcome and is constrained by nothing that a third party — or the issuer itself —
cannot supply.

`_check_guardian_sigs` requires only that `guardian_sigs` is a non-empty array of well-formed,
distinct `{fpr, sig}` pairs. `detail_conforms` then hands each one to `HolderKeys.resolve`,
which cannot resolve a guardian key (v1 publishes only the salted `policy_hash`), so with
`require_guardian_keys=False` — the default, and the only setting any in-tree caller uses —
**every** guardian signature lands in `ChainVerdict.unverified` and the block proceeds.
`_state_device_revoked` then takes the `_HOLDER_AUTHORITIES` path: `revoked_at` is set, the
device drops out of `active_devices`, the identifier enters `retired_device_ids`, and
`holder.retire` bars the key from signing anything ever again.

Measured, on a chain with **no `guardian_policy` block anywhere** and **one** signature by a
keypair generated inside the probe:

```
H1  ONE self-minted guardian sig, no guardian_policy anywhere ->
      active: False | unverified: ('2.guardian_sigs[0]',)
H1b holder re-attests the same key: REFUSED ->
      block 3: AXKP5-… was revoked and MUST NOT be re-added
```

And with a `guardian_policy` on the chain declaring `threshold: 3, n: 5`:

```
H2  1-of-3-threshold guardians revoke ACCEPTED -> active: False | policy_seq: 1
```

The issuer signs every block on the chain, so the whole construction is within the issuer's
unilateral reach. Because the device identifier *is* the §4.11 fingerprint of its own signing
key (charter §1, v1.1), retirement is permanent and universal — the state change v1.4 says
"no third party may make". This is precisely what §9 names: *"Otherwise a malicious issuer has
a conforming total-lockout primitive."* Ruling 1 closed the door the charter pointed at and
left the one next to it open.

**Where the responsibility splits.** §9.5 as published says *"When `guardians`, the guardian
signatures MUST be present in `detail` and verifiers MUST honour it"*, so the implementation is
not disobeying a written rule — it is obeying one that assumes a check the specification never
defines. But two constraints **are** written, **are** checkable from the chain alone, and are
not implemented:

* Charter §10: guardians are *"signature-based k-of-n … default 2-of-3 minimum"*, and the
  chain carries `threshold` and `n` on every `guardian_policy` block. `_check_rebind` already
  performs exactly this comparison for the recovery path (`ledger.py:804`). The
  `device_revoked` guardians path performs none: a quorum of one satisfies a published
  threshold of three.
* A guardians-authority revocation on a chain that has never published a `guardian_policy`
  block asserts approval by a guardian set that provably does not exist. Nothing checks it.

**Fix (implementable today).** In `_state_device_revoked`, before the `guardians` branch moves
state: require a `guardian_policy` in `_ChainState` whose `effective_at` has passed at the
block's `ts`, and require `len(detail["guardian_sigs"]) >= state.threshold`. Carry `threshold`,
`n` and `policy_hash` on `_ChainState` beside the `policy_seq` this round already added.

**Fix (charter, P6d).** The residual after that is real and should be recorded rather than
engineered around: with the guardian set unpublished, *k* fabricated entries still satisfy *k*.
§9.5 should say what a verifier does with a holder-authority revocation whose signatures it
verified **zero** of — the honest options are (a) treat it as advisory in the sense Ruling 1
defines, until a party holding the policy confirms it, or (b) state plainly that a guardians
revocation is issuer-assertable and that R13's bound does not cover it. Today the paper implies
neither and the code silently picks the most permissive reading.

---

### N2 — MAJOR. A `rebind` proves its quorum against a threshold it writes itself.

**`id/aida_id/ledger.py:795–813` (`_check_rebind`)**

Charter §10 / paper §10.3.2: *"An issuer MUST execute a recovery only against the policy with
the **highest `policy_seq` whose `effective_at` has passed** … `policy_seq` is recorded in the
`guardian_policy` block (§9.5) so the current sequence is publicly checkable."* The stated
reason is exactly the attack: *"a recovery executed against the superseded policy produces an
internally valid `rebind` block that §10.7's detection story does not cover."*

`_check_rebind` compares `len(approvals)` against `detail["threshold"]` — a member of the
`rebind` block, written by the same issuer that wrote the block. It never compares
`detail["policy_hash"]`, `detail["threshold"]` or any sequence number against the
`guardian_policy` the chain actually published. `_ChainState` gained `policy_seq` this round
for the monotonicity rule and it is not read at rebind time.

Measured, on a chain whose live policy is `policy_seq: 1, threshold: 3, n: 5,
policy_hash: aaaa…`:

```
H10 rebind with self-declared threshold 1 and a foreign policy_hash: ACCEPTED
      | generation: 2 | root: <new key> | unverified: ('3.guardian_sigs[0]',) | policy_seq: 1
```

The block names `policy_hash: bbbb…` — a commitment no `guardian_policy` block on this chain
ever published — declares `threshold: 1`, carries one guardian entry, and takes over the
identity: new root key, generation 2, `state.devices.clear()`.

This is the same class as F8 — an issuer-side rule in the charter's wording that a third party
can check from the chain alone — and this round accepted that class and closed it for
`policy_seq` monotonicity, cancellation provenance and veto standing. `policy_hash` is the one
thing §10.6 says an outside auditor *can* check, and it is the one this path does not.

**Fix.** Track `policy_hash`, `threshold` and `effective_at` on `_ChainState` alongside
`policy_seq`. In `_check_rebind` (or better, a `_state_rebind` precondition, where the state is):
`detail["policy_hash"]` MUST equal the live policy's, `detail["threshold"]` MUST equal the live
policy's, and the live policy MUST be the highest `policy_seq` whose `effective_at` has passed
at the block's `ts`. Add `test_a_rebind_names_the_policy_the_chain_published`.

---

### N3 — MINOR. The door reaches for `UNEVALUATED` through `getattr`, so a rename silently reopens F9.

**`id/aida_id/door.py:106–113`**

```python
_NOT_A_VERDICT: tuple[Outcome, ...] = tuple(
    outcome
    for outcome in (Outcome.INVALID, Outcome.UNSUPPORTED_VERSION,
                    getattr(Outcome, "UNEVALUATED", None))
    if outcome is not None
)
```

The comment says the `getattr` *"picks it up from `card` as soon as that module declares it
(D2)"* — scaffolding from the parallel-cluster landing that is now permanent. `card` declares it;
the fallback is dead. What survives is a construction in which **the absence of a member
silently shortens the deny list**: rename or reorder `Outcome.UNEVALUATED` and the door stops
treating an unevaluated card as invalid, with no import error, no test failure at the door, and
no warning — an `UNEVALUATED` card would fall through to the ordinary policy path. That is
FIX-ORDERS standing rule 1 (*"an omitted argument MUST NOT silently remove a check"*) in
attribute form, in the file the rule was written for. Replace with a direct
`Outcome.UNEVALUATED` reference.

---

### N4 — MINOR. A `login` block naming a device revoked earlier on the same chain verifies clean.

**`id/aida_id/ledger.py:1815–1824` (`_state_login`)**

`_state_login` enforces the first half of the rule — *"a login names a device the chain
introduced"* — and not the second. Measured, on `binding, device_added, device_revoked(root),
login(device_id = the revoked device)`:

```
H15 login block naming a REVOKED device: ACCEPTED
```

A `login` block carries no signature, so nothing is *authorized* by this; it is a record the
chain contradicts. But §5.5.2's active-set rule and Ruling 2B's *"a revoked device key
authorizes nothing"* both point the same way, the check is one line beside the one already
there, and a chain that records a revoked device logging in is either a lying issuer or a
broken one — which is the standard `verify_chain` holds itself to for `device_added`,
`device_revoked` and `rebind_cancelled`. `_state_login` should reject when
`state.devices[device_id].revoked`.

---

### N5 — MINOR (residual, answering the brief's question). `signers` is load-bearing on the ledger path only.

`ledger._check_signer_roles` (`ledger.py:1113–1136`) is real, and it bites: narrowing
`TAG_DEVICE_REVOKE.signers` back to its pre-repair value makes the guardian chain fail
immediately. Ruling 2C is implemented as ordered, and
`test_every_named_signature_role_is_in_its_registry_row` is the regression that keeps a row and
a call site from drifting again.

But the column is read in exactly one function. `card.mint`/`verify_card`, `login`,
`receipts`, `claim` and `issuers` all sign and verify through `tags.signing_bytes` — the tag
chokepoint holds everywhere — and none of them assert the key role they are using is one the
row names. The tag registry's signer column is therefore enforced for nine call sites out of
roughly twenty. That is not a defect today (the card and receipt paths each have exactly one
signer role, fixed in code), but it is the same latent condition that produced F3, and it is
worth closing the same way: a small `tags.check_signer(tag, Signer.X)` called at each signing
and verifying site, so the row governs everywhere it claims to.

---

## 3. The tests

**Do the new tests assert the behaviour the rulings require, or restate the code?** They assert
the behaviour. `test_an_issuer_authority_revocation_leaves_the_device_active` checks
`active_devices`, `revoked_at is None` *and* the `AdvisoryRevocation` contents;
`test_a_device_advisorily_revoked_by_its_issuer_can_be_re_attested` and
`test_a_holder_authority_revocation_still_retires_the_identifier` are the pair that stops an
over-correction; `test_a_revoked_device_cannot_authorize_a_further_revocation` and
`test_a_revoked_device_cannot_veto_a_recovery` are the reviewer's exact chains;
`test_an_open_immature_recovery_is_not_reported_unresolved` /
`test_a_matured_unresolved_recovery_is_reported` /
`test_unresolved_recoveries_refuses_to_report_without_a_clock` cover F4's three cases;
`test_an_empty_trust_store_denies_rather_than_failing_to_evaluate` keeps `UNHONORED` and
`UNEVALUATED` apart. I re-ran each of these attacks independently and got the same answers.

**Does the suite still run clean for the right reason?** Yes: 847 passed with **no skips**, so
none of the vector-guarded `pytest.skip` sites masked anything, and the vector harness reports
1430 rows / 0 not-PASS / 0 parse warnings against `C:/Users/pirat/Desktop/paper/VECTORS.md`.
The round-one recommendation for a CI gate asserting `published.path is not None` is still
worth taking.

**Coverage gaps that correspond to the findings above** — each is reachable, schema-valid and
untested:

1. `device_revoked` with `authority: "guardians"` and fewer signatures than the chain's own
   published `threshold` (N1). `test_a_guardian_authority_revocation_verifies_under_the_registered_role`
   exercises the happy path and asserts the signatures come back `unverified`; nothing asserts a
   quorum.
2. A guardians-authority revocation on a chain with no `guardian_policy` block (N1).
3. A `rebind` whose `policy_hash` / `threshold` disagree with the chain's live policy (N2).
4. A `login` block naming a revoked device (N4).
5. Any assertion that `door._NOT_A_VERDICT` actually contains `Outcome.UNEVALUATED` (N3) —
   `test_door.py` covers the behaviour through `check_admission`, which passes either way as
   long as the attribute exists.

---

## 4. Summary

The repair round did what it was ordered to do. Nine findings closed, both rulings implemented
faithfully and in the right places, `signers` turned from documentation into a predicate with a
test that proves it, the recovery invariants tracked in one `_ChainState` instead of six
positional arguments, and 113 net new tests with every `xfail` marker removed. The
canonicalization, the tag chokepoint, the closed member sets and the two ordered procedures
remain conformant and in places stricter than the charter.

What blocks is a boundary the round did not look across. FIX-ORDERS scoped Ruling 1 to
`authority: "issuer"` because that is where the reviewer's probe landed, and the implementation
scoped the fix identically. But `authority` has three values, not two, and the branch beside
the one that was fixed produces the same permanent, irreversible, issuer-writable device
lockout — with one fabricated `{fpr, sig}` pair, no guardian policy required to exist, and no
threshold consulted even when one is published on the same chain. The recovery path repeats the
pattern: a `rebind` proves its quorum against a number it wrote itself.

Both findings have the round-one shape one level up: **a rule that is enforced on the case
someone tested, and not on the case nobody did.** The `policy_hash` and `threshold` checks are
implementable today from chain state this round already introduced. The part that is not — that
an unpublished guardian set makes *k* fabricated signatures indistinguishable from *k* real ones
— is a specification question, and after v1.4's own §0.5 (*"a ruling is not applied until the
text it names has changed and a program says so"*) it should be ruled on in the charter rather
than settled by whichever reading the code happens to take.
