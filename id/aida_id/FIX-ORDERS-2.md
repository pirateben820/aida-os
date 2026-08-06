# FIX-ORDERS-2 — AIDA-ID v1 reference implementation, repair round 2

**Authority.** `C:/Users/pirat/Desktop/paper/DECISIONS.md` (charter **v1.4**) is the
specification. `docs/pim/review-v1-conformance-2.md` (N1–N5) and
`docs/pim/review-v1-security-2.md` (R-01–R-08) are the findings.
`id/aida_id/FIX-ORDERS.md` (round 1, Rulings 1–2, D0–D9, Clusters A–E) still stands
wherever this file is silent; where the two touch the same text, **this file wins**.
Where both are silent, the charter wins.

**Baseline, measured 2026-08-05 before any repair of this round:**

```
py -m pytest id/tests_v1 -q          ->  847 passed, 8 xfailed   in 152.4 s
py -m pytest id/tests_v1/test_security_findings.py -q --runxfail
                                     ->  16 passed, 8 failed     in 6.3 s
```

The eight failures are R-01…R-08, each with the finding's own assertion. **I ran them
and watched all eight fail** against the current tree; they are named in the orders
below. The vector harness reports 1520 rows / 0 not-PASS / 0 parse warnings against
`C:/Users/pirat/Desktop/paper/VECTORS.md`.

**The five conformance findings N1–N5 have no test at all.** Every regression test for
Cluster A is new and MUST be watched failing against the unrepaired tree before the
repair lands. A test written after the fix, that has never been red, is not a
regression test.

---

> ## PART I IS CLOSED. READ THIS BEFORE ACTING ON ANYTHING BELOW.
>
> **Everything from `## Standing rules` to `## Integrator notes` is the round-2 record,
> and every order in it has landed.** Verified by execution on 2026-08-06, not by diff:
>
> ```
> py -m pytest id/tests_v1 -q   ->  930 passed, 0 failed, 0 skipped, 0 xfailed  in 85.2 s
> vector harness                ->  1569 rows, 0 not PASS, 0 parse warnings, V0-V26
> ```
>
> All eight `xfail(strict=True)` markers are gone from `test_security_findings.py`; all
> eight of the security reviewer's named tests and both conformance tests exist and are
> green. **Do not re-execute a Part I order and do not re-write its regression test.**
>
> **The live orders are in `# Part II`, at the end of this file**, which re-triages the
> tree against charter **v1.5** — published after Part I was written, and superseding
> Ruling 3 in its disposition.

---

## Standing rules (unchanged, and each one is here because it was bent again)

1. **An omitted or malformed argument MUST NOT silently weaken a check.** This round it
   was bent three ways at once: a `bool()` that eats the type guard (R-01), a `getattr`
   default that shortens a deny list (N3), and an `int()` that eats `require_trust`
   (C-5b). *Absence and malformation both fail closed, or the check is decoration.*
2. Real Ed25519 only. No fallbacks, no dev mode.
3. Every signature goes through `tags.py`. Closed member sets are enforced.
4. Canonical-in, normalize-out: never normalize a value that sits inside a signed object.
5. No hardcoded paths. No hardcoded vector literals in code or tests.
6. **Do NOT touch anything under `id/identity/`.** The v0 suite stays at 56 passing.

**Fail closed by outcome, not by exception** (round 1's rule, restated): `verify_card`
and `verify_response` return a verdict for every input; `verify_receipt`, `mint`,
`floor_for`, `verify_chain` raise. Do not convert one into the other.

---

## Rule 0 — an order names an example; you are responsible for the class

This is the finding of the round, and it is above the individual orders because three
of this round's defects **are last round's own fixes applied to part of a class**:

* Ruling 1 was implemented on the `authority: "issuer"` branch the order named, and
  the `guardians` branch beside it — same outcome, same permanence — was left
  unconstrained (N1).
* The lock E-5 ordered was applied to `apply`, `open_row`, `set_label` and
  `first_contact`, and not to `set_honor`, which is the writer an operator uses to
  revoke a compromised issuer (R-05).
* The mtime grace Cluster D wrote for `FileNonceStore.purge` was not written for
  `FileDenyList._sweep`, its sibling, in the same cluster, in the same round (R-02).

Therefore, for **every** order below:

1. Fix the site named.
2. **Search the tree for the same shape** — the grep or the reading is part of the work,
   not a courtesy.
3. Fix every other instance, or record in your report why an instance is genuinely
   different.
4. **Say in your report what the sweep found**, including "nothing else". A sweep with
   no reported result did not happen.

Each order carries a **Sweep** paragraph naming the class and the search that finds it.
Where I have already run the sweep, its result is stated; you re-run it, because the
tree changes under you.

---

## Ruling 3 — a `guardians`-authority block is bound to the policy the chain published

### The question

`_state_device_revoked` takes the `_HOLDER_AUTHORITIES` path for `authority ==
"guardians"`: `revoked_at` is set, the device leaves `active_devices`, the identifier
enters `retired_device_ids`, and `holder.retire` bars the key forever. The only
constraint on getting there is `_check_guardian_sigs`, which requires a **non-empty**
array of well-formed distinct `{fpr, sig}` pairs. Guardian keys are unpublished in v1,
so `HolderKeys.resolve` cannot resolve them, so with the default
`require_guardian_keys=False` **every** guardian signature lands in
`ChainVerdict.unverified` and the block proceeds.

Measured by the conformance reviewer: a chain with **no `guardian_policy` block
anywhere** and **one** signature from a keypair generated inside the probe permanently
retired a device identifier; with a policy on the same chain declaring `threshold: 3,
n: 5`, one signature was still accepted. The issuer signs every block, so the whole
construction is inside the issuer's unilateral reach. Because a device identifier *is*
the §4.11 fingerprint of its own signing key, that is the permanent, universal state
change charter §1 (v1.4) says **no third party may make** — the total-lockout primitive
Ruling 1 was written to remove, reached by changing one field's value.

### The ruling

**A `device_revoked` block with `authority: "guardians"` is invalid unless the chain
itself, at that block, carries a guardian policy in force whose threshold the block's
approvals meet.** Concretely, before `_state_device_revoked` moves any state on the
`guardians` branch:

* a `guardian_policy` block MUST already have appeared at a lower index whose
  `effective_at` has passed at this block's `ts` — **the policy in force**, defined
  below;
* `len(detail["guardian_sigs"])` MUST be **>=** that policy's `threshold`;
* otherwise `ChainError`, and the chain fails, exactly as it does for a revoked device
  key authorizing a revocation.

**The policy in force at time `T` is the published policy with the highest `policy_seq`
whose `effective_at` is at or before `T`.** Inclusive at the instant, and with **no
±5 min skew allowance.** The skew of charter §12 and the one-window rule of §8.2.1.1
widen a *validity* window; applying it here would let a block exercise an authority up
to five minutes before the holder granted it. That is the safe reading, **and it is a
reading, not a derivation** — §8.2.1.1 says there is one window rule in this
specification, so an implementer applying it uniformly gets a different answer at the
boundary. The question is on the record in `PENDING-FIXES.md` P6d addendum 2 and is
**not** settled here; the code takes the safe side and says so in the docstring.

### What is rejected, and why

* **A new member on the `guardians` branch naming the policy is rejected.** The obvious
  fix — have the block declare `policy_hash` and `threshold` the way `rebind` does — is
  precisely the defect Ruling 4 exists to close: a number the block writes about itself
  is not evidence. It is also forbidden: §9.6 invalidates any member the row does not
  name, the row's `guardians` branch is `("revoke_stmt", "guardian_sigs")`, and widening
  it is a specification change this implementation may not make. The binding is to
  **chain state**, which the block cannot forge without also forging the
  `guardian_policy` block — and that is the residual, stated below rather than hidden.
* **Demoting a `guardians` revocation to advisory (Ruling 1's treatment) is rejected.**
  §9.5 says the guardian signatures MUST be present and verifiers MUST honour it;
  charter §1 (v1.4) names `guardians` as one of the two authorities that retire an
  identifier. An implementation may not unilaterally demote an authority the charter
  names. If the specification wants that demotion it is a charter edit, and P6d is where
  it is asked for.
* **Requiring the guardian signatures to verify is not available.** v1 publishes only a
  salted `policy_hash`; there is no published set to resolve a fingerprint against. The
  code MUST NOT pretend otherwise, and MUST keep reporting every unresolvable guardian
  signature in `ChainVerdict.unverified` so a caller can see it verified zero of them.

### The residual, which is not closed in code

After this ruling the cost of the total-lockout primitive is *one self-minted keypair
plus one `guardian_policy` block* — and the issuer can write that block too, because
§9.5 makes `guardian_policy.detail.root_sig` the **one declared preimage exception**: a
third party can check `policy_hash` is well-formed hex and nothing else. An issuer may
publish `policy_seq: 1, threshold: 1, n: 1` under a `root_sig` no reader can verify and
then retire any identifier with one fabricated approval. **Do not write anything in the
code, the docstrings or the tests that claims this closes the lockout against the
issuer.** The honest statement — a guardians-authority block is holder-authorized to the
holder and to the guardians, and issuer-asserted to everyone else — belongs in §9.5 and
§12 R13, and it is in `PENDING-FIXES.md` P6d (item 2 and addendum 1). It is a
specification question and it stays there.

---

## Ruling 4 — a `rebind` proves its quorum against the policy in force, never against a number it carries

### The question

`_check_rebind` compares `len(approvals)` against `detail["threshold"]` — a member of
the `rebind` block, written by the same issuer that wrote the block. It never compares
`detail["policy_hash"]`, `detail["threshold"]` or `detail["effective_at"]` against the
`guardian_policy` the chain actually published. `_ChainState.policy_seq` was added last
round for the monotonicity rule and is not read at rebind time.

Measured: on a chain whose live policy is `policy_seq: 1, threshold: 3, n: 5,
policy_hash: aaaa…`, a `rebind` naming `policy_hash: bbbb…` — a commitment no block on
that chain ever published — declaring `threshold: 1` and carrying one guardian entry
was **accepted**, replacing the identity's root key and advancing to generation 2.

Charter §10 states the rule and states the attack in the same breath: *"an issuer MUST
execute a recovery only against the policy with the highest `policy_seq` whose
`effective_at` has passed"*, because *"a recovery executed against the superseded policy
produces an internally valid `rebind` block that §10.7's detection story does not
cover."* `policy_hash` is the one thing §10.6 says an outside auditor **can** check, and
it is the one thing this path did not check.

### The ruling

**The policy in force governs. A `rebind` block MUST name it, and its quorum is measured
against that policy's threshold.** Before `_state_rebind` changes the root key:

* a policy MUST be in force at the block's `ts`, in the sense fixed by Ruling 3
  (highest `policy_seq` with `effective_at <= ts`, inclusive, no skew) — a `rebind` on a
  chain that never published a `guardian_policy` is invalid;
* `detail["policy_hash"]` MUST be **byte-equal** to that policy's `policy_hash`;
* `detail["threshold"]` MUST be **equal** to that policy's `threshold`;
* `detail["effective_at"]` MUST be **byte-equal** to that policy's `effective_at` —
  `policy_hash` says *which commitment*, `effective_at` says *which publication*, and
  together they name one block;
* `len(detail["guardian_sigs"])` MUST be **>=** that policy's `threshold`.

`_check_rebind`'s existing `len(approvals) < detail["threshold"]` check **stays**. It is
now a self-consistency check on a malformed block, not the quorum check, and its
docstring says so. Deleting it would lose a cheap rejection; leaving it as *the* quorum
check is the defect.

### What is rejected

* **Checking `policy_hash` and letting `threshold` float is rejected.** The block would
  still declare its own *k*, and *k* = 1 against a policy of 3 is the measured attack.
* **Comparing against the highest-sequence policy regardless of `effective_at` is
  rejected.** §10 says *whose `effective_at` has passed*; a policy published and not yet
  effective is exactly the pending publication §10.3.2 lets a device or an incumbent
  guardian veto, and honouring it early would execute against a policy the veto window
  had not closed on.
* **Falling back to "no policy published, so any threshold is fine" is rejected** on
  standing rule 1: the absence of the deciding input is a refusal, never the permissive
  answer.

---

## API change declaration

Every fixer implements against this section. Four clusters edit in parallel; the
integrator lands them in the order given and fixes call sites. Nothing here may be
varied without changing this file first. This round ripples less than round 1 — one
required keyword-only parameter (E-4) is the only broad change, and it is mechanical.

### E-0 — `store.py` lands first (Cluster D), Clusters B and C consume it

```python
SWEEP_BUDGET: int = 64
"""Directory entries one automatic sweep may examine. Amortized, not per-call."""

MINT_GRACE_SECONDS: float = 5.0
"""A store record is created and then written; a file younger than this may be a
write in flight and is never garbage on the strength of being unreadable."""

def entry_is_older_than(path: Path, seconds: float) -> bool:
    """True when `path`'s mtime is outside `seconds` of now. False if it cannot stat.

    Lifted verbatim from `login._older_than`, which is the only correct copy in the
    tree; `login` keeps its private name as an alias so no call site moves."""

def quarantine(path: Path) -> bool:
    """Rename `path` to `<name>.quarantine` rather than deleting it.

    An unreadable record outside the grace is evidence, not garbage: for a deny list
    it is still a presented receipt, and deleting it un-spends it. Best effort; never
    raises."""

@dataclass(frozen=True)
class SweepPolicy:
    """One sweep rule, so two stores cannot implement two."""
    grace_seconds: float = MINT_GRACE_SECONDS
    budget: int = SWEEP_BUDGET

def sweep_expiring_directory(
    root: Path,
    *,
    expiry_of: Callable[[Path], str | None],
    now: str,
    keep: Path | None = None,
    policy: SweepPolicy = SweepPolicy(),
) -> tuple[int, int]:
    """Drop expired entries under `root`; return (dropped, examined).

    Never raises: any exception from `expiry_of` is treated as "unreadable", and an
    unreadable entry is QUARANTINED when it is older than the grace and LEFT ALONE
    when it is younger. It is never deleted on the strength of being unparseable.
    `keep` is never touched. Examines at most `policy.budget` entries per call,
    resuming where the last call stopped, so the amortized cost per call is bounded
    and the whole directory is still covered."""
```

`exclusive_lock` and `create_exclusive` change per D-1 below. `STALE_LOCK_SECONDS`,
`LOCK_CONFIRM_POLLS`, `unique_temp_name`, `write_json`, `read_json`, `append_line`,
`read_lines` are unchanged.

### E-1 — `ledger.py` state plumbing (Cluster A)

```python
@dataclass(frozen=True)
class GuardianPolicy:                              # NEW, exported
    policy_seq: int
    policy_hash: str
    threshold: int
    n: int
    effective_at: str
    recovery_id: str
    index: int

@dataclass
class _ChainState:
    # ... existing members unchanged, in their existing order ...
    policies: list[GuardianPolicy] = field(default_factory=list)   # NEW, append-only

    def policy_in_force(self, ts: str) -> GuardianPolicy | None:
        """Highest `policy_seq` whose `effective_at` is at or before `ts`.

        Inclusive at the instant and with no skew allowance -- see Ruling 3."""

@dataclass(frozen=True)
class ChainVerdict:
    # ... existing members unchanged, in their existing order ...
    guardian_policy: GuardianPolicy | None = None   # NEW, the one in force at the tip
```

`policy_seq` stays on `ChainVerdict` and keeps its meaning (the highest published
sequence, in-force or not). It is what the monotonicity rule reports and tests read it.

**The state-handler signature changes**, because two rules now need the block's `ts` and
the handlers only receive `detail`:

```python
_STATE_RULES: Mapping[
    str, Callable[[Mapping[str, Any], Mapping[str, Any], HolderKeys, _ChainState, int], None]
]
# handler(block, detail, holder, state, position) -> None
```

`_advance_state` already has `block`; it passes it through. Change **all eight**
handlers, not the two that need it — a handler table with two shapes is how a rule comes
to be added without seeing the state (this is the same argument that produced
`_ChainState` last round). `_advance_state`'s own signature is unchanged.

### E-2 — `receipts.py` / `login.py` (Cluster B)

```python
# both stores
class FileDenyList:
    def __init__(self, root=None, *, purge_every: int = 1,
                 sweep: SweepPolicy = SweepPolicy()) -> None: ...
class FileNonceStore:
    def __init__(self, root=None, *, purge_every: int = 1,
                 sweep: SweepPolicy = SweepPolicy()) -> None: ...
```

`purge_every` keeps its meaning and its validation. `NonceStore.mint` and
`FileDenyList._write` sweep through `store.sweep_expiring_directory` and **nowhere
else**; neither module keeps a private copy of the rule. `purge()` on both stores stays
the operator's full, unbudgeted walk and **must never raise on a file it cannot read**.

### E-3 — `door.py` / `trust.py` / `issuers.py` (Cluster C)

```python
# door.py -- no signature changes. `PlaceRequirement.from_json` stops coercing.

# issuers.py
@dataclass(frozen=True)
class KeyPin:
    issuer: str
    key_id: str            # the rollover anchor: unchanged meaning
    pinned_at: str
    key_ids: tuple[str, ...] = ()   # NEW: the whole accepted set, key_id included
```

`__post_init__` normalizes `key_ids` to a sorted tuple that always contains `key_id`.
`to_json` **always** emits `key_ids`. `from_json` reads `raw.get("key_ids")` and, when
it is absent, falls back to `(key_id,)` — a pre-repair record, and the fallback is the
*stricter* reading (it alarms rather than admits), so standing rule 1 is satisfied and
the migration is a one-time false alarm rather than a silent widening. Say that in the
docstring.

`TrustStore` gains `_honors_lock()` returning `store.exclusive_lock(self.honors_path)`.
No public signature changes.

### E-4 — `tags.py` / `keys.py` (Cluster D) — the one broad change

```python
# tags.py
def check_signer(tag: str, *signers: Signer) -> None:
    """Refuse a signature the tag's registry row does not attribute to these roles.

    Raises PolicyError when `signers` is empty or is not a subset of the row's."""

# keys.py -- `signer` is KEYWORD-ONLY and REQUIRED on both
def verify(public_key: str, signature: str, tag: str, obj: object,
           *, signer: Signer) -> bool: ...
class SigningKey:
    def sign(self, tag: str, obj: object, *, signer: Signer) -> str: ...
```

**Required, not defaulted.** A `check_signer(tag, Signer.X)` sprinkled at twenty call
sites can be forgotten at the twenty-first; a required parameter cannot. A default would
be standing rule 1's exact defect — the omitted argument removing the check — in the
module whose registry row this exists to make load-bearing. Omission is a `TypeError` at
import-time-adjacent call sites and is caught by the suite immediately.

Ripple: ~20 call sites in `aida_id/` and ~86 in `tests_v1/` and `demo.py`, each gaining
one `signer=Signer.X` argument. Mechanical. **The integrator does the test and demo
sites, not the clusters.**

### E-5 — nothing else changes

No new `Outcome` member, no new ledger event, no new tag, no new endpoint, no change to
any published literal or vector. The registry stays at **seventeen** signature tags and
three domain labels.

---

## Cluster A — `ledger.py`

Owns `id/aida_id/ledger.py`. Nothing else. Consumes nothing from the other clusters.

### A-1 — CRITICAL. `authority: "guardians"` retires an identifier on signatures nothing verifies (N1)

**Files:** `ledger.py:1762–1812` (`_state_device_revoked`), `:601–620`
(`_check_guardian_sigs`), `:1826–1842` (`_state_guardian_policy`), `:1688–1702`
(`_ChainState`).

**Defect.** Measured by the reviewer: with **no `guardian_policy` block on the chain at
all** and **one** freshly generated `{fpr, sig}` pair, `active: False`, the identifier is
in `retired_device_ids`, the holder's re-attestation of the same key is refused
(`… was revoked and MUST NOT be re-added`), and every signature came back in
`unverified`. With a published policy declaring `threshold: 3, n: 5`, one signature was
still accepted. The issuer signs every block, so this is the total-lockout primitive
charter §9 exists to forbid, reachable by writing `"guardians"` where Ruling 1 made
`"issuer"` inert.

**Required behaviour — implement Ruling 3.**

1. `_state_guardian_policy` appends a `GuardianPolicy` to `state.policies` (E-1) with
   every member of the row plus its index. The existing `policy_seq` monotonicity check
   is unchanged and runs first.
2. `_ChainState.policy_in_force(ts)` returns the highest-`policy_seq` policy whose
   `effective_at` is at or before `ts`, by `duration_seconds(effective_at, ts) >= 0`.
   **No skew term.** The docstring states that this is a reading, names P6d addendum 2,
   and says which side it takes and why.
3. `_state_device_revoked`, on the `guardians` branch and **before** it touches
   `state.devices`, `state.retired_device_ids` or `holder.retire`:
   * `policy = state.policy_in_force(block["ts"])`; `None` →
     `ChainError("a guardians-authority revocation on a chain that has published no
     guardian policy in force at <ts>", rule=<new _POLICY_IN_FORCE>)`;
   * `len(detail["guardian_sigs"]) < policy.threshold` →
     `ChainError("<k> guardian approvals against a published threshold of <t>",
     rule="k-of-n quorum")`.
4. The `root` branch is untouched. The `issuer` branch is untouched. Do not "simplify"
   the three branches into one.
5. `ChainVerdict.guardian_policy` carries the policy in force at the tip.
6. **Do not** add a member to the `device_revoked` row, do not add a tag, do not change
   `_check_guardian_sigs`'s member-set rule. Do not claim anywhere in code or test that
   this closes the lockout against the issuer — Ruling 3's residual paragraph is the
   text; if you want a docstring sentence, use that one.

**Sweep — the class: a branch of a conditional row that reaches a state change its
sibling branches are constrained out of.** `grep -n "conditional=" ledger.py` gives one
row (`device_revoked`, three branches) and `grep -n "_STATE_RULES" -A 15 ledger.py` gives
the eight handlers. Read **every** branch of every handler and ask what constrains it, not
what constrains the branch a test exercises. My own sweep found: `device_revoked` has the
three branches above (one fixed by Ruling 1, one fixed here, one — `root` — already
constrained by `revoke_sig` + `revoked_by`); `rebind_cancelled` has two `actor_class`
branches and the `device` one is constrained (revoked check + veto standing) while the
`guardian` one reaches only `_close_recovery`, which is not a device-state change and is
correctly unconstrained. Report what yours finds.

**Regression tests** (new, `tests_v1/test_ledger.py`) — **watch each fail first**:

* `test_a_guardian_authority_revocation_needs_a_published_policy` — the reviewer's exact
  chain: `binding, device_added, device_revoked(authority="guardians")` with one
  self-minted signature and no `guardian_policy` anywhere. Assert `ChainError`. Fails
  today with `active_devices == ()`.
* `test_a_guardian_authority_revocation_meets_the_published_threshold` — the same chain
  with a `guardian_policy` at `threshold: 3, n: 5` and one signature. Assert
  `ChainError`. Fails today with ACCEPTED.
* `test_a_guardian_authority_revocation_with_a_full_quorum_still_retires` — three
  signatures against `threshold: 3`. Assert it verifies, that the identifier is retired,
  and that all three come back in `verdict.unverified`. Guards against over-correcting
  into "guardians can never revoke".
* `test_a_policy_not_yet_effective_is_not_in_force` — a policy whose `effective_at` is
  after the revocation's `ts`. Assert `ChainError`.

### A-2 — CRITICAL. A `rebind` proves its quorum against a threshold it wrote itself (N2)

**Files:** `ledger.py:795–813` (`_check_rebind`), `:1902–1924` (`_state_rebind`).

**Defect.** Measured: a `rebind` naming `policy_hash: bbbb…` that no block on the chain
published, declaring `threshold: 1`, carrying one guardian entry, replaced the identity's
root key and advanced the generation. `_ChainState.policy_seq` exists and is not read
here.

**Required behaviour — implement Ruling 4.** The check goes in `_state_rebind`, before
`holder.root_key` is reassigned and before `state.devices.clear()`, because that is where
the state is and `_check_rebind` is position-independent by construction. Order inside
`_state_rebind`: generation check (existing) → `old_root_fpr` check (existing) → **policy
check (new)** → `_close_recovery` (existing) → the mutations (existing). Four rejections,
each with its own message: no policy in force, `policy_hash` mismatch, `threshold`
mismatch, `effective_at` mismatch; then the quorum count against the published threshold.
`_check_rebind`'s self-consistency count stays, with a docstring saying what it is now.

**Sweep — the class: a rule evaluated against a value the same party wrote into the same
block.** `grep -nE 'detail\[' ledger.py` and, for each comparison, ask *who wrote both
sides*. My own sweep: `_check_rebind`'s threshold (fixed here); `_check_guardian_policy`'s
`threshold <= n` (both issuer-written, but it is a well-formedness check and there is
nothing else to compare against — correct as is); `_check_rebind_requested`'s
`expires_at > requested_at` (same, correct); `_check_device_added`'s `device_id ==
fingerprint(sign_key)` (recomputed, not compared to a declaration — correct); every
`_same(...)` call in `_check_rebind` / `_check_rebind_cancelled` (block-internal
consistency, and each one is *also* backed by a signature over the nested statement —
correct). The two genuinely unbacked declarations were `rebind.threshold` and
`rebind.policy_hash`. Report what yours finds.

**Regression tests** (new, `tests_v1/test_ledger.py`) — **watch each fail first**:

* `test_a_rebind_names_the_policy_the_chain_published` — the reviewer's chain: live
  policy `seq 1, threshold 3, n 5, policy_hash aaaa…`; a `rebind` with `policy_hash
  bbbb…`, `threshold 1`, one approval. Assert `ChainError`. Fails today with ACCEPTED and
  `generation: 2`.
* `test_a_rebind_meets_the_published_threshold` — matching `policy_hash` and
  `effective_at`, `threshold: 3` declared correctly, two approvals. Assert `ChainError`.
* `test_a_rebind_against_the_policy_in_force_is_accepted` — three approvals, everything
  matching. Assert it verifies, generation advances, `state.devices` is cleared. The
  published chain already covers the happy path; this one guards the new code path.
* `test_a_rebind_on_a_chain_with_no_policy_is_refused`.

### A-3 — MINOR. A `login` block may name a device the chain has revoked (N4)

**File:** `ledger.py:1815–1823` (`_state_login`).

**Defect.** `_state_login` enforces *"a login names a device the chain introduced"* and
not *"…and has not revoked"*. Measured: `binding, device_added, device_revoked(root),
login(device_id = the revoked device)` — **ACCEPTED**. No signature is authorized by a
`login` block, so nothing is forged; it is a record the chain contradicts, and
`verify_chain` rejects that class everywhere else (`device_added` on a retired
identifier, `device_revoked` by a revoked device, `rebind_cancelled` by a revoked device).

**Required behaviour.** Reject when the named device is present and revoked:
`ChainError(f"{device_id} logged in after it was revoked", rule=_REVOKED_DEVICE)`. One
line beside the one already there. Keep the two messages distinct — "never introduced"
and "revoked" are different chains and an operator needs to know which.

**Sweep — the class: a state rule that tests membership in `state.devices` without
testing `.revoked`.** `grep -n "state.devices" ledger.py`. My own sweep found exactly
three readers: `_state_device_revoked` (checks `.revoked` on `revoked_by` — correct),
`_state_rebind_cancelled` (checks `actor.revoked` — correct), `_state_login` (does not —
this order). `_state_device_added` deliberately allows re-entry of a device carrying an
advisory and is correct. Report yours.

**Regression test** (new, `tests_v1/test_ledger.py`):
`test_a_login_block_may_not_name_a_revoked_device` — the reviewer's exact chain. Fails
today with ACCEPTED.

---

## Cluster B — `receipts.py`, `login.py`

Owns `id/aida_id/receipts.py` and `id/aida_id/login.py`. Consumes E-0 from Cluster D;
**do not write your own sweep, grace or quarantine.** Code against the declaration and
let the integrator land `store.py` first.

### B-1 — MAJOR. The deny-list sweep deletes what it cannot read, and un-spends a receipt (R-02, R-03)

**File:** `receipts.py:640–652` (`purge`), `:659–688` (`_sweep`).

**Defect, two halves, one shape.**

*Deletion.* `_sweep` runs at the top of **every** write including `claim_once`, and drops
any entry it cannot parse. Measured: `claim_once(spent)` → True; truncate that entry to
zero bytes; `is_denied(spent)` → True (correct); one unrelated `claim_once` → the entry is
**gone**; `claim_once(spent)` → **True** again. The receipt gets a second presentation,
which is the single-use guarantee the function exists to make. A zero-byte entry needs no
race: `_write` opens the name with `O_CREAT` and only then writes it, so every
`claim_once` passes through that state, and a crash or a mid-write backup leaves one
permanently.

*Exception family.* Both `except` clauses catch `(OSError, ValueError, KeyError,
TypeError)`. `duration_seconds` raises `EncodingError`, an `AidaIdError`, which is none of
them. Measured, with one entry whose `expires_at` is `'2026-13-45T99:99:99Z'`:
`claim_once` raises, `deny` raises, `purge()` — the operator's repair path — raises, and
every receipt presentation at that audience fails permanently. `_sweep`'s own docstring
asserts the invariant it breaks: *"purge never raises on a file it cannot remove, so a
sweep can never turn a write that would have succeeded into a failure."*

**The sibling in the same cluster, written in the same round, gets both right.**
`login.FileNonceStore.purge` drops an unparseable record only when
`_older_than(path, LEFTOVER_GRACE_SECONDS)` and catches `AidaIdError`. `is_denied` in
this very file gets both right too and says why: *"an unreadable deny-list entry is a
reason to refuse, never a reason to admit."* Three correct implementations and one wrong
one, in two files, from one cluster.

**Required behaviour.** Both `purge` and `_sweep` go through
`store.sweep_expiring_directory` (E-0). No `except` tuple, no grace constant and no
unlink survives in `receipts.py`. The shared primitive's rule is the rule:

* an entry whose expiry cannot be determined **for any reason whatsoever** is never
  deleted;
* younger than the grace → left alone (a write in flight);
* older than the grace → **quarantined**, not deleted — for a deny list an unreadable
  entry is still a presented receipt, and quarantining is safe where deleting is not;
* nothing propagates out of a sweep. `sweep_expiring_directory` returns counts and
  raises nothing.

`is_denied` is unchanged; it is already correct and it is the statement of the rule.
`claim_once`'s atomicity is unchanged.

**Sweep — the class, and there are two of them.**
(a) *A best-effort housekeeping path that deletes on a failure to parse.* `grep -rnE
"except \(OSError" aida_id/` — I ran it: five sites. `login.py:570` and `receipts.py:626`
carry `AidaIdError` and are correct; `receipts.py:647` and `:684` are this order;
**`login.py:533` (`burn`) catches only `(OSError, ValueError)`** around
`json.loads(claimed.read_text())`, so a stored record that is valid JSON but not an object
raises `TypeError` out of `burn` — an untyped exception on the login path instead of "that
nonce is not outstanding". Fix it in this cluster: catch the same five-member family and
return `None`.
(b) *Two implementations of one rule.* After this order there must be exactly **one**
expiring-directory sweep in the tree. `grep -rn "glob(" aida_id/` and confirm no module
walks a store directory to decide expiry on its own.

**Regression tests.** Un-xfail
`test_an_unreadable_deny_entry_is_not_deleted_by_the_next_write` and
`test_one_malformed_deny_entry_does_not_stop_every_later_receipt`. **I ran both with
`--runxfail` and watched them fail** (`the sweep deleted a deny entry it could not read`;
`EncodingError: '2026-13-45T99:99:99Z' is not a real instant`). Add
`test_a_burned_nonce_record_that_is_not_an_object_is_not_outstanding` for the `burn` site
the sweep turned up.

### B-2 — MAJOR. The F-14 repair made every anonymous challenge O(outstanding) (R-04)

**File:** `login.py:506` (`mint`), `:545–599` (`purge`, `_sweep`).

**Defect.** `mint` sweeps before it creates the record, `purge_every` defaults to 1, and
`purge` globs the directory and JSON-parses **every** file. `challenge()` is the
unauthenticated front of the login protocol. Measured, all records fresh: 35.1 ms at 250
outstanding, 92.5 at 500, 202.3 at 1000, 312.5 at 1500, **426.8 ms at 2000** — linear,
≈0.21 ms per outstanding record. Steady state is `rate × TTL`, so work per second is
`0.21 ms × 120 × rate²` and a single-threaded verifier saturates at roughly **six
challenges per second**, doing nothing but sweeping. Independently: the reviewer's test
counts **40** record reads for one mint with 40 nonces outstanding.

A bounded disk leak was traded for an unbounded processing cost on the same anonymous
path. The first is cheap, offline to clean and visible; the second is a service outage.

**Required behaviour.** The marginal cost of one anonymous request MUST NOT depend on how
many other anonymous requests are in flight. Two things together get there and both are
required:

1. **A sweep does not parse a record to learn its expiry.** Stamp the record file's mtime
   with its own `expires_at` immediately after the write and before `mint` returns
   (`os.utime`), and have the sweep decide from the directory entry alone
   (`os.scandir`, `entry.stat().st_mtime`). A live record's stamped mtime is in the
   future; an in-flight one's is ≈now and is inside the grace; only an entry whose stamp
   is outside the grace *in the past* is a candidate. `expiry_of` in E-0 is exactly this
   hook. `NonceRecord.from_json` is then called **zero** times by a sweep, which is what
   the reviewer's counter measures.
2. **The sweep is budgeted and amortized.** At most `SweepPolicy.budget` entries are
   examined per call, resuming where the last call stopped, so the whole directory is
   still covered and the per-call cost is a constant.

`purge()` — the operator's explicit call — stays a full unbudgeted walk, still reads
records, and still never raises. Document `purge_every` as the escape hatch it is,
including that a large value disables automatic sweeping in practice (the reviewer's
observation; it is the right escape hatch and it should say so).

**Acceptance is the pair, not either one.** Both of these must pass **unmodified**:
`test_an_expired_nonce_does_not_survive_the_next_mint` (five expired records plus one
fresh, exactly one file left — so one sweep must be able to drop five) and
`test_a_challenge_does_not_read_every_outstanding_nonce` (`reads <= 4` with forty
outstanding — so a sweep must read approximately none). A budget alone cannot satisfy
both; read-free expiry can. If you find a mechanism that changes the on-disk layout, the
**only** permitted edit to the first test is `glob` → `rglob`, and you justify it in your
report.

**Sweep — the class: an unauthenticated entry point whose work grows with the state of
other unauthenticated callers.** The entry points are `login.challenge`,
`login.verify_response`, `receipts.verify_receipt`, `claim.mint_code`, `claim.phase_one`,
`claim.phase_two`, `card.verify_card`. For each, ask what it walks. `FileDenyList._write`
is the twin of this defect and E-0 fixes both at once — **it is not enough to fix the
nonce store.** Report the per-request cost of each entry point you checked.

**Regression test.** Un-xfail `test_a_challenge_does_not_read_every_outstanding_nonce`.
**I ran it with `--runxfail` and watched it fail** (40 reads for one mint). Add
`test_a_deny_list_write_does_not_read_every_outstanding_entry`, the twin, which does not
exist today.

### B-3 — MINOR. The housekeeping clock is the caller's (R-08)

**File:** `login.py:506`, `:582–599`.

**Defect.** `_sweep(record.issued_at)` takes its reference from the record being minted;
`issued_at` is a public parameter of both `NonceStore.mint` and `challenge()` with no
bound against now. Measured: five outstanding challenges, then one
`challenge(issued_at=<now + 10 years>)` — the store drops from five records to one and
**all five** in-flight logins become unredeemable, each user seeing "that nonce is not
outstanding". Silent and total.

**Required behaviour**, both halves:

1. The sweep's reference is `now_ts()`, never a caller-supplied value. The existing
   docstring argument (two clock readings would make the sweep depend on which the caller
   controls) is exactly backwards once `issued_at` is caller-supplied: it makes the sweep
   depend on the *only* one the caller controls. Replace the paragraph; do not leave it
   asserting the reverse of what the code does.
2. `_record` refuses an `issued_at` outside `±SKEW_SECONDS` of the wall clock, with the
   existing skew constant and a `PolicyError`. A challenge stamped ten years out is not a
   clock difference.

**Sweep — the class: a public parameter that silently became a housekeeping input.**
`grep -n "issued_at\|now=\|at=\|reference" login.py receipts.py trust.py door.py` and ask,
for each caller-supplied timestamp, whether anything *other than the record it belongs to*
is decided by it. My own sweep: `FileDenyList.purge(now=...)` and `is_denied(now=...)` are
operator-facing and explicit; `deny(expires_at)` sets only its own record;
`trust.apply(now=...)` stamps only the row it writes. The nonce store's `_sweep` is the
only one where one caller's timestamp deletes another caller's record. Report yours.

**Regression test.** Un-xfail `test_one_future_dated_challenge_does_not_cancel_every_other`.
**I ran it with `--runxfail` and watched it fail** (`assert 0 == 5`).

### B-4 — MINOR. `login._UNEVALUATED` is the door's `getattr` defect, one module over

**File:** `login.py:131`, used at `:973`.

```python
_UNEVALUATED: Outcome | None = getattr(Outcome, "UNEVALUATED", None)
```

`LoginResult.raise_for_status` then guards on `_UNEVALUATED is not None`. Rename or move
`Outcome.UNEVALUATED` and an unevaluated login raises `SignatureError` instead of
`PolicyError` — quietly reclassifying "a deciding input was missing" as "the signature was
bad", with no import error and no test failure. Same shape as N3 in `door.py`, same
scaffolding from the parallel-cluster landing, same fix: import the member directly and
let an `ImportError` be the alarm.

**This is the class sweep of N3 landing in a different cluster's file.** `grep -rn
"getattr(" aida_id/` returns three sites: `door.py:111` (Cluster C, C-2), this one, and
`store.py:268` (`getattr(os, "O_BINARY", 0)`, which is a genuine platform capability
probe and stays). Cluster C fixes the door; you fix this; neither of you assumes the other
did. Say in your report that you checked the third.

**Regression test** (new, `tests_v1/test_login.py`):
`test_an_unevaluated_login_raises_a_policy_error` — a `LoginResult` at
`Outcome.UNEVALUATED`; assert `PolicyError` and not `SignatureError`. It passes today; it
is the pin that makes the direct import matter. Add the structural assertion that actually
fails today only if you can write one that is not a tautology; otherwise say so.

---

## Cluster C — `door.py`, `trust.py`, `issuers.py`

Owns `id/aida_id/door.py`, `id/aida_id/trust.py`, `id/aida_id/issuers.py`. Consumes E-0
from Cluster D.

### C-1 — MAJOR. A stored policy saying `"false"` builds a card-only door (R-01)

**File:** `door.py:344`.

```python
allow_card_only=bool(raw.get("allow_card_only", False)),
```

**Defect.** `PlaceRequirement.__post_init__` correctly refuses a non-boolean with
`PolicyError` — the author knew the type mattered — and `from_json` calls `bool()` before
the dataclass ever sees the value. Measured: `"false" → True`, `"no" → True`, `"0" →
True`, `"off" → True`; only `0.0` and `[]` come back False. Every configuration layer
that round-trips booleans as text — hand-edited JSON, YAML quoted-then-unquoted, an
environment variable, a form post — therefore produces `allow_card_only=True`, and an
offline door is F-09: measured, a door loaded from `{"allow_card_only": "false", …}` with
a `generation_source` configured **admitted a byte-for-byte copy of a valid card
presented with `proof=None`.**

Note the asymmetry the reviewer names: `min_trust`, `min_stage` and
`IssuerFloor.from_json` are all passed through uncoerced, so the type guard works for
them. **One member got a convenience coercion and it is the member that switches off
proof of possession.** The docstring says a stored policy that predates the member "must
not become one by omission" — it does not become one by omission; it becomes one by
mistyping.

**Required behaviour.** Drop the `bool()`. `raw.get("allow_card_only", False)` goes
through untouched and `__post_init__` refuses anything that is not a `bool`, exactly as it
already refuses a non-`str` `audience`. A policy file with a string there is a
configuration error and must read as one.

**Sweep — the class: a parser that coerces a value past the type guard that would have
refused it.** Run `grep -rnE "\b(bool|int|str|float|list|tuple|set|dict)\(" aida_id/` and
for each hit ask: *is there a guard downstream that this coercion prevents from firing?*
My own sweep found four more, and **all four are yours**:

* `door.py:338` — `required_agreements=tuple(raw.get("required_agreements", ()))`, and
  `__post_init__` repeats `tuple(...)` with no element check. A stored
  `"terms-v1"` becomes seven single-character agreement ids. It fails *closed* (nobody
  satisfies them) so it is not a security hole, but it is silent and it is the same
  construction. Require a sequence of strings and refuse anything else.
* `door.py:341` — `dict(raw.get("accepted_issuers", {}))` coerces a list of pairs into a
  mapping. Same treatment.
* `door.py:420` — `MembershipState(raw.get("state", "active"))` raises a bare `ValueError`
  on a corrupt store record, which is not an `AidaIdError`; every other rejection in this
  package is typed. Wrap it.
* **`trust.py:901` — `score = max(MIN_TRUST, min(MAX_TRUST, int(raw)))`.** `raw` is
  `row.trust + delta` or the caller's `to`, and neither `delta` nor `to` is passed through
  `require_trust`. `int("9")` is 9 and `int(9.9)` is 9, so a string or a float target
  reaches a trust row having bypassed the guard that exists to refuse it. This one **moves
  a trust score**, so it is the same severity class as R-01: guard `delta` and `to` with
  `require_trust`-family checks at the top of `apply`, and let `int()` go.

Report every hit you classified as benign and why.

**Regression test.** Un-xfail `test_a_stored_policy_saying_false_does_not_open_a_card_only_door`.
**I ran it with `--runxfail` and watched it fail** (`a policy that says 'false'
configured a card-only door`). Add `test_a_stored_trust_target_that_is_not_an_integer_is_refused`
for the `trust.py:901` site the sweep turned up.

### C-2 — MINOR. The door builds its deny list with `getattr`, so a rename shortens it (N3)

**File:** `door.py:106–114`.

**Defect.** `_NOT_A_VERDICT` is assembled from a tuple containing
`getattr(Outcome, "UNEVALUATED", None)` filtered for `None`. The comment calls it
scaffolding that "picks it up from `card` as soon as that module declares it (D2)";
`card` declares it, the fallback is dead, and what survives is a construction in which
**the absence of a member silently shortens a deny list.** Rename or move
`Outcome.UNEVALUATED` and the door stops treating an unevaluated card as invalid, with no
import error, no test failure at the door and no warning — an `UNEVALUATED` card falls
through to the ordinary policy path. That is standing rule 1 in attribute form, in the
file the rule was written for.

**Required behaviour.** Reference `Outcome.UNEVALUATED` directly. Delete the `getattr`,
the filter and the comment. An `ImportError` is the alarm.

**Sweep.** See B-4: three `getattr` sites, one is yours, one is Cluster B's, one is a
platform probe in `store.py` that stays. Confirm you checked all three.

**Regression test** (new, `tests_v1/test_door.py`):
`test_the_door_deny_list_contains_every_non_verdict_outcome` — assert
`Outcome.UNEVALUATED in door._NOT_A_VERDICT` and that the tuple's length equals the number
of outcomes that are not `VALID`/`UNHONORED`. It passes today and is the pin; the reviewer's
point is that `test_door.py` currently passes either way. Say so in your report rather than
claiming a red test you did not see.

### C-3 — MAJOR. `set_honor` is the one trust writer E-5 did not lock, and `first_contact` calls it (R-05)

**File:** `trust.py:644–686` (`set_honor`), `:694–749` (`first_contact`), `:611–613`
(`_issuer_lock`).

**Defect.** E-5 put `store.exclusive_lock` around `apply`, `open_row`, `set_label` and
`first_contact`. `set_honor` has the identical read-modify-write shape —
`read_store_file(self.honors_path)` → mutate one key → `write_store_file` — and has no
lock. It is worse than the row case twice over: `honors.json` is **one file every issuer
shares**, so any two concurrent honor decisions collide rather than only two about one
subject; and `first_contact` ends by calling `set_honor` **outside** its own lock, so the
concurrent adoption path E-1 built runs straight into it. `_issuer_lock` exists and locks
`first_contact_path`, which is the wrong file for this purpose.

Measured: 16 threads, 16 distinct issuers → **1 of 16** honors survived on disk while the
decisions journal recorded **16**. At 24 threads: 1 kept, 20 journal rows. The security
shape: an operator revoking a compromised issuer (`set_honor(issuer, "none")`)
concurrently with any other honor decision **lost the revocation in 15 of 40 rounds** —
the issuer stays honored, the journal says it was revoked, and nothing raises. E-5's own
rationale calls that *"worse than either of them being wrong, because it leaves an
operator no way to tell which one to believe."*

**Required behaviour.**

1. `TrustStore._honors_lock()` returns `store.exclusive_lock(self.honors_path)` (E-3).
2. `set_honor` takes it around the read **and** the write. The journal append stays inside
   the lock, so state and audit trail cannot diverge.
3. `first_contact` calls `set_honor` from inside a scope that does not guarantee
   contention — the simplest correct shape is to take `_honors_lock` around the whole of
   `first_contact` (it is a different file from `_issuer_lock`'s, so the two nest without
   deadlock **provided the order is always `_issuer_lock` then `_honors_lock`**; state that
   ordering in a comment and never reverse it).

**Sweep — the class: a read-modify-write of a store file that is not inside
`store.exclusive_lock`.** `grep -n "read_store_file\|write_store_file\|append_store_line\|
exclusive_lock" trust.py door.py issuers.py`. My own sweep found **three** more, all
yours:

* **`door.Door._store` / the refresh path (`door.py:844–849, 893–897`)** — reads a
  `Membership`, mutes or refreshes it, writes it back, with no lock. Two concurrent
  admissions or an admission racing a mute lose one of them. Same shape, lower stakes.
  Lock on `membership_path`.
* **`issuers.IssuerDirectory._check_pin` (`issuers.py:603–653`)** — `_pinned` reads the
  durable pin and `_record_pin` writes it, with the whole rollover decision in between.
  Two processes resolving one issuer concurrently can lose a pin advance. Lock on
  `PinStore.path_for(issuer)`. This interacts with C-4; do them together.
* **`trust.TrustStore._commit` (`trust.py:956–963`)** — currently only ever called inside
  `_row_lock`, which is correct. Assert it rather than trusting it: a docstring line
  saying it is lock-required, and no new caller outside a lock.

Report every writer you classified as not needing a lock and why.

**Regression test.** Un-xfail `test_concurrent_honor_decisions_are_all_recorded`. **I ran
it with `--runxfail` and watched it fail** (15 of 16 decisions lost). Add
`test_concurrent_admissions_do_not_lose_a_membership` for the `door` site the sweep turned
up.

### C-4 — MAJOR. A durable pin persists one key and compares the whole set (R-06)

**File:** `issuers.py:570–653` (`_pinned`, `_record_pin`, `_check_pin`), `:763–791`
(`KeyPin`), `:888–923` (`PinStore`).

**Defect.** `_record_pin` persists exactly one `KeyPin`; `_pinned` restores exactly that
one id (`restored = {stored.key_id}`); `_check_pin` compares `{k.key_id for k in
resolved.keys}` against it. Every key an issuer publishes besides the pinned one therefore
reads as new after a restart, and with no `keychain`, new means `PinAlarm`.

Measured, on an issuer publishing an active key beside a retiring one — **the ordinary
state during any rotation**:

```
process 1 accepted ['298V0-…', 'S8WTQ-…']     durable pin holds 298V0-…
process 2 (same store, restarted) -> PinAlarm: … now presents ['S8WTQ-…'] …
```

D5 makes `PinAlarm` propagate out of `IssuerDirectory.__call__` and therefore out of
`verify_card` step 8 — deliberately, and correctly for a real swap. The consequence here
is that a restarted verifier stops verifying **every** card from that issuer, with an
exception rather than a verdict, at every door and every login. The operator's only exit
is deleting the pin store, which is the silent re-pin the module exists to prevent,
learned as routine. The in-memory-only directory has no such problem, so **passing `pins`
— documented as "durability only; never the check itself" — makes the directory strictly
worse than omitting it**, which inverts the argument's stated contract.

**Required behaviour.** Persist what `_accepted` holds, not a projection of it.
`KeyPin` gains `key_ids: tuple[str, ...]` (E-3); `__post_init__` normalizes it to a sorted
tuple always containing `key_id`; `to_json` always emits it; `from_json` falls back to
`(key_id,)` when it is absent, which is the pre-repair record and the stricter reading.
`_pinned` restores `set(stored.key_ids)`. `_record_pin` writes the current accepted set
alongside the anchor. `key_id` keeps its meaning as the rollover anchor and
`_pin_candidates` is unchanged in intent. Do this inside the lock C-3's sweep adds.

**Sweep — the class: a durable record that persists a projection of the in-memory state a
later comparison uses in full.** For every `to_json` in your three files, ask *what does
the reader reconstruct from it, and is it everything the writer knew?* My own sweep:
`FirstContactRecord` persists one `key_id` and `first_contact` compares one `key_id`
against it — symmetric, correct. `TrustRow` persists `rank` and derives it on read from
`trust`, never comparing the stored one — correct, and deliberately so. `Membership`
round-trips completely. `KeyPin` was the only asymmetric one. Report yours, and check
`ledger.Pin` too even though it is not your file — say what you found, do not edit it.

**Observation to record, not to fix:** `IssuerDirectory.adopt` sets `self._sets[...]`
directly and bypasses `_check_pin` entirely. It has no caller in the package or the suite,
but it is public and documented as *"install a key set resolved by some other route"* —
which is the route the pin exists to close. **Do not delete it and do not quietly change
it in this round.** Add one docstring sentence saying it bypasses the pin and that a
caller using it takes the pin decision itself, and put it in your report.

**Regression test.** Un-xfail `test_a_restarted_directory_does_not_alarm_on_an_unchanged_issuer`.
**I ran it with `--runxfail` and watched it fail** (`PinAlarm` on the second resolve). Add
`test_a_restarted_directory_still_alarms_on_a_swapped_key` — the guard against
over-correcting into "a restart accepts anything", which is the failure mode this fix
invites.

### C-5 — MINOR. The not-laxer rule reaches two of a door's three per-issuer knobs

**File:** `door.py:268–308` (`floor_for`).

**Defect.** The class docstring is unambiguous: *"a per-issuer floor that lowers it is a
configuration error rather than a silently ignored value, because a floor that quietly does
nothing is a trap."* `min_stage` is checked twice (against the door's own value and against
the trust store's) and `min_trust` is checked once — E-4 closed that last round, and the
sibling was left: **`initial_trust` is silently clamped** by
`min(floor.initial_trust or honor.initial_trust, honor.ceiling)`. A door configuring
`IssuerFloor(initial_trust=9)` for a `provisional` issuer gets 2 and is told nothing.

E-4's ruling settled the shape of the answer for this exact class and it should not be
re-litigated per member: **raise, do not silently repair** — *"the docstring's whole point
is that a floor which quietly does nothing is a trap and silently raising it back up is
still quiet."* Silently lowering is the same trap facing the other way.

**Required behaviour.** `floor.initial_trust` above `honor.ceiling` raises `PolicyError`
with the `_NOT_LAXER` rule, naming the door, the locator, the configured value and the
ceiling. `honor.initial_trust` above `honor.ceiling` is **not** an error — that is the
trust store's own row and `IssuerHonor.deliberate_head_start` already records it as an
operator decision — so the clamp stays for that path only, and a comment says which is
which.

**Sweep — the class: a configuration value that is silently repaired instead of refused.**
`grep -nE "min\(|max\(|or self\.|if .* is None else" door.py trust.py issuers.py` and for
each ask whether the quiet answer is a decision an operator would want to know about. My
own sweep: `floor_for`'s three knobs (two correct, one this order); `trust.apply`'s
`min(score, honor.ceiling)` — correct, that is the ceiling doing its job on an earned
score rather than on a configured one; `PlaceRequirement.min_stage or self.min_stage` —
correct, absence means inherit. Report yours.

**Regression test** (new, `tests_v1/test_door.py`):
`test_a_per_issuer_initial_trust_above_the_ceiling_is_refused`. **Watch it fail first** —
today it returns a silently clamped `EffectiveFloor`. Add
`test_a_per_issuer_initial_trust_below_the_ceiling_is_applied`.

---

## Cluster D — `store.py`, `tags.py`, `card.py`, `keys.py`

Owns `id/aida_id/store.py`, `id/aida_id/tags.py`, `id/aida_id/card.py` and
`id/aida_id/keys.py`. **You land first.** E-0 and E-4 are published contracts that
Clusters A, B and C code against; get them exactly right.

### D-1 — MINOR. The lock is published before it is written, and the release can free someone else's (R-07)

**File:** `store.py:248–286` (`create_exclusive`), `:338–350` (`_lock_is_broken`),
`:353–415` (`exclusive_lock`).

**Defect, two halves.**

*The window.* `create_exclusive` publishes the lock name with `O_EXCL` and *then* writes
the holder's record. The module documents the window and mitigates it with
`LOCK_CONFIRM_POLLS = 2`: two consecutive unreadable samples, 20 ms apart, declare the lock
debris, unlink it and retry. **Two consecutive samples is a probability argument, not a
rule.** Nothing bounds how long a thread may sit between the `os.open` and the write — a
GC pause, a page fault, or being descheduled twice on the loaded machine that produced the
contention in the first place. Measured with the window held open rather than raced for:
`['holder in', 'waiter in', 'holder out']` — two writers held one store key at once, the
key `TrustStore.apply`, `TrustStore.open_row` and `LedgerStore.append` all serialize on.

*The release.* When the holder finally leaves, its `finally: _unlink_durably(lock_path)`
removes the **new** holder's lock file, so a third writer enters behind it. The recovery
path compounds the window instead of bounding it.

**Required behaviour**, both halves, and the codebase already contains the right answer for
each:

1. **Do not treat an empty or unreadable lock as debris on poll count alone.** Require its
   mtime to be outside `MINT_GRACE_SECONDS`, exactly as `login._older_than` does for the
   identical "created empty and then written" problem — E-0 lifts that function into
   `store.entry_is_older_than` so there is one copy. `LOCK_CONFIRM_POLLS` stays as a
   secondary condition; it is no longer sufficient on its own.
2. **A holder releases only its own lock.** The record gains a `token`
   (`secrets.token_hex(8)`) that the acquiring call remembers; the `finally` reads the lock
   file and unlinks only when the token matches, and when it cannot read it, it does not
   unlink (the stale-lock path will reclaim it). Best-effort and silent — a release must
   not raise.
3. Prefer removing the window entirely where it is cheap: write the record to a
   uniquely-named file and `os.replace` it into place, or write before the name is
   observable. If you take this route, keep (1) and (2) anyway — they are cheap and they
   are the rule, not the optimization.

**Sweep — the class: a name published before the state that gives it meaning.**
`grep -rn "O_CREAT\|O_EXCL\|create_exclusive\|mkdir(" aida_id/`. My own sweep found four
create-then-write sites, all of which inherit this fix if they route through
`create_exclusive`, plus two that do not: `login.FileNonceStore.mint` (`login.py:510`) and
`receipts.FileDenyList._write` (`receipts.py:694`) each open with `O_CREAT` directly and
write afterwards. Those are Cluster B's, they are the reason R-02 exists, and B-1's grace
covers them — **name the finding in your report so Cluster B and the integrator both see
it**, and do not edit their files.

**Regression test.** Un-xfail `test_a_lock_whose_record_is_not_there_yet_is_not_broken`.
**I ran it with `--runxfail` and watched it fail** (`two writers held one store key at
once: ['holder in', 'waiter in', 'holder out']`). Add
`test_a_stale_lock_is_still_broken_after_the_grace` — the guard against over-correcting
into a lock nothing can reclaim, which would reinstate B-7's permanent denial of service.

### D-2 — MINOR. `signers` is load-bearing on one path and absent on the other twenty (N5)

**Files:** `tags.py:70–86, 289–344`, `keys.py:316–331, 412–419`.

**Defect.** `ledger._check_signer_roles` is real and it bites — narrowing
`TAG_DEVICE_REVOKE.signers` back to its pre-repair value makes the guardian chain fail
immediately, and `test_every_named_signature_role_is_in_its_registry_row` keeps a row and
a call site from drifting. But the column is read in exactly **one** function.
`card.mint` / `verify_card`, `login`, `receipts`, `claim` and `issuers` all reach the
signing bytes through `tags.signing_bytes` — the tag chokepoint holds everywhere — and
none of them asserts that the key role they are using is one the row names. Counted:
nine call sites governed, roughly twenty not.

That is not a live defect (the card and receipt paths each have exactly one signer role,
fixed in code). It is **the same latent condition that produced F3**: a registry column
that is documentation on most paths, until someone adds a second role on one of them and
nothing notices.

**Required behaviour — E-4.** `tags.check_signer(tag, *signers)` raises `PolicyError` when
`signers` is empty or is not a subset of `tags.row(tag).signers`. `keys.verify` and
`SigningKey.sign` take a **required keyword-only** `signer: Signer` and call it before
they build the signing bytes. Every in-package call site passes the role its context
fixes:

| site | tag | `signer` |
|---|---|---|
| `card.sign_binding` / `verify_binding` | `.binding` | `ROOT_KEY` |
| `card.sign_device_attestation` / `verify_device_attestation` | `.device` | `ROOT_KEY` |
| `card.mint` (`:1286`) / `verify_card` (`:1814`) | `.card` | `ISSUER_KEY` |
| `claim.sign_claim` / `verify_claim` | `.claim` | `ROOT_KEY` |
| `claim.sign_offer` / `verify_offer` | `.offer` | `ISSUER_KEY` |
| `login.sign_login` / `verify_login` | `.login` | `DEVICE_KEY` |
| `login.sign_receipt` (`:1359`) / `verify_receipt` (`:1513`) | `.receipt` | `VERIFIER_ISSUER_KEY` |
| `issuers.sign_onion_proof` / `verify_onion_proof` | `.onion_proof` | `ONION_ADDRESS_KEY` |
| `ledger` block `sig` (`:1608`) | `.ledger` / `.keychain` | `ISSUER_KEY` / `PRIOR_ISSUER_KEY` |
| `ledger` checkpoint (`:2181`) | `.checkpoint` / `.keychain_checkpoint` | `ISSUER_KEY` |
| `ledger.detail_conforms` (`:1177`) | per `NamedSignature.signers` | unchanged — it already checks |

The keychain block at `ledger.py:1985` is the "old key signs new" hand-off and takes
`PRIOR_ISSUER_KEY`; the genesis block signs itself and takes `ISSUER_KEY`. **Cluster A
owns the `ledger.py` edits**; you own `tags.py` and `keys.py` and you publish the contract.
`card.py` is yours.

**Do not** add a default. **Do not** make it positional. The whole value of this order is
that a new call site cannot forget it.

**Sweep — the class: registry metadata that is written and not read.** For every member of
`TagRow` and `EventRow`, `grep` for a reader. My own sweep: `TagRow.signers` (this order),
`TagRow.purpose` and `TagRow.section` (documentation by design — say so in a comment so the
next reviewer does not re-raise them), `TagRow.literals` (read by `check_members`),
`TagRow.forbidden` and `.closed` (read by `check_members`), `EventRow.note` (documentation),
`EventRow.exempt` and `.signs` and `.enums` and `.occurred_at` and `.genesis_only` (all read
by `ledger`). Report yours, and say explicitly which members you concluded are
documentation and why that is acceptable for each.

**Regression tests** (new, `tests_v1/test_tags.py`): `test_check_signer_refuses_a_role_the_row_does_not_name`
and `test_check_signer_refuses_an_empty_role_set`. **Watch both fail first** — the function
does not exist. Add, in `tests_v1/test_keys.py`,
`test_signing_without_a_signer_role_is_a_type_error` and
`test_signing_a_card_as_a_device_key_is_refused`; the second is the one that proves the
column governs and it fails today because nothing checks.

### D-3 — the shared expiring-directory sweep (E-0), and it is the deliverable

**File:** `store.py`.

Implement **E-0 exactly**. This is the contract that stops R-02 and R-04 from having two
implementations again, and it is the whole reason `login` got the grace right and
`receipts` did not. Requirements restated so they cannot be traded away:

* `sweep_expiring_directory` **never raises**. Not on a read failure, not on a parse
  failure, not on an `AidaIdError` from a timestamp helper, not on an unlink failure. It
  returns counts.
* An entry whose expiry cannot be determined is **never deleted**. Younger than the grace:
  left alone. Older: **quarantined**, by rename, not removed.
* `keep` is never touched.
* At most `policy.budget` entries per call, resuming across calls, so the amortized cost is
  a constant and the whole directory is still covered.
* `expiry_of` is the caller's hook, so a store can decide expiry from the directory entry
  alone (B-2) or by reading the record (`purge`), and the sweep does not care which.

**Regression tests** (new, `tests_v1/test_store.py`): `test_a_sweep_never_raises_on_a_file_it_cannot_read`,
`test_a_sweep_quarantines_rather_than_deletes_an_unreadable_entry`,
`test_a_sweep_leaves_an_unreadable_entry_younger_than_the_grace`,
`test_a_sweep_examines_at_most_its_budget_and_still_covers_the_directory`. All four are new
and all four fail against a tree with no such function.

### D-4 — MINOR. The key-set age ceiling is one-sided where the card's own is two-sided

**File:** `card.py:1059–1063` (`IssuerKeySet.age_seconds`), `:1770–1790` (step 8).

**Defect.** `age_seconds` returns `duration_seconds(resolved_at, now)`, which is negative
for a `resolved_at` in the future, and step 8's `age > key_set_max_age_seconds` then
passes. The card's own `issued_at` check at step 7 is two-sided. Pre-existing, and the
value is set by the resolver rather than by the document, so it is not attacker-reachable
today — but C-2's round-one finding was also "masked but incidental", and the mask here is
that no resolver in the tree stamps a future time. `IssuerDirectory.adopt` (C-4's
observation) takes a caller-supplied `now`.

**Required behaviour.** Step 8 refuses a key set whose `resolved_at` is more than
`SKEW_SECONDS` in the future, with the step-8 detail naming it. Do **not** make
`resolved_at` required — `test_a_key_set_that_does_not_state_its_age_is_refused` builds one
without it and expects a verdict.

**Sweep — the class: a bound checked on one side where the sibling check is two-sided.**
`grep -n "duration_seconds\|age_seconds\|SKEW" card.py login.py receipts.py ledger.py` and
for each comparison ask what the other side would mean. My own sweep: card step 7
(`issued_at`/`expires_at`) is two-sided; the ledger's `ts`-against-key-window is two-sided
(±5 min, both edges); `receipts` expiry is one-sided by design (a receipt's `issued_at` in
the future is caught by its own claim check — confirm this and say so, or fix it);
`login`'s challenge window is two-sided. Step 8 was the outlier. Report yours.

**Regression test** (new, `tests_v1/test_card.py`):
`test_a_key_set_resolved_in_the_future_is_refused`. **Watch it fail first** — today it
returns `Outcome.VALID`.

---

## What is explicitly NOT changed this round

* **`card.py` step 11 and `login`'s refusal of a card-marked-revoked device stay as they
  are.** `payload.devices[i].revoked_at` is a member the *issuer* writes into the card, and
  it is honoured. That is materially weaker than the ledger primitive Ruling 1 removed — a
  card expires within 90 days, and an issuer that will not mint a card denies service
  anyway — so it is not the primitive the charter forbids. The asymmetry needs one sentence
  in §9 and it is recorded in `PENDING-FIXES.md` P6d addendum 3. **Do not "fix" it into
  consistency with Ruling 1.**
* **No demotion of a `guardians`-authority block to advisory.** Ruling 3 says why, and P6d
  is where the specification is asked to decide.
* **No skew allowance on "the policy in force".** Ruling 3 takes the safe reading; P6d
  addendum 2 carries the question.
* **`IssuerDirectory.adopt` keeps its behaviour** and gains a docstring sentence (C-4).
* **No new ledger event, no eighteenth tag, no new endpoint, no moved literal, no
  regenerated vector.**

---

## Sent to `PENDING-FIXES.md` (specification matters, not code)

P6d gains a round-three addendum recording three things this triage established and cannot
close in code:

1. **The threshold check does not make a guardians block holder-authorized to a third
   party**, and after Ruling 3 the residual has a *price*: one self-minted keypair plus one
   `guardian_policy` block, both writable by the issuer, because §9.5 makes
   `guardian_policy.detail.root_sig` the one declared preimage exception. §9.5 and §12 R13
   must say which of the two readings P6d item 2 offers they take.
2. **`device_revoked`'s `guardians` branch cannot name the policy it exercises.** Its
   member set is `("revoke_stmt", "guardian_sigs")` and §9.6 forbids adding to it, so the
   binding is to chain state where `rebind`'s is to a declared `policy_hash`. That is the
   right answer and the two rows now check different things; if the specification wants
   them symmetric it is a row edit and a version bump, not an implementation choice.
3. **The "in force" boundary and its skew** — restating P6d addendum 2 with the code's
   commitment: highest `policy_seq` with `effective_at <= ts`, inclusive, **no skew**. Both
   Ruling 3 and Ruling 4 now depend on it, so it is load-bearing in two places rather than
   one, and §8.2.1.1's "one window rule" sentence makes the uniform reading defensible. The
   charter should state which, in the sentence that makes P6d item 1 normative.

---

## Integrator notes — call sites that will break

Not orders; a checklist for whoever lands the four branches.

1. **Land `store.py` (E-0, D-1, D-3) first.** Clusters B and C import from it.
2. **Land `tags.py` / `keys.py` (E-4) second**, then fix the ~86 `signer=` sites in
   `tests_v1/` and `demo.py`. Mechanical; do not let a cluster do it piecemeal.
3. `ledger._STATE_RULES` handlers all change shape (E-1). Any out-of-tree caller of a
   private handler does not exist; confirm with `grep -rn "_state_" id/`.
4. `ChainVerdict` gains `guardian_policy` at the end with a default; any test enumerating
   its fields needs updating.
5. `KeyPin` gains `key_ids`; `PinStore` files written by the current code still load, and
   the first load after the upgrade is a one-time false alarm for an issuer publishing more
   than one key. Say so in the release note.
6. `demo.py` builds guardian revocations and rebinds — both now need a `guardian_policy`
   block in force and a real quorum. Expect to edit the demo chain, and **advance the
   policy rather than lowering a threshold to make it pass.**
7. Re-run the v0 suite: `py -m pytest id/identity -q` MUST still report **56 passed**, and
   `git status --porcelain id/identity` MUST be empty.
8. Final gate: `py -m pytest id/tests_v1 -q` — expect **0 xfailed**, all eight markers
   removed, every new regression test green, and the vector harness still at 0 not-PASS.
   Report real counts, not expected ones.

---
---

# Part II — re-triage, 2026-08-06, against charter v1.5

**Authority.** `C:/Users/pirat/Desktop/paper/DECISIONS.md` is now **charter v1.5**, amended
after the round-five re-verification. Part I was written against **v1.4**. Where the two
disagree the charter wins and this Part says so explicitly, per §0.5: *a ruling is not
applied until the text it names has changed and a program says so.*

## 1. Status of the thirteen findings — measured, not read

`py -m pytest id/tests_v1 -q` → **930 passed, 0 failed, 0 skipped, 0 xfailed** in 85.2 s.
Vector harness: **1569 rows, 0 not-PASS, 0 parse warnings**, V0–V26 (V26 is v1.5's public
guardian-policy statement, so the paper's own generator has run at v1.5).

| # | Finding | Order | Status in the tree today |
|---|---|---|---|
| N1 | `guardians` revocation retires on unverified sigs | A-1 | **LANDED, then SUPERSEDED** — quorum + policy-in-force are enforced (`ledger.py:2015-2031`); charter v1.5 now deletes the branch outright. See Ruling 5. |
| N2 | `rebind` proves quorum against its own number | A-2 | **LANDED** — `policy_hash`, `threshold`, `effective_at` and the count all measured against the policy in force (`ledger.py:2222-2245`). Now charter-normative (§9, v1.5). |
| N3 | door's deny list built with `getattr` | C-2 | **LANDED** — `door.py:120` names every member directly; the only surviving `getattr` strings in `door.py` / `login.py` are comments explaining why there is none. |
| N4 | `login` may name a revoked device | A-3 | **LANDED** — `_state_login` (`ledger.py:2038`) rejects, with "never introduced" and "revoked" kept as distinct messages. |
| N5 | `signers` load-bearing on one path only | D-2 | **LANDED** — `check_signer(...)` is called at every signing and verifying site in `card.py`, `claim.py`, `login.py`, `receipts.py`, `issuers.py`; `SigningKey.sign` takes `signer` keyword-only and required. |
| R-01 | `bool()` coercion opens a card-only door | C-1 | **LANDED** — `door.py:421` passes `raw.get("allow_card_only", False)` through uncoerced; `__post_init__` refuses a non-`bool`. |
| R-02 | deny sweep deletes what it cannot read | B-1 | **LANDED** — grace + quarantine; `test_an_unreadable_deny_entry_is_not_deleted_by_the_next_write` green. |
| R-03 | wrong exception family bricks an audience | B-1 | **LANDED** — `receipts.py:658` catches `(OSError, ValueError, KeyError, TypeError, AidaIdError)`, matching the nonce store. |
| R-04 | nonce purge is O(outstanding) per challenge | B-2 | **LANDED** — bounded sweep budget; `test_a_challenge_does_not_read_every_outstanding_nonce` green. |
| R-05 | `set_honor` unlocked | C-3 | **LANDED** — `_set_honor_locked` is lock-required and `first_contact` calls it from inside its own lock. |
| R-06 | durable pin persists one key, compares the set | C-4 | **LANDED** — `test_a_restarted_directory_does_not_alarm_on_an_unchanged_issuer` green. |
| R-07 | lock published before it is written | D-1 | **LANDED** — `test_a_lock_whose_record_is_not_there_yet_is_not_broken` green. |
| R-08 | housekeeping clock is the caller's | B-3 | **LANDED** — `test_one_future_dated_challenge_does_not_cancel_every_other` green. |

**Nothing in Part I is reopened.** Part II exists because the specification moved, and
because the sweep discipline of Rule 0 applies to the charter's own repair as well as to
ours.

---

## Ruling 5 — the `guardians` authority leaves `device_revoked` entirely (supersedes Ruling 3)

### The question

Ruling 3 bound a `guardians`-authority revocation to the policy the chain published, and
that is what the tree does. Charter v1.5 answers the same question differently, and it is
the authority:

* §1: *"Retirement, and the write-once monotonicity of `revoked_at`, are triggered **only**
  by a `device_revoked` block whose `authority` is `root` — narrowed from `root` or
  `guardians` (v1.5)"*.
* §3.1, P6d part 3: *"The `guardians` authority is removed from `device_revoked`
  altogether … the `authority` enum narrows to `{root, issuer}`; `guardian_sigs` leaves the
  `device_revoked` row and survives only where it began, on `rebind`."* The `.device_revoke`
  signer column returns to *root key, or an unrevoked device key other than the target*.
* §9: every site that spells the scope as "`root` or `guardians`" narrows to `root`.

The charter's reason is the one Ruling 3 recorded as its own residual: a `guardians` block's
signatures are verifiable by nobody outside the guardian set, so "holder-authorized" was, to
a third party, a word the issuer wrote. Ruling 3 made the forgery **expensive**; v1.5 makes
it **unreachable**, which is strictly better and costs nothing — no vector, no chain and no
deployment carries a `guardians`-authority revocation. (§3.1 asserts that no *implementation*
carries one either. As of this tree that sentence is false, because Part I built one under
the previous charter; this ruling makes it true rather than asking the charter to soften it.)

### The ruling

**`authority` on `device_revoked` is a closed two-value enum, `{root, issuer}`.** A block
carrying `authority: "guardians"` is invalid — a whitelist failure raised by the row, at the
same place and in the same way as any other value outside a closed set. Device state moves on
`root` alone; `issuer` stays advisory in exactly the sense Ruling 1 fixed. `guardian_sigs` is
not a member of any `device_revoked` conditional branch, so §9.6's whitelist discipline
rejects it on sight, and no `device_revoked` preimage names a guardian role.

### What is rejected, and why

* **Keeping the branch and demoting it to advisory is rejected.** That would silently accept
  a block the specification forbids and then reinterpret it — the fail-soft shape standing
  rule 1 exists to forbid. An authority the charter deleted is an unknown authority, and an
  unknown value in a closed set is a refusal.
* **Keeping the quorum check "in case the charter changes back" is rejected.** Dead
  enforcement on an unreachable branch is exactly the `signers` condition of F3: written,
  never read, and wrong the day someone re-enables the path.
* **Deleting `GuardianPolicy`, `_ChainState.policies` or `policy_in_force` is rejected.**
  They are Ruling 4's machinery and `rebind` still needs every one of them. Only the
  `device_revoked` *caller* goes.
* **Touching `Signer.GUARDIAN_ROOT_KEY` itself, or its rows on `.rebind` and `.cancel`, is
  rejected.** The registry stays at **seventeen tags and three domain labels**; one signer
  column narrows and no count moves (§3.1, v1.5).

---

## Ruling 6 — the policy in force governs, and the class does not stop at `device_revoked`

### Part (a) — Ruling 4 stands, and is now charter-normative

Charter v1.5 §9 states it: *"a `rebind` block is invalid unless a `guardian_policy` block
whose `effective_at` has passed exists at a lower index on the same chain"*, and the block's
`policy_hash` and `threshold` MUST equal that policy block's byte for byte, and
`guardian_sigs` MUST carry at least `threshold` distinct entries. That is what the tree does,
so **no code changes** for Ruling 4. Two notes for the record:

1. The implementation additionally requires `detail["effective_at"]` to equal the policy's.
   The charter requires it of `policy_hash` and `threshold` only. This is **stricter than the
   charter and deliberately kept**: `policy_hash` says *which commitment*, `effective_at` says
   *which publication*, and together they name one block. It cannot reject a conforming chain,
   because the comparison is against the policy the same predicate already selected. Recorded
   here so a later reader does not mistake it for a conformance requirement.
2. `policy_in_force`'s no-skew reading is **no longer a reading**: charter v1.5 §9 rules it —
   *"inclusive at the instant and with no ±5 min tolerance … a tolerance that widens a
   validity window MUST NOT widen a grant of authority."* The docstring saying the question
   *"is not settled by this code"* is now stale. See A-5.

### Part (b) — the class the charter's own fix names one site of

This is Rule 0 applied one level up, and it is the finding of this triage.

Removing the `guardians` branch from `device_revoked` removes **one site** of a class with
**two**. The other is `rebind`, and its outcome is a *superset* of the one that was closed: a
rebind rotates the root key, and §10.5.4 retires every device with it. The construction is
unchanged — guardian public keys are published nowhere, so a verifier verifies **zero** of the
approvals (charter §10, P6d part 4 states exactly this) and can only count them.

**Measured, in this tree, by the suite that ships:**
`test_a_rebind_against_the_policy_in_force_is_accepted` builds
`[SigningKey.generate() for _ in range(3)]` — three keypairs minted inside the test, related
to no guardian — against a published `threshold: 3`, and `verify_chain` returns
`generation == 2`, the new root key, and `devices == {}`. That is the happy path, and it is
also the whole attack.

What v1.5 *did* remove from it is the fabricated policy: with §9.5's preimage exception gone,
`guardian_policy.root_sig` MUST verify under the holder's root key over the seven-member
public statement, so an issuer can no longer mint a `threshold: 1` policy of its own. The
residual is therefore precisely: **on any chain that carries a genuine, holder-signed guardian
policy, the issuer can execute a `rebind` with `threshold` fabricated `{fpr, sig}` entries and
take the identity.** Cost: `threshold` self-minted keypairs. No third party can tell that chain
from a real recovery.

**This is not closable in code and this implementation does not pretend otherwise.** It goes to
`PENDING-FIXES.md` as P6d addendum three, with the specific point that §3.1's sentence *"there
is no residual to state because there is no gap left"* is true of `device_revoked` and false of
the class, and that §12 R13 must not be read as covering `rebind`.

---

## API change declaration (Part II)

Small, and confined to one enum and one registry row. Nothing public changes shape.

```python
# ledger.py
_GUARDIAN_AUTHORITY  = <deleted>
_HOLDER_AUTHORITIES  = <deleted>          # the set had one member left; test == "root"
# device_revoked EventRow:
#   enums["authority"]  : frozenset({"root", "issuer"})            (was three values)
#   conditional         : {"root": (...), "issuer": ("reason",)}   ("guardians" key removed)
#   signs               : ("revoke_sig",)                          (was + "guardian_sigs")

# tags.py
TAG_DEVICE_REVOKE.signers = (Signer.ROOT_KEY, Signer.DEVICE_KEY)   # GUARDIAN_ROOT_KEY drops
# Signer.GUARDIAN_ROOT_KEY itself stays; .rebind and .cancel keep it. 17 tags, unchanged.
```

`GuardianPolicy`, `_ChainState.policies`, `_ChainState.policy_in_force`, `ChainVerdict`,
`_check_guardian_sigs` and every `rebind` path are **unchanged**. `_check_guardian_sigs` keeps
exactly one caller (`_check_rebind`); do not delete it.

Landing order: **`tags.py` (D-5) and `ledger.py` (A-4) go together in one branch** — four edits
in two files, and splitting them leaves the tree with a row that names a role no call site can
produce. A-5 and A-6 are documentation-only and may ride along.

---

## Cluster A — `ledger.py` (Part II)

### A-4 — CRITICAL. Delete the `guardians` authority from `device_revoked` (Ruling 5)

**Defect.** `authority: "guardians"` is still an accepted value that moves device state and
retires an identifier permanently, on signatures the chain gives no third party any means to
verify. Charter v1.5 §1, §3.1 (P6d part 3) and §9 delete the branch.

**Required behaviour.** A `device_revoked` block whose `authority` is `"guardians"` — or any
value outside `{root, issuer}` — is rejected by the row's enum whitelist, before any state
handler runs. A block carrying `guardian_sigs` in `device_revoked.detail` is rejected by
§9.6's member whitelist. `authority: "root"` retires as it does today; `authority: "issuer"`
stays advisory and changes nothing (Ruling 1, unchanged).

**Sites, all in `ledger.py`:**

1. `:105-107` — `_GUARDIAN_AUTHORITY` and `_HOLDER_AUTHORITIES` go. The `_state_device_revoked`
   test becomes `authority != _ROOT_AUTHORITY` → `ChainError`, after the advisory branch returns.
2. `:219-235` — the `device_revoked` `EventRow`: drop the `"guardians"` key from `conditional`,
   drop `guardian_sigs` from `signs`, narrow `enums["authority"]`.
3. `:765-766` — `_check_device_revoked`'s `if "guardian_sigs" in detail:` branch goes; the
   member can no longer be present.
4. `:991-1002` — `_device_revoke_preimages`: the guardian fan-out goes. The function returns
   either the single `revoke_sig` named signature or `()`.
5. `:1955-2035` — `_state_device_revoked`: delete the `authority == _GUARDIAN_AUTHORITY` quorum
   block and rewrite the docstring. **Keep** the `revoked_by` liveness check and **keep**
   Ruling 1's advisory branch verbatim.

**Sweep — the class: a closed set in the code that admits a value the charter's own closed set
does not.** I ran it. Every `frozenset({...})`, `STAGES`, `HONORS` and `EventRow` table in the
package, compared against the charter's registries:

| Code | Value | Charter | Verdict |
|---|---|---|---|
| `_LEDGER_ROWS` | 11 events | §9, closed at eleven | agree |
| `_KEYCHAIN_ROWS` | 3 events | §8.2.3, closed at three | agree |
| `tags._ROWS` | 17 tags | §3.1 / §3.3, seventeen | agree |
| `device_revoked.enums["authority"]` | `{root, guardians, issuer}` | **§1 / §3.1 v1.5: `{root, issuer}`** | **DIVERGES — this order** |
| `rebind_cancelled.actor_class` | `{device, guardian}` | §10.5.3 | agree |
| `_REVOKE_REASONS` | 4 values | §9.5 closed reason set | agree |
| `KEY_STATUSES` / `HONOURED_KEY_STATUSES` | 3 / 2 values | §8 well-known enum | agree |
| `card.STAGES` / `NON_STAGES` | `{verified,real}` / `{guest,local}` | §1 (v1.1) | agree |
| `card.HONORS` | `{full,provisional,none}` | §8 trust store | agree |
| `card.ALGORITHMS`, keychain `alg` | `{ed25519}` | §4 | agree |

**One divergence, and it is this order.** Re-run the sweep after landing; the table is the
disposition file, not a memory.

**Regression tests** (`tests_v1/test_ledger.py`). Watch each fail before the edit:

* `test_a_guardians_authority_revocation_is_no_longer_a_permitted_value` — the existing
  `device_revoked_by_guardians` builder, one block, `pytest.raises(ChainError)` naming the
  enum. **This is the same chain that passes today**, so it is red before and green after,
  which is the only proof that matters.
* `test_a_device_revoked_block_may_not_carry_guardian_sigs` — `authority: "root"` with a
  well-formed `guardian_sigs` array alongside `revoke_sig` → `ChainError` from the member
  whitelist.
* `test_the_device_revoke_row_no_longer_names_the_guardian_role` — replaces
  `test_the_device_revoke_row_names_the_guardian_role` at `:2214`.
* **Convert, do not delete**, the six Ruling-3 quorum tests at `:2521-2600`. Each becomes an
  assertion that the block is refused for the *authority*, not for the quorum. Deleting them
  would erase the record that this branch once existed and was once reachable.
* `test_a_holder_authority_revocation_still_retires_the_identifier` and
  `test_an_issuer_authority_revocation_leaves_the_device_active` MUST still pass untouched —
  they are the pair that stops this becoming an over-correction.

### A-5 — DOC. Two docstrings claim the charter has not ruled when it has

**Defect.** `policy_in_force` (`:1857-1873`) says the no-skew boundary *"is a reading and not a
derivation"* and *"is not settled by this code"*; charter v1.5 §9 settles it in terms.
`_state_device_revoked`'s docstring recites Ruling 3 and `{root, guardians}`.

**Required behaviour.** Both cite charter v1.5 §9 and state the rule as ruled, keeping the
*reasoning* (a tolerance that widens a validity window MUST NOT widen a grant of authority)
because it is now the charter's reasoning too.

**Sweep — the class: a comment that describes a specification question the charter has since
answered.** `grep -rn "PENDING-FIXES\|not settled\|is a reading\|v1.4" id/aida_id/` and check
each hit against `DECISIONS.md` as it stands today. Report every hit and its disposition; a
stale "the specification has not decided" comment is how an implementation keeps enforcing a
superseded rule with a clean conscience.

**Regression test.** None — documentation. Do not invent one.

### A-6 — DOC. No docstring, message or test may claim a guardian quorum is verifiable

**Defect.** Charter §10 (P6d part 4) fixes the only sentence that may be made: a third party
can verify the policy in force and can confirm that at least `threshold` structurally
well-formed, distinct entries are present, and **cannot verify that those entries came from the
committed set**. `_state_rebind` and `_check_rebind` must not read as more.

**Required behaviour.** Every guardian signature stays reported in `ChainVerdict.unverified`
(it does today, measured). Docstrings say "counted, not verified" and say why.

**Sweep — the class: a claim in the code about what a reader of the chain can establish.**
`grep -rn "third party\|verifiable\|proves" id/aida_id/*.py`, and for each hit ask whether the
tree can actually perform the check named. Report the count.

**Regression test.** `test_the_published_guardian_signatures_are_unverified_without_their_keys`
already exists (`test_ledger.py:1459`) and MUST keep passing after A-4.

---

## Cluster B — `receipts.py`, `login.py` (Part II)

**No open orders.** B-1 … B-4 landed and are green. Recorded so the next round does not
re-derive it:

* `receipts.FileDenyList._sweep` / `purge` now carry both the mtime grace and `AidaIdError` in
  the except tuple, so they and `login.FileNonceStore.purge` agree — the divergence R-02 / R-03
  turned on is gone.
* The bounded sweep budget closes R-04 on the anonymous path.

**Sweep — the class, re-run and reported:** every automatic directory sweep in the package
(`grep -rn "def _sweep\|def purge" id/aida_id/`) must satisfy three properties — bounded work
per call, a grace before deleting an unparseable entry, and an except tuple that includes
`AidaIdError`. Both stores satisfy all three today. **No third sweep exists**; if a cluster
adds one, it inherits all three or it is not landed.

---

## Cluster C — `door.py`, `trust.py`, `issuers.py` (Part II)

**No open orders.** C-1 … C-5 landed and are green. Two things are deliberately left alone,
restated here because each looks like a defect to a fresh reader:

* **`IssuerDirectory.adopt` still bypasses `_check_pin`.** It has no caller in the package or
  the suite. Part I ruled it documented rather than removed; that stands.
* **`card.py` step 11 still honours an issuer-written `payload.devices[i].revoked_at`.** Part
  I's "NOT changed" section gives the reasoning and P6d addendum 3 carries the specification
  sentence. **Do not "fix" it into consistency with Ruling 1.**

**Sweep — the class that produced R-01, re-run and reported:** every `from_json` / parser in the
package, checked for a coercion that runs *before* a type guard.
`grep -rn "bool(\|int(\|str(\|float(" id/aida_id/*.py`, read each hit that sits inside a parser.
Today every configuration member reaches its dataclass uncoerced and `__post_init__` refuses the
wrong type — `allow_card_only`, `min_trust`, `min_stage`, `audience`, `accepted_issuers`,
`IssuerFloor`, `purge_every` (which additionally refuses `bool`, because `bool` is an `int`).
**Nothing outstanding.** Re-run it: this is the class whose one exception was the member that
switched off proof of possession.

---

## Cluster D — `store.py`, `tags.py`, `card.py` (Part II)

### D-5 — CRITICAL (with A-4). The `.device_revoke` signer column returns to two roles

**Defect.** `tags.py:147-152` lists
`signers=(Signer.ROOT_KEY, Signer.DEVICE_KEY, Signer.GUARDIAN_ROOT_KEY)`. Charter v1.5 §3.1
returns the column to *root key, or an unrevoked device key other than the target*. Left as is
after A-4, the registry would name a role no conforming block can carry — the F3 condition (a
row and its call sites disagreeing) reintroduced from the other side.

**Required behaviour.** `TAG_DEVICE_REVOKE.signers == (Signer.ROOT_KEY, Signer.DEVICE_KEY)`.
`Signer.GUARDIAN_ROOT_KEY` remains in the enum and on `.rebind` and `.cancel`. The registry
still reports **seventeen tags and three domain labels** and no published count moves.

**Sweep — the class: registry metadata that no longer matches the charter row it copies.** Walk
all seventeen rows against §3.1's table — signer column, signed object, `aida-id.v1.` prefix —
and report the walk. I ran it: `.device_revoke` is the only row that diverges under v1.5.
`.guardians` correctly carries `ROOT_KEY` and its object is the seven-member public statement
(v1.5's split), `.rebind` correctly carries `(GUARDIAN_ROOT_KEY, NEW_ROOT_KEY)`, `.cancel`
correctly carries `(DEVICE_KEY, GUARDIAN_ROOT_KEY)`.

**Regression test** (`tests_v1/test_tags.py`):
`test_the_device_revoke_row_names_only_the_root_and_device_roles` — asserts the tuple exactly,
and asserts `Signer.GUARDIAN_ROOT_KEY` is still named by `.rebind` and `.cancel`, so an
over-broad edit fails too. Watch it fail first: it is red against the tree today.

### D-6 — no other order

`store.py` (D-1, D-3) and `card.py` are unchanged in Part II. The lock's write-then-publish
repair and the shared expiring-directory sweep landed and are green.

---

## What is explicitly NOT changed in Part II

* **No new ledger event, no eighteenth tag, no new endpoint.** One enum narrows and one signer
  column narrows; every published count stays where it is.
* **No vector regenerated and no literal moved.** The published chain carries
  `authority: "root"` only (checked: `VECTORS.md` has exactly one `"authority"` occurrence and
  its value is `"root"`), so A-4 moves no byte of the paper.
* **No change to `rebind`.** Ruling 4's checks are correct and now charter-normative; the
  residual on that path is a specification matter, not a code one.
* **No demotion, no fallback, no "accept but ignore".** A deleted authority is an unknown
  authority, and an unknown value in a closed set is a refusal.
* **`id/identity/` is untouched.** The v0 suite stays at **56 passed**.

---

## Sent to `PENDING-FIXES.md` (Part II — specification matters)

**P6d addendum three**, two items. The first is the reason this Part exists; the second is a
Part I item that this file recorded as *sent* and `PENDING-FIXES.md` never *received* — the
card's issuer-written `revoked_at` asymmetry, promised there as "addendum 3" and absent until
now. A ruling recorded in a working file and not carried is not applied (§0.5, v1.4), and that
applies to ours as much as to the charter's.

**Removing `guardians` from `device_revoked` closes one site of a two-site class, and §3.1 says
it closed the class.** The sentence *"there is no residual to state because there is no gap
left"* is true of `device_revoked` and false of `rebind`, where the identical unverifiable
quorum survives and reaches a **superset** of the outcome that was closed — §10.5.4 retires
every device with the old root. v1.5's removal of §9.5's preimage exception genuinely raises the
bar (an issuer can no longer forge the policy, because `root_sig` must now verify under the
holder's root key), so the attack is confined to chains that carry a genuine holder-signed
guardian policy — but on any such chain, `threshold` self-minted keypairs execute a `rebind` no
third party can distinguish from a real recovery. Measured in the reference implementation's own
passing suite: `test_a_rebind_against_the_policy_in_force_is_accepted` uses three freshly
generated keys against a published `threshold: 3` and takes the identity.

§12 R13's bound must therefore not be read as covering `rebind`, and §10's P6d part 4 sentence —
which is exactly right about what a third party can and cannot verify — should be the sentence
§3.1 defers to, in place of a claim that the gap is gone.

---

## Integrator notes (Part II)

1. One branch: `ledger.py` + `tags.py` (A-4, D-5), documentation (A-5, A-6) riding along.
2. `tests_v1/test_ledger.py` holds the only builder of a guardians revocation
   (`device_revoked_by_guardians`, `:1763`) and nine call sites (`:2086`, `:2234`,
   `:2521-2600`). **Keep the builder** — it is now a MUST-REJECT fixture.
3. `demo.py` builds no guardians revocation (checked); its `"method": "guardians"` is a `rebind`
   member and is untouched.
4. Gate: `py -m pytest id/tests_v1 -q` → report real counts (930 is today's baseline; the number
   moves as tests convert). `py -m pytest id/identity -q` → **56 passed**, and
   `git status --porcelain id/identity` empty.
5. Say in the report what each sweep found, including "nothing else". A sweep with no reported
   result did not happen.
