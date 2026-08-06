# AIDA-ID v1 reference implementation — adversarial spec-conformance review

**Scope.** `id/aida_id/*.py` (21 modules) and `id/tests_v1/*.py` (18 files), read against
`paper/DECISIONS.md` charter **v1.3** and `paper/FIXES-2.md` (round-two rulings).
**Method.** Rule-by-rule: for each charter MUST, find the code that enforces it or prove it
unenforced; every negative claim below was confirmed by running the code, not by reading it.

**Suite as it stands:** `py -m pytest tests_v1 -q` → **734 passed, 0 failed, 0 skipped, 0 errors**
in 11.5 s. Vector set loaded from `C:/Users/pirat/Desktop/paper/VECTORS.md`: 26 numbered
(V0–V25), 5 variants, 17 sub-parts, 31 index rows, generator report 1430 rows / 0 not PASS,
0 parse warnings.

**Verdict: blocking issues.** One charter MUST NOT is violated outright, and three more MUSTs
are enforced only partly. Nothing here is a cryptographic error — the primitives, the
canonicalization, the tag chokepoint and the ordered procedures are sound. Everything below is
a *policy* rule the code does not carry, and each one has the same shape: the rule is written
in a docstring and never evaluated.

---

## 1. What holds

These were checked adversarially and hold.

| Charter rule | Where enforced |
|---|---|
| Registry complete: 17 signature tags + 3 domain labels | `tags.py:97–285`; `test_tags.py` |
| No signature without a tag; no raw-bytes signing route | `keys.SigningKey.sign` → `tags.signing_bytes` only; `keys.verify` likewise. There is no other entry point in the package. |
| Unattributable tag refused | `tags.row()` raises `PolicyError` |
| Closed member sets, exactly (extra **and** missing both named) | `tags.check_members:300–338`; the card is the one `closed=False` row and additionally forbids `signature` in its signing input |
| Canonical-in / normalize-out | `card.require_ain/require_fingerprint`, `timefmt.require_canonical_ts`, `claim.require_canonical_code`, `ledger._ain_value/_ts/_fingerprint` — each computes the canonical form, compares byte-for-byte, and **rejects** rather than repairing. §7.5's `response.ain` (the round-two C1 defect) is correct: `login._require_response` → `login_object` → `require_ain`, no normalization anywhere on the login path. |
| Integers only, IEEE-754 safe range, no floats/NaN | `jcs._check:49–79`; `card.parse_document` sets `parse_float`/`parse_constant` to raisers and rejects duplicate members |
| One timestamp profile (RFC 3339 UTC `Z`, second precision) | `timefmt._PATTERN`; a single `within_window` implementing the v1.3 `nb − skew ≤ ts < na + skew` predicate, shared by the well-known doc, the keychain and the ledger |
| Device `id` **is** the fingerprint of its own `sign_key` | recomputed in three independent places: `card.DeviceEntry._id_is_the_fingerprint`, `card.verify_card` step 11, `ledger._check_device_added` |
| `bound_at` REQUIRED, `bound_at ≤ issued_at`, 90-day ceiling | `card.PAYLOAD_MEMBERS`, `check_lifetime:483–511` (30 days returned as advisory, not rejection) |
| Verification order, key resolution **before** signature | `card.STEPS` 1–13; step 8 issuer key, step 9 envelope, step 13 trust store terminal; `verify_card` aborts at first failure and records every unreached step as SKIPPED |
| Raw document is the signed document | `card.signed_region` raises on a `BaseModel`; `mint` refuses model-shaped device entries |
| Freshness genuinely required for login | `login.verify_response:882–887` **raises** when `freshness is None` — not a skip, not a default |
| Trust never readable from a card | `card.FORBIDDEN_MEMBERS` × `walk_members` — every nesting level, ASCII-case-folded, including `display_name`/`username` as unregistered extensions; `trust.require_ain` refuses a mapping outright ("a trust lookup takes an issuer and an AIN, never a card") |
| Receipt: 9 claims all REQUIRED, closed set, ≤24 h, rank derived from trust, one spelling | `receipts.check_claims`, `decode_receipt` re-canonicalizes before the signature is considered |
| Key selection by request context, never token content | `login.verify_receipt` takes **one** `key`, not a set |
| Ledger blocks carry `issuer_key_id`; selection by identifier, never trial | `ledger.KeySet.select/check` + `_select_signing_key`; revoked → refuse; `ts` outside window → refuse |
| Detail rows carry complete preimages, rebuilt from the block alone | `reconstruct_preimages:842–1009` consults nothing outside the block; `guardian_policy.root_sig` is the single declared `exempt` |
| Genesis predicate structural, `self_signed` checked not trusted | `_check_genesis:1477–1518` — `(i==0) == (prev_hash == "0"×64)`, plus event / `self_signed` / `issuer_key_id == FPR(public_key)` / signature under `detail.public_key` |
| Default deny when a store **is** supplied | `card.verify_card:1804` (`trust_store.get(issuer, IssuerPolicy())` → honor `none` → UNHONORED); `trust.TrustStore.honor` treats an absent key and explicit `"none"` identically |
| Onion proof is a signature, never a fetch | `issuers.verify_onion_proof` extracts the key from the address; the audited fetch form is absent from the package |
| No HMAC fallback anywhere | `keys.py` imports `cryptography` unguarded; a missing/unreadable key raises |

---

## 2. Findings

### F1 — CRITICAL. An issuer-authority device revocation is not advisory; it is total.

**`id/aida_id/ledger.py:1569–1580` (`_advance_state`)**

Charter §9: *"An issuer-authorized device revocation is advisory only. … When `issuer`, the block
MUST carry a machine-readable `reason` … and a verifier MUST treat it as advisory — it MAY demand
a fresh login from another device, **it MUST NOT by itself invalidate a device**. Otherwise a
malicious issuer has a conforming total-lockout primitive."*

`_advance_state` branches on `row.event == "device_revoked"` and never reads `detail["authority"]`.
All three authorities take the identical path: `revoked_at` is set, the device drops out of
`ChainVerdict.active_devices`, and the id enters `retired_device_ids`, which makes re-adding it
permanently impossible ("a revoked device identifier can never be re-added"). The word *advisory*
appears in the codebase exactly once — as a `note=` string on the `EventRow` (`ledger.py:204`) —
and is never evaluated. `grep -rn "authority" aida_id/*.py` returns no consumer.

Observed:

```
PROBE1 issuer-authority revoke -> active_devices: () | revoked flag: True
PROBE1b re-add refused: ChainError | block 3: GYHFN-… was revoked and MUST NOT be re-added
```

A chain carrying `{"authority": "issuer", "reason": "operational"}` and no holder signature at all
permanently removes a device from every verifier's view of the identity. That is precisely the
primitive the charter names and forbids.

**No test exercises `authority: "issuer"` or `authority: "guardians"`** — `grep -rn "authority"
tests_v1/` finds two hits, both `"root"`. The branch is reachable, schema-valid, and untested.

**Fix.** `_advance_state` must read `detail["authority"]`. For `issuer`, record the assertion
(e.g. a separate `advisory_revocations` map on `ChainVerdict`) and leave `devices` and
`retired_device_ids` untouched; only `root` and `guardians` may move device state. Add a test that
a device carrying an issuer-authority revocation is still in `active_devices` and can still be
re-added.

---

### F2 — MAJOR. A revoked device key can authorize the revocation of every other device.

**`id/aida_id/ledger.py:691–718` (`_check_device_revoked`), `:904–931`
(`_device_revoked_preimages`), `:1034–1041` (`HolderKeys.resolve`)**

Charter §3.1, `.device_revoke` row: signer is *"root key, **or an unrevoked device key other than
the target**"*.

The only signer constraint implemented is `detail.get("revoked_by") == detail["device_id"]` — the
target cannot revoke itself. Nothing checks that `revoked_by` names a device that is still
unrevoked at that index. `HolderKeys.by_fingerprint` accumulates every key the chain has ever
introduced and never forgets one when its device is revoked, so `resolve()` happily returns the
signing key of a device revoked ten blocks earlier and the signature verifies.

Observed (`device 1` revoked at index 3, then used at index 4 to revoke `device 2`):

```
PROBE5 revocation authorized by an ALREADY-REVOKED device: ACCEPTED ()
```

This matters exactly where revocation matters: an attacker who captured one device key and had it
revoked retains a working authority to walk the rest of the device set off the chain.

**Fix.** In `detail_conforms`/`_advance_state`, when `role == "root_or_device"` and `key_id` is not
the live root fingerprint, require that `key_id` names a device present in `devices` and not
revoked. Add a negative test.

---

### F3 — MAJOR. `TagRow.signers` is dead metadata, and one row already contradicts it.

**`id/aida_id/tags.py:75,138` and `id/aida_id/ledger.py:193–198`**

`grep -rn "signers" aida_id/ tests_v1/` shows `signers` is written 18 times in `tags.py`, read
nowhere in the package, and asserted only as *non-empty* in `test_tags.py:55`. The half of every
registry row that says *who may sign this* is documentation.

It is not harmless. `tags.REGISTRY["aida-id.v1.device_revoke"].signers` is
`(ROOT_KEY, DEVICE_KEY)`, but `ledger.EVENTS["device_revoked"].conditional["guardians"]` mints
`{revoke_stmt, guardian_sigs}` and `_device_revoked_preimages` verifies those as `.device_revoke`
signatures under `role="guardian"`. So the implementation accepts, as conforming, a signature by a
signer its own registry row does not name:

```
PROBE4 registry signers .device_revoke: ['root key', 'device key']
       ledger device_revoked conditional: {'root': (…), 'guardians': ('revoke_stmt','guardian_sigs'), 'issuer': ('reason',)}
PROBE4 guardian-signed .device_revoke ACCEPTED. unverified: ()
```

The underlying charter gap is real — `FIXES-2` E18 makes "the guardian signatures REQUIRED when
`authority` is `guardians`" without naming a tag, and §3.1's `.device_revoke` row names no
guardian signer. The implementation resolved that silently by widening a closed row.

**Fix.** Either add `GUARDIAN_ROOT_KEY` to the `.device_revoke` row (and raise it as an errata
against §3.1), or give the guardians path its own registered tag. Separately, make `signers`
load-bearing: have `NamedSignature` carry the expected `Signer` role and assert it is in
`row(tag).signers` before verification, so a row and a call site can never drift again.

---

### F4 — MAJOR. `unresolved_recoveries` drops the maturity condition, so the §9.11 predicate is not the one implemented.

**`id/aida_id/ledger.py:1334–1352`**

Charter §10 / `FIXES-2` C2 / §12.3 R13 define it once and identically: *"an **unresolved recovery**
is a `rebind_requested` with no `rebind` and no `rebind_cancelled` bearing the same `recovery_id`
at any later index, **once `expires_at + 72 h + skew` has passed**."*

The implementation takes no clock — `(blocks)` is its entire signature — and returns every
`recovery_id` that is merely open. `detail["expires_at"]` is read into `opened[...]` and then never
used. A recovery requested one second ago, well inside its approval window, is reported as
unresolved:

```
PROBE2 unresolved_recoveries (approval window still OPEN, nothing matured): ('R1R1R1R1R1R1R1R1',)
       signature: (blocks: 'Sequence[Mapping[str, Any]]') -> 'tuple[str, ...]'
```

This is the one thing §12.3 R13 claims a third party can see about issuer-side denial, so an
over-reporting predicate is not a rounding error: it converts every in-flight recovery into an
alarm and trains an operator to ignore the signal.

The existing test (`test_ledger.py:1531`,
`test_the_published_chain_leaves_no_recovery_unresolved`) passes for the right reason on the
published chain — every recovery there resolves — but it cannot detect this defect, because the
defect only shows on an *open* recovery.

**Fix.** `unresolved_recoveries(blocks, *, now, delay_seconds=72*3600, tolerance_seconds=SKEW_SECONDS)`;
report a `recovery_id` only when `now > expires_at + delay + skew`. Add a test with an open,
immature recovery asserting the empty tuple.

---

### F5 — MAJOR. A key set that does not say when it was resolved is honored on a warning.

**`id/aida_id/card.py:1682–1694` (step 8)**

Charter §8: *"Key sets go stale and MUST be re-resolved. A verifier MUST NOT honour a card whose
issuer key set it last resolved more than 24 hours ago"*, alongside *"fetch failure is fail-closed,
never a stale-cache fallback."*

`IssuerKeySet.resolved_at` defaults to `None`. When it is `None`, `age` is `None` and step 8 appends
a `warnings` entry and **passes**:

```
PROBE3 key set with no resolved_at -> valid | step8: passed | warnings: 1
```

A verifier that cannot establish the set is fresh has not established it is fresh; the charter's
fail-closed posture makes that a rejection, not a note. The counter-argument — that an onion key set
has no meaningful resolution age — is right, and is the reason for the exemption below rather than a
reason to keep the warning.

`test_card.py:428` covers only the explicit >24 h case. The `resolved_at=None` case is untested, and
it is the case the test-suite fixtures and `demo.py` themselves construct.

**Fix.** In step 8, fail closed on `age is None` unless `is_onion_issuer(issuer)` (where the address
*is* the key and no resolution happened). Keep `IssuerDirectory.resolve`, which already always stamps
`resolved_at`.

---

### F6 — MAJOR. Per-audience issuer binding on a receipt is opt-in.

**`id/aida_id/login.py:1272, 1303`**

Charter §7: *"A consumer MUST also bind the accepted `issuer` values per audience."*

`verify_receipt(..., accepted_issuers: Sequence[str] | None = None)` and
`if accepted_issuers is not None and claims["issuer"] not in …`. Omit the argument and the check
does not run: any card issuer's receipt is accepted at that audience, which is reputation
laundering through the receipt instead of through the card.

The module knows how to make a MUST a MUST — `verify_response` **raises** on a missing `freshness`
source and says why. The same treatment was available here and was not applied.
`test_login.py:771` covers the case where the list *is* supplied.

**Fix.** Make `accepted_issuers` required (raise `PolicyError` when absent), matching
`verify_response`'s handling of `freshness`.

---

### F7 — MINOR. The door normalizes an AIN taken from inside a signed card.

**`id/aida_id/door.py:63` (import) and `:457` (`check_admission`)**

`door.py` imports `require_issuer`, `require_stage`, `stage_at_least`, `stage_rank` from
`card` — the strict, rejecting family — and imports **`require_ain` from `trust`**, which is the
*normalizing* one:

```python
# trust.py:119-141 — "This is the normalize-out side of the rule"
canonical = ain_mod.normalize(value)      # repairs
...
return canonical
```

`check_admission` then applies it to a member of the signed card:

```python
subject_ain = require_ain(verification.ain or payload.get("ain"))
```

This is exactly the construction §2 forbids — *"a verifier MUST NOT normalize a value inside a
signed object into validity"* — and it is the same shape as the round-two C1 defect on §7.5. It is
currently **masked**: `verify_card` step 5 already rejected a non-canonical AIN, so by the time the
door reads it the value is canonical. But the masking is incidental (`verify_for` passes a
caller-supplied `CardVerification` through untouched), the import is inconsistent with every other
`require_*` in the same file, and the one member given normalize-out treatment is the one the
charter singles out. Fix by importing `require_ain` from `card` in `door.py`.

---

### F8 — MINOR. Two chain-level recovery invariants are unenforced.

**`id/aida_id/ledger.py:1530–1617` (`_advance_state` has no `guardian_policy` or
`rebind_cancelled` branch)**

* Charter §10: *"an issuer … MUST reject publication of a policy whose `policy_seq` is not greater
  than the current one."* A chain carrying `policy_seq: 5` followed by `policy_seq: 2` verifies.
* A `rebind_cancelled` naming a `recovery_id` that no `rebind_requested` ever opened verifies.

```
PROBE6 policy_seq 5 then 2 on one chain: ACCEPTED
PROBE7 rebind_cancelled with no matching rebind_requested: ACCEPTED
```

Both are issuer-side rules in the charter's wording, but both are checkable by a third party from
the chain alone, which is the standard `verify_chain` holds itself to elsewhere (`generation`
advances by exactly one; a `device_revoked` names a device a `device_added` introduced; only block 0
carries `binding`). Track `policy_seq` and open `recovery_id`s in `_advance_state`.

Related and smaller: the charter's device-veto constraints (*"a device whose attestation was added
**after** `requested_at` MUST NOT veto"*, and a revoked device signs nothing) are not applied to
`rebind_cancelled.actor_fpr` — same root cause as F2, `HolderKeys` never forgets a key.

---

### F9 — MINOR (caller hazard, not a rule breach). `verify_card(trust_store=None)` returns `VALID`.

**`id/aida_id/card.py:1800–1803`**

Default deny is correctly implemented *given a store*. With no store, step 13 is recorded SKIPPED
("no issuer trust store was consulted; the card carries no authority") and the outcome is `VALID`,
so `result.ok` is true for a card from an issuer nobody honors. Every in-tree caller
(`door.verify_for`, `login.verify_response`) passes a store, and the skip is visible on the result,
so this is a documented hazard rather than a violated MUST — but it is the same shape as F5 and F6:
an omitted argument silently removes a check. Consider requiring the store, or naming the outcome
distinguishably (e.g. `VALID_UNSCOPED`).

---

## 3. The tests

**Does any test assert a behaviour the charter forbids?** No. I read every test name in all 18
files and the bodies of the card, login, ledger, trust, door and end-to-end suites. The negatives
are genuine negatives (`pytest.raises`, `result.failure.step == N`, `Outcome.INVALID`
vs `Outcome.UNHONORED` kept distinguishable), the vector tests recompute rather than restate, and
`test_vectors_smoke.py:224/235/242` even asserts that the *skip machinery itself* fires when a
vector is missing — a nice touch that closes the "a skip masquerading as a pass" hole from inside.

**Does any test pass for the wrong reason?**

* **No skip fired.** The run reports `734 passed` with no skipped count; all 30-odd
  `pytest.skip` sites are guarded on a vector or sub-part being absent, and the vector file is
  present and complete (0 not-PASS rows in the generator report). So none of them masked anything
  on this run. They *would* mask silently on a machine without `VECTORS.md` — the run header names
  the file, which is the right mitigation, but a CI gate asserting `published.path is not None`
  would be better than a header line.
* **No fixture bypasses verification.** `conftest.store_root` is autouse and only isolates the
  filesystem; the vector fixtures are read-only parses. The `Chain`/`Lifecycle` fixtures build real
  signed material with real keys and the assertions run the real `verify_chain`/`verify_card`.
* `test_the_published_chain_leaves_no_recovery_unresolved` (`test_ledger.py:1531`) passes for a
  true reason but cannot detect **F4**, because the published chain has no open recovery.

**Coverage gaps that correspond one-to-one with the findings above** — each of these is a branch
that exists, is schema-valid, is reachable, and has no test:

1. `device_revoked` with `authority: "issuer"` (F1) — no test anywhere.
2. `device_revoked` with `authority: "guardians"` (F3) — no test anywhere.
3. A `revoke_sig` by an already-revoked device (F2).
4. `IssuerKeySet` with `resolved_at=None` at step 8 (F5).
5. `unresolved_recoveries` against an open, immature recovery (F4).
6. `verify_receipt` with `accepted_issuers` omitted (F6).
7. Any assertion that `TagRow.signers` constrains anything (F3).

---

## 4. Summary

The cryptographic core, the canonicalization, the tag chokepoint, the closed member sets, the two
ordered verification procedures and the ledger's preimage reconstruction are conformant and, in
several places, stricter than the charter requires. The defects are concentrated in one place and
share one cause: **rules that were written as prose in a docstring and never turned into a
predicate.** `authority` is a whitelisted enum with no consumer; `signers` is a dataclass field with
no reader; "advisory" is a `note=`; the 72-hour maturity clause is a comment. Three of the four
majors would be closed by the discipline the charter itself adopted in §0.4 for the manuscript — a
rule that is not executed is not a rule.

Two of these (F1, F2) change what an adversary can do to a live identity and should block.
