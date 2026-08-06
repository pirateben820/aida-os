# FIX-ORDERS — AIDA-ID v1 reference implementation, repair round 1

**Authority.** `C:/Users/pirat/Desktop/paper/DECISIONS.md` (charter v1.3) is the
specification. `docs/pim/review-v1-conformance.md` (F1–F9) and
`docs/pim/review-v1-security.md` (F-01–F-15) are the findings. **This file wins over
your own judgement on anything it covers.** Where it is silent, the charter wins.

**Baseline, measured 2026-08-05 before any repair:**
`py -m pytest id/tests_v1 -q` → **734 passed, 15 xfailed** in 13.3 s.
The fifteen `xfail(strict=True)` tests live in `id/tests_v1/test_security_findings.py`.
**Their bodies are normative.** They were written by the reviewer, they call the
functions with the exact argument shapes the fix has to accept, and several of them
would fail with a `TypeError` if you made a parameter hard-required. Read the test that
names your finding *before* you change a signature. When your fix lands, delete that
test's `@pytest.mark.xfail(...)` decorator and leave the body alone.

**Standing rules, restated because findings exist for each of them being bent:**

1. **An omitted argument MUST NOT silently remove a check.** Fail closed, always. Three
   findings are this one shape (absent trust store, absent `resolved_at`, absent
   accepted-issuer set) and each yielded a PASS. This is v0's silent-downgrade defect
   reappearing in the code written to eliminate it.
2. Real Ed25519 only. No fallbacks, no dev mode.
3. Every signature goes through `tags.py`. Closed member sets are enforced.
4. Canonical-in, normalize-out: never normalize a value that sits inside a signed object.
5. No hardcoded paths. No hardcoded vector literals in code or tests.
6. **Do NOT touch anything under `id/identity/`.** The v0 suite stays at 56 passing.

**Fail closed by outcome, not by exception.** `verify_card` and `verify_response` are
reporting procedures: they return a verdict for every input and raise only on a
programming error. A missing policy input therefore produces a **non-ok outcome**, not a
`TypeError` and not a `PolicyError`. Functions that are not procedures (`verify_receipt`,
`mint`, `floor_for`) raise. Both are fail-closed; do not convert one into the other.

---

## Ruling 1 — `device_revoked` with `authority: "issuer"` is advisory, and is not a state change

### The question

The `device_revoked` event row carries `authority ∈ {root, guardians, issuer}` and the
note *"an issuer-authorized revocation is advisory only"* (`ledger.py:204`).
`_advance_state` (`ledger.py:1569–1580`) never reads `authority`. All three authorities
take the identical path: `revoked_at` is set, the device drops out of
`ChainVerdict.active_devices`, and the identifier enters `retired_device_ids`, which makes
re-adding it permanently impossible. The device identifier **is** the §4.11 fingerprint of
its own `sign_key`, so the holder can never re-attest that key — with a valid root
signature or without one.

### The ruling

**A `device_revoked` block with `authority: "issuer"` MUST NOT change device state.** A
conforming verifier:

* leaves the device in `ChainVerdict.devices` with `revoked_at` **unset**, so it stays in
  `active_devices`;
* does **not** add the identifier to `retired_device_ids`, so a later holder-authorized
  `device_added` re-attesting that same key is accepted;
* **records the assertion** so a verifier that wants to act on it can, in a new
  `ChainVerdict.advisory_revocations` map;
* MAY, as its own local policy, demand a fresh login from another device before honouring
  a session bound to that device. It MUST NOT deny on the advisory alone, and nothing in
  this package may make that decision on a deployment's behalf.

Only `authority ∈ {root, guardians}` moves device state, and only those two retire an
identifier. That is exactly what the charter says: *"a verifier MUST treat it as advisory
— it MAY demand a fresh login from another device, **it MUST NOT by itself invalidate a
device**. Otherwise a malicious issuer has a conforming total-lockout primitive."*

### Is it reversible?

**The question does not arise, and that is the point of the ruling.** An advisory that
changes no state needs no undo. A twelfth `device_reinstated` event is **rejected**:

* §9.5's vocabulary is closed at eleven and the charter has already rejected a twelfth
  twice, for `rebind_matured` (v1.2) and for `logout` (v1.2); a third exception on weaker
  grounds would make the closure meaningless.
* An issuer willing to publish a bogus advisory is equally willing to withhold the
  reinstatement, so the event buys no protection at all while costing a vocabulary slot
  and a version-bump precedent — the identical argument that killed `rebind_matured`.
* The advisory is a standing, non-expiring assertion on an append-only chain. What clears
  it is the ordinary continuation of the chain (a fresh login from the device, the
  holder's own `.device_revoke` if the issuer was right) and the verifier's own policy —
  not a block only the accused party can write.

### Charter implication — recorded under P6a, not applied here

The verifier rule needs no charter change: §9 already says MUST NOT invalidate, and the
code simply does not implement it. **One sentence elsewhere does need qualifying**, and
that is a charter matter, so it goes to `PENDING-FIXES.md` P6a and I do not edit the
charter: §1 (v1.1) states *"a revoked device identifier can never be re-added"*
unconditionally, and §9.5's retirement rule inherits that unconditional reading. Under
this ruling **retirement is triggered by a holder-authorized revocation only**
(`authority ∈ {root, guardians}`), and the charter MUST say so, or an implementer reading
§1 in isolation rebuilds the lockout the code is about to lose. §12 should additionally
carry, as a residual, that an issuer-authority revocation is a signal a verifier MAY act
on, that v1 defines no reinstatement event, and why one was refused.

---

## Ruling 2 — who may sign `aida-id.v1.device_revoke`

### The question

§3.1's registry row names *"root key, or an unrevoked device key other than the target"*.
`ledger.EVENTS["device_revoked"].conditional["guardians"]` mints
`{revoke_stmt, guardian_sigs}`, and `_device_revoked_preimages` verifies those under the
same tag with `role="guardian"`. A registry row and a normative event schema disagree
about who may produce one signature, and the implementation resolved it silently by
widening a closed row. Separately, nothing anywhere enforces the word *unrevoked*:
`HolderKeys.by_fingerprint` accumulates every key the chain has ever introduced and never
forgets one, so a device revoked at index 3 successfully authorized the revocation of
another device at index 4 on a chain that verified clean.

### The ruling — part A: add the guardian role to the existing row

**`tags.REGISTRY["aida-id.v1.device_revoke"].signers` becomes
`(Signer.ROOT_KEY, Signer.DEVICE_KEY, Signer.GUARDIAN_ROOT_KEY)`.** A separate tag is
**rejected**:

* The guardian path signs the **byte-identical** five-member object
  `{ain, issuer, target_device_id, nonce, requested_at}` under the identical tag. §3.3
  requires a new tag for *a new signed object type, or a new message shape for an existing
  tag*. Neither obtains. The signer column is not the message shape; it is the column that
  exists to record exactly this.
* An eighteenth tag breaks the registry's declared closure at seventeen and every
  published count of it — §1.6 contribution 3, §4.7 and §5.7 all MUST say seventeen
  (charter §3.1, v1.2). The charter has consistently refused to pay that price for
  something a row edit closes.
* Cross-protocol confusion is what the registry defends against, and it is not reachable
  here: one tag, one shape, one meaning, three key roles all of which are authorized to
  revoke a device.

### The ruling — part B: a revoked device key authorizes nothing

**A device key that is revoked at or before a block's index MUST NOT verify any signature
on that block or any later one.** Concretely, on the `.device_revoke` path, `revoked_by`
MUST name either the live root key's fingerprint or a device that is present in `devices`
and **not** revoked at that index; anything else is a `ChainError` and the whole chain
fails. The same rule applies to `rebind_cancelled.actor_fpr` with `actor_class: "device"`.

The ordering is already correct and free: `verify_chain` runs `detail_conforms` (block *i*)
**before** `_advance_state` (block *i*), so the holder-key state a signature is checked
against is the state through block *i−1* — which is precisely "unrevoked at that index".

### The ruling — part C: `signers` stops being dead metadata

`grep -rn "signers" aida_id/` shows the column is written eighteen times and read nowhere.
Half of every registry row is documentation, which is how a row and a call site drifted
apart without anything noticing. **`NamedSignature` carries the roles the call site
expects and `detail_conforms` asserts they are a subset of `tags.row(tag).signers` before
it verifies anything.** A row and a call site can then never disagree again without a test
failing.

### Charter implication — recorded under P6b, not applied here

Two edits, both to `PENDING-FIXES.md` P6b:

* §3.1's `.device_revoke` signer column becomes *"root key; a guardian's own root key when
  the block's `authority` is `guardians`; or an unrevoked device key other than the
  target"*. The tag count stays **seventeen** and no published count changes.
* §5.5.2 and §9.5 MUST state normatively that a device key revoked at or before the block
  authorizes nothing — the row implies it with the word *unrevoked*, no rule enforces it,
  and the reviewer demonstrated a revoked device revoking another device on a chain that
  verified clean.

---

## API change declaration

**Every fixer implements against this section.** Five agents edit in parallel; the
integrator fixes call sites afterwards. Nothing below may be varied without changing this
file first.

### D0 — shared store primitives (`store.py`, written by **Cluster A**, used by B and E)

Cluster B and Cluster E MUST NOT write their own copies. The integrator lands A's
`store.py` first.

```python
STALE_LOCK_SECONDS: float = 60.0

def unique_temp_name(path: Path) -> Path:
    """path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp") — never a fixed name."""

def create_exclusive(path: Path, obj: Mapping[str, Any]) -> bool:
    """Create `path` holding canonical JSON, or return False if it exists.
    O_CREAT|O_EXCL|O_WRONLY, mode 0o600, written and fsynced, unlinked on write failure.
    Raises PolicyError on any OSError other than FileExistsError."""

@contextmanager
def exclusive_lock(
    path: Path,
    *,
    timeout: float = 10.0,
    stale_after: float = STALE_LOCK_SECONDS,
    on_broken: Callable[[Path, Mapping[str, Any] | None], None] | None = None,
) -> Iterator[None]:
    """Serialize writers on `path` through `<path>.lock`.

    The lock file holds `{"pid": os.getpid(), "taken_at": int(time.time())}` — an int,
    because `jcs.canonicalize` refuses floats. On FileExistsError the holder's record is
    read: an unreadable, empty or malformed lock, or one whose `taken_at` is more than
    `stale_after` seconds old, is BROKEN (unlinked, `on_broken` called) and the acquire
    retried. Otherwise poll at 20 ms until `timeout`, then raise PolicyError."""
```

`store.write_json` switches to `unique_temp_name`. So do `ledger._write_json_durably` and
`claim._replace` (each in its own cluster). `claim._create_exclusive` becomes a thin alias
of `store.create_exclusive`; `ledger._exclusive` becomes a thin wrapper that delegates to
`store.exclusive_lock` and re-raises `PolicyError` as `LedgerWriteError`.

### D1 — parameters that become required-in-effect

| Function | Change | How it fails when absent |
|---|---|---|
| `card.verify_card` | `trust_store: Mapping[str, IssuerPolicy] \| None = None` **keeps its default** | step 13 recorded **FAILED**, outcome `Outcome.UNEVALUATED`, `.ok` False. Never a TypeError — `test_a_card_from_an_unknown_issuer_is_not_valid_without_a_trust_store` calls it with the argument omitted and asserts on the result. `{}` is a legal store meaning default-deny for every issuer. |
| `login.verify_response` | `trust_store` keeps `\| None = None` | inherits the above at step 7 and returns `Outcome.UNEVALUATED`; `test_login_without_a_trust_store_does_not_mint_a_receipt` passes `trust_store=None` explicitly and asserts on the result, not on an exception. |
| `login.verify_receipt` | `accepted_issuers: Sequence[str] \| None = None` keeps its default | **raises `PolicyError`** when `None`. This one is not a procedure. `()` is legal and denies every issuer. |
| `ledger.unresolved_recoveries` | gains **required keyword** `now: str` | `TypeError` — it is a predicate with three call sites, all in-tree. |
| `issuers.IssuerDirectory.__init__` | gains optional `pins`, `keychain` | omitting them does **not** disable pinning: the in-memory pin is unconditional. See D5. |

`card.IssuerKeySet.resolved_at` **stays** `str | None = None` — `test_a_key_set_that_does_not_state_its_age_is_refused` constructs one without it. The check moves into step 8 (D3).

### D2 — new outcome member

```python
class Outcome(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNHONORED = "unhonored"
    UNEVALUATED = "unevaluated"      # NEW
```

`UNEVALUATED` means *a deciding input was not supplied, so no verdict was reached*. It is
kept apart from `UNHONORED` (a store was consulted and said no) and from `INVALID` (the
card is not what it claims) for the same reason the charter keeps policy and cryptographic
rejections apart: an operator must be able to tell a misconfiguration from an attack.

* `CardVerification.ok` stays `outcome is Outcome.VALID`, so `UNEVALUATED` is false.
* `CardVerification.raise_for_status` maps `UNEVALUATED` to
  `PolicyError(detail, rule="a verdict requires the deciding inputs")`.
* `LoginResult.raise_for_status` does the same.
* `door.check_admission` treats `UNEVALUATED` exactly as it treats `INVALID`
  (`Admission.INVALID`), and the `in (Outcome.INVALID, Outcome.UNSUPPORTED_VERSION)`
  test at `door.py:443` gains it.
* `login.verify_response` propagates `verification.outcome` at step 7 as it already does,
  so no change is needed there beyond the door's tuple.

### D3 — `card.py` signature and behaviour changes

* `verify_card` step 8: `age is None` → `finish(Outcome.INVALID, 8, …)` **unless**
  `is_onion_issuer(issuer)`, where the address *is* the key and no resolution happened.
  The `warnings.append(...)` branch is deleted.
* `onion_key_set(issuer, *, resolved_at: str | None = None)` stamps `now_ts()` when
  `resolved_at` is None, so the exemption is belt-and-braces rather than the only guard.
* `verify_card` step 13: `trust_store is None` → `Check(13, "policy", FAILED, …)` and
  `finish(Outcome.UNEVALUATED)`.
* `mint`: new module constant checks — an extension name colliding with `PAYLOAD_MEMBERS`
  (for `payload_extensions`) or with `ENVELOPE_MEMBERS ∪ {"signature"}` (for `extensions`)
  raises `PolicyError`.
* `MAX_JSON_DEPTH: int = 64` (new). `parse_document` pre-scans nesting depth and also
  catches `RecursionError`. Both, see A-4.

### D4 — `ledger.py` signature and behaviour changes

```python
REBIND_DELAY_SECONDS: int = 72 * 3600        # NEW

def unresolved_recoveries(
    blocks: Sequence[Mapping[str, Any]],
    *,
    now: str,                                 # REQUIRED
    delay_seconds: int = REBIND_DELAY_SECONDS,
    tolerance_seconds: int = SKEW_SECONDS,
) -> tuple[str, ...]: ...

@dataclass(frozen=True)
class AdvisoryRevocation:                     # NEW
    device_id: str
    revoked_at: str
    reason: str
    index: int

@dataclass(frozen=True)
class ChainVerdict:
    # ... existing members unchanged, in their existing order ...
    advisory_revocations: Mapping[str, AdvisoryRevocation] = field(default_factory=dict)
    policy_seq: int = 0
    open_recoveries: tuple[str, ...] = ()

@dataclass(frozen=True)
class NamedSignature:
    # ... existing members unchanged ...
    signers: tuple[Signer, ...] = ()          # NEW, from tags.Signer; MUST be non-empty

@dataclass
class HolderKeys:
    # ... existing members unchanged ...
    revoked_at_index: dict[str, int] = field(default_factory=dict)   # NEW
    def retire(self, fingerprint: str, index: int) -> None: ...      # NEW
```

New fields on `ChainVerdict` go **at the end with defaults**; the dataclass is frozen and
is constructed in exactly one place, with keywords. `NamedSignature.signers` is a tuple
because two rows are genuinely ambiguous at build time (`revoke_sig` may be root or
device); `detail_conforms` asserts `set(named.signers) <= set(tags.row(named.tag).signers)`
and that `named.signers` is non-empty.

`_advance_state` grows from six state arguments to a private mutable
`_ChainState` dataclass carrying `devices`, `retired_device_ids`, `generation`,
`policy_seq`, `open_recoveries: dict[str, tuple[int, str]]` (recovery_id → index,
`requested_at`) and `advisory: dict[str, AdvisoryRevocation]`. Signature becomes
`_advance_state(block, row, holder, state, position, spec) -> None`.

`LedgerStore.append` and `append_block` both run the genesis predicate against the index
they computed, before the write.

`_exclusive(path, timeout=10.0)` delegates to `store.exclusive_lock` (D0).

### D5 — `issuers.py` signature changes

```python
KeychainSource = Callable[[str], Sequence[Mapping[str, Any]]]   # NEW

class IssuerDirectory:
    __slots__ = ("fetcher", "max_age_seconds", "max_bytes",
                 "pins", "keychain", "_sets", "_documents", "_accepted")
    def __init__(
        self,
        fetcher: Fetcher | None = None,
        *,
        pins: PinStore | None = None,          # durability only; never the check itself
        keychain: KeychainSource | None = None,
        max_age_seconds: int = KEY_SET_MAX_AGE_SECONDS,
        max_bytes: int = MAX_DOCUMENT_BYTES,
    ) -> None: ...
```

`_accepted: dict[str, set[str]]` is the in-memory pin and is **always** kept, so
`IssuerDirectory(fetcher)` — the form
`test_resolving_a_swapped_issuer_key_raises_the_pin_alarm` constructs — pins on first
contact and alarms on the swap. `pins` only makes that durable across a restart.
`PinAlarm` **propagates out of `IssuerDirectory.__call__` and therefore out of
`verify_card` step 8**; it is a security event, not a fetch failure, and must not be
flattened into "unresolvable issuer". Integrator: this is the one place `verify_card`
raises rather than returning a verdict, and it is deliberate.

### D6 — `door.py` signature changes

```python
@dataclass(frozen=True)
class PlaceRequirement:
    # ... existing members unchanged, in their existing order ...
    audience: str = ""                 # NEW: this door's own receipt audience
    allow_card_only: bool = False      # NEW: an offline door opts in explicitly

def check_admission(
    subject, place, trust_store, *,
    proof: "LoginResult | ReceiptVerification | None" = None,   # NEW
    signed_agreements=(), membership=None, now=None, issuer_keys=None, **verify_options,
) -> AdmissionResult: ...

class Door:
    def check(self, subject, *, proof=None, ...) -> AdmissionResult: ...
    def admit(self, subject, *, proof=None, ...) -> AdmissionResult: ...
```

`door.py` may import `LoginResult` and `ReceiptVerification` from `login`; there is no
cycle (`login` does not import `door`, and nothing in the package imports `door`).
`audience` and `allow_card_only` are serialized by `to_json`/`from_json`.

### D7 — `receipts.py` / `login.py` constants

```python
# receipts.py
MAX_RECEIPT_BYTES: int = 8 * 1024      # NEW; checked before the base64 decode
MAX_JSON_DEPTH: int = 8                # NEW; the claim set is flat

# login.py
class FileNonceStore:
    def __init__(self, root=None, *, purge_every: int = 1) -> None: ...   # NEW keyword

# receipts.py
class FileDenyList:
    def __init__(self, root=None, *, purge_every: int = 1) -> None: ...   # NEW keyword
```

`purge_every=1` (sweep on every mint) is the default because
`test_an_expired_nonce_does_not_survive_the_next_mint` mints five expired records and one
fresh one and asserts exactly one file survives. A deployment may raise it.

### D8 — `ain.py` / `claim.py` constants

```python
ain.MAX_INPUT_LENGTH: int = 64          # canonical is 21; 64 absorbs any human padding
claim.MAX_CODE_INPUT_LENGTH: int = 128  # canonical is 45
```

Checked against `len(value)` on the **raw** string, immediately after the `isinstance`
check and **before** `ascii_upper`, `strip_separators`, `fold_confusables` or
`symbol_values`.

### D9 — `tags.py`

One line: `TAG_DEVICE_REVOKE`'s `signers` becomes
`(Signer.ROOT_KEY, Signer.DEVICE_KEY, Signer.GUARDIAN_ROOT_KEY)`, per Ruling 2. **Cluster B
owns this edit** (it is the only cluster that reads the row) — no other cluster touches
`tags.py`.

---

## Cluster A — `claim.py`, `store.py`, `ain.py`

Owns: `id/aida_id/claim.py`, `id/aida_id/store.py`, `id/aida_id/ain.py`.
Do not edit any other module. `store.py`'s new primitives (D0) are consumed by Clusters B
and E — get them exactly right, they are a published contract.

### A-1 — CRITICAL. `Issuer.phase_two` has the race `phase_one` was rewritten to avoid

**File:** `claim.py:1444–1528`.
**Defect:** every check in `phase_two` is a read and the write that would make them false
comes last. It reads the reservation, checks `state == RESERVED`, checks
`live_binding(ain) is None`, verifies the signatures, appends genesis, appends the device
block, mints the card, and only then writes `BOUND`. A phase-2 request is a plain bearer
document, so anyone who can replay it can run the race. **[measured]** eight concurrent
copies of one valid request returned eight distinct, fully valid, issuer-signed cards for
one AIN; the chain held sixteen blocks (`binding, device_added` × 8); `verify_chain` then
raised at block 2, so `Issuer.live_binding` raises `ClaimStoreError` for that AIN forever
and the identity can never be re-enrolled, logged in with, or verified for freshness
again. Phase 1 has a real linearization point and two concurrency tests; phase 2 has
neither.

**Required behaviour.**

1. New method on `ClaimStore`:
   ```python
   def claim_binding(self, ain: str, *, identifier: str, at: str) -> bool:
       """The RESERVED→BOUND linearization point. Exactly one caller can succeed."""
   ```
   backed by `store.create_exclusive` on a new path
   `self.root / "bindings" / f"{normalize_ain(ain)}.json"` holding
   `{"ain": ..., "code_id": identifier, "claimed_at": at}`. Add
   `binding_path(ain)` beside the existing `ain_path`. Do **not** reuse `ain_path`: it
   already exists at this point (phase 1 created it) so it cannot linearize anything.
2. `phase_two` order becomes, exactly:
   parse → read reservation and consumed record → offer freshness → statement equality →
   `live_binding(ain) is None` → verify `binding_sig` → verify device `id` is the
   fingerprint → verify `root_sig` → **`claim_binding(...)`; a False return raises
   `ClaimError("enrollment_in_flight", rule=_SINGLE_USE)`** → `card_mod.mint(...)` →
   `ledger.append` genesis → `ledger.append` device → `set_state(BOUND)` →
   `set_ain_state(BOUND)` → `bind_account(...)` → `_confirm(...)`.
3. **Mint before the appends.** `mint` currently runs after both ledger appends, so a mint
   failure (an out-of-range `card_lifetime_days`, say) leaves a live binding on the chain
   with the reservation still `RESERVED` and the AIN permanently unenrollable. The card
   consumes nothing the blocks produce, so moving it earlier costs nothing.
4. A failure *after* the marker is taken leaves the marker in place and the AIN dead. That
   is the intended direction of failure and matches `_create_exclusive`'s documented
   posture: a code that may have been consumed is not a code to hand out again. Say so in
   the docstring.
5. Every loser MUST raise an `AidaIdError` subclass — the test asserts
   `all(isinstance(exc, AidaIdError) for exc in refused)`.

**Regression test:** un-xfail
`test_security_findings.py::test_concurrent_phase_two_mints_one_card_and_one_genesis`.
It fails against the old behaviour (eight cards, sixteen blocks, unverifiable chain).

### A-2 — MAJOR. The uniform claim refusal discloses the reason

**Files:** `claim.py:136–152`; the endpoints `mint_code`, `phase_one`, `phase_two`.
**Defect:** `ClaimError.__init__` fixes `message` to `UNIFORM_REFUSAL` precisely so that
"unknown code", "already used" and "wrong key" cannot be told apart — then passes `reason`
through as `rule`, and `AidaIdError.__init__` renders `str(exc)` as
`"<message> [rule: <rule>]"`. **[measured]** five different rule strings for five different
refusals. A server that returns `str(exc)` — the obvious thing to do with an exception
whose entire documented purpose is to be uniform — reinstates the oracle. The refusal
surface is also not uniform in *type*: the endpoints can raise `ClaimStoreError`,
`EncodingError` and `PolicyError` with fully detailed messages, several carrying absolute
store paths and the AIN.

**Required behaviour.**

1. `ClaimError.__init__` calls `Exception.__init__(self, UNIFORM_REFUSAL)` directly rather
   than delegating to `AidaIdError.__init__`, and sets `self.message`, `self.rule`,
   `self.reason` itself. Add `__str__` returning `UNIFORM_REFUSAL` and `__repr__`
   returning `f"ClaimError({UNIFORM_REFUSAL!r})"`. `args` is `(UNIFORM_REFUSAL,)`.
   `reason` and `rule` stay attributes for the issuer's log and for tests; `detail` is
   unchanged.
2. `mint_code`, `phase_one` and `phase_two` gain one `except AidaIdError` boundary each.
   Anything that is not already a `ClaimError` and is not a `ClaimStoreError` is re-raised
   as `ClaimError(reason=type(exc).__name__, rule=<the endpoint's own rule>)` with the
   original attached as `__cause__`.
3. `ClaimStoreError` stays a distinct type — it is a server fault, not a refusal, and a
   deployment must be able to answer 500 rather than 4xx — but its message on these three
   paths MUST be **redacted**: no filesystem path, no AIN, no `code_id`. Put the detail on
   a `.detail` attribute for the log.
4. New classmethod so a server has one call to make:
   ```python
   @staticmethod
   def wire_error(exc: AidaIdError) -> str:
       """The one string an enrollment endpoint returns, whatever failed."""
       return UNIFORM_REFUSAL
   ```
   on `Issuer`, mirroring `LoginResult.wire_error`.

**Regression test:** un-xfail `test_every_claim_refusal_presents_the_same_string`. Add
`test_no_claim_endpoint_leaks_a_store_path`: drive `phase_two` against a corrupted store
record and assert the raised exception's `str()` contains neither `os.fspath(store.root)`
nor the AIN.

### A-3 — MINOR. Identifier normalisation does full work before the length check

**Files:** `ain.py:114–140` (`normalize`), `claim.py:205–249` (`normalize_code`).
**Defect:** both ASCII-uppercase the whole string with a per-character generator, run five
`str.replace` passes, fold confusables over every character and build a complete
symbol-value list — and only then compare the length against 13 or 31. **[measured]** a
5,000,000-character string costs ~1.15 s of CPU in each; the two together took 2.36 s.
Both sit on the unauthenticated edge: `require_canonical_code` is called from
`_parse_claim_message` before any signature check, and `code_id` calls `normalize_code`.

**Required behaviour.** Immediately after the `isinstance(value, str)` check and before
any transformation, reject on the **raw** length: `len(value) > MAX_INPUT_LENGTH` (D8)
raises `EncodingError` with the existing `_LENGTH` / `_CODE_LENGTH` rule. No valid input
comes near the ceiling.

**Regression test:** un-xfail `test_an_oversized_identifier_is_rejected_before_it_is_processed`
(asserts both rejections complete in under 0.05 s).

### A-4 — store-level atomic primitives and unique temp-file naming

**File:** `store.py`. Implement **D0 exactly.** In addition:

* `write_json` uses `unique_temp_name`. **[measured]** the fixed `path.name + ".tmp"` made
  two concurrent writers to one store key collide: on Windows both raised
  `PolicyError: … [WinError 32]`; on POSIX it silently last-write-wins. This is the
  mechanism behind the lost trust update (Cluster E, E-5) and it is fixed here.
* `claim._replace` uses `unique_temp_name` too.
* `claim._create_exclusive` becomes `create_exclusive = store.create_exclusive` (keep the
  private name as an alias so existing call sites and tests are untouched).

**Regression tests** (new, in `tests_v1/test_claim.py` or a new `test_store.py` — your
choice, but not in `test_security_findings.py`):

* `test_two_writers_to_one_store_key_do_not_share_a_temp_file`: 8 threads writing distinct
  objects to one path; assert no exception and that the surviving file is one of the eight
  canonical encodings. Fails against a fixed `.tmp` name on Windows.
* `test_a_stale_lock_is_broken_and_a_live_one_is_not`: write a lock file by hand with
  `taken_at` 3600 s in the past and assert `exclusive_lock` acquires and calls `on_broken`;
  write one with `taken_at = int(time.time())` and assert it raises `PolicyError` after the
  timeout.
* `test_create_exclusive_admits_exactly_one_of_n_callers`: 16 threads, exactly one True.

### A-5 — `parse_document`'s RecursionError is Cluster C's, not yours

Named here only so you do not also fix it. `card.parse_document` is C-4.

---

## Cluster B — `ledger.py` (and the one line in `tags.py`)

Owns: `id/aida_id/ledger.py`, and **only** the `signers` tuple of the
`TAG_DEVICE_REVOKE` row in `id/aida_id/tags.py`. Consumes `store.exclusive_lock` (D0) from
Cluster A — do not write your own.

### B-1 — CRITICAL. An issuer-authority revocation is not advisory; it is total

**File:** `ledger.py:1569–1580` (`_advance_state`), `:191–205` (the row).
**Defect:** `_advance_state` branches on `row.event == "device_revoked"` and never reads
`detail["authority"]`. All three authorities take the identical path. The word *advisory*
appears in the codebase exactly once, as a `note=` string, and is never evaluated;
`grep -rn "authority" aida_id/*.py` returns no consumer. **[measured]** a chain carrying
`{"authority": "issuer", "reason": "operational"}` and no holder signature at all removed
the device from `active_devices` and made re-adding it permanently impossible. **No test
anywhere exercises `authority: "issuer"` or `authority: "guardians"`** — two hits in
`tests_v1/`, both `"root"`.

**Required behaviour — implement Ruling 1.**

* `_advance_state`'s `device_revoked` branch reads `detail["authority"]` first.
* `authority == "issuer"`: the device MUST still be one the chain introduced (the existing
  "was never introduced by a device_added block" check stays), then record
  `state.advisory[device_id] = AdvisoryRevocation(device_id, detail["revoked_at"],
  detail["reason"], position)` and **return without touching `devices` or
  `retired_device_ids`**.
* `authority in ("root", "guardians")`: unchanged — set `revoked_at`, add to
  `retired_device_ids`, and additionally `holder.retire(device_id, position)` per B-2.
* `ChainVerdict.advisory_revocations` carries the map out (D4).

**Regression tests** (new, `tests_v1/test_ledger.py`):

* `test_an_issuer_authority_revocation_leaves_the_device_active`: build a chain
  `binding, device_added, device_revoked(authority="issuer", reason="operational")`;
  assert the device is in `verdict.active_devices`, that
  `verdict.devices[id].revoked_at is None`, and that
  `verdict.advisory_revocations[id].reason == "operational"`. Fails against the old
  behaviour (empty `active_devices`).
* `test_a_device_advisorily_revoked_by_its_issuer_can_be_re_attested`: append a fourth
  block `device_added` re-attesting the **same** `sign_key` and assert `verify_chain`
  accepts it. Fails against the old behaviour with
  `ChainError: … was revoked and MUST NOT be re-added`.
* `test_a_holder_authority_revocation_still_retires_the_identifier`: the same chain with
  `authority="root"`; assert the re-add raises. Guards against over-correcting.

### B-2 — MAJOR. A revoked device key can authorize the revocation of every other device

**Files:** `ledger.py:691–718`, `:904–931`, `:1034–1041`.
**Defect:** the only signer constraint implemented is
`detail.get("revoked_by") == detail["device_id"]` — the target cannot revoke itself.
Nothing checks that `revoked_by` names a device still unrevoked at that index.
`HolderKeys.by_fingerprint` accumulates every key the chain ever introduced and never
forgets one, so `resolve()` returns the signing key of a device revoked ten blocks earlier
and the signature verifies. **[measured]** device 1 revoked at index 3, then used at index
4 to revoke device 2: **ACCEPTED**. An attacker who captured one device key and had it
revoked retains a working authority to walk the rest of the device set off the chain.

**Required behaviour — implement Ruling 2 part B.**

* `HolderKeys` gains `revoked_at_index: dict[str, int]` and
  `retire(fingerprint, index)`; `_advance_state` calls it on every **holder-authorized**
  revocation (never on an advisory one).
* `HolderKeys.resolve` raises `ChainError` — not `return None` — when
  `named.key_id in self.revoked_at_index` and the role is a device role:
  `"names device key <fpr>, revoked at index <i>; a revoked device key authorizes nothing"`,
  rule `"a revoked device key authorizes nothing"`. Returning None would surface as "does
  not resolve", which is a different and misleading failure.
* `_check_device_revoked` additionally requires that `revoked_by`, when present, is either
  the fingerprint of the live root key or a device identifier the chain has introduced;
  a `revoked_by` naming neither is a `ChainError`.
* Same treatment for `rebind_cancelled.actor_fpr` when `actor_class == "device"`.

**Regression tests** (new, `tests_v1/test_ledger.py`):

* `test_a_revoked_device_cannot_authorize_a_further_revocation`: the reviewer's exact
  chain — device 1 revoked at index 3, index 4 revokes device 2 with
  `revoked_by = device 1` — assert `verify_chain` raises `ChainError`. Fails against the
  old behaviour (accepted).
* `test_a_revoked_device_cannot_veto_a_recovery`: same shape via `rebind_cancelled`.

### B-3 — MAJOR. `TagRow.signers` is dead metadata, and one row already contradicts it

**Files:** `tags.py:75,138`; `ledger.py:193–198`, `:904–931`, `detail_conforms`.
**Defect:** `signers` is written eighteen times, read nowhere, and asserted only as
non-empty in `test_tags.py:55`. Meanwhile
`EVENTS["device_revoked"].conditional["guardians"]` mints `{revoke_stmt, guardian_sigs}`
and `_device_revoked_preimages` verifies those as `.device_revoke` signatures under
`role="guardian"` — a signer the row does not name. **[measured]** a guardian-signed
`.device_revoke` was **ACCEPTED** with `unverified: ()`.

**Required behaviour — implement Ruling 2 parts A and C.**

1. `tags.py`: `TAG_DEVICE_REVOKE.signers` becomes
   `(Signer.ROOT_KEY, Signer.DEVICE_KEY, Signer.GUARDIAN_ROOT_KEY)`. This is your only
   `tags.py` edit. Tag count stays seventeen.
2. `NamedSignature` gains `signers: tuple[Signer, ...]` (D4). Every builder in
   `_PREIMAGE_BUILDERS` populates it:

   | builder | member | `signers` |
   |---|---|---|
   | `_binding_preimages` | `binding_sig` | `(ROOT_KEY,)` |
   | `_device_added_preimages` | `root_sig` | `(ROOT_KEY,)` |
   | `_device_revoked_preimages` | `revoke_sig` | `(ROOT_KEY, DEVICE_KEY)` |
   | `_device_revoked_preimages` | `guardian_sigs[i]` | `(GUARDIAN_ROOT_KEY,)` |
   | `_agreement_preimages` | `root_sig` | `(ROOT_KEY,)` |
   | `_cancel_preimages` | `cancel_sig` | `(DEVICE_KEY,)` or `(GUARDIAN_ROOT_KEY,)` by `actor_class` |
   | `_rebind_preimages` | `pop_sig` | `(NEW_ROOT_KEY,)` |
   | `_rebind_preimages` | `binding_sig` | `(ROOT_KEY,)` — tag is `.binding`, the new root key *is* the root key |
   | `_rebind_preimages` | `guardian_sigs[i]` | `(GUARDIAN_ROOT_KEY,)` |

3. `detail_conforms`, before it verifies anything, raises `ChainError` when
   `named.signers` is empty or when
   `not set(named.signers) <= set(tags.row(named.tag).signers)`.

**Regression tests** (new, `tests_v1/test_tags.py` and `tests_v1/test_ledger.py`):

* `test_every_named_signature_role_is_in_its_registry_row`: build one block of every
  event that names a holder signature, call `reconstruct_preimages`, and assert the
  subset relation for each. Fails today for the guardian path.
* `test_a_guardian_authority_revocation_verifies_under_the_registered_role`: a
  `device_revoked` with `authority="guardians"` and two guardian signatures over the
  five-member statement; assert it verifies and that the guardian members come back in
  `verdict.unverified` when the guardian keys are not supplied. **No test exercises this
  branch today at all.**

### B-4 — MAJOR. The writer builds chains its own verifier rejects

**Files:** `ledger.py:2237–2278` (`append`), `:2280–2298` (`append_block`), `:1477–1518`.
**Defect:** `append` validates against `_check_block_shape` and `check_detail_members`,
both position-independent. The position-dependent rules — *genesis is block 0 and only
block 0*, and the `genesis_only` member handling — live only in `_check_genesis`, which
runs at verify time. **[measured]** two sequential `append(ain, "binding", …)` calls
produce a two-block file that `verify_chain` rejects at block 1. The ledger is append-only,
so there is no recovery; this is the mechanism that makes A-1's corruption permanent.

**Required behaviour.** `append` calls `_check_genesis(body, index, spec)` after
`make_block` and before `seal_block`; `append_block` calls it after the link check and
before the write. Both inside the existing exclusive lock. `_check_genesis` reads
`block["prev_hash"]` and `block["event"]`, both present on an unsealed body, so no
restructuring is needed.

**Regression test:** un-xfail
`test_the_ledger_writer_refuses_a_block_its_own_verifier_would_reject`. Add
`test_append_and_verify_chain_agree_on_one_corpus`: for every event in `EVENTS`, attempt
an append at index 0 and at index 1 on a genesis-bearing chain, and assert that `append`
raises exactly when `verify_chain` would have.

### B-5 — MAJOR. `unresolved_recoveries` implements a different predicate, and takes no clock

**File:** `ledger.py:1334–1352`.
**Defect:** the charter defines it once and identically in §10, §9 and §12.3 R13: *an
unresolved recovery is a `rebind_requested` with no `rebind` and no `rebind_cancelled`
bearing the same `recovery_id` at any later index, **once `expires_at + 72 h + skew` has
passed***. The implementation takes no clock — `(blocks)` is its entire signature — and
returns every recovery that is merely open. `detail["expires_at"]` is read into
`opened[...]` and never used. **[measured]** a recovery requested one second ago, well
inside its approval window, is reported unresolved. This is the one thing R13 claims a
third party can see about issuer-side denial, so over-reporting converts every in-flight
recovery into an alarm and trains an operator to ignore the signal.

**Required behaviour.** Signature per D4. Report a `recovery_id` only when
`duration_seconds(expires_at, now) > delay_seconds + tolerance_seconds` — i.e. `now` is
past `expires_at + 72 h + skew`. A `rebind_requested` whose `expires_at` is missing or
non-canonical is a malformed block, not an unresolved recovery: raise `ChainError` rather
than defaulting to `""` (the current code's `detail.get("expires_at", "")` also makes the
function `TypeError` on `sorted()` when a block carries no `recovery_id` — fix that in the
same pass by skipping blocks whose `recovery_id` is not a string).

**Regression tests** (new, `tests_v1/test_ledger.py`):

* `test_an_open_immature_recovery_is_not_reported_unresolved`: a `rebind_requested` whose
  `expires_at` is one hour ahead, `now` = the request time; assert `() `. Fails against the
  old behaviour, which returns the id. The existing
  `test_the_published_chain_leaves_no_recovery_unresolved` passes for a true reason but
  **cannot** detect this, because the published chain has no open recovery.
* `test_a_matured_unresolved_recovery_is_reported`: same chain, `now` = `expires_at` + 72 h
  + skew + 1 s; assert the id comes back.

### B-6 — MINOR. Two chain-level recovery invariants are unenforced

**File:** `ledger.py:1530–1617` — `_advance_state` has no `guardian_policy` and no
`rebind_cancelled` branch.
**Defect:** **[measured]** a chain carrying `policy_seq: 5` followed by `policy_seq: 2`
was ACCEPTED (charter §10: *"an issuer … MUST reject publication of a policy whose
`policy_seq` is not greater than the current one"*). **[measured]** a `rebind_cancelled`
naming a `recovery_id` that no `rebind_requested` ever opened was ACCEPTED. Both are
issuer-side rules in the charter's wording but both are checkable by a third party from
the chain alone, which is the standard `verify_chain` already holds itself to elsewhere.

**Required behaviour**, all in `_ChainState` (D4):

* `guardian_policy`: `detail["policy_seq"] <= state.policy_seq` → `ChainError`; otherwise
  `state.policy_seq = detail["policy_seq"]`. `policy_seq` starts at 1 per §10, so the
  first policy block must carry ≥ 1.
* `rebind_requested`: `recovery_id` already in `state.open_recoveries` → `ChainError`
  (one recovery per id); otherwise record `(position, detail["requested_at"])`.
* `rebind` and `rebind_cancelled`: `recovery_id` not in `state.open_recoveries` →
  `ChainError`; otherwise pop it.
* `rebind_cancelled` with `actor_class == "device"`: the device named by `actor_fpr` MUST
  be in `state.devices`, MUST NOT be revoked, and its `added_at` MUST NOT be later than
  the opening `rebind_requested`'s `requested_at` — charter §10: *"a device whose
  attestation was added **after** `requested_at` MUST NOT veto that recovery."*
* `ChainVerdict.policy_seq` and `.open_recoveries` carry the state out (D4).

**Regression tests** (new, `tests_v1/test_ledger.py`): `test_policy_seq_never_goes_backwards`,
`test_a_cancellation_names_a_recovery_that_was_opened`,
`test_a_device_added_after_the_request_may_not_veto_it`. Each fails against the old
behaviour with ACCEPTED.

### B-7 — MINOR. The chain lock has no owner and no staleness recovery

**File:** `ledger.py:2084–2117` (`_exclusive`).
**Defect:** a bare `O_EXCL` lock file with no owner, no timestamp and no recovery. A
process that dies holding it leaves a file that makes every future append to that chain
fail after a 10-second timeout — a permanent, silent denial of service on one identity.

**Required behaviour.** `_exclusive` becomes a thin wrapper over `store.exclusive_lock`
(D0), translating `PolicyError` to `LedgerWriteError` and keeping its existing signature
`_exclusive(path, timeout=10.0)`. Do not reimplement the staleness logic.

**Regression test:** `test_a_dead_writers_chain_lock_does_not_block_forever` — write a lock
file by hand with `taken_at` an hour in the past, then `append`; assert it succeeds. Fails
against the old behaviour with `LedgerWriteError: could not acquire …`.

---

## Cluster C — `card.py`

Owns: `id/aida_id/card.py`. Nothing else.

### C-1 — MAJOR. A card with no trust store consulted is reported VALID

**File:** `card.py:1800–1803`.
**Defect:** when `trust_store is None`, step 13 is recorded SKIPPED and the function
returns `Outcome.VALID`. `CardVerification.ok` is True and `__bool__` is True, so
`if verify_card(doc): admit()` admits a card from any issuer on earth. **[measured]** a
card minted by a freshly generated key for `https://evil.example.test` verified `VALID`
with `skipped = ('size', 'parse', 'freshness', 'policy')`. The module's own prose says the
trust store defaults to deny — it does, but only if it is present. **The absence of the
deciding input yields the permissive answer, which is the same shape as v0's HMAC
downgrade.**

**Required behaviour.** Per D1/D2: keep the parameter's `None` default (the reviewer's
test omits it), record step 13 as **FAILED** with detail *"no issuer trust store was
supplied; a verdict requires the deciding input and the default is deny"*, and return
`Outcome.UNEVALUATED`. Add `Outcome.UNEVALUATED` and wire `raise_for_status`. `{}` stays a
legal store and continues to mean default-deny for every issuer via the existing
`trust_store.get(issuer, IssuerPolicy())`.

**Regression tests:** un-xfail
`test_a_card_from_an_unknown_issuer_is_not_valid_without_a_trust_store`. Add
`test_an_empty_trust_store_denies_rather_than_failing_to_evaluate`: `trust_store={}` →
`Outcome.UNHONORED`, not `UNEVALUATED`. The two must stay distinguishable.

### C-2 — MAJOR. A key set that does not say when it was resolved bypasses the age MUST

**File:** `card.py:1682–1694` (step 8).
**Defect:** `IssuerKeySet.resolved_at` defaults to `None`; when it is `None`, `age` is
`None`, and step 8 appends a `warnings` entry reading *"a set older than 86400s MUST NOT be
honoured"* and then honours it. **[measured]** `Outcome.VALID` with that exact warning
attached. The ceiling exists so that a key whose status has become `revoked` stops
verifying within a day (charter §8: *"a verifier MUST NOT honour a card whose issuer key
set it last resolved more than 24 hours ago"*, alongside *"fetch failure is fail-closed,
never a stale-cache fallback"*). Omitting one optional member removes the ceiling
entirely, and the warning is visible only to a caller who reads `result.warnings` —
nothing in `login`, `door` or `trust` does. `test_card.py:428` covers only the explicit
>24 h case; the `None` case is untested and is the case the fixtures and `demo.py`
themselves construct.

**Required behaviour.** Per D3: `age is None` → `finish(Outcome.INVALID, 8, …)` unless
`is_onion_issuer(issuer)`, where the address *is* the key and no resolution happened.
Delete the warning branch. `onion_key_set` stamps `now_ts()` when `resolved_at` is None.
Do **not** make `IssuerKeySet.resolved_at` a required constructor argument — the
reviewer's test builds one without it and expects a verdict, not a `TypeError`.

**Regression tests:** un-xfail `test_a_key_set_that_does_not_state_its_age_is_refused`.
Add `test_an_onion_key_set_needs_no_resolution_age`: an onion issuer with
`resolved_at=None` still verifies, because the address is the key.

### C-3 — MAJOR. `mint` signs members it never verified

**File:** `card.py:1208–1234`.
**Defect:** `mint` does the right thing first — rebuilds the binding statement from its
arguments, verifies `binding_sig` over it, and verifies every device's `root_sig` over the
rebuilt six-member attestation — and then does `payload.update(dict(payload_extensions or
{}))` and `document.update(dict(extensions or {}))`. Neither update is restricted to
unregistered names. `payload_extensions={"root_key": …}` replaces the key whose binding
was just verified; `{"devices": [...]}` replaces the entries whose attestations were just
verified; `extensions={"issuer": …}` replaces the locator the binding was built against.
`Card.model_validate` then checks *shape*, not signatures, and the issuer signs the
substituted document. **[measured]** `mint(..., payload_extensions={"root_key":
other.public_key})` produced a card carrying `other`'s key under the issuer's signature.
The result is rejected downstream at step 10, so this is not a forgery primitive — it is
the invariant *"the issuer verifies before it signs"* being false, and an issuer that
hands a caller-supplied extension map through to `mint` produces silently dead cards.

**Required behaviour.** Before applying either map, refuse a colliding name:

```python
clash = sorted(set(payload_extensions or ()) & set(PAYLOAD_MEMBERS))
# -> PolicyError, rule="the issuer verifies before it signs"
clash = sorted(set(extensions or ()) & (set(ENVELOPE_MEMBERS) | {"signature"}))
```

Name the colliding members in the message. Unregistered names continue to pass through
and continue to be covered by the signature — that is the extension mechanism (§1) and
this order does not narrow it.

**Regression tests:** un-xfail `test_mint_extensions_cannot_overwrite_a_verified_member`.
Add `test_mint_still_carries_an_unregistered_extension_into_the_signature`: mint with
`payload_extensions={"x-experiment": "1"}`, verify the card, and assert the member
survives verbatim in `result.document["payload"]`. Guards against over-correcting into a
closed card.

### C-4 — MINOR. Deep JSON nesting escapes as an untyped `RecursionError`

**File:** `card.py:1401–1424` (`parse_document`).
**Defect:** it catches `ValueError`; CPython's JSON scanner raises `RecursionError` (a
`RuntimeError`) on deeply nested input, so it propagates out of `verify_card` uncaught.
**[measured]** a 40,009-byte card — well under the 65,536-byte cap — consisting of
`{"card": [[[…]]]}` at depth 20,000 crashes `verify_card`. Every other rejection in this
package is a typed `AidaIdError`.

**Required behaviour**, both halves:

1. `MAX_JSON_DEPTH = 64` (D3) and a `_check_depth(text)` pre-scan that walks the string
   tracking `"` / `\` state and the `[`/`{` nesting counter, raising
   `CanonicalizationError(rule="I-JSON")` past the ceiling. This is the primary guard,
   because relying on catching `RecursionError` near the stack limit is fragile — the
   handler itself can re-raise.
2. `except (ValueError, RecursionError)` on the `json.loads` call, re-raised as
   `CanonicalizationError`, as the backstop.

A card nests at most five levels (document → payload → devices → entry → member), so 64 is
generous and no legitimate card is affected.

**Regression tests:** un-xfail `test_a_deeply_nested_card_is_rejected_not_a_crash`. Add
`test_a_card_at_the_depth_ceiling_still_parses`: construct a card with an unregistered
extension nested to exactly `MAX_JSON_DEPTH` and assert it parses.

---

## Cluster D — `login.py`, `receipts.py`

Owns: `id/aida_id/login.py`, `id/aida_id/receipts.py`. Depends on Cluster C's
`Outcome.UNEVALUATED` (D2) — code against the declaration.

### D-1 — MAJOR. Per-audience issuer binding on a receipt is opt-in

**File:** `login.py:1272, 1303`.
**Defect:** `verify_receipt(..., accepted_issuers: Sequence[str] | None = None)` and
`if accepted_issuers is not None and claims["issuer"] not in …`. Omit the argument and the
check does not run: any card issuer's receipt is accepted at that audience. Charter §7:
*"A consumer MUST also bind the accepted `issuer` values per audience."* This is
**reputation laundering moved from the card to the receipt** — spin up an issuer,
self-grant, walk in — and the card-side defence (§8, trust never transfers across issuers)
does not reach it. The module already knows how to make a MUST a MUST: `verify_response`
**raises** on a missing `freshness` source and says why. The same treatment was available
here and was not applied. `test_login.py:771` covers only the case where the list *is*
supplied.

**Required behaviour.** Keep the `None` default and **raise** `PolicyError` when it is
`None`:

```
"a consumer MUST bind the accepted card issuers for this audience; pass the
 configured sequence, or () to accept none"
rule="a consumer binds the accepted issuer values per audience"
```

`()` is legal and denies every issuer. This function is not a reporting procedure, so
raising is correct here where it is wrong in `verify_card` (D1).

**Regression tests** (new, `tests_v1/test_login.py`):

* `test_a_receipt_is_not_verified_without_an_accepted_issuer_set`:
  `pytest.raises(PolicyError)` with the argument omitted. Fails against the old behaviour,
  which returns a `ReceiptVerification`.
* `test_an_empty_accepted_issuer_set_denies_every_issuer`: `accepted_issuers=()` raises
  `PolicyError` naming the issuer. Keeps "absent" and "empty" distinguishable.

**Integrator note:** ~15 existing call sites in `test_login.py`, `test_end_to_end.py` and
`demo.py` omit the argument and will start raising. They are yours to update, not this
cluster's.

### D-2 — MAJOR. The login path inherits the absent trust store and turns it into a bearer token

**Files:** `login.py:1055–1064`, `:1211–1241`.
**Defect:** `verify_response` passes `trust_store` straight through to `verify_card`. With
it unset the login returns `Outcome.VALID`, and `receipt_for` then signs a receipt.
**[measured]** a full enrollment, challenge and response against `trust_store=None`
produced `LoginResult.ok is True`, card step 13 SKIPPED, and a valid
`aida-receipt.v1.` token for an issuer the verifier has no opinion about whatsoever.
`verify_response` already refuses to run without a `freshness` source and raises a
`PolicyError` naming it a deployment error; the issuer policy deserves the same and does
not get it.

**Required behaviour.**

1. `verify_response` keeps `trust_store: … | None = None` — the reviewer's test passes
   `None` explicitly and asserts on the result. Once Cluster C lands, step 7 receives
   `Outcome.UNEVALUATED` and returns it; make the step-7 detail name the cause explicitly
   (`"card step 13 (policy): no issuer trust store was supplied"`) rather than relying on
   the generic pass-through, and do **not** collapse `UNEVALUATED` into `INVALID`.
2. `receipt_for` gains a second guard beyond `result.ok`: refuse when `result.card` is
   None, or when `result.card.check("policy").status is not CheckStatus.PASSED`.

   ```
   "a receipt is minted only for a login whose policy step ran and passed"
   rule="the ordered login verification"
   ```

   `result.ok` alone is not enough: a caller can hand-build a `LoginResult`, and the
   receipt is the artifact that travels.

**Regression tests:** un-xfail `test_login_without_a_trust_store_does_not_mint_a_receipt`.
Add `test_receipt_for_refuses_a_result_whose_policy_step_was_skipped` (construct a
`LoginResult` whose `card` has step 13 SKIPPED but `outcome=VALID`; assert `PolicyError`).

### D-3 — MINOR. The nonce store and the deny-list only shrink when someone remembers

**Files:** `login.py:451–469` (`FileNonceStore.purge`, `.burn`), `receipts.py:536–550`
(`FileDenyList.purge`, `.is_denied`).
**Defect:** both `purge` implementations are correct and **are never called** — not on
mint, not on burn, not on a timer, not from anywhere in the package. **[measured]** five
mints leave five files; a sixth an hour later leaves six. `challenge()` is the
unauthenticated front of the login protocol, so this is one file per request, forever, for
an anonymous caller. `FileNonceStore.burn` also renames to
`<digest>.json.<hex>.burned` and unlinks it in a `finally` with `except OSError: pass`;
`purge` globs `*.json` and never sees the leftovers, so a failed unlink — routine on
Windows with a concurrent reader — leaks permanently. Neither `is_denied` checks
`expires_at`, so the TTL member has no reader outside `purge`.

**Required behaviour.**

1. `FileNonceStore.__init__(root=None, *, purge_every: int = 1)` (D7). `mint` sweeps
   before it creates the new record, once every `purge_every` mints (an instance counter).
   The default is 1 because the reviewer's test mints five expired records and one fresh
   one and asserts exactly one file survives.
2. `FileNonceStore.purge` globs `*.json` **and** `*.burned` and unlinks a `.burned`
   leftover unconditionally — it is by definition already consumed.
3. `FileDenyList.__init__(root=None, *, purge_every: int = 1)`; sweep inside `_write`.
4. `FileDenyList.is_denied` reads the entry's `expires_at`: a **present and unexpired**
   entry is denied; a present but **expired** entry is unlinked and reported not-denied,
   which gives the TTL member a reader. `claim_once` is untouched — its atomicity is the
   single-use guarantee and must not acquire a read-then-delete step.

**Regression tests:** un-xfail `test_an_expired_nonce_does_not_survive_the_next_mint`. Add
`test_a_burned_nonce_leftover_is_swept` (create a `<digest>.json.<hex>.burned` by hand,
mint, assert it is gone) and `test_an_expired_deny_entry_stops_denying`.

### D-4 — MINOR. `decode_receipt` has no size cap and the same uncaught `RecursionError`

**File:** `receipts.py:308–381`.
**Defect:** every other entry point in the package has a cap (`MAX_CARD_BYTES`,
`MAX_ENVELOPE_BYTES`, `MAX_DOCUMENT_BYTES`); `verify_receipt` will base64-decode and
JSON-parse a token of any length. **[measured]** a 4 MB token is fully decoded before it is
rejected. `_parse_claim_bytes` catches `ValueError` only, so the same 20,000-deep payload
that crashes `verify_card` crashes `decode_receipt`. A receipt arrives on an
unauthenticated path and is parsed before anything else.

**Required behaviour.**

1. `MAX_RECEIPT_BYTES = 8 * 1024` (D7). `decode_receipt` checks `len(token)` **before** the
   base64 decode, immediately after the `isascii` check, raising `EncodingError` with the
   existing `_TOKEN_SHAPE` rule. The nine-claim set canonicalizes to a few hundred bytes;
   8 KiB is generous.
2. `MAX_JSON_DEPTH = 8` and the same two-part guard as C-4 in `_parse_claim_bytes` — a
   depth pre-scan raising `CanonicalizationError`, plus
   `except (ValueError, RecursionError)`. The claim set is flat, so 8 is generous.

**Regression tests:** un-xfail
`test_a_deeply_nested_receipt_payload_is_rejected_not_a_crash`. Add
`test_an_oversized_receipt_is_rejected_before_it_is_decoded`: build a 4 MB token and
assert both that it raises and that the call completes in well under 50 ms.

---

## Cluster E — `issuers.py`, `door.py`, `trust.py`

Owns: `id/aida_id/issuers.py`, `id/aida_id/door.py`, `id/aida_id/trust.py`. Consumes
`store.exclusive_lock` (D0) from Cluster A and `LoginResult` / `ReceiptVerification` from
Cluster D's module — code against the declaration.

### E-1 — MAJOR. The key-pin machinery is never on the resolution path

**File:** `issuers.py:479–592`.
**Defect:** the module docstring states the rule — *"A key the verifier cannot reach from
its pin by an unbroken chain of `issuer_key_added` blocks is an alarm, not a routine
re-pin"* — and `follow_key_history`, `reachable_key_ids`, `accept_rollover` and `PinStore`
all implement it correctly. `IssuerDirectory.resolve` calls none of them; `__slots__` is
`('fetcher', 'max_age_seconds', 'max_bytes', '_sets', '_documents')`. **[measured]**
publishing a well-known document carrying a completely unrelated key, then calling
`resolve(..., force=True)`, silently installed the attacker's key set with no alarm and no
comparison against anything. `IssuerDirectory.__call__` **is** the documented step-8
resolver, so the verifier that actually runs the card procedure is the one with no
pinning. `trust.TrustStore.first_contact` does raise on a changed `key_id`, but only for
the first-contact record, and nothing forces resolution through it.

**Required behaviour** (D5).

1. `_accepted: dict[str, set[str]]` — the in-memory pin, kept **unconditionally**, so
   `IssuerDirectory(fetcher)` (the form the reviewer's test constructs) pins on first
   contact. `pins: PinStore | None` only makes it durable across a restart; when supplied,
   seed `_accepted` from `pins.read(issuer)` on first use and write the advanced `KeyPin`
   on every change.
2. Onion issuers never consult it: the address is the key.
3. After a successful fetch and parse, compute
   `new = {k.key_id for k in resolved.keys} - self._accepted.get(locator, set())`.
   * First contact (`locator` absent from `_accepted`): TOFU — seed `_accepted[locator]`
     with every key id in the document and write a `KeyPin` naming the first `active` key.
   * `new` non-empty and `self.keychain is None` → **`PinAlarm`**. A verifier that cannot
     walk the attested history cannot accept a rollover, and installing the key anyway is
     the silent re-pin the module calls an alarm.
   * `new` non-empty with a `keychain`: for each id, `accept_rollover(pin,
     self.keychain(locator), key_id=id, now=stamp)`. Success adds it to `_accepted` and
     advances the pin; failure propagates `PinAlarm` unchanged.
4. `_accepted` is monotonic — a key disappearing from the document is a retirement, not an
   alarm, and it can no longer sign anything anyway because it is not in the key set.
5. `__call__` catches `AidaIdError` as it does today **except `PinAlarm`, which it
   re-raises**. A pin alarm is a security event, not a fetch failure, and must not be
   flattened into "unresolvable issuer".

**Regression tests:** un-xfail `test_resolving_a_swapped_issuer_key_raises_the_pin_alarm`.
Add:

* `test_a_rollover_attested_by_the_key_history_is_accepted`: supply a `keychain` source
  whose chain introduces the new key signed by the pinned one; assert `resolve` succeeds
  and the pin advanced.
* `test_a_pin_alarm_is_not_flattened_into_an_unresolvable_issuer`:
  `pytest.raises(PinAlarm)` through `directory(issuer)`, the `__call__` form.

### E-2 — MAJOR. A door admits on a card alone, with no proof of key possession

**Files:** `door.py:406–523`, `:601–625`, `:382–403`.
**Defect:** `Door.admit(card)` runs `verify_card` and, if the policy is met, writes a
membership and returns `ADMITTED`. There is no nonce, no device signature, no receipt and
no requirement that the presenter hold any key. A card is designed to be portable, public
and served by lookup, so possession of a copy is evidence of nothing. **[measured]** a
byte-for-byte copy of a valid card, presented by a party holding none of its keys, was
`ADMITTED` and a membership row was written. Compounding it: `verify_for` never passes a
`generation_source`, so step 12 is **always** SKIPPED and `claims_current_state` is always
False — and no code path in `door.py` reads `claims_current_state`. A card superseded by a
recovery rebind, or one whose device was revoked, still opens the door until `expires_at`
(up to 90 days).

**Required behaviour** (D6).

1. `PlaceRequirement` gains `audience: str = ""` and `allow_card_only: bool = False`, both
   serialized.
2. `check_admission` gains `proof: LoginResult | ReceiptVerification | None = None`.
3. When `place.allow_card_only` is False and `proof is None`: `Admission.DENIED`, todo
   *"log in from a device this card names and present the receipt; a card is public and
   proves nothing on its own"*, detail *"no proof of key possession was presented"*.
4. When a `proof` is supplied it MUST bind to the same subject as the card:
   * `LoginResult`: `proof.ok` is True and `(proof.issuer, proof.ain)` equals the card's
     pair. Otherwise `Admission.INVALID`.
   * `ReceiptVerification`: `proof.subject` equals the card's pair **and**
     `proof.claims["audience"]` is byte-equal to `place.audience`. A receipt proof
     presented at a door whose `audience` is `""` raises `PolicyError` — a door that
     accepts receipts must name the audience they were minted for, and an unset audience
     accepting any receipt is the same defect as D-1.
5. When `place.allow_card_only` is True, `check_admission` MUST refuse when
   `verification.claims_current_state` is False: `Admission.DENIED`, todo naming that the
   door needs a chain or checkpoint. An offline door is a deliberate configuration; an
   offline door that cannot tell a superseded card from a live one is not.
6. `Door.check` and `Door.admit` forward `proof`. `verify_for` continues to forward
   `**verify_options`, so a door that wants step 12 passes `generation_source=` — document
   that on `Door.check`.

**Regression tests:** un-xfail `test_a_door_does_not_admit_on_a_card_alone`. Add:

* `test_a_door_admits_on_a_receipt_for_its_own_audience`: same fixture plus a
  `ReceiptVerification` for `place.audience`; assert ADMITTED.
* `test_a_receipt_for_another_audience_does_not_open_this_door`.
* `test_an_offline_door_refuses_a_card_whose_freshness_was_not_established`:
  `allow_card_only=True`, no `generation_source`; assert DENIED.

### E-3 — MINOR. `require_ain` is imported from the normalizing family and applied to a signed member

**Files:** `door.py:63` (import), `:457` (`check_admission`), `:561–567`
(`membership_path`).
**Defect:** `door.py` imports `require_issuer`, `require_stage`, `stage_at_least`,
`stage_rank` from `card` — the strict, rejecting family — and imports **`require_ain` from
`trust`**, which is the normalizing one (`trust.py:119–141`, *"This is the normalize-out
side of the rule"*, `canonical = ain_mod.normalize(value)`). `check_admission` then applies
it to a member of the signed card:
`subject_ain = require_ain(verification.ain or payload.get("ain"))`. This is exactly the
construction §2 forbids — *"a verifier MUST NOT normalize a value inside a signed object
into validity"* — and it is the same shape as the round-two C1 defect on §7.5. It is
currently **masked**: `verify_card` step 5 already rejected a non-canonical AIN. But the
masking is incidental — `verify_for` passes a caller-supplied `CardVerification` through
untouched — the import is inconsistent with every other `require_*` in the same file, and
the one member given normalize-out treatment is the one the charter singles out.

**Required behaviour.** Import **both**, under names that cannot be confused:

```python
from .card import require_ain as require_canonical_ain   # signed values: reject, never repair
from .trust import require_ain as normalize_ain_key      # store keys: normalize once, at the boundary
```

`check_admission:457` uses `require_canonical_ain`. `Door.membership_path` keeps
`normalize_ain_key`, because a path component is not a signed value and operator input
does get normalized once at the boundary. Do not delete either import; the two rules are
both real and the bug was that one name served both.

**Regression test** (new, `tests_v1/test_door.py`):
`test_the_door_refuses_a_non_canonical_ain_from_a_prebuilt_verification` — hand-build a
`CardVerification` whose `ain` is `"aida-xxxx-xxxx-xxxx-c"` (lowercase) and assert
`check_admission` raises rather than normalizing it into validity. Fails against the old
behaviour, which normalizes and proceeds.

### E-4 — MINOR. A per-issuer trust floor may be laxer than the door's own

**File:** `door.py:201–234` (`floor_for`).
**Defect:** the class docstring: *"a per-issuer floor that lowers it is a configuration
error rather than a silently ignored value, because a floor that quietly does nothing is a
trap."* `floor_for` enforces that for `min_stage` **twice** — against the door's own value
and against the trust store's — and for `min_trust` not at all:
`min_trust=self.min_trust if floor.min_trust is None else floor.min_trust`. **[measured]**
a door with `min_trust=8` and `accepted_issuers={ISS: IssuerFloor(min_trust=0)}` yields an
effective floor of 0 for that issuer; the `min_stage` equivalent raises `PolicyError`.

**Required behaviour.** Raise, matching the `min_stage` branch — not `max()`, because the
docstring's whole point is that a floor which quietly does nothing is a trap and silently
raising it back up is still quiet:

```
f"{self.name} sets {locator} at min_trust {floor.min_trust}, below its own {self.min_trust}"
rule=_NOT_LAXER
```

**Regression test:** un-xfail `test_a_per_issuer_trust_floor_may_not_be_laxer_than_the_door`.
Add `test_a_per_issuer_trust_floor_may_be_stricter` (a floor above the door's is accepted
and applied).

### E-5 — MINOR. Concurrent trust updates are lost, and collide on a shared temp file

**Files:** `trust.py:824–886` (`apply`), `:771–822` (`open_row`), `:924–928` (`_commit`).
**Defect:** `apply` reads the row, computes the new score, and writes it. No lock, no
compare-and-set. Two concurrent penalties both read the same starting score and at most one
result survives — while **both** events are appended to the journal, so the audit trail and
the row disagree. It is worse than a plain lost update because `store.write_json` staged
every write through a fixed `path.name + ".tmp"`: **[measured]** on Windows both threads
raised `PolicyError: could not write … [WinError 32]`, the row stayed at 10, and the journal
recorded two −3 events; on POSIX the same code silently last-write-wins. `open_row` has the
same shape (`if self.row(...) is not None: raise`, then write), so two concurrent first
logins both create a row.

**Required behaviour.**

1. The temp-file half is Cluster A's (A-4) — do not duplicate it.
2. Add a private helper `_row_lock(issuer, ain)` returning
   `store.exclusive_lock(self.row_path(issuer, ain))` (D0).
3. `apply` takes the lock **around the whole read-modify-write**, and the
   `row = self.row(locator, subject)` read moves **inside** it. `_commit` stays as it is
   and is called inside the lock.
4. `open_row` takes the same lock around its existence check and its write, so the
   check-then-create is one operation.
5. `set_label` and `first_contact` take it too — same read-modify-write shape.

**Regression tests:** un-xfail `test_two_concurrent_penalties_both_land` (10, two −3, final
4, no errors). Add `test_two_concurrent_first_logins_open_one_row`: two threads calling
`open_row` for one pair; exactly one succeeds, the other raises `PolicyError`, and
`store.events(...)` holds exactly one entry.

---

## Integrator notes — call sites that will break

Not orders; a checklist for whoever lands the five branches.

1. **Land `store.py` (A-4/D0) first.** Clusters B and E import from it.
2. `verify_receipt` — ~15 call sites in `test_login.py`, `test_end_to_end.py` and
   `demo.py` omit `accepted_issuers` and will raise `PolicyError`. Supply the audience's
   configured issuer list at each.
3. `unresolved_recoveries` — 3 call sites (`test_ledger.py:1532,1537`,
   `test_end_to_end.py:775`) gain `now=`. `test_ledger.py:1537`'s `stalled` chain must be
   matured past `expires_at + 72 h + skew` for the assertion to still hold; if it is not,
   advance `now`, do not weaken the predicate.
4. `Outcome.UNEVALUATED` — `door.py:443`'s tuple, both `raise_for_status` methods, and any
   test that enumerates `Outcome`.
5. `PinAlarm` now propagates out of `verify_card` step 8 when an `IssuerDirectory` is the
   resolver. Any caller that treats `verify_card` as total must catch it.
6. `demo.py` builds `IssuerKeySet` without `resolved_at` in places — stamp them.
7. Re-run the v0 suite: `py -m pytest id/identity -q` MUST still report **56 passed**.
8. Final gate: `py -m pytest id/tests_v1 -q` — expect **0 xfailed**, every one of the
   fifteen markers removed, and the new regression tests green.
