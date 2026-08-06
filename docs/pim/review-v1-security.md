# Adversarial security review — AIDA-ID v1 reference implementation

**Scope.** Every file under `id/aida_id/` (13,429 lines across 18 modules) and every file
under `id/tests_v1/` (734 tests, all passing before this review), read against the defect
catalogue of the v0 system in `paper/research/07-current-system-audit.md`.

**Method.** Full read of all source. Every claim marked **[measured]** was executed against
the real code on 2026-08-05, Python 3.12, with `cryptography`, `pydantic` and `rfc8785`
present. Fifteen findings have a failing test in
`id/tests_v1/test_security_findings.py`, marked `xfail(strict=True)` so that fixing a
defect makes the test XPASS and the file stop passing until the marker is removed.

**Verdict: blocking issues.** One critical defect (F-01) lets a replayed phase-2 request
mint an unbounded number of cards for one AIN and leaves that AIN's ledger permanently
unverifiable. Seven further findings are major.

---

## 1. What v1 fixed, and fixed properly

Stated up front because most of v0's catalogue is genuinely closed, and the findings below
should not be read as a verdict on the whole.

| v0 defect | v1 status |
|---|---|
| Silent HMAC downgrade on a missing key | **Closed.** `cryptography` is imported unguarded; `SigningKey.from_pem_file` raises on a missing or unreadable file; there is no MAC anywhere in a signature path. |
| Unpinned canonicalisation | **Closed.** RFC 8785 through the `rfc8785` library, plus an integers-only and safe-range rule on top (`jcs.py`). |
| No domain separation | **Closed.** Seventeen tags, three labels, and `signing_bytes` is the only constructor. No entry point signs arbitrary bytes. |
| Envelope outside the signature | **Closed.** `card_signing_bytes` covers the raw parsed document minus `signature`, and refuses a typed model outright. |
| Unknown fields silently dropped | **Closed.** `extra="allow"`; the signed region is the raw document. |
| No low-order key rejection | **Closed.** All fourteen small-order Ed25519 encodings, the twelve libsodium X25519 encodings, non-canonical point encodings and non-canonical signature scalars. |
| 48-bit fingerprint | **Closed.** 125 bits, 25 Crockford symbols. |
| AIN checksum missing 4.3% of substitutions | **Closed.** Damm over a GF(2⁵) quasigroup, with an exhaustive 32³ property check. |
| Normalisation that filters junk | **Closed.** `crockford.symbol_values` raises on the first out-of-alphabet character. |
| Compiled-in POSIX paths | **Closed.** One configurable root, no literal anywhere. |
| Unsigned ledger blocks | **Closed.** Every block carries an issuer signature over the same bytes the hash covers, keyed by `issuer_key_id`, never by trial. |
| Best-effort ledger writes (`except Exception: pass`) | **Closed.** `_append_durably` fsyncs and rolls back; a failed append raises. |
| Phase-1 claim TOCTOU | **Closed** and well tested — `_create_exclusive` is a real linearization point, with a 24-thread and a 16-wallet thundering-herd test. |
| Trust carried inside the card | **Closed.** `FORBIDDEN_MEMBERS` refuses it at any nesting level. |

Three things I looked for specifically and did **not** find:

- **No path traversal.** Every path component is either a validated canonical AIN
  (`AIDA-XXXX-XXXX-XXXX-C`, closed alphabet), a SHA-256 hex digest (`digest_name`), or a
  `store_slug` that folds every non-`[a-z0-9._-]` byte to `-` and appends a digest of the
  exact input. `_subject_filename` falls back to `store_slug` when the AIN parse fails, so
  even `../../etc/passwd` lands as a slug. **[measured]**
- **No non-`secrets` randomness.** `ain.generate`, `claim.generate_code`, `login.new_nonce`,
  `issuers.NonceStore.mint`, `ClaimStore.account_secret` and `FileNonceStore.burn`'s claim
  suffix all use `secrets`.
- **No non-constant-time secret comparison.** There is no secret to compare: the one MAC
  (`account_ref`) is a storage index that is never compared against caller input, `code_id`
  is a path component, and every signature check goes through OpenSSL. `SigningKey` exposes
  no private bytes, `__repr__` prints only a fingerprint, and no exception message in the
  package carries key material.

---

## 2. Findings

Severity is about the deployed consequence, not the size of the fix.

### F-01 — CRITICAL — `Issuer.phase_two` has the race `phase_one` was rewritten to avoid

`id/aida_id/claim.py:1444-1528`

Phase 1 consumes its code through `_create_exclusive`, observes the outcome before creating
anything that depends on it, and has two dedicated concurrency tests. Phase 2 does none of
that. It reads the reservation, checks `state == RESERVED`, checks `live_binding(ain) is
None`, verifies the signatures, appends the genesis block, appends the device block, mints
the card, and only then writes `BOUND`. Every check is a read; the write that would make
them false comes last.

A phase-2 request is a plain bearer document — statement, `binding_sig`, device entry — so
anyone who can replay it can run the race.

**[measured]** eight concurrent copies of one valid phase-2 request:

- all eight returned an `Enrollment`, each with a **distinct, fully valid, issuer-signed
  card** for one AIN;
- the chain holds sixteen blocks, `binding, device_added` repeated eight times;
- `verify_chain` → `ChainError: block 2: block 0 is the binding event and no later block
  carries it`;
- `Issuer.live_binding` therefore raises `ClaimStoreError` for that AIN **forever** — the
  fail-closed rule turns the corruption into a permanent denial of service on the identity.

The blast radius is not limited to the racing holder: `live_binding` is what
`_refuse_if_slot_taken` and `phase_two` consult, and `freshness_from_chain` reads the same
file, so the AIN can never be re-enrolled, logged in with, or verified for freshness again.

**Fix.** Make the RESERVED→BOUND transition the linearization point, the way phase 1 does:
an exclusive-create on a per-AIN or per-`code_id` marker taken *before* the first ledger
append, whose outcome is observed before anything downstream exists. Separately, reorder —
`card_mod.mint` currently runs *after* both ledger appends, so a mint failure (an
out-of-range `card_lifetime_days`, say) also leaves a live binding on the chain with the
reservation still `RESERVED` and the AIN permanently unenrollable.

Test: `test_concurrent_phase_two_mints_one_card_and_one_genesis`.

### F-02 — MAJOR — the ledger writer builds chains its own verifier rejects

`id/aida_id/ledger.py:2237-2278` and `:1477-1518`

`LedgerStore.append` validates the block against `_check_block_shape` and
`check_detail_members`, both of which are position-independent. The rules that *are*
position-dependent — `genesis is block 0 and only block 0`, and the `genesis_only` member
handling — live only in `_check_genesis`, which runs at verify time. So `append` will write
a second `binding` block at index 1 and report success.

**[measured]** two sequential `append(ain, "binding", …)` calls produce a two-block file
that `verify_chain` rejects at block 1. Because the ledger is append-only there is no
recovery. This is the mechanism that makes F-01 permanent rather than merely messy.

**Fix.** Run the genesis predicate inside `append` against the index it just computed, and
add the same check to `append_block`. More generally: every rule the verifier enforces
should be enforced by the writer, and a test that asserts `append` and `verify_chain` agree
on the same corpus would have caught this.

Related, same file, `_exclusive` (`:2084-2117`): the chain lock is a bare `O_EXCL` lock file
with no owner, no timestamp and no staleness recovery. A process that dies while holding it
leaves a file that makes every future append to that chain fail after a 10-second timeout.

Test: `test_the_ledger_writer_refuses_a_block_its_own_verifier_would_reject`.

### F-03 — MAJOR — the uniform claim refusal discloses the reason

`id/aida_id/claim.py:136-152`, `errors.py:14-18`

`ClaimError.__init__` fixes `message` to `UNIFORM_REFUSAL` precisely so that "unknown code",
"already used" and "wrong key" cannot be told apart. But it passes `reason` through as
`rule`, and `AidaIdError.__init__` renders `str(exc)` as `"<message> [rule: <rule>]"`. The
rule string is different for almost every refusal:

```
'the claim could not be completed [rule: a claim code is consumed exactly once, ...]'   unknown / consumed
'the claim could not be completed [rule: claim codes expire after 600 s]'               expired
'the claim could not be completed [rule: issuance idempotency is keyed on (code_id, root_key)]'  wrong key
'the claim could not be completed [rule: the claim endpoint refuses any AIN with a live binding (AR-1)]'
'the claim could not be completed [rule: at most one outstanding enrollment per channel account (AR-4)]'
```
**[measured]**

A server that returns `str(exc)` — the obvious thing to do with an exception whose entire
documented purpose is to be uniform — reinstates the oracle. The holder of a stolen code
learns whether it is live, expired, spent, or already bound to someone else's key.

The refusal surface is also not uniform in *type*: `phase_one` and `phase_two` can raise
`ClaimStoreError`, `EncodingError` and `PolicyError` with fully detailed messages, several
of which include absolute store paths and the AIN.

**Fix.** Make the wire form a property of the class, not of the caller's formatting choice:
override `__str__` to the uniform string, keep `reason` and `rule` as attributes, and give
the claim endpoints a single `except AidaIdError` that maps everything to one response — the
way `LoginResult.wire_error` already does for login.

Test: `test_every_claim_refusal_presents_the_same_string`.

### F-04 — MAJOR — a card with no trust store consulted is reported VALID

`id/aida_id/card.py:1800-1803`

When `trust_store is None`, step 13 is recorded as SKIPPED and the function returns
`Outcome.VALID`. `CardVerification.ok` is True and `__bool__` is True, so
`if verify_card(doc): admit()` admits a card from any issuer on earth.

**[measured]** a card minted by a freshly generated key for `https://evil.example.test`
verifies `VALID` with `skipped = ('size', 'parse', 'freshness', 'policy')`.

The module's own prose says the trust store defaults to deny. It does — but only if it is
present. The absence of the deciding input yields the permissive answer, which is the same
shape as v0's HMAC downgrade: a missing input weakens the verdict instead of failing it.

**Fix.** Make `trust_store` a required argument, or return a fourth outcome
(`UNEVALUATED`) whose `ok` is False. `IssuerPolicy()` already defaults to `honor="none"`, so
defaulting `trust_store` to `{}` would also do it.

Test: `test_a_card_from_an_unknown_issuer_is_not_valid_without_a_trust_store`.

### F-05 — MAJOR — the login path inherits F-04 and turns it into a bearer token

`id/aida_id/login.py:1055-1064`, `:1211-1241`

`verify_response` passes `trust_store` straight through to `verify_card`. With it unset the
login returns `Outcome.VALID`, and `receipt_for` then signs a receipt.

**[measured]** a full enrollment, challenge and response against `trust_store=None` produced
`LoginResult.ok is True`, card step 13 SKIPPED, and a valid `aida-receipt.v1.` token for an
issuer the verifier has no opinion about whatsoever.

`verify_response` already refuses to run without a `freshness` source, and raises a
`PolicyError` naming it a deployment error. The issuer policy deserves exactly the same
treatment and does not get it.

Test: `test_login_without_a_trust_store_does_not_mint_a_receipt`.

### F-06 — MAJOR — an issuer key set with no `resolved_at` skips the staleness ceiling

`id/aida_id/card.py:1682-1694`

`IssuerKeySet.resolved_at` is `str | None`. Step 8 refuses a set older than
`KEY_SET_MAX_AGE_SECONDS`, but when `resolved_at is None` it appends a warning that reads
*"a set older than 86400s MUST NOT be honoured"* and then honours it. **[measured]** —
`Outcome.VALID`, with that exact warning attached.

The ceiling exists so that a key whose status has become `revoked` stops verifying within a
day. Omitting one optional member removes the ceiling entirely, and the warning is only
visible to a caller who reads `result.warnings` — nothing in `login`, `door` or `trust`
does.

**Fix.** Require `resolved_at`. `IssuerDirectory.resolve` and `onion_key_set` already set
it; the `None` case exists only for hand-built sets, which is exactly the case that should
not get a weaker check.

Test: `test_a_key_set_that_does_not_state_its_age_is_refused`.

### F-07 — MAJOR — `card.mint` signs members it never verified

`id/aida_id/card.py:1208-1234`

`mint` does the right thing first: it rebuilds the binding statement from its arguments,
verifies `binding_sig` over it, and verifies every device's `root_sig` over the rebuilt
six-member attestation. Then:

```python
payload.update(dict(payload_extensions or {}))
...
document.update(dict(extensions or {}))
```

Neither update is restricted to unregistered names. `payload_extensions={"root_key": …}`
replaces the key whose binding was just verified; `{"devices": [...]}` replaces the entries
whose attestations were just verified; `extensions={"issuer": …}` replaces the locator the
binding was built against. `Card.model_validate` then checks *shape*, not signatures, and
the issuer signs the substituted document.

**[measured]** `mint(..., payload_extensions={"root_key": other.public_key})` produced a
card carrying `other`'s key with the issuer's signature over it.

The resulting card is rejected downstream (step 10 fails), so this is not a forgery
primitive — it is the "the issuer verifies before it signs" invariant being false, and an
issuer that hands a caller-supplied extension map through to `mint` produces silently dead
cards.

**Fix.** Refuse an extension name that collides with `PAYLOAD_MEMBERS` or
`ENVELOPE_MEMBERS`, or apply extensions before verification rather than after.

Test: `test_mint_extensions_cannot_overwrite_a_verified_member`.

### F-08 — MAJOR — the key-pin machinery is never on the resolution path

`id/aida_id/issuers.py:538-592`

The module docstring states the rule: *"A key the verifier cannot reach from its pin by an
unbroken chain of `issuer_key_added` blocks is an alarm, not a routine re-pin."*
`follow_key_history`, `reachable_key_ids`, `accept_rollover` and `PinStore` all implement
it correctly.

`IssuerDirectory.resolve` calls none of them. It has no `PinStore`, no `KeyPin` and no
reference to a key-history chain — `__slots__` is `('fetcher', 'max_age_seconds',
'max_bytes', '_sets', '_documents')`. **[measured]** publishing a well-known document
carrying a completely unrelated key, then calling `resolve(..., force=True)`, silently
installs the attacker's key set with no alarm and no comparison against anything.

`IssuerDirectory.__call__` is the documented step-8 resolver. So the verifier that actually
runs the card procedure is the one with no pinning, and pinning is opt-in for a caller who
remembers to wire it up. `trust.TrustStore.first_contact` does raise on a changed
`key_id`, but only for the *first-contact record*, and nothing forces resolution through it.

**Fix.** Give `IssuerDirectory` a `PinStore` and call `accept_rollover` (or refuse) whenever
a resolution introduces a `key_id` that is not the pinned one.

Test: `test_resolving_a_swapped_issuer_key_raises_the_pin_alarm`.

### F-09 — MAJOR — a door admits on a card alone, with no proof of possession

`id/aida_id/door.py:406-523`, `:601-625`

`Door.admit(card)` runs `verify_card` and, if the policy is met, writes a membership and
returns `ADMITTED`. There is no nonce, no device signature, no receipt and no requirement
that the presenter hold any key. A card is designed to be portable, public and served by
lookup, so possession of a copy is not evidence of anything.

**[measured]** a byte-for-byte copy of a valid card, presented by a party holding none of
its keys, was `ADMITTED` and a membership row was written.

Compounding it: `verify_for` never passes a `generation_source`, so step 12 is always
SKIPPED and `claims_current_state` is always False — and no code path in `door.py` reads
`claims_current_state`. A card superseded by a recovery rebind, or one whose device was
revoked, still opens the door until `expires_at` (up to 90 days).

**Fix.** Either take a verified `ReceiptVerification` rather than a card, or require a
`LoginResult`. If admitting on a card is deliberate for an offline door, `check_admission`
should refuse when `claims_current_state` is False unless the caller opts in explicitly.

Test: `test_a_door_does_not_admit_on_a_card_alone`.

### F-10 — MAJOR — an issuer can permanently retire a holder's device with no holder signature

`id/aida_id/ledger.py:191-205`, `:1569-1580`

The `device_revoked` row's `authority: "issuer"` branch requires only `("reason",)` — no
statement, no signature — and the row's own note says *"an issuer-authorized revocation is
advisory only"*. `_advance_state` does not read `authority`: it marks the device revoked in
`devices` and adds it to `retired_device_ids`, and `device_added` then refuses to re-add
that identifier ever, on any chain, for any verifier.

So the "advisory" action is irreversible and universally honoured. A holder whose device the
issuer revokes cannot re-attest that key even with a valid root signature, because the
device id is the fingerprint of the key.

**Fix.** Either make an issuer-authority revocation reversible (a separate
`device_reinstated` event), or drop the "advisory" claim from the row note and document the
issuer as having unilateral, permanent device authority. The current text and the current
behaviour cannot both be right.

*(No test: the behaviour is correct per the code and wrong per the prose, so a test would
pin one reading of an ambiguity. Flagged for a spec decision.)*

### F-11 — MINOR — deep JSON nesting escapes as an untyped `RecursionError`

`id/aida_id/card.py:1401-1424`, `receipts.py:347-381`

`parse_document` and `_parse_claim_bytes` both catch `ValueError`. CPython's JSON scanner
raises `RecursionError` (a `RuntimeError`) on deeply nested input, so it propagates out of
`verify_card` and `decode_receipt` uncaught.

**[measured]** a 40,009-byte card — well under the 65,536-byte cap — consisting of
`{"card": [[[…]]]}` at depth 20,000 crashes `verify_card` with
`RecursionError: maximum recursion depth exceeded`. The same payload crashes
`decode_receipt`.

Related, same area: **`decode_receipt` has no size cap at all.** Every other entry point in
the package has one (`MAX_CARD_BYTES`, `MAX_ENVELOPE_BYTES`, `MAX_DOCUMENT_BYTES`);
`verify_receipt` will base64-decode and JSON-parse a token of any length. **[measured]** a
4 MB token is fully decoded before it is rejected.

**Fix.** Catch `RecursionError` alongside `ValueError` and re-raise as
`CanonicalizationError`, or pre-scan the nesting depth. Add a `MAX_RECEIPT_BYTES` and check
it in `decode_receipt` before the base64 decode.

Tests: `test_a_deeply_nested_card_is_rejected_not_a_crash`,
`test_a_deeply_nested_receipt_payload_is_rejected_not_a_crash`.

### F-12 — MINOR — a per-issuer trust floor may be laxer than the door's own

`id/aida_id/door.py:201-234`

`PlaceRequirement`'s docstring: *"a per-issuer floor that lowers it is a configuration error
rather than a silently ignored value, because a floor that quietly does nothing is a trap."*
`floor_for` enforces that for `min_stage`, twice — against the door's own value and against
the trust store's. For `min_trust` it does not enforce it at all:

```python
min_trust=self.min_trust if floor.min_trust is None else floor.min_trust,
```

**[measured]** a door with `min_trust=8` and `accepted_issuers={ISS: IssuerFloor(min_trust=0)}`
yields an effective floor of 0 for that issuer. The `min_stage` equivalent raises
`PolicyError`.

**Fix.** `max(self.min_trust, floor.min_trust)`, or raise, matching the `min_stage` branch.

Test: `test_a_per_issuer_trust_floor_may_not_be_laxer_than_the_door`.

### F-13 — MINOR — concurrent trust updates are lost, and collide on a shared temp file

`id/aida_id/trust.py:824-886`, `:924-928`; `store.py:192-208`

`TrustStore.apply` reads the row, computes the new score, and writes the row. No lock, no
compare-and-set. Two concurrent penalties both read the same starting score and at most one
result survives — while both events are appended to the journal, so the audit trail and the
row disagree.

It is worse than a plain lost update because `store.write_json` stages every write through
a fixed `path.name + ".tmp"`. Two writers to one store key therefore fight over one
temporary file. **[measured]** on Windows both threads raised
`PolicyError: could not write … [WinError 32]`, the row stayed at 10, and the journal
recorded two −3 events. On POSIX the same code silently last-write-wins.

`open_row` has the same shape (`if self.row(...) is not None: raise`, then write), so two
concurrent first logins both create a row.

**Fix.** Give the temp file a unique suffix (`secrets.token_hex`) in `store.write_json`, and
serialize `apply` per `(issuer, ain)` — the ledger's `_exclusive` pattern is already in the
codebase.

Test: `test_two_concurrent_penalties_both_land`.

### F-14 — MINOR — the nonce store and the deny-list only shrink when someone remembers

`id/aida_id/login.py:451-469`, `receipts.py:536-550`

`FileNonceStore.purge` and `FileDenyList.purge` are correct and are never called — not on
mint, not on burn, not on a timer, not from anywhere in the package. **[measured]** five
mints leave five files; a sixth mint an hour later leaves six.

`challenge()` is the unauthenticated front of the login protocol, so this is a
one-file-per-request growth path for an anonymous caller. `FileNonceStore.burn` also renames
to `<digest>.json.<hex>.burned` and unlinks it in a `finally` with `except OSError: pass`;
`purge` globs `*.json` and never sees the leftovers, so a failed unlink (routine on Windows
with a concurrent reader) leaks permanently.

Neither `is_denied` implementation checks `expires_at`, so a deny entry outlives its own
TTL — fail-closed, and harmless, but it means the TTL member currently has no reader
outside `purge`.

**Fix.** Sweep opportunistically on mint (bounded, e.g. every N mints), and glob
`*.burned` in `purge`.

Test: `test_an_expired_nonce_does_not_survive_the_next_mint`.

### F-15 — MINOR — identifier normalisation does full work before the length check

`id/aida_id/ain.py:114-140`, `claim.py:205-249`

Both functions ASCII-uppercase the whole string (a per-character generator), run five
`str.replace` passes, fold confusables over every character, and build a complete
symbol-value list — and only then compare the length against 13 or 31.

**[measured]** a 5,000,000-character string costs ~1.15 s of CPU in each function to
reject; the two together took 2.36 s. Both sit on the unauthenticated edge:
`require_canonical_code` is called from `_parse_claim_message` before any signature check,
and `code_id` calls `normalize_code`.

**Fix.** Reject on raw length first — no valid input exceeds a few dozen characters even
with generous separator padding.

Test: `test_an_oversized_identifier_is_rejected_before_it_is_processed`.

---

## 3. Observations that did not become findings

Noted because a reader of this review will look for them.

- **A parsed card gets a weaker parse than a serialized one.** `verify_card` skips step 1
  (size) and step 2 (I-JSON, no duplicate members) when handed a `Mapping`, and records the
  skip honestly. `login.verify_response` re-imposes the size cap but the duplicate-member
  rule only runs when the envelope arrived as bytes. Documented behaviour, but it is a
  weaker check reachable by choosing an argument type.
- **`check_consistency` verifies nothing.** It reads `checkpoint["tip_hash"]` and
  `blocks[i]["hash"]` and advances the pin from them, with no call to `verify_checkpoint` or
  `verify_chain`. A caller who forgets the separate verification step advances a pin from
  unauthenticated input. `Pin.from_json` likewise does `cls(**{name: raw[name] …})` with no
  validation of any member.
- **Login step 5 uses a key from a not-yet-verified card.** The device signature is checked
  against `entry["sign_key"]` at step 5; the card's envelope signature is step 7. Sound
  overall — step 7 still has to pass, and step 11 rebinds `device_id` to the fingerprint of
  that key — but it inverts the "resolve the key before you use it" ordering the card
  procedure is careful about.
- **`ClaimStore.account_secret`** accepts `AIDA_ID_ACCOUNT_SECRET` as raw UTF-8 bytes with
  only a length check, so 32 identical characters pass; and `bytes.fromhex(record["secret"])`
  raises an unwrapped `ValueError` on a corrupted store file rather than `ClaimStoreError`.
  The on-disk file is created `0o600`, which Windows ignores.
- **Durability asymmetry.** `ledger._append_durably` fsyncs the parent directory on POSIX;
  `store.write_json` and `ledger._write_json_durably` do not, so a crash after `os.replace`
  can lose the rename.
- **No rate limiting anywhere.** CP-8 declares it a property of the deployment, and the
  package offers no hook. Worth saying in the spec rather than only in a protocol comment.
- **`unresolved_recoveries`** is a public function over arbitrary blocks and will
  `TypeError` on `sorted()` if a block carries no `recovery_id`.

---

## 4. Running the tests

```
py -m pytest id/tests_v1 -q
# 734 passed, 15 xfailed

py -m pytest id/tests_v1/test_security_findings.py -q --runxfail
# 15 failed -- each with the finding's own assertion
```

The findings file uses `xfail(strict=True)`, so a fix produces XPASS and the suite fails
until the marker is removed. That is deliberate: it makes each fix land with its own
regression test rather than with a deleted one.
