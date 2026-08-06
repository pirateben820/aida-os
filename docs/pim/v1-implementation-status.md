# AIDA-ID v1 — implementation status

The reference implementation of the v1 specification lives in
`id/aida_id/`, with its tests in `id/tests_v1/`. It is **additive**: the v0
system in `id/identity/` is untouched and its 56 tests still pass.

Verified by running it on Windows, 2026-08-06, **after the round-two repair
and the charter v1.5 re-triage that followed it**.

```
py -m pytest id/tests_v1 -q     947 passed, 0 failed, 0 skipped, 0 xfailed
                                (three consecutive runs: 92.4 s, 95.7 s, 100.7 s)
py -m pytest id/tests    -q      56 passed
py -m aida_id.demo               completes, exit 0, no arguments, no network
vector harness                   1569 rows, 0 not PASS, 0 parse warnings, V0-V26
git status --porcelain id/identity   empty
```

**One of those three runs took 100.7 s, and that number used to be the
deadline.** `test_login.py` reads `NOW = now_ts()` once at collection and
`test_expired_challenges_are_purged` spends 200 s of the ±300 s skew
tolerance, so while the fixture store ran on the wall clock this file carried
an undeclared deadline of 100 s of elapsed suite runtime — it passed at the
85 s the round-two orders recorded and failed at 173 s, with a message about
clock skew that named nothing about the suite's speed. The repair is one
clock, not a wider tolerance: the fixture stores now take the fixture clock,
and the wall-clock bound R-08 bought is asserted separately against a store
that still has it.

That the class is *closed* rather than *moved* was checked by making the suite
arbitrarily slow rather than by reading it. A plugin sleeping 330 s between
collection and execution — past `SKEW_SECONDS` — was run against the whole
suite:

```
SLOWSUITE_DELAY=330 py -m pytest id/tests_v1 -q -p slowsuite
                                947 passed in 427.49 s
```

No test in the suite now depends on how fast the suite runs. This is worth
stating as a method and not just a result: a test whose correctness depends on
elapsed runtime cannot be found by running the suite, only by running it
*slowly*, and nothing in a green report distinguishes the two.

Short version: **the card, the chain, enrollment, login and the receipt are
real and they interlock.** Recovery is real only along the path the
implementation actually walks — the rebind, which is now bound to a published
guardian policy, and whose quorum is **counted, never verified**. Messaging
and the HTTP surface are not built at all, and this document says which is
which rather than letting a reader assume.

## Read this before the rest of the document

**Two review rounds found thirty-seven defects — twenty-four, then thirteen —
in a suite that was passing every test it had, both times.** That is the fact
this document has to lead with, because it is the only honest calibration of
every confidence claim below it. Round one closed twenty-four findings; round
two then found thirteen more, and most of them were round one's own repairs.

The number that matters is not thirty-seven. It is that **the suite was green
on the morning of each review.** 734 tests passed while twenty-four defects
were live; 847 passed while thirteen more were. A passing suite established,
on both occasions, only that the code agreed with the questions somebody had
already thought to ask — and the reviews' whole yield was questions nobody
had. Three of round two's thirteen were a *correct* round-one fix applied to
the one site an order named and not to the class it belonged to, which means
even a defect that has been found, understood and repaired is not thereby
closed.

**What that means for confidence, stated as a prediction rather than a
posture:** a third adversarial review of this tree is more likely than not to
find defects, and the base rate says roughly one per thirty tests. Nothing
below should be read as "verified" in any sense stronger than "this
implementation agrees with the paper's published vectors and with itself".

| | round one | round two |
|---|---:|---:|
| Findings against the tree | 24 | 13 |
| Of those, **introduced by the previous round's repair** | — | 8 of 13 |
| Of those, **the previous round's fix applied to part of its class** | — | 3 of 13 |
| Reviews returning BLOCKING | 2 of 2 | 2 of 2 |
| Tests passing when the review started | 734 | 847 |

The eight repair-introduced defects were not careless. Each was a correct fix
with a consequence its author did not walk one step further:

- The F-14 disk leak was closed by sweeping the nonce store on every mint.
  The sweep read every record, so `challenge()` — the *unauthenticated* front
  of the login protocol — became O(outstanding): 427 ms at 2000 nonces, a
  single-threaded verifier saturating at about six challenges a second. A
  bounded disk leak was traded for an unbounded processing cost on the same
  anonymous path.
- That same sweep took its clock from the record being minted. `issued_at` is
  a public parameter, so one challenge stamped ten years out emptied the store
  and made every login in flight unredeemable.
- The mtime grace that makes a "created then written" record safe was written
  for `FileNonceStore.purge` and not for `FileDenyList._sweep` beside it, so
  the deny list deleted entries it could not read — and a deleted deny entry
  is a **spent receipt made presentable again**.

**Three of the thirteen were the previous round's fix applied to the site the
order named and not to the class it belonged to.** That is the finding of
round two and the reason this round's method changed: an issuer-authority
device revocation was made inert on the `issuer` branch and the `guardians`
branch beside it still reached the same permanent state change; the
not-laxer rule was enforced for `min_trust` and not for its sibling
`initial_trust`; the concurrency lock was applied to four trust writers and
not to the fifth, which happens to be the one an operator uses to revoke a
compromised issuer.

**What that says about the remaining confidence.** Two review rounds have now
found a defect roughly every thirty tests, in a suite that was green each
time. The suite is a floor, not a ceiling: it says the code agrees with what
somebody already thought to ask. Nothing here has been run against another
implementation, and no round has yet ended without a review finding something
the previous round's repair created. **Treat the next round as more likely to
find defects than not**, and treat "all tests pass" as the beginning of a
review rather than its conclusion.

Three further calibrations, each of which cost this round something:

- **A green suite did not stop round two's repairs from being wrong twice.**
  Round two's own orders (`FIX-ORDERS-2.md`, Part I) recorded thirteen
  findings as LANDED against 930 passing tests. The re-triage against charter
  v1.5 then deleted one of those repairs outright (Ruling 5 below) and found
  that another had implemented a bullet the specification does not ask for
  and that would reject the paper's own worked example (Ruling 4's
  `effective_at`, below). Passing tests measured that the repairs were
  *internally consistent*, not that they were *right*.
- **The orders are not the authority; the charter is.** Both corrections came
  from reading `DECISIONS.md` and `VECTORS.md` rather than the order file. An
  order names an example and states a reading; where the reading and the
  charter disagree, the code follows the charter and says so in a docstring.
- **The class sweeps found more than the orders did.** Of the defects closed
  in files no order named, every one came from asking "where else does this
  shape occur" rather than from a review finding. That ratio is the argument
  for the method, and it is also the reason to assume the sweep is not
  finished: a sweep finds the shapes someone has already learned to see.

### What round two changed in the method, not just the code

Every order in `FIX-ORDERS-2.md` carries a **sweep** paragraph naming the
defect's *class* and the search that finds every instance of it, and the
report has to say what the sweep found — including "nothing else". A sweep
with no reported result did not happen. Five class sweeps were run
independently of what the four repair clusters reported, and they turned up
four defects no order named:

- **`from_json` read required members with `raw["x"]` in seven store
  readers.** A record that is valid JSON, is an object, and is missing a
  member raised a bare `KeyError` — not an `AidaIdError`, so it walked
  straight through every `except AidaIdError` a caller wrote. Exactly the
  shape the round *did* name at `door.py:420`, where a corrupt record reached
  `MembershipState(...)` and raised a bare `ValueError`. Now one
  `store.require_member` helper, used by `Membership`, `TrustRow`,
  `TrustEvent`, `FirstContactRecord`, `IssuerHonor`, `KeyPin` and
  `ledger.Pin`.
- **`ClaimStore.sweep` raised on a record it could not parse**, and it runs
  inside `mint_code`, so one damaged account file failed *every later
  enrolment at that issuer*, permanently. R-03's defect in a file no cluster
  owned.
- **`ClaimStore.sweep` read every account record on that same path**: measured
  at 402 reads with 200 outstanding enrolments. R-04's defect at an entry
  point R-04's own sweep paragraph named. Budgeted and resuming now, measured
  at 130.
- **The shared sweep's resume cursor could shrink the work below its budget.**
  `names[start : start + budget]` returns only what sorts after the cursor, so
  a directory smaller than the budget was swept a slice at a time however much
  budget was left. Measured: five expired nonce records, a budget of
  sixty-four, **one** dropped per mint. This is why round two's own acceptance
  test for F-14 passed about half the time — the wrap is the fix and it has
  its own regression test.

Every one of the four was watched failing against the tree that carried it
before its repair landed.

The reviewer tests in `test_security_findings.py` were written as
`xfail(strict=True)`. All markers are removed and the bodies are unchanged
except for two, each of which says so in its own docstring: R-01 now asserts
that a stringly-typed policy is *refused* rather than corrected (the ruling
made it a configuration error), and R-08 now asserts that a future-dated
challenge is refused at the door as well as being unable to expire anyone
else's. In both cases the property the reviewer measured is still asserted.

### The integration round: one escalation settled, four class sweeps re-run

Four repair clusters edited disjoint modules and one of them escalated a
question rather than deciding it. It is decided here.

**The escalation: a `rebind`'s `effective_at` is NOT compared to the guardian
policy's, and the cluster that refused the comparison was right.** Charter
v1.5 §9 names two members the block must match byte for byte — `policy_hash`
and `threshold` — and does not name `effective_at`. The two members share a
spelling and nothing else: §10.5.2 fixes the `rebind`'s as `quorum_at +
259200 s`, the maturation instant of *this recovery*, while the policy's is
when *that policy* took effect. The evidence is not interpretive. In the
published `VECTORS.md` V15, the `guardian_policy` at block 2 states
`effective_at 2026-08-07T12:19:52Z` and the `rebind` at index 11 states
`2026-09-04T15:30:00Z` — **a month apart, in the specification's own worked
example.** A verifier requiring them equal would reject the chain the paper
publishes as conformant. `FIX-ORDERS-2.md` Ruling 4's fourth bullet asks for
the comparison and Part II records it as implemented, stricter than the
charter, and unable to reject a conforming chain; all three are wrong, and the
docstring in `_state_rebind` now says so instead of reporting the conflict
unresolved. Ruling 4's other three bullets stand and are enforced.

Six defect classes were then swept across the whole tree, independently of
what the clusters reported. What that turned up:

- **A comment describing a question the charter had since answered — one
  function above the one the sweep checked.** `reconstruct_preimages`'s
  docstring still read *"`guardian_policy` returns nothing: its `root_sig` is
  the single declared exception, whose preimage is the guardian policy itself
  and is deliberately withheld."* Charter v1.5 deleted that exception,
  `_guardian_policy_preimages` has been in `_PREIMAGE_BUILDERS` ever since,
  and every word of the sentence was false about the function it documented.
  It survived because the ordered sweep grepped the phrasings the order
  listed (`not settled`, `is a reading`, `v1.4`, `PENDING-FIXES`) and this
  site spells the same superseded ruling differently. **A sweep keyed on
  phrasings finds phrasings, not the class.**
- **Two named bounds that no check read.** `MAX_CHANNEL_KIND_LENGTH = 32` and
  `ONION_LENGTH` were defined, exported nowhere, referenced nowhere, while the
  numbers they name sat spelled out inside `_CHANNEL_KIND_RE` and
  `_ONION_RE`. Nothing was wrong today; raising the constant tomorrow would
  have moved no check, silently. The tell is the twin one function away —
  `require_handle` reads `MAX_HANDLE_LENGTH` and `require_channel_kind` read a
  regex literal. Both patterns are now built from the constants (verified
  byte-identical), and `ONION_LENGTH`, a pure restatement with no reader, is
  deleted. A constant no check consults is not a check, and the fix is a
  reader or a removal — never a comment.
- **Per-request cost on the anonymous paths, re-measured rather than
  re-read.** A challenge mint reads **0** records at 50, 250 and 1000
  outstanding nonces (16.9 / 16.3 / 21.3 ms). A deny-list write — the
  `verify_receipt` path — caps at **64** reads, the sweep budget, at 250 and
  at 1000. Both are constants; the class holds. The honest residual is that
  both sweeps still `scandir` and sort the whole directory before windowing to
  the budget, so a listing cost of roughly 4 µs per outstanding entry
  survives, against the 0.21 ms per entry the original finding measured.
  Stated rather than claimed away.
- **Two graces cover one nonce-store leftover.** `purge` applies
  `LEFTOVER_GRACE_SECONDS` (60 s); the mint-path sweep reaches the same
  `.burned` files through the shared primitive at `MINT_GRACE_SECONDS` (5 s),
  because a rename preserves the mtime `_stamp_expiry` wrote. Judged safe and
  documented rather than changed: for a live nonce the stamp is in the future,
  so no burn in flight is ever a candidate, and the only reachable race is on
  a nonce that had already expired — where the caller is refused either way,
  with a different message. Adding `.burned` to the shared ignore list was
  rejected: it would blind the automatic path to the leak `purge` exists to
  close.
- **Nothing found** for the coercion class (every configuration member reaches
  its dataclass uncoerced; every numeric guard refuses `bool`, which is an
  `int`), the disappearing-attribute class (two `getattr` calls remain,
  `os.O_BINARY` and `os.O_DIRECTORY`, both genuine platform probes), or the
  lock-coverage class (every read-modify-write of a store file is inside
  `exclusive_lock`, and the three lock-required bodies say so in their
  docstrings).

Six further module-scope constants are defined and never read —
`door._READS_NO_ROW`, `ledger._NO_PARTIAL`, `ledger._ADVISORY_ONLY`,
`login._ATOMIC`, `login._AUDIENCE`, `trust._NO_DELETE`. All six are `rule=`
prose strings that no rejection currently carries, not bounds that a check
would consult, so none of them is a check that looks present and is not.
They are recorded here rather than deleted, because the next reviewer will
find them and should not have to re-derive the distinction.

---

## What is real

| Module | Lines | What it implements |
|---|---:|---|
| `jcs.py` | 133 | RFC 8785 canonicalization; refuses floats and non-finite numbers before they reach signed bytes |
| `tags.py` | 453 | The complete signature-tag registry — eighteen tags, five domain labels (charter v1.6) — and `signing_bytes`, the only constructor of `UTF8(tag) ‖ 0x00 ‖ JCS(obj)` in the package |
| `timefmt.py` | 181 | RFC 3339 UTC `Z` at second precision, the ±5 min skew, and the one validity-window predicate |
| `crockford.py` | 113 | Crockford base-32, ASCII case folding only |
| `ain.py` | 350 | The AIN, the Damm check character over Q32, and the v0 → v1 recomputation |
| `keys.py` | 557 | Real Ed25519 and X25519 only. Exact lengths, non-canonical points rejected, low-order X25519 rejected, 125-bit fingerprints |
| `card.py` | 2077 | The card object, the binding statement, device attestations, and the one canonical thirteen-step verification procedure |
| `claim.py` | 1904 | Claim codes, the channel sub-protocol, and two-phase enrollment with atomic single-use consumption |
| `ledger.py` | 3122 | The per-AIN chain and the issuer key-history chain: eleven and three closed events, signed blocks, holder-signature preimages rebuilt from the block alone, checkpoints, pins, consistency |
| `issuers.py` | 1283 | The well-known document, key resolution and staleness, onion addresses, the signature-form onion ownership proof, key rollover and pins |
| `login.py` | 1781 | The challenge, the seven-step ordered verification, generation-aware freshness, and receipt minting and checking |
| `receipts.py` | 799 | The compact receipt token, its closed nine-claim set, and the replay deny-list |
| `trust.py` | 1120 | Per-verifier issuer honor, trust rows keyed on `(issuer, ain)`, the event history, and trust-on-first-use |
| `door.py` | 1053 | `PlaceRequirement` with `accepted_issuers`, admission, and mute-not-eject review |
| `store.py` | 814 | One configurable store root with a fixed subdirectory per purpose, and the durable-write primitives |
| `demo.py` | 770 | The whole life cycle, narrated, runnable with no arguments |

### What round one newly enforces

Twenty-four findings closed, each with a regression test that fails against
the old behaviour. The single largest class — **four of the twenty-four** —
was one shape: *an omitted argument silently removed a check*, which is v0's
HMAC-downgrade defect reappearing in the code written to eliminate it.

| Input that used to be optional-in-effect | What its absence does now |
|---|---|
| `verify_card(trust_store=…)` | step 13 records **FAILED** and the verdict is `Outcome.UNEVALUATED`, never `VALID`. `{}` remains legal and means default-deny |
| `verify_response(trust_store=…)` | inherits the above at step 7 and propagates `UNEVALUATED`; `receipt_for` additionally refuses a result whose policy step did not pass |
| `verify_receipt(accepted_issuers=…)` | raises `PolicyError`. `()` is legal and denies every issuer |
| `verify_receipt(single_use=True)` with no `deny_list` | raises `PolicyError` — found during integration, not by either reviewer. Asking for one presentation and getting unlimited presentations is the same defect wearing a different argument |
| `IssuerKeySet` with no `resolved_at` | step 8 refuses: no age, no ceiling, no verdict. Onion issuers are the one exemption, because the address *is* the key |
| `unresolved_recoveries(…)` with no `now` | `TypeError` — it is a predicate about maturity and cannot answer without a clock |
| `IssuerDirectory(fetcher)` with no `pins` | pinning still happens; `_accepted` is an unconditional in-memory pin. `pins` only makes it survive a restart |
| `check_admission(…)` with no `proof` | denied unless the door set `allow_card_only=True`. A card is public and proves nothing on its own |

`Outcome.UNEVALUATED` is new and is deliberately kept apart from `UNHONORED`
(a store was consulted and said no) and `INVALID` (the card is not what it
claims), for the reason the charter keeps policy and cryptographic rejections
apart: an operator must be able to tell a misconfiguration from an attack.

Also newly enforced, and previously not enforced anywhere: `policy_seq` never
goes backwards; a `rebind_cancelled` must name a recovery some
`rebind_requested` opened; a device attested after `requested_at` may not veto
that recovery; `LedgerStore.append` runs the genesis predicate so the writer
can no longer build a chain its own verifier rejects; a per-issuer `min_trust`
floor laxer than the door's own raises instead of silently lowering the bar;
and every claim-endpoint refusal leaves by one of two doors — a `ClaimError`
whose entire rendering is the uniform string, or a **redacted**
`ClaimStoreError` carrying no path, AIN or `code_id`.

### What round two newly enforces

| Was | Is |
|---|---|
| `PlaceRequirement.from_json` called `bool()` on `allow_card_only`, so `"false"`, `"no"`, `"0"` and `"off"` all became **True** and built an offline door that admitted a copied card with no proof of possession | the value goes through uncoerced and `__post_init__`'s type guard refuses it. A policy file with a string there is a configuration error and reads as one. `required_agreements`, `accepted_issuers` and `MembershipState` got the same treatment, and `trust.apply` guards `delta` and `to` with `require_delta` / `require_trust` instead of `int()` |
| `keys.verify` and `SigningKey.sign` took no signer role, so the registry's `signers` column governed nine paths and documented twenty | `signer: Signer` is **required and keyword-only** on both. Omission is a `TypeError` at the call site. A default would be the very defect the column exists to prevent |
| `FileDenyList._sweep` deleted an entry it could not parse, and caught a narrower exception family than `duration_seconds` can raise | both stores go through one `store.sweep_expiring_directory`. An entry whose expiry cannot be determined **for any reason** is never deleted: younger than the grace it is left alone, older it is **quarantined**. Nothing propagates out of a sweep |
| `challenge()` cost one record read per outstanding nonce | the record's mtime is stamped with its own `expires_at`, so a sweep decides from the directory entry and reads nothing; and the sweep is budgeted and resumes across calls. Measured: 0 record parses with 40 outstanding |
| the nonce sweep's clock was the minting caller's `issued_at` | a store owns exactly one clock, injectable at construction and defaulting to `now_ts`. `_record` also refuses an `issued_at` outside ±`SKEW_SECONDS` of it |
| `TrustStore.set_honor` was an unlocked read-modify-write on the one file every issuer shares, and `first_contact` called it outside its own lock. Measured: an operator revoking a compromised issuer lost the revocation in 15 of 40 rounds | `_honors_lock` around the read, the write and the journal append. Lock ordering is stated: `_issuer_lock` first, `_honors_lock` second, never reversed. `Door._store` and `IssuerDirectory._check_pin` got the same treatment |
| `PinStore` persisted one key id and `_check_pin` compared the whole offered set against it, so a restarted verifier read every other published key as an attack — and `PinAlarm` propagates out of `verify_card` | `KeyPin.key_ids` persists the accepted set. An absent `key_ids` falls back to `(key_id,)`, which is the *stricter* reading, so the migration is a one-time false alarm rather than a silent widening |
| `exclusive_lock` declared an empty lock file debris on poll count alone, and a departing holder unlinked whoever's lock file was there | the mtime must also be outside the grace, and the record carries a token the release checks. A holder releases only its own lock |
| a per-issuer `initial_trust` above the trust store's ceiling was silently clamped | it raises, like `min_stage` and `min_trust`. `honor.initial_trust` above the ceiling is still clamped, because that is the trust store's own deliberate row and a comment says which is which |
| `login._UNEVALUATED` and `door._NOT_A_VERDICT` were built with `getattr(Outcome, "UNEVALUATED", None)`, so a rename would silently shorten a deny list and reclassify a missing input as a bad signature | both name the member directly and an `ImportError` is the alarm. The two *tests* that pinned it used the same `getattr` and would have skipped rather than failed; they name it directly too. The only surviving `getattr` and `hasattr` in the package are `os.O_BINARY` and `os.O_DIRECTORY`, which are genuine platform probes |
| a `login` block could name a device the chain had revoked | refused, with a message distinct from "never introduced", because they are different chains and an operator needs to know which |

### The four rules that do not bend

- **Real Ed25519 only.** There is no HMAC path and no dev mode. A missing or
  unreadable key raises; it never downgrades. This is the v0 defect that
  mattered most, and it is gone rather than deprecated.
- **Every signature goes through the tag registry.** No module signs or
  verifies by any other route. `keys.SigningKey.sign` and `keys.verify` are
  the only two call sites of `tags.signing_bytes` that produce or check a
  signature, and everything else calls them.
- **Closed member sets.** A signed object whose member set is not exactly its
  registry row is rejected even when the signature verifies. Only the card
  extends, and the card is verified against the *raw parsed JSON*, never a
  re-dump of a typed model.
- **No compiled-in POSIX path.** Every store takes a root; the default comes
  from `AIDA_ID_HOME` (or three other spellings), then the platform's own
  per-user data directory. The v0 system silently created `C:\var\lib\aida`
  on Windows. Nothing here can.

---

## What is tested

930 tests, all of them running against real keys, none of them xfailed.

| Suite | Tests | What it holds |
|---|---:|---|
| `test_ledger.py` | 148 | Tamper at genesis, tamper in the middle, truncation, an event outside the vocabulary, a block signed outside its key's window — and now the two rulings: advisory vs holder revocation, a revoked device key authorizing nothing, `policy_seq` monotonicity, cancellation of a recovery that was opened |
| `test_card.py` | 102 | The thirteen steps, in order, each with its own failure; the undated key set, the absent trust store, extension collisions, the depth ceiling |
| `test_login.py` | 85 | The seven steps, the relay defence, the receipt, key selection by context, the accepted-issuer binding, `single_use` without a deny-list |
| `test_tags.py` | 80 | The registry itself: every row, every closed member set, every cross-tag confusion, and every named signature's role against its row |
| `test_claim.py` | 71 | The exchange, then the attacks on it — replay, expiry, a stolen code, a thundering herd, a re-claim against a live binding, the uniform refusal |
| `test_issuers.py` | 76 | Well-known parsing and its fail-closed cases, staleness, rollover, the onion proof, the pin alarm on the resolution path |
| `test_trust.py` | 67 | Default deny, no cross-issuer transfer, no first-login bonus, concurrent read-modify-write under one lock |
| `test_door.py` | 59 | Admission, the missing-steps list, mute-not-eject, proof of key possession, the offline door |
| `test_timefmt.py` | 44 | The timestamp profile and the skew |
| `test_keys.py` | 39 | Lengths, canonical points, small-order rejection, fingerprint width |
| `test_ain.py` | 35 | The Damm quasigroup verified exhaustively, normalization that fails rather than filters |
| `test_end_to_end.py` | 30 | The whole life cycle in one run — see below |
| `test_jcs.py` | 27 | Canonicalization, including what must never be canonicalized |
| `test_vectors_smoke.py` | 23 | The vector loader itself, so the rest cannot skip its way to green |
| `test_security_findings.py` | 27 | Both reviews' own tests, bodies unchanged but for R-01 and R-08 which each say why, plus the four defects round two's class sweeps found in files no order named |
| `test_store.py` | 17 | Unique temp names, exclusive create under contention, stale-lock breaking with an mtime grace, token-scoped release, and the shared expiring-directory sweep: never raises, quarantines rather than deletes, respects the grace, and covers the directory without exceeding its budget |

### The end-to-end test

One identity, from nothing to recovered, in one fixture:

1. An issuer comes into existence — a key, a self-signed key-history genesis
   block, and a well-known document whose `key_chain_tip` is the hash of that
   history.
2. A claim code is minted and delivered over a channel.
3. Two-phase enrollment produces a card, a genesis block and a device block.
4. A second device is attested by the root key and recorded on the chain.
5. The holder logs in; the verifier opens a trust row at 0 / `crew` and mints
   a receipt.
6. A fourth party verifies the receipt against a key it fixed from request
   context before parsing the token.
7. A device is revoked by the **root key**. The revoked key signs a perfectly
   valid login anyway and the verifier refuses it at step 5.
8. The **issuer** asserts a device is bad. Under Ruling 1 this changes no
   state: the device stays active, its identifier is not retired, and the
   holder clears the assertion by re-attesting the same key on the chain.
9. A `guardian_policy` block is published — 2-of-3, signed by the holder's
   own root key over the seven-member public statement charter v1.5 fixed.
   Only the salted commitment reaches the chain, so no guardian identity does.
10. Recovery rebinds the AIN to a new root key at generation 2 with an empty
    device set, and it is refused unless it names that policy and carries its
    published threshold. Raising the quorum in this fixture means **advancing
    the policy**, never lowering the number the rebind writes about itself.
11. The pre-rebind card now fails the generation check — while still passing
    offline verification, and saying so about itself.
12. The whole chain verifies, both checkpoints commit to a prefix of it, and
    a truncated chain trips the pin.

`test_the_demo_script_completes` runs `demo.py` too, so the human-facing
version cannot rot quietly. The demo carries step 8 as well, because the
advisory rule is the one correction a reader is most likely to assume works
the other way.

### No test vector is written down

The paper's `VECTORS.md` is regenerated as the specification changes. The
tests load it at runtime through `tests_v1/vectors.py`; a vector the paper has
not published yet produces a **skip**, never a pass. No AIN, key, signature,
fingerprint or digest from the vector file appears as a literal anywhere in
the package or the suite.

---

## What the four spec rulings changed

Rulings 1 and 2 are recorded in `id/aida_id/FIX-ORDERS.md`, Rulings 3 and 4 in
`FIX-ORDERS-2.md`. The charter edits Rulings 1 and 2 imply are queued under
`PENDING-FIXES.md` P6a and P6b and are **not** applied here; Rulings 3 and 4
were subsequently adopted by charter v1.5, which also went further than
Ruling 3 could (see below).

### Ruling 1 — an issuer-authority `device_revoked` is advisory, and is not a state change

Before: `_advance_state` never read `detail["authority"]`, so all three
authorities took one path — `revoked_at` set, the device dropped out of
`active_devices`, the identifier added to `retired_device_ids`. Because a
device identifier **is** the fingerprint of its own `sign_key`, that made
re-attesting the key permanently impossible. A malicious issuer held a
conforming total-lockout primitive over every identity it had ever issued.

Now: `authority: "issuer"` records an `AdvisoryRevocation` in the new
`ChainVerdict.advisory_revocations` map and touches nothing else. Only
`authority == "root"` moves device state or retires an identifier — that read
`{root, guardians}` until Ruling 5 below deleted the third value from the enum.
A twelfth `device_reinstated` event was **refused** — an advisory that changes
no state needs no undo, and §9.5's vocabulary stays closed at eleven. Nothing
in the package acts on the advisory on a deployment's behalf; that is the
verifier's own policy, and `verify_chain` reports rather than decides.

### Ruling 2 — who may sign `aida-id.v1.device_revoke`

Three parts, all landed:

- **A.** `tags.REGISTRY["aida-id.v1.device_revoke"].signers` gains
  `Signer.GUARDIAN_ROOT_KEY`. The guardian path signs the byte-identical
  five-member object under the identical tag, so it is a signer-column edit,
  not a new tag. **The registry stayed closed at seventeen tags** and no
  published count changed. *(Superseded by charter v1.6 and FIX-ORDERS-3 D-7:
  the registry is now **eighteen** tags and **five** domain labels. The
  disposition above is not reversed — it is the record of a tag correctly
  refused, because §3.3's trigger was not met there. `aida-id.v1.withdrawal`
  meets it: a new signed object type with a member set no existing row names.)*
- **B.** A device key revoked at or before a block's index authorizes nothing
  on that block or any later one. `HolderKeys` gained `revoked_at_index` and
  `resolve` now raises rather than returning None, because "does not resolve"
  is a different and misleading failure. The same rule covers
  `rebind_cancelled.actor_fpr`. Before this, a device revoked at index 3
  successfully revoked another device at index 4 on a chain that verified
  clean.
- **C.** `TagRow.signers` stopped being dead metadata. `NamedSignature` now
  carries the roles its call site claims and `detail_conforms` asserts they
  are a subset of the registry row before verifying anything — so a row and a
  call site can no longer drift apart in silence, which is how A and B both
  happened.

### Ruling 3 — a `guardians`-authority revocation is bound to the policy the chain published — **SUPERSEDED by Ruling 5, and the code no longer does this**

*Kept because deleting it would erase the record that this branch once existed
and was once reachable. Read Ruling 5 for what the tree does today.*


Ruling 1 made an `issuer`-authority `device_revoked` inert. The `guardians`
branch beside it was left alone, and it reached the identical permanent state
change: `revoked_at` set, the device out of `active_devices`, the identifier
in `retired_device_ids` forever. The only constraint was a non-empty array of
well-formed `{fpr, sig}` pairs — and guardian keys are unpublished in v1, so
every one of those signatures lands in `ChainVerdict.unverified` and the block
proceeds anyway. Measured by the reviewer: a chain with **no guardian policy
anywhere** and **one** signature from a keypair generated inside the probe
permanently retired a device identifier. The issuer signs every block, so the
total-lockout primitive Ruling 1 removed was reachable by changing one field's
value.

Ruling 3's answer was to require a `guardian_policy` block in force at the
block's `ts` and `len(guardian_sigs) >= threshold`. **The policy in force at
time T is the published policy with the highest `policy_seq` whose
`effective_at` is at or before T** — inclusive at the instant, with no skew
allowance. That last was written as a reading and not a derivation; charter
v1.5 §9 then settled it in those exact terms, so the docstring now states it
as ruled rather than as a reading. The predicate survives; its
`device_revoked` caller does not.

### Ruling 4 — a `rebind` proves its quorum against the policy in force

`_check_rebind` compared `len(approvals)` against `detail["threshold"]` — a
number the same issuer wrote into the same block. Measured: on a chain whose
live policy was `threshold: 3`, a `rebind` naming a `policy_hash` no block on
that chain ever published, declaring `threshold: 1` and carrying one guardian
entry, replaced the identity's root key and advanced to generation 2.

Now `_state_rebind` requires a policy in force, and `detail["policy_hash"]` and
`detail["threshold"]` must equal that policy's byte for byte before the root
key moves. The old count stays as a cheap self-consistency check on a malformed
block, and its docstring says that is all it is.

**One bullet of Ruling 4 is not implemented, deliberately, and the charter
agrees with the code rather than with the order.** The order asked that
`rebind.detail["effective_at"]` be byte-equal to the policy's, and
`FIX-ORDERS-2.md` Part II records that as implemented and harmless. It is
neither. The two members share a name and nothing else: §10.5.2 fixes the
`rebind` member as `quorum_at + 259200 s`, the execution instant of *this
recovery*, while the policy's is when *that policy* took effect. The published
chain carries them a month apart — `VECTORS.md` has the V15 policy at
`2026-08-07T12:19:52Z` and the rebind at `2026-09-04T15:30:00Z` — so the
comparison would reject the specification's own worked example. Charter v1.5
§9's normative sentence, and assertion **[A13]** in the vector harness, name
`policy_hash` and `threshold` and not `effective_at`. That is what the code
does, `test_a_rebind_may_carry_its_own_recovery_timeline_effective_at` pins
it, and the conflict is reported in the docstring rather than resolved
silently.

**A rule the sweep of Ruling 4's class turned up, which no order named.**
`_close_recovery` has always returned the `requested_at` the chain published
and `_state_rebind` discarded it, so the executing block could restate that
instant differently. It is Ruling 4's own shape one member over — a value the
issuer would restate is a value it could restate differently — and
`_state_rebind_cancelled` already read the published one for veto standing, so
this was the asymmetric half. A `rebind` whose `requested_at` is not the one
the chain opened the recovery at is now refused.

### Ruling 5 — the `guardians` authority leaves `device_revoked` entirely

Ruling 3 made the forgery expensive. **Charter v1.5 makes it unreachable**, and
the charter is the authority: §1 narrows retirement to `authority: "root"`,
§3.1 removes the `guardians` value from the enum and `guardian_sigs` from the
row, and §9 narrows every site that spelled the scope as "`root` or
`guardians`". The reason is the one Ruling 3 had recorded as its own residual:
a guardians block's approvals are verifiable by nobody outside the guardian
set, so "holder-authorized" was, to a third party, a word the issuer wrote.

Implemented: `device_revoked.enums["authority"]` is the closed two-value set
`{root, issuer}`; the `"guardians"` key is gone from the row's `conditional`
and `guardian_sigs` from its `signs`, so §9.6's member whitelist rejects a
block carrying it on sight; `_GUARDIAN_AUTHORITY` and `_HOLDER_AUTHORITIES` are
deleted; `TAG_DEVICE_REVOKE.signers` returns to `(ROOT_KEY, DEVICE_KEY)`.
`Signer.GUARDIAN_ROOT_KEY` stays in the enum and on `.rebind` and `.cancel`;
the registry reported **seventeen tags and three domain labels** at that round
and no published count moved then. *(Superseded: charter v1.6 moves the counts to
**eighteen tags and five domain labels**; see D-7.)* No vector moves either — `VECTORS.md` has exactly one
`"authority"` occurrence and its value is `"root"`.

Two things were deliberately *not* done. The branch was **not** kept and
demoted to advisory: that would silently accept a block the specification
forbids and then reinterpret it, which is the fail-soft shape the standing
rules exist to forbid. An authority the charter deleted is an unknown
authority, and an unknown value in a closed set is a refusal. And the quorum
check was **not** kept "in case the charter changes back": dead enforcement on
an unreachable branch is written, never read, and wrong the day someone
re-enables the path. `GuardianPolicy`, `_ChainState.policies` and
`policy_in_force` all stay, because `rebind` needs every one of them.

One consequence found while landing it, and it is standing rule 1's exact
shape: `revoked_by` was read as `detail.get("revoked_by")` and guarded with
`if revoked_by is not None`, because the `guardians` branch carried no
`revoked_by`. With that branch gone, the same guard could only ever remove the
check that decides whether the revoking key was live. `revoked_by` is now
REQUIRED on the one branch that reaches there and its absence is a refusal.

### Ruling 6 — the charter's own fix closes one site of a two-site class

This is the finding of the v1.5 re-triage and it is **not closed in code**.

Removing `guardians` from `device_revoked` removes one site of a class with
two. The other is `rebind`, and its outcome is a **superset** of the one that
was closed: a rebind rotates the root key and §10.5.4 retires every device
with it. The construction is unchanged — guardian public keys are published
nowhere, so a verifier verifies **zero** of the approvals and can only count
them.

Measured in this tree, by a test that ships and passes:
`test_a_rebind_against_the_policy_in_force_is_accepted` builds three keypairs
inside the test, related to no guardian, against a published `threshold: 3`,
and `verify_chain` returns generation 2, the new root key and an empty device
set. That is the happy path and it is also the whole attack.

What v1.5 genuinely removed from it is the fabricated *policy*: with §9.5's
preimage exception gone, `guardian_policy.root_sig` MUST verify under the
holder's root key over the seven-member public statement, so an issuer can no
longer mint a `threshold: 1` policy of its own. The residual is therefore
precisely: **on any chain carrying a genuine, holder-signed guardian policy,
the issuer can execute a `rebind` with `threshold` self-minted `{fpr, sig}`
entries and take the identity, and no third party can tell that chain from a
real recovery.** §3.1's sentence *"there is no residual to state because there
is no gap left"* is true of `device_revoked` and false of the class. It goes
to `PENDING-FIXES.md` P6d addendum three. Every docstring on the `rebind` path
now says the approvals are **counted, not verified**, and no docstring,
message or test in the package claims a guardian quorum is verifiable.

### Charter v1.5 landed mid-round, and it closes Ruling 3's stated residual

Ruling 3 was explicit that it did **not** close the lockout against the issuer:
after it, the primitive still cost one self-minted keypair plus one
`guardian_policy` block, because §9.5 made `guardian_policy.detail.root_sig`
the one declared preimage exception — its preimage was the withheld guardian
membership object, so a third party could check `policy_hash` was well-formed
hex and nothing else. An issuer could publish `policy_seq: 1, threshold: 1,
n: 1` under a signature no reader can check and then retire any identifier with
one fabricated approval. The order said to write that down and not to claim
otherwise.

**Charter v1.5 removed the exception**, reversing v1.2. The tag
`aida-id.v1.guardians` now signs a seven-member **public statement**
`{ain, issuer, policy_seq, threshold, n, effective_at, policy_hash}` which
every reader can rebuild from the block and MUST verify, and it separately
prefixes the *commitment preimage* of the withheld membership object. No
signature over the membership object exists in v1; the two are told apart by
member set. `policy_hash` still discloses nothing about who is in the set, so
the privacy the exception defended is intact and the forgery it enabled is not.

Implemented here: `TAG_GUARDIANS`'s member set is the seven public members;
`guardian_policy.detail` gains REQUIRED `issuer` (a mirror reader has only the
block, and the statement needs it, which is the same reason `binding` carries
it); the row's `exempt` is gone and `root_sig` is in `signs`, so
`detail_conforms` verifies it like every other holder signature. **There is now
no declared preimage exception anywhere in the vocabulary**, and a test asserts
that as a property of the whole event table rather than of one row.

This arrived while the round was in flight. `FIX-ORDERS-2.md` is written
against charter v1.4, and where the two disagree the charter wins — E-5's "no
change to any published literal or vector" is superseded for this one object.

---

## What is deliberately not built

This is the honest half. None of the following is stubbed, mocked or
half-present — it is absent, and code that needs it will not find it.

| Not built | What exists instead | Why it stopped there |
|---|---|---|
| **Recovery guardians beyond the rebind path** | The `rebind` ledger event, the `.rebind` and `.cancel` tags, `guardian_sigs` as fingerprints only, the now-clocked `unresolved_recoveries` predicate, chain-level tracking of which recoveries are open, and — new in round two — the `guardian_policy` block as *enforced state*: `policy_seq`, `effective_at`, the policy in force, and a root-key signature over the public statement that every reader must verify | The 72-hour timer as an enforced state machine, the asymmetric device/guardian veto, and the second-quorum round are specified and not implemented. The end-to-end test executes a rebind by constructing the block; the quorum is now measured against the published policy, but nothing enforces the delay or the veto |
| **Recovery phrase derivation** | Nothing | BIP-39 → PBKDF2 → SLIP-10 at the frozen path `m/8301'/0'/0'` is specified in the paper and has no code here. `keys.SigningKey.from_seed` takes a seed; nothing produces one from a mnemonic |
| **Messaging** | The `aida-msg.v1.session` domain label, registered and unused | The ratchet is adopted, never invented — vodozemac behind a thin wrapper, OpenMLS as fallback. No wrapper exists yet |
| **The HTTP surface** | `issuers.StaticFetcher`, a `Fetcher` protocol, and every object the endpoints would carry | There is no server, no client, no route table. `parse_well_known` takes bytes; where those bytes came from is the caller's problem. The one endpoint added in charter v1.3, `POST /identity/onion-proof`, has its signed object and its verification but no transport |
| **A wallet** | `SigningKey`, `AgreementKey`, and every signing function they call | Key storage, the phrase confirmation ceremony, and the "refuse to sign an agreement whose members you do not recognise" rule are wallet responsibilities with no wallet to hold them |
| **Agreements** | The `.agreement` tag, its closed member set, and the `agreement_signed` ledger event | The object can be built, signed, recorded and verified. Nothing gates a door on one yet — `PlaceRequirement` has the field, and `check_admission` reports it as missing, but no agreement store exists |
| **The visual card** | Nothing | v0's `identity/assets/card.html` renders a v0 `.id` file. Nothing renders a v1 card |

---

## The gap list

Things that are built, and are still not finished. In the order they would
hurt.

1. **The recovery state machine does not exist, and the 72-hour delay is
   still a convention rather than a control.** This is the largest remaining
   gap and neither repair round closed it. Round two bound both guardian
   authorities to a published policy — a `rebind` and a guardians-authority
   revocation are now measured against the `guardian_policy` block in force,
   and charter v1.5 made that policy's own signature verifiable — but the
   *timer* is still unenforced. `unresolved_recoveries` now
   takes a clock and correctly reports a recovery only once
   `expires_at + 72 h + skew` has passed, and `_advance_state` now tracks open
   recoveries well enough to reject a cancellation of a recovery that was
   never opened and a veto by a device attested after the request. But the
   ledger will still accept a `rebind` block whose `executed_at` is one second
   after its `rebind_requested`: nothing enforces the delay, the second-quorum
   round, or the guardian policy object (`.guardians`, the salted
   `policy_hash` commitment). Those belong in an issuer-side state machine
   that has no code.
2. **Guardian identities are unverifiable by design, and unverified in
   practice.** `rebind.detail.guardian_sigs` carries fingerprints only, so a
   third party can confirm that *k* valid signatures exist and not that they
   came from the enrolled guardians. `verify_chain` takes `guardian_keys` for
   a party that holds them out of band; nothing supplies them. What round two
   and charter v1.5 changed is the *number* k is measured against: it is now
   the holder's own root-key-signed `threshold`, not one the issuer wrote into
   the block. The honest statement is that a guardians-authority block is
   holder-authorized to the holder and to the guardians, and issuer-asserted
   to everyone else, and that is a specification matter recorded in
   `PENDING-FIXES.md` P6d rather than something code can close.
3. **Card lifetime is the revocation window.** There is no status endpoint. A
   card is valid until it expires, and a revoked device is caught only by a
   verifier that runs the online freshness check — which login does and
   offline card verification, by construction, cannot. `claims_current_state`
   on a verification result is how a verifier says which it did.
4. **Quorum is not visible on the chain.** A reader can see a recovery opened
   and never resolved. It cannot see that quorum was reached, because nothing
   is appended between the request and the execution, and the party who would
   append it is the party who would withhold it.
5. **Tamper-evident, not transparent.** Truncation is detectable only once a
   checkpoint covering the truncated tip has been published and compared.
   There are no Merkle inclusion or consistency proofs and no monitors.
6. **The receipt deny-list key is coarse.** It is the SHA-256 of the whole
   token, and the claim set carries no unique identifier, so two logins by one
   device to one audience within the same second produce byte-identical
   tokens. Affordable only because the TTL is short.
7. **`_unlink_stale` in the claim store can leave an index behind.** On
   Windows a concurrent reader holding the file open defeats the unlink. The
   consumed marker is what makes a code single-use, so nothing is unsafe, but
   the pending index survives until the sweeper runs.
8. **Nothing has run against another implementation.** Every conformance
   claim here is this implementation agreeing with the paper's vectors and
   with itself. Two adversarial reviews found twenty-four defects in code
   passing 734 of its own tests; two more found thirteen in code passing 847,
   **eight of them created by the first round's repairs**. That is the honest
   measure of what a self-agreeing suite is worth, and it has now been
   measured twice with the same answer.
9. **Recovery phrase derivation is still absent.** BIP-39 → PBKDF2 → SLIP-10
   at the frozen path `m/8301'/0'/0'` has no code. `SigningKey.from_seed`
   takes a seed; nothing produces one from a mnemonic. Unchanged by this
   round.
10. **The HTTP surface is still absent.** No server, no client, no route
    table. `parse_well_known` takes bytes and where they came from is the
    caller's problem — which is exactly why `IssuerDirectory` had no pinning
    on its resolution path until this round, and why `PinAlarm` propagating
    out of `verify_card` is now covered by a test rather than by prose.
11. **Messaging is still absent.** The `aida-msg.v1.session` domain label is
    registered and unused. The ratchet is adopted, never invented, and no
    wrapper exists yet.
12. **A budgeted sweep is a bound on work, not a guarantee of promptness.**
    Both stores now examine at most `SWEEP_BUDGET` entries per automatic
    sweep, which is what makes an anonymous request's cost a constant. It also
    means an expired record can outlive its expiry by however many requests it
    takes for the cursor to reach it. `purge()` remains the operator's full,
    unbudgeted walk, and a deployment with a slow request rate and a large
    store should run it.
13. **An entry a sweep cannot read is quarantined, and nothing collects
    quarantines.** `<name>.quarantine` files accumulate under a store root
    until an operator looks. That is the right trade — deleting an unreadable
    deny-list entry un-spends a single-use token — but it is a manual step
    with no tooling and no alert.
14. **`ChainVerdict` reports the advisory; nothing consumes it.** Ruling 1
    deliberately leaves the decision to the deployment, so
    `advisory_revocations` has no reader in `login`, `door` or `trust`. That
    is correct, and it also means no code path demonstrates what acting on an
    advisory should look like.

---

## Where things are

| | |
|---|---|
| Package | `C:\Users\pirat\Desktop\aida os\id\aida_id` (import name `aida_id`) |
| Tests | `C:\Users\pirat\Desktop\aida os\id\tests_v1` |
| Demo | `python -m aida_id.demo` from `C:\Users\pirat\Desktop\aida os\id` |
| Spec | `C:\Users\pirat\Desktop\paper\DECISIONS.md` — the binding charter |
| Vectors | `C:\Users\pirat\Desktop\paper\VECTORS.md`, loaded at runtime |
| v0 system | `C:\Users\pirat\Desktop\aida os\id\identity` — untouched, still passing |

Set `AIDA_ID_HOME` to choose where a deployment keeps its stores. Everything
lands under it: `ledger/`, `keychain/`, `checkpoints/`, `pins/`, `issuers/`,
`claims/`, `trust/`, `doors/`, `nonces/`, `receipts/`.
