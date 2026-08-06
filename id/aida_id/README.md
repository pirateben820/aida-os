# aida_id — the AIDA-ID v1 reference implementation

This package implements **AIDA-ID v1** (`aida-id/v1`), the specification in
the paper *AIDA-ID: A Self-Authenticating Card Format and Federated Trust
Protocol for Portable Digital Identity*. It is the reference implementation:
where this code and the paper disagree, the paper is right and this code is a
bug.

The binding sources, in order of authority, are `DECISIONS.md` (the charter),
`FIXES-2.md` (the editor's rulings) and `VECTORS.md` (the generated literal
set). Nothing in this package or its tests holds a value copied out of
`VECTORS.md`; the vectors are loaded at run time and recomputed.

## What it is

- **The card** — one signed JSON object a holder can carry and a verifier can
  check offline.
- **The wallet** — holds keys, signs claims, logins and attestations.
- **The verifier** — reads cards, runs login, mints receipts.

## What a card is called

| Thing | Value |
|---|---|
| File extension | `.aid` |
| Media type | `application/aida-id+json` |
| Receipt media type | `application/aida-receipt` (the compact `aida-receipt.v1.…` token, not JSON) |
| Character encoding | UTF-8, always |

A `.aid` file holds exactly one card, in UTF-8, with no byte-order mark and
nothing after it. The extension is `.aid` and not `.id` because `.id` is v0's
node-local session file (see below), re-scoped in v1 as the receipt — different
signer, different lifetime, different trust boundary, so not the same name.

A server publishing a card serves `application/aida-id+json`; every other body
in the HTTP binding, including error bodies and the login response that carries
a receipt as a JSON member, stays `application/json`. Cards are UTF-8 by
construction, so the `charset` parameter is redundant and is omitted.

**Nothing in this package decides what an object is from a filename or a
content type.** The `card` member inside the signed envelope is the authority
and `card.py` reads it at step 3 of `CARD_VERIFY`; a label that disagrees with
it is a transport error, never a signature failure. Neither media type is
registered with IANA — the paper says so plainly and defers registration under
RFC 6838 to a later revision, so do not write a code path that depends on
either type being recognised by anything in the middle.

## Rules this package does not bend

- **Real Ed25519 only.** There is no HMAC fallback and no dev mode. A missing
  or unreadable key is a fatal error, never a downgrade. `cryptography` and
  `rfc8785` are hard dependencies for exactly this reason.
- **One signing route.** Every signature is over
  `UTF8(tag) || 0x00 || JCS(object)`, and the tag comes from the registry in
  `tags.py`. No module signs or verifies by any other path.
- **Closed member sets.** A signed object whose member set is not exactly its
  registry row is rejected even when the signature verifies. Only the card
  extends.
- **Canonical in, normalise out.** A value inside a signed object must
  already be canonical and is rejected otherwise; a value from user input is
  normalised first, then compared byte for byte.
- **Integers only** in signed JSON, RFC 3339 UTC `Z` timestamps at second
  precision, ASCII case folding only.
- **No compiled-in paths.** Every store takes a root directory, by argument
  or by environment variable. This package runs on Windows.

## How it relates to `identity/` next door

`identity/` is the **v0** system that ships in AIDA OS today: the `.id` file,
the unsigned `public_record()`, the mod-32 AIN check character, and a silent
HMAC fallback when `cryptography` is absent. `aida_id` is a separate package
written beside it, not a refactor of it. It shares no module and imports
nothing from it, and v0's own suite (`id/tests`) keeps passing untouched.

The audit that motivated v1 is `paper/research/07-current-system-audit.md`.
Read it for what v0 does; read the charter for what v1 must do instead.

## Running the conformance suite

From the repository root (`aida os/`):

```
python -m pytest id/tests_v1 -q      # the v1 conformance suite
python -m pytest id/tests -q         # the v0 suite, which must stay green
```

The v1 suite reads the published vectors from `VECTORS.md`. It is found
automatically when the paper sits beside the repository; otherwise point at
it explicitly:

```
set AIDA_ID_VECTORS=C:\path\to\VECTORS.md     # Windows
export AIDA_ID_VECTORS=/path/to/VECTORS.md    # POSIX
```

If the file is absent, or if it does not yet publish a vector a test needs,
that test **skips** — it never passes on missing evidence.
`id/tests_v1/vectors.py` is the loader (`load_vectors`, `get`,
`skip_if_missing`); `id/tests_v1/test_vectors_smoke.py` checks that the loader
still understands a regenerated file and reports what it found. Every test
also gets an isolated temporary store root, so a run writes nothing outside
its own directory.

To see what the loader currently reads without running the suite:

```
python id/tests_v1/vectors.py
```
