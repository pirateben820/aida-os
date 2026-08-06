# Citation spot-check — Alex staged page set (`library/ingest/pim-research/`)

Reviewed 2026-08-05. Seven bundles, 68 pages, **123 unique external URLs** (plus 7
`alex://` internal cross-links and ~30 `file://` code references, both out of scope).

Method:

1. Every external URL extracted from every `sources` block in all seven bundles.
2. **All 123** put through a live HTTP GET with a browser user-agent, following redirects,
   recording final URL and status.
3. **~50** then content-verified by fetching the document and checking it is the work the
   citation names, and that it says what the citing page says it says. Priority given to
   ePrint/DOI/RFC/MSC-shaped identifiers, to surprising or load-bearing claims, and to
   URLs whose shape looked guessed rather than remembered.
4. The most specific technical numbers in the pages (iteration counts, bit widths, byte
   lengths, field layouts, page ranges) checked line-by-line against the cited source.

## Verdict

The set is in **good shape overall**. No fabricated documents. Every cited paper, RFC,
MSC, spec and blog post exists and is correctly named. Several pages carry explicit,
honest provenance caveats where a source could not be loaded — that habit is working and
should be kept.

Four defects found. Two were bad URLs (fixed in place), one a wrong author name (fixed in
place), and **one is a claim the cited spec directly contradicts** — that one is the
serious finding and needs a human decision, not an automatic edit.

| Outcome | Count |
|---|---|
| Verified — resolves, is the named document, supports the claim | 46 |
| Wrong URL, right document — **fixed in place** | 2 |
| Document not found | 0 |
| Does not support the claim | 2 |
| Resolved but not content-verified (bot-blocked or low risk) | 73 |

---

## 1. Does not support the claim — WebAuthn challenge minimum (CRITICAL)

**Page:** `webauthn.json` → `answers/how-big-must-a-login-challenge-nonce-be`
**Citation:** `https://www.w3.org/TR/webauthn-3/` — "Web Authentication … Level 3 (W3C)"

The page states:

> WebAuthn L3 requires the challenge to come from a cryptographically secure random source
> with enough entropy to be unguessable (§13.4.3, *Cryptographic Challenges*), and its own
> sample code uses a 32-byte challenge — but it pins **no minimum byte length in the
> normative text**. That is left to implementer judgement. CTAP 2.1 and PASETO likewise
> commit to no figure. **NIST is therefore the citable floor.**

§13.4.3 does pin a minimum. Its actual text:

> "In order to prevent replay attacks, the challenges MUST contain enough entropy to make
> guessing them infeasible, and challenges SHOULD therefore be at least 16 bytes long."

Confirmed against the spec text and against w3c/webauthn issue #1803, which quotes the
same sentence.

**Why it matters.** This is not a footnote — it is the page's conclusion. The page picks
NIST SP 800-63B's 64 bits as "the citable floor" *because* it believes WebAuthn declines to
state one. WebAuthn's SHOULD-level 16 bytes is 128 bits, twice the NIST floor, and it is
the more directly applicable standard for a browser-side login challenge. The paper's
normative section would be built on the weaker of two available floors, with a stated
justification that is false.

The claim also propagates: `answers/which-login-numbers-are-standardised` reproduces it
("Nonce length | ≥ 64 bits, CSPRNG | NIST SP 800-63B §5.1.7.1") and repeats "WebAuthn
leaves TTL and single-use enforcement to the relying party" — that part is correct, but the
page's framing of *which* numbers WebAuthn does and does not fix inherits the error.

**Fix:** rewrite the "WebAuthn does not give you a number" section. WebAuthn L3 §13.4.3 does
give a number (16 bytes, SHOULD). Not silently edited — this changes the page's argument,
so it is a decision for the author.

**Note:** everything *else* on that page checked out. NIST SP 800-63B §5.1.7.1, §5.1.7.2 and
§5.1.9.1 all do say "The challenge nonce SHALL be at least 64 bits in length", exactly as
cited, and §5.1.7.2 does add the uniqueness requirement. The section numbers are right.

---

## 2. Does not support the claim — SLIP-0039 field layout and iteration counts (MAJOR)

**Page:** `recovery.json` → `references/recovery-mnemonics-and-social-recovery-notes`, §2
**Citation:** `https://github.com/satoshilabs/slips/blob/master/slip-0039.md`

Four wrong values in a single paragraph. The paragraph reads:

> …carrying: a **30-bit** random identifier shared by all shares of one secret (also the KDF
> salt), **5-bit threshold, 5-bit index**, a 130- or 260-bit share value, and a 30-bit RS1024
> Reed-Solomon checksum (customisation string **`shamir_39`**, or **`shamir_39_secret_extension`**
> for the extendable variant) that catches any error touching three words or fewer with a
> false-negative rate below 1 in 10^9. The master secret is encrypted in a 4-round Feistel
> network whose round function is PBKDF2-style, **5000 HMAC-SHA256 iterations per round, about
> 20000 in total**.

Against SLIP-0039 itself:

| Claim | Spec says |
|---|---|
| 30-bit identifier | **15-bit** identifier, plus a 1-bit extendable flag and a 4-bit iteration exponent |
| 5-bit threshold, 5-bit index | **4 bits each**, and there are five such fields, not two: group index, group threshold, group count, member index, member threshold |
| customisation string `shamir_39` / `shamir_39_secret_extension` | **`"shamir"`** (ext = 0) and **`"shamir_extendable"`** (ext = 1) |
| 5000 iterations per round, ~20000 total | base iteration count 10000, four rounds → **2500 per round, 10000 total** at e = 0 |
| catches ≤3-word errors with a false-negative rate below 1 in 10^9 | RS1024 is MDS, so ≤3 errors are **guaranteed** detected; the <1-in-10^9 figure applies to **more than 3** errors. The page conflates the two. |

Correct in the same paragraph: 10-bit words, 1024-word list, 130/260-bit padded share value,
30-bit checksum, 4-round Feistel, GF(256) Lagrange interpolation.

The iteration count is the worst of these — it is out by exactly 2×, which is the shape of a
number that was reconstructed rather than read. `shamir_39` is a plausible-looking invention;
no such string exists in the spec.

**Containment: good.** These values appear **only** on the reference page. The answer page
`answers/why-guardians-sign-instead-of-holding-shamir-shares` does not repeat any of them —
it argues the design point without quoting the parameters. So the blast radius is one
paragraph on one reference page.

**Not edited** — five separate corrections to prose, and the author should see them.

---

## 3. Wrong URL, right document — Damm DOI resolved to a different paper (FIXED)

**Page:** `audit.json` → `answers/how-many-typos-does-the-ain-checksum-catch`
**Was:** `https://doi.org/10.1016/j.disc.2006.11.033`
**Now:** `https://doi.org/10.1016/j.disc.2006.05.033`

Cited as "H. M. Damm, *Totally anti-symmetric quasigroups for all orders n ≠ 2, 6*,
Discrete Mathematics 307 (2007) 715-729".

The DOI as written **resolves with HTTP 200** — to Anderson & Preece, *"Some da capo directed
power-sequence Z_(n+1) terraces with n an odd prime power"*, Discrete Mathematics 308 (2008)
192-206. A completely unrelated paper in the same journal. A link-checker would have passed
this silently; only reading the destination catches it.

Crossref on the corrected DOI returns exactly the cited record: H. Michael Damm, *Totally
anti-symmetric quasigroups for all orders n≠2,6*, Discrete Mathematics, vol. 307, issue 6,
pp. 715-729, 2007. Title, volume, page range and year in the citation were all correct — only
the DOI digits were wrong (`11` where it should be `05`).

The surrounding claim — that the Damm algorithm gives 100 % single-error and 100 %
adjacent-transposition detection — is correct.

---

## 4. Wrong URL, right document — vitalik.ca is dead (FIXED)

**Pages:** `recovery.json` → `references/recovery-mnemonics-and-social-recovery-notes`,
`answers/what-a-guardian-signs-to-approve-a-recovery`,
`answers/why-the-recovery-delay-is-72-hours`, `answers/who-can-cancel-an-in-flight-recovery`
(4 occurrences)

**Was:** `https://vitalik.ca/general/2021/01/11/recovery.html`
**Now:** `https://vitalik.eth.limo/general/2021/01/11/recovery.html`

`vitalik.ca` no longer resolves at the DNS level — not a 404, the domain is gone. The post
is intact at the new host: "Why we need wide adoption of social recovery wallets",
11 January 2021, and it does contain the two figures the pages lean on — guardian changes
"only after a delay (often 1-3 days)" and the vault's "1 week delay" to move assets out.
The `why-the-recovery-delay-is-72-hours` table entry ("Vitalik's vault pattern | 1 week to
move assets out, cancellable during the window") is accurate.

---

## 5. Wrong author name (FIXED)

**Page:** `signal.json` → `references/signal-protocol-suite-notes`,
`answers/why-fingerprint-verification-sits-on-the-card`

**Was:** "Kirschbaum, J. — Deriving Safety Numbers from Signal Ed25519 Keys" (2 source
entries), and in the reference body: "Byte-level layout from **Kirschbaum's**
reverse-engineering write-up".
**Now:** "Kirsch, J." / "Kirsch's".

The URL was right. The author of kirschju.re is **Julian Kirsch** — the surname looks
reverse-engineered from the handle `kirschju`, which is the same class of error as the wrong
DOI: a plausible reconstruction where the real value was available. Fixed in place because
the correct value is unambiguous and verified (kirschju.re, github.com/kirschju).

---

## Technical numbers checked against source — all correct

These are the specific values most likely to hide a plausible-but-wrong figure. Every one
below was read out of the cited source and matches the page.

**Signal safety numbers** (`signal.json`, kirschju.re + Signal blog) — 5200 SHA-512
iterations; input `version(2 bytes big-endian) || pub_key || stable_id`; six 5-byte chunks
at offsets 0/5/10/15/20/25; each reduced mod 100000; 30 digits per identity; displayed
safety number is the sorted concatenation of both parties' fingerprints, 60 digits in 12
groups of 5. **All exact.**

**Olm** (`matrix.json`, docs/olm.md) — `S = ECDH(I_A,E_B) ‖ ECDH(E_A,I_B) ‖ ECDH(E_A,E_B)`;
`R_0 ‖ C_{0,0} = HKDF(0, S, "OLM_ROOT", 64)`; `C_{i,j} = HMAC(C_{i,j-1}, "\x02")`;
`M_{i,j} = HMAC(C_{i,j}, "\x01")`; `HKDF(0, M_{i,j}, "OLM_KEYS", 80)`; AES-256-CBC with
PKCS#7; HMAC-SHA-256 truncated to 8 bytes; version byte `\x03`. **All exact, verbatim.**

**Megolm** (`matrix.json`, docs/megolm.md) — four ratchet parts of 256 bits;
`H_0..H_3(A) = HMAC(A, "\x00".."\x03")`; reseed schedule 2^8 / 2^16 / 2^24; "at most 1020
hash computations"; `HKDF(0, R_i, "MEGOLM_KEYS", 80)`; the forward-secrecy quotation
("once the key to a Megolm session is compromised…") is verbatim. **All exact.**

**Tor v3 onion addresses** (`trust.json`, rend-spec-v3 §6) —
`onion_address = base32(PUBKEY | CHECKSUM | VERSION) + ".onion"`;
`CHECKSUM = H(".onion checksum" | PUBKEY | VERSION)[:2]`; H = SHA3-256; VERSION = `\x03`;
32 + 2 + 1 = 35 bytes → 56 characters. **All exact.**

**BIP-39** (`recovery.json`) — ENT 128-256 in steps of 32; CS = ENT/32 from leading bits of
SHA-256; 2048-word list; 11-bit groups; PBKDF2-HMAC-SHA512, salt `"mnemonic" + passphrase`,
**2048 iterations**, 64-byte output. **All exact**, including the ENT/CS/word-count table.

**SLIP-0010** (`recovery.json`) — HMAC key string `"ed25519 seed"`; hardened-only derivation
for ed25519; public key serialised as `0x00 || ENC(x,y)` per RFC 8032. **All exact.**

**OpenPGP trust signatures** (`trust.json`) — RFC 4880 **§5.2.3.13** is indeed the Trust
Signature subpacket; "values less than 120 indicate partial trust and values of 120 or
greater indicate complete trust. Implementations SHOULD emit values of 60 for partial trust
and 120 for complete trust" — the page's 60/120 split is verbatim. GnuPG defaults
`--completes-needed 1` and `--marginals-needed 3` confirmed in the GnuPG manual. **All exact.**

**Chrome CT policy** (`trust.json`) — 2 SCTs for embedded ≤180-day certs, 3 for >180 days,
2 for TLS-delivered, from distinct log operators. The page's summary ("at least two
different log operators, rising from two to three for longer-lived certificates") is right,
and it explicitly flags itself as a March-2026 snapshot not re-checked. **Correct and
correctly hedged.**

**CONIKS** (`did-vc.json`) — the "constant **2.5 kB per provider per day**" auditing figure
is the paper's own number (104-byte STRs, one per epoch). **Correct.**

**RFC 8785 / JCS** (`did-vc.json`) — June 2020; sorting by UTF-16 code units as unsigned
integers; ECMA-262 **§7.1.12.1** for number serialization (the page cites the same edition
numbering the RFC does); Appendix D *"Dealing with Big Numbers"* recommends wrapping
out-of-range numbers as JSON strings. **All exact.**

**RFC 9562 §5.5** is "UUID Version 5" (SHA-1 name-based) as cited. **Correct.**

**Crockford Base32** (`audit.json`) — check symbol is mod **37**, "the least prime number
greater than 32", with 5 extra symbols; excluded letters I, L, O, U. **Correct**, and the
page's use of it (a prime modulus removes the mod-32 blind spots) is sound.

**Cohn-Gordon et al.** (`signal.json`) — "EuroS&P 2017; J. Cryptology **33:1914-1983, 2020**"
is exactly right (Journal of Cryptology vol. 33, pp. 1914-1983, October 2020,
doi:10.1007/s00145-020-09360-1). A precise bibliographic claim, and precisely correct.

**Shamir 1979** (`recovery.json`) — CACM **22(11), 612-613**, 1979, doi 10.1145/359168.359176.
**Exact.**

**PASETO v4** (`webauthn.json`) — v4.public = Ed25519; v4.local = XChaCha20 + BLAKE2b-MAC.
**Correct.**

**draft-ietf-oauth-sd-jwt-vc** (`did-vc.json`) — cited as "v18"; the current draft is
**-18**, dated 3 August 2026. **Correct at time of writing** (and the page already carries a
30-day shelf life for exactly this reason).

**draft-ietf-keytrans-protocol** (`did-vc.json`) — page says "2 August 2026"; the document is
dated 2 August 2026. **Correct.** `draft-ietf-keytrans-architecture-03` exists, dated
20 February 2025.

**Vodozemac audit** (`matrix.json`) — Least Authority, 16 May 2022, 10 issues found, 8 fixed
during the audit. **Matches the Matrix.org announcement.**

---

## Minor observations — worth a look, not worth blocking on

**a. NCC Group report date.** `did-vc.json` says twice: "NCC Group published an
implementation review **in August 2023**". The review was *performed* in August 2023 (three
consultants, two weeks, 20 person-days); the report was *published* 14 November 2023.
"Conducted in August 2023" would be accurate. The associated claim — findings fixed by
release v0.11.0 — was not independently confirmed.

**b. did:plc spec version drift.** `trust.json` cites
`https://web.plc.directory/spec/v0.1/did-plc` as "did:plc Specification **v0.1**". The URL
resolves, but the document it serves is now headed **v0.3.0 (December 2025)**. The `v0.1` in
the path is a stale route, not a version selector. Anything the page attributes to "v0.1"
should be re-read against v0.3.0.

**c. MSC1756 title.** Cited as "MSC1756 — Cross-signing devices **using a master identity
key**". The MSC's actual title is "Cross-signing devices **with device signing keys**". The
document is right and the three-key description drawn from it (master / self-signing /
user-signing) is verbatim correct; only the citation's title string is a paraphrase.

**d. matrix-sdk-crypto-wasm #167 is a PR, not an issue.** The URL `/issues/167` redirects to
`/pull/167`, titled "Publish a dual CJS/ESM package with platform-specific loaders". The
substance the page draws from it — that the `.wasm` now ships as a separate file rather than
base64-inlined, merged 2 December 2024 — is correct.

**e. Redirects that still work but have moved.** `spec.torproject.org/rend-spec-v3.html` →
`/rend-spec`; `keybase.io/docs/sigchain` → `book.keybase.io/docs/server#…`;
`github.com/bluesky-social/did-method-plc` → `github.com/did-method-plc/did-method-plc`;
`nccgroup.com/research-blog/…` → `/research/…`. All resolve; worth refreshing on the next
pass so they don't rot.

---

## Bot-blocked — resolution confirmed, content not independently re-read

These returned 403 to an automated fetch. Each was confirmed to exist by other means
(search index, redirect target, or a mirror). None is suspected wrong; they are listed so
the sample boundary is explicit.

`iso.org/standard/31531.html` (ISO/IEC 7064:2003 confirmed via ISO OBP and IEC webstore) ·
`dl.acm.org/doi/10.1145/359168.359176` and `/10.1145/3710919` (both confirmed via Crossref
and search — the CSCW paper is Melder, Lerner & DeVito, PACM HCI vol. 9 issue 2, CSCW021,
April 2025, exactly as cited) · `w3.org/TR/` pages (CSP3, VC 2.0, VC-JOSE-COSE, DID 1.0,
ActivityPub, WebAuthn-3 — all fetched successfully through other paths) ·
`support.argent.xyz` (article 360007338877 confirmed present; note the page already flags
its 48-hour figure as search-derived, which is exactly right) ·
`support.signal.org/…/360007060632` · `medium.com/@bblfish/…` · `oreilly.com/…/ch07.html` ·
`cryptography.fandom.com/wiki/Web_of_trust` · `cloudflare.com/learning/email-security/…` ·
`joinfediverse.wiki/FediBlock` · `usenix.org/…/sec15-paper-melara.pdf` (200 on direct GET;
content read via the CONIKS ePrint mirror 2014/1004).

---

## What went right, and should be kept

Worth saying plainly, because it is the reason the error count is this low:

- **The pages hedge where they should.** `why-the-recovery-delay-is-72-hours` states outright
  that the Argent 48-hour figure came from search excerpts rather than a loaded page.
  `matrix-crypto-wasm-bundle-size` lists its two size figures in a table headed "Why not to
  quote it" and says "Do not put either number in the paper."
  `what-certificate-transparency-adds` marks its Chrome SCT counts as an un-rechecked March
  2026 snapshot. `matrix-cross-signing-three-keys` admits the merged spec section could not
  be fetched and that the citation is to the MSC, not to current spec text.
- **Verbatim quotation where it matters.** The Olm, Megolm and Tor formulas are transcribed
  exactly, symbol for symbol. That is why they all pass.
- **No invented documents.** Every paper, RFC, MSC and post exists under the name given. The
  ePrint numbers — including the recent 2026/484 — are all real and correctly attributed.

The failure mode this set actually exhibits is narrow and consistent: a value that was
*reconstructed from memory* when the source was right there. The DOI digits, `shamir_39`,
2× the iteration count, "Kirschbaum". None of them is a hallucinated source; all of them are
a real source misquoted. Worth watching for specifically on the next batch.
