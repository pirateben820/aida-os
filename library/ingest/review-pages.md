# Review of the staged Alex page set — `library/ingest/pim-research/`

Reviewed against `docs/alex/manual-agent.md` ("Writing a good page", the five rules, and the
shelf-life table). Seven bundles, 68 pages in, **70 pages out** (two Answers were split).
All fixes are applied in place to the bundle JSON.

| Bundle | Topic | Pages before | Pages after |
|---|---|---|---|
| `audit.json` | current AIDA identity code audit | 9 | 9 |
| `did-vc.json` | DIDs, VCs, RFC 8785, key transparency | 10 | **11** |
| `matrix.json` | Matrix cross-signing, Olm/Megolm, vodozemac, MLS | 10 | 10 |
| `recovery.json` | mnemonics and social recovery | 10 | 10 |
| `signal.json` | Signal protocol suite | 9 | **10** |
| `trust.json` | federated trust models | 10 | 10 |
| `webauthn.json` | challenge-response and token formats | 10 | 10 |

Verdict: **the set is publishable after these repairs.** Nothing was deleted; the corrections
are narrowing over-broad claims, splitting two-question pages, de-duplicating phrasings, and
removing session narration.

---

## 1. One question per page

Two Answers settled two independent questions and were split. Both had "and" in the title,
both carried question phrasings that only the second half answered, and in both cases the
halves can go stale independently.

### 1.1 `did-vc.json` — key transparency

`answers/key-transparency-in-production` mixed *"is anyone actually running key transparency?"*
(WhatsApp's AKD, NCC Group review, Cloudflare as auditor) with *"is there a standard for it?"*
(the IETF KEYTRANS drafts). Deployment facts and draft-revision facts move on different clocks.

- **Kept**, retitled to `Is anyone actually running key transparency in production?` — WhatsApp
  AKD only. Sources narrowed to the four production/audit sources plus the Reference.
- **New page** `answers/what-is-the-keytrans-standard` — `Is there a standard for key
  transparency? KEYTRANS at the IETF`. Carries the two IETF draft sources, the role list, the
  combined Log Tree / Prefix Tree structure, and the cross-organisation-auditor point. Marked
  `vendor-fact` because it is an unfinished draft.
- The phrasings `is there a standard for key transparency?` and `what is KEYTRANS?` moved with
  the content. Both pages link to each other.

### 1.2 `signal.json` — X3DH and PQXDH

`answers/how-the-first-shared-secret-is-derived` answered the X3DH handshake *and* "is Signal
quantum safe?". The phrasings `is signal quantum proof?` and `do we need post quantum crypto?`
were landing on a page whose title is about the first shared secret.

- **Kept**, retitled `How is the first shared secret derived when one party is offline? (X3DH)`
  — DH1..DH4, the KDF, the associated data, and the handshake's self-declared weaknesses.
- **New page** `answers/what-pqxdh-adds-to-x3dh` — `Is Signal quantum safe? What PQXDH adds to
  X3DH`. Keeps the specification's own split: confidentiality yes with the KEM term,
  authentication no, and post-quantum authentication called an open research problem.
- Both link to each other; the PQXDH source moved to the new page.

---

## 2. Citations

**Checked mechanically:** every `alex://` resource in all 70 pages resolves to a Reference page
that exists in this set (7 References, 63 Answers, 0 dangling). Every Answer has at least one
source. Every `/agents/claude/...` markdown link in every body resolves to a page in the set.
No `[[wikilinks]]`.

**Decorative sources removed** — rows that claimed a source was *used* when the body reached
that claim only through a link to another page:

| Page | Removed | Why |
|---|---|---|
| `trust.json` `why-trust-scores-do-not-travel-between-servers` | Buchanan Bluesky post, Wikipedia TOFU, RFC 4880, ACM CSCW blocklist paper | All four appear in the body only as `[link](/agents/claude/answers/...)` to our own pages, which carry those citations themselves |
| `trust.json` `how-a-server-decides-which-issuers-to-honour` | torspec rend-spec-v3, RFC 4880 | Same — both are reached via internal links |

**Source added:** `why-trust-scores-do-not-travel-between-servers` quotes
`docs/pim/architecture.md` in its opening line but did not cite it. Added as a `file://`
source. That page's remaining sources (the prior-art Reference plus the architecture doc) are
now exactly what the body actually leans on.

---

## 3. Shelf life

Both directions checked against the manual's table (`vendor-fact` 30 days, `how-to` 6 months,
`state` 1 year, `concept` never).

**Wrong: a product-today page marked `concept`.**
`matrix.json` `references/matrix-crosssigning-olm-megolm-vodozemac` was `concept` with no
expiry, while carrying `vodozemac 0.10.0`, `@matrix-org/matrix-sdk-crypto-wasm 18.2.0`, the
Least Authority audit outcome, libolm's maintenance commitment, and the circulating bundle-size
figures. A never-expiring page cannot be the re-verification target for two `vendor-fact`
Answers built on it (`vodozemac-not-libolm`, `matrix-crypto-wasm-bundle-size`) — the Reference
would outlive the Answers it exists to check. **Changed to `vendor-fact` with an explicit
`stale_after: 2026-09-04`**, 30 days from the 2026-08-05 gather date.

**Checked and correct, no change:**

- `vendor-fact` on `vodozemac-not-libolm`, `matrix-crypto-wasm-bundle-size`,
  `key-transparency-in-production` — all product state.
- `concept` on the mathematics and finalized-standard pages: BIP-39 entropy/seed, Olm key
  derivation, Megolm ratchet, X3DH, RFC 8785 JCS, RFC 4880 trust signatures, Tor v3 onion
  construction, NIST SP 800-63B nonce sizing, RFC 8032 domain separation. None of these is
  vendor state and none should be re-checked every 30 days.
- `state` on the project-decision and audit pages, including all nine `audit.json` pages, which
  additionally carry an explicit `stale_after: 2026-11-05`.
- The new `what-is-the-keytrans-standard` is `vendor-fact` (Internet-Draft, expires 2027-02-03);
  the new `what-pqxdh-adds-to-x3dh` is `concept` (published Signal specification, mathematics).

`did-vc.json` `references/did-vc-key-transparency` was already the right model for this: `concept`
plus an explicit expiry plus a paragraph naming which single fact forces the date.

---

## 4. Duplicate questions across bundles — every merge

Seven agents worked independently, so the same wording landed on several pages. Alex's `ask()`
does an exact match on normalised phrasing first, so a phrasing that lives on three pages makes
the lookup arbitrary. Every collision below was resolved by keeping one home and linking.

### 4.1 `"do we need to write our own encryption?"` — three pages

| Page | Outcome |
|---|---|
| `signal.json` `why-we-do-not-write-our-own-ratchet` | **Kept.** The page is literally titled "Do we write our own ratchet, or adopt one?" and gives the general answer |
| `matrix.json` `never-hand-roll-aes-ctr-hmac` | Phrasing removed. Body now links to the kept page: "The same rule one level up, for the ratchet itself, is …" |
| `webauthn.json` `why-signatures-need-a-purpose-tag` | Phrasing removed — it was mis-filed; that page is about domain separation, and its own body says "No new cryptography is being invented here". Added a closing link to the kept page |

### 4.2 `"what stops someone making a fake card?"` — three pages

| Page | Outcome |
|---|---|
| `audit.json` `what-stops-an-ain-being-rebound-to-a-new-key` | **Kept.** The only one of the three that answers it about a card, from measured behaviour of the shipped code |
| `signal.json` `what-stops-a-key-being-bound-to-the-wrong-person` | Phrasing removed (that page is about key agreement, not cards). Body now links to the kept page |
| `recovery.json` `why-a-channel-claim-can-never-rebind-an-ain` | Phrasing (`"what stops someone making fake cards?"`) removed. Body now links to the kept page |

### 4.3 Trust-on-first-use — two pages

`signal.json` `what-stops-a-key-being-bound-to-the-wrong-person` carried
`"why is trust on first use not enough"`, and `trust.json` `what-is-trust-on-first-use` carries
`"is trust on first use good enough?"` — the same question with two different answers.
**Kept** the `trust.json` page (its whole subject is TOFU, and it has the Perspectives
corroboration fix). Removed the phrasing from the Signal page and linked it across.

### 4.4 "Is our hash chain a transparency log?" — two pages, contradictory answers

This is the significant one. `audit.json` `is-the-identity-ledger-tamper-evident` (measured
against the code) and `did-vc.json` `per-ain-ledger-vs-key-transparency` (design comparison
against CONIKS/KEYTRANS) both answered it, and they **disagreed**:

- `did-vc.json` stated in its comparison table: *Tamper-evidence of one user's own history —
  **Yes**, `verify_chain()`*.
- `audit.json` measured that deleting the newest block leaves `verify_chain -> (True, -1)`, that
  no block is signed, and that the test named `test_truncated_ledger_is_detected` does not test
  truncation.

**Resolution:** both pages survive because they answer different questions once disambiguated,
but the conflict is repaired.
- The phrasing `is our hash chain a transparency log?` now lives only on
  `per-ain-ledger-vs-key-transparency` (that is the transparency page); removed from the audit
  page, which now links to it for the "even if all of this were fixed" question.
- The `did-vc.json` table row is corrected to **Partial**, naming the unsigned blocks and
  undetected tail truncation, and linking to the measured page.

### 4.5 "Can a channel rebind an AIN?" — two pages, contradictory answers

`recovery.json` `why-a-channel-claim-can-never-rebind-an-ain` asserts the invariant as fact, and
`did-vc.json` `per-ain-ledger-vs-key-transparency` repeated it (*"a channel can **never** rebind
an AIN to a new key"*, "structurally out of reach"). `audit.json`
`what-stops-an-ain-being-rebound-to-a-new-key` **measured the opposite**: delete `citizens.json`
and the same Discord account re-claims the same AIN under a different root key, no rotation
event, ledger looks normal.

**Resolution:** the audit page is the authority on current behaviour; the two design pages now
say so.
- `per-ain-ledger-vs-key-transparency`: section retitled "What the design intends to protect",
  the claim marked as *the design rule, not the current behaviour*, with the measured
  counter-example and a link. The federation claim ("already only asserts locally-scoped trust")
  likewise demoted to design intent, since no issuer federation exists.
- `why-a-channel-claim-can-never-rebind-an-ain`: new closing section "What the code does today",
  naming the `citizens.json` enforcement and linking to the measured page.

### 4.6 "Are our signing bytes canonical?" — two pages, one incomplete

`audit.json` `what-does-the-card-signature-actually-cover` and `did-vc.json`
`our-signing-bytes-vs-rfc-8785` both answer whether our canonicalisation is JCS. They agree on
"no", but the `did-vc` page said `ensure_ascii=True` is *"compatible with JCS"* and that "nothing
in the payload exercises that difference" — while the audit page records that JavaScript's
`JSON.stringify` emits raw UTF-8 for the same characters, so **the wallet and the daemon already
produce different bytes** for any non-ASCII signed field.

**Resolution:** both survive (one is "what is covered", one is "is it JCS"). The `did-vc` bullet
is rewritten to state the divergence as live rather than stylistic, and links to the measured
page. This is the reconciliation, not a new claim.

---

## 5. Unverifiable claims stated as fact

Everything the source research flagged for follow-up is now flagged on the page too, without
hiding it in a footnote that contradicts the table above it.

| Page | Was | Now |
|---|---|---|
| `recovery.json` `why-the-recovery-delay-is-72-hours` | Table row "Argent — 48 hours" presented alongside directly-read Apple/Google/Buterin figures, with the caveat only in a trailing note | Row marked *(secondhand, see the note below)*; note rewritten to say the figure is from search-indexed excerpts, is corroboration for the shape of the band only, and must not be quoted as an Argent-sourced fact without confirmation |
| `trust.json` `what-breaks-shared-blocklists` | Failure mode 1 (IP reassignment) listed as one of "the four documented failure modes" with an unverified aside | Aside promoted to an explicit *Unverified* flag: "widely repeated but no primary source is recorded for it here. Do not cite it as documented until one is." |
| `trust.json` `what-breaks-shared-blocklists` | "Early DNSBL operators faced litigation over exactly this" with a parenthetical admitting Spamhaus v. e360 is not verified | Rewritten so the general point rests on the CSCW interviews and the e360 case is explicitly named as **not** verified and not to be cited as evidence |
| `matrix.json` `vodozemac-not-libolm` | Version 0.10.0 with a "check before quoting" caveat | Unchanged — this one was already handled correctly |
| `matrix.json` `matrix-crypto-wasm-bundle-size` | Refuses to state a number, tables both circulating figures with reasons not to quote either | Unchanged — model page for this |

Three pages that asserted a property of our own system which the audit disproves were narrowed
to intent, each with a link to the measured page (these overlap with §4.4–4.5):

- `matrix.json` `server-can-withhold-a-device-revocation`: "Append-only prevents rewriting
  history" → "is *meant* to prevent … in our case even the first half is weaker than the name
  suggests".
- `trust.json` `what-certificate-transparency-adds`: "Our per-card ledger **already makes** a
  single card's history tamper-evident" → "is meant to … and today it does so only partially".
- `webauthn.json` `does-our-device-signing-give-us-webauthn-attestation`: "That **is** durable,
  append-only, third-party-verifiable evidence" → "The intended property is … As built, the
  third-party half is not there yet: no block is signed."
- `trust.json` `why-trust-scores-do-not-travel-between-servers`: "Score, rank and stamps **are**
  a per-server ledger entry" → "are to be … That is the rule, not the current implementation:
  today the score rides inside the signed card payload and is not persisted anywhere at all."
- `signal.json` `what-stops-a-key-being-bound-to-the-wrong-person`: "delivered through an
  **already-verified** channel" → the channel is not actually verified in the current code; both
  caveats stated with links.

---

## 6. Question phrasings

Every page was checked for blunt/naive wordings alongside the technical ones. Most pages already
had them (`can old messages be read if my key is stolen?`, `why does my signature verify in
Python but not in JavaScript?`, `what happens if I mistype my recovery code?`). Phrasings added
where a page was technical-only:

| Page | Added |
|---|---|
| `matrix.json` `olm-session-key-derivation` | "how does matrix actually encrypt a one to one chat?", "what maths is underneath vodozemac?", "how do two matrix users end up with the same secret key?" |
| `matrix.json` `root-key-signs-device-keys-directly` | "does it matter that we have one fewer key than matrix?", "are we missing a key that matrix has?" |
| `recovery.json` `deriving-an-ed25519-root-key-from-a-bip39-seed` | "will my recovery phrase work in another wallet?", "is my seed phrase the same as a bitcoin one?" |
| `signal.json` `why-our-root-key-never-does-diffie-hellman` | "why do we have two different kinds of key?", "can't one key do everything?" |
| `trust.json` `openpgp-trust-signatures-depth-and-amount` | "can you put a number on how much you trust someone?", "how did pgp let you say you half-trust a key?" |
| `webauthn.json` `aida-pim-domain-separation-convention` | "do we have to change how we sign things?", "what should we put in front of anything we sign?" |

Both new pages carry blunt phrasings from the start ("does anyone big actually use this?",
"will quantum computers break our messages?", "should we worry about quantum computers yet?").

---

## 7. Bodies that narrated a search session

The manual is explicit: an Answer is "the question, answered, with what you actually verified.
Not a summary of your search session." Ten Answers narrated one. All rewritten to keep the
epistemic caveat and drop the session.

| Page | Removed wording |
|---|---|
| `recovery.json` `who-can-cancel-an-in-flight-recovery` | **"The recommendation from tonight's research"** |
| `recovery.json` `why-the-recovery-delay-is-72-hours` | "Argent's support domain returned HTTP 403 to a direct fetch … rather than a page we loaded" |
| `recovery.json` `deriving-an-ed25519-root-key-from-a-bip39-seed` | "the research floats a shape like `m/8301'/0'`" |
| `recovery.json` `how-a-verifier-detects-a-rebound-identity` | "a recommendation from the recovery research" |
| `matrix.json` `matrix-cross-signing-three-keys` | "could not be fetched in full on this pass" |
| `matrix.json` `never-hand-roll-aes-ctr-hmac` | "The full PDF was not text-extracted on this pass" |
| `matrix.json` `vodozemac-not-libolm` | "Only the module index was read, not the source" |
| `matrix.json` `should-we-use-mls-instead-of-megolm` | "This research pass surfaced nothing that changes that call." |
| `signal.json` `is-vodozemac-the-same-as-the-signal-protocol` | "the research pass behind these pages read Signal's specifications" |
| `did-vc.json` `our-signing-bytes-vs-rfc-8785` | "(This pass did not settle which Python JCS library…)", "the recommendation from the 2026-08-04 research pass" |
| `did-vc.json` `revoking-a-compromised-root-key` | "The 2026-08-04 research pass surfaced this…" |
| `did-vc.json` `key-transparency-in-production` | "Both facts below … carry a 30-day shelf life" (page metadata leaking into the body) |
| `trust.json` `how-a-server-decides-which-issuers-to-honour` | "falls out of the whole prior-art pass" |
| `trust.json` `what-breaks-shared-blocklists` | "our research notes", "unverified in this pass", "Our notes assert…" |
| `webauthn.json` `aida-pim-domain-separation-convention` | "The recommendation from the login-protocol research." |
| `webauthn.json` `what-the-pim-login-challenge-and-response-contain` | "Recommended by the research" |

Four Reference pages also said "tonight's notes" or "in this pass"; those are now date-anchored.
References legitimately record when a snapshot was taken, so "Notes from a single research pass
(5 August 2026)" is left alone — it is provenance, not narration.

### 7.1 Encoding defect

`matrix.json` was the only bundle whose page text carried **50 literal `—` sequences**
instead of em dashes — double-escaped on the way into the JSON. A reader would have seen
`Our own design collapses this chain — see …`. All 50 unescaped across titles, descriptions
and bodies. No other bundle was affected.

---

## What was checked and found clean

- No `[[wikilinks]]` anywhere; all internal links use the `/space/slug` form the manual requires.
- No page sets `status`, `version`, `verified_by` or `verified_at` — correct, those are the
  database's and a person's.
- Every Answer cites its bundle's Reference page by `alex://`, so re-verification is a diff
  against saved source material rather than a re-crawl. That is the property the manual says
  makes re-verification affordable, and the set gets it right throughout.
- `audit.json` marks every probe result `[measured]` and is careful to say what the 56 tests do
  *not* establish. It is the strongest bundle in the set and needed no factual correction —
  every conflict above was resolved in its favour.
- The two "shut up and do not write" cases are handled well:
  `matrix-crypto-wasm-bundle-size` refuses to give a number and says why, and
  `is-vodozemac-the-same-as-the-signal-protocol` lists exactly what must not be asserted.

## Still open, for a person

Not fixable by review — flagging for whoever promotes these out of draft:

1. **Two pages carry recommendations that `docs/pim/*.md` has not ratified** (24-word minimum,
   veto-actor list, rebind event schema, domain-separation tags, login challenge shape). Each
   page says so, which is correct, but they are all `state` with a 1-year shelf life. If the
   docs settle any of them, the pages need updating, not just re-verifying.
2. **The SLIP-10 derivation path constant is unassigned** and
   `deriving-an-ed25519-root-key-from-a-bip39-seed` correctly says a wallet must not ship
   against a placeholder. That is a build blocker, not a library issue.
3. **These are agent drafts.** Per rule 4 of the manual every page lands as `status = 'draft'`
   and only a person can promote. Nothing here should be treated as stable.
