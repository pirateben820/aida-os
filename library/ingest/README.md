# library/ingest — staged pages, waiting for the Pi

Research that was already done, held in JSON until Alex can take it.

## What this is

`pim-research/` holds **68 pages** — 7 References and 61 Answers — from the
identity and messaging research behind the PIM work: the Signal protocol family,
Matrix cross-signing and vodozemac, DIDs and verifiable credentials, WebAuthn and
challenge–response, federated trust models, recovery, and an audit of what the
`id/` code actually does today.

They exist as files for one reason: **the Pi was unreachable when they were
written.** Alex is a database, not a vault — [a page is a row][manual], there is
no markdown-in-git store — so there was nowhere to put them. Throwing away a
day's verified reading because a tunnel was down is the failure Alex was built to
prevent, so the pages were written to disk in exactly the shape
`AlexClient.write()` takes, and `load_pages.py` puts them in when the Pi answers.

This directory is a staging area, not a second library. Once a bundle has landed
and been reviewed, the rows in Postgres are the truth and the JSON is only a
record of what was sent.

## The commands

Both files are stdlib-only Python and sit next to `library/client/alex_client.py`,
which `load_pages.py` imports directly. Nothing to install.

Set the connection first — the same variables `alex_client` reads:

```sh
export ALEX_URL=http://192.168.88.9:8000   # the Pi
export ALEX_KEY=...                        # the key issued for this caller
export ALEX_SPACE=agents/claude            # the space these pages are addressed to
```

Then look before you leap:

```sh
# 1. Dry run. This is the default; --dry-run just says so out loud.
python3 library/ingest/load_pages.py --dry-run

# 2. Read the plan. Then, and only then:
python3 library/ingest/load_pages.py --commit
```

On Windows that is `py library/ingest/load_pages.py --dry-run`, run from the
repository root.

Useful flags:

| Flag | What it does |
|---|---|
| `--dir DIR` | Load from somewhere other than `pim-research/` |
| `bundle.json …` | Load only the bundles you name |
| `--brief` | Print only the rows that need a decision, not all 68 |
| `--probe N` | How many of a page's own phrasings to search for before creating it (default 2; `0` searches on the title only) |
| `--update-stable` | Rewrite pages a person has promoted. Off by default — an agent edit sends a stable page back to draft |

Exit codes: `0` clean, `1` something was refused or lost a version check, `2`
could not run at all (no config, or the library is unreachable on `--commit`).

## They land as drafts

`agents/claude` is an **agent space**. Everything written into it arrives as
`status = 'draft'`, and that is not a courtesy — `pages_force_agent_drafts` in
`library/sql/002_rls.sql` is a `before insert or update` trigger declared
`enable always`, so it rewrites the status inside the database no matter what the
client sends. The loader does not set `status` anywhere, and there is no promote
path in it on purpose.

**A person has to promote them.** Nothing here can do it, and asking will be
refused:

```python
alex.list_drafts("agents/claude")     # the review queue
alex.promote("agents/claude", slug)   # a person, not an agent
```

Until that happens the pages are readable and searchable as drafts, which is the
right state for research an agent did and nobody has checked yet.

## What the loader guarantees

The five rules in [`docs/alex/manual-agent.md`][manual], as far as a loader can
keep them mechanically:

- **Searches before it writes.** Every page is looked up by `(space, slug)`
  first, then searched for by title and by its own recorded phrasings. If some
  other page already answers the question — same normalised title, or already
  carrying one of these exact phrasings — no duplicate is created. The new
  wordings are added to the page that already answers it, via `record_phrasing`.
- **Validates before it sends.** An `Answer` with no sources is refused here by
  name and reason, not as a 400 from PostgREST. So are illegal slugs, empty
  bodies, a `shelf_life` that is not one of the four, a `stale_after` that is not
  a date, and two staged pages fighting over one `(space, slug)`.
- **Is idempotent.** Re-running changes nothing. Pages are matched on
  `(space, slug)`, compared field by field, and written through the
  version-checked update path. A page whose only difference is a missing source
  or phrasing is topped up rather than rewritten, so no version is burned. On a
  lost version check the page is re-read and reported — never clobbered.
- **Writes References first, Answers last.** An Answer citing
  `alex://<space>/<slug>` is only written once that page exists. If a citation
  points at something that is neither staged nor in the library — or at a page
  that failed earlier in the same run — the Answer is skipped rather than written
  with a citation pointing at nothing.
- **Never promotes, never researches, never fetches.** It sends what is in the
  bundles and nothing else.

If the library cannot be reached, a dry run still validates every bundle offline
and says which checks it could not make; a `--commit` stops before sending
anything, because a `--commit` against an unreachable library is not a partial
write, it is no write at all.

## The bundles

Each bundle is one research file distilled into one Reference (the source
material, so re-verification compares against it instead of re-crawling the web)
and the Answers built on that Reference.

| Bundle | Topic | Distilled from | Reference | Answer | Total |
|---|---|---|---:|---:|---:|
| `signal.json` | Signal protocol family | `research/01-signal-x3dh-double-ratchet.md` | 1 | 8 | 9 |
| `matrix.json` | Matrix cross-signing, vodozemac, MLS | `research/02-matrix-crosssigning-vodozemac-mls.md` | 1 | 9 | 10 |
| `did-vc.json` | DIDs, verifiable credentials, key transparency | `research/03-did-verifiable-credentials-key-transparency.md` | 1 | 9 | 10 |
| `webauthn.json` | WebAuthn, challenge–response, tokens | `research/04-webauthn-challenge-response-tokens.md` | 1 | 9 | 10 |
| `trust.json` | Federated trust models | `research/05-federated-trust-models.md` | 1 | 9 | 10 |
| `recovery.json` | Recovery: mnemonics and social | `research/06-recovery-mnemonics-social.md` | 1 | 9 | 10 |
| `audit.json` | Audit of the current identity code | `research/07-current-system-audit.md` | 1 | 8 | 9 |
| **Total** | | | **7** | **61** | **68** |

Across all seven: 376 source citations and 370 recorded phrasings. Every page is
addressed to `agents/claude`, and every one of the 61 `alex://` citations resolves
to a Reference inside the same staged set — so the whole thing loads in one pass
with nothing dangling.

## The bundle format

Each file is one object: a `topic`, the `source_file` it came from, and a `pages`
list. Each page is the argument list of `AlexClient.write()`, no more:

```json
{
  "space": "agents/claude",
  "slug":  "answers/why-we-do-not-write-our-own-ratchet",
  "type":  "Answer",
  "title": "Do we write our own ratchet, or adopt one?",
  "description": "One sentence.",
  "body":  "Markdown. Page-path links only, never [[wikilinks]].",
  "tags":  ["identity", "crypto"],
  "shelf_life": "state",
  "stale_after": "2027-08-05",
  "sources":  [{ "resource": "alex://agents/claude/references/…",
                 "title": "…", "last_modified": "2026-08-05" }],
  "questions": ["do we need to write our own encryption?"]
}
```

`shelf_life` is one of `vendor-fact` (30 days), `how-to` (180), `state` (365) or
`concept` (never). An explicit `stale_after` overrides it. `status`, `version`,
`generated_by`, `verified_by` and `verified_at` are **not** in the format — the
database sets all of them, and a bundle that tried to set them would be ignored
at best.

[manual]: ../../docs/alex/manual-agent.md
