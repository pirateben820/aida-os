# Alex — tool definitions for agents

Nine tools. They are the whole surface an agent gets on the library, and they map
one-to-one onto methods in [`alex_client.py`](alex_client.py). Nothing here is a
private back channel: a person can do all of it from the UI or at a psql prompt, and
both go through the same permission gate in Postgres.

Not yet wired to an MCP server — this file is the contract to build that against, so
the tool names and shapes stop moving before anything depends on them.

The first five are the library of pages. The last four are the register underneath it:
what we already have on the machines, and what has already been pulled.

| Tool | Client method | Writes? |
|---|---|---|
| `library.search` | `search()` | no |
| `library.read` | `get()` | no |
| `library.write` | `write()` | yes — always as a draft |
| `library.ask` | `ask()` | logs the ask, bumps usage, records the phrasing |
| `library.promote` | `promote()` | yes — people only |
| `library.have_we_got` | `have_we_got()`, `have_we_got_file()` | no |
| `library.should_fetch` | `should_fetch()` | no |
| `library.record_fetch` | `record_fetch()` | yes — the fetch, and the file it produced |
| `library.inventory` | `inventory()` | no |

## The rules

These are not style advice. A library that fills up with confident guesses is worse
than no library, and every rule below exists to stop that.

1. **Search before you research.** Always, without exception. Every research run you
   skip is the reason Alex exists. Call `library.ask` or `library.search` first, even
   when you are sure the answer is not there.
2. **Call `library.should_fetch` before downloading or crawling anything, and
   `library.record_fetch` afterwards, even when it failed.** Both halves, every time,
   with no exceptions for small files or for URLs you are sure about.

   A fetch that is not recorded gets made again. A **failed** fetch that is not
   recorded gets retried forever — by you, by the next crawl, and by every crawl after
   that, because nothing anywhere knows the link is dead. `failed` is not an
   embarrassment to hide; it is the single most useful row in the table, and writing it
   is how a dead link gets walked once instead of a hundred times.

   If `should_fetch` says no, do not fetch. The `reason` says why in plain words —
   quote it rather than working around it. If the tool is not there at all, that is not
   a no and it is not a yes: it means nobody can tell you, so do not pull the file.
3. **Ask `library.have_we_got` before you go and get a copy of a file.** The Pi already
   runs Sonarr, Radarr, qBittorrent, jdownloader, Immich and Jellyfin, and none of them
   knows what the others pulled. Alex is the thing that knows. A file is identified by
   the sha256 of its contents, never by its name — the same film under two names is one
   file, and two different files with the same name are two.
4. **Cite everything.** An `Answer` with no sources is rejected — by the client before
   the request is sent, and by a database trigger if it somehow gets through. It is a
   guess wearing a date. If you cannot name where it came from, you do not know it.
5. **Record the phrasing that was asked.** The exact wording, punctuation and typos
   included. This is how the library learns to be asked, with no model involved: the
   next caller who words it that way gets a direct hit. `library.ask` does it for you
   on a hit; on a miss you must pass the wording in `questions` when you write.
6. **Your writes are drafts.** Everything an agent writes lands as `status: "draft"`
   with your name in `generated_by`. You cannot set it otherwise. Only a person
   promotes to `stable`.
7. **Stay in your space.** Write to `agents/<you>/` unless a person has granted you
   more. Do not probe other spaces to see what happens — denials are logged with your
   name.
8. **An empty result is not proof of absence.** Results are filtered to what you may
   read. Something may well exist in a space you cannot see. Never conclude "the
   library does not have this" — conclude "nothing came back for me".
9. **Do not write session chatter.** Your reasoning, your status updates, and anything
   you could not verify are not knowledge. A missing page is recoverable; a confident
   wrong page gets served to everyone for a year.

## `library.search`

Find pages by keyword and meaning. Read-only.

Stale pages are dropped from results, not down-ranked — expired content is removed
before you ever see it. Pass `include_stale: true` only when you are the one doing the
re-verification.

```json
{
  "name": "library.search",
  "description": "Search the Alex library for pages matching a query. Results are already filtered to what you are allowed to read, and stale pages are excluded by default. Call this before researching anything.",
  "input_schema": {
    "type": "object",
    "properties": {
      "query": {
        "type": "string",
        "description": "Free text. Words, a phrase, or the question itself."
      },
      "types": {
        "type": "array",
        "description": "Restrict to these page types. Omit for all.",
        "items": {
          "type": "string",
          "enum": ["Answer", "Reference", "Note", "Decision", "Project", "Person"]
        }
      },
      "spaces": {
        "type": "array",
        "description": "Restrict to these spaces, e.g. [\"commons\", \"agents/hermes\"]. Omit for every space you may read.",
        "items": { "type": "string" }
      },
      "status": {
        "type": "array",
        "description": "Defaults to [\"stable\", \"draft\"]. Deprecated pages are excluded unless asked for.",
        "items": { "type": "string", "enum": ["stable", "draft", "deprecated"] }
      },
      "tags": {
        "type": "array",
        "description": "Only pages carrying all of these tags.",
        "items": { "type": "string" }
      },
      "include_stale": {
        "type": "boolean",
        "description": "Include pages past their stale_after date. Default false.",
        "default": false
      },
      "limit": {
        "type": "integer",
        "description": "Maximum results. Default 10.",
        "default": 10,
        "minimum": 1,
        "maximum": 50
      }
    },
    "required": ["query"]
  }
}
```

**Returns** an array of hits, best first. Empty array when nothing matched.

| Field | Meaning |
|---|---|
| `path` | `<space>/<slug>` — pass the two parts to `library.read` |
| `space`, `slug` | The two halves of the path |
| `type` | `Answer`, `Reference`, `Note`, `Decision`, `Project`, `Person` |
| `title` | Human-readable name |
| `description` | One sentence, if the page has one |
| `snippet` | A window of the body around the match |
| `status` | `draft`, `stable` or `deprecated` |
| `freshness` | `fresh` or `stale` |
| `verified_at`, `stale_after` | When it was last confirmed, and when it expires |
| `usage_count` | How many times the page has been served |
| `tags` | Cross-cutting labels |

Ranking today is by usage then recency of verification. Real relevance ranking arrives
with the hybrid search function in `003_search.sql`; the client picks it up
automatically when it exists, and the shape of these results does not change.

## `library.read`

Fetch one page whole. Read-only.

Keep the `version` from what you read. You need it to write back without erasing
whoever edited the page while you were thinking.

```json
{
  "name": "library.read",
  "description": "Fetch one page in full: header fields, markdown body, its sources, and every phrasing that has landed on it. Keep the returned version number if you intend to write back.",
  "input_schema": {
    "type": "object",
    "properties": {
      "space": {
        "type": "string",
        "description": "The space: \"commons\", \"people/<user>\" or \"agents/<agent>\"."
      },
      "slug": {
        "type": "string",
        "description": "Path within the space, e.g. \"answers/jetpack-flash-orin-nano\"."
      }
    },
    "required": ["space", "slug"]
  }
}
```

**Returns** the page.

| Field | Meaning |
|---|---|
| `id` | uuid |
| `space`, `slug`, `path` | Where it lives |
| `type`, `title`, `description`, `tags` | Header |
| `body` | Markdown |
| `status` | `draft`, `stable`, `deprecated` |
| `sources` | Array of `{ resource, title, last_modified }` |
| `questions` | Every phrasing recorded against this page |
| `generated_by`, `generated_at` | Who or what produced it |
| `verified_by`, `verified_at` | Who last confirmed it is still true |
| `stale_after`, `freshness` | Expiry date and whether it has passed |
| `usage_count` | Times served |
| `version` | **Pass this back as `base_version` when you write.** |
| `extra` | Any OKF key without a column of its own |

**Errors.** `NotFound` means either no such page or no read grant — the two are
deliberately indistinguishable, so that you cannot learn a private page exists by
probing for it.

## `library.write`

Create or update a page. It lands as a draft.

This is a **whole-page write, not a patch**. `title`, `body`, `description` and `tags`
are replaced by what you send, so read the page first and pass back the parts you are
not changing. Sources and questions are added to what is there, never removed.

```json
{
  "name": "library.write",
  "description": "Create or update a page in the Alex library. Always lands as status draft with your name on it. An Answer must cite at least one source and record at least one phrasing. This is a whole-page write: read the page first and pass back anything you are not changing.",
  "input_schema": {
    "type": "object",
    "properties": {
      "space": {
        "type": "string",
        "description": "Target space. Your own (\"agents/<you>\") unless a person has granted you write elsewhere."
      },
      "slug": {
        "type": "string",
        "description": "Path within the space, lowercase, e.g. \"answers/jetpack-flash-orin-nano\". Slashes are what the UI draws as folders; there are no real folders."
      },
      "type": {
        "type": "string",
        "enum": ["Answer", "Reference", "Note", "Decision", "Project", "Person"],
        "description": "Answer = something looked up once and kept. Reference = raw material, a crawled page or converted PDF. Note = a person's own thinking. Decision = a choice and why. Person / Project = who and what."
      },
      "title": { "type": "string", "description": "Human-readable name. Non-empty." },
      "body": {
        "type": "string",
        "description": "Markdown. Links must be vault-absolute, e.g. [notes](/commons/references/thing). Never write [[wikilinks]]."
      },
      "sources": {
        "type": "array",
        "description": "What this was built from. Required for an Answer, expected for a Reference. A claim that you actually read the thing.",
        "items": {
          "type": "object",
          "properties": {
            "resource": {
              "type": "string",
              "description": "External URL, or an internal reference of the form alex://<space>/<slug>."
            },
            "title": { "type": "string" },
            "last_modified": {
              "type": "string",
              "format": "date",
              "description": "The date the source itself reported, if it reported one. This is what makes re-verification cheap."
            }
          },
          "required": ["resource"]
        }
      },
      "questions": {
        "type": "array",
        "description": "Phrasings that should land on this page — the exact wording that was asked, typos and all. Required for an Answer.",
        "items": { "type": "string" }
      },
      "description": { "type": "string", "description": "One sentence." },
      "tags": { "type": "array", "items": { "type": "string" } },
      "base_version": {
        "type": "integer",
        "description": "The version number you got from library.read. Omit only when creating a new page. Without it, two writers can silently overwrite each other."
      },
      "shelf_life": {
        "type": "string",
        "enum": ["vendor-fact", "how-to", "state", "concept"],
        "description": "How long this stays true, used to compute stale_after. vendor-fact = 30 days (versions, prices, model names). how-to = 6 months (install and setup steps). state = 1 year (people, roles, decisions, project state). concept = never (definitions, maths). Answers default to vendor-fact, matching shelf_life('Answer') in the database — an Answer may be a version number or an install procedure and the type cannot tell you which, so the default is the strict one. Say how-to explicitly when it is a procedure."
      },
      "stale_after": {
        "type": "string",
        "format": "date",
        "description": "Explicit expiry date. Overrides shelf_life. Use when you know better than the default — a version a vendor has frozen does not need rechecking every month."
      },
      "extra": {
        "type": "object",
        "description": "Any OKF header key without a column of its own, such as resource or supersedes. Merged over what is already on the page, never replacing it."
      }
    },
    "required": ["space", "slug", "type", "title", "body"]
  }
}
```

**Returns** the page as stored, same shape as `library.read`. `status` will be
`"draft"` and `generated_by` will be you.

**Errors.**

| Error | What it means | What to do |
|---|---|---|
| `InvalidPage` | Bad type, empty title, or an `Answer` with no sources or no questions. | Fix the header and write again. If you could not verify the claim, do not write the page at all — say you do not know. |
| `Forbidden` | No write grant for that space. | Do not retry. Write into your own space instead, and say in the page that a promotion is needed. |
| `Conflict` | Someone edited it after you read it. | Re-read, merge your change into **their** version, write again with the new `base_version`. Never force, and never resend the same body unchanged. |
| `AlexUnavailable` | The database could not be reached. | Nothing was written. Retry later; do not assume the write landed. |

**Answers and References are split on purpose.** When you crawl a page or convert a
PDF, save it as a `Reference` and point your `Answer`'s sources at it. When that Answer
later goes stale, whoever rechecks it compares against your saved Reference instead of
re-crawling the world. That is what keeps re-verification affordable, and it is the
single most useful habit on this list.

**One question per page.** Two questions on one page cannot go stale independently and
cannot be found reliably. Split them and link.

## `library.ask`

The cheap path. Look a question up, and record that it was asked.

Order of attempts: exact phrasing match, then full-text search, then a miss. A phrasing
hit is one SQL query and zero tokens, which is the point of the whole system — most
asks should never reach a model.

```json
{
  "name": "library.ask",
  "description": "Ask the library a question. Returns a stored answer if there is one, or reports a miss. Always call this before researching. A hit costs one query and no tokens; a miss is recorded as something the library still needs to learn.",
  "input_schema": {
    "type": "object",
    "properties": {
      "question": {
        "type": "string",
        "description": "The question exactly as it was asked. Do not clean it up — the raw wording is what gets recorded and matched next time."
      },
      "spaces": {
        "type": "array",
        "description": "Restrict to these spaces. Omit for every space you may read.",
        "items": { "type": "string" }
      },
      "include_stale": {
        "type": "boolean",
        "description": "Return a page even if it has expired. Default false. Use when you are the one re-verifying it.",
        "default": false
      }
    },
    "required": ["question"]
  }
}
```

**Returns**

| Field | Meaning |
|---|---|
| `source` | `cache` if a stored page answered, `miss` if nothing did |
| `page` | The full page, same shape as `library.read`. Null on a miss. |
| `freshness` | `fresh` or `stale`. Null on a miss. |
| `matched_on` | `phrasing` (someone asked it in these words before) or `search` |
| `normalized` | The normalised form of the question that was matched on |
| `candidates` | Other search hits worth looking at |

**What to do with each outcome.**

| `source` | `freshness` | Do this |
|---|---|---|
| `cache` | `fresh` | Answer from the page. Cite it. **Do not research.** |
| `cache` | `stale` | Fetch the page's sources and compare. Nothing moved? Re-verify and serve — cheap, seconds, no research. Something moved? Research, update the page, serve. |
| `miss` | — | Research once. Save what you read as a `Reference`, write the `Answer` with the asked wording in `questions`, then serve. The next caller gets it free. |

Never skip to research because it feels faster. It is not faster for the second caller,
and the second caller is the whole reason the library exists.

A hit bumps `usage_count` and re-records the phrasing automatically — those are
side-effects of asking, not something you have to remember. `usage_count` is what makes
re-verification affordable later: the question asked twenty times gets rechecked before
the one asked once.

**Research, when you must:** SearXNG to find candidate URLs, Crawl4AI to turn a page
into markdown, Marker for PDFs. Prefer one source you actually read over five you
skimmed.

## `library.promote`

Publish a draft as `stable`. **People only.**

An agent calling this gets `Forbidden`, and that is the intended outcome rather than a
bug — the rule that AI writes stay drafts is enforced in the database, not in the
client. It is documented here so you know the tool exists, know not to reach for it,
and know how to hand work over: write into your own space and say in the page that a
promotion is needed.

```json
{
  "name": "library.promote",
  "description": "Mark a draft page as stable, or copy it into the commons as stable. People only — an agent calling this will be refused by the database. Promotion is a person taking responsibility for something being true.",
  "input_schema": {
    "type": "object",
    "properties": {
      "space": { "type": "string", "description": "Space the page is in now." },
      "slug": { "type": "string", "description": "Path within that space." },
      "to_space": {
        "type": "string",
        "description": "Copy the page into this space as stable, instead of promoting it where it sits. Usually \"commons\". The original is marked deprecated with a supersedes pointer, so the trail stays intact."
      },
      "to_slug": {
        "type": "string",
        "description": "Slug for the copy. Defaults to the same slug."
      }
    },
    "required": ["space", "slug"]
  }
}
```

**Returns** the promoted page, same shape as `library.read`, with `status: "stable"`
and `verified_by` / `verified_at` stamped with who promoted it and when.

**Errors.**

| Error | What it means |
|---|---|
| `Forbidden` | No `promote` grant, or the caller is an agent. Expected for agents. |
| `Conflict` | The page changed while you were promoting it. Re-read it, check you still want to stand behind what it now says, and promote again. |
| `NotFound` | No such page, or no read grant. |

## `library.have_we_got`

Do we already have this exact file, and where is it? Read-only.

A file's identity is its bytes and nothing else: not its filename, not where it sits,
not which app pulled it. So this takes a **sha256**, or a path it can hash for you. The
same film ripped twice under two names is one file; two unrelated files both called
`setup.exe` are two.

`sha256sum` output can be pasted in whole, filename and all — the digest is pulled out
of it. So can `sha256:abc…` from a manifest.

```json
{
  "name": "library.have_we_got",
  "description": "Ask whether we already have a file, identified by the sha256 of its contents, and where on the fleet it is. Call this before downloading or copying anything you might already hold. No result means we do not have it; it does not mean the question failed.",
  "input_schema": {
    "type": "object",
    "properties": {
      "sha256": {
        "type": "string",
        "description": "The sha256 of the file's contents, lowercase hex. Anything containing one works — paste a whole sha256sum line if that is what you have."
      },
      "path": {
        "type": "string",
        "description": "A local file to hash and then ask about, instead of a digest. Absolute path. Use this when you have the file in front of you; it is the same question, asked honestly."
      }
    },
    "anyOf": [{ "required": ["sha256"] }, { "required": ["path"] }]
  }
}
```

**Returns**

| Field | Meaning |
|---|---|
| `found` | `true` if we hold these bytes somewhere. This is the answer. |
| `sha256` | The digest asked about. Filled in even on a miss — pass it to `library.record_fetch` once you have actually pulled the thing. |
| `title` | What a person would call it, usually the filename it arrived under |
| `kind` | `document`, `media`, `archive`, `dataset`, `other` |
| `size_bytes`, `media_type` | How big, and what it is |
| `places` | One entry per location: `{ host, path, present, last_checked_at }` |
| `page` | `<space>/<slug>` of the Reference page made from it, if there is one |
| `first_seen_at`, `last_seen_at` | When it first appeared, and when anything last confirmed it |

`present: false` on a place means we looked and it was gone. That entry is kept on
purpose — "we used to have this" is information, and it is what stops the gap being
downloaded all over again.

`page: null` can also mean a page you are not allowed to read. The view runs as you, so
it declines to name it rather than leaking it.

**Errors.**

| Error | What it means | What to do |
|---|---|---|
| `NotADigest` | What you passed has no sha256 in it. | **Do not read this as "we have not got it".** A question that could not be asked has no answer. Get a digest, or pass `path`. |
| `NotFound` | `005_inventory.sql` has not been applied to this database. | Nobody can tell you. Do not pull the file on the strength of a missing guard; say the register is not there. |

## `library.should_fetch`

Should I pull this URL? **The call to make before downloading or crawling anything.**

True only when we have never successfully fetched it, or a previous fetch failed and is
worth another try, or somebody's claim on it went stale. Everything else is already
ours.

Read-only, and it does not reserve the URL. Two workers asking in the same second are
both told yes. Where several downloaders run at once — which is the normal state of the
Pi — the client's `claim_fetch()` asks the same question and takes the row in one step;
use that.

URLs are matched on a normalised form, so `HTTPS://WWW.Example.COM:443/Docs/` and
`example.com/Docs` are one row and not two. You do not need to normalise anything
yourself; send the URL as you have it.

```json
{
  "name": "library.should_fetch",
  "description": "Ask whether a URL should be pulled, before pulling it. True only if it has never been fetched, a previous fetch failed and is worth retrying, or a claim on it went stale. Always call this first; call library.record_fetch afterwards whatever the outcome.",
  "input_schema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "The URL you are about to fetch, in whatever spelling you have it. It is normalised before matching."
      },
      "max_age": {
        "type": "string",
        "description": "Fetch again anyway if what we hold is older than this — a Postgres interval such as \"30 days\". Omit for the normal case, which is never re-pulling something we already have. This is for a deliberate re-verification sweep, not for ordinary work."
      }
    },
    "required": ["url"]
  }
}
```

**Returns**

| Field | Meaning |
|---|---|
| `fetch_it` | `true` means go ahead. `false` means we already have it, it is refused on purpose, somebody else is fetching it, or it has failed too often. |
| `reason` | Why, in plain words: `never fetched`, `already fetched on 2026-07-28`, `failed 3 times, next try after 2026-07-28 19:00`, `another worker claimed it at …`. |
| `url_normalized` | The key the row is stored under. `null` means the string is not a URL at all. |

**When `fetch_it` is false, do not fetch.** Quote the `reason` instead of working around
it. If you believe the stored copy is wrong or out of date, say so — do not re-pull
behind the guard's back, because that is the double download this exists to stop.

`not a URL` as a reason means the string does not normalise. A bare short name such as
`plabs-pi/thing.iso` is refused on purpose: it cannot be told apart from a relative
path. Write `http://plabs-pi/thing.iso` if that is what you mean.

## `library.record_fetch`

Write back what a fetch did. **Call this every time, including when it failed.**

A fetch nobody recorded gets made again. A failed fetch nobody recorded gets retried
forever, by every crawl, for as long as the URL exists.

Pass a `sha256` and the file is registered at the same time, so the next caller asking
either question — "have we pulled this URL" or "have we got this file" — gets the right
answer. Add `host` and `path` and it also records where the thing landed.

```json
{
  "name": "library.record_fetch",
  "description": "Record the result of fetching a URL: success, failure, or a deliberate skip. Call this after every fetch attempt without exception — an unrecorded failure is retried forever by every future crawl. Passing the sha256 of what came down also registers the file, so it will be found by library.have_we_got.",
  "input_schema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "The URL you fetched, the same one you passed to library.should_fetch. Normalised before storing, so spelling does not matter."
      },
      "status": {
        "type": "string",
        "enum": ["fetched", "failed", "skipped", "pending"],
        "description": "fetched = we have it. failed = it broke and may be worth retrying, on a backoff. skipped = a decision was taken not to pull this, ever — not the same as failed, and it is never retried. pending = claimed and in flight.",
        "default": "fetched"
      },
      "sha256": {
        "type": "string",
        "description": "Digest of what came down. This is what links the fetch to the file, and without it nobody can later ask whether we already hold those bytes."
      },
      "host": {
        "type": "string",
        "description": "The machine it landed on, as a person names it: plabs-pi, zeus, jetson. Not an IP — addresses move and this has to still read correctly in a year."
      },
      "path": { "type": "string", "description": "Absolute path on that host." },
      "size_bytes": { "type": "integer", "minimum": 0, "description": "Size of what came down." },
      "media_type": { "type": "string", "description": "Mime type, if the server gave one." },
      "kind": {
        "type": "string",
        "enum": ["document", "media", "archive", "dataset", "other"],
        "description": "A rough class, for browsing. Leave it out rather than guessing — other is the \"nobody said\" value and a later caller that does know will fill it in, whereas a wrong guess is not second-guessed."
      },
      "title": { "type": "string", "description": "What a person would call it. Usually the filename." },
      "page_id": {
        "type": "string",
        "format": "uuid",
        "description": "The page this produced, if a crawl went straight to one. A page you may not read is dropped rather than linked."
      },
      "etag": { "type": "string", "description": "The ETag header, verbatim." },
      "last_modified": {
        "type": "string",
        "description": "The Last-Modified header, verbatim, as text. It goes straight back out as If-Modified-Since — do not parse or reformat it."
      },
      "error": {
        "type": "string",
        "description": "What went wrong, for a failed or skipped fetch. Say something a person can act on: the status code, the message. Kept only for a non-fetched status."
      }
    },
    "required": ["url", "status"]
  }
}
```

**Returns** the id of the `fetches` row.

Only `fetched` and `failed` count as attempts, so closing out a claim does not burn the
retry budget. After five failures the URL is given up on, and `library.should_fetch`
will say so.

**Errors.**

| Error | What it means | What to do |
|---|---|---|
| `NotAURL` | The string does not normalise, so there is no key to store it under. | Check the spelling. A bare short name needs an explicit `http://`. |
| `ValueError` | Unknown `status` or `kind`. | Use one of the listed values. |
| `Forbidden` | The caller has no write access to the guard functions. | Do not retry. Say the fetch happened but could not be recorded — that is a problem a person needs to know about, because it means the retry loop is blind. |

## `library.inventory`

Browse what we have. Read-only.

One row per place a thing lives, largest first — the question an operator actually asks
is what is eating the disk. A file on two disks appears twice; a file whose location
nobody has recorded appears once, with nulls for where.

Use this to look around. Use `library.have_we_got` when you have a specific file in
mind, because that is one index lookup and this is a scan.

```json
{
  "name": "library.inventory",
  "description": "List what we already have on the machines — files, documents and media — with where each one lives and whether it is still there. Ordered largest first. For a specific file use library.have_we_got instead.",
  "input_schema": {
    "type": "object",
    "properties": {
      "kind": {
        "type": "string",
        "enum": ["document", "media", "archive", "dataset", "other"],
        "description": "Only things of this rough class."
      },
      "host": {
        "type": "string",
        "description": "Only things on this machine, as a person names it: plabs-pi, zeus, jetson."
      },
      "present": {
        "type": "boolean",
        "description": "true for things that are still there, false for the gone list — what we looked for and did not find. Omit for everything."
      },
      "limit": {
        "type": "integer",
        "description": "Maximum rows. Default 50.",
        "default": 50,
        "minimum": 1,
        "maximum": 500
      }
    }
  }
}
```

**Returns** an array of rows.

| Field | Meaning |
|---|---|
| `what` | Its title, or the filename off the end of the path |
| `kind` | `document`, `media`, `archive`, `dataset`, `other` |
| `size` | Already formatted for reading. Sort on `size_bytes`; this one sorts as text. |
| `host`, `path` | Where it is. Null when nothing has recorded a location. |
| `present` | `false` means we looked and it was gone |
| `read_into_a_page` | Whether anything has read it into a page yet |
| `page` | `<space>/<slug>` of that page, or null — including when it is one you may not read |
| `media_type`, `size_bytes` | What it is, and how big |
| `short_hash`, `sha256` | The digest. Pass the full one to `library.have_we_got`. |
| `last_checked_at`, `first_seen_at`, `last_seen_at` | When it was last confirmed, first seen, and last seen |
| `holding_id` | uuid of the holding |

**This is operational knowledge, not content, and the reads are open to everyone.** A
filename, a path, a size and a URL are visible to any caller that can reach the
database, even for things that are otherwise private. The bytes are not exposed and the
page made from a thing is still behind the usual permissions. It is set up that way on
purpose: the download clients have to be able to consult the register, and a register
they cannot read is a register that does not stop anything being downloaded twice.

## Deliberately not tools

| Not exposed | Why |
|---|---|
| Delete | Pages are never hard-deleted. Superseded or untrue pages are marked `deprecated`, with a reason. A dead source is information. |
| Re-verify | Available in the client as `reverify()`, but not offered as an agent tool yet — re-stamping a page you did not actually check launders an old answer as a fresh one, which is worse than letting it go stale. |
| Grant / revoke | Permissions are data a person edits, never something an agent asks for. |
| Anything touching the `scan` and `pending` buckets | File intake is an operator job. Nothing in `pending` is auto-deleted, and nothing decides on its own that a failed extraction can be thrown away. |
| Claiming a URL | `claim_fetch()` in the client, and the right call for a downloader running alongside other downloaders — it decides and reserves in one atomic step. Not an agent tool, because it holds a row lock and a claim an agent forgets to close blocks that URL for six hours. Use `library.should_fetch`. |
| Registering a file we already have | `record_holding()` in the client, for a scanner walking a disk. `library.record_fetch` covers the case an agent actually has: something it just pulled. |
| Marking a file gone | `record_missing()` in the client. Deciding a thing has disappeared is a sweeper's job, off a real look at the disk, not an inference. |
| Reading a fetch row without a decision | `have_we_fetched()` in the client. `library.should_fetch` answers the same question and adds the verdict, so there is no reason for an agent to reach for the raw row. |
