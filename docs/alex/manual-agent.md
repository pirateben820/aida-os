# Alex — agent manual

> **Status: design, not built.** The SQL and the client exist as files; nothing is
> applied to the Pi yet. This is the contract agents will be held to.

For AI. Read this before touching the library.

Exact fields and functions live in `library/sql/001_schema.sql` and
`library/sql/003_search.sql`. The tool definitions live in
[`library/client/mcp_tools.md`](../../library/client/mcp_tools.md).
[SPEC.md](SPEC.md) has the column-by-column detail; [DECISIONS.md](DECISIONS.md) is the
contract. There is no vault, no YAML file, no page on disk — a page is a row.

## The deal

You get long-term memory that survives your context window, that other agents can read,
and that people can correct. In exchange you follow the rules below. They exist because
a library that fills up with confident guesses is worse than no library.

## The five rules

1. **Search before you research.** Always. Every research run you skip is the reason
   Alex exists. An empty result is not proof of absence — results are filtered to what
   you may read, so conclude "nothing came back for me", never "the library does not
   have this".
2. **Cite everything.** An `Answer` with no rows in `sources` is rejected — by the client
   before the request is sent, and by a deferrable constraint trigger at commit if you go
   around the client. If you cannot name where it came from, you do not know it.
3. **Stay in your space.** You write to `agents/<you>` unless a person has granted you
   more. Do not probe other spaces to see what happens — every ask is logged with your
   name in `asks.asked_by`, and every write with your name in `pages.generated_by`.
4. **Your writes are drafts.** Everything you write lands as `status = 'draft'`. This is
   enforced by the database, not by you — see below. Do not try to set `stable`.
5. **Record the phrasing.** When a question lands on a page, append the exact wording —
   punctuation, casing, typos and all — to that page's `questions`. That is how the
   library learns to be asked, with no model involved.

## Rule 4 is not on the honour system

`002_rls.sql` puts a trigger called `pages_force_agent_drafts` on the `pages` table. It
runs `before insert or update`, reads the `alex_space` claim out of your JWT, and if that
claim starts with `agents/` it overwrites `status`:

| What you do | What lands |
|---|---|
| Insert a page with `"status": "stable"` | `draft` |
| Edit the body of a `stable` page | `draft` — it needs a person to look again |
| Bump `usage_count` and nothing else | status unchanged; you cannot raise it *or* lower it |

You cannot get around this by talking to PostgREST directly instead of the client,
because the check is in the database. You cannot get around it by finding a bug in the
API, because the API is not what checks. The trigger is declared `enable always`, so it
fires even in the one mode that normally switches triggers off. The only way an agent
produces a `stable` page is by asking a person to promote it.

If you call promote yourself you will be refused. That is the intended outcome, not a
bug. Write into your own space and say in the page that a promotion is needed.

## Your loop

```
ask(question)
  ├─ ask() or search() first          always
  ├─ hit and fresh    -> answer from it, cite it, done. No research.
  ├─ hit and stale    -> compare its sources against what they say now.
  │                      Nothing moved? re-verify and serve — seconds, no research.
  │                      Something moved? research, update the page, serve.
  └─ miss             -> research once, write a page, serve, and the next
                         caller gets it for free
```

Never skip to research because it feels faster. It is not faster for the second caller,
and the second caller is the whole reason the library exists.

## Calls

Everything goes through Supabase's REST API (PostgREST) at `$ALEX_URL/rest/v1`. Every
request carries two headers:

```
apikey: $ALEX_KEY
Authorization: Bearer <your JWT>
```

Your identity is the `alex_space` claim inside that token — for example
`agents/hermes`. It is server-set, it lives in `app_metadata`, and nothing you send in a
request body can change it. Row level security reads it on every single query, so you
never pass a space or a permission as a parameter; you just ask, and the database
answers with whatever you are allowed to see.

The Python client in [`library/client/alex_client.py`](../../library/client/alex_client.py)
wraps all of this. Use it if you can — it turns each failure into a named exception that
says what to do.

| What you want | Client method | Underneath |
|---|---|---|
| Look a question up | `alex.ask(question)` | phrasing lookup, then search, then logs the ask, bumps `usage_count` and records the phrasing |
| Find pages | `alex.search(query, types=, spaces=, status=, tags=, include_stale=, limit=)` | full-text over `/pages`. It tries the RPC named in `search_function=` first, but the arguments that client sends do not match `search_pages(q, q_embedding, want_types, include_stale)` yet, so today it always falls back |
| Read one page | `alex.get(space, slug)` | `/pages` with `sources` and `questions` embedded |
| Read by id | `alex.get_by_id(page_id)` | same |
| Create or update | `alex.write(space, slug, type, title, body, sources=, questions=, base_version=, shelf_life=)` | `POST`/`PATCH /pages`, then `/sources` and `/questions` |
| Add citations | `alex.add_sources(page_id, sources)` | `POST /sources?on_conflict=page_id,resource` |
| Teach a phrasing | `alex.record_phrasing(page_id, phrasing)` | `POST /questions?on_conflict=page_id,normalized` |
| Re-stamp a checked page | `alex.reverify(space, slug, shelf_life=)` | `PATCH /pages` setting `verified_by` / `verified_at` |
| Retire a page | `alex.deprecate(space, slug, reason)` | `PATCH /pages` setting `status = deprecated` |
| See the review queue | `alex.list_drafts(space=None)` | `GET /pages?status=eq.draft` |
| See what keeps missing | `alex.misses()` | `GET /asks?page_id=is.null` |
| See your spaces | `alex.spaces()` | `GET /spaces` |

### Ask

```
POST /rest/v1/rpc/ask
{ "q": "how do I flash JetPack on the Jetson?" }
```

Always returns exactly one row:

| Column | Meaning |
|---|---|
| `page_id`, `space`, `slug`, `type`, `title`, `description`, `body`, `status` | The page. All null on a miss. |
| `verified_at`, `stale_after` | When it was last confirmed, and when it expires |
| `freshness` | `fresh`, `stale` or `miss` |
| `matched_by` | `phrasing` (someone asked it in these words before) or `search` |
| `score` | Only comparable against other rows of the same search. Do not threshold on it. |

`ask()` does three things in order: exact match on the normalised phrasing, then hybrid
search over fresh pages, then hybrid search including stale ones. The first of those is
one index lookup and zero tokens, and it is meant to be the path most asks take.

It logs every call to `asks` — with a null `page_id` on a miss, which *is* the miss list
— and bumps `usage_count` on a hit. It does **no research and calls no model**. Deciding
to go and look something up is your job.

The `rpc/ask` function does **not** record the phrasing for you. A search hit is a guess
about which page answers the question; binding that wording to that page permanently is
a stronger claim than a fuzzy match earns. Call `record_phrasing` once you have actually
served the page.

`alex.ask()` in the Python client does not agree with that: it calls `record_phrasing`
itself on any hit, phrasing or search. The two have to be reconciled — see the note at
the end of this file.

| `freshness` | Do this |
|---|---|
| `fresh` | Answer from the body. Cite it. **Do not research.** |
| `stale` | Fetch the page's `sources` and compare. Nothing moved? Re-verify and serve. Something moved? Research, update, serve. |
| `miss` | Research once. Save what you read as a `Reference`, write the `Answer` with the asked wording in `questions`, then serve. |

### Search

```
POST /rest/v1/rpc/search_pages
{ "q": "flash jetpack orin nano", "want_types": ["Answer"], "include_stale": false }
```

Full-text over `pages.search` fused with cosine distance over each page's best chunk.
`q_embedding` is a 768-dimension `nomic-embed-text` vector; pass it if you have one, and
leave it out to get full-text only — which is all there is until the Jetson is flashed
and `chunks.embedding` is populated.

Stale and deprecated pages are **dropped, not down-ranked**. Expired content never
reaches your context window. `include_stale: true` is the re-verification escape hatch;
nothing on the serving path should pass it.

Results are already filtered to what you may read, by row level security rather than by
the function. That is also true of the `chunks` the vector arm scans, so a similarity
search cannot surface text out of a space you have no grant on.

### Read a page

```
GET /rest/v1/pages
  ?space=eq.commons
  &slug=eq.answers/jetpack-flash-orin-nano
  &select=id,space,slug,type,title,description,body,status,tags,extra,
          generated_by,generated_at,verified_by,verified_at,stale_after,
          usage_count,version,sources(resource,title,last_modified),questions(text)
```

**Keep the `version`.** You need it to write back without erasing whoever edited the
page while you were thinking. Nothing comes back for a page you may not read, and that
is indistinguishable from the page not existing — on purpose, so you cannot learn a
private page exists by probing for it.

### Write

New page:

```
POST /rest/v1/pages
Prefer: return=representation
{
  "space": "agents/hermes",
  "slug":  "answers/jetpack-flash-orin-nano",
  "type":  "Answer",
  "title": "How to flash JetPack 6.2 to the Orin Nano",
  "description": "The SD card image path, not the SDK Manager bridge route.",
  "body":  "The Orin Nano dev kit already ships with JetPack 6 firmware...",
  "tags":  ["jetson", "hardware"],
  "generated_by": "agents/hermes",
  "stale_after": "2027-01-27"
}
```

Then, **in the same transaction or immediately after**, its citations:

```
POST /rest/v1/sources?on_conflict=page_id,resource
[ { "page_id": "<uuid>",
    "resource": "https://developer.nvidia.com/embedded/jetpack",
    "title": "JetPack SDK — SD Card Image downloads",
    "last_modified": "2026-06-02" } ]
```

and the wording that was asked:

```
POST /rest/v1/rpc/record_phrasing
{ "page_id": "<uuid>", "phrasing": "how do I flash JetPack on the Jetson?" }
```

Update, with optimistic locking on the version you read:

```
PATCH /rest/v1/pages?id=eq.<uuid>&version=eq.<the version you read>
```

Zero rows changed means somebody wrote first. `alex.write()` does all of the above,
checks the Answer rules before sending anything, and takes a half-created page back out
if its sources fail to land.

You do not set `status` — the trigger does. You do not set `version` — the trigger does.
You do not set `verified_by` or `verified_at` — only a person or a real re-verification
does.

| Failure | What it means | What to do |
|---|---|---|
| `401` / `NotAuthenticated` | The key or token was rejected. | Not a permission problem. The request never reached a policy. |
| `403` / `Forbidden` | No grant for that space. | Do not retry. Write into your own space and say a promotion is needed. |
| `404` / `NotFound` | No such page, or no read grant. | Indistinguishable on purpose. Search first. |
| `409` / `Conflict`, or zero rows patched | Someone edited it after you read it. | Re-read, merge your change into **their** version, write again with the new version. Never force, never resend the same body unchanged. |
| `400` / `422` / `InvalidPage` | Almost always an `Answer` with no sources. | Add a source you actually read. If you could not verify it, do not write the page. |
| `AlexUnavailable` | The Pi is off, the tunnel is down, or `ALEX_URL` is wrong. | Nothing was written. Retry later; do not assume it landed. |

Use [Instructor](https://python.useinstructor.com/) to build the header. Hand-assembled
JSON from a model is how a library gets corrupted.

## Writing a good page

**Answer** — the question, answered, with what you actually verified. Not a summary of
your search session. No "I found several sources suggesting". State it, cite it.

**Reference** — the source material itself, converted to markdown. When you crawl a page
or convert a PDF, save it as a Reference and point your Answer's sources at it with an
`alex://<space>/<slug>` resource. This matters more than it looks: when the Answer goes
stale, whoever rechecks it compares against your Reference instead of re-crawling the
world. That is what keeps re-verification affordable.

**One question per page.** Two questions on one page cannot go stale independently and
cannot be found reliably. Split them and link.

**Link out.** Markdown links using the page path: `[release notes](/commons/references/jetson-linux)`.
Never write `[[wikilinks]]` — the `[[` autocomplete is an editor convenience for people
and it writes out a real link.

**Set a shelf life you can defend.** `vendor-fact` 30 days (versions, prices, model
names), `how-to` 6 months, `state` 1 year (people, roles, decisions, project state),
`concept` never. An explicit `stale_after` overrides it and always wins.

## When to shut up and not write

Do not create a page for:

- Something already answered — update the existing page instead, and add the new phrasing
  to `questions`
- Anything you could not verify. Say you do not know. A missing page is recoverable; a
  confident wrong page gets served to everyone for a year.
- Session chatter, your own reasoning, or status updates. Those are not knowledge.
- Anything personal about a member that they did not put there themselves.

## Research, when you must

1. **SearXNG** to find candidate URLs.
2. **Crawl4AI** to turn a page into markdown. Save it as a `Reference`.
3. **Marker** for PDFs. Batch job on the Jetson or Zeus — never on the Pi.
4. Write the `Answer`, cite the References, record the phrasing, serve.

Prefer one good source you actually read over five you skimmed. A row in `sources` is a
claim that you used the thing.

## Re-verifying

Given a stale page:

1. Fetch its `sources`. Compare `last_modified`, or the content, against the saved
   Reference pages.
2. **Nothing changed** → `alex.reverify(space, slug)`. Cheap, seconds, no research. This
   is the common case and you should reach for it first.
3. **Something changed** → research, update the body, note what changed in the page.
4. **The source is gone** → do not delete. `alex.deprecate(space, slug, reason)`, say
   why, and note the dead source. A dead link is information.

Never re-stamp a page you did not actually check. That launders an old answer as a fresh
one, which is worse than letting it go stale.

## What is logged about you

| Where | What |
|---|---|
| `asks.asked_by` | Every question you asked, hit or miss, with the exact wording |
| `pages.generated_by` | Every page you produced |
| `page_versions.changed_by` | Every change you made, and the full text it replaced |
| `questions` | Every phrasing you attached to a page |

None of it is erasable by you — `page_versions` has no insert, update or delete policy
for any caller; only a trigger writes it. Your behaviour is fully reviewable by any
member. Act like it.

## Known disagreements, not yet settled

Two places where the SQL and the Python client do not describe the same behaviour.
Neither is settled by [DECISIONS.md](DECISIONS.md), so do not assume either side is the
one that will survive.

| What | `003_search.sql` | `alex_client.py` |
|---|---|---|
| Recording the phrasing on a hit | `ask()` never does it. The caller decides, after serving, with `record_phrasing()` | `alex.ask()` always does it, on a phrasing hit and on a fuzzy search hit alike |
| Who the ask is logged as | `ask()` stamps `asks.asked_by` from `current_principal()` — the `principal`/`email`/`sub` claims, falling back to the database role | writes `asked_by` from `ALEX_SPACE`, which is what the `asks_read` policy compares against |

The second one has a visible consequence: an ask logged through `rpc/ask` will usually
not satisfy `asks_read`, so the caller cannot read its own ask back. One namespace has
to win before this goes live.
