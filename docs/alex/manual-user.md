# Alex — user manual

> **Status: design, not built.** These are the steps the system is being built to support.

For people. You need no YAML, no SQL, and no command line.

## What Alex is, in one paragraph

Alex is a shared library. You keep your own notes in your own space, and there is a
shared area called **commons** that everyone can read. When you ask a question, Alex
checks whether anyone — you, another member, or an AI — has already looked it up. If
they have and the answer is still fresh, you get it instantly. If it is old, Alex looks
it up again. Nothing gets researched twice for no reason.

## The one box

Everything starts at the box at the top of the screen. It does two things depending on
what you type:

| You type | You get |
|---|---|
| `jetpack orin nano` | Pages matching those words |
| `how do I flash jetpack on the jetson?` | An answer, with links to the pages it came from |

Always click through to a citation before trusting an answer. Every answer shows the
pages behind it and the date it was last checked.

Alex remembers the exact wording you used. The next person who asks it that way gets
the same page instantly, without anything having to think about it.

## Reading an answer

Under every answer there is a strip:

```
Last checked 27 Jul 2026 by pirateben · Fresh until 27 Jan 2027 · Asked 3 times
Sources: developer.nvidia.com/embedded/jetpack · Jetson Linux release notes
```

| If it says | It means |
|---|---|
| **Fresh** | Checked recently enough to trust |
| **Stale** | Past its date. Alex will re-check it the next time it is asked, or you can hit **Re-check now**. |
| **Draft** | Nobody has stood behind it yet — either an AI wrote it, or a person has not promoted it. Treat with care. |
| **Deprecated** | Superseded or no longer true. Kept for history, never served as an answer. |

Stale pages do not quietly appear at the bottom of search results. They are held back
until someone re-checks them, because an old answer that reads confidently is worse than
no answer at all.

## Writing a note

1. **New** → pick a type: *Note* for your own thinking, *Answer* for something you
   looked up, *Decision* for a choice you made, *Reference* for source material.
2. Give it a title. The page is created in your space.
3. Write. Plain markdown — headings, lists, bold, code.
4. The panel on the right holds tags, status, and dates. They are dropdowns and a date
   picker, not text you type.
5. It saves as you go, and each save is a version you can go back to.

The folder tree in the sidebar is a convenience. Under it there are no folders — a page
just has a name with slashes in it, like `answers/jetpack-flash-orin-nano`. Renaming
one moves it in the tree and nothing else.

### Linking to another page

Type `[[` and start typing a title. Pick from the list. The link is written correctly
for you — you never type a path.

Links are how the library holds together. A note that links to three other pages is
worth more than one that stands alone.

## Sharing something — promote to commons

Your space is yours. Nothing in it is visible to anyone else unless you share it.

Hit **Promote** to publish a page into commons. Before it will let you:

- It must have a **type** and a **title**.
- If it is an *Answer*, it needs at least one **source** — a link or a document it came
  from. Answers without sources are guesses, and the library does not keep guesses. This
  is refused outright, not warned about.

Once promoted, everyone reads it and the AI can serve it as an answer.

## Fixing a stale page

Stale pages show up in **Needs checking**, most-asked first. The one twenty people have
asked comes before the one asked once.

Open one and choose:

- **Still true** → re-stamps the date with your name on it. Takes a second.
- **Update** → edit the page, then save. The date re-stamps automatically.
- **No longer true** → mark deprecated, and say why. It stays in history; it stops being
  served.

Check the page's sources first. Most of the time nothing has moved and **Still true** is
the honest answer, which is what makes keeping the library current affordable. Never
re-stamp a page you did not actually check — that turns an old answer into a fresh-
looking one, which is the one failure this whole system is built to avoid.

Doing a few of these a week is what keeps the library trustworthy.

## Reviewing what the AI wrote

Anything an AI writes lands as a **draft**, always, with its name on it. Drafts sit in
**Needs review** until a person promotes them. Nothing an AI writes is ever served as a
checked answer on its own.

Working the review queue down is the other habit worth having. A draft nobody looks at
is a page nobody can rely on.

## Giving an AI access to your space

By default, no AI can see anything in your space. On your space's **Access** page:

1. **Add access** → pick the agent.
2. Choose **Read** (it can search and read your notes) or **Read + write** (it can also
   add pages to your space).
3. Save.

Even with write access, anything it writes is a draft with its name on it. It becomes a
real page only when you promote it. Remove access any time — it takes effect on the next
request, not on the next restart.

## History

Every page has a **History** tab: who changed what, when, and the ability to restore any
earlier version. Every save keeps the previous text, so nothing you write is ever really
lost — and nobody, person or AI, can quietly erase what a page used to say.

## Dropping a file in

There is a **drop box** for documents you want read into the library — a PDF, a spec, a
saved page. Drop it there and Alex reads it and makes a page out of it.

If it cannot read something, the file moves to **Held** with the reason attached, and it
stays there. Nothing in Held is ever deleted automatically. It is the "don't throw that
away, we might fix it later" pile, and clearing it is always a person's decision.

## What Alex is not

Not a chat app, not a task tracker, not a file store for big binaries. Notes, answers,
and references — text. A big file lives wherever it already lives, with a link from a
page pointing at it.

## Habits worth having

- **Ask before you search the web.** That is the whole point. If Alex misses, the miss
  gets recorded and becomes the next thing worth adding.
- **When you do research something outside Alex, write it down as an Answer with the
  link you used.** Two minutes, and nobody — including you — has to find it again.
- **Fix one stale page when you see one.** Cheaper than a big cleanup later.
- **Promote generously.** A rough note in commons beats a polished note nobody can see.
