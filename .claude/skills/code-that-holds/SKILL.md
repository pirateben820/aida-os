---
name: code-that-holds
description: A discipline for writing and reviewing code so that defects actually surface instead of hiding behind a green test suite. Use this whenever writing non-trivial code, fixing a bug, reviewing a change, hardening something before it goes near real users, or when a suite passes and you still do not trust it. Also use it when applying review findings, when a fix "should be obvious", when a rule needs to hold across a codebase, or when asked to verify someone else's work — including your own from earlier in the session. If you are about to say "this looks correct", read this first.
---

# Code that holds

Working code and correct code are different things, and a passing suite tells you
about the first. This is a discipline for closing that gap.

It came out of a project where four rounds of adversarial review found **52 defects
in code that passed every one of its own tests, every time**. None were found by
reading. All were found by running an attack, taking a measurement, or asking what
else looked like the thing just fixed.

The defects fell into a small number of repeating shapes. Expect to produce them
yourself — the point is not to be too careful to make them, it is to build a habit
of looking where they hide.

---

## The five practices

### 1. Watch the test fail before you fix anything

A regression test that has never failed proves nothing. It might be asserting the
wrong thing, testing a path the bug never touched, or passing for a reason unrelated
to the defect.

So: write the test first, run it, **see it fail with the message you expect**, then
fix, then see it pass. When you report the work, say which failures you actually
observed. "I added a test and it passes" is not evidence.

This catches a specific and common error — the test that was green before your fix
and after it, because it never exercised the defect at all. In the project above, one
test asserting a security rule was found to be passing *for the wrong reason*: it
raised the right exception from a missing argument rather than from the rule it
claimed to test. The rule was untested for weeks behind a green check.

### 2. Reproduce by execution, never by diff

When someone reports a defect — a reviewer, a user, an earlier version of you — do not
confirm it by reading code, and do not confirm it *closed* by reading the fix. Run it.

Build the failing case. Watch it fail. Apply the fix. Watch it pass. Then try the
neighbouring cases the fix should also cover.

A diff shows intent. Execution shows behaviour. Every time these two disagreed in the
project above, the diff was the one that lied — usually because a fix was correct and
incomplete, and reading it made it look total.

### 3. A finding is an example of a class, never a list of sites

This is the one that produced round after round of new defects, and it is worth
internalising above all the others.

When you fix something, ask: **what else in this codebase has the same shape?** Then
go and look, and report what you found — including "nothing else, I checked X, Y and Z".

Real examples of the same class surviving a fix:

- A ruling implemented on one branch of a conditional while the branch beside it kept
  the old behaviour — reachable by changing a single field value.
- A lock added to four functions that mutate shared state and not the fifth, which
  happened to be the one that revokes a compromised credential.
- A minimum enforced for one configuration field and not its twin, so the twin could
  be set laxer than the floor it was supposed to respect.
- A validation rule applied where a document is read and not where it is written, so
  the writer could produce documents its own reader refused — permanently, in an
  append-only store.

Each of those was a correct fix to the site that was named. Each left the class open.
The instruction that finally worked was: *an order names an example; you are
responsible for the class.*

### 4. Make invariants programs, not instructions

If a rule matters, it must be something that runs and exits non-zero — not something
a person or a model is supposed to remember.

In the project above, a required consistency pass was mandated in three consecutive
rounds and skipped all three times. Nobody was careless; it was written as an
instruction, and instructions get read and then not done. The round it became a script
was the round it started catching things — and it immediately found violations that
three rounds of careful reading had missed.

Apply this to anything you find yourself writing as a rule: naming conventions,
"never call X directly", "these two files must agree", "every example must validate".
If you cannot make it executable, say so explicitly and treat it as a known weakness
rather than a solved problem.

A related habit: **generate every literal that a rule governs.** Hand-typed examples
drift from the code that produced them, silently, and a stale example is a confident
lie. Generate them, and make drift a build failure.

### 5. Measure instead of asserting

"This should be fast enough" and "an attacker can't do much with that" are not
findings. Numbers are.

Take the measurement, and take it again after the fix, and report both. In the project
above the measurements were what turned vague unease into decisions:

- 24 simultaneous sign-up requests produced **8 valid identities for one person** and
  left that identity permanently unusable.
- A single anonymous request cost a server **145 ms of processing**, meaning roughly
  six requests per second would saturate a core.
- A cleanup routine cost **118 ms at 20,000 entries** because it enumerated and sorted
  everything before applying its own budget.

Each was invisible in the code and obvious in a measurement.

---

## The defect shapes to look for

These recur across codebases. When reviewing, walk this list deliberately rather than
reading and hoping.

**An omitted argument silently weakens a check.** A missing trust store meaning
"valid". A missing timestamp meaning "fresh". A missing allow-list meaning "allow
everything". This shape is nasty because the caller asking for the *strictest*
handling gets the most permissive, and because it is usually introduced by a
well-meant default. A missing input must fail closed or refuse — never default to
permissive.

**A check-then-use race.** Anything that reads state, decides, then acts is a race
unless the decision and the act are one operation. Test it by running it concurrently
— genuinely concurrently, many times — not by reasoning about it.

**A writer that can build what its own reader rejects.** Run the reader's predicate
inside the writer. Otherwise you get artifacts that are permanently unverifiable, and
you get them into durable storage.

**A declared vocabulary nobody enforces.** A field documented as having three legal
values that accepts any string. Sweep the *specification's* declared sets against the
code, not the code's enums against the specification — the second direction only finds
what you already implemented.

**Metadata written and never read.** A registry column consulted by one function out
of twenty. A constant defined and referenced nowhere. A flag whose name implies a
behaviour nothing evaluates. These look like checks and are not. Grep for readers of
anything that looks like a rule.

**A result populated before the check that would justify it.** A refusal that carries
the data the refusal exists to protect. Populate a result *after* the step that earns
each field, not before.

**Work proportional to attacker input before the cheapest rejection.** Order your
validation cheapest-first, and bound anything an untrusted party controls the size of.
The expensive check running before the cheap one is a denial-of-service waiting to be
noticed.

**Liveness resting on a wall clock two machines merely hope agrees.** One clock
correction and every timeout in the deployment fires at once. Use monotonic time for
durations, and treat cross-process agreement as something to prove rather than assume.

**Normalizing untrusted input into validity.** Repairing a value so it passes, when
the correct response was to reject it. Normalize input at the boundary, then compare
exactly; never repair something that has already been signed, hashed or committed to.

---

## Reviewing: how to make it actually adversarial

**Separate the roles.** "Does this match the specification" and "can I break this" are
different questions, and a single reviewer asking both does neither well. Run them
independently.

**Re-run every prior finding, every round.** Not the new ones — *all* of them, by
execution. Fixes get reverted by later merges, and a fix for one branch gets undone
when someone refactors the sibling. In the project above, re-running the full list
each round is what proved the closures were real and caught the ones that had quietly
reopened.

**Verify independently — do not read the thing you are checking.** If you are checking
a generator, reimplement from the specification it claims to follow rather than reading
its source. Copying the implementation you are verifying just tells you it is
self-consistent.

**Read primary sources, not summaries.** A fetch tool once returned an
authoritative-sounding requirement — precise wording, plausible section number — that
does not exist anywhere in the specification it claimed to quote. It was caught only
because the reviewer downloaded the actual document. For anything normative, read the
real text.

**Expect repairs to introduce defects.** In that project, fixing 24 defects introduced
13 new ones, several being the previous fix applied to only part of its class. After
any substantial repair round, review again — and specifically attack what the repairs
touched: new locking causing new contention, new bounds tripped by legitimate input,
new cleanup paths opening new windows, and two controls added separately interacting
badly.

---

## Reporting honestly

State what you observed, not what you expect. "947 tests pass" means you ran them and
saw that number. If something is unverified, say which part and why.

When you cannot close something, record it as an open question in a place someone will
find, rather than leaving it implied. A limitation that is written down is a decision;
one that is not is a defect waiting to be discovered by someone else.

And when a property does not hold, say so plainly rather than describing it in language
that implies it does. The most damaging finding in the project above was a document
promising a privacy property that its own mechanism did not deliver — nobody lied, the
claim was simply written before the mechanism existed and never revisited.
