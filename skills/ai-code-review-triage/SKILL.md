---
name: ai-code-review-triage
description: Review AI-authored pull requests when line-by-line reading no longer scales; separate defect detection, product-context checks, and scoped human sign-off. 
category: Development & Code Tools
source: antigravity
tags: [markdown, api, claude, ai, agent, workflow, template, design, security]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/ai-code-review-triage
---


# Looks Good to AI

AI agents write code faster than humans can read it. Line-by-line review stops scaling, and it also stops working: agent-written code is tidy on the surface, so the real problems hide well enough that you can read every line and still miss them. Skipping review and rolling back when something breaks is technically possible, but a human still answers for the incident.

The fix is to stop treating "reading the code" as one activity. It is three jobs that used to be bundled together because code arrived slowly:

| Job | Question it answers | Who does it best |
|---|---|---|
| **1. Catch bugs** | Is the code wrong? | Machines, with an independent second pass |
| **2. Align context** | Is the change right for *this* product, today? | A human, checking from angles that are not the code |
| **3. Own the sign-off** | Am I willing to put my name on this? | The approver, with explicit scope |

Run them as separate steps. Each step writes into the report at the end.

---

## When to Use

Use for reviews of AI-authored changes, especially when the context, risk, or caller behavior cannot be assessed from the diff alone. Keep authorship separate from independent review and leave approval to the designated human.

## Step 0: Triage

1. **Scope the diff.** List files and modules touched. Flag anything that changes configuration, constants, timeouts, retries, permissions, billing, data migrations, or public APIs.
2. **State the intent in one sentence.** Use the PR description, commit messages, and linked issue. If you can't write that sentence, stop and ask the author.
3. **Pick a risk tier.**
   - **Low**: copy, tests, internal scripts, docs. Run Step 1 only.
   - **Medium**: user-facing behavior behind a flag, isolated modules. Run Steps 1 and 2.
   - **High**: production behavior, data, security, money, anything hard to roll back. Run all three steps fully.

## Step 1: Catch bugs with an independent machine pass

The goal is objective defects, found without relying on a human reading every line.

- **Spawn a fresh-context reviewer.** Use your agent's sub-agent or task feature to start a reviewer that has *not* seen the conversation that produced the code (in Claude Code, the Agent tool; for other agents see [references/subagents.md](references/subagents.md)). Give it only the diff, the files it touches, and the stated intent from Step 0. When delegation is authorized, use the same approved workspace and scope. If an independent reviewer is unavailable, state that limitation and continue the checks you can verify.
- **Keep the prompt neutral.** Ask it to find bugs and give a concrete failure scenario for each one. Don't tell it which parts the author believes are fine.
- **Record the reviewer.** Findings from the authoring session are useful evidence. Describe them as self-review and identify the independent pass separately when available.
- **Make findings reproducible.** Run existing tests, linters, and type checks. For a behavioral bug, use a focused local regression or explain the evidence. For security findings, check the defensive control and its supported behavior, without developing an exploit. Mark findings `CONFIRMED` when reproduced and `PLAUSIBLE` when not. Don't present plausible findings as confirmed.
- **Optionally widen the net.** Merge in results from other review tools (correctness, security, performance). Keep this step about defects only. Steps 2 and 3 cover what those tools can't see.

## Step 2: Align context from angles outside the code

Correct code can still be the wrong change. A reviewer looking only at the diff cannot see whether a value fits production, or whether someone else changed the same thing last week.

### Order-of-magnitude check
For every constant the diff changes, write one line:

```
<name>: old → new (unit) — plausible against real traffic/usage? why
```

Look hardest at timeouts, session and token lifetimes, retry counts, batch sizes, cache TTLs, rate limits, and money units. Seconds vs. milliseconds and minutes vs. hours are the classic mix-ups, and they pass every test that doesn't hit the boundary.

### History and neighbors
```bash
git log -p --since=30.days -- <changed files>   # what changed here recently
git log -S'<constant or function name>'          # who touched this value before
git log --grep=revert -i -- <changed files>      # was this tried and rolled back
grep -rn '<constant or function name>' .         # who depends on it
```

Then ask:
- Did another recent PR change the same value or code path?
- Does any upstream assumption or downstream SLA depend on the old behavior?
- Do clients (web, mobile, other services) hard-code the same value?

### Requirement match
Does the PR do what the issue or product request actually asks for? Note anything it does beyond that and anything it leaves out.

Findings from this step are usually invisible to the Step 1 reviewer. List them separately in the report.

## Step 3: Own the sign-off

The designated hu
