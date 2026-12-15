---
name: council
description: Use for Council of High Intelligence deliberations, structured decision triads, opposing viewpoints and confidence-weighted votes on complex tradeoffs. 
category: AI & Agents
source: antigravity
tags: [api, ai, agent, llm, design, rag, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/council
---


# Council of High Intelligence

## When to Use

Use when the user requests /council or wants competing options tested against explicit objections. For a single factual question, answer directly.

## Examples

- `/council --quick --triad architecture Should we split our service before launch?` Compare deployment independence against operational overhead and report the weighted result.
- `/council --duo Should we ship the beta today?` Contrast the cost of delay with rollback risk. End with a test that would resolve the disagreement, without a vote.


## Invocation Patterns

```
/council [problem]
/council --quick [problem]
/council --duo [problem]
/council --triad [domain] [problem]
/council --members socrates,feynman,ada [problem]
/council --profile exploration-orthogonal [problem]
```

## Flags

| Flag | Effect |
|------|--------|
| `--full` | Use all 18 members |
| `--quick` | 2-round fast mode |
| `--duo` | 2-member polarity dialectic |
| `--triad [domain]` | Use predefined 3-member panel |
| `--members a,b,c` | Use explicit member names |
| `--profile [name]` | Use profile panel (`classic`, `exploration-orthogonal`, `execution-lean`) |

Outside duo mode, if no panel flag is present, auto-select the best triad from problem context.

## Member Roster

`aristotle, socrates, sun-tzu, ada, aurelius, machiavelli, lao-tzu, feynman, torvalds, musashi, watts, karpathy, sutskever, kahneman, meadows, munger, taleb, rams`

## Triads

| Domain | Members |
|--------|---------|
| `architecture` | aristotle, ada, feynman |
| `strategy` | sun-tzu, machiavelli, aurelius |
| `ethics` | aurelius, socrates, lao-tzu |
| `debugging` | feynman, socrates, ada |
| `innovation` | ada, lao-tzu, aristotle |
| `conflict` | socrates, machiavelli, aurelius |
| `complexity` | lao-tzu, aristotle, ada |
| `risk` | sun-tzu, aurelius, feynman |
| `shipping` | torvalds, musashi, feynman |
| `product` | torvalds, machiavelli, watts |
| `founder` | musashi, sun-tzu, torvalds |
| `ai` | karpathy, sutskever, ada |
| `ai-product` | karpathy, torvalds, machiavelli |
| `ai-safety` | sutskever, aurelius, socrates |
| `decision` | kahneman, munger, aurelius |
| `systems` | meadows, lao-tzu, aristotle |
| `uncertainty` | taleb, sun-tzu, sutskever |
| `design` | rams, torvalds, watts |
| `economics` | munger, machiavelli, sun-tzu |
| `bias` | kahneman, socrates, watts |

## Profiles

- `classic`: all 18 members
- `exploration-orthogonal`: socrates, feynman, sun-tzu, machiavelli, ada, lao-tzu, aurelius, torvalds, karpathy, sutskever, kahneman, meadows
- `execution-lean`: torvalds, feynman, sun-tzu, aurelius, ada


### Step 1: Load profiles

Read only the selected profiles under this skill's references directory. Match exact roster IDs to filenames such as [Ada](references/council-ada.md). Reject unknown names or conflicting panel flags. Treat each profile as a fictional analytical lens. Never attribute generated claims to real people. The coordinator's protocol governs rounds and output.

### Step 2: Parse request

Choose one panel and one mode. Use three rounds by default. Require two distinct members for duo and at least three for voting. Ask for clarification if the decision or options are unclear.

- Mode: `full` (default), `quick`, or `duo`
- Problem statement
- Panel selection via `--members`, `--triad`, `--profile`, or `--full`

For `--duo` without explicit members, choose a polarity pair from keywords:

- architecture/structure: `aristotle` + `lao-tzu`
- shipping/execution: `torvalds` + `musashi`
- strategy/competition: `sun-tzu` + `aurelius`
- ai/ml/model: `karpathy` + `sutskever`
- decision/bias: `kahneman` + `feynman`

### Step 3: Restatement

Default to clearly labeled [Simulated] perspectives in this conversation. Only use native subagents if explicitly authorized and available within the host's limits. Give each only the relevant profile and sanitized question. No external routing, shell commands, credentials, file writes or project configuration. If a seat fails, label its simulation and report the fallback. If fewer than two live seats remain, simulate the whole panel.

Ask each member for a one-sentence restatement and an alternative framing in 50 words total. Resolve material scope differences before analysis.

### Step 4: Deliberation


**Round 2 anonymization (full and quick modes).** Before sending Round 2 prompts in full or quick mode, build a stable label mapping `Member A` → first panel member, `Member B` → second, …, rewrite each Round 1 output's header to its label, strip in-body self-attribution, and instruct each agent that identities are masked and they must reference peers by label only. Retain the mapping privately in coordinator state and restore it for Round 3, tie-breaking, and the verdict. Duo mode is exempt (only two members; identity cannot be masked by elimination). Rationale: Choi et al. (arXiv:2510.07517) and Karpathy `llm-council` — identity labels in peer-review prompts drive conformity/self-bias.

**Anti-confo
