---
name: agentcost-local
description: Audit local Codex, Claude Code, and Antigravity usage logs offline to estimate API-equivalent USD costs, compare subscriptions, monitor live spend, or export redacted reports. 
category: AI & Agents
source: antigravity
tags: [python, api, claude, ai, agent, llm, design, rag, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/agentcost-local
---


# AgentCost Local

## Overview

Developers using multiple local coding harnesses accumulate usage logs across separate local directories (`~/.codex/sessions`, `~/.claude/projects`, `~/.gemini/antigravity/brain`) with different counter formats, streaming duplicates, and forked session histories—making it hard to see total token volume, estimate API-equivalent USD spend, or judge whether a flat-rate subscription pays off without uploading private logs to a third-party SaaS.

This skill guides an agent through operating `agentcost-local` (`longint2/agentcost-local`, MIT) directly with the Python 3.9+ standard library (zero third-party runtime dependencies) to run offline read-only coverage checks (`--check`), generate self-contained HTML statements or detailed analysis dashboards (`--detailed`), export aggregated JSON (`--json`), produce redacted summaries (`--share`), or monitor live 5m/60m/today usage (`--watch`).

An interactive browser demo using purely synthetic data (scanning zero local files) is available at [longint2.github.io/agentcost-local](https://longint2.github.io/agentcost-local/).

## When to Use

- The user wants an offline audit of local Codex, Claude Code, Antigravity, or custom normalized JSONL token usage and API-equivalent USD cost estimates.
- The user wants to compare estimated API-rate value against a monthly or annual subscription fee, inspect daily cost spikes, review 7-day token/USD changes, or evaluate cache price effects.
- The user wants a single non-blocking snapshot or live terminal monitor of recent 5-minute, 60-minute, and daily usage (`--watch --once --json`).
- The user wants a reduced, share-safe usage summary (`--share`) stripping project hashes, model names, pricing rates, and scan diagnostics.

Use a related skill instead when the task is different:
- Use `ai-cli-doctor` when diagnosing mid-thread prompt-cache drops or local CLI config defects rather than estimating USD spend.
- Use `usage-engineer` when actively reducing wasted tokens inside coding sessions (compacting logs, stopping retries, trimming context).
- Use `agy-powerline` when configuring an Antigravity CLI statusline widget.
- Use `llm-cost-optimization` or `runaway-guard` when designing application-level API cost controls and model routing.
- Use `agent-observability` when instrumenting production applications with distributed tracing or OpenTelemetry.

## Prerequisites

- **Runtime:** Python 3.9+ standard library only (zero third-party `pip` packages are needed when running `python3 -B "$REVIEW_DIR/agentcost.py"` directly). An external `zstd` binary (on `PATH`, or `/opt/homebrew/bin/zstd` / `/usr/local/bin/zstd` on macOS) is needed only when reading compressed `.jsonl.zst` Codex or Claude Code archives; `.jsonl.gz` uses Python's built-in `gzip`.
- **Provenance verification and pinned checkout:** Before trusting an existing checkout or installed `agentcost` command, resolve the invoked executable to its real path (for example, `realpath "$(command -v agentcost)"` or an explicit `python3 -B <dir>/agentcost.py` path), verify its checkout revision matches reviewed commit `cbed257886bad5e773c962a29b778d136734eb03` (`git -C <dir> rev-parse HEAD`), verify no tracked, untracked, or ignored runtime/bytecode files exist (`git -C <dir> status --porcelain --ignored --untracked-files=all` is empty, rejecting any modified files, untracked files, `__pycache__/`, or `*.pyc` bytecode that Python can execute even under `-B`), and confirm `<script_dir>/.agentcost-cache/enabled` is absent. If provenance cannot be verified or a reused checkout contains cached bytecode or dirty/ignored files, stop and ask the user or require a fresh verified checkout. If setup is needed, ask for explicit user approval before downloading, clone into a fresh temporary review directory, detach-checkout `cbed257886bad5e773c962a29b778d136734eb03`, verify both `rev-parse HEAD` and a clean working tree (checking Git exit statuses explicitly) before allowing Python to run, and inspect `agentcost.py`, `catalog.py`, `monitor.py`, `statement.py`, and `watch_cache.py`:

```bash
PINNED_SHA="cbed257886bad5e773c962a29b778d136734eb03"
REVIEW_DIR="$(mktemp -d)" &&
git clone https://github.com/longint2/agentcost-local.git "$REVIEW_DIR" &&
git -C "$REVIEW_DIR" checkout --detach "$PINNED_SHA" &&
HEAD_SHA="$(git -C "$REVIEW_DIR" rev-parse HEAD)" &&
test "$HEAD_SHA" = "$PINNED_SHA" &&
STATUS_OUT="$(git -C "$REVIEW_DIR" status --porcelain --ignored --untracked-files=all)" &&
test -z "$STATUS_OUT" &&
test ! -e "$REVIEW_DIR/.agentcost-cache/enabled" &&
# Inspect agentcost.py, catalog.py, monitor.py, statement.py, and watch_cache.py before running:
python3 -B "$REVIEW_DIR/agentcost.py" --demo --watch --once --json
```

- **Accounts and network:** Zero API keys or cloud accounts are used. During setup, network access occurs only when cloning `https://github.com/longint2/agentcost-local.git` (zero package-index downloads when run directly via `python3 -B`). Normal execu
