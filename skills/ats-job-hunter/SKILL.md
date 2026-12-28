---
name: ats-job-hunter
description: Run a conversational 4-stage job search across 46 public employer ATS feeds with direct apply links; use the pinned upstream CLI for live scraping. 
category: Development & Code Tools
source: antigravity
tags: [python, markdown, api, mcp, ai, agent, gpt, workflow, security, stripe]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/ats-job-hunter
---


# ATS Job Hunter

## Overview

AAS adaptation of the linked Apache-2.0 guide. Use the offline intake by default. Confirm the search scope, local storage and permitted employer sites before collecting data. Do not copy resumes or contact details into logs, shared folders or source control. Stop on access restrictions. No automatic applications or messages.

`ats-job-hunter` is a conversational, local-first job-search workflow backed by an upstream deterministic Python CLI covering **182,373 indexed public employer career boards across 46 Applicant Tracking Systems (ATS)** — with no logins, no captchas, no API keys, and no third-party job aggregators.

This catalog entry is a **docs-only slim bundle** so the large board index (~39 MB of board CSV/JSONL; ~53 MB including `data/board_signals.csv`) and Python scraper scripts stay in the upstream repository ([`mrvishal2k2/ats-job-hunter`](https://github.com/mrvishal2k2/ats-job-hunter)). Use this skill directly for structured candidate intake, persona building, shortlist review, and hard-constraint ranking; optionally run the pinned upstream CLI after user review and approval for live multi-ATS scraping.

**How it differs from related catalog skills:**
- **`career-ops`** focuses on 1–5 CV scoring, tailored resumes/cover letters, interview prep, and application tracking (also a docs-only router in this catalog).
- **`jobgpt`**, **`ai-dev-jobs-mcp`**, and **`apify-linkedin-jobs-scraper`** target hosted/MCP job feeds or aggregators.
- **`ats-job-hunter`** focuses specifically on **direct public employer ATS feeds** across 46 platforms (tech/startup, enterprise, regional/EU/India/Japan, and SMB/hourly) with offline board shortlisting, replay-verified dead-board pruning, and direct employer `apply_url` outputs.

## When to Use

- Use when a user wants to run a guided job search targeting **direct employer career pages** (Greenhouse, Ashby, Lever, Workday, SmartRecruiters, BambooHR, Personio, Keka, and 38 more) instead of LinkedIn/Indeed aggregators.
- Use when a user wants to turn a short conversation (and optional resume) into a reusable `.job_hunt/persona.yaml` and a ranked shortlist of live roles with direct `apply_url` links.
- Use when a user wants to query or batch-filter public ATS boards using the upstream standalone Python CLI (`requests` + `beautifulsoup4`).
- **Prefer a related skill instead** when the user only wants resume tailoring, cover letters, mock interviews, or application tracking (`career-ops`), or already has a specific job description/URL to evaluate.

## Prerequisites

- **Intake, persona drafting, and manual posting review (no external setup):** works offline inside any agent with zero installs, accounts, or API keys.
- **Live board discovery and multi-ATS scraping (optional upstream CLI):**
  - Requires Python `>=3.10`, `requests>=2.31.0`, and `beautifulsoup4>=4.12.0` inside an isolated virtual environment.
  - Requires outbound network access to **public, unauthenticated employer ATS feeds** only (no accounts, cookies, credentials, paid APIs, or Docker/database stack).
  - Writes local hunt state to `.job_hunt/` inside the user's current workspace only after confirmation (never inside the upstream checkout).

## Upstream Runtime Setup (Optional, User Approval Required)

The Python scripts and board CSVs are **not** bundled here. If the user wants live scraping:

1. **Ask explicit approval before downloading anything** and explain what will be fetched: Python scraper scripts (`scripts/`, `source/`), board index CSV/JSONL files (`ats/`, `data/`), offline unit tests (`tests/`), and dependencies (`requests>=2.31.0`, `beautifulsoup4>=4.12.0`).
2. **Pin to the reviewed full commit SHA** (`82ca2c38458cd2fd5d26f301f15da4d576beb4c8`) and clone into a **temporary review directory** — never directly into an active skills, hooks, or agent-configuration directory:
   ```bash
   REVIEW_DIR="$(mktemp -d)"
   git clone --no-checkout https://github.com/mrvishal2k2/ats-job-hunter.git "$REVIEW_DIR/ats-job-hunter"
   cd "$REVIEW_DIR/ats-job-hunter"
   git checkout 82ca2c38458cd2fd5d26f301f15da4d576beb4c8
   ```
3. **Inspect all bundled files before activation:** report scripts, package lifecycle hooks, symlinks, binaries, network endpoints, credential handling, privileged or destructive actions, local writes, and dependency ranges. Note that `requirements.txt` uses lower-bounded, unpinned specifiers (`requests>=2.31.0`, `beautifulsoup4>=4.12.0`, no lockfile), so pinning the git commit does not pin transitive PyPI versions.
4. **Obtain a second explicit approval** before moving the reviewed checkout to a dedicated folder, creating a virtual environment there, installing dependencies, or running tests/live ATS queries. Move the checkout **before** creating `.venv` (moving a venv afterwards breaks `.venv/bin/pip` shebangs), then set `ATS_DIR`:
   ```bash
   mv "$REVIEW_DIR/ats-job-hunter" "$HOME/.local/share/ats-job-hunter"
   export ATS_DIR="$HOME/.local/share/a
