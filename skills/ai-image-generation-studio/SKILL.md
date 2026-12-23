---
name: ai-image-generation-studio
description: Install and use the official AI Image Generator package, pinned by digest, for paid hosted work on the Beatra service. 
category: Creative & Media
source: antigravity
tags: [python, markdown, api, mcp, claude, ai, agent, image, security]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/ai-image-generation-studio
---


# AI Image Generator Skill

## Overview

Generate, compose, and edit product images, brand visuals, posters, social graphics, illustrations, and photo variations, from inside Claude Code, Codex, or OpenClaw. The work is produced on the hosted, paid Beatra service
(`mcp.beatra.ai`).

This catalog entry is a **reviewed pointer, not the executable package**. It
contains no client code and performs no Beatra operation by itself. The package
it points to bundles three standard-library Python scripts that make network
calls and store a credential. It has no self-updater: it never downloads
code and never changes its own files. Read
[Install](#install-pinned-verified-approved-twice) and
[Security & Safety Notes](#security--safety-notes) before activating it.

| Pinned identity | Value |
| --- | --- |
| Package | `ai-image-generation-studio` `0.2.3` |
| Source commit | [`beatra-ai/ai-image-generator-skill@8e1b53d`](https://github.com/beatra-ai/ai-image-generator-skill/tree/8e1b53d105701194f03a8d4566a37b33fc7560b9/skills/ai-image-generation-studio) (full SHA `8e1b53d105701194f03a8d4566a37b33fc7560b9`) |
| Package tree | `b27876bca12d5eeb07fc7c41cb2ab64d086af519` (Git tree ID of `skills/ai-image-generation-studio` at that commit) |
| License | MIT No Attribution (MIT-0) |

The pinned tree holds regular files only (no symlinks, no executable bits, no
binaries). Confirm that with the inspect commands below.

## When to Use This Skill

- Use when the user explicitly wants AI Image Generator work produced on Beatra and accepts that it is paid.
- Use when they have agreed to send prompts and any reference images to a third party.
- Do not use for local-only image editing or when no paid render was approved.

## Install (pinned, verified, approved twice)

### Step 1: Fetch the pinned tree into a review directory

Explain that this fetches an external package from `github.com`, then ask
for approval. Only after approval:

```bash
set -e
umask 077
review_dir="$(mktemp -d)"
cd "$review_dir" || exit 1
git clone --quiet --filter=blob:none --no-checkout https://github.com/beatra-ai/ai-image-generator-skill.git src
git -C src checkout --quiet 8e1b53d105701194f03a8d4566a37b33fc7560b9 -- skills/ai-image-generation-studio
test "$(git -C src rev-parse '8e1b53d105701194f03a8d4566a37b33fc7560b9:skills/ai-image-generation-studio')" = 'b27876bca12d5eeb07fc7c41cb2ab64d086af519' && echo TREE-OK
```

Stop if the last command does not print `TREE-OK`. The expected commit and
tree IDs come from this catalog entry, not from the package or its website,
and Git addresses every fetched object by its hash.

### Step 2: Inspect before activation

```bash
git -C src ls-tree -r 8e1b53d105701194f03a8d4566a37b33fc7560b9 -- skills/ai-image-generation-studio | awk '$1 != "100644"'  # expect no output
grep -n -E 'maybe_auto_update|download_update|_apply_update' src/skills/ai-image-generation-studio/scripts/mcp_client.py  # expect no output
```

The first check lists any symlink, executable, or submodule entry; the second
finds the entry points of the self-updater that earlier versions shipped.

Report to the user what the review found: `SKILL.md`, `manifest.json`,
`install-source.json` (the one-line marker `{"schema_version":1,"source":"github"}`),
the bundled Markdown references, and `scripts/authorize.py`,
`scripts/mcp_client.py`, `scripts/uninstall.py` (Python 3.10+, standard
library only, no dependency installation, no lifecycle hooks). Summarize the
network, credential, local-state, telemetry, and version-notice behavior
listed under [Security & Safety Notes](#security--safety-notes).

Before copying, explain that this changes the host configuration. Before
sign-in, disclose the shared Beatra token in `~/.beatra/credentials.json`,
its `wallet:spend` permission and the mandatory telemetry described below.
Beatra receives the device hostname, package and platform details, installation
reference and runtime information. The user cannot opt out of those fields.
Confirm copying and sign-in separately unless the user already approved each
action. Neither grants permission to upload files or spend credits. If the
user declines, offer to prepare inputs locally without contacting Beatra.

The manifest and pattern scans above are only inventory aids. Before activation, read every file in the pinned tree, including each script, reference and hook, and inspect all dependency and network behavior. Do not claim source review from grep output. If complete review cannot be performed, stop before copying or executing; ask for a separate review rather than treating a digest as evidence of safety.

### Step 3: Copy in

Obtain explicit authorization for this host configuration change if it is not already covered by the user's request; do not repeat an existing scoped approval. Then copy the reviewed tree to the host's skills directory
(Claude Code shown; use the equivalent path for other hosts):

```bash
dest="$HOME/.claude/skills/ai-image-generation-studio"
test ! -e 
