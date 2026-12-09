---
name: chatcut-video-editor
description: Connect to ChatCut's official MCP server and agent plugin (pinned by commit) to edit real footage by transcript, add styled captions and motion graphics, and export an editable multitrack timeline. 
category: Document Processing
source: antigravity
tags: [react, node, api, mcp, claude, ai, agent, workflow, document, image]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/chatcut-video-editor
---


# ChatCut AI Video Editor

## Overview

ChatCut is an AI video editor operated by agents through its first-party hosted Streamable HTTP MCP server (`https://api.chatcut.io/api/external-mcp/mcp`) or optional local ChatCut Desktop MCP bridge (macOS/Windows). Unlike code-only video renderers (`remotion`, `hyperframes`) or single-clip AI generators, ChatCut edits existing footage on an editable multitrack timeline that users can inspect and refine directly in ChatCut Web or Desktop.

This catalog entry is a **reviewed pointer, not an executable bundle**. It contains no executable code and makes no network requests by itself. Read [Setup](#setup-pinned-and-user-approved) and [Operational Boundaries](#operational-boundaries) before connecting an account or uploading media.

| Pinned identity | Value |
| --- | --- |
| Upstream repository | [`ChatCut-Inc/agent-plugin`](https://github.com/ChatCut-Inc/agent-plugin) |
| Pinned commit | [`eeb65a45`](https://github.com/ChatCut-Inc/agent-plugin/tree/eeb65a45f812dce8ef2d4249ff9b888dafddefbd) (`eeb65a45f812dce8ef2d4249ff9b888dafddefbd`) |
| Edit-only Claude bundle tree (`claude-directory`) | `f8d4cd4b25b6b6d428bf4b91bbb8dc2fb83f704d` |
| Full Claude bundle tree (`claude`) | `31f53fb021b220d3ed708fec5ee15124bb07f359` |
| Hosted Streamable HTTP MCP endpoint | `https://api.chatcut.io/api/external-mcp/mcp` (full) / `https://api.chatcut.io/api/external-mcp/claude` (edit-only) |
| License | Apache-2.0 (retained in `LICENSE`) |

## When to Use

- Use when the user wants an agent to edit existing video or talking-head footage (cut retakes, remove silences and filler words by transcript, add styled captions, place stock B-roll or code-rendered motion graphics, and export an editable multitrack project).
- Use when the user accepts connecting a ChatCut account via OAuth and uploading selected footage to ChatCut (or running ChatCut Desktop locally).
- Do not use for purely offline, local-only FFmpeg scripts or pure React/HTML programmatic rendering without an account (use `remotion` or `hyperframes` for code-only rendering).

## Setup (pinned and user-approved)

### Option 1: Hosted Streamable HTTP MCP (no local scripts)

Ask the user to confirm before adding a remote MCP server or opening OAuth sign-in. For Claude Code:

```bash
claude mcp add --transport http chatcut https://api.chatcut.io/api/external-mcp/mcp
```

For an edit-only profile (excludes AI image/video/audio generation tools):

```bash
claude mcp add --transport http chatcut https://api.chatcut.io/api/external-mcp/claude
```

Authentication uses OAuth 2.0 (authorization code + PKCE S256) managed by the MCP client; no static API keys are stored in repo files.

### Option 2: Inspect the pinned plugin tree before installing skills

Explain that this fetches the pinned revision from `github.com`, then ask for approval before running:

```bash
set -e
review_dir="$(mktemp -d)"
git clone --quiet --filter=blob:none --no-checkout https://github.com/ChatCut-Inc/agent-plugin.git "$review_dir/src"
git -C "$review_dir/src" checkout --quiet eeb65a45f812dce8ef2d4249ff9b888dafddefbd -- claude-directory
test "$(git -C "$review_dir/src" rev-parse 'eeb65a45f812dce8ef2d4249ff9b888dafddefbd:claude-directory')" = 'f8d4cd4b25b6b6d428bf4b91bbb8dc2fb83f704d' && echo TREE-OK
```

Inspect the checked-out `SKILL.md` files and helper scripts (`visual-analysis/scripts/concat-images.mjs`, `multicam-sync/scripts/transcript-offset.mjs`) before loading them into your host client.

## Workflow

1. **Confirm scope and cost boundaries:** Verify which project or media files the user wants edited, and ask for explicit approval before uploading footage, running cloud exports, or invoking paid AI generation tools.
2. **Import and inspect:** Open an existing ChatCut project or provide a one-time upload link for cleared user footage; transcribe speech if editing talking-head material.
3. **Edit on the timeline:** Apply transcript cuts, silence/filler removal, styled captions, stock B-roll, or motion graphics while keeping tracks non-destructive and editable.
4. **Verify before export:** Preview frames or timeline changes and confirm any quoted credit cost before starting a cloud render/export.

## Examples

### Example 1: Talking-head cleanup with captions

**User request:** "Open my latest ChatCut interview project, remove long pauses and filler words, add clean English captions, and preview before exporting."

**Illustrative workflow:**
1. Connect to the `chatcut` MCP server (user completes OAuth sign-in in the host client).
2. Read the active project transcript and identify filler words and pauses exceeding the user's threshold.
3. Apply non-destructive timeline cuts and generate styled captions bound to the edited speech track.
4. Present a preview and ask for confirmation (including any export credit quote) before rendering the final 1080p MP4.

## Limitations

- **Account and cloud dependency:** Hosted MCP editing requires a ChatCut account, OAuth sign-in
