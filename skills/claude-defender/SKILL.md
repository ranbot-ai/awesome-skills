---
name: claude-defender
description: Review local Claude Code profile separation and prevent accidental credential sharing between authorized workspaces using redacted configuration labels. 
category: AI & Agents
source: antigravity
tags: [claude, ai, security, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/claude-defender
---


# Claude Defender

## Overview

Review local separation between authorized Claude Code workspaces. This adaptation covers accidental credential reuse and overlapping configuration directories.

## When to Use

Use before changing workspaces or when two approved environments appear to share settings. Stop if the request involves bypassing service restrictions, identity checks or account controls.

## Prerequisites

Request anonymous workspace labels and a redacted map of configuration directory labels and ownership. Do not request credentials, session files or actual home paths.

## How It Works

1. Identify the expected owner and allowed projects for each workspace. Ask whether any settings are intentionally shared.
2. Compare redacted configuration labels, including any declared CLAUDE_CONFIG_DIR overrides. Treat unspecified defaults and possible symlink aliases as unresolved.
3. Flag shared writable locations across unrelated owners. Do not copy login state. Recommend a separate supported OS profile and ordinary sign-in for each authorized user.
4. Return the affected labels, evidence, remaining uncertainty and a reversible recommendation. Ask the user to confirm the active workspace before resuming work.

## Examples

Work and personal profiles point to the same writable directory label. Report the overlap, pause account-specific work and recommend independent profiles. A different browser window alone cannot establish separation.

## Limitations

A label comparison cannot prove isolation, credential safety or provider compliance. It does not test network routing or account status.

## Safety and side effects

Read only the supplied summary. Do not run network probes, modify routing, change a system clock, inspect OAuth tokens or alter browser profiles. Escalate suspected exposure to the account owner through approved support channels.
