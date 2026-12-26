---
name: astra-edl-to-resolve-premiere
description: Convert GPT-6.3 Astra JSON rough-cut EDLs into Resolve, Premiere Pro, and Final Cut Pro timelines (CMX 3600 EDL, FCPXML v1.10, YouTube chapters) via video-edl-nle-mcp. 
category: AI & Agents
source: antigravity
tags: [node, markdown, api, mcp, claude, ai, agent, gpt, workflow]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/astra-edl-to-resolve-premiere
---


# GPT-6.3 Astra Rough Cut to DaVinci Resolve and Premiere Pro (EDL/FCPXML) Skill

## Overview

When a creator uses GPT-6.3 Astra, Codex, or Claude Code to pick hooks and structure a rough cut, the result still has to land in DaVinci Resolve, Adobe Premiere Pro, or Final Cut Pro for color, B-roll, and pacing. This skill turns a normalized JSON edit decision list into a CMX 3600 `.edl`, an FCPXML v1.10 timeline with hook and action markers, and a YouTube chapter list, using the local zero-dependency CLI `video-edl-nle-mcp`. Exports refuse to overwrite an existing file.

## When to Use

- Use when an agent has already chosen clip ranges on a master recording and the next step is an NLE timeline handoff.
- Use when you need CMX 3600 for Resolve, Premiere Pro, or Avid, or FCPXML v1.10 for Final Cut Pro or Resolve, plus a chapter list for review.
- Do not use this skill to render, re-encode, or trim the master media. It only writes timeline and chapter files.

## Prerequisites

- Node.js 20 or newer, and a local checkout of the MIT CLI `video-edl-nle-mcp` (https://github.com/rhinorescuejason-cpu/video-edl-nle-mcp).
- Confirm the master filename and frame rate with `ffprobe` before export. The CLI does not probe the media file.
- A JSON EDL saved at `./astra_work/edl.json`.

```bash
node ./bin/video-edl-nle-mcp.mjs --help
ffprobe -v error -select_streams v:0 -show_entries stream=r_frame_rate,avg_frame_rate -of default=noprint_wrappers=1 input_master.mp4
```

## JSON EDL Schema

The CLI accepts a JSON array of clip objects, or an object whose `clips` array holds those objects. Canonical fields used by this skill:

```json
[
  {
    "clip_id": "hook_01",
    "master_start": "00:01:12.000",
    "master_end": "00:01:48.500",
    "hook_line": "Opening 3-second verbal hook",
    "recommended_action": "Tighten pause at +14s; add lower-third"
  }
]
```

- `clip_id`: clip name written into the timeline. Aliases accepted by the parser: `id`, `name`. If omitted, the CLI assigns `clip_01`, `clip_02`, and so on.
- `master_start` / `master_end`: in-point and out-point on the master. Accepted forms are `HH:MM:SS.mmm`, `MM:SS`, or seconds. Aliases: `start`/`in` and `end`/`out`.
- `hook_line`: optional marker or chapter label. Aliases: `title`, `label`.
- `recommended_action`: optional note. Aliases: `notes`, `reason`.
- Optional per-clip `reel` (CMX reel name, default `AX`) and `source_file`.
- `master_end` must be greater than `master_start`. An empty list is rejected.
- Source-range overlaps are reported as warnings and do not fail validation, because a repeated range can be intentional.

## Guardrails (Confirm With User First)

1. **Match master FPS and filename.** Pass the confirmed frame rate with `--fps` and the exact master filename with `--source` so the NLE can relink media. Defaults are `30` fps and `master.mp4`.
2. **Map proxies back to the master.** If analysis used chunked or proxy footage, every `master_start` and `master_end` must refer to the original master timeline. `astra-video-guard` is an optional companion for chunking long recordings; it is not required to run this CLI.
3. **Non-destructive exports.** If `--out` points at an existing file, the CLI exits with an error and leaves that file unchanged. Choose a new output path instead of deleting a previous timeline.
4. **Do not modify the master.** These commands read the JSON EDL and write only the requested output file. They do not rewrite `edl.json` or the source media.

## How It Works

Run these commands from the `video-edl-nle-mcp` checkout, or replace `./bin/video-edl-nle-mcp.mjs` with the path to that file.

### Step 1: Save the normalized JSON EDL

Write the selected clips to `./astra_work/edl.json` using the schema above.

### Step 2: Validate timestamps and overlap warnings

```bash
node ./bin/video-edl-nle-mcp.mjs validate ./astra_work/edl.json --fps 30 --source input_master.mp4 --json
```

`--source` is accepted by `validate` even though `--help` lists it only on the export commands. Validation checks that the JSON can be parsed into clips with increasing ranges. It does not open `input_master.mp4`.

### Step 3: Export CMX 3600 `.edl` and FCPXML v1.10

```bash
# DaVinci Resolve / Premiere Pro / Avid (CMX 3600)
node ./bin/video-edl-nle-mcp.mjs to-cmx3600 ./astra_work/edl.json \
  --out ./astra_work/astra_rough_cut.edl --source input_master.mp4 --fps 30

# Final Cut Pro / DaVinci Resolve, with hook and action markers
node ./bin/video-edl-nle-mcp.mjs to-fcpxml ./astra_work/edl.json \
  --out ./astra_work/astra_rough_cut.fcpxml --source input_master.mp4 --fps 30 --width 1080 --height 1920
```

Optional flags verified in the CLI: `--title` on both export commands, and `--json` to print the result object instead of a status line. If `--out` is omitted, the timeline is printed to stdout and no file is written.

### Step 4: Generate YouTube chapters and a review shot sheet

```bash
node ./bin/video-edl-nle-mcp.mjs to-chapters ./astra_work/edl.json --out 
