---
name: astra-video-rough-cut-budget-guard
description: Pre-chunk long raw videos locally with FFmpeg/FFprobe (or the zero-dependency MIT astra-video-guard CLI) to stay under GPT-6.3 Astra's 272K input-token pricing cliff, produce bounded rough-cut EDLs, c
category: Creative & Media
source: antigravity
tags: [node, api, ai, agent, gpt, workflow, design, docker, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/astra-video-rough-cut-budget-guard
---


# GPT-6.3 Astra Video Rough-Cut & 272K Token Budget Guard

## Overview

This skill guides an agent through preparing long-form raw recordings (podcasts, interviews, talking-head shoots, or product demos) for multimodal rough-cut analysis with **GPT-6.3 Astra** (via Codex, ChatGPT Work, or the OpenAI Responses API) without crossing the **272,000 input-token pricing cliff** (`$8/1M` -> `$16/1M` tiered jump) or burning quota in unbounded Persistent Mode loops.

Instead of uploading an unchunked 4K 45–90 minute master file directly into a single multimodal request, the workflow probes media metadata locally with `ffprobe`, generates lightweight keyframe-aligned analysis proxies with `ffmpeg -n` (or the companion zero-dependency MIT CLI `astra-video-guard`), collects a bounded JSON Edit Decision List (`edl.json`) referencing **original master timestamps**, renders final clips directly from the untouched high-res master, and runs read-only stream and `-14 LUFS` loudness QA.

## When to Use

- Use when the user wants to analyze long-form raw video/podcast footage (>12 minutes) with GPT-6.3 Astra or another native audio+video model to identify hooks, chapter markers, or continuity issues while controlling API token spend.
- Use when the user wants a deterministic, non-destructive local FFmpeg proxy-to-EDL-to-master-cut pipeline (`probe -> chunk -> edl -> cut -> qc`) where low-res proxies are used for AI inspection and final renders are cut from the original master.
- Do **not** use for full self-hosted Docker long-to-short face-tracking UI clipping (use `openshorts-local-clip-pipeline`), standalone single-clip silence trimming (use `faster-whisper-karaoke-silence-cutter`), diarized `.ass`/`.srt` subtitle generation alone (use `whisperx-diarized-captions`), or standalone `-14 LUFS` audio mastering (hand off to `ffmpeg-lufs-voiceover-mastering`).

## Prerequisites

- **Local CLI tools:** `ffmpeg` and `ffprobe` available on `PATH`.
- **Optional zero-dependency helper CLI (MIT):** `node` (v18+) if the user prefers running 1-line JSON commands via `rhinorescuejason-cpu/astra-video-guard` (`probe`, `chunk`, `cut`, `qc`) instead of manual FFmpeg commands.
- **Cost & scope confirmation (confirm with user before running):** Confirm chunk duration (default `600s` / 10 minutes), proxy resolution (`720p` default or `480p` for talking-head podcasts), maximum Persistent Mode pass budget (default `1 analysis pass + 1 timestamp sanity pass`), and maximum output clips.
- **Rights & secrets:** Only process footage the user owns or has explicit permission to edit. Never hardcode, echo, or commit API keys in scripts, logs, or prompts.

## How It Works

### 1. Probe master footage locally (read-only)

Inspect duration, file size, resolution, frame rate, and audio stream before creating any proxies or uploading anything:

```bash
ffprobe -v error -show_entries format=duration,size   -show_entries stream=codec_type,codec_name,width,height,r_frame_rate,sample_rate   -of json "input_master.mp4"
```

- Optional helper CLI equivalent (prints structured JSON including estimated token tier risk):
  ```bash
  node ./bin/astra-video-guard.mjs probe "input_master.mp4" --json
  ```
- If source duration exceeds `12 minutes` (`720s`), proceed to Step 2 so each analysis chunk stays comfortably under the `272K` input-token pricing cliff.

### 2. Build keyframe-aligned lightweight analysis proxies (non-destructive)

Downscale to `720p` (or `480p` for talking-head podcasts) at `24 fps` with forced keyframes at exact segment boundaries (`-force_key_frames`) and `-n` (no-clobber) into a dedicated `./astra_work/` workspace so the original master file is never modified:

```bash
mkdir -p astra_work/proxies astra_work/clips
ffmpeg -n -i "input_master.mp4"   -vf "scale='min(1280,iw)':-2,fps=24"   -c:v libx264 -preset veryfast -crf 28   -force_key_frames "expr:gte(t,n_forced*600)"   -c:a aac -b:a 96k -ac 1   -f segment -segment_time 600 -reset_timestamps 1   "astra_work/proxies/chunk_%03d.mp4"
```

### 3. Run bounded rough-cut analysis & emit a master-timestamp EDL

Analyze one proxy chunk at a time (capping Persistent Mode or agent loops to `1 analysis pass + 1 timestamp sanity pass`) and write a structured Edit Decision List at `astra_work/edl.json` whose `master_start` and `master_end` timestamps map back to the **original master timeline** (`chunk_index * chunk_seconds + local_seconds`):

```json
[
  {
    "clip_id": "clip_01",
    "master_start": "00:04:12.400",
    "master_end": "00:04:58.900",
    "hook_line": "Opening 3-second verbal hook",
    "visual_cue": "Speaker leans in / slide changes",
    "audio_flag": "Clean delivery, slight pause at +18s",
    "recommended_action": "Keep for vertical Short; trim 1.1s pause"
  }
]
```

### 4. Cut directly from the high-res master & run pre-publish QA

1. **Always cut from `input_master.mp4` (never from the low-res proxy)** with frame-accurate re-encoding and `-n` no-clobber protection:
   ```bash
   ffmpeg -
