---
name: autoclip-mcp-local-clipper
description: Connect Claude Code, Cursor, Codex, or Antigravity to zhouxiaoka/autoclip (MIT) via uvx autoclip-mcp to clip podcasts, YouTube links, and OBS streams locally with style templates and -14 LUFS QC. 
category: Document Processing
source: antigravity
tags: [python, api, mcp, claude, ai, agent, workflow, template, document, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/autoclip-mcp-local-clipper
---


# AutoClip (MIT) Local-First Video Clipping and MCP Server Skill

## Overview

When turning long podcasts, interviews, courses, YouTube/Bilibili URLs, or OBS gaming recordings into vertical Shorts, Reels, or TikToks locally, **AutoClip** (`zhouxiaoka/autoclip`, MIT) exposes a local stdio MCP server (`uvx autoclip-mcp`, Official MCP Registry `io.github.zhouxiaoka/autoclip-mcp`). This skill provides a read-first, non-destructive agent workflow for configuring `autoclip-mcp`, discovering templates and recordings, polling asynchronous clipping jobs safely, and auditing exported MP4 files with `ffprobe` and FFmpeg `ebur128` loudness measurement.

## When to Use

- Use when an agent needs to clip long local recordings (OBS captures, podcasts, interviews) or authorized URLs into vertical clips on local hardware via `uvx autoclip-mcp`.
- Use when you want zero-API-key planning (`clip_zero_api_key` prompt flow: `prepare_media` -> host agent plans clips -> `render_from_plan`) or template-driven clipping (`editorial`, `street`, `news`, `cinema`, `classic`).
- Do not use this skill to overwrite or delete original source recordings, or to clip copyrighted footage without permission.

## Prerequisites and Guardrails (Confirm With User First)

1. **Local Environment Check:** Verify Python `3.10+`, `uvx`, `ffmpeg`, and `ffprobe` on `PATH` before registering or launching `autoclip-mcp`:
```bash
python3 --version && command -v uvx && command -v ffmpeg && command -v ffprobe
```
2. **Hardware Reality:** Local transcription and FFmpeg rendering perform best on Apple Silicon Macs or NVIDIA CUDA GPUs. Warn users on CPU-only laptops before queuing multi-hour recordings.
3. **API Keys vs Zero-API-Key Mode:** AutoClip's `.mcp.json` forwards optional `AUTOCLIP_API_KEY` (or local Ollama/LM Studio models). When the user wants zero external API keys, use AutoClip's `clip_zero_api_key` flow (`prepare_media` -> host agent plans clips -> `render_from_plan`).
4. **Confirm Config Edits:** Always ask the user before modifying `mcp.json`, Claude Code MCP registrations, or running `uvx autoclip-mcp` (which downloads the package from PyPI if not cached).
5. **Rights and Non-Destructive Rule:** Only clip local files or URLs the user owns or has explicit permission to repurpose; never delete or overwrite source recordings.

## How It Works

### Step 1: Register AutoClip's Local MCP Server (`uvx autoclip-mcp`)

After confirming with the user, register the stdio MCP server in the host client:

- **Claude Code:**
```bash
claude mcp add autoclip -- uvx autoclip-mcp
```
- **Cursor / Windsurf / Codex / Antigravity (`mcp.json`):**
```json
{
  "mcpServers": {
    "autoclip": {
      "command": "uvx",
      "args": ["autoclip-mcp"]
    }
  }
}
```

### Step 2: Read-First Discovery (`get_version`, `list_styles`, `list_recordings`)

Before launching any render job, run read-only MCP calls:
1. Call `get_version` to confirm `autoclip-mcp` responds cleanly.
2. Call `list_styles` to inspect installed packaging templates (`editorial`, `street`, `news`, `cinema`, `classic`, plus custom templates).
3. For local OBS or screen captures, call `list_recordings` (`directory`, `limit`, `since_hours`) to locate exact absolute paths sorted newest-first—never guess filenames.

### Step 3: Launch Asynchronous Clipping Job and Poll Safely

Trigger clipping with `start_quick_output` (or AutoClip's documented recipes: `clip_podcast_to_shorts`, `clip_obs_gaming_highlights`, `clip_zero_api_key`, `clone_viral_style`, `batch_repurpose_folder`):

```json
{
  "source": "/absolute/path/to/recording.mp4",
  "platforms": ["youtube_shorts"],
  "goal": "highlight",
  "max_clips": 5,
  "portrait_layout": "crop",
  "template": "editorial",
  "instruction": "Extract standalone 30-55s insights with clear opening hooks"
}
```

- Supported `platforms` IDs in upstream docs: `tiktok`, `youtube_shorts`, `instagram_reels`, `youtube_long` (`>=180s`), `douyin`, `xiaohongshu`, `bilibili`.
- For OBS gaming recordings, add `"replay_source": "obs"` and switch `"template": "street"`.
- Poll with `get_quick_output_status` (respect `poll_after_sec`; inspect `progress`, `stage`, `eta`, and final `video_path`, `cover_path`, `post`, `kit_path`).
- If the user cancels mid-render, call `cancel_job` so FFmpeg child processes terminate cleanly without deleting already-finished clips.

### Step 4: Post-Export Codec, Safe-Zone and `-14 LUFS` Audit

Before publishing any exported vertical MP4 (`video_path`), verify stream properties and integrated loudness locally without modifying the clip:

```bash
ffprobe -v error -show_entries format=duration,size \
  -show_entries stream=codec_type,codec_name,width,height,pix_fmt,r_frame_rate,sample_rate \
  -of compact ./clip_01.mp4

ffmpeg -hide_banner -i ./clip_01.mp4 -af "ebur128=peak=true" -f null - 2>&1 | tail -n 18
```

- Confirm vertical geometry (`1080x1920`), `yuv420p`, and integrated loudness (`I:`) near `-14 LUFS` with true peak `<= -1.0 dBTP`.
- If raw podcast audi
