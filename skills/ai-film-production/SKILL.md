---
name: ai-film-production
description: Plan, generate, edit and review a 20-60 s AI short film with consistent characters on one local GPU or Apple Silicon Mac, from a one-line idea to a reviewed, delivered cut. 
category: Document Processing
source: antigravity
tags: [python, react, ai, agent, template, design, document, image, rag, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/ai-film-production
---


# AI film production

## Overview

Make a short film the way a film school would grade it, with tools that generate stills, ≤5-second video clips and synthetic voices. The method is film-school craft (story, performance, camera, edit, sound) adapted to what generative models can and cannot do, plus a production discipline that keeps characters, sets and props consistent across shots.

It was learned by making a 21-shot vertical sitcom episode (the worked example in `examples/flat4b/`) and seven 20–30 s micro-films on a 24 GB Apple Silicon Mac, and from about 250 sources: film-school syllabi and grading criteria (NFTS, AFI, USC, NYU, FTII, FAMU and others), drama-school curricula (NSD, RADA, Juilliard, Yale and others), practitioners' own accounts, and published AI-film breakdowns. The scripts run on Apple Silicon (MLX); CUDA users swap two commands (`references/tools-and-gotchas.md`, last section).

Compared with `film-crew` (prompt planning and clip diagnosis for hosted or local video models), this skill covers the whole production: bible, casting, keyframes, an ArcFace identity gate on every frame and clip, voices, the edit, a rubric-scored cold screening and delivery.

**Where the files are.** This catalog entry contains `SKILL.md`, the `references/` folder and the upstream `LICENSE`. The Python scripts (`scripts/*.py`), the `templates/` and the worked example `examples/flat4b/` are not part of this bundle: they live in the upstream repository [nileshkr9919/ai-film-production](https://github.com/nileshkr9919/ai-film-production/tree/2f1057f3559174690b851f3191b724e98d46d197). Every `scripts/...`, `templates/...` or `examples/...` path below and in `references/` refers to that repository. Install it as described in Prerequisites before running any stage that calls a script.

## When to Use

- Use for a request to write, plan, storyboard, cast, design, shoot (generate), voice, edit, review, deliver or improve an AI short film, scene or episode: an AI reel, micro-sitcom episode, vertical micro-drama, 20–60 s narrative short, ad or wordless film.
- Use for shot lists, character consistency, lip-sync and keyframes, and for work with Sora, Veo, Kling, Runway, LTX or FLUX.
- Use for questions about screenwriting, comedy, cinematography, acting/performance direction, editing, sound, music or continuity in AI video; the craft references apply to any video model.
- Use `film-crew` instead when the user only wants model-ready prompts for a few clips, not a produced and reviewed film.

## Prerequisites

- **Craft-only use** (writing, shot design, review, questions) needs nothing but this skill and its `references/`.
- **Production use** runs the upstream scripts. Ask the user before downloading or installing anything, then either:
  - review a pinned copy first (recommended):

    ```bash
    git clone --quiet --no-checkout https://github.com/nileshkr9919/ai-film-production.git "$REVIEW_DIR/ai-film-production"
    git -C "$REVIEW_DIR/ai-film-production" checkout --quiet 2f1057f3559174690b851f3191b724e98d46d197
    test "$(git -C "$REVIEW_DIR/ai-film-production" rev-parse HEAD:scripts)" = '41a63454185d99f4211da363410d535c25c72087' && echo TREE-OK
    ```

    Stop if `TREE-OK` is not printed. Read every file in `scripts/` before copying the folder into the agent's skills directory; or
  - install the upstream skill with the skills CLI, which tracks the moving default branch rather than this pin: `npx skills add nileshkr9919/ai-film-production`.
- Scripts target Python 3.12, [uv](https://github.com/astral-sh/uv) and ffmpeg (with `zoompan`, `minterpolate`, `loudnorm`, `ebur128`) on Apple Silicon (MLX). Exact commands per script are in `references/tools-and-gotchas.md`; CUDA equivalents are listed there but untested.
- Local models, downloaded from Hugging Face on first use: FLUX.1 Kontext [dev] via mflux (keyframes), LTX-2.5 via ltx-2-mlx (video; the weights are gated, so the user must accept the LTX licence with a Hugging Face account), Kokoro (voices), insightface `buffalo_l` (identity gate). FLUX.1 [dev] and `buffalo_l` are licensed for non-commercial use only; check the licence table in the upstream README before any commercial use.
- Hosted image or video services (Sora, Veo, Kling, Runway, others) are optional alternatives; they need the user's own account, send prompts and images to that provider, and may cost money. Use them only when the user chooses to.

## First principles (why every rule below exists)

Where the top film schools converge; each is sourced in `references/film-school-curriculum.md` §2.

1. **Intent before technique.** A choice is only right or wrong relative to the effect it is meant to have. Write the intent first; judge everything against it.
2. **Behaviour carries story; words are the last resort.** It must play with the sound off (most feeds are muted).
3. **No arbitrary decision.** Every shot has one statable job.
4. **The audience always knows where they are and who looks at whom.** In AI
