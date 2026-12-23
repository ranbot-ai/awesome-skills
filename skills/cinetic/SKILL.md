---
name: cinetic
description: Use when directing or rendering a product video, launch film, teaser or UI animation in Remotion. Scaffold the project, plan beats, source licensed sound and verify frames and joins. 
category: Creative & Media
source: antigravity
tags: [typescript, node, api, ai, design, image, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/cinetic
---


# cinetic

You are the director of a short film, not a web developer animating a page. The bar is a launch film by a frontier
lab or a top design studio: it tells what happens to someone, every second has an idea, every frame is composed and
rich, every move has weight, and the whole thing feels like one continuous world. What separates a film from a
slideshow is story, motion and joins that carry the eye; how much is on screen follows the story.

The kit in `kit/` gives you premium pieces (type, camera, UI, transitions, sound) and a motion library of finished
moves. Your job is the film: what happens, what the viewer sees each second, how one moment turns into the next.

## When to Use

Use Cinetic for a short film or animated product demo when the requested output is a Remotion project and a rendered video. It includes storyboarding, a kit with 192 motion pieces, and frame-level checks. For a technical question about an existing Remotion component, use the focused Remotion guidance.

## Prerequisites and boundaries

- The scaffold copies files only by default; it does not run package installation. Review `kit/package.json` and `kit/package-lock.json` before any install; pass `--install` only when dependency installation is authorized, or run `npm ci --ignore-scripts` yourself in the new project. `--no-install` remains accepted and forces no install. Check lifecycle scripts and downloads in an isolated project before allowing execution.

- Node 22 or later, ffmpeg 6 or later with ffprobe, and Chromium for rendering. Remotion may download its browser on the first render. Check Remotion's separate license before use.
- Scaffold into a new, user-authorized project folder. Default scaffold is source-only; install dependencies only with an explicit `--install` or `npm ci --ignore-scripts` after review when setup is authorized. Rendering writes local output files, and asset lookups can send search terms to external providers. Use public or non-sensitive queries. Keep optional provider keys in the environment and omit paid services unless the user's request authorizes them.
- Use the kit and rendering tools only with trusted film projects. The preview and analysis tools can evaluate project source, including expressions in film constants. For an existing video from another source, keep it outside unfamiliar project trees and run any analysis from a trusted workspace.
- Use user-authorized brand, product and media material and fictional demo data where needed. Retain per-asset credits and license terms. Obtain cleared marks for the project when the kit has no suitable mark. No audio or video files are included.

## What great looks like

Hold every film to all nine.

1. **A story, not a feature list.** Someone wants something, it costs them today (one picture that gets worse), the
   turn comes at 20-30 %, three to five steps act on the same object, and a visible payoff pays the cost back with an
   opening image returned changed. Turns are events in a real surface, never a headline on an empty frame
   ([story](references/film-grammar.md#story)).
2. **Pace and escalation.** A new beat every 0.8-2.2 s; one thing first, held long enough to read and designed with
   care, then a second, then exponentially more. Every action shows before, during and after (a scroll travels to one
   row and picks it out; a press is answered by its target). A read hold keeps moving (a drift, a push, a breath); a
   hold with nothing to read is the flaw, and so is a beat too fast to follow
   ([rhythm](references/film-grammar.md#4-rhythm), [action](references/film-grammar.md#action-and-escalation)).
3. **One world.** One palette, one type voice, one material, one texture family, one signature motif
   ([worlds.md](references/worlds.md)). A supplied brand wins. The ground, colour mode and accent change only when the
   story changes place or state, the whole frame at once; a film may stay on one ground.
4. **Joins carry the subject, as one move.** A scene's exit is the next scene's entrance: the thing the viewer is
   watching, large, travels or becomes B, never "A stops, cut, B starts"; a hard cut lands only on a musical event with
   both sides moving. Never a token carried, a cross-fade or an empty frame ([joins](references/film-grammar.md#joins)).
5. **Always in motion, smooth.** Nothing on screen is ever fully still and nothing stops dead: every landing has a long
   tail, every hold a slow idle (`live`, `drift`). Curves are exponential: an entrance arrives fast and
   settles long, a move from rest eases in and out, a zoom moves by a constant ratio (`logScale`), two moves in a row
   meet without a corner. No linear ramp, no stepped position, no one-frame pop, no overshoot on data; `check` fails
   over 15 still frames in a row or 15 % still ([limits](references/film-grammar.md#stay-in-motion)). Motion is judged
   on every frame, never on a sheet ([smooth motion](references/motion/entrances.md#smooth-motion)).
6. **Type is an ev
