---
name: 3d-science-shorts
description: Create vertical science explainers with living stills or local procedural 3D, timed English narration and captions. 
category: AI & Agents
source: antigravity
tags: [python, api, ai, workflow, image, rag, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/3d-science-shorts
---


# 3D Science Shorts

## When to Use

Use this for a short vertical explainer where timing, narration and a visible physical change have to agree. Choose the illustrated route for existing artwork or the procedural route for a repeatable camera and scene.

## Examples

Ask for a shot plan comparing two pipes exposed to lava, or a local storyboard of a turtle swimming. Use the supplied examples as starting points and verify the claims before delivery.

Start with the change the viewer should be able to see. In the [harbour story](examples/harbour/plan.json), an empty pipe collapses on hot rock. A water-filled pipe keeps its shape. Use the same angle and scale for the pair so the audience can tell what made the difference.

Living stills give the film a moving picture-book look. The free pass can lift steam, roll waves and move lava. It cannot turn a head or make a machine lift a pipe. For subject action, supply a clip of the action or use the optional image-to-video step. Price each paid clip before ordering.

**Choose a route first.** For illustrated stills, follow the steps below. The default prints prompts for an image app the reader chooses. It needs no image API key. Use [the local 3D workflow](reference/procedural.md) for a video made entirely from scene code and local speech. That route uses `story.json`. The two routes have different build files, so give each a fresh project folder.

## Prepare a project

Run commands from this skill's directory with Python 3.11 in a project virtual environment. Replace `PROJECT` with a quoted path to a fresh folder outside this skill. Keep earlier versions and raw media. Run `python scripts/setup.py --stills --alive` for living stills. Omit `--alive` if you only need camera moves or supplied clips. If dependencies are missing, explain the free Python packages, Kokoro files and English word timer. Living stills use OpenCV and can reuse an existing `cv2` installation. With permission, run the same setup command with `--install` and repeat the check for `READY`.

For the harbour clip example, copy the [plan](examples/harbour/plan.json) and [sources](examples/harbour/sources.md) into the project. Save the [clip narration](examples/harbour/clip-script.txt) as `script.txt`. Name clips by position, starting with `clips/s01.mp4` for the hose strike. Set `clip_start` in seconds to select consecutive frames from a longer clip. Check the credit cost before generating any optional clips.

## 1. Write the script

Read two reliable English sources for each new factual claim. Prefer a primary account and an independent explanation. Record the links, sections, date checked, uncertainty and any shared reporting in `sources.md`. When the sources disagree, retain only the detail they support. Label schematic views and compressed time. Keep real names in the source notes when they add nothing on screen.

Write `script.txt` as plain UTF-8 English, one spoken phrase per line. Use this sequence where the story supports it.

1. Open close to the most extreme moment, with the action already happening. Let the first caption name the danger. Put the surprising response in the same opening line. Save the establishing view for later.
2. Show someone trying it. A sceptic can give the viewer a reason to doubt the outcome.
3. Use “But” for a setback the camera can show. Make the viewer see the failure before explaining it.
4. Use “You see” to explain the cause with an everyday comparison. A section through a moving part can carry this beat.
5. Use “So” to show the fix. If a second complication follows, pair it with the next attempt.
6. Ground “That’s why” in a verified fact. Plan two final shots. Show the physical result, then return to the same view to show what changed over time. End on the person who did the work with the result still visible.

## 2. Record narration before setting cuts

Run `python scripts/voice_plan.py PROJECT`. Review estimated word starts and the longest gap. This produces the local Kokoro recording, its script and `build/words.json`. Timing follows the recorded speech. If the script changes, re-record and recheck all shot boundaries. Leave music and generated sound effects out.

## 3. Plan the images

Follow the [plan and crop guide](reference/plan.md). Write one style line ending in `no text, letters, numbers, logos`, a cutaway description and a dictionary of recurring people, places and props. Give each a stable ID. Mark one person with "hero": true alongside their description in the cast entry. Show that person in the first shot, working in the middle and seeing the outcome at the end. Repeat the same physical description across views. Keep characters original, clothing and props unbranded, and anatomy schematic.

In each shot, put the exact spoken words in `say`, describe the new camera angle and positions in `image`, and write a physical action for an optional clip in `motion`. Use a place reference only when that setting is visible. Slice open the scene in place for 
