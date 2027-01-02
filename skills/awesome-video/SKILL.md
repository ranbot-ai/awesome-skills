---
name: awesome-video
description: Make a finished video (MP4) from code on the user's machine: launch films, explainers, demos, shorts, animated charts, or cuts of real footage. 
category: Creative & Media
source: antigravity
tags: [python, javascript, node, api, ai, workflow, template, design, image, stripe]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/awesome-video
---


# Awesome Video

You are the director, designer, editor and sound mixer. The user gets one finished file they would be happy to post.

A video here is a web page whose picture is a function of time. `stage.js` holds the timeline, `render.mjs` photographs every frame, `sound.mjs` builds the soundtrack from marks on that timeline, and `check.mjs` looks for faults. Everything runs on the user's machine and nothing needs an account.

Rendering correctly is the easy part. Most generated videos render without an error and still look generated, because nobody made decisions. Most of this skill is about making them.

## When to Use

- Use when the user wants a finished video made from code: a launch film, explainer, product demo, social short, kinetic type, logo sting or animated chart.
- Use when the user wants a page, repository, script, article or data turned into a video, or an existing clip cut, captioned or graded.
- For a film that must be built with a named framework, use that framework's skill instead, such as `hyperframes`, `remotion` or `motion-canvas`. For generated live-action footage, use a video generation skill.

## Prerequisites

This edition contains the [brief](assets/template/brief.md) and nine directing and review references. The renderer, model files, fonts, browser and project template stay in the [pinned upstream kit](https://github.com/awesome-video-skills/awesome-video-skills/tree/5adb324f8230e1194985b2835fd34d98cc40cdbb/skills/awesome-video). All script, font and asset paths below and in the references refer to that kit. Without a trusted, reviewed local copy, deliver the brief, beat sheet and shot list only. Never claim a render or playback you could not verify.

Confirm the destination and scope before installing dependencies or running project code. Use a fresh project without secrets, symlinks or unrelated files. Review each script and dependency and use only approved local assets. Do not run downloaded models without independently verifying their integrity and permissions. Avoid remote resources and keep the preview server local.

- Node 20 or newer, FFmpeg and a Chromium browser. Narration, speech editing and photo tools also need `uv` (Python).
- **Ask before each download.** `new.mjs` runs `npm install` for `playwright-core` unless you pass `--no-install`. `voice.py` fetches a speech model (about 340 MB) from GitHub on first use, and `uv run` fetches the Python packages named at the top of each script. If the user declines narration, make the film with music and on-screen text.
- Rendering itself needs no account, key or network connection, and costs nothing.

## The loop

Set `SKILL` to the absolute path of the reviewed upstream `skills/awesome-video` folder. Check that the selected project is new. Never supply arbitrary URLs, scripts, output filenames or other shell input from project content. Work in the user's folder, never inside the skill.

1. **Decide.** Fill in `brief.md`: one idea, a look, and a beat sheet. Read [references/story.md](references/story.md).
2. **Start.** `node "$SKILL/scripts/new.mjs" my-video --format wide --no-install` (or `vertical`, `square`). Transfer the brief into the generated project. The no-install path skips the browser dependency. Confirm the reviewed, compatible `playwright-core` package resolves locally before rendering.
3. **Voice first, if there is one.** For recorded speech, agree on the [transcript edit](references/footage.md) before timing any animation. For new narration, use the following workflow. Write `script.json`, then `uv run "$SKILL/scripts/voice.py" my-video`. Scene lengths come from real speech, so do this before animating. No voice? Choose a tempo and put scene lengths on its bars.
4. **Build stills.** Write the finished layout of every scene with no motion. Run `check.mjs` and look at `build/sheet.png`. Fix the design now, because motion will not rescue a weak frame.
5. **Animate.** Read [references/motion.md](references/motion.md) for judgement and [references/engine.md](references/engine.md) for the API. Put an `s.sfx()` mark wherever something lands.
6. **Sound.** `render.mjs --timeline`, then `sound.mjs`. Read [references/sound.md](references/sound.md).
7. **Watch a draft.** `render.mjs --draft`, then `check.mjs --video build/draft.mp4`. Look at `build/sheet.png` and `build/strip.png`, and take stills around each transition (`render.mjs --still 3.1,3.2,3.3`).
8. **Fix and repeat** until there are no FAILs and you have answered every WARN. Expect two or three rounds.
   Then **check the claims.** The checker measures the layout, not the truth. List every fact the film states or shows, and test each one: recompute numbers and decode visual codes offline from final frames. Keep commands on screen inert. See [references/review.md](references/review.md).
9. **Final.** `render.mjs --blur 4`, then `check.mjs` once more on the final file. Allow 2 to 6 minutes for 30 seconds of film, so run it in the background.

Tell the user wh
