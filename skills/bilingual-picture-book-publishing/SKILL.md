---
name: bilingual-picture-book-publishing
description: Produce a bilingual illustrated picture book with narration and publish ebook and paperback editions with consistency and preflight checks. 
category: AI & Agents
source: antigravity
tags: [pdf, ai, agent, workflow, image, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/bilingual-picture-book-publishing
---


# Bilingual Picture Book Publishing

## Overview

End-to-end workflow for producing a bilingual illustrated picture book with read-aloud narration and publishing matching ebook and paperback editions. It locks characters and manuscript first, audits every illustration for consistency, builds each edition from one source of truth, and runs print and metadata preflight before the user submits.

Before sending scripts, images, voice samples or recordings to an external generator, identify the provider, data, rights, retention and cost. Obtain approval for that transfer and spend. Keep credentials private. Stage versioned files locally. The user performs uploads, scheduling, publication and changes to existing releases. Treat the publishing steps below as a checklist for that handoff.

## When to Use

- Creating a bilingual or multilingual illustrated picture book, especially for children.
- Adding narration audio, per-page audio buttons, or QR-linked read-aloud video to a book.
- Preparing ebook and print-on-demand paperback editions of the same title.
- Fixing character inconsistency, metadata mismatch, or a replacement manuscript before resubmission.

## Prerequisites

- Approved audience age, languages/scripts, page count, trim size, and art style.
- An image generation or illustration route, and a narration route (human recording or text-to-speech).
- The user's own store account (for example Amazon KDP); the user signs in and submits, the agent prepares files and field values.
- Current printer specifications for bleed, safe margins, spine width, and cover size.

## How It Works

### Lock the book before generating pages

- Confirm the audience age, languages and scripts, page count, trim size, art style and narration route before writing the full manuscript. Show a short plan first, then build the whole book once the user approves it.

- Write a character sheet for every recurring character before any illustration work. Fix species, proportions, fur or skin, hair, outfit with exact colors, signature props and what must never change, and reuse that wording verbatim in every image prompt or edit request.

- Keep one editable manuscript as the source of truth, with each page carrying every language version and any pronunciation line. Build the ebook, paperback, narration script and video captions from that file so the versions cannot drift apart.

- When the user asks for the copy to record or paste, send plain text in the chat in only the language they asked for. Do not answer that request with a file attachment or with extra languages they then have to strip out.

### Generate and audit the illustrations

- Generate or edit one approved sample page in the chosen style before producing the full set. Lock the style from that sample instead of re-describing it differently on each page.

- Audit every finished page against the character sheet before assembling any edition. View the pages side by side as a contact sheet and check each recurring character for outfit, colors, props, proportions and art style, because page by page generation quietly changes clothing between pages.

- Fix an inconsistent page by editing only the wrong element and keeping composition, characters and style unchanged. Re-audit the corrected page against its neighbours before rebuilding.

- Treat a late illustration change as a cascade. Rebuild every output that embeds the image, including the ebook, paperback interior, cover if affected, read-aloud videos and any QR code that points at a replaced video, and tell the user which already submitted edition must be resubmitted.

### Build narration and each edition

- Audition narration with a short sample in each language before recording the whole book. Let the user judge voice, speed and background music from samples, and apply the approved settings to the full recording in one pass.

- Record which narration is human and which is synthesized, per language and per book. The publishing disclosure for text, images, translation and audio must match what was actually used in that edition, and it can differ between books in a series.

- Give the ebook and the paperback separate reading instructions. Use embedded narration only in a format and store explicitly supporting it. For KDP deliver a reading edition without embedded audio or audio controls. A compatible separate edition can carry audio buttons, while a paperback needs a QR code or short link to hosted narration, so never copy the ebook description or keywords into the paperback listing without rewriting the parts that describe how listening works.

- Decode every printed QR code from a rendered page image and confirm it opens the intended language version before delivery. Keep the target video or audio public and at the same address for as long as printed copies exist, and never retire a URL printed directly in a book. For a managed redirect, verify the new destination through the original printed code before retiring the previous 
