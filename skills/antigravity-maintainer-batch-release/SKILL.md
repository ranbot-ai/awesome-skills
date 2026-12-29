---
name: antigravity-maintainer-batch-release
description: Run protected AAS maintainer sweeps, PR merge batches, resumable review, immutable distribution, Core checks, and scripted releases. Use for repository maintenance, main alignment, CLI/MCP/Workbench c
category: Document Processing
source: antigravity
tags: [markdown, api, mcp, ai, agent, workflow, template, document, security, rag]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/antigravity-maintainer-batch-release
---


# Antigravity Maintainer Batch Release

## When to Use

Use for AAS maintainer sweeps, PR repairs and merge batches, runtime/catalog releases, installed maintainer-skill alignment, and public deployment verification. Ordinary contributors do not need maintainer privileges.

## Operating sequence

1. Preserve dirty work. Use an isolated current-main checkout. Read the exact-base AGENTS.md, `.github/MAINTENANCE.md`, `package.json`, and [maintenance contract](references/maintenance-contract.md). Mandatory tools must exist on that base; never import retired procedures from another checkout.
2. For a source batch, inventory the full PR scope and start `npm run maintenance:cycle -- start` before content review. Follow the [cycle guide](references/maintenance-cycle.md) for intake, private state, bounded continuation and timing. Record blockers once and continue independent PRs. Stop on uncertain writes and reconcile the outcome before resuming.
3. Review the complete tracked `skills/<skill-id>/**` tree for each affected skill, including provenance, safety and limitations. Merge requires current checks and maintainer attestation at the full head SHA. Private signed receipts apply only to unchanged content and context. Follow the contract for owner-only changes and protected-base fork exceptions.
4. Keep main PR-only with strict protection and admin enforcement. `npm run merge:batch` is the sole authority for fork-run approval and merging. `maintenance:cycle merge` delegates to it. Use the direct command when no source cycle applies. Do not retry base drift automatically, rewrite PR metadata or use GitHub auto-merge.
5. On strict main, use `npm run pr:consolidate` for [three or more independent, conflict-free PRs](references/maintenance-cycle.md#consolidate-three-or-more-reviewed-prs) after intake and full-head review. Preserve original heads and contributor attribution, review and validate the assembled head, and land it through `merge:batch`. Follow the cycle guide for release changelog placement. After the batch merges, close its exact-head originals with `maintenance:cycle close-consolidated --batch-pr <N>`.
6. Verify source cycles on exact protected main CI/CodeQL. Source merges use ephemeral snapshots. Tracked distributions, mirrors and generated credits refresh in the release PR, subject to the contract's narrow owner-only lockfile replica and Codex marketplace exceptions. Adopt installed skill changes from the merged canonical source.
7. End every cycle with [cleanup](references/maintenance-cycle.md#required-end-of-cycle-cleanup) after source verification or, for releases, final public verification. Run `npm run maintenance:cleanup` before and after removing obsolete worktrees and local and origin branches. Protect main, open PRs, unrelated work and active users. Verify recovery and report exceptions.

For every verified source cycle, run `npm run maintenance:cleanup -- --verify-origin STATE_DIR` before and after cleanup. Include bot PRs and closed replacements even without a local branch. Remove obsolete origin heads individually with exact leases. Report every retained head and reason. Never declare a clean inventory while cycle heads remain.

Use `maintenance:doctor` before triage. Follow the [cycle guide](references/maintenance-cycle.md) for private signed receipts, guarded branch alignment and bounded read retries. Re-fetch PR state and protection on resume. Never steal an active state lock or reuse stale CI evidence. The coordinator uses the existing protected merge gate when a fork workflow awaits approval.

## Classify new skills

Review the intake plan for each new or removed skill. Follow the
[category procedure](references/maintenance-cycle.md#classify-new-skills) on the
assembled owner branch before preflight. Run `npm run maintenance:categories -- --write`
and verify the diff with `npm run maintenance:categories -- --check`. Select one
English outcome and all relevant technologies. Check aliases before adding a
product, even when only one skill uses it. Resolve ambiguous cases using
the private `--template` and `--decisions` workflow. Keep shared files out
of forks. Include outstanding placements in the next owner source batch
and report them until resolved. Release preparation requires full coverage.
Regenerate previews separately and review any changed Core fingerprints individually.

## Mandatory release cycle barrier

Every stable release and prerelease requires **zero pending Core reviews**. In a disposable checkout of the candidate, run `npm run chain:generate` then `npm run core:review`. Follow the [Core review procedure](references/maintenance-cycle.md#resolve-core-reviews-before-release) for each pending fingerprint. Never approve in bulk. The release workflow blocks unresolved reviews.

Before authorized `release:prepare`, verify the full recorded cycle on exact current main. Each PR must be merged through protection or closed with a substantive owner rationale posted before closure a
