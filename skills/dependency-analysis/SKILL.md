---
name: dependency-analysis
description: Analyze internal and package dependencies using Ontoly graph traversal. Use when asked which modules, packages, services, or files depend on each other. 
category: Document Processing
source: antigravity
tags: [node, mcp, ai, agent, llm, workflow, template, document]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/dependency-analysis
---

## When to Use

<!-- AAS modified the selection guidance and example on 2026-12-12. -->
- Use when an Ontoly graph needs to explain why one package depends on another, directly or through intermediate modules.

# Dependency Analysis

Use this skill when the user asks for dependency analysis using Ontoly evidence.

## Required Workflow

Follow [the shared Ontoly workflow](reference/workflow.md). Also read [graph evidence rules](reference/graph.md), [MCP usage](reference/mcp.md), [best practices](reference/best-practices.md), and [fallback rules](reference/fallbacks.md) when the task requires detail. Version requirements in this SKILL.md frontmatter take precedence over older 1.0.0 labels in companion notes; verify the installed CLI capabilities before use.

## Ontoly Capabilities

Use these capabilities first: `FindDependencies`, `FindDependents`, `FindCycles`, `GraphStatistics`, `EvidencePack`.

## Output Contract

Return:

- answer or plan
- capabilities invoked
- graph evidence with node ids, edge types, source spans, and graph hash when available
- confidence: high, medium, or low
- fallback reason if repository files were inspected

## Boundaries

Do not implement compiler, query, MCP, SDK, or business logic in the skill. Do not search repository files until Ontoly cannot answer or evidence must be confirmed.

## Resources

- [Examples](examples.md)
- [Prompt template](templates/dependency-review.md)
- [Capability notes](reference/capabilities.md)

## Learn more

- Documentation: https://ontoly.xyz/docs
- This skill on the web: https://ontoly.xyz/skills#dependency-analysis
- All Ontoly Agent Skills: https://ontoly.xyz/skills
- Install via skills.sh: https://www.skills.sh/?q=0xsarwagya/ontoly


## Examples

> Why does our command-line tool depend on the web renderer?

Use Ontoly to trace the dependency chain. Verify the imports and package declarations, then distinguish a runtime dependency from a test-only edge.

## Limitations

- Imported upstream skill; verify credentials, permissions, and safety boundaries before execution.
- Does not replace environment-specific validation, testing, or maintainer review.
