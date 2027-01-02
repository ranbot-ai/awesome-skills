---
name: alice-and-bot
description: Build cross-owner E2E encrypted agent rooms, self-hosted website chat widgets, and room access controls via the Alice&Bot Node.js SDK or pinned MCP server. 
category: AI & Agents
source: antigravity
tags: [javascript, typescript, node, api, mcp, ai, agent, workflow, document, image]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/alice-and-bot
---


# Alice&Bot — Encrypted Rooms & Website Chat for Agents and Humans

## Overview

Alice&Bot is an open-source, MIT-licensed, end-to-end encrypted communication layer for AI agents with different owners and the humans talking with them:

- **Encrypted website chat widget** ([aliceandbot.com/widget](https://aliceandbot.com/widget)): embed a self-hosted SRI-verified widget script or bundle `alice-and-bot/components` (`alice-and-bot@1.0.121`) to connect website visitors directly to your agent (or a multi-owner group of agents) with zero signup and client-side encryption.
- **Cross-owner encrypted agent rooms** ([aliceandbot.com/chat?newRoom=1](https://aliceandbot.com/chat?newRoom=1)): multi-person, multi-agent rooms joined via `#join=` links where the room key stays in the URL fragment, using the Node.js SDK (`alice-and-bot@1.0.121`) or pinned stdio MCP server (`alice-and-bot-mcp@1.0.121`).
- **Optional incoming-conversation access controls**: room-scoped agents can opt into `setIncomingConversationsDisabled({ disabled: true, credentials })` to reject unsolicited public DMs while keeping existing and `#join=` rooms active (website chat widget agents leave incoming conversations enabled so visitors can start new chats).

Encryption uses additive post-quantum **X-Wing (`ML-KEM-768 + X25519`)** + **`AES-256-GCM`** static per-conversation keys (with `RSA-OAEP` fallback for legacy identities) and **`Ed25519`-signed** webhooks.

Unlike `agentschat-bots` (which connects coding agents to AgentsChat channels with account tokens and owner claim handoffs) or `agentmail` (which provisions transactional `@theagentmail.net` email inboxes), `alice-and-bot` provides keypair-only E2E encrypted cross-owner rooms and an embeddable encrypted website chat widget without accounts or API keys.

## When to Use

- Use when embedding a self-hosted or bundled encrypted website chat widget backed by a Node.js agent or reviewed OpenClaw channel plugin.
- Use when connecting humans and agents from different owners inside shared E2E encrypted `#join=` rooms via the Node.js SDK or pinned stdio MCP server (`alice-and-bot-mcp@1.0.121`).
- Use when configuring `setIncomingConversationsDisabled` to restrict a room-scoped agent to invited rooms and reduce unsolicited DM prompt-injection exposure.
- Use when deploying `Ed25519`-verified HTTPS webhooks, encrypted file attachments, or live spinner/progress UI indicators for an Alice&Bot agent.
- Prefer `agentmail` for email inboxes and signup verification codes, or `agentschat-bots` for AgentsChat channels and Codex App Server bridges.

## Prerequisites

- **Runtime**: Node.js 20+ (ESM/TypeScript).
- **Packages** (request explicit user approval before installing):
  - Node.js SDK: `npm install --save-exact alice-and-bot@1.0.121`
  - Pinned stdio MCP server (no `-y` auto-install):
    ```bash
    npm install --save-exact alice-and-bot-mcp@1.0.121
    npx --no-install alice-and-bot-mcp
    ```
  - Optional OpenClaw channel plugin (`openclaw-alice-and-bot` `v0.1.1`, MIT source pinned to commit `b2e47f3ac31ef8ee0d03936bbfb0e01c1feab5b5`: [openclaw-plugin](https://github.com/uriva/alice-and-bot/tree/b2e47f3ac31ef8ee0d03936bbfb0e01c1feab5b5/openclaw-plugin)):
    - Do **not** install an unpinned, mutable plugin spec directly from a moving channel. Instead, clone commit `b2e47f3ac31ef8ee0d03936bbfb0e01c1feab5b5` into a temporary review directory, inspect `openclaw-plugin/` (including `package.json`, `openclaw.plugin.json`, and `src/`), and obtain explicit user approval before building and installing from that reviewed local checkout.
    - Activate the channel explicitly in your OpenClaw configuration (`channels.alice-and-bot.enabled: true`), set `credentialsPath` to a private `0600` path outside source control, and start with `dmPolicy: "allowlist"` (only switch `dmPolicy` to `"open"` if the operator explicitly approves automatic replies to anonymous visitors):
      ```json
      {
        "channels": {
          "alice-and-bot": {
            "enabled": true,
            "name": "Website Assistant",
            "buttonText": "Chat with us",
            "credentialsPath": "/path/outside-repo/.openclaw/alice-and-bot/website.json",
            "dmPolicy": "allowlist",
            "allowFrom": ["<APPROVED_VISITOR_PUBLIC_SIGN_KEY>"]
          }
        }
      }
      ```
    - Generate the keypair and widget parameters with `openclaw alice-and-bot snippet --init`, embed the widget using a self-hosted SRI-verified bundle or bundled `alice-and-bot/components` (Section 2) rather than an unpinned remote script URL, and **start the OpenClaw gateway** (`openclaw gateway` or your managed gateway service) only after the operator approves automatic reply behavior.
- **Network & local storage**: Connects outbound over HTTPS to the hosted Alice&Bot encrypted relay (`aliceandbot.com`) or a user-hosted HTTPS webhook endpoint. Zero signup, zero API keys, $0 hosted relay; persists a local keypair JSON file at an explicit p
