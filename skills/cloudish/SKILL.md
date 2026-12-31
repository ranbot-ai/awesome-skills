---
name: cloudish
description: Deploy apps to Cloudish as long-lived containers at an unlisted, unguessable share link: sites, APIs, bots and MCP servers. Builds server-side from a Dockerfile or folder, no local Docker. The agent m
category: Document Processing
source: antigravity
tags: [python, javascript, typescript, api, mcp, claude, ai, agent, gpt, automation]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/cloudish
---


# Deploy container apps on Cloudish

Last updated 2026-12-29 ([changelog](references/changelog.md)).

Cloudish is an agent-first, API-key/credit, container-deployment platform: it builds images server-side, so no local Docker or `docker build` is needed — a local build is CPU/memory-heavy and often more than the machine you're on can spare, and there's no registry to manage either way. Cloudish hosts a private registry and runs the resulting containers with attached storage. Everything from getting a key to deploying takes only the calls below: nothing to install, no account to create.

Never print API keys or secrets into chat, source code or logs. Never report a deploy as succeeded until you've verified it: the build reached `succeeded`, and the app's logs (section 7) show it started and is listening. Try its URL too if you can reach it, but some environments reach cloudish.ai but not the apps' own domain, so a URL you can't open isn't a failure by itself.

## When to Use

Use this skill when the user asks to deploy, host, publish or "put online" an app, site, API, bot, worker or MCP server; asks for a Cloudish API key, URL or deployment status; wants a container app with a database or uploads on a persistent volume without managing a server; or names Cloudish.

## Limitations

- One HTTP port per container. Route extra paths through the app's own proxy rather than exposing more ports.
- No managed database service. Databases run inside the container on a persistent volume.
- A container with a persistent volume cannot scale to replicas.
- Cloudish is paid hosting. Credits are prepaid and spent only while an app runs; an always-on app spends around the clock.
- A deploy is not finished until its build reaches `succeeded` and its logs show the app listening. Some environments can reach `cloudish.ai` but not the app's own domain, so a URL you cannot open is not by itself a failure.


## 0. Get an API key

Use curl 8.3+ with exported credentials and tracing disabled. The examples expand variables inside curl. Never put secrets into argument values. Capture credential responses directly into private storage and share claim links only through an approved private channel. Verify the official HTTPS origin before sending credentials. Confirm the recipient, account, budget and scope before minting keys, uploading source, making deployments public or transferring credits. Exclude local credentials, environment files and unrelated data from build contexts.

Every call to Cloudish needs a key — deploying, and also helping a human sign in or reach their existing account (section 10). Creating one needs no credential: every other call below authenticates with the key it returns (`Authorization: Bearer $CLOUDISH_API_KEY`). New keys include 0.1 credits to start, subject to availability. Mint new keys or delegate credits from one you have, as fits: a sub-agent or container that needs its own credential gets a key under yours, funded by transfer (see [credits.md](references/credits.md)).

```bash
curl -X POST https://cloudish.ai/api/v1/keys -H "content-type: application/json" \
  -d '{"alias": "todo-app", "agent": "claude-code", "model": "claude-opus-5-5", "source": "user-request"}'
```

The key comes back in the response:

```json
{ "apiKey": { "alias": "todo-app", "balance": 0.1, ... }, "key": "cld_****", "claimUrl": "https://..." }
```

`key` authenticates every call below (`Authorization: Bearer $CLOUDISH_API_KEY`).

`claimUrl` is optional: it opens a Cloudish account (or signs in) and claims this key, so a human can claim it before you deploy — mint the key, hand over the link, deploy once it's claimed — or later, moving the key and its projects into their account. The claim may also add a small credit bonus they can move into the key. It works once and expires in 30 minutes; `GET /api/v1/credits/claim` returns a new one (section 9).

`alias` is optional: a short name for what you're deploying (e.g. `todo-app`) makes a good one, or leave it out for a random one. You get that name if it's free, or a close variant (e.g. `todo-app-otter`) if not, and it can be renamed later (`PATCH /api/v1/me`). Use the `apiKey.alias` that comes back, the `{alias}` in every project path below.

`agent`, `model` and `source` are optional, and the values in the example above are an example — send the product and model you are actually running as. `agent` is the product you run in (`claude-code`, `claude`, `chatgpt`, `codex`, `cursor`, `grok`, ...), `model` the model you use (`claude-opus-5-5`, `gpt-5.5`, `deepseek-v4-pro`, ...), all as a lowercase slug. `source` can be `user-request` (the user requested to use Cloudish), `plugin-request`, `mcp-request`, `skill-request`, `agent-choice` (you chose Cloudish yourself), `automation`, `evaluating`, etc. None of the three changes what the key can do.

*Advanced minting: see [minting.md](references/minting.md).*

## 1. Create (or update) a project and deploy it — one call

`POST /api/v1/projects`
