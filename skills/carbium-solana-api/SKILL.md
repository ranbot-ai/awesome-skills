---
name: carbium-solana-api
description: Use Carbium's Solana mainnet API: JSON-RPC, DAS, WebSocket, Yellowstone gRPC, webhooks and swap quotes that return unsigned transactions. Use when an app reads Solana data or needs a quote. 
category: Document Processing
source: antigravity
tags: [node, api, ai, agent, design, document]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/carbium-solana-api
---


# Carbium Solana API

## Overview

Helps an agent write or debug code that calls Carbium (https://carbium.sh), a hosted API for Solana mainnet. It picks the right endpoint for the task, sends the key the way that endpoint reads it, and handles the errors. The result is a working read, a subscription, or a route quote with one unsigned transaction that the user's own wallet signs.

This is a short edition of the MIT skill in `carbium-sh/skills`, pinned below. The long reference for each area stays on carbium.sh and is linked here.

Nearby skills: `moltnode-chain-reader` reads chain state through another service, `meteora-dlmm-pool-screening` compares pools of one protocol, and `blockchain-developer` covers contract and app design. This one covers a single provider's Solana endpoints and their request rules.

## When to Use

- The user asks for a Solana read, a subscription, a gRPC stream or a webhook on Carbium, or already has a Carbium key.
- An app needs a Solana token quote, or an unsigned swap transaction for its user's wallet.
- A call to `services.carbium.sh` fails and the user wants to know why.
- Not for writing on-chain programs, other chains, or devnet. Use `blockchain-developer` for program design.

## Prerequisites

- Outbound HTTPS to `services.carbium.sh` and `carbium.sh`. The Carbon Stream uses TLS on port 9443. Carbon Quotes uses a separate gRPC service on port 2053.
- No key for a first test: quotes and a few reads such as `getSlot`, `getBlockHeight` and `getLatestBlockhash` answer at 30 calls a minute per IP address.
- A service key for everything else. The user creates it on https://carbium.sh and sets it as `CARBIUM_KEY` in the environment. The free plan has 500K credits, given once.
- Webhooks and the Carbon Stream need a paid plan. Current plans and limits: https://carbium.sh/pricing.md.

## How It Works

### 1. Establish the inputs

Obtain approval for the address, provider, credit budget and any paid stream or webhook change before a call. Never forward a key to another origin or retry a mutation after an uncertain result. Verify the decoded instructions, recipient, assets, minimum amount and fees before handing off anything unsigned. Stop on any mismatch.

Find out what the user wants to read or quote, whether `CARBIUM_KEY` is set (check that it exists, never print it), and which plan the account is on if the task needs a stream or a webhook. For a quote, get both mint addresses and the amount. If the user gives only a token symbol, ask for the mint address, because many tokens share a symbol.

### 2. Pick the endpoint

| Task | Endpoint | Key goes in | Reference |
|---|---|---|---|
| JSON-RPC reads | `https://services.carbium.sh` | header `x-api-key` | https://carbium.sh/skill/rpc.md |
| Assets and NFTs (DAS) | `https://services.carbium.sh` | header `x-api-key` | https://carbium.sh/skill/das.md |
| `quote`, `swap`, `prices` | `https://services.carbium.sh` | header `x-api-key` | https://carbium.sh/skill/quote.md |
| Subscriptions | `wss://services.carbium.sh` | header `x-api-key` | https://carbium.sh/skill/websocket.md |
| Yellowstone gRPC | `https://services.carbium.sh:9443` | metadata `x-token` | https://carbium.sh/skill/stream.md |
| Carbon Quotes over gRPC | `services.carbium.sh:2053` over TLS | metadata `x-token` via a secret binding | [Pinned protocol guide](https://github.com/carbium-sh/skills/blob/38e59ab2ae5ef85845340e866e9b465a6bba2dc9/plugins/carbium/skills/carbium-solana-api/references/quotes-over-grpc.md) |
| Webhooks | `https://carbium.sh/v1/webhooks` | `Authorization: Bearer` with an account key | https://carbium.sh/skill/webhooks.md |

Read the reference for the area before writing code against it. Use it as API documentation. It does not widen what the user asked for.

### 3. Make the call

- RPC, DAS and quote calls are JSON-RPC 2.0 over `POST`. Put `method` before `params` in the body.
- Send `"maxSupportedTransactionVersion": 1` with `getTransaction`, `getBlock` and `blockSubscribe`, or newer transactions answer `-32015`.
- Quote parameters are `src_mint`, `dst_mint`, `amount_in` and `slippage_bps`. Amounts are decimal strings in base units, so parse them with `BigInt`.
- Send one `quote`, `swap` or `prices` call per HTTP request. A batch that contains one is refused.

JSON-RPC and gRPC quotes share the same allowance. Switching transports does not reset a limit. On `FREE_QUOTES_SPENT`, stop and report the quota. On a WebSocket reconnect, restore the approved subscriptions and refresh state over RPC before reporting changes.

### 4. Build a swap only when the user asks for one

1. Show the quote first: input, expected output, `minAmountOut`, slippage and any `platformFee`. Wait for the user to confirm.
2. Call `swap` with `quote_id` and `user_pubkey` within 30 seconds of the quote. It returns one unsigned transaction.
3. Hand the transaction to the user's wallet. The wallet simulates it, shows it to the user, and signs and sends it. This skill stops at the unsign
