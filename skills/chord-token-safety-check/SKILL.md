---
name: chord-token-safety-check
description: Check whether a token is safe to buy: sell simulation, taxes, owner powers and holder share, from the Chord API on eight EVM chains and Solana. Read only. 
category: AI & Agents
source: antigravity
tags: [python, api, claude, ai, security]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/chord-token-safety-check
---


# Chord Token Safety Check

## Overview

Chord (https://getchord.xyz) builds one safety report per token. Where it can route the token it runs its own buy and sell simulation; it also scans the contract for owner powers and merges what GoPlus, Sourcify, RugCheck (Solana), Jupiter (Solana) and Chord's own trade tape say. The answer is one verdict (`ok`, `caution` or `avoid`), a 0 to 100 score, and every check with its status and the source that answered it.

Adapted from the MIT `token-check` skill in ChordSI (tuantqse90/chordsi, pinned below). The upstream skill ships a Python helper; this edition calls the same read-only REST endpoint directly and bundles no script.

Nearby skills: `meme-coin-audit` describes a manual audit method; `chord-onchain-trading` reads prices and prepares swaps. This skill returns a live, sourced report for one token address.

## When to Use

- The user asks "is this token safe", "is it a honeypot, scam or rug", "what is the buy or sell tax", or wants a check before buying an unfamiliar token.
- The token is on Monad, Robinhood Chain, Arc, Avalanche, Base, BNB Chain, Arbitrum One, Ethereum or Solana.
- Use `chord-token-holders` for the holder list, `chord-onchain-trading` for prices, quotes and swaps. Not for wallets, contracts that are not tokens, or price predictions.

## Prerequisites

- Outbound HTTPS to `https://api.getchord.xyz`. The request sends the chain and the token address to Chord, which queries the third-party sources named in the answer.
- No account is needed. Without a key the API answers with a per-IP rate limit (the `x-ratelimit-limit` header read 60 per minute on 2026-12-02).
- Use the anonymous request by default. A ChordSI key can draw on prepaid credit. Check the current billed terms, ask for explicit permission and a request limit before using the key, then send it only to the approved HTTPS API origin without following redirects.

## How It Works

### 1. Establish the inputs

Get the chain and the token contract address. Chain ids for the path:

| Chain | path value |
|---|---|
| Ethereum | `1` |
| BNB Chain | `56` |
| Monad | `143` |
| Robinhood Chain | `4663` |
| Arc | `5042` |
| Base | `8453` |
| Arbitrum One | `42161` |
| Avalanche | `43114` |
| Solana | `solana` |

If the user gives a symbol on an EVM chain, read `GET https://api.getchord.xyz/v1/tokens?chain=<id>` (field `tokens`, each with `symbol`, `name`, `address`, `decimals`). One exact match: use its address. Several matches: show every full address and ask which one; never pick for the user. No match: ask for the contract address. On Solana, ask for the mint address and use it exactly as written (base58 is case sensitive). A native coin (ETH, BNB, MON, AVAX, SOL) has no token contract to check.

### 2. Read the report

`GET https://api.getchord.xyz/v1/security/token/<chain>/<address>`

For an explicitly approved keyed request, read `CHORD_API_KEY` from the process environment and send it as `X-API-Key` only to `https://api.getchord.xyz`. Keep it out of logs. The answer holds:

- `verdict`, `score`, `partial` (true when some sources did not answer), `checkedAt` (milliseconds since epoch).
- `checks`: each with `id`, `label`, `status` (`pass`, `warn`, `fail` or `unknown`), `detail` and `source`.
- `facts`: `buyTaxPct`, `sellTaxPct`, `transferTaxPct`, `honeypot`, `holders`, `top10Pct`, `owner`, `ownerRenounced`, `proxy`, `verifiedSource`, `mintable`, `blacklist`, `pausable`, `lpLockedPct`, `creator`, `creatorPct`, `simulation`.
- `sources`: links to the explorer and third-party pages behind the report.

### 3. Verify and report

1. Lead with the verdict in plain words, then the two or three checks that decide it, each with its source.
2. Quote taxes and the top-10 share as numbers. Name the chain and the check time in UTC.
3. `unknown` is not a pass: say so when it matters, for example an unknown sell tax on a new token. If `partial` is true, say some sources did not answer.
4. If the verdict is `avoid`, say so plainly. Never call a token safe to hold or say it will go up.

## Examples

```bash
curl -s "https://api.getchord.xyz/v1/security/token/8453/0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
```

Observed on 2026-12-02 for USDC on Base (a snapshot, not a promise of future output): `verdict: ok`, `score: 98`, sell and round-trip simulation passed, with `warn` on "Owner can mint", "Blacklist", "Pausable" and "Upgradeable code". An `ok` verdict can still carry owner powers; report them.

```text
User request: Is 0x833589fcd6edb6e08f4c7c32d4f71b54bda02913 on Base safe to buy?
Inputs: chain 8453, token address
Expected result: verdict, score, failed and warned checks with sources, taxes, top-10 share, check time in UTC
```

## Limitations

- Nine chains only (the table above). Other chains return an error; do not guess.
- The buy and sell simulation runs only where Chord can route the token. Otherwise tax and honeypot answers come from third-party sources or stay `unknown`.
- A passing report is not
