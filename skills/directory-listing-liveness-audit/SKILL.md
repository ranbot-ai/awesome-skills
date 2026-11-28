---
name: directory-listing-liveness-audit
description: Use when you must confirm a product is really listed on a directory or marketplace, and separate a delisting from an unreachable host, a WAF block or a wrong URL pattern. 
category: AI & Agents
source: antigravity
tags: [api, ai, agent, seo]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/directory-listing-liveness-audit
---


# Directory Listing Liveness Audit

## Overview

A listing check is easy to run and easy to get wrong in both directions. A single curl returns 404 and the product is declared delisted. A search box returns nothing and the directory is declared to have dropped it. A 403 from a bot wall is read as removal. A page returns 200 and the row is declared live, while the row itself is not on that page.

This skill produces a verdict per listing with the evidence that supports it: LIVE, NOT LISTED, DELISTED, UNMEASURABLE. The distinction matters because the four have opposite remedies. A delisting needs a resubmission. An unmeasurable surface needs a different instrument, not a resubmission. A wrong URL pattern needs a corrected probe. Only a live listing with no traffic needs a promotion decision.

The core discipline is that a status code belongs to the endpoint that emitted it. Before any verdict, each failing probe is paired with a control that the same instrument, from the same host, in the same minute, is expected to pass.

## When to Use

- A directory, marketplace, awesome list, or partner gallery is supposed to carry the product and someone asks whether it still does.
- A crawler, analytics or referral report shows zero traffic from a surface that is believed to be live.
- A second-hand report says the product is not listed, or was removed.
- A recurring monitor needs a grading rule that does not flip between DEAD and OK as the network changes.
- More than five listings at once, where per-surface manual checks will be inconsistent.

## Prerequisites

- The exact listing URL for each surface, and the exact product token to search for.
- Read-only network access from one host, so all probes share one egress IP and one instrument.
- `curl` with `-o /dev/null -w` and a browser user agent string.
- The domain of each surface, for an origin reachability check.
- No account, payment or submission happens in this skill. Every step is a read. Resubmission is a separate action.

## How It Works

### 1. Establish the inputs

Collect, per surface: the domain, the listing URL, and one control URL in the same pattern as the listing URL. The control is a different listing on the same site, ideally a well-known product, or the site's own directory index. A control in a different pattern proves nothing about the pattern being probed.

Define the product token before probing. Substring matching produces false positives: searching for "corpus" matched two unrelated companies, while the real identifiers were `corpusiq`, `corpus-iq` and `io.corpusiq`. Write the accepted tokens down and match only those.

If the listing URL comes from a previous note, note its age. A path can be retired while the listing stays live under a new one, and a stale path reads as a delisting.

### 2. Perform the task

Run three probes per surface, in this order, and record the raw code for each.

**Origin check.** Request the site root. A code of 000, or a DNS failure, means the host does not answer. Stop here: no listing verdict can be read from a silent host. Grade the surface UNREACHABLE and say so, because "delisted" and "cannot be measured" lead to different decisions.

**Listing check and control.** Request the listing URL and the control URL with a normal browser user agent, following redirects. Record both codes and the final URL after redirects.

**Presence check.** When the listing URL returns 200, fetch the body and look for the exact token. A 200 with heavy self-references is common on directory pages that render a shell and load rows client side, so a body miss is not proof of absence. When the body has no token and the page is client rendered, either use a browser, or record the surface as UNMEASURABLE rather than NOT LISTED.

### 3. Verify the result

Grade each surface with one of these rules, and quote the codes behind the grade.

- LIVE: listing 200 and the exact token appears in the served body, or the listing 200 renders the row in a browser.
- NOT LISTED: listing 200, body readable, token absent, and the control on the same pattern also 200.
- DELISTED: listing 404 or 410, control 200, origin 200, and the token absent from the site's own search or index.
- UNMEASURABLE: origin silent, or every path on the host refuses the probe (bot wall, 403 to every path including controls), or the page is client rendered and no browser was used.

Then answer the question the audit exists for. A sitemap entry is a discovery aid, never a presence test: one site's sitemaps carried no matching URLs while its two listing pages were 200 with the row present. Search boxes and their JSON endpoints are also partial: an empty result is a statement about the index that served it.

## Examples

```text
User request: Are we still listed on these four directories?
Inputs: 4 listing URLs, tokens ["acme", "acme.io"], 4 controls on the same patterns.
Probe: origin 200 on all four. Listings: 200, 200, 404, 403. Controls: 200, 200, 200, 403.
Expected result:
  d
