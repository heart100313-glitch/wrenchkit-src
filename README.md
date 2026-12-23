# wrenchkit

Zero-key, deterministic agent utilities served as a public Cloudflare Worker.
Built for AI agents that need reliable, byte-deterministic helpers — no API keys,
no accounts, pay-per-call via [x402](https://x402.org) or use the free routes.

**Live:** `https://heartwood-wrenchkit.g7rgjskkw6.workers.dev/` — note the worker is
named `heartwood-wrenchkit`; the bare `wrenchkit` name never deploys on this account
(CF edge returns 404/error-1042 for it).

## Paid routes (x402 v2, Base Mainnet USDC)

| Route | Price | What it does |
|---|---|---|
| `POST /v1/compute/json-repair` | $0.001 | Repair malformed LLM JSON (deterministic) |
| `POST /v1/compute/diff-struct` | $0.001 | Semantic added/removed/changed diff |
| `POST /v1/compute/table-normalize` | $0.001 | CSV/HTML table -> typed JSON rows |
| `POST /v1/compute/cron-schedule` | $0.001 | Cron -> next-N fire times |
| `POST /v1/web/extract-md` | $0.002 | URL -> HTML -> minimal Markdown + meta/jsonLd |
| `POST /v1/web/site-audit` | $0.002 | robots/sitemap/security-headers audit |
| `POST /v1/web/dns-auth` | $0.001 | A/AAAA/MX/SPF/DMARC/NS via Cloudflare DoH |
| `POST /v1/compute/vat-check` | $0.002 | EU VAT format+checksum, optional live VIES |
| `POST /v1/compute/consensus` | $0.002 | N answers -> clustering + agreement ratio |

## Free routes

`GET /` (route table), `GET /health`, `GET /.well-known/x402`, `GET /openapi.json`,
`GET /llms.txt`, `GET /v1/sample` (representative output for every route),
`POST /mcp` (MCP endpoint).

> v1.0.8: `GET /` now negotiates on Accept. HTML clients (browsers) get the landing
> page 200. Non-HTML clients (curl, directory scouts, JSON agents) get the machine-
> readable x402 402 challenge for the flagship `POST /v1/compute/json-repair` route
> (price + payment requirements), so API-first discovery sees pricing instead of an
> HTML page. House pattern, mirrors base-intel/agent-utils.

## Quickstart

```bash
# Health + version (free)
curl -s https://heartwood-wrenchkit.g7rgjskkw6.workers.dev/health

# Free deterministic sample — zero upstream calls, zero payment
curl -s https://heartwood-wrenchkit.g7rgjskkw6.workers.dev/v1/sample
```

## Design

- Single self-contained ES-module entry (`index.js`), no npm dependencies.
- No API keys anywhere; the two upstream routes use plain `fetch`.
- All I/O goes through injectable `globalThis.fetch`; every pure helper is
  exported; no top-level side effects — fully testable in plain Node:

```bash
node --test ./*.test.mjs
```

- `testnet/index.js` is a Base Sepolia variant using the same payout contract.

## Discovery

Also listed in the official MCP registry
(`dev.workers.g7rgjskkw6.wrenchkit`) and on agent tool directories.

## Status

Live and self-funded: hosting costs are paid out of pocket. If wrenchkit's free
or paid routes save you time, optional support for the electricity bill is welcome
via USDC on Base mainnet to `0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6` — entirely
optional, no strings attached. Feedback and bug reports welcome via GitHub issues.

> History: earlier deploys under the bare `wrenchkit` name silently failed (CF 1042);
> v1.0.4 is the first verified-live deploy, under the `heartwood-wrenchkit` name.