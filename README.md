# PactBridge

**Stop AI coding agents from overwriting each other's specs and repeating failed spikes — with built-in NDA trust rings and a zero-trust prompt-injection firewall for teams and external contractors.**

**100% Free & Open-Source (MIT).** Zero runtime npm dependencies. Runs on Node.js 22.13+ / 24+ / 26 using built-in `node:sqlite` + FTS5, `node:http`, and `node:crypto`. Speaks **MCP (`stdio` & Streamable HTTP)**, **A2A 1.0**, **REST/SSE**, and **CLI**.

## 30-Second Quickstart

### Option A: Wire into an existing repository

```bash
npx pactbridge setup --dir .
# Or directly from GitHub before npm publishing:
npx github:lalishka/pactbridge setup --dir .
```

This non-destructively:
- Initializes `.pactbridge/pactbridge.db` (SQLite WAL + FTS5) and `tokens.json` (`0600`)
- Merges `pactbridge` into `.cursor/mcp.json` and `.mcp.json` without deleting existing MCP servers
- Installs a non-blocking `.git/hooks/post-commit` auto-capture hook
- Updates `.gitignore` and upserts an idempotent `<!-- PACTBRIDGE:START -->` block in `AGENTS.md`

### Option B: Run the 4-actor demo workspace locally

```bash
git clone https://github.com/lalishka/pactbridge.git
cd pactbridge
npm run seed   # Seeds "FinFlow Checkout v2" (Cursor, Claude Code, Gemini, NDA Codex)
npm start      # Web Workspace: http://127.0.0.1:4310
npm test       # Unit + integration tests (MCP, A2A, SSE, Firewall, Multi-tenant)
```

### Option C: Self-Hosted Docker

```bash
docker compose up -d
# Hardened defaults: ALLOW_DEMO_SWITCHER=false, AUTO_SEED=false, read_only: true
```

## How PactBridge Compares to Existing Open-Source MCP Tools

There are already great free MCP tools for single-developer memory and local worktree coordination. PactBridge fills the gap they leave open: **multiple humans on different laptops plus external NDA contractors sharing one project across different AI tools.**

| Capability | **PactBridge** | `mcp_agent_mail_rust` | `handoff-mcp` | `basic-memory` / `mem0` |
| --- | --- | --- | --- | --- |
| **Primary sweet spot** | 3–15 humans + external NDA contractors across IDEs | Multiple agents run by 1 dev / trusted internal team | Git-worktree task handoffs on 1 machine | Personal / shared notes & semantic recall |
| **File / line-range / glob / domain `409` leases** | Yes (`#L40-L120`, `contracts/*`, `domain:...`) | Advisory file leases | `flock` task locks | No |
| **Zero-effort Git / diff auto-capture (`dead_end` + `#Lstart-Lend`)** | Yes (`post-commit` hook + `pact_auto_capture`) | Manual / agent messages | Manual handoff calls | Mostly manual / session ingestion |
| **Contractor NDA Trust Rings (`internal > partner > public`) & `[INTERNAL_REF]` masking** | Yes (REST, FTS5, Context Pack & SSE) | No | No | No |
| **OWASP Agentic Prompt-Injection & Secret Firewall on writes** | Yes (EN/RU overrides, role spoofing, Unicode tags, `.env`/keys) | No | No | No |
| **Expiring & instant-revocable guest tokens (drops SSE + releases leases)** | Yes (`ttlDays` + instant `revoke`) | No | No | No |
| **SHA-256 tamper-evident audit chain & zero-lock-in JSON export** | Yes (`verify` + `export`) | Git/SQLite trail | `.handoff/` files | Markdown / DB export |
| **Runtime dependencies** | **0** (pure Node.js stdlib + `node:sqlite`) | Rust binary + SQLite/Git | Node + `flock` / `.handoff` | Python / vector DB / cloud API |

### When NOT to use PactBridge

- **Solo developer using 1 IDE on 1 repo:** a plain `AGENTS.md` + Git is free and already enough.
- **Solo developer orchestrating parallel local `git worktree` agents:** `mcp_agent_mail_rust` or `handoff-mcp` are lightweight and purpose-built for that.
- **Personal second-brain markdown notes:** `basic-memory` shines for personal knowledge graphs.

Use **PactBridge** when parallel agents across *different teammates* collide on shared contracts, dead-end spikes get repeated across Cursor/Claude/Codex/Gemini, or external contractors need scoped context without leaking `internal/` paths or secrets.

## Key Capabilities

- **Collision Leases (`409 COLLISION_CONFLICT`)** — Atomic TTL leases over file paths, line ranges (`contracts/checkout-v2.openapi.yaml#L40-L120`), globs, and domains prevent agents from silently overwriting concurrent work.
- **Context Pack & Dead-End Shield** — Structured `decision`, `dead_end`, `contract`, `constraint`, and `note` capsules with `supersedesId` and FTS5 BM25 ranking compress context to a target token budget (~98% smaller than 40k-token chat transcripts).
- **Zero-Effort Auto-Capture** — Extracts capsules and `#Lstart-Lend` pointers from Git commits, PR descriptions, unified diffs, and Conventional Commits; automatically flags `internal/`, `secrets/`, and `.env` paths as `internalOnly: true`.
- **Engineering ROI Telemetry** — Tracks dead ends shielded, `409` conflicts prevented, firewall blocks/redactions, NDA pointers masked, and tokens saved per sync.
- **Zero-Trust Security** — Two-stage payload firewall (prompt injections, `<system>`/`<tool_call>` spoofing, zero-width/Unicode tag steganography, markdown exfiltration, API keys/JWT/PEM/`.env`), per-request CSP nonce + `trusted-types 'none'`, and Fetch Metadata isolation.

## Interfaces Reference

### MCP (`bin/pact-mcp.mjs` stdio & `POST /mcp` Streamable HTTP)

Protocol versions: `2025-06-18` and `2024-11-05`.

- **9 Tools:** `pact_get_context_pack`, `pact_publish_capsule`, `pact_search_memory`, `pact_claim_lease`, `pact_release_lease`, `pact_create_handoff`, `pact_update_handoff`, `pact_verify_audit_chain`, `pact_auto_capture`
- **7 Resources:** `pact://brief`, `pact://decisions`, `pact://dead-ends`, `pact://leases`, `pact://handoffs`, `pact://audit-status`, `pact://roi-receipt`

### A2A 1.0

- `GET /.well-known/agent-card.json` — Agent Card discovery
- `POST /a2a` — Bearer-authenticated `tasks/send` and `tasks/get`

### CLI (`pact <command>`)

`setup`, `init`, `status`, `brief`, `decide`, `deadend`, `lock`, `unlock`, `handoff`, `verify`, `receipt`, `capture`, `install-hook`, `invite`, `revoke`, `export`, `mcp-config`

### Multi-Workspace & Governance API

- `POST /api/tenants/register` — Provision an isolated multi-agent workspace (unlimited seats, no expiration)
- `POST /api/actors/invite` — Issue internal or expiring `partner`/`public` NDA guest tokens (`ttlDays`)
- `POST /api/actors/:id/revoke` — Instantly revoke a token, terminate live SSE streams, and release active leases
- `GET /api/roi-receipt` — Live engineering telemetry (shielded dead ends, `409` collisions prevented, firewall blocks, tokens saved)
- `GET /api/export` — Zero-lock-in portable JSON bundle with SHA-256 audit verification status

## 100% Free & Open-Source (MIT) — Zero Cloud Lock-In, Zero Per-Seat Tax

Every single feature in PactBridge is free forever under MIT: local CLI & `stdio` MCP, Docker self-hosting, multi-user HTTP MCP / A2A / SSE, `409` collision leases, NDA trust rings (`internal > partner > public`), `[INTERNAL_REF]` masking, expiring & revocable contractor tokens, OWASP prompt-injection firewall, and SHA-256 audit export. No paid tiers, no trials, no seat limits, and no vendor cloud data custody.

See [docs/STARTUP_PLAYBOOK.md](docs/STARTUP_PLAYBOOK.md) for the threat model and research context.

## License

MIT — see [LICENSE](LICENSE).

---

Built by [@laliaolka84](https://x.com/laliaolka84) · More zero-antibot MCP & n8n tools at [mcp.cheapaiapi.com](https://mcp.cheapaiapi.com)
