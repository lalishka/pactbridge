# PactBridge — Open-Source Architecture & Threat Model

Основано на **Strategy Duel (3 раунда)** и внутреннем эмпирическом исследовании **Colgate SSR (`N=180`, US/Global EN)** (сырые дампы `docs/research/` исключены из публичного MIT-репозитория).

## 1. Почему 100% Free & Open-Source (MIT) — Zero Cloud Lock-In, Zero Per-Seat Tax

1. **Эмпирический сигнал InfoSec (`97/180` возражений):** команды отказываются отправлять контекст кода в облако стороннего стартапа и требуют self-host / нулевую зависимость от вендора.
2. **Честная граница на рынке:** локальные инструменты памяти и координации (`mcp_agent_mail_rust`, `handoff-mcp`, `basic-memory`) уже бесплатны на GitHub. Открыв **весь** стек PactBridge (включая Docker self-host, `409` collision leases, NDA-кольца `internal/partner/public`, маскирование `[INTERNAL_REF]`, временные отзываемые токены и SHA-256 аудит) под **MIT навсегда**, проект работает без тяжёлой поддержки B2B-подписок, SLA и биллинга.
3. **Органический охват и репутация:** инструмент с `0` внешних npm-зависимостей и нулём пейволлов становится флагманской open-source витриной в экосистеме автора (`@laliaolka84`, `mcp.cheapaiapi.com`).

## 2. Позиционирование (по итогам SSR на 180 персонах)

- **Главный вход (`POS3 + POS1`):** защита от коллизий (`409`) и повтора тупиков (`DO NOT RETRY`) между Cursor, Claude Code, Codex и Gemini — плюс авто-захват из Git/PR.
- **Сильное отличие (`POS2`):** NDA-кольца (`internal / partner / public`), маскирование `[INTERNAL_REF]`, Prompt-Injection Firewall и SHA-256 аудит для команд с внешними подрядчиками.

## 3. Модель угроз (OWASP Agentic Top-10)

| Угроза | Защита в PactBridge |
| --- | --- |
| Insecure Inter-Agent Communication | Жёсткая блокировка `INSTRUCTION_OVERRIDE` (EN/RU), `<system>`/`<tool_call>` спуфинга и Unicode-тегов |
| Context Poisoning & Silent Drift | Указатели, `supersedesId`, SHA-256 `audit_chain` |
| Secret & Credential Leakage | Сканер `sk-`, `AIza`, `ghp_`, `AKIA`, `xox*`, PEM, JWT, `.env`; без хранения сырых секретов |
| NDA Cross-Ring Escape | Фильтрация на уровне движка (REST + FTS5 + Context Pack + SSE) + авто-`internalOnly` в `autocapture` |
| Overwrite / Collision | Атомарные временные `leases` (`409 COLLISION_CONFLICT`) |
| Production Hardening | `ALLOW_DEMO_SWITCHER=false`, `AUTO_SEED=false`, `read_only: true` Docker контейнер, per-request CSP nonce + `trusted-types 'none'` |

---

Built by [@laliaolka84](https://x.com/laliaolka84) · More zero-antibot MCP & n8n tools at [mcp.cheapaiapi.com](https://mcp.cheapaiapi.com)
