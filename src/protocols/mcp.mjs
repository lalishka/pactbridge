const SUPPORTED_VERSIONS = ['2025-06-18', '2024-11-05'];

export const MCP_TOOLS = [
  {
    name: 'pact_get_context_pack',
    description: 'Собрать компактный token-budgeted Context Pack (решения, тупики, контракты, активные locks и эстафеты) в пределах NDA-кольца вызывающего участника.',
    inputSchema: {
      type: 'object',
      properties: {
        focusQuery: { type: 'string', description: 'Тема или файл для BM25-ранжирования.' },
        tokenBudget: { type: 'integer', minimum: 200, maximum: 6000, default: 1200 },
      },
    },
  },
  {
    name: 'pact_publish_capsule',
    description: 'Опубликовать структурированную капсулу (decision, dead_end, contract, constraint, note) с проверкой Zero-Trust Firewall и SHA-256 аудитом.',
    inputSchema: {
      type: 'object',
      required: ['kind', 'title', 'summary'],
      properties: {
        kind: { type: 'string', enum: ['decision', 'dead_end', 'contract', 'constraint', 'note'] },
        title: { type: 'string' },
        summary: { type: 'string' },
        rationale: { type: 'string' },
        visibility: { type: 'string', enum: ['internal', 'partner', 'public'] },
        tags: { type: 'array', items: { type: 'string' } },
        pointers: {
          type: 'array',
          items: {
            type: 'object',
            required: ['uri'],
            properties: {
              uri: { type: 'string' },
              startLine: { type: 'integer' },
              endLine: { type: 'integer' },
              label: { type: 'string' },
              internalOnly: { type: 'boolean' },
            },
          },
        },
        supersedesId: { type: 'string' },
        redactSecrets: { type: 'boolean' },
      },
    },
  },
  {
    name: 'pact_search_memory',
    description: 'Полнотекстовый FTS5 BM25 поиск по решениям, контрактам и тупикам проекта.',
    inputSchema: {
      type: 'object',
      required: ['query'],
      properties: {
        query: { type: 'string' },
        kind: { type: 'string', enum: ['decision', 'dead_end', 'contract', 'constraint', 'note'] },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 20 },
      },
    },
  },
  {
    name: 'pact_claim_lease',
    description: 'Захватить временную блокировку файла/диапазона строк/glob/домена, чтобы исключить перезапись другим ИИ-агентом.',
    inputSchema: {
      type: 'object',
      required: ['scope', 'intent'],
      properties: {
        scope: { type: 'string', description: 'Например: contracts/checkout-v2.openapi.yaml#L40-L120 или domain:checkout-copy-eu' },
        intent: { type: 'string' },
        ttlMinutes: { type: 'integer', minimum: 1, maximum: 480, default: 30 },
        visibility: { type: 'string', enum: ['internal', 'partner', 'public'] },
      },
    },
  },
  {
    name: 'pact_release_lease',
    description: 'Снять активную блокировку по leaseId.',
    inputSchema: {
      type: 'object',
      required: ['leaseId'],
      properties: {
        leaseId: { type: 'string' },
      },
    },
  },
  {
    name: 'pact_create_handoff',
    description: 'Передать задачу (handoff) другому участнику или его ИИ-инструменту со ссылками на капсулы и критериями приёмки.',
    inputSchema: {
      type: 'object',
      required: ['toActorHandle', 'title', 'objective'],
      properties: {
        toActorHandle: { type: 'string' },
        title: { type: 'string' },
        objective: { type: 'string' },
        visibility: { type: 'string', enum: ['internal', 'partner', 'public'] },
        capsuleIds: { type: 'array', items: { type: 'string' } },
        acceptanceCriteria: { type: 'array', items: { type: 'string' } },
        pointers: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'pact_update_handoff',
    description: 'Обновить статус эстафеты (claimed, completed, blocked).',
    inputSchema: {
      type: 'object',
      required: ['handoffId', 'status'],
      properties: {
        handoffId: { type: 'string' },
        status: { type: 'string', enum: ['open', 'claimed', 'completed', 'blocked'] },
        resolutionNote: { type: 'string' },
      },
    },
  },
  {
    name: 'pact_verify_audit_chain',
    description: 'Проверить криптографическую целостность SHA-256 цепочки аудита проекта.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'pact_auto_capture',
    description: 'Автоматически извлечь decision/dead_end/contract/constraint капсулы и указатели строк из текста коммита, PR или git diff.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        text: { type: 'string' },
        diffText: { type: 'string' },
        changedFiles: { type: 'array', items: { type: 'string' } },
        visibility: { type: 'string', enum: ['internal', 'partner', 'public'] },
        commit: { type: 'boolean', default: true },
        redactSecrets: { type: 'boolean', default: true },
      },
    },
  },
];

export const MCP_RESOURCES = [
  { uri: 'pact://brief', name: 'Context Pack Brief', mimeType: 'text/markdown', description: 'Компактная сводка проекта для текущего участника.' },
  { uri: 'pact://decisions', name: 'Active Decisions', mimeType: 'application/json', description: 'Активные решения (ADR).' },
  { uri: 'pact://dead-ends', name: 'Ruled-Out Dead Ends', mimeType: 'application/json', description: 'Тупиковые подходы, которые нельзя повторять.' },
  { uri: 'pact://leases', name: 'Active Collision Leases', mimeType: 'application/json', description: 'Активные блокировки файлов, диапазонов и доменов.' },
  { uri: 'pact://handoffs', name: 'Project Handoffs', mimeType: 'application/json', description: 'Эстафеты между людьми и ИИ-агентами.' },
  { uri: 'pact://audit-status', name: 'Audit Chain Status', mimeType: 'application/json', description: 'Статус целостности SHA-256 цепочки аудита.' },
  { uri: 'pact://roi-receipt', name: 'Engineering ROI Telemetry', mimeType: 'application/json', description: 'Инженерная сводка экономии (тупики, коллизии, утечки, экономия токенов).' },
];

function ok(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function err(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: '2.0', id, error };
}

function toolResult(payload, isError = false) {
  return {
    content: [
      {
        type: 'text',
        text: typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2),
      },
    ],
    isError,
  };
}

function handleSingle(engine, actor, msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return err(msg?.id ?? null, -32600, 'Invalid Request');
  }
  const hasId = Object.hasOwn(msg, 'id');
  const { id, method, params = {} } = msg;

  // Notifications have no id and produce no response frame
  if (!hasId) {
    return null;
  }

  try {
    if (method === 'initialize') {
      const requested = String(params?.protocolVersion ?? '');
      const protocolVersion = SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0];
      return ok(id, {
        protocolVersion,
        capabilities: {
          tools: {},
          resources: {},
        },
        serverInfo: {
          name: 'pactbridge-mcp',
          version: '1.0.0',
        },
      });
    }

    if (method === 'ping') {
      return ok(id, {});
    }

    if (method === 'tools/list') {
      return ok(id, { tools: MCP_TOOLS });
    }

    if (method === 'tools/call') {
      const name = String(params?.name ?? '');
      const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      try {
        switch (name) {
          case 'pact_get_context_pack': {
            const pack = engine.compileContextPack(actor, {
              focusQuery: args.focusQuery ?? '',
              tokenBudget: args.tokenBudget ?? 1200,
            });
            return ok(id, toolResult(pack, false));
          }
          case 'pact_publish_capsule': {
            const { surface: _s, createdAt: _c, ...safeArgs } = args;
            const result = engine.publishCapsule(actor, { ...safeArgs, surface: 'mcp.tools.call' });
            return ok(id, toolResult(result, false));
          }
          case 'pact_search_memory': {
            const results = engine.listCapsules(actor, {
              search: args.query ?? '',
              kind: args.kind ?? '',
              status: 'active',
              limit: args.limit ?? 20,
            });
            return ok(id, toolResult({ count: results.length, results }, false));
          }
          case 'pact_claim_lease': {
            const { surface: _s, createdAt: _c, ...safeArgs } = args;
            const result = engine.claimLease(actor, { ...safeArgs, surface: 'mcp.tools.call' });
            return ok(id, toolResult(result, !result.ok));
          }
          case 'pact_release_lease': {
            const result = engine.releaseLease(actor, args.leaseId);
            return ok(id, toolResult(result, false));
          }
          case 'pact_create_handoff': {
            const { surface: _s, createdAt: _c, ...safeArgs } = args;
            const result = engine.createHandoff(actor, { ...safeArgs, surface: 'mcp.tools.call' });
            return ok(id, toolResult(result, false));
          }
          case 'pact_update_handoff': {
            const handoff = engine.updateHandoff(actor, args.handoffId, {
              status: args.status,
              resolutionNote: args.resolutionNote ?? '',
            });
            return ok(id, toolResult({ handoff }, false));
          }
          case 'pact_verify_audit_chain': {
            const audit = engine.verifyAuditChain(actor.project_id);
            return ok(id, toolResult(audit, !audit.intact));
          }
          case 'pact_auto_capture': {
            const { surface: _s, ...safeArgs } = args;
            const result = engine.autoCapture(actor, { ...safeArgs, surface: 'mcp.autocapture' });
            return ok(id, toolResult(result, false));
          }
          default:
            return err(id, -32601, `Unknown tool: ${name}`);
        }
      } catch (toolErr) {
        return ok(
          id,
          toolResult(
            {
              error: toolErr.message,
              code: toolErr.code ?? 'TOOL_ERROR',
              details: toolErr.details ?? null,
            },
            true
          )
        );
      }
    }

    if (method === 'resources/list') {
      return ok(id, { resources: MCP_RESOURCES });
    }

    if (method === 'resources/read') {
      const uri = String(params?.uri ?? '');
      switch (uri) {
        case 'pact://brief': {
          const pack = engine.compileContextPack(actor, { tokenBudget: 1200 });
          return ok(id, { contents: [{ uri, mimeType: 'text/markdown', text: pack.markdown }] });
        }
        case 'pact://decisions': {
          const rows = engine.listCapsules(actor, { kind: 'decision', status: 'active' });
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(rows, null, 2) }] });
        }
        case 'pact://dead-ends': {
          const rows = engine.listCapsules(actor, { kind: 'dead_end', status: 'active' });
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(rows, null, 2) }] });
        }
        case 'pact://leases': {
          const rows = engine.listLeases(actor);
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(rows, null, 2) }] });
        }
        case 'pact://handoffs': {
          const rows = engine.listHandoffs(actor);
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(rows, null, 2) }] });
        }
        case 'pact://audit-status': {
          const status = engine.verifyAuditChain(actor.project_id);
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(status, null, 2) }] });
        }
        case 'pact://roi-receipt': {
          const receipt = engine.getRoiReceipt(actor);
          return ok(id, { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(receipt, null, 2) }] });
        }
        default:
          return err(id, -32002, `Resource not found: ${uri}`);
      }
    }

    return err(id, -32601, `Method not found: ${method}`);
  } catch (unexpected) {
    return err(id, -32603, unexpected.message || 'Internal error');
  }
}

export function handleMcpRpc(engine, actor, payload) {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return err(null, -32600, 'Invalid Request');
    }
    const out = payload.map((item) => handleSingle(engine, actor, item)).filter(Boolean);
    return out.length > 0 ? out : null;
  }
  return handleSingle(engine, actor, payload);
}
