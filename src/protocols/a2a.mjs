export function buildAgentCard(baseUrl) {
  const normalizedBase = String(baseUrl || 'http://127.0.0.1:4310').replace(/\/+$/, '');
  return {
    name: 'PactBridge Project Coordinator',
    description:
      'Zero-trust multiplayer AI context bridge. Shares structured decisions, ruled-out dead ends, collision leases, and NDA-filtered handoffs across heterogeneous AI agents.',
    url: `${normalizedBase}/a2a`,
    version: '1.0.0',
    protocolVersion: '1.0',
    provider: {
      organization: 'PactBridge',
      url: normalizedBase,
    },
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: true,
    },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['application/json', 'text/markdown'],
    securitySchemes: {
      bearerAuth: {
        type: 'http',
        scheme: 'bearer',
        description: 'Per-actor PactBridge token bound to an NDA trust ring (internal, partner, public).',
      },
    },
    security: [{ bearerAuth: [] }],
    skills: [
      {
        id: 'context_pack',
        name: 'Compile Context Pack',
        description: 'Returns a token-budgeted project brief filtered strictly to the caller NDA ring.',
        tags: ['context', 'memory', 'decisions', 'dead-ends'],
      },
      {
        id: 'project_handoff',
        name: 'Create Project Handoff',
        description: 'Creates a firewall-inspected, audit-chained handoff task for another teammate or AI agent.',
        tags: ['handoff', 'collaboration', 'nda'],
      },
    ],
  };
}

function extractMessageText(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  return parts
    .map((p) => {
      if (typeof p === 'string') return p;
      if (p?.kind === 'text' || p?.type === 'text') return String(p.text ?? '');
      return '';
    })
    .filter(Boolean)
    .join('\n')
    .trim();
}

export function handleA2aRpc(engine, actor, rpcBody) {
  if (!rpcBody || typeof rpcBody !== 'object' || rpcBody.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: rpcBody?.id ?? null,
      error: { code: -32600, message: 'Invalid A2A JSON-RPC Request' },
    };
  }
  const { id = null, method, params = {} } = rpcBody;

  if (method === 'tasks/send' || method === 'message/send') {
    const metadata = params?.metadata && typeof params.metadata === 'object' ? params.metadata : {};
    const skillId = String(metadata.skillId ?? 'project_handoff');
    const text = extractMessageText(params?.message);

    try {
      if (skillId === 'context_pack') {
        const pack = engine.compileContextPack(actor, {
          focusQuery: text || String(metadata.focusQuery ?? ''),
          tokenBudget: metadata.tokenBudget ?? 1200,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            id: `task_ctx_${Date.now()}`,
            status: { state: 'completed', timestamp: new Date().toISOString() },
            artifacts: [
              {
                name: 'context-pack.md',
                parts: [{ kind: 'text', text: pack.markdown }],
              },
            ],
            metadata: { telemetry: pack.telemetry, auditStatus: pack.auditStatus },
          },
        };
      }

      const objective = text || String(metadata.objective ?? '');
      const rawTitle = typeof metadata.title === 'string' ? metadata.title.trim() : '';
      const title = rawTitle || objective.slice(0, 80) || 'A2A Handoff';
      const rawTo = typeof metadata.toActorHandle === 'string' ? metadata.toActorHandle.trim() : '';
      const toActorHandle = rawTo || 'alice';
      const { handoff, firewall } = engine.createHandoff(actor, {
        title,
        objective,
        toActorHandle,
        visibility: metadata.visibility,
        capsuleIds: metadata.capsuleIds ?? [],
        acceptanceCriteria: metadata.acceptanceCriteria ?? [],
        surface: 'a2a.tasks.send',
      });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          id: handoff.id,
          status: { state: 'submitted', timestamp: handoff.createdAt },
          artifacts: [
            {
              name: 'handoff.json',
              parts: [{ kind: 'data', data: { handoff, firewall } }],
            },
          ],
        },
      };
    } catch (e) {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: e.code === 'FIREWALL_BLOCKED' ? -32010 : -32000,
          message: e.message,
          data: { code: e.code ?? 'A2A_ERROR', details: e.details ?? null },
        },
      };
    }
  }

  if (method === 'tasks/get') {
    const taskId = String(params?.id ?? '').trim();
    const handoff = engine.getHandoffById(actor, taskId);
    if (!handoff) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32004, message: `Task "${taskId}" not found or outside NDA ring.` },
      };
    }
    const stateMap = {
      open: 'submitted',
      claimed: 'working',
      completed: 'completed',
      blocked: 'failed',
    };
    return {
      jsonrpc: '2.0',
      id,
      result: {
        id: handoff.id,
        status: { state: stateMap[handoff.status] ?? 'submitted', timestamp: handoff.updatedAt },
        artifacts: [{ name: 'handoff.json', parts: [{ kind: 'data', data: handoff }] }],
      },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Unsupported A2A method: ${method}` },
  };
}
