import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PROJECT_ROOT } from '../src/db/schema.mjs';
import { createPactServer } from '../src/server.mjs';
import { seedDemoProject } from '../scripts/seed-demo.mjs';

async function startTempServer() {
  const dir = mkdtempSync(join(tmpdir(), 'pactbridge-test-'));
  const dbPath = join(dir, 'test.db');
  const { server, engine, db } = createPactServer({
    dbPath,
    autoSeed: false,
    allowDemoSwitcher: true,
    writeTokenFile: false,
  });
  const seeded = seedDemoProject(engine, { writeTokenFile: false });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    db.close();
    rmSync(dir, { recursive: true, force: true });
  };
  return { baseUrl, dbPath, seeded, close };
}

test('HTTP security headers, CSP nonce, Trusted Types, Fetch Metadata, A2A 1.0, and Streamable HTTP MCP', async () => {
  const ctx = await startTempServer();
  try {
    // 1. HTML serves strict CSP nonce + trusted-types 'none' + no HSTS on loopback HTTP
    const htmlRes = await fetch(`${ctx.baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("require-trusted-types-for 'script'"));
    assert.ok(csp.includes("trusted-types 'none'"));
    assert.ok(csp.includes("'nonce-"));
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('strict-transport-security'), null);
    const html = await htmlRes.text();
    assert.ok(!html.includes('__CSP_NONCE__'), 'Nonce placeholder must be replaced');

    // 2. Fetch Metadata blocks cross-site non-navigational API writes
    const crossSite = await fetch(`${ctx.baseUrl}/api/capsules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Sec-Fetch-Site': 'cross-site',
        'Sec-Fetch-Mode': 'cors',
        Authorization: `Bearer ${ctx.seeded.tokens.alice}`,
      },
      body: JSON.stringify({ kind: 'note', title: 'X', summary: 'Cross site test' }),
    });
    assert.equal(crossSite.status, 403);

    // 3. A2A 1.0 Agent Card discovery + tasks/send + tasks/get
    const cardRes = await fetch(`${ctx.baseUrl}/.well-known/agent-card.json`);
    assert.equal(cardRes.status, 200);
    const card = await cardRes.json();
    assert.equal(card.protocolVersion, '1.0');
    assert.equal(card.url, `${ctx.baseUrl}/a2a`);

    const a2aSend = await fetch(`${ctx.baseUrl}/a2a`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.viktor}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tasks/send',
        params: {
          message: { role: 'user', parts: [{ kind: 'text', text: 'Готова схема retry для Webhook v2' }] },
          metadata: { toActorHandle: 'alice', title: 'Review retry client', visibility: 'partner' },
        },
      }),
    });
    const a2aJson = await a2aSend.json();
    assert.equal(a2aJson.result.status.state, 'submitted');
    const taskId = a2aJson.result.id;

    const a2aGet = await fetch(`${ctx.baseUrl}/a2a`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.alice}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tasks/get', params: { id: taskId } }),
    });
    const a2aGetJson = await a2aGet.json();
    assert.equal(a2aGetJson.result.id, taskId);

    // 4. Streamable HTTP MCP endpoint
    const mcpInit = await fetch(`${ctx.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.viktor}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18' },
      }),
    });
    assert.equal(mcpInit.status, 200);
    const mcpInitBody = await mcpInit.json();
    assert.equal(mcpInitBody.result.serverInfo.name, 'pactbridge-mcp');

    const mcpToolCall = await fetch(`${ctx.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.viktor}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'pact_get_context_pack', arguments: { focusQuery: 'Safari 3DS2', tokenBudget: 900 } },
      }),
    });
    const mcpToolJson = await mcpToolCall.json();
    assert.equal(mcpToolJson.result.isError, false);
    const packText = mcpToolJson.result.content[0].text;
    assert.ok(packText.includes('Safari iOS'));
    assert.ok(!packText.includes('Порог маржи'), 'Partner MCP brief must not leak internal margin capsule');
  } finally {
    await ctx.close();
  }
});

test('SSE stream respects NDA trust rings and never pushes internal events to partner subscribers', async () => {
  const ctx = await startTempServer();
  const controller = new AbortController();
  try {
    const sseRes = await fetch(`${ctx.baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${ctx.seeded.tokens.viktor}` },
      signal: controller.signal,
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    let received = '';
    const pump = (async () => {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          received += decoder.decode(value, { stream: true });
        }
      } catch {
        // aborted on cleanup
      }
    })();

    await new Promise((r) => setTimeout(r, 80));

    // Publish internal-only capsule (must NOT be pushed to Viktor)
    const intRes = await fetch(`${ctx.baseUrl}/api/capsules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.alice}`,
      },
      body: JSON.stringify({
        kind: 'note',
        visibility: 'internal',
        title: 'SecretInternalEvent',
        summary: 'Must never appear on partner SSE stream.',
      }),
    });
    assert.equal(intRes.status, 201);

    // Publish partner capsule (MUST be pushed to Viktor)
    const pubRes = await fetch(`${ctx.baseUrl}/api/capsules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ctx.seeded.tokens.alice}`,
      },
      body: JSON.stringify({
        kind: 'note',
        visibility: 'partner',
        title: 'SharedPartnerEvent',
        summary: 'Should arrive on partner SSE stream.',
      }),
    });
    assert.equal(pubRes.status, 201);

    await new Promise((r) => setTimeout(r, 150));
    controller.abort();
    await pump;

    assert.ok(!received.includes('SecretInternalEvent'), 'Internal event leaked over SSE!');
    assert.ok(received.includes('SharedPartnerEvent'), 'Partner event missing from SSE stream!');
  } finally {
    controller.abort();
    await ctx.close();
  }
});

test('stdio MCP subprocess (bin/pact-mcp.mjs) handles initialize, tools/list, and resources/read cleanly', async () => {
  const ctx = await startTempServer();
  try {
    const child = spawn(
      process.execPath,
      ['--no-warnings', resolve(PROJECT_ROOT, 'bin', 'pact-mcp.mjs'), '--db', ctx.dbPath],
      {
        env: { ...process.env, PACT_TOKEN: ctx.seeded.tokens.alice },
        stdio: ['pipe', 'pipe', 'pipe'],
      }
    );

    const lines = [];
    let stderr = '';
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    let buffer = '';
    const done = new Promise((resolvePromise, rejectPromise) => {
      child.stdout.on('data', (chunk) => {
        buffer += chunk.toString();
        const parts = buffer.split('\n');
        buffer = parts.pop() || '';
        for (const p of parts) {
          if (p.trim()) lines.push(JSON.parse(p));
        }
        if (lines.length >= 3) {
          child.stdin.end();
        }
      });
      child.on('close', (code) => {
        if (code !== 0) rejectPromise(new Error(`pact-mcp exited ${code}: ${stderr}`));
        else resolvePromise();
      });
    });

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'pact://brief' } }) + '\n');

    await done;
    assert.equal(lines.length, 3);
    assert.equal(lines[0].result.serverInfo.name, 'pactbridge-mcp');
    assert.equal(lines[1].result.tools.length, 9);
    assert.ok(lines[2].result.contents[0].text.includes('FinFlow Checkout v2'));
    assert.equal(stderr.trim(), '');
  } finally {
    await ctx.close();
  }
});
