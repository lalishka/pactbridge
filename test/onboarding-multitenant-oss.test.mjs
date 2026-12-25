import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPactServer } from '../src/server.mjs';
import { runProjectSetup } from '../src/core/setup.mjs';

async function startOssServer() {
  const dir = mkdtempSync(join(tmpdir(), 'pactbridge-oss-test-'));
  const dbPath = join(dir, 'oss.db');
  const { server, engine, db } = createPactServer({
    dbPath,
    autoSeed: false,
    allowDemoSwitcher: false,
    writeTokenFile: false,
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    db.close();
    rmSync(dir, { recursive: true, force: true });
  };
  return { baseUrl, db, engine, dir, close };
}

test('runProjectSetup merges existing MCP configs non-destructively, installs git hook, and is idempotent', () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'pactbridge-setup-repo-'));
  try {
    mkdirSync(join(repoDir, '.git'), { recursive: true });
    mkdirSync(join(repoDir, '.cursor'), { recursive: true });
    writeFileSync(
      join(repoDir, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { existingTool: { command: 'echo', args: ['hi'] } } }, null, 2)
    );
    writeFileSync(join(repoDir, 'AGENTS.md'), '# Existing Rules\nKeep tests green.\n');

    const first = runProjectSetup({ targetDir: repoDir, projectName: 'Demo Repo', actorHandle: 'dev' });
    assert.ok(existsSync(first.dbPath));
    assert.ok(existsSync(join(repoDir, '.git', 'hooks', 'post-commit')));

    const cursorJson = JSON.parse(readFileSync(join(repoDir, '.cursor', 'mcp.json'), 'utf8'));
    assert.ok(cursorJson.mcpServers.existingTool, 'Existing MCP entry must be preserved');
    assert.ok(cursorJson.mcpServers.pactbridge, 'PactBridge MCP entry must be added');

    const second = runProjectSetup({ targetDir: repoDir, projectName: 'Demo Repo', actorHandle: 'dev' });
    assert.equal(second.project.id, first.project.id);
    const agentsText = readFileSync(join(repoDir, 'AGENTS.md'), 'utf8');
    assert.equal(agentsText.split('<!-- PACTBRIDGE:START -->').length - 1, 1, 'AGENTS.md block must stay idempotent');
    assert.ok(agentsText.includes('Keep tests green.'));
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});

test('multi-tenant isolation, unlimited free MIT seats, token TTL/Revoke with SSE drop, and no paywall expiration', async () => {
  const ctx = await startOssServer();
  const guestSseCtrl = new AbortController();
  try {
    const tenantA = await fetch(`${ctx.baseUrl}/api/tenants/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'Alpha Payments', ownerHandle: 'alice' }),
    }).then((r) => r.json());
    const tenantB = await fetch(`${ctx.baseUrl}/api/tenants/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'Beta Logistics', ownerHandle: 'bella' }),
    }).then((r) => r.json());

    assert.equal(tenantA.project.plan_tier, 'oss_mit');
    assert.equal(tenantA.project.billing_status, 'free');
    assert.equal(tenantA.project.trial_ends_at, null);
    assert.equal(tenantA.project.seat_limit, 0);

    // Tenant A publishes a capsule
    const pubA = await fetch(`${ctx.baseUrl}/api/capsules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tenantA.token}` },
      body: JSON.stringify({ kind: 'dead_end', visibility: 'partner', title: 'AlphaSecretDeadEnd', summary: 'Do not retry Alpha spike.' }),
    });
    assert.equal(pubA.status, 201);

    // Tenant B cannot see Tenant A's capsule via REST or FTS5 search
    const bCaps = await fetch(`${ctx.baseUrl}/api/capsules?search=AlphaSecretDeadEnd`, {
      headers: { Authorization: `Bearer ${tenantB.token}` },
    }).then((r) => r.json());
    assert.equal(bCaps.capsules.length, 0);

    // Unlimited internal team seats (> 10) work with zero seat caps
    for (let i = 1; i <= 10; i++) {
      const seatRes = await fetch(`${ctx.baseUrl}/api/actors/invite`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tenantA.token}` },
        body: JSON.stringify({ handle: `dev_${i}`, trustTier: 'internal' }),
      });
      assert.equal(seatRes.status, 201);
    }

    // Invite temporary NDA guest with 7-day TTL
    const inv = await fetch(`${ctx.baseUrl}/api/actors/invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tenantA.token}` },
      body: JSON.stringify({ handle: 'guest_viktor', trustTier: 'partner', ttlDays: 7 }),
    }).then((r) => r.json());
    assert.ok(inv.actor.expires_at);
    assert.ok(inv.token.startsWith('pb_'));

    // Guest connects SSE and claims a lease
    const guestSse = await fetch(`${ctx.baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${inv.token}` },
      signal: guestSseCtrl.signal,
    });
    assert.equal(guestSse.status, 200);
    const reader = guestSse.body.getReader();
    const decoder = new TextDecoder();
    let sseData = '';
    const pump = (async () => {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          sseData += decoder.decode(value, { stream: true });
        }
      } catch {
        // closed
      }
    })();

    const guestLease = await fetch(`${ctx.baseUrl}/api/leases`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${inv.token}` },
      body: JSON.stringify({ scope: 'src/guest.js', intent: 'Temporary contractor work', visibility: 'partner' }),
    });
    assert.equal(guestLease.status, 201);

    // Instant Revoke drops guest SSE, releases guest lease, and invalidates token
    const revRes = await fetch(`${ctx.baseUrl}/api/actors/${inv.actor.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tenantA.token}` },
    });
    assert.equal(revRes.status, 200);
    await new Promise((r) => setTimeout(r, 80));
    guestSseCtrl.abort();
    await pump;
    assert.ok(sseData.includes('event: revoked'), 'SSE stream should emit revoked event before closing');

    const denied = await fetch(`${ctx.baseUrl}/api/workspace`, {
      headers: { Authorization: `Bearer ${inv.token}` },
    });
    assert.equal(denied.status, 401);

    const activeLeases = await fetch(`${ctx.baseUrl}/api/leases`, {
      headers: { Authorization: `Bearer ${tenantA.token}` },
    }).then((r) => r.json());
    assert.equal(activeLeases.leases.length, 0, 'Revoking actor must release active leases');

    // Even if an older DB row has a past trial_ends_at, writes stay unlocked under MIT
    ctx.db.prepare('UPDATE projects SET trial_ends_at = ? WHERE id = ?').run('2020-01-01T00:00:00.000Z', tenantA.project.id);
    const stillAllowed = await fetch(`${ctx.baseUrl}/api/capsules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tenantA.token}` },
      body: JSON.stringify({ kind: 'note', visibility: 'partner', title: 'Always Open MIT', summary: 'Zero expiration or paywall.' }),
    });
    assert.equal(stillAllowed.status, 201);
  } finally {
    guestSseCtrl.abort();
    await ctx.close();
  }
});

test('export, pure MIT workspace CSP/copy, author links, and removed landing/billing endpoints return 404', async () => {
  const ctx = await startOssServer();
  try {
    const reg = await fetch(`${ctx.baseUrl}/api/tenants/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'Gamma Studio', ownerHandle: 'owner' }),
    }).then((r) => r.json());

    // Removed billing endpoints return 404
    const removedCheckout = await fetch(`${ctx.baseUrl}/api/billing/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${reg.token}` },
      body: JSON.stringify({}),
    });
    assert.equal(removedCheckout.status, 404);

    // Zero-lock-in portable JSON export
    const exportRes = await fetch(`${ctx.baseUrl}/api/export`, {
      headers: { Authorization: `Bearer ${reg.token}` },
    });
    assert.equal(exportRes.status, 200);
    const exported = await exportRes.json();
    assert.equal(exported.project.slug, reg.project.slug);
    assert.equal(exported.auditStatus.intact, true);

    // Removed landing route returns 404
    const removedLanding = await fetch(`${ctx.baseUrl}/landing`);
    assert.equal(removedLanding.status, 404);

    // Workspace root serves strict CSP nonce + trusted-types 'none', MIT messaging, author links, zero prices
    const rootRes = await fetch(`${ctx.baseUrl}/`);
    assert.equal(rootRes.status, 200);
    const rootCsp = rootRes.headers.get('content-security-policy') || '';
    assert.ok(rootCsp.includes("trusted-types 'none'"));
    const rootHtml = await rootRes.text();
    assert.ok(!rootHtml.includes('__CSP_NONCE__'));
    assert.ok(rootHtml.includes('100% Free &amp; Open-Source (MIT) — Zero Cloud Lock-In, Zero Per-Seat Tax'));
    assert.ok(rootHtml.includes('https://x.com/laliaolka84'));
    assert.ok(rootHtml.includes('https://mcp.cheapaiapi.com'));
    for (const price of ['$39', '$49', '$149', '$349']) {
      assert.ok(!rootHtml.includes(price), `Unexpected price ${price} in /`);
    }
  } finally {
    await ctx.close();
  }
});
