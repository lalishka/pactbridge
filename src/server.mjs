import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DEFAULT_DB_PATH, PROJECT_ROOT, openDatabase } from './db/schema.mjs';
import { PactBridgeEngine, PactError } from './core/engine.mjs';
import { canAccessVisibility, inspectPayload } from './security/firewall.mjs';
import { handleMcpRpc } from './protocols/mcp.mjs';
import { buildAgentCard, handleA2aRpc } from './protocols/a2a.mjs';
import { seedDemoProject } from '../scripts/seed-demo.mjs';

const PUBLIC_DIR = resolve(PROJECT_ROOT, 'public');
const MAX_BODY_BYTES = 256 * 1024;
const MAX_DRAIN_BYTES = 4 * 1024 * 1024;

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

function isLoopback(remoteAddress = '') {
  return (
    remoteAddress === '127.0.0.1' ||
    remoteAddress === '::1' ||
    remoteAddress === '::ffff:127.0.0.1'
  );
}

function isProxiedRequest(req) {
  return Boolean(req.headers['x-forwarded-for'] || req.headers.forwarded || req.headers['x-real-ip']);
}

function safeRequestHost(req) {
  const raw = String(req.headers.host || '').trim();
  if (/^[a-zA-Z0-9._:\-\[\]]{1,128}$/.test(raw)) return raw;
  return '127.0.0.1:4310';
}

function setBaseSecurityHeaders(res, isHttps = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), microphone=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readRawBody(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    let size = 0;
    let tooLarge = false;
    let aborted = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (aborted) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        if (!tooLarge) {
          tooLarge = true;
          chunks.length = 0;
        }
        if (size > MAX_DRAIN_BYTES) {
          aborted = true;
          req.destroy();
          rejectPromise(new PactError('Тело запроса превышает допустимый размер (256 KB).', { status: 413 }));
        }
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      if (tooLarge) {
        rejectPromise(new PactError('Тело запроса превышает допустимый размер (256 KB).', { status: 413 }));
        return;
      }
      resolvePromise(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (!aborted) {
        aborted = true;
        rejectPromise(err);
      }
    });
  });
}

function readJsonBody(req, { allowArray = false } = {}) {
  return readRawBody(req).then((buf) => {
    if (buf.length === 0) return {};
    let parsed;
    try {
      parsed = JSON.parse(buf.toString('utf8'));
    } catch {
      throw new PactError('Некорректный JSON в теле запроса.', { status: 400 });
    }
    if (!parsed || typeof parsed !== 'object' || (!allowArray && Array.isArray(parsed))) {
      throw new PactError('Тело запроса должно быть JSON-объектом.', { status: 400 });
    }
    return parsed;
  });
}

function loadDemoTokensFromDisk() {
  const tokenPath = resolve(PROJECT_ROOT, 'data', 'demo-tokens.json');
  if (!existsSync(tokenPath)) return {};
  try {
    return JSON.parse(readFileSync(tokenPath, 'utf8')).tokens || {};
  } catch {
    return {};
  }
}

export function createPactServer({
  dbPath = process.env.PACT_DB || DEFAULT_DB_PATH,
  autoSeed = process.env.AUTO_SEED !== 'false',
  allowDemoSwitcher = process.env.ALLOW_DEMO_SWITCHER !== 'false',
  writeTokenFile = true,
} = {}) {
  const db = openDatabase(dbPath);
  const engine = new PactBridgeEngine(db);
  const memoryDemoTokens = new Map();
  const registerRateMap = new Map();

  if (autoSeed && !engine.getDefaultProject()) {
    const seeded = seedDemoProject(engine, { writeTokenFile });
    if (seeded.tokens) {
      for (const [handle, tok] of Object.entries(seeded.tokens)) {
        memoryDemoTokens.set(handle, tok);
      }
    }
  }

  function getKnownDemoToken(handle) {
    if (memoryDemoTokens.has(handle)) return memoryDemoTokens.get(handle);
    const disk = loadDemoTokensFromDisk();
    if (disk[handle]) return disk[handle];
    return '';
  }

  function resolveActor(req, url, { allowQueryActor = false } = {}) {
    const authHeader = String(req.headers.authorization ?? '').trim();
    if (authHeader) {
      if (!authHeader.toLowerCase().startsWith('bearer ')) return null;
      const token = authHeader.slice(7).trim();
      return engine.authenticateToken(token);
    }

    const headerToken = String(req.headers['x-pact-token'] ?? '').trim();
    if (headerToken) {
      return engine.authenticateToken(headerToken);
    }

    if (allowDemoSwitcher && isLoopback(req.socket?.remoteAddress) && !isProxiedRequest(req)) {
      const project = engine.getDefaultProject();
      const demoHandle = String(req.headers['x-demo-actor'] ?? (allowQueryActor ? url.searchParams.get('actor') : '') ?? '').trim().toLowerCase();
      if (project && demoHandle) {
        return engine.getActorByHandle(project.id, demoHandle);
      }
      if (project && allowQueryActor) {
        return engine.getActorByHandle(project.id, 'alice');
      }
    }
    return null;
  }

  const sseClients = new Set();

  const disconnectSseClient = (client, eventName, payload) => {
    try {
      if (client.ping) clearInterval(client.ping);
      client.res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
      client.res.end();
    } catch {
      // ignore
    }
    sseClients.delete(client);
  };

  const isSseActorActive = (client) => {
    const nowIso = new Date().toISOString();
    if (client.actor.expires_at && client.actor.expires_at <= nowIso) return false;
    const live = db
      .prepare('SELECT revoked_at, expires_at, trust_tier FROM actors WHERE id = ?')
      .get(client.actor.id);
    if (!live) return false;
    if (live.revoked_at) return false;
    if (live.expires_at && live.expires_at <= nowIso) return false;
    if (live.trust_tier !== client.actor.trust_tier) return false;
    return true;
  };

  const onStateChanged = (event) => {
    if (event.type === 'actor_revoked') {
      for (const client of [...sseClients]) {
        if (client.actor.id === event.payload?.revokedActorId) {
          disconnectSseClient(client, 'revoked', { message: 'Token revoked' });
        }
      }
      return;
    }
    if (event.type === 'actor_updated' && event.payload?.id) {
      for (const client of [...sseClients]) {
        if (client.actor.id === event.payload.id && (event.payload.rotated || client.actor.trust_tier !== event.payload.trustTier)) {
          disconnectSseClient(client, 'revoked', { message: 'Token rotated or trust tier changed' });
        }
      }
    }
    for (const client of [...sseClients]) {
      if (!isSseActorActive(client)) {
        disconnectSseClient(client, 'revoked', { message: 'Token expired or revoked' });
        continue;
      }
      if (client.actor.project_id !== event.projectId) continue;
      if (!canAccessVisibility(client.actor.trust_tier, event.visibility)) continue;
      try {
        client.res.write(`event: update\ndata: ${JSON.stringify(event)}\n\n`);
      } catch {
        if (client.ping) clearInterval(client.ping);
        sseClients.delete(client);
      }
    }
  };
  engine.events.on('state_changed', onStateChanged);

  const server = createServer(async (req, res) => {
    let url;
    const reqHost = safeRequestHost(req);
    try {
      url = new URL(req.url || '/', `http://${reqHost}`);
    } catch {
      sendJson(res, 400, { error: 'Malformed request URL.' });
      return;
    }
    const pathname = url.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const isHttps = req.headers['x-forwarded-proto'] === 'https' || Boolean(req.socket?.encrypted);

    setBaseSecurityHeaders(res, isHttps);

    // Fetch Metadata resource isolation (non-browser clients omit Sec-Fetch-Site)
    const fetchSite = String(req.headers['sec-fetch-site'] ?? '');
    const fetchMode = String(req.headers['sec-fetch-mode'] ?? '');
    if (fetchSite && !['same-origin', 'same-site', 'none'].includes(fetchSite)) {
      const safeNav = fetchSite === 'cross-site' && fetchMode === 'navigate' && method === 'GET';
      if (!safeNav) {
        sendJson(res, 403, { error: 'Forbidden by Fetch Metadata policy.' });
        return;
      }
    }

    let activeRequestActor = null;
    try {
      // Public discovery endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const project = engine.getDefaultProject();
        sendJson(res, 200, {
          ok: true,
          service: 'pactbridge',
          version: '1.0.0',
          project: project ? project.slug : null,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/agent-card.json') {
        const base = `${isHttps ? 'https' : 'http'}://${reqHost}`;
        sendJson(res, 200, buildAgentCard(base));
        return;
      }

      if (method === 'POST' && pathname === '/api/tenants/register') {
        const ip = String(req.socket?.remoteAddress || 'unknown');
        const now = Date.now();
        if (registerRateMap.size > 500) {
          for (const [k, list] of registerRateMap.entries()) {
            const fresh = list.filter((ts) => now - ts < 60_000);
            if (fresh.length === 0) registerRateMap.delete(k);
            else registerRateMap.set(k, fresh);
          }
        }
        const hits = (registerRateMap.get(ip) || []).filter((ts) => now - ts < 60_000);
        if (hits.length >= 30) {
          sendJson(res, 429, { error: 'Too many signup requests. Please retry in a minute.' });
          return;
        }
        hits.push(now);
        registerRateMap.set(ip, hits);
        const body = await readJsonBody(req);
        const created = engine.registerTenant(body);
        sendJson(res, 201, created);
        return;
      }

      if (method === 'GET' && pathname === '/api/demo-actors') {
        if (!allowDemoSwitcher || !isLoopback(req.socket?.remoteAddress) || isProxiedRequest(req)) {
          sendJson(res, 404, { error: 'Demo switcher disabled.' });
          return;
        }
        const project = engine.getDefaultProject();
        const actors = project ? engine.listActorsForProject(project.id, 'internal') : [];
        sendJson(res, 200, {
          enabled: true,
          project: project ? { id: project.id, slug: project.slug, name: project.name, description: project.description } : null,
          actors: actors.map((a) => ({
            handle: a.handle,
            displayName: a.display_name,
            role: a.role,
            clientTool: a.client_tool,
            trustTier: a.trust_tier,
          })),
        });
        return;
      }

      // Authenticated protocol endpoints
      if (method === 'POST' && pathname === '/mcp') {
        const actor = resolveActor(req, url);
        if (!actor) {
          sendJson(res, 401, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized: Bearer token required' } });
          return;
        }
        const body = await readJsonBody(req, { allowArray: true });
        const rpcRes = handleMcpRpc(engine, actor, body);
        if (rpcRes === null) {
          res.writeHead(202);
          res.end();
          return;
        }
        sendJson(res, 200, rpcRes);
        return;
      }

      if (method === 'POST' && pathname === '/a2a') {
        const actor = resolveActor(req, url);
        if (!actor) {
          sendJson(res, 401, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized: Bearer token required' } });
          return;
        }
        const body = await readJsonBody(req);
        sendJson(res, 200, handleA2aRpc(engine, actor, body));
        return;
      }

      // Authenticated REST API
      if (pathname.startsWith('/api/')) {
        const isSse = method === 'GET' && pathname === '/api/events';
        const actor = resolveActor(req, url, { allowQueryActor: isSse });
        if (!actor) {
          sendJson(res, 401, { error: 'Требуется авторизация (Bearer token или X-Pact-Token).' });
          return;
        }
        activeRequestActor = actor;

        if (isSse) {
          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            Connection: 'keep-alive',
          });
          res.write(': connected\n\n');
          const client = { actor, res, ping: null };
          const ping = setInterval(() => {
            if (!isSseActorActive(client)) {
              disconnectSseClient(client, 'revoked', { message: 'Token expired or revoked' });
              return;
            }
            try {
              res.write(': heartbeat\n\n');
            } catch {
              clearInterval(ping);
              sseClients.delete(client);
            }
          }, 15_000);
          client.ping = ping;
          sseClients.add(client);
          ping.unref?.();
          req.on('close', () => {
            clearInterval(ping);
            sseClients.delete(client);
          });
          return;
        }

        if (method === 'GET' && pathname === '/api/workspace') {
          sendJson(res, 200, engine.getWorkspaceSnapshot(actor));
          return;
        }

        if (method === 'GET' && pathname === '/api/context-pack') {
          const focusQuery = url.searchParams.get('focus') || '';
          const tokenBudget = Number.parseInt(url.searchParams.get('budget') || '1200', 10);
          sendJson(res, 200, engine.compileContextPack(actor, { focusQuery, tokenBudget }));
          return;
        }

        if (method === 'GET' && pathname === '/api/capsules') {
          const capsules = engine.listCapsules(actor, {
            kind: url.searchParams.get('kind') || '',
            status: url.searchParams.get('status') || 'active',
            search: url.searchParams.get('search') || '',
            limit: Number.parseInt(url.searchParams.get('limit') || '100', 10),
          });
          sendJson(res, 200, { capsules });
          return;
        }

        if (method === 'POST' && pathname === '/api/capsules') {
          const { surface: _s, createdAt: _c, ...safeBody } = await readJsonBody(req);
          const result = engine.publishCapsule(actor, { ...safeBody, surface: 'http.api' });
          sendJson(res, 201, result);
          return;
        }

        if (method === 'POST' && pathname === '/api/autocapture') {
          const { surface: _s, ...safeBody } = await readJsonBody(req);
          const result = engine.autoCapture(actor, { ...safeBody, surface: 'http.autocapture' });
          sendJson(res, result.committed ? 201 : 200, result);
          return;
        }

        if (method === 'GET' && pathname === '/api/roi-receipt') {
          sendJson(res, 200, engine.getRoiReceipt(actor));
          return;
        }

        if (method === 'POST' && pathname === '/api/actors/invite') {
          const body = await readJsonBody(req);
          sendJson(res, 201, engine.inviteActor(actor, body));
          return;
        }

        const revokeMatch = /^\/api\/actors\/([a-zA-Z0-9_-]+)\/revoke$/.exec(pathname);
        if (method === 'POST' && revokeMatch) {
          sendJson(res, 200, engine.revokeActor(actor, revokeMatch[1]));
          return;
        }

        if (method === 'GET' && pathname === '/api/export') {
          const bundle = engine.exportProjectBundle(actor);
          const body = JSON.stringify(bundle, null, 2);
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': `attachment; filename="${bundle.project.slug}-export.json"`,
            'Cache-Control': 'no-store',
          });
          res.end(body);
          return;
        }

        if (method === 'GET' && pathname === '/api/leases') {
          sendJson(res, 200, { leases: engine.listLeases(actor) });
          return;
        }

        if (method === 'POST' && pathname === '/api/leases') {
          const { surface: _s, createdAt: _c, ...safeBody } = await readJsonBody(req);
          const result = engine.claimLease(actor, { ...safeBody, surface: 'http.api' });
          sendJson(res, result.ok ? 201 : 409, result);
          return;
        }

        const releaseMatch = /^\/api\/leases\/([a-zA-Z0-9_]+)\/release$/.exec(pathname);
        if (method === 'POST' && releaseMatch) {
          sendJson(res, 200, engine.releaseLease(actor, releaseMatch[1]));
          return;
        }

        if (method === 'GET' && pathname === '/api/handoffs') {
          sendJson(res, 200, { handoffs: engine.listHandoffs(actor, { status: url.searchParams.get('status') || 'all' }) });
          return;
        }

        if (method === 'POST' && pathname === '/api/handoffs') {
          const { surface: _s, createdAt: _c, ...safeBody } = await readJsonBody(req);
          sendJson(res, 201, engine.createHandoff(actor, { ...safeBody, surface: 'http.api' }));
          return;
        }

        const handoffMatch = /^\/api\/handoffs\/([a-zA-Z0-9_]+)$/.exec(pathname);
        if (method === 'PATCH' && handoffMatch) {
          const body = await readJsonBody(req);
          sendJson(res, 200, { handoff: engine.updateHandoff(actor, handoffMatch[1], body) });
          return;
        }

        if (method === 'GET' && pathname === '/api/security-events') {
          sendJson(res, 200, { securityEvents: engine.listSecurityEvents(actor) });
          return;
        }

        if (method === 'POST' && pathname === '/api/firewall/test') {
          const body = await readJsonBody(req);
          const payloadText = String(body.payload ?? '');
          const redactSecrets = Boolean(body.redactSecrets);
          const scan = inspectPayload({ payload: payloadText }, { redactSecrets });
          let loggedEvent = null;
          if (body.recordSimulation && scan.verdict !== 'clean') {
            loggedEvent = engine.recordSecurityEvent({
              projectId: actor.project_id,
              actorId: actor.id,
              surface: 'ui.firewall.simulator',
              verdict: scan.verdict,
              riskScore: scan.riskScore,
              rules: scan.rules,
              excerptRedacted: scan.safeExcerpt,
            });
          }
          sendJson(res, 200, {
            allowed: scan.allowed,
            verdict: scan.verdict,
            riskScore: scan.riskScore,
            rules: scan.rules,
            safeExcerpt: scan.safeExcerpt,
            sanitizedPayload: scan.sanitizedFields.payload,
            loggedEvent,
          });
          return;
        }

        if (method === 'GET' && pathname === '/api/audit/verify') {
          sendJson(res, 200, {
            auditStatus: engine.verifyAuditChain(actor.project_id),
            auditEvents: engine.listAuditEvents(actor, { limit: 40 }),
          });
          return;
        }

        if (method === 'GET' && pathname === '/api/mcp-config') {
          const base = `${isHttps ? 'https' : 'http'}://${reqHost}`;
          const localTok = allowDemoSwitcher && isLoopback(req.socket?.remoteAddress) && !isProxiedRequest(req)
            ? getKnownDemoToken(actor.handle) || '<YOUR_ACTOR_TOKEN>'
            : '<YOUR_ACTOR_TOKEN>';
          sendJson(res, 200, {
            actor: actor.handle,
            trustTier: actor.trust_tier,
            stdioConfig: {
              mcpServers: {
                pactbridge: {
                  command: 'node',
                  args: ['--no-warnings', resolve(PROJECT_ROOT, 'bin', 'pact-mcp.mjs'), '--db', dbPath === ':memory:' ? DEFAULT_DB_PATH : resolve(dbPath)],
                  env: { PACT_TOKEN: localTok },
                },
              },
            },
            httpConfig: {
              url: `${base}/mcp`,
              headers: {
                Authorization: `Bearer ${localTok}`,
              },
            },
            agentCardUrl: `${base}/.well-known/agent-card.json`,
          });
          return;
        }

        sendJson(res, 404, { error: 'API route not found.' });
        return;
      }

      // Static frontend serving with strict per-request nonce CSP + Trusted Types
      if (method === 'GET' || method === 'HEAD') {
        let decodedPath;
        try {
          decodedPath = decodeURIComponent(pathname === '/' ? '/index.html' : pathname);
        } catch {
          sendJson(res, 400, { error: 'Bad path' });
          return;
        }
        if (decodedPath.includes('\0') || decodedPath.includes('\\') || decodedPath.includes('..')) {
          sendJson(res, 400, { error: 'Bad path' });
          return;
        }
        const filePath = resolve(PUBLIC_DIR, `.${decodedPath}`);
        if (!filePath.startsWith(PUBLIC_DIR + sep) || !existsSync(filePath)) {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
        let stat;
        try {
          stat = statSync(filePath);
        } catch {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
        if (!stat.isFile()) {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
        const ext = extname(filePath);
        if (ext === '.html') {
          const nonce = randomBytes(16).toString('base64');
          const csp = [
            "default-src 'self'",
            `script-src 'nonce-${nonce}' 'strict-dynamic' 'report-sample'`,
            "style-src-elem 'self'",
            "style-src-attr 'unsafe-inline'",
            "img-src 'self' data:",
            "font-src 'self' data:",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            "require-trusted-types-for 'script'",
            "trusted-types 'none'",
          ].join('; ');
          const html = readFileSync(filePath, 'utf8').replaceAll('__CSP_NONCE__', nonce);
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy': csp,
            'Cache-Control': 'no-store',
          });
          res.end(method === 'HEAD' ? undefined : html);
          return;
        }

        const data = readFileSync(filePath);
        res.writeHead(200, {
          'Content-Type': MIME_MAP[ext] || 'application/octet-stream',
          'Cache-Control': ext === '.css' || ext === '.txt' ? 'public, max-age=300' : 'no-cache',
        });
        res.end(method === 'HEAD' ? undefined : data);
        return;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      const status = err.status || 500;
      const payload = {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || null,
      };
      sendJson(res, status, payload, status === 413 ? { Connection: 'close' } : {});
    }
  });

  server.on('close', () => {
    engine.events.off('state_changed', onStateChanged);
    for (const client of sseClients) {
      if (client.ping) clearInterval(client.ping);
      try {
        client.res.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
  });

  return { server, engine, db };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const host = process.env.HOST || '127.0.0.1';
  const port = Number.parseInt(process.env.PORT || '4310', 10);
  const { server, db } = createPactServer({
    autoSeed: process.env.AUTO_SEED !== 'false',
    allowDemoSwitcher: process.env.ALLOW_DEMO_SWITCHER !== 'false',
  });
  server.listen(port, host, () => {
    const addr = server.address();
    const actualPort = addr && typeof addr === 'object' ? addr.port : port;
    console.log(`PactBridge running at http://${host}:${actualPort}`);
    console.log(`  MCP HTTP   : http://${host}:${actualPort}/mcp`);
    console.log(`  A2A Card   : http://${host}:${actualPort}/.well-known/agent-card.json`);
  });
  const shutdown = () => {
    server.closeAllConnections?.();
    server.close(() => {
      try {
        db.close();
      } catch {
        // ignore
      }
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
