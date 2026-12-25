#!/usr/bin/env -S node --no-warnings
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import readline from 'node:readline';
import { DEFAULT_DB_PATH, PROJECT_ROOT, openDatabase } from '../src/db/schema.mjs';
import { PactBridgeEngine } from '../src/core/engine.mjs';
import { handleMcpRpc } from '../src/protocols/mcp.mjs';

function parseCliArgs(argv) {
  const out = { db: process.env.PACT_DB || DEFAULT_DB_PATH, token: process.env.PACT_TOKEN || '' };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--db' && argv[i + 1]) {
      out.db = resolve(argv[++i]);
    } else if (argv[i] === '--token' && argv[i + 1]) {
      out.token = argv[++i];
    }
  }
  return out;
}

function loadDefaultToken() {
  const tokenFile = resolve(PROJECT_ROOT, 'data', 'demo-tokens.json');
  if (!existsSync(tokenFile)) return '';
  try {
    const parsed = JSON.parse(readFileSync(tokenFile, 'utf8'));
    return parsed.tokens?.alice || Object.values(parsed.tokens || {})[0] || '';
  } catch {
    return '';
  }
}

const args = parseCliArgs(process.argv.slice(2));
const db = openDatabase(args.db);
const engine = new PactBridgeEngine(db);
const token = args.token || loadDefaultToken();
const initialActor = engine.authenticateToken(token);

if (!initialActor) {
  process.stderr.write('PactBridge MCP error: valid --token / PACT_TOKEN not found. Run "npm run seed" first.\n');
  process.exit(1);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n'
    );
    return;
  }
  const liveActor = engine.authenticateToken(token);
  if (!liveActor) {
    if (!Array.isArray(parsed) && parsed && typeof parsed === 'object' && !Object.hasOwn(parsed, 'id')) {
      return;
    }
    const errId = Array.isArray(parsed) ? null : parsed?.id ?? null;
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: errId, error: { code: -32001, message: 'Unauthorized: token revoked or expired' } }) + '\n'
    );
    return;
  }
  const response = handleMcpRpc(engine, liveActor, parsed);
  if (response !== null) {
    process.stdout.write(JSON.stringify(response) + '\n');
  }
});

rl.on('close', () => {
  try {
    db.close();
  } catch {
    // Ignore close errors on exit
  }
});
