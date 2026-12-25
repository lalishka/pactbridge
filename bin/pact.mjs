#!/usr/bin/env -S node --no-warnings
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { DEFAULT_DB_PATH, PROJECT_ROOT, openDatabase } from '../src/db/schema.mjs';
import { PactBridgeEngine } from '../src/core/engine.mjs';
import { runProjectSetup, resolveGitHooksDir } from '../src/core/setup.mjs';

const TOKEN_FILE = resolve(PROJECT_ROOT, 'data', 'demo-tokens.json');

function readSavedTokenMap() {
  if (!existsSync(TOKEN_FILE)) return {};
  try {
    const data = JSON.parse(readFileSync(TOKEN_FILE, 'utf8'));
    return data && typeof data.tokens === 'object' && data.tokens ? { ...data.tokens } : {};
  } catch {
    return {};
  }
}

function loadTokenForActor(actorHandle) {
  if (process.env.PACT_TOKEN) return process.env.PACT_TOKEN;
  const tokens = readSavedTokenMap();
  if (actorHandle && tokens[actorHandle]) return tokens[actorHandle];
  return tokens.owner || tokens.alice || Object.values(tokens)[0] || '';
}

function saveTokenFile(project, entries) {
  mkdirSync(dirname(TOKEN_FILE), { recursive: true });
  writeFileSync(
    TOKEN_FILE,
    JSON.stringify({ projectId: project.id, slug: project.slug, tokens: entries }, null, 2),
    { mode: 0o600 }
  );
  try {
    chmodSync(TOKEN_FILE, 0o600);
  } catch {
    // ignore chmod errors
  }
}

const rawArgs = process.argv.slice(2);
const command = rawArgs[0] || 'status';
const rest = rawArgs.slice(1);

const { values } = parseArgs({
  args: rest,
  allowPositionals: true,
  strict: false,
  options: {
    db: { type: 'string' },
    token: { type: 'string' },
    actor: { type: 'string' },
    caller: { type: 'string' },
    focus: { type: 'string' },
    budget: { type: 'string' },
    title: { type: 'string' },
    summary: { type: 'string' },
    rationale: { type: 'string' },
    visibility: { type: 'string' },
    tags: { type: 'string' },
    pointer: { type: 'string' },
    supersedes: { type: 'string' },
    scope: { type: 'string' },
    intent: { type: 'string' },
    ttl: { type: 'string' },
    id: { type: 'string' },
    to: { type: 'string' },
    objective: { type: 'string' },
    name: { type: 'string' },
    slug: { type: 'string' },
    text: { type: 'string' },
    dir: { type: 'string' },
    'from-git': { type: 'boolean' },
    preview: { type: 'boolean' },
    quiet: { type: 'boolean' },
    tier: { type: 'string' },
    'ttl-days': { type: 'string' },
    role: { type: 'string' },
    tool: { type: 'string' },
    out: { type: 'string' },
  },
});

const dbPath = values.db ? resolve(values.db) : process.env.PACT_DB || DEFAULT_DB_PATH;
let db = null;
let engine = null;

function ensureEngine() {
  if (!engine) {
    db = openDatabase(dbPath);
    engine = new PactBridgeEngine(db);
  }
  return engine;
}

function requireActor(actorHandle = values.caller || values.actor) {
  const eng = ensureEngine();
  const token = values.token || loadTokenForActor(actorHandle);
  const actor = eng.authenticateToken(token);
  if (!actor) {
    process.stderr.write('Ошибка авторизации: запустите "npm run seed" или передайте --token.\n');
    process.exit(1);
  }
  return actor;
}

try {
  if (command === 'setup') {
    const result = runProjectSetup({
      targetDir: values.dir ? resolve(values.dir) : process.cwd(),
      dbPath: values.db ? resolve(values.db) : null,
      projectName: values.name || null,
      projectSlug: values.slug || null,
      actorHandle: values.actor || 'owner',
      clientTool: values.tool || 'Cursor / Claude Code',
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(0);
  }
  if (command === 'install-hook') {
    const targetDir = values.dir ? resolve(values.dir) : process.cwd();
    const hooksDir = resolveGitHooksDir(targetDir);
    const templatePath = resolve(PROJECT_ROOT, 'scripts', 'git-post-commit-hook.sh');
    if (!hooksDir) {
      console.log(`No .git directory or worktree at ${targetDir}. Copy ${templatePath} into <repo>/.git/hooks/post-commit.`);
    } else {
      mkdirSync(hooksDir, { recursive: true });
      const dest = join(hooksDir, 'post-commit');
      writeFileSync(dest, readFileSync(templatePath, 'utf8'), { mode: 0o755 });
      try {
        chmodSync(dest, 0o755);
      } catch {
        // ignore chmod errors
      }
      console.log(`Installed PactBridge post-commit hook -> ${dest}`);
    }
    process.exit(0);
  }
  if (command === 'help' || command === '--help' || command === '-h') {
    console.log('Usage: pact <setup|init|status|brief|decide|deadend|lock|unlock|handoff|verify|receipt|capture|install-hook|invite|revoke|export|mcp-config> [flags]');
    process.exit(0);
  }
  const KNOWN_DB_COMMANDS = new Set([
    'init', 'status', 'brief', 'decide', 'deadend', 'lock', 'unlock',
    'handoff', 'verify', 'receipt', 'capture', 'invite', 'revoke', 'export', 'mcp-config',
  ]);
  if (!KNOWN_DB_COMMANDS.has(command)) {
    console.log('Usage: pact <setup|init|status|brief|decide|deadend|lock|unlock|handoff|verify|receipt|capture|install-hook|invite|revoke|export|mcp-config> [flags]');
    process.exit(0);
  }
  engine = ensureEngine();
  if (command === 'init') {
    const project = engine.createProject({
      slug: values.slug || 'my-project',
      name: values.name || 'My PactBridge Project',
      description: 'Initialized via pact CLI.',
    });
    const { actor, token } = engine.createActor({
      projectId: project.id,
      handle: values.actor || 'owner',
      displayName: values.actor || 'Owner',
      role: 'Project Lead',
      clientTool: 'CLI',
      trustTier: 'internal',
    });
    const existingTokens = readSavedTokenMap();
    if (token) {
      existingTokens[actor.handle] = token;
      saveTokenFile(project, existingTokens);
    }
    console.log(JSON.stringify({ project, actor, tokenFile: TOKEN_FILE, tokenPreserved: !token && Boolean(existingTokens[actor.handle]) }, null, 2));
  } else if (command === 'status') {
    const actor = requireActor();
    const project = engine.getProjectById(actor.project_id);
    const caps = engine.listCapsules(actor, { status: 'active' });
    const leases = engine.listLeases(actor);
    const handoffs = engine.listHandoffs(actor).filter((h) => h.status !== 'completed');
    const audit = engine.verifyAuditChain(actor.project_id);
    console.log(`PactBridge — ${project?.name} (${project?.slug})`);
    console.log(`Actor: @${actor.handle} (${actor.client_tool}) | NDA Ring: ${actor.trust_tier}`);
    console.log(`Active capsules: ${caps.length} (dead ends: ${caps.filter((c) => c.kind === 'dead_end').length})`);
    console.log(`Active leases: ${leases.length} | Open handoffs: ${handoffs.length}`);
    console.log(`Audit chain: ${audit.intact ? 'INTACT' : 'BROKEN'} (${audit.checkedCount} entries, tip ${audit.tipHash.slice(0, 12)})`);
  } else if (command === 'brief') {
    const actor = requireActor();
    const pack = engine.compileContextPack(actor, {
      focusQuery: values.focus || '',
      tokenBudget: Number.parseInt(values.budget || '1200', 10),
    });
    console.log(pack.markdown);
    console.log(`\n---\nTokens: ${pack.telemetry.packTokens} / ${pack.telemetry.tokenBudget} (compression: ${pack.telemetry.compressionPercent}%)`);
  } else if (command === 'decide' || command === 'deadend') {
    const actor = requireActor();
    const kind = command === 'deadend' ? 'dead_end' : 'decision';
    const pointers = values.pointer ? [{ uri: values.pointer, label: 'CLI pointer' }] : [];
    const res = engine.publishCapsule(actor, {
      kind,
      title: values.title || '',
      summary: values.summary || '',
      rationale: values.rationale || '',
      visibility: values.visibility || 'partner',
      tags: values.tags ? values.tags.split(',') : [],
      pointers,
      supersedesId: values.supersedes || null,
      surface: 'cli',
    });
    console.log(JSON.stringify(res, null, 2));
  } else if (command === 'lock') {
    const actor = requireActor();
    const res = engine.claimLease(actor, {
      scope: values.scope || '',
      intent: values.intent || '',
      ttlMinutes: Number.parseInt(values.ttl || '30', 10),
      visibility: values.visibility || 'partner',
      surface: 'cli',
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 2;
  } else if (command === 'unlock') {
    const actor = requireActor();
    console.log(JSON.stringify(engine.releaseLease(actor, values.id || ''), null, 2));
  } else if (command === 'handoff') {
    const actor = requireActor();
    const res = engine.createHandoff(actor, {
      toActorHandle: values.to || 'alice',
      title: values.title || '',
      objective: values.objective || '',
      visibility: values.visibility || 'partner',
      surface: 'cli',
    });
    console.log(JSON.stringify(res, null, 2));
  } else if (command === 'verify') {
    const actor = requireActor();
    const res = engine.verifyAuditChain(actor.project_id);
    console.log(res.intact ? `Audit chain intact (${res.checkedCount} entries, tip ${res.tipHash.slice(0, 12)})` : `Audit chain BROKEN at seq ${res.brokenAtSeq}: ${res.reason}`);
    if (!res.intact) process.exitCode = 1;
  } else if (command === 'receipt') {
    const actor = requireActor();
    const r = engine.getRoiReceipt(actor);
    console.log(`PactBridge Engineering ROI Telemetry (@${actor.handle}, ${actor.trust_tier})`);
    console.log(`- Shielded dead ends (DO NOT RETRY): ${r.deadEndsShielded}`);
    console.log(`- Decisions & contracts tracked    : ${r.decisionsAndContracts}`);
    console.log(`- Prevented 409 collisions         : ${r.collisionsPrevented} (active leases: ${r.activeLeases})`);
    console.log(`- Firewall blocks/redactions       : ${r.leaksAndAttacksBlocked}`);
    console.log(`- NDA pointers masked              : ${r.ndaPointersMasked}`);
    console.log(`- Context tokens saved / sync      : ${r.tokensSavedPerSync} (${r.compressionPercent}%)`);
    console.log(`- Estimated value saved            : $${r.estimatedValueUsd} (~${r.estimatedHoursSaved} h)`);
    console.log(`- License                          : ${r.edition}`);
  } else if (command === 'capture') {
    const actor = requireActor();
    let text = values.text || '';
    let diffText = '';
    if (values['from-git']) {
      const targetDir = values.dir ? resolve(values.dir) : process.cwd();
      try {
        text = execFileSync('git', ['log', '-1', '--pretty=%B'], {
          cwd: targetDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        });
      } catch {
        text = '';
      }
      try {
        diffText = execFileSync('git', ['diff', '--unified=0', 'HEAD~1..HEAD'], {
          cwd: targetDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        });
      } catch {
        try {
          diffText = execFileSync('git', ['show', '--unified=0', '--format=', 'HEAD'], {
            cwd: targetDir,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
          });
        } catch {
          diffText = '';
        }
      }
    }
    const res = engine.autoCapture(actor, {
      text,
      diffText,
      visibility: values.visibility,
      commit: !values.preview,
      surface: 'cli.capture',
    });
    if (values.quiet) {
      console.log(`PactBridge capture: ${res.count} capsule(s) ${res.committed ? 'saved' : 'previewed'}.`);
    } else {
      console.log(JSON.stringify(res, null, 2));
    }
  } else if (command === 'invite') {
    const actor = requireActor(values.caller || '');
    const res = engine.inviteActor(actor, {
      handle: values.to || values.actor || '',
      displayName: values.name || values.to || '',
      role: values.role || 'Contractor',
      clientTool: values.tool || 'Codex / MCP',
      trustTier: values.tier || 'partner',
      ttlDays: values['ttl-days'] || null,
    });
    console.log(JSON.stringify(res, null, 2));
  } else if (command === 'revoke') {
    const actor = requireActor(values.caller || '');
    console.log(JSON.stringify(engine.revokeActor(actor, values.actor || values.id || ''), null, 2));
  } else if (command === 'export') {
    const actor = requireActor();
    const bundle = engine.exportProjectBundle(actor);
    if (values.out) {
      const dest = resolve(values.out);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, JSON.stringify(bundle, null, 2) + '\n', 'utf8');
      console.log(`Exported project bundle -> ${dest}`);
    } else {
      console.log(JSON.stringify(bundle, null, 2));
    }
  } else if (command === 'mcp-config') {
    const actor = requireActor();
    const token = values.token || loadTokenForActor(actor.handle);
    const config = {
      mcpServers: {
        pactbridge: {
          command: 'node',
          args: ['--no-warnings', resolve(PROJECT_ROOT, 'bin', 'pact-mcp.mjs'), '--db', dbPath],
          env: { PACT_TOKEN: token },
        },
      },
    };
    console.log(JSON.stringify(config, null, 2));
  } else {
    console.log('Usage: pact <setup|init|status|brief|decide|deadend|lock|unlock|handoff|verify|receipt|capture|install-hook|invite|revoke|export|mcp-config> [flags]');
  }
} catch (err) {
  process.stderr.write(`Error: ${err.message}\n`);
  process.exitCode = 1;
} finally {
  if (db) {
    try {
      db.close();
    } catch {
      // ignore
    }
  }
}
