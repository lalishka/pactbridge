import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { PROJECT_ROOT, openDatabase } from '../db/schema.mjs';
import { PactBridgeEngine } from './engine.mjs';

export function resolveGitHooksDir(targetDir) {
  const dotGit = join(targetDir, '.git');
  if (!existsSync(dotGit)) return null;
  try {
    const st = statSync(dotGit);
    if (st.isDirectory()) return join(dotGit, 'hooks');
    if (st.isFile()) {
      try {
        const out = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
          cwd: targetDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        if (out) return resolve(targetDir, out);
      } catch {
        // Fallback to parsing gitdir: line when git CLI is unavailable
      }
      const content = readFileSync(dotGit, 'utf8');
      const m = /^gitdir:\s*(.+)$/im.exec(content);
      if (m) return join(resolve(targetDir, m[1].trim()), 'hooks');
    }
  } catch {
    return null;
  }
  return null;
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

const AGENTS_START = '<!-- PACTBRIDGE:START -->';
const AGENTS_END = '<!-- PACTBRIDGE:END -->';

function buildAgentsBlock() {
  return `${AGENTS_START}
## PactBridge Coordination Rules (MCP)
- Before starting edits, call \`pact_get_context_pack\` (pass your topic as \`focusQuery\`) to review active decisions, contracts, and \`DO NOT RETRY\` dead ends.
- Before editing shared specs, schemas, or overlapping modules, call \`pact_claim_lease\` (e.g., \`contracts/api.yaml#L40-L120\`). If it returns \`409 COLLISION_CONFLICT\`, stop and coordinate via \`pact_create_handoff\`.
- At the end of a sprint or failed spike, record learnings via \`pact_auto_capture\` or \`pact_publish_capsule\` (never include secrets or raw \`.env\` contents).
${AGENTS_END}`;
}

function mergeMcpJsonFile(filePath, serverEntry) {
  let doc = {};
  if (existsSync(filePath)) {
    try {
      doc = JSON.parse(readFileSync(filePath, 'utf8'));
    } catch (err) {
      throw new Error(`Cannot safely merge ${filePath}: invalid JSON (${err.message}). Fix it manually before re-running setup.`);
    }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error(`Cannot safely merge ${filePath}: root JSON value must be an object.`);
  }
  if (!doc.mcpServers || typeof doc.mcpServers !== 'object' || Array.isArray(doc.mcpServers)) doc.mcpServers = {};
  doc.mcpServers.pactbridge = serverEntry;
  mkdirSync(resolve(filePath, '..'), { recursive: true });
  writeFileSync(filePath, JSON.stringify(doc, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  try {
    chmodSync(filePath, 0o600);
  } catch {
    // ignore chmod errors
  }
}

function appendLineIfMissing(filePath, line) {
  const existing = existsSync(filePath) ? readFileSync(filePath, 'utf8') : '';
  if (existing.split(/\r?\n/).some((l) => l.trim() === line.trim())) return false;
  const prefix = existing && !existing.endsWith('\n') ? '\n' : '';
  writeFileSync(filePath, `${existing}${prefix}${line}\n`, 'utf8');
  return true;
}

function upsertAgentsMd(filePath) {
  const block = buildAgentsBlock();
  if (!existsSync(filePath)) {
    writeFileSync(filePath, `# Agent Guidelines\n\n${block}\n`, 'utf8');
    return;
  }
  const content = readFileSync(filePath, 'utf8');
  const startIdx = content.indexOf(AGENTS_START);
  const endIdx = content.indexOf(AGENTS_END);
  if (startIdx >= 0 && endIdx > startIdx) {
    const updated = `${content.slice(0, startIdx)}${block}${content.slice(endIdx + AGENTS_END.length)}`;
    writeFileSync(filePath, updated, 'utf8');
    return;
  }
  const sep = content.endsWith('\n') ? '\n' : '\n\n';
  writeFileSync(filePath, `${content}${sep}${block}\n`, 'utf8');
}

export function runProjectSetup({
  targetDir = process.cwd(),
  dbPath = null,
  projectName = null,
  projectSlug = null,
  actorHandle = 'owner',
  clientTool = 'Cursor / Claude Code',
} = {}) {
  const resolvedDir = resolve(targetDir);
  const resolvedDbPath = dbPath ? resolve(dbPath) : join(resolvedDir, '.pactbridge', 'pactbridge.db');
  const tokensPath = join(resolvedDir, '.pactbridge', 'tokens.json');
  const filesUpdated = [];

  mkdirSync(join(resolvedDir, '.pactbridge'), { recursive: true });
  const db = openDatabase(resolvedDbPath);
  const engine = new PactBridgeEngine(db);
  let project;
  let token;

  try {
    project = engine.getDefaultProject();
    if (!project) {
      const name = projectName || basename(resolvedDir) || 'my-project';
      const slug = (projectSlug || name).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'my-project';
      project = engine.createProject({
        slug,
        name,
        description: 'Initialized by pact setup (Local Free MIT engine).',
        planTier: 'free',
      });
    }

    const existingTokens = existsSync(tokensPath)
      ? (() => {
          try {
            return JSON.parse(readFileSync(tokensPath, 'utf8')).tokens || {};
          } catch {
            return {};
          }
        })()
      : {};

    const rawHandleInput = String(actorHandle || 'owner').trim();
    const cleanHandle = rawHandleInput.toLowerCase().replace(/[^a-z0-9_-]+/g, '') || 'owner';
    const existingActor = engine.getActorByHandle(project.id, cleanHandle);
    if (existingActor && existingTokens[cleanHandle] && engine.authenticateToken(existingTokens[cleanHandle])) {
      token = existingTokens[cleanHandle];
    } else {
      const created = engine.createActor({
        projectId: project.id,
        handle: cleanHandle,
        displayName: rawHandleInput || cleanHandle,
        role: 'Project Lead',
        clientTool,
        trustTier: 'internal',
        isOwner: true,
        rawToken: `pb_${randomBytes(20).toString('hex')}`,
      });
      token = created.token;
      existingTokens[cleanHandle] = token;
      writeFileSync(tokensPath, JSON.stringify({ projectId: project.id, slug: project.slug, tokens: existingTokens }, null, 2), { mode: 0o600 });
      try {
        chmodSync(tokensPath, 0o600);
      } catch {
        // ignore chmod errors
      }
      filesUpdated.push(tokensPath);
    }

    const serverEntry = {
      command: 'node',
      args: ['--no-warnings', resolve(PROJECT_ROOT, 'bin', 'pact-mcp.mjs'), '--db', resolvedDbPath],
      env: { PACT_TOKEN: token },
    };

    const cursorMcp = join(resolvedDir, '.cursor', 'mcp.json');
    const claudeMcp = join(resolvedDir, '.mcp.json');
    mergeMcpJsonFile(cursorMcp, serverEntry);
    mergeMcpJsonFile(claudeMcp, serverEntry);
    filesUpdated.push(cursorMcp, claudeMcp);

    const gitignorePath = join(resolvedDir, '.gitignore');
    if (appendLineIfMissing(gitignorePath, '.pactbridge/')) filesUpdated.push(gitignorePath);
    if (appendLineIfMissing(gitignorePath, '.cursor/mcp.json')) filesUpdated.push(gitignorePath);
    if (appendLineIfMissing(gitignorePath, '.mcp.json')) filesUpdated.push(gitignorePath);

    const agentsPath = join(resolvedDir, 'AGENTS.md');
    upsertAgentsMd(agentsPath);
    filesUpdated.push(agentsPath);

    const hooksDir = resolveGitHooksDir(resolvedDir);
    if (hooksDir) {
      mkdirSync(hooksDir, { recursive: true });
      const dest = join(hooksDir, 'post-commit');
      const cliPath = resolve(PROJECT_ROOT, 'bin', 'pact.mjs');
      const hookBody = [
        '#!/bin/sh',
        '# PactBridge auto-capture (reads token from 0600 tokens.json; never hardcoded in hook)',
        `PACT_TOKEN_FILE=${shellQuote(tokensPath)}`,
        `PACT_ACTOR=${shellQuote(cleanHandle)}`,
        'PACT_TOKEN=""',
        'if [ -f "$PACT_TOKEN_FILE" ]; then',
        '  PACT_TOKEN=$(node -e \'const fs=require("node:fs");const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));process.stdout.write(String((d.tokens&&d.tokens[process.argv[2]])||""));\' "$PACT_TOKEN_FILE" "$PACT_ACTOR" 2>/dev/null || true)',
        'fi',
        'if [ -n "$PACT_TOKEN" ]; then',
        `  PACT_TOKEN="$PACT_TOKEN" node --no-warnings ${shellQuote(cliPath)} capture --from-git --quiet --dir ${shellQuote(resolvedDir)} --db ${shellQuote(resolvedDbPath)} || true`,
        'fi',
        'exit 0',
        '',
      ].join('\n');
      writeFileSync(dest, hookBody, { mode: 0o755 });
      try {
        chmodSync(dest, 0o755);
      } catch {
        // ignore
      }
      filesUpdated.push(dest);
    }

    return {
      targetDir: resolvedDir,
      dbPath: resolvedDbPath,
      project: { id: project.id, slug: project.slug, name: project.name, planTier: project.plan_tier },
      actorHandle: cleanHandle,
      filesUpdated: [...new Set(filesUpdated)],
    };
  } finally {
    db.close();
  }
}
