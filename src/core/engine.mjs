import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { parseScope, scopesOverlap } from './collision.mjs';
import { extractCapsuleDrafts, extractDiffHeaderLines } from './autocapture.mjs';
import {
  canAccessVisibility,
  canPublishVisibility,
  extractPointerScanText,
  inspectPayload,
  isValidTrustTier,
  normalizePointer,
  projectPointersForActor,
  scrubPointerList,
  scrubStringList,
  shortSha256,
} from '../security/firewall.mjs';

function inlineSingleLine(value) {
  return String(value ?? '').replace(/[\r\n\u0000-\u001F\u007F]+/g, ' ').trim();
}

function allowedVisibilities(actorTier) {
  if (actorTier === 'internal') return ['internal', 'partner', 'public'];
  if (actorTier === 'partner') return ['partner', 'public'];
  if (actorTier === 'public') return ['public'];
  return [];
}

function escapeLikePattern(raw) {
  return String(raw ?? '').replace(/[\\%_]/g, '\\$&');
}

function resolveTrustedTimestamp(raw) {
  if (!raw) return new Date().toISOString();
  const s = String(raw);
  const ms = Date.parse(s);
  if (!Number.isFinite(ms)) {
    throw new PactError('Некорректный формат timestamp.');
  }
  return new Date(ms).toISOString();
}

export const VALID_KINDS = Object.freeze(['decision', 'dead_end', 'contract', 'constraint', 'note']);
export const VALID_HANDOFF_STATUSES = Object.freeze(['open', 'claimed', 'completed', 'blocked']);
export const OSS_EDITION_LABEL = '100% Free & Open-Source (MIT) — Zero Cloud Lock-In, Zero Per-Seat Tax';

export class PactError extends Error {
  constructor(message, { code = 'BAD_REQUEST', status = 400, details = null } = {}) {
    super(message);
    this.name = 'PactError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export class FirewallBlockedError extends PactError {
  constructor(message, details) {
    super(message, { code: 'FIREWALL_BLOCKED', status: 422, details });
    this.name = 'FirewallBlockedError';
  }
}

export function sha256Hex(value) {
  return createHash('sha256').update(String(value ?? '')).digest('hex');
}

export function estimateTokens(text) {
  const s = String(text ?? '');
  return Math.max(1, Math.ceil(s.length / 4));
}

export function toSafeFtsQuery(raw) {
  const cleaned = String(raw ?? '')
    .normalize('NFKC')
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim();
  if (!cleaned) return '';
  const tokens = cleaned
    .split(/\s+/)
    .filter((t) => t.length >= 2 || /^\d+$/.test(t))
    .slice(0, 12);
  if (tokens.length === 0) return '';
  return tokens.map((t) => `"${t.replace(/"/g, '')}"*`).join(' OR ');
}

function makeId(prefix) {
  return `${prefix}_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
}

function safeJsonParse(raw, fallback) {
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function formatPointerLine(p) {
  const range = p.startLine ? `#L${p.startLine}${p.endLine && p.endLine !== p.startLine ? `-L${p.endLine}` : ''}` : '';
  const label = p.label ? `${p.label}: ` : '';
  return `${label}${p.uri}${range}`;
}

export class PactBridgeEngine {
  constructor(db) {
    this.db = db;
    this.events = new EventEmitter();
    this.events.setMaxListeners(100);
    this._txDepth = 0;
  }

  _runTx(fn) {
    if (this._txDepth > 0) {
      this._txDepth += 1;
      try {
        return fn();
      } finally {
        this._txDepth -= 1;
      }
    }
    this.db.exec('BEGIN IMMEDIATE');
    this._txDepth = 1;
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure after closed/aborted tx
      }
      throw err;
    } finally {
      this._txDepth = 0;
    }
  }

  _emit(type, { projectId, visibility = 'internal', payload = {} }) {
    this.events.emit('state_changed', {
      type,
      projectId,
      visibility,
      timestamp: new Date().toISOString(),
      payload,
    });
  }

  createProject({ slug, name, description = '' }) {
    const cleanSlug = String(slug ?? '').trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
    const cleanName = inlineSingleLine(name);
    if (!cleanSlug || !cleanName) {
      throw new PactError('Укажите slug и name проекта.');
    }
    const id = makeId('prj');
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO projects (id, slug, name, description, plan_tier, billing_status, trial_ends_at, seat_limit, created_at)
         VALUES (?, ?, ?, ?, 'oss_mit', 'free', NULL, 0, ?)`
      )
      .run(id, cleanSlug, cleanName, String(description ?? '').trim(), createdAt);
    return this.db.prepare('SELECT * FROM projects WHERE slug = ?').get(cleanSlug);
  }

  getDefaultProject() {
    return this.db.prepare('SELECT * FROM projects ORDER BY created_at ASC LIMIT 1').get() ?? null;
  }

  getProjectById(projectId) {
    return this.db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) ?? null;
  }

  getProjectBySlug(slug) {
    return this.db.prepare('SELECT * FROM projects WHERE slug = ?').get(String(slug ?? '').trim().toLowerCase()) ?? null;
  }

  registerTenant({
    projectName,
    slug,
    description = '',
    ownerHandle = 'owner',
    ownerName = 'Owner',
    clientTool = 'MCP / Web',
  } = {}) {
    this._runFirewallOrThrow(
      null,
      'tenant.register',
      {
        projectName: String(projectName ?? ''),
        slug: String(slug ?? ''),
        description: String(description ?? ''),
        ownerHandle: String(ownerHandle ?? ''),
        ownerName: String(ownerName ?? ''),
        clientTool: String(clientTool ?? ''),
      },
      { redactSecrets: false }
    );
    const cleanName = inlineSingleLine(projectName);
    if (cleanName.length < 2 || cleanName.length > 120) {
      throw new PactError('Укажите название проекта (2–120 символов).');
    }
    const cleanDescription = String(description ?? '').trim().slice(0, 600);
    let baseSlug = String(slug || cleanName)
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '');
    if (!baseSlug) baseSlug = `workspace-${randomBytes(3).toString('hex')}`;
    const result = this._runTx(() => {
      const id = makeId('prj');
      const createdAt = new Date().toISOString();
      const insertStmt = this.db.prepare(
        `INSERT OR IGNORE INTO projects (id, slug, name, description, plan_tier, billing_status, trial_ends_at, seat_limit, created_at)
         VALUES (?, ?, ?, ?, 'oss_mit', 'free', NULL, 0, ?)`
      );
      let candidateSlug = baseSlug;
      let inserted = false;
      for (let attempt = 0; attempt < 16; attempt += 1) {
        const info = insertStmt.run(id, candidateSlug, cleanName, cleanDescription, createdAt);
        if (Number(info?.changes ?? 0) === 1) {
          inserted = true;
          break;
        }
        candidateSlug = `${baseSlug}-${randomBytes(3).toString('hex')}`;
      }
      if (!inserted) {
        throw new PactError('Не удалось выделить уникальный slug рабочего пространства.', { status: 409 });
      }
      const project = this.db.prepare('SELECT * FROM projects WHERE id = ?').get(id);
      const { actor, token } = this.createActor({
        projectId: project.id,
        handle: ownerHandle,
        displayName: ownerName,
        role: 'Workspace Owner',
        clientTool,
        trustTier: 'internal',
        isOwner: true,
      });
      this.appendAudit({
        projectId: project.id,
        actorId: actor.id,
        action: 'tenant.register',
        targetId: project.id,
        visibility: 'internal',
        canonicalPayload: { slug: project.slug, planTier: project.plan_tier, ownerHandle: actor.handle },
      });
      return { project, actor, token };
    });
    return result;
  }

  createActor({
    projectId,
    handle,
    displayName,
    role,
    clientTool,
    trustTier = 'internal',
    rawToken = null,
    isOwner = false,
    expiresAt = null,
    invitedByActorId = null,
  }) {
    const cleanHandle = String(handle ?? '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '');
    if (!cleanHandle) throw new PactError('Некорректный handle участника.');
    if (!isValidTrustTier(trustTier)) {
      throw new PactError(`Недопустимый trust_tier: ${trustTier}.`);
    }
    const selectCols =
      'id, project_id, handle, display_name, role, client_tool, trust_tier, token_preview, is_owner, expires_at, revoked_at, invited_by_actor_id, created_at';
    const existing = this.db
      .prepare(`SELECT ${selectCols} FROM actors WHERE project_id = ? AND handle = ?`)
      .get(projectId, cleanHandle);
    if (existing && !rawToken) {
      return { actor: existing, token: null };
    }

    const token = rawToken || `pb_${randomBytes(20).toString('hex')}`;
    const tokenHash = sha256Hex(token);
    const tokenPreview = `${token.slice(0, 7)}...${token.slice(-4)}`;
    const createdAt = new Date().toISOString();

    const safeDisplayName = displayName !== undefined && displayName !== null ? inlineSingleLine(displayName).slice(0, 80) : null;
    const safeRole = role !== undefined && role !== null ? inlineSingleLine(role).slice(0, 80) : null;
    const safeClientTool = clientTool !== undefined && clientTool !== null ? inlineSingleLine(clientTool).slice(0, 80) : null;

    if (existing && rawToken) {
      this.db
        .prepare(
          `UPDATE actors SET display_name = ?, role = ?, client_tool = ?, trust_tier = ?, token_hash = ?, token_preview = ?,
           is_owner = ?, expires_at = ?, revoked_at = NULL, invited_by_actor_id = ? WHERE id = ?`
        )
        .run(
          safeDisplayName || existing.display_name,
          safeRole || existing.role,
          safeClientTool || existing.client_tool,
          trustTier,
          tokenHash,
          tokenPreview,
          isOwner ? 1 : existing.is_owner,
          expiresAt,
          invitedByActorId ?? existing.invited_by_actor_id,
          existing.id
        );
      const updated = this.db.prepare(`SELECT ${selectCols} FROM actors WHERE id = ?`).get(existing.id);
      return { actor: updated, token };
    }

    const id = makeId('act');
    this.db
      .prepare(
        `INSERT INTO actors (id, project_id, handle, display_name, role, client_tool, trust_tier, token_hash, token_preview, is_owner, expires_at, revoked_at, invited_by_actor_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`
      )
      .run(
        id,
        projectId,
        cleanHandle,
        safeDisplayName || cleanHandle,
        safeRole || 'Contributor',
        safeClientTool || 'MCP Client',
        trustTier,
        tokenHash,
        tokenPreview,
        isOwner ? 1 : 0,
        expiresAt,
        invitedByActorId,
        createdAt
      );
    const actor = this.db.prepare(`SELECT ${selectCols} FROM actors WHERE id = ?`).get(id);
    return { actor, token };
  }

  inviteActor(
    callerActor,
    { handle, displayName, role = 'Contractor', clientTool = 'Codex / MCP', trustTier = 'partner', ttlDays = null } = {}
  ) {
    if (callerActor.trust_tier !== 'internal') {
      throw new PactError('Приглашать участников и выдавать токены могут только участники internal.', { status: 403 });
    }
    if (!isValidTrustTier(trustTier)) {
      throw new PactError(`Недопустимый trust_tier: ${trustTier}.`);
    }
    if (!this.getProjectById(callerActor.project_id)) {
      throw new PactError('Проект не найден.', { status: 404 });
    }

    const parsedTtl = ttlDays !== null && ttlDays !== undefined && ttlDays !== '' ? Number(ttlDays) : null;
    if (parsedTtl !== null && (!Number.isFinite(parsedTtl) || parsedTtl <= 0 || parsedTtl > 3650)) {
      throw new PactError('Некорректный ttlDays: укажите число от 1 до 3650 (или оставьте пустым для бессрочного токена).');
    }
    const rawHandle = String(handle ?? '').trim();
    const rawDisplayName = String(displayName ?? '').trim();
    const rawRole = String(role ?? 'Contractor').trim();
    const rawClientTool = String(clientTool ?? 'Codex / MCP').trim();
    this._runFirewallOrThrow(
      callerActor,
      'actor.invite',
      { handle: rawHandle, displayName: rawDisplayName, role: rawRole, clientTool: rawClientTool },
      { redactSecrets: false }
    );
    const cleanHandle = rawHandle.toLowerCase().replace(/[^a-z0-9_-]+/g, '');
    if (!cleanHandle || cleanHandle.length > 64) {
      throw new PactError('Некорректный handle участника (1–64 символа: a-z, 0-9, _, -).');
    }
    const cleanDisplayName = inlineSingleLine(rawDisplayName || cleanHandle).slice(0, 80);
    const cleanRole = inlineSingleLine(rawRole || 'Contractor').slice(0, 80);
    const cleanClientTool = inlineSingleLine(rawClientTool || 'Codex / MCP').slice(0, 80);
    const existingTarget = this.getActorByHandle(callerActor.project_id, cleanHandle);
    if (existingTarget) {
      if (existingTarget.is_owner && existingTarget.id !== callerActor.id) {
        throw new PactError('Нельзя перевыпустить токен владельца рабочего пространства.', { status: 403 });
      }
      if (existingTarget.is_owner && trustTier !== 'internal') {
        throw new PactError('Нельзя понизить уровень trust_tier владельца рабочего пространства ниже internal.', { status: 403 });
      }
      if (existingTarget.trust_tier === 'internal' && !callerActor.is_owner && existingTarget.id !== callerActor.id) {
        throw new PactError('Только владелец может перевыпускать токены других internal-участников.', { status: 403 });
      }
    }
    const expiresAt = parsedTtl ? new Date(Date.now() + parsedTtl * 86_400_000).toISOString() : null;
    const freshToken = `pb_${randomBytes(20).toString('hex')}`;
    const { actor, token } = this._runTx(() => {
      const created = this.createActor({
        projectId: callerActor.project_id,
        handle: cleanHandle,
        displayName: cleanDisplayName,
        role: cleanRole,
        clientTool: cleanClientTool,
        trustTier,
        rawToken: freshToken,
        expiresAt,
        invitedByActorId: callerActor.id,
      });
      this.appendAudit({
        projectId: callerActor.project_id,
        actorId: callerActor.id,
        action: 'actor.invite',
        targetId: created.actor.id,
        visibility: 'internal',
        canonicalPayload: { handle: created.actor.handle, trustTier, expiresAt },
      });
      return created;
    });
    this._emit('actor_updated', {
      projectId: callerActor.project_id,
      visibility: 'internal',
      payload: {
        id: actor.id,
        handle: actor.handle,
        trustTier,
        expiresAt,
        rotated: Boolean(existingTarget),
      },
    });
    return { actor, token };
  }

  revokeActor(callerActor, targetIdOrHandle) {
    if (callerActor.trust_tier !== 'internal') {
      throw new PactError('Отзывать токены могут только участники internal.', { status: 403 });
    }
    const key = String(targetIdOrHandle ?? '').trim();
    const target = this.db
      .prepare('SELECT * FROM actors WHERE project_id = ? AND (id = ? OR handle = ?)')
      .get(callerActor.project_id, key, key.toLowerCase());
    if (!target) {
      throw new PactError('Участник не найден.', { status: 404 });
    }
    if (target.id === callerActor.id) {
      throw new PactError('Нельзя отозвать собственный активный токен.');
    }
    if (target.is_owner && !callerActor.is_owner) {
      throw new PactError('Нельзя отозвать токен владельца рабочего пространства.', { status: 403 });
    }
    const nowIso = new Date().toISOString();
    this._runTx(() => {
      this.db.prepare('UPDATE actors SET revoked_at = ? WHERE id = ?').run(nowIso, target.id);
      this.db.prepare("UPDATE leases SET status = 'released' WHERE project_id = ? AND actor_id = ? AND status = 'active'").run(
        callerActor.project_id,
        target.id
      );
      this.appendAudit({
        projectId: callerActor.project_id,
        actorId: callerActor.id,
        action: 'actor.revoke',
        targetId: target.id,
        visibility: 'internal',
        canonicalPayload: { handle: target.handle, revokedAt: nowIso },
        createdAt: nowIso,
      });
    });
    this._emit('actor_revoked', {
      projectId: callerActor.project_id,
      visibility: 'internal',
      payload: { revokedActorId: target.id, handle: target.handle },
    });
    return { ok: true, id: target.id, handle: target.handle, revokedAt: nowIso };
  }

  authenticateToken(rawToken) {
    const token = String(rawToken ?? '').trim();
    if (!token) return null;
    const hash = sha256Hex(token);
    const row = this.db
      .prepare(
        `SELECT id, project_id, handle, display_name, role, client_tool, trust_tier, token_preview, is_owner, expires_at, revoked_at, invited_by_actor_id, created_at
         FROM actors WHERE token_hash = ?`
      )
      .get(hash);
    if (!row) return null;
    if (row.revoked_at) return null;
    if (row.expires_at && row.expires_at <= new Date().toISOString()) return null;
    return row;
  }

  getActorByHandle(projectId, handle) {
    return (
      this.db
        .prepare(
          `SELECT id, project_id, handle, display_name, role, client_tool, trust_tier, token_preview, is_owner, expires_at, revoked_at, invited_by_actor_id, created_at
           FROM actors WHERE project_id = ? AND handle = ?`
        )
        .get(projectId, String(handle ?? '').trim().toLowerCase()) ?? null
    );
  }

  listActorsForProject(projectId, viewerTier = 'internal') {
    const nowIso = new Date().toISOString();
    const rows = this.db
      .prepare(
        `SELECT id, project_id, handle, display_name, role, client_tool, trust_tier, token_preview, is_owner, expires_at, revoked_at, invited_by_actor_id, created_at
         FROM actors WHERE project_id = ? ORDER BY created_at ASC`
      )
      .all(projectId);
    return rows.map((r) => {
      const status = r.revoked_at ? 'revoked' : r.expires_at && r.expires_at <= nowIso ? 'expired' : 'active';
      return {
        ...r,
        status,
        token_preview: viewerTier !== 'internal' ? '[скрыто]' : r.token_preview,
      };
    });
  }

  exportProjectBundle(callerActor) {
    if (callerActor.trust_tier !== 'internal') {
      throw new PactError('Полный экспорт проекта доступен только участникам internal.', { status: 403 });
    }
    const project = this.getProjectById(callerActor.project_id);
    const actorMap = this._actorMap(callerActor.project_id);
    const allCapsules = this.db
      .prepare('SELECT * FROM capsules WHERE project_id = ? ORDER BY created_at DESC')
      .all(callerActor.project_id)
      .map((r) => this._hydrateCapsule(r, 'internal', actorMap));
    const allLeases = this.db
      .prepare('SELECT * FROM leases WHERE project_id = ? ORDER BY created_at DESC')
      .all(callerActor.project_id)
      .map((r) => this._hydrateLease(r, 'internal', actorMap));
    const allAuditEvents = this.db
      .prepare('SELECT * FROM audit_chain WHERE project_id = ? ORDER BY seq DESC')
      .all(callerActor.project_id)
      .map((r) => ({
        seq: r.seq,
        actorHandle: actorMap.get(r.actor_id)?.handle ?? 'system',
        action: r.action,
        targetId: r.target_id,
        visibility: r.visibility,
        payloadDigest: r.payload_digest.slice(0, 12),
        entryHash: r.entry_hash.slice(0, 12),
        prevHash: r.prev_hash.slice(0, 12),
        createdAt: r.created_at,
      }));
    return {
      exportedAt: new Date().toISOString(),
      version: '1.0.0',
      project,
      actors: this.listActorsForProject(callerActor.project_id, 'internal'),
      capsules: allCapsules,
      leases: allLeases,
      handoffs: this.listHandoffs(callerActor, { status: 'all' }),
      auditStatus: this.verifyAuditChain(callerActor.project_id),
      auditEvents: allAuditEvents,
    };
  }

  appendAudit({ projectId, actorId, action, targetId, visibility = 'internal', canonicalPayload = {}, createdAt = new Date().toISOString() }) {
    return this._runTx(() => {
      const last = this.db
        .prepare('SELECT seq, entry_hash FROM audit_chain WHERE project_id = ? ORDER BY seq DESC LIMIT 1')
        .get(projectId);
      const prevHash = last ? last.entry_hash : '0'.repeat(64);
      const payloadDigest = sha256Hex(JSON.stringify(canonicalPayload));
      const maxGlobal = this.db.prepare('SELECT COALESCE(MAX(seq), 0) AS max_seq FROM audit_chain').get();
      const nextSeq = Number(maxGlobal.max_seq) + 1;
      const entryHash = sha256Hex(
        `${nextSeq}|${projectId}|${actorId}|${action}|${targetId}|${visibility}|${payloadDigest}|${prevHash}|${createdAt}`
      );

      const info = this.db
        .prepare(
          `INSERT INTO audit_chain (seq, project_id, actor_id, action, target_id, visibility, payload_digest, prev_hash, entry_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(nextSeq, projectId, actorId, action, targetId, visibility, payloadDigest, prevHash, entryHash, createdAt);

      return {
        seq: Number(info.lastInsertRowid),
        projectId,
        actorId,
        action,
        targetId,
        visibility,
        payloadDigest,
        prevHash,
        entryHash,
        createdAt,
      };
    });
  }

  verifyAuditChain(projectId) {
    const rows = this.db
      .prepare('SELECT * FROM audit_chain WHERE project_id = ? ORDER BY seq ASC')
      .all(projectId);
    let expectedPrev = '0'.repeat(64);
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          intact: false,
          checkedCount: rows.length,
          tipHash: expectedPrev,
          brokenAtSeq: row.seq,
          reason: 'prev_hash_mismatch',
        };
      }
      const recomputed = sha256Hex(
        `${row.seq}|${row.project_id}|${row.actor_id}|${row.action}|${row.target_id}|${row.visibility}|${row.payload_digest}|${row.prev_hash}|${row.created_at}`
      );
      if (recomputed !== row.entry_hash) {
        return {
          intact: false,
          checkedCount: rows.length,
          tipHash: expectedPrev,
          brokenAtSeq: row.seq,
          reason: 'entry_hash_mismatch',
        };
      }
      expectedPrev = row.entry_hash;
    }
    return {
      intact: true,
      checkedCount: rows.length,
      tipHash: expectedPrev,
      brokenAtSeq: null,
      reason: null,
    };
  }

  recordSecurityEvent({ projectId, actorId, surface, verdict, riskScore, rules, excerptRedacted }) {
    const id = makeId('sec');
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO security_events (id, project_id, actor_id, surface, verdict, risk_score, rules_triggered_json, excerpt_redacted, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, projectId, actorId, surface, verdict, riskScore, JSON.stringify(rules), excerptRedacted, createdAt);
    this.appendAudit({
      projectId,
      actorId,
      action: verdict.startsWith('blocked') ? 'firewall.quarantine' : 'firewall.redact',
      targetId: id,
      visibility: 'internal',
      canonicalPayload: { surface, verdict, riskScore, rules },
      createdAt,
    });
    this._emit('security_event', {
      projectId,
      visibility: 'internal',
      payload: { id, surface, verdict, riskScore, rules },
    });
    return { id, projectId, actorId, surface, verdict, riskScore, rules, excerptRedacted, createdAt };
  }

  _runFirewallOrThrow(actor, surface, textFields, { redactSecrets = false } = {}) {
    const scan = inspectPayload(textFields, { redactSecrets });
    const hasActor = Boolean(actor && actor.project_id && actor.id);
    if (!scan.allowed) {
      const event = hasActor
        ? this.recordSecurityEvent({
            projectId: actor.project_id,
            actorId: actor.id,
            surface,
            verdict: scan.verdict,
            riskScore: scan.riskScore,
            rules: scan.rules,
            excerptRedacted: scan.safeExcerpt,
          })
        : null;
      const reasonRu =
        scan.verdict === 'blocked_injection'
          ? 'Firewall заблокировал подозрительную prompt-инъекцию или скрытые управляющие символы.'
          : 'Firewall обнаружил секрет/ключ и заблокировал запись. Уберите токен или включите redactSecrets.';
      throw new FirewallBlockedError(reasonRu, {
        eventId: event ? event.id : null,
        verdict: scan.verdict,
        riskScore: scan.riskScore,
        rules: scan.rules,
        excerptRedacted: scan.safeExcerpt,
      });
    }
    if (scan.verdict === 'redacted_secret' && hasActor) {
      this.recordSecurityEvent({
        projectId: actor.project_id,
        actorId: actor.id,
        surface,
        verdict: scan.verdict,
        riskScore: scan.riskScore,
        rules: scan.rules,
        excerptRedacted: scan.safeExcerpt,
      });
    }
    return scan;
  }

  _hydrateCapsule(row, actorTier, actorMap) {
    const author = actorMap.get(row.author_actor_id);
    const rawPointers = safeJsonParse(row.pointers_json, []);
    const projectedPointers = projectPointersForActor(rawPointers, actorTier);
    return {
      id: row.id,
      projectId: row.project_id,
      authorActorId: row.author_actor_id,
      authorHandle: author?.handle ?? 'unknown',
      authorName: author?.display_name ?? 'Unknown',
      authorTool: author?.client_tool ?? '',
      kind: row.kind,
      status: row.status,
      visibility: row.visibility,
      title: row.title,
      summary: row.summary,
      rationale: row.rationale,
      tags: safeJsonParse(row.tags_json, []),
      pointers: projectedPointers,
      supersedesId: row.supersedes_id ?? null,
      tokenEstimate: row.token_estimate,
      createdAt: row.created_at,
    };
  }

  _actorMap(projectId) {
    const actors = this.db
      .prepare('SELECT id, handle, display_name, role, client_tool, trust_tier FROM actors WHERE project_id = ?')
      .all(projectId);
    return new Map(actors.map((a) => [a.id, a]));
  }

  publishCapsule(actor, input = {}) {
    const kind = String(input.kind ?? 'decision').trim();
    if (!VALID_KINDS.includes(kind)) {
      throw new PactError(`Недопустимый тип капсулы "${kind}".`);
    }
    const visibility = String(input.visibility ?? (actor.trust_tier === 'internal' ? 'internal' : actor.trust_tier)).trim();
    if (!isValidTrustTier(visibility)) {
      throw new PactError(`Недопустимый уровень видимости "${visibility}".`);
    }
    if (!canPublishVisibility(actor.trust_tier, visibility)) {
      throw new PactError(
        `Участник с уровнем "${actor.trust_tier}" не может публиковать капсулы уровня "${visibility}".`,
        { code: 'NDA_BOUNDARY_VIOLATION', status: 403 }
      );
    }

    const title = String(input.title ?? '').trim();
    const summary = String(input.summary ?? '').trim();
    const rationale = String(input.rationale ?? '').trim();
    if (title.length < 3 || title.length > 160) {
      throw new PactError('Заголовок должен быть длиной от 3 до 160 символов.');
    }
    if (summary.length < 5 || summary.length > 1200) {
      throw new PactError('Резюме должно быть длиной от 5 до 1200 символов.');
    }
    const rawTagsList = Array.isArray(input.tags)
      ? input.tags.map((t) => String(t).trim()).filter(Boolean)
      : String(input.tags ?? '')
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean);
    const dedupRawTags = [];
    const seenTagKeys = new Set();
    for (const t of rawTagsList) {
      const k = t.toLowerCase();
      if (seenTagKeys.has(k)) continue;
      seenTagKeys.add(k);
      dedupRawTags.push(t);
      if (dedupRawTags.length >= 10) break;
    }

    const rawPointersInput = Array.isArray(input.pointers) ? input.pointers : [];
    const pointers = rawPointersInput
      .map(normalizePointer)
      .filter(Boolean)
      .slice(0, 10);

    const pointersText = extractPointerScanText(rawPointersInput);
    const scan = this._runFirewallOrThrow(
      actor,
      input.surface ?? 'capsule.publish',
      { title, summary, rationale, pointersText, tags: dedupRawTags.join(' ') },
      { redactSecrets: Boolean(input.redactSecrets) }
    );

    const shouldRedact = Boolean(input.redactSecrets) || scan.verdict === 'redacted_secret';
    const cleanTitle = scan.sanitizedFields.title;
    const cleanSummary = scan.sanitizedFields.summary;
    const cleanRationale = scan.sanitizedFields.rationale;
    const cleanTags = shouldRedact
      ? scrubStringList(dedupRawTags, { preserveCleanLower: true, maxItems: 10 })
      : dedupRawTags.map((t) => t.toLowerCase());
    const cleanPointers = shouldRedact ? scrubPointerList(pointers) : pointers;
    const supersedesId = input.supersedesId ? String(input.supersedesId).trim() : null;
    const status = input.status === 'draft' ? 'draft' : 'active';

    const capsuleId = makeId('cap');
    const createdAt = resolveTrustedTimestamp(input.createdAt);
    const tokenEstimate = estimateTokens(`${cleanTitle}\n${cleanSummary}\n${cleanRationale}\n${cleanPointers.map(formatPointerLine).join('\n')}`);

    const saved = this._runTx(() => {
      if (supersedesId) {
        const oldRow = this.db
          .prepare('SELECT id, visibility FROM capsules WHERE id = ? AND project_id = ?')
          .get(supersedesId, actor.project_id);
        if (!oldRow || !canAccessVisibility(actor.trust_tier, oldRow.visibility)) {
          throw new PactError(`Капсула для замены "${supersedesId}" не найдена или недоступна по уровню NDA.`, {
            code: 'NOT_FOUND',
            status: 404,
          });
        }
        if (status === 'active') {
          this.db.prepare("UPDATE capsules SET status = 'superseded' WHERE id = ?").run(supersedesId);
        }
      }

      this.db
        .prepare(
          `INSERT INTO capsules
           (id, project_id, author_actor_id, kind, status, visibility, title, summary, rationale, tags_json, pointers_json, supersedes_id, token_estimate, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          capsuleId,
          actor.project_id,
          actor.id,
          kind,
          status,
          visibility,
          cleanTitle,
          cleanSummary,
          cleanRationale,
          JSON.stringify(cleanTags),
          JSON.stringify(cleanPointers),
          supersedesId,
          tokenEstimate,
          createdAt
        );

      this.appendAudit({
        projectId: actor.project_id,
        actorId: actor.id,
        action: supersedesId ? 'capsule.supersede' : 'capsule.publish',
        targetId: capsuleId,
        visibility,
        canonicalPayload: { kind, visibility, title: cleanTitle, supersedesId, status, tokenEstimate },
        createdAt,
      });

      return this.db.prepare('SELECT * FROM capsules WHERE id = ?').get(capsuleId);
    });

    const hydrated = this._hydrateCapsule(saved, actor.trust_tier, this._actorMap(actor.project_id));
    this._emit('capsule_published', {
      projectId: actor.project_id,
      visibility,
      payload: { id: capsuleId, kind, title: cleanTitle, supersedesId },
    });
    return {
      capsule: hydrated,
      firewall: {
        verdict: scan.verdict,
        rules: scan.rules,
      },
    };
  }

  listCapsules(actor, { kind = '', status = 'active', search = '', limit = 50 } = {}) {
    const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 50, 1), 200);
    const vis = allowedVisibilities(actor.trust_tier);
    if (vis.length === 0) return [];
    const visPlaceholders = vis.map(() => '?').join(', ');
    const clauses = ['c.project_id = ?', `c.visibility IN (${visPlaceholders})`];
    const params = [actor.project_id, ...vis];

    if (kind && VALID_KINDS.includes(kind)) {
      clauses.push('c.kind = ?');
      params.push(kind);
    }
    if (status && status !== 'all') {
      clauses.push('c.status = ?');
      params.push(status);
    }

    const ftsQuery = toSafeFtsQuery(search);
    let rows;
    if (ftsQuery) {
      rows = this.db
        .prepare(
          `SELECT c.*, bm25(capsules_fts) AS rank
           FROM capsules_fts
           JOIN capsules c ON c.id = capsules_fts.capsule_id
           WHERE capsules_fts MATCH ? AND ${clauses.join(' AND ')}
           ORDER BY rank ASC, c.created_at DESC
           LIMIT ?`
        )
        .all(ftsQuery, ...params, safeLimit);
    } else if (String(search ?? '').trim()) {
      const like = `%${escapeLikePattern(String(search).trim())}%`;
      rows = this.db
        .prepare(
          `SELECT c.*
           FROM capsules c
           WHERE ${clauses.join(' AND ')} AND (c.title LIKE ? ESCAPE '\\' OR c.summary LIKE ? ESCAPE '\\' OR c.rationale LIKE ? ESCAPE '\\' OR c.tags_json LIKE ? ESCAPE '\\')
           ORDER BY c.created_at DESC
           LIMIT ?`
        )
        .all(...params, like, like, like, like, safeLimit);
    } else {
      rows = this.db
        .prepare(
          `SELECT c.*
           FROM capsules c
           WHERE ${clauses.join(' AND ')}
           ORDER BY c.created_at DESC
           LIMIT ?`
        )
        .all(...params, safeLimit);
    }

    const actorMap = this._actorMap(actor.project_id);
    return rows.map((r) => this._hydrateCapsule(r, actor.trust_tier, actorMap));
  }

  expireStaleLeases(projectId) {
    const nowIso = new Date().toISOString();
    this.db
      .prepare("UPDATE leases SET status = 'released' WHERE project_id = ? AND status = 'active' AND expires_at <= ?")
      .run(projectId, nowIso);
  }

  _hydrateLease(row, actorTier, actorMap) {
    const owner = actorMap.get(row.actor_id);
    const hidden = !canAccessVisibility(actorTier, row.visibility);
    return {
      id: row.id,
      projectId: row.project_id,
      actorId: row.actor_id,
      actorHandle: hidden ? 'internal-team' : owner?.handle ?? 'unknown',
      actorName: hidden ? 'Внутренняя команда' : owner?.display_name ?? 'Unknown',
      actorTool: hidden ? 'NDA' : owner?.client_tool ?? '',
      scope: hidden ? `[INTERNAL_REF:${shortSha256(row.scope)}]` : row.scope,
      intent: hidden ? 'Занято внутренним потоком команды' : row.intent,
      visibility: row.visibility,
      status: row.status,
      redactedByNda: hidden,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  listLeases(actor, { includeReleased = false } = {}) {
    this.expireStaleLeases(actor.project_id);
    const vis = allowedVisibilities(actor.trust_tier);
    if (vis.length === 0) return [];
    const visPlaceholders = vis.map(() => '?').join(', ');
    const sql = includeReleased
      ? `SELECT * FROM leases WHERE project_id = ? AND visibility IN (${visPlaceholders}) ORDER BY created_at DESC LIMIT 100`
      : `SELECT * FROM leases WHERE project_id = ? AND status = 'active' AND visibility IN (${visPlaceholders}) ORDER BY expires_at ASC`;
    const rows = this.db.prepare(sql).all(actor.project_id, ...vis);
    const actorMap = this._actorMap(actor.project_id);
    return rows.map((r) => this._hydrateLease(r, actor.trust_tier, actorMap));
  }

  claimLease(actor, input = {}) {
    const parsedScope = parseScope(input.scope);
    const intent = String(input.intent ?? '').trim();
    if (intent.length < 3 || intent.length > 280) {
      throw new PactError('Укажите краткую цель блокировки (intent, 3–280 символов).');
    }
    const visibility = String(input.visibility ?? (actor.trust_tier === 'internal' ? 'partner' : actor.trust_tier)).trim();
    if (!isValidTrustTier(visibility) || !canPublishVisibility(actor.trust_tier, visibility)) {
      throw new PactError(`Недопустимый уровень видимости lease: "${visibility}".`, { status: 403 });
    }
    const ttlMinutes = Math.min(Math.max(Number.parseInt(input.ttlMinutes, 10) || 30, 1), 480);

    const scan = this._runFirewallOrThrow(actor, input.surface ?? 'lease.claim', {
      scope: parsedScope.raw,
      intent,
    });

    const outcome = this._runTx(() => {
      this.expireStaleLeases(actor.project_id);
      const activeRows = this.db
        .prepare("SELECT * FROM leases WHERE project_id = ? AND status = 'active'")
        .all(actor.project_id);
      const actorMap = this._actorMap(actor.project_id);

      const conflicts = [];
      let existingOwnExact = null;

      for (const row of activeRows) {
        if (row.actor_id === actor.id && row.scope.toLowerCase() === parsedScope.raw.toLowerCase()) {
          existingOwnExact = row;
          continue;
        }
        if (row.actor_id !== actor.id && scopesOverlap(row.scope, parsedScope)) {
          conflicts.push(this._hydrateLease(row, actor.trust_tier, actorMap));
        }
      }

      if (conflicts.length > 0) {
        this.appendAudit({
          projectId: actor.project_id,
          actorId: actor.id,
          action: 'lease.conflict',
          targetId: conflicts[0].id,
          visibility: actor.trust_tier,
          canonicalPayload: { requestedScope: parsedScope.raw, conflictCount: conflicts.length },
        });
        return {
          ok: false,
          conflict: true,
          requestedScope: parsedScope.raw,
          conflicts,
          message: `Обнаружена коллизия: участок "${parsedScope.raw}" пересекается с активной блокировкой.`,
        };
      }

      const now = new Date();
      const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000).toISOString();
      const createdAt = now.toISOString();

      let leaseRow;
      if (existingOwnExact) {
        this.db
          .prepare('UPDATE leases SET intent = ?, visibility = ?, expires_at = ? WHERE id = ?')
          .run(scan.sanitizedFields.intent, visibility, expiresAt, existingOwnExact.id);
        leaseRow = this.db.prepare('SELECT * FROM leases WHERE id = ?').get(existingOwnExact.id);
        this.appendAudit({
          projectId: actor.project_id,
          actorId: actor.id,
          action: 'lease.renew',
          targetId: leaseRow.id,
          visibility,
          canonicalPayload: { scope: parsedScope.raw, expiresAt },
          createdAt,
        });
      } else {
        const id = makeId('lse');
        this.db
          .prepare(
            `INSERT INTO leases (id, project_id, actor_id, scope, intent, visibility, status, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)`
          )
          .run(id, actor.project_id, actor.id, parsedScope.raw, scan.sanitizedFields.intent, visibility, createdAt, expiresAt);
        leaseRow = this.db.prepare('SELECT * FROM leases WHERE id = ?').get(id);
        this.appendAudit({
          projectId: actor.project_id,
          actorId: actor.id,
          action: 'lease.claim',
          targetId: id,
          visibility,
          canonicalPayload: { scope: parsedScope.raw, intent: scan.sanitizedFields.intent, expiresAt },
          createdAt,
        });
      }

      return { ok: true, conflict: false, lease: this._hydrateLease(leaseRow, actor.trust_tier, actorMap) };
    });

    if (outcome.ok) {
      this._emit('lease_updated', {
        projectId: actor.project_id,
        visibility,
        payload: { id: outcome.lease.id, scope: outcome.lease.scope, status: outcome.lease.status },
      });
    }
    return outcome;
  }

  releaseLease(actor, leaseId) {
    const row = this.db
      .prepare('SELECT * FROM leases WHERE id = ? AND project_id = ?')
      .get(leaseId, actor.project_id);
    if (!row) {
      throw new PactError('Блокировка не найдена.', { status: 404 });
    }
    if (row.actor_id !== actor.id && actor.trust_tier !== 'internal') {
      throw new PactError('Снять чужую блокировку может только владелец или участник internal.', { status: 403 });
    }
    this._runTx(() => {
      this.db.prepare("UPDATE leases SET status = 'released' WHERE id = ?").run(row.id);
      this.appendAudit({
        projectId: actor.project_id,
        actorId: actor.id,
        action: 'lease.release',
        targetId: row.id,
        visibility: row.visibility,
        canonicalPayload: { scope: row.scope },
      });
    });
    this._emit('lease_updated', {
      projectId: actor.project_id,
      visibility: row.visibility,
      payload: { id: row.id, scope: row.scope, status: 'released' },
    });
    return { ok: true, id: row.id, scope: row.scope, status: 'released' };
  }

  _hydrateHandoff(row, actorTier, actorMap) {
    const fromActor = actorMap.get(row.from_actor_id);
    const claimedBy = row.claimed_by_actor_id ? actorMap.get(row.claimed_by_actor_id) : null;
    const rawPointers = safeJsonParse(row.pointers_json, []);
    const capsuleIds = safeJsonParse(row.capsule_ids_json, []);
    const visibleCapsuleIds = capsuleIds.filter((cid) => {
      const cap = this.db.prepare('SELECT visibility FROM capsules WHERE id = ?').get(cid);
      return cap && canAccessVisibility(actorTier, cap.visibility);
    });
    return {
      id: row.id,
      projectId: row.project_id,
      fromActorId: row.from_actor_id,
      fromHandle: fromActor?.handle ?? 'unknown',
      fromName: fromActor?.display_name ?? 'Unknown',
      fromTool: fromActor?.client_tool ?? '',
      toActorHandle: row.to_actor_handle,
      visibility: row.visibility,
      title: row.title,
      objective: row.objective,
      capsuleIds: visibleCapsuleIds,
      pointers: projectPointersForActor(rawPointers, actorTier),
      acceptanceCriteria: safeJsonParse(row.acceptance_criteria_json, []),
      status: row.status,
      claimedByHandle: claimedBy?.handle ?? null,
      resolutionNote: row.resolution_note,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listHandoffs(actor, { status = 'all' } = {}) {
    const vis = allowedVisibilities(actor.trust_tier);
    if (vis.length === 0) return [];
    const visPlaceholders = vis.map(() => '?').join(', ');
    const sql =
      status && status !== 'all' && VALID_HANDOFF_STATUSES.includes(status)
        ? `SELECT * FROM handoffs WHERE project_id = ? AND status = ? AND visibility IN (${visPlaceholders}) ORDER BY updated_at DESC`
        : `SELECT * FROM handoffs WHERE project_id = ? AND visibility IN (${visPlaceholders}) ORDER BY updated_at DESC`;
    const rows =
      status && status !== 'all' && VALID_HANDOFF_STATUSES.includes(status)
        ? this.db.prepare(sql).all(actor.project_id, status, ...vis)
        : this.db.prepare(sql).all(actor.project_id, ...vis);
    const actorMap = this._actorMap(actor.project_id);
    return rows.map((r) => this._hydrateHandoff(r, actor.trust_tier, actorMap));
  }

  getHandoffById(actor, handoffId) {
    const row = this.db
      .prepare('SELECT * FROM handoffs WHERE id = ? AND project_id = ?')
      .get(handoffId, actor.project_id);
    if (!row || !canAccessVisibility(actor.trust_tier, row.visibility)) {
      return null;
    }
    return this._hydrateHandoff(row, actor.trust_tier, this._actorMap(actor.project_id));
  }

  createHandoff(actor, input = {}) {
    const title = String(input.title ?? '').trim();
    const objective = String(input.objective ?? '').trim();
    const rawToActorHandle = String(input.toActorHandle ?? '').trim();
    const toActorHandle = rawToActorHandle.toLowerCase();
    if (title.length < 3 || title.length > 160) {
      throw new PactError('Заголовок эстафеты должен быть от 3 до 160 символов.');
    }
    if (objective.length < 5 || objective.length > 1200) {
      throw new PactError('Описание задачи (objective) должно быть от 5 до 1200 символов.');
    }
    this._runFirewallOrThrow(
      actor,
      input.surface ?? 'handoff.create',
      { toActorHandle: rawToActorHandle },
      { redactSecrets: false }
    );
    if (!/^[a-z0-9_-]{1,64}$/.test(toActorHandle)) {
      throw new PactError('Укажите корректного получателя toActorHandle (1–64 символа: a-z, 0-9, _, -).');
    }
    const visibility = String(input.visibility ?? (actor.trust_tier === 'internal' ? 'partner' : actor.trust_tier)).trim();
    if (!isValidTrustTier(visibility) || !canPublishVisibility(actor.trust_tier, visibility)) {
      throw new PactError(`Недопустимый уровень видимости эстафеты: "${visibility}".`, {
        code: 'NDA_BOUNDARY_VIOLATION',
        status: 403,
      });
    }

    const capsuleIds = [...new Set((Array.isArray(input.capsuleIds) ? input.capsuleIds : []).map((x) => String(x).trim()).filter(Boolean))];
    for (const cid of capsuleIds) {
      const cap = this.db
        .prepare('SELECT id, visibility FROM capsules WHERE id = ? AND project_id = ?')
        .get(cid, actor.project_id);
      if (!cap || !canAccessVisibility(actor.trust_tier, cap.visibility)) {
        throw new PactError(`Связанная капсула "${cid}" не найдена или недоступна.`);
      }
      if (!canAccessVisibility(visibility, cap.visibility)) {
        throw new PactError(
          `Нарушение границы NDA: нельзя прикрепить капсулу "${cid}" (${cap.visibility}) к эстафете уровня "${visibility}".`,
          { code: 'NDA_BOUNDARY_VIOLATION', status: 403 }
        );
      }
    }

    const rawPointersInput = Array.isArray(input.pointers) ? input.pointers : [];
    const pointers = rawPointersInput
      .map(normalizePointer)
      .filter(Boolean)
      .slice(0, 10);
    const acceptanceCriteria = (Array.isArray(input.acceptanceCriteria) ? input.acceptanceCriteria : [])
      .map((s) => String(s).trim())
      .filter(Boolean)
      .slice(0, 10);

    const scan = this._runFirewallOrThrow(
      actor,
      input.surface ?? 'handoff.create',
      {
        title,
        objective,
        acceptanceCriteria: acceptanceCriteria.join('\n'),
        pointersText: extractPointerScanText(rawPointersInput),
      },
      { redactSecrets: Boolean(input.redactSecrets) }
    );

    const shouldRedactPointers = Boolean(input.redactSecrets) || scan.verdict === 'redacted_secret';
    const cleanPointers = shouldRedactPointers ? scrubPointerList(pointers) : pointers;

    const id = makeId('hof');
    const createdAt = resolveTrustedTimestamp(input.createdAt);
    const row = this._runTx(() => {
      this.db
        .prepare(
          `INSERT INTO handoffs
           (id, project_id, from_actor_id, to_actor_handle, visibility, title, objective, capsule_ids_json, pointers_json, acceptance_criteria_json, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`
        )
        .run(
          id,
          actor.project_id,
          actor.id,
          toActorHandle,
          visibility,
          scan.sanitizedFields.title,
          scan.sanitizedFields.objective,
          JSON.stringify(capsuleIds),
          JSON.stringify(cleanPointers),
          JSON.stringify(
            scan.sanitizedFields.acceptanceCriteria
              ? scan.sanitizedFields.acceptanceCriteria.split('\n').filter(Boolean)
              : []
          ),
          createdAt,
          createdAt
        );

      this.appendAudit({
        projectId: actor.project_id,
        actorId: actor.id,
        action: 'handoff.create',
        targetId: id,
        visibility,
        canonicalPayload: { toActorHandle, title: scan.sanitizedFields.title, capsuleIds, visibility },
        createdAt,
      });

      return this.db.prepare('SELECT * FROM handoffs WHERE id = ?').get(id);
    });
    const handoff = this._hydrateHandoff(row, actor.trust_tier, this._actorMap(actor.project_id));
    this._emit('handoff_updated', {
      projectId: actor.project_id,
      visibility,
      payload: { id, status: 'open', toActorHandle },
    });
    return { handoff, firewall: { verdict: scan.verdict, rules: scan.rules } };
  }

  updateHandoff(actor, handoffId, { status, resolutionNote = '' } = {}) {
    const row = this.db
      .prepare('SELECT * FROM handoffs WHERE id = ? AND project_id = ?')
      .get(handoffId, actor.project_id);
    if (!row || !canAccessVisibility(actor.trust_tier, row.visibility)) {
      throw new PactError('Эстафета не найдена или недоступна по уровню NDA.', { status: 404 });
    }
    if (!VALID_HANDOFF_STATUSES.includes(status)) {
      throw new PactError(`Недопустимый статус эстафеты "${status}".`);
    }
    const cleanNote = String(resolutionNote ?? '').slice(0, 1200);
    const scan = this._runFirewallOrThrow(actor, 'handoff.update', { resolutionNote: cleanNote });
    const updatedAt = new Date().toISOString();
    const claimedById = status === 'claimed' || status === 'completed' ? actor.id : row.claimed_by_actor_id;

    const updated = this._runTx(() => {
      this.db
        .prepare('UPDATE handoffs SET status = ?, claimed_by_actor_id = ?, resolution_note = ?, updated_at = ? WHERE id = ?')
        .run(status, claimedById, scan.sanitizedFields.resolutionNote, updatedAt, row.id);

      this.appendAudit({
        projectId: actor.project_id,
        actorId: actor.id,
        action: `handoff.${status}`,
        targetId: row.id,
        visibility: row.visibility,
        canonicalPayload: { status, resolutionNote: scan.sanitizedFields.resolutionNote },
        createdAt: updatedAt,
      });

      return this.db.prepare('SELECT * FROM handoffs WHERE id = ?').get(row.id);
    });
    const handoff = this._hydrateHandoff(updated, actor.trust_tier, this._actorMap(actor.project_id));
    this._emit('handoff_updated', {
      projectId: actor.project_id,
      visibility: row.visibility,
      payload: { id: row.id, status },
    });
    return handoff;
  }

  listSecurityEvents(actor, { limit = 40 } = {}) {
    const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 40, 1), 100);
    const actorMap = this._actorMap(actor.project_id);
    if (actor.trust_tier === 'internal') {
      const rows = this.db
        .prepare('SELECT * FROM security_events WHERE project_id = ? ORDER BY created_at DESC LIMIT ?')
        .all(actor.project_id, safeLimit);
      return rows.map((r) => ({
        id: r.id,
        actorHandle: actorMap.get(r.actor_id)?.handle ?? 'unknown',
        surface: r.surface,
        verdict: r.verdict,
        riskScore: r.risk_score,
        rules: safeJsonParse(r.rules_triggered_json, []),
        excerptRedacted: r.excerpt_redacted,
        createdAt: r.created_at,
      }));
    }
    const rows = this.db
      .prepare('SELECT * FROM security_events WHERE project_id = ? AND actor_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(actor.project_id, actor.id, safeLimit);
    return rows.map((r) => ({
      id: r.id,
      actorHandle: actor.handle,
      surface: r.surface,
      verdict: r.verdict,
      riskScore: r.risk_score,
      rules: safeJsonParse(r.rules_triggered_json, []),
      excerptRedacted: r.excerpt_redacted,
      createdAt: r.created_at,
    }));
  }

  listAuditEvents(actor, { limit = 50 } = {}) {
    const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 50, 1), 200);
    const vis = allowedVisibilities(actor.trust_tier);
    if (vis.length === 0) return [];
    const visPlaceholders = vis.map(() => '?').join(', ');
    const rows = this.db
      .prepare(`SELECT * FROM audit_chain WHERE project_id = ? AND visibility IN (${visPlaceholders}) ORDER BY seq DESC LIMIT ?`)
      .all(actor.project_id, ...vis, safeLimit);
    const actorMap = this._actorMap(actor.project_id);
    return rows.map((r) => ({
      seq: r.seq,
      actorHandle: actorMap.get(r.actor_id)?.handle ?? 'system',
      action: r.action,
      targetId: r.target_id,
      visibility: r.visibility,
      payloadDigest: r.payload_digest.slice(0, 12),
      entryHash: r.entry_hash.slice(0, 12),
      prevHash: r.prev_hash.slice(0, 12),
      createdAt: r.created_at,
    }));
  }

  compileContextPack(actor, { focusQuery = '', tokenBudget = 1200 } = {}) {
    const budget = Math.min(Math.max(Number.parseInt(tokenBudget, 10) || 1200, 200), 6000);
    const project = this.getProjectById(actor.project_id);
    const allActive = this.listCapsules(actor, { status: 'active', limit: 100 });
    const vis = allowedVisibilities(actor.trust_tier);
    const totalVisibleCapsules =
      vis.length === 0
        ? 0
        : Number(
            this.db
              .prepare(
                `SELECT COUNT(*) AS cnt FROM capsules WHERE project_id = ? AND status = 'active' AND visibility IN (${vis.map(() => '?').join(', ')})`
              )
              .get(actor.project_id, ...vis)?.cnt ?? 0
          );
    const leases = this.listLeases(actor);
    const handoffs = this.listHandoffs(actor).filter((h) => h.status === 'open' || h.status === 'claimed');

    let ranked = allActive;
    if (String(focusQuery ?? '').trim()) {
      const matched = this.listCapsules(actor, { status: 'active', search: focusQuery, limit: 50 });
      const matchedIds = new Set(matched.map((m) => m.id));
      ranked = [...matched, ...allActive.filter((c) => !matchedIds.has(c.id))];
    }

    const deadEnds = ranked.filter((c) => c.kind === 'dead_end');
    const core = ranked.filter((c) => c.kind !== 'dead_end');

    const headerLines = [
      `# PactBridge Context Pack: ${inlineSingleLine(project?.name ?? 'Project')}`,
      `Actor: @${inlineSingleLine(actor.handle)} (${inlineSingleLine(actor.client_tool)}) | NDA Ring: ${actor.trust_tier}${focusQuery ? ` | Focus: "${inlineSingleLine(focusQuery)}"` : ''}`,
      '',
    ];

    const sections = [];
    const includedCapsules = [];
    const includedLeases = [];
    const includedHandoffs = [];
    let currentChars = headerLines.join('\n').length;
    const maxChars = budget * 4;

    const tryPushBlock = (title, items, formatItem, onInclude) => {
      if (items.length === 0) return;
      const blockLines = [`## ${title}`];
      let addedAny = false;
      for (const item of items) {
        const line = formatItem(item);
        const addedLen = line.length + 1 + (addedAny ? 0 : blockLines[0].length + 2);
        if (currentChars + addedLen > maxChars) break;
        blockLines.push(line);
        currentChars += line.length + 1;
        addedAny = true;
        onInclude(item);
      }
      if (addedAny) {
        currentChars += blockLines[0].length + 2;
        sections.push(blockLines.join('\n'));
      }
    };

    tryPushBlock(
      'DEAD ENDS — DO NOT RETRY',
      deadEnds,
      (c) => {
        const ptr = c.pointers[0] ? ` [${formatPointerLine(c.pointers[0])}]` : '';
        return `- [${c.id}] ${c.title}: ${c.summary}${ptr}`;
      },
      (c) => includedCapsules.push(c)
    );

    tryPushBlock(
      'ACTIVE DECISIONS, CONTRACTS & CONSTRAINTS',
      core,
      (c) => {
        const ptr = c.pointers[0] ? ` [${formatPointerLine(c.pointers[0])}]` : '';
        return `- [${c.kind.toUpperCase()} | ${c.visibility} | ${c.id}] ${c.title}: ${c.summary}${ptr}`;
      },
      (c) => includedCapsules.push(c)
    );

    tryPushBlock(
      'ACTIVE COLLISION LEASES (DO NOT OVERWRITE)',
      leases,
      (l) => `- ${inlineSingleLine(l.scope)} — @${inlineSingleLine(l.actorHandle)} (${inlineSingleLine(l.actorTool)}): ${inlineSingleLine(l.intent)} (until ${l.expiresAt.slice(11, 16)}Z)`,
      (l) => includedLeases.push(l)
    );

    tryPushBlock(
      'OPEN HANDOFFS',
      handoffs,
      (h) => `- [${h.id} | ${h.status}] ${inlineSingleLine(h.fromHandle)} -> @${inlineSingleLine(h.toActorHandle)}: ${inlineSingleLine(h.title)} — ${inlineSingleLine(h.objective)}`,
      (h) => includedHandoffs.push(h)
    );

    const markdown = [...headerLines, sections.join('\n\n')].filter(Boolean).join('\n').trim();
    const packTokens = estimateTokens(markdown);
    const rawTranscriptEquivalentTokens = Math.max(12000, totalVisibleCapsules * 4800 + handoffs.length * 3200);
    const compressionPercent = Number(
      Math.max(0, (1 - packTokens / rawTranscriptEquivalentTokens) * 100).toFixed(1)
    );

    const auditStatus = this.verifyAuditChain(actor.project_id);

    return {
      markdown,
      structured: {
        project: project ? { id: project.id, slug: project.slug, name: project.name } : null,
        actor: { handle: actor.handle, trustTier: actor.trust_tier, clientTool: actor.client_tool },
        capsules: includedCapsules,
        leases: includedLeases,
        handoffs: includedHandoffs,
      },
      telemetry: {
        tokenBudget: budget,
        packTokens,
        rawTranscriptEquivalentTokens,
        compressionPercent,
        totalVisibleCapsules,
        includedCapsules: includedCapsules.length,
        omittedCapsules: Math.max(0, totalVisibleCapsules - includedCapsules.length),
      },
      auditStatus,
    };
  }

  autoCapture(actor, {
    text = '',
    diffText = '',
    changedFiles = [],
    visibility,
    commit = true,
    redactSecrets = true,
    surface = 'autocapture',
  } = {}) {
    const targetVisibility = String(
      visibility ?? (actor.trust_tier === 'internal' ? 'partner' : actor.trust_tier)
    ).trim();
    if (!isValidTrustTier(targetVisibility) || !canPublishVisibility(actor.trust_tier, targetVisibility)) {
      throw new PactError(
        `Участник с уровнем "${actor.trust_tier}" не может публиковать капсулы уровня "${targetVisibility}".`,
        { code: 'NDA_BOUNDARY_VIOLATION', status: 403 }
      );
    }

    const { drafts, pointers } = extractCapsuleDrafts({
      text,
      diffText,
      changedFiles,
      defaultVisibility: targetVisibility,
    });

    if (!commit) {
      const preview = drafts.map((d) => {
        const pointersText = (d.pointers || []).map((p) => `${p.label} ${p.uri}`).join('\n');
        const tagsText = (d.tags || []).join(' ');
        const scan = inspectPayload(
          { title: d.title, summary: d.summary, rationale: d.rationale, pointersText, tags: tagsText },
          { redactSecrets }
        );
        const cleanPointers = redactSecrets ? scrubPointerList(d.pointers || []) : (d.pointers || []);
        const cleanTags = redactSecrets
          ? scrubStringList(d.tags || [], { preserveCleanLower: true, maxItems: 10 })
          : (d.tags || []);
        return {
          ...d,
          title: scan.sanitizedFields.title,
          summary: scan.sanitizedFields.summary,
          rationale: scan.sanitizedFields.rationale,
          tags: cleanTags,
          pointers: cleanPointers,
          firewall: {
            allowed: scan.allowed,
            verdict: scan.verdict,
            riskScore: scan.riskScore,
            rules: scan.rules,
          },
        };
      });
      return {
        committed: false,
        count: preview.length,
        pointersDetected: pointers.length,
        drafts: preview,
      };
    }

    if (commit) {
      // Pre-scan full raw input + diff file headers/paths + extracted pointers (not arbitrary diff hunk bodies)
      // before writing any capsule so markerless diff-path prompt injections are blocked without false-positives on test/regex diffs.
      const diffHeadersText = extractDiffHeaderLines(diffText).join('\n');
      const allPointersText = pointers.map((p) => `${p.label} ${p.uri}`).join('\n');
      const rawScan = inspectPayload(
        {
          text: String(text ?? ''),
          changedFiles: (Array.isArray(changedFiles) ? changedFiles : []).join('\n'),
          diffHeaders: diffHeadersText,
          diffPointers: allPointersText,
        },
        { redactSecrets }
      );
      if (rawScan.verdict === 'blocked_injection') {
        const event = this.recordSecurityEvent({
          projectId: actor.project_id,
          actorId: actor.id,
          surface,
          verdict: rawScan.verdict,
          riskScore: rawScan.riskScore,
          rules: rawScan.rules,
          excerptRedacted: rawScan.safeExcerpt,
        });
        throw new FirewallBlockedError(
          'Firewall заблокировал подозрительную prompt-инъекцию или скрытые управляющие символы.',
          {
            eventId: event.id,
            verdict: rawScan.verdict,
            riskScore: rawScan.riskScore,
            rules: rawScan.rules,
            excerptRedacted: rawScan.safeExcerpt,
          }
        );
      }
      for (const draft of drafts) {
        const pointersText = (draft.pointers || []).map((p) => `${p.label} ${p.uri}`).join('\n');
        const scan = inspectPayload(
          { title: draft.title, summary: draft.summary, rationale: draft.rationale, pointersText },
          { redactSecrets }
        );
        if (!scan.allowed) {
          this._runFirewallOrThrow(
            actor,
            surface,
            { title: draft.title, summary: draft.summary, rationale: draft.rationale, pointersText },
            { redactSecrets }
          );
        }
      }
    }

    const capsules = [];
    const firewallVerdicts = [];
    for (const draft of drafts) {
      const published = this.publishCapsule(actor, {
        ...draft,
        visibility: targetVisibility,
        redactSecrets,
        surface,
      });
      capsules.push(published.capsule);
      firewallVerdicts.push(published.firewall);
    }

    return {
      committed: true,
      count: capsules.length,
      pointersDetected: pointers.length,
      capsules,
      firewallVerdicts,
    };
  }

  getRoiReceipt(actor) {
    const activeCapsules = this.listCapsules(actor, { status: 'active', limit: 200 });
    const deadEndsShielded = activeCapsules.filter((c) => c.kind === 'dead_end').length;
    const decisionsAndContracts = activeCapsules.filter((c) => c.kind !== 'dead_end').length;

    const allowedVis = allowedVisibilities(actor.trust_tier);
    const collisionsPrevented =
      allowedVis.length === 0
        ? 0
        : Number(
            this.db
              .prepare(
                `SELECT COUNT(*) AS cnt FROM audit_chain WHERE project_id = ? AND action = 'lease.conflict' AND visibility IN (${allowedVis.map(() => '?').join(', ')})`
              )
              .get(actor.project_id, ...allowedVis)?.cnt ?? 0
          );
    const activeLeases = this.listLeases(actor).length;
    const securityEvents = this.listSecurityEvents(actor, { limit: 100 });
    const leaksAndAttacksBlocked = securityEvents.length;

    const vis = allowedVisibilities(actor.trust_tier).filter((v) => v !== 'internal');
    const visSql = vis.length > 0 ? vis.map(() => '?').join(', ') : "'__none__'";
    const capPointerRows = this.db
      .prepare(`SELECT pointers_json FROM capsules WHERE project_id = ? AND status = 'active' AND visibility IN (${visSql})`)
      .all(actor.project_id, ...vis);
    const hofPointerRows = this.db
      .prepare(`SELECT pointers_json FROM handoffs WHERE project_id = ? AND visibility IN (${visSql})`)
      .all(actor.project_id, ...vis);

    let ndaPointersMasked = 0;
    for (const row of [...capPointerRows, ...hofPointerRows]) {
      const rawPointers = safeJsonParse(row.pointers_json, []);
      ndaPointersMasked += projectPointersForActor(rawPointers, 'partner').filter((p) => p.redactedByNda).length;
    }

    const pack = this.compileContextPack(actor, { tokenBudget: 1200 });
    const tokensSavedPerSync = Math.max(0, pack.telemetry.rawTranscriptEquivalentTokens - pack.telemetry.packTokens);
    const estimatedHoursSaved = Number((deadEndsShielded * 4 + collisionsPrevented * 1.5).toFixed(1));
    const estimatedValueUsd = Math.round(estimatedHoursSaved * 95 + leaksAndAttacksBlocked * 250);

    return {
      deadEndsShielded,
      decisionsAndContracts,
      collisionsPrevented,
      activeLeases,
      leaksAndAttacksBlocked,
      ndaPointersMasked,
      tokensSavedPerSync,
      compressionPercent: pack.telemetry.compressionPercent,
      estimatedHoursSaved,
      estimatedValueUsd,
      formulaNote: '4 ч × тупики + 1.5 ч × предотвращённые коллизии (по $95/ч) + $250 × перехваченные утечки/инъекции',
      edition: OSS_EDITION_LABEL,
    };
  }

  getWorkspaceSnapshot(actor) {
    const project = this.getProjectById(actor.project_id);
    const capsules = this.listCapsules(actor, { status: 'all', limit: 200 });
    const leases = this.listLeases(actor, { includeReleased: false });
    const handoffs = this.listHandoffs(actor, { status: 'all' });
    const securityEvents = this.listSecurityEvents(actor, { limit: 30 });
    const auditEvents = this.listAuditEvents(actor, { limit: 40 });
    const auditStatus = this.verifyAuditChain(actor.project_id);
    const contextPack = this.compileContextPack(actor, { tokenBudget: 1200 });
    const roiReceipt = this.getRoiReceipt(actor);
    const actors = this.listActorsForProject(actor.project_id, actor.trust_tier);

    return {
      project,
      activeActor: actor,
      actors,
      capsules,
      leases,
      handoffs,
      securityEvents,
      auditEvents,
      auditStatus,
      contextPack,
      roiReceipt,
    };
  }
}
