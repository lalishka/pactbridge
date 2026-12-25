import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = resolve(__dirname, '..', '..');
export const DEFAULT_DB_PATH = resolve(PROJECT_ROOT, 'data', 'pactbridge.db');

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  plan_tier TEXT NOT NULL DEFAULT 'oss_mit',
  billing_status TEXT NOT NULL DEFAULT 'free',
  trial_ends_at TEXT,
  seat_limit INTEGER NOT NULL DEFAULT 0,
  billing_provider TEXT NOT NULL DEFAULT '',
  external_subscription_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS actors (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  handle TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL,
  client_tool TEXT NOT NULL,
  trust_tier TEXT NOT NULL CHECK(trust_tier IN ('internal', 'partner', 'public')),
  token_hash TEXT UNIQUE NOT NULL,
  token_preview TEXT NOT NULL,
  is_owner INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  revoked_at TEXT,
  invited_by_actor_id TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(project_id, handle)
);

CREATE TABLE IF NOT EXISTS capsules (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  author_actor_id TEXT NOT NULL REFERENCES actors(id),
  kind TEXT NOT NULL CHECK(kind IN ('decision', 'dead_end', 'contract', 'constraint', 'note')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'superseded', 'draft')),
  visibility TEXT NOT NULL CHECK(visibility IN ('internal', 'partner', 'public')),
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  pointers_json TEXT NOT NULL DEFAULT '[]',
  supersedes_id TEXT,
  token_estimate INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_capsules_project_status ON capsules(project_id, status, visibility);
CREATE INDEX IF NOT EXISTS idx_capsules_project_kind ON capsules(project_id, kind);

CREATE VIRTUAL TABLE IF NOT EXISTS capsules_fts USING fts5(
  capsule_id UNINDEXED,
  project_id UNINDEXED,
  title,
  summary,
  rationale,
  tags_text
);

CREATE TRIGGER IF NOT EXISTS trg_capsules_ai AFTER INSERT ON capsules BEGIN
  INSERT INTO capsules_fts(capsule_id, project_id, title, summary, rationale, tags_text)
  VALUES (new.id, new.project_id, new.title, new.summary, new.rationale, new.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_capsules_ad AFTER DELETE ON capsules BEGIN
  DELETE FROM capsules_fts WHERE capsule_id = old.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_capsules_au AFTER UPDATE ON capsules BEGIN
  DELETE FROM capsules_fts WHERE capsule_id = old.id;
  INSERT INTO capsules_fts(capsule_id, project_id, title, summary, rationale, tags_text)
  VALUES (new.id, new.project_id, new.title, new.summary, new.rationale, new.tags_json);
END;

CREATE TABLE IF NOT EXISTS leases (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES actors(id),
  scope TEXT NOT NULL,
  intent TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK(visibility IN ('internal', 'partner', 'public')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'released')),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_leases_project_status ON leases(project_id, status, expires_at);

CREATE TABLE IF NOT EXISTS handoffs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  from_actor_id TEXT NOT NULL REFERENCES actors(id),
  to_actor_handle TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK(visibility IN ('internal', 'partner', 'public')),
  title TEXT NOT NULL,
  objective TEXT NOT NULL,
  capsule_ids_json TEXT NOT NULL DEFAULT '[]',
  pointers_json TEXT NOT NULL DEFAULT '[]',
  acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'claimed', 'completed', 'blocked')),
  claimed_by_actor_id TEXT REFERENCES actors(id),
  resolution_note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_handoffs_project_status ON handoffs(project_id, status);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES actors(id),
  surface TEXT NOT NULL,
  verdict TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  rules_triggered_json TEXT NOT NULL,
  excerpt_redacted TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_project_created ON security_events(project_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_chain (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_id TEXT NOT NULL,
  visibility TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_chain_project_seq ON audit_chain(project_id, seq);
`;

function ensureColumns(db) {
  const existingCols = (table) => new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((r) => r.name));
  const projectCols = existingCols('projects');
  const projectAdditions = [
    ['plan_tier', "TEXT NOT NULL DEFAULT 'oss_mit'"],
    ['billing_status', "TEXT NOT NULL DEFAULT 'free'"],
    ['trial_ends_at', 'TEXT'],
    ['seat_limit', 'INTEGER NOT NULL DEFAULT 0'],
    ['billing_provider', "TEXT NOT NULL DEFAULT ''"],
    ['external_subscription_id', "TEXT NOT NULL DEFAULT ''"],
  ];
  for (const [col, def] of projectAdditions) {
    if (!projectCols.has(col)) {
      db.exec(`ALTER TABLE projects ADD COLUMN ${col} ${def};`);
    }
  }

  const actorCols = existingCols('actors');
  const actorAdditions = [
    ['is_owner', 'INTEGER NOT NULL DEFAULT 0'],
    ['expires_at', 'TEXT'],
    ['revoked_at', 'TEXT'],
    ['invited_by_actor_id', 'TEXT'],
  ];
  for (const [col, def] of actorAdditions) {
    if (!actorCols.has(col)) {
      db.exec(`ALTER TABLE actors ADD COLUMN ${col} ${def};`);
    }
  }
}

const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(SLEEP_BUFFER, 0, 0, ms);
}

function isSqliteBusyError(err) {
  const code = err?.errcode;
  if (code === 5 || code === 6) return true;
  return /database is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(String(err?.message ?? ''));
}

function runWithBusyRetry(fn, { maxAttempts = 30, baseDelayMs = 15 } = {}) {
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return fn();
    } catch (err) {
      if (!isSqliteBusyError(err) || attempt === maxAttempts) throw err;
      const delay = Math.min(180, baseDelayMs * Math.min(attempt, 8)) + Math.floor(Math.random() * 20);
      sleepSync(delay);
    }
  }
  return undefined;
}

export function openDatabase(dbPath = DEFAULT_DB_PATH) {
  const isMemory = dbPath === ':memory:';
  const resolved = isMemory ? ':memory:' : resolve(dbPath);
  if (!isMemory) {
    mkdirSync(dirname(resolved), { recursive: true });
  }
  const db = new DatabaseSync(resolved);
  try {
    runWithBusyRetry(() => {
      db.exec('PRAGMA busy_timeout = 5000;');
      db.exec('PRAGMA foreign_keys = ON;');
    });
    if (!isMemory) {
      runWithBusyRetry(() => {
        const mode = String(db.prepare('PRAGMA journal_mode;').get()?.journal_mode ?? '').toLowerCase();
        if (mode !== 'wal') {
          db.exec('PRAGMA journal_mode = WAL;');
        }
      });
    }
    const requiredTables = ['projects', 'actors', 'capsules', 'capsules_fts', 'leases', 'handoffs', 'security_events', 'audit_chain'];
    runWithBusyRetry(() => {
      const existingTables = new Set(
        db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name)
      );
      if (requiredTables.some((t) => !existingTables.has(t))) {
        db.exec(SCHEMA_SQL);
      }
      ensureColumns(db);
    });
    return db;
  } catch (err) {
    try {
      db.close();
    } catch {
      // ignore close error on failed init
    }
    throw err;
  }
}
