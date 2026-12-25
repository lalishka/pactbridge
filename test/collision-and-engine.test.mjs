import test from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase } from '../src/db/schema.mjs';
import { PactBridgeEngine, toSafeFtsQuery } from '../src/core/engine.mjs';
import { scopesOverlap, parseScope } from '../src/core/collision.mjs';

function setupEngine() {
  const db = openDatabase(':memory:');
  const engine = new PactBridgeEngine(db);
  const project = engine.createProject({ slug: 'col-test', name: 'Collision Test' });
  const alice = engine.createActor({
    projectId: project.id,
    handle: 'alice',
    displayName: 'Alice',
    role: 'Architect',
    clientTool: 'Cursor',
    trustTier: 'internal',
  }).actor;
  const bob = engine.createActor({
    projectId: project.id,
    handle: 'bob',
    displayName: 'Bob',
    role: 'Frontend',
    clientTool: 'Claude Code',
    trustTier: 'internal',
  }).actor;
  const partner = engine.createActor({
    projectId: project.id,
    handle: 'viktor',
    displayName: 'Viktor',
    role: 'Agency',
    clientTool: 'Codex',
    trustTier: 'partner',
  }).actor;
  return { db, engine, project, alice, bob, partner };
}

test('collision engine detects line-range, whole-file, glob, and domain overlaps accurately', () => {
  assert.equal(
    scopesOverlap('contracts/api.yaml#L40-L120', 'contracts/api.yaml#L90-L140'),
    true
  );
  assert.equal(
    scopesOverlap('contracts/api.yaml#L40-L120', 'contracts/api.yaml#L121-L160'),
    false
  );
  assert.equal(
    scopesOverlap('contracts/api.yaml', 'contracts/api.yaml#L10-L12'),
    true
  );
  assert.equal(
    scopesOverlap('contracts/*', 'contracts/checkout/v2.yaml#L1-L20'),
    true
  );
  assert.equal(
    scopesOverlap('domain:checkout-copy-eu', 'domain:checkout-copy-eu'),
    true
  );
  assert.equal(
    scopesOverlap('domain:checkout*', 'domain:checkout-copy-eu'),
    true
  );
  assert.equal(
    scopesOverlap('domain:checkout-copy-eu', 'contracts/checkout.yaml'),
    false
  );
  assert.throws(() => parseScope('contracts/api.yaml#L90-L40'));
});

test('claimLease prevents overlapping writes and redacts internal conflict details from partner', () => {
  const { db, engine, alice, bob, partner } = setupEngine();
  try {
    const first = engine.claimLease(alice, {
      scope: 'contracts/checkout-v2.openapi.yaml#L40-L120',
      intent: 'Secret schema refactor details',
      ttlMinutes: 60,
      visibility: 'internal',
    });
    assert.equal(first.ok, true);

    const bobConflict = engine.claimLease(bob, {
      scope: 'contracts/checkout-v2.openapi.yaml#L80-L150',
      intent: 'Edit error codes',
      ttlMinutes: 30,
      visibility: 'partner',
    });
    assert.equal(bobConflict.ok, false);
    assert.equal(bobConflict.conflict, true);
    assert.equal(bobConflict.conflicts[0].intent, 'Secret schema refactor details');

    const partnerConflict = engine.claimLease(partner, {
      scope: 'contracts/checkout-v2.openapi.yaml#L100-L110',
      intent: 'Agency trying to edit same range',
      ttlMinutes: 30,
      visibility: 'partner',
    });
    assert.equal(partnerConflict.ok, false);
    assert.equal(partnerConflict.conflict, true);
    assert.equal(partnerConflict.conflicts[0].redactedByNda, true);
    assert.equal(partnerConflict.conflicts[0].intent, 'Занято внутренним потоком команды');

    // Non-overlapping range succeeds
    const nonOverlap = engine.claimLease(bob, {
      scope: 'contracts/checkout-v2.openapi.yaml#L150-L200',
      intent: 'Append unrelated endpoint',
      ttlMinutes: 30,
      visibility: 'partner',
    });
    assert.equal(nonOverlap.ok, true);

    engine.releaseLease(alice, first.lease.id);
    const afterRelease = engine.claimLease(bob, {
      scope: 'contracts/checkout-v2.openapi.yaml#L40-L120',
      intent: 'Now safe to edit',
      ttlMinutes: 30,
      visibility: 'partner',
    });
    assert.equal(afterRelease.ok, true);
  } finally {
    db.close();
  }
});

test('supersedesId transitions old ADR, FTS5 tolerates punctuation, and audit chain detects tampering', () => {
  const { db, engine, project, alice } = setupEngine();
  try {
    const safeQuery = toSafeFtsQuery('checkout-v2.openapi.yaml#L40:3DS2!');
    assert.ok(safeQuery.includes('"checkout"*'));
    assert.ok(!safeQuery.includes('#'));

    const oldCap = engine.publishCapsule(alice, {
      kind: 'decision',
      visibility: 'partner',
      title: 'Webhooks v1',
      summary: 'Old polling approach without idempotency key.',
    }).capsule;

    const newCap = engine.publishCapsule(alice, {
      kind: 'decision',
      visibility: 'partner',
      supersedesId: oldCap.id,
      title: 'Webhooks v2 Idempotency',
      summary: 'Use UUIDv7 Idempotency-Key in checkout-v2.openapi.yaml.',
    }).capsule;

    const active = engine.listCapsules(alice, { status: 'active' });
    assert.equal(active.length, 1);
    assert.equal(active[0].id, newCap.id);

    const searchPunct = engine.listCapsules(alice, { search: 'checkout-v2.openapi.yaml#L40' });
    assert.equal(searchPunct.length, 1);
    assert.equal(searchPunct[0].id, newCap.id);

    const pack = engine.compileContextPack(alice, { focusQuery: 'Idempotency', tokenBudget: 600 });
    assert.ok(pack.telemetry.packTokens <= 600);
    assert.ok(pack.telemetry.compressionPercent > 80);

    assert.equal(engine.verifyAuditChain(project.id).intact, true);

    // Tamper directly with SQLite row to prove tamper-evidence
    db.prepare('UPDATE audit_chain SET action = ? WHERE seq = 1').run('tampered.action');
    const tampered = engine.verifyAuditChain(project.id);
    assert.equal(tampered.intact, false);
    assert.equal(tampered.brokenAtSeq, 1);
  } finally {
    db.close();
  }
});
