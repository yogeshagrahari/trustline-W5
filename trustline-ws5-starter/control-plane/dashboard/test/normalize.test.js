import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getFindings,
  severityOf,
  digestOf,
  purlOf,
  getEvidence,
  riskScore,
} from '../src/lib/normalize.js';

test('reads findings from the shared API response wrapper', () => {
  const payload = { data: { findings: [{ id: 'finding-1', severity: 'high' }] } };
  assert.equal(getFindings(payload).length, 1);
  assert.equal(getFindings(payload)[0].id, 'finding-1');
});

test('normalizes only the five shared severity values', () => {
  assert.equal(severityOf({ severity: 'critical' }), 'critical');
  assert.equal(severityOf({ severity: 'HIGH' }), 'high');
  assert.equal(severityOf({ severity: 'notice' }), 'unknown');
});

test('extracts the common finding artifact digest and package PURL', () => {
  assert.equal(digestOf({ artifact: 'sha256:abc123' }), 'sha256:abc123');
  assert.equal(purlOf({ component: 'pkg:pypi/requests@2.31.0' }), 'pkg:pypi/requests@2.31.0');
});

test('keeps missing evidence as unknown instead of treating it as false', () => {
  assert.equal(getEvidence({}, 'sbom'), null);
  assert.equal(getEvidence({ evidence: { sbom_available: true } }, 'sbom'), true);
  assert.equal(getEvidence({ sbom_available: false }, 'sbom'), false);
});

test('computes a capped, severity-only Tier 1 risk index', () => {
  assert.equal(riskScore([{ severity: 'critical' }, { severity: 'high' }, { severity: 'info' }]), 66);
  assert.equal(riskScore(Array.from({ length: 4 }, () => ({ severity: 'critical' }))), 100);
  assert.equal(riskScore([]), 0);
});
