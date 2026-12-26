import test from 'node:test';
import assert from 'node:assert/strict';
import { BLAST_RADIUS_SAMPLES, DEMO_BLAST_RADIUS, DEMO_REQUESTS_BLAST_RADIUS, filterBuildsByUtcDate, normalizeBlastRadius } from '../src/lib/blastRadius.js';

test('normalizes the R5 demo graph into the dashboard model', () => {
  const graph = normalizeBlastRadius(DEMO_BLAST_RADIUS);
  assert.equal(graph.component, 'pkg:npm/lodash@4.17.20');
  assert.equal(graph.found, true);
  assert.equal(graph.counts.commits, 3);
  assert.equal(graph.counts.builds, 3);
  assert.equal(graph.counts.images, 2);
  assert.equal(graph.counts.workloads, 3);
  assert.equal(graph.builds[0].image_digest, 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
});

test('normalizes API envelopes and alternate property names', () => {
  const graph = normalizeBlastRadius({ data: {
    purl: 'pkg:pypi/requests@2.31.0', found: true,
    affected_builds: [{ build_id: 'b-1', commit: 'abc', timestamp: '2026-12-24T10:00:00Z', image_digests: ['sha256:abc', 'sha256:def'] }],
    affected_images: [{ image_digest: 'sha256:abc', image: 'registry:5000/demo/api' }],
    affected_workloads: [{ workload: 'api-1', namespace: 'demo', phase: 'Running', digest: 'sha256:abc' }],
  } });
  assert.equal(graph.component, 'pkg:pypi/requests@2.31.0');
  assert.equal(graph.builds[0].id, 'b-1');
  assert.equal(graph.builds[0].commit_sha, 'abc');
  assert.deepEqual(graph.builds[0].image_digests, ['sha256:abc', 'sha256:def']);
  assert.equal(graph.images[0].digest, 'sha256:abc');
  assert.equal(graph.workloads[0].name, 'api-1');
});

test('filters package builds by UTC calendar date', () => {
  const graph = normalizeBlastRadius(DEMO_BLAST_RADIUS);
  assert.deepEqual(filterBuildsByUtcDate(graph.builds, '2026-12-22').map((build) => build.id), ['build-105']);
  assert.equal(filterBuildsByUtcDate(graph.builds, '').length, 3);
  assert.equal(filterBuildsByUtcDate(graph.builds, '2026-12-30').length, 0);
});

test('provides more than one safe PURL sample', () => {
  assert.equal(BLAST_RADIUS_SAMPLES.length, 2);
  assert.equal(normalizeBlastRadius(DEMO_REQUESTS_BLAST_RADIUS).counts.builds, 2);
});


test('normalizes the existing WS5 Neo4j graph response contract', () => {
  const graph = normalizeBlastRadius({
    component: 'pkg:pypi/urllib3@2.0.0',
    status: 'found',
    package: { package_key: 'pkg:pypi/urllib3', ecosystem: 'pypi', package_name: 'urllib3', version: '2.0.0' },
    summary: {
      affected_builds: 1,
      affected_artifacts: 1,
      observed_workloads: 1,
      admission_allowed_workloads: 1,
    },
    builds: [{
      build_id: 'build-42',
      run_id: 'pipeline-42',
      gate_result: 'passed',
      completed_at: '2026-12-23T10:00:00Z',
      commit_sha: 'abc123',
      artifact_digest: 'sha256:' + 'a'.repeat(64),
    }],
    artifacts: ['sha256:' + 'a'.repeat(64)],
    workloads: {
      observed: [{
        workload: 'api-7f9',
        artifact_digest: 'sha256:' + 'a'.repeat(64),
        last_observed_at: '2026-12-23T11:00:00Z',
      }],
      admission_allowed: [{
        workload: 'api-canary',
        artifact_digest: 'sha256:' + 'a'.repeat(64),
        evaluated_at: '2026-12-23T11:30:00Z',
      }],
    },
    basis: 'event-derived graph relationships',
    limitations: ['Sample limitation'],
  });

  assert.equal(graph.found, true);
  assert.equal(graph.graph_source, 'neo4j');
  assert.equal(graph.counts.builds, 1);
  assert.equal(graph.counts.images, 1);
  assert.equal(graph.counts.workloads, 2);
  assert.equal(graph.counts.observed_workloads, 1);
  assert.equal(graph.counts.admission_allowed_workloads, 1);
  assert.equal(graph.builds[0].started_at, '2026-12-23T10:00:00Z');
  assert.equal(graph.builds[0].image_digest, 'sha256:' + 'a'.repeat(64));
  assert.equal(graph.images[0].digest, 'sha256:' + 'a'.repeat(64));
  assert.deepEqual(graph.commits.map((commit) => commit.sha), ['abc123']);
  assert.deepEqual(graph.workloads.map((workload) => workload.relationship), [
    'Runtime observed',
    'Admission allowed',
  ]);
});

test('respects the WS5 graph not-found status even when summary fields exist', () => {
  const graph = normalizeBlastRadius({
    component: 'pkg:pypi/urllib3@2.0.0',
    status: 'not_found',
    summary: { affected_builds: 0, affected_artifacts: 0, observed_workloads: 0, admission_allowed_workloads: 0 },
    builds: [],
    artifacts: [],
    workloads: { observed: [], admission_allowed: [] },
  });
  assert.equal(graph.found, false);
});
