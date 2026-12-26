const LODASH_PURL = 'pkg:npm/lodash@4.17.20';
const REQUESTS_PURL = 'pkg:pypi/requests@2.31.0';

export const BLAST_RADIUS_SAMPLES = [
  { label: 'lodash · npm', purl: LODASH_PURL },
  { label: 'requests · PyPI', purl: REQUESTS_PURL },
];

export const DEMO_BLAST_RADIUS = {
  component: LODASH_PURL,
  found: true,
  graph_source: 'demo',
  generated_at: '2026-12-24T08:00:00Z',
  commits: [
    { sha: 'a4f5d82c91b7', repository: 'group05/vulnmart', branch: 'main' },
    { sha: 'b8c71e20fa45', repository: 'group05/vulnmart', branch: 'release/demo' },
    { sha: 'd29a6105cd82', repository: 'group05/vulnmart', branch: 'main' },
  ],
  builds: [
    { id: 'build-101', run_id: 'pipeline-101', commit_sha: 'a4f5d82c91b7', started_at: '2026-12-21T08:40:00Z', status: 'completed', gate_result: 'passed', image_digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
    { id: 'build-105', run_id: 'pipeline-105', commit_sha: 'b8c71e20fa45', started_at: '2026-12-22T11:15:00Z', status: 'completed', gate_result: 'warning', image_digest: 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
    { id: 'build-108', run_id: 'pipeline-108', commit_sha: 'd29a6105cd82', started_at: '2026-12-23T06:20:00Z', status: 'completed', gate_result: 'blocked', image_digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
  ],
  images: [
    { digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', name: 'registry:5000/vulnmart/api', security_status: 'review_required', sbom_available: true, signature_status: 'signed', provenance_status: 'verified' },
    { digest: 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', name: 'registry:5000/vulnmart/web', security_status: 'blocked', sbom_available: true, signature_status: 'not_reported', provenance_status: 'verified' },
  ],
  workloads: [
    { name: 'vulnmart-api-7c7f9', namespace: 'vulnmart', status: 'running', image_digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
    { name: 'vulnmart-api-canary', namespace: 'staging', status: 'running', image_digest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
    { name: 'vulnmart-web-65db4', namespace: 'vulnmart', status: 'pending', image_digest: 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
  ],
};

export const DEMO_REQUESTS_BLAST_RADIUS = {
  component: REQUESTS_PURL,
  found: true,
  graph_source: 'demo',
  generated_at: '2026-12-24T08:00:00Z',
  commits: [
    { sha: 'e10a9dc84531', repository: 'group05/vulnmart', branch: 'main' },
    { sha: '6f2bc419d038', repository: 'group05/vulnmart', branch: 'release/demo' },
  ],
  builds: [
    { id: 'build-096', run_id: 'pipeline-096', commit_sha: 'e10a9dc84531', started_at: '2026-12-20T09:10:00Z', status: 'completed', gate_result: 'passed', image_digest: 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' },
    { id: 'build-103', run_id: 'pipeline-103', commit_sha: '6f2bc419d038', started_at: '2026-12-22T14:05:00Z', status: 'completed', gate_result: 'passed', image_digest: 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd' },
  ],
  images: [
    { digest: 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', name: 'registry:5000/vulnmart/inventory', security_status: 'review_required', sbom_available: true, signature_status: 'signed', provenance_status: 'verified' },
    { digest: 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', name: 'registry:5000/vulnmart/api', security_status: 'review_required', sbom_available: true, signature_status: 'signed', provenance_status: 'not_reported' },
  ],
  workloads: [
    { name: 'vulnmart-inventory-5f86b', namespace: 'vulnmart', status: 'running', image_digest: 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' },
    { name: 'vulnmart-api-7c7f9', namespace: 'vulnmart', status: 'running', image_digest: 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd' },
  ],
};

function object(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function listFrom(root, keys) {
  for (const key of keys) {
    if (Array.isArray(root?.[key])) return root[key];
  }
  return [];
}

function value(...values) {
  return values.find((item) => item !== undefined && item !== null && item !== '');
}

function unique(items, getKey) {
  const seen = new Set();
  return items.filter((item) => {
    const key = getKey(item);
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function normalizeBlastRadius(payload = {}) {
  const envelope = object(payload);
  const root = object(envelope.data || envelope.result || envelope);

  const rawBuilds = listFrom(root, ['builds', 'affected_builds']);
  const builds = unique(rawBuilds.map((row) => {
    const item = object(row);
    const digestList = Array.isArray(item.image_digests)
      ? item.image_digests.filter(Boolean)
      : [];
    const singleDigest = value(
      item.image_digest,
      item.artifact_digest,
      item.digest,
      null,
    );
    const imageDigests = digestList.length
      ? digestList
      : (singleDigest ? [singleDigest] : []);
    return {
      ...item,
      id: String(value(item.id, item.build_id, item.run_id, 'Build not identified')),
      run_id: value(item.run_id, item.pipeline_run_id, item.id, item.build_id, 'Not reported'),
      commit_sha: value(item.commit_sha, item.commit, item.revision, 'Not reported'),
      started_at: value(item.started_at, item.completed_at, item.timestamp, item.created_at, item.date, null),
      status: value(item.status, item.state, 'Not reported'),
      gate_result: value(item.gate_result, item.gate, item.result, 'Not reported'),
      image_digests: imageDigests,
      image_digest: value(singleDigest, imageDigests[0], null),
    };
  }), (row) => row.id);

  // The WS5 backend currently returns artifact digests as strings. Also accept
  // object-shaped image arrays used by compatible external implementations.
  const rawImages = listFrom(root, ['images', 'artifacts', 'container_images', 'affected_images']);
  const images = unique(rawImages.map((row) => {
    const item = typeof row === 'string' ? { digest: row } : object(row);
    return {
      ...item,
      digest: String(value(item.digest, item.image_digest, item.artifact_digest, item.id, '')),
      name: value(item.name, item.image, item.repository, 'Image name not reported'),
      security_status: value(item.security_status, item.status, 'Not reported'),
      sbom_available: value(item.sbom_available, item.has_sbom, item.sbom_status, null),
      signature_status: value(item.signature_status, item.signed, 'Not reported'),
      provenance_status: value(item.provenance_status, item.provenance, 'Not reported'),
    };
  }).filter((row) => row.digest), (row) => row.digest);

  // Current WS5 R5 API groups workload paths by evidence type. Keep those
  // categories separate so an admission-allowed target is not presented as
  // proof of a running workload.
  const workloadRoot = object(root.workloads);
  const observedRows = Array.isArray(root.workloads)
    ? root.workloads
    : listFrom(workloadRoot, ['observed', 'runtime_observed']);
  const allowedRows = listFrom(workloadRoot, ['admission_allowed', 'allowed']);
  const legacyWorkloadRows = listFrom(root, ['affected_workloads', 'running_workloads']);
  const workloads = unique([
    ...observedRows.map((row) => ({ row, relationship: 'Runtime observed' })),
    ...allowedRows.map((row) => ({ row, relationship: 'Admission allowed' })),
    ...legacyWorkloadRows.map((row) => ({ row, relationship: 'Reported workload' })),
  ].map(({ row, relationship }) => {
    const item = object(row);
    return {
      ...item,
      name: String(value(item.name, item.workload, item.id, 'Workload not identified')),
      namespace: value(item.namespace, item.kubernetes_namespace, 'Namespace not reported'),
      status: value(item.status, item.phase, relationship),
      relationship,
      image_digest: value(item.image_digest, item.digest, item.artifact_digest, null),
      observed_at: value(item.observed_at, item.last_observed_at, item.evaluated_at, null),
    };
  }), (row) => `${row.relationship}:${row.namespace}/${row.name}`);

  const suppliedCommits = listFrom(root, ['commits', 'affected_commits']);
  const derivedCommits = builds
    .filter((build) => build.commit_sha && build.commit_sha !== 'Not reported')
    .map((build) => ({
      sha: String(build.commit_sha),
      repository: value(build.repository, build.repo, 'Repository not reported'),
      branch: value(build.branch, 'Branch not reported'),
    }));
  const commits = unique([...suppliedCommits, ...derivedCommits].map((row) => {
    const item = object(row);
    return {
      ...item,
      sha: String(value(item.sha, item.commit_sha, item.id, '')),
      repository: value(item.repository, item.repo, 'Repository not reported'),
      branch: value(item.branch, 'Branch not reported'),
    };
  }).filter((row) => row.sha), (row) => row.sha);

  const countRoot = object(root.counts || root.summary);
  const found = root.status === 'not_found'
    ? false
    : (root.status === 'found'
      ? true
      : (typeof root.found === 'boolean'
        ? root.found
        : Boolean(commits.length || builds.length || images.length || workloads.length)));

  const observedCount = Number(value(
    countRoot.observed_workloads,
    countRoot.runtime_observed_workloads,
    observedRows.length,
  ));
  const allowedCount = Number(value(
    countRoot.admission_allowed_workloads,
    allowedRows.length,
  ));

  return {
    component: String(value(root.component, root.purl, root.query, 'Unknown package')),
    found,
    graph_source: value(
      root.graph_source,
      root.source,
      root.basis ? 'neo4j' : 'api',
    ),
    generated_at: value(root.generated_at, root.queried_at, null),
    basis: value(root.basis, null),
    limitations: Array.isArray(root.limitations) ? root.limitations : [],
    commits,
    builds,
    images,
    workloads,
    counts: {
      commits: Number(value(countRoot.commits, countRoot.commit_count, commits.length)),
      builds: Number(value(countRoot.builds, countRoot.affected_builds, countRoot.build_count, builds.length)),
      images: Number(value(countRoot.images, countRoot.affected_artifacts, countRoot.image_count, images.length)),
      workloads: Number(value(
        countRoot.workloads,
        countRoot.workload_count,
        observedCount + allowedCount,
        workloads.length,
      )),
      observed_workloads: observedCount,
      admission_allowed_workloads: allowedCount,
    },
  };
}

export function filterBuildsByUtcDate(builds, selectedDate) {
  if (!selectedDate) return builds;
  return builds.filter((build) => {
    if (!build.started_at) return false;
    const parsed = new Date(build.started_at);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === selectedDate;
  });
}
