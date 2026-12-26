import React, { useMemo, useState } from 'react';
import { api } from '../lib/api.js';
import { BLAST_RADIUS_SAMPLES, DEMO_BLAST_RADIUS, DEMO_REQUESTS_BLAST_RADIUS, filterBuildsByUtcDate, normalizeBlastRadius } from '../lib/blastRadius.js';
import { EmptyState, Icon, StatusBadge, TableFrame } from './UI.jsx';
import BlastRadiusGraph from './BlastRadiusGraph.jsx';

function safeDate(value) {
  if (!value) return 'Not reported';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit', timeZone: 'UTC', timeZoneName: 'short',
  }).format(date);
}

function compact(value, max = 32) {
  const text = String(value || 'Not reported');
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function SummaryCard({ label, value, icon, tone, helper }) {
  return <article className="blast-summary-card">
    <div className={`blast-summary-icon ${tone}`}><Icon name={icon} size={18}/></div>
    <div><span>{label}</span><strong>{value}</strong><small>{helper}</small></div>
  </article>;
}

export default function BlastRadiusPage({ token }) {
  const [query, setQuery] = useState(DEMO_BLAST_RADIUS.component);
  const [graph, setGraph] = useState(() => normalizeBlastRadius(DEMO_BLAST_RADIUS));
  const [mode, setMode] = useState('demo');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [buildDate, setBuildDate] = useState('');
  const [selectedNode, setSelectedNode] = useState(null);

  const visibleBuilds = useMemo(() => filterBuildsByUtcDate(graph.builds, buildDate), [graph.builds, buildDate]);
  const dateChoices = useMemo(() => [...new Set(graph.builds.map((build) => {
    if (!build.started_at) return null;
    const date = new Date(build.started_at);
    return Number.isNaN(date.getTime()) ? null : date.toISOString().slice(0, 10);
  }).filter(Boolean))].sort(), [graph.builds]);

  const loadSample = (purl = query) => {
    const selected = purl === DEMO_REQUESTS_BLAST_RADIUS.component ? DEMO_REQUESTS_BLAST_RADIUS : DEMO_BLAST_RADIUS;
    const sample = selected;
    setQuery(selected.component);
    setGraph(normalizeBlastRadius(sample));
    setMode('demo');
    setError('');
    setBuildDate('');
    setSelectedNode(null);
  };

  const analyze = async () => {
    const component = query.trim();
    if (!component) {
      setError('Enter a package URL (PURL), for example pkg:npm/lodash@4.17.20.');
      return;
    }
    if (!component.startsWith('pkg:')) {
      setError('The component must be a Package URL beginning with pkg:.');
      return;
    }
    if (!token) {
      setError('Connect the Control Plane with your TRUSTLINE_API_TOKEN before running a live graph query. Use the sample graph to explore the page now.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const response = await api.blastRadius(component, token);
      const normalized = normalizeBlastRadius(response);
      setGraph(normalized);
      setMode('api');
      setBuildDate('');
      setSelectedNode(null);
    } catch (requestError) {
      setError(requestError?.message || 'Blast-radius query failed. Check the API and Neo4j connection.');
    } finally {
      setLoading(false);
    }
  };

  const sampleMode = mode === 'demo';
  const builds = useMemo(() => visibleBuilds, [visibleBuilds]);

  return (
    <div className="blast-page">
      <div className={`blast-mode-banner ${sampleMode ? 'is-demo' : 'is-live'}`}>
        <div className="blast-mode-icon"><Icon name={sampleMode ? 'database' : 'shield'} size={17}/></div>
        <div>
          <strong>{sampleMode ? 'Sample graph · illustrative data only' : 'Control Plane graph response'}</strong>
          <p>{sampleMode ? 'The sample lets you explore the R5 interface before WS1–WS6 event streams are integrated. It is not a real vulnerability or production deployment.' : 'This view is populated from the official blast-radius API response. Results indicate potential impact paths, not proof of exploitability.'}</p>
        </div>
        <span className="blast-mode-tag">{sampleMode ? 'DEMO' : 'API'}</span>
      </div>

      <section className="panel blast-search-panel">
        <div className="blast-search-heading">
          <div><div className="eyebrow">R5 · KNOWLEDGE GRAPH</div><h2>Analyze package impact</h2><p>Find the builds, immutable image digests and workloads that depend on a package version.</p></div>
          <div className="blast-search-mark"><Icon name="search" size={21}/></div>
        </div>
        <div className="blast-search-controls">
          <label className="blast-purl-field"><span>Package URL (PURL)</span><div><Icon name="packages" size={16}/><input value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') analyze(); }} placeholder="pkg:npm/lodash@4.17.20" spellCheck="false"/></div></label>
          <button className="button-primary blast-analyze-button" onClick={analyze} disabled={loading}><Icon name={loading ? 'clock' : 'search'} size={15}/>{loading ? 'Analyzing…' : 'Analyze API'}</button>
          <button className="button-secondary blast-sample-button" onClick={() => loadSample()} disabled={loading}><Icon name="database" size={15}/>Load sample</button>
        </div>
        <div className="blast-sample-row"><span>Try sample:</span>{BLAST_RADIUS_SAMPLES.map((sample) => <button key={sample.purl} className="sample-purl" onClick={() => loadSample(sample.purl)}>{sample.label}</button>)}<span className="blast-contract-note">GET /api/v1/graph/blast-radius?component=…</span></div>
        {error && <div className="blast-error"><Icon name="shield" size={15}/><span>{error}</span></div>}
      </section>

      {!graph.found ? <section className="panel"><EmptyState title="No graph records found" description={`Neo4j did not return linked impact records for ${graph.component}. Confirm that the package version has been linked to artifacts by validated WS5 events.`} icon="database"/></section> : <>
        <div className="blast-summary-grid">
          <SummaryCard label="Commits" value={graph.counts.commits} helper="Source revisions" icon="findings" tone="blue"/>
          <SummaryCard label="Affected builds" value={graph.counts.builds} helper="Build records using this version" icon="clock" tone="amber"/>
          <SummaryCard label="Container images" value={graph.counts.images} helper="Images identified by digest" icon="artifacts" tone="purple"/>
          <SummaryCard label="Workload links" value={graph.counts.workloads} helper="Runtime-observed + admission-allowed" icon="runtime" tone="red"/>
        </div>

        <section className="panel blast-graph-panel">
          <div className="panel-heading blast-panel-heading"><div><h3>Supply-chain impact graph</h3><p>Package version, related builds, image digests and workload evidence</p></div><div className="graph-source-label"><span className={sampleMode ? 'source-dot demo' : 'source-dot live'}/>{sampleMode ? 'Sample relationships' : 'Neo4j/API relationships'}</div></div>
          <BlastRadiusGraph graph={graph} onSelectNode={setSelectedNode} selectedNodeId={selectedNode ? `${selectedNode.kind}:${selectedNode.id}` : ''}/>
          {selectedNode && <div className="blast-selected-node"><div><span>SELECTED {selectedNode.kind.toUpperCase()}</span><strong>{selectedNode.title}</strong><small>{Object.entries(selectedNode.details || {}).filter(([, value]) => value !== null && value !== undefined && typeof value !== 'object').slice(0, 5).map(([key, value]) => `${key}: ${String(value)}`).join(' · ')}</small></div><button className="button-quiet" onClick={() => setSelectedNode(null)}>Clear</button></div>}
          <div className="blast-graph-legend"><span><i className="legend-package"/>Package version</span><span><i className="legend-build"/>Build</span><span><i className="legend-image"/>Container image</span><span><i className="legend-workload"/>Workload</span></div>
          {(graph.builds.length > 4 || graph.images.length > 4 || graph.workloads.length > 4) && <p className="graph-overflow-note">The graph previews up to four nodes per layer. The tables below contain all records returned by the API.</p>}
        </section>

        <section className="panel blast-build-panel">
          <div className="panel-heading"><div><h3>Builds that used this package</h3><p>Includes source commit, pipeline run and produced image digest where reported.</p></div><label className="blast-date-filter"><Icon name="calendar" size={14}/><span>Build date (UTC)</span><select value={buildDate} onChange={(event) => setBuildDate(event.target.value)}><option value="">All dates</option>{dateChoices.map((date) => <option value={date} key={date}>{date}</option>)}</select></label></div>
          <TableFrame
            className="blast-table"
            columns={[
              { key: 'id', label: 'Build / pipeline', render: (row) => <div className="primary-cell"><strong>{row.id}</strong><span>{row.run_id}</span></div> },
              { key: 'commit', label: 'Source commit', render: (row) => <code className="inline-code">{row.commit_sha}</code> },
              { key: 'date', label: 'Build timestamp (UTC)', render: (row) => <span className="muted nowrap">{safeDate(row.started_at)}</span> },
              { key: 'gate', label: 'Gate result', render: (row) => <StatusBadge value={row.gate_result}/> },
              { key: 'digest', label: 'Produced image digest', render: (row) => <code className="digest-code">{row.image_digests?.length ? row.image_digests.join(', ') : row.image_digest || 'Not reported'}</code> },
            ]}
            rows={builds}
            empty={<EmptyState title="No builds for this date" description="Choose another UTC date or select All dates to show every affected build." icon="calendar"/>}
          />
          <div className="blast-table-footer"><span>Showing {builds.length} of {graph.builds.length} affected builds</span>{buildDate && <button className="text-button" onClick={() => setBuildDate('')}>Clear date filter</button>}</div>
        </section>

        <div className="blast-detail-grid">
          <section className="panel blast-detail-panel">
            <div className="panel-heading"><div><h3>Affected container images</h3><p>Image identity is digest-based, never tag-based.</p></div></div>
            <TableFrame
              className="blast-mini-table"
              columns={[
                { key: 'image', label: 'Image', render: (row) => <div className="primary-cell"><strong>{row.name}</strong><span>{compact(row.digest, 35)}</span></div> },
                { key: 'status', label: 'Security status', render: (row) => <StatusBadge value={row.security_status}/> },
              ]}
              rows={graph.images}
              empty={<EmptyState title="No images linked" icon="artifacts"/>}
            />
            <div className="blast-evidence-row"><span>Evidence fields</span><span>SBOM · Signature · Provenance are shown in the artifact view when supplied.</span></div>
          </section>

          <section className="panel blast-detail-panel">
            <div className="panel-heading"><div><h3>Workload evidence</h3><p>Runtime-observed workloads are distinct from admission-allowed targets.</p></div></div>
            <TableFrame
              className="blast-mini-table"
              columns={[
                { key: 'workload', label: 'Workload', render: (row) => <div className="primary-cell"><strong>{row.name}</strong><span>{row.namespace}</span></div> },
                { key: 'relationship', label: 'Evidence type', render: (row) => <StatusBadge value={row.relationship || row.status}/> },
              ]}
              rows={graph.workloads}
              empty={<EmptyState title="No workloads linked" icon="runtime"/>}
            />
          </section>
        </div>

        <section className="panel blast-commit-panel">
          <div className="panel-heading"><div><h3>Source commits</h3><p>Commit SHAs derived from linked build records; repository and branch appear only when the API reports them.</p></div></div>
          <TableFrame
            className="blast-table"
            columns={[
              { key: 'sha', label: 'Commit SHA', render: (row) => <code className="inline-code">{row.sha}</code> },
              { key: 'repository', label: 'Repository', render: (row) => <span>{row.repository}</span> },
              { key: 'branch', label: 'Branch', render: (row) => <span>{row.branch}</span> },
            ]}
            rows={graph.commits}
            empty={<EmptyState title="No source commits returned" icon="findings"/>}
          />
        </section>
      </>}

      <div className="risk-note blast-method-note"><div className="risk-note-icon"><Icon name="shield"/></div><div><strong>How to interpret blast radius</strong><p>This page reports event-derived package, artifact, build and workload relationships. Runtime-observed workloads are distinct from admission-allowed workloads; neither is proof that vulnerable code was executed or exploited. The date filter uses UTC build timestamps and only filters the build table; image and workload totals remain the complete graph response.</p></div></div>
    </div>
  );
}
