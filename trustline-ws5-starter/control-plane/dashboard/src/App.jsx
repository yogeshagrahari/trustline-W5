import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from './lib/api.js';
import Background from './components/Background.jsx';
import BlastRadiusPage from './components/BlastRadiusPage.jsx';
import {
  SEVERITIES, asObject, collectRecords, dateOf, digestOf, firstValue, formatCount,
  formatDate, getEvidence, getFindings, humanize, metric, purlOf, riskLabel, riskScore,
  severityOf, sourceOf, titleOf, uniqueBy,
} from './lib/normalize.js';
import {
  EmptyState, EvidenceMark, Icon, LoadingRows, SeverityBadge,
  StatCard, StatusBadge, TableFrame,
} from './components/UI.jsx';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: 'overview', group: 'Monitor' },
  { id: 'findings', label: 'Security Findings', icon: 'findings', group: 'Monitor' },
  { id: 'artifacts', label: 'Artifact Security', icon: 'artifacts', group: 'Supply chain' },
  { id: 'packages', label: 'Package Decisions', icon: 'packages', group: 'Supply chain' },
  { id: 'blast-radius', label: 'Blast Radius (R5)', icon: 'graph', group: 'Supply chain' },
  { id: 'policies', label: 'Policy Decisions', icon: 'policy', group: 'Enforcement' },
  { id: 'runtime', label: 'Runtime Alerts', icon: 'runtime', group: 'Enforcement' },
  { id: 'responses', label: 'Response Actions', icon: 'response', group: 'Enforcement' },
];

const PAGE_META = {
  overview: ['Security overview', 'A consolidated view of the TrustLine software supply-chain posture.'],
  findings: ['Security findings', 'Search and triage findings reported by WS1, WS2, WS3, WS4 and WS6.'],
  artifacts: ['Artifact security', 'Inspect image digests, evidence availability and related findings.'],
  packages: ['Package decisions', 'Review package allow, block and quarantine decisions from the dependency firewall.'],
  'blast-radius': ['Blast radius analysis', 'Trace a package version to affected builds, image digests and running workloads.'],
  policies: ['Policy decisions', 'Review admission decisions returned by the artifact and policy evidence APIs.'],
  runtime: ['Runtime alerts', 'Review runtime and build-behaviour findings reported by WS6.'],
  responses: ['Response actions', 'Review recorded kill-switch and other response-action outcomes.'],
};

function findingMatchesType(finding, pattern) {
  const type = String(finding?.type || finding?.event_type || '').toLowerCase();
  return type.includes(pattern);
}

function flattenDetail(detail) {
  const object = asObject(detail);
  const nested = asObject(object.artifact);
  return { ...object, ...nested };
}

function getDecisionValue(record) {
  return firstValue(record?.decision, record?.status, record?.verdict, record?.result, record?.action);
}

function scanSummaryLabel(detail) {
  const value = firstValue(detail?.scan_summary, detail?.scan, detail?.scan_status);
  if (value === undefined || value === null || value === '') return 'Not reported';
  if (typeof value !== 'object') return String(value);
  const object = asObject(value);
  const counts = firstValue(object.findings_by_severity, object.counts_by_severity, object.severity_counts);
  if (counts && typeof counts === 'object') {
    return Object.entries(counts).map(([key, count]) => `${key}: ${count}`).join(' · ');
  }
  return firstValue(object.gate_result, object.result, object.status, object.summary, 'Reported');
}

function Clock() {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const id = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(id); }, []);
  return <strong>{now.toLocaleTimeString('en-GB')}</strong>;
}

function App() {
  const [reviewed, setReviewed] = useState([]);
  const [activeView, setActiveView] = useState('blast-radius');
  const [token, setToken] = useState('');
  const [tokenDraft, setTokenDraft] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [partialErrors, setPartialErrors] = useState([]);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [health, setHealth] = useState('disconnected');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [artifactFilter, setArtifactFilter] = useState('');
  const [data, setData] = useState({ metrics: null, findings: [], artifacts: [], packages: [] });

  const refresh = useCallback(async (activeToken = token) => {
    if (!activeToken.trim()) {
      setHealth('disconnected');
      setLoadError('Enter your TrustLine API token to connect to the Control Plane.');
      return;
    }
    setLoading(true);
    setLoadError('');
    setPartialErrors([]);
    const coreResults = await Promise.allSettled([
      api.health(activeToken),
      api.metrics(activeToken),
      api.findings(activeToken),
    ]);

    const [healthResult, metricsResult, findingsResult] = coreResults;
    setHealth(healthResult.status === 'fulfilled' ? 'online' : 'degraded');
    const metrics = metricsResult.status === 'fulfilled' ? metricsResult.value : null;
    const findings = findingsResult.status === 'fulfilled' ? getFindings(findingsResult.value) : [];

    const errors = [];
    if (healthResult.status === 'rejected') errors.push(`Health check: ${healthResult.reason?.message || 'unavailable'}`);
    if (metricsResult.status === 'rejected') errors.push(`Metrics: ${metricsResult.reason?.message || 'unavailable'}`);
    if (findingsResult.status === 'rejected') errors.push(`Findings: ${findingsResult.reason?.message || 'unavailable'}`);

    const digests = uniqueBy(findings.map((finding) => ({ digest: digestOf(finding) })).filter((row) => row.digest), (row) => row.digest).slice(0, 25);
    const purls = uniqueBy(findings.map((finding) => ({ purl: purlOf(finding) })).filter((row) => row.purl), (row) => row.purl).slice(0, 25);

    const [artifactResults, packageResults] = await Promise.all([
      Promise.all(digests.map(async ({ digest }) => {
        try { return { digest, detail: await api.artifact(digest, activeToken) }; }
        catch (error) { errors.push(`Artifact ${digest}: ${error.message}`); return { digest, detail: null }; }
      })),
      Promise.all(purls.map(async ({ purl }) => {
        try { return { purl, detail: await api.packageInfo(purl, activeToken) }; }
        catch (error) { errors.push(`Package ${purl}: ${error.message}`); return { purl, detail: null }; }
      })),
    ]);

    setData({ metrics, findings, artifacts: artifactResults, packages: packageResults });
    setPartialErrors(errors.slice(0, 4));
    const coreFailed = metricsResult.status === 'rejected' && findingsResult.status === 'rejected';
    setLoadError(coreFailed ? 'The dashboard could not load metrics or findings. Check API availability, token permissions and CORS.' : '');
    setLastUpdated(new Date());
    setLoading(false);
  }, [token]);

  useEffect(() => {
    if (token) refresh(token);
  }, [token, refresh]);

  const findings = data.findings;
  const artifactRows = useMemo(() => data.artifacts.map(({ digest, detail }) => {
    const normalized = flattenDetail(detail);
    const associated = findings.filter((finding) => digestOf(finding) === digest);
    return {
      id: digest,
      digest,
      detail: normalized,
      findings: associated,
      sbom: getEvidence(normalized, 'sbom'),
      signature: getEvidence(normalized, 'signature'),
      provenance: getEvidence(normalized, 'provenance'),
      risk: riskScore(associated),
    };
  }), [data.artifacts, findings]);

  const packageRows = useMemo(() => data.packages.map(({ purl, detail }) => {
    const normalized = asObject(detail);
    const associated = findings.filter((finding) => purlOf(finding) === purl);
    return {
      id: purl,
      purl,
      detail: normalized,
      findings: associated,
      decision: getDecisionValue(normalized),
      reason: firstValue(normalized.reason, normalized.decision_reason, normalized.message),
      source: firstValue(normalized.source, normalized.producer, 'WS2'),
    };
  }), [data.packages, findings]);

  const filteredFindings = useMemo(() => findings.filter((finding) => {
    const severityMatch = !severityFilter || severityOf(finding) === severityFilter;
    const sourceMatch = !sourceFilter || sourceOf(finding).toLowerCase() === sourceFilter.toLowerCase();
    const artifactMatch = !artifactFilter || digestOf(finding) === artifactFilter;
    const searchText = `${titleOf(finding)} ${finding.description || ''} ${finding.component || ''} ${finding.cve || ''} ${finding.ground_truth_id || ''} ${sourceOf(finding)} ${digestOf(finding) || ''}`.toLowerCase();
    const textMatch = !search.trim() || searchText.includes(search.toLowerCase());
    return severityMatch && sourceMatch && artifactMatch && textMatch;
  }), [findings, severityFilter, sourceFilter, artifactFilter, search]);

  const sources = useMemo(() => [...new Set(findings.map(sourceOf).filter((source) => source && source !== 'Unknown source'))].sort(), [findings]);
  const artifactFilters = useMemo(() => [...new Set(findings.map(digestOf).filter(Boolean))].sort(), [findings]);
  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((finding) => severityOf(finding) === severity).length])), [findings]);

  const embeddedSources = useMemo(() => [
    data.metrics,
    ...data.artifacts.map((item) => item.detail),
    ...data.packages.map((item) => item.detail),
  ], [data.metrics, data.artifacts, data.packages]);

  const policyDecisions = useMemo(() => collectRecords(embeddedSources, ['policy_decisions', 'policy_events', 'admission_decisions']), [embeddedSources]);
  const runtimeRecords = useMemo(() => [
    ...findings.filter((finding) => findingMatchesType(finding, 'runtime')),
    ...collectRecords(embeddedSources, ['runtime_alerts', 'runtime_events']),
  ], [findings, embeddedSources]);
  const responseActions = useMemo(() => collectRecords(embeddedSources, ['response_actions', 'actions']), [embeddedSources]);
  const allPackageDecisions = useMemo(() => [
    ...packageRows.flatMap((row) => {
      const nested = collectRecords([row.detail], ['decisions', 'package_decisions', 'decision_history']);
      return nested.length ? nested : (row.decision ? [{ ...row.detail, purl: row.purl, decision: row.decision, reason: row.reason, source: row.source }] : []);
    }),
    ...collectRecords(embeddedSources, ['package_decisions']),
  ], [packageRows, embeddedSources]);

  const totalFindings = metric(data.metrics, ['total_findings', 'findings_total', 'finding_count']) ?? findings.length;
  const criticalHigh = counts.critical + counts.high;
  const totalArtifacts = metric(data.metrics, ['total_artifacts', 'artifacts_total', 'artifact_count']) ?? (artifactRows.length ? artifactRows.length : null);
  const verifiedArtifactsDerived = artifactRows.filter((item) => item.sbom === true && item.signature === true && item.provenance === true).length;
  const verifiedArtifacts = metric(data.metrics, ['verified_artifacts', 'artifacts_verified', 'verified_artifact_count']) ?? (artifactRows.length ? verifiedArtifactsDerived : null);
  const packageDecisionCount = metric(data.metrics, ['package_decisions', 'total_package_decisions', 'package_decision_count']) ?? (allPackageDecisions.length ? allPackageDecisions.length : null);
  const runtimeAlertCount = metric(data.metrics, ['runtime_alerts', 'total_runtime_alerts', 'runtime_alert_count']) ?? (runtimeRecords.length ? runtimeRecords.length : null);
  const overallStatus = counts.critical > 0 ? 'Critical findings present' : counts.high > 0 ? 'High-risk findings present' : findings.length > 0 ? 'Findings require review' : token ? 'No findings reported' : 'Awaiting connection';

  const meta = PAGE_META[activeView] || PAGE_META.overview;
  const activeItem = NAV_ITEMS.find((item) => item.id === activeView) || NAV_ITEMS[0];

  const handleConnect = () => {
    const value = tokenDraft.trim();
    if (value) {
      setToken(value);
      setShowToken(false);
    }
  };

  const handleDisconnect = () => {
    setToken('');
    setTokenDraft('');
    setData({ metrics: null, findings: [], artifacts: [], packages: [] });
    setHealth('disconnected');
    setLoadError('');
    setPartialErrors([]);
    setLastUpdated(null);
    setReviewed([]);
  };

  const renderOverview = () => (
    <>
      <div className="stats-grid">
        <StatCard label="Total findings" value={token ? totalFindings : null} detail="Across connected workstreams" icon="findings" accent="blue" />
        <StatCard label="Critical + high" value={token ? criticalHigh : null} detail="Priority findings to review" icon="shield" accent="red" />
        <StatCard label="Tracked artifacts" value={token ? totalArtifacts : null} detail="Unique image digests observed" icon="artifacts" accent="purple" />
        <StatCard label="Verified artifacts" value={token ? verifiedArtifacts : null} detail="SBOM + signature + provenance reported" icon="policy" accent="green" />
        <StatCard label="Package decisions" value={token ? packageDecisionCount : null} detail="Allow / block / quarantine records" icon="packages" accent="amber" />
        <StatCard label="Runtime alerts" value={token ? runtimeAlertCount : null} detail="Runtime and build-time signals" icon="runtime" accent="cyan" />
      </div>

      <div className="overview-grid">
        <section className="panel severity-panel">
          <div className="panel-heading"><div><h3>Findings by severity</h3><p>Distribution from the current findings response</p></div><span className="panel-icon"><Icon name="findings"/></span></div>
          {findings.length ? <div className="severity-chart">
            {SEVERITIES.map((severity) => {
              const count = counts[severity];
              const percent = totalFindings ? Math.min(100, (count / Math.max(findings.length, totalFindings)) * 100) : 0;
              return <div className="severity-row" key={severity}>
                <div className="severity-name"><span className={`severity-dot ${severity}`}/>{humanize(severity)}</div>
                <div className="bar-track"><div className={`bar-fill ${severity}`} style={{ width: `${percent}%` }}/></div>
                <strong>{formatCount(count)}</strong>
              </div>;
            })}
          </div> : <EmptyState title="No finding data" description={token ? 'No findings were returned by the API.' : 'Connect the dashboard to load the severity distribution.'} icon="findings"/>}
        </section>

        <section className="panel posture-panel">
          <div className="panel-heading"><div><h3>Control-plane posture</h3><p>Current status based on data returned by the API</p></div><span className="panel-icon"><Icon name="shield"/></span></div>
          <div className={`posture-status ${counts.critical ? 'posture-critical' : counts.high ? 'posture-warning' : 'posture-neutral'}`}>
            <div className="posture-indicator"><Icon name="shield" size={26}/></div>
            <div><strong>{overallStatus}</strong><span>{token ? 'Derived from reported findings; not a complete verification of every control.' : 'Connect to retrieve live security posture.'}</span></div>
          </div>
          <div className="posture-lines">
            <div><span>API health</span><StatusBadge value={health === 'online' ? 'online' : health === 'degraded' ? 'degraded' : 'not connected'} goodValues={['online']}/></div>
            <div><span>Findings feed</span><strong>{token ? formatCount(findings.length) : '—'} records</strong></div>
            <div><span>Artifacts with full evidence</span><strong>{token ? formatCount(verifiedArtifactsDerived) : '—'}</strong></div>
          </div>
        </section>
      </div>

      <section className="panel recent-panel">
        <div className="panel-heading"><div><h3>Latest security findings</h3><p>Most recently detected findings reported by connected sources</p></div><button className="text-button" onClick={() => setActiveView('findings')}>View all <Icon name="arrow" size={15}/></button></div>
        {loading ? <LoadingRows count={4}/> : findings.length ? <TableFrame
          className="compact-table"
          columns={[
            { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge value={row.severity}/> },
            { key: 'title', label: 'Finding', render: (row) => <div className="primary-cell"><strong>{titleOf(row)}</strong><span>{row.description || 'No description returned'}</span></div> },
            { key: 'source', label: 'Source', render: (row) => <span className="source-label">{sourceOf(row)}</span> },
            { key: 'detected', label: 'Detected', render: (row) => <span className="muted">{formatDate(dateOf(row))}</span> },
          ]}
          rows={[...findings].sort((a, b) => new Date(dateOf(b) || 0) - new Date(dateOf(a) || 0)).slice(0, 5)}
          empty={<EmptyState/>}
        /> : <EmptyState title={token ? 'No findings reported' : 'Connect to the Control Plane'} description={token ? 'The API returned an empty findings collection.' : 'Enter the TrustLine Bearer token to load real project data.'}/ >}
      </section>

      <div className="risk-note"><div className="risk-note-icon"><Icon name="shield"/></div><div><strong>About the artifact risk index</strong><p>Tier 1 uses a transparent severity-only heuristic: Critical 40, High 25, Medium 15, Low 5 and Info 1 point per finding, capped at 100. This is a triage aid—not a security verification. It does not yet include WS6 reachability, exposure or evidence-confidence factors planned for Tier 2.</p></div></div>
    </>
  );

  const renderFindings = () => (
    <section className="panel page-panel">
      <div className="filter-row">
        <label className="search-field"><Icon name="search" size={17}/><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search title, component, CVE, ground-truth ID..." /></label>
        <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)} aria-label="Filter by severity"><option value="">All severities</option>{SEVERITIES.map((value) => <option value={value} key={value}>{humanize(value)}</option>)}</select>
        <select value={sourceFilter} onChange={(event) => setSourceFilter(event.target.value)} aria-label="Filter by source"><option value="">All sources</option>{sources.map((source) => <option key={source} value={source}>{source}</option>)}</select>
        <select value={artifactFilter} onChange={(event) => setArtifactFilter(event.target.value)} aria-label="Filter by artifact"><option value="">All artifacts</option>{artifactFilters.map((digest) => <option key={digest} value={digest}>{digest.length > 25 ? `${digest.slice(0, 25)}…` : digest}</option>)}</select>
        <span className="result-count">{formatCount(filteredFindings.length)} results</span>
      </div>
      {loading ? <LoadingRows count={7}/> : <TableFrame
        columns={[
          { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge value={row.severity}/> },
          { key: 'finding', label: 'Finding', render: (row) => <div className="primary-cell finding-title"><strong>{titleOf(row)}</strong><span>{row.description || 'No description provided'}</span><small>{row.id || 'ID not reported'}</small></div> },
          { key: 'source', label: 'Source / WS', render: (row) => <span className="source-label">{sourceOf(row)}</span> },
          { key: 'component', label: 'Component', render: (row) => <code className="inline-code">{row.component || 'Not reported'}</code> },
          { key: 'cve', label: 'CVE', render: (row) => <span>{Array.isArray(row.cve) ? row.cve.join(', ') : row.cve || '—'}</span> },
          { key: 'location', label: 'Location', render: (row) => <span className="muted">{row.location?.file ? `${row.location.file}${row.location.line ? `:${row.location.line}` : ''}` : '—'}</span> },
          { key: 'ground', label: 'Ground truth', render: (row) => <span className="ground-truth">{row.ground_truth_id || '—'}</span> },
          { key: 'date', label: 'Detected (UTC)', render: (row) => <span className="muted nowrap">{formatDate(dateOf(row))}</span> },
        ]}
        rows={filteredFindings}
        empty={<EmptyState title="No matching findings" description="Try another search term or clear the severity/source filters." icon="search"/>}
      />}
    </section>
  );

  const renderArtifacts = () => (
    <>
      <div className="callout subtle-callout"><Icon name="artifacts"/><div><strong>Artifact identity uses image digests</strong><p>TrustLine identifies images by immutable content digest, not mutable tags such as <code>latest</code>. Artifact rows are discovered from digests present in findings.</p></div></div>
      <section className="panel page-panel">
        {loading ? <LoadingRows count={5}/> : <TableFrame
          columns={[
            { key: 'digest', label: 'Image digest', render: (row) => <code className="digest-code">{row.digest}</code> },
            { key: 'findings', label: 'Findings', render: (row) => <span className="count-pill">{row.findings.length}</span> },
            { key: 'sbom', label: 'SBOM', render: (row) => <EvidenceMark value={row.sbom}/> },
            { key: 'signature', label: 'Signature', render: (row) => <EvidenceMark value={row.signature}/> },
            { key: 'provenance', label: 'Provenance', render: (row) => <EvidenceMark value={row.provenance}/> },
            { key: 'scan', label: 'Scan summary', render: (row) => <span className="cell-description">{scanSummaryLabel(row.detail)}</span> },
            { key: 'risk', label: 'Risk index', render: (row) => <div className="risk-cell"><strong>{row.risk}/100</strong><span>{riskLabel(row.risk)}</span></div> },
            { key: 'status', label: 'Security status', render: (row) => <StatusBadge value={firstValue(row.detail.security_status, row.detail.status, 'Not reported')}/> },
          ]}
          rows={artifactRows}
          empty={<EmptyState title="No artifact digests discovered" description="Artifacts are loaded from digest values in findings. The shared API does not define a separate endpoint to list every artifact." icon="artifacts"/>}
        />}
      </section>
      <div className="risk-note"><div className="risk-note-icon"><Icon name="shield"/></div><div><strong>Risk index formula</strong><p>Sum the points for findings linked to the artifact (Critical 40, High 25, Medium 15, Low 5, Info 1); cap the result at 100. An evidence value is shown as “Not reported” when the API does not supply it. The score is a provisional triage heuristic, not a verified security verdict.</p></div></div>
    </>
  );

  const renderPackages = () => (
    <section className="panel page-panel">
      {loading ? <LoadingRows count={5}/> : <TableFrame
        columns={[
          { key: 'name', label: 'Package', render: (row) => <strong>{firstValue(row.detail.name, row.detail.package_name, row.detail.package, 'Not reported')}</strong> },
          { key: 'purl', label: 'Package URL (PURL)', render: (row) => <code className="digest-code">{row.purl}</code> },
          { key: 'decision', label: 'Decision', render: (row) => <StatusBadge value={row.decision || 'Not reported'}/> },
          { key: 'reason', label: 'Decision reason', render: (row) => <span className="cell-description">{row.reason || 'Not reported by package API'}</span> },
          { key: 'source', label: 'Source', render: (row) => <span className="source-label">{row.source}</span> },
          { key: 'findings', label: 'Related findings', render: (row) => <span className="count-pill">{row.findings.length}</span> },
        ]}
        rows={packageRows}
        empty={<EmptyState title="No package data discovered" description="Package lookups are made for PURLs found in the findings response. The shared contract does not define a global package-list endpoint." icon="packages"/>}
      />}
      {allPackageDecisions.length > 0 && <div className="embedded-records"><h3>Decision history</h3><RecordTable records={allPackageDecisions} type="package"/></div>}
    </section>
  );

  const renderPolicies = () => (
    <section className="panel page-panel">
      {loading ? <LoadingRows count={5}/> : policyDecisions.length ? <RecordTable records={policyDecisions} type="policy"/> : <EmptyState title="Policy decision records not available" description="The current shared API lists individual artifact details and summary metrics, but does not define a dedicated policy-decision list endpoint. This view will populate when the backend includes policy_decisions in a supported response or the team approves a read endpoint." icon="policy"/>}
    </section>
  );

  const renderRuntime = () => (
    <section className="panel page-panel">
      {loading ? <LoadingRows count={5}/> : runtimeRecords.length ? <RecordTable records={runtimeRecords} type="runtime"/> : <EmptyState title="No runtime alerts returned" description="Runtime alerts are displayed when WS6 findings use the runtime-alert type or when the backend exposes runtime_alerts in its response. No separate list endpoint is defined in the current contract." icon="runtime"/>}
    </section>
  );

  const renderResponses = () => (
    <section className="panel page-panel">
      {loading ? <LoadingRows count={5}/> : responseActions.length ? <RecordTable records={responseActions} type="response"/> : <EmptyState title="Response actions not available" description="The current API contract defines response_action as an incoming event type, but does not define a response-action query endpoint. This section will display records when returned by the backend." icon="response"/>}
    </section>
  );

  const renderCurrentView = () => {
    switch (activeView) {
      case 'findings': return renderFindings();
      case 'artifacts': return renderArtifacts();
      case 'packages': return renderPackages();
      case 'blast-radius': return <BlastRadiusPage token={token}/>;
      case 'policies': return renderPolicies();
      case 'runtime': return renderRuntime();
      case 'responses': return renderResponses();
      default: return renderOverview();
    }
  };

  const share = (n, d) => (token && d ? Math.round((n / d) * 100) : 0);
  const priority = share(criticalHigh, findings.length);
  const go = (id) => { setActiveView(id); setMobileNavOpen(false); };
  const timeline = [...findings].filter(dateOf).sort((x, y) => new Date(dateOf(y)) - new Date(dateOf(x))).slice(0, 3);
  const tile = (icon, label, value, tone = '') => <div className={`tile ${tone}`}><Icon name={icon} size={26}/><div><span>{label}</span>{value}</div></div>;
  const steps = [
    ['Step 1: Review response actions', `${responseActions.length} recorded`, 'responses', 'Open response actions'],
    ['Step 2: Check policy decisions', `${policyDecisions.length} admission decisions`, 'policies', 'Open policy decisions'],
    ['Step 3: Triage findings', `${criticalHigh} critical or high`, 'findings', 'Open findings'],
  ];
  const bottom = [
    ['runtime', 'Runtime alerts', runtimeAlertCount, share(runtimeRecords.length, findings.length)],
    ['artifacts', 'Verified artifacts', verifiedArtifacts, share(verifiedArtifactsDerived, artifactRows.length)],
    ['packages', 'Package decisions', packageDecisionCount, null],
    ['findings', 'Total findings', totalFindings, null],
  ];

  return (
    <div className="ktc">
      <Background/>
      <header className="ktc-title">
        <button className="ktc-menu" onClick={() => setMobileNavOpen((o) => !o)} aria-label="Toggle navigation"><Icon name="menu"/></button>
        <h1>TrustLine threat surface &amp; incident command</h1>
      </header>

      <div className="ktc-tiles">
        {tile('clock', 'Command time', <Clock/>)}
        {tile('findings', 'Active status', <strong>{overallStatus}</strong>, counts.critical ? 'alert' : '')}
        {tile('graph', 'Critical + high share', <strong className="hot">{token ? `${priority}%` : '—'}</strong>)}
        <button className="tile" onClick={() => { setShowToken((v) => !v); setTokenDraft(token); }}><Icon name="shield" size={26}/><div><span>Control plane: {health}</span><strong>{token ? 'API settings' : 'Connect API'}</strong></div></button>
      </div>

      {showToken && <div className="token-drawer"><div className="token-drawer-copy"><strong>Control Plane authentication</strong><span>Bearer token is held in page memory only and is not saved to browser storage.</span></div><div className="token-entry"><input type="password" value={tokenDraft} onChange={(event) => setTokenDraft(event.target.value)} onKeyDown={(event) => event.key === 'Enter' && handleConnect()} placeholder="TRUSTLINE_API_TOKEN" autoComplete="off"/><button className="button-primary" onClick={handleConnect}>Connect</button>{token && <button className="button-quiet" onClick={handleDisconnect}>Disconnect</button>}</div></div>}

      <div className="ktc-body">
        <nav className={`ktc-nav ${mobileNavOpen ? 'open' : ''}`}>
          {NAV_ITEMS.map((item) => <button key={item.id} className={activeView === item.id ? 'active' : ''} onClick={() => go(item.id)}><Icon name={item.icon} size={18}/>{item.label}</button>)}
        </nav>

        <main className="ktc-main">
          <div className="page-title-row"><div><h2>{meta[0]}</h2><p>{meta[1]}</p></div><button className="button-secondary" onClick={() => refresh()} disabled={loading || !token}><Icon name="refresh" size={15}/>{loading ? 'Refreshing' : 'Refresh data'}</button></div>
          {loadError && token && <div className="error-banner"><span className="error-symbol">!</span><div><strong>Data connection issue</strong><p>{loadError}</p></div><button className="button-quiet" onClick={() => refresh()}>Retry</button></div>}
          {partialErrors.length > 0 && token && <div className="partial-warning"><strong>Some detail lookups were unavailable.</strong><span>{partialErrors.join(' · ')}</span></div>}
          {loading && <div className="loading-banner"><span className="spinner"/> Syncing from the Control Plane API…</div>}
          <div className="ktc-view" key={activeView}>{renderCurrentView()}</div>
          <div className="ktc-bottom">
            {bottom.map(([icon, label, value, pct]) => <div key={label}><Icon name={icon} size={22}/><div><span>{label}</span><strong>{token && value != null ? formatCount(value) : '—'}</strong>{pct !== null && <div className="meter"><i style={{ width: `${pct}%` }}/></div>}</div></div>)}
          </div>
        </main>

        <aside className="ktc-play">
          <h3>Containment &amp; playbook</h3>
          {steps.map(([title, status, view, action], i) => <section key={view} className={reviewed.includes(view) ? 'done' : i === 0 ? 'hot-card' : ''}><h4>{title}</h4><p>{token ? status : 'Awaiting connection'}</p><button onClick={() => { setReviewed((list) => [...list, view]); go(view); }}>{reviewed.includes(view) ? 'Opened' : action}</button></section>)}
          <section><h4>Priority exposure</h4><div className="exposure"><b>{token ? `${priority}%` : '—'}</b><div className="meter"><i style={{ width: `${priority}%` }}/></div></div></section>
          <section><h4>Latest events</h4>{timeline.length ? <ul>{timeline.map((f, i) => <li key={i}><time>{formatDate(dateOf(f))}</time>{titleOf(f)}</li>)}</ul> : <p>No timestamped findings yet.</p>}</section>
        </aside>
      </div>
      <footer className="page-footer"><span>{lastUpdated ? `Last updated ${formatDate(lastUpdated.toISOString())}` : 'Waiting for API data'}</span><span>API <code>{api.baseUrl}</code></span></footer>
    </div>
  );
}

function RecordTable({ records, type }) {
  const columns = type === 'policy' ? [
    { key: 'artifact', label: 'Artifact / workload', render: (row) => <code className="digest-code">{firstValue(row.artifact, row.digest, row.subject?.id, row.workload, 'Not reported')}</code> },
    { key: 'decision', label: 'Admission decision', render: (row) => <StatusBadge value={firstValue(row.decision, row.status, row.result, 'Not reported')}/> },
    { key: 'reason', label: 'Reason', render: (row) => <span className="cell-description">{firstValue(row.reason, row.message, row.description, 'Not reported')}</span> },
    { key: 'source', label: 'Source', render: (row) => <span>{firstValue(row.source, row.producer, 'WS4')}</span> },
    { key: 'date', label: 'Timestamp', render: (row) => <span className="muted nowrap">{formatDate(dateOf(row))}</span> },
  ] : type === 'runtime' ? [
    { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge value={row.severity}/> },
    { key: 'alert', label: 'Alert', render: (row) => <div className="primary-cell"><strong>{titleOf(row)}</strong><span>{row.description || row.message || 'No description returned'}</span></div> },
    { key: 'workload', label: 'Affected artifact / workload', render: (row) => <code className="inline-code">{firstValue(row.artifact, row.workload, row.subject?.id, row.component, 'Not reported')}</code> },
    { key: 'source', label: 'Source', render: (row) => <span>{sourceOf(row)}</span> },
    { key: 'date', label: 'Detected', render: (row) => <span className="muted nowrap">{formatDate(dateOf(row))}</span> },
  ] : type === 'response' ? [
    { key: 'action', label: 'Action', render: (row) => <strong>{firstValue(row.action, row.action_name, row.name, row.event_type, 'Not reported')}</strong> },
    { key: 'target', label: 'Affected package / image', render: (row) => <code className="inline-code">{firstValue(row.purl, row.package, row.artifact, row.digest, row.target, 'Not reported')}</code> },
    { key: 'status', label: 'Response status', render: (row) => <StatusBadge value={firstValue(row.status, row.result, row.outcome, 'Not reported')}/> },
    { key: 'result', label: 'Execution result', render: (row) => <span className="cell-description">{firstValue(row.execution_result, row.reason, row.message, row.description, 'Not reported')}</span> },
    { key: 'date', label: 'Timestamp', render: (row) => <span className="muted nowrap">{formatDate(dateOf(row))}</span> },
  ] : [
    { key: 'purl', label: 'Package URL', render: (row) => <code className="digest-code">{firstValue(row.purl, row.package, 'Not reported')}</code> },
    { key: 'decision', label: 'Decision', render: (row) => <StatusBadge value={firstValue(row.decision, row.status, row.action, 'Not reported')}/> },
    { key: 'reason', label: 'Reason', render: (row) => <span className="cell-description">{firstValue(row.reason, row.message, row.description, 'Not reported')}</span> },
    { key: 'source', label: 'Source', render: (row) => <span>{firstValue(row.source, row.producer, 'WS2')}</span> },
    { key: 'date', label: 'Timestamp', render: (row) => <span className="muted nowrap">{formatDate(dateOf(row))}</span> },
  ];
  return <TableFrame columns={columns} rows={records} empty={<EmptyState/>}/>;
}

export default App;
