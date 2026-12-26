import React from 'react';
import { formatCount, humanize, normalizeSeverity } from '../lib/normalize.js';

const iconPaths = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="13" width="7" height="8" rx="1"/></>,
  findings: <><path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9v4m0 3h.01"/></>,
  artifacts: <><path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5M3 17l9 5 9-5M12 12v10"/></>,
  packages: <><path d="m4 7 8-4 8 4-8 4-8-4Z"/><path d="M4 7v10l8 4 8-4V7M12 11v10"/><path d="m8 5 8 4"/></>,
  graph: <><circle cx="5" cy="6" r="2.2"/><circle cx="19" cy="6" r="2.2"/><circle cx="12" cy="18" r="2.2"/><path d="m7 7.2 3.6 8.7M17 7.2l-3.6 8.7M7.5 6h9"/></>,
  calendar: <><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 3v4m10-4v4M3 10h18M7 14h3m4 0h3m-10 3h3"/></>,
  policy: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
  runtime: <><path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48 2.83 2.83M2 12h4m12 0h4M4.93 19.07l2.83-2.83m8.48-8.48 2.83-2.83"/><circle cx="12" cy="12" r="4"/></>,
  response: <><path d="M4 4v6h6M20 20v-6h-6"/><path d="M5.5 14A7 7 0 0 0 18 18.5M18.5 10A7 7 0 0 0 6 5.5"/></>,
  search: <><circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 5 5"/></>,
  refresh: <><path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 6l2 6M4 12l2 6a7 7 0 0 0 12.5-3"/></>,
  shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
  database: <><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></>,
  clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
  arrow: <><path d="M5 12h14m-6-6 6 6-6 6"/></>,
  lock: <><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></>,
  menu: <><path d="M4 6h16M4 12h16M4 18h16"/></>,
};

export function Icon({ name, size = 18, className = '' }) {
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {iconPaths[name] || iconPaths.shield}
    </svg>
  );
}

export function SeverityBadge({ value }) {
  const severity = normalizeSeverity(value);
  return <span className={`badge severity-${severity}`}>{humanize(severity)}</span>;
}

export function StatusBadge({ value, goodValues = ['allowed', 'allow', 'approved', 'verified', 'signed', 'pass', 'passed', 'success', 'completed'] }) {
  const label = humanize(value);
  const normalized = String(value ?? '').toLowerCase();
  const good = goodValues.includes(normalized);
  const bad = ['blocked', 'quarantined', 'denied', 'rejected', 'failed', 'error', 'unsigned', 'invalid'].includes(normalized);
  return <span className={`badge ${good ? 'status-good' : bad ? 'status-bad' : 'status-neutral'}`}>{label}</span>;
}

export function StatCard({ label, value, detail, icon, accent = 'blue' }) {
  return (
    <article className="stat-card">
      <div className={`stat-icon ${accent}`}><Icon name={icon} size={19}/></div>
      <div className="stat-copy">
        <p className="stat-label">{label}</p>
        <div className="stat-value">{formatCount(value)}</div>
        <p className="stat-detail">{detail}</p>
      </div>
    </article>
  );
}

export function SectionHeading({ eyebrow, title, description, actions }) {
  return (
    <div className="section-heading">
      <div>
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h2>{title}</h2>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="section-actions">{actions}</div>}
    </div>
  );
}

export function EmptyState({ title = 'No records to display', description, icon = 'database' }) {
  return (
    <div className="empty-state">
      <div className="empty-icon"><Icon name={icon} size={22}/></div>
      <h3>{title}</h3>
      <p>{description || 'When the Control Plane API returns records, they will appear here.'}</p>
    </div>
  );
}

export function LoadingRows({ count = 4 }) {
  return <div className="loading-rows">{Array.from({ length: count }, (_, index) => <div className="skeleton-row" key={index}/>)}</div>;
}

export function TableFrame({ columns, rows, empty, className = '' }) {
  return (
    <div className={`table-wrap ${className}`}>
      {rows.length === 0 ? empty : (
        <table>
          <thead><tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr></thead>
          <tbody>{rows.map((row, index) => <tr key={row.id || row.key || index}>{columns.map((column) => <td key={column.key}>{column.render ? column.render(row) : row[column.key]}</td>)}</tr>)}</tbody>
        </table>
      )}
    </div>
  );
}

export function EvidenceMark({ value }) {
  if (value === true) return <span className="evidence-mark present"><span>✓</span> Reported</span>;
  if (value === false) return <span className="evidence-mark missing"><span>!</span> Missing</span>;
  return <span className="evidence-mark unknown"><span>—</span> Not reported</span>;
}
