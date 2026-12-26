export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

export function firstValue(...values) {
  return values.find((value) => value !== undefined && value !== null && value !== '');
}

export function getArray(payload, names) {
  const roots = [
    asObject(payload),
    asObject(payload?.data),
    asObject(payload?.result),
    asObject(payload?.summary),
    asObject(payload?.metrics),
  ];
  for (const root of roots) {
    for (const name of names) {
      if (Array.isArray(root[name])) return root[name];
    }
  }
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.data)) return payload.data;
  return [];
}

export function getFindings(payload) {
  return getArray(payload, ['findings', 'items', 'results', 'records']);
}

export function metric(payload, keys) {
  const roots = [
    asObject(payload),
    asObject(payload?.data),
    asObject(payload?.summary),
    asObject(payload?.metrics),
  ];
  for (const root of roots) {
    for (const key of keys) {
      const value = root[key];
      if (typeof value === 'number' && Number.isFinite(value)) return value;
      if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) return Number(value);
    }
  }
  return null;
}

export function normalizeSeverity(value) {
  const severity = String(value || '').toLowerCase();
  return SEVERITIES.includes(severity) ? severity : 'unknown';
}

export function severityOf(item) {
  return normalizeSeverity(firstValue(item?.severity, item?.risk, item?.level));
}

export function sourceOf(item) {
  return String(firstValue(item?.source, item?.producer, item?.workstream, 'Unknown source'));
}

export function titleOf(item) {
  return String(firstValue(item?.title, item?.name, item?.event_type, item?.type, 'Untitled record'));
}

export function digestOf(item) {
  const nested = asObject(item?.artifact);
  return firstValue(
    typeof item?.artifact === 'string' ? item.artifact : null,
    item?.digest,
    item?.image_digest,
    item?.artifact_digest,
    nested.digest,
    nested.image_digest,
  ) || null;
}

export function purlOf(item) {
  const nested = asObject(item?.component);
  return firstValue(
    typeof item?.component === 'string' ? item.component : null,
    item?.purl,
    item?.package_url,
    nested.purl,
  ) || null;
}

export function dateOf(item) {
  return firstValue(item?.detected_at, item?.timestamp, item?.created_at, item?.updated_at) || null;
}

export function formatDate(value) {
  if (!value) return 'Not reported';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit', timeZone: 'UTC', timeZoneName: 'short',
  }).format(date);
}

export function formatCount(value) {
  return value === null || value === undefined ? '—' : new Intl.NumberFormat().format(value);
}

export function humanize(value) {
  if (value === null || value === undefined || value === '') return 'Not reported';
  return String(value).replaceAll('_', ' ').replaceAll('-', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function reportedBoolean(...values) {
  const value = firstValue(...values);
  if (value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  const normalized = String(value).toLowerCase();
  if (['true', 'yes', 'present', 'available', 'signed', 'verified', 'valid', 'pass', 'passed'].includes(normalized)) return true;
  if (['false', 'no', 'absent', 'missing', 'unsigned', 'unverified', 'invalid', 'fail', 'failed'].includes(normalized)) return false;
  return null;
}

export function getEvidence(artifact, key) {
  const root = asObject(artifact);
  const evidence = asObject(root.evidence);
  const fields = {
    sbom: ['sbom_available', 'has_sbom', 'sbom_status', 'sbom'],
    signature: ['signature_status', 'signed', 'is_signed', 'artifact_signed'],
    provenance: ['provenance_status', 'has_provenance', 'provenance_verified', 'provenance'],
  }[key] || [];
  return reportedBoolean(...fields.map((field) => root[field]), ...fields.map((field) => evidence[field]));
}

export function riskScore(findings = []) {
  const weights = { critical: 40, high: 25, medium: 15, low: 5, info: 1 };
  return Math.min(100, findings.reduce((total, finding) => total + (weights[severityOf(finding)] || 0), 0));
}

export function riskLabel(score) {
  if (score >= 70) return 'Critical';
  if (score >= 40) return 'High';
  if (score >= 15) return 'Moderate';
  if (score > 0) return 'Low';
  return 'No findings';
}

export function collectRecords(sources, names) {
  const result = [];
  for (const source of sources) {
    for (const name of names) {
      const rows = getArray(source, [name]);
      for (const row of rows) result.push(row);
    }
  }
  return result;
}

export function uniqueBy(items, keyFn) {
  const seen = new Set();
  return items.filter((item) => {
    const key = keyFn(item);
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
