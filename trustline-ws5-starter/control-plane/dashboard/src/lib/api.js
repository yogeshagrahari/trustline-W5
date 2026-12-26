const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '');

export class ApiError extends Error {
  constructor(message, status = 0, body = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

async function request(path, token, signal) {
  const headers = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, { method: 'GET', headers, signal });
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    throw new ApiError(`Cannot reach the Control Plane at ${API_BASE_URL}. Check that FastAPI is running and CORS allows this dashboard origin.`);
  }

  const contentType = response.headers.get('content-type') || '';
  const body = contentType.includes('application/json')
    ? await response.json().catch(() => null)
    : await response.text().catch(() => '');

  if (!response.ok) {
    const detail = typeof body === 'object' && body
      ? (body.detail || body.message || body.error)
      : body;
    const message = detail ? String(detail) : response.statusText;
    if (response.status === 401 || response.status === 403) {
      throw new ApiError(`Authentication failed (${response.status}). Enter a valid TrustLine Bearer token.`, response.status, body);
    }
    throw new ApiError(`API request failed (${response.status}): ${message}`, response.status, body);
  }
  return body;
}

export const api = {
  baseUrl: API_BASE_URL,
  health: (token, signal) => request('/health', token, signal),
  metrics: (token, signal) => request('/api/v1/metrics/summary', token, signal),
  findings: (token, filters = {}, signal) => {
    const query = new URLSearchParams();
    if (filters.severity) query.set('severity', filters.severity);
    if (filters.artifact) query.set('artifact', filters.artifact);
    if (filters.source) query.set('source', filters.source);
    const suffix = query.toString() ? `?${query.toString()}` : '';
    return request(`/api/v1/findings${suffix}`, token, signal);
  },
  artifact: (digest, token, signal) => request(`/api/v1/artifacts/${encodeURIComponent(digest)}`, token, signal),
  packageInfo: (purl, token, signal) => request(`/api/v1/packages/${encodeURIComponent(purl)}`, token, signal),
  blastRadius: (purl, token, signal) => request(`/api/v1/graph/blast-radius?component=${encodeURIComponent(purl)}`, token, signal),
};
