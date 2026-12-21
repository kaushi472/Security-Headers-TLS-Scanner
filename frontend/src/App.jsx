import { useEffect, useState } from 'react';

const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:5000';

const GRADE_COLORS = {
  'A+': { bg: '#064e3b', text: '#6ee7b7', border: '#10b981' },
  A: { bg: '#065f46', text: '#a7f3d0', border: '#34d399' },
  B: { bg: '#365314', text: '#d9f99d', border: '#84cc16' },
  C: { bg: '#713f12', text: '#fde047', border: '#eab308' },
  D: { bg: '#7c2d12', text: '#fdba74', border: '#f97316' },
  F: { bg: '#7f1d1d', text: '#fca5a5', border: '#ef4444' }
};

function normalizeReportFromDb(scan, findings = []) {
  return {
    scanId: scan.id,
    target: scan.target_url,
    finalUrl: scan.final_url || scan.target_url,
    statusCode: scan.status_code,
    score: scan.score,
    grade: scan.grade,
    tls: {
      supported: Boolean(scan.tls_protocol),
      protocol: scan.tls_protocol,
      issuer: scan.tls_issuer,
      daysLeft: scan.tls_days_left
    },
    cookies: [],
    headers: findings.map((f) => ({
      header: f.header_name,
      present: Boolean(f.present),
      status: f.status,
      severity: f.severity,
      points: f.points,
      value: f.header_value
    })),
    fixes: {
      nginx: scan.fixes_nginx || '',
      express: scan.fixes_express || ''
    }
  };
}

export default function App() {
  const [url, setUrl] = useState('https://github.com');
  const [data, setData] = useState(null);
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [fixTab, setFixTab] = useState('nginx');
  const [copiedId, setCopiedId] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);

  async function fetchHistory() {
    setHistoryLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/scans`);
      const json = await res.json();
      if (res.ok && Array.isArray(json.scans)) {
        setHistory(json.scans);
      }
    } catch {
      // ignore transient error
    } finally {
      setHistoryLoading(false);
    }
  }

  async function handleSelectHistory(id) {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/scans/${id}`);
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || 'Failed to load saved scan');
      } else {
        setData(normalizeReportFromDb(json.scan, json.findings));
        setUrl(json.scan.target_url || url);
        window.history.replaceState(null, '', window.location.pathname);
      }
    } catch {
      setError(`Cannot reach backend on ${API_BASE}`);
    } finally {
      setLoading(false);
    }
  }

  async function handleDeleteHistoryItem(e, id) {
    e.stopPropagation();
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/scans/${id}`, { method: 'DELETE' });
      if (!res.ok) {
        const json = await res.json().catch(() => ({}));
        setError(json.error || 'Failed to delete scan');
        return;
      }
      if (data?.scanId === id) {
        setData(null);
        window.history.replaceState(null, '', window.location.pathname);
      }
      fetchHistory();
    } catch {
      setError(`Cannot reach backend on ${API_BASE}`);
    }
  }

  async function handleClearAllHistory() {
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/scans`, { method: 'DELETE' });
      if (!res.ok) {
        const json = await res.json().catch(() => ({}));
        setError(json.error || 'Failed to clear history');
        return;
      }
      setHistory([]);
      setData(null);
      window.history.replaceState(null, '', window.location.pathname);
    } catch {
      setError(`Cannot reach backend on ${API_BASE}`);
    }
  }

  useEffect(() => {
    fetchHistory();
    if (window.location.search.includes('scanId=')) {
      window.history.replaceState(null, '', window.location.pathname);
    }
  }, []);

  async function handleScan(e) {
    e.preventDefault();
    setLoading(true);
    setError('');
    setData(null);

    try {
      const res = await fetch(`${API_BASE}/api/scan?url=${encodeURIComponent(url.trim())}`);
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || 'Scan failed');
      } else {
        setData(json);
        window.history.replaceState(null, '', window.location.pathname);
        fetchHistory();
      }
    } catch {
      setError(`Cannot reach backend on ${API_BASE}`);
    } finally {
      setLoading(false);
    }
  }

  function copySnippet(text) {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedFix(true);
    setTimeout(() => setCopiedFix(false), 1400);
  }

  function copyScanId(id) {
    if (!id) return;
    navigator.clipboard.writeText(id);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 1400);
  }

  function copyShareLink(id) {
    if (!id) return;
    const shareUrl = `${window.location.origin}${window.location.pathname}?scanId=${encodeURIComponent(id)}`;
    navigator.clipboard.writeText(shareUrl);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 1400);
  }

  const gradeStyle = GRADE_COLORS[data?.grade] || {
    bg: '#1e293b',
    text: '#e2e8f0',
    border: '#64748b'
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        background: 'radial-gradient(circle at top, #111827 0%, #070b12 70%)',
        color: '#e5e7eb',
        padding: '36px 20px',
        fontFamily: 'system-ui, -apple-system, sans-serif'
      }}
    >
      <style>{`
        @media print {
          body { background: #fff !important; color: #000 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
          .no-print { display: none !important; }
          .print-grid { display: block !important; }
        }
      `}</style>

      <div style={{ maxWidth: 1220, margin: '0 auto' }}>
        <div style={{ textAlign: 'center', marginBottom: 28 }}>
          <h1 style={{ margin: 0, fontSize: 36, fontWeight: 800, letterSpacing: '-0.02em', color: '#f9fafb' }}>
            Website Security Headers &amp; TLS Grade Scanner
          </h1>
          <p style={{ margin: '8px 0 0', color: '#9ca3af', fontSize: 15 }}>
            Audit HTTP headers, cookies, TLS/SSL certificates, SSRF guard rules, and MySQL scan history.
          </p>
        </div>

        <form
          onSubmit={handleScan}
          className="no-print"
          style={{
            display: 'flex',
            gap: 10,
            maxWidth: 780,
            margin: '0 auto 28px',
            background: '#0f172a',
            padding: 8,
            borderRadius: 12,
            border: '1px solid #1f2937'
          }}
        >
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            style={{
              flex: 1,
              minWidth: 0,
              padding: '12px 14px',
              fontSize: 15,
              color: '#f9fafb',
              background: '#090d16',
              border: '1px solid #334155',
              borderRadius: 8,
              outline: 'none'
            }}
          />
          <button
            type="submit"
            disabled={loading}
            style={{
              padding: '12px 24px',
              fontSize: 15,
              fontWeight: 700,
              color: '#fff',
              background: loading ? '#334155' : 'linear-gradient(135deg, #2563eb, #0ea5e9)',
              border: 'none',
              borderRadius: 8,
              cursor: loading ? 'not-allowed' : 'pointer'
            }}
          >
            {loading ? 'Scanning...' : 'Scan'}
          </button>
        </form>

        {error && (
          <div
            className="no-print"
            style={{
              maxWidth: 780,
              margin: '0 auto 20px',
              padding: '12px 16px',
              background: '#450a0a',
              color: '#fecaca',
              border: '1px solid #dc2626',
              borderRadius: 10
            }}
          >
            {error}
          </div>
        )}

        <div
          className="print-grid"
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(0, 1fr) 340px',
            gap: 20,
            alignItems: 'start'
          }}
        >
          <div style={{ minWidth: 0 }}>
            {!data && !loading && (
              <div
                style={{
                  padding: 36,
                  textAlign: 'center',
                  background: '#0f172a',
                  border: '1px dashed #334155',
                  borderRadius: 14,
                  color: '#94a3b8'
                }}
              >
                Run a scan or click a saved entry in Scan History to inspect the report.
              </div>
            )}

            {data && (
              <div style={{ display: 'grid', gap: 16 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 16,
                    padding: 20,
                    background: '#0f172a',
                    border: '1px solid #1e293b',
                    borderRadius: 14
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 700, fontSize: 20, color: '#f8fafc', wordBreak: 'break-all' }}>
                      {data.finalUrl}
                    </div>
                    <div style={{ color: '#94a3b8', fontSize: 13, marginTop: 6 }}>
                      Status: <strong style={{ color: '#e2e8f0' }}>{data.statusCode ?? 'N/A'}</strong> · TLS:{' '}
                      <strong style={{ color: '#e2e8f0' }}>{data.tls?.protocol || 'N/A'}</strong> · Issuer:{' '}
                      <strong style={{ color: '#e2e8f0' }}>{data.tls?.issuer || 'N/A'}</strong> · Expiry:{' '}
                      <strong style={{ color: '#e2e8f0' }}>{data.tls?.daysLeft ?? 'N/A'} days left</strong>
                    </div>
                    {data.scanId && (
                      <div style={{ marginTop: 10, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <code
                          style={{
                            fontSize: 12,
                            color: '#93c5fd',
                            background: '#020617',
                            padding: '4px 8px',
                            borderRadius: 6,
                            border: '1px solid #1e293b'
                          }}
                        >
                          {data.scanId}
                        </code>
                        <button
                          type="button"
                          className="no-print"
                          onClick={() => copyScanId(data.scanId)}
                          style={{
                            padding: '4px 10px',
                            fontSize: 12,
                            color: '#e2e8f0',
                            background: '#1e293b',
                            border: '1px solid #334155',
                            borderRadius: 6,
                            cursor: 'pointer'
                          }}
                        >
                          {copiedId ? 'Copied!' : 'Copy ID'}
                        </button>
                        <button
                          type="button"
                          className="no-print"
                          onClick={() => copyShareLink(data.scanId)}
                          style={{
                            padding: '4px 10px',
                            fontSize: 12,
                            color: '#e2e8f0',
                            background: '#1e293b',
                            border: '1px solid #334155',
                            borderRadius: 6,
                            cursor: 'pointer'
                          }}
                        >
                          {copiedLink ? 'Link Copied!' : 'Copy Link'}
                        </button>
                        <button
                          type="button"
                          className="no-print"
                          onClick={() => window.print()}
                          style={{
                            padding: '4px 10px',
                            fontSize: 12,
                            color: '#fff',
                            background: '#2563eb',
                            border: '1px solid #3b82f6',
                            borderRadius: 6,
                            cursor: 'pointer'
                          }}
                        >
                          Print PDF
                        </button>
                      </div>
                    )}
                  </div>

                  <div
                    style={{
                      padding: '12px 20px',
                      borderRadius: 12,
                      fontWeight: 800,
                      fontSize: 24,
                      background: gradeStyle.bg,
                      color: gradeStyle.text,
                      border: `1px solid ${gradeStyle.border}`,
                      whiteSpace: 'nowrap'
                    }}
                  >
                    {data.grade} ({data.score}/100)
                  </div>
                </div>

                <div
                  style={{
                    background: '#0f172a',
                    border: '1px solid #1e293b',
                    borderRadius: 14,
                    padding: 18,
                    overflowX: 'auto'
                  }}
                >
                  <h2 style={{ margin: '0 0 12px', fontSize: 17, color: '#f8fafc', textAlign: 'center' }}>
                    Security Headers
                  </h2>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 14 }}>
                    <thead>
                      <tr style={{ color: '#94a3b8', borderBottom: '1px solid #1e293b' }}>
                        <th style={{ padding: 10, textAlign: 'left' }}>Header</th>
                        <th style={{ padding: 10, textAlign: 'center' }}>Status</th>
                        <th style={{ padding: 10, textAlign: 'center' }}>Severity</th>
                        <th style={{ padding: 10, textAlign: 'right' }}>Points</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.headers?.map((h) => {
                        const pass = h.status === 'Pass';
                        return (
                          <tr key={h.header} style={{ borderBottom: '1px solid #172033' }}>
                            <td style={{ padding: 10, fontFamily: 'monospace', color: '#e2e8f0' }}>{h.header}</td>
                            <td style={{ padding: 10, textAlign: 'center' }}>
                              <span
                                style={{
                                  padding: '2px 10px',
                                  borderRadius: 999,
                                  fontSize: 12,
                                  fontWeight: 700,
                                  background: pass ? '#064e3b' : '#450a0a',
                                  color: pass ? '#6ee7b7' : '#fca5a5'
                                }}
                              >
                                {h.status}
                              </span>
                            </td>
                            <td style={{ padding: 10, textAlign: 'center', color: '#cbd5e1' }}>{h.severity}</td>
                            <td style={{ padding: 10, textAlign: 'right', fontWeight: 700, color: '#f8fafc' }}>
                              {h.points}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                <div
                  style={{
                    background: '#0f172a',
                    border: '1px solid #1e293b',
                    borderRadius: 14,
                    padding: 18
                  }}
                >
                  <h2 style={{ margin: '0 0 10px', fontSize: 17, color: '#f8fafc', textAlign: 'center' }}>
                    Cookies ({data.cookies?.length || 0})
                  </h2>
                  {data.cookies?.length ? (
                    <ul style={{ margin: 0, paddingLeft: 20, color: '#cbd5e1', lineHeight: 1.7 }}>
                      {data.cookies.map((c, idx) => (
                        <li key={`${c.name}-${idx}`}>
                          <strong style={{ color: '#f8fafc' }}>{c.name}</strong> — Secure: {String(c.secure)}, HttpOnly:{' '}
                          {String(c.httpOnly)}, SameSite: {c.sameSite}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div style={{ color: '#94a3b8', fontSize: 14, textAlign: 'center' }}>
                      {data.scanId
                        ? 'Cookies are not stored in historical reports (live scan shows Set-Cookie headers).'
                        : 'No Set-Cookie headers detected.'}
                    </div>
                  )}
                </div>

                <div
                  style={{
                    background: '#0f172a',
                    border: '1px solid #1e293b',
                    borderRadius: 14,
                    padding: 18
                  }}
                >
                  <div className="no-print" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                    <div style={{ display: 'flex', gap: 8 }}>
                      {['nginx', 'express'].map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setFixTab(tab)}
                          style={{
                            padding: '6px 14px',
                            borderRadius: 8,
                            border: '1px solid #334155',
                            cursor: 'pointer',
                            fontWeight: 600,
                            background: fixTab === tab ? '#2563eb' : '#1e293b',
                            color: '#f8fafc'
                          }}
                        >
                          {tab === 'nginx' ? 'Nginx Fix' : 'Express Fix'}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => copySnippet(data.fixes?.[fixTab])}
                      style={{
                        padding: '6px 14px',
                        borderRadius: 8,
                        border: '1px solid #334155',
                        cursor: 'pointer',
                        background: '#1e293b',
                        color: '#f8fafc'
                      }}
                    >
                      {copiedFix ? 'Copied!' : 'Copy Snippet'}
                    </button>
                  </div>
                  <pre
                    style={{
                      margin: 0,
                      padding: 14,
                      borderRadius: 10,
                      background: '#020617',
                      border: '1px solid #1e293b',
                      color: '#38bdf8',
                      overflowX: 'auto',
                      fontSize: 13
                    }}
                  >
                    {data.fixes?.[fixTab] || '# No missing header fixes required'}
                  </pre>
                </div>
              </div>
            )}
          </div>

          <aside
            className="no-print"
            style={{
              background: '#0f172a',
              border: '1px solid #1e293b',
              borderRadius: 14,
              padding: 16,
              position: 'sticky',
              top: 20,
              overflow: 'hidden'
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, marginBottom: 12 }}>
              <h2 style={{ margin: 0, fontSize: 16, color: '#f8fafc' }}>Scan History</h2>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  onClick={fetchHistory}
                  disabled={historyLoading}
                  style={{
                    padding: '5px 10px',
                    fontSize: 12,
                    borderRadius: 7,
                    border: '1px solid #334155',
                    background: '#1e293b',
                    color: '#e2e8f0',
                    cursor: 'pointer'
                  }}
                >
                  {historyLoading ? '...' : 'Refresh'}
                </button>
                <button
                  type="button"
                  onClick={handleClearAllHistory}
                  disabled={!history.length}
                  style={{
                    padding: '5px 10px',
                    fontSize: 12,
                    borderRadius: 7,
                    border: '1px solid #7f1d1d',
                    background: '#450a0a',
                    color: '#fecaca',
                    cursor: history.length ? 'pointer' : 'not-allowed'
                  }}
                >
                  Clear All
                </button>
              </div>
            </div>

            {!history.length ? (
              <div style={{ color: '#94a3b8', fontSize: 13 }}>No saved scans yet.</div>
            ) : (
              <div style={{ display: 'grid', gap: 8, maxHeight: '72vh', overflowY: 'auto', overflowX: 'hidden', paddingRight: 2 }}>
                {history.map((item) => {
                  const active = data?.scanId === item.id;
                  return (
                    <div
                      key={item.id}
                      onClick={() => handleSelectHistory(item.id)}
                      style={{
                        textAlign: 'left',
                        padding: 12,
                        borderRadius: 10,
                        border: active ? '1px solid #3b82f6' : '1px solid #1e293b',
                        background: active ? '#172554' : '#090d16',
                        color: '#e2e8f0',
                        cursor: 'pointer',
                        overflow: 'hidden'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, minWidth: 0 }}>
                        <span
                          style={{
                            flex: 1,
                            minWidth: 0,
                            fontWeight: 700,
                            fontSize: 13,
                            color: '#f8fafc',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap'
                          }}
                        >
                          {item.target_url}
                        </span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexShrink: 0 }}>
                          <span
                            style={{
                              fontSize: 11,
                              fontWeight: 800,
                              padding: '2px 7px',
                              borderRadius: 999,
                              background: '#064e3b',
                              color: '#6ee7b7',
                              whiteSpace: 'nowrap'
                            }}
                          >
                            {item.grade} · {item.score}
                          </span>
                          <button
                            type="button"
                            onClick={(e) => handleDeleteHistoryItem(e, item.id)}
                            title="Delete scan"
                            style={{
                              padding: '2px 7px',
                              fontSize: 11,
                              borderRadius: 6,
                              border: '1px solid #7f1d1d',
                              background: '#450a0a',
                              color: '#fecaca',
                              cursor: 'pointer'
                            }}
                          >
                            Del
                          </button>
                        </div>
                      </div>
                      <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 6 }}>
                        {item.tls_protocol || 'No TLS'} · {new Date(item.created_at).toLocaleString()}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </aside>
        </div>
      </div>
    </div>
  );
}
