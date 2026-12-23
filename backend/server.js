const express = require('express');
const cors = require('cors');
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');
require('dotenv').config({ path: '../.env' });
const { pool } = require('./db');

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const HEADER_WEIGHTS = {
  'strict-transport-security': { points: 20, severity: 'High' },
  'content-security-policy': { points: 25, severity: 'High' },
  'x-frame-options': { points: 10, severity: 'Medium' },
  'x-content-type-options': { points: 10, severity: 'Medium' },
  'referrer-policy': { points: 10, severity: 'Low' },
  'permissions-policy': { points: 10, severity: 'Low' }
};

function isPrivateOrLocalIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
      return true;
    }
  }
  return false;
}

function checkTls(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port: 443, servername: hostname, timeout: 6000 },
      () => {
        const protocol = socket.getProtocol();
        const cert = socket.getPeerCertificate();
        const validTo = cert?.valid_to || null;
        const daysLeft = validTo
          ? Math.max(0, Math.round((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24)))
          : null;

        socket.end();
        resolve({
          supported: true,
          protocol,
          issuer: cert?.issuer?.O || null,
          validTo,
          daysLeft
        });
      }
    );

    socket.on('error', () => resolve({ supported: false, protocol: null, daysLeft: null }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ supported: false, protocol: null, daysLeft: null });
    });
  });
}

function parseCookies(setCookieHeaders) {
  return setCookieHeaders.map((raw) => {
    const lower = raw.toLowerCase();
    const name = raw.split('=')[0]?.trim() || 'cookie';
    return {
      name,
      secure: lower.includes('secure'),
      httpOnly: lower.includes('httponly'),
      sameSite: lower.includes('samesite=strict')
        ? 'Strict'
        : lower.includes('samesite=lax')
          ? 'Lax'
          : lower.includes('samesite=none')
            ? 'None'
            : 'Missing'
    };
  });
}

function computeGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

function buildFixSnippets(missingHeaders) {
  const nginxLines = [];
  const expressLines = [];

  for (const h of missingHeaders) {
    if (h === 'strict-transport-security') {
      nginxLines.push('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;');
      expressLines.push("res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');");
    }
    if (h === 'content-security-policy') {
      nginxLines.push("add_header Content-Security-Policy \"default-src 'self'\" always;");
      expressLines.push("res.setHeader('Content-Security-Policy', \"default-src 'self'\");");
    }
    if (h === 'x-frame-options') {
      nginxLines.push('add_header X-Frame-Options "DENY" always;');
      expressLines.push("res.setHeader('X-Frame-Options', 'DENY');");
    }
    if (h === 'x-content-type-options') {
      nginxLines.push('add_header X-Content-Type-Options "nosniff" always;');
      expressLines.push("res.setHeader('X-Content-Type-Options', 'nosniff');");
    }
    if (h === 'referrer-policy') {
      nginxLines.push('add_header Referrer-Policy "strict-origin-when-cross-origin" always;');
      expressLines.push("res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');");
    }
    if (h === 'permissions-policy') {
      nginxLines.push('add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;');
      expressLines.push("res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');");
    }
  }

  return {
    nginx: nginxLines.join('\n'),
    express: expressLines.join('\n')
  };
}

async function saveScanToDb(report) {
  const scanId = crypto.randomUUID();
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    await conn.execute(
      `INSERT INTO scans
        (id, target_url, final_url, status_code, score, grade, tls_protocol, tls_issuer, tls_days_left, fixes_nginx, fixes_express)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        scanId,
        report.target,
        report.finalUrl ?? null,
        report.statusCode ?? null,
        report.score,
        report.grade,
        report.tls?.protocol ?? null,
        report.tls?.issuer ?? null,
        report.tls?.daysLeft ?? null,
        report.fixes?.nginx ?? null,
        report.fixes?.express ?? null
      ]
    );

    for (const h of report.headers || []) {
      await conn.execute(
        `INSERT INTO findings
          (scan_id, header_name, present, status, severity, points, header_value)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          scanId,
          h.header,
          Boolean(h.present),
          h.status,
          h.severity,
          Number(h.points || 0),
          h.value ?? null
        ]
      );
    }

    await conn.commit();
    return scanId;
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

app.get('/api/scans', async (req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT id, target_url, final_url, status_code, score, grade, tls_protocol, tls_days_left, created_at
       FROM scans
       ORDER BY created_at DESC
       LIMIT 20`
    );
    res.json({ scans: rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load scan history', details: err.message });
  }
});

app.get('/api/scans/:id', async (req, res) => {
  try {
    const [scans] = await pool.execute('SELECT * FROM scans WHERE id = ?', [req.params.id]);
    if (!scans.length) {
      return res.status(404).json({ error: 'Scan not found' });
    }
    const [findings] = await pool.execute(
      'SELECT header_name, present, status, severity, points, header_value FROM findings WHERE scan_id = ? ORDER BY id ASC',
      [req.params.id]
    );
    res.json({ scan: scans[0], findings });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load scan report', details: err.message });
  }
});

app.delete('/api/scans/:id', async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.execute('DELETE FROM findings WHERE scan_id = ?', [req.params.id]);
    const [result] = await conn.execute('DELETE FROM scans WHERE id = ?', [req.params.id]);
    await conn.commit();

    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Scan not found' });
    }
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: 'Failed to delete scan', details: err.message });
  } finally {
    conn.release();
  }
});

app.delete('/api/scans', async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.execute('DELETE FROM findings');
    const [result] = await conn.execute('DELETE FROM scans');
    await conn.commit();
    res.json({ deletedAll: true, affectedRows: result.affectedRows });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: 'Failed to clear scan history', details: err.message });
  } finally {
    conn.release();
  }
});

app.get('/api/scan', async (req, res) => {
  const rawUrl = req.query.url;
  if (!rawUrl) {
    return res.status(400).json({ error: 'Provide ?url=https://example.com' });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return res.status(400).json({ error: 'Only HTTP/HTTPS URLs are allowed' });
  }

  if (parsed.hostname === 'localhost' || isPrivateOrLocalIp(parsed.hostname)) {
    return res.status(403).json({ error: 'Blocked by SSRF guard (localhost/private IP)' });
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Number(process.env.SCAN_TIMEOUT_MS) || 8000);

    const response = await fetch(parsed.toString(), {
      redirect: 'follow',
      signal: controller.signal
    });
    clearTimeout(timer);

    const headers = Object.fromEntries(response.headers.entries());
    const setCookieHeaders = typeof response.headers.getSetCookie === 'function'
      ? response.headers.getSetCookie()
      : [];

    let score = 0;
    const missingHeaders = [];

    const headerReport = Object.entries(HEADER_WEIGHTS).map(([header, meta]) => {
      const present = Boolean(headers[header]);
      if (present) {
        score += meta.points;
      } else {
        missingHeaders.push(header);
      }
      return {
        header,
        present,
        status: present ? 'Pass' : 'Fail',
        severity: meta.severity,
        points: present ? meta.points : 0,
        value: headers[header] || null
      };
    });

    const tlsInfo = await checkTls(parsed.hostname);
    if (tlsInfo.supported) {
      score += tlsInfo.protocol === 'TLSv1.3' ? 15 : 10;
    }

    const cookies = parseCookies(setCookieHeaders);
    const grade = computeGrade(score);

    const payload = {
      target: parsed.toString(),
      finalUrl: response.url,
      statusCode: response.status,
      score,
      grade,
      tls: tlsInfo,
      cookies,
      headers: headerReport,
      fixes: buildFixSnippets(missingHeaders)
    };

    let scanId = null;
    try {
      scanId = await saveScanToDb(payload);
    } catch (dbErr) {
      console.error('MySQL save warning:', dbErr.message);
    }

    res.json({ scanId, ...payload });
  } catch (err) {
    res.status(502).json({ error: 'Scan failed', details: err.message });
  }
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Scanner backend running on http://localhost:${PORT}`);
  });
}

module.exports = app;
