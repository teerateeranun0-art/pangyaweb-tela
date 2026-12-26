// Pangya Web backend: PANGYA_WS_UA_VAZIO=1 UA gate + fingerprint-bound sessions.
// Node.js >=20, zero external dependencies. Run: node server.mjs

import http from 'node:http';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT, '..', 'public');
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const UA_GATE = process.env.PANGYA_WS_UA_VAZIO !== '0';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SESSION_COOKIE = 'pangyaweb.sid';

function resolveClientIp(req) {
  if (TRUST_PROXY) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
    const direct = req.headers['x-pangya-client-ip'] || req.headers['x-real-ip'];
    if (typeof direct === 'string' && direct.trim()) return direct.trim();
  }
  return (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

const users = new Map();     // username -> { username, salt, passwordHash, fingerprints: [], createdAt }
const sessions = new Map();  // token -> { username, fingerprint, createdAt, lastSeen }
const audit = [];            // bounded event log
const AUDIT_LIMIT = 200;

function logEvent(type, detail) {
  audit.push({ at: new Date().toISOString(), type, ...detail });
  if (audit.length > AUDIT_LIMIT) audit.shift();
}

function send(res, status, body, extraHeaders = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(data);
}

function readBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('BODY_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq !== -1) out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  }
  return out;
}

function decodeFingerprint(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') return null;
  try {
    const json = Buffer.from(headerValue, 'base64').toString('utf8');
    const parsed = JSON.parse(json);
    if (!parsed || typeof parsed.compositeHash !== 'string' || !parsed.signals) return null;
    return parsed;
  } catch {
    return null;
  }
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

function makeSessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 86400}`;
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

async function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const target = path.resolve(PUBLIC_DIR, rel);
  if (!target.startsWith(PUBLIC_DIR + path.sep) && target !== path.join(PUBLIC_DIR, 'index.html')) {
    return send(res, 403, { error: 'FORBIDDEN_PATH' });
  }
  try {
    const data = await readFile(target);
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(target)] || 'application/octet-stream',
      'Content-Length': data.length,
      'Cache-Control': 'no-cache',
    });
    res.end(data);
  } catch {
    send(res, 404, { error: 'NOT_FOUND' });
  }
}

export const handler = async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  // Vercel rewrite passes the rewritten destination as req.url, so the original
  // path is carried through ?__path=/$1 (see vercel.json).
  const capturedPath = url.searchParams.get('__path');
  const forwardedUri = req.headers['x-forwarded-uri']
    || req.headers['x-vercel-forwarded-url']
    || req.headers['x-original-url'];
  const pathname = capturedPath
    ? '/' + capturedPath.replace(/^\/+/, '')
    : forwardedUri
      ? new URL(String(forwardedUri), 'http://localhost').pathname
      : url.pathname;
  const ua = (req.headers['user-agent'] || '').trim();
  const clientIp = resolveClientIp(req);

  // PANGYA_WS_UA_VAZIO=1: reject any request without a User-Agent header.
  if (UA_GATE && !ua) {
    logEvent('ua_rejected', { path: pathname, method: req.method, clientIp });
    return send(res, 403, { error: 'UA_REQUIRED', rule: 'PANGYA_WS_UA_VAZIO' });
  }

  const fingerprint = decodeFingerprint(req.headers['x-pangya-fingerprint']);
  const cookies = parseCookies(req.headers.cookie);
  const currentSession = cookies[SESSION_COOKIE] ? sessions.get(cookies[SESSION_COOKIE]) : null;
  if (currentSession) currentSession.lastSeen = new Date().toISOString();

  try {
    if (pathname === '/api/register' && req.method === 'POST') {
      const body = await readBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      if (username.length < 2 || username.length > 64 || password.length < 4) {
        return send(res, 400, { error: 'INVALID_CREDENTIALS' });
      }
      if (!fingerprint) return send(res, 400, { error: 'FINGERPRINT_REQUIRED' });
      if (users.has(username)) return send(res, 409, { error: 'USERNAME_TAKEN' });

      const salt = crypto.randomBytes(16).toString('hex');
      const user = {
        username,
        salt,
        passwordHash: hashPassword(password, salt),
        fingerprints: [fingerprint.compositeHash],
        createdAt: new Date().toISOString(),
      };
      users.set(username, user);

      const token = crypto.randomBytes(32).toString('base64url');
      sessions.set(token, {
        username,
        fingerprint,
        createdAt: new Date().toISOString(),
        lastSeen: new Date().toISOString(),
      });
      logEvent('register', { username, compositeHash: fingerprint.compositeHash, clientIp, ua });
      return send(res, 201, {
        ok: true,
        username,
        sessionToken: token,
        clientIp,
        fingerprint,
        deviceMatch: true,
      }, { 'Set-Cookie': makeSessionCookie(token) });
    }

    if (pathname === '/api/session' && req.method === 'GET') {
      if (!currentSession) return send(res, 401, { error: 'NO_SESSION' });
      const user = users.get(currentSession.username);
      const registeredHash = user?.fingerprints?.[0] ?? null;
      const deviceMatch = !fingerprint || !registeredHash
        ? false
        : fingerprint.compositeHash === registeredHash;
      logEvent('session', {
        username: currentSession.username,
        compositeHash: fingerprint?.compositeHash ?? null,
        clientIp,
        deviceMatch,
      });
      return send(res, 200, {
        ok: true,
        username: currentSession.username,
        clientIp,
        sessionCreatedAt: currentSession.createdAt,
        registeredHash,
        currentHash: fingerprint?.compositeHash ?? null,
        deviceMatch,
        fingerprint: currentSession.fingerprint,
      });
    }

    if (pathname === '/api/fingerprint' && req.method === 'POST') {
      if (!fingerprint) return send(res, 400, { error: 'FINGERPRINT_REQUIRED' });
      const username = currentSession?.username ?? null;
      if (username) {
        const user = users.get(username);
        if (user && !user.fingerprints.includes(fingerprint.compositeHash)) {
          user.fingerprints.push(fingerprint.compositeHash);
          logEvent('device_changed', { username, compositeHash: fingerprint.compositeHash });
        }
        if (currentSession) currentSession.fingerprint = fingerprint;
      }
      return send(res, 200, { ok: true, stored: true, compositeHash: fingerprint.compositeHash });
    }

    if (pathname === '/api/audit' && req.method === 'GET') {
      return send(res, 200, { ok: true, uaGate: UA_GATE, trustProxy: TRUST_PROXY, events: audit.slice(-50) });
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      return await serveStatic(req, res, pathname);
    }
    return send(res, 404, { error: 'NOT_FOUND' });
  } catch (err) {
    const status = err.message === 'INVALID_JSON' || err.message === 'BODY_TOO_LARGE' ? 400 : 500;
    send(res, status, { error: err.message });
  }
};

export default handler;

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const server = http.createServer(handler);
  server.listen(PORT, HOST, () => {
    console.log(`[pangyaweb.tela] http://${HOST}:${PORT} | PANGYA_WS_UA_VAZIO=${UA_GATE ? '1' : '0'}`);
  });
}
