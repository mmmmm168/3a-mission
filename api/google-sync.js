'use strict';

const crypto = require('crypto');
const drive = require('./_lib/googleDrive');

const NAME_RE = /^[A-Za-z0-9._/-]{1,160}$/;
const MAX_BODY = 4 * 1024 * 1024;
const SESSION_COOKIE = '__Host-3a_sync_session';
const SESSION_TTL = 365 * 24 * 60 * 60;
const attempts = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_AUTH_ATTEMPTS = 10;
const BLOB_PREFIX = '3a-sync/';
const LEGACY_NAME_RE = /^(manifest|d\/[A-Za-z0-9]+\.\d{1,4})$/;
let nextRecoveryCleanupAt = 0;
let recoveryCleanupWork = null;

async function cleanupRecoveryCopiesBestEffort() {
  if (recoveryCleanupWork) return recoveryCleanupWork;
  if (Date.now() < nextRecoveryCleanupAt) return;
  nextRecoveryCleanupAt = Date.now() + 60 * 1000;
  recoveryCleanupWork = (async () => {
    try {
      const result = await drive.cleanupExpiredRecoveryCopies();
      if (result.failed) console.error('Google Drive recovery cleanup left files for a later retry.');
    } catch (_) {
      console.error('Google Drive recovery cleanup failed; ordinary sync will continue.');
    }
  })();
  try {
    await recoveryCleanupWork;
  } finally {
    recoveryCleanupWork = null;
  }
}

async function getLegacyBlob(name) {
  try {
    const result = await require('@vercel/blob').get(BLOB_PREFIX + name, {
      access: 'private',
      useCache: false,
    });
    if (!result || result.statusCode !== 200 || !result.stream) return null;
    return await new Response(result.stream).text();
  } catch (error) {
    if (error && (error.status === 404 || error.statusCode === 404)) return null;
    throw error;
  }
}

function base64url(value) {
  return Buffer.from(value).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function fromBase64url(value) {
  return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function sessionCookie(req) {
  const cookies = String(req.headers.cookie || '').split(';');
  const pair = cookies.map((part) => part.trim()).find((part) => part.startsWith(SESSION_COOKIE + '='));
  return pair ? pair.slice(SESSION_COOKIE.length + 1) : '';
}

function sessionValid(req) {
  const secret = process.env.SYNC_KEY;
  const token = sessionCookie(req);
  if (!secret || !token) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const expected = crypto.createHmac('sha256', secret).update(parts[0]).digest();
  const actual = fromBase64url(parts[1]);
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return false;
  try {
    const payload = JSON.parse(fromBase64url(parts[0]).toString('utf8'));
    return payload.v === 1 && typeof payload.sid === 'string'
      && Number.isSafeInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000);
  } catch (_) {
    return false;
  }
}

function createSession(secret) {
  const payload = base64url(JSON.stringify({
    v: 1,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL,
    sid: crypto.randomBytes(16).toString('base64url'),
  }));
  const signature = base64url(crypto.createHmac('sha256', secret).update(payload).digest());
  return payload + '.' + signature;
}

function setSessionCookie(res, value, maxAge) {
  res.setHeader('Set-Cookie', SESSION_COOKIE + '=' + value
    + '; Path=/; Max-Age=' + maxAge + '; HttpOnly; Secure; SameSite=Strict');
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const protocol = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  if (!origin || !host) return false;
  try {
    return new URL(origin).origin.toLowerCase() === (protocol + '://' + host).toLowerCase();
  } catch (_) {
    return false;
  }
}

function allowAuthorizationAttempt(req) {
  const ip = String(req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  const now = Date.now();
  const previous = attempts.get(ip);
  if (!previous || now - previous.start >= WINDOW_MS) {
    attempts.set(ip, { start: now, count: 1 });
    return true;
  }
  if (previous.count >= MAX_AUTH_ATTEMPTS) return false;
  previous.count++;
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('Body too large.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function safeError(error) {
  if (error && Number.isInteger(error.status)) return { status: error.status, message: error.message };
  const message = error && error.message;
  if (message && /^(Google|Central Google|Sync object|Sync revision|A revision|Stored Google|The central Google)/.test(message)) {
    return { status: 503, message };
  }
  return { status: 503, message: 'Central Drive sync is temporarily unavailable.' };
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (process.env.GOOGLE_DRIVE_SYNC_ENABLED !== 'true') {
    res.status(404).json({ error: 'Google Drive sync is not enabled.' });
    return;
  }
  try {
    const url = new URL(req.url, 'https://3a-mission-1.vercel.app');
    const op = url.searchParams.get('op') || '';
    const name = url.searchParams.get('name') || '';

    if (op === 'authorize' && req.method === 'POST') {
      const secret = process.env.SYNC_KEY;
      if (!secret) {
        res.status(503).json({ error: 'Sync is not configured on the server.' });
        return;
      }
      if (!sameOrigin(req)) {
        res.status(403).json({ error: 'Cross-origin authorization is not allowed.' });
        return;
      }
      if (!allowAuthorizationAttempt(req)) {
        res.status(429).json({ error: 'Too many authorization attempts. Try again later.' });
        return;
      }
      const params = new URLSearchParams(await readBody(req));
      const values = params.getAll('key');
      const supplied = Buffer.from(values.length === 1 ? values[0] : '');
      const expected = Buffer.from(secret);
      if (!supplied.length || supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        res.status(401).json({ error: 'Incorrect sync key.' });
        return;
      }
      setSessionCookie(res, createSession(secret), SESSION_TTL);
      res.status(200).json({ authorized: true });
      return;
    }

    if (op === 'logout' && req.method === 'POST') {
      if (!sameOrigin(req)) {
        res.status(403).json({ error: 'Cross-origin logout is not allowed.' });
        return;
      }
      setSessionCookie(res, '', 0);
      res.status(200).json({ ok: true });
      return;
    }

    if (op === 'ping' && req.method === 'GET') {
      const configured = !!process.env.SYNC_KEY
        && !!process.env.GOOGLE_CLIENT_ID
        && !!process.env.GOOGLE_CLIENT_SECRET
        && !!process.env.GOOGLE_TOKEN_ENCRYPTION_KEY;
      let driveReady = false;
      let driveError = '';
      let legacyManifestPresent = false;
      let driveManifestPresent = false;
      let migrationError = '';
      const migrationAvailable = process.env.GOOGLE_DRIVE_MIGRATION_ENABLED === 'true';
      if (configured) {
        try {
          await drive.checkDriveAccess();
          driveReady = true;
          driveManifestPresent = !!(await drive.findFiles('manifest'));
        } catch (error) {
          driveError = safeError(error).message;
        }
        if (driveReady && migrationAvailable) {
          try {
            legacyManifestPresent = (await getLegacyBlob('manifest')) != null;
          } catch (_) {
            migrationError = 'Previous Blob data could not be checked.';
          }
        }
      }
      res.status(200).json({
        configured: configured && driveReady,
        auth: sessionValid(req),
        driveConfigured: configured,
        driveReady,
        driveError,
        migrationAvailable,
        migrationError,
        legacyManifestPresent,
        driveManifestPresent,
      });
      return;
    }

    if (!['authorize', 'logout', 'ping'].includes(op)
      && req.headers['x-3a-sync-protocol'] !== '3') {
      res.status(426).json({ error: 'Update or reload 3A Mission before using Google Drive sync.' });
      return;
    }

    if (!process.env.SYNC_KEY) {
      res.status(503).json({ error: 'Sync is not configured on the server.' });
      return;
    }
    if (!sessionValid(req)) {
      res.status(401).json({ error: 'Sync authorization required.' });
      return;
    }
    if (op === 'legacyget') {
      if (req.method !== 'GET' || process.env.GOOGLE_DRIVE_MIGRATION_ENABLED !== 'true'
        || !LEGACY_NAME_RE.test(name)) {
        res.status(403).json({ error: 'Legacy data import is not enabled.' });
        return;
      }
      const body = await getLegacyBlob(name);
      if (body == null) {
        res.status(404).json({ error: 'Legacy object not found.' });
        return;
      }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(200).send(body);
      return;
    }
    if (!['get', 'put', 'del', 'untrash', 'register-recovery', 'restore-recovery', 'close-recovery', 'cleanup-recovery'].includes(op)) {
      res.status(400).json({ error: 'Unknown operation.' });
      return;
    }
    if ((op === 'put' || op === 'del' || op === 'untrash'
      || op === 'register-recovery' || op === 'restore-recovery' || op === 'close-recovery'
      || op === 'cleanup-recovery')
      && (req.method !== 'POST' || !sameOrigin(req))) {
      res.status(403).json({ error: 'A same-origin POST request is required.' });
      return;
    }

    if (op === 'cleanup-recovery') {
      await readBody(req);
      await cleanupRecoveryCopiesBestEffort();
      res.status(200).json({ ok: true });
      return;
    }

    if (op === 'get') {
      if (req.method !== 'GET' || !NAME_RE.test(name) || name === 'recovery-retention') {
        res.status(400).json({ error: 'Bad request.' });
        return;
      }
      const result = name.indexOf('r/') === 0
        ? await drive.getRecoveryFile(name)
        : await drive.getFile(name);
      if (!result) {
        res.status(404).json({ error: 'Not found.' });
        return;
      }
      if (result.etag) res.setHeader('ETag', result.etag);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(200).send(result.body);
      return;
    }

    if (op === 'put') {
      if (!NAME_RE.test(name) || name === 'recovery-retention' || name.indexOf('r/') === 0) {
        res.status(400).json({ error: 'Bad name.' });
        return;
      }
      const body = await readBody(req);
      const write = () => drive.putFile(name, body, {
          ifMatch: req.headers['if-match'],
          ifNoneMatch: req.headers['if-none-match'],
        });
      const result = name === 'manifest' ? await drive.withManifestLock(write) : await write();
      if (result.etag) res.setHeader('ETag', result.etag);
      res.status(200).json({ ok: true, bytes: Buffer.byteLength(body), unchanged: !!result.unchanged });
      return;
    }

    if (op === 'register-recovery') {
      const input = JSON.parse((await readBody(req)) || '{}');
      const result = await drive.registerRecoveryCopy(input.sourceBase, input.n);
      res.status(200).json(result);
      return;
    }

    if (op === 'restore-recovery' || op === 'close-recovery') {
      const input = JSON.parse((await readBody(req)) || '{}');
      if (!input || typeof input.id !== 'string') {
        res.status(400).json({ error: 'Bad recovery ID.' });
        return;
      }
      if (op === 'restore-recovery') {
        const result = await drive.restoreRecoveryCopy(input.id);
        res.status(200).json(result);
      } else {
        await drive.closeRecoveryCopy(input.id);
        res.status(200).json({ ok: true });
      }
      return;
    }

    const names = JSON.parse((await readBody(req)) || '[]');
    if (!Array.isArray(names) || names.length > 200 || !names.every((item) => NAME_RE.test(item))) {
      res.status(400).json({ error: 'Bad names.' });
      return;
    }
    if (names.includes('recovery-retention')
      || (op === 'untrash' && names.some((item) => item.indexOf('r/') === 0))) {
      res.status(400).json({ error: 'Bad names.' });
      return;
    }
    let updated = 0;
    for (const item of names) {
      const changed = op === 'untrash' ? await drive.untrashFile(item) : await drive.trashFile(item);
      if (changed || (op === 'del' && item.indexOf('r/') === 0)) updated++;
    }
    if (op === 'untrash') {
      res.status(200).json({ ok: true, restored: updated });
      return;
    }
    res.status(200).json({ ok: true, removed: updated, recoverable: true });
  } catch (error) {
    const safe = safeError(error);
    if (safe.status >= 500) console.error('Central Drive sync failed:', safe.message);
    res.status(safe.status).json({ error: safe.message });
  }
};

module.exports.config = { api: { bodyParser: false } };
