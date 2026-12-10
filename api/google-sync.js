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
const SYNC_OPERATIONS = new Set([
  'authorize', 'logout', 'ping', 'legacyget', 'get', 'put', 'del', 'untrash',
  'register-recovery', 'restore-recovery', 'close-recovery', 'cleanup-recovery',
]);
const SAFE_DIAGNOSTIC_CODES = new Set([
  'GOOGLE_BLOB_CONFIG_MISSING',
  'GOOGLE_TOKEN_ENCRYPTION_KEY_MISSING',
  'GOOGLE_TOKEN_ENCRYPTION_KEY_INVALID',
  'GOOGLE_TOKEN_BLOB_WRITE_FAILED',
  'GOOGLE_TOKEN_BLOB_VERIFY_FAILED',
  'GOOGLE_TOKEN_BLOB_READ_FAILED',
  'GOOGLE_TOKEN_BLOB_MISSING',
  'GOOGLE_TOKEN_DECRYPT_FAILED',
  'GOOGLE_DRIVE_CONFIG_MISSING',
  'GOOGLE_TOKEN_REFRESH_NETWORK_FAILED',
  'GOOGLE_OAUTH_REAUTH_REQUIRED',
  'GOOGLE_TOKEN_REFRESH_FAILED',
  'GOOGLE_DRIVE_NETWORK_FAILED',
]);
let nextRecoveryCleanupAt = 0;
let recoveryCleanupWork = null;

async function cleanupRecoveryCopiesBestEffort(requestId) {
  if (recoveryCleanupWork) return recoveryCleanupWork;
  if (Date.now() < nextRecoveryCleanupAt) return;
  nextRecoveryCleanupAt = Date.now() + 60 * 1000;
  recoveryCleanupWork = (async () => {
    try {
      const result = await drive.cleanupExpiredRecoveryCopies();
      if (result.failed) {
        logFailure(requestId, 'cleanup-recovery', 'recovery_cleanup', 'GOOGLE_DRIVE_RECOVERY_CLEANUP_PARTIAL', 200);
      }
    } catch (error) {
      logFailure(
        requestId,
        'cleanup-recovery',
        'recovery_cleanup',
        diagnosticCode(error, 'recovery_cleanup', 503),
        200,
      );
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
  const message = error && error.message;
  if (message && /^(Google|Central Google|Sync object|Sync revision|A revision|Stored Google|The central Google)/.test(message)) {
    return { status: Number.isInteger(error.status) ? error.status : 503, message };
  }
  if (error && error.status === 409) {
    const recoveryMessage = error.message && /recovery/i.test(error.message);
    return {
      status: 409,
      message: recoveryMessage
        ? 'Recovery copy is unavailable or its metadata has changed.'
        : 'Sync object already exists with different content.',
    };
  }
  if (error && (error.status === 412 || error.status === 428)) {
    return { status: error.status, message: 'Sync revision changed; refresh and retry.' };
  }
  if (error && error.status === 413) return { status: 413, message: 'Sync object is too large.' };
  if (error && error.status === 410) return { status: 410, message: 'Recovery copy is no longer available.' };
  return { status: 503, message: 'Central Drive sync is temporarily unavailable.' };
}

function diagnosticCode(error, stage, status) {
  const code = error && error.code;
  if (typeof code === 'string' && SAFE_DIAGNOSTIC_CODES.has(code)) return code;
  const message = error && error.message || '';
  if (/^Central Google authorization expired or was revoked/.test(message)) return 'GOOGLE_OAUTH_REAUTH_REQUIRED';
  if (/^Google could not refresh the central Drive authorization/.test(message)) return 'GOOGLE_TOKEN_REFRESH_FAILED';
  if (/^Google Drive did not return|^Google Drive returned invalid sync metadata/.test(message)) {
    return 'GOOGLE_DRIVE_REVISION_INVALID';
  }
  if (status === 401) return 'SYNC_AUTH_REQUIRED';
  if (status === 403) return 'SYNC_REQUEST_FORBIDDEN';
  if (status === 409 || status === 412) return 'SYNC_REVISION_CONFLICT';
  if (status === 413) return 'SYNC_REQUEST_TOO_LARGE';
  if (stage === 'shared_lock') return 'SYNC_LOCK_FAILED';
  if (stage === 'drive_access_check' || stage === 'manifest_lookup') return 'GOOGLE_DRIVE_READINESS_FAILED';
  if (stage === 'drive_read' || stage === 'recovery_read') return 'GOOGLE_DRIVE_READ_FAILED';
  if (stage === 'drive_write') return 'GOOGLE_DRIVE_WRITE_FAILED';
  if (stage === 'drive_trash' || stage === 'drive_untrash') return 'GOOGLE_DRIVE_RECOVERY_FAILED';
  if (status >= 500) return 'SYNC_INTERNAL_ERROR';
  return 'SYNC_REQUEST_FAILED';
}

function safeOperation(operation) {
  return SYNC_OPERATIONS.has(operation) ? operation : 'unknown';
}

function logFailure(requestId, operation, stage, code, httpStatus, dependencyStatus) {
  const record = {
    event: 'google_sync_failure',
    requestId,
    operation: safeOperation(operation),
    stage,
    code,
    httpStatus,
    timestamp: new Date().toISOString(),
  };
  if (Number.isInteger(dependencyStatus)) record.dependencyStatus = dependencyStatus;
  console.error(JSON.stringify(record));
}

function sendFailure(res, requestId, operation, stage, status, message, code) {
  logFailure(requestId, operation, stage, code, status);
  res.status(status).json({ error: message, code, requestId });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const requestId = crypto.randomBytes(16).toString('hex');
  res.setHeader('X-3A-Sync-Request-Id', requestId);
  let operation = 'unknown';
  let stage = 'feature_flag';
  if (process.env.GOOGLE_DRIVE_SYNC_ENABLED !== 'true') {
    sendFailure(res, requestId, operation, stage, 404, 'Google Drive sync is not enabled.', 'SYNC_DISABLED');
    return;
  }
  try {
    stage = 'parse_request';
    const url = new URL(req.url, 'https://3a-mission-1.vercel.app');
    const op = url.searchParams.get('op') || '';
    operation = safeOperation(op);
    const name = url.searchParams.get('name') || '';

    if (op === 'authorize' && req.method === 'POST') {
      stage = 'password_authorization';
      const secret = process.env.SYNC_KEY;
      if (!secret) {
        sendFailure(res, requestId, op, stage, 503, 'Sync is not configured on the server.', 'SYNC_SERVER_CONFIG_MISSING');
        return;
      }
      if (!sameOrigin(req)) {
        sendFailure(res, requestId, op, stage, 403, 'Cross-origin authorization is not allowed.', 'SYNC_CROSS_ORIGIN');
        return;
      }
      if (!allowAuthorizationAttempt(req)) {
        sendFailure(res, requestId, op, stage, 429, 'Too many authorization attempts. Try again later.', 'SYNC_AUTH_RATE_LIMITED');
        return;
      }
      const params = new URLSearchParams(await readBody(req));
      const values = params.getAll('key');
      const supplied = Buffer.from(values.length === 1 ? values[0] : '');
      const expected = Buffer.from(secret);
      if (!supplied.length || supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        sendFailure(res, requestId, op, stage, 401, 'Incorrect sync key.', 'SYNC_PASSWORD_REJECTED');
        return;
      }
      setSessionCookie(res, createSession(secret), SESSION_TTL);
      res.status(200).json({ authorized: true });
      return;
    }

    if (op === 'logout' && req.method === 'POST') {
      stage = 'logout_origin_check';
      if (!sameOrigin(req)) {
        sendFailure(res, requestId, op, stage, 403, 'Cross-origin logout is not allowed.', 'SYNC_CROSS_ORIGIN');
        return;
      }
      setSessionCookie(res, '', 0);
      res.status(200).json({ ok: true });
      return;
    }

    if (op === 'ping' && req.method === 'GET') {
      stage = 'ping_configuration';
      const configured = !!process.env.SYNC_KEY
        && !!process.env.GOOGLE_CLIENT_ID
        && !!process.env.GOOGLE_CLIENT_SECRET
        && !!process.env.GOOGLE_TOKEN_ENCRYPTION_KEY;
      let driveReady = false;
      let driveError = '';
      let legacyManifestPresent = false;
      let driveManifestPresent = false;
      let migrationError = '';
      let driveErrorCode = '';
      const migrationAvailable = process.env.GOOGLE_DRIVE_MIGRATION_ENABLED === 'true';
      if (configured) {
        try {
          stage = 'drive_access_check';
          await drive.checkDriveAccess();
          driveReady = true;
          stage = 'manifest_lookup';
          driveManifestPresent = !!(await drive.findFiles('manifest'));
        } catch (error) {
          const safe = safeError(error);
          driveError = safe.message;
          driveErrorCode = diagnosticCode(error, stage, safe.status);
          logFailure(requestId, op, stage, driveErrorCode, 200, safe.status);
        }
        if (driveReady && migrationAvailable) {
          try {
            stage = 'legacy_manifest_lookup';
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
        driveErrorCode,
        requestId,
      });
      return;
    }

    stage = 'protocol_validation';
    if (!['authorize', 'logout', 'ping'].includes(op)
      && req.headers['x-3a-sync-protocol'] !== '3') {
      sendFailure(
        res, requestId, op, stage, 426,
        'Update or reload 3A Mission before using Google Drive sync.',
        'SYNC_CLIENT_UPDATE_REQUIRED',
      );
      return;
    }

    stage = 'server_configuration';
    if (!process.env.SYNC_KEY) {
      sendFailure(res, requestId, op, stage, 503, 'Sync is not configured on the server.', 'SYNC_SERVER_CONFIG_MISSING');
      return;
    }
    stage = 'session_validation';
    if (!sessionValid(req)) {
      sendFailure(res, requestId, op, stage, 401, 'Sync authorization required.', 'SYNC_AUTH_REQUIRED');
      return;
    }
    if (op === 'legacyget') {
      stage = 'legacy_read_validation';
      if (req.method !== 'GET' || process.env.GOOGLE_DRIVE_MIGRATION_ENABLED !== 'true'
        || !LEGACY_NAME_RE.test(name)) {
        sendFailure(res, requestId, op, stage, 403, 'Legacy data import is not enabled.', 'SYNC_MIGRATION_DISABLED');
        return;
      }
      stage = 'legacy_blob_read';
      const body = await getLegacyBlob(name);
      if (body == null) {
        res.status(404).json({ error: 'Legacy object not found.', code: 'SYNC_LEGACY_OBJECT_NOT_FOUND', requestId });
        return;
      }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(200).send(body);
      return;
    }
    if (!['get', 'put', 'del', 'untrash', 'register-recovery', 'restore-recovery', 'close-recovery', 'cleanup-recovery'].includes(op)) {
      sendFailure(res, requestId, op, 'operation_validation', 400, 'Unknown operation.', 'SYNC_OPERATION_UNKNOWN');
      return;
    }
    stage = 'request_origin_validation';
    if ((op === 'put' || op === 'del' || op === 'untrash'
      || op === 'register-recovery' || op === 'restore-recovery' || op === 'close-recovery'
      || op === 'cleanup-recovery')
      && (req.method !== 'POST' || !sameOrigin(req))) {
      sendFailure(res, requestId, op, stage, 403, 'A same-origin POST request is required.', 'SYNC_REQUEST_FORBIDDEN');
      return;
    }

    if (op === 'cleanup-recovery') {
      stage = 'cleanup_body_read';
      await readBody(req);
      stage = 'recovery_cleanup';
      await cleanupRecoveryCopiesBestEffort(requestId);
      res.status(200).json({ ok: true });
      return;
    }

    if (op === 'get') {
      stage = 'get_validation';
      if (req.method !== 'GET' || !NAME_RE.test(name) || name === 'recovery-retention') {
        sendFailure(res, requestId, op, stage, 400, 'Bad request.', 'SYNC_INVALID_REQUEST');
        return;
      }
      stage = name.indexOf('r/') === 0 ? 'recovery_read' : 'drive_read';
      const result = name.indexOf('r/') === 0
        ? await drive.getRecoveryFile(name)
        : await drive.getFile(name);
      if (!result) {
        res.status(404).json({ error: 'Not found.', code: 'SYNC_OBJECT_NOT_FOUND', requestId });
        return;
      }
      if (result.etag) res.setHeader('ETag', result.etag);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(200).send(result.body);
      return;
    }

    if (op === 'put') {
      stage = 'put_validation';
      if (!NAME_RE.test(name) || name === 'recovery-retention' || name.indexOf('r/') === 0) {
        sendFailure(res, requestId, op, stage, 400, 'Bad name.', 'SYNC_INVALID_NAME');
        return;
      }
      stage = 'put_body_read';
      const body = await readBody(req);
      stage = 'shared_lock';
      const write = () => {
        stage = 'drive_write';
        return drive.putFile(name, body, {
          ifMatch: req.headers['if-match'],
          ifNoneMatch: req.headers['if-none-match'],
        });
      };
      const result = await drive.withManifestLock(write);
      if (result.etag) res.setHeader('ETag', result.etag);
      res.status(200).json({ ok: true, bytes: Buffer.byteLength(body), unchanged: !!result.unchanged });
      return;
    }

    if (op === 'register-recovery') {
      stage = 'recovery_registration_read';
      const input = JSON.parse((await readBody(req)) || '{}');
      stage = 'recovery_registration';
      const result = await drive.registerRecoveryCopy(input.sourceBase, input.n);
      res.status(200).json(result);
      return;
    }

    if (op === 'restore-recovery' || op === 'close-recovery') {
      stage = 'recovery_request_read';
      const input = JSON.parse((await readBody(req)) || '{}');
      if (!input || typeof input.id !== 'string') {
        sendFailure(res, requestId, op, stage, 400, 'Bad recovery ID.', 'SYNC_INVALID_RECOVERY_ID');
        return;
      }
      if (op === 'restore-recovery') {
        stage = 'recovery_restore';
        const result = await drive.restoreRecoveryCopy(input.id);
        res.status(200).json(result);
      } else {
        stage = 'recovery_close';
        await drive.closeRecoveryCopy(input.id);
        res.status(200).json({ ok: true });
      }
      return;
    }

    stage = 'delete_request_read';
    const names = JSON.parse((await readBody(req)) || '[]');
    if (!Array.isArray(names) || names.length > 200 || !names.every((item) => NAME_RE.test(item))) {
      sendFailure(res, requestId, op, stage, 400, 'Bad names.', 'SYNC_INVALID_NAMES');
      return;
    }
    if (names.includes('recovery-retention')
      || (op === 'untrash' && names.some((item) => item.indexOf('r/') === 0))) {
      sendFailure(res, requestId, op, stage, 400, 'Bad names.', 'SYNC_INVALID_NAMES');
      return;
    }
    let updated = 0;
    for (const item of names) {
      stage = op === 'untrash' ? 'drive_untrash' : 'drive_trash';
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
    const code = diagnosticCode(error, stage, safe.status);
    sendFailure(res, requestId, operation, stage, safe.status, safe.message, code);
  }
};

module.exports.config = { api: { bodyParser: false } };
