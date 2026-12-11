'use strict';

const crypto = require('crypto');
const TOKEN_PATH = '3a-sync-control/google-refresh-token.enc';
const DRIVE_API = 'https://www.googleapis.com/drive/v3';
const DRIVE_UPLOAD = 'https://www.googleapis.com/upload/drive/v3/files';
const TOKEN_API = 'https://oauth2.googleapis.com/token';
const MAX_FILE_BYTES = 4 * 1024 * 1024;
const LOCK_PATH = '3a-sync-control/global-manifest-lock';
const RECOVERY_INDEX = 'recovery-retention';
const RECOVERY_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;
const MAX_RECOVERY_PURGES_PER_RUN = 100;
const RECOVERY_PURGE_BATCH_SIZE = 20;
let cachedAccessToken = '';
let cachedAccessExpiry = 0;

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw codedError('GOOGLE_DRIVE_CONFIG_MISSING', 'Google Drive sync is not configured.');
  return value;
}

function codedError(code, message, status) {
  const error = new Error(message);
  error.code = code;
  if (Number.isInteger(status)) error.status = status;
  return error;
}

function tokenStorageError(code, message) {
  return codedError(code, message);
}

function assertRefreshTokenStorageConfigured() {
  const hasOidc = process.env.VERCEL_OIDC_TOKEN && process.env.BLOB_STORE_ID;
  if (!hasOidc && !process.env.BLOB_READ_WRITE_TOKEN) {
    throw tokenStorageError(
      'GOOGLE_BLOB_CONFIG_MISSING',
      'Private Vercel Blob storage is not configured.',
    );
  }
}

function encryptionKey() {
  const value = process.env.GOOGLE_TOKEN_ENCRYPTION_KEY;
  if (!value) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_ENCRYPTION_KEY_MISSING',
      'Google token encryption key is not configured.',
    );
  }
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_ENCRYPTION_KEY_INVALID',
      'Google token encryption key must decode to 32 bytes.',
    );
  }
  return key;
}

function blobSdk() {
  return require('@vercel/blob');
}

async function readBlobText(pathname) {
  const result = await blobSdk().get(pathname, { access: 'private', useCache: false });
  if (!result || result.statusCode !== 200 || !result.stream) return null;
  return new Response(result.stream).text();
}

function blobEtag(result) {
  return result && ((result.blob && result.blob.etag) || result.etag) || '';
}

async function getBlob(pathname) {
  try {
    const result = await blobSdk().get(pathname, { access: 'private', useCache: false });
    if (!result || result.statusCode !== 200 || !result.stream) return null;
    return { text: await new Response(result.stream).text(), etag: blobEtag(result) };
  } catch (error) {
    if (error && (error.status === 404 || error.statusCode === 404)) return null;
    throw error;
  }
}

function encryptToken(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return JSON.stringify({
    v: 1,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: encrypted.toString('base64'),
  });
}

function decryptToken(value) {
  let envelope;
  try {
    envelope = JSON.parse(value);
  } catch (_) {
    throw new Error('Stored Google authorization is unreadable.');
  }
  if (!envelope || envelope.v !== 1) throw new Error('Stored Google authorization is unreadable.');
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(envelope.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(envelope.data, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    const token = JSON.parse(plain);
    if (!token || typeof token.refresh_token !== 'string' || !token.refresh_token) {
      throw new Error('Stored Google authorization is incomplete.');
    }
    return token;
  } catch (error) {
    if (error.message === 'Stored Google authorization is incomplete.') throw error;
    if (error && error.code) throw error;
    throw new Error('Stored Google authorization failed its integrity check.');
  }
}

async function saveRefreshToken(refreshToken, scope) {
  if (typeof refreshToken !== 'string' || !refreshToken) {
    throw new Error('Google did not provide offline authorization.');
  }
  assertRefreshTokenStorageConfigured();
  const storedToken = { refresh_token: refreshToken, scope: scope || '' };
  const encrypted = encryptToken(storedToken);
  try {
    await blobSdk().put(TOKEN_PATH, encrypted, {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: true,
      contentType: 'application/json',
      cacheControlMaxAge: 60,
    });
  } catch (_) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_WRITE_FAILED',
      'Encrypted Google authorization could not be written to private Blob storage.',
    );
  }
  cachedAccessToken = '';
  cachedAccessExpiry = 0;
  let savedText;
  try {
    savedText = await readBlobText(TOKEN_PATH);
  } catch (_) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_VERIFY_FAILED',
      'Encrypted Google authorization could not be read back from private Blob storage.',
    );
  }
  if (!savedText) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_VERIFY_FAILED',
      'Encrypted Google authorization could not be verified in private Blob storage.',
    );
  }
  let verifiedToken;
  try {
    verifiedToken = decryptToken(savedText);
  } catch (_) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_VERIFY_FAILED',
      'Encrypted Google authorization could not be verified in private Blob storage.',
    );
  }
  if (verifiedToken.refresh_token !== storedToken.refresh_token
    || verifiedToken.scope !== storedToken.scope) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_VERIFY_FAILED',
      'Encrypted Google authorization did not match the saved token.',
    );
  }
}

async function loadRefreshToken() {
  let text;
  try {
    text = await readBlobText(TOKEN_PATH);
  } catch (error) {
    if (error && error.code === 'GOOGLE_BLOB_CONFIG_MISSING') throw error;
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_READ_FAILED',
      'Stored Google authorization could not be read from private Blob storage.',
    );
  }
  if (!text) return null;
  try {
    return decryptToken(text);
  } catch (error) {
    if (error && error.code) throw error;
    throw tokenStorageError(
      'GOOGLE_TOKEN_DECRYPT_FAILED',
      'Stored Google authorization failed its integrity check.',
    );
  }
}

async function refreshAccessToken(force) {
  if (!force && cachedAccessToken && cachedAccessExpiry > Date.now() + 60000) {
    return cachedAccessToken;
  }

  requiredEnv('GOOGLE_CLIENT_ID');
  requiredEnv('GOOGLE_CLIENT_SECRET');
  const stored = await loadRefreshToken();
  if (!stored) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_BLOB_MISSING',
      'Stored Google authorization is missing from private Blob storage.',
    );
  }

  let response;
  try {
    response = await fetch(TOKEN_API, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        refresh_token: stored.refresh_token,
        grant_type: 'refresh_token',
      }),
      cache: 'no-store',
    });
  } catch (_) {
    throw tokenStorageError(
      'GOOGLE_TOKEN_REFRESH_NETWORK_FAILED',
      'Google could not reach the central authorization service.',
    );
  }
  const token = await response.json().catch(() => ({}));
  if (!response.ok || typeof token.access_token !== 'string') {
    if (token.error === 'invalid_grant') {
      throw tokenStorageError(
        'GOOGLE_OAUTH_REAUTH_REQUIRED',
        'Central Google authorization expired or was revoked. Reauthorize the central account.',
      );
    }
    throw tokenStorageError(
      'GOOGLE_TOKEN_REFRESH_FAILED',
      'Google could not refresh the central Drive authorization.',
    );
  }
  cachedAccessToken = token.access_token;
  cachedAccessExpiry = Date.now() + Math.max(0, Number(token.expires_in) || 0) * 1000;
  return cachedAccessToken;
}

async function driveRequest(path, options, retry) {
  const accessToken = await refreshAccessToken(false);
  let response;
  try {
    response = await fetch(DRIVE_API + path, Object.assign({}, options, {
      headers: Object.assign({}, options && options.headers, { Authorization: 'Bearer ' + accessToken }),
      cache: 'no-store',
    }));
  } catch (_) {
    throw codedError('GOOGLE_DRIVE_NETWORK_FAILED', 'Google Drive request could not be completed.');
  }
  if (response.status === 401 && !retry) {
    cachedAccessToken = '';
    cachedAccessExpiry = 0;
    return driveRequest(path, options, true);
  }
  return response;
}

async function checkDriveAccess() {
  const response = await driveRequest('/files?' + new URLSearchParams({
    spaces: 'appDataFolder',
    pageSize: '1',
    fields: 'files(id)',
  }).toString(), { method: 'GET' });
  if (!response.ok) throw new Error('Google Drive app-data access could not be verified.');
}

function escapeQuery(value) {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

async function findFiles(name, trashed) {
  const parent = trashed ? '' : "'appDataFolder' in parents and ";
  const q = parent + "name = '" + escapeQuery(name) + "' and trashed = " + (trashed ? 'true' : 'false');
  const response = await driveRequest('/files?' + new URLSearchParams({
    spaces: 'appDataFolder',
    q,
    pageSize: '100',
    fields: 'files(id,name,version,trashed)',
  }).toString(), { method: 'GET' });
  if (!response.ok) throw new Error('Google Drive could not list sync data.');
  const body = await response.json();
  const files = Array.isArray(body.files) ? body.files : [];
  if (files.length > 1) throw new Error('Duplicate sync objects were found in Drive; sync is paused to protect data.');
  return files[0] || null;
}

function versionValidator(version) {
  if (typeof version !== 'string' || !/^(0|[1-9]\d*)$/.test(version)) {
    throw new Error('Google Drive did not return a valid revision validator; sync is paused to prevent overwrites.');
  }
  return '"' + version + '"';
}

async function fileValidator(fileId) {
  const response = await driveRequest('/files/' + encodeURIComponent(fileId) + '?' + new URLSearchParams({
    fields: 'id,name,version',
  }).toString(), { method: 'GET' });
  if (!response.ok) throw new Error('Google Drive could not read sync metadata.');
  const metadata = await response.json();
  if (!metadata || metadata.id !== fileId) {
    throw new Error('Google Drive returned invalid sync metadata; sync is paused to prevent overwrites.');
  }
  return versionValidator(metadata.version);
}

async function getFile(name) {
  const file = await findFiles(name);
  if (!file) return null;
  const before = await fileValidator(file.id);
  const response = await driveRequest('/files/' + encodeURIComponent(file.id) + '?alt=media', { method: 'GET' });
  if (!response.ok) throw new Error('Google Drive could not download sync data.');
  const body = await response.text();
  const after = await fileValidator(file.id);
  if (before !== after) {
    const error = new Error('Sync revision changed while downloading; refresh and retry.');
    error.status = 412;
    throw error;
  }
  return { body, etag: after };
}

async function withManifestLock(work) {
  const owner = crypto.randomBytes(18).toString('base64url');
  const expiresIn = 90 * 1000;
  const attempts = 30;
  let acquiredEtag = '';
  let renewalError = null;
  let renewalWork = Promise.resolve();
  let renewalTimer = null;
  const writeLock = async (lock, ifMatch, allowOverwrite) => {
    const saved = await blobSdk().put(LOCK_PATH, JSON.stringify(lock), {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite,
      ifMatch,
      contentType: 'application/json',
      cacheControlMaxAge: 60,
    });
    const etag = blobEtag(saved);
    if (!etag) throw new Error('Drive sync lock was stored without a revision validator.');
    return etag;
  };
  for (let attempt = 0; attempt < attempts; attempt++) {
    const current = await getBlob(LOCK_PATH);
    let lock = null;
    if (current) {
      try { lock = JSON.parse(current.text); } catch (_) {
        throw new Error('Drive sync lock is unreadable; sync is paused to protect data.');
      }
    }
    if (!current || (lock && Number(lock.expiresAt) <= Date.now())) {
      if (current && !current.etag) throw new Error('Drive sync lock has no revision validator.');
      try {
        acquiredEtag = await writeLock(
          { owner, expiresAt: Date.now() + expiresIn },
          current ? current.etag : undefined,
          !!current,
        );
        break;
      } catch (error) {
        if (attempt === attempts - 1) throw new Error('Could not acquire the shared sync lock.');
      }
    }
    await new Promise((resolve) => setTimeout(resolve, Math.min(350, 100 + attempt * 10)));
  }
  if (!acquiredEtag) {
    const error = new Error('The shared sync lock is busy. Retry shortly.');
    error.status = 503;
    throw error;
  }

  const renew = async () => {
    const current = await getBlob(LOCK_PATH);
    if (!current || current.etag !== acquiredEtag) {
      throw new Error('The shared sync lock changed unexpectedly.');
    }
    let lock;
    try { lock = JSON.parse(current.text); } catch (_) {
      throw new Error('Drive sync lock is unreadable; sync is paused to protect data.');
    }
    if (!lock || lock.owner !== owner) throw new Error('The shared sync lock is no longer owned by this request.');
    acquiredEtag = await writeLock(
      { owner, expiresAt: Date.now() + expiresIn },
      current.etag,
      true,
    );
  };
  renewalTimer = setInterval(() => {
    renewalWork = renewalWork.then(() => {
      if (renewalError) return;
      return renew();
    }).catch((error) => {
      renewalError = error;
    });
  }, 25 * 1000);

  let value;
  let operationError;
  try {
    value = await work();
    if (renewalError) operationError = renewalError;
  } catch (error) {
    operationError = error;
  }
  clearInterval(renewalTimer);
  await renewalWork;
  if (renewalError && !operationError) operationError = renewalError;
  try {
    const current = await getBlob(LOCK_PATH);
    const lock = current && JSON.parse(current.text);
    if (current && current.etag && lock && lock.owner === owner) {
      await writeLock({ owner: '', expiresAt: 0 }, current.etag, true);
    }
  } catch (_) {
    if (!operationError) operationError = new Error('Sync completed but the shared lock could not be released; it will expire automatically.');
  }
  if (operationError) throw operationError;
  return value;
}

function multipartBody(metadata, body) {
  const boundary = '3a_sync_' + crypto.randomBytes(12).toString('hex');
  const chunks = [
    Buffer.from('--' + boundary + '\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n' + JSON.stringify(metadata) + '\r\n'),
    Buffer.from('--' + boundary + '\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n'),
    Buffer.from(body, 'utf8'),
    Buffer.from('\r\n--' + boundary + '--'),
  ];
  return {
    boundary,
    body: Buffer.concat(chunks),
  };
}

async function putFile(name, body, conditions) {
  const content = Buffer.from(body, 'utf8');
  if (content.length > MAX_FILE_BYTES) {
    const error = new Error('Sync object is too large.');
    error.status = 413;
    throw error;
  }
  const current = await findFiles(name);
  const ifMatch = conditions && conditions.ifMatch;
  const ifNoneMatch = conditions && conditions.ifNoneMatch;

  if (current && ifNoneMatch === '*') {
    const existing = await getFile(name);
    if (existing && existing.body === body) return { etag: existing.etag, unchanged: true };
    const error = new Error('Sync object already exists with different content.');
    error.status = 409;
    throw error;
  }
  if (current && !ifMatch) {
    const error = new Error('A revision is required before replacing sync data.');
    error.status = 428;
    throw error;
  }
  if (!current && ifNoneMatch !== '*') {
    const error = new Error('A create-only condition is required for new sync data.');
    error.status = 428;
    throw error;
  }
  if (!current && ifMatch) {
    const error = new Error('Sync revision changed; refresh and retry.');
    error.status = 412;
    throw error;
  }

  const etag = current ? await fileValidator(current.id) : null;
  if (current && (!etag || etag !== ifMatch)) {
    const existing = await getFile(name);
    if (existing && existing.body === body) return { etag: existing.etag, unchanged: true };
    const error = new Error('Sync revision changed; refresh and retry.');
    error.status = 412;
    throw error;
  }

  const metadata = current
    ? { name }
    : { name, parents: ['appDataFolder'], mimeType: 'text/plain' };
  const multipart = multipartBody(metadata, body);
  const query = new URLSearchParams({ uploadType: 'multipart', fields: 'id,name,version' });
  const headers = { 'content-type': 'multipart/related; boundary=' + multipart.boundary };
  const uploadUrl = (current ? DRIVE_UPLOAD + '/' + encodeURIComponent(current.id) : DRIVE_UPLOAD) + '?' + query.toString();
  const send = async (token) => fetch(uploadUrl, {
      method: current ? 'PATCH' : 'POST',
      headers: Object.assign({}, headers, { Authorization: 'Bearer ' + token }),
      body: multipart.body,
      cache: 'no-store',
    });
  let response = await send(await refreshAccessToken(false));
  if (response.status === 401) {
    cachedAccessToken = '';
    cachedAccessExpiry = 0;
    response = await send(await refreshAccessToken(true));
  }
  if (response.status === 412 || response.status === 409) {
    const error = new Error('Sync revision changed; refresh and retry.');
    error.status = 412;
    throw error;
  }
  if (!response.ok) throw new Error('Google Drive could not save sync data.');
  const updated = await response.json();
  if (!updated || typeof updated.id !== 'string' || (current && updated.id !== current.id)) {
    throw new Error('Google Drive returned an invalid sync-file response.');
  }
  const updatedEtag = versionValidator(updated.version);
  if (await fileValidator(updated.id) !== updatedEtag) {
    const error = new Error('Sync revision changed during save; refresh and retry.');
    error.status = 412;
    throw error;
  }
  if (name === 'manifest') {
    const saved = await getFile(name);
    if (!saved || saved.etag !== updatedEtag || saved.body !== body) {
      const error = new Error('Sync revision changed during save; refresh and retry.');
      error.status = 412;
      throw error;
    }
  }
  return { etag: updatedEtag, unchanged: false };
}

async function trashFile(name) {
  const file = await findFiles(name);
  if (!file) return !!(await findFiles(name, true));
  const response = await driveRequest('/files/' + encodeURIComponent(file.id), {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ trashed: true }),
  });
  if (!response.ok) throw new Error('Google Drive could not move an obsolete sync object to recovery trash.');
  return true;
}

async function untrashFile(name) {
  if (await findFiles(name)) return true;
  const file = await findFiles(name, true);
  if (!file) return false;
  if (!file.trashed) return true;
  const response = await driveRequest('/files/' + encodeURIComponent(file.id), {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ trashed: false }),
  });
  if (!response.ok) throw new Error('Google Drive could not restore a recovery file.');
  return true;
}

async function permanentlyDeleteFile(name) {
  const file = await findFiles(name) || await findFiles(name, true);
  if (!file) return true;
  const response = await driveRequest('/files/' + encodeURIComponent(file.id), { method: 'DELETE' });
  if (response.status === 404) return true;
  if (!response.ok) throw new Error('Google Drive could not permanently purge an expired recovery file.');
  return true;
}

function retentionExpiry(entry) {
  if (!entry || typeof entry.deletedAt !== 'string' || typeof entry.expiresAt !== 'string') return null;
  const deletedAt = Date.parse(entry.deletedAt);
  const expiresAt = Date.parse(entry.expiresAt);
  if (!Number.isSafeInteger(deletedAt) || !Number.isSafeInteger(expiresAt)
    || expiresAt !== deletedAt + RECOVERY_RETENTION_MS) return null;
  try {
    if (new Date(deletedAt).toISOString() !== entry.deletedAt
      || new Date(expiresAt).toISOString() !== entry.expiresAt) return null;
  } catch (_) {
    return null;
  }
  return expiresAt;
}

function recoveryIndex(saved) {
  if (!saved) return { v: 1, items: {} };
  let index;
  try { index = JSON.parse(saved.body); } catch (_) {
    throw new Error('Drive recovery retention index is unreadable; cleanup is paused.');
  }
  if (!index || index.v !== 1 || !index.items || typeof index.items !== 'object' || Array.isArray(index.items)) {
    throw new Error('Drive recovery retention index is invalid; cleanup is paused.');
  }
  return index;
}

async function saveRecoveryIndex(index, saved) {
  const body = JSON.stringify(index);
  const result = await putFile(RECOVERY_INDEX, body, saved
    ? { ifMatch: saved.etag }
    : { ifNoneMatch: '*' });
  return { body, etag: result.etag };
}

function recoveryFileNames(id, entry) {
  const match = /^deleted\/([A-Za-z0-9]+)$/.exec(id);
  if (!match || !entry || entry.b !== 'r/' + match[1]
    || !Number.isSafeInteger(entry.n) || entry.n < 1 || entry.n > 1000) return null;
  return Array.from({ length: entry.n }, (_, index) => entry.b + '.' + index);
}

function validateRecoveryEntry(id, entry) {
  const names = recoveryFileNames(id, entry);
  const expiresAt = retentionExpiry(entry);
  const purgeCursor = entry && entry.purgeCursor === undefined ? 0 : entry && entry.purgeCursor;
  if (!names || !expiresAt || !['pending', 'ready', 'cleared', 'purging', 'purged'].includes(entry.state)
    || !Number.isSafeInteger(purgeCursor) || purgeCursor < 0 || purgeCursor > names.length) return null;
  return { names, expiresAt, purgeCursor };
}

async function registerRecoveryCopy(sourceBase, count) {
  const sourceMatch = /^d\/([A-Za-z0-9]+)$/.exec(sourceBase);
  if (!sourceMatch || !Number.isSafeInteger(count) || count < 1 || count > 1000) {
    const error = new Error('Deleted record recovery references are invalid.');
    error.status = 400;
    throw error;
  }
  const suffix = sourceMatch[1];
  const id = 'deleted/' + suffix;
  const recoveryBase = 'r/' + suffix;
  return withManifestLock(async () => {
    let saved = await getFile(RECOVERY_INDEX);
    const index = recoveryIndex(saved);
    let entry = index.items[id];
    if (entry) {
      const validated = validateRecoveryEntry(id, entry);
      if (!validated || entry.sourceBase !== sourceBase || entry.n !== count) {
        const error = new Error('Existing recovery metadata is invalid and cannot be renewed.');
        error.status = 409;
        throw error;
      }
      if (entry.state === 'cleared' || entry.state === 'purged' || entry.state === 'purging'
        || Date.now() >= validated.expiresAt) {
        const error = new Error('This recovery copy has expired or was cleared and cannot be recreated.');
        error.status = 410;
        throw error;
      }
      if (entry.state === 'ready') {
        return { id, b: recoveryBase, n: count, deletedAt: entry.deletedAt, expiresAt: entry.expiresAt };
      }
    } else {
      const deletedAt = new Date(Date.now()).toISOString();
      entry = {
        sourceBase,
        b: recoveryBase,
        n: count,
        deletedAt,
        expiresAt: new Date(Date.parse(deletedAt) + RECOVERY_RETENTION_MS).toISOString(),
        state: 'pending',
      };
      index.items[id] = entry;
      saved = await saveRecoveryIndex(index, saved);
    }

    for (let part = 0; part < count; part++) {
      const source = await getFile(sourceBase + '.' + part);
      if (!source) throw new Error('A source sync file is missing; the recovery copy was not completed.');
      await putFile(recoveryBase + '.' + part, source.body, { ifNoneMatch: '*' });
    }
    entry.state = 'ready';
    saved = await saveRecoveryIndex(index, saved);
    return { id, b: recoveryBase, n: count, deletedAt: entry.deletedAt, expiresAt: entry.expiresAt };
  });
}

async function restoreRecoveryCopy(id) {
  return withManifestLock(async () => {
    const saved = await getFile(RECOVERY_INDEX);
    const index = recoveryIndex(saved);
    const entry = index.items[id];
    const validated = validateRecoveryEntry(id, entry);
    if (!validated || entry.state !== 'ready') {
      const error = new Error('Recovery copy is unavailable or its retention metadata is invalid.');
      error.status = 409;
      throw error;
    }
    if (Date.now() >= validated.expiresAt) {
      const error = new Error('The 90-day recovery period has expired.');
      error.status = 410;
      throw error;
    }
    let restored = 0;
    for (const name of validated.names) {
      if (Date.now() >= validated.expiresAt) {
        for (const restoredName of validated.names.slice(0, restored)) await trashFile(restoredName);
        const error = new Error('The 90-day recovery period expired before restoration completed.');
        error.status = 410;
        throw error;
      }
      if (!await untrashFile(name)) throw new Error('A recovery file is missing and cannot be restored.');
      restored++;
    }
    if (Date.now() >= validated.expiresAt) {
      for (const name of validated.names) await trashFile(name);
      const error = new Error('The 90-day recovery period expired before restoration completed.');
      error.status = 410;
      throw error;
    }
    return { restored };
  });
}

async function getRecoveryFile(name) {
  return withManifestLock(async () => {
    const nameMatch = /^r\/([A-Za-z0-9]+)\.(\d+)$/.exec(name);
    if (!nameMatch) return null;
    const saved = await getFile(RECOVERY_INDEX);
    if (!saved) return null;
    const index = recoveryIndex(saved);
    const entry = index.items['deleted/' + nameMatch[1]];
    const validated = validateRecoveryEntry('deleted/' + nameMatch[1], entry);
    if (!validated || Number(nameMatch[2]) >= validated.names.length) return null;
    if (entry.state !== 'ready') {
      const error = new Error('Recovery copy is unavailable.');
      error.status = 409;
      throw error;
    }
    if (Date.now() >= validated.expiresAt) {
      const error = new Error('The 90-day recovery period has expired.');
      error.status = 410;
      throw error;
    }
    return getFile(name);
  });
}

async function closeRecoveryCopy(id) {
  return withManifestLock(async () => {
    const saved = await getFile(RECOVERY_INDEX);
    const index = recoveryIndex(saved);
    const entry = index.items[id];
    if (!validateRecoveryEntry(id, entry)) {
      const error = new Error('Recovery copy metadata is invalid.');
      error.status = 409;
      throw error;
    }
    if (entry.state === 'ready') {
      entry.state = 'cleared';
      await saveRecoveryIndex(index, saved);
    }
    return true;
  });
}

async function cleanupExpiredRecoveryCopies() {
  let candidates = [];
  const snapshot = await withManifestLock(async () => {
    const saved = await getFile(RECOVERY_INDEX);
    if (!saved) return null;
    const index = recoveryIndex(saved);
    const now = Date.now();
    let changed = false;
    candidates = [];
    for (const [id, entry] of Object.entries(index.items)) {
      const validated = validateRecoveryEntry(id, entry);
      if (!validated || entry.state === 'purged' || now < validated.expiresAt) continue;
      if (entry.state !== 'purging') {
        entry.state = 'purging';
        entry.purgeCursor = validated.purgeCursor;
        changed = true;
      }
      candidates.push({
        id,
        deletedAt: entry.deletedAt,
        names: validated.names,
        purgeCursor: validated.purgeCursor,
      });
    }
    if (changed) await saveRecoveryIndex(index, saved);
    return true;
  });
  if (!snapshot) return { purged: 0, failed: 0 };

  const advanceCursor = async (candidate, cursor) => withManifestLock(async () => {
    const saved = await getFile(RECOVERY_INDEX);
    if (!saved) return false;
    const index = recoveryIndex(saved);
    const entry = index.items[candidate.id];
    const validated = validateRecoveryEntry(candidate.id, entry);
    if (!validated || entry.deletedAt !== candidate.deletedAt || entry.state !== 'purging'
      || Date.now() < validated.expiresAt) return false;
    entry.purgeCursor = Math.max(validated.purgeCursor, cursor);
    if (entry.purgeCursor >= validated.names.length) {
      entry.state = 'purged';
      delete entry.purgeCursor;
    }
    await saveRecoveryIndex(index, saved);
    return {
      state: entry.state,
      cursor: entry.state === 'purged' ? validated.names.length : entry.purgeCursor,
    };
  });

  let budget = MAX_RECOVERY_PURGES_PER_RUN;
  let purged = 0;
  let failed = 0;
  for (const candidate of candidates) {
    let cursor = candidate.purgeCursor;
    while (cursor < candidate.names.length && budget > 0) {
      const end = Math.min(cursor + RECOVERY_PURGE_BATCH_SIZE, candidate.names.length, cursor + budget);
      const start = cursor;
      const results = await Promise.all(candidate.names.slice(cursor, end).map(async (name) => {
        try {
          await permanentlyDeleteFile(name);
          return true;
        } catch (_) {
          return false;
        }
      }));
      if (results.some((result) => !result)) {
        failed++;
        break;
      }
      const progress = await advanceCursor(candidate, end);
      if (!progress) {
        failed++;
        break;
      }
      cursor = progress.cursor;
      budget -= end - start;
      candidate.purgeCursor = cursor;
      if (progress.state === 'purged') {
        purged++;
        break;
      }
    }
    if (budget <= 0) break;
  }
  return { purged, failed };
}

module.exports = {
  assertRefreshTokenStorageConfigured,
  checkDriveAccess,
  cleanupExpiredRecoveryCopies,
  closeRecoveryCopy,
  decryptToken,
  encryptToken,
  findFiles,
  getFile,
  getRecoveryFile,
  putFile,
  registerRecoveryCopy,
  refreshAccessToken,
  restoreRecoveryCopy,
  saveRefreshToken,
  trashFile,
  untrashFile,
  withManifestLock,
};
