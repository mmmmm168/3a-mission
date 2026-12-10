/* 3A Mission cloud sync API (Vercel serverless function).
   Uses the existing private Blob store unless GOOGLE_DRIVE_SYNC_ENABLED selects
   the shared Google Drive app-data backend. The browser encrypts sync records
   with AES-GCM before upload.

   Environment variables (Vercel -> Project -> Settings -> Environment Variables):
     SYNC_KEY               the secret sync key you choose (long random text)
   Blob credentials are resolved by the SDK from the connected store (OIDC or
   BLOB_READ_WRITE_TOKEN).
   A PRIVATE Vercel Blob store connected to the project (Storage -> Create -> Blob -> Private).
   Needs @vercel/blob >= 2.6.1.
*/
const crypto = require('crypto');
const { put, get, list, del } = require('@vercel/blob');

const PREFIX = '3a-sync/';
const MAX_BODY = 4 * 1024 * 1024; /* Vercel functions accept at most ~4.5 MB per request */
const NAME_RE = /^[A-Za-z0-9._\/-]{1,160}$/;
const SESSION_COOKIE = '__Host-3a_sync_session';
const SESSION_TTL = 365 * 24 * 60 * 60;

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
  } catch (e) {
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
  res.setHeader('Set-Cookie', SESSION_COOKIE + '=' + value + '; Path=/; Max-Age=' + maxAge + '; HttpOnly; Secure; SameSite=Strict');
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const protocol = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  if (!origin || !host) return false;
  try { return new URL(origin).origin.toLowerCase() === (protocol + '://' + host).toLowerCase(); } catch (e) { return false; }
}

async function blobReady() {
  try {
    await list({ prefix: PREFIX, limit: 1, access: 'private' });
    return { ready: true, error: '' };
  } catch (e) {
    return { ready: false, error: 'Vercel Blob access failed. Verify that this project is connected to the private Blob store with read/write access (including VERCEL_OIDC_TOKEN and BLOB_STORE_ID, or BLOB_READ_WRITE_TOKEN).' };
  }
}

function authOk(req) {
  return sessionValid(req);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Body too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readText(pathname) {
  const r = await get(pathname, { access: 'private', useCache: false });
  if (!r || r.statusCode !== 200 || !r.stream) return null;
  return await new Response(r.stream).text();
}

async function removeOne(pathname) {
  try { await del(pathname, { access: 'private' }); return true; } catch (e) { /* fall back to url lookup */ }
  const r = await list({ prefix: pathname, limit: 10, access: 'private' });
  const hit = r.blobs.find((x) => x.pathname === pathname);
  if (hit) { await del(hit.url, { access: 'private' }); return true; }
  return false;
}

module.exports = async (req, res) => {
  if (process.env.GOOGLE_DRIVE_SYNC_ENABLED === 'true') {
    return require('./google-sync')(req, res);
  }
  res.setHeader('Cache-Control', 'no-store');
  try {
    const url = new URL(req.url, 'http://x');
    const op = url.searchParams.get('op') || '';
    const name = url.searchParams.get('name') || '';

    if (op === 'authorize' && req.method === 'POST') {
      const want = process.env.SYNC_KEY;
      if (!want) { res.status(503).json({ error: 'Sync is not configured on the server (SYNC_KEY missing).' }); return; }
      if (!sameOrigin(req)) { res.status(403).json({ error: 'Cross-origin authorization is not allowed.' }); return; }
      const params = new URLSearchParams(await readBody(req));
      const values = params.getAll('key');
      const got = values.length === 1 ? values[0] : '';
      const a = Buffer.from(got);
      const b = Buffer.from(want);
      if (!got || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'Incorrect sync key.' });
        return;
      }
      setSessionCookie(res, createSession(want), SESSION_TTL);
      res.status(200).json({ authorized: true });
      return;
    }

    if (op === 'logout' && req.method === 'POST') {
      setSessionCookie(res, '', 0);
      res.status(200).json({ ok: true });
      return;
    }

    if (op === 'ping') {
      const blob = await blobReady();
      res.status(200).json({
        configured: !!process.env.SYNC_KEY && blob.ready,
        auth: authOk(req),
        blobConfigured: blob.ready,
        blobError: blob.error,
      });
      return;
    }
    if (!process.env.SYNC_KEY) {
      res.status(503).json({ error: 'Sync is not configured on the server (SYNC_KEY missing).' });
      return;
    }
    if (!authOk(req)) { res.status(401).json({ error: 'Sync authorization required.' }); return; }
    const blob = await blobReady();
    if (!blob.ready) { res.status(503).json({ error: blob.error }); return; }

    if (op === 'get') {
      if (!NAME_RE.test(name)) { res.status(400).json({ error: 'Bad name.' }); return; }
      const text = await readText(PREFIX + name);
      if (text == null) { res.status(404).json({ error: 'Not found.' }); return; }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(200).send(text);
      return;
    }

    if (op === 'put' && req.method === 'POST') {
      if (!NAME_RE.test(name)) { res.status(400).json({ error: 'Bad name.' }); return; }
      const body = await readBody(req);
      await put(PREFIX + name, body, {
        access: 'private',
        addRandomSuffix: false,
        allowOverwrite: true,
        contentType: 'text/plain',
        cacheControlMaxAge: 60,
      });
      res.status(200).json({ ok: true, bytes: body.length });
      return;
    }

    if (op === 'del' && req.method === 'POST') {
      const names = JSON.parse((await readBody(req)) || '[]');
      if (!Array.isArray(names) || names.length > 200 || !names.every((n) => NAME_RE.test(n))) {
        res.status(400).json({ error: 'Bad names.' });
        return;
      }
      let removed = 0;
      for (const n of names) {
        if (await removeOne(PREFIX + n)) removed++;
      }
      res.status(200).json({ ok: true, removed });
      return;
    }

    res.status(400).json({ error: 'Unknown operation.' });
  } catch (e) {
    res.status(e && e.status ? e.status : 500).json({ error: String((e && e.message) || e) });
  }
};

module.exports.config = { api: { bodyParser: false } };
