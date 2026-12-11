'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const Module = require('node:module');
const test = require('node:test');
const vm = require('node:vm');
const { authorizationUrl, saveAuthorization, verifyState } = require('../api/_lib/googleOauth');
const googleOAuthCallback = require('../api/google/oauth/callback');
const scheduledRecoveryCleanup = require('../api/cron/recovery-cleanup');
const {
  decryptToken,
  encryptToken,
  getFile,
  cleanupExpiredRecoveryCopies,
  closeRecoveryCopy,
  putFile,
  registerRecoveryCopy,
  saveRefreshToken,
  getRecoveryFile,
  restoreRecoveryCopy,
  untrashFile,
  withManifestLock,
} = require('../api/_lib/googleDrive');
const googleSync = require('../api/google-sync');

async function withEnv(values, run) {
  const previous = {};
  for (const [key, value] of Object.entries(values)) {
    previous[key] = process.env[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await run();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

async function withBlobSdk(blob, run) {
  const originalLoad = Module._load;
  Module._load = function load(request, parent, isMain) {
    if (request === '@vercel/blob') return blob;
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    return await run();
  } finally {
    Module._load = originalLoad;
  }
}

function makeConditionalBlobStore() {
  const blobs = new Map();
  const calls = [];
  let version = 0;
  return {
    async get(pathname) {
      calls.push({ operation: 'get', pathname });
      const current = blobs.get(pathname);
      if (!current) return null;
      return {
        statusCode: 200,
        stream: new Response(current.body).body,
        blob: { etag: current.etag },
      };
    },
    async put(pathname, body, options) {
      calls.push({ operation: 'put', pathname });
      const current = blobs.get(pathname);
      if (current && options.ifMatch !== current.etag) {
        throw Object.assign(new Error('Blob ETag mismatch.'), { status: 412 });
      }
      if (!current && options.ifMatch) {
        throw Object.assign(new Error('Blob ETag mismatch.'), { status: 412 });
      }
      if (current && !options.allowOverwrite) {
        throw Object.assign(new Error('Blob already exists.'), { status: 409 });
      }
      const etag = 'blob-etag-' + (++version);
      blobs.set(pathname, { body: String(body), etag });
      return { etag };
    },
    seed(pathname, body, etag) {
      blobs.set(pathname, { body, etag: etag || 'blob-seed' });
    },
    calls,
  };
}

function makeResponse() {
  return {
    headers: {},
    setHeader(name, value) { this.headers[name] = value; },
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; },
    send(value) { this.body = value; return this; },
    end() { this.ended = true; },
  };
}

function loadLegacyBlobSync(blob) {
  const originalLoad = Module._load;
  const routePath = require.resolve('../api/sync');
  delete require.cache[routePath];
  Module._load = function load(request, parent, isMain) {
    if (request === '@vercel/blob') return blob;
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    return require(routePath);
  } finally {
    Module._load = originalLoad;
  }
}

function makeOAuthBlob(options) {
  let savedBody = options && options.initialBody || '';
  let readCount = 0;
  const calls = [];
  return {
    calls,
    getSavedBody() { return savedBody; },
    async put(pathname, body, settings) {
      calls.push({ operation: 'put', pathname, settings });
      if (options && options.failWrite) throw new Error(options.failWrite);
      savedBody = String(body);
      return { etag: 'oauth-token-etag' };
    },
    async get(pathname, settings) {
      calls.push({ operation: 'get', pathname, settings });
      readCount++;
      if (options && options.failReadAt === readCount) {
        throw new Error(options.failReadMessage || 'mock Blob read failure');
      }
      if (options && options.missReadAt === readCount) return null;
      if (!savedBody) return null;
      return {
        statusCode: 200,
        stream: new Response(savedBody).body,
        blob: { etag: 'oauth-token-etag' },
      };
    },
  };
}

function makeOAuthFetch(options) {
  const requests = [];
  const consumedCodes = new Set();
  return {
    requests,
    async fetch(input, init) {
      const url = new URL(String(input));
      requests.push({ url, init });
      if (url.origin === 'https://oauth2.googleapis.com') {
        const grantType = new URLSearchParams(init.body).get('grant_type');
        if (grantType === 'authorization_code') {
          const code = new URLSearchParams(init.body).get('code');
          if (consumedCodes.has(code)) {
            return new Response(JSON.stringify({ error: 'invalid_grant' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
          consumedCodes.add(code);
          return new Response(JSON.stringify({
            refresh_token: 'mock-refresh-token-sensitive-marker',
            scope: 'https://www.googleapis.com/auth/drive.appdata',
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (grantType === 'refresh_token') {
          return new Response(JSON.stringify({ access_token: 'mock-access-token', expires_in: 3600 }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
      }
      if (url.origin === 'https://www.googleapis.com') {
        if (options && options.driveStatus) {
          return new Response('{}', { status: options.driveStatus });
        }
        return new Response(JSON.stringify({ files: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error('Unexpected mocked OAuth request.');
    },
  };
}

function oauthTestEnvironment(overrides) {
  return Object.assign({
    GOOGLE_CLIENT_ID: 'mock-client-id',
    GOOGLE_CLIENT_SECRET: 'mock-client-secret',
    GOOGLE_REDIRECT_URI: 'https://3a-mission.vercel.app/api/google/oauth/callback',
    GOOGLE_OAUTH_SETUP_SECRET: 'mock-oauth-setup-secret-32-characters',
    GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 21).toString('base64'),
    BLOB_READ_WRITE_TOKEN: 'mock-blob-read-write-token',
    GOOGLE_DRIVE_SYNC_ENABLED: 'false',
    GOOGLE_DRIVE_MIGRATION_ENABLED: 'false',
  }, overrides || {});
}

function makeGoogleDriveStore() {
  const files = new Map();
  const requests = [];
  const deletedNames = [];
  const listedSpaces = [];
  let nextId = 0;
  let nextVersion = 0;
  let failDeleteName = '';
  let metadataFailure = '';
  function makeFile(name, body, trashed) {
    const file = {
      id: 'drive-file-' + (++nextId),
      name,
      body: String(body || ''),
      trashed: !!trashed,
      version: ++nextVersion,
    };
    files.set(file.id, file);
    return file;
  }
  function multipart(options) {
    const contentType = options.headers['content-type'];
    const boundary = /boundary=([^;]+)/.exec(contentType)[1];
    const raw = Buffer.from(options.body).toString('utf8');
    const metadataText = /Content-Type: application\/json; charset=UTF-8\r\n\r\n([\s\S]*?)\r\n--/.exec(raw)[1];
    const bodyText = /Content-Type: text\/plain; charset=UTF-8\r\n\r\n([\s\S]*?)\r\n--/.exec(raw)[1];
    assert.ok(raw.includes(boundary));
    return { metadata: JSON.parse(metadataText), body: bodyText };
  }
  const store = {
    files,
    requests,
    deletedNames,
    listedSpaces,
    seed(name, body, trashed) { return makeFile(name, body, trashed); },
    failDeleteOnce(name) { failDeleteName = name; },
    failMetadataOnce(mode) { metadataFailure = mode || 'http'; },
    async fetch(input, options) {
      const url = new URL(String(input));
      requests.push({
        method: options.method,
        url: String(input),
        ifMatch: options.headers && options.headers['If-Match'],
      });
      if (url.origin === 'https://oauth2.googleapis.com') {
        return new Response(JSON.stringify({ access_token: 'mock-access-token', expires_in: 3600 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.pathname === '/drive/v3/files') {
        listedSpaces.push(url.searchParams.get('spaces'));
        const q = url.searchParams.get('q') || '';
        const nameMatch = /name = '([^']+)'/.exec(q);
        const wantTrashed = q.endsWith('trashed = true');
        const matches = Array.from(files.values()).filter((file) => (
          (!nameMatch || file.name === nameMatch[1]) && file.trashed === wantTrashed
        ));
        return new Response(JSON.stringify({ files: matches.map(({ id, name, version, trashed }) => {
          const result = { id, name, trashed };
          if (version !== undefined) result.version = String(version);
          return result;
        }) }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      const uploadMatch = /^\/upload\/drive\/v3\/files(?:\/([^/]+))?$/.exec(url.pathname);
      if (uploadMatch) {
        const part = multipart(options);
        if (uploadMatch[1]) {
          const file = files.get(decodeURIComponent(uploadMatch[1]));
          if (!file) return new Response('', { status: 404 });
          file.body = part.body;
          file.version = ++nextVersion;
          const metadata = { id: file.id, name: file.name };
          if (file.version !== undefined) metadata.version = String(file.version);
          return new Response(JSON.stringify(metadata), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        const file = makeFile(part.metadata.name, part.body, false);
        return new Response(JSON.stringify({ id: file.id, name: file.name, version: String(file.version) }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      const fileMatch = /^\/drive\/v3\/files\/([^/]+)$/.exec(url.pathname);
      if (fileMatch) {
        const file = files.get(decodeURIComponent(fileMatch[1]));
        if (!file) return new Response('', { status: 404 });
        if (metadataFailure && url.searchParams.get('alt') !== 'media') {
          const failure = metadataFailure;
          metadataFailure = '';
          if (failure === 'network') throw new Error('Simulated Drive network failure.');
          return new Response('', { status: 503 });
        }
        if (url.searchParams.get('alt') === 'media') {
          return new Response(file.body, { status: 200, headers: { 'content-type': 'text/plain' } });
        }
        if (options.method === 'DELETE') {
          deletedNames.push(file.name);
          if (failDeleteName === file.name) {
            failDeleteName = '';
            return new Response('', { status: 503 });
          }
          files.delete(file.id);
          return new Response(null, { status: 204 });
        }
        if (options.method === 'PATCH') {
          const patch = JSON.parse(options.body);
          file.trashed = !!patch.trashed;
          file.version = ++nextVersion;
          return new Response(JSON.stringify({ id: file.id, name: file.name, version: String(file.version) }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ id: file.id, name: file.name, version: String(file.version) }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error('Unexpected mocked Drive request: ' + url);
    },
  };
  return store;
}

async function withDriveHarness(run) {
  const blob = makeConditionalBlobStore();
  const driveStore = makeGoogleDriveStore();
  const originalFetch = global.fetch;
  global.fetch = driveStore.fetch;
  try {
    return await withEnv({
      GOOGLE_CLIENT_ID: 'test-client-id',
      GOOGLE_CLIENT_SECRET: 'test-client-secret',
      GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 16).toString('base64'),
    }, async () => {
      blob.seed(
        '3a-sync-control/google-refresh-token.enc',
        encryptToken({ refresh_token: 'test-refresh-token', scope: 'drive.appdata' }),
      );
      return withBlobSdk(blob, () => run({ blob, driveStore }));
    });
  } finally {
    global.fetch = originalFetch;
  }
}

async function withDateNow(now, run) {
  const originalNow = Date.now;
  Date.now = () => now;
  try {
    return await run();
  } finally {
    Date.now = originalNow;
  }
}

test('OAuth start requests only Drive app-data with the fixed callback and signed state', async () => {
  await withEnv({
    GOOGLE_CLIENT_ID: 'test-client-id',
    GOOGLE_CLIENT_SECRET: 'not-used-in-url',
    GOOGLE_REDIRECT_URI: 'https://3a-mission.vercel.app/api/google/oauth/callback',
    GOOGLE_OAUTH_SETUP_SECRET: 'x'.repeat(48),
  }, () => {
    const url = new URL(authorizationUrl());
    assert.equal(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
    assert.equal(url.searchParams.get('redirect_uri'), 'https://3a-mission.vercel.app/api/google/oauth/callback');
    assert.equal(url.searchParams.get('scope'), 'https://www.googleapis.com/auth/drive.appdata');
    assert.equal(url.searchParams.get('access_type'), 'offline');
    assert.equal(verifyState(url.searchParams.get('state')), true);
    const state = url.searchParams.get('state');
    const altered = state.slice(0, -1) + (state.slice(-1) === 'A' ? 'B' : 'A');
    assert.equal(verifyState(altered), false);
  });
});

test('OAuth start rejects the old host and malformed callback URIs', async () => {
  const invalidRedirectUris = [
    'https://3a-mission-1.vercel.app/api/google/oauth/callback',
    'http://3a-mission.vercel.app/api/google/oauth/callback',
    'https://3a-mission.vercel.app/callback',
    'https://3a-mission.vercel.app/api/google/oauth/callback?extra=1',
    'https://3a-mission.vercel.app/api/google/oauth/callback#fragment',
  ];
  for (const redirectUri of invalidRedirectUris) {
    await withEnv({
      GOOGLE_CLIENT_ID: 'test-client-id',
      GOOGLE_CLIENT_SECRET: 'not-used-in-url',
      GOOGLE_REDIRECT_URI: redirectUri,
      GOOGLE_OAUTH_SETUP_SECRET: 'x'.repeat(48),
    }, () => assert.throws(() => authorizationUrl(), /callback configuration is invalid/));
  }
});

test('OAuth state expires and token vault envelope authenticates its contents', async () => {
  await withEnv({ GOOGLE_OAUTH_SETUP_SECRET: 'y'.repeat(48), GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') }, () => {
    const payload = Buffer.from(JSON.stringify({ v: 1, exp: Date.now() - 1, nonce: 'n'.repeat(32) })).toString('base64url');
    const signature = crypto.createHmac('sha256', process.env.GOOGLE_OAUTH_SETUP_SECRET).update(payload).digest('base64url');
    assert.equal(verifyState(payload + '.' + signature), false);

    const encrypted = encryptToken({ refresh_token: 'test-refresh-secret', scope: 'test-scope' });
    assert.equal(encrypted.includes('test-refresh-secret'), false);
    assert.deepEqual(decryptToken(encrypted), { refresh_token: 'test-refresh-secret', scope: 'test-scope' });
    const damaged = JSON.parse(encrypted);
    damaged.data = (damaged.data[0] === 'A' ? 'B' : 'A') + damaged.data.slice(1);
    assert.throws(() => decryptToken(JSON.stringify(damaged)), /integrity check/);
  });
});

test('Refresh-token vault writes encrypted content to private Blob storage', async () => {
  const blob = makeOAuthBlob();
  await withEnv({
    GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString('base64'),
    BLOB_READ_WRITE_TOKEN: 'mock-blob-read-write-token',
  }, async () => withBlobSdk(blob, async () => {
    await saveRefreshToken('private-refresh-token', 'drive.appdata');
    const put = blob.calls.find((call) => call.operation === 'put');
    assert.equal(put.pathname, '3a-sync-control/google-refresh-token.enc');
    assert.equal(put.settings.access, 'private');
    assert.equal(blob.getSavedBody().includes('private-refresh-token'), false);
    assert.deepEqual(decryptToken(blob.getSavedBody()), {
      refresh_token: 'private-refresh-token',
      scope: 'drive.appdata',
    });
    assert.equal(blob.calls.filter((call) => call.operation === 'get').length, 1);
    const get = blob.calls.find((call) => call.operation === 'get');
    assert.equal(get.settings.access, 'private');
    assert.equal(get.settings.useCache, false);
  }));
});

test('OAuth authorization verifies the encrypted private Blob token before Drive access', async () => {
  const blob = makeOAuthBlob();
  const network = makeOAuthFetch();
  const originalFetch = global.fetch;
  global.fetch = network.fetch;
  try {
    await withEnv(oauthTestEnvironment(), async () => withBlobSdk(blob, async () => {
      const state = new URL(authorizationUrl()).searchParams.get('state');
      await saveAuthorization('mock-oauth-code', state);

      const put = blob.calls.find((call) => call.operation === 'put');
      assert.equal(put.pathname, '3a-sync-control/google-refresh-token.enc');
      assert.equal(put.settings.access, 'private');
      assert.deepEqual(decryptToken(blob.getSavedBody()), {
        refresh_token: 'mock-refresh-token-sensitive-marker',
        scope: 'https://www.googleapis.com/auth/drive.appdata',
      });
      assert.equal(blob.calls.filter((call) => call.operation === 'get').length, 2);
      assert.ok(network.requests.some((request) => request.url.pathname === '/drive/v3/files'));
      assert.equal(process.env.GOOGLE_DRIVE_SYNC_ENABLED, 'false');
      const savedBody = blob.getSavedBody();
      await assert.rejects(
        saveAuthorization('mock-oauth-code', state),
        /Google did not issue offline authorization/,
      );
      assert.equal(blob.calls.filter((call) => call.operation === 'put').length, 1);
      assert.equal(blob.getSavedBody(), savedBody);
    }));
  } finally {
    global.fetch = originalFetch;
  }
});

test('OAuth rejects missing private Blob configuration before exchanging the code', async () => {
  const network = makeOAuthFetch();
  const originalFetch = global.fetch;
  global.fetch = network.fetch;
  try {
    await withEnv(oauthTestEnvironment({
      VERCEL_OIDC_TOKEN: undefined,
      BLOB_STORE_ID: undefined,
      BLOB_READ_WRITE_TOKEN: undefined,
    }), async () => {
      const state = new URL(authorizationUrl()).searchParams.get('state');
      await assert.rejects(
        saveAuthorization('mock-oauth-code', state),
        { code: 'GOOGLE_BLOB_CONFIG_MISSING' },
      );
      assert.equal(network.requests.length, 0);
    });
  } finally {
    global.fetch = originalFetch;
  }
});

test('OAuth callback reports Blob write and verification stages without exposing secrets', async () => {
  const markers = [
    'mock-refresh-token-sensitive-marker',
    'fake-client-secret-marker',
    'fake-blob-error-marker',
  ];
  const logged = [];
  const originalError = console.error;
  const originalFetch = global.fetch;
  console.error = (...values) => logged.push(values.join(' '));
  const network = makeOAuthFetch();
  global.fetch = network.fetch;
  try {
    await withEnv(oauthTestEnvironment(), async () => {
      const state = new URL(authorizationUrl()).searchParams.get('state');
      const request = (code) => ({
        method: 'GET',
        url: '/api/google/oauth/callback?code=' + encodeURIComponent(code)
          + '&state=' + encodeURIComponent(state),
        headers: {},
      });

      const writeFailure = makeResponse();
      const writeFailureBlob = makeOAuthBlob({
        failWrite: 'fake-blob-error-marker',
        initialBody: 'previous-encrypted-authorization',
      });
      await withBlobSdk(writeFailureBlob, async () => {
        await googleOAuthCallback(request('write-failure-code'), writeFailure);
      });
      assert.equal(writeFailure.statusCode, 503);
      assert.match(writeFailure.body, /could not be written to private Blob storage/);
      assert.equal(writeFailureBlob.getSavedBody(), 'previous-encrypted-authorization');

      const verificationFailure = makeResponse();
      await withBlobSdk(makeOAuthBlob({ missReadAt: 1 }), async () => {
        await googleOAuthCallback(request('verify-failure-code'), verificationFailure);
      });
      assert.equal(verificationFailure.statusCode, 503);
      assert.match(verificationFailure.body, /could not be verified in private Blob storage/);

      const requestCountBeforeMissingConfig = network.requests.length;
      const missingConfiguration = makeResponse();
      await withEnv({
        VERCEL_OIDC_TOKEN: undefined,
        BLOB_STORE_ID: undefined,
        BLOB_READ_WRITE_TOKEN: undefined,
      }, async () => withBlobSdk(makeOAuthBlob(), async () => {
        await googleOAuthCallback(request('missing-config-code'), missingConfiguration);
      }));
      assert.equal(missingConfiguration.statusCode, 503);
      assert.match(missingConfiguration.body, /Private Blob storage is not configured/);
      assert.equal(network.requests.length, requestCountBeforeMissingConfig);

      const output = JSON.stringify({ logged, writeFailure: writeFailure.body, verificationFailure: verificationFailure.body });
      for (const marker of markers) assert.equal(output.includes(marker), false);
      assert.match(logged.join(' '), /GOOGLE_TOKEN_BLOB_WRITE_FAILED/);
      assert.match(logged.join(' '), /GOOGLE_TOKEN_BLOB_VERIFY_FAILED/);
    });
  } finally {
    console.error = originalError;
    global.fetch = originalFetch;
  }
});

test('OAuth rejects missing or malformed token encryption keys without writing to Blob', async () => {
  const blob = makeOAuthBlob();
  for (const [key, code] of [
    [undefined, 'GOOGLE_TOKEN_ENCRYPTION_KEY_MISSING'],
    [Buffer.alloc(16, 5).toString('base64'), 'GOOGLE_TOKEN_ENCRYPTION_KEY_INVALID'],
  ]) {
    await withEnv({
      GOOGLE_TOKEN_ENCRYPTION_KEY: key,
      BLOB_READ_WRITE_TOKEN: 'mock-blob-read-write-token',
    }, async () => withBlobSdk(blob, async () => {
      await assert.rejects(
        saveRefreshToken('mock-refresh-token', 'drive.appdata'),
        { code },
      );
      assert.equal(blob.calls.length, 0);
    }));
  }
});

test('OAuth callback reports token read and Drive access verification failures safely', async () => {
  const originalError = console.error;
  const originalFetch = global.fetch;
  console.error = () => {};
  try {
    await withEnv(oauthTestEnvironment(), async () => {
      const state = new URL(authorizationUrl()).searchParams.get('state');
      const request = {
        method: 'GET',
        url: '/api/google/oauth/callback?code=mock-code&state=' + encodeURIComponent(state),
        headers: {},
      };

      const readFailure = makeResponse();
      const readFailBlob = makeOAuthBlob({ failReadAt: 2, failReadMessage: 'private-token-canary' });
      global.fetch = makeOAuthFetch().fetch;
      await withBlobSdk(readFailBlob, async () => {
        await googleOAuthCallback(request, readFailure);
      });
      assert.equal(readFailure.statusCode, 503);
      assert.match(readFailure.body, /could not be read from private Blob storage/);
      assert.doesNotMatch(readFailure.body, /private-token-canary/);

      const driveFailure = makeResponse();
      global.fetch = makeOAuthFetch({ driveStatus: 403 }).fetch;
      await withBlobSdk(makeOAuthBlob(), async () => {
        await googleOAuthCallback(request, driveFailure);
      });
      assert.equal(driveFailure.statusCode, 503);
      assert.match(driveFailure.body, /Google Drive app-data access could not be verified/);
    });
  } finally {
    console.error = originalError;
    global.fetch = originalFetch;
  }
});

test('OAuth callback rejects missing parameters and invalid state without storage access', async () => {
  const blob = makeOAuthBlob();
  const network = makeOAuthFetch();
  const originalFetch = global.fetch;
  const originalError = console.error;
  global.fetch = network.fetch;
  console.error = () => {};
  try {
    await withEnv(oauthTestEnvironment(), async () => withBlobSdk(blob, async () => {
      for (const url of [
        '/api/google/oauth/callback',
        '/api/google/oauth/callback?error=access_denied',
        '/api/google/oauth/callback?code=mock-code',
        '/api/google/oauth/callback?code=mock-code&state=invalid',
      ]) {
        const response = makeResponse();
        await googleOAuthCallback({ method: 'GET', url, headers: {} }, response);
        assert.equal(response.statusCode, 400);
        assert.doesNotMatch(response.body, /mock-code|mock-client-secret/);
      }
      assert.equal(network.requests.length, 0);
      assert.equal(blob.calls.length, 0);
    }));
  } finally {
    global.fetch = originalFetch;
    console.error = originalError;
  }
});

test('Legacy Blob sync still writes and reads private records with Drive disabled', async () => {
  const objects = new Map();
  const calls = [];
  const legacySync = loadLegacyBlobSync({
    async list(options) {
      calls.push({ operation: 'list', options });
      return { blobs: [], hasMore: false };
    },
    async put(pathname, body, options) {
      calls.push({ operation: 'put', pathname, options });
      objects.set(pathname, String(body));
      return { pathname };
    },
    async get(pathname, options) {
      calls.push({ operation: 'get', pathname, options });
      if (!objects.has(pathname)) return null;
      return { statusCode: 200, stream: new Response(objects.get(pathname)).body };
    },
    async del() {},
  });
  const secret = 'mock-legacy-sync-key';
  const request = (method, url, headers, body) => ({
    method,
    url,
    headers,
    body,
    on(event, listener) {
      if (event === 'data') listener(Buffer.from(this.body || ''));
      if (event === 'end') listener();
    },
  });

  await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'false' }, async () => {
    const authorizeResponse = makeResponse();
    await legacySync(request('POST', '/api/sync?op=authorize', {
      origin: 'https://3a-mission.example',
      host: '3a-mission.example',
    }, 'key=' + encodeURIComponent(secret)), authorizeResponse);
    assert.equal(authorizeResponse.statusCode, 200);
    const cookie = authorizeResponse.headers['Set-Cookie'].split(';')[0];

    const writeResponse = makeResponse();
    await legacySync(request('POST', '/api/sync?op=put&name=manifest', {
      cookie,
    }, 'encrypted-legacy-record'), writeResponse);
    assert.equal(writeResponse.statusCode, 200);

    const readResponse = makeResponse();
    await legacySync(request('GET', '/api/sync?op=get&name=manifest', {
      cookie,
    }), readResponse);
    assert.equal(readResponse.statusCode, 200);
    assert.equal(readResponse.body, 'encrypted-legacy-record');
    assert.ok(calls.every((call) => !call.options || call.options.access === 'private'));
  });
});

test('Manifest lock serializes writers using Blob ETag conditions', async () => {
  const blob = makeConditionalBlobStore();
  await withBlobSdk(blob, async () => {
    let active = 0;
    let maximumActive = 0;
    const work = async () => {
      active++;
      maximumActive = Math.max(maximumActive, active);
      await new Promise((resolve) => setTimeout(resolve, 35));
      active--;
      return 'written';
    };
    const results = await Promise.all([withManifestLock(work), withManifestLock(work)]);
    assert.deepEqual(results, ['written', 'written']);
    assert.equal(maximumActive, 1);
  });
});

test('Drive File.version supports creation, polling, changed revisions, and stale-write rejection', async () => {
  await withDriveHarness(async ({ driveStore }) => {
    const created = await putFile('manifest', 'initial-body', { ifNoneMatch: '*' });
    assert.equal(created.etag, '"1"');

    const firstPoll = await getFile('manifest');
    const secondPoll = await getFile('manifest');
    assert.equal(firstPoll.body, 'initial-body');
    assert.equal(firstPoll.etag, created.etag);
    assert.equal(secondPoll.etag, firstPoll.etag);

    await assert.rejects(
      putFile('manifest', 'stale-body', { ifMatch: '"0"' }),
      (error) => error.status === 412,
    );
    const updated = await putFile('manifest', 'updated-body', { ifMatch: created.etag });
    assert.equal(updated.etag, '"2"');
    const updatedPoll = await getFile('manifest');
    assert.equal(updatedPoll.body, 'updated-body');
    assert.equal(updatedPoll.etag, updated.etag);

    const driveUpdates = driveStore.requests.filter((request) => (
      request.method === 'PATCH' && request.url.includes('/upload/drive/v3/files/')
    ));
    assert.equal(driveUpdates.length, 1);
    assert.equal(driveUpdates[0].ifMatch, undefined);
  });
});

test('Retry after a successful Drive write returns the current validator without writing again', async () => {
  await withDriveHarness(async ({ driveStore }) => {
    const created = await putFile('manifest', 'initial-body', { ifNoneMatch: '*' });
    const firstWrite = await putFile('manifest', 'committed-body', { ifMatch: created.etag });
    const updateCount = () => driveStore.requests.filter((request) => (
      request.method === 'PATCH' && request.url.includes('/upload/drive/v3/files/')
    )).length;
    const writesAfterCommit = updateCount();

    const retry = await putFile('manifest', 'committed-body', { ifMatch: created.etag });

    assert.deepEqual(retry, { etag: firstWrite.etag, unchanged: true });
    assert.equal(updateCount(), writesAfterCommit);
    assert.deepEqual(await getFile('manifest'), { body: 'committed-body', etag: firstWrite.etag });
  });
});

test('Retry with stale validator cannot overwrite newer Drive content', async () => {
  await withDriveHarness(async () => {
    const created = await putFile('manifest', 'initial-body', { ifNoneMatch: '*' });
    const newer = await putFile('manifest', 'newer-device-body', { ifMatch: created.etag });

    await assert.rejects(
      putFile('manifest', 'stale-retry-body', { ifMatch: created.etag }),
      (error) => error.status === 412,
    );
    const saved = await getFile('manifest');
    assert.equal(saved.body, 'newer-device-body');
    assert.equal(saved.etag, newer.etag);
  });
});

test('Google Sync returns the current ETag after an idempotent retry', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1, exp: Math.floor(Date.now() / 1000) + 60, sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const cookie = '__Host-3a_sync_session=' + payload + '.' + signature;

  await withDriveHarness(async () => withEnv({
    SYNC_KEY: secret,
    GOOGLE_DRIVE_SYNC_ENABLED: 'true',
  }, async () => {
    const sendPut = async (body, conditions) => {
      const req = {
        method: 'POST',
        url: '/api/sync?op=put&name=manifest',
        headers: Object.assign({
          cookie,
          'x-3a-sync-protocol': '3',
          origin: 'https://3a-mission.example',
          host: '3a-mission.example',
        }, conditions),
        body,
        on(event, listener) {
          if (event === 'data') listener(Buffer.from(this.body));
          if (event === 'end') listener();
        },
      };
      const res = makeResponse();
      await googleSync(req, res);
      return res;
    };

    const created = await sendPut('initial-body', { 'if-none-match': '*' });
    const committed = await sendPut('committed-body', { 'if-match': created.headers.ETag });
    const retry = await sendPut('committed-body', { 'if-match': created.headers.ETag });

    assert.equal(created.statusCode, 200);
    assert.equal(committed.statusCode, 200);
    assert.equal(retry.statusCode, 200);
    assert.equal(retry.headers.ETag, committed.headers.ETag);
    assert.equal(retry.body.unchanged, true);
  }));
});

test('Drive sync fails closed when metadata omits or corrupts File.version', async () => {
  await withDriveHarness(async ({ driveStore }) => {
    const file = driveStore.seed('manifest', 'current-body');
    for (const version of [undefined, 'not-a-version']) {
      file.version = version;
      await assert.rejects(
        getFile('manifest'),
        /valid revision validator; sync is paused to prevent overwrites/,
      );
    }
  });
});

test('Drive metadata API and network failures do not return a stale validator', async () => {
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('manifest', 'current-body');
    driveStore.failMetadataOnce('http');
    await assert.rejects(getFile('manifest'), /Google Drive could not read sync metadata/);
    driveStore.failMetadataOnce('network');
    await assert.rejects(getFile('manifest'), (error) => {
      assert.equal(error.code, 'GOOGLE_DRIVE_NETWORK_FAILED');
      assert.equal(error.message, 'Google Drive request could not be completed.');
      return true;
    });
  });
});

test('Concurrent Drive writers using one version cannot overwrite each other', async () => {
  await withDriveHarness(async ({ driveStore }) => {
    const created = await putFile('manifest', 'initial-body', { ifNoneMatch: '*' });
    const write = (body) => withManifestLock(() => putFile('manifest', body, { ifMatch: created.etag }));
    const results = await Promise.allSettled([write('device-a'), write('device-b')]);
    assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
    const rejected = results.find((result) => result.status === 'rejected');
    assert.equal(rejected.reason.status, 412);

    const saved = await getFile('manifest');
    assert.ok(['device-a', 'device-b'].includes(saved.body));
    assert.equal(saved.etag, '"2"');
    assert.equal(driveStore.files.size, 1);
  });
});

test('Deletion recovery can untrash an existing Drive chunk', async () => {
  const blob = makeConditionalBlobStore();
  const originalFetch = global.fetch;
  let restoredBody = null;
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.origin === 'https://oauth2.googleapis.com') {
      return new Response(JSON.stringify({ access_token: 'test-access-token', expires_in: 3600 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.pathname === '/drive/v3/files') {
      const trashed = url.searchParams.get('q').endsWith('trashed = true');
      return new Response(JSON.stringify({
        files: trashed
          ? [{ id: 'chunk-file', name: 'd/recovery0', trashed: true }]
          : [],
      }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.pathname === '/drive/v3/files/chunk-file' && options.method === 'PATCH') {
      restoredBody = JSON.parse(options.body);
      return new Response(JSON.stringify({ id: 'chunk-file' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    throw new Error('Unexpected mocked request: ' + url);
  };
  try {
    await withEnv({
      GOOGLE_CLIENT_ID: 'test-client-id',
      GOOGLE_CLIENT_SECRET: 'test-client-secret',
      GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 13).toString('base64'),
    }, async () => {
      blob.seed(
        '3a-sync-control/google-refresh-token.enc',
        encryptToken({ refresh_token: 'test-refresh-token', scope: 'drive.appdata' }),
      );
      await withBlobSdk(blob, async () => {
        assert.equal(await untrashFile('d/recovery0'), true);
        assert.deepEqual(restoredBody, { trashed: false });
      });
    });
  } finally {
    global.fetch = originalFetch;
  }
});

test('New recovery copies use a server UTC timestamp and retries preserve the original expiry', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 2, 3, 4, 5, 6);
  const retentionMs = 90 * 24 * 60 * 60 * 1000;
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('d/source123.0', 'encrypted-chunk');
    await assert.rejects(withDateNow(deletedAtMs, () => registerRecoveryCopy('d/source123', 2)),
      /source sync file is missing/);
    driveStore.seed('d/source123.1', 'encrypted-chunk-two');
    const first = await withDateNow(deletedAtMs + 30 * 24 * 60 * 60 * 1000,
      () => registerRecoveryCopy('d/source123', 2));
    const retry = await withDateNow(deletedAtMs + 60 * 24 * 60 * 60 * 1000,
      () => registerRecoveryCopy('d/source123', 2));
    assert.equal(first.id, 'deleted/source123');
    assert.equal(first.b, 'r/source123');
    assert.equal(first.deletedAt, new Date(deletedAtMs).toISOString());
    assert.equal(first.expiresAt, new Date(deletedAtMs + retentionMs).toISOString());
    assert.deepEqual(retry, first);
    assert.equal(Array.from(driveStore.files.values()).find((file) => file.name === 'r/source123.0').body, 'encrypted-chunk');
    assert.equal(Array.from(driveStore.files.values()).find((file) => file.name === 'r/source123.1').body, 'encrypted-chunk-two');
    await withDateNow(deletedAtMs + retentionMs, () => assert.rejects(
      registerRecoveryCopy('d/source123', 2),
      (error) => error.status === 410,
    ));
  });
});

test('Recovery remains restorable before the 90-day expiry', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/retained': {
          b: 'r/retained', n: 1, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/retained.0', 'encrypted-recovery');
    await withDateNow(deletedAtMs + 30 * 24 * 60 * 60 * 1000, async () => {
      assert.equal((await getRecoveryFile('r/retained.0')).body, 'encrypted-recovery');
      assert.deepEqual(await restoreRecoveryCopy('deleted/retained'), { restored: 1 });
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
    });
    assert.equal(Array.from(driveStore.files.values()).find((file) => file.name === 'r/retained.0').trashed, false);
  });
});

test('Recovery remains restorable immediately before the 90-day expiry', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/lastday': {
          b: 'r/lastday', n: 1, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/lastday.0', 'last-day-recovery');
    await withDateNow(Date.parse(expiresAt) - 1, async () => {
      assert.deepEqual(await restoreRecoveryCopy('deleted/lastday'), { restored: 1 });
    });
  });
});

test('At expiry recovery cannot be restored and only its dedicated files are permanently purged', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ blob, driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/expired': {
          b: 'r/expired', n: 1, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/expired.0', 'expired-copy');
    driveStore.seed('d/active.0', 'active-record');
    driveStore.seed('manifest', 'active-manifest');
    await withDateNow(Date.parse(expiresAt), async () => {
      await assert.rejects(restoreRecoveryCopy('deleted/expired'), (error) => error.status === 410);
      await assert.rejects(getRecoveryFile('r/expired.0'), (error) => error.status === 410);
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 1, failed: 0 });
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
    });
    assert.equal(Array.from(driveStore.files.values()).some((file) => file.name === 'r/expired.0'), false);
    assert.equal(Array.from(driveStore.files.values()).find((file) => file.name === 'd/active.0').body, 'active-record');
    assert.equal(Array.from(driveStore.files.values()).find((file) => file.name === 'manifest').body, 'active-manifest');
    assert.equal(blob.calls.every((call) => call.pathname === '3a-sync-control/global-manifest-lock'), true);
    assert.deepEqual(driveStore.deletedNames, ['r/expired.0']);
    assert.equal(driveStore.listedSpaces.every((space) => space === 'appDataFolder'), true);
    assert.equal(driveStore.requests.some((request) => request.url.includes('3a-sync/')), false);
  });
});

test('Invalid or missing recovery timestamps never trigger permanent deletion', async () => {
  const validDate = '2026-01-01T00:00:00.000Z';
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/missing': { b: 'r/missing', n: 1, state: 'ready' },
        'deleted/invalid': { b: 'r/invalid', n: 1, deletedAt: 'not-a-date', expiresAt: validDate, state: 'ready' },
        'deleted/mismatch': { b: 'r/mismatch', n: 1, deletedAt: validDate, expiresAt: '2026-03-31T00:00:00.000Z', state: 'ready' },
      },
    }));
    driveStore.seed('r/missing.0', 'one');
    driveStore.seed('r/invalid.0', 'two');
    driveStore.seed('r/mismatch.0', 'three');
    await withDateNow(Date.UTC(2027, 0, 1), async () => {
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
    });
    assert.equal(driveStore.requests.filter((request) => request.method === 'DELETE').length, 0);
    assert.equal(Array.from(driveStore.files.values()).filter((file) => file.name.startsWith('r/')).length, 3);
  });
});

test('Manually cleared recovery copies retain their expiry and are purged after 90 days', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/cleared': {
          b: 'r/cleared', n: 1, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/cleared.0', 'manual-clear');
    await closeRecoveryCopy('deleted/cleared');
    await assert.rejects(restoreRecoveryCopy('deleted/cleared'), (error) => error.status === 409);
    await withDateNow(Date.parse(expiresAt) - 1, async () => {
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
    });
    await withDateNow(Date.parse(expiresAt), async () => {
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 1, failed: 0 });
    });
    assert.equal(Array.from(driveStore.files.values()).some((file) => file.name === 'r/cleared.0'), false);
  });
});

test('Partial permanent cleanup failures are retried idempotently', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/partial': {
          b: 'r/partial', n: 2, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/partial.0', 'first');
    driveStore.seed('r/partial.1', 'second');
    driveStore.failDeleteOnce('r/partial.1');
    await withDateNow(Date.parse(expiresAt), async () => {
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 1 });
      assert.equal(Array.from(driveStore.files.values()).some((file) => file.name === 'r/partial.0'), false);
      assert.equal(Array.from(driveStore.files.values()).some((file) => file.name === 'r/partial.1'), true);
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 1, failed: 0 });
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
    });
    assert.equal(Array.from(driveStore.files.values()).some((file) => file.name.startsWith('r/partial.')), false);
  });
});

test('Large expired recovery copies advance through bounded cleanup batches', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/batched': {
          b: 'r/batched', n: 101, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    for (let index = 0; index < 101; index++) driveStore.seed('r/batched.' + index, 'chunk-' + index);
    await withDateNow(Date.parse(expiresAt), async () => {
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 0, failed: 0 });
      assert.equal(Array.from(driveStore.files.values()).filter((file) => file.name.startsWith('r/batched.')).length, 1);
      assert.deepEqual(await cleanupExpiredRecoveryCopies(), { purged: 1, failed: 0 });
    });
    assert.equal(Array.from(driveStore.files.values()).some((file) => file.name.startsWith('r/batched.')), false);
  });
});

test('Concurrent cleanup and sync writes serialize without corrupting the manifest', async () => {
  const deletedAtMs = Date.UTC(2026, 0, 1);
  const expiresAt = new Date(deletedAtMs + 90 * 24 * 60 * 60 * 1000).toISOString();
  await withDriveHarness(async ({ driveStore }) => {
    driveStore.seed('recovery-retention', JSON.stringify({
      v: 1,
      items: {
        'deleted/concurrent': {
          b: 'r/concurrent', n: 1, deletedAt: new Date(deletedAtMs).toISOString(),
          expiresAt, state: 'ready',
        },
      },
    }));
    driveStore.seed('r/concurrent.0', 'expired');
    driveStore.seed('manifest', 'before');
    await withDateNow(Date.parse(expiresAt), async () => {
      const current = await getFile('manifest');
      const [cleanup] = await Promise.all([
        cleanupExpiredRecoveryCopies(),
        withManifestLock(() => putFile('manifest', 'after', { ifMatch: current.etag })),
      ]);
      assert.deepEqual(cleanup, { purged: 1, failed: 0 });
      assert.equal((await getFile('manifest')).body, 'after');
      assert.equal(Array.from(driveStore.files.values()).some((file) => file.name === 'r/concurrent.0'), false);
    });
  });
});

test('Recovery untrash endpoint requires an authorized same-origin POST', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    exp: Math.floor(Date.now() / 1000) + 60,
    sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const originalUntrash = require('../api/_lib/googleDrive').untrashFile;
  const restored = [];
  require('../api/_lib/googleDrive').untrashFile = async (name) => {
    restored.push(name);
    return true;
  };
  try {
    await withEnv({
      SYNC_KEY: secret,
      GOOGLE_DRIVE_SYNC_ENABLED: 'true',
      GOOGLE_CLIENT_ID: 'test-client-id',
      GOOGLE_CLIENT_SECRET: 'test-client-secret',
      GOOGLE_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 14).toString('base64'),
    }, async () => {
      const req = {
        method: 'POST',
        url: '/api/sync?op=untrash',
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
          origin: 'https://3a-mission.example',
          host: '3a-mission.example',
        },
        body: JSON.stringify(['d/recovery0']),
        on(event, listener) {
          if (event === 'data') listener(Buffer.from(this.body));
          if (event === 'end') listener();
        },
      };
      const res = makeResponse();
      await googleSync(req, res);
      assert.equal(res.statusCode, 200);
      assert.deepEqual(res.body, { ok: true, restored: 1 });
      assert.deepEqual(restored, ['d/recovery0']);
    });
  } finally {
    require('../api/_lib/googleDrive').untrashFile = originalUntrash;
  }
});

test('Recovery lifecycle endpoints stay behind the sync session and same-origin check', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1, exp: Math.floor(Date.now() / 1000) + 60, sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const drive = require('../api/_lib/googleDrive');
  const originals = {
    registerRecoveryCopy: drive.registerRecoveryCopy,
    restoreRecoveryCopy: drive.restoreRecoveryCopy,
    closeRecoveryCopy: drive.closeRecoveryCopy,
  };
  const calls = [];
  drive.registerRecoveryCopy = async (sourceBase, n) => {
    calls.push(['register', sourceBase, n]);
    return {
      id: 'deleted/source123',
      b: 'r/source123',
      n,
      deletedAt: '2026-01-01T00:00:00.000Z',
      expiresAt: '2026-04-01T00:00:00.000Z',
    };
  };
  drive.restoreRecoveryCopy = async (id) => {
    calls.push(['restore', id]);
    return { restored: 1 };
  };
  drive.closeRecoveryCopy = async (id) => {
    calls.push(['close', id]);
    return true;
  };
  try {
    await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
      const request = (op, body, origin) => ({
        method: 'POST',
        url: '/api/sync?op=' + op,
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
          origin: origin || 'https://3a-mission.example',
          host: '3a-mission.example',
        },
        body: JSON.stringify(body),
        on(event, listener) {
          if (event === 'data') listener(Buffer.from(this.body));
          if (event === 'end') listener();
        },
      });
      let res = makeResponse();
      await googleSync(request('register-recovery', { sourceBase: 'd/source123', n: 1 }), res);
      assert.equal(res.statusCode, 200);
      assert.equal(res.body.id, 'deleted/source123');

      res = makeResponse();
      await googleSync(request('restore-recovery', { id: 'deleted/source123' }), res);
      assert.deepEqual(res.body, { restored: 1 });

      res = makeResponse();
      await googleSync(request('close-recovery', { id: 'deleted/source123' }), res);
      assert.deepEqual(res.body, { ok: true });

      res = makeResponse();
      await googleSync(request('restore-recovery', { id: 'deleted/source123' }, 'https://attacker.example'), res);
      assert.equal(res.statusCode, 403);
      assert.equal(calls.length, 3);
    });
  } finally {
    drive.registerRecoveryCopy = originals.registerRecoveryCopy;
    drive.restoreRecoveryCopy = originals.restoreRecoveryCopy;
    drive.closeRecoveryCopy = originals.closeRecoveryCopy;
  }
});

test('Best-effort cleanup failures do not fail cleanup or ordinary sync requests', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1, exp: Math.floor(Date.now() / 1000) + 60, sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const drive = require('../api/_lib/googleDrive');
  const originalCleanup = drive.cleanupExpiredRecoveryCopies;
  const originalGetFile = drive.getFile;
  const originalConsoleError = console.error;
  drive.cleanupExpiredRecoveryCopies = async () => { throw new Error('test cleanup failure'); };
  drive.getFile = async () => ({ body: 'manifest-body', etag: 'manifest-etag' });
  console.error = () => {};
  try {
    await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
      const cleanupReq = {
        method: 'POST',
        url: '/api/sync?op=cleanup-recovery',
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
          origin: 'https://3a-mission.example',
          host: '3a-mission.example',
        },
        body: '{}',
        on(event, listener) {
          if (event === 'data') listener(Buffer.from(this.body));
          if (event === 'end') listener();
        },
      };
      const res = makeResponse();
      await googleSync(cleanupReq, res);
      assert.equal(res.statusCode, 200);
      assert.deepEqual(res.body, { ok: true });

      const syncRes = makeResponse();
      await googleSync({
        method: 'GET',
        url: '/api/sync?op=get&name=manifest',
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
        },
      }, syncRes);
      assert.equal(syncRes.statusCode, 200);
      assert.equal(syncRes.body, 'manifest-body');
    });
  } finally {
    drive.cleanupExpiredRecoveryCopies = originalCleanup;
    drive.getFile = originalGetFile;
    console.error = originalConsoleError;
  }
});

test('Drive sync rejects requests without the shared-key session before accessing Drive', async () => {
  await withEnv({ SYNC_KEY: 'test-sync-key', GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
    const req = {
      method: 'GET',
      url: '/api/sync?op=get&name=manifest',
      headers: { 'x-3a-sync-protocol': '3' },
    };
    const res = makeResponse();
    await googleSync(req, res);
    assert.equal(res.statusCode, 401);
    assert.equal(res.body.error, 'Sync authorization required.');
    assert.equal(res.body.code, 'SYNC_AUTH_REQUIRED');
    assert.equal(res.headers['X-3A-Sync-Request-Id'], res.body.requestId);
    assert.match(res.body.requestId, /^[a-f0-9]{32}$/);
  });
});

test('Google sync failures return correlation details and log no request data or raw errors', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1, exp: Math.floor(Date.now() / 1000) + 60, sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const drive = require('../api/_lib/googleDrive');
  const originalGetFile = drive.getFile;
  const originalConsoleError = console.error;
  const logs = [];
  drive.getFile = async () => { throw new Error('secret-token and private-payload'); };
  console.error = (...args) => logs.push(args.join(' '));
  try {
    await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
      const req = {
        method: 'GET',
        url: '/api/sync?op=get&name=manifest',
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
        },
      };
      const res = makeResponse();
      await googleSync(req, res);

      assert.equal(res.statusCode, 503);
      assert.equal(res.body.code, 'GOOGLE_DRIVE_READ_FAILED');
      assert.equal(res.headers['X-3A-Sync-Request-Id'], res.body.requestId);
      assert.doesNotMatch(JSON.stringify(res.body), /secret-token|private-payload/);
      assert.equal(logs.length, 1);
      const record = JSON.parse(logs[0]);
      assert.deepEqual({
        event: record.event,
        requestId: record.requestId,
        operation: record.operation,
        stage: record.stage,
        code: record.code,
        httpStatus: record.httpStatus,
      }, {
        event: 'google_sync_failure',
        requestId: res.body.requestId,
        operation: 'get',
        stage: 'drive_read',
        code: 'GOOGLE_DRIVE_READ_FAILED',
        httpStatus: 503,
      });
      assert.ok(Number.isFinite(Date.parse(record.timestamp)));
      assert.doesNotMatch(logs.join(' '), /secret-token|private-payload/);
    });
  } finally {
    drive.getFile = originalGetFile;
    console.error = originalConsoleError;
  }
});

test('Google sync route holds the shared lock for every Drive PUT', async () => {
  const drive = require('../api/_lib/googleDrive');
  const originalPutFile = drive.putFile;
  const originalWithManifestLock = drive.withManifestLock;
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    exp: Math.floor(Date.now() / 1000) + 60,
    sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  let insideLock = false;
  let lockCalls = 0;
  let putWasLocked = false;
  drive.withManifestLock = async (work) => {
    lockCalls++;
    insideLock = true;
    try { return await work(); } finally { insideLock = false; }
  };
  drive.putFile = async () => {
    putWasLocked = insideLock;
    return { etag: '"1"', unchanged: false };
  };
  try {
    await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
      const req = {
        method: 'POST',
        url: '/api/sync?op=put&name=d%2Frecord.0',
        headers: {
          cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
          'x-3a-sync-protocol': '3',
          'if-none-match': '*',
          origin: 'https://3a-mission.example',
          host: '3a-mission.example',
        },
        body: 'encrypted-record',
        on(event, listener) {
          if (event === 'data') listener(Buffer.from(this.body));
          if (event === 'end') listener();
        },
      };
      const res = makeResponse();
      await googleSync(req, res);
      assert.equal(res.statusCode, 200);
      assert.equal(res.headers.ETag, '"1"');
      assert.equal(lockCalls, 1);
      assert.equal(putWasLocked, true);
    });
  } finally {
    drive.putFile = originalPutFile;
    drive.withManifestLock = originalWithManifestLock;
  }
});

test('Legacy Blob reads stay disabled unless migration is explicitly enabled', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    exp: Math.floor(Date.now() / 1000) + 60,
    sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  await withEnv({
    SYNC_KEY: secret,
    GOOGLE_DRIVE_SYNC_ENABLED: 'true',
    GOOGLE_DRIVE_MIGRATION_ENABLED: undefined,
  }, async () => {
    const req = {
      method: 'GET',
      url: '/api/sync?op=legacyget&name=manifest',
      headers: {
        cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
        'x-3a-sync-protocol': '3',
      },
    };
    const res = makeResponse();
    await googleSync(req, res);
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.error, 'Legacy data import is not enabled.');
  });
});

test('Unversioned clients cannot access Drive data after cutover', async () => {
  const secret = 'test-sync-key';
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    exp: Math.floor(Date.now() / 1000) + 60,
    sid: 'test-session',
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  await withEnv({ SYNC_KEY: secret, GOOGLE_DRIVE_SYNC_ENABLED: 'true' }, async () => {
    const req = {
      method: 'GET',
      url: '/api/sync?op=get&name=manifest',
      headers: {
        cookie: '__Host-3a_sync_session=' + payload + '.' + signature,
        'x-3a-sync-protocol': '2',
      },
    };
    const res = makeResponse();
    await googleSync(req, res);
    assert.equal(res.statusCode, 426);
    assert.match(res.body.error, /Update or reload/);
  });
});

test('Scheduled recovery cleanup requires Vercel cron authorization and is safe to repeat', async () => {
  const drive = require('../api/_lib/googleDrive');
  const originalCleanup = drive.cleanupExpiredRecoveryCopies;
  const cleanupResults = [];
  drive.cleanupExpiredRecoveryCopies = async () => {
    cleanupResults.push(true);
    return { purged: 1, failed: 0 };
  };
  const secret = 'test-cron-secret-value-with-at-least-32-bytes';
  const request = (authorization, schedule) => ({
    method: 'GET',
    headers: {
      authorization,
      'x-vercel-cron-schedule': schedule,
    },
  });

  try {
    await withEnv({
      CRON_SECRET: secret,
      GOOGLE_DRIVE_SYNC_ENABLED: 'true',
    }, async () => {
      const unauthorized = makeResponse();
      await scheduledRecoveryCleanup(request('Bearer wrong-secret', '0 3 * * *'), unauthorized);
      assert.equal(unauthorized.statusCode, 401);

      const wrongSchedule = makeResponse();
      await scheduledRecoveryCleanup(request('Bearer ' + secret, '0 4 * * *'), wrongSchedule);
      assert.equal(wrongSchedule.statusCode, 403);

      const first = makeResponse();
      await scheduledRecoveryCleanup(request('Bearer ' + secret, '0 3 * * *'), first);
      assert.equal(first.statusCode, 200);
      assert.deepEqual(first.body, { ok: true, purged: 1 });

      const repeated = makeResponse();
      await scheduledRecoveryCleanup(request('Bearer ' + secret, '0 3 * * *'), repeated);
      assert.equal(repeated.statusCode, 200);
      assert.deepEqual(repeated.body, { ok: true, purged: 1 });
      assert.equal(cleanupResults.length, 2);
      assert.equal(first.headers['Cache-Control'], 'no-store');

      const wrongMethod = makeResponse();
      await scheduledRecoveryCleanup({ method: 'POST', headers: {} }, wrongMethod);
      assert.equal(wrongMethod.statusCode, 405);
      assert.equal(wrongMethod.headers.Allow, 'GET');

      const failedCleanup = makeResponse();
      drive.cleanupExpiredRecoveryCopies = async () => ({ purged: 0, failed: 1 });
      await scheduledRecoveryCleanup(request('Bearer ' + secret, '0 3 * * *'), failedCleanup);
      assert.equal(failedCleanup.statusCode, 503);
      assert.doesNotMatch(JSON.stringify(failedCleanup.body), /secret/i);
    });

    await withEnv({
      CRON_SECRET: undefined,
      GOOGLE_DRIVE_SYNC_ENABLED: 'true',
    }, async () => {
      const unconfigured = makeResponse();
      await scheduledRecoveryCleanup(request(undefined, '0 3 * * *'), unconfigured);
      assert.equal(unconfigured.statusCode, 503);
    });
  } finally {
    drive.cleanupExpiredRecoveryCopies = originalCleanup;
  }
});

test('Direct Google sync route remains disabled when feature flag is off', async () => {
  await withEnv({ GOOGLE_DRIVE_SYNC_ENABLED: undefined }, async () => {
    const res = makeResponse();
    await googleSync({ method: 'GET', url: '/api/google-sync?op=ping', headers: {} }, res);
    assert.equal(res.statusCode, 404);
  });
});

test('IndexedDB deletion is cancelled when its offline queue cannot be persisted', async () => {
  const html = fs.readFileSync(require.resolve('../index.html'), 'utf8');
  const match = /<script id="cloud-sync">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, 'cloud-sync script exists');

  const values = new Map();
  const failedWrites = new Set(['__3a_sync_dirty']);
  class Storage {
    get length() { return values.size; }
    key(index) { return Array.from(values.keys())[index] || null; }
    getItem(key) { return values.has(key) ? values.get(key) : null; }
    setItem(key, value) {
      if (failedWrites.has(String(key))) throw new Error('quota exceeded');
      values.set(String(key), String(value));
    }
    removeItem(key) { values.delete(String(key)); }
    clear() { values.clear(); }
  }
  let nativeDeletes = 0;
  class IDBObjectStore {
    constructor() {
      this.name = 'p';
      this.keyPath = 'id';
      this.transaction = { db: { name: 'photos3a' } };
    }
    put() { return {}; }
    add() { return {}; }
    delete() { nativeDeletes++; return {}; }
    clear() { nativeDeletes++; return {}; }
  }
  const listeners = [];
  const window = {
    top: null,
    addEventListener() {},
    dispatchEvent(event) { listeners.push(event); },
  };
  window.top = window;
  const sandbox = {
    Storage,
    localStorage: new Storage(),
    IDBObjectStore,
    document: {
      documentElement: { classList: { contains: () => false } },
      body: null,
      addEventListener() {},
    },
    location: {
      protocol: 'https:',
      href: 'https://3a-mission.example/',
      hash: '',
      pathname: '/',
      search: '',
    },
    history: { replaceState() {} },
    window,
    CustomEvent: class CustomEvent { constructor(type, options) { this.type = type; this.detail = options.detail; } },
    fetch: async () => ({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({ configured: false }),
    }),
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
  };
  vm.runInNewContext(match[1], sandbox);

  assert.throws(
    () => new IDBObjectStore().delete('photo-id'),
    /local sync queue could not be saved/i,
  );
  assert.equal(nativeDeletes, 0);
  assert.ok(listeners.some((event) => event.detail && event.detail.state === 'error'));
});

test('Cloud sync prompts for authorization before blocking on Drive readiness', async () => {
  const html = fs.readFileSync(require.resolve('../index.html'), 'utf8');
  const match = /<script id="cloud-sync">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, 'cloud-sync script exists');

  const values = new Map();
  class Storage {
    get length() { return values.size; }
    key(index) { return Array.from(values.keys())[index] || null; }
    getItem(key) { return values.has(key) ? values.get(key) : null; }
    setItem(key, value) { values.set(String(key), String(value)); }
    removeItem(key) { values.delete(String(key)); }
    clear() { values.clear(); }
  }
  class IDBObjectStore {
    put() { return {}; }
    add() { return {}; }
    delete() { return {}; }
    clear() { return {}; }
  }
  let promptRoot = null;
  const createElement = () => ({
    className: '',
    id: '',
    innerHTML: '',
    appendChild() {},
    focus() {},
    remove() {},
    querySelector(selector) {
      return selector === '#csIn' ? { value: '', focus() {} } : null;
    },
  });
  const document = {
    documentElement: { classList: { contains: () => false } },
    body: { appendChild(element) { if (element.id === 'csRoot') promptRoot = element; } },
    head: { appendChild() {} },
    getElementById() { return null; },
    createElement,
    addEventListener() {},
  };
  const window = {
    addEventListener() {},
    dispatchEvent() {},
  };
  window.top = window;
  const requests = [];
  const sandbox = {
    Storage,
    localStorage: new Storage(),
    IDBObjectStore,
    document,
    location: {
      protocol: 'https:',
      href: 'https://3a-mission.example/',
      hash: '',
      pathname: '/',
      search: '',
    },
    history: { replaceState() {} },
    window,
    CustomEvent: class CustomEvent { constructor(type, options) { this.type = type; this.detail = options.detail; } },
    fetch: async (url) => {
      requests.push(String(url));
      return {
        ok: true,
        headers: { get: () => 'application/json' },
        json: async () => ({
          configured: false,
          auth: false,
          driveConfigured: true,
          driveReady: false,
          driveErrorCode: 'GOOGLE_TOKEN_BLOB_READ_FAILED',
        }),
      };
    },
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
  };

  vm.runInNewContext(match[1], sandbox);
  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.equal(requests.length, 1);
  assert.match(requests[0], /op=ping/);
  assert.ok(promptRoot);
  const promptMarkup = promptRoot.innerHTML;
  assert.match(promptMarkup, /<h2>Sync key<\/h2>/);
  assert.match(promptMarkup, /type="password"/);
  assert.equal(sandbox.window.__cloud.isOn(), false);
});

test('Cloud sync surfaces validated server diagnostic codes and request references', () => {
  const html = fs.readFileSync(require.resolve('../index.html'), 'utf8');
  const match = /<script id="cloud-sync">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, 'cloud-sync script exists');
  assert.match(match[1], /data\.code==='string'&&\/\^\[A-Z0-9_\]\{1,64\}\$/);
  assert.match(match[1], /data\.requestId==='string'&&\/\^\[a-f0-9\]\{32\}\$/);
  assert.match(match[1], /function diagnosticSuffix\(code,requestId\)/);
  assert.match(match[1], /diagnosticSuffix\(e&&e\.code,e&&e\.requestId\)/);
  assert.match(match[1], /if\(op==='put'&&r\.headers\.get\('etag'\)\)apiEtags\[o\.name\]=r\.headers\.get\('etag'\)/);
});
