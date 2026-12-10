'use strict';

const crypto = require('crypto');
const {
  assertRefreshTokenStorageConfigured,
  checkDriveAccess,
  saveRefreshToken,
} = require('./googleDrive');
const SCOPE = 'https://www.googleapis.com/auth/drive.appdata';
const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';

function setupSecret() {
  const value = process.env.GOOGLE_OAUTH_SETUP_SECRET;
  if (!value || value.length < 32) throw new Error('Google OAuth setup is not configured.');
  return value;
}

function base64url(value) {
  return Buffer.from(value).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function constantTimeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function authorizationUrl() {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const redirectUri = process.env.GOOGLE_REDIRECT_URI;
  if (!clientId || !clientSecret || !redirectUri) throw new Error('Google OAuth is not configured.');
  const parsed = new URL(redirectUri);
  if (parsed.protocol !== 'https:' || parsed.hostname !== '3a-mission.vercel.app'
    || parsed.pathname !== '/api/google/oauth/callback' || parsed.search || parsed.hash) {
    throw new Error('Google OAuth callback configuration is invalid.');
  }

  const payload = base64url(JSON.stringify({
    v: 1,
    exp: Date.now() + 10 * 60 * 1000,
    nonce: crypto.randomBytes(24).toString('base64url'),
  }));
  const signature = base64url(crypto.createHmac('sha256', setupSecret()).update(payload).digest());
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    state: payload + '.' + signature,
  });
  return AUTH_ENDPOINT + '?' + params.toString();
}

function verifyState(value) {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  if (parts.length !== 2) return false;
  const expected = base64url(crypto.createHmac('sha256', setupSecret()).update(parts[0]).digest());
  if (!constantTimeEqual(parts[1], expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    return payload.v === 1 && Number.isSafeInteger(payload.exp) && payload.exp > Date.now()
      && typeof payload.nonce === 'string' && payload.nonce.length >= 32;
  } catch (_) {
    return false;
  }
}

async function exchangeCode(code) {
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: process.env.GOOGLE_CLIENT_ID,
      client_secret: process.env.GOOGLE_CLIENT_SECRET,
      redirect_uri: process.env.GOOGLE_REDIRECT_URI,
      grant_type: 'authorization_code',
    }),
    cache: 'no-store',
  });
  const token = await response.json().catch(() => ({}));
  if (!response.ok || typeof token.refresh_token !== 'string' || !token.refresh_token) {
    throw new Error('Google did not issue offline authorization. Reauthorize the central account.');
  }
  if (typeof token.scope !== 'string' || !token.scope.split(/\s+/).includes(SCOPE)) {
    throw new Error('The central account did not grant the required Drive app-data scope.');
  }
  return token;
}

async function saveAuthorization(code, state) {
  if (!verifyState(state)) throw new Error('Google OAuth state is invalid or expired.');
  assertRefreshTokenStorageConfigured();
  const token = await exchangeCode(code);
  await saveRefreshToken(token.refresh_token, token.scope);
  await checkDriveAccess();
}

module.exports = {
  authorizationUrl,
  saveAuthorization,
  setupSecret,
  verifyState,
};
