'use strict';

const { saveAuthorization } = require('../../_lib/googleOauth');

const STORAGE_ERRORS = {
  GOOGLE_BLOB_CONFIG_MISSING: 'Private Blob storage is not configured for this deployment.',
  GOOGLE_TOKEN_ENCRYPTION_KEY_MISSING: 'The Google token encryption key is not configured.',
  GOOGLE_TOKEN_ENCRYPTION_KEY_INVALID: 'The Google token encryption key must decode to 32 bytes.',
  GOOGLE_TOKEN_BLOB_WRITE_FAILED: 'The encrypted authorization token could not be written to private Blob storage.',
  GOOGLE_TOKEN_BLOB_VERIFY_FAILED: 'The encrypted authorization token was written but could not be verified in private Blob storage.',
  GOOGLE_TOKEN_BLOB_READ_FAILED: 'The encrypted authorization token could not be read from private Blob storage.',
  GOOGLE_TOKEN_BLOB_MISSING: 'The encrypted authorization token is missing from private Blob storage.',
};

function finish(res, status, message) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'");
  res.status(status).send('<!doctype html><meta charset="utf-8"><title>3A Mission Drive setup</title>'
    + '<main><h1>3A Mission Drive setup</h1><p>' + message + '</p></main>');
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    finish(res, 405, 'Method not allowed.');
    return;
  }
  const query = new URL(req.url, 'https://3a-mission-1.vercel.app').searchParams;
  if (query.has('error')) {
    finish(res, 400, 'Google authorization was not completed. No credential was stored.');
    return;
  }
  const code = query.get('code');
  const state = query.get('state');
  if (!code || !state) {
    finish(res, 400, 'The Google callback is missing required authorization data.');
    return;
  }
  try {
    await saveAuthorization(code, state);
    finish(res, 200, 'Central Google Drive authorization was saved securely on the server. You may close this page.');
  } catch (error) {
    const code = error && error.code;
    const storageMessage = typeof code === 'string'
      && Object.prototype.hasOwnProperty.call(STORAGE_ERRORS, code)
      ? STORAGE_ERRORS[code]
      : '';
    const invalidState = error && error.message === 'Google OAuth state is invalid or expired.';
    console.error('Central Google authorization failed ('
      + (storageMessage ? code : invalidState ? 'GOOGLE_OAUTH_STATE_INVALID' : 'unclassified') + ').');
    if (invalidState) {
      finish(res, 400, 'Google authorization state is invalid or expired. Restart authorization.');
      return;
    }
    if (storageMessage) {
      finish(res, 503, storageMessage);
      return;
    }
    const message = error && /^(Google|Central Google|Stored Google)/.test(error.message || '')
      ? error.message
      : 'Central Google authorization could not be saved. Check server-side storage configuration.';
    finish(res, 503, message);
  }
};
