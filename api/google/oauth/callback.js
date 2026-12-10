'use strict';

const { saveAuthorization } = require('../../_lib/googleOauth');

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
    console.error('Central Google authorization failed.');
    const message = error && /^(Google|Central Google|Stored Google)/.test(error.message || '')
      ? error.message
      : 'Central Google authorization could not be saved. Check server-side storage configuration.';
    finish(res, 503, message);
  }
};
