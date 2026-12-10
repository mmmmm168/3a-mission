'use strict';

const crypto = require('crypto');
const drive = require('../_lib/googleDrive');

const CRON_SCHEDULE = '0 3 * * *';
const MIN_SECRET_BYTES = 32;

function hasValidAuthorization(req, secret) {
  const authorization = req.headers && req.headers.authorization;
  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES
    || typeof authorization !== 'string' || !authorization.startsWith('Bearer ')) {
    return false;
  }

  const supplied = Buffer.from(authorization.slice('Bearer '.length), 'utf8');
  const expected = Buffer.from(secret, 'utf8');
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

module.exports = async function recoveryCleanup(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }
  if (process.env.GOOGLE_DRIVE_SYNC_ENABLED !== 'true') {
    res.status(404).json({ error: 'Scheduled cleanup is not enabled.' });
    return;
  }

  if (!hasValidAuthorization(req, process.env.CRON_SECRET)) {
    const secret = process.env.CRON_SECRET;
    if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES) {
      res.status(503).json({ error: 'Scheduled cleanup is not configured.' });
      return;
    }
    res.status(401).json({ error: 'Unauthorized.' });
    return;
  }

  if (!req.headers || req.headers['x-vercel-cron-schedule'] !== CRON_SCHEDULE) {
    res.status(403).json({ error: 'Invalid scheduled request.' });
    return;
  }

  try {
    const result = await drive.cleanupExpiredRecoveryCopies();
    if (!result || !Number.isSafeInteger(result.purged) || result.purged < 0
      || !Number.isSafeInteger(result.failed) || result.failed < 0 || result.failed > 0) {
      res.status(503).json({ error: 'Scheduled cleanup failed; a later run can retry.' });
      return;
    }
    res.status(200).json({ ok: true, purged: result.purged });
  } catch (_) {
    console.error('Scheduled Drive recovery cleanup failed.');
    res.status(503).json({ error: 'Scheduled cleanup failed; a later run can retry.' });
  }
};
