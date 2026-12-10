'use strict';

const crypto = require('crypto');
const { authorizationUrl, setupSecret } = require('../../_lib/googleOauth');

const attempts = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_ATTEMPTS = 5;

function allowAttempt(req) {
  const ip = String(req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  const now = Date.now();
  const previous = attempts.get(ip);
  if (!previous || now - previous.start >= WINDOW_MS) {
    attempts.set(ip, { start: now, count: 1 });
    return true;
  }
  if (previous.count >= MAX_ATTEMPTS) return false;
  previous.count++;
  return true;
}

function authorized(req) {
  const expected = Buffer.from(setupSecret());
  const header = String(req.headers.authorization || '');
  const supplied = Buffer.from(header.startsWith('Bearer ') ? header.slice(7) : '');
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

module.exports = (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.method !== 'GET') {
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }
  try {
    if (!allowAttempt(req)) {
      res.status(429).json({ error: 'Too many setup attempts. Try again later.' });
      return;
    }
    if (!authorized(req)) {
      res.status(401).json({ error: 'Google OAuth setup authorization required.' });
      return;
    }
    res.setHeader('Location', authorizationUrl());
    res.statusCode = 302;
    res.end();
  } catch (error) {
    res.status(503).json({ error: error.message || 'Google OAuth setup is unavailable.' });
  }
};
