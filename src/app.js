import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cors from 'cors';
import {
  createSmtpTransporter,
  isValidEmail,
  normalizeAppPassword,
  sendBatch
} from './mailer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MAX_RECIPIENTS_PER_BATCH = 10;
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

function constantTimeMatch(input, expected) {
  const a = Buffer.from(String(input ?? ''), 'utf8');
  const b = Buffer.from(String(expected ?? ''), 'utf8');
  if (a.length !== b.length) {
    crypto.timingSafeEqual(b, b);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

export function createSessionToken(secret, ttlMs = TOKEN_TTL_MS) {
  const payload = Buffer.from(
    JSON.stringify({ exp: Date.now() + ttlMs, nonce: crypto.randomBytes(8).toString('hex') }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySessionToken(token, secret) {
  if (typeof token !== 'string' || !token.includes('.')) return false;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;

  const expectedSig = crypto.createHmac('sha256', String(secret)).update(payload).digest('base64url');
  if (!constantTimeMatch(sig, expectedSig)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

async function verifyTurnstileToken({ token, remoteIp, secret }) {
  if (!secret) return { ok: false, message: 'Turnstile secret key not configured on server' };
  if (!token) return { ok: false, message: 'Please complete the spam protection check.' };

  const formData = new FormData();
  formData.append('secret', secret);
  formData.append('response', token);
  if (remoteIp) formData.append('remoteip', remoteIp);

  const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: formData
  });
  const data = await response.json();
  return data.success
    ? { ok: true }
    : { ok: false, message: 'Spam protection verification failed.' };
}

function calculateAttachmentBytes(attachments) {
  if (!Array.isArray(attachments)) return 0;
  return attachments.reduce((sum, att) => {
    const b64 = String(att?.content ?? '');
    return sum + Math.floor((b64.length * 3) / 4);
  }, 0);
}

export function createApp(options = {}) {
  const sitePassword = options.sitePassword ?? process.env.SITE_PASSWORD ?? 'changeme';
  const sessionSecret = options.sessionSecret ?? process.env.SESSION_SECRET ?? `smc:${sitePassword}`;
  const smtpDefaults = options.smtpDefaults ?? {};
  const rateDelayMs = options.rateDelayMs ?? Number(process.env.SMTP_RATE_DELAY_MS ?? 300);
  const turnstileEnabled = options.turnstileEnabled ?? (process.env.TURNSTILE_ENABLED === 'true');
  const turnstileSiteKey = options.turnstileSiteKey ?? process.env.TURNSTILE_SITE_KEY ?? '1x00000000000000000000AA';
  const turnstileSecretKey = options.turnstileSecretKey ?? process.env.TURNSTILE_SECRET_KEY ?? '';
  const publicDir = options.publicDir ?? DEFAULT_PUBLIC_DIR;

  const app = express();
  const activeBatchStops = new Map();

  app.use(cors());
  app.use(express.json({ limit: '50mb' }));
  app.use(express.static(publicDir));

  function requireSession(req, res, next) {
    const token = req.get('x-session-token');
    if (!verifySessionToken(token, sessionSecret)) {
      return res.status(401).json({ success: false, message: 'Unauthorized. Please unlock the console first.' });
    }
    req.sessionToken = token;
    next();
  }

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, runtime: 'node-express' });
  });

  app.get('/api/config', (_req, res) => {
    res.json({
      turnstileEnabled,
      turnstileSiteKey: turnstileEnabled ? turnstileSiteKey : null
    });
  });

  app.post('/api/auth', (req, res) => {
    const { password } = req.body || {};
    if (!password) {
      return res.status(400).json({ success: false, message: 'Password required' });
    }

    if (constantTimeMatch(password, sitePassword)) {
      const token = createSessionToken(sessionSecret);
      return res.json({ success: true, message: 'Access granted', token });
    }

    return res.status(401).json({ success: false, message: 'Incorrect password' });
  });

  app.post('/api/verify', requireSession, async (req, res) => {
    const { email, appPassword, cfToken } = req.body || {};

    if (!email || !isValidEmail(email) || !normalizeAppPassword(appPassword)) {
      return res.status(400).json({
        success: false,
        message: 'Valid Gmail address and App Password are required.'
      });
    }

    if (turnstileEnabled) {
      try {
        const check = await verifyTurnstileToken({
          token: cfToken,
          remoteIp: req.ip,
          secret: turnstileSecretKey
        });
        if (!check.ok) {
          return res.status(401).json({ success: false, message: check.message });
        }
      } catch (err) {
        return res.status(502).json({ success: false, message: `Turnstile check error: ${err.message}` });
      }
    }

    const transporter = createSmtpTransporter({
      ...smtpDefaults,
      email,
      appPassword
    });

    try {
      await transporter.verify();
      return res.json({ success: true, message: 'SMTP verified successfully' });
    } catch (error) {
      return res.status(401).json({ success: false, message: error.message });
    } finally {
      if (typeof transporter.close === 'function') {
        transporter.close();
      }
    }
  });

  app.post('/api/send-batch', requireSession, async (req, res) => {
    const {
      email,
      appPassword,
      senderName,
      subject,
      messageBody,
      recipients,
      replyTo,
      listUnsubscribe,
      attachments,
      cfToken
    } = req.body || {};

    if (!email || !isValidEmail(email) || !normalizeAppPassword(appPassword) || !Array.isArray(recipients) || recipients.length === 0) {
      return res.status(400).json({ success: false, message: 'Missing required fields.' });
    }

    if (recipients.length > MAX_RECIPIENTS_PER_BATCH) {
      return res.status(400).json({
        success: false,
        message: `Batch too large. Max ${MAX_RECIPIENTS_PER_BATCH} recipients per batch.`
      });
    }

    if (calculateAttachmentBytes(attachments) > MAX_ATTACHMENT_BYTES) {
      return res.status(400).json({
        success: false,
        message: 'Total attachments exceed the 25MB Gmail limit.'
      });
    }

    if (turnstileEnabled) {
      try {
        const check = await verifyTurnstileToken({
          token: cfToken,
          remoteIp: req.ip,
          secret: turnstileSecretKey
        });
        if (!check.ok) {
          return res.status(401).json({ success: false, message: check.message });
        }
      } catch (err) {
        return res.status(502).json({ success: false, message: `Turnstile check error: ${err.message}` });
      }
    }

    const sessionToken = req.sessionToken;
    activeBatchStops.set(sessionToken, false);

    const transporter = createSmtpTransporter({
      ...smtpDefaults,
      email,
      appPassword
    });

    try {
      const results = await sendBatch({
        transporter,
        email,
        senderName,
        subject,
        messageBody,
        recipients,
        replyTo,
        listUnsubscribe,
        attachments,
        delayMs: rateDelayMs,
        shouldStop: () => activeBatchStops.get(sessionToken) === true
      });

      return res.json({
        success: true,
        stopped: results.stopped,
        results: {
          sent: results.sent,
          failed: results.failed,
          details: results.details
        }
      });
    } catch (error) {
      return res.status(500).json({ success: false, message: error.message });
    } finally {
      activeBatchStops.delete(sessionToken);
    }
  });

  app.post('/api/stop', requireSession, (req, res) => {
    activeBatchStops.set(req.sessionToken, true);
    res.json({ success: true, message: 'Stop signal recorded for active batch.' });
  });

  // Return JSON for API errors (e.g., malformed JSON payloads) instead of HTML error pages
  app.use('/api', (err, _req, res, _next) => {
    const status = err.status || 500;
    res.status(status).json({ success: false, message: err.message || 'Server error' });
  });

  return app;
}
