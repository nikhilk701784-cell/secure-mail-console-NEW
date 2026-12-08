import crypto from 'node:crypto';
import nodemailer from 'nodemailer';

const EMAIL_PATTERN = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

/**
 * Normalizes a Gmail App Password by stripping whitespace that Google displays
 * in 4-character groups (e.g. "abcd efgh ijkl mnop").
 */
export function normalizeAppPassword(password) {
  return typeof password === 'string' ? password.replace(/\s+/g, '') : '';
}

/**
 * Strips CR, LF, and NUL bytes from header fields to prevent SMTP header injection.
 */
export function sanitizeHeaderValue(value) {
  return String(value ?? '').replace(/[\r\n\0]+/g, ' ').trim();
}

/**
 * Escapes HTML special characters so plain-text bodies render safely in HTML parts.
 */
export function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Converts a plain-text message body into clean HTML paragraphs for multipart/alternative.
 */
export function plainTextToHtml(text) {
  const normalized = String(text ?? '').replace(/\r\n/g, '\n').trim();
  if (!normalized) return '<p></p>';
  const paragraphs = normalized.split(/\n{2,}/).map((para) => {
    const lines = escapeHtml(para).replace(/\n/g, '<br>');
    return `<p style="margin:0 0 12px 0;line-height:1.5;">${lines}</p>`;
  });
  return `<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#1e293b;">${paragraphs.join('')}</div>`;
}

export function isValidEmail(email) {
  return typeof email === 'string' && EMAIL_PATTERN.test(email.trim());
}

/**
 * Extracts, normalizes, validates, and deduplicates email addresses from freeform text or an array.
 */
export function parseRecipients(input) {
  const rawList = Array.isArray(input)
    ? input
    : String(input ?? '').match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];

  const seen = new Set();
  const valid = [];

  for (const item of rawList) {
    const cleaned = String(item).trim().toLowerCase();
    if (cleaned && isValidEmail(cleaned) && !seen.has(cleaned)) {
      seen.add(cleaned);
      valid.push(cleaned);
    }
  }
  return valid;
}

/**
 * Creates a Nodemailer SMTP transporter configured with single-connection Keep-Alive
 * reuse and bounded connect/send timeouts, inspired by xhit/go-simple-mail.
 */
export function createSmtpTransporter({
  email,
  appPassword,
  host = process.env.SMTP_HOST || 'smtp.gmail.com',
  port = Number(process.env.SMTP_PORT || 587),
  secure = process.env.SMTP_SECURE === 'true',
  requireTLS,
  rejectUnauthorized = true,
  connectTimeoutMs = 10_000,
  sendTimeoutMs = 15_000,
  maxMessages = 100
}) {
  const cleanUser = sanitizeHeaderValue(email);
  const cleanPass = normalizeAppPassword(appPassword);

  const transportConfig = {
    host,
    port,
    secure,
    requireTLS: requireTLS ?? !secure,
    pool: true,
    maxConnections: 1,
    maxMessages,
    connectionTimeout: connectTimeoutMs,
    greetingTimeout: connectTimeoutMs,
    socketTimeout: sendTimeoutMs,
    tls: {
      rejectUnauthorized,
      servername: host
    }
  };

  if (cleanUser || cleanPass) {
    transportConfig.auth = {
      user: cleanUser,
      pass: cleanPass
    };
  }

  return nodemailer.createTransport(transportConfig);
}

/**
 * Builds an RFC-compliant multipart/alternative email payload with optional attachments.
 */
export function buildMailOptions({
  email,
  senderName,
  to,
  subject,
  messageBody,
  replyTo,
  listUnsubscribe,
  attachments
}) {
  const safeEmail = sanitizeHeaderValue(email);
  const safeSender = sanitizeHeaderValue(senderName).replace(/"/g, "'");
  const safeSubject = sanitizeHeaderValue(subject);
  const safeTo = sanitizeHeaderValue(to);
  const domain = safeEmail.includes('@') ? safeEmail.split('@')[1] : 'localhost';

  const mailOptions = {
    from: safeSender ? `"${safeSender}" <${safeEmail}>` : safeEmail,
    to: safeTo,
    subject: safeSubject,
    text: String(messageBody ?? ''),
    html: plainTextToHtml(messageBody),
    messageId: `<${crypto.randomUUID()}@${domain}>`
  };

  if (replyTo && isValidEmail(replyTo)) {
    mailOptions.replyTo = sanitizeHeaderValue(replyTo);
  }

  if (listUnsubscribe) {
    const cleanUnsub = sanitizeHeaderValue(listUnsubscribe);
    if (cleanUnsub) {
      mailOptions.headers = {
        'List-Unsubscribe': cleanUnsub
      };
    }
  }

  if (Array.isArray(attachments) && attachments.length > 0) {
    mailOptions.attachments = attachments.map((att) => ({
      filename: sanitizeHeaderValue(att.filename || 'attachment'),
      content: Buffer.from(att.content, 'base64'),
      contentType: sanitizeHeaderValue(att.contentType || 'application/octet-stream')
    }));
  }

  return mailOptions;
}

function sleep(ms) {
  return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
}

/**
 * Sends a batch sequentially over a single Keep-Alive SMTP pool connection with pacing
 * and clean cooperative cancellation.
 */
export async function sendBatch({
  transporter,
  email,
  senderName,
  subject,
  messageBody,
  recipients,
  replyTo,
  listUnsubscribe,
  attachments,
  delayMs = 300,
  shouldStop = () => false
}) {
  let sent = 0;
  let failed = 0;
  let stopped = false;
  const details = [];

  try {
    for (let i = 0; i < recipients.length; i++) {
      if (shouldStop()) {
        stopped = true;
        break;
      }

      const recipient = recipients[i];
      if (!isValidEmail(recipient)) {
        failed++;
        details.push({ recipient, success: false, error: 'Invalid email format' });
        continue;
      }

      const mailOptions = buildMailOptions({
        email,
        senderName,
        to: recipient,
        subject,
        messageBody,
        replyTo,
        listUnsubscribe,
        attachments
      });

      try {
        const info = await transporter.sendMail(mailOptions);
        sent++;
        details.push({ recipient, success: true, messageId: info.messageId });
      } catch (err) {
        failed++;
        details.push({ recipient, success: false, error: err.message });
      }

      if (i < recipients.length - 1 && !shouldStop()) {
        await sleep(delayMs);
      }
    }
  } finally {
    if (typeof transporter.close === 'function') {
      transporter.close();
    }
  }

  return { sent, failed, stopped, details };
}
