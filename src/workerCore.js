const SMTP_HOST = 'smtp.gmail.com';
const SMTP_PORT = 465;
const MAX_RECIPIENTS_PER_BATCH = 10;
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const EMAIL_PATTERN = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, x-session-token'
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders
    }
  });
}

function normalizeAppPassword(password) {
  return typeof password === 'string' ? password.replace(/\s+/g, '') : '';
}

function sanitizeHeaderValue(value) {
  return String(value ?? '').replace(/[\r\n\0]+/g, ' ').trim();
}

function isValidEmail(email) {
  return typeof email === 'string' && EMAIL_PATTERN.test(email.trim());
}

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function plainTextToHtml(text) {
  const normalized = String(text ?? '').replace(/\r\n/g, '\n').trim();
  if (!normalized) return '<p></p>';
  const paragraphs = normalized.split(/\n{2,}/).map((para) => {
    const lines = escapeHtml(para).replace(/\n/g, '<br>');
    return `<p style="margin:0 0 12px 0;line-height:1.5;">${lines}</p>`;
  });
  return `<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#1e293b;">${paragraphs.join('')}</div>`;
}

function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(String(str));
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function constantTimeStringEqual(a, b) {
  const bytesA = new TextEncoder().encode(String(a ?? ''));
  const bytesB = new TextEncoder().encode(String(b ?? ''));
  if (bytesA.length !== bytesB.length) return false;
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function createWorkerToken(secret) {
  const payloadBytes = new TextEncoder().encode(
    JSON.stringify({ exp: Date.now() + TOKEN_TTL_MS, nonce: crypto.randomUUID() })
  );
  const payloadB64 = toBase64Url(payloadBytes);
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payloadB64));
  const sigB64 = toBase64Url(new Uint8Array(sigBuf));
  return `${payloadB64}.${sigB64}`;
}

async function verifyWorkerToken(token, secret) {
  if (typeof token !== 'string' || !token.includes('.')) return false;
  const [payloadB64, sigB64] = token.split('.');
  if (!payloadB64 || !sigB64) return false;
  try {
    const key = await importHmacKey(secret);
    const sigBytes = fromBase64Url(sigB64);
    const valid = await crypto.subtle.verify('HMAC', key, sigBytes, new TextEncoder().encode(payloadB64));
    if (!valid) return false;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
    return typeof payload.exp === 'number' && payload.exp > Date.now();
  } catch {
    return false;
  }
}

async function verifyTurnstile(token, ip, secret) {
  if (!secret) return { ok: false, message: 'Turnstile secret key not configured on Worker' };
  if (!token) return { ok: false, message: 'Please complete the spam protection check.' };

  const formData = new FormData();
  formData.append('secret', secret);
  formData.append('response', token);
  if (ip) formData.append('remoteip', ip);

  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: formData
  });
  const data = await res.json();
  return data.success
    ? { ok: true }
    : { ok: false, message: 'Spam protection verification failed.' };
}

function dotStuff(text) {
  return String(text ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => (line.startsWith('.') ? `.${line}` : line))
    .join('\r\n');
}

function buildRfc5322Message({ email, senderName, to, subject, messageBody, replyTo, listUnsubscribe, attachments }) {
  const safeEmail = sanitizeHeaderValue(email);
  const safeSender = sanitizeHeaderValue(senderName).replace(/"/g, "'");
  const safeSubject = sanitizeHeaderValue(subject);
  const safeTo = sanitizeHeaderValue(to);
  const domain = safeEmail.includes('@') ? safeEmail.split('@')[1] : 'gmail.com';
  const messageId = `<${crypto.randomUUID()}@${domain}>`;
  const date = new Date().toUTCString();
  const altBoundary = `----=_Alt_${crypto.randomUUID()}`;
  const mixBoundary = `----=_Mix_${crypto.randomUUID()}`;

  const headers = [
    `From: ${safeSender ? `"${safeSender}" <${safeEmail}>` : safeEmail}`,
    `To: ${safeTo}`,
    `Subject: ${safeSubject}`,
    `Date: ${date}`,
    `Message-ID: ${messageId}`,
    `MIME-Version: 1.0`
  ];

  if (replyTo && isValidEmail(replyTo)) {
    headers.push(`Reply-To: ${sanitizeHeaderValue(replyTo)}`);
  }
  if (listUnsubscribe) {
    const cleanUnsub = sanitizeHeaderValue(listUnsubscribe);
    if (cleanUnsub) headers.push(`List-Unsubscribe: ${cleanUnsub}`);
  }

  const altPart = [
    `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
    '',
    `--${altBoundary}`,
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    dotStuff(messageBody),
    `--${altBoundary}`,
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    dotStuff(plainTextToHtml(messageBody)),
    `--${altBoundary}--`
  ];

  if (Array.isArray(attachments) && attachments.length > 0) {
    const lines = [
      ...headers,
      `Content-Type: multipart/mixed; boundary="${mixBoundary}"`,
      '',
      `--${mixBoundary}`,
      ...altPart
    ];

    for (const att of attachments) {
      const safeName = sanitizeHeaderValue(att.filename || 'attachment').replace(/"/g, "'");
      const safeType = sanitizeHeaderValue(att.contentType || 'application/octet-stream');
      const chunked = String(att.content || '').match(/.{1,76}/g)?.join('\r\n') || '';
      lines.push(
        `--${mixBoundary}`,
        `Content-Type: ${safeType}; name="${safeName}"`,
        'Content-Transfer-Encoding: base64',
        `Content-Disposition: attachment; filename="${safeName}"`,
        '',
        chunked
      );
    }

    lines.push(`--${mixBoundary}--`, '');
    return lines.join('\r\n');
  }

  return [...headers, ...altPart, ''].join('\r\n');
}

class WorkerSmtpClient {
  constructor(socket) {
    this.socket = socket;
    this.writer = socket.writable.getWriter();
    this.reader = socket.readable.getReader();
    this.decoder = new TextDecoder();
    this.encoder = new TextEncoder();
    this.buffer = '';
  }

  async readResponse() {
    let full = '';
    while (true) {
      const idx = this.buffer.indexOf('\n');
      if (idx !== -1) {
        const line = this.buffer.slice(0, idx + 1);
        this.buffer = this.buffer.slice(idx + 1);
        full += line;
        if (line.length >= 4 && line[3] === ' ') {
          return full.trim();
        }
      } else {
        const { value, done } = await this.reader.read();
        if (value) this.buffer += this.decoder.decode(value, { stream: true });
        if (done) return full.trim();
      }
    }
  }

  async command(cmd, expectedPrefix) {
    await this.writer.write(this.encoder.encode(`${cmd}\r\n`));
    const res = await this.readResponse();
    if (expectedPrefix && !res.startsWith(expectedPrefix)) {
      throw new Error(res || `Unexpected SMTP response to ${cmd}`);
    }
    return res;
  }

  async connectAndAuth(email, appPassword) {
    const greeting = await this.readResponse();
    if (!greeting.startsWith('220')) {
      throw new Error(greeting || 'SMTP server rejected connection');
    }
    await this.command('EHLO securemail', '250');
    await this.command('AUTH LOGIN', '334');
    await this.command(toBase64Utf8(sanitizeHeaderValue(email)), '334');
    await this.command(toBase64Utf8(normalizeAppPassword(appPassword)), '235');
  }

  async sendMessage({ email, senderName, to, subject, messageBody, replyTo, listUnsubscribe, attachments }) {
    try {
      await this.command(`MAIL FROM:<${sanitizeHeaderValue(email)}>`, '250');
      await this.command(`RCPT TO:<${sanitizeHeaderValue(to)}>`, '250');
      await this.command('DATA', '354');

      const raw = buildRfc5322Message({
        email,
        senderName,
        to,
        subject,
        messageBody,
        replyTo,
        listUnsubscribe,
        attachments
      });

      await this.writer.write(this.encoder.encode(`${raw}\r\n.\r\n`));
      const dataRes = await this.readResponse();
      if (!dataRes.startsWith('250')) {
        throw new Error(dataRes || 'SMTP DATA rejected');
      }
      return { success: true };
    } catch (err) {
      try {
        await this.command('RSET');
      } catch {
        // Ignore reset failures
      }
      return { success: false, error: err.message };
    }
  }

  async close() {
    try {
      await this.command('QUIT');
    } catch {
      // Ignore quit failures
    }
    try {
      await this.socket.close?.();
    } catch {
      // Ignore close failures
    }
  }
}

export async function handleWorkerFetch(request, env = {}, connectFn) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  const url = new URL(request.url);
  const sitePassword = env.SITE_PASSWORD || 'changeme';
  const sessionSecret = env.SESSION_SECRET || `smc:${sitePassword}`;
  const turnstileEnabled = env.TURNSTILE_ENABLED === 'true';
  const turnstileSiteKey = env.TURNSTILE_SITE_KEY || '1x00000000000000000000AA';
  const turnstileSecretKey = env.TURNSTILE_SECRET_KEY || '';
  const smtpHost = env.SMTP_HOST || SMTP_HOST;
  const smtpPort = Number(env.SMTP_PORT || SMTP_PORT);
  const secureTransport = env.SMTP_SECURE_TRANSPORT || 'on';
  const delayMs = Number(env.SMTP_RATE_DELAY_MS ?? 300);

  try {
    if (url.pathname === '/api/health' && request.method === 'GET') {
      return jsonResponse({ ok: true, runtime: 'cloudflare-worker' });
    }

    if (url.pathname === '/api/config' && request.method === 'GET') {
      return jsonResponse({
        turnstileEnabled,
        turnstileSiteKey: turnstileEnabled ? turnstileSiteKey : null
      });
    }

    if (url.pathname === '/api/auth' && request.method === 'POST') {
      const { password } = await request.json().catch(() => ({}));
      if (!password) {
        return jsonResponse({ success: false, message: 'Password required' }, 400);
      }
      if (constantTimeStringEqual(password, sitePassword)) {
        const token = await createWorkerToken(sessionSecret);
        return jsonResponse({ success: true, message: 'Access granted', token });
      }
      return jsonResponse({ success: false, message: 'Incorrect password' }, 401);
    }

    if (url.pathname.startsWith('/api/')) {
      const token = request.headers.get('x-session-token');
      if (!(await verifyWorkerToken(token, sessionSecret))) {
        return jsonResponse({ success: false, message: 'Unauthorized. Please unlock the console first.' }, 401);
      }
    }

    if (url.pathname === '/api/verify' && request.method === 'POST') {
      const { email, appPassword, cfToken } = await request.json().catch(() => ({}));
      const ip = request.headers.get('CF-Connecting-IP');

      if (!email || !isValidEmail(email) || !normalizeAppPassword(appPassword)) {
        return jsonResponse({ success: false, message: 'Valid Gmail address and App Password are required.' }, 400);
      }

      if (turnstileEnabled) {
        const check = await verifyTurnstile(cfToken, ip, turnstileSecretKey);
        if (!check.ok) return jsonResponse({ success: false, message: check.message }, 401);
      }

      const socket = connectFn({ hostname: smtpHost, port: smtpPort }, { secureTransport });
      const client = new WorkerSmtpClient(socket);
      try {
        await client.connectAndAuth(email, appPassword);
        return jsonResponse({ success: true, message: 'SMTP verified successfully' });
      } catch (err) {
        return jsonResponse({ success: false, message: err.message }, 401);
      } finally {
        await client.close();
      }
    }

    if (url.pathname === '/api/send-batch' && request.method === 'POST') {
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
      } = await request.json().catch(() => ({}));
      const ip = request.headers.get('CF-Connecting-IP');

      if (!email || !isValidEmail(email) || !normalizeAppPassword(appPassword) || !Array.isArray(recipients) || recipients.length === 0) {
        return jsonResponse({ success: false, message: 'Missing required fields.' }, 400);
      }

      if (recipients.length > MAX_RECIPIENTS_PER_BATCH) {
        return jsonResponse({ success: false, message: `Batch too large. Max ${MAX_RECIPIENTS_PER_BATCH} recipients per batch.` }, 400);
      }

      const attBytes = Array.isArray(attachments)
        ? attachments.reduce((s, a) => s + Math.floor((String(a?.content || '').length * 3) / 4), 0)
        : 0;
      if (attBytes > MAX_ATTACHMENT_BYTES) {
        return jsonResponse({ success: false, message: 'Total attachments exceed the 25MB Gmail limit.' }, 400);
      }

      if (turnstileEnabled) {
        const check = await verifyTurnstile(cfToken, ip, turnstileSecretKey);
        if (!check.ok) return jsonResponse({ success: false, message: check.message }, 401);
      }

      const socket = connectFn({ hostname: smtpHost, port: smtpPort }, { secureTransport });
      const client = new WorkerSmtpClient(socket);
      let sent = 0;
      let failed = 0;
      const details = [];

      try {
        await client.connectAndAuth(email, appPassword);
        for (let i = 0; i < recipients.length; i++) {
          const to = recipients[i];
          if (!isValidEmail(to)) {
            failed++;
            details.push({ recipient: to, success: false, error: 'Invalid email format' });
            continue;
          }
          const res = await client.sendMessage({
            email,
            senderName,
            to,
            subject,
            messageBody,
            replyTo,
            listUnsubscribe,
            attachments
          });
          if (res.success) {
            sent++;
            details.push({ recipient: to, success: true });
          } else {
            failed++;
            details.push({ recipient: to, success: false, error: res.error });
          }
          if (i < recipients.length - 1 && delayMs > 0) {
            await new Promise((r) => setTimeout(r, delayMs));
          }
        }
        return jsonResponse({
          success: true,
          stopped: false,
          results: { sent, failed, details }
        });
      } catch (err) {
        return jsonResponse({ success: false, message: err.message }, 500);
      } finally {
        await client.close();
      }
    }

    if (url.pathname === '/api/stop' && request.method === 'POST') {
      return jsonResponse({ success: true, message: 'Stop signal recorded.' });
    }

    if (env.ASSETS && typeof env.ASSETS.fetch === 'function') {
      return env.ASSETS.fetch(request);
    }

    return new Response('Not found', { status: 404, headers: corsHeaders });
  } catch (err) {
    return jsonResponse({ success: false, message: err.message || 'Worker error' }, 500);
  }
}
