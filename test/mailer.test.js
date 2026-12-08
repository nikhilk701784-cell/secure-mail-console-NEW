import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {
  buildMailOptions,
  createSmtpTransporter,
  escapeHtml,
  isValidEmail,
  normalizeAppPassword,
  parseRecipients,
  plainTextToHtml,
  sanitizeHeaderValue,
  sendBatch
} from '../src/mailer.js';

/**
 * Minimal in-process RFC 5321 SMTP server for testing Keep-Alive connection reuse,
 * AUTH verification, and captured MIME messages without touching external servers.
 */
function startMockSmtpServer({ expectedUser = 'sender@gmail.com', expectedPass = 'abcdefghijklmnop' } = {}) {
  const receivedMessages = [];
  let connectionCount = 0;

  const server = net.createServer((socket) => {
    connectionCount++;
    let buffer = '';
    let state = 'CMD';
    let currentMsg = { mailFrom: '', rcptTo: [], data: '' };
    let dataBuffer = '';

    socket.write('220 localhost ESMTP MockSMTP\r\n');

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');

      while (true) {
        if (state === 'DATA') {
          const endIdx = buffer.indexOf('\r\n.\r\n');
          if (endIdx === -1) break;
          dataBuffer += buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          currentMsg.data = dataBuffer;
          receivedMessages.push(currentMsg);
          currentMsg = { mailFrom: '', rcptTo: [], data: '' };
          dataBuffer = '';
          state = 'CMD';
          socket.write('250 2.0.0 OK queued\r\n');
          continue;
        }

        const lineEnd = buffer.indexOf('\r\n');
        if (lineEnd === -1) break;
        const line = buffer.slice(0, lineEnd);
        buffer = buffer.slice(lineEnd + 2);
        const upper = line.toUpperCase();

        if (state === 'AUTH_LOGIN_USER') {
          state = 'AUTH_LOGIN_PASS';
          socket.write('334 UGFzc3dvcmQ6\r\n');
        } else if (state === 'AUTH_LOGIN_PASS') {
          const pass = Buffer.from(line, 'base64').toString('utf8');
          state = 'CMD';
          if (pass === expectedPass) {
            socket.write('235 2.7.0 Authentication successful\r\n');
          } else {
            socket.write('535 5.7.8 Username and Password not accepted\r\n');
          }
        } else if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
          socket.write('250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n');
        } else if (upper.startsWith('AUTH PLAIN ')) {
          const decoded = Buffer.from(line.slice(11).trim(), 'base64').toString('utf8');
          const parts = decoded.split('\0');
          const user = parts[1];
          const pass = parts[2];
          if (user === expectedUser && pass === expectedPass) {
            socket.write('235 2.7.0 Authentication successful\r\n');
          } else {
            socket.write('535 5.7.8 Username and Password not accepted\r\n');
          }
        } else if (upper === 'AUTH LOGIN') {
          state = 'AUTH_LOGIN_USER';
          socket.write('334 VXNlcm5hbWU6\r\n');
        } else if (upper.startsWith('MAIL FROM:')) {
          currentMsg.mailFrom = line.slice(10).trim();
          socket.write('250 2.1.0 OK\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          const rcpt = line.slice(8).trim();
          if (rcpt.includes('fail@')) {
            socket.write('550 5.1.1 Recipient address rejected\r\n');
          } else {
            currentMsg.rcptTo.push(rcpt);
            socket.write('250 2.1.5 OK\r\n');
          }
        } else if (upper === 'DATA') {
          state = 'DATA';
          socket.write('354 Start mail input; end with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'RSET') {
          currentMsg = { mailFrom: '', rcptTo: [], data: '' };
          socket.write('250 2.0.0 OK\r\n');
        } else if (upper === 'NOOP') {
          socket.write('250 2.0.0 OK\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 2.0.0 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 OK\r\n');
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        receivedMessages,
        getConnectionCount: () => connectionCount,
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

test('normalizeAppPassword strips spaces from 16-char Gmail format', () => {
  assert.equal(normalizeAppPassword('abcd efgh ijkl mnop'), 'abcdefghijklmnop');
  assert.equal(normalizeAppPassword('  xy12 34ab  '), 'xy1234ab');
});

test('sanitizeHeaderValue strips CRLF and NUL bytes', () => {
  assert.equal(sanitizeHeaderValue('Hello\r\nBcc: evil@attacker.com'), 'Hello Bcc: evil@attacker.com');
  assert.equal(sanitizeHeaderValue('John\0Doe\n'), 'John Doe');
});

test('escapeHtml and plainTextToHtml safely encode user content', () => {
  assert.equal(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
  const html = plainTextToHtml('Hello <b>World</b>\nLine 2\n\nPara 2');
  assert.match(html, /&lt;b&gt;World&lt;\/b&gt;<br>Line 2/);
  assert.match(html, /Para 2/);
});

test('parseRecipients extracts, deduplicates, lowercases, and validates addresses', () => {
  const input = 'Alice@Example.com, bob@test.org\nalice@example.com\ninvalid-email\nCAROL@MAIL.CO';
  assert.deepEqual(parseRecipients(input), [
    'alice@example.com',
    'bob@test.org',
    'carol@mail.co'
  ]);
  assert.equal(isValidEmail('user+tag@gmail.com'), true);
  assert.equal(isValidEmail('bad@@example.com'), false);
});

test('buildMailOptions generates multipart text+html, messageId, and attachments', () => {
  const opts = buildMailOptions({
    email: 'sender@gmail.com',
    senderName: 'Test Sender\r\nInjected',
    to: 'user@example.com',
    subject: 'Welcome',
    messageBody: 'Hi there!',
    listUnsubscribe: '<mailto:unsub@example.com>',
    attachments: [{ filename: 'note.txt', content: Buffer.from('hello').toString('base64'), contentType: 'text/plain' }]
  });

  assert.equal(opts.from, '"Test Sender Injected" <sender@gmail.com>');
  assert.equal(opts.text, 'Hi there!');
  assert.match(opts.html, /Hi there!/);
  assert.match(opts.messageId, /@gmail\.com>$/);
  assert.equal(opts.headers['List-Unsubscribe'], '<mailto:unsub@example.com>');
  assert.equal(opts.attachments.length, 1);
  assert.equal(opts.attachments[0].content.toString('utf8'), 'hello');
});

test('sendBatch reuses single Keep-Alive SMTP connection and recovers from RCPT error & stop', async () => {
  const smtp = await startMockSmtpServer();

  try {
    // 1. Verify single Keep-Alive connection reuse across multiple valid sends
    const pooledTransporter = createSmtpTransporter({
      email: 'sender@gmail.com',
      appPassword: 'abcd efgh ijkl mnop',
      host: '127.0.0.1',
      port: smtp.port,
      secure: false,
      requireTLS: false
    });

    const cleanResult = await sendBatch({
      transporter: pooledTransporter,
      email: 'sender@gmail.com',
      senderName: 'Demo',
      subject: 'Keep-Alive Reuse',
      messageBody: 'Hello from pooled batch!',
      recipients: ['one@example.com', 'two@example.com', 'three@example.com'],
      delayMs: 5
    });

    assert.equal(cleanResult.sent, 3);
    assert.equal(cleanResult.failed, 0);
    assert.equal(smtp.getConnectionCount(), 1, 'Expected exactly 1 pooled SMTP connection for 3 emails');
    assert.match(smtp.receivedMessages[0].data, /Content-Type: multipart\/alternative/);
    assert.match(smtp.receivedMessages[0].data, /Hello from pooled batch!/);

    // 2. Verify recovery when one recipient fails (550)
    const transporter = createSmtpTransporter({
      email: 'sender@gmail.com',
      appPassword: 'abcd efgh ijkl mnop',
      host: '127.0.0.1',
      port: smtp.port,
      secure: false,
      requireTLS: false
    });

    await transporter.verify();

    const result = await sendBatch({
      transporter,
      email: 'sender@gmail.com',
      senderName: 'Demo',
      subject: 'Error Recovery Test',
      messageBody: 'Hello from batch!',
      recipients: ['four@example.com', 'fail@example.com', 'five@example.com'],
      delayMs: 5
    });

    assert.equal(result.sent, 2);
    assert.equal(result.failed, 1);
    assert.equal(result.stopped, false);
    assert.equal(smtp.receivedMessages.length, 5);

    // 3. Test cooperative stop mid-batch
    const transporter2 = createSmtpTransporter({
      email: 'sender@gmail.com',
      appPassword: 'abcd efgh ijkl mnop',
      host: '127.0.0.1',
      port: smtp.port,
      secure: false,
      requireTLS: false
    });

    let stopNow = false;
    const stopResult = await sendBatch({
      transporter: transporter2,
      email: 'sender@gmail.com',
      senderName: 'Demo',
      subject: 'Stop Test',
      messageBody: 'Stop body',
      recipients: ['a@example.com', 'b@example.com', 'c@example.com'],
      delayMs: 25,
      shouldStop: () => {
        if (stopNow) return true;
        // Trigger stop right after first message starts/completes
        if (smtp.receivedMessages.length >= 6) {
          stopNow = true;
          return true;
        }
        return false;
      }
    });

    assert.equal(stopResult.stopped, true);
    assert.equal(stopResult.sent, 1);
  } finally {
    await smtp.close();
  }
});
