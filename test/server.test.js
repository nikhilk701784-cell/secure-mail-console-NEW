import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createApp } from '../src/app.js';

function startLocalMockSmtp() {
  const delivered = [];
  const server = net.createServer((socket) => {
    let buffer = '';
    let state = 'CMD';
    let dataBuffer = '';
    let rcpt = '';

    socket.write('220 127.0.0.1 ESMTP Test\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      while (true) {
        if (state === 'DATA') {
          const endIdx = buffer.indexOf('\r\n.\r\n');
          if (endIdx === -1) break;
          dataBuffer += buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          delivered.push({ rcpt, raw: dataBuffer });
          dataBuffer = '';
          rcpt = '';
          state = 'CMD';
          socket.write('250 OK\r\n');
          continue;
        }
        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const upper = line.toUpperCase();

        if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
          socket.write('250-127.0.0.1\r\n250 AUTH PLAIN\r\n');
        } else if (upper.startsWith('AUTH PLAIN ')) {
          const parts = Buffer.from(line.slice(11).trim(), 'base64').toString('utf8').split('\0');
          if (parts[1] === 'me@gmail.com' && parts[2] === 'abcdefghijklmnop') {
            socket.write('235 Auth OK\r\n');
          } else {
            socket.write('535 Bad credentials\r\n');
          }
        } else if (upper.startsWith('RCPT TO:')) {
          rcpt = line.slice(8).trim();
          socket.write('250 OK\r\n');
        } else if (upper === 'DATA') {
          state = 'DATA';
          socket.write('354 End with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 OK\r\n');
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        delivered,
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

test('HTTP API enforces auth gate, verifies SMTP, sends batch, and enforces limits', async () => {
  const smtp = await startLocalMockSmtp();
  const app = createApp({
    sitePassword: 'secret-console-password',
    turnstileEnabled: false,
    rateDelayMs: 5,
    smtpDefaults: {
      host: '127.0.0.1',
      port: smtp.port,
      secure: false,
      requireTLS: false
    }
  });

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Static UI loads
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    const html = await homeRes.text();
    assert.match(html, /Secure Mail Console/);
    assert.match(html, /Bulk Email Sender/);

    // 2. Config reports turnstileEnabled=false
    const cfgRes = await fetch(`${baseUrl}/api/config`);
    assert.equal(cfgRes.status, 200);
    const cfg = await cfgRes.json();
    assert.equal(cfg.turnstileEnabled, false);

    // 3. Unauthenticated request is rejected
    const unauthRes = await fetch(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'me@gmail.com', appPassword: 'abcdefghijklmnop' })
    });
    assert.equal(unauthRes.status, 401);

    // 4. Wrong password fails, right password returns token
    const badAuth = await fetch(`${baseUrl}/api/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong' })
    });
    assert.equal(badAuth.status, 401);

    const goodAuth = await fetch(`${baseUrl}/api/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'secret-console-password' })
    });
    assert.equal(goodAuth.status, 200);
    const { token } = await goodAuth.json();
    assert.ok(token);

    // 5. Verify rejects invalid SMTP creds and accepts valid App Password (even with spaces)
    const badVerify = await fetch(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-session-token': token },
      body: JSON.stringify({ email: 'me@gmail.com', appPassword: 'wrong' })
    });
    assert.equal(badVerify.status, 401);

    const goodVerify = await fetch(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-session-token': token },
      body: JSON.stringify({ email: 'me@gmail.com', appPassword: 'abcd efgh ijkl mnop' })
    });
    assert.equal(goodVerify.status, 200);

    // 6. Rejects > 10 recipients in one batch
    const tooMany = await fetch(`${baseUrl}/api/send-batch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-session-token': token },
      body: JSON.stringify({
        email: 'me@gmail.com',
        appPassword: 'abcd efgh ijkl mnop',
        senderName: 'Nikhil',
        subject: 'Limit Test',
        messageBody: 'Body',
        recipients: Array.from({ length: 11 }, (_, i) => `u${i}@example.com`)
      })
    });
    assert.equal(tooMany.status, 400);

    // 7. Sends valid batch with attachment
    const sendRes = await fetch(`${baseUrl}/api/send-batch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-session-token': token },
      body: JSON.stringify({
        email: 'me@gmail.com',
        appPassword: 'abcd efgh ijkl mnop',
        senderName: 'Nikhil',
        subject: 'Hello World',
        messageBody: 'First line\nSecond line',
        recipients: ['alice@example.com', 'bob@example.com'],
        attachments: [
          {
            filename: 'hello.txt',
            contentType: 'text/plain',
            content: Buffer.from('attachment data').toString('base64')
          }
        ]
      })
    });
    assert.equal(sendRes.status, 200);
    const sendData = await sendRes.json();
    assert.equal(sendData.success, true);
    assert.equal(sendData.results.sent, 2);
    assert.equal(sendData.results.failed, 0);
    assert.equal(smtp.delivered.length, 2);
    assert.match(smtp.delivered[0].raw, /Subject: Hello World/);
    assert.match(smtp.delivered[0].raw, /hello\.txt/);

    // 8. Verify /api/stop endpoint responds cleanly
    const stopRes = await fetch(`${baseUrl}/api/stop`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-session-token': token }
    });
    assert.equal(stopRes.status, 200);
    const stopData = await stopRes.json();
    assert.equal(stopData.success, true);

    // 9. Verify static CSS and JS assets are served
    const [cssRes, jsRes] = await Promise.all([
      fetch(`${baseUrl}/style.css`),
      fetch(`${baseUrl}/script.js`)
    ]);
    assert.equal(cssRes.status, 200);
    assert.equal(jsRes.status, 200);

    // 10. Verify stateless session token works on a fresh Express instance (serverless isolate compatibility)
    const secondApp = createApp({
      sitePassword: 'secret-console-password',
      turnstileEnabled: false
    });
    const secondServer = http.createServer(secondApp);
    await new Promise((r) => secondServer.listen(0, '127.0.0.1', r));
    try {
      const stopSecond = await fetch(`http://127.0.0.1:${secondServer.address().port}/api/stop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-session-token': token }
      });
      assert.equal(stopSecond.status, 200);
    } finally {
      await new Promise((r) => secondServer.close(r));
    }
  } finally {
    await new Promise((r) => server.close(r));
    await smtp.close();
  }
});
