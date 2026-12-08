import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { Readable, Writable } from 'node:stream';
import { handleWorkerFetch } from '../src/workerCore.js';

function createNodeSocketAdapter({ hostname, port }) {
  const socket = net.createConnection({ host: hostname, port });
  return {
    readable: Readable.toWeb(socket),
    writable: Writable.toWeb(socket),
    close: () => new Promise((resolve) => socket.end(resolve))
  };
}

function startWorkerMockSmtp() {
  const delivered = [];
  let connectionCount = 0;

  const server = net.createServer((socket) => {
    connectionCount++;
    let buffer = '';
    let state = 'CMD';
    let dataBuffer = '';
    let rcpt = '';

    socket.write('220 smtp.mock.local ESMTP Ready\r\n');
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
          socket.write('250 2.0.0 OK\r\n');
          continue;
        }
        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const upper = line.toUpperCase();

        if (state === 'AUTH_USER') {
          state = 'AUTH_PASS';
          socket.write('334 UGFzc3dvcmQ6\r\n');
        } else if (state === 'AUTH_PASS') {
          const pass = Buffer.from(line, 'base64').toString('utf8');
          state = 'CMD';
          if (pass === 'abcdefghijklmnop') {
            socket.write('235 2.7.0 Auth OK\r\n');
          } else {
            socket.write('535 5.7.8 Auth Failed\r\n');
          }
        } else if (upper.startsWith('EHLO')) {
          socket.write('250-smtp.mock.local\r\n250 AUTH LOGIN\r\n');
        } else if (upper === 'AUTH LOGIN') {
          state = 'AUTH_USER';
          socket.write('334 VXNlcm5hbWU6\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          const addr = line.slice(8).trim();
          if (addr.includes('bad@')) {
            socket.write('550 5.1.1 Invalid recipient\r\n');
          } else {
            rcpt = addr;
            socket.write('250 2.1.5 OK\r\n');
          }
        } else if (upper === 'DATA') {
          state = 'DATA';
          socket.write('354 End with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'RSET') {
          socket.write('250 2.0.0 Reset\r\n');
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
        getConnectionCount: () => connectionCount,
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

test('Cloudflare Worker handler supports auth, SMTP verify, Keep-Alive batch send, and assets', async () => {
  const smtp = await startWorkerMockSmtp();
  const env = {
    SITE_PASSWORD: 'worker-secret',
    SMTP_HOST: '127.0.0.1',
    SMTP_PORT: String(smtp.port),
    SMTP_SECURE_TRANSPORT: 'off',
    SMTP_RATE_DELAY_MS: '5',
    TURNSTILE_ENABLED: 'false',
    ASSETS: {
      fetch: async () => new Response('<html>Asset OK</html>', { status: 200 })
    }
  };

  try {
    // Health & Config
    const healthRes = await handleWorkerFetch(new Request('https://example.workers.dev/api/health'), env, createNodeSocketAdapter);
    assert.equal(healthRes.status, 200);
    assert.equal((await healthRes.json()).runtime, 'cloudflare-worker');

    const cfgRes = await handleWorkerFetch(new Request('https://example.workers.dev/api/config'), env, createNodeSocketAdapter);
    assert.equal((await cfgRes.json()).turnstileEnabled, false);

    // Wrong auth fails, valid auth issues stateless token
    const badAuth = await handleWorkerFetch(
      new Request('https://example.workers.dev/api/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'nope' })
      }),
      env,
      createNodeSocketAdapter
    );
    assert.equal(badAuth.status, 401);

    const goodAuth = await handleWorkerFetch(
      new Request('https://example.workers.dev/api/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'worker-secret' })
      }),
      env,
      createNodeSocketAdapter
    );
    assert.equal(goodAuth.status, 200);
    const { token } = await goodAuth.json();
    assert.ok(token.includes('.'));

    // Verify SMTP
    const verifyRes = await handleWorkerFetch(
      new Request('https://example.workers.dev/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-session-token': token },
        body: JSON.stringify({ email: 'me@gmail.com', appPassword: 'abcd efgh ijkl mnop' })
      }),
      env,
      createNodeSocketAdapter
    );
    assert.equal(verifyRes.status, 200);

    // Batch send over single Keep-Alive socket, handling 550 error mid-batch + dot-stuffing
    const beforeConns = smtp.getConnectionCount();
    const sendRes = await handleWorkerFetch(
      new Request('https://example.workers.dev/api/send-batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-session-token': token },
        body: JSON.stringify({
          email: 'me@gmail.com',
          appPassword: 'abcd efgh ijkl mnop',
          senderName: 'Worker Sender',
          subject: 'Worker Batch',
          messageBody: 'Line 1\n.Dot line',
          recipients: ['one@example.com', 'bad@example.com', 'two@example.com'],
          attachments: [
            { filename: 'doc.txt', contentType: 'text/plain', content: Buffer.from('abc').toString('base64') }
          ]
        })
      }),
      env,
      createNodeSocketAdapter
    );
    assert.equal(sendRes.status, 200);
    const sendData = await sendRes.json();
    assert.equal(sendData.results.sent, 2);
    assert.equal(sendData.results.failed, 1);
    assert.equal(smtp.getConnectionCount() - beforeConns, 1, 'Expected 1 Keep-Alive connection for entire batch');
    assert.equal(smtp.delivered.length, 2);
    assert.match(smtp.delivered[0].raw, /\.\.Dot line/);

    // Static asset passthrough
    const assetRes = await handleWorkerFetch(new Request('https://example.workers.dev/'), env, createNodeSocketAdapter);
    assert.equal(assetRes.status, 200);
    assert.match(await assetRes.text(), /Asset OK/);
  } finally {
    await smtp.close();
  }
});
