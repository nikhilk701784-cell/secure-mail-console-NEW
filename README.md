# Secure Mail Console (Gmail App Password Bulk Sender)

A clean bulk email console preserving the frontend UI of `nikhilk2151/secure-mail-console-2`, powered by a Keep-Alive Gmail SMTP engine modeled after `xhit/go-simple-mail`.

## Architecture & How It Works

1. **Direct Gmail SMTP (No External Relay Device Needed):**
   Connects directly to Google's official SMTP server (`smtp.gmail.com:587` STARTTLS on Node.js or `465` SSL/TLS on Cloudflare Workers) with your **16-character Gmail App Password**.
2. **Keep-Alive Connection Reuse & Pacing (from `go-simple-mail`):**
   - Reuses a single authenticated SMTP connection across the batch (`pool: true`, `maxConnections: 1` in Node.js; persistent `WorkerSmtpClient` session in Cloudflare Workers) instead of opening parallel socket floods.
   - Enforces explicit connect/greeting/send timeouts and configurable pacing (`SMTP_RATE_DELAY_MS`, default `300ms`).
3. **Clean RFC-5322 / MIME Formatting:**
   - Sanitizes headers against CRLF injection, strips spaces from `xxxx xxxx xxxx xxxx` App Passwords, escapes HTML safely, and sends `multipart/alternative` (`text/plain` + `text/html`) with unique `Message-ID`s and attachments up to 25MB.
4. **Stateless Session Gate & Multi-Platform Deployment:**
   - Uses HMAC-SHA256 signed session tokens (`SITE_PASSWORD` / `SESSION_SECRET`), so authentication works across serverless instances and restarts.
   - Ready for **Node.js / Render / Railway** (`npm start`), **Vercel** (`vercel.json` + `api/index.js`), and **Cloudflare Workers** (`wrangler.json` + `worker.js`).

## Local Setup & Run

1. Copy `.env.example` to `.env` and set `SITE_PASSWORD`:
   ```bash
   copy .env.example .env
   ```
2. Install dependencies and run tests:
   ```bash
   npm install
   npm test
   ```
3. Start the server:
   ```bash
   npm start
   ```
   Open `http://localhost:3000`.

## Deployment Options

- **Cloudflare Workers (`wrangler deploy`):** Uses `wrangler.json` + `worker.js` with `public/` static assets. Set secret/environment variables (`SITE_PASSWORD`, optional `TURNSTILE_ENABLED`, `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`) in Cloudflare Dashboard or `wrangler secret put SITE_PASSWORD`.
- **Vercel:** Uses `vercel.json` + `api/index.js` + `public/`. Set `SITE_PASSWORD` in Vercel Project Settings → Environment Variables.
- **Render / Railway / VPS:** Runs `npm start` (`node server.js`). Set `SITE_PASSWORD` in your platform's Environment Variables.
