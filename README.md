# Secure Mail Console (Gmail App Password Bulk Sender)

A clean bulk email console preserving the frontend UI of `nikhilk2151/secure-mail-console-2`, powered by a Keep-Alive Gmail SMTP engine modeled after `xhit/go-simple-mail`.

## Architecture & How It Works

1. **Direct Gmail SMTP (No External Relay Device Needed):**
   Connects directly to Google's official SMTP server (`smtp.gmail.com:587` STARTTLS or `465` SSL/TLS) with strict TLS certificate verification and your **16-character Gmail App Password**. Because messages originate from Google's authenticated SMTP infrastructure, Google signs outgoing messages with Gmail's DKIM/SPF alignment automatically.
2. **Keep-Alive Connection Reuse & Pacing (from `go-simple-mail`):**
   - Uses a single pooled persistent SMTP connection (`pool: true`, `maxConnections: 1`) instead of opening 20 parallel sockets—avoiding connection-flooding rate limits (`421` / `454`).
   - Enforces explicit connect/greeting/send timeouts and configurable pacing (`SMTP_RATE_DELAY_MS`, default `300ms`) between recipients.
3. **Clean RFC-5322 / MIME Formatting:**
   - Sanitizes headers against CRLF injection, strips spaces from `xxxx xxxx xxxx xxxx` App Passwords, escapes HTML safely, and sends `multipart/alternative` (`text/plain` + `text/html`) with unique `Message-ID`s and attachments up to 25MB.
4. **Access Gate & Optional Turnstile:**
   - Server-verified password gate (`SITE_PASSWORD`) issuing session tokens required by `/api/verify`, `/api/send-batch`, and `/api/stop`.
   - Optional Cloudflare Turnstile (`TURNSTILE_ENABLED=true`) for public deployments.

## Setup & Run

1. Copy `.env.example` to `.env` and set `SITE_PASSWORD`:
   ```bash
   copy .env.example .env
   ```
2. Install dependencies and run tests:
   ```bash
   npm install
   npm test
   ```
3. Start the console:
   ```bash
   npm start
   ```
   Open `http://localhost:3000`.
