# Mail Connector for Claude

A custom connector that lets Claude work with **any IMAP email account**: cPanel / Roundcube webmail on your organization's own domain, and most other providers. Claude has ready-made connectors for Gmail and Outlook, but none for self-hosted webmail. This fills that gap.

**One URL for everyone.** Each person signs in with their own email address and password when they add the connector. The mail server is detected automatically (`mail.<domain>`, `<domain>`, MX records), and anyone can enter it by hand under "Advanced".

**What Claude can do:** search and read mail, open attachments, send, reply, reply-all, forward, save drafts, move or archive, mark read, unread or flagged, delete, list folders and create folders.

## Add it to Claude

Add `https://<your-host>/mcp` as a custom connector. When Claude asks you to connect, a sign-in page opens. Enter your email address and email password.

## How sign-in and storage work

- Sign-in uses standard OAuth 2.1 (dynamic client registration + PKCE), the method Claude's custom connectors use.
- The connector checks your password against your own mail server, then seals your login into an **AES-256-GCM encrypted token**. **There is no database.** Only this server, holding `SECRET_KEY`, can open the token.
- Access tokens last 24 hours and refresh tokens last 180 days. To cut off access, remove the connector in Claude or change your email password.
- Failed sign-ins are rate limited: 5 per email address and 10 per IP address every 15 minutes.

## Run your own copy

The only setting needed is `SECRET_KEY`, a long random value. Changing it signs everyone out.

- **Render:** create a new Web Service from this repository. The included `render.yaml` sets `npm install`, `npm start` and a generated `SECRET_KEY`.
- **Anywhere else:** run `npm install` and then `SECRET_KEY=... npm start` behind HTTPS. Optionally set `PUBLIC_URL=https://your-host`.

## Things to know

- Whoever runs the server is trusted with the passwords that pass through it. Use a copy run by your organization, or read this code first.
- cPanel servers have brute-force protection (cPHulk). If many people sign in from one connector host, the server admin may need to allowlist that host's IP address.
- On Render's free plan the service sleeps when idle, so the first request after a pause takes about 30 seconds.
