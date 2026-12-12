// Mail Connector for Claude: a multi-user remote MCP server for any IMAP/SMTP mailbox
// (cPanel / Roundcube webmail and most other providers).
// Each person signs in with their own email + password through an OAuth flow.
// No database: credentials travel only inside AES-256-GCM encrypted tokens.

import express from "express";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import { simpleParser } from "mailparser";
import { z } from "zod";

const SECRET = process.env.SECRET_KEY;
if (!SECRET || SECRET.length < 24) { console.error("Set SECRET_KEY (at least 24 random characters)."); process.exit(1); }
const KEY = crypto.createHash("sha256").update(SECRET).digest();
const PORT = Number(process.env.PORT || 3000);
const ACCESS_TTL = 24 * 3600;          // seconds
const REFRESH_TTL = 180 * 24 * 3600;
const now = () => Math.floor(Date.now() / 1000);

// ---------- sealed (encrypted + authenticated) blobs ----------
function seal(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url");
}
function unseal(str, typ) {
  try {
    const b = Buffer.from(String(str), "base64url");
    const d = crypto.createDecipheriv("aes-256-gcm", KEY, b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    const o = JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
    if (typ && o.typ !== typ) return null;
    if (o.exp && o.exp < now()) return null;
    return o;
  } catch { return null; }
}

function baseUrl(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, "");
  if (process.env.RENDER_EXTERNAL_URL) return process.env.RENDER_EXTERNAL_URL.replace(/\/$/, "");
  const proto = (req.headers["x-forwarded-proto"] || req.protocol).split(",")[0];
  return `${proto}://${req.headers["x-forwarded-host"] || req.headers.host}`;
}

// ---------- mail helpers ----------
const imapClient = (cr, host = cr.ih, port = cr.ip) => new ImapFlow({
  host, port, secure: port === 993, doSTARTTLS: port === 143 ? true : undefined,
  auth: { user: cr.u, pass: cr.p }, logger: false,
  connectionTimeout: 30000, greetingTimeout: 30000, socketTimeout: 90000,
});

async function withImap(cr, fn) {
  const client = imapClient(cr);
  await client.connect();
  try { return await fn(client); } finally { await client.logout().catch(() => {}); }
}

// Find a working IMAP server for this email address and check the password.
async function detectAndVerify(email, pass, override) {
  const domain = email.split("@")[1].toLowerCase();
  let cands = [];
  if (override?.host) cands = [override.host];
  else {
    cands = [`mail.${domain}`, domain];
    try { (await dns.resolveMx(domain)).sort((a, b) => a.priority - b.priority).forEach((m) => cands.push(m.exchange)); } catch {}
    cands.push(`imap.${domain}`);
  }
  cands = [...new Set(cands.map((h) => h.toLowerCase().replace(/\.$/, "")))];
  const ports = override?.port ? [Number(override.port)] : [993, 143];
  let lastErr;
  for (const host of cands) for (const port of ports) {
    const c = imapClient({ u: email, p: pass }, host, port);
    try {
      await c.connect();
      await c.logout().catch(() => {});
      return { ih: host, ip: port };
    } catch (e) {
      if (e.authenticationFailed) { const err = new Error("Wrong email or password."); err.auth = true; throw err; }
      lastErr = e;
    }
  }
  throw new Error(`Couldn't reach your mail server (tried ${cands.join(", ")}). Open "Advanced" and enter the incoming mail server from your email settings. (${lastErr?.code || lastErr?.message || "no response"})`);
}

async function smtpSend(cr, mail) {
  const ports = cr.sp ? [cr.sp] : [465, 587];
  let lastErr;
  for (const port of ports) {
    try {
      const t = nodemailer.createTransport({
        host: cr.sh || cr.ih, port, secure: port === 465, auth: { user: cr.u, pass: cr.p },
        connectionTimeout: 15000,
      });
      return await t.sendMail(mail);
    } catch (e) { lastErr = e; if (e.responseCode) break; }
  }
  throw lastErr;
}

async function specialFolder(client, use, fallbacks) {
  const list = await client.list();
  const hit = list.find((f) => f.specialUse === use);
  if (hit) return hit.path;
  const byName = list.find((f) => fallbacks.includes(f.path.toLowerCase()));
  return byName ? byName.path : fallbacks[0];
}
const sentFolder = (c) => specialFolder(c, "\\Sent", ["inbox.sent", "sent", "sent items", "sent messages"]);
const trashFolder = (c) => specialFolder(c, "\\Trash", ["inbox.trash", "trash", "deleted items", "deleted messages"]);
const draftsFolder = (c) => specialFolder(c, "\\Drafts", ["inbox.drafts", "drafts"]);

const addr = (a) => (a?.value || []).map((x) => (x.name ? `${x.name} <${x.address}>` : x.address)).join(", ");
const ok = (data) => ({ content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }] });
const fail = (e) => ({ isError: true, content: [{ type: "text", text: `Error: ${e.message || e}` }] });
const safe = (fn) => async (args) => { try { return await fn(args); } catch (e) { return fail(e); } };

const rawMessage = (mail) => new Promise((res, rej) =>
  nodemailer.createTransport({ streamTransport: true, buffer: true }).sendMail(mail, (e, i) => (e ? rej(e) : res(i.message))));

async function fetchParsed(client, folder, uid) {
  const lock = await client.getMailboxLock(folder);
  try {
    const msg = await client.fetchOne(String(uid), { source: true, flags: true }, { uid: true });
    if (!msg) throw new Error(`No message with uid ${uid} in ${folder}`);
    return { parsed: await simpleParser(msg.source), flags: [...(msg.flags || [])] };
  } finally { lock.release(); }
}

const attachmentSchema = z.array(z.object({
  filename: z.string(),
  content_base64: z.string().describe("File content, base64-encoded"),
  content_type: z.string().optional(),
})).optional();
const toAttachments = (a) => (a || []).map((x) => ({ filename: x.filename, content: Buffer.from(x.content_base64, "base64"), contentType: x.content_type }));

// ---------- MCP tools (one server per request, bound to the caller's mailbox) ----------
function buildServer(cr) {
  const s = new McpServer({ name: "mail-connector", version: "2.0.0" });
  const from = () => cr.u;

  async function sendAndFile(mail) {
    const info = await smtpSend(cr, mail);
    const raw = await rawMessage(mail);
    await withImap(cr, async (c) => c.append(await sentFolder(c), raw, ["\\Seen"])).catch(() => {});
    return info.messageId;
  }

  s.tool("whoami", "Show which mailbox this connection is signed in to.", {}, safe(async () => ok({ email: cr.u, imap_server: `${cr.ih}:${cr.ip}` })));

  s.tool("list_folders", "List all mail folders with unread and total counts.", {}, safe(async () =>
    ok(await withImap(cr, async (c) => {
      const out = [];
      for (const f of await c.list()) {
        let st = {};
        try { st = await c.status(f.path, { messages: true, unseen: true }); } catch {}
        out.push({ folder: f.path, special: f.specialUse || null, total: st.messages, unread: st.unseen });
      }
      return out;
    }))));

  s.tool("search_emails",
    "Search a folder. Returns newest first with uid, date, from, to, subject, unread flag and a short preview. Use the uid with read_email.",
    {
      folder: z.string().default("INBOX"),
      text: z.string().optional().describe("Words to find anywhere in the message"),
      from: z.string().optional(), to: z.string().optional(), subject: z.string().optional(),
      since: z.string().optional().describe("YYYY-MM-DD"), before: z.string().optional().describe("YYYY-MM-DD"),
      unread_only: z.boolean().optional(), flagged_only: z.boolean().optional(),
      limit: z.number().int().min(1).max(100).default(20),
    },
    safe(async (a) => ok(await withImap(cr, async (c) => {
      const lock = await c.getMailboxLock(a.folder);
      try {
        const q = {};
        if (a.text) q.body = a.text;
        if (a.from) q.from = a.from;
        if (a.to) q.to = a.to;
        if (a.subject) q.subject = a.subject;
        if (a.since) q.since = new Date(a.since);
        if (a.before) q.before = new Date(a.before);
        if (a.unread_only) q.seen = false;
        if (a.flagged_only) q.flagged = true;
        let uids = await c.search(Object.keys(q).length ? q : { all: true }, { uid: true });
        uids = (uids || []).sort((x, y) => y - x).slice(0, a.limit);
        if (!uids.length) return [];
        const rows = [];
        for await (const m of c.fetch(uids.join(","), { envelope: true, flags: true, bodyParts: ["TEXT"] }, { uid: true })) {
          const raw = m.bodyParts?.get("text")?.toString("utf8") || "";
          rows.push({
            uid: m.uid, date: m.envelope.date,
            from: (m.envelope.from || []).map((x) => x.address).join(", "),
            to: (m.envelope.to || []).map((x) => x.address).join(", "),
            subject: m.envelope.subject, unread: !m.flags.has("\\Seen"), flagged: m.flags.has("\\Flagged"),
            preview: raw.replace(/<[^>]+>/g, " ").replace(/=\r?\n/g, "").replace(/\s+/g, " ").slice(0, 160),
          });
        }
        return rows.sort((x, y) => y.uid - x.uid);
      } finally { lock.release(); }
    }))));

  s.tool("read_email", "Read one email in full: headers, plain-text body and attachment list.",
    { folder: z.string().default("INBOX"), uid: z.number().int(), mark_read: z.boolean().default(true) },
    safe(async (a) => ok(await withImap(cr, async (c) => {
      const { parsed, flags } = await fetchParsed(c, a.folder, a.uid);
      if (a.mark_read) {
        await c.mailboxOpen(a.folder).then(() => c.messageFlagsAdd(String(a.uid), ["\\Seen"], { uid: true })).catch(() => {});
      }
      const body = parsed.text || (parsed.html || "").replace(/<style[\s\S]*?<\/style>/gi, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
      return {
        uid: a.uid, folder: a.folder, date: parsed.date, from: addr(parsed.from), to: addr(parsed.to),
        cc: addr(parsed.cc), subject: parsed.subject, message_id: parsed.messageId, flags,
        body: body.length > 50000 ? body.slice(0, 50000) + "\n…[truncated]" : body,
        attachments: (parsed.attachments || []).map((x, i) => ({ index: i, filename: x.filename, type: x.contentType, size: x.size })),
      };
    }))));

  s.tool("get_attachment",
    "Get an attachment from an email. Text files come back as text, images as images, other files as base64 (max 10 MB).",
    { folder: z.string().default("INBOX"), uid: z.number().int(), index: z.number().int().describe("Attachment index from read_email") },
    safe(async (a) => withImap(cr, async (c) => {
      const { parsed } = await fetchParsed(c, a.folder, a.uid);
      const att = parsed.attachments?.[a.index];
      if (!att) throw new Error("No attachment at that index");
      if (att.size > 10 * 1024 * 1024) throw new Error(`Attachment is ${att.size} bytes; too large to return`);
      if (/^text\/|json|xml|csv/.test(att.contentType)) return ok(`${att.filename} (${att.contentType})\n\n${att.content.toString("utf8")}`);
      if (att.contentType.startsWith("image/")) return { content: [{ type: "image", data: att.content.toString("base64"), mimeType: att.contentType }] };
      return ok({ filename: att.filename, content_type: att.contentType, size: att.size, content_base64: att.content.toString("base64") });
    })));

  s.tool("send_email", "Send a new email. A copy is saved to Sent.",
    {
      to: z.string().describe("Comma-separated addresses"), cc: z.string().optional(), bcc: z.string().optional(),
      subject: z.string(), body: z.string().describe("Plain-text body"), html: z.string().optional(),
      attachments: attachmentSchema,
    },
    safe(async (a) => ok(`Sent. Message-ID ${await sendAndFile({ from: from(), to: a.to, cc: a.cc, bcc: a.bcc, subject: a.subject, text: a.body, html: a.html, attachments: toAttachments(a.attachments) })}`)));

  s.tool("reply_email", "Reply (or reply-all) to an email, keeping the thread.",
    { folder: z.string().default("INBOX"), uid: z.number().int(), body: z.string(), reply_all: z.boolean().default(false), attachments: attachmentSchema },
    safe(async (a) => {
      const p = await withImap(cr, async (c) => (await fetchParsed(c, a.folder, a.uid)).parsed);
      const me = cr.u.toLowerCase();
      const to = addr(p.replyTo) || addr(p.from);
      const cc = a.reply_all ? [...(p.to?.value || []), ...(p.cc?.value || [])].map((x) => x.address).filter((x) => x && x.toLowerCase() !== me).join(", ") || undefined : undefined;
      const subject = /^re:/i.test(p.subject || "") ? p.subject : `Re: ${p.subject || ""}`;
      const quoted = `\n\nOn ${p.date?.toUTCString()}, ${addr(p.from)} wrote:\n` + (p.text || "").split("\n").map((l) => "> " + l).join("\n");
      const refs = [].concat(p.references || [], p.messageId || []).join(" ");
      const id = await sendAndFile({ from: from(), to, cc, subject, text: a.body + quoted, inReplyTo: p.messageId, references: refs, attachments: toAttachments(a.attachments) });
      await withImap(cr, (c) => c.mailboxOpen(a.folder).then(() => c.messageFlagsAdd(String(a.uid), ["\\Answered"], { uid: true }))).catch(() => {});
      return ok(`Reply sent to ${to}${cc ? " cc " + cc : ""}. Message-ID ${id}`);
    }));

  s.tool("forward_email", "Forward an email (with its attachments) to new recipients.",
    { folder: z.string().default("INBOX"), uid: z.number().int(), to: z.string(), note: z.string().default("") },
    safe(async (a) => {
      const p = await withImap(cr, async (c) => (await fetchParsed(c, a.folder, a.uid)).parsed);
      const head = `\n\n---------- Forwarded message ----------\nFrom: ${addr(p.from)}\nDate: ${p.date}\nSubject: ${p.subject}\nTo: ${addr(p.to)}\n\n`;
      const id = await sendAndFile({
        from: from(), to: a.to, subject: `Fwd: ${p.subject || ""}`, text: a.note + head + (p.text || ""),
        attachments: (p.attachments || []).map((x) => ({ filename: x.filename, content: x.content, contentType: x.contentType })),
      });
      return ok(`Forwarded to ${a.to}. Message-ID ${id}`);
    }));

  s.tool("save_draft", "Save an email to Drafts without sending it.",
    { to: z.string().optional(), cc: z.string().optional(), subject: z.string(), body: z.string() },
    safe(async (a) => {
      const raw = await rawMessage({ from: from(), to: a.to, cc: a.cc, subject: a.subject, text: a.body });
      const where = await withImap(cr, async (c) => { const f = await draftsFolder(c); await c.append(f, raw, ["\\Draft", "\\Seen"]); return f; });
      return ok(`Draft saved in ${where}`);
    }));

  s.tool("move_emails", "Move emails to another folder (for example to archive them).",
    { folder: z.string().default("INBOX"), uids: z.array(z.number().int()), destination: z.string() },
    safe(async (a) => ok(await withImap(cr, async (c) => {
      const lock = await c.getMailboxLock(a.folder);
      try { await c.messageMove(a.uids.join(","), a.destination, { uid: true }); } finally { lock.release(); }
      return `Moved ${a.uids.length} message(s) to ${a.destination}`;
    }))));

  s.tool("mark_emails", "Mark emails read/unread and/or flagged/unflagged.",
    { folder: z.string().default("INBOX"), uids: z.array(z.number().int()), read: z.boolean().optional(), flagged: z.boolean().optional() },
    safe(async (a) => ok(await withImap(cr, async (c) => {
      const lock = await c.getMailboxLock(a.folder);
      try {
        const r = a.uids.join(",");
        if (a.read === true) await c.messageFlagsAdd(r, ["\\Seen"], { uid: true });
        if (a.read === false) await c.messageFlagsRemove(r, ["\\Seen"], { uid: true });
        if (a.flagged === true) await c.messageFlagsAdd(r, ["\\Flagged"], { uid: true });
        if (a.flagged === false) await c.messageFlagsRemove(r, ["\\Flagged"], { uid: true });
      } finally { lock.release(); }
      return `Updated ${a.uids.length} message(s)`;
    }))));

  s.tool("delete_emails", "Delete emails. By default they go to Trash; permanent=true erases them for good.",
    { folder: z.string().default("INBOX"), uids: z.array(z.number().int()), permanent: z.boolean().default(false) },
    safe(async (a) => ok(await withImap(cr, async (c) => {
      const trash = await trashFolder(c);
      const lock = await c.getMailboxLock(a.folder);
      try {
        if (a.permanent || a.folder === trash) await c.messageDelete(a.uids.join(","), { uid: true });
        else await c.messageMove(a.uids.join(","), trash, { uid: true });
      } finally { lock.release(); }
      return a.permanent ? `Permanently deleted ${a.uids.length} message(s)` : `Moved ${a.uids.length} message(s) to ${trash}`;
    }))));

  s.tool("create_folder", "Create a new mail folder.", { name: z.string() },
    safe(async (a) => ok(await withImap(cr, async (c) => `Created ${(await c.mailboxCreate(a.name)).path}`))));

  return s;
}

// ---------- simple in-memory rate limiting & one-time codes ----------
const failures = new Map(); // key -> [timestamps]
function tooMany(key, max, windowSec) {
  const t = now(); const arr = (failures.get(key) || []).filter((x) => x > t - windowSec);
  failures.set(key, arr); return arr.length >= max;
}
const noteFailure = (key) => failures.set(key, [...(failures.get(key) || []), now()]);
const usedCodes = new Map();
setInterval(() => {
  const t = now();
  for (const [k, exp] of usedCodes) if (exp < t) usedCodes.delete(k);
  for (const [k, arr] of failures) if (!arr.some((x) => x > t - 3600)) failures.delete(k);
}, 600000).unref();

// ---------- web ----------
const app = express();
app.set("trust proxy", true);
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set("Access-Control-Allow-Origin", "*");
  res.set("Access-Control-Allow-Headers", "authorization, content-type, mcp-protocol-version, mcp-session-id");
  res.set("Access-Control-Expose-Headers", "WWW-Authenticate, mcp-session-id");
  res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});
app.use(express.json({ limit: "30mb" }));
app.use(express.urlencoded({ extended: false }));

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const page = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>
:root{color-scheme:light dark;--bg:#f6f5f1;--card:#fff;--ink:#1d1d1b;--mut:#6b6a65;--line:#dcdad3;--acc:#2f5d50}
@media(prefers-color-scheme:dark){:root{--bg:#161614;--card:#21211f;--ink:#ecebe6;--mut:#a3a29c;--line:#3a3a36;--acc:#7fb8a6}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink);display:grid;place-items:center;min-height:100vh;padding:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;max-width:420px;width:100%}
h1{font-size:20px;margin:0 0 4px}p{margin:0 0 16px;color:var(--mut)}label{display:block;font-size:13px;margin:12px 0 4px;color:var(--mut)}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--ink);font:inherit}
button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:600 15px system-ui;cursor:pointer}
details{margin-top:12px}summary{cursor:pointer;color:var(--mut);font-size:13px}.err{background:#c0392b22;color:#c0392b;padding:10px 12px;border-radius:8px;margin-bottom:12px}
.row{display:flex;gap:8px}.row>div{flex:1}.small{font-size:12px;margin-top:14px}code{background:#8882;padding:2px 6px;border-radius:5px;word-break:break-all}
</style></head><body><div class="card">${body}</div></body></html>`;

// Discovery metadata
const prm = (req, res) => res.json({ resource: `${baseUrl(req)}/mcp`, authorization_servers: [baseUrl(req)], bearer_methods_supported: ["header"] });
app.get("/.well-known/oauth-protected-resource", prm);
app.get("/.well-known/oauth-protected-resource/mcp", prm);
const asMeta = (req, res) => {
  const b = baseUrl(req);
  res.json({
    issuer: b, authorization_endpoint: `${b}/authorize`, token_endpoint: `${b}/token`, registration_endpoint: `${b}/register`,
    response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"], scopes_supported: ["mail"],
  });
};
app.get("/.well-known/oauth-authorization-server", asMeta);
app.get("/.well-known/oauth-authorization-server/mcp", asMeta);

// Dynamic client registration (stateless: the client_id is a sealed record of its redirect URIs)
const goodRedirect = (u) => { try { const x = new URL(u); return x.protocol === "https:" || ["localhost", "127.0.0.1", "[::1]"].includes(x.hostname); } catch { return false; } };
app.post("/register", (req, res) => {
  const uris = req.body?.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || !uris.every(goodRedirect)) return res.status(400).json({ error: "invalid_redirect_uri" });
  const name = String(req.body.client_name || "Claude").slice(0, 80);
  const client_id = seal({ typ: "client", r: uris, n: name });
  res.status(201).json({
    client_id, client_name: name, redirect_uris: uris, client_id_issued_at: now(),
    token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
  });
});

function checkAuthorizeParams(q) {
  const client = unseal(q.client_id, "client");
  if (!client) return { error: "Unknown app. Remove the connector and add it again." };
  if (!client.r.includes(q.redirect_uri)) return { error: "This sign-in link isn't valid (redirect address mismatch)." };
  if (q.response_type !== "code") return { error: "Unsupported sign-in request." };
  if (!q.code_challenge || (q.code_challenge_method || "S256") !== "S256") return { error: "Sign-in request is missing PKCE." };
  return { client };
}

function loginForm(q, client, error, email = "") {
  const hidden = ["client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "resource", "response_type"]
    .map((k) => `<input type="hidden" name="${k}" value="${esc(q[k] || "")}">`).join("");
  return page("Mail Connector – Sign in", `
<h1>Mail Connector</h1>
<p><b>${esc(client.n)}</b> wants to read, send and organise the email in your mailbox. Sign in with your email address and its password.</p>
${error ? `<div class="err">${esc(error)}</div>` : ""}
<form method="post" action="/authorize" autocomplete="on">${hidden}
<label for="email">Email address</label><input id="email" name="email" type="email" required value="${esc(email)}" autocomplete="username">
<label for="password">Email password</label><input id="password" name="password" type="password" required autocomplete="current-password">
<details><summary>Advanced: mail server settings</summary>
<p class="small">Leave blank to detect automatically. Find these in your email account's "Connect devices" or mail client settings.</p>
<div class="row"><div><label>Incoming (IMAP) server</label><input name="imap_host" placeholder="mail.example.org"></div><div style="max-width:90px"><label>Port</label><input name="imap_port" placeholder="993"></div></div>
<div class="row"><div><label>Outgoing (SMTP) server</label><input name="smtp_host" placeholder="same as incoming"></div><div style="max-width:90px"><label>Port</label><input name="smtp_port" placeholder="465"></div></div>
</details>
<button type="submit">Sign in and allow</button></form>
<p class="small">Your password is used only to sign in to your own mail server. It isn't saved in any database; it is kept encrypted inside this connection, and you can cut access anytime by removing the connector or changing your password. This page is not run by your email provider.</p>`);
}

app.get("/authorize", (req, res) => {
  const chk = checkAuthorizeParams(req.query);
  if (chk.error) return res.status(400).send(page("Sign-in error", `<h1>Can't sign in</h1><p>${esc(chk.error)}</p>`));
  res.set("Cache-Control", "no-store").set("X-Frame-Options", "DENY").send(loginForm(req.query, chk.client));
});

app.post("/authorize", async (req, res) => {
  const q = req.body || {};
  const chk = checkAuthorizeParams(q);
  if (chk.error) return res.status(400).send(page("Sign-in error", `<h1>Can't sign in</h1><p>${esc(chk.error)}</p>`));
  const email = String(q.email || "").trim().toLowerCase();
  const pass = String(q.password || "");
  res.set("Cache-Control", "no-store").set("X-Frame-Options", "DENY");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !pass) return res.send(loginForm(q, chk.client, "Enter your email address and password.", email));
  const ipKey = `ip:${req.ip}`, emKey = `em:${email}`;
  if (tooMany(ipKey, 10, 900) || tooMany(emKey, 5, 900)) return res.status(429).send(loginForm(q, chk.client, "Too many failed attempts. Wait 15 minutes and try again.", email));
  try {
    const found = await detectAndVerify(email, pass, q.imap_host ? { host: String(q.imap_host).trim(), port: q.imap_port } : null);
    const cred = { u: email, p: pass, ih: found.ih, ip: found.ip,
      sh: q.smtp_host ? String(q.smtp_host).trim() : undefined, sp: q.smtp_port ? Number(q.smtp_port) : undefined };
    const code = seal({ typ: "code", jti: crypto.randomUUID(), cid: crypto.createHash("sha256").update(q.client_id).digest("hex"),
      r: q.redirect_uri, ch: q.code_challenge, cred, exp: now() + 300 });
    const u = new URL(q.redirect_uri);
    u.searchParams.set("code", code);
    if (q.state) u.searchParams.set("state", q.state);
    res.redirect(302, u.toString());
  } catch (e) {
    if (e.auth) { noteFailure(ipKey); noteFailure(emKey); }
    res.send(loginForm(q, chk.client, e.message, email));
  }
});

function issueTokens(cred, cidHash) {
  return {
    access_token: seal({ typ: "access", cred, exp: now() + ACCESS_TTL }),
    token_type: "Bearer", expires_in: ACCESS_TTL, scope: "mail",
    refresh_token: seal({ typ: "refresh", cred, cid: cidHash, exp: now() + REFRESH_TTL }),
  };
}

app.post("/token", (req, res) => {
  const b = req.body || {};
  res.set("Cache-Control", "no-store");
  const bad = (d) => res.status(400).json({ error: "invalid_grant", error_description: d });
  if (b.grant_type === "authorization_code") {
    const c = unseal(b.code, "code");
    if (!c) return bad("Code is invalid or expired");
    if (usedCodes.has(c.jti)) return bad("Code already used");
    if (b.redirect_uri && b.redirect_uri !== c.r) return bad("redirect_uri mismatch");
    if (b.client_id && crypto.createHash("sha256").update(b.client_id).digest("hex") !== c.cid) return bad("client mismatch");
    const ch = crypto.createHash("sha256").update(String(b.code_verifier || "")).digest("base64url");
    if (ch !== c.ch) return bad("PKCE check failed");
    usedCodes.set(c.jti, c.exp);
    return res.json(issueTokens(c.cred, c.cid));
  }
  if (b.grant_type === "refresh_token") {
    const r = unseal(b.refresh_token, "refresh");
    if (!r) return bad("Refresh token is invalid or expired");
    return res.json(issueTokens(r.cred, r.cid));
  }
  res.status(400).json({ error: "unsupported_grant_type" });
});

// MCP endpoint
function bearer(req, res) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  const t = m && unseal(m[1], "access");
  if (!t) {
    res.status(401).set("WWW-Authenticate", `Bearer resource_metadata="${baseUrl(req)}/.well-known/oauth-protected-resource"`)
      .json({ error: "invalid_token" });
    return null;
  }
  return t.cred;
}

app.post("/mcp", async (req, res) => {
  const cred = bearer(req, res);
  if (!cred) return;
  const server = buildServer(cred);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => { transport.close(); server.close(); });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (e) {
    if (!res.headersSent) res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: String(e.message || e) }, id: null });
  }
});
app.get("/mcp", (req, res) => { if (bearer(req, res)) res.status(405).set("Allow", "POST").end(); });

app.get("/", (req, res) => res.send(page("Mail Connector for Claude", `
<h1>Mail Connector for Claude</h1>
<p>Connects Claude to any email account that uses IMAP, such as cPanel or Roundcube webmail. Each person signs in with their own email address.</p>
<p>Add this URL to Claude as a custom connector:</p><p><code>${esc(baseUrl(req))}/mcp</code></p>
<p class="small">Open source: read the code before you trust it with your mailbox.</p>`)));

// Diagnostics: can this server reach a domain's mail server? (fixed mail ports only, hosts derived from the domain)
function probe(host, port) {
  return new Promise((resolve) => {
    const t0 = Date.now(); const r = { host, port };
    const useTls = port === 993 || port === 465;
    let sock; let data = "";
    const done = (extra) => { clearTimeout(timer); try { sock.destroy(); } catch {} resolve({ ...r, ...extra, ms: Date.now() - t0 }); };
    const timer = setTimeout(() => done({ result: data ? "partial" : "no reply within 30s", greeting: data.slice(0, 120) }), 30000);
    const onData = (d) => { data += d.toString(); if (data.includes("\n")) done({ result: "ok", greeting: data.trim().slice(0, 120) }); };
    sock = useTls ? tls.connect({ host, port, servername: host }, () => { r.tls = sock.authorized ? "valid certificate" : `certificate problem: ${sock.authorizationError}`; })
                  : net.connect({ host, port });
    sock.on("connect", () => { r.tcp_ms = Date.now() - t0; });
    sock.on("data", onData);
    sock.on("error", (e) => done({ result: `error: ${e.code || e.message}` }));
  });
}
app.get("/diag", async (req, res) => {
  const domain = String(req.query.domain || "").toLowerCase().replace(/[^a-z0-9.-]/g, "");
  if (!domain.includes(".")) return res.status(400).json({ error: "add ?domain=example.org" });
  let hosts = [`mail.${domain}`, domain];
  try { (await dns.resolveMx(domain)).forEach((m) => hosts.push(m.exchange.toLowerCase())); } catch {}
  hosts = [...new Set(hosts)].slice(0, 4);
  let myIp = null; try { myIp = (await fetch("https://api.ipify.org?format=json").then((r) => r.json())).ip; } catch {}
  const results = await Promise.all(hosts.flatMap((h) => [993, 143, 465, 587].map((p) => probe(h, p))));
  res.json({ connector_ip: myIp, results });
});
app.get("/health", (_req, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`Mail connector listening on ${PORT}`));
