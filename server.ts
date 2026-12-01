import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const ADMIN_AUTH_FILE = path.resolve(process.cwd(), '.admin-auth.json');
const ALERT_OUTBOX_FILE = path.resolve(process.cwd(), '.stock-alert-outbox.json');
const FIREBASE_CONFIG_FILE = path.resolve(process.cwd(), 'firebase-applet-config.json');
const BOOTSTRAP_ADMIN_EMAIL = 'sohel901190@gmail.com';
const SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || crypto.createHash('sha256').update(process.env.APP_URL || 'ms-fashion-secret-key').digest('hex');

const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const attemptStore = new Map<string, { count: number; lockedUntil: number }>();

function getFirebaseApiKey(): string {
  try {
    if (fs.existsSync(FIREBASE_CONFIG_FILE)) {
      const cfg = JSON.parse(fs.readFileSync(FIREBASE_CONFIG_FILE, 'utf8'));
      return String(cfg?.apiKey || '');
    }
  } catch {
    // ignore
  }
  return '';
}

async function verifyAdminRequest(req: express.Request): Promise<boolean> {
  const token = String(req.body?.sessionToken || req.headers['x-admin-session'] || '');
  const decoded = verifySessionToken(token);
  if (decoded && decoded.role === 'admin') return true;

  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : String(req.body?.firebaseIdToken || '').trim();
  const apiKey = getFirebaseApiKey();
  if (!idToken || !apiKey) return false;

  try {
    const resp = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    });
    if (!resp.ok) return false;
    const data = (await resp.json()) as { users?: Array<{ email?: string; emailVerified?: boolean }> };
    const u = data?.users?.[0];
    return Boolean(u && String(u.email || '').toLowerCase() === BOOTSTRAP_ADMIN_EMAIL && u.emailVerified);
  } catch {
    return false;
  }
}

function hashPassword(password: string, salt?: string): string {
  const usedSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, usedSalt, 64).toString('hex');
  return `${usedSalt}:${derived}`;
}

function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function getStoredAdminHash(): string {
  if (fs.existsSync(ADMIN_AUTH_FILE)) {
    try {
      const data = JSON.parse(fs.readFileSync(ADMIN_AUTH_FILE, 'utf8'));
      if (data?.passwordHash) return data.passwordHash;
    } catch {
      // regenerate below
    }
  }
  const initialPassword = process.env.MS_ADMIN_INITIAL_PASSWORD || 'dms1100';
  const passwordHash = hashPassword(initialPassword);
  fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify({ passwordHash, updatedAt: new Date().toISOString() }, null, 2));
  return passwordHash;
}

function signSessionToken(payload: Record<string, unknown>): string {
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): Record<string, unknown> | null {
  if (!token || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (typeof data.exp === 'number' && data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '8mb' }));

  app.post('/api/admin/login', (req, res) => {
    const clientIp = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local').split(',')[0].trim();
    const now = Date.now();
    const record = attemptStore.get(clientIp);
    if (record && record.lockedUntil > now) {
      const waitSec = Math.ceil((record.lockedUntil - now) / 1000);
      return res.status(429).json({
        error: `Too many failed attempts. Try again in ${waitSec} seconds.`,
        lockedUntil: record.lockedUntil,
      });
    }

    const password = String(req.body?.password || '');
    if (!password) {
      return res.status(400).json({ error: 'Password is required' });
    }

    const storedHash = getStoredAdminHash();
    if (!verifyPasswordHash(password, storedHash)) {
      const nextCount = (record && record.lockedUntil <= now ? record.count : 0) + 1;
      const lockedUntil = nextCount >= MAX_ATTEMPTS ? now + LOCKOUT_MS : 0;
      attemptStore.set(clientIp, { count: nextCount, lockedUntil });
      return res.status(401).json({
        error: lockedUntil
          ? 'Too many incorrect attempts. Locked for 15 minutes.'
          : `Incorrect password. ${MAX_ATTEMPTS - nextCount} attempts remaining.`,
      });
    }

    attemptStore.delete(clientIp);
    const token = signSessionToken({
      role: 'admin',
      iat: now,
      exp: now + 12 * 60 * 60 * 1000,
    });
    return res.json({ ok: true, sessionToken: token });
  });

  app.post('/api/admin/verify', (req, res) => {
    const token = String(req.body?.sessionToken || '');
    const decoded = verifySessionToken(token);
    if (!decoded || decoded.role !== 'admin') {
      return res.status(401).json({ ok: false });
    }
    return res.json({ ok: true });
  });

  app.post('/api/admin/change-password', (req, res) => {
    const token = String(req.body?.sessionToken || '');
    const decoded = verifySessionToken(token);
    if (!decoded || decoded.role !== 'admin') {
      return res.status(403).json({ error: 'Unauthorized' });
    }
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }
    const storedHash = getStoredAdminHash();
    if (!verifyPasswordHash(currentPassword, storedHash)) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
    const newHash = hashPassword(newPassword);
    fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify({ passwordHash: newHash, updatedAt: new Date().toISOString() }, null, 2));
    return res.json({ ok: true });
  });

  app.post('/api/admin/stock-alert-email', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }

    const toEmail = String(req.body?.toEmail || BOOTSTRAP_ADMIN_EMAIL).trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(toEmail)) {
      return res.status(400).json({ error: 'Valid recipient email address is required' });
    }

    interface StockAlertItem {
      productId: string;
      sku: string;
      productName: string;
      stock: number;
      threshold: number;
    }

    const rawItems: unknown[] = Array.isArray(req.body?.items) ? req.body.items : [];
    const items: StockAlertItem[] = rawItems
      .filter((it: unknown): it is Record<string, unknown> => Boolean(it && typeof it === 'object'))
      .slice(0, 100)
      .map((it: Record<string, unknown>): StockAlertItem => ({
        productId: String(it.productId || '').slice(0, 128),
        sku: String(it.sku || 'N/A').slice(0, 80),
        productName: String(it.productName || 'Product').slice(0, 200),
        stock: Math.max(0, Number(it.stock || 0)),
        threshold: Math.max(0, Number(it.threshold || 5)),
      }));

    if (!items.length) {
      return res.status(400).json({ error: 'At least one low-stock item is required' });
    }

    const subject = items.length === 1
      ? `[MS FASHION] Low Stock Alert: ${items[0].sku} (${items[0].stock} left)`
      : `[MS FASHION] Low Stock Alert: ${items.length} SKUs Below Threshold`;

    const lines = items.map(
      (it: StockAlertItem, i: number) => `${i + 1}. SKU: ${it.sku} | ${it.productName} | Current Stock: ${it.stock} (Min Threshold: ${it.threshold})`
    );
    const textBody = [
      'MS FASHION Inventory Threshold Alert',
      `Generated: ${new Date().toISOString()}`,
      '',
      'The following SKUs have dropped below their configured minimum stock threshold:',
      ...lines,
      '',
      'Please review and restock in the Admin Inventory dashboard.',
    ].join('\n');

    const escapeHtml = (s: string) => s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');

    const htmlRows = items
      .map((it: StockAlertItem) => `<tr><td style="padding:8px;border:1px solid #e4e4e7;font-family:monospace;">${escapeHtml(it.sku)}</td><td style="padding:8px;border:1px solid #e4e4e7;">${escapeHtml(it.productName)}</td><td style="padding:8px;border:1px solid #e4e4e7;font-weight:700;color:#b91c1c;">${it.stock}</td><td style="padding:8px;border:1px solid #e4e4e7;">${it.threshold}</td></tr>`)
      .join('');
    const htmlBody = `
      <div style="font-family:sans-serif;color:#111111;max-width:640px;">
        <h2 style="margin:0 0 8px;">MS FASHION Low Stock Alert</h2>
        <p style="margin:0 0 14px;color:#52525b;">The following product SKUs have dropped below their configured minimum stock value:</p>
        <table style="width:100%;border-collapse:collapse;font-size:14px;">
          <thead>
            <tr style="background:#f7f7f6;">
              <th style="padding:8px;border:1px solid #e4e4e7;text-align:left;">SKU</th>
              <th style="padding:8px;border:1px solid #e4e4e7;text-align:left;">Product</th>
              <th style="padding:8px;border:1px solid #e4e4e7;text-align:left;">Stock</th>
              <th style="padding:8px;border:1px solid #e4e4e7;text-align:left;">Min Threshold</th>
            </tr>
          </thead>
          <tbody>${htmlRows}</tbody>
        </table>
      </div>
    `;

    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    if (resendKey) {
      try {
        const resendResp = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${resendKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            from: process.env.ALERT_FROM_EMAIL || 'MS FASHION Alerts <onboarding@resend.dev>',
            to: [toEmail],
            subject,
            text: textBody,
            html: htmlBody,
          }),
        });
        const resendData = (await resendResp.json().catch(() => ({}))) as { id?: string; message?: string };
        if (resendResp.ok) {
          return res.json({ ok: true, mode: 'resend', id: resendData.id || '', toEmail, subject });
        }
        return res.status(502).json({ error: resendData.message || 'Email provider rejected request' });
      } catch (err) {
        return res.status(502).json({ error: err instanceof Error ? err.message : 'Email delivery failed' });
      }
    }

    const webhookUrl = String(process.env.ALERT_WEBHOOK_URL || '').trim();
    if (webhookUrl) {
      try {
        const whResp = await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ toEmail, subject, text: textBody, html: htmlBody, items }),
        });
        if (whResp.ok) {
          return res.json({ ok: true, mode: 'webhook', toEmail, subject });
        }
      } catch {
        // fall through to outbox + mailto fallback
      }
    }

    let existingOutbox: unknown[] = [];
    try {
      if (fs.existsSync(ALERT_OUTBOX_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(ALERT_OUTBOX_FILE, 'utf8'));
        if (Array.isArray(parsed)) existingOutbox = parsed;
      }
    } catch {
      existingOutbox = [];
    }
    const entry = {
      id: `email_${Date.now()}`,
      toEmail,
      subject,
      text: textBody,
      items,
      createdAt: new Date().toISOString(),
    };
    try {
      fs.writeFileSync(ALERT_OUTBOX_FILE, JSON.stringify([entry, ...existingOutbox].slice(0, 50), null, 2));
    } catch {
      // ignore disk write issues in read-only environments
    }

    const mailtoUrl = `mailto:${encodeURIComponent(toEmail)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(textBody)}`;
    return res.json({
      ok: true,
      mode: 'mailto_fallback',
      toEmail,
      subject,
      mailtoUrl,
      sentAt: entry.createdAt,
    });
  });

  const NEWSLETTER_OUTBOX_FILE = path.resolve(process.cwd(), '.newsletter-outbox.json');

  app.post('/api/newsletter/broadcast', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }

    const rawSubject = String(req.body?.subject || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
    const rawBody = String(req.body?.body || '').trim().slice(0, 10000);
    const brandName = String(req.body?.brandName || 'MS FASHION').replace(/[\r\n]+/g, ' ').trim().slice(0, 100) || 'MS FASHION';
    if (!rawSubject || !rawBody) {
      return res.status(400).json({ error: 'Broadcast subject and message body are required' });
    }

    const rawRecipients: unknown[] = Array.isArray(req.body?.recipients) ? req.body.recipients : [];
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    const uniqueRecipients = [...new Set(
      rawRecipients
        .map((r) => String(r || '').trim().toLowerCase().slice(0, 160))
        .filter((e) => emailRegex.test(e))
    )].slice(0, 500);

    if (!uniqueRecipients.length) {
      return res.status(400).json({ error: 'At least one valid subscriber email is required' });
    }

    const escapeHtml = (s: string) => s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');

    const htmlParagraphs = escapeHtml(rawBody).replace(/\r?\n/g, '<br/>');
    const htmlBody = `
      <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#111111;max-width:640px;margin:0 auto;padding:24px;border:1px solid #e4e4e7;border-radius:8px;background:#ffffff;">
        <div style="border-bottom:1px solid #e4e4e7;padding-bottom:12px;margin-bottom:16px;">
          <strong style="font-size:16px;letter-spacing:0.04em;">${escapeHtml(brandName)}</strong>
        </div>
        <h2 style="margin:0 0 12px;font-size:20px;line-height:1.3;">${escapeHtml(rawSubject)}</h2>
        <div style="font-size:14px;line-height:1.65;color:#27272a;">${htmlParagraphs}</div>
        <hr style="border:none;border-top:1px solid #e4e4e7;margin:20px 0 12px;" />
        <p style="margin:0;font-size:12px;color:#71717a;">You are receiving this update because you subscribed to ${escapeHtml(brandName)} newsletter.</p>
      </div>
    `;

    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    if (resendKey) {
      try {
        const fromAddr = process.env.ALERT_FROM_EMAIL || `${brandName} <onboarding@resend.dev>`;
        const sentIds: string[] = [];
        // Send in BCC batches of 45 to respect provider limits and protect subscriber email privacy
        for (let i = 0; i < uniqueRecipients.length; i += 45) {
          const batch = uniqueRecipients.slice(i, i + 45);
          const resendResp = await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${resendKey}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              from: fromAddr,
              to: [BOOTSTRAP_ADMIN_EMAIL],
              bcc: batch,
              subject: rawSubject,
              text: rawBody,
              html: htmlBody,
            }),
          });
          const resendData = (await resendResp.json().catch(() => ({}))) as { id?: string; message?: string };
          if (!resendResp.ok) {
            return res.status(502).json({ error: resendData.message || 'Email provider rejected broadcast' });
          }
          if (resendData.id) sentIds.push(resendData.id);
        }
        return res.json({
          ok: true,
          mode: 'resend',
          recipientCount: uniqueRecipients.length,
          subject: rawSubject,
          ids: sentIds,
          sentAt: new Date().toISOString(),
        });
      } catch (err) {
        return res.status(502).json({ error: err instanceof Error ? err.message : 'Broadcast delivery failed' });
      }
    }

    const webhookUrl = String(process.env.NEWSLETTER_WEBHOOK_URL || process.env.ALERT_WEBHOOK_URL || '').trim();
    if (webhookUrl) {
      try {
        const whResp = await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            type: 'newsletter_broadcast',
            brandName,
            subject: rawSubject,
            text: rawBody,
            html: htmlBody,
            recipients: uniqueRecipients,
          }),
        });
        if (whResp.ok) {
          return res.json({
            ok: true,
            mode: 'webhook',
            recipientCount: uniqueRecipients.length,
            subject: rawSubject,
            sentAt: new Date().toISOString(),
          });
        }
      } catch {
        // fall through to local outbox + mailto fallback
      }
    }

    let existingOutbox: unknown[] = [];
    try {
      if (fs.existsSync(NEWSLETTER_OUTBOX_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(NEWSLETTER_OUTBOX_FILE, 'utf8'));
        if (Array.isArray(parsed)) existingOutbox = parsed;
      }
    } catch {
      existingOutbox = [];
    }
    const sentAt = new Date().toISOString();
    const entry = {
      id: `nl_${Date.now()}`,
      subject: rawSubject,
      text: rawBody,
      recipientCount: uniqueRecipients.length,
      recipients: uniqueRecipients,
      createdAt: sentAt,
    };
    try {
      fs.writeFileSync(NEWSLETTER_OUTBOX_FILE, JSON.stringify([entry, ...existingOutbox].slice(0, 50), null, 2));
    } catch {
      // ignore read-only disk environments
    }

    const bccList = uniqueRecipients.slice(0, 50).join(',');
    const mailtoUrl = `mailto:?bcc=${encodeURIComponent(bccList)}&subject=${encodeURIComponent(rawSubject)}&body=${encodeURIComponent(rawBody)}`;
    return res.json({
      ok: true,
      mode: 'mailto_fallback',
      recipientCount: uniqueRecipients.length,
      subject: rawSubject,
      mailtoUrl,
      sentAt,
    });
  });

  app.get('/api/social/oembed', async (req, res) => {
    const rawUrl = String(req.query.url || '').trim();
    if (!rawUrl) {
      return res.status(400).json({ error: 'Missing url query parameter' });
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      return res.status(400).json({ error: 'Invalid URL' });
    }
    if (!['https:', 'http:'].includes(parsedUrl.protocol)) {
      return res.status(400).json({ error: 'Invalid URL protocol' });
    }
    const host = parsedUrl.hostname.toLowerCase();
    const isTikTok = host === 'tiktok.com' || host.endsWith('.tiktok.com');
    const isInstagram = host === 'instagram.com' || host.endsWith('.instagram.com');
    if (!isTikTok && !isInstagram) {
      return res.status(400).json({ error: 'Only TikTok and Instagram URLs are supported' });
    }

    const endpoint = isTikTok
      ? `https://www.tiktok.com/oembed?url=${encodeURIComponent(parsedUrl.toString())}`
      : `https://www.instagram.com/api/v1/oembed/?url=${encodeURIComponent(parsedUrl.toString())}`;

    try {
      const upstream = await fetch(endpoint, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; MSFashionStorefront/1.0)',
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(8000),
      });
      if (!upstream.ok) {
        return res.status(502).json({ error: `oEmbed upstream returned ${upstream.status}` });
      }
      const data = (await upstream.json()) as Record<string, unknown>;
      const htmlStr = typeof data.html === 'string' ? data.html : '';
      const srcMatch = htmlStr.match(/<iframe[^>]+src=["']([^"']+)["']/i);
      return res.json({
        ok: true,
        platform: isTikTok ? 'tiktok' : 'instagram',
        postUrl: parsedUrl.toString(),
        title: typeof data.title === 'string' ? data.title : '',
        authorName: typeof data.author_name === 'string' ? data.author_name : '',
        authorUrl: typeof data.author_url === 'string' ? data.author_url : '',
        thumbnailUrl: typeof data.thumbnail_url === 'string' ? data.thumbnail_url : '',
        embedProductId: typeof data.embed_product_id === 'string' ? data.embed_product_id : '',
        embedUrl: srcMatch ? srcMatch[1] : '',
        html: htmlStr,
      });
    } catch (err) {
      return res.status(502).json({
        error: err instanceof Error ? err.message : 'Failed to fetch social oEmbed',
      });
    }
  });

  const socialLatestCache = new Map<string, { expiresAt: number; payload: Record<string, unknown> }>();

  app.get('/api/social/latest', async (req, res) => {
    const cleanHandle = (raw: unknown, fallback: string) => {
      const cleaned = String(raw || '').trim().replace(/^@+/, '').replace(/[^a-zA-Z0-9._]/g, '').slice(0, 60);
      return cleaned || fallback;
    };
    const ttHandle = cleanHandle(req.query.tiktokHandle, 'msafashion20');
    const igHandle = cleanHandle(req.query.igHandle, 'msfas_ion20');
    const limitRaw = Number(req.query.limit || 4);
    const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(8, Math.floor(limitRaw))) : 4;
    const forceRefresh = String(req.query.refresh || '') === '1';

    const cacheKey = `${ttHandle}|${igHandle}|${limit}`;
    const cached = socialLatestCache.get(cacheKey);
    if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
      return res.json(cached.payload);
    }

    const extractTikTokIds = (html: string) => {
      const unique = new Set<string>();
      for (const m of html.matchAll(/\/video\/(\d{15,24})/g)) {
        if (m[1]) unique.add(m[1]);
      }
      return [...unique].sort((a, b) => {
        try {
          const ba = BigInt(a);
          const bb = BigInt(b);
          return bb > ba ? 1 : bb < ba ? -1 : 0;
        } catch {
          return b.localeCompare(a);
        }
      });
    };

    const snowflakeToIso = (id: string) => {
      try {
        const sec = Number(BigInt(id) >> 32n);
        if (sec > 1400000000 && sec < 2500000000) {
          return new Date(sec * 1000).toISOString();
        }
      } catch {
        // ignore invalid BigInt
      }
      return '';
    };

    const tiktokPosts: Array<Record<string, unknown>> = [];
    const instagramPosts: Array<Record<string, unknown>> = [];

    // 1. Live TikTok profile feed (embed endpoint exposes public video IDs cleanly)
    try {
      let videoIds: string[] = [];
      const ttUrls = [
        `https://www.tiktok.com/embed/@${encodeURIComponent(ttHandle)}`,
        `https://www.tiktok.com/@${encodeURIComponent(ttHandle)}`,
      ];
      for (const url of ttUrls) {
        try {
          const resp = await fetch(url, {
            headers: {
              'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
              Accept: 'text/html,application/xhtml+xml',
              'Accept-Language': 'en-US,en;q=0.9',
            },
            signal: AbortSignal.timeout(9000),
          });
          if (resp.ok) {
            const html = await resp.text();
            const found = extractTikTokIds(html);
            if (found.length) {
              videoIds = found;
              break;
            }
          }
        } catch {
          // try next TikTok endpoint
        }
      }

      const topIds = videoIds.slice(0, limit);
      const enriched = await Promise.allSettled(
        topIds.map(async (videoId) => {
          const postUrl = `https://www.tiktok.com/@${ttHandle}/video/${videoId}`;
          let title = '';
          let thumbnailUrl = '';
          let authorName = `@${ttHandle}`;
          let authorUrl = `https://www.tiktok.com/@${ttHandle}`;
          try {
            const oeResp = await fetch(`https://www.tiktok.com/oembed?url=${encodeURIComponent(postUrl)}`, {
              headers: {
                'User-Agent': 'Mozilla/5.0 (compatible; MSFashionStorefront/1.0)',
                Accept: 'application/json',
              },
              signal: AbortSignal.timeout(4000),
            });
            if (oeResp.ok) {
              const oe = (await oeResp.json()) as Record<string, unknown>;
              if (typeof oe.title === 'string' && oe.title.trim()) title = oe.title.trim();
              if (typeof oe.thumbnail_url === 'string' && oe.thumbnail_url.trim()) thumbnailUrl = oe.thumbnail_url.trim();
              if (typeof oe.author_name === 'string' && oe.author_name.trim()) {
                authorName = `@${oe.author_name.trim().replace(/^@/, '')}`;
              }
              if (typeof oe.author_url === 'string' && oe.author_url.trim()) authorUrl = oe.author_url.trim();
            }
          } catch {
            // optional oEmbed metadata fallback
          }

          return {
            id: `tt_live_${videoId}`,
            platform: 'tiktok',
            handle: authorName,
            authorUrl,
            contentId: videoId,
            createdAtIso: snowflakeToIso(videoId),
            typeLabel: 'Latest Video',
            typeLabelBn: 'সর্বশেষ ভিডিও',
            title,
            caption: title,
            captionBn: title,
            thumbnailUrl,
            imageUrl: thumbnailUrl,
            postUrl,
            embedUrl: `https://www.tiktok.com/player/v1/${videoId}?embed_from=oembed&music_info=1&description=1&controls=1&play_button=1&volume_control=1&fullscreen_button=1&rel=0&muted=1&loop=1&autoplay=0`,
            oembedFetched: true,
            liveDiscovered: true,
          };
        })
      );

      for (const r of enriched) {
        if (r.status === 'fulfilled' && r.value) tiktokPosts.push(r.value);
      }
    } catch {
      // non-fatal TikTok error
    }

    // 2. Optional Instagram Graph API feed (requires INSTAGRAM_ACCESS_TOKEN env secret)
    const igToken = String(process.env.INSTAGRAM_ACCESS_TOKEN || '').trim();
    if (igToken) {
      try {
        const igResp = await fetch(
          `https://graph.instagram.com/me/media?fields=id,caption,media_type,media_url,thumbnail_url,permalink,timestamp&limit=${limit}&access_token=${encodeURIComponent(igToken)}`,
          {
            headers: { Accept: 'application/json' },
            signal: AbortSignal.timeout(8000),
          }
        );
        if (igResp.ok) {
          const igJson = (await igResp.json()) as { data?: Array<Record<string, unknown>> };
          const items = Array.isArray(igJson?.data) ? igJson.data : [];
          for (const item of items) {
            const permalink = typeof item.permalink === 'string' ? item.permalink.trim() : '';
            if (!/^https?:\/\/(?:www\.)?instagram\.com\//i.test(permalink)) continue;
            const igMatch = permalink.match(/instagram\.com\/(?:[^/?#]+\/)?(reel|reels|p|tv)\/([A-Za-z0-9_-]+)/i);
            const kindRaw = igMatch ? igMatch[1].toLowerCase() : 'reel';
            const kind = kindRaw === 'reels' ? 'reel' : kindRaw;
            const code = igMatch ? igMatch[2] : String(item.id || '');
            const captionText = typeof item.caption === 'string' ? item.caption.trim().slice(0, 300) : '';
            const thumb = typeof item.thumbnail_url === 'string' && item.thumbnail_url.trim()
              ? item.thumbnail_url.trim()
              : (typeof item.media_url === 'string' ? item.media_url.trim() : '');
            instagramPosts.push({
              id: `ig_live_${code}`,
              platform: 'instagram',
              handle: `@${igHandle}`,
              authorUrl: `https://www.instagram.com/${igHandle}/`,
              contentId: code,
              createdAtIso: typeof item.timestamp === 'string' ? item.timestamp : '',
              typeLabel: kind === 'reel' ? 'Latest Reel' : 'Latest Post',
              typeLabelBn: kind === 'reel' ? 'সর্বশেষ রিলস' : 'সর্বশেষ পোস্ট',
              title: captionText,
              caption: captionText,
              captionBn: captionText,
              thumbnailUrl: thumb,
              imageUrl: thumb,
              postUrl: permalink,
              embedUrl: code ? `https://www.instagram.com/${kind}/${code}/embed/` : '',
              oembedFetched: true,
              liveDiscovered: true,
            });
          }
        }
      } catch {
        // non-fatal Instagram Graph API error
      }
    }

    const payload = {
      ok: true,
      syncedAt: new Date().toISOString(),
      tiktokHandle: `@${ttHandle}`,
      igHandle: `@${igHandle}`,
      instagramConfigured: Boolean(igToken),
      tiktok: tiktokPosts,
      instagram: instagramPosts,
    };

    socialLatestCache.set(cacheKey, {
      expiresAt: Date.now() + 45_000,
      payload,
    });

    res.setHeader('Cache-Control', 'no-store');
    return res.json(payload);
  });


  const STOREFRONT_CACHE_FILE = path.resolve(process.cwd(), '.msf-storefront-cache.json');
  const STOREFRONT_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours in-memory + disk cache
  let storefrontCatalogMemoryCache: {
    expiresAt: number;
    quotaBlockedUntil: number;
    payload: Record<string, unknown> | null;
  } = {
    expiresAt: 0,
    quotaBlockedUntil: 0,
    payload: null,
  };

  function getFirebaseProjectInfo(): { projectId: string; databaseId: string; apiKey: string } {
    try {
      if (fs.existsSync(FIREBASE_CONFIG_FILE)) {
        const cfg = JSON.parse(fs.readFileSync(FIREBASE_CONFIG_FILE, 'utf8'));
        return {
          projectId: String(cfg?.projectId || ''),
          databaseId: String(cfg?.firestoreDatabaseId || '(default)'),
          apiKey: String(cfg?.apiKey || ''),
        };
      }
    } catch {
      // ignore
    }
    return { projectId: '', databaseId: '(default)', apiKey: '' };
  }

  function decodeFirestoreValue(val: unknown): unknown {
    if (!val || typeof val !== 'object') return null;
    const v = val as Record<string, unknown>;
    if ('nullValue' in v) return null;
    if ('booleanValue' in v) return Boolean(v.booleanValue);
    if ('integerValue' in v) return Number(v.integerValue);
    if ('doubleValue' in v) return Number(v.doubleValue);
    if ('stringValue' in v) return String(v.stringValue);
    if ('timestampValue' in v) return String(v.timestampValue);
    if ('referenceValue' in v) return String(v.referenceValue);
    if ('arrayValue' in v) {
      const arrObj = v.arrayValue as { values?: unknown[] } | undefined;
      return Array.isArray(arrObj?.values) ? arrObj.values.map(decodeFirestoreValue) : [];
    }
    if ('mapValue' in v) {
      const mapObj = v.mapValue as { fields?: Record<string, unknown> } | undefined;
      return decodeFirestoreFields(mapObj?.fields || {});
    }
    return null;
  }

  function decodeFirestoreFields(fields: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(fields || {})) {
      out[k] = decodeFirestoreValue(v);
    }
    return out;
  }

  function sanitizePublicCatalogPayload(raw: Record<string, unknown>): Record<string, unknown> {
    const rawSettings = raw.settings && typeof raw.settings === 'object' ? { ...(raw.settings as Record<string, unknown>) } : null;
    if (rawSettings && rawSettings.stockAlertConfig && typeof rawSettings.stockAlertConfig === 'object') {
      const sac = { ...(rawSettings.stockAlertConfig as Record<string, unknown>) };
      delete sac.alertEmail;
      rawSettings.stockAlertConfig = sac;
    }
    return {
      ok: true,
      source: 'server-cache',
      cachedAt: typeof raw.cachedAt === 'string' ? raw.cachedAt : new Date().toISOString(),
      settings: rawSettings,
      categories: Array.isArray(raw.categories) ? raw.categories : [],
      banners: Array.isArray(raw.banners) ? raw.banners : [],
      products: Array.isArray(raw.products) ? raw.products : [],
      reviews: Array.isArray(raw.reviews) ? raw.reviews : [],
    };
  }

  function loadDiskCatalogCache(): Record<string, unknown> | null {
    try {
      if (!fs.existsSync(STOREFRONT_CACHE_FILE)) return null;
      const parsed = JSON.parse(fs.readFileSync(STOREFRONT_CACHE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object' && Array.isArray(parsed.products)) {
        return sanitizePublicCatalogPayload(parsed as Record<string, unknown>);
      }
    } catch {
      // ignore corrupted cache
    }
    return null;
  }

  function saveCatalogCache(payload: Record<string, unknown>) {
    const clean = sanitizePublicCatalogPayload(payload);
    storefrontCatalogMemoryCache = {
      expiresAt: Date.now() + STOREFRONT_CACHE_TTL_MS,
      quotaBlockedUntil: 0,
      payload: clean,
    };
    try {
      fs.writeFileSync(STOREFRONT_CACHE_FILE, JSON.stringify(clean));
    } catch {
      // ignore read-only disk environments
    }
    return clean;
  }

  async function runPublicFirestoreQuery(
    baseDocsUrl: string,
    collectionId: string,
    filters: Array<{ field: string; value: unknown }>,
    limitCount = 100
  ): Promise<{ docs: Array<Record<string, unknown>>; quotaExceeded: boolean }> {
    const whereClause =
      filters.length === 1
        ? {
            fieldFilter: {
              field: { fieldPath: filters[0].field },
              op: 'EQUAL',
              value:
                typeof filters[0].value === 'boolean'
                  ? { booleanValue: filters[0].value }
                  : { stringValue: String(filters[0].value) },
            },
          }
        : filters.length > 1
          ? {
              compositeFilter: {
                op: 'AND',
                filters: filters.map((f) => ({
                  fieldFilter: {
                    field: { fieldPath: f.field },
                    op: 'EQUAL',
                    value:
                      typeof f.value === 'boolean'
                        ? { booleanValue: f.value }
                        : { stringValue: String(f.value) },
                  },
                })),
              },
            }
          : undefined;

    const resp = await fetch(`${baseDocsUrl}:runQuery`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId }],
          ...(whereClause ? { where: whereClause } : {}),
          limit: limitCount,
        },
      }),
      signal: AbortSignal.timeout(9000),
    });

    if (resp.status === 429) {
      return { docs: [], quotaExceeded: true };
    }
    if (!resp.ok) {
      return { docs: [], quotaExceeded: false };
    }
    const rows = (await resp.json().catch(() => [])) as Array<{ document?: { name?: string; fields?: Record<string, unknown> } }>;
    const docs: Array<Record<string, unknown>> = [];
    for (const row of rows) {
      if (!row?.document?.fields) continue;
      const docName = String(row.document.name || '');
      const docId = docName.split('/').pop() || '';
      docs.push({ id: docId, ...decodeFirestoreFields(row.document.fields) });
    }
    return { docs, quotaExceeded: false };
  }

  app.get('/api/storefront/catalog', async (req, res) => {
    const force = String(req.query.refresh || '') === '1';
    const now = Date.now();

    if (!force && storefrontCatalogMemoryCache.payload && storefrontCatalogMemoryCache.expiresAt > now) {
      res.setHeader('Cache-Control', 'public, max-age=120');
      return res.json(storefrontCatalogMemoryCache.payload);
    }

    if (!force && !storefrontCatalogMemoryCache.payload) {
      const diskPayload = loadDiskCatalogCache();
      if (diskPayload) {
        const cachedTs = Date.parse(String(diskPayload.cachedAt || '')) || 0;
        if (cachedTs && now - cachedTs < STOREFRONT_CACHE_TTL_MS) {
          storefrontCatalogMemoryCache.payload = diskPayload;
          storefrontCatalogMemoryCache.expiresAt = cachedTs + STOREFRONT_CACHE_TTL_MS;
          res.setHeader('Cache-Control', 'public, max-age=120');
          return res.json(diskPayload);
        }
        storefrontCatalogMemoryCache.payload = diskPayload;
      }
    }

    if (storefrontCatalogMemoryCache.quotaBlockedUntil > now) {
      if (storefrontCatalogMemoryCache.payload) {
        return res.json({ ...storefrontCatalogMemoryCache.payload, stale: true, quotaExceeded: true });
      }
      return res.status(200).json({ ok: false, quotaExceeded: true, retryAfterMs: storefrontCatalogMemoryCache.quotaBlockedUntil - now });
    }

    const { projectId, databaseId, apiKey } = getFirebaseProjectInfo();
    if (!projectId) {
      return res.status(200).json({ ok: false, error: 'Firebase project not configured' });
    }

    const baseDocsUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(databaseId)}/documents`;
    const keyQs = apiKey ? `?key=${encodeURIComponent(apiKey)}` : '';

    try {
      const [settingsResp, catRes, banRes, prodRes, revRes] = await Promise.all([
        fetch(`${baseDocsUrl}/settings/public${keyQs}`, { signal: AbortSignal.timeout(8000) }),
        runPublicFirestoreQuery(baseDocsUrl, 'categories', [{ field: 'enabled', value: true }], 100),
        runPublicFirestoreQuery(baseDocsUrl, 'banners', [{ field: 'enabled', value: true }], 30),
        runPublicFirestoreQuery(baseDocsUrl, 'products', [{ field: 'active', value: true }, { field: 'published', value: true }], 120),
        runPublicFirestoreQuery(baseDocsUrl, 'reviews', [{ field: 'status', value: 'approved' }], 30),
      ]);

      const hitQuota = settingsResp.status === 429 || catRes.quotaExceeded || banRes.quotaExceeded || prodRes.quotaExceeded || revRes.quotaExceeded;
      if (hitQuota) {
        storefrontCatalogMemoryCache.quotaBlockedUntil = now + 5 * 60 * 1000;
        if (storefrontCatalogMemoryCache.payload) {
          return res.json({ ...storefrontCatalogMemoryCache.payload, stale: true, quotaExceeded: true });
        }
        return res.status(200).json({ ok: false, quotaExceeded: true });
      }

      let settingsObj: Record<string, unknown> | null = null;
      if (settingsResp.ok) {
        const sJson = (await settingsResp.json().catch(() => null)) as { fields?: Record<string, unknown> } | null;
        if (sJson?.fields) settingsObj = decodeFirestoreFields(sJson.fields);
      }

      const sortedCats = [...catRes.docs].sort((a, b) => Number(a.order || 0) - Number(b.order || 0));
      const sortedBans = [...banRes.docs].sort((a, b) => Number(a.order || 0) - Number(b.order || 0));
      const sortedProds = [...prodRes.docs].sort((a, b) => Date.parse(String(b.createdAt || '')) - Date.parse(String(a.createdAt || '')));
      const sortedRevs = [...revRes.docs].sort((a, b) => Date.parse(String(b.createdAt || '')) - Date.parse(String(a.createdAt || '')));

      const saved = saveCatalogCache({
        cachedAt: new Date().toISOString(),
        settings: settingsObj,
        categories: sortedCats,
        banners: sortedBans,
        products: sortedProds,
        reviews: sortedRevs,
      });

      res.setHeader('Cache-Control', 'public, max-age=120');
      return res.json(saved);
    } catch {
      if (storefrontCatalogMemoryCache.payload) {
        return res.json({ ...storefrontCatalogMemoryCache.payload, stale: true });
      }
      return res.status(200).json({ ok: false, error: 'Storefront cache unavailable' });
    }
  });

  app.post('/api/storefront/catalog/sync', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const existing = storefrontCatalogMemoryCache.payload || loadDiskCatalogCache() || {};
    const saved = saveCatalogCache({
      cachedAt: new Date().toISOString(),
      settings: body.settings !== undefined ? body.settings : existing.settings,
      categories: Array.isArray(body.categories) ? body.categories : existing.categories,
      banners: Array.isArray(body.banners) ? body.banners : existing.banners,
      products: Array.isArray(body.products) ? body.products : existing.products,
      reviews: Array.isArray(body.reviews) ? body.reviews : existing.reviews,
    });
    return res.json({ ok: true, cachedAt: saved.cachedAt, productCount: (saved.products as unknown[]).length });
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`MS FASHION server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
