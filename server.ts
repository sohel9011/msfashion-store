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

  const ALLOWED_SOCIAL_MEDIA_HOSTS = [
    '.cdninstagram.com',
    '.fbcdn.net',
    '.tiktokcdn.com',
    '.tiktokcdn-us.com',
    '.tiktokcdn-eu.com',
    '.tiktokcdn-in.com',
    '.ttwstatic.com',
    '.ibytedtos.com',
  ];

  function isAllowedSocialMediaUrl(rawUrl: string): URL | null {
    try {
      const u = new URL(rawUrl);
      if (u.protocol !== 'https:') return null;
      const host = u.hostname.toLowerCase();
      if (!host || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
        return null;
      }
      const allowed = ALLOWED_SOCIAL_MEDIA_HOSTS.some((suffix) => host.endsWith(suffix));
      return allowed ? u : null;
    } catch {
      return null;
    }
  }

  function decodeDoubleEscapedJsonString(raw: string): string {
    if (!raw) return '';
    let s = raw;
    try {
      s = JSON.parse(`"${raw.replace(/"/g, '\\"')}"`);
    } catch {
      // ignore first pass failure
    }
    if (s.includes('\\/') || s.includes('\\u002')) {
      try {
        s = JSON.parse(`"${s.replace(/"/g, '\\"')}"`);
      } catch {
        s = s.replace(/\\u0026/gi, '&').replace(/\\u002F/gi, '/').replace(/\\u0025/gi, '%').replace(/\\\//g, '/');
      }
    }
    return s.replace(/\\\//g, '/').trim();
  }

  async function fetchInstagramPostDetails(postUrl: string, fallbackHandle = 'msfas_ion20') {
    const cleanUrl = String(postUrl || '').trim();
    const igMatch = cleanUrl.match(/instagram\.com\/(?:[^/?#]+\/)?(reel|reels|p|tv)\/([A-Za-z0-9_-]+)/i);
    const kindRaw = igMatch ? igMatch[1].toLowerCase() : 'reel';
    const kind = kindRaw === 'reels' ? 'reel' : kindRaw;
    const code = igMatch ? igMatch[2] : '';

    let authorName = `@${fallbackHandle}`;
    let authorUrl = `https://www.instagram.com/${fallbackHandle}/`;
    let title = '';
    let thumbnailUrl = '';
    let videoUrl = '';

    // 1) Parse rich caption, thumbnail & direct MP4 video URL from captioned embed HTML
    if (code) {
      try {
        const embResp = await fetch(`https://www.instagram.com/p/${encodeURIComponent(code)}/embed/captioned/`, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            Accept: 'text/html,application/xhtml+xml',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(8000),
        });
        if (embResp.ok) {
          const html = await embResp.text();

          const extractJsonFieldUrl = (field: string): string => {
            const marker = `${field}\\":\\"`;
            const idx = html.indexOf(marker);
            if (idx > -1) {
              const start = idx + marker.length;
              const end = html.indexOf('\\"', start);
              if (end > start && end - start < 4000) {
                const decoded = decodeDoubleEscapedJsonString(html.slice(start, end));
                if (/^https:\/\//i.test(decoded)) return decoded;
              }
            }
            const plainMarker = `"${field}":"`;
            const pIdx = html.indexOf(plainMarker);
            if (pIdx > -1) {
              const start = pIdx + plainMarker.length;
              const end = html.indexOf('"', start);
              if (end > start && end - start < 4000) {
                const decoded = decodeDoubleEscapedJsonString(html.slice(start, end));
                if (/^https:\/\//i.test(decoded)) return decoded;
              }
            }
            return '';
          };

          videoUrl = extractJsonFieldUrl('video_url');
          thumbnailUrl = extractJsonFieldUrl('display_url') || extractJsonFieldUrl('thumbnail_src');
          if (!thumbnailUrl) {
            const imgTag = html.match(/class="EmbeddedMediaImage"[^>]*src="([^"]+)"/i)
              || html.match(/src="(https:\/\/scontent[^"]+)"[^>]*class="EmbeddedMediaImage"/i);
            if (imgTag?.[1]) thumbnailUrl = imgTag[1].replace(/&amp;/g, '&');
          }

          const userMarker = 'username\\":\\"';
          const uIdx = html.indexOf(userMarker);
          if (uIdx > -1) {
            const uStart = uIdx + userMarker.length;
            const uEnd = html.indexOf('\\"', uStart);
            if (uEnd > uStart && uEnd - uStart < 80) {
              const uname = html.slice(uStart, uEnd).replace(/[^a-zA-Z0-9._]/g, '');
              if (uname) {
                authorName = `@${uname}`;
                authorUrl = `https://www.instagram.com/${uname}/`;
              }
            }
          }

          const capMarker = 'edge_media_to_caption\\":{\\"edges\\":[{\\"node\\":{\\"text\\":\\"';
          const cIdx = html.indexOf(capMarker);
          if (cIdx > -1) {
            const cStart = cIdx + capMarker.length;
            const cEnd = html.indexOf('\\"', cStart);
            if (cEnd > cStart && cEnd - cStart < 2000) {
              title = decodeDoubleEscapedJsonString(html.slice(cStart, cEnd)).slice(0, 300);
            }
          }
        }
      } catch {
        // ignore and fall back to Instagram v1 oEmbed below
      }
    }

    // 2) Official Instagram v1 oEmbed endpoint for authoritative handle & fallback thumbnail
    try {
      const oeResp = await fetch(`https://www.instagram.com/api/v1/oembed/?url=${encodeURIComponent(cleanUrl)}`, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; MSFashionStorefront/1.0)',
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(6500),
      });
      if (oeResp.ok) {
        const oe = (await oeResp.json()) as Record<string, unknown>;
        if (typeof oe.author_name === 'string' && oe.author_name.trim()) {
          authorName = `@${oe.author_name.trim().replace(/^@/, '')}`;
        }
        if (typeof oe.author_url === 'string' && oe.author_url.trim()) {
          authorUrl = oe.author_url.trim();
        }
        if (!title && typeof oe.title === 'string' && oe.title.trim()) {
          title = oe.title.trim().slice(0, 300);
        }
        if (!thumbnailUrl && typeof oe.thumbnail_url === 'string' && oe.thumbnail_url.trim()) {
          thumbnailUrl = oe.thumbnail_url.trim();
        }
      }
    } catch {
      // non-fatal oEmbed fallback
    }

    return {
      ok: Boolean(thumbnailUrl || videoUrl || code),
      platform: 'instagram',
      kind,
      contentId: code,
      authorName,
      authorUrl,
      title,
      thumbnailUrl,
      videoUrl,
      embedUrl: code ? `https://www.instagram.com/${kind}/${code}/embed/` : '',
    };
  }

  async function fetchTikTokProfileVideoItems(ttHandle: string): Promise<Array<Record<string, unknown>>> {
    const urls = [
      `https://www.tiktok.com/embed/@${encodeURIComponent(ttHandle)}`,
      `https://www.tiktok.com/@${encodeURIComponent(ttHandle)}`,
    ];
    for (const url of urls) {
      try {
        const resp = await fetch(url, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            Accept: 'text/html,application/xhtml+xml',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(9000),
        });
        if (!resp.ok) continue;
        const html = await resp.text();
        const frontityMatch = html.match(/<script id="__FRONTITY_CONNECT_STATE__"[^>]*>([\s\S]*?)<\/script>/);
        if (frontityMatch?.[1]) {
          try {
            const parsed = JSON.parse(frontityMatch[1]) as {
              source?: { data?: Record<string, { videoList?: Array<Record<string, unknown>> }> };
            };
            const dataMap = parsed?.source?.data || {};
            const entry = Object.values(dataMap).find((v) => Array.isArray(v?.videoList) && v.videoList.length > 0);
            if (entry && Array.isArray(entry.videoList)) {
              return entry.videoList
                .filter((item) => item && !item.privateItem && /^\d{12,24}$/.test(String(item.id || '')))
                .sort((a, b) => {
                  try {
                    const ba = BigInt(String(a.id));
                    const bb = BigInt(String(b.id));
                    return bb > ba ? 1 : bb < ba ? -1 : 0;
                  } catch {
                    return String(b.id).localeCompare(String(a.id));
                  }
                });
            }
          } catch {
            // fall through to regex IDs
          }
        }
        const unique = new Set<string>();
        for (const m of html.matchAll(/\/video\/(\d{15,24})/g)) {
          if (m[1]) unique.add(m[1]);
        }
        if (unique.size > 0) {
          return [...unique]
            .sort((a, b) => {
              try {
                const ba = BigInt(a);
                const bb = BigInt(b);
                return bb > ba ? 1 : bb < ba ? -1 : 0;
              } catch {
                return b.localeCompare(a);
              }
            })
            .map((id) => ({ id, authorUniqueId: ttHandle }));
        }
      } catch {
        // try next URL
      }
    }
    return [];
  }

  async function fetchTikTokSingleVideoMeta(videoUrl: string) {
    let title = '';
    let thumbnailUrl = '';
    let videoStreamUrl = '';
    let authorName = '';
    let authorUrl = '';
    let embedUrl = '';
    let contentId = '';

    const idMatch = videoUrl.match(/\/(?:video|v)\/(\d{8,24})/i);
    if (idMatch?.[1]) contentId = idMatch[1];

    // 1) Official TikTok oEmbed
    try {
      const upstream = await fetch(`https://www.tiktok.com/oembed?url=${encodeURIComponent(videoUrl)}`, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; MSFashionStorefront/1.0)',
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(6000),
      });
      if (upstream.ok) {
        const data = (await upstream.json()) as Record<string, unknown>;
        const htmlStr = typeof data.html === 'string' ? data.html : '';
        const srcMatch = htmlStr.match(/<iframe[^>]+src=["']([^"']+)["']/i);
        if (typeof data.title === 'string') title = data.title.trim();
        if (typeof data.author_name === 'string') authorName = data.author_name.trim();
        if (typeof data.author_url === 'string') authorUrl = data.author_url.trim();
        if (typeof data.thumbnail_url === 'string') thumbnailUrl = data.thumbnail_url.trim();
        if (typeof data.embed_product_id === 'string' && data.embed_product_id.trim()) contentId = data.embed_product_id.trim();
        if (srcMatch?.[1]) embedUrl = srcMatch[1];
      }
    } catch {
      // continue to HTML metadata fallback
    }

    // 2) Fallback: __UNIVERSAL_DATA_FOR_REHYDRATION__ on video page exposes direct MP4 playAddr, cover & desc
    if (!videoStreamUrl || !thumbnailUrl || !title) {
      try {
        const pageResp = await fetch(videoUrl, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
            Accept: 'text/html,application/xhtml+xml',
          },
          signal: AbortSignal.timeout(7000),
        });
        if (pageResp.ok) {
          const html = await pageResp.text();
          const uniMatch = html.match(/<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>([\s\S]*?)<\/script>/);
          if (uniMatch?.[1]) {
            const parsed = JSON.parse(uniMatch[1]) as {
              __DEFAULT_SCOPE__?: {
                'webapp.video-detail'?: {
                  itemInfo?: {
                    itemStruct?: {
                      desc?: string;
                      author?: { uniqueId?: string; nickname?: string };
                      video?: { cover?: string; originCover?: string; dynamicCover?: string; playAddr?: string };
                    };
                  };
                };
              };
            };
            const item = parsed?.__DEFAULT_SCOPE__?.['webapp.video-detail']?.itemInfo?.itemStruct;
            if (item) {
              if (!title && typeof item.desc === 'string') title = item.desc.trim().slice(0, 300);
              if (!thumbnailUrl && item.video) {
                thumbnailUrl = String(item.video.cover || item.video.originCover || item.video.dynamicCover || '').trim();
              }
              if (!videoStreamUrl && item.video?.playAddr) {
                videoStreamUrl = String(item.video.playAddr).trim();
              }
              if (!authorName && item.author?.uniqueId) {
                authorName = `@${item.author.uniqueId}`;
                if (!authorUrl) authorUrl = `https://www.tiktok.com/@${item.author.uniqueId}`;
              }
            }
          }
        }
      } catch {
        // non-fatal fallback
      }
    }

    if (!embedUrl && contentId) {
      embedUrl = `https://www.tiktok.com/player/v1/${contentId}?embed_from=oembed&music_info=1&description=1&controls=1&play_button=1&volume_control=1&fullscreen_button=1&rel=0&muted=1&loop=1&autoplay=0`;
    }

    return {
      ok: Boolean(embedUrl || videoStreamUrl || thumbnailUrl),
      platform: 'tiktok',
      postUrl: videoUrl,
      title,
      authorName,
      authorUrl,
      thumbnailUrl,
      videoUrl: videoStreamUrl,
      embedProductId: contentId,
      embedUrl,
    };
  }

  app.get('/api/social/media', async (req, res) => {
    const rawUrl = String(req.query.url || '').trim();
    const safeUrl = isAllowedSocialMediaUrl(rawUrl);
    if (!safeUrl) {
      return res.status(400).json({ error: 'Allowed Instagram/TikTok CDN URL required' });
    }
    try {
      const headers: Record<string, string> = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36',
      };
      if (typeof req.headers.range === 'string') {
        headers.Range = req.headers.range;
      }
      const upstream = await fetch(safeUrl.toString(), {
        headers,
        signal: AbortSignal.timeout(12000),
      });
      if (!upstream.ok && upstream.status !== 206) {
        return res.status(502).end();
      }
      const ct = upstream.headers.get('content-type') || 'application/octet-stream';
      if (!ct.startsWith('image/') && !ct.startsWith('video/')) {
        return res.status(415).end();
      }
      res.status(upstream.status);
      res.setHeader('Content-Type', ct);
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Cache-Control', 'public, max-age=1800');
      const acceptRanges = upstream.headers.get('accept-ranges');
      const contentRange = upstream.headers.get('content-range');
      const contentLength = upstream.headers.get('content-length');
      if (acceptRanges) res.setHeader('Accept-Ranges', acceptRanges);
      if (contentRange) res.setHeader('Content-Range', contentRange);
      if (contentLength) res.setHeader('Content-Length', contentLength);
      const buf = Buffer.from(await upstream.arrayBuffer());
      return res.send(buf);
    } catch {
      return res.status(502).end();
    }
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

    try {
      if (isInstagram) {
        const ig = await fetchInstagramPostDetails(parsedUrl.toString());
        if (!ig.ok) {
          return res.status(502).json({ error: 'Instagram post metadata unavailable' });
        }
        return res.json({
          ok: true,
          platform: 'instagram',
          postUrl: parsedUrl.toString(),
          title: ig.title,
          authorName: ig.authorName,
          authorUrl: ig.authorUrl,
          thumbnailUrl: ig.thumbnailUrl,
          videoUrl: ig.videoUrl,
          embedProductId: ig.contentId,
          embedUrl: ig.embedUrl,
        });
      }

      const tt = await fetchTikTokSingleVideoMeta(parsedUrl.toString());
      if (!tt.ok) {
        return res.status(502).json({ error: 'TikTok metadata unavailable' });
      }
      return res.json(tt);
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

    // 1. Live TikTok profile feed (parses __FRONTITY_CONNECT_STATE__ for covers, captions & MP4 URLs)
    try {
      const videoItems = await fetchTikTokProfileVideoItems(ttHandle);
      const topItems = videoItems.slice(0, limit);
      for (const item of topItems) {
        const videoId = String(item.id || '').trim();
        if (!videoId) continue;
        const postUrl = `https://www.tiktok.com/@${ttHandle}/video/${videoId}`;
        const title = typeof item.desc === 'string' ? item.desc.trim().slice(0, 300) : '';
        const thumbnailUrl = String(item.coverUrl || item.originCoverUrl || item.dynamicCoverUrl || '').trim();
        const videoUrl = String(item.playAddr || '').trim();
        const handleClean = String(item.authorUniqueId || ttHandle).trim().replace(/^@/, '');
        tiktokPosts.push({
          id: `tt_live_${videoId}`,
          platform: 'tiktok',
          handle: `@${handleClean}`,
          authorUrl: `https://www.tiktok.com/@${handleClean}`,
          contentId: videoId,
          createdAtIso: snowflakeToIso(videoId),
          typeLabel: 'Latest Video',
          typeLabelBn: 'সর্বশেষ ভিডিও',
          title,
          caption: title,
          captionBn: title,
          thumbnailUrl,
          imageUrl: thumbnailUrl,
          videoUrl,
          postUrl,
          embedUrl: `https://www.tiktok.com/player/v1/${videoId}?embed_from=oembed&music_info=1&description=1&controls=1&play_button=1&volume_control=1&fullscreen_button=1&rel=0&muted=1&loop=1&autoplay=0`,
          oembedFetched: true,
          liveDiscovered: true,
        });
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
            const vidUrl = String(item.media_type || '').toUpperCase() === 'VIDEO' && typeof item.media_url === 'string'
              ? item.media_url.trim()
              : '';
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
              videoUrl: vidUrl,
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
  const CATALOG_JSON_FILE = path.resolve(process.cwd(), 'catalog.json');
  const DEFAULT_STEADFAST_RELAY_URL = 'https://msfashion-freecloudflareworkerrelayforsteadfast.sohel901190.workers.dev';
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
    if (rawSettings) {
      if (!rawSettings.steadfastRelayUrl) {
        rawSettings.steadfastRelayUrl = DEFAULT_STEADFAST_RELAY_URL;
      }
      if (rawSettings.stockAlertConfig && typeof rawSettings.stockAlertConfig === 'object') {
        const sac = { ...(rawSettings.stockAlertConfig as Record<string, unknown>) };
        delete sac.alertEmail;
        rawSettings.stockAlertConfig = sac;
      }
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
    try {
      if (Array.isArray(clean.products) && clean.products.length > 0) {
        const staticSnapshot = {
          savedAt: Date.now(),
          cachedAt: clean.cachedAt,
          settings: clean.settings,
          categories: clean.categories,
          banners: clean.banners,
          products: clean.products,
          reviews: clean.reviews,
        };
        fs.writeFileSync(CATALOG_JSON_FILE, JSON.stringify(staticSnapshot, null, 2));
      }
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

  // =========================================================================
  // STEADFAST COURIER (PACKZY) SERVER-SIDE INTEGRATION
  // =========================================================================
  const STEADFAST_BASE_URL = 'https://portal.packzy.com/api/v1';
  const STEADFAST_VAULT_FILE = path.resolve(process.cwd(), '.steadfast-vault.json');
  const STEADFAST_DISPATCH_FILE = path.resolve(process.cwd(), '.steadfast-dispatches.json');
  const STEADFAST_KEY_DERIVE = crypto.createHash('sha256').update(`${SESSION_SECRET}:steadfast-vault-v1`).digest();
  const steadfastDispatchRateStore = new Map<string, { count: number; resetAt: number }>();

  interface SteadfastVaultData {
    enabled: boolean;
    autoSendOnOrder: boolean;
    defaultWeight: number;
    iv?: string;
    tag?: string;
    encryptedSecrets?: string;
    updatedAt?: string;
  }

  interface SteadfastSecrets {
    apiKey: string;
    secretKey: string;
  }

  interface SteadfastDispatchRecord {
    orderId: string;
    consignmentId: string;
    trackingCode: string;
    status: string;
    codAmount: number;
    dispatchedAt: string;
    mode: 'auto' | 'manual';
  }

  function encryptSteadfastSecrets(secrets: SteadfastSecrets): { iv: string; tag: string; encryptedSecrets: string } {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', STEADFAST_KEY_DERIVE, iv);
    const jsonBuf = Buffer.from(JSON.stringify(secrets), 'utf8');
    const enc = Buffer.concat([cipher.update(jsonBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      iv: iv.toString('hex'),
      tag: tag.toString('hex'),
      encryptedSecrets: enc.toString('base64'),
    };
  }

  function decryptSteadfastSecrets(vault: SteadfastVaultData): SteadfastSecrets | null {
    if (!vault.iv || !vault.tag || !vault.encryptedSecrets) return null;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', STEADFAST_KEY_DERIVE, Buffer.from(vault.iv, 'hex'));
      decipher.setAuthTag(Buffer.from(vault.tag, 'hex'));
      const dec = Buffer.concat([
        decipher.update(Buffer.from(vault.encryptedSecrets, 'base64')),
        decipher.final(),
      ]);
      const parsed = JSON.parse(dec.toString('utf8')) as Partial<SteadfastSecrets>;
      const apiKey = String(parsed?.apiKey || '').trim();
      const secretKey = String(parsed?.secretKey || '').trim();
      if (!apiKey || !secretKey) return null;
      return { apiKey, secretKey };
    } catch {
      return null;
    }
  }

  function readSteadfastVault(): SteadfastVaultData {
    try {
      if (fs.existsSync(STEADFAST_VAULT_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(STEADFAST_VAULT_FILE, 'utf8')) as Partial<SteadfastVaultData>;
        return {
          enabled: parsed.enabled !== false,
          autoSendOnOrder: parsed.autoSendOnOrder !== false,
          defaultWeight: Math.max(0.1, Math.min(50, Number(parsed.defaultWeight || 0.5))),
          iv: typeof parsed.iv === 'string' ? parsed.iv : undefined,
          tag: typeof parsed.tag === 'string' ? parsed.tag : undefined,
          encryptedSecrets: typeof parsed.encryptedSecrets === 'string' ? parsed.encryptedSecrets : undefined,
          updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : undefined,
        };
      }
    } catch {
      // ignore corrupted vault
    }
    return { enabled: true, autoSendOnOrder: true, defaultWeight: 0.5 };
  }

  function writeSteadfastVault(vault: SteadfastVaultData) {
    try {
      fs.writeFileSync(STEADFAST_VAULT_FILE, JSON.stringify(vault, null, 2));
    } catch {
      // ignore read-only disk environments
    }
  }

  function getResolvedSteadfastConfig() {
    const vault = readSteadfastVault();
    const envApi = String(process.env.STEADFAST_API_KEY || '').trim();
    const envSecret = String(process.env.STEADFAST_SECRET_KEY || '').trim();
    if (envApi && envSecret) {
      return {
        apiKey: envApi,
        secretKey: envSecret,
        source: 'env' as const,
        enabled: vault.enabled,
        autoSendOnOrder: vault.autoSendOnOrder,
        defaultWeight: vault.defaultWeight,
        updatedAt: vault.updatedAt || '',
      };
    }
    const decrypted = decryptSteadfastSecrets(vault);
    return {
      apiKey: decrypted?.apiKey || '',
      secretKey: decrypted?.secretKey || '',
      source: decrypted ? ('admin' as const) : ('none' as const),
      enabled: vault.enabled,
      autoSendOnOrder: vault.autoSendOnOrder,
      defaultWeight: vault.defaultWeight,
      updatedAt: vault.updatedAt || '',
    };
  }

  function maskSecretValue(val: string): string {
    const clean = String(val || '').trim();
    if (!clean) return '';
    if (clean.length <= 8) return `${clean.slice(0, 2)}••••`;
    return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
  }

  function readSteadfastDispatches(): Record<string, SteadfastDispatchRecord> {
    try {
      if (fs.existsSync(STEADFAST_DISPATCH_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(STEADFAST_DISPATCH_FILE, 'utf8'));
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Record<string, SteadfastDispatchRecord>;
        }
      }
    } catch {
      // ignore
    }
    return {};
  }

  function saveSteadfastDispatch(record: SteadfastDispatchRecord) {
    const current = readSteadfastDispatches();
    current[record.orderId] = record;
    const keys = Object.keys(current);
    if (keys.length > 500) {
      const sorted = keys.sort((a, b) => Date.parse(current[b].dispatchedAt || '') - Date.parse(current[a].dispatchedAt || ''));
      for (const k of sorted.slice(500)) delete current[k];
    }
    try {
      fs.writeFileSync(STEADFAST_DISPATCH_FILE, JSON.stringify(current, null, 2));
    } catch {
      // ignore
    }
  }

  function normalizeBdPhone(raw: unknown): string {
    let digits = String(raw || '').replace(/[^\d]/g, '');
    if (digits.startsWith('880') && digits.length === 13) {
      digits = `0${digits.slice(3)}`;
    } else if (digits.startsWith('88') && digits.length === 13) {
      digits = digits.slice(2);
    } else if (digits.length === 10 && digits.startsWith('1')) {
      digits = `0${digits}`;
    }
    return /^01[3-9]\d{8}$/.test(digits) ? digits : '';
  }

  function sanitizeSteadfastInvoice(raw: unknown): string {
    return String(raw || '')
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 50);
  }

  async function callSteadfastCreateOrder(
    cfg: { apiKey: string; secretKey: string; defaultWeight: number },
    payload: {
      invoice: string;
      recipientName: string;
      recipientPhone: string;
      recipientAddress: string;
      codAmount: number;
      note?: string;
      itemQuantity?: number;
      itemWeight?: number;
    }
  ) {
    const body = {
      invoice: payload.invoice,
      recipient_name: payload.recipientName.slice(0, 100),
      recipient_phone: payload.recipientPhone,
      recipient_address: payload.recipientAddress.slice(0, 250),
      cod_amount: Math.max(0, Math.round(Number(payload.codAmount || 0))),
      note: String(payload.note || '').slice(0, 400),
      item_quantity: Math.max(1, Math.floor(Number(payload.itemQuantity || 1))),
      item_weight: Math.max(0.1, Math.min(50, Number(payload.itemWeight || cfg.defaultWeight || 0.5))),
    };

    const resp = await fetch(`${STEADFAST_BASE_URL}/create_order`, {
      method: 'POST',
      headers: {
        'Api-Key': cfg.apiKey,
        'Secret-Key': cfg.secretKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12000),
    });

    const data = (await resp.json().catch(() => ({}))) as {
      status?: number;
      message?: string;
      errors?: Record<string, string[]>;
      consignment?: {
        consignment_id?: number | string;
        invoice?: string;
        tracking_code?: string;
        status?: string;
      };
    };

    if (!resp.ok || (data.status && Number(data.status) >= 400) || !data.consignment) {
      const firstErr = data.errors
        ? Object.values(data.errors).flat().filter(Boolean)[0]
        : '';
      throw new Error(firstErr || data.message || `Steadfast API error (${resp.status})`);
    }

    return {
      consignmentId: String(data.consignment.consignment_id || ''),
      trackingCode: String(data.consignment.tracking_code || ''),
      invoice: String(data.consignment.invoice || payload.invoice),
      status: String(data.consignment.status || 'in_review'),
    };
  }

  app.get('/api/admin/steadfast/config', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const cfg = getResolvedSteadfastConfig();
    return res.json({
      ok: true,
      configured: Boolean(cfg.apiKey && cfg.secretKey),
      source: cfg.source,
      maskedApiKey: maskSecretValue(cfg.apiKey),
      enabled: cfg.enabled,
      autoSendOnOrder: cfg.autoSendOnOrder,
      defaultWeight: cfg.defaultWeight,
      updatedAt: cfg.updatedAt,
      dispatches: readSteadfastDispatches(),
    });
  });

  app.post('/api/admin/steadfast/config', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const existingVault = readSteadfastVault();
    const existingDecrypted = decryptSteadfastSecrets(existingVault);

    const apiKeyInput = String(req.body?.apiKey || '').trim().slice(0, 200);
    const secretKeyInput = String(req.body?.secretKey || '').trim().slice(0, 200);
    const enabled = req.body?.enabled !== undefined ? Boolean(req.body.enabled) : existingVault.enabled;
    const autoSendOnOrder = req.body?.autoSendOnOrder !== undefined ? Boolean(req.body.autoSendOnOrder) : existingVault.autoSendOnOrder;
    const rawWeight = Number(req.body?.defaultWeight ?? existingVault.defaultWeight ?? 0.5);
    const defaultWeight = Number.isFinite(rawWeight) ? Math.max(0.1, Math.min(50, rawWeight)) : 0.5;

    const nextApiKey = apiKeyInput || existingDecrypted?.apiKey || '';
    const nextSecretKey = secretKeyInput || existingDecrypted?.secretKey || '';

    const nextVault: SteadfastVaultData = {
      enabled,
      autoSendOnOrder,
      defaultWeight,
      updatedAt: new Date().toISOString(),
    };

    if (nextApiKey && nextSecretKey) {
      const enc = encryptSteadfastSecrets({ apiKey: nextApiKey, secretKey: nextSecretKey });
      nextVault.iv = enc.iv;
      nextVault.tag = enc.tag;
      nextVault.encryptedSecrets = enc.encryptedSecrets;
    } else if (apiKeyInput || secretKeyInput) {
      return res.status(400).json({ error: 'Both Steadfast Api-Key and Secret-Key are required.' });
    }

    writeSteadfastVault(nextVault);
    const resolved = getResolvedSteadfastConfig();
    return res.json({
      ok: true,
      configured: Boolean(resolved.apiKey && resolved.secretKey),
      source: resolved.source,
      maskedApiKey: maskSecretValue(resolved.apiKey),
      enabled: resolved.enabled,
      autoSendOnOrder: resolved.autoSendOnOrder,
      defaultWeight: resolved.defaultWeight,
    });
  });

  app.delete('/api/admin/steadfast/config', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const existingVault = readSteadfastVault();
    writeSteadfastVault({
      enabled: existingVault.enabled,
      autoSendOnOrder: existingVault.autoSendOnOrder,
      defaultWeight: existingVault.defaultWeight,
      updatedAt: new Date().toISOString(),
    });
    return res.json({ ok: true });
  });

  app.post('/api/admin/steadfast/test', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const cfg = getResolvedSteadfastConfig();
    const apiKey = String(req.body?.apiKey || '').trim() || cfg.apiKey;
    const secretKey = String(req.body?.secretKey || '').trim() || cfg.secretKey;
    if (!apiKey || !secretKey) {
      return res.status(400).json({ error: 'Steadfast Api-Key and Secret-Key are not configured yet.' });
    }
    try {
      const resp = await fetch(`${STEADFAST_BASE_URL}/get_balance`, {
        method: 'GET',
        headers: {
          'Api-Key': apiKey,
          'Secret-Key': secretKey,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(10000),
      });
      const data = (await resp.json().catch(() => ({}))) as { status?: number; current_balance?: number; message?: string };
      if (!resp.ok || (data.status && Number(data.status) >= 400)) {
        return res.status(502).json({ error: data.message || `Steadfast auth failed (${resp.status})` });
      }
      return res.json({
        ok: true,
        currentBalance: Number(data.current_balance ?? 0),
        message: 'Connected to Steadfast Courier API successfully.',
      });
    } catch (err) {
      return res.status(502).json({ error: err instanceof Error ? err.message : 'Unable to reach Steadfast API' });
    }
  });

  app.post('/api/admin/steadfast/create-order', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const cfg = getResolvedSteadfastConfig();
    if (!cfg.apiKey || !cfg.secretKey) {
      return res.status(400).json({ error: 'Steadfast Api-Key and Secret-Key are not configured. Set them in Shipping Settings.' });
    }

    const invoice = sanitizeSteadfastInvoice(req.body?.orderId || req.body?.invoice);
    const recipientName = String(req.body?.recipientName || '').trim().slice(0, 100);
    const recipientPhone = normalizeBdPhone(req.body?.recipientPhone);
    const recipientAddress = String(req.body?.recipientAddress || '').trim().slice(0, 250);
    const codAmount = Math.max(0, Math.round(Number(req.body?.codAmount ?? 0)));
    const note = String(req.body?.note || '').trim().slice(0, 400);
    const itemQuantity = Math.max(1, Math.floor(Number(req.body?.itemQuantity || 1)));

    if (!invoice || !recipientName || !recipientPhone || !recipientAddress) {
      return res.status(400).json({ error: 'Valid Order ID, Recipient Name, 11-digit BD Phone (01XXXXXXXXX), and Address are required.' });
    }

    const existing = readSteadfastDispatches()[invoice];
    if (existing && !req.body?.force) {
      return res.json({ ok: true, alreadyDispatched: true, consignment: existing });
    }

    try {
      const consignment = await callSteadfastCreateOrder(cfg, {
        invoice,
        recipientName,
        recipientPhone,
        recipientAddress,
        codAmount,
        note,
        itemQuantity,
      });
      const record: SteadfastDispatchRecord = {
        orderId: invoice,
        consignmentId: consignment.consignmentId,
        trackingCode: consignment.trackingCode,
        status: consignment.status,
        codAmount,
        dispatchedAt: new Date().toISOString(),
        mode: 'manual',
      };
      saveSteadfastDispatch(record);
      return res.json({ ok: true, consignment: record });
    } catch (err) {
      return res.status(502).json({ error: err instanceof Error ? err.message : 'Steadfast dispatch failed' });
    }
  });

  app.get('/api/admin/steadfast/status/:invoice', async (req, res) => {
    const isAuthorized = await verifyAdminRequest(req);
    if (!isAuthorized) {
      return res.status(403).json({ error: 'Unauthorized admin session' });
    }
    const cfg = getResolvedSteadfastConfig();
    if (!cfg.apiKey || !cfg.secretKey) {
      return res.status(400).json({ error: 'Steadfast credentials are not configured.' });
    }
    const invoice = sanitizeSteadfastInvoice(req.params.invoice);
    if (!invoice) {
      return res.status(400).json({ error: 'Valid invoice / order ID is required' });
    }
    try {
      const resp = await fetch(`${STEADFAST_BASE_URL}/status_by_invoice/${encodeURIComponent(invoice)}`, {
        method: 'GET',
        headers: {
          'Api-Key': cfg.apiKey,
          'Secret-Key': cfg.secretKey,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(10000),
      });
      const data = (await resp.json().catch(() => ({}))) as { status?: number; delivery_status?: string; message?: string };
      if (!resp.ok || (data.status && Number(data.status) >= 400)) {
        return res.status(502).json({ error: data.message || `Steadfast status error (${resp.status})` });
      }
      const existing = readSteadfastDispatches()[invoice];
      if (existing && data.delivery_status) {
        saveSteadfastDispatch({ ...existing, status: String(data.delivery_status) });
      }
      return res.json({ ok: true, invoice, deliveryStatus: String(data.delivery_status || 'unknown') });
    } catch (err) {
      return res.status(502).json({ error: err instanceof Error ? err.message : 'Failed to fetch Steadfast status' });
    }
  });

  app.post('/api/steadfast/auto-dispatch', async (req, res) => {
    const cfg = getResolvedSteadfastConfig();
    if (!cfg.enabled || !cfg.autoSendOnOrder || !cfg.apiKey || !cfg.secretKey) {
      return res.json({ ok: true, skipped: true, reason: 'auto_dispatch_disabled' });
    }

    const clientIp = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local').split(',')[0].trim();
    const now = Date.now();
    const rate = steadfastDispatchRateStore.get(clientIp);
    if (rate && rate.resetAt > now && rate.count >= 6) {
      return res.status(429).json({ error: 'Too many courier dispatch requests. Please wait a moment.' });
    }
    if (!rate || rate.resetAt <= now) {
      steadfastDispatchRateStore.set(clientIp, { count: 1, resetAt: now + 10 * 60 * 1000 });
    } else {
      rate.count += 1;
    }

    const invoice = sanitizeSteadfastInvoice(req.body?.orderId);
    const recipientName = String(req.body?.recipientName || '').trim().slice(0, 100);
    const recipientPhone = normalizeBdPhone(req.body?.recipientPhone);
    const recipientAddress = String(req.body?.recipientAddress || '').trim().slice(0, 250);
    const paymentMethod = String(req.body?.paymentMethod || 'Cash on Delivery');
    const finalTotal = Math.max(0, Math.round(Number(req.body?.finalTotal ?? 0)));
    const codAmount = paymentMethod === 'Cash on Delivery' ? finalTotal : 0;
    const note = String(req.body?.note || '').trim().slice(0, 400);
    const itemQuantity = Math.max(1, Math.floor(Number(req.body?.itemQuantity || 1)));

    if (!invoice || !recipientName || !recipientPhone || !recipientAddress) {
      return res.status(400).json({ error: 'Invalid order payload for Steadfast dispatch' });
    }

    // Deduplicate: never dispatch the same orderId twice
    const existing = readSteadfastDispatches()[invoice];
    if (existing) {
      return res.json({ ok: true, dispatched: true, alreadyDispatched: true, consignment: existing });
    }

    // Verify order_tracking/{orderId} actually exists in Firestore before dispatching
    const { projectId, databaseId, apiKey: fbApiKey } = getFirebaseProjectInfo();
    if (projectId) {
      try {
        const trackUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(databaseId)}/documents/order_tracking/${encodeURIComponent(invoice)}${fbApiKey ? `?key=${encodeURIComponent(fbApiKey)}` : ''}`;
        const trResp = await fetch(trackUrl, { signal: AbortSignal.timeout(6000) });
        if (trResp.status === 404 || trResp.status === 403) {
          return res.status(403).json({ error: 'Order could not be verified in database.' });
        }
        if (trResp.ok) {
          const trJson = (await trResp.json().catch(() => null)) as { fields?: Record<string, unknown> } | null;
          if (trJson?.fields) {
            const decoded = decodeFirestoreFields(trJson.fields);
            if (Math.round(Number(decoded.finalTotal || 0)) !== finalTotal) {
              return res.status(400).json({ error: 'Order total mismatch.' });
            }
          }
        }
      } catch {
        // Proceed if verification endpoint transiently timed out
      }
    }

    try {
      const consignment = await callSteadfastCreateOrder(cfg, {
        invoice,
        recipientName,
        recipientPhone,
        recipientAddress,
        codAmount,
        note,
        itemQuantity,
      });
      const record: SteadfastDispatchRecord = {
        orderId: invoice,
        consignmentId: consignment.consignmentId,
        trackingCode: consignment.trackingCode,
        status: consignment.status,
        codAmount,
        dispatchedAt: new Date().toISOString(),
        mode: 'auto',
      };
      saveSteadfastDispatch(record);
      return res.json({ ok: true, dispatched: true, consignment: record });
    } catch (err) {
      return res.status(502).json({ error: err instanceof Error ? err.message : 'Steadfast auto-dispatch failed' });
    }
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
