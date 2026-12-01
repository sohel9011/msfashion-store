/**
 * MS FASHION - Free Cloudflare Worker Relay for Steadfast Courier (Packzy API v1)
 * Host static site on GitHub Pages (sohel9011.github.io) while keeping Api-Key & Secret-Key 100% private.
 *
 * Required Cloudflare Worker Secrets (Settings -> Variables and Secrets -> Add -> Secret):
 *   STEADFAST_API_KEY    = Your Steadfast Api-Key
 *   STEADFAST_SECRET_KEY = Your Steadfast Secret-Key
 *
 * Optional Environment Variables:
 *   ADMIN_EMAIL          = sohel901190@gmail.com
 *   ALLOWED_ORIGINS      = https://sohel9011.github.io
 *   STEADFAST_WEIGHT     = 0.5
 */

const STEADFAST_BASE_URL = 'https://portal.packzy.com/api/v1';
const FIREBASE_PROJECT_ID = 'turing-reducer-k5v9p';
const FIRESTORE_DB_ID = 'ai-studio-4e898927-dbee-4c10-bb58-4d76b9b84288';
const GOOGLE_JWK_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

const DEFAULT_ALLOWED_ORIGINS = [
  'https://sohel9011.github.io',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
];

function isAllowedOrigin(origin, env) {
  if (!origin) return false;
  const extra = String(env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const allowed = new Set([...DEFAULT_ALLOWED_ORIGINS, ...extra]);
  if (allowed.has(origin)) return true;
  try {
    const u = new URL(origin);
    if (u.protocol === 'https:' && (u.hostname.endsWith('.run.app') || u.hostname.endsWith('.github.io'))) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const headers = {
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-admin-session',
    'Access-Control-Max-Age': '86400'
  };
  if (isAllowedOrigin(origin, env)) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

function jsonResponse(data, status, request, env) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders(request, env)
    }
  });
}

function maskSecret(val) {
  const s = String(val || '').trim();
  if (!s) return '';
  if (s.length <= 8) return `${s.slice(0, 2)}****`;
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

function normalizeBdPhone(raw) {
  let digits = String(raw || '').replace(/[^\d]/g, '');
  if (digits.startsWith('880') && digits.length >= 13) digits = digits.slice(2);
  else if (digits.startsWith('88') && digits.length === 13) digits = digits.slice(2);
  if (digits.length === 10 && digits.startsWith('1')) digits = `0${digits}`;
  return /^01[3-9]\d{8}$/.test(digits) ? digits : '';
}

function sanitizeInvoice(raw) {
  return String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '')
    .slice(0, 64);
}

function base64UrlToUint8Array(b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function decodeJwtPart(b64url) {
  const bytes = base64UrlToUint8Array(b64url);
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function verifyFirebaseAdmin(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) return { ok: false, error: 'Missing Firebase Admin Bearer token' };
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, error: 'Malformed token' };

  let header, payload;
  try {
    header = decodeJwtPart(parts[0]);
    payload = decodeJwtPart(parts[1]);
  } catch {
    return { ok: false, error: 'Invalid token encoding' };
  }

  const now = Math.floor(Date.now() / 1000);
  const projectId = String(env.FIREBASE_PROJECT_ID || FIREBASE_PROJECT_ID).trim();
  const adminEmail = String(env.ADMIN_EMAIL || 'sohel901190@gmail.com').trim().toLowerCase();

  if (header.alg !== 'RS256' || !header.kid) return { ok: false, error: 'Unsupported token algorithm' };
  if (payload.aud !== projectId) return { ok: false, error: 'Invalid token audience' };
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) return { ok: false, error: 'Invalid token issuer' };
  if (typeof payload.exp !== 'number' || payload.exp <= now) return { ok: false, error: 'Admin session expired' };
  if (!payload.sub || typeof payload.sub !== 'string') return { ok: false, error: 'Invalid token subject' };
  if (payload.email_verified !== true || String(payload.email || '').toLowerCase() !== adminEmail) {
    return { ok: false, error: 'Not authorized admin email' };
  }

  const jwkResp = await fetch(GOOGLE_JWK_URL, { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!jwkResp.ok) return { ok: false, error: 'Failed to fetch verification keys' };
  const jwkSet = await jwkResp.json();
  const keyList = Array.isArray(jwkSet?.keys) ? jwkSet.keys : [];
  const jwk = keyList.find((k) => k.kid === header.kid);
  if (!jwk) return { ok: false, error: 'Signing key rotated; please sign in again' };

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const signature = base64UrlToUint8Array(parts[2]);
  const validSig = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, signature, signedData);
  if (!validSig) return { ok: false, error: 'Invalid admin token signature' };

  return { ok: true, email: payload.email, uid: payload.sub };
}

function getSteadfastCreds(env, body = null) {
  const apiKey = String(body?.apiKey || env.STEADFAST_API_KEY || '').trim();
  const secretKey = String(body?.secretKey || env.STEADFAST_SECRET_KEY || '').trim();
  return { apiKey, secretKey };
}

async function callSteadfastCreate(creds, payload) {
  const resp = await fetch(`${STEADFAST_BASE_URL}/create_order`, {
    method: 'POST',
    headers: {
      'Api-Key': creds.apiKey,
      'Secret-Key': creds.secretKey,
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: JSON.stringify({
      invoice: payload.invoice,
      recipient_name: payload.recipientName,
      recipient_phone: payload.recipientPhone,
      recipient_address: payload.recipientAddress,
      cod_amount: payload.codAmount,
      note: payload.note || '',
      item_quantity: payload.itemQuantity || 1,
      item_weight: payload.itemWeight || 0.5,
      delivery_type: 0
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || (data?.status && Number(data.status) !== 200)) {
    throw new Error(String(data?.message || data?.error || `Steadfast HTTP ${resp.status}`));
  }
  const c = data?.consignment || data;
  return {
    orderId: payload.invoice,
    consignmentId: String(c?.consignment_id || ''),
    trackingCode: String(c?.tracking_code || ''),
    status: String(c?.status || 'in_review'),
    codAmount: payload.codAmount,
    dispatchedAt: new Date().toISOString()
  };
}

function decodeFirestoreNumber(field) {
  if (!field || typeof field !== 'object') return 0;
  if ('integerValue' in field) return Number(field.integerValue);
  if ('doubleValue' in field) return Number(field.doubleValue);
  return 0;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    const origin = request.headers.get('Origin') || '';
    if (origin && !isAllowedOrigin(origin, env)) {
      return jsonResponse({ error: 'Origin not allowed' }, 403, request, env);
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const hasConfiguredKeys = Boolean(String(env.STEADFAST_API_KEY || '').trim() && String(env.STEADFAST_SECRET_KEY || '').trim());

    if (path === '/' && request.method === 'GET') {
      return jsonResponse({ ok: true, service: 'MS Fashion Steadfast Relay', configured: hasConfiguredKeys }, 200, request, env);
    }

    if (path === '/api/admin/steadfast/config' && request.method === 'GET') {
      const authCheck = await verifyFirebaseAdmin(request, env);
      if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, 403, request, env);
      return jsonResponse({
        ok: true,
        configured: hasConfiguredKeys,
        enabled: true,
        autoSendOnOrder: true,
        defaultWeight: Number(env.STEADFAST_WEIGHT || 0.5),
        source: 'cloudflare-worker',
        maskedApiKey: hasConfiguredKeys ? maskSecret(env.STEADFAST_API_KEY) : '',
        dispatches: {}
      }, 200, request, env);
    }

    if (path === '/api/admin/steadfast/test' && request.method === 'POST') {
      const authCheck = await verifyFirebaseAdmin(request, env);
      if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, 403, request, env);
      const body = await request.json().catch(() => ({}));
      const creds = getSteadfastCreds(env, body);
      if (!creds.apiKey || !creds.secretKey) {
        return jsonResponse({ error: 'Set STEADFAST_API_KEY and STEADFAST_SECRET_KEY in Cloudflare Worker Secrets first.' }, 400, request, env);
      }
      const resp = await fetch(`${STEADFAST_BASE_URL}/get_balance`, {
        method: 'GET',
        headers: {
          'Api-Key': creds.apiKey,
          'Secret-Key': creds.secretKey,
          'Accept': 'application/json'
        }
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || (data?.status && Number(data.status) !== 200)) {
        return jsonResponse({ error: String(data?.message || `Steadfast auth failed (HTTP ${resp.status})`) }, 400, request, env);
      }
      return jsonResponse({
        ok: true,
        currentBalance: Number(data?.current_balance ?? 0),
        message: 'Connected to Steadfast Courier via Cloudflare Worker!'
      }, 200, request, env);
    }

    if (path === '/api/admin/steadfast/create-order' && request.method === 'POST') {
      const authCheck = await verifyFirebaseAdmin(request, env);
      if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, 403, request, env);
      if (!hasConfiguredKeys) {
        return jsonResponse({ error: 'STEADFAST_API_KEY / STEADFAST_SECRET_KEY not set in Cloudflare Worker Secrets' }, 400, request, env);
      }
      const body = await request.json().catch(() => ({}));
      const invoice = sanitizeInvoice(body.orderId);
      const recipientName = String(body.recipientName || '').trim().slice(0, 100);
      const recipientPhone = normalizeBdPhone(body.recipientPhone);
      const recipientAddress = String(body.recipientAddress || '').trim().slice(0, 250);
      const codAmount = Math.max(0, Math.round(Number(body.codAmount || 0)));
      const itemQuantity = Math.max(1, Math.floor(Number(body.itemQuantity || 1)));
      const note = String(body.note || '').trim().slice(0, 400);

      if (!invoice || !recipientName || !recipientPhone || !recipientAddress) {
        return jsonResponse({ error: 'Valid orderId, customer name, BD 11-digit phone (01XXXXXXXXX), and address are required' }, 400, request, env);
      }
      try {
        const consignment = await callSteadfastCreate(getSteadfastCreds(env), {
          invoice,
          recipientName,
          recipientPhone,
          recipientAddress,
          codAmount,
          itemQuantity,
          itemWeight: Number(env.STEADFAST_WEIGHT || 0.5),
          note
        });
        return jsonResponse({ ok: true, consignment: { ...consignment, mode: 'manual' } }, 200, request, env);
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : 'Steadfast dispatch failed' }, 502, request, env);
      }
    }

    if (path.startsWith('/api/admin/steadfast/status/') && request.method === 'GET') {
      const authCheck = await verifyFirebaseAdmin(request, env);
      if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, 403, request, env);
      if (!hasConfiguredKeys) {
        return jsonResponse({ error: 'Steadfast Worker Secrets not configured' }, 400, request, env);
      }
      const invoice = sanitizeInvoice(decodeURIComponent(path.slice('/api/admin/steadfast/status/'.length)));
      if (!invoice) return jsonResponse({ error: 'Invalid invoice' }, 400, request, env);
      const creds = getSteadfastCreds(env);
      const resp = await fetch(`${STEADFAST_BASE_URL}/status_by_invoice/${encodeURIComponent(invoice)}`, {
        method: 'GET',
        headers: { 'Api-Key': creds.apiKey, 'Secret-Key': creds.secretKey, 'Accept': 'application/json' }
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || (data?.status && Number(data.status) !== 200)) {
        return jsonResponse({ error: String(data?.message || `Steadfast HTTP ${resp.status}`) }, 400, request, env);
      }
      return jsonResponse({ ok: true, invoice, deliveryStatus: String(data?.delivery_status || 'unknown') }, 200, request, env);
    }

    if (path === '/api/steadfast/auto-dispatch' && request.method === 'POST') {
      if (!hasConfiguredKeys) {
        return jsonResponse({ ok: true, skipped: true, reason: 'auto_dispatch_disabled' }, 200, request, env);
      }
      const body = await request.json().catch(() => ({}));
      const invoice = sanitizeInvoice(body.orderId);
      const recipientName = String(body.recipientName || '').trim().slice(0, 100);
      const recipientPhone = normalizeBdPhone(body.recipientPhone);
      const recipientAddress = String(body.recipientAddress || '').trim().slice(0, 250);
      const paymentMethod = String(body.paymentMethod || 'Cash on Delivery');
      const finalTotal = Math.max(0, Math.round(Number(body.finalTotal ?? 0)));
      const codAmount = paymentMethod === 'Cash on Delivery' ? finalTotal : 0;
      const itemQuantity = Math.max(1, Math.floor(Number(body.itemQuantity || 1)));
      const note = String(body.note || '').trim().slice(0, 400);

      if (!invoice || !recipientName || !recipientPhone || !recipientAddress) {
        return jsonResponse({ error: 'Invalid order payload for Steadfast dispatch' }, 400, request, env);
      }

      // Deduplicate per orderId using Worker Cache API
      const dedupeCacheKey = new Request(`https://steadfast-dedupe.internal/order/${invoice}`);
      const cachedDispatch = await caches.default.match(dedupeCacheKey);
      if (cachedDispatch) {
        const cachedData = await cachedDispatch.json().catch(() => null);
        if (cachedData) {
          return jsonResponse({ ok: true, dispatched: true, alreadyDispatched: true, consignment: cachedData }, 200, request, env);
        }
      }

      // Verify order exists in Firestore order_tracking before dispatching
      const projectId = String(env.FIREBASE_PROJECT_ID || FIREBASE_PROJECT_ID).trim();
      const dbId = String(env.FIRESTORE_DB_ID || FIRESTORE_DB_ID).trim();
      try {
        const trUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(dbId)}/documents/order_tracking/${encodeURIComponent(invoice)}`;
        const trResp = await fetch(trUrl);
        if (trResp.status === 404 || trResp.status === 403) {
          return jsonResponse({ error: 'Order could not be verified in database.' }, 403, request, env);
        }
        if (trResp.ok) {
          const trJson = await trResp.json().catch(() => null);
          if (trJson?.fields?.finalTotal) {
            const dbTotal = Math.round(decodeFirestoreNumber(trJson.fields.finalTotal));
            if (dbTotal !== finalTotal) {
              return jsonResponse({ error: 'Order total mismatch.' }, 400, request, env);
            }
          }
        }
      } catch {
        // Proceed if Firestore verification transiently timed out
      }

      try {
        const consignment = await callSteadfastCreate(getSteadfastCreds(env), {
          invoice,
          recipientName,
          recipientPhone,
          recipientAddress,
          codAmount,
          itemQuantity,
          itemWeight: Number(env.STEADFAST_WEIGHT || 0.5),
          note
        });
        const record = { ...consignment, mode: 'auto' };
        await caches.default.put(
          dedupeCacheKey,
          new Response(JSON.stringify(record), { headers: { 'Cache-Control': 'public, max-age=86400' } })
        );
        return jsonResponse({ ok: true, dispatched: true, consignment: record }, 200, request, env);
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : 'Steadfast dispatch failed' }, 502, request, env);
      }
    }

    return jsonResponse({ error: 'Not found' }, 404, request, env);
  }
};
