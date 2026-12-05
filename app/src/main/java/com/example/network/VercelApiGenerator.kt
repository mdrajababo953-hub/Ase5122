package com.example.network

import java.security.SecureRandom

object VercelApiGenerator {

  private val secureRandom = SecureRandom()
  private const val PASS_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%*"

  fun generateHexSecret(byteLength: Int = 32): String {
    val bytes = ByteArray(byteLength.coerceIn(16, 64))
    secureRandom.nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
  }

  fun generateStrongPasscode(length: Int = 24): String {
    val n = length.coerceIn(12, 48)
    val sb = StringBuilder(n)
    repeat(n) {
      sb.append(PASS_ALPHABET[secureRandom.nextInt(PASS_ALPHABET.length)])
    }
    return sb.toString()
  }

  fun generateVercelJson(): String {
    return """
      |{
      |  "version": 2,
      |  "functions": {
      |    "api/v5.js": {
      |      "maxDuration": 10,
      |      "memory": 256
      |    }
      |  },
      |  "headers": [
      |    {
      |      "source": "/api/(.*)",
      |      "headers": [
      |        { "key": "Cache-Control", "value": "no-store, no-cache, must-revalidate" },
      |        { "key": "X-Content-Type-Options", "value": "nosniff" },
      |        { "key": "X-Frame-Options", "value": "DENY" }
      |      ]
      |    }
      |  ]
      |}
    """.trimMargin() + "\n"
  }

  fun generateEnvChecklist(
    hmacSecret: String,
    requestPass: String,
    adminSecret: String,
    masterKey: String,
    firestoreProjectId: String,
    firestoreDatabaseId: String,
  ): String {
    return """
      |# Vercel -> Project Settings -> Environment Variables (Production + Preview)
      |ARIYAN_HMAC_SECRET=${hmacSecret.ifBlank { "<paste-64-hex-hmac-secret>" }}
      |ARIYAN_REQUEST_PASS=${requestPass.ifBlank { "<paste-app-request-password>" }}
      |ARIYAN_ADMIN_SECRET=${adminSecret.ifBlank { "<paste-admin-secret>" }}
      |ARIYAN_VAULT_MASTER_KEY=${masterKey.ifBlank { "<paste-64-hex-master-key-NEVER-IN-APP>" }}
      |FIRESTORE_PROJECT_ID=$firestoreProjectId
      |FIRESTORE_DB_ID=$firestoreDatabaseId
      |# Optional (Recommended for server-side Firestore verification & write-back):
      |# FIREBASE_SERVICE_ACCOUNT_JSON=<paste-single-line-service-account-json>
      |# Optional APK signing SHA-256 allowlist (comma-separated lowercase 64-hex):
      |# ARIYAN_ALLOWED_CERT_SHA256=
    """.trimMargin() + "\n"
  }

  fun generateApiHandlerJs(
    firestoreProjectId: String,
    firestoreDatabaseId: String,
  ): String {
    val safeProjectId = firestoreProjectId.trim().replace("\"", "")
    val safeDbId = firestoreDatabaseId.trim().replace("\"", "")
    return """
      |// ARIYAN GLORY PRO V5 — Vercel Serverless Security Gateway (api/v5.js)
      |// Zero external npm dependencies (Node 18+ / 20+ native crypto & fetch).
      |// Place this file at `api/v5.js` in your Vercel project root alongside `vercel.json`.
      |
      |const crypto = require('node:crypto');
      |
      |const MIN_VERSION_CODE = 5;
      |const MAX_CLOCK_SKEW_MS = 90_000;
      |const DEFAULT_PROJECT_ID = "$safeProjectId";
      |const DEFAULT_DB_ID = "$safeDbId";
      |
      |// Short-lived in-memory replay cache per warm lambda instance
      |const usedNonces = new Map();
      |let cachedSaToken = { token: '', expiresAt: 0 };
      |
      |function pruneNonces(now) {
      |  if (usedNonces.size < 256) return;
      |  for (const [k, exp] of usedNonces.entries()) {
      |    if (exp <= now) usedNonces.delete(k);
      |  }
      |}
      |
      |function sha256Hex(str) {
      |  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
      |}
      |
      |function sha256Buf(str) {
      |  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
      |}
      |
      |function hmacSha256Hex(secret, msg) {
      |  return crypto.createHmac('sha256', String(secret)).update(String(msg), 'utf8').digest('hex');
      |}
      |
      |function safeEqual(a, b) {
      |  const ab = Buffer.from(String(a || ''), 'utf8');
      |  const bb = Buffer.from(String(b || ''), 'utf8');
      |  if (ab.length === 0 || ab.length !== bb.length) return false;
      |  return crypto.timingSafeEqual(ab, bb);
      |}
      |
      |function aesGcmEncrypt(keyBuf, plaintext, aad) {
      |  const iv = crypto.randomBytes(12);
      |  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
      |  if (aad) cipher.setAAD(Buffer.from(aad, 'utf8'));
      |  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
      |  const tag = cipher.getAuthTag();
      |  return {
      |    iv: iv.toString('base64'),
      |    ct: ct.toString('base64'),
      |    tag: tag.toString('base64'),
      |  };
      |}
      |
      |function aesGcmDecrypt(keyBuf, ivB64, ctB64, tagB64, aad) {
      |  const iv = Buffer.from(String(ivB64 || ''), 'base64');
      |  const ct = Buffer.from(String(ctB64 || ''), 'base64');
      |  const tag = Buffer.from(String(tagB64 || ''), 'base64');
      |  if (iv.length !== 12 || tag.length !== 16 || ct.length === 0) {
      |    throw new Error('Malformed GCM envelope');
      |  }
      |  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
      |  if (aad) decipher.setAAD(Buffer.from(aad, 'utf8'));
      |  decipher.setAuthTag(tag);
      |  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      |}
      |
      |function masterAesKey(masterSecret) {
      |  return sha256Buf('ARIYAN_V5_MASTER_KEY|' + String(masterSecret).trim());
      |}
      |
      |function sealWithMaster(masterSecret, obj) {
      |  const pack = aesGcmEncrypt(masterAesKey(masterSecret), JSON.stringify(obj), 'ARIYAN_V5_VAULT');
      |  return Buffer.from(JSON.stringify(pack), 'utf8').toString('base64');
      |}
      |
      |function unsealWithMaster(masterSecret, blobB64) {
      |  const raw = JSON.parse(Buffer.from(String(blobB64 || ''), 'base64').toString('utf8'));
      |  const plain = aesGcmDecrypt(masterAesKey(masterSecret), raw.iv, raw.ct, raw.tag, 'ARIYAN_V5_VAULT');
      |  return JSON.parse(plain);
      |}
      |
      |async function getGoogleAccessToken() {
      |  const rawSa = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim();
      |  if (!rawSa) return '';
      |  const nowSec = Math.floor(Date.now() / 1000);
      |  if (cachedSaToken.token && cachedSaToken.expiresAt - 60 > nowSec) {
      |    return cachedSaToken.token;
      |  }
      |  const sa = JSON.parse(rawSa);
      |  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
      |  const payload = Buffer.from(JSON.stringify({
      |    iss: sa.client_email,
      |    scope: 'https://www.googleapis.com/auth/datastore',
      |    aud: 'https://oauth2.googleapis.com/token',
      |    iat: nowSec,
      |    exp: nowSec + 3600,
      |  })).toString('base64url');
      |  const signInput = header + '.' + payload;
      |  const signer = crypto.createSign('RSA-SHA256');
      |  signer.update(signInput);
      |  const sig = signer.sign(sa.private_key, 'base64url');
      |  const jwt = signInput + '.' + sig;
      |
      |  const resp = await fetch('https://oauth2.googleapis.com/token', {
      |    method: 'POST',
      |    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      |    body: 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=' + encodeURIComponent(jwt),
      |  });
      |  if (!resp.ok) throw new Error('SA token failed: ' + resp.status);
      |  const data = await resp.json();
      |  cachedSaToken = { token: data.access_token || '', expiresAt: nowSec + (data.expires_in || 3500) };
      |  return cachedSaToken.token;
      |}
      |
      |function fsDocUrl(pathSegments) {
      |  const projectId = (process.env.FIRESTORE_PROJECT_ID || DEFAULT_PROJECT_ID).trim();
      |  const dbId = (process.env.FIRESTORE_DB_ID || DEFAULT_DB_ID || '(default)').trim();
      |  if (!projectId) return '';
      |  const cleanPath = pathSegments.map(s => encodeURIComponent(String(s))).join('/');
      |  return 'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(projectId) +
      |    '/databases/' + encodeURIComponent(dbId) +
      |    '/documents/' + cleanPath;
      |}
      |
      |function fsVal(field) {
      |  if (!field) return null;
      |  if ('stringValue' in field) return field.stringValue;
      |  if ('booleanValue' in field) return Boolean(field.booleanValue);
      |  if ('integerValue' in field) return Number(field.integerValue);
      |  if ('doubleValue' in field) return Number(field.doubleValue);
      |  if ('timestampValue' in field) return Date.parse(field.timestampValue);
      |  return null;
      |}
      |
      |async function fetchFirestoreDoc(...pathSegments) {
      |  const url = fsDocUrl(pathSegments);
      |  if (!url) return null;
      |  const token = await getGoogleAccessToken().catch(() => '');
      |  const headers = token ? { Authorization: 'Bearer ' + token } : {};
      |  const resp = await fetch(url, { method: 'GET', headers });
      |  if (resp.status === 404) return null;
      |  if (!resp.ok) throw new Error('Firestore HTTP ' + resp.status);
      |  const json = await resp.json();
      |  const out = {};
      |  const fields = json.fields || {};
      |  for (const [k, v] of Object.entries(fields)) {
      |    out[k] = fsVal(v);
      |  }
      |  return out;
      |}
      |
      |async function saveVercelVaultToFirestore(sealedBlob, vaultVersion) {
      |  const token = await getGoogleAccessToken().catch(() => '');
      |  if (!token) return false;
      |  const url = fsDocUrl(['v5_vercel_vault', 'secrets']);
      |  if (!url) return false;
      |  const body = {
      |    fields: {
      |      sealedVaultBlob: { stringValue: sealedBlob },
      |      vaultVersion: { integerValue: String(vaultVersion) },
      |      updatedAt: { timestampValue: new Date().toISOString() },
      |    },
      |  };
      |  const resp = await fetch(url, {
      |    method: 'PATCH',
      |    headers: {
      |      'Content-Type': 'application/json',
      |      Authorization: 'Bearer ' + token,
      |    },
      |    body: JSON.stringify(body),
      |  });
      |  return resp.ok;
      |}
      |
      |async function parseJsonBody(req) {
      |  if (req.body && typeof req.body === 'object') return req.body;
      |  const chunks = [];
      |  for await (const chunk of req) chunks.push(chunk);
      |  const raw = Buffer.concat(chunks).toString('utf8').trim();
      |  return raw ? JSON.parse(raw) : {};
      |}
      |
      |module.exports = async function handler(req, res) {
      |  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      |  res.setHeader('Content-Type', 'application/json; charset=utf-8');
      |
      |  if (req.method === 'GET') {
      |    return res.status(200).json({
      |      ok: true,
      |      service: 'ARIYAN_V5_SHIELD',
      |      minVersionCode: MIN_VERSION_CODE,
      |      ts: Date.now(),
      |    });
      |  }
      |  if (req.method !== 'POST') {
      |    return res.status(405).json({ ok: false, error: 'Method not allowed' });
      |  }
      |
      |  const hmacSecret = (process.env.ARIYAN_HMAC_SECRET || '').trim();
      |  const requestPass = (process.env.ARIYAN_REQUEST_PASS || '').trim();
      |  const adminSecret = (process.env.ARIYAN_ADMIN_SECRET || '').trim();
      |  const masterKey = (process.env.ARIYAN_VAULT_MASTER_KEY || '').trim();
      |
      |  if (!hmacSecret || !requestPass || !adminSecret || !masterKey) {
      |    return res.status(503).json({
      |      ok: false,
      |      masterKeyReady: Boolean(masterKey),
      |      error: 'Server environment secrets incomplete.',
      |    });
      |  }
      |
      |  let body;
      |  try {
      |    body = await parseJsonBody(req);
      |  } catch {
      |    return res.status(400).json({ ok: false, error: 'Invalid JSON body' });
      |  }
      |
      |  const op = String((req.query && req.query.op) || body.op || '').trim();
      |  const versionCode = Number(req.headers['x-ariyan-version'] || body.versionCode || 0);
      |  const ts = Number(req.headers['x-ariyan-ts'] || body.ts || 0);
      |  const nonce = String(req.headers['x-ariyan-nonce'] || body.nonce || '').trim();
      |  const sig = String(req.headers['x-ariyan-sig'] || '').trim();
      |
      |  if (!Number.isFinite(versionCode) || versionCode < MIN_VERSION_CODE) {
      |    return res.status(426).json({ ok: false, code: 'UPGRADE_V5', error: 'V5 or newer required' });
      |  }
      |  const now = Date.now();
      |  if (!Number.isFinite(ts) || Math.abs(now - ts) > MAX_CLOCK_SKEW_MS || nonce.length < 16) {
      |    return res.status(401).json({ ok: false, code: 'EXPIRED_NONCE', error: 'Expired or invalid timestamp/nonce' });
      |  }
      |  pruneNonces(now);
      |  if (usedNonces.has(nonce)) {
      |    return res.status(409).json({ ok: false, code: 'REPLAY', error: 'Replay detected' });
      |  }
      |  usedNonces.set(nonce, now + MAX_CLOCK_SKEW_MS);
      |
      |  if (op === 'verify') {
      |    const adminDigest = String(body.adminDigest || '');
      |    const reqPassDigest = String(body.requestPassDigest || '');
      |    const expectedCanon = 'V5_VERIFY|' + ts + '|' + nonce + '|' + adminDigest + '|' + reqPassDigest;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, error: 'HMAC verification failed' });
      |    }
      |    const expectedAdminDigest = sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret);
      |    if (!safeEqual(adminDigest, expectedAdminDigest)) {
      |      return res.status(403).json({ ok: false, error: 'Admin secret mismatch' });
      |    }
      |    const reqPassMatched = safeEqual(reqPassDigest, sha256Hex('ARIYAN_V5_REQ|' + requestPass));
      |    const serverTs = Date.now();
      |    const masterReady = masterKey.length >= 16;
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_VERIFY_RESP|' + serverTs + '|' + nonce + '|' + masterReady + '|' + reqPassMatched,
      |    );
      |    return res.status(200).json({
      |      ok: true,
      |      nonce,
      |      serverTs,
      |      masterKeyReady: masterReady,
      |      requestPassMatched: reqPassMatched,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'seal-vault') {
      |    const vaultVersion = Number(body.vaultVersion || Date.now());
      |    const adminDigest = String(body.adminDigest || '');
      |    const expectedCanon = 'V5_SEAL|' + ts + '|' + nonce + '|' + adminDigest + '|' + vaultVersion;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, error: 'HMAC verification failed' });
      |    }
      |    if (!safeEqual(adminDigest, sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret))) {
      |      return res.status(403).json({ ok: false, error: 'Admin secret mismatch' });
      |    }
      |    let payload;
      |    try {
      |      const tKey = sha256Buf('ARIYAN_V5_SEAL_REQ|' + hmacSecret + '|' + adminSecret + '|' + nonce + '|' + ts);
      |      payload = JSON.parse(aesGcmDecrypt(tKey, body.iv, body.ct, body.tag, nonce + '|' + ts + '|SEAL'));
      |    } catch {
      |      return res.status(400).json({ ok: false, error: 'Unable to decrypt admin payload' });
      |    }
      |    const sealedVaultBlob = sealWithMaster(masterKey, {
      |      freePass: String(payload.freePass || ''),
      |      vipPass: String(payload.vipPass || ''),
      |      vaultVersion,
      |    });
      |    const savedToFirestore = await saveVercelVaultToFirestore(sealedVaultBlob, vaultVersion).catch(() => false);
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_SEAL_RESP|' + nonce + '|' + vaultVersion + '|' + sha256Hex(sealedVaultBlob),
      |    );
      |    return res.status(200).json({
      |      ok: true,
      |      nonce,
      |      vaultVersion,
      |      sealedVaultBlob,
      |      savedToFirestore,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'unlock') {
      |    const deviceId = String(body.deviceId || '').trim();
      |    const mode = String(body.mode || 'FREE').trim().toUpperCase();
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase();
      |
      |    if (!deviceId || (mode !== 'FREE' && mode !== 'VIP')) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Invalid unlock parameters' });
      |    }
      |    const expectedCanon = 'V5_UNLOCK|' + ts + '|' + nonce + '|' + deviceId + '|' + mode + '|' + vipKeyId + '|' + apkCertSha256 + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const allowedCerts = (process.env.ARIYAN_ALLOWED_CERT_SHA256 || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      |    if (allowedCerts.length > 0 && (!apkCertSha256 || !allowedCerts.includes(apkCertSha256))) {
      |      return res.status(403).json({ ok: false, code: 'CERT_REJECTED', error: 'Re-signed APK rejected by server' });
      |    }
      |
      |    // 1. Authoritative server-side ban check
      |    try {
      |      const blockedDoc = await fetchFirestoreDoc('v5_blocked_devices', deviceId);
      |      if (blockedDoc && blockedDoc.blocked === true) {
      |        return res.status(403).json({
      |          ok: false,
      |          blocked: true,
      |          code: 'DEVICE_BLOCKED',
      |          error: blockedDoc.reason || 'Device permanently blocked by Admin.',
      |        });
      |      }
      |    } catch {
      |      // If Firestore REST read fails without SA, proceed only if VIP check below isn't bypassed
      |    }
      |
      |    // 2. Authoritative VIP license validation when VIP mode requested
      |    if (mode === 'VIP') {
      |      if (!vipKeyId) {
      |        return res.status(403).json({ ok: false, code: 'VIP_REQUIRED', error: 'VIP Key ID required' });
      |      }
      |      const vipDoc = await fetchFirestoreDoc('v5_vip_keys', vipKeyId).catch(() => null);
      |      if (!vipDoc || vipDoc.deleted === true || vipDoc.active !== true) {
      |        return res.status(403).json({ ok: false, code: 'VIP_REVOKED', error: 'VIP license inactive or deleted' });
      |      }
      |      const redemptionDoc = await fetchFirestoreDoc('v5_vip_keys', vipKeyId, 'redemptions', deviceId).catch(() => null);
      |      const legacySingleMatch = Number(vipDoc.maxUsers || 1) <= 1 && String(vipDoc.usedByDeviceId || '') === deviceId;
      |      if (!redemptionDoc && !legacySingleMatch) {
      |        return res.status(403).json({ ok: false, code: 'VIP_NOT_BOUND', error: 'VIP key not redeemed for this device' });
      |      }
      |      const rawHours = Number(vipDoc.durationHours || 0);
      |      const durationHours = rawHours > 0
      |        ? Math.min(Math.max(rawHours, 1), 8760)
      |        : Math.min(Math.max(Number(vipDoc.durationDays || 1), 1), 365) * 24;
      |      const redeemedMs = Number((redemptionDoc && redemptionDoc.redeemedAt) || vipDoc.redeemedAt || 0);
      |      if (redeemedMs > 0 && redeemedMs + durationHours * 3600_000 <= Date.now()) {
      |        return res.status(403).json({ ok: false, code: 'VIP_EXPIRED', error: 'VIP license expired' });
      |      }
      |    }
      |
      |    // 3. Read sealed secrets from Firestore v5_vercel_vault/secrets (or signed client vault fallback)
      |    let sealedBlob = String(body.sealedVaultBlob || '').trim();
      |    const vaultDoc = await fetchFirestoreDoc('v5_vercel_vault', 'secrets').catch(() => null);
      |    if (vaultDoc && vaultDoc.sealedVaultBlob) {
      |      sealedBlob = String(vaultDoc.sealedVaultBlob);
      |    }
      |    if (!sealedBlob) {
      |      return res.status(503).json({ ok: false, code: 'VAULT_EMPTY', error: 'Vault secrets not sealed on server yet' });
      |    }
      |
      |    let unsealed;
      |    try {
      |      unsealed = unsealWithMaster(masterKey, sealedBlob);
      |    } catch {
      |      return res.status(500).json({ ok: false, code: 'MASTER_UNSEAL_FAIL', error: 'Master key mismatch on vault' });
      |    }
      |    const selectedPass = mode === 'VIP' ? String(unsealed.vipPass || '') : String(unsealed.freePass || '');
      |    if (!selectedPass) {
      |      return res.status(404).json({ ok: false, code: 'SECRET_MISSING', error: 'Requested archive secret is empty' });
      |    }
      |
      |    // 4. Encrypt secret with ephemeral per-request AES-256-GCM key & sign response
      |    const ephKey = sha256Buf('ARIYAN_V5_RESP|' + hmacSecret + '|' + nonce + '|' + ts + '|' + deviceId);
      |    const env = aesGcmEncrypt(ephKey, selectedPass, nonce + '|' + ts + '|' + deviceId + '|' + mode);
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_UNLOCK_RESP|' + serverTs + '|' + nonce + '|' + deviceId + '|' + mode + '|' + env.iv + '|' + env.ct + '|' + env.tag,
      |    );
      |    return res.status(200).json({
      |      ok: true,
      |      nonce,
      |      serverTs,
      |      mode,
      |      iv: env.iv,
      |      ct: env.ct,
      |      tag: env.tag,
      |      sig: respSig,
      |    });
      |  }
      |
      |  return res.status(400).json({ ok: false, error: 'Unknown operation' });
      |};
    """.trimMargin() + "\n"
  }
}
