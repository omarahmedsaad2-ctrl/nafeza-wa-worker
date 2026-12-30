import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import makeWASocket, { DisconnectReason, fetchLatestBaileysVersion, useMultiFileAuthState } from '@whiskeysockets/baileys';
import pino from 'pino';

dns.setDefaultResultOrder('ipv4first');

const SESSION_ID = 'primary';
const MAX_ATTEMPTS = 5;
const STALE_MS = 5 * 60 * 1000;

function reqEnv(name) {
  const val = String(process.env[name] || '').trim();
  if (!val) throw new Error(`Missing required secret: ${name}`);
  return val;
}

const SUPABASE_URL = reqEnv('SUPABASE_URL').replace(/\/+$/, '');
const SUPABASE_API_KEY = reqEnv('SUPABASE_API_KEY');
const SUPABASE_EXT_TOKEN = reqEnv('SUPABASE_EXT_TOKEN');
const WA_SESSION_ENC_KEY = Buffer.from(reqEnv('WA_SESSION_ENC_KEY'), 'hex');
const TELEGRAM_BOT_TOKEN = reqEnv('TELEGRAM_BOT_TOKEN');
const WA_NOTIFY_NUMBER = reqEnv('WA_NOTIFY_NUMBER').replace(/\D/g, '');
const OWNER_TELEGRAM_CHAT_ID = String(process.env.OWNER_TELEGRAM_CHAT_ID || '').trim();

if (WA_SESSION_ENC_KEY.length !== 32) {
  throw new Error('WA_SESSION_ENC_KEY must be a 64-character hex string (32 bytes).');
}

const sbHeaders = {
  apikey: SUPABASE_API_KEY,
  'x-ext-token': SUPABASE_EXT_TOKEN,
  'Content-Type': 'application/json'
};
if (SUPABASE_API_KEY.startsWith('eyJ')) sbHeaders.Authorization = `Bearer ${SUPABASE_API_KEY}`;

async function sb(endpoint, { method = 'GET', body, prefer } = {}) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${endpoint}`, {
    method,
    headers: prefer ? { ...sbHeaders, Prefer: prefer } : sbHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000)
  });
  if (!res.ok) throw new Error(`Supabase ${method} HTTP ${res.status}`);
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

async function alertOwnerTelegram(text) {
  if (!OWNER_TELEGRAM_CHAT_ID) return;
  await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: OWNER_TELEGRAM_CHAT_ID, text }),
    signal: AbortSignal.timeout(10000)
  }).catch(() => {});
}

function decryptSession({ ciphertext, iv, tag }) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', WA_SESSION_ENC_KEY, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

function encryptSession(filesObj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', WA_SESSION_ENC_KEY, iv);
  const plain = Buffer.from(JSON.stringify(filesObj), 'utf8');
  const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
  return {
    id: SESSION_ID,
    ciphertext: enc.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    updated_at: Date.now()
  };
}

function readDirFiles(dir) {
  const out = {};
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    if (fs.statSync(full).isFile()) out[name] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

function writeDirFiles(dir, filesObj) {
  for (const [name, content] of Object.entries(filesObj || {})) {
    const safeName = path.basename(name);
    if (!safeName || safeName !== name) continue;
    fs.writeFileSync(path.join(dir, safeName), content, { mode: 0o600 });
  }
}

async function downloadTelegramFile(fileId) {
  if (!fileId) return null;
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      const infoRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getFile`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file_id: fileId }),
        signal: AbortSignal.timeout(15000)
      });
      const info = await infoRes.json();
      if (!info?.ok || !info?.result?.file_path) return null;
      const fileRes = await fetch(`https://api.telegram.org/file/bot${TELEGRAM_BOT_TOKEN}/${info.result.file_path}`, {
        signal: AbortSignal.timeout(30000)
      });
      if (!fileRes.ok) return null;
      return Buffer.from(await fileRes.arrayBuffer());
    } catch (err) {
      if (attempt === 2) throw err;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  return null;
}

async function resetStaleSending() {
  const cutoff = Date.now() - STALE_MS;
  await sb(`wa_outbox?status=eq.sending&updated_at=lt.${cutoff}`, {
    method: 'PATCH',
    prefer: 'return=minimal',
    body: { status: 'pending', updated_at: Date.now() }
  }).catch(() => {});
}

async function claimPendingRows() {
  const pending = (await sb('wa_outbox?status=eq.pending&order=created_at.asc&limit=10')) || [];
  const claimed = [];
  for (const row of pending) {
    const res = await sb(`wa_outbox?id=eq.${encodeURIComponent(row.id)}&status=eq.pending`, {
      method: 'PATCH',
      prefer: 'return=representation',
      body: { status: 'sending', attempts: Number(row.attempts || 0) + 1, updated_at: Date.now() }
    });
    if (Array.isArray(res) && res[0]) claimed.push(res[0]);
  }
  return claimed;
}

async function markRow(row, status, lastError = '') {
  await sb(`wa_outbox?id=eq.${encodeURIComponent(row.id)}`, {
    method: 'PATCH',
    prefer: 'return=minimal',
    body: {
      status,
      last_error: String(lastError || '').slice(0, 180),
      updated_at: Date.now(),
      ...(status === 'sent' ? { sent_at: Date.now() } : {})
    }
  });
}

async function saveSessionToDb(authDir) {
  const payload = encryptSession(readDirFiles(authDir));
  await sb('wa_session?on_conflict=id', {
    method: 'POST',
    prefer: 'resolution=merge-duplicates,return=minimal',
    body: payload
  });
}

async function main() {
  await resetStaleSending();
  const rows = await claimPendingRows();
  if (rows.length === 0) {
    console.log('No pending WhatsApp outbox items.');
    return;
  }

  const sessionRows = (await sb(`wa_session?id=eq.${SESSION_ID}&limit=1`)) || [];
  if (!sessionRows[0]) {
    for (const r of rows) await markRow(r, 'pending', 'session_not_linked');
    await alertOwnerTelegram('⚠️ في ملفات في طابور الواتساب، بس جلسة واتساب السحابية لسه مش مربوطة (شغّل pairWaSession.mjs).');
    console.log('WA session not linked yet; left rows pending.');
    return;
  }

  const authDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-auth-'));
  let sock;
  let dirty = false;

  try {
    writeDirFiles(authDir, decryptSession(sessionRows[0]));
    const { state, saveCreds } = await useMultiFileAuthState(authDir);
    const { version } = await fetchLatestBaileysVersion();
    sock = makeWASocket({
      version,
      auth: state,
      logger: pino({ level: 'silent' }),
      browser: ['Ubuntu', 'Chrome', '20.0.04'],
      markOnlineOnConnect: false,
      syncFullHistory: false
    });
    sock.ev.on('creds.update', async () => {
      dirty = true;
      await saveCreds();
    });

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('wa_connect_timeout')), 45000);
      sock.ev.on('connection.update', ({ connection, lastDisconnect }) => {
        if (connection === 'open') {
          clearTimeout(timer);
          resolve();
        } else if (connection === 'close') {
          const code = Number(lastDisconnect?.error?.output?.statusCode || 0);
          clearTimeout(timer);
          const err = new Error(`wa_closed_${code}`);
          err.loggedOut = code === DisconnectReason.loggedOut;
          reject(err);
        }
      });
    });

    const jid = `${WA_NOTIFY_NUMBER}@s.whatsapp.net`;
    for (const row of rows) {
      try {
        const buf = await downloadTelegramFile(row.file_id);
        if (buf && String(row.mime_type || '').startsWith('image/')) {
          await sock.sendMessage(jid, { image: buf, caption: row.caption });
        } else if (buf) {
          await sock.sendMessage(jid, {
            document: buf,
            mimetype: row.mime_type || 'application/pdf',
            fileName: row.file_name || 'document.pdf',
            caption: row.caption
          });
        } else {
          await sock.sendMessage(jid, { text: row.caption });
        }
        await markRow(row, 'sent');
        console.log(`Sent outbox id=${row.id}`);
      } catch (err) {
        const cause = err?.cause?.code || err?.cause?.message || '';
        const detail = cause ? `${err?.message || 'send_error'} (${cause})` : (err?.message || 'send_error');
        const nextStatus = Number(row.attempts || 0) >= MAX_ATTEMPTS ? 'failed' : 'pending';
        await markRow(row, nextStatus, detail);
        console.error(`Failed outbox id=${row.id}: ${detail}`);
      }
    }

    await new Promise((r) => setTimeout(r, 3000));
    dirty = true;
  } catch (err) {
    for (const r of rows) {
      const nextStatus = err?.loggedOut ? 'pending' : (Number(r.attempts || 0) >= MAX_ATTEMPTS ? 'failed' : 'pending');
      await markRow(r, nextStatus, err?.message || 'connect_error').catch(() => {});
    }
    if (err?.loggedOut) {
      await alertOwnerTelegram('🚨 جلسة واتساب السحابية اتفصلت (logged out) — محتاجة إعادة ربط QR مرة تانية.');
    }
    throw err;
  } finally {
    try { sock?.end?.(); } catch {}
    if (dirty && fs.existsSync(path.join(authDir, 'creds.json'))) {
      await saveSessionToDb(authDir).catch((e) => console.error('Session save error:', e?.message || e));
    }
    fs.rmSync(authDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err?.message || err);
  process.exit(1);
});
