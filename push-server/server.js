'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const { Firestore } = require('@google-cloud/firestore');
const webpush = require('web-push');

const PORT = Number(process.env.PORT || 8080);
const VAPID_PUBLIC_KEY = (process.env.VAPID_PUBLIC_KEY || '').trim();
const VAPID_PRIVATE_KEY = (process.env.VAPID_PRIVATE_KEY || '').trim();
const VAPID_SUBJECT = (process.env.VAPID_SUBJECT || 'mailto:ahvmetbtnmobile@gmail.com').trim();
const CRON_SECRET = (process.env.CRON_SECRET || '').trim();
const ALLOWED_EMAIL = (process.env.ALLOWED_EMAIL || 'ahvmetbtnmobile@gmail.com').trim().toLowerCase();
const DEFAULT_TZ = (process.env.DEFAULT_TZ || 'Europe/Istanbul').trim();

const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS || 'https://nextupproject.github.io,http://localhost:8080,http://localhost:3000,http://127.0.0.1:8080')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
);

if (VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY) {
  webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
}

const db = new Firestore();
const DOC_AUTH = db.doc('novma_push/auth');
const DOC_STATE = db.doc('novma_push/state');
const DOC_SENT = db.doc('novma_push/sent');
const COL_SUBS = db.collection('novma_push_subs');

function sha256(str) {
  return crypto.createHash('sha256').update(String(str || '')).digest('hex');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (!ba.length || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function isOriginAllowed(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  if (/^https:\/\/[a-z0-9-]+\.run\.app$/i.test(origin)) return true;
  if (/^https:\/\/[a-z0-9-]+\.cloud\.run$/i.test(origin)) return true;
  if (/^https:\/\/nextupproject\.github\.io$/i.test(origin)) return true;
  return false;
}

function setCors(req, res) {
  const origin = req.headers.origin || '';
  if (isOriginAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Device-Token, X-Cron-Secret');
  res.setHeader('Access-Control-Max-Age', '86400');
}

function sendJson(req, res, status, data) {
  setCors(req, res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getLocalParts(date, timeZone) {
  let tz = timeZone || DEFAULT_TZ;
  let fmt;
  try {
    fmt = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23'
    });
  } catch {
    tz = 'Europe/Istanbul';
    fmt = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23'
    });
  }
  const map = {};
  for (const p of fmt.formatToParts(date)) map[p.type] = p.value;
  let weekday = '';
  try {
    weekday = new Intl.DateTimeFormat('en-US', { timeZone: tz, weekday: 'short' }).format(date);
  } catch {
    weekday = '';
  }
  return {
    dateKey: `${map.year}-${map.month}-${map.day}`,
    hhmm: `${map.hour}:${map.minute}`,
    day: Number(map.day || 0),
    monthKey: `${map.year}-${map.month}`,
    weekday,
    tz
  };
}

function hhmmToMinutes(hhmm) {
  const m = /^(\d{1,2}):(\d{2})$/.exec(String(hhmm || '').trim());
  if (!m) return -1;
  return Number(m[1]) * 60 + Number(m[2]);
}

async function verifyGoogleCalendarToken(bearer) {
  const resp = await fetch('https://www.googleapis.com/calendar/v3/calendars/primary?fields=id', {
    headers: { Authorization: `Bearer ${bearer}` }
  });
  if (!resp.ok) return false;
  const data = await resp.json().catch(() => null);
  if (!data || !data.id) return false;
  return String(data.id).trim().toLowerCase() === ALLOWED_EMAIL;
}

async function authenticateUser(req) {
  const authHeader = String(req.headers.authorization || '');
  if (authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer && await verifyGoogleCalendarToken(bearer)) {
      return { ok: true, method: 'google' };
    }
  }
  const devToken = String(req.headers['x-device-token'] || '').trim();
  if (devToken) {
    const authSnap = await DOC_AUTH.get();
    const d = authSnap.exists ? (authSnap.data() || {}) : {};
    const hashes = Array.isArray(d.tokenHashes) ? d.tokenHashes : (d.tokenHash ? [d.tokenHash] : []);
    const incomingHash = sha256(devToken);
    if (hashes.some(h => safeEqual(incomingHash, h))) {
      return { ok: true, method: 'device' };
    }
  }
  return { ok: false };
}

async function getOrIssueDeviceToken() {
  const raw = crypto.randomBytes(24).toString('base64url');
  const snap = await DOC_AUTH.get();
  const d = snap.exists ? (snap.data() || {}) : {};
  const existing = Array.isArray(d.tokenHashes) ? d.tokenHashes : (d.tokenHash ? [d.tokenHash] : []);
  const next = [...existing.slice(-4), sha256(raw)];
  await DOC_AUTH.set({ tokenHashes: next, updatedAt: Date.now() });
  return raw;
}

function defaultPrefs() {
  return {
    calendarEvents: true,
    tasks: true,
    dailyFeed: true,
    dailyFeedTime: '09:00',
    dailyWords: true,
    dailyWordsTime: '09:30',
    dailyGoals: true,
    dailyGoalsTime: '20:00',
    questEvents: true,
    weeklySummary: true,
    monthlySummary: true,
    systemCheck: true,
    dailyProactive: false,
    pushSound: true,
    timezone: DEFAULT_TZ
  };
}

function sanitizePrefs(raw) {
  const d = defaultPrefs();
  if (!raw || typeof raw !== 'object') return d;
  const hhmmOr = (v, fb) => (/^\d{2}:\d{2}$/.test(String(v || '')) ? String(v) : fb);
  return {
    calendarEvents: raw.calendarEvents !== false,
    tasks: raw.tasks !== false,
    dailyFeed: raw.dailyFeed !== false,
    dailyFeedTime: hhmmOr(raw.dailyFeedTime, d.dailyFeedTime),
    dailyWords: raw.dailyWords !== false,
    dailyWordsTime: hhmmOr(raw.dailyWordsTime, d.dailyWordsTime),
    dailyGoals: raw.dailyGoals !== false,
    dailyGoalsTime: hhmmOr(raw.dailyGoalsTime, d.dailyGoalsTime),
    questEvents: raw.questEvents !== false,
    weeklySummary: raw.weeklySummary !== false,
    monthlySummary: raw.monthlySummary !== false,
    systemCheck: raw.systemCheck !== false,
    dailyProactive: Boolean(raw.dailyProactive),
    pushSound: raw.pushSound !== false,
    timezone: typeof raw.timezone === 'string' && raw.timezone.length <= 64 ? raw.timezone : DEFAULT_TZ
  };
}

function isValidSubscription(sub) {
  return Boolean(
    sub &&
    typeof sub.endpoint === 'string' &&
    sub.endpoint.startsWith('https://') &&
    sub.keys &&
    typeof sub.keys.p256dh === 'string' &&
    typeof sub.keys.auth === 'string'
  );
}

async function sendToAllSubs(payloadObj) {
  if (!VAPID_PUBLIC_KEY || !VAPID_PRIVATE_KEY) {
    throw new Error('VAPID keys not configured');
  }
  const snap = await COL_SUBS.limit(20).get();
  if (snap.empty) return { sent: 0, failed: 0, removed: 0 };
  const payloadStr = JSON.stringify(payloadObj);
  let sent = 0;
  let failed = 0;
  let removed = 0;
  await Promise.all(
    snap.docs.map(async doc => {
      const sub = doc.data()?.subscription;
      if (!isValidSubscription(sub)) {
        await doc.ref.delete().catch(() => {});
        removed++;
        return;
      }
      try {
        await webpush.sendNotification(sub, payloadStr, { TTL: 3600 });
        sent++;
      } catch (err) {
        const code = err?.statusCode || 0;
        if (code === 404 || code === 410) {
          await doc.ref.delete().catch(() => {});
          removed++;
        } else {
          failed++;
          console.error('Push error:', code, err?.body || err?.message);
        }
      }
    })
  );
  return { sent, failed, removed };
}

async function dispatchDueNotifications() {
  const stateSnap = await DOC_STATE.get();
  if (!stateSnap.exists) return { checked: true, due: 0, sent: 0 };
  const data = stateSnap.data() || {};
  const prefs = sanitizePrefs(data.prefs);
  const now = new Date();
  const nowMs = now.getTime();
  const { dateKey: todayKey, hhmm: nowHHMM, day: todayDay, monthKey, weekday } = getLocalParts(now, prefs.timezone);
  const nowMin = hhmmToMinutes(nowHHMM);

  const sentSnap = await DOC_SENT.get();
  const sentMap = (sentSnap.exists && sentSnap.data()?.map && typeof sentSnap.data().map === 'object')
    ? { ...sentSnap.data().map }
    : {};
  let sentDirty = false;
  const cutoff = nowMs - 35 * 86400000;
  for (const k of Object.keys(sentMap)) {
    if (Number(sentMap[k]) < cutoff) {
      delete sentMap[k];
      sentDirty = true;
    }
  }

  const silent = !prefs.pushSound;
  const queue = [];

  // 1. Calendar Events
  if (prefs.calendarEvents && Array.isArray(data.events)) {
    for (const ev of data.events) {
      if (!ev || !ev.id) continue;
      if (ev.reminderMinutes === null || ev.reminderMinutes === 'none') continue;
      if (ev.allDay) {
        if (ev.startDate === todayKey && nowMin >= 9 * 60 && nowMin <= 22 * 60) {
          const key = `ev:${ev.id}:${todayKey}`;
          if (!sentMap[key]) {
            sentMap[key] = nowMs;
            sentDirty = true;
            queue.push({
              title: `📅 ${String(ev.title || 'Etkinlik').slice(0, 80)}`,
              body: `Bugün • Tüm gün${ev.location ? ' • ' + String(ev.location).slice(0, 60) : ''}`,
              kind: 'calendar',
              eventId: String(ev.id),
              tag: key,
              silent
            });
          }
        }
        continue;
      }
      const startMs = Number(ev.startMs || 0);
      if (!startMs) continue;
      const remMin = Number.isFinite(Number(ev.reminderMinutes)) ? Number(ev.reminderMinutes) : 10;
      const fireMs = startMs - remMin * 60000;
      if (nowMs >= fireMs && nowMs <= startMs + 10 * 60000) {
        const key = `ev:${ev.id}:${startMs}:${remMin}`;
        if (!sentMap[key]) {
          sentMap[key] = nowMs;
          sentDirty = true;
          const timeLbl = getLocalParts(new Date(startMs), prefs.timezone).hhmm;
          const rel = remMin === 0 ? 'Şimdi başlıyor' : `${timeLbl} • ${remMin} dk kaldı`;
          queue.push({
            title: `📅 ${String(ev.title || 'Etkinlik').slice(0, 80)}`,
            body: `${rel}${ev.location ? ' • ' + String(ev.location).slice(0, 60) : ''}`,
            kind: 'calendar',
            eventId: String(ev.id),
            tag: key,
            silent
          });
        }
      }
    }
  }

  // 2. Tasks
  if (prefs.tasks && Array.isArray(data.tasks)) {
    for (const t of data.tasks) {
      if (!t || !t.id || !t.dueDate) continue;
      if (t.dueDate > todayKey) continue;
      const remTime = /^\d{2}:\d{2}$/.test(String(t.remTime || '')) ? String(t.remTime) : '09:00';
      const targetMin = hhmmToMinutes(remTime);
      if (nowMin < targetMin) continue;
      const key = `task:${t.id}:${todayKey}:${remTime}`;
      if (!sentMap[key]) {
        sentMap[key] = nowMs;
        sentDirty = true;
        const body = t.dueDate < todayKey
          ? `Gecikmiş görev (${t.dueDate})${t.listTitle ? ' • ' + String(t.listTitle).slice(0, 40) : ''}`
          : `Bugün ${t.remTime ? '(' + t.remTime + ')' : ''}${t.listTitle ? ' • ' + String(t.listTitle).slice(0, 40) : ''}`;
        queue.push({
          title: `✅ ${String(t.title || 'Görev').slice(0, 80)}`,
          body,
          kind: 'task',
          eventId: '',
          tag: key,
          silent
        });
      }
    }
  }

  const digest = data.dailyDigest && typeof data.dailyDigest === 'object' ? data.dailyDigest : {};

  // 3. Daily Feed & News notification
  if (prefs.dailyFeed && nowMin >= hhmmToMinutes(prefs.dailyFeedTime)) {
    const key = `feed:${todayKey}`;
    if (!sentMap[key] && digest.feedSummary) {
      sentMap[key] = nowMs;
      sentDirty = true;
      queue.push({
        title: '📰 Günlük Feed hazır',
        body: String(digest.feedSummary).slice(0, 140),
        kind: 'feed',
        eventId: '',
        tag: key,
        silent
      });
    }
  }

  // 4. Daily 2 Words notification
  if (prefs.dailyWords && nowMin >= hhmmToMinutes(prefs.dailyWordsTime)) {
    const key = `words:${todayKey}`;
    if (!sentMap[key] && digest.wordsSummary) {
      sentMap[key] = nowMs;
      sentDirty = true;
      queue.push({
        title: '📚 Günün 2 kelimesi',
        body: String(digest.wordsSummary).slice(0, 140),
        kind: 'daily',
        eventId: '',
        tag: key,
        silent
      });
    }
  }

  // 5. Daily Goals reminder
  if (prefs.dailyGoals && nowMin >= hhmmToMinutes(prefs.dailyGoalsTime)) {
    const key = `goals:${todayKey}`;
    if (!sentMap[key] && digest.goalsSummary) {
      sentMap[key] = nowMs;
      sentDirty = true;
      queue.push({
        title: '🎯 Günlük hedefler',
        body: String(digest.goalsSummary).slice(0, 140),
        kind: 'daily',
        eventId: '',
        tag: key,
        silent
      });
    }
  }

  // 6. System Check warning/error alert
  if (prefs.systemCheck && (digest.systemCheckLevel === 'error' || digest.systemCheckLevel === 'warn') && digest.systemCheckSummary) {
    const sumHash = sha256(digest.systemCheckSummary).slice(0, 10);
    const key = `check:${todayKey}:${sumHash}`;
    if (!sentMap[key]) {
      sentMap[key] = nowMs;
      sentDirty = true;
      queue.push({
        title: digest.systemCheckLevel === 'error' ? '⚠️ Novma Sistem Uyarısı' : 'ℹ️ Novma Sistem Özeti',
        body: String(digest.systemCheckSummary).slice(0, 140),
        kind: 'check',
        eventId: '',
        tag: key,
        silent
      });
    }
  }

  // 7. Weekly summary push (exact Google Calendar shift first OFF day at 18:00, else Sun >= 19:00 / Mon >= 09:00)
  if (prefs.weeklySummary && digest.weeklySummary) {
    const wkDate = String(digest.weeklyTargetDate || '').trim();
    const wkTime = /^\d{2}:\d{2}$/.test(String(digest.weeklyTargetTime || '')) ? String(digest.weeklyTargetTime) : '18:00';
    const isWeeklyWindow = /^\d{4}-\d{2}-\d{2}$/.test(wkDate)
      ? (todayKey === wkDate && nowMin >= hhmmToMinutes(wkTime))
      : ((weekday === 'Sun' && nowMin >= 19 * 60) || (weekday === 'Mon' && nowMin >= 9 * 60));
    if (isWeeklyWindow) {
      const weekStamp = digest.weeklyKey || wkDate || todayKey.slice(0, 10);
      const key = `weekly:${weekStamp}`;
      if (!sentMap[key]) {
        sentMap[key] = nowMs;
        sentDirty = true;
        queue.push({
          title: '📊 Haftalık özetin hazır!',
          body: String(digest.weeklySummary).slice(0, 140),
          kind: 'weekly',
          tab: 'weekly',
          eventId: '',
          tag: key,
          silent
        });
      }
    }
  }

  // 8. Monthly summary push (exact last week's first OFF day at 18:00, else 1st of month >= 09:00)
  if (prefs.monthlySummary && digest.monthlySummary) {
    const moDate = String(digest.monthlyTargetDate || '').trim();
    const moTime = /^\d{2}:\d{2}$/.test(String(digest.monthlyTargetTime || '')) ? String(digest.monthlyTargetTime) : '18:00';
    const isMonthlyWindow = /^\d{4}-\d{2}-\d{2}$/.test(moDate)
      ? (todayKey === moDate && nowMin >= hhmmToMinutes(moTime))
      : (todayDay === 1 && nowMin >= 9 * 60);
    if (isMonthlyWindow) {
      const mStamp = digest.monthlyKey || monthKey;
      const key = `monthly:${mStamp}`;
      if (!sentMap[key]) {
        sentMap[key] = nowMs;
        sentDirty = true;
        queue.push({
          title: '🏆 Aylık özetin hazır!',
          body: String(digest.monthlySummary).slice(0, 140),
          kind: 'monthly',
          tab: 'monthly',
          eventId: '',
          tag: key,
          silent
        });
      }
    }
  }

  // 9. AI Friend practice nudge (only if user hasn't opened app for > 18h)
  if (prefs.dailyProactive && nowMin >= 18 * 60 + 30) {
    const lastOpenMs = Number(data.updatedAt || 0);
    if (lastOpenMs > 0 && nowMs - lastOpenMs > 18 * 3600000) {
      const key = `proactive:${todayKey}`;
      if (!sentMap[key]) {
        sentMap[key] = nowMs;
        sentDirty = true;
        queue.push({
          title: '💬 Novma arkadaşların seni bekliyor',
          body: 'Bugün kısa bir İngilizce sohbet pratiği yapmaya ne dersin?',
          kind: 'chats',
          eventId: '',
          tag: key,
          silent
        });
      }
    }
  }

  let totalSent = 0;
  for (const item of queue) {
    const r = await sendToAllSubs(item);
    totalSent += r.sent;
  }

  if (sentDirty) {
    await DOC_SENT.set({ map: sentMap, updatedAt: nowMs });
  }
  return { checked: true, todayKey, nowHHMM, due: queue.length, sent: totalSent };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  if (req.method === 'OPTIONS') {
    setCors(req, res);
    res.writeHead(204);
    res.end();
    return;
  }

  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      return sendJson(req, res, 200, { ok: true, ts: Date.now() });
    }

    if (req.method === 'GET' && url.pathname === '/api/config') {
      return sendJson(req, res, 200, {
        ok: true,
        vapidPublicKey: VAPID_PUBLIC_KEY,
        configured: Boolean(VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY)
      });
    }

    if (req.method === 'POST' && url.pathname === '/cron/dispatch') {
      const secret = String(req.headers['x-cron-secret'] || '');
      if (!CRON_SECRET || !safeEqual(secret, CRON_SECRET)) {
        return sendJson(req, res, 401, { ok: false, error: 'Unauthorized' });
      }
      const result = await dispatchDueNotifications();
      return sendJson(req, res, 200, { ok: true, ...result });
    }

    // All /api/* mutation endpoints require verified Google token or issued device token
    if (url.pathname.startsWith('/api/')) {
      const auth = await authenticateUser(req);
      if (!auth.ok) {
        return sendJson(req, res, 401, { ok: false, error: 'Google oturumu doğrulanamadı. Lütfen önce Google Calendar bağlantısını yenile.' });
      }

      if (req.method === 'GET' && url.pathname === '/api/status') {
        const subs = await COL_SUBS.limit(20).get();
        const st = await DOC_STATE.get();
        return sendJson(req, res, 200, {
          ok: true,
          subCount: subs.size,
          updatedAt: st.exists ? (st.data()?.updatedAt || 0) : 0,
          prefs: st.exists ? sanitizePrefs(st.data()?.prefs) : defaultPrefs()
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/subscribe') {
        const body = await readJsonBody(req);
        if (!isValidSubscription(body.subscription)) {
          return sendJson(req, res, 400, { ok: false, error: 'Geçersiz Web Push aboneliği' });
        }
        const subId = sha256(body.subscription.endpoint);
        await COL_SUBS.doc(subId).set({
          subscription: {
            endpoint: body.subscription.endpoint,
            expirationTime: body.subscription.expirationTime || null,
            keys: {
              p256dh: body.subscription.keys.p256dh,
              auth: body.subscription.keys.auth
            }
          },
          userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
          updatedAt: Date.now()
        }, { merge: true });
        const out = { ok: true, subId: subId.slice(0, 12) };
        if (auth.method === 'google' || body.issueDeviceToken) {
          out.deviceToken = await getOrIssueDeviceToken();
        }
        return sendJson(req, res, 200, out);
      }

      if (req.method === 'POST' && url.pathname === '/api/unsubscribe') {
        const body = await readJsonBody(req);
        if (body.endpoint && typeof body.endpoint === 'string') {
          await COL_SUBS.doc(sha256(body.endpoint)).delete().catch(() => {});
        }
        return sendJson(req, res, 200, { ok: true });
      }

      if (req.method === 'POST' && url.pathname === '/api/sync') {
        const body = await readJsonBody(req);
        const prefs = sanitizePrefs(body.prefs);
        const events = Array.isArray(body.events)
          ? body.events.slice(0, 120).map(ev => ({
              id: String(ev.id || '').slice(0, 120),
              title: String(ev.title || '').slice(0, 120),
              location: String(ev.location || '').slice(0, 100),
              allDay: Boolean(ev.allDay),
              startDate: String(ev.startDate || '').slice(0, 16),
              startMs: Number(ev.startMs || 0),
              reminderMinutes: ev.reminderMinutes === null || ev.reminderMinutes === 'none' ? null : Number(ev.reminderMinutes)
            })).filter(ev => ev.id)
          : [];
        const tasks = Array.isArray(body.tasks)
          ? body.tasks.slice(0, 120).map(t => ({
              id: String(t.id || '').slice(0, 120),
              title: String(t.title || '').slice(0, 120),
              dueDate: String(t.dueDate || '').slice(0, 16),
              remTime: String(t.remTime || '').slice(0, 8),
              listTitle: String(t.listTitle || '').slice(0, 60)
            })).filter(t => t.id && t.dueDate)
          : [];
        const rawDigest = body.dailyDigest && typeof body.dailyDigest === 'object' ? body.dailyDigest : {};
        const dailyDigest = {
          dateKey: String(rawDigest.dateKey || '').slice(0, 16),
          feedSummary: String(rawDigest.feedSummary || '').slice(0, 220),
          wordsSummary: String(rawDigest.wordsSummary || '').slice(0, 220),
          goalsSummary: String(rawDigest.goalsSummary || '').slice(0, 220),
          weeklyKey: String(rawDigest.weeklyKey || '').slice(0, 20),
          weeklySummary: String(rawDigest.weeklySummary || '').slice(0, 240),
          weeklyTargetDate: String(rawDigest.weeklyTargetDate || '').slice(0, 16),
          weeklyTargetTime: String(rawDigest.weeklyTargetTime || '').slice(0, 8),
          monthlyKey: String(rawDigest.monthlyKey || '').slice(0, 20),
          monthlySummary: String(rawDigest.monthlySummary || '').slice(0, 240),
          monthlyTargetDate: String(rawDigest.monthlyTargetDate || '').slice(0, 16),
          monthlyTargetTime: String(rawDigest.monthlyTargetTime || '').slice(0, 8),
          systemCheckLevel: String(rawDigest.systemCheckLevel || '').slice(0, 20),
          systemCheckSummary: String(rawDigest.systemCheckSummary || '').slice(0, 220)
        };
        await DOC_STATE.set({ prefs, events, tasks, dailyDigest, updatedAt: Date.now() }, { merge: false });
        const out = { ok: true, eventsCount: events.length, tasksCount: tasks.length };
        if (auth.method === 'google' && body.issueDeviceToken) {
          out.deviceToken = await getOrIssueDeviceToken();
        }
        return sendJson(req, res, 200, out);
      }

      if (req.method === 'POST' && url.pathname === '/api/notify') {
        const body = await readJsonBody(req);
        const st = await DOC_STATE.get();
        const prefs = st.exists ? sanitizePrefs(st.data()?.prefs) : defaultPrefs();
        const allowedKinds = new Set(['quests', 'daily', 'weekly', 'monthly', 'calendar', 'task', 'feed', 'chats', 'check']);
        const kind = allowedKinds.has(String(body.kind || '')) ? String(body.kind) : 'quests';
        if ((kind === 'quests' || kind === 'daily') && !prefs.questEvents) {
          return sendJson(req, res, 200, { ok: true, skipped: true, reason: 'questEvents disabled' });
        }
        if (kind === 'weekly' && !prefs.weeklySummary) {
          return sendJson(req, res, 200, { ok: true, skipped: true, reason: 'weeklySummary disabled' });
        }
        if (kind === 'monthly' && !prefs.monthlySummary) {
          return sendJson(req, res, 200, { ok: true, skipped: true, reason: 'monthlySummary disabled' });
        }
        const title = String(body.title || 'Novma').trim().slice(0, 100);
        const text = String(body.body || '').trim().slice(0, 240);
        const tag = String(body.tag || '').trim().slice(0, 120);
        if (!title) {
          return sendJson(req, res, 400, { ok: false, error: 'Başlık gerekli' });
        }
        if (tag) {
          const sentSnap = await DOC_SENT.get();
          const sentMap = (sentSnap.exists && sentSnap.data()?.map && typeof sentSnap.data().map === 'object')
            ? { ...sentSnap.data().map }
            : {};
          const nowMs = Date.now();
          if (sentMap[tag] && nowMs - Number(sentMap[tag]) < 20 * 3600000) {
            return sendJson(req, res, 200, { ok: true, deduped: true, sent: 0 });
          }
          sentMap[tag] = nowMs;
          await DOC_SENT.set({ map: sentMap, updatedAt: nowMs });
        }
        const r = await sendToAllSubs({
          title,
          body: text,
          kind,
          tab: String(body.tab || '').slice(0, 24),
          eventId: String(body.eventId || '').slice(0, 120),
          tag: tag || `novma-${kind}-${Date.now()}`,
          silent: !prefs.pushSound,
          vibrate: kind === 'quests' || kind === 'weekly' || kind === 'monthly' ? [90, 50, 120] : undefined
        });
        return sendJson(req, res, 200, { ok: true, ...r });
      }

      if (req.method === 'POST' && url.pathname === '/api/test') {
        const st = await DOC_STATE.get();
        const prefs = st.exists ? sanitizePrefs(st.data()?.prefs) : defaultPrefs();
        const r = await sendToAllSubs({
          title: '🔔 Novma Push aktif!',
          body: 'Bu bildirim Google Cloud arka plan servisinden geldi. Uygulama kapalıyken de çalışır.',
          kind: 'calendar',
          eventId: '',
          tag: `novma-test-${Date.now()}`,
          silent: !prefs.pushSound
        });
        return sendJson(req, res, 200, { ok: true, ...r });
      }
    }

    sendJson(req, res, 404, { ok: false, error: 'Not found' });
  } catch (err) {
    console.error('Server error:', err);
    sendJson(req, res, 500, { ok: false, error: err?.message || 'Internal error' });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`NOVMA push server listening on :${PORT}`);
});
