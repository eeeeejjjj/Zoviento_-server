'use strict';
/* =============================================================================
   PINKGREY CHAT - BACKEND  (Node.js + Express)            matches contract v36
   Firebase   -> authentication ONLY (email + password, via Firebase REST API)
   MongoDB    -> text, profile data and URLs ONLY
   Cloudinary -> ALL media (image, video, audio, voice, documents, avatars,
                 status media). Status caption/mood travel WITH the media as
                 Cloudinary tags + context. Statuses are deleted after 24 hours.
   Delete account -> Firebase user + MongoDB data + Cloudinary media all erased.
   All credentials are hardcoded below on purpose (as requested).
   ============================================================================= */
const express = require('express');
const helmet = require('helmet');
const http = require('http');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');
const cloudinary = require('cloudinary').v2;
const { WebSocketServer } = require('ws');

/* ------------------------------ HARDCODED CONFIG ----------------------------- */
const CONFIG = {
  PORT: process.env.PORT || 3000, // Render injects PORT; nothing else comes from env
  FIREBASE: {
    apiKey: 'AIzaSyC3MvZxw9nUERdRQDtHXIGYiC3vZWroHEc',
    authDomain: 'zeno-cc045.firebaseapp.com',
    projectId: 'zeno-cc045',
  },
  CLOUDINARY: { cloud_name: 'qgtma8wv', api_key: '226171487848885', api_secret: 'MSJO8EKk5EnrCMp4hgQouDMl3bw' },
  MONGO: {
    uri: 'mongodb+srv://jerrychukwuwikeifeadike_db_user:TopOWzZlWeXQjReV@cluster0.6ds1owy.mongodb.net/tiktok_feed_db?retryWrites=true&w=majority',
    db: 'tiktok_feed_db',
    prefix: 'pg_', // collections are pg_users, pg_messages ... so they never clash with your other app
  },
  // Websites allowed to call this API from a browser. Add your front-end URL here once it is hosted.
  // (Same-origin calls, e.g. the front end served by this very server, always work.)
  // Extra websites allowed to call this API. Any localhost / 127.0.0.1 port is ALWAYS allowed (so local testing just works),
  // and so is a page opened straight from disk (file://, which browsers send as the origin "null").
  // Put your hosted front-end here, e.g. 'https://your-site.netlify.app'. You can also set ALLOWED_ORIGINS on Render
  // as a comma separated list instead of editing this file.
  ALLOWED_ORIGINS: ['http://localhost:3000', 'http://localhost:5500', 'http://127.0.0.1:5500', 'http://localhost:8080', 'https://zoviento.onrender.com']
    .concat(String(process.env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean)),
  APP_URL: 'https://pinkgrey.chat', // used only to build group invite links; change to your front-end URL
  STORY_TTL_HOURS: 24,
  TRANSLATE_API_KEY: '', // optional Google Cloud Translation key; empty = free MyMemory fallback
  VERSION: 36,
};
const STORY_TTL = CONFIG.STORY_TTL_HOURS * 3600e3;
cloudinary.config({ ...CONFIG.CLOUDINARY, secure: true });

/* --------------------------------- UTILITIES --------------------------------- */
const now = () => Date.now();
const logErr = (w, e) => console.error(new Date().toISOString(), w, e && e.message ? e.message : e);
const rid = (p) => p + '_' + crypto.randomBytes(14).toString('base64url');
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
class HttpError extends Error {
  constructor(status, code, message, extra) { super(message); this.status = status; this.code = code; this.extra = extra || {}; }
}
const fail = (s, c, m, x) => { throw new HttpError(s, c, m, x); };
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const CTRL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const CTRL_BIDI = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g;
const vErr = (field, msg) => fail(422, 'validation_error', 'Please check your details.', { fields: { [field]: msg } });
const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function strictBody(req, keys) {
  const b = req.body;
  if (b === undefined || b === null) return {};
  if (typeof b !== 'object' || Array.isArray(b)) fail(400, 'validation_error', 'Invalid request body.');
  for (const k of Object.keys(b)) if (!keys.includes(k)) fail(400, 'validation_error', 'Unknown field: ' + k.slice(0, 30));
  return b;
}
function text(v, field, { min = 1, max = 5000, trim = true, names = false } = {}) {
  if (typeof v !== 'string') vErr(field, 'Required');
  let s = v.normalize('NFC').replace(names ? CTRL_BIDI : CTRL, '');
  if (trim) s = s.trim();
  if (s.length < min) vErr(field, 'Too short');
  if (s.length > max) vErr(field, 'Too long (max ' + max + ')');
  return s;
}
const optText = (v, field, max) => (v === undefined || v === null || v === '' ? '' : text(v, field, { min: 0, max, names: false }));
const isInt = (n, a, b) => Number.isInteger(n) && n >= a && n <= b;

/* rate limiting (in memory; Render runs one instance) */
const buckets = new Map();
function hit(key, max, windowMs) {
  const t = now(); let b = buckets.get(key);
  if (!b || b.reset <= t) { b = { n: 0, reset: t + windowMs }; buckets.set(key, b); }
  b.n++;
  return { ok: b.n <= max, retry: Math.max(1, Math.ceil((b.reset - t) / 1000)) };
}
const rl = (name, max, windowMs, by) => (req, res, next) => {
  const r = hit(name + ':' + (by === 'user' && req.user ? req.user._id : req.ip), max, windowMs);
  if (!r.ok) return next(new HttpError(429, 'http_429', 'Too many requests. Try again in ' + r.retry + ' seconds.', { retry: r.retry }));
  next();
};
setInterval(() => { const t = now(); for (const [k, b] of buckets) if (b.reset <= t) buckets.delete(k); for (const [k, f] of fails) if (f.lock < t && f.t < t - 86400e3) fails.delete(k); }, 60e3).unref();

/* login throttle: 5 failures -> 30s, then 2m, 10m, 1h ... up to 24h */
const fails = new Map();
const LOCKS = [30e3, 120e3, 600e3, 3600e3, 86400e3];
function throttleCheck(keys) {
  for (const k of keys) { const f = fails.get(k); if (f && f.lock > now()) fail(429, 'locked', 'Too many attempts.', { retry: Math.ceil((f.lock - now()) / 1000) }); }
}
function throttleFail(keys) {
  for (const k of keys) {
    const f = fails.get(k) || { n: 0, lock: 0, lv: 0, t: 0 }; f.n++; f.t = now();
    if (f.n >= 5) { f.lock = now() + LOCKS[Math.min(f.lv, LOCKS.length - 1)]; f.lv++; f.n = 0; }
    fails.set(k, f);
  }
}
const throttleOk = (keys) => keys.forEach((k) => fails.delete(k));

/* ------------------------------- VALIDATION DATA ----------------------------- */
const RX_EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const RX_NAME = /^[\p{L}][\p{L}'.-]{0,29}$/u;
const RX_USER = /^[a-z0-9_]{3,20}$/;
const RESERVED = new Set('admin administrator root support help pinkgrey system moderator staff official null undefined security api www mail postmaster abuse noreply pinkgrey_official'.split(' '));
const COMMON = new Set('password 12345678 123456789 1234567890 qwertyui qwerty123 password1 iloveyou 11111111 00000000 abc12345 admin123 letmein1 welcome1 pinkgrey'.split(' '));
const COUNTRIES = new Set('AF AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BY BE BZ BJ BT BO BA BW BR BN BG BF BI CV KH CM CA CF TD CL CN CO KM CG CD CR CI HR CU CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HK HU IS IN ID IR IQ IE IL IT JM JP JO KZ KE KI XK KW KG LA LV LB LS LR LY LI LT LU MO MG MW MY MV ML MT MH MR MU MX FM MD MC MN ME MA MZ MM NA NR NP NL NZ NI NE NG KP MK NO OM PK PW PS PA PG PY PE PH PL PT PR QA RO RU RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SB SO ZA KR SS ES LK SD SR SE CH SY TW TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VE VN YE ZM ZW'.split(' '));
const REACTIONS = ['\u{1F44D}', '\u2764\uFE0F', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F64F}', '\u{1F525}', '\u{1F389}'];
const MOODS = ['\u{1F60E} Chill', '\u{1F525} Hyped', '\u{1F634} Tired', '\u{1F970} Loved', '\u{1F389} Party'];
const DISAPPEAR = [0, 86400000, 604800000, 7776000000];
const DELETE_WINDOW = 172800000; // 48 hours: the only way to delete a message is "delete for everyone"

const vEmail = (v) => { const e = text(v, 'email', { max: 80 }).toLowerCase(); if (!RX_EMAIL.test(e)) fail(422, 'invalid_email', 'Enter a valid email address.', { fields: { email: 'Invalid' } }); return e; };
const vFirst = (v) => { const s = text(v, 'first', { max: 30, names: true }); if (!RX_NAME.test(s)) vErr('first', 'Invalid name'); return s; };
const vLast = (v) => { const s = text(v, 'last', { max: 30, names: true }).replace(/\s+/g, ' '); if (!s.split(' ').every((w) => RX_NAME.test(w))) vErr('last', 'Invalid name'); return s; };
const vUsername = (v, field = 'user') => {
  let s = typeof v === 'string' ? v.trim().toLowerCase().replace(/^@/, '') : '';
  if (!RX_USER.test(s) || /^\d+$/.test(s) || RESERVED.has(s)) fail(422, 'invalid_username', 'That username is not allowed.', { fields: { [field]: 'Invalid' } });
  return s;
};
function ageOf(dob) {
  const [y, m, d] = dob.split('-').map(Number), t = new Date();
  let a = t.getUTCFullYear() - y;
  if (t.getUTCMonth() + 1 < m || (t.getUTCMonth() + 1 === m && t.getUTCDate() < d)) a--;
  return a;
}
function vDob(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) vErr('dob', 'Invalid date');
  const [y, m, d] = v.split('-').map(Number), dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d || y < 1900 || dt > new Date()) vErr('dob', 'Invalid date');
  if (ageOf(v) < 13) fail(422, 'underage', 'You must be at least 13 to use Pinkgrey.', { fields: { dob: 'Too young' } });
  return v;
}
function vCountry(c, region) {
  if (typeof c !== 'string' || !COUNTRIES.has(c)) vErr('country', 'Invalid country');
  const r = region === undefined || region === null ? '' : text(region, 'region', { min: 0, max: 60 });
  return [c, r];
}
const vLang = (l) => { if (typeof l !== 'string' || !/^\d{1,2}$/.test(l) || +l > 46) vErr('lang', 'Invalid language'); return l; };
function normPw(pw, field = 'password') { if (typeof pw !== 'string') vErr(field, 'Required'); return pw.normalize('NFKC'); }
function pwPolicy(pw, email, username) {
  const weak = (why) => fail(422, 'weak_password', 'Choose a stronger password.', { reason: why, fields: { password: why } });
  if (pw.length < 8 || pw.length > 64) weak('Use 8 to 64 characters');
  if (!/\p{L}/u.test(pw) || !/\d/.test(pw)) weak('Use at least one letter and one number');
  const low = pw.toLowerCase();
  if (COMMON.has(low)) weak('That password is too common');
  const local = (email || '').split('@')[0].toLowerCase();
  if (local.length >= 4 && low.includes(local)) weak('Password must not contain your email');
  if (username && username.length >= 3 && low.includes(username)) weak('Password must not contain your username');
}

/* --------------------------------- DATABASE ---------------------------------- */
let U, S, C, MSG, MED, UP, ST, SC, FR, BL, RP, RM, SCH;
async function initDb() {
  const client = new MongoClient(CONFIG.MONGO.uri, { maxPoolSize: 20, serverSelectionTimeoutMS: 15000 });
  await client.connect();
  const db = client.db(CONFIG.MONGO.db), p = CONFIG.MONGO.prefix, col = (n) => db.collection(p + n);
  U = col('users'); S = col('sessions'); C = col('chats'); MSG = col('messages'); MED = col('media'); UP = col('uploads');
  ST = col('stories'); SC = col('story_comments'); FR = col('friendships'); BL = col('blocks'); RP = col('reports'); RM = col('reminders'); SCH = col('scheduled');
  await Promise.all([
    U.createIndex({ user: 1 }, { unique: true }), U.createIndex({ email: 1 }, { unique: true }), U.createIndex({ nameLower: 1 }), U.createIndex({ status: 1 }),
    S.createIndex({ uid: 1 }), S.createIndex({ expires: 1 }, { expireAfterSeconds: 0 }),
    C.createIndex({ 'members.uid': 1 }), C.createIndex({ dmKey: 1 }, { unique: true, partialFilterExpression: { dmKey: { $type: 'string' } } }),
    C.createIndex({ inviteToken: 1 }, { unique: true, partialFilterExpression: { inviteToken: { $type: 'string' } } }), C.createIndex({ kind: 1, discoverable: 1, nameLower: 1 }),
    MSG.createIndex({ chatId: 1, ts: -1, _id: -1 }), MSG.createIndex({ chatId: 1, upd: 1 }), MSG.createIndex({ senderId: 1, clientId: 1 }, { unique: true }), MSG.createIndex({ exp: 1 }, { partialFilterExpression: { exp: { $type: 'number' } } }),
    MSG.createIndex({ starredBy: 1 }), MSG.createIndex({ deleted: 1, ts: 1 }),
    MED.createIndex({ ownerId: 1 }), MED.createIndex({ chatId: 1 }), MED.createIndex({ attached: 1, created: 1 }),
    UP.createIndex({ created: 1 }, { expireAfterSeconds: 172800 }),
    ST.createIndex({ userId: 1, ts: -1 }), ST.createIndex({ expiresAt: 1 }), SC.createIndex({ storyId: 1, ts: 1 }), SC.createIndex({ userId: 1 }),
    FR.createIndex({ a: 1 }), FR.createIndex({ b: 1 }), BL.createIndex({ blocker: 1 }), BL.createIndex({ blocked: 1 }),
    RM.createIndex({ status: 1, at: 1 }), RM.createIndex({ userId: 1 }), SCH.createIndex({ status: 1, at: 1 }), SCH.createIndex({ userId: 1 }), RP.createIndex({ reporter: 1 }),
  ]);
}

/* --------------------------------- FIREBASE ---------------------------------- */
// Firebase is used ONLY to create accounts / verify passwords / reset / delete credentials.
class FbError extends Error { constructor(code, status) { super(code); this.fbCode = code; this.status = status; } }
async function fb(endpoint, payload) {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/' + endpoint + '?key=' + CONFIG.FIREBASE.apiKey, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Referer: 'https://' + CONFIG.FIREBASE.authDomain + '/', Origin: 'https://' + CONFIG.FIREBASE.authDomain },
    body: JSON.stringify(payload),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new FbError((j.error && j.error.message) || 'UNKNOWN', r.status);
  return j;
}
function mapFb(e) {
  if (e instanceof HttpError) return e;
  const m = String((e && e.fbCode) || '');
  if (m.startsWith('EMAIL_EXISTS')) return new HttpError(409, 'email_taken', 'That email is already registered.');
  if (m.startsWith('WEAK_PASSWORD')) return new HttpError(422, 'weak_password', 'Choose a stronger password.');
  if (m.startsWith('INVALID_EMAIL')) return new HttpError(422, 'invalid_email', 'Enter a valid email address.');
  if (m.startsWith('TOO_MANY_ATTEMPTS')) return new HttpError(429, 'locked', 'Too many attempts.', { retry: 60 });
  if (m.startsWith('USER_DISABLED')) return new HttpError(403, 'account_disabled', 'This account has been disabled.');
  if (/^(EMAIL_NOT_FOUND|INVALID_PASSWORD|INVALID_LOGIN_CREDENTIALS)/.test(m)) return new HttpError(401, 'invalid_credentials', 'Incorrect email or password.');
  if (m.startsWith('INVALID_OOB_CODE')) return new HttpError(404, 'not_found', 'This reset link is not valid.');
  if (m.startsWith('EXPIRED_OOB_CODE')) return new HttpError(410, 'gone', 'This reset link has expired.');
  if (m.startsWith('CREDENTIAL_TOO_OLD')) return new HttpError(403, 'reauth_required', 'Please confirm your password.');
  logErr('firebase', m);
  return new HttpError(503, 'unavailable', 'Sign-in service is unavailable. Try again shortly.');
}
const fbDelete = (idToken) => fb('accounts:delete', { idToken });

/* ---------------------------------- CLOUDINARY ------------------------------- */
const rtOf = (kind) => (kind === 'image' ? 'image' : kind === 'doc' ? 'raw' : 'video'); // audio + video live under "video"
async function destroyAssets(list) {
  const g = {};
  for (const a of list) if (a && a.publicId) (g[a.resourceType || 'image'] = g[a.resourceType || 'image'] || []).push(a.publicId);
  for (const [rt, ids] of Object.entries(g)) {
    for (let i = 0; i < ids.length; i += 100) {
      try { await cloudinary.api.delete_resources(ids.slice(i, i + 100), { resource_type: rt, invalidate: true }); } catch (e) { logErr('cloudinary delete', e); }
    }
  }
}
async function destroyByTag(tag) {
  for (const rt of ['image', 'video', 'raw']) {
    for (let i = 0; i < 20; i++) {
      try {
        const r = await cloudinary.api.delete_resources_by_tag(tag, { resource_type: rt, invalidate: true });
        if (!r || !r.partial) break;
      } catch (e) { logErr('cloudinary tag delete', e); break; }
    }
  }
}
const ctxEsc = (s) => String(s).replace(/([\\=|])/g, '\\$1');

/* ---------------------------------- REALTIME --------------------------------- */
const sockets = new Map(); // uid -> Set<ws>
function emit(uids, t, d) {
  const f = JSON.stringify({ t, id: rid('ev'), ts: now(), d });
  for (const u of uids) { const s = sockets.get(u); if (s) for (const w of s) if (w.readyState === 1) w.send(f); }
}

/* ------------------------------------ APP ------------------------------------ */
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const sameHost = (req) => { try { return new URL(req.headers.origin).host === req.headers.host; } catch { return false; } };
const originAllowed = (o) => {
  if (!o) return true;
  if (o === 'null') return true; // page opened from a local file
  if (CONFIG.ALLOWED_ORIGINS.includes(o)) return true;
  try { const u = new URL(o); if (['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return true; } catch { /* ignore */ }
  return false;
};
const originOk = (req) => originAllowed(req.headers.origin) || sameHost(req);
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  const o = req.headers.origin;
  if (o) {
    if (!originOk(req)) return req.method === 'OPTIONS' ? res.sendStatus(403) : next(new HttpError(403, 'csrf_failed', 'Origin not allowed.'));
    res.set({ 'Access-Control-Allow-Origin': o, 'Access-Control-Allow-Credentials': 'true', Vary: 'Origin', 'Access-Control-Allow-Headers': 'Content-Type, Accept, X-Requested-With, Authorization', 'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS', 'Access-Control-Max-Age': '600', 'Access-Control-Expose-Headers': 'Retry-After' });
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  if (!['GET', 'HEAD'].includes(req.method)) {
    if (req.headers['x-requested-with'] !== 'pinkgrey') return next(new HttpError(403, 'csrf_failed', 'Request blocked.'));
    const isAvatar = req.path === '/api/v1/me/avatar' && req.method === 'POST';
    const hasBody = +req.headers['content-length'] > 0;
    if (hasBody && !isAvatar && !(req.headers['content-type'] || '').includes('application/json')) return next(new HttpError(415, 'unsupported_media_type', 'Send JSON.'));
  }
  next();
});
app.use(express.json({ limit: '64kb', strict: true }));
app.use((req, res, next) => { const r = hit('global:' + req.ip, 600, 60e3); if (!r.ok) { res.set('Retry-After', r.retry); return next(new HttpError(429, 'http_429', 'Too many requests.', { retry: r.retry })); } next(); });

app.get('/', (req, res) => res.json({ name: 'Pinkgrey Chat API', ok: true, version: CONFIG.VERSION }));
app.get('/health', (req, res) => res.json({ ok: true }));
const api = express.Router();
app.use('/api/v1', api);
api.get('/health', (req, res) => res.json({ ok: true }));

/* ------------------------------ SESSIONS / AUTH ------------------------------ */
const SESSION_IDLE = 30 * 86400e3, SESSION_MAX = 90 * 86400e3;
async function createSession(req, uid) {
  const token = crypto.randomBytes(32).toString('base64url'), t = now();
  await S.insertOne({ _id: sha(token), uid, created: t, lastSeen: t, expires: new Date(t + SESSION_IDLE), ua: String(req.headers['user-agent'] || '').slice(0, 160), ip: sha(req.ip).slice(0, 12), unlocks: {} });
  return token;
}
function setCookie(req, res, token, maxAge) {
  const cross = req.headers.origin && !sameHost(req), sec = req.secure;
  res.append('Set-Cookie', ['pg_session=' + token, 'HttpOnly', 'Path=/', 'Max-Age=' + maxAge, sec ? 'Secure' : '', cross && sec ? 'SameSite=None' : 'SameSite=Lax'].filter(Boolean).join('; '));
}
function getToken(req) {
  const a = req.headers.authorization;
  if (a && a.startsWith('Bearer ')) return a.slice(7).trim();
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)pg_session=([^;]+)/);
  return m ? m[1] : null;
}
async function sessionFromToken(t) {
  if (!t || t.length > 200) return null;
  const s = await S.findOne({ _id: sha(t) });
  if (!s || s.expires < new Date() || now() - s.created > SESSION_MAX) return null;
  const u = await U.findOne({ _id: s.uid });
  if (!u || u.status !== 'active') return null;
  if (now() - s.lastSeen > 300e3) S.updateOne({ _id: s._id }, { $set: { lastSeen: now(), expires: new Date(Math.min(now() + SESSION_IDLE, s.created + SESSION_MAX)) } }).catch(() => {});
  return { s, u };
}
const auth = wrap(async (req, res, next) => {
  const r = await sessionFromToken(getToken(req));
  if (!r) fail(401, 'unauthenticated', 'Please sign in.');
  req.user = r.u; req.session = r.s; next();
});
const fullName = (u) => (u ? (u.first + ' ' + u.last).trim() : 'Deleted user');
const userOut = (u) => ({ id: u._id, email: u.email, first: u.first, last: u.last, user: u.user, dob: u.dob, dobVis: u.dobVis, country: u.country, region: u.region || '', lang: u.lang, about: u.about || '', created: u.created, avatar: u.avatar || null });

api.post('/auth/register', rl('reg', 5, 3600e3), wrap(async (req, res) => {
  const b = strictBody(req, ['email', 'password', 'first', 'last', 'user', 'dob', 'country', 'region', 'lang', 'agreed']);
  const email = vEmail(b.email), first = vFirst(b.first), last = vLast(b.last), user = vUsername(b.user), dob = vDob(b.dob);
  const [country, region] = vCountry(b.country, b.region), lang = vLang(b.lang);
  if (b.agreed !== true) vErr('agreed', 'You must agree to the terms');
  const pw = normPw(b.password); pwPolicy(pw, email, user);
  if (await U.findOne({ user }, { projection: { _id: 1 } })) fail(409, 'username_taken', 'That username is taken.');
  let f;
  try { f = await fb('accounts:signUp', { email, password: pw, returnSecureToken: true }); } catch (e) { throw mapFb(e); }
  const t = now();
  const doc = { _id: f.localId, email, first, last, nameLower: (first + ' ' + last).toLowerCase(), user, dob, dobVis: ageOf(dob) < 18 ? 'friends' : 'all', country, region, lang, about: '', avatar: null, avatarPid: null, created: t, status: 'active',
    settings: { theme: 'system', wallpaper: 'default', chatColor: 0, notifSound: true, lowData: false, quietHours: { on: false, start: '22:00', end: '07:00' }, timezone: 'UTC' },
    consent: { at: t, ip: sha(req.ip).slice(0, 12), ua: String(req.headers['user-agent'] || '').slice(0, 160) } };
  try { await U.insertOne(doc); } catch (e) {
    await fbDelete(f.idToken).catch(() => {}); // roll back so the email is not left half-registered
    if (e.code === 11000) fail(409, /email/.test(e.message) ? 'email_taken' : 'username_taken', 'That username or email is taken.');
    throw e;
  }
  const token = await createSession(req, doc._id); setCookie(req, res, token, SESSION_IDLE / 1000);
  res.status(201).json({ ...userOut(doc), token });
}));

api.post('/auth/login', rl('login', 10, 60e3), wrap(async (req, res) => {
  const b = strictBody(req, ['email', 'password']);
  const email = typeof b.email === 'string' ? b.email.trim().toLowerCase().slice(0, 80) : '';
  if (!email || typeof b.password !== 'string' || !b.password || b.password.length > 200) fail(401, 'invalid_credentials', 'Incorrect email or password.');
  const keys = ['e:' + sha(email), 'i:' + req.ip]; throttleCheck(keys);
  let f;
  try { f = await fb('accounts:signInWithPassword', { email, password: normPw(b.password), returnSecureToken: true }); } catch (e) { const m = mapFb(e); if (m.code === 'invalid_credentials') throttleFail(keys); throw m; }
  const u = await U.findOne({ _id: f.localId });
  if (!u) { throttleFail(keys); fail(401, 'invalid_credentials', 'Incorrect email or password.'); }
  if (u.status !== 'active') fail(403, 'account_disabled', 'This account is not available.');
  throttleOk(keys);
  const token = await createSession(req, u._id); setCookie(req, res, token, SESSION_IDLE / 1000);
  res.json({ ...userOut(u), token });
}));

api.post('/auth/logout', wrap(async (req, res) => {
  const t = getToken(req); if (t) await S.deleteOne({ _id: sha(t) }).catch(() => {});
  setCookie(req, res, '', 0); res.json({});
}));

api.post('/auth/username-available', rl('uname', 30, 60e3), wrap(async (req, res) => {
  const b = strictBody(req, ['username']);
  let name; try { name = vUsername(b.username, 'username'); } catch { return res.json({ free: false }); }
  res.json({ free: !(await U.findOne({ user: name }, { projection: { _id: 1 } })) });
}));

// Password recovery goes through the MAILBOX (Firebase emails the reset link). Date of birth is never used.
api.post('/auth/forgot', rl('forgot', 10, 3600e3), wrap(async (req, res) => {
  const b = strictBody(req, ['email', 'dob']);
  const email = vEmail(b.email);
  const r = hit('forgot-mail:' + sha(email), 5, 3600e3);
  if (r.ok) await fb('accounts:sendOobCode', { requestType: 'PASSWORD_RESET', email }).catch((e) => { if (!/EMAIL_NOT_FOUND/.test(e.fbCode || '')) logErr('forgot', e.fbCode || e); });
  res.status(202).json({});
}));
api.post('/auth/reset', rl('reset', 10, 3600e3), wrap(async (req, res) => {
  const b = strictBody(req, ['ticket', 'password']);
  const code = text(b.ticket, 'ticket', { max: 500 }), pw = normPw(b.password);
  let info; try { info = await fb('accounts:resetPassword', { oobCode: code }); } catch (e) { throw mapFb(e); }
  const u = await U.findOne({ email: String(info.email || '').toLowerCase() });
  pwPolicy(pw, info.email, u && u.user);
  try { await fb('accounts:resetPassword', { oobCode: code, newPassword: pw }); } catch (e) { throw mapFb(e); }
  if (u) await S.deleteMany({ uid: u._id });
  res.json({});
}));

api.post('/auth/change-password', auth, rl('chpw', 10, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['current', 'password']);
  const pw = normPw(b.password); pwPolicy(pw, req.user.email, req.user.user);
  let f; try { f = await fb('accounts:signInWithPassword', { email: req.user.email, password: normPw(b.current, 'current'), returnSecureToken: true }); } catch (e) { throw mapFb(e); }
  try { await fb('accounts:update', { idToken: f.idToken, password: pw, returnSecureToken: false }); } catch (e) { throw mapFb(e); }
  await S.deleteMany({ uid: req.user._id, _id: { $ne: req.session._id } });
  res.json({});
}));
api.get('/auth/sessions', auth, wrap(async (req, res) => {
  const l = await S.find({ uid: req.user._id }).sort({ lastSeen: -1 }).toArray();
  res.json({ items: l.map((s) => ({ id: s._id.slice(0, 16), device: s.ua, ip: null, city: null, lastSeen: s.lastSeen, current: s._id === req.session._id })) });
}));
api.delete('/auth/sessions/:id', auth, wrap(async (req, res) => {
  const l = await S.find({ uid: req.user._id }).toArray(); const s = l.find((x) => x._id.slice(0, 16) === req.params.id);
  if (!s) fail(404, 'not_found', 'Session not found.'); await S.deleteOne({ _id: s._id }); res.json({});
}));
api.post('/auth/logout-all', auth, wrap(async (req, res) => { await S.deleteMany({ uid: req.user._id, _id: { $ne: req.session._id } }); res.json({}); }));

/* ----------------------------------- /me ------------------------------------- */
api.get('/me', wrap(async (req, res) => {
  const r = await sessionFromToken(getToken(req));
  if (!r) fail(401, 'unauthenticated', 'Please sign in.');
  res.json(userOut(r.u));
}));
api.patch('/me', auth, rl('patchme', 20, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['first', 'last', 'user', 'dob', 'about', 'country', 'region', 'dobVis', 'lang']);
  const u = req.user, set = {};
  if ('first' in b) set.first = vFirst(b.first);
  if ('last' in b) set.last = vLast(b.last);
  if ('user' in b) {
    const nu = vUsername(b.user);
    if (nu !== u.user) {
      if (u.usernameChangedAt && now() - u.usernameChangedAt < 14 * 86400e3) fail(429, 'http_429', 'You can change your username once every 14 days.', { retry: 3600 });
      if (await U.findOne({ user: nu }, { projection: { _id: 1 } })) fail(409, 'username_taken', 'That username is taken.');
      set.user = nu; set.usernameChangedAt = now();
    }
  }
  if ('dob' in b) set.dob = vDob(b.dob);
  if ('about' in b) set.about = optText(b.about, 'about', 60);
  if ('country' in b) { const [c, r] = vCountry(b.country, b.region); set.country = c; set.region = r; } else if ('region' in b) set.region = vCountry(u.country, b.region)[1];
  if ('dobVis' in b) { if (!['all', 'friends', 'me'].includes(b.dobVis)) vErr('dobVis', 'Invalid'); set.dobVis = b.dobVis; }
  if ('lang' in b) set.lang = vLang(b.lang);
  const dob = set.dob || u.dob, vis = set.dobVis || u.dobVis;
  if (ageOf(dob) < 18 && vis === 'all') set.dobVis = 'friends';
  if (set.first || set.last) set.nameLower = ((set.first || u.first) + ' ' + (set.last || u.last)).toLowerCase();
  let out = { ...u, ...set };
  if (Object.keys(set).length) {
    try { await U.updateOne({ _id: u._id }, { $set: set }); } catch (e) { if (e.code === 11000) fail(409, 'username_taken', 'That username is taken.'); throw e; }
  }
  res.json(userOut(out));
}));

/* avatar: bytes go straight to Cloudinary (resized 256x256 JPEG, metadata stripped) */
function sniffImage(buf) {
  if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length > 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length > 12 && buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP') return 'webp';
  return null;
}
api.post('/me/avatar', auth, rl('avatar', 10, 3600e3, 'user'), express.raw({ type: () => true, limit: '512kb' }), wrap(async (req, res) => {
  const buf = req.body;
  if (!Buffer.isBuffer(buf) || !buf.length) fail(422, 'file_rejected', 'No image received.');
  if (!sniffImage(buf)) fail(422, 'file_rejected', 'Use a JPEG, PNG or WebP image.');
  const uid = req.user._id;
  const r = await new Promise((ok, no) => cloudinary.uploader.upload_stream({ public_id: 'pinkgrey/avatars/' + uid, overwrite: true, invalidate: true, resource_type: 'image', tags: ['pinkgrey', 'avatar', 'uid_' + uid], transformation: [{ width: 256, height: 256, crop: 'fill', gravity: 'face' }], format: 'jpg' }, (e, x) => (e ? no(e) : ok(x))).end(buf));
  await U.updateOne({ _id: uid }, { $set: { avatar: r.secure_url, avatarPid: r.public_id } });
  res.json({ avatar: r.secure_url });
}));
api.delete('/me/avatar', auth, wrap(async (req, res) => {
  if (req.user.avatarPid) await destroyAssets([{ publicId: req.user.avatarPid, resourceType: 'image' }]);
  await U.updateOne({ _id: req.user._id }, { $set: { avatar: null, avatarPid: null } }); res.json({ avatar: null });
}));

/* ----------------------------- ACCOUNT DELETION ------------------------------ */
api.delete('/me', auth, rl('delme', 3, 86400e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['password']);
  if (typeof b.password !== 'string' || !b.password) fail(403, 'reauth_required', 'Enter your password to delete your account.');
  let f; try { f = await fb('accounts:signInWithPassword', { email: req.user.email, password: normPw(b.password), returnSecureToken: true }); } catch (e) { throw mapFb(e); }
  try { await fbDelete(f.idToken); } catch (e) { if (!/USER_NOT_FOUND/.test(e.fbCode || '')) throw mapFb(e); }
  const uid = req.user._id;
  await U.updateOne({ _id: uid }, { $set: { status: 'deleted', deletedAt: now() } });
  await S.deleteMany({ uid }); setCookie(req, res, '', 0);
  for (const w of sockets.get(uid) || []) w.close(4401, 'deleted');
  res.json({});
  wipeUser(uid).catch((e) => logErr('wipe', e)); // runs in the background; a sweeper retries until it fully succeeds
}));

/* ===================== USERS, FRIENDS, BLOCKS, REPORTS ===================== */
const pairKey = (a, b) => [a, b].sort().join(':');
async function friendSet(me, ids) {
  if (!ids.length) return new Set();
  const l = await FR.find({ _id: { $in: ids.map((i) => pairKey(me, i)) } }).toArray();
  return new Set(l.map((f) => (f.a === me ? f.b : f.a)));
}
const isFriend = async (a, b) => !!(await FR.findOne({ _id: pairKey(a, b) }));
const blockedEither = async (a, b) => !!(await BL.findOne({ _id: { $in: [a + ':' + b, b + ':' + a] } }));
async function blockedSet(me) {
  const l = await BL.find({ $or: [{ blocker: me }, { blocked: me }] }).toArray();
  return new Set(l.map((x) => (x.blocker === me ? x.blocked : x.blocker)));
}
function pub(u, me, friend, blocked) {
  const self = u._id === me; let dob = null, dobHidden = null;
  if (self || u.dobVis === 'all' || (u.dobVis === 'friends' && friend)) dob = u.dob; else dobHidden = u.dobVis;
  let online = null;
  if (friend) online = sockets.has(u._id) ? 'online' : u.lastSeenAt && now() - u.lastSeenAt < 86400e3 ? 'recent' : null;
  return { id: u._id, first: u.first, last: u.last, user: u.user, about: u.about || '', country: u.country, region: u.region || '', avatar: u.avatar || null, dob, dobHidden, friend: !!friend, blocked: !!blocked, online };
}
const isMinor = (u) => ageOf(u.dob) < 18;

api.get('/users/search', auth, rl('usearch', 30, 60e3, 'user'), wrap(async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase().replace(/^@/, '').slice(0, 60);
  if (q.length < 2) return res.json({ items: [], nextCursor: null });
  const me = req.user._id, bl = [...(await blockedSet(me))], rx = new RegExp('^' + esc(q));
  const l = await U.find({ status: 'active', _id: { $nin: [me, ...bl] }, $or: [{ user: rx }, { nameLower: rx }, { nameLower: new RegExp('\\s' + esc(q)) }] }).limit(Math.min(+req.query.limit || 20, 20)).toArray();
  const fs = await friendSet(me, l.map((u) => u._id));
  res.json({ items: l.map((u) => pub(u, me, fs.has(u._id))), nextCursor: null });
}));
api.get('/users/suggestions', auth, wrap(async (req, res) => {
  const me = req.user._id, bl = [...(await blockedSet(me))];
  const chats = await C.find({ kind: 'dm', 'members.uid': me }, { projection: { members: 1 } }).toArray();
  const have = chats.flatMap((c) => c.members.map((m) => m.uid));
  const cutoff = new Date(Date.UTC(new Date().getUTCFullYear() - 18, new Date().getUTCMonth(), new Date().getUTCDate())).toISOString().slice(0, 10);
  const age = isMinor(req.user) ? { dob: { $gt: cutoff } } : { dob: { $lte: cutoff } };
  const l = await U.find({ status: 'active', _id: { $nin: [me, ...bl, ...have] }, ...age }).sort({ country: req.user.country === 'NG' ? -1 : 1, created: -1 }).limit(Math.min(+req.query.limit || 20, 50)).toArray();
  l.sort((a, b) => (b.country === req.user.country) - (a.country === req.user.country));
  res.json({ items: l.map((u) => ({ id: u._id, first: u.first, last: u.last, user: u.user, about: u.about || '', country: u.country, avatar: u.avatar || null })) });
}));
api.get('/users/:id', auth, wrap(async (req, res) => {
  const me = req.user._id, u = await U.findOne({ _id: req.params.id });
  if (!u || u.status !== 'active' || (u._id !== me && (await BL.findOne({ _id: u._id + ':' + me })))) fail(404, 'not_found', 'User not found.');
  res.json(pub(u, me, await isFriend(me, u._id), !!(await BL.findOne({ _id: me + ':' + u._id }))));
}));
api.delete('/friends/:userId', auth, wrap(async (req, res) => {
  const me = req.user._id, o = req.params.userId;
  await FR.deleteOne({ _id: pairKey(me, o) });
  await C.updateOne({ dmKey: pairKey(me, o) }, { $set: { 'members.$[m].hidden': true } }, { arrayFilters: [{ 'm.uid': me }] });
  res.json({});
}));
api.post('/users/:id/block', auth, wrap(async (req, res) => {
  const me = req.user._id, o = req.params.id; if (o === me) fail(422, 'validation_error', 'You cannot block yourself.');
  if (!(await U.findOne({ _id: o, status: 'active' }, { projection: { _id: 1 } }))) fail(404, 'not_found', 'User not found.');
  await BL.updateOne({ _id: me + ':' + o }, { $setOnInsert: { blocker: me, blocked: o, created: now() } }, { upsert: true }); res.json({});
}));
api.delete('/users/:id/block', auth, wrap(async (req, res) => { await BL.deleteOne({ _id: req.user._id + ':' + req.params.id }); res.json({}); }));
api.get('/me/blocked', auth, wrap(async (req, res) => {
  const l = await BL.find({ blocker: req.user._id }).toArray(); const us = await U.find({ _id: { $in: l.map((x) => x.blocked) } }).toArray();
  res.json({ items: us.map((u) => pub(u, req.user._id, false, true)) });
}));
api.post('/users/:id/report', auth, rl('report', 10, 86400e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['reason', 'details', 'messageIds']);
  if (!['spam', 'abuse', 'impersonation', 'underage', 'other'].includes(b.reason)) vErr('reason', 'Invalid');
  const details = optText(b.details, 'details', 500); let snap = [];
  if (Array.isArray(b.messageIds) && b.messageIds.length) {
    const ms = await MSG.find({ _id: { $in: b.messageIds.slice(0, 20).map(String) }, senderId: req.params.id }).toArray();
    const chats = await C.find({ _id: { $in: ms.map((m) => m.chatId) }, 'members.uid': req.user._id }, { projection: { _id: 1 } }).toArray(); const ok = new Set(chats.map((c) => c._id));
    snap = ms.filter((m) => ok.has(m.chatId)).map((m) => ({ id: m._id, ts: m.ts, text: m.text || null }));
  }
  await RP.insertOne({ _id: rid('rep'), reporter: req.user._id, targetType: 'user', targetId: req.params.id, reason: b.reason, details, snapshot: snap, status: 'open', created: now() });
  res.status(201).json({});
}));

/* ============================= CHATS & CHAT LOCK ============================= */
const live = (c) => c.members.filter((m) => !m.left);
const memOf = (c, uid) => c.members.find((m) => m.uid === uid && !m.left);
const isAdmin = (m) => !!m && (m.role === 'owner' || m.role === 'admin');
const newMember = (uid, role) => ({ uid, role: role || 'member', title: '', joined: now(), left: false, muted: false, pinned: false, locked: false, theme: null, lastRead: 0, manualUnread: false, clearedBefore: 0, hidden: false });
const slug = (n) => (String(n).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 30) || 'group');
const inviteLink = (c) => CONFIG.APP_URL.replace(/\/$/, '') + '/g/' + slug(c.name) + '-' + c.inviteToken;
function assertUnlocked(req, chat, mem) {
  if (!mem.locked) return;
  const u = req.session.unlocks && req.session.unlocks[chat._id];
  if (!(u > now())) fail(423, 'chat_locked', 'This chat is locked.', { retry: 0 });
  S.updateOne({ _id: req.session._id }, { $set: { ['unlocks.' + chat._id]: now() + 900e3 } }).catch(() => {});
}
async function getChat(req, id, unlocked = true) {
  const chat = await C.findOne({ _id: String(id) }), mem = chat && memOf(chat, req.user._id);
  if (!chat || !mem) fail(403, 'not_a_member', 'You are not a member of this chat.');
  if (unlocked) assertUnlocked(req, chat, mem);
  return { chat, mem };
}
const visConds = (chatId, me, cb) => [{ chatId }, { ts: { $gt: cb || 0 } }, { $or: [{ exp: null }, { exp: { $gt: now() } }] }];

function groupOut(chat, me) {
  const m = memOf(chat, me), roles = {};
  live(chat).forEach((x) => { if (x.role === 'admin') roles[x.uid] = x.title || 'Admin'; });
  return { name: chat.name, desc: chat.desc || '', photo: chat.photo || null, sendPolicy: chat.sendPolicy, addPolicy: chat.addPolicy, membersVisible: chat.membersVisible, ownerId: chat.ownerId, members: live(chat).length, roles, topics: chat.topics || ['General'], link: m ? inviteLink(chat) : null, createdAt: chat.createdAt, myRole: m ? m.role : null, myTitle: m ? (m.role === 'owner' ? 'Group Owner' : m.title || '') : '' };
}
async function chatOut(chat, req) {
  const me = req.user._id, mem = memOf(chat, me), cb = mem.clearedBefore || 0;
  const locked = !!mem.locked && !(req.session.unlocks && req.session.unlocks[chat._id] > now());
  let last = null;
  if (!locked) { const lm = await MSG.find({ $and: visConds(chat._id, me, cb) }).sort({ ts: -1, _id: -1 }).limit(1).toArray(); if (lm[0]) last = (await hydrate(lm, me, chat))[0]; }
  let unread = await MSG.countDocuments({ $and: [...visConds(chat._id, me, Math.max(cb, mem.lastRead || 0)), { senderId: { $ne: me } }, { deleted: { $ne: true } }, { hiddenFor: { $ne: me } }] });
  if (mem.manualUnread) unread = Math.max(1, unread);
  const o = { id: chat._id, kind: chat.kind, lastMessage: last, unread, pinned: !!mem.pinned, muted: !!mem.muted, locked: !!mem.locked, theme: mem.theme == null ? null : mem.theme, disappearingMs: chat.disappearingMs || 0, pinnedMessageId: chat.pinnedMessageId || null, createdAt: chat.createdAt };
  if (chat.kind === 'dm') {
    const other = live(chat).find((m) => m.uid !== me), pu = other && (await U.findOne({ _id: other.uid }));
    o.name = fullName(pu); o.peer = pu ? pub(pu, me, await isFriend(me, pu._id), !!(await BL.findOne({ _id: me + ':' + pu._id }))) : null;
  } else { o.name = chat.name; o.group = groupOut(chat, me); }
  return o;
}
// Batched version of chatOut for the chat list: peers, friendships, blocks, senders and media are each loaded ONCE for all chats.
async function chatsOut(list, req) {
  const me = req.user._id, unl = (req.session && req.session.unlocks) || {}, peerIds = [];
  list.forEach((c) => { if (c.kind === 'dm') { const o = live(c).find((m) => m.uid !== me); if (o) peerIds.push(o.uid); } });
  const [pus, frs, bls] = await Promise.all([
    peerIds.length ? U.find({ _id: { $in: peerIds } }).toArray() : [],
    peerIds.length ? FR.find({ _id: { $in: peerIds.map((p) => pairKey(me, p)) } }).toArray() : [],
    peerIds.length ? BL.find({ _id: { $in: peerIds.map((p) => me + ':' + p) } }).toArray() : [],
  ]);
  const pm = new Map(pus.map((u) => [u._id, u])), fs = new Set(frs.map((f) => f._id)), bs = new Set(bls.map((b) => b._id));
  const per = await Promise.all(list.map(async (chat) => {
    const mem = memOf(chat, me), cb = mem.clearedBefore || 0, locked = !!mem.locked && !(unl[chat._id] > now());
    const [lm, uc] = await Promise.all([
      locked ? [] : MSG.find({ $and: visConds(chat._id, me, cb) }).sort({ ts: -1, _id: -1 }).limit(1).toArray(),
      MSG.countDocuments({ $and: [...visConds(chat._id, me, Math.max(cb, mem.lastRead || 0)), { senderId: { $ne: me } }, { deleted: { $ne: true } }, { hiddenFor: { $ne: me } }] }, { limit: 999 }),
    ]);
    return { chat, mem, lm: lm[0] || null, uc };
  }));
  const msgs = per.map((x) => x.lm).filter(Boolean), uids = new Set(msgs.map((m) => m.senderId));
  msgs.forEach((m) => m.todo && m.todo.items.forEach((i) => i.doneBy && uids.add(i.doneBy)));
  const mids = [...new Set(msgs.flatMap((m) => (m.deleted ? [] : mediaIdsOf(m))))];
  const [us, ms] = await Promise.all([
    uids.size ? U.find({ _id: { $in: [...uids] } }, { projection: { first: 1, last: 1 } }).toArray() : [],
    mids.length ? MED.find({ _id: { $in: mids } }).toArray() : [],
  ]);
  const nm = new Map(us.map((u) => [u._id, fullName(u)])), mm = new Map(ms.map((x) => [x._id, x]));
  return per.map(({ chat, mem, lm, uc }) => {
    const unread = mem.manualUnread ? Math.max(1, uc) : uc;
    const o = { id: chat._id, kind: chat.kind, lastMessage: lm ? msgOut(lm, me, nm, mm, chat) : null, unread, pinned: !!mem.pinned, muted: !!mem.muted, locked: !!mem.locked, theme: mem.theme == null ? null : mem.theme, disappearingMs: chat.disappearingMs || 0, pinnedMessageId: chat.pinnedMessageId || null, createdAt: chat.createdAt };
    if (chat.kind === 'dm') {
      const other = live(chat).find((m) => m.uid !== me), pu = other && pm.get(other.uid);
      o.name = fullName(pu); o.peer = pu ? pub(pu, me, fs.has(pairKey(me, pu._id)), bs.has(me + ':' + pu._id)) : null;
    } else { o.name = chat.name; o.group = groupOut(chat, me); }
    return o;
  });
}
api.get('/chats', auth, wrap(async (req, res) => {
  const me = req.user._id;
  const l = await C.find({ members: { $elemMatch: { uid: me, left: { $ne: true } } } }).toArray();
  const vis = l.filter((c) => { const m = memOf(c, me); return c.kind === 'group' || (!m.hidden && c.lastMessageAt); });
  // order first (pinned, then most recent activity), then build output for ONE page only
  const rank = (c) => c.lastMessageAt || c.createdAt || 0, pinned = (c) => (memOf(c, me).pinned ? 1 : 0);
  vis.sort((a, b) => (pinned(b) - pinned(a)) || (rank(b) - rank(a)));
  const limit = Math.min(Math.max(+req.query.limit || 30, 1), 100), off = Math.max(0, parseInt(req.query.cursor, 10) || 0);
  const page = vis.slice(off, off + limit), out = await chatsOut(page, req);
  res.json({ items: out, nextCursor: off + limit < vis.length ? String(off + limit) : null, total: vis.length, now: now() });
}));
api.post('/chats/read-all', auth, wrap(async (req, res) => {
  await C.updateMany({ 'members.uid': req.user._id }, { $set: { 'members.$[m].lastRead': now(), 'members.$[m].manualUnread': false } }, { arrayFilters: [{ 'm.uid': req.user._id }] }); res.json({});
}));
api.post('/chats/dm', auth, rl('dm', 60, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['userId']), me = req.user._id, o = String(b.userId || '');
  if (o === me) fail(422, 'validation_error', 'You cannot chat with yourself.');
  const ou = await U.findOne({ _id: o, status: 'active' }); if (!ou) fail(404, 'not_found', 'User not found.');
  if (await blockedEither(me, o)) fail(403, 'blocked', 'You can\'t message this person.');
  if (isMinor(ou) !== isMinor(req.user) && !(await isFriend(me, o))) fail(403, 'forbidden', 'You can\'t message this person.');
  const key = pairKey(me, o); let chat = await C.findOne({ dmKey: key });
  if (!chat) {
    chat = { _id: rid('cht'), kind: 'dm', dmKey: key, members: [newMember(me), newMember(o)], disappearingMs: 0, pinnedMessageId: null, createdAt: now(), lastMessageAt: null };
    try { await C.insertOne(chat); } catch (e) { if (e.code === 11000) chat = await C.findOne({ dmKey: key }); else throw e; }
  } else await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].hidden': false } }, { arrayFilters: [{ 'm.uid': me }] });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.get('/chats/:id', auth, wrap(async (req, res) => { const { chat } = await getChat(req, req.params.id, false); res.json(await chatOut(chat, req)); }));
api.put('/chats/:id/prefs', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['muted', 'pinned', 'theme']), { chat } = await getChat(req, req.params.id, false), me = req.user._id, set = {};
  if ('muted' in b) { if (typeof b.muted !== 'boolean') vErr('muted', 'Invalid'); set['members.$[m].muted'] = b.muted; }
  if ('theme' in b) { if (b.theme !== null && !isInt(b.theme, 0, 4)) vErr('theme', 'Invalid'); set['members.$[m].theme'] = b.theme; }
  if ('pinned' in b) {
    if (typeof b.pinned !== 'boolean') vErr('pinned', 'Invalid');
    if (b.pinned) { const n = await C.countDocuments({ members: { $elemMatch: { uid: me, pinned: true, left: { $ne: true } } } }); if (n >= 3 && !memOf(chat, me).pinned) fail(409, 'limit_reached', 'You can pin up to 3 chats.'); }
    set['members.$[m].pinned'] = b.pinned;
  }
  if (Object.keys(set).length) await C.updateOne({ _id: chat._id }, { $set: set }, { arrayFilters: [{ 'm.uid': me }] });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.post('/chats/:id/read', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['upTo']), { chat } = await getChat(req, req.params.id), me = req.user._id; let upTo = now();
  if (b.upTo) { const m = await MSG.findOne({ _id: String(b.upTo), chatId: chat._id }, { projection: { ts: 1 } }); if (m) upTo = m.ts; }
  await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].lastRead': upTo, 'members.$[m].manualUnread': false } }, { arrayFilters: [{ 'm.uid': me }] });
  const q = { chatId: chat._id, senderId: { $ne: me }, ts: { $lte: upTo }, readBy: { $ne: me } };
  if (chat.kind === 'dm') {
    const ids = (await MSG.find(q, { projection: { _id: 1, senderId: 1 } }).limit(200).toArray());
    if (ids.length) { await MSG.updateMany({ _id: { $in: ids.map((x) => x._id) } }, { $addToSet: { readBy: me, deliveredTo: me }, $set: { upd: now() } }); emit([...new Set(ids.map((x) => x.senderId))], 'message.status', { chatId: chat._id, messageIds: ids.map((x) => x._id), status: 'read' }); }
  } else await MSG.updateMany({ chatId: chat._id, senderId: { $ne: me }, ts: { $lte: upTo }, deliveredTo: { $ne: me } }, { $addToSet: { deliveredTo: me }, $set: { upd: now() } });
  res.json({ unread: 0 });
}));
api.post('/chats/:id/unread', auth, wrap(async (req, res) => {
  const { chat } = await getChat(req, req.params.id, false);
  await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].manualUnread': true } }, { arrayFilters: [{ 'm.uid': req.user._id }] }); res.json({ unread: 1 });
}));
api.post('/chats/:id/clear', auth, wrap(async (req, res) => {
  const { chat } = await getChat(req, req.params.id);
  await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].clearedBefore': now() } }, { arrayFilters: [{ 'm.uid': req.user._id }] }); res.json({});
}));
api.put('/chats/:id/disappearing', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['ms']), { chat, mem } = await getChat(req, req.params.id);
  if (!DISAPPEAR.includes(b.ms)) vErr('ms', 'Invalid');
  if (chat.kind === 'group' && !isAdmin(mem)) fail(403, 'forbidden', 'Only admins can change this.');
  await C.updateOne({ _id: chat._id }, { $set: { disappearingMs: b.ms } });
  const c2 = await C.findOne({ _id: chat._id }); emit(live(c2).map((m) => m.uid), 'chat.update', { chatId: chat._id, disappearingMs: b.ms });
  res.json(await chatOut(c2, req));
}));

/* ---- chat lock (PIN) - enforced on the server ---- */
const hashPin = (pin) => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + crypto.scryptSync(pin, s, 32).toString('hex'); };
const pinOk = (pin, st) => { const [s, h] = st.split(':'); return crypto.timingSafeEqual(crypto.scryptSync(pin, Buffer.from(s, 'hex'), 32), Buffer.from(h, 'hex')); };
const vPin = (p) => { if (typeof p !== 'string' || !/^\d{4}$/.test(p)) vErr('pin', 'Use exactly 4 digits'); return p; };
async function checkPin(uid, pin) {
  const u = await U.findOne({ _id: uid }); vPin(pin);
  if (!u.pinHash) fail(409, 'no_pin', 'Set a PIN first.');
  if (u.pinLockUntil > now()) fail(423, 'locked', 'Too many wrong PINs.', { retry: Math.ceil((u.pinLockUntil - now()) / 1000) });
  if (pinOk(pin, u.pinHash)) { if (u.pinFails) await U.updateOne({ _id: uid }, { $set: { pinFails: 0 } }); return; }
  const n = (u.pinFails || 0) + 1, set = { pinFails: n };
  if (n % 5 === 0) set.pinLockUntil = now() + (n >= 10 ? 3600e3 : 30e3);
  await U.updateOne({ _id: uid }, { $set: set });
  if (set.pinLockUntil) fail(423, 'locked', 'Too many wrong PINs.', { retry: Math.ceil((set.pinLockUntil - now()) / 1000) });
  fail(401, 'invalid_pin', 'Wrong PIN.');
}
api.post('/me/pin', auth, rl('pinset', 10, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['pin', 'current']), pin = vPin(b.pin);
  if (['0000', '1111', '1234', '4321'].includes(pin)) fail(422, 'weak_pin', 'Choose a less obvious PIN.');
  if (req.user.pinHash) await checkPin(req.user._id, b.current);
  await U.updateOne({ _id: req.user._id }, { $set: { pinHash: hashPin(pin), pinFails: 0 }, $unset: { pinLockUntil: '' } }); res.json({});
}));
api.delete('/me/pin', auth, rl('pindel', 5, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['password']);
  try { await fb('accounts:signInWithPassword', { email: req.user.email, password: normPw(b.password), returnSecureToken: false }); } catch (e) { throw mapFb(e); }
  await U.updateOne({ _id: req.user._id }, { $unset: { pinHash: '', pinFails: '', pinLockUntil: '' } });
  await C.updateMany({ 'members.uid': req.user._id }, { $set: { 'members.$[m].locked': false } }, { arrayFilters: [{ 'm.uid': req.user._id }] }); res.json({});
}));
api.post('/me/pin/verify', auth, wrap(async (req, res) => { await checkPin(req.user._id, strictBody(req, ['pin']).pin); res.json({ ok: true }); }));
api.post('/chats/:id/lock', auth, wrap(async (req, res) => {
  if (!req.user.pinHash) fail(409, 'no_pin', 'Set a PIN first.');
  const { chat } = await getChat(req, req.params.id, false);
  await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].locked': true } }, { arrayFilters: [{ 'm.uid': req.user._id }] });
  await S.updateOne({ _id: req.session._id }, { $unset: { ['unlocks.' + chat._id]: '' } });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), { ...req, session: { ...req.session, unlocks: {} } }));
}));
api.delete('/chats/:id/lock', auth, wrap(async (req, res) => {
  const { chat } = await getChat(req, req.params.id, false); await checkPin(req.user._id, strictBody(req, ['pin']).pin);
  await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].locked': false } }, { arrayFilters: [{ 'm.uid': req.user._id }] });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.post('/chats/:id/unlock', auth, wrap(async (req, res) => {
  const { chat } = await getChat(req, req.params.id, false); await checkPin(req.user._id, strictBody(req, ['pin']).pin);
  await S.updateOne({ _id: req.session._id }, { $set: { ['unlocks.' + chat._id]: now() + 900e3 } }); res.json({});
}));
api.post('/chats/:id/relock', auth, wrap(async (req, res) => {
  await S.updateOne({ _id: req.session._id }, { $unset: { ['unlocks.' + req.params.id]: '' } }); res.json({});
}));

/* ================================== MESSAGES ================================ */
const mediaIdsOf = (m) => [...(m.mediaIds || []), ...(m.voice ? [m.voice.mediaId] : []), ...(m.doc ? [m.doc.mediaId] : [])];
async function releaseMedia(ids) {
  if (!ids || !ids.length) return;
  await MED.updateMany({ _id: { $in: ids } }, { $inc: { refs: -1 } });
  const dead = await MED.find({ _id: { $in: ids }, refs: { $lte: 0 } }).toArray();
  if (dead.length) { await destroyAssets(dead.map((d) => ({ publicId: d.publicId, resourceType: d.resourceType }))); await MED.deleteMany({ _id: { $in: dead.map((d) => d._id) } }); }
}
const previewOf = (m) => (m.text ? m.text : m.kind === 'media' ? 'Photo/Video' : m.kind === 'voice' ? 'Voice message' : m.kind === 'doc' ? 'Document' : m.kind === 'poll' ? m.poll.q : m.kind === 'event' ? m.event.t : m.kind === 'todo' ? 'To-do: ' + m.todo.q : '');
function reactOut(m, me) {
  const counts = {}; let total = 0;
  for (const e of Object.values(m.reactions || {})) { counts[e] = (counts[e] || 0) + 1; total++; }
  return { counts, mine: (m.reactions && m.reactions[me]) || null, total };
}
function statusOf(m, chat) {
  if (chat.kind === 'dm') return (m.readBy || []).length ? 'read' : (m.deliveredTo || []).length ? 'delivered' : 'sent';
  return (m.deliveredTo || []).length ? 'delivered' : 'sent';
}
// Cloudinary resizes on the fly: bubbles load a small, compressed copy instead of the full-size original.
const thumbOf = (x) => (x && x.kind === 'image' && x.url && x.url.includes('/upload/')) ? x.url.replace('/upload/', '/upload/c_limit,w_720,q_auto,f_auto/') : null;
function msgOut(m, me, nm, mm, chat) {
  const base = { id: m._id, chatId: m.chatId, senderId: m.senderId, senderName: nm.get(m.senderId) || 'Deleted user', ts: m.ts, kind: m.kind };
  if (m.deleted) return { ...base, kind: 'text', deleted: true };
  // "Delete for me": this person only gets an empty placeholder (on every device); the other people still see the message.
  if ((m.hiddenFor || []).includes(me)) return { ...base, kind: 'text', text: '', deleted: false, deletedForMe: true };
  const o = { ...base, text: m.text || '', replyTo: m.replyTo ? { id: m.replyTo.id, senderName: m.replyTo.senderName, preview: m.replyTo.preview } : null, forwarded: !!m.forwarded, reactions: reactOut(m, me), starred: (m.starredBy || []).includes(me), topic: m.topic || null, exp: m.exp || null, deleted: false };
  if (chat && m.senderId === me) o.status = statusOf(m, chat);
  if (m.kind === 'media') o.media = (m.mediaIds || []).map((i) => mm.get(i)).filter(Boolean).map((x) => ({ id: x._id, type: x.kind, url: x.url, poster: x.poster || null, thumb: thumbOf(x), w: x.w || null, h: x.h || null, dur: x.dur || null }));
  if (m.kind === 'voice') { const x = mm.get(m.voice.mediaId); o.voice = { url: x ? x.url : null, dur: m.voice.dur, peaks: m.voice.peaks }; }
  if (m.kind === 'doc') { const x = mm.get(m.doc.mediaId); o.doc = x ? { id: x._id, name: x.name, size: x.size, mime: x.mime, url: x.url } : null; }
  if (m.kind === 'poll') { const v = m.poll.votes || {}, mine = v[me] || []; o.poll = { q: m.poll.q, multi: m.poll.multi, options: m.poll.options.map((t, i) => ({ t, count: Object.values(v).filter((a) => a.includes(i)).length, voted: mine.includes(i) })), myVotes: mine }; }
  if (m.kind === 'event') { const r = m.event.rsvp || {}, vs = Object.values(r); o.event = { t: m.event.t, at: m.event.at, p: m.event.p, going: vs.filter((x) => x === 'go').length, cant: vs.filter((x) => x === 'no').length, mine: r[me] || null }; }
  if (m.kind === 'todo') o.todo = { q: m.todo.q, items: m.todo.items.map((i) => ({ t: i.t, by: i.doneBy ? nm.get(i.doneBy) || 'Someone' : null, byId: i.doneBy || null })) };
  return o;
}
async function hydrate(msgs, me, chat) {
  if (!msgs.length) return [];
  const uids = new Set(msgs.map((m) => m.senderId)); msgs.forEach((m) => m.todo && m.todo.items.forEach((i) => i.doneBy && uids.add(i.doneBy)));
  const us = await U.find({ _id: { $in: [...uids] } }, { projection: { first: 1, last: 1 } }).toArray(); const nm = new Map(us.map((u) => [u._id, fullName(u)]));
  const mids = [...new Set(msgs.flatMap((m) => (m.deleted ? [] : mediaIdsOf(m))))];
  const mm = new Map((mids.length ? await MED.find({ _id: { $in: mids } }).toArray() : []).map((x) => [x._id, x]));
  return msgs.map((m) => msgOut(m, me, nm, mm, chat));
}
async function canSend(chat, uid) {
  const mem = memOf(chat, uid); if (!mem) fail(403, 'not_a_member', 'You are not a member of this chat.');
  if (chat.kind === 'group') { if (chat.sendPolicy === 'admins' && !isAdmin(mem)) fail(403, 'forbidden', 'Only admins can send messages.'); }
  else { const o = live(chat).find((m) => m.uid !== uid); if (o && (await blockedEither(uid, o.uid))) fail(403, 'blocked', 'You can\'t message this person.'); }
  return mem;
}
const vPeaks = (p, n) => (Array.isArray(p) ? p.slice(0, n).map((x) => Math.min(1, Math.max(0, Number(x) || 0))) : new Array(n).fill(0.3));
async function ownMedia(uid, id, kinds, chatId, field) {
  const m = await MED.findOne({ _id: String(id), ownerId: uid, status: 'ready' });
  if (!m || !kinds.includes(m.kind) || (chatId && m.chatId !== chatId)) fail(409, 'not_ready', 'That upload is not ready.', { fields: { [field]: 'Invalid' } });
  return m;
}
async function buildContent(chat, uid, b) {
  const kind = b.kind, out = { kind }, group = chat.kind === 'group';
  if (kind === 'text') out.text = text(b.text, 'text', { max: 5000 });
  else if (kind === 'media') {
    if (!Array.isArray(b.mediaIds) || b.mediaIds.length < 1 || b.mediaIds.length > 30) vErr('mediaIds', '1 to 30 items');
    const ids = [...new Set(b.mediaIds.map(String))];
    const ms = await MED.find({ _id: { $in: ids }, ownerId: uid, status: 'ready' }).toArray();
    if (ms.length !== ids.length || ms.some((m) => !['image', 'video'].includes(m.kind) || m.chatId !== chat._id)) fail(409, 'not_ready', 'Some uploads are not ready.');
    out.mediaIds = ids; out.text = optText(b.text, 'text', 1000);
  } else if (kind === 'voice') {
    const m = await ownMedia(uid, b.mediaId, ['audio'], chat._id, 'mediaId'); const dur = Math.round((m.dur || Number(b.dur) || 0) * 10) / 10;
    if (dur < 0.7 || dur > 900) vErr('dur', 'Voice message length is not allowed');
    out.voice = { mediaId: m._id, dur, peaks: vPeaks(b.peaks, 36) };
  } else if (kind === 'doc') { const m = await ownMedia(uid, b.mediaId, ['doc'], chat._id, 'mediaId'); out.doc = { mediaId: m._id }; }
  else if (['poll', 'event', 'todo'].includes(kind)) {
    if (!group) vErr(kind, 'Only available in groups');
    const x = b[kind]; if (!x || typeof x !== 'object') vErr(kind, 'Required');
    if (kind === 'poll') {
      if (!Array.isArray(x.options) || x.options.length < 2 || x.options.length > 6) vErr('poll', '2 to 6 options');
      out.poll = { q: text(x.q, 'q', { max: 100 }), multi: x.multi === true, options: x.options.map((o) => text(o, 'option', { max: 60 })), votes: {} };
    } else if (kind === 'event') {
      if (!isInt(x.at, 1, 8.64e15) || x.at <= now()) vErr('event', 'Pick a time in the future');
      out.event = { t: text(x.t, 't', { max: 60 }), at: x.at, p: optText(x.p, 'p', 60), rsvp: { [uid]: 'go' } };
    } else {
      if (!Array.isArray(x.items) || x.items.length < 1 || x.items.length > 6) vErr('todo', '1 to 6 items');
      out.todo = { q: text(x.q, 'q', { max: 60 }), items: x.items.map((t) => ({ t: text(t, 'item', { max: 60 }), doneBy: null, doneAt: null })) };
    }
  } else vErr('kind', 'Invalid message type');
  return out;
}
async function insertMsg(chat, uid, doc) {
  doc.upd = doc.ts || now();
  try { await MSG.insertOne(doc); } catch (e) { if (e.code === 11000) return { msg: await MSG.findOne({ senderId: uid, clientId: doc.clientId }), dup: true }; throw e; }
  const mids = mediaIdsOf(doc); if (mids.length) await MED.updateMany({ _id: { $in: mids } }, { $set: { attached: true }, $inc: { refs: 1 } });
  await C.updateOne({ _id: chat._id }, { $set: { lastMessageAt: doc.ts } });
  if (chat.kind === 'dm') {
    const o = live(chat).find((m) => m.uid !== uid);
    if (o && (await MSG.findOne({ chatId: chat._id, senderId: o.uid }, { projection: { _id: 1 } }))) { const [a, b] = [uid, o.uid].sort(); await FR.updateOne({ _id: a + ':' + b }, { $setOnInsert: { a, b, since: doc.ts } }, { upsert: true }); }
    await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].hidden': false } }, { arrayFilters: [{ 'm.uid': o ? o.uid : '' }] });
  }
  const [h] = await hydrate([doc], '__', chat);
  emit(live(chat).filter((m) => m.uid !== uid).map((m) => m.uid), 'message.new', { message: h });
  return { msg: doc, dup: false };
}
async function postMessage(chat, sender, b) {
  const uid = sender._id; await canSend(chat, uid);
  const clientId = text(b.clientId, 'clientId', { max: 80 });
  const dup = await MSG.findOne({ senderId: uid, clientId }); if (dup) return { msg: dup, dup: true };
  const out = await buildContent(chat, uid, b);
  let replyTo = null;
  if (b.replyTo) {
    const r = await MSG.findOne({ _id: String(b.replyTo), chatId: chat._id, deleted: { $ne: true } });
    if (r) replyTo = { id: r._id, senderId: r.senderId, senderName: fullName(await U.findOne({ _id: r.senderId })), preview: previewOf(r).slice(0, 80) };
  }
  let topic = null;
  if (chat.kind === 'group' && (chat.topics || []).length > 1) topic = b.topic && chat.topics.includes(b.topic) ? b.topic : 'General';
  const ts = now();
  const doc = { _id: rid('msg'), chatId: chat._id, senderId: uid, clientId, ts, ...out, replyTo, forwarded: false, reactions: {}, starredBy: [], hiddenFor: [], deliveredTo: [], readBy: [], topic, exp: chat.disappearingMs ? ts + chat.disappearingMs : null };
  return insertMsg(chat, uid, doc);
}
api.post('/chats/:id/messages', auth, rl('send', 20, 10e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'kind', 'replyTo', 'topic', 'text', 'mediaIds', 'mediaId', 'dur', 'peaks', 'poll', 'event', 'todo']);
  const { chat } = await getChat(req, req.params.id);
  const r = await postMessage(chat, req.user, b);
  res.status(r.dup ? 200 : 201).json((await hydrate([r.msg], req.user._id, chat))[0]);
}));
const encCur = (m) => Buffer.from(m.ts + ':' + m._id).toString('base64url');
function decCur(c) {
  try { const s = Buffer.from(String(c), 'base64url').toString(), i = s.indexOf(':'), ts = +s.slice(0, i); if (!Number.isFinite(ts)) throw 0; return { ts, id: s.slice(i + 1) }; } catch { return fail(400, 'validation_error', 'Bad cursor.'); }
}
api.get('/chats/:id/messages', auth, wrap(async (req, res) => {
  const { chat, mem } = await getChat(req, req.params.id), me = req.user._id, limit = Math.min(Math.max(+req.query.limit || 50, 1), 100);
  const conds = visConds(chat._id, me, mem.clearedBefore);
  if (chat.kind === 'group' && (chat.topics || []).length > 1) { const t = String(req.query.topic || 'General'); conds.push(t === 'General' ? { topic: { $in: [null, 'General'] } } : { topic: t }); }
  if (req.query.before) { const c = decCur(req.query.before); conds.push({ $or: [{ ts: { $lt: c.ts } }, { ts: c.ts, _id: { $lt: c.id } }] }); }
  // ?after=<ms>: the app already has older messages saved on the device, so send only what is new (oldest first).
  if (!req.query.before && req.query.beforeTs) conds.push({ ts: { $lte: Math.max(0, +req.query.beforeTs || 0) } }); // paging back from a message the app already saved
  const hasSince = req.query.since != null && req.query.since !== '';
  const asc = !req.query.before && !req.query.beforeTs && (hasSince || (req.query.after != null && req.query.after !== '')), lim = asc ? 200 : limit;
  // ?since=<ms>: new messages AND messages that changed (deleted for everyone, reactions, votes, read ticks) after that moment.
  if (asc && hasSince) { const sn = Math.max(0, +req.query.since || 0); conds.push({ $or: [{ upd: { $gt: sn } }, { ts: { $gt: sn } }] }); }
  else if (asc) conds.push({ ts: { $gt: Math.max(0, +req.query.after || 0) } });
  const l = await MSG.find({ $and: conds }).sort(asc ? { ts: 1, _id: 1 } : { ts: -1, _id: -1 }).limit(lim + 1).toArray();
  const more = l.length > lim; if (more) l.pop();
  const inc = l.filter((m) => m.senderId !== me && !(m.deliveredTo || []).includes(me)).map((m) => m._id);
  if (inc.length) MSG.updateMany({ _id: { $in: inc } }, { $addToSet: { deliveredTo: me }, $set: { upd: now() } }).catch(() => {});
  res.json({ items: await hydrate(l, me, chat), nextCursor: !asc && more ? encCur(l[l.length - 1]) : null, now: now(), ...(asc ? { more } : {}) });
}));
async function loadMsg(req, id, allowDeleted) {
  const m = await MSG.findOne({ _id: String(id) }), chat = m && (await C.findOne({ _id: m.chatId })), mem = chat && memOf(chat, req.user._id);
  if (!m || !mem || (m.hiddenFor || []).includes(req.user._id) || (m.exp && m.exp <= now())) fail(404, 'not_found', 'Message not found.');
  assertUnlocked(req, chat, mem);
  if (m.deleted && !allowDeleted) fail(410, 'gone', 'This message was deleted.');
  return { m, chat, mem };
}
const tell = (chat, t, d) => emit(live(chat).map((x) => x.uid), t, d);
const refresh = async (chat, id) => { const m = await MSG.findOne({ _id: id }); for (const x of live(chat)) emit([x.uid], 'message.update', { chatId: chat._id, message: (await hydrate([m], x.uid, chat))[0] }); };

api.post('/chats/:id/messages/delete', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['ids', 'scope']), { chat } = await getChat(req, req.params.id), me = req.user._id;
  if (!Array.isArray(b.ids) || !b.ids.length || b.ids.length > 100 || !['me', 'everyone'].includes(b.scope)) vErr('ids', 'Invalid');
  const ids = [...new Set(b.ids.map(String))], ms = await MSG.find({ _id: { $in: ids }, chatId: chat._id }).toArray();
  if (b.scope === 'me') {
    await MSG.updateMany({ _id: { $in: ms.map((m) => m._id) } }, { $addToSet: { hiddenFor: me }, $set: { upd: now() } });
    const fresh = await MSG.find({ _id: { $in: ms.map((m) => m._id) } }).toArray(), out = await hydrate(fresh, me, chat);
    out.forEach((message) => emit([me], 'message.update', { chatId: chat._id, message })); // my other devices show the placeholder at once
    return res.json({ deleted: ms.map((m) => m._id) });
  }
  if (ms.length !== ids.length) fail(404, 'not_found', 'Message not found.');
  for (const m of ms) { if (m.senderId !== me || m.deleted) fail(403, 'forbidden', 'You can only delete your own messages.'); if (now() - m.ts > DELETE_WINDOW) fail(409, 'message_too_old', 'Messages can only be deleted within 48 hours of sending.'); }
  await MSG.updateMany({ _id: { $in: ids } }, { $set: { deleted: true, exp: null, upd: now() }, $unset: { text: '', mediaIds: '', voice: '', doc: '', poll: '', event: '', todo: '', replyTo: '', reactions: '', starredBy: '', forwarded: '' } });
  await releaseMedia(ms.flatMap(mediaIdsOf)); await RM.deleteMany({ messageId: { $in: ids } });
  if (chat.pinnedMessageId && ids.includes(chat.pinnedMessageId)) await C.updateOne({ _id: chat._id }, { $set: { pinnedMessageId: null } });
  tell(chat, 'message.delete', { chatId: chat._id, messageIds: ids });
  res.json({ deleted: ids });
}));
api.post('/messages/forward', auth, rl('fwd', 10, 60e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['messageIds', 'chatIds']), me = req.user._id;
  if (!Array.isArray(b.messageIds) || !b.messageIds.length || b.messageIds.length > 20 || !Array.isArray(b.chatIds) || !b.chatIds.length || b.chatIds.length > 10) vErr('messageIds', 'Invalid');
  const srcs = await MSG.find({ _id: { $in: b.messageIds.map(String) } }).toArray();
  if (srcs.length !== new Set(b.messageIds).size) fail(404, 'not_found', 'Message not found.');
  const cache = new Map();
  for (const m of srcs) {
    if (m.deleted) fail(422, 'validation_error', 'Deleted messages cannot be forwarded.');
    if (!cache.has(m.chatId)) { const c = await C.findOne({ _id: m.chatId }), mem = c && memOf(c, me); if (!mem) fail(404, 'not_found', 'Message not found.'); assertUnlocked(req, c, mem); cache.set(m.chatId, c); }
  }
  const order = b.messageIds.map(String).map((i) => srcs.find((m) => m._id === i)), items = [];
  for (const cid of [...new Set(b.chatIds.map(String))]) {
    const chat = await C.findOne({ _id: cid }); if (!chat) fail(404, 'not_found', 'Chat not found.'); await canSend(chat, me);
    for (const m of order) {
      const ts = now(), doc = { _id: rid('msg'), chatId: chat._id, senderId: me, clientId: rid('fwd'), ts, kind: m.kind, text: m.text || '', replyTo: null, forwarded: true, reactions: {}, starredBy: [], hiddenFor: [], deliveredTo: [], readBy: [], topic: null, exp: chat.disappearingMs ? ts + chat.disappearingMs : null };
      if (m.kind === 'media') doc.mediaIds = m.mediaIds; else if (m.kind === 'voice') doc.voice = m.voice; else if (m.kind === 'doc') doc.doc = m.doc;
      else if (m.kind === 'poll') { doc.kind = 'text'; doc.text = 'Poll: ' + m.poll.q; } else if (m.kind === 'event') { doc.kind = 'text'; doc.text = 'Event: ' + m.event.t; } else if (m.kind === 'todo') { doc.kind = 'text'; doc.text = 'To-do: ' + m.todo.q; }
      const r = await insertMsg(chat, me, doc); items.push((await hydrate([r.msg], me, chat))[0]);
    }
  }
  res.status(201).json({ items });
}));
api.put('/messages/:id/reaction', auth, rl('react', 60, 60e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['emoji']), { m, chat } = await loadMsg(req, req.params.id), me = req.user._id;
  if (b.emoji !== null && !REACTIONS.includes(b.emoji)) vErr('emoji', 'Invalid');
  const cur = (m.reactions || {})[me];
  if (b.emoji === null || b.emoji === cur) await MSG.updateOne({ _id: m._id }, { $unset: { ['reactions.' + me]: '' }, $set: { upd: now() } }); else await MSG.updateOne({ _id: m._id }, { $set: { ['reactions.' + me]: b.emoji, upd: now() } });
  const n = await MSG.findOne({ _id: m._id }); await refresh(chat, m._id); res.json({ reactions: reactOut(n, me) });
}));
api.get('/messages/:id/reactions', auth, wrap(async (req, res) => {
  const { m } = await loadMsg(req, req.params.id), r = m.reactions || {}, us = await U.find({ _id: { $in: Object.keys(r) } }).toArray();
  res.json({ items: us.map((u) => ({ userId: u._id, name: fullName(u), avatar: u.avatar || null, emoji: r[u._id] })) });
}));
api.put('/messages/:id/star', auth, wrap(async (req, res) => { const { m } = await loadMsg(req, req.params.id); await MSG.updateOne({ _id: m._id }, { $addToSet: { starredBy: req.user._id }, $set: { upd: now() } }); res.json({ starred: true }); }));
api.delete('/messages/:id/star', auth, wrap(async (req, res) => { const { m } = await loadMsg(req, req.params.id); await MSG.updateOne({ _id: m._id }, { $pull: { starredBy: req.user._id }, $set: { upd: now() } }); res.json({ starred: false }); }));
api.get('/me/starred', auth, wrap(async (req, res) => {
  const me = req.user._id, q = { starredBy: me, deleted: { $ne: true }, hiddenFor: { $ne: me } }; if (req.query.chatId) q.chatId = String(req.query.chatId);
  const ms = await MSG.find(q).sort({ ts: -1 }).limit(100).toArray(), chats = new Map(), items = [];
  for (const m of ms) {
    if (!chats.has(m.chatId)) chats.set(m.chatId, await C.findOne({ _id: m.chatId }));
    const c = chats.get(m.chatId), mem = c && memOf(c, me);
    if (!mem || ms.length === 0 || (mem.locked && !(req.session.unlocks && req.session.unlocks[c._id] > now())) || m.ts <= (mem.clearedBefore || 0) || (m.exp && m.exp <= now())) continue;
    items.push({ message: (await hydrate([m], me, c))[0], chat: { id: c._id, name: c.kind === 'group' ? c.name : fullName(await U.findOne({ _id: live(c).find((x) => x.uid !== me).uid })), kind: c.kind } });
  }
  res.json({ items });
}));
api.put('/chats/:id/pinned-message', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['messageId']), { chat, mem } = await getChat(req, req.params.id);
  if (chat.kind === 'group' && !isAdmin(mem)) fail(403, 'forbidden', 'Only admins can pin.');
  const m = await MSG.findOne({ _id: String(b.messageId), chatId: chat._id, deleted: { $ne: true } }); if (!m) fail(404, 'not_found', 'Message not found.');
  await C.updateOne({ _id: chat._id }, { $set: { pinnedMessageId: m._id } }); tell(chat, 'chat.update', { chatId: chat._id, pinnedMessageId: m._id });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.delete('/chats/:id/pinned-message', auth, wrap(async (req, res) => {
  const { chat, mem } = await getChat(req, req.params.id);
  if (chat.kind === 'group' && !isAdmin(mem)) fail(403, 'forbidden', 'Only admins can unpin.');
  await C.updateOne({ _id: chat._id }, { $set: { pinnedMessageId: null } }); tell(chat, 'chat.update', { chatId: chat._id, pinnedMessageId: null });
  res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.put('/messages/:id/poll/votes', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['options']), { m, chat } = await loadMsg(req, req.params.id), me = req.user._id;
  if (m.kind !== 'poll') fail(422, 'validation_error', 'Not a poll.');
  if (!Array.isArray(b.options) || b.options.some((i) => !isInt(i, 0, m.poll.options.length - 1)) || new Set(b.options).size !== b.options.length || (!m.poll.multi && b.options.length > 1)) vErr('options', 'Invalid');
  if (b.options.length) await MSG.updateOne({ _id: m._id }, { $set: { ['poll.votes.' + me]: b.options, upd: now() } }); else await MSG.updateOne({ _id: m._id }, { $unset: { ['poll.votes.' + me]: '' }, $set: { upd: now() } });
  const n = await MSG.findOne({ _id: m._id }); await refresh(chat, m._id); res.json((await hydrate([n], me, chat))[0].poll);
}));
api.get('/messages/:id/poll/votes', auth, wrap(async (req, res) => {
  const { m } = await loadMsg(req, req.params.id); if (m.kind !== 'poll') fail(422, 'validation_error', 'Not a poll.');
  const v = m.poll.votes || {}, us = await U.find({ _id: { $in: Object.keys(v) } }).toArray(), nm = new Map(us.map((u) => [u._id, fullName(u)]));
  res.json({ options: m.poll.options.map((t, i) => ({ t, voters: Object.keys(v).filter((u) => v[u].includes(i)).map((u) => ({ userId: u, name: nm.get(u) })) })) });
}));
api.put('/messages/:id/event/rsvp', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['answer']), { m, chat } = await loadMsg(req, req.params.id), me = req.user._id;
  if (m.kind !== 'event') fail(422, 'validation_error', 'Not an event.'); if (![null, 'go', 'no'].includes(b.answer)) vErr('answer', 'Invalid');
  if (b.answer) await MSG.updateOne({ _id: m._id }, { $set: { ['event.rsvp.' + me]: b.answer, upd: now() } }); else await MSG.updateOne({ _id: m._id }, { $unset: { ['event.rsvp.' + me]: '' }, $set: { upd: now() } });
  const n = await MSG.findOne({ _id: m._id }); await refresh(chat, m._id); res.json((await hydrate([n], me, chat))[0].event);
}));
api.get('/messages/:id/event/rsvps', auth, wrap(async (req, res) => {
  const { m } = await loadMsg(req, req.params.id); if (m.kind !== 'event') fail(422, 'validation_error', 'Not an event.');
  const r = m.event.rsvp || {}, us = await U.find({ _id: { $in: Object.keys(r) } }).toArray();
  res.json({ going: us.filter((u) => r[u._id] === 'go').map((u) => ({ userId: u._id, name: fullName(u) })), cant: us.filter((u) => r[u._id] === 'no').map((u) => ({ userId: u._id, name: fullName(u) })) });
}));
api.put('/messages/:id/todo/items/:index', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['done']), { m, chat } = await loadMsg(req, req.params.id), i = +req.params.index;
  if (m.kind !== 'todo' || !isInt(i, 0, m.todo.items.length - 1) || typeof b.done !== 'boolean') vErr('index', 'Invalid');
  await MSG.updateOne({ _id: m._id }, { $set: { ['todo.items.' + i + '.doneBy']: b.done ? req.user._id : null, ['todo.items.' + i + '.doneAt']: b.done ? now() : null, upd: now() } });
  const n = await MSG.findOne({ _id: m._id }); await refresh(chat, m._id); res.json((await hydrate([n], req.user._id, chat))[0].todo);
}));

/* ===================== REMINDERS & SCHEDULED MESSAGES ===================== */
api.post('/messages/:id/reminders', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'at']), { m, chat } = await loadMsg(req, req.params.id), me = req.user._id, cid = text(b.clientId, 'clientId', { max: 80 });
  const old = await RM.findOne({ userId: me, clientId: cid }); if (old) return res.json({ id: old._id, at: old.at, messageId: old.messageId, chatId: old.chatId });
  if (!isInt(b.at, now() + 1, now() + 365 * 86400e3)) vErr('at', 'Pick a time within the next year');
  if ((await RM.countDocuments({ userId: me, status: 'pending' })) >= 50) fail(429, 'quota_exceeded', 'Too many reminders.');
  const r = { _id: rid('rem'), userId: me, clientId: cid, messageId: m._id, chatId: chat._id, at: b.at, status: 'pending' }; await RM.insertOne(r);
  res.status(201).json({ id: r._id, at: r.at, messageId: r.messageId, chatId: r.chatId });
}));
api.get('/me/reminders', auth, wrap(async (req, res) => { const l = await RM.find({ userId: req.user._id, status: 'pending' }).sort({ at: 1 }).toArray(); res.json({ items: l.map((r) => ({ id: r._id, at: r.at, messageId: r.messageId, chatId: r.chatId })) }); }));
api.delete('/reminders/:id', auth, wrap(async (req, res) => { await RM.deleteOne({ _id: req.params.id, userId: req.user._id }); res.json({}); }));
api.post('/chats/:id/scheduled', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'text', 'at']), { chat } = await getChat(req, req.params.id), me = req.user._id; await canSend(chat, me);
  const cid = text(b.clientId, 'clientId', { max: 80 }), old = await SCH.findOne({ userId: me, clientId: cid }); if (old) return res.json({ id: old._id, text: old.text, at: old.at });
  const t = text(b.text, 'text', { max: 1000 }); if (!isInt(b.at, now() + 5000, now() + 365 * 86400e3)) vErr('at', 'Pick a later time');
  if ((await SCH.countDocuments({ userId: me, status: 'pending' })) >= 20) fail(429, 'quota_exceeded', 'Too many scheduled messages.');
  const s = { _id: rid('sch'), userId: me, chatId: chat._id, clientId: cid, text: t, at: b.at, status: 'pending' }; await SCH.insertOne(s);
  res.status(201).json({ id: s._id, text: s.text, at: s.at });
}));
api.get('/chats/:id/scheduled', auth, wrap(async (req, res) => {
  const { chat } = await getChat(req, req.params.id); const l = await SCH.find({ userId: req.user._id, chatId: chat._id, status: 'pending' }).sort({ at: 1 }).toArray();
  res.json({ items: l.map((s) => ({ id: s._id, text: s.text, at: s.at })) });
}));
api.delete('/scheduled/:id', auth, wrap(async (req, res) => { await SCH.deleteOne({ _id: req.params.id, userId: req.user._id, status: 'pending' }); res.json({}); }));

/* ============================ UPLOADS -> CLOUDINARY ============================ */
// Browser uploads straight to Cloudinary with a signature made here, so large files never pass
// through this server. Tags + context (caption, mood) are SIGNED, so they cannot be tampered with.
const FMT = { image: 'jpg,jpeg,png,webp,gif,heic,heif,avif', video: 'mp4,mov,webm', audio: 'webm,ogg,opus,m4a,mp4,mp3,aac,wav' };
const DOC_EXT = ['pdf', 'txt', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'csv', 'rtf', 'zip', 'json', 'md'];
const BAD_EXT = new Set('exe dll msi apk bat cmd com scr js jse vbs ps1 sh jar app dmg iso lnk html htm svg hta php py'.split(' '));
const MB = 1048576, LIMIT = { image: 25 * MB, video: 100 * MB, audio: 100 * MB, doc: 100 * MB };
const PURPOSES = { chat_media: ['image', 'video'], chat_voice: ['audio'], chat_doc: ['doc'], story_media: ['image', 'video'], story_voice: ['audio'], group_photo: ['image'] };
const kindOfMime = (m) => (/^image\//.test(m) ? 'image' : /^video\//.test(m) ? 'video' : /^audio\//.test(m) ? 'audio' : 'doc');
const safeName = (n) => String(n || 'file').replace(CTRL_BIDI, '').replace(/[\\/]/g, '_').replace(/\s+/g, ' ').trim().slice(0, 200) || 'file';
const extOf = (n) => (String(n).includes('.') ? String(n).split('.').pop().toLowerCase() : '');

api.post('/uploads/init', auth, rl('upinit', 200, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['purpose', 'name', 'mime', 'size', 'chatId', 'caption', 'mood']), me = req.user._id;
  const purpose = b.purpose; if (!PURPOSES[purpose]) vErr('purpose', 'Invalid');
  const name = safeName(typeof b.name === 'string' ? b.name : 'file'), mime = typeof b.mime === 'string' ? b.mime.toLowerCase().slice(0, 100) : '';
  if (!isInt(b.size, 1, 1e12)) vErr('size', 'Invalid'); if (/svg|html|javascript|x-msdownload/.test(mime)) fail(422, 'file_rejected', 'This file type is not allowed.');
  const kind = kindOfMime(mime); if (!PURPOSES[purpose].includes(kind)) fail(422, 'file_rejected', 'This file type is not allowed here.');
  if (b.size > LIMIT[kind]) fail(422, 'file_rejected', 'That file is too large.');
  if (kind === 'doc') { const parts = name.toLowerCase().split('.').slice(1); if (!parts.length || !DOC_EXT.includes(parts[parts.length - 1]) || parts.some((p) => BAD_EXT.has(p))) fail(422, 'file_rejected', 'This file type is not allowed.'); }
  const story = purpose.startsWith('story_'); let chatId = null, caption = '', mood = '';
  if (purpose.startsWith('chat_')) { chatId = String(b.chatId || ''); const { chat } = await getChat(req, chatId); await canSend(chat, me); }
  if (purpose === 'group_photo') chatId = null;
  if (story) {
    caption = optText(b.caption, 'caption', purpose === 'story_media' ? 120 : 700);
    if (b.mood) { if (!MOODS.includes(b.mood)) vErr('mood', 'Invalid'); mood = b.mood; }
  }
  const rt = rtOf(kind), expSec = Math.floor((now() + STORY_TTL + 2 * 3600e3) / 1000);
  const publicId = 'pinkgrey/' + purpose + '/' + me + '/' + crypto.randomBytes(12).toString('hex') + (kind === 'doc' ? '.' + extOf(name) : '');
  const tags = ['pinkgrey', 'uid_' + me, purpose]; if (chatId) tags.push('chat_' + chatId); if (story) tags.push('status', 'exp_' + expSec);
  const params = { public_id: publicId, tags: tags.join(','), timestamp: Math.floor(now() / 1000) };
  if (story) params.context = 'caption=' + ctxEsc(caption) + '|mood=' + ctxEsc(mood) + '|owner=' + ctxEsc(me);
  if (kind !== 'doc') params.allowed_formats = FMT[kind];
  const signature = cloudinary.utils.api_sign_request(params, CONFIG.CLOUDINARY.api_secret);
  const up = { _id: rid('upl'), uid: me, purpose, kind, resourceType: rt, publicId, name, mime, size: b.size, chatId, caption, mood, created: new Date(), mediaId: null };
  await UP.insertOne(up);
  res.status(201).json({ uploadId: up._id, method: 'POST', url: 'https://api.cloudinary.com/v1_1/' + CONFIG.CLOUDINARY.cloud_name + '/' + rt + '/upload', resourceType: rt, fields: { ...params, api_key: CONFIG.CLOUDINARY.api_key, signature }, expiresAt: now() + 3600e3, maxSize: LIMIT[kind] });
}));
const mediaStatus = (m) => ({ mediaId: m._id, status: m.status, url: m.url, thumb: thumbOf(m), poster: m.poster || null, w: m.w || null, h: m.h || null, dur: m.dur || null, kind: m.kind });
api.post('/uploads/:id/complete', auth, wrap(async (req, res) => {
  strictBody(req, []); const me = req.user._id, up = await UP.findOne({ _id: req.params.id, uid: me });
  if (!up) fail(404, 'not_found', 'Upload not found.');
  if (up.mediaId) return res.json(mediaStatus(await MED.findOne({ _id: up.mediaId })));
  let r; try { r = await cloudinary.api.resource(up.publicId, { resource_type: up.resourceType, context: true, tags: true }); } catch (e) { fail(409, 'not_uploaded', 'The file has not finished uploading.'); }
  const reject = async (why) => { await destroyAssets([{ publicId: up.publicId, resourceType: up.resourceType }]); await UP.deleteOne({ _id: up._id }); fail(422, 'file_rejected', why); };
  if (r.bytes > LIMIT[up.kind]) await reject('That file is too large.');
  const fmt = String(r.format || extOf(up.publicId)).toLowerCase();
  if (up.kind === 'doc' && (!DOC_EXT.includes(fmt) || BAD_EXT.has(fmt))) await reject('This file type is not allowed.');
  if (up.kind === 'image' && (r.width > 12000 || r.height > 12000)) await reject('That image is too large.');
  const dur = r.duration ? Math.round(r.duration * 10) / 10 : null;
  if (up.kind === 'video' && dur && dur > (up.purpose === 'story_media' ? 60 : 600)) await reject('That video is too long.');
  if (up.kind === 'audio' && dur && dur > (up.purpose === 'story_voice' ? 30.5 : 900)) await reject('That audio is too long.');
  let url = r.secure_url; if (up.kind === 'image' && ['heic', 'heif', 'avif'].includes(fmt)) url = cloudinary.url(up.publicId, { resource_type: 'image', format: 'jpg', secure: true, version: r.version });
  const ctx = (r.context && r.context.custom) || {};
  const med = { _id: rid('med'), ownerId: me, purpose: up.purpose, kind: up.kind, url, poster: up.kind === 'video' ? cloudinary.url(up.publicId, { resource_type: 'video', format: 'jpg', secure: true, transformation: [{ width: 720, crop: 'limit', start_offset: 0 }] }) : null, w: r.width || null, h: r.height || null, dur, size: r.bytes, name: up.name, mime: up.mime, publicId: up.publicId, resourceType: up.resourceType, chatId: up.chatId, caption: ctx.caption || up.caption || '', mood: ctx.mood || up.mood || '', status: 'ready', attached: false, refs: 0, created: now() };
  await MED.insertOne(med); await UP.updateOne({ _id: up._id }, { $set: { mediaId: med._id } });
  res.json(mediaStatus(med));
}));
api.get('/media/:id/status', auth, wrap(async (req, res) => { const m = await MED.findOne({ _id: req.params.id, ownerId: req.user._id }); if (!m) fail(404, 'not_found', 'Media not found.'); res.json(mediaStatus(m)); }));

/* ================================== GROUPS ================================== */
const MAX_GROUP = 1024;
async function deleteChatFully(c) {
  const med = await MED.find({ chatId: c._id }).toArray();
  await destroyAssets([...med.map((m) => ({ publicId: m.publicId, resourceType: m.resourceType })), c.photoPid ? { publicId: c.photoPid, resourceType: 'image' } : null].filter(Boolean));
  await MED.deleteMany({ chatId: c._id }); await MSG.deleteMany({ chatId: c._id }); await RM.deleteMany({ chatId: c._id }); await SCH.deleteMany({ chatId: c._id }); await C.deleteOne({ _id: c._id });
  tell(c, 'chat.deleted', { chatId: c._id });
}
async function leaveGroup(chat, uid, purge) {
  const rest = live(chat).filter((m) => m.uid !== uid);
  if (!rest.length) return deleteChatFully(chat);
  if (chat.ownerId === uid) {
    const by = (a, b) => a.joined - b.joined, next = rest.filter((m) => m.role === 'admin').sort(by)[0] || rest.sort(by)[0];
    await C.updateOne({ _id: chat._id }, { $set: { ownerId: next.uid, 'members.$[m].role': 'owner', 'members.$[m].title': '' } }, { arrayFilters: [{ 'm.uid': next.uid }] });
  }
  if (purge) await C.updateOne({ _id: chat._id }, { $pull: { members: { uid } } });
  else await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].left': true, 'members.$[m].pinned': false, 'members.$[m].role': 'member', 'members.$[m].title': '' } }, { arrayFilters: [{ 'm.uid': uid }] });
  tell(chat, 'member.removed', { chatId: chat._id, userId: uid });
}
async function addMembers(chat, uids) {
  const added = [];
  for (const uid of uids) {
    const ex = chat.members.find((m) => m.uid === uid);
    if (ex && !ex.left) continue;
    if (live(chat).length + added.length >= MAX_GROUP) break;
    if (ex) await C.updateOne({ _id: chat._id }, { $set: { 'members.$[m].left': false, 'members.$[m].joined': now(), 'members.$[m].role': 'member', 'members.$[m].clearedBefore': now() } }, { arrayFilters: [{ 'm.uid': uid }] });
    else await C.updateOne({ _id: chat._id }, { $push: { members: { ...newMember(uid), clearedBefore: 0 } } });
    added.push(uid);
  }
  if (added.length) emit(live(chat).map((m) => m.uid).concat(added), 'member.added', { chatId: chat._id, userIds: added });
  return added;
}
const groupCard = (c, me) => ({ id: c._id, name: c.name, desc: c.desc || '', photo: c.photo || null, membersCount: live(c).length, joined: !!memOf(c, me), membersVisible: !!c.membersVisible });
const vPolicy = (v, f, opts) => { if (!opts.includes(v)) vErr(f, 'Invalid'); return v; };
async function setGroupPhoto(req, chat, mediaId) {
  if (chat.photoPid) await destroyAssets([{ publicId: chat.photoPid, resourceType: 'image' }]);
  if (!mediaId) return { photo: null, photoPid: null };
  const m = await MED.findOne({ _id: String(mediaId), ownerId: req.user._id, purpose: 'group_photo', status: 'ready' }); if (!m) fail(409, 'not_ready', 'That photo is not ready.');
  await MED.deleteOne({ _id: m._id }); return { photo: m.url, photoPid: m.publicId };
}
api.post('/groups', auth, rl('gcreate', 10, 86400e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'name', 'desc', 'sendPolicy', 'addPolicy', 'membersVisible', 'memberIds', 'photoMediaId']), me = req.user._id;
  const cid = text(b.clientId, 'clientId', { max: 80 }), key = me + ':' + cid, old = await C.findOne({ createKey: key });
  if (old) return res.status(200).json(await chatOut(old, req));
  const name = text(b.name, 'name', { max: 30, names: true }), desc = optText(b.desc, 'desc', 200);
  const sendPolicy = vPolicy(b.sendPolicy || 'everyone', 'sendPolicy', ['everyone', 'admins']), addPolicy = vPolicy(b.addPolicy || 'all', 'addPolicy', ['all', 'admins']);
  const ids = Array.isArray(b.memberIds) ? [...new Set(b.memberIds.map(String))].filter((i) => i !== me) : []; if (ids.length > 254) vErr('memberIds', 'Too many members');
  const fs = await friendSet(me, ids), bl = await blockedSet(me), good = (await U.find({ _id: { $in: ids }, status: 'active' }, { projection: { _id: 1 } }).toArray()).map((u) => u._id).filter((i) => fs.has(i) && !bl.has(i));
  const photo = b.photoMediaId ? await setGroupPhoto(req, {}, b.photoMediaId) : { photo: null, photoPid: null };
  const chat = { _id: rid('cht'), kind: 'group', createKey: key, name, nameLower: name.toLowerCase(), desc, photo: photo.photo, photoPid: photo.photoPid, sendPolicy, addPolicy, membersVisible: b.membersVisible !== false, ownerId: me, topics: ['General'], inviteToken: crypto.randomBytes(16).toString('hex'), discoverable: true, members: [newMember(me, 'owner'), ...good.map((i) => newMember(i))], disappearingMs: 0, pinnedMessageId: null, createdAt: now(), lastMessageAt: null };
  await C.insertOne(chat); emit(good, 'chat.update', { chatId: chat._id, new: true });
  res.status(201).json(await chatOut(chat, req));
}));
api.get('/groups/discover', auth, wrap(async (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 300), me = req.user._id; let f = { kind: 'group', discoverable: true };
  const t = q.match(/([a-f0-9]{32})\/?$/);
  if (t) f = { kind: 'group', inviteToken: t[1] }; else if (q) f.nameLower = new RegExp(esc(q.toLowerCase().slice(0, 60)));
  const l = await C.find(f).limit(30).toArray(); res.json({ items: l.map((c) => groupCard(c, me)), nextCursor: null });
}));
api.post('/groups/join', auth, rl('gjoin', 30, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['groupId', 'link']), me = req.user._id; let chat;
  if (b.groupId) chat = await C.findOne({ _id: String(b.groupId), kind: 'group', discoverable: true });
  else { const t = String(b.link || '').match(/([a-f0-9]{32})\/?$/); if (t) chat = await C.findOne({ inviteToken: t[1], kind: 'group' }); }
  if (!chat) fail(404, 'not_found', 'Group not found.');
  if (memOf(chat, me)) fail(409, 'already_exists', 'You are already in this group.');
  if (live(chat).length >= MAX_GROUP) fail(403, 'forbidden', 'This group is full.');
  await addMembers(chat, [me]); res.json(await chatOut(await C.findOne({ _id: chat._id }), req));
}));
api.get('/groups/:id/preview', auth, wrap(async (req, res) => { const c = await C.findOne({ _id: req.params.id, kind: 'group' }); if (!c || (!c.discoverable && !memOf(c, req.user._id))) fail(404, 'not_found', 'Group not found.'); res.json(groupCard(c, req.user._id)); }));
api.get('/groups/:id', auth, wrap(async (req, res) => { const { chat } = await getChat(req, req.params.id, false); if (chat.kind !== 'group') fail(404, 'not_found', 'Group not found.'); res.json(await chatOut(chat, req)); }));
api.patch('/groups/:id', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['name', 'desc', 'sendPolicy', 'addPolicy', 'membersVisible', 'photoMediaId']), { chat, mem } = await getChat(req, req.params.id, false);
  if (chat.kind !== 'group') fail(404, 'not_found', 'Group not found.'); if (!isAdmin(mem)) fail(403, 'forbidden', 'Only admins can change this.');
  const set = {};
  if ('name' in b) { set.name = text(b.name, 'name', { max: 30, names: true }); set.nameLower = set.name.toLowerCase(); }
  if ('desc' in b) set.desc = optText(b.desc, 'desc', 200);
  if ('sendPolicy' in b) set.sendPolicy = vPolicy(b.sendPolicy, 'sendPolicy', ['everyone', 'admins']);
  if ('addPolicy' in b) set.addPolicy = vPolicy(b.addPolicy, 'addPolicy', ['all', 'admins']);
  if ('membersVisible' in b) { if (typeof b.membersVisible !== 'boolean') vErr('membersVisible', 'Invalid'); set.membersVisible = b.membersVisible; }
  if ('photoMediaId' in b) Object.assign(set, await setGroupPhoto(req, chat, b.photoMediaId));
  if (Object.keys(set).length) await C.updateOne({ _id: chat._id }, { $set: set });
  const c2 = await C.findOne({ _id: chat._id }); tell(c2, 'group.update', { chatId: chat._id }); res.json(await chatOut(c2, req));
}));
api.get('/groups/:id/members', auth, wrap(async (req, res) => {
  const { chat, mem } = await getChat(req, req.params.id, false), me = req.user._id, skip = Math.max(0, +req.query.cursor || 0), per = 50;
  const all = live(chat).sort((a, b) => a.joined - b.joined), page = all.slice(skip, skip + per), us = await U.find({ _id: { $in: page.map((m) => m.uid) } }).toArray(), um = new Map(us.map((u) => [u._id, u]));
  res.json({ items: page.map((m) => { const u = um.get(m.uid); return { userId: m.uid, name: fullName(u), user: u ? u.user : '', avatar: u ? u.avatar || null : null, title: m.role === 'owner' ? 'Group Owner' : m.title || '', canManage: m.uid !== me && (mem.role === 'owner' || (mem.role === 'admin' && m.role === 'member')) }; }), nextCursor: skip + per < all.length ? String(skip + per) : null });
}));
api.post('/groups/:id/members', auth, rl('gadd', 60, 3600e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['userIds']), { chat, mem } = await getChat(req, req.params.id, false), me = req.user._id;
  if (chat.addPolicy === 'admins' && !isAdmin(mem)) fail(403, 'forbidden', 'Only admins can add members.');
  if (!Array.isArray(b.userIds) || !b.userIds.length || b.userIds.length > 50) vErr('userIds', 'Invalid');
  const ids = [...new Set(b.userIds.map(String))], fs = await friendSet(me, ids), bl = await blockedSet(me), ok = [], skipped = [];
  const us = new Set((await U.find({ _id: { $in: ids }, status: 'active' }, { projection: { _id: 1 } }).toArray()).map((u) => u._id));
  for (const i of ids) { if (!us.has(i) || !fs.has(i)) skipped.push({ userId: i, reason: 'not_a_friend' }); else if (bl.has(i)) skipped.push({ userId: i, reason: 'blocked' }); else if (memOf(chat, i)) skipped.push({ userId: i, reason: 'already_member' }); else ok.push(i); }
  res.json({ added: await addMembers(chat, ok), skipped });
}));
api.delete('/groups/:id/members/:userId', auth, wrap(async (req, res) => {
  const { chat, mem } = await getChat(req, req.params.id, false), t = memOf(chat, req.params.userId);
  if (!t || t.uid === req.user._id) fail(404, 'not_found', 'Member not found.');
  if (!(mem.role === 'owner' || (mem.role === 'admin' && t.role === 'member'))) fail(403, 'forbidden', 'You can\'t remove this member.');
  await leaveGroup(chat, t.uid); res.json({});
}));
api.post('/groups/:id/leave', auth, wrap(async (req, res) => { const { chat } = await getChat(req, req.params.id, false); if (chat.kind !== 'group') fail(404, 'not_found', 'Group not found.'); await leaveGroup(chat, req.user._id); res.json({}); }));
api.put('/groups/:id/members/:userId/title', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['title']), { chat, mem } = await getChat(req, req.params.id, false), t = memOf(chat, req.params.userId);
  if (mem.role !== 'owner') fail(403, 'forbidden', 'Only the owner can do this.'); if (!t || t.role === 'owner') fail(404, 'not_found', 'Member not found.');
  let set;
  if (b.title === null) set = { 'members.$[m].role': 'member', 'members.$[m].title': '' };
  else { const ti = text(b.title, 'title', { max: 20, names: true }).replace(/\s+/g, ' '); if (/owner/i.test(ti)) vErr('title', 'That title is reserved for the group owner'); set = { 'members.$[m].role': 'admin', 'members.$[m].title': ti }; }
  await C.updateOne({ _id: chat._id }, { $set: set }, { arrayFilters: [{ 'm.uid': t.uid }] }); tell(chat, 'member.role', { chatId: chat._id, userId: t.uid }); res.json({});
}));
api.post('/groups/:id/topics', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['name']), { chat, mem } = await getChat(req, req.params.id, false); if (!isAdmin(mem)) fail(403, 'forbidden', 'Only admins can create topics.');
  const n = text(b.name, 'name', { max: 24, names: true }), tp = chat.topics || ['General'];
  if (tp.some((x) => x.toLowerCase() === n.toLowerCase())) fail(409, 'already_exists', 'That topic exists.'); if (tp.length >= 20) fail(422, 'validation_error', 'Too many topics.');
  await C.updateOne({ _id: chat._id }, { $push: { topics: n } }); tell(chat, 'group.update', { chatId: chat._id }); res.json({ items: [...tp, n] });
}));
api.get('/groups/:id/topics', auth, wrap(async (req, res) => { const { chat } = await getChat(req, req.params.id, false); res.json({ items: chat.topics || ['General'] }); }));
api.get('/groups/:id/invite-link', auth, wrap(async (req, res) => { const { chat } = await getChat(req, req.params.id, false); res.json({ link: inviteLink(chat) }); }));
api.post('/groups/:id/invite-link/reset', auth, wrap(async (req, res) => {
  const { chat, mem } = await getChat(req, req.params.id, false); if (!isAdmin(mem)) fail(403, 'forbidden', 'Only admins can do this.');
  const t = crypto.randomBytes(16).toString('hex'); await C.updateOne({ _id: chat._id }, { $set: { inviteToken: t } }); res.json({ link: inviteLink({ ...chat, inviteToken: t }) });
}));
api.post('/groups/:id/report', auth, rl('report', 10, 86400e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['reason', 'details']); if (!(await C.findOne({ _id: req.params.id, kind: 'group' }))) fail(404, 'not_found', 'Group not found.');
  await RP.insertOne({ _id: rid('rep'), reporter: req.user._id, targetType: 'group', targetId: req.params.id, reason: text(b.reason, 'reason', { max: 40 }), details: optText(b.details, 'details', 500), status: 'open', created: now() }); res.status(201).json({});
}));

/* ============================ STORIES (STATUS, 24h) ============================ */
async function storiesOut(list, me) {
  if (!list.length) return [];
  const mm = new Map((await MED.find({ _id: { $in: list.map((s) => s.mediaId).filter(Boolean) } }).toArray()).map((m) => [m._id, m]));
  const nm = new Map((await U.find({ _id: { $in: [...new Set(list.map((s) => s.userId))] } }, { projection: { first: 1, last: 1 } }).toArray()).map((u) => [u._id, fullName(u)]));
  const cc = new Map((await SC.aggregate([{ $match: { storyId: { $in: list.map((s) => s._id) } } }, { $group: { _id: '$storyId', n: { $sum: 1 } } }]).toArray()).map((x) => [x._id, x.n]));
  return list.map((s) => {
    const m = s.mediaId ? mm.get(s.mediaId) : null, o = { id: s._id, userId: s.userId, name: nm.get(s.userId) || '', kind: s.kind, text: s.text || '', bg: s.bg == null ? null : s.bg, mood: s.mood || null, ts: s.ts, expiresAt: s.expiresAt, likes: s.likes.length, liked: s.likes.includes(me), comments: cc.get(s._id) || 0, viewed: s.userId === me || s.views.some((v) => v.uid === me) };
    if (s.kind === 'media' && m) o.media = { type: m.kind, url: m.url, thumb: thumbOf(m), poster: m.poster || null, w: m.w || null, h: m.h || null, dur: m.dur || null };
    if (s.kind === 'audio' && m) o.audio = { url: m.url, dur: m.dur || 0, peaks: s.peaks || [] };
    if (s.userId === me) o.views = s.views.length;
    return o;
  });
}
async function friendIds(me) { const l = await FR.find({ $or: [{ a: me }, { b: me }] }).toArray(), bl = await blockedSet(me); return l.map((f) => (f.a === me ? f.b : f.a)).filter((i) => !bl.has(i)); }
async function removeStories(list) {
  if (!list.length) return;
  await releaseMedia(list.map((s) => s.mediaId).filter(Boolean));
  const ids = list.map((s) => s._id); await SC.deleteMany({ storyId: { $in: ids } }); await ST.deleteMany({ _id: { $in: ids } });
}
async function loadStory(req, id) {
  const s = await ST.findOne({ _id: String(id) }), me = req.user._id;
  if (!s || s.expiresAt <= now()) fail(404, 'not_found', 'Status not found.');
  if (s.userId !== me && (!(await isFriend(me, s.userId)) || (await blockedEither(me, s.userId)))) fail(404, 'not_found', 'Status not found.');
  return s;
}
api.get('/stories', auth, wrap(async (req, res) => {
  const me = req.user._id, fids = await friendIds(me);
  const mine = await ST.find({ userId: me, expiresAt: { $gt: now() } }).sort({ ts: 1 }).toArray(), theirs = fids.length ? await ST.find({ userId: { $in: fids }, expiresAt: { $gt: now() } }).sort({ ts: 1 }).toArray() : [];
  const out = await storiesOut([...mine, ...theirs], me), byId = new Map(out.map((s) => [s.id, s])), groups = new Map();
  theirs.forEach((s) => { if (!groups.has(s.userId)) groups.set(s.userId, []); groups.get(s.userId).push(byId.get(s._id)); });
  const us = new Map((await U.find({ _id: { $in: [...groups.keys()] } }).toArray()).map((u) => [u._id, u]));
  const friends = [...groups.entries()].map(([uid, items]) => ({ userId: uid, name: fullName(us.get(uid)), avatar: (us.get(uid) || {}).avatar || null, seen: items.every((i) => i.viewed), items })).sort((a, b) => a.seen - b.seen);
  res.json({ mine: mine.map((s) => byId.get(s._id)), friends });
}));
api.post('/stories', auth, rl('story', 30, 86400e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'kind', 'text', 'bg', 'mood', 'mediaId', 'peaks']), me = req.user._id, cid = text(b.clientId, 'clientId', { max: 80 });
  const old = await ST.findOne({ userId: me, clientId: cid }); if (old) return res.status(200).json((await storiesOut([old], me))[0]);
  if (!['text', 'media', 'audio'].includes(b.kind)) vErr('kind', 'Invalid');
  if (b.mood && !MOODS.includes(b.mood)) vErr('mood', 'Invalid');
  const ts = now(), s = { _id: rid('sty'), userId: me, clientId: cid, kind: b.kind, text: '', bg: null, mood: b.mood || null, mediaId: null, peaks: null, ts, expiresAt: ts + STORY_TTL, likes: [], views: [] };
  if (b.kind === 'text') { s.text = text(b.text, 'text', { max: 700 }); if (!isInt(b.bg, 0, 4)) vErr('bg', 'Invalid'); s.bg = b.bg; }
  else {
    const m = await ownMedia(me, b.mediaId, b.kind === 'media' ? ['image', 'video'] : ['audio'], null, 'mediaId');
    if (m.purpose !== (b.kind === 'media' ? 'story_media' : 'story_voice') || m.attached || now() - m.created > 2 * 3600e3) fail(409, 'not_ready', 'That upload cannot be used.');
    s.mediaId = m._id; s.text = m.caption || optText(b.text, 'text', b.kind === 'media' ? 120 : 700); if (!s.mood && m.mood) s.mood = m.mood;
    if (b.kind === 'audio') s.peaks = vPeaks(b.peaks, 40);
  }
  await ST.insertOne(s); if (s.mediaId) await MED.updateOne({ _id: s.mediaId }, { $set: { attached: true }, $inc: { refs: 1 } });
  const out = (await storiesOut([s], me))[0]; emit(await friendIds(me), 'story.new', { story: out });
  res.status(201).json(out);
}));
api.delete('/stories/:id', auth, wrap(async (req, res) => {
  const s = await ST.findOne({ _id: req.params.id, userId: req.user._id }); if (!s) fail(404, 'not_found', 'Status not found.');
  await removeStories([s]); emit(await friendIds(req.user._id), 'story.deleted', { storyId: s._id }); res.json({});
}));
api.post('/stories/:id/view', auth, wrap(async (req, res) => {
  const s = await loadStory(req, req.params.id), me = req.user._id;
  if (s.userId !== me) { const r = await ST.updateOne({ _id: s._id, 'views.uid': { $ne: me } }, { $push: { views: { uid: me, ts: now() } } }); if (r.modifiedCount) emit([s.userId], 'story.activity', { storyId: s._id, kind: 'view', count: s.views.length + 1 }); }
  res.json({});
}));
api.get('/stories/:id/viewers', auth, wrap(async (req, res) => {
  const s = await ST.findOne({ _id: req.params.id, userId: req.user._id, expiresAt: { $gt: now() } }); if (!s) fail(404, 'not_found', 'Status not found.');
  const us = new Map((await U.find({ _id: { $in: s.views.map((v) => v.uid) } }).toArray()).map((u) => [u._id, u]));
  res.json({ items: s.views.filter((v) => us.has(v.uid)).map((v) => ({ userId: v.uid, name: fullName(us.get(v.uid)), avatar: us.get(v.uid).avatar || null, ts: v.ts, liked: s.likes.includes(v.uid) })) });
}));
api.put('/stories/:id/like', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['liked']), s = await loadStory(req, req.params.id), me = req.user._id;
  if (s.userId === me) fail(403, 'forbidden', 'You can\'t like your own status.'); if (typeof b.liked !== 'boolean') vErr('liked', 'Invalid');
  await ST.updateOne({ _id: s._id }, b.liked ? { $addToSet: { likes: me } } : { $pull: { likes: me } });
  const n = await ST.findOne({ _id: s._id }); emit([s.userId], 'story.activity', { storyId: s._id, kind: 'like', count: n.likes.length }); res.json({ likes: n.likes.length, liked: b.liked });
}));
api.get('/stories/:id/comments', auth, wrap(async (req, res) => {
  const s = await loadStory(req, req.params.id), l = await SC.find({ storyId: s._id }).sort({ ts: 1 }).limit(200).toArray(), us = new Map((await U.find({ _id: { $in: l.map((c) => c.userId) } }).toArray()).map((u) => [u._id, u]));
  res.json({ items: l.map((c) => ({ id: c._id, userId: c.userId, name: fullName(us.get(c.userId)), avatar: (us.get(c.userId) || {}).avatar || null, text: c.text, ts: c.ts })), nextCursor: null });
}));
api.post('/stories/:id/comments', auth, rl('scomment', 20, 60e3, 'user'), wrap(async (req, res) => {
  const b = strictBody(req, ['clientId', 'text']), s = await loadStory(req, req.params.id), me = req.user._id, cid = text(b.clientId, 'clientId', { max: 80 });
  let c = await SC.findOne({ userId: me, clientId: cid }), code = 200;
  if (!c) { c = { _id: rid('scm'), storyId: s._id, userId: me, clientId: cid, text: text(b.text, 'text', { max: 100 }), ts: now() }; await SC.insertOne(c); code = 201; emit([s.userId], 'story.activity', { storyId: s._id, kind: 'comment', count: await SC.countDocuments({ storyId: s._id }) }); }
  res.status(code).json({ id: c._id, userId: me, name: fullName(req.user), avatar: req.user.avatar || null, text: c.text, ts: c.ts });
}));
api.delete('/stories/:storyId/comments/:id', auth, wrap(async (req, res) => {
  const c = await SC.findOne({ _id: req.params.id, storyId: req.params.storyId }), s = c && (await ST.findOne({ _id: c.storyId }));
  if (!c || !s || (c.userId !== req.user._id && s.userId !== req.user._id)) fail(404, 'not_found', 'Comment not found.'); await SC.deleteOne({ _id: c._id }); res.json({});
}));

/* ================== SETTINGS, TRANSLATE, APP INFO, LEGAL ================== */
const WALLPAPERS = 'default midnight sunset ocean forest aurora candy sand dots grid stripes waves'.split(' ');
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
api.get('/me/settings', auth, wrap(async (req, res) => res.json(req.user.settings || {})));
api.put('/me/settings', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['theme', 'wallpaper', 'chatColor', 'notifSound', 'lowData', 'quietHours', 'timezone']), set = {};
  if ('theme' in b) { if (!['system', 'light', 'dark'].includes(b.theme)) vErr('theme', 'Invalid'); set['settings.theme'] = b.theme; }
  if ('wallpaper' in b) { if (!WALLPAPERS.includes(b.wallpaper)) vErr('wallpaper', 'Invalid'); set['settings.wallpaper'] = b.wallpaper; }
  if ('chatColor' in b) { if (!isInt(b.chatColor, 0, 4)) vErr('chatColor', 'Invalid'); set['settings.chatColor'] = b.chatColor; }
  for (const k of ['notifSound', 'lowData']) if (k in b) { if (typeof b[k] !== 'boolean') vErr(k, 'Invalid'); set['settings.' + k] = b[k]; }
  if ('quietHours' in b) { const q = b.quietHours; if (!q || typeof q.on !== 'boolean' || !HHMM.test(q.start) || !HHMM.test(q.end) || q.start === q.end) vErr('quietHours', 'Invalid times'); set['settings.quietHours'] = { on: q.on, start: q.start, end: q.end }; }
  if ('timezone' in b) { try { new Intl.DateTimeFormat('en', { timeZone: b.timezone }); } catch { vErr('timezone', 'Invalid'); } set['settings.timezone'] = b.timezone; }
  if (Object.keys(set).length) await U.updateOne({ _id: req.user._id }, { $set: set });
  res.json((await U.findOne({ _id: req.user._id })).settings);
}));
const tcache = new Map(), TLANG = ['en', 'yo', 'ha', 'ig', 'fr'];
async function translateText(txt, to) {
  if (CONFIG.TRANSLATE_API_KEY) {
    const r = await fetch('https://translation.googleapis.com/language/translate/v2?key=' + CONFIG.TRANSLATE_API_KEY, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ q: txt, target: to, format: 'text' }) });
    const j = await r.json(); if (!r.ok) throw new Error('translate ' + r.status); return j.data.translations[0].translatedText;
  }
  const parts = txt.match(/[\s\S]{1,450}(?:\s|$)/g) || [txt], out = [];
  for (const p of parts.slice(0, 3)) {
    const r = await fetch('https://api.mymemory.translated.net/get?q=' + encodeURIComponent(p) + '&langpair=' + encodeURIComponent('Autodetect|' + to)), j = await r.json();
    if (!r.ok || !j.responseData || typeof j.responseData.translatedText !== 'string') throw new Error('translate failed'); out.push(j.responseData.translatedText);
  }
  return out.join(' ');
}
api.post('/translate', auth, wrap(async (req, res) => {
  const b = strictBody(req, ['text', 'to']); const t = text(b.text, 'text', { max: 5000 }); if (!TLANG.includes(b.to)) vErr('to', 'Invalid');
  const me = req.user._id; for (const [k, mx, w] of [['tr1', 20, 60e3], ['tr2', 200, 86400e3]]) { const r = hit(k + ':' + me, mx, w); if (!r.ok) fail(429, 'quota_exceeded', 'Translation limit reached.', { retry: r.retry }); }
  const key = sha(t + '|' + b.to); if (tcache.has(key)) return res.json({ text: tcache.get(key) });
  let out; try { out = await translateText(t, b.to); } catch (e) { logErr('translate', e); fail(503, 'unavailable', 'Translation is unavailable right now.'); }
  if (tcache.size > 2000) tcache.delete(tcache.keys().next().value); tcache.set(key, out); res.json({ text: out });
}));
api.get('/app/version', (req, res) => res.json({ latest: CONFIG.VERSION, minSupported: 34, notes: 'Latest version', url: null }));
api.get('/legal/:doc', (req, res) => {
  if (!['privacy', 'terms'].includes(req.params.doc)) fail(404, 'not_found', 'Not found.');
  res.json({ version: '2026-01-01', title: req.params.doc === 'privacy' ? 'Privacy policy' : 'Terms of use', sections: [['Notice', 'Placeholder text. Replace with your real legal text before launch.']] });
});

/* ====================== ERRORS ====================== */
api.use((req, res, next) => next(new HttpError(404, 'not_found', 'Not found.')));
app.use((req, res, next) => next(new HttpError(404, 'not_found', 'Not found.')));
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  let status = 500, code = 'server_error', message = 'Something went wrong. Please try again.', extra = {};
  if (err instanceof HttpError) ({ status, code, message, extra } = err);
  else if (err && err.type === 'entity.parse.failed') { status = 400; code = 'validation_error'; message = 'Invalid JSON.'; }
  else if (err && err.type === 'entity.too.large') { status = 413; code = 'payload_too_large'; message = 'Request is too large.'; }
  else logErr(req.method + ' ' + req.path, err);
  if (extra.retry !== undefined && (status === 429 || status === 423)) res.set('Retry-After', String(extra.retry));
  const body = { error: { code, message } }; if (extra.fields) body.error.fields = extra.fields; if (extra.reason) body.error.reason = extra.reason;
  res.status(status).json(body);
});

/* ========================= ERASE A USER COMPLETELY ========================= */
const wiping = new Set();
async function wipeUser(uid) {
  if (wiping.has(uid)) return; wiping.add(uid);
  try {
    await destroyByTag('uid_' + uid); // every file this person ever uploaded (chat media, voice, docs, statuses, avatar)
    await removeStories(await ST.find({ userId: uid }).toArray()); await SC.deleteMany({ userId: uid });
    await ST.updateMany({ likes: uid }, { $pull: { likes: uid } }); await ST.updateMany({ 'views.uid': uid }, { $pull: { views: { uid } } });
    for (const c of await C.find({ 'members.uid': uid }).toArray()) { if (c.kind === 'dm') await deleteChatFully(c); else await leaveGroup(c, uid, true); }
    const mine = await MSG.find({ senderId: uid }, { projection: { _id: 1 } }).toArray(), mids = mine.map((m) => m._id);
    if (mids.length) { await C.updateMany({ pinnedMessageId: { $in: mids } }, { $set: { pinnedMessageId: null } }); await RM.deleteMany({ messageId: { $in: mids } }); }
    await MED.deleteMany({ ownerId: uid }); await MSG.deleteMany({ senderId: uid });
    await MSG.updateMany({ 'replyTo.senderId': uid }, { $set: { replyTo: null } });
    for (const f of ['reactions', 'poll.votes', 'event.rsvp']) await MSG.updateMany({ [f + '.' + uid]: { $exists: true } }, { $unset: { [f + '.' + uid]: '' } });
    for (const f of ['starredBy', 'hiddenFor', 'deliveredTo', 'readBy']) await MSG.updateMany({ [f]: uid }, { $pull: { [f]: uid } });
    await MSG.updateMany({ 'todo.items.doneBy': uid }, { $set: { 'todo.items.$[i].doneBy': null, 'todo.items.$[i].doneAt': null } }, { arrayFilters: [{ 'i.doneBy': uid }] });
    await FR.deleteMany({ $or: [{ a: uid }, { b: uid }] }); await BL.deleteMany({ $or: [{ blocker: uid }, { blocked: uid }] });
    await RM.deleteMany({ userId: uid }); await SCH.deleteMany({ userId: uid }); await UP.deleteMany({ uid }); await RP.deleteMany({ $or: [{ reporter: uid }, { targetId: uid }] }); await S.deleteMany({ uid });
    await U.deleteOne({ _id: uid }); // the profile (username, email, everything) goes last
  } finally { wiping.delete(uid); }
}

/* ================================ BACKGROUND JOBS ============================ */
const guard = (name, fn) => { let busy = false; return async () => { if (busy) return; busy = true; try { await fn(); } catch (e) { logErr('job ' + name, e); } finally { busy = false; } }; };
async function sweepExpiredMessages() {
  const l = await MSG.find({ exp: { $lte: now() }, deleted: { $ne: true } }).limit(500).toArray(); if (!l.length) return;
  await releaseMedia(l.flatMap(mediaIdsOf)); const ids = l.map((m) => m._id); await MSG.deleteMany({ _id: { $in: ids } }); await RM.deleteMany({ messageId: { $in: ids } });
  const by = {}; l.forEach((m) => (by[m.chatId] = by[m.chatId] || []).push(m._id));
  for (const [cid, ms] of Object.entries(by)) { const c = await C.findOne({ _id: cid }); if (!c) continue; if (c.pinnedMessageId && ms.includes(c.pinnedMessageId)) await C.updateOne({ _id: cid }, { $set: { pinnedMessageId: null } }); tell(c, 'message.expired', { chatId: cid, messageIds: ms }); }
}
async function sweepStories() { // statuses live exactly STORY_TTL_HOURS (24h): Cloudinary file + text + comments are all removed
  for (;;) { const l = await ST.find({ expiresAt: { $lte: now() } }).limit(200).toArray(); if (!l.length) break; await removeStories(l); }
}
async function sweepCloudinaryStatuses() { // safety net: any status asset still on Cloudinary past its expiry tag is deleted
  for (const rt of ['image', 'video']) {
    let cursor; do {
      const r = await cloudinary.api.resources_by_tag('status', { resource_type: rt, max_results: 500, tags: true, next_cursor: cursor }), dead = [];
      for (const x of r.resources || []) { const t = (x.tags || []).find((g) => g.startsWith('exp_')), exp = t ? +t.slice(4) * 1000 : new Date(x.created_at).getTime() + STORY_TTL + 3 * 3600e3; if (exp < now()) dead.push({ publicId: x.public_id, resourceType: rt }); }
      if (dead.length) { await destroyAssets(dead); await MED.deleteMany({ publicId: { $in: dead.map((d) => d.publicId) } }); }
      cursor = r.next_cursor;
    } while (cursor);
  }
}
async function sweepOrphans() { // uploaded but never attached to a message/story: removed after 24h; old tombstones after 30 days
  const old = await MED.find({ attached: false, created: { $lt: now() - 86400e3 } }).limit(200).toArray();
  if (old.length) { await destroyAssets(old.map((m) => ({ publicId: m.publicId, resourceType: m.resourceType }))); await MED.deleteMany({ _id: { $in: old.map((m) => m._id) } }); }
  await MSG.deleteMany({ deleted: true, ts: { $lt: now() - 30 * 86400e3 } });
}
async function runScheduled() {
  for (;;) {
    const r = await SCH.findOneAndUpdate({ status: 'pending', at: { $lte: now() } }, { $set: { status: 'sending' } }), s = r && r.value !== undefined ? r.value : r; if (!s) break;
    try { const chat = await C.findOne({ _id: s.chatId }), u = await U.findOne({ _id: s.userId, status: 'active' }); if (!chat || !u) throw new Error('gone'); await postMessage(chat, u, { clientId: 'sch_' + s._id, kind: 'text', text: s.text }); await SCH.updateOne({ _id: s._id }, { $set: { status: 'sent' } }); }
    catch (e) { await SCH.updateOne({ _id: s._id }, { $set: { status: 'failed', error: String(e.message || e).slice(0, 100) } }); emit([s.userId], 'scheduled.failed', { id: s._id, chatId: s.chatId }); }
  }
}
async function runReminders() {
  for (;;) {
    const r = await RM.findOneAndUpdate({ status: 'pending', at: { $lte: now() } }, { $set: { status: 'fired' } }), x = r && r.value !== undefined ? r.value : r; if (!x) break;
    const m = await MSG.findOne({ _id: x.messageId }), c = await C.findOne({ _id: x.chatId }), mem = c && memOf(c, x.userId); if (!m || !mem) continue;
    emit([x.userId], 'reminder', { reminder: { id: x._id, at: x.at, messageId: x.messageId, chatId: x.chatId }, preview: mem.locked ? 'Reminder: open to view' : 'Reminder: ' + previewOf(m).slice(0, 80) });
  }
}
const retryWipes = async () => { for (const u of await U.find({ status: 'deleted' }).limit(5).toArray()) await wipeUser(u._id); };
function startJobs() {
  const J = [['expiry', sweepExpiredMessages, 30e3], ['stories', sweepStories, 60e3], ['scheduled', runScheduled, 5e3], ['reminders', runReminders, 15e3], ['cld-status', sweepCloudinaryStatuses, 30 * 60e3], ['orphans', sweepOrphans, 3600e3], ['wipes', retryWipes, 300e3]];
  for (const [n, f, ms] of J) { const g = guard(n, f); setTimeout(g, 3000); setInterval(g, ms).unref(); } // run once at boot too (Render may have been asleep)
}

/* ================================== WEBSOCKET ================================ */
function startWs(server) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 }), typingAt = new Map();
  server.on('upgrade', (req, socket, head) => {
    if (!String(req.url).startsWith('/api/v1/ws')) return socket.destroy();
    const o = req.headers.origin;
    if (o && !originAllowed(o)) { let same = false; try { same = new URL(o).host === req.headers.host; } catch {} if (!same) { socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); return socket.destroy(); } }
    wss.handleUpgrade(req, socket, head, (ws) => onConn(ws, req));
  });
  async function onConn(ws, req) {
    ws.isAlive = true; ws.on('pong', () => { ws.isAlive = true; }); ws.on('error', () => {});
    let uid = null; const attach = (u) => { uid = u._id; let set = sockets.get(uid); if (!set) sockets.set(uid, (set = new Set())); if (set.size >= 5) { ws.close(4429, 'too many'); return false; } set.add(ws); ws.send(JSON.stringify({ t: 'ready', id: rid('ev'), ts: now(), d: {} })); return true; };
    const first = await sessionFromToken(getToken(req)).catch(() => null); if (first) attach(first.u);
    const timer = setTimeout(() => { if (!uid) ws.close(4401, 'unauthenticated'); }, 5000);
    ws.on('message', async (raw) => {
      let f; try { f = JSON.parse(raw.toString()); } catch { return; }
      if (!f || typeof f.t !== 'string') return;
      try {
        if (!uid) { if (f.t === 'auth' && f.d) { const r = await sessionFromToken(String(f.d.token || '')); if (r) attach(r.u); else ws.close(4401, 'unauthenticated'); } return; }
        const d = f.d || {};
        if (f.t === 'ping') ws.send(JSON.stringify({ t: 'pong', ts: now() }));
        else if (f.t === 'resume') ws.send(JSON.stringify({ t: 'resync', id: rid('ev'), ts: now(), d: {} }));
        else if (f.t === 'typing') {
          const k = uid + ':' + d.chatId; if (now() - (typingAt.get(k) || 0) < 2000) return; typingAt.set(k, now()); if (typingAt.size > 5000) typingAt.clear();
          const c = await C.findOne({ _id: String(d.chatId) }); if (!c || !memOf(c, uid)) return;
          emit(live(c).filter((m) => m.uid !== uid).map((m) => m.uid), 'typing', c.kind === 'dm' ? { chatId: c._id, userId: uid, on: !!d.on } : { chatId: c._id, on: !!d.on });
        } else if (f.t === 'ack') {
          const m = await MSG.findOne({ _id: String(d.messageId) }); if (!m || m.senderId === uid) return; const c = await C.findOne({ _id: m.chatId }); if (!c || !memOf(c, uid)) return;
          await MSG.updateOne({ _id: m._id }, { $addToSet: { deliveredTo: uid }, $set: { upd: now() } }); emit([m.senderId], 'message.status', { chatId: c._id, messageIds: [m._id], status: 'delivered' });
        }
      } catch (e) { logErr('ws', e); }
    });
    ws.on('close', () => { clearTimeout(timer); if (uid) { const s = sockets.get(uid); if (s) { s.delete(ws); if (!s.size) sockets.delete(uid); } U.updateOne({ _id: uid }, { $set: { lastSeenAt: now() } }).catch(() => {}); } });
  }
  setInterval(() => { for (const ws of wss.clients) { if (!ws.isAlive) { ws.terminate(); continue; } ws.isAlive = false; try { ws.ping(); } catch {} } }, 25e3).unref();
}

/* ================================== START ==================================== */
(async () => {
  await initDb();
  const server = http.createServer(app);
  startWs(server); startJobs();
  server.listen(CONFIG.PORT, '0.0.0.0', () => console.log('Pinkgrey API listening on ' + CONFIG.PORT));
  const stop = () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 8000).unref(); };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
})().catch((e) => { console.error('Fatal startup error:', e); process.exit(1); });
process.on('unhandledRejection', (e) => logErr('unhandledRejection', e));
