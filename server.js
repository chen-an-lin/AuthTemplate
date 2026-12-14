require('dotenv').config();
const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const passport = require('passport');
const bcrypt = require('bcryptjs');
const { DatabaseSync } = require('node:sqlite'); // Node 內建，不需編譯
const { authenticator } = require('otplib');
const QRCode = require('qrcode');

const {
  PORT = 3000, BASE_URL = 'http://localhost:3000', SESSION_SECRET, APP_NAME = 'MyApp',
  GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, FACEBOOK_APP_ID, FACEBOOK_APP_SECRET,
  LINE_CHANNEL_ID, LINE_CHANNEL_SECRET,
} = process.env;
if (!SESSION_SECRET) throw new Error('請在 .env 設定 SESSION_SECRET');
const { TURNSTILE_SITE_KEY, TURNSTILE_SECRET } = process.env;
const isProd = BASE_URL.startsWith('https');

/* ---------- 資料庫 ---------- */
const db = new DatabaseSync('app.db');
db.exec(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  provider TEXT NOT NULL,            -- email / google / facebook / line
  provider_id TEXT NOT NULL,         -- email 登入時存信箱，社群登入存對方的使用者 ID
  email TEXT, name TEXT,
  password_hash TEXT,
  totp_secret TEXT, totp_enabled INTEGER DEFAULT 0,
  UNIQUE (provider, provider_id))`);
// 舊資料庫補上新欄位：頭像、第三方回傳的原始資料（JSON）
const cols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
for (const c of ['avatar', 'profile_json']) if (!cols.includes(c)) db.exec(`ALTER TABLE users ADD COLUMN ${c} TEXT`);
const getUser = (id) => (id ? db.prepare('SELECT * FROM users WHERE id=?').get(id) : null);

/* ---------- 社群登入（Google / Facebook / LINE）---------- */
// id_token 是我們直接向平台 token 端點（HTTPS）換來的，只解出內容、不另外驗簽
const decodeJwt = (t) => { try { return JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString()); } catch { return null; } };

const enabled = [];
function social(name, Strategy, options) {
  passport.use(name, new Strategy({ ...options, callbackURL: `${BASE_URL}/auth/${name}/callback`, state: true },
    (_at, _rt, params, profile, done) => {
      const idToken = params.id_token ? decodeJwt(params.id_token) : null; // LINE 的信箱只放在 id_token 裡
      const email = profile.emails?.[0]?.value || idToken?.email || null;
      const avatar = profile.photos?.[0]?.value || profile._json?.pictureUrl || idToken?.picture || null;
      const raw = JSON.stringify({ ...profile._json, ...(idToken && { id_token: idToken }) });
      let u = db.prepare('SELECT * FROM users WHERE provider=? AND provider_id=?').get(name, profile.id);
      if (u) { // 每次登入都更新成平台最新的資料
        db.prepare('UPDATE users SET email=?, name=?, avatar=?, profile_json=? WHERE id=?')
          .run(email, profile.displayName || null, avatar, raw, u.id);
      } else {
        u = { id: db.prepare('INSERT INTO users (provider, provider_id, email, name, avatar, profile_json) VALUES (?,?,?,?,?,?)')
          .run(name, profile.id, email, profile.displayName || null, avatar, raw).lastInsertRowid };
      }
      done(null, getUser(u.id));
    }));
  enabled.push(name);
}
if (GOOGLE_CLIENT_ID) social('google', require('passport-google-oauth20').Strategy,
  { clientID: GOOGLE_CLIENT_ID, clientSecret: GOOGLE_CLIENT_SECRET, scope: ['profile', 'email'] });
if (FACEBOOK_APP_ID) social('facebook', require('passport-facebook').Strategy,
  { clientID: FACEBOOK_APP_ID, clientSecret: FACEBOOK_APP_SECRET, profileFields: ['id', 'displayName', 'emails', 'picture.type(large)'], scope: ['email'] });
if (LINE_CHANNEL_ID) social('line', require('passport-line-auth').Strategy,
  { channelID: LINE_CHANNEL_ID, channelSecret: LINE_CHANNEL_SECRET, scope: ['profile', 'openid', 'email'] });

/* ---------- App ---------- */
const app = express();
if (isProd) app.set('trust proxy', 1);
app.use(express.json());
app.use(session({
  secret: SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 7 * 24 * 3600 * 1000 },
})); // 正式環境建議改用 connect-sqlite3 / Redis 等持久化 session store
app.use(passport.initialize());
app.use(express.static('public'));

for (const p of enabled) {
  app.get(`/auth/${p}`, passport.authenticate(p, { session: false }));
  app.get(`/auth/${p}/callback`,
    passport.authenticate(p, { session: false, failureRedirect: '/?error=oauth' }),
    (req, res) => req.session.regenerate(() => { req.session.userId = req.user.id; res.redirect('/'); }));
}

/* ---------- 信箱登入 + 二次認證（Google Authenticator / TOTP）---------- */
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });

// 防機器人驗證（Cloudflare Turnstile）：沒設定金鑰就略過；設定了但驗證失敗一律拒絕
async function captcha(req, res, next) {
  if (!TURNSTILE_SECRET) return next();
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: TURNSTILE_SECRET, response: String(req.body.captcha || ''), remoteip: req.ip }),
    });
    if ((await r.json()).success) return next();
  } catch (e) { console.error('Turnstile 驗證請求失敗：', e.message); }
  res.status(400).json({ error: '請先完成「我不是機器人」驗證' });
}

const setupPayload = async (u) => ({
  step: 'setup', // 第一次綁定：顯示 QR Code
  qr: await QRCode.toDataURL(authenticator.keyuri(u.email, APP_NAME, u.totp_secret)),
  secret: u.totp_secret,
});
async function nextStep(req, res, u) {
  req.session.pending2fa = u.id; // 密碼正確，但還沒通過二次認證，不算登入
  res.json(u.totp_enabled ? { step: 'verify' } : await setupPayload(u));
}

app.post('/auth/register', limiter, captcha, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: '信箱格式不正確' });
  if (password.length < 8) return res.status(400).json({ error: '密碼至少 8 個字元' });
  if (db.prepare("SELECT 1 FROM users WHERE provider='email' AND provider_id=?").get(email))
    return res.status(409).json({ error: '此信箱已註冊' });
  const r = db.prepare("INSERT INTO users (provider, provider_id, email, password_hash, totp_secret) VALUES ('email',?,?,?,?)")
    .run(email, email, bcrypt.hashSync(password, 12), authenticator.generateSecret());
  await nextStep(req, res, getUser(r.lastInsertRowid));
});

app.post('/auth/login', limiter, captcha, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const u = db.prepare("SELECT * FROM users WHERE provider='email' AND provider_id=?").get(email);
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.password_hash))
    return res.status(401).json({ error: '信箱或密碼錯誤' });
  await nextStep(req, res, u);
});

app.post('/auth/2fa', limiter, (req, res) => {
  const u = getUser(req.session.pending2fa);
  if (!u) return res.status(401).json({ error: '請先輸入信箱與密碼' });
  if (!authenticator.check(String(req.body.code || '').replace(/\s/g, ''), u.totp_secret))
    return res.status(401).json({ error: '驗證碼錯誤或已過期' });
  db.prepare('UPDATE users SET totp_enabled=1 WHERE id=?').run(u.id);
  req.session.regenerate(() => { req.session.userId = u.id; res.json({ ok: true }); });
});

/* ---------- 其他 ---------- */
app.get('/api/config', (_req, res) => res.json({ turnstileSiteKey: TURNSTILE_SECRET ? TURNSTILE_SITE_KEY : null }));
app.get('/api/providers', (_req, res) => res.json(enabled));
app.get('/api/me', (req, res) => {
  const u = getUser(req.session.userId);
  res.json(u ? {
    id: u.id, provider: u.provider, providerId: u.provider === 'email' ? null : u.provider_id,
    email: u.email, name: u.name, avatar: u.avatar,
    profile: u.profile_json ? JSON.parse(u.profile_json) : null, // 第三方回傳的原始資料（不含 token）
  } : null);
});
app.post('/auth/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.listen(PORT, () => console.log(`http://localhost:${PORT}  已啟用社群登入：${enabled.join(', ') || '無'}`));
