'use strict';
const path = require('path');
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const { DATABASE_URL, JWT_SECRET, PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET) {
  console.error('Set the DATABASE_URL and JWT_SECRET environment variables.');
  process.exit(1);
}
const MAX_UPLOAD = 8 * 1024 * 1024;
const db = new Pool({ connectionString: DATABASE_URL });
db.on('error', e => console.error(e));
const q = async (sql, args) => (await db.query(sql, args)).rows;
const one = async (sql, args) => (await q(sql, args))[0];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY, email VARCHAR(190) NOT NULL, display_name VARCHAR(60) NOT NULL,
  password_hash VARCHAR(255) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users (lower(email));
CREATE TABLE IF NOT EXISTS projects (
  id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name VARCHAR(120) NOT NULL, canvas_w INT NOT NULL, canvas_h INT NOT NULL, data TEXT NOT NULL, thumbnail TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS palettes (
  id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  category VARCHAR(20) NOT NULL DEFAULT 'brand', name VARCHAR(60) NOT NULL, colors TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS assets (
  id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  original VARCHAR(120) NOT NULL, mime VARCHAR(40) NOT NULL, size INT NOT NULL, content BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS exports (
  id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id INT, format VARCHAR(10) NOT NULL DEFAULT 'png', created_at TIMESTAMPTZ NOT NULL DEFAULT now());`;

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (msg, status = 400) => { throw new HttpError(status, msg); };
const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* timestamps in the "YYYY-MM-DD HH:MM:SS" (UTC) form the page expects */
const stamp = d => d.toISOString().slice(0, 19).replace('T', ' ');
const intId = v => (/^\d{1,9}$/.test(String(v)) ? Number(v) : fail('Not found', 404));

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  const ov = String(req.get('X-HTTP-Method-Override') || '').toUpperCase();
  if (req.method === 'POST' && ['PUT', 'DELETE'].includes(ov)) req.method = ov;
  next();
});

const api = express.Router();
const json = express.json({ limit: '12mb' });

/* ---- auth ---- */
const sign = id => jwt.sign({ sub: String(id) }, JWT_SECRET, { expiresIn: '14d' });
const pubUser = u => ({ id: u.id, email: u.email, displayName: u.display_name });
const auth = (allowQueryToken = false) => h(async (req, res, next) => {
  const header = req.get('Authorization') || '';
  const token = (allowQueryToken && req.query.token) || (header.startsWith('Bearer ') ? header.slice(7) : '');
  let id;
  try { id = Number(jwt.verify(String(token), JWT_SECRET, { algorithms: ['HS256'] }).sub); }
  catch (e) { fail('Login required', 401); }
  req.user = await one('SELECT * FROM users WHERE id = $1', [id]);
  if (!req.user) fail('Account not found', 401);
  next();
});

const hits = new Map();
const throttle = (req, res, next) => {
  const now = Date.now(), list = (hits.get(req.ip) || []).filter(t => t > now - 900000);
  if (list.length >= 30) return next(new HttpError(429, 'Too many attempts, try again later'));
  hits.set(req.ip, [...list, now]);
  next();
};

api.get('/health', (req, res) => res.json({ ok: true }));

api.post('/auth/register', throttle, json, h(async (req, res) => {
  const b = req.body || {}, email = String(b.email || '').trim(), pw = b.password;
  if (email.length > 190 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail('Valid email required');
  if (typeof pw !== 'string' || pw.length < 8) fail('Password must be at least 8 characters');
  const name = (String(b.displayName || '').trim() || email.split('@')[0]).slice(0, 60);
  const u = await one(`INSERT INTO users (email, display_name, password_hash) VALUES ($1,$2,$3)
    ON CONFLICT DO NOTHING RETURNING *`, [email, name, await bcrypt.hash(pw, 10)]);
  if (!u) fail('Email already registered', 409);
  res.status(201).json({ token: sign(u.id), user: pubUser(u) });
}));

api.post('/auth/login', throttle, json, h(async (req, res) => {
  const b = req.body || {};
  const u = await one('SELECT * FROM users WHERE lower(email) = lower($1)', [String(b.email || '')]);
  if (!u || !(await bcrypt.compare(String(b.password || ''), u.password_hash))) fail('Invalid email or password', 401);
  res.json({ token: sign(u.id), user: pubUser(u) });
}));

api.get('/auth/me', auth(), (req, res) => res.json({ user: pubUser(req.user) }));

/* ---- projects ---- */
const META = 'id, name, canvas_w, canvas_h, thumbnail, created_at, updated_at';
const meta = p => ({ id: p.id, name: p.name, canvasW: p.canvas_w, canvasH: p.canvas_h, thumbnail: p.thumbnail,
  createdAt: stamp(p.created_at), updatedAt: stamp(p.updated_at) });
function projectInput(b = {}) {
  const { name, canvasW: w, canvasH: hh, data, thumbnail } = b;
  if (!data || !Array.isArray(data.layers)) fail('data.layers array required');
  if (![w, hh].every(n => Number.isInteger(n) && n >= 100 && n <= 4000)) fail('Invalid canvas size');
  if (data.layers.length > 500) fail('Too many layers');
  if (typeof name !== 'string' || !name.trim()) fail('Project name required');
  const thumb = typeof thumbnail === 'string' && thumbnail.startsWith('data:image/png;base64,') && thumbnail.length < 400000 ? thumbnail : null;
  return [name.trim().slice(0, 120), w, hh, JSON.stringify(data), thumb];
}
const findProject = async req => (await one('SELECT * FROM projects WHERE id = $1 AND user_id = $2',
  [intId(req.params.id), req.user.id])) || fail('Project not found', 404);

api.get('/projects', auth(), h(async (req, res) => {
  const rows = await q(`SELECT ${META} FROM projects WHERE user_id = $1 ORDER BY updated_at DESC, id DESC`, [req.user.id]);
  res.json({ projects: rows.map(meta) });
}));
api.post('/projects', auth(), json, h(async (req, res) => {
  const p = await one(`INSERT INTO projects (user_id,name,canvas_w,canvas_h,data,thumbnail)
    VALUES ($1,$2,$3,$4,$5,$6) RETURNING ${META}`, [req.user.id, ...projectInput(req.body)]);
  res.status(201).json({ project: meta(p) });
}));
api.get('/projects/:id', auth(), h(async (req, res) => {
  const p = await findProject(req);
  res.json({ project: { ...meta(p), data: JSON.parse(p.data) } });
}));
api.put('/projects/:id', auth(), json, h(async (req, res) => {
  const old = await findProject(req);
  const p = await one(`UPDATE projects SET name=$1, canvas_w=$2, canvas_h=$3, data=$4,
    thumbnail=COALESCE($5, thumbnail), updated_at=now() WHERE id=$6 RETURNING ${META}`, [...projectInput(req.body), old.id]);
  res.json({ project: meta(p) });
}));
api.delete('/projects/:id', auth(), h(async (req, res) => {
  const p = await findProject(req);
  await q('DELETE FROM projects WHERE id = $1', [p.id]);
  res.json({ ok: true });
}));
api.post('/projects/:id/duplicate', auth(), h(async (req, res) => {
  const s = await findProject(req);
  const p = await one(`INSERT INTO projects (user_id,name,canvas_w,canvas_h,data,thumbnail)
    VALUES ($1,$2,$3,$4,$5,$6) RETURNING ${META}`,
    [req.user.id, `${s.name} (copy)`.slice(0, 120), s.canvas_w, s.canvas_h, s.data, s.thumbnail]);
  res.status(201).json({ project: meta(p) });
}));

/* ---- palettes ---- */
const palette = p => ({ id: p.id, category: p.category, name: p.name, colors: JSON.parse(p.colors), createdAt: stamp(p.created_at) });
api.get('/palettes', auth(), h(async (req, res) => {
  res.json({ palettes: (await q('SELECT * FROM palettes WHERE user_id = $1 ORDER BY id DESC', [req.user.id])).map(palette) });
}));
api.post('/palettes', auth(), json, h(async (req, res) => {
  const { name, colors, category } = req.body || {};
  if (typeof name !== 'string' || !name.trim()) fail('Name required');
  if (!Array.isArray(colors) || colors.length !== 5 || !colors.every(c => typeof c === 'string' && /^#[0-9a-f]{6}$/i.test(c)))
    fail('colors must be 5 hex values like #AABBCC');
  const p = await one('INSERT INTO palettes (user_id,category,name,colors) VALUES ($1,$2,$3,$4) RETURNING *',
    [req.user.id, String(category || 'brand').slice(0, 20), name.trim().slice(0, 60).toUpperCase(),
     JSON.stringify(colors.map(c => c.toUpperCase()))]);
  res.status(201).json({ palette: palette(p) });
}));
api.delete('/palettes/:id', auth(), h(async (req, res) => {
  const p = await one('DELETE FROM palettes WHERE id = $1 AND user_id = $2 RETURNING id', [intId(req.params.id), req.user.id]);
  if (!p) fail('Palette not found', 404);
  res.json({ ok: true });
}));

/* ---- assets (kept in the database because Render's disk is wiped on restart) ---- */
const assetOut = a => ({ id: a.id, name: a.original, mime: a.mime, size: a.size, url: `api/assets/${a.id}/file` });
function sniff(b) {                       // trust the file content, not the header
  const hex = b.subarray(0, 12).toString('hex');
  if (hex.startsWith('89504e470d0a1a0a')) return 'image/png';
  if (hex.startsWith('ffd8ff')) return 'image/jpeg';
  if (hex.startsWith('47494638')) return 'image/gif';
  if (hex.startsWith('52494646') && hex.slice(16) === '57454250') return 'image/webp';
  return null;
}
api.get('/assets/:id/file', auth(true), h(async (req, res) => {
  const a = await one('SELECT mime, content FROM assets WHERE id = $1 AND user_id = $2', [intId(req.params.id), req.user.id]);
  if (!a) return res.sendStatus(404);
  res.set({ 'Content-Type': a.mime, 'Cache-Control': 'private, max-age=3600' }).send(a.content);
}));
api.get('/assets', auth(), h(async (req, res) => {
  const rows = await q('SELECT id, original, mime, size, created_at FROM assets WHERE user_id = $1 ORDER BY id DESC', [req.user.id]);
  res.json({ assets: rows.map(a => ({ ...assetOut(a), createdAt: stamp(a.created_at) })) });
}));
api.post('/assets', auth(), express.raw({ type: () => true, limit: MAX_UPLOAD }), h(async (req, res) => {
  const buf = req.body;
  if (!Buffer.isBuffer(buf) || !buf.length) fail('Empty file');
  const mime = sniff(buf) || fail('Only PNG, JPEG, WebP or GIF images', 415);
  const name = path.basename(String(req.query.name || 'image')).slice(0, 120);
  const a = await one('INSERT INTO assets (user_id,original,mime,size,content) VALUES ($1,$2,$3,$4,$5) RETURNING id, original, mime, size',
    [req.user.id, name, mime, buf.length, buf]);
  res.status(201).json({ asset: assetOut(a) });
}));
api.delete('/assets/:id', auth(), h(async (req, res) => {
  const a = await one('DELETE FROM assets WHERE id = $1 AND user_id = $2 RETURNING id', [intId(req.params.id), req.user.id]);
  if (!a) fail('Asset not found', 404);
  res.json({ ok: true });
}));

/* ---- export log ---- */
api.post('/exports', auth(), json, h(async (req, res) => {
  const b = req.body || {};
  await q('INSERT INTO exports (user_id,project_id,format) VALUES ($1,$2,$3)',
    [req.user.id, Number.isInteger(b.projectId) ? b.projectId : null, String(b.format || 'png').slice(0, 10)]);
  res.status(201).json({ ok: true });
}));

api.use((req, res) => res.status(404).json({ error: 'Not found' }));
app.use('/api', api);
app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  const msg = status === 413 ? 'File too large' : status >= 500 ? 'Server error' : err.message;
  res.status(status).json({ error: msg });
});

db.query(SCHEMA)
  .then(() => app.listen(PORT, '0.0.0.0', () => console.log(`Chromacraft running on port ${PORT}`)))
  .catch(e => { console.error('Database setup failed:', e.message); process.exit(1); });
