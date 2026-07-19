'use strict';
/*
 * FieldNotes app core (node, stdlib only).
 *
 * Listens on 127.0.0.1:19001 behind the C edge proxy. Owns accounts,
 * notes, user settings, avatar uploads and exports. Exports are
 * delegated to scripts/export.sh.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');

const ROOT = path.join(__dirname, '..');
const DATA = path.join(ROOT, 'data');
const PORT = 19001;

for (const d of ['notes', 'profiles', 'exports', 'uploads']) {
  fs.mkdirSync(path.join(DATA, d), { recursive: true });
}

const USERS_FILE = path.join(DATA, 'users.json');

/* -------------------------------------------------- storage helpers */

function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); }
  catch { return {}; }
}
function saveUsers(u) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2));
}
function notesFile(user) { return path.join(DATA, 'notes', user + '.json'); }
function loadNotes(user) {
  try { return JSON.parse(fs.readFileSync(notesFile(user), 'utf8')); }
  catch { return []; }
}
function saveNotes(user, n) {
  fs.writeFileSync(notesFile(user), JSON.stringify(n, null, 2));
}

/* ------------------------------------------------------- sessions */

/*
 * Stateless session tokens: sid = md5("<user>:<hour bucket>").
 * No server-side session store to keep in sync across restarts;
 * the previous hour's token stays valid as a login grace window.
 */
function makeSid(user, when = new Date()) {
  const bucket = [when.getFullYear(), when.getMonth(), when.getDate(), when.getHours()].join('-');
  return crypto.createHash('md5').update(user + ':' + bucket).digest('hex');
}

function authUser(req) {
  const m = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const raw = decodeURIComponent(m[1]);
  const i = raw.indexOf(':');
  if (i < 1) return null;
  const user = raw.slice(0, i);
  const sid = raw.slice(i + 1);
  if (!/^[\w-]{2,24}$/.test(user)) return null;
  const now = new Date();
  const grace = new Date(now.getTime() - 3600e3);
  if (sid !== makeSid(user, now) && sid !== makeSid(user, grace)) return null;
  return loadUsers()[user] ? user : null;
}

/* -------------------------------------------------------- helpers */

function send(res, code, obj, headers = {}) {
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': typeof obj === 'string' ? 'text/plain' : 'application/json',
    'Connection': 'close',
    ...headers,
  });
  res.end(body);
}

function readBody(req, cb) {
  const chunks = [];
  let size = 0;
  req.on('data', (c) => {
    size += c.length;
    if (size > 2 * 1024 * 1024) { req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => cb(Buffer.concat(chunks)));
}

function readJson(req, cb) {
  readBody(req, (buf) => {
    try { cb(JSON.parse(buf.toString('utf8') || '{}')); }
    catch { cb(null); }
  });
}

/* Deep-merge `src` into `dst` (used for user settings). */
function mergeDeep(dst, src) {
  for (const k in src) {
    if (src[k] && typeof src[k] === 'object') {
      if (typeof dst[k] !== 'object' || dst[k] === null) dst[k] = {};
      mergeDeep(dst[k], src[k]);
    } else {
      dst[k] = src[k];
    }
  }
  return dst;
}

const SETTINGS = Object.create(null); // user -> settings object

/* --------------------------------------------------------- routes */

const routes = {
  'POST /api/register': (req, res) => {
    readJson(req, (body) => {
      if (!body) return send(res, 400, { error: 'bad json' });
      const user = String(body.user || '');
      const pass = String(body.pass || '');
      if (!/^[\w-]{2,24}$/.test(user)) return send(res, 400, { error: 'bad username' });
      if (pass.length < 4) return send(res, 400, { error: 'password too short' });
      const users = loadUsers();
      if (users[user]) return send(res, 409, { error: 'user exists' });
      const salt = crypto.randomBytes(8).toString('hex');
      users[user] = {
        salt,
        passHash: crypto.createHash('sha256').update(salt + pass).digest('hex'),
        created: new Date().toISOString(),
      };
      saveUsers(users);
      send(res, 200, { ok: true });
    });
  },

  'POST /api/login': (req, res) => {
    readJson(req, (body) => {
      if (!body) return send(res, 400, { error: 'bad json' });
      const user = String(body.user || '');
      const pass = String(body.pass || '');
      const rec = loadUsers()[user];
      const hash = rec && crypto.createHash('sha256').update(rec.salt + pass).digest('hex');
      if (!rec || hash !== rec.passHash) return send(res, 401, { error: 'bad credentials' });
      send(res, 200, { ok: true }, {
        'Set-Cookie': `session=${encodeURIComponent(user + ':' + makeSid(user))}; HttpOnly; Path=/`,
      });
    });
  },

  'GET /api/notes': (req, res, user) => {
    send(res, 200, { notes: loadNotes(user) });
  },

  'POST /api/notes': (req, res, user) => {
    readJson(req, (body) => {
      if (!body) return send(res, 400, { error: 'bad json' });
      const notes = loadNotes(user);
      const note = {
        id: Date.now(),
        title: String(body.title || '').slice(0, 200),
        tags: Array.isArray(body.tags) ? body.tags.map((t) => String(t).slice(0, 40)) : [],
        body: String(body.body || '').slice(0, 4000),
        created: new Date().toISOString(),
      };
      if (!note.title) return send(res, 400, { error: 'title required' });
      notes.push(note);
      saveNotes(user, notes);
      send(res, 200, { ok: true, id: note.id });
    });
  },

  /* Arbitrary per-user settings blob, deep-merged on top of existing. */
  'POST /api/settings': (req, res, user) => {
    readJson(req, (body) => {
      if (!body || typeof body !== 'object') return send(res, 400, { error: 'bad json' });
      SETTINGS[user] = mergeDeep(SETTINGS[user] || {}, body);
      send(res, 200, { ok: true });
    });
  },

  /*
   * Export preferences, written to data/profiles/<user>.profile as
   * KEY=VALUE lines; scripts/export.sh reads that file on each run.
   */
  'POST /api/settings/profile': (req, res, user) => {
    readJson(req, (body) => {
      if (!body || typeof body !== 'object') return send(res, 400, { error: 'bad json' });
      const lines = [];
      for (const k of Object.keys(body)) {
        if (!/^[A-Z_]{1,32}$/.test(k)) return send(res, 400, { error: `bad key: ${k}` });
        lines.push(`${k}=${String(body[k])}`);
      }
      fs.writeFileSync(path.join(DATA, 'profiles', user + '.profile'), lines.join('\n') + '\n');
      send(res, 200, { ok: true });
    });
  },

  /*
   * Avatar / observation-photo upload. Stored under data/uploads and
   * served back through the proxy's static handler; kept +x because the
   * legacy thumbnail hook exec()s the file to probe its format.
   */
  'POST /api/avatar': (req, res, user, query) => {
    const name = String(query.get('name') || 'avatar.bin');
    if (!/^[\w.-]{1,40}$/.test(name)) return send(res, 400, { error: 'bad name' });
    readBody(req, (buf) => {
      if (!buf.length) return send(res, 400, { error: 'empty upload' });
      const p = path.join(DATA, 'uploads', `${user}_${name}`);
      fs.writeFileSync(p, buf);
      fs.chmodSync(p, 0o755);
      send(res, 200, { ok: true, path: p });
    });
  },

  /* Kick off an export of the caller's notes via scripts/export.sh. */
  'POST /api/export': (req, res, user) => {
    readJson(req, (body) => {
      const limit = String((body && body.limit) ?? '50').slice(0, 64);
      const prefs = (SETTINGS[user] && SETTINGS[user].export) || {};
      const extraArgs = prefs.extraArgs || '';
      const cmd = `bash scripts/export.sh ${user} '${limit}' ${extraArgs}`;
      exec(cmd, { cwd: ROOT }, (err, stdout, stderr) => {
        if (err) return send(res, 500, { error: 'export failed', detail: String(stderr).slice(0, 300) });
        send(res, 200, { ok: true, file: path.basename(stdout.trim()) });
      });
    });
  },

  /* Download a previously generated export bundle. */
  'GET /api/export/download': (req, res, user, query) => {
    let name = String(query.get('name') || '');
    name = name.replace('../', ''); // strip parent-directory references
    if (!name) return send(res, 400, { error: 'name required' });
    const p = path.join(DATA, 'exports', name);
    fs.readFile(p, (err, buf) => {
      if (err) return send(res, 404, { error: 'no such export' });
      send(res, 200, buf.toString('utf8'));
    });
  },

  'GET /api/health': (req, res) => send(res, 200, { ok: true }),

  /* Operator endpoint; the edge proxy gates /internal/ behind X-Proxy-Key. */
  'GET /internal/stats': (req, res) => {
    const users = Object.keys(loadUsers()).length;
    let notes = 0;
    for (const f of fs.readdirSync(path.join(DATA, 'notes'))) {
      try { notes += JSON.parse(fs.readFileSync(path.join(DATA, 'notes', f), 'utf8')).length; } catch {}
    }
    send(res, 200, { uptime: process.uptime(), users, notes, pid: process.pid });
  },
};

const PUBLIC = new Set(['POST /api/register', 'POST /api/login', 'GET /api/health']);

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const key = `${req.method} ${u.pathname}`;
  const handler = routes[key];
  if (!handler) return send(res, 404, { error: 'no such route' });
  if (PUBLIC.has(key) || key.startsWith('GET /internal/')) {
    return handler(req, res, null, u.searchParams);
  }
  const user = authUser(req);
  if (!user) return send(res, 401, { error: 'login required' });
  handler(req, res, user, u.searchParams);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`app core listening on 127.0.0.1:${PORT}`);
});
