/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');

  const hash = crypto.scryptSync(password, salt, 64).toString('hex');

  return `${salt}:${hash}`;
}

function verifyPassword(password, storedPassword) {
  const [salt, storedHash] = storedPassword.split(':');

  const hash = crypto.scryptSync(password, salt, 64).toString('hex');

  return crypto.timingSafeEqual(
    Buffer.from(hash, 'hex'),
    Buffer.from(storedHash, 'hex')
  );
}

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  const row = db.prepare(
    'SELECT id, name, role, password FROM users WHERE username = ?'
  ).get(username);

  if (!row || !verifyPassword(password || '', row.password)) {
    const exists = db.prepare(
      'SELECT 1 FROM users WHERE username = ?'
    ).get(username);

    return res.redirect('/login?e=' + encodeURIComponent(
      exists ? 'Wrong password.' : 'No such user.'));
  }

  const token = jwt.sign(
    { uid: row.id, name: row.name, role: row.role },
    JWT_SECRET
  );

  res.cookie('token', token);
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);

  // Check authentication
  if (!u) return res.redirect('/login');

  // Find the requested claim
  const row = db.prepare(
    'SELECT * FROM claims WHERE id = ?'
  ).get(req.params.id);

  if (!row) return res.status(404).send('Not found');

  // Check claim ownership (admins can view all claims)
  if (u.role !== 'admin' && row.user_id !== u.uid) {
    return res.status(403).send('Forbidden');
  }

  res.render('claim', { c: row });
});
app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(u && u.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const filename = req.query.f;

  // Only allow filenames matching the expected receipt format
  if (typeof filename !== 'string' || !/^claim-\d+\.txt$/.test(filename)) {
    return res.status(400).send('Invalid receipt filename');
  }

// False positive: strict filename validation. Owner: developer. Review: 04/12/2026.
// nosemgrep: javascript.express.security.audit.express-path-join-resolve-traversal.express-path-join-resolve-traversal
const receiptPath = path.join(__dirname, 'receipts', filename);
  res.sendFile(receiptPath, (err) => {
    if (err && !res.headersSent) {
      res.status(404).send('Receipt not found');
    }
  });
});
app.get('/export', (req, res) => {
  const month = req.query.month || '2026-09';
  const out = `/tmp/expenses-${month}.csv`;
  exec(`sqlite3 ${path.join(__dirname, 'expenses.db')} '.mode csv' '.once ${out}' 'SELECT * FROM claims'`,
    () => res.download(out));
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  const fields = Object.keys(req.body).map((k) => `${k} = '${req.body[k]}'`).join(', ');
  db.exec(`UPDATE users SET ${fields} WHERE id = ${u.uid}`);
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req);

  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') return res.status(403).send('Forbidden');

  const rows = db.prepare(
    'SELECT id, username, name, role FROM users'
  ).all();

  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {
  const destination = req.query.next || '/';

  // Only allow local paths
  if (
    typeof destination !== 'string' ||
    !destination.startsWith('/') ||
    destination.startsWith('//') ||
    destination.includes('\\')
  ) {
    return res.status(400).send('Invalid redirect destination');
  }

  res.redirect(destination);
});
app.get('/debug/config', (req, res) => {
  const u = currentUser(req);

  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') return res.status(403).send('Forbidden');

  res.json({
    db: path.join(__dirname, 'expenses.db'),
    node: process.version
  });
});


if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses on http://127.0.0.1:3000'));
}

module.exports = app;