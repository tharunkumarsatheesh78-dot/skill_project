import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { readFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname, extname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(fileURLToPath(import.meta.url));

function loadEnvironment() {
  const file = resolve(ROOT, '.env');
  if (!existsSync(file)) return;
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (match && !Object.hasOwn(process.env, match[1])) process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}

loadEnvironment();

const PORT = Number(process.env.PORT || 3000);
const DATABASE_PATH = resolve(ROOT, process.env.DATABASE_PATH || './data/skillswap.sqlite');
const SESSION_TTL_DAYS = Math.min(30, Math.max(1, Number(process.env.SESSION_TTL_DAYS || 7)));
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const COOKIE_NAME = 'skillswap_session';
const loginAttempts = new Map();
mkdirSync(dirname(DATABASE_PATH), { recursive: true });

const db = new DatabaseSync(DATABASE_PATH);
db.exec(readFileSync(resolve(ROOT, 'db/schema.sql'), 'utf8'));
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
if (db.prepare('PRAGMA table_info(verification_requests)').all().some(column => column.name === 'student_id_reference')) {
  db.exec('ALTER TABLE verification_requests DROP COLUMN student_id_reference');
}

const categories = [
  'Programming', 'Web Development', 'Artificial Intelligence', 'Machine Learning',
  'AI & ML', 'Data Science', 'UI/UX Design', 'Graphic Design', 'Video Editing',
  'Digital Marketing', 'Business', 'Entrepreneurship', 'Communication', 'Languages',
  'Photography', 'Music', 'Dance', 'Sports & Fitness', 'Creative', 'Academic', 'Other Skills'
];
const achievements = [
  ['knowledge-sharer', 'Knowledge Sharer', 'Complete a verified teaching session.'],
  ['coding-master', 'Coding Master', 'Teach or learn a programming skill.'],
  ['creative-mind', 'Creative Mind', 'Share a creative skill with the community.'],
  ['best-mentor', 'Best Mentor', 'Receive positive verified teaching reviews.'],
  ['top-learner', 'Top Learner', 'Complete five verified learning sessions.'],
  ['community-helper', 'Community Helper', 'Help another student through a completed exchange.'],
  ['seven-day-streak', '7-Day Learning Streak', 'Log learning activity on seven consecutive days.'],
  ['skillswap-champion', 'SkillSwap Champion', 'Complete ten verified sessions.']
];
const CAMPUS_EVENT_CATEGORIES = [
  'Technical Symposium', 'Hackathon', 'Ideathon', 'Coding Competition', 'Business Competition',
  'Workshop', 'Cultural Event', 'Festival', 'Sports', 'Other'
];
const MAX_EVENT_IMAGE_BYTES = 900 * 1024;

const insertCategory = db.prepare('INSERT OR IGNORE INTO skill_categories(name) VALUES (?)');
for (const category of categories) insertCategory.run(category);
const insertAchievement = db.prepare('INSERT OR IGNORE INTO achievements(code, name, description) VALUES (?, ?, ?)');
for (const achievement of achievements) insertAchievement.run(...achievement);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sendJson(response, status, value, headers = {}) {
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    ...headers
  });
  response.end(JSON.stringify(value));
}

function fail(status, message) {
  throw new HttpError(status, message);
}

function readBody(request, limit = 64 * 1024) {
  return new Promise((resolveBody, reject) => {
    let data = '';
    let size = 0;
    let tooLarge = false;
    request.on('data', chunk => {
      size += chunk.length;
      if (size > limit) tooLarge = true;
      else if (!tooLarge) data += chunk;
    });
    request.on('end', () => {
      if (tooLarge) return reject(new HttpError(413, 'Request body is too large.'));
      if (!data) return resolveBody({});
      try {
        const body = JSON.parse(data);
        if (!body || Array.isArray(body) || typeof body !== 'object') throw new Error('Expected object');
        resolveBody(body);
      } catch {
        reject(new HttpError(400, 'Request body must be valid JSON.'));
      }
    });
    request.on('error', reject);
  });
}

function validateOrigin(request) {
  const origin = request.headers.origin;
  if (!origin) return;
  let originHost;
  try {
    originHost = new URL(origin).host;
  } catch {
    fail(403, 'Invalid request origin.');
  }
  if (originHost !== request.headers.host) fail(403, 'Cross-origin requests are not allowed.');
}

function cookieValue(request, name) {
  const cookie = (request.headers.cookie || '').split(';').map(part => part.trim()).find(part => part.startsWith(`${name}=`));
  return cookie ? cookie.slice(name.length + 1) : '';
}

function tokenDigest(token) {
  return createHash('sha256').update(token).digest('hex');
}

function setSessionCookie(response, token, maxAge) {
  const flags = [`${COOKIE_NAME}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`];
  if (COOKIE_SECURE) flags.push('Secure');
  response.setHeader('Set-Cookie', flags.join('; '));
}

function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  return { salt, hash: scryptSync(password, salt, 64).toString('hex') };
}

function verifyPassword(password, salt, storedHash) {
  const actual = scryptSync(password, salt, 64);
  const expected = Buffer.from(storedHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function enforceLoginRateLimit(request) {
  const key = request.socket.remoteAddress || 'unknown';
  const now = Date.now(), previous = loginAttempts.get(key);
  if (!previous || now - previous.since > 15 * 60 * 1000) {
    loginAttempts.set(key, { since: now, failures: 0 });
    return;
  }
  if (previous.failures >= 10) fail(429, 'Too many sign-in attempts. Try again in 15 minutes.');
}

function transaction(callback) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = callback();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function publicUser(userId) {
  const user = db.prepare(`
    SELECT u.id, u.email, u.role, u.status, u.created_at,
           p.name, p.college, p.department, p.year, p.bio, p.availability,
           p.preferred_method, p.learning_goal, p.visibility, p.verification_status,
           COALESCE((SELECT ROUND(AVG(r.stars), 1) FROM reviews r WHERE r.reviewee_id = u.id), 0) AS rating,
           (SELECT COUNT(*) FROM learning_sessions ls WHERE ls.status = 'completed' AND (ls.teacher_id = u.id OR ls.learner_id = u.id)) AS swaps
    FROM users u JOIN student_profiles p ON p.user_id = u.id
    WHERE u.id = ?
  `).get(userId);
  if (!user) fail(404, 'User profile was not found.');
  const skills = db.prepare(`
    SELECT ss.id, ss.direction, ss.proficiency, ss.description, ss.learning_goal,
           s.name AS skill, c.name AS category
    FROM student_skills ss JOIN skills s ON s.id = ss.skill_id
    LEFT JOIN skill_categories c ON c.id = s.category_id
    WHERE ss.user_id = ? AND s.active = 1 ORDER BY ss.created_at, ss.id
  `).all(userId);
  const toDetails = direction => Object.fromEntries(skills.filter(skill => skill.direction === direction).map(skill => [
    skill.skill,
    { level: skill.proficiency, description: skill.description, goal: skill.learning_goal }
  ]));
  const skillDetails = { teach: toDetails('teach'), learn: toDetails('learn') };
  return {
    ...user,
    teach: skills.filter(skill => skill.direction === 'teach').map(skill => skill.skill),
    learn: skills.filter(skill => skill.direction === 'learn').map(skill => skill.skill),
    level: skills.find(skill => skill.direction === 'teach')?.proficiency || 'Beginner',
    skillDetails,
    skills
  };
}

function currentUser(request) {
  const token = cookieValue(request, COOKIE_NAME);
  if (!token) return null;
  const digest = tokenDigest(token);
  const session = db.prepare(`
    SELECT u.id, u.email, u.role, u.status
    FROM session_tokens s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?
  `).get(digest, new Date().toISOString());
  if (!session || session.status !== 'active') return null;
  return session;
}

function canContactUser(viewerId, targetId) {
  const target = db.prepare(`SELECT u.status, u.role, p.visibility, p.college
    FROM users u JOIN student_profiles p ON p.user_id = u.id WHERE u.id = ?`).get(targetId);
  if (!target || target.role !== 'student' || target.status !== 'active' || target.visibility === 'private') return false;
  if (target.visibility === 'campus') {
    const viewer = db.prepare('SELECT college FROM student_profiles WHERE user_id = ?').get(viewerId);
    if (!target.college || target.college !== viewer?.college) return false;
  }
  return !db.prepare('SELECT 1 FROM blocked_users WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)').get(viewerId, targetId, targetId, viewerId);
}

function requireUser(request) {
  const user = currentUser(request);
  if (!user) fail(401, 'Please sign in to continue.');
  return user;
}

function requireAdmin(request) {
  const user = requireUser(request);
  if (user.role !== 'admin') fail(403, 'Administrator access is required.');
  return user;
}

function createLoginSession(userId, response) {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 86400000).toISOString();
  db.prepare('INSERT INTO session_tokens(token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(tokenDigest(token), userId, expiresAt);
  setSessionCookie(response, token, SESSION_TTL_DAYS * 86400);
}

function createNotification(userId, kind, body) {
  db.prepare('INSERT INTO notifications(user_id, kind, body) VALUES (?, ?, ?)').run(userId, kind, body.slice(0, 500));
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function requiredText(value, label, max = 500) {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > max) fail(400, `${label} is required and must be at most ${max} characters.`);
  return value.trim();
}

function optionalText(value, label, max = 500) {
  if (value === undefined || value === null || value === '') return '';
  return requiredText(value, label, max);
}

function parseEventImage(dataUrl, label) {
  const match = typeof dataUrl === 'string' && dataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/]+={0,2})$/);
  if (!match) fail(400, `${label} must be a JPEG, PNG, or WebP image.`);
  const [, contentType, encoded] = match;
  const image = Buffer.from(encoded, 'base64');
  if (image.toString('base64') !== encoded) fail(400, `${label} contains invalid image data.`);
  if (!image.length || image.length > MAX_EVENT_IMAGE_BYTES) fail(413, `${label} must be no larger than 900 KB.`);
  const validSignature = contentType === 'image/jpeg'
    ? image[0] === 0xff && image[1] === 0xd8 && image[2] === 0xff
    : contentType === 'image/png'
      ? image.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
      : image.toString('ascii', 0, 4) === 'RIFF' && image.toString('ascii', 8, 12) === 'WEBP';
  if (!validSignature) fail(400, `${label} does not match its image format.`);
  return { contentType, image };
}

function validEventDate(value, label) {
  const date = requiredText(value, label, 10);
  const timestamp = Date.parse(`${date}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(timestamp) || new Date(timestamp).toISOString().slice(0, 10) !== date) {
    fail(400, `${label} must be a valid calendar date.`);
  }
  return date;
}

function safeStaticPath(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    fail(400, 'Invalid URL path.');
  }
  const relativePath = decoded === '/' ? 'index.html' : `.${decoded}`;
  const file = resolve(ROOT, relativePath);
  const fromRoot = relative(ROOT, file);
  if (fromRoot.startsWith(`..${sep}`) || fromRoot === '..' || resolve(file) === ROOT) fail(404, 'File not found.');
  return file;
}

function serveStatic(pathname, request, response) {
  if (pathname === '/' || pathname === '/index.html') {
    response.writeHead(302, {
      Location: currentUser(request) ? '/dashboard.html' : '/login.html',
      'Cache-Control': 'no-store'
    });
    response.end();
    return;
  }
  const file = safeStaticPath(pathname);
  if (!existsSync(file) || !statSync(file).isFile()) return sendJson(response, 404, { error: 'Page not found.' });
  const publicPath = relative(ROOT, file).replaceAll('\\', '/');
  const extension = extname(file).toLowerCase();
  const allowed = extension === '.html' && !publicPath.includes('/')
    || extension === '.css' && publicPath.startsWith('css/')
    || extension === '.js' && publicPath.startsWith('js/');
  if (!allowed) return sendJson(response, 404, { error: 'File not found.' });
  if (extension === '.html' && !['login.html', 'signup.html'].includes(publicPath) && !currentUser(request)) {
    response.writeHead(302, { Location: '/login.html', 'Cache-Control': 'no-store' });
    response.end();
    return;
  }
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.ico': 'image/x-icon'
  };
  response.writeHead(200, {
    'Content-Type': types[extname(file).toLowerCase()] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin'
  });
  let content = readFileSync(file);
  if (extension === '.html') content = Buffer.from(content.toString('utf8').replace('<script src="js/app.js"></script>', '<script>window.SKILLSWAP_BACKEND_MODE = true;</script><script src="js/app.js"></script>'));
  response.end(content);
}

function parseId(value, label = 'ID') {
  const id = Number(value);
  if (!Number.isSafeInteger(id) || id < 1) fail(400, `${label} is invalid.`);
  return id;
}

function saveStudentSkill(userId, body, skillId = null) {
  const skillName = requiredText(body.skill, 'Skill name', 80);
  const direction = body.direction;
  if (!['teach', 'learn'].includes(direction)) fail(400, 'Skill direction must be teach or learn.');
  const proficiency = body.proficiency || 'Beginner';
  if (!['Beginner', 'Intermediate', 'Advanced', 'Expert'].includes(proficiency)) fail(400, 'Proficiency level is invalid.');
  const categoryName = requiredText(body.category || 'Other Skills', 'Category', 80);
  let category = db.prepare('SELECT id FROM skill_categories WHERE name = ? AND active = 1').get(categoryName);
  if (!category) fail(400, 'Choose an available skill category.');
  let skill = db.prepare('SELECT id FROM skills WHERE name = ?').get(skillName);
  if (!skill) {
    const inserted = db.prepare('INSERT INTO skills(name, category_id) VALUES (?, ?) RETURNING id').get(skillName, category.id);
    skill = { id: inserted.id };
  }
  const values = [proficiency, String(body.description || '').trim().slice(0, 1000), String(body.learningGoal || '').trim().slice(0, 1000)];
  if (skillId) {
    const existing = db.prepare('SELECT id FROM student_skills WHERE id = ? AND user_id = ?').get(skillId, userId);
    if (!existing) fail(404, 'Skill entry was not found.');
    db.prepare('UPDATE student_skills SET skill_id = ?, direction = ?, proficiency = ?, description = ?, learning_goal = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?')
      .run(skill.id, direction, ...values, skillId, userId);
    return db.prepare('SELECT * FROM student_skills WHERE id = ?').get(skillId);
  }
  return db.prepare('INSERT INTO student_skills(user_id, skill_id, direction, proficiency, description, learning_goal) VALUES (?, ?, ?, ?, ?, ?) RETURNING *')
    .get(userId, skill.id, direction, ...values);
}

function notifyUser(userId, kind, text) {
  createNotification(userId, kind, text);
}

function unlockAchievement(userId, code) {
  const achievement = db.prepare('SELECT id, name FROM achievements WHERE code = ?').get(code);
  if (!achievement) return;
  const result = db.prepare('INSERT OR IGNORE INTO user_achievements(user_id, achievement_id) VALUES (?, ?)').run(userId, achievement.id);
  if (result.changes) notifyUser(userId, 'achievement', `Achievement unlocked: ${achievement.name}.`);
}

function refreshAchievements(userId) {
  const taught = db.prepare("SELECT COUNT(*) AS count FROM learning_sessions WHERE teacher_id = ? AND status = 'completed'").get(userId).count;
  const learned = db.prepare("SELECT COUNT(*) AS count FROM learning_sessions WHERE learner_id = ? AND status = 'completed'").get(userId).count;
  if (taught >= 1) unlockAchievement(userId, 'knowledge-sharer');
  if (taught + learned >= 1) unlockAchievement(userId, 'community-helper');
  if (learned >= 5) unlockAchievement(userId, 'top-learner');
  if (taught + learned >= 10) unlockAchievement(userId, 'skillswap-champion');
  const coding = db.prepare(`SELECT 1 FROM student_skills ss JOIN skills s ON s.id = ss.skill_id
    JOIN skill_categories c ON c.id = s.category_id
    WHERE ss.user_id = ? AND ss.direction IN ('teach','learn') AND c.name = 'Programming' LIMIT 1`).get(userId);
  if (coding && taught + learned >= 1) unlockAchievement(userId, 'coding-master');
  const positiveReviews = db.prepare('SELECT COUNT(*) AS count FROM reviews WHERE reviewee_id = ? AND stars >= 4').get(userId).count;
  if (positiveReviews >= 3) unlockAchievement(userId, 'best-mentor');
  const days = db.prepare("SELECT DISTINCT substr(created_at, 1, 10) AS day FROM learning_activity WHERE user_id = ? ORDER BY day DESC LIMIT 7").all(userId).map(row => row.day);
  let streak = 0, expected = new Date();
  for (const day of days) {
    if (day !== expected.toISOString().slice(0, 10)) break;
    streak += 1;
    expected.setUTCDate(expected.getUTCDate() - 1);
  }
  if (streak >= 7) unlockAchievement(userId, 'seven-day-streak');
}

function completeLearningSession(sessionId, userId) {
  return transaction(() => {
    const session = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(sessionId);
    if (!session) fail(404, 'Learning session was not found.');
    const role = userId === session.teacher_id ? 'teacher' : userId === session.learner_id ? 'learner' : null;
    if (!role) fail(403, 'Only participants can confirm a session.');
    if (!['scheduled', 'completed'].includes(session.status)) fail(409, 'Only scheduled sessions can be marked complete.');
    if (new Date(session.starts_at).getTime() > Date.now()) fail(409, 'A future session cannot be marked complete.');
    const column = role === 'teacher' ? 'teacher_confirmed' : 'learner_confirmed';
    if (session[column]) return { ...session, alreadyConfirmed: true };
    db.prepare(`UPDATE learning_sessions SET ${column} = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`).run(sessionId);
    let updated = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(sessionId);
    if (updated.teacher_confirmed && updated.learner_confirmed && updated.status !== 'completed') {
      const completedAt = new Date().toISOString();
      db.prepare("UPDATE learning_sessions SET status = 'completed', completed_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(completedAt, sessionId);
      db.prepare('INSERT OR IGNORE INTO credit_wallets(user_id) VALUES (?)').run(updated.teacher_id);
      db.prepare('INSERT OR IGNORE INTO credit_wallets(user_id) VALUES (?)').run(updated.learner_id);
      const teacherKey = `session:${sessionId}:teaching`;
      const learnerKey = `session:${sessionId}:learning`;
      const teacherCredit = updated.duration_minutes;
      if (!db.prepare('SELECT id FROM credit_transactions WHERE idempotency_key = ?').get(teacherKey)) {
        db.prepare("INSERT INTO credit_transactions(user_id, amount, kind, status, session_id, idempotency_key, description) VALUES (?, ?, 'teaching_reward', 'settled', ?, ?, ?)")
          .run(updated.teacher_id, teacherCredit, sessionId, teacherKey, `Taught ${updated.skill_name} for ${updated.duration_minutes} minutes`);
        db.prepare('UPDATE credit_wallets SET balance = balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(teacherCredit, updated.teacher_id);
      }
      if (!db.prepare('SELECT id FROM credit_transactions WHERE idempotency_key = ?').get(learnerKey)) {
        db.prepare("INSERT INTO credit_transactions(user_id, amount, kind, status, session_id, idempotency_key, description) VALUES (?, 10, 'learning_bonus', 'settled', ?, ?, ?)")
          .run(updated.learner_id, sessionId, learnerKey, `Completed a ${updated.skill_name} learning session`);
        db.prepare('UPDATE credit_wallets SET balance = balance + 10, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(updated.learner_id);
      }
      for (const participantId of [updated.teacher_id, updated.learner_id]) {
        db.prepare('INSERT INTO learning_activity(user_id, activity_type, skill_name, detail) VALUES (?, ?, ?, ?)')
          .run(participantId, participantId === updated.teacher_id ? 'skill-taught' : 'skill-learned', updated.skill_name, 'Verified learning session completed');
        refreshAchievements(participantId);
      }
      notifyUser(updated.teacher_id, 'credits-earned', `${teacherCredit} credits earned for teaching ${updated.skill_name}.`);
      notifyUser(updated.learner_id, 'credits-earned', '10 bonus credits earned for completing a learning session.');
      updated = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(sessionId);
    }
    return updated;
  });
}

async function handleApi(request, response, url) {
  const method = request.method || 'GET';
  const pathname = url.pathname;
  const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
  if (mutating) validateOrigin(request);
  if (method === 'OPTIONS') return sendJson(response, 200, {});

  if (pathname === '/api/health' && method === 'GET') return sendJson(response, 200, { status: 'ok', database: 'sqlite' });

  if (pathname === '/api/auth/register' && method === 'POST') {
    const body = await readBody(request);
    const email = normalizeEmail(body.email);
    const name = requiredText(body.name, 'Name', 100);
    const password = requiredText(body.password, 'Password', 200);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, 'Enter a valid email address.');
    if (password.length < 8) fail(400, 'Password must be at least 8 characters.');
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) fail(409, 'An account already uses this email.');
    const credentials = hashPassword(password);
    const created = transaction(() => {
      const user = db.prepare('INSERT INTO users(email, password_hash, password_salt) VALUES (?, ?, ?) RETURNING id')
        .get(email, credentials.hash, credentials.salt);
      db.prepare('INSERT INTO student_profiles(user_id, name, college, department, year, bio, availability) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(user.id, name, String(body.college || '').trim().slice(0, 150), String(body.department || '').trim().slice(0, 100), String(body.year || '').trim().slice(0, 30), '', String(body.availability || '').trim().slice(0, 150));
      db.prepare('INSERT INTO credit_wallets(user_id) VALUES (?)').run(user.id);
      db.prepare("INSERT INTO credit_transactions(user_id, amount, kind, status, idempotency_key, description) VALUES (?, 30, 'adjustment', 'settled', ?, ?)")
        .run(user.id, `welcome:${user.id}`, 'One-time SkillSwap starter credits; credits have no cash value');
      db.prepare('UPDATE credit_wallets SET balance = 30 WHERE user_id = ?').run(user.id);
      db.prepare("INSERT INTO learning_activity(user_id, activity_type, detail) VALUES (?, 'welcome-credits', 'Received one-time starter credits')").run(user.id);
      for (const [direction, skill] of [['teach', body.teach], ['learn', body.learn]]) {
        if (typeof skill === 'string' && skill.trim()) saveStudentSkill(user.id, { skill, direction, category: body.categories?.[direction] || 'Other Skills', proficiency: 'Beginner' });
      }
      return user;
    });
    notifyUser(created.id, 'credits-earned', '30 one-time starter credits have been added to your SkillSwap wallet.');
    createLoginSession(created.id, response);
    return sendJson(response, 201, { user: publicUser(created.id) });
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    enforceLoginRateLimit(request);
    const body = await readBody(request);
    const email = normalizeEmail(body.email), password = typeof body.password === 'string' ? body.password : '';
    const account = db.prepare('SELECT id, password_hash, password_salt, status FROM users WHERE email = ?').get(email);
    const valid = account ? verifyPassword(password, account.password_salt, account.password_hash) : false;
    if (!valid || account.status !== 'active') {
      const key = request.socket.remoteAddress || 'unknown', current = loginAttempts.get(key) || { since: Date.now(), failures: 0 };
      current.failures += 1;
      loginAttempts.set(key, current);
      fail(401, 'Email or password is incorrect.');
    }
    loginAttempts.delete(request.socket.remoteAddress || 'unknown');
    createLoginSession(account.id, response);
    return sendJson(response, 200, { user: publicUser(account.id) });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    const token = cookieValue(request, COOKIE_NAME);
    if (token) db.prepare('DELETE FROM session_tokens WHERE token_hash = ?').run(tokenDigest(token));
    setSessionCookie(response, '', 0);
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/auth/me' && method === 'GET') {
    const user = requireUser(request);
    return sendJson(response, 200, { user: publicUser(user.id) });
  }

  const user = pathname.startsWith('/api/') ? requireUser(request) : null;

  if (pathname === '/api/profile' && method === 'GET') return sendJson(response, 200, { user: publicUser(user.id) });
  if (pathname === '/api/profile' && method === 'PUT') {
    const body = await readBody(request);
    db.prepare(`UPDATE student_profiles SET name = ?, college = ?, department = ?, year = ?, bio = ?,
      availability = ?, preferred_method = ?, learning_goal = ?, visibility = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?`)
      .run(requiredText(body.name, 'Name', 100), String(body.college || '').trim().slice(0, 150), String(body.department || '').trim().slice(0, 100),
        String(body.year || '').trim().slice(0, 30), String(body.bio || '').trim().slice(0, 2000), String(body.availability || '').trim().slice(0, 150),
        String(body.preferredMethod || '').trim().slice(0, 50), String(body.learningGoal || '').trim().slice(0, 500),
        ['public', 'campus', 'private'].includes(body.visibility) ? body.visibility : 'public', user.id);
    return sendJson(response, 200, { user: publicUser(user.id) });
  }

  const eventMediaRoute = pathname.match(/^\/api\/events\/(\d+)\/media\/(\d+)$/);
  if (eventMediaRoute && method === 'GET') {
    const eventId = parseId(eventMediaRoute[1], 'Event ID');
    const mediaId = parseId(eventMediaRoute[2], 'Media ID');
    const event = db.prepare('SELECT user_id, status FROM campus_events WHERE id = ?').get(eventId);
    if (!event || (event.status !== 'approved' && event.user_id !== user.id && user.role !== 'admin')) fail(404, 'Event media was not found.');
    const media = db.prepare('SELECT content_type, image_data FROM campus_event_media WHERE id = ? AND event_id = ?').get(mediaId, eventId);
    if (!media) fail(404, 'Event media was not found.');
    response.writeHead(200, {
      'Content-Type': media.content_type,
      'Content-Length': media.image_data.length,
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin'
    });
    response.end(Buffer.from(media.image_data));
    return;
  }
  if (pathname === '/api/events' && method === 'GET') {
    const view = url.searchParams.get('view') || 'upcoming';
    const views = ['upcoming', 'updates', 'mine', 'inter-college', 'workshops', 'hackathons', 'cultural', 'gallery'];
    if (!views.includes(view)) fail(400, 'Campus Connect view is invalid.');
    const category = optionalText(url.searchParams.get('category'), 'Event category', 80);
    if (category && !CAMPUS_EVENT_CATEGORIES.includes(category)) fail(400, 'Event category is invalid.');
    const search = (url.searchParams.get('q') || '').trim().slice(0, 100);
    const where = [], values = [];
    if (view === 'mine') {
      where.push('(e.user_id = ? OR EXISTS (SELECT 1 FROM campus_event_participants mine WHERE mine.event_id = e.id AND mine.user_id = ?))');
      values.push(user.id, user.id);
      where.push("(e.status = 'approved' OR e.user_id = ?)");
      values.push(user.id);
    } else {
      where.push("e.status = 'approved'");
      if (['upcoming', 'inter-college', 'workshops', 'hackathons', 'cultural'].includes(view)) where.push("e.event_date >= date('now')");
      if (view === 'inter-college') {
        const viewerCollege = db.prepare('SELECT college FROM student_profiles WHERE user_id = ?').get(user.id)?.college || '';
        if (viewerCollege) { where.push('e.college_name <> ? COLLATE NOCASE'); values.push(viewerCollege); }
      }
      if (view === 'workshops') where.push("e.category = 'Workshop'");
      if (view === 'hackathons') where.push("e.category IN ('Hackathon', 'Ideathon', 'Coding Competition')");
      if (view === 'cultural') where.push("e.category IN ('Cultural Event', 'Festival')");
      if (view === 'gallery') where.push('EXISTS (SELECT 1 FROM campus_event_media gallery WHERE gallery.event_id = e.id)');
    }
    if (category) { where.push('e.category = ?'); values.push(category); }
    if (search) {
      where.push('(e.event_name LIKE ? OR e.college_name LIKE ? OR e.location LIKE ? OR e.description LIKE ?)');
      const term = `%${search}%`; values.push(term, term, term, term);
    }
    const ordering = ['updates', 'gallery'].includes(view) ? 'e.created_at DESC' : "e.event_date ASC, e.created_at DESC";
    const rows = db.prepare(`SELECT e.id, e.user_id, e.event_name, e.college_name, e.category, e.event_date,
      e.registration_deadline, e.location, e.participation_type, e.description, e.registration_url,
      e.achievement, e.status, e.review_note, e.created_at, p.name AS organizer_name,
      (SELECT COUNT(*) FROM campus_event_likes l WHERE l.event_id = e.id) AS like_count,
      (SELECT COUNT(*) FROM campus_event_comments c WHERE c.event_id = e.id) AS comment_count,
      (SELECT COUNT(*) FROM campus_event_participants a WHERE a.event_id = e.id) AS participant_count,
      EXISTS(SELECT 1 FROM campus_event_likes l WHERE l.event_id = e.id AND l.user_id = ?) AS liked_by_me,
      EXISTS(SELECT 1 FROM campus_event_saves s WHERE s.event_id = e.id AND s.user_id = ?) AS saved_by_me,
      EXISTS(SELECT 1 FROM campus_event_participants a WHERE a.event_id = e.id AND a.user_id = ?) AS attending_by_me,
      EXISTS(SELECT 1 FROM college_follows f WHERE f.user_id = ? AND f.college_name = e.college_name) AS following_college
      FROM campus_events e JOIN student_profiles p ON p.user_id = e.user_id
      WHERE ${where.join(' AND ')} ORDER BY ${ordering} LIMIT 100`).all(user.id, user.id, user.id, user.id, ...values);
    const mediaStatement = db.prepare('SELECT id, media_type, content_type, byte_size FROM campus_event_media WHERE event_id = ? ORDER BY CASE media_type WHEN \'poster\' THEN 0 ELSE 1 END, id');
    return sendJson(response, 200, { events: rows.map(event => ({ ...event, media: mediaStatement.all(event.id) })) });
  }
  if (pathname === '/api/events' && method === 'POST') {
    const body = await readBody(request, 6 * 1024 * 1024);
    const eventName = requiredText(body.eventName, 'Event name', 120);
    const collegeName = requiredText(body.collegeName, 'College name', 160);
    const category = requiredText(body.category, 'Event category', 80);
    if (!CAMPUS_EVENT_CATEGORIES.includes(category)) fail(400, 'Choose a supported event category.');
    const eventDate = validEventDate(body.eventDate, 'Event date');
    const registrationDeadline = body.registrationDeadline ? validEventDate(body.registrationDeadline, 'Registration deadline') : '';
    if (registrationDeadline && registrationDeadline > eventDate) fail(400, 'Registration deadline cannot be after the event date.');
    const location = requiredText(body.location, 'Event location', 160);
    const participationType = requiredText(body.participationType, 'Participation type', 20).toLowerCase();
    if (!['online', 'offline', 'hybrid'].includes(participationType)) fail(400, 'Choose online, offline, or hybrid participation.');
    const description = requiredText(body.description, 'Event description', 3000);
    const registrationUrl = optionalText(body.registrationUrl, 'Registration link', 2048);
    if (registrationUrl) {
      let parsed;
      try { parsed = new URL(registrationUrl); } catch { fail(400, 'Registration link must be a valid HTTP or HTTPS URL.'); }
      if (!['http:', 'https:'].includes(parsed.protocol)) fail(400, 'Registration link must use HTTP or HTTPS.');
    }
    const achievement = optionalText(body.achievement, 'Achievement or award', 240);
    if (!Array.isArray(body.photos) || body.photos.length > 3) fail(400, 'Upload at most three event photographs.');
    const poster = parseEventImage(body.poster, 'Event poster');
    const photos = body.photos.map((image, index) => parseEventImage(image, `Event photograph ${index + 1}`));
    const created = transaction(() => {
      const event = db.prepare(`INSERT INTO campus_events(user_id, event_name, college_name, category, event_date,
        registration_deadline, location, participation_type, description, registration_url, achievement)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`)
        .get(user.id, eventName, collegeName, category, eventDate, registrationDeadline, location,
          participationType, description, registrationUrl, achievement);
      const saveMedia = db.prepare('INSERT INTO campus_event_media(event_id, media_type, content_type, image_data, byte_size) VALUES (?, ?, ?, ?, ?)');
      for (const [mediaType, image] of [['poster', poster], ...photos.map(photo => ['photo', photo])]) {
        saveMedia.run(event.id, mediaType, image.contentType, image.image, image.image.length);
      }
      const admins = db.prepare("SELECT id FROM users WHERE role = 'admin' AND status = 'active'").all();
      for (const admin of admins) createNotification(admin.id, 'campus-event-review', `A Campus Connect event update is awaiting review: ${eventName}.`);
      return event;
    });
    return sendJson(response, 201, { id: created.id, status: 'pending', message: 'Your event update was submitted for admin approval.' });
  }
  const eventCommentsRoute = pathname.match(/^\/api\/events\/(\d+)\/comments$/);
  if (eventCommentsRoute) {
    const eventId = parseId(eventCommentsRoute[1], 'Event ID');
    const event = db.prepare('SELECT user_id, status, event_name FROM campus_events WHERE id = ?').get(eventId);
    if (!event || (event.status !== 'approved' && event.user_id !== user.id && user.role !== 'admin')) fail(404, 'Event was not found.');
    if (method === 'GET') {
      const comments = db.prepare(`SELECT c.id, c.user_id, c.body, c.created_at, p.name AS author_name
        FROM campus_event_comments c JOIN student_profiles p ON p.user_id = c.user_id
        WHERE c.event_id = ? ORDER BY c.id DESC LIMIT 100`).all(eventId);
      return sendJson(response, 200, { comments });
    }
    if (method === 'POST') {
      const body = await readBody(request);
      const comment = requiredText(body.body, 'Comment', 1000);
      const result = db.prepare('INSERT INTO campus_event_comments(event_id, user_id, body) VALUES (?, ?, ?) RETURNING id').get(eventId, user.id, comment);
      if (event.user_id !== user.id) createNotification(event.user_id, 'campus-event-comment', `A student commented on your event update: ${event.event_name}.`);
      return sendJson(response, 201, { id: result.id });
    }
  }
  const eventActionRoute = pathname.match(/^\/api\/events\/(\d+)\/(like|save|attendance)$/);
  if (eventActionRoute && ['POST', 'DELETE'].includes(method)) {
    const eventId = parseId(eventActionRoute[1], 'Event ID');
    const action = eventActionRoute[2];
    const event = db.prepare('SELECT user_id, status, event_name, event_date FROM campus_events WHERE id = ?').get(eventId);
    if (!event || event.status !== 'approved') fail(404, 'Event was not found.');
    if (action === 'attendance' && method === 'POST' && event.event_date < new Date().toISOString().slice(0, 10)) fail(409, 'Attendance can only be saved for an upcoming event.');
    const tables = { like: 'campus_event_likes', save: 'campus_event_saves', attendance: 'campus_event_participants' };
    const table = tables[action];
    if (method === 'POST') {
      const result = db.prepare(`INSERT OR IGNORE INTO ${table}(event_id, user_id) VALUES (?, ?)`).run(eventId, user.id);
      if (result.changes && event.user_id !== user.id && action !== 'save') {
        createNotification(event.user_id, action === 'like' ? 'campus-event-like' : 'campus-event-attendance', `A student ${action === 'like' ? 'liked' : 'is attending'} your event: ${event.event_name}.`);
      }
    } else db.prepare(`DELETE FROM ${table} WHERE event_id = ? AND user_id = ?`).run(eventId, user.id);
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/colleges/following' && method === 'GET') {
    return sendJson(response, 200, { colleges: db.prepare('SELECT college_name, created_at FROM college_follows WHERE user_id = ? ORDER BY college_name').all(user.id) });
  }
  if (pathname === '/api/colleges/following' && ['POST', 'DELETE'].includes(method)) {
    const body = await readBody(request), collegeName = requiredText(body.collegeName, 'College name', 160);
    if (method === 'POST') db.prepare('INSERT OR IGNORE INTO college_follows(user_id, college_name) VALUES (?, ?)').run(user.id, collegeName);
    else db.prepare('DELETE FROM college_follows WHERE user_id = ? AND college_name = ?').run(user.id, collegeName);
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/students' && method === 'GET') {
    const search = (url.searchParams.get('q') || '').trim().slice(0, 100);
    const college = (url.searchParams.get('college') || '').trim().slice(0, 150);
    let rows = db.prepare(`SELECT u.id FROM users u JOIN student_profiles p ON p.user_id = u.id
      WHERE u.role = 'student' AND u.status = 'active' AND (p.visibility = 'public' OR (p.visibility = 'campus' AND p.college <> '' AND p.college = (SELECT college FROM student_profiles WHERE user_id = ?)))
      AND u.id <> ? AND (? = '' OR p.college = ?)
      AND NOT EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = ? AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = ?))
      ORDER BY p.name LIMIT 100`).all(user.id, user.id, college, college, user.id, user.id);
    const profiles = rows.map(row => {const { email, ...profile } = publicUser(row.id);return profile}).filter(profile => {
      const text = [profile.name, profile.college, profile.department, ...profile.teach, ...profile.learn].join(' ').toLowerCase();
      return !search || text.includes(search.toLowerCase());
    });
    return sendJson(response, 200, { students: profiles });
  }

  if (pathname === '/api/skills' && method === 'GET') {
    return sendJson(response, 200, { skills: publicUser(user.id).skills });
  }
  if (pathname === '/api/skills' && method === 'POST') {
    const body = await readBody(request);
    const skill = saveStudentSkill(user.id, body);
    return sendJson(response, 201, { skill });
  }
  const skillRoute = pathname.match(/^\/api\/skills\/(\d+)$/);
  if (skillRoute && method === 'PUT') {
    const skill = saveStudentSkill(user.id, await readBody(request), parseId(skillRoute[1], 'Skill ID'));
    return sendJson(response, 200, { skill });
  }
  if (skillRoute && method === 'DELETE') {
    const result = db.prepare('DELETE FROM student_skills WHERE id = ? AND user_id = ?').run(parseId(skillRoute[1], 'Skill ID'), user.id);
    if (!result.changes) fail(404, 'Skill entry was not found.');
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/swap-requests' && method === 'GET') {
    const requests = db.prepare(`SELECT r.*, ap.name AS from_name, tp.name AS to_name
      FROM swap_requests r JOIN student_profiles ap ON ap.user_id = r.from_user_id
      JOIN student_profiles tp ON tp.user_id = r.to_user_id
      WHERE (r.from_user_id = ? OR r.to_user_id = ?) AND NOT EXISTS (
        SELECT 1 FROM blocked_users b WHERE (b.blocker_id = r.from_user_id AND b.blocked_id = r.to_user_id)
        OR (b.blocker_id = r.to_user_id AND b.blocked_id = r.from_user_id)
      ) ORDER BY r.created_at DESC`).all(user.id, user.id);
    return sendJson(response, 200, { requests });
  }
  if (pathname === '/api/swap-requests' && method === 'POST') {
    const body = await readBody(request), toId = parseId(body.toUserId, 'Student ID');
    if (toId === user.id) fail(400, 'You cannot request a swap with yourself.');
    if (!canContactUser(user.id, toId)) fail(404, 'Student was not found or cannot be contacted.');
    if (db.prepare("SELECT id FROM swap_requests WHERE from_user_id = ? AND to_user_id = ? AND status = 'pending'").get(user.id, toId)) fail(409, 'A pending swap request already exists.');
    const created = db.prepare(`INSERT INTO swap_requests(from_user_id, to_user_id, teach_skill, learn_skill, message)
      VALUES (?, ?, ?, ?, ?) RETURNING id`).get(user.id, toId, requiredText(body.teach, 'Teaching skill', 80), requiredText(body.learn, 'Learning skill', 80), String(body.message || '').trim().slice(0, 1000));
    notifyUser(toId, 'swap-request', 'You received a new skill swap request.');
    return sendJson(response, 201, { id: created.id });
  }
  const requestRoute = pathname.match(/^\/api\/swap-requests\/(\d+)$/);
  if (requestRoute && method === 'PATCH') {
    const body = await readBody(request), id = parseId(requestRoute[1], 'Request ID');
    const requestRow = db.prepare('SELECT * FROM swap_requests WHERE id = ?').get(id);
    if (!requestRow) fail(404, 'Swap request was not found.');
    if (body.status === 'cancelled' && requestRow.from_user_id === user.id && requestRow.status === 'pending') {
      db.prepare("UPDATE swap_requests SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(id);
      return sendJson(response, 200, { ok: true });
    }
    if (![requestRow.to_user_id].includes(user.id) || requestRow.status !== 'pending' || !['accepted', 'rejected'].includes(body.status)) fail(403, 'This request cannot be changed by this account.');
    db.prepare('UPDATE swap_requests SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(body.status, id);
    notifyUser(requestRow.from_user_id, `swap-${body.status}`, `Your skill swap request was ${body.status}.`);
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/sessions' && method === 'GET') {
    const sessions = db.prepare(`SELECT s.*, tp.name AS teacher_name, lp.name AS learner_name
      , EXISTS(SELECT 1 FROM reviews r WHERE r.session_id = s.id AND r.reviewer_id = ?) AS reviewed_by_me
      FROM learning_sessions s JOIN student_profiles tp ON tp.user_id = s.teacher_id
      JOIN student_profiles lp ON lp.user_id = s.learner_id
      WHERE s.teacher_id = ? OR s.learner_id = ? ORDER BY s.starts_at`).all(user.id, user.id, user.id);
    return sendJson(response, 200, { sessions });
  }
  if (pathname === '/api/sessions' && method === 'POST') {
    const body = await readBody(request), teacherId = parseId(body.teacherId, 'Teacher ID');
    if (teacherId === user.id) fail(400, 'You cannot schedule a session with yourself.');
    const startsAt = requiredText(body.startsAt, 'Session date and time', 40), startDate = new Date(startsAt);
    if (Number.isNaN(startDate.getTime()) || startDate.getTime() <= Date.now()) fail(400, 'Choose a future session date.');
    const duration = Number(body.durationMinutes);
    if (!Number.isInteger(duration) || duration < 15 || duration > 240) fail(400, 'Session duration must be between 15 and 240 minutes.');
    if (!canContactUser(user.id, teacherId)) fail(404, 'Teacher was not found or cannot be contacted.');
    const skillName = requiredText(body.skill, 'Skill name', 80);
    if (!db.prepare(`SELECT 1 FROM student_skills ss JOIN skills s ON s.id = ss.skill_id
      WHERE ss.user_id = ? AND ss.direction = 'teach' AND lower(s.name) = lower(?)`).get(teacherId, skillName)) fail(400, 'The selected teacher does not list that skill.');
    const session = transaction(() => {
      db.prepare('INSERT INTO credit_wallets(user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING').run(user.id);
      const wallet = db.prepare('SELECT balance FROM credit_wallets WHERE user_id = ?').get(user.id);
      if (wallet.balance < duration) fail(409, 'You do not have enough credits to reserve this session.');
      const overlap = db.prepare(`SELECT 1 FROM learning_sessions
        WHERE status IN ('pending', 'scheduled') AND (teacher_id IN (?, ?) OR learner_id IN (?, ?))
        AND unixepoch(starts_at) < unixepoch(?) AND unixepoch(starts_at) + duration_minutes * 60 > unixepoch(?) LIMIT 1`)
        .get(user.id, teacherId, user.id, teacherId, new Date(startDate.getTime() + duration * 60000).toISOString(), startDate.toISOString());
      if (overlap) fail(409, 'One of the participants already has a session at that time.');
      const created = db.prepare(`INSERT INTO learning_sessions(teacher_id, learner_id, skill_name, starts_at, duration_minutes, description)
        VALUES (?, ?, ?, ?, ?, ?) RETURNING id`).get(teacherId, user.id, skillName, startDate.toISOString(), duration, String(body.description || '').trim().slice(0, 1000));
      db.prepare('UPDATE credit_wallets SET balance = balance - ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(duration, user.id);
      db.prepare(`INSERT INTO credit_transactions(user_id, amount, kind, status, session_id, idempotency_key, description)
        VALUES (?, ?, 'session_spend', 'pending', ?, ?, ?)`).run(user.id, -duration, created.id, `session:${created.id}:reserve`, 'Credits reserved for a pending learning session');
      return created;
    });
    notifyUser(teacherId, 'session-invitation', 'You received a learning session invitation.');
    return sendJson(response, 201, { id: session.id, status: 'pending' });
  }
  const sessionRoute = pathname.match(/^\/api\/sessions\/(\d+)$/);
  if (sessionRoute && method === 'PATCH') {
    const id = parseId(sessionRoute[1], 'Session ID'), body = await readBody(request);
    const session = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(id);
    if (!session) fail(404, 'Learning session was not found.');
    if (![session.teacher_id, session.learner_id].includes(user.id)) fail(403, 'Only session participants can change this session.');
    if (body.status === 'scheduled' && user.id === session.teacher_id && session.status === 'pending') {
      const spend = db.prepare("SELECT * FROM credit_transactions WHERE session_id = ? AND kind = 'session_spend' AND status = 'pending'").get(id);
      const wallet = db.prepare('SELECT balance FROM credit_wallets WHERE user_id = ?').get(session.learner_id);
      if (!spend || !wallet) fail(409, 'The learner credit reservation is no longer available.');
      transaction(() => {
        db.prepare("UPDATE credit_transactions SET status = 'settled' WHERE id = ?").run(spend.id);
        db.prepare("UPDATE learning_sessions SET status = 'scheduled', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(id);
      });
      notifyUser(session.learner_id, 'session-accepted', 'Your learning session invitation was accepted.');
      return sendJson(response, 200, { ok: true, status: 'scheduled' });
    }
    if (body.status === 'declined' && user.id === session.teacher_id && session.status === 'pending') {
      transaction(() => {
        db.prepare("UPDATE learning_sessions SET status = 'declined', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(id);
        const spend = db.prepare("SELECT * FROM credit_transactions WHERE session_id = ? AND kind = 'session_spend' AND status = 'pending'").get(id);
        if (spend) {
          db.prepare("UPDATE credit_transactions SET status = 'reversed' WHERE id = ?").run(spend.id);
          db.prepare('UPDATE credit_wallets SET balance = balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(Math.abs(spend.amount), session.learner_id);
        }
      });
      notifyUser(session.learner_id, 'session-declined', 'Your learning session invitation was declined.');
      return sendJson(response, 200, { ok: true, status: 'declined' });
    }
    if (body.status === 'cancelled' && ['pending', 'scheduled'].includes(session.status)) {
      transaction(() => {
        db.prepare("UPDATE learning_sessions SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(id);
        const pendingSpend = db.prepare("SELECT * FROM credit_transactions WHERE session_id = ? AND kind = 'session_spend' AND status = 'pending'").get(id);
        if (pendingSpend) {
          db.prepare("UPDATE credit_transactions SET status = 'reversed' WHERE id = ?").run(pendingSpend.id);
          db.prepare('UPDATE credit_wallets SET balance = balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(Math.abs(pendingSpend.amount), session.learner_id);
        }
        const spend = db.prepare("SELECT * FROM credit_transactions WHERE session_id = ? AND kind = 'session_spend' AND status = 'settled'").get(id);
        if (spend && new Date(session.starts_at).getTime() > Date.now()) {
          const refundKey = `session:${id}:refund`;
          if (!db.prepare('SELECT id FROM credit_transactions WHERE idempotency_key = ?').get(refundKey)) {
            db.prepare("INSERT INTO credit_transactions(user_id, amount, kind, status, session_id, idempotency_key, description) VALUES (?, ?, 'adjustment', 'settled', ?, ?, ?)")
              .run(session.learner_id, Math.abs(spend.amount), id, refundKey, 'Credit refund for a cancelled future session');
            db.prepare('UPDATE credit_wallets SET balance = balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(Math.abs(spend.amount), session.learner_id);
          }
        }
      });
      const other = user.id === session.teacher_id ? session.learner_id : session.teacher_id;
      notifyUser(other, 'session-cancelled', 'A learning session was cancelled.');
      return sendJson(response, 200, { ok: true, status: 'cancelled' });
    }
    if (body.startsAt && [session.teacher_id, session.learner_id].includes(user.id) && session.status === 'scheduled') {
      const date = new Date(body.startsAt);
      if (Number.isNaN(date.getTime()) || date.getTime() <= Date.now()) fail(400, 'Choose a future session date.');
      const overlap = db.prepare(`SELECT 1 FROM learning_sessions
        WHERE id <> ? AND status IN ('pending', 'scheduled') AND (teacher_id IN (?, ?) OR learner_id IN (?, ?))
        AND unixepoch(starts_at) < unixepoch(?) AND unixepoch(starts_at) + duration_minutes * 60 > unixepoch(?) LIMIT 1`)
        .get(id, session.teacher_id, session.learner_id, session.teacher_id, session.learner_id,
          new Date(date.getTime() + session.duration_minutes * 60000).toISOString(), date.toISOString());
      if (overlap) fail(409, 'One of the participants already has a session at that time.');
      db.prepare('UPDATE learning_sessions SET starts_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(date.toISOString(), id);
      return sendJson(response, 200, { ok: true, startsAt: date.toISOString() });
    }
    fail(409, 'This session action is not available.');
  }
  const confirmRoute = pathname.match(/^\/api\/sessions\/(\d+)\/confirm$/);
  if (confirmRoute && method === 'POST') return sendJson(response, 200, { session: completeLearningSession(parseId(confirmRoute[1], 'Session ID'), user.id) });

  if (pathname === '/api/wallet' && method === 'GET') {
    const wallet = db.prepare('SELECT balance FROM credit_wallets WHERE user_id = ?').get(user.id) || { balance: 0 };
    const pending = db.prepare("SELECT COALESCE(SUM(amount), 0) AS pending FROM credit_transactions WHERE user_id = ? AND status = 'pending'").get(user.id).pending;
    const transactions = db.prepare('SELECT id, amount, kind, status, description, created_at FROM credit_transactions WHERE user_id = ? ORDER BY id DESC LIMIT 100').all(user.id);
    return sendJson(response, 200, { balance: wallet.balance, pending, transactions });
  }

  if (pathname === '/api/learning-activity' && method === 'GET') {
    const activity = db.prepare(`SELECT activity_type AS type, skill_name AS skill, detail, created_at
      FROM learning_activity WHERE user_id = ? ORDER BY id DESC LIMIT 30`).all(user.id);
    const days = db.prepare(`SELECT DISTINCT substr(created_at, 1, 10) AS day FROM learning_activity
      WHERE user_id = ? ORDER BY day DESC LIMIT 370`).all(user.id).map(row => row.day);
    const today = new Date();
    const todayKey = today.toISOString().slice(0, 10);
    const yesterday = new Date(today);
    yesterday.setUTCDate(yesterday.getUTCDate() - 1);
    let expected = days[0] === todayKey ? today : days[0] === yesterday.toISOString().slice(0, 10) ? yesterday : null;
    let streak = 0;
    for (const day of days) {
      if (!expected || day !== expected.toISOString().slice(0, 10)) break;
      streak += 1;
      expected = new Date(expected);
      expected.setUTCDate(expected.getUTCDate() - 1);
    }
    return sendJson(response, 200, { activity, streak });
  }
  if (pathname === '/api/achievements' && method === 'GET') {
    const earned = db.prepare(`SELECT a.code, a.name, a.description, ua.unlocked_at
      FROM achievements a LEFT JOIN user_achievements ua ON ua.achievement_id = a.id AND ua.user_id = ?
      ORDER BY a.id`).all(user.id);
    return sendJson(response, 200, { achievements: earned });
  }
  if (pathname === '/api/leaderboard' && method === 'GET') {
    const metric = url.searchParams.get('metric') || 'teacher', period = url.searchParams.get('period') || 'monthly';
    if (!['teacher', 'learner', 'active', 'rating'].includes(metric) || !['weekly', 'monthly', 'all'].includes(period)) fail(400, 'Leaderboard filters are invalid.');
    const days = period === 'weekly' ? 7 : 30;
    const since = period === 'all' ? '1970-01-01 00:00:00' : new Date(Date.now() - days * 86400000).toISOString().slice(0, 19).replace('T', ' ');
    let rows;
    if (metric === 'teacher' || metric === 'learner') {
      const field = metric === 'teacher' ? 'teacher_id' : 'learner_id';
      rows = db.prepare(`SELECT u.id, p.name, COUNT(*) AS score FROM learning_sessions ls
        JOIN users u ON u.id = ls.${field} JOIN student_profiles p ON p.user_id = u.id
        WHERE ls.status = 'completed' AND ls.completed_at >= ? AND u.status = 'active' AND p.visibility = 'public'
        GROUP BY u.id ORDER BY score DESC, p.name LIMIT 50`).all(since);
    } else if (metric === 'active') {
      rows = db.prepare(`SELECT u.id, p.name, COUNT(a.id) AS score FROM learning_activity a
        JOIN users u ON u.id = a.user_id JOIN student_profiles p ON p.user_id = u.id
        WHERE a.created_at >= ? AND u.status = 'active' AND p.visibility = 'public'
        GROUP BY u.id ORDER BY score DESC, p.name LIMIT 50`).all(since);
    } else {
      rows = db.prepare(`SELECT u.id, p.name, ROUND(AVG(r.stars), 2) AS score, COUNT(r.id) AS review_count
        FROM reviews r JOIN users u ON u.id = r.reviewee_id JOIN student_profiles p ON p.user_id = u.id
        WHERE r.created_at >= ? AND u.status = 'active' AND p.visibility = 'public'
        GROUP BY u.id ORDER BY score DESC, review_count DESC LIMIT 50`).all(since);
    }
    return sendJson(response, 200, { metric, period, rankings: rows });
  }

  const reviewRoute = pathname.match(/^\/api\/sessions\/(\d+)\/reviews$/);
  if (reviewRoute && method === 'GET') {
    const id = parseId(reviewRoute[1], 'Session ID'), session = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(id);
    if (!session || ![session.teacher_id, session.learner_id].includes(user.id)) fail(404, 'Session review was not found.');
    return sendJson(response, 200, { review: db.prepare('SELECT stars, teaching_quality, communication, feedback, created_at FROM reviews WHERE session_id = ? AND reviewer_id = ?').get(id, user.id) || null });
  }
  if (reviewRoute && method === 'POST') {
    const id = parseId(reviewRoute[1], 'Session ID'), body = await readBody(request);
    const session = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(id);
    if (!session || session.status !== 'completed') fail(409, 'Reviews are only available for completed sessions.');
    const revieweeId = session.teacher_id === user.id ? session.learner_id : session.learner_id === user.id ? session.teacher_id : null;
    if (!revieweeId) fail(403, 'Only a session participant can leave a review.');
    const stars = Number(body.stars), teachingQuality = Number(body.teachingQuality), communication = Number(body.communication);
    if (![stars, teachingQuality, communication].every(value => Number.isInteger(value) && value >= 1 && value <= 5)) fail(400, 'Review scores must be between 1 and 5.');
    const feedback = String(body.feedback || '').trim().slice(0, 2000);
    transaction(() => {
      db.prepare(`INSERT INTO reviews(session_id, reviewer_id, reviewee_id, stars, teaching_quality, communication, feedback)
        VALUES (?, ?, ?, ?, ?, ?, ?)`).run(id, user.id, revieweeId, stars, teachingQuality, communication, feedback);
      if (stars >= 4) {
        const key = `review:${id}:${user.id}:positive`;
        db.prepare('INSERT OR IGNORE INTO credit_wallets(user_id) VALUES (?)').run(revieweeId);
        const reward = db.prepare("INSERT OR IGNORE INTO credit_transactions(user_id, amount, kind, status, session_id, idempotency_key, description) VALUES (?, 5, 'review_bonus', 'settled', ?, ?, ?)")
          .run(revieweeId, id, key, 'Bonus for a verified positive session review');
        if (reward.changes) db.prepare('UPDATE credit_wallets SET balance = balance + 5, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(revieweeId);
      }
      notifyUser(revieweeId, 'review', 'You received a review for a completed session.');
      refreshAchievements(revieweeId);
    });
    return sendJson(response, 201, { ok: true });
  }

  if (pathname === '/api/certificates' && method === 'GET') {
    const certificates = db.prepare('SELECT * FROM certificates WHERE user_id = ? ORDER BY issued_at DESC').all(user.id);
    return sendJson(response, 200, { certificates });
  }
  const certificateRoute = pathname.match(/^\/api\/sessions\/(\d+)\/certificate$/);
  if (certificateRoute && method === 'POST') {
    const id = parseId(certificateRoute[1], 'Session ID');
    const session = db.prepare('SELECT * FROM learning_sessions WHERE id = ?').get(id);
    if (!session || session.status !== 'completed' || session.learner_id !== user.id) fail(403, 'A certificate is available to the learner after a completed session.');
    let certificate = db.prepare('SELECT * FROM certificates WHERE user_id = ? AND session_id = ?').get(user.id, id);
    if (!certificate) certificate = db.prepare(`INSERT INTO certificates(user_id, session_id, certificate_code, skill_name, learning_hours)
      VALUES (?, ?, ?, ?, ?) RETURNING *`).get(user.id, id, randomUUID(), session.skill_name, session.duration_minutes / 60);
    return sendJson(response, 201, { certificate, accreditation: 'SkillSwap participation certificate; not an accredited academic qualification.' });
  }

  if (pathname === '/api/verification' && method === 'GET') {
    return sendJson(response, 200, { requests: db.prepare('SELECT id, college_email, status, created_at, reviewed_at FROM verification_requests WHERE user_id = ? ORDER BY id DESC').all(user.id) });
  }
  if (pathname === '/api/verification' && method === 'POST') {
    const body = await readBody(request), email = normalizeEmail(body.collegeEmail);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, 'Enter a valid college email address.');
    const latest = db.prepare("SELECT id FROM verification_requests WHERE user_id = ? AND status = 'pending'").get(user.id);
    if (latest) fail(409, 'A verification request is already being reviewed.');
    const result = db.prepare('INSERT INTO verification_requests(user_id, college_email) VALUES (?, ?) RETURNING id').get(user.id, email);
    db.prepare("UPDATE student_profiles SET verification_status = 'pending' WHERE user_id = ?").run(user.id);
    notifyUser(user.id, 'verification', 'Your student verification request is pending administrator review.');
    return sendJson(response, 201, { id: result.id, status: 'pending', notice: 'This prototype stores no student ID documents; verification must be completed manually by an administrator.' });
  }

  if (pathname === '/api/reports' && method === 'POST') {
    const body = await readBody(request), targetId = parseId(body.userId, 'Reported user ID');
    if (targetId === user.id || !db.prepare('SELECT id FROM users WHERE id = ?').get(targetId)) fail(400, 'The reported account is invalid.');
    const reason = requiredText(body.reason, 'Report reason', 1000);
    const result = db.prepare('INSERT INTO reports(reporter_id, reported_user_id, reason) VALUES (?, ?, ?) RETURNING id').get(user.id, targetId, reason);
    return sendJson(response, 201, { id: result.id, status: 'pending' });
  }
  if (pathname === '/api/blocks' && method === 'GET') {
    return sendJson(response, 200, { users: db.prepare(`SELECT u.id, p.name, b.created_at FROM blocked_users b
      JOIN users u ON u.id = b.blocked_id JOIN student_profiles p ON p.user_id = u.id WHERE b.blocker_id = ?`).all(user.id) });
  }
  if (pathname === '/api/blocks' && method === 'POST') {
    const body = await readBody(request), targetId = parseId(body.userId, 'Blocked user ID');
    if (targetId === user.id || !db.prepare('SELECT id FROM users WHERE id = ?').get(targetId)) fail(400, 'The account to block is invalid.');
    db.prepare('INSERT OR IGNORE INTO blocked_users(blocker_id, blocked_id) VALUES (?, ?)').run(user.id, targetId);
    return sendJson(response, 201, { ok: true });
  }
  const blockRoute = pathname.match(/^\/api\/blocks\/(\d+)$/);
  if (blockRoute && method === 'DELETE') {
    db.prepare('DELETE FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?').run(user.id, parseId(blockRoute[1], 'Blocked user ID'));
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/account-deletion' && method === 'GET') {
    return sendJson(response, 200, { requests: db.prepare('SELECT id, reason, status, created_at FROM account_deletion_requests WHERE user_id = ? ORDER BY id DESC').all(user.id) });
  }
  if (pathname === '/api/account-deletion' && method === 'POST') {
    const body = await readBody(request);
    db.prepare("INSERT OR IGNORE INTO account_deletion_requests(user_id, reason) VALUES (?, ?)").run(user.id, String(body.reason || '').trim().slice(0, 1000));
    return sendJson(response, 202, { status: 'pending', message: 'Your account deletion request was recorded for administrator review.' });
  }
  if (pathname === '/api/account-deletion' && method === 'PATCH') {
    const body = await readBody(request);
    if (body.status !== 'withdrawn') fail(400, 'Only pending deletion requests can be withdrawn.');
    const result = db.prepare("UPDATE account_deletion_requests SET status = 'withdrawn' WHERE user_id = ? AND status = 'pending'").run(user.id);
    if (!result.changes) fail(404, 'Pending account deletion request was not found.');
    return sendJson(response, 200, { status: 'withdrawn' });
  }
  if (pathname === '/api/auth/password' && method === 'PUT') {
    const body = await readBody(request), account = db.prepare('SELECT password_hash, password_salt FROM users WHERE id = ?').get(user.id);
    if (!verifyPassword(String(body.currentPassword || ''), account.password_salt, account.password_hash)) fail(401, 'Current password is incorrect.');
    const nextPassword = requiredText(body.newPassword, 'New password', 200);
    if (nextPassword.length < 8) fail(400, 'New password must be at least 8 characters.');
    const credentials = hashPassword(nextPassword);
    db.prepare('UPDATE users SET password_hash = ?, password_salt = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(credentials.hash, credentials.salt, user.id);
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/notifications' && method === 'GET') {
    return sendJson(response, 200, { notifications: db.prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 100').all(user.id) });
  }
  if (pathname === '/api/notifications/read-all' && method === 'POST') {
    db.prepare('UPDATE notifications SET read_at = CURRENT_TIMESTAMP WHERE user_id = ? AND read_at IS NULL').run(user.id);
    return sendJson(response, 200, { ok: true });
  }
  const notificationRoute = pathname.match(/^\/api\/notifications\/(\d+)\/read$/);
  if (notificationRoute && method === 'POST') {
    const result = db.prepare('UPDATE notifications SET read_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?').run(parseId(notificationRoute[1], 'Notification ID'), user.id);
    if (!result.changes) fail(404, 'Notification was not found.');
    return sendJson(response, 200, { ok: true });
  }

  if (pathname === '/api/conversations' && method === 'GET') {
    const conversations = db.prepare(`SELECT c.id, c.kind, c.title, c.created_at,
      (SELECT body FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
      (SELECT created_at FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS last_message_at,
      (SELECT cm2.user_id FROM conversation_members cm2 WHERE cm2.conversation_id = c.id AND cm2.user_id <> ? LIMIT 1) AS other_user_id,
      (SELECT p.name FROM conversation_members cm2 JOIN student_profiles p ON p.user_id = cm2.user_id
        WHERE cm2.conversation_id = c.id AND cm2.user_id <> ? LIMIT 1) AS other_name
      FROM conversations c JOIN conversation_members cm ON cm.conversation_id = c.id
      WHERE cm.user_id = ? AND NOT EXISTS (
        SELECT 1 FROM conversation_members cm2 JOIN blocked_users b
          ON (b.blocker_id = ? AND b.blocked_id = cm2.user_id) OR (b.blocker_id = cm2.user_id AND b.blocked_id = ?)
        WHERE cm2.conversation_id = c.id AND cm2.user_id <> ?
      ) ORDER BY COALESCE(last_message_at, c.created_at) DESC`).all(user.id, user.id, user.id, user.id, user.id, user.id);
    return sendJson(response, 200, { conversations });
  }
  if (pathname === '/api/conversations' && method === 'POST') {
    const body = await readBody(request), memberIds = [...new Set([user.id, ...(Array.isArray(body.memberIds) ? body.memberIds.map(id => parseId(id, 'Member ID')) : [])])];
    if (memberIds.length < 2 || memberIds.length > 20) fail(400, 'A conversation needs 2 to 20 participants.');
    const kind = body.kind === 'group' ? 'group' : 'direct';
    const title = kind === 'group' ? requiredText(body.title, 'Group name', 100) : '';
    for (const memberId of memberIds) {
      if (memberId !== user.id && db.prepare('SELECT 1 FROM blocked_users WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)').get(user.id, memberId, memberId, user.id)) fail(403, 'A conversation cannot include blocked accounts.');
    }
    const created = transaction(() => {
      const conversation = db.prepare('INSERT INTO conversations(kind, title, created_by) VALUES (?, ?, ?) RETURNING id').get(kind, title, user.id);
      const addMember = db.prepare('INSERT INTO conversation_members(conversation_id, user_id) SELECT ?, id FROM users WHERE id = ? AND status = ?');
      for (const id of memberIds) {
        if (id !== user.id && !canContactUser(user.id, id)) fail(404, 'A conversation participant was not found or cannot be contacted.');
        addMember.run(conversation.id, id, 'active');
      }
      const count = db.prepare('SELECT COUNT(*) AS count FROM conversation_members WHERE conversation_id = ?').get(conversation.id).count;
      if (count !== memberIds.length) fail(404, 'A conversation participant was not found.');
      return conversation;
    });
    return sendJson(response, 201, { id: created.id });
  }
  const conversationRoute = pathname.match(/^\/api\/conversations\/(\d+)\/messages$/);
  if (conversationRoute && method === 'GET') {
    const id = parseId(conversationRoute[1], 'Conversation ID');
    if (!db.prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?').get(id, user.id)) fail(403, 'You are not a conversation participant.');
    if (db.prepare(`SELECT 1 FROM conversation_members cm JOIN blocked_users b
      ON (b.blocker_id = ? AND b.blocked_id = cm.user_id) OR (b.blocker_id = cm.user_id AND b.blocked_id = ?)
      WHERE cm.conversation_id = ? AND cm.user_id <> ? LIMIT 1`).get(user.id, user.id, id, user.id)) fail(403, 'This conversation is unavailable because of a block.');
    db.prepare('UPDATE conversation_members SET last_read_at = CURRENT_TIMESTAMP WHERE conversation_id = ? AND user_id = ?').run(id, user.id);
    return sendJson(response, 200, { messages: db.prepare(`SELECT m.id, m.sender_id, p.name AS sender_name, m.body, m.resource_url, m.created_at
      FROM messages m JOIN student_profiles p ON p.user_id = m.sender_id WHERE m.conversation_id = ? ORDER BY m.id DESC LIMIT 200`).all(id).reverse() });
  }
  if (conversationRoute && method === 'POST') {
    const id = parseId(conversationRoute[1], 'Conversation ID'), body = await readBody(request);
    if (!db.prepare('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?').get(id, user.id)) fail(403, 'You are not a conversation participant.');
    if (db.prepare(`SELECT 1 FROM conversation_members cm JOIN blocked_users b
      ON (b.blocker_id = ? AND b.blocked_id = cm.user_id) OR (b.blocker_id = cm.user_id AND b.blocked_id = ?)
      WHERE cm.conversation_id = ? AND cm.user_id <> ? LIMIT 1`).get(user.id, user.id, id, user.id)) fail(403, 'This conversation is unavailable because of a block.');
    const text = requiredText(body.text, 'Message', 4000), resource = String(body.resourceUrl || '').trim();
    if (resource && !/^https:\/\//i.test(resource)) fail(400, 'Shared resources must use HTTPS links.');
    const message = db.prepare('INSERT INTO messages(conversation_id, sender_id, body, resource_url) VALUES (?, ?, ?, ?) RETURNING id, created_at')
      .get(id, user.id, text, resource.slice(0, 1000));
    const members = db.prepare('SELECT user_id FROM conversation_members WHERE conversation_id = ? AND user_id <> ?').all(id, user.id);
    for (const member of members) notifyUser(member.user_id, 'message', 'You received a new message.');
    return sendJson(response, 201, { message });
  }

  if (pathname === '/api/roadmaps' && method === 'GET') {
    const roadmaps = db.prepare('SELECT * FROM roadmaps WHERE user_id = ? ORDER BY id DESC').all(user.id);
    return sendJson(response, 200, { roadmaps });
  }
  if (pathname === '/api/roadmaps' && method === 'POST') {
    const body = await readBody(request), skill = requiredText(body.skill, 'Skill', 80);
    const current = requiredText(body.currentLevel, 'Current level', 30), target = requiredText(body.targetLevel, 'Target level', 30);
    const hours = Number(body.hoursPerWeek), weeks = Number(body.targetWeeks);
    if (!['Beginner','Intermediate','Advanced','Expert'].includes(current) || !['Beginner','Intermediate','Advanced','Expert'].includes(target)) fail(400, 'Choose a supported current and target level.');
    if (!Number.isInteger(hours) || hours < 1 || hours > 80 || !Number.isInteger(weeks) || weeks < 1 || weeks > 260) fail(400, 'Study hours and target period are outside allowed limits.');
    const stages = [
      ['Foundations', `Learn the core concepts and vocabulary for ${skill}.`, 'Official documentation and beginner tutorials'],
      ['Guided practice', `Complete short guided exercises and explain the key ideas in ${skill}.`, 'Practice exercises and peer sessions'],
      ['Applied project', `Build a small practical project using ${skill}.`, 'Project-based learning resources'],
      ['Review and mastery', `Review gaps, get feedback, and demonstrate your progress in ${skill}.`, 'Peer review and a final portfolio project']
    ];
    const roadmapId = transaction(() => {
      const roadmap = db.prepare('INSERT INTO roadmaps(user_id, skill_name, current_level, target_level, hours_per_week, target_weeks) VALUES (?, ?, ?, ?, ?, ?) RETURNING id')
        .get(user.id, skill, current, target, hours, weeks);
      const add = db.prepare('INSERT INTO roadmap_items(roadmap_id, stage_number, title, description, resource) VALUES (?, ?, ?, ?, ?)');
      stages.forEach((stage, index) => add.run(roadmap.id, index + 1, stage[0], stage[1], stage[2]));
      return roadmap.id;
    });
    return sendJson(response, 201, { roadmapId, generatedBy: 'rule-based fallback', stages });
  }
  const roadmapRoute = pathname.match(/^\/api\/roadmaps\/(\d+)$/);
  if (roadmapRoute && method === 'GET') {
    const id = parseId(roadmapRoute[1], 'Roadmap ID'), roadmap = db.prepare('SELECT * FROM roadmaps WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!roadmap) fail(404, 'Roadmap was not found.');
    const items = db.prepare('SELECT * FROM roadmap_items WHERE roadmap_id = ? ORDER BY stage_number, id').all(id);
    const completed = items.filter(item => item.completed_at).length;
    return sendJson(response, 200, { roadmap, items, completion: items.length ? Math.round(completed / items.length * 100) : 0 });
  }
  const roadmapItemRoute = pathname.match(/^\/api\/roadmaps\/(\d+)\/items\/(\d+)$/);
  if (roadmapItemRoute && method === 'PATCH') {
    const roadmapId = parseId(roadmapItemRoute[1], 'Roadmap ID'), itemId = parseId(roadmapItemRoute[2], 'Roadmap item ID'), body = await readBody(request);
    if (!db.prepare('SELECT id FROM roadmaps WHERE id = ? AND user_id = ?').get(roadmapId, user.id)) fail(404, 'Roadmap was not found.');
    const result = db.prepare('UPDATE roadmap_items SET completed_at = ? WHERE id = ? AND roadmap_id = ?')
      .run(body.completed === false ? null : new Date().toISOString(), itemId, roadmapId);
    if (!result.changes) fail(404, 'Roadmap topic was not found.');
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/skill-gap' && method === 'POST') {
    const body = await readBody(request), requested = Array.isArray(body.desiredSkills) ? body.desiredSkills.slice(0, 20).map(value => requiredText(value, 'Desired skill', 80)) : [];
    if (!requested.length) fail(400, 'Add at least one desired skill for the comparison.');
    const profile = publicUser(user.id), current = [...new Set([...profile.teach, ...profile.learn])], normalized = new Set(current.map(value => value.toLowerCase()));
    const gaps = requested.map(skill => ({ skill, alreadyListed: normalized.has(skill.toLowerCase()) }));
    const suggestedPartners = [];
    for (const gap of gaps.filter(item => !item.alreadyListed)) {
      const candidates = db.prepare(`SELECT DISTINCT u.id FROM users u
        JOIN student_profiles p ON p.user_id = u.id JOIN student_skills ss ON ss.user_id = u.id
        JOIN skills s ON s.id = ss.skill_id
        WHERE u.role = 'student' AND u.status = 'active' AND (p.visibility = 'public' OR (p.visibility = 'campus' AND p.college <> '' AND p.college = (SELECT college FROM student_profiles WHERE user_id = ?)))
        AND u.id <> ? AND ss.direction = 'teach' AND lower(s.name) = lower(?)
        AND NOT EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = ? AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = ?))
        LIMIT 5`).all(user.id, user.id, gap.skill, user.id, user.id);
      for (const candidate of candidates) suggestedPartners.push({ skill: gap.skill, student: (({ email, ...publicProfile }) => publicProfile)(publicUser(candidate.id)) });
    }
    return sendJson(response, 200, { currentSkills: current, gaps, suggestedPartners, generatedBy: 'rule-based fallback' });
  }
  const endorsementsRoute = pathname.match(/^\/api\/endorsements\/(\d+)$/);
  if (endorsementsRoute && method === 'GET') {
    const targetId = parseId(endorsementsRoute[1], 'Student ID');
    if (!canContactUser(user.id, targetId)) fail(404, 'Student was not found.');
    return sendJson(response, 200, { endorsements: db.prepare(`SELECT e.skill_id, s.name AS skill, COUNT(*) AS count
      FROM skill_endorsements e JOIN skills s ON s.id = e.skill_id
      WHERE e.endorsed_user_id = ? AND s.active = 1 GROUP BY e.skill_id, s.name ORDER BY count DESC`).all(targetId) });
  }
  if (pathname === '/api/endorsements' && method === 'POST') {
    const body = await readBody(request), targetId = parseId(body.userId, 'Student ID'), skillId = parseId(body.skillId, 'Skill ID');
    if (targetId === user.id) fail(400, 'You cannot endorse yourself.');
    if (!canContactUser(user.id, targetId)) fail(404, 'Student was not found or cannot be contacted.');
    if (!db.prepare("SELECT 1 FROM student_skills ss JOIN skills s ON s.id = ss.skill_id WHERE ss.user_id = ? AND ss.skill_id = ? AND ss.direction = 'teach' AND s.active = 1").get(targetId, skillId)) fail(404, 'That student does not list this skill to teach.');
    db.prepare('INSERT OR IGNORE INTO skill_endorsements(endorser_id, endorsed_user_id, skill_id) VALUES (?, ?, ?)').run(user.id, targetId, skillId);
    notifyUser(targetId, 'endorsement', 'A student endorsed one of your teaching skills.');
    return sendJson(response, 201, { ok: true });
  }
  if (pathname === '/api/mentor' && method === 'POST') {
    const body = await readBody(request), prompt = requiredText(body.message, 'Question', 2000);
    const reply = /roadmap|plan|study/i.test(prompt)
      ? 'This prototype can create a structured rule-based roadmap. Tell me the skill, your current level, target level, weekly study hours, and target date.'
      : /match|partner|swap/i.test(prompt)
        ? 'Add the skills you can teach and want to learn, then use Skill Matches. Recommendations are rule-based and use complementary skills, profile details, and availability.'
        : /project|portfolio/i.test(prompt)
          ? 'Choose a small project that demonstrates one skill, define a clear outcome, build it in weekly steps, and ask a peer to review it.'
          : 'I can offer basic rule-based learning guidance in this prototype. For tailored recommendations, add a skill roadmap or describe the goal and your current level.';
    db.prepare("INSERT INTO learning_activity(user_id, activity_type, detail) VALUES (?, 'mentor-question', ?)").run(user.id, prompt.slice(0, 500));
    return sendJson(response, 200, { reply, provider: 'rule-based fallback', externalAiConfigured: false });
  }

  if (pathname === '/api/admin/events' && method === 'GET') {
    requireAdmin(request);
    const status = url.searchParams.get('status') || 'pending';
    if (!['pending', 'approved', 'rejected', 'all'].includes(status)) fail(400, 'Event review status is invalid.');
    const clause = status === 'all' ? '' : 'WHERE e.status = ?';
    const values = status === 'all' ? [] : [status];
    return sendJson(response, 200, { events: db.prepare(`SELECT e.id, e.event_name, e.college_name, e.category, e.event_date,
      e.location, e.participation_type, e.description, e.achievement, e.status, e.created_at, e.review_note,
      p.name AS organizer_name, p.college AS organizer_college,
      (SELECT id FROM campus_event_media m WHERE m.event_id = e.id AND m.media_type = 'poster' ORDER BY m.id LIMIT 1) AS poster_id
      FROM campus_events e JOIN student_profiles p ON p.user_id = e.user_id ${clause}
      ORDER BY CASE e.status WHEN 'pending' THEN 0 ELSE 1 END, e.created_at DESC LIMIT 500`).all(...values) });
  }
  const adminEventRoute = pathname.match(/^\/api\/admin\/events\/(\d+)$/);
  if (adminEventRoute && method === 'PATCH') {
    const admin = requireAdmin(request), eventId = parseId(adminEventRoute[1], 'Event ID'), body = await readBody(request);
    if (!['approved', 'rejected'].includes(body.status)) fail(400, 'Choose approved or rejected.');
    const reviewNote = optionalText(body.reviewNote, 'Review note', 500);
    const event = db.prepare("SELECT id, user_id, event_name FROM campus_events WHERE id = ? AND status = 'pending'").get(eventId);
    if (!event) fail(404, 'Pending Campus Connect event was not found.');
    transaction(() => {
      db.prepare('UPDATE campus_events SET status = ?, review_note = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
        .run(body.status, reviewNote, admin.id, eventId);
      db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)')
        .run(admin.id, `campus-event-${body.status}`, 'campus-event', eventId);
      createNotification(event.user_id, 'campus-event-review', `Your event update “${event.event_name}” was ${body.status}.${reviewNote ? ` Review note: ${reviewNote}` : ''}`);
    });
    return sendJson(response, 200, { ok: true, status: body.status });
  }
  if (pathname === '/api/admin/summary' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, {
      students: db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'student'").get().count,
      activeStudents: db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'student' AND status = 'active'").get().count,
      pendingVerifications: db.prepare("SELECT COUNT(*) AS count FROM verification_requests WHERE status = 'pending'").get().count,
      pendingReports: db.prepare("SELECT COUNT(*) AS count FROM reports WHERE status = 'pending'").get().count,
      sessionsCompleted: db.prepare("SELECT COUNT(*) AS count FROM learning_sessions WHERE status = 'completed'").get().count,
      pendingEventUpdates: db.prepare("SELECT COUNT(*) AS count FROM campus_events WHERE status = 'pending'").get().count
    });
  }
  if (pathname === '/api/admin/users' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { users: db.prepare(`SELECT u.id, u.email, u.role, u.status, u.created_at,
      p.name, p.college, p.verification_status FROM users u JOIN student_profiles p ON p.user_id = u.id
      ORDER BY u.created_at DESC LIMIT 500`).all() });
  }
  const adminUserRoute = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
  if (adminUserRoute && method === 'PATCH') {
    const admin = requireAdmin(request), targetId = parseId(adminUserRoute[1], 'User ID'), body = await readBody(request);
    if (targetId === admin.id || !['active', 'suspended'].includes(body.status)) fail(400, 'This account action is not allowed.');
    const target = db.prepare('SELECT role FROM users WHERE id = ?').get(targetId);
    if (!target) fail(404, 'User account was not found.');
    if (target.role === 'admin') fail(400, 'Administrator accounts cannot be suspended through this control.');
    db.prepare('UPDATE users SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(body.status, targetId);
    db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, `user-${body.status}`, 'user', targetId);
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/admin/verifications' && method === 'GET') {
    requireAdmin(request);
    const status = url.searchParams.get('status') || 'pending';
    if (!['pending', 'verified', 'rejected', 'all'].includes(status)) fail(400, 'Verification status is invalid.');
    const clause = status === 'all' ? '' : 'WHERE v.status = ?';
    const values = status === 'all' ? [] : [status];
    return sendJson(response, 200, { requests: db.prepare(`SELECT v.*, p.name, p.college, u.email FROM verification_requests v
      JOIN users u ON u.id = v.user_id JOIN student_profiles p ON p.user_id = v.user_id ${clause}
      ORDER BY v.created_at DESC LIMIT 500`).all(...values) });
  }
  const adminVerificationRoute = pathname.match(/^\/api\/admin\/verifications\/(\d+)$/);
  if (adminVerificationRoute && method === 'PATCH') {
    const admin = requireAdmin(request), id = parseId(adminVerificationRoute[1], 'Verification ID'), body = await readBody(request);
    if (!['verified', 'rejected'].includes(body.status)) fail(400, 'Choose verified or rejected.');
    const verification = db.prepare('SELECT * FROM verification_requests WHERE id = ?').get(id);
    if (!verification || verification.status !== 'pending') fail(404, 'Pending verification request was not found.');
    transaction(() => {
      db.prepare('UPDATE verification_requests SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ?').run(body.status, admin.id, id);
      db.prepare('UPDATE student_profiles SET verification_status = ? WHERE user_id = ?').run(body.status, verification.user_id);
      db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, `verification-${body.status}`, 'verification', id);
      notifyUser(verification.user_id, 'verification', `Your student verification was ${body.status}.`);
    });
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/admin/reports' && method === 'GET') {
    requireAdmin(request);
    const status = url.searchParams.get('status') || 'pending';
    if (!['pending', 'reviewed', 'dismissed', 'all'].includes(status)) fail(400, 'Report status is invalid.');
    const clause = status === 'all' ? '' : 'WHERE r.status = ?';
    const values = status === 'all' ? [] : [status];
    return sendJson(response, 200, { reports: db.prepare(`SELECT r.*, reporter.email AS reporter_email, rp.name AS reporter_name,
      target.email AS target_email, tp.name AS target_name FROM reports r
      JOIN users reporter ON reporter.id = r.reporter_id JOIN student_profiles rp ON rp.user_id = reporter.id
      JOIN users target ON target.id = r.reported_user_id JOIN student_profiles tp ON tp.user_id = target.id
      ${clause} ORDER BY r.created_at DESC LIMIT 500`).all(...values) });
  }
  const adminReportRoute = pathname.match(/^\/api\/admin\/reports\/(\d+)$/);
  if (adminReportRoute && method === 'PATCH') {
    const admin = requireAdmin(request), id = parseId(adminReportRoute[1], 'Report ID'), body = await readBody(request);
    if (!['reviewed', 'dismissed'].includes(body.status)) fail(400, 'Choose reviewed or dismissed.');
    const report = db.prepare('SELECT * FROM reports WHERE id = ? AND status = ?').get(id, 'pending');
    if (!report) fail(404, 'Pending report was not found.');
    transaction(() => {
      db.prepare('UPDATE reports SET status = ?, reviewed_by = ? WHERE id = ?').run(body.status, admin.id, id);
      if (body.accountStatus === 'suspended' || body.accountStatus === 'active') {
        db.prepare('UPDATE users SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(body.accountStatus, report.reported_user_id);
      }
      db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, `report-${body.status}`, 'report', id);
    });
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/admin/categories' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { categories: db.prepare(`SELECT c.id, c.name, c.active, COUNT(s.id) AS skill_count
      FROM skill_categories c LEFT JOIN skills s ON s.category_id = c.id
      GROUP BY c.id ORDER BY c.name`).all() });
  }
  if (pathname === '/api/admin/categories' && method === 'POST') {
    const admin = requireAdmin(request), body = await readBody(request), name = requiredText(body.name, 'Category name', 80);
    const category = db.prepare('INSERT INTO skill_categories(name) VALUES (?) RETURNING id, name, active').get(name);
    db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, 'category-created', 'category', category.id);
    return sendJson(response, 201, { category });
  }
  const adminCategoryRoute = pathname.match(/^\/api\/admin\/categories\/(\d+)$/);
  if (adminCategoryRoute && method === 'DELETE') {
    const admin = requireAdmin(request), id = parseId(adminCategoryRoute[1], 'Category ID');
    const result = db.prepare('UPDATE skill_categories SET active = 0 WHERE id = ? AND active = 1').run(id);
    if (!result.changes) fail(404, 'Active category was not found.');
    db.prepare('UPDATE skills SET active = 0 WHERE category_id = ?').run(id);
    db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, 'category-deactivated', 'category', id);
    return sendJson(response, 200, { ok: true });
  }
  if (pathname === '/api/admin/credit-transactions' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { transactions: db.prepare(`SELECT t.*, u.email, p.name FROM credit_transactions t
      JOIN users u ON u.id = t.user_id JOIN student_profiles p ON p.user_id = u.id
      ORDER BY t.id DESC LIMIT 1000`).all() });
  }
  const adminCreditRoute = pathname.match(/^\/api\/admin\/users\/(\d+)\/credits$/);
  if (adminCreditRoute && method === 'POST') {
    const admin = requireAdmin(request), targetId = parseId(adminCreditRoute[1], 'User ID'), body = await readBody(request);
    const amount = Number(body.amount), description = requiredText(body.description, 'Adjustment reason', 300);
    if (!Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 1000) fail(400, 'Credit adjustments must be between -1000 and 1000, excluding zero.');
    const result = transaction(() => {
      db.prepare('INSERT INTO credit_wallets(user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING').run(targetId);
      const wallet = db.prepare('SELECT balance FROM credit_wallets WHERE user_id = ?').get(targetId);
      if (!wallet) fail(404, 'Account was not found.');
      if (wallet.balance + amount < 0) fail(409, 'Adjustment would make the wallet balance negative.');
      db.prepare("INSERT INTO credit_transactions(user_id, amount, kind, status, idempotency_key, description) VALUES (?, ?, 'adjustment', 'settled', ?, ?)")
        .run(targetId, amount, `admin:${randomUUID()}`, description);
      db.prepare('UPDATE credit_wallets SET balance = balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(amount, targetId);
      db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, 'credit-adjustment', 'user', targetId);
      notifyUser(targetId, 'credits-earned', `An administrator adjusted your wallet: ${description}.`);
      return db.prepare('SELECT balance FROM credit_wallets WHERE user_id = ?').get(targetId);
    });
    return sendJson(response, 200, result);
  }
  if (pathname === '/api/admin/sessions' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { sessions: db.prepare(`SELECT s.*, tp.name AS teacher_name, lp.name AS learner_name
      FROM learning_sessions s JOIN student_profiles tp ON tp.user_id = s.teacher_id
      JOIN student_profiles lp ON lp.user_id = s.learner_id ORDER BY s.created_at DESC LIMIT 1000`).all() });
  }
  if (pathname === '/api/admin/account-deletions' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { requests: db.prepare(`SELECT d.*, u.email, p.name FROM account_deletion_requests d
      JOIN users u ON u.id = d.user_id JOIN student_profiles p ON p.user_id = u.id
      WHERE d.status = 'pending' ORDER BY d.created_at LIMIT 500`).all() });
  }
  if (pathname === '/api/admin/activity' && method === 'GET') {
    requireAdmin(request);
    return sendJson(response, 200, { activity: db.prepare(`SELECT a.id, a.action, a.target_type, a.target_id, a.created_at, p.name AS admin_name
      FROM admin_activity a JOIN student_profiles p ON p.user_id = a.admin_id ORDER BY a.id DESC LIMIT 500`).all() });
  }
  const adminDeletionRoute = pathname.match(/^\/api\/admin\/account-deletions\/(\d+)$/);
  if (adminDeletionRoute && method === 'PATCH') {
    const admin = requireAdmin(request), id = parseId(adminDeletionRoute[1], 'Deletion request ID'), body = await readBody(request);
    if (!['completed', 'withdrawn'].includes(body.status)) fail(400, 'Choose completed or withdrawn.');
    const deletion = db.prepare("SELECT * FROM account_deletion_requests WHERE id = ? AND status = 'pending'").get(id);
    if (!deletion) fail(404, 'Pending account deletion request was not found.');
    const target = db.prepare('SELECT role FROM users WHERE id = ?').get(deletion.user_id);
    if (body.status === 'completed' && target.role === 'admin'
      && db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND status = 'active'").get().count <= 1) {
      fail(409, 'The last active administrator account cannot be deleted.');
    }
    transaction(() => {
      db.prepare('INSERT INTO admin_activity(admin_id, action, target_type, target_id) VALUES (?, ?, ?, ?)').run(admin.id, `account-deletion-${body.status}`, 'account-deletion', id);
      if (body.status === 'completed') db.prepare('DELETE FROM users WHERE id = ?').run(deletion.user_id);
      else db.prepare("UPDATE account_deletion_requests SET status = 'withdrawn' WHERE id = ?").run(id);
    });
    return sendJson(response, 200, { ok: true, status: body.status });
  }

  fail(404, 'API endpoint not found.');
}

function seedAdministrator() {
  const email = normalizeEmail(process.env.ADMIN_EMAIL || '');
  const password = process.env.ADMIN_PASSWORD || '';
  if (!email && !password) return;
  if (!email || password.length < 12) throw new Error('Set both ADMIN_EMAIL and an ADMIN_PASSWORD of at least 12 characters to provision an administrator.');
  const credentials = hashPassword(password);
  transaction(() => {
    let user = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (!user) {
      const created = db.prepare("INSERT INTO users(email, password_hash, password_salt, role) VALUES (?, ?, ?, 'admin') RETURNING id").get(email, credentials.hash, credentials.salt);
      user = { id: created.id };
      db.prepare('INSERT INTO student_profiles(user_id, name) VALUES (?, ?)').run(user.id, 'SkillSwap Administrator');
      db.prepare('INSERT INTO credit_wallets(user_id) VALUES (?)').run(user.id);
    } else {
      db.prepare("UPDATE users SET password_hash = ?, password_salt = ?, role = 'admin', status = 'active' WHERE id = ?").run(credentials.hash, credentials.salt, user.id);
    }
  });
}

seedAdministrator();

const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) await handleApi(request, response, url);
    else serveStatic(url.pathname, request, response);
  } catch (error) {
    if (response.headersSent || response.destroyed) return;
    if (error instanceof HttpError) return sendJson(response, error.status, { error: error.message });
    if (error?.code === 'SQLITE_CONSTRAINT_UNIQUE') return sendJson(response, 409, { error: 'That record already exists.' });
    console.error(error);
    sendJson(response, 500, { error: 'An unexpected server error occurred.' });
  }
});

server.listen(PORT, () => {
  const address = server.address();
  console.log(`SkillSwap running at http://localhost:${address.port}`);
  console.log(`SQLite database: ${DATABASE_PATH}`);
});
export { server, db };

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
