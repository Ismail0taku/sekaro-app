const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'sekaru-dev-secret-change-me';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'sekaro2026';

function signMemberToken(member) {
  return jwt.sign({ sub: member.id, type: 'member' }, JWT_SECRET, { expiresIn: '30d' });
}

function signAdminToken() {
  return jwt.sign({ type: 'admin' }, JWT_SECRET, { expiresIn: '12h' });
}

function verifyToken(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
}

// Reads Authorization: Bearer <token>, attaches req.auth = { sub, type } if valid.
// Does NOT block the request if missing/invalid — routes decide what's required.
function attachAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  req.auth = token ? verifyToken(token) : null;
  next();
}

function requireMember(req, res, next) {
  if (!req.auth || req.auth.type !== 'member') {
    return res.status(401).json({ error: 'يجب تسجيل الدخول' });
  }
  next();
}

function requireAdminOrPerm(perm) {
  return function (req, res, next) {
    if (!req.auth) return res.status(401).json({ error: 'غير مصرح' });
    if (req.auth.type === 'admin') return next();
    if (req.auth.type === 'member') {
      req.checkPerm = perm;
      return next(); // actual perm check happens in route (needs DB lookup of rank)
    }
    return res.status(401).json({ error: 'غير مصرح' });
  };
}

module.exports = {
  JWT_SECRET,
  ADMIN_PASSWORD,
  signMemberToken,
  signAdminToken,
  verifyToken,
  attachAuth,
  requireMember,
  requireAdminOrPerm,
};
