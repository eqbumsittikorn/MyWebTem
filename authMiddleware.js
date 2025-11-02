import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

// util: ตรวจว่าเป็นคำขอแบบ API/Fetch หรือไม่
function isApiRequest(req) {
  return (
    req.xhr === true ||
    (req.get && req.get('X-Requested-With') === 'XMLHttpRequest') ||
    (req.headers.accept && req.headers.accept.includes('application/json'))
  );
}

// ========== A) ต้องล็อกอินเท่านั้น ==========
export function requireLogin(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }

  if (isApiRequest(req)) {
    return res.status(401).json({ success: false, message: 'Unauthorized' });
  }
  return res.redirect('/login');
}

// ========== B) ตรวจสิทธิ์ตามบทบาท ==========
/**
 * @param {string|string[]} roles - บทบาทที่อนุญาต เช่น 'admin' หรือ ['user','admin'] หรือรวม 'guest'
 * หมายเหตุ:
 * - ถ้า route อนุญาต 'guest' ด้วย → ผู้ที่ยังไม่ได้ล็อกอินจะถูกถือว่า guest (อ่านได้)
 * - ถ้า route ไม่อนุญาต 'guest' → ผู้ที่ยังไม่ได้ล็อกอินจะถูกบล็อก (401/redirect)
 */
export function requireRole(roles) {
  const allow = Array.isArray(roles) ? roles : [roles];

  return (req, res, next) => {
    const loggedIn = !!(req.session && req.session.user);
    const userRole = loggedIn ? req.session.user.role : 'guest';

    if (allow.includes(userRole)) {
      return next();
    }

    // ยังไม่ผ่านสิทธิ์
    if (!loggedIn) {
      // ยังไม่ได้ล็อกอินและก็ไม่ได้อนุญาต guest
      if (isApiRequest(req)) {
        return res.status(401).json({ success: false, message: 'Unauthorized' });
      }
      return res.redirect('/login');
    }

    // ล็อกอินแล้วแต่ role ไม่พอ
    if (isApiRequest(req)) {
      return res.status(403).json({ success: false, message: 'คุณไม่มีสิทธิ์เข้าถึง' });
    }
    try {
      return res.status(403).sendFile(path.join(__dirname, 'public', '403.html'));
    } catch {
      return res.status(403).send('403 Forbidden');
    }
  };
}

// ========== C) ถ้าล็อกอินแล้ว ไม่ให้เข้าหน้า login/register ==========
export function redirectIfLoggedIn(req, res, next) {
  if (req.session && req.session.user) {
    if (isApiRequest(req)) {
      return res.json({ success: true, message: 'Already logged in', user: req.session.user });
    }
    return res.redirect('/home');
  }
  return next();
}
