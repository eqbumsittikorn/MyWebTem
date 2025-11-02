import { fileURLToPath } from 'url';
import path from 'path';
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
import express from 'express';
import bodyParser from 'body-parser';
import bcrypt from 'bcrypt';
import session from 'express-session';
import pool from './db.js';
import { requireLogin, requireRole, redirectIfLoggedIn } from './authMiddleware.js';
import dotenv from 'dotenv';
import pgSession from 'connect-pg-simple';

dotenv.config();

export const app = express();

// Ensure suspended column exists (simple migration)
pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS suspended BOOLEAN DEFAULT false")
    .then(() => console.log('Ensured users.suspended column exists'))
    .catch(err => console.error('Failed to ensure suspended column:', err.message));

app.use(bodyParser.json());

// Serve static files from public/
app.use(express.static(path.join(__dirname, 'public')));

// Session middleware
const PgSession = pgSession(session);
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: new PgSession({
    pool: pool,    
    createTableIfMissing: true            // Connection pool
  }),
  cookie: { 
    httpOnly: true,
    sameSite: 'lax',                   // หรือ 'strict' หากเหมาะ
    secure: false,                     // true เมื่ออยู่หลัง HTTPS/Proxy
    
}
}));



// หน้าแรก

// อัพเดท role ของผู้ใช้ (admin เท่านั้น)
app.put('/api/users/:userId/role', requireRole(['admin']), async (req, res) => {
  try {
    const { userId } = req.params;
    const { newRole } = req.body;

    // ตรวจสอบว่า role ที่จะเปลี่ยนถูกต้อง
    if (!['user', 'admin', 'moderator'].includes(newRole)) {
      return res.status(400).json({ 
        success: false, 
        message: 'Role ไม่ถูกต้อง ต้องเป็น user, moderator หรือ admin เท่านั้น' 
      });
    }

    // ตรวจสอบว่าผู้ใช้มีอยู่จริง
    const userExists = await pool.query(
      'SELECT username FROM users WHERE user_id = $1',
      [userId]
    );

    if (userExists.rows.length === 0) {
      return res.status(404).json({ 
        success: false, 
        message: 'ไม่พบผู้ใช้นี้' 
      });
    }

    // อัพเดท role
    await pool.query(
      'UPDATE users SET role = $1 WHERE user_id = $2',
      [newRole, userId]
    );

    res.json({ 
      success: true, 
      message: 'อัพเดท role สำเร็จ',
      user: {
        user_id: userId,
        role: newRole,
        username: userExists.rows[0].username
      }
    });

  } catch (err) {
    console.error('Update role error:', err);
    res.status(500).json({ 
      success: false, 
      message: 'เกิดข้อผิดพลาดในการอัพเดท role' 
    });
  }
});

// เรียกดูรายชื่อผู้ใช้ทั้งหมด (admin เท่านั้น)
app.get('/api/users', requireRole(['admin']), async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT user_id, username, role, suspended FROM users ORDER BY username'
    );
    
    res.json({ 
      success: true, 
      users: result.rows 
    });
  } catch (err) {
    console.error('Get users error:', err);
    res.status(500).json({ 
      success: false, 
      message: 'เกิดข้อผิดพลาดในการดึงข้อมูลผู้ใช้' 
    });
  }
});

// ระงับ/ยกเลิกระงับผู้ใช้ (admin เท่านั้น)
app.put('/api/users/:userId/suspend', requireRole(['admin']), async (req, res) => {
  try {
    const { userId } = req.params;
    const { suspended } = req.body;

    // ตรวจสอบว่าผู้ใช้มีอยู่จริง
    const userExists = await pool.query(
      'SELECT username, role FROM users WHERE user_id = $1',
      [userId]
    );

    if (userExists.rows.length === 0) {
      return res.status(404).json({ 
        success: false, 
        message: 'ไม่พบผู้ใช้นี้' 
      });
    }

    // ป้องกันการระงับ admin
    if (userExists.rows[0].role === 'admin') {
      return res.status(403).json({
        success: false,
        message: 'ไม่สามารถระงับผู้ใช้ที่เป็น admin ได้'
      });
    }

    // อัพเดทสถานะการระงับ
    await pool.query(
      'UPDATE users SET suspended = $1 WHERE user_id = $2',
      [suspended, userId]
    );

    res.json({ 
      success: true, 
      message: suspended ? 'ระงับผู้ใช้สำเร็จ' : 'ยกเลิกการระงับผู้ใช้สำเร็จ',
      user: {
        user_id: userId,
        suspended,
        username: userExists.rows[0].username
      }
    });

  } catch (err) {
    console.error('Suspend user error:', err);
    res.status(500).json({ 
      success: false, 
      message: 'เกิดข้อผิดพลาดในการอัพเดทสถานะผู้ใช้' 
    });
  }
});

app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', '/homes.html'));
});

// แสดงหน้า home.html เมื่อเข้า /home
app.get('/home', requireLogin, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'homes.html'));
});

// ดึงข้อมูลผู้ใช้ทั้งหมด (protected route)
// admin-only: ดูผู้ใช้ทั้งหมด
app.get('/users', requireLogin, requireRole('admin'), (req, res) => {
        // include suspended flag so admin can see status
        pool.query('SELECT user_id, username, email, role, COALESCE(suspended, false) AS suspended FROM users')
                .then(result => res.json({ success: true, users: result.rows }))
                .catch(err => res.status(500).json({ success: false, message: 'Database error', error: err.message }));
});

// Suspend a user (admin only) - simple implementation that sets suspended = true
app.post('/users/:id/suspend', requireLogin, requireRole('admin'), async (req, res) => {
    const id = req.params.id;
    try {
        const result = await pool.query('UPDATE users SET suspended = TRUE WHERE user_id = $1', [id]);
        if (result.rowCount === 0) return res.status(404).json({ success: false, message: 'ไม่พบผู้ใช้' });
        return res.json({ success: true, message: 'ระงับบัญชีเรียบร้อย' });
    } catch (err) {
        console.error('Suspend error:', err.message);
        return res.status(500).json({ success: false, message: 'Database error', error: err.message });
    }
});

// Unsuspend (unblock) a user (admin only)
app.post('/users/:id/unsuspend', requireLogin, requireRole('admin'), async (req, res) => {
    const id = req.params.id;
    try {
        const result = await pool.query('UPDATE users SET suspended = FALSE WHERE user_id = $1', [id]);
        if (result.rowCount === 0) return res.status(404).json({ success: false, message: 'ไม่พบผู้ใช้' });
        return res.json({ success: true, message: 'ยกเลิกการระงับเรียบร้อย' });
    } catch (err) {
        console.error('Unsuspend error:', err.message);
        return res.status(500).json({ success: false, message: 'Database error', error: err.message });
    }
});

// แสดงหน้า register.html เมื่อเข้า /register

app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  next();
});

app.get('/register', redirectIfLoggedIn, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'registers.html'));
});

// Register
app.post('/register', async (req, res) => {
    let { username, password, email, role } = req.body;
    if (!role) role = 'user';
    // ตรวจสอบ email ต้องลงท้ายด้วยโดเมนที่อนุญาต
            const allowedDomains = ['@gmail.com', '@hotmail.com', '@outlook.com'];
            if (
                !email.includes('@') ||
                (
                    !allowedDomains.some(domain => email.endsWith(domain)) &&
                    !email.endsWith('.ac.th')
                )
            ) {
                return res.json({ success: false, message: 'Email ต้องมี @ และลงท้ายด้วย @gmail.com, @hotmail.com, @outlook.com หรือ .ac.th เท่านั้น' });
            }
    try {
        const userCheck = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        if (userCheck.rows.length > 0) {
            return res.json({ success: false, message: 'Username already exists' });
        }
        // ตรวจ email ซ้ำ
        const emailCheck = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (emailCheck.rows.length > 0) {
            return res.json({ success: false, field: 'email', message: 'อีเมลนี้ถูกใช้แล้ว' });
        }
        // hash password ก่อนบันทึก
        const hashedPassword = await bcrypt.hash(password, 10);
        await pool.query(
            'INSERT INTO users (username, password, email, role) VALUES ($1, $2, $3, $4)',
            [username, hashedPassword, email, role]
        );
        res.json({ success: true, message: 'Register successful' });
    } catch (err) {
        console.error('Register error:', err.message, err.code, err.detail);
        res.status(500).json({ success: false, message: 'Database error', error: err.detail || err.message });
    }

});

// แสดงหน้า login.html เมื่อเข้า /login

app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

app.get('/login', redirectIfLoggedIn, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// Login
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length > 0) {
            const user = result.rows[0];
            // block suspended users
            if (user.suspended) {
                return res.json({ success: false, message: 'บัญชีของคุณถูกระงับ โปรดติดต่อผู้ดูแลระบบ' });
            }
            // ตรวจสอบ password ที่ hash
            const match = await bcrypt.compare(password, user.password);
            if (match) {
                req.session.user = { username: user.username, email: user.email, role: user.role };
                return res.json({ 
                    success: true, 
                    message: 'Login Successful',
                    user: req.session.user 
                });
            }
        }
        // ถ้าไม่ตรง
        return res.json({ success: false, message: 'กรุณาตรวจสอบอีเมลหรือรหัสผ่านของคุณ' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Database error', error: err.message });
    }
});

// หน้าเว็บรีวิวรายวิชา
app.get('/reviews', requireLogin, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'review.html'));
});


app.get("/session",(req,res) =>{
    if(req.session.user){
        res.json({ loggedIn: true, user: req.session.user });
    } else {
        res.json({ loggedIn: false });
    }
});

// หน้าเว็บสำหรับแอดมิน
app.get('/admin', requireLogin, requireRole('admin'), (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});


// Logout
app.post('/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ success: false, message: 'Logout failed' });
    res.clearCookie('connect.sid');
    res.json({ success: true, message: 'Logged out successfully' });
  });
});


// Protected route
app.get('/profile', requireLogin, (req, res) => {
    res.json({
        success: true,
        message: 'Profile data',
        user: req.session.user
    });
});

// ================== API Routes for Reviews ==================

// Create or get course

app.get('/api/courses', async (req, res) => {
  try {
    const q = (req.query.q || '').trim();
    if (!q) {
      const rs = await pool.query(
        'SELECT course_id, course_code, course_name FROM course ORDER BY course_code ASC LIMIT 200'
      );
      return res.json({ success: true, courses: rs.rows });
    }
    const rs = await pool.query(
      `SELECT course_id, course_code, course_name
         FROM course
        WHERE LOWER(course_code) LIKE LOWER($1)
           OR LOWER(course_name) LIKE LOWER($1)
        ORDER BY course_code ASC LIMIT 200`,
      [`%${q}%`]
    );
    res.json({ success: true, courses: rs.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: e.message });
  }
});

// สร้างคอร์ส (admin เท่านั้น)
app.post('/admin/courses', requireRole(['admin']), async (req, res) => {
  try {
    let { course_code, course_name } = req.body || {};
    course_code = (course_code || '').trim();
    course_name = (course_name || '').trim();

    if (!course_code || !course_name) {
      return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสและชื่อรายวิชา' });
    }

    // ป้องกันซ้ำด้วย UNIQUE ที่ตาราง + เช็คก่อนแจ้งเตือนสวยงาม
    const dup = await pool.query('SELECT 1 FROM course WHERE LOWER(course_code)=LOWER($1)', [course_code]);
    if (dup.rowCount > 0) {
      return res.status(409).json({ success: false, message: 'รหัสวิชานี้ถูกใช้แล้ว' });
    }

    const rs = await pool.query(
      `INSERT INTO course (course_code, course_name)
       VALUES ($1, $2)
       RETURNING course_id, course_code, course_name`,
      [course_code, course_name]
    );

    res.json({ success: true, course: rs.rows[0] });
  } catch (e) {
    // กันกรณี UNIQUE constraint ซ้ำ
    if (e.code === '23505') {
      return res.status(409).json({ success: false, message: 'รหัสวิชานี้ถูกใช้แล้ว' });
    }
    res.status(500).json({ success: false, message: e.message });
  }
});

// แก้ไขคอร์ส (admin)
app.put('/admin/courses/:id', requireRole(['admin']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    let { course_code, course_name } = req.body || {};
    course_code = (course_code || '').trim();
    course_name = (course_name || '').trim();

    if (!Number.isInteger(id)) return res.status(400).json({ success: false, message: 'รหัสไม่ถูกต้อง' });
    if (!course_code || !course_name) {
      return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสและชื่อรายวิชา' });
    }

    // กันซ้ำกับตัวอื่น
    const dup = await pool.query(
      'SELECT 1 FROM course WHERE LOWER(course_code)=LOWER($1) AND course_id<>$2',
      [course_code, id]
    );
    if (dup.rowCount > 0) {
      return res.status(409).json({ success: false, message: 'รหัสวิชานี้ถูกใช้แล้ว' });
    }

    const rs = await pool.query(
      `UPDATE course
          SET course_code=$1, course_name=$2
        WHERE course_id=$3
        RETURNING course_id, course_code, course_name`,
      [course_code, course_name, id]
    );
    if (rs.rowCount === 0) return res.status(404).json({ success: false, message: 'ไม่พบรายวิชา' });

    res.json({ success: true, course: rs.rows[0] });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ success: false, message: 'รหัสวิชานี้ถูกใช้แล้ว' });
    }
    res.status(500).json({ success: false, message: e.message });
  }
});

// ลบคอร์ส (admin) - จะลบรีวิวลูกด้วยเพราะมี ON DELETE CASCADE ที่ตาราง review→course
app.delete('/admin/courses/:id', requireRole(['admin']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ success: false, message: 'รหัสไม่ถูกต้อง' });

    const del = await pool.query('DELETE FROM course WHERE course_id=$1', [id]);
    if (del.rowCount === 0) return res.status(404).json({ success: false, message: 'ไม่พบรายวิชา' });

    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ success: false, message: e.message });
  }
});

// Create or get course
app.post('/api/courses', requireLogin, async (req, res) => {
    const { course_code, course_name } = req.body;

    if (!course_code || !course_name) {
        return res.status(400).json({ success: false, message: 'กรุณากรอกรหัสวิชาและชื่อวิชา' });
    }

    try {
        // Check if course exists
        const existingCourse = await pool.query(
            'SELECT * FROM course WHERE course_code = $1',
            [course_code]
        );

        if (existingCourse.rows.length > 0) {
            return res.json({ success: true, course: existingCourse.rows[0] });
        }

        // Create new course
        const result = await pool.query(
            'INSERT INTO course (course_code, course_name) VALUES ($1, $2) RETURNING *',
            [course_code, course_name]
        );

        res.json({ success: true, course: result.rows[0] });
    } catch (err) {
        console.error('Create course error:', err.message);
        res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการบันทึกรายวิชา', error: err.message });
    }
});

// Create review
app.post('/api/reviews', requireLogin, async (req, res) => {
    const { course_id, rating, content } = req.body;
    const username = req.session.user.username;

    if (!course_id || !rating || !content) {
        return res.status(400).json({ success: false, message: 'กรุณากรอกข้อมูลให้ครบถ้วน' });
    }

    if (rating < 1 || rating > 5) {
        return res.status(400).json({ success: false, message: 'คะแนนต้องอยู่ระหว่าง 1-5' });
    }

    try {
        // Get user_id from username
        const userResult = await pool.query('SELECT user_id FROM users WHERE username = $1', [username]);
        if (userResult.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'ไม่พบผู้ใช้' });
        }
        const user_id = userResult.rows[0].user_id;

        // Check if user already reviewed this course
        const existingReview = await pool.query(
            'SELECT * FROM review WHERE user_id = $1 AND course_id = $2',
            [user_id, course_id]
        );

        if (existingReview.rows.length > 0) {
            return res.status(400).json({ success: false, message: 'คุณได้รีวิวรายวิชานี้แล้ว' });
        }

        // Insert review
        const result = await pool.query(
            'INSERT INTO review (course_id, user_id, rating, content) VALUES ($1, $2, $3, $4) RETURNING *',
            [course_id, user_id, rating, content]
        );

        res.json({ success: true, message: 'บันทึกรีวิวสำเร็จ', review: result.rows[0] });
    } catch (err) {
        console.error('Create review error:', err.message);
        res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการบันทึกรีวิว', error: err.message });
    }
});

// Get all reviews with course and user info
app.get('/api/reviews', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT
                r.review_id,
                r.rating,
                r.content,
                r.created_at,
                c.course_code,
                c.course_name,
                u.username
            FROM review r
            JOIN course c ON r.course_id = c.course_id
            JOIN users u ON r.user_id = u.user_id
            ORDER BY r.created_at DESC
        `);

        // ส่งข้อมูล session user กลับไปด้วยเพื่อใช้ในการตรวจสอบสิทธิ์
        res.json({ 
            success: true, 
            reviews: result.rows,
            loggedIn: req.session.user ? true : false,
            user: req.session.user || null
        });
    } catch (err) {
        console.error('Get reviews error:', err.message);
        res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการดึงข้อมูลรีวิว', error: err.message });
    }
});

// ลบรีวิว (เจ้าของหรือ admin)
app.delete('/api/reviews/:id', requireLogin, async (req, res) => {
  try {
    const reviewId = req.params.id;
    const { username, role } = req.session.user;

    // Get the review first to check ownership
    const review = await pool.query(
      'SELECT r.*, u.username FROM review r JOIN users u ON r.user_id = u.user_id WHERE r.review_id = $1',
      [reviewId]
    );

    if (review.rows.length === 0) {
      return res.status(404).json({ success: false, message: 'ไม่พบรีวิวที่ต้องการลบ' });
    }

    // Allow deletion if user is admin or the review owner
    if (role === 'admin' || role === 'moderator' || review.rows[0].username === username) {
      await pool.query('DELETE FROM review WHERE review_id = $1', [reviewId]);
      return res.json({ success: true, message: 'ลบรีวิวเรียบร้อย' });
    }
    return res.status(403).json({ success: false, message: 'คุณไม่มีสิทธิ์ลบรีวิวนี้' });
  } catch (err) {
    console.error('Delete review error:', err);
    res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการลบรีวิว' });
  }
});

// export app สำหรับ type module
export default app;
