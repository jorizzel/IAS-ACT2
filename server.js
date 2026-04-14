const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const csurf = require('csurf'); 

const app = express();
const port = process.env.PORT || 3000;

app.use(cors({ origin: 'http://localhost:3000', credentials: true }));

app.use(cookieParser());

// [VULNERABILITY FOUND] - Insecure Password Storage
// Ginawang 'httpOnly: true' para hindi ma-access ng JS (iwas XSS session stealing) at 'secure: false' muna para sa local testing.
app.use(session({
    secret: process.env.SESSION_SECRET || 'super_secret',
    resave: false,
    saveUninitialized: true,
    cookie: {
        secure: false,
        httpOnly: true
        // httpOnly: true
    }
}));

function escapeHtml(value) {
    return String(value || '').replace(/[&<>"']/g, (char) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    })[char]);
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// [VULNERABILITY FOUND]: Missing Rate Limiting
// FIX: Nag-implement ng limiter para pigilan ang brute-force attacks. 5 attempts lang sa loob ng 15 mins.
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: "Too many login attempts, please try again later."
});
app.use('/api/login', loginLimiter);


// [VULNERABILITY FOUND] - Unrestricted File Upload
// This allowed attackers to upload any file type, including malicious scripts. Ginamit ang multer's fileFilter para payagan lang ang image files at ginawang mas secure ang filename handling.

// Unrestricted File Upload Setup
const upload = multer({ 
    dest: 'public/uploads/',
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'), false);
        }
    }
});

// Database Connection
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_grading'
});

// Middleware to expose session to templates (simulated)
app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    next();
});

// ----------------------------------------------------------------------
// ENDPOINTS
// ----------------------------------------------------------------------



app.post('/api/login', (req, res) => {
    const { username, password } = req.body;

    // [VULNERABILITY FOUND] - SQL Injection 1
    // This allowed attackers to bypass login. Ginamit ang '?' (parameterized query) para hindi maisingit ang SQL commands sa input.
    // const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    // db.query(query, (err, results) => {
    const query = 'SELECT * FROM users WHERE username = ? AND password = ?';
    db.query(query, [username, password], (err, results) => {
        
        if (err) {
            return res.status(500).send(`Database Error Processing Login: ${err.message}`);
        }

        if (results.length > 0) {
            req.session.user = {
                id: results[0].id,
                username: results[0].username,
                role: results[0].role
            };
            res.json({ success: true, message: 'Logged in successfully', role: results[0].role });
        } else {
            res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

// [VULNERABILITY FOUND] - SQL Injection 2
// This allowed attackers to search for any course or even execute additional SQL commands. Ginamit ang '?' (parameterized query) para hindi maisingit ang SQL commands sa input.
app.get('/api/courses/search', (req, res) => {
    const searchQuery = req.query.q || '';
    const sql = 'SELECT DISTINCT course_name FROM grades WHERE course_name LIKE ?';
    const likeParam = `%${searchQuery}%`;

    db.query(sql, [likeParam], (err, results) => {
        if (err) return res.status(500).send('Database Error');

        const safeQuery = escapeHtml(searchQuery);

        // [VULNERABILITY FOUND] - Reflected XSS
        // This path previously echoed the raw search query back in HTML. Escaping output prevents script execution.
        if (req.headers.accept && req.headers.accept.includes('text/html')) {
            return res.send(`<h3>Search Results for Course: ${safeQuery}</h3> <ul>${results.map(r => `<li>${escapeHtml(r.course_name)}</li>`).join('')}</ul>`);
        }

        res.json({ query: searchQuery, results });
    });
});

app.get('/api/transcript', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Not logged in' });

    let studentId = req.session.user.id;
    const requestedId = parseInt(req.query.student_id, 10);
    if (req.session.user.role === 'professor' && !Number.isNaN(requestedId)) {
        studentId = requestedId;
    }

    const sql = 'SELECT course_name, grade, comments FROM grades WHERE student_id = ?';
    db.query(sql, [studentId], (err, results) => {
        if (err) return res.status(500).send('Database Error');
        res.json(results);
    });
});


app.post('/api/profile/update', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });
// [VULNERABILITY FOUND] - Insecure Direct Object Reference (IDOR)
    // const userId = req.session.user.id; //REMOVED - This was being manipulated by attackers to update other users' profiles. Ginamit ang session user ID para matiyak na hindi pwedeng baguhin ng attacker ang ibang profile.
    const { profile_bio } = req.body;

// [VULNERABILITY FOUND] - Privilege Escalation (Mass Assignment)
// Removed client-controlled role updates and parameterized the profile update.
    const sql = 'UPDATE users SET profile_bio = ? WHERE id = ?';

    db.query(sql, [profile_bio, userId], (err, result) => {
        if (err) return res.status(500).send('Update Failed');
        res.json({ success: true, message: 'Profile updated successfully' });
    });
});


app.post('/api/feedback', (req, res) => {
    const username = req.session.user ? req.session.user.username : 'Anonymous_Hacker';
    const { course_name, comment } = req.body;

    const sql = 'INSERT INTO feedback (username, course_name, comment) VALUES (?, ?, ?)';
    db.query(sql, [username, course_name, comment], (err) => {
        if (err) return res.status(500).send('Unable to save feedback');
        res.json({ success: true, message: 'Feedback submitted!' });
    });
});

app.get('/api/feedback', (req, res) => {
    db.query('SELECT * FROM feedback ORDER BY created_at DESC', (err, results) => {
        if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});

// [VULNERABILITY FOUND] - Command Injection
// Don't directly insert user input into shell commands. Ginamit ang execFile() para maiwasan ang shell injection.
app.post('/api/system/diagnostics', (req, res) => {
    const host = req.body.host;
    const validIp = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(host);
    if (!validIp) {
        return res.json({ success: false, output: 'Invalid host format.' });
    }

    execFile('ping', ['-n', '1', host], (error, stdout, stderr) => {
        if (error) {
            return res.json({ success: false, output: stderr || error.message });
        }
        res.json({ success: true, output: stdout });
    });
});

app.post('/api/upload-submission', upload.single('document'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const safeFilename = path.basename(req.file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
    const allowedExtensions = ['.pdf', '.doc', '.docx', '.txt'];
    const fileExtension = path.extname(safeFilename).toLowerCase();

    if (!allowedExtensions.includes(fileExtension)) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: 'Upload only allowed for document files.' });
    }

    const newPath = path.join(__dirname, 'public', 'uploads', safeFilename);
    fs.renameSync(req.file.path, newPath);

    res.json({ success: true, message: 'Submission uploaded successfully.', path: `/uploads/${safeFilename}` });
});

app.post('/api/curriculum/fetch', async (req, res) => {
    const targetUrl = req.body.url;
    try {
        const parsed = new URL(targetUrl);
        if (!['http:', 'https:'].includes(parsed.protocol)) {
            return res.status(400).send('Invalid remote URL');
        }

        const blockedHosts = ['localhost', '127.0.0.1', '::1'];
        if (blockedHosts.includes(parsed.hostname)) {
            return res.status(400).send('Remote host not allowed');
        }

        const response = await axios.get(targetUrl, { timeout: 5000 });
        res.send(response.data);
    } catch (error) {
        res.status(500).send('Error fetching remote curriculum: ' + error.message);
    }
});

app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.continue || '/';
    if (!targetUrl.startsWith('/') || targetUrl.startsWith('//')) {
        return res.status(400).send('Invalid redirect target');
    }
    res.redirect(targetUrl);
});

app.get('/api/users/directory', (req, res) => {
    if (!req.session.user || req.session.user.role !== 'professor') {
        return res.status(403).json({ error: 'Forbidden' });
    }

    db.query('SELECT id, username, fullname, role, created_at FROM users', (err, results) => {
        if (err) return res.status(500).send('Database Error');
        res.json(results);
    });
});

app.listen(port, () => {
    console.log(`[!] Grading Management System starting on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running, and database is imported!');
});
