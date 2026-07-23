const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const port = 3005;
const SECRET_KEY = 'super_secret_key_for_simple_blog';

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Database setup
const db = new sqlite3.Database('./blog.db', (err) => {
    if (err) {
        console.error('Error connecting to database:', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        db.serialize(async () => {
            db.run(`CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password TEXT
            )`);
            db.run(`CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                title TEXT,
                content TEXT,
                image_url TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )`);
            db.run(`CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER,
                user_id INTEGER,
                viewer_name TEXT,
                content TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (post_id) REFERENCES posts (id),
                FOREIGN KEY (user_id) REFERENCES users (id)
            )`);

            // Seed initial data (Admin and default posts)
            try {
                const hashedPassword = await bcrypt.hash('adminpass', 10);
                db.run(`INSERT OR IGNORE INTO users (username, password) VALUES ('admin', ?)`, [hashedPassword], function(err) {
                    if (!err) {
                        db.get('SELECT id FROM users WHERE username = "admin"', (err, admin) => {
                            if (admin) {
                                db.get('SELECT COUNT(*) AS count FROM posts', (err, row) => {
                                    if (row && row.count === 0) {
                                        const samplePosts = [
                                            { title: 'The Ultimate Comfort Food', content: 'There is nothing like a warm bowl of pasta after a long day. Comfort food heals the soul!', image_url: 'https://images.unsplash.com/photo-1498837167922-ddd27525d352?auto=format&fit=crop&w=800&q=80' },
                                            { title: 'Life on the Road: Trucking', content: 'Long nights, open roads, and big rigs. Trucking is more than a job, it is a lifestyle.', image_url: 'https://images.unsplash.com/photo-1586880244406-556ebe35f282?auto=format&fit=crop&w=800&q=80' },
                                            { title: 'Need for Speed: Racing', content: 'The adrenaline rush on the tracks is simply unmatchable. Every second counts.', image_url: 'https://images.unsplash.com/photo-1541443131876-44b032227854?auto=format&fit=crop&w=800&q=80' },
                                            { title: 'Intercontinental Trip', content: 'Crossing oceans, exploring new cultures, and tasting different cuisines. Travel broadens the mind.', image_url: 'https://images.unsplash.com/photo-1436491865332-7a61a109cc05?auto=format&fit=crop&w=800&q=80' }
                                        ];
                                        const stmt = db.prepare('INSERT INTO posts (user_id, title, content, image_url) VALUES (?, ?, ?, ?)');
                                        samplePosts.forEach(post => {
                                            stmt.run(admin.id, post.title, post.content, post.image_url);
                                        });
                                        stmt.finalize();
                                        console.log('Seeded 4 default posts.');
                                    }
                                });
                            }
                        });
                    }
                });
            } catch (e) {
                console.error(e);
            }
        });
    }
});

// Middleware for authentication
const authenticateJWT = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (authHeader) {
        const token = authHeader.split(' ')[1];
        jwt.verify(token, SECRET_KEY, (err, user) => {
            if (err) return res.sendStatus(403);
            req.user = user;
            next();
        });
    } else {
        res.sendStatus(401);
    }
};

// --- User Routes ---
app.post('/api/register', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).send('Username and password required');
    
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes('UNIQUE')) return res.status(400).send('Username already exists');
                return res.status(500).send('Server error');
            }
            res.status(201).send('User registered successfully');
        });
    } catch (err) {
        res.status(500).send('Error hashing password');
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
        if (err) return res.status(500).send('Server error');
        if (!user) return res.status(400).send('User not found');
        
        const validPassword = await bcrypt.compare(password, user.password);
        if (validPassword) {
            const token = jwt.sign({ id: user.id, username: user.username }, SECRET_KEY, { expiresIn: '1h' });
            res.json({ token, username: user.username, id: user.id });
        } else {
            res.status(400).send('Invalid password');
        }
    });
});

// --- Post Routes ---
app.get('/api/posts', (req, res) => {
    db.all(`SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id ORDER BY created_at DESC`, (err, rows) => {
        if (err) return res.status(500).send('Server error');
        res.json(rows);
    });
});

app.post('/api/posts', authenticateJWT, (req, res) => {
    const { title, content, image_url } = req.body;
    const userId = req.user.id;
    db.run('INSERT INTO posts (user_id, title, content, image_url) VALUES (?, ?, ?, ?)', [userId, title, content, image_url || null], function(err) {
        if (err) return res.status(500).send('Server error');
        res.json({ id: this.lastID, title, content, image_url, user_id: userId, username: req.user.username });
    });
});

app.put('/api/posts/:id', authenticateJWT, (req, res) => {
    const { title, content, image_url } = req.body;
    const postId = req.params.id;
    const userId = req.user.id;
    
    db.run('UPDATE posts SET title = ?, content = ?, image_url = ? WHERE id = ? AND user_id = ?', [title, content, image_url, postId, userId], function(err) {
        if (err) return res.status(500).send('Server error');
        if (this.changes === 0) return res.status(403).send('Not authorized or post not found');
        res.send('Post updated');
    });
});

app.delete('/api/posts/:id', authenticateJWT, (req, res) => {
    const postId = req.params.id;
    const userId = req.user.id;
    
    db.run('DELETE FROM posts WHERE id = ? AND user_id = ?', [postId, userId], function(err) {
        if (err) return res.status(500).send('Server error');
        if (this.changes === 0) return res.status(403).send('Not authorized or post not found');
        // Delete comments associated with post
        db.run('DELETE FROM comments WHERE post_id = ?', [postId]);
        res.send('Post deleted');
    });
});

// --- Comment Routes ---
app.get('/api/posts/:id/comments', (req, res) => {
    const postId = req.params.id;
    db.all(`SELECT comments.*, users.username FROM comments LEFT JOIN users ON comments.user_id = users.id WHERE post_id = ? ORDER BY created_at ASC`, [postId], (err, rows) => {
        if (err) return res.status(500).send('Server error');
        const mapped = rows.map(r => ({ ...r, displayName: r.username || r.viewer_name || 'Anonymous' }));
        res.json(mapped);
    });
});

// Anonymous commenting for viewers
app.post('/api/posts/:id/comments', (req, res) => {
    const { content, viewer_name } = req.body;
    const postId = req.params.id;
    const nameToSave = viewer_name ? viewer_name.trim() : 'Anonymous Viewer';
    
    db.run('INSERT INTO comments (post_id, viewer_name, content) VALUES (?, ?, ?)', [postId, nameToSave, content], function(err) {
        if (err) return res.status(500).send('Server error');
        res.json({ id: this.lastID, content, viewer_name: nameToSave, post_id: postId });
    });
});

app.listen(port, () => {
    console.log(`Server running on http://localhost:${port}`);
});
