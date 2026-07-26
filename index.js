const express = require('express');
const env = require('dotenv');
const authMiddleware = require('./authMiddleware');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const z = require('zod');

env.config();

const app = express();
const port = process.env.PORT || 3001;

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const signupSchema = z.object({
    username: z.string().min(3),
    name: z.string().min(3),
    password: z.string().min(6)
});
const loginSchema = z.object({
    username: z.string().min(3),
    password: z.string().min(6)
});
const postSchema = z.object({
    content: z.string().min(5)
});
const likeSchema = z.object({
    postId: z.coerce.number().int().positive()
});
app.use(express.json());

//create endpoints
app.post('/signup', async (req, res) => {
    const { data , success, error } = signupSchema.safeParse(req.body);
    if (!success) {
        return res.status(400).json({message: 'invalid input', error: error.format()});
    }
    const { username, name, password } = data;
    const hashedPassword = await bcrypt.hash(password, 10);
    const userExists = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if( userExists.rows.length > 0){
        return res.status(400).json({message: 'username already exists'});
    }
    const user = await pool.query('INSERT INTO users (username, name, password) VALUES ($1,$2,$3) RETURNING *', [username, name, hashedPassword]);

    res.status(201).json({message: 'user created successfully'});

});
app.post('/login', async (req, res) => {
    const { data , success, error } = loginSchema.safeParse(req.body);
    if (!success) {
        return res.status(400).json({message: 'invalid input', error: error.format()});
    }
    const { username, password } = data;
    const user = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if (user.rows.length === 0) {
        return res.status(400).json({message: 'invalid username or password'});
    }
    const validPassword = await bcrypt.compare(password, user.rows[0].password);
    if (!validPassword) {
        return res.status(400).json({message: 'invalid username or password'});
    }
    const token = jwt.sign({ userId: user.rows[0].id }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.status(200).json({message: 'login successful', token });

});
app.post('/post',authMiddleware, async (req, res) => {
    const { data , success, error } = postSchema.safeParse(req.body);
    if (!success) {
        return res.status(400).json({message: 'invalid input', error: error.format()});
    }
    const userId = req.userId;
    const { content } = data;
    const post = await pool.query('INSERT INTO posts (user_id, content) VALUES ($1,$2) RETURNING *', [userId, content]);
    res.status(201).json({message: 'post created successfully', post: post.rows[0]});
});
app.post('/like', authMiddleware, async (req, res) => {
    const { data , success, error } = likeSchema.safeParse(req.body);
    if (!success) {
        return res.status(400).json({message: 'invalid input', error: error.format()});
    }
    const userId = req.userId;
    const { postId } = data;
    const likeExists = await pool.query('SELECT * FROM likes WHERE user_id = $1 AND post_id = $2', [userId, postId]);
    if (likeExists.rows.length > 0) {
        return res.status(400).json({message: 'post already liked'});
    }
    const like =await pool.query('INSERT INTO likes (user_id,post_id) VALUES ($1,$2) RETURNING *', [userId, postId]);
    res.status(201).json({message: 'post liked successfully', like: like.rows[0]});
});
//read endpoints
app.get('/users',authMiddleware, async (req, res) => {
    const userId = req.userId;
    const findUser = await pool.query('SELECT * FROM users WHERE id= $1', [userId]);
    res.status(200).json({message: 'user found', user: findUser.rows[0]});
});
app.get('/posts',authMiddleware, async (req, res) => {
    const userId = req.userId;
    const posts = await pool.query('SELECT * FROM posts WHERE user_id= $1', [userId]);
    res.status(200).json({message: 'posts found', posts: posts.rows});
});
app.get('/getFeed',authMiddleware, async (req, res) => {
    const userId = req.userId;
    const feed = await pool.query('SELECT posts.id, posts.content, posts.created_at, users.username, COUNT(likes.id)::INTEGER AS like_count FROM posts JOIN users ON posts.user_id = users.id LEFT JOIN likes ON posts.id = likes.post_id GROUP BY posts.id, users.username ORDER BY posts.created_at DESC;');
    res.status(200).json({message: 'feed found', feed: feed.rows});
});