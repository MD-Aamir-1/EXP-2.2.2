const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json());

const SECRET_KEY = "mysecretkey";

let users = [];

app.post('/register', async (req, res) => {
    const { username, password } = req.body;

    const hashedPassword = await bcrypt.hash(password, 10);
    users.push({ username, password: hashedPassword, balance: 1000 });

    res.json({ message: 'User registered successfully' });
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;

    const user = users.find(u => u.username === username);
    if (!user) return res.status(400).json({ message: 'User not found' });

    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) return res.status(401).json({ message: 'Invalid credentials' });

    const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: '1m' });

    res.json({ token });
});

const authenticate = (req, res, next) => {
    const token = req.headers['authorization'];

    if (!token) return res.status(403).json({ message: 'Token required' });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(401).json({ message: 'Invalid token' });

        req.user = user;
        next();
    });
};

app.get('/balance', authenticate, (req, res) => {
    const user = users.find(u => u.username === req.user.username);
    res.json({ balance: user.balance });
});

app.post('/refresh', (req, res) => {
    const token = req.headers['authorization'];

    if (!token) return res.status(403).json({ message: 'Token required' });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(401).json({ message: 'Invalid token' });

        const newToken = jwt.sign({ username: user.username }, SECRET_KEY, { expiresIn: '1m' });
        res.json({ token: newToken });
    });
});

app.listen(3000, () => {
    console.log('Server running on http://localhost:3000');
});