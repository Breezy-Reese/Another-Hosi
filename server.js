// server.js
const express = require('express');
const cors = require('cors');
const path = require('path');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();

// =======================
// Middleware
// =======================
app.use(cors());
app.use(express.json());

// Serve static files (HTML, CSS, JS)
app.use(express.static(path.join(__dirname)));

// =======================
// MySQL Connection
// =======================
const dbConfig = {
    host: 'localhost',
    user: 'root',      // your MySQL user
    password: ''       // your MySQL password
};

let connection;
async function initDB() {
    connection = await mysql.createConnection(dbConfig);
    console.log('Connected to MySQL server');

    await connection.query(`CREATE DATABASE IF NOT EXISTS hospital_system`);
    await connection.query(`USE hospital_system`);

    // Users table
    await connection.execute(`
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) NOT NULL UNIQUE,
            email VARCHAR(100) NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            role ENUM('admin','doctor','nurse','staff','patient') DEFAULT 'patient',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    // Patients table
    await connection.execute(`
        CREATE TABLE IF NOT EXISTS patients (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100),
            email VARCHAR(100),
            phone VARCHAR(20),
            age INT,
            ailment VARCHAR(255),
            doctor_assigned INT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (doctor_assigned) REFERENCES users(id) ON DELETE SET NULL
        )
    `);

    // Appointments table
    await connection.execute(`
        CREATE TABLE IF NOT EXISTS appointments (
            id INT AUTO_INCREMENT PRIMARY KEY,
            full_name VARCHAR(100),
            email VARCHAR(100),
            phone VARCHAR(20),
            department VARCHAR(50),
            appointment_date DATE,
            appointment_time TIME,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    // Default admin
    const [rows] = await connection.execute(`SELECT * FROM users WHERE email = ?`, ['admin@hospital.com']);
    if (rows.length === 0) {
        const hashed = await bcrypt.hash('StrongPass123!', 10);
        await connection.execute(
            `INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)`,
            ['adminuser', 'admin@hospital.com', hashed, 'admin']
        );
        console.log('Default admin created: admin@hospital.com / StrongPass123!');
    }
}
initDB().catch(err => console.error('DB init error:', err));

// =======================
// JWT Authentication
// =======================
function authenticateToken(req, res, next) {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'No token provided' });
    try {
        req.user = jwt.verify(token, 'secret123');
        next();
    } catch (err) {
        res.status(401).json({ message: 'Invalid token' });
    }
}

function isAdmin(req, res, next) {
    if (req.user.role === 'admin') return next();
    return res.status(403).json({ message: 'Access denied: Admins only' });
}

// =======================
// Routes
// =======================

// Serve dashboard.html on root
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
});

// Login route
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const [rows] = await connection.execute(`SELECT * FROM users WHERE email = ?`, [email]);
        if (!rows.length) return res.status(404).json({ message: 'User not found' });

        const user = rows[0];
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) return res.status(401).json({ message: 'Invalid password' });

        const token = jwt.sign({ id: user.id, role: user.role }, 'secret123', { expiresIn: '1d' });
        res.json({ token, user: { username: user.username, role: user.role } });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// =======================
// Patient Portal Routes
// =======================
app.post('/appointments', async (req, res) => {
    try {
        const { full_name, email, phone, department, appointment_date, appointment_time } = req.body;

        const [result] = await connection.execute(
            `INSERT INTO appointments (full_name, email, phone, department, appointment_date, appointment_time) 
             VALUES (?, ?, ?, ?, ?, ?)`,
            [full_name, email, phone, department, appointment_date, appointment_time]
        );

        res.json({ message: 'Appointment booked successfully', appointmentId: result.insertId });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.get('/appointments', async (req, res) => {
    try {
        const [rows] = await connection.execute(`SELECT * FROM appointments ORDER BY created_at DESC`);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// =======================
// Admin Routes (Protected)
// =======================
app.use('/admin', authenticateToken, isAdmin);

// --- Users CRUD ---
app.post('/admin/create-user', async (req, res) => {
    try {
        const { username, email, password, role } = req.body;
        const hashed = await bcrypt.hash(password, 10);
        const [result] = await connection.execute(
            `INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)`,
            [username, email, hashed, role]
        );
        res.json({ message: 'User created', userId: result.insertId });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.get('/admin/users', async (req, res) => {
    try {
        const [rows] = await connection.execute(`SELECT id, username, email, role, created_at FROM users`);
        res.json(rows);
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.put('/admin/update-user/:id', async (req, res) => {
    const { id } = req.params;
    const { role } = req.body;
    try {
        await connection.execute(`UPDATE users SET role=? WHERE id=?`, [role, id]);
        res.json({ message: 'User updated' });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.delete('/admin/delete-user/:id', async (req, res) => {
    const { id } = req.params;
    try {
        await connection.execute(`DELETE FROM users WHERE id=?`, [id]);
        res.json({ message: 'User deleted' });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

// --- Patients CRUD ---
app.post('/admin/add-patient', async (req, res) => {
    try {
        const { name, email, phone, age, ailment, doctor_assigned } = req.body;
        const [result] = await connection.execute(
            `INSERT INTO patients (name, email, phone, age, ailment, doctor_assigned) VALUES (?, ?, ?, ?, ?, ?)`,
            [name, email, phone, age, ailment, doctor_assigned]
        );
        res.json({ message: 'Patient added', patientId: result.insertId });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.get('/admin/patients', async (req, res) => {
    try {
        const [rows] = await connection.execute(`
            SELECT p.*, u.username AS doctor_name, u.email AS doctor_email
            FROM patients p
            LEFT JOIN users u ON p.doctor_assigned = u.id
        `);
        res.json(rows);
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.put('/admin/update-patient/:id', async (req, res) => {
    const { id } = req.params;
    const { name, email, phone, age, ailment, doctor_assigned } = req.body;
    try {
        await connection.execute(
            `UPDATE patients SET name=?, email=?, phone=?, age=?, ailment=?, doctor_assigned=? WHERE id=?`,
            [name, email, phone, age, ailment, doctor_assigned, id]
        );
        res.json({ message: 'Patient updated' });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

app.delete('/admin/delete-patient/:id', async (req, res) => {
    const { id } = req.params;
    try {
        await connection.execute(`DELETE FROM patients WHERE id=?`, [id]);
        res.json({ message: 'Patient deleted' });
    } catch (err) { res.status(500).json({ message: err.message }); }
});

// =======================
// Start server
// =======================
const PORT = 4000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
