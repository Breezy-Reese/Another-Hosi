// server.js
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

// =======================
// MongoDB Connection
// =======================
mongoose.connect('mongodb://127.0.0.1:27017/hospital-system', {
    useNewUrlParser: true,
    useUnifiedTopology: true
})
.then(() => console.log('MongoDB connected'))
.catch(err => console.error(err));

// =======================
// User Model
// =======================
const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email:    { type: String, required: true, unique: true },
    password: { type: String, required: true },
    role:     { type: String, enum: ['admin', 'doctor', 'nurse', 'staff'], default: 'staff' },
    createdAt:{ type: Date, default: Date.now }
});

userSchema.pre('save', async function(next) {
    if (!this.isModified('password')) return next();
    this.password = await bcrypt.hash(this.password, 10);
    next();
});

const User = mongoose.model('User', userSchema);

// =======================
// Patient Model
// =======================
const patientSchema = new mongoose.Schema({
    name: String,
    email: String,
    phone: String,
    age: Number,
    ailment: String,
    doctorAssigned: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    createdAt: { type: Date, default: Date.now }
});

const Patient = mongoose.model('Patient', patientSchema);

// =======================
// Middleware: Verify JWT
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

// =======================
// Middleware: Admin Only
// =======================
function isAdmin(req, res, next) {
    if (req.user.role === 'admin') return next();
    return res.status(403).json({ message: 'Access denied: Admins only' });
}

// =======================
// Routes
// =======================

// Create Admin (Run once)
app.get('/create-admin', async (req, res) => {
    try {
        const existingAdmin = await User.findOne({ email: 'admin@hospital.com' });
        if (existingAdmin) return res.json({ message: 'Admin already exists' });

        const admin = new User({
            username: 'adminuser',
            email: 'admin@hospital.com',
            password: 'StrongPass123!',
            role: 'admin'
        });

        await admin.save();
        res.json({ message: 'Admin created successfully!' });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Login
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user) return res.status(404).json({ message: 'User not found' });

        const valid = await bcrypt.compare(password, user.password);
        if (!valid) return res.status(401).json({ message: 'Invalid password' });

        const token = jwt.sign({ id: user._id, role: user.role }, 'secret123', { expiresIn: '1d' });
        res.json({ token, user: { username: user.username, role: user.role } });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Admin-protected routes
app.use(authenticateToken, isAdmin);

// Create Staff / Doctor / Nurse
app.post('/admin/create-user', async (req, res) => {
    try {
        const { username, email, password, role } = req.body;
        const newUser = new User({ username, email, password, role });
        await newUser.save();
        res.json({ message: 'User created', user: newUser });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// View all users
app.get('/admin/users', async (req, res) => {
    try {
        const users = await User.find().select('-password');
        res.json(users);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Add patient
app.post('/admin/add-patient', async (req, res) => {
    try {
        const { name, email, phone, age, ailment, doctorAssigned } = req.body;
        const patient = new Patient({ name, email, phone, age, ailment, doctorAssigned });
        await patient.save();
        res.json({ message: 'Patient added', patient });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// View all patients
app.get('/admin/patients', async (req, res) => {
    try {
        const patients = await Patient.find().populate('doctorAssigned', 'username email');
        res.json(patients);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// =======================
// Start Server
// =======================
const PORT = 4000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
