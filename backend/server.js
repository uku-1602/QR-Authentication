require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();

app.use(express.json({ limit: '50kb' }));
app.use(cors());

// Protect private JSON files from public access.
app.use([
    '/devices.json',
    '/devices.json.tmp',
    '/auth-history.json',
    '/auth-history.json.tmp'
], (req, res) => {
    res.sendStatus(404);
});

app.use(express.static(__dirname));

const pendingChallenges = new Map();

const PORT = process.env.PORT || 5000;
const EXPIRES_IN_SECONDS = 60;
const MAX_ATTEMPTS = 3;
const MAX_HISTORY_ENTRIES = 5000;

// Authentication configuration.
// Set these environment variables before starting the backend.
const AUTH_PASSWORD = process.env.AUTH_PASSWORD;
const PASSWORD_SALT = process.env.AUTH_PASSWORD_SALT;
const ENROLLMENT_CODE = process.env.DEVICE_ENROLLMENT_CODE;
const ADMIN_TOKEN = process.env.DEVICE_ADMIN_TOKEN;

if (!AUTH_PASSWORD || AUTH_PASSWORD.length < 8) {
    throw new Error(
        'Set AUTH_PASSWORD to a password of at least 8 characters.'
    );
}

if (!PASSWORD_SALT || PASSWORD_SALT.length < 16) {
    throw new Error(
        'Set AUTH_PASSWORD_SALT to a random value of at least 16 characters.'
    );
}

if (!ADMIN_TOKEN || ADMIN_TOKEN.length < 16) {
    throw new Error(
        'Set DEVICE_ADMIN_TOKEN to a private value of at least 16 characters.'
    );
}

// Derive the password hash once at startup.
// The original password is never stored in the history file.
const PASSWORD_HASH = crypto.scryptSync(
    AUTH_PASSWORD,
    PASSWORD_SALT,
    64
);

// Persistent storage locations.
const DATA_DIR = process.env.DATA_DIR || __dirname;

if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DEVICE_FILE = path.join(DATA_DIR, 'devices.json');
const HISTORY_FILE = path.join(DATA_DIR, 'auth-history.json');

// ==========================================
// DEVICE STORAGE (LEGACY COMPATIBILITY)
// ==========================================

function loadDevices() {
    try {
        if (!fs.existsSync(DEVICE_FILE)) {
            fs.writeFileSync(DEVICE_FILE, '[]', 'utf8');
        }

        const data = JSON.parse(
            fs.readFileSync(DEVICE_FILE, 'utf8')
        );

        if (!Array.isArray(data)) {
            throw new Error('Device database must contain an array.');
        }

        return data;
    } catch (error) {
        console.error('Device database error:', error.message);
        throw error;
    }
}

let trustedDevices = loadDevices();

function saveDevices() {
    const temporaryFile = DEVICE_FILE + '.tmp';

    fs.writeFileSync(
        temporaryFile,
        JSON.stringify(trustedDevices, null, 2),
        'utf8'
    );

    fs.renameSync(temporaryFile, DEVICE_FILE);
}

// ==========================================
// AUTHENTICATION HISTORY STORAGE
// ==========================================

function loadHistory() {
    try {
        if (!fs.existsSync(HISTORY_FILE)) {
            fs.writeFileSync(HISTORY_FILE, '[]', 'utf8');
        }

        const records = JSON.parse(
            fs.readFileSync(HISTORY_FILE, 'utf8')
        );

        if (!Array.isArray(records)) {
            throw new Error(
                'Authentication history must contain an array.'
            );
        }

        return records;
    } catch (error) {
        console.error('Authentication history error:', error.message);
        throw error;
    }
}

let authenticationHistory = loadHistory();

function saveHistory() {
    const temporaryFile = HISTORY_FILE + '.tmp';

    fs.writeFileSync(
        temporaryFile,
        JSON.stringify(authenticationHistory, null, 2),
        'utf8'
    );

    fs.renameSync(temporaryFile, HISTORY_FILE);
}

function recordHistory(session, result, reason) {
    const record = {
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        sessionId: session.sessionId,
        result,
        ipAddress: session.ipAddress || 'Unavailable',
        userAgent: session.userAgent || 'Unavailable',
        attemptsUsed: session.attempts || 0,
        reason: reason || ''
    };

    authenticationHistory.push(record);

    if (authenticationHistory.length > MAX_HISTORY_ENTRIES) {
        authenticationHistory =
            authenticationHistory.slice(-MAX_HISTORY_ENTRIES);
    }

    saveHistory();
}

// ==========================================
// SECURITY HELPERS
// ==========================================

function safeCompare(value, expected) {
    if (
        typeof value !== 'string' ||
        typeof expected !== 'string'
    ) {
        return false;
    }

    const valueBuffer = Buffer.from(value);
    const expectedBuffer = Buffer.from(expected);

    if (valueBuffer.length !== expectedBuffer.length) {
        return false;
    }

    return crypto.timingSafeEqual(
        valueBuffer,
        expectedBuffer
    );
}

function verifyPassword(candidate) {
    if (
        typeof candidate !== 'string' ||
        candidate.length > 256
    ) {
        return false;
    }

    const candidateHash = crypto.scryptSync(
        candidate,
        PASSWORD_SALT,
        64
    );

    return crypto.timingSafeEqual(
        candidateHash,
        PASSWORD_HASH
    );
}

function expireSession(session) {
    if (
        session.status === 'PENDING' &&
        Date.now() >= session.expiresAt
    ) {
        session.status = 'EXPIRED';

        if (!session.expiryLogged) {
            session.expiryLogged = true;
            recordHistory(
                session,
                'EXPIRED',
                'QR session expired'
            );
        }
    }
}

// ==========================================
// ADMIN AUTHENTICATION
// ==========================================

function requireAdmin(req, res, next) {
    const token = req.headers['x-admin-token'];

    if (!safeCompare(token, ADMIN_TOKEN)) {
        return res.status(401).json({
            success: false,
            message: 'Invalid or missing admin token.'
        });
    }

    next();
}

// ==========================================
// HOME PAGE
// ==========================================

app.get('/', (req, res) => {
    res.send(
        '<h2>Secure QR Authentication Server is Running!</h2>'
    );
});

// ==========================================
// LEGACY TRUSTED DEVICE MANAGEMENT
// Kept so existing device data is not deleted.
// It is no longer used for login approval.
// ==========================================

app.post('/api/register', (req, res) => {
    const { username, publicKey, enrollmentCode } = req.body;

    if (!safeCompare(enrollmentCode, ENROLLMENT_CODE)) {
        return res.status(403).json({
            success: false,
            message: 'Invalid device enrollment code.'
        });
    }

    if (
        typeof username !== 'string' ||
        username.trim().length < 1 ||
        username.trim().length > 40
    ) {
        return res.status(400).json({
            success: false,
            message: 'Device name must contain 1 to 40 characters.'
        });
    }

    if (
        !publicKey ||
        publicKey.kty !== 'EC' ||
        publicKey.crv !== 'P-256' ||
        typeof publicKey.x !== 'string' ||
        typeof publicKey.y !== 'string'
    ) {
        return res.status(400).json({
            success: false,
            message: 'A valid P-256 public key is required.'
        });
    }

    try {
        crypto.createPublicKey({
            key: publicKey,
            format: 'jwk'
        });
    } catch (error) {
        return res.status(400).json({
            success: false,
            message: 'Invalid public key.'
        });
    }

    const keyFingerprint = crypto
        .createHash('sha256')
        .update(JSON.stringify({
            x: publicKey.x,
            y: publicKey.y
        }))
        .digest('hex');

    const existingDevice = trustedDevices.find(
        device => device.keyFingerprint === keyFingerprint
    );

    if (existingDevice) {
        return res.json({
            success: true,
            message: 'This device is already registered.',
            device: {
                id: existingDevice.id,
                name: existingDevice.name
            }
        });
    }

    const device = {
        id: crypto.randomUUID(),
        name: username.trim(),
        publicKey,
        keyFingerprint,
        createdAt: new Date().toISOString(),
        status: 'ACTIVE'
    };

    trustedDevices.push(device);
    saveDevices();

    res.status(201).json({
        success: true,
        message: 'Trusted device registered successfully.',
        device: {
            id: device.id,
            name: device.name,
            createdAt: device.createdAt,
            status: device.status
        }
    });
});

app.get('/api/devices', requireAdmin, (req, res) => {
    const devices = trustedDevices.map(device => ({
        id: device.id,
        name: device.name,
        createdAt: device.createdAt,
        status: device.status
    }));

    res.json({
        success: true,
        count: devices.length,
        devices
    });
});

app.delete('/api/devices/:deviceId', requireAdmin, (req, res) => {
    const deviceIndex = trustedDevices.findIndex(
        device => device.id === req.params.deviceId
    );

    if (deviceIndex === -1) {
        return res.status(404).json({
            success: false,
            message: 'Trusted device not found.'
        });
    }

    const revokedDevice = trustedDevices[deviceIndex];

    trustedDevices.splice(deviceIndex, 1);
    saveDevices();

    res.json({
        success: true,
        message: 'Trusted device revoked successfully.',
        device: {
            id: revokedDevice.id,
            name: revokedDevice.name
        }
    });
});

// ==========================================
// QR AUTHENTICATION - INITIATE SESSION
// ==========================================

app.get('/api/auth/initiate', (req, res) => {
    const host = process.env.PUBLIC_URL;

    if (!host) {
        return res.status(500).json({
            error: 'PUBLIC_URL is not configured.'
        });
    }

    const sessionId = crypto.randomUUID();
    const nonce = crypto.randomBytes(32).toString('hex');

    const session = {
        sessionId,
        nonce,
        expiresAt: Date.now() + EXPIRES_IN_SECONDS * 1000,
        status: 'PENDING',
        attempts: 0,
        ipAddress: req.ip || req.socket.remoteAddress || 'Unavailable',
        userAgent: req.get('user-agent') || 'Unavailable',
        expiryLogged: false
    };

    pendingChallenges.set(sessionId, session);

    setTimeout(() => {
        const currentSession = pendingChallenges.get(sessionId);

        if (currentSession) {
            expireSession(currentSession);
        }

        setTimeout(() => {
            pendingChallenges.delete(sessionId);
        }, 5 * 60 * 1000);

    }, EXPIRES_IN_SECONDS * 1000);

    const verificationWebPageUrl =
        `${host.replace(/\/+$/, '')}/mobile-verify.html?sessionId=${sessionId}`;

    res.json({
        sessionId,
        nonce,
        expiresIn: EXPIRES_IN_SECONDS,
        qrData: verificationWebPageUrl
    });
});

// ==========================================
// CHECK AUTHENTICATION STATUS
// ==========================================

app.get('/api/auth/status/:sessionId', (req, res) => {
    const session = pendingChallenges.get(req.params.sessionId);

    if (!session) {
        return res.json({
            status: 'EXPIRED'
        });
    }

    expireSession(session);

    res.json({
        status: session.status
    });
});

// ==========================================
// VERIFY PASSWORD
// ==========================================

app.post('/api/auth/verify-password', (req, res) => {
    const { sessionId, password } = req.body;

    if (
        typeof sessionId !== 'string' ||
        typeof password !== 'string'
    ) {
        return res.status(400).json({
            success: false,
            message: 'Session ID and password are required.'
        });
    }

    const session = pendingChallenges.get(sessionId);

    if (!session) {
        return res.status(404).json({
            success: false,
            message: 'Session not found or expired.'
        });
    }

    expireSession(session);

    if (session.status !== 'PENDING') {
        return res.status(409).json({
            success: false,
            status: session.status,
            message: `This QR session is ${session.status.toLowerCase()}.`
        });
    }

    if (!verifyPassword(password)) {
        session.attempts++;

        recordHistory(
            session,
            'FAILED',
            'Incorrect password'
        );

        if (session.attempts >= MAX_ATTEMPTS) {
            session.status = 'LOCKED';

            recordHistory(
                session,
                'LOCKED',
                'Maximum password attempts reached'
            );

            return res.status(401).json({
                success: false,
                status: 'LOCKED',
                message: 'Too many incorrect attempts. Generate a new QR code.',
                attemptsRemaining: 0
            });
        }

        return res.status(401).json({
            success: false,
            status: 'PENDING',
            message: 'Incorrect password.',
            attemptsRemaining: MAX_ATTEMPTS - session.attempts
        });
    }

    session.status = 'SUCCESS';

    recordHistory(
        session,
        'SUCCESS',
        'Password verified'
    );

    return res.json({
        success: true,
        status: 'SUCCESS',
        message: 'Password verified. Login approved.'
    });
});

// ==========================================
// REJECT LOGIN
// ==========================================

app.post('/api/auth/reject', (req, res) => {
    const { sessionId } = req.body;

    if (typeof sessionId !== 'string') {
        return res.status(400).json({
            success: false,
            message: 'Session ID is required.'
        });
    }

    const session = pendingChallenges.get(sessionId);

    if (!session) {
        return res.status(404).json({
            success: false,
            message: 'Invalid or expired session.'
        });
    }

    expireSession(session);

    if (session.status !== 'PENDING') {
        return res.status(409).json({
            success: false,
            message: `Session is ${session.status}.`
        });
    }

    session.status = 'REJECTED';

    recordHistory(
        session,
        'REJECTED',
        'Rejected from mobile verification page'
    );

    res.json({
        success: true,
        message: 'Login request rejected.'
    });
});

// ==========================================
// ADMIN: AUTHENTICATION HISTORY
// ==========================================

app.get('/api/admin/auth-history', requireAdmin, (req, res) => {
    const requestedLimit = Number.parseInt(req.query.limit, 10);

    const limit = Number.isInteger(requestedLimit)
        ? Math.min(Math.max(requestedLimit, 1), 500)
        : 100;

    res.set('Cache-Control', 'no-store');

    res.json({
        success: true,
        count: authenticationHistory.length,
        records: authenticationHistory.slice(-limit).reverse()
    });
});

// ==========================================
// ADMIN: AUTHENTICATION STATISTICS
// ==========================================

app.get('/api/admin/auth-stats', requireAdmin, (req, res) => {
    const stats = {
        total: authenticationHistory.length
    };

    for (const record of authenticationHistory) {
        stats[record.result] = (stats[record.result] || 0) + 1;
    }

    res.set('Cache-Control', 'no-store');

    res.json({
        success: true,
        stats
    });
});

// ==========================================
// START SERVER
// ==========================================

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Secure Auth Server running on port ${PORT}`);
    console.log('QR password authentication enabled.');
    console.log(`QR sessions expire after ${EXPIRES_IN_SECONDS} seconds.`);
    console.log(`Authentication history records: ${authenticationHistory.length}`);
    console.log(`Legacy registered devices: ${trustedDevices.length}`);
});
