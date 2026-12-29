const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// ΡΥΘΜΙΣΕΙΣ ADMIN (Άλλαξέ τα στα δικά σου)
// ==========================================
const ADMIN_USER = "admin";
const ADMIN_PASS = "admin1234";
const ALLOWED_ADMIN_IP = "ANY";     // Βάλε την IP σου π.χ. "94.68.120.15" για κλείδωμα
const ALLOWED_ADMIN_TOKEN = "ANY";  // Βάλε το Device Token σου για κλείδωμα συσκευής

// ==========================================
// ΑΠΟΘΗΚΕΥΣΗ: Λογαριασμοί σε αρχείο / Μηνύματα στη RAM
// ==========================================
const USERS_FILE = path.join(__dirname, 'users.json');

// Αν δεν υπάρχει το αρχείο χρηστών, το δημιουργεί
if (!fs.existsSync(USERS_FILE)) {
  fs.writeFileSync(USERS_FILE, JSON.stringify([]));
}

// Τα μηνύματα κρατιούνται ΜΟΝΟ στη RAM. Αν κλείσει ο server, διαγράφονται!
let activeMessages = [];

// Συνάρτηση ανάκτησης πραγματικής IP πίσω από το Render
function getClientIP(req) {
  const forwarded = req.headers['x-forwarded-for'];
  return forwarded ? forwarded.split(',')[0].trim() : req.socket.remoteAddress;
}

function hashText(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

// Επιστρέφει την IP στον επισκέπτη
app.get('/api/whoami', (req, res) => {
  res.json({ ip: getClientIP(req) });
});

// Εγγραφή Χρήστη (Με Captcha & Κλείδωμα IP/Token σε αρχείο)
app.post('/api/register', (req, res) => {
  const { username, password, deviceToken, captchaChecked } = req.body;
  const ip = getClientIP(req);

  if (!captchaChecked) {
    return res.status(400).json({ error: "Απαιτείται επιβεβαίωση reCAPTCHA." });
  }
  if (!username || !password || !deviceToken) {
    return res.status(400).json({ error: "Συμπληρώστε όλα τα πεδία." });
  }

  const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
  const hashedUser = hashText(username);
  const hashedPass = hashText(password);
  const deviceLock = hashText(ip + "_" + deviceToken);

  // Έλεγχος αν η συσκευή ή η IP έχει ήδη φτιάξει λογαριασμό
  if (users.some(u => u.deviceLock === deviceLock || u.rawIPHash === hashText(ip))) {
    return res.status(403).json({ error: "Αυτή η συσκευή ή IP έχει ήδη λογαριασμό!" });
  }

  if (users.some(u => u.username === hashedUser)) {
    return res.status(400).json({ error: "Το username υπάρχει ήδη." });
  }

  users.push({
    username: hashedUser,
    password: hashedPass,
    deviceLock: deviceLock,
    rawIPHash: hashText(ip),
    tokenHash: hashText(deviceToken)
  });

  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
  res.json({ success: true, role: "user", displayName: username });
});

// Σύνδεση (Χωρίς Captcha)
app.post('/api/login', (req, res) => {
  const { username, password, deviceToken } = req.body;
  const ip = getClientIP(req);

  // Έλεγχος αν είναι ο Admin
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const ipOk = (ALLOWED_ADMIN_IP === "ANY" || ALLOWED_ADMIN_IP === ip);
    const tokenOk = (ALLOWED_ADMIN_TOKEN === "ANY" || ALLOWED_ADMIN_TOKEN === deviceToken);

    if (!ipOk || !tokenOk) {
      return res.status(403).json({ error: "ΑΠΑΓΟΡΕΥΕΤΑΙ: Μη εξουσιοδοτημένη IP/Συσκευή Admin!" });
    }
    return res.json({ success: true, role: "admin", displayName: "ADMIN" });
  }

  // Έλεγχος απλού χρήστη από το αρχείο users.json
  const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
  const hashedUser = hashText(username);
  const hashedPass = hashText(password);

  const valid = users.find(u => u.username === hashedUser && u.password === hashedPass);
  if (!valid) {
    return res.status(401).json({ error: "Λάθος στοιχεία σύνδεσης." });
  }

  res.json({ success: true, role: "user", displayName: username });
});

// Αποστολή κρυπτογραφημένου μηνύματος (Αποθηκεύεται μόνο στη RAM)
app.post('/api/send', (req, res) => {
  const { threadToken, senderType, senderName, encryptedText, decryptedText } = req.body;
  const ip = getClientIP(req);

  activeMessages.push({
    id: Date.now() + Math.random(),
    threadToken,
    senderType,
    senderName,
    senderIP: ip,
    shortToken: threadToken.substring(0, 10),
    encryptedText,
    decryptedCache: senderType === "admin" ? decryptedText : null,
    time: new Date().toLocaleTimeString('el-GR', { timeZone: 'Europe/Athens' })
  });

  res.json({ success: true });
});

// Ανάκτηση μηνυμάτων (Ο χρήστης παίρνει ΜΟΝΟ τα δικά του, ο Admin ΟΛΑ)
app.post('/api/messages', (req, res) => {
  const { role, deviceToken } = req.body;

  if (role === "admin") {
    return res.json({ messages: activeMessages });
  } else {
    const myMessages = activeMessages.filter(m => m.threadToken === deviceToken);
    return res.json({ messages: myMessages });
  }
});

// Αποθήκευση αποκρυπτογραφημένης κατάστασης από τον Admin (παραμένουν ανοιχτά όσο τρέχει ο server)
app.post('/api/admin/decrypt-all', (req, res) => {
  const { decryptedMap } = req.body; // { id: decryptedText }
  activeMessages.forEach(msg => {
    if (decryptedMap[msg.id]) {
      msg.decryptedCache = decryptedMap[msg.id];
    }
  });
  res.json({ success: true });
});

// Διαγραφή όλων των μηνυμάτων (Προσομοίωση κλεισίματος server)
app.post('/api/admin/wipe', (req, res) => {
  activeMessages = [];
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
