let isRegisterMode = false;
let currentDeviceToken = "";
let currentUserIP = "";
let currentRole = "";
let currentUsername = "";
let pollInterval = null;

const SECRET_KEY = "MySuperSecretAdminKey_2026";

async function initIdentity() {
  const rawFingerprint = [
    navigator.userAgent,
    navigator.language,
    screen.width + "x" + screen.height,
    navigator.hardwareConcurrency || "unknown",
    Intl.DateTimeFormat().resolvedOptions().timeZone
  ].join("|");

  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(rawFingerprint));
  currentDeviceToken = Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, "0")).join("");

  const res = await fetch('/api/whoami');
  const data = await res.json();
  currentUserIP = data.ip;

  document.getElementById("device-info").innerText = 
    `IP: ${currentUserIP} | Token: ${currentDeviceToken.substring(0, 12)}...`;
}

function encryptMessage(text) {
  let xorResult = "";
  for (let i = 0; i < text.length; i++) {
    xorResult += String.fromCharCode(
      text.charCodeAt(i) ^ SECRET_KEY.charCodeAt(i % SECRET_KEY.length)
    );
  }
  return btoa(unescape(encodeURIComponent(xorResult)));
}

function decryptMessage(cipherText) {
  try {
    let decoded = decodeURIComponent(escape(atob(cipherText)));
    let original = "";
    for (let i = 0; i < decoded.length; i++) {
      original += String.fromCharCode(
        decoded.charCodeAt(i) ^ SECRET_KEY.charCodeAt(i % SECRET_KEY.length)
      );
    }
    return original;
  } catch (e) {
    return "[Σφάλμα]";
  }
}

function toggleMode() {
  isRegisterMode = !isRegisterMode;
  document.getElementById("error-msg").innerText = "";
  document.getElementById("form-title").innerText = isRegisterMode ? "Δημιουργία Λογαριασμού" : "Σύνδεση Χρήστη";
  document.getElementById("submit-btn").innerText = isRegisterMode ? "Εγγραφή & Σύνδεση" : "Σύνδεση";
  document.getElementById("captcha-container").classList.toggle("hidden", !isRegisterMode);
  document.getElementById("toggle-prompt").innerText = isRegisterMode ? "Έχετε ήδη λογαριασμό;" : "Δεν έχετε λογαριασμό;";
  document.getElementById("toggle-link").innerText = isRegisterMode ? "Σύνδεση" : "Δημιουργία τώρα";
}

async function handleAuth() {
  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value.trim();
  const captchaChecked = document.getElementById("captcha-check").checked;
  const errorBox = document.getElementById("error-msg");

  const endpoint = isRegisterMode ? '/api/register' : '/api/login';
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password, deviceToken: currentDeviceToken, captchaChecked })
  });

  const data = await res.json();
  if (!res.ok) {
    errorBox.innerText = data.error;
    return;
  }

  currentRole = data.role;
  currentUsername = data.displayName;
  openChatScreen();
}

function openChatScreen() {
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("chat-screen").classList.remove("hidden");
  document.getElementById("role-badge").innerText = `Συνδεδεμένος: ${currentUsername}`;

  const isAdmin = (currentRole === "admin");
  document.getElementById("user-controls").classList.toggle("hidden", isAdmin);
  document.getElementById("admin-controls").classList.toggle("hidden", !isAdmin);

  fetchMessages();
  // Αυτόματη ανανέωση μηνυμάτων κάθε 3 δευτερόλεπτα
  pollInterval = setInterval(fetchMessages, 3000);
}

async function sendMessage() {
  const input = document.getElementById("msg-input");
  const text = input.value.trim();
  if (!text) return;

  await fetch('/api/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      threadToken: currentDeviceToken,
      senderType: "user",
      senderName: currentUsername,
      encryptedText: encryptMessage(text)
    })
  });

  input.value = "";
  fetchMessages();
}

async function sendAdminReply() {
  const targetToken = document.getElementById("target-user-select").value;
  const input = document.getElementById("admin-msg-input");
  const text = input.value.trim();
  if (!targetToken || !text) return;

  await fetch('/api/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      threadToken: targetToken,
      senderType: "admin",
      senderName: "ADMIN",
      encryptedText: encryptMessage(text),
      decryptedText: text
    })
  });

  input.value = "";
  fetchMessages();
}

async function fetchMessages() {
  const res = await fetch('/api/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role: currentRole, deviceToken: currentDeviceToken })
  });
  const data = await res.json();
  renderMessages(data.messages);
}

function renderMessages(messages) {
  const box = document.getElementById("chat-box");
  box.innerHTML = "";

  if (messages.length === 0) {
    box.innerHTML = "<p style='text-align:center; opacity:0.6;'>Κανένα μήνυμα ακόμα.</p>";
    return;
  }

  const isAdmin = (currentRole === "admin");
  const uniqueUsers = new Map();

  messages.forEach(msg => {
    if (msg.senderType === "user") {
      uniqueUsers.set(msg.threadToken, `${msg.senderName} (IP: ${msg.senderIP})`);
    }

    const div = document.createElement("div");
    div.className = msg.senderType === "admin" ? "msg-bubble admin-reply" : "msg-bubble";
    div.dataset.id = msg.id;
    div.dataset.cipher = msg.encryptedText;

    let contentToShow = isAdmin
      ? (msg.decryptedCache ? `🔓 ${msg.decryptedCache}` : `🔒 [Κρυπτογραφημένο]: ${msg.encryptedText}`)
      : decryptMessage(msg.encryptedText);

    const headerInfo = msg.senderType === "admin"
      ? `🛡️ Διαχειριστής | ${msg.time}`
      : `👤 ${msg.senderName} (IP: ${msg.senderIP} | ${msg.shortToken}) | ${msg.time}`;

    div.innerHTML = `<div class="msg-meta">${headerInfo}</div><div>${contentToShow}</div>`;
    box.appendChild(div);
  });

  if (isAdmin) {
    const select = document.getElementById("target-user-select");
    const prev = select.value;
    select.innerHTML = '<option value="">-- Επιλογή Χρήστη για Απάντηση --</option>';
    uniqueUsers.forEach((label, token) => {
      const opt = document.createElement("option");
      opt.value = token;
      opt.innerText = label;
      select.appendChild(opt);
    });
    if (prev) select.value = prev;
  }
}

async function decryptAllMessages() {
  const bubbles = document.querySelectorAll('.msg-bubble');
  const decryptedMap = {};

  bubbles.forEach(b => {
    decryptedMap[b.dataset.id] = decryptMessage(b.dataset.cipher);
  });

  await fetch('/api/admin/decrypt-all', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ decryptedMap })
  });

  fetchMessages();
}

async function wipeServerMessages() {
  await fetch('/api/admin/wipe', { method: 'POST' });
  fetchMessages();
}

function logout() {
  clearInterval(pollInterval);
  currentRole = "";
  document.getElementById("chat-screen").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
}

initIdentity();
