const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASS = process.env.ADMIN_PASS || "Uniquebeka@1998";
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(24).toString("hex");

const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const UPLOADS_DIR = path.join(ROOT_DIR, "uploads");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

app.use(express.json({ limit: "15mb" }));
app.use(express.static(ROOT_DIR));
app.use("/uploads", express.static(UPLOADS_DIR));

function defaultDb() {
  return {
    users: [],
    deposits: [],
    withdrawals: [],
    congratsNotices: []
  };
}

function readDb() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      const initial = defaultDb();
      fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), "utf8");
      return initial;
    }
    const raw = fs.readFileSync(DB_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      deposits: Array.isArray(parsed.deposits) ? parsed.deposits : [],
      withdrawals: Array.isArray(parsed.withdrawals) ? parsed.withdrawals : [],
      congratsNotices: Array.isArray(parsed.congratsNotices) ? parsed.congratsNotices : []
    };
  } catch (err) {
    return defaultDb();
  }
}

function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, originalHex] = storedHash.split(":");
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  const originalBuf = Buffer.from(originalHex, "hex");
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

function signAdminToken() {
  const payload = Buffer.from(
    JSON.stringify({ role: "admin", iat: Date.now() })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || !token.includes(".")) return false;
  const [payload, sig] = token.split(".");
  const expectedSig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!verifyAdminToken(token)) {
    return res.status(401).json({ ok: false, error: "Unauthorized admin session." });
  }
  return next();
}

function sanitizeUser(user) {
  const { passwordHash, ...safe } = user;
  return safe;
}

function generateUniqueCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  for (let i = 0; i < 6; i++) {
    code += chars[Math.floor(Math.random() * chars.length)];
  }
  return `CP-${code}`;
}

function saveBase64Receipt(dataUrl, prefix = "receipt") {
  if (!dataUrl || typeof dataUrl !== "string") return "";
  const match = dataUrl.match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) return "";
  const ext = match[1] === "jpeg" ? "jpg" : match[1];
  const base64Data = match[2];
  const fileName = `${prefix}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.${ext}`;
  const fullPath = path.join(UPLOADS_DIR, fileName);
  fs.writeFileSync(fullPath, Buffer.from(base64Data, "base64"));
  return `/uploads/${fileName}`;
}

// --- AUTH ENDPOINTS ---
app.post("/api/auth/register", (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const uniqueCode = String(req.body.uniqueCode || "").trim() || generateUniqueCode();
  const inviterCode = String(req.body.inviterCode || "").trim();

  if (!name) {
    return res.status(400).json({ ok: false, error: "Full name is required." });
  }
  if (!email || !email.includes("@")) {
    return res.status(400).json({ ok: false, error: "Valid email is required." });
  }
  if (password.length < 6) {
    return res.status(400).json({ ok: false, error: "Password must be at least 6 characters." });
  }

  const db = readDb();
  if (db.users.some((u) => String(u.email || "").toLowerCase() === email)) {
    return res.status(409).json({ ok: false, error: "An account with this email already exists." });
  }

  const newUser = {
    id: `USR-${Date.now().toString(36).toUpperCase()}`,
    name,
    email,
    passwordHash: hashPassword(password),
    uniqueCode,
    inviterCode,
    balance: 0,
    createdAt: new Date().toISOString()
  };

  db.users.push(newUser);
  writeDb(db);

  return res.status(201).json({ ok: true, user: sanitizeUser(newUser) });
});

app.post("/api/auth/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!email || !password) {
    return res.status(400).json({ ok: false, error: "Email and password are required." });
  }

  const db = readDb();
  const user = db.users.find((u) => String(u.email || "").toLowerCase() === email);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ ok: false, error: "Invalid email or password." });
  }

  return res.json({ ok: true, user: sanitizeUser(user) });
});

app.get("/api/users/:id", (req, res) => {
  const db = readDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }

  const userDeposits = db.deposits.filter((d) => d.userId === user.id);
  const userWithdrawals = db.withdrawals.filter((w) => w.userId === user.id);
  const unseenNotices = db.congratsNotices.filter((n) => n.userId === user.id && !n.seen);

  unseenNotices.forEach((n) => {
    n.seen = true;
  });
  if (unseenNotices.length > 0) {
    writeDb(db);
  }

  return res.json({
    ok: true,
    user: sanitizeUser(user),
    deposits: userDeposits,
    withdrawals: userWithdrawals,
    congratsNotices: unseenNotices
  });
});

// --- DEPOSITS & WITHDRAWALS ---
app.post("/api/deposits", (req, res) => {
  const userId = String(req.body.userId || "").trim();
  const amount = Number(req.body.amount);
  const receiptDataUrl = String(req.body.receiptPhoto || "");

  if (!userId) {
    return res.status(400).json({ ok: false, error: "User ID is required." });
  }
  if (!Number.isFinite(amount) || amount < 50) {
    return res.status(400).json({ ok: false, error: "Minimum deposit amount is 50 Birr." });
  }

  const receiptUrl = saveBase64Receipt(receiptDataUrl, "dep");
  if (!receiptUrl) {
    return res.status(400).json({ ok: false, error: "Valid receipt image is required." });
  }

  const db = readDb();
  const user = db.users.find((u) => u.id === userId);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }

  const deposit = {
    id: `DEP-${Date.now().toString(36).toUpperCase()}`,
    userId: user.id,
    name: user.name,
    email: user.email,
    amount,
    receiver: "0950874265 - Bereket",
    receiptPhoto: receiptUrl,
    status: "Pending",
    reason: "",
    createdAt: new Date().toISOString()
  };

  db.deposits.push(deposit);
  writeDb(db);

  return res.status(201).json({ ok: true, deposit });
});

app.post("/api/withdrawals", (req, res) => {
  const userId = String(req.body.userId || "").trim();
  const walletName = String(req.body.walletName || "").trim();
  const walletNumber = String(req.body.walletNumber || "").trim();
  const amount = Number(req.body.amount);

  if (!userId || !walletName || !walletNumber) {
    return res.status(400).json({ ok: false, error: "Wallet name and number are required." });
  }
  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ ok: false, error: "Valid withdrawal amount is required." });
  }

  const db = readDb();
  const user = db.users.find((u) => u.id === userId);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }
  if (amount > Number(user.balance || 0)) {
    return res.status(400).json({ ok: false, error: "Amount exceeds available balance." });
  }

  const withdrawal = {
    id: `WDR-${Date.now().toString(36).toUpperCase()}`,
    userId: user.id,
    name: user.name,
    email: user.email,
    walletName,
    walletNumber,
    amount,
    currentBalanceAtRequest: Number(user.balance || 0),
    status: "Pending",
    reason: "",
    createdAt: new Date().toISOString()
  };

  db.withdrawals.push(withdrawal);
  writeDb(db);

  return res.status(201).json({ ok: true, withdrawal });
});

// --- GAME BALANCE SETTLEMENT ---
app.post("/api/game/settle", (req, res) => {
  const userId = String(req.body.userId || "").trim();
  const delta = Number(req.body.delta);

  if (!userId || !Number.isFinite(delta)) {
    return res.status(400).json({ ok: false, error: "Invalid settlement payload." });
  }

  const db = readDb();
  const user = db.users.find((u) => u.id === userId);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }

  const nextBal = Number(user.balance || 0) + delta;
  if (nextBal < 0) {
    return res.status(400).json({ ok: false, error: "Insufficient balance." });
  }

  user.balance = nextBal;
  writeDb(db);

  return res.json({ ok: true, balance: user.balance, user: sanitizeUser(user) });
});

// --- ADMIN ENDPOINTS ---
app.post("/api/admin/login", (req, res) => {
  const password = String(req.body.password || "");
  if (password !== ADMIN_PASS) {
    return res.status(401).json({ ok: false, error: "Invalid admin password." });
  }
  return res.json({ ok: true, token: signAdminToken() });
});

app.get("/api/admin/overview", requireAdmin, (req, res) => {
  const db = readDb();
  return res.json({
    ok: true,
    deposits: db.deposits,
    withdrawals: db.withdrawals,
    users: db.users.map(sanitizeUser)
  });
});

app.post("/api/admin/deposits/:id/approve", requireAdmin, (req, res) => {
  const db = readDb();
  const dep = db.deposits.find((d) => d.id === req.params.id);
  if (!dep) {
    return res.status(404).json({ ok: false, error: "Deposit not found." });
  }
  if (dep.status !== "Pending") {
    return res.status(400).json({ ok: false, error: "Deposit already processed." });
  }

  const user = db.users.find((u) => u.id === dep.userId);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }

  dep.status = "Approved";
  dep.processedAt = new Date().toISOString();
  user.balance = Number(user.balance || 0) + Number(dep.amount || 0);

  db.congratsNotices.push({
    userId: user.id,
    email: user.email,
    amount: dep.amount,
    message: `Congratulation! Your deposit of ${Number(dep.amount).toFixed(2)} Birr has been approved and added to your balance.`,
    seen: false,
    createdAt: new Date().toISOString()
  });

  writeDb(db);
  return res.json({ ok: true, deposit: dep, user: sanitizeUser(user) });
});

app.post("/api/admin/deposits/:id/reject", requireAdmin, (req, res) => {
  const db = readDb();
  const dep = db.deposits.find((d) => d.id === req.params.id);
  if (!dep) {
    return res.status(404).json({ ok: false, error: "Deposit not found." });
  }
  if (dep.status !== "Pending") {
    return res.status(400).json({ ok: false, error: "Deposit already processed." });
  }

  dep.status = "Rejected";
  dep.reason = String(req.body.reason || "Receipt could not be verified").trim();
  dep.processedAt = new Date().toISOString();

  writeDb(db);
  return res.json({ ok: true, deposit: dep });
});

app.post("/api/admin/withdrawals/:id/sent", requireAdmin, (req, res) => {
  const db = readDb();
  const wdr = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wdr) {
    return res.status(404).json({ ok: false, error: "Withdrawal not found." });
  }
  if (wdr.status !== "Pending") {
    return res.status(400).json({ ok: false, error: "Withdrawal already processed." });
  }

  const user = db.users.find((u) => u.id === wdr.userId);
  if (!user) {
    return res.status(404).json({ ok: false, error: "User not found." });
  }
  if (Number(user.balance || 0) < Number(wdr.amount || 0)) {
    return res.status(400).json({ ok: false, error: "User balance is lower than withdrawal amount." });
  }

  user.balance = Number(user.balance || 0) - Number(wdr.amount || 0);
  wdr.status = "Sent";
  wdr.balanceAfterSent = user.balance;
  wdr.processedAt = new Date().toISOString();

  writeDb(db);
  return res.json({ ok: true, withdrawal: wdr, user: sanitizeUser(user) });
});

app.post("/api/admin/withdrawals/:id/not-sent", requireAdmin, (req, res) => {
  const db = readDb();
  const wdr = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wdr) {
    return res.status(404).json({ ok: false, error: "Withdrawal not found." });
  }
  if (wdr.status !== "Pending") {
    return res.status(400).json({ ok: false, error: "Withdrawal already processed." });
  }

  wdr.status = "Not Sent";
  wdr.reason = String(req.body.reason || "Payout not sent").trim();
  wdr.processedAt = new Date().toISOString();

  writeDb(db);
  return res.json({ ok: true, withdrawal: wdr });
});

app.listen(PORT, () => {
  console.log(`CAPITAL PLUS GAME server running at http://localhost:${PORT}`);
});