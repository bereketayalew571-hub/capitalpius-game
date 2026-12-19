const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || "";

const ROOT_DIR = __dirname;
const DATA_FILE = path.join(ROOT_DIR, "data.json");

// In-memory session store: token -> { userId, createdAt, expiresAt }
const sessions = new Map();
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

// Simple mutex to prevent concurrent read-modify-write races
let writeQueue = Promise.resolve();
function runSerialized(fn) {
  const next = writeQueue.then(fn, fn);
  writeQueue = next.catch(() => {});
  return next;
}

app.use(express.json({ limit: "15mb" }));
app.use(express.urlencoded({ extended: true, limit: "15mb" }));

function createDefaultState() {
  return {
    users: [],
    currentUserId: null,
    rememberedCreds: null,
    deposits: [],
    withdrawals: [],
    lastNotice: ""
  };
}

function readData() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      const initial = createDefaultState();
      writeDataSync(initial);
      return initial;
    }
    const raw = fs.readFileSync(DATA_FILE, "utf8");
    if (!raw || !raw.trim()) {
      return createDefaultState();
    }
    const parsed = JSON.parse(raw);
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      currentUserId: parsed.currentUserId || null,
      rememberedCreds: parsed.rememberedCreds || null,
      deposits: Array.isArray(parsed.deposits) ? parsed.deposits : [],
      withdrawals: Array.isArray(parsed.withdrawals) ? parsed.withdrawals : [],
      lastNotice: typeof parsed.lastNotice === "string" ? parsed.lastNotice : ""
    };
  } catch (err) {
    console.error("Error reading data.json:", err.message);
    return createDefaultState();
  }
}

function writeDataSync(stateObj) {
  const clean = {
    users: Array.isArray(stateObj.users) ? stateObj.users : [],
    currentUserId: null, // Never persist a shared global active user
    rememberedCreds: null, // Never share remembered credentials across devices
    deposits: Array.isArray(stateObj.deposits) ? stateObj.deposits : [],
    withdrawals: Array.isArray(stateObj.withdrawals) ? stateObj.withdrawals : [],
    lastNotice: typeof stateObj.lastNotice === "string" ? stateObj.lastNotice : ""
  };
  const tmpFile = `${DATA_FILE}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(clean, null, 2), "utf8");
  fs.renameSync(tmpFile, DATA_FILE);
  return clean;
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const now = Date.now();
  sessions.set(token, {
    userId,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS
  });
  return token;
}

function extractToken(req) {
  const authHeader = String(req.headers.authorization || "");
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  const headerToken = req.headers["x-session-token"];
  if (typeof headerToken === "string" && headerToken.trim()) {
    return headerToken.trim();
  }
  if (req.body && typeof req.body.sessionToken === "string" && req.body.sessionToken.trim()) {
    return req.body.sessionToken.trim();
  }
  return "";
}

function getSessionUser(req, data) {
  const token = extractToken(req);
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return null;
  }
  const user = data.users.find((u) => u.id === session.userId) || null;
  if (!user) {
    sessions.delete(token);
    return null;
  }
  return { token, session, user };
}

function requireAdminIfConfigured(req, res, next) {
  if (!ADMIN_SECRET) {
    return next();
  }
  const provided =
    String(req.headers["x-admin-secret"] || "") ||
    String(req.headers.authorization || "").replace(/^bearer\s+/i, "").trim();
  if (provided !== ADMIN_SECRET) {
    return res.status(401).json({ ok: false, error: "Unauthorized admin access." });
  }
  return next();
}

function findUserIndex(users, userId, email) {
  if (userId) {
    const byId = users.findIndex((u) => u.id === userId);
    if (byId !== -1) return byId;
  }
  const cleanEmail = String(email || "").trim().toLowerCase();
  if (cleanEmail) {
    const byEmail = users.findIndex(
      (u) => String(u.email || "").trim().toLowerCase() === cleanEmail
    );
    if (byEmail !== -1) return byEmail;
  }
  return -1;
}

function preserveApprovedBalances(existingUsers, incomingUsers) {
  if (!Array.isArray(incomingUsers)) return existingUsers;
  return existingUsers.map((existing) => {
    const idx = findUserIndex(incomingUsers, existing.id, existing.email);
    if (idx === -1) return existing;
    const inc = incomingUsers[idx];
    const existingBal = Number(existing.balance) || 0;
    const incomingBal = Number(inc && inc.balance);
    return {
      ...existing,
      name: (inc && inc.name) || existing.name,
      id: existing.id,
      balance: Number.isFinite(incomingBal) ? Math.max(existingBal, incomingBal) : existingBal
    };
  });
}

function applyDepositDecision(data, id, decision) {
  if (decision !== "approve" && decision !== "reject") {
    return { status: 400, body: { ok: false, error: "Decision must be approve or reject." } };
  }

  const dep = data.deposits.find((d) => d.id === id);
  if (!dep) {
    return { status: 404, body: { ok: false, error: "Deposit request not found." } };
  }
  if (dep.status !== "pending") {
    return { status: 400, body: { ok: false, error: "Deposit request already processed." } };
  }

  if (decision === "approve") {
    const uIdx = findUserIndex(data.users, dep.userId, dep.userEmail);
    if (uIdx === -1) {
      return { status: 404, body: { ok: false, error: "User for deposit not found." } };
    }
    const prev = Number(data.users[uIdx].balance) || 0;
    const amt = Number(dep.amount) || 0;
    data.users[uIdx].balance = Number((prev + amt).toFixed(2));
    dep.userId = data.users[uIdx].id;
    dep.status = "approved";
    data.lastNotice = `Deposit of ${amt.toFixed(2)} Birr approved and added to balance.`;
    console.log("APPROVE DEBUG:", {
      depId: dep.id,
      userId: dep.userId,
      uIdx,
      prev,
      amt,
      newBal: data.users[uIdx].balance,
      file: DATA_FILE
    });
  } else {
    dep.status = "rejected";
    data.lastNotice = `Deposit request of ${Number(dep.amount).toFixed(2)} Birr was rejected.`;
  }

  const saved = writeDataSync(data);
  return { status: 200, body: { ok: true, deposit: dep, data: saved } };
}

function applyWithdrawalDecision(data, id, decision) {
  if (decision !== "approve" && decision !== "reject") {
    return { status: 400, body: { ok: false, error: "Decision must be approve or reject." } };
  }

  const wit = data.withdrawals.find((w) => w.id === id);
  if (!wit) {
    return { status: 404, body: { ok: false, error: "Withdrawal request not found." } };
  }
  if (wit.status !== "pending") {
    return { status: 400, body: { ok: false, error: "Withdrawal request already processed." } };
  }

  if (decision === "approve") {
    const uIdx = findUserIndex(data.users, wit.userId, wit.userEmail);
    const currentBal = uIdx !== -1 ? Number(data.users[uIdx].balance) || 0 : 0;
    const witAmt = Number(wit.amount) || 0;

    if (uIdx === -1 || currentBal < witAmt) {
      return {
        status: 400,
        body: {
          ok: false,
          error: `Insufficient balance (${currentBal.toFixed(2)} Birr available).`
        }
      };
    }

    data.users[uIdx].balance = Number((currentBal - witAmt).toFixed(2));
    wit.userId = data.users[uIdx].id;
    wit.status = "approved";
    data.lastNotice = `Withdrawal of ${witAmt.toFixed(2)} Birr to ${wit.telebirrPhone} approved and deducted.`;
  } else {
    wit.status = "rejected";
    data.lastNotice = `Withdrawal request of ${Number(wit.amount).toFixed(2)} Birr was rejected.`;
  }

  const saved = writeDataSync(data);
  return { status: 200, body: { ok: true, withdrawal: wit, data: saved } };
}

// Health check
app.get("/api/health", (req, res) => {
  res.json({ ok: true, time: new Date().toISOString() });
});

// Session check for frontend "Continue" button
app.get("/api/session", (req, res) => {
  const data = readData();
  const auth = getSessionUser(req, data);
  if (!auth) {
    return res.status(401).json({ ok: false, authenticated: false, user: null });
  }
  return res.json({
    ok: true,
    authenticated: true,
    user: auth.user,
    deposits: data.deposits.filter((d) => d.userId === auth.user.id),
    withdrawals: data.withdrawals.filter((w) => w.userId === auth.user.id)
  });
});

// Logout / clear session token
app.post("/api/auth/logout", (req, res) => {
  const token = extractToken(req);
  if (token) {
    sessions.delete(token);
  }
  res.json({ ok: true });
});

// Get state (isolated if session token is provided)
app.get("/api/state", (req, res) => {
  const data = readData();
  const auth = getSessionUser(req, data);

  if (auth) {
    return res.json({
      ok: true,
      authenticated: true,
      user: auth.user,
      data: {
        ...data,
        currentUserId: auth.user.id,
        rememberedCreds: null,
        users: [auth.user],
        deposits: data.deposits.filter((d) => d.userId === auth.user.id),
        withdrawals: data.withdrawals.filter((w) => w.userId === auth.user.id)
      }
    });
  }

  // Unauthenticated request: do NOT expose global currentUserId or rememberedCreds
  return res.json({
    ok: true,
    authenticated: false,
    user: null,
    data: {
      users: [],
      currentUserId: null,
      rememberedCreds: null,
      deposits: [],
      withdrawals: [],
      lastNotice: data.lastNotice
    }
  });
});

// Protect approved balances from stale PUT /api/state overwrites
app.put("/api/state", (req, res) => {
  runSerialized(() => {
    const incoming = req.body && req.body.data ? req.body.data : req.body;
    if (!incoming || typeof incoming !== "object") {
      return res.status(400).json({ ok: false, error: "Invalid state payload." });
    }
    const current = readData();
    const auth = getSessionUser(req, current);

    const incomingDeposits = Array.isArray(incoming.deposits) ? incoming.deposits : current.deposits;
    const incomingWithdrawals = Array.isArray(incoming.withdrawals)
      ? incoming.withdrawals
      : current.withdrawals;

    const merged = {
      ...current,
      users: Array.isArray(incoming.users)
        ? preserveApprovedBalances(current.users, incoming.users)
        : current.users,
      deposits: current.deposits.length > incomingDeposits.length ? current.deposits : incomingDeposits,
      withdrawals:
        current.withdrawals.length > incomingWithdrawals.length
          ? current.withdrawals
          : incomingWithdrawals,
      lastNotice: typeof incoming.lastNotice === "string" ? incoming.lastNotice : current.lastNotice
    };

    const saved = writeDataSync(merged);
    const activeUser = auth ? saved.users.find((u) => u.id === auth.user.id) || null : null;

    res.json({
      ok: true,
      user: activeUser,
      data: activeUser
        ? {
            ...saved,
            currentUserId: activeUser.id,
            users: [activeUser],
            deposits: saved.deposits.filter((d) => d.userId === activeUser.id),
            withdrawals: saved.withdrawals.filter((w) => w.userId === activeUser.id)
          }
        : {
            users: [],
            currentUserId: null,
            rememberedCreds: null,
            deposits: [],
            withdrawals: [],
            lastNotice: saved.lastNotice
          }
    });
  });
});

// Register or login user and issue an isolated session token
app.post("/api/users/auth", (req, res) => {
  runSerialized(() => {
    const { name, email, id } = req.body || {};
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanName = String(name || "").trim() || (cleanEmail ? cleanEmail.split("@")[0] : "Player");

    if (!cleanEmail && !id) {
      return res.status(400).json({ ok: false, error: "Email or user id is required." });
    }

    const data = readData();
    const uIdx = findUserIndex(data.users, id, cleanEmail);
    let user = uIdx !== -1 ? data.users[uIdx] : null;

    if (!user) {
      user = {
        id: "usr_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7),
        name: cleanName,
        email: cleanEmail || `${cleanName.toLowerCase().replace(/\s+/g, ".")}@local.app`,
        balance: 0,
        createdAt: new Date().toLocaleString()
      };
      data.users.push(user);
    } else if (cleanName && req.body && req.body.name) {
      user.name = cleanName;
    }

    const saved = writeDataSync(data);
    const savedUser = saved.users.find((u) => u.id === user.id) || user;
    const sessionToken = createSession(savedUser.id);

    res.json({
      ok: true,
      sessionToken,
      user: savedUser,
      data: {
        ...saved,
        currentUserId: savedUser.id,
        users: [savedUser],
        deposits: saved.deposits.filter((d) => d.userId === savedUser.id),
        withdrawals: saved.withdrawals.filter((w) => w.userId === savedUser.id)
      }
    });
  });
});

// Sync balance strictly for the authenticated user (never falls back to last user)
app.post("/api/balance/sync", (req, res) => {
  runSerialized(() => {
    const { userId, email, balance, force } = req.body || {};
    const numBal = Number(balance);
    if (!Number.isFinite(numBal) || numBal < 0) {
      return res.status(400).json({ ok: false, error: "Valid non-negative balance required." });
    }

    const data = readData();
    const auth = getSessionUser(req, data);
    const cleanEmail = String(email || "").trim().toLowerCase();

    let uIdx = -1;
    if (auth) {
      uIdx = data.users.findIndex((u) => u.id === auth.user.id);
    } else {
      uIdx = findUserIndex(data.users, userId, cleanEmail);
    }

    if (uIdx === -1) {
      return res.status(401).json({ ok: false, error: "Valid user session is required to sync balance." });
    }

    const currentBal = Number(data.users[uIdx].balance) || 0;
    const nextBal = force === true ? Math.max(currentBal, numBal) : Math.max(currentBal, numBal);
    data.users[uIdx].balance = Number(nextBal.toFixed(2));

    const saved = writeDataSync(data);
    const updatedUser = saved.users[uIdx];

    res.json({
      ok: true,
      user: updatedUser,
      data: {
        ...saved,
        currentUserId: updatedUser.id,
        users: [updatedUser],
        deposits: saved.deposits.filter((d) => d.userId === updatedUser.id),
        withdrawals: saved.withdrawals.filter((w) => w.userId === updatedUser.id)
      }
    });
  });
});

// Submit deposit request
app.post("/api/deposits", (req, res) => {
  runSerialized(() => {
    const { userId, userName, userEmail, amount, receiptDataUrl, receiptName } = req.body || {};
    const numAmount = Number(amount);
    if (!Number.isFinite(numAmount) || numAmount <= 0) {
      return res.status(400).json({ ok: false, error: "Deposit amount must be greater than 0." });
    }

    const data = readData();
    const auth = getSessionUser(req, data);
    const uIdx = auth
      ? data.users.findIndex((u) => u.id === auth.user.id)
      : findUserIndex(data.users, userId, userEmail);
    const matchedUser = uIdx !== -1 ? data.users[uIdx] : null;

    const depositItem = {
      id: "dep_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7),
      userId: matchedUser ? matchedUser.id : userId || "guest",
      userName: (matchedUser && matchedUser.name) || userName || "Player",
      userEmail: (matchedUser && matchedUser.email) || userEmail || "—",
      amount: Number(numAmount.toFixed(2)),
      receiptDataUrl: receiptDataUrl || "",
      receiptName: receiptName || "",
      status: "pending",
      createdAt: new Date().toLocaleString()
    };

    data.deposits.push(depositItem);
    const saved = writeDataSync(data);
    res.status(201).json({ ok: true, deposit: depositItem, data: saved });
  });
});

// Submit withdrawal request
app.post("/api/withdrawals", (req, res) => {
  runSerialized(() => {
    const { userId, userName, userEmail, amount, telebirrPhone } = req.body || {};
    const numAmount = Number(amount);
    const phone = String(telebirrPhone || "").trim();

    if (!Number.isFinite(numAmount) || numAmount <= 0) {
      return res.status(400).json({ ok: false, error: "Withdrawal amount must be greater than 0." });
    }
    if (!phone) {
      return res.status(400).json({ ok: false, error: "Telebirr phone number is required." });
    }

    const data = readData();
    const auth = getSessionUser(req, data);
    const uIdx = auth
      ? data.users.findIndex((u) => u.id === auth.user.id)
      : findUserIndex(data.users, userId, userEmail);
    const matchedUser = uIdx !== -1 ? data.users[uIdx] : null;

    const currentBalance = matchedUser ? Math.max(0, Number(matchedUser.balance) || 0) : 0;

    const withdrawalItem = {
      id: "wit_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7),
      userId: matchedUser ? matchedUser.id : userId || "guest",
      userName: (matchedUser && matchedUser.name) || userName || "Player",
      userEmail: (matchedUser && matchedUser.email) || userEmail || "—",
      amount: Number(numAmount.toFixed(2)),
      telebirrPhone: phone,
      accountBalance: currentBalance,
      status: "pending",
      createdAt: new Date().toLocaleString()
    };

    data.withdrawals.push(withdrawalItem);
    const saved = writeDataSync(data);
    res.status(201).json({ ok: true, withdrawal: withdrawalItem, data: saved });
  });
});

// Admin full state (for admin.html)
app.get("/api/admin/state", requireAdminIfConfigured, (req, res) => {
  const data = readData();
  res.json({ ok: true, data });
});

// Admin approve or reject deposit (body: { id, decision })
app.post("/api/admin/deposit-decision", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const { id, decision } = req.body || {};
    const data = readData();
    const result = applyDepositDecision(data, id, decision);
    return res.status(result.status).json(result.body);
  });
});

// Admin approve or reject deposit (param: :id)
app.post("/api/admin/deposits/:id/decision", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const { id } = req.params;
    const { decision } = req.body || {};
    const data = readData();
    const result = applyDepositDecision(data, id, decision);
    return res.status(result.status).json(result.body);
  });
});

// Admin approve or reject withdrawal (body: { id, decision })
app.post("/api/admin/withdrawal-decision", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const { id, decision } = req.body || {};
    const data = readData();
    const result = applyWithdrawalDecision(data, id, decision);
    return res.status(result.status).json(result.body);
  });
});

// Admin approve or reject withdrawal (param: :id)
app.post("/api/admin/withdrawals/:id/decision", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const { id } = req.params;
    const { decision } = req.body || {};
    const data = readData();
    const result = applyWithdrawalDecision(data, id, decision);
    return res.status(result.status).json(result.body);
  });
});

// Admin clear registered players
app.post("/api/admin/clear-players", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const data = readData();
    data.users = [];
    data.currentUserId = null;
    data.rememberedCreds = null;
    sessions.clear();
    const saved = writeDataSync(data);
    res.json({ ok: true, data: saved });
  });
});

// Admin clear approved/rejected deposit history
app.post("/api/admin/clear-deposit-history", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const data = readData();
    if (req.body && Array.isArray(req.body.deposits)) {
      data.deposits = req.body.deposits;
    } else {
      data.deposits = data.deposits.filter((d) => (d.status || "pending") === "pending");
    }
    const saved = writeDataSync(data);
    res.json({ ok: true, data: saved });
  });
});

// Admin clear approved/rejected withdrawal history
app.post("/api/admin/clear-withdrawal-history", requireAdminIfConfigured, (req, res) => {
  runSerialized(() => {
    const data = readData();
    if (req.body && Array.isArray(req.body.withdrawals)) {
      data.withdrawals = req.body.withdrawals;
    } else {
      data.withdrawals = data.withdrawals.filter((w) => (w.status || "pending") === "pending");
    }
    const saved = writeDataSync(data);
    res.json({ ok: true, data: saved });
  });
});

// Serve static frontend files (HTML, CSS, JS, assets)
app.use(express.static(ROOT_DIR));

// Default route -> index.html
app.get("/", (req, res) => {
  res.sendFile(path.join(ROOT_DIR, "index.html"));
});

app.listen(PORT, () => {
  readData();
  console.log(`Sky Surge 3D Server running at http://localhost:${PORT}`);
});