const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");

const app = express();

// Use environment variable for port (Render sets this)
const PORT = process.env.PORT || 3000;

// Use environment variable for JWT secret
const JWT_SECRET =
  process.env.JWT_SECRET ||
  "your-super-secret-jwt-key-change-this-in-production";

// Get frontend URL from environment variable (for CORS)
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5173";

// ========== MIDDLEWARE ==========
app.use(helmet());
app.use(
  cors({
    origin: FRONTEND_URL,
    credentials: true,
  }),
);
app.use(morgan("dev"));
app.use(express.json({ limit: "10mb" }));

// ========== DATABASE SETUP ==========
// Use /tmp directory on Render (ephemeral storage)
let db;
const dbPath =
  process.env.NODE_ENV === "production"
    ? "/tmp/whisperbox.db"
    : "whisperbox.db";

try {
  db = new Database(dbPath);
  console.log(`✅ Database connected at: ${dbPath}`);

  // Create tables immediately
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      public_key TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL,
      to_user_id TEXT NOT NULL,
      encrypted_content TEXT NOT NULL,
      original_text TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (from_user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (to_user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_messages_to_user ON messages(to_user_id);
    CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages(created_at);
  `);
  console.log("✅ Tables created/verified");
} catch (error) {
  console.error("❌ Table creation failed:", error);
  process.exit(1);
}

// ========== HELPER FUNCTIONS ==========
const generateUserId = () => {
  return `user_${Date.now()}_${crypto.randomBytes(8).toString("hex")}`;
};

const generateMessageId = () => {
  return `msg_${Date.now()}_${crypto.randomBytes(8).toString("hex")}`;
};

// ========== MIDDLEWARE ==========
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Invalid or expired token." });
    }
    req.user = user;
    next();
  });
}

// ========== ROOT ROUTES ==========
app.get("/", (req, res) => {
  res.json({
    message: "🚀 WhisperBox API is running!",
    version: "1.0.0",
    status: "active",
    endpoints: {
      health: "GET /health",
      auth: {
        register: "POST /api/auth/register",
        login: "POST /api/auth/login",
      },
      users: {
        search: "GET /api/users/search?q=username",
        publicKey: "GET /api/users/:userId/public-key",
      },
      messages: {
        send: "POST /api/messages",
        get: "GET /api/messages",
        conversations: "GET /api/conversations",
      },
    },
  });
});

app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    database: "connected",
  });
});

// ========== AUTH ROUTES ==========
app.post("/api/auth/register", async (req, res) => {
  console.log("📝 Registration request received for:", req.body.username);

  try {
    const { username, password, publicKey } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        error: "Username and password are required",
      });
    }

    if (username.length < 3) {
      return res.status(400).json({
        error: "Username must be at least 3 characters",
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        error: "Password must be at least 6 characters",
      });
    }

    const existingUser = db
      .prepare("SELECT id FROM users WHERE username = ?")
      .get(username);

    if (existingUser) {
      return res.status(409).json({ error: "Username already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = generateUserId();
    let publicKeyString = null;

    if (publicKey) {
      publicKeyString = JSON.stringify(publicKey);
    }

    const insertStmt = db.prepare(`
      INSERT INTO users (id, username, password_hash, public_key)
      VALUES (?, ?, ?, ?)
    `);

    insertStmt.run(userId, username, hashedPassword, publicKeyString);

    console.log("✅ User created successfully:", userId);

    const token = jwt.sign({ id: userId, username: username }, JWT_SECRET, {
      expiresIn: "7d",
    });

    res.status(201).json({
      success: true,
      message: "User created successfully",
      token,
      user: { id: userId, username: username },
    });
  } catch (error) {
    console.error("❌ Registration error:", error);
    res.status(500).json({
      error: "Internal server error",
      message: error.message,
    });
  }
});

app.post("/api/auth/login", async (req, res) => {
  console.log("🔐 Login request for:", req.body.username);

  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: "Username and password required" });
    }

    const user = db
      .prepare("SELECT * FROM users WHERE username = ?")
      .get(username);

    if (!user) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "7d" },
    );

    console.log("✅ Login successful:", username);
    res.json({
      success: true,
      message: "Login successful",
      token,
      user: { id: user.id, username: user.username },
    });
  } catch (error) {
    console.error("❌ Login error:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ========== USER ROUTES ==========
app.get("/api/users/search", authenticateToken, (req, res) => {
  try {
    const { q } = req.query;
    if (!q || q.length < 1) {
      return res
        .status(400)
        .json({ error: "Search query must be at least 1 character" });
    }

    const users = db
      .prepare(
        `
        SELECT id, username FROM users 
        WHERE username LIKE ? AND id != ?
        LIMIT 10
      `,
      )
      .all(`%${q}%`, req.user.id);

    res.json({ users });
  } catch (error) {
    console.error("Error searching users:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/users/:userId/public-key", authenticateToken, (req, res) => {
  try {
    const { userId } = req.params;

    const user = db
      .prepare("SELECT public_key FROM users WHERE id = ?")
      .get(userId);

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    let publicKey = user.public_key;
    if (publicKey && typeof publicKey === "string") {
      try {
        publicKey = JSON.parse(publicKey);
      } catch (e) {
        console.error("Failed to parse public key:", e);
      }
    }

    res.json({ publicKey });
  } catch (error) {
    console.error("Error fetching public key:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ========== MESSAGE ROUTES ==========
app.post("/api/messages", authenticateToken, (req, res) => {
  console.log(
    "📨 Sending message from:",
    req.user.id,
    "to:",
    req.body.toUserId,
  );

  try {
    const { toUserId, encryptedContent, originalText } = req.body;
    const fromUserId = req.user.id;

    if (!toUserId || !encryptedContent) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    const recipient = db
      .prepare("SELECT id, username FROM users WHERE id = ?")
      .get(toUserId);

    if (!recipient) {
      return res.status(404).json({ error: "Recipient not found" });
    }

    const messageId = generateMessageId();

    db.prepare(
      `
      INSERT INTO messages (id, from_user_id, to_user_id, encrypted_content, original_text)
      VALUES (?, ?, ?, ?, ?)
    `,
    ).run(
      messageId,
      fromUserId,
      toUserId,
      encryptedContent,
      originalText || null,
    );

    console.log("✅ Message saved:", messageId);

    const sender = db
      .prepare("SELECT username FROM users WHERE id = ?")
      .get(fromUserId);

    res.status(201).json({
      success: true,
      message: "Message sent successfully",
      messageData: {
        id: messageId,
        from_user_id: fromUserId,
        to_user_id: toUserId,
        from_username: sender.username,
        to_username: recipient.username,
        encrypted_content: encryptedContent,
        original_text: originalText,
        created_at: new Date().toISOString(),
      },
    });
  } catch (error) {
    console.error("Error sending message:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/messages", authenticateToken, (req, res) => {
  try {
    const userId = req.user.id;
    console.log("📥 Fetching messages for user:", userId);

    const messages = db
      .prepare(
        `
        SELECT 
          m.id,
          m.from_user_id,
          m.to_user_id,
          m.encrypted_content,
          m.original_text,
          m.created_at,
          from_user.username as from_username,
          to_user.username as to_username
        FROM messages m
        JOIN users from_user ON m.from_user_id = from_user.id
        JOIN users to_user ON m.to_user_id = to_user.id
        WHERE m.from_user_id = ? OR m.to_user_id = ?
        ORDER BY m.created_at ASC
      `,
      )
      .all(userId, userId);

    console.log(`📨 Found ${messages.length} messages`);
    res.json({ messages });
  } catch (error) {
    console.error("Error fetching messages:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/api/conversations", authenticateToken, (req, res) => {
  try {
    const userId = req.user.id;
    console.log("💬 Fetching conversations for user:", userId);

    const conversations = db
      .prepare(
        `
        SELECT DISTINCT 
          CASE 
            WHEN m.from_user_id = ? THEN m.to_user_id
            ELSE m.from_user_id
          END as user_id,
          u.username,
          (
            SELECT encrypted_content 
            FROM messages m2 
            WHERE (m2.from_user_id = ? AND m2.to_user_id = u.id)
               OR (m2.from_user_id = u.id AND m2.to_user_id = ?)
            ORDER BY m2.created_at DESC 
            LIMIT 1
          ) as last_message,
          (
            SELECT created_at 
            FROM messages m2 
            WHERE (m2.from_user_id = ? AND m2.to_user_id = u.id)
               OR (m2.from_user_id = u.id AND m2.to_user_id = ?)
            ORDER BY m2.created_at DESC 
            LIMIT 1
          ) as last_message_time
        FROM messages m
        JOIN users u ON (u.id = m.from_user_id OR u.id = m.to_user_id)
        WHERE (m.from_user_id = ? OR m.to_user_id = ?) AND u.id != ?
        ORDER BY last_message_time DESC
      `,
      )
      .all(userId, userId, userId, userId, userId, userId, userId, userId);

    console.log(`💬 Found ${conversations.length} conversations`);
    res.json({ conversations });
  } catch (error) {
    console.error("Error fetching conversations:", error);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err);
  res.status(500).json({ error: "Something went wrong!" });
});

// Start server
app.listen(PORT, () => {
  console.log(`\n🚀 Server running on http://localhost:${PORT}`);
  console.log(`📝 API endpoints:`);
  console.log(`   GET    /`);
  console.log(`   GET    /health`);
  console.log(`   POST   /api/auth/register`);
  console.log(`   POST   /api/auth/login`);
  console.log(`   GET    /api/users/:userId/public-key`);
  console.log(`   GET    /api/users/search`);
  console.log(`   POST   /api/messages`);
  console.log(`   GET    /api/messages`);
  console.log(`   GET    /api/conversations`);
  console.log(`\n✅ Ready to accept connections\n`);
  console.log(`🔗 CORS enabled for: ${FRONTEND_URL}`);
});
