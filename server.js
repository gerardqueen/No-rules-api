// ─────────────────────────────────────────────────────────────────────────────
// NO RULES NUTRITION — Backend Server
const https = require("https");
// Auth + Athletes + Macro Plans + Profiles + Weights + Meal Plans + Moods
// v3: fixes 404s by including all endpoints and fixes 403 by allowing self regardless of role
//     coach access allowed for any user with coach_id = coach and role != 'coach'
// ─────────────────────────────────────────────────────────────────────────────
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { pool } = require("./db");

// ─────────────────────────────────────────────────────────────────────────────
// PUSH NOTIFICATIONS (Firebase Admin)
// Reads the service-account key from FIREBASE_SERVICE_ACCOUNT_B64 (base64, the
// mangle-proof way to store JSON in an env var) or FIREBASE_SERVICE_ACCOUNT
// (raw JSON). If neither is set the server still boots and push is a no-op.
// ─────────────────────────────────────────────────────────────────────────────
let fcmMessaging = null;
try {
  let raw = process.env.FIREBASE_SERVICE_ACCOUNT || "";
  const b64 = process.env.FIREBASE_SERVICE_ACCOUNT_B64;
  if (b64) raw = Buffer.from(b64, "base64").toString("utf8");

  if (raw) {
    const admin = require("firebase-admin");
    const serviceAccount = JSON.parse(raw);
    // Restore real newlines if the private key was stored with literal "\n".
    if (serviceAccount.private_key && serviceAccount.private_key.includes("\\n")) {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
    }
    if (!admin.apps.length) {
      admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
    }
    fcmMessaging = admin.messaging();
    console.log("Push notifications enabled.");
  } else {
    console.log("No Firebase service account set — push notifications disabled.");
  }
} catch (e) {
  console.error("Firebase Admin init failed — push disabled:", e.message);
  fcmMessaging = null;
}

// Send a push to every device registered to a user. Looks up the user's tokens,
// sends, and prunes any tokens Firebase reports as permanently invalid (e.g. the
// app was uninstalled). Safe to call even when push is disabled; never throws.
async function sendPushToUser(userId, title, body, data = {}) {
  try {
    if (!fcmMessaging) return;
    const { rows } = await pool.query(
      "SELECT token FROM device_tokens WHERE user_id = $1",
      [userId]
    );
    const tokens = rows.map((r) => r.token).filter(Boolean);
    if (tokens.length === 0) return;

    // FCM requires string values in the data payload.
    const dataStr = {};
    for (const k of Object.keys(data)) dataStr[k] = String(data[k]);

    const resp = await fcmMessaging.sendEachForMulticast({
      notification: { title, body },
      data: dataStr,
      tokens,
      apns: { payload: { aps: { sound: "default", badge: 1 } } },
    });

    if (resp.failureCount > 0) {
      const dead = [];
      resp.responses.forEach((r, i) => {
        if (!r.success) {
          const code = r.error?.code || "";
          if (
            code === "messaging/registration-token-not-registered" ||
            code === "messaging/invalid-registration-token" ||
            code === "messaging/invalid-argument"
          ) dead.push(tokens[i]);
        }
      });
      if (dead.length > 0) {
        await pool.query("DELETE FROM device_tokens WHERE token = ANY($1)", [dead]);
      }
    }
  } catch (e) {
    // Non-fatal: a push failure must never break the request that triggered it.
    console.error("sendPushToUser error:", e.message);
  }
}

// Send the same push to many users (e.g. a coach broadcast). Fire-and-forget.
async function sendPushToUsers(userIds, title, body, data = {}) {
  for (const id of userIds) {
    await sendPushToUser(id, title, body, data);
  }
}

const app = express();
const PORT = process.env.PORT || 3001;
// Railway sits in front of the app, so req.ip comes from X-Forwarded-For (one hop).
app.set("trust proxy", 1);

// ─────────────────────────────────────────────────────────────────────────────
// SIGN-IN LIMITS — stop password guessing and sign-up spam. Kept in memory:
// a restart clears them, which is fine for this purpose.
// ─────────────────────────────────────────────────────────────────────────────
const limitBuckets = new Map();
function hit(key, max, windowMs) {
  const now = Date.now();
  if (limitBuckets.size > 20000) for (const [k, v] of limitBuckets) if (now > v.until) limitBuckets.delete(k);
  let b = limitBuckets.get(key);
  if (!b || now > b.until) { b = { n: 0, until: now + windowMs }; limitBuckets.set(key, b); }
  b.n++;
  return b.n > max ? Math.ceil((b.until - now) / 60000) : 0;
}
function limit(name, max, windowMs, byEmail = false) {
  return (req, res, next) => {
    const email = byEmail ? String(req.body?.email || "").toLowerCase().trim() : "";
    const waitIp = hit(`${name}:ip:${req.ip}`, byEmail ? max * 5 : max, windowMs);
    const waitEmail = email ? hit(`${name}:email:${email}`, max, windowMs) : 0;
    const wait = Math.max(waitIp, waitEmail);
    if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait} minute${wait === 1 ? "" : "s"}.` });
    next();
  };
}
const clearLimit = (name, req) => {
  const email = String(req.body?.email || "").toLowerCase().trim();
  limitBuckets.delete(`${name}:email:${email}`);
};

// ─────────────────────────────────────────────────────────────────────────────
// EMAIL (Gmail SMTP via nodemailer)
// Requires GMAIL_USER + GMAIL_APP_PASSWORD env vars (Google App Password, not
// the normal account password). If unset the server boots fine and email is a
// no-op — sendEmail returns { ok:false, reason:"disabled" }.
// ─────────────────────────────────────────────────────────────────────────────
let mailer = null;
try {
  if (process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
    const nodemailer = require("nodemailer");
    mailer = nodemailer.createTransport({
      service: "gmail",
      auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD },
    });
    console.log("Email enabled (Gmail).");
  } else {
    console.log("GMAIL_USER / GMAIL_APP_PASSWORD not set — email disabled.");
  }
} catch (e) {
  console.error("Mailer init failed — email disabled:", e.message);
  mailer = null;
}

async function sendEmail(to, subject, html, extra = {}) {
  if (!mailer) return { ok: false, reason: "disabled" };
  try {
    await mailer.sendMail({ from: `No Rule Nutrition <${process.env.GMAIL_USER}>`, to, subject, html, ...extra });
    return { ok: true };
  } catch (e) {
    console.error("sendEmail error:", e.message);
    return { ok: false, reason: e.message };
  }
}

// Build an iCalendar invite for a coach check-in. Sent via nodemailer's
// icalEvent so Gmail/Outlook render a proper "Add to calendar" invite.
function buildCheckinIcs({ id, title, date, time, notes, linkUrl, organizerName, rrule }) {
  const dt = String(date).replace(/-/g, "");
  let dtStart, dtEnd, allDay = false;
  if (time) {
    const hhmm = String(time).replace(":", "").slice(0, 4).padEnd(4, "0");
    let h = parseInt(hhmm.slice(0, 2), 10);
    let m = parseInt(hhmm.slice(2, 4), 10) + 30; // default 30-min slot
    if (m >= 60) { m -= 60; h = (h + 1) % 24; }
    dtStart = `${dt}T${hhmm}00`;
    dtEnd = `${dt}T${String(h).padStart(2, "0")}${String(m).padStart(2, "0")}00`;
  } else {
    allDay = true;
    dtStart = dt;
    dtEnd = dt;
  }
  const esc = (x) => String(x || "").replace(/([,;\\])/g, "\\$1").replace(/\r?\n/g, "\\n");
  const desc = [notes, linkUrl ? `Join: ${linkUrl}` : ""].filter(Boolean).join("\n\n");
  return [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//No Rule Nutrition//Check-in//EN",
    "METHOD:REQUEST",
    "BEGIN:VEVENT",
    `UID:nrn-checkin-${id}@norulenutrition.uk`,
    `DTSTAMP:${new Date().toISOString().replace(/[-:]/g, "").slice(0, 15)}Z`,
    allDay ? `DTSTART;VALUE=DATE:${dtStart}` : `DTSTART:${dtStart}`,
    allDay ? `DTEND;VALUE=DATE:${dtEnd}` : `DTEND:${dtEnd}`,
    rrule ? `RRULE:${rrule}` : "",
    `SUMMARY:${esc(title || "Coach check-in")}`,
    desc ? `DESCRIPTION:${esc(desc)}` : "",
    linkUrl ? `LOCATION:${esc(linkUrl)}` : "",
    `ORGANIZER;CN=${esc(organizerName || "No Rule Nutrition")}:mailto:${process.env.GMAIL_USER || "noreply@norulenutrition.uk"}`,
    "STATUS:CONFIRMED",
    "END:VEVENT",
    "END:VCALENDAR",
  ].filter(Boolean).join("\r\n");
}

// Light throttle for chat-message emails so busy threads don't flood inboxes:
// at most one email per sender->recipient pair every 15 minutes. In-memory is
// fine — worst case after a redeploy is one extra email.
const _lastMsgEmail = new Map();
function shouldEmailMessage(fromId, toId) {
  const key = `${fromId}>${toId}`;
  const now = Date.now();
  const last = _lastMsgEmail.get(key) || 0;
  if (now - last < 15 * 60 * 1000) return false;
  _lastMsgEmail.set(key, now);
  return true;
}

// Generate a readable-but-secure temporary password, e.g. "Kite7-Mango3-42".
function generatePassword() {
  const words = ["Kite","Mango","Tiger","River","Stone","Cedar","Falcon","Ember","Nova","Atlas","Orbit","Maple","Coral","Summit","Blaze","Frost"];
  const w = () => words[Math.floor(Math.random() * words.length)] + Math.floor(Math.random() * 10);
  return `${w()}-${w()}-${Math.floor(10 + Math.random() * 90)}`;
}


app.use(express.json());

app.use(
  cors({
    origin: [
      "https://gerardqueen.github.io",
      "https://norulenutrition.uk",
      "https://www.norulenutrition.uk",
      "http://localhost:5173",
      "http://localhost:3000",
      "capacitor://localhost",
      "http://localhost",
    ],
    credentials: true,
  })
);

function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Not logged in" });
  }
  try {
    const token = header.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded; // { id, email, role, name }
    return next();
  } catch (e) {
    return res.status(401).json({ error: "Session expired — please log in again" });
  }
}

function requireCoach(req, res, next) {
  if (req.user?.role !== "coach" && req.user?.role !== "admin") {
    return res.status(403).json({ error: "Coach access required" });
  }
  return next();
}

async function requireAdmin(req, res, next) {
  // Check JWT role first; fall back to DB for freshness after role migrations
  if (req.user?.role === "admin") return next();
  try {
    const r = await pool.query("SELECT role FROM users WHERE id = $1", [req.user?.id]);
    if (r.rows[0]?.role === "admin") return next();
  } catch {}
  return res.status(403).json({ error: "Admin access required" });
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH
// ─────────────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────────────
// SELF-SIGNUP — anyone can create an account and use the app without a coach.
//
// A self-serve account has coach_id = NULL. The app runs in "solo" mode for
// those users: food diary, scanner, wellbeing and the community food database
// all work; coach-dependent features (macro plan, check-ins, programming,
// coach messaging) stay hidden until a coach adds them to a roster.
//
// marketingOptIn comes from the tick box on the signup form. Nothing is sent
// to a user who didn't tick it; coaches can list opted-in users via
// GET /users/directory?optedIn=1.
// ─────────────────────────────────────────────────────────────────────────────
const SIGNUP_OPEN = String(process.env.SIGNUP_OPEN || "true").toLowerCase() !== "false";

function issueToken(user) {
  const isStaff = user.role === "coach" || user.role === "admin";
  const days = isStaff
    ? Math.max(1, Math.min(90, Number(process.env.SESSION_DAYS_STAFF) || 7))
    : Math.max(1, Math.min(180, Number(process.env.SESSION_DAYS) || 30));
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role, name: user.name },
    process.env.JWT_SECRET,
    { expiresIn: `${days}d` }
  );
}

app.post("/auth/register", limit("register", 10, 60 * 60 * 1000), async (req, res) => {
  try {
    if (!SIGNUP_OPEN) {
      return res.status(403).json({ error: "New accounts are closed right now. Contact your coach for an invite." });
    }
    const name = String(req.body?.name || "").trim();
    const email = String(req.body?.email || "").toLowerCase().trim();
    const password = String(req.body?.password || "");
    const marketingOptIn = req.body?.marketingOptIn === true || req.body?.marketingOptIn === "true";
    // What they're here for. Defaults to nutrition only, which is what the app
    // does out of the box; a coach can change it once they take them on.
    const wantsProgramming = req.body?.wantsProgramming === true || req.body?.wantsProgramming === "true";
    let wantsNutrition = req.body?.wantsNutrition === undefined
      ? true
      : (req.body.wantsNutrition === true || req.body.wantsNutrition === "true");
    if (!wantsNutrition && !wantsProgramming) wantsNutrition = true;  // never a blank account

    if (!name || name.length < 2) return res.status(400).json({ error: "Please enter your name." });
    if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: "Please enter a valid email address." });
    if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });

    const existing = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    if (existing.rows.length) {
      return res.status(409).json({ error: "An account already exists with that email. Try signing in, or use 'Forgot password?'." });
    }

    const hash = await bcrypt.hash(password, 10);
    const ins = await pool.query(
      `INSERT INTO users (email, password_hash, name, role, coach_id, active, marketing_opt_in,
                          signup_source, nutrition_enabled, programming_enabled, created_at)
       VALUES ($1, $2, $3, 'athlete', NULL, TRUE, $4, 'self', $5, $6, NOW())
       RETURNING id, email, name, role, sport, mfp_username, coach_id, avatar_url,
                 marketing_opt_in, nutrition_enabled, programming_enabled`,
      [email, hash, name.slice(0, 120), marketingOptIn, wantsNutrition, wantsProgramming]
    );
    const user = ins.rows[0];
    const token = issueToken(user);

    // Welcome email (fire-and-forget — signup must not fail if SMTP is down).
    if (mailer) {
      sendEmail(
        email,
        "Welcome to No Rule Nutrition",
        `<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px">
           <h2 style="margin:0 0 12px">Welcome, ${name.replace(/[<>]/g, "")}.</h2>
           <p style="margin:0 0 12px;line-height:1.6">Your No Rule Nutrition account is live. You can start logging food straight away — scan a barcode, search the database, or add your own foods.</p>
           <p style="margin:0 0 12px;line-height:1.6">Working with a coach? Ask them to add your email (<b>${email}</b>) to their roster and your plan, check-ins and programming will appear automatically.</p>
           <p style="margin:0;color:#888;font-size:12px">You're receiving this because you created an account. ${marketingOptIn ? "You opted in to tips and updates — you can opt out any time from your profile." : ""}</p>
         </div>`
      ).catch(() => {});
    }

    return res.status(201).json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        sport: user.sport,
        mfpUsername: user.mfp_username,
        coachId: user.coach_id,
        avatarUrl: user.avatar_url,
        marketingOptIn: user.marketing_opt_in === true,
        nutritionEnabled: user.nutrition_enabled !== false,
        programmingEnabled: user.programming_enabled === true,
      },
    });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ error: "Could not create your account — try again shortly." });
  }
});

// Whether the app should show a "Create account" button. Public on purpose.
app.get("/auth/signup-open", (_req, res) => res.json({ open: SIGNUP_OPEN }));

// Change your own marketing preference (the tick box, after signup).
app.put("/me/marketing", requireAuth, async (req, res) => {
  try {
    const optIn = req.body?.marketingOptIn === true || req.body?.marketingOptIn === "true";
    await pool.query(`UPDATE users SET marketing_opt_in = $1 WHERE id = $2`, [optIn, req.user.id]);
    return res.json({ ok: true, marketingOptIn: optIn });
  } catch (err) {
    console.error("Marketing pref error:", err);
    return res.status(500).json({ error: "Could not save that preference" });
  }
});

app.post("/auth/login", limit("login", 10, 15 * 60 * 1000, true), async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    const result = await pool.query("SELECT * FROM users WHERE email = $1", [
      String(email).toLowerCase().trim(),
    ]);

    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: "Incorrect email or password" });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: "Incorrect email or password" });

    if (user.active === false) {
      return res.status(403).json({ error: "This account is paused. Contact your coach to reactivate it." });
    }

    // Session length. Athletes on a phone shouldn't be signed out daily, so
    // the default is 30 days; coaches/admins get a shorter window because the
    // CMS is often on shared or desktop machines. Override with SESSION_DAYS
    // (athletes) / SESSION_DAYS_STAFF without a code change. (issueToken)
    clearLimit("login", req);
    const token = issueToken(user);

    return res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        sport: user.sport,
        mfpUsername: user.mfp_username,
        coachId: user.coach_id,
        avatarUrl: user.avatar_url,
        marketingOptIn: user.marketing_opt_in === true,
        nutritionEnabled: user.nutrition_enabled !== false,
        programmingEnabled: user.programming_enabled === true,
      },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: "Something went wrong — try again" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// PASSWORD RESET (self-serve) — emails a 6-digit code, valid for 15 minutes.
// ─────────────────────────────────────────────────────────────────────────────
app.post("/auth/forgot-password", limit("forgot", 5, 60 * 60 * 1000, true), async (req, res) => {
  try {
    const email = String(req.body?.email || "").toLowerCase().trim();
    // Always respond generically so the endpoint can't be used to test which
    // emails have accounts.
    const generic = { ok: true, message: "If that email has an account, a reset code has been sent." };
    if (!email || !/^\S+@\S+\.\S+$/.test(email)) return res.json(generic);
    if (!mailer) return res.status(503).json({ error: "Password reset by email isn't available right now. Please contact your coach to reset your login." });

    const u = await pool.query("SELECT id, name FROM users WHERE email = $1", [email]);
    const user = u.rows[0];
    if (!user) return res.json(generic);

    // Light rate limit: one code per 60 seconds per account.
    const recent = await pool.query(
      "SELECT 1 FROM password_resets WHERE user_id = $1 AND created_at > NOW() - INTERVAL '60 seconds'",
      [user.id]
    );
    if (recent.rows[0]) return res.json(generic);

    const code = String(Math.floor(100000 + Math.random() * 900000)); // 6 digits
    const codeHash = await bcrypt.hash(code, 10);
    // Invalidate any previous codes, then store the new one.
    await pool.query("UPDATE password_resets SET used = TRUE WHERE user_id = $1 AND used = FALSE", [user.id]);
    await pool.query(
      "INSERT INTO password_resets (user_id, code_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '15 minutes')",
      [user.id, codeHash]
    );

    const html = `
      <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto">
        <h2 style="color:#FF9A52">Password reset code</h2>
        <p>Hi ${user.name || ""},</p>
        <p>Use this code in the app to set a new password. It expires in 15 minutes.</p>
        <div style="background:#f5f5f5;border-radius:8px;padding:16px;text-align:center;margin:16px 0">
          <span style="font-size:30px;letter-spacing:8px;font-weight:bold">${code}</span>
        </div>
        <p style="color:#888;font-size:12px">If you didn't request this, you can ignore this email — your password is unchanged.</p>
      </div>`;
    sendEmail(email, "Your No Rule Nutrition reset code", html); // fire-and-forget

    return res.json(generic);
  } catch (err) {
    console.error("Forgot password error:", err);
    return res.status(500).json({ error: "Could not process the request" });
  }
});

app.post("/auth/reset-password", limit("reset", 10, 15 * 60 * 1000, true), async (req, res) => {
  try {
    const email = String(req.body?.email || "").toLowerCase().trim();
    const code = String(req.body?.code || "").replace(/\D/g, "");
    const newPassword = String(req.body?.newPassword || "");
    if (!email || code.length !== 6) return res.status(400).json({ error: "Email and 6-digit code required" });
    if (newPassword.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });

    const u = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    const user = u.rows[0];
    if (!user) return res.status(400).json({ error: "Invalid code" });

    const pr = await pool.query(
      `SELECT id, code_hash, attempts FROM password_resets
       WHERE user_id = $1 AND used = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [user.id]
    );
    const row = pr.rows[0];
    if (!row) return res.status(400).json({ error: "Code expired or not found — request a new one" });
    if (row.attempts >= 5) return res.status(429).json({ error: "Too many attempts — request a new code" });

    const match = await bcrypt.compare(code, row.code_hash);
    if (!match) {
      await pool.query("UPDATE password_resets SET attempts = attempts + 1 WHERE id = $1", [row.id]);
      return res.status(400).json({ error: "Invalid code" });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, user.id]);
    await pool.query("UPDATE password_resets SET used = TRUE WHERE id = $1", [row.id]);

    return res.json({ ok: true });
  } catch (err) {
    console.error("Reset password error:", err);
    return res.status(500).json({ error: "Could not reset the password" });
  }
});


app.get("/auth/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.email, u.name, u.role, u.sport, u.mfp_username, u.coach_id,
              u.avatar_url, u.sex, u.programming_enabled,
              COALESCE(u.nutrition_enabled, TRUE) AS nutrition_enabled,
              u.marketing_opt_in, u.signup_source,
              c.name AS coach_name
         FROM users u
         LEFT JOIN users c ON c.id = u.coach_id
        WHERE u.id = $1`,
      [req.user.id]
    );

    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: "User not found" });

    return res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      sport: user.sport,
      mfpUsername: user.mfp_username,
      coachId: user.coach_id,
      coachName: user.coach_name || null,
      avatarUrl: user.avatar_url,
      sex: user.sex || null,
      programmingEnabled: user.programming_enabled === true,
      nutritionEnabled: user.nutrition_enabled !== false,
      marketingOptIn: user.marketing_opt_in === true,
      signupSource: user.signup_source || "coach",
      // Carried on the profile so the hub can hide sections on first paint
      // instead of rendering them and snatching them away a moment later.
      features: await featuresForAthlete(user.id),
    });
  } catch (err) {
    console.error("Auth/me error:", err);
    return res.status(500).json({ error: "Something went wrong" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// AUTHZ helper: allow self regardless of role + allow coach for their users (role != coach)
// ─────────────────────────────────────────────────────────────────────────────
const VALID_DAYS = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];

async function coachOwnsAthlete(coachId, athleteId) {
  const r = await pool.query(
    `SELECT id FROM users WHERE id = $1 AND coach_id = $2 AND role NOT IN ('coach','admin')`,
    [athleteId, coachId]
  );
  return !!r.rows[0];
}

// Admin bypass: admins have access to every athlete regardless of coach assignment
async function coachOrAdminCanAccessAthlete(user, athleteId) {
  if (!user) return false;
  if (user.role === "admin") {
    const r = await pool.query(`SELECT id FROM users WHERE id = $1`, [athleteId]);
    return !!r.rows[0];
  }
  return coachOwnsAthlete(user.id, athleteId);
}

async function requireSelfOrCoachOfAthlete(req, res, next) {
  try {
    const athleteId = Number(req.params.athleteId);
    if (!Number.isInteger(athleteId) || athleteId <= 0) {
      return res.status(400).json({ error: "Invalid athlete id" });
    }

    // ✅ any logged-in user can access their own records
    if (req.user?.id === athleteId) return next();

    // ✅ coaches/admins can access users assigned to them (admins = all)
    if (req.user?.role === "coach" || req.user?.role === "admin") {
      const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
      if (!ok) return res.status(404).json({ error: "Athlete not found" });
      return next();
    }

    return res.status(403).json({ error: "Forbidden" });
  } catch (e) {
    console.error("Access check error:", e);
    return res.status(500).json({ error: "Something went wrong" });
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// ATHLETES (coach)
// ─────────────────────────────────────────────────────────────────────────────
app.get("/athletes", requireAuth, requireCoach, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, email, name, role, sport, mfp_username, avatar_url, active, sex,
              programming_enabled, COALESCE(nutrition_enabled, TRUE) AS nutrition_enabled, created_at
       FROM users
       WHERE coach_id = $1 AND role NOT IN ('coach','admin')
       ORDER BY name ASC`,
      [req.user.id]
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Get athletes error:", err);
    return res.status(500).json({ error: "Could not fetch athletes" });
  }
});

app.get("/coach/overview", requireAuth, requireCoach, async (req, res) => {
  try {
    const days = Math.max(7, Math.min(180, Number(req.query.days || 30)));
    const end = new Date();
    end.setHours(0, 0, 0, 0);
    const start = new Date(end);
    start.setDate(end.getDate() - (days - 1));

    const startISO = start.toISOString().slice(0, 10);
    const endISO = end.toISOString().slice(0, 10);

    // Which coach's athletes to show. Coaches see their own; admins may pass
    // ?coachId= to view any coach's roster (for the manage-coaches overview).
    let coachId = req.user.id;
    if (req.query.coachId && req.user.role === "admin") {
      const requested = Number(req.query.coachId);
      if (Number.isInteger(requested) && requested > 0) coachId = requested;
    }

    const athletes = await pool.query(
      `SELECT id, name, email, sport
       FROM users
       WHERE coach_id = $1 AND role <> 'coach'
       ORDER BY name ASC`,
      [coachId]
    );

    const out = [];
    for (const a of athletes.rows) {
      const aid = a.id;
      const wLatest = await pool.query(`SELECT date::text AS date, kg FROM weights WHERE athlete_id=$1 ORDER BY date DESC LIMIT 1`, [aid]);
      const wStart = await pool.query(`SELECT date::text AS date, kg FROM weights WHERE athlete_id=$1 AND date >= $2::date AND date <= $3::date ORDER BY date ASC LIMIT 1`, [aid, startISO, endISO]);

      const latestKg = wLatest.rows[0]?.kg ?? null;
      const startKg = wStart.rows[0]?.kg ?? null;
      const weightChangePct = (startKg && latestKg && Number(startKg) > 0) ? ((Number(latestKg) - Number(startKg)) / Number(startKg)) * 100 : null;

      const moodAvgQ = await pool.query(`SELECT AVG(mood_id)::float AS avg FROM mood_logs WHERE athlete_id=$1 AND date >= $2::date AND date <= $3::date`, [aid, startISO, endISO]);
      const moodAvg = moodAvgQ.rows[0]?.avg ?? null;

      const adherQ = await pool.query(
        `WITH dt AS (
           SELECT date, calories, protein_g, carbs_g, fat_g
           FROM daily_totals
           WHERE athlete_id = $1 AND date >= $2::date AND date <= $3::date
         ),
         base AS (
           SELECT dt.date,
                  dt.calories AS consumed,
                  dt.protein_g AS consumed_p,
                  dt.carbs_g AS consumed_c,
                  dt.fat_g AS consumed_f,
                  COALESCE(mt.calories, mp.calories) AS target,
                  mp.protein_g AS target_p,
                  mp.carbs_g AS target_c,
                  mp.fat_g AS target_f
           FROM dt
           LEFT JOIN macro_targets mt ON mt.athlete_id = $1 AND mt.date = dt.date
           LEFT JOIN macro_plans mp ON mp.athlete_id = $1 AND mp.day_of_week = (
             CASE EXTRACT(DOW FROM dt.date)
               WHEN 0 THEN 'SUN'
               WHEN 1 THEN 'MON'
               WHEN 2 THEN 'TUE'
               WHEN 3 THEN 'WED'
               WHEN 4 THEN 'THU'
               WHEN 5 THEN 'FRI'
               WHEN 6 THEN 'SAT'
             END
           )
         )
         SELECT
           COUNT(*)::int AS days_logged,
           COUNT(*) FILTER (WHERE target IS NOT NULL AND target > 0)::int AS cal_total,
           SUM(CASE WHEN target IS NOT NULL AND target > 0 AND ABS(consumed - target) / target <= 0.10 THEN 1 ELSE 0 END)::int AS cal_adhered,
           COUNT(*) FILTER (WHERE target_p IS NOT NULL AND target_p > 0)::int AS p_total,
           SUM(CASE WHEN target_p IS NOT NULL AND target_p > 0 AND ABS(consumed_p - target_p) / target_p <= 0.10 THEN 1 ELSE 0 END)::int AS p_adhered,
           COUNT(*) FILTER (WHERE target_c IS NOT NULL AND target_c > 0)::int AS c_total,
           SUM(CASE WHEN target_c IS NOT NULL AND target_c > 0 AND ABS(consumed_c - target_c) / target_c <= 0.10 THEN 1 ELSE 0 END)::int AS c_adhered,
           COUNT(*) FILTER (WHERE target_f IS NOT NULL AND target_f > 0)::int AS f_total,
           SUM(CASE WHEN target_f IS NOT NULL AND target_f > 0 AND ABS(consumed_f - target_f) / target_f <= 0.10 THEN 1 ELSE 0 END)::int AS f_adhered
         FROM base`,
        [aid, startISO, endISO]
      );

      const row = adherQ.rows[0] || {};
      const pct = (adhered, total) => (total > 0 ? (adhered / total) * 100 : null);
      const daysLogged = row.days_logged ?? 0;
      const adherencePct = pct(row.cal_adhered, row.cal_total);          // calories (kept for backward-compat)
      const proteinPct = pct(row.p_adhered, row.p_total);
      const carbsPct = pct(row.c_adhered, row.c_total);
      const fatPct = pct(row.f_adhered, row.f_total);

      out.push({ id: aid, name: a.name, email: a.email, sport: a.sport, latestKg, weightChangePct, moodAvg, adherencePct, proteinPct, carbsPct, fatPct, daysLogged });
    }

    return res.json({ start: startISO, end: endISO, days, athletes: out });
  } catch (err) {
    console.error("Coach overview error:", err);
    return res.status(500).json({ error: "Could not compute overview" });
  }
});


app.post("/athletes", requireAuth, requireCoach, async (req, res) => {
  try {
    const { email, name, password, sport, mfpUsername } = req.body || {};
    if (!email || !name || !password) {
      return res.status(400).json({ error: "Email, name and password are required" });
    }

    const existing = await pool.query("SELECT id FROM users WHERE email = $1", [
      String(email).toLowerCase().trim(),
    ]);
    if (existing.rows[0]) {
      return res.status(409).json({ error: "An account with that email already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (email, password_hash, name, role, sport, mfp_username, coach_id)
       VALUES ($1, $2, $3, 'athlete', $4, $5, $6)
       RETURNING id, email, name, role, sport, mfp_username, avatar_url, created_at`,
      [
        String(email).toLowerCase().trim(),
        passwordHash,
        name,
        sport || null,
        mfpUsername || null,
        req.user.id,
      ]
    );

    return res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error("Create athlete error:", err);
    return res.status(500).json({ error: "Could not create athlete" });
  }
});

// Batch-create athletes from a CSV upload. Body: { athletes:[{name,email,sport}], sendEmails:bool }
// Passwords are auto-generated per athlete. Returns per-row results including the
// generated password so the coach can pass credentials on even if email fails.
app.post("/athletes/batch", requireAuth, requireCoach, async (req, res) => {
  try {
    const { athletes, sendEmails } = req.body || {};
    if (!Array.isArray(athletes) || athletes.length === 0) {
      return res.status(400).json({ error: "No athletes provided" });
    }
    if (athletes.length > 200) {
      return res.status(400).json({ error: "Maximum 200 athletes per upload" });
    }

    const results = [];
    for (const row of athletes) {
      const name = String(row?.name || "").trim();
      const email = String(row?.email || "").toLowerCase().trim();
      const sport = row?.sport ? String(row.sport).trim() : null;

      if (!name || !email || !/^\S+@\S+\.\S+$/.test(email)) {
        results.push({ name, email, status: "invalid", error: "Missing or invalid name/email" });
        continue;
      }
      try {
        const existing = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
        if (existing.rows[0]) {
          results.push({ name, email, status: "duplicate", error: "Email already exists" });
          continue;
        }
        const password = generatePassword();
        const passwordHash = await bcrypt.hash(password, 12);
        await pool.query(
          `INSERT INTO users (email, password_hash, name, role, sport, coach_id)
           VALUES ($1, $2, $3, 'athlete', $4, $5)`,
          [email, passwordHash, name, sport, req.user.id]
        );

        let emailed = false;
        if (sendEmails) {
          const html = `
            <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto">
              <h2 style="color:#FF9A52">Welcome to No Rule Nutrition</h2>
              <p>Hi ${name},</p>
              <p>Your coach has set up your account. Here are your login details:</p>
              <div style="background:#f5f5f5;border-radius:8px;padding:14px 18px;margin:16px 0">
                <p style="margin:4px 0"><b>Email:</b> ${email}</p>
                <p style="margin:4px 0"><b>Temporary password:</b> ${password}</p>
              </div>
              <p>Download the app or log in at <a href="https://norulenutrition.uk">norulenutrition.uk</a>.</p>
              <p style="color:#888;font-size:12px">We recommend changing your password after your first login.</p>
            </div>`;
          const sent = await sendEmail(email, "Your No Rule Nutrition login details", html);
          emailed = sent.ok;
        }
        results.push({ name, email, status: "created", password, emailed });
      } catch (rowErr) {
        console.error("Batch row error:", rowErr.message);
        results.push({ name, email, status: "error", error: "Could not create" });
      }
    }

    const created = results.filter((r) => r.status === "created").length;
    return res.json({ created, total: athletes.length, emailEnabled: !!mailer, results });
  } catch (err) {
    console.error("Batch create error:", err);
    return res.status(500).json({ error: "Batch upload failed" });
  }
});

// Resend login details / reset password. Generates a NEW password (the old one
// is hashed and unrecoverable), updates the account, and emails it to the
// athlete. Returns the new password so the coach can pass it on if email fails.
app.post("/athletes/:athleteId/resend-credentials", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = parseInt(req.params.athleteId, 10);
    if (!Number.isFinite(athleteId)) return res.status(400).json({ error: "Invalid athlete id" });

    const q = await pool.query(
      "SELECT id, email, name, coach_id FROM users WHERE id = $1 AND role = 'athlete'",
      [athleteId]
    );
    const athlete = q.rows[0];
    if (!athlete) return res.status(404).json({ error: "Athlete not found" });
    if (req.user.role !== "admin" && athlete.coach_id !== req.user.id) {
      return res.status(403).json({ error: "Not your athlete" });
    }

    const password = generatePassword();
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, athleteId]);

    const html = `
      <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto">
        <h2 style="color:#FF9A52">Your new login details</h2>
        <p>Hi ${athlete.name},</p>
        <p>Your coach has reset your No Rule Nutrition password. Here are your new login details:</p>
        <div style="background:#f5f5f5;border-radius:8px;padding:14px 18px;margin:16px 0">
          <p style="margin:4px 0"><b>Email:</b> ${athlete.email}</p>
          <p style="margin:4px 0"><b>New password:</b> ${password}</p>
        </div>
        <p>Log in via the app or at <a href="https://norulenutrition.uk">norulenutrition.uk</a>.</p>
        <p style="color:#888;font-size:12px">Your previous password no longer works.</p>
      </div>`;
    const sent = await sendEmail(athlete.email, "Your new No Rule Nutrition login details", html);

    return res.json({ ok: true, password, emailed: sent.ok, emailEnabled: !!mailer });
  } catch (err) {
    console.error("Resend credentials error:", err);
    return res.status(500).json({ error: "Could not resend credentials" });
  }
});

// List coaches (for transferring athletes between coaches).
app.get("/coaches", requireAuth, requireCoach, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, name, email FROM users WHERE role IN ('coach','admin') ORDER BY name ASC`
    );
    return res.json(r.rows);
  } catch (err) {
    console.error("List coaches error:", err);
    return res.status(500).json({ error: "Could not list coaches" });
  }
});

// Pause / unpause an athlete account. Paused athletes cannot log in; all their
// data is kept exactly as-is. Pausing also drops device tokens so pushes stop.
app.patch("/athletes/:athleteId/status", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const active = !!req.body?.active;
    await pool.query(
      "UPDATE users SET active = $1 WHERE id = $2 AND role NOT IN ('coach','admin')",
      [active, athleteId]
    );
    if (!active) {
      await pool.query("DELETE FROM device_tokens WHERE user_id = $1", [athleteId]).catch(() => {});
    }
    return res.json({ ok: true, active });
  } catch (err) {
    console.error("Set athlete status error:", err);
    return res.status(500).json({ error: "Could not update account status" });
  }
});

// Transfer an athlete to another coach. Everything keyed to the athlete —
// food logs, weights, moods, habits + ratings, planned meals, calendar events,
// check-ins, macro plans/targets, shopping list, saved meals — stays in place
// automatically because it is keyed by athlete_id, not coach_id.
app.post("/athletes/:athleteId/transfer", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const newCoachId = Number(req.body?.newCoachId);
    if (!newCoachId) return res.status(400).json({ error: "newCoachId required" });
    const c = await pool.query(
      "SELECT id, name FROM users WHERE id = $1 AND role IN ('coach','admin')",
      [newCoachId]
    );
    if (!c.rows[0]) return res.status(400).json({ error: "Target coach not found" });
    await pool.query(
      "UPDATE users SET coach_id = $1 WHERE id = $2 AND role NOT IN ('coach','admin')",
      [newCoachId, athleteId]
    );
    return res.json({ ok: true, newCoach: c.rows[0] });
  } catch (err) {
    console.error("Transfer athlete error:", err);
    return res.status(500).json({ error: "Could not transfer athlete" });
  }
});

app.delete("/athletes/:athleteId", requireAuth, requireCoach, async (req, res) => {
  const athleteId = Number(req.params.athleteId);
  if (!Number.isInteger(athleteId) || athleteId <= 0) return res.status(400).json({ error: "Invalid athlete id" });

  try {
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Full data removal — every table keyed to this athlete. Shared
      // custom_foods contributions are intentionally kept (they are communal
      // product data, not personal data).
      await client.query('DELETE FROM coach_checkins WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM daily_totals WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM macro_targets WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM weights WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM mood_logs WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM meal_plans WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM profiles WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM macro_plans WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM food_logs WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM habit_ratings WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM habits WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM planned_meals WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM calendar_events WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM shopping_list WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM custom_meals WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM coach_videos WHERE athlete_id = $1', [athleteId]);
      await client.query('DELETE FROM device_tokens WHERE user_id = $1', [athleteId]).catch(() => {});
      await client.query('DELETE FROM password_resets WHERE user_id = $1', [athleteId]);
      try { await client.query('DELETE FROM messages WHERE from_id = $1 OR to_id = $1', [athleteId]); } catch (_) {}
      if (req.user.role === 'admin') {
        await client.query("DELETE FROM users WHERE id = $1 AND role NOT IN ('coach','admin')", [athleteId]);
      } else {
        await client.query("DELETE FROM users WHERE id = $1 AND coach_id = $2 AND role NOT IN ('coach','admin')", [athleteId, req.user.id]);
      }
      await client.query('COMMIT');
      return res.json({ ok: true });
    } catch (err) {
      await client.query('ROLLBACK');
      console.error('Delete athlete transaction error:', err);
      return res.status(500).json({ error: 'Could not delete athlete' });
    } finally {
      client.release();
    }
  } catch (err) {
    console.error('Delete athlete error:', err);
    return res.status(500).json({ error: 'Could not delete athlete' });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// MACRO PLANS
// ─────────────────────────────────────────────────────────────────────────────
app.get("/macro-plans/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);

    for (const day of VALID_DAYS) {
      await pool.query(
        `INSERT INTO macro_plans (athlete_id, day_of_week)
         VALUES ($1, $2)
         ON CONFLICT (athlete_id, day_of_week) DO NOTHING`,
        [athleteId, day]
      );
    }

    const result = await pool.query(
      `SELECT athlete_id, day_of_week, calories, protein_g, carbs_g, fat_g, meals, updated_by, updated_at
       FROM macro_plans
       WHERE athlete_id = $1
       ORDER BY CASE day_of_week
         WHEN 'MON' THEN 1 WHEN 'TUE' THEN 2 WHEN 'WED' THEN 3 WHEN 'THU' THEN 4
         WHEN 'FRI' THEN 5 WHEN 'SAT' THEN 6 WHEN 'SUN' THEN 7 ELSE 8 END`,
      [athleteId]
    );

    return res.json(result.rows);
  } catch (err) {
    console.error("Get macro plans error:", err);
    return res.status(500).json({ error: "Could not fetch macro plans" });
  }
});

// Write a weekly macro plan.
//
// Coaches and admins set the plan for any athlete on their roster, as before.
// Since anyone can now open an account without a coach, a self-signup user may
// also set their OWN targets — but only while they have no coach. The moment a
// coach picks them up, the coach owns the plan and the athlete's app turns
// read-only, so a client can never quietly overwrite a coach's programming.
app.put("/macro-plans/:athleteId", requireAuth, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const plans = req.body?.plans;

    if (!Array.isArray(plans)) {
      return res.status(400).json({ error: "plans must be an array" });
    }

    const isStaff = req.user.role === "coach" || req.user.role === "admin";
    let selfManaged = false;

    if (isStaff) {
      const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
      if (!ok) return res.status(404).json({ error: "Athlete not found" });
    } else {
      if (req.user.id !== athleteId) {
        return res.status(403).json({ error: "Forbidden" });
      }
      const who = await pool.query(`SELECT coach_id FROM users WHERE id = $1`, [athleteId]);
      if (!who.rows.length) return res.status(404).json({ error: "Account not found" });
      if (who.rows[0].coach_id) {
        return res.status(403).json({
          error: "Your coach sets your targets — message them to have your plan changed.",
        });
      }
      selfManaged = true;
    }

    // Range check only what a person typed into their own app. Coach writes keep
    // their existing lenient behaviour so nothing that works today starts failing.
    if (selfManaged) {
      for (const p of plans) {
        const day = String(p.dayOfWeek || "").toUpperCase();
        if (!VALID_DAYS.includes(day)) continue;
        const cal = Number(p.calories);
        const pro = Number(p.protein_g);
        const carb = Number(p.carbs_g);
        const fat = Number(p.fat_g);
        if ([cal, pro, carb, fat].some((n) => !Number.isFinite(n))) {
          return res.status(400).json({ error: "Enter a number for calories and each macro." });
        }
        // 400 is a typo guard, not a recommendation — no adult daily target sits
        // below it, so a value that low is almost always a mistyped entry.
        if (cal < 400 || cal > 12000) {
          return res.status(400).json({ error: "Calories should be between 400 and 12000 — check the figure you entered." });
        }
        if ([pro, carb, fat].some((n) => n < 0 || n > 2000)) {
          return res.status(400).json({ error: "Each macro should be between 0g and 2000g." });
        }
      }
    }

    for (const p of plans) {
      const day = String(p.dayOfWeek || "").toUpperCase();
      if (!VALID_DAYS.includes(day)) continue;

      const calories = Number(p.calories);
      const protein_g = Number(p.protein_g);
      const carbs_g = Number(p.carbs_g);
      const fat_g = Number(p.fat_g);

      if ([calories, protein_g, carbs_g, fat_g].some((n) => Number.isNaN(n))) continue;

      await pool.query(
        `INSERT INTO macro_plans (athlete_id, day_of_week, calories, protein_g, carbs_g, fat_g, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
         ON CONFLICT (athlete_id, day_of_week)
         DO UPDATE SET
           calories = EXCLUDED.calories,
           protein_g = EXCLUDED.protein_g,
           carbs_g = EXCLUDED.carbs_g,
           fat_g = EXCLUDED.fat_g,
           updated_by = EXCLUDED.updated_by,
           updated_at = NOW()`,
        [athleteId, day, calories, protein_g, carbs_g, fat_g, req.user.id]
      );
    }

    const saved = await pool.query(
      `SELECT athlete_id, day_of_week, calories, protein_g, carbs_g, fat_g, updated_by, updated_at
         FROM macro_plans WHERE athlete_id = $1
        ORDER BY CASE day_of_week
          WHEN 'MON' THEN 1 WHEN 'TUE' THEN 2 WHEN 'WED' THEN 3 WHEN 'THU' THEN 4
          WHEN 'FRI' THEN 5 WHEN 'SAT' THEN 6 WHEN 'SUN' THEN 7 ELSE 8 END`,
      [athleteId]
    );
    return res.json({ ok: true, selfManaged, plans: saved.rows });
  } catch (err) {
    console.error("Bulk update macro plans error:", err);
    return res.status(500).json({ error: "Could not update macro plans" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// SHOPPING LIST (per-athlete, synced across app + website + all devices)
// ─────────────────────────────────────────────────────────────────────────────

// GET the athlete's shopping list (athlete reads their own; coach can view too)
app.get("/shopping-list/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT id, name, qty, checked, position
       FROM shopping_list
       WHERE athlete_id = $1
       ORDER BY position ASC, id ASC`,
      [athleteId]
    );
    return res.json(
      result.rows.map((r) => ({
        id: String(r.id),
        name: r.name,
        qty: r.qty,
        checked: r.checked,
      }))
    );
  } catch (err) {
    console.error("Get shopping list error:", err);
    return res.status(500).json({ error: "Could not fetch shopping list" });
  }
});

// PUT replaces the athlete's whole shopping list with the array provided.
app.put("/shopping-list/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  const athleteId = Number(req.params.athleteId);
  const items = req.body?.items;

  if (!Array.isArray(items)) {
    return res.status(400).json({ error: "items must be an array" });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`DELETE FROM shopping_list WHERE athlete_id = $1`, [athleteId]);
    let position = 0;
    for (const it of items) {
      const name = String(it?.name || "").trim();
      if (!name) continue;
      const qty = Number.isFinite(Number(it?.qty)) ? Math.max(1, Math.round(Number(it.qty))) : 1;
      const checked = !!it?.checked;
      await client.query(
        `INSERT INTO shopping_list (athlete_id, name, qty, checked, position, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW())`,
        [athleteId, name, qty, checked, position]
      );
      position += 1;
    }
    await client.query("COMMIT");
    return res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("Update shopping list error:", err);
    return res.status(500).json({ error: "Could not update shopping list" });
  } finally {
    client.release();
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// DEVICE TOKENS (for push notifications)
// Each row links an FCM device token to a user so the backend knows which
// device(s) to push to. A user can have several devices; a token is unique.
// ─────────────────────────────────────────────────────────────────────────────

// Register (or refresh) the calling user's device token. Upsert on token so a
// token always points at the current user and platform.
app.post("/device-token", requireAuth, async (req, res) => {
  try {
    const token = String(req.body?.token || "").trim();
    const platform = String(req.body?.platform || "").trim().toLowerCase() || "ios";
    if (!token) return res.status(400).json({ error: "token is required" });

    await pool.query(
      `INSERT INTO device_tokens (user_id, token, platform, updated_at)
       VALUES ($1, $2, $3, NOW())
       ON CONFLICT (token)
       DO UPDATE SET user_id = EXCLUDED.user_id, platform = EXCLUDED.platform, updated_at = NOW()`,
      [req.user.id, token, platform]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Register device token error:", err);
    return res.status(500).json({ error: "Could not register device token" });
  }
});

// Remove a device token (e.g. on logout, so the user stops receiving pushes on
// that device). Only removes if it belongs to the calling user.
app.delete("/device-token", requireAuth, async (req, res) => {
  try {
    const token = String(req.body?.token || "").trim();
    if (!token) return res.status(400).json({ error: "token is required" });
    await pool.query(`DELETE FROM device_tokens WHERE token = $1 AND user_id = $2`, [token, req.user.id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Remove device token error:", err);
    return res.status(500).json({ error: "Could not remove device token" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// DAILY TOTALS (Macros Consumed) — calendar/date based
app.get("/daily-totals/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;

    let q = `SELECT date::text AS date, calories, protein_g, carbs_g, fat_g, note, source, updated_at
             FROM daily_totals
             WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date DESC`;

    const result = await pool.query(q, params);
    return res.json(result.rows);
  } catch (err) {
    console.error("Get daily totals error:", err);
    return res.status(500).json({ error: "Could not fetch daily totals" });
  }
});

app.post("/daily-totals/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { date, calories, protein_g, carbs_g, fat_g, note, source } = req.body || {};
    if (!date || typeof date !== "string") return res.status(400).json({ error: "date (YYYY-MM-DD) is required" });

    const cals = Number(calories);
    const p = Number(protein_g);
    const c = Number(carbs_g);
    const f = Number(fat_g);
    if ([cals, p, c, f].some((n) => !Number.isFinite(n) || n < 0)) {
      return res.status(400).json({ error: "Invalid macro numbers" });
    }

    await pool.query(
      `INSERT INTO daily_totals (athlete_id, date, calories, protein_g, carbs_g, fat_g, note, source, updated_at)
       VALUES ($1, $2::date, $3, $4, $5, $6, $7, $8, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET calories = EXCLUDED.calories,
                     protein_g = EXCLUDED.protein_g,
                     carbs_g = EXCLUDED.carbs_g,
                     fat_g = EXCLUDED.fat_g,
                     note = EXCLUDED.note,
                     source = EXCLUDED.source,
                     updated_at = NOW()`,
      [athleteId, date, cals, p, c, f, note || null, source || "manual"]
    );

    const result = await pool.query(
      `SELECT date::text AS date, calories, protein_g, carbs_g, fat_g, note, source, updated_at
       FROM daily_totals
       WHERE athlete_id = $1 AND date = $2::date`,
      [athleteId, date]
    );

    return res.json(result.rows[0]);
  } catch (err) {
    console.error("Save daily totals error:", err);
    return res.status(500).json({ error: "Could not save daily totals" });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// MACRO TARGETS — calendar/date based (coach -> client)
function dayKeyFromISO(iso) {
  const d = new Date(`${iso}T00:00:00Z`);
  const js = d.getUTCDay();
  const idx = js === 0 ? 6 : js - 1;
  return VALID_DAYS[idx];
}

app.get("/macro-targets/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    if (!start || !end) return res.status(400).json({ error: "start and end (YYYY-MM-DD) are required" });

    const startD = new Date(`${start}T00:00:00Z`);
    const endD = new Date(`${end}T00:00:00Z`);
    const days = Math.floor((endD - startD) / 86400000) + 1;
    if (!Number.isFinite(days) || days <= 0 || days > 370) return res.status(400).json({ error: "Range too large (max 370 days)" });

    const overrides = await pool.query(
      `SELECT date::text AS date, calories, protein_g, carbs_g, fat_g, updated_at
       FROM macro_targets
       WHERE athlete_id = $1 AND date >= $2::date AND date <= $3::date`,
      [athleteId, start, end]
    );
    const ovMap = {};
    overrides.rows.forEach((r) => (ovMap[r.date] = r));

    const plan = await pool.query(
      `SELECT day_of_week, calories, protein_g, carbs_g, fat_g
       FROM macro_plans
       WHERE athlete_id = $1`,
      [athleteId]
    );
    const planMap = {};
    plan.rows.forEach((r) => (planMap[r.day_of_week] = r));

    const out = [];
    for (let i = 0; i < days; i++) {
      const cur = new Date(startD.getTime() + i * 86400000);
      const iso = cur.toISOString().slice(0, 10);
      if (ovMap[iso]) {
        out.push({ date: iso, calories: ovMap[iso].calories, protein_g: ovMap[iso].protein_g, carbs_g: ovMap[iso].carbs_g, fat_g: ovMap[iso].fat_g, source: "override", updated_at: ovMap[iso].updated_at });
      } else {
        const key = dayKeyFromISO(iso);
        const base = planMap[key];
        if (base) out.push({ date: iso, calories: base.calories, protein_g: base.protein_g, carbs_g: base.carbs_g, fat_g: base.fat_g, source: "plan" });
      }
    }

    return res.json(out);
  } catch (err) {
    console.error("Get macro targets error:", err);
    return res.status(500).json({ error: "Could not fetch macro targets" });
  }
});

app.put("/macro-targets/:athleteId", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const entries = req.body?.entries;
    if (!Array.isArray(entries) || entries.length === 0) return res.status(400).json({ error: "entries must be a non-empty array" });

    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });

    for (const e of entries) {
      const date = String(e.date || "");
      const calories = Number(e.calories);
      const protein_g = Number(e.protein_g);
      const carbs_g = Number(e.carbs_g);
      const fat_g = Number(e.fat_g);
      if (!date || [calories, protein_g, carbs_g, fat_g].some((n) => !Number.isFinite(n) || n < 0)) continue;

      await pool.query(
        `INSERT INTO macro_targets (athlete_id, date, calories, protein_g, carbs_g, fat_g, updated_by, updated_at)
         VALUES ($1, $2::date, $3, $4, $5, $6, $7, NOW())
         ON CONFLICT (athlete_id, date)
         DO UPDATE SET calories = EXCLUDED.calories,
                       protein_g = EXCLUDED.protein_g,
                       carbs_g = EXCLUDED.carbs_g,
                       fat_g = EXCLUDED.fat_g,
                       updated_by = EXCLUDED.updated_by,
                       updated_at = NOW()`,
        [athleteId, date, calories, protein_g, carbs_g, fat_g, req.user.id]
      );
    }

    return res.json({ ok: true });
  } catch (err) {
    console.error("Save macro targets error:", err);
    return res.status(500).json({ error: "Could not save macro targets" });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// PROFILES
// ─────────────────────────────────────────────────────────────────────────────
app.get("/profiles/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT athlete_id, goal, height_cm, current_weight_kg, mfp_username, updated_at
       FROM profiles WHERE athlete_id = $1`,
      [athleteId]
    );
    if (!result.rows[0]) {
      return res.json({ athleteId, goal: "", heightCm: null, currentWeightKg: null, mfpUsername: null });
    }
    const row = result.rows[0];
    return res.json({
      athleteId: row.athlete_id,
      goal: row.goal,
      heightCm: row.height_cm,
      currentWeightKg: row.current_weight_kg,
      mfpUsername: row.mfp_username,
      updatedAt: row.updated_at,
    });
  } catch (err) {
    console.error("Get profile error:", err);
    return res.status(500).json({ error: "Could not fetch profile" });
  }
});

app.put("/profiles/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { goal, heightCm, currentWeightKg, mfpUsername } = req.body || {};

    const result = await pool.query(
      `INSERT INTO profiles (athlete_id, goal, height_cm, current_weight_kg, mfp_username, updated_at)
       VALUES ($1, COALESCE($2,''), $3, $4, $5, NOW())
       ON CONFLICT (athlete_id)
       DO UPDATE SET goal = COALESCE(EXCLUDED.goal,''),
                    height_cm = EXCLUDED.height_cm,
                    current_weight_kg = EXCLUDED.current_weight_kg,
                    mfp_username = EXCLUDED.mfp_username,
                    updated_at = NOW()
       RETURNING athlete_id, goal, height_cm, current_weight_kg, mfp_username, updated_at`,
      [athleteId, goal ?? "", heightCm ?? null, currentWeightKg ?? null, mfpUsername ?? null]
    );

    const row = result.rows[0];
    // Also sync mfp_username to users table so it appears in athlete listings
    if (mfpUsername !== undefined) {
      try { await pool.query(`UPDATE users SET mfp_username=$1 WHERE id=$2`, [mfpUsername || null, athleteId]); } catch {}
    }
    return res.json({
      athleteId: row.athlete_id,
      goal: row.goal,
      heightCm: row.height_cm,
      currentWeightKg: row.current_weight_kg,
      mfpUsername: row.mfp_username,
      updatedAt: row.updated_at,
    });
  } catch (err) {
    console.error("Save profile error:", err);
    return res.status(500).json({ error: "Could not save profile" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// WEIGHTS
// ─────────────────────────────────────────────────────────────────────────────
app.get("/weights/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT date::text AS date, kg
       FROM weights
       WHERE athlete_id = $1
       ORDER BY date DESC`,
      [athleteId]
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Get weights error:", err);
    return res.status(500).json({ error: "Could not fetch weights" });
  }
});

app.post("/weights/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { date, kg } = req.body || {};

    const kgNum = Number(kg);
    if (!date || typeof date !== "string" || !Number.isFinite(kgNum) || kgNum <= 0) {
      return res.status(400).json({ error: "Invalid payload" });
    }

    await pool.query(
      `INSERT INTO weights (athlete_id, date, kg, created_at)
       VALUES ($1, $2::date, $3, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET kg = EXCLUDED.kg`,
      [athleteId, date, kgNum]
    );

    const updated = await pool.query(
      `SELECT date::text AS date, kg
       FROM weights
       WHERE athlete_id = $1
       ORDER BY date DESC`,
      [athleteId]
    );

    return res.json(updated.rows);
  } catch (err) {
    console.error("Add weight error:", err);
    return res.status(500).json({ error: "Could not save weight" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// MOODS
// ─────────────────────────────────────────────────────────────────────────────
app.get("/moods/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT date::text AS date, mood_id, emoji, label, color, note
       FROM mood_logs
       WHERE athlete_id = $1
       ORDER BY date DESC`,
      [athleteId]
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Get moods error:", err);
    return res.status(500).json({ error: "Could not fetch moods" });
  }
});

app.post("/moods/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { date, id, emoji, label, color, note } = req.body || {};

    const moodId = Number(id);
    if (!date || typeof date !== "string" || !Number.isFinite(moodId) || moodId <= 0) {
      return res.status(400).json({ error: "Invalid payload" });
    }

    await pool.query(
      `INSERT INTO mood_logs (athlete_id, date, mood_id, emoji, label, color, note, created_at)
       VALUES ($1, $2::date, $3, $4, $5, $6, $7, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET mood_id = EXCLUDED.mood_id, emoji = EXCLUDED.emoji, label = EXCLUDED.label, color = EXCLUDED.color, note = EXCLUDED.note`,
      [athleteId, date, moodId, emoji || null, label || null, color || null, note || null]
    );

    const updated = await pool.query(
      `SELECT date::text AS date, mood_id, emoji, label, color, note
       FROM mood_logs
       WHERE athlete_id = $1
       ORDER BY date DESC`,
      [athleteId]
    );

    return res.json(updated.rows);
  } catch (err) {
    console.error("Save mood error:", err);
    return res.status(500).json({ error: "Could not save mood" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// COACH CHECK-IN CALENDAR (links + notes by date)
app.get("/checkins/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;

    let q = `SELECT id, date::text AS date, time, title, link_url AS \"linkUrl\", notes, series_id AS \"seriesId\", created_at
             FROM coach_checkins
             WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC, id ASC`;

    const result = await pool.query(q, params);
    return res.json(result.rows);
  } catch (err) {
    console.error("Get checkins error:", err);
    return res.status(500).json({ error: "Could not fetch check-ins" });
  }
});

app.post("/checkins/:athleteId", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });

    const { date, time, title, linkUrl, notes, repeatWeekly, repeatWeeks } = req.body || {};
    if (!date || typeof date !== "string") return res.status(400).json({ error: "date is required" });

    const t = String(title || "Check-in").slice(0, 120);
    const tm = time ? String(time).slice(0, 10) : null;
    const l = linkUrl ? String(linkUrl).slice(0, 500) : null;
    const n = notes ? String(notes).slice(0, 2000) : null;

    // Weekly recurrence: materialise one row per week, linked by series_id, so
    // every existing surface (athlete calendar, invite modal, coach list) just
    // works. The coach can end the series any time.
    const weeks = repeatWeekly ? Math.max(2, Math.min(52, Number(repeatWeeks) || 12)) : 1;
    const seriesId = repeatWeekly ? `s${Date.now()}${Math.floor(Math.random() * 1e6)}` : null;
    const addDays = (isoD, nDays) => {
      const d = new Date(isoD + "T00:00:00");
      d.setDate(d.getDate() + nDays);
      return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
    };

    let created = null;
    for (let i = 0; i < weeks; i++) {
      const occDate = addDays(date, i * 7);
      const result = await pool.query(
        `INSERT INTO coach_checkins (athlete_id, date, time, title, link_url, notes, created_by, series_id, created_at)
         VALUES ($1, $2::date, $3, $4, $5, $6, $7, $8, NOW())
         RETURNING id, date::text AS date, time, title, link_url AS \"linkUrl\", notes, series_id AS \"seriesId\", created_at`,
        [athleteId, occDate, tm, t, l, n, req.user.id, seriesId]
      );
      if (i === 0) created = result.rows[0];
    }
    created.repeatWeeks = weeks;
    // Notify the athlete that a check-in is due (fire-and-forget).
    const coachName = (await pool.query("SELECT name FROM users WHERE id=$1", [req.user.id])).rows[0]?.name || "Your coach";
    const whenStr = created.time ? `${created.date} at ${created.time}` : created.date;
    sendPushToUser(
      athleteId,
      "Check-in scheduled",
      `${coachName} scheduled "${created.title}" for ${whenStr}${created.seriesId ? ` (repeats weekly)` : ""}`,
      { type: "checkin", checkinId: String(created.id) }
    );

    // Email reminder with a real calendar invite (fire-and-forget).
    (async () => {
      try {
        const au = await pool.query("SELECT email, name FROM users WHERE id = $1", [athleteId]);
        const athlete = au.rows[0];
        if (!athlete?.email) return;
        const ukDate = String(created.date).split("-").reverse().join("/");
        const html = `
          <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto">
            <h2 style="color:#FF9A52">Check-in scheduled</h2>
            <p>Hi ${athlete.name || ""},</p>
            <p>${coachName} has scheduled <b>${created.title}</b> for <b>${ukDate}${created.time ? ` at ${created.time}` : ""}</b>.</p>
            ${created.notes ? `<div style="background:#f5f5f5;border-radius:8px;padding:12px 16px;margin:14px 0;white-space:pre-wrap">${String(created.notes)}</div>` : ""}
            ${created.linkUrl ? `<p style="margin:18px 0"><a href="${created.linkUrl}" style="background:#22c55e;color:#06210f;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:bold">📹 Join Google Meet</a></p>` : ""}
            <p style="color:#888;font-size:12px">The attached invite adds this to your calendar automatically.</p>
          </div>`;
        const ics = buildCheckinIcs({
          id: created.id,
          title: created.title,
          date: created.date,
          time: created.time,
          notes: created.notes,
          linkUrl: created.linkUrl,
          organizerName: coachName,
          rrule: created.seriesId ? `FREQ=WEEKLY;COUNT=${created.repeatWeeks}` : null,
        });
        sendEmail(athlete.email, `Check-in: ${created.title} — ${ukDate}${created.time ? ` ${created.time}` : ""}`, html, {
          icalEvent: { filename: "checkin.ics", method: "REQUEST", content: ics },
        });
      } catch (e) { console.error("Check-in email error:", e.message); }
    })();

    return res.json(created);
  } catch (err) {
    console.error("Create checkin error:", err);
    return res.status(500).json({ error: "Could not create check-in" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// PLANNED MEALS — coach plans meals per date (up to a month ahead), athlete
// views them and can add them to their own log. Separate from food_logs
// (what was actually eaten).
// Shape: meals = { Breakfast:[items], Lunch:[], Dinner:[], Snack:[] }
// item  = { name, grams, calories, protein_g, carbs_g, fat_g }
// ─────────────────────────────────────────────────────────────────────────────
const MEAL_SLOTS = ["Breakfast", "Lunch", "Dinner", "Snack"];

function sanitizeMeals(meals) {
  const out = {};
  for (const slot of MEAL_SLOTS) {
    const items = Array.isArray(meals?.[slot]) ? meals[slot] : [];
    out[slot] = items.slice(0, 40).map((i) => ({
      name: String(i?.name || "").slice(0, 140),
      grams: Number(i?.grams || 0) || null,
      calories: Math.round(Number(i?.calories || 0)),
      protein_g: Math.round((Number(i?.protein_g ?? i?.protein ?? 0)) * 10) / 10,
      carbs_g: Math.round((Number(i?.carbs_g ?? i?.carbs ?? 0)) * 10) / 10,
      fat_g: Math.round((Number(i?.fat_g ?? i?.fat ?? 0)) * 10) / 10,
    })).filter((i) => i.name);
  }
  return out;
}

app.get("/planned-meals/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT date::text AS date, meals, updated_at FROM planned_meals WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC`;
    const result = await pool.query(q, params);
    return res.json(result.rows.map((r) => ({ ...r, meals: r.meals || {} })));
  } catch (err) {
    console.error("Get planned meals error:", err);
    return res.status(500).json({ error: "Could not fetch planned meals" });
  }
});

app.put("/planned-meals/:athleteId", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const date = String(req.body?.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date (YYYY-MM-DD) required" });
    const meals = sanitizeMeals(req.body?.meals);
    await pool.query(
      `INSERT INTO planned_meals (athlete_id, date, meals, updated_by, updated_at)
       VALUES ($1, $2::date, $3::jsonb, $4, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET meals = EXCLUDED.meals, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [athleteId, date, JSON.stringify(meals), req.user.id]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Save planned meals error:", err);
    return res.status(500).json({ error: "Could not save planned meals" });
  }
});

// Batch copy: copy one date's plan to many target dates (max 62 — two months).
app.post("/planned-meals/:athleteId/copy", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const fromDate = String(req.body?.fromDate || "");
    const toDates = Array.isArray(req.body?.toDates) ? req.body.toDates.slice(0, 62) : [];
    if (!/^\d{4}-\d{2}-\d{2}$/.test(fromDate) || toDates.length === 0) {
      return res.status(400).json({ error: "fromDate and toDates[] required" });
    }
    const src = await pool.query(
      `SELECT meals FROM planned_meals WHERE athlete_id = $1 AND date = $2::date`,
      [athleteId, fromDate]
    );
    if (!src.rows[0]) return res.status(404).json({ error: "Nothing planned on the source date" });
    const meals = JSON.stringify(src.rows[0].meals || {});
    let copied = 0;
    for (const d of toDates) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(String(d)) || d === fromDate) continue;
      await pool.query(
        `INSERT INTO planned_meals (athlete_id, date, meals, updated_by, updated_at)
         VALUES ($1, $2::date, $3::jsonb, $4, NOW())
         ON CONFLICT (athlete_id, date)
         DO UPDATE SET meals = EXCLUDED.meals, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
        [athleteId, d, meals, req.user.id]
      );
      copied++;
    }
    return res.json({ ok: true, copied });
  } catch (err) {
    console.error("Copy planned meals error:", err);
    return res.status(500).json({ error: "Could not copy planned meals" });
  }
});

app.delete("/planned-meals/:athleteId/:date", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    await pool.query(
      `DELETE FROM planned_meals WHERE athlete_id = $1 AND date = $2::date`,
      [athleteId, String(req.params.date)]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete planned meals error:", err);
    return res.status(500).json({ error: "Could not clear planned meals" });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// STEPS — coach sets a daily step target; the athlete's app syncs HealthKit
// step counts to the server so the coach can see them too.
// ─────────────────────────────────────────────────────────────────────────────
app.get("/step-target/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const r = await pool.query("SELECT step_target FROM users WHERE id = $1", [Number(req.params.athleteId)]);
    return res.json({ steps: r.rows[0]?.step_target ?? null });
  } catch (err) {
    console.error("Get step target error:", err);
    return res.status(500).json({ error: "Could not fetch step target" });
  }
});

app.put("/athletes/:athleteId/step-target", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const raw = req.body?.steps;
    const steps = raw === null || raw === "" || raw === undefined ? null : Math.max(0, Math.min(100000, Number(raw) || 0));
    await pool.query("UPDATE users SET step_target = $1 WHERE id = $2 AND role NOT IN ('coach','admin')", [steps, athleteId]);
    return res.json({ ok: true, steps });
  } catch (err) {
    console.error("Set step target error:", err);
    return res.status(500).json({ error: "Could not save step target" });
  }
});

// Athlete app syncs recent daily step counts. Body: { days: [{date, steps}] }
app.put("/step-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const days = Array.isArray(req.body?.days) ? req.body.days.slice(0, 31) : [];
    let saved = 0;
    for (const d of days) {
      const date = String(d?.date || "");
      const steps = Math.max(0, Math.min(200000, Number(d?.steps) || 0));
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      await pool.query(
        `INSERT INTO step_logs (athlete_id, date, steps, updated_at)
         VALUES ($1, $2::date, $3, NOW())
         ON CONFLICT (athlete_id, date)
         DO UPDATE SET steps = GREATEST(step_logs.steps, EXCLUDED.steps), updated_at = NOW()`,
        [athleteId, date, steps]
      );
      saved++;
    }
    return res.json({ ok: true, saved });
  } catch (err) {
    console.error("Sync step logs error:", err);
    return res.status(500).json({ error: "Could not sync steps" });
  }
});

// Athlete app syncs nightly sleep summaries (incl. stage segments for the
// pattern bars). Body: { nights: [{date, bed, wake, hours, segments}] }
const SLEEP_STAGES = ["awake", "rem", "light", "deep", "asleep"];
app.put("/sleep-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const nights = Array.isArray(req.body?.nights) ? req.body.nights.slice(0, 31) : [];
    let saved = 0;
    for (const n of nights) {
      const date = String(n?.date || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      const bed = n?.bed ? String(n.bed).slice(0, 5) : null;
      const wake = n?.wake ? String(n.wake).slice(0, 5) : null;
      const hours = Math.max(0, Math.min(24, Number(n?.hours) || 0));
      const segments = (Array.isArray(n?.segments) ? n.segments : []).slice(0, 120).map((g) => ({
        leftPct: Math.max(0, Math.min(100, Number(g?.leftPct) || 0)),
        widthPct: Math.max(0, Math.min(100, Number(g?.widthPct) || 0)),
        stage: SLEEP_STAGES.includes(g?.stage) ? g.stage : "asleep",
      }));
      await pool.query(
        `INSERT INTO sleep_logs (athlete_id, date, bed, wake, hours, segments, updated_at)
         VALUES ($1, $2::date, $3, $4, $5, $6::jsonb, NOW())
         ON CONFLICT (athlete_id, date)
         DO UPDATE SET bed = EXCLUDED.bed, wake = EXCLUDED.wake, hours = EXCLUDED.hours,
                       segments = EXCLUDED.segments, updated_at = NOW()`,
        [athleteId, date, bed, wake, hours, JSON.stringify(segments)]
      );
      saved++;
    }
    return res.json({ ok: true, saved });
  } catch (err) {
    console.error("Sync sleep logs error:", err);
    return res.status(500).json({ error: "Could not sync sleep" });
  }
});

// Athlete app syncs workouts pulled from HealthKit / Health Connect.
// Body: { workouts: [{externalId, date, type, startTime, minutes, calories, distanceKm, avgHr}] }
app.put("/workout-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const rows = Array.isArray(req.body?.workouts) ? req.body.workouts.slice(0, 200) : [];
    let saved = 0;
    for (const w of rows) {
      const date = String(w?.date || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      const externalId = String(w?.externalId || `${date}-${w?.type || "workout"}-${w?.startTime || ""}`).slice(0, 200);
      await pool.query(
        `INSERT INTO workout_logs (athlete_id, external_id, date, type, start_time, minutes, calories, distance_km, avg_hr, updated_at)
         VALUES ($1,$2,$3::date,$4,$5,$6,$7,$8,$9,NOW())
         ON CONFLICT (athlete_id, external_id)
         DO UPDATE SET date = EXCLUDED.date, type = EXCLUDED.type, start_time = EXCLUDED.start_time,
                       minutes = EXCLUDED.minutes, calories = EXCLUDED.calories,
                       distance_km = EXCLUDED.distance_km, avg_hr = EXCLUDED.avg_hr, updated_at = NOW()`,
        [
          athleteId, externalId, date,
          w?.type ? String(w.type).slice(0, 60) : "Workout",
          w?.startTime ? String(w.startTime).slice(0, 5) : null,
          Math.max(0, Math.min(1440, Number(w?.minutes) || 0)),
          Math.max(0, Math.min(20000, Number(w?.calories) || 0)),
          Math.max(0, Math.min(1000, Number(w?.distanceKm) || 0)),
          Math.max(0, Math.min(250, Number(w?.avgHr) || 0)),
        ]
      );
      saved++;
    }
    return res.json({ ok: true, saved });
  } catch (err) {
    console.error("Sync workouts error:", err);
    return res.status(500).json({ error: "Could not sync workouts" });
  }
});

app.get("/workout-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT date::text AS date, type, start_time AS "startTime", minutes, calories,
                    distance_km AS "distanceKm", avg_hr AS "avgHr"
             FROM workout_logs WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date DESC, start_time DESC`;
    const r = await pool.query(q, params);
    return res.json(r.rows);
  } catch (err) {
    console.error("Get workouts error:", err);
    return res.status(500).json({ error: "Could not fetch workouts" });
  }
});

// ── BODY MEASUREMENTS (waist, hips, chest…) ─────────────────────────────────
app.get("/measurements/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT date::text AS date, site, cm FROM measurements
       WHERE athlete_id = $1 ORDER BY date ASC`,
      [Number(req.params.athleteId)]
    );
    return res.json(r.rows);
  } catch (err) {
    console.error("Get measurements error:", err);
    return res.status(500).json({ error: "Could not fetch measurements" });
  }
});

// Body: { date, entries: { waist: 84, hips: 96, ... } } — blank/0 clears a site.
app.post("/measurements/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const date = String(req.body?.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date (YYYY-MM-DD) required" });
    const entries = req.body?.entries && typeof req.body.entries === "object" ? req.body.entries : {};
    let saved = 0;
    for (const [siteRaw, valRaw] of Object.entries(entries)) {
      const site = String(siteRaw).slice(0, 24).toLowerCase();
      if (!site) continue;
      const cm = Number(valRaw);
      if (!Number.isFinite(cm) || cm <= 0) {
        await pool.query(`DELETE FROM measurements WHERE athlete_id = $1 AND date = $2::date AND site = $3`, [athleteId, date, site]);
        continue;
      }
      if (cm > 400) continue; // implausible, ignore
      await pool.query(
        `INSERT INTO measurements (athlete_id, date, site, cm, updated_at)
         VALUES ($1, $2::date, $3, $4, NOW())
         ON CONFLICT (athlete_id, date, site)
         DO UPDATE SET cm = EXCLUDED.cm, updated_at = NOW()`,
        [athleteId, date, site, Math.round(cm * 10) / 10]
      );
      saved++;
    }
    const r = await pool.query(
      `SELECT date::text AS date, site, cm FROM measurements WHERE athlete_id = $1 ORDER BY date ASC`,
      [athleteId]
    );
    return res.json(r.rows);
  } catch (err) {
    console.error("Save measurements error:", err);
    return res.status(500).json({ error: "Could not save measurements" });
  }
});

// Set an athlete's sex, which decides the measurement sites offered
// (e.g. under-bust for women, neck/chest for men). Either the athlete or
// their coach can set it.
app.patch("/athletes/:athleteId/sex", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const raw = String(req.body?.sex || "").toLowerCase();
    const sex = ["male", "female", "unspecified"].includes(raw) ? raw : null;
    if (!sex) return res.status(400).json({ error: "sex must be male, female or unspecified" });
    await pool.query("UPDATE users SET sex = $1 WHERE id = $2", [sex === "unspecified" ? null : sex, athleteId]);
    return res.json({ ok: true, sex });
  } catch (err) {
    console.error("Set sex error:", err);
    return res.status(500).json({ error: "Could not save" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// PROGRAMMING — optional per-athlete training programming. One free-text block
// per day, written by the coach, read by the athlete. Deliberately simple:
// the coach types whatever they want (multi-line) and it shows as written.
// ─────────────────────────────────────────────────────────────────────────────
app.patch("/athletes/:athleteId/programming-enabled", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const enabled = !!req.body?.enabled;
    await pool.query("UPDATE users SET programming_enabled = $1 WHERE id = $2", [enabled, athleteId]);
    return res.json({ ok: true, enabled });
  } catch (err) {
    console.error("Toggle programming error:", err);
    return res.status(500).json({ error: "Could not update programming setting" });
  }
});

// Set which services an account is signed up for: nutrition, programming, or
// both. A coach owns this for anyone on their roster, since it reflects what
// the client is paying for. A self-signup with no coach sets their own, which
// is how they tell a coach what they're after before being picked up.
//
// Body: { nutrition: bool, programming: bool } — either may be omitted to
// leave that one as it is.
app.patch("/athletes/:athleteId/services", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const isStaff = req.user.role === "coach" || req.user.role === "admin";

    if (!isStaff) {
      const who = await pool.query(`SELECT coach_id FROM users WHERE id = $1`, [athleteId]);
      if (!who.rows.length) return res.status(404).json({ error: "Account not found" });
      if (who.rows[0].coach_id) {
        return res.status(403).json({
          error: "Your coach sets which services you're on — message them to change it.",
        });
      }
    }

    const cur = await pool.query(
      `SELECT COALESCE(nutrition_enabled, TRUE) AS n, COALESCE(programming_enabled, FALSE) AS p
         FROM users WHERE id = $1`,
      [athleteId]
    );
    if (!cur.rows.length) return res.status(404).json({ error: "Account not found" });

    const nutrition = typeof req.body?.nutrition === "boolean" ? req.body.nutrition : cur.rows[0].n === true;
    const programming = typeof req.body?.programming === "boolean" ? req.body.programming : cur.rows[0].p === true;

    // An account with neither service has nothing to be coached on, and the
    // coach view would have no tabs at all.
    if (!nutrition && !programming) {
      return res.status(400).json({ error: "Pick at least one — nutrition, programming, or both." });
    }

    await pool.query(
      `UPDATE users SET nutrition_enabled = $1, programming_enabled = $2 WHERE id = $3`,
      [nutrition, programming, athleteId]
    );

    // Tell the client when their coach changes what they're on.
    if (req.user.id !== athleteId) {
      const label = nutrition && programming ? "nutrition and programming" : nutrition ? "nutrition" : "programming";
      sendPushToUser(athleteId, "Your plan was updated", `You're now set up for ${label}.`, { type: "services" });
    }

    return res.json({ ok: true, nutrition, programming });
  } catch (err) {
    console.error("Update services error:", err);
    return res.status(500).json({ error: "Could not update services" });
  }
});

app.get("/programming/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT date::text AS date, body, sessions, updated_at FROM programming
             WHERE athlete_id = $1 AND (body <> '' OR jsonb_array_length(COALESCE(sessions,'[]'::jsonb)) > 0)`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC`;
    const r = await pool.query(q, params);
    // Normalise: always hand back a sessions array. Days saved before
    // multi-session support become a single untitled session.
    const rows = r.rows.map((row) => {
      const sess = Array.isArray(row.sessions) ? row.sessions : [];
      if (sess.length === 0 && row.body) {
        return { date: row.date, sessions: [{ title: "Session", time: null, body: row.body }], updated_at: row.updated_at };
      }
      return { date: row.date, sessions: sess, updated_at: row.updated_at };
    });
    return res.json(rows);
  } catch (err) {
    console.error("Get programming error:", err);
    return res.status(500).json({ error: "Could not fetch programming" });
  }
});

// Body: { date, body }. An empty body clears that day.
app.put("/programming/:athleteId", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const date = String(req.body?.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date (YYYY-MM-DD) required" });
    // Preferred shape: sessions[]. A plain `body` is still accepted and stored
    // as one session, so older clients keep working.
    const rawSessions = Array.isArray(req.body?.sessions) ? req.body.sessions : null;
    const legacyBody = String(req.body?.body ?? "");
    const sessions = (rawSessions !== null
      ? rawSessions
      : (legacyBody.trim() ? [{ title: "Session", time: null, body: legacyBody }] : [])
    )
      .slice(0, 8)
      .map((x) => ({
        title: String(x?.title || "Session").slice(0, 60),
        time: x?.time ? String(x.time).slice(0, 5) : null,
        body: String(x?.body ?? "").slice(0, 8000),
      }))
      .filter((x) => x.body.trim());

    if (sessions.length === 0) {
      await pool.query("DELETE FROM programming WHERE athlete_id = $1 AND date = $2::date", [athleteId, date]);
      return res.json({ ok: true, cleared: true });
    }
    await pool.query(
      `INSERT INTO programming (athlete_id, date, body, sessions, updated_by, updated_at)
       VALUES ($1, $2::date, '', $3::jsonb, $4, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET body = '', sessions = EXCLUDED.sessions,
                     updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [athleteId, date, JSON.stringify(sessions), req.user.id]
    );
    return res.json({ ok: true, sessions: sessions.length });
  } catch (err) {
    console.error("Save programming error:", err);
    return res.status(500).json({ error: "Could not save programming" });
  }
});

// Bulk upload: [{date, body}, …] — the hook for a CSV import later.
app.post("/programming/:athleteId/bulk", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const days = Array.isArray(req.body?.days) ? req.body.days.slice(0, 200) : [];
    let saved = 0;
    for (const d of days) {
      const date = String(d?.date || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      const sess = (Array.isArray(d?.sessions) ? d.sessions : (d?.body ? [{ title: "Session", time: null, body: d.body }] : []))
        .slice(0, 8)
        .map((x) => ({
          title: String(x?.title || "Session").slice(0, 60),
          time: x?.time ? String(x.time).slice(0, 5) : null,
          body: String(x?.body ?? "").slice(0, 8000),
        }))
        .filter((x) => x.body.trim());
      if (sess.length === 0) continue;
      await pool.query(
        `INSERT INTO programming (athlete_id, date, body, sessions, updated_by, updated_at)
         VALUES ($1, $2::date, '', $3::jsonb, $4, NOW())
         ON CONFLICT (athlete_id, date)
         DO UPDATE SET body = '', sessions = EXCLUDED.sessions,
                       updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
        [athleteId, date, JSON.stringify(sess), req.user.id]
      );
      saved++;
    }
    return res.json({ ok: true, saved });
  } catch (err) {
    console.error("Bulk programming error:", err);
    return res.status(500).json({ error: "Could not import programming" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// BODY MEASUREMENTS — waist, hips, chest etc. Logged by athlete or coach.
// ─────────────────────────────────────────────────────────────────────────────
const MEASURE_SITES = ["waist", "hips", "chest", "arm", "thigh", "neck", "calf", "shoulders"];

// Body: { date: "YYYY-MM-DD", sites: { waist: 82.5, hips: 96 } }
// A site sent as null/"" removes that entry for the date.
app.put("/measurements/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const date = String(req.body?.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date (YYYY-MM-DD) required" });
    const sites = req.body?.sites && typeof req.body.sites === "object" ? req.body.sites : {};
    let saved = 0;
    for (const [rawSite, rawVal] of Object.entries(sites)) {
      const site = String(rawSite).toLowerCase().slice(0, 24);
      if (!MEASURE_SITES.includes(site)) continue;
      if (rawVal === null || rawVal === "") {
        await pool.query(`DELETE FROM body_measurements WHERE athlete_id = $1 AND date = $2::date AND site = $3`, [athleteId, date, site]);
        continue;
      }
      const cm = Number(rawVal);
      if (!Number.isFinite(cm) || cm <= 0 || cm > 300) continue;
      await pool.query(
        `INSERT INTO body_measurements (athlete_id, date, site, cm, updated_at)
         VALUES ($1, $2::date, $3, $4, NOW())
         ON CONFLICT (athlete_id, date, site)
         DO UPDATE SET cm = EXCLUDED.cm, updated_at = NOW()`,
        [athleteId, date, site, Math.round(cm * 10) / 10]
      );
      saved++;
    }
    const r = await pool.query(
      `SELECT date::text AS date, site, cm FROM body_measurements WHERE athlete_id = $1 ORDER BY date DESC, site ASC`,
      [athleteId]
    );
    const byDate = {};
    r.rows.forEach((row) => {
      (byDate[row.date] = byDate[row.date] || { date: row.date, sites: {} }).sites[row.site] = Number(row.cm);
    });
    return res.json({ ok: true, saved, measurements: Object.values(byDate).sort((a, b) => b.date.localeCompare(a.date)) });
  } catch (err) {
    console.error("Save measurements error:", err);
    return res.status(500).json({ error: "Could not save measurements" });
  }
});

app.get("/sleep-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT date::text AS date, bed, wake, hours, segments FROM sleep_logs WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC`;
    const r = await pool.query(q, params);
    return res.json(r.rows);
  } catch (err) {
    console.error("Get sleep logs error:", err);
    return res.status(500).json({ error: "Could not fetch sleep" });
  }
});

app.get("/step-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT date::text AS date, steps FROM step_logs WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC`;
    const r = await pool.query(q, params);
    return res.json(r.rows);
  } catch (err) {
    console.error("Get step logs error:", err);
    return res.status(500).json({ error: "Could not fetch steps" });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// BENCHMARKS & TESTS — 1RMs, row times, and any test a coach invents.
//
// Two tables:
//   benchmark_types   what can be tested. coach_id NULL = built-in, available
//                     to everyone; otherwise it belongs to that coach.
//   benchmark_results one dated result per athlete per benchmark. Full history
//                     is kept, so progress can be charted over time.
//
// `unit` decides how a value is stored and displayed:
//   kg | lb | reps | m | cm | watts  → stored as the number itself
//   time                             → stored as SECONDS (so 2k row 7:12 = 432)
// `lower_is_better` marks tests where a smaller number is a better result
// (every time-based test), which decides what counts as a personal best.
// ─────────────────────────────────────────────────────────────────────────────
const BENCHMARK_UNITS = ["kg", "lb", "reps", "m", "cm", "watts", "time"];

// Built-in benchmarks, inserted once on boot. Coaches add their own on top.
// [name, category, unit, lowerIsBetter, distanceMetres]
// distance_m is what makes pace derivable: a 2k row time divided by four gives
// the 500m split, so "{80% 2k Row /500m}" can resolve to a real split.
const SEED_BENCHMARKS = [
  // Barbell 1RMs
  ["Back Squat 1RM", "Strength", "kg", false, null],
  ["Front Squat 1RM", "Strength", "kg", false, null],
  ["Deadlift 1RM", "Strength", "kg", false, null],
  ["Bench Press 1RM", "Strength", "kg", false, null],
  ["Strict Press 1RM", "Strength", "kg", false, null],
  ["Power Clean 1RM", "Olympic", "kg", false, null],
  ["Clean & Jerk 1RM", "Olympic", "kg", false, null],
  ["Snatch 1RM", "Olympic", "kg", false, null],
  // Rowing
  ["500m Row", "Rowing", "time", true, 500],
  ["1k Row", "Rowing", "time", true, 1000],
  ["2k Row", "Rowing", "time", true, 2000],
  ["5k Row", "Rowing", "time", true, 5000],
  ["30min Row", "Rowing", "m", false, null],
  // Running / conditioning
  ["1 Mile Run", "Conditioning", "time", true, 1609.34],
  ["5k Run", "Conditioning", "time", true, 5000],
  ["10k Run", "Conditioning", "time", true, 10000],
  ["Half Marathon", "Conditioning", "time", true, 21097.5],
  ["Marathon", "Conditioning", "time", true, 42195],
  ["Max Pull-Ups", "Bodyweight", "reps", false, null],
  ["Max Push-Ups", "Bodyweight", "reps", false, null],
];

let benchmarksReady = false;
async function ensureBenchmarkTables() {
  if (benchmarksReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS benchmark_types (
      id BIGSERIAL PRIMARY KEY,
      coach_id INTEGER,
      name TEXT NOT NULL,
      category TEXT DEFAULT 'General',
      unit TEXT NOT NULL DEFAULT 'kg',
      lower_is_better BOOLEAN DEFAULT FALSE,
      archived BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS benchmark_results (
      id BIGSERIAL PRIMARY KEY,
      athlete_id INTEGER NOT NULL,
      benchmark_id BIGINT NOT NULL,
      value NUMERIC NOT NULL,
      date DATE NOT NULL,
      notes TEXT,
      recorded_by INTEGER,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (athlete_id, benchmark_id, date)
    );
  `);
  try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_benchmark_results_athlete ON benchmark_results (athlete_id, benchmark_id, date DESC)`); } catch {}
  // A built-in is identified by coach_id IS NULL, so the uniqueness that stops
  // duplicate seeding on every boot has to be a partial index.
  try { await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_benchmark_types_builtin ON benchmark_types (name) WHERE coach_id IS NULL`); } catch {}
  // Distance of the test in metres, where it has one. Added separately so a
  // database seeded before this column existed gets backfilled below.
  try { await pool.query(`ALTER TABLE benchmark_types ADD COLUMN IF NOT EXISTS distance_m NUMERIC`); } catch {}
  for (const [name, category, unit, lower, distance] of SEED_BENCHMARKS) {
    try {
      await pool.query(
        `INSERT INTO benchmark_types (coach_id, name, category, unit, lower_is_better, distance_m)
         VALUES (NULL, $1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING`,
        [name, category, unit, lower, distance]
      );
      // Backfill the distance on built-ins seeded by an earlier version.
      if (distance !== null) {
        await pool.query(
          `UPDATE benchmark_types SET distance_m = $2
            WHERE coach_id IS NULL AND name = $1 AND distance_m IS NULL`,
          [name, distance]
        );
      }
    } catch {}
  }
  benchmarksReady = true;
}

// Which benchmark types a given user may see: the built-ins plus their coach's
// own (for an athlete) or their own (for a coach).
async function benchmarkTypesFor(user, athleteId) {
  let coachId = null;
  if (user.role === "coach") coachId = user.id;
  else if (athleteId) {
    const r = await pool.query(`SELECT coach_id FROM users WHERE id = $1`, [athleteId]);
    coachId = r.rows[0]?.coach_id || null;
  }
  const r = await pool.query(
    `SELECT id, coach_id, name, category, unit, lower_is_better, archived, distance_m
       FROM benchmark_types
      WHERE archived = FALSE AND (coach_id IS NULL ${coachId ? "OR coach_id = $1" : ""})
      ORDER BY category ASC, name ASC`,
    coachId ? [coachId] : []
  );
  return r.rows;
}

app.get("/benchmark-types", requireAuth, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const athleteId = req.query.athleteId ? Number(req.query.athleteId) : req.user.id;
    const rows = await benchmarkTypesFor(req.user, athleteId);
    return res.json(rows.map((b) => ({
      id: Number(b.id),
      name: b.name,
      category: b.category || "General",
      unit: b.unit,
      lowerIsBetter: b.lower_is_better === true,
      distanceM: b.distance_m === null || b.distance_m === undefined ? null : Number(b.distance_m),
      builtIn: b.coach_id === null,
    })));
  } catch (err) {
    console.error("Get benchmark types error:", err);
    return res.status(500).json({ error: "Could not load benchmarks" });
  }
});

// Coaches add their own tests. Built-ins can't be edited, only ignored.
app.post("/benchmark-types", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const name = String(req.body?.name || "").trim();
    if (name.length < 2) return res.status(400).json({ error: "Give the benchmark a name." });
    const unit = BENCHMARK_UNITS.includes(String(req.body?.unit)) ? String(req.body.unit) : "kg";
    const category = String(req.body?.category || "General").slice(0, 40);
    // Times are always lower-is-better; otherwise trust the flag sent.
    const lower = unit === "time" ? true : req.body?.lowerIsBetter === true;
    // Distance only means something for a test covering a fixed distance; it's
    // what lets a pace (per 500m, per km) be derived from the result.
    const distRaw = Number(req.body?.distanceM);
    const distance = Number.isFinite(distRaw) && distRaw > 0 ? Math.min(100000, distRaw) : null;

    const dupe = await pool.query(
      `SELECT id FROM benchmark_types
        WHERE LOWER(name) = LOWER($1) AND archived = FALSE
          AND (coach_id IS NULL OR coach_id = $2)`,
      [name, req.user.id]
    );
    if (dupe.rows.length) return res.status(409).json({ error: "A benchmark with that name already exists." });

    const r = await pool.query(
      `INSERT INTO benchmark_types (coach_id, name, category, unit, lower_is_better, distance_m)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, coach_id, name, category, unit, lower_is_better, distance_m`,
      [req.user.id, name.slice(0, 80), category, unit, lower, distance]
    );
    const b = r.rows[0];
    return res.status(201).json({
      id: Number(b.id), name: b.name, category: b.category,
      unit: b.unit, lowerIsBetter: b.lower_is_better === true,
      distanceM: b.distance_m === null ? null : Number(b.distance_m),
      builtIn: false,
    });
  } catch (err) {
    console.error("Create benchmark type error:", err);
    return res.status(500).json({ error: "Could not create that benchmark" });
  }
});

app.put("/benchmark-types/:id", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const id = Number(req.params.id);
    const own = await pool.query(`SELECT coach_id FROM benchmark_types WHERE id = $1`, [id]);
    if (!own.rows.length) return res.status(404).json({ error: "Benchmark not found" });
    if (own.rows[0].coach_id === null && req.user.role !== "admin") {
      return res.status(403).json({ error: "Built-in benchmarks can't be edited." });
    }
    if (own.rows[0].coach_id !== null && own.rows[0].coach_id !== req.user.id && req.user.role !== "admin") {
      return res.status(403).json({ error: "That benchmark belongs to another coach." });
    }
    const name = req.body?.name !== undefined ? String(req.body.name).trim().slice(0, 80) : null;
    const category = req.body?.category !== undefined ? String(req.body.category).slice(0, 40) : null;
    const unit = BENCHMARK_UNITS.includes(String(req.body?.unit)) ? String(req.body.unit) : null;
    const distRaw = Number(req.body?.distanceM);
    const distance = Number.isFinite(distRaw) && distRaw > 0 ? Math.min(100000, distRaw) : null;
    const r = await pool.query(
      `UPDATE benchmark_types SET
         name = COALESCE($2, name),
         category = COALESCE($3, category),
         unit = COALESCE($4, unit),
         lower_is_better = CASE WHEN $4 = 'time' THEN TRUE ELSE COALESCE($5, lower_is_better) END,
         distance_m = COALESCE($6, distance_m)
       WHERE id = $1
       RETURNING id, name, category, unit, lower_is_better, distance_m, coach_id`,
      [id, name || null, category || null, unit, typeof req.body?.lowerIsBetter === "boolean" ? req.body.lowerIsBetter : null, distance]
    );
    const b = r.rows[0];
    return res.json({
      id: Number(b.id), name: b.name, category: b.category,
      unit: b.unit, lowerIsBetter: b.lower_is_better === true,
      distanceM: b.distance_m === null ? null : Number(b.distance_m),
      builtIn: b.coach_id === null,
    });
  } catch (err) {
    console.error("Update benchmark type error:", err);
    return res.status(500).json({ error: "Could not update that benchmark" });
  }
});

// Archive rather than delete, so existing results keep their label.
app.delete("/benchmark-types/:id", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const id = Number(req.params.id);
    const own = await pool.query(`SELECT coach_id FROM benchmark_types WHERE id = $1`, [id]);
    if (!own.rows.length) return res.status(404).json({ error: "Benchmark not found" });
    if (own.rows[0].coach_id === null) return res.status(403).json({ error: "Built-in benchmarks can't be removed." });
    if (own.rows[0].coach_id !== req.user.id && req.user.role !== "admin") {
      return res.status(403).json({ error: "That benchmark belongs to another coach." });
    }
    await pool.query(`UPDATE benchmark_types SET archived = TRUE WHERE id = $1`, [id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Archive benchmark type error:", err);
    return res.status(500).json({ error: "Could not remove that benchmark" });
  }
});

// Every result for an athlete, plus the current best per benchmark — which is
// what percentage-based programming resolves against.
app.get("/benchmarks/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const athleteId = Number(req.params.athleteId);
    const types = await benchmarkTypesFor(req.user, athleteId);
    const byId = new Map(types.map((t) => [String(t.id), t]));

    const r = await pool.query(
      `SELECT br.id, br.benchmark_id, br.value, br.date::text AS date, br.notes,
              br.recorded_by, br.created_at, u.name AS recorded_by_name
         FROM benchmark_results br
         LEFT JOIN users u ON u.id = br.recorded_by
        WHERE br.athlete_id = $1
        ORDER BY br.date ASC`,
      [athleteId]
    );

    const results = r.rows
      .filter((x) => byId.has(String(x.benchmark_id)))
      .map((x) => ({
        id: Number(x.id),
        benchmarkId: Number(x.benchmark_id),
        value: Number(x.value),
        date: x.date,
        notes: x.notes || null,
        recordedBy: x.recorded_by,
        recordedByName: x.recorded_by_name || null,
      }));

    // Best and latest per benchmark. "Best" respects lower_is_better, so a
    // faster 2k wins and a heavier squat wins.
    const bests = {};
    for (const t of types) {
      const mine = results.filter((x) => x.benchmarkId === Number(t.id));
      if (!mine.length) continue;
      const lower = t.lower_is_better === true;
      const best = mine.reduce((a, b) => {
        if (a === null) return b;
        return lower ? (b.value < a.value ? b : a) : (b.value > a.value ? b : a);
      }, null);
      const latest = mine[mine.length - 1];
      bests[String(t.id)] = {
        benchmarkId: Number(t.id),
        name: t.name,
        unit: t.unit,
        lowerIsBetter: lower,
        // Carried through so the app can turn a whole-test time into a pace.
        distanceM: t.distance_m === null || t.distance_m === undefined ? null : Number(t.distance_m),
        best: best.value,
        bestDate: best.date,
        latest: latest.value,
        latestDate: latest.date,
        count: mine.length,
      };
    }

    return res.json({
      types: types.map((b) => ({
        id: Number(b.id), name: b.name, category: b.category || "General",
        unit: b.unit, lowerIsBetter: b.lower_is_better === true,
        distanceM: b.distance_m === null || b.distance_m === undefined ? null : Number(b.distance_m),
        builtIn: b.coach_id === null,
      })),
      results,
      bests,
    });
  } catch (err) {
    console.error("Get benchmarks error:", err);
    return res.status(500).json({ error: "Could not load benchmark results" });
  }
});

// Record a result. Either the athlete or their coach can log one, and the date
// is free so historic results can be backfilled.
app.post("/benchmarks/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    const athleteId = Number(req.params.athleteId);
    const benchmarkId = Number(req.body?.benchmarkId);
    const date = String(req.body?.date || "");
    if (!Number.isFinite(benchmarkId)) return res.status(400).json({ error: "benchmarkId is required" });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date (YYYY-MM-DD) is required" });

    // The benchmark must be one this athlete can actually see.
    const types = await benchmarkTypesFor(req.user, athleteId);
    const type = types.find((t) => Number(t.id) === benchmarkId);
    if (!type) return res.status(404).json({ error: "Benchmark not found" });

    const value = Number(req.body?.value);
    if (!Number.isFinite(value) || value <= 0) return res.status(400).json({ error: "Enter a value greater than zero." });
    if (value > 100000) return res.status(400).json({ error: "That value looks wrong — check the units." });

    const r = await pool.query(
      `INSERT INTO benchmark_results (athlete_id, benchmark_id, value, date, notes, recorded_by)
       VALUES ($1, $2, $3, $4::date, $5, $6)
       ON CONFLICT (athlete_id, benchmark_id, date)
       DO UPDATE SET value = EXCLUDED.value, notes = EXCLUDED.notes,
                     recorded_by = EXCLUDED.recorded_by, created_at = NOW()
       RETURNING id, benchmark_id, value, date::text AS date, notes`,
      [
        athleteId, benchmarkId,
        Math.round(value * 100) / 100,
        date,
        req.body?.notes ? String(req.body.notes).slice(0, 500) : null,
        req.user.id,
      ]
    );
    const row = r.rows[0];

    // Tell the athlete when their coach logged it for them.
    if (req.user.id !== athleteId) {
      sendPushToUser(
        athleteId,
        "New benchmark result",
        `${type.name}: ${formatBenchmarkValue(Number(row.value), type.unit)}`,
        { type: "benchmark", benchmarkId: String(benchmarkId) }
      );
    }

    return res.status(201).json({
      id: Number(row.id),
      benchmarkId: Number(row.benchmark_id),
      value: Number(row.value),
      date: row.date,
      notes: row.notes || null,
    });
  } catch (err) {
    console.error("Save benchmark result error:", err);
    return res.status(500).json({ error: "Could not save that result" });
  }
});

app.delete("/benchmarks/:athleteId/:id", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureBenchmarkTables();
    await pool.query(
      `DELETE FROM benchmark_results WHERE id = $1 AND athlete_id = $2`,
      [Number(req.params.id), Number(req.params.athleteId)]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete benchmark result error:", err);
    return res.status(500).json({ error: "Could not delete that result" });
  }
});

// Shared display helper — kg to one decimal, time as m:ss.
function formatBenchmarkValue(value, unit) {
  if (!Number.isFinite(value)) return "—";
  if (unit === "time") {
    const total = Math.round(value);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const sec = total % 60;
    return h > 0
      ? `${h}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`
      : `${m}:${String(sec).padStart(2, "0")}`;
  }
  const rounded = Math.round(value * 10) / 10;
  const n = Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(1);
  return unit === "reps" ? n : `${n}${unit}`;
}

// ─────────────────────────────────────────────────────────────────────────────
// HABITS (Wellbeing) — coach sets habits per athlete; athlete RAG-rates daily.
// ─────────────────────────────────────────────────────────────────────────────
// Habits are a LIST rather than a single owned plan, so a coach's habits and
// the athlete's own can sit side by side. created_by records who added each
// one, and that decides who may remove it: a coach can't delete a habit the
// athlete set for themselves, and the athlete can't delete the coach's.
// Admins can remove either.
app.get("/habits/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT id, title, active, created_by, created_at FROM habits
       WHERE athlete_id = $1 AND active = TRUE ORDER BY id ASC`,
      [athleteId]
    );
    const isStaff = req.user.role === "coach" || req.user.role === "admin";
    return res.json(
      result.rows.map((h) => {
        const owner = h.created_by === null || h.created_by === undefined ? null : Number(h.created_by);
        return {
          ...h,
          // True when the athlete added this one themselves.
          selfAdded: owner !== null && owner === athleteId,
          // Who may remove it. A null owner means a habit created before this
          // column was populated — only a coach could add one back then, so
          // staff keep the ability to clear it rather than it becoming stuck.
          canDelete:
            req.user.role === "admin" ||
            (owner !== null && owner === req.user.id) ||
            (owner === null && isStaff),
        };
      })
    );
  } catch (err) {
    console.error("Get habits error:", err);
    return res.status(500).json({ error: "Could not fetch habits" });
  }
});

app.post("/habits/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const title = String(req.body?.title || "").trim().slice(0, 140);
    if (!title) return res.status(400).json({ error: "Give the habit a name." });

    // Keep the list usable rather than letting it grow without limit.
    const count = await pool.query(
      `SELECT COUNT(*)::int AS n FROM habits WHERE athlete_id = $1 AND active = TRUE`,
      [athleteId]
    );
    if ((count.rows[0]?.n || 0) >= 30) {
      return res.status(400).json({ error: "That's 30 habits already — remove one before adding another." });
    }

    // Don't silently create a duplicate of something already being tracked.
    const dupe = await pool.query(
      `SELECT id FROM habits WHERE athlete_id = $1 AND active = TRUE AND LOWER(title) = LOWER($2)`,
      [athleteId, title]
    );
    if (dupe.rows.length) return res.status(409).json({ error: "You're already tracking that one." });

    const result = await pool.query(
      `INSERT INTO habits (athlete_id, title, created_by) VALUES ($1, $2, $3)
       RETURNING id, title, active, created_by, created_at`,
      [athleteId, title, req.user.id]
    );
    const h = result.rows[0];

    // Let the athlete know when their coach has added one for them.
    if (req.user.id !== athleteId) {
      sendPushToUser(athleteId, "New habit to track", title, { type: "habit" });
    }

    return res.status(201).json({
      ...h,
      selfAdded: Number(h.created_by) === athleteId,
      canDelete: true,
    });
  } catch (err) {
    console.error("Create habit error:", err);
    return res.status(500).json({ error: "Could not create habit" });
  }
});

app.delete("/habits/:athleteId/:id", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const id = Number(req.params.id);

    const row = await pool.query(
      `SELECT created_by FROM habits WHERE athlete_id = $1 AND id = $2 AND active = TRUE`,
      [athleteId, id]
    );
    if (!row.rows.length) return res.status(404).json({ error: "Habit not found" });

    const raw = row.rows[0].created_by;
    const owner = raw === null || raw === undefined ? null : Number(raw);
    const isAdmin = req.user.role === "admin";
    const isStaff = isAdmin || req.user.role === "coach";
    // A null owner is a legacy coach-created habit (see the GET above).
    const allowed =
      isAdmin ||
      (owner !== null && owner === req.user.id) ||
      (owner === null && isStaff);
    if (!allowed) {
      return res.status(403).json({
        error: owner === athleteId
          ? "Your client added this habit themselves — only they can remove it."
          : "Your coach set this habit. Message them to have it removed.",
      });
    }

    // Soft-delete so historical ratings keep their context.
    await pool.query(`UPDATE habits SET active = FALSE WHERE athlete_id = $1 AND id = $2`, [athleteId, id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete habit error:", err);
    return res.status(500).json({ error: "Could not delete habit" });
  }
});

// Ratings for a date range: returns [{habit_id, date, rating}]
app.get("/habit-ratings/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;
    let q = `SELECT habit_id, date::text AS date, rating FROM habit_ratings WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC`;
    const result = await pool.query(q, params);
    return res.json(result.rows);
  } catch (err) {
    console.error("Get habit ratings error:", err);
    return res.status(500).json({ error: "Could not fetch habit ratings" });
  }
});

// Athlete rates a habit for a date. Body: { habitId, date, rating: 'R'|'A'|'G' }
app.put("/habit-ratings/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const habitId = Number(req.body?.habitId);
    const date = String(req.body?.date || "");
    const rating = String(req.body?.rating || "").toUpperCase();
    if (!habitId || !date || !["R", "A", "G"].includes(rating)) {
      return res.status(400).json({ error: "habitId, date and rating (R/A/G) required" });
    }
    // Confirm the habit belongs to this athlete.
    const h = await pool.query(`SELECT id FROM habits WHERE id = $1 AND athlete_id = $2`, [habitId, athleteId]);
    if (!h.rows[0]) return res.status(404).json({ error: "Habit not found" });
    await pool.query(
      `INSERT INTO habit_ratings (habit_id, athlete_id, date, rating, updated_at)
       VALUES ($1, $2, $3::date, $4, NOW())
       ON CONFLICT (habit_id, date)
       DO UPDATE SET rating = EXCLUDED.rating, updated_at = NOW()`,
      [habitId, athleteId, date, rating]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Rate habit error:", err);
    return res.status(500).json({ error: "Could not save rating" });
  }
});

// End a recurring series from a given date forward (past occurrences stay).
app.delete("/checkins/:athleteId/series/:seriesId", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    const from = req.query.from && /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from))
      ? String(req.query.from)
      : new Date().toISOString().slice(0, 10);
    const r = await pool.query(
      `DELETE FROM coach_checkins WHERE athlete_id = $1 AND series_id = $2 AND date >= $3::date`,
      [athleteId, String(req.params.seriesId), from]
    );
    return res.json({ ok: true, removed: r.rowCount });
  } catch (err) {
    console.error("End check-in series error:", err);
    return res.status(500).json({ error: "Could not end the series" });
  }
});

app.delete("/checkins/:athleteId/:id", requireAuth, requireCoach, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const id = Number(req.params.id);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });

    await pool.query('DELETE FROM coach_checkins WHERE id = $1 AND athlete_id = $2', [id, athleteId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete checkin error:", err);
    return res.status(500).json({ error: "Could not delete check-in" });
  }
});


// ─────────────────────────────────────────────────────────────────────────────
// MEAL PLANS
// ─────────────────────────────────────────────────────────────────────────────
app.get("/meal-plans/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const result = await pool.query(
      `SELECT plan FROM meal_plans WHERE athlete_id = $1`,
      [athleteId]
    );
    if (!result.rows[0]) return res.json({ plan: null });
    return res.json({ plan: result.rows[0].plan });
  } catch (err) {
    console.error("Get meal plan error:", err);
    return res.status(500).json({ error: "Could not fetch meal plan" });
  }
});

app.put("/meal-plans/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const plan = req.body?.plan;
    if (!plan || typeof plan !== "object") {
      return res.status(400).json({ error: "Plan object is required" });
    }

    await pool.query(
      `INSERT INTO meal_plans (athlete_id, plan, updated_by, updated_at)
       VALUES ($1, $2::jsonb, $3, NOW())
       ON CONFLICT (athlete_id)
       DO UPDATE SET plan = EXCLUDED.plan, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [athleteId, JSON.stringify(plan), req.user.id]
    );

    return res.json({ ok: true });
  } catch (err) {
    console.error("Save meal plan error:", err);
    return res.status(500).json({ error: "Could not save meal plan" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────────
// FOOD LOGS (Manual foods + per-item macros) — date based
// Stores the list of foods logged for a day so the UI can rebuild the diary on re-login.
//
// Shape: { date:'YYYY-MM-DD', foods:[{ id, name, grams, calories, protein_g, carbs_g, fat_g, source, created_at }] }
// ─────────────────────────────────────────────────────────────────────────────
app.get("/food-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;

    let q = `SELECT date::text AS date, foods, updated_at
             FROM food_logs
             WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date DESC`;

    const result = await pool.query(q, params);
    return res.json(result.rows.map(r => ({ ...r, foods: r.foods || [] })));
  } catch (err) {
    console.error("Get food logs error:", err);
    return res.status(500).json({ error: "Could not fetch food logs" });
  }
});

app.put("/food-logs/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { date, foods } = req.body || {};
    if (!date || typeof date !== "string") return res.status(400).json({ error: "date (YYYY-MM-DD) is required" });
    if (!Array.isArray(foods)) return res.status(400).json({ error: "foods must be an array" });

    // Normalize items a bit
    const norm = foods.map((f) => ({
      id: f.id || null,
      name: String(f.name || "").slice(0, 120),
      grams: Number(f.grams || 0),
      calories: Number(f.calories || 0),
      protein_g: Number(f.protein_g ?? f.protein ?? 0),
      carbs_g: Number(f.carbs_g ?? f.carbs ?? 0),
      fat_g: Number(f.fat_g ?? f.fat ?? 0),
      meal: String(f.meal || "Snack").slice(0, 24),
      source: String(f.source || "manual").slice(0, 24),
      created_at: f.created_at || null,
    }));

    await pool.query(
      `INSERT INTO food_logs (athlete_id, date, foods, updated_by, updated_at)
       VALUES ($1, $2::date, $3::jsonb, $4, NOW())
       ON CONFLICT (athlete_id, date)
       DO UPDATE SET foods = EXCLUDED.foods, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [athleteId, date, JSON.stringify(norm), req.user.id]
    );

    const result = await pool.query(
      `SELECT date::text AS date, foods, updated_at
       FROM food_logs
       WHERE athlete_id=$1 AND date=$2::date`,
      [athleteId, date]
    );

    return res.json({ ...result.rows[0], foods: result.rows[0]?.foods || [] });
  } catch (err) {
    console.error("Save food logs error:", err);
    return res.status(500).json({ error: "Could not save food logs" });
  }
});

// Delete a single date's food log entirely (for "clear day" UI)
app.delete("/food-logs/:athleteId/:date", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const date = String(req.params.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: "date must be YYYY-MM-DD" });
    await pool.query(`DELETE FROM food_logs WHERE athlete_id=$1 AND date=$2::date`, [athleteId, date]);
    return res.json({ ok: true, deleted: { athleteId, date } });
  } catch (err) {
    console.error("Delete food log error:", err);
    return res.status(500).json({ error: "Could not delete food log" });
  }
});

// Purge food log entries by source label (e.g. "mfp"). Strips matching items
// from each day's foods array; deletes the day row entirely if empty after.
// Useful for cleaning up legacy MFP imports that the coach/athlete no longer wants.
app.delete("/food-logs/:athleteId/source/:source", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const source = String(req.params.source || "").toLowerCase();
    if (!source) return res.status(400).json({ error: "source is required" });
    const rows = await pool.query(
      `SELECT date::text AS date, foods FROM food_logs WHERE athlete_id=$1`,
      [athleteId]
    );
    let stripped = 0, daysAffected = 0, daysDeleted = 0;
    for (const row of rows.rows) {
      const original = Array.isArray(row.foods) ? row.foods : [];
      const filtered = original.filter(f => String(f.source || "").toLowerCase() !== source);
      if (filtered.length === original.length) continue;
      stripped += original.length - filtered.length;
      daysAffected += 1;
      if (filtered.length === 0) {
        await pool.query(`DELETE FROM food_logs WHERE athlete_id=$1 AND date=$2::date`, [athleteId, row.date]);
        daysDeleted += 1;
      } else {
        await pool.query(
          `UPDATE food_logs SET foods=$1::jsonb, updated_at=NOW() WHERE athlete_id=$2 AND date=$3::date`,
          [JSON.stringify(filtered), athleteId, row.date]
        );
      }
    }
    return res.json({ ok: true, source, stripped, daysAffected, daysDeleted });
  } catch (err) {
    console.error("Purge food log by source error:", err);
    return res.status(500).json({ error: "Could not purge by source" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// CALENDAR EVENTS (Athlete-created + coach-created) — date/time based
// ─────────────────────────────────────────────────────────────────────────────
app.get("/calendar-events/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const start = req.query.start ? String(req.query.start) : null;
    const end = req.query.end ? String(req.query.end) : null;

    let q = `SELECT id, date::text AS date, title, start_iso AS "startISO", end_iso AS "endISO", notes, created_by AS "createdBy", created_at
             FROM calendar_events
             WHERE athlete_id = $1`;
    const params = [athleteId];
    if (start) { params.push(start); q += ` AND date >= $${params.length}::date`; }
    if (end) { params.push(end); q += ` AND date <= $${params.length}::date`; }
    q += ` ORDER BY date ASC, start_iso ASC, id ASC`;

    const result = await pool.query(q, params);
    return res.json(result.rows);
  } catch (err) {
    console.error("Get calendar events error:", err);
    return res.status(500).json({ error: "Could not fetch calendar events" });
  }
});

app.post("/calendar-events/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { date, title, startISO, endISO, notes } = req.body || {};
    if (!date || typeof date !== "string") return res.status(400).json({ error: "date (YYYY-MM-DD) is required" });
    if (!title) return res.status(400).json({ error: "title is required" });

    const t = String(title).slice(0, 120);
    const s = startISO ? String(startISO).slice(0, 32) : null;
    const e = endISO ? String(endISO).slice(0, 32) : null;
    const n = notes ? String(notes).slice(0, 2000) : null;

    const result = await pool.query(
      `INSERT INTO calendar_events (athlete_id, date, title, start_iso, end_iso, notes, created_by, created_at)
       VALUES ($1, $2::date, $3, $4, $5, $6, $7, NOW())
       RETURNING id, date::text AS date, title, start_iso AS "startISO", end_iso AS "endISO", notes, created_by AS "createdBy", created_at`,
      [athleteId, date, t, s, e, n, req.user.id]
    );
    return res.json(result.rows[0]);
  } catch (err) {
    console.error("Create calendar event error:", err);
    return res.status(500).json({ error: "Could not create calendar event" });
  }
});

app.delete("/calendar-events/:athleteId/:id", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ error: "Invalid event id" });

    // allow deletion if self or coach of athlete (already checked)
    await pool.query(`DELETE FROM calendar_events WHERE athlete_id=$1 AND id=$2`, [athleteId, id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete calendar event error:", err);
    return res.status(500).json({ error: "Could not delete calendar event" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Coach management (admin only)
// ─────────────────────────────────────────────────────────────────────────────
app.get("/admin/coaches", requireAuth, requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, email, name, role, sport, avatar_url, created_at
       FROM users
       WHERE role IN ('coach','admin')
       ORDER BY name ASC`
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Get coaches error:", err);
    return res.status(500).json({ error: "Could not fetch coaches" });
  }
});

app.post("/admin/coaches", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { email, name, password, role } = req.body || {};
    if (!email || !name || !password) {
      return res.status(400).json({ error: "Email, name and password are required" });
    }
    const existing = await pool.query("SELECT id FROM users WHERE email = $1", [
      String(email).toLowerCase().trim(),
    ]);
    if (existing.rows[0]) {
      return res.status(409).json({ error: "An account with that email already exists" });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const coachRole = role === "admin" ? "admin" : "coach";
    const result = await pool.query(
      `INSERT INTO users (email, password_hash, name, role, created_at)
       VALUES ($1, $2, $3, $4, NOW())
       RETURNING id, email, name, role, created_at`,
      [String(email).toLowerCase().trim(), passwordHash, name, coachRole]
    );
    return res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error("Create coach error:", err);
    return res.status(500).json({ error: "Could not create coach" });
  }
});

app.delete("/admin/coaches/:coachId", requireAuth, requireAdmin, async (req, res) => {
  try {
    const coachId = Number(req.params.coachId);
    if (!Number.isInteger(coachId) || coachId <= 0) return res.status(400).json({ error: "Invalid coach id" });
    // Don't let admin delete themselves
    if (coachId === req.user.id) return res.status(400).json({ error: "Cannot delete your own account" });
    // Check the target is actually a coach/admin
    const check = await pool.query("SELECT role FROM users WHERE id = $1", [coachId]);
    if (!check.rows[0] || !['coach','admin'].includes(check.rows[0].role)) {
      return res.status(404).json({ error: "Coach not found" });
    }
    // Unassign athletes (set coach_id to null) rather than deleting them
    await pool.query("UPDATE users SET coach_id = NULL WHERE coach_id = $1", [coachId]);
    await pool.query("DELETE FROM users WHERE id = $1", [coachId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete coach error:", err);
    return res.status(500).json({ error: "Could not delete coach" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// MESSAGES — ensure table exists (called before every messages query)
// ─────────────────────────────────────────────────────────────────────────────
let messagesTableReady = false;
async function ensureMessagesTable() {
  if (messagesTableReady) return;
  try {
    await pool.query(`SELECT from_id, to_id, content FROM messages LIMIT 0`);
  } catch (e) {
    console.log("⚠️  Messages table missing, creating...");
    try { await pool.query(`DROP TABLE IF EXISTS messages`); } catch {}
    await pool.query(`
      CREATE TABLE messages (
        id BIGSERIAL PRIMARY KEY,
        from_id INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        is_read BOOLEAN DEFAULT FALSE,
        message_type VARCHAR(20) DEFAULT 'chat',
        checkin_id INTEGER,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    console.log("✅ Messages table created");
  }
  try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS message_type VARCHAR(20) DEFAULT 'chat'`); } catch (_) {}
  try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS checkin_id INTEGER`); } catch (_) {}
  try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS thread_id BIGINT`); } catch (_) {}
  try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS subject TEXT`); } catch (_) {}
  messagesTableReady = true;
}

// ─────────────────────────────────────────────────────────────────────────────
// MESSAGES (coach <-> athlete)
// ─────────────────────────────────────────────────────────────────────────────

// Resolve a broadcast audience to a list of recipient user ids.
//
//   "clients"  — only the people on this coach's roster (the original behaviour)
//   "coached"  — every account that has a coach, whoever it is
//   "all"      — every account, including self-signups with no coach
//   "selected" — the explicit ids passed in recipientIds
//
// Staff accounts (coach/admin) and paused accounts are never included, and the
// sender is never messaged by themselves.
async function resolveAudience(senderId, audience, recipientIds) {
  const aud = String(audience || "clients").toLowerCase();
  let sql, params;
  if (aud === "selected") {
    const ids = (Array.isArray(recipientIds) ? recipientIds : [])
      .map((n) => Number(n))
      .filter((n) => Number.isFinite(n) && n > 0)
      .slice(0, 5000);
    if (!ids.length) return { ids: [], aud };
    sql = `SELECT id FROM users
            WHERE id = ANY($1::int[]) AND role NOT IN ('coach','admin')
              AND COALESCE(active, TRUE) = TRUE AND id <> $2`;
    params = [ids, senderId];
  } else if (aud === "all") {
    sql = `SELECT id FROM users
            WHERE role NOT IN ('coach','admin')
              AND COALESCE(active, TRUE) = TRUE AND id <> $1`;
    params = [senderId];
  } else if (aud === "coached") {
    sql = `SELECT id FROM users
            WHERE role NOT IN ('coach','admin') AND coach_id IS NOT NULL
              AND COALESCE(active, TRUE) = TRUE AND id <> $1`;
    params = [senderId];
  } else {
    sql = `SELECT id FROM users
            WHERE coach_id = $1 AND role NOT IN ('coach','admin')
              AND COALESCE(active, TRUE) = TRUE`;
    params = [senderId];
  }
  const r = await pool.query(sql, params);
  return { ids: r.rows.map((x) => x.id), aud };
}

// Broadcast from a coach (MUST be before the :toId route).
//
// Body: { content, audience?, recipientIds?, subject? }
// audience defaults to "clients" so older app builds keep working unchanged.
app.post("/messages/broadcast", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureMessagesTable();
    const coachId = req.user.id;
    const { content, audience, recipientIds, subject } = req.body || {};
    if (!content || typeof content !== "string" || !content.trim()) {
      return res.status(400).json({ error: "Message content is required" });
    }

    const { ids, aud } = await resolveAudience(coachId, audience, recipientIds);
    if (!ids.length) {
      return res.status(400).json({ error: "No one matched that audience — nothing was sent." });
    }

    const msg = content.trim().slice(0, 5000);
    const subj = subject && String(subject).trim()
      ? String(subject).trim().slice(0, 120)
      : "📢 Announcement";

    let sent = 0;
    for (const id of ids) {
      // Two statements on purpose: a single INSERT…RETURNING wrapped in a CTE
      // that UPDATEs the same row does nothing, because the UPDATE can't see
      // rows the CTE just inserted. thread_id must be set in its own statement
      // or the broadcast has no thread and replies can't attach to it.
      const ins = await pool.query(
        `INSERT INTO messages (from_id, to_id, content, message_type, subject, created_at)
         VALUES ($1,$2,$3,'broadcast',$4,NOW())
         RETURNING id`,
        [coachId, id, msg, subj]
      );
      const newId = ins.rows[0]?.id;
      if (newId) await pool.query(`UPDATE messages SET thread_id = $1 WHERE id = $1`, [newId]);
      sent++;
    }

    // Notify all recipients (fire-and-forget).
    const coachName = (await pool.query("SELECT name FROM users WHERE id=$1", [coachId])).rows[0]?.name || "Your coach";
    sendPushToUsers(
      ids,
      `Message from ${coachName}`,
      msg.slice(0, 120),
      { type: "broadcast", fromId: String(coachId) }
    );
    return res.json({ ok: true, sent, audience: aud });
  } catch (err) {
    console.error("Broadcast error:", err);
    return res.status(500).json({ error: "Could not broadcast" });
  }
});

// Audience sizes, so the CMS can show "to 24 people" before sending.
app.get("/messages/audience-counts", requireAuth, requireCoach, async (req, res) => {
  try {
    const me = req.user.id;
    const r = await pool.query(
      `SELECT
         COUNT(*) FILTER (WHERE coach_id = $1)                       AS clients,
         COUNT(*) FILTER (WHERE coach_id IS NOT NULL)                AS coached,
         COUNT(*)                                                    AS all_users,
         COUNT(*) FILTER (WHERE coach_id IS NULL)                    AS unattached,
         COUNT(*) FILTER (WHERE marketing_opt_in IS TRUE)            AS opted_in
       FROM users
       WHERE role NOT IN ('coach','admin') AND COALESCE(active, TRUE) = TRUE`,
      [me]
    );
    const row = r.rows[0] || {};
    return res.json({
      clients: Number(row.clients || 0),
      coached: Number(row.coached || 0),
      all: Number(row.all_users || 0),
      unattached: Number(row.unattached || 0),
      optedIn: Number(row.opted_in || 0),
    });
  } catch (err) {
    console.error("Audience counts error:", err);
    return res.status(500).json({ error: "Could not load audience counts" });
  }
});

// Directory of every athlete account, so a coach can message specific people
// (including self-signups who aren't on anyone's roster) and claim unattached
// users onto their own roster.
//
// Query: ?q=search  &scope=all|mine|unattached|coached  &optedIn=1  &limit=
app.get("/users/directory", requireAuth, requireCoach, async (req, res) => {
  try {
    const q = String(req.query.q || "").trim().toLowerCase();
    const scope = String(req.query.scope || "all").toLowerCase();
    const optedIn = String(req.query.optedIn || "") === "1";
    const limit = Math.max(1, Math.min(500, Number(req.query.limit) || 200));

    const where = [`u.role NOT IN ('coach','admin')`];
    const params = [];
    if (scope === "mine") { params.push(req.user.id); where.push(`u.coach_id = $${params.length}`); }
    else if (scope === "unattached") where.push(`u.coach_id IS NULL`);
    else if (scope === "coached") where.push(`u.coach_id IS NOT NULL`);
    if (optedIn) where.push(`u.marketing_opt_in IS TRUE`);
    if (q) {
      params.push(`%${q}%`);
      where.push(`(LOWER(u.name) LIKE $${params.length} OR LOWER(u.email) LIKE $${params.length})`);
    }
    params.push(limit);

    const r = await pool.query(
      `SELECT u.id, u.name, u.email, u.coach_id, u.active, u.marketing_opt_in,
              u.signup_source, u.created_at,
              COALESCE(u.nutrition_enabled, TRUE) AS nutrition_enabled,
              u.programming_enabled,
              c.name AS coach_name
         FROM users u
         LEFT JOIN users c ON c.id = u.coach_id
        WHERE ${where.join(" AND ")}
        ORDER BY u.name ASC
        LIMIT $${params.length}`,
      params
    );
    return res.json(
      r.rows.map((x) => ({
        id: x.id,
        name: x.name,
        email: x.email,
        coachId: x.coach_id,
        coachName: x.coach_name,
        active: x.active !== false,
        marketingOptIn: x.marketing_opt_in === true,
        nutritionEnabled: x.nutrition_enabled !== false,
        programmingEnabled: x.programming_enabled === true,
        signupSource: x.signup_source || "coach",
        createdAt: x.created_at,
      }))
    );
  } catch (err) {
    console.error("Directory error:", err);
    return res.status(500).json({ error: "Could not load the user directory" });
  }
});

// Claim a self-signed-up user onto this coach's roster. Only works on an
// account with no coach — moving someone between coaches stays with the
// existing transfer endpoint so the handover stays deliberate.
app.post("/users/:id/claim", requireAuth, requireCoach, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const target = await pool.query(
      `SELECT id, name, coach_id, role FROM users WHERE id = $1`, [id]
    );
    const u = target.rows[0];
    if (!u || u.role === "coach" || u.role === "admin") {
      return res.status(404).json({ error: "User not found" });
    }
    if (u.coach_id) {
      return res.status(409).json({ error: "That account already has a coach — use Transfer instead." });
    }
    await pool.query(`UPDATE users SET coach_id = $1 WHERE id = $2`, [req.user.id, id]);
    const coachName = (await pool.query("SELECT name FROM users WHERE id=$1", [req.user.id])).rows[0]?.name || "A coach";
    sendPushToUser(id, "You have a coach", `${coachName} is now coaching you in No Rule Nutrition.`, { type: "coach-linked" });
    return res.json({ ok: true, id, coachId: req.user.id });
  } catch (err) {
    console.error("Claim user error:", err);
    return res.status(500).json({ error: "Could not add that account to your roster" });
  }
});

// Admin broadcast to ALL athletes across all coaches
app.post("/messages/broadcast-all", requireAuth, requireAdmin, async (req, res) => {
  try {
    await ensureMessagesTable();
    const adminId = req.user.id;
    const { content } = req.body || {};
    if (!content || typeof content !== "string" || !content.trim()) {
      return res.status(400).json({ error: "Message content is required" });
    }
    const athletes = await pool.query(
      `SELECT id FROM users WHERE role NOT IN ('coach','admin')`
    );
    const msg = content.trim().slice(0, 5000);
    let sent = 0;
    for (const a of athletes.rows) {
      // Same two-statement fix as /messages/broadcast — see the note there.
      const ins = await pool.query(
        `INSERT INTO messages (from_id, to_id, content, message_type, subject, created_at)
         VALUES ($1,$2,$3,'broadcast','📢 Announcement',NOW())
         RETURNING id`,
        [adminId, a.id, msg]
      );
      const newId = ins.rows[0]?.id;
      if (newId) await pool.query(`UPDATE messages SET thread_id = $1 WHERE id = $1`, [newId]);
      sent++;
    }
    // Notify all recipients of the admin broadcast (fire-and-forget).
    sendPushToUsers(
      athletes.rows.map((a) => a.id),
      "Announcement",
      msg.slice(0, 120),
      { type: "broadcast", fromId: String(adminId) }
    );
    return res.json({ ok: true, sent });
  } catch (err) {
    console.error("Broadcast-all error:", err);
    return res.status(500).json({ error: "Could not broadcast to all" });
  }
});

// List conversations (distinct partners) with names — for separate coach/athlete threads
app.get("/conversations", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    const me = req.user.id;
    const result = await pool.query(`
      SELECT DISTINCT u.id AS "otherId", u.name AS "otherName", u.role
      FROM messages m
      JOIN users u ON u.id = (CASE WHEN m.from_id = $1 THEN m.to_id ELSE m.from_id END)
      WHERE m.from_id = $1 OR m.to_id = $1
      ORDER BY "otherName"
    `, [me]);
    const out = [];
    for (const row of result.rows) {
      const last = await pool.query(
        `SELECT content, created_at FROM messages
         WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1)
         ORDER BY created_at DESC LIMIT 1`,
        [me, row.otherId]
      );
      const unread = await pool.query(
        `SELECT COUNT(*)::int AS c FROM messages WHERE from_id=$1 AND to_id=$2 AND is_read=FALSE`,
        [row.otherId, me]
      );
      out.push({
        otherId: row.otherId,
        otherName: row.otherName,
        role: row.role,
        lastMessage: last.rows[0]?.content?.slice(0, 80) || null,
        lastAt: last.rows[0]?.created_at || null,
        unreadCount: unread.rows[0]?.c || 0,
      });
    }
    return res.json(out);
  } catch (err) {
    console.error("Conversations error:", err);
    return res.status(500).json({ error: "Could not fetch conversations" });
  }
});

// Unread count for current user
app.get("/messages-unread", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    // Try is_read first, fall back to "read"
    let result;
    try {
      result = await pool.query(
        `SELECT from_id AS "fromId", COUNT(*)::int AS count FROM messages WHERE to_id=$1 AND is_read=FALSE GROUP BY from_id`,
        [req.user.id]
      );
    } catch {
      result = await pool.query(
        `SELECT from_id AS "fromId", COUNT(*)::int AS count FROM messages WHERE to_id=$1 AND "read"=FALSE GROUP BY from_id`,
        [req.user.id]
      );
    }
    return res.json(result.rows);
  } catch (err) {
    return res.status(500).json({ error: "Could not fetch unread counts" });
  }
});

app.get("/messages/threads/:otherId", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    const me = req.user.id;
    const other = Number(req.params.otherId);
    if (!Number.isInteger(other)) return res.status(400).json({ error: "Invalid user id" });

    // Discover which optional columns exist (so we don't blow up on older schemas)
    const cols = await pool.query(
      `SELECT column_name FROM information_schema.columns WHERE table_name = 'messages'`
    );
    const colSet = new Set(cols.rows.map(r => r.column_name));
    const hasSubject = colSet.has("subject");
    const hasThreadId = colSet.has("thread_id");
    const hasIsRead = colSet.has("is_read");

    // Pull all messages between me and the other user, then group in JS
    const selectCols = [
      "id", "from_id", "to_id", "content", "created_at",
      hasSubject ? "subject" : "NULL::text AS subject",
      hasThreadId ? "thread_id" : "NULL::bigint AS thread_id",
      hasIsRead ? "is_read" : "TRUE AS is_read",
    ].join(", ");

    const result = await pool.query(
      `SELECT ${selectCols}
       FROM messages
       WHERE (from_id = $1 AND to_id = $2)
          OR (from_id = $2 AND to_id = $1)
       ORDER BY created_at ASC`,
      [me, other]
    );

    // Group by effective thread id
    const groups = new Map();
    for (const m of result.rows) {
      const tid = m.thread_id ? Number(m.thread_id) : -Number(m.id);
      let g = groups.get(tid);
      if (!g) {
        g = {
          threadId: tid,
          subject: m.subject || "Conversation",
          lastAt: m.created_at,
          lastMessage: m.content,
          unreadCount: 0,
          messageCount: 0,
          otherId: other,
        };
        groups.set(tid, g);
      }
      g.messageCount += 1;
      if (new Date(m.created_at) >= new Date(g.lastAt)) {
        g.lastAt = m.created_at;
        g.lastMessage = m.content;
      }
      if (m.subject && (!g.subject || g.subject === "Conversation")) g.subject = m.subject;
      if (m.is_read === false && Number(m.to_id) === me) g.unreadCount += 1;
    }

    const out = Array.from(groups.values()).sort((a, b) => new Date(b.lastAt) - new Date(a.lastAt));
    return res.json(out);
  } catch (err) {
    console.error("Threads list error:", err);
    return res.status(500).json({ error: "Could not fetch threads", detail: err.message });
  }
});

// Delete an entire thread for both sides. Either participant can do this.
// threadId > 0 = real thread; negative = legacy single-message thread.
app.delete("/messages/threads/:otherId/:threadId", requireAuth, async (req, res) => {
  try {
    const me = req.user.id;
    const other = Number(req.params.otherId);
    const threadId = Number(req.params.threadId);
    if (!Number.isInteger(other) || !Number.isInteger(threadId)) {
      return res.status(400).json({ error: "Invalid ids" });
    }
    let ids = [];
    if (threadId > 0) {
      const r = await pool.query(
        `SELECT id FROM messages WHERE thread_id = $1
           AND ((from_id = $2 AND to_id = $3) OR (from_id = $3 AND to_id = $2))`,
        [threadId, me, other]
      );
      ids = r.rows.map((x) => x.id);
    } else {
      const r = await pool.query(
        `SELECT id FROM messages WHERE id = $1
           AND ((from_id = $2 AND to_id = $3) OR (from_id = $3 AND to_id = $2))`,
        [-threadId, me, other]
      );
      ids = r.rows.map((x) => x.id);
    }
    if (!ids.length) return res.status(404).json({ error: "Thread not found" });
    await pool.query("DELETE FROM message_reactions WHERE message_id = ANY($1::bigint[])", [ids]).catch(() => {});
    await pool.query("DELETE FROM messages WHERE id = ANY($1::bigint[])", [ids]);
    return res.json({ ok: true, deleted: ids.length });
  } catch (err) {
    console.error("Delete thread error:", err);
    return res.status(500).json({ error: "Could not delete thread" });
  }
});

// Delete a message. Only the SENDER can delete, and it is removed for both
// sides (hard delete, reactions included).
app.delete("/messages/:messageId", requireAuth, async (req, res) => {
  try {
    const messageId = Number(req.params.messageId);
    if (!Number.isInteger(messageId)) return res.status(400).json({ error: "Invalid message id" });
    const me = req.user.id;
    const m = await pool.query("SELECT from_id FROM messages WHERE id = $1", [messageId]);
    const row = m.rows[0];
    if (!row) return res.status(404).json({ error: "Message not found" });
    if (Number(row.from_id) !== Number(me)) {
      return res.status(403).json({ error: "You can only delete messages you sent" });
    }
    await pool.query("DELETE FROM message_reactions WHERE message_id = $1", [messageId]).catch(() => {});
    await pool.query("DELETE FROM messages WHERE id = $1", [messageId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete message error:", err);
    return res.status(500).json({ error: "Could not delete message" });
  }
});

// React to a message with an emoji. One reaction per user per message:
// sending a new emoji replaces the old one; sending emoji: null removes it.
app.put("/messages/:messageId/reaction", requireAuth, async (req, res) => {
  try {
    const messageId = Number(req.params.messageId);
    if (!Number.isInteger(messageId)) return res.status(400).json({ error: "Invalid message id" });
    const me = req.user.id;
    // Only the two participants of a message can react to it.
    const m = await pool.query("SELECT from_id, to_id FROM messages WHERE id = $1", [messageId]);
    const row = m.rows[0];
    if (!row || (row.from_id !== me && row.to_id !== me)) {
      return res.status(404).json({ error: "Message not found" });
    }
    const emoji = req.body?.emoji ? String(req.body.emoji).slice(0, 8) : null;
    if (!emoji) {
      await pool.query("DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2", [messageId, me]);
      return res.json({ ok: true, removed: true });
    }
    await pool.query(
      `INSERT INTO message_reactions (message_id, user_id, emoji)
       VALUES ($1, $2, $3)
       ON CONFLICT (message_id, user_id) DO UPDATE SET emoji = EXCLUDED.emoji, created_at = NOW()`,
      [messageId, me, emoji]
    );
    return res.json({ ok: true, emoji });
  } catch (err) {
    console.error("React to message error:", err);
    return res.status(500).json({ error: "Could not save reaction" });
  }
});

app.get("/messages/thread/:otherId/:threadId", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    const me = req.user.id;
    const other = Number(req.params.otherId);
    const threadId = Number(req.params.threadId);
    if (!Number.isInteger(other) || !Number.isInteger(threadId)) return res.status(400).json({ error: "Invalid id" });
    // If threadId is positive, it's a real thread_id. If negative, it refers to a legacy message (by -id).
    let sql, params;
    if (threadId > 0) {
      sql = `
        SELECT m.id, m.from_id AS "fromId", m.to_id AS "toId", m.content, m.subject,
               m.thread_id AS "threadId", m.created_at, m.message_type AS "messageType",
               u.name AS "fromName"
        FROM messages m
        LEFT JOIN users u ON u.id = m.from_id
        WHERE m.thread_id = $1
          AND ((m.from_id = $2 AND m.to_id = $3) OR (m.from_id = $3 AND m.to_id = $2))
        ORDER BY m.created_at ASC
      `;
      params = [threadId, me, other];
    } else {
      // legacy: a single message, stored as its own "thread" via negative id
      sql = `
        SELECT m.id, m.from_id AS "fromId", m.to_id AS "toId", m.content, m.subject,
               m.thread_id AS "threadId", m.created_at, m.message_type AS "messageType",
               u.name AS "fromName"
        FROM messages m
        LEFT JOIN users u ON u.id = m.from_id
        WHERE m.id = $1
          AND ((m.from_id = $2 AND m.to_id = $3) OR (m.from_id = $3 AND m.to_id = $2))
      `;
      params = [-threadId, me, other];
    }
    const result = await pool.query(sql, params);
    // Mark as read
    try {
      if (threadId > 0) {
        await pool.query(`UPDATE messages SET is_read = TRUE WHERE thread_id = $1 AND to_id = $2 AND is_read = FALSE`, [threadId, me]);
      } else {
        await pool.query(`UPDATE messages SET is_read = TRUE WHERE id = $1 AND to_id = $2 AND is_read = FALSE`, [-threadId, me]);
      }
    } catch {}

    // Attach reactions to each message.
    let reactionsByMsg = {};
    try {
      const ids = result.rows.map((r) => r.id);
      if (ids.length) {
        const rx = await pool.query(
          `SELECT message_id, user_id, emoji FROM message_reactions WHERE message_id = ANY($1::bigint[])`,
          [ids]
        );
        rx.rows.forEach((r) => {
          (reactionsByMsg[r.message_id] = reactionsByMsg[r.message_id] || []).push({ userId: r.user_id, emoji: r.emoji });
        });
      }
    } catch {}

    return res.json(result.rows.map(r => ({ ...r, fromName: r.fromName || "Unknown", reactions: reactionsByMsg[r.id] || [] })));
  } catch (err) {
    console.error("Thread fetch error:", err);
    return res.status(500).json({ error: "Could not fetch thread" });
  }
});

app.get("/messages/:otherId", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    const me = req.user.id;
    const other = Number(req.params.otherId);
    const typeFilter = req.query.type;
    let sql = `
      SELECT m.id, m.from_id AS "fromId", m.to_id AS "toId", m.content, m.created_at,
             m.message_type AS "messageType", m.checkin_id AS "checkinId",
             m.subject, m.thread_id AS "threadId",
             u.name AS "fromName"
       FROM messages m
       LEFT JOIN users u ON u.id = m.from_id
       WHERE (m.from_id=$1 AND m.to_id=$2) OR (m.from_id=$2 AND m.to_id=$1)
    `;
    const params = [me, other];
    if (typeFilter === "checkin") {
      sql += ` AND m.message_type = 'checkin'`;
    } else if (typeFilter === "chat") {
      sql += ` AND (m.message_type IN ('chat','broadcast') OR m.message_type IS NULL)`;
    }
    sql += ` ORDER BY m.created_at ASC`;
    const result = await pool.query(sql, params);
    // Attach reactions
    let reactionsByMsg = {};
    try {
      const ids = result.rows.map((r) => r.id);
      if (ids.length) {
        const rx = await pool.query(
          `SELECT message_id, user_id, emoji FROM message_reactions WHERE message_id = ANY($1::bigint[])`,
          [ids]
        );
        rx.rows.forEach((r) => {
          (reactionsByMsg[r.message_id] = reactionsByMsg[r.message_id] || []).push({ userId: r.user_id, emoji: r.emoji });
        });
      }
    } catch {}
    const rows = result.rows.map(r => ({
      ...r,
      fromName: r.fromName || "Unknown",
      messageType: r.messageType || "chat",
      reactions: reactionsByMsg[r.id] || [],
    }));
    try { await pool.query(`UPDATE messages SET is_read=TRUE WHERE from_id=$1 AND to_id=$2 AND is_read=FALSE`, [other, me]); }
    catch { try { await pool.query(`UPDATE messages SET "read"=TRUE WHERE from_id=$1 AND to_id=$2 AND "read"=FALSE`, [other, me]); } catch {} }
    return res.json(rows);
  } catch (err) {
    console.error("Get messages error:", err);
    return res.status(500).json({ error: "Could not fetch messages" });
  }
});

app.post("/messages/:toId", requireAuth, async (req, res) => {
  try {
    await ensureMessagesTable();
    const fromId = req.user.id;
    const toId = Number(req.params.toId);
    const { content, messageType, checkinId, threadId, subject } = req.body || {};
    if (!content || typeof content !== "string" || !content.trim()) {
      return res.status(400).json({ error: "Message content is required" });
    }
    const msgType = messageType === "checkin" ? "checkin" : "chat";
    const cleanSubject = subject ? String(subject).slice(0, 200) : null;
    const reqThreadId = Number.isInteger(Number(threadId)) && Number(threadId) > 0 ? Number(threadId) : null;

    const result = await pool.query(
      `INSERT INTO messages (from_id, to_id, content, message_type, checkin_id, thread_id, subject, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
       RETURNING id, from_id AS "fromId", to_id AS "toId", content, message_type AS "messageType",
                 checkin_id AS "checkinId", thread_id AS "threadId", subject, created_at`,
      [fromId, toId, content.trim().slice(0, 5000), msgType, checkinId || null, reqThreadId, cleanSubject]
    );
    let row = result.rows[0];

    // If no threadId provided, set thread_id = id so this message starts a new thread
    if (!reqThreadId) {
      await pool.query(`UPDATE messages SET thread_id = $1 WHERE id = $1`, [row.id]);
      row.threadId = row.id;
    }

    const fromUser = await pool.query("SELECT name FROM users WHERE id=$1", [fromId]);
    const fromName = fromUser.rows[0]?.name || "Unknown";

    // Notify the recipient (fire-and-forget; never blocks or breaks the reply).
    const preview = content.trim().slice(0, 120);
    sendPushToUser(
      toId,
      cleanSubject ? `${fromName}: ${cleanSubject}` : `New message from ${fromName}`,
      preview,
      { type: "message", fromId: String(fromId), threadId: String(row.threadId || row.id) }
    );

    // Email copy of the message (fire-and-forget, throttled to one email per
    // sender→recipient pair every 15 minutes so busy threads don't flood inboxes).
    if (shouldEmailMessage(fromId, toId)) {
      (async () => {
        try {
          const ru = await pool.query("SELECT email, name FROM users WHERE id = $1", [toId]);
          const recipient = ru.rows[0];
          if (!recipient?.email) return;
          const html = `
            <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto">
              <h2 style="color:#FF9A52">New message from ${fromName}</h2>
              ${cleanSubject ? `<p style="font-weight:bold">${cleanSubject}</p>` : ""}
              <div style="background:#f5f5f5;border-radius:8px;padding:14px 18px;margin:14px 0;white-space:pre-wrap">${content.trim().slice(0, 2000)}</div>
              <p style="color:#888;font-size:12px">Open the No Rule Nutrition app to reply. If more messages follow shortly, they won't each send a separate email.</p>
            </div>`;
          sendEmail(recipient.email, cleanSubject ? `${fromName}: ${cleanSubject}` : `New message from ${fromName}`, html);
        } catch (e) { console.error("Message email error:", e.message); }
      })();
    }

    return res.json({ ...row, fromName });
  } catch (err) {
    console.error("Send message error:", err);
    return res.status(500).json({ error: "Could not send message" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Coach overview with stats + reassign athletes
// ─────────────────────────────────────────────────────────────────────────────
app.get("/admin/coach-overview", requireAuth, requireAdmin, async (req, res) => {
  try {
    const coaches = await pool.query(
      `SELECT id, email, name, role FROM users WHERE role IN ('coach','admin') ORDER BY name`
    );
    const out = [];
    for (const c of coaches.rows) {
      const athleteCount = await pool.query(
        `SELECT COUNT(*)::int AS count FROM users WHERE coach_id=$1 AND role NOT IN ('coach','admin')`,
        [c.id]
      );
      // Average adherence for last 14 days
      const adherQ = await pool.query(
        `WITH dt AS (
           SELECT dt.athlete_id, dt.date, dt.calories AS consumed,
                  COALESCE(mp.calories, 2000) AS target
           FROM daily_totals dt
           JOIN users u ON u.id = dt.athlete_id AND u.coach_id = $1
           LEFT JOIN macro_plans mp ON mp.athlete_id = dt.athlete_id AND mp.day_of_week = (
             CASE EXTRACT(DOW FROM dt.date)
               WHEN 0 THEN 'SUN' WHEN 1 THEN 'MON' WHEN 2 THEN 'TUE' WHEN 3 THEN 'WED'
               WHEN 4 THEN 'THU' WHEN 5 THEN 'FRI' WHEN 6 THEN 'SAT' END)
           WHERE dt.date >= CURRENT_DATE - INTERVAL '14 days'
         )
         SELECT COUNT(*)::int AS total,
                SUM(CASE WHEN target>0 AND ABS(consumed-target)/target<=0.15 THEN 1 ELSE 0 END)::int AS adhered
         FROM dt WHERE target>0`,
        [c.id]
      );
      const total = adherQ.rows[0]?.total ?? 0;
      const adhered = adherQ.rows[0]?.adhered ?? 0;
      const adherencePct = total > 0 ? Math.round((adhered / total) * 100) : null;

      out.push({
        id: c.id, name: c.name, email: c.email, role: c.role,
        athleteCount: athleteCount.rows[0]?.count ?? 0,
        adherencePct,
      });
    }
    return res.json(out);
  } catch (err) {
    console.error("Coach overview error:", err);
    return res.status(500).json({ error: "Could not fetch overview" });
  }
});

// Get athletes for a specific coach (admin view)
app.get("/admin/coach/:coachId/athletes", requireAuth, requireAdmin, async (req, res) => {
  try {
    const coachId = Number(req.params.coachId);
    const result = await pool.query(
      `SELECT id, email, name, sport FROM users WHERE coach_id=$1 AND role NOT IN ('coach','admin') ORDER BY name`,
      [coachId]
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Coach athletes error:", err);
    return res.status(500).json({ error: "Could not fetch athletes" });
  }
});

// Reassign athlete to different coach
app.put("/admin/reassign", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { athleteId, newCoachId } = req.body || {};
    if (!athleteId || !newCoachId) return res.status(400).json({ error: "athleteId and newCoachId required" });
    // Verify target is a coach/admin
    const coach = await pool.query("SELECT id, role FROM users WHERE id=$1", [newCoachId]);
    if (!coach.rows[0] || !['coach','admin'].includes(coach.rows[0].role)) {
      return res.status(404).json({ error: "Target coach not found" });
    }
    await pool.query("UPDATE users SET coach_id=$1 WHERE id=$2", [newCoachId, athleteId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Reassign error:", err);
    return res.status(500).json({ error: "Could not reassign athlete" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ATHLETE SUMMARY — combined macro goals + week plan (athlete-facing)
// ─────────────────────────────────────────────────────────────────────────────
app.get("/athlete/:athleteId/macro-targets", requireAuth, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    if (req.user?.id !== athleteId) return res.status(403).json({ error: "Forbidden" });

    const plan = await pool.query(
      `SELECT day_of_week, calories, protein_g, carbs_g, fat_g
       FROM macro_plans WHERE athlete_id = $1`, [athleteId]);

    if (!plan.rows.length) return res.json({});

    const sum = plan.rows.reduce((a, r) => ({
      calories: a.calories + Number(r.calories || 0),
      protein: a.protein + Number(r.protein_g || 0),
      carbs: a.carbs + Number(r.carbs_g || 0),
      fat: a.fat + Number(r.fat_g || 0),
    }), { calories: 0, protein: 0, carbs: 0, fat: 0 });
    const n = Math.max(1, plan.rows.length);
    const macroGoals = {
      calories: Math.round(sum.calories / n),
      protein: Math.round(sum.protein / n),
      carbs: Math.round(sum.carbs / n),
      fat: Math.round(sum.fat / n),
    };
    return res.json({ macroGoals });
  } catch (err) {
    console.error("Athlete macro targets error:", err);
    return res.status(500).json({ error: "Could not fetch macro targets" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ATHLETE CALENDAR EVENTS (athlete-facing, legacy path)
// ─────────────────────────────────────────────────────────────────────────────
app.get("/athlete/:athleteId/calendar-events", requireAuth, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    if (req.user?.id !== athleteId) return res.status(403).json({ error: "Forbidden" });
    const result = await pool.query(
      `SELECT id, date::text AS date, title, start_iso AS "startISO", end_iso AS "endISO", notes, created_by AS "createdBy"
       FROM calendar_events WHERE athlete_id = $1 ORDER BY date ASC, id ASC`, [athleteId]);
    return res.json({ events: result.rows });
  } catch (err) {
    console.error("Athlete calendar events error:", err);
    return res.status(500).json({ error: "Could not fetch events" });
  }
});

// HEALTH
// ─────────────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────────────
// MFP DIARY — server-side scrape (Senpro-style: public diary, no CORS, full parse)
// MFP public diary: https://www.myfitnesspal.com/food/diary/USERNAME?date=YYYY-MM-DD
// ─────────────────────────────────────────────────────────────────────────────
const MFP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

function parseMfpDiary(raw) {
  const lower = raw.toLowerCase();
  const getN = (re) => { const m = raw.match(re); return m ? parseFloat(String(m[1]).replace(/,/g, "")) : 0; };

  let cal = 0, prot = 0, carb = 0, fat = 0, fibre = 0;

  // 1. __NEXT_DATA__ (MFP React/Next.js)
  const nextData = raw.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/);
  if (nextData) {
    try {
      const j = JSON.parse(nextData[1]);
      const diary = j?.props?.pageProps?.diary ?? j?.props?.pageProps?.data ?? j?.pageProps?.diary ?? j?.pageProps?.data;
      const day = diary?.days?.[0] ?? diary?.totals ?? diary;
      if (day) {
        cal = day.calories ?? day.energy ?? day.totalCalories ?? cal;
        prot = day.protein ?? prot;
        carb = day.carbohydrates ?? day.carbs ?? carb;
        fat = day.fat ?? fat;
        fibre = day.fiber ?? day.fibre ?? fibre;
      }
      if (cal > 0 || prot > 0 || carb > 0 || fat > 0) {
        return { cal, prot, carb, fat, fibre, meals: extractMealsFromData(j) };
      }
    } catch (_) {}
  }

  // 2. window.__INITIAL_STATE__ / __data / diaryData
  for (const key of ["__INITIAL_STATE__", "__data", "diaryData", "diary"]) {
    const m = raw.match(new RegExp(`${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*=\\s*({[\\s\\S]*?});`, "i"));
    if (m) {
      try {
        const j = JSON.parse(m[1]);
        const day = j?.diary?.days?.[0] ?? j?.diary?.totals ?? j?.totals ?? j?.days?.[0];
        if (day) {
          cal = day.calories ?? day.energy ?? cal;
          prot = day.protein ?? prot;
          carb = day.carbohydrates ?? day.carbs ?? carb;
          fat = day.fat ?? fat;
          fibre = day.fiber ?? day.fibre ?? fibre;
        }
        if (cal > 0 || prot > 0 || carb > 0 || fat > 0) return { cal, prot, carb, fat, fibre, meals: null };
      } catch (_) {}
    }
  }

  // 3. JSON-LD NutritionInformation (prefer daily totals block; fallback: first match)
  const jsonLdMatch = raw.match(/"@type"\s*:\s*"NutritionInformation"[\s\S]*?}/);
  if (jsonLdMatch) {
    const block = jsonLdMatch[0];
    const getFrom = (re, s) => { const m = (s || block).match(re); return m ? parseFloat(String(m[1]).replace(/,/g, "")) : 0; };
    const c = getFrom(/"calories"\s*:\s*"?(\d+)"?/i) || getFrom(/"energy"[^}]*"value"\s*:\s*(\d+)/);
    const p = getFrom(/"protein"[^}]*"value"\s*:\s*([\d.]+)/) || getFrom(/"protein"\s*:\s*"?([\d.]+)"?/i);
    const cb = getFrom(/"carbohydrateContent"[^}]*"value"\s*:\s*([\d.]+)/) || getFrom(/"carbohydrates"\s*:\s*"?([\d.]+)"?/i) || getFrom(/"carbs"\s*:\s*"?([\d.]+)"?/i);
    const f = getFrom(/"fatContent"[^}]*"value"\s*:\s*([\d.]+)/) || getFrom(/"fat"[^}]*"value"\s*:\s*([\d.]+)/) || getFrom(/"fat"\s*:\s*"?([\d.]+)"?/i);
    const fib = getFrom(/"fiberContent"[^}]*"value"\s*:\s*([\d.]+)/) || getFrom(/"fiber"\s*:\s*([\d.]+)/i) || getFrom(/"fibre"\s*:\s*([\d.]+)/i);
    if (c > 0 || p > 0 || cb > 0 || f > 0) {
      cal = cal || c; prot = prot || p; carb = carb || cb; fat = fat || f; fibre = fibre || fib;
      if (cal > 0 || prot > 0 || carb > 0 || fat > 0) return { cal, prot, carb, fat, fibre, meals: null };
    }
  }

  // 4. Global totals (if not summed yet)
  if (cal < 10) {
    cal = getN(/"calories"\s*:\s*"?(\d+)"?/i) || getN(/"energy"[^}]*"value"\s*:\s*(\d+)/) || getN(/"totalCalories"\s*:\s*(\d+)/i) || getN(/total[^<]{0,120}calories[^<]{0,80}>([0-9,]+)/i);
    prot = prot || getN(/"protein"\s*:\s*"?([\d.]+)"?/i) || getN(/"protein"[^}]*"value"\s*:\s*([\d.]+)/);
    carb = carb || getN(/"carbohydrates"\s*:\s*"?([\d.]+)"?/i) || getN(/"carbs"\s*:\s*"?([\d.]+)"?/i) || getN(/"carbohydrateContent"[^}]*"value"\s*:\s*([\d.]+)/);
    fat = fat || getN(/"fat"\s*:\s*"?([\d.]+)"?/i) || getN(/"fat"[^}]*"value"\s*:\s*([\d.]+)/);
    fibre = fibre || getN(/"fiber"\s*:\s*([\d.]+)/i) || getN(/"fibre"\s*:\s*([\d.]+)/i);
  }

  // 5. Totals row (table0, total class, tfoot)
  if (cal < 50 && (lower.includes("total") || lower.includes("tfoot"))) {
    const totalMatch = raw.match(/(?:class="[^"]*total[^"]*"|tfoot)[^>]*>[\s\S]{0,1000}?(\d{3,6})[\s\S]{0,400}?(\d{1,5})[\s\S]{0,400}?(\d{1,5})[\s\S]{0,400}?(\d{1,5})/i);
    if (totalMatch) {
      cal = cal || parseInt(String(totalMatch[1]).replace(/,/g, ""), 10);
      prot = prot || parseFloat(String(totalMatch[2]).replace(/,/g, "")) || 0;
      carb = carb || parseFloat(String(totalMatch[3]).replace(/,/g, "")) || 0;
      fat = fat || parseFloat(String(totalMatch[4]).replace(/,/g, "")) || 0;
    }
  }

  // 6. data-* attributes
  if (cal < 50) {
    cal = cal || getN(/data-calories\s*=\s*["']?(\d+)/i) || getN(/data-energy\s*=\s*["']?(\d+)/i);
    prot = prot || getN(/data-protein\s*=\s*["']?([\d.]+)/i);
    carb = carb || getN(/data-carbs?\s*=\s*["']?([\d.]+)/i) || getN(/data-carbohydrates\s*=\s*["']?([\d.]+)/i);
    fat = fat || getN(/data-fat\s*=\s*["']?([\d.]+)/i);
  }

  const meals = [
    { name: "Breakfast", calories: 0, logged: lower.includes("breakfast") },
    { name: "Lunch", calories: 0, logged: lower.includes("lunch") },
    { name: "Dinner", calories: 0, logged: lower.includes("dinner") },
    { name: "Snacks", calories: 0, logged: lower.includes("snack") },
  ];
  return { cal, prot, carb, fat, fibre, meals };
}

function extractMealsFromData(j) {
  const meals = [
    { name: "Breakfast", calories: 0, logged: false },
    { name: "Lunch", calories: 0, logged: false },
    { name: "Dinner", calories: 0, logged: false },
    { name: "Snacks", calories: 0, logged: false },
  ];
  try {
    const entries = j?.props?.pageProps?.diary?.entries ?? j?.props?.pageProps?.meals ?? [];
    const mealNames = ["breakfast", "lunch", "dinner", "snacks"];
    entries.forEach((e) => {
      const mealName = (e.meal_name || e.mealName || "").toLowerCase();
      const idx = mealNames.findIndex((m) => mealName.includes(m));
      if (idx >= 0 && e.calories) {
        meals[idx].calories = (meals[idx].calories || 0) + (e.calories || 0);
        meals[idx].logged = true;
      }
    });
  } catch (_) {}
  return meals;
}

app.get("/mfp-diary/:username", requireAuth, (req, res) => {
  const username = String(req.params.username || "").trim().toLowerCase();
  const dateStr = req.query.date || (() => {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  })();
  if (!username) return res.status(400).json({ error: "Username required" });

  const SCRAPER_KEY = process.env.SCRAPER_API_KEY || "";
  if (!SCRAPER_KEY) {
    console.warn("MFP: No SCRAPER_API_KEY set");
    return res.status(502).json({ error: "Scraping proxy not configured", profileFound: false });
  }

  const targetUrl = `https://www.myfitnesspal.com/food/diary/${username}?date=${dateStr}`;
  const scraperUrl = `https://api.scraperapi.com?api_key=${SCRAPER_KEY}&url=${encodeURIComponent(targetUrl)}&render=false`;

  console.log(`MFP: Fetching via ScraperAPI for ${username} (${dateStr})`);

  https.get(scraperUrl, (hr) => {
    console.log(`MFP ScraperAPI: status=${hr.statusCode}`);

    if (hr.statusCode >= 400) {
      let errBody = "";
      hr.setEncoding("utf8");
      hr.on("data", (c) => { errBody += c; });
      hr.on("end", () => {
        console.warn(`MFP ScraperAPI error: ${hr.statusCode} ${errBody.slice(0, 200)}`);
        return res.status(502).json({ error: `ScraperAPI returned ${hr.statusCode}`, profileFound: false });
      });
      return;
    }

    let raw = "";
    hr.setEncoding("utf8");
    hr.on("data", (chunk) => { raw += chunk; });
    hr.on("end", () => {
      console.log(`MFP: Got ${raw.length} chars via ScraperAPI`);

      if (raw.length < 500) {
        return res.status(502).json({ error: "Too-short response from MFP", profileFound: false });
      }

      // Check for login page (diary is private)
      if (raw.includes("Log In") && raw.includes("password") && !raw.includes("total")) {
        console.log("MFP: Diary is private (login page)");
        return res.status(502).json({ error: "Diary is private — set it to public in MFP settings", profileFound: false });
      }

      try {
        const { cal, prot, carb, fat, fibre, meals } = parseMfpDiary(raw);
        const profileFound = !raw.includes("This username is invalid") && !raw.includes("username is invalid") && !raw.includes("Page not found");
        const hasData = profileFound && (cal > 0 || prot > 0 || carb > 0 || fat > 0);
        console.log(`MFP ${username} (${dateStr}): found=${profileFound} cal=${cal} p=${prot} c=${carb} f=${fat}`);
        return res.json({
          profileFound, username, date: dateStr, source: "live",
          calories: hasData ? Math.round(cal) : 0,
          protein: hasData ? Math.round(prot) : 0,
          carbs: hasData ? Math.round(carb) : 0,
          fat: hasData ? Math.round(fat) : 0,
          fibre: Math.round(fibre) || 0,
          water: 0, exerciseCalories: 0, netCalories: hasData ? Math.round(cal) : 0,
          meals: Array.isArray(meals) ? meals : [
            { name: "Breakfast", calories: 0, logged: raw.toLowerCase().includes("breakfast") },
            { name: "Lunch", calories: 0, logged: raw.toLowerCase().includes("lunch") },
            { name: "Dinner", calories: 0, logged: raw.toLowerCase().includes("dinner") },
            { name: "Snacks", calories: 0, logged: raw.toLowerCase().includes("snack") },
          ],
        });
      } catch (e) {
        console.error("MFP parse error:", e.message);
        return res.status(500).json({ error: "Parse error", profileFound: false });
      }
    });
  }).on("error", (e) => {
    console.error("MFP ScraperAPI network error:", e.message);
    return res.status(502).json({ error: `Network error: ${e.message}`, profileFound: false });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// SHARED FOOD DATABASE — barcode lookup + user-contributed foods
// ─────────────────────────────────────────────────────────────────────────────

// Lookup food by barcode (shared across all athletes)
app.get("/foods/barcode/:code", requireAuth, async (req, res) => {
  try {
    const barcode = String(req.params.code || "").trim();
    if (!barcode) return res.status(400).json({ error: "Barcode required" });
    const r = await pool.query(
      `SELECT id, barcode, name, brand, calories, protein_g, carbs_g, fat_g, fibre_g,
              serving_size, serving_unit, serving_label, created_by, report_count, created_at
       FROM custom_foods WHERE barcode = $1 LIMIT 1`,
      [barcode]
    );
    if (!r.rows[0]) return res.status(404).json({ error: "Not found", barcode });
    return res.json(r.rows[0]);
  } catch (err) {
    console.error("Food barcode lookup error:", err);
    return res.status(500).json({ error: "Could not lookup food" });
  }
});

// Text search for food autocomplete
app.get("/foods/search", requireAuth, async (req, res) => {
  try {
    const q = String(req.query.q || "").trim();
    if (q.length < 2) return res.json([]);
    const r = await pool.query(
      `SELECT id, barcode, name, brand, calories, protein_g, carbs_g, fat_g, fibre_g,
              serving_size, serving_unit, serving_label, report_count
       FROM custom_foods
       WHERE LOWER(name) LIKE $1 OR LOWER(COALESCE(brand,'')) LIKE $1
       ORDER BY report_count ASC, name ASC
       LIMIT 25`,
      [`%${q.toLowerCase()}%`]
    );
    return res.json(r.rows);
  } catch (err) {
    console.error("Food search error:", err);
    return res.status(500).json({ error: "Could not search foods" });
  }
});

// Add a new food to the shared database
app.post("/foods", requireAuth, async (req, res) => {
  try {
    const { barcode, name, brand, calories, protein_g, carbs_g, fat_g, fibre_g, serving_size, serving_unit, serving_label } = req.body || {};
    if (!name || typeof name !== "string") return res.status(400).json({ error: "Name is required" });
    const cals = Number(calories);
    if (!Number.isFinite(cals) || cals < 0) return res.status(400).json({ error: "Invalid calories" });

    // If barcode provided, check for duplicate first
    if (barcode) {
      const existing = await pool.query(`SELECT id FROM custom_foods WHERE barcode = $1`, [String(barcode).trim()]);
      if (existing.rows[0]) return res.status(409).json({ error: "Barcode already exists", id: existing.rows[0].id });
    }

    const r = await pool.query(
      `INSERT INTO custom_foods (barcode, name, brand, calories, protein_g, carbs_g, fat_g, fibre_g, serving_size, serving_unit, serving_label, created_by, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
       RETURNING id, barcode, name, brand, calories, protein_g, carbs_g, fat_g, fibre_g, serving_size, serving_unit, serving_label, created_by, report_count`,
      [
        barcode ? String(barcode).trim() : null,
        String(name).slice(0, 200),
        brand ? String(brand).slice(0, 120) : null,
        Math.round(cals),
        Math.round(Number(protein_g) || 0),
        Math.round(Number(carbs_g) || 0),
        Math.round(Number(fat_g) || 0),
        Math.round(Number(fibre_g) || 0),
        Number(serving_size) || 100,
        String(serving_unit || "g").slice(0, 12),
        serving_label ? String(serving_label).slice(0, 24) : null,
        req.user.id,
      ]
    );
    return res.status(201).json(r.rows[0]);
  } catch (err) {
    console.error("Create food error:", err);
    return res.status(500).json({ error: "Could not create food" });
  }
});

// Report a food as incorrect (increments report_count)
app.post("/foods/:id/report", requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Invalid food id" });
    const { reason } = req.body || {};
    await pool.query(`UPDATE custom_foods SET report_count = COALESCE(report_count, 0) + 1 WHERE id = $1`, [id]);
    try {
      await pool.query(
        `INSERT INTO food_reports (food_id, reported_by, reason, created_at) VALUES ($1, $2, $3, NOW())`,
        [id, req.user.id, reason ? String(reason).slice(0, 500) : null]
      );
    } catch {}
    return res.json({ ok: true });
  } catch (err) {
    console.error("Report food error:", err);
    return res.status(500).json({ error: "Could not report food" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// CUSTOM MEALS — private per athlete (MFP-style quick-add)
// ─────────────────────────────────────────────────────────────────────────────
app.get("/meals/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const q = String(req.query.q || "").trim().toLowerCase();
    let sql = `SELECT id, name, ingredients, total_calories, total_protein_g, total_carbs_g, total_fat_g, total_fibre_g, created_at
               FROM custom_meals WHERE athlete_id = $1`;
    const params = [athleteId];
    if (q.length >= 1) {
      params.push(`%${q}%`);
      sql += ` AND LOWER(name) LIKE $${params.length}`;
    }
    sql += ` ORDER BY name ASC LIMIT 50`;
    const r = await pool.query(sql, params);
    return res.json(r.rows.map(row => ({ ...row, ingredients: row.ingredients || [] })));
  } catch (err) {
    console.error("Get meals error:", err);
    return res.status(500).json({ error: "Could not fetch meals" });
  }
});

app.post("/meals/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const { name, ingredients } = req.body || {};
    if (!name || typeof name !== "string") return res.status(400).json({ error: "Meal name is required" });
    if (!Array.isArray(ingredients) || ingredients.length === 0) return res.status(400).json({ error: "Ingredients required" });

    // Normalize and compute totals
    const norm = ingredients.map(i => ({
      id: i.id || null,
      name: String(i.name || "").slice(0, 120),
      grams: Number(i.grams || 0),
      calories: Number(i.calories || 0),
      protein_g: Number(i.protein_g ?? i.protein ?? 0),
      carbs_g: Number(i.carbs_g ?? i.carbs ?? 0),
      fat_g: Number(i.fat_g ?? i.fat ?? 0),
      fibre_g: Number(i.fibre_g ?? i.fibre ?? 0),
    }));
    const totals = norm.reduce((a, i) => ({
      cal: a.cal + i.calories, p: a.p + i.protein_g, c: a.c + i.carbs_g, f: a.f + i.fat_g, fi: a.fi + i.fibre_g,
    }), { cal: 0, p: 0, c: 0, f: 0, fi: 0 });

    const r = await pool.query(
      `INSERT INTO custom_meals (athlete_id, name, ingredients, total_calories, total_protein_g, total_carbs_g, total_fat_g, total_fibre_g, created_at)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, NOW())
       RETURNING id, name, ingredients, total_calories, total_protein_g, total_carbs_g, total_fat_g, total_fibre_g, created_at`,
      [athleteId, String(name).slice(0, 120), JSON.stringify(norm), Math.round(totals.cal), Math.round(totals.p), Math.round(totals.c), Math.round(totals.f), Math.round(totals.fi)]
    );
    const row = r.rows[0];
    return res.status(201).json({ ...row, ingredients: row.ingredients || [] });
  } catch (err) {
    console.error("Create meal error:", err);
    return res.status(500).json({ error: "Could not create meal" });
  }
});

app.delete("/meals/:athleteId/:id", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    const athleteId = Number(req.params.athleteId);
    const id = Number(req.params.id);
    await pool.query(`DELETE FROM custom_meals WHERE id = $1 AND athlete_id = $2`, [id, athleteId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete meal error:", err);
    return res.status(500).json({ error: "Could not delete meal" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// OPEN FOOD FACTS PROXY — barcode lookup + text search (UK product database)
// ─────────────────────────────────────────────────────────────────────────────
function fetchJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { "User-Agent": "NoRulesNutrition/1.0 (+https://no-rules-api-production.up.railway.app)" } }, (resp) => {
      let raw = "";
      resp.on("data", (c) => (raw += c));
      resp.on("end", () => {
        try { resolve(JSON.parse(raw)); }
        catch (e) { reject(new Error("Invalid JSON from " + url)); }
      });
    }).on("error", reject);
  });
}

// Work out whether a product is measured in millilitres (drinks, oils, sauces)
// rather than grams. OFF always names its nutriment fields "_100g" even for
// liquids, so the unit only affects how we LABEL portions — the numbers are
// per 100g/100ml either way.
function offDetectUnit(p) {
  const qtyUnit = String(p.product_quantity_unit || "").toLowerCase();
  if (qtyUnit === "ml" || qtyUnit === "cl" || qtyUnit === "l") return "ml";
  const qty = String(p.quantity || "").toLowerCase();
  if (/\d\s*(ml|cl|litre|liter|l)\b/.test(qty)) return "ml";
  const cats = (Array.isArray(p.categories_tags) ? p.categories_tags : []).join(" ").toLowerCase();
  if (/beverage|drink|water|juice|soda|milk|smoothie|coffee|tea|beer|wine|squash|cordial/.test(cats)) return "ml";
  const serving = String(p.serving_size || "").toLowerCase();
  if (/\d\s*(ml|cl)\b/.test(serving)) return "ml";
  return "g";
}

// Build portion chips from OFF data: the product's own serving (e.g.
// "1 slice (36g)"), the whole pack where sensible, and the 100g/100ml base.
function offBuildServings(p, unit) {
  const out = [];
  const seen = new Set();
  const push = (label, amount) => {
    const amt = Math.round(Number(amount));
    if (!Number.isFinite(amt) || amt <= 0 || amt > 5000) return;
    const key = `${label}|${amt}`;
    if (seen.has(key) || seen.has(String(amt))) return;
    seen.add(key); seen.add(String(amt));
    out.push([label, amt]);
  };

  // 1. The product's stated serving. serving_size is free text like
  //    "1 slice (36 g)", "30g", "1 portion (125 g)", "330 ml".
  const servingQty = Number(p.serving_quantity);
  const servingText = String(p.serving_size || "").trim();
  if (Number.isFinite(servingQty) && servingQty > 0) {
    // Prefer the human part before the bracket ("1 slice"); fall back to
    // a generic label when the text is just a measurement ("30g").
    let label = servingText.split("(")[0].trim();
    if (!label || /^[\d.,\s]*(g|ml|cl|kg|l|oz)?$/i.test(label)) label = "1 serving";
    label = label.replace(/\s+/g, " ").slice(0, 24);
    push(label, servingQty);
  } else if (servingText) {
    // No numeric serving_quantity — try to pull a number out of the text.
    const m = servingText.match(/([\d.]+)\s*(g|ml)\b/i);
    if (m) {
      let label = servingText.split("(")[0].trim();
      if (!label || /^[\d.,\s]*(g|ml)?$/i.test(label)) label = "1 serving";
      push(label.slice(0, 24), Number(m[1]));
    }
  }

  // 2. Whole pack/bottle, when it's a plausible single-sitting size.
  const packQty = Number(p.product_quantity);
  if (Number.isFinite(packQty) && packQty > 0 && packQty <= (unit === "ml" ? 1000 : 500)) {
    push(unit === "ml" ? "Whole bottle" : "Whole pack", packQty);
  }

  // 3. Always offer the base unit last.
  push(unit === "ml" ? "100ml" : "100g", 100);
  return out;
}

function offProductToFood(p) {
  if (!p) return null;
  const n = p.nutriments || {};
  const cal = Math.round(Number(n["energy-kcal_100g"] || n["energy-kcal"] || (n.energy_100g ? n.energy_100g / 4.184 : 0)) || 0);
  const prot = Math.round(Number(n.proteins_100g || n.proteins || 0));
  const carb = Math.round(Number(n.carbohydrates_100g || n.carbohydrates || 0));
  const fat = Math.round(Number(n.fat_100g || n.fat || 0));
  const fibre = Math.round(Number(n.fiber_100g || n.fiber || 0));
  const name = p.product_name || p.product_name_en || p.generic_name || "";
  if (!name) return null;
  const unit = offDetectUnit(p);
  return {
    barcode: p.code || null,
    name,
    brand: (p.brands || "").split(",")[0].trim() || null,
    calories: cal,
    protein: prot,
    carbs: carb,
    fat: fat,
    fibre: fibre,
    image: p.image_front_small_url || p.image_url || null,
    unit,
    servings: offBuildServings(p, unit),
  };
}

app.get("/off/barcode/:code", requireAuth, async (req, res) => {
  try {
    const clean = String(req.params.code || "").replace(/\D/g, "");
    if (clean.length < 8) return res.json({ found: false, error: "Invalid barcode" });
    // Prefer UK endpoint for UK supermarket products, fall back to global
    const ukUrl = `https://uk.openfoodfacts.org/api/v2/product/${encodeURIComponent(clean)}.json`;
    const worldUrl = `https://world.openfoodfacts.org/api/v2/product/${encodeURIComponent(clean)}.json`;
    let data = null;
    try { data = await fetchJson(ukUrl); } catch (_) {}
    if (!data || data.status !== 1 || !data.product) {
      try { data = await fetchJson(worldUrl); } catch (_) {}
    }
    if (!data || data.status !== 1 || !data.product) return res.json({ found: false, barcode: clean });
    const food = offProductToFood(data.product);
    if (!food || (food.calories === 0 && food.protein === 0 && food.carbs === 0 && food.fat === 0)) {
      return res.json({ found: false, barcode: clean });
    }
    return res.json({ found: true, ...food, barcode: clean });
  } catch (err) {
    console.error("OFF barcode error:", err.message);
    return res.json({ found: false, error: "OpenFoodFacts unavailable" });
  }
});

app.get("/off/search", requireAuth, async (req, res) => {
  try {
    const q = String(req.query.q || "").trim();
    if (q.length < 2) return res.json({ products: [] });
    const FIELDS = "code,product_name,product_name_en,brands,nutriments,image_front_small_url,serving_size,serving_quantity,quantity,product_quantity,product_quantity_unit,categories_tags";

    // OFF's simple search matches product NAMES only, so typing a chain —
    // "Nando's", "Greggs" — returned little or nothing even where that brand
    // has products in the database. We now run a brand-field query alongside
    // the name query and merge, which is what makes a brand name behave the
    // way anyone would expect.
    const nameUrl = (host) =>
      `https://${host}.openfoodfacts.org/cgi/search.pl?search_terms=${encodeURIComponent(q)}` +
      `&search_simple=1&action=process&json=1&page_size=20&fields=${FIELDS}`;
    const brandUrl = (host) =>
      `https://${host}.openfoodfacts.org/cgi/search.pl?action=process&json=1&page_size=40&fields=${FIELDS}` +
      `&tagtype_0=brands&tag_contains_0=contains&tag_0=${encodeURIComponent(q)}` +
      `&sort_by=unique_scans_n`;

    const gather = async (host) => {
      const [byName, byBrand] = await Promise.all([
        fetchJson(nameUrl(host)).catch(() => null),
        fetchJson(brandUrl(host)).catch(() => null),
      ]);
      const rows = [
        ...(Array.isArray(byBrand?.products) ? byBrand.products : []),
        ...(Array.isArray(byName?.products) ? byName.products : []),
      ];
      // Brand hits lead, because someone typing a chain name wants that chain.
      const seen = new Set();
      const out = [];
      for (const r of rows) {
        const mappedOne = offProductToFood(r);
        if (!mappedOne || !(mappedOne.calories > 0)) continue;
        const key = String(mappedOne.barcode || mappedOne.name || "").toLowerCase();
        if (!key || seen.has(key)) continue;
        seen.add(key);
        out.push(mappedOne);
      }
      return out;
    };

    // UK first for UK product names, world as a fallback.
    let mapped = await gather("uk");
    if (mapped.length === 0) mapped = await gather("world");
    return res.json({ products: mapped.slice(0, 40) });
  } catch (err) {
    console.error("OFF search error:", err.message);
    return res.json({ products: [], error: "OpenFoodFacts unavailable" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// APP SETTINGS — small key/value store for things that must be changeable
// without shipping a new build. The beta feedback link lives here so the form
// URL can be swapped, or the whole item retired once beta ends, from the
// server rather than through TestFlight.
// ─────────────────────────────────────────────────────────────────────────────
// The beta bug & suggestion form. Set here so a fresh deploy has it without
// anyone calling the settings endpoint; FEEDBACK_URL overrides it, and an
// admin can change it at runtime through PATCH /app-settings.
// Prefilled so a tester doesn't retype what the app already knows. The
// entry IDs come from the form's own "Get pre-filled link":
//   1344310203  Your name
//   1290760173  Which part of No Rules is this about?   (must match an option)
//   1726247094  Bugs only: what were you doing (device, app version)
// The app substitutes {name}, {platformLabel} and {device} per tester.
const DEFAULT_FEEDBACK_URL =
  process.env.FEEDBACK_URL ||
  "https://docs.google.com/forms/d/e/1FAIpQLSdFlL4e7Y8394X0LCF75htGXneovGqPNpgqkM0rsos1npcaZA/viewform" +
    "?usp=pp_url" +
    "&entry.1344310203={name}" +
    "&entry.1290760173={platformLabel}" +
    "&entry.1726247094={device}";

let appSettingsReady = false;
async function ensureAppSettings() {
  if (appSettingsReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT,
      updated_by INTEGER,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  for (const [k, v] of [
    ["feedback_url", DEFAULT_FEEDBACK_URL],
    ["feedback_enabled", DEFAULT_FEEDBACK_URL ? "true" : "false"],
  ]) {
    try {
      await pool.query(
        `INSERT INTO app_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
        [k, v]
      );
    } catch {}
  }

  // A database seeded by the earlier build already holds these rows as blank
  // and off, and ON CONFLICT DO NOTHING won't touch them — so fill them once.
  // The marker makes it exactly once: clearing the URL later to switch the
  // feature off stays cleared across redeploys instead of being undone.
  if (DEFAULT_FEEDBACK_URL) {
    try {
      const seeded = await pool.query(`SELECT 1 FROM app_settings WHERE key = 'feedback_url_seeded'`);
      if (!seeded.rows.length) {
        await pool.query(
          `UPDATE app_settings SET value = $1, updated_at = NOW()
            WHERE key = 'feedback_url' AND COALESCE(value, '') = ''`,
          [DEFAULT_FEEDBACK_URL]
        );
        await pool.query(
          `UPDATE app_settings SET value = 'true', updated_at = NOW()
            WHERE key = 'feedback_enabled' AND COALESCE(value, '') IN ('', 'false')`
        );
        await pool.query(
          `INSERT INTO app_settings (key, value) VALUES ('feedback_url_seeded', '1')
           ON CONFLICT (key) DO NOTHING`
        );
      }
    } catch {}
  }
  appSettingsReady = true;
}

const PUBLIC_SETTING_KEYS = ["feedback_url", "feedback_enabled"];

app.get("/app-settings", requireAuth, async (_req, res) => {
  try {
    await ensureAppSettings();
    const r = await pool.query(
      `SELECT key, value FROM app_settings WHERE key = ANY($1::text[])`,
      [PUBLIC_SETTING_KEYS]
    );
    const out = {};
    for (const row of r.rows) out[row.key] = row.value;
    return res.json({
      feedbackUrl: out.feedback_url || "",
      feedbackEnabled: String(out.feedback_enabled) === "true" && !!(out.feedback_url || "").trim(),
    });
  } catch (err) {
    console.error("Get app settings error:", err);
    // Never block the app on settings — fall back to the feature being off.
    return res.json({ feedbackUrl: "", feedbackEnabled: false });
  }
});

app.patch("/app-settings", requireAuth, requireAdmin, async (req, res) => {
  try {
    await ensureAppSettings();
    const updates = {};
    if (typeof req.body?.feedbackUrl === "string") {
      const u = req.body.feedbackUrl.trim().slice(0, 1000);
      if (u && !/^https:\/\//i.test(u)) {
        return res.status(400).json({ error: "The feedback link must start with https://" });
      }
      updates.feedback_url = u;
    }
    if (typeof req.body?.feedbackEnabled === "boolean") {
      updates.feedback_enabled = req.body.feedbackEnabled ? "true" : "false";
    }
    if (!Object.keys(updates).length) return res.status(400).json({ error: "Nothing to update" });

    for (const [k, v] of Object.entries(updates)) {
      await pool.query(
        `INSERT INTO app_settings (key, value, updated_by, updated_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
           updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
        [k, v, req.user.id]
      );
    }
    const r = await pool.query(
      `SELECT key, value FROM app_settings WHERE key = ANY($1::text[])`,
      [PUBLIC_SETTING_KEYS]
    );
    const out = {};
    for (const row of r.rows) out[row.key] = row.value;
    return res.json({
      ok: true,
      feedbackUrl: out.feedback_url || "",
      feedbackEnabled: String(out.feedback_enabled) === "true" && !!(out.feedback_url || "").trim(),
    });
  } catch (err) {
    console.error("Update app settings error:", err);
    return res.status(500).json({ error: "Could not save settings" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ACCOUNT — changing your own email address and password.
//
// Email is the login identifier, so changing it is a security operation, not a
// profile edit. Three things guard it:
//   • the current password must be given, so a borrowed session isn't enough
//   • a code goes to the NEW address and must come back, proving it's real
//   • the OLD address is told a change was requested, so a hijack is visible
// The code is stored hashed with an attempt limit and expiry, same as the
// password reset flow.
// ─────────────────────────────────────────────────────────────────────────────
let emailChangesReady = false;
async function ensureEmailChanges() {
  if (emailChangesReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS email_changes (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL,
      new_email TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      attempts INTEGER DEFAULT 0,
      used BOOLEAN DEFAULT FALSE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_email_changes_user ON email_changes (user_id, created_at DESC)`); } catch {}
  emailChangesReady = true;
}

// ─────────────────────────────────────────────────────────────────────────────
// HUB FEATURES — which trackers a client actually sees
// A client who doesn't measure their waist shouldn't scroll past a
// measurements card forever. Coaches switch these per client; a self sign-up
// with no coach manages their own.
//
// Only EXPLICIT choices are stored. A missing row means on, which has two
// consequences worth keeping in mind:
//   • a feature added later turns up for everyone without a backfill
//   • switching something back on deletes nothing — it just writes TRUE
// The catalog lives here so the CMS and the app can't drift apart on the
// key names; both read it from the API rather than hardcoding a list.
// ─────────────────────────────────────────────────────────────────────────────
const HUB_FEATURES = [
  { key: "habits", label: "Habits", blurb: "Daily habit list with RAG ratings" },
  { key: "weight", label: "Weight", blurb: "Weight log and trend chart" },
  { key: "mood", label: "Mood", blurb: "Daily mood check" },
  { key: "measurements", label: "Measurements", blurb: "Body measurements and history" },
  { key: "health", label: "Apple Health", blurb: "Steps, sleep and activity" },
  { key: "benchmarks", label: "Benchmarks", blurb: "1RMs, row and run times" },
];
const HUB_FEATURE_KEYS = HUB_FEATURES.map((f) => f.key);

let athleteFeaturesReady = false;
async function ensureAthleteFeatures() {
  if (athleteFeaturesReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS athlete_features (
      athlete_id INTEGER NOT NULL,
      feature_key TEXT NOT NULL,
      enabled BOOLEAN NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY (athlete_id, feature_key)
    );
  `);
  athleteFeaturesReady = true;
}

// Always returns every key. A read failure means everything on rather than a
// broken hub — the same rule /app-settings follows.
async function featuresForAthlete(athleteId) {
  const out = {};
  for (const k of HUB_FEATURE_KEYS) out[k] = true;
  try {
    const r = await pool.query(
      `SELECT feature_key, enabled FROM athlete_features WHERE athlete_id = $1`,
      [athleteId]
    );
    for (const row of r.rows) {
      if (Object.prototype.hasOwnProperty.call(out, row.feature_key)) {
        out[row.feature_key] = row.enabled === true;
      }
    }
  } catch {}
  return out;
}

app.get("/athletes/:athleteId/features", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureAthleteFeatures();
    const athleteId = Number(req.params.athleteId);
    return res.json({ features: await featuresForAthlete(athleteId), catalog: HUB_FEATURES });
  } catch (err) {
    console.error("Get features error:", err);
    return res.status(500).json({ error: "Could not load features" });
  }
});

app.patch("/athletes/:athleteId/features", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureAthleteFeatures();
    const athleteId = Number(req.params.athleteId);
    const isStaff = req.user.role === "coach" || req.user.role === "admin";

    // Same ownership rule as /services: once a client is claimed, the coach
    // decides. A self sign-up with no coach manages their own hub.
    if (!isStaff) {
      const who = await pool.query(`SELECT coach_id FROM users WHERE id = $1`, [athleteId]);
      if (!who.rows.length) return res.status(404).json({ error: "Account not found" });
      if (who.rows[0].coach_id) {
        return res.status(403).json({
          error: "Your coach sets which trackers you see — message them to change it.",
        });
      }
    }

    const body = (req.body && typeof req.body.features === "object" && req.body.features) || req.body || {};
    const updates = HUB_FEATURE_KEYS
      .filter((k) => typeof body[k] === "boolean")
      .map((k) => [k, body[k]]);
    if (!updates.length) return res.status(400).json({ error: "Nothing to change." });

    for (const [key, enabled] of updates) {
      // DO UPDATE, not DO NOTHING: a client already holding a row for this key
      // is the normal case, and DO NOTHING would silently keep the old value.
      await pool.query(
        `INSERT INTO athlete_features (athlete_id, feature_key, enabled)
         VALUES ($1, $2, $3)
         ON CONFLICT (athlete_id, feature_key)
         DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = NOW()`,
        [athleteId, key, enabled]
      );
    }

    return res.json({ ok: true, features: await featuresForAthlete(athleteId) });
  } catch (err) {
    console.error("Patch features error:", err);
    return res.status(500).json({ error: "Could not save features" });
  }
});

app.post("/me/email/request", requireAuth, async (req, res) => {
  try {
    await ensureEmailChanges();
    const newEmail = String(req.body?.newEmail || "").toLowerCase().trim();
    const currentPassword = String(req.body?.currentPassword || "");

    if (!/^\S+@\S+\.\S+$/.test(newEmail)) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (!currentPassword) {
      return res.status(400).json({ error: "Enter your current password." });
    }

    const me = await pool.query(`SELECT id, email, name, password_hash FROM users WHERE id = $1`, [req.user.id]);
    const user = me.rows[0];
    if (!user) return res.status(404).json({ error: "Account not found" });

    const ok = await bcrypt.compare(currentPassword, user.password_hash);
    if (!ok) return res.status(403).json({ error: "That password isn't right." });

    if (newEmail === String(user.email).toLowerCase()) {
      return res.status(400).json({ error: "That's already your email address." });
    }
    const taken = await pool.query(`SELECT id FROM users WHERE LOWER(email) = $1`, [newEmail]);
    if (taken.rows.length) {
      return res.status(409).json({ error: "Another account already uses that address." });
    }
    if (!mailer) {
      return res.status(503).json({ error: "Email isn't configured on the server, so the address can't be verified yet." });
    }

    const code = String(Math.floor(100000 + Math.random() * 900000));
    const codeHash = await bcrypt.hash(code, 10);
    // Any earlier pending request is retired, so only the newest code works.
    await pool.query(`UPDATE email_changes SET used = TRUE WHERE user_id = $1 AND used = FALSE`, [user.id]);
    const pending = await pool.query(
      `INSERT INTO email_changes (user_id, new_email, code_hash, expires_at)
       VALUES ($1, $2, $3, NOW() + INTERVAL '30 minutes') RETURNING id`,
      [user.id, newEmail, codeHash]
    );

    const safeName = String(user.name || "there").replace(/[<>]/g, "");
    const sent = await sendEmail(
      newEmail,
      "Confirm your new email address",
      `<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px">
         <h2 style="margin:0 0 12px">Confirm your email address</h2>
         <p style="margin:0 0 12px;line-height:1.6">Hi ${safeName}, enter this code in the app to switch your No Rule Nutrition account to this address:</p>
         <p style="font-size:30px;letter-spacing:7px;font-weight:bold;margin:0 0 12px">${code}</p>
         <p style="margin:0;color:#888;font-size:12px">The code expires in 30 minutes. If you didn't ask for this, you can ignore it.</p>
       </div>`
    );

    // A send can fail even with the mailer configured: a revoked app password,
    // Google blocking the login, a bad address. sendEmail catches that and
    // returns { ok:false } rather than throwing, so without this check the
    // route answered 200 and the app told the user "we've sent you a code"
    // when nothing had been sent. The pending row is retired as well — a code
    // nobody can read should not sit there waiting to be guessed.
    if (!sent.ok) {
      try {
        await pool.query(`UPDATE email_changes SET used = TRUE WHERE id = $1`, [pending.rows[0].id]);
      } catch {}
      console.error(`Email change: code to ${newEmail} failed for user ${user.id} —`, sent.reason);
      return res.status(502).json({
        error: "We couldn't send the code to that address. Nothing on your account has changed — check the address and try again.",
      });
    }

    // The old address is told, so a change made by someone else is noticed.
    sendEmail(
      user.email,
      "A change of email address was requested",
      `<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px">
         <p style="margin:0 0 12px;line-height:1.6">Someone asked to move your No Rule Nutrition account to <b>${newEmail.replace(/[<>]/g, "")}</b>. It won't move until the code sent to that address is entered.</p>
         <p style="margin:0;color:#888;font-size:12px">If that wasn't you, change your password now — whoever asked had your current one.</p>
       </div>`
    ).catch(() => {});

    return res.json({ ok: true, sentTo: newEmail });
  } catch (err) {
    console.error("Email change request error:", err);
    return res.status(500).json({ error: "Could not start the email change" });
  }
});

app.post("/me/email/confirm", requireAuth, async (req, res) => {
  try {
    await ensureEmailChanges();
    const code = String(req.body?.code || "").replace(/\D/g, "");
    if (code.length !== 6) return res.status(400).json({ error: "Enter the 6-digit code." });

    const pending = await pool.query(
      `SELECT id, new_email, code_hash, attempts FROM email_changes
        WHERE user_id = $1 AND used = FALSE AND expires_at > NOW()
        ORDER BY created_at DESC LIMIT 1`,
      [req.user.id]
    );
    const row = pending.rows[0];
    if (!row) return res.status(400).json({ error: "That code has expired — start again." });
    if (row.attempts >= 5) return res.status(429).json({ error: "Too many attempts — start again." });

    const match = await bcrypt.compare(code, row.code_hash);
    if (!match) {
      await pool.query(`UPDATE email_changes SET attempts = attempts + 1 WHERE id = $1`, [row.id]);
      return res.status(400).json({ error: "That code isn't right." });
    }

    // Re-check availability: someone else may have taken it in the meantime.
    const taken = await pool.query(
      `SELECT id FROM users WHERE LOWER(email) = $1 AND id <> $2`,
      [String(row.new_email).toLowerCase(), req.user.id]
    );
    if (taken.rows.length) {
      await pool.query(`UPDATE email_changes SET used = TRUE WHERE id = $1`, [row.id]);
      return res.status(409).json({ error: "Another account took that address while you were confirming." });
    }

    await pool.query(`UPDATE users SET email = $1 WHERE id = $2`, [row.new_email, req.user.id]);
    await pool.query(`UPDATE email_changes SET used = TRUE WHERE id = $1`, [row.id]);

    // The old token carries the old email in its payload. Auth keys off the id
    // so it still works, but hand back a fresh one to keep them consistent.
    const updated = await pool.query(
      `SELECT id, email, name, role FROM users WHERE id = $1`, [req.user.id]
    );
    const u = updated.rows[0];
    const token = issueToken(u);
    return res.json({ ok: true, email: u.email, token });
  } catch (err) {
    console.error("Email change confirm error:", err);
    return res.status(500).json({ error: "Could not change the email address" });
  }
});

// Change your own password. The Change Password control in the app used to do
// nothing at all; this is what it calls now.
app.post("/me/password", requireAuth, async (req, res) => {
  try {
    const currentPassword = String(req.body?.currentPassword || "");
    const newPassword = String(req.body?.newPassword || "");
    if (!currentPassword) return res.status(400).json({ error: "Enter your current password." });
    if (newPassword.length < 8) return res.status(400).json({ error: "New password must be at least 8 characters." });
    if (newPassword === currentPassword) return res.status(400).json({ error: "That's the same as your current password." });

    const me = await pool.query(`SELECT id, email, password_hash FROM users WHERE id = $1`, [req.user.id]);
    const user = me.rows[0];
    if (!user) return res.status(404).json({ error: "Account not found" });

    const ok = await bcrypt.compare(currentPassword, user.password_hash);
    if (!ok) return res.status(403).json({ error: "That password isn't right." });

    await pool.query(`UPDATE users SET password_hash = $1 WHERE id = $2`, [await bcrypt.hash(newPassword, 12), user.id]);

    // Tell them it changed, so a password taken by someone else is visible.
    sendEmail(
      user.email,
      "Your password was changed",
      `<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px">
         <p style="margin:0 0 12px;line-height:1.6">Your No Rule Nutrition password was just changed.</p>
         <p style="margin:0;color:#888;font-size:12px">If that wasn't you, use "Forgot password?" on the sign-in screen to take the account back.</p>
       </div>`
    ).catch(() => {});

    return res.json({ ok: true });
  } catch (err) {
    console.error("Change password error:", err);
    return res.status(500).json({ error: "Could not change the password" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// RESTAURANTS & MENUS — eating-out data this platform holds itself.
//
// Open Food Facts is organised around barcodes, so it covers packaged retail
// products well and counter-served menu items hardly at all: a Wetherspoons
// burger has no barcode and never will. This is where those menus live.
//
// Nothing is scraped into here. Rows arrive one of three ways:
//   • bulk import, once a chain has given permission to use their figures
//   • a user adding an item they ate, which is how most of it will fill up
//   • a coach curating items for their clients
//
// `source` records where a row came from and `verified` whether it has been
// checked, so a user's best guess is never mistaken for an official figure.
// ─────────────────────────────────────────────────────────────────────────────
let restaurantsReady = false;
async function ensureRestaurantTables() {
  if (restaurantsReady) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS restaurants (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'restaurant',
      country TEXT DEFAULT 'GB',
      source TEXT,
      attribution TEXT,
      active BOOLEAN DEFAULT TRUE,
      created_by INTEGER,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS restaurant_items (
      id BIGSERIAL PRIMARY KEY,
      restaurant_id BIGINT NOT NULL,
      name TEXT NOT NULL,
      category TEXT DEFAULT 'General',
      calories NUMERIC NOT NULL DEFAULT 0,
      protein_g NUMERIC NOT NULL DEFAULT 0,
      carbs_g NUMERIC NOT NULL DEFAULT 0,
      fat_g NUMERIC NOT NULL DEFAULT 0,
      serving_label TEXT DEFAULT 'serving',
      serving_g NUMERIC,
      source TEXT,
      verified BOOLEAN DEFAULT FALSE,
      created_by INTEGER,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  try { await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_restaurants_slug ON restaurants (slug)`); } catch {}
  try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_restaurant_items_rest ON restaurant_items (restaurant_id, category, name)`); } catch {}
  // One row per item name per brand, so a repeat import updates rather than duplicates.
  try { await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_restaurant_items_unique ON restaurant_items (restaurant_id, LOWER(name))`); } catch {}
  restaurantsReady = true;
}

// Straight and curly apostrophes both stripped, so "Nando's" and "Nando’s"
// land on the same slug.
function slugify(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/['’]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
}

// Brands, with how many items each has. ?q= filters by name.
app.get("/restaurants", requireAuth, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const q = String(req.query.q || "").trim().toLowerCase();
    const params = [];
    let where = "r.active = TRUE";
    if (q) {
      params.push(`%${q}%`);
      where += ` AND (LOWER(r.name) LIKE $1 OR r.slug LIKE $1)`;
    }
    const r = await pool.query(
      `SELECT r.id, r.name, r.slug, r.kind, r.attribution,
              COUNT(i.id)::int AS item_count
         FROM restaurants r
         LEFT JOIN restaurant_items i ON i.restaurant_id = r.id
        WHERE ${where}
        GROUP BY r.id
        ORDER BY COUNT(i.id) DESC, r.name ASC
        LIMIT 50`,
      params
    );
    return res.json(
      r.rows.map((x) => ({
        id: Number(x.id),
        name: x.name,
        slug: x.slug,
        kind: x.kind,
        attribution: x.attribution || null,
        itemCount: x.item_count,
      }))
    );
  } catch (err) {
    console.error("List restaurants error:", err);
    return res.status(500).json({ error: "Could not load restaurants" });
  }
});

// Create a brand. Coach/admin only — the brand list is shared by everyone, so
// it shouldn't fill up with duplicates and typos from every user.
app.post("/restaurants", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const name = String(req.body?.name || "").trim();
    if (name.length < 2) return res.status(400).json({ error: "Give the place a name." });
    const slug = slugify(name);
    if (!slug) return res.status(400).json({ error: "That name can't be used." });
    const kind = req.body?.kind === "retailer" ? "retailer" : "restaurant";

    const existing = await pool.query(`SELECT id FROM restaurants WHERE slug = $1`, [slug]);
    if (existing.rows.length) {
      return res.status(409).json({ error: "That one already exists.", id: Number(existing.rows[0].id) });
    }
    const r = await pool.query(
      `INSERT INTO restaurants (name, slug, kind, country, source, attribution, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, name, slug, kind, attribution`,
      [
        name.slice(0, 80), slug, kind,
        String(req.body?.country || "GB").slice(0, 2).toUpperCase(),
        req.body?.source ? String(req.body.source).slice(0, 80) : null,
        req.body?.attribution ? String(req.body.attribution).slice(0, 200) : null,
        req.user.id,
      ]
    );
    const b = r.rows[0];
    return res.status(201).json({
      id: Number(b.id), name: b.name, slug: b.slug, kind: b.kind,
      attribution: b.attribution || null, itemCount: 0,
    });
  } catch (err) {
    console.error("Create restaurant error:", err);
    return res.status(500).json({ error: "Could not add that place" });
  }
});

// A brand's menu, grouped by category on the client. ?q= filters within it.
app.get("/restaurants/:id/items", requireAuth, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const id = Number(req.params.id);
    const q = String(req.query.q || "").trim().toLowerCase();
    const brand = await pool.query(
      `SELECT id, name, slug, kind, attribution FROM restaurants WHERE id = $1 AND active = TRUE`,
      [id]
    );
    if (!brand.rows.length) return res.status(404).json({ error: "Not found" });

    const params = [id];
    let where = "restaurant_id = $1";
    if (q) { params.push(`%${q}%`); where += ` AND LOWER(name) LIKE $2`; }

    const r = await pool.query(
      `SELECT id, name, category, calories, protein_g, carbs_g, fat_g,
              serving_label, serving_g, source, verified, created_by
         FROM restaurant_items
        WHERE ${where}
        ORDER BY category ASC, name ASC
        LIMIT 600`,
      params
    );
    const b = brand.rows[0];
    return res.json({
      restaurant: {
        id: Number(b.id), name: b.name, slug: b.slug, kind: b.kind,
        attribution: b.attribution || null,
      },
      items: r.rows.map((x) => ({
        id: Number(x.id),
        name: x.name,
        category: x.category || "General",
        calories: Number(x.calories),
        protein: Number(x.protein_g),
        carbs: Number(x.carbs_g),
        fat: Number(x.fat_g),
        servingLabel: x.serving_label || "serving",
        servingG: x.serving_g === null ? null : Number(x.serving_g),
        source: x.source || null,
        verified: x.verified === true,
        canDelete: req.user.role === "admin" || Number(x.created_by) === req.user.id,
      })),
    });
  } catch (err) {
    console.error("Get restaurant items error:", err);
    return res.status(500).json({ error: "Could not load that menu" });
  }
});

// Add one item. Any signed-in user may contribute what they ate; only staff
// submissions are marked verified.
app.post("/restaurants/:id/items", requireAuth, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const id = Number(req.params.id);
    const exists = await pool.query(`SELECT id FROM restaurants WHERE id = $1 AND active = TRUE`, [id]);
    if (!exists.rows.length) return res.status(404).json({ error: "Not found" });

    const name = String(req.body?.name || "").trim();
    if (name.length < 2) return res.status(400).json({ error: "Give the item a name." });

    const num = (v) => {
      const n = Number(v);
      return Number.isFinite(n) && n >= 0 ? n : NaN;
    };
    const calories = num(req.body?.calories);
    const protein = num(req.body?.protein ?? 0);
    const carbs = num(req.body?.carbs ?? 0);
    const fat = num(req.body?.fat ?? 0);
    if ([calories, protein, carbs, fat].some((n) => Number.isNaN(n))) {
      return res.status(400).json({ error: "Calories and macros must be numbers." });
    }
    if (calories > 10000 || [protein, carbs, fat].some((n) => n > 2000)) {
      return res.status(400).json({ error: "Those figures look wrong — check them." });
    }

    const isStaff = req.user.role === "coach" || req.user.role === "admin";
    const r = await pool.query(
      `INSERT INTO restaurant_items
         (restaurant_id, name, category, calories, protein_g, carbs_g, fat_g,
          serving_label, serving_g, source, verified, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       ON CONFLICT (restaurant_id, LOWER(name)) DO UPDATE SET
         category = EXCLUDED.category,
         calories = EXCLUDED.calories,
         protein_g = EXCLUDED.protein_g,
         carbs_g = EXCLUDED.carbs_g,
         fat_g = EXCLUDED.fat_g,
         serving_label = EXCLUDED.serving_label,
         serving_g = EXCLUDED.serving_g,
         source = EXCLUDED.source,
         verified = EXCLUDED.verified
       RETURNING id, name, category, calories, protein_g, carbs_g, fat_g,
                 serving_label, serving_g, verified`,
      [
        id, name.slice(0, 140),
        String(req.body?.category || "General").slice(0, 40),
        calories, protein, carbs, fat,
        String(req.body?.servingLabel || "serving").slice(0, 40),
        Number.isFinite(Number(req.body?.servingG)) && Number(req.body.servingG) > 0
          ? Number(req.body.servingG) : null,
        isStaff ? (req.body?.source ? String(req.body.source).slice(0, 80) : "coach") : "user",
        isStaff,
        req.user.id,
      ]
    );
    const x = r.rows[0];
    return res.status(201).json({
      id: Number(x.id), name: x.name, category: x.category,
      calories: Number(x.calories), protein: Number(x.protein_g),
      carbs: Number(x.carbs_g), fat: Number(x.fat_g),
      servingLabel: x.serving_label, servingG: x.serving_g === null ? null : Number(x.serving_g),
      verified: x.verified === true, canDelete: true,
    });
  } catch (err) {
    console.error("Add restaurant item error:", err);
    return res.status(500).json({ error: "Could not add that item" });
  }
});

// Bulk import a menu — the hook for data a chain has given permission for.
// Body: { items: [{ name, category, calories, protein, carbs, fat,
//                   servingLabel, servingG }], source }
app.post("/restaurants/:id/items/bulk", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const id = Number(req.params.id);
    const exists = await pool.query(`SELECT id FROM restaurants WHERE id = $1`, [id]);
    if (!exists.rows.length) return res.status(404).json({ error: "Not found" });

    const items = Array.isArray(req.body?.items) ? req.body.items.slice(0, 2000) : [];
    if (!items.length) return res.status(400).json({ error: "No items to import." });
    const source = req.body?.source ? String(req.body.source).slice(0, 80) : "import";

    let saved = 0, skipped = 0;
    for (const it of items) {
      const name = String(it?.name || "").trim();
      const cal = Number(it?.calories);
      if (name.length < 2 || !Number.isFinite(cal) || cal < 0 || cal > 10000) { skipped++; continue; }
      const n = (v) => {
        const x = Number(v);
        return Number.isFinite(x) && x >= 0 && x <= 2000 ? x : 0;
      };
      await pool.query(
        `INSERT INTO restaurant_items
           (restaurant_id, name, category, calories, protein_g, carbs_g, fat_g,
            serving_label, serving_g, source, verified, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,TRUE,$11)
         ON CONFLICT (restaurant_id, LOWER(name)) DO UPDATE SET
           category = EXCLUDED.category, calories = EXCLUDED.calories,
           protein_g = EXCLUDED.protein_g, carbs_g = EXCLUDED.carbs_g,
           fat_g = EXCLUDED.fat_g, serving_label = EXCLUDED.serving_label,
           serving_g = EXCLUDED.serving_g, source = EXCLUDED.source, verified = TRUE`,
        [
          id, name.slice(0, 140),
          String(it?.category || "General").slice(0, 40),
          cal, n(it?.protein), n(it?.carbs), n(it?.fat),
          String(it?.servingLabel || "serving").slice(0, 40),
          Number.isFinite(Number(it?.servingG)) && Number(it.servingG) > 0 ? Number(it.servingG) : null,
          source, req.user.id,
        ]
      );
      saved++;
    }
    return res.json({ ok: true, saved, skipped });
  } catch (err) {
    console.error("Bulk import menu error:", err);
    return res.status(500).json({ error: "Could not import that menu" });
  }
});

app.delete("/restaurants/:id/items/:itemId", requireAuth, async (req, res) => {
  try {
    await ensureRestaurantTables();
    const id = Number(req.params.id);
    const itemId = Number(req.params.itemId);
    const row = await pool.query(
      `SELECT created_by FROM restaurant_items WHERE id = $1 AND restaurant_id = $2`,
      [itemId, id]
    );
    if (!row.rows.length) return res.status(404).json({ error: "Item not found" });
    const isAdmin = req.user.role === "admin";
    if (!isAdmin && Number(row.rows[0].created_by) !== req.user.id) {
      return res.status(403).json({ error: "You can only remove items you added." });
    }
    await pool.query(`DELETE FROM restaurant_items WHERE id = $1 AND restaurant_id = $2`, [itemId, id]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete restaurant item error:", err);
    return res.status(500).json({ error: "Could not remove that item" });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// COACH VIDEOS — coach posts YouTube links, athlete watches in their dashboard
// ─────────────────────────────────────────────────────────────────────────────
let coachVideosTableReady = false;
async function ensureCoachVideosTable() {
  if (coachVideosTableReady) return;
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS coach_videos (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        youtube_id TEXT NOT NULL,
        category TEXT DEFAULT 'General',
        notes TEXT,
        created_by INTEGER,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    // Bring older schemas up to date
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS title TEXT`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS youtube_id TEXT`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS category TEXT DEFAULT 'General'`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS notes TEXT`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS created_by INTEGER`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS athlete_id INTEGER`); } catch {}
    // Global content: athlete_id IS NULL + audience tells us who it reaches.
    // 'all' = every account (self-signups included), 'coached' = anyone with a
    // coach, 'clients' = only the sending coach's own roster.
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS audience TEXT`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ALTER COLUMN athlete_id DROP NOT NULL`); } catch {}
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_coach_videos_athlete ON coach_videos (athlete_id, created_at DESC)`); } catch {}
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_coach_videos_audience ON coach_videos (audience, created_at DESC)`); } catch {}
  } catch (e) { console.error("ensureCoachVideosTable error:", e); }
  coachVideosTableReady = true;
}

// Extract the 11-character YouTube video id from common URL formats
function extractYoutubeId(input) {
  if (!input) return null;
  const s = String(input).trim();
  // Already an ID?
  if (/^[A-Za-z0-9_-]{11}$/.test(s)) return s;
  // watch?v=ID
  let m = s.match(/[?&]v=([A-Za-z0-9_-]{11})/);
  if (m) return m[1];
  // youtu.be/ID
  m = s.match(/youtu\.be\/([A-Za-z0-9_-]{11})/);
  if (m) return m[1];
  // /embed/ID or /shorts/ID or /v/ID
  m = s.match(/\/(?:embed|shorts|v)\/([A-Za-z0-9_-]{11})/);
  if (m) return m[1];
  return null;
}

app.get("/coach-videos/:athleteId", requireAuth, requireSelfOrCoachOfAthlete, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const athleteId = Number(req.params.athleteId);
    // Content aimed at this person, plus global content (athlete_id NULL):
    //   audience 'all'     → everyone, self-signups included
    //   audience 'coached' → anyone who has a coach
    //   audience 'clients' → only the sending coach's own roster
    const result = await pool.query(
      `SELECT cv.id, cv.athlete_id, cv.title, cv.youtube_id, cv.category, cv.notes,
              cv.created_by, cv.created_at, cv.audience, u.name AS coach_name
       FROM coach_videos cv
       LEFT JOIN users u ON u.id = cv.created_by
       LEFT JOIN users me ON me.id = $1
       WHERE cv.athlete_id = $1
          OR (cv.athlete_id IS NULL AND (
                cv.audience = 'all'
             OR (cv.audience = 'coached' AND me.coach_id IS NOT NULL)
             OR (cv.audience = 'clients' AND me.coach_id = cv.created_by)
          ))
       ORDER BY cv.created_at DESC
       LIMIT 200`,
      [athleteId]
    );
    return res.json(result.rows);
  } catch (err) {
    console.error("Get coach videos error:", err);
    return res.status(500).json({ error: "Could not fetch videos" });
  }
});

// Share content (video / PDF / link) with a whole audience in one row, rather
// than copying it onto every roster. Body: { title, url|youtubeId, category,
// notes, audience: "all" | "coached" | "clients" }
app.post("/coach-content/broadcast", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const { title, url, youtubeId, category, notes } = req.body || {};
    const audience = ["all", "coached", "clients"].includes(String(req.body?.audience))
      ? String(req.body.audience)
      : "all";
    const ytId = extractYoutubeId(youtubeId || url);
    if (!ytId) return res.status(400).json({ error: "Invalid YouTube URL or video ID" });
    if (!title || typeof title !== "string" || !title.trim()) {
      return res.status(400).json({ error: "Title is required" });
    }

    const result = await pool.query(
      `INSERT INTO coach_videos (athlete_id, title, youtube_id, category, notes, created_by, audience, created_at)
       VALUES (NULL, $1, $2, $3, $4, $5, $6, NOW())
       RETURNING id, athlete_id, title, youtube_id, category, notes, created_by, audience, created_at`,
      [
        String(title).trim().slice(0, 160),
        ytId,
        category ? String(category).slice(0, 40) : "General",
        notes ? String(notes).slice(0, 1000) : null,
        req.user.id,
        audience,
      ]
    );
    const row = result.rows[0];
    const coachName = (await pool.query("SELECT name FROM users WHERE id=$1", [req.user.id])).rows[0]?.name || "Your coach";

    // Who to notify — same rules the GET applies.
    const audSql =
      audience === "all"
        ? `SELECT id FROM users WHERE role NOT IN ('coach','admin') AND COALESCE(active,TRUE)=TRUE`
        : audience === "coached"
        ? `SELECT id FROM users WHERE role NOT IN ('coach','admin') AND coach_id IS NOT NULL AND COALESCE(active,TRUE)=TRUE`
        : `SELECT id FROM users WHERE role NOT IN ('coach','admin') AND coach_id = $1 AND COALESCE(active,TRUE)=TRUE`;
    const audParams = audience === "clients" ? [req.user.id] : [];
    const recips = await pool.query(audSql, audParams);

    const catRaw = String(row.category || "");
    let kind = "a video";
    if (catRaw.startsWith("type:")) {
      const t = catRaw.split(":")[1];
      if (t === "pdf") kind = "a PDF";
      else if (t === "link") kind = "a link";
    }
    sendPushToUsers(
      recips.rows.map((r) => r.id),
      `${coachName} shared ${kind}`,
      row.title,
      { type: "coach-content", contentId: String(row.id) }
    );

    return res.status(201).json({ ...row, coach_name: coachName, reached: recips.rows.length });
  } catch (err) {
    console.error("Broadcast content error:", err);
    return res.status(500).json({ error: "Could not share that content" });
  }
});

// List and remove global content (the coach's own, or anything if admin).
app.get("/coach-content/broadcast", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const isAdmin = req.user.role === "admin";
    const r = await pool.query(
      `SELECT cv.id, cv.title, cv.youtube_id, cv.category, cv.notes, cv.audience,
              cv.created_by, cv.created_at, u.name AS coach_name
         FROM coach_videos cv
         LEFT JOIN users u ON u.id = cv.created_by
        WHERE cv.athlete_id IS NULL ${isAdmin ? "" : "AND cv.created_by = $1"}
        ORDER BY cv.created_at DESC
        LIMIT 200`,
      isAdmin ? [] : [req.user.id]
    );
    return res.json(r.rows);
  } catch (err) {
    console.error("List broadcast content error:", err);
    return res.status(500).json({ error: "Could not load shared content" });
  }
});

app.delete("/coach-content/broadcast/:id", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const id = Number(req.params.id);
    const isAdmin = req.user.role === "admin";
    await pool.query(
      `DELETE FROM coach_videos
        WHERE id = $1 AND athlete_id IS NULL ${isAdmin ? "" : "AND created_by = $2"}`,
      isAdmin ? [id] : [id, req.user.id]
    );
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete broadcast content error:", err);
    return res.status(500).json({ error: "Could not remove that content" });
  }
});

app.post("/coach-videos/:athleteId", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const athleteId = Number(req.params.athleteId);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });

    const { title, url, youtubeId, category, notes } = req.body || {};
    const ytId = extractYoutubeId(youtubeId || url);
    if (!ytId) return res.status(400).json({ error: "Invalid YouTube URL or video ID" });
    if (!title || typeof title !== "string" || !title.trim()) {
      return res.status(400).json({ error: "Title is required" });
    }

    const result = await pool.query(
      `INSERT INTO coach_videos (athlete_id, title, youtube_id, category, notes, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW())
       RETURNING id, athlete_id, title, youtube_id, category, notes, created_by, created_at`,
      [
        athleteId,
        String(title).trim().slice(0, 160),
        ytId,
        category ? String(category).slice(0, 40) : "General",
        notes ? String(notes).slice(0, 1000) : null,
        req.user.id,
      ]
    );
    const row = result.rows[0];
    const coachName = (await pool.query("SELECT name FROM users WHERE id=$1", [req.user.id])).rows[0]?.name || "Your coach";

    // Notify the athlete that new content was shared. The category may encode a
    // content type as "type:youtube|pdf|link|realCategory" (broadcast content
    // feature), so surface a friendly label for PDFs/links/videos.
    const catRaw = String(row.category || "");
    let kind = "a video";
    if (catRaw.startsWith("type:")) {
      const t = catRaw.split(":")[1];
      if (t === "pdf") kind = "a PDF";
      else if (t === "link") kind = "a link";
      else kind = "a video";
    }
    sendPushToUser(
      athleteId,
      `${coachName} shared ${kind}`,
      row.title,
      { type: "coach-content", contentId: String(row.id) }
    );

    return res.status(201).json({ ...row, coach_name: coachName });
  } catch (err) {
    console.error("Create coach video error:", err);
    return res.status(500).json({ error: "Could not create video" });
  }
});

app.delete("/coach-videos/:athleteId/:id", requireAuth, requireCoach, async (req, res) => {
  try {
    await ensureCoachVideosTable();
    const athleteId = Number(req.params.athleteId);
    const id = Number(req.params.id);
    const ok = await coachOrAdminCanAccessAthlete(req.user, athleteId);
    if (!ok) return res.status(404).json({ error: "Athlete not found" });
    await pool.query(`DELETE FROM coach_videos WHERE id = $1 AND athlete_id = $2`, [id, athleteId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Delete coach video error:", err);
    return res.status(500).json({ error: "Could not delete video" });
  }
});

app.post("/auth/logout", requireAuth, async (req, res) => res.json({ ok: true }));

app.get("/health", (req, res) => {
  // emailEnabled says whether GMAIL_USER + GMAIL_APP_PASSWORD were both present
  // at boot. It separates "the server was never given mail credentials" from
  // "Gmail rejected the send" in one request, without digging through deploy
  // logs. It is a boolean about configuration — no address, no credential.
  return res.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    emailEnabled: !!mailer,
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// START + AUTO TABLES
// ─────────────────────────────────────────────────────────────────────────────
app.listen(PORT, async () => {
  console.log(`✅ No Rules Nutrition API running on port ${PORT}`);

  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'athlete',
        sport TEXT,
        mfp_username TEXT,
        coach_id INTEGER,
        avatar_url TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS macro_plans (
        id SERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        day_of_week TEXT NOT NULL,
        calories INTEGER NOT NULL DEFAULT 2000,
        protein_g INTEGER NOT NULL DEFAULT 150,
        carbs_g INTEGER NOT NULL DEFAULT 200,
        fat_g INTEGER NOT NULL DEFAULT 70,
        meals JSONB,
        updated_by INTEGER,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, day_of_week)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS profiles (
        athlete_id INTEGER PRIMARY KEY,
        goal TEXT DEFAULT '',
        height_cm INTEGER,
        current_weight_kg NUMERIC(6,2),
        mfp_username TEXT,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS weights (
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        kg NUMERIC(6,2) NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        PRIMARY KEY (athlete_id, date)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS mood_logs (
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        mood_id INTEGER NOT NULL,
        emoji TEXT,
        label TEXT,
        color TEXT,
        note TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        PRIMARY KEY (athlete_id, date)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS meal_plans (
        athlete_id INTEGER PRIMARY KEY,
        plan JSONB NOT NULL DEFAULT '{}'::jsonb,
        updated_by INTEGER,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    // Shopping list. An earlier/incorrect shopping_list table may already exist
    // with the wrong columns, which a plain CREATE TABLE IF NOT EXISTS would
    // skip over. So we self-heal: if the table is missing the expected `name`
    // column, drop and rebuild it (the shopping list is device-synced and can
    // be safely regenerated). If the correct table already exists, this is a
    // no-op and existing data is preserved across deploys.
    try {
      const col = await pool.query(
        `SELECT 1 FROM information_schema.columns
         WHERE table_name = 'shopping_list' AND column_name = 'name' LIMIT 1`
      );
      if (col.rowCount === 0) {
        await pool.query(`DROP TABLE IF EXISTS shopping_list`);
      }
    } catch (e) {
      console.error("shopping_list schema check failed:", e);
    }

    await pool.query(`
      CREATE TABLE IF NOT EXISTS shopping_list (
        id SERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        qty INTEGER NOT NULL DEFAULT 1,
        checked BOOLEAN NOT NULL DEFAULT FALSE,
        position INTEGER NOT NULL DEFAULT 0,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_shopping_list_athlete ON shopping_list (athlete_id)`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS device_tokens (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL,
        token TEXT NOT NULL UNIQUE,
        platform TEXT NOT NULL DEFAULT 'ios',
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_device_tokens_user ON device_tokens (user_id)`); } catch {}

    

    await pool.query(`
      CREATE TABLE IF NOT EXISTS daily_totals (
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        calories INTEGER NOT NULL DEFAULT 0,
        protein_g INTEGER NOT NULL DEFAULT 0,
        carbs_g INTEGER NOT NULL DEFAULT 0,
        fat_g INTEGER NOT NULL DEFAULT 0,
        note TEXT,
        source TEXT DEFAULT 'manual',
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        PRIMARY KEY (athlete_id, date)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS macro_targets (
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        calories INTEGER NOT NULL DEFAULT 0,
        protein_g INTEGER NOT NULL DEFAULT 0,
        carbs_g INTEGER NOT NULL DEFAULT 0,
        fat_g INTEGER NOT NULL DEFAULT 0,
        updated_by INTEGER,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        PRIMARY KEY (athlete_id, date)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS coach_checkins (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        time TEXT,
        title TEXT NOT NULL,
        link_url TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    // Bring older schemas up to date (time added later).
    try { await pool.query(`ALTER TABLE coach_checkins ADD COLUMN IF NOT EXISTS time TEXT`); } catch (_) {}
    try { await pool.query(`ALTER TABLE coach_checkins ADD COLUMN IF NOT EXISTS series_id TEXT`); } catch (_) {}
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE`); } catch (_) {}
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS step_target INTEGER`); } catch (_) {}
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS sex TEXT`); } catch (_) {}
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS programming_enabled BOOLEAN DEFAULT FALSE`); } catch (_) {}
    // Self-signup: anyone can create an account without a coach.
    // marketing_opt_in records the tick box on the signup form; signup_source
    // tells a self-serve account apart from one a coach created for a client.
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS marketing_opt_in BOOLEAN DEFAULT FALSE`); } catch (_) {}
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS signup_source TEXT`); } catch (_) {}
    // Services a client is signed up for. Nutrition defaults ON because the
    // platform has always been nutrition-first — every existing client keeps
    // exactly what they have. programming_enabled already exists and stays OFF
    // by default. Together these decide which tabs a coach sees for a client.
    try { await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS nutrition_enabled BOOLEAN DEFAULT TRUE`); } catch (_) {}
    try { await pool.query(`UPDATE users SET nutrition_enabled = TRUE WHERE nutrition_enabled IS NULL`); } catch (_) {}
    await pool.query(`
      CREATE TABLE IF NOT EXISTS programming (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        updated_by INTEGER,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date)
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_programming_athlete_date ON programming (athlete_id, date)`); } catch {}
    try { await pool.query(`ALTER TABLE programming ADD COLUMN IF NOT EXISTS sessions JSONB DEFAULT '[]'`); } catch {}
    await pool.query(`
      CREATE TABLE IF NOT EXISTS measurements (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        site TEXT NOT NULL,
        cm NUMERIC NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date, site)
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_measurements_athlete ON measurements (athlete_id, site, date)`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS workout_logs (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        external_id TEXT,
        date DATE NOT NULL,
        type TEXT,
        start_time TEXT,
        minutes NUMERIC,
        calories NUMERIC,
        distance_km NUMERIC,
        avg_hr NUMERIC,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, external_id)
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_workout_logs_athlete_date ON workout_logs (athlete_id, date)`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS measurements (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        site TEXT NOT NULL,
        cm NUMERIC NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date, site)
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_measurements_athlete ON measurements (athlete_id, site, date)`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS body_measurements (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        site TEXT NOT NULL,
        cm NUMERIC NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date, site)
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_measurements_athlete_date ON body_measurements (athlete_id, date)`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS sleep_logs (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        bed TEXT,
        wake TEXT,
        hours NUMERIC,
        segments JSONB DEFAULT '[]',
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date)
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS step_logs (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        steps INTEGER NOT NULL DEFAULT 0,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS habits (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        active BOOLEAN DEFAULT TRUE,
        created_by INTEGER,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS habit_ratings (
        id BIGSERIAL PRIMARY KEY,
        habit_id BIGINT NOT NULL,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        rating TEXT NOT NULL CHECK (rating IN ('R','A','G')),
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (habit_id, date)
      );
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_habit_ratings_athlete_date ON habit_ratings (athlete_id, date);`);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS message_reactions (
        id BIGSERIAL PRIMARY KEY,
        message_id BIGINT NOT NULL,
        user_id INTEGER NOT NULL,
        emoji TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (message_id, user_id)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS password_resets (
        id BIGSERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        attempts INTEGER DEFAULT 0,
        used BOOLEAN DEFAULT FALSE,
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS planned_meals (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        date DATE NOT NULL,
        meals JSONB NOT NULL DEFAULT '{}',
        updated_by INTEGER,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (athlete_id, date)
      );
    `);

 await pool.query(`
 CREATE TABLE IF NOT EXISTS food_logs (
   athlete_id INTEGER NOT NULL,
   date DATE NOT NULL,
   foods JSONB NOT NULL DEFAULT '[]'::jsonb,
   updated_by INTEGER,
   updated_at TIMESTAMPTZ DEFAULT NOW(),
   PRIMARY KEY (athlete_id, date)
 );
 `);
 await pool.query(`
 CREATE TABLE IF NOT EXISTS calendar_events (
   id BIGSERIAL PRIMARY KEY,
   athlete_id INTEGER NOT NULL,
   date DATE NOT NULL,
   title TEXT NOT NULL,
   start_iso TEXT,
   end_iso TEXT,
   notes TEXT,
   created_by INTEGER,
   created_at TIMESTAMPTZ DEFAULT NOW()
 );
 `);
 // Messages table created on-demand via ensureMessagesTable() helper

    await pool.query(`
      CREATE TABLE IF NOT EXISTS custom_foods (
        id BIGSERIAL PRIMARY KEY,
        barcode TEXT UNIQUE,
        name TEXT NOT NULL,
        brand TEXT,
        calories INTEGER NOT NULL DEFAULT 0,
        protein_g INTEGER NOT NULL DEFAULT 0,
        carbs_g INTEGER NOT NULL DEFAULT 0,
        fat_g INTEGER NOT NULL DEFAULT 0,
        fibre_g INTEGER NOT NULL DEFAULT 0,
        serving_size NUMERIC(8,2) DEFAULT 100,
        serving_unit TEXT DEFAULT 'g',
        created_by INTEGER,
        report_count INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_custom_foods_name ON custom_foods (LOWER(name))`); } catch {}
    try { await pool.query(`ALTER TABLE custom_foods ADD COLUMN IF NOT EXISTS serving_label TEXT`); } catch {}

    await pool.query(`
      CREATE TABLE IF NOT EXISTS food_reports (
        id BIGSERIAL PRIMARY KEY,
        food_id BIGINT NOT NULL,
        reported_by INTEGER,
        reason TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS custom_meals (
        id BIGSERIAL PRIMARY KEY,
        athlete_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        ingredients JSONB NOT NULL DEFAULT '[]'::jsonb,
        total_calories INTEGER DEFAULT 0,
        total_protein_g INTEGER DEFAULT 0,
        total_carbs_g INTEGER DEFAULT 0,
        total_fat_g INTEGER DEFAULT 0,
        total_fibre_g INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_custom_meals_athlete ON custom_meals (athlete_id, LOWER(name))`); } catch {}

    // ── Force-run schema upgrades that may be missing on older databases ──
    // Messages: ensure thread_id and subject columns exist
    try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS thread_id BIGINT`); } catch (e) { console.warn("messages.thread_id:", e.message); }
    try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS subject TEXT`); } catch (e) { console.warn("messages.subject:", e.message); }
    try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS message_type VARCHAR(20) DEFAULT 'chat'`); } catch {}
    try { await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS checkin_id INTEGER`); } catch {}

    // Coach videos: ensure full schema (older DB may have a different structure)
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS coach_videos (
          id BIGSERIAL PRIMARY KEY,
          athlete_id INTEGER NOT NULL,
          title TEXT,
          youtube_id TEXT,
          category TEXT DEFAULT 'General',
          notes TEXT,
          created_by INTEGER,
          created_at TIMESTAMPTZ DEFAULT NOW()
        )
      `);
    } catch (e) { console.warn("coach_videos create:", e.message); }
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS title TEXT`); } catch (e) { console.warn("coach_videos.title:", e.message); }
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS youtube_id TEXT`); } catch (e) { console.warn("coach_videos.youtube_id:", e.message); }
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS category TEXT DEFAULT 'General'`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS notes TEXT`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS created_by INTEGER`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS athlete_id INTEGER`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ADD COLUMN IF NOT EXISTS audience TEXT`); } catch {}
    // Global content rows have athlete_id NULL, so that column must be nullable.
    try { await pool.query(`ALTER TABLE coach_videos ALTER COLUMN athlete_id DROP NOT NULL`); } catch {}
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_coach_videos_audience ON coach_videos (audience, created_at DESC)`); } catch {}
    // Drop any leftover NOT NULL constraints from old schemas (so our new INSERTs work)
    try { await pool.query(`ALTER TABLE coach_videos ALTER COLUMN title DROP NOT NULL`); } catch {}
    try { await pool.query(`ALTER TABLE coach_videos ALTER COLUMN youtube_id DROP NOT NULL`); } catch {}
    // Discover any extra NOT NULL columns from older schemas and relax them
    try {
      const cv = await pool.query(
        `SELECT column_name FROM information_schema.columns
         WHERE table_name = 'coach_videos' AND is_nullable = 'NO' AND column_default IS NULL AND column_name != 'id'`
      );
      for (const row of cv.rows) {
        try { await pool.query(`ALTER TABLE coach_videos ALTER COLUMN ${row.column_name} DROP NOT NULL`); } catch (e) { console.warn(`coach_videos.${row.column_name} drop not null:`, e.message); }
      }
    } catch (e) { console.warn("coach_videos NOT NULL scan:", e.message); }
    try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_coach_videos_athlete ON coach_videos (athlete_id, created_at DESC)`); } catch {}

    // Benchmarks & tests — creates both tables and seeds the built-in list.
    try { await ensureBenchmarkTables(); } catch (e) { console.warn("benchmark tables:", e.message); }

    // Restaurants & menus — eating-out data held here rather than in OFF.
    try { await ensureRestaurantTables(); } catch (e) { console.warn("restaurant tables:", e.message); }

    // Settings and account-change tables.
    try { await ensureAppSettings(); } catch (e) { console.warn("app settings:", e.message); }
    try { await ensureEmailChanges(); } catch (e) { console.warn("email changes:", e.message); }
    try { await ensureAthleteFeatures(); } catch (e) { console.warn("athlete features:", e.message); }

console.log("✅ DB ready");

    // Promote known coach accounts to admin
    await pool.query(
      `UPDATE users SET role = 'admin' WHERE email IN ('gerard@norules.com','luke@norules.com','esme@norules.com') AND role = 'coach'`
    );
    console.log("✅ Admin accounts set");
  } catch (err) {
    console.error("❌ Auto-migration error:", err.message);
  }
});