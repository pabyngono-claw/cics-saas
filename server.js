require("dotenv").config();
const express  = require("express");
const { Pool } = require("pg");   // PostgreSQL (Supabase)
const bcrypt   = require("bcryptjs");
const jwt      = require("jsonwebtoken");
const cors     = require("cors");
const fs       = require("fs");
const path     = require("path");

const app = express();

// ── CORS ──────────────────────────────────────────────────────────────────────
app.use(cors({ origin: function(o,cb){cb(null,true);}, credentials:true,
  methods:["GET","POST","PUT","DELETE","OPTIONS"],
  allowedHeaders:["Content-Type","Authorization"] }));
app.options("*", cors());

// ── Stripe webhook needs raw body BEFORE express.json() ──────────────────────
app.use('/api/stripe/webhook', express.raw({ type: 'application/json' }));
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// ── Database (Supabase PostgreSQL) ───────────────────────────────────────────
// Uses DATABASE_URL from Supabase: postgresql://user:pass@host:port/postgres
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }  // required for Supabase
});

// Wrapper that mimics mysql2 interface: db.query(sql, params) → [rows]
const db = {
  query: async (sql, params=[]) => {
    // Convert MySQL ? placeholders to PostgreSQL $1,$2,...
    let i=0;
    const pgSql = sql.replace(/\?/g, () => `$${++i}`);
    const res = await pool.query(pgSql, params);
    return [res.rows];  // return [rows] like mysql2
  },
  getConnection: async () => {
    const client = await pool.connect();
    return {
      query: async (sql, params=[]) => {
        let i=0;
        const pgSql = sql.replace(/\?/g, () => `$${++i}`);
        const res = await client.query(pgSql, params);
        return [res.rows];
      },
      beginTransaction: () => client.query('BEGIN'),
      commit:           () => client.query('COMMIT'),
      rollback:         () => client.query('ROLLBACK'),
      release:          () => client.release(),
    };
  }
};

console.log("🐘 Database: Supabase PostgreSQL");
console.log("🔗 DATABASE_URL: " + (process.env.DATABASE_URL ? "SET ✅" : "NOT SET ⚠️"));
console.log("🔐 JWT_SECRET: "   + (process.env.JWT_SECRET   ? "SET ✅" : "NOT SET ⚠️"));
console.log("💳 STRIPE: "       + (process.env.STRIPE_SECRET_KEY ? "CONFIGURED ✅" : "NOT CONFIGURED"));

if (!process.env.DATABASE_URL) console.error("⚠️  FATAL: DATABASE_URL not set!");
if (!process.env.JWT_SECRET)   console.error("⚠️  FATAL: JWT_SECRET not set!");

// ── SaaS Plans ────────────────────────────────────────────────────────────────
const PLANS = {
  starter:    { name:"Starter",    price_xof:15000,  price_usd:24.39,  max_users:5,   max_properties:25,   trial_days:14 },
  pro:        { name:"Pro",        price_xof:35000,  price_usd:57.20,  max_users:15,  max_properties:100,  trial_days:14 },
  enterprise: { name:"Enterprise", price_xof:75000,  price_usd:122.57, max_users:999, max_properties:9999, trial_days:14 },
};

// ── Stripe setup (optional — only if STRIPE_SECRET_KEY is set) ───────────────
let stripe = null;
if (process.env.STRIPE_SECRET_KEY) {
  try {
    stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
    console.log("💳 Stripe initialized");
  } catch(e) {
    console.log("⚠️  Stripe package not installed. Run: npm install stripe");
  }
}

// ── Root ──────────────────────────────────────────────────────────────────────
app.get("/", (req, res) => {
  // Serve landing page if it exists, otherwise fall back to index.html
  const landingPath = path.join(__dirname, "landing.html");
  const indexPath   = path.join(__dirname, "index.html");
  if (fs.existsSync(landingPath)) {
    res.sendFile(landingPath);
  } else {
    res.sendFile(indexPath);
  }
});
app.get("/pricing", (req, res) => {
  const landingPath = path.join(__dirname, "landing.html");
  if (fs.existsSync(landingPath)) res.sendFile(landingPath);
  else res.redirect("/");
});


// ── Health ────────────────────────────────────────────────────────────────────
app.get("/api/health", async (req, res) => {
  try {
    await db.query("SELECT 1");
    let companies = 0;
    try { const [[r]] = await db.query("SELECT COUNT(*) as c FROM companies WHERE active=1"); companies=r.c; } catch{}
    res.json({ status:"ok", database:"connected", active_companies:companies, stripe:!!stripe, time:new Date() });
  } catch(err) {
    res.status(500).json({ status:"error", database:"disconnected", error:err.message });
  }
});

// ── Diagnostic ────────────────────────────────────────────────────────────────
app.get("/api/diag", (req, res) => {
  res.json({
    database: process.env.DATABASE_URL ? "Supabase PostgreSQL configured" : "NOT CONFIGURED",
    JWT_SECRET_SET: !!process.env.JWT_SECRET,
    STRIPE_SET: !!process.env.STRIPE_SECRET_KEY,
    node_env: process.env.NODE_ENV || "development"
  });
});

// ── Auth middleware ───────────────────────────────────────────────────────────
const auth = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith("Bearer ")) return res.status(401).json({ error:"Non authentifié." });
  try { req.user = jwt.verify(h.slice(7), process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error:"Session expirée. Veuillez vous reconnecter." }); }
};
const requireRole = (...roles) => (req, res, next) => {
  if (req.user.role === "superadmin") return next();
  if (roles.includes(req.user.role)) return next();
  res.status(403).json({ error:"Accès refusé." });
};
const cid = req => req.user.company_id; // multi-tenant isolation shorthand

// ── REGISTER (create company + admin user) ────────────────────────────────────
app.post("/api/register", async (req, res) => {
  try {
    const { company_name, admin_name, admin_email, admin_password, plan } = req.body;
    if (!company_name || !admin_name || !admin_email || !admin_password)
      return res.status(400).json({ error:"Tous les champs sont requis." });
    const p = PLANS[plan || "starter"];
    if (!p) return res.status(400).json({ error:"Plan invalide." });
    const [existing] = await db.query("SELECT id FROM users WHERE email=?", [admin_email.toLowerCase().trim()]);
    if (existing.length > 0) return res.status(409).json({ error:"Cet email est déjà utilisé." });
    const conn = await db.getConnection();
    try {
      await conn.beginTransaction();
      const [comp] = await conn.query(
        "INSERT INTO companies (name,plan,max_users,max_properties,active,subscription_status,trial_ends_at) VALUES (?,?,?,?,1,?,?) RETURNING id",
        [company_name, plan||"starter", p.max_users, p.max_properties, "trial", new Date(Date.now() + (p.trial_days||14)*864e5).toISOString().slice(0,10)]
      );
      const hash = await bcrypt.hash(admin_password, 10);
      const [user] = await conn.query(
        "INSERT INTO users (company_id,name,email,password_hash,role) VALUES (?,?,?,?,?) RETURNING id",
        [comp[0]?.id, admin_name, admin_email.toLowerCase().trim(), hash, "admin"]
      );
      await conn.commit();
      console.log(`✅ New company: ${company_name} (id:${comp[0]?.id})`);
      res.json({ ok:true, company_id:comp[0]?.id, user_id:user[0]?.id, message:"Compte créé!" });
    } catch(e) { await conn.rollback(); throw e; } finally { conn.release(); }
  } catch(err) {
    console.error("Register error:", err.message);
    res.status(500).json({ error:"Erreur serveur: " + err.message });
  }
});

// ── LOGIN ─────────────────────────────────────────────────────────────────────
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error:"Email et mot de passe requis." });
    if (!process.env.JWT_SECRET) return res.status(500).json({ error:"Erreur configuration serveur." });
    const [rows] = await db.query(
      `SELECT u.*, c.name as company_name, c.plan, c.active as company_active,
              c.subscription_status
       FROM users u LEFT JOIN companies c ON c.id=u.company_id
       WHERE u.email=? LIMIT 1`,
      [email.toLowerCase().trim()]
    );
    const user = rows[0];
    console.log(`Login: ${email} → found:${!!user}`);
    if (!user) return res.status(401).json({ error:"Email ou mot de passe incorrect." });
    if (user.role !== "superadmin" && user.company_id && !user.company_active)
      return res.status(403).json({ error:"Compte désactivé. Contactez le support." });
    const ok = await bcrypt.compare(password, user.password_hash);
    console.log(`Login: ${email} → password:${ok}`);
    if (!ok) return res.status(401).json({ error:"Email ou mot de passe incorrect." });
    const token = jwt.sign(
      { userId:user.id, id:user.id, name:user.name, email:user.email, role:user.role,
        company_id:user.company_id, company_name:user.company_name||"", plan:user.plan||"starter" },
      process.env.JWT_SECRET, { expiresIn:"24h" }
    );
    // Check trial status
    let trialInfo = null;
    if (user.subscription_status === "trial" || user.plan) {
      const [comp] = await db.query("SELECT subscription_status,trial_ends_at FROM companies WHERE id=?", [user.company_id]);
      if (comp.length && comp[0].subscription_status === "trial") {
        const daysLeft = comp[0].trial_ends_at
          ? Math.ceil((new Date(comp[0].trial_ends_at) - new Date()) / 864e5)
          : 14;
        trialInfo = { is_trial:true, days_left:daysLeft, expired:daysLeft<=0, trial_ends_at:comp[0].trial_ends_at };
      }
    }
    res.json({ token, trial:trialInfo, user:{
      id:user.id, name:user.name, email:user.email, role:user.role,
      company_id:user.company_id, company_name:user.company_name||"", plan:user.plan||"starter"
    }});
  } catch(err) {
    console.error("Login error:", err.message);
    res.status(500).json({ error:"Erreur serveur: " + err.message });
  }
});

// ── STRIPE: Create checkout session ──────────────────────────────────────────
// ================================================================
// C.I.C.S — Payment Gateway Routes
// Add to server.js BEFORE the start server section
// Supports: Stripe, PayPal, Orange Money (via SenePay), Wave
// ================================================================

// ── Helper: record transaction and activate subscription ─────────
async function activateSubscription(db, companyId, gateway, txId, amount, plan, payerRef) {
  try {
    // Upsert subscription
    const now = new Date();
    const periodEnd = new Date(now);
    periodEnd.setMonth(periodEnd.getMonth() + 1);

    const [existing] = await db.query(
      "SELECT id FROM subscriptions WHERE company_id=?", [companyId]
    );
    if (existing.length) {
      await db.query(
        `UPDATE subscriptions SET plan=?, status='active', payment_gateway=?,
         billing_amount=?, current_period_start=?, current_period_end=?,
         local_transaction_ref=?, updated_at=NOW()
         WHERE company_id=?`,
        [plan, gateway, amount, now, periodEnd, txId, companyId]
      );
    } else {
      await db.query(
        `INSERT INTO subscriptions
         (company_id,plan,status,payment_gateway,billing_amount,billing_currency,
          current_period_start,current_period_end,local_transaction_ref)
         VALUES (?,?,'active',?,?,?,?,?,?)`,
        [companyId, plan, gateway, amount, 'XOF', now, periodEnd, txId]
      );
    }
    // Log transaction
    await db.query(
      `INSERT INTO payment_transactions
       (company_id,gateway,gateway_tx_id,amount,currency,status,payer_email,description)
       VALUES (?,?,?,?,'XOF','succeeded',?,?)`,
      [companyId, gateway, txId, amount, payerRef, `${plan} subscription - ${gateway}`]
    );
    // Update companies table plan
    await db.query(
      "UPDATE companies SET plan=?, subscription_status='active' WHERE id=?",
      [plan, companyId]
    );
    console.log(`✅ Subscription activated: company=${companyId} plan=${plan} gateway=${gateway}`);
  } catch(e) {
    console.error("activateSubscription error:", e.message);
  }
}

// ════════════════════════════════════════════════════════════════
// STRIPE ROUTES (already partially in server.js — enhanced here)
// ════════════════════════════════════════════════════════════════

// ═════════════════════════════════════════════════════════════════════════════
// CORE DATA ROUTES — owners · properties · tenants · payments
//                    users · kasse · frais · problems
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/owners", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM owners WHERE company_id=? ORDER BY name", [cid(req)]);
  res.json(rows);
});

app.post("/api/owners", auth, requireRole("admin","manager"), async (req, res) => {
  const { name, phone, propriete, loyer, commission, status, notes } = req.body;
  const [r] = await db.query(
    "INSERT INTO owners (company_id,name, phone, commission, status, notes) VALUES (?,?,?,?,?,?) RETURNING id",
    [cid(req), name, phone || null, commission || 0.07, status || "active", notes || null]
  );
  res.json({ id: r[0]?.id, name, phone, commission, status, notes });
});

app.put("/api/owners/:id", auth, requireRole("admin","manager"), async (req, res) => {
  const { name, phone, propriete, loyer, commission, status, notes } = req.body;
  await db.query(
    "UPDATE owners SET name=?, phone=?, propriete=?, loyer=?, commission=?, status=?, notes=? WHERE id=? AND company_id=?", [name, phone || null, propriete || null, loyer || 0, commission, status, notes || null, req.params.id, cid(req)]
  );
  res.json({ ok: true });
});

app.delete("/api/owners/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM owners WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// PROPERTIES  (propriétés)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/properties", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM properties WHERE company_id=? ORDER BY quartier", [cid(req)]);
  res.json(rows);
});

app.post("/api/properties", auth, requireRole("admin","manager"), async (req, res) => {
  const { nom, quartier, proprietaire, owner_id, loyer, status, notes } = req.body;
  const [r] = await db.query(
    "INSERT INTO properties (company_id,nom, quartier, proprietaire, owner_id, loyer, status, notes) VALUES (?,?,?,?,?,?,?,?) RETURNING id",
    [cid(req), nom || null, quartier, proprietaire, owner_id || null, loyer || 0, status || "occupied", notes || null]
  );
  res.json({ id: r[0]?.id, quartier, proprietaire, owner_id, status, notes });
});

app.put("/api/properties/:id", auth, requireRole("admin","manager"), async (req, res) => {
  const { nom, quartier, proprietaire, owner_id, loyer, status, notes } = req.body;
  await db.query(
    "UPDATE properties SET nom=?, quartier=?, proprietaire=?, owner_id=?, loyer=?, status=?, notes=? WHERE id=? AND company_id=?", [nom || null, quartier, proprietaire, owner_id || null, loyer || 0, status, notes || null, req.params.id, cid(req)]
  );
  res.json({ ok: true });
});

app.delete("/api/properties/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM properties WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// TENANTS  (locataires)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/tenants", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM tenants WHERE company_id=? ORDER BY code", [cid(req)]);
  res.json(rows);
});

app.post("/api/tenants", auth, requireRole("admin","manager"), async (req, res) => {
  const { code, name, phone, property_id, quartier, proprietaire, loyer, arrieres, status } = req.body;
  const [r] = await db.query(
    "INSERT INTO tenants (company_id,code,name,phone,property_id,quartier,proprietaire,loyer,arrieres,status) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id",
    [cid(req), code||null, name, phone||null, property_id||null, quartier||null, proprietaire||null, loyer||0, arrieres||0, status||"active"]
  );
  res.json({ id: r[0]?.id, ...req.body });
});

app.put("/api/tenants/:id", auth, requireRole("admin","manager"), async (req, res) => {
  const { code, name, phone, property_id, quartier, proprietaire, loyer, arrieres, status } = req.body;
  await db.query(
    "UPDATE tenants SET code=?,name=?,phone=?,property_id=?,quartier=?,proprietaire=?,loyer=?,arrieres=?,status=? WHERE id=? AND company_id=?", [code||null, name, phone||null, property_id||null, quartier||null, proprietaire||null, loyer||0, arrieres||0, status||"active", req.params.id, cid(req)]
  );
  res.json({ ok: true });
});

app.delete("/api/tenants/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM tenants WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// PAYMENTS  (paiements)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/payments", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM payments WHERE company_id=? ORDER BY month DESC, tenant_id", [cid(req)]);
  res.json(rows);
});

app.post("/api/payments", auth, requireRole("admin","manager"), async (req, res) => {
  const { tenant_id, month, loyer, arrieres, amount_due, amount_paid, date_paid, mode, status, late } = req.body;
  const [r] = await db.query(
    "INSERT INTO payments (company_id,tenant_id,month,loyer,arrieres,amount_due,amount_paid,date_paid,mode,status,late) VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
    [cid(req), tenant_id, month||null, loyer||0, arrieres||0, amount_due||0, amount_paid||0, date_paid||null, mode||null, status||"unpaid", late||0]
  );
  res.json({ id: r[0]?.id, ...req.body });
});

app.put("/api/payments/:id", auth, requireRole("admin","manager"), async (req, res) => {
  const { loyer, arrieres, amount_due, amount_paid, date_paid, mode, status, late } = req.body;
  await db.query(
    "UPDATE payments SET loyer=?,arrieres=?,amount_due=?,amount_paid=?,date_paid=?,mode=?,status=?,late=? WHERE id=? AND company_id=?", [loyer||0, arrieres||0, amount_due||0, amount_paid||0, date_paid||null, mode||null, status||"unpaid", late||0, req.params.id, cid(req)]
  );
  res.json({ ok: true });
});

app.delete("/api/payments/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM payments WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// USERS  (gestion des utilisateurs — admin only)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/users", auth, requireRole("admin"), async (req, res) => {
  const [rows] = await db.query("SELECT id, name, email, role, created_at FROM users ORDER BY name");
  res.json(rows);
});

app.post("/api/users", auth, requireRole("admin"), async (req, res) => {
  // Destructure FIRST before using any fields
  const { name, email, password, role } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: "Tous les champs sont requis." });
  // Then check for duplicate email
  const [_existing] = await db.query("SELECT id FROM users WHERE email=?", [email.toLowerCase()]);
  if (_existing.length > 0) return res.status(409).json({ error: "Cet email est déjà utilisé." });
  const hash = await bcrypt.hash(password, 10);
  try {
    const [r] = await db.query(
      "INSERT INTO users (company_id,name, email, password_hash, role) VALUES (?,?,?,?,?) RETURNING id",
      [cid(req), name, email.toLowerCase(), hash, role || "viewer"]
    );
    res.json({ id: r[0]?.id, name, email, role: role || "viewer" });
  } catch (err) {
    if (err.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "Cet email est déjà utilisé." });
    throw err;
  }
});

app.put("/api/users/:id", auth, requireRole("admin"), async (req, res) => {
  const { name, email, role, password } = req.body;
  if (password) {
    const hash = await bcrypt.hash(password, 10);
    await db.query("UPDATE users SET name=?,email=?,role=?,password_hash=? WHERE id=? AND company_id=?", [name, email.toLowerCase(), role, hash, req.params.id, cid(req)]);
  } else {
    await db.query("UPDATE users SET name=?,email=?,role=? WHERE id=? AND company_id=?", [name, email.toLowerCase(), role, req.params.id, cid(req)]);
  }
  res.json({ ok: true });
});

app.delete("/api/users/:id", auth, requireRole("admin"), async (req, res) => {
  if (parseInt(req.params.id) === req.user.id) {
    return res.status(400).json({ error: "Vous ne pouvez pas supprimer votre propre compte." });
  }
  await db.query("DELETE FROM users WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// KASSE — entrées et sorties de caisse (admin only)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/kasse/entrees", auth, requireRole("admin"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM kasse_entrees WHERE company_id=? ORDER BY created_at DESC", [cid(req)]);
  res.json(rows);
});
app.post("/api/kasse/entrees", auth, requireRole("admin"), async (req, res) => {
  const { payer, avance, detail, montant, mois } = req.body;
  const [r] = await db.query(
    "INSERT INTO kasse_entrees (company_id,payer,avance,detail,montant,mois) VALUES (?,?,?,?,?,?) RETURNING id",
    [cid(req), payer||0, avance||0, detail||null, montant||0, mois||null]
  );
  res.json({ id: r[0]?.id, ...req.body });
});
app.put("/api/kasse/entrees/:id", auth, requireRole("admin"), async (req, res) => {
  const { payer, avance, detail, montant, mois } = req.body;
  await db.query("UPDATE kasse_entrees SET payer=?,avance=?,detail=?,montant=?,mois=? WHERE id=? AND company_id=?", [payer||0, avance||0, detail||null, montant||0, mois||null, req.params.id, cid(req)]);
  res.json({ ok: true });
});
app.delete("/api/kasse/entrees/:id", auth, requireRole("admin"), async (req, res) => {
  await db.query("DELETE FROM kasse_entrees WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

app.get("/api/kasse/sorties", auth, requireRole("admin"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM kasse_sorties WHERE company_id=? ORDER BY created_at DESC", [cid(req)]);
  res.json(rows);
});
app.post("/api/kasse/sorties", auth, requireRole("admin"), async (req, res) => {
  const { beneficiaire, detail, montant, mois } = req.body;
  const [r] = await db.query(
    "INSERT INTO kasse_sorties (company_id,beneficiaire,detail,montant,mois) VALUES (?,?,?,?,?) RETURNING id",
    [cid(req), beneficiaire||null, detail||null, montant||0, mois||null]
  );
  res.json({ id: r[0]?.id, ...req.body });
});
app.put("/api/kasse/sorties/:id", auth, requireRole("admin"), async (req, res) => {
  const { beneficiaire, detail, montant, mois } = req.body;
  await db.query("UPDATE kasse_sorties SET beneficiaire=?,detail=?,montant=?,mois=? WHERE id=? AND company_id=?", [beneficiaire||null, detail||null, montant||0, mois||null, req.params.id, cid(req)]);
  res.json({ ok: true });
});
app.delete("/api/kasse/sorties/:id", auth, requireRole("admin"), async (req, res) => {
  await db.query("DELETE FROM kasse_sorties WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// FRAIS GÉNÉRAUX
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/frais", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM frais WHERE company_id=? ORDER BY date_frais DESC", [cid(req)]);
  res.json(rows);
});
app.post("/api/frais", auth, requireRole("admin","manager"), async (req, res) => {
  const { label, categorie, montant, date_frais, notes } = req.body;
  const [r] = await db.query(
    "INSERT INTO frais (company_id,label,categorie,montant,date_frais,notes) VALUES (?,?,?,?,?,?) RETURNING id",
    [cid(req), label, categorie||null, montant||0, date_frais||null, notes||null]
  );
  res.json({ id: r[0]?.id, ...req.body });
});
app.put("/api/frais/:id", auth, requireRole("admin","manager"), async (req, res) => {
  const { label, categorie, montant, date_frais, notes } = req.body;
  await db.query("UPDATE frais SET label=?,categorie=?,montant=?,date_frais=?,notes=? WHERE id=? AND company_id=?", [label, categorie||null, montant||0, date_frais||null, notes||null, req.params.id, cid(req)]);
  res.json({ ok: true });
});
app.delete("/api/frais/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM frais WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// FRAIS PROPRIÉTÉS
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/frais-proprios", auth, requireRole("admin","manager","viewer"), async (req, res) => {
  try {
    // COALESCE handles both old schema (montant) and new schema (montant_du/montant_paye)
    // Always returns date_frais so the frontend f.date field is populated
    const [rows] = await db.query(`
      SELECT id, property_id, label, categorie, date_frais,
        COALESCE(montant_du,   montant, 0) AS montant_du,
        COALESCE(montant_paye, 0)          AS montant_paye,
        COALESCE(solde,        montant, 0) AS solde,
        COALESCE(status, 'impaye')         AS status,
        notes, created_at
      FROM frais_proprios
      ORDER BY date_frais DESC`);
    res.json(rows);
  } catch (err) {
    // Fallback to plain SELECT if new columns don't exist yet
    const [rows] = await db.query("SELECT * FROM frais_proprios WHERE company_id=? ORDER BY date_frais DESC", [cid(req)]);
    res.json(rows);
  }
});
app.post("/api/frais-proprios", auth, requireRole("admin","manager"), async (req, res) => {
  try {
    // Frontend sends: montant_du, montant_paye, date, status
    // DB may have old schema (montant, date_frais) or new schema with extra columns
    const { property_id, label, categorie, montant_du, montant_paye, date, date_frais, montant, notes, status } = req.body;
    const du    = parseFloat(montant_du   ?? montant   ?? 0) || 0;
    const paye  = parseFloat(montant_paye ?? 0) || 0;
    const solde = du - paye;
    const st    = status || (paye >= du && paye > 0 ? 'paye' : paye > 0 ? 'partiel' : 'impaye');
    const dt    = date || date_frais || null;  // accept either field name

    let r;
    try {
      // Try new schema first (has montant_du, montant_paye, solde, status columns)
      [r] = await db.query(
        "INSERT INTO frais_proprios (company_id,property_id,label,categorie,montant_du,montant_paye,solde,status,date_frais,notes) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id",
        [cid(req), property_id||null, label, categorie||null, du, paye, solde, st, dt, notes||null]
      );
    } catch (schemaErr) {
      // Fall back to old schema (only has montant, date_frais columns)
      console.log("Using old schema for frais_proprios insert");
      [r] = await db.query(
        "INSERT INTO frais_proprios (company_id,property_id,label,categorie,montant,date_frais,notes) VALUES (?,?,?,?,?,?,?) RETURNING id",
        [cid(req), property_id||null, label, categorie||null, du, dt, notes||null]
      );
    }
    res.json({ id: r[0]?.id, ...req.body });
  } catch (err) {
    console.error("FraisProprios POST error:", err.message);
    res.status(500).json({ error: "Erreur serveur: " + err.message });
  }
});
app.put("/api/frais-proprios/:id", auth, requireRole("admin","manager"), async (req, res) => {
  try {
    const { property_id, label, categorie, montant_du, montant_paye, date, date_frais, montant, notes, status } = req.body;
    const du    = parseFloat(montant_du   ?? montant   ?? 0) || 0;
    const paye  = parseFloat(montant_paye ?? 0) || 0;
    const solde = du - paye;
    const st    = status || (paye >= du && paye > 0 ? 'paye' : paye > 0 ? 'partiel' : 'impaye');
    const dt    = date || date_frais || null;

    try {
      await db.query(
        "UPDATE frais_proprios SET property_id=?,label=?,categorie=?,montant_du=?,montant_paye=?,solde=?,status=?,date_frais=?,notes=? WHERE id=? AND company_id=?", [property_id||null, label, categorie||null, du, paye, solde, st, dt, notes||null, req.params.id, cid(req)]
      );
    } catch (schemaErr) {
      await db.query(
        "UPDATE frais_proprios SET property_id=?,label=?,categorie=?,montant=?,date_frais=?,notes=? WHERE id=? AND company_id=?", [property_id||null, label, categorie||null, du, dt, notes||null, req.params.id, cid(req)]
      );
    }
    res.json({ ok: true });
  } catch (err) {
    console.error("FraisProprios PUT error:", err.message);
    res.status(500).json({ error: "Erreur serveur: " + err.message });
  }
});
app.delete("/api/frais-proprios/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM frais_proprios WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// PROBLEMS (problèmes / tickets)
// ─────────────────────────────────────────────────────────────────────────────

app.get("/api/problems", auth, requireRole("admin","manager","viewer","maintenance"), async (req, res) => {
  const [rows] = await db.query("SELECT * FROM problems WHERE company_id=? ORDER BY created_at DESC", [cid(req)]);
  res.json(rows);
});
app.post("/api/problems", auth, requireRole("admin","manager","maintenance"), async (req, res) => {
  try {
    // Frontend sends: property_id, title, type, priority, status,
    //   reported_by, reported_at, comment, cost_to_fix, closed_at
    // DB columns:     property_id, title, type, priority, status,
    //   description,  date_reported, date_resolved, cost, notes
    const { property_id, title, type, priority, status,
            reported_by, reported_at, comment, cost_to_fix, closed_at } = req.body;
    const [r] = await db.query(
      `INSERT INTO problems
        (property_id, title, type, priority, status, description, date_reported, date_resolved, cost, notes)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      [
        property_id  || null,
        title,
        type         || null,
        priority     || 'normal',
        status       || 'open',
        comment      || null,           // comment → description
        reported_at  || null,           // reported_at → date_reported
        closed_at    || null,           // closed_at → date_resolved
        cost_to_fix  || 0,              // cost_to_fix → cost
        reported_by  ? `Signalé par: ${reported_by}` : null  // reported_by → notes
      ]
    );
    res.json({ id: r[0]?.id, ...req.body });
  } catch (err) {
    console.error("Problems POST error:", err.message);
    res.status(500).json({ error: "Erreur serveur: " + err.message });
  }
});
app.put("/api/problems/:id", auth, requireRole("admin","manager","maintenance"), async (req, res) => {
  try {
    const { property_id, title, type, priority, status,
            reported_by, reported_at, comment, cost_to_fix, closed_at } = req.body;
    await db.query(
      `UPDATE problems SET
        property_id=?, title=?, type=?, priority=?, status=?,
        description=?, date_reported=?, date_resolved=?, cost=?, notes=?
       WHERE id=?`,
      [
        property_id  || null,
        title,
        type         || null,
        priority     || 'normal',
        status       || 'open',
        comment      || null,
        reported_at  || null,
        closed_at    || null,
        cost_to_fix  || 0,
        reported_by  ? `Signalé par: ${reported_by}` : null,
        req.params.id
      ]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error("Problems PUT error:", err.message);
    res.status(500).json({ error: "Erreur serveur: " + err.message });
  }
});
app.delete("/api/problems/:id", auth, requireRole("admin","manager"), async (req, res) => {
  await db.query("DELETE FROM problems WHERE id=? AND company_id=?", [req.params.id, cid(req)]);
  res.json({ ok: true });
});


// ─────────────────────────────────────────────────────────────────────────────
// HEALTH CHECK
// ─────────────────────────────────────────────────────────────────────────────

// ═════════════════════════════════════════════════════════════════════════════
// FEATURE 1 — NOTIFICATION ENGINE
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/notifications", auth, async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT * FROM notifications WHERE company_id=? AND status != 'dismissed' ORDER BY CASE priority WHEN 'urgent' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, created_at DESC LIMIT 100",
      [cid(req)]);
    res.json(rows);
  } catch(e){ res.json([]); }
});

app.post("/api/notifications/generate", auth, requireRole("admin","manager"), async (req, res) => {
  try {
    const today = new Date();
    const curMonth = today.getFullYear()+'-'+String(today.getMonth()+1).padStart(2,'0');
    const created = [];
    const upsert = async (type, priority, title, msg, eType, eId, dueDate) => {
      const [ex] = await db.query("SELECT id FROM notifications WHERE company_id=? AND type=? AND entity_id=? AND status='unread'", [cid(req), type, eId]);
      if (!ex.length) {
        await db.query("INSERT INTO notifications (company_id,type,priority,title,message,entity_type,entity_id,due_date) VALUES (?,?,?,?,?,?,?,?)", [cid(req),type,priority,title,msg,eType,eId,dueDate]);
        created.push(type+':'+eId);
      }
    };
    const [tenants]  = await db.query("SELECT * FROM tenants WHERE company_id=? AND status='active'", [cid(req)]);
    const [payments] = await db.query("SELECT * FROM payments WHERE company_id=? AND month=?", [cid(req), curMonth]);
    const [problems] = await db.query("SELECT * FROM problems WHERE company_id=? AND status!='closed'", [cid(req)]);
    const [movedOut] = await db.query("SELECT * FROM tenants WHERE company_id=? AND status='inactive' AND move_out_date IS NOT NULL AND (deposit_returned IS NULL OR deposit_returned=false)", [cid(req)]);
    for (const t of tenants) {
      if (parseFloat(t.arrieres||0)>0) await upsert('arrears', parseFloat(t.arrieres)>t.loyer*2?'urgent':'normal', `Arrieres: ${t.name}`, `Arrieres de ${parseInt(t.arrieres).toLocaleString()} FCFA`, 'tenant', t.id, today.toISOString().slice(0,10));
      if (today.getDate()>5 && !payments.find(p=>p.tenant_id===t.id&&parseFloat(p.amount_paid||0)>0)) await upsert('rent_due','urgent',`Loyer impaye: ${t.name}`,`Loyer de ${parseInt(t.loyer).toLocaleString()} FCFA non paye (${curMonth})`,'tenant',t.id,today.toISOString().slice(0,10));
      if (t.lease_end) { const d=Math.ceil((new Date(t.lease_end)-today)/864e5); if(d>=0&&d<=90) await upsert('renewal',d<=30?'urgent':'normal',`Renouvellement: ${t.name}`,`Bail expire dans ${d}j le ${t.lease_end}`,'tenant',t.id,t.lease_end); }
    }
    for (const p of problems) { const age=p.date_reported?Math.ceil((today-new Date(p.date_reported))/864e5):0; const sla={urgente:2,normale:7,faible:30}[p.priority]||7; if(age>sla) await upsert('maintenance_overdue','urgent',`Maintenance depassee: ${p.title}`,`Ouvert depuis ${age}j (SLA:${sla}j)`,'problem',p.id,today.toISOString().slice(0,10)); }
    for (const t of movedOut) { const dl=new Date(t.move_out_date); dl.setDate(dl.getDate()+14); const d=Math.ceil((dl-today)/864e5); if(d<=14) await upsert('deposit_deadline',d<=3?'urgent':'normal',`Caution a rembourser: ${t.name}`,d<=0?`DELAI DEPASSE!`:`${d}j restants pour rembourser`,'tenant',t.id,dl.toISOString().slice(0,10)); }
    res.json({ ok:true, created:created.length, items:created });
  } catch(e){ console.error("Notif gen:",e.message); res.status(500).json({error:e.message}); }
});

app.put("/api/notifications/:id", auth, async (req,res) => {
  await db.query("UPDATE notifications SET status=?,read_at=? WHERE id=? AND company_id=?", [req.body.status,req.body.status==='read'?new Date():null,req.params.id,cid(req)]);
  res.json({ok:true});
});
app.delete("/api/notifications/:id", auth, async (req,res) => {
  await db.query("UPDATE notifications SET status='dismissed' WHERE id=? AND company_id=?", [req.params.id,cid(req)]);
  res.json({ok:true});
});

// ═════════════════════════════════════════════════════════════════════════════
// FEATURE 2 — AUDIT LOG
// ═════════════════════════════════════════════════════════════════════════════
app.post("/api/audit-log", auth, async (req,res) => {
  try {
    const {action,entity_type,entity_id,entity_name,changes}=req.body;
    await db.query("INSERT INTO audit_log (company_id,user_id,user_name,action,entity_type,entity_id,entity_name,changes) VALUES (?,?,?,?,?,?,?,?)",
      [cid(req),req.user.id,req.user.name,action||'action',entity_type||'unknown',entity_id||null,entity_name||null,JSON.stringify(changes||{})]);
    res.json({ok:true});
  } catch(e){ res.json({ok:false}); }
});
app.get("/api/audit-log", auth, requireRole("admin"), async (req,res) => {
  try {
    const {entity_type,entity_id,limit=100}=req.query;
    let sql="SELECT * FROM audit_log WHERE company_id=?"; const params=[cid(req)];
    if(entity_type){sql+=" AND entity_type=?";params.push(entity_type);}
    if(entity_id){sql+=" AND entity_id=?";params.push(entity_id);}
    sql+=" ORDER BY created_at DESC LIMIT ?"; params.push(parseInt(limit));
    const [rows]=await db.query(sql,params); res.json(rows);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ═════════════════════════════════════════════════════════════════════════════
// FEATURE 3 — PAYMENT PLANS & WAIVERS
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/payment-plans", auth, async (req,res) => {
  try {
    const [rows]=await db.query(
      "SELECT pp.*,t.name as tenant_name,t.loyer as tenant_loyer,u1.name as req_by_name,u2.name as appr_by_name FROM payment_plans pp LEFT JOIN tenants t ON t.id=pp.tenant_id LEFT JOIN users u1 ON u1.id=pp.requested_by LEFT JOIN users u2 ON u2.id=pp.approved_by WHERE pp.company_id=? ORDER BY pp.created_at DESC",
      [cid(req)]);
    res.json(rows);
  } catch(e){ res.json([]); }
});
app.post("/api/payment-plans", auth, requireRole("admin","manager"), async (req,res) => {
  try {
    const {tenant_id,type,total_amount,reason,installments,start_date,end_date,notes}=req.body;
    const ia=Math.ceil((total_amount||0)/(installments||1));
    const [r]=await db.query("INSERT INTO payment_plans (company_id,tenant_id,type,total_amount,reason,installments,installment_amount,start_date,end_date,status,requested_by,notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id",[cid(req),tenant_id,type||'plan',total_amount||0,reason||null,installments||1,ia,start_date||null,end_date||null,'pending',req.user.id,notes||null]);
    const planId=r[0]?.id;
    if((type||'plan')==='plan'&&(installments||1)>1&&start_date){for(let i=0;i<installments;i++){const d=new Date(start_date);d.setMonth(d.getMonth()+i);await db.query("INSERT INTO plan_installments (company_id,plan_id,tenant_id,due_date,amount,status) VALUES (?,?,?,?,?,?)",[cid(req),planId,tenant_id,d.toISOString().slice(0,10),ia,'pending']);}}
    await writeAudit(req,'create','payment_plan',planId,`Plan for tenant ${tenant_id}`,req.body);
    res.json({id:planId});
  } catch(e){ console.error("PP POST:",e.message); res.status(500).json({error:e.message}); }
});
app.put("/api/payment-plans/:id/approve", auth, requireRole("admin"), async (req,res) => {
  try { await db.query("UPDATE payment_plans SET status='approved',approved_by=?,approved_at=NOW() WHERE id=? AND company_id=?",[req.user.id,req.params.id,cid(req)]); await writeAudit(req,'approve','payment_plan',req.params.id,'Approved'); res.json({ok:true}); } catch(e){ res.status(500).json({error:e.message}); }
});
app.put("/api/payment-plans/:id/reject", auth, requireRole("admin"), async (req,res) => {
  try { await db.query("UPDATE payment_plans SET status='rejected',approved_by=?,approved_at=NOW(),rejection_reason=? WHERE id=? AND company_id=?",[req.user.id,req.body.rejection_reason||null,req.params.id,cid(req)]); await writeAudit(req,'reject','payment_plan',req.params.id,req.body.rejection_reason||'Rejected'); res.json({ok:true}); } catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/payment-plans/:id/installments", auth, async (req,res) => {
  try { const [r]=await db.query("SELECT * FROM plan_installments WHERE plan_id=? AND company_id=? ORDER BY due_date",[req.params.id,cid(req)]); res.json(r); } catch(e){ res.json([]); }
});
app.put("/api/payment-plans/:id/installments/:iid", auth, requireRole("admin","manager"), async (req,res) => {
  try { await db.query("UPDATE plan_installments SET amount_paid=?,paid_at=?,status=? WHERE id=? AND company_id=?",[req.body.amount_paid||0,req.body.paid_at||null,req.body.status||'paid',req.params.iid,cid(req)]); res.json({ok:true}); } catch(e){ res.status(500).json({error:e.message}); }
});

// ═════════════════════════════════════════════════════════════════════════════
// FEATURE 4 — INSPECTIONS
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/inspections", auth, async (req,res) => {
  try {
    const {property_id,tenant_id}=req.query;
    let sql="SELECT i.*,p.nom as property_name,p.quartier,t.name as tenant_name FROM inspections i LEFT JOIN properties p ON p.id=i.property_id LEFT JOIN tenants t ON t.id=i.tenant_id WHERE i.company_id=?";
    const params=[cid(req)];
    if(property_id){sql+=" AND i.property_id=?";params.push(property_id);}
    if(tenant_id){sql+=" AND i.tenant_id=?";params.push(tenant_id);}
    sql+=" ORDER BY i.inspection_date DESC";
    const [r]=await db.query(sql,params); res.json(r);
  } catch(e){ res.json([]); }
});
app.post("/api/inspections", auth, requireRole("admin","manager"), async (req,res) => {
  try {
    const {property_id,tenant_id,type,inspection_date,tenant_present,overall_condition,notes,deposit_amount,items}=req.body;
    const [r]=await db.query("INSERT INTO inspections (company_id,property_id,tenant_id,type,status,inspection_date,conducted_by,tenant_present,overall_condition,notes,deposit_amount) VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING id",[cid(req),property_id||null,tenant_id||null,type||'move_in','draft',inspection_date||new Date().toISOString().slice(0,10),req.user.id,tenant_present?true:false,overall_condition||'good',notes||null,deposit_amount||0]);
    const iid=r[0]?.id;
    if(items&&items.length){for(const it of items){await db.query("INSERT INTO inspection_items (company_id,inspection_id,room,item,condition_in,notes_in,deduction) VALUES (?,?,?,?,?,?,?)",[cid(req),iid,it.room||'',it.item||'',it.condition_in||'good',it.notes_in||null,it.deduction||0]);}}
    await writeAudit(req,'create','inspection',iid,`${type} inspection`);
    res.json({id:iid});
  } catch(e){ console.error("Insp POST:",e.message); res.status(500).json({error:e.message}); }
});
app.put("/api/inspections/:id", auth, requireRole("admin","manager"), async (req,res) => {
  try {
    const {status,overall_condition,notes,deduction_amount,deduction_notes,tenant_signature}=req.body;
    await db.query("UPDATE inspections SET status=?,overall_condition=?,notes=?,deduction_amount=?,deduction_notes=?,tenant_signature=? WHERE id=? AND company_id=?",[status||'draft',overall_condition||'good',notes||null,deduction_amount||0,deduction_notes||null,tenant_signature?true:false,req.params.id,cid(req)]);
    await writeAudit(req,'update','inspection',req.params.id,`Updated to ${status}`);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/inspections/:id/items", auth, async (req,res) => {
  try { const [r]=await db.query("SELECT * FROM inspection_items WHERE inspection_id=? AND company_id=? ORDER BY room,item",[req.params.id,cid(req)]); res.json(r); } catch(e){ res.json([]); }
});

// ═════════════════════════════════════════════════════════════════════════════
// FEATURE 5 — OWNER ALERTS
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/owner-alerts/settings", auth, requireRole("admin"), async (req,res) => {
  try { const [r]=await db.query("SELECT * FROM owner_alert_settings WHERE company_id=? ORDER BY owner_id,alert_type",[cid(req)]); res.json(r); } catch(e){ res.json([]); }
});
app.put("/api/owner-alerts/settings", auth, requireRole("admin"), async (req,res) => {
  try {
    for(const s of(req.body.settings||[])){
      const [ex]=await db.query("SELECT id FROM owner_alert_settings WHERE company_id=? AND alert_type=?",[cid(req),s.alert_type]);
      if(ex.length) await db.query("UPDATE owner_alert_settings SET threshold_amount=?,threshold_days=?,active=? WHERE id=?",[s.threshold_amount||0,s.threshold_days||0,s.active!==false?true:false,ex[0].id]);
      else await db.query("INSERT INTO owner_alert_settings (company_id,owner_id,alert_type,threshold_amount,threshold_days) VALUES (?,?,?,?,?)",[cid(req),s.owner_id||null,s.alert_type,s.threshold_amount||0,s.threshold_days||0]);
    }
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/owner-alerts/check", auth, requireRole("admin","manager"), async (req,res) => {
  try {
    const [settings]=await db.query("SELECT * FROM owner_alert_settings WHERE company_id=? AND active=true",[cid(req)]);
    const [tenants]=await db.query("SELECT * FROM tenants WHERE company_id=?",[cid(req)]);
    const [owners]=await db.query("SELECT * FROM owners WHERE company_id=?",[cid(req)]);
    const [problems]=await db.query("SELECT * FROM problems WHERE company_id=? AND status!='closed'",[cid(req)]);
    const [props]=await db.query("SELECT * FROM properties WHERE company_id=?",[cid(req)]);
    const today=new Date(); const alerts=[];
    for(const s of settings){
      if(s.alert_type==='arrears'){for(const o of owners){const total=tenants.filter(t=>t.proprietaire===o.name).reduce((a,t)=>a+parseFloat(t.arrieres||0),0);if(total>parseFloat(s.threshold_amount))alerts.push({owner:o.name,type:'arrears',severity:'high',message:`Arrieres ${total.toLocaleString()} FCFA > seuil ${parseInt(s.threshold_amount).toLocaleString()} FCFA`,amount:total});}}
      if(s.alert_type==='repair_expense'){for(const p of problems.filter(pr=>parseFloat(pr.cost||0)>parseFloat(s.threshold_amount))){const prop=props.find(pr=>pr.id===p.property_id);alerts.push({owner:prop?.proprietaire||'?',type:'repair_expense',severity:'medium',message:`Reparation "${p.title}": ${parseInt(p.cost||0).toLocaleString()} FCFA > seuil`,amount:p.cost});}}
      if(s.alert_type==='vacancy'){for(const p of props.filter(pr=>!tenants.some(t=>t.property_id===pr.id&&t.status==='active')))alerts.push({owner:p.proprietaire,type:'vacancy',severity:'medium',message:`"${p.nom||p.quartier}" vacante`,property_id:p.id});}
      if(s.alert_type==='lease_expiry'){for(const t of tenants.filter(t=>t.lease_end&&t.status==='active')){const d=Math.ceil((new Date(t.lease_end)-today)/864e5);if(d<=s.threshold_days&&d>=0)alerts.push({owner:t.proprietaire,type:'lease_expiry',severity:d<=30?'high':'medium',message:`Bail de ${t.name} expire dans ${d}j`,days_left:d});}}
    }
    res.json({alerts,count:alerts.length});
  } catch(e){ res.status(500).json({error:e.message}); }
});


app.post("/api/stripe/create-checkout", async (req, res) => {
  if (!stripe) return res.status(503).json({ error: "Stripe non configuré. Ajoutez STRIPE_SECRET_KEY dans les variables d'environnement." });
  try {
    const { plan, company_name, admin_name, admin_email } = req.body;
    const priceMap = {
      starter:    process.env.STRIPE_PRICE_STARTER,
      pro:        process.env.STRIPE_PRICE_PRO,
      enterprise: process.env.STRIPE_PRICE_ENTERPRISE,
    };
    const priceId = priceMap[plan];
    if (!priceId) return res.status(400).json({ error: `Plan "${plan}" invalide ou Price ID Stripe manquant. Vérifiez STRIPE_PRICE_STARTER/PRO/ENTERPRISE.` });

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ["card"],
      mode: "subscription",
      line_items: [{ price: priceId, quantity: 1 }],
      customer_email: admin_email,
      metadata: { company_name, admin_name, admin_email, plan },
      success_url: `${process.env.APP_URL || ""}/login?success=1&plan=${plan}`,
      cancel_url:  `${process.env.APP_URL || ""}/register?cancelled=1`,
    });
    res.json({ url: session.url });
  } catch(err) {
    console.error("Stripe checkout error:", err.message);
    res.status(500).json({ error: "Erreur Stripe: " + err.message });
  }
});

app.post("/api/stripe/webhook", async (req, res) => {
  if (!stripe) return res.status(503).json({ error: "Stripe non configuré." });
  const sig = req.headers["stripe-signature"];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch(err) {
    console.error("Stripe webhook signature error:", err.message);
    return res.status(400).json({ error: "Signature webhook invalide." });
  }

  console.log(`Stripe event: ${event.type}`);
  try {
    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data.object;
        const { company_name, admin_name, admin_email, plan } = session.metadata || {};
        if (!admin_email) break;

        // Check if company already exists
        const [existing] = await db.query("SELECT id FROM users WHERE email=?", [admin_email.toLowerCase()]);
        if (existing.length === 0 && company_name) {
          // Auto-create company + admin user
          const p = PLANS[plan || "starter"];
          const conn = await db.getConnection();
          try {
            await conn.beginTransaction();
            const [comp] = await conn.query(
              "INSERT INTO companies (name,plan,max_users,max_properties,active,subscription_status,stripe_customer_id,stripe_subscription_id) VALUES (?,?,?,?,1,'active',?,?)",
              [company_name, plan || "starter", p.max_users, p.max_properties, session.customer, session.subscription]
            );
            const compId = comp[0]?.id;
            // Generate secure temporary password
            const tempPass = Math.random().toString(36).slice(-8).toUpperCase() + "!2#" + Math.floor(Math.random()*90+10);
            const hash = await bcrypt.hash(tempPass, 10);
            await conn.query(
              "INSERT INTO users (company_id,name,email,password_hash,role) VALUES (?,?,?,?,?)",
              [compId, admin_name || admin_email, admin_email.toLowerCase(), hash, "admin"]
            );
            await conn.commit();
            await activateSubscription(db, compId, "stripe", session.subscription, 0, plan, admin_email);
            console.log(`✅ Auto-created via Stripe: ${company_name} (temp_pwd: ${tempPass})`);
          } catch(e) { await conn.rollback(); throw e; } finally { conn.release(); }
        }
        break;
      }
      case "invoice.payment_succeeded": {
        const inv = event.data.object;
        const [comp] = await db.query("SELECT id FROM companies WHERE stripe_customer_id=?", [inv.customer]);
        if (comp.length) {
          await activateSubscription(db, comp[0].id, "stripe", inv.id, inv.amount_paid / 100, "active", inv.customer_email);
        }
        break;
      }
      case "customer.subscription.deleted":
      case "invoice.payment_failed": {
        const obj = event.data.object;
        const custId = obj.customer;
        if (custId) {
          await db.query("UPDATE companies SET subscription_status='cancelled', active=0 WHERE stripe_customer_id=?", [custId]);
          await db.query("UPDATE subscriptions SET status='cancelled' WHERE stripe_customer_id=?", [custId]);
          console.log(`⚠️ Subscription cancelled/failed: ${custId}`);
        }
        break;
      }
    }
    res.json({ received: true });
  } catch(err) {
    console.error("Stripe webhook processing error:", err.message);
    res.status(500).json({ error: err.message });
  }
});

// ════════════════════════════════════════════════════════════════
// WAVE PAYMENT ROUTES
// Docs: docs.wave.com/business
// ════════════════════════════════════════════════════════════════
const WAVE_API = process.env.WAVE_SANDBOX === "true"
  ? "https://api.sandbox.wave.com/v1"
  : "https://api.wave.com/v1";

app.post("/api/wave/create-checkout", async (req, res) => {
  if (!process.env.WAVE_API_KEY) return res.status(503).json({ error: "Wave non configuré. Ajoutez WAVE_API_KEY." });
  try {
    const { plan, company_name, admin_name, admin_email } = req.body;
    const PLAN_AMOUNTS = { starter: 15000, pro: 35000, enterprise: 75000 };
    const amount = PLAN_AMOUNTS[plan];
    if (!amount) return res.status(400).json({ error: "Plan invalide." });

    const response = await fetch(`${WAVE_API}/checkout/sessions`, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${process.env.WAVE_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount: String(amount),
        currency: "XOF",
        error_url:   `${process.env.APP_URL || ""}/register?failed=1`,
        success_url: `${process.env.APP_URL || ""}/login?success=1&gateway=wave&plan=${plan}`,
        client_reference: JSON.stringify({ company_name, admin_name, admin_email, plan }),
      }),
    });

    const data = await response.json();
    if (!response.ok) throw new Error(data.message || "Wave API error");

    // Store pending registration
    await db.query(
      `INSERT INTO payment_transactions (company_id,gateway,gateway_tx_id,amount,currency,status,payer_email,description)
       VALUES (0,'wave',?,?,'XOF','pending',?,?)`,
      [data.id, amount, admin_email, `${plan} - Wave checkout pending`]
    );

    res.json({ url: data.wave_launch_url, checkout_id: data.id });
  } catch(err) {
    console.error("Wave checkout error:", err.message);
    res.status(500).json({ error: "Erreur Wave: " + err.message });
  }
});

app.post("/api/wave/webhook", async (req, res) => {
  // Verify Wave signature
  const waveSig = req.headers["wave-signature"];
  if (process.env.WAVE_WEBHOOK_SECRET && waveSig) {
    const crypto = require("crypto");
    const ts   = waveSig.split(",").find(p=>p.startsWith("t="))?.slice(2);
    const sig  = waveSig.split(",").find(p=>p.startsWith("v1="))?.slice(3);
    const expected = crypto
      .createHmac("sha256", process.env.WAVE_WEBHOOK_SECRET)
      .update(`${ts}.${JSON.stringify(req.body)}`)
      .digest("hex");
    if (sig !== expected) {
      console.error("Wave webhook: invalid signature");
      return res.status(400).json({ error: "Signature invalide." });
    }
  }

  const event = req.body;
  console.log(`Wave event: ${event.type} — ${event.data?.id}`);

  if (event.type === "checkout.session.completed" || event.type === "checkout.completed") {
    try {
      const d = event.data || event;
      const ref = d.client_reference;
      let company_name, admin_name, admin_email, plan;
      try {
        ({ company_name, admin_name, admin_email, plan } = JSON.parse(ref));
      } catch {
        admin_email = ref; plan = "starter";
      }

      if (!admin_email) return res.json({ received: true });

      const [exists] = await db.query("SELECT id FROM users WHERE email=?", [admin_email.toLowerCase()]);
      if (exists.length === 0 && company_name) {
        const p = PLANS[plan || "starter"];
        const conn = await db.getConnection();
        try {
          await conn.beginTransaction();
          const [comp] = await conn.query(
            "INSERT INTO companies (name,plan,max_users,max_properties,active,subscription_status) VALUES (?,?,?,?,1,'active')",
            [company_name, plan || "starter", p.max_users, p.max_properties]
          );
          const compId = comp[0]?.id;
          const tempPass = Math.random().toString(36).slice(-8).toUpperCase() + "!4$" + Math.floor(Math.random()*90+10);
          const hash = await bcrypt.hash(tempPass, 10);
          await conn.query(
            "INSERT INTO users (company_id,name,email,password_hash,role) VALUES (?,?,?,?,?)",
            [compId, admin_name || admin_email, admin_email.toLowerCase(), hash, "admin"]
          );
          await conn.commit();
          await activateSubscription(db, compId, "wave", d.id, d.amount, plan, admin_email);
          console.log(`✅ Auto-created via Wave: ${company_name}`);
        } catch(e) { await conn.rollback(); throw e; } finally { conn.release(); }
      } else if (exists.length > 0) {
        // Existing user — renew subscription
        const [user] = await db.query("SELECT company_id FROM users WHERE email=?", [admin_email.toLowerCase()]);
        if (user.length) await activateSubscription(db, user[0].company_id, "wave", d.id, d.amount, plan, admin_email);
      }
    } catch(e) {
      console.error("Wave webhook processing:", e.message);
    }
  }
  res.json({ received: true });
});

// ════════════════════════════════════════════════════════════════
// ORANGE MONEY / SENEPAY ROUTES
// Using SenePay aggregator (1.8% flat, covers Orange Money + Wave + Free Money)
// Docs: sene-pay.com/api
// ════════════════════════════════════════════════════════════════
app.post("/api/senepay/create-checkout", async (req, res) => {
  if (!process.env.SENEPAY_API_KEY) return res.status(503).json({ error: "SenePay non configuré. Ajoutez SENEPAY_API_KEY." });
  try {
    const { plan, company_name, admin_name, admin_email, phone } = req.body;
    const PLAN_AMOUNTS = { starter: 15000, pro: 35000, enterprise: 75000 };
    const amount = PLAN_AMOUNTS[plan];
    if (!amount) return res.status(400).json({ error: "Plan invalide." });

    const orderId = `CICS-${Date.now()}-${plan}`;
    const response = await fetch("https://api.sene-pay.com/v1/payment/init", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${process.env.SENEPAY_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount,
        currency: "XOF",
        order_id: orderId,
        customer_phone: phone,
        customer_email: admin_email,
        customer_name: admin_name || company_name,
        description: `C.I.C.S ${plan} - abonnement mensuel`,
        return_url:  `${process.env.APP_URL || ""}/login?success=1&gateway=orange&plan=${plan}`,
        cancel_url:  `${process.env.APP_URL || ""}/register?cancelled=1`,
        webhook_url: `${process.env.APP_URL || ""}/api/senepay/webhook`,
        metadata: JSON.stringify({ company_name, admin_name, admin_email, plan }),
      }),
    });

    const data = await response.json();
    if (!response.ok) throw new Error(data.message || "SenePay API error");

    // Log pending transaction
    await db.query(
      `INSERT INTO payment_transactions (company_id,gateway,gateway_tx_id,amount,currency,status,payer_email,payer_phone,description)
       VALUES (0,'orange_money',?,?,'XOF','pending',?,?,?)`,
      [orderId, amount, admin_email, phone, `${plan} - SenePay/Orange pending`]
    );

    res.json({ payment_url: data.payment_url, order_id: orderId });
  } catch(err) {
    console.error("SenePay error:", err.message);
    res.status(500).json({ error: "Erreur SenePay: " + err.message });
  }
});

app.post("/api/senepay/webhook", async (req, res) => {
  try {
    const { status, order_id, amount, metadata, transaction_id } = req.body;
    console.log(`SenePay webhook: ${status} — order: ${order_id}`);

    if (status !== "SUCCESS" && status !== "COMPLETED") {
      await db.query("UPDATE payment_transactions SET status='failed' WHERE gateway_tx_id=?", [order_id]);
      return res.json({ received: true });
    }

    let company_name, admin_name, admin_email, plan;
    try { ({ company_name, admin_name, admin_email, plan } = JSON.parse(metadata)); }
    catch { return res.json({ received: true }); }

    if (!admin_email) return res.json({ received: true });

    const [exists] = await db.query("SELECT id FROM users WHERE email=?", [admin_email.toLowerCase()]);
    if (exists.length === 0 && company_name) {
      const p = PLANS[plan || "starter"];
      const conn = await db.getConnection();
      try {
        await conn.beginTransaction();
        const [comp] = await conn.query(
          "INSERT INTO companies (name,plan,max_users,max_properties,active,subscription_status) VALUES (?,?,?,?,1,'active')",
          [company_name, plan || "starter", p.max_users, p.max_properties]
        );
        const compId = comp[0]?.id;
        const tempPass = Math.random().toString(36).slice(-8).toUpperCase() + "!7%" + Math.floor(Math.random()*90+10);
        const hash = await bcrypt.hash(tempPass, 10);
        await conn.query(
          "INSERT INTO users (company_id,name,email,password_hash,role) VALUES (?,?,?,?,?)",
          [compId, admin_name || admin_email, admin_email.toLowerCase(), hash, "admin"]
        );
        await conn.commit();
        await activateSubscription(db, compId, "orange_money", transaction_id || order_id, amount, plan, admin_email);
        console.log(`✅ Auto-created via Orange Money/SenePay: ${company_name}`);
      } catch(e) { await conn.rollback(); throw e; } finally { conn.release(); }
    }

    await db.query(
      "UPDATE payment_transactions SET status='succeeded', gateway_tx_id=? WHERE gateway_tx_id=?",
      [transaction_id || order_id, order_id]
    );

    res.json({ received: true });
  } catch(err) {
    console.error("SenePay webhook error:", err.message);
    res.status(500).json({ error: err.message });
  }
});

// ════════════════════════════════════════════════════════════════
// PAYPAL ROUTES
// ════════════════════════════════════════════════════════════════
const PAYPAL_BASE = process.env.PAYPAL_MODE === "live"
  ? "https://api-m.paypal.com"
  : "https://api-m.sandbox.paypal.com";

async function getPayPalToken() {
  const creds = Buffer.from(`${process.env.PAYPAL_CLIENT_ID}:${process.env.PAYPAL_SECRET}`).toString("base64");
  const r = await fetch(`${PAYPAL_BASE}/v1/oauth2/token`, {
    method: "POST",
    headers: { "Authorization": `Basic ${creds}`, "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=client_credentials",
  });
  const d = await r.json();
  return d.access_token;
}

app.post("/api/paypal/create-subscription", async (req, res) => {
  if (!process.env.PAYPAL_CLIENT_ID) return res.status(503).json({ error: "PayPal non configuré. Ajoutez PAYPAL_CLIENT_ID et PAYPAL_SECRET." });
  try {
    const { plan, company_name, admin_name, admin_email } = req.body;
    const planMap = {
      starter:    process.env.PAYPAL_PLAN_STARTER,
      pro:        process.env.PAYPAL_PLAN_PRO,
      enterprise: process.env.PAYPAL_PLAN_ENTERPRISE,
    };
    const planId = planMap[plan];
    if (!planId) return res.status(400).json({ error: `Plan PayPal "${plan}" non configuré.` });

    const token = await getPayPalToken();
    const r = await fetch(`${PAYPAL_BASE}/v1/billing/subscriptions`, {
      method: "POST",
      headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        plan_id: planId,
        subscriber: { email_address: admin_email, name: { given_name: admin_name || company_name, surname: "" } },
        application_context: {
          brand_name: "C.I.C.S Dashboard",
          locale: "fr-SN",
          return_url: `${process.env.APP_URL || ""}/login?success=1&gateway=paypal&plan=${plan}`,
          cancel_url: `${process.env.APP_URL || ""}/register?cancelled=1`,
          user_action: "SUBSCRIBE_NOW",
        },
        custom_id: JSON.stringify({ company_name, admin_name, admin_email, plan }),
      }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(JSON.stringify(data));

    const approvalUrl = data.links?.find(l => l.rel === "approve")?.href;
    res.json({ url: approvalUrl, subscription_id: data.id });
  } catch(err) {
    console.error("PayPal subscription error:", err.message);
    res.status(500).json({ error: "Erreur PayPal: " + err.message });
  }
});

app.post("/api/paypal/webhook", async (req, res) => {
  try {
    const { event_type, resource } = req.body;
    console.log(`PayPal event: ${event_type}`);

    if (event_type === "BILLING.SUBSCRIPTION.ACTIVATED" || event_type === "PAYMENT.SALE.COMPLETED") {
      const customId = resource?.custom_id;
      if (!customId) return res.json({ received: true });

      let company_name, admin_name, admin_email, plan;
      try { ({ company_name, admin_name, admin_email, plan } = JSON.parse(customId)); }
      catch { return res.json({ received: true }); }

      if (!admin_email) return res.json({ received: true });

      const [exists] = await db.query("SELECT id FROM users WHERE email=?", [admin_email.toLowerCase()]);
      if (exists.length === 0 && company_name) {
        const p = PLANS[plan || "starter"];
        const conn = await db.getConnection();
        try {
          await conn.beginTransaction();
          const [comp] = await conn.query(
            "INSERT INTO companies (name,plan,max_users,max_properties,active,subscription_status) VALUES (?,?,?,?,1,'active')",
            [company_name, plan || "starter", p.max_users, p.max_properties]
          );
          const compId = comp[0]?.id;
          const tempPass = Math.random().toString(36).slice(-8).toUpperCase() + "!9@" + Math.floor(Math.random()*90+10);
          const hash = await bcrypt.hash(tempPass, 10);
          await conn.query(
            "INSERT INTO users (company_id,name,email,password_hash,role) VALUES (?,?,?,?,?)",
            [compId, admin_name || admin_email, admin_email.toLowerCase(), hash, "admin"]
          );
          await conn.commit();
          const PLAN_AMOUNTS = { starter: 15000, pro: 35000, enterprise: 75000 };
          await activateSubscription(db, compId, "paypal", resource.id, PLAN_AMOUNTS[plan] || 0, plan, admin_email);
          console.log(`✅ Auto-created via PayPal: ${company_name}`);
        } catch(e) { await conn.rollback(); throw e; } finally { conn.release(); }
      }
    }
    res.json({ received: true });
  } catch(err) {
    console.error("PayPal webhook error:", err.message);
    res.status(500).json({ error: err.message });
  }
});

// ════════════════════════════════════════════════════════════════
// SUBSCRIPTION STATUS CHECK (used by frontend to verify payment)
// ════════════════════════════════════════════════════════════════
app.get("/api/subscription/status", auth, async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT s.*, c.name as company_name FROM subscriptions s LEFT JOIN companies c ON c.id=s.company_id WHERE s.company_id=?",
      [cid(req)]
    );
    if (!rows.length) {
      return res.json({ status: "no_subscription", plan: "starter", is_active: false });
    }
    const sub = rows[0];
    const isActive = sub.status === "active" || sub.status === "trial";
    res.json({ ...sub, is_active: isActive });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/subscription/transactions", auth, requireRole("admin"), async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT * FROM payment_transactions WHERE company_id=? ORDER BY created_at DESC LIMIT 50",
      [cid(req)]
    );
    res.json(rows);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// ═════════════════════════════════════════════════════════════════════════════
// BULK IMPORT — accepts Excel/JSON data for mass upload from template
// ═════════════════════════════════════════════════════════════════════════════
app.post("/api/import", auth, requireRole("admin","manager"), async (req, res) => {
  const { owners=[], properties=[], tenants=[], payments=[], problems=[], frais=[], frais_proprios=[] } = req.body;
  const cId = cid(req);
  const results = { owners:0, properties:0, tenants:0, payments:0, problems:0, frais:0, frais_proprios:0, errors:[] };

  // Helper: safe insert with error capture
  const ins = async (table, cols, vals, label) => {
    try {
      const placeholders = vals.map(()=>'?').join(',');
      await db.query(`INSERT INTO ${table} (company_id,${cols}) VALUES (?,${placeholders})`, [cId,...vals]);
      results[label]++;
    } catch(e) { results.errors.push(`${label}: ${e.message.slice(0,80)}`); }
  };

  // Owners
  for (const o of owners) {
    if (!o.name) { results.errors.push('owner: name is required'); continue; }
    await ins('owners','name,phone,propriete,loyer,commission,status,notes',
      [o.name, o.phone||null, o.propriete||null, parseFloat(o.loyer)||0, parseFloat(o.commission)||0.07, o.status||'active', o.notes||null], 'owners');
  }

  // Properties
  for (const p of properties) {
    if (!p.quartier) { results.errors.push('property: quartier is required'); continue; }
    await ins('properties','nom,quartier,proprietaire,loyer,status,notes',
      [p.nom||null, p.quartier, p.proprietaire||null, parseFloat(p.loyer)||0, p.status||'occupied', p.notes||null], 'properties');
  }

  // Tenants
  for (const t of tenants) {
    if (!t.name) { results.errors.push('tenant: name is required'); continue; }
    await ins('tenants','code,name,phone,quartier,proprietaire,loyer,arrieres,status,lease_start,lease_end,deposit_amount,move_out_date',
      [t.code||null, t.name, t.phone||null, t.quartier||null, t.proprietaire||null,
       parseFloat(t.loyer)||0, parseFloat(t.arrieres)||0, t.status||'active',
       t.lease_start||null, t.lease_end||null, parseFloat(t.deposit_amount)||0, t.move_out_date||null], 'tenants');
  }

  // Payments
  for (const p of payments) {
    if (!p.month) { results.errors.push('payment: month is required (YYYY-MM)'); continue; }
    await ins('payments','tenant_id,month,loyer,arrieres,amount_due,amount_paid,date_paid,mode,status,late',
      [p.tenant_id||null, p.month, parseFloat(p.loyer)||0, parseFloat(p.arrieres)||0,
       parseFloat(p.amount_due)||0, parseFloat(p.amount_paid)||0, p.date_paid||null,
       p.mode||null, p.status||'unpaid', p.late?1:0], 'payments');
  }

  // Problems
  for (const p of problems) {
    if (!p.title) { results.errors.push('problem: title is required'); continue; }
    await ins('problems','title,type,priority,status,description,date_reported,cost,notes',
      [p.title, p.type||null, p.priority||'normal', p.status||'open',
       p.description||p.comment||null, p.date_reported||null,
       parseFloat(p.cost)||0, p.notes||null], 'problems');
  }

  // Frais opérationnels
  for (const f of frais) {
    if (!f.label) { results.errors.push('frais: label is required'); continue; }
    await ins('frais','label,categorie,montant,date_frais,notes',
      [f.label, f.categorie||'autre', parseFloat(f.montant)||0, f.date_frais||null, f.notes||null], 'frais');
  }

  // Frais proprios
  for (const f of frais_proprios) {
    if (!f.label) { results.errors.push('frais_proprios: label is required'); continue; }
    const du = parseFloat(f.montant_du)||parseFloat(f.montant)||0;
    const paye = parseFloat(f.montant_paye)||0;
    const st = paye>=du&&paye>0?'paye':paye>0?'partiel':'impaye';
    try {
      await db.query(
        'INSERT INTO frais_proprios (company_id,label,categorie,montant_du,montant_paye,solde,status,date_frais,notes) VALUES (?,?,?,?,?,?,?,?,?)',
        [cId, f.label, f.categorie||'autre', du, paye, du-paye, st, f.date_frais||null, f.notes||null]
      );
      results.frais_proprios++;
    } catch(e) { results.errors.push(`frais_proprios: ${e.message.slice(0,80)}`); }
  }

  const total = results.owners+results.properties+results.tenants+results.payments+results.problems+results.frais+results.frais_proprios;
  res.json({ ok:true, total_imported:total, ...results });
});


// ═════════════════════════════════════════════════════════════════════════════
// FEATURE: FEEDBACK & IMPROVEMENT SUGGESTIONS
// ═════════════════════════════════════════════════════════════════════════════

// GET  /api/feedback          — list all feedback (admin sees all, user sees own)
// POST /api/feedback          — submit new feedback
// PUT  /api/feedback/:id      — update status (admin only: review, implement, close)
// DELETE /api/feedback/:id    — delete (admin only)
// POST /api/feedback/:id/vote — upvote a suggestion (any logged-in user)

app.get("/api/feedback", auth, async (req, res) => {
  try {
    let sql, params;
    if (req.user.role === "admin" || req.user.role === "superadmin") {
      sql = `SELECT f.*, u.name as author_name,
               (SELECT COUNT(*) FROM feedback_votes v WHERE v.feedback_id = f.id) as vote_count,
               (SELECT COUNT(*) FROM feedback_votes v WHERE v.feedback_id = f.id AND v.user_id = ?) as user_voted
             FROM feedback f
             LEFT JOIN users u ON u.id = f.user_id
             WHERE f.company_id = ?
             ORDER BY f.created_at DESC`;
      params = [req.user.id, cid(req)];
    } else {
      // Non-admins see all except private/internal ones, plus always see their own
      sql = `SELECT f.*, u.name as author_name,
               (SELECT COUNT(*) FROM feedback_votes v WHERE v.feedback_id = f.id) as vote_count,
               (SELECT COUNT(*) FROM feedback_votes v WHERE v.feedback_id = f.id AND v.user_id = ?) as user_voted
             FROM feedback f
             LEFT JOIN users u ON u.id = f.user_id
             WHERE f.company_id = ? AND (f.visibility = 'public' OR f.user_id = ?)
             ORDER BY f.created_at DESC`;
      params = [req.user.id, cid(req), req.user.id];
    }
    const [rows] = await db.query(sql, params);
    res.json(rows);
  } catch(e) { console.error("Feedback GET:", e.message); res.status(500).json({ error: e.message }); }
});

app.post("/api/feedback", auth, async (req, res) => {
  try {
    const { type, title, description, priority, page_context, visibility } = req.body;
    if (!title || !title.trim()) return res.status(400).json({ error: "Le titre est requis." });
    const [r] = await db.query(
      `INSERT INTO feedback (company_id, user_id, type, title, description, priority, page_context, visibility, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open')`,
      [cid(req), req.user.id,
       type       || 'suggestion',
       title.trim(),
       description || null,
       priority   || 'normal',
       page_context || null,
       visibility || 'public']
    );
    await writeAudit(req, 'create', 'feedback', r[0]?.id, title);
    res.json({ id: r[0]?.id, ok: true });
  } catch(e) { console.error("Feedback POST:", e.message); res.status(500).json({ error: e.message }); }
});

app.put("/api/feedback/:id", auth, requireRole("admin"), async (req, res) => {
  try {
    const { status, admin_response, priority } = req.body;
    await db.query(
      `UPDATE feedback SET status = ?, admin_response = ?, priority = ?,
       reviewed_at = CASE WHEN ? IS NOT NULL THEN NOW() ELSE reviewed_at END,
       reviewed_by = CASE WHEN ? IS NOT NULL THEN ? ELSE reviewed_by END
       WHERE id = ? AND company_id = ?`,
      [status || 'open', admin_response || null, priority || 'normal',
       status, status, req.user.id,
       req.params.id, cid(req)]
    );
    await writeAudit(req, 'update', 'feedback', req.params.id, `Status: ${status}`);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.delete("/api/feedback/:id", auth, requireRole("admin"), async (req, res) => {
  try {
    await db.query("DELETE FROM feedback WHERE id = ? AND company_id = ?", [req.params.id, cid(req)]);
    await db.query("DELETE FROM feedback_votes WHERE feedback_id = ?", [req.params.id]);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/feedback/:id/vote", auth, async (req, res) => {
  try {
    // Toggle vote — insert if not exists, delete if exists
    const [existing] = await db.query(
      "SELECT id FROM feedback_votes WHERE feedback_id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (existing.length > 0) {
      await db.query("DELETE FROM feedback_votes WHERE feedback_id = ? AND user_id = ?",
        [req.params.id, req.user.id]);
      res.json({ ok: true, voted: false });
    } else {
      await db.query("INSERT INTO feedback_votes (feedback_id, user_id, company_id) VALUES (?, ?, ?)",
        [req.params.id, req.user.id, cid(req)]);
      res.json({ ok: true, voted: true });
    }
  } catch(e) { res.status(500).json({ error: e.message }); }
});


// ═════════════════════════════════════════════════════════════════════════════
// TRIAL & ACCOUNT STATUS
// ═════════════════════════════════════════════════════════════════════════════
app.get("/api/trial/status", auth, async (req, res) => {
  try {
    const [rows] = await db.query("SELECT * FROM companies WHERE id=?", [cid(req)]);
    if (!rows.length) return res.status(404).json({ error: "Company not found" });
    const c = rows[0];
    const isTrial = c.subscription_status === "trial";
    const trialEnd = c.trial_ends_at ? new Date(c.trial_ends_at) : null;
    const daysLeft = trialEnd ? Math.ceil((trialEnd - new Date()) / 864e5) : null;
    res.json({
      plan: c.plan,
      status: c.subscription_status,
      is_trial: isTrial,
      trial_ends_at: c.trial_ends_at || null,
      days_left: daysLeft,
      trial_expired: isTrial && daysLeft !== null && daysLeft <= 0,
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});


const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`✅ CICS SaaS API running on port ${PORT}`);
  console.log(`   Health: http://localhost:${PORT}/api/health`);
});
