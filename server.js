const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 10000;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const DEPOSIT_ADDRESS = process.env.DEPOSIT_ADDRESS || "TGyBUd8Lf4ppKuifHSsWkVGgU46EjKRCYk";
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "https://nexo-pay-demo.onrender.com")
  .split(",").map(x => x.trim()).filter(Boolean);

app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin(origin, cb) {
  if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
  return cb(new Error("Origin not allowed"));
}, credentials: false }));
app.use(express.json({ limit: "32kb" }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));
app.use("/api", rateLimit({ windowMs: 60 * 1000, limit: 120 }));

async function migrate() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS requisites (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      holder TEXT NOT NULL,
      bank TEXT NOT NULL,
      number_masked TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS demo_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL CHECK (kind IN ('deposit','withdraw')),
      amount NUMERIC(18,2) NOT NULL CHECK (amount > 0),
      network TEXT,
      wallet_address TEXT,
      status TEXT NOT NULL DEFAULT 'demo_pending' CHECK (status IN ('demo_pending','cancelled')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS support_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL CHECK (char_length(body) <= 2000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE demo_requests ALTER COLUMN status SET DEFAULT 'pending';
    ALTER TABLE demo_requests DROP CONSTRAINT IF EXISTS demo_requests_status_check;
    UPDATE demo_requests SET status='pending' WHERE status='demo_pending';
    ALTER TABLE demo_requests ADD CONSTRAINT demo_requests_status_check CHECK (status IN ('pending','approved','completed','rejected','cancelled'));
    CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS requisites_user_idx ON requisites(user_id);
    CREATE INDEX IF NOT EXISTS demo_requests_user_idx ON demo_requests(user_id);
    CREATE INDEX IF NOT EXISTS support_messages_user_idx ON support_messages(user_id);
  `);
}

function hashToken(token) { return crypto.createHash("sha256").update(token).digest("hex"); }
async function auth(req, res, next) {
  const raw = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!raw) return res.status(401).json({ error: "Нужна авторизация" });
  try {
    const q = await pool.query(
      "SELECT u.id,u.email,u.display_name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()",
      [hashToken(raw)]
    );
    if (!q.rowCount) return res.status(401).json({ error: "Сессия истекла" });
    req.user = q.rows[0]; req.tokenHash = hashToken(raw); next();
  } catch (e) { next(e); }
}
function cleanText(v, max=120) { return typeof v === "string" ? v.trim().slice(0,max) : ""; }

app.get("/health", async (_req,res) => {
  try { await pool.query("SELECT 1"); res.json({ ok:true, service:"nexo-pay-api", mode:"manual-review" }); }
  catch { res.status(503).json({ ok:false, database:"unavailable" }); }
});
app.post("/api/auth/register", async (req,res,next) => {
  try {
    const email=cleanText(req.body.email,254).toLowerCase();
    const name=cleanText(req.body.displayName,80);
    const password=typeof req.body.password==="string"?req.body.password:"";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<10 || !name)
      return res.status(400).json({error:"Укажите имя, корректный email и пароль от 10 символов"});
    const passHash=await bcrypt.hash(password,12);
    const q=await pool.query("INSERT INTO users(email,display_name,password_hash) VALUES($1,$2,$3) RETURNING id,email,display_name,role",[email,name,passHash]);
    const token=crypto.randomBytes(32).toString("base64url");
    await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '30 days')",[hashToken(token),q.rows[0].id]);
    res.status(201).json({user:q.rows[0],token});
  } catch(e) { if(e.code==="23505") return res.status(409).json({error:"Этот email уже зарегистрирован"}); next(e); }
});
app.post("/api/auth/login", async (req,res,next) => {
  try {
    const email=cleanText(req.body.email,254).toLowerCase(), password=typeof req.body.password==="string"?req.body.password:"";
    const q=await pool.query("SELECT id,email,display_name,role,password_hash FROM users WHERE email=$1",[email]);
    if(!q.rowCount || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({error:"Неверный email или пароль"});
    const u=q.rows[0], token=crypto.randomBytes(32).toString("base64url");
    await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '30 days')",[hashToken(token),u.id]);
    delete u.password_hash; res.json({user:u,token});
  } catch(e) { next(e); }
});
app.post("/api/auth/logout",auth,async(req,res,next)=>{try{await pool.query("DELETE FROM sessions WHERE token_hash=$1",[req.tokenHash]);res.json({ok:true})}catch(e){next(e)}});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.get("/api/requisites",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,holder,bank,number_masked,created_at FROM requisites WHERE user_id=$1 ORDER BY id DESC",[req.user.id]);res.json({items:q.rows})}catch(e){next(e)}});
app.post("/api/requisites",auth,async(req,res,next)=>{
  try{
    const holder=cleanText(req.body.holder,80),bank=cleanText(req.body.bank,60),number=cleanText(req.body.number,80);
    if(!holder||!bank||number.length<4)return res.status(400).json({error:"Заполните имя, банк и реквизит"});
    const masked="•••• "+number.replace(/\s/g,"").slice(-4);
    const q=await pool.query("INSERT INTO requisites(user_id,holder,bank,number_masked) VALUES($1,$2,$3,$4) RETURNING id,holder,bank,number_masked,created_at",[req.user.id,holder,bank,masked]);
    res.status(201).json({item:q.rows[0]});
  }catch(e){next(e)}
});
app.delete("/api/requisites/:id",auth,async(req,res,next)=>{try{const q=await pool.query("DELETE FROM requisites WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);res.json({deleted:q.rowCount===1})}catch(e){next(e)}});
app.get("/api/requests",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,kind,amount,network,wallet_address,status,created_at FROM demo_requests WHERE user_id=$1 ORDER BY id DESC",[req.user.id]);res.json({items:q.rows})}catch(e){next(e)}});
app.post("/api/requests",auth,async(req,res,next)=>{
  try{
    const kind=req.body.kind,amount=Number(req.body.amount),network=cleanText(req.body.network,24),address=cleanText(req.body.walletAddress,160);
    if(!["deposit","withdraw"].includes(kind)||!Number.isFinite(amount)||amount<=0||amount>1000000)return res.status(400).json({error:"Некорректные данные заявки"});
    if(network!=="TRC-20")return res.status(400).json({error:"Поддерживается только сеть TRC-20"});
    if(kind==="deposit" && address!==DEPOSIT_ADDRESS)return res.status(400).json({error:"Адрес пополнения не совпадает с адресом платформы"});
    if(kind==="withdraw" && !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address))return res.status(400).json({error:"Укажите корректный адрес TRC-20"});
    const q=await pool.query("INSERT INTO demo_requests(user_id,kind,amount,network,wallet_address,status) VALUES($1,$2,$3,$4,$5,'pending') RETURNING id,kind,amount,network,wallet_address,status,created_at",[req.user.id,kind,amount,network,address||null]);
    res.status(201).json({item:q.rows[0],notice:"Заявка создана и ожидает ручной проверки. Перевод автоматически не выполняется."});
  }catch(e){next(e)}
});
app.get("/api/support/messages",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,body,created_at FROM support_messages WHERE user_id=$1 ORDER BY id ASC LIMIT 200",[req.user.id]);res.json({items:q.rows})}catch(e){next(e)}});
app.post("/api/support/messages",auth,async(req,res,next)=>{try{const body=cleanText(req.body.body,2000);if(!body)return res.status(400).json({error:"Введите сообщение"});const q=await pool.query("INSERT INTO support_messages(user_id,body) VALUES($1,$2) RETURNING id,body,created_at",[req.user.id,body]);res.status(201).json({item:q.rows[0],notice:"Сообщение сохранено. Ответ появится после обработки обращения."})}catch(e){next(e)}});
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Внутренняя ошибка сервера"})});
migrate().then(()=>app.listen(PORT,"0.0.0.0",()=>console.log("NEXO demo API listening on "+PORT))).catch(e=>{console.error("Database migration failed",e);process.exit(1)});
