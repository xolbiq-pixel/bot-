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
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "https://nexo-pay-demo.onrender.com,https://monetrapay.net,https://www.monetrapay.net")
  .split(",").map(x => x.trim()).filter(Boolean);

app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" }, contentSecurityPolicy: { directives: { ...helmet.contentSecurityPolicy.getDefaultDirectives(), "script-src": ["'self'", "https://telegram.org"], "frame-src": ["'self'", "https://oauth.telegram.org"], "img-src": ["'self'", "data:", "https:"] } } }));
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
      telegram_id BIGINT UNIQUE,
      working_balance NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (working_balance >= 0),
      insurance_balance NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (insurance_balance >= 0),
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
      purpose TEXT NOT NULL DEFAULT 'working' CHECK (purpose IN ('working','insurance')),
      txid TEXT,
      admin_note TEXT,
      reviewed_by BIGINT REFERENCES users(id),
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS support_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL CHECK (char_length(body) <= 2000),
      sender_role TEXT NOT NULL DEFAULT 'user' CHECK (sender_role IN ('user','admin')),
      is_read BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_id BIGINT UNIQUE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS working_balance NUMERIC(18,2) NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS insurance_balance NUMERIC(18,2) NOT NULL DEFAULT 0;
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'working';
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS txid TEXT;
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS admin_note TEXT;
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS reviewed_by BIGINT REFERENCES users(id);
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
    ALTER TABLE support_messages ADD COLUMN IF NOT EXISTS sender_role TEXT NOT NULL DEFAULT 'user';
    ALTER TABLE support_messages ADD COLUMN IF NOT EXISTS is_read BOOLEAN NOT NULL DEFAULT false;
    ALTER TABLE demo_requests ALTER COLUMN status SET DEFAULT 'pending';
    ALTER TABLE demo_requests DROP CONSTRAINT IF EXISTS demo_requests_status_check;
    UPDATE demo_requests SET status='pending' WHERE status='demo_pending';
    ALTER TABLE demo_requests ADD CONSTRAINT demo_requests_status_check CHECK (status IN ('pending','approved','completed','rejected','cancelled'));
    CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS requisites_user_idx ON requisites(user_id);
    CREATE INDEX IF NOT EXISTS demo_requests_user_idx ON demo_requests(user_id);
    CREATE INDEX IF NOT EXISTS support_messages_user_idx ON support_messages(user_id);
    CREATE UNIQUE INDEX IF NOT EXISTS demo_requests_txid_unique ON demo_requests(txid) WHERE txid IS NOT NULL;
    CREATE INDEX IF NOT EXISTS support_messages_unread_idx ON support_messages(is_read, created_at DESC);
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
app.get("/api/me",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,email,display_name,role,working_balance,insurance_balance FROM users WHERE id=$1",[req.user.id]);res.json({user:q.rows[0]})}catch(e){next(e)}});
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
    const kind=req.body.kind,amount=Number(req.body.amount),network=cleanText(req.body.network,24),address=cleanText(req.body.walletAddress,160),purpose=req.body.purpose==="insurance"?"insurance":"working",txid=cleanText(req.body.txid,100);
    if(!["deposit","withdraw"].includes(kind)||!Number.isFinite(amount)||amount<=0||amount>1000000)return res.status(400).json({error:"Некорректные данные заявки"});
    if(network!=="TRC-20")return res.status(400).json({error:"Поддерживается только сеть TRC-20"});
    if(kind==="deposit" && address!==DEPOSIT_ADDRESS)return res.status(400).json({error:"Адрес пополнения не совпадает с адресом платформы"});
    if(kind==="deposit" && !/^[a-fA-F0-9]{64}$/.test(txid))return res.status(400).json({error:"Укажите TXID транзакции из сети TRON"});
    if(kind==="withdraw" && purpose!=="working")return res.status(400).json({error:"Вывод доступен только с рабочего баланса"});
    if(kind==="withdraw" && !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address))return res.status(400).json({error:"Укажите корректный адрес TRC-20"});
    const q=await pool.query("INSERT INTO demo_requests(user_id,kind,amount,network,wallet_address,purpose,txid,status) VALUES($1,$2,$3,$4,$5,$6,$7,'pending') RETURNING id,kind,amount,network,wallet_address,purpose,txid,status,created_at",[req.user.id,kind,amount,network,address||null,purpose,txid||null]);
    res.status(201).json({item:q.rows[0],notice:"Заявка создана. Ожидайте проверки администратором."});
  }catch(e){next(e)}
});

function safeEqual(a,b){const aa=Buffer.from(String(a)),bb=Buffer.from(String(b));return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb)}
async function adminAuth(req,res,next){if(req.user?.role!=="admin")return res.status(403).json({error:"Доступ только для администратора"});next()}
app.get("/api/admin/config",(_req,res)=>res.json({telegramBotUsername:cleanText(process.env.TELEGRAM_BOT_USERNAME,64).replace(/^@/, "")}));
function verifyTelegramLogin(data, botToken) {
  if (!data || typeof data !== "object" || typeof data.hash !== "string") return false;
  const authDate = Number(data.auth_date), now = Math.floor(Date.now()/1000);
  if (!Number.isInteger(authDate) || authDate > now + 30 || now - authDate > 300) return false;
  const check = Object.keys(data).filter(k => k !== "hash" && data[k] !== undefined && data[k] !== null).sort().map(k => k + "=" + data[k]).join("\n");
  const secret = crypto.createHash("sha256").update(botToken).digest();
  const expected = crypto.createHmac("sha256", secret).update(check).digest("hex");
  return safeEqual(expected, data.hash);
}
app.post("/api/admin/telegram-login",async(req,res,next)=>{
  try {
    const botToken=process.env.TELEGRAM_BOT_TOKEN||"", allowedId=String(process.env.ADMIN_TELEGRAM_ID||"").trim(), data=req.body||{};
    if(!botToken||!/^\d+$/.test(allowedId)||!process.env.TELEGRAM_BOT_USERNAME) return res.status(503).json({error:"Telegram-вход не настроен на сервере"});
    if(!verifyTelegramLogin(data,botToken)) return res.status(401).json({error:"Подтверждение Telegram недействительно или устарело. Попробуйте ещё раз."});
    if(String(data.id)!==allowedId) return res.status(403).json({error:"Этот Telegram-аккаунт не имеет доступа администратора"});
    const telegramId=String(data.id);
    let q=await pool.query("SELECT id,email,display_name,role FROM users WHERE telegram_id=$1",[telegramId]);
    let admin;
    if(q.rowCount) {
      const upd=await pool.query("UPDATE users SET role='admin',display_name=$1 WHERE id=$2 RETURNING id,email,display_name,role",[[data.first_name,data.last_name].filter(Boolean).join(" ")||"NEXO Administrator",q.rows[0].id]);
      admin=upd.rows[0];
    } else {
      const internalEmail="telegram-"+telegramId+"@admin.invalid";
      const randomPassword=await bcrypt.hash(crypto.randomBytes(48).toString("hex"),12);
      const ins=await pool.query("INSERT INTO users(email,display_name,password_hash,role,telegram_id) VALUES($1,$2,$3,'admin',$4) RETURNING id,email,display_name,role",[internalEmail,[data.first_name,data.last_name].filter(Boolean).join(" ")||"NEXO Administrator",randomPassword,telegramId]);
      admin=ins.rows[0];
    }
    const token=crypto.randomBytes(32).toString("base64url");
    await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')",[hashToken(token),admin.id]);
    res.json({user:admin,token});
  } catch(e) { next(e); }
});
app.get("/api/admin/overview",auth,adminAuth,async(req,res,next)=>{
  try{
    const [u,r,m]=await Promise.all([
      pool.query("SELECT count(*)::int AS total FROM users WHERE role='user'"),
      pool.query("SELECT count(*) FILTER(WHERE status='pending')::int AS pending, count(*)::int AS total FROM demo_requests"),
      pool.query("SELECT count(*) FILTER(WHERE sender_role='user' AND is_read=false)::int AS unread FROM support_messages")
    ]);
    res.json({users:u.rows[0].total,requests:r.rows[0],unreadMessages:m.rows[0].unread});
  }catch(e){next(e)}
});
app.get("/api/admin/requests",auth,adminAuth,async(req,res,next)=>{
  try{
    const q=await pool.query("SELECT r.id,r.user_id,u.email,u.display_name,r.kind,r.purpose,r.amount,r.network,r.wallet_address,r.txid,r.status,r.admin_note,r.created_at FROM demo_requests r JOIN users u ON u.id=r.user_id ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END,r.created_at DESC LIMIT 300");
    res.json({items:q.rows});
  }catch(e){next(e)}
});
app.patch("/api/admin/requests/:id",auth,adminAuth,async(req,res,next)=>{
  const client=await pool.connect();
  try{
    const action=cleanText(req.body.action,20),note=cleanText(req.body.note,500);
    await client.query("BEGIN");
    const q=await client.query("SELECT * FROM demo_requests WHERE id=$1 FOR UPDATE",[req.params.id]);
    if(!q.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Заявка не найдена"})}
    const r=q.rows[0];
    if(r.status!=="pending"){await client.query("ROLLBACK");return res.status(409).json({error:"Заявка уже обработана"})}
    if(action==="approve"){
      if(r.kind!=="deposit"){await client.query("ROLLBACK");return res.status(400).json({error:"Вывод нельзя зачислить на баланс"})}
      if(req.body.verified!==true||!r.txid){await client.query("ROLLBACK");return res.status(400).json({error:"Подтвердите ручную проверку TXID в блокчейне"})}
      const col=r.purpose==="insurance"?"insurance_balance":"working_balance";
      await client.query("UPDATE users SET "+col+"="+col+"+$1 WHERE id=$2",[r.amount,r.user_id]);
      await client.query("UPDATE demo_requests SET status='approved',admin_note=$1,reviewed_by=$2,reviewed_at=now() WHERE id=$3",[note,req.user.id,r.id]);
    }else if(action==="reject"){
      await client.query("UPDATE demo_requests SET status='rejected',admin_note=$1,reviewed_by=$2,reviewed_at=now() WHERE id=$3",[note||"Транзакция не подтверждена",req.user.id,r.id]);
    }else if(action==="complete"){
      const payoutTxid=cleanText(req.body.payoutTxid,100);
      if(r.kind!=="withdraw"||!/^[a-fA-F0-9]{64}$/.test(payoutTxid)){await client.query("ROLLBACK");return res.status(400).json({error:"Для завершения вывода нужен TXID отправленной транзакции"})}
      await client.query("UPDATE demo_requests SET status='completed',txid=$1,admin_note=$2,reviewed_by=$3,reviewed_at=now() WHERE id=$4",[payoutTxid,note,req.user.id,r.id]);
    }else{await client.query("ROLLBACK");return res.status(400).json({error:"Неизвестное действие"})}
    await client.query("COMMIT");
    res.json({ok:true,status:action==="approve"?"approved":action==="reject"?"rejected":"completed"});
  }catch(e){await client.query("ROLLBACK");next(e)}finally{client.release()}
});
app.get("/api/admin/support",auth,adminAuth,async(req,res,next)=>{
  try{
    const q=await pool.query("SELECT u.id AS user_id,u.display_name,u.email,count(m.id)::int AS message_count,count(m.id) FILTER(WHERE m.sender_role='user' AND m.is_read=false)::int AS unread,max(m.created_at) AS last_message FROM users u JOIN support_messages m ON m.user_id=u.id GROUP BY u.id ORDER BY max(m.created_at) DESC LIMIT 200");
    res.json({threads:q.rows});
  }catch(e){next(e)}
});
app.get("/api/admin/support/:userId",auth,adminAuth,async(req,res,next)=>{
  try{
    await pool.query("UPDATE support_messages SET is_read=true WHERE user_id=$1 AND sender_role='user'",[req.params.userId]);
    const q=await pool.query("SELECT id,body,sender_role,created_at FROM support_messages WHERE user_id=$1 ORDER BY id ASC LIMIT 300",[req.params.userId]);
    res.json({items:q.rows});
  }catch(e){next(e)}
});
app.post("/api/admin/support/:userId",auth,adminAuth,async(req,res,next)=>{
  try{
    const body=cleanText(req.body.body,2000);
    if(!body)return res.status(400).json({error:"Введите текст ответа"});
    const exists=await pool.query("SELECT id FROM users WHERE id=$1",[req.params.userId]);
    if(!exists.rowCount)return res.status(404).json({error:"Пользователь не найден"});
    const q=await pool.query("INSERT INTO support_messages(user_id,body,sender_role,is_read) VALUES($1,$2,'admin',true) RETURNING id,body,sender_role,created_at",[req.params.userId,body]);
    res.status(201).json({item:q.rows[0]});
  }catch(e){next(e)}
});
app.get("/api/me",auth,async(req,res,next)=>{
  try{const q=await pool.query("SELECT id,email,display_name,role,working_balance,insurance_balance FROM users WHERE id=$1",[req.user.id]);res.json({user:q.rows[0]})}catch(e){next(e)}
});
app.get("/api/support/messages",auth,async(req,res,next)=>{
  try{
    await pool.query("UPDATE support_messages SET is_read=true WHERE user_id=$1 AND sender_role='admin'",[req.user.id]);
    const q=await pool.query("SELECT id,body,sender_role,created_at FROM support_messages WHERE user_id=$1 ORDER BY id ASC LIMIT 300",[req.user.id]);
    res.json({items:q.rows});
  }catch(e){next(e)}
});
app.post("/api/support/messages",auth,async(req,res,next)=>{
  try{
    const body=cleanText(req.body.body,2000);
    if(!body)return res.status(400).json({error:"Введите сообщение"});
    const q=await pool.query("INSERT INTO support_messages(user_id,body,sender_role,is_read) VALUES($1,$2,'user',false) RETURNING id,body,sender_role,created_at",[req.user.id,body]);
    res.status(201).json({item:q.rows[0],notice:"Сообщение отправлено в поддержку на сайте."});
  }catch(e){next(e)}
});
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Внутренняя ошибка сервера"})});
migrate().then(()=>app.listen(PORT,"0.0.0.0",()=>console.log("NEXO PAY API listening on "+PORT))).catch(e=>{console.error("Database migration failed",e);process.exit(1)});
