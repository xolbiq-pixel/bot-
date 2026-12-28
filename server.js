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
const MINI_APP_URL = process.env.MINI_APP_URL || "https://nexo-pay.onrender.com";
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
      telegram_username TEXT,
      is_blocked BOOLEAN NOT NULL DEFAULT false,
      is_deleted BOOLEAN NOT NULL DEFAULT false,
      working_balance NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (working_balance >= 0),
      insurance_balance NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (insurance_balance >= 0),
      reserved_balance NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (reserved_balance >= 0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS telegram_subscribers (
      chat_id BIGINT PRIMARY KEY,
      telegram_user_id BIGINT,
      username TEXT,
      first_name TEXT,
      last_name TEXT,
      chat_type TEXT NOT NULL DEFAULT 'private',
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS telegram_subscribers_seen_idx ON telegram_subscribers(last_seen_at DESC);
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
      balance_reserved BOOLEAN NOT NULL DEFAULT false,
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
    CREATE TABLE IF NOT EXISTS user_turnover (
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      period_days SMALLINT NOT NULL CHECK (period_days IN (7,14,30)),
      amount_rub NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (amount_rub >= 0),
      updated_by BIGINT REFERENCES users(id),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY(user_id,period_days)
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_id BIGINT;
    ALTER TABLE users DROP CONSTRAINT IF EXISTS users_telegram_id_key;
    DROP INDEX IF EXISTS users_telegram_id_key;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_username TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT false;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('pending','approved','rejected'));
    ALTER TABLE users ALTER COLUMN approval_status SET DEFAULT 'pending';
    CREATE INDEX IF NOT EXISTS users_telegram_username_idx ON users(lower(telegram_username));
    ALTER TABLE users ADD COLUMN IF NOT EXISTS working_balance NUMERIC(18,2) NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS insurance_balance NUMERIC(18,2) NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS reserved_balance NUMERIC(18,2) NOT NULL DEFAULT 0;
    ALTER TABLE demo_requests DROP CONSTRAINT IF EXISTS demo_requests_status_check;
    UPDATE demo_requests SET status='pending' WHERE status='demo_pending';
    ALTER TABLE demo_requests ALTER COLUMN status SET DEFAULT 'pending';
    ALTER TABLE demo_requests ADD CONSTRAINT demo_requests_status_check CHECK (status IN ('pending','approved','rejected','completed','cancelled'));
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'working';
    ALTER TABLE demo_requests ADD COLUMN IF NOT EXISTS balance_reserved BOOLEAN NOT NULL DEFAULT false;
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
    CREATE TABLE IF NOT EXISTS admin_balance_adjustments (id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,account TEXT NOT NULL CHECK(account IN ('working','insurance')),amount NUMERIC(18,2) NOT NULL CHECK(amount>0),note TEXT,admin_telegram_id BIGINT,admin_user_id BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE INDEX IF NOT EXISTS admin_balance_adjustments_created_idx ON admin_balance_adjustments(created_at DESC);
    CREATE TABLE IF NOT EXISTS admin_balance_resets (id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),previous_working_balance NUMERIC(18,2) NOT NULL,previous_insurance_balance NUMERIC(18,2) NOT NULL,admin_telegram_id BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE IF NOT EXISTS admin_order_stats (
 user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 total INTEGER NOT NULL DEFAULT 0,
 processing INTEGER NOT NULL DEFAULT 0,
 completed INTEGER NOT NULL DEFAULT 0,
 turnover_rub NUMERIC(18,2) NOT NULL DEFAULT 0,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
    ALTER TABLE admin_order_stats ADD COLUMN IF NOT EXISTS turnover_rub NUMERIC(18,2) NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS admin_order_events (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      order_key TEXT NOT NULL,
      amount_rub NUMERIC(18,2) NOT NULL CHECK(amount_rub>0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE(user_id,order_key)
    );
    CREATE INDEX IF NOT EXISTS admin_order_events_user_created_idx ON admin_order_events(user_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS public_orders (
      id BIGSERIAL PRIMARY KEY,
      amount_rub NUMERIC(18,2) NOT NULL CHECK(amount_rub>0),
      rate NUMERIC(18,4) NOT NULL CHECK(rate>0),
      usdt_amount NUMERIC(18,2) NOT NULL CHECK(usdt_amount>0),
      method TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','claimed','completed','expired','cancelled')),
      claimed_by BIGINT REFERENCES users(id),
      payer_name TEXT,
      payer_bank TEXT,
      payer_requisites TEXT,
      expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      completed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS public_orders_status_created_idx ON public_orders(status,created_at DESC);
    CREATE INDEX IF NOT EXISTS public_orders_claimed_by_idx ON public_orders(claimed_by,status);
  `);
}

function hashToken(token) { return crypto.createHash("sha256").update(token).digest("hex"); }
async function auth(req, res, next) {
  const raw = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!raw) return res.status(401).json({ error: "Нужна авторизация" });
  try {
    const q = await pool.query(
      "SELECT u.id,u.email,u.display_name,u.role,u.is_blocked,u.is_deleted,u.approval_status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()",
      [hashToken(raw)]
    );
    if (!q.rowCount) return res.status(401).json({ error: "Сессия истекла" });
    if (q.rows[0].approval_status === "pending") return res.status(403).json({ error: "Регистрация ожидает одобрения администратора" });
    if (q.rows[0].approval_status === "rejected" || q.rows[0].is_blocked) return res.status(403).json({ error: "Доступ к сервис закрыт администратором" });
    if (q.rows[0].is_deleted) return res.status(401).json({ error: "Аккаунт деактивирован" });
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
    const telegramUser=verifyTelegramWebAppData(req.body?.initData,process.env.TELEGRAM_BOT_TOKEN_2||"");
    let telegramId=telegramUser?String(telegramUser.id):null;
    const telegramUsername=telegramUser?(cleanText(telegramUser.username,64).replace(/^@/,"").toLowerCase()||null):null;
    const q=await pool.query("INSERT INTO users(email,display_name,password_hash,approval_status,telegram_id,telegram_username) VALUES($1,$2,$3,'pending',$4,$5) RETURNING id,email,display_name,role,approval_status,telegram_id,telegram_username",[email,name,passHash,telegramId,telegramUsername]);
    notifyTelegramNewUser(q.rows[0]).catch(err=>console.error("Telegram new-user notification failed:",err.message));
    res.status(201).json({user:q.rows[0],pendingApproval:true,message:"Регистрация отправлена администратору. Доступ откроется после одобрения."});
  } catch(e) { if(e.code==="23505"&&e.constraint==="users_email_key") return res.status(409).json({error:"Этот email уже зарегистрирован"}); next(e); }
});
app.post("/api/auth/login", async (req,res,next) => {
  try {
    const email=cleanText(req.body.email,254).toLowerCase(), password=typeof req.body.password==="string"?req.body.password:"";
    const q=await pool.query("SELECT id,email,display_name,role,password_hash,is_blocked,is_deleted,approval_status FROM users WHERE email=$1",[email]);
    if(!q.rowCount || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({error:"Неверный email или пароль"});
    if(q.rows[0].approval_status==="pending") return res.status(403).json({error:"Ваша регистрация ещё ожидает одобрения администратора"});
    if(q.rows[0].approval_status==="rejected"||q.rows[0].is_blocked) return res.status(403).json({error:"Ваша регистрация отклонена. Доступ к сервис закрыт"});
    if(q.rows[0].is_deleted) return res.status(403).json({error:"Аккаунт деактивирован"});
    const u=q.rows[0], token=crypto.randomBytes(32).toString("base64url");
    await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '30 days')",[hashToken(token),u.id]);
    delete u.password_hash; res.json({user:u,token});
  } catch(e) { next(e); }
});
app.post("/api/auth/logout",auth,async(req,res,next)=>{try{await pool.query("DELETE FROM sessions WHERE token_hash=$1",[req.tokenHash]);res.json({ok:true})}catch(e){next(e)}});
app.get("/api/me",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,email,display_name,role,working_balance,insurance_balance,reserved_balance,(insurance_balance >= 500) AS is_vip FROM users WHERE id=$1",[req.user.id]);res.json({user:q.rows[0]})}catch(e){next(e)}});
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
app.get("/api/orders",auth,async(req,res,next)=>{
 try{
  await pool.query("WITH expired AS (UPDATE public_orders SET status='expired' WHERE status='claimed' AND expires_at<now() RETURNING claimed_by,usdt_amount) UPDATE users u SET working_balance=working_balance+e.usdt_amount,reserved_balance=GREATEST(0,reserved_balance-e.usdt_amount) FROM expired e WHERE u.id=e.claimed_by");
  const q=await pool.query("SELECT o.id,o.amount_rub,o.rate,o.usdt_amount,o.method,o.status,o.claimed_by,o.expires_at,o.created_at,CASE WHEN o.claimed_by=$1 THEN o.payer_name ELSE NULL END AS payer_name,CASE WHEN o.claimed_by=$1 THEN o.payer_bank ELSE NULL END AS payer_bank,CASE WHEN o.claimed_by=$1 THEN o.payer_requisites ELSE NULL END AS payer_requisites FROM public_orders o WHERE o.status='open' OR o.claimed_by=$1 ORDER BY o.created_at DESC LIMIT 100",[req.user.id]);
  res.json({items:q.rows});
 }catch(e){next(e)}
});
app.post("/api/orders/:id/claim",auth,mainAdminAuth,async(req,res,next)=>{
 const id=Number(req.params.id),name=cleanText(req.body?.payerName,100),bank=cleanText(req.body?.payerBank,80),details=cleanText(req.body?.payerRequisites,300);
 if(!Number.isSafeInteger(id)||id<=0||!name||!bank||details.length<4)return res.status(400).json({error:"Заполните имя, банк и платёжные реквизиты"});
 const client=await pool.connect();let order;
 try{
  await client.query("BEGIN");
  const q=await client.query("SELECT * FROM public_orders WHERE id=$1 FOR UPDATE",[id]);
  if(!q.rowCount||q.rows[0].status!=="open"){await client.query("ROLLBACK");return res.status(409).json({error:"Этот ордер уже занят или недоступен"});}
  const u=q.rows[0];
  const account=await client.query("SELECT working_balance FROM users WHERE id=$1 FOR UPDATE",[req.user.id]);
  if(!account.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Пользователь не найден"});}
  const available=Number(account.rows[0].working_balance),required=Number(u.usdt_amount);
  if(available+0.000001<required){await client.query("ROLLBACK");return res.status(400).json({error:"Недостаточно средств на рабочем балансе",required,available,shortage:Math.max(0,required-available)});}
  const reserve=await client.query("UPDATE users SET working_balance=working_balance-$1,reserved_balance=reserved_balance+$1 WHERE id=$2 AND working_balance >= $1 RETURNING id",[required,req.user.id]);
  if(!reserve.rowCount){await client.query("ROLLBACK");return res.status(400).json({error:"Недостаточно средств на рабочем балансе",required,available});}
  const r=await client.query("UPDATE public_orders SET status='claimed',claimed_by=$1,payer_name=$2,payer_bank=$3,payer_requisites=$4,expires_at=now()+interval '15 minutes' WHERE id=$5 AND status='open' RETURNING id,amount_rub,rate,usdt_amount,method,status,expires_at,created_at",[req.user.id,name,bank,details,id]);
  if(!r.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"Не удалось занять ордер"});}
  order=r.rows[0];await client.query("COMMIT");
 }catch(e){await client.query("ROLLBACK");return next(e)}finally{client.release()}
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");
 if(adminId){telegramCall("sendMessage",{chat_id:adminId,text:"🧾 Новый ордер принят\nОрдер #"+order.id+"\nПользователь: "+req.user.display_name+" · UID "+req.user.id+"\nСумма: "+order.amount_rub+" ₽\nКурс: "+order.rate+"\nК зачислению: "+order.usdt_amount+" USDT\nСпособ: "+order.method+"\nИмя: "+name+"\nБанк: "+bank+"\nРеквизиты: "+details+"\n\nПосле проверки оплаты: /orderdone "+order.id}).catch(e=>console.error("Order notification failed:",e.message))}
 res.status(201).json({item:order,message:"Ордер принят. У вас есть 15 минут на оплату."});
});
app.post("/api/admin/orders/take",auth,mainAdminAuth,async(req,res,next)=>{const orderKey=cleanText(req.body?.orderKey,100),amountRub=Number(req.body?.amountRub);
 if(!orderKey||!Number.isFinite(amountRub)||amountRub<=0||amountRub>1000000000)return res.status(400).json({error:"Некорректные данные ордера"});
 const client=await pool.connect();try{await client.query("BEGIN");
  const inserted=await client.query("INSERT INTO admin_order_events(user_id,order_key,amount_rub) VALUES($1,$2,$3) ON CONFLICT(user_id,order_key) DO NOTHING RETURNING id",[req.user.id,orderKey,amountRub]);
  if(!inserted.rowCount){const existing=await client.query("SELECT total,processing,completed,turnover_rub FROM admin_order_stats WHERE user_id=$1",[req.user.id]);await client.query("COMMIT");const x=existing.rows[0]||{total:0,processing:0,completed:0,turnover_rub:0};return res.json({total:x.total,processing:x.processing,completed:x.completed,turnoverRub:Number(x.turnover_rub),alreadyCounted:true})}
  const q=await client.query("INSERT INTO admin_order_stats(user_id,total,completed,turnover_rub) VALUES($1,1,1,$2) ON CONFLICT(user_id) DO UPDATE SET total=admin_order_stats.total+1,completed=admin_order_stats.completed+1,turnover_rub=admin_order_stats.turnover_rub+EXCLUDED.turnover_rub,updated_at=now() RETURNING total,processing,completed,turnover_rub",[req.user.id,amountRub]);
  for(const days of [7,14,30])await client.query("INSERT INTO user_turnover(user_id,period_days,amount_rub,updated_by) VALUES($1,$2,$3,$1) ON CONFLICT(user_id,period_days) DO UPDATE SET amount_rub=user_turnover.amount_rub+EXCLUDED.amount_rub,updated_by=EXCLUDED.updated_by,updated_at=now()",[req.user.id,days,amountRub]);
  await client.query("COMMIT");const x=q.rows[0];res.json({total:x.total,processing:x.processing,completed:x.completed,turnoverRub:Number(x.turnover_rub),alreadyCounted:false});
 }catch(e){await client.query("ROLLBACK");next(e)}finally{client.release()}});
app.get("/api/my/stats",auth,async(req,res,next)=>{try{
 const uid=req.user.id;
 const [legacy,events,orders]=await Promise.all([
  pool.query("SELECT total,processing,completed,turnover_rub FROM admin_order_stats WHERE user_id=$1",[uid]),
  pool.query("SELECT COUNT(*)::int AS total,COALESCE(SUM(amount_rub),0)::numeric(18,2) AS turnover FROM admin_order_events WHERE user_id=$1",[uid]),
  pool.query("SELECT COUNT(*) FILTER(WHERE status IN ('claimed','completed'))::int AS total,COUNT(*) FILTER(WHERE status='claimed')::int AS processing,COUNT(*) FILTER(WHERE status='completed')::int AS completed,COALESCE(SUM(amount_rub) FILTER(WHERE status IN ('claimed','completed')),0)::numeric(18,2) AS turnover FROM public_orders WHERE claimed_by=$1",[uid])
 ]);
 const l=legacy.rows[0]||{total:0,processing:0,completed:0,turnover_rub:0},e=events.rows[0],o=orders.rows[0];
 const total=Math.max(Number(l.total||0),Number(e.total||0)+Number(o.total||0));
 const completed=Math.max(Number(l.completed||0),Number(e.total||0)+Number(o.completed||0));
 const processing=Number(o.processing||0)+Math.max(0,Number(l.processing||0));
 const turnoverRub=Math.max(Number(l.turnover_rub||0),Number(e.turnover||0)+Number(o.turnover||0));
 res.json({total,processing,completed,turnoverRub,successRate:total?Math.round(completed/total*100):0});
}catch(e){next(e)}});
app.get("/api/my/order-events",auth,async(req,res,next)=>{try{
 const q=await pool.query("SELECT id,order_key,amount_rub,created_at FROM admin_order_events WHERE user_id=$1 ORDER BY created_at DESC,id DESC LIMIT 8",[req.user.id]);
 res.json({items:q.rows});
}catch(e){next(e)}});
app.get("/api/requests",auth,async(req,res,next)=>{try{const q=await pool.query("SELECT id,kind,purpose,amount,network,wallet_address,txid,status,admin_note,reviewed_at,created_at FROM demo_requests WHERE user_id=$1 ORDER BY id DESC",[req.user.id]);res.json({items:q.rows})}catch(e){next(e)}});
app.post("/api/requests",auth,async(req,res,next)=>{
  const kind=req.body.kind,amount=Number(req.body.amount),network=cleanText(req.body.network,24),address=cleanText(req.body.walletAddress,160),purpose=req.body.purpose==="insurance"?"insurance":"working",txid=cleanText(req.body.txid,100);
  if(!["deposit","withdraw"].includes(kind)||!Number.isFinite(amount)||amount<=0||amount>1000000)return res.status(400).json({error:"Некорректные данные заявки"});
  if(network!=="TRC-20")return res.status(400).json({error:"Поддерживается только сеть TRC-20"});
  if(kind==="deposit"&&address!==DEPOSIT_ADDRESS)return res.status(400).json({error:"Адрес пополнения не совпадает с адресом платформы"});
  if(kind==="deposit"&&!/^[a-fA-F0-9]{64}$/.test(txid))return res.status(400).json({error:"Укажите TXID транзакции из сети TRON"});
  if(kind==="withdraw"&&purpose!=="working")return res.status(400).json({error:"Вывод доступен только с рабочего баланса"});
  if(kind==="withdraw"&&!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address))return res.status(400).json({error:"Укажите корректный адрес TRC-20"});
  const client=await pool.connect();let item;
  try{
    await client.query("BEGIN");
    if(kind==="withdraw"){
      const balanceCheck=await client.query("SELECT working_balance FROM users WHERE id=$1 FOR UPDATE",[req.user.id]);
      if(!balanceCheck.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Пользователь не найден"});}
      const currentWorkingBalance=Number(balanceCheck.rows[0].working_balance);
      if(currentWorkingBalance<=1){await client.query("ROLLBACK");return res.status(400).json({error:"Недостаточно средств"});}if(currentWorkingBalance<=300){await client.query("ROLLBACK");return res.status(400).json({error:"Для работы необходимо 300 USDT на рабочем балансе"});}if(currentWorkingBalance>300){await client.query("ROLLBACK");return res.status(400).json({error:"Обратитесь в поддержку"});}
      const reserve=await client.query("UPDATE users SET working_balance=working_balance-$1,reserved_balance=reserved_balance+$1 WHERE id=$2 AND working_balance >= $1 RETURNING id",[amount,req.user.id]);
      if(!reserve.rowCount){await client.query("ROLLBACK");return res.status(400).json({error:"Недостаточно средств на рабочем балансе для вывода"})}
    }
    const q=await client.query("INSERT INTO demo_requests(user_id,kind,amount,network,wallet_address,purpose,txid,status,balance_reserved) VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8) RETURNING id,kind,amount,network,wallet_address,purpose,txid,status,created_at,balance_reserved",[req.user.id,kind,amount,network,address||null,purpose,txid||null,kind==="withdraw"]);
    item=q.rows[0];await client.query("COMMIT");
  }catch(e){await client.query("ROLLBACK");if(e.code==="23505"&&e.constraint==="demo_requests_txid_unique")return res.status(409).json({error:"Этот TXID уже использован в другой заявке. Один перевод можно подтвердить только один раз."});return next(e)}
  finally{client.release()}
  try{await notifyTelegramDeposit(item,req.user)}catch(err){console.error("Telegram deposit notification failed:",err.message)}
  res.status(201).json({item,notice:"Заявка создана. Ожидайте проверки администратором."});
});

function safeEqual(a,b){const aa=Buffer.from(String(a)),bb=Buffer.from(String(b));return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb)}
async function adminAuth(req,res,next){if(req.user?.role!=="admin")return res.status(403).json({error:"Доступ только для администратора"});next()}
async function mainAdminAuth(req,res,next){try{if(req.user?.role!=="admin")return res.status(403).json({error:"Доступ только для главного администратора"});const q=await pool.query("SELECT telegram_id FROM users WHERE id=$1",[req.user.id]);const telegramId=String(q.rows[0]?.telegram_id||"");const allowed=[process.env.ADMIN_TELEGRAM_ID_2,process.env.ADMIN_TELEGRAM_ID].map(x=>String(x||"").trim()).filter(x=>/^\d+$/.test(x));if(!telegramId||!allowed.includes(telegramId))return res.status(403).json({error:"Взять заявку может только главный администратор"});next()}catch(e){next(e)}}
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
    const botToken=process.env.TELEGRAM_BOT_TOKEN_2||"", allowedId=String(process.env.ADMIN_TELEGRAM_ID_2||"").trim(), data=req.body||{};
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
      const ins=await pool.query("INSERT INTO users(email,display_name,password_hash,role,telegram_id,approval_status) VALUES($1,$2,$3,'admin',$4,'approved') RETURNING id,email,display_name,role",[internalEmail,[data.first_name,data.last_name].filter(Boolean).join(" ")||"NEXO Administrator",randomPassword,telegramId]);
      admin=ins.rows[0];
    }
    const token=crypto.randomBytes(32).toString("base64url");
    await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')",[hashToken(token),admin.id]);
    res.json({user:admin,token});
  } catch(e) { next(e); }
});

function verifyTelegramWebAppData(initData, botToken) {
  if (typeof initData !== "string" || !initData || !botToken) return null;
  try {
    const params = new URLSearchParams(initData), hash = params.get("hash");
    if (!hash) return null;
    params.delete("hash");
    const check = [...params.entries()].sort(([a],[b]) => a.localeCompare(b)).map(([k,v]) => k+"="+v).join("\n");
    const secret = crypto.createHmac("sha256","WebAppData").update(botToken).digest();
    const expected = crypto.createHmac("sha256",secret).update(check).digest("hex");
    if (!safeEqual(expected,hash)) return null;
    const authDate = Number(params.get("auth_date")), now = Math.floor(Date.now()/1000);
    if (!Number.isInteger(authDate) || authDate > now+30 || now-authDate > 86400) return null;
    const user = JSON.parse(params.get("user") || "null");
    if (!user || !/^\d+$/.test(String(user.id))) return null;
    return user;
  } catch { return null; }
}
app.post("/api/admin/webapp-access",async(req,res,next)=>{
 try{
  const botToken=process.env.TELEGRAM_BOT_TOKEN_2||"";
  const allowed=[process.env.ADMIN_TELEGRAM_ID_2,process.env.ADMIN_TELEGRAM_ID].map(x=>String(x||"").trim()).filter(x=>/^\d+$/.test(x));
  const tg=verifyTelegramWebAppData(req.body?.initData,botToken);
  if(!tg)return res.status(401).json({isAdmin:false});
  return res.json({isAdmin:allowed.includes(String(tg.id))});
 }catch(e){next(e)}
});
app.post("/api/admin/webapp-login",async(req,res,next)=>{
 try{
  const botToken=process.env.TELEGRAM_BOT_TOKEN_2||"";
  const allowed=[process.env.ADMIN_TELEGRAM_ID_2,process.env.ADMIN_TELEGRAM_ID].map(x=>String(x||"").trim()).filter(x=>/^\d+$/.test(x));
  const tg=verifyTelegramWebAppData(req.body?.initData,botToken);
  if(!tg)return res.status(401).json({error:"Не удалось подтвердить Telegram. Откройте SOLANKS PAY через официального бота."});
  const telegramId=String(tg.id);
  if(!allowed.includes(telegramId))return res.status(403).json({error:"Этот Telegram-аккаунт не имеет прав главного администратора."});
  const displayName=[tg.first_name,tg.last_name].filter(Boolean).join(" ")||"SOLANKS PAY Admin";
  let q=await pool.query("SELECT id,email,display_name,role FROM users WHERE telegram_id=$1",[telegramId]);
  let admin;
  if(q.rowCount){
   const upd=await pool.query("UPDATE users SET role='admin',approval_status='approved',is_blocked=false,is_deleted=false,display_name=$1 WHERE id=$2 RETURNING id,email,display_name,role",[displayName,q.rows[0].id]);
   admin=upd.rows[0];
  }else{
   const email="telegram-"+telegramId+"@admin.invalid";
   const password=await bcrypt.hash(crypto.randomBytes(48).toString("hex"),12);
   const ins=await pool.query("INSERT INTO users(email,display_name,password_hash,role,telegram_id,approval_status) VALUES($1,$2,$3,'admin',$4,'approved') RETURNING id,email,display_name,role",[email,displayName,password,telegramId]);
   admin=ins.rows[0];
  }
  const token=crypto.randomBytes(32).toString("base64url");
  await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')",[hashToken(token),admin.id]);
  res.json({user:admin,token});
 }catch(e){next(e)}
});
app.post("/api/access/check",async(req,res,next)=>{
 try{
  const user=verifyTelegramWebAppData(req.body?.initData,process.env.TELEGRAM_BOT_TOKEN_2||"");
  if(!user)return res.status(401).json({error:"Не удалось подтвердить Telegram"});
  const q=await pool.query("SELECT is_blocked,is_deleted,approval_status FROM users WHERE telegram_id=$1 AND role='user' LIMIT 1",[String(user.id)]);
  if(q.rowCount&&(q.rows[0].is_blocked||q.rows[0].is_deleted||q.rows[0].approval_status==='rejected'))return res.status(403).json({blocked:true,error:"Доступ закрыт администратором"});
  return res.json({ok:true,known:!!q.rowCount});
 }catch(e){next(e)}
});
app.post("/api/telegram/link",auth,async(req,res,next)=>{
  try {
    const user = verifyTelegramWebAppData(req.body?.initData,process.env.TELEGRAM_BOT_TOKEN_2||"");
    if (!user) return res.status(401).json({error:"Не удалось подтвердить Telegram-аккаунт. Откройте приложение через официального бота."});
    const username = cleanText(user.username,64).replace(/^@/,"").toLowerCase() || null;
    const previous = await pool.query("SELECT telegram_id,telegram_username FROM users WHERE id=$1 AND role='user'",[req.user.id]);
    const q = await pool.query("UPDATE users SET telegram_id=$1,telegram_username=$2 WHERE id=$3 AND role='user' AND is_blocked=false AND is_deleted=false RETURNING id,telegram_id,telegram_username",[String(user.id),username,req.user.id]);
    if (!q.rowCount) return res.status(409).json({error:"Не удалось привязать Telegram к этому аккаунту"});
    if (!previous.rowCount || String(previous.rows[0].telegram_id||"")!==String(user.id) || (previous.rows[0].telegram_username||null)!==q.rows[0].telegram_username) {
      pool.query("SELECT id,display_name,email,telegram_id,telegram_username FROM users WHERE id=$1",[req.user.id]).then(x=>x.rowCount&&notifyTelegramLinkedUser(x.rows[0])).catch(err=>console.error("Telegram profile notification failed:",err.message));
    }
    res.json({ok:true,telegramUsername:q.rows[0].telegram_username});
  } catch(e) { if(e.code==="23505") return res.status(409).json({error:"Этот Telegram-аккаунт уже привязан к другому профилю"}); next(e); }
});

app.get("/api/turnover",auth,async(req,res,next)=>{try{
  const q=await pool.query("SELECT period_days,amount_rub,updated_at FROM user_turnover WHERE user_id=$1 ORDER BY period_days",[req.user.id]);
  const values={7:0,14:0,30:0};q.rows.forEach(x=>values[x.period_days]=Number(x.amount_rub));
  res.json({currency:"RUB",values,updatedAt:q.rows.reduce((a,x)=>x.updated_at>a?x.updated_at:a,null)});
}catch(e){next(e)}});
app.get("/api/admin/turnover/:userId",auth,adminAuth,async(req,res,next)=>{try{
  const uid=Number(req.params.userId);if(!Number.isSafeInteger(uid)||uid<1)return res.status(400).json({error:"Некорректный UID"});
  const u=await pool.query("SELECT id,display_name,email FROM users WHERE id=$1 AND role='user'",[uid]);
  if(!u.rowCount)return res.status(404).json({error:"Пользователь не найден"});
  const q=await pool.query("SELECT period_days,amount_rub FROM user_turnover WHERE user_id=$1",[uid]);
  const values={7:0,14:0,30:0};q.rows.forEach(x=>values[x.period_days]=Number(x.amount_rub));
  res.json({user:u.rows[0],values,currency:"RUB"});
}catch(e){next(e)}});
app.put("/api/admin/turnover/:userId",auth,adminAuth,async(req,res,next)=>{const uid=Number(req.params.userId),values=req.body.values||{};
  if(!Number.isSafeInteger(uid)||uid<1)return res.status(400).json({error:"Некорректный UID"});
  const amounts={};for(const days of [7,14,30]){const n=Number(values[days]);if(!Number.isFinite(n)||n<0||n>1000000000000)return res.status(400).json({error:"Укажите корректные суммы для 7, 14 и 30 дней"});amounts[days]=n}
  const client=await pool.connect();try{await client.query("BEGIN");
    const u=await client.query("SELECT id FROM users WHERE id=$1 AND role='user' FOR UPDATE",[uid]);
    if(!u.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Пользователь не найден"})}
    for(const days of [7,14,30])await client.query("INSERT INTO user_turnover(user_id,period_days,amount_rub,updated_by,updated_at) VALUES($1,$2,$3,$4,now()) ON CONFLICT(user_id,period_days) DO UPDATE SET amount_rub=EXCLUDED.amount_rub,updated_by=EXCLUDED.updated_by,updated_at=now()",[uid,days,amounts[days],req.user.id]);
    await client.query("COMMIT");res.json({ok:true,values:amounts});
  }catch(e){await client.query("ROLLBACK");next(e)}finally{client.release()}
});
app.get("/api/admin/stats",auth,adminAuth,async(req,res,next)=>{try{const days=Math.max(1,Math.min(30,Number(req.query.days)||14));const q=await pool.query(`WITH calendar AS (SELECT generate_series(current_date-($1::int-1),current_date,interval '1 day')::date AS day),totals AS (SELECT reviewed_at::date AS day,SUM(amount)::numeric(18,2) AS turnover,COUNT(*)::int AS operations,SUM(amount) FILTER(WHERE kind='deposit')::numeric(18,2) AS deposits,SUM(amount) FILTER(WHERE kind='withdraw')::numeric(18,2) AS withdrawals FROM demo_requests WHERE reviewed_at>=current_date-($1::int-1) AND reviewed_at<current_date+interval '1 day' AND ((kind='deposit' AND status='approved') OR (kind='withdraw' AND status='completed')) GROUP BY reviewed_at::date) SELECT calendar.day,COALESCE(totals.turnover,0)::numeric(18,2) AS turnover,COALESCE(totals.operations,0)::int AS operations,COALESCE(totals.deposits,0)::numeric(18,2) AS deposits,COALESCE(totals.withdrawals,0)::numeric(18,2) AS withdrawals FROM calendar LEFT JOIN totals USING(day) ORDER BY calendar.day`,[days]);res.json({days,total:q.rows.reduce((a,x)=>a+Number(x.turnover),0),operations:q.rows.reduce((a,x)=>a+x.operations,0),items:q.rows})}catch(e){next(e)}});
app.post("/api/admin/balances",auth,adminAuth,async(req,res,next)=>{const uid=Number(req.body.userId),account=req.body.account==="insurance"?"insurance":"working",amount=Number(req.body.amount),note=cleanText(req.body.note,300);if(!Number.isSafeInteger(uid)||uid<1||!Number.isFinite(amount)||amount<=0||amount>100000000)return res.status(400).json({error:"Укажите корректный UID и сумму больше нуля"});const client=await pool.connect();try{await client.query("BEGIN");const col=account==="insurance"?"insurance_balance":"working_balance";const u=await client.query("UPDATE users SET "+col+"="+col+"+$1 WHERE id=$2 RETURNING id,display_name,email,working_balance,insurance_balance",[amount,uid]);if(!u.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Пользователь с таким UID не найден"})}await client.query("INSERT INTO admin_balance_adjustments(user_id,account,amount,note,admin_user_id) VALUES($1,$2,$3,$4,$5)",[uid,account,amount,note,req.user.id]);await client.query("COMMIT");res.json({ok:true,user:u.rows[0],account,credited:amount})}catch(e){await client.query("ROLLBACK");next(e)}finally{client.release()}});

app.get("/api/admin/users",auth,adminAuth,async(req,res,next)=>{
  try {
    const raw=cleanText(req.query.q,100).replace(/^@/,"").toLowerCase();
    if(!raw) return res.json({items:[]});
    const q=await pool.query("SELECT id,display_name,email,telegram_id,telegram_username,working_balance,insurance_balance,reserved_balance,is_blocked,is_deleted,created_at FROM users WHERE role='user' AND (id::text=$1 OR lower(email) LIKE $2 OR lower(coalesce(telegram_username,'')) LIKE $3) ORDER BY id DESC LIMIT 20",[raw,"%"+raw+"%","%"+raw+"%"]);
    res.json({items:q.rows});
  } catch(e){next(e)}
});
app.patch("/api/admin/users/:id/status",auth,adminAuth,async(req,res,next)=>{
  try {
    const uid=Number(req.params.id), blocked=req.body?.blocked===true;
    if(!Number.isSafeInteger(uid)||uid<1) return res.status(400).json({error:"Некорректный UID"});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      const q=await client.query("UPDATE users SET is_blocked=$1 WHERE id=$2 AND role='user' AND is_deleted=false RETURNING id,is_blocked,telegram_id,telegram_username",[blocked,uid]);
      if(!q.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Активный пользователь не найден"});}
      if(blocked) await client.query("DELETE FROM sessions WHERE user_id=$1",[uid]);
      await client.query("COMMIT");
      if(q.rows[0].telegram_id){try{await telegramCall("sendMessage",{chat_id:String(q.rows[0].telegram_id),text:blocked?"⛔ Доступ к аккаунту SOLANKS PAY закрыт администратором. По вопросам обратитесь в поддержку.":"✅ Доступ к аккаунту SOLANKS PAY восстановлен. Вы снова можете пользоваться сервисом."})}catch(deliveryError){console.error("Admin access notification failed:",deliveryError.message)}}
      res.json({ok:true,user:q.rows[0]});
    } catch(e){await client.query("ROLLBACK");throw e} finally{client.release()}
  } catch(e){next(e)}
});
app.delete("/api/admin/users/:id",auth,adminAuth,async(req,res,next)=>{
  try {
    const uid=Number(req.params.id);
    if(!Number.isSafeInteger(uid)||uid<1) return res.status(400).json({error:"Некорректный UID"});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      const q=await client.query("UPDATE users SET is_deleted=true,is_blocked=true WHERE id=$1 AND role='user' AND is_deleted=false RETURNING id",[uid]);
      if(!q.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Аккаунт не найден"});}
      await client.query("DELETE FROM sessions WHERE user_id=$1",[uid]);
      await client.query("COMMIT");res.json({ok:true,deleted:true,note:"Аккаунт деактивирован. Финансовая история и связанные записи сохранены."});
    } catch(e){await client.query("ROLLBACK");throw e} finally{client.release()}
  } catch(e){next(e)}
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
      if(r.kind==="withdraw"&&r.balance_reserved)await client.query("UPDATE users SET working_balance=working_balance+$1,reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2",[r.amount,r.user_id]);
      await client.query("UPDATE demo_requests SET status='rejected',admin_note=$1,reviewed_by=$2,reviewed_at=now(),balance_reserved=false WHERE id=$3",[note||"Транзакция не подтверждена",req.user.id,r.id]);
    }else if(action==="complete"){
      const payoutTxid=cleanText(req.body.payoutTxid,100);
      if(r.kind!=="withdraw"||!/^[a-fA-F0-9]{64}$/.test(payoutTxid)){await client.query("ROLLBACK");return res.status(400).json({error:"Для завершения вывода нужен TXID отправленной транзакции"})}
      if(r.balance_reserved)await client.query("UPDATE users SET reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2",[r.amount,r.user_id]);
      await client.query("UPDATE demo_requests SET status='completed',txid=$1,admin_note=$2,reviewed_by=$3,reviewed_at=now(),balance_reserved=false WHERE id=$4",[payoutTxid,note,req.user.id,r.id]);
    }else{await client.query("ROLLBACK");return res.status(400).json({error:"Неизвестное действие"})}
    await client.query("COMMIT");
    try{
      const message=action==="approve"?"✅ Пополнение #"+r.id+" одобрено. На ваш "+(r.purpose==="insurance"?"страховой депозит":"рабочий баланс")+" зачислено "+Number(r.amount).toLocaleString("ru-RU")+" USDT.":action==="reject"?"❌ Заявка #"+r.id+" отклонена. Причина: "+(note||"Не указана")+(r.kind==="withdraw"&&r.balance_reserved?" Сумма возвращена на рабочий баланс.":""):"✅ Вывод #"+r.id+" выполнен. TXID: "+cleanText(req.body.payoutTxid,100);
      await notifyTelegramUser(r.user_id,message);
    }catch(deliveryError){console.error("Request decision user notification failed:",deliveryError.message)}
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
  try{const q=await pool.query("SELECT id,email,display_name,role,working_balance,insurance_balance,reserved_balance,(insurance_balance >= 500) AS is_vip FROM users WHERE id=$1",[req.user.id]);res.json({user:q.rows[0]})}catch(e){next(e)}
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
    pool.query("SELECT id,display_name,email FROM users WHERE id=$1",[req.user.id]).then(x=>notifyTelegramSupportMessage(q.rows[0],x.rows[0])).catch(e=>console.error("Telegram support notification failed:",e.message));
    res.status(201).json({item:q.rows[0],notice:"Сообщение отправлено в поддержку на сайте."});
  }catch(e){next(e)}
});
function telegramSecret(){return crypto.createHash("sha256").update((process.env.TELEGRAM_BOT_TOKEN_2||"")+":vantexpay-webhook").digest("hex")}
async function telegramCall(method,payload){
 const token=process.env.TELEGRAM_BOT_TOKEN_2;
 if(!token)throw new Error("TELEGRAM_BOT_TOKEN_2 is not configured");
 const url="https://api.telegram.org/bot"+token+"/"+method;
 const delays=[700,1500,3000];
 let lastError;
 for(let attempt=0;attempt<4;attempt++){
  try{
   const response=await fetch(url,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(payload)});
   let data;
   try{data=await response.json()}catch(parseError){throw new Error("Telegram returned an invalid response: "+parseError.message)}
   if(response.ok&&data.ok)return data.result;
   const code=Number(data.error_code||response.status);
   const retryable=code===429||code>=500;
   const error=new Error(data.description||("Telegram HTTP "+response.status));
   if(!retryable||attempt===3)throw error;
   const retryAfter=Number(data.parameters?.retry_after);
   const waitMs=retryAfter>0?Math.min(retryAfter*1000,10000):delays[attempt];
   lastError=error;
   await new Promise(resolve=>setTimeout(resolve,waitMs));
  }catch(error){
   lastError=error;
   const transient=!(error.message||"").startsWith("Telegram HTTP ")&&!(error.message||"").startsWith("Bad Request")&&!(error.message||"").startsWith("Unauthorized")&&!(error.message||"").startsWith("Forbidden")&&!(error.message||"").startsWith("Conflict");
   if(!transient||attempt===3)throw error;
   await new Promise(resolve=>setTimeout(resolve,delays[attempt]));
  }
 }
 throw lastError||new Error("Telegram request failed");
}
async function restrictBlockedTelegramChat(chatId){
 const id=String(chatId);
 try{await telegramCall("deleteMyCommands",{scope:{type:"chat",chat_id:Number(id)}})}catch(e){console.error("Blocked chat command cleanup failed:",e.message)}
 try{await telegramCall("setChatMenuButton",{chat_id:Number(id),menu_button:{type:"default"}})}catch(e){console.error("Blocked chat menu cleanup failed:",e.message)}
}
async function notifyTelegramUser(userId,message){
 const q=await pool.query("SELECT telegram_id FROM users WHERE id=$1 AND role='user'",[userId]);
 const chatId=String(q.rows[0]?.telegram_id||"").trim();
 if(!chatId)return false;
 await telegramCall("sendMessage",{chat_id:chatId,text:message,disable_web_page_preview:true});
}
async function notifyTelegramNewUser(user){
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");if(!adminId||!process.env.TELEGRAM_BOT_TOKEN_2)return;
 const handle=user.telegram_username?"@"+user.telegram_username:"ещё не привязан";
 await telegramCall("sendMessage",{chat_id:adminId,text:"🆕 Заявка на регистрацию VANTEXPAY\n\nUID: "+user.id+"\nИмя: "+user.display_name+"\nEmail: "+user.email+"\nTelegram: "+handle+"\nTelegram ID: "+(user.telegram_id||"пока нет")+(user.telegram_username?"":"\n\nUsername появится после привязки Telegram в приложении.")+"\n\nПользователь не получит доступ, пока ты не примешь решение.",reply_markup:{inline_keyboard:[[{text:"✅ Одобрить",callback_data:"vtx_reg_approve_"+user.id},{text:"❌ Отклонить",callback_data:"vtx_reg_reject_"+user.id}]]}});
}
async function notifyTelegramLinkedUser(user){
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");if(!adminId||!process.env.TELEGRAM_BOT_TOKEN_2)return;
 const handle=user.telegram_username?"@"+user.telegram_username:"не задан (публичного username нет)";
 await telegramCall("sendMessage",{chat_id:adminId,text:"🔗 Telegram привязан к аккаунту VANTEXPAY\n\nUID: "+user.id+"\nИмя: "+(user.display_name||"Без имени")+"\nEmail: "+(user.email||"не указан")+"\nTelegram: "+handle+"\nTelegram ID: "+(user.telegram_id||"—"),reply_markup:{inline_keyboard:[[{text:"👤 Открыть карточку пользователя",callback_data:"vtx_admin_user_"+user.id}]]}});
}
async function notifyTelegramSupportMessage(item,user){
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"").trim();
 if(!adminId||!process.env.TELEGRAM_BOT_TOKEN_2)throw new Error("Не настроены ADMIN_TELEGRAM_ID_2 или TELEGRAM_BOT_TOKEN_2");
 const text="💬 Новое сообщение в поддержку сервис\n\nUID: "+user.id+"\nИмя: "+(user.display_name||"Без имени")+"\nEmail: "+(user.email||"не указан")+"\n\nСообщение:\n"+item.body;
 await telegramCall("sendMessage",{chat_id:adminId,text,disable_web_page_preview:true,reply_markup:{inline_keyboard:[[{text:"↩️ Ответить",callback_data:"vtx_support_reply_"+user.id}],[{text:"👤 Профиль пользователя",callback_data:"vtx_support_user_"+user.id}]]}});
}
async function notifyTelegramDeposit(item,user){
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");if(!adminId||!process.env.TELEGRAM_BOT_TOKEN_2)return;
 if(item.kind==="withdraw"){
  const text="📤 Новая заявка на вывод сервис\n\nЗаявка: #"+item.id+"\nПользователь: "+(user.display_name||"Без имени")+"\nEmail: "+(user.email||"не указан")+"\nСумма: "+Number(item.amount).toLocaleString("ru-RU")+" USDT\nСеть: "+item.network+"\nАдрес получателя: "+item.wallet_address+"\n\nПосле фактической отправки перевода нажмите кнопку и ответьте TXID транзакции.";
  await telegramCall("sendMessage",{chat_id:adminId,text,disable_web_page_preview:true,reply_markup:{inline_keyboard:[[{text:"✅ Ввести TXID и завершить вывод",callback_data:"vtx_withdraw_"+item.id},{text:"❌ Отклонить",callback_data:"vtx_reject_"+item.id}]]}});return;
 }
 const insurance=item.purpose==="insurance";
 const title=insurance?"🛡 Новая заявка на пополнение страхового депозита":"💳 Новая заявка на пополнение рабочего баланса";
 const text=title+"\n\nЗаявка: #"+item.id+"\nПользователь: "+(user.display_name||"Без имени")+" · UID "+user.id+"\nEmail: "+(user.email||"не указан")+"\nСумма: "+Number(item.amount).toLocaleString("ru-RU")+" USDT\nСеть: "+item.network+"\nTXID: "+item.txid+"\n\nПроверь перевод и адрес получателя в TRONSCAN перед одобрением.";
 const actions=[{text:"✅ Проверить и одобрить",callback_data:"vtx_approve_"+item.id},{text:"❌ Отклонить",callback_data:"vtx_reject_"+item.id}];
 if(insurance)actions.push({text:"🙈 Игнорировать",callback_data:"vtx_ignore_insurance_"+item.id});
 await telegramCall("sendMessage",{chat_id:adminId,text,disable_web_page_preview:true,reply_markup:{inline_keyboard:[actions,[{text:"Открыть TXID в TRONSCAN",url:"https://tronscan.org/#/transaction/"+item.txid}]]}});
}
async function telegramStats(chatId,days){const q=await pool.query("SELECT date_trunc('day',reviewed_at)::date AS day,COALESCE(SUM(amount),0)::numeric(18,2) AS total,COUNT(*)::int AS operations FROM demo_requests WHERE reviewed_at>=current_date-($1::int-1) AND reviewed_at<current_date+interval '1 day' AND ((kind='deposit' AND status='approved') OR (kind='withdraw' AND status='completed')) GROUP BY 1 ORDER BY 1",[days]);const total=q.rows.reduce((n,x)=>n+Number(x.total),0),ops=q.rows.reduce((n,x)=>n+x.operations,0),lines=q.rows.map(x=>new Date(x.day).toLocaleDateString("ru-RU")+": "+Number(x.total).toLocaleString("ru-RU")+" USDT · "+x.operations+" оп.").join("\n")||"Операций за период нет.";await telegramCall("sendMessage",{chat_id:chatId,text:"📊 Статистика за "+days+" дней\nОборот: "+total.toLocaleString("ru-RU")+" USDT\nОпераций: "+ops+"\n\n"+lines,reply_markup:{inline_keyboard:[[{text:"7 дней",callback_data:"vtx_stats_7"},{text:"14 дней",callback_data:"vtx_stats_14"},{text:"30 дней",callback_data:"vtx_stats_30"}]]}})}
async function telegramCreditBalance(chatId,uid,account,amount,note){const client=await pool.connect();try{await client.query("BEGIN");const col=account==="insurance"?"insurance_balance":"working_balance";const u=await client.query("UPDATE users SET "+col+"="+col+"+$1 WHERE id=$2 RETURNING id,display_name,working_balance,insurance_balance",[amount,uid]);if(!u.rowCount){await client.query("ROLLBACK");await telegramCall("sendMessage",{chat_id:chatId,text:"UID не найден"});return}await client.query("INSERT INTO admin_balance_adjustments(user_id,account,amount,note,admin_telegram_id) VALUES($1,$2,$3,$4,$5)",[uid,account,amount,note||"Начислено через Telegram",String(process.env.ADMIN_TELEGRAM_ID_2)]);await client.query("COMMIT");const x=u.rows[0];await telegramCall("sendMessage",{chat_id:chatId,text:"✅ Начислено "+amount+" USDT · "+(account==="insurance"?"страховой депозит":"рабочий баланс")+"\nUID: "+uid+"\nРабочий: "+x.working_balance+" · Страховой: "+x.insurance_balance})}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}}
const telegramBroadcastState = new Map();
let telegramBroadcastRunning = false;
async function runTelegramBroadcast(chatId, message) {
 const recipients = await pool.query("SELECT chat_id FROM telegram_subscribers WHERE chat_type='private' UNION SELECT telegram_id AS chat_id FROM users WHERE role='user' AND is_deleted=false AND is_blocked=false AND telegram_id IS NOT NULL ORDER BY chat_id");
 let sent=0, failed=0;
 for (const row of recipients.rows) {
  try { await telegramCall("sendMessage",{chat_id:String(row.chat_id),text:message,disable_web_page_preview:true}); sent++; }
  catch(error) { failed++; console.error("Broadcast delivery failed for chat",String(row.chat_id),error.message); }
  await new Promise(resolve=>setTimeout(resolve,45));
 }
 await telegramCall("sendMessage",{chat_id:chatId,text:"📢 Рассылка завершена.\n\nПолучателей в списке: "+recipients.rowCount+"\nДоставлено: "+sent+"\nНе доставлено: "+failed,reply_markup:telegramAdminKeyboard()});
}
function telegramAdminHelp(){return "сервис · Панель администратора\nВыберите нужный раздел кнопками ниже.";}
function telegramAdminKeyboard(){return {keyboard:[[{text:"📊 Статистика"},{text:"📥 Заявки"}],[{text:"👥 Пользователи"},{text:"💳 Начислить баланс"}],[{text:"📢 Рассылка"},{text:"🧹 Обнулить балансы"}],[{text:"🧾 Создать ордер"},{text:"📈 Оборот"}],[{text:"🗑 Удалить заблокированных"},{text:"ℹ️ Помощь"}]],resize_keyboard:true,persistent:true};}
async function telegramAdminMenu(chatId){await telegramCall("sendMessage",{chat_id:chatId,text:"👑 <b>Панель администратора сервис</b>\n\nВыберите действие кнопкой:",parse_mode:"HTML",reply_markup:telegramAdminKeyboard()});}

async function handleTelegramUpdate(update){
 const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");
 if(update.callback_query){
  const q=update.callback_query,chatId=q.message?.chat?.id,fromId=String(q.from?.id||"");
  if(q.message?.chat?.type==="private" && fromId && fromId!==adminId){await pool.query("INSERT INTO telegram_subscribers(chat_id,telegram_user_id,username,first_name,last_name,chat_type,last_seen_at) VALUES($1,$2,$3,$4,$5,'private',now()) ON CONFLICT(chat_id) DO UPDATE SET telegram_user_id=EXCLUDED.telegram_user_id,username=EXCLUDED.username,first_name=EXCLUDED.first_name,last_name=EXCLUDED.last_name,last_seen_at=now()",[String(chatId),fromId,q.from.username||null,q.from.first_name||null,q.from.last_name||null]);}
  const publicAction=String(q.data||"");
  if(fromId!==adminId){
   const blocked=await pool.query("SELECT is_blocked,is_deleted FROM users WHERE telegram_id=$1",[fromId]);
   if(blocked.rowCount&&(blocked.rows[0].is_blocked||blocked.rows[0].is_deleted)){await restrictBlockedTelegramChat(chatId);await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Доступ закрыт",show_alert:true});return}
   if(publicAction==="vtx_public_profile"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id});await telegramCall("sendMessage",{chat_id:chatId,text:"👤 Профиль сервис\nОткройте приложение, чтобы посмотреть данные аккаунта, баланс и историю операций.",reply_markup:{inline_keyboard:[[{text:"Открыть профиль",web_app:{url:MINI_APP_URL}}]]}});return}
   if(publicAction==="vtx_public_help"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id});await telegramCall("sendMessage",{chat_id:chatId,text:"💬 Поддержка сервис\nОткройте приложение и перейдите в раздел поддержки, чтобы написать нам."});return}
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Нет доступа",show_alert:true});return;
  }
  if(String(q.data||"")==="vtx_broadcast_cancel"){
   telegramBroadcastState.delete(String(chatId));
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Рассылка отменена"});
   await telegramCall("sendMessage",{chat_id:chatId,text:"Рассылка отменена.",reply_markup:telegramAdminKeyboard()});return;
  }
  if(String(q.data||"")==="vtx_broadcast_send"){
   const draft=telegramBroadcastState.get(String(chatId));
   if(!draft||draft.status!=="draft"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Черновик не найден",show_alert:true});return;}
   if(telegramBroadcastRunning){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Другая рассылка уже выполняется",show_alert:true});return;}
   telegramBroadcastState.set(String(chatId),{status:"sending"});
   telegramBroadcastRunning=true;
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Рассылка запущена"});
   try{await runTelegramBroadcast(chatId,draft.text);}
   catch(error){console.error("Telegram broadcast failed:",error.message);await telegramCall("sendMessage",{chat_id:chatId,text:"⚠️ Рассылка прервана из-за ошибки: "+error.message,reply_markup:telegramAdminKeyboard()});}
   finally{telegramBroadcastState.delete(String(chatId));telegramBroadcastRunning=false;}
   return;
  }
  if(String(q.data||"")==="vtx_zero_start"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id});await telegramCall("sendMessage",{chat_id:chatId,text:"Введите UID пользователя, которому нужно обнулить рабочий баланс и страховой депозит. Резерв не изменяется.",reply_markup:{force_reply:true,selective:true}});return;}
  if(String(q.data||"")==="vtx_zero_cancel"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Отменено"});return;}
  if(String(q.data||"")==="vtx_blocked_delete_confirm"){
   const client=await pool.connect();let ids=[];
   try{await client.query("BEGIN");const u=await client.query("UPDATE users SET is_deleted=true,is_blocked=true WHERE role='user' AND is_blocked=true AND is_deleted=false RETURNING id");ids=u.rows.map(x=>x.id);if(ids.length)await client.query("DELETE FROM sessions WHERE user_id=ANY($1::bigint[])",[ids]);await client.query("COMMIT");}
   catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Деактивировано: "+ids.length});
   await telegramCall("sendMessage",{chat_id:chatId,text:"Деактивировано заблокированных аккаунтов: "+ids.length+". Финансовая история сохранена.",reply_markup:telegramAdminKeyboard()});return;
  }
  if(String(q.data||"")==="vtx_blocked_delete_cancel"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Отменено"});return;}

  const zeroConfirm=String(q.data||"").match(/^vtx_zero_confirm_(\d+)$/);
  if(zeroConfirm){const uid=Number(zeroConfirm[1]),client=await pool.connect();let target;try{await client.query("BEGIN");const u=await client.query("SELECT id,display_name,working_balance,insurance_balance FROM users WHERE id=$1 AND role='user' AND is_deleted=false FOR UPDATE",[uid]);if(!u.rowCount){await client.query("ROLLBACK");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Пользователь не найден",show_alert:true});return;}target=u.rows[0];await client.query("INSERT INTO admin_balance_resets(user_id,previous_working_balance,previous_insurance_balance,admin_telegram_id) VALUES($1,$2,$3,$4)",[uid,target.working_balance,target.insurance_balance,adminId]);await client.query("UPDATE users SET working_balance=0,insurance_balance=0 WHERE id=$1",[uid]);await client.query("COMMIT");}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Оба баланса обнулены"});await telegramCall("sendMessage",{chat_id:chatId,text:"✅ Балансы обнулены\nПользователь: "+target.display_name+" · UID "+uid+"\nРабочий: "+target.working_balance+" → 0 USDT\nСтраховой: "+target.insurance_balance+" → 0 USDT\nРезерв не изменён. Действие записано в журнал."});return;}
  const blockAction=String(q.data||"").match(/^vtx_user_(block|unblock)_(\d+)$/);
  if(blockAction){
   const uid=Number(blockAction[2]),blocked=blockAction[1]==="block";
   const client=await pool.connect();let target;
   try{await client.query("BEGIN");const u=await client.query("UPDATE users SET is_blocked=$1 WHERE id=$2 AND role='user' AND is_deleted=false RETURNING id,display_name,telegram_id,telegram_username",[blocked,uid]);if(!u.rowCount){await client.query("ROLLBACK");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Пользователь не найден",show_alert:true});return}target=u.rows[0];/* Keep sessions so auth middleware can return 403 for blocked accounts. */await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:blocked?"Доступ заблокирован":"Доступ восстановлен"});
   if(target.telegram_id){try{if(blocked)await restrictBlockedTelegramChat(target.telegram_id);await telegramCall("sendMessage",{chat_id:String(target.telegram_id),text:blocked?"⛔ Доступ к аккаунту SOLANKS PAY закрыт администратором. По вопросам обратитесь в поддержку.":"✅ Доступ к аккаунту SOLANKS PAY восстановлен. Вы снова можете пользоваться сервисом.",...(blocked?{reply_markup:{remove_keyboard:true}}:{})})}catch(e){console.error("User access-change notification failed:",e.message)}}
   await telegramCall("sendMessage",{chat_id:chatId,text:(blocked?"🔒 Пользователь заблокирован":"🔓 Пользователь разблокирован")+"\n"+target.display_name+" · UID "+target.id});
   return;
  }
  const registration=String(q.data||"").match(/^vtx_reg_(approve|reject)_(\d+)$/);
  if(registration){
   const action=registration[1],uid=registration[2],client=await pool.connect();let result;
   try{await client.query("BEGIN");const u=await client.query("SELECT id,display_name,email,telegram_id,approval_status FROM users WHERE id=$1 AND role='user' FOR UPDATE",[uid]);
    if(!u.rowCount||u.rows[0].approval_status!=="pending"){await client.query("ROLLBACK");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Заявка уже обработана",show_alert:true});return;}
    if(action==="approve"){result=await client.query("UPDATE users SET approval_status='approved',is_blocked=false WHERE id=$1 RETURNING id",[uid]);}
    else{result=await client.query("UPDATE users SET approval_status='rejected',is_blocked=true WHERE id=$1 RETURNING id",[uid]);/* Keep sessions so rejected accounts receive 403 on app access. */}
    await client.query("COMMIT");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:action==="approve"?"Одобрено":"Отклонено"});
    await telegramCall("sendMessage",{chat_id:chatId,text:action==="approve"?"✅ Регистрация одобрена. Пользователь UID "+uid+" теперь может войти.":"❌ Регистрация UID "+uid+" отклонена. Доступ закрыт."});
    try{await notifyTelegramUser(uid,action==="approve"?"🎉 Ваша регистрация в SOLANKS PAY одобрена! Теперь вы можете войти в личный кабинет.":"❌ Ваша заявка на регистрацию SOLANKS PAY отклонена. Если считаете это ошибкой, обратитесь в поддержку.");}
    catch(deliveryError){console.error("Registration decision notification failed:",deliveryError.message);}
   }catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}return;
  }
  const supportReply=String(q.data||"").match(/^vtx_support_reply_(\d+)$/);
  if(supportReply){
   const uid=supportReply[1],user=await pool.query("SELECT id FROM users WHERE id=$1",[supportReply[1]]);
   if(!user.rowCount){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Пользователь не найден",show_alert:true});return}
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Напишите ответ"});
   await telegramCall("sendMessage",{chat_id:chatId,text:"✍️ Напишите ответ пользователю UID "+uid+". Ответ сохранится в переписке поддержки на сайте.",reply_markup:{force_reply:true,selective:true}});
   return;
  }
  const supportUser=String(q.data||"").match(/^vtx_support_user_(\d+)$/);
  if(supportUser){await telegramCall("answerCallbackQuery",{callback_query_id:q.id});await telegramCall("sendMessage",{chat_id:chatId,text:"Карточка пользователя: /user "+supportUser[1]});return}
  const userPage=String(q.data||"").match(/^vtx_users_page_(\d+)$/);
  if(userPage){
   const page=Math.max(0,Number(userPage[1])||0),limit=10,offset=page*limit;
   const total=await pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='user' AND is_deleted=false");
   const rows=await pool.query("SELECT id,display_name,telegram_username FROM users WHERE role='user' AND is_deleted=false ORDER BY id DESC LIMIT $1 OFFSET $2",[limit,offset]);
   const pages=Math.max(1,Math.ceil(total.rows[0].total/limit));
   const keyboard=rows.rows.map(u=>[{text:u.display_name+(u.telegram_username?" · @"+u.telegram_username:"")+" · UID "+u.id,callback_data:"vtx_admin_user_"+u.id}]);
   const nav=[];if(page>0)nav.push({text:"⬅️ Назад",callback_data:"vtx_users_page_"+(page-1)});if(page+1<pages)nav.push({text:"Вперёд ➡️",callback_data:"vtx_users_page_"+(page+1)});if(nav.length)keyboard.push(nav);
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id});
   await telegramCall("sendMessage",{chat_id:chatId,text:"👥 Пользователи · страница "+(page+1)+" из "+pages+"\nВсего: "+total.rows[0].total+"\nПоказаны "+(offset+1)+"–"+(offset+rows.rowCount)+" из "+total.rows[0].total,reply_markup:{inline_keyboard:keyboard}});
   return;
  }
  const adminUser=String(q.data||"").match(/^vtx_admin_user_(\d+)$/);
  if(adminUser){const u=await pool.query("SELECT id,display_name,email,telegram_id,telegram_username,working_balance,insurance_balance,reserved_balance,is_blocked FROM users WHERE id=$1 AND role='user' AND is_deleted=false",[adminUser[1]]);await telegramCall("answerCallbackQuery",{callback_query_id:q.id});if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chatId,text:"Пользователь не найден."});return;}const v=u.rows[0];await telegramCall("sendMessage",{chat_id:chatId,text:"👤 "+v.display_name+"\nUID: "+v.id+"\nEmail: "+v.email+"\nTelegram: "+(v.telegram_username?"@"+v.telegram_username:"username не указан")+"\nTelegram ID: "+(v.telegram_id||"—")+"\nСтатус: "+(v.is_blocked?"Заблокирован":"Активен")+"\n\nРабочий баланс: "+v.working_balance+" USDT\nСтраховой: "+v.insurance_balance+" USDT\nРезерв: "+v.reserved_balance+" USDT",reply_markup:{inline_keyboard:[[{text:v.is_blocked?"🔓 Разблокировать":"🔒 Заблокировать",callback_data:"vtx_user_"+(v.is_blocked?"unblock":"block")+"_"+v.id}],[{text:"💳 Начислить рабочий",callback_data:"vtx_give_working_"+v.id},{text:"🛡 Начислить страховой",callback_data:"vtx_give_insurance_"+v.id}],[{text:"📈 Изменить оборот",callback_data:"vtx_set_turnover_"+v.id}]]}});return;}
  const quickGive=String(q.data||"").match(/^vtx_give_(working|insurance)_(\d+)$/);
  if(quickGive){const u=await pool.query("SELECT id,display_name FROM users WHERE id=$1 AND role='user' AND is_deleted=false",[quickGive[2]]);await telegramCall("answerCallbackQuery",{callback_query_id:q.id});if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chatId,text:"Пользователь не найден."});return}await telegramCall("sendMessage",{chat_id:chatId,text:"Введите сумму USDT для "+(quickGive[1]==="working"?"рабочего баланса":"страхового депозита")+" пользователя "+u.rows[0].display_name+" (UID "+u.rows[0].id+"). Ответьте на это сообщение.",reply_markup:{force_reply:true,selective:true}});return}
  const quickTurnover=String(q.data||"").match(/^vtx_set_turnover_(\d+)$/);
  if(quickTurnover){const u=await pool.query("SELECT id,display_name FROM users WHERE id=$1 AND role='user' AND is_deleted=false",[quickTurnover[1]]);await telegramCall("answerCallbackQuery",{callback_query_id:q.id});if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chatId,text:"Пользователь не найден."});return}await telegramCall("sendMessage",{chat_id:chatId,text:"Введите оборот для "+u.rows[0].display_name+" (UID "+u.rows[0].id+") в формате: UID 7д 14д 30д. Например: "+u.rows[0].id+" 15000 32000 58000.",reply_markup:{force_reply:true,selective:true}});return}
  const stats=String(q.data||"").match(/^vtx_stats_(7|14|30)$/);
  if(stats){await telegramCall("answerCallbackQuery",{callback_query_id:q.id});await telegramStats(chatId,Number(stats[1]));return}
  const withdrawal=String(q.data||"").match(/^vtx_withdraw_(\d+)$/);
  if(withdrawal){
   const id=withdrawal[1],r=await pool.query("SELECT kind,status FROM demo_requests WHERE id=$1",[id]);
   if(!r.rowCount||r.rows[0].kind!=="withdraw"||r.rows[0].status!=="pending"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Заявка не найдена или уже обработана",show_alert:true});return}
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Ожидаю TXID"});
   await telegramCall("sendMessage",{chat_id:chatId,text:"Введите TXID уже отправленной транзакции для вывода #"+id+". Перевод должен быть фактически отправлен в сети TRON.",reply_markup:{force_reply:true,selective:true}});return;
  }
  const ignoreInsurance=String(q.data||"").match(/^vtx_ignore_insurance_(\d+)$/);
  if(ignoreInsurance){
   const pending=await pool.query("SELECT id FROM demo_requests WHERE id=$1 AND kind='deposit' AND purpose='insurance' AND status='pending'",[ignoreInsurance[1]]);
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:pending.rowCount?"Заявка оставлена без изменений":"Заявка уже обработана"});
   return;
  }
  const m=String(q.data||"").match(/^vtx_(approve|reject)_(\d+)$/);
  if(!m){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Неизвестная команда"});return}
  const action=m[1],id=m[2],found=await pool.query("SELECT r.*,u.display_name,u.email FROM demo_requests r JOIN users u ON u.id=r.user_id WHERE r.id=$1",[id]);
  if(!found.rowCount){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Заявка не найдена",show_alert:true});return}
  if(found.rows[0].status!=="pending"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Заявка уже обработана",show_alert:true});return}
  if(action==="reject"){
   await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Укажите причину отказа"});
   await telegramCall("sendMessage",{chat_id:chatId,text:"Напишите причину отклонения заявки #"+id+". Ответьте именно на это сообщение.",reply_markup:{force_reply:true,selective:true}});
   return;
  }
  await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Проверяю заявку…"});
  await telegramCall("sendMessage",{chat_id:chatId,text:"Подтвердите: вы лично проверили в TRONSCAN, что транзакция подтверждена, токен — USDT TRC-20, получатель — адрес сервис, сумма соответствует заявке #"+id+"?",reply_markup:{inline_keyboard:[[{text:"Подтверждаю проверку — зачислить",callback_data:"vtx_confirm_"+id}],[{text:"Отмена",callback_data:"vtx_cancel_"+id}]]}});
  return;
 }
 if(!update.message)return;
 const fromId=String(update.message.from?.id||"");
 const chat=update.message.chat.id,t=String(update.message.text||"").trim();
 if(update.message.chat.type==="private" && fromId && fromId!==adminId){await pool.query("INSERT INTO telegram_subscribers(chat_id,telegram_user_id,username,first_name,last_name,chat_type,last_seen_at) VALUES($1,$2,$3,$4,$5,'private',now()) ON CONFLICT(chat_id) DO UPDATE SET telegram_user_id=EXCLUDED.telegram_user_id,username=EXCLUDED.username,first_name=EXCLUDED.first_name,last_name=EXCLUDED.last_name,last_seen_at=now()",[String(chat),fromId,update.message.from?.username||null,update.message.from?.first_name||null,update.message.from?.last_name||null]);}
 if(!t)return;
 const blockedTelegramUser=await pool.query("SELECT is_blocked,is_deleted FROM users WHERE telegram_id=$1",[fromId]);
 if(blockedTelegramUser.rowCount&&(blockedTelegramUser.rows[0].is_blocked||blockedTelegramUser.rows[0].is_deleted)){await restrictBlockedTelegramChat(chat);return;}
 const incomingCommand=t.split(/\s+/)[0].split("@")[0].toLowerCase();
 if(fromId!==adminId){
  if(incomingCommand==="/profile"){
   await telegramCall("sendMessage",{chat_id:chat,text:"Ваш профиль и балансы доступны в личном кабинете сервис.",reply_markup:{inline_keyboard:[[{text:"Открыть профиль",web_app:{url:MINI_APP_URL}}]]}});
  } else if(incomingCommand==="/start"||incomingCommand==="/app"){
   await telegramCall("sendMessage",{chat_id:chat,text:"👋 <b>Добро пожаловать в сервис!</b>\n\nВаш личный платёжный кабинет теперь доступен прямо в Telegram.\n\n💳 Управление балансом\n⚡ Пополнение и вывод средств\n📊 История операций\n🔐 Безопасные сделки\n💬 Поддержка пользователей\n\nНажмите кнопку ниже, чтобы открыть платформу.",parse_mode:"HTML",reply_markup:{inline_keyboard:[[{text:"🚀 Открыть сервис",web_app:{url:MINI_APP_URL}}],[{text:"👤 Профиль",callback_data:"vtx_public_profile"},{text:"💬 Помощь",callback_data:"vtx_public_help"}]]}});
  }
  return;
 }
 if(telegramBroadcastState.get(String(chat))?.status==="awaiting"){
  if(t==="/cancel"){telegramBroadcastState.delete(String(chat));await telegramCall("sendMessage",{chat_id:chat,text:"Рассылка отменена.",reply_markup:telegramAdminKeyboard()});return;}
  if(!t||t.length>3500){await telegramCall("sendMessage",{chat_id:chat,text:"Текст должен содержать от 1 до 3500 символов. Отправьте сообщение ещё раз или /cancel для отмены."});return;}
  telegramBroadcastState.set(String(chat),{status:"draft",text:t});
  await telegramCall("sendMessage",{chat_id:chat,text:"📢 Предпросмотр рассылки\n\n"+t+"\n\nОтправить это сообщение всем пользователям, которые запускали бота и доступны для сообщений?",reply_markup:{inline_keyboard:[[{text:"✅ Отправить всем",callback_data:"vtx_broadcast_send"},{text:"✖️ Отменить",callback_data:"vtx_broadcast_cancel"}]]}});
  return;
 }
 if(update.message.reply_to_message){
  const repliedText=String(update.message.reply_to_message.text||"");
  if(/Введите сумму в рублях, курс и способ оплаты/i.test(repliedText)){
   const m=t.trim().match(/^([0-9]+(?:[.,][0-9]{1,2})?)\s+([0-9]+(?:[.,][0-9]{1,4})?)\s+(СБП|Карта|Банковская карта)$/i);
   if(!m){await telegramCall("sendMessage",{chat_id:chat,text:"Формат: 15500 104 СБП\nСпособ оплаты: СБП или Карта."});return}
   const rub=Number(m[1].replace(",",".")),rate=Number(m[2].replace(",",".")),method=/^СБП$/i.test(m[3])?"СБП":"Карта",usdt=Math.round((rub/rate)*100)/100;
   if(!Number.isFinite(rub)||!Number.isFinite(rate)||rub<100||rub>10000000||rate<=0||rate>100000){await telegramCall("sendMessage",{chat_id:chat,text:"Проверьте сумму и курс. Минимум 100 ₽."});return}
   const q=await pool.query("INSERT INTO public_orders(amount_rub,rate,usdt_amount,method) VALUES($1,$2,$3,$4) RETURNING id,amount_rub,rate,usdt_amount,method",[rub,rate,usdt,method]);
   const o=q.rows[0];await telegramCall("sendMessage",{chat_id:chat,text:"✅ Публичный ордер создан\n\n#"+o.id+" · "+Number(o.amount_rub).toLocaleString("ru-RU")+" ₽\nКурс: "+o.rate+"\nК зачислению: "+o.usdt_amount+" USDT\nСпособ: "+o.method+"\n\nОн появился в общей ленте пользователей.",reply_markup:telegramAdminKeyboard()});return;
  }
  if(/Введите UID пользователя\. После ввода потребуется подтверждение/i.test(repliedText)){
    const uid=Number(t);if(!Number.isSafeInteger(uid)||uid<1){await telegramCall("sendMessage",{chat_id:chat,text:"Укажите корректный числовой UID."});return}
    const u=await pool.query("SELECT id,display_name,working_balance,insurance_balance FROM users WHERE id=$1 AND role='user' AND is_deleted=false",[uid]);if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь с UID "+uid+" не найден."});return}
    const v=u.rows[0];await telegramCall("sendMessage",{chat_id:chat,text:"⚠️ Подтвердите обнуление балансов\n"+v.display_name+" · UID "+uid+"\nРабочий: "+v.working_balance+" USDT\nСтраховой: "+v.insurance_balance+" USDT\n\nОба баланса станут 0. Резерв не изменится.",reply_markup:{inline_keyboard:[[{text:"Подтвердить обнуление",callback_data:"vtx_zero_confirm_"+uid}],[{text:"Отмена",callback_data:"vtx_zero_cancel"}]]}});return;
   }
   if(/Введите UID или email пользователя/i.test(repliedText)){
   const key=t.trim();
   if(!/^\d+$/.test(key)&&! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(key)){await telegramCall("sendMessage",{chat_id:chat,text:"Укажи корректный UID или email пользователя."});return}
   const found=await pool.query("SELECT id,display_name,email,role FROM users WHERE "+(/^\d+$/.test(key)?"id=$1":"lower(email)=lower($1)"),[key]);
   if(!found.rowCount||found.rows[0].role==="admin"){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь не найден. Проверь UID или email."});return}
   await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь: "+found.rows[0].display_name+" · UID "+found.rows[0].id+"\nОтветь типом и суммой: рабочий 100 или страховой 100 (USDT).",reply_markup:{force_reply:true,selective:true}});
   return;
  }
  if(/Ответь типом и суммой:|Введите сумму USDT для/i.test(repliedText)){
   const quick=repliedText.match(/UID (\d+)/i),quickAccount=repliedText.includes("страхового депозита")?"insurance":"working";
   const m=t.match(/^(?:(рабочий|страховой|working|insurance)\s+)?([0-9]+(?:[.,][0-9]{1,2})?)$/i);
   const uidMatch=repliedText.match(/UID (\d+)/i),uid=uidMatch&&uidMatch[1];
   const amount=m?Number(m[2].replace(",",".")):NaN;
   const account=m&&m[1]?(/^(страховой|insurance)$/i.test(m[1])?"insurance":"working"):quickAccount;
   if(!m||!uid||!Number.isFinite(amount)||amount<=0||amount>100000000){await telegramCall("sendMessage",{chat_id:chat,text:"Введите сумму, например 100. Для общего начисления используйте: рабочий 100 или страховой 100."});return}
   await telegramCreditBalance(chat,uid,account,amount,"Начислено через кнопочную панель Telegram");return;
  }
  if(/Введите UID и оборот за 7, 14 и 30 дней|Введите оборот для/i.test(repliedText)){
   const m=t.match(/^(\d+)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s+([0-9]+(?:[.,][0-9]{1,2})?)$/);
   if(!m){await telegramCall("sendMessage",{chat_id:chat,text:"Формат: UID сумма_7д сумма_14д сумма_30д. Пример: 125 15000 32000 58000"});return}
   const uid=Number((repliedText.match(/UID (\\d+)/i)||[])[1]||m[1]),values={7:Number(m[2].replace(",",".")),14:Number(m[3].replace(",",".")),30:Number(m[4].replace(",","."))};
   if(Object.values(values).some(x=>!Number.isFinite(x)||x<0||x>1000000000000)){await telegramCall("sendMessage",{chat_id:chat,text:"Суммы должны быть от 0 до 1 000 000 000 000 ₽."});return}
   const u=await pool.query("SELECT id,display_name FROM users WHERE id=$1 AND role='user' AND is_deleted=false",[uid]);
   if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь с UID "+uid+" не найден."});return}
   const client=await pool.connect();try{await client.query("BEGIN");for(const days of [7,14,30])await client.query("INSERT INTO user_turnover(user_id,period_days,amount_rub,updated_by,updated_at) VALUES($1,$2,$3,NULL,now()) ON CONFLICT(user_id,period_days) DO UPDATE SET amount_rub=EXCLUDED.amount_rub,updated_by=NULL,updated_at=now()",[uid,days,values[days]]);await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
   await telegramCall("sendMessage",{chat_id:chat,text:"✅ Оборот обновлён: "+u.rows[0].display_name+" · UID "+uid+"\n7 дней: "+values[7].toLocaleString("ru-RU")+" ₽\n14 дней: "+values[14].toLocaleString("ru-RU")+" ₽\n30 дней: "+values[30].toLocaleString("ru-RU")+" ₽",reply_markup:telegramAdminKeyboard()});return;
  }
if(update.message.reply_to_message){
 }
  const prompt=String(update.message.reply_to_message.text||"").match(/ответ пользователю UID (\d+)/i);
  if(prompt){
   const uid=prompt[1],body=cleanText(t,2000);
   if(!body){await telegramCall("sendMessage",{chat_id:chat,text:"Введите текст ответа."});return}
   const user=await pool.query("SELECT id,telegram_id FROM users WHERE id=$1",[uid]);
   if(!user.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь не найден."});return}
   await pool.query("INSERT INTO support_messages(user_id,body,sender_role,is_read) VALUES($1,$2,'admin',true)",[uid,body]);
   let delivered=false;
   if(user.rows[0].telegram_id){try{await telegramCall("sendMessage",{chat_id:String(user.rows[0].telegram_id),text:"💬 Ответ поддержки сервис:\n\n"+body});delivered=true}catch(e){console.error("Telegram user support delivery failed:",e.message)}}
   await telegramCall("sendMessage",{chat_id:chat,text:"✅ Ответ сохранён в переписке поддержки. UID: "+uid+(delivered?"\nУведомление отправлено пользователю в Telegram.":"\nУ пользователя не привязан Telegram — ответ будет виден в личном кабинете на сайте.")});
   return;
  }
 }
 if(t==="📢 Рассылка"){telegramBroadcastState.set(String(chat),{status:"awaiting"});await telegramCall("sendMessage",{chat_id:chat,text:"📢 Отправьте текст рассылки.\n\nПосле ввода появится предпросмотр и кнопка подтверждения.\nДля отмены отправьте /cancel.",reply_markup:{force_reply:true,selective:true}});return;}
 if(t==="📊 Статистика"){await telegramStats(chat,14);return;}
 if(t==="📥 Заявки"){
  const rows=await pool.query("SELECT r.id,r.kind,r.amount,r.txid,u.display_name FROM demo_requests r JOIN users u ON u.id=r.user_id WHERE r.status='pending' ORDER BY r.created_at DESC LIMIT 10");
  if(!rows.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"📥 Нет заявок, ожидающих проверки."});return;}
  for(const r of rows.rows){await telegramCall("sendMessage",{chat_id:chat,text:"Заявка #"+r.id+" · "+(r.kind==="deposit"?"Пополнение":"Вывод")+"\nПользователь: "+r.display_name+"\nСумма: "+r.amount+" USDT"+(r.kind==="deposit"?"\nTXID: "+(r.txid||"—"):""),reply_markup:{inline_keyboard:[[...(r.kind==="deposit"?[{text:"Проверить и одобрить",callback_data:"vtx_approve_"+r.id}]:[{text:"Отметить вывод",callback_data:"vtx_withdraw_"+r.id}]),{text:"Отклонить",callback_data:"vtx_reject_"+r.id}]]}});}
  return;
 }
 if(t==="👥 Пользователи"){
  const total=await pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='user' AND is_deleted=false");
  if(!total.rows[0].total){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователей пока нет."});return;}
  const rows=await pool.query("SELECT id,display_name FROM users WHERE role='user' AND is_deleted=false ORDER BY id DESC LIMIT 10 OFFSET 0");
  const pages=Math.max(1,Math.ceil(total.rows[0].total/10)),keyboard=rows.rows.map(u=>[{text:u.display_name+" · UID "+u.id,callback_data:"vtx_admin_user_"+u.id}]);
  if(pages>1)keyboard.push([{text:"Вперёд ➡️",callback_data:"vtx_users_page_1"}]);
  await telegramCall("sendMessage",{chat_id:chat,text:"👥 Пользователи · страница 1 из "+pages+"\nВсего: "+total.rows[0].total+"\nПоказаны 1–"+rows.rowCount+" из "+total.rows[0].total,reply_markup:{inline_keyboard:keyboard}});return;
 }
 if(t==="🧹 Обнулить балансы"){await telegramCall("sendMessage",{chat_id:chat,text:"Введите UID пользователя. После ввода потребуется подтверждение. Рабочий баланс и страховой депозит станут 0 USDT; резерв не меняется.",reply_markup:{force_reply:true,selective:true}});return;}
  if(t==="💳 Начислить баланс"){await telegramCall("sendMessage",{chat_id:chat,text:"Введите UID или email пользователя:",reply_markup:{force_reply:true,selective:true}});return;}
 if(t==="🧾 Создать ордер"){await telegramCall("sendMessage",{chat_id:chat,text:"Введите сумму в рублях, курс и способ оплаты через пробел.\nПример: 15500 104 СБП\nОрдер появится в общей ленте для всех пользователей.",reply_markup:{force_reply:true,selective:true}});return;}
 if(t==="📈 Оборот"){await telegramCall("sendMessage",{chat_id:chat,text:"Введите UID и оборот за 7, 14 и 30 дней через пробел.\nПример: 125 15000 32000 58000",reply_markup:{force_reply:true,selective:true}});return;}

 if(t==="🗑 Удалить заблокированных"){
  const q=await pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='user' AND is_blocked=true AND is_deleted=false"),n=q.rows[0].total;
  if(!n){await telegramCall("sendMessage",{chat_id:chat,text:"Заблокированных пользователей нет.",reply_markup:telegramAdminKeyboard()});return;}
  await telegramCall("sendMessage",{chat_id:chat,text:"Найдено заблокированных аккаунтов: "+n+". Подтвердить деактивацию? История и финансовые записи сохранятся.",reply_markup:{inline_keyboard:[[{text:"Подтвердить · "+n,callback_data:"vtx_blocked_delete_confirm"},{text:"Отмена",callback_data:"vtx_blocked_delete_cancel"}]]}});return;
 }
 if(t==="ℹ️ Помощь"){await telegramAdminMenu(chat);return;}
 const command=t.split(/\s+/)[0].split("@")[0].toLowerCase();
 if(command==="/start"||command==="/help"||command==="/menu"){
  await telegramAdminMenu(chat);return;
 }
 if(command==="/orderdone"){
  const id=Number(t.split(/\s+/)[1]);if(!Number.isSafeInteger(id)||id<=0){await telegramCall("sendMessage",{chat_id:chat,text:"Формат: /orderdone ID"});return}
  const client=await pool.connect();let result;
  try{await client.query("BEGIN");const q=await client.query("SELECT * FROM public_orders WHERE id=$1 FOR UPDATE",[id]);if(!q.rowCount||q.rows[0].status!=="claimed"||new Date(q.rows[0].expires_at)<new Date()){await client.query("ROLLBACK");await telegramCall("sendMessage",{chat_id:chat,text:"Ордер не найден, время истекло или он уже обработан."});return}
   const o=q.rows[0];const debit=await client.query("UPDATE users SET reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2 AND reserved_balance >= $1 RETURNING id",[o.usdt_amount,o.claimed_by]);if(!debit.rowCount){await client.query("ROLLBACK");await telegramCall("sendMessage",{chat_id:chat,text:"Не удалось списать резерв по ордеру #"+id+". Проверь баланс пользователя вручную."});return}await client.query("UPDATE public_orders SET status='completed',completed_at=now() WHERE id=$1",[id]);for(const days of [7,14,30])await client.query("INSERT INTO user_turnover(user_id,period_days,amount_rub,updated_by) VALUES($1,$2,$3,$1) ON CONFLICT(user_id,period_days) DO UPDATE SET amount_rub=user_turnover.amount_rub+EXCLUDED.amount_rub,updated_by=EXCLUDED.updated_by,updated_at=now()",[o.claimed_by,days,o.amount_rub]);result=o;await client.query("COMMIT");
  }catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
  await telegramCall("sendMessage",{chat_id:chat,text:"✅ Ордер #"+id+" завершён. Списано "+result.usdt_amount+" USDT с рабочего баланса пользователя UID "+result.claimed_by+"."});return;
 }
 if(command==="/ordercancel"){
  const id=Number(t.split(/\s+/)[1]);if(!Number.isSafeInteger(id)||id<=0){await telegramCall("sendMessage",{chat_id:chat,text:"Формат: /ordercancel ID"});return}
  const client=await pool.connect();let cancelled=false;try{await client.query("BEGIN");const q=await client.query("SELECT * FROM public_orders WHERE id=$1 FOR UPDATE",[id]);if(q.rowCount&&["open","claimed"].includes(q.rows[0].status)){const o=q.rows[0];if(o.status==="claimed"&&o.claimed_by)await client.query("UPDATE users SET working_balance=working_balance+$1,reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2",[o.usdt_amount,o.claimed_by]);await client.query("UPDATE public_orders SET status='cancelled' WHERE id=$1",[id]);cancelled=true}await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}await telegramCall("sendMessage",{chat_id:chat,text:cancelled?"Ордер #"+id+" отменён. Резерв пользователя возвращён.":"Ордер не найден или уже обработан."});return;
 }
 if(command==="/stats"){
  const parts=t.split(/\s+/),days=parts[1]?Number(parts[1]):14;
  if(![7,14,30].includes(days)){await telegramCall("sendMessage",{chat_id:chat,text:"Выбери период: /stats 7, /stats 14 или /stats 30"});return}
  await telegramStats(chat,days);return;
 }
 if(command==="/users"){
  const rows=await pool.query("SELECT id,display_name,email,created_at FROM users WHERE role='user' ORDER BY id DESC LIMIT 15");
  if(!rows.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пока нет зарегистрированных пользователей."});return}
  const lines=rows.rows.map((u,n)=>(n+1)+") "+u.display_name+"\nUID: "+u.id+"\nEmail: "+u.email+"\n/give "+u.id+" working 100");
  await telegramCall("sendMessage",{chat_id:chat,text:"👥 Последние пользователи сервис (до 15):\n\n"+lines.join("\n\n")});return;
 }
 if(command==="/user"){
  const parts=t.split(/\s+/),key=parts[1]||"";
  if(parts.length!==2||(!/^\d+$/.test(key)&&! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(key))){await telegramCall("sendMessage",{chat_id:chat,text:"Укажи UID или email.\nПримеры:\n/user 125\n/user user@example.com"});return}
  const x=await pool.query("SELECT id,display_name,email,working_balance,insurance_balance,reserved_balance FROM users WHERE "+(/^\d+$/.test(key)?"id=$1":"lower(email)=lower($1)"),[key]);
  if(!x.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь "+key+" не найден."});return}
  const v=x.rows[0];
  await telegramCall("sendMessage",{chat_id:chat,text:"👤 Пользователь: "+v.display_name+"\nUID: "+v.id+"\nEmail: "+v.email+"\n\nРабочий баланс: "+v.working_balance+" USDT\nСтраховой депозит: "+v.insurance_balance+" USDT\nРезерв: "+v.reserved_balance+" USDT\n\nНачислить по UID или email:\n/give "+v.id+" working 100\n/give "+v.id+" insurance 100",reply_markup:{inline_keyboard:[[{text:"🔒 Заблокировать",callback_data:"vtx_user_block_"+v.id},{text:"🔓 Разблокировать",callback_data:"vtx_user_unblock_"+v.id}]]}});
  return;
 }
 if(command==="/turnover"){
  const m=t.match(/^\/turnover(?:@\w+)?\s+(\d+)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s+([0-9]+(?:[.,][0-9]{1,2})?)$/i);
  if(!m){await telegramCall("sendMessage",{chat_id:chat,text:"Формат:\n/turnover UID сумма_7д сумма_14д сумма_30д\n\nПример:\n/turnover 125 15000 32000 58000\nВсе суммы указываются в рублях."});return}
  const uid=Number(m[1]),values={7:Number(m[2].replace(",",".")),14:Number(m[3].replace(",",".")),30:Number(m[4].replace(",","."))};
  if(Object.values(values).some(x=>!Number.isFinite(x)||x<0||x>1000000000000)){await telegramCall("sendMessage",{chat_id:chat,text:"Суммы должны быть от 0 до 1 000 000 000 000 ₽."});return}
  const u=await pool.query("SELECT id,display_name,email FROM users WHERE id=$1 AND role='user'",[uid]);
  if(!u.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь с UID "+uid+" не найден."});return}
  const client=await pool.connect();try{await client.query("BEGIN");for(const days of [7,14,30])await client.query("INSERT INTO user_turnover(user_id,period_days,amount_rub,updated_by,updated_at) VALUES($1,$2,$3,$4,now()) ON CONFLICT(user_id,period_days) DO UPDATE SET amount_rub=EXCLUDED.amount_rub,updated_by=EXCLUDED.updated_by,updated_at=now()",[uid,days,values[days],null]);await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
  await telegramCall("sendMessage",{chat_id:chat,text:"✅ Оборот обновлён для пользователя "+u.rows[0].display_name+"\nUID: "+uid+"\n\n7 дней: "+values[7].toLocaleString("ru-RU")+" ₽\n14 дней: "+values[14].toLocaleString("ru-RU")+" ₽\n30 дней: "+values[30].toLocaleString("ru-RU")+" ₽\n\nГрафик и суммы обновятся в его личном кабинете."});return;
 }
 if(command==="/give"){
  const g=t.match(/^\/give(?:@\w+)?\s+(\d+|[^\s@]+@[^\s@]+\.[^\s@]+)\s+(рабочий|страховой|working|insurance)\s+([0-9]+(?:[.,][0-9]{1,2})?)(?:\s+([\s\S]+))?$/i);
  if(!g){await telegramCall("sendMessage",{chat_id:chat,text:"Неверный формат команды.\n\nРабочий баланс:\n/give 125 рабочий 100\n\nСтраховой депозит:\n/give 125 страховой 100\n\nМожно указать UID или email:\n/give user@example.com рабочий 100"});return}
  const amount=Number(g[3].replace(",",".")),key=g[1],rawAccount=g[2].toLowerCase(),account=(rawAccount==="страховой"||rawAccount==="insurance")?"insurance":"working";
  if(!Number.isFinite(amount)||amount<=0||amount>100000000){await telegramCall("sendMessage",{chat_id:chat,text:"Сумма должна быть больше 0 и не более 100 000 000 USDT."});return}
  const found=await pool.query("SELECT id,email FROM users WHERE "+(/^\d+$/.test(key)?"id=$1":"lower(email)=lower($1)"),[key]);
  if(!found.rowCount){await telegramCall("sendMessage",{chat_id:chat,text:"Пользователь "+key+" не найден. Проверь UID или email командой /users или /user email@example.com."});return}
  await telegramCreditBalance(chat,found.rows[0].id,account,amount,g[4]||"");return;
 }
 if(t.startsWith("/")){await telegramCall("sendMessage",{chat_id:chat,text:"Не знаю такую команду.\n\n"+telegramAdminHelp()});return}
 if(update.message.reply_to_message){
  const promptText=String(update.message.reply_to_message.text||"");
  const payout=promptText.match(/вывода #(\d+)/i);
  if(payout){
   const txid=t.trim(),id=payout[1];
   if(!/^[a-fA-F0-9]{64}$/.test(txid)){await telegramCall("sendMessage",{chat_id:chat,text:"TXID должен состоять из 64 шестнадцатеричных символов. Отправь корректный TXID ответом на сообщение."});return}
   const client=await pool.connect();let result;
   try{await client.query("BEGIN");const r=await client.query("SELECT * FROM demo_requests WHERE id=$1 AND kind='withdraw' AND status='pending' FOR UPDATE",[id]);if(r.rowCount){if(r.rows[0].balance_reserved)await client.query("UPDATE users SET reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2",[r.rows[0].amount,r.rows[0].user_id]);result=await client.query("UPDATE demo_requests SET status='completed',txid=$1,admin_note='Вывод отмечен выполненным через Telegram',reviewed_at=now(),balance_reserved=false WHERE id=$2 AND status='pending' RETURNING id",[txid,id])}await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
   if(result?.rowCount){const user=await pool.query("SELECT user_id FROM demo_requests WHERE id=$1",[id]);if(user.rowCount){try{await notifyTelegramUser(user.rows[0].user_id,"✅ Вывод #"+id+" выполнен. TXID транзакции: "+txid)}catch(e){console.error("Withdrawal completion notification failed:",e.message)}}}
   await telegramCall("sendMessage",{chat_id:chat,text:result?.rowCount?"✅ Вывод #"+id+" отмечен выполненным. TXID сохранён.":"Заявка уже обработана или не найдена."});return;
  }
  const prompt=promptText.match(/заявки #(\d+)/i);
  if(prompt){
   const id=prompt[1],note=t.slice(0,500),client=await pool.connect();let result;
   try{await client.query("BEGIN");const r=await client.query("SELECT * FROM demo_requests WHERE id=$1 AND status='pending' FOR UPDATE",[id]);if(r.rowCount){if(r.rows[0].kind==="withdraw"&&r.rows[0].balance_reserved)await client.query("UPDATE users SET working_balance=working_balance+$1,reserved_balance=GREATEST(0,reserved_balance-$1) WHERE id=$2",[r.rows[0].amount,r.rows[0].user_id]);result=await client.query("UPDATE demo_requests SET status='rejected',admin_note=$1,reviewed_at=now(),balance_reserved=false WHERE id=$2 AND status='pending' RETURNING id",[note,id])}await client.query("COMMIT")}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
   if(result?.rowCount){const user=await pool.query("SELECT user_id,kind FROM demo_requests WHERE id=$1",[id]);if(user.rowCount){try{await notifyTelegramUser(user.rows[0].user_id,"❌ Заявка #"+id+" отклонена. Причина: "+note+(user.rows[0].kind==="withdraw"?" Сумма возвращена на рабочий баланс.":""))}catch(e){console.error("Rejected request notification failed:",e.message)}}}
   await telegramCall("sendMessage",{chat_id:chat,text:result?.rowCount?"Заявка #"+id+" отклонена. Причина сохранена; резерв возвращён, если это был вывод.":"Заявка уже обработана или не найдена."});return;
  }
 }
}
async function handleTelegramConfirm(update){const q=update.callback_query;if(!q)return false;const adminId=String(process.env.ADMIN_TELEGRAM_ID_2||"");if(String(q.from?.id||"")!==adminId)return false;const m=String(q.data||"").match(/^vtx_(confirm|cancel)_(\d+)$/);if(!m)return false;const id=m[2];if(m[1]==="cancel"){await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Отменено"});return true}
 const client=await pool.connect();let confirmedUserId,confirmedPurpose,confirmedAmount;try{await client.query("BEGIN");const found=await client.query("SELECT * FROM demo_requests WHERE id=$1 FOR UPDATE",[id]);if(!found.rowCount||found.rows[0].status!=="pending"){await client.query("ROLLBACK");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Заявка уже обработана",show_alert:true});return true}const r=found.rows[0];if(r.kind!=="deposit"||!/^[a-fA-F0-9]{64}$/.test(r.txid||"")){await client.query("ROLLBACK");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Некорректная заявка",show_alert:true});return true}const col=r.purpose==="insurance"?"insurance_balance":"working_balance";await client.query("UPDATE users SET "+col+"="+col+"+$1 WHERE id=$2",[r.amount,r.user_id]);await client.query("UPDATE demo_requests SET status='approved',admin_note='TXID проверен администратором в TRONSCAN',reviewed_at=now() WHERE id=$1",[id]);confirmedUserId=r.user_id;confirmedPurpose=r.purpose;confirmedAmount=r.amount;await client.query("COMMIT");await telegramCall("answerCallbackQuery",{callback_query_id:q.id,text:"Зачислено"});await telegramCall("sendMessage",{chat_id:q.message.chat.id,text:"✅ Заявка #"+id+" одобрена. Баланс пользователя обновлён."});try{await notifyTelegramUser(confirmedUserId,"✅ Пополнение #"+id+" одобрено. На ваш "+(confirmedPurpose==="insurance"?"страховой депозит":"рабочий баланс")+" зачислено "+Number(confirmedAmount).toLocaleString("ru-RU")+" USDT.")}catch(e){console.error("Approved deposit notification failed:",e.message);await telegramCall("sendMessage",{chat_id:q.message.chat.id,text:"⚠️ Личное уведомление пользователю не доставлено: "+e.message})}}catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}return true}
app.post("/telegram/webhook",async(req,res)=>{if(req.get("x-telegram-bot-api-secret-token")!==telegramSecret())return res.sendStatus(403);res.sendStatus(200);try{if(req.body?.callback_query&&await handleTelegramConfirm(req.body))return;await handleTelegramUpdate(req.body||{})}catch(e){console.error("Telegram update error:",e.message)}});
async function setupTelegramWebhook(){if(!process.env.TELEGRAM_BOT_TOKEN_2||!process.env.ADMIN_TELEGRAM_ID_2)return;const url="https://nexo-pay-api.onrender.com/telegram/webhook";try{const webhookInfo=await telegramCall("getWebhookInfo",{});if(String(webhookInfo.url||"")!==url){await telegramCall("setWebhook",{url,secret_token:telegramSecret(),allowed_updates:["message","callback_query"],drop_pending_updates:false});console.log("Telegram webhook URL updated")}else{console.log("Telegram webhook already points to the active API; setup call skipped")}await telegramCall("setChatMenuButton",{menu_button:{type:"web_app",text:"Открыть",web_app:{url:MINI_APP_URL}}});await telegramCall("setMyName",{name:"SOLANKS PAY"});await telegramCall("setMyDescription",{description:"Платформа для управления балансом, пополнения, вывода средств и поддержки пользователей."});await telegramCall("setMyShortDescription",{short_description:"Управление балансом, пополнение и вывод средств."});await telegramCall("setMyCommands",{scope:{type:"default"},commands:[{command:"start",description:"Запустить бота"},{command:"profile",description:"Открыть профиль"},{command:"app",description:"Открыть приложение"}]});await telegramCall("setMyCommands",{scope:{type:"chat",chat_id:Number(process.env.ADMIN_TELEGRAM_ID_2)},commands:[{command:"start",description:"Панель администратора"},{command:"stats",description:"Статистика за 7/14/30 дней"},{command:"users",description:"Последние зарегистрированные пользователи"},{command:"user",description:"Найти пользователя по UID или email"},{command:"give",description:"Начислить баланс"},{command:"orderdone",description:"Подтвердить оплату ордера"}, {command:"ordercancel",description:"Отменить ордер"},{command:"turnover",description:"Установить оборот в рублях"},{command:"help",description:"Команды администратора"}]});if(process.env.TELEGRAM_AVATAR_BASE64){try{const identity=await telegramCall("getMe",{});console.log("Telegram token identity: @"+String(identity.username||"unknown"));if(true){const avatar=Buffer.from(process.env.TELEGRAM_AVATAR_BASE64,"base64");const form=new FormData();form.append("photo",JSON.stringify({type:"static",photo:"attach://avatar"}));form.append("avatar",new Blob([avatar],{type:"image/jpeg"}),"vantex-avatar.jpg");const response=await fetch("https://api.telegram.org/bot"+process.env.TELEGRAM_BOT_TOKEN_2+"/setMyProfilePhoto",{method:"POST",body:form});const result=await response.json();if(!response.ok||!result.ok)throw new Error(result.description||String(response.status));console.log("Telegram bot profile photo updated successfully")}}catch(photoError){console.error("Telegram profile photo update failed; webhook setup continues:",photoError.message)}};console.log("Telegram webhook and admin commands configured")}catch(e){console.error("Telegram webhook setup failed:",e.message)}}
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Внутренняя ошибка сервера"})});

async function disableLegacyTelegramBot(){
 const token=process.env.TELEGRAM_BOT_TOKEN;
 if(!token){console.log("Legacy Telegram bot token not configured; skip legacy shutdown");return}
 const call=async(method,payload={})=>{
  const response=await fetch("https://api.telegram.org/bot"+token+"/"+method,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(payload)});
  const data=await response.json();
  if(!data.ok)throw new Error(data.description||("Telegram "+method+" failed"));
  return data.result;
 };
 try{
  const identity=await call("getMe");
  const username=String(identity.username||"").toLowerCase();
  if(username!=="vantexpaybot"){console.log("Legacy shutdown skipped: configured legacy token belongs to @"+(username||"unknown bot"));return}
  await call("deleteWebhook",{drop_pending_updates:true});
  await call("setChatMenuButton",{menu_button:{type:"default"}});
  await call("setMyCommands",{commands:[]});
  await call("setMyDescription",{description:""});
  await call("setMyShortDescription",{short_description:""});
  console.log("Legacy Telegram bot @vantexpaybot disabled: webhook removed, mini-app menu reset, commands and descriptions cleared");
 }catch(error){console.error("Legacy Telegram bot shutdown failed:",error.message)}
}
migrate().then(()=>{app.listen(PORT,"0.0.0.0",()=>{console.log("сервис API listening on "+PORT);disableLegacyTelegramBot();setupTelegramWebhook()})}).catch(e=>{console.error("Database migration failed",e);process.exit(1)});