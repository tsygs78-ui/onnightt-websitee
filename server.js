require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

const required = ["SESSION_SECRET", "BANK_ENCRYPTION_KEY", "ADMIN_EMAIL", "ADMIN_PASSWORD"];
for (const k of required) if (!process.env[k]) { console.error(`Missing environment variable: ${k}`); process.exit(1); }
if (!/^[a-fA-F0-9]{64}$/.test(process.env.BANK_ENCRYPTION_KEY)) { console.error("BANK_ENCRYPTION_KEY must be exactly 64 hexadecimal characters."); process.exit(1); }
if (process.env.NODE_ENV === "production" && process.env.SESSION_SECRET.length < 32) { console.error("SESSION_SECRET must be at least 32 characters in production."); process.exit(1); }

const app = express();
const dbPath = process.env.DB_PATH || path.join(__dirname, "data.sqlite");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', balance INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS banks (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 bank_name TEXT NOT NULL, owner_name TEXT NOT NULL, account_enc TEXT NOT NULL,
 last4 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS transactions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 type TEXT NOT NULL CHECK(type IN ('deposit','withdrawal')), amount INTEGER NOT NULL CHECK(amount > 0),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','paid')),
 bank_id INTEGER REFERENCES banks(id), note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT, reviewed_by INTEGER REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER, action TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const cryptoKey = Buffer.from(process.env.BANK_ENCRYPTION_KEY, "hex");
function encrypt(text) {
 const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv("aes-256-gcm", cryptoKey, iv);
 const encrypted = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
 return [iv.toString("hex"), cipher.getAuthTag().toString("hex"), encrypted.toString("hex")].join(":");
}
function decrypt(payload) {
 const [iv, tag, data] = payload.split(":");
 const decipher = crypto.createDecipheriv("aes-256-gcm", cryptoKey, Buffer.from(iv,"hex"));
 decipher.setAuthTag(Buffer.from(tag,"hex"));
 return Buffer.concat([decipher.update(Buffer.from(data,"hex")),decipher.final()]).toString("utf8");
}
const bcrypt = require("crypto"); // Password hashes use scrypt built into Node.
function hashPassword(password) { const salt=crypto.randomBytes(16).toString("hex"); const hash=crypto.scryptSync(password,salt,64).toString("hex"); return `${salt}:${hash}`; }
function verifyPassword(password, stored) { const [salt,hex]=stored.split(":"); const actual=crypto.scryptSync(password,salt,64); return crypto.timingSafeEqual(actual,Buffer.from(hex,"hex")); }
const adminEmail=process.env.ADMIN_EMAIL.toLowerCase();
const existing=db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
if (!existing) db.prepare("INSERT INTO users(email,name,password_hash,role) VALUES(?,?,?,'admin')").run(adminEmail,"Administrator",hashPassword(process.env.ADMIN_PASSWORD));

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({contentSecurityPolicy:{directives:{
 defaultSrc:["'self'"], styleSrc:["'self'","'unsafe-inline'","https://fonts.googleapis.com"],
 fontSrc:["'self'","https://fonts.gstatic.com","data:"], scriptSrc:["'self'"], imgSrc:["'self'","data:"],
 connectSrc:["'self'"], objectSrc:["'none'"], frameAncestors:["'none'"], upgradeInsecureRequests: process.env.NODE_ENV==="production"?[]:null
}}}));
app.use(express.json({limit:"20kb"}));
app.use(session({
 store:new SQLiteStore({db:"sessions.sqlite",dir:path.dirname(dbPath)}),
 secret:process.env.SESSION_SECRET, resave:false, saveUninitialized:false,
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:1000*60*60*8}
}));
const authLimit=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false});
function csrf(req,res,next) {
 if (req.method==="GET" || req.method==="HEAD") return next();
 const token=req.get("x-csrf-token");
 if (!req.session.csrf || token!==req.session.csrf) return res.status(403).json({error:"Phiên bảo mật hết hạn. Vui lòng tải lại trang."});
 next();
}
app.use("/api",csrf);
function userRequired(req,res,next){if(!req.session.user)return res.status(401).json({error:"Vui lòng đăng nhập."});next();}
function adminRequired(req,res,next){if(!req.session.user||req.session.user.role!=="admin")return res.status(403).json({error:"Bạn không có quyền quản trị."});next();}
function audit(adminId,action){db.prepare("INSERT INTO audit_logs(admin_id,action) VALUES(?,?)").run(adminId,action);}
const publicUser=u=>({id:u.id,email:u.email,name:u.name,role:u.role,balance:u.balance,status:u.status});
app.get("/api/csrf",(req,res)=>{req.session.csrf ||= crypto.randomBytes(32).toString("hex");res.json({token:req.session.csrf});});
app.post("/api/register",authLimit,(req,res)=>{
 const {email,name,password}=req.body||{};
 if(typeof email!=="string"||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||typeof name!=="string"||name.trim().length<2||name.length>80||typeof password!=="string"||password.length<10||password.length>128)
 return res.status(400).json({error:"Nhập email hợp lệ, tên từ 2 ký tự và mật khẩu ít nhất 10 ký tự."});
 try{const info=db.prepare("INSERT INTO users(email,name,password_hash) VALUES(?,?,?)").run(email.toLowerCase(),name.trim(),hashPassword(password));
 const created=db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Không thể tạo phiên đăng nhập."});req.session.csrf=crypto.randomBytes(32).toString("hex");req.session.user=publicUser(created);res.json({user:req.session.user,csrf:req.session.csrf});});}
 catch(e){res.status(409).json({error:"Email đã được sử dụng."});}
});
app.post("/api/login",authLimit,(req,res)=>{
 const {email,password}=req.body||{};const u=db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").toLowerCase());
 if(!u||!verifyPassword(String(password||""),u.password_hash)||u.status!=="active")return res.status(401).json({error:"Email hoặc mật khẩu không đúng, hoặc tài khoản đã bị khóa."});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Không thể tạo phiên đăng nhập."});req.session.csrf=crypto.randomBytes(32).toString("hex");req.session.user=publicUser(u);res.json({user:req.session.user,csrf:req.session.csrf});});
});
app.post("/api/logout",userRequired,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",userRequired,(req,res)=>{const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.user.id);res.json({user:publicUser(u),csrf:req.session.csrf});});
app.get("/api/banks",userRequired,(req,res)=>res.json(db.prepare("SELECT id,bank_name,owner_name,last4,created_at FROM banks WHERE user_id=? ORDER BY id DESC").all(req.session.user.id)));
app.post("/api/banks",userRequired,(req,res)=>{
 const {bankName,ownerName,accountNumber}=req.body||{};
 if(![bankName,ownerName,accountNumber].every(x=>typeof x==="string")||bankName.length>80||ownerName.trim().length<2||ownerName.length>100||!/^[0-9]{6,20}$/.test(accountNumber))return res.status(400).json({error:"Thông tin ngân hàng không hợp lệ."});
 const info=db.prepare("INSERT INTO banks(user_id,bank_name,owner_name,account_enc,last4) VALUES(?,?,?,?,?)").run(req.session.user.id,bankName.trim(),ownerName.trim(),encrypt(accountNumber),accountNumber.slice(-4));
 res.json({id:info.lastInsertRowid,ok:true});
});
app.delete("/api/banks/:id",userRequired,(req,res)=>{const r=db.prepare("DELETE FROM banks WHERE id=? AND user_id=?").run(Number(req.params.id),req.session.user.id);if(!r.changes)return res.status(404).json({error:"Không tìm thấy tài khoản."});res.json({ok:true});});
app.get("/api/transactions",userRequired,(req,res)=>res.json(db.prepare("SELECT id,type,amount,status,note,created_at,reviewed_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 100").all(req.session.user.id)));
app.post("/api/transactions/deposit",userRequired,(req,res)=>{
 const amount=Number(req.body?.amount);if(!Number.isSafeInteger(amount)||amount<10000||amount>100000000)return res.status(400).json({error:"Số tiền nạp từ 10.000đ đến 100.000.000đ."});
 const r=db.prepare("INSERT INTO transactions(user_id,type,amount) VALUES(?,'deposit',?)").run(req.session.user.id,amount);res.json({id:r.lastInsertRowid,ok:true});
});
app.post("/api/transactions/withdraw",userRequired,(req,res)=>{
 const amount=Number(req.body?.amount),bankId=Number(req.body?.bankId);
 if(!Number.isSafeInteger(amount)||amount<10000||amount>100000000)return res.status(400).json({error:"Số tiền rút từ 10.000đ đến 100.000.000đ."});
 const bank=db.prepare("SELECT id FROM banks WHERE id=? AND user_id=?").get(bankId,req.session.user.id);if(!bank)return res.status(400).json({error:"Hãy chọn tài khoản ngân hàng đã liên kết."});
 const tx=db.transaction(()=>{const u=db.prepare("SELECT balance FROM users WHERE id=?").get(req.session.user.id);if(u.balance<amount)throw new Error("Số dư khả dụng không đủ.");db.prepare("UPDATE users SET balance=balance-? WHERE id=?").run(amount,req.session.user.id);return db.prepare("INSERT INTO transactions(user_id,type,amount,bank_id) VALUES(?,'withdrawal',?,?)").run(req.session.user.id,amount,bankId).lastInsertRowid;});
 try{res.json({id:tx(),ok:true});}catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/admin/summary",adminRequired,(req,res)=>res.json({
 users:db.prepare("SELECT COUNT(*) n FROM users WHERE role='user'").get().n,
 pending:db.prepare("SELECT COUNT(*) n FROM transactions WHERE status='pending'").get().n,
 approved:db.prepare("SELECT COUNT(*) n FROM transactions WHERE status IN ('approved','paid')").get().n,
 transactions:db.prepare("SELECT COUNT(*) n FROM transactions").get().n
}));
app.get("/api/admin/transactions",adminRequired,(req,res)=>res.json(db.prepare(`SELECT t.id,t.type,t.amount,t.status,t.created_at,t.note,u.email,u.name,b.bank_name,b.owner_name,b.last4
 FROM transactions t JOIN users u ON u.id=t.user_id LEFT JOIN banks b ON b.id=t.bank_id ORDER BY t.id DESC LIMIT 300`).all()));
app.post("/api/admin/transactions/:id/review",adminRequired,(req,res)=>{
 const action=req.body?.action;if(!["approve","reject","paid"].includes(action))return res.status(400).json({error:"Thao tác không hợp lệ."});
 const id=Number(req.params.id);
 try{
 const result=db.transaction(()=>{
  const t=db.prepare("SELECT * FROM transactions WHERE id=?").get(id);if(!t)throw new Error("Không tìm thấy yêu cầu.");if(t.status!=="pending"&&!(t.type==="withdrawal"&&t.status==="approved"&&action==="paid"))throw new Error("Yêu cầu đã được xử lý.");
  if(action==="reject"){
   if(t.type==="withdrawal")db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(t.amount,t.user_id);
   db.prepare("UPDATE transactions SET status='rejected',reviewed_at=CURRENT_TIMESTAMP,reviewed_by=? WHERE id=?").run(req.session.user.id,id);
  }else if(action==="approve"){
   if(t.type==="deposit")db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(t.amount,t.user_id);
   db.prepare("UPDATE transactions SET status='approved',reviewed_at=CURRENT_TIMESTAMP,reviewed_by=? WHERE id=?").run(req.session.user.id,id);
  }else{
   if(t.type!=="withdrawal"||t.status!=="approved")throw new Error("Chỉ đánh dấu đã chuyển cho yêu cầu rút đã duyệt.");
   db.prepare("UPDATE transactions SET status='paid',reviewed_at=CURRENT_TIMESTAMP,reviewed_by=? WHERE id=?").run(req.session.user.id,id);
  }
 });result();audit(req.session.user.id,`${action} transaction #${id}`);res.json({ok:true});
 }catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/admin/users",adminRequired,(req,res)=>res.json(db.prepare("SELECT id,email,name,balance,status,created_at FROM users WHERE role='user' ORDER BY id DESC LIMIT 300").all()));
app.post("/api/admin/users/:id/status",adminRequired,(req,res)=>{const status=req.body?.status;if(!["active","blocked"].includes(status))return res.status(400).json({error:"Trạng thái không hợp lệ."});const r=db.prepare("UPDATE users SET status=? WHERE id=? AND role='user'").run(status,Number(req.params.id));if(!r.changes)return res.status(404).json({error:"Không tìm thấy thành viên."});audit(req.session.user.id,`${status} user #${req.params.id}`);res.json({ok:true});});
app.get("/api/admin/audit",adminRequired,(req,res)=>res.json(db.prepare("SELECT a.id,a.action,a.created_at,u.email FROM audit_logs a LEFT JOIN users u ON u.id=a.admin_id ORDER BY a.id DESC LIMIT 100").all()));
app.use(express.static(path.join(__dirname,"public"),{extensions:["html"]}));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=Number(process.env.PORT||3000);
app.listen(port,"0.0.0.0",()=>console.log(`ONNIGHTT listening on ${port}`));
