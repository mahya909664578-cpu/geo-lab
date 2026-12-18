import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import Database from "better-sqlite3";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 3000);
const TEACHER_PIN = process.env.TEACHER_PIN;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data", "geo-lab.sqlite");
if (!TEACHER_PIN || TEACHER_PIN.length < 4) {
  console.error("Set TEACHER_PIN (at least 4 characters) in the environment.");
  process.exit(1);
}
const fs = await import("node:fs");
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS students (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 first TEXT NOT NULL,
 last TEXT NOT NULL,
 class_no TEXT NOT NULL CHECK(class_no IN ('۹۰۱','۹۰۲','۹۰۳')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(first,last,class_no)
);
CREATE TABLE IF NOT EXISTS completions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
 topic TEXT NOT NULL CHECK(topic IN ('tectonic','ocean')),
 game_index INTEGER NOT NULL CHECK(game_index BETWEEN 0 AND 3),
 completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(student_id,topic,game_index)
);
`);
const findStudent = db.prepare("SELECT * FROM students WHERE first=? AND last=? AND class_no=?");
const insertStudent = db.prepare("INSERT OR IGNORE INTO students(first,last,class_no) VALUES(?,?,?)");
const listCompletions = db.prepare("SELECT topic, game_index FROM completions WHERE student_id=?");
const insertCompletion = db.prepare("INSERT OR IGNORE INTO completions(student_id,topic,game_index) VALUES(?,?,?)");

const teacherSessions = new Map();
const studentSessions = new Map();
const cookieName = "geo_teacher_session";
function safeEqual(a,b) {
 const aa=Buffer.from(String(a)); const bb=Buffer.from(String(b));
 return aa.length===bb.length && crypto.timingSafeEqual(aa,bb);
}
function getCookie(req,name) {
 const raw=req.headers.cookie||"";
 for (const part of raw.split(";")) {
  const [k,...v]=part.trim().split("=");
  if(k===name) return decodeURIComponent(v.join("="));
 }
 return null;
}
function requireTeacher(req,res,next) {
 const token=getCookie(req,cookieName);
 const expiry=token && teacherSessions.get(token);
 if(!token || !expiry || expiry<Date.now()) {
  if(token) teacherSessions.delete(token);
  return res.status(401).json({error:"نشست معلم منقضی شده است؛ دوباره وارد شوید."});
 }
 next();
}
function requireStudent(req,res,next) {
 const token=req.get("x-student-token");
 const session=token && studentSessions.get(token);
 if(!session || session.expiry<Date.now()) {
  if(token) studentSessions.delete(token);
  return res.status(401).json({error:"نشست دانش‌آموز منقضی شده است؛ دوباره نام و کلاس را وارد کنید."});
 }
 req.studentId=session.studentId;
 next();
}
const loginLimiter=rateLimit({windowMs:15*60*1000,max:30,standardHeaders:true,legacyHeaders:false,message:{error:"تعداد تلاش‌ها زیاد است. کمی بعد دوباره امتحان کنید."}});

app.post("/api/student/login",loginLimiter,(req,res)=>{
 const first=String(req.body?.first||"").trim().slice(0,60);
 const last=String(req.body?.last||"").trim().slice(0,60);
 const cls=String(req.body?.cls||"").trim();
 if(!first || !last || !["۹۰۱","۹۰۲","۹۰۳"].includes(cls))
  return res.status(400).json({error:"نام، نام خانوادگی و کلاس معتبر (۹۰۱، ۹۰۲ یا ۹۰۳) لازم است."});
 insertStudent.run(first,last,cls);
 const student=findStudent.get(first,last,cls);
 const token=crypto.randomBytes(32).toString("hex");
 studentSessions.set(token,{studentId:student.id,expiry:Date.now()+12*60*60*1000});
 const completed={};
 for(const row of listCompletions.all(student.id)) completed[`${row.topic}-${row.game_index}`]=true;
 res.json({studentId:student.id,studentToken:token,completed});
});

app.post("/api/progress/complete",requireStudent,(req,res)=>{
 const topic=String(req.body?.topic||"");
 const gameIndex=Number(req.body?.gameIndex);
 if(!["tectonic","ocean"].includes(topic) || !Number.isInteger(gameIndex) || gameIndex<0 || gameIndex>3)
  return res.status(400).json({error:"شناسه بازی معتبر نیست."});
 insertCompletion.run(req.studentId,topic,gameIndex);
 const completed={};
 for(const row of listCompletions.all(req.studentId)) completed[`${row.topic}-${row.game_index}`]=true;
 res.json({completed,starCount:Object.keys(completed).length});
});

app.post("/api/teacher/login",loginLimiter,(req,res)=>{
 const pin=String(req.body?.pin||"");
 if(!safeEqual(pin,TEACHER_PIN)) return res.status(401).json({error:"رمز معلم نادرست است."});
 const token=crypto.randomBytes(32).toString("hex");
 teacherSessions.set(token,Date.now()+8*60*60*1000);
 const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
 res.setHeader("Set-Cookie",`${cookieName}=${encodeURIComponent(token)}; HttpOnly${secure}; SameSite=Strict; Path=/; Max-Age=28800`);
 res.json({ok:true});
});
app.post("/api/teacher/logout",requireTeacher,(req,res)=>{
 const token=getCookie(req,cookieName); teacherSessions.delete(token);
 const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
 res.setHeader("Set-Cookie",`${cookieName}=; HttpOnly${secure}; SameSite=Strict; Path=/; Max-Age=0`);
 res.json({ok:true});
});
app.get("/api/teacher/students",requireTeacher,(req,res)=>{
 const rows=db.prepare(`
 SELECT s.id,s.first,s.last,s.class_no AS cls,COUNT(c.id) AS starCount
 FROM students s JOIN completions c ON c.student_id=s.id
 GROUP BY s.id ORDER BY s.class_no,s.last,s.first
 `).all();
 res.json({students:rows.map(x=>({...x,starCount:Number(x.starCount)}))});
});

app.get("/api/health",(req,res)=>res.json({ok:true,service:"geo-lab"}));
app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Geo Lab server listening on port ${PORT}`));
