import os, re, sqlite3, secrets, hashlib, uuid, time
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DOMAIN = os.getenv("UNI_DOMAIN", "imsciences.edu.pk")
ADMINS = [e.strip() for e in os.getenv("ADMIN_EMAILS", "").lower().split(",") if e.strip()]
BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.getenv("DB_PATH", os.path.join(BASE, "lostfound.db"))
UPLOADS = os.path.join(BASE, "uploads")
os.makedirs(UPLOADS, exist_ok=True)

def q(sql, *a):
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row
    try:
        with con:
            cur = con.execute(sql, a)
            return [dict(r) for r in cur.fetchall()] if cur.description else cur.lastrowid
    finally:
        con.close()

hits = {}
def limit(key, n=10, window=600):  # simple in-memory brute-force protection
    now = time.time(); h = [t for t in hits.get(key, []) if now - t < window]
    if len(h) >= n: fail("Too many attempts. Try again in a few minutes", 429)
    hits[key] = h + [now]

for s in [
 "users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,name TEXT,pw TEXT,code TEXT,tries INT DEFAULT 0,verified INT DEFAULT 0,token TEXT)",
 "reports(id INTEGER PRIMARY KEY,user_id INT,kind TEXT,title TEXT,description TEXT,category TEXT,location TEXT,date TEXT,photo TEXT,status TEXT DEFAULT 'open',hidden INT DEFAULT 0)",
 "messages(id INTEGER PRIMARY KEY,report_id INT,sender INT,receiver INT,body TEXT,at REAL)",
 "notes(id INTEGER PRIMARY KEY,user_id INT,text TEXT,report_id INT,peer_id INT,at REAL)",
 "history(id INTEGER PRIMARY KEY,report_id INT,user_id INT,status TEXT,note TEXT,at REAL)"]:
    q("CREATE TABLE IF NOT EXISTS " + s)

app = FastAPI(title="Campus Lost & Found")
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
for s in ["likes(report_id INT,user_id INT,UNIQUE(report_id,user_id))",
          "comments(id INTEGER PRIMARY KEY,report_id INT,user_id INT,body TEXT)"]:
    q("CREATE TABLE IF NOT EXISTS " + s)
for alter in ["ALTER TABLE reports ADD COLUMN created REAL DEFAULT 0", "ALTER TABLE users ADD COLUMN token_at REAL DEFAULT 0"]:
    try: q(alter)
    except sqlite3.OperationalError: pass
app.mount("/uploads", StaticFiles(directory=UPLOADS), name="uploads")

def fail(msg, code=400): raise HTTPException(code, msg)
def hashpw(p, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(p.encode(), salt=salt.encode(), n=2**14, r=8, p=1).hex()

def me(authorization: str = Header("")):
    raw = authorization.removeprefix("Bearer ")
    u = q("SELECT * FROM users WHERE token=? AND token_at>?", hashlib.sha256(raw.encode()).hexdigest(), time.time() - 30 * 86400) if raw else []
    if not u: fail("Please sign in", 401)
    return {**u[0], "admin": u[0]["email"] in ADMINS}

class Register(BaseModel):
    email: str = Field(max_length=120); name: str = Field(min_length=2, max_length=80); password: str = Field(min_length=8, max_length=128)
class Verify(BaseModel): email: str; code: str
class Login(BaseModel): email: str = Field(max_length=120); password: str = Field(max_length=128)

@app.post("/register")
def register(b: Register):
    email = b.email.strip().lower()
    limit("reg:" + email, 5)
    if not re.fullmatch(r"[^@\s]+@" + re.escape(DOMAIN), email): fail(f"Use your @{DOMAIN} email")
    if q("SELECT 1 FROM users WHERE email=? AND verified=1", email): fail("Account already exists")
    code = f"{secrets.randbelow(10**6):06}"
    q("INSERT OR REPLACE INTO users(email,name,pw,code) VALUES(?,?,?,?)", email, b.name, hashpw(b.password), code)
    print(f"VERIFICATION CODE for {email}: {code}", flush=True)  # replace with email sending
    return {"ok": True}

@app.post("/verify")
def verify(b: Verify):
    email = b.email.strip().lower()
    limit("verify:" + email)
    q("UPDATE users SET tries=tries+1 WHERE email=?", email)
    if not q("SELECT 1 FROM users WHERE email=? AND code=? AND tries<=5", email, b.code):
        fail("Wrong code. After 5 tries, register again")
    q("UPDATE users SET verified=1,code=NULL WHERE email=?", email)
    return {"ok": True}

@app.post("/login")
def login(b: Login):
    limit("login:" + b.email.strip().lower())
    u = q("SELECT * FROM users WHERE email=? AND verified=1", b.email.strip().lower())
    if not u or not secrets.compare_digest(u[0]["pw"], hashpw(b.password, u[0]["pw"].split("$")[0])):
        fail("Wrong email or password, or email not verified", 401)
    token = secrets.token_urlsafe(32)
    q("UPDATE users SET token=?,token_at=? WHERE id=?", hashlib.sha256(token.encode()).hexdigest(), time.time(), u[0]["id"])
    return {"token": token, "id": u[0]["id"], "admin": u[0]["email"] in ADMINS}

class Report(BaseModel):
    kind: str = Field(pattern="^(lost|found)$")
    title: str = Field(min_length=3, max_length=100); description: str = Field(min_length=5, max_length=2000)
    category: str = Field(pattern="^(ID Card|Wallet|Keys|Book|Electronics|Bags|Other)$"); location: str = Field(min_length=2, max_length=100)
    date: str = Field(pattern=r"^\d{4}-\d\d-\d\d$"); photo: str = Field("", pattern=r"^(/uploads/[0-9a-f]{32}\.(jpg|png))?$")

def words(r): return {w for w in re.findall(r"\w{3,}", (r["title"] + " " + r["description"]).lower())} - {"the","and","with","lost","found","near"}
def score(a, b):
    common = len(words(a) & words(b))
    days = abs((time.mktime(time.strptime(a["date"], "%Y-%m-%d")) - time.mktime(time.strptime(b["date"], "%Y-%m-%d"))) / 86400)
    s = min(common * 15, 45) + 25 * (a["category"] == b["category"]) + 20 * (a["location"].lower() == b["location"].lower()) + 10 * (days <= 7)
    return s if common else 0
def matches(r):
    other = "found" if r["kind"] == "lost" else "lost"
    rows = q("SELECT * FROM reports WHERE kind=? AND status='open' AND hidden=0 AND user_id!=?", other, r["user_id"])
    return sorted([{**x, "score": score(r, x)} for x in rows if score(r, x) >= 40], key=lambda x: -x["score"])
def notify(user, text, report, peer=None):
    q("INSERT INTO notes(user_id,text,report_id,peer_id,at) VALUES(?,?,?,?,?)", user, text, report, peer, time.time())
def enrich(rows, u):  # 4 queries total instead of 4 per post
    if not rows: return rows
    ids = [r["id"] for r in rows]; m = ",".join("?" * len(ids)); users = list({r["user_id"] for r in rows})
    names = {x["id"]: x["name"] for x in q(f"SELECT id,name FROM users WHERE id IN ({','.join('?' * len(users))})", *users)}
    likes = {x["report_id"]: x["n"] for x in q(f"SELECT report_id,COUNT(*) n FROM likes WHERE report_id IN ({m}) GROUP BY report_id", *ids)}
    mine = {x["report_id"] for x in q(f"SELECT report_id FROM likes WHERE user_id=? AND report_id IN ({m})", u["id"], *ids)}
    cmts = {x["report_id"]: x["n"] for x in q(f"SELECT report_id,COUNT(*) n FROM comments WHERE report_id IN ({m}) GROUP BY report_id", *ids)}
    for r in rows:
        r["author"] = names.get(r["user_id"], "Unknown"); r["likes"] = likes.get(r["id"], 0)
        r["liked"] = r["id"] in mine; r["comments"] = cmts.get(r["id"], 0)
    return rows

@app.get("/me")
def profile(u=Depends(me)): return {"name": u["name"], "email": u["email"]}

@app.post("/reports/{rid}/like")
def like(rid: int, u=Depends(me)):
    get(rid, u)
    if q("SELECT 1 FROM likes WHERE report_id=? AND user_id=?", rid, u["id"]):
        q("DELETE FROM likes WHERE report_id=? AND user_id=?", rid, u["id"])
    else: q("INSERT OR IGNORE INTO likes VALUES(?,?)", rid, u["id"])
    return {"ok": True}

def get(rid, u):
    r = q("SELECT * FROM reports WHERE id=?", rid)
    if not r or (r[0]["hidden"] and not u["admin"] and r[0]["user_id"] != u["id"]): fail("Report not found", 404)
    return r[0]

@app.post("/photos")
async def photo(file: UploadFile = File(...), u=Depends(me)):
    data = await file.read(5_000_001)
    ext = "jpg" if data[:3] == b"\xff\xd8\xff" else "png" if data[:4] == b"\x89PNG" else None
    if not ext or len(data) > 5_000_000: fail("Photo must be JPG or PNG under 5 MB")
    name = f"{uuid.uuid4().hex}.{ext}"
    with open(os.path.join(UPLOADS, name), "wb") as f: f.write(data)
    return {"photo": "/uploads/" + name}

@app.post("/reports")
def create(b: Report, u=Depends(me)):
    try: time.strptime(b.date, "%Y-%m-%d")
    except ValueError: fail("Invalid date")
    if q("SELECT 1 FROM reports WHERE user_id=? AND kind=? AND title=? AND date=? AND status='open'", u["id"], b.kind, b.title, b.date):
        fail("You already posted this report")
    d = {**b.model_dump(), "created": time.time()}
    rid = q(f"INSERT INTO reports(user_id,{','.join(d)}) VALUES(?{',?' * len(d)})", u["id"], *d.values())
    for m in matches(get(rid, u)):
        notify(m["user_id"], f"Possible match for '{m['title']}'", rid)
        notify(u["id"], f"Possible match for '{b.title}'", m["id"])
    return {"id": rid}

@app.get("/reports")
def search(text: str = "", kind: str = "", category: str = "", location: str = "", start: str = "", end: str = "", mine: int = 0, u=Depends(me)):
    sql, args = "SELECT * FROM reports WHERE (hidden=0 OR ?)", [u["admin"]]
    for cond, val in [("(title || ' ' || description) LIKE ?", text and f"%{text}%"), ("kind=?", kind), ("category=?", category),
                      ("location LIKE ?", location and f"%{location}%"), ("date>=?", start), ("date<=?", end), ("user_id=?", u["id"] if mine else 0)]:
        if val: sql += " AND " + cond; args.append(val)
    return enrich(q(sql + " ORDER BY id DESC LIMIT 100", *args), u)

@app.get("/reports/{rid}")
def detail(rid: int, u=Depends(me)):
    r = get(rid, u); mine = r["user_id"] == u["id"] or u["admin"]
    return {**enrich([r], u)[0], "matches": enrich(matches(r), u) if mine else [],
            "history": q("SELECT h.status,h.note,u.name FROM history h JOIN users u ON u.id=h.user_id WHERE report_id=?", rid) if mine else []}

class Status(BaseModel):
    status: str = Field(pattern="^(open|matched|returned|closed)$"); note: str = ""

@app.post("/reports/{rid}/status")
def status(rid: int, b: Status, u=Depends(me)):
    if get(rid, u)["user_id"] != u["id"] and not u["admin"]: fail("Not allowed", 403)
    q("UPDATE reports SET status=? WHERE id=?", b.status, rid)
    q("INSERT INTO history(report_id,user_id,status,note,at) VALUES(?,?,?,?,?)", rid, u["id"], b.status, b.note, time.time())
    return {"ok": True}

@app.post("/reports/{rid}/hide")
def hide(rid: int, u=Depends(me)):
    if not u["admin"]: fail("Admins only", 403)
    q("UPDATE reports SET hidden=1-hidden WHERE id=?", rid); return {"ok": True}

class Message(BaseModel): body: str = Field(min_length=1, max_length=1000)

@app.get("/reports/{rid}/comments")
def comments(rid: int, u=Depends(me)):
    get(rid, u)
    return q("SELECT c.body,u.name FROM comments c JOIN users u ON u.id=c.user_id WHERE report_id=? ORDER BY c.id", rid)

@app.post("/reports/{rid}/comments")
def comment(rid: int, b: Message, u=Depends(me)):
    owner = get(rid, u)["user_id"]
    q("INSERT INTO comments(report_id,user_id,body) VALUES(?,?,?)", rid, u["id"], b.body)
    if owner != u["id"]: notify(owner, f"{u['name']} commented on your post", rid)
    return {"ok": True}

def thread_ok(rid, peer, u):
    owner = get(rid, u)["user_id"]
    if peer == u["id"] or owner not in (peer, u["id"]): fail("Not allowed", 403)

@app.get("/reports/{rid}/messages/{peer}")
def thread(rid: int, peer: int, u=Depends(me)):
    thread_ok(rid, peer, u)
    return q("SELECT sender,body FROM messages WHERE report_id=? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?)) ORDER BY id", rid, u["id"], peer, peer, u["id"])

@app.post("/reports/{rid}/messages/{peer}")
def send(rid: int, peer: int, b: Message, u=Depends(me)):
    thread_ok(rid, peer, u)
    q("INSERT INTO messages(report_id,sender,receiver,body,at) VALUES(?,?,?,?,?)", rid, u["id"], peer, b.body, time.time())
    notify(peer, f"New message from {u['name']}", rid, u["id"]); return {"ok": True}

@app.get("/notifications")
def notifications(u=Depends(me)):
    return q("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC LIMIT 50", u["id"])

@app.get("/admin/summary")
def summary(u=Depends(me)):
    if not u["admin"]: fail("Admins only", 403)
    return q("SELECT kind,status,COUNT(*) total FROM reports GROUP BY kind,status")