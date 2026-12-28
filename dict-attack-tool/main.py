import sqlite3
import bcrypt
import time
from datetime import datetime, timedelta
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from database import get_connection, init_db
from detector import run_detection

app = FastAPI(title="Dictionary Attack Simulation & Detection App")
init_db()

DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt())
LOCKOUT_MINS = 5
LOCKOUT_FAIL_THRESHOLD = 5
RATE_LIMIT = 10     
RATE_WINDOW = 10        
request_log = defaultdict(list)

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=6, max_length=64)

def password_bytes(password: str) -> bytes:
    data = password.encode()
    if len(data) > 72:
        raise HTTPException(400, "Password too long")
    return data

@app.get("/")
def home():
    return {"message": "Dictionary Attack Simulation Tool is running"}

@app.post("/register", status_code=201)
def register(user: Credentials):
    hashed = bcrypt.hashpw(password_bytes(user.password), bcrypt.gensalt()).decode()
    conn = get_connection()
    try:
        conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (user.username, hashed),)
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(409, "User already exists")
    finally:
        conn.close()
    return {"message": "User registered"}

def lock_account_if_needed(conn, username: str):
    cutoff = (datetime.utcnow() - timedelta(minutes=2)).isoformat()
    fails = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE username=? AND success=0 AND datetime(created_at) >= datetime(?)", (username, cutoff),).fetchone()[0]
    if fails>=LOCKOUT_FAIL_THRESHOLD:
        until = (datetime.utcnow() + timedelta(minutes=LOCKOUT_MINS)).isoformat()
        conn.execute("UPDATE users SET locked_until=? WHERE username=?", (until, username))

def check_rate_limit(ip: str):
    now = time.time()
    request_log[ip] = [t for t in request_log[ip] if now - t < RATE_WINDOW]
    if len(request_log[ip]) >= RATE_LIMIT:
        raise HTTPException(429, "Too many requests, slow down")
    request_log[ip].append(now)

@app.post("/login")
def login(user: Credentials, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)
    password = password_bytes(user.password)
    conn = get_connection()
    try:
        row = conn.execute("""SELECT password_hash, locked_until FROM users WHERE username=?""", (user.username,),).fetchone()
        if row and row["locked_until"] and row["locked_until"]>datetime.utcnow().isoformat():
            raise HTTPException(423, "Account temporarily closed due to suspicious activity")
        stored = row["password_hash"].encode() if row else DUMMY_HASH
        success = bool(row) and bcrypt.checkpw(password, stored) and row is not None
        conn.execute("INSERT INTO login_attempts(username, ip, success) VALUES (?, ?, ?)", (user.username, client_ip, int(success)),)
        conn.commit()
        if not success:
            lock_account_if_needed(conn, user.username)
            conn.commit()
            run_detection()
    finally:
        conn.close()
    
    if not success:
        raise HTTPException(401, "Invalid Username or Password")
    return {"message": "Login Successful"}

@app.get("/reports/alerts")
def get_alerts(limit: int=50):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit, )).fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.get("/reports/attempts")
def get_attempts(username: str | None = None, limit: int=100):
    conn = get_connection()
    if username:
        rows = conn.execute("SELECT * FROM login_attempts WHERE username=? ORDER BY created_at DESC LIMIT ?", (username, limit),).fetchall()
    else:
        rows = conn.execute("SELECT * FROM login_attempts ORDER BY created_at DESC LIMIT ?", (limit, )).fetchall()
        conn.close()
        return [dict(r) for r in rows]

@app.get("/reports/summary")
def get_summary():
    conn = get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
        failed = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE success=0").fetchone()[0]
        alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        locked = conn.execute("SELECT username FROM users WHERE locked_until>?", (datetime.utcnow().isoformat(),)).fetchall()
        return {"total_attempts": total, "failed_attempts": failed, "alerts_raised": alerts, "currently_locked_accounts": [r["username"] for r in locked],}
    finally:
        conn.close()