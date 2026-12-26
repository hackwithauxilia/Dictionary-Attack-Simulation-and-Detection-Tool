import sqlite3
import bcrypt
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from database import get_connection, init_db

app = FastAPI(title="Dictionary Attack Simulation & Detection App")
init_db()

DUMMY_HASH = bcrypt.hashpw(b"dummy-passsword", bcrypt.gensalt())

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=6, max_length=64)

def password_bytes(password: str) -> bytes:
    data = password.encode()
    if len(data) > 72:
        raise HTTPException(400, "Password too long")
    return data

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

@app.post("/login")
def login(user: Credentials, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    password = password_bytes(user.password)
    conn = get_connection()
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (user.username,),).fetchone()
        stored = row["password_hash"].encode() if row else DUMMY_HASH
        success = bcrypt.checkpw(password, stored) and row is not None
        conn.execute("INSERT INTO login_attempts(username, ip, success) VALUES (?, ?, ?)", (user.username, client_ip, int(success)),)
        conn.commit()
    finally:
        conn.close()
    
    if not success:
        raise HTTPException(401, "Invalid Username or Password")
    return {"message": "Login Successful"}