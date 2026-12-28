# Dictionary Attack Simulation & Detection Tool

## Components
- `database.py` – SQLite schema: users, login_attempts, alerts
- `main.py` – FastAPI app: register/login, lockout, rate limiting, report endpoints
- `attacker_wordlist.py` – simulates dictionary attack + password spraying against localhost only
- `detector.py` – analyzes login_attempts, raises brute-force and password-spray alerts

## Run
pip install fastapi uvicorn bcrypt requests
python database.py
uvicorn main:app --reload

## Demo
1. Register a user via http://localhost:8000/docs
2. Run: python attacker_wordlist.py
3. Check GET /reports/summary and GET /reports/alerts
4. Observe account lockout (423) even with correct password
5. Wait for lockout to expire, confirm login succeeds again

## Major points
- Passwords hashed with bcrypt, never stored in plaintext
- Dummy-hash comparison on login prevents username enumeration via timing
- Detection rules: 5+ fails/2min on one account = brute force;
  1 IP failing against 4+ distinct usernames/2min = password spray
- Lockout: 5 fails/2min locks account for 5 minutes
- Rate limiting: 10 requests/10s per IP (in-memory demo version)
