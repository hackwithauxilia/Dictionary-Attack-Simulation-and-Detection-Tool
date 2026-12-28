from datetime import datetime, timedelta
from database import get_connection

BRUTE_FORCE_FAILS = 5
SPRAY_FAILS = 4
WINDOW_MINUTE = 2

def recent_cutoff():
    return (datetime.utcnow() - timedelta(minutes=WINDOW_MINUTE)).isoformat()

def alert_exists(conn, alert_type, target, since):
    row = conn.execute("SELECT 1 FROM alerts WHERE alert_type=? AND target=? AND created_at=?", (alert_type, target, since),).fetchone()
    return row is not None

def detect_brute_force(conn):
    cutoff = recent_cutoff()
    rows = conn.execute("""SELECT username, COUNT(*) as fails FROM login_attempts WHERE success=0 AND created_at>=? GROUP BY username HAVING fails>=?""", (cutoff, BRUTE_FORCE_FAILS)).fetchall()
    for row in rows:
        if not alert_exists(conn, "brute_force", row["username"], cutoff):
            conn.execute("INSERT INTO alerts (alert_type, target, details) VALUES (?, ?, ?)", ("brute_force", row["username"], f"{row['fails']} failed logins in last {WINDOW_MINUTE} min"),)
            print(f"ALERT: bruteforce on '{row['username']}'")

def detect_password_spray(conn):
    cutoff = recent_cutoff()
    rows = conn.execute("""SELECT ip, COUNT(DISTINCT username) as targets FROM login_attempts WHERE success=0 AND created_at=? GROUP BY ip HAVING targets>=?""", (cutoff, SPRAY_FAILS)).fetchall()
    for row in rows:
        if not alert_exists(conn, "password_spray", row["ip"], cutoff):
            conn.execute("INSERT INTO alerts (alert_type, target, details) VALUES (?, ?, ?)", ("password_spray", row['ip'], f"{row['targets']} distinct usernames targeted in last {WINDOW_MINUTES} min"),)
            print(f"ALERT: password spray from '{row['ip']}'")

def run_detection():
    conn = get_connection()
    try:
        detect_brute_force(conn)
        detect_password_spray(conn)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    run_detection()
