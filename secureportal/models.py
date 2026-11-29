"""
models.py — SQLite Database interface for SecurePortal
"""
import sqlite3
from datetime import datetime
from typing import Optional, Dict, Any, List
from werkzeug.security import generate_password_hash, check_password_hash
try:
    from secureportal.config import DATABASE_PATH
except ImportError:
    from config import DATABASE_PATH


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DATABASE_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'user',
                created_at TEXT NOT NULL,
                last_login TEXT,
                is_active INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS portal_activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                status TEXT NOT NULL,
                description TEXT NOT NULL,
                soc_transmitted INTEGER DEFAULT 0,
                soc_response TEXT DEFAULT ''
            );
        """)
        conn.commit()
    finally:
        conn.close()
    seed_default_users()


def seed_default_users():
    demo_accounts = [
        ("demo_user", "demo.user@secureportal.local", "Demo@Pass123!", "user"),
        ("security_admin", "admin@secureportal.local", "Admin@Secure2026!", "admin"),
        ("alice_analyst", "alice@secureportal.local", "Alice@Secure2026!", "security_analyst"),
    ]
    for u, e, p, r in demo_accounts:
        if not get_user_by_username(u):
            create_user(u, e, p, r)


def create_user(username: str, email: str, password: str, role: str = "user") -> Optional[int]:
    pw_hash = generate_password_hash(password)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO users (username, email, password_hash, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, 1)",
                (username.strip(), email.strip().lower(), pw_hash, role, now),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def verify_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    user = get_user_by_username(username)
    if user and user.get("is_active") and check_password_hash(user["password_hash"], password):
        return user
    return None


def update_last_login(user_id: int):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    try:
        with conn:
            conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user_id))
    finally:
        conn.close()


def record_portal_log(
    event_id: str, timestamp: str, event_type: str, username: str, source_ip: str,
    method: str, path: str, status_code: int, status: str, description: str,
    soc_transmitted: int = 0, soc_response: str = ""
) -> Optional[int]:
    conn = get_db()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO portal_activity_logs (
                    event_id, timestamp, event_type, username, source_ip,
                    method, path, status_code, status, description,
                    soc_transmitted, soc_response
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, timestamp, event_type, username, source_ip, method, path, status_code, status, description, soc_transmitted, soc_response),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()


def update_portal_log_soc_status(event_id: str, soc_transmitted: int, soc_response: str):
    conn = get_db()
    try:
        with conn:
            conn.execute(
                "UPDATE portal_activity_logs SET soc_transmitted = ?, soc_response = ? WHERE event_id = ?",
                (soc_transmitted, soc_response, event_id),
            )
    finally:
        conn.close()


def get_untransmitted_logs(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM portal_activity_logs WHERE soc_transmitted = 0 ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_recent_logs(limit: int = 100, username: Optional[str] = None, event_type: Optional[str] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM portal_activity_logs WHERE 1=1"
    params: List[Any] = []
    if username and username.strip():
        query += " AND username LIKE ?"
        params.append(f"%{username.strip()}%")
    if event_type and event_type != "ALL":
        query += " AND event_type = ?"
        params.append(event_type)
    query += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)
    conn = get_db()
    try:
        return [dict(r) for r in conn.execute(query, params).fetchall()]
    finally:
        conn.close()


def get_portal_stats() -> Dict[str, Any]:
    conn = get_db()
    try:
        cur = conn.cursor()
        return {
            "user_count": cur.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "total_logs": cur.execute("SELECT COUNT(*) FROM portal_activity_logs").fetchone()[0],
            "failed_logins": cur.execute("SELECT COUNT(*) FROM portal_activity_logs WHERE event_type IN ('auth_failure', 'login_failed')").fetchone()[0],
            "successful_logins": cur.execute("SELECT COUNT(*) FROM portal_activity_logs WHERE event_type IN ('auth_success', 'login_success')").fetchone()[0],
            "soc_transmitted": cur.execute("SELECT COUNT(*) FROM portal_activity_logs WHERE soc_transmitted = 1").fetchone()[0],
            "failures": cur.execute("SELECT COUNT(*) FROM portal_activity_logs WHERE status = 'FAILURE'").fetchone()[0],
        }
    finally:
        conn.close()


def clear_all_portal_logs():
    conn = get_db()
    try:
        with conn:
            conn.execute("DELETE FROM portal_activity_logs")
    finally:
        conn.close()
