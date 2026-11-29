"""
core/database.py — SQLite Database interface for SOC-in-a-Box
"""
import sqlite3
import logging
from typing import List, Dict, Any, Optional
from config import DB_PATH

logger = logging.getLogger("SOC.Database")


class Database:
    def __init__(self, db_path=DB_PATH):
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self):
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    dest_ip TEXT DEFAULT '127.0.0.1',
                    dest_port INTEGER DEFAULT 0,
                    protocol TEXT DEFAULT 'TCP',
                    username TEXT DEFAULT 'SYSTEM',
                    status TEXT DEFAULT 'INFO',
                    description TEXT DEFAULT '',
                    raw_message TEXT DEFAULT '',
                    event_hash TEXT UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(source_ip);

                CREATE TABLE IF NOT EXISTS threat_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator TEXT UNIQUE NOT NULL,
                    indicator_type TEXT DEFAULT 'ip',
                    threat_type TEXT NOT NULL,
                    confidence INTEGER DEFAULT 80,
                    description TEXT DEFAULT '',
                    added_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT DEFAULT 'Open',
                    assigned_to TEXT DEFAULT 'Unassigned',
                    notes TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)
            conn.commit()

    def insert_security_event(self, event: Dict[str, Any]) -> Optional[int]:
        with self._connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO security_events (
                        timestamp, source, event_type, source_ip, dest_ip,
                        dest_port, protocol, username, status, description,
                        raw_message, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.get("timestamp"), event.get("source"), event.get("event_type"),
                        event.get("source_ip"), event.get("dest_ip", "127.0.0.1"),
                        int(event.get("dest_port") or 0), event.get("protocol", "TCP"),
                        event.get("username", "SYSTEM"), event.get("status", "INFO"),
                        event.get("description", ""), event.get("raw_message", ""),
                        event.get("event_hash"),
                    ),
                )
                conn.commit()
                return cur.lastrowid
            except sqlite3.IntegrityError:
                return None

    def insert_events_batch(self, events: List[Dict[str, Any]]) -> Dict[str, int]:
        inserted = 0
        duplicates_skipped = 0
        for ev in events:
            if self.insert_security_event(ev) is not None:
                inserted += 1
            else:
                duplicates_skipped += 1
        return {"inserted": inserted, "duplicates_skipped": duplicates_skipped}

    def get_events_count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]

    def get_recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_threat_intel(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM threat_intel ORDER BY confidence DESC").fetchall()
            return [dict(r) for r in rows]

    def upsert_threat_indicator(self, item: Dict[str, Any]):
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_intel
                (indicator, indicator_type, threat_type, confidence, description)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    item["indicator"], item.get("indicator_type", "ip"),
                    item.get("threat_type", "malicious"), int(item.get("confidence", 80)),
                    item.get("description", ""),
                ),
            )
            conn.commit()

    def get_incidents(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def create_incident(self, inc: Dict[str, Any]):
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO incidents
                (incident_id, title, severity, status, assigned_to, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc["incident_id"], inc["title"], inc["severity"], inc["status"],
                    inc.get("assigned_to", "Unassigned"), inc.get("notes", ""),
                    inc["created_at"], inc["updated_at"],
                ),
            )
            conn.commit()

    def update_incident_status(self, incident_id: str, status: str, updated_at: str):
        with self._connect() as conn:
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                (status, updated_at, incident_id),
            )
            conn.commit()

    def clear_all_events_and_alerts(self):
        with self._connect() as conn:
            conn.execute("DELETE FROM security_events")
            conn.execute("DELETE FROM detection_alerts")
            conn.execute("DELETE FROM incidents")
            conn.commit()
