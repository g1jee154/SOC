"""
detection/engine.py — Core Detection Engine for SOC-in-a-Box
"""
from __future__ import annotations
import json
import logging
import sqlite3
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from detection.rules import DetectionRuleConfig, get_active_rules

logger = logging.getLogger("SOC.Detection.Engine")


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class DetectionAlert:
    alert_id: str
    rule_id: str
    alert_title: str
    description: str
    source_ip: str
    severity: str
    timestamp: str
    event_count: int
    evidence_json: str
    investigation_steps: str
    incident_status: str = "NEW"
    dedup_key: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DetectionEngine:
    _SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS detection_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT UNIQUE NOT NULL,
        rule_id TEXT NOT NULL,
        alert_title TEXT NOT NULL,
        description TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        severity TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        event_count INTEGER NOT NULL,
        evidence_json TEXT NOT NULL,
        investigation_steps TEXT NOT NULL,
        incident_status TEXT NOT NULL DEFAULT 'NEW',
        dedup_key TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_det_alerts_rule ON detection_alerts(rule_id);
    CREATE INDEX IF NOT EXISTS idx_det_alerts_ip ON detection_alerts(source_ip);
    CREATE INDEX IF NOT EXISTS idx_det_alerts_ts ON detection_alerts(timestamp);
    CREATE INDEX IF NOT EXISTS idx_det_alerts_dedup ON detection_alerts(dedup_key, timestamp);
    """

    def __init__(self, db_path: str, dedup_quiet_seconds: int = 30):
        self.db_path = db_path
        self.dedup_quiet_seconds = dedup_quiet_seconds
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(self._SCHEMA_SQL)
            conn.commit()

    def run(self, as_of: Optional[datetime] = None) -> List[DetectionAlert]:
        if as_of is None:
            as_of = datetime.now()
        generated: List[DetectionAlert] = []
        for rule in get_active_rules():
            try:
                for alert in self._evaluate_rule(rule, as_of):
                    if self._should_emit(alert):
                        self._persist_alert(alert)
                        generated.append(alert)
            except Exception as exc:
                logger.error("Rule %s failed: %s", rule.rule_id, exc)
        return generated

    def _evaluate_rule(self, rule: DetectionRuleConfig, as_of: datetime) -> List[DetectionAlert]:
        dispatch = {
            "DET-BRUTE-01": self._rule_brute_force,
            "DET-PORTSCAN-02": self._rule_port_scan,
            "DET-THREATIP-03": self._rule_threat_intel_ip,
            "DET-CONNBURST-04": self._rule_connection_burst,
        }
        handler = dispatch.get(rule.rule_id)
        return handler(rule, as_of) if handler else []

    def _build_alert(
        self, rule: DetectionRuleConfig, source_ip: str, count: int, as_of: datetime, evidence: Dict[str, Any]
    ) -> DetectionAlert:
        return DetectionAlert(
            alert_id=str(uuid.uuid4()),
            rule_id=rule.rule_id,
            alert_title=rule.alert_title,
            description=rule.description,
            source_ip=source_ip,
            severity=rule.severity,
            timestamp=_ts(as_of),
            event_count=count,
            evidence_json=json.dumps(evidence),
            investigation_steps=json.dumps(rule.investigation_steps),
            incident_status="NEW",
            dedup_key=f"{rule.rule_id}:{source_ip}",
        )

    def _should_emit(self, alert: DetectionAlert) -> bool:
        cutoff = _ts(datetime.strptime(alert.timestamp, "%Y-%m-%d %H:%M:%S") - timedelta(seconds=self.dedup_quiet_seconds))
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM detection_alerts WHERE dedup_key = ? AND timestamp >= ? LIMIT 1",
                (alert.dedup_key, cutoff),
            ).fetchone()
            return row is None

    def _persist_alert(self, alert: DetectionAlert) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO detection_alerts (
                    alert_id, rule_id, alert_title, description, source_ip,
                    severity, timestamp, event_count, evidence_json,
                    investigation_steps, incident_status, dedup_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id, alert.rule_id, alert.alert_title, alert.description,
                    alert.source_ip, alert.severity, alert.timestamp, alert.event_count,
                    alert.evidence_json, alert.investigation_steps, alert.incident_status,
                    alert.dedup_key,
                ),
            )
            conn.commit()

    def _rule_brute_force(self, rule: DetectionRuleConfig, as_of: datetime) -> List[DetectionAlert]:
        window_start = _ts(as_of - timedelta(seconds=rule.window_seconds))
        placeholders = ",".join("?" * len(rule.target_event_types))
        sql = f"""
            SELECT source_ip, COUNT(*) AS fail_count, GROUP_CONCAT(DISTINCT username) AS targeted_users,
                   MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
            FROM security_events
            WHERE event_type IN ({placeholders}) AND timestamp >= ? AND timestamp <= ?
            GROUP BY source_ip HAVING COUNT(*) >= ?
        """
        params = (*rule.target_event_types, window_start, _ts(as_of), rule.threshold)
        alerts = []
        with self._connect() as conn:
            for row in conn.execute(sql, params).fetchall():
                evidence = {
                    "fail_count": row["fail_count"], "targeted_users": row["targeted_users"],
                    "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                }
                alerts.append(self._build_alert(rule, row["source_ip"], row["fail_count"], as_of, evidence))
        return alerts

    def _rule_port_scan(self, rule: DetectionRuleConfig, as_of: datetime) -> List[DetectionAlert]:
        window_start = _ts(as_of - timedelta(seconds=rule.window_seconds))
        placeholders = ",".join("?" * len(rule.target_event_types))
        sql = f"""
            SELECT source_ip, COUNT(DISTINCT dest_port) AS port_count,
                   GROUP_CONCAT(DISTINCT dest_port) AS ports_probed
            FROM security_events
            WHERE event_type IN ({placeholders}) AND timestamp >= ? AND timestamp <= ? AND dest_port > 0
            GROUP BY source_ip HAVING COUNT(DISTINCT dest_port) >= ?
        """
        params = (*rule.target_event_types, window_start, _ts(as_of), rule.threshold)
        alerts = []
        with self._connect() as conn:
            for row in conn.execute(sql, params).fetchall():
                evidence = {"port_count": row["port_count"], "ports_probed": row["ports_probed"]}
                alerts.append(self._build_alert(rule, row["source_ip"], row["port_count"], as_of, evidence))
        return alerts

    def _rule_threat_intel_ip(self, rule: DetectionRuleConfig, as_of: datetime) -> List[DetectionAlert]:
        window_start = _ts(as_of - timedelta(seconds=rule.window_seconds))
        sql = """
            SELECT e.source_ip, COUNT(*) AS hit_count, t.threat_type, t.confidence
            FROM security_events e
            JOIN threat_intel t ON e.source_ip = t.indicator
            WHERE e.timestamp >= ? AND e.timestamp <= ?
            GROUP BY e.source_ip
        """
        alerts = []
        with self._connect() as conn:
            for row in conn.execute(sql, (window_start, _ts(as_of))).fetchall():
                evidence = {"hit_count": row["hit_count"], "threat_type": row["threat_type"], "confidence": row["confidence"]}
                alerts.append(self._build_alert(rule, row["source_ip"], row["hit_count"], as_of, evidence))
        return alerts

    def _rule_connection_burst(self, rule: DetectionRuleConfig, as_of: datetime) -> List[DetectionAlert]:
        window_start = _ts(as_of - timedelta(seconds=rule.window_seconds))
        placeholders = ",".join("?" * len(rule.target_event_types))
        sql = f"""
            SELECT source_ip, dest_ip, dest_port, COUNT(*) AS conn_count
            FROM security_events
            WHERE event_type IN ({placeholders}) AND timestamp >= ? AND timestamp <= ?
            GROUP BY source_ip, dest_ip, dest_port HAVING COUNT(*) >= ?
        """
        params = (*rule.target_event_types, window_start, _ts(as_of), rule.threshold)
        alerts = []
        with self._connect() as conn:
            for row in conn.execute(sql, params).fetchall():
                evidence = {"conn_count": row["conn_count"], "dest_ip": row["dest_ip"], "dest_port": row["dest_port"]}
                alerts.append(self._build_alert(rule, row["source_ip"], row["conn_count"], as_of, evidence))
        return alerts

    def get_alert_count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0]

    def get_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM detection_alerts ORDER BY timestamp DESC, id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: str, new_status: str):
        with self._connect() as conn:
            conn.execute("UPDATE detection_alerts SET incident_status = ? WHERE alert_id = ?", (new_status, alert_id))
            conn.commit()
