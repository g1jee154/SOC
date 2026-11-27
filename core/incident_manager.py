"""
core/incident_manager.py — Incident Response & Case Management
"""
from datetime import datetime
from typing import List, Dict, Any
import uuid
from core.database import Database


class IncidentManager:
    def __init__(self, db: Database):
        self.db = db

    def get_all_incidents(self) -> List[Dict[str, Any]]:
        return self.db.get_incidents()

    def create_from_alert(self, alert: Dict[str, Any]) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        inc_id = f"INC-{str(uuid.uuid4())[:8].upper()}"
        self.db.create_incident({
            "incident_id": inc_id,
            "title": alert.get("alert_title", "Security Incident"),
            "severity": alert.get("severity", "HIGH"),
            "status": "Open",
            "assigned_to": "SOC Analyst",
            "notes": alert.get("description", ""),
            "created_at": now,
            "updated_at": now,
        })
        return inc_id

    def update_status(self, incident_id: str, new_status: str):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.db.update_incident_status(incident_id, new_status, now)
