"""
core/models.py — Data Models for SOC-in-a-Box
"""
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any


@dataclass
class SecurityEvent:
    timestamp: str
    source: str
    event_type: str
    source_ip: str
    dest_ip: Optional[str] = "127.0.0.1"
    dest_port: Optional[int] = 0
    protocol: Optional[str] = "TCP"
    username: Optional[str] = "SYSTEM"
    status: Optional[str] = "INFO"
    description: Optional[str] = ""
    raw_message: Optional[str] = ""
    event_hash: Optional[str] = None
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: str
    status: str = "Open"
    assigned_to: str = "Unassigned"
    notes: str = ""
    created_at: str = ""
    updated_at: str = ""
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
