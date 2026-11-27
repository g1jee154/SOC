"""
core/attack_simulator.py — Controlled Security Attack & Baseline Traffic Simulator
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional
from core.database import Database
from core.ingestor import LogCollector


@dataclass
class SimulationReport:
    scenario_id: str
    scenario_name: str
    description: str
    source_ip: str
    target_ip: str
    expected_rule_id: Optional[str]
    expected_severity: str
    events_generated: List[Dict[str, Any]]
    inserted_count: int
    duplicates_skipped: int
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


class AttackSimulator:
    def __init__(self, db: Database):
        self.db = db

    def _emit_batch(self, raw_events: List[Dict[str, Any]]) -> Dict[str, int]:
        normalized = [LogCollector.normalize_record(ev, source="attack_simulator") for ev in raw_events]
        return self.db.insert_events_batch([n for n in normalized if n])

    def simulate_brute_force(self) -> SimulationReport:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src = "198.51.100.77"
        users = ["root", "admin", "administrator", "deploy", "postgres", "oracle"]
        raw = [
            {
                "timestamp": now, "event_type": "auth_failure", "source_ip": src,
                "dest_ip": "192.0.2.10", "dest_port": 22, "username": u,
                "status": "FAILURE", "description": f"Simulated SSH brute-force attempt #{i+1} for {u}"
            }
            for i, u in enumerate(users)
        ]
        res = self._emit_batch(raw)
        return SimulationReport(
            "SIM-BRUTE-01", "Brute-Force Login Simulation",
            "6 failed SSH logins from reserved IP 198.51.100.77",
            src, "192.0.2.10", "DET-BRUTE-01", "CRITICAL", raw, res["inserted"], res["duplicates_skipped"]
        )

    def simulate_port_scan(self) -> SimulationReport:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src = "203.0.113.88"
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389]
        raw = [
            {
                "timestamp": now, "event_type": "port_probe", "source_ip": src,
                "dest_ip": "192.0.2.20", "dest_port": p, "status": "ATTEMPT",
                "description": f"Simulated TCP SYN probe on port {p}"
            }
            for p in ports
        ]
        res = self._emit_batch(raw)
        return SimulationReport(
            "SIM-PORTSCAN-02", "Port Scan Simulation",
            "12 unique destination ports probed from 203.0.113.88",
            src, "192.0.2.20", "DET-PORTSCAN-02", "HIGH", raw, res["inserted"], res["duplicates_skipped"]
        )

    def simulate_suspicious_ip(self) -> SimulationReport:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src = "198.51.100.45"
        raw = [{
            "timestamp": now, "event_type": "network_conn", "source_ip": src,
            "dest_ip": "192.0.2.30", "dest_port": 443, "status": "ATTEMPT",
            "description": "Simulated connection from local threat-intel listed IP 198.51.100.45"
        }]
        res = self._emit_batch(raw)
        return SimulationReport(
            "SIM-THREATIP-03", "Suspicious IP Simulation",
            "Connection from threat-intel listed IP 198.51.100.45",
            src, "192.0.2.30", "DET-THREATIP-03", "HIGH", raw, res["inserted"], res["duplicates_skipped"]
        )

    def simulate_connection_burst(self) -> SimulationReport:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src = "203.0.113.55"
        raw = [
            {
                "timestamp": now, "event_type": "network_conn", "source_ip": src,
                "dest_ip": "192.0.2.40", "dest_port": 8080, "status": "SUCCESS",
                "description": f"Simulated high-frequency connection #{i+1}"
            }
            for i in range(22)
        ]
        res = self._emit_batch(raw)
        return SimulationReport(
            "SIM-CONNBURST-04", "Unusual Connection Burst Simulation",
            "22 rapid connections from 203.0.113.55",
            src, "192.0.2.40", "DET-CONNBURST-04", "MEDIUM", raw, res["inserted"], res["duplicates_skipped"]
        )

    def simulate_normal_traffic(self) -> SimulationReport:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src = "192.0.2.100"
        raw = [
            {
                "timestamp": now, "event_type": "auth_success", "source_ip": src,
                "dest_ip": "192.0.2.10", "dest_port": 443, "username": "alice",
                "status": "SUCCESS", "description": "Simulated normal user login"
            }
        ]
        res = self._emit_batch(raw)
        return SimulationReport(
            "SIM-NORMAL-05", "Normal Traffic Simulation",
            "Ordinary compliant login event (should not trigger alerts)",
            src, "192.0.2.10", None, "INFO", raw, res["inserted"], res["duplicates_skipped"]
        )
