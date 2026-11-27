"""
core/threat_intel.py — Threat Intelligence Manager
"""
import json
from pathlib import Path
from typing import List, Dict, Any
from config import THREAT_INTEL_FILE
from core.database import Database

DEFAULT_THREAT_FEED = [
    {
        "indicator": "198.51.100.45",
        "indicator_type": "ip",
        "threat_type": "c2_server",
        "confidence": 95,
        "description": "Known Cobalt Strike C2 Command & Control server."
    },
    {
        "indicator": "203.0.113.19",
        "indicator_type": "ip",
        "threat_type": "tor_exit_node",
        "confidence": 90,
        "description": "Active Tor exit node utilized for credential stuffing."
    },
    {
        "indicator": "185.220.101.5",
        "indicator_type": "ip",
        "threat_type": "known_scanner",
        "confidence": 85,
        "description": "Masscan automated reconnaissance node."
    },
    {
        "indicator": "45.154.255.89",
        "indicator_type": "ip",
        "threat_type": "botnet",
        "confidence": 92,
        "description": "Mirai botnet participant performing brute-force."
    },
]


class ThreatIntelManager:
    def __init__(self, db: Database, feed_path: Path = THREAT_INTEL_FILE):
        self.db = db
        self.feed_path = feed_path
        self._ensure_seed_data()

    def _ensure_seed_data(self):
        if not self.feed_path.exists():
            with open(self.feed_path, "w", encoding="utf-8") as f:
                json.dump(DEFAULT_THREAT_FEED, f, indent=4)
        for item in DEFAULT_THREAT_FEED:
            self.db.upsert_threat_indicator(item)

    def get_all(self) -> List[Dict[str, Any]]:
        return self.db.get_threat_intel()
