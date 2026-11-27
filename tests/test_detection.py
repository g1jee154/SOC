"""
tests/test_detection.py — Verification Suite for SOC Detection Engine, DB & Ingestion
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

SOC_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOC_DIR))

from core.database import Database
from core.ingestor import LogCollector
from detection.engine import DetectionEngine


class SOCDetectionTestCase(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix="_soc_test.db")
        os.close(fd)
        self.db = Database(db_path=self.db_path)
        self.engine = DetectionEngine(db_path=self.db_path, dedup_quiet_seconds=30)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_01_brute_force_detection(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for i in range(5):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "login_failed",
                "source_ip": "198.51.100.10", "username": f"user{i}", "status": "FAILURE"
            }, source="secureportal")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        self.assertTrue(any(a.rule_id == "DET-BRUTE-01" and a.severity == "CRITICAL" for a in alerts))

    def test_02_port_scan_detection(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for port in range(20, 32):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "port_probe",
                "source_ip": "203.0.113.20", "dest_port": port, "status": "ATTEMPT"
            }, source="attack_simulator")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        self.assertTrue(any(a.rule_id == "DET-PORTSCAN-02" and a.severity == "HIGH" for a in alerts))

    def test_03_threat_intel_detection(self):
        self.db.upsert_threat_indicator({
            "indicator": "198.51.100.45", "indicator_type": "ip",
            "threat_type": "c2_server", "confidence": 95
        })
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ev = LogCollector.normalize_record({
            "timestamp": now, "event_type": "network_conn",
            "source_ip": "198.51.100.45", "dest_port": 443, "status": "ATTEMPT"
        }, source="attack_simulator")
        self.db.insert_security_event(ev)
        alerts = self.engine.run()
        self.assertTrue(any(a.rule_id == "DET-THREATIP-03" and a.severity == "HIGH" for a in alerts))

    def test_04_connection_burst_detection(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for i in range(21):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "network_conn",
                "source_ip": "203.0.113.55", "dest_ip": "192.0.2.40",
                "dest_port": 8080, "status": "SUCCESS", "raw_message": f"conn-{i}"
            }, source="attack_simulator")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        self.assertTrue(any(a.rule_id == "DET-CONNBURST-04" and a.severity == "MEDIUM" for a in alerts))

    def test_05_json_and_csv_ingestion(self):
        json_bytes = b'[{"event_type": "login_success", "source_ip": "192.0.2.1", "username": "alice"}]'
        recs, _, stats = LogCollector.parse_file(json_bytes, "test.json")
        self.assertEqual(stats["valid"], 1)
        csv_bytes = b"event_type,source_ip,username\nlogin_success,192.0.2.2,bob\n"
        recs2, _, stats2 = LogCollector.parse_file(csv_bytes, "test.csv")
        self.assertEqual(stats2["valid"], 1)


if __name__ == "__main__":
    unittest.main()
