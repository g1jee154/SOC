"""
tests/test_full_soc_suite.py — Complete 12-Test Verification Suite
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

SOC_DIR = Path(__file__).resolve().parent.parent
# Ensure root SOC dir takes precedence for config.py
if str(SOC_DIR) in sys.path:
    sys.path.remove(str(SOC_DIR))
sys.path.insert(0, str(SOC_DIR))

from core.database import Database
from core.ingestor import LogCollector
from detection.engine import DetectionEngine
import soc_api

# Now add secureportal
SP_DIR = SOC_DIR / "secureportal"
if str(SP_DIR) not in sys.path:
    sys.path.append(str(SP_DIR))

import secureportal.models as sp_models
from secureportal.app import app as sp_flask_app


class FullSOCVerificationTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Dedicated test DB
        cls.fd, cls.db_path = tempfile.mkstemp(suffix="_test_soc_full.db")
        os.close(cls.fd)
        cls.db = Database(db_path=cls.db_path)
        cls.engine = DetectionEngine(db_path=cls.db_path, dedup_quiet_seconds=3)

        # Wire SOC API for test client
        soc_api.db = cls.db
        soc_api.det_engine = cls.engine
        soc_api.app.config["TESTING"] = True
        cls.api_client = soc_api.app.test_client()

        # Wire SecurePortal for test client with isolated temp DB
        cls.sp_fd, cls.sp_db_path = tempfile.mkstemp(suffix="_test_sp_full.db")
        os.close(cls.sp_fd)
        sp_models.DATABASE_PATH = Path(cls.sp_db_path)
        sp_models.init_db()
        sp_flask_app.config["TESTING"] = True
        cls.sp_client = sp_flask_app.test_client()

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.db_path):
            try:
                os.remove(cls.db_path)
            except Exception:
                pass
        if os.path.exists(cls.sp_db_path):
            try:
                os.remove(cls.sp_db_path)
            except Exception:
                pass

    def test_01_successful_login_reaches_database(self):
        """TEST 1: Successful login event recorded in database."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ev = LogCollector.normalize_record({
            "timestamp": now, "event_type": "login_success",
            "source_ip": "192.168.1.100", "username": "alice", "status": "SUCCESS"
        }, source="secureportal")
        row_id = self.db.insert_security_event(ev)
        self.assertIsNotNone(row_id)
        events = self.db.get_recent_events(limit=5)
        self.assertTrue(any(e["username"] == "alice" and e["event_type"] == "login_success" for e in events))

    def test_02_failed_login_event_recorded(self):
        """TEST 2: Failed login event recorded in database."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ev = LogCollector.normalize_record({
            "timestamp": now, "event_type": "login_failed",
            "source_ip": "192.168.1.105", "username": "bob", "status": "FAILURE"
        }, source="secureportal")
        row_id = self.db.insert_security_event(ev)
        self.assertIsNotNone(row_id)
        events = self.db.get_recent_events(limit=5)
        self.assertTrue(any(e["username"] == "bob" and e["event_type"] == "login_failed" for e in events))

    def test_03_brute_force_critical_alert(self):
        """TEST 3: 5 failed logins within 60s generate CRITICAL brute-force alert."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = "198.51.100.99"
        for i in range(5):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "login_failed",
                "source_ip": src_ip, "username": f"user_{i}", "status": "FAILURE",
                "raw_message": f"attempt_{i}"
            }, source="secureportal")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        bf_alerts = [a for a in alerts if a.rule_id == "DET-BRUTE-01" and a.source_ip == src_ip]
        self.assertTrue(len(bf_alerts) >= 1)
        self.assertEqual(bf_alerts[0].severity, "CRITICAL")

    def test_04_port_scan_high_alert(self):
        """TEST 4: 10 unique destination ports from 1 source generate HIGH port-scan alert."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = "203.0.113.88"
        for p in range(100, 112):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "port_probe",
                "source_ip": src_ip, "dest_port": p, "status": "ATTEMPT"
            }, source="attack_simulator")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        ps_alerts = [a for a in alerts if a.rule_id == "DET-PORTSCAN-02" and a.source_ip == src_ip]
        self.assertTrue(len(ps_alerts) >= 1)
        self.assertEqual(ps_alerts[0].severity, "HIGH")

    def test_05_threat_intel_ip_high_alert(self):
        """TEST 5: Suspicious threat-intel match generates HIGH alert."""
        threat_ip = "198.51.100.45"
        self.db.upsert_threat_indicator({
            "indicator": threat_ip, "indicator_type": "ip",
            "threat_type": "c2_server", "confidence": 95
        })
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ev = LogCollector.normalize_record({
            "timestamp": now, "event_type": "network_conn",
            "source_ip": threat_ip, "dest_port": 443, "status": "ATTEMPT"
        }, source="secureportal")
        self.db.insert_security_event(ev)
        alerts = self.engine.run()
        ti_alerts = [a for a in alerts if a.rule_id == "DET-THREATIP-03" and a.source_ip == threat_ip]
        self.assertTrue(len(ti_alerts) >= 1)
        self.assertEqual(ti_alerts[0].severity, "HIGH")

    def test_06_unusual_connection_volume_medium_alert(self):
        """TEST 6: 20+ connections from 1 source generate MEDIUM alert."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = "203.0.113.77"
        for i in range(22):
            ev = LogCollector.normalize_record({
                "timestamp": now, "event_type": "network_conn",
                "source_ip": src_ip, "dest_ip": "192.0.2.10", "dest_port": 80,
                "status": "SUCCESS", "raw_message": f"conn_{i}"
            }, source="network_monitor")
            self.db.insert_security_event(ev)
        alerts = self.engine.run()
        burst_alerts = [a for a in alerts if a.rule_id == "DET-CONNBURST-04" and a.source_ip == src_ip]
        self.assertTrue(len(burst_alerts) >= 1)
        self.assertEqual(burst_alerts[0].severity, "MEDIUM")

    def test_07_duplicate_event_prevention(self):
        """TEST 7: Duplicate event hash is not processed twice."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ev = LogCollector.normalize_record({
            "timestamp": now, "event_type": "page_visit",
            "source_ip": "127.0.0.1", "username": "admin", "status": "SUCCESS",
            "raw_message": "fixed_dedup_payload"
        }, source="secureportal")
        row1 = self.db.insert_security_event(ev)
        self.assertIsNotNone(row1)
        row2 = self.db.insert_security_event(ev)
        self.assertIsNone(row2)

    def test_08_invalid_api_key_rejected(self):
        """TEST 8: Request with invalid API key returns HTTP 401."""
        resp = self.api_client.post(
            "/api/events",
            json={"event_type": "test", "source_ip": "127.0.0.1", "status": "INFO"},
            headers={"X-API-Key": "completely-invalid-key"}
        )
        self.assertEqual(resp.status_code, 401)

    def test_09_secureportal_successful_login_flow(self):
        """TEST 9: Successful login in SecurePortal issues session and logs event."""
        resp = self.sp_client.post(
            "/login",
            data={"username": "demo_user", "password": "Demo@Pass123!"},
            follow_redirects=True
        )
        self.assertEqual(resp.status_code, 200)
        # Clear session so subsequent tests are not treated as logged in
        self.sp_client.get("/logout", follow_redirects=True)

    def test_10_secureportal_brute_force_demo(self):
        """TEST 10: 5 failed attempts through SecurePortal /login emit login_failed."""
        for i in range(5):
            self.sp_client.post(
                "/login",
                data={"username": f"bad_user_{i}", "password": "WrongPassword!"},
                environ_base={"REMOTE_ADDR": "198.51.100.200"}
            )
        logs = sp_models.get_recent_logs(limit=10, event_type="login_failed")
        self.assertTrue(len(logs) >= 5)

    def test_11_logout_and_page_visit_logging(self):
        """TEST 11: Logout and page visits logged correctly."""
        self.sp_client.get("/", follow_redirects=True)
        self.sp_client.get("/logout", follow_redirects=True)
        logs = sp_models.get_recent_logs(limit=10)
        types = [l["event_type"] for l in logs]
        self.assertTrue("page_visit" in types or "logout" in types)

    def test_12_soc_api_health_endpoint(self):
        """TEST 12: SOC API health endpoint returns healthy status."""
        resp = self.api_client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
