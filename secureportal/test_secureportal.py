"""
test_secureportal.py — Automated Test Suite for SecurePortal
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

PORTAL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PORTAL_DIR))

import config
import models
import soc_client
from app import app


class SecurePortalTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_fd, cls.tmp_db = tempfile.mkstemp(suffix="_test_portal.db")
        os.close(cls.tmp_fd)
        config.DATABASE_PATH = Path(cls.tmp_db)
        models.DATABASE_PATH = Path(cls.tmp_db)
        models.init_db()
        app.config["TESTING"] = True
        cls.client = app.test_client()

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.tmp_db):
            os.remove(cls.tmp_db)

    def test_01_password_hashing(self):
        user = models.get_user_by_username("demo_user")
        self.assertIsNotNone(user)
        self.assertNotEqual(user["password_hash"], "Demo@Pass123!")
        self.assertIsNotNone(models.verify_user("demo_user", "Demo@Pass123!"))
        self.assertIsNone(models.verify_user("demo_user", "Wrong!"))

    def test_02_user_registration(self):
        resp = self.client.post("/register", data={
            "username": "new_tester", "email": "new@secureportal.local",
            "password": "Password123!", "confirm_password": "Password123!"
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNotNone(models.get_user_by_username("new_tester"))

    def test_03_successful_login_and_logout(self):
        resp = self.client.post("/login", data={"username": "demo_user", "password": "Demo@Pass123!"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.client.get("/logout", follow_redirects=True)

    def test_04_failed_login(self):
        self.client.post("/login", data={"username": "demo_user", "password": "WrongPassword!"}, follow_redirects=True)
        logs = models.get_recent_logs(limit=5, username="demo_user", event_type="login_failed")
        self.assertTrue(len(logs) >= 1)

    def test_05_unauthorized_access(self):
        self.client.get("/logout")
        resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        logs = models.get_recent_logs(limit=5, event_type="unauthorized_access")
        self.assertTrue(len(logs) >= 1)

    def test_06_demo_brute_force(self):
        resp = self.client.post("/demo/brute-force", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        logs = models.get_recent_logs(limit=10, event_type="login_failed")
        self.assertTrue(len(logs) >= 5)


if __name__ == "__main__":
    unittest.main()
