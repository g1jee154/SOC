"""
config.py — Configuration for SOC-in-a-Box
"""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "soc_database.db"
THREAT_INTEL_FILE = DATA_DIR / "threat_intel.json"
