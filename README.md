# SOC in a Box – Intelligent Security Operations Center & SecurePortal

**SOC in a Box** is an enterprise-grade Security Operations Center (SOC) monitoring and detection platform for college project demonstration. It features real-time telemetry collection, rule correlation (Brute-Force, Port Scan, Threat Intel, Connection Burst), case management, and an interactive 10-page Streamlit dashboard.

It includes **SecurePortal**, a separate target authentication web application that transmits structured audit events (`login_success`, `login_failed`, `logout`, `user_registered`, `page_visit`, `unauthorized_access`) to the SOC REST API for real-time analysis.

---

## 🏗️ Architecture

```
┌─────────────────────────────────┐           POST /api/events          ┌─────────────────────────────────┐
│          SECUREPORTAL           │ ──────────────────────────────────► │          SOC IN A BOX           │
│     (Target Monitored App)      │       Headers: X-API-Key: <key>     │       (Defensive Platform)      │
│                                 │       Payload: Structured Event     │                                 │
│ • Flask Web App (Port 5000)     │                                     │ • REST API (Port 5001)          │
│ • PBKDF2/Scrypt Passwords       │                                     │ • SQLite (soc_database.db)      │
│ • Sliding-Window Rate Limiting  │                                     │ • Detection Engine (4 Rules)    │
│ • Local SQLite Audit Ledger     │                                     │ • Psutil System Telemetry       │
│ • Safe Retries & Offline Queue  │                                     │ • 10-Page Streamlit (Port 8501) │
└─────────────────────────────────┘                                     └─────────────────────────────────┘
```

---

## 📁 Project Directory Structure

```
SOC/
├── app.py                      # 10-Page Streamlit SOC Dashboard
├── soc_api.py                  # Flask Ingestion REST API (Port 5001)
├── config.py                   # Central database & threat intel paths
├── requirements.txt            # Dependency manifest
├── README.md                   # Complete documentation
├── .env.example                # Example environment configuration
├── .gitignore                  # Git ignore rules
├── start_all.sh                # Single script to launch all 3 services
│
├── core/
│   ├── database.py             # SQLite CRUD (WAL mode, parameterized queries)
│   ├── models.py               # SecurityEvent, Incident, Rule dataclasses
│   ├── ingestor.py             # JSON/CSV file log parser & event normalizer
│   ├── attack_simulator.py     # 5 controlled simulation scenarios (RFC 5737 IPs)
│   ├── threat_intel.py         # Local threat intelligence IP feed manager
│   ├── incident_manager.py     # Incident triage & case management
│   └── system_monitor.py       # Psutil CPU, RAM, process & socket telemetry
│
├── detection/
│   ├── engine.py               # Real-time SQL correlation engine & deduplication
│   ├── rules.py                # Detection rules config & investigation playbooks
│   └── severity.py             # CRITICAL / HIGH / MEDIUM / LOW / INFO taxonomy
│
├── secureportal/
│   ├── app.py                  # Target Flask web app (Port 5000)
│   ├── config.py               # SecurePortal environment & rate limits
│   ├── models.py               # SecurePortal user DB (PBKDF2/Scrypt)
│   ├── soc_client.py           # REST client with retries & offline queue
│   ├── test_secureportal.py    # SecurePortal automated unit test suite
│   ├── templates/              # Base, Home, Login, Register, Dashboard, Activity, Demo
│   └── static/                 # CSS theme (dark navy) & JavaScript utilities
│
└── tests/
    ├── test_detection.py       # Detection engine & ingestion unit tests
    └── test_full_soc_suite.py  # Complete 12-test requirement verification suite
```

---

## 🎯 Detection Rules Matrix

| Rule ID | Rule Name | Severity | Condition | Window | Playbook Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`DET-BRUTE-01`** | Brute-Force Login Detection | 🔴 **CRITICAL** | ≥ 5 failed logins from same source IP | 60 sec | Identify accounts, check for follow-up success, perimeter block. |
| **`DET-PORTSCAN-02`** | Port Scan Reconnaissance | 🟠 **HIGH** | ≥ 10 unique destination ports probed | 30 sec | Determine exposed services, block scanner IP. |
| **`DET-THREATIP-03`** | Local Threat Intel Match | 🟠 **HIGH** | Source IP matches local threat list | 3600 sec | Cross-reference external feeds, isolate internal host. |
| **`DET-CONNBURST-04`** | Unusual Connection Volume | 🟡 **MEDIUM** | ≥ 20 connections from same IP:port | 60 sec | Check monitoring/CDN, inspect for DoS impact. |

---

## 🚀 Quick Start Guide

### 1. Installation
```bash
cd /Users/jeevan/Documents/PROGRAMMING/SOC
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Launch All 3 Services
```bash
./start_all.sh
```

Or run individually in separate terminals:
```bash
# Terminal 1: SOC REST Ingestion API (Port 5001)
python3 soc_api.py --port 5001

# Terminal 2: SOC Streamlit Dashboard (Port 8501)
streamlit run app.py --server.port 8501

# Terminal 3: SecurePortal Monitored App (Port 5000)
cd secureportal && python3 app.py
```

### 3. Service Access
- **SecurePortal Web App**: [http://127.0.0.1:5000](http://127.0.0.1:5000)
- **SOC API Health**: [http://127.0.0.1:5001/api/health](http://127.0.0.1:5001/api/health)
- **SOC Streamlit Dashboard**: [http://localhost:8501](http://localhost:8501)

---

## 🧪 Testing

Run the complete automated test suite (23 tests across 3 suites):
```bash
# Complete 12-requirement verification test
python3 tests/test_full_soc_suite.py

# Detection rules & file ingestion test
python3 tests/test_detection.py

# SecurePortal application test
python3 secureportal/test_secureportal.py
```

---

## 🎬 Live Demonstration Workflow (College Viva)

1. Open **SecurePortal** at `http://127.0.0.1:5000`.
2. Log in using `demo_user` / `Demo@Pass123!`. Notice the green navbar pill (`SOC: ONLINE`).
3. Log out.
4. Go to `http://127.0.0.1:5000/admin/monitoring` and click **🚀 Submit 5 Failed Logins to /login**.
5. Switch to the **SOC Streamlit Dashboard** at `http://localhost:8501`.
6. Open **Overview** or **Security Events**: View the 5 failed login records.
7. Open **Alerts**: Inspect the newly generated **🔴 CRITICAL `DET-BRUTE-01`** alert with forensic evidence and playbooks!
