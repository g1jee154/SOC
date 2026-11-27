"""
app.py — SOC-in-a-Box Streamlit Dashboard
"""
import json
import pandas as pd
import streamlit as st
from config import DB_PATH
from core.database import Database
from core.threat_intel import ThreatIntelManager
from core.incident_manager import IncidentManager
from core.attack_simulator import AttackSimulator
from core.ingestor import LogCollector
from detection.engine import DetectionEngine
from detection.rules import RULE_REGISTRY
from ui.theme import inject_theme_css

st.set_page_config(page_title="SOC-in-a-Box | Detect Suspicious Activity", page_icon="🛡️", layout="wide")
inject_theme_css()


@st.cache_resource
def get_services():
    db = Database()
    ti = ThreatIntelManager(db)
    im = IncidentManager(db)
    sim = AttackSimulator(db)
    eng = DetectionEngine(db_path=str(DB_PATH), dedup_quiet_seconds=30)
    return db, ti, im, sim, eng


db, threat_intel, incident_mgr, simulator, det_engine = get_services()

with st.sidebar:
    st.markdown("## 🛡️ **SOC-IN-A-BOX**")
    st.caption("Detect Suspicious Activity")
    st.markdown("---")
    page = st.radio(
        "SOC NAVIGATION",
        ["Overview", "Live Monitoring", "Security Alerts", "Threat Intelligence", "Attack Simulator", "Incident Reports", "Settings"],
    )

if page == "Overview":
    st.title("🛡️ SOC Overview")
    events = db.get_recent_events(limit=500)
    alerts = det_engine.get_alerts(limit=500)
    incidents = incident_mgr.get_all_incidents()

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Events", db.get_events_count())
    c2.metric("Total Alerts", len(alerts))
    c3.metric("Critical Alerts", sum(1 for a in alerts if a["severity"] == "CRITICAL"))
    c4.metric("High Alerts", sum(1 for a in alerts if a["severity"] == "HIGH"))
    c5.metric("Active Incidents", sum(1 for i in incidents if i["status"] != "Closed"))
    c6.metric("Resolved Incidents", sum(1 for i in incidents if i["status"] == "Closed"))

    st.subheader("Recent Security Alerts")
    if alerts:
        st.dataframe(pd.DataFrame(alerts)[["timestamp", "rule_id", "severity", "alert_title", "source_ip", "incident_status"]].head(15), use_container_width=True)
    else:
        st.info("No alerts detected yet. Use Attack Simulator or SecurePortal to generate events.")

elif page == "Live Monitoring":
    st.title("📡 Live Monitoring & Log Ingestion")
    uploaded = st.file_uploader("Upload JSON or CSV security logs", type=["json", "csv"])
    if uploaded and st.button("Ingest Uploaded Logs"):
        records, msg, _ = LogCollector.parse_file(uploaded.read(), uploaded.name)
        res = db.insert_events_batch(records)
        det_engine.run()
        st.success(f"{msg} | Inserted: {res['inserted']}, Duplicates: {res['duplicates_skipped']}")

    events = db.get_recent_events(limit=100)
    if events:
        st.dataframe(pd.DataFrame(events)[["timestamp", "source", "event_type", "source_ip", "dest_ip", "dest_port", "username", "status", "description"]], use_container_width=True)
    else:
        st.info("No events recorded yet.")

elif page == "Security Alerts":
    st.title("🚨 Security Alerts")
    alerts = det_engine.get_alerts(limit=200)
    sev_filter = st.selectbox("Filter by Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    if sev_filter != "ALL":
        alerts = [a for a in alerts if a["severity"] == sev_filter]

    for a in alerts[:30]:
        with st.expander(f"[{a['severity']}] {a['rule_id']} — {a['alert_title']} | IP: {a['source_ip']} ({a['timestamp']})"):
            st.write(a["description"])
            st.json(json.loads(a["evidence_json"]))
            col1, col2 = st.columns(2)
            new_status = col1.selectbox("Status", ["NEW", "ACKNOWLEDGED", "RESOLVED"], index=["NEW", "ACKNOWLEDGED", "RESOLVED"].index(a["incident_status"]) if a["incident_status"] in ["NEW", "ACKNOWLEDGED", "RESOLVED"] else 0, key=f"st_{a['alert_id']}")
            if col2.button("Update Status", key=f"btn_{a['alert_id']}"):
                det_engine.update_alert_status(a["alert_id"], new_status)
                st.rerun()

elif page == "Threat Intelligence":
    st.title("🌐 Local Threat Intelligence")
    ti_list = threat_intel.get_all()
    st.dataframe(pd.DataFrame(ti_list), use_container_width=True)

elif page == "Attack Simulator":
    st.title("⚡ Controlled Attack Simulator")
    st.caption("Generates strictly synthetic events using RFC 5737 documentation IPs.")
    c1, c2, c3, c4, c5 = st.columns(5)
    report = None
    if c1.button("Brute-Force"):
        report = simulator.simulate_brute_force()
    if c2.button("Port Scan"):
        report = simulator.simulate_port_scan()
    if c3.button("Suspicious IP"):
        report = simulator.simulate_suspicious_ip()
    if c4.button("Conn Burst"):
        report = simulator.simulate_connection_burst()
    if c5.button("Normal Traffic"):
        report = simulator.simulate_normal_traffic()

    if report:
        new_alerts = det_engine.run()
        st.success(f"Executed {report.scenario_name}: Inserted {report.inserted_count} events.")
        if new_alerts:
            st.warning(f"Triggered {len(new_alerts)} alert(s): {[a.rule_id for a in new_alerts]}")
        else:
            st.info("No alerts triggered (expected for Normal Traffic or deduplicated window).")

elif page == "Incident Reports":
    st.title("📋 Incident Reports")
    incidents = incident_mgr.get_all_incidents()
    if incidents:
        df = pd.DataFrame(incidents)
        st.dataframe(df, use_container_width=True)
        st.download_button("Export CSV", df.to_csv(index=False), "soc_incidents.csv", "text/csv")
    else:
        st.info("No incidents created yet.")

elif page == "Settings":
    st.title("⚙️ Detection Rules & Settings")
    for r in RULE_REGISTRY.values():
        st.write(f"**{r.rule_id}** — {r.name} | Severity: `{r.severity}` | Threshold: `{r.threshold}` / `{r.window_seconds}s` | Active: `{r.is_active}`")
