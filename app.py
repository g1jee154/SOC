"""
app.py — SOC-in-a-Box Streamlit Dashboard
10-Page Enterprise Security Operations Center Dashboard
"""
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from datetime import datetime

from config import DB_PATH
from core.database import Database
from core.threat_intel import ThreatIntelManager
from core.incident_manager import IncidentManager
from core.attack_simulator import AttackSimulator
from core.ingestor import LogCollector
from core.system_monitor import collect_system_metrics
from detection.engine import DetectionEngine
from detection.rules import RULE_REGISTRY
from ui.theme import inject_theme_css

st.set_page_config(
    page_title="SOC-in-a-Box | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)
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
    st.caption("Intelligent Security Operations Center")
    st.markdown("---")
    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "System Monitoring",
            "Network Monitoring",
            "Security Events",
            "Alerts",
            "Incidents",
            "Detection Rules",
            "Attack Simulator",
            "Reports and Export",
            "Integration Status"
        ]
    )

    st.markdown("---")
    auto_refresh = st.toggle("⚡ Real-Time Auto-Refresh", value=True)
    if auto_refresh:
        refresh_sec = st.slider("Refresh interval (sec)", min_value=2, max_value=30, value=10)
        st.caption(f"Refreshing live every {refresh_sec}s")
        st.markdown(
            f'<meta http-equiv="refresh" content="{refresh_sec}">',
            unsafe_allow_html=True
        )

    if st.button("🗑️ Clear All Logs & Alerts"):
        db.clear_all_events_and_alerts()
        st.success("Cleared all SOC events, alerts & incidents!")
        st.rerun()

# ─────────────────────────────────────────────────────────────────────────────
# REAL-TIME CRITICAL ALERT POP-UP BANNER & TOAST NOTIFICATION
# ─────────────────────────────────────────────────────────────────────────────
all_alerts = det_engine.get_alerts(limit=50)
critical_alerts = [a for a in all_alerts if a["severity"] == "CRITICAL"]

if critical_alerts:
    latest_crit = critical_alerts[0]
    # Check if this alert was seen in this browser session
    last_seen_id = st.session_state.get("last_seen_crit_alert")
    if last_seen_id != latest_crit["alert_id"]:
        st.session_state["last_seen_crit_alert"] = latest_crit["alert_id"]
        st.toast(f"🚨 CRITICAL ALERT HIT: {latest_crit['alert_title']} from IP {latest_crit['source_ip']}!", icon="🚨")

    # Persistent prominent pulsating emergency banner at top of every page
    st.markdown(f"""
    <div style="
        background: linear-gradient(90deg, #991b1b, #dc2626);
        border: 2px solid #f87171;
        border-radius: 10px;
        padding: 16px 22px;
        margin-bottom: 24px;
        box-shadow: 0 0 25px rgba(239, 68, 68, 0.6);
        display: flex;
        align-items: center;
        justify-content: space-between;
        color: #ffffff;
        animation: pulse-banner 2s infinite;
    ">
        <div>
            <div style="font-size: 1.25rem; font-weight: 800; letter-spacing: 0.05em; display: flex; align-items: center; gap: 10px;">
                <span>🚨</span> CRITICAL SECURITY ALERT DETECTED!
            </div>
            <div style="font-size: 0.95rem; margin-top: 4px; color: #fee2e2;">
                <strong>Rule:</strong> {latest_crit['rule_id']} — {latest_crit['alert_title']} &bull;
                <strong>Attacker IP:</strong> <code style="background: rgba(0,0,0,0.3); padding: 2px 6px; border-radius: 4px; color: #fca5a5;">{latest_crit['source_ip']}</code> &bull;
                <strong>Time:</strong> {latest_crit['timestamp']} &bull;
                <strong>Events:</strong> {latest_crit['event_count']}
            </div>
        </div>
        <div style="background: rgba(0,0,0,0.35); padding: 6px 14px; border-radius: 6px; font-weight: 700; font-size: 0.85rem; border: 1px solid rgba(255,255,255,0.2);">
            ACTION REQUIRED
        </div>
    </div>
    <style>
        @keyframes pulse-banner {{
            0% {{ box-shadow: 0 0 15px rgba(239, 68, 68, 0.4); }}
            50% {{ box-shadow: 0 0 30px rgba(239, 68, 68, 0.8); }}
            100% {{ box-shadow: 0 0 15px rgba(239, 68, 68, 0.4); }}
        }}
    </style>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# 1. OVERVIEW PAGE
# ─────────────────────────────────────────────────────────────────────────────
if page == "Overview":
    st.title("🛡️ SOC Executive Overview")
    events = db.get_recent_events(limit=1000)
    alerts = det_engine.get_alerts(limit=500)
    incidents = incident_mgr.get_all_incidents()

    df_events = pd.DataFrame(events)
    df_alerts = pd.DataFrame(alerts)

    c1, c2, c3, c4, c5, c6, c7, c8 = st.columns(8)
    c1.metric("Total Events", db.get_events_count())
    c2.metric("Total Alerts", len(alerts))
    c3.metric("Critical", sum(1 for a in alerts if a["severity"] == "CRITICAL"))
    c4.metric("High", sum(1 for a in alerts if a["severity"] == "HIGH"))
    c5.metric("Medium", sum(1 for a in alerts if a["severity"] == "MEDIUM"))
    
    succ_logins = 0
    fail_logins = 0
    if not df_events.empty and "event_type" in df_events.columns:
        succ_logins = len(df_events[df_events["event_type"].isin(["auth_success", "login_success"])])
        fail_logins = len(df_events[df_events["event_type"].isin(["auth_failure", "login_failed"])])

    c6.metric("Successful Logins", succ_logins)
    c7.metric("Failed Logins", fail_logins)
    c8.metric("Active Incidents", sum(1 for i in incidents if i["status"] != "Closed"))

    st.markdown("---")

    # Charts Grid
    row1_c1, row1_c2 = st.columns(2)

    with row1_c1:
        st.subheader("📈 Security Events Over Time")
        if not df_events.empty and "timestamp" in df_events.columns:
            df_events["dt"] = pd.to_datetime(df_events["timestamp"], errors="coerce")
            timeline = df_events.dropna(subset=["dt"]).set_index("dt").resample("1min").size().reset_index(name="count")
            fig_time = px.line(timeline, x="dt", y="count", labels={"dt": "Time", "count": "Event Volume"}, template="plotly_dark")
            fig_time.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="#0b1120", plot_bgcolor="#111827")
            st.plotly_chart(fig_time, use_container_width=True)
        else:
            st.info("No timeline events yet.")

    with row1_c2:
        st.subheader("🚨 Alerts by Severity")
        if not df_alerts.empty and "severity" in df_alerts.columns:
            sev_counts = df_alerts["severity"].value_counts().reset_index()
            sev_counts.columns = ["severity", "count"]
            color_map = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#64748b", "INFO": "#38bdf8"}
            fig_sev = px.pie(sev_counts, names="severity", values="count", color="severity", color_discrete_map=color_map, hole=0.45)
            fig_sev.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="#0b1120")
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.info("No alerts generated yet.")

    row2_c1, row2_c2 = st.columns(2)
    with row2_c1:
        st.subheader("🌐 Events by Telemetry Source")
        if not df_events.empty and "source" in df_events.columns:
            src_counts = df_events["source"].value_counts().reset_index()
            src_counts.columns = ["source", "count"]
            fig_src = px.bar(src_counts, x="source", y="count", text="count", template="plotly_dark", color="source")
            fig_src.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="#0b1120", plot_bgcolor="#111827")
            st.plotly_chart(fig_src, use_container_width=True)
        else:
            st.info("No sources recorded yet.")

    with row2_c2:
        st.subheader("🔑 Authentication Ratio (Success vs. Failure)")
        auth_data = pd.DataFrame({
            "Result": ["Success", "Failure"],
            "Count": [succ_logins, fail_logins]
        })
        fig_auth = px.bar(auth_data, x="Result", y="Count", color="Result",
                          color_discrete_map={"Success": "#10b981", "Failure": "#ef4444"}, text="Count", template="plotly_dark")
        fig_auth.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="#0b1120", plot_bgcolor="#111827")
        st.plotly_chart(fig_auth, use_container_width=True)

    st.subheader("⚡ Latest Security Events")
    if not df_events.empty:
        st.dataframe(df_events[["timestamp", "source", "event_type", "source_ip", "username", "status", "description"]].head(10), use_container_width=True)

# ─────────────────────────────────────────────────────────────────────────────
# 2. SYSTEM MONITORING
# ─────────────────────────────────────────────────────────────────────────────
elif page == "System Monitoring":
    st.title("💻 Live System Telemetry (Psutil)")
    st.caption("Real-time host utilization metrics and process table.")

    if st.button("🔄 Refresh Telemetry"):
        st.rerun()

    metrics = collect_system_metrics()

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("CPU Utilization", f"{metrics['cpu_percent']}%")
    m2.metric("RAM Utilization", f"{metrics['memory_percent']}%")
    m3.metric("RAM Used", f"{metrics['memory_used_gb']} GB / {metrics['memory_total_gb']} GB")
    m4.metric("Active Processes", metrics["process_count"])

    # Gauge-like progress bars
    st.write("**CPU Load**")
    st.progress(min(100, int(metrics["cpu_percent"])))
    st.write("**Memory Load**")
    st.progress(min(100, int(metrics["memory_percent"])))

    st.subheader("Top Active Processes by Memory Consumption")
    if metrics["top_processes"]:
        df_proc = pd.DataFrame(metrics["top_processes"])
        st.dataframe(df_proc, use_container_width=True)

# ─────────────────────────────────────────────────────────────────────────────
# 3. NETWORK MONITORING
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Network Monitoring":
    st.title("🌐 Active Network Sockets & Connections")
    st.caption("Host network sockets captured via psutil.")

    metrics = collect_system_metrics()
    if metrics["net_status"] != "OK":
        st.warning(f"Telemetry Status: {metrics['net_status']}")

    if metrics["connections"]:
        df_net = pd.DataFrame(metrics["connections"])
        st.dataframe(df_net, use_container_width=True)
    else:
        st.info("No active sockets detected or elevated permissions required to read all connections.")

    st.subheader("Recent Ingested Network Traffic")
    events = db.get_recent_events(limit=200)
    net_events = [e for e in events if "conn" in e["event_type"] or "port" in e["event_type"]]
    if net_events:
        st.dataframe(pd.DataFrame(net_events)[["timestamp", "source", "event_type", "source_ip", "dest_ip", "dest_port", "protocol", "status"]], use_container_width=True)
    else:
        st.info("No network events recorded yet. Use the Attack Simulator to generate network traffic.")

# ─────────────────────────────────────────────────────────────────────────────
# 4. SECURITY EVENTS
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Security Events":
    st.title("📡 Security Event Ledger & Ingestion")

    with st.expander("📥 Ingest Log Files (JSON or CSV)"):
        uploaded = st.file_uploader("Select log file", type=["json", "csv"])
        if uploaded and st.button("Ingest Log"):
            records, msg, stats = LogCollector.parse_file(uploaded.read(), uploaded.name)
            res = db.insert_events_batch(records)
            det_engine.run()
            st.success(f"{msg} | Inserted: {res['inserted']}, Duplicates Skipped: {res['duplicates_skipped']}")

    events = db.get_recent_events(limit=500)
    if events:
        df_ev = pd.DataFrame(events)

        f_col1, f_col2, f_col3 = st.columns(3)
        types = ["ALL"] + sorted(list(df_ev["event_type"].dropna().unique()))
        sel_type = f_col1.selectbox("Filter Event Type", types)

        sources = ["ALL"] + sorted(list(df_ev["source"].dropna().unique()))
        sel_src = f_col2.selectbox("Filter Source", sources)

        search_kw = f_col3.text_input("Search IP or Username", "")

        filtered = df_ev.copy()
        if sel_type != "ALL":
            filtered = filtered[filtered["event_type"] == sel_type]
        if sel_src != "ALL":
            filtered = filtered[filtered["source"] == sel_src]
        if search_kw:
            filtered = filtered[
                filtered["source_ip"].str.contains(search_kw, case=False, na=False) |
                filtered["username"].str.contains(search_kw, case=False, na=False)
            ]

        st.dataframe(filtered[["timestamp", "source", "event_type", "source_ip", "dest_ip", "dest_port", "username", "status", "description"]], use_container_width=True)
    else:
        st.info("No security events stored in the database.")

# ─────────────────────────────────────────────────────────────────────────────
# 5. ALERTS PAGE
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Alerts":
    st.title("🚨 Correlation Alerts")
    alerts = det_engine.get_alerts(limit=300)

    f_col1, f_col2 = st.columns([1, 3])
    sev_sel = f_col1.selectbox("Filter Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    if sev_sel != "ALL":
        alerts = [a for a in alerts if a["severity"] == sev_sel]

    st.write(f"Showing **{len(alerts)}** detection alert(s):")

    for a in alerts[:30]:
        sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#64748b"}.get(a["severity"], "#38bdf8")
        with st.expander(f"[{a['severity']}] {a['rule_id']} — {a['alert_title']} | Source: {a['source_ip']} ({a['timestamp']})"):
            st.markdown(f"**Description:** {a['description']}")
            st.markdown(f"**Correlated Event Count:** `{a['event_count']}` | **Current Status:** `{a['incident_status']}`")

            c1, c2 = st.columns(2)
            with c1:
                st.write("**Forensic Evidence:**")
                try:
                    st.json(json.loads(a["evidence_json"]))
                except Exception:
                    st.write(a["evidence_json"])

            with c2:
                st.write("**Recommended Investigation Playbook:**")
                try:
                    steps = json.loads(a["investigation_steps"])
                    for s in steps:
                        st.write(f"- {s}")
                except Exception:
                    st.write(a["investigation_steps"])

            up_col1, up_col2 = st.columns([2, 1])
            new_st = up_col1.selectbox(
                "Update Alert Status",
                ["NEW", "ACKNOWLEDGED", "RESOLVED"],
                index=["NEW", "ACKNOWLEDGED", "RESOLVED"].index(a["incident_status"]) if a["incident_status"] in ["NEW", "ACKNOWLEDGED", "RESOLVED"] else 0,
                key=f"status_sel_{a['alert_id']}"
            )
            if up_col2.button("Save Status", key=f"btn_save_{a['alert_id']}"):
                det_engine.update_alert_status(a["alert_id"], new_st)
                st.success("Status updated!")
                st.rerun()

# ─────────────────────────────────────────────────────────────────────────────
# 6. INCIDENTS PAGE
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Incidents":
    st.title("📋 Incident Management & Triage")
    incidents = incident_mgr.get_all_incidents()

    with st.expander("➕ Open New Incident Case"):
        with st.form("new_inc_form"):
            t = st.text_input("Incident Title", "Suspicious Activity Investigation")
            s = st.selectbox("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
            notes = st.text_area("Initial Assessment Notes", "")
            submitted = st.form_submit_button("Create Incident")
            if submitted:
                alert_mock = {"alert_title": t, "severity": s, "description": notes}
                new_id = incident_mgr.create_from_alert(alert_mock)
                st.success(f"Incident {new_id} opened!")
                st.rerun()

    if incidents:
        df_inc = pd.DataFrame(incidents)
        st.dataframe(df_inc, use_container_width=True)

        st.subheader("Manage Active Incident")
        inc_ids = [i["incident_id"] for i in incidents]
        sel_inc = st.selectbox("Select Incident ID", inc_ids)
        c1, c2 = st.columns(2)
        new_inc_st = c1.selectbox("New Status", ["Open", "Investigating", "Contained", "Closed"])
        if c2.button("Update Incident Status"):
            incident_mgr.update_status(sel_inc, new_inc_st)
            st.success("Incident updated!")
            st.rerun()
    else:
        st.info("No incidents registered yet.")

# ─────────────────────────────────────────────────────────────────────────────
# 7. DETECTION RULES
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Detection Rules":
    st.title("⚙️ Detection Rules Engine Specification")
    st.caption("Configured correlation rules for threat identification.")

    for r in RULE_REGISTRY.values():
        with st.container():
            st.markdown(f"### {r.rule_id} — {r.name}")
            st.markdown(f"**Severity:** `{r.severity}` | **Threshold:** `{r.threshold}` events in `{r.window_seconds}`s | **Active:** `{r.is_active}`")
            st.markdown(f"**Target Event Types:** `{', '.join(r.target_event_types)}`")
            st.markdown(f"**Explanation:** {r.description}")
            st.markdown("---")

# ─────────────────────────────────────────────────────────────────────────────
# 8. ATTACK SIMULATOR
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Attack Simulator":
    st.title("⚡ Controlled Threat & Attack Simulator")
    st.caption("Generates deterministic synthetic events using RFC 5737 documentation IPs. Safe and strictly synthetic.")

    c1, c2, c3, c4, c5 = st.columns(5)
    report = None
    if c1.button("💥 Brute-Force (SSH)"):
        report = simulator.simulate_brute_force()
    if c2.button("🔍 Port Scan Sweep"):
        report = simulator.simulate_port_scan()
    if c3.button("⚠️ Suspicious Threat IP"):
        report = simulator.simulate_suspicious_ip()
    if c4.button("🌊 Connection Burst"):
        report = simulator.simulate_connection_burst()
    if c5.button("✅ Normal Traffic Baseline"):
        report = simulator.simulate_normal_traffic()

    if report:
        new_alerts = det_engine.run()
        st.success(f"Executed **{report.scenario_name}** | Source: `{report.source_ip}` → Target: `{report.target_ip}`")
        st.write(f"Inserted: **{report.inserted_count}** event(s) | Expected Rule: `{report.expected_rule_id or 'None'}` ({report.expected_severity})")

        if new_alerts:
            st.warning(f"🚨 Detection Engine Triggered {len(new_alerts)} Alert(s):")
            for a in new_alerts:
                st.markdown(f"- **[{a.severity}]** `{a.rule_id}`: {a.alert_title}")
        else:
            st.info("No new alerts triggered (baseline activity or alert deduplication quiet window active).")

# ─────────────────────────────────────────────────────────────────────────────
# 9. REPORTS AND EXPORT
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Reports and Export":
    st.title("📄 Incident & Forensic Reports")

    incidents = incident_mgr.get_all_incidents()
    events = db.get_recent_events(limit=1000)
    alerts = det_engine.get_alerts(limit=500)

    r_c1, r_c2, r_c3 = st.columns(3)
    if incidents:
        df_i = pd.DataFrame(incidents)
        r_c1.download_button("📥 Export Incidents (CSV)", df_i.to_csv(index=False), "soc_incidents.csv", "text/csv")
    if events:
        df_e = pd.DataFrame(events)
        r_c2.download_button("📥 Export Events (CSV)", df_e.to_csv(index=False), "soc_events.csv", "text/csv")
    if alerts:
        df_a = pd.DataFrame(alerts)
        r_c3.download_button("📥 Export Alerts (CSV)", df_a.to_csv(index=False), "soc_alerts.csv", "text/csv")

    st.subheader("Summary Forensic Statistics")
    st.write(f"- Total Ingested Events: **{len(events)}**")
    st.write(f"- Total Detected Alerts: **{len(alerts)}**")
    st.write(f"- Active Incidents: **{len(incidents)}**")

# ─────────────────────────────────────────────────────────────────────────────
# 10. INTEGRATION STATUS
# ─────────────────────────────────────────────────────────────────────────────
elif page == "Integration Status":
    st.title("🔌 SOC REST API & SecurePortal Integration")

    events = db.get_recent_events(limit=500)
    sp_events = [e for e in events if e.get("source") == "secureportal"]

    i_c1, i_c2, i_c3 = st.columns(3)
    i_c1.metric("API Port Binding", "5001")
    i_c2.metric("SecurePortal Events Ingested", len(sp_events))
    last_event_ts = sp_events[0]["timestamp"] if sp_events else "None"
    i_c3.metric("Last Received Event", last_event_ts)

    st.subheader("Recent SecurePortal Telemetry Stream")
    if sp_events:
        st.dataframe(pd.DataFrame(sp_events)[["timestamp", "event_type", "username", "source_ip", "status", "description"]].head(25), use_container_width=True)
    else:
        st.info("No events received from SecurePortal yet. Visit http://127.0.0.1:5000 to interact with SecurePortal.")
