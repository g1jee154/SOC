"""
soc_client.py — SOC-in-a-Box REST API Client for SecurePortal
"""
import uuid
import logging
import collections
from datetime import datetime
from typing import Dict, Any, Optional
import requests
try:
    from secureportal.config import SOC_API_URL, SOC_API_KEY, SOC_TIMEOUT_SECONDS, SOC_MAX_RETRIES, PORT
    import secureportal.models as models
except ImportError:
    from config import SOC_API_URL, SOC_API_KEY, SOC_TIMEOUT_SECONDS, SOC_MAX_RETRIES, PORT
    import models

logger = logging.getLogger("SecurePortal.SOCClient")
_RECENT_TRANSMISSIONS = collections.deque(maxlen=50)


def get_client_ip(req) -> str:
    if not req:
        return "127.0.0.1"
    forwarded = req.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return req.headers.get("X-Real-IP", "").strip() or req.remote_addr or "127.0.0.1"


def check_soc_health() -> Dict[str, Any]:
    health_url = SOC_API_URL.rsplit("/", 1)[0] + "/health"
    start = datetime.now()
    try:
        resp = requests.get(health_url, timeout=2.0)
        ms = int((datetime.now() - start).total_seconds() * 1000)
        if resp.status_code == 200:
            data = resp.json()
            return {"online": True, "status_code": 200, "latency_ms": ms, "data": data, "message": f"Connected ({ms}ms) | SOC Events: {data.get('total_events', 0)}"}
        return {"online": False, "status_code": resp.status_code, "latency_ms": ms, "data": {}, "message": f"HTTP {resp.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"online": False, "status_code": 0, "latency_ms": 0, "data": {}, "message": f"Offline ({e.__class__.__name__})"}


def emit_security_event(
    event_type: str, username: Optional[str] = None, source_ip: str = "127.0.0.1",
    status: str = "INFO", description: str = "", method: str = "GET",
    path: str = "/", status_code: int = 200, custom_timestamp: Optional[str] = None
) -> Dict[str, Any]:
    event_id = str(uuid.uuid4())
    now_str = custom_timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    user_id = username.strip() if (username and str(username).strip()) else "ANONYMOUS"
    raw_msg = f"[SecurePortal] {event_type.upper()} user={user_id} ip={source_ip} method={method} path={path} status_code={status_code} status={status}: {description}"

    payload = {
        "event_id": event_id,
        "timestamp": now_str,
        "source": "secureportal",
        "event_type": event_type,
        "username": user_id,
        "source_ip": source_ip,
        "dest_ip": "127.0.0.1",
        "dest_port": PORT,
        "protocol": "HTTP",
        "status": status,
        "description": description,
        "raw_message": raw_msg,
        "metadata": {"method": method, "path": path, "status_code": status_code},
    }

    headers = {"Content-Type": "application/json", "X-API-Key": SOC_API_KEY}
    soc_transmitted = 0
    soc_response = ""
    alerts = []

    for attempt in range(1, SOC_MAX_RETRIES + 1):
        try:
            resp = requests.post(SOC_API_URL, json=payload, headers=headers, timeout=SOC_TIMEOUT_SECONDS)
            if resp.status_code in (200, 201):
                soc_transmitted = 1
                rj = resp.json()
                alerts = rj.get("alerts_triggered", [])
                soc_response = f"HTTP {resp.status_code} (Row #{rj.get('row_id')}, Alerts: {len(alerts)})"
                break
            soc_response = f"HTTP {resp.status_code}: {resp.text[:100]}"
        except requests.exceptions.RequestException as ex:
            soc_response = f"Attempt {attempt}/{SOC_MAX_RETRIES} Error: {ex.__class__.__name__}"

    models.record_portal_log(event_id, now_str, event_type, user_id, source_ip, method, path, status_code, status, description, soc_transmitted, soc_response)
    _RECENT_TRANSMISSIONS.appendleft({
        "event_id": event_id, "timestamp": now_str, "event_type": event_type,
        "username": user_id, "source_ip": source_ip, "status": status,
        "soc_transmitted": bool(soc_transmitted), "soc_response": soc_response, "alerts_triggered": alerts,
    })
    return {"event_id": event_id, "soc_transmitted": bool(soc_transmitted), "soc_response": soc_response, "alerts_triggered": alerts, "payload": payload}


def get_recent_transmissions() -> list:
    return list(_RECENT_TRANSMISSIONS)


def retry_untransmitted_events(limit: int = 50) -> Dict[str, Any]:
    untransmitted = models.get_untransmitted_logs(limit=limit)
    ok = 0
    fail = 0
    headers = {"Content-Type": "application/json", "X-API-Key": SOC_API_KEY}
    for row in untransmitted:
        payload = {
            "event_id": row["event_id"], "timestamp": row["timestamp"], "source": "secureportal",
            "event_type": row["event_type"], "username": row["username"], "source_ip": row["source_ip"],
            "dest_ip": "127.0.0.1", "dest_port": PORT, "protocol": "HTTP",
            "status": row["status"], "description": row["description"],
        }
        try:
            resp = requests.post(SOC_API_URL, json=payload, headers=headers, timeout=SOC_TIMEOUT_SECONDS)
            if resp.status_code in (200, 201):
                models.update_portal_log_soc_status(row["event_id"], 1, f"HTTP {resp.status_code} (Retried)")
                ok += 1
            else:
                models.update_portal_log_soc_status(row["event_id"], 0, f"HTTP {resp.status_code}")
                fail += 1
        except requests.exceptions.RequestException as ex:
            models.update_portal_log_soc_status(row["event_id"], 0, f"Retry Error: {ex.__class__.__name__}")
            fail += 1
    return {"total_queued": len(untransmitted), "retransmitted_success": ok, "retransmitted_failed": fail}
