"""
soc_api.py — REST API receiver endpoint for SOC-in-a-Box
"""
import sys
import os
import argparse
from pathlib import Path
from datetime import datetime
from flask import Flask, request, jsonify

SOC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SOC_DIR))

from config import DB_PATH
from core.database import Database
from core.ingestor import LogCollector
from core.models import SecurityEvent
from detection.engine import DetectionEngine

app = Flask("SOC_API_Receiver")
SOC_API_KEY = os.environ.get("SOC_API_KEY", "soc-secret-key-2026")

db = Database(db_path=DB_PATH)
det_engine = DetectionEngine(db_path=str(DB_PATH), dedup_quiet_seconds=30)


def verify_api_key(req) -> bool:
    key = req.headers.get("X-API-Key") or req.headers.get("Authorization", "").replace("Bearer ", "").strip()
    if not key:
        key = req.args.get("api_key")
    return key == SOC_API_KEY


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "SOC-in-a-Box Ingestion REST API",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_events": db.get_events_count(),
        "total_alerts": det_engine.get_alert_count(),
    }), 200


@app.route("/api/events", methods=["POST"])
def receive_event():
    if not verify_api_key(request):
        return jsonify({"error": "Unauthorized", "message": "Invalid or missing SOC API Key"}), 401

    payload = request.get_json(silent=True)
    if not payload:
        return jsonify({"error": "Bad Request", "message": "Expected JSON payload"}), 400

    required_fields = ["event_type", "source_ip", "status"]
    missing = [f for f in required_fields if f not in payload or not str(payload[f]).strip()]
    if missing:
        return jsonify({"error": "Validation Error", "missing_fields": missing}), 422

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    timestamp = payload.get("timestamp") or now_str
    source = payload.get("source", "secureportal")
    event_type = payload.get("event_type", "generic_event")
    source_ip = payload.get("source_ip", request.remote_addr or "127.0.0.1")
    dest_ip = payload.get("dest_ip", "127.0.0.1")
    dest_port = int(payload.get("dest_port", 5000))
    protocol = payload.get("protocol", "HTTP")
    username = payload.get("username", "ANONYMOUS")
    status = payload.get("status", "INFO")
    description = payload.get("description", f"{event_type} event from {source}")
    event_id = payload.get("event_id")

    raw_message = payload.get("raw_message") or f"[{source}] {event_type} user={username} ip={source_ip} status={status}: {description}"
    event_hash = payload.get("event_hash") or LogCollector.calculate_event_hash(
        timestamp=timestamp, source=source, event_type=event_type,
        source_ip=source_ip, dest_ip=dest_ip, dest_port=dest_port,
        username=username, raw_message=raw_message,
    )

    ev = SecurityEvent(
        timestamp=timestamp, source=source, event_type=event_type,
        source_ip=source_ip, dest_ip=dest_ip, dest_port=dest_port,
        protocol=protocol, username=username, status=status,
        description=description, raw_message=raw_message, event_hash=event_hash,
    )

    row_id = db.insert_security_event(ev.to_dict())
    is_duplicate = row_id is None

    new_alerts = det_engine.run()
    alert_summaries = [
        {"alert_id": a.alert_id, "rule_id": a.rule_id, "severity": a.severity, "title": a.alert_title, "source_ip": a.source_ip}
        for a in new_alerts
    ]

    return jsonify({
        "status": "success",
        "row_id": row_id,
        "is_duplicate": is_duplicate,
        "event_id": event_id,
        "alerts_triggered_count": len(new_alerts),
        "alerts_triggered": alert_summaries,
    }), 201


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC-in-a-Box REST Ingestion API")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--host", type=str, default="127.0.0.1")
    args = parser.parse_args()
    print(f"🚀 Starting SOC-in-a-Box REST API receiver on http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False)
