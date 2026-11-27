"""
core/ingestor.py — Log Collector & Event Normalizer
"""
import json
import csv
import io
import hashlib
from datetime import datetime
from typing import List, Dict, Any, Tuple, Optional


class LogCollector:
    @staticmethod
    def calculate_event_hash(
        timestamp: str, source: str, event_type: str,
        source_ip: str, dest_ip: str, dest_port: int, username: str, raw_message: str
    ) -> str:
        payload = f"{timestamp}|{source}|{event_type}|{source_ip}|{dest_ip}|{dest_port}|{username}|{raw_message}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @classmethod
    def normalize_record(cls, raw: Dict[str, Any], source: str = "manual") -> Optional[Dict[str, Any]]:
        if not isinstance(raw, dict):
            return None
        ts = str(raw.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        ev_type = str(raw.get("event_type") or "generic_event")
        src_ip = str(raw.get("source_ip") or "127.0.0.1")
        dst_ip = str(raw.get("dest_ip") or "127.0.0.1")
        dst_port = int(raw.get("dest_port") or 0)
        username = str(raw.get("username") or "SYSTEM")
        raw_msg = str(raw.get("raw_message") or raw.get("description") or f"{ev_type} from {src_ip}")
        ev_hash = cls.calculate_event_hash(ts, source, ev_type, src_ip, dst_ip, dst_port, username, raw_msg)
        return {
            "timestamp": ts,
            "source": source,
            "event_type": ev_type,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "dest_port": dst_port,
            "protocol": str(raw.get("protocol") or "TCP"),
            "username": username,
            "status": str(raw.get("status") or "INFO"),
            "description": str(raw.get("description") or raw_msg),
            "raw_message": raw_msg,
            "event_hash": ev_hash,
        }

    @classmethod
    def parse_file(
        cls, file_input: Any, filename: Optional[str] = None, default_source: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], str, Dict[str, int]]:
        from pathlib import Path
        if isinstance(file_input, (str, Path)):
            p = Path(file_input)
            filename = filename or p.name
            content = p.read_bytes()
        else:
            content = file_input
            filename = filename or "uploaded"

        src_tag = default_source or f"file:{filename}"
        events: List[Dict[str, Any]] = []
        stats = {"total_read": 0, "valid": 0, "invalid": 0}
        text = content.decode("utf-8", errors="replace")

        try:
            if filename.lower().endswith(".json"):
                data = json.loads(text)
                if isinstance(data, list):
                    stats["total_read"] = len(data)
                    for item in data:
                        norm = cls.normalize_record(item, source=src_tag)
                        if norm:
                            events.append(norm)
                            stats["valid"] += 1
                        else:
                            stats["invalid"] += 1
            elif filename.lower().endswith(".csv"):
                reader = csv.DictReader(io.StringIO(text))
                rows = list(reader)
                stats["total_read"] = len(rows)
                for row in rows:
                    norm = cls.normalize_record(row, source=src_tag)
                    if norm:
                        events.append(norm)
                        stats["valid"] += 1
                    else:
                        stats["invalid"] += 1
            return events, f"Parsed {stats['valid']} events from {filename}", stats
        except Exception as exc:
            return [], f"Error parsing {filename}: {exc}", stats
