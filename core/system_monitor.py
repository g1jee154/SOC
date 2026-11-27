"""
core/system_monitor.py — Real-Time System & Network Telemetry Collector
"""
from datetime import datetime
from typing import Dict, Any, List
import psutil


def collect_system_metrics() -> Dict[str, Any]:
    """Collects CPU, memory, process count, and network connection metadata."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cpu_pct = psutil.cpu_percent(interval=0.2)
    mem = psutil.virtual_memory()

    processes: List[Dict[str, Any]] = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            processes.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    processes.sort(key=lambda x: x.get("memory_percent") or 0, reverse=True)

    connections: List[Dict[str, Any]] = []
    net_status = "OK"
    try:
        for c in psutil.net_connections(kind="inet")[:30]:
            connections.append({
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-",
                "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-",
                "status": c.status,
                "pid": c.pid,
            })
    except (psutil.AccessDenied, PermissionError):
        net_status = "Restricted (macOS permissions required for full socket table)"

    return {
        "timestamp": now,
        "cpu_percent": cpu_pct,
        "memory_percent": mem.percent,
        "memory_used_gb": round(mem.used / (1024 ** 3), 2),
        "memory_total_gb": round(mem.total / (1024 ** 3), 2),
        "process_count": len(processes),
        "top_processes": processes[:10],
        "connections": connections,
        "net_status": net_status,
    }
