"""
detection/severity.py
─────────────────────
Severity taxonomy and scoring for SOC-in-a-Box detection engine.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List

CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

ORDERED: List[str] = [CRITICAL, HIGH, MEDIUM, LOW, INFO]


@dataclass(frozen=True)
class SeverityMeta:
    level: str
    priority: int
    badge_colour: str
    sla_minutes: int
    investigation_note: str


SEVERITY_REGISTRY: Dict[str, SeverityMeta] = {
    CRITICAL: SeverityMeta(CRITICAL, 100, "#ef4444", 15, "Immediate containment required."),
    HIGH:     SeverityMeta(HIGH,     80,  "#f97316", 60, "Investigate promptly and validate scope."),
    MEDIUM:   SeverityMeta(MEDIUM,   50,  "#eab308", 240, "Review context and correlate."),
    LOW:      SeverityMeta(LOW,      20,  "#64748b", 1440, "Monitor and log for trend analysis."),
    INFO:     SeverityMeta(INFO,     10,  "#38bdf8", 0, "Informational baseline event."),
}


def is_valid(level: str) -> bool:
    return level in SEVERITY_REGISTRY


def get_meta(level: str) -> SeverityMeta:
    return SEVERITY_REGISTRY.get(level, SEVERITY_REGISTRY[INFO])
