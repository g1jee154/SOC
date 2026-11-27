"""
detection/rules.py
──────────────────
Configurable rule definitions for the SOC-in-a-Box detection engine.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List, Optional
from detection import severity as sev


@dataclass
class DetectionRuleConfig:
    rule_id: str
    name: str
    description: str
    severity: str
    threshold: int
    window_seconds: int
    target_event_types: List[str]
    alert_title: str
    investigation_steps: List[str]
    is_active: bool = True


RULE_REGISTRY: Dict[str, DetectionRuleConfig] = {
    "DET-BRUTE-01": DetectionRuleConfig(
        rule_id="DET-BRUTE-01",
        name="Brute-Force Login Detection",
        description=(
            "Detects repeated failed authentication attempts from a single source IP. "
            "Five or more failures within 60 seconds indicate automated credential-stuffing "
            "or brute-force activity."
        ),
        severity=sev.CRITICAL,
        threshold=5,
        window_seconds=60,
        target_event_types=["auth_failure", "login_failure", "failed_login", "login_failed"],
        alert_title="Brute-Force Login Attack Detected",
        investigation_steps=[
            "Confirm that the source IP is external and not a legitimate NAT gateway.",
            "Review all destination accounts targeted in the same window.",
            "Check whether any attempt resulted in a subsequent 'login_success' event.",
            "Block the source IP at the perimeter firewall if confirmed malicious.",
        ],
    ),
    "DET-PORTSCAN-02": DetectionRuleConfig(
        rule_id="DET-PORTSCAN-02",
        name="Port Scan Reconnaissance",
        description=(
            "Detects systematic probing of multiple unique destination ports from one source. "
            "Ten or more distinct ports probed within 30 seconds is consistent with automated scanners."
        ),
        severity=sev.HIGH,
        threshold=10,
        window_seconds=30,
        target_event_types=["port_probe", "connection_attempt", "port_scan"],
        alert_title="Network Port Scan Reconnaissance Detected",
        investigation_steps=[
            "Identify whether the scanning IP belongs to an authorised vulnerability scanner.",
            "List all ports probed and determine which services are exposed.",
            "Apply a temporary block at the border firewall/IPS for unrecognised scanners.",
        ],
    ),
    "DET-THREATIP-03": DetectionRuleConfig(
        rule_id="DET-THREATIP-03",
        name="Local Threat-Intel IP Match",
        description=(
            "Flags network events where the source IP appears in the SOC's local threat "
            "intelligence list."
        ),
        severity=sev.HIGH,
        threshold=1,
        window_seconds=3600,
        target_event_types=[
            "network_conn", "auth_failure", "auth_success", "login_failed",
            "login_success", "port_probe", "connection_attempt", "generic_event",
        ],
        alert_title="Traffic with Local Threat-Intel Listed IP",
        investigation_steps=[
            "Cross-check the IP against external sources (VirusTotal, AbuseIPDB).",
            "Identify all internal hosts that communicated with this IP.",
            "Quarantine affected hosts if external validation confirms malicious activity.",
        ],
    ),
    "DET-CONNBURST-04": DetectionRuleConfig(
        rule_id="DET-CONNBURST-04",
        name="Unusual Connection Frequency",
        description=(
            "Detects abnormally high connection-event rates from one source IP to a single "
            "destination IP:port pair."
        ),
        severity=sev.MEDIUM,
        threshold=20,
        window_seconds=60,
        target_event_types=["network_conn", "connection_attempt"],
        alert_title="Unusual High-Frequency Connection Burst",
        investigation_steps=[
            "Verify whether the source is a known monitoring agent or load balancer.",
            "Review the destination service for signs of DoS impact.",
            "Apply rate-limiting at the perimeter if externally sourced.",
        ],
    ),
    "DET-NORMAL-05": DetectionRuleConfig(
        rule_id="DET-NORMAL-05",
        name="Normal Activity (No Alert)",
        description="Sentinel rule representing compliant/expected activity.",
        severity=sev.INFO,
        threshold=1,
        window_seconds=1,
        target_event_types=["*"],
        alert_title="",
        investigation_steps=[],
        is_active=False,
    ),
}


def get_active_rules() -> List[DetectionRuleConfig]:
    return [r for r in RULE_REGISTRY.values() if r.is_active]


def get_rule(rule_id: str) -> Optional[DetectionRuleConfig]:
    return RULE_REGISTRY.get(rule_id)
