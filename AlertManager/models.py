"""
AlertManager Data Models
Defines the Alert dataclass and severity mapping for IDS alerts.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import IntEnum
import time
import uuid


class AlertSeverity(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3


class AlertStatus(IntEnum):
    NEW = 0
    ACKNOWLEDGED = 1
    RESOLVED = 2


# Map FinalPredictionLabel name → AlertSeverity
_SEVERITY_MAP = {
    "Benign":     AlertSeverity.LOW,
    "Suspicious": AlertSeverity.MEDIUM,
    "SynScan":    AlertSeverity.HIGH,
    "UdpScan":    AlertSeverity.HIGH,
    "FullScan":   AlertSeverity.HIGH,
    "BruteForce": AlertSeverity.CRITICAL,
    "SynFlood":   AlertSeverity.CRITICAL,
    "UdpFlood":   AlertSeverity.CRITICAL,
}


def severity_from_label(label_name: str) -> AlertSeverity:
    """Map a FinalPredictionLabel name to an AlertSeverity level."""
    return _SEVERITY_MAP.get(label_name, AlertSeverity.MEDIUM)


@dataclass
class Alert:
    # Identity
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = field(default_factory=time.time)

    # Classification
    alert_type: str = ""          # FinalPredictionLabel name (e.g. "SynFlood")
    severity: int = AlertSeverity.MEDIUM
    confidence: float = 0.0

    # Network context
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    protocol: str = ""
    flow_key: str = ""

    # Model details
    host_bin_label: str = ""
    host_bin_conf: float = 0.0
    flow_bin_label: str = ""
    flow_bin_conf: float = 0.0
    host_multi_label: str = ""
    host_multi_conf: float = 0.0
    flow_multi_label: str = ""
    flow_multi_conf: float = 0.0

    # Status
    status: int = AlertStatus.NEW

    def to_dict(self) -> dict:
        """Convert to a JSON-serializable dictionary."""
        d = asdict(self)
        d["severity_name"] = AlertSeverity(self.severity).name
        d["status_name"] = AlertStatus(self.status).name
        return d

    @staticmethod
    def from_row(row: dict) -> "Alert":
        """Reconstruct an Alert from a database row dictionary."""
        return Alert(**{k: v for k, v in row.items()
                        if k in Alert.__dataclass_fields__})
