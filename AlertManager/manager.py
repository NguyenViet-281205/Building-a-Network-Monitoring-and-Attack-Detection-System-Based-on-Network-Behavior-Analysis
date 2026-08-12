"""
AlertManager Core
Bridges IDS detection results → Alert storage → Real-time WebSocket broadcast.
"""

import time
import json
import asyncio
import threading
from typing import Optional, Callable

from AlertManager.models import Alert, AlertSeverity, AlertStatus, severity_from_label
from AlertManager.database import AlertDatabase


class AlertManager:
    """
    Central alert manager for the IDS.

    Usage:
        manager = AlertManager()
        manager.create_alert(final_label, confidence, host_features, flow_features, ...)
    """

    def __init__(self, db_path: str = "AlertManager/data/alerts.db"):
        self.db = AlertDatabase(db_path)
        self._broadcast_callback: Optional[Callable] = None
        self._start_time = time.time()
        print("AlertManager initialized.")

    def set_broadcast_callback(self, callback: Callable):
        """
        Register a callback function that will be called with alert dict
        whenever a new alert is created. Used by WebSocket manager.
        """
        self._broadcast_callback = callback

    def create_alert(
        self,
        final_label_name: str,
        confidence: float,
        src_ip: str = "",
        dst_ip: str = "",
        dst_port: int = 0,
        protocol: str = "",
        flow_key_str: str = "",
        host_bin_label: str = "",
        host_bin_conf: float = 0.0,
        flow_bin_label: str = "",
        flow_bin_conf: float = 0.0,
        host_multi_label: str = "",
        host_multi_conf: float = 0.0,
        flow_multi_label: str = "",
        flow_multi_conf: float = 0.0,
    ) -> Alert:
        """
        Create a new alert from IDS detection results.
        Saves to database and broadcasts via WebSocket.
        """
        severity = severity_from_label(final_label_name)

        alert = Alert(
            timestamp=time.time(),
            alert_type=final_label_name,
            severity=int(severity),
            confidence=confidence,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            flow_key=flow_key_str,
            host_bin_label=host_bin_label,
            host_bin_conf=host_bin_conf,
            flow_bin_label=flow_bin_label,
            flow_bin_conf=flow_bin_conf,
            host_multi_label=host_multi_label,
            host_multi_conf=host_multi_conf,
            flow_multi_label=flow_multi_label,
            flow_multi_conf=flow_multi_conf,
        )

        # Save to database
        self.db.insert_alert(alert)

        # Broadcast via WebSocket callback
        if self._broadcast_callback:
            try:
                self._broadcast_callback(alert.to_dict())
            except Exception as e:
                print(f"WebSocket broadcast error: {e}")

        return alert

    def get_recent_alerts(self, limit: int = 20):
        return self.db.get_recent_alerts(limit)

    def get_alerts(self, **kwargs):
        return self.db.get_alerts(**kwargs)

    def get_alert_by_id(self, alert_id: str):
        alert = self.db.get_alert_by_id(alert_id)
        if alert:
            return alert.to_dict()
        return None

    def update_alert_status(self, alert_id: str, status: AlertStatus) -> bool:
        return self.db.update_status(alert_id, status)

    def get_statistics(self):
        return self.db.get_stats_summary()

    def get_timeline(self, hours: int = 24, bucket_minutes: int = 10):
        return self.db.get_timeline(hours, bucket_minutes)

    def get_system_status(self) -> dict:
        uptime = time.time() - self._start_time
        stats = self.db.get_stats_summary()
        return {
            "status": "running",
            "uptime_seconds": round(uptime, 1),
            "uptime_human": self._format_uptime(uptime),
            "total_alerts": stats["total"],
            "critical_new": stats["critical_new"],
            "alerts_last_hour": stats["last_hour"],
        }

    @staticmethod
    def _format_uptime(seconds: float) -> str:
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = int(seconds % 60)
        if hours > 0:
            return f"{hours}h {minutes}m {secs}s"
        elif minutes > 0:
            return f"{minutes}m {secs}s"
        return f"{secs}s"
