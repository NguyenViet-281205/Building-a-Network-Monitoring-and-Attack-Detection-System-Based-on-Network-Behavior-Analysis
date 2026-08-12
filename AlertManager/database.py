"""
AlertManager Database
SQLite-based storage for IDS alerts with query/filter capabilities.
"""

import sqlite3
import os
import time
import threading
from typing import List, Optional, Dict, Any

from AlertManager.models import Alert, AlertStatus


class AlertDatabase:
    """Thread-safe SQLite database for alert storage and retrieval."""

    def __init__(self, db_path: str = "AlertManager/data/alerts.db"):
        self._db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._local = threading.local()
        # Initialize schema on the creating thread
        self._init_schema()

    def _get_conn(self) -> sqlite3.Connection:
        """Get a thread-local connection."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self._db_path)
            self._local.conn.row_factory = sqlite3.Row
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA busy_timeout=5000")
        return self._local.conn

    def _init_schema(self):
        conn = self._get_conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp REAL NOT NULL,
                alert_type TEXT NOT NULL,
                severity INTEGER NOT NULL,
                confidence REAL NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                protocol TEXT,
                flow_key TEXT,
                host_bin_label TEXT,
                host_bin_conf REAL,
                flow_bin_label TEXT,
                flow_bin_conf REAL,
                host_multi_label TEXT,
                host_multi_conf REAL,
                flow_multi_label TEXT,
                flow_multi_conf REAL,
                status INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
            ON alerts (timestamp DESC)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_severity
            ON alerts (severity)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_type
            ON alerts (alert_type)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_status
            ON alerts (status)
        """)
        conn.commit()

    # ─── WRITE ────────────────────────────────────────────

    def insert_alert(self, alert: Alert) -> Alert:
        """Insert a new alert into the database."""
        conn = self._get_conn()
        conn.execute("""
            INSERT INTO alerts (
                id, timestamp, alert_type, severity, confidence,
                src_ip, dst_ip, dst_port, protocol, flow_key,
                host_bin_label, host_bin_conf,
                flow_bin_label, flow_bin_conf,
                host_multi_label, host_multi_conf,
                flow_multi_label, flow_multi_conf,
                status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.id, alert.timestamp, alert.alert_type, alert.severity,
            alert.confidence, alert.src_ip, alert.dst_ip, alert.dst_port,
            alert.protocol, alert.flow_key,
            alert.host_bin_label, alert.host_bin_conf,
            alert.flow_bin_label, alert.flow_bin_conf,
            alert.host_multi_label, alert.host_multi_conf,
            alert.flow_multi_label, alert.flow_multi_conf,
            alert.status
        ))
        conn.commit()
        return alert

    def update_status(self, alert_id: str, status: AlertStatus) -> bool:
        """Update the status of an alert. Returns True if found."""
        conn = self._get_conn()
        cursor = conn.execute(
            "UPDATE alerts SET status = ? WHERE id = ?",
            (int(status), alert_id)
        )
        conn.commit()
        return cursor.rowcount > 0

    # ─── READ ─────────────────────────────────────────────

    def get_alert_by_id(self, alert_id: str) -> Optional[Alert]:
        """Get a single alert by its ID."""
        conn = self._get_conn()
        row = conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if row is None:
            return None
        return Alert.from_row(dict(row))

    def get_alerts(
        self,
        alert_type: Optional[str] = None,
        severity: Optional[int] = None,
        status: Optional[int] = None,
        search: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """
        Get alerts with optional filters and pagination.
        Returns {"alerts": [...], "total": int, "limit": int, "offset": int}.
        """
        conn = self._get_conn()
        where_clauses = []
        params = []

        if alert_type:
            where_clauses.append("alert_type = ?")
            params.append(alert_type)
        if severity is not None:
            where_clauses.append("severity = ?")
            params.append(severity)
        if status is not None:
            where_clauses.append("status = ?")
            params.append(status)
        if search:
            where_clauses.append(
                "(src_ip LIKE ? OR dst_ip LIKE ? OR flow_key LIKE ? OR alert_type LIKE ?)"
            )
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern, pattern])

        where_sql = ""
        if where_clauses:
            where_sql = "WHERE " + " AND ".join(where_clauses)

        # Total count
        total = conn.execute(
            f"SELECT COUNT(*) FROM alerts {where_sql}", params
        ).fetchone()[0]

        # Paginated results
        rows = conn.execute(
            f"SELECT * FROM alerts {where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            params + [limit, offset]
        ).fetchall()

        alerts = [Alert.from_row(dict(r)).to_dict() for r in rows]

        return {
            "alerts": alerts,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_recent_alerts(self, limit: int = 20) -> List[dict]:
        """Get the most recent alerts."""
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return [Alert.from_row(dict(r)).to_dict() for r in rows]

    # ─── STATISTICS ───────────────────────────────────────

    def get_stats_summary(self) -> dict:
        """Get overall alert statistics."""
        conn = self._get_conn()

        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

        # By severity
        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
        ).fetchall()
        by_severity = {row["severity"]: row["cnt"] for row in severity_rows}

        # By type
        type_rows = conn.execute(
            "SELECT alert_type, COUNT(*) as cnt FROM alerts GROUP BY alert_type ORDER BY cnt DESC"
        ).fetchall()
        by_type = {row["alert_type"]: row["cnt"] for row in type_rows}

        # By status
        status_rows = conn.execute(
            "SELECT status, COUNT(*) as cnt FROM alerts GROUP BY status"
        ).fetchall()
        by_status = {row["status"]: row["cnt"] for row in status_rows}

        # Alerts in last hour
        one_hour_ago = time.time() - 3600
        last_hour = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE timestamp > ?",
            (one_hour_ago,)
        ).fetchone()[0]

        # Critical count (NEW status only)
        critical_new = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity = 3 AND status = 0"
        ).fetchone()[0]

        return {
            "total": total,
            "by_severity": by_severity,
            "by_type": by_type,
            "by_status": by_status,
            "last_hour": last_hour,
            "critical_new": critical_new,
        }

    def get_timeline(self, hours: int = 24, bucket_minutes: int = 10) -> List[dict]:
        """
        Get alert counts grouped by time buckets for chart display.
        Returns list of {"time": epoch, "count": int, "by_severity": {...}}.
        """
        conn = self._get_conn()
        since = time.time() - (hours * 3600)
        bucket_seconds = bucket_minutes * 60

        rows = conn.execute(
            """
            SELECT
                CAST((timestamp / ?) AS INTEGER) * ? AS bucket,
                severity,
                COUNT(*) as cnt
            FROM alerts
            WHERE timestamp > ?
            GROUP BY bucket, severity
            ORDER BY bucket ASC
            """,
            (bucket_seconds, bucket_seconds, since)
        ).fetchall()

        # Aggregate into buckets
        buckets: Dict[int, dict] = {}
        for row in rows:
            b = row["bucket"]
            if b not in buckets:
                buckets[b] = {"time": b, "count": 0, "by_severity": {}}
            buckets[b]["count"] += row["cnt"]
            buckets[b]["by_severity"][row["severity"]] = row["cnt"]

        return list(buckets.values())
