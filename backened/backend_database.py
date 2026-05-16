"""
USB Guard - Database Layer
==========================
Manages all SQLite interactions via a simple wrapper class.
Schema:
    devices   — USB device insertion/removal events
    threats   — detected suspicious file records
    logs      — general event log (USB_INSERT, USB_REMOVE, THREAT, QUARANTINE, etc.)
"""

import sqlite3
import logging
from datetime import datetime, timedelta
from contextlib import contextmanager
from typing import Optional

logger = logging.getLogger(__name__)


class Database:
    """
    Thin SQLite wrapper.  All public methods return plain Python dicts
    so they can be serialised directly to JSON by Flask.
    """

    def __init__(self, db_path: str = "database/usbguard.db"):
        self.db_path = db_path

    # ─────────────────────────────────────────────
    # Connection context manager
    # ─────────────────────────────────────────────

    @contextmanager
    def _conn(self):
        """Yield an open SQLite connection with row_factory set."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row          # rows act like dicts
        conn.execute("PRAGMA journal_mode=WAL") # better concurrency
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ─────────────────────────────────────────────
    # Schema initialisation
    # ─────────────────────────────────────────────

    def initialize(self):
        """Create tables if they don't exist."""
        with self._conn() as conn:
            conn.executescript("""
                -- Stores every USB device ever detected
                CREATE TABLE IF NOT EXISTS devices (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_name  TEXT    NOT NULL,
                    drive_letter TEXT    NOT NULL,
                    vendor       TEXT    DEFAULT 'Unknown',
                    serial       TEXT    DEFAULT '',
                    status       TEXT    DEFAULT 'connected',
                    inserted_at  TEXT    NOT NULL,
                    removed_at   TEXT,
                    created_at   TEXT    NOT NULL DEFAULT (datetime('now'))
                );

                -- Stores every suspicious/notable file detected
                CREATE TABLE IF NOT EXISTS threats (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename     TEXT    NOT NULL,
                    filepath     TEXT    NOT NULL,
                    extension    TEXT    NOT NULL,
                    device_name  TEXT    NOT NULL,
                    risk_level   TEXT    NOT NULL,
                    file_hash    TEXT    DEFAULT '',
                    file_size    TEXT    DEFAULT '',
                    quarantined  INTEGER DEFAULT 0,
                    quarantine_path TEXT DEFAULT '',
                    detected_at  TEXT    NOT NULL DEFAULT (datetime('now'))
                );

                -- General event log (all event types)
                CREATE TABLE IF NOT EXISTS logs (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type   TEXT    NOT NULL,
                    device_name  TEXT    NOT NULL,
                    message      TEXT    NOT NULL,
                    level        TEXT    DEFAULT 'info',
                    created_at   TEXT    NOT NULL DEFAULT (datetime('now'))
                );

                -- Indices for common query patterns
                CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
                CREATE INDEX IF NOT EXISTS idx_threats_level  ON threats(risk_level);
                CREATE INDEX IF NOT EXISTS idx_logs_type      ON logs(event_type);
                CREATE INDEX IF NOT EXISTS idx_logs_time      ON logs(created_at DESC);
            """)
        logger.info("Database schema initialised: %s", self.db_path)

    # ─────────────────────────────────────────────
    # Devices
    # ─────────────────────────────────────────────

    def log_device_insert(self, device_name: str, drive_letter: str,
                          vendor: str = "Unknown", serial: str = "") -> int:
        """Record a USB insertion and return the new row id."""
        now = datetime.utcnow().isoformat(sep=" ", timespec="seconds")
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO devices (device_name, drive_letter, vendor, serial, status, inserted_at)
                   VALUES (?, ?, ?, ?, 'connected', ?)""",
                (device_name, drive_letter, vendor, serial, now)
            )
            return cur.lastrowid

    def log_device_remove(self, drive_letter: str):
        """Mark a drive as removed and record the timestamp."""
        now = datetime.utcnow().isoformat(sep=" ", timespec="seconds")
        with self._conn() as conn:
            conn.execute(
                """UPDATE devices SET status='removed', removed_at=?
                   WHERE drive_letter=? AND status='connected'""",
                (now, drive_letter)
            )

    def get_devices(self, status: Optional[str] = None,
                    limit: int = 50, offset: int = 0) -> list[dict]:
        with self._conn() as conn:
            query  = "SELECT * FROM devices"
            params = []
            if status:
                query += " WHERE status=?"
                params.append(status)
            query += " ORDER BY inserted_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_device_by_id(self, device_id: int) -> Optional[dict]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
            return dict(row) if row else None

    # ─────────────────────────────────────────────
    # Threats
    # ─────────────────────────────────────────────

    def log_threat(self, filename: str, filepath: str, extension: str,
                   device_name: str, risk_level: str, file_hash: str = "",
                   file_size: str = "", quarantined: bool = False) -> int:
        """Record a detected threat and return the new row id."""
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO threats
                   (filename, filepath, extension, device_name, risk_level,
                    file_hash, file_size, quarantined)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (filename, filepath, extension, device_name, risk_level,
                 file_hash, file_size, int(quarantined))
            )
            return cur.lastrowid

    def mark_quarantined(self, threat_id: int, quarantine_path: str):
        """Update a threat record to reflect that it has been quarantined."""
        with self._conn() as conn:
            conn.execute(
                "UPDATE threats SET quarantined=1, quarantine_path=? WHERE id=?",
                (quarantine_path, threat_id)
            )

    def get_threats(self, level: Optional[str] = None,
                    quarantined: Optional[bool] = None,
                    search: str = "",
                    limit: int = 50, offset: int = 0) -> list[dict]:
        query  = "SELECT * FROM threats WHERE 1=1"
        params = []
        if level:
            query += " AND risk_level=?"
            params.append(level)
        if quarantined is not None:
            query += " AND quarantined=?"
            params.append(int(quarantined))
        if search:
            query += " AND (filename LIKE ? OR device_name LIKE ?)"
            params += [f"%{search}%", f"%{search}%"]
        query += " ORDER BY detected_at DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_threat_by_id(self, threat_id: int) -> Optional[dict]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM threats WHERE id=?", (threat_id,)).fetchone()
            return dict(row) if row else None

    # ─────────────────────────────────────────────
    # Event logs
    # ─────────────────────────────────────────────

    def log_event(self, event_type: str, device_name: str,
                  message: str, level: str = "info"):
        """Append a single event record to the log table."""
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO logs (event_type, device_name, message, level) VALUES (?, ?, ?, ?)",
                (event_type, device_name, message, level)
            )

    def get_logs(self, log_type: Optional[str] = None,
                 search: str = "",
                 limit: int = 100, offset: int = 0) -> list[dict]:
        query  = "SELECT * FROM logs WHERE 1=1"
        params = []
        if log_type:
            query += " AND event_type=?"
            params.append(log_type)
        if search:
            query += " AND (message LIKE ? OR device_name LIKE ?)"
            params += [f"%{search}%", f"%{search}%"]
        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    # ─────────────────────────────────────────────
    # Aggregate / chart data
    # ─────────────────────────────────────────────

    def get_summary_stats(self) -> dict:
        """Return counts for the dashboard stat cards."""
        with self._conn() as conn:
            total_devices    = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            connected        = conn.execute("SELECT COUNT(*) FROM devices WHERE status='connected'").fetchone()[0]
            total_threats    = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
            high_threats     = conn.execute("SELECT COUNT(*) FROM threats WHERE risk_level IN ('High','Critical')").fetchone()[0]
            quarantined      = conn.execute("SELECT COUNT(*) FROM threats WHERE quarantined=1").fetchone()[0]
            total_logs       = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        return {
            "total_devices":   total_devices,
            "connected":       connected,
            "total_threats":   total_threats,
            "high_threats":    high_threats,
            "quarantined":     quarantined,
            "total_logs":      total_logs,
        }

    def get_hourly_activity(self) -> list[dict]:
        """
        Return USB event counts grouped by hour for the past 24 hours.
        Used to populate the activity area chart.
        """
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT
                    strftime('%H:00', created_at) AS hour,
                    SUM(CASE WHEN event_type='USB_INSERT' THEN 1 ELSE 0 END) AS usb_events,
                    SUM(CASE WHEN event_type='THREAT'     THEN 1 ELSE 0 END) AS threats
                FROM logs
                WHERE created_at >= datetime('now', '-24 hours')
                GROUP BY hour
                ORDER BY hour ASC
            """).fetchall()
            return [dict(r) for r in rows]

    def get_threat_distribution(self) -> list[dict]:
        """Return threat counts grouped by risk level for the pie chart."""
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT risk_level AS level, COUNT(*) AS count
                FROM threats
                GROUP BY risk_level
                ORDER BY CASE risk_level
                    WHEN 'Critical' THEN 1 WHEN 'High'   THEN 2
                    WHEN 'Medium'   THEN 3 WHEN 'Low'    THEN 4
                    ELSE 5 END
            """).fetchall()
            return [dict(r) for r in rows]