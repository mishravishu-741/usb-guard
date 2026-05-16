"""
USB Guard - Flask Backend API
============================
Main application entry point. Provides REST endpoints for:
  - USB device logs
  - Threat logs
  - Real-time status
  - Quarantine management
  - Device activity

Run with:
    python app.py

API available at: http://localhost:5000
"""

from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
import threading
import os
import csv
import io
import logging
from datetime import datetime

from backend_database import Database
from backend_usb_monitor import USBMonitor
from backend_quarantine import QuarantineManager

# ──────────────────────────────────────────────
# Application setup
# ──────────────────────────────────────────────

app = Flask(__name__)
CORS(app)  # Allow React dev server (port 3000) to call Flask (port 5000)

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s — %(message)s",
    handlers=[
        logging.FileHandler("logs/usbguard.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Global singletons
db       = Database("database/usbguard.db")
quarantine = QuarantineManager(quarantine_dir="quarantine")
monitor  = USBMonitor(db=db, quarantine=quarantine)


# ──────────────────────────────────────────────
# API helpers
# ──────────────────────────────────────────────

def success(data, status=200):
    return jsonify({"status": "success", "data": data, "timestamp": datetime.utcnow().isoformat()}), status

def error(msg, status=400):
    return jsonify({"status": "error", "message": msg, "timestamp": datetime.utcnow().isoformat()}), status


# ──────────────────────────────────────────────
# Health / Status
# ──────────────────────────────────────────────

@app.route("/api/status", methods=["GET"])
def get_status():
    """Return current monitoring status and summary counts."""
    stats = db.get_summary_stats()
    return success({
        "monitoring":    monitor.is_running,
        "engine_version": "2.4.1",
        "db_connected":  True,
        "stats":         stats,
    })


# ──────────────────────────────────────────────
# USB Device logs
# ──────────────────────────────────────────────

@app.route("/api/devices", methods=["GET"])
def get_devices():
    """
    List all detected USB devices.
    Query params:
        status  — filter by 'connected' | 'removed'
        limit   — max rows (default 50)
        offset  — pagination offset (default 0)
    """
    status_filter = request.args.get("status")
    limit         = int(request.args.get("limit",  50))
    offset        = int(request.args.get("offset",  0))

    devices = db.get_devices(status=status_filter, limit=limit, offset=offset)
    return success(devices)


@app.route("/api/devices/<int:device_id>", methods=["GET"])
def get_device(device_id):
    """Return a single device record by ID."""
    device = db.get_device_by_id(device_id)
    if not device:
        return error("Device not found", 404)
    return success(device)


# ──────────────────────────────────────────────
# Threat logs
# ──────────────────────────────────────────────

@app.route("/api/threats", methods=["GET"])
def get_threats():
    """
    List all detected threat records.
    Query params:
        level     — filter by 'Low' | 'Medium' | 'High' | 'Critical'
        quarantined — '1' to show quarantined only
        search    — filename search string
        limit, offset — pagination
    """
    level       = request.args.get("level")
    quarantined = request.args.get("quarantined")
    search      = request.args.get("search", "")
    limit       = int(request.args.get("limit",  50))
    offset      = int(request.args.get("offset",  0))

    threats = db.get_threats(
        level=level,
        quarantined=(quarantined == "1") if quarantined else None,
        search=search,
        limit=limit,
        offset=offset,
    )
    return success(threats)


@app.route("/api/threats/<int:threat_id>", methods=["GET"])
def get_threat(threat_id):
    """Return a single threat record by ID."""
    threat = db.get_threat_by_id(threat_id)
    if not threat:
        return error("Threat not found", 404)
    return success(threat)


# ──────────────────────────────────────────────
# Event logs
# ──────────────────────────────────────────────

@app.route("/api/logs", methods=["GET"])
def get_logs():
    """
    Return event log entries (most recent first).
    Query params:
        type   — filter by event type (USB_INSERT, USB_REMOVE, THREAT, QUARANTINE)
        search — message search string
        limit, offset — pagination
    """
    log_type = request.args.get("type")
    search   = request.args.get("search", "")
    limit    = int(request.args.get("limit",  100))
    offset   = int(request.args.get("offset",  0))

    logs = db.get_logs(log_type=log_type, search=search, limit=limit, offset=offset)
    return success(logs)


@app.route("/api/logs/export", methods=["GET"])
def export_logs_csv():
    """Download all logs as a CSV file."""
    logs = db.get_logs(limit=10000)

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["id", "event_type", "device_name", "message", "level", "created_at"])
    writer.writeheader()
    writer.writerows(logs)
    output.seek(0)

    return send_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"usbguard_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )


# ──────────────────────────────────────────────
# Quarantine management
# ──────────────────────────────────────────────

@app.route("/api/quarantine", methods=["GET"])
def get_quarantine():
    """List all files currently in quarantine."""
    files = quarantine.list_files()
    return success(files)


@app.route("/api/quarantine/<int:file_id>", methods=["DELETE"])
def delete_quarantine(file_id):
    """Permanently delete a quarantined file by ID."""
    result = quarantine.delete_file(file_id)
    if not result:
        return error("File not found in quarantine", 404)
    db.log_event("QUARANTINE_DELETE", "System", f"Permanently deleted quarantined file ID {file_id}", "warning")
    return success({"deleted": True, "file_id": file_id})


@app.route("/api/quarantine/<int:file_id>/restore", methods=["POST"])
def restore_quarantine(file_id):
    """Restore a quarantined file to its original location (admin action)."""
    result = quarantine.restore_file(file_id)
    if not result:
        return error("Cannot restore file", 400)
    db.log_event("QUARANTINE_RESTORE", "System", f"Restored file ID {file_id} from quarantine", "info")
    return success({"restored": True})


# ──────────────────────────────────────────────
# Device activity chart data
# ──────────────────────────────────────────────

@app.route("/api/activity/hourly", methods=["GET"])
def get_hourly_activity():
    """Return hourly USB event counts for the past 24 hours (for charts)."""
    data = db.get_hourly_activity()
    return success(data)


@app.route("/api/activity/threat-distribution", methods=["GET"])
def get_threat_distribution():
    """Return threat level counts for the pie chart."""
    data = db.get_threat_distribution()
    return success(data)


# ──────────────────────────────────────────────
# Monitor control
# ──────────────────────────────────────────────

@app.route("/api/monitor/start", methods=["POST"])
def start_monitor():
    """Start the USB monitoring engine."""
    if monitor.is_running:
        return error("Monitor is already running")
    monitor.start()
    logger.info("Monitor started via API")
    return success({"monitoring": True})


@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitor():
    """Stop the USB monitoring engine."""
    monitor.stop()
    logger.info("Monitor stopped via API")
    return success({"monitoring": False})


# ──────────────────────────────────────────────
# Application startup
# ──────────────────────────────────────────────

if __name__ == "__main__":
    # Ensure all required directories exist
    for directory in ["database", "logs", "quarantine", "static", "templates"]:
        os.makedirs(directory, exist_ok=True)

    # Initialize database schema
    db.initialize()

    # Start USB monitor in background thread
    monitor_thread = threading.Thread(target=monitor.start, daemon=True)
    monitor_thread.start()
    logger.info("USB monitoring engine started")

    # Launch Flask dev server
    logger.info("Starting USB Guard API server on http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)