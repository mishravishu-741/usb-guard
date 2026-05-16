"""
USB Guard - USB Monitor Engine
===============================
Detects USB insertion/removal events on Windows using:
  - win32api / win32con / win32file  (pywin32)  — drive detection
  - psutil                                       — disk partition polling
  - watchdog                                     — filesystem event watching

How it works:
  1. USBMonitor.start() launches a polling loop that compares
     the set of logical drives every second.
  2. When a new drive appears  → on_usb_inserted()
  3. When a drive disappears   → on_usb_removed()
  4. A watchdog FileSystemEventHandler is attached to each
     new drive to watch for suspicious files copied to it.
"""

import os
import time
import threading
import hashlib
import shutil
import logging
from datetime import datetime
from pathlib import Path

import psutil

# watchdog — cross-platform filesystem watching
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# pywin32 — Windows-specific drive queries (optional; falls back to psutil)
try:
    import win32api
    import win32con
    import win32file
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False
    logging.warning("pywin32 not available — using psutil fallback for drive detection")

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Risk classification
# ──────────────────────────────────────────────

# Extension → risk level mapping
EXT_RISK = {
    # Critical / High executables
    ".exe": "High", ".bat": "High", ".vbs": "High",
    ".ps1": "High", ".scr": "High", ".cmd": "High",
    ".dll": "High", ".msi": "High", ".jar": "High",
    ".js":  "High", ".jse": "High", ".wsf": "High",
    ".lnk": "High", ".pif": "High",
    # Medium — archives that may contain payloads
    ".zip": "Medium", ".rar": "Medium", ".7z": "Medium",
    ".tar": "Medium", ".gz": "Medium",
    # Low — common documents / media
    ".pdf": "Low",  ".doc": "Low",  ".docx": "Low",
    ".xls": "Low",  ".xlsx": "Low", ".ppt": "Low",
    ".txt": "Low",  ".csv": "Low",
    ".jpg": "Low",  ".png": "Low",  ".mp3": "Low",
}

SUSPICIOUS_EXTENSIONS = {ext for ext, level in EXT_RISK.items() if level in ("High", "Critical")}


def get_risk_level(filepath: str) -> str:
    """Return the risk level for a given file path based on extension."""
    ext = Path(filepath).suffix.lower()
    return EXT_RISK.get(ext, "Low")


def compute_md5(filepath: str, chunk_size: int = 65536) -> str:
    """Compute MD5 hash of a file for threat fingerprinting."""
    h = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
    except (PermissionError, FileNotFoundError):
        return "UNREADABLE"
    return h.hexdigest()


# ──────────────────────────────────────────────
# Filesystem watcher (watchdog handler)
# ──────────────────────────────────────────────

class USBFileWatcher(FileSystemEventHandler):
    """
    Watches a mounted USB drive for newly created/moved files.
    On detection of a suspicious extension, it:
      1. Logs the threat to the database
      2. Moves the file to the quarantine folder (if High/Critical)
    """

    def __init__(self, drive_letter: str, db, quarantine, device_name: str):
        super().__init__()
        self.drive_letter = drive_letter
        self.db           = db
        self.quarantine   = quarantine
        self.device_name  = device_name

    def on_created(self, event):
        if event.is_directory:
            return
        self._inspect(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        self._inspect(event.dest_path)

    def _inspect(self, filepath: str):
        """Evaluate a file; flag and quarantine if suspicious."""
        ext   = Path(filepath).suffix.lower()
        level = get_risk_level(filepath)

        logger.info(f"[SCAN] {filepath} — {level}")

        # Always log the file detection
        file_hash = compute_md5(filepath) if level != "Low" else "SKIPPED"
        file_size = self._get_size(filepath)

        threat_id = self.db.log_threat(
            filename    = Path(filepath).name,
            filepath    = filepath,
            extension   = ext,
            device_name = self.device_name,
            risk_level  = level,
            file_hash   = file_hash,
            file_size   = file_size,
            quarantined = False,
        )

        if level in ("High", "Critical"):
            logger.warning(f"[THREAT] {level.upper()} — {filepath}")
            self.db.log_event(
                event_type  = "THREAT",
                device_name = self.device_name,
                message     = f"Suspicious file detected: {Path(filepath).name} ({ext})",
                level       = "danger",
            )
            # Auto-quarantine
            dest = self.quarantine.quarantine_file(filepath, threat_id)
            if dest:
                self.db.mark_quarantined(threat_id, dest)
                logger.info(f"[QUARANTINE] Moved to {dest}")
                self.db.log_event(
                    event_type  = "QUARANTINE",
                    device_name = self.device_name,
                    message     = f"File quarantined: {Path(filepath).name} → /quarantine/",
                    level       = "warning",
                )
        elif level == "Medium":
            self.db.log_event(
                event_type  = "THREAT",
                device_name = self.device_name,
                message     = f"Medium-risk file detected: {Path(filepath).name}",
                level       = "warning",
            )

    @staticmethod
    def _get_size(filepath: str) -> str:
        try:
            b = os.path.getsize(filepath)
            if b < 1024:        return f"{b} B"
            if b < 1024**2:     return f"{b/1024:.1f} KB"
            if b < 1024**3:     return f"{b/1024**2:.1f} MB"
            return f"{b/1024**3:.1f} GB"
        except OSError:
            return "UNKNOWN"


# ──────────────────────────────────────────────
# Main USB Monitor
# ──────────────────────────────────────────────

class USBMonitor:
    """
    Core monitoring engine.

    Attributes:
        is_running (bool): Whether the monitor is active.
        _known_drives (set): Set of drive letters currently tracked.
        _observers (dict): drive_letter → watchdog.Observer
    """

    POLL_INTERVAL = 1.0  # seconds between drive-list checks

    def __init__(self, db, quarantine):
        self.db          = db
        self.quarantine  = quarantine
        self.is_running  = False
        self._known_drives: set[str] = set()
        self._observers: dict[str, Observer] = {}
        self._stop_event = threading.Event()

    # ── Public API ──────────────────────────────

    def start(self):
        """Begin polling for USB events."""
        if self.is_running:
            return
        self.is_running = True
        self._stop_event.clear()
        self._known_drives = self._get_usb_drives()
        logger.info(f"Monitor started. Current USB drives: {self._known_drives}")
        self._poll_loop()

    def stop(self):
        """Stop polling and detach all filesystem watchers."""
        self._stop_event.set()
        self.is_running = False
        for letter, obs in self._observers.items():
            obs.stop()
            obs.join()
            logger.info(f"Observer stopped for {letter}")
        self._observers.clear()

    # ── Drive detection ──────────────────────────

    def _get_usb_drives(self) -> set[str]:
        """
        Return a set of drive letters that correspond to removable USB media.
        Uses pywin32 when available; falls back to psutil.
        """
        drives = set()

        if HAS_WIN32:
            # win32file.GetDriveType returns DRIVE_REMOVABLE (2) for USB
            all_drives = win32api.GetLogicalDriveStrings().split("\x00")
            for drive in all_drives:
                if drive and win32file.GetDriveType(drive) == win32con.DRIVE_REMOVABLE:
                    drives.add(drive.rstrip("\\"))
        else:
            # psutil fallback — check removable-flag heuristic
            for part in psutil.disk_partitions():
                if "removable" in part.opts.lower() or part.fstype in ("FAT32", "exFAT", "FAT"):
                    drives.add(part.device.rstrip("\\").rstrip("/"))

        return drives

    def _get_drive_info(self, drive: str) -> dict:
        """Return volume label and serial for a drive."""
        info = {"name": drive, "vendor": "Unknown", "volume_label": ""}
        if HAS_WIN32:
            try:
                vol_info = win32api.GetVolumeInformation(drive + "\\")
                info["volume_label"] = vol_info[0] or drive
                info["serial"]       = hex(vol_info[1])
            except Exception:
                pass
        else:
            # No volume info without win32 — use partition data
            for part in psutil.disk_partitions():
                if part.device.startswith(drive):
                    info["volume_label"] = drive
        return info

    # ── Poll loop ────────────────────────────────

    def _poll_loop(self):
        """Main loop: compare current drives to known drives every second."""
        while not self._stop_event.is_set():
            current_drives = self._get_usb_drives()

            inserted = current_drives - self._known_drives
            removed  = self._known_drives - current_drives

            for drive in inserted:
                self._on_usb_inserted(drive)

            for drive in removed:
                self._on_usb_removed(drive)

            self._known_drives = current_drives
            time.sleep(self.POLL_INTERVAL)

    # ── Event handlers ───────────────────────────

    def _on_usb_inserted(self, drive: str):
        """Called when a new USB drive is detected."""
        info = self._get_drive_info(drive)
        label = info.get("volume_label") or drive

        logger.info(f"[INSERT] USB connected: {drive} — {label}")

        # Record in database
        device_id = self.db.log_device_insert(
            device_name  = label,
            drive_letter = drive,
            vendor       = info.get("vendor", "Unknown"),
            serial       = info.get("serial",  ""),
        )

        self.db.log_event(
            event_type  = "USB_INSERT",
            device_name = label,
            message     = f"USB device connected — {drive} ({label})",
            level       = "info",
        )

        # Attach watchdog observer to monitor file copies
        self._attach_watcher(drive, device_name=label)

    def _on_usb_removed(self, drive: str):
        """Called when a USB drive is unplugged."""
        logger.info(f"[REMOVE] USB removed: {drive}")

        self.db.log_device_remove(drive)
        self.db.log_event(
            event_type  = "USB_REMOVE",
            device_name = drive,
            message     = f"USB device removed — {drive}",
            level       = "info",
        )

        # Detach watchdog observer
        if drive in self._observers:
            self._observers[drive].stop()
            self._observers[drive].join()
            del self._observers[drive]
            logger.info(f"Watcher detached from {drive}")

    # ── Watchdog attachment ──────────────────────

    def _attach_watcher(self, drive: str, device_name: str):
        """Start a watchdog Observer on the given drive."""
        watch_path = drive if drive.endswith("\\") else drive + "\\"
        if not os.path.exists(watch_path):
            logger.warning(f"Drive {watch_path} not accessible — skipping watcher")
            return

        handler  = USBFileWatcher(drive, self.db, self.quarantine, device_name)
        observer = Observer()
        observer.schedule(handler, watch_path, recursive=True)
        observer.start()
        self._observers[drive] = observer
        logger.info(f"Watching {watch_path} for suspicious files")