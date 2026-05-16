"""
USB Guard - Quarantine Manager
================================
Handles moving suspicious files to an isolated quarantine folder.
Quarantined files are:
  1. Renamed with a .quarantine extension so they cannot execute.
  2. Tracked in a local index (quarantine_index.json).
  3. Retrievable only through this manager (restore / delete).

The quarantine directory defaults to  ./quarantine/
"""

import os
import json
import shutil
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)

QUARANTINE_INDEX = "quarantine/quarantine_index.json"


class QuarantineManager:
    """
    Manages the quarantine vault.

    Usage:
        qm = QuarantineManager("quarantine")
        dest = qm.quarantine_file("/path/to/malware.exe", threat_id=42)
        qm.delete_file(42)
    """

    def __init__(self, quarantine_dir: str = "quarantine"):
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self._index: dict = self._load_index()

    # ─────────────────────────────────────────────
    # Index helpers
    # ─────────────────────────────────────────────

    def _load_index(self) -> dict:
        """Load the quarantine index from JSON, or return empty dict."""
        if Path(QUARANTINE_INDEX).exists():
            try:
                with open(QUARANTINE_INDEX) as f:
                    return json.load(f)
            except json.JSONDecodeError:
                logger.warning("Quarantine index corrupted — starting fresh")
        return {}

    def _save_index(self):
        """Persist the in-memory index to disk."""
        with open(QUARANTINE_INDEX, "w") as f:
            json.dump(self._index, f, indent=2)

    # ─────────────────────────────────────────────
    # Core operations
    # ─────────────────────────────────────────────

    def quarantine_file(self, source_path: str, threat_id: int) -> Optional[str]:
        """
        Move source_path to the quarantine directory.
        The file is renamed to  <threat_id>_<original_name>.quarantine
        so it cannot accidentally execute.

        Returns the quarantine destination path, or None on failure.
        """
        src = Path(source_path)
        if not src.exists():
            logger.warning(f"[QUARANTINE] Source not found: {source_path}")
            return None

        dest_name = f"{threat_id}_{src.name}.quarantine"
        dest      = self.quarantine_dir / dest_name

        try:
            shutil.move(str(src), str(dest))
            logger.info(f"[QUARANTINE] {src.name} → {dest_name}")
        except (PermissionError, OSError) as e:
            logger.error(f"[QUARANTINE] Failed to move {src}: {e}")
            return None

        # Record in index
        self._index[str(threat_id)] = {
            "threat_id":     threat_id,
            "original_name": src.name,
            "original_path": str(src),
            "quarantine_path": str(dest),
            "quarantined_at": datetime.utcnow().isoformat(sep=" ", timespec="seconds"),
        }
        self._save_index()
        return str(dest)

    def list_files(self) -> list[dict]:
        """
        Return all quarantined file records.
        Includes a 'size' field computed from disk.
        """
        result = []
        for key, entry in self._index.items():
            qpath = Path(entry["quarantine_path"])
            size  = "DELETED"
            if qpath.exists():
                b = qpath.stat().st_size
                if b < 1024:     size = f"{b} B"
                elif b < 2**20:  size = f"{b/1024:.1f} KB"
                else:            size = f"{b/2**20:.1f} MB"
            result.append({**entry, "size": size, "on_disk": qpath.exists()})
        return sorted(result, key=lambda x: x["quarantined_at"], reverse=True)

    def delete_file(self, threat_id: int) -> bool:
        """
        Permanently delete a quarantined file.
        Returns True on success, False if file not found in index.
        """
        key = str(threat_id)
        if key not in self._index:
            logger.warning(f"[QUARANTINE] Delete: threat_id {threat_id} not in index")
            return False

        qpath = Path(self._index[key]["quarantine_path"])
        if qpath.exists():
            try:
                qpath.unlink()
                logger.info(f"[QUARANTINE] Permanently deleted: {qpath.name}")
            except OSError as e:
                logger.error(f"[QUARANTINE] Cannot delete {qpath}: {e}")
                return False

        del self._index[key]
        self._save_index()
        return True

    def restore_file(self, threat_id: int) -> bool:
        """
        Restore a quarantined file to its original location.
        NOTE: This is an admin action — use with caution!
        Returns True on success.
        """
        key = str(threat_id)
        if key not in self._index:
            logger.warning(f"[QUARANTINE] Restore: threat_id {threat_id} not in index")
            return False

        entry  = self._index[key]
        qpath  = Path(entry["quarantine_path"])
        origin = Path(entry["original_path"])

        if not qpath.exists():
            logger.error(f"[QUARANTINE] Quarantine file missing: {qpath}")
            return False

        try:
            origin.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(qpath), str(origin))
            logger.warning(f"[QUARANTINE] RESTORED: {origin}")
        except OSError as e:
            logger.error(f"[QUARANTINE] Restore failed: {e}")
            return False

        del self._index[key]
        self._save_index()
        return True

    def purge_all(self):
        """Delete every file in quarantine (admin use only)."""
        for key in list(self._index.keys()):
            self.delete_file(int(key))
        logger.warning("[QUARANTINE] All files purged")