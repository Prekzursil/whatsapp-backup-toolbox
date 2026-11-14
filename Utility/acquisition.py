#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Device-connection acquisition module for WhatsApp archives.

Pulls WhatsApp data stores out of the three sources the viewer supports:

1. **ADB (Android)** -- detect connected devices via ``adb devices -l`` and
   pull the ``Databases`` directory (``msgstore.db`` / ``msgstore.db.crypt14``
   / ``crypt15`` / ``wa.db``) plus, optionally, the ``Media`` tree::

       /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/   (modern)
       /sdcard/WhatsApp/Databases/                               (legacy)
       /sdcard/Android/media/com.whatsapp/WhatsApp/Media/        (media)

2. **iTunes backup (iOS)** -- locate ``MobileSync\\Backup`` directories, parse
   the backup manifest (``Manifest.db`` on iOS 9+, ``Manifest.plist`` for
   metadata; MBDB-era backups are rejected with a clear error) and extract
   ``ChatStorage.sqlite`` (and companions ``-wal`` / ``-shm``) from
   WhatsApp's app-group container, optionally the whole media tree.

3. **Manual import** -- accept a user-supplied ``msgstore.db``,
   ``ChatStorage.sqlite`` or ``msgstore.db.crypt14/15`` file.

The module is deliberately stdlib-only (``subprocess`` / ``sqlite3`` /
``plistlib``) so it can run in tests, CLI batches and CI without Kivy.

Error contract
--------------
* ``AdbNotInstalledError``   -- no ``adb`` binary on PATH.
* ``DeviceNotFoundError``    -- serial unknown, no device, or not authorized.
* ``MultipleDevicesError``   -- serial omitted while several devices attach.
* ``PermissionDeniedError``  -- device or backup refuses access.
* ``BackupNotFoundError``    -- iTunes backup path does not exist.
* ``UnsupportedBackupError`` -- MBDB-era (pre-iOS 9) backup.
* ``UnsupportedFileTypeError`` -- manual import of an unrecognised file.
Expected-but-empty situations (device with no WhatsApp directory, iTunes
backup without WhatsApp data) do **not** raise: they return a ``PullResult``
with empty ``file_paths`` and an explanatory entry in ``warnings``.

Integrity contract
------------------
Nothing is reported as acquired unless it is on disk: a pull that adb exits 0
on while transferring nothing raises ``AdbCommandError`` instead of listing a
missing path. Every acquired file is hashed into ``PullResult.checksums``
(SHA-256), a 0-byte artifact is flagged, and ``pull_android_backup(...,
verify_remote=True)`` compares each database against the device's own
``sha256sum`` and records a ``CHECKSUM MISMATCH`` warning on disagreement.
Multi-phone runs stay separable: Android pulls are keyed by serial, iTunes
extractions accept a ``label``, and an overwrite is always reported.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.
This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
You should have received a copy of the GNU General Public License along with
this program. If not, see <http://www.gnu.org/licenses/>.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from Utility.sqlite_uri import read_only_uri

__all__ = [
    "AcquisitionError",
    "AdbNotInstalledError",
    "AdbCommandError",
    "DeviceNotFoundError",
    "MultipleDevicesError",
    "PermissionDeniedError",
    "BackupNotFoundError",
    "UnsupportedBackupError",
    "UnsupportedFileTypeError",
    "AndroidDevice",
    "PullResult",
    "Acquirer",
    "count_messages",
    "sha256_file",
]

#: Seconds before a single adb command is considered hung.
ADB_TIMEOUT = 60
#: Media trees can be large; allow much longer for the recursive pull.
ADB_MEDIA_TIMEOUT = 600

SQLITE_HEADER = b"SQLite format 3\x00"

#: Read size for checksum hashing (1 MiB keeps media files off the heap).
HASH_CHUNK = 1 << 20

#: ``adb devices -l`` interleaves daemon/diagnostic chatter with the device
#: table on stdout. None of those lines is a device, and one of them --
#: ``error: device offline`` -- would otherwise parse as serial ``error:`` in
#: state ``device``, i.e. a phantom *online* phone the pull would then target.
_ADB_NOISE_RE = re.compile(
    r"^(?:\*|adb[:\s]|error[:\s]|daemon\b|List of devices)", re.IGNORECASE
)
#: adb serials are alphanumerics plus ``. _ - :`` (``192.168.0.5:5555``).
_ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

#: Probed in order; the first directory that lists successfully wins, so the
#: modern path is preferred and the legacy path only serves older Androids.
ANDROID_DB_DIRS = (
    "/sdcard/Android/media/com.whatsapp/WhatsApp/Databases/",
    "/sdcard/WhatsApp/Databases/",
)
ANDROID_MEDIA_DIRS = (
    "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/",
    "/sdcard/WhatsApp/Media/",
)

#: iOS backup file that holds the domain -> hash mapping (iOS 9+).
ITUNES_MANIFEST_DB = "Manifest.db"
ITUNES_MANIFEST_PLIST = "Manifest.plist"
ITUNES_MANIFEST_MBDB = "Manifest.mbdb"

#: WhatsApp file names we hunt for inside an iTunes backup. The ``-wal`` /
#: ``-shm`` companions ride along so the SQLite snapshot stays consistent.
IOS_CHAT_STORAGE = "ChatStorage.sqlite"
IOS_CHAT_STORAGE_COMPANIONS = ("ChatStorage.sqlite-wal", "ChatStorage.sqlite-shm")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AcquisitionError(Exception):
    """Base class for every acquisition failure."""


class AdbNotInstalledError(AcquisitionError):
    """The ``adb`` binary could not be found on PATH."""


class AdbCommandError(AcquisitionError):
    """adb started but the command failed for an unexpected reason."""


class DeviceNotFoundError(AcquisitionError):
    """No device, an unknown serial, or a device that is not ready."""


class MultipleDevicesError(AcquisitionError):
    """More than one device is attached and no serial was specified."""


class PermissionDeniedError(AcquisitionError):
    """The device (or backup) refused access to a path."""


class BackupNotFoundError(AcquisitionError):
    """The given iTunes backup directory does not exist."""


class UnsupportedBackupError(AcquisitionError):
    """The backup format is recognised but not supported (e.g. MBDB)."""


class UnsupportedFileTypeError(AcquisitionError):
    """Manual import of a file that is neither SQLite nor a crypt archive."""


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass
class AndroidDevice:
    """One entry of ``adb devices -l``."""

    serial: str
    state: str  # "device", "offline", "unauthorized", "recovery", ...
    model: Optional[str] = None
    product: Optional[str] = None
    device: Optional[str] = None
    transport_id: Optional[str] = None

    def __str__(self) -> str:
        label = self.model or self.device or self.serial
        return f"{self.serial} ({label}, {self.state})"


@dataclass
class PullResult:
    """Outcome of any acquisition method.

    ``source_type`` is one of ``"adb"``, ``"itunes"``, ``"manual"``;
    ``file_paths`` are absolute local paths of everything acquired;
    ``message_count`` is the number of messages readable in the pulled store
    (0, with a warning, while the store is still encrypted or unreadable);
    ``timestamp`` is an ISO-8601 UTC string;
    ``checksums`` maps each acquired *file* path to its SHA-256 hex digest so
    a later run can prove the artifact was not altered (directories, e.g. a
    pulled ``Media`` tree, are absent from it).
    """

    source_type: str
    file_paths: List[str]
    message_count: int
    timestamp: str
    warnings: List[str] = field(default_factory=list)
    checksums: Dict[str, str] = field(default_factory=dict)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path, chunk: int = HASH_CHUNK) -> Optional[str]:
    """SHA-256 hex digest of ``path``, or ``None`` if it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(chunk), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def _checksums(paths: List[Path]) -> Dict[str, str]:
    """SHA-256 of every readable file in ``paths`` (directories skipped)."""
    out: Dict[str, str] = {}
    for path in paths:
        if not path.is_file():
            continue
        digest = sha256_file(path)
        if digest is not None:
            out[str(path)] = digest
    return out


def _safe_relative(rel_path: str) -> Optional[str]:
    """Normalise a backup-supplied relative path into a *contained* one.

    ``Manifest.db`` rows are untrusted input: a ``relativePath`` of
    ``../../x`` or ``/abs/x`` escapes the chosen output directory, because
    ``Path("out") / ("Media" / Path("/abs/x"))`` is just ``/abs/x``. Drive
    letters, anchors and ``.``/``..`` segments are dropped; ``None`` means
    "nothing usable left -- reject the row".
    """
    parts = [p for p in re.split(r"[\\/]+", rel_path) if p not in ("", ".", "..")]
    if parts and re.fullmatch(r"[A-Za-z]:", parts[0]):
        parts = parts[1:]  # strip a Windows drive prefix ("C:")
    return "/".join(parts) or None


def _safe_label(label: str) -> str:
    """Reduce a caller-supplied source label to one safe path segment."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-.")
    return cleaned or "source"


def _mtime_or_zero(path: str) -> float:
    """Modification time, or ``0.0`` when the path is already gone.

    Listing and sorting are two separate syscalls: a backup directory
    removed in between used to abort the whole detection with a raw
    ``OSError`` instead of just sorting last.
    """
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


# ---------------------------------------------------------------------------
# SQLite helpers (message counting works on plaintext stores only)
# ---------------------------------------------------------------------------


def _open_sqlite_ro(path: Path) -> sqlite3.Connection:
    """Open a SQLite file read-only, creating nothing beside it.

    Plain ``?mode=ro`` still creates ``-wal``/``-shm`` next to a WAL-mode
    file; :func:`Utility.sqlite_uri.read_only_uri` avoids that whenever it
    cannot hide data.
    """
    return sqlite3.connect(read_only_uri(path), uri=True)


def _table_names(conn: sqlite3.Connection) -> List[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return [r[0] for r in rows]


def count_messages(path: Path) -> Tuple[int, Optional[str]]:
    """Count messages in a plaintext WhatsApp SQLite store.

    Returns ``(count, warning)`` -- exactly one is meaningful:

    * Android ``msgstore.db``      -> table ``messages`` (legacy: ``message``)
    * iOS ``ChatStorage.sqlite``   -> table ``ZWAMESSAGE``

    A store whose schema matches neither yields ``(0, warning)``; an
    unopenable file yields ``(0, warning)`` as well.
    """
    try:
        conn = _open_sqlite_ro(path)
    except sqlite3.Error as exc:
        return 0, f"could not open {path.name} as SQLite: {exc}"
    try:
        tables = {t.lower() for t in _table_names(conn)}
        if "zwamessage" in tables:
            count = conn.execute("SELECT COUNT(*) FROM ZWAMESSAGE").fetchone()[0]
            return int(count), None
        if "messages" in tables:
            count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            return int(count), None
        if "message" in tables:
            count = conn.execute("SELECT COUNT(*) FROM message").fetchone()[0]
            return int(count), None
        return 0, f"{path.name}: no messages/ZWAMESSAGE table (unknown schema)"
    except sqlite3.Error as exc:
        return 0, f"could not read messages from {path.name}: {exc}"
    finally:
        conn.close()


def _looks_like_sqlite(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(16) == SQLITE_HEADER
    except OSError:
        return False


_CRYPT_RE = re.compile(r"\.crypt\d+$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Acquirer
# ---------------------------------------------------------------------------


class Acquirer:
    """Acquires WhatsApp archives from Android, iTunes backups or files."""

    def __init__(self, adb_path: str = "adb") -> None:
        self.adb_path = adb_path

    # -- subprocess plumbing ------------------------------------------------

    def _run_adb(
        self, args: List[str], timeout: float = ADB_TIMEOUT
    ) -> "subprocess.CompletedProcess[str]":
        """Run ``adb <args>`` and capture UTF-8 output (mocked in tests)."""
        cmd = [self.adb_path, *args]
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            raise AdbNotInstalledError(
                f"'{self.adb_path}' not found on PATH. Install the Android "
                "platform-tools (https://developer.android.com/tools/releases/platform-tools) "
                "and make sure adb is reachable."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise AdbCommandError(f"adb {' '.join(args)} timed out") from exc

    @staticmethod
    def _combined(cp: "subprocess.CompletedProcess[str]") -> str:
        return f"{cp.stdout or ''}{cp.stderr or ''}"

    # -- 1. ADB (Android) -----------------------------------------------------

    def detect_android(self) -> List[AndroidDevice]:
        """Return every device ``adb devices -l`` reports (any state).

        Daemon/diagnostic chatter is filtered out: adb mixes it into stdout
        and ``error: device offline`` would otherwise be parsed as a phantom
        device in state ``device``, which the pull would happily target.
        """
        cp = self._run_adb(["devices", "-l"])
        devices: List[AndroidDevice] = []
        for raw in (cp.stdout or "").splitlines():
            line = raw.strip()
            if not line or _ADB_NOISE_RE.match(line):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            if not _ADB_SERIAL_RE.fullmatch(serial):
                continue
            # adb spells the udev failure "<serial>  no permissions; see ..."
            if state == "no" and len(parts) > 2 and parts[2].startswith("permission"):
                state = "no permissions"
            props: Dict[str, str] = {}
            for token in parts[2:]:
                if ":" in token:
                    key, _, value = token.partition(":")
                    props[key] = value
            devices.append(
                AndroidDevice(
                    serial=serial,
                    state=state,
                    model=props.get("model"),
                    product=props.get("product"),
                    device=props.get("device"),
                    transport_id=props.get("transport_id"),
                )
            )
        return devices

    def _adb_ls(self, serial: str, remote: str) -> Optional[List[str]]:
        """List a remote directory; ``None`` means "absent / empty"."""
        cp = self._run_adb(["-s", serial, "shell", "ls", "-1", remote])
        combined = self._combined(cp).lower()
        if cp.returncode != 0 or not (cp.stdout or "").strip():
            if "permission denied" in combined:
                raise PermissionDeniedError(
                    f"device {serial} denied access to {remote} -- keep the "
                    "phone unlocked and accept the USB-debugging prompt"
                )
            # Nonexistent path (or unreadably empty): treat as absent.
            return None
        names = [line.strip() for line in cp.stdout.splitlines() if line.strip()]
        return names or None

    def _adb_pull(
        self,
        serial: str,
        remote: str,
        local: Path,
        timeout: float = ADB_TIMEOUT,
        expect_file: bool = True,
    ) -> Path:
        local.parent.mkdir(parents=True, exist_ok=True)
        cp = self._run_adb(["-s", serial, "pull", remote, str(local)], timeout=timeout)
        if cp.returncode != 0:
            combined = self._combined(cp).lower()
            if "permission denied" in combined:
                raise PermissionDeniedError(
                    f"device {serial} denied pull of {remote}: "
                    f"{(cp.stderr or cp.stdout).strip()}"
                )
            raise AdbCommandError(
                f"adb pull {remote} failed: {(cp.stderr or cp.stdout).strip()}"
            )
        # adb exits 0 even when it skipped the transfer. Returning the path
        # regardless would make PullResult advertise a file that is not on
        # disk, and the reconciler would then "find" an archive with no
        # messages instead of reporting a failed acquisition.
        if expect_file and not local.is_file():
            raise AdbCommandError(
                f"adb pull {remote} reported success but {local} was not "
                "created (skipped or partial transfer); keep the phone "
                "unlocked and re-run -- do not treat this pull as complete"
            )
        return local

    def _adb_sha256(self, serial: str, remote: str) -> Optional[str]:
        """Device-side SHA-256 of ``remote``, or ``None`` when unavailable.

        Not every Android build ships ``sha256sum``, and a toybox that does
        may still refuse the path, so an unusable answer degrades to ``None``
        (reported as "could not verify") rather than failing the pull.
        """
        cp = self._run_adb(["-s", serial, "shell", "sha256sum", remote])
        if cp.returncode != 0:
            return None
        token = (cp.stdout or "").strip().split(" ", 1)[0].strip()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", token):
            return None
        return token.lower()

    def _verify_pulled_file(self, serial: str, remote: str, local: Path) -> List[str]:
        """Compare the device's own digest with the pulled copy's.

        Returns the warnings to record: empty when the two digests match.
        """
        remote_hash = self._adb_sha256(serial, remote)
        if remote_hash is None:
            return [
                f"could not verify {local.name}: the device returned no "
                "usable sha256sum (not every Android build ships one)"
            ]
        local_hash = sha256_file(local)
        if local_hash != remote_hash:
            return [
                f"CHECKSUM MISMATCH for {local.name}: the device reports "
                f"{remote_hash} but the pulled copy hashes to "
                f"{local_hash or 'unreadable'} -- the transfer is corrupt or "
                "partial, re-pull before trusting this archive"
            ]
        return []

    def pull_android_backup(
        self,
        device_serial: str,
        output_dir: str,
        include_media: bool = True,
        verify_remote: bool = False,
    ) -> PullResult:
        """Pull ``Databases`` (and optionally ``Media``) from one device.

        ``device_serial`` may be empty when exactly one device is attached.
        Output layout: ``<output_dir>/<serial>/Databases/...`` and
        ``<output_dir>/<serial>/Media/...`` -- the serial is what keeps two
        phones pulled into the same ``output_dir`` apart.

        ``verify_remote`` additionally asks the device for ``sha256sum`` of
        every pulled database and records a ``CHECKSUM MISMATCH`` warning when
        the local copy disagrees. It is off by default because ``sha256sum``
        is missing from many Android builds (and the extra shell round-trip
        per file is pure overhead when it is); the local digests in
        :attr:`PullResult.checksums` are always computed.
        """
        devices = self.detect_android()
        by_serial = {d.serial: d for d in devices}
        online = [d.serial for d in devices if d.state == "device"]

        if device_serial:
            dev = by_serial.get(device_serial)
            if dev is None:
                raise DeviceNotFoundError(
                    f"device '{device_serial}' is not connected "
                    f"(attached: {[str(d) for d in devices] or 'none'})"
                )
            if dev.state != "device":
                raise DeviceNotFoundError(
                    f"device '{device_serial}' is {dev.state}; re-authorise "
                    "USB debugging on the phone and retry"
                )
        else:
            if not online:
                raise DeviceNotFoundError(
                    "no Android device in 'device' state is connected "
                    f"(attached: {[str(d) for d in devices] or 'none'})"
                )
            if len(online) > 1:
                raise MultipleDevicesError(
                    "several devices are attached, pass one serial: " f"{online}"
                )
            device_serial = online[0]

        out_root = Path(output_dir) / device_serial
        pulled: List[Path] = []
        warnings: List[str] = []

        # --- Databases (modern path first, legacy fallback) ---------------
        db_target: Optional[Path] = None
        for remote_dir in ANDROID_DB_DIRS:
            names = self._adb_ls(device_serial, remote_dir)
            if not names:
                continue
            db_target = out_root / "Databases"
            for name in names:
                remote_file = remote_dir + name
                local_file = self._adb_pull(
                    device_serial, remote_file, db_target / name
                )
                pulled.append(local_file)
                if verify_remote:
                    warnings.extend(
                        self._verify_pulled_file(device_serial, remote_file, local_file)
                    )
            break
        if db_target is None:
            warnings.append(
                "no WhatsApp Databases directory found on the device "
                f"(probed {list(ANDROID_DB_DIRS)}); is WhatsApp installed "
                "and has it run at least once?"
            )

        # --- Media ----------------------------------------------------------
        if include_media:
            media_pulled = False
            for remote_dir in ANDROID_MEDIA_DIRS:
                if self._adb_ls(device_serial, remote_dir) is None:
                    continue
                media_target = out_root / "Media"
                self._adb_pull(
                    device_serial,
                    remote_dir.rstrip("/") + "/",
                    media_target,
                    timeout=ADB_MEDIA_TIMEOUT,
                    expect_file=False,
                )
                media_pulled = True
                if media_target.exists():
                    pulled.append(media_target)
                else:
                    warnings.append(
                        f"adb reported success but pulled nothing from "
                        f"{remote_dir}; the media tree is empty or unreadable"
                    )
                break
            if not media_pulled and db_target is not None:
                warnings.append("no WhatsApp Media directory found on the device")

        return self._finalise("adb", pulled, warnings)

    # -- 2. iTunes backup (iOS) ----------------------------------------------

    @staticmethod
    def _mobilesync_roots(
        env: Optional[Dict[str, str]] = None, platform: Optional[str] = None
    ) -> List[Path]:
        """Candidate ``MobileSync/Backup`` roots for the current platform.

        Windows covers both the classic iTunes layout under ``%APPDATA%``
        and the Microsoft-Store iTunes layout under ``%USERPROFILE%``.
        """
        env = dict(os.environ) if env is None else env
        platform = sys.platform if platform is None else platform
        roots: List[Path] = []
        if platform == "win32":
            appdata = env.get("APPDATA")
            if appdata:
                roots.append(Path(appdata) / "Apple Computer" / "MobileSync" / "Backup")
            profile = env.get("USERPROFILE")
            if profile:
                roots.append(Path(profile) / "Apple" / "MobileSync" / "Backup")
        elif platform == "darwin":
            home = env.get("HOME")
            if home:
                roots.append(
                    Path(home)
                    / "Library"
                    / "Application Support"
                    / "MobileSync"
                    / "Backup"
                )
        return roots

    def detect_itunes_backups(self) -> List[str]:
        """List local iTunes backup directories, newest first."""
        found: List[str] = []
        for root in self._mobilesync_roots():
            if not root.is_dir():
                continue
            try:
                children = list(root.iterdir())
            except OSError:
                continue
            for child in children:
                if not child.is_dir():
                    continue
                if any(
                    (child / marker).exists()
                    for marker in (
                        ITUNES_MANIFEST_DB,
                        ITUNES_MANIFEST_PLIST,
                        ITUNES_MANIFEST_MBDB,
                        "Info.plist",
                    )
                ):
                    found.append(str(child))
        found.sort(key=_mtime_or_zero, reverse=True)
        return found

    @staticmethod
    def _read_manifest_plist(path: Path) -> Optional[dict]:
        """Best-effort parse of ``Manifest.plist`` (metadata only)."""
        try:
            with open(path, "rb") as fh:
                data = plistlib.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, plistlib.InvalidFileException):
            return None

    @staticmethod
    def _manifest_db_entries(manifest_db: Path) -> List[Tuple[str, str, str, int]]:
        """Read ``(fileID, domain, relativePath, flags)`` rows from Manifest.db.

        ``fileID`` is normally 40 hex chars (TEXT) but older backups store the
        raw 20-byte SHA-1 as a BLOB; both are normalised to hex text.
        """
        # The owner's own iTunes backup folder: create nothing inside it.
        conn = sqlite3.connect(read_only_uri(manifest_db), uri=True)
        try:
            rows = conn.execute(
                "SELECT fileID, domain, relativePath, flags FROM Files"
            ).fetchall()
        finally:
            conn.close()
        entries: List[Tuple[str, str, str, int]] = []
        for file_id, domain, rel_path, flags in rows:
            if file_id is None:  # directory rows carry no payload
                continue
            if isinstance(file_id, (bytes, bytearray)):
                file_id = bytes(file_id).hex()
            else:
                file_id = str(file_id)
            entries.append(
                (file_id, str(domain or ""), str(rel_path or ""), int(flags or 0))
            )
        return entries

    @staticmethod
    def _is_directory_flag(flags: int) -> bool:
        return bool(flags & 0x4)

    def _backup_file(self, backup: Path, file_id: str) -> Optional[Path]:
        """Resolve a fileID to its hash-addressed payload, if present."""
        for candidate in (file_id, file_id + ".mdata"):
            path = backup / file_id[:2] / candidate
            if path.is_file():
                return path
        return None

    def _find_chatstorage_by_signature(self, backup: Path) -> List[Path]:
        """Last-resort scan for a ChatStorage.sqlite when no manifest exists.

        Walks the two-level hash directories, keeps SQLite files and opens
        each to look for the ``ZWAMESSAGE`` table (WhatsApp's iOS schema).
        """
        matches: List[Path] = []
        for path in sorted(backup.glob("*/*")):
            if not path.is_file() or path.name in (
                ITUNES_MANIFEST_DB,
                "Status.plist",
                ITUNES_MANIFEST_MBDB,
                "Manifest.mbdx",
            ):
                continue
            if not _looks_like_sqlite(path):
                continue
            try:
                conn = _open_sqlite_ro(path)
            except sqlite3.Error:
                continue
            try:
                if "zwamessage" in {t.lower() for t in _table_names(conn)}:
                    matches.append(path)
            except sqlite3.Error:
                continue
            finally:
                conn.close()
        return matches

    def extract_itunes_whatsapp(
        self,
        backup_path: str,
        output_dir: str,
        include_media: bool = False,
        label: str = "",
    ) -> PullResult:
        """Extract WhatsApp data from one iTunes backup directory.

        Uses ``Manifest.db`` (iOS 9+) to map WhatsApp's app-group domain to
        the hash-addressed payload files, reads ``Manifest.plist`` for
        metadata (e.g. encrypted-backup flag), and falls back to a signature
        scan when the manifest is missing. MBDB-era backups are rejected.

        ``label`` keeps several phones apart: every artifact then lands under
        ``<output_dir>/<label>/`` instead of flat in ``output_dir``, where a
        second iPhone's ``ChatStorage.sqlite`` would overwrite the first's.
        Without a label an overwrite is still *reported* rather than silent.
        """
        backup = Path(backup_path)
        if not backup.is_dir():
            raise BackupNotFoundError(f"iTunes backup directory not found: {backup}")

        warnings: List[str] = []
        manifest_plist = backup / ITUNES_MANIFEST_PLIST
        if manifest_plist.is_file():
            meta = self._read_manifest_plist(manifest_plist)
            if meta and meta.get("IsEncrypted"):
                warnings.append(
                    "backup is password-encrypted (Manifest.plist "
                    "IsEncrypted=true); extracted files may be ciphertext"
                )

        extracted: List[Path] = []
        out = Path(output_dir)
        if label:
            out = out / _safe_label(label)
        out.mkdir(parents=True, exist_ok=True)

        manifest_db = backup / ITUNES_MANIFEST_DB
        if manifest_db.is_file():
            db_files, media_files, rejected = self._collect_whatsapp_from_manifest(
                backup, manifest_db, include_media
            )
            warnings.extend(rejected)
            extracted.extend(self._copy_backup_files(db_files, out, warnings))
            if include_media:
                extracted.extend(self._copy_backup_files(media_files, out, warnings))
        elif (backup / ITUNES_MANIFEST_MBDB).is_file():
            raise UnsupportedBackupError(
                f"{backup} is a pre-iOS 9 (MBDB) backup, which is not "
                "supported; re-create the backup with a modern iOS/iTunes"
            )
        else:
            # No usable manifest: scan for a WhatsApp SQLite store by content.
            hits = self._find_chatstorage_by_signature(backup)
            for index, hit in enumerate(hits):
                # Every hit gets its own name: copying them all to
                # ChatStorage.sqlite kept only the last one and listed the
                # same path N times.
                dest = out / (
                    IOS_CHAT_STORAGE
                    if index == 0
                    else f"ChatStorage-{index + 1}.sqlite"
                )
                shutil.copy2(hit, dest)
                extracted.append(dest)
            if hits:
                warnings.append(
                    f"no Manifest.db found -- {len(hits)} WhatsApp store(s) "
                    "located by signature scan instead of the manifest"
                )

        if not extracted:
            warnings.append(f"no WhatsApp data found in backup {backup}")
            return PullResult(
                source_type="itunes",
                file_paths=[],
                message_count=0,
                timestamp=_now_iso(),
                warnings=warnings,
                checksums={},
            )

        # Validate + count against the extracted ChatStorage, if any.
        message_count = 0
        chat_store = next((p for p in extracted if p.name == IOS_CHAT_STORAGE), None)
        if chat_store is not None:
            if not _looks_like_sqlite(chat_store):
                warnings.append(
                    "extracted ChatStorage.sqlite is not a valid SQLite "
                    "database (encrypted backups store ciphertext); decrypt "
                    "the backup or re-create it unencrypted"
                )
            else:
                count, warn = count_messages(chat_store)
                message_count = count
                if warn:
                    warnings.append(warn)

        return PullResult(
            source_type="itunes",
            file_paths=[str(p) for p in extracted],
            message_count=message_count,
            timestamp=_now_iso(),
            warnings=warnings,
            checksums=_checksums(extracted),
        )

    def _collect_whatsapp_from_manifest(
        self, backup: Path, manifest_db: Path, include_media: bool
    ) -> Tuple[List[Tuple[Path, str]], List[Tuple[Path, str]], List[str]]:
        """Map manifest rows to ``(source_file, destination_name)`` pairs.

        Returns ``(db_files, media_files, warnings)``. Databases are
        flattened into the output root; media keeps its backup-relative path
        under ``Media/`` after :func:`_safe_relative` strips anything that
        would write outside the output directory.
        """
        db_files: List[Tuple[Path, str]] = []
        media_files: List[Tuple[Path, str]] = []
        warnings: List[str] = []
        for file_id, domain, rel_path, flags in self._manifest_db_entries(manifest_db):
            if "whatsapp" not in domain.lower():
                continue
            if self._is_directory_flag(flags):
                continue
            base = rel_path.rsplit("/", 1)[-1]
            if base == IOS_CHAT_STORAGE or base in IOS_CHAT_STORAGE_COMPANIONS:
                src = self._backup_file(backup, file_id)
                if src is not None:
                    db_files.append((src, base))
            elif include_media and rel_path:
                safe = _safe_relative(rel_path)
                if safe is None:
                    warnings.append(
                        f"skipped manifest row with unusable relativePath "
                        f"{rel_path!r} (it would write outside the output "
                        "directory)"
                    )
                    continue
                src = self._backup_file(backup, file_id)
                if src is not None:
                    media_files.append((src, f"Media/{safe}"))
        return db_files, media_files, warnings

    @staticmethod
    def _copy_backup_files(
        files: List[Tuple[Path, str]], out: Path, warnings: List[str]
    ) -> List[Path]:
        copied: List[Path] = []
        for src, rel_name in files:
            dest = out / rel_name
            if dest.exists():
                warnings.append(
                    f"{dest.name} already existed in {out} and was "
                    "overwritten; give each phone its own label= (or its own "
                    "output_dir) so two sources cannot clobber each other"
                )
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            copied.append(dest)
        return copied

    # -- 3. Manual import ------------------------------------------------------

    def import_manual(self, file_path: str) -> PullResult:
        """Accept a ``msgstore.db``, ``ChatStorage.sqlite`` or crypt archive."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {path}")

        warnings: List[str] = []
        if _CRYPT_RE.search(path.name):
            # Encrypted Android archive (crypt12/14/15/...): decryption is
            # the viewer's job, so nothing to count here.
            warnings.append(
                f"{path.name} is an encrypted crypt archive; message_count "
                "stays 0 until it is decrypted with the matching key"
            )
            return PullResult(
                source_type="manual",
                file_paths=[str(path.resolve())],
                message_count=0,
                timestamp=_now_iso(),
                warnings=warnings,
                checksums=_checksums([path.resolve()]),
            )

        if not _looks_like_sqlite(path):
            raise UnsupportedFileTypeError(
                f"{path.name} is neither a SQLite database nor a "
                "msgstore.db.cryptN archive"
            )

        count, warn = count_messages(path)
        if warn:
            warnings.append(warn)
        return PullResult(
            source_type="manual",
            file_paths=[str(path.resolve())],
            message_count=count,
            timestamp=_now_iso(),
            warnings=warnings,
            checksums=_checksums([path.resolve()]),
        )

    # -- shared ----------------------------------------------------------------

    @staticmethod
    def _finalise(
        source_type: str, pulled: List[Path], warnings: List[str]
    ) -> PullResult:
        """Build a PullResult, counting messages if a plaintext store exists."""
        message_count = 0
        counted = False
        for path in pulled:
            if not path.is_file():
                continue
            lower = path.name.lower()
            if lower == "msgstore.db" or lower == "chatstorage.sqlite":
                count, warn = count_messages(path)
                message_count = max(message_count, count)
                counted = True
                if warn:
                    warnings.append(warn)
        for path in pulled:
            if path.is_file() and _CRYPT_RE.search(path.name):
                warnings.append(
                    f"{path.name} is encrypted; message_count stays 0 until "
                    "it is decrypted with the matching key"
                )
        for path in pulled:
            # A 0-byte store is never legitimate: adb produced the file but
            # transferred no content, and count_messages would only report a
            # bland "unknown schema" for it.
            if path.is_file() and path.stat().st_size == 0:
                warnings.append(
                    f"{path.name} is 0 bytes -- the transfer created the file "
                    "but copied no content; re-acquire before trusting it"
                )
        if not counted:
            warnings.append(
                "no plaintext message store in this pull (only encrypted "
                "crypt archives and/or media)"
            )
        return PullResult(
            source_type=source_type,
            file_paths=[str(p) for p in pulled],
            message_count=message_count,
            timestamp=_now_iso(),
            warnings=warnings,
            checksums=_checksums(pulled),
        )


if __name__ == "__main__":
    acq = Acquirer()
    print("Android devices:", [str(d) for d in acq.detect_android()])
    print("iTunes backups:", acq.detect_itunes_backups())
