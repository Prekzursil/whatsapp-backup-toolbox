#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Utility.acquisition`` (WhatsApp archive acquisition).

**No real phone is ever touched.** ``Utility.acquisition.subprocess.run`` is
monkeypatched with a ``FakeAdb`` callable that emulates ``adb devices -l``,
``adb shell ls -1``, ``adb shell sha256sum`` and ``adb pull`` from
dictionaries, copying real fixture files on pull so the message-counting and
checksum paths run against genuine SQLite stores. Every device failure mode
(adb absent, timeout, unauthorized, offline, no device, several devices,
permission denied, skipped/partial pull, 0-byte pull, checksum mismatch,
missing msgstore) is reproduced from those dictionaries.

iOS tests build fixture backups under ``tmp_path``: a ``Manifest.db`` (SQLite
``Files`` table with TEXT and BLOB fileID variants, directory rows, missing
payloads and hostile ``relativePath`` values), a binary ``Manifest.plist``
(written with ``plistlib``), and hash-addressed payloads that are real SQLite
``ChatStorage.sqlite`` / ``msgstore.db`` databases.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_acquisition.py -v --tb=short
"""

import hashlib
import plistlib
import shutil
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from Utility import acquisition
from Utility.acquisition import (
    AdbCommandError,
    AdbNotInstalledError,
    Acquirer,
    AndroidDevice,
    BackupNotFoundError,
    DeviceNotFoundError,
    MultipleDevicesError,
    PermissionDeniedError,
    PullResult,
    UnsupportedBackupError,
    UnsupportedFileTypeError,
    count_messages,
    sha256_file,
)
from Utility.reconciler import Reconciler

NEW_DB = "/sdcard/Android/media/com.whatsapp/WhatsApp/Databases/"
LEGACY_DB = "/sdcard/WhatsApp/Databases/"
NEW_MEDIA = "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/"

#: What the fake lands for a pulled file with no explicit fixture mapped.
DEFAULT_PULL_BYTES = b"synthetic-adb-payload"

SQLITE_MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# Fixtures: SQLite stores
# ---------------------------------------------------------------------------


def make_msgstore(path: Path, n_messages: int = 3) -> Path:
    """A tiny plaintext Android ``msgstore.db`` (messages table)."""
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_id TEXT, text TEXT)"
    )
    conn.executemany(
        "INSERT INTO messages (key_id, text) VALUES (?, ?)",
        [(f"KEY{i}", f"message {i}") for i in range(n_messages)],
    )
    conn.commit()
    conn.close()
    return path


def make_legacy_msgstore(path: Path, n_messages: int = 2) -> Path:
    """An older Android store whose table is singular ``message``."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE message (_id INTEGER PRIMARY KEY, key_id TEXT)")
    conn.executemany(
        "INSERT INTO message (key_id) VALUES (?)",
        [(f"OLD{i}",) for i in range(n_messages)],
    )
    conn.commit()
    conn.close()
    return path


def make_chatstorage(path: Path, n_messages: int = 5) -> Path:
    """A tiny iOS ``ChatStorage.sqlite`` (ZWAMESSAGE table)."""
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZTEXT TEXT)"
    )
    conn.executemany(
        "INSERT INTO ZWAMESSAGE (ZTEXT) VALUES (?)",
        [(f"message {i}",) for i in range(n_messages)],
    )
    conn.commit()
    conn.close()
    return path


def make_foreign_sqlite(path: Path) -> Path:
    """A valid SQLite file whose schema is neither Android nor iOS."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE foo (x INTEGER)")
    conn.commit()
    conn.close()
    return path


def make_malformed_sqlite(path: Path) -> Path:
    """A real store truncated mid-file: header fine, pages destroyed."""
    make_msgstore(path, n_messages=3000)
    size = path.stat().st_size
    with open(path, "r+b") as fh:
        fh.truncate(size // 3)
    return path


# ---------------------------------------------------------------------------
# Fake adb (stands in for subprocess.run)
# ---------------------------------------------------------------------------


class CompletedProcessStub:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeAdb:
    """Emulates the subset of adb the Acquirer uses.

    ``ls_map``     remote dir -> stdout of ``ls -1`` (dir exists)
    ``file_map``   remote file -> local fixture Path copied into place on pull
    ``ls_error``   remote dir -> (returncode, stderr) forced failure
    ``pull_error`` remote -> (returncode, stderr) forced failure
    ``pull_noop``  remotes where adb exits 0 but transfers nothing
    ``empty_pull`` remotes that land as a 0-byte local file
    ``sha_map``    remote -> stdout of ``sha256sum`` on the device
    ``sha_error``  remotes where ``sha256sum`` itself fails
    Anything not listed is reported as nonexistent (ls) or lands as
    ``DEFAULT_PULL_BYTES`` (pull), so a successful pull always produces a
    real file -- exactly like adb.
    """

    def __init__(self, devices_stdout="List of devices attached\n\n", **kwargs):
        self.devices_stdout = devices_stdout
        self.ls_map = kwargs.get("ls_map", {})
        self.file_map = kwargs.get("file_map", {})
        self.ls_error = kwargs.get("ls_error", {})
        self.pull_error = kwargs.get("pull_error", {})
        self.pull_noop = set(kwargs.get("pull_noop", ()))
        self.empty_pull = set(kwargs.get("empty_pull", ()))
        self.sha_map = kwargs.get("sha_map", {})
        self.sha_error = set(kwargs.get("sha_error", ()))
        self.calls = []

    def __call__(self, cmd, timeout=None, **kwargs):
        self.calls.append(cmd)
        args = cmd[1:]
        if args == ["devices", "-l"]:
            return CompletedProcessStub(0, self.devices_stdout, "")
        if len(args) == 5 and args[0] == "-s" and args[2] == "shell" \
                and args[3] == "sha256sum":
            remote = args[4]
            if remote in self.sha_error:
                return CompletedProcessStub(127, "", "sha256sum: not found")
            return CompletedProcessStub(0, self.sha_map.get(remote, ""), "")
        if len(args) >= 5 and args[0] == "-s" and args[2] == "shell" and args[3] == "ls":
            remote = args[-1]
            if remote in self.ls_error:
                rc, err = self.ls_error[remote]
                return CompletedProcessStub(rc, "", err)
            if remote in self.ls_map:
                return CompletedProcessStub(0, self.ls_map[remote], "")
            return CompletedProcessStub(
                1, "", f"ls: {remote}: No such file or directory"
            )
        if len(args) == 5 and args[0] == "-s" and args[2] == "pull":
            remote, local = args[3], Path(args[4])
            if remote in self.pull_error:
                rc, err = self.pull_error[remote]
                return CompletedProcessStub(rc, "", err)
            local.parent.mkdir(parents=True, exist_ok=True)
            if remote in self.pull_noop:
                # adb's "0 files pulled" -- exit 0, nothing written.
                return CompletedProcessStub(0, "0 files pulled.", "")
            if remote.endswith("/"):  # recursive directory pull (media tree)
                local.mkdir(parents=True, exist_ok=True)
                return CompletedProcessStub(0, f"pulled {remote}", "")
            if remote in self.empty_pull:
                local.write_bytes(b"")
            else:
                src = self.file_map.get(remote)
                if src is not None:
                    shutil.copy2(src, local)
                else:
                    local.write_bytes(DEFAULT_PULL_BYTES)
            return CompletedProcessStub(0, f"1 file pulled. {remote} -> {local}", "")
        raise AssertionError(f"unexpected adb command: {cmd}")

    def pull_calls(self):
        return [c for c in self.calls if len(c) > 3 and c[3] == "pull"]

    def sha_calls(self):
        return [c for c in self.calls if len(c) > 4 and c[4] == "sha256sum"]


def patch_adb(monkeypatch, fake):
    monkeypatch.setattr(acquisition.subprocess, "run", fake)


ONE_DEVICE = (
    "List of devices attached\n"
    "ZX1G22B7QN    device usb:1-1 product:raven model:Pixel_6_Pro "
    "device:raven transport_id:5\n\n"
)
TWO_DEVICES = (
    "List of devices attached\n"
    "ZX1G22B7QN    device usb:1-1 product:raven model:Pixel_6_Pro "
    "device:raven transport_id:5\n"
    "emulator-5554 device product:sdk_gphone64_x86_64 model:SDK_G64 "
    "device:emu64xa transport_id:6\n\n"
)


# ---------------------------------------------------------------------------
# detect_android
# ---------------------------------------------------------------------------


class TestDetectAndroid:
    def test_parses_device_line_with_properties(self, monkeypatch):
        fake = FakeAdb(devices_stdout=ONE_DEVICE)
        patch_adb(monkeypatch, fake)
        devices = Acquirer().detect_android()
        assert len(devices) == 1
        d = devices[0]
        assert isinstance(d, AndroidDevice)
        assert d.serial == "ZX1G22B7QN"
        assert d.state == "device"
        assert d.model == "Pixel_6_Pro"
        assert d.product == "raven"
        assert d.device == "raven"
        assert d.transport_id == "5"

    def test_no_devices_returns_empty_list(self, monkeypatch):
        patch_adb(monkeypatch, FakeAdb())
        assert Acquirer().detect_android() == []

    def test_unauthorized_state_is_reported(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "List of devices attached\n"
                    "ABC123  unauthorized usb:1-1 transport_id:2\n\n"
                )
            ),
        )
        devices = Acquirer().detect_android()
        assert len(devices) == 1
        assert devices[0].state == "unauthorized"

    def test_adb_missing_raises(self, monkeypatch):
        def missing(*a, **k):
            raise FileNotFoundError("adb not found")

        monkeypatch.setattr(acquisition.subprocess, "run", missing)
        with pytest.raises(AdbNotInstalledError):
            Acquirer().detect_android()

    def test_adb_timeout_raises_command_error(self, monkeypatch):
        def hang(*a, **k):
            raise subprocess.TimeoutExpired(cmd=["adb", "devices", "-l"], timeout=60)

        monkeypatch.setattr(acquisition.subprocess, "run", hang)
        with pytest.raises(AdbCommandError) as excinfo:
            Acquirer().detect_android()
        assert "timed out" in str(excinfo.value)

    def test_daemon_and_error_chatter_is_not_parsed_as_devices(self, monkeypatch):
        """Regression: ``error: device offline`` was parsed as an ONLINE phone.

        adb mixes diagnostics into stdout. ``error: device offline`` splits
        into serial ``error:`` / state ``device``, which made the pull target
        a phantom phone instead of reporting that nothing is connected.
        """
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "* daemon not running; starting now at tcp:5037\n"
                    "* daemon started successfully\n"
                    "adb server version (41) doesn't match this client (39)\n"
                    "error: device offline\n"
                    "error: no devices/emulators found\n"
                    "List of devices attached\n"
                    "ZX1G22B7QN device model:Pixel_6_Pro\n\n"
                )
            ),
        )
        devices = Acquirer().detect_android()
        assert [d.serial for d in devices] == ["ZX1G22B7QN"]

    def test_phantom_online_device_cannot_be_pulled_from(self, monkeypatch, tmp_path):
        """The same chatter must not make an empty-serial pull "succeed"."""
        patch_adb(
            monkeypatch,
            FakeAdb(devices_stdout="* daemon not running\nerror: device offline\n"),
        )
        with pytest.raises(DeviceNotFoundError):
            Acquirer().pull_android_backup("", str(tmp_path / "out"))

    def test_line_with_single_token_is_skipped(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(devices_stdout="List of devices attached\nZX1G22B7QN\n\n"),
        )
        assert Acquirer().detect_android() == []

    def test_non_serial_shaped_first_token_is_skipped(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(devices_stdout="List of devices attached\n~~~bogus~~~ device\n"),
        )
        assert Acquirer().detect_android() == []

    def test_property_tokens_without_colon_are_ignored(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "List of devices attached\n"
                    "ZX1G22B7QN device usb bare-token model:Pixel_6_Pro\n"
                )
            ),
        )
        devices = Acquirer().detect_android()
        assert len(devices) == 1
        assert devices[0].model == "Pixel_6_Pro"
        assert devices[0].product is None

    def test_no_permissions_state_is_normalised(self, monkeypatch):
        """udev failures print ``no permissions; see ...`` -- two tokens."""
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "List of devices attached\n"
                    "ZX1G22B7QN\tno permissions; see "
                    "[http://developer.android.com/tools/device.html]\n"
                )
            ),
        )
        devices = Acquirer().detect_android()
        assert [d.state for d in devices] == ["no permissions"]

    def test_str_describes_serial_label_and_state(self):
        assert str(
            AndroidDevice(serial="S1", state="unauthorized", model="Pixel_6_Pro")
        ) == "S1 (Pixel_6_Pro, unauthorized)"
        assert str(AndroidDevice(serial="S2", state="offline")) == "S2 (S2, offline)"


# ---------------------------------------------------------------------------
# pull_android_backup
# ---------------------------------------------------------------------------


class TestPullAndroidBackup:
    def test_pulls_crypt_files_from_modern_path(self, monkeypatch, tmp_path):
        crypt = tmp_path / "fixture.crypt14"
        crypt.write_bytes(b"\x15fake-crypt14-bytes")
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db.crypt14\nwa.db\n"},
            file_map={NEW_DB + "msgstore.db.crypt14": crypt},
        )
        patch_adb(monkeypatch, fake)
        out = tmp_path / "out"

        result = Acquirer().pull_android_backup("ZX1G22B7QN", str(out))

        assert result.source_type == "adb"
        names = [Path(p).name for p in result.file_paths]
        assert "msgstore.db.crypt14" in names and "wa.db" in names
        assert (out / "ZX1G22B7QN" / "Databases" / "msgstore.db.crypt14").is_file()
        assert result.message_count == 0  # encrypted -> not countable yet
        assert any("encrypted" in w for w in result.warnings)
        remotes = [c[4] for c in fake.pull_calls()]
        assert NEW_DB + "msgstore.db.crypt14" in remotes

    def test_plaintext_msgstore_message_count(self, monkeypatch, tmp_path):
        msgstore = make_msgstore(tmp_path / "msgstore.db", n_messages=3)
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            file_map={NEW_DB + "msgstore.db": msgstore},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup("ZX1G22B7QN", str(tmp_path / "out"))

        assert result.message_count == 3
        assert result.file_paths  # store + media dir (media dir absent here)
        assert not any("no plaintext" in w for w in result.warnings)

    def test_legacy_path_used_when_modern_missing(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={LEGACY_DB: "msgstore.db.crypt15\n"},
            file_map={},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        remotes = [c[4] for c in fake.pull_calls()]
        assert remotes == [LEGACY_DB + "msgstore.db.crypt15"]
        assert len(result.file_paths) == 1

    def test_modern_path_preferred_when_both_exist(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db.crypt14\n", LEGACY_DB: "msgstore.db\n"},
        )
        patch_adb(monkeypatch, fake)

        Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        remotes = [c[4] for c in fake.pull_calls()]
        assert remotes == [NEW_DB + "msgstore.db.crypt14"]

    def test_media_tree_pulled(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n", NEW_MEDIA: "WhatsApp Images\n"},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )

        assert (tmp_path / "out" / "ZX1G22B7QN" / "Media").is_dir()
        assert any(p.endswith("Media") for p in result.file_paths)

    def test_media_pull_that_transfers_nothing_is_reported(
        self, monkeypatch, tmp_path
    ):
        """An empty/unreadable media tree must not be listed as acquired."""
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n", NEW_MEDIA: "WhatsApp Images\n"},
            pull_noop={NEW_MEDIA},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )

        assert not any(p.endswith("Media") for p in result.file_paths)
        assert any("pulled nothing from" in w for w in result.warnings)
        assert not (tmp_path / "out" / "ZX1G22B7QN" / "Media").exists()

    def test_include_media_false_skips_media(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n", NEW_MEDIA: "WhatsApp Images\n"},
        )
        patch_adb(monkeypatch, fake)

        Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        assert not any("Media" in " ".join(c) for c in fake.calls)

    def test_unknown_serial_raises_device_not_found(self, monkeypatch):
        patch_adb(monkeypatch, FakeAdb(devices_stdout=ONE_DEVICE))
        with pytest.raises(DeviceNotFoundError) as excinfo:
            Acquirer().pull_android_backup("NOPE123", "out")
        assert "ZX1G22B7QN" in str(excinfo.value)  # lists what IS attached

    def test_unauthorized_serial_raises_device_not_found(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "List of devices attached\nABC123 unauthorized transport_id:1\n\n"
                )
            ),
        )
        with pytest.raises(DeviceNotFoundError) as excinfo:
            Acquirer().pull_android_backup("ABC123", "out")
        assert "unauthorized" in str(excinfo.value)

    def test_offline_serial_raises_device_not_found(self, monkeypatch):
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout="List of devices attached\nABC123 offline\n\n"
            ),
        )
        with pytest.raises(DeviceNotFoundError) as excinfo:
            Acquirer().pull_android_backup("ABC123", "out")
        assert "offline" in str(excinfo.value)

    def test_empty_serial_with_multiple_devices_raises(self, monkeypatch, tmp_path):
        patch_adb(monkeypatch, FakeAdb(devices_stdout=TWO_DEVICES))
        with pytest.raises(MultipleDevicesError):
            Acquirer().pull_android_backup("", str(tmp_path / "out"))

    def test_empty_serial_with_single_device_uses_it(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE, ls_map={NEW_DB: "msgstore.db\n"}
        )
        patch_adb(monkeypatch, fake)

        Acquirer().pull_android_backup("", str(tmp_path / "out"), include_media=False)

        assert all(c[2] == "ZX1G22B7QN" for c in fake.calls if c[1] == "-s")

    def test_empty_serial_ignores_unauthorized_device(self, monkeypatch, tmp_path):
        """An unauthorized phone is never silently treated as usable."""
        patch_adb(
            monkeypatch,
            FakeAdb(
                devices_stdout=(
                    "List of devices attached\nABC123 unauthorized\n\n"
                )
            ),
        )
        with pytest.raises(DeviceNotFoundError) as excinfo:
            Acquirer().pull_android_backup("", str(tmp_path / "out"))
        assert "unauthorized" in str(excinfo.value)

    def test_no_devices_raises_device_not_found(self, monkeypatch, tmp_path):
        patch_adb(monkeypatch, FakeAdb())
        with pytest.raises(DeviceNotFoundError):
            Acquirer().pull_android_backup("", str(tmp_path / "out"))

    def test_ls_permission_denied_raises(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_error={NEW_DB: (1, "ls: /sdcard/...: Permission denied")},
        )
        patch_adb(monkeypatch, fake)
        with pytest.raises(PermissionDeniedError):
            Acquirer().pull_android_backup("ZX1G22B7QN", str(tmp_path / "out"))

    def test_pull_permission_denied_raises(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            pull_error={
                NEW_DB
                + "msgstore.db": (
                    1,
                    "adb: error: failed to stat remote object "
                    "'/sdcard/msgstore.db': Permission denied",
                )
            },
        )
        patch_adb(monkeypatch, fake)
        with pytest.raises(PermissionDeniedError):
            Acquirer().pull_android_backup("ZX1G22B7QN", str(tmp_path / "out"))

    def test_pull_failure_without_permission_text_raises_command_error(
        self, monkeypatch, tmp_path
    ):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            pull_error={
                NEW_DB + "msgstore.db": (1, "adb: error: remote object does not exist")
            },
        )
        patch_adb(monkeypatch, fake)
        with pytest.raises(AdbCommandError) as excinfo:
            Acquirer().pull_android_backup("ZX1G22B7QN", str(tmp_path / "out"))
        assert "does not exist" in str(excinfo.value)

    def test_skipped_pull_raises_instead_of_claiming_the_file(
        self, monkeypatch, tmp_path
    ):
        """Regression: adb exits 0 having pulled nothing (partial transfer).

        The old code returned the local path regardless, so PullResult
        advertised a msgstore that was not on disk and the reconciler saw an
        archive with no messages instead of a failed acquisition.
        """
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            pull_noop={NEW_DB + "msgstore.db"},
        )
        patch_adb(monkeypatch, fake)

        with pytest.raises(AdbCommandError) as excinfo:
            Acquirer().pull_android_backup("ZX1G22B7QN", str(tmp_path / "out"))
        assert "was not created" in str(excinfo.value)

    def test_partial_pull_of_second_file_still_raises(self, monkeypatch, tmp_path):
        """One good file does not excuse a silently skipped second file."""
        msgstore = make_msgstore(tmp_path / "msgstore.db", n_messages=2)
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\nwa.db\n"},
            file_map={NEW_DB + "msgstore.db": msgstore},
            pull_noop={NEW_DB + "wa.db"},
        )
        patch_adb(monkeypatch, fake)

        with pytest.raises(AdbCommandError) as excinfo:
            Acquirer().pull_android_backup(
                "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
            )
        assert "wa.db" in str(excinfo.value)

    def test_zero_byte_pull_is_flagged(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            empty_pull={NEW_DB + "msgstore.db"},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        assert result.message_count == 0
        assert any("0 bytes" in w for w in result.warnings)

    def test_device_without_whatsapp_returns_empty_with_warning(
        self, monkeypatch, tmp_path
    ):
        patch_adb(monkeypatch, FakeAdb(devices_stdout=ONE_DEVICE))
        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )
        assert result.file_paths == []
        assert result.message_count == 0
        assert any("no WhatsApp Databases directory" in w for w in result.warnings)

    def test_databases_present_but_no_media_warns(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE, ls_map={NEW_DB: "msgstore.db\n"}
        )
        patch_adb(monkeypatch, fake)
        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )
        assert any("no WhatsApp Media directory" in w for w in result.warnings)

    def test_legacy_media_path_used_when_modern_missing(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n", "/sdcard/WhatsApp/Media/": "Images\n"},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )

        assert (tmp_path / "out" / "ZX1G22B7QN" / "Media").is_dir()
        assert not any("no WhatsApp Media" in w for w in result.warnings)

    def test_unknown_schema_store_warns_in_finalise(self, monkeypatch, tmp_path):
        foreign = make_foreign_sqlite(tmp_path / "foreign.db")
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            file_map={NEW_DB + "msgstore.db": foreign},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        assert result.message_count == 0
        assert any("unknown schema" in w for w in result.warnings)

    def test_checksums_cover_every_pulled_file_but_not_directories(
        self, monkeypatch, tmp_path
    ):
        msgstore = make_msgstore(tmp_path / "msgstore.db", n_messages=2)
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n", NEW_MEDIA: "Images\n"},
            file_map={NEW_DB + "msgstore.db": msgstore},
        )
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=True
        )

        store = tmp_path / "out" / "ZX1G22B7QN" / "Databases" / "msgstore.db"
        media = tmp_path / "out" / "ZX1G22B7QN" / "Media"
        assert result.checksums[str(store)] == hashlib.sha256(
            store.read_bytes()
        ).hexdigest()
        assert str(media) not in result.checksums  # directories are not hashed

    def test_timestamp_is_parseable_iso_utc(self, monkeypatch, tmp_path):
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE, ls_map={NEW_DB: "msgstore.db\n"}
        )
        patch_adb(monkeypatch, fake)
        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )
        parsed = datetime.fromisoformat(result.timestamp)
        assert parsed.tzinfo is not None  # timezone-aware (UTC)


# ---------------------------------------------------------------------------
# Device-side checksum verification (opt-in)
# ---------------------------------------------------------------------------


class TestRemoteChecksumVerification:
    def _fake(self, tmp_path, *, sha_stdout=None, sha_error=False):
        msgstore = make_msgstore(tmp_path / "msgstore.db", n_messages=4)
        digest = hashlib.sha256(msgstore.read_bytes()).hexdigest()
        remote = NEW_DB + "msgstore.db"
        kwargs = {
            "devices_stdout": ONE_DEVICE,
            "ls_map": {NEW_DB: "msgstore.db\n"},
            "file_map": {remote: msgstore},
        }
        if sha_error:
            kwargs["sha_error"] = {remote}
        else:
            kwargs["sha_map"] = {
                remote: (sha_stdout if sha_stdout is not None
                         else f"{digest}  {remote}\n")
            }
        return FakeAdb(**kwargs), digest

    def test_matching_digest_adds_no_warning(self, monkeypatch, tmp_path):
        fake, digest = self._fake(tmp_path)
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"),
            include_media=False, verify_remote=True,
        )

        assert fake.sha_calls(), "verify_remote must ask the device for a digest"
        assert not any("CHECKSUM" in w for w in result.warnings)
        assert not any("could not verify" in w for w in result.warnings)
        assert digest in result.checksums.values()

    def test_mismatching_digest_is_flagged_loudly(self, monkeypatch, tmp_path):
        bogus = "0" * 64
        fake, digest = self._fake(tmp_path, sha_stdout=f"{bogus}  remote\n")
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"),
            include_media=False, verify_remote=True,
        )

        mismatch = [w for w in result.warnings if "CHECKSUM MISMATCH" in w]
        assert len(mismatch) == 1
        assert bogus in mismatch[0] and digest in mismatch[0]

    def test_device_without_sha256sum_reports_unverified(self, monkeypatch, tmp_path):
        fake, _ = self._fake(tmp_path, sha_error=True)
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"),
            include_media=False, verify_remote=True,
        )

        assert any("could not verify" in w for w in result.warnings)
        assert not any("CHECKSUM MISMATCH" in w for w in result.warnings)

    def test_unparseable_sha256sum_output_reports_unverified(
        self, monkeypatch, tmp_path
    ):
        fake, _ = self._fake(tmp_path, sha_stdout="sha256sum: /sdcard/x: not found\n")
        patch_adb(monkeypatch, fake)

        result = Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"),
            include_media=False, verify_remote=True,
        )

        assert any("could not verify" in w for w in result.warnings)

    def test_verification_is_off_by_default(self, monkeypatch, tmp_path):
        fake, _ = self._fake(tmp_path)
        patch_adb(monkeypatch, fake)

        Acquirer().pull_android_backup(
            "ZX1G22B7QN", str(tmp_path / "out"), include_media=False
        )

        assert fake.sha_calls() == []

    def test_mismatch_reported_when_local_copy_is_unreadable(
        self, monkeypatch, tmp_path
    ):
        """A digest we cannot compute is a mismatch, never a silent pass."""
        acq = Acquirer()
        remote = NEW_DB + "msgstore.db"
        patch_adb(
            monkeypatch,
            FakeAdb(sha_map={remote: f"{'a' * 64}  {remote}\n"}),
        )
        warnings = acq._verify_pulled_file(
            "ZX1G22B7QN", remote, tmp_path / "vanished.db"
        )
        assert len(warnings) == 1
        assert "CHECKSUM MISMATCH" in warnings[0] and "unreadable" in warnings[0]


# ---------------------------------------------------------------------------
# Checksum helpers
# ---------------------------------------------------------------------------


class TestChecksumHelpers:
    def test_sha256_matches_hashlib_for_multi_chunk_file(self, tmp_path):
        blob = tmp_path / "big.bin"
        blob.write_bytes(b"\xa5" * (3 * 1024))
        assert sha256_file(blob, chunk=512) == hashlib.sha256(
            blob.read_bytes()
        ).hexdigest()

    def test_sha256_of_empty_file(self, tmp_path):
        empty = tmp_path / "empty.bin"
        empty.write_bytes(b"")
        assert sha256_file(empty) == hashlib.sha256(b"").hexdigest()

    def test_sha256_of_unreadable_path_is_none(self, tmp_path):
        assert sha256_file(tmp_path) is None  # a directory cannot be read

    def test_checksums_skips_directories(self, tmp_path):
        store = tmp_path / "a.db"
        store.write_bytes(b"x")
        folder = tmp_path / "Media"
        folder.mkdir()
        assert acquisition._checksums([store, folder]) == {
            str(store): hashlib.sha256(b"x").hexdigest()
        }

    def test_checksums_omits_files_it_cannot_hash(self, tmp_path, monkeypatch):
        """An unhashable file is omitted, never recorded with a blank digest.

        Windows offers no portable readable-but-unopenable file, so the
        collaborator (``sha256_file``) is faulted; ``_checksums`` -- the unit
        under test -- is the real implementation.
        """
        store = tmp_path / "a.db"
        store.write_bytes(b"x")
        monkeypatch.setattr(acquisition, "sha256_file", lambda p, chunk=None: None)
        assert acquisition._checksums([store]) == {}


# ---------------------------------------------------------------------------
# Path-containment helpers
# ---------------------------------------------------------------------------


class TestPathContainment:
    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("Message Attachments/AB/IMG_0001.jpg",
             "Message Attachments/AB/IMG_0001.jpg"),
            ("./Media/./x.jpg", "Media/x.jpg"),
            ("../../../etc/passwd", "etc/passwd"),
            ("/absolute/evil.jpg", "absolute/evil.jpg"),
            ("C:\\Windows\\System32\\evil.dll", "Windows/System32/evil.dll"),
            ("nested\\\\double//sep.jpg", "nested/double/sep.jpg"),
            ("../..", None),
            ("", None),
            ("C:", None),
        ],
    )
    def test_safe_relative(self, raw, expected):
        assert acquisition._safe_relative(raw) == expected

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("Pixel 6 Pro", "Pixel-6-Pro"),
            ("../../escape", "escape"),
            ("iPhone_13.backup", "iPhone_13.backup"),
            ("///", "source"),
            ("", "source"),
        ],
    )
    def test_safe_label(self, raw, expected):
        assert acquisition._safe_label(raw) == expected


# ---------------------------------------------------------------------------
# count_messages / _looks_like_sqlite
# ---------------------------------------------------------------------------


class TestCountMessages:
    def test_counts_android_messages_table(self, tmp_path):
        store = make_msgstore(tmp_path / "msgstore.db", n_messages=6)
        assert count_messages(store) == (6, None)

    def test_counts_ios_zwamessage_table(self, tmp_path):
        store = make_chatstorage(tmp_path / "ChatStorage.sqlite", n_messages=9)
        assert count_messages(store) == (9, None)

    def test_counts_legacy_singular_message_table(self, tmp_path):
        store = make_legacy_msgstore(tmp_path / "msgstore.db", n_messages=4)
        assert count_messages(store) == (4, None)

    def test_unopenable_file_yields_warning(self, tmp_path):
        count, warn = count_messages(tmp_path / "ghost.db")
        assert count == 0
        assert "could not open ghost.db" in warn

    def test_malformed_database_yields_warning(self, tmp_path):
        store = make_malformed_sqlite(tmp_path / "msgstore.db")
        count, warn = count_messages(store)
        assert count == 0
        assert "could not read messages from msgstore.db" in warn

    def test_foreign_schema_yields_warning(self, tmp_path):
        store = make_foreign_sqlite(tmp_path / "other.sqlite")
        count, warn = count_messages(store)
        assert count == 0
        assert "unknown schema" in warn

    def test_looks_like_sqlite_handles_unreadable_path(self, tmp_path):
        store = make_msgstore(tmp_path / "msgstore.db")
        assert acquisition._looks_like_sqlite(store) is True
        assert acquisition._looks_like_sqlite(tmp_path) is False  # a directory


# ---------------------------------------------------------------------------
# iTunes backup roots (path detection)
# ---------------------------------------------------------------------------


class TestItunesRoots:
    # PORTABILITY NOTE. These cells assert on Windows-shaped inputs, but they
    # must pass on the ubuntu-latest leg of the coverage matrix too, because
    # `_mobilesync_roots` takes `platform` as a parameter rather than reading
    # sys.platform -- so the win32 branch is exercised on every OS.
    #
    # The expectations are therefore built by JOINING components, never
    # written as one backslash string. A literal like
    # Path(r"C:\Users\u\AppData\Roaming\Apple Computer\MobileSync\Backup") is
    # FOUR path components on Windows but ONE on Linux (a backslash is an
    # ordinary character in a POSIX name), so it can never equal the joined
    # path the implementation returns there. That is a test defect, not a
    # product defect, and it is what made these cells Linux-only failures.
    #
    # Joining is not tautological: the directory NAMES ("Apple Computer" vs
    # "Apple"), the ENV VAR each root comes from, and the ORDER are all still
    # pinned, and asserted again component-wise below.

    def test_windows_roots_from_appdata_and_userprofile(self):
        appdata = r"C:\Users\u\AppData\Roaming"
        profile = r"C:\Users\u"
        env = {"APPDATA": appdata, "USERPROFILE": profile}
        roots = Acquirer._mobilesync_roots(env=env, platform="win32")
        assert roots == [
            Path(appdata) / "Apple Computer" / "MobileSync" / "Backup",
            Path(profile) / "Apple" / "MobileSync" / "Backup",
        ]
        # The classic-iTunes root comes first and is the only one with the
        # "Apple Computer" vendor directory; the Store layout uses "Apple".
        assert [r.parts[-3:] for r in roots] == [
            ("Apple Computer", "MobileSync", "Backup"),
            ("Apple", "MobileSync", "Backup"),
        ]

    def test_macos_root_from_home(self):
        roots = Acquirer._mobilesync_roots(env={"HOME": "/Users/u"}, platform="darwin")
        assert roots == [
            Path("/Users/u/Library/Application Support/MobileSync/Backup")
        ]

    def test_missing_env_yields_no_roots(self):
        assert Acquirer._mobilesync_roots(env={}, platform="win32") == []
        assert Acquirer._mobilesync_roots(env={}, platform="darwin") == []
        assert Acquirer._mobilesync_roots(env={"HOME": "/x"}, platform="linux") == []

    def test_roots_default_to_live_environment(self, monkeypatch):
        appdata = r"C:\live\Roaming"
        monkeypatch.setenv("APPDATA", appdata)
        monkeypatch.delenv("USERPROFILE", raising=False)
        monkeypatch.setattr(acquisition.sys, "platform", "win32")
        # Joined, not a backslash literal -- see the portability note above.
        assert Acquirer._mobilesync_roots() == [
            Path(appdata) / "Apple Computer" / "MobileSync" / "Backup"
        ]

    def test_detect_lists_backup_dirs_newest_first(self, monkeypatch, tmp_path):
        # The code probes <APPDATA>/Apple Computer/MobileSync/Backup/, so the
        # fixture must live under exactly that layout.
        root = tmp_path / "Apple Computer" / "MobileSync" / "Backup"
        old = root / "OLD"
        new = root / "NEW"
        for d in (old, new):
            d.mkdir(parents=True)
            (d / "Info.plist").write_bytes(b"bplist00-fake")
        import os
        import time

        long_ago = time.time() - 100000
        os.utime(old, (long_ago, long_ago))
        monkeypatch.setenv("APPDATA", str(tmp_path))
        monkeypatch.delenv("USERPROFILE", raising=False)
        monkeypatch.setattr(acquisition.sys, "platform", "win32")

        found = Acquirer().detect_itunes_backups()

        assert sorted(Path(p).name for p in found) == ["NEW", "OLD"]
        assert Path(found[0]).name == "NEW"  # newest first

    def test_detect_empty_when_no_roots_exist(self, monkeypatch, tmp_path):
        monkeypatch.setenv("APPDATA", str(tmp_path / "nothing"))
        monkeypatch.delenv("USERPROFILE", raising=False)
        monkeypatch.setattr(acquisition.sys, "platform", "win32")
        assert Acquirer().detect_itunes_backups() == []

    def test_detect_ignores_stray_files_and_markerless_dirs(
        self, monkeypatch, tmp_path
    ):
        root = tmp_path / "Apple Computer" / "MobileSync" / "Backup"
        root.mkdir(parents=True)
        (root / "stray.txt").write_bytes(b"not a backup")
        (root / "EMPTYDIR").mkdir()
        real = root / "REAL"
        real.mkdir()
        (real / "Manifest.db").write_bytes(SQLITE_MAGIC)
        monkeypatch.setenv("APPDATA", str(tmp_path))
        monkeypatch.delenv("USERPROFILE", raising=False)
        monkeypatch.setattr(acquisition.sys, "platform", "win32")

        found = Acquirer().detect_itunes_backups()

        assert [Path(p).name for p in found] == ["REAL"]

    def test_mtime_of_a_vanished_backup_sorts_last_instead_of_raising(
        self, tmp_path
    ):
        """Listing and sorting are separate syscalls; the gap is a real race."""
        present = tmp_path / "here"
        present.mkdir()
        assert acquisition._mtime_or_zero(str(present)) > 0
        assert acquisition._mtime_or_zero(str(tmp_path / "gone")) == 0.0

    def test_detect_skips_unreadable_backup_root(self, monkeypatch, tmp_path):
        """An ACL-protected MobileSync root must not abort detection."""
        root = tmp_path / "Apple Computer" / "MobileSync" / "Backup"
        root.mkdir(parents=True)
        real_iterdir = Path.iterdir

        def denied(self):
            if self == root:
                raise PermissionError("access is denied")
            return real_iterdir(self)

        monkeypatch.setattr(Path, "iterdir", denied)
        monkeypatch.setenv("APPDATA", str(tmp_path))
        monkeypatch.delenv("USERPROFILE", raising=False)
        monkeypatch.setattr(acquisition.sys, "platform", "win32")

        assert Acquirer().detect_itunes_backups() == []


# ---------------------------------------------------------------------------
# iTunes backup fixtures
# ---------------------------------------------------------------------------


def sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()


WA_DOMAIN = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared"


def build_ios_backup(
    root: Path,
    *,
    n_messages: int = 5,
    with_whatsapp: bool = True,
    with_media: bool = False,
    encrypted: bool = False,
    with_manifest: bool = True,
    blob_fileids: bool = False,
    plaintext_store: bool = True,
    name: str = "BACKUP1",
    extra_rows: tuple = (),
    drop_payloads: tuple = (),
    store_schema: str = "ios",
    corrupt_plist: bool = False,
    with_chatstorage: bool = True,
) -> Path:
    """Create a realistic minimal iTunes backup directory.

    ``extra_rows`` adds raw ``(fileID, domain, relativePath, flags)`` rows,
    ``drop_payloads`` names relativePaths whose hash-addressed payload is
    deliberately absent, and ``store_schema`` picks what the ChatStorage
    payload actually contains (``"ios"`` / ``"foreign"``).
    """
    backup = root / name
    backup.mkdir(parents=True)

    rows = []  # (fid_text, domain, relativePath, flags)
    payloads = {}  # fid_text -> bytes

    if with_whatsapp:
        domain = WA_DOMAIN
        if plaintext_store:
            store_path = root / f"cs-{name}.sqlite"
            if store_schema == "foreign":
                make_foreign_sqlite(store_path)
            else:
                make_chatstorage(store_path, n_messages)
            payload = store_path.read_bytes()
        else:
            payload = b"\x00\x01encrypted-ciphertext\x02"
        store_rels = (
            ("ChatStorage.sqlite", "ChatStorage.sqlite-wal", "ChatStorage.sqlite-shm")
            if with_chatstorage
            else ()
        )
        for rel in store_rels:
            fid = sha1_hex(f"{domain}/{rel}")
            rows.append((fid, domain, rel, 1))
            if rel not in drop_payloads:
                payloads[fid] = payload if rel == "ChatStorage.sqlite" else b"companion"
        if with_media:
            for rel in ("Message Attachments/AB/IMG_0001.jpg",):
                fid = sha1_hex(f"{domain}/{rel}")
                rows.append((fid, domain, rel, 1))
                if rel not in drop_payloads:
                    payloads[fid] = b"\xff\xd8jpeg-bytes"

    # A non-WhatsApp row to prove domain filtering.
    fid = sha1_hex("AppDomain-com.apple.notes/Notes.sqlite")
    rows.append((fid, "AppDomain-com.apple.notes", "Notes.sqlite", 1))
    payloads[fid] = b"apple-stuff"

    for extra in extra_rows:
        rows.append(extra)
        extra_fid, _, extra_rel, _ = extra
        if extra_fid is not None and extra_rel not in drop_payloads:
            payloads[extra_fid] = b"\xff\xd8extra-bytes"

    if with_manifest:
        manifest = backup / "Manifest.db"
        conn = sqlite3.connect(manifest)
        conn.execute(
            "CREATE TABLE Files (fileID BLOB, domain TEXT, relativePath TEXT,"
            " flags INTEGER, file BLOB)"
        )
        for fid, domain, rel, flags in rows:
            if fid is None:
                stored = None
            elif blob_fileids:
                stored = sqlite3.Binary(bytes.fromhex(fid))
            else:
                stored = fid
            conn.execute(
                "INSERT INTO Files VALUES (?, ?, ?, ?, NULL)",
                (stored, domain, rel, flags),
            )
        conn.commit()
        conn.close()
        if corrupt_plist:
            (backup / "Manifest.plist").write_bytes(b"not-a-plist-at-all")
        else:
            plistlib.dump(
                {"IsEncrypted": encrypted, "Version": "4.6.0",
                 "Device Name": "iPhone"},
                (backup / "Manifest.plist").open("wb"),
                fmt=plistlib.FMT_BINARY,
            )
    # Hash-addressed payload files (written regardless of manifest presence).
    for fid, payload in payloads.items():
        target = backup / fid[:2] / fid
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    return backup


# ---------------------------------------------------------------------------
# extract_itunes_whatsapp
# ---------------------------------------------------------------------------


class TestExtractItunes:
    def test_extracts_chatstorage_and_counts_messages(self, tmp_path):
        backup = build_ios_backup(tmp_path, n_messages=5)
        out = tmp_path / "extracted"

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(out))

        assert result.source_type == "itunes"
        extracted = [Path(p).name for p in result.file_paths]
        assert "ChatStorage.sqlite" in extracted
        assert "ChatStorage.sqlite-wal" in extracted
        assert "ChatStorage.sqlite-shm" in extracted
        assert result.message_count == 5
        store = out / "ChatStorage.sqlite"
        assert _looks_like_sqlite_file(store)
        names = sqlite_tables(store)
        assert "ZWAMESSAGE" in names
        assert result.checksums[str(store)] == hashlib.sha256(
            store.read_bytes()
        ).hexdigest()

    def test_manifest_fileid_blob_variant_supported(self, tmp_path):
        backup = build_ios_backup(tmp_path, n_messages=2, blob_fileids=True)
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert result.message_count == 2
        assert any(p.endswith("ChatStorage.sqlite") for p in result.file_paths)

    def test_media_extracted_when_requested(self, tmp_path):
        backup = build_ios_backup(tmp_path, with_media=True)
        out = tmp_path / "o"

        without = Acquirer().extract_itunes_whatsapp(str(backup), str(out))
        assert not any("IMG_0001" in p for p in without.file_paths)

        with_media = Acquirer().extract_itunes_whatsapp(
            str(backup), str(tmp_path / "o2"), include_media=True
        )
        assert any("IMG_0001.jpg" in p for p in with_media.file_paths)
        assert (tmp_path / "o2" / "Media" / "Message Attachments" / "AB" / "IMG_0001.jpg").is_file()

    def test_non_whatsapp_domains_are_ignored(self, tmp_path):
        backup = build_ios_backup(tmp_path)
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert not any("Notes.sqlite" in p for p in result.file_paths)

    def test_backup_without_whatsapp_returns_empty_with_warning(self, tmp_path):
        backup = build_ios_backup(tmp_path, with_whatsapp=False)
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert result.file_paths == []
        assert result.message_count == 0
        assert result.checksums == {}
        assert any("no WhatsApp data" in w for w in result.warnings)

    def test_mbdb_backup_rejected(self, tmp_path):
        backup = tmp_path / "old"
        backup.mkdir()
        (backup / "Manifest.mbdb").write_bytes(b"mbdb-bytes")
        with pytest.raises(UnsupportedBackupError):
            Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))

    def test_missing_backup_dir_raises(self, tmp_path):
        with pytest.raises(BackupNotFoundError):
            Acquirer().extract_itunes_whatsapp(
                str(tmp_path / "nope"), str(tmp_path / "o")
            )

    def test_corrupt_manifest_plist_does_not_abort_extraction(self, tmp_path):
        backup = build_ios_backup(tmp_path, n_messages=3, corrupt_plist=True)
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert result.message_count == 3
        assert not any("IsEncrypted" in w for w in result.warnings)

    def test_directory_rows_and_null_fileids_are_skipped(self, tmp_path):
        """Manifest directory rows carry no payload and must not be copied."""
        backup = build_ios_backup(
            tmp_path,
            n_messages=2,
            extra_rows=(
                (None, WA_DOMAIN, "Library", 4),  # NULL fileID, directory row
                (sha1_hex("dirrow"), WA_DOMAIN, "Library/Media", 4),
                (sha1_hex("mediarow"), WA_DOMAIN, "Media/ok.jpg", 1),
            ),
            with_media=False,
        )
        result = Acquirer().extract_itunes_whatsapp(
            str(backup), str(tmp_path / "o"), include_media=True
        )
        names = [Path(p).name for p in result.file_paths]
        assert "ok.jpg" in names
        assert "Library" not in names and "Media" not in names
        assert result.message_count == 2

    def test_rows_whose_payload_is_missing_are_skipped(self, tmp_path):
        backup = build_ios_backup(
            tmp_path,
            n_messages=2,
            with_media=True,
            drop_payloads=(
                "ChatStorage.sqlite-wal",
                "Message Attachments/AB/IMG_0001.jpg",
            ),
        )
        result = Acquirer().extract_itunes_whatsapp(
            str(backup), str(tmp_path / "o"), include_media=True
        )
        names = [Path(p).name for p in result.file_paths]
        assert "ChatStorage.sqlite" in names
        assert "ChatStorage.sqlite-wal" not in names
        assert "IMG_0001.jpg" not in names

    def test_hostile_relative_paths_cannot_escape_the_output_dir(self, tmp_path):
        """Regression: a manifest row could write outside ``output_dir``.

        ``Path(out) / ("Media" / Path("/abs/x"))`` is just ``/abs/x``, so a
        corrupt or hostile Manifest.db used to place files anywhere on disk.
        """
        out = tmp_path / "out"
        escape_target = tmp_path / "ESCAPED.jpg"
        backup = build_ios_backup(
            tmp_path,
            n_messages=1,
            extra_rows=(
                (sha1_hex("up"), WA_DOMAIN, "../../ESCAPED.jpg", 1),
                (sha1_hex("abs"), WA_DOMAIN,
                 str(tmp_path / "ESCAPED.jpg").replace("\\", "/"), 1),
                (sha1_hex("dots"), WA_DOMAIN, "../..", 1),
            ),
        )

        result = Acquirer().extract_itunes_whatsapp(
            str(backup), str(out), include_media=True
        )

        assert not escape_target.exists()
        for path in result.file_paths:
            assert Path(path).resolve().is_relative_to(out.resolve())
        assert any("outside the output directory" in w for w in result.warnings)

    def test_signature_scan_finds_chatstorage_without_manifest(self, tmp_path):
        # A backup with hash-addressed files but no Manifest.db at all.
        backup = tmp_path / "nomani"
        backup.mkdir()
        store = make_chatstorage(tmp_path / "raw.sqlite", n_messages=4)
        fid = sha1_hex("orphan")
        target = backup / fid[:2] / fid
        target.parent.mkdir(parents=True)
        target.write_bytes(store.read_bytes())

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))

        assert result.message_count == 4
        assert any("signature scan" in w for w in result.warnings)

    def test_signature_scan_skips_noise_and_non_whatsapp_sqlite(self, tmp_path):
        """Only files that really carry ZWAMESSAGE may be treated as hits."""
        backup = tmp_path / "nomani"
        (backup / "ab").mkdir(parents=True)
        (backup / "cd").mkdir(parents=True)
        (backup / "ef").mkdir(parents=True)
        (backup / "gh").mkdir(parents=True)

        hit = make_chatstorage(tmp_path / "raw.sqlite", n_messages=7)
        (backup / "ab" / sha1_hex("hit")).write_bytes(hit.read_bytes())
        other = make_msgstore(tmp_path / "android.db", n_messages=3)
        (backup / "cd" / sha1_hex("android")).write_bytes(other.read_bytes())
        (backup / "ef" / sha1_hex("junk")).write_bytes(b"not a database at all")
        (backup / "gh" / sha1_hex("stub")).write_bytes(SQLITE_MAGIC)  # header only
        (backup / "ab" / "Status.plist").write_bytes(b"bplist00")
        (backup / "ab" / "Manifest.mbdx").write_bytes(b"mbdx")

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))

        assert [Path(p).name for p in result.file_paths] == ["ChatStorage.sqlite"]
        assert result.message_count == 7

    def test_signature_scan_keeps_every_hit_under_its_own_name(self, tmp_path):
        """Regression: all hits were copied onto one path, losing all but one."""
        backup = tmp_path / "nomani"
        (backup / "ab").mkdir(parents=True)
        (backup / "cd").mkdir(parents=True)
        first = make_chatstorage(tmp_path / "one.sqlite", n_messages=2)
        second = make_chatstorage(tmp_path / "two.sqlite", n_messages=11)
        (backup / "ab" / sha1_hex("one")).write_bytes(first.read_bytes())
        (backup / "cd" / sha1_hex("two")).write_bytes(second.read_bytes())
        out = tmp_path / "o"

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(out))

        names = sorted(Path(p).name for p in result.file_paths)
        assert names == ["ChatStorage-2.sqlite", "ChatStorage.sqlite"]
        assert len(set(result.checksums.values())) == 2  # both stores survived
        counts = sorted(count_messages(out / n)[0] for n in names)
        assert counts == [2, 11]

    def test_signature_scan_on_file_that_vanishes_mid_scan(self, tmp_path, monkeypatch):
        """A payload deleted between the header probe and the open is skipped."""
        backup = tmp_path / "nomani"
        (backup / "ab").mkdir(parents=True)
        victim = backup / "ab" / sha1_hex("victim")
        victim.write_bytes(make_chatstorage(tmp_path / "v.sqlite").read_bytes())
        real_probe = acquisition._looks_like_sqlite

        def probe_then_vanish(path):
            verdict = real_probe(path)
            Path(path).unlink()  # race: the backup is being pruned underneath us
            return verdict

        monkeypatch.setattr(acquisition, "_looks_like_sqlite", probe_then_vanish)

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))

        assert result.file_paths == []
        assert any("no WhatsApp data" in w for w in result.warnings)

    def test_backup_without_manifest_or_sqlite_reports_nothing_found(self, tmp_path):
        backup = tmp_path / "bare"
        (backup / "ab").mkdir(parents=True)
        (backup / "ab" / "random").write_bytes(b"junk")

        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))

        assert result.file_paths == []
        assert not any("signature scan" in w for w in result.warnings)
        assert any("no WhatsApp data" in w for w in result.warnings)

    def test_encrypted_backup_warns_on_ciphertext(self, tmp_path):
        backup = build_ios_backup(tmp_path, encrypted=True, plaintext_store=False)
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert result.message_count == 0
        assert any("encrypted" in w for w in result.warnings)
        assert any("not a valid SQLite" in w for w in result.warnings)

    def test_foreign_schema_store_warns(self, tmp_path):
        backup = build_ios_backup(tmp_path, store_schema="foreign")
        result = Acquirer().extract_itunes_whatsapp(str(backup), str(tmp_path / "o"))
        assert result.message_count == 0
        assert any("unknown schema" in w for w in result.warnings)

    def test_media_only_backup_has_no_chatstorage_to_count(self, tmp_path):
        backup = build_ios_backup(
            tmp_path, with_chatstorage=False, with_media=True
        )
        result = Acquirer().extract_itunes_whatsapp(
            str(backup), str(tmp_path / "o"), include_media=True
        )
        assert [Path(p).name for p in result.file_paths] == ["IMG_0001.jpg"]
        assert result.message_count == 0
        assert not any("not a valid SQLite" in w for w in result.warnings)

    def test_backup_file_resolves_mdata_companion_and_reports_absence(self, tmp_path):
        backup = tmp_path / "b"
        fid = "ab" + "0" * 38
        (backup / "ab").mkdir(parents=True)
        payload = backup / "ab" / (fid + ".mdata")
        payload.write_bytes(b"payload")

        acq = Acquirer()
        assert acq._backup_file(backup, fid) == payload
        assert acq._backup_file(backup, "cd" + "1" * 38) is None

    def test_directory_flag_detection(self):
        assert Acquirer._is_directory_flag(4) is True
        assert Acquirer._is_directory_flag(1) is False

    def test_read_manifest_plist_rejects_non_dict_and_unreadable(self, tmp_path):
        array_plist = tmp_path / "array.plist"
        plistlib.dump(["not", "a", "dict"], array_plist.open("wb"))
        assert Acquirer._read_manifest_plist(array_plist) is None
        assert Acquirer._read_manifest_plist(tmp_path / "ghost.plist") is None


# ---------------------------------------------------------------------------
# Multi-phone labelling (two sources in one run)
# ---------------------------------------------------------------------------


class TestMultiSourceLabelling:
    def test_two_itunes_backups_without_labels_report_the_overwrite(self, tmp_path):
        """Flat output is kept for compatibility -- but never silently."""
        first = build_ios_backup(tmp_path, n_messages=3, name="PHONE_A")
        second = build_ios_backup(tmp_path, n_messages=8, name="PHONE_B")
        out = tmp_path / "out"
        acq = Acquirer()

        acq.extract_itunes_whatsapp(str(first), str(out))
        clash = acq.extract_itunes_whatsapp(str(second), str(out))

        assert any("was overwritten" in w for w in clash.warnings)

    def test_labels_keep_two_itunes_backups_separate(self, tmp_path):
        first = build_ios_backup(tmp_path, n_messages=3, name="PHONE_A")
        second = build_ios_backup(tmp_path, n_messages=8, name="PHONE_B")
        out = tmp_path / "out"
        acq = Acquirer()

        a = acq.extract_itunes_whatsapp(str(first), str(out), label="iPhone A")
        b = acq.extract_itunes_whatsapp(str(second), str(out), label="iPhone B")

        assert a.message_count == 3 and b.message_count == 8
        assert (out / "iPhone-A" / "ChatStorage.sqlite").is_file()
        assert (out / "iPhone-B" / "ChatStorage.sqlite").is_file()
        assert set(a.file_paths).isdisjoint(b.file_paths)
        assert not any("was overwritten" in w for w in a.warnings + b.warnings)
        # Both stores survived side by side: different content, different digest
        # (the -wal/-shm companions are identical placeholders, so compare the
        # stores themselves).
        store_a = a.checksums[str(out / "iPhone-A" / "ChatStorage.sqlite")]
        store_b = b.checksums[str(out / "iPhone-B" / "ChatStorage.sqlite")]
        assert store_a != store_b


def _bootstrap_canonical_store(path: Path) -> Path:
    """Create an empty store with the reconciler's canonical schema."""
    rec = Reconciler(str(path))
    rec.close()
    return path


def make_phone_msgstore(path: Path, jid: str, subject: str, key_ids) -> Path:
    """A canonical-schema msgstore holding one chat with ``key_ids``."""
    _bootstrap_canonical_store(path)
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO jid (_id, user, server, raw_string) VALUES (1, ?, ?, ?)",
        (jid.split("@")[0], jid.split("@")[-1], jid),
    )
    conn.execute(
        "INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, ?)", (subject,)
    )
    conn.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, from_me, timestamp, "
        "text_data) VALUES (?, 1, ?, 0, ?, ?)",
        [
            (i + 1, key, 1700000000000 + i, f"body {key}")
            for i, key in enumerate(key_ids)
        ],
    )
    conn.commit()
    conn.close()
    return path


class TestMultiPhoneReconcilerHandoff:
    def test_two_sources_in_one_run_produce_two_ingestable_artifacts(
        self, monkeypatch, tmp_path
    ):
        """End-to-end multi-phone story: acquire twice, reconcile both.

        Phone A arrives over (faked) adb, phone B as a manual import. The two
        acquisitions must land as two *distinct, labelled* artifacts, and the
        reconciler must then ingest both into one canonical store with no
        message lost.
        """
        phone_a = make_phone_msgstore(
            tmp_path / "a" / "msgstore.db", "test-contact@s.whatsapp.net", "Phone A chat",
            ["A1", "A2", "SHARED"],
        )
        phone_b = make_phone_msgstore(
            tmp_path / "b" / "msgstore.db", "test-contact@s.whatsapp.net", "Phone B chat",
            ["B1", "SHARED"],
        )
        out = tmp_path / "acquired"
        fake = FakeAdb(
            devices_stdout=ONE_DEVICE,
            ls_map={NEW_DB: "msgstore.db\n"},
            file_map={NEW_DB + "msgstore.db": phone_a},
        )
        patch_adb(monkeypatch, fake)
        acq = Acquirer()

        from_adb = acq.pull_android_backup(
            "ZX1G22B7QN", str(out), include_media=False
        )
        from_manual = acq.import_manual(str(phone_b))

        # --- two distinct, labelled artifacts ---------------------------
        adb_store = Path(from_adb.file_paths[0])
        manual_store = Path(from_manual.file_paths[0])
        assert adb_store != manual_store
        assert adb_store.parent == out / "ZX1G22B7QN" / "Databases"
        assert from_adb.source_type == "adb"
        assert from_manual.source_type == "manual"
        assert from_adb.message_count == 3 and from_manual.message_count == 2
        assert set(from_adb.checksums).isdisjoint(from_manual.checksums)

        # --- the reconciler ingests both --------------------------------
        target = tmp_path / "canonical" / "msgstore.db"
        rec = Reconciler(str(target))
        try:
            report_a = rec.ingest(str(adb_store), source_label="ZX1G22B7QN (adb)")
            report_b = rec.ingest(str(manual_store), source_label="phone-B (manual)")
            merged = sqlite3.connect(target)
            try:
                total = merged.execute("SELECT COUNT(*) FROM message").fetchone()[0]
                keys = {
                    r[0] for r in merged.execute("SELECT key_id FROM message")
                }
            finally:
                merged.close()
            assert rec.verify_zero_loss([str(adb_store), str(manual_store)]) is True
        finally:
            rec.close()

        assert report_a.source_label == "ZX1G22B7QN (adb)"
        assert report_a.inserted == 3
        assert report_b.inserted == 1  # SHARED already present
        assert report_b.duplicates_skipped == 1
        assert keys == {"A1", "A2", "SHARED", "B1"}
        assert total == 4


def _looks_like_sqlite_file(path: Path) -> bool:
    with open(path, "rb") as fh:
        return fh.read(16) == b"SQLite format 3\x00"


def sqlite_tables(path: Path):
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        return [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Manual import
# ---------------------------------------------------------------------------


class TestImportManual:
    def test_msgstore_db_counted(self, tmp_path):
        store = make_msgstore(tmp_path / "msgstore.db", n_messages=3)
        result = Acquirer().import_manual(str(store))
        assert result.source_type == "manual"
        assert result.message_count == 3
        assert result.file_paths == [str(store.resolve())]
        assert result.checksums == {
            str(store.resolve()): hashlib.sha256(store.read_bytes()).hexdigest()
        }
        datetime.fromisoformat(result.timestamp)  # ISO-8601

    def test_chatstorage_counted(self, tmp_path):
        store = make_chatstorage(tmp_path / "ChatStorage.sqlite", n_messages=7)
        result = Acquirer().import_manual(str(store))
        assert result.message_count == 7

    def test_legacy_message_table_counted(self, tmp_path):
        store = make_legacy_msgstore(tmp_path / "msgstore.db", n_messages=5)
        result = Acquirer().import_manual(str(store))
        assert result.message_count == 5
        assert result.warnings == []

    @pytest.mark.parametrize("name", ["msgstore.db.crypt14", "msgstore.db.crypt15"])
    def test_crypt_archive_imported_with_warning(self, tmp_path, name):
        crypt = tmp_path / name
        crypt.write_bytes(b"\x15encrypted")
        result = Acquirer().import_manual(str(crypt))
        assert result.source_type == "manual"
        assert result.message_count == 0
        assert any("encrypted" in w for w in result.warnings)
        assert result.checksums == {
            str(crypt.resolve()): hashlib.sha256(b"\x15encrypted").hexdigest()
        }

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            Acquirer().import_manual(str(tmp_path / "ghost.db"))

    def test_directory_is_not_importable(self, tmp_path):
        folder = tmp_path / "Databases"
        folder.mkdir()
        with pytest.raises(FileNotFoundError):
            Acquirer().import_manual(str(folder))

    @pytest.mark.parametrize(
        "name, payload",
        [
            ("random.bin", b"definitely not a database"),
            ("holiday.jpg", b"\xff\xd8\xff\xe0JFIF-and-more"),
            ("notes.txt", b"just some text"),
            ("empty.db", b""),
        ],
    )
    def test_wrong_file_type_rejected(self, tmp_path, name, payload):
        junk = tmp_path / name
        junk.write_bytes(payload)
        with pytest.raises(UnsupportedFileTypeError) as excinfo:
            Acquirer().import_manual(str(junk))
        assert name in str(excinfo.value)

    def test_unknown_sqlite_schema_warns(self, tmp_path):
        store = make_foreign_sqlite(tmp_path / "other.sqlite")
        result = Acquirer().import_manual(str(store))
        assert result.message_count == 0
        assert any("unknown schema" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# PullResult contract
# ---------------------------------------------------------------------------


def test_pull_result_fields_and_defaults():
    r = PullResult("manual", ["a"], 0, "2026-11-05T00:00:00+00:00")
    assert r.source_type == "manual"
    assert r.file_paths == ["a"]
    assert r.message_count == 0
    assert r.timestamp == "2026-11-05T00:00:00+00:00"
    assert r.warnings == []
    assert r.checksums == {}


def test_module_exports_its_documented_surface():
    for name in acquisition.__all__:
        assert hasattr(acquisition, name), name


# ---------------------------------------------------------------------------
# Script entry point.
#
# `if __name__ == "__main__":` used to carry a coverage-exclusion comment,
# which
# removed 3 statements + 1 branch from the coverage denominator and made the
# reported 100% a 99.37% in disguise. It is covered here the same way wv.py
# and Utility/Utils.py cover theirs -- by actually executing the file as a
# script -- so no line of the gated surface is excluded from measurement.
#
# NO REAL DEVICE IS CONTACTED. `runpy.run_path` re-executes the file, which
# re-imports `subprocess` from sys.modules (the same module object), so
# patching `subprocess.run` is seen by the fresh namespace too. The fake
# raises on every device-modifying adb verb.
# ---------------------------------------------------------------------------


def test_running_acquisition_as_a_script_lists_devices_and_backups(
    monkeypatch, tmp_path, capsys
):
    import runpy

    def fake_run(cmd, *a, **kw):
        assert cmd[0] == "adb", cmd
        forbidden = {
            "push", "install", "uninstall", "shell", "root", "remount",
            "reboot", "restore", "sideload", "clear",
        }
        assert not forbidden & set(cmd), "no test may modify a device: %r" % (cmd,)
        assert cmd[1:] == ["devices", "-l"], cmd
        return subprocess.CompletedProcess(cmd, 0, ONE_DEVICE, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    # An empty, existing MobileSync root: exercises the iTunes branch without
    # reading anything of the user's.
    root = tmp_path / "Apple Computer" / "MobileSync" / "Backup"
    root.mkdir(parents=True)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.delenv("USERPROFILE", raising=False)

    namespace = runpy.run_path(acquisition.__file__, run_name="__main__")

    assert namespace["__name__"] == "__main__"
    # The guard body ran: it bound `acq` and printed both lines.
    assert isinstance(namespace["acq"], namespace["Acquirer"])
    out = capsys.readouterr().out
    assert "Android devices:" in out
    assert "ZX1G22B7QN" in out
    assert "iTunes backups: []" in out
