#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Error-path, exit-code and ``--help`` tests for the ``wv`` command line.

``tests/test_cli.py`` covers the happy paths of every subcommand.  This
file covers the half a CLI is actually judged on: what a user sees when
they mistype a path, point at a corrupt archive, hand ``--key`` the wrong
kind of file, press Ctrl-C at the key prompt, or forget an argument.

Three properties are asserted throughout, because they are the contract
a shell script depends on:

1. **Exit codes are conventional** -- ``0`` success, ``1`` operational
   failure, ``2`` bad usage (argparse and unresolvable ``--key``),
   ``130`` interrupted.
2. **Messages go to the right stream** -- diagnostics on stderr, results
   on stdout.
3. **No Python traceback ever reaches the user.**  Property 3 is checked
   twice over: in-process (an unhandled exception would escape
   ``wv.main`` and fail the test outright) and, for a representative
   matrix, by running ``wv.py`` as a real subprocess and reading the
   stderr a user would actually get.

Every fixture is synthetic.  ``SYNTHETIC_E2E_KEY`` is a made-up 64-hex
string used only to build and then read back a throwaway archive inside
``tmp_path``; no real key, phone number or archive path appears here.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_cli_paths.py -v --tb=short
"""

import hashlib
import hmac
import importlib.util
import os
import re
import sqlite3
import subprocess
import sys
import zlib
from pathlib import Path

import pytest
from Cryptodome.Cipher import AES

import wv
from Utility import acquisition
from Utility.acquisition import AcquisitionError
from Utility.reconciler import Reconciler

# ---------------------------------------------------------------------------
# Synthetic fixtures (no real keys, no real archives)
# ---------------------------------------------------------------------------

#: Made-up 64-hex E2E password.  Only ever used to encrypt a throwaway
#: archive in tmp_path and decrypt it again in the same test.
SYNTHETIC_E2E_KEY = "deadbeef" * 8

#: A different synthetic key, for "wrong key" assertions.
OTHER_SYNTHETIC_KEY = "feedface" * 8

#: crypt15 header: a 2-byte length varint (0x87 0x01 = 135) followed by
#: 135 bytes of protobuf, with the 16-byte IV at [8:24].  Assembled here
#: from the documented field layout instead of copied out of a real
#: backup, so this file carries nobody's archive bytes.
_CRYPT15_VARINT = bytes.fromhex("8701")               # header_len = 135
_CRYPT15_FIELD_PREFIX = bytes.fromhex("08011a120a10")  # field1=1, field3={IV}
_CRYPT15_IV_SLOT = b"\x00" * 16                        # patched per archive
_CRYPT15_HEADER_TAIL = b"\x00" * (
    135 - len(_CRYPT15_FIELD_PREFIX) - len(_CRYPT15_IV_SLOT)
)
_CRYPT15_HEADER = (_CRYPT15_VARINT + _CRYPT15_FIELD_PREFIX
                   + _CRYPT15_IV_SLOT + _CRYPT15_HEADER_TAIL)
assert len(_CRYPT15_HEADER) == 137, len(_CRYPT15_HEADER)

#: 16 synthetic trailer bytes (a real file's trailer is opaque to us).
_CRYPT15_TRAILER = bytes(range(16))


def _derive_main_key(key_hex: str) -> bytes:
    """Independent HKDF-ish derivation (never calls Utility.decryptor)."""
    key_stream = bytes.fromhex(key_hex)
    intermediate = hmac.new(b"\x00" * 32, key_stream, hashlib.sha256).digest()
    return hmac.new(intermediate, b"backup encryption\x01",
                    hashlib.sha256).digest()


def make_sqlite_bytes(tmp_path: Path) -> bytes:
    """A minimal valid SQLite file as bytes."""
    scratch = tmp_path / "_scratch_for_bytes.db"
    conn = sqlite3.connect(scratch)
    conn.execute("CREATE TABLE message (_id INTEGER PRIMARY KEY, key_id TEXT)")
    conn.execute("INSERT INTO message (key_id) VALUES ('SYNTH1')")
    conn.commit()
    conn.close()
    data = scratch.read_bytes()
    scratch.unlink()
    return data


def build_crypt15(path: Path, db: bytes, key_hex: str) -> Path:
    """Write a crypt15 archive with raw Cryptodome (never the decryptor)."""
    iv = os.urandom(16)
    header = bytearray(_CRYPT15_HEADER)
    header[8:24] = iv
    cipher = AES.new(_derive_main_key(key_hex), AES.MODE_GCM, iv, mac_len=16)
    ciphertext, tag = cipher.encrypt_and_digest(zlib.compress(db, 1))
    path.write_bytes(bytes(header) + ciphertext + tag + _CRYPT15_TRAILER)
    return path


MSGSTORE_SCHEMA = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT,
    agent INTEGER, type INTEGER, raw_string TEXT, device INTEGER);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
    hidden INTEGER, subject TEXT, created_timestamp INTEGER,
    display_message_row_id INTEGER, last_message_row_id INTEGER,
    archived INTEGER, sort_timestamp INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
    from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER, status INTEGER,
    broadcast INTEGER, recipient_count INTEGER, participant_hash TEXT,
    origination_flags INTEGER, origin INTEGER, timestamp INTEGER,
    received_timestamp INTEGER, receipt_server_timestamp INTEGER,
    message_type INTEGER, text_data TEXT, starred INTEGER,
    lookup_tables INTEGER, sort_id INTEGER, message_add_on_flags INTEGER,
    view_mode INTEGER, translated_text TEXT, view_replies_thread_id INTEGER,
    server_sts INTEGER);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER, file_path TEXT, file_size INTEGER, media_key BLOB,
    media_key_timestamp INTEGER, width INTEGER, height INTEGER,
    mime_type TEXT, file_length INTEGER, media_name TEXT, file_hash TEXT,
    media_duration INTEGER, media_caption TEXT, is_offloaded INTEGER);
"""


def make_msgstore(path: Path, jid: str = "synth@s.whatsapp.net",
                  key_ids=("K1",)) -> Path:
    """A tiny msgstore: one chat, one message per key_id."""
    conn = sqlite3.connect(path)
    conn.executescript(MSGSTORE_SCHEMA)
    conn.execute("INSERT INTO jid (_id, user, server, raw_string) "
                 "VALUES (1, ?, 's.whatsapp.net', ?)",
                 (jid.split("@")[0], jid))
    conn.execute("INSERT INTO chat (_id, jid_row_id, subject) "
                 "VALUES (1, 1, NULL)")
    for i, key_id in enumerate(key_ids, start=1):
        conn.execute(
            "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
            "timestamp, text_data, sort_id) VALUES (?, 1, 0, ?, ?, ?, ?)",
            (i, key_id, 1700000000 + i, f"synthetic {key_id}", i),
        )
    conn.commit()
    conn.close()
    return path


def make_corrupt_db(path: Path) -> Path:
    """A file that sqlite3 opens but rejects as "file is not a database"."""
    path.write_bytes(b"this is definitely not a SQLite database " * 40)
    return path


ONE_FAKE_DEVICE = (
    "List of devices attached\n"
    "SYNTHSERIAL1    device usb:1-1 product:synth model:Synth_Phone "
    "device:synth transport_id:1\n\n"
)


class _CompletedProcessStub:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


#: Device-modifying adb verbs.  The fake below refuses all of them, so a
#: test can never reach a real phone even if the fake were mis-wired.
FORBIDDEN_ADB_VERBS = frozenset({
    "push", "install", "install-multiple", "uninstall", "root", "unroot",
    "remount", "reboot", "restore", "sideload", "disable-verity",
})


class FakeAdb:
    """Minimal ``subprocess.run`` stand-in for the adb boundary.

    Only the process boundary is faked: the real
    ``Acquirer.pull_android_backup`` logic still runs, so any filesystem
    error it hits is genuine rather than injected.  Any device-modifying
    verb raises -- a test must never be able to touch a real phone.
    """

    def __init__(self, devices_stdout=ONE_FAKE_DEVICE, listings=None):
        self.devices_stdout = devices_stdout
        self.listings = listings or {}
        self.commands = []

    def __call__(self, cmd, timeout=None, **kwargs):
        args = list(cmd[1:])
        self.commands.append(args)
        forbidden = FORBIDDEN_ADB_VERBS.intersection(args)
        if forbidden:
            raise AssertionError(
                f"a test must never issue adb {sorted(forbidden)}")
        if args == ["devices", "-l"]:
            return _CompletedProcessStub(0, self.devices_stdout, "")
        if "ls" in args:
            listing = self.listings.get(args[-1])
            if listing is not None:
                return _CompletedProcessStub(0, listing, "")
            return _CompletedProcessStub(1, "", "ls: No such file")
        if "pull" in args:
            return _CompletedProcessStub(1, "", "adb: pull failed")
        return _CompletedProcessStub(1, "", f"unexpected: {args}")


#: The modern on-device WhatsApp database directory.
ANDROID_DB_DIR = ("/sdcard/Android/media/com.whatsapp/WhatsApp/"
                  "Databases/")


class _PullResultStub:
    """Stand-in for Utility.acquisition's pull-result record."""

    def __init__(self, file_paths=(), warnings=(), message_count=0,
                 source_type="stub", timestamp="2026-01-01T00:00:00+00:00"):
        self.file_paths = list(file_paths)
        self.warnings = list(warnings)
        self.message_count = message_count
        self.source_type = source_type
        self.timestamp = timestamp


def parse_args(argv):
    """Namespace for one command line, without dispatching it."""
    return wv.build_parser().parse_args(argv)


# ===========================================================================
# --help and argparse usage errors (exit code 2)
# ===========================================================================

SUBCOMMANDS = ("acquire", "decrypt", "reconcile", "gaps", "verify", "view")


class TestHelpAndUsage:
    @pytest.mark.parametrize("sub", SUBCOMMANDS)
    def test_subcommand_help_exits_0_and_prints_usage(self, sub, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main([sub, "--help"])
        assert excinfo.value.code == 0
        captured = capsys.readouterr()
        assert captured.out.startswith(f"usage: wv.py {sub}")
        assert captured.err == ""

    def test_top_level_help_lists_every_subcommand(self, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main(["--help"])
        assert excinfo.value.code == 0
        out = capsys.readouterr().out
        for sub in SUBCOMMANDS:
            assert sub in out
        # The epilog documents the exit-code contract and the escape hatch.
        assert "WV_TRACEBACK=1" in out
        assert "130 interrupted" in out

    def test_no_subcommand_is_a_usage_error(self, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main([])
        assert excinfo.value.code == 2
        assert "required" in capsys.readouterr().err

    def test_unknown_subcommand_is_a_usage_error(self, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main(["frobnicate"])
        assert excinfo.value.code == 2
        assert "invalid choice" in capsys.readouterr().err

    @pytest.mark.parametrize("argv, missing", [
        (["decrypt"], "file"),
        (["reconcile"], "target"),
        (["reconcile", "only-the-target.db"], "source"),
        (["gaps"], "target"),
        (["gaps", "only-the-target.db"], "phone"),
        (["verify"], "target"),
        (["verify", "only-the-target.db"], "source"),
        (["view"], "file"),
    ])
    def test_missing_required_argument_exits_2(self, argv, missing, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main(argv)
        assert excinfo.value.code == 2
        err = capsys.readouterr().err
        assert "the following arguments are required" in err
        assert missing in err

    def test_acquire_sources_are_mutually_exclusive(self, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main(["acquire", "--itunes", "--manual", "x.db"])
        assert excinfo.value.code == 2
        assert "not allowed with" in capsys.readouterr().err

    def test_unknown_option_exits_2(self, capsys):
        with pytest.raises(SystemExit) as excinfo:
            wv.main(["view", "x.db", "--nonsense"])
        assert excinfo.value.code == 2
        assert "unrecognized arguments" in capsys.readouterr().err


# ===========================================================================
# acquire: iTunes discovery, empty result, environment failures
# ===========================================================================


class TestAcquireErrorPaths:
    def test_itunes_without_backup_and_none_found_exits_1(
            self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(wv.Acquirer, "detect_itunes_backups",
                            lambda self: [])
        rc = wv.main(["acquire", "--itunes", "--out", str(tmp_path / "o")])
        captured = capsys.readouterr()
        assert rc == 1
        assert "no local iTunes backup found" in captured.err
        assert "--backup" in captured.err

    def test_itunes_without_backup_uses_the_newest_found(
            self, monkeypatch, tmp_path, capsys):
        newest = tmp_path / "Backup-2026"
        oldest = tmp_path / "Backup-2019"
        seen = {}

        monkeypatch.setattr(wv.Acquirer, "detect_itunes_backups",
                            lambda self: [str(newest), str(oldest)])

        def fake_extract(self, backup, out, include_media=True):
            seen["backup"] = backup
            seen["include_media"] = include_media
            return _PullResultStub(file_paths=[str(tmp_path / "ChatStorage")],
                                   message_count=7, source_type="itunes")

        monkeypatch.setattr(wv.Acquirer, "extract_itunes_whatsapp",
                            fake_extract)

        rc = wv.main(["acquire", "--itunes", "--out", str(tmp_path / "o"),
                      "--no-media"])
        out = capsys.readouterr().out
        assert rc == 0
        assert seen["backup"] == str(newest)      # newest wins
        assert seen["include_media"] is False     # --no-media is honoured
        assert f"using newest iTunes backup: {newest}" in out
        assert "messages    : 7" in out

    def test_acquiring_nothing_is_not_exit_0(self, monkeypatch, tmp_path,
                                             capsys):
        """A pull that produced no files must be distinguishable in $?."""
        monkeypatch.setattr(
            wv.Acquirer, "extract_itunes_whatsapp",
            lambda self, backup, out, include_media=True: _PullResultStub(
                file_paths=[], warnings=["no WhatsApp data found in backup"],
                source_type="itunes"),
        )
        rc = wv.main(["acquire", "--itunes", "--backup", str(tmp_path),
                      "--out", str(tmp_path / "o")])
        captured = capsys.readouterr()
        assert rc == 1
        assert "files       : (none)" in captured.out
        assert "warning     : no WhatsApp data found in backup" in captured.out
        assert "no WhatsApp archive files were acquired" in captured.err

    def test_manual_missing_file_reports_one_error_line(self, tmp_path,
                                                        capsys):
        rc = wv.main(["acquire", "--manual", str(tmp_path / "ghost.db")])
        err = capsys.readouterr().err
        assert rc == 1
        assert err.startswith("error: ")
        assert "Traceback" not in err

    def test_manual_corrupt_file_is_rejected(self, tmp_path, capsys):
        corrupt = make_corrupt_db(tmp_path / "junk.db")
        rc = wv.main(["acquire", "--manual", str(corrupt)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "neither a SQLite database nor" in err

    def test_out_path_blocked_by_a_file_is_reported_not_raised(
            self, monkeypatch, tmp_path, capsys):
        """An --out path with a plain file in the way is OSError, not a bug.

        Only ``subprocess.run`` is faked: the real acquirer runs and the
        ``FileExistsError`` it hits creating ``<out>/<serial>/`` is a real
        filesystem error, not an injected one.
        """
        blocker = tmp_path / "in_the_way"
        blocker.write_text("x")
        adb = FakeAdb(listings={ANDROID_DB_DIR: "msgstore.db.crypt15\n"})
        monkeypatch.setattr(acquisition.subprocess, "run", adb)

        rc = wv.main(["acquire", "--adb", "--out", str(blocker)])
        err = capsys.readouterr().err
        assert rc == 1
        assert err.startswith("error: ")
        assert "Traceback" not in err
        assert "WV_TRACEBACK=1" in err      # the hint, not a traceback
        assert blocker.read_text() == "x"   # the blocking file is untouched

    def test_corrupt_itunes_manifest_is_reported_not_raised(
            self, tmp_path, capsys):
        backup = tmp_path / "backup"
        backup.mkdir()
        make_corrupt_db(backup / "Manifest.db")
        rc = wv.main(["acquire", "--itunes", "--backup", str(backup),
                      "--out", str(tmp_path / "o")])
        err = capsys.readouterr().err
        assert rc == 1
        assert "file is not a database" in err
        assert "Traceback" not in err

    def test_adb_failure_is_reported_as_one_line(self, monkeypatch, tmp_path,
                                                 capsys):
        def refusing_pull(self, serial, out, include_media=True):
            raise AcquisitionError("no adb device attached")

        monkeypatch.setattr(wv.Acquirer, "pull_android_backup", refusing_pull)
        rc = wv.main(["acquire", "--adb", "--out", str(tmp_path / "o")])
        err = capsys.readouterr().err
        assert rc == 1
        assert err.startswith("error: no adb device attached")
        assert "Traceback" not in err

    def test_no_device_attached_is_reported_by_the_real_acquirer(
            self, monkeypatch, tmp_path, capsys):
        """End-to-end through the real acquirer with an empty device list."""
        adb = FakeAdb(devices_stdout="List of devices attached\n\n")
        monkeypatch.setattr(acquisition.subprocess, "run", adb)
        rc = wv.main(["acquire", "--adb", "--out", str(tmp_path / "o")])
        err = capsys.readouterr().err
        assert rc == 1
        assert err.startswith("error: ")
        assert "no Android device" in err
        assert "Traceback" not in err
        assert adb.commands == [["devices", "-l"]]   # nothing else was run

    def test_serial_is_forwarded_to_the_acquirer(self, monkeypatch, tmp_path,
                                                 capsys):
        seen = {}

        def fake_pull(self, serial, out, include_media=True):
            seen["serial"] = serial
            seen["out"] = out
            return _PullResultStub(file_paths=["msgstore.db.crypt15"],
                                   message_count=1, source_type="adb",
                                   warnings=["store stays encrypted"])

        monkeypatch.setattr(wv.Acquirer, "pull_android_backup", fake_pull)
        rc = wv.main(["acquire", "--adb", "--serial", "SYNTHSERIAL1",
                      "--out", str(tmp_path / "o")])
        out = capsys.readouterr().out
        assert rc == 0
        assert seen["serial"] == "SYNTHSERIAL1"
        assert "warning     : store stays encrypted" in out
        assert "  - msgstore.db.crypt15" in out


# ===========================================================================
# decrypt: key resolution, prompts, output-write failures
# ===========================================================================


class _FakeStdin:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


class TestDecryptKeyResolution:
    def test_crypt15_key_is_prompted_hidden_on_a_terminal(
            self, monkeypatch, tmp_path, capsys):
        plaintext = make_sqlite_bytes(tmp_path)
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15", plaintext,
                                SYNTHETIC_E2E_KEY)
        prompts = []
        monkeypatch.setattr(wv.sys, "stdin", _FakeStdin(tty=True))
        monkeypatch.setattr(wv.getpass, "getpass",
                            lambda prompt: prompts.append(prompt)
                            or SYNTHETIC_E2E_KEY)

        def input_would_echo_the_key(prompt):
            raise AssertionError("the E2E key must be read with getpass")

        monkeypatch.setattr("builtins.input", input_would_echo_the_key)

        out = tmp_path / "plain.db"
        rc = wv.main(["decrypt", str(archive), "--out", str(out)])
        assert rc == 0
        assert out.read_bytes() == plaintext
        # getpass, not input: the key must never be echoed.
        assert prompts == ["E2E key (64 hex chars, input hidden): "]
        assert "SQLite ok=True" in capsys.readouterr().out

    def test_crypt14_key_file_path_is_prompted_visibly(
            self, monkeypatch, tmp_path, capsys):
        """crypt14 prompts with input() because a path is not a secret."""
        archive = tmp_path / "msgstore.db.crypt14"
        archive.write_bytes(b"\x00" * 600)       # detected by extension
        key_file = tmp_path / "encrypted_backup.key"
        key_file.write_bytes(bytes(158))

        prompts = []
        monkeypatch.setattr(wv.sys, "stdin", _FakeStdin(tty=True))
        monkeypatch.setattr("builtins.input",
                            lambda prompt: prompts.append(prompt)
                            or str(key_file))

        rc = wv.main(["decrypt", str(archive)])
        assert prompts == ["Path to the 158-byte crypt14 key file: "]
        # The all-zero archive cannot decrypt; what matters is that the
        # prompted path was accepted and the failure is reported cleanly.
        assert rc == 1
        err = capsys.readouterr().err
        assert err.startswith("error: ")
        assert "Traceback" not in err

    def test_non_terminal_stdin_skips_the_prompt_and_exits_2(
            self, monkeypatch, tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        monkeypatch.setattr(wv.sys, "stdin", _FakeStdin(tty=False))

        def must_not_be_called(prompt):
            raise AssertionError("getpass must not run off a terminal")

        monkeypatch.setattr(wv.getpass, "getpass", must_not_be_called)

        rc = wv.main(["decrypt", str(archive)])
        assert rc == 2
        assert "no key given" in capsys.readouterr().err

    def test_eof_at_the_prompt_exits_2(self, monkeypatch, tmp_path, capsys):
        archive = tmp_path / "msgstore.db.crypt14"
        archive.write_bytes(b"\x00" * 600)
        monkeypatch.setattr(wv.sys, "stdin", _FakeStdin(tty=True))

        def eof(prompt):
            raise EOFError

        monkeypatch.setattr("builtins.input", eof)
        rc = wv.main(["decrypt", str(archive)])
        assert rc == 2
        assert "no key given" in capsys.readouterr().err

    def test_ctrl_c_at_the_prompt_exits_130_without_a_traceback(
            self, monkeypatch, tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        monkeypatch.setattr(wv.sys, "stdin", _FakeStdin(tty=True))

        def interrupt(prompt):
            raise KeyboardInterrupt

        monkeypatch.setattr(wv.getpass, "getpass", interrupt)
        rc = wv.main(["decrypt", str(archive)])
        err = capsys.readouterr().err
        assert rc == 130                        # 128 + SIGINT
        assert err.strip() == "interrupted"

    def test_quoted_and_padded_key_is_accepted(self, tmp_path, capsys):
        """Shell copy-paste leaves quotes and whitespace; strip them."""
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        rc = wv.main(["decrypt", str(archive), "--no-prompt",
                      "--key", f'  "{SYNTHETIC_E2E_KEY}"  ',
                      "--out", str(tmp_path / "plain.db")])
        assert rc == 0
        assert "SQLite ok=True" in capsys.readouterr().out

    def test_binary_key_file_for_crypt15_is_a_usage_error(self, tmp_path,
                                                          capsys):
        """The classic mistake: the crypt14 key file handed to crypt15."""
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        key_file = tmp_path / "encrypted_backup.key"
        key_file.write_bytes(bytes(range(256)))   # not valid UTF-8

        rc = wv.main(["decrypt", str(archive), "--key", str(key_file),
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "not a readable text file" in err
        assert "UnicodeDecodeError" in err
        assert ".crypt14" in err                 # points at the real fix
        assert "Traceback" not in err

    def test_unreadable_key_file_is_a_usage_error(self, monkeypatch,
                                                  tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        key_file = tmp_path / "e2e.txt"
        key_file.write_text(SYNTHETIC_E2E_KEY)

        real_open = open

        def denied(path, *args, **kwargs):
            if str(path) == str(key_file):
                raise PermissionError(13, "Permission denied")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr("builtins.open", denied)
        rc = wv.main(["decrypt", str(archive), "--key", str(key_file),
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "PermissionError" in err
        assert "not a readable text file" in err

    def test_crypt14_key_must_name_an_existing_file(self, tmp_path, capsys):
        """For crypt14 the --key argument is a path, never a hex password."""
        archive = tmp_path / "msgstore.db.crypt14"
        archive.write_bytes(b"\x00" * 600)
        rc = wv.main(["decrypt", str(archive), "--no-prompt",
                      "--key", SYNTHETIC_E2E_KEY])
        err = capsys.readouterr().err
        assert rc == 2
        assert "crypt14 needs a path to the 158-byte key file" in err
        assert "is not a file" in err

    def test_crypt15_wrong_key_exits_1(self, tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        rc = wv.main(["decrypt", str(archive), "--key", OTHER_SYNTHETIC_KEY,
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "GCM authentication failed" in err

    def test_malformed_key_exits_1_with_an_actionable_message(self, tmp_path,
                                                              capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        rc = wv.main(["decrypt", str(archive), "--key", "not-hex-at-all",
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "not valid hex" in err


class TestDecryptFileTypeAndOutput:
    def test_unrecognised_file_type_exits_1(self, tmp_path, capsys):
        notes = tmp_path / "shopping-list.txt"
        notes.write_text("milk, eggs, a 4 TB disk")
        rc = wv.main(["decrypt", str(notes), "--key", SYNTHETIC_E2E_KEY,
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "shopping-list.txt" in err
        assert "not a recognised crypt14/crypt15 backup" in err

    def test_directory_as_input_exits_1(self, tmp_path, capsys):
        rc = wv.main(["decrypt", str(tmp_path), "--key", SYNTHETIC_E2E_KEY,
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "no such file" in err

    def test_out_in_a_missing_directory_exits_1(self, tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        target = tmp_path / "no_such_dir" / "plain.db"
        rc = wv.main(["decrypt", str(archive), "--key", SYNTHETIC_E2E_KEY,
                      "--no-prompt", "--out", str(target)])
        err = capsys.readouterr().err
        assert rc == 1
        assert f"cannot write {target}" in err
        assert "Traceback" not in err
        assert not target.exists()

    def test_out_pointing_at_a_directory_exits_1(self, tmp_path, capsys):
        archive = build_crypt15(tmp_path / "msgstore.db.crypt15",
                                make_sqlite_bytes(tmp_path),
                                SYNTHETIC_E2E_KEY)
        existing_dir = tmp_path / "a_directory"
        existing_dir.mkdir()
        rc = wv.main(["decrypt", str(archive), "--key", SYNTHETIC_E2E_KEY,
                      "--no-prompt", "--out", str(existing_dir)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "cannot write" in err
        assert existing_dir.is_dir()             # untouched

    def test_plaintext_input_exits_1(self, tmp_path, capsys):
        plain = tmp_path / "msgstore.db"
        plain.write_bytes(make_sqlite_bytes(tmp_path))
        rc = wv.main(["decrypt", str(plain), "--key", SYNTHETIC_E2E_KEY,
                      "--no-prompt"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "already a plaintext" in err


# ===========================================================================
# reconcile / gaps / verify: target and source failures
# ===========================================================================

STORE_COMMANDS = ("reconcile", "gaps", "verify")


class TestStoreCommandTargetFailures:
    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_corrupt_target_names_the_path_and_exits_1(self, command,
                                                       tmp_path, capsys):
        target = make_corrupt_db(tmp_path / "corrupt-target.db")
        other = make_msgstore(tmp_path / "other.db")
        rc = wv.main([command, str(target), str(other)])
        err = capsys.readouterr().err
        assert rc == 1
        assert f"cannot open target {target}" in err
        assert "file is not a database" in err
        assert "Traceback" not in err

    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_unopenable_target_path_exits_1(self, command, tmp_path, capsys):
        """A plain file where a parent directory should be."""
        blocker = tmp_path / "not-a-directory"
        blocker.write_text("x")
        target = blocker / "store.db"
        other = make_msgstore(tmp_path / "other.db")
        rc = wv.main([command, str(target), str(other)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "cannot open target" in err
        assert "Traceback" not in err

    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_missing_second_argument_exits_1(self, command, tmp_path, capsys):
        target = tmp_path / "new-store.db"
        rc = wv.main([command, str(target), str(tmp_path / "ghost.db")])
        err = capsys.readouterr().err
        assert rc == 1
        assert "source db not found" in err
        assert "Traceback" not in err

    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_corrupt_second_argument_exits_1(self, command, tmp_path, capsys):
        target = tmp_path / "new-store.db"
        corrupt = make_corrupt_db(tmp_path / "corrupt-source.db")
        rc = wv.main([command, str(target), str(corrupt)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "file is not a database" in err
        assert "Traceback" not in err

    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_self_reference_exits_1(self, command, tmp_path, capsys):
        store = make_msgstore(tmp_path / "store.db")
        rc = wv.main([command, str(store), str(store)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "same database" in err
        assert "Traceback" not in err

    @pytest.mark.parametrize("command", STORE_COMMANDS)
    def test_target_is_closed_even_when_the_command_fails(
            self, command, monkeypatch, tmp_path, capsys):
        """The failure path must not leak the target sqlite connection."""
        closes = []

        class CountingReconciler(Reconciler):
            def close(self):
                closes.append(self.target_path)
                super().close()

        monkeypatch.setattr(wv, "Reconciler", CountingReconciler)
        target = tmp_path / "new-store.db"
        rc = wv.main([command, str(target), str(tmp_path / "ghost.db")])
        assert rc == 1
        assert len(closes) == 1, "target connection was not closed once"
        assert closes[0] == str(target)
        capsys.readouterr()


class TestStoreCommandSuccessOutput:
    """The success output is a contract: scripts grep these lines."""

    def test_reconcile_prints_a_per_source_line_and_a_target_total(
            self, tmp_path, capsys):
        src_a = make_msgstore(tmp_path / "a.db", "syntha@s.whatsapp.net",
                              ["K1", "K2"])
        src_b = make_msgstore(tmp_path / "b.db", "synthb@s.whatsapp.net",
                              ["K3"])
        target = tmp_path / "Reconciled-store.db"

        rc = wv.main(["reconcile", str(target), str(src_a), str(src_b)])
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.err == ""

        lines = captured.out.strip().splitlines()
        assert len(lines) == 3          # one per source + the target total
        assert lines[0].startswith("a.db: inserted=2 ")
        assert "duplicates_skipped=0" in lines[0]
        assert "orphans_excluded=0" in lines[0]
        assert "chats_created=1" in lines[0]
        assert "media_copied=0" in lines[0]
        assert lines[1].startswith("b.db: inserted=1 ")
        assert lines[2] == (f"target {target}: 3 messages, 2 chats")

    def test_reconcile_is_idempotent_on_a_second_run(self, tmp_path, capsys):
        """Re-merging the same source must not grow the store.

        The counter *line shape* and the exit code are the CLI's contract;
        how the reconciler apportions "duplicate" vs "orphan" is its own,
        so this asserts the invariant a user depends on -- nothing new was
        inserted and the target totals are unchanged -- not the split.
        """
        source = make_msgstore(tmp_path / "s.db", key_ids=["K1", "K2"])
        target = tmp_path / "Reconciled-store.db"
        assert wv.main(["reconcile", str(target), str(source)]) == 0
        first = capsys.readouterr().out.strip().splitlines()[-1]

        rc = wv.main(["reconcile", str(target), str(source)])
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.err == ""

        lines = captured.out.strip().splitlines()
        assert re.fullmatch(
            r"s\.db: inserted=0 duplicates_skipped=\d+ orphans_excluded=\d+ "
            r"chats_created=0 media_copied=\d+", lines[0]), lines[0]
        assert lines[-1] == first          # totals unchanged by the re-run
        assert lines[-1] == f"target {target}: 2 messages, 1 chats"

    def test_gaps_exits_0_and_says_so_when_the_stores_agree(self, tmp_path,
                                                            capsys):
        phone = make_msgstore(tmp_path / "phone.db", key_ids=["K1", "K2"])
        archive = make_msgstore(tmp_path / "archive.db", key_ids=["K1", "K2"])
        rc = wv.main(["gaps", str(archive), str(phone)])
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.out.strip() == (
            "no gaps: the phone and the archive cover each other")
        assert captured.err == ""

    def test_verify_exits_0_and_prints_pass_when_nothing_was_lost(
            self, tmp_path, capsys):
        src_a = make_msgstore(tmp_path / "a.db", "syntha@s.whatsapp.net",
                              ["K1"])
        src_b = make_msgstore(tmp_path / "b.db", "synthb@s.whatsapp.net",
                              ["K2"])
        target = tmp_path / "Reconciled-store.db"
        assert wv.main(["reconcile", str(target), str(src_a),
                        str(src_b)]) == 0
        capsys.readouterr()

        rc = wv.main(["verify", str(target), str(src_a), str(src_b)])
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.out.strip() == (
            "PASS: every non-orphan source message exists in the target")
        assert captured.err == ""


class TestGapsAndVerifyReporting:
    def test_gaps_reports_a_chat_absent_from_the_archive(
            self, tmp_path, capsys):
        phone = make_msgstore(tmp_path / "phone.db",
                              "synthphone@s.whatsapp.net", ["K1", "K2"])
        archive = tmp_path / "archive.db"
        make_msgstore(archive, "synthother@s.whatsapp.net", ["K9"])
        rc = wv.main(["gaps", str(archive), str(phone)])
        out = capsys.readouterr().out
        assert rc == 1                               # diff-like
        assert "2 chat(s) with gaps:" in out
        assert "chat absent in archive" in out
        assert "chat absent on phone" in out
        assert "only phone" in out and "only archive" in out

        # DIRECTION. The two count columns are the whole point of this
        # table: they say which side is missing messages, and the real
        # campaign question is "how many are missing ON THE PHONE". Asserting
        # only the header strings let the two columns be SWAPPED with the
        # entire CLI suite still green -- i.e. the report could tell the
        # owner the exact inverse and nothing would catch it. So assert the
        # numbers under each header, per chat.
        rows = {}
        for line in out.splitlines():
            if "@s.whatsapp.net" in line:
                parts = line.split()
                rows[parts[0]] = (int(parts[1]), int(parts[2]))
        assert rows == {
            # the phone's chat: 2 keys on the phone, absent from the archive
            "synthphone@s.whatsapp.net": (2, 0),
            # the archive's chat: 1 key in the archive, absent on the phone
            "synthother@s.whatsapp.net": (0, 1),
        }, out
        # And the header order matches that value order, so the columns are
        # labelled the way they are populated.
        header = next(line for line in out.splitlines() if "only phone" in line)
        assert header.index("only phone") < header.index("only archive")

    def test_verify_fail_message_names_the_direction(self, tmp_path, capsys):
        source = make_msgstore(tmp_path / "s.db",
                               "synth@s.whatsapp.net", ["K1", "K2"])
        target = make_msgstore(tmp_path / "t.db",
                               "synth@s.whatsapp.net", ["K1"])
        rc = wv.main(["verify", str(target), str(source)])
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out.startswith("FAIL:")
        assert "missing from the target" in captured.out
        assert captured.err == ""                    # a verdict, not an error


# ===========================================================================
# view
# ===========================================================================


class TestViewErrorPaths:
    def test_missing_viewer_entry_point_exits_1(self, monkeypatch, tmp_path,
                                                capsys):
        store = make_msgstore(tmp_path / "msgstore.db")
        empty_root = tmp_path / "no_app_here"
        empty_root.mkdir()
        monkeypatch.setattr(wv, "PROJECT_ROOT", empty_root)

        def must_not_launch(cmd, **kwargs):
            raise AssertionError("nothing may be launched without main.py")

        monkeypatch.setattr(wv.subprocess, "Popen", must_not_launch)
        rc = wv.main(["view", str(store)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "viewer entry point not found" in err
        assert str(empty_root / "main.py") in err

    def test_launch_failure_is_reported_not_raised(self, monkeypatch,
                                                   tmp_path, capsys):
        store = make_msgstore(tmp_path / "msgstore.db")

        def no_interpreter(cmd, **kwargs):
            raise OSError(8, "Exec format error")

        monkeypatch.setattr(wv.subprocess, "Popen", no_interpreter)
        rc = wv.main(["view", str(store)])
        err = capsys.readouterr().err
        assert rc == 1
        assert "cannot launch the viewer" in err
        assert "Exec format error" in err
        assert "Traceback" not in err

    def test_crypt14_also_announces_the_key_prompt(self, monkeypatch,
                                                   tmp_path, capsys):
        archive = tmp_path / "msgstore.db.crypt14"
        archive.write_bytes(b"\x00" * 600)

        class FakeProc:
            pid = 1234

        monkeypatch.setattr(wv.subprocess, "Popen",
                            lambda cmd, **kwargs: FakeProc())
        rc = wv.main(["view", str(archive)])
        out = capsys.readouterr().out
        assert rc == 0
        assert "prompt for the E2E key" in out
        assert "pid 1234" in out

    @pytest.mark.parametrize(
        "name",
        [
            "msgstore.db.CRYPT15",
            "msgstore.db.Crypt14",
            "MSGSTORE.DB.CRYPT14",
        ],
    )
    def test_the_suffix_check_is_case_insensitive(self, name, monkeypatch,
                                                  tmp_path, capsys):
        """Pins the ``.lower()`` in the crypt-suffix check.

        Windows filesystems are case-insensitive, so a store can genuinely
        arrive named ``.CRYPT15``. Dropping ``.lower()`` left every other
        test green because they all use lowercase names -- the user would
        simply stop being told the viewer is going to ask for a key.
        """
        archive = tmp_path / name
        archive.write_bytes(b"\x00" * 600)

        class FakeProc:
            pid = 7

        monkeypatch.setattr(wv.subprocess, "Popen",
                            lambda cmd, **kwargs: FakeProc())
        rc = wv.main(["view", str(archive)])
        out = capsys.readouterr().out
        assert rc == 0
        assert "prompt for the E2E key" in out, name

    def test_relative_path_is_resolved_before_launching(self, monkeypatch,
                                                        tmp_path, capsys):
        store = make_msgstore(tmp_path / "msgstore.db")
        launched = []

        class FakeProc:
            pid = 99

        monkeypatch.setattr(wv.subprocess, "Popen",
                            lambda cmd, **kwargs: launched.append(cmd)
                            or FakeProc())
        monkeypatch.chdir(tmp_path)
        rc = wv.main(["view", "msgstore.db"])
        assert rc == 0
        assert launched[0][2] == str(store.resolve())
        assert os.path.isabs(launched[0][2])
        capsys.readouterr()


# ===========================================================================
# the operational-error barrier itself
# ===========================================================================


class TestOperationalErrorBarrier:
    def test_barrier_prints_one_line_plus_the_traceback_hint(self, tmp_path,
                                                             capsys):
        corrupt = make_corrupt_db(tmp_path / "corrupt.db")
        rc = wv.main(["reconcile", str(tmp_path / "t.db"), str(corrupt)])
        err = capsys.readouterr().err.strip().splitlines()
        assert rc == 1
        assert err == ["error: file is not a database",
                       "hint: set WV_TRACEBACK=1 for the full Python "
                       "traceback"]

    def test_wv_traceback_env_re_raises_for_bug_reports(self, monkeypatch,
                                                        tmp_path):
        """The diagnostic traceback stays available on request."""
        monkeypatch.setenv(wv._TRACEBACK_ENV, "1")
        corrupt = make_corrupt_db(tmp_path / "corrupt.db")
        with pytest.raises(sqlite3.DatabaseError):
            wv.main(["reconcile", str(tmp_path / "t.db"), str(corrupt)])

    def test_every_operational_error_type_is_in_the_barrier(self):
        """Regression guard: the barrier must keep covering these types."""
        for exc_type in (AcquisitionError, FileNotFoundError,
                         PermissionError, UnicodeDecodeError, ValueError,
                         sqlite3.DatabaseError, sqlite3.OperationalError):
            assert issubclass(exc_type, wv.OPERATIONAL_ERRORS), exc_type

    def test_usage_errors_are_not_swallowed_by_the_barrier(self):
        """CliUsageError must keep exit 2, not be folded into exit 1."""
        assert not issubclass(wv.CliUsageError, wv.OPERATIONAL_ERRORS)
        assert not issubclass(wv.TargetOpenError, wv.OPERATIONAL_ERRORS)


# ===========================================================================
# module entry points
# ===========================================================================


class TestModuleEntryPoints:
    def test_import_anchors_the_project_root_on_sys_path(self, monkeypatch):
        """``python -I`` keeps the script dir off sys.path; wv re-adds it."""
        root = str(Path(wv.__file__).resolve().parent)
        monkeypatch.setattr(sys, "path", [p for p in sys.path if p != root])
        assert root not in sys.path

        spec = importlib.util.spec_from_file_location("wv_reanchored",
                                                      wv.__file__)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        assert root in sys.path
        assert module.PROJECT_ROOT == Path(root)
        # POSITION, not just membership. `insert(0, ...)` is deliberate:
        # the project root must win over anything else on sys.path, or an
        # unrelated installed package named `Utility` would shadow ours.
        # Asserting only membership let `insert(0, ...)` be weakened to
        # `append(...)` with the whole CLI suite still green.
        assert sys.path[0] == root

    def test_import_leaves_sys_path_alone_when_already_anchored(self,
                                                                monkeypatch):
        root = str(Path(wv.__file__).resolve().parent)
        monkeypatch.setattr(sys, "path", [root] + list(sys.path))
        before = list(sys.path)

        spec = importlib.util.spec_from_file_location("wv_anchored",
                                                      wv.__file__)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        assert sys.path == before          # no duplicate entry
        assert module.PROJECT_ROOT == Path(root)

    def test_script_entry_point_exits_with_the_command_status(
            self, monkeypatch, tmp_path, capsys):
        """``python wv.py ...`` must exit with main()'s return code."""
        monkeypatch.setattr(sys, "argv",
                            ["wv.py", "view", str(tmp_path / "ghost.db")])
        source = Path(wv.__file__).read_text(encoding="utf-8")
        code = compile(source, wv.__file__, "exec")

        with pytest.raises(SystemExit) as excinfo:
            exec(code, {"__name__": "__main__", "__file__": wv.__file__})

        assert excinfo.value.code == 1
        assert "no such file" in capsys.readouterr().err


# ===========================================================================
# end-to-end: what a real shell actually sees
# ===========================================================================


def run_wv(args, cwd):
    """Run wv.py as a real subprocess, like a user would."""
    return subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(Path(wv.__file__).resolve())]
        + args,
        capture_output=True, text=True, cwd=str(cwd),
    )


class TestRealProcessInterface:
    """One real-subprocess case per subcommand -- the user's-eye view."""

    @staticmethod
    def _fixtures(tmp_path):
        corrupt = make_corrupt_db(tmp_path / "corrupt.db")
        store = make_msgstore(tmp_path / "store.db")
        return corrupt, store

    @pytest.mark.parametrize("case", ["acquire", "decrypt", "reconcile",
                                      "gaps", "verify", "view"])
    def test_failure_prints_error_not_a_traceback(self, case, tmp_path):
        corrupt, store = self._fixtures(tmp_path)
        argv = {
            "acquire": ["acquire", "--manual", str(tmp_path / "ghost.db")],
            "decrypt": ["decrypt", str(tmp_path / "ghost.crypt15"),
                        "--key", SYNTHETIC_E2E_KEY, "--no-prompt"],
            "reconcile": ["reconcile", str(tmp_path / "t1.db"), str(corrupt)],
            "gaps": ["gaps", str(corrupt), str(store)],
            "verify": ["verify", str(tmp_path / "t2.db"), str(corrupt)],
            "view": ["view", str(tmp_path / "ghost.db")],
        }[case]

        proc = run_wv(argv, tmp_path)
        assert proc.returncode == 1, proc.stderr
        assert "Traceback (most recent call last)" not in proc.stderr
        assert proc.stderr.startswith("error: ")

    @pytest.mark.parametrize("sub", SUBCOMMANDS)
    def test_help_exits_0_in_a_real_process(self, sub, tmp_path):
        proc = run_wv([sub, "--help"], tmp_path)
        assert proc.returncode == 0
        assert proc.stdout.startswith(f"usage: wv.py {sub}")
        assert proc.stderr == ""

    def test_wv_traceback_env_shows_the_traceback_in_a_real_process(
            self, tmp_path):
        corrupt, _store = self._fixtures(tmp_path)
        env = dict(os.environ, WV_TRACEBACK="1")
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8",
             str(Path(wv.__file__).resolve()),
             "reconcile", str(tmp_path / "t.db"), str(corrupt)],
            capture_output=True, text=True, cwd=str(tmp_path), env=env,
        )
        assert proc.returncode == 1
        assert "Traceback (most recent call last)" in proc.stderr
        assert "sqlite3.DatabaseError" in proc.stderr

    def test_successful_run_is_silent_on_stderr(self, tmp_path):
        store = make_msgstore(tmp_path / "store.db")
        phone = make_msgstore(tmp_path / "phone.db")
        proc = run_wv(["gaps", str(store), str(phone)], tmp_path)
        assert proc.returncode == 0
        assert proc.stderr == ""
        assert "no gaps" in proc.stdout


# ---------------------------------------------------------------------------
# Guard: this test module must never carry a real credential
# ---------------------------------------------------------------------------


def test_every_long_hex_literal_in_this_file_is_declared_synthetic():
    """No 64-hex credential may enter this file except the declared fakes.

    Structural, not a denylist: a denylist would have to embed part of the
    real key to look for it.  Instead every 32-byte-or-longer hex run in
    the source must be one of the two constants built above, each of which
    is a repeated 32-char pattern and so cannot be a real random key.
    """
    source = Path(__file__).read_text(encoding="utf-8")
    allowed = {SYNTHETIC_E2E_KEY, OTHER_SYNTHETIC_KEY}
    for run in re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}", source):
        assert run in allowed, f"undeclared long hex literal: {len(run)} chars"

    for key in allowed:
        assert len(key) == 64
        # Each is one 32-char half repeated: structurally impossible for a
        # real random E2E key, so it is safe in a public repository.
        assert key[:32] == key[32:]


@pytest.mark.parametrize("verb", sorted(FORBIDDEN_ADB_VERBS))
def test_the_adb_fake_refuses_every_device_modifying_verb(verb):
    """Hard safety invariant: no test here can write to a real phone.

    Behavioural, not a source scan: the fake that stands in for the adb
    process boundary must raise on every modifying verb, so a mis-wired
    test fails loudly instead of reaching a device.
    """
    adb = FakeAdb()
    with pytest.raises(AssertionError, match="never issue adb"):
        adb(["adb", "-s", "SYNTHSERIAL1", verb, "payload"])


def test_the_adb_fake_allows_only_read_only_verbs():
    """The read-only verbs the acquirer needs must still work."""
    adb = FakeAdb(listings={ANDROID_DB_DIR: "msgstore.db.crypt15\n"})
    assert adb(["adb", "devices", "-l"]).returncode == 0
    listed = adb(["adb", "-s", "S1", "shell", "ls", "-1", ANDROID_DB_DIR])
    assert listed.returncode == 0
    assert "msgstore.db.crypt15" in listed.stdout
    # An unknown directory is a clean non-zero, never an exception.
    assert adb(["adb", "-s", "S1", "shell", "ls", "-1", "/nope"]).returncode
