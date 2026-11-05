#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
``wv`` -- command line for the WhatsApp Archive Viewer.

Wires together the acquisition, decryption, reconciliation and viewer
modules behind one entry point::

    wv.py acquire [--adb | --itunes | --manual <path>]
                  [--out DIR] [--serial S] [--backup PATH] [--no-media]
        Pull a WhatsApp archive from an Android phone (adb), an iTunes
        backup directory, or accept a manual file.

    wv.py decrypt <file> [--key <hex-or-keyfile>] [--out FILE]
        Decrypt a ``msgstore.db.crypt14`` / ``.crypt15`` backup into a
        plaintext SQLite msgstore.  ``--key`` is the 64-hex-char E2E
        password for crypt15, or the path of the 158-byte key file for
        crypt14 (a file holding the hex password also works for crypt15).
        Without ``--key`` the key is prompted for on a terminal.

    wv.py reconcile <target> <source1> [source2 ...]
        Merge one or more source ``msgstore.db`` archives into the target
        canonical store (dedup by ``(chat jid, key_id)``; orphans are
        excluded but counted).

    wv.py gaps <target> <phone>
        Report per-chat message gaps between a live-phone msgstore and the
        canonical archive.  Exits 1 when gaps exist (diff-like), 0 when the
        two stores cover each other.

    wv.py verify <target> <source1> [...]
        Zero-loss proof: every non-orphan ``(jid, key_id)`` of every source
        must exist in the target (set-based EXCEPT).  Exits 0 on pass, 1 on
        loss.

    wv.py view <file>
        Open the file in the viewer GUI.  ``.db`` / ``Reconciled-store.db``
        open directly; ``.crypt14`` / ``.crypt15`` files make the GUI
        prompt for the E2E key and decrypt in memory.

Run ``python wv.py <command> --help`` for per-command options.

Exit codes are conventional: ``0`` success, ``1`` operational failure
(bad input, unreadable archive, gaps found, zero-loss proof failed), ``2``
bad usage (argparse errors and unresolvable ``--key`` arguments) and
``130`` interrupted (Ctrl-C).  Operational failures are reported as a
single ``error: ...`` line -- never as a Python traceback.  Set
``WV_TRACEBACK=1`` in the environment to re-raise instead, which is what
you want when filing a bug report.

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

import argparse
import getpass
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
# Isolated mode (python -I) does not add the script's directory to
# sys.path; anchor it so Utility.* imports resolve from anywhere.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from Utility.acquisition import Acquirer, AcquisitionError
from Utility.decryptor import Decryptor, DecryptorError
from Utility.reconciler import Reconciler

__all__ = ["main"]

#: Extensions the viewer treats as encrypted WhatsApp message stores.
CRYPT_SUFFIXES = (".crypt14", ".crypt15")

#: Extensions the viewer opens directly as plaintext SQLite msgstores
#: (the reconciler's ``Reconciled-store.db`` schema is identical to a
#: plaintext msgstore, so it needs no special handling).
DB_SUFFIXES = (".db",)

_EXIT_OK = 0
_EXIT_ERROR = 1
_EXIT_USAGE = 2
#: 128 + SIGINT, the shell convention for "killed by Ctrl-C".
_EXIT_INTERRUPTED = 130

#: Environment variable that re-enables the raw Python traceback.  The
#: friendly ``error: ...`` line is the default so that a mistyped path
#: never looks like a crash; a bug report still needs the real traceback.
_TRACEBACK_ENV = "WV_TRACEBACK"

#: Exception types that mean "the input or the environment is wrong",
#: not "wv has a bug".  Every one of them is reachable from a plain
#: command line -- a corrupt msgstore raises :class:`sqlite3.DatabaseError`,
#: an unwritable ``--out`` raises :class:`OSError`, a non-UTF-8 key file
#: raises :class:`UnicodeDecodeError` (a :class:`ValueError`) -- so they
#: are reported as one ``error:`` line instead of a traceback.
OPERATIONAL_ERRORS = (
    AcquisitionError,
    DecryptorError,
    OSError,
    ValueError,
    sqlite3.Error,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _print_pull_result(result) -> None:
    print(f"source      : {result.source_type}")
    print(f"acquired at : {result.timestamp}")
    print(f"messages    : {result.message_count}")
    if result.file_paths:
        print("files       :")
        for path in result.file_paths:
            print(f"  - {path}")
    else:
        print("files       : (none)")
    for warning in result.warnings:
        print(f"warning     : {warning}")


class CliUsageError(Exception):
    """Bad CLI usage that argparse cannot express (exit code 2)."""


class TargetOpenError(Exception):
    """The canonical target store could not be opened (exit code 1).

    Carries a message that already names the path, so it is reported
    verbatim rather than through the generic operational barrier.
    """


def _resolve_crypt_key(
    fmt: str, key_arg: str | None, allow_prompt: bool = True
) -> tuple:
    """Resolve ``--key`` / a terminal prompt into decryptor arguments.

    Returns ``(method, value)`` where method is ``"hex"`` (crypt15 E2E
    password) or ``"keyfile"`` (crypt14 158-byte key file).
    """
    if key_arg is None and allow_prompt:
        try:
            if not sys.stdin.isatty():
                raise RuntimeError("stdin is not a terminal")
            if fmt == "crypt14":
                key_arg = input("Path to the 158-byte crypt14 key file: ")
            else:
                key_arg = getpass.getpass("E2E key (64 hex chars, input hidden): ")
        except (EOFError, RuntimeError):
            key_arg = None

    if key_arg is None:
        raise CliUsageError(
            "no key given: pass --key (64-hex E2E password for crypt15, "
            "key-file path for crypt14) or run on a terminal to be prompted."
        )

    key_arg = key_arg.strip().strip('"')

    if fmt == "crypt14":
        if not os.path.isfile(key_arg):
            raise CliUsageError(
                f"crypt14 needs a path to the 158-byte key file; "
                f"'{key_arg}' is not a file"
            )
        return "keyfile", key_arg

    # crypt15: a file holding the hex password is accepted for convenience.
    if os.path.isfile(key_arg):
        try:
            with open(key_arg, "r", encoding="utf-8") as handle:
                key_arg = handle.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            # The classic mistake: handing crypt15 the binary 158-byte
            # crypt14 key file.  Say so instead of dumping a decode error.
            raise CliUsageError(
                f"'{key_arg}' is not a readable text file holding the 64-hex "
                f"E2E password ({type(exc).__name__}); a binary 158-byte "
                f"key file only decrypts a .crypt14 backup"
            ) from exc
    return "hex", key_arg


# ---------------------------------------------------------------------------
# subcommands
# ---------------------------------------------------------------------------


def cmd_acquire(args) -> int:
    acquirer = Acquirer()
    include_media = not args.no_media

    # AcquisitionError / FileNotFoundError / OSError (an --out path with a
    # plain file in the way) / sqlite3.Error (a corrupt iTunes Manifest.db)
    # all reach main()'s operational-error barrier and print one line.
    if args.manual is not None:
        result = acquirer.import_manual(args.manual)
    elif args.itunes:
        backup = args.backup
        if backup is None:
            found = acquirer.detect_itunes_backups()
            if not found:
                print(
                    "error: no local iTunes backup found; pass one "
                    "explicitly with --backup <path>",
                    file=sys.stderr,
                )
                return _EXIT_ERROR
            backup = found[0]
            print(f"using newest iTunes backup: {backup}")
        result = acquirer.extract_itunes_whatsapp(
            backup, args.out, include_media=include_media
        )
    else:  # --adb (default)
        result = acquirer.pull_android_backup(
            args.serial or "", args.out, include_media=include_media
        )

    _print_pull_result(result)
    if not result.file_paths:
        # Nothing was acquired: a shell script must be able to tell that
        # apart from a successful pull, so this is not exit 0.
        print("error: no WhatsApp archive files were acquired", file=sys.stderr)
        return _EXIT_ERROR
    return _EXIT_OK


def cmd_decrypt(args) -> int:
    file_path = args.file
    if not os.path.isfile(file_path):
        print(f"error: no such file: {file_path}", file=sys.stderr)
        return _EXIT_ERROR

    decryptor = Decryptor()
    fmt = decryptor.detect_format(file_path)
    if fmt == "plaintext":
        print(
            "error: file is already a plaintext SQLite database; " "nothing to decrypt",
            file=sys.stderr,
        )
        return _EXIT_ERROR
    if fmt == "unknown":
        print(
            f"error: '{os.path.basename(file_path)}' is not a recognised "
            "crypt14/crypt15 backup",
            file=sys.stderr,
        )
        return _EXIT_ERROR

    kind, key = _resolve_crypt_key(fmt, args.key, allow_prompt=not args.no_prompt)

    try:
        if fmt == "crypt15":
            db_bytes = decryptor.decrypt_crypt15(file_path, key)
        else:
            db_bytes = decryptor.decrypt_crypt14(file_path, key)
    except DecryptorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _EXIT_ERROR

    out_path = args.out or (file_path + "-decrypted.db")
    try:
        with open(out_path, "wb") as handle:
            handle.write(db_bytes)
    except OSError as exc:
        # A missing parent directory or a directory passed as --out must
        # not look like a decryption crash: the plaintext was recovered,
        # only the write failed.
        print(f"error: cannot write {out_path}: {exc}", file=sys.stderr)
        return _EXIT_ERROR
    print(
        f"decrypted {fmt} -> {out_path} "
        f"({len(db_bytes)} bytes, SQLite ok="
        f"{db_bytes.startswith(b'SQLite format 3')})"
    )
    return _EXIT_OK


def _open_target(target: str) -> Reconciler:
    """Open the canonical target store, naming the path on failure.

    ``reconcile`` / ``gaps`` / ``verify`` all funnel through here so that
    an unopenable target reads the same in all three, and so that a bare
    ``file is not a database`` never reaches the user without its path.
    """
    try:
        return Reconciler(target)
    except (OSError, sqlite3.Error) as exc:
        raise TargetOpenError(f"cannot open target {target}: {exc}") from exc


def cmd_reconcile(args) -> int:
    target, sources = args.target, args.sources
    reconciler = _open_target(target)

    # A missing/corrupt source raises FileNotFoundError / ValueError /
    # sqlite3.DatabaseError; the barrier in main() prints it. The target
    # connection is closed either way, so no ResourceWarning leaks out.
    try:
        report = reconciler.reconcile(list(sources))
    finally:
        reconciler.close()

    for src in report.per_source_reports:
        print(
            f"{src.source_label}: inserted={src.inserted} "
            f"duplicates_skipped={src.duplicates_skipped} "
            f"orphans_excluded={src.orphans_excluded} "
            f"chats_created={src.chats_created} "
            f"media_copied={src.media_copied}"
        )
    print(
        f"target {target}: {report.total_messages} messages, "
        f"{report.total_chats} chats"
    )
    return _EXIT_OK


def cmd_gaps(args) -> int:
    reconciler = _open_target(args.target)
    try:
        gaps = reconciler.gap_report(args.phone)
    finally:
        reconciler.close()

    if not gaps:
        print("no gaps: the phone and the archive cover each other")
        return _EXIT_OK

    print(f"{len(gaps)} chat(s) with gaps:")
    print(f"  {'jid':40}  {'only phone':>10}  {'only archive':>12}  cause")
    for gap in gaps:
        name = f" ({gap.name})" if gap.name else ""
        print(
            f"  {gap.jid + name:40}  {gap.only_on_phone:>10}  "
            f"{gap.only_in_archive:>12}  {gap.cause}"
        )
    return _EXIT_ERROR  # diff-like: gaps found


def cmd_verify(args) -> int:
    reconciler = _open_target(args.target)
    try:
        ok = reconciler.verify_zero_loss(list(args.sources))
    finally:
        reconciler.close()

    if ok:
        print("PASS: every non-orphan source message exists in the target")
        return _EXIT_OK
    print("FAIL: some non-orphan source messages are missing from the target")
    return _EXIT_ERROR


def cmd_view(args) -> int:
    file_path = str(Path(args.file).resolve())
    if not os.path.isfile(file_path):
        print(f"error: no such file: {file_path}", file=sys.stderr)
        return _EXIT_ERROR

    main_py = str(PROJECT_ROOT / "main.py")
    if not os.path.isfile(main_py):
        print(f"error: viewer entry point not found: {main_py}", file=sys.stderr)
        return _EXIT_ERROR

    if file_path.lower().endswith(CRYPT_SUFFIXES):
        print("the viewer will prompt for the E2E key and decrypt in memory")

    # The app reads the msgstore path from sys.argv (see
    # View/LoginScreen/login_screen.py: LoginScreenView.on_pre_enter).
    try:
        proc = subprocess.Popen([sys.executable, main_py, file_path])
    except OSError as exc:
        # sys.executable is empty or not executable -- the usual cause is
        # running from a frozen build that bundles no interpreter.
        print(
            f"error: cannot launch the viewer with " f"'{sys.executable}': {exc}",
            file=sys.stderr,
        )
        return _EXIT_ERROR
    print(f"viewer launched (pid {proc.pid}) with {file_path}")
    return _EXIT_OK


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wv.py",
        description="WhatsApp Archive Viewer command line "
        "(acquire + decrypt + reconcile + view).",
        epilog="exit codes: 0 success, 1 failure, 2 bad usage, "
        "130 interrupted. Set WV_TRACEBACK=1 to get the raw Python "
        "traceback instead of a one-line error (for bug reports).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_acq = sub.add_parser(
        "acquire", help="pull a WhatsApp archive from a phone or backup"
    )
    source = p_acq.add_mutually_exclusive_group()
    source.add_argument(
        "--adb",
        action="store_true",
        help="pull from a USB/adb Android device (default)",
    )
    source.add_argument(
        "--itunes", action="store_true", help="extract from a local iTunes backup"
    )
    source.add_argument(
        "--manual", metavar="PATH", help="accept a msgstore/ChatStorage/crypt file"
    )
    p_acq.add_argument(
        "--out",
        default="acquired",
        help="output directory (adb/itunes) [default: acquired]",
    )
    p_acq.add_argument(
        "--serial", default="", help="adb device serial (needed when several attach)"
    )
    p_acq.add_argument(
        "--backup",
        metavar="PATH",
        help="iTunes backup directory [default: newest found]",
    )
    p_acq.add_argument(
        "--no-media", action="store_true", help="skip the WhatsApp Media tree"
    )
    p_acq.set_defaults(func=cmd_acquire)

    p_dec = sub.add_parser("decrypt", help="decrypt a crypt14/crypt15 backup")
    p_dec.add_argument("file", help="msgstore.db.crypt14 / .crypt15 file")
    p_dec.add_argument("--key", help="64-hex E2E password (crypt15) or key-file path")
    p_dec.add_argument("--out", help="output file [default: <file>-decrypted.db]")
    p_dec.add_argument(
        "--no-prompt",
        action="store_true",
        help="never ask for the key on stdin (errors instead)",
    )
    p_dec.set_defaults(func=cmd_decrypt)

    p_rec = sub.add_parser("reconcile", help="merge archives into one target")
    p_rec.add_argument("target", help="target msgstore DB (created if absent)")
    p_rec.add_argument(
        "sources", nargs="+", metavar="source", help="source msgstore DB(s) to merge"
    )
    p_rec.set_defaults(func=cmd_reconcile)

    p_gaps = sub.add_parser(
        "gaps", help="report phone-vs-archive gaps (exit 1 when gaps exist)"
    )
    p_gaps.add_argument("target", help="canonical archive msgstore DB")
    p_gaps.add_argument("phone", help="live-phone msgstore DB")
    p_gaps.set_defaults(func=cmd_gaps)

    p_ver = sub.add_parser("verify", help="zero-loss proof (exit 0 pass / 1 loss)")
    p_ver.add_argument("target", help="canonical archive msgstore DB")
    p_ver.add_argument(
        "sources",
        nargs="+",
        metavar="source",
        help="source DB(s) that must be fully contained",
    )
    p_ver.set_defaults(func=cmd_verify)

    p_view = sub.add_parser("view", help="open a file in the viewer GUI")
    p_view.add_argument(
        "file", help=".db / Reconciled-store.db / .crypt14 / " ".crypt15 file"
    )
    p_view.set_defaults(func=cmd_view)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CliUsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _EXIT_USAGE
    except TargetOpenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _EXIT_ERROR
    except KeyboardInterrupt:
        # Ctrl-C at the hidden key prompt must not look like a crash.
        print("interrupted", file=sys.stderr)
        return _EXIT_INTERRUPTED
    except OPERATIONAL_ERRORS as exc:
        if os.environ.get(_TRACEBACK_ENV):
            raise
        print(f"error: {exc}", file=sys.stderr)
        print(
            f"hint: set {_TRACEBACK_ENV}=1 for the full Python traceback",
            file=sys.stderr,
        )
        return _EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
