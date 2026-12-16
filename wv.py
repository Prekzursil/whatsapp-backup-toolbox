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

    wv.py verify <target> <source1> [...] [--accept-removed MANIFEST ...]
        Zero-loss proof: every non-orphan ``(jid, key_id)`` of every source
        must exist in the target (set-based EXCEPT).  Exits 0 on pass, 1 on
        loss, 2 if a removal manifest cannot be read.  A manifest from
        ``repair --drop-rekeyed-duplicates-from`` accounts for an absent key
        only under that repair's rule, re-checked against the files.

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
import glob
import os
import re
import sqlite3
import subprocess
import sys
from dataclasses import fields
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
# Isolated mode (python -I) does not add the script's directory to
# sys.path; anchor it so Utility.* imports resolve from anywhere.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from Utility.acquisition import Acquirer, AcquisitionError
from Utility.decryptor import (
    CRYPT15_SEAL_SIZE,
    Decryptor,
    DecryptorError,
    verify_seal,
)
from Utility.reconciler import (
    SEV_NOT_CHECKED,
    Reconciler,
    RepairOptions,
)
from Utility.removal_manifest import free_manifest_path, read_manifest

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


def _open_target(
    target: str, read_only: bool = False, bootstrap: bool = True
) -> Reconciler:
    """Open the canonical target store, naming the path on failure.

    ``reconcile`` / ``gaps`` / ``verify`` / ``preflight`` / ``repair`` all
    funnel through here so that an unopenable target reads the same in all
    of them, and so that a bare ``file is not a database`` never reaches the
    user without its path.

    Args:
        target: Path to the target msgstore DB.
        read_only: Forwarded to :class:`Reconciler`. ``preflight`` passes
            ``True`` so that inspecting an archive cannot rewrite it -- the
            default constructor adds four merge indexes, which changes the
            file's bytes and therefore the md5 seal of any container built
            from it.
        bootstrap: Forwarded to :class:`Reconciler`. ``repair`` passes
            ``False``: it repairs an existing payload and must never create
            one -- least of all inside an iPhone ChatStorage named by mistake.
    """
    try:
        return Reconciler(target, read_only=read_only, bootstrap=bootstrap)
    except (OSError, sqlite3.Error, ValueError) as exc:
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
    accepted = []
    for manifest in args.accept_removed:
        try:
            accepted.extend(read_manifest(manifest))
        except (OSError, ValueError) as exc:
            # Unusable input, never confused with a loss (exit 1).
            print(
                f"error: cannot read removal manifest {manifest}: {exc}",
                file=sys.stderr,
            )
            return _EXIT_USAGE
    reconciler = _open_target(args.target)
    try:
        result = reconciler.verify_zero_loss_detail(list(args.sources), accepted)
        surplus = reconciler.count_duplicate_pairs()
    finally:
        reconciler.close()

    if not result.ok:
        print("FAIL: some non-orphan source messages are missing from the target")
        return _EXIT_ERROR
    if result.accepted:
        print(
            "PASS: every non-orphan source message exists in the target, "
            f"except {result.accepted} removed as re-keyed duplicate(s) whose "
            "original it holds (same chat, identical text, within 1 s)"
        )
    else:
        print("PASS: every non-orphan source message exists in the target")
    # verify_zero_loss answers "was anything LOST", which is a different
    # question from "was anything DUPLICATED" -- it is a subset test and stays
    # True on a target holding surplus copies. Printing the surplus count here
    # is what stops a PASS from being read as a proof it never was.
    print(
        "note: this proves nothing was LOST, never that nothing was "
        f"DUPLICATED -- surplus (jid, key_id) rows in the target: {surplus}"
    )
    return _EXIT_OK


def cmd_preflight(args) -> int:
    """Check the importer invariants on a payload, writing nothing."""
    reconciler = _open_target(args.target, read_only=True)
    try:
        report = reconciler.preflight()
    finally:
        reconciler.close()

    for code in sorted(report.counts):
        count = report.counts[code]
        print(f"  {code:42} {'NOT-CHECKED' if count < 0 else count}")
    for finding in report.findings:
        if finding.severity == SEV_NOT_CHECKED:
            continue
        print(f"{finding.severity.upper()}: {finding.code} ({finding.count})")
        print(f"    {finding.detail}")
        if finding.repair:
            flag = finding.repair.replace("_", "-")
            print(f"    repair: wv.py repair {args.target} --{flag}")
    for finding in report.unchecked_blockers:
        print(f"NOT-CHECKED: {finding.code} -- {finding.detail}")

    if report.restorable:
        print("restorable: every blocker check RAN and found nothing")
        return _EXIT_OK
    print(
        "NOT restorable: a blocker is present or could not be measured. "
        "A blocker does not fail loudly on restore -- it de-indexes "
        "silently, so do not stage this payload."
    )
    return _EXIT_ERROR


def cmd_repair(args) -> int:
    """Apply the named repairs to a payload. Mutates the file."""
    flags = [f.name for f in fields(RepairOptions)]
    sender_reference = args.backfill_group_senders_from
    dup_reference = args.drop_rekeyed_duplicates_from
    if args.all:
        options = RepairOptions.everything()
    else:
        chosen = {name: bool(getattr(args, name)) for name in flags}
        if not any(chosen.values()) and not (sender_reference or dup_reference):
            print(
                "error: name at least one repair (or --all); nothing was " "changed",
                file=sys.stderr,
            )
            return _EXIT_USAGE
        options = RepairOptions(**chosen)
    # Refuse an unusable reference BEFORE any repair touches the target.
    for reference, role, check in (
        (sender_reference, "sender", Reconciler.sender_reference_kind),
        (dup_reference, "duplicate", Reconciler.duplicate_reference_kind),
    ):
        if not reference:
            continue
        try:
            check(reference)
        except (ValueError, sqlite3.Error) as exc:
            print(
                f"error: cannot use {reference} as a {role} reference: "
                f"{exc}; nothing was changed",
                file=sys.stderr,
            )
            return _EXIT_ERROR
    manifest = free_manifest_path(args.target) if dup_reference else None

    reconciler = _open_target(args.target, bootstrap=False)
    senders = dups = interrupted = None
    errors = []
    try:
        report = reconciler.repair(options)
        # The repairs above are already committed when a later step fails or
        # is interrupted, so every outcome is reported after them.
        step = None
        try:
            if sender_reference:
                step = "backfilling group senders"
                senders = _attempt(
                    errors,
                    f"backfilling group senders from {sender_reference}",
                    reconciler.backfill_group_senders,
                    sender_reference,
                )
            if dup_reference:
                step = "dropping re-keyed duplicates"
                dups = _attempt(
                    errors,
                    f"dropping re-keyed duplicates using {dup_reference}",
                    reconciler.drop_rekeyed_duplicates,
                    dup_reference,
                    manifest_path=manifest,
                )
        except KeyboardInterrupt:
            interrupted = step  # that step rolled itself back
    finally:
        try:
            reconciler.close()
        except sqlite3.Error as exc:
            errors.append(str(exc))  # reported AFTER the report, not instead

    _print_repair_report(report, senders)
    if dups is not None:
        _print_duplicate_report(dups, manifest, args.target)
    for message in errors:
        print(f"error: {message}", file=sys.stderr)
    if interrupted:
        print(
            f"interrupted while {interrupted}; the repairs listed above WERE "
            "applied",
            file=sys.stderr,
        )
        return _EXIT_INTERRUPTED
    return _EXIT_ERROR if errors else _EXIT_OK


def _attempt(errors, label, call, *args, **kwargs):
    """Run one step that follows the committed repairs.

    A failure is recorded as a named error line -- with any note the step
    attached, such as where a rolled-back manifest went -- instead of
    escaping, so the report of what WAS applied still prints.

    Returns:
        The step's report, or ``None`` when it failed.
    """
    try:
        return call(*args, **kwargs)
    except (ValueError, OSError, sqlite3.Error) as exc:
        notes = "".join("; " + note for note in getattr(exc, "__notes__", ()))
        errors.append(
            f"{label} failed: {exc}{notes}; the repairs listed above WERE applied"
        )
        return None


def _print_repair_report(report, senders) -> None:
    """Print what ``repair`` changed, case by case.

    Args:
        report: The :class:`Utility.reconciler.RepairReport`.
        senders: The group-sender report, or ``None`` when not requested.
    """
    print(f"applied: {', '.join(report.applied) if report.applied else '(none)'}")
    for item in report.not_applicable:
        print(f"not applicable: {item}")
    dedup = report.jid_dedup
    if dedup is not None:
        print(
            f"jid de-duplication: {dedup.groups_collapsed}/"
            f"{dedup.groups_found} group(s) collapsed, "
            f"{dedup.rows_removed} jid row(s) removed, "
            f"{dedup.referrers_updated} referrer(s) updated across "
            f"{dedup.columns_scanned} pointer column(s)"
        )
        print(
            f"  skipped: sentinel={dedup.sentinel_groups_skipped} "
            f"unique-collision={dedup.collision_groups_skipped} "
            f"blank={dedup.blank_groups_found}"
        )
        for column in sorted(dedup.per_column):
            print(f"    {column}: {dedup.per_column[column]}")
    for name, value in (
        ("media rows dropped", report.media_dropped),
        ("inbound statuses normalised", report.statuses_normalised),
        ("jid rows pruned", report.jids_pruned),
        ("jid rows pruned-skipped", report.jids_pruned_skipped),
        ("receipt timestamps backfilled", report.receipt_timestamps_backfilled),
        ("media cells backfilled", report.media_cells_backfilled),
        ("sort_ids renumbered", report.sort_ids_renumbered),
        ("tool indexes stripped", len(report.tool_indexes_stripped)),
    ):
        print(f"{name}: {value}")
    if report.tool_indexes_stripped:
        print(
            "tool indexes stripped (names): " + ", ".join(report.tool_indexes_stripped)
        )
    if report.media_columns_unmappable:
        print(
            "media columns NOT backfilled (no proven value): "
            + ", ".join(report.media_columns_unmappable)
        )
    if senders is not None:
        print(
            f"group senders backfilled: {senders.filled} of {senders.candidates} "
            f"(reference: {senders.reference_kind}; by key "
            f"{senders.filled_by_key}, by content {senders.filled_by_content})"
        )
        print(
            f"  left unattributed: no match {senders.no_match}, reference has "
            f"no sender {senders.reference_without_sender}, ambiguous "
            f"{senders.ambiguous}, sender not in this store "
            f"{senders.sender_jid_absent}, would duplicate a message key "
            f"{senders.key_collision}"
        )
        print(
            f"  look like re-keyed duplicates of a message already in this "
            f"store: {senders.duplicate_suspected}"
        )


def _print_duplicate_report(dups, manifest, target) -> None:
    """Print what ``--drop-rekeyed-duplicates-from`` removed and kept.

    Args:
        dups: The :class:`Utility.reconciler.RekeyedDuplicateReport`.
        manifest: Where the removals were recorded (written only when
            something was removed).
        target: The payload, whose earlier manifests the proof also needs.
    """
    print(
        f"re-keyed duplicates removed: {dups.removed} of {dups.suspected} "
        f"suspected (reference: {dups.reference_kind})"
    )
    print(
        f"  kept: text or instant differs {dups.kept_differs}, ambiguous "
        f"{dups.kept_ambiguous}, something points at the copy "
        f"{dups.kept_referenced}"
    )
    if dups.removed:
        flags = " ".join(f"--accept-removed {path}" for path in _manifests_of(target))
        print(f"  manifest: {manifest}")
        print(
            "  the zero-loss proof now needs every manifest of this payload: "
            f"wv.py verify {target} <sources...> {flags}"
        )
    else:
        print("  no manifest written: nothing was removed")


def _manifests_of(target):
    """Every removal manifest beside ``target``, oldest first.

    A payload repaired twice has one manifest per run, and the zero-loss
    proof needs all of them; ``*.rolled-back.json`` files are not manifests.
    """
    base = os.fspath(target) + ".removed-duplicates"
    shape = re.compile(re.escape(base) + r"(?:_v(\d+))?\.json")
    found = []
    for path in glob.glob(glob.escape(base) + "*.json"):
        match = shape.fullmatch(path)
        if match:
            found.append((int(match.group(1) or 1), path))
    return [path for _version, path in sorted(found)]


def cmd_verify_seal(args) -> int:
    """Check each file's final 16 bytes against md5 of everything before.

    Keyless. This is the gate WhatsApp's own importer applies before it
    decrypts anything (``X/AbstractC3101HAh.A02``), and its ``if`` has no
    ``else`` -- a wrong seal means no progress indicator ever appears. Worst
    verdict wins across a batch so one bad file cannot be lost in a list.
    """
    worst = _EXIT_OK
    for path in args.files:
        try:
            ok, computed, stored = verify_seal(path)
        except (OSError, ValueError) as exc:
            print(f"ERROR     {path}: {exc}")
            worst = _EXIT_USAGE
            continue
        if ok:
            print(f"SEAL-OK   {path}  md5={computed}")
            continue
        if stored == "00" * CRYPT15_SEAL_SIZE:
            print(f"ZERO-SEAL {path}  stored 16 zero bytes, correct is {computed}")
        else:
            print(f"MISMATCH  {path}  computed={computed} stored={stored}")
        if worst != _EXIT_USAGE:
            worst = _EXIT_ERROR
    return worst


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
    p_ver.add_argument(
        "--accept-removed",
        dest="accept_removed",
        metavar="MANIFEST",
        action="append",
        default=[],
        help="a manifest written by repair --drop-rekeyed-duplicates-from "
        "(repeatable). A removed copy's key counts as accounted for only while "
        "its original is still in the same chat with identical text, within 1 s",
    )
    p_ver.set_defaults(func=cmd_verify)

    p_pre = sub.add_parser(
        "preflight",
        help="check the invariants WhatsApp's own importer enforces "
        "(opens the payload read-only)",
    )
    p_pre.add_argument("target", help="payload msgstore DB to inspect")
    p_pre.set_defaults(func=cmd_preflight)

    p_rep = sub.add_parser(
        "repair",
        help="apply NAMED repairs to a payload (opt-in, mutates the file)",
    )
    p_rep.add_argument("target", help="payload msgstore DB to repair")
    p_rep.add_argument(
        "--all", action="store_true", help="every repair (read them first)"
    )
    for _flag in fields(RepairOptions):
        p_rep.add_argument(
            "--" + _flag.name.replace("_", "-"),
            dest=_flag.name,
            action="store_true",
        )
    p_rep.add_argument(
        "--backfill-group-senders-from",
        dest="backfill_group_senders_from",
        metavar="REFERENCE",
        default=None,
        help="fill the sender of incoming group messages that have none, from "
        "a store that still holds it: the source phone's msgstore or an "
        "iPhone ChatStorage.sqlite (opened read-only). Runs after the named "
        "repairs; never overwrites a sender, never invents a jid",
    )
    p_rep.add_argument(
        "--drop-rekeyed-duplicates-from",
        dest="drop_rekeyed_duplicates_from",
        metavar="REFERENCE",
        default=None,
        help="delete re-keyed copies of messages this store also holds under "
        "their original id, as tied to that original by REFERENCE -- which "
        "must be the store the copies were converted from (an iPhone "
        "ChatStorage.sqlite or the source phone's msgstore, holding message "
        "text; opened read-only). Copy and original must agree in text and in "
        "instant to the millisecond; a copy that a message_row_id-shaped "
        "column or message_quoted.key_id points at is kept. Runs last, and "
        "records the removals in a manifest beside the target before "
        "committing them -- wv.py verify needs it",
    )
    p_rep.set_defaults(func=cmd_repair)

    p_seal = sub.add_parser(
        "verify-seal",
        help="keyless integrity check: md5(file[:-16]) == file[-16:]",
    )
    p_seal.add_argument("files", nargs="+", help="crypt14/crypt15 file(s) to check")
    p_seal.set_defaults(func=cmd_verify_seal)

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
