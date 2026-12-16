#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Gap-report logic for the WhatsApp Archive Viewer GUI.

Like :mod:`Model.archive_session` this module is **Kivy-free**: it turns two
paths (a canonical archive and a live-phone ``msgstore.db``) into rows a screen
can render, and it is unit-tested headlessly.

It wraps :meth:`Utility.reconciler.Reconciler.gap_report`, which is a symmetric
per-chat set difference over ``(jid, key_id)`` pairs, and adds the three things
a GUI needs and a library call does not:

1. **The archive is never written to.**  ``Reconciler.__init__`` opens its
   target read-write and runs ``CREATE TABLE IF NOT EXISTS`` on it, so pointing
   it straight at an archive-of-record would modify that file.  By default the
   archive is copied into a private temporary directory first, the report is
   taken from the copy, and the copy is destroyed.
2. **Readable rows.**  A ``ChatGap`` becomes a row with a display name, a
   direction, a signed delta and a plain-English cause.
3. **A summary** suitable for a one-line header.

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

import os
import shutil
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from Model.archive_session import (
    ArchiveError,
    ArchiveFormatError,
    assert_sqlite_bytes,
    make_private_dir,
    shred_file,
)

#: File name of the private archive snapshot used for a report.
SNAPSHOT_NAME = "archive.snapshot.db"

#: Direction labels used in the rows and in the text dump.
ONLY_PHONE = "only on phone"
ONLY_ARCHIVE = "only in archive"
BOTH_WAYS = "diverged both ways"


class GapReportError(ArchiveError):
    """A gap report could not be produced."""


@dataclass
class GapSummary:
    """Totals across every reported chat.

    Attributes:
        chats: Number of chats with at least one one-sided message.
        only_on_phone: Messages present only on the phone, summed.
        only_in_archive: Messages present only in the archive, summed.
    """

    chats: int = 0
    only_on_phone: int = 0
    only_in_archive: int = 0

    @property
    def total(self) -> int:
        """Total one-sided messages in either direction."""
        return self.only_on_phone + self.only_in_archive

    def headline(self) -> str:
        """Return a one-line summary for a screen header."""
        if self.chats == 0:
            return "No gaps: every chat has the same messages on both sides."
        return (
            "%d chat(s) differ - %d message(s) only on the phone, "
            "%d message(s) only in the archive."
            % (self.chats, self.only_on_phone, self.only_in_archive)
        )


@dataclass
class GapReport:
    """A rendered gap report.

    Attributes:
        rows: UI-ready rows, worst divergence first.
        summary: Totals across *rows*.
        archive_path: The archive the report was taken from.
        phone_path: The phone store the archive was compared against.
        snapshotted: Whether a private copy of the archive was used.
    """

    rows: List[dict] = field(default_factory=list)
    summary: GapSummary = field(default_factory=GapSummary)
    archive_path: str = ""
    phone_path: str = ""
    snapshotted: bool = True


def display_name(gap) -> str:
    """Return the best human label for a chat.

    Args:
        gap: A :class:`Utility.reconciler.ChatGap`.

    Returns:
        The chat subject when there is one, else the jid's local part, else the
        raw jid, else ``"(unnamed chat)"``.
    """
    name = (getattr(gap, "name", "") or "").strip()
    if name:
        return name
    jid = (getattr(gap, "jid", "") or "").strip()
    if not jid:
        return "(unnamed chat)"
    local = jid.split("@", 1)[0]
    return local or jid


def gap_direction(gap) -> str:
    """Classify which side of a gap is missing messages.

    Args:
        gap: A :class:`Utility.reconciler.ChatGap`.

    Returns:
        :data:`ONLY_PHONE`, :data:`ONLY_ARCHIVE` or :data:`BOTH_WAYS`.
    """
    phone = int(getattr(gap, "only_on_phone", 0) or 0)
    archive = int(getattr(gap, "only_in_archive", 0) or 0)
    if phone and archive:
        return BOTH_WAYS
    if phone:
        return ONLY_PHONE
    return ONLY_ARCHIVE


def format_gap_row(gap) -> dict:
    """Turn one ``ChatGap`` into a flat, display-ready row.

    Args:
        gap: A :class:`Utility.reconciler.ChatGap`.

    Returns:
        A dict with ``name``, ``jid``, ``only_on_phone``, ``only_in_archive``,
        ``direction``, ``cause``, ``total`` and a ready-to-render ``detail``
        string.
    """
    phone = int(getattr(gap, "only_on_phone", 0) or 0)
    archive = int(getattr(gap, "only_in_archive", 0) or 0)
    direction = gap_direction(gap)
    cause = (getattr(gap, "cause", "") or "").strip() or "unknown"
    return {
        "name": display_name(gap),
        "jid": (getattr(gap, "jid", "") or ""),
        "only_on_phone": phone,
        "only_in_archive": archive,
        "total": phone + archive,
        "direction": direction,
        "cause": cause,
        "detail": "%d %s / %d %s  -  %s"
        % (phone, ONLY_PHONE, archive, ONLY_ARCHIVE, cause),
    }


def format_gap_rows(gaps) -> List[dict]:
    """Format and rank every gap.

    Args:
        gaps: Iterable of :class:`Utility.reconciler.ChatGap`.

    Returns:
        Rows sorted by total divergence descending, then by name, so the worst
        gap is the first thing the user sees.
    """
    rows = [format_gap_row(gap) for gap in gaps]
    rows.sort(key=lambda row: (-row["total"], row["name"].lower()))
    return rows


def summarise_rows(rows) -> GapSummary:
    """Total up formatted rows.

    Args:
        rows: Rows from :func:`format_gap_rows`.

    Returns:
        A :class:`GapSummary`.
    """
    summary = GapSummary(chats=len(rows))
    for row in rows:
        summary.only_on_phone += row["only_on_phone"]
        summary.only_in_archive += row["only_in_archive"]
    return summary


def gap_report_text(report: GapReport) -> str:
    """Render a report as plain text (for a dialog or the clipboard).

    Args:
        report: A :class:`GapReport`.

    Returns:
        A multi-line string: header, then one line per chat.
    """
    lines = [
        report.summary.headline(),
        "archive: %s" % report.archive_path,
        "phone:   %s" % report.phone_path,
    ]
    for row in report.rows:
        lines.append(
            "  %-28s %6d %s / %6d %s  (%s)"
            % (
                row["name"][:28],
                row["only_on_phone"],
                ONLY_PHONE,
                row["only_in_archive"],
                ONLY_ARCHIVE,
                row["cause"],
            )
        )
    return "\n".join(lines)


def _require_store(path: Optional[str], role: str) -> str:
    """Validate that *path* names a readable SQLite store.

    Args:
        path: Candidate path.
        role: Noun used in error messages (``"archive"`` / ``"phone store"``).

    Returns:
        The path unchanged.

    Raises:
        ArchiveFormatError: When the path is empty or not a file.
        StoreValidationError: When the file is not SQLite.
    """
    if not path or not os.path.isfile(path):
        raise ArchiveFormatError(
            "The %s `%s` does not exist. Pick both stores first."
            % (role, path or "")
        )
    with open(path, "rb") as handle:
        header = handle.read(16)
    assert_sqlite_bytes(header, "%s `%s`" % (role, path))
    return path


def collect_gaps(
    archive_path: str,
    phone_path: str,
    *,
    snapshot: bool = True,
    reconciler_factory: Optional[Callable[[str], object]] = None,
) -> List:
    """Compute the raw per-chat gaps between an archive and a phone store.

    Args:
        archive_path: Canonical archive (reconciled store or msgstore).
        phone_path: Live-phone ``msgstore.db`` (always opened read-only by the
            reconciler).
        snapshot: When ``True`` (the default) the archive is copied into a
            private temporary directory and the report is taken from the copy,
            so the archive-of-record is never opened read-write.  Pass
            ``False`` only for a store you are happy to have bootstrapped.
        reconciler_factory: Optional ``Reconciler``-shaped callable (tests).

    Returns:
        The list of :class:`Utility.reconciler.ChatGap` objects.

    Raises:
        ArchiveFormatError: When either path is missing.
        StoreValidationError: When either file is not SQLite.
        GapReportError: When the reconciler could not produce a report.
    """
    _require_store(archive_path, "archive")
    _require_store(phone_path, "phone store")
    if reconciler_factory is None:
        from Utility.reconciler import Reconciler

        reconciler_factory = Reconciler

    target = archive_path
    scratch = None
    if snapshot:
        scratch = make_private_dir()
        target = os.path.join(scratch, SNAPSHOT_NAME)
        shutil.copyfile(archive_path, target)
    try:
        reconciler = reconciler_factory(target)
        try:
            return list(reconciler.gap_report(phone_path))
        finally:
            reconciler.close()
    except ArchiveError:
        raise
    except Exception as exc:
        raise GapReportError(
            "The gap report could not be produced: %s\n\n"
            "Both files must be WhatsApp message stores with the jid / chat / "
            "message tables." % exc
        ) from exc
    finally:
        if scratch is not None:
            shred_file(target)
            shutil.rmtree(scratch, ignore_errors=True)


def load_gap_report(
    archive_path: str,
    phone_path: str,
    *,
    snapshot: bool = True,
    reconciler_factory: Optional[Callable[[str], object]] = None,
) -> GapReport:
    """Produce a fully rendered gap report for the GUI.

    Args:
        archive_path: Canonical archive (reconciled store or msgstore).
        phone_path: Live-phone ``msgstore.db``.
        snapshot: See :func:`collect_gaps`.
        reconciler_factory: Optional ``Reconciler``-shaped callable (tests).

    Returns:
        A :class:`GapReport` with rows, summary and provenance.

    Raises:
        ArchiveFormatError, StoreValidationError, GapReportError: As
            :func:`collect_gaps`.
    """
    gaps = collect_gaps(
        archive_path,
        phone_path,
        snapshot=snapshot,
        reconciler_factory=reconciler_factory,
    )
    rows = format_gap_rows(gaps)
    return GapReport(
        rows=rows,
        summary=summarise_rows(rows),
        archive_path=archive_path,
        phone_path=phone_path,
        snapshotted=snapshot,
    )
