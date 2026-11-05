#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Screen model for the gap-report view.

Holds the report the gap screen renders and nothing else.  Like its siblings
in this package it imports no Kivy, so the state machine the screen depends on
("no report yet" / "report loaded" / "load failed") is unit-tested headlessly.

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

from typing import List, Optional

from Model.base_model import BaseScreenModel
from Model.gap_report import GapReport, gap_report_text, load_gap_report

#: Shown instead of a headline before any report has been loaded.
EMPTY_HEADLINE = "No gap report yet. Pick an archive and a phone msgstore."


class GapScreenModel(BaseScreenModel):
    """Implements the logic of :class:`~View.GapScreen.gap_screen.GapScreenView`.

    Args:
        base: The opened :class:`dbs.abstract_db.AbstractDatabase` (kept for
            consistency with the other screen models; the gap report is
            computed from file paths, not from the opened store).
    """

    def __init__(self, base=None):
        self.base = base
        self._observers = []
        self.report: Optional[GapReport] = None

    # -- state --------------------------------------------------------------

    @property
    def has_report(self) -> bool:
        """``True`` once a report has been loaded."""
        return self.report is not None

    @property
    def rows(self) -> List[dict]:
        """Display-ready rows, worst gap first (empty before a load)."""
        if self.report is None:
            return []
        return self.report.rows

    def headline(self) -> str:
        """Return the one-line summary for the screen header."""
        if self.report is None:
            return EMPTY_HEADLINE
        return self.report.summary.headline()

    def as_text(self) -> str:
        """Return the whole report as plain text (dialog / clipboard)."""
        if self.report is None:
            return EMPTY_HEADLINE
        return gap_report_text(self.report)

    # -- mutation -----------------------------------------------------------

    def set_report(self, report: Optional[GapReport]) -> Optional[GapReport]:
        """Replace the held report.

        Args:
            report: A :class:`~Model.gap_report.GapReport`, or ``None`` to
                clear the screen.

        Returns:
            The stored report.
        """
        self.report = report
        return self.report

    def clear(self) -> None:
        """Drop the held report (used on log out)."""
        self.report = None

    def load(self, archive_path, phone_path, **kwargs) -> GapReport:
        """Compute and store a report.

        Args:
            archive_path: Canonical archive (reconciled store or msgstore).
            phone_path: Live-phone ``msgstore.db``.
            **kwargs: Forwarded to :func:`Model.gap_report.load_gap_report`
                (``snapshot``, ``reconciler_factory``).

        Returns:
            The stored :class:`~Model.gap_report.GapReport`.

        Raises:
            Model.archive_session.ArchiveError: Propagated unchanged so the
                controller can put the message straight into a dialog.
        """
        return self.set_report(load_gap_report(archive_path, phone_path, **kwargs))
