#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Controller for the gap-report screen.

Thin by design: it reads two paths off the running app, computes the report on
a worker thread, and routes the outcome to either the view's list or the
view's error dialog.  Every rule about what a valid input is, and how a gap is
worded, lives in the Kivy-free models.

Unlike the older controllers in this package, the hot-reload ``reload()`` sits
*below* the import block rather than in the middle of it -- same effect, and
it keeps the module free of E402.
"""

import importlib

import multitasking
from kivy.clock import mainthread

import View.GapScreen.gap_screen
from Model.archive_session import ArchiveError, as_file_store, log_active_traceback
from Model.gap_report import load_gap_report

# Manually reload the view module so a hot reload picks up edits to it.
importlib.reload(View.GapScreen.gap_screen)


class GapScreenController:
    """Coordinates the gap-report view with its model."""

    def __init__(self, model):
        self.model = model  # Model.gap_screen.GapScreenModel
        self.view = View.GapScreen.gap_screen.GapScreenView(
            controller=self, model=self.model
        )
        #: Set when a temporary file had to be spilled for an in-memory store.
        self._spilled = None

    def get_view(self) -> View.GapScreen.gap_screen:
        return self.view

    # -- navigation ---------------------------------------------------------

    def back(self, *args):
        """Return to the chat list."""
        self.view.app.screens_manager.current = "main screen"

    def on_enter(self, *args):
        """Render whatever the model already holds, and load if it holds nothing."""
        self.view.refresh()
        if not self.model.has_report:
            self.reload()

    def reload(self, *args):
        """Recompute the report from the paths currently set on the app."""
        archive, phone = self.resolve_paths()
        if archive is None:
            return
        # Status goes in the screen header, not a toast: kivymd stacks toasts
        # at a fixed position, so one raised here lands on top of the login
        # screen's and both become unreadable.
        self.view.headline = "Comparing archive and phone store ..."
        self.compute(archive, phone)

    # -- inputs -------------------------------------------------------------

    def resolve_paths(self):
        """Work out which two files to compare.

        The phone store comes from the login screen's optional
        ``Phone msgstore.db`` field.  The archive is the store this session has
        open; when it was decrypted in memory a private temporary copy is
        spilled for the duration of the report, because the reconciler API is
        path-based.

        Returns:
            ``(archive_path, phone_path)``, or ``(None, None)`` after showing
            the user what is missing.
        """
        phone = getattr(self.view.app, "phone_file", None)
        if not phone:
            self.view.show_dialog(
                "No phone store was given.\n\n"
                "Put the path of a plaintext phone `msgstore.db` into the "
                "`Phone msgstore.db` field on the login screen, then open the "
                "Gap report again.",
                title="Phone store required",
            )
            return None, None
        store = getattr(self.view.app, "active_store", None)
        if store is None:
            self.view.show_dialog(
                "No archive is open in this session.",
                title="Nothing to compare",
            )
            return None, None
        try:
            file_store = as_file_store(store, db_version=self.view.app.db_version)
        except ArchiveError as exc:
            self.view.show_dialog(str(exc), title="Gap report")
            return None, None
        if file_store is not store:
            self.release_spill()
            self._spilled = file_store
        return file_store.path, phone

    def release_spill(self):
        """Destroy any temporary archive copy this controller spilled."""
        if self._spilled is not None:
            self._spilled.cleanup()
            self._spilled = None

    # -- work ---------------------------------------------------------------

    @mainthread
    def publish(self, report):
        """Show a freshly computed report (on the UI thread)."""
        self.model.set_report(report)
        self.view.refresh()
        self.release_spill()

    @mainthread
    def publish_error(self, error):
        """Show a failure as one readable dialog, never a traceback."""
        log_active_traceback()
        self.release_spill()
        self.view.show_dialog(str(error), title="Gap report failed")

    @multitasking.task
    def compute(self, archive_path, phone_path):
        """Compute the report off the UI thread.

        The worker deliberately does **not** touch the model: it only produces
        a report object, and :meth:`publish` installs it on the UI thread.  So
        the screen never observes a half-updated model.
        """
        try:
            report = load_gap_report(archive_path, phone_path)
        except ArchiveError as exc:
            self.publish_error(exc)
            return
        except Exception as exc:
            self.publish_error(
                "The gap report could not be produced: %s" % exc
            )
            return
        self.publish(report)

    # -- teardown -----------------------------------------------------------

    def clear_session(self):
        """Forget the report and any temporary copy (called on log out)."""
        self.release_spill()
        self.model.clear()
