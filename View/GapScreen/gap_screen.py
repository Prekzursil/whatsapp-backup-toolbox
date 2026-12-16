#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Gap Screen -- which chats differ between a phone and the archive.

A deliberately thin Kivy shell: every decision (which stores are valid, how a
gap is worded, how rows are ranked) lives in :mod:`Model.gap_report` and
:mod:`Model.gap_screen`, which are Kivy-free and unit-tested.  This class only
moves already-formatted rows into a ``RecycleView``.
"""

from kivy.properties import NumericProperty, ObjectProperty, StringProperty
from kivy.uix.recycleview import RecycleView
from kivy.uix.recycleview.views import RecycleDataViewBehavior
from kivymd.toast import toast
from kivymd.uix.card import MDCard
from kivymd.uix.dialog import MDDialog

from Model.gap_report import ONLY_ARCHIVE, ONLY_PHONE
from View.base_screen import BaseScreenView


class GapRV(RecycleView):
    """Scrolling container for :class:`GapListItem` rows."""


class GapListItem(RecycleDataViewBehavior, MDCard):
    """One chat's divergence, rendered as a card."""

    name = StringProperty()
    jid = StringProperty()
    detail = StringProperty()
    direction = StringProperty()
    cause = StringProperty()
    only_on_phone = NumericProperty(0)
    only_in_archive = NumericProperty(0)
    controller = ObjectProperty(allownone=True)


class GapScreenView(BaseScreenView):
    """Renders the model's gap rows, or an explanation of why there are none."""

    headline = StringProperty("")

    def __init__(self, **kw):
        super(GapScreenView, self).__init__(**kw)
        self.dialog = None

    # -- rendering ----------------------------------------------------------

    def refresh(self):
        """Push the model's current rows and headline into the widgets."""
        self.headline = self.model.headline()
        self.ids.gap_list.data = [
            {
                'name': row['name'],
                'jid': row['jid'],
                'detail': row['detail'],
                'direction': row['direction'],
                'cause': row['cause'],
                'only_on_phone': row['only_on_phone'],
                'only_in_archive': row['only_in_archive'],
                'controller': self.controller,
            }
            for row in self.model.rows
        ]

    def model_is_changed(self) -> None:
        """Called by the model's observer notification."""
        self.refresh()

    # -- dialogs ------------------------------------------------------------

    def hide_dialog(self):
        """Dismiss the current dialog, if any."""
        if self.dialog is not None:
            self.dialog.dismiss()
            self.dialog = None

    def show_dialog(self, msg, title="Gap report", auto_dismiss=True):
        """Show a single-message dialog (errors and the text dump)."""
        self.hide_dialog()
        self.dialog = MDDialog(title=title, text=msg, radius=[20, 7, 20, 7])
        self.dialog.auto_dismiss = auto_dismiss
        self.dialog.open()

    def show_toast(self, msg):
        """Show a transient message."""
        toast(msg)

    def show_report_text(self):
        """Show the whole report as plain text, for copying out."""
        self.show_dialog(self.model.as_text(), title="Gap report (text)")

    def legend(self):
        """Return the fixed legend line explaining the two directions."""
        return "%s = the archive is missing it   |   %s = the phone is missing it" % (
            ONLY_PHONE,
            ONLY_ARCHIVE,
        )
