import importlib
import traceback
from typing import NoReturn

import multitasking

from Model import archive_session
from Model.archive_session import (
    ArchiveError,
    KeyValidationError,
    classify_archive,
    is_encrypted_format,
    key_prompt_for,
    log_active_traceback,
    requires_hex_key,
    validate_e2e_key,
    validate_key_file,
)
from Utility.Utils import check_path, strip_quotes

multitasking.set_max_threads(10)

import View.LoginScreen.login_screen

# We have to manually reload the view module in order to apply the
# changes made to the code on a subsequent hot reload.
# If you no longer need a hot reload, you can delete this instruction.
importlib.reload(View.LoginScreen.login_screen)

from kivy.clock import mainthread


class LoginScreenController:

    def __init__(self, model):
        self.model = model  # Model.main_screen.MainScreenModel
        self.view = View.LoginScreen.login_screen.LoginScreenView(controller=self, model=self.model)
        self.decrypt = None

    def get_view(self) -> View.LoginScreen.login_screen:
        return self.view

    def check_files(self):
        if self.view.app.msgstore_file is None:
            self.view.show_dialog('No msgstore provided!!',
                                  title="Error",
                                  auto_dismiss=True)
            return False
        if not check_path(self.view.app.msgstore_file):
            self.view.show_dialog(f'Please recheck the provided msgstore path\n`{self.view.app.msgstore_file}`'
                                  f'\ndoes not exist',
                                  title="Error", auto_dismiss=True)
            return False

        if not check_path(self.view.app.wa_file):
            self.view.show_dialog(f'Please recheck the provided wa.db path\n`{self.view.app.wa_file}`'
                                  f'\ndoes not exist',
                                  title="Error", auto_dismiss=True)
            return False

        if not check_path(self.view.app.wp_dir):
            self.view.show_dialog(f'Please recheck the provided Whatsapp directory path\n`{self.view.app.wp_dir}`'
                                  f'\ndoes not exist',
                                  title="Error", auto_dismiss=True)
            return False

        return True

    @mainthread
    def login(self):
        try:
            self.view.app.load_db()
            self.view.screens_manager.get_screen('main screen').controller.on_enter()
            self.view.hide_dialog()
            self.view.app.screens_manager.current = "main screen"
        except Exception as e:
            print(traceback.format_exc())
            msg = f"""
{str(e)}

Try to choose another version from the `Database version` drop-down menu.

If no version works, probably the database is encrypted or you have an updated version of Whatsapp and your database schema is not supported yet.
Submit an issue on our Github page to help you add support to your database schema. 
                """
            self.view.show_dialog(msg=msg, title='Database schema is not supported!', auto_dismiss=True)
            # The store could not be used: destroy its plaintext now rather
            # than leaving a decrypted database around for a dead session.
            self.view.app.release_store()

    def show_warning(self, warning):
        self.view.show_toast('%s' % warning)

    @mainthread
    def show_decryption_success(self, note):
        self.view.show_toast(note)

    @mainthread
    def update_dialog(self, msg):
        if self.view.dialog is not None:
            self.view.dialog.text = msg

    # ------------------------------------------------------------------
    # Opening an archive (plaintext, reconciled, crypt12/14/15)
    #
    # All of the decision-making lives in Model.archive_session, which is
    # Kivy-free and unit-tested headlessly; what follows is the UI shell:
    # read the fields, validate the key on the UI thread so a typo produces
    # an immediate dialog, then do the slow work on a worker thread.
    # ------------------------------------------------------------------

    def detect_msgstore_format(self):
        """Classify the selected archive.

        Returns ``"crypt15"`` / ``"crypt14"`` / ``"crypt12"`` /
        ``"plaintext"`` / ``"missing"`` / ``"unknown"``.  A reconciled store
        is an ordinary plaintext SQLite file and classifies as
        ``"plaintext"``.
        """
        return classify_archive(self.view.app.msgstore_file)

    def ensure_key_prompt_visible(self):
        """Show the (masked) Key field if the user has it collapsed."""
        if not self.view.ids['enc_checkbox'].active:
            self.view.ids['enc_checkbox'].active = True

    def check_key(self, fmt, key):
        """Validate the key for *fmt* before anything is decrypted.

        Args:
            fmt: Format from :meth:`detect_msgstore_format`.
            key: Raw text of the Key field.

        Returns:
            ``True`` when the key is syntactically usable; otherwise a dialog
            has already been shown and the caller must stop.
        """
        try:
            if requires_hex_key(fmt):
                validate_e2e_key(key)
            else:
                validate_key_file(key)
        except KeyValidationError as exc:
            self.ensure_key_prompt_visible()
            self.view.show_dialog(str(exc), title='Key rejected', auto_dismiss=True)
            return False
        return True

    @mainthread
    def show_archive_error(self, error):
        """Put one readable sentence in front of the user, never a traceback."""
        log_active_traceback()
        self.view.hide_dialog()
        self.view.show_dialog(str(error), title='Could not open the archive',
                              auto_dismiss=True)

    @mainthread
    def adopt_store(self, store, wa_store=None):
        """Make *store* the session's open store and load it.

        Replacing a previous session's store destroys its plaintext first, so
        at most one decrypted database exists at a time.
        """
        self.view.app.adopt_store(store, wa_store)
        # One toast, not two: kivymd stacks toasts at the same position, so a
        # second one lands on top of the first and both become unreadable.
        note = 'Opened %s' % store.short_location()
        if store.added_objects:
            note += ' (+%d empty tables for compatibility)' % len(
                store.added_objects)
        self.show_decryption_success(note)
        self.login()

    def open_wa_file(self, key):
        """Decrypt the optional ``wa.db`` contacts database when it is encrypted.

        ``AbstractDatabase`` connects to ``wa.db`` by path, so (unlike the
        msgstore) it cannot be kept in memory -- an encrypted ``wa.db`` is
        decrypted into a private temporary file rather than into a
        ``<file>-decrypted.db`` sibling of the user's own archive.

        Returns:
            The :class:`~Model.archive_session.DecryptedStore` that owns the
            temporary file, or ``None`` when there was nothing to do.
        """
        wa_file = self.view.app.wa_file
        if not wa_file:
            return None
        wa_fmt = classify_archive(wa_file)
        if not is_encrypted_format(wa_fmt):
            return None
        self.update_dialog('Decrypting wa.db ...')
        wa_store = archive_session.open_archive(
            wa_file, key,
            # wa.db is a contacts database, not a msgstore: it must not get
            # the msgstore viewer-compat tables grafted onto it.
            db_version=archive_session.NO_AUX_VERSION,
            prefer_memory=False,
        )
        self.view.app.wa_file = wa_store.path
        return wa_store

    @multitasking.task
    def open_archive_task(self, key):
        """Open (decrypting if needed) the selected archive off the UI thread."""
        wa_store = None
        try:
            wa_store = self.open_wa_file(key)
            self.update_dialog('Opening the message store ...')
            store = archive_session.open_archive(
                self.view.app.msgstore_file,
                key,
                db_version=self.view.app.db_version,
            )
        except ArchiveError as exc:
            if wa_store is not None:
                wa_store.cleanup()
            self.show_archive_error(exc)
            return
        except Exception as exc:                      # unexpected: still no traceback in the UI
            if wa_store is not None:
                wa_store.cleanup()
            self.show_archive_error(
                'Unexpected error while opening the archive: %s' % exc)
            return
        self.adopt_store(store, wa_store)

    def on_tap_button_login(self) -> NoReturn:
        """Called when the `LOGIN` button is pressed."""
        self.view.app.msgstore_file = None if self.view.ids['msgstore_file_path'].text == '' \
            else strip_quotes(self.view.ids['msgstore_file_path'].text)
        self.view.app.wa_file = None if self.view.ids['wa_file_path'].text == '' \
            else strip_quotes(self.view.ids['wa_file_path'].text)
        self.view.app.wp_dir = None if self.view.ids['wp_dir'].text == '' \
            else strip_quotes(self.view.ids['wp_dir'].text)
        self.view.app.phone_file = None if self.view.ids['phone_file_path'].text == '' \
            else strip_quotes(self.view.ids['phone_file_path'].text)
        if not self.check_files():
            return

        fmt = self.detect_msgstore_format()
        if fmt == 'unknown':
            self.view.show_dialog(
                '`%s` is not a recognised WhatsApp message store.\n\n'
                'Pick a plaintext `msgstore.db`, a reconciled store, or a '
                '.crypt12 / .crypt14 / .crypt15 backup.'
                % self.view.app.msgstore_file,
                title='Unsupported file', auto_dismiss=True)
            return

        key = None
        if is_encrypted_format(fmt):
            key = self.view.key_text()
            if archive_session.normalise_key_input(key) == '':
                self.ensure_key_prompt_visible()
                self.view.show_dialog(key_prompt_for(fmt),
                                      title='Key required', auto_dismiss=True)
                return
            # Validated here, on the UI thread, BEFORE any decryption runs.
            if not self.check_key(fmt, key):
                return
            self.view.show_dialog('Decrypting the %s backup ...' % fmt,
                                  title='Please wait ...', auto_dismiss=False)
        else:
            self.view.show_dialog('Opening the store ...',
                                  title='Please wait ...', auto_dismiss=False)
        self.open_archive_task(key)
