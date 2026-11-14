#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Archive-session logic for the WhatsApp Archive Viewer GUI.

This module is deliberately **Kivy-free**: everything the desktop app needs in
order to turn "a file the user picked" into "a store the viewer can open" lives
here as plain functions that take a path (and maybe a key) and either return a
result or raise an exception carrying a human-readable message.  The Kivy
controller is a thin shell around it, which is what makes the behaviour
unit-testable headlessly.

Responsibilities
----------------
* Validate the 64-hex-character crypt15 E2E key **before** a decryption is
  attempted (so a typo produces one clear sentence, never a traceback).
* Classify a picked file as ``crypt15`` / ``crypt14`` / ``crypt12`` /
  ``plaintext`` / ``unknown`` / ``missing``.
* Decrypt crypt15 through :mod:`Utility.decryptor` (in memory), and
  crypt14 / crypt12 through the vendored legacy decrypter (which can only
  write to a file) into a private temporary directory.
* Make a reconciler-produced store openable by the legacy viewer by adding the
  auxiliary objects the ``dbs/v*`` schema checks require -- always to a copy,
  never to the user's own file.
* Own the lifetime of any decrypted plaintext database: where it is written,
  that it is private to the current user, and that it is removed again.

Temporary-file policy (see :class:`DecryptedStore`)
---------------------------------------------------
Nothing is written to disk at all when the host Python can round-trip a
database through memory (:meth:`sqlite3.Connection.deserialize`, CPython
3.11+).  When it cannot, the plaintext goes to a fresh
``tempfile.mkdtemp()`` directory chmod'ed to ``0o700`` holding a single file
chmod'ed to ``0o600`` -- never a shared, predictable path such as
``<archive>-decrypted.db``.  :meth:`DecryptedStore.cleanup` truncates and
unlinks that file and removes the directory; it runs when the session is
replaced, when the app shuts down, and from an :mod:`atexit` hook if the
process dies first.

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

import atexit
import os
import shutil
import sqlite3
import sys
import tempfile
import traceback
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from Utility.sqlite_uri import read_only_uri as _shared_read_only_uri

#: Number of hex characters in a WhatsApp crypt15 E2E password (32 bytes).
E2E_KEY_HEX_CHARS = 64

#: Leading bytes of every SQLite 3 database file.
SQLITE_MAGIC = b"SQLite format 3\x00"

#: Backup extensions the viewer recognises as encrypted message stores.
ENCRYPTED_SUFFIXES = (".crypt15", ".crypt14", ".crypt12")

#: Formats whose key is the 64-hex-character E2E password.
HEX_KEY_FORMATS = ("crypt15",)

#: Formats whose key is the path of a 158-byte ``key`` file.
KEY_FILE_FORMATS = ("crypt14", "crypt12")

#: ``dbs/`` version used when the caller does not pin one.
DEFAULT_DB_VERSION = "v3"

#: Prefix for the private directory holding a decrypted plaintext database.
TEMP_DIR_PREFIX = "wmv-plaintext-"

#: File name used inside that directory.
TEMP_DB_NAME = "msgstore.plaintext.db"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

def log_active_traceback(stream=None) -> bool:
    """Print the traceback of the exception being handled, if there is one.

    The controllers log the cause of a failure to the console while putting
    only a sentence in front of the user.  They used to call
    ``print(traceback.format_exc())`` from a ``@mainthread`` method, which runs
    on a later Clock frame where no exception is being handled -- so it printed
    the useless string ``"NoneType: None"`` and threw the real traceback away.

    Args:
        stream: Where to write (defaults to ``sys.stderr``).

    Returns:
        ``True`` when a traceback was printed, ``False`` when there was no
        exception in flight.
    """
    exc = sys.exc_info()[1]
    if exc is None:
        return False
    traceback.print_exception(type(exc), exc, exc.__traceback__,
                              file=stream or sys.stderr)
    return True


class ArchiveError(Exception):
    """Base class for every failure a user can cause by picking a file/key.

    ``str(exc)`` is written straight into a dialog, so every message must be a
    complete, actionable sentence and must never contain key material.
    """


class KeyValidationError(ArchiveError):
    """The supplied key is syntactically wrong (checked before decrypting)."""


class ArchiveFormatError(ArchiveError):
    """The picked file is missing, or is not a WhatsApp message store."""


class ArchiveDecryptError(ArchiveError):
    """Decryption ran and failed -- wrong key, or a corrupted/other-format file."""


class StoreValidationError(ArchiveError):
    """A decrypted/plaintext payload is not a usable SQLite message store."""


# ---------------------------------------------------------------------------
# Viewer-compatibility schema
# ---------------------------------------------------------------------------
#
# ``Utility.reconciler`` bootstraps a canonical store with exactly four tables
# (jid / chat / message / message_media), but every ``dbs/v*`` schema check
# also demands auxiliary objects: ``message_quoted`` (v1, v2, v3),
# ``call_log`` (v3) and the ``chat_view`` view (v1).  Without them
# ``AbstractDatabase.check_database_schema`` raises
# ``no such table: message_quoted`` and the viewer reports "Database schema is
# not supported".  These DDL statements add the missing objects *empty*, to a
# copy of the store, so a reconciled archive opens and simply shows no quoted
# messages and no call log (which is truthful: the reconciler does not merge
# those tables).

_AUX_DDL: Dict[str, str] = {
    "jid": """
        CREATE TABLE IF NOT EXISTS jid (
            _id INTEGER PRIMARY KEY,
            user TEXT,
            server TEXT,
            agent INTEGER,
            type INTEGER,
            raw_string TEXT,
            device INTEGER
        )
    """,
    "message_quoted": """
        CREATE TABLE IF NOT EXISTS message_quoted (
            message_row_id INTEGER PRIMARY KEY,
            chat_row_id INTEGER,
            from_me INTEGER,
            key_id TEXT,
            sender_jid_row_id INTEGER,
            timestamp INTEGER,
            text_data TEXT
        )
    """,
    "call_log": """
        CREATE TABLE IF NOT EXISTS call_log (
            _id INTEGER PRIMARY KEY,
            jid_row_id INTEGER,
            from_me INTEGER,
            call_id TEXT,
            timestamp INTEGER,
            video_call INTEGER,
            duration INTEGER,
            call_result INTEGER
        )
    """,
    # A real msgstore exposes chat_view as a view over chat + jid; recreate it
    # with the columns dbs/v1 selects (_id, raw_string_jid, subject,
    # sort_timestamp, last_message_row_id).
    "chat_view": """
        CREATE VIEW IF NOT EXISTS chat_view AS
        SELECT chat._id                  AS _id,
               chat.jid_row_id           AS jid_row_id,
               jid.raw_string            AS raw_string_jid,
               chat.subject              AS subject,
               chat.sort_timestamp       AS sort_timestamp,
               chat.last_message_row_id  AS last_message_row_id
        FROM chat LEFT JOIN jid ON chat.jid_row_id = jid._id
    """,
}

#: Pseudo-version for a store that is not the msgstore -- the ``wa.db``
#: contacts database.  ``AbstractDatabase`` only ever reads ``wa_contacts``
#: from it and never runs the msgstore schema check against it, so it must not
#: have msgstore tables grafted on.
NO_AUX_VERSION = "no-aux"

#: Auxiliary objects each ``dbs/`` version needs, in creation order
#: (``chat_view`` must come after ``jid``, which it joins).
VIEWER_AUX_OBJECTS: Dict[str, Tuple[str, ...]] = {
    "v1": ("jid", "message_quoted", "chat_view"),
    "v2": ("message_quoted",),
    "v3": ("jid", "message_quoted", "call_log"),
    NO_AUX_VERSION: (),
}


def viewer_aux_objects(db_version: Optional[str] = None) -> Tuple[str, ...]:
    """Return the auxiliary object names a ``dbs/`` version requires.

    Args:
        db_version: A key of :data:`VIEWER_AUX_OBJECTS` (``"v1"``/``"v2"``/
            ``"v3"``).  Anything else -- including ``None`` -- falls back to
            :data:`DEFAULT_DB_VERSION`, so an unrecognised version still gets
            a sane superset rather than crashing.

    Returns:
        Object names in creation order.
    """
    return VIEWER_AUX_OBJECTS.get(
        db_version or DEFAULT_DB_VERSION, VIEWER_AUX_OBJECTS[DEFAULT_DB_VERSION]
    )


# ---------------------------------------------------------------------------
# Key handling
# ---------------------------------------------------------------------------

def normalise_key_input(raw: Optional[str]) -> str:
    """Clean up a key pasted into a text field.

    Strips surrounding whitespace and matching quotes, then removes the
    separators people paste along with a hex key (spaces, tabs, newlines,
    hyphens and colons) and lowercases the result.

    Args:
        raw: Raw field text, or ``None``.

    Returns:
        The cleaned key, or ``""`` when there was nothing usable.
    """
    if raw is None:
        return ""
    text = str(raw).strip()
    for quote_char in ('"', "'"):
        if len(text) >= 2 and text.startswith(quote_char) and text.endswith(quote_char):
            text = text[1:-1].strip()
            break
    for separator in (" ", "\t", "\r", "\n", "-", ":"):
        text = text.replace(separator, "")
    return text.lower()


def mask_key(raw: Optional[str]) -> str:
    """Render a key for a log line or dialog without revealing any of it.

    Only the *length* of the cleaned key survives -- never a single character
    of key material.

    Args:
        raw: Raw field text, or ``None``.

    Returns:
        A redacted descriptor such as ``"<64 hex chars, redacted>"``.
    """
    cleaned = normalise_key_input(raw)
    if not cleaned:
        return "<empty>"
    return "<%d chars, redacted>" % len(cleaned)


def validate_e2e_key(raw: Optional[str]) -> str:
    """Validate a crypt15 E2E password *before* any decryption is attempted.

    Args:
        raw: Raw field text, or ``None``.

    Returns:
        The normalised 64-character lowercase hex key.

    Raises:
        KeyValidationError: When the key is empty, the wrong length, or not
            hexadecimal.  The message never echoes the key itself.
    """
    key = normalise_key_input(raw)
    if not key:
        raise KeyValidationError(
            "No key was entered. A crypt15 backup needs the "
            "%d-character hex E2E key from WhatsApp." % E2E_KEY_HEX_CHARS
        )
    if len(key) != E2E_KEY_HEX_CHARS:
        raise KeyValidationError(
            "The E2E key must be exactly %d hex characters; the value entered "
            "has %d. Nothing was decrypted."
            % (E2E_KEY_HEX_CHARS, len(key))
        )
    non_hex = sorted({char for char in key if char not in "0123456789abcdef"})
    if non_hex:
        raise KeyValidationError(
            "The E2E key must contain only the characters 0-9 and a-f; %d "
            "character(s) are not hexadecimal. Nothing was decrypted."
            % len(non_hex)
        )
    return key


def validate_key_file(raw: Optional[str]) -> str:
    """Validate the key-file path a crypt14/crypt12 backup needs.

    Args:
        raw: Raw field text, or ``None``.

    Returns:
        The path with surrounding quotes/whitespace removed.

    Raises:
        KeyValidationError: When the field is empty or does not name a file.
    """
    if raw is None:
        text = ""
    else:
        text = str(raw).strip()
        for quote_char in ('"', "'"):
            if len(text) >= 2 and text.startswith(quote_char) and text.endswith(quote_char):
                text = text[1:-1].strip()
                break
    if not text:
        raise KeyValidationError(
            "No key file was entered. crypt12 and crypt14 backups need the "
            "path of the 158-byte WhatsApp `key` file, not a hex string."
        )
    if not os.path.isfile(text):
        raise KeyValidationError(
            "The key file `%s` does not exist. Nothing was decrypted." % text
        )
    return text


def requires_hex_key(fmt: str) -> bool:
    """Return ``True`` when *fmt* is unlocked by the 64-hex-character key."""
    return fmt in HEX_KEY_FORMATS


def requires_key_file(fmt: str) -> bool:
    """Return ``True`` when *fmt* is unlocked by a 158-byte key file."""
    return fmt in KEY_FILE_FORMATS


def key_prompt_for(fmt: str) -> str:
    """Return the prompt shown when a backup needs a key the user has not given.

    Args:
        fmt: A format name from :func:`classify_archive`.

    Returns:
        One sentence naming exactly what to paste into the Key field.
    """
    if requires_hex_key(fmt):
        return (
            "This is a %s backup. Paste the %d-character hex E2E key into the "
            "Key field (it is hidden as you type), then press LOGIN again."
            % (fmt, E2E_KEY_HEX_CHARS)
        )
    return (
        "This is a %s backup. Put the path of the 158-byte WhatsApp `key` file "
        "into the Key field, then press LOGIN again." % fmt
    )


# ---------------------------------------------------------------------------
# Format classification
# ---------------------------------------------------------------------------

def suffix_format(path: str) -> str:
    """Classify a path by extension alone.

    Args:
        path: Any path-like string.

    Returns:
        ``"crypt15"`` / ``"crypt14"`` / ``"crypt12"``, or ``"unknown"``.
    """
    lowered = os.path.basename(str(path)).lower()
    for suffix in ENCRYPTED_SUFFIXES:
        if lowered.endswith(suffix):
            return suffix[1:]
    return "unknown"


def classify_archive(path: Optional[str], detector: Optional[Callable[[str], str]] = None) -> str:
    """Classify the file the user picked.

    Content sniffing is delegated to :meth:`Utility.decryptor.Decryptor.detect_format`
    (which knows crypt15 and modern crypt14 headers and plaintext SQLite).  It
    has no crypt12 support, so an inconclusive answer falls back to the file
    extension -- that is the only way a ``.crypt12`` backup is recognised.

    Args:
        path: Path of the picked file, or ``None``.
        detector: Optional injected ``detect_format``-shaped callable (tests).

    Returns:
        ``"crypt15"``, ``"crypt14"``, ``"crypt12"``, ``"plaintext"``,
        ``"missing"`` (no such file) or ``"unknown"``.
    """
    if not path:
        return "missing"
    if not os.path.isfile(path):
        return "missing"
    if detector is None:
        from Utility.decryptor import Decryptor  # local: keeps import cost off GUI start-up

        detector = Decryptor().detect_format
    try:
        detected = detector(path)
    except Exception:
        # A detector that blows up must not take the GUI with it: fall through
        # to the extension, which is also the only crypt12 signal we have.
        detected = "unknown"
    if detected in ("crypt15", "crypt14", "plaintext"):
        return detected
    return suffix_format(path)


def is_encrypted_format(fmt: str) -> bool:
    """Return ``True`` for the formats that need a key before they can be read."""
    return fmt in HEX_KEY_FORMATS or fmt in KEY_FILE_FORMATS


# ---------------------------------------------------------------------------
# Private temporary storage
# ---------------------------------------------------------------------------

def supports_in_memory_sqlite() -> bool:
    """Return ``True`` when a database can be round-tripped through memory.

    ``sqlite3.Connection.serialize`` / ``deserialize`` arrived in CPython 3.11.
    When they are absent the plaintext has to touch the filesystem, and
    :func:`make_private_dir` is used to keep it private.
    """
    return hasattr(sqlite3.Connection, "serialize") and hasattr(
        sqlite3.Connection, "deserialize"
    )


def make_private_dir() -> str:
    """Create a fresh directory for plaintext, readable only by this user.

    Returns:
        Absolute path of a new ``tempfile.mkdtemp`` directory.  ``mkdtemp``
        already creates it mode ``0o700``; the explicit ``chmod`` re-asserts
        that and is best-effort because POSIX modes are advisory on Windows.
    """
    directory = tempfile.mkdtemp(prefix=TEMP_DIR_PREFIX)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        # POSIX modes are advisory on Windows; mkdtemp has already restricted
        # the directory, so a failed chmod must not abort the open.
        pass
    return directory


def write_private_file(directory: str, name: str, data: bytes) -> str:
    """Write *data* into *directory* as a file only this user can read.

    Args:
        directory: Target directory (from :func:`make_private_dir`).
        name: File name within it.
        data: Bytes to write.

    Returns:
        The absolute path written.
    """
    path = os.path.join(directory, name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_BINARY", 0)
    handle = os.open(path, flags, 0o600)
    try:
        os.write(handle, data)
    finally:
        os.close(handle)
    return path


def shred_file(path: str) -> bool:
    """Truncate then unlink *path*, so the plaintext does not survive deletion.

    Args:
        path: File to destroy.

    Returns:
        ``True`` when the file is gone afterwards, ``False`` when it could not
        be removed (locked by another handle, for instance).
    """
    try:
        with open(path, "r+b") as handle:
            handle.truncate(0)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
    try:
        os.remove(path)
    except OSError:
        return not os.path.exists(path)
    return True


# ---------------------------------------------------------------------------
# Opened-store handle
# ---------------------------------------------------------------------------

@dataclass
class DecryptedStore:
    """A store the viewer can open, plus the cleanup duty that comes with it.

    Exactly one of :attr:`db_bytes` and :attr:`path` is set.  ``db_bytes`` is
    an in-memory plaintext database (nothing on disk at all); ``path`` is a
    file.  When :attr:`temp_dir` is set that file is ours and
    :meth:`cleanup` destroys it; when it is ``None`` the path is the user's own
    file and cleanup leaves it completely alone.

    Attributes:
        source_format: Format of the file the user picked.
        source_path: The file the user picked.
        db_bytes: Plaintext SQLite bytes, when held in memory.
        path: Plaintext SQLite file, when held on disk.
        temp_dir: Private directory owned by this handle, or ``None``.
        added_objects: Auxiliary objects created for viewer compatibility.
        label: Short human description for the UI.
    """

    source_format: str = "unknown"
    source_path: str = ""
    db_bytes: Optional[bytes] = None
    path: Optional[str] = None
    temp_dir: Optional[str] = None
    added_objects: List[str] = field(default_factory=list)
    label: str = ""
    _cleaned: bool = field(default=False, repr=False)

    @property
    def in_memory(self) -> bool:
        """``True`` when the plaintext never touched the filesystem."""
        return self.db_bytes is not None

    @property
    def owns_file(self) -> bool:
        """``True`` when :meth:`cleanup` will delete something."""
        return self.temp_dir is not None

    def payload(self):
        """Return what ``WhatsAppArchiveViewer.load_db`` should be handed.

        Returns:
            The plaintext bytes when in memory, otherwise the file path.
        """
        if self.db_bytes is not None:
            return self.db_bytes
        return self.path

    def describe_location(self) -> str:
        """Return one line stating where the plaintext currently lives."""
        if self.in_memory:
            return "in memory only (nothing written to disk)"
        if self.owns_file:
            return "%s (private to this user, deleted on logout/exit)" % self.path
        return "%s (your own file, left untouched)" % self.path

    def short_location(self) -> str:
        """Return a toast-length version of :meth:`describe_location`.

        A toast is a single short line; the full path form overflows it and
        becomes unreadable, so the on-disk cases name the kind of location
        rather than the path (the full path is still in the dialog text and in
        :meth:`describe_location`).
        """
        if self.in_memory:
            return "in memory (nothing on disk)"
        if self.owns_file:
            return "in a private temp file"
        return "in your own file"

    def cleanup(self) -> bool:
        """Destroy any plaintext this handle owns.  Idempotent.

        Returns:
            ``True`` when there is no longer plaintext on disk from this handle.
        """
        self.db_bytes = None
        if self._cleaned:
            return True
        self._cleaned = True
        if self.temp_dir is None:
            return True
        removed = True
        if self.path is not None:
            removed = shred_file(self.path)
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        self.temp_dir = None
        self.path = None
        return removed

    def __enter__(self) -> "DecryptedStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.cleanup()
        return False


# A process-wide registry so a crash still takes the plaintext with it.
_LIVE_STORES: List[DecryptedStore] = []


def register_for_cleanup(store: DecryptedStore) -> DecryptedStore:
    """Track *store* so :func:`cleanup_all` (and ``atexit``) can destroy it.

    Only stores that actually own a file are tracked -- an in-memory store has
    nothing to clean up and the user's own file must never be touched.

    Args:
        store: The handle to track.

    Returns:
        The same handle, for chaining.
    """
    if store.owns_file:
        _LIVE_STORES.append(store)
    return store


def cleanup_all() -> int:
    """Destroy every tracked plaintext file.

    Returns:
        How many handles were cleaned up.
    """
    count = 0
    while _LIVE_STORES:
        _LIVE_STORES.pop().cleanup()
        count += 1
    return count


atexit.register(cleanup_all)


# ---------------------------------------------------------------------------
# Store inspection / viewer compatibility
# ---------------------------------------------------------------------------

def assert_sqlite_bytes(data: bytes, what: str = "decrypted payload") -> bytes:
    """Require *data* to be a SQLite database.

    Args:
        data: Candidate bytes.
        what: Noun used in the error message.

    Returns:
        *data* unchanged.

    Raises:
        StoreValidationError: When the SQLite magic is absent.
    """
    if not data.startswith(SQLITE_MAGIC):
        raise StoreValidationError(
            "The %s is not a SQLite database. The file is probably not a "
            "WhatsApp message store." % what
        )
    return data


def read_only_uri(path: str) -> str:
    """Return a ``file:`` URI that opens *path* read-only.

    Delegates to :func:`Utility.sqlite_uri.read_only_uri`: plain ``?mode=ro``
    still creates ``-wal``/``-shm`` beside a WAL-mode database, so the URI
    adds ``immutable=1`` whenever that cannot hide data.

    Args:
        path: Path to an existing database.

    Returns:
        A URI suitable for ``sqlite3.connect(..., uri=True)``.
    """
    return _shared_read_only_uri(path)


def list_store_objects(path: str) -> List[str]:
    """List the tables and views of the database at *path*, read-only.

    Args:
        path: Path of a SQLite database.

    Returns:
        Sorted object names.

    Raises:
        StoreValidationError: When the file cannot be read as SQLite.
    """
    try:
        conn = sqlite3.connect(read_only_uri(path), uri=True)
    except sqlite3.Error as exc:
        raise StoreValidationError(
            "`%s` could not be opened as a SQLite database: %s" % (path, exc)
        ) from exc
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
        ).fetchall()
    except sqlite3.Error as exc:
        raise StoreValidationError(
            "`%s` could not be read as a SQLite database: %s" % (path, exc)
        ) from exc
    finally:
        conn.close()
    return sorted(row[0] for row in rows)


def missing_viewer_objects(existing: Sequence[str], db_version: Optional[str] = None) -> List[str]:
    """Return the auxiliary objects *db_version* needs that are not present.

    Args:
        existing: Object names already in the store.
        db_version: ``dbs/`` version the viewer will use.

    Returns:
        Missing names, in creation order.
    """
    present = set(existing)
    return [name for name in viewer_aux_objects(db_version) if name not in present]


def add_viewer_objects(conn: sqlite3.Connection, db_version: Optional[str] = None) -> List[str]:
    """Create the auxiliary objects *db_version* requires on an open connection.

    Args:
        conn: Writable connection to the store being prepared.
        db_version: ``dbs/`` version the viewer will use.

    Returns:
        The object names created (empty when the store already had them).
    """
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
    ).fetchall()
    missing = missing_viewer_objects([row[0] for row in rows], db_version)
    for name in missing:
        conn.execute(_AUX_DDL[name])
    if missing:
        conn.commit()
    return missing


def patch_bytes_for_viewer(
    data: bytes, db_version: Optional[str] = None
) -> Tuple[bytes, List[str]]:
    """Add the viewer's auxiliary objects to plaintext bytes, in memory.

    Args:
        data: Plaintext SQLite bytes.
        db_version: ``dbs/`` version the viewer will use.

    Returns:
        ``(patched_bytes, added_object_names)``.  When nothing is missing the
        input bytes are returned unchanged.

    Raises:
        StoreValidationError: When the bytes are not a SQLite database.
    """
    assert_sqlite_bytes(data)
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(data)
        added = add_viewer_objects(conn, db_version)
        if not added:
            return data, []
        return bytes(conn.serialize()), added
    except sqlite3.Error as exc:
        raise StoreValidationError(
            "The decrypted database could not be prepared for the viewer: %s" % exc
        ) from exc
    finally:
        conn.close()


def patch_file_for_viewer(path: str, db_version: Optional[str] = None) -> List[str]:
    """Add the viewer's auxiliary objects to the database file at *path*.

    Only ever called on a file this process owns (a private temporary copy).

    Args:
        path: Writable SQLite file.
        db_version: ``dbs/`` version the viewer will use.

    Returns:
        The object names created.

    Raises:
        StoreValidationError: When the file cannot be prepared.
    """
    conn = sqlite3.connect(path)
    try:
        return add_viewer_objects(conn, db_version)
    except sqlite3.Error as exc:
        raise StoreValidationError(
            "`%s` could not be prepared for the viewer: %s" % (path, exc)
        ) from exc
    finally:
        conn.close()


def materialise_plaintext(
    data: bytes,
    *,
    source_format: str,
    source_path: str = "",
    db_version: Optional[str] = None,
    prefer_memory: Optional[bool] = None,
) -> DecryptedStore:
    """Wrap plaintext bytes in a :class:`DecryptedStore` the viewer can open.

    Args:
        data: Plaintext SQLite bytes.
        source_format: Format of the file they came from.
        source_path: The file the user picked (for the UI only).
        db_version: ``dbs/`` version the viewer will use.
        prefer_memory: Force the in-memory (``True``) or on-disk (``False``)
            strategy.  ``None`` picks in-memory whenever this interpreter
            supports it (see :func:`supports_in_memory_sqlite`).

    Returns:
        A registered handle (see :func:`register_for_cleanup`).

    Raises:
        StoreValidationError: When *data* is not a usable SQLite store.
    """
    assert_sqlite_bytes(data)
    if prefer_memory is None:
        prefer_memory = supports_in_memory_sqlite()
    if prefer_memory:
        patched, added = patch_bytes_for_viewer(data, db_version)
        return register_for_cleanup(
            DecryptedStore(
                source_format=source_format,
                source_path=source_path,
                db_bytes=patched,
                added_objects=added,
                label="in-memory plaintext store",
            )
        )
    directory = make_private_dir()
    try:
        path = write_private_file(directory, TEMP_DB_NAME, data)
        added = patch_file_for_viewer(path, db_version)
    except Exception:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return register_for_cleanup(
        DecryptedStore(
            source_format=source_format,
            source_path=source_path,
            path=path,
            temp_dir=directory,
            added_objects=added,
            label="private temporary plaintext store",
        )
    )


# ---------------------------------------------------------------------------
# Opening archives
# ---------------------------------------------------------------------------

def as_file_store(
    store: DecryptedStore, *, db_version: Optional[str] = None
) -> DecryptedStore:
    """Return a handle that definitely has a readable file path.

    Some consumers need a *file* rather than bytes -- the gap report, for
    instance, because :class:`Utility.reconciler.Reconciler` is path-based.
    An in-memory store is spilled into a private temporary file for them; a
    store that already has a path is returned unchanged, so the caller must
    not assume it received a new object (and must not clean up a handle it
    does not own -- compare identity).

    Args:
        store: The handle to adapt.
        db_version: ``dbs/`` version the viewer will use.

    Returns:
        *store* itself when it has a path, otherwise a new file-backed handle.

    Raises:
        StoreValidationError: When the store holds neither bytes nor a path.
    """
    if store.path is not None:
        return store
    if store.db_bytes is None:
        raise StoreValidationError(
            "This session has no open message store to report on."
        )
    return materialise_plaintext(
        store.db_bytes,
        source_format=store.source_format,
        source_path=store.source_path,
        db_version=db_version,
        prefer_memory=False,
    )


def open_plaintext_store(
    path: str,
    *,
    db_version: Optional[str] = None,
    prefer_memory: Optional[bool] = None,
) -> DecryptedStore:
    """Open an already-decrypted store -- a phone msgstore or a reconciled one.

    The user's file is opened in place when the viewer can already read it.
    When auxiliary objects are missing (the usual case for a store the
    reconciler bootstrapped from scratch) the work happens on a copy, so the
    archive-of-record is never modified.

    Args:
        path: Path of the plaintext ``.db`` store.
        db_version: ``dbs/`` version the viewer will use.
        prefer_memory: See :func:`materialise_plaintext`.

    Returns:
        A :class:`DecryptedStore` handle.

    Raises:
        ArchiveFormatError: When the path does not name a file.
        StoreValidationError: When the file is not a usable SQLite store.
    """
    if not path or not os.path.isfile(path):
        raise ArchiveFormatError("`%s` does not exist." % path)
    with open(path, "rb") as handle:
        header = handle.read(len(SQLITE_MAGIC))
    assert_sqlite_bytes(header, "file `%s`" % path)
    missing = missing_viewer_objects(list_store_objects(path), db_version)
    if not missing:
        return DecryptedStore(
            source_format="plaintext",
            source_path=path,
            path=path,
            label="plaintext store (opened in place)",
        )
    with open(path, "rb") as handle:
        data = handle.read()
    return materialise_plaintext(
        data,
        source_format="plaintext",
        source_path=path,
        db_version=db_version,
        prefer_memory=prefer_memory,
    )


def open_crypt15(
    path: str,
    key: Optional[str],
    *,
    db_version: Optional[str] = None,
    prefer_memory: Optional[bool] = None,
    decryptor=None,
) -> DecryptedStore:
    """Validate the key, decrypt a crypt15 backup in memory, and wrap it.

    Args:
        path: Path of the ``.crypt15`` backup.
        key: Raw Key-field text (validated before any decryption).
        db_version: ``dbs/`` version the viewer will use.
        prefer_memory: See :func:`materialise_plaintext`.
        decryptor: Optional object exposing ``decrypt_crypt15`` (tests).

    Returns:
        A :class:`DecryptedStore` handle.

    Raises:
        KeyValidationError: When the key is not 64 hex characters.
        ArchiveDecryptError: When authentication fails (wrong key) or the
            payload is not a WhatsApp store.
    """
    e2e_key = validate_e2e_key(key)
    if decryptor is None:
        from Utility.decryptor import Decryptor

        decryptor = Decryptor()
    try:
        data = decryptor.decrypt_crypt15(path, e2e_key)
    except Exception as exc:
        raise ArchiveDecryptError(
            "The crypt15 backup could not be decrypted: %s\n\n"
            "The key is the right shape, so this is most likely the wrong key "
            "for this backup (every WhatsApp account has its own), or the file "
            "is truncated or is not really a crypt15 backup." % exc
        ) from exc
    return materialise_plaintext(
        data,
        source_format="crypt15",
        source_path=path,
        db_version=db_version,
        prefer_memory=prefer_memory,
    )


def open_legacy_crypt(
    path: str,
    key: Optional[str],
    *,
    fmt: str = "crypt14",
    db_version: Optional[str] = None,
    prefer_memory: Optional[bool] = None,
    legacy_decrypt: Optional[Callable[..., None]] = None,
) -> DecryptedStore:
    """Decrypt a crypt12/crypt14 backup through the vendored legacy decrypter.

    ``Utility.decryptor`` has no crypt12 support and its crypt14 entry point
    needs the 158-byte key file, so both go through
    ``decryption.dbs.decrypt_db``.  That function can only write its output to
    a path, so the plaintext is written into a private directory
    (:func:`make_private_dir`) and read back; in in-memory mode that scratch
    copy is shredded immediately, before this function returns.

    Args:
        path: Path of the ``.crypt12`` / ``.crypt14`` backup.
        key: Raw Key-field text (must name the key file).
        fmt: ``"crypt12"`` or ``"crypt14"`` (reporting only).
        db_version: ``dbs/`` version the viewer will use.
        prefer_memory: See :func:`materialise_plaintext`.
        legacy_decrypt: Optional ``decrypt_db``-shaped callable (tests).

    Returns:
        A :class:`DecryptedStore` handle.

    Raises:
        KeyValidationError: When the Key field does not name an existing file.
        ArchiveDecryptError: When the decrypter fails or produces nothing usable.
    """
    key_file = validate_key_file(key)
    if legacy_decrypt is None:
        from decryption.dbs.decrypt_db import decrypt_db

        legacy_decrypt = decrypt_db
    scratch = make_private_dir()
    scratch_path = os.path.join(scratch, TEMP_DB_NAME)
    try:
        try:
            legacy_decrypt(keyfile=key_file, encrypted=path, decrypted=scratch_path)
        except (Exception, SystemExit) as exc:
            # SystemExit matters: the vendored decrypter's fatal-error helper
            # calls exit(1) instead of raising, and SystemExit derives from
            # BaseException -- so an `except Exception` here would let a wrong
            # key file tear the whole GUI process down.
            raise ArchiveDecryptError(
                "The %s backup could not be decrypted: %s\n\n"
                "Check that the `key` file belongs to the same WhatsApp "
                "account as this backup."
                % (fmt, str(exc) or "the decrypter aborted")
            ) from exc
        if not os.path.isfile(scratch_path):
            raise ArchiveDecryptError(
                "The %s decrypter produced no output file. Nothing was opened."
                % fmt
            )
        with open(scratch_path, "rb") as handle:
            data = handle.read()
        if not data.startswith(SQLITE_MAGIC):
            raise ArchiveDecryptError(
                "The decrypted %s payload is not a SQLite database -- the key "
                "is almost certainly wrong for this backup." % fmt
            )
    finally:
        shred_file(scratch_path)
        shutil.rmtree(scratch, ignore_errors=True)
    return materialise_plaintext(
        data,
        source_format=fmt,
        source_path=path,
        db_version=db_version,
        prefer_memory=prefer_memory,
    )


def open_archive(
    path: Optional[str],
    key: Optional[str] = None,
    *,
    db_version: Optional[str] = None,
    prefer_memory: Optional[bool] = None,
    detector: Optional[Callable[[str], str]] = None,
    decryptor=None,
    legacy_decrypt: Optional[Callable[..., None]] = None,
) -> DecryptedStore:
    """Open whatever the user picked, decrypting first when necessary.

    This is the single entry point the GUI controller calls.

    Args:
        path: The picked file.
        key: Raw Key-field text (ignored for plaintext stores).
        db_version: ``dbs/`` version the viewer will use.
        prefer_memory: See :func:`materialise_plaintext`.
        detector: Optional injected format detector (tests).
        decryptor: Optional injected crypt15 decryptor (tests).
        legacy_decrypt: Optional injected legacy decrypter (tests).

    Returns:
        A :class:`DecryptedStore` handle.

    Raises:
        ArchiveFormatError: File missing, or not a recognised store.
        KeyValidationError: Key missing or syntactically wrong.
        ArchiveDecryptError: Decryption attempted and failed.
        StoreValidationError: Payload is not a usable SQLite store.
    """
    fmt = classify_archive(path, detector=detector)
    if fmt == "missing":
        raise ArchiveFormatError(
            "No file was selected, or `%s` does not exist." % (path or "")
        )
    if fmt == "unknown":
        raise ArchiveFormatError(
            "`%s` is not a recognised WhatsApp message store. Pick a plaintext "
            "`msgstore.db`, a reconciled store, or a .crypt12/.crypt14/.crypt15 "
            "backup." % path
        )
    if fmt == "plaintext":
        return open_plaintext_store(
            str(path), db_version=db_version, prefer_memory=prefer_memory
        )
    if fmt == "crypt15":
        return open_crypt15(
            str(path),
            key,
            db_version=db_version,
            prefer_memory=prefer_memory,
            decryptor=decryptor,
        )
    return open_legacy_crypt(
        str(path),
        key,
        fmt=fmt,
        db_version=db_version,
        prefer_memory=prefer_memory,
        legacy_decrypt=legacy_decrypt,
    )
