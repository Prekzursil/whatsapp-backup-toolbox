#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Model.archive_session`` -- the GUI's archive-opening logic.

These run **headlessly**: ``Model.archive_session`` imports no Kivy, so the
whole "user picked a file and typed a key" decision tree is exercised without
a window.  The crypt15 path is a real round-trip (``Decryptor.encrypt_crypt15``
builds a synthetic backup from a synthetic SQLite database with a synthetic
key, and the module under test decrypts it with no decryptor injected); the
legacy crypt12/crypt14 path uses a fake ``decrypt_db`` because the vendored
decrypter needs a real 158-byte WhatsApp key file.

Every key used here is synthetic (``"ab" * 32`` and friends) -- no real key
material appears in this file, and ``mask_key`` is asserted never to echo any.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_archive_session.py -v
"""

import os
import sqlite3

import pytest

from Model import archive_session as asess
from Model.archive_session import (
    ArchiveDecryptError,
    ArchiveFormatError,
    DecryptedStore,
    KeyValidationError,
    StoreValidationError,
)

#: Synthetic 64-hex-character E2E key -- NOT a real WhatsApp key.
SYNTHETIC_KEY = "ab" * 32
#: A different synthetic key, used to prove a wrong key is rejected cleanly.
SYNTHETIC_WRONG_KEY = "cd" * 32

#: Minimal canonical-reconciler-shaped store: the four tables the reconciler
#: bootstraps, and nothing else (so the viewer-compat shim has work to do).
RECONCILED_SCHEMA = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, agent INTEGER,
                  type INTEGER, raw_string TEXT, device INTEGER);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT,
                   sort_timestamp INTEGER, last_message_row_id INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER,
                      key_id TEXT, timestamp INTEGER, text_data TEXT);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, file_path TEXT);
INSERT INTO jid VALUES (1, '400000001', 's.whatsapp.net', 0, 0,
                        '400000001@s.whatsapp.net', 0);
INSERT INTO chat VALUES (1, 1, NULL, 1000, 1);
INSERT INTO message VALUES (1, 1, 0, 'KEY-A', 1000, 'hello');
"""


def make_store(path, schema=RECONCILED_SCHEMA):
    """Create a small SQLite store at *path* and return its path."""
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(schema)
        conn.commit()
    finally:
        conn.close()
    return str(path)


def store_bytes(path):
    """Read a store back as bytes."""
    with open(path, "rb") as handle:
        return handle.read()


def objects_of(path):
    """Return the table/view names of the store at *path*."""
    conn = sqlite3.connect(str(path))
    try:
        return sorted(
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view')"
            )
        )
    finally:
        conn.close()


@pytest.fixture(autouse=True)
def _no_store_leaks():
    """Fail loudly if a test leaves a tracked plaintext file behind."""
    yield
    leaked = [store.path for store in asess._LIVE_STORES if store.owns_file]
    asess.cleanup_all()
    assert leaked == [], "tracked plaintext files leaked: %r" % (leaked,)


# ---------------------------------------------------------------------------
# Key handling
# ---------------------------------------------------------------------------

def test_normalise_key_input_none_is_empty():
    assert asess.normalise_key_input(None) == ""


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("  " + SYNTHETIC_KEY + "  ", SYNTHETIC_KEY),
        ('"' + SYNTHETIC_KEY + '"', SYNTHETIC_KEY),
        ("'" + SYNTHETIC_KEY + "'", SYNTHETIC_KEY),
        ("AB" * 32, SYNTHETIC_KEY),
        ("ab ab-ab:ab\tab\nab" + "ab" * 26, SYNTHETIC_KEY),
        ("", ""),
    ],
)
def test_normalise_key_input_cleans_field_text(raw, expected):
    assert asess.normalise_key_input(raw) == expected


def test_normalise_key_input_keeps_single_quote_char():
    # A lone quote character is not a quoted value, and is not a separator
    # either, so it survives normalisation as-is.
    assert asess.normalise_key_input("'") == "'"


def test_mask_key_never_reveals_material():
    masked = asess.mask_key(SYNTHETIC_KEY)
    assert masked == "<64 chars, redacted>"
    assert SYNTHETIC_KEY not in masked
    assert "ab" not in masked


def test_mask_key_empty():
    assert asess.mask_key("   ") == "<empty>"
    assert asess.mask_key(None) == "<empty>"


def test_validate_e2e_key_accepts_a_clean_key():
    assert asess.validate_e2e_key("  " + SYNTHETIC_KEY.upper() + "  ") == SYNTHETIC_KEY


def test_validate_e2e_key_rejects_empty():
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_e2e_key("")
    assert "64" in str(excinfo.value)


def test_validate_e2e_key_rejects_wrong_length_without_echoing_it():
    short = "ab" * 10
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_e2e_key(short)
    message = str(excinfo.value)
    assert "20" in message and "64" in message
    assert short not in message


def test_validate_e2e_key_rejects_an_over_long_key():
    """Pins the UPPER bound of the length check.

    Only a short key was ever fed here, so `len(key) != 64` could be
    weakened to `len(key) < 64` with the whole suite still green -- and a
    65-character key would then be accepted and silently truncated or
    mis-derived downstream.
    """
    long_key = "deadbeef" * 8 + "ab"
    assert len(long_key) == 66
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_e2e_key(long_key)
    message = str(excinfo.value)
    assert "66" in message and "64" in message
    assert long_key not in message


@pytest.mark.parametrize("bad_char", ["z", "g", "G", "/", "@"])
def test_validate_e2e_key_rejects_non_hex(bad_char):
    """``g`` is the character immediately after ``f``.

    With only ``z`` tested, extending the accepted charset by one character
    ("0123456789abcdefg") left the suite green. ``/`` and ``:`` bracket the
    digit range the same way.
    """
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_e2e_key(bad_char * 64)
    assert "hexadecimal" in str(excinfo.value)


@pytest.mark.parametrize("sep", [" ", "-", ":", chr(9), chr(10)])
def test_validate_e2e_key_strips_the_separators_people_paste(sep):
    """Separators are removed, not treated as non-hex characters.

    Pins the documented contract of normalise_key_input: a key pasted as
    ``dead beef ...`` or ``dead:beef:...`` must validate. The flip side --
    a string of nothing but separators collapsing to "no key entered"
    rather than "non-hex" -- is asserted below, because it is the reason
    this cannot be folded into the non-hex test above.
    """
    key = sep.join("deadbeef" for _ in range(8))
    assert asess.validate_e2e_key(key) == "deadbeef" * 8
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_e2e_key(sep * 64)
    assert "No key was entered" in str(excinfo.value)


def test_validate_key_file_accepts_a_quoted_existing_path(tmp_path):
    key_file = tmp_path / "key"
    key_file.write_bytes(b"\x00" * 158)
    assert asess.validate_key_file('"%s"' % key_file) == str(key_file)
    assert asess.validate_key_file("'%s'" % key_file) == str(key_file)
    assert asess.validate_key_file(str(key_file)) == str(key_file)


@pytest.mark.parametrize("raw", ['"', "'"])
def test_validate_key_file_treats_a_lone_quote_as_a_path_not_a_wrapper(raw):
    """Pins ``len(text) >= 2`` in validate_key_file's quote stripper.

    A single quote character is not a quoted path -- stripping it would turn
    the input into the empty string. The identical guard in
    normalise_key_input was already pinned; this one was not, so ``>= 2``
    could be weakened to ``>= 1`` undetected.
    """
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_key_file(raw)
    # It must complain about a MISSING FILE (the quote was kept as a path),
    # not about an empty value (which is what stripping it would produce).
    message = str(excinfo.value)
    assert "does not exist" in message
    assert raw in message, "the lone quote survived as the path"


def test_validate_key_file_rejects_empty():
    for raw in (None, "", "   "):
        with pytest.raises(KeyValidationError) as excinfo:
            asess.validate_key_file(raw)
        assert "158-byte" in str(excinfo.value)


def test_validate_key_file_rejects_a_short_quote_only_value():
    with pytest.raises(KeyValidationError):
        asess.validate_key_file('"')


def test_validate_key_file_rejects_missing_file(tmp_path):
    with pytest.raises(KeyValidationError) as excinfo:
        asess.validate_key_file(str(tmp_path / "nope"))
    assert "does not exist" in str(excinfo.value)


def test_key_requirement_predicates():
    assert asess.requires_hex_key("crypt15") is True
    assert asess.requires_hex_key("crypt14") is False
    assert asess.requires_key_file("crypt14") is True
    assert asess.requires_key_file("crypt12") is True
    assert asess.requires_key_file("crypt15") is False
    assert asess.is_encrypted_format("crypt12") is True
    assert asess.is_encrypted_format("plaintext") is False


def test_key_prompt_names_the_right_credential():
    assert "hex E2E key" in asess.key_prompt_for("crypt15")
    assert "158-byte" in asess.key_prompt_for("crypt12")


# ---------------------------------------------------------------------------
# Format classification
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name, expected",
    [
        ("msgstore.db.crypt15", "crypt15"),
        ("msgstore.db.crypt14", "crypt14"),
        ("msgstore.db.crypt12", "crypt12"),
        ("msgstore.db", "unknown"),
        ("MSGSTORE.DB.CRYPT12", "crypt12"),
    ],
)
def test_suffix_format(name, expected):
    assert asess.suffix_format(name) == expected


def test_classify_archive_missing_inputs(tmp_path):
    assert asess.classify_archive(None) == "missing"
    assert asess.classify_archive("") == "missing"
    assert asess.classify_archive(str(tmp_path / "nope.db")) == "missing"
    assert asess.classify_archive(str(tmp_path)) == "missing"  # a directory


def test_classify_archive_detects_plaintext_with_the_real_detector(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    assert asess.classify_archive(path) == "plaintext"


@pytest.mark.parametrize("detected", ["crypt15", "crypt14", "plaintext"])
def test_classify_archive_trusts_a_conclusive_detector(tmp_path, detected):
    path = make_store(tmp_path / "picked.db")
    assert asess.classify_archive(path, detector=lambda _p: detected) == detected


def test_classify_archive_falls_back_to_the_extension_for_crypt12(tmp_path):
    path = tmp_path / "msgstore.db.crypt12"
    path.write_bytes(b"\x00" * 600)
    assert asess.classify_archive(str(path)) == "crypt12"


def test_classify_archive_returns_unknown_for_an_unrecognised_file(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"not a backup")
    assert asess.classify_archive(str(path)) == "unknown"


def test_classify_archive_survives_a_detector_that_raises(tmp_path):
    path = tmp_path / "msgstore.db.crypt12"
    path.write_bytes(b"\x00" * 600)

    def boom(_path):
        raise RuntimeError("detector exploded")

    assert asess.classify_archive(str(path), detector=boom) == "crypt12"


# ---------------------------------------------------------------------------
# Private temporary storage
# ---------------------------------------------------------------------------

def test_supports_in_memory_sqlite_matches_the_interpreter():
    expected = hasattr(sqlite3.Connection, "serialize") and hasattr(
        sqlite3.Connection, "deserialize"
    )
    assert asess.supports_in_memory_sqlite() is expected


def test_make_private_dir_creates_a_fresh_prefixed_directory():
    directory = asess.make_private_dir()
    try:
        assert os.path.isdir(directory)
        assert os.path.basename(directory).startswith(asess.TEMP_DIR_PREFIX)
    finally:
        os.rmdir(directory)


def test_make_private_dir_tolerates_a_failing_chmod(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise OSError("chmod not supported here")

    monkeypatch.setattr(asess.os, "chmod", refuse)
    directory = asess.make_private_dir()
    try:
        assert os.path.isdir(directory)
    finally:
        os.rmdir(directory)


def test_write_private_file_round_trips_bytes():
    directory = asess.make_private_dir()
    try:
        path = asess.write_private_file(directory, "payload.bin", b"abc")
        assert store_bytes(path) == b"abc"
        # Writing again truncates rather than appending.
        asess.write_private_file(directory, "payload.bin", b"z")
        assert store_bytes(path) == b"z"
    finally:
        asess.shred_file(os.path.join(directory, "payload.bin"))
        os.rmdir(directory)


def test_shred_file_truncates_and_removes(tmp_path):
    victim = tmp_path / "plain.db"
    victim.write_bytes(b"secret-ish payload")
    assert asess.shred_file(str(victim)) is True
    assert not victim.exists()


def test_shred_file_on_a_missing_path_reports_success(tmp_path):
    assert asess.shred_file(str(tmp_path / "never-existed")) is True


def test_shred_file_reports_failure_when_removal_is_refused(tmp_path, monkeypatch):
    victim = tmp_path / "locked.db"
    victim.write_bytes(b"payload")

    def refuse(_path):
        raise OSError("still open")

    monkeypatch.setattr(asess.os, "remove", refuse)
    assert asess.shred_file(str(victim)) is False
    assert victim.exists()


# ---------------------------------------------------------------------------
# DecryptedStore
# ---------------------------------------------------------------------------

def test_store_in_memory_reports_memory_only():
    store = DecryptedStore(db_bytes=b"SQLite format 3\x00rest", source_format="crypt15")
    assert store.in_memory is True
    assert store.owns_file is False
    assert store.payload() == b"SQLite format 3\x00rest"
    assert store.describe_location() == "in memory only (nothing written to disk)"
    assert store.cleanup() is True
    assert store.db_bytes is None


def test_store_opened_in_place_never_deletes_the_users_file(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = DecryptedStore(path=path, source_format="plaintext")
    assert store.owns_file is False
    assert store.payload() == path
    assert "left untouched" in store.describe_location()
    assert store.cleanup() is True
    assert os.path.isfile(path), "cleanup must not touch a file we do not own"


def test_store_owning_a_temp_file_destroys_it_once():
    directory = asess.make_private_dir()
    path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"plaintext")
    store = DecryptedStore(path=path, temp_dir=directory, source_format="crypt15")
    assert store.owns_file is True
    assert "deleted on logout/exit" in store.describe_location()
    assert store.cleanup() is True
    assert not os.path.exists(path)
    assert not os.path.exists(directory)
    # Idempotent: a second cleanup is a no-op that still reports success.
    assert store.cleanup() is True


def test_store_cleanup_handles_a_directory_without_a_file():
    directory = asess.make_private_dir()
    store = DecryptedStore(temp_dir=directory, db_bytes=b"x")
    assert store.cleanup() is True
    assert not os.path.exists(directory)


def test_store_context_manager_cleans_up_on_exit():
    directory = asess.make_private_dir()
    path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"plaintext")
    with DecryptedStore(path=path, temp_dir=directory) as store:
        assert os.path.exists(store.path)
    assert not os.path.exists(path)


def test_store_context_manager_does_not_swallow_exceptions():
    directory = asess.make_private_dir()
    path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"plaintext")
    with pytest.raises(ValueError):
        with DecryptedStore(path=path, temp_dir=directory):
            raise ValueError("boom")
    assert not os.path.exists(path)


def test_register_for_cleanup_only_tracks_owned_files():
    memory_store = asess.register_for_cleanup(DecryptedStore(db_bytes=b"x"))
    assert memory_store not in asess._LIVE_STORES

    directory = asess.make_private_dir()
    path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"plaintext")
    owned = asess.register_for_cleanup(
        DecryptedStore(path=path, temp_dir=directory)
    )
    assert owned in asess._LIVE_STORES
    assert asess.cleanup_all() == 1
    assert asess._LIVE_STORES == []
    assert not os.path.exists(path)
    assert asess.cleanup_all() == 0


# ---------------------------------------------------------------------------
# Store inspection / viewer compatibility
# ---------------------------------------------------------------------------

def test_assert_sqlite_bytes_accepts_a_real_header():
    data = asess.SQLITE_MAGIC + b"rest"
    assert asess.assert_sqlite_bytes(data) is data


def test_assert_sqlite_bytes_rejects_anything_else():
    with pytest.raises(StoreValidationError) as excinfo:
        asess.assert_sqlite_bytes(b"nope", "thing")
    assert "thing" in str(excinfo.value)


def test_read_only_uri_is_a_mode_ro_file_uri(tmp_path):
    uri = asess.read_only_uri(str(tmp_path / "a b.db"))
    assert uri.startswith("file:")
    # immutable=1 too: plain ?mode=ro creates -wal/-shm beside a WAL-mode
    # database (measured 14.11.2026); see tests/test_sqlite_uri.py
    assert uri.endswith("?mode=ro&immutable=1")
    assert " " not in uri


def test_list_store_objects_lists_tables(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    assert asess.list_store_objects(path) == [
        "chat",
        "jid",
        "message",
        "message_media",
    ]


def test_list_store_objects_rejects_a_non_sqlite_file(tmp_path):
    path = tmp_path / "junk.db"
    path.write_bytes(b"definitely not sqlite" * 10)
    with pytest.raises(StoreValidationError):
        asess.list_store_objects(str(path))


def test_list_store_objects_reports_an_unopenable_path(tmp_path):
    # mode=ro on a nonexistent file fails at connect() time.
    with pytest.raises(StoreValidationError) as excinfo:
        asess.list_store_objects(str(tmp_path / "absent.db"))
    assert "could not be" in str(excinfo.value)


def test_viewer_aux_objects_per_version_and_fallback():
    assert asess.viewer_aux_objects("v2") == ("message_quoted",)
    assert asess.viewer_aux_objects("v1") == ("jid", "message_quoted", "chat_view")
    assert asess.viewer_aux_objects("v3") == ("jid", "message_quoted", "call_log")
    assert asess.viewer_aux_objects(None) == asess.viewer_aux_objects(
        asess.DEFAULT_DB_VERSION
    )
    assert asess.viewer_aux_objects("v99") == asess.viewer_aux_objects(
        asess.DEFAULT_DB_VERSION
    )


def test_missing_viewer_objects():
    assert asess.missing_viewer_objects(["jid", "chat"], "v3") == [
        "message_quoted",
        "call_log",
    ]
    assert asess.missing_viewer_objects(
        ["jid", "message_quoted", "call_log"], "v3"
    ) == []


def test_add_viewer_objects_creates_only_what_is_missing(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    conn = sqlite3.connect(path)
    try:
        assert asess.add_viewer_objects(conn, "v3") == ["message_quoted", "call_log"]
        # Second pass has nothing left to do.
        assert asess.add_viewer_objects(conn, "v3") == []
    finally:
        conn.close()
    assert "call_log" in objects_of(path)


def test_patch_bytes_for_viewer_adds_the_v3_tables(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    patched, added = asess.patch_bytes_for_viewer(store_bytes(path), "v3")
    assert added == ["message_quoted", "call_log"]
    out = tmp_path / "patched.db"
    out.write_bytes(patched)
    assert "message_quoted" in objects_of(out)
    # Data survives the round-trip.
    conn = sqlite3.connect(str(out))
    try:
        assert conn.execute("SELECT text_data FROM message").fetchone()[0] == "hello"
    finally:
        conn.close()


def test_patch_bytes_for_viewer_is_a_no_op_when_nothing_is_missing(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    once, _ = asess.patch_bytes_for_viewer(store_bytes(path), "v3")
    twice, added = asess.patch_bytes_for_viewer(once, "v3")
    assert added == []
    assert twice is once


def test_patch_bytes_for_viewer_rejects_non_sqlite():
    with pytest.raises(StoreValidationError):
        asess.patch_bytes_for_viewer(b"nope", "v3")


def test_patch_bytes_for_viewer_reports_a_corrupt_payload():
    # Right magic, nonsense body -> deserialize/DDL raises sqlite3.Error.
    corrupt = asess.SQLITE_MAGIC + b"\xff" * 2000
    with pytest.raises(StoreValidationError) as excinfo:
        asess.patch_bytes_for_viewer(corrupt, "v3")
    assert "prepared for the viewer" in str(excinfo.value)


def test_patch_file_for_viewer_adds_the_tables(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    assert asess.patch_file_for_viewer(path, "v2") == ["message_quoted"]
    assert "message_quoted" in objects_of(path)


def test_patch_file_for_viewer_reports_a_corrupt_file(tmp_path):
    path = tmp_path / "corrupt.db"
    path.write_bytes(asess.SQLITE_MAGIC + b"\xff" * 2000)
    with pytest.raises(StoreValidationError) as excinfo:
        asess.patch_file_for_viewer(str(path), "v3")
    assert "could not be prepared" in str(excinfo.value)


# ---------------------------------------------------------------------------
# materialise_plaintext
# ---------------------------------------------------------------------------

def test_materialise_plaintext_in_memory(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = asess.materialise_plaintext(
        store_bytes(path),
        source_format="crypt15",
        source_path=path,
        db_version="v3",
        prefer_memory=True,
    )
    assert store.in_memory is True
    assert store.owns_file is False
    assert store.added_objects == ["message_quoted", "call_log"]
    assert store.payload().startswith(asess.SQLITE_MAGIC)
    store.cleanup()


def test_materialise_plaintext_on_disk_is_private_and_cleaned_up(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = asess.materialise_plaintext(
        store_bytes(path),
        source_format="crypt12",
        source_path=path,
        db_version="v3",
        prefer_memory=False,
    )
    try:
        assert store.in_memory is False
        assert store.owns_file is True
        assert store.temp_dir is not None
        assert os.path.basename(store.temp_dir).startswith(asess.TEMP_DIR_PREFIX)
        assert os.path.basename(store.path) == asess.TEMP_DB_NAME
        # It is a real, viewer-ready store on disk.
        assert "call_log" in objects_of(store.path)
        # Not a predictable sibling of the user's own file.
        assert os.path.dirname(store.path) != os.path.dirname(path)
    finally:
        temp_file = store.path
        assert store.cleanup() is True
    assert not os.path.exists(temp_file)


def test_materialise_plaintext_default_strategy_follows_the_interpreter(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = asess.materialise_plaintext(
        store_bytes(path), source_format="crypt15", db_version="v3"
    )
    try:
        assert store.in_memory is asess.supports_in_memory_sqlite()
    finally:
        store.cleanup()


def test_materialise_plaintext_rejects_non_sqlite():
    with pytest.raises(StoreValidationError):
        asess.materialise_plaintext(b"nope", source_format="crypt15")


def test_materialise_plaintext_cleans_up_when_patching_fails(tmp_path, monkeypatch):
    path = make_store(tmp_path / "msgstore.db")
    seen = {}

    def explode(target, _version=None):
        seen["dir"] = os.path.dirname(target)
        raise StoreValidationError("patching refused")

    monkeypatch.setattr(asess, "patch_file_for_viewer", explode)
    with pytest.raises(StoreValidationError):
        asess.materialise_plaintext(
            store_bytes(path), source_format="crypt12", prefer_memory=False
        )
    assert not os.path.exists(seen["dir"]), "the private directory must not survive"


# ---------------------------------------------------------------------------
# open_plaintext_store
# ---------------------------------------------------------------------------

def test_open_plaintext_store_rejects_a_missing_path(tmp_path):
    for candidate in ("", str(tmp_path / "absent.db")):
        with pytest.raises(ArchiveFormatError):
            asess.open_plaintext_store(candidate)


def test_open_plaintext_store_rejects_a_non_sqlite_file(tmp_path):
    path = tmp_path / "junk.db"
    path.write_bytes(b"x" * 64)
    with pytest.raises(StoreValidationError):
        asess.open_plaintext_store(str(path))


def test_open_plaintext_store_opens_a_complete_store_in_place(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    asess.patch_file_for_viewer(path, "v3")  # make it viewer-complete
    before = store_bytes(path)
    store = asess.open_plaintext_store(path, db_version="v3")
    assert store.path == path
    assert store.owns_file is False
    assert store.added_objects == []
    assert store.cleanup() is True
    assert store_bytes(path) == before


def test_open_reconciled_store_is_shimmed_on_a_copy(tmp_path):
    """A reconciler-bootstrapped store opens, and the original is untouched."""
    path = make_store(tmp_path / "Reconciled-store.db")
    before = store_bytes(path)
    store = asess.open_plaintext_store(path, db_version="v3", prefer_memory=False)
    try:
        assert store.added_objects == ["message_quoted", "call_log"]
        assert store.path != path
        assert store.owns_file is True
        assert "message_quoted" in objects_of(store.path)
    finally:
        store.cleanup()
    assert store_bytes(path) == before, "the archive of record must not be modified"


# ---------------------------------------------------------------------------
# crypt15: real end-to-end round-trip, no mocks
# ---------------------------------------------------------------------------

@pytest.fixture
def crypt15_backup(tmp_path):
    """Build a genuine synthetic crypt15 backup and return (path, plaintext)."""
    from Utility.decryptor import Decryptor

    plain = store_bytes(make_store(tmp_path / "plain.db"))
    blob = Decryptor().encrypt_crypt15(plain, SYNTHETIC_KEY)
    path = tmp_path / "msgstore.db.crypt15"
    path.write_bytes(blob)
    return str(path), plain


def test_open_crypt15_decrypts_a_real_backup_with_no_injection(crypt15_backup):
    path, plain = crypt15_backup
    store = asess.open_crypt15(path, SYNTHETIC_KEY, db_version="v3", prefer_memory=True)
    try:
        assert store.source_format == "crypt15"
        assert store.in_memory is True
        assert store.added_objects == ["message_quoted", "call_log"]
        # The decrypted payload really is the store we encrypted.
        conn = sqlite3.connect(":memory:")
        try:
            conn.deserialize(store.payload())
            assert conn.execute("SELECT text_data FROM message").fetchone()[0] == "hello"
        finally:
            conn.close()
    finally:
        store.cleanup()
    assert plain.startswith(asess.SQLITE_MAGIC)


def test_open_crypt15_rejects_a_bad_key_before_decrypting(crypt15_backup):
    path, _ = crypt15_backup
    calls = []

    class Spy:
        def decrypt_crypt15(self, *args):
            calls.append(args)
            raise AssertionError("must not be reached")

    with pytest.raises(KeyValidationError):
        asess.open_crypt15(path, "too-short", decryptor=Spy())
    assert calls == [], "validation must happen before any decryption attempt"


def test_open_crypt15_turns_a_wrong_key_into_a_clear_error(crypt15_backup):
    path, _ = crypt15_backup
    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_crypt15(path, SYNTHETIC_WRONG_KEY)
    message = str(excinfo.value)
    assert "wrong key" in message
    assert SYNTHETIC_WRONG_KEY not in message


def test_open_crypt15_accepts_an_injected_decryptor(tmp_path):
    plain = store_bytes(make_store(tmp_path / "plain.db"))
    backup = tmp_path / "msgstore.db.crypt15"
    backup.write_bytes(b"\x00" * 600)

    class Fake:
        def decrypt_crypt15(self, file_path, key):
            assert file_path == str(backup)
            assert key == SYNTHETIC_KEY
            return plain

    store = asess.open_crypt15(
        str(backup), SYNTHETIC_KEY, decryptor=Fake(), prefer_memory=True
    )
    try:
        assert store.source_format == "crypt15"
    finally:
        store.cleanup()


# ---------------------------------------------------------------------------
# crypt12 / crypt14 through the legacy decrypter
# ---------------------------------------------------------------------------

@pytest.fixture
def key_file(tmp_path):
    """A placeholder 158-byte key file (contents are never inspected here)."""
    path = tmp_path / "key"
    path.write_bytes(b"\x00" * 158)
    return str(path)


def test_open_legacy_crypt_decrypts_and_leaves_no_scratch_behind(tmp_path, key_file):
    plain = store_bytes(make_store(tmp_path / "plain.db"))
    backup = tmp_path / "msgstore.db.crypt12"
    backup.write_bytes(b"\x00" * 600)
    scratch_dirs = []

    def fake_decrypt(keyfile, encrypted, decrypted):
        assert keyfile == key_file
        assert encrypted == str(backup)
        scratch_dirs.append(os.path.dirname(decrypted))
        with open(decrypted, "wb") as handle:
            handle.write(plain)

    store = asess.open_legacy_crypt(
        str(backup),
        key_file,
        fmt="crypt12",
        db_version="v3",
        prefer_memory=True,
        legacy_decrypt=fake_decrypt,
    )
    try:
        assert store.source_format == "crypt12"
        assert store.in_memory is True
    finally:
        store.cleanup()
    assert scratch_dirs and not os.path.exists(scratch_dirs[0]), (
        "the scratch directory the legacy decrypter wrote into must be gone"
    )


def test_open_legacy_crypt_requires_a_key_file(tmp_path):
    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(b"\x00" * 600)
    with pytest.raises(KeyValidationError):
        asess.open_legacy_crypt(str(backup), "", legacy_decrypt=lambda **_k: None)


def test_open_legacy_crypt_reports_a_decrypter_failure(tmp_path, key_file):
    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(b"\x00" * 600)

    def boom(**_kwargs):
        raise RuntimeError("bad key stream")

    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_legacy_crypt(
            str(backup), key_file, fmt="crypt14", legacy_decrypt=boom
        )
    assert "crypt14" in str(excinfo.value)


def test_open_legacy_crypt_reports_a_missing_output(tmp_path, key_file):
    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(b"\x00" * 600)

    def write_nothing(keyfile, encrypted, decrypted):
        return None

    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_legacy_crypt(
            str(backup), key_file, fmt="crypt14", legacy_decrypt=write_nothing
        )
    assert "no output file" in str(excinfo.value)


def test_open_legacy_crypt_reports_a_non_sqlite_output(tmp_path, key_file):
    backup = tmp_path / "msgstore.db.crypt12"
    backup.write_bytes(b"\x00" * 600)

    def write_garbage(keyfile, encrypted, decrypted):
        with open(decrypted, "wb") as handle:
            handle.write(b"garbage, not a database")

    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_legacy_crypt(
            str(backup), key_file, fmt="crypt12", legacy_decrypt=write_garbage
        )
    assert "key is almost certainly wrong" in str(excinfo.value)


def test_open_legacy_crypt_survives_a_decrypter_that_calls_exit(tmp_path, key_file):
    """A ``SystemExit`` from the decrypter must not take the GUI process down.

    The vendored decrypter's fatal-error helper calls ``exit(1)`` instead of
    raising, and ``SystemExit`` derives from ``BaseException`` -- so a plain
    ``except Exception`` would let a wrong key file kill the whole app.
    """
    backup = tmp_path / "msgstore.db.crypt12"
    backup.write_bytes(b"\x00" * 600)

    def bail_out(**_kwargs):
        raise SystemExit(1)

    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_legacy_crypt(
            str(backup), key_file, fmt="crypt12", legacy_decrypt=bail_out
        )
    assert "could not be decrypted" in str(excinfo.value)


def test_open_legacy_crypt_describes_a_bare_systemexit(tmp_path, key_file):
    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(b"\x00" * 600)

    def bail_out(**_kwargs):
        raise SystemExit()

    with pytest.raises(ArchiveDecryptError) as excinfo:
        asess.open_legacy_crypt(
            str(backup), key_file, fmt="crypt14", legacy_decrypt=bail_out
        )
    assert "the decrypter aborted" in str(excinfo.value)


def test_open_legacy_crypt_uses_the_vendored_decrypter_by_default(tmp_path, key_file):
    """With no injection it really calls ``decryption.dbs.decrypt_db``.

    The placeholder key file cannot unlock the placeholder backup, so the call
    is expected to fail -- what is asserted is that the failure arrives as a
    clean ``ArchiveDecryptError`` rather than a ``SystemExit`` or a traceback
    escaping into the GUI.
    """
    backup = tmp_path / "msgstore.db.crypt12"
    backup.write_bytes(b"\x00" * 600)
    with pytest.raises(ArchiveDecryptError):
        asess.open_legacy_crypt(str(backup), key_file, fmt="crypt12")


# ---------------------------------------------------------------------------
# open_archive dispatch
# ---------------------------------------------------------------------------

def test_open_archive_rejects_a_missing_file(tmp_path):
    with pytest.raises(ArchiveFormatError) as excinfo:
        asess.open_archive(str(tmp_path / "absent.db"))
    assert "does not exist" in str(excinfo.value)


def test_open_archive_rejects_an_unrecognised_file(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"hello")
    with pytest.raises(ArchiveFormatError) as excinfo:
        asess.open_archive(str(path))
    assert "not a recognised" in str(excinfo.value)


def test_open_archive_opens_a_plaintext_store(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = asess.open_archive(path, db_version="v3", prefer_memory=True)
    try:
        assert store.source_format == "plaintext"
        assert store.added_objects == ["message_quoted", "call_log"]
    finally:
        store.cleanup()


def test_open_archive_opens_a_crypt15_backup(crypt15_backup):
    path, _ = crypt15_backup
    store = asess.open_archive(
        path, SYNTHETIC_KEY, db_version="v3", prefer_memory=True
    )
    try:
        assert store.source_format == "crypt15"
    finally:
        store.cleanup()


def test_open_archive_routes_crypt12_to_the_legacy_decrypter(tmp_path, key_file):
    plain = store_bytes(make_store(tmp_path / "plain.db"))
    backup = tmp_path / "msgstore.db.crypt12"
    backup.write_bytes(b"\x00" * 600)

    def fake_decrypt(keyfile, encrypted, decrypted):
        with open(decrypted, "wb") as handle:
            handle.write(plain)

    store = asess.open_archive(
        str(backup),
        key_file,
        db_version="v3",
        prefer_memory=True,
        legacy_decrypt=fake_decrypt,
    )
    try:
        assert store.source_format == "crypt12"
    finally:
        store.cleanup()


def test_open_archive_routes_crypt14_to_the_legacy_decrypter(tmp_path, key_file):
    plain = store_bytes(make_store(tmp_path / "plain.db"))
    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(b"\x00" * 600)

    def fake_decrypt(keyfile, encrypted, decrypted):
        with open(decrypted, "wb") as handle:
            handle.write(plain)

    store = asess.open_archive(
        str(backup),
        key_file,
        detector=lambda _p: "crypt14",
        db_version="v3",
        prefer_memory=True,
        legacy_decrypt=fake_decrypt,
    )
    try:
        assert store.source_format == "crypt14"
    finally:
        store.cleanup()


# ---------------------------------------------------------------------------
# as_file_store
# ---------------------------------------------------------------------------

def test_as_file_store_returns_a_path_backed_store_unchanged(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    asess.patch_file_for_viewer(path, "v3")
    store = asess.open_plaintext_store(path, db_version="v3")
    assert asess.as_file_store(store) is store


def test_as_file_store_spills_an_in_memory_store_to_a_private_file(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    store = asess.materialise_plaintext(
        store_bytes(path),
        source_format="crypt15",
        source_path=path,
        db_version="v3",
        prefer_memory=True,
    )
    spilled = asess.as_file_store(store, db_version="v3")
    temp_file = spilled.path
    try:
        assert spilled is not store
        assert spilled.owns_file is True
        assert os.path.isfile(temp_file)
        assert "message_quoted" in objects_of(temp_file)
        assert spilled.source_path == path
    finally:
        spilled.cleanup()
        store.cleanup()
    assert not os.path.exists(temp_file), "the spilled copy must be destroyed"
    assert os.path.isfile(path), "the user's own file must survive"


def test_as_file_store_rejects_an_empty_handle():
    with pytest.raises(StoreValidationError) as excinfo:
        asess.as_file_store(DecryptedStore())
    assert "no open message store" in str(excinfo.value)


# ---------------------------------------------------------------------------
# log_active_traceback
# ---------------------------------------------------------------------------

def test_log_active_traceback_prints_the_exception_in_flight():
    import io

    stream = io.StringIO()
    try:
        raise ValueError("boom-in-flight")
    except ValueError:
        assert asess.log_active_traceback(stream) is True
    printed = stream.getvalue()
    assert "ValueError" in printed
    assert "boom-in-flight" in printed


def test_log_active_traceback_is_silent_with_no_exception():
    import io

    stream = io.StringIO()
    assert asess.log_active_traceback(stream) is False
    assert stream.getvalue() == ""


# ---------------------------------------------------------------------------
# short_location (toast-length form)
# ---------------------------------------------------------------------------

def test_short_location_covers_all_three_cases(tmp_path):
    memory = DecryptedStore(db_bytes=b"SQLite format 3\x00x")
    assert memory.short_location() == "in memory (nothing on disk)"

    directory = asess.make_private_dir()
    owned_path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"x")
    owned = DecryptedStore(path=owned_path, temp_dir=directory)
    assert owned.short_location() == "in a private temp file"
    owned.cleanup()

    users_own = DecryptedStore(path=str(tmp_path / "msgstore.db"))
    assert users_own.short_location() == "in your own file"


def test_short_location_is_short_enough_for_a_toast(tmp_path):
    directory = asess.make_private_dir()
    owned_path = asess.write_private_file(directory, asess.TEMP_DB_NAME, b"x")
    owned = DecryptedStore(path=owned_path, temp_dir=directory)
    try:
        # The long form embeds a full path; the short form must not.
        assert owned_path in owned.describe_location()
        assert owned_path not in owned.short_location()
        assert len(owned.short_location()) <= 40
    finally:
        owned.cleanup()


# ---------------------------------------------------------------------------
# NO_AUX_VERSION (the wa.db contacts database)
# ---------------------------------------------------------------------------

WA_SCHEMA = """
CREATE TABLE wa_contacts (jid TEXT PRIMARY KEY, status TEXT, display_name TEXT,
                          number TEXT, given_name TEXT, family_name TEXT);
INSERT INTO wa_contacts VALUES ('400000001@s.whatsapp.net', 'hi', 'Alex',
                                '400000001', 'Alex', 'Example');
"""


def test_no_aux_version_requests_no_auxiliary_objects():
    assert asess.viewer_aux_objects(asess.NO_AUX_VERSION) == ()
    assert asess.missing_viewer_objects([], asess.NO_AUX_VERSION) == []


def test_a_contacts_db_is_opened_without_msgstore_tables(tmp_path):
    """wa.db must not have msgstore tables grafted onto its decrypted copy."""
    path = make_store(tmp_path / "wa.db", WA_SCHEMA)
    store = asess.materialise_plaintext(
        store_bytes(path),
        source_format="crypt15",
        source_path=path,
        db_version=asess.NO_AUX_VERSION,
        prefer_memory=False,
    )
    try:
        assert store.added_objects == []
        assert objects_of(store.path) == ["wa_contacts"]
    finally:
        store.cleanup()


def test_a_plaintext_contacts_db_opens_in_place(tmp_path):
    path = make_store(tmp_path / "wa.db", WA_SCHEMA)
    store = asess.open_plaintext_store(path, db_version=asess.NO_AUX_VERSION)
    assert store.path == path
    assert store.owns_file is False
    assert store.added_objects == []
