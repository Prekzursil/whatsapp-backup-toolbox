#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Model.gap_screen`` -- the gap view's screen model.

Headless: ``Model.gap_screen`` imports no Kivy, so the three states the gap
screen can be in ("nothing loaded", "report loaded", "cleared again") are
asserted directly instead of through a window.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_gap_screen.py -v
"""

import sqlite3

import pytest

from Model.archive_session import ArchiveFormatError
from Model.gap_screen import EMPTY_HEADLINE, GapScreenModel

SCHEMA = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, agent INTEGER,
                  type INTEGER, raw_string TEXT, device INTEGER);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT,
                   sort_timestamp INTEGER, last_message_row_id INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER,
                      key_id TEXT, timestamp INTEGER, text_data TEXT);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, file_path TEXT);
INSERT INTO jid VALUES (1, '100', 'g.us', 0, 0, '100@g.us', 0);
INSERT INTO chat VALUES (1, 1, 'quillwort grup', 1000, 1);
"""


def make_store(path, key_ids):
    """Create a one-chat store holding *key_ids* messages."""
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA)
        for index, key_id in enumerate(key_ids, start=1):
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, timestamp,"
                " text_data) VALUES (?,1,0,?,?,?)",
                (index, key_id, 1000 + index, "text-%d" % index),
            )
        conn.commit()
    finally:
        conn.close()
    return str(path)


@pytest.fixture
def stores(tmp_path):
    """An archive with three messages and a phone with only the first."""
    archive = make_store(tmp_path / "Reconciled-store.db", ("V1", "V2", "V3"))
    phone = make_store(tmp_path / "phone.db", ("V1",))
    return archive, phone


def test_a_fresh_model_has_nothing_to_show():
    model = GapScreenModel()
    assert model.has_report is False
    assert model.rows == []
    assert model.headline() == EMPTY_HEADLINE
    assert model.as_text() == EMPTY_HEADLINE


def test_the_model_keeps_the_base_it_was_constructed_with():
    sentinel = object()
    assert GapScreenModel(sentinel).base is sentinel


def test_each_model_gets_its_own_observer_list():
    first, second = GapScreenModel(), GapScreenModel()
    first.add_observer("observer-a")
    assert second._observers == [], "observer lists must not be shared"


def test_load_stores_a_report_and_exposes_it(stores):
    archive, phone = stores
    model = GapScreenModel()
    report = model.load(archive, phone)
    assert model.has_report is True
    assert model.report is report
    assert len(model.rows) == 1
    row = model.rows[0]
    assert row["name"] == "quillwort grup"
    assert row["only_in_archive"] == 2
    assert "2 message(s) only in the archive" in model.headline()
    assert "quillwort grup" in model.as_text()
    assert archive in model.as_text()


def test_load_forwards_keyword_arguments(stores):
    archive, phone = stores
    model = GapScreenModel()
    model.load(archive, phone, snapshot=False)
    assert model.report.snapshotted is False


def test_load_propagates_an_archive_error_unchanged(tmp_path):
    model = GapScreenModel()
    with pytest.raises(ArchiveFormatError):
        model.load(str(tmp_path / "absent.db"), str(tmp_path / "also-absent.db"))
    assert model.has_report is False


def test_set_report_can_clear_the_screen(stores):
    archive, phone = stores
    model = GapScreenModel()
    model.load(archive, phone)
    assert model.set_report(None) is None
    assert model.has_report is False
    assert model.rows == []


def test_clear_drops_the_report(stores):
    archive, phone = stores
    model = GapScreenModel()
    model.load(archive, phone)
    model.clear()
    assert model.has_report is False
    assert model.headline() == EMPTY_HEADLINE
