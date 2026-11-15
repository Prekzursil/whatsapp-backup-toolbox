#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Model.gap_report`` -- the GUI's phone-vs-archive gap view.

Headless, like ``Model.archive_session``: this module imports no Kivy, so the
whole report pipeline (validate both stores -> snapshot the archive -> run the
real ``Utility.reconciler.Reconciler.gap_report`` -> format rows -> summarise)
is exercised without a window.

The end-to-end tests use the **real** reconciler against tiny synthetic stores
(no mocks), and assert the property that matters most operationally: the
archive file is byte-identical afterwards, because ``Reconciler`` opens its
target read-write and would otherwise bootstrap tables into the
archive-of-record.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_gap_report.py -v
"""

import hashlib
import os
import sqlite3

import pytest

from Model import gap_report as gr
from Model.archive_session import ArchiveFormatError, StoreValidationError
from Model.gap_report import GapReport, GapReportError, GapSummary

SCHEMA = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, agent INTEGER,
                  type INTEGER, raw_string TEXT, device INTEGER);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT,
                   sort_timestamp INTEGER, last_message_row_id INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER,
                      key_id TEXT, timestamp INTEGER, text_data TEXT);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, file_path TEXT);
"""


class FakeGap:
    """Minimal stand-in for ``Utility.reconciler.ChatGap``."""

    def __init__(self, jid="", name="", only_on_phone=0, only_in_archive=0, cause=""):
        self.jid = jid
        self.name = name
        self.only_on_phone = only_on_phone
        self.only_in_archive = only_in_archive
        self.cause = cause


class Bare:
    """An object with none of the ``ChatGap`` attributes at all."""


def make_store(path, chats=(), messages=()):
    """Create a tiny msgstore at *path*.

    Args:
        path: Destination file.
        chats: ``(chat_id, jid_id, raw_string, subject)`` tuples.
        messages: ``(msg_id, chat_id, key_id)`` tuples.
    """
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA)
        for chat_id, jid_id, raw_string, subject in chats:
            conn.execute(
                "INSERT INTO jid (_id, user, server, raw_string) VALUES (?,?,?,?)",
                (jid_id, raw_string.split("@")[0], raw_string.split("@")[-1], raw_string),
            )
            conn.execute(
                "INSERT INTO chat (_id, jid_row_id, subject, sort_timestamp,"
                " last_message_row_id) VALUES (?,?,?,?,?)",
                (chat_id, jid_id, subject, 1000 + chat_id, chat_id),
            )
        for msg_id, chat_id, key_id in messages:
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, timestamp,"
                " text_data) VALUES (?,?,0,?,?,?)",
                (msg_id, chat_id, key_id, 1000 + msg_id, "text-%d" % msg_id),
            )
        conn.commit()
    finally:
        conn.close()
    return str(path)


def digest(path):
    """Return the sha256 of a file, for an untouched-file assertion."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


# ---------------------------------------------------------------------------
# GapSummary
# ---------------------------------------------------------------------------

def test_gap_summary_totals_and_empty_headline():
    summary = GapSummary()
    assert summary.total == 0
    assert "No gaps" in summary.headline()


def test_gap_summary_headline_reports_both_directions():
    summary = GapSummary(chats=2, only_on_phone=3, only_in_archive=305)
    assert summary.total == 308
    headline = summary.headline()
    assert "2 chat(s)" in headline
    assert "3 message(s) only on the phone" in headline
    assert "305 message(s) only in the archive" in headline


# ---------------------------------------------------------------------------
# Row formatting
# ---------------------------------------------------------------------------

def test_display_name_prefers_the_subject():
    assert gr.display_name(FakeGap(jid="1@g.us", name=" Team ")) == "Team"


def test_display_name_falls_back_to_the_jid_local_part():
    assert gr.display_name(FakeGap(jid="400000001@s.whatsapp.net")) == "400000001"


def test_display_name_keeps_a_jid_with_no_local_part():
    assert gr.display_name(FakeGap(jid="@g.us")) == "@g.us"


def test_display_name_handles_a_jid_without_a_server():
    assert gr.display_name(FakeGap(jid="bare-id")) == "bare-id"


def test_display_name_with_nothing_at_all():
    assert gr.display_name(FakeGap()) == "(unnamed chat)"
    assert gr.display_name(Bare()) == "(unnamed chat)"


@pytest.mark.parametrize(
    "phone, archive, expected",
    [
        (1, 1, gr.BOTH_WAYS),
        (4, 0, gr.ONLY_PHONE),
        (0, 7, gr.ONLY_ARCHIVE),
    ],
)
def test_gap_direction(phone, archive, expected):
    gap = FakeGap(only_on_phone=phone, only_in_archive=archive)
    assert gr.gap_direction(gap) == expected


def test_format_gap_row_is_display_ready():
    row = gr.format_gap_row(
        FakeGap(
            jid="100@g.us",
            name="quillwort grup",
            only_on_phone=0,
            only_in_archive=305,
            cause="key_id coverage differs",
        )
    )
    assert row["name"] == "quillwort grup"
    assert row["jid"] == "100@g.us"
    assert row["only_in_archive"] == 305
    assert row["total"] == 305
    assert row["direction"] == gr.ONLY_ARCHIVE
    assert row["cause"] == "key_id coverage differs"
    assert "305 only in archive" in row["detail"]


def test_format_gap_row_defaults_a_missing_cause_and_attributes():
    row = gr.format_gap_row(Bare())
    assert row["cause"] == "unknown"
    assert row["total"] == 0
    assert row["name"] == "(unnamed chat)"
    assert row["direction"] == gr.ONLY_ARCHIVE


def test_format_gap_row_normalises_none_counts():
    row = gr.format_gap_row(
        FakeGap(jid="1@g.us", only_on_phone=None, only_in_archive=None, cause="  ")
    )
    assert row["only_on_phone"] == 0
    assert row["cause"] == "unknown"


def test_format_gap_rows_puts_the_worst_gap_first():
    rows = gr.format_gap_rows(
        [
            FakeGap(jid="a@g.us", name="Small", only_on_phone=1),
            FakeGap(jid="b@g.us", name="Huge", only_in_archive=305),
            FakeGap(jid="c@g.us", name="Alpha", only_on_phone=1),
        ]
    )
    assert [row["name"] for row in rows] == ["Huge", "Alpha", "Small"]


def test_summarise_rows_adds_both_directions():
    rows = gr.format_gap_rows(
        [
            FakeGap(jid="a@g.us", only_on_phone=2),
            FakeGap(jid="b@g.us", only_in_archive=305),
        ]
    )
    summary = gr.summarise_rows(rows)
    assert (summary.chats, summary.only_on_phone, summary.only_in_archive) == (
        2,
        2,
        305,
    )


def test_summarise_rows_accumulates_across_several_chats_on_both_sides():
    """Pins ACCUMULATION, not just the single-row case.

    With one nonzero row per direction, `summary.only_on_phone += n` and
    `= n` give the same answer, so the mutation survived. Two nonzero rows
    on each side make assignment produce the last row's value instead of the
    total -- which is how a multi-chat summary would silently under-report.
    """
    rows = gr.format_gap_rows(
        [
            FakeGap(jid="a@g.us", only_on_phone=7, only_in_archive=1),
            FakeGap(jid="b@g.us", only_on_phone=11, only_in_archive=2),
            FakeGap(jid="c@g.us", only_on_phone=13, only_in_archive=4),
        ]
    )
    summary = gr.summarise_rows(rows)
    assert summary.chats == 3
    assert summary.only_on_phone == 7 + 11 + 13 == 31
    assert summary.only_in_archive == 1 + 2 + 4 == 7
    # Not the last row's value, and not the largest row's value.
    assert summary.only_on_phone not in (13, 11, 7)
    assert summary.only_in_archive not in (4, 2, 1)


def test_gap_report_text_includes_provenance_and_every_chat():
    report = GapReport(
        rows=gr.format_gap_rows(
            [FakeGap(jid="a@g.us", name="Team", only_in_archive=305, cause="differs")]
        ),
        summary=GapSummary(chats=1, only_in_archive=305),
        archive_path="A.db",
        phone_path="P.db",
    )
    report.summary = gr.summarise_rows(report.rows)
    text = gr.gap_report_text(report)
    assert "archive: A.db" in text
    assert "phone:   P.db" in text
    assert "Team" in text
    assert "305" in text


def test_gap_report_text_of_an_empty_report():
    text = gr.gap_report_text(GapReport(archive_path="A.db", phone_path="P.db"))
    assert "No gaps" in text
    assert text.count("\n") == 2


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def test_require_store_rejects_missing_paths(tmp_path):
    for candidate in (None, "", str(tmp_path / "absent.db")):
        with pytest.raises(ArchiveFormatError) as excinfo:
            gr._require_store(candidate, "archive")
        assert "archive" in str(excinfo.value)


def test_require_store_rejects_a_non_sqlite_file(tmp_path):
    path = tmp_path / "junk.db"
    path.write_bytes(b"not a database at all")
    with pytest.raises(StoreValidationError) as excinfo:
        gr._require_store(str(path), "phone store")
    assert "phone store" in str(excinfo.value)


def test_require_store_accepts_a_real_store(tmp_path):
    path = make_store(tmp_path / "msgstore.db")
    assert gr._require_store(path, "archive") == path


# ---------------------------------------------------------------------------
# collect_gaps / load_gap_report against the REAL reconciler
# ---------------------------------------------------------------------------

@pytest.fixture
def two_stores(tmp_path):
    """An archive and a phone store with a known, asymmetric gap.

    * ``quillwort grup`` (group): 3 messages in the archive, 1 on the phone
      -> 2 only in the archive (the shape of the real campaign gap).
    * ``direct`` (1-to-1): 1 message on the phone that the archive lacks.
    * ``shared`` : identical on both sides -> must not be reported at all.
    """
    archive = make_store(
        tmp_path / "Reconciled-store.db",
        chats=(
            (1, 1, "100@g.us", "quillwort grup"),
            (2, 2, "400000002@s.whatsapp.net", None),
            (3, 3, "400000003@s.whatsapp.net", None),
        ),
        messages=(
            (1, 1, "V1"),
            (2, 1, "V2"),
            (3, 1, "V3"),
            (4, 3, "S1"),
        ),
    )
    phone = make_store(
        tmp_path / "phone-msgstore.db",
        chats=(
            (1, 1, "100@g.us", "quillwort grup"),
            (2, 2, "400000002@s.whatsapp.net", None),
            (3, 3, "400000003@s.whatsapp.net", None),
        ),
        messages=(
            (1, 1, "V1"),
            (2, 2, "D1"),
            (3, 3, "S1"),
        ),
    )
    return archive, phone


def test_collect_gaps_reports_both_directions_and_skips_equal_chats(two_stores):
    archive, phone = two_stores
    gaps = gr.collect_gaps(archive, phone)
    by_jid = {gap.jid: gap for gap in gaps}
    assert set(by_jid) == {"100@g.us", "400000002@s.whatsapp.net"}
    assert by_jid["100@g.us"].only_in_archive == 2
    assert by_jid["100@g.us"].only_on_phone == 0
    assert by_jid["400000002@s.whatsapp.net"].only_on_phone == 1
    assert "400000003@s.whatsapp.net" not in by_jid


def test_collect_gaps_leaves_the_archive_byte_identical(two_stores):
    archive, phone = two_stores
    before = digest(archive)
    gr.collect_gaps(archive, phone, snapshot=True)
    assert digest(archive) == before, (
        "a snapshotted report must not write to the archive of record"
    )


def test_collect_gaps_cleans_up_its_snapshot(two_stores, monkeypatch):
    archive, phone = two_stores
    made = []
    real_make = gr.make_private_dir

    def spy():
        directory = real_make()
        made.append(directory)
        return directory

    monkeypatch.setattr(gr, "make_private_dir", spy)
    gr.collect_gaps(archive, phone, snapshot=True)
    assert made, "a snapshot directory should have been created"
    assert not os.path.exists(made[0]), "the snapshot directory must be removed"


def test_collect_gaps_without_a_snapshot_uses_the_archive_directly(two_stores):
    archive, phone = two_stores
    gaps = gr.collect_gaps(archive, phone, snapshot=False)
    assert {gap.jid for gap in gaps} == {
        "100@g.us",
        "400000002@s.whatsapp.net",
    }


def test_collect_gaps_validates_both_inputs(tmp_path, two_stores):
    archive, phone = two_stores
    with pytest.raises(ArchiveFormatError):
        gr.collect_gaps(str(tmp_path / "absent.db"), phone)
    with pytest.raises(ArchiveFormatError):
        gr.collect_gaps(archive, str(tmp_path / "absent.db"))


def test_collect_gaps_wraps_a_reconciler_failure(two_stores):
    archive, phone = two_stores
    closed = []

    class Broken:
        def __init__(self, target):
            self.target = target

        def gap_report(self, _phone):
            raise sqlite3.OperationalError("no such table: jid")

        def close(self):
            closed.append(self.target)

    with pytest.raises(GapReportError) as excinfo:
        gr.collect_gaps(archive, phone, reconciler_factory=Broken)
    assert "could not be produced" in str(excinfo.value)
    assert closed, "the reconciler must still be closed when gap_report fails"


def test_collect_gaps_wraps_a_constructor_failure(two_stores):
    archive, phone = two_stores

    def refuse(_target):
        raise sqlite3.DatabaseError("file is not a database")

    with pytest.raises(GapReportError):
        gr.collect_gaps(archive, phone, reconciler_factory=refuse)


def test_collect_gaps_passes_through_an_archive_error(two_stores):
    """An ``ArchiveError`` already carries a user-ready message: do not rewrap."""
    archive, phone = two_stores

    def refuse(_target):
        raise StoreValidationError("already user-ready")

    with pytest.raises(StoreValidationError) as excinfo:
        gr.collect_gaps(archive, phone, reconciler_factory=refuse)
    assert str(excinfo.value) == "already user-ready"


def test_load_gap_report_end_to_end(two_stores):
    archive, phone = two_stores
    report = gr.load_gap_report(archive, phone)
    assert report.archive_path == archive
    assert report.phone_path == phone
    assert report.snapshotted is True
    assert report.summary.chats == 2
    assert report.summary.only_in_archive == 2
    assert report.summary.only_on_phone == 1
    # Worst gap first, and it is the group chat.
    assert report.rows[0]["name"] == "quillwort grup"
    assert report.rows[0]["direction"] == gr.ONLY_ARCHIVE
    assert "quillwort grup" in gr.gap_report_text(report)


def test_load_gap_report_on_identical_stores_is_empty(tmp_path):
    chats = ((1, 1, "400000004@s.whatsapp.net", None),)
    messages = ((1, 1, "SAME"),)
    archive = make_store(tmp_path / "a.db", chats=chats, messages=messages)
    phone = make_store(tmp_path / "p.db", chats=chats, messages=messages)
    report = gr.load_gap_report(archive, phone, snapshot=False)
    assert report.rows == []
    assert report.summary.chats == 0
    assert "No gaps" in report.summary.headline()
