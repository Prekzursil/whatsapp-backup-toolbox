#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Utility.reconciler`` (multi-archive msgstore reconciliation).

Fixture note: the ask calls for "3 tiny in-memory SQLite DBs". The
``Reconciler`` API is path-based (it opens each source with its own read-only
connection, and SQLite ``:memory:`` databases are private to a single
connection), so the fixtures build the equivalent: three tiny file-backed
databases under pytest's ``tmp_path``. Everything else follows the ask:
overlapping messages, merge + zero-loss proof, orphan exclusion, dedup, chat
creation, gap reporting, and the edge cases (empty DBs, single-message chats,
NULL key_id, duplicate jids).

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_reconciler.py -v --tb=short
"""

import hashlib
import itertools
import sqlite3
import sys
from pathlib import Path

import pytest

from Utility.reconciler import ChatGap, IngestReport, Reconciler, ReconciliationReport


# ---------------------------------------------------------------------------
# Fixture schema: faithful subset of the real msgstore layout (jid / chat /
# message / message_media) — enough columns to exercise column-intersection
# copying and id remapping.
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE jid (
    _id INTEGER PRIMARY KEY,
    user TEXT,
    server TEXT,
    agent INTEGER,
    type INTEGER,
    raw_string TEXT,
    device INTEGER
);
CREATE TABLE chat (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER,
    hidden INTEGER,
    subject TEXT,
    created_timestamp INTEGER,
    display_message_row_id INTEGER,
    last_message_row_id INTEGER,
    archived INTEGER,
    sort_timestamp INTEGER
);
CREATE TABLE message (
    _id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    from_me INTEGER,
    key_id TEXT,
    sender_jid_row_id INTEGER,
    status INTEGER,
    broadcast INTEGER,
    recipient_count INTEGER,
    origin INTEGER,
    timestamp INTEGER,
    received_timestamp INTEGER,
    message_type INTEGER,
    text_data TEXT,
    starred INTEGER,
    sort_id INTEGER
);
CREATE TABLE message_media (
    message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    file_path TEXT,
    file_size INTEGER,
    mime_type TEXT,
    media_duration INTEGER,
    media_caption TEXT
);
"""


def make_db(path, jids=(), chats=(), messages=(), media=()):
    """Create a tiny fixture msgstore at ``path``.

    Args:
        path: File path for the new SQLite DB.
        jids: Tuples ``(jid_id, raw_string, user)``.
        chats: Tuples ``(chat_id, jid_id, subject, archived)``.
        messages: Tuples ``(msg_id, chat_id, key_id, from_me, ts, text,
            sender_jid_id, sort_id)``.
        media: Tuples ``(msg_id, chat_id, file_path, file_size)``.

    Returns:
        The ``path`` (str) of the created DB.
    """
    con = sqlite3.connect(str(path))
    con.executescript(SCHEMA)
    con.executemany(
        "INSERT INTO jid (_id, user, server, raw_string) VALUES (?,?,?,?)",
        [(i, u, "s.whatsapp.net" if raw.endswith("@s.whatsapp.net") else "g.us", raw)
         for i, raw, u in jids],
    )
    con.executemany(
        "INSERT INTO chat (_id, jid_row_id, subject, archived, sort_timestamp)"
        " VALUES (?,?,?,?,?)",
        [(cid, jid_id, subject, archived, 0) for cid, jid_id, subject, archived in chats],
    )
    con.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, from_me, timestamp,"
        " text_data, sender_jid_row_id, sort_id, status, message_type)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        [
            (mid, cid, key, fm, ts, text, sender, sort, 5 if not fm else 13, 1)
            for mid, cid, key, fm, ts, text, sender, sort in messages
        ],
    )
    con.executemany(
        "INSERT INTO message_media (message_row_id, chat_row_id, file_path,"
        " file_size, mime_type) VALUES (?,?,?,?,?)",
        [(mid, cid, fp, size, "image/jpeg") for mid, cid, fp, size in media],
    )
    con.commit()
    con.close()
    return str(path)


def exec_db(path, script):
    """Create a DB at ``path`` from a raw SQL ``script`` (schema + rows).

    Used for the deliberately *damaged* / partial-schema fixtures that
    ``make_db`` cannot express (missing tables, NULL ``raw_string``, dangling
    row pointers).

    Args:
        path: File path for the new SQLite DB.
        script: SQL executed with ``executescript``.

    Returns:
        The ``path`` (str) of the created DB.
    """
    con = sqlite3.connect(str(path))
    try:
        con.executescript(script)
        con.commit()
    finally:
        con.close()
    return str(path)


ALICE = "alice@s.whatsapp.net"
BOB = "bob@s.whatsapp.net"
CAROL = "carol@s.whatsapp.net"
GROUP = "1234-5678@g.us"

#: The join every identity claim in this module is made over.
_PAIR_SQL = (
    "SELECT j.raw_string, m.key_id FROM message m "
    "JOIN chat c ON c._id = m.chat_row_id "
    "JOIN jid j ON j._id = c.jid_row_id"
)


def target_pairs(db_path):
    """The ``(jid, key_id)`` set actually present in a store."""
    con = sqlite3.connect(str(db_path))
    try:
        return {(raw, key) for raw, key in con.execute(_PAIR_SQL)}
    finally:
        con.close()


def target_pair_rows(db_path):
    """``(jid, key_id)`` as a *list* (duplicates kept) — for row-level checks."""
    con = sqlite3.connect(str(db_path))
    try:
        return [(raw, key) for raw, key in con.execute(_PAIR_SQL)]
    finally:
        con.close()


def sorted_pairs(pairs):
    """Stable ordering for ``(jid, key_id)`` rows, NULL key_ids included."""
    return sorted(pairs, key=lambda p: (p[0] or "", p[1] is None, p[1] or ""))


def source_non_orphan_pairs(db_path):
    """Independent oracle: the ``(jid, key_id)`` set a merge must preserve.

    Recomputes the module's documented orphan rule *in Python* (a message is
    non-orphan iff its ``chat_row_id`` resolves to a chat whose jid row
    carries a truthy ``raw_string``) instead of reusing the reconciler's own
    SQL, so the assertion is a real cross-check rather than a tautology.

    Args:
        db_path: Source msgstore path.

    Returns:
        Set of ``(raw_string, key_id)`` tuples the target must end up with.
    """
    con = sqlite3.connect(str(db_path))
    try:
        tables = {
            r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not {"jid", "chat", "message"} <= tables:
            return set()
        jids = {r[0]: r[1] for r in con.execute("SELECT _id, raw_string FROM jid")}
        chats = {r[0]: r[1] for r in con.execute("SELECT _id, jid_row_id FROM chat")}
        pairs = set()
        for chat_rid, key in con.execute(
            "SELECT chat_row_id, key_id FROM message"
        ):
            raw = jids.get(chats.get(chat_rid))
            if raw:  # falsy raw_string == unresolvable jid == orphan
                pairs.add((raw, key))
        return pairs
    finally:
        con.close()


def assert_referentially_intact(db_path):
    """No merged row may dangle: every pointer must resolve inside the target.

    Catches id-remapping mistakes that line coverage cannot see — a message
    pointing at a chat that does not exist, a chat pointing at a missing jid,
    a ``sender_jid_row_id`` left in the *source's* id-space, or a media row
    whose ``message_row_id`` / ``chat_row_id`` were not remapped together.
    """
    con = sqlite3.connect(str(db_path))
    try:
        assert con.execute(
            "SELECT COUNT(*) FROM message m"
            " LEFT JOIN chat c ON c._id = m.chat_row_id WHERE c._id IS NULL"
        ).fetchone()[0] == 0, "message.chat_row_id dangles"
        assert con.execute(
            "SELECT COUNT(*) FROM chat c"
            " LEFT JOIN jid j ON j._id = c.jid_row_id WHERE j._id IS NULL"
        ).fetchone()[0] == 0, "chat.jid_row_id dangles"
        assert con.execute(
            "SELECT COUNT(*) FROM message m LEFT JOIN jid j"
            " ON j._id = m.sender_jid_row_id"
            " WHERE m.sender_jid_row_id IS NOT NULL AND j._id IS NULL"
        ).fetchone()[0] == 0, "message.sender_jid_row_id dangles"
        assert con.execute(
            "SELECT COUNT(*) FROM message_media mm LEFT JOIN message m"
            " ON m._id = mm.message_row_id WHERE m._id IS NULL"
        ).fetchone()[0] == 0, "message_media.message_row_id dangles"
        assert con.execute(
            "SELECT COUNT(*) FROM message_media mm JOIN message m"
            " ON m._id = mm.message_row_id"
            " WHERE mm.chat_row_id IS NOT m.chat_row_id"
        ).fetchone()[0] == 0, "message_media.chat_row_id disagrees with its message"
        # Chat -> message pointers are copied from a *source's* id-space, so
        # they must have been NULLed; a surviving value would point at an
        # unrelated message (or nothing) in the merged store.
        for col in (
            "display_message_row_id",
            "last_message_row_id",
        ):
            assert con.execute(
                "SELECT COUNT(*) FROM chat c LEFT JOIN message m"
                " ON m._id = c.%s"
                " WHERE c.%s IS NOT NULL AND m._id IS NULL" % (col, col)
            ).fetchone()[0] == 0, "chat.%s dangles" % col
    finally:
        con.close()


# ---------------------------------------------------------------------------
# The headline scenario: three overlapping archives, one canonical store.
# ---------------------------------------------------------------------------


def build_src_a(path):
    """Archive A: alice (2 msgs, one with a sender jid) + group chat (1 msg)."""
    return make_db(
        path,
        jids=[(1, ALICE, "alice"), (2, GROUP, "planners")],
        chats=[(1, 1, "Alice", 0), (2, 2, "Trip Planning", 0)],
        messages=[
            (1, 1, "K1", 0, 1000, "hello from alice", 1, 1),
            (2, 1, "K2", 1, 2000, "hi back", None, 2),
            (3, 2, "G1", 0, 3000, "group hello", 2, 3),
        ],
    )


def build_src_b(path):
    """Archive B: shares alice's K1 (duplicate), adds bob with media."""
    return make_db(
        path,
        jids=[(7, ALICE, "alice"), (8, BOB, "bob")],
        chats=[(11, 7, "Alice", 0), (12, 8, "Bob Contact", 1)],
        messages=[
            (21, 11, "K1", 0, 1000, "hello from alice", 7, 1),
            (22, 12, "K4", 0, 4000, "bob pic", 8, 2),
        ],
        media=[(22, 12, "/WhatsApp/Media/IMG_1.jpg", 12345)],
    )


def build_src_c(path):
    """Archive C: extra alice msg, a NULL-key msg, and one orphan message."""
    return make_db(
        path,
        jids=[(31, ALICE, "alice")],
        chats=[(41, 31, "Alice", 0)],
        messages=[
            (51, 41, "K5", 0, 5000, "later msg", 31, 1),
            (52, 41, None, 1, 5500, "no stanza id", None, 2),
            (53, 999, "ORPH", 0, 6000, "dangling chat_row_id", None, 3),
        ],
    )


@pytest.fixture()
def three_sources(tmp_path):
    """Return (path_a, path_b, path_c, fresh_target_path)."""
    return (
        build_src_a(tmp_path / "a-msgstore.db"),
        build_src_b(tmp_path / "b-msgstore.db"),
        build_src_c(tmp_path / "c-msgstore.db"),
        str(tmp_path / "canonical-msgstore.db"),
    )


class TestThreeWayMerge:
    def test_merge_counts_and_zero_loss(self, three_sources):
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        report = rec.reconcile([src_a, src_b, src_c])
        rec.close()

        assert isinstance(report, ReconciliationReport)
        # Per-source outcomes.
        by_label = {r.source_label: r for r in report.per_source_reports}
        a = by_label["a-msgstore.db"]
        assert (a.inserted, a.duplicates_skipped, a.orphans_excluded, a.chats_created) == (3, 0, 0, 2)
        b = by_label["b-msgstore.db"]
        assert (b.inserted, b.duplicates_skipped, b.orphans_excluded, b.chats_created) == (1, 1, 0, 1)
        assert b.media_copied == 1
        c = by_label["c-msgstore.db"]
        assert (c.inserted, c.duplicates_skipped, c.orphans_excluded, c.chats_created) == (2, 0, 1, 0)

        # Post-merge totals: alice K1/K2/K5/NULL, group G1, bob K4.
        assert report.total_messages == 6
        assert report.total_chats == 3

        # Zero-loss proof over every source's non-orphan messages.
        rec = Reconciler(target)
        assert rec.verify_zero_loss([src_a, src_b, src_c]) is True
        rec.close()

    def test_target_rows_have_expected_keys(self, three_sources):
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        rec.reconcile([src_a, src_b, src_c])
        rec.close()

        con = sqlite3.connect(target)
        keys = {
            (raw, key)
            for raw, key in con.execute(
                "SELECT j.raw_string, m.key_id FROM message m"
                " JOIN chat c ON c._id = m.chat_row_id"
                " JOIN jid j ON j._id = c.jid_row_id"
            )
        }
        con.close()
        assert (ALICE, "K1") in keys
        assert (ALICE, "K2") in keys
        assert (ALICE, "K5") in keys
        assert (GROUP, "G1") in keys
        assert (BOB, "K4") in keys
        # NULL-key message was inserted (cannot be deduplicated).
        assert (ALICE, None) in keys
        # Orphan never reached the target.
        assert all(key != "ORPH" for _, key in keys)

    def test_sender_jid_row_remapped(self, three_sources):
        src_a, _, _, target = three_sources
        rec = Reconciler(target)
        rec.ingest(src_a)
        rec.close()

        con = sqlite3.connect(target)
        tgt_alice_jid = con.execute(
            "SELECT _id FROM jid WHERE raw_string = ?", (ALICE,)
        ).fetchone()[0]
        sender = con.execute(
            "SELECT sender_jid_row_id FROM message WHERE key_id = 'K1'"
        ).fetchone()[0]
        con.close()
        # Remapped to the target's jid id-space (source used _id 1, but the
        # target jid may have a different _id; here they coincide, so also
        # check the mapping function directly below with a pre-seeded target).
        assert sender == tgt_alice_jid

    def test_chat_metadata_copied(self, three_sources):
        _, src_b, _, target = three_sources
        rec = Reconciler(target)
        rec.ingest(src_b)
        rec.close()

        con = sqlite3.connect(target)
        subject, archived, jid_row = con.execute(
            "SELECT subject, archived, jid_row_id FROM chat WHERE _id ="
            " (SELECT c._id FROM chat c JOIN jid j ON j._id = c.jid_row_id"
            "  WHERE j.raw_string = ?)", (BOB,)
        ).fetchone()
        user = con.execute(
            "SELECT user FROM jid WHERE _id = ?", (jid_row,)
        ).fetchone()[0]
        con.close()
        assert subject == "Bob Contact"
        assert archived == 1
        assert user == "bob"


class TestMediaCopy:
    def test_media_row_remapped_to_new_ids(self, three_sources):
        _, src_b, _, target = three_sources
        rec = Reconciler(target)
        rec.ingest(src_b)
        rec.close()

        con = sqlite3.connect(target)
        row = con.execute(
            "SELECT mm.message_row_id, mm.chat_row_id, mm.file_path, mm.file_size"
            " FROM message_media mm"
            " JOIN message m ON m._id = mm.message_row_id"
            " JOIN chat c ON c._id = m.chat_row_id"
            " JOIN jid j ON j._id = c.jid_row_id"
            " WHERE j.raw_string = ?", (BOB,)
        ).fetchone()
        con.close()
        assert row is not None
        msg_row_id, chat_row_id, file_path, file_size = row
        assert file_path == "/WhatsApp/Media/IMG_1.jpg"
        assert file_size == 12345
        # Remapped ids point at real target rows (source ids were 22 and 12).
        con = sqlite3.connect(target)
        assert con.execute(
            "SELECT key_id FROM message WHERE _id = ?", (msg_row_id,)
        ).fetchone()[0] == "K4"
        assert con.execute(
            "SELECT 1 FROM chat WHERE _id = ?", (chat_row_id,)
        ).fetchone() == (1,)
        con.close()


class TestOrphansAndDedup:
    def test_orphan_excluded_and_counted(self, three_sources):
        _, _, src_c, target = three_sources
        rec = Reconciler(target)
        report = rec.ingest(src_c)
        rec.close()
        assert isinstance(report, IngestReport)
        assert report.orphans_excluded == 1
        assert report.inserted == 2  # NULL-key message still inserted

        con = sqlite3.connect(target)
        orphan = con.execute(
            "SELECT COUNT(*) FROM message WHERE key_id = 'ORPH'"
        ).fetchone()[0]
        con.close()
        assert orphan == 0

    def test_dedup_is_idempotent(self, three_sources):
        src_a, _, _, target = three_sources
        rec = Reconciler(target)
        first = rec.ingest(src_a, "first")
        second = rec.ingest(src_a, "second")
        rec.close()
        assert first.inserted == 3
        assert second.inserted == 0
        assert second.duplicates_skipped == 3

    def test_null_key_id_never_deduplicated(self, tmp_path):
        src1 = make_db(
            tmp_path / "n1.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, None, 0, 100, "null key one", None, 1)],
        )
        src2 = make_db(
            tmp_path / "n2.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, None, 0, 200, "null key two", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        r1 = rec.ingest(src1)
        r2 = rec.ingest(src2)
        assert r1.inserted == 1 and r1.duplicates_skipped == 0
        assert r2.inserted == 1 and r2.duplicates_skipped == 0
        # NULL keys compare equal under SQL EXCEPT set semantics.
        assert rec.verify_zero_loss([src1, src2]) is True
        rec.close()

    def test_duplicate_jids_collapse_to_one_chat(self, tmp_path):
        # One source, two jid rows + two chat rows sharing the same raw_string.
        src = make_db(
            tmp_path / "dup.db",
            jids=[(1, ALICE, "alice"), (2, ALICE, "alice-again")],
            chats=[(1, 1, "Alice A", 0), (2, 2, "Alice B", 0)],
            messages=[
                (1, 1, "D1", 0, 10, "from chat 1", None, 1),
                (2, 2, "D2", 0, 20, "from chat 2", None, 2),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        # Both source chats land on the single canonical target chat.
        assert report.chats_created == 1
        con = sqlite3.connect(target)
        chat_count, msg_count = con.execute(
            "SELECT (SELECT COUNT(*) FROM chat c JOIN jid j ON j._id=c.jid_row_id"
            " WHERE j.raw_string=?), (SELECT COUNT(*) FROM message m"
            " JOIN chat c ON c._id=m.chat_row_id JOIN jid j ON j._id=c.jid_row_id"
            " WHERE j.raw_string=?)", (ALICE, ALICE)
        ).fetchone()
        con.close()
        assert chat_count == 1
        assert msg_count == 2


class TestGapReport:
    def test_gap_report_finds_both_directions(self, tmp_path):
        archive_src = make_db(
            tmp_path / "arch.db",
            jids=[(1, ALICE, "alice"), (2, GROUP, "planners")],
            chats=[(1, 1, "Alice", 0), (2, 2, "Trip", 0)],
            messages=[
                (1, 1, "K1", 0, 1000, "shared", None, 1),
                (2, 1, "K2", 0, 2000, "only in archive", None, 2),
                (3, 2, "G1", 0, 3000, "group archive-only", None, 3),
            ],
        )
        phone = make_db(
            tmp_path / "phone.db",
            jids=[(1, ALICE, "alice"), (3, CAROL, "carol")],
            chats=[(1, 1, "Alice", 0), (3, 3, "Carol", 0)],
            messages=[
                (1, 1, "K1", 0, 1000, "shared", None, 1),
                (2, 1, "K9", 0, 9000, "only on phone", None, 2),
                (3, 3, "KC", 0, 9500, "carol phone-only", None, 3),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(archive_src)
        gaps = rec.gap_report(phone)
        rec.close()

        assert all(isinstance(g, ChatGap) for g in gaps)
        by_jid = {g.jid: g for g in gaps}
        # alice: one message each way.
        alice = by_jid[ALICE]
        assert alice.only_on_phone == 1
        assert alice.only_in_archive == 1
        assert alice.cause == "key_id coverage differs"
        assert alice.name == "Alice"
        # group chat exists only in the archive.
        group = by_jid[GROUP]
        assert (group.only_on_phone, group.only_in_archive) == (0, 1)
        assert group.cause == "chat absent on phone"
        # carol exists only on the phone.
        carol = by_jid[CAROL]
        assert (carol.only_on_phone, carol.only_in_archive) == (1, 0)
        assert carol.cause == "chat absent in archive"
        # Sorted, and no gap entry for fully-shared chats (none here).

    def test_gap_report_empty_when_identical(self, tmp_path):
        src = make_db(
            tmp_path / "same.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 1000, "x", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        assert rec.gap_report(src) == []
        rec.close()


class TestEdgeCases:
    def test_target_bootstraps_missing_file(self, tmp_path):
        target = str(tmp_path / "new" / "canonical.db")  # missing parent dir too
        rec = Reconciler(target)
        rec.close()
        con = sqlite3.connect(target)
        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        con.close()
        assert {"jid", "chat", "message", "message_media"} <= tables

    def test_empty_source_schema(self, tmp_path):
        empty = str(tmp_path / "empty.db")
        con = sqlite3.connect(empty)
        con.executescript(SCHEMA)  # schema only, zero rows
        con.commit()
        con.close()
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(empty, "empty")
        assert (report.inserted, report.duplicates_skipped,
                report.orphans_excluded, report.chats_created) == (0, 0, 0, 0)
        assert rec.verify_zero_loss([empty]) is True
        rec.close()

    def test_totally_empty_file(self, tmp_path):
        blank = str(tmp_path / "blank.db")
        sqlite3.connect(blank).close()  # valid SQLite, no tables
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(blank, "blank")
        assert report.inserted == 0
        assert rec.verify_zero_loss([blank]) is True
        rec.close()

    def test_reconcile_no_sources(self, tmp_path):
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.reconcile([])
        rec.close()
        assert report.total_messages == 0
        assert report.total_chats == 0
        assert report.per_source_reports == []
        assert report.gaps == []

    def test_single_message_chat(self, tmp_path):
        src = make_db(
            tmp_path / "one.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Solo", 0)],
            messages=[(1, 1, "ONLY", 0, 42, "just one", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.reconcile([src])
        rec.close()
        assert report.total_messages == 1
        assert report.total_chats == 1
        assert report.per_source_reports[0].inserted == 1

    def test_sort_id_continues_from_target_max(self, tmp_path):
        # Pre-seed a target with max sort_id 41.
        target = str(tmp_path / "t.db")
        con = sqlite3.connect(target)
        con.executescript(SCHEMA)
        con.execute("INSERT INTO jid (_id, raw_string) VALUES (1, ?)", (ALICE,))
        con.execute("INSERT INTO chat (_id, jid_row_id) VALUES (1, 1)")
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, sort_id)"
            " VALUES (1, 1, 'SEED', 41)"
        )
        con.commit()
        con.close()

        src = make_db(
            tmp_path / "more.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "N1", 0, 100, "first new", None, 1),
                (2, 1, "N2", 0, 200, "second new", None, 2),
            ],
        )
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        sorts = [
            r[0]
            for r in con.execute(
                "SELECT sort_id FROM message WHERE key_id IN ('N1','N2')"
                " ORDER BY sort_id"
            )
        ]
        seed = con.execute(
            "SELECT sort_id FROM message WHERE key_id='SEED'"
        ).fetchone()[0]
        con.close()
        assert sorts == [42, 43]
        assert seed == 41

    def test_message_ids_are_fresh(self, tmp_path):
        src = make_db(
            tmp_path / "ids.db",
            jids=[(9, ALICE, "alice")],
            chats=[(9, 9, "Alice", 0)],
            messages=[(9, 9, "ID9", 0, 1, "x", None, 9)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        new_id, new_chat = con.execute(
            "SELECT _id, chat_row_id FROM message WHERE key_id='ID9'"
        ).fetchone()
        con.close()
        assert new_id == 1  # not the source's _id 9
        assert new_chat == 1

    def test_ingest_target_itself_raises(self, tmp_path):
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        with pytest.raises(ValueError):
            rec.ingest(target)
        rec.close()

    def test_ingest_missing_file_raises(self, tmp_path):
        rec = Reconciler(str(tmp_path / "t.db"))
        with pytest.raises(FileNotFoundError):
            rec.ingest(str(tmp_path / "nope.db"))
        rec.close()


class TestZeroLossProver:
    def test_prover_detects_missing_messages(self, three_sources):
        """The EXCEPT proof must fail when a source was never merged."""
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        rec.reconcile([src_a])  # src_b and src_c deliberately NOT merged
        assert rec.verify_zero_loss([src_a]) is True
        assert rec.verify_zero_loss([src_a, src_b]) is False
        assert rec.verify_zero_loss([src_a, src_b, src_c]) is False
        # After merging the remainder, the proof passes again.
        rec.ingest(src_b)
        rec.ingest(src_c)
        assert rec.verify_zero_loss([src_a, src_b, src_c]) is True
        rec.close()


class TestUnreadableSourceSchemas:
    """A store whose messages live in a schema the merge cannot read.

    Both shapes below are real: ``messages`` is the pre-2021 flat Android
    table and ``ZWAMESSAGE`` is iOS ``ChatStorage.sqlite``. Neither can be
    addressed by the ``message``/``chat``/``jid`` merge. The defect this
    class locks down is that they used to ingest as
    ``inserted=0, orphans_excluded=0`` with no exception — total loss that
    read as "nothing to do" — while ``verify_zero_loss`` still returned True.
    """

    LEGACY_ANDROID = """
    CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT,
        key_id TEXT, key_from_me INTEGER, data TEXT, timestamp INTEGER);
    CREATE TABLE chat_list (_id INTEGER PRIMARY KEY, key_remote_jid TEXT,
        subject TEXT);
    INSERT INTO messages (_id, key_remote_jid, key_id, key_from_me, data,
        timestamp) VALUES (1, 'alice@s.whatsapp.net', 'L1', 0, 'one', 10);
    INSERT INTO messages (_id, key_remote_jid, key_id, key_from_me, data,
        timestamp) VALUES (2, 'alice@s.whatsapp.net', 'L2', 1, 'two', 20);
    INSERT INTO messages (_id, key_remote_jid, key_id, key_from_me, data,
        timestamp) VALUES (3, '1234-5678@g.us', 'L3', 0, 'three', 30);
    """

    IOS_CHATSTORAGE = """
    CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT,
        ZPARTNERNAME TEXT);
    CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER,
        ZSTANZAID TEXT, ZTEXT TEXT, ZMESSAGEDATE REAL, ZISFROMME INTEGER);
    INSERT INTO ZWACHATSESSION (Z_PK, ZCONTACTJID, ZPARTNERNAME)
        VALUES (1, 'alice@s.whatsapp.net', 'Alice');
    INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZTEXT,
        ZMESSAGEDATE, ZISFROMME) VALUES (1, 1, 'S1', 'ios one', 0.0, 0);
    INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZTEXT,
        ZMESSAGEDATE, ZISFROMME) VALUES (2, 1, 'S2', 'ios two', 1.0, 1);
    """

    @pytest.mark.parametrize(
        "script,expected",
        [(LEGACY_ANDROID, 3), (IOS_CHATSTORAGE, 2)],
        ids=["legacy-android-messages", "ios-ZWAMESSAGE"],
    )
    def test_messages_are_counted_as_excluded_not_ignored(
        self, tmp_path, script, expected
    ):
        src = exec_db(tmp_path / "foreign.db", script)
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "foreign")
        rec.close()
        assert report.inserted == 0
        assert report.orphans_excluded == expected, (
            "every message of an unreadable store must be reported as "
            "excluded, otherwise total loss reads as 'nothing to do'"
        )
        assert target_pairs(target) == set()

    @pytest.mark.parametrize(
        "script", [LEGACY_ANDROID, IOS_CHATSTORAGE],
        ids=["legacy-android-messages", "ios-ZWAMESSAGE"],
    )
    def test_zero_loss_refuses_to_vouch_for_an_unreadable_source(
        self, tmp_path, script
    ):
        src = exec_db(tmp_path / "foreign.db", script)
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(src, "foreign")
        proof = rec.verify_zero_loss([src])
        rec.close()
        assert proof is False, (
            "a proof that cannot read a source must not report zero loss "
            "for it — that is the false-green the owner was burned by"
        )

    def test_both_foreign_shapes_in_one_file_are_summed(self, tmp_path):
        src = exec_db(
            tmp_path / "both.db", self.LEGACY_ANDROID + self.IOS_CHATSTORAGE
        )
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(src, "both")
        proof = rec.verify_zero_loss([src])
        rec.close()
        assert report.orphans_excluded == 5
        assert proof is False

    def test_an_empty_foreign_table_loses_nothing_and_still_proves(
        self, tmp_path
    ):
        """Schema-only foreign store: no rows, so no loss to refuse over."""
        src = exec_db(tmp_path / "empty-foreign.db", """
        CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT,
            key_id TEXT, data TEXT);
        """)
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(src, "empty-foreign")
        proof = rec.verify_zero_loss([src])
        rec.close()
        assert (report.inserted, report.orphans_excluded) == (0, 0)
        assert proof is True

    def test_a_canonical_source_keeping_a_legacy_table_is_not_double_counted(
        self, tmp_path
    ):
        """A migrated msgstore may still carry its old ``messages`` table."""
        src = exec_db(tmp_path / "migrated.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
            subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT, text_data TEXT, sort_id INTEGER);
        CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT,
            key_id TEXT, data TEXT);
        INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
        INSERT INTO message (_id, chat_row_id, key_id, text_data, sort_id)
            VALUES (1, 1, 'K1', 'migrated row', 1);
        INSERT INTO messages (_id, key_remote_jid, key_id, data)
            VALUES (1, 'alice@s.whatsapp.net', 'K1', 'pre-migration copy');
        """)
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "migrated")
        proof = rec.verify_zero_loss([src])
        rec.close()
        assert (report.inserted, report.orphans_excluded) == (1, 0)
        assert proof is True
        assert target_pairs(target) == {(ALICE, "K1")}


class TestOlderTargetStore:
    """A canonical target older than the reconciler must still be mergeable."""

    OLD_TARGET = """
    CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
    CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
        subject TEXT);
    CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
        key_id TEXT, text_data TEXT);
    CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY,
        chat_row_id INTEGER);
    INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
    INSERT INTO message (_id, chat_row_id, key_id, text_data)
        VALUES (1, 1, 'SEED', 'already here');
    """

    def test_merge_into_a_pre_sort_id_target_still_lands_every_message(
        self, tmp_path
    ):
        """No ``sort_id`` / ``sender_jid_row_id`` column: skip, do not abort.

        ``_ensure_schema`` uses ``CREATE TABLE IF NOT EXISTS``, so an older
        store is never migrated. Writing ``sort_id`` unconditionally used to
        abort the whole merge with a bare ``OperationalError: no such column:
        sort_id`` from inside the transaction.
        """
        target = exec_db(tmp_path / "old.db", self.OLD_TARGET)
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice"), (2, BOB, "bob")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "K1", 0, 10, "new one", 2, 1),
                (2, 1, "K2", 1, 20, "new two", None, 2),
            ],
        )
        rec = Reconciler(target)
        report = rec.ingest(src, "modern")
        proof = rec.verify_zero_loss([src])
        rec.close()

        assert report.inserted == 2
        assert proof is True
        assert target_pairs(target) == {
            (ALICE, "SEED"), (ALICE, "K1"), (ALICE, "K2"),
        }
        con = sqlite3.connect(target)
        cols = {r[1] for r in con.execute("PRAGMA table_info(message)")}
        texts = sorted(
            r[0] for r in con.execute(
                "SELECT text_data FROM message WHERE key_id IN ('K1','K2')"
            )
        )
        con.close()
        # The older schema is left as it was: no column was added behind the
        # owner's back, and the data that *can* be stored was stored.
        assert "sort_id" not in cols
        assert "sender_jid_row_id" not in cols
        assert texts == ["new one", "new two"]

    def test_pre_sort_id_target_merge_is_still_idempotent(self, tmp_path):
        target = exec_db(tmp_path / "old.db", self.OLD_TARGET)
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "new one", None, 1)],
        )
        rec = Reconciler(target)
        rec.ingest(src)
        second = rec.ingest(src)
        rec.close()
        assert second.inserted == 0
        assert second.duplicates_skipped == 1
        assert target_pairs(target) == {(ALICE, "SEED"), (ALICE, "K1")}

    def test_pre_sort_id_target_is_still_usable_for_gaps_and_verify(
        self, tmp_path
    ):
        """The read-only operations never needed ``sort_id`` in the first place."""
        target = exec_db(tmp_path / "old.db", self.OLD_TARGET)
        phone = make_db(
            tmp_path / "phone.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "SEED", 0, 10, "already here", None, 1),
                      (2, 1, "ONLY-PHONE", 0, 20, "newer", None, 2)],
        )
        rec = Reconciler(target)
        gaps = rec.gap_report(phone)
        rec.close()
        assert [(g.jid, g.only_on_phone, g.only_in_archive) for g in gaps] == [
            (ALICE, 1, 0)
        ]


class TestSourcesAreNeverWritten:
    """Sources are the archive of record: the merge may only read them."""

    def _src(self, tmp_path, name="s.db", keys=("K1", "K2")):
        return make_db(
            tmp_path / name,
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (i, 1, k, 0, 100 * i, "m%d" % i, None, i)
                for i, k in enumerate(keys, start=1)
            ],
        )

    def test_a_source_connection_rejects_writes(self, tmp_path):
        """The read-only URI must actually be read-only, not merely intended."""
        src = self._src(tmp_path)
        rec = Reconciler(str(tmp_path / "t.db"))
        conn = rec._open_source(src)
        try:
            with pytest.raises(sqlite3.OperationalError) as excinfo:
                conn.execute(
                    "INSERT INTO message (_id, chat_row_id, key_id)"
                    " VALUES (999, 1, 'INJECTED')"
                )
            assert "readonly" in str(excinfo.value).lower()
        finally:
            conn.close()
            rec.close()

    def test_source_bytes_are_unchanged_by_every_operation(self, tmp_path):
        src = self._src(tmp_path)
        phone = self._src(tmp_path, "phone.db", keys=("K1", "K9"))
        before = (
            hashlib.sha256(Path(src).read_bytes()).hexdigest(),
            hashlib.sha256(Path(phone).read_bytes()).hexdigest(),
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.gap_report(phone)
        assert rec.verify_zero_loss([src]) is True
        rec.close()
        after = (
            hashlib.sha256(Path(src).read_bytes()).hexdigest(),
            hashlib.sha256(Path(phone).read_bytes()).hexdigest(),
        )
        assert after == before, "ingest/gap_report/verify must not touch a source"
        # No stray journal/WAL sidecars left beside the sources either.
        strays = sorted(
            p.name for p in tmp_path.iterdir()
            if p.name.startswith(("s.db-", "phone.db-"))
        )
        assert strays == []


class TestModuleHygiene:
    def test_no_kivy_import(self):
        import Utility.reconciler as mod

        assert "kivy" not in sys.modules
        # stdlib-only imports
        assert mod.sqlite3 is sqlite3


# ===========================================================================
# Hostile SQL identifiers.
#
# Table and column names cannot be bound as parameters, so this module has to
# interpolate them into statement text -- and every name it interpolates comes
# from `PRAGMA table_info` on an UNTRUSTED source msgstore.db, which is free
# to name a column anything at all. bandit flags those sites (B608) purely on
# the string-formatting shape and cannot see the quoting, so these tests are
# the actual evidence that the mitigation works. Remove `_q`/`_q_list` and
# they go red; that is what makes the per-site `# nosec B608` honest.
# ===========================================================================

# A column name that terminates the identifier, injects a second statement,
# and comments out the rest -- in both the double-quote and bracket dialects.
_HOSTILE_COL = 'x"); DROP TABLE message; --'


def _schema_with_hostile_column(table: str) -> str:
    """Canonical SCHEMA with ``_HOSTILE_COL`` appended to one table."""
    quoted = '"' + _HOSTILE_COL.replace('"', '""') + '"'
    marker = "CREATE TABLE %s (\n" % table
    assert marker in SCHEMA
    # Append the column by rewriting that table's closing paren.
    lines = SCHEMA.split(marker, 1)
    rest = lines[1]
    end = rest.index("\n);")
    return lines[0] + marker + rest[:end] + ",\n    " + quoted + " TEXT" + rest[end:]


class TestHostileSqlIdentifiers:
    """A source column named like SQL must stay a NAME, never syntax."""

    @pytest.mark.parametrize("table", ["jid", "chat", "message", "message_media"])
    def test_a_column_named_like_sql_injection_is_merged_as_data(
        self, table, tmp_path
    ):
        schema = _schema_with_hostile_column(table)
        target = exec_db(tmp_path / "tgt.db", schema)
        source = exec_db(tmp_path / "src.db", schema)

        # Populate the source through quoted DDL/DML of our own so the value
        # genuinely travels through the column with the hostile name.
        con = sqlite3.connect(source)
        qcol = '"' + _HOSTILE_COL.replace('"', '""') + '"'
        con.execute("INSERT INTO jid (_id, raw_string) VALUES (1, 'a@s.whatsapp.net')")
        con.execute("INSERT INTO chat (_id, jid_row_id) VALUES (1, 1)")
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, text_data) "
            "VALUES (1, 1, 'K1', 'hello')"
        )
        con.execute(
            "INSERT INTO message_media (message_row_id, chat_row_id, file_path) "
            "VALUES (1, 1, '/m.jpg')"
        )
        con.execute("UPDATE %s SET %s = 'payload'" % (table, qcol))
        con.commit()
        con.close()

        rec = Reconciler(target)
        try:
            report = rec.ingest(source)
        finally:
            rec.close()

        assert report.inserted == 1

        con = sqlite3.connect(target)
        try:
            # 1) The injected statement did NOT execute: every table survives.
            names = {
                r[0]
                for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            assert {"jid", "chat", "message", "message_media"} <= names
            # 2) The row really landed.
            assert con.execute("SELECT COUNT(*) FROM message").fetchone()[0] == 1
            # 3) The hostile name was treated as a column and its value copied.
            assert con.execute(
                "SELECT %s FROM %s" % (qcol, table)
            ).fetchone()[0] == "payload"
        finally:
            con.close()

    def test_quoting_helper_doubles_internal_quotes(self):
        assert Reconciler._q("plain") == '"plain"'
        assert Reconciler._q('a"b') == '"a""b"'
        assert Reconciler._q_list(["a", 'b"c']) == '"a", "b""c"'


# ===========================================================================
# Source-side keying validation.
#
# The target side has been validated at construction for a while; the SOURCE
# side was not, and the asymmetry leaked a raw sqlite error to the CLI. The
# two public read paths deliberately disagree on what to do about it, and
# that disagreement is the point -- see _validate_source_keying's docstring.
# ===========================================================================

# A msgstore-shaped store whose jid table carries no raw_string, so no chat
# in it has an identity. `ingest` already handled this correctly (every row
# becomes an orphan); verify/gaps did not.
_NO_RAW_STRING = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, key_id TEXT,
    sender_jid_row_id INTEGER, text_data TEXT, sort_id INTEGER);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER);
INSERT INTO jid (_id, user, server) VALUES (1, 'a', 's.whatsapp.net');
INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'C');
INSERT INTO message (_id, chat_row_id, key_id, text_data)
    VALUES (1, 1, 'K1', 'hi');
"""


class TestSourceWithoutRawString:
    def test_ingest_counts_every_row_as_an_orphan(self, tmp_path):
        """Baseline: ingest was already correct, and must stay correct."""
        src = exec_db(tmp_path / "noraw.db", _NO_RAW_STRING)
        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            report = rec.ingest(src)
        finally:
            rec.close()
        assert (report.inserted, report.orphans_excluded) == (0, 1)

    def test_gap_report_names_the_missing_column_instead_of_leaking_sqlite(
        self, tmp_path
    ):
        """Was: ``OperationalError: no such column: j.raw_string``.

        A gap report *reports what the phone holds*, so treating an
        unreadable phone as an empty one would print "chat absent on phone"
        for every chat in the archive -- a confidently wrong answer.
        """
        phone = exec_db(tmp_path / "noraw.db", _NO_RAW_STRING)
        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            with pytest.raises(ValueError) as excinfo:
                rec.gap_report(phone)
        finally:
            rec.close()
        msg = str(excinfo.value)
        assert "raw_string" in msg
        assert "cannot be diffed" in msg
        # Specifically NOT the raw sqlite error it used to be.
        assert "no such column" not in msg

    def test_verify_zero_loss_is_true_because_nothing_was_lost(self, tmp_path):
        """Deliberately NOT a failure: ingest reported the exclusion.

        This is the opposite call from the foreign-message-table case (where
        rows vanish uncounted and the proof must fail). Here every row is
        accounted for as ``orphans_excluded``, so the honest answer is True.
        """
        src = exec_db(tmp_path / "noraw.db", _NO_RAW_STRING)
        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            report = rec.ingest(src)
            assert report.inserted + report.orphans_excluded == 1
            assert rec.verify_zero_loss([src]) is True
        finally:
            rec.close()

    def test_keyability_helper_distinguishes_the_three_shapes(self, tmp_path):
        no_jid = exec_db(
            tmp_path / "nojid.db",
            "CREATE TABLE chat (_id INTEGER PRIMARY KEY);",
        )
        no_raw = exec_db(tmp_path / "noraw2.db", _NO_RAW_STRING)
        good = make_db(tmp_path / "good.db", jids=[(1, ALICE, "alice")])
        for path, expected in ((no_jid, False), (no_raw, False), (good, True)):
            con = sqlite3.connect(path)
            try:
                assert Reconciler._jid_is_keyable(con) is expected, path
            finally:
                con.close()


class TestEmptyRawStringIsNotAGap:
    """An unresolvable chat must not be reported as an un-closable gap.

    ``_jid_key_sets`` skips a chat whose ``jid.raw_string`` is NULL *or
    empty*, because those are exactly the orphans ``ingest`` excludes --
    reporting them would mean reporting a difference no merge can ever close.
    Measured: weakening that guard to ``if raw is None`` leaves the rest of
    the suite green while gap_report starts emitting a phantom
    ``('', 1, 0, 'chat absent on phone')`` row.
    """

    _EMPTY_RAW = """
    CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
    CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
        subject TEXT);
    CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
        key_id TEXT, sender_jid_row_id INTEGER, text_data TEXT,
        sort_id INTEGER);
    CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY,
        chat_row_id INTEGER);
    INSERT INTO jid (_id, raw_string) VALUES (1, '');
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Nameless');
    INSERT INTO message (_id, chat_row_id, key_id, text_data)
        VALUES (1, 1, 'K-EMPTY', 'orphan');
    """

    def test_empty_raw_string_chat_on_the_phone_yields_no_gap(self, tmp_path):
        phone = exec_db(tmp_path / "phone_empty_raw.db", self._EMPTY_RAW)
        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            gaps = rec.gap_report(phone)
        finally:
            rec.close()
        assert gaps == []
        assert [g.jid for g in gaps] == []

    def test_empty_raw_string_chat_in_the_archive_yields_no_gap(self, tmp_path):
        """Same guard, exercised through the target side of the diff."""
        target = exec_db(tmp_path / "arch_empty_raw.db", self._EMPTY_RAW)
        phone = make_db(tmp_path / "phone.db")
        rec = Reconciler(target)
        try:
            gaps = rec.gap_report(phone)
        finally:
            rec.close()
        assert gaps == []


# ===========================================================================
# Damaged / partial-schema sources.
#
# Every builder below returns a source that is broken in one specific way.
# The battery below then asserts the single invariant that matters: whatever
# ingest() decides to exclude, verify_zero_loss() must agree is excludable —
# otherwise the product's "nothing silently disappears" proof fires on a
# merge that was correct by its own documented contract.
# ===========================================================================

_DMG_HEAD = """
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT,
    raw_string TEXT, device INTEGER);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT,
    archived INTEGER, sort_timestamp INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
    from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER,
    timestamp INTEGER, text_data TEXT, sort_id INTEGER);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER, file_path TEXT, file_size INTEGER);
INSERT INTO jid (_id, user, raw_string) VALUES (1, 'alice', 'alice@s.whatsapp.net');
INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (1, 1, 'K1', 1);
"""


def dmg_null_raw_chat(p):
    """A chat whose jid row has a NULL raw_string (unaddressable)."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO jid (_id, raw_string) VALUES (2, NULL);
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'No jid string');
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 2, 'K2', 2);
    """)


def dmg_empty_raw_chat(p):
    """A chat whose jid row has an empty-string raw_string."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO jid (_id, raw_string) VALUES (2, '');
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'Blank jid string');
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 2, 'K2', 2);
    """)


def dmg_dangling_chat_pointer(p):
    """A message whose chat_row_id points at a chat that does not exist."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 999, 'K2', 2);
    """)


def dmg_null_chat_pointer(p):
    """A message whose chat_row_id is NULL."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, NULL, 'K2', 2);
    """)


def dmg_dangling_chat_jid(p):
    """A chat whose jid_row_id points at a jid row that does not exist."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 777, 'Lost jid');
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 2, 'K2', 2);
    """)


def dmg_null_chat_jid(p):
    """A chat whose jid_row_id is NULL."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, NULL, 'No jid at all');
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 2, 'K2', 2);
    """)


def dmg_no_chat_or_jid_table(p):
    """Only a ``message`` table: nothing can be addressed."""
    return exec_db(p, """
    CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
        key_id TEXT, sort_id INTEGER);
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (1, 1, 'K1', 1);
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (2, 1, 'K2', 2);
    """)


def dmg_no_jid_table(p):
    """``chat`` + ``message`` but no ``jid`` table."""
    return exec_db(p, """
    CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
    CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
        key_id TEXT, sort_id INTEGER);
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
    INSERT INTO message (_id, chat_row_id, key_id, sort_id) VALUES (1, 1, 'K1', 1);
    """)


def dmg_no_media_table(p):
    """A legitimate older archive with no ``message_media`` table."""
    return exec_db(p, """
    CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, raw_string TEXT);
    CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
    CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
        key_id TEXT, text_data TEXT, sort_id INTEGER);
    INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
    INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
    INSERT INTO message (_id, chat_row_id, key_id, text_data, sort_id)
        VALUES (1, 1, 'K1', 'no media table here', 1);
    """)


def dmg_dangling_sender(p):
    """A deliverable message whose sender_jid_row_id points nowhere."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO message (_id, chat_row_id, key_id, sender_jid_row_id, sort_id)
        VALUES (2, 1, 'K2', 4242, 2);
    """)


def dmg_null_raw_sender(p):
    """A deliverable message whose sender jid row has a NULL raw_string."""
    return exec_db(p, _DMG_HEAD + """
    INSERT INTO jid (_id, raw_string) VALUES (3, NULL);
    INSERT INTO message (_id, chat_row_id, key_id, sender_jid_row_id, sort_id)
        VALUES (2, 1, 'K2', 3, 2);
    """)


_DAMAGED_BUILDERS = [
    dmg_null_raw_chat,
    dmg_empty_raw_chat,
    dmg_dangling_chat_pointer,
    dmg_null_chat_pointer,
    dmg_dangling_chat_jid,
    dmg_null_chat_jid,
    dmg_no_chat_or_jid_table,
    dmg_no_jid_table,
    dmg_no_media_table,
    dmg_dangling_sender,
    dmg_null_raw_sender,
]


class TestDamagedSourceInvariants:
    """ingest()'s orphan rule and verify_zero_loss()'s proof must agree."""

    @pytest.mark.parametrize(
        "builder", _DAMAGED_BUILDERS, ids=[f.__name__ for f in _DAMAGED_BUILDERS]
    )
    def test_orphan_rule_and_zero_loss_proof_agree(self, tmp_path, builder):
        src = builder(tmp_path / "damaged.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src)
        proof = rec.verify_zero_loss([src])
        rec.close()

        expected = source_non_orphan_pairs(src)
        assert proof is True, (
            "zero-loss proof failed on a merge that excluded only what the "
            "documented orphan rule excludes (%s)" % builder.__name__
        )
        # Exactly the non-orphan pairs landed: nothing lost, nothing invented.
        assert target_pairs(target) == expected
        assert report.inserted == len(expected)
        assert_referentially_intact(target)

    @pytest.mark.parametrize(
        "builder", _DAMAGED_BUILDERS, ids=[f.__name__ for f in _DAMAGED_BUILDERS]
    )
    def test_damaged_source_is_still_idempotent(self, tmp_path, builder):
        src = builder(tmp_path / "damaged.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        before = target_pair_rows(target)
        second = rec.ingest(src)
        rec.close()
        assert second.inserted == 0
        assert sorted(target_pair_rows(target)) == sorted(before)

    def test_unaddressable_chats_are_counted_not_dropped_silently(self, tmp_path):
        """The excluded messages must still be *reported* to the caller."""
        for builder, orphans in (
            (dmg_null_raw_chat, 1),
            (dmg_empty_raw_chat, 1),
            (dmg_dangling_chat_pointer, 1),
            (dmg_null_chat_pointer, 1),
            (dmg_dangling_chat_jid, 1),
            (dmg_null_chat_jid, 1),
            (dmg_no_chat_or_jid_table, 2),
            (dmg_no_jid_table, 1),
        ):
            d = tmp_path / builder.__name__
            d.mkdir()
            src = builder(d / "s.db")
            rec = Reconciler(str(d / "t.db"))
            report = rec.ingest(src)
            rec.close()
            assert report.orphans_excluded == orphans, builder.__name__

    def test_unaddressable_chat_is_not_created_in_target(self, tmp_path):
        src = dmg_null_raw_chat(tmp_path / "s.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        assert report.chats_created == 1  # only the addressable one
        con = sqlite3.connect(target)
        subjects = {r[0] for r in con.execute("SELECT subject FROM chat")}
        con.close()
        assert subjects == {"Alice"}

    def test_dangling_sender_becomes_null_not_a_foreign_id(self, tmp_path):
        src = dmg_dangling_sender(tmp_path / "s.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        sender = con.execute(
            "SELECT sender_jid_row_id FROM message WHERE key_id = 'K2'"
        ).fetchone()[0]
        con.close()
        assert sender is None, "a source-local jid id must never leak through"

    def test_null_raw_sender_becomes_null(self, tmp_path):
        src = dmg_null_raw_sender(tmp_path / "s.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        sender, jid_rows = con.execute(
            "SELECT (SELECT sender_jid_row_id FROM message WHERE key_id='K2'),"
            " (SELECT COUNT(*) FROM jid)"
        ).fetchone()
        con.close()
        assert sender is None
        # No junk jid row was created for the unusable sender.
        assert jid_rows == 1

    def test_source_without_media_table_ingests_cleanly(self, tmp_path):
        src = dmg_no_media_table(tmp_path / "s.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        assert (report.inserted, report.media_copied) == (1, 0)
        con = sqlite3.connect(target)
        text = con.execute(
            "SELECT text_data FROM message WHERE key_id='K1'"
        ).fetchone()[0]
        con.close()
        assert text == "no media table here"

    def test_zero_loss_skips_sources_with_no_chat_or_jid_table(self, tmp_path):
        """Both legs of the "every message is an orphan" short-circuit."""
        no_both = dmg_no_chat_or_jid_table(tmp_path / "a.db")
        no_jid = dmg_no_jid_table(tmp_path / "b.db")
        rec = Reconciler(str(tmp_path / "t.db"))
        # Never merged, yet provable: there is nothing addressable to prove.
        assert rec.verify_zero_loss([no_both]) is True
        assert rec.verify_zero_loss([no_jid]) is True
        assert rec.verify_zero_loss([no_both, no_jid]) is True
        rec.close()


class TestZeroLossProofRegressions:
    """Regression lock for the false-negative fixed in this module.

    Before the fix, ingest() correctly excluded a chat whose jid carried a
    NULL (or empty) ``raw_string`` as an orphan, while verify_zero_loss()
    still demanded that message in the target — so ``wv verify`` printed
    "FAIL: some non-orphan source messages are missing" for a correct merge.
    """

    @pytest.mark.parametrize("raw_sql", ["NULL", "''"], ids=["null", "empty"])
    def test_unresolvable_jid_does_not_fail_the_proof(self, tmp_path, raw_sql):
        src = exec_db(tmp_path / "s.db", _DMG_HEAD + """
        INSERT INTO jid (_id, raw_string) VALUES (2, %s);
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'Unresolvable');
        INSERT INTO message (_id, chat_row_id, key_id, sort_id)
            VALUES (2, 2, 'K2', 2);
        """ % raw_sql)
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        assert (report.inserted, report.orphans_excluded) == (1, 1)

        rec = Reconciler(target)
        assert rec.verify_zero_loss([src]) is True
        rec.close()

    def test_proof_still_fails_for_a_genuinely_missing_message(self, tmp_path):
        """The filter must not have blunted the proof: real loss still fails."""
        full = make_db(
            tmp_path / "full.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "K1", 0, 10, "kept", None, 1),
                (2, 1, "K2", 0, 20, "dropped on purpose", None, 2),
            ],
        )
        partial = make_db(
            tmp_path / "partial.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "kept", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(partial)
        assert rec.verify_zero_loss([partial]) is True
        assert rec.verify_zero_loss([full]) is False
        rec.close()

    def test_proof_fails_when_only_the_jid_differs(self, tmp_path):
        """Identity is the (jid, key_id) pair, not key_id alone."""
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, BOB, "bob")],
            chats=[(1, 1, "Bob", 0)],
            messages=[(1, 1, "SAME", 0, 10, "bob's copy", None, 1)],
        )
        other = make_db(
            tmp_path / "o.db",
            jids=[(1, CAROL, "carol")],
            chats=[(1, 1, "Carol", 0)],
            messages=[(1, 1, "SAME", 0, 10, "carol's copy", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        assert rec.verify_zero_loss([src]) is True
        assert rec.verify_zero_loss([other]) is False
        rec.close()


class TestMergeAlgebra:
    """Property-style proofs over the merge, stronger than line coverage."""

    def test_union_of_sources_equals_target_exactly(self, three_sources):
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        rec.reconcile([src_a, src_b, src_c])
        rec.close()
        expected = (
            source_non_orphan_pairs(src_a)
            | source_non_orphan_pairs(src_b)
            | source_non_orphan_pairs(src_c)
        )
        assert target_pairs(target) == expected
        assert_referentially_intact(target)

    def test_merge_order_does_not_change_the_identity_set(self, tmp_path):
        """Every permutation of the sources converges on one (jid, key_id) set."""
        srcs = [
            build_src_a(tmp_path / "a.db"),
            build_src_b(tmp_path / "b.db"),
            build_src_c(tmp_path / "c.db"),
        ]
        results = []
        for n, order in enumerate(itertools.permutations(srcs)):
            target = str(tmp_path / ("perm%d.db" % n))
            rec = Reconciler(target)
            rec.reconcile(list(order))
            rec.close()
            results.append(target_pairs(target))
            assert_referentially_intact(target)
        assert len(results) == 6
        assert all(r == results[0] for r in results), (
            "merging the same sources in a different order produced a "
            "different (jid, key_id) set"
        )

    def test_merge_order_does_not_change_message_or_chat_totals(self, tmp_path):
        srcs = [
            build_src_a(tmp_path / "a.db"),
            build_src_b(tmp_path / "b.db"),
            build_src_c(tmp_path / "c.db"),
        ]
        totals = set()
        for n, order in enumerate(itertools.permutations(srcs)):
            target = str(tmp_path / ("tot%d.db" % n))
            rec = Reconciler(target)
            report = rec.reconcile(list(order))
            rec.close()
            totals.add((report.total_messages, report.total_chats))
        assert totals == {(6, 3)}

    def test_reingesting_every_source_is_idempotent(self, three_sources):
        """Re-ingesting adds no new identity pair and no new chat or media.

        Archive C holds one NULL-``key_id`` message, which by documented
        design cannot be deduplicated and is therefore re-inserted — the one
        exception, asserted exactly rather than glossed over.
        """
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        rec.reconcile([src_a, src_b, src_c])
        before_pairs = target_pairs(target)
        before_rows = sorted_pairs(target_pair_rows(target))
        reports = [rec.ingest(p) for p in (src_a, src_b, src_c)]
        rec.close()

        assert [r.inserted for r in reports] == [0, 0, 1]
        # C: K5 is a duplicate, its NULL-key row re-inserts, ORPH stays orphan.
        assert [r.duplicates_skipped for r in reports] == [3, 2, 1]
        assert [r.orphans_excluded for r in reports] == [0, 0, 1]
        assert [r.chats_created for r in reports] == [0, 0, 0]
        assert [r.media_copied for r in reports] == [0, 0, 0]
        # The identity set — what the zero-loss proof is stated over — is
        # unchanged, and the only extra row is the NULL-key one.
        assert target_pairs(target) == before_pairs
        after_rows = sorted_pairs(target_pair_rows(target))
        assert len(after_rows) == len(before_rows) + 1
        assert after_rows.count((ALICE, None)) == 2
        assert [p for p in after_rows if p[1] is not None] == [
            p for p in before_rows if p[1] is not None
        ]

    def test_identity_pairs_are_unique_in_the_target(self, three_sources):
        src_a, src_b, src_c, target = three_sources
        rec = Reconciler(target)
        rec.reconcile([src_a, src_b, src_c, src_a, src_b])
        rec.close()
        rows = [p for p in target_pair_rows(target) if p[1] is not None]
        assert len(rows) == len(set(rows)), "a (jid, key_id) pair was duplicated"

    def test_null_key_rows_are_the_documented_exception(self, tmp_path):
        """Pins the one deliberate break in row-level idempotence.

        A NULL ``key_id`` carries no stanza id, so two such rows cannot be
        compared for identity. The module inserts them unconditionally: for an
        archive-of-record a duplicated row is recoverable, a wrongly collapsed
        one is permanent loss. The *set* of (jid, key_id) pairs is still
        idempotent, which is what the zero-loss proof is stated over.
        """
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "K1", 0, 10, "has a key", None, 1),
                (2, 1, None, 0, 20, "no stanza id", None, 2),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.ingest(src)
        rec.close()
        rows = target_pair_rows(target)
        assert rows.count((ALICE, "K1")) == 1, "keyed rows must not duplicate"
        assert rows.count((ALICE, None)) == 2, "NULL-key rows are re-inserted"
        # The identity *set* is unchanged, so the proof still holds.
        assert target_pairs(target) == {(ALICE, "K1"), (ALICE, None)}
        rec = Reconciler(target)
        assert rec.verify_zero_loss([src]) is True
        rec.close()

    def test_first_source_wins_on_a_conflicting_payload(self, tmp_path):
        """Documented conflict rule: the earlier ingest's row is kept."""
        first = make_db(
            tmp_path / "first.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "original text", None, 1)],
        )
        second = make_db(
            tmp_path / "second.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "DIFFERENT text", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(first)
        report = rec.ingest(second)
        rec.close()
        assert (report.inserted, report.duplicates_skipped) == (0, 1)
        con = sqlite3.connect(target)
        texts = [r[0] for r in con.execute("SELECT text_data FROM message")]
        con.close()
        assert texts == ["original text"]

    def test_existing_jid_row_is_reused_for_a_new_chat(self, tmp_path):
        """A target jid with no chat yet must not get a second jid row."""
        target = str(tmp_path / "t.db")
        con = sqlite3.connect(target)
        con.executescript(SCHEMA)
        con.execute(
            "INSERT INTO jid (_id, user, raw_string) VALUES (5, 'alice', ?)",
            (ALICE,),
        )
        con.commit()
        con.close()
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "x", 1, 1)],
        )
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        assert report.chats_created == 1
        con = sqlite3.connect(target)
        jid_ids = [r[0] for r in con.execute(
            "SELECT _id FROM jid WHERE raw_string = ?", (ALICE,)
        )]
        chat_jid = con.execute(
            "SELECT jid_row_id FROM chat"
        ).fetchone()[0]
        con.close()
        assert jid_ids == [5], "the pre-existing jid row must be reused"
        assert chat_jid == 5
        assert_referentially_intact(target)

    def test_target_duplicate_jid_rows_collapse_to_the_oldest(self, tmp_path):
        """A target already holding two jid rows for one identity.

        Real msgstores accumulate duplicate ``jid`` rows for the same
        ``raw_string``. The merge must pick one *deterministically* — the
        lowest ``_id``, i.e. the oldest row, which is the one any pre-existing
        chat is most likely to reference — or the same inputs would attach
        messages to a different identity row from run to run.
        """
        target = str(tmp_path / "t.db")
        con = sqlite3.connect(target)
        con.executescript(SCHEMA)
        # Two jid rows, same raw_string, no chat for it yet.
        con.execute(
            "INSERT INTO jid (_id, user, raw_string) VALUES (3, 'alice', ?)",
            (ALICE,),
        )
        con.execute(
            "INSERT INTO jid (_id, user, raw_string) VALUES (7, 'alice', ?)",
            (ALICE,),
        )
        con.commit()
        con.close()

        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "hi", 1, 1)],
        )
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()

        con = sqlite3.connect(target)
        chat_jid, sender = con.execute(
            "SELECT (SELECT jid_row_id FROM chat),"
            " (SELECT sender_jid_row_id FROM message WHERE key_id='K1')"
        ).fetchone()
        jid_count = con.execute(
            "SELECT COUNT(*) FROM jid WHERE raw_string = ?", (ALICE,)
        ).fetchone()[0]
        con.close()
        assert report.chats_created == 1
        assert jid_count == 2, "no third jid row may be minted"
        assert chat_jid == 3, "the new chat must attach to the oldest jid row"
        assert sender == 3, "the sender must resolve to the same jid row"
        assert_referentially_intact(target)

    def test_target_duplicate_chat_rows_collapse_to_the_oldest(self, tmp_path):
        """Two target chats for one identity: merged messages pick the oldest."""
        target = str(tmp_path / "t.db")
        con = sqlite3.connect(target)
        con.executescript(SCHEMA)
        con.execute(
            "INSERT INTO jid (_id, user, raw_string) VALUES (1, 'alice', ?)",
            (ALICE,),
        )
        con.execute(
            "INSERT INTO jid (_id, user, raw_string) VALUES (2, 'alice', ?)",
            (ALICE,),
        )
        con.execute("INSERT INTO chat (_id, jid_row_id, subject)"
                    " VALUES (4, 1, 'Alice old')")
        con.execute("INSERT INTO chat (_id, jid_row_id, subject)"
                    " VALUES (9, 2, 'Alice newer')")
        con.commit()
        con.close()

        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "hi", None, 1)],
        )
        rec = Reconciler(target)
        report = rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        chat_row, chat_total = con.execute(
            "SELECT (SELECT chat_row_id FROM message WHERE key_id='K1'),"
            " (SELECT COUNT(*) FROM chat)"
        ).fetchone()
        con.close()
        assert report.chats_created == 0, "no duplicate chat may be created"
        assert chat_total == 2
        assert chat_row == 4, "the message must land in the oldest chat row"

    def test_group_member_without_a_chat_gets_a_correct_jid_row(self, tmp_path):
        """A sender that owns no chat still needs a faithful jid row.

        Group messages are authored by members who have no 1:1 chat in the
        archive. The merge must mint a jid row for them carrying the real
        ``raw_string`` (identity) plus the copied metadata — a row keyed on
        the wrong value would silently reattribute the message.
        """
        src = make_db(
            tmp_path / "group.db",
            jids=[(1, GROUP, "planners"), (2, CAROL, "carol")],
            chats=[(1, 1, "Trip Planning", 0)],  # no chat for carol
            messages=[(1, 1, "G1", 0, 100, "carol in the group", 2, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        sender_jid = con.execute(
            "SELECT sender_jid_row_id FROM message WHERE key_id = 'G1'"
        ).fetchone()[0]
        raw, user, server = con.execute(
            "SELECT raw_string, user, server FROM jid WHERE _id = ?", (sender_jid,)
        ).fetchone()
        chat_count = con.execute("SELECT COUNT(*) FROM chat").fetchone()[0]
        con.close()
        assert raw == CAROL, "the minted jid row must carry the real raw_string"
        assert (user, server) == ("carol", "s.whatsapp.net")
        assert chat_count == 1, "a sender must not get a chat of its own"
        assert_referentially_intact(target)

    def test_source_local_message_pointers_are_nulled_on_the_chat(self, tmp_path):
        """``chat.*_row_id`` message pointers must not survive the merge.

        They address the *source's* message id-space; copied verbatim into a
        target where ids are reassigned they would point at an unrelated
        message, which the viewer would then render as the chat's last line.
        """
        src = str(tmp_path / "pointers.db")
        con = sqlite3.connect(src)
        con.executescript(SCHEMA)
        con.execute(
            "INSERT INTO jid (_id, user, server, raw_string)"
            " VALUES (1, 'alice', 's.whatsapp.net', ?)", (ALICE,)
        )
        con.execute(
            "INSERT INTO chat (_id, jid_row_id, subject, created_timestamp,"
            " display_message_row_id, last_message_row_id, sort_timestamp)"
            " VALUES (1, 1, 'Alice', 7, 77, 77, 99)"
        )
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, timestamp,"
            " text_data, sort_id) VALUES (77, 1, 'P1', 10, 'pointed at', 1)"
        )
        con.commit()
        con.close()

        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        display, last, created, sort_ts = con.execute(
            "SELECT display_message_row_id, last_message_row_id,"
            " created_timestamp, sort_timestamp FROM chat"
        ).fetchone()
        new_msg_id = con.execute(
            "SELECT _id FROM message WHERE key_id = 'P1'"
        ).fetchone()[0]
        con.close()
        assert new_msg_id != 77, "the message id must have been reassigned"
        assert display is None
        assert last is None
        # Non-pointer metadata is still copied.
        assert (created, sort_ts) == (7, 99)
        assert_referentially_intact(target)

    def test_media_is_not_recopied_for_a_deduplicated_message(self, tmp_path):
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, BOB, "bob")],
            chats=[(1, 1, "Bob", 0)],
            messages=[(1, 1, "M1", 0, 10, "pic", None, 1)],
            media=[(1, 1, "/WhatsApp/Media/IMG_9.jpg", 999)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        first = rec.ingest(src)
        second = rec.ingest(src)
        rec.close()
        assert (first.media_copied, second.media_copied) == (1, 0)
        con = sqlite3.connect(target)
        rows = con.execute("SELECT COUNT(*) FROM message_media").fetchone()[0]
        con.close()
        assert rows == 1
        assert_referentially_intact(target)


class TestIngestAtomicity:
    """A failed ingest must leave the canonical store exactly as it was."""

    TRIGGER_TARGET = SCHEMA + """
    CREATE TRIGGER abort_on_boom BEFORE INSERT ON message
    WHEN NEW.key_id = 'BOOM'
    BEGIN
        SELECT RAISE(ABORT, 'synthetic mid-ingest failure');
    END;
    """

    def _boom_source(self, tmp_path):
        return make_db(
            tmp_path / "boom.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "K1", 0, 100, "inserted before the failure", 1, 1),
                (2, 1, "BOOM", 0, 200, "trips the target's trigger", 1, 2),
                (3, 1, "K3", 0, 300, "never reached", 1, 3),
            ],
        )

    def test_mid_ingest_failure_rolls_back_rows_already_written(self, tmp_path):
        target = exec_db(tmp_path / "t.db", self.TRIGGER_TARGET)
        src = self._boom_source(tmp_path)
        rec = Reconciler(target)
        with pytest.raises(sqlite3.IntegrityError):
            rec.ingest(src)
        con = sqlite3.connect(target)
        counts = con.execute(
            "SELECT (SELECT COUNT(*) FROM message), (SELECT COUNT(*) FROM chat),"
            " (SELECT COUNT(*) FROM jid)"
        ).fetchone()
        con.close()
        rec.close()
        assert counts == (0, 0, 0), (
            "the message inserted before the failure, and the chat/jid rows "
            "created for it, must all be rolled back"
        )

    def test_reconciler_is_reusable_after_a_failed_ingest(self, tmp_path):
        target = exec_db(tmp_path / "t.db", self.TRIGGER_TARGET)
        bad = self._boom_source(tmp_path)
        good = make_db(
            tmp_path / "good.db",
            jids=[(1, CAROL, "carol")],
            chats=[(1, 1, "Carol", 0)],
            messages=[(1, 1, "C1", 0, 10, "clean", None, 1)],
        )
        rec = Reconciler(target)
        with pytest.raises(sqlite3.IntegrityError):
            rec.ingest(bad)
        report = rec.ingest(good)
        assert rec.verify_zero_loss([good]) is True
        rec.close()
        assert report.inserted == 1
        assert target_pairs(target) == {(CAROL, "C1")}

    def test_corrupt_source_raises_and_leaves_the_target_untouched(self, tmp_path):
        corrupt = tmp_path / "corrupt.db"
        corrupt.write_bytes(b"NOT-A-SQLITE-FILE" * 32)
        src_ok = make_db(
            tmp_path / "ok.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "already merged", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src_ok)
        before = sorted(target_pair_rows(target))
        with pytest.raises(sqlite3.DatabaseError):
            rec.ingest(str(corrupt))
        rec.close()
        assert sorted(target_pair_rows(target)) == before

    def test_reconcile_stops_at_the_failing_source(self, tmp_path):
        """reconcile() is per-source atomic, not all-or-nothing: document it."""
        good = make_db(
            tmp_path / "good.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "merged", None, 1)],
        )
        corrupt = tmp_path / "corrupt.db"
        corrupt.write_bytes(b"NOT-A-SQLITE-FILE" * 32)
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        with pytest.raises(sqlite3.DatabaseError):
            rec.reconcile([good, str(corrupt)])
        rec.close()
        # The source ingested before the failure keeps its own commit.
        assert target_pairs(target) == {(ALICE, "K1")}


class TestTargetSchemaValidation:
    """A foreign target must be rejected up front, not halfway through."""

    FOREIGN = """
    CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT);
    CREATE TABLE chat (_id INTEGER PRIMARY KEY, subject TEXT);
    CREATE TABLE message (_id INTEGER PRIMARY KEY, body TEXT);
    """

    def test_foreign_schema_raises_a_named_error(self, tmp_path):
        target = exec_db(tmp_path / "foreign.db", self.FOREIGN)
        with pytest.raises(ValueError) as excinfo:
            Reconciler(target)
        msg = str(excinfo.value)
        assert "not a usable msgstore" in msg
        assert "jid(raw_string)" in msg
        assert "chat(jid_row_id)" in msg
        assert "message(chat_row_id, key_id)" in msg

    def test_rejected_target_leaves_no_open_handle(self, tmp_path):
        target = exec_db(tmp_path / "foreign.db", self.FOREIGN)
        with pytest.raises(ValueError):
            Reconciler(target)
        # On Windows an un-closed sqlite connection blocks unlink(); this
        # therefore proves the constructor released the handle before raising.
        Path(target).unlink()
        assert not Path(target).exists()

    def test_partially_foreign_schema_names_only_what_is_missing(self, tmp_path):
        target = exec_db(tmp_path / "half.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER);
        """)
        with pytest.raises(ValueError) as excinfo:
            Reconciler(target)
        msg = str(excinfo.value)
        assert "message(key_id)" in msg
        assert "jid(" not in msg
        assert "chat(" not in msg

    def test_a_real_msgstore_schema_is_accepted(self, tmp_path):
        """Negative control for the validator: it must not be over-strict.

        The three sibling tests above all prove the validator REJECTS; none
        of them can catch an inverted or over-broad condition, which would
        reject every real store. This one pins the accept side, and asserts
        the object is genuinely usable afterwards rather than merely that
        ``__init__`` did not raise.
        """
        target = exec_db(tmp_path / "real.db", SCHEMA)
        rec = Reconciler(target)
        try:
            # Accepted *and* functional: the public read paths work on it.
            assert rec.gap_report(make_db(tmp_path / "phone.db")) == []
            assert rec.verify_zero_loss([]) is True
            assert rec.target_path == target
        finally:
            rec.close()

    def test_bootstrapped_target_gets_the_merge_indexes(self, tmp_path):
        target = str(tmp_path / "fresh" / "canonical.db")
        rec = Reconciler(target)
        rec.close()
        con = sqlite3.connect(target)
        indexes = {
            r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        con.close()
        assert {
            "idx_jid_raw_string",
            "idx_chat_jid_row_id",
            "idx_message_chat_row_id",
            "idx_message_key_id",
        } <= indexes

    def test_reopening_an_existing_target_is_a_no_op(self, tmp_path):
        src = make_db(
            tmp_path / "s.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "x", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src)
        rec.close()
        before = target_pair_rows(target)
        for _ in range(3):
            Reconciler(target).close()
        assert target_pair_rows(target) == before


class TestGapReportEdges:
    """The gap report is the product's "what is still missing" surface."""

    def _archive_with(self, tmp_path, keys):
        return make_db(
            tmp_path / "arch-src.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (i, 1, k, 0, 100 * i, "m%d" % i, None, i)
                for i, k in enumerate(keys, start=1)
            ],
        )

    def test_phone_without_message_tables_reports_archive_only_chats(
        self, tmp_path
    ):
        """A phone DB with no chat/jid/message tables must not crash."""
        phone = exec_db(tmp_path / "phone.db", """
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT);
        """)
        archive = self._archive_with(tmp_path, ["K1", "K2"])
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        assert len(gaps) == 1
        assert gaps[0].jid == ALICE
        assert (gaps[0].only_on_phone, gaps[0].only_in_archive) == (0, 2)
        assert gaps[0].cause == "chat absent on phone"
        assert gaps[0].name == "Alice"

    @pytest.mark.parametrize(
        "missing", ["message", "chat", "jid"]
    )
    def test_phone_missing_any_join_table_yields_no_phone_keys(
        self, tmp_path, missing
    ):
        """Each leg of the message/chat/jid guard in the key-set builder."""
        script = {
            "message": """
                CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
                CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
                    subject TEXT);
                INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
                INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
            """,
            "chat": """
                CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
                CREATE TABLE message (_id INTEGER PRIMARY KEY,
                    chat_row_id INTEGER, key_id TEXT);
                INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
                INSERT INTO message (_id, chat_row_id, key_id) VALUES (1, 1, 'K9');
            """,
            "jid": """
                CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
                    subject TEXT);
                CREATE TABLE message (_id INTEGER PRIMARY KEY,
                    chat_row_id INTEGER, key_id TEXT);
                INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
                INSERT INTO message (_id, chat_row_id, key_id) VALUES (1, 1, 'K9');
            """,
        }[missing]
        phone = exec_db(tmp_path / "phone.db", script)
        archive = self._archive_with(tmp_path, ["K1"])
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        # No phone-side keys are readable, so only the archive side shows up.
        assert [(g.jid, g.only_on_phone, g.only_in_archive) for g in gaps] == [
            (ALICE, 0, 1)
        ]

    def test_chats_with_an_unresolvable_jid_are_not_reported_as_gaps(
        self, tmp_path
    ):
        """A NULL-raw chat can never be merged, so it is not an actionable gap."""
        # Phone: alice holds K1 (shared) + K9 (a real, closable gap), plus a
        # whole chat behind a NULL raw_string holding PHONE-ONLY.
        phone = exec_db(tmp_path / "phone.db", _DMG_HEAD + """
        INSERT INTO message (_id, chat_row_id, key_id, sort_id)
            VALUES (3, 1, 'K9', 3);
        INSERT INTO jid (_id, raw_string) VALUES (2, NULL);
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'Nameless');
        INSERT INTO message (_id, chat_row_id, key_id, sort_id)
            VALUES (2, 2, 'PHONE-ONLY', 2);
        """)
        archive = self._archive_with(tmp_path, ["K1"])
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        # Only the closable gap is reported; the unresolvable chat is not.
        assert [g.jid for g in gaps] == [ALICE]
        assert (gaps[0].only_on_phone, gaps[0].only_in_archive) == (1, 0)
        assert gaps[0].cause == "key_id coverage differs"

    def test_present_but_empty_phone_chat_is_not_called_absent(self, tmp_path):
        """Regression: cause is classified from chat rows, not message rows."""
        phone = exec_db(tmp_path / "phone.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
            subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT);
        INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice');
        """)
        archive = self._archive_with(tmp_path, ["K1"])
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        assert len(gaps) == 1
        assert gaps[0].cause == "key_id coverage differs", (
            "the phone *has* this chat (it is merely empty), so reporting it "
            "as absent would send the owner looking for the wrong thing"
        )
        assert (gaps[0].only_on_phone, gaps[0].only_in_archive) == (0, 1)

    def test_archive_chat_row_missing_is_reported_as_absent_in_archive(
        self, tmp_path
    ):
        phone = make_db(
            tmp_path / "phone.db",
            jids=[(1, CAROL, "carol")],
            chats=[(1, 1, "Carol", 0)],
            messages=[(1, 1, "KC", 0, 10, "phone only", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)  # empty archive: no chat rows at all
        gaps = rec.gap_report(phone)
        rec.close()
        assert len(gaps) == 1
        assert gaps[0].cause == "chat absent in archive"
        assert gaps[0].name == "Carol"

    def test_unnamed_chats_resolve_to_an_empty_name(self, tmp_path):
        phone = exec_db(tmp_path / "phone.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
            subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT);
        INSERT INTO jid (_id, raw_string) VALUES (1, 'carol@s.whatsapp.net');
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, NULL);
        INSERT INTO message (_id, chat_row_id, key_id) VALUES (1, 1, 'KC');
        """)
        rec = Reconciler(str(tmp_path / "t.db"))
        gaps = rec.gap_report(phone)
        rec.close()
        assert len(gaps) == 1
        assert gaps[0].jid == CAROL
        assert gaps[0].name == ""
        assert gaps[0].cause == "chat absent in archive"

    def test_duplicate_chat_rows_keep_the_first_usable_name(self, tmp_path):
        """First non-empty subject wins; an unnamed first row does not stick."""
        phone = exec_db(tmp_path / "phone.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
            subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT);
        INSERT INTO jid (_id, raw_string) VALUES (1, 'carol@s.whatsapp.net');
        INSERT INTO jid (_id, raw_string) VALUES (2, 'carol@s.whatsapp.net');
        INSERT INTO jid (_id, raw_string) VALUES (3, 'bob@s.whatsapp.net');
        INSERT INTO jid (_id, raw_string) VALUES (4, 'bob@s.whatsapp.net');
        -- carol: unnamed row first, named row second => upgrade to 'Carol C'
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, NULL);
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'Carol C');
        -- bob: named row first, differently-named second => first wins
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (3, 3, 'Bob First');
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (4, 4, 'Bob Second');
        INSERT INTO message (_id, chat_row_id, key_id) VALUES (1, 1, 'KC');
        INSERT INTO message (_id, chat_row_id, key_id) VALUES (2, 3, 'KB');
        """)
        rec = Reconciler(str(tmp_path / "t.db"))
        gaps = rec.gap_report(phone)
        rec.close()
        names = {g.jid: g.name for g in gaps}
        assert names[CAROL] == "Carol C"
        assert names[BOB] == "Bob First"

    def test_archive_name_is_used_when_the_phone_has_none(self, tmp_path):
        archive = make_db(
            tmp_path / "arch.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice From Archive", 0)],
            messages=[(1, 1, "K1", 0, 10, "x", None, 1)],
        )
        phone = exec_db(tmp_path / "phone.db", """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER,
            subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            key_id TEXT);
        INSERT INTO jid (_id, raw_string) VALUES (1, 'alice@s.whatsapp.net');
        INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, NULL);
        INSERT INTO message (_id, chat_row_id, key_id) VALUES (1, 1, 'PHONE1');
        """)
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        assert gaps[0].name == "Alice From Archive"

    def test_gap_report_on_an_unreadable_phone_db_raises(self, tmp_path):
        corrupt = tmp_path / "corrupt.db"
        corrupt.write_bytes(b"NOT-A-SQLITE-FILE" * 32)
        rec = Reconciler(str(tmp_path / "t.db"))
        with pytest.raises(sqlite3.DatabaseError):
            rec.gap_report(str(corrupt))
        rec.close()

    def test_reconcile_populates_gaps_when_a_phone_is_given(self, tmp_path):
        archive = self._archive_with(tmp_path, ["K1", "K2"])
        phone = make_db(
            tmp_path / "phone.db",
            jids=[(1, ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "K1", 0, 10, "shared", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.reconcile([archive], phone_path=phone)
        rec.close()
        assert report.total_messages == 2
        assert [(g.jid, g.only_in_archive) for g in report.gaps] == [(ALICE, 1)]
