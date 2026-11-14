#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for the reconciler's restorability layer: pre-flight + repair.

``tests/test_reconciler.py`` proves the *merge* loses nothing. This module
proves the merged payload is something WhatsApp's own importer will actually
accept, which is a different claim and was the one the campaign never made.

Every number asserted here is traceable to a measurement of the campaign's
app-written ``msgstore-v5-native-base.db`` (726 MB, 615,235 message rows) and
of WhatsApp 2.26.42.74's own importer; the fixtures reproduce the *shapes*,
not the owner's data. No real jid, key_id, phone number or key value appears
anywhere in this file -- every identifier is a visibly synthetic placeholder.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_reconciler_repair.py -v --tb=short
"""

import os
import sqlite3

import pytest

from Utility.reconciler import (
    SEV_BLOCKER,
    SEV_DEFECT,
    SEV_NOT_CHECKED,
    JidDedupReport,
    PreflightFinding,
    PreflightReport,
    Reconciler,
    RepairOptions,
    RepairReport,
)
import Utility.reconciler as reconciler_module
from Utility import removal_manifest
from Utility.removal_manifest import read_manifest

ALICE = "alice@s.whatsapp.net"
BOB = "bob@s.whatsapp.net"
CAROL = "carol@s.whatsapp.net"
GROUP = "1234-5678@g.us"
STATUS_ARTIFACT = "9999@lid.status"


# ---------------------------------------------------------------------------
# Fixture schema
#
# A faithful *shape* subset of the app-written msgstore, chosen so each trap
# the real schema sets is present:
#   * ``chat.jid_row_id INTEGER UNIQUE`` -- verified in the real file
#     (sqlite_autoindex_chat_1); the trap a naive de-dup trips.
#   * five more jid-pointer columns beyond message/chat, so a fix that only
#     touches those two is detectable.
#   * jid-shaped columns that are NOT row pointers
#     (``away_messages.jid`` TEXT, ``group_participants.jid`` /
#     ``.gjid`` TEXT, ``..._csv``) so a discovery rule that is too greedy
#     is detectable.
#   * ``message_details.author_device_jid`` declared **INTEGER**, which is
#     what the real v5 declares (396,795 populated, 396,795 resolving to
#     ``jid._id``). An earlier version of this fixture declared it TEXT and
#     asserted it was correctly EXCLUDED -- encoding a measured-false
#     belief, and hiding a real pointer column from the de-duplication.
#   * ``lid_display_name.lid_row_id INTEGER PRIMARY KEY``, the real shape of
#     a jid pointer that no ``PRAGMA index_list`` reports (a rowid alias has
#     no index), so single-column-PK collision detection is exercised.
#   * ``jid.agent`` and ``jid.type``, so the five columns of the app's
#     SECOND unique jid index (``jid_key_new_index``) are all present and
#     that blocker check RUNS rather than reporting NOT-CHECKED.
#   * AUTOINCREMENT, so ``sqlite_sequence`` exists and table discovery has
#     an internal table to exclude.
# ---------------------------------------------------------------------------

REPAIR_SCHEMA = """
CREATE TABLE jid (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT,
    server TEXT,
    agent INTEGER,
    type INTEGER,
    raw_string TEXT,
    device INTEGER
);
CREATE TABLE chat (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER UNIQUE,
    account_jid_row_id INTEGER,
    subject TEXT,
    last_message_sort_id INTEGER,
    sort_timestamp INTEGER
);
CREATE TABLE message (
    _id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    from_me INTEGER,
    key_id TEXT,
    sender_jid_row_id INTEGER,
    status INTEGER,
    timestamp INTEGER,
    received_timestamp INTEGER,
    receipt_server_timestamp INTEGER,
    message_type INTEGER,
    text_data TEXT,
    sort_id INTEGER
);
CREATE TABLE message_media (
    message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    file_path TEXT,
    mime_type TEXT,
    width INTEGER,
    height INTEGER,
    is_offloaded INTEGER
);
CREATE TABLE receipt_user (
    _id INTEGER PRIMARY KEY,
    message_row_id INTEGER,
    receipt_user_jid_row_id INTEGER
);
CREATE TABLE message_quoted (
    message_row_id INTEGER PRIMARY KEY,
    sender_jid_row_id INTEGER
);
CREATE TABLE jid_map (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER
);
CREATE TABLE message_details (
    message_row_id INTEGER PRIMARY KEY,
    author_device_jid INTEGER
);
CREATE TABLE lid_display_name (
    lid_row_id INTEGER PRIMARY KEY,
    display_name TEXT
);
CREATE TABLE away_messages (
    jid TEXT
);
CREATE TABLE group_participants (
    _id INTEGER PRIMARY KEY,
    gjid TEXT,
    jid TEXT
);
CREATE TABLE message_ephemeral_setting (
    message_row_id INTEGER PRIMARY KEY,
    user_jid_row_id_csv TEXT
);
"""

#: Every jid-pointer column REPAIR_SCHEMA carries, as discovery must find it.
#: ``message_details.author_device_jid`` and ``lid_display_name.lid_row_id``
#: are here because the real v5 declares both as INTEGER jid pointers --
#: between them and ``jid_map.lid_row_id`` the real file holds 424,444
#: populated pointers an earlier name-shape-only rule did not see.
EXPECTED_REFERRERS = [
    ("chat", "account_jid_row_id"),
    ("chat", "jid_row_id"),
    ("jid_map", "jid_row_id"),
    ("lid_display_name", "lid_row_id"),
    ("message", "sender_jid_row_id"),
    ("message_details", "author_device_jid"),
    ("message_quoted", "sender_jid_row_id"),
    ("receipt_user", "receipt_user_jid_row_id"),
]


def build(path, script, rows=()):
    """Create a DB at ``path`` from ``script`` plus ``(sql, params)`` rows.

    Args:
        path: File path for the new SQLite DB.
        script: Schema SQL run with ``executescript``.
        rows: ``(sql, params)`` pairs executed in order.

    Returns:
        ``str(path)``.
    """
    con = sqlite3.connect(str(path))
    try:
        con.executescript(script)
        for sql, params in rows:
            con.execute(sql, params)
        con.commit()
    finally:
        con.close()
    return str(path)


def jid_row(jid_id, raw, server="s.whatsapp.net", user="u"):
    """An ``INSERT`` pair for one jid row."""
    return (
        "INSERT INTO jid (_id, user, server, raw_string) VALUES (?,?,?,?)",
        (jid_id, user, server, raw),
    )


def chat_row(chat_id, jid_id, subject="", account_jid=None):
    """An ``INSERT`` pair for one chat row."""
    return (
        "INSERT INTO chat (_id, jid_row_id, account_jid_row_id, subject) "
        "VALUES (?,?,?,?)",
        (chat_id, jid_id, account_jid, subject),
    )


def msg_row(
    msg_id,
    chat_id,
    key_id,
    sender_jid=None,
    from_me=0,
    status=0,
    message_type=0,
    sort_id=None,
    receipt_server_timestamp=-1,
    timestamp=1000,
    received_timestamp=1000,
):
    """An ``INSERT`` pair for one message row (native-shaped by default)."""
    return (
        "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
        "sender_jid_row_id, status, timestamp, received_timestamp, "
        "receipt_server_timestamp, message_type, text_data, sort_id) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            msg_id,
            chat_id,
            from_me,
            key_id,
            sender_jid,
            status,
            timestamp,
            received_timestamp,
            receipt_server_timestamp,
            message_type,
            "text-%s" % msg_id,
            msg_id if sort_id is None else sort_id,
        ),
    )


def media_row(msg_id, chat_id, width=10, height=10, is_offloaded=0):
    """An ``INSERT`` pair for one message_media row."""
    return (
        "INSERT INTO message_media (message_row_id, chat_row_id, file_path, "
        "mime_type, width, height, is_offloaded) VALUES (?,?,?,?,?,?,?)",
        (
            msg_id,
            chat_id,
            "/m/%s.jpg" % msg_id,
            "image/jpeg",
            width,
            height,
            is_offloaded,
        ),
    )


def query(path, sql, params=()):
    """Run ``sql`` against ``path`` and return all rows."""
    con = sqlite3.connect(str(path))
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def duplicate_raw_strings(path):
    """``[(raw_string, n), ...]`` for every raw_string present more than once.

    The independent oracle for the de-duplication: recomputed straight from
    the file, never from the reconciler's own report.
    """
    return query(
        path,
        "SELECT raw_string, COUNT(*) FROM jid WHERE raw_string IS NOT NULL "
        "GROUP BY raw_string HAVING COUNT(*) > 1 ORDER BY raw_string",
    )


def referrers_to_missing_jids(path, columns, ignore=(0, -1)):
    """``{"table.column": n}`` for pointers aimed at a nonexistent jid row.

    ``ignore`` holds the values a WhatsApp-written store uses to mean "no
    jid" (measured: 0 and -1 are the ONLY non-resolving values in the
    app-written v5 file, ~160,000 of them), so they are not dangles. What
    this function must report as zero after a de-duplication is a pointer at
    a row the de-duplication DELETED.
    """
    con = sqlite3.connect(str(path))
    try:
        out = {}
        marks = ", ".join("?" * len(ignore))
        for table, col in columns:
            n = con.execute(
                'SELECT COUNT(*) FROM "%s" WHERE "%s" IS NOT NULL '
                'AND "%s" NOT IN (%s) '
                'AND "%s" NOT IN (SELECT _id FROM jid)' % (table, col, col, marks, col),
                ignore,
            ).fetchone()[0]
            if n:
                out["%s.%s" % (table, col)] = n
        return out
    finally:
        con.close()


def pair_multiset(path):
    """``sorted`` list of ``(raw_string, key_id)`` message rows, dupes kept."""
    return sorted(
        query(
            path,
            "SELECT j.raw_string, m.key_id FROM message m "
            "JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id",
        ),
        key=lambda p: (p[0] or "", p[1] is None, p[1] or ""),
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


#: A store carrying the duplicate-raw_string defect at the measured shape:
#: two jid rows per raw_string, the chat on one member and the senders split
#: across both, plus five other referrer columns pointing into the group.
#: Group 1 (ALICE): jid 1 canonical, jid 11 surplus.
#: Group 2 (GROUP): jid 2 canonical, jid 12 surplus.
DUP_ROWS = (
    jid_row(1, ALICE),
    jid_row(2, GROUP, server="g.us"),
    jid_row(3, BOB),
    jid_row(11, ALICE),
    jid_row(12, GROUP, server="g.us"),
    chat_row(100, 1, "Alice", account_jid=11),
    chat_row(200, 12, "Group", account_jid=1),
    chat_row(300, 3, "Bob"),
    msg_row(1, 100, "KEY-A1", sender_jid=1),
    msg_row(2, 100, "KEY-A2", sender_jid=11),
    msg_row(3, 200, "KEY-G1", sender_jid=11),
    msg_row(4, 200, "KEY-G2", sender_jid=12),
    msg_row(5, 300, "KEY-B1", sender_jid=3),
    msg_row(6, 300, "KEY-B2", sender_jid=0),
    msg_row(7, 300, "KEY-B3", sender_jid=None),
    (
        "INSERT INTO receipt_user (_id, message_row_id, "
        "receipt_user_jid_row_id) VALUES (?,?,?)",
        (1, 1, 11),
    ),
    (
        "INSERT INTO receipt_user (_id, message_row_id, "
        "receipt_user_jid_row_id) VALUES (?,?,?)",
        (2, 2, 12),
    ),
    (
        "INSERT INTO message_quoted (message_row_id, sender_jid_row_id) "
        "VALUES (?,?)",
        (3, 11),
    ),
    ("INSERT INTO jid_map (_id, jid_row_id) VALUES (?,?)", (1, 12)),
    # An INTEGER jid pointer that reads like a string column -- the real v5
    # shape. It points at surplus row 11, so the de-duplication must repoint
    # it; a rule that skipped it would leave a dangling pointer.
    (
        "INSERT INTO message_details (message_row_id, author_device_jid) "
        "VALUES (?,?)",
        (1, 11),
    ),
    # An INTEGER PRIMARY KEY jid pointer (no PRAGMA index_list entry).
    (
        "INSERT INTO lid_display_name (lid_row_id, display_name) VALUES (?,?)",
        (12, "synthetic-group-name"),
    ),
    # The genuinely TEXTUAL jid columns: repointing either at a row id would
    # destroy the value, so discovery must leave them alone.
    ("INSERT INTO away_messages (jid) VALUES (?)", (ALICE,)),
    (
        "INSERT INTO group_participants (_id, gjid, jid) VALUES (?,?,?)",
        (1, GROUP, ALICE),
    ),
    (
        "INSERT INTO message_ephemeral_setting (message_row_id, "
        "user_jid_row_id_csv) VALUES (?,?)",
        (1, "11,12"),
    ),
)


@pytest.fixture()
def dup_db(tmp_path):
    """Path to a store with two duplicate ``jid.raw_string`` groups."""
    return build(tmp_path / "dup.db", REPAIR_SCHEMA, DUP_ROWS)


@pytest.fixture()
def clean_db(tmp_path):
    """Path to a store with no duplicate raw_strings and no defects."""
    return build(
        tmp_path / "clean.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(2, BOB),
            chat_row(100, 1, "Alice"),
            chat_row(200, 2, "Bob"),
            msg_row(1, 100, "KEY-A1", sender_jid=1),
            msg_row(2, 200, "KEY-B1", sender_jid=2),
        ),
    )


def opened(path):
    """A :class:`Reconciler` on ``path`` (caller closes it)."""
    return Reconciler(path)


# ===========================================================================
# 1. Referrer discovery
# ===========================================================================


def test_jid_referrer_discovery_finds_every_pointer_and_no_lookalike(dup_db):
    """Discovery is schema-driven, and neither too narrow nor too greedy.

    Too narrow (``message``/``chat`` only) is the measured "naive fix" that
    leaves the store broken; too greedy would rewrite a TEXT jid column or a
    CSV of several ids as if it were one integer id.
    """
    rec = opened(dup_db)
    try:
        found = rec.jid_referrer_columns()
    finally:
        rec.close()

    assert found == EXPECTED_REFERRERS
    # INTEGER-declared jid-shaped columns ARE pointers and must be found.
    # Measured in the real v5: message_details.author_device_jid resolves
    # 396,795/396,795 to jid._id, lid_display_name.lid_row_id 14,231/14,231
    # and jid_map.lid_row_id 13,418/13,418 -- 424,444 pointers that a
    # jid_row_id-only name rule silently missed.
    assert ("message_details", "author_device_jid") in found
    assert ("lid_display_name", "lid_row_id") in found
    # the jid-SHAPED columns that are NOT row pointers. All three are
    # declared TEXT in the real v5; rewriting one to an integer id would
    # destroy the value, so the declared type is what separates them.
    assert ("away_messages", "jid") not in found
    assert ("group_participants", "jid") not in found
    assert ("group_participants", "gjid") not in found
    assert ("message_ephemeral_setting", "user_jid_row_id_csv") not in found
    # the jid table itself is never a referrer of itself
    assert not [pair for pair in found if pair[0] == "jid"]
    # sqlite's own tables are excluded from the walk
    assert ("sqlite_sequence",) not in [(t,) for t, _c in found]


def test_jid_referrer_discovery_reads_declared_foreign_keys_too(tmp_path):
    """A ``REFERENCES jid(_id)`` column is found whatever it is called.

    The app-written v5 file declares ZERO foreign keys (measured), which is
    why the name-shape rule carries the work -- but a schema that *does*
    declare them must not be missed just because the name is unusual.
    """
    path = build(
        tmp_path / "fk.db",
        REPAIR_SCHEMA + """
        CREATE TABLE watcher (
            _id INTEGER PRIMARY KEY,
            odd_name INTEGER REFERENCES jid(_id),
            implicit INTEGER REFERENCES jid,
            by_raw TEXT REFERENCES jid(raw_string),
            to_chat INTEGER REFERENCES chat(_id)
        );
        """,
    )
    rec = opened(path)
    try:
        found = rec.jid_referrer_columns()
    finally:
        rec.close()

    assert ("watcher", "odd_name") in found  # explicit REFERENCES jid(_id)
    assert ("watcher", "implicit") in found  # REFERENCES jid -> implicit _id
    assert ("watcher", "by_raw") not in found  # references raw_string, not _id
    assert ("watcher", "to_chat") not in found  # references another table


def test_unique_pointer_columns_sees_only_single_column_unique_indexes(tmp_path):
    """``chat.jid_row_id UNIQUE`` is detected; other index shapes are not."""
    path = build(
        tmp_path / "idx.db",
        REPAIR_SCHEMA + """
        CREATE INDEX idx_plain ON message (sender_jid_row_id);
        CREATE UNIQUE INDEX idx_pair
            ON message_quoted (sender_jid_row_id, message_row_id);
        CREATE UNIQUE INDEX idx_solo ON jid_map (jid_row_id);
        """,
    )
    rec = opened(path)
    try:
        unique = rec._unique_pointer_columns(rec.jid_referrer_columns())
    finally:
        rec.close()

    assert ("chat", "jid_row_id") in unique  # declared UNIQUE in the DDL
    assert ("jid_map", "jid_row_id") in unique  # single-column UNIQUE index
    assert ("message", "sender_jid_row_id") not in unique  # non-unique index
    assert ("message_quoted", "sender_jid_row_id") not in unique  # composite


# ===========================================================================
# 2. The de-duplication itself
# ===========================================================================


def test_dedup_collapses_groups_and_repoints_every_referrer(dup_db):
    """The whole point: zero duplicate raw_strings AND zero dead pointers."""
    before_refs = None
    rec = opened(dup_db)
    try:
        columns = rec.jid_referrer_columns()
        before_refs = referrers_to_missing_jids(dup_db, columns)
        report = rec.deduplicate_jids()
    finally:
        rec.close()

    # before: nothing dangled (the fixture is internally consistent)
    assert before_refs == {}

    assert report.groups_found == 2
    assert report.groups_collapsed == 2
    assert report.rows_removed == 2  # jid 11 and jid 12
    assert report.columns_scanned == len(EXPECTED_REFERRERS)
    assert report.sentinel_groups_skipped == 0
    assert report.collision_groups_skipped == 0
    assert report.blank_groups_found == 0

    # the referrer half, per column, measured not assumed
    assert report.per_column == {
        "chat.account_jid_row_id": 1,  # chat 100 pointed at jid 11
        "chat.jid_row_id": 1,  # chat 200 pointed at jid 12
        "jid_map.jid_row_id": 1,
        # INTEGER PRIMARY KEY pointer -- no PRAGMA index_list entry exists
        # for it, so only the PK-flag branch can see it at all.
        "lid_display_name.lid_row_id": 1,
        "message.sender_jid_row_id": 3,  # messages 2, 3 (->1) and 4 (->2)
        # INTEGER column with a string-sounding name: the real v5 shape.
        "message_details.author_device_jid": 1,
        "message_quoted.sender_jid_row_id": 1,
        "receipt_user.receipt_user_jid_row_id": 2,
    }
    assert report.referrers_updated == 11

    # THE post-conditions
    assert duplicate_raw_strings(dup_db) == []
    assert referrers_to_missing_jids(dup_db, EXPECTED_REFERRERS) == {}
    assert sorted(r[0] for r in query(dup_db, "SELECT _id FROM jid")) == [1, 2, 3]
    # the sentinel and the NULL survived untouched
    assert query(dup_db, "SELECT sender_jid_row_id FROM message WHERE _id = 6") == [
        (0,)
    ]
    assert query(dup_db, "SELECT sender_jid_row_id FROM message WHERE _id = 7") == [
        (None,)
    ]


def test_a_jid_only_fix_is_the_measured_false_success(tmp_path):
    """Proof the referrer half is load-bearing, not belt-and-braces.

    Deleting the surplus ``jid`` rows alone -- the fix that "only touches the
    jid table" -- leaves this fixture's nine referrers aimed at rows that no
    longer exist. The full repair leaves zero. Both numbers are measured on
    the same fixture, so the comparison is not rhetorical.
    """
    naive = build(tmp_path / "naive.db", REPAIR_SCHEMA, DUP_ROWS)
    con = sqlite3.connect(naive)
    try:
        con.execute(
            "DELETE FROM jid WHERE _id IN "
            "(SELECT _id FROM jid WHERE raw_string IN "
            " (SELECT raw_string FROM jid GROUP BY raw_string "
            "  HAVING COUNT(*) > 1) "
            " AND _id NOT IN (SELECT MIN(_id) FROM jid GROUP BY raw_string))"
        )
        con.commit()
    finally:
        con.close()

    # the naive fix *does* clear the duplicates ...
    assert duplicate_raw_strings(naive) == []
    # ... and that is exactly why it is a false success:
    naive_dangles = referrers_to_missing_jids(naive, EXPECTED_REFERRERS)
    assert sum(naive_dangles.values()) == 11
    assert naive_dangles == {
        "chat.account_jid_row_id": 1,
        "chat.jid_row_id": 1,
        "jid_map.jid_row_id": 1,
        "lid_display_name.lid_row_id": 1,
        "message.sender_jid_row_id": 3,
        "message_details.author_device_jid": 1,
        "message_quoted.sender_jid_row_id": 1,
        "receipt_user.receipt_user_jid_row_id": 2,
    }

    full = build(tmp_path / "full.db", REPAIR_SCHEMA, DUP_ROWS)
    rec = opened(full)
    try:
        rec.deduplicate_jids()
    finally:
        rec.close()
    assert duplicate_raw_strings(full) == []
    assert referrers_to_missing_jids(full, EXPECTED_REFERRERS) == {}


def test_dedup_is_idempotent_and_a_noop_on_a_clean_store(dup_db, clean_db):
    """Running it twice, or on a clean store, changes nothing further."""
    rec = opened(dup_db)
    try:
        first = rec.deduplicate_jids()
        second = rec.deduplicate_jids()
    finally:
        rec.close()
    assert first.groups_collapsed == 2
    assert second.groups_found == 0
    assert second.groups_collapsed == 0
    assert second.rows_removed == 0
    assert second.referrers_updated == 0
    assert second.columns_scanned == 0  # discovery is not even reached

    rec = opened(clean_db)
    try:
        clean = rec.deduplicate_jids()
    finally:
        rec.close()
    assert clean == JidDedupReport()


def test_dedup_refuses_a_group_holding_a_jid_pointer_sentinel(tmp_path):
    """A jid row at ``_id = 0`` is reported, never collapsed.

    ``INTEGER PRIMARY KEY`` permits ``_id = 0``, and ``0`` is the value
    ~151,000 ``message.sender_jid_row_id`` rows in the app-written v5 file
    use to mean "no jid". Remapping it would silently turn every one of
    those markers into a reference to a real contact -- the single worst
    thing this repair could do.
    """
    path = build(
        tmp_path / "sentinel.db",
        REPAIR_SCHEMA,
        (
            jid_row(0, ALICE),
            jid_row(5, ALICE),
            jid_row(6, BOB),
            chat_row(100, 5, "Alice"),
            chat_row(300, 6, "Bob"),
            msg_row(1, 100, "KEY-A1", sender_jid=0),
            msg_row(2, 300, "KEY-B1", sender_jid=0),
        ),
    )
    rec = opened(path)
    try:
        report = rec.deduplicate_jids()
    finally:
        rec.close()

    assert report.groups_found == 1
    assert report.sentinel_groups_skipped == 1
    assert report.groups_collapsed == 0
    assert report.rows_removed == 0
    # nothing moved: both jid rows and both sentinel pointers are as they were
    assert sorted(r[0] for r in query(path, "SELECT _id FROM jid")) == [0, 5, 6]
    assert query(path, "SELECT sender_jid_row_id FROM message ORDER BY _id") == [
        (0,),
        (0,),
    ]
    # and the duplicate stays visible to the validator rather than vanishing
    rec = opened(path)
    try:
        assert rec.preflight().counts["jid_raw_string_duplicates"] == 1
    finally:
        rec.close()


def test_dedup_refuses_a_group_that_would_break_a_unique_index(tmp_path):
    """Both members own a chat, and ``chat.jid_row_id`` is UNIQUE.

    Measured in the app-written v5 file: all 48 duplicate groups are
    ``(2 jid rows, 1 chat)``, so this shape does not occur there -- but the
    UNIQUE constraint is real (``sqlite_autoindex_chat_1``), so a repair that
    assumed the measured shape would raise ``IntegrityError`` on the first
    store that differs. It is refused and reported instead.
    """
    path = build(
        tmp_path / "collide.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(2, ALICE),
            jid_row(3, BOB),
            chat_row(100, 1, "Alice-one"),
            chat_row(101, 2, "Alice-two"),
            chat_row(300, 3, "Bob"),
            msg_row(1, 100, "KEY-A1", sender_jid=1),
            msg_row(2, 101, "KEY-A2", sender_jid=2),
        ),
    )
    rec = opened(path)
    try:
        report = rec.deduplicate_jids()
        after = rec.preflight()
    finally:
        rec.close()

    assert report.groups_found == 1
    assert report.collision_groups_skipped == 1
    assert report.groups_collapsed == 0
    assert report.rows_removed == 0
    assert report.referrers_updated == 0
    assert duplicate_raw_strings(path) == [(ALICE, 2)]
    # the defect is still reported, so nobody can read this as "repaired"
    assert after.counts["jid_raw_string_duplicates"] == 1
    assert after.restorable is False


def test_dedup_rolls_back_when_an_undetectable_unique_collides(tmp_path):
    """A COMPOSITE unique index is not predicted -- but it is not silent.

    ``_unique_pointer_columns`` only sees single-column UNIQUE indexes. A
    composite one containing a jid pointer therefore raises out of the
    repair, with the whole transaction rolled back: louder than a skip, and
    still never a partial write.
    """
    path = build(
        tmp_path / "composite.db",
        REPAIR_SCHEMA + "CREATE UNIQUE INDEX idx_solo ON jid_map (jid_row_id);",
        (
            jid_row(1, ALICE),
            jid_row(2, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-A1", sender_jid=1),
            ("INSERT INTO jid_map (_id, jid_row_id) VALUES (?,?)", (1, 1)),
            ("INSERT INTO jid_map (_id, jid_row_id) VALUES (?,?)", (2, 2)),
        ),
    )
    # with a SINGLE-column unique index the collision IS predicted ...
    rec = opened(path)
    try:
        predicted = rec.deduplicate_jids()
    finally:
        rec.close()
    assert predicted.collision_groups_skipped == 1
    assert duplicate_raw_strings(path) == [(ALICE, 2)]

    # ... whereas a composite index over the same pointer hides it from a
    # single-column index scan, so the repair discovers it the hard way.
    con = sqlite3.connect(path)
    try:
        con.execute("DROP INDEX idx_solo")
        con.execute("ALTER TABLE jid_map ADD COLUMN bucket INTEGER")
        con.execute("UPDATE jid_map SET bucket = 7")
        con.execute("CREATE UNIQUE INDEX idx_pair ON jid_map (jid_row_id, bucket)")
        con.commit()
    finally:
        con.close()

    rec = opened(path)
    try:
        assert rec._unique_pointer_columns([("jid_map", "jid_row_id")]) == set()
        with pytest.raises(sqlite3.IntegrityError):
            rec.deduplicate_jids()
    finally:
        rec.close()
    # rolled back: the surplus jid row is still there, nothing half-written
    assert duplicate_raw_strings(path) == [(ALICE, 2)]
    assert sorted(r[0] for r in query(path, "SELECT jid_row_id FROM jid_map")) == [
        1,
        2,
    ]


def test_dedup_reports_blank_raw_string_groups_without_collapsing_them(tmp_path):
    """Two ``''`` jid rows are a real index collision, but not one contact.

    SQLite's UNIQUE index treats NULLs as distinct but ``''`` as a value, so
    two blank rows DO break ``jid_raw_string_index``. Collapsing them would
    merge two unrelated unkeyable jids, so they are reported and left --
    which keeps ``preflight`` flagging them rather than hiding the problem.
    """
    path = build(
        tmp_path / "blank.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ""),
            jid_row(2, ""),
            jid_row(3, None),
            jid_row(4, None),
            jid_row(5, ALICE),
            jid_row(6, ALICE),
            chat_row(100, 5, "Alice"),
            msg_row(1, 100, "KEY-A1", sender_jid=5),
        ),
    )
    rec = opened(path)
    try:
        report = rec.deduplicate_jids()
        after = rec.preflight()
    finally:
        rec.close()

    assert report.blank_groups_found == 1
    assert report.groups_found == 1  # only the ALICE group is collapsible
    assert report.groups_collapsed == 1
    assert duplicate_raw_strings(path) == [("", 2)]
    assert after.counts["jid_raw_string_duplicates"] == 1  # the '' group
    assert after.counts["jid_raw_string_blank"] == 4  # two '' + two NULL


# ===========================================================================
# 3. Zero-loss honesty
# ===========================================================================


def test_dedup_leaves_the_zero_loss_proof_meaning_what_it_claims(tmp_path, dup_db):
    """``verify_zero_loss`` is invariant under de-duplication, by measurement.

    Collapsing two jid rows that share a ``raw_string`` cannot change any
    ``(raw_string, key_id)`` pair, because both rows already resolved to that
    same string. Asserted on the multiset (duplicates kept), not the set, so
    a de-duplication that silently dropped or duplicated a message row would
    fail this.
    """
    source = build(tmp_path / "source.db", REPAIR_SCHEMA, DUP_ROWS)
    before = pair_multiset(dup_db)

    rec = opened(dup_db)
    try:
        assert rec.verify_zero_loss([source]) is True
        rec.deduplicate_jids()
        after = pair_multiset(dup_db)
        assert rec.verify_zero_loss([source]) is True
    finally:
        rec.close()

    assert after == before
    assert len(after) == 7  # every fixture message, none lost, none added


def test_count_duplicate_pairs_sees_what_verify_zero_loss_cannot(tmp_path, dup_db):
    """The honest other half of the proof.

    ``verify_zero_loss`` is a set-based ``EXCEPT``: it proves nothing was
    LOST and is blind by construction to a target holding the same
    ``(jid, key_id)`` twice. Here the target is deliberately given a
    duplicate row; the zero-loss proof still says ``True`` (correctly -- it
    is answering a different question) and ``count_duplicate_pairs`` names
    the duplication.
    """
    source = build(tmp_path / "source.db", REPAIR_SCHEMA, DUP_ROWS)
    rec = opened(dup_db)
    try:
        assert rec.count_duplicate_pairs() == 0
        # a row that duplicates message 1's (raw_string, key_id) exactly
        rec._conn.execute(
            "INSERT INTO message (_id, chat_row_id, from_me, key_id, status, "
            "message_type, sort_id) VALUES (99, 100, 0, 'KEY-A1', 0, 0, 99)"
        )
        rec._conn.commit()
        assert rec.verify_zero_loss([source]) is True  # still true, still blind
        assert rec.count_duplicate_pairs() == 1  # and now it is named
    finally:
        rec.close()


def test_count_duplicate_pairs_ignores_null_key_ids(tmp_path):
    """NULL-``key_id`` rows are the documented exception, not a duplication.

    They carry no stanza id, cannot be compared for identity, and ``ingest``
    always inserts them on purpose. Counting them as duplicates would make
    this number fire on correct behaviour.
    """
    path = build(
        tmp_path / "nullkeys.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, None),
            msg_row(2, 100, None),
            msg_row(3, 100, None),
        ),
    )
    rec = opened(path)
    try:
        assert rec.count_duplicate_pairs() == 0
    finally:
        rec.close()


# ===========================================================================
# 4. Pre-flight validation
# ===========================================================================


def test_preflight_flags_the_duplicate_blocker_with_the_importer_reason(dup_db):
    """The blocker is counted in GROUPS and explains the silent de-indexing."""
    rec = opened(dup_db)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    assert report.counts["jid_raw_string_duplicates"] == 2
    blocker = [f for f in report.blockers if f.code == "jid_raw_string_duplicates"]
    assert len(blocker) == 1
    assert blocker[0].severity == SEV_BLOCKER
    assert blocker[0].count == 2
    assert blocker[0].repair == "dedupe_jids"
    assert "UNIQUE" in blocker[0].detail
    assert "RestoredIndexesPending" in blocker[0].detail
    assert report.restorable is False

    # and it clears once the repair runs
    rec = opened(dup_db)
    try:
        rec.deduplicate_jids()
        after = rec.preflight()
    finally:
        rec.close()
    assert after.counts["jid_raw_string_duplicates"] == 0
    assert after.blockers == []
    assert after.restorable is True


def test_preflight_is_silent_on_every_native_normal_state(tmp_path):
    """The false-alarm guard -- the thing that decides whether this is usable.

    This store exhibits, on purpose, every state section 5 lists as one a
    WhatsApp-written store ALSO produces: orphan messages, orphan
    receipt_user rows, ``_id`` gaps, sort_id-vs-timestamp inversions, future
    timestamps, zero ``received_timestamp``, NULL ``last_message_sort_id``,
    absent ``message_details`` coverage, absent ``jid_map`` coverage, the
    0/-1 jid-pointer sentinels, and the single ``sort_id = 0`` row at
    ``_id = 1``. A validator that reports ANY of these cries wolf, and one
    that cries wolf will be ignored on the day it is right.
    """
    path = build(
        tmp_path / "native_normal.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(2, BOB),
            jid_row(9, GROUP, server="g.us"),
            jid_row(10, CAROL, server="lid"),
            chat_row(100, 1, "Alice"),
            chat_row(500, 9, "Group"),  # _id gap: 100 -> 500
            # sort_id = 0 at _id = 1: the native sentinel row
            msg_row(1, 100, "KEY-S0", sender_jid=1, sort_id=0),
            # sentinel jid pointers, both flavours
            msg_row(2, 100, "KEY-N1", sender_jid=0),
            msg_row(3, 100, "KEY-N2", sender_jid=-1),
            # sort_id vs timestamp inversion
            msg_row(4, 100, "KEY-N3", sender_jid=1, sort_id=99, timestamp=10),
            msg_row(5, 100, "KEY-N4", sender_jid=1, sort_id=5, timestamp=9999),
            # a timestamp far in the future
            msg_row(6, 100, "KEY-N5", sender_jid=1, timestamp=99_999_999_999),
            # received_timestamp = 0
            msg_row(7, 100, "KEY-N6", sender_jid=1, received_timestamp=0),
            # orphan message: chat_row_id resolves to no chat
            msg_row(8, 777, "KEY-N7", sender_jid=1),
            # media on a media-carrying type, so not "impossible"
            msg_row(9, 500, "KEY-N8", sender_jid=9, message_type=1),
            media_row(9, 500),
            # an incoming GROUP message whose sender is the 0 sentinel: the
            # phone's own store has exactly one, so it is not "missing"
            msg_row(10, 500, "KEY-N9", sender_jid=0),
            # orphan receipt_user row (its message_row_id resolves to nothing)
            (
                "INSERT INTO receipt_user (_id, message_row_id, "
                "receipt_user_jid_row_id) VALUES (?,?,?)",
                (1, 4242, 1),
            ),
            # NULL last_message_sort_id on every chat; no message_details and
            # no jid_map rows at all -- all three are native-normal gaps.
        ),
    )
    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    assert report.findings == [], "false alarm on a native-normal store: %s" % [
        (f.code, f.count) for f in report.findings
    ]
    assert report.restorable is True
    assert report.not_checked == []
    assert set(report.counts.values()) == {0}, report.counts
    # 10 declared checks + the media-NULL, tool-index and bare-system-message
    # checks. A literal, not a derivation from _PREFLIGHT_CHECKS: both sides
    # of a derivation move together, so it would not notice a check being
    # deleted.
    assert len(report.counts) == 13


def test_preflight_reports_each_defect_class_at_its_measured_shape(tmp_path):
    """Every section 5 defect class is detected, each with its own count."""
    path = build(
        tmp_path / "defects.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(2, BOB),
            jid_row(3, STATUS_ARTIFACT, server="lid.status"),
            jid_row(4, ""),
            chat_row(100, 1, "Alice"),
            chat_row(200, 3, "Status artifact"),
            # impossible media: message types 0, 4, 5, 7 never carry media
            msg_row(1, 100, "KEY-D1", sender_jid=1, message_type=0),
            msg_row(2, 100, "KEY-D2", sender_jid=1, message_type=4),
            msg_row(3, 100, "KEY-D3", sender_jid=1, message_type=5),
            msg_row(4, 100, "KEY-D4", sender_jid=1, message_type=7),
            msg_row(5, 100, "KEY-D5", sender_jid=1, message_type=1),
            media_row(1, 100),
            media_row(2, 100),
            media_row(3, 100),
            media_row(4, 100),
            # height AND is_offloaded NULL on this row only: two columns
            # sharing one NULL row-set, which is the cohort signature.
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, "
                "file_path, mime_type, width) VALUES (?,?,?,?,?)",
                (5, 100, "/m/5.jpg", "image/jpeg", 10),
            ),
            # status=1 with from_me=0: a transient OUTBOUND state inbound
            msg_row(6, 100, "KEY-D6", sender_jid=1, status=1, from_me=0),
            msg_row(7, 100, "KEY-D7", sender_jid=1, status=1, from_me=1),
            # sort_id = 0 on a row that is NOT the _id = 1 sentinel
            msg_row(8, 100, "KEY-D8", sender_jid=1, sort_id=0),
            msg_row(9, 100, "KEY-D9", sender_jid=1, sort_id=0),
            # NULL receipt_server_timestamp where native writes -1
            msg_row(10, 100, "KEY-DA", sender_jid=1, receipt_server_timestamp=None),
            # a system table with no row for the type-7 message 4: a bare stub
            (
                "CREATE TABLE message_system "
                "(message_row_id INTEGER PRIMARY KEY, action_type INTEGER)",
                (),
            ),
        ),
    )
    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    assert report.counts == {
        "jid_raw_string_duplicates": 0,
        "chat_jid_row_id_duplicates": 0,
        "jid_key_duplicates": 0,
        "message_media_impossible": 4,
        "message_status_inbound_transient": 1,
        "jid_server_out_of_vocabulary": 1,
        "message_sort_id_zero": 2,
        "message_receipt_server_timestamp_null": 1,
        "jid_raw_string_blank": 1,
        "message_media_null_in_populated_column": 2,
        "tool_indexes_present": 0,
        "message_group_sender_missing": 0,
        "message_system_row_missing": 1,
    }
    by_code = {f.code: f for f in report.findings}
    assert set(by_code) == {
        "message_media_impossible",
        "message_status_inbound_transient",
        "jid_server_out_of_vocabulary",
        "message_sort_id_zero",
        "message_receipt_server_timestamp_null",
        "jid_raw_string_blank",
        "message_media_null_in_populated_column",
        "message_system_row_missing",
    }
    assert all(f.severity == SEV_DEFECT for f in report.findings)
    assert report.blockers == []
    assert report.restorable is True  # defects are not import blockers
    assert by_code["message_media_null_in_populated_column"].count == 2
    assert (
        "height, is_offloaded"
        in by_code["message_media_null_in_populated_column"].detail
    )
    assert by_code["jid_server_out_of_vocabulary"].repair == (
        "prune_out_of_vocabulary_jids"
    )
    assert by_code["jid_raw_string_blank"].repair == ""  # no automatic fix


def test_preflight_flags_two_chats_on_one_jid_as_a_blocker(tmp_path):
    """A state this module's own bootstrap DDL permits and the app forbids.

    The app-written ``chat`` table declares ``jid_row_id INTEGER UNIQUE``;
    the canonical DDL here does not, so a store built by this module can hold
    two chats on one jid and then fail to import. Built through the
    reconciler's own bootstrap on purpose, because that is the schema that
    permits it.
    """
    path = str(tmp_path / "bootstrapped.db")
    rec = Reconciler(path)
    try:
        rec._conn.execute(
            "INSERT INTO jid (_id, user, server, raw_string) "
            "VALUES (1, 'u', 's.whatsapp.net', ?)",
            (ALICE,),
        )
        rec._conn.execute("INSERT INTO chat (_id, jid_row_id) VALUES (10, 1)")
        rec._conn.execute("INSERT INTO chat (_id, jid_row_id) VALUES (11, 1)")
        rec._conn.commit()
        report = rec.preflight()
    finally:
        rec.close()

    assert report.counts["chat_jid_row_id_duplicates"] == 1
    assert [f.code for f in report.blockers] == ["chat_jid_row_id_duplicates"]
    assert report.blockers[0].repair == ""  # deliberately no automatic merge
    assert "UNIQUE" in report.blockers[0].detail
    assert report.restorable is False


def test_preflight_reports_not_checked_rather_than_a_silent_pass(tmp_path):
    """A check whose inputs are absent is ``NOT-CHECKED``, never zero.

    The ``jid`` table here carries every column the three BLOCKER checks
    read, so all three run and the target is judgeable; what is missing is
    only what the DEFECT checks need. That separation is the claim: a defect
    check that cannot run must not change ``restorable``. The converse --- a
    *blocker* that cannot run --- is covered by
    :func:`test_an_unrunnable_blocker_check_is_never_reported_as_restorable`
    and by
    :func:`test_an_unrunnable_jid_key_check_also_blocks_restorable`.
    """
    path = build(
        tmp_path / "minimal.db",
        """
        CREATE TABLE jid (
            _id INTEGER PRIMARY KEY, user TEXT, server TEXT,
            agent INTEGER, type INTEGER, raw_string TEXT, device INTEGER);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY, chat_row_id INTEGER, key_id TEXT);
        CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY);
        """,
    )
    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    not_checked = {f.code: f for f in report.not_checked}
    assert set(not_checked) == {
        "message_media_impossible",
        "message_status_inbound_transient",
        "message_sort_id_zero",
        "message_receipt_server_timestamp_null",
        "message_group_sender_missing",
        "message_system_row_missing",
    }
    for code, finding in not_checked.items():
        assert finding.count == -1, code
        assert report.counts[code] == -1, code
        assert finding.detail.startswith("not checked: target lacks ")
    assert "message.message_type" in not_checked["message_media_impossible"].detail
    assert (
        "message.receipt_server_timestamp"
        in not_checked["message_receipt_server_timestamp_null"].detail
    )
    # all THREE blocker checks still ran, so this target IS judgeable
    assert report.counts["jid_raw_string_duplicates"] == 0
    assert report.counts["chat_jid_row_id_duplicates"] == 0
    assert report.counts["jid_key_duplicates"] == 0
    assert report.unchecked_blockers == []
    assert report.restorable is True


def test_an_unrunnable_blocker_check_is_never_reported_as_restorable(tmp_path):
    """``NOT-CHECKED`` on a blocker fails ``restorable``, it does not pass it.

    Reached by removing a table after construction, because the constructor's
    ``_ensure_schema`` guarantees all four canonical tables exist -- which is
    exactly the point: a caller holding a live handle can reach this state,
    and when it does the honest answer is "not checked", not "fine".
    """
    path = str(tmp_path / "lost_tables.db")
    rec = Reconciler(path)
    try:
        rec._conn.execute("DROP TABLE chat")
        rec._conn.execute("DROP TABLE message_media")
        rec._conn.commit()
        report = rec.preflight()
    finally:
        rec.close()

    codes = {f.code: f for f in report.not_checked}
    assert "chat_jid_row_id_duplicates" in codes
    assert codes["chat_jid_row_id_duplicates"].detail == (
        "not checked: target lacks chat"
    )
    assert report.counts["chat_jid_row_id_duplicates"] == -1
    assert codes["message_media_null_in_populated_column"].detail == (
        "not checked: target lacks message_media"
    )
    assert report.counts["message_media_null_in_populated_column"] == -1
    assert [f.code for f in report.unchecked_blockers] == ["chat_jid_row_id_duplicates"]
    assert report.blockers == []  # nothing was FOUND ...
    assert report.restorable is False  # ... and it still is not green


def test_preflight_media_null_check_reports_a_cohort_and_not_a_lone_column(
    tmp_path,
):
    """Only columns sharing one NULL row-set are reported. The false-alarm fix.

    The first version of this check counted every NULL in an
    otherwise-populated column. Run against the campaign's real v5 store it
    reported 1,308,650 cells -- including 27,177 ``file_path`` NULLs that
    WhatsApp's own writer produces too, under a sentence claiming native
    leaves none. That is the false alarm section 5 warns about, found by
    running the check on the real payload rather than only on fixtures.

    The narrowed criterion matches the measured defect: 15 columns NULL on
    exactly the same 5,664 rows. A column with its own distinct NULL row-set
    is native behaviour.
    """
    path = build(
        tmp_path / "medianulls.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-M1", sender_jid=1, message_type=1),
            msg_row(2, 100, "KEY-M2", sender_jid=1, message_type=1),
            # row 1: mime_type NULL (its own, distinct NULL row-set)
            # row 2: height AND is_offloaded NULL (a shared row-set: a cohort)
            # file_path: NULL on both rows -- native does this too
            # width: never NULL -- nothing to report
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, width, "
                "height, is_offloaded) VALUES (?,?,?,?,?)",
                (1, 100, 10, 20, 0),
            ),
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, width, "
                "mime_type) VALUES (?,?,?,?)",
                (2, 100, 10, "image/png"),
            ),
        ),
    )
    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    finding = [
        f for f in report.findings if f.code == "message_media_null_in_populated_column"
    ]
    assert len(finding) == 1
    assert finding[0].count == 2  # the cohort's two NULL cells
    assert "height, is_offloaded" in finding[0].detail
    assert "mime_type" not in finding[0].detail  # lone column: native shape
    assert "file_path" not in finding[0].detail  # all-NULL: native does it too
    assert "width" not in finding[0].detail  # fully populated


def test_preflight_media_null_check_is_not_checked_without_the_key_column(
    tmp_path,
):
    """The cohort fingerprint needs ``message_row_id``; absent means NOT-CHECKED."""
    path = build(
        tmp_path / "nokey.db",
        REPAIR_SCHEMA.replace(
            "    message_row_id INTEGER PRIMARY KEY,\n    chat_row_id INTEGER,\n"
            "    file_path TEXT,",
            "    chat_row_id INTEGER,\n    file_path TEXT,",
            1,
        ),
    )
    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    finding = {f.code: f for f in report.not_checked}
    assert finding["message_media_null_in_populated_column"].detail == (
        "not checked: target lacks message_media.message_row_id"
    )
    assert report.counts["message_media_null_in_populated_column"] == -1
    # No repair is named for a check that could not run -- and the repair
    # itself agrees it cannot run here, rather than running on a guess.
    assert finding["message_media_null_in_populated_column"].repair == ""
    rec = opened(tmp_path / "nokey.db")
    try:
        repaired = rec.repair(RepairOptions(backfill_media_sentinels=True))
    finally:
        rec.close()
    assert repaired.applied == []
    assert repaired.not_applicable == [
        "backfill_media_sentinels (target lacks message_media.message_row_id)"
    ]


def test_preflight_media_null_check_is_silent_on_an_empty_media_table(clean_db):
    """An empty ``message_media`` yields a measured 0, not a finding."""
    rec = opened(clean_db)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    assert report.counts["message_media_null_in_populated_column"] == 0
    assert report.findings == []


def test_preflight_report_properties_partition_the_findings():
    """The severity views are a partition, on an empty and a full report."""
    empty = PreflightReport()
    assert empty.blockers == []
    assert empty.defects == []
    assert empty.not_checked == []
    assert empty.unchecked_blockers == []
    assert empty.restorable is True

    block = PreflightFinding("jid_raw_string_duplicates", SEV_BLOCKER, 3, "d")
    defect = PreflightFinding("message_sort_id_zero", SEV_DEFECT, 7, "d")
    skipped = PreflightFinding("jid_server_out_of_vocabulary", SEV_NOT_CHECKED, -1, "d")
    full = PreflightReport(findings=[block, defect, skipped])
    assert full.blockers == [block]
    assert full.defects == [defect]
    assert full.not_checked == [skipped]
    assert full.unchecked_blockers == []  # the skipped one is a defect check
    assert full.restorable is False


def test_missing_requirements_names_an_absent_table_and_an_absent_column(clean_db):
    """The requirement helper distinguishes a missing table from a column."""
    rec = opened(clean_db)
    try:
        assert rec._missing_requirements((("jid", ("raw_string",)),)) == []
        assert rec._missing_requirements((("nope", ()),)) == ["nope"]
        assert rec._missing_requirements((("jid", ("nope",)),)) == ["jid.nope"]
        assert rec._missing_requirements(
            (("nope", ("a",)), ("jid", ("raw_string", "missing")))
        ) == ["nope", "jid.missing"]
    finally:
        rec.close()


# ===========================================================================
# 5. Repairs -- opt-in, each independently switchable
# ===========================================================================


def test_repair_with_no_options_changes_absolutely_nothing(dup_db):
    """The default is read-only. Mutating the archive requires naming it."""
    before = query(dup_db, "SELECT * FROM jid ORDER BY _id")
    before_msgs = query(dup_db, "SELECT * FROM message ORDER BY _id")
    rec = opened(dup_db)
    try:
        default = rec.repair()
        explicit = rec.repair(RepairOptions())
    finally:
        rec.close()

    assert default == RepairReport()
    assert explicit == RepairReport()
    assert default.applied == []
    assert query(dup_db, "SELECT * FROM jid ORDER BY _id") == before
    assert query(dup_db, "SELECT * FROM message ORDER BY _id") == before_msgs


def test_each_repair_is_independently_switchable(tmp_path):
    """One flag runs one repair and leaves the other defects untouched."""
    rows = (
        jid_row(1, ALICE),
        jid_row(2, ALICE),
        chat_row(100, 1, "Alice"),
        msg_row(1, 100, "KEY-X1", sender_jid=1, message_type=0, status=1),
        msg_row(2, 100, "KEY-X2", sender_jid=2, receipt_server_timestamp=None),
        media_row(1, 100),
    )
    only_dedupe = build(tmp_path / "one.db", REPAIR_SCHEMA, rows)
    rec = opened(only_dedupe)
    try:
        report = rec.repair(RepairOptions(dedupe_jids=True))
        after = rec.preflight()
    finally:
        rec.close()

    assert report.applied == ["dedupe_jids"]
    assert report.jid_dedup.groups_collapsed == 1
    assert report.media_dropped == 0
    assert report.statuses_normalised == 0
    assert report.receipt_timestamps_backfilled == 0
    assert after.counts["jid_raw_string_duplicates"] == 0
    # untouched by this flag:
    assert after.counts["message_media_impossible"] == 1
    assert after.counts["message_status_inbound_transient"] == 1
    assert after.counts["message_receipt_server_timestamp_null"] == 1

    only_media = build(tmp_path / "two.db", REPAIR_SCHEMA, rows)
    rec = opened(only_media)
    try:
        report = rec.repair(RepairOptions(drop_impossible_media=True))
        after = rec.preflight()
    finally:
        rec.close()
    assert report.applied == ["drop_impossible_media"]
    assert report.media_dropped == 1
    assert report.jid_dedup is None
    assert after.counts["message_media_impossible"] == 0
    assert after.counts["jid_raw_string_duplicates"] == 1  # still there


def test_repair_everything_clears_every_repairable_class(tmp_path):
    """The full pass, measured defect-by-defect before and after."""
    path = build(
        tmp_path / "all.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(2, BOB),
            jid_row(3, STATUS_ARTIFACT, server="lid.status"),
            jid_row(11, ALICE),
            chat_row(100, 1, "Alice", account_jid=11),
            chat_row(200, 2, "Bob"),
            chat_row(300, 3, "Status artifact"),  # holds nothing: prunable
            msg_row(1, 100, "KEY-A1", sender_jid=11, message_type=0),
            msg_row(2, 100, "KEY-A2", sender_jid=1, status=1, from_me=0),
            msg_row(3, 200, "KEY-B1", sender_jid=2, sort_id=0),
            msg_row(4, 200, "KEY-B2", sender_jid=2, receipt_server_timestamp=None),
            msg_row(5, 200, "KEY-B3", sender_jid=2, message_type=1),
            msg_row(6, 200, "KEY-B4", sender_jid=2, message_type=1),
            media_row(1, 100),  # impossible: message_type 0
            media_row(5, 200),  # legitimate, every column populated
            # height AND is_offloaded NULL on one row: the cohort signature,
            # and both are constant where present, so both are repairable.
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, "
                "file_path, mime_type, width) VALUES (?,?,?,?,?)",
                (6, 200, "/m/6.jpg", "image/jpeg", 10),
            ),
        ),
    )
    rec = opened(path)
    try:
        before = rec.preflight()
        report = rec.repair(RepairOptions.everything())
        after = rec.preflight()
    finally:
        rec.close()

    assert before.restorable is False
    assert before.counts == {
        "jid_raw_string_duplicates": 1,
        "chat_jid_row_id_duplicates": 0,
        "jid_key_duplicates": 0,
        "message_media_impossible": 1,
        "message_status_inbound_transient": 1,
        "jid_server_out_of_vocabulary": 1,
        "message_sort_id_zero": 1,
        "message_receipt_server_timestamp_null": 1,
        "jid_raw_string_blank": 0,
        "message_media_null_in_populated_column": 2,
        "tool_indexes_present": 0,
        "message_group_sender_missing": 0,
        "message_system_row_missing": 0,
    }

    assert report.applied == [name for name, _needs in _repair_names()]
    assert report.not_applicable == []
    assert report.jid_dedup.groups_collapsed == 1
    assert report.jid_dedup.rows_removed == 1
    assert report.jid_dedup.per_column == {
        "chat.account_jid_row_id": 1,
        "message.sender_jid_row_id": 1,
    }
    assert report.media_dropped == 1
    assert report.statuses_normalised == 1
    assert report.jids_pruned == 1
    assert report.jids_pruned_skipped == 0
    assert report.receipt_timestamps_backfilled == 1
    assert report.sort_ids_renumbered == 1
    # height (constant 10) and is_offloaded (constant 0): both proven in-store
    assert report.media_cells_backfilled == 2
    assert report.media_columns_unmappable == []

    assert after.counts == dict(
        before.counts,
        **{
            "jid_raw_string_duplicates": 0,
            "message_media_impossible": 0,
            "message_status_inbound_transient": 0,
            "jid_server_out_of_vocabulary": 0,
            "message_sort_id_zero": 0,
            "message_receipt_server_timestamp_null": 0,
            "message_media_null_in_populated_column": 0,
        },
    )
    assert after.findings == []
    assert after.restorable is True
    # and nothing was lost doing it: every message row still there
    assert query(path, "SELECT COUNT(*) FROM message") == [(6,)]


def _repair_names():
    """The declared repair order, read from the module (never re-listed)."""
    from Utility.reconciler import _REPAIRS

    return _REPAIRS


def test_repair_reports_not_applicable_instead_of_skipping_silently(tmp_path):
    """A requested repair with absent inputs is named, not dropped."""
    path = build(
        tmp_path / "narrow.db",
        """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY, chat_row_id INTEGER, key_id TEXT);
        CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY);
        """,
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions.everything())
    finally:
        rec.close()

    # strip_tool_indexes needs nothing, so it applies to any target
    assert report.applied == [
        "dedupe_jids",
        "backfill_media_sentinels",
        "strip_tool_indexes",
    ]
    assert report.not_applicable == [
        "drop_impossible_media (target lacks message.message_type)",
        "normalise_inbound_status (target lacks message.status, message.from_me)",
        "prune_out_of_vocabulary_jids (target lacks jid.server)",
        "backfill_receipt_server_timestamp "
        "(target lacks message.receipt_server_timestamp)",
        "renumber_zero_sort_ids (target lacks message.sort_id)",
    ]


def test_repair_drop_impossible_media_keeps_every_message(tmp_path):
    """Dropping a media row never touches the message, text or key_id.

    DROP rather than retype on purpose: retyping message_type 0 -> 1 to
    justify the media row would invent an image message out of a text one.
    """
    path = build(
        tmp_path / "media.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-T0", sender_jid=1, message_type=0),
            msg_row(2, 100, "KEY-T4", sender_jid=1, message_type=4),
            msg_row(3, 100, "KEY-T5", sender_jid=1, message_type=5),
            msg_row(4, 100, "KEY-T7", sender_jid=1, message_type=7),
            msg_row(5, 100, "KEY-T1", sender_jid=1, message_type=1),
            msg_row(6, 100, "KEY-T2", sender_jid=1, message_type=2),
            media_row(1, 100),
            media_row(2, 100),
            media_row(3, 100),
            media_row(4, 100),
            media_row(5, 100),
            media_row(6, 100),
        ),
    )
    before = pair_multiset(path)
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(drop_impossible_media=True))
    finally:
        rec.close()

    assert report.media_dropped == 4  # types 0, 4, 5, 7
    assert sorted(
        r[0] for r in query(path, "SELECT message_row_id FROM message_media")
    ) == [5, 6]
    assert query(path, "SELECT COUNT(*) FROM message") == [(6,)]
    assert pair_multiset(path) == before  # zero-loss identity untouched


def test_repair_normalise_inbound_status_leaves_outbound_rows_alone(tmp_path):
    """Only ``status=1 AND from_me=0`` moves, and it moves to the native 0.

    Measured on the 603,486 app-written rows: inbound ``status`` is
    {0: 482073, 13: 4759, 10: 4610, 16: 1334, 6: 432, 17: 278, 12: 245,
    9: 3} -- ``1`` occurs zero times inbound and ``0`` is 80% of inbound.
    """
    path = build(
        tmp_path / "status.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-S1", sender_jid=1, status=1, from_me=0),
            msg_row(2, 100, "KEY-S2", sender_jid=1, status=1, from_me=1),
            msg_row(3, 100, "KEY-S3", sender_jid=1, status=13, from_me=0),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(normalise_inbound_status=True))
    finally:
        rec.close()

    assert report.statuses_normalised == 1
    assert query(path, "SELECT _id, status, from_me FROM message ORDER BY _id") == [
        (1, 0, 0),  # normalised to the native inbound status
        (2, 1, 1),  # a genuinely transient OUTBOUND row: untouched
        (3, 13, 0),  # a legitimate inbound status: untouched
    ]


def test_repair_prune_refuses_any_out_of_vocabulary_jid_that_holds_anything(
    tmp_path,
):
    """A prune is only lossless when the row holds nothing. Proven both ways.

    The measured case (15 ``lid.status`` jid rows, 15 chats, 0 messages,
    0 media, no referrer outside ``chat.jid_row_id``) is prunable. Three
    variants that hold something are refused and counted instead.
    """
    path = build(
        tmp_path / "prune.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(10, "a@lid.status", server="lid.status"),  # empty: prunable
            jid_row(11, "b@lid.status", server="lid.status"),  # has a message
            jid_row(12, "c@lid.status", server="lid.status"),  # has media
            jid_row(13, "d@lid.status", server="lid.status"),  # referenced
            jid_row(14, "e@lid.status", server="lid.status"),  # no chat at all
            chat_row(100, 1, "Alice"),
            chat_row(110, 10, "empty"),
            chat_row(111, 11, "has message"),
            chat_row(112, 12, "has media"),
            chat_row(113, 13, "referenced"),
            msg_row(1, 100, "KEY-P1", sender_jid=1),
            msg_row(2, 111, "KEY-P2", sender_jid=11),
            msg_row(3, 100, "KEY-P3", sender_jid=1, message_type=1),
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, width) "
                "VALUES (?,?,?)",
                (3, 112, 10),
            ),
            (
                "INSERT INTO receipt_user (_id, message_row_id, "
                "receipt_user_jid_row_id) VALUES (?,?,?)",
                (1, 1, 13),
            ),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(prune_out_of_vocabulary_jids=True))
        after = rec.preflight()
    finally:
        rec.close()

    assert report.jids_pruned == 2  # jid 10 (empty chat) and jid 14 (no chat)
    assert report.jids_pruned_skipped == 3
    assert sorted(r[0] for r in query(path, "SELECT _id FROM jid")) == [
        1,
        11,
        12,
        13,
    ]
    assert sorted(r[0] for r in query(path, "SELECT _id FROM chat")) == [
        100,
        111,
        112,
        113,
    ]
    assert after.counts["jid_server_out_of_vocabulary"] == 3  # honestly reported
    assert query(path, "SELECT COUNT(*) FROM message") == [(3,)]
    # nothing was left pointing at a chat the prune deleted
    assert query(
        path,
        "SELECT COUNT(*) FROM message WHERE chat_row_id = 110 "
        "UNION ALL SELECT COUNT(*) FROM message_media WHERE chat_row_id = 110",
    ) == [(0,), (0,)]


def test_repair_rolls_back_the_whole_transaction_when_one_repair_fails(tmp_path):
    """A half-applied repair must never survive.

    Without an explicit rollback the exception propagates with the
    transaction still open, and ``close()``'s commit then PERSISTS the
    repairs that already ran. Forced here with a ``CHECK`` constraint that
    the sort_id renumbering (the last repair in the order) violates, so the
    status normalisation that ran before it must be undone.
    """
    path = build(
        tmp_path / "rollback.db",
        REPAIR_SCHEMA.replace(
            "    sort_id INTEGER\n);",
            "    sort_id INTEGER CHECK (sort_id < 100)\n);",
            1,
        ),
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-RB1", sender_jid=1, status=1, from_me=0),
            msg_row(2, 100, "KEY-RB2", sender_jid=1, sort_id=0),
            msg_row(3, 100, "KEY-RB3", sender_jid=1, sort_id=99),
        ),
    )
    rec = opened(path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            rec.repair(
                RepairOptions(
                    normalise_inbound_status=True, renumber_zero_sort_ids=True
                )
            )
    finally:
        rec.close()  # commits -- and must have nothing to commit

    assert query(path, "SELECT _id, status, sort_id FROM message ORDER BY _id") == [
        (1, 1, 1),  # the normalisation was rolled back, status still 1
        (2, 0, 0),  # and the renumbering never landed
        (3, 0, 99),
    ]


def test_repair_prune_is_a_noop_when_the_vocabulary_is_already_native(clean_db):
    """No out-of-vocabulary rows at all: the early exit."""
    rec = opened(clean_db)
    try:
        report = rec.repair(RepairOptions(prune_out_of_vocabulary_jids=True))
    finally:
        rec.close()
    assert report.applied == ["prune_out_of_vocabulary_jids"]
    assert report.jids_pruned == 0
    assert report.jids_pruned_skipped == 0


def test_repair_prune_is_a_noop_when_every_candidate_holds_content(tmp_path):
    """Candidates exist but none is prunable: the second early exit."""
    path = build(
        tmp_path / "noprune.db",
        REPAIR_SCHEMA,
        (
            jid_row(10, "a@lid.status", server="lid.status"),
            chat_row(110, 10, "has message"),
            msg_row(1, 110, "KEY-N1", sender_jid=10),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(prune_out_of_vocabulary_jids=True))
    finally:
        rec.close()
    assert report.jids_pruned == 0
    assert report.jids_pruned_skipped == 1
    assert query(path, "SELECT COUNT(*) FROM jid") == [(1,)]


def test_repair_backfill_receipt_server_timestamp_writes_the_native_minus_one(
    tmp_path,
):
    """``-1``, not ``0``: measured non-NULL in 603,486/603,486 native rows."""
    path = build(
        tmp_path / "receipt.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-R1", sender_jid=1, receipt_server_timestamp=None),
            msg_row(2, 100, "KEY-R2", sender_jid=1, receipt_server_timestamp=0),
            msg_row(3, 100, "KEY-R3", sender_jid=1, receipt_server_timestamp=5),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(backfill_receipt_server_timestamp=True))
    finally:
        rec.close()

    assert report.receipt_timestamps_backfilled == 1
    assert query(
        path, "SELECT _id, receipt_server_timestamp FROM message ORDER BY _id"
    ) == [(1, -1), (2, 0), (3, 5)]


def _two_cohort_fixture(tmp_path):
    """Two independent NULL cohorts, one provable and one not.

    * ``chat_row_id`` AND ``mime_type`` are NULL on row 4 alone, and constant
      where present (100, ``image/jpeg``): a group every column of which is
      proven.
    * ``is_offloaded`` AND ``width`` are NULL on row 3 alone; ``is_offloaded``
      is constant (0) but ``width`` varies (10/20/30): a group with one
      unprovable column.
    * ``file_path`` and ``height`` are never NULL: nothing to do.
    """
    rows = [jid_row(1, ALICE), chat_row(100, 1, "Alice")]
    rows += [
        msg_row(mid, 100, "KEY-C%d" % mid, sender_jid=1, message_type=1)
        for mid in range(1, 5)
    ]
    for mid, chat, mime, width, offloaded in (
        (1, 100, "image/jpeg", 10, 0),
        (2, 100, "image/jpeg", 20, 0),
        (3, 100, "image/jpeg", None, None),
        (4, None, None, 30, 0),
    ):
        rows.append(
            (
                "INSERT INTO message_media (message_row_id, chat_row_id, "
                "file_path, mime_type, width, height, is_offloaded) "
                "VALUES (?,?,?,?,?,?,?)",
                (mid, chat, "/m/%d.jpg" % mid, mime, width, 10, offloaded),
            )
        )
    return build(tmp_path / "twocohorts.db", REPAIR_SCHEMA, tuple(rows))


def test_repair_backfill_media_sentinels_fills_a_cohort_completely_or_not_at_all(
    tmp_path,
):
    """A provable group is filled; a group with one unprovable column is left whole.

    Filling only the provable half of a group (the first version did) dissolves
    the group: the remaining NULL column no longer shares its row-set with
    anything, so the next preflight goes silent while the gap is still there
    (adversarial review, 13.11.2026). All or nothing keeps the gap reported.
    On the real v5 store the question is moot -- none of the 15 cohort columns
    is constant (2 to 53,829 distinct values) -- so nothing is filled there.
    """
    path = _two_cohort_fixture(tmp_path)
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(backfill_media_sentinels=True))
        after = rec.preflight()
    finally:
        rec.close()

    assert report.media_cells_backfilled == 2  # chat_row_id + mime_type, row 4
    assert report.media_columns_unmappable == ["width"]
    assert query(
        path,
        "SELECT message_row_id, chat_row_id, mime_type, width, is_offloaded "
        "FROM message_media ORDER BY message_row_id",
    ) == [
        (1, 100, "image/jpeg", 10, 0),
        (2, 100, "image/jpeg", 20, 0),
        (3, 100, "image/jpeg", None, None),  # left whole: width is unprovable
        (4, 100, "image/jpeg", 30, 0),  # the proven group, filled
    ]
    # ...and the group it could not fill is still reported, with no flag.
    finding = {f.code: f for f in after.findings}[
        "message_media_null_in_populated_column"
    ]
    assert finding.count == 2
    assert finding.repair == ""
    assert "(is_offloaded, width)" in finding.detail


def test_preflight_media_finding_names_each_cohort_group_separately(tmp_path):
    """Two independent cohorts are two groups, not one row-set of four columns."""
    rec = opened(_two_cohort_fixture(tmp_path))
    try:
        report = rec.preflight()
    finally:
        rec.close()
    finding = {f.code: f for f in report.findings}[
        "message_media_null_in_populated_column"
    ]
    assert finding.count == 4
    assert "4 message_media column(s) in 2 group(s)" in finding.detail
    assert "(chat_row_id, mime_type); (is_offloaded, width)" in finding.detail
    assert "1 of 2 group(s) can be filled" in finding.detail
    assert finding.repair == "backfill_media_sentinels"


def test_repair_all_never_fills_a_media_cell_the_preflight_did_not_report(
    tmp_path,
):
    """The cohort is taken BEFORE any repair runs, not after the media drop.

    Reproduces the adversarial review's case (13.11.2026). ``width`` is NULL on
    rows {1, 4} and ``is_offloaded`` on {1}: no shared row-set, so the
    preflight reports nothing. Row 4 is a TEXT message, so ``--all`` first
    drops its media row; recomputed afterwards, both columns are NULL on {1}
    together and the first version filled ``is_offloaded`` -- a write the
    preflight never reported.
    """
    rows = [jid_row(1, ALICE), chat_row(100, 1, "Alice")]
    rows += [
        msg_row(mid, 100, "KEY-D%d" % mid, sender_jid=1, message_type=mtype)
        for mid, mtype in ((1, 1), (2, 1), (3, 1), (4, 0))
    ]
    rows += [
        media_row(1, 100, width=None, is_offloaded=None),
        media_row(2, 100, width=10, is_offloaded=0),
        media_row(3, 100, width=20, is_offloaded=0),
        media_row(4, 100, width=None, is_offloaded=0),  # impossible: type 0
    ]
    path = build(tmp_path / "dropfirst.db", REPAIR_SCHEMA, tuple(rows))
    rec = opened(path)
    try:
        before = rec.preflight()
        report = rec.repair(RepairOptions.everything())
    finally:
        rec.close()

    assert before.counts["message_media_null_in_populated_column"] == 0
    assert report.media_dropped == 1
    assert report.media_cells_backfilled == 0
    assert query(
        path,
        "SELECT width, is_offloaded FROM message_media WHERE message_row_id = 1",
    ) == [(None, None)]


def test_a_proven_constant_must_match_exactly_in_type_and_case(tmp_path):
    """``'Img'`` vs ``'IMG'`` and ``0`` vs ``0.0`` are two values, not one.

    ``COUNT(DISTINCT ...)`` honours a column's collation and compares numbers
    by value, so it called both pairs constant and the first version filled
    them (adversarial review, 13.11.2026). The real ``message_media`` declares
    no NOCASE column and types its columns, so this never fired on it -- but
    "proven" has to mean the same value, byte for byte and type for type.
    """
    path = build(
        tmp_path / "exact.db",
        REPAIR_SCHEMA
        + "ALTER TABLE message_media ADD COLUMN label TEXT COLLATE NOCASE;\n"
        + "ALTER TABLE message_media ADD COLUMN flag;\n",
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-E1", sender_jid=1, message_type=1),
            msg_row(2, 100, "KEY-E2", sender_jid=1, message_type=1),
            msg_row(3, 100, "KEY-E3", sender_jid=1, message_type=1),
            (
                "INSERT INTO message_media (message_row_id, label, flag) "
                "VALUES (?,?,?)",
                (1, "Img", 0),
            ),
            (
                "INSERT INTO message_media (message_row_id, label, flag) "
                "VALUES (?,?,?)",
                (2, "IMG", 0.0),
            ),
            (
                "INSERT INTO message_media (message_row_id, label, flag) "
                "VALUES (?,?,?)",
                (3, None, None),
            ),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(backfill_media_sentinels=True))
    finally:
        rec.close()

    assert report.media_cells_backfilled == 0
    assert report.media_columns_unmappable == ["flag", "label"]
    assert query(
        path, "SELECT label, flag FROM message_media WHERE message_row_id = 3"
    ) == [(None, None)]


def _native_null_fixture(tmp_path):
    """Two app-written media rows and one merged row, shaped like the v5 store.

    Rows 1-2 are app-written: ``is_offloaded`` is NULL on row 2 alone (its own
    NULL row-set -- native shape) and ``0`` where present. Row 3 is merged:
    ``width`` AND ``height`` are NULL on it alone -- the cohort -- and both
    vary where present (10/30, 20/40), so neither has a proven value.
    """
    return build(
        tmp_path / "nativenull.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-N1", sender_jid=1, message_type=1),
            msg_row(2, 100, "KEY-N2", sender_jid=1, message_type=1),
            msg_row(3, 100, "KEY-N3", sender_jid=1, message_type=1),
            media_row(1, 100, width=10, height=20, is_offloaded=0),
            media_row(2, 100, width=30, height=40, is_offloaded=None),
            media_row(3, 100, width=None, height=None, is_offloaded=0),
        ),
    )


def test_repair_backfill_media_sentinels_never_touches_a_column_outside_the_cohort(
    tmp_path,
):
    """A NULL the app's own writer produces is not a gap to fill.

    Regression for the real-data run of 2026-11-13. The first version filled
    every NULL in any column whose non-NULL values were all equal. On the
    campaign's v5 store that rewrote 287,657 cells in 65,831 WhatsApp-written
    media rows: ``metadata_url`` is NULL in 65,831 of the phone's 65,866 media
    rows and ``''`` in the other 35, so "every non-NULL value is ``''``"
    proves nothing about the NULLs. Only the cohort the preflight reports is
    a writer gap; every other cell must stay byte-identical.
    """
    path = _native_null_fixture(tmp_path)
    before = query(path, "SELECT * FROM message_media ORDER BY message_row_id")
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(backfill_media_sentinels=True))
    finally:
        rec.close()

    assert report.media_cells_backfilled == 0
    # the cohort varies: no proven value, so it is reported, not invented...
    assert report.media_columns_unmappable == ["height", "width"]
    # ...and is_offloaded -- constant where present, but outside the cohort --
    # is neither filled nor reported: it holds no defect to repair.
    assert query(path, "SELECT * FROM message_media ORDER BY message_row_id") == (
        before
    )


def test_preflight_media_finding_advertises_a_repair_only_when_one_can_fill(
    tmp_path,
):
    """No repair flag for a cohort without a proven value; the flag when it has one.

    On the real v5 store all 15 cohort columns vary natively (2 to 53,829
    distinct values), so ``--backfill-media-sentinels`` can fill none of them.
    The first version printed it as the fix anyway -- and printed it again
    after the repair had run: a recommendation that can never be satisfied.
    """
    rec = opened(_native_null_fixture(tmp_path))
    try:
        unprovable = rec.preflight()
    finally:
        rec.close()
    finding = {f.code: f for f in unprovable.findings}[
        "message_media_null_in_populated_column"
    ]
    assert finding.count == 2
    assert finding.repair == ""  # nothing can fill it without fabricating
    assert "no group holds a single proven value in every column" in (finding.detail)

    # The proven case still advertises the repair: height and is_offloaded are
    # NULL together on row 2 and constant (20, 0) where present.
    path = build(
        tmp_path / "provable.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-P1", sender_jid=1, message_type=1),
            msg_row(2, 100, "KEY-P2", sender_jid=1, message_type=1),
            media_row(1, 100, width=10, height=20, is_offloaded=0),
            media_row(2, 100, width=30, height=None, is_offloaded=None),
        ),
    )
    rec = opened(path)
    try:
        provable = rec.preflight()
    finally:
        rec.close()
    finding = {f.code: f for f in provable.findings}[
        "message_media_null_in_populated_column"
    ]
    assert finding.repair == "backfill_media_sentinels"
    assert "every group can be filled" in finding.detail


def test_media_cohort_requires_identical_null_rows_not_a_matching_fingerprint(
    tmp_path,
):
    """Columns whose NULL rows merely share ``(count, sum, min, max)`` are no cohort.

    The fingerprint is only a bucketing step. Now that the repair writes
    exactly the cohort, a collision would have it fill NULLs belonging to a
    different row-set, so the cohort is verified row by row. NULL rows
    {1,3,4,6} and {1,2,5,6} both fingerprint as (4, 14, 1, 6).
    """
    width_nulls, height_nulls = {1, 3, 4, 6}, {1, 2, 5, 6}
    path = build(
        tmp_path / "collide.db",
        REPAIR_SCHEMA,
        (jid_row(1, ALICE), chat_row(100, 1, "Alice"))
        + tuple(
            msg_row(mid, 100, "KEY-F%d" % mid, sender_jid=1, message_type=1)
            for mid in range(1, 8)
        )
        + tuple(
            media_row(
                mid,
                100,
                width=None if mid in width_nulls else 10,
                height=None if mid in height_nulls else 10,
            )
            for mid in range(1, 8)
        ),
    )
    rec = opened(path)
    try:
        pre = rec.preflight()
        report = rec.repair(RepairOptions(backfill_media_sentinels=True))
    finally:
        rec.close()

    assert pre.counts["message_media_null_in_populated_column"] == 0
    assert report.media_cells_backfilled == 0
    assert report.media_columns_unmappable == []


def test_repair_renumber_zero_sort_ids_spares_the_native_sentinel_row(tmp_path):
    """``_id = 1`` keeps ``sort_id = 0``; everything else gets a fresh key.

    Measured: the app-written v5 file has exactly one ``sort_id = 0`` row and
    it is ``_id = 1``. Renumbering it would INTRODUCE a divergence from
    native, so the repair must not.
    """
    path = build(
        tmp_path / "sortid.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "KEY-Z1", sender_jid=1, sort_id=0),
            msg_row(2, 100, "KEY-Z2", sender_jid=1, sort_id=0),
            msg_row(3, 100, "KEY-Z3", sender_jid=1, sort_id=0),
            msg_row(4, 100, "KEY-Z4", sender_jid=1, sort_id=42),
        ),
    )
    rec = opened(path)
    try:
        report = rec.repair(RepairOptions(renumber_zero_sort_ids=True))
        after = rec.preflight()
    finally:
        rec.close()

    assert report.sort_ids_renumbered == 2
    assert query(path, "SELECT _id, sort_id FROM message ORDER BY _id") == [
        (1, 0),  # the native sentinel row, untouched
        (2, 43),  # fresh keys continue from MAX(sort_id)
        (3, 44),
        (4, 42),
    ]
    assert after.counts["message_sort_id_zero"] == 0


def test_repair_renumber_zero_sort_ids_is_a_noop_when_only_the_sentinel_has_zero(
    clean_db,
):
    """Nothing to renumber: the early exit, and no gratuitous write."""
    before = query(clean_db, "SELECT _id, sort_id FROM message ORDER BY _id")
    rec = opened(clean_db)
    try:
        report = rec.repair(RepairOptions(renumber_zero_sort_ids=True))
    finally:
        rec.close()
    assert report.applied == ["renumber_zero_sort_ids"]
    assert report.sort_ids_renumbered == 0
    assert query(clean_db, "SELECT _id, sort_id FROM message ORDER BY _id") == before


def test_repair_options_everything_enables_every_declared_flag():
    """``everything()`` cannot drift from the dataclass's own field list."""
    opts = RepairOptions.everything()
    flags = {name for name, _needs in _repair_names()}
    assert flags == {f for f in vars(opts)}
    assert all(getattr(opts, name) is True for name in flags)
    assert all(getattr(RepairOptions(), name) is False for name in flags)


def test_repairs_and_checks_cross_reference_each_other(clean_db):
    """Every ``repair`` a finding names is a real, runnable repair flag.

    Guards the thing a reader cannot see: a finding that advertises a fix
    which does not exist would send an operator chasing a flag that is not
    there.
    """
    rec = opened(clean_db)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    flags = {name for name, _needs in _repair_names()}
    from Utility.reconciler import (
        _BARE_SYSTEM_CODE,
        _MEDIA_NULL_CODE,
        _PREFLIGHT_CHECKS,
        _TOOL_INDEX_CODE,
    )

    advertised = {c.repair for c in _PREFLIGHT_CHECKS if c.repair}
    # the two discovered checks advertise these when they fire
    advertised |= {"backfill_media_sentinels", "strip_tool_indexes"}
    assert advertised <= flags
    for name in flags:
        assert hasattr(Reconciler, "_repair_" + name)
    # and every check contributes exactly one key to counts
    assert set(report.counts) == {c.code for c in _PREFLIGHT_CHECKS} | {
        _MEDIA_NULL_CODE,
        _TOOL_INDEX_CODE,
        _BARE_SYSTEM_CODE,
    }


# ===========================================================================
# 7. Consolidation round 1: the three gaps an adversarial verifier measured
# ===========================================================================


def sha256_of(path):
    """sha256 of a file on disk -- the oracle for "was this file touched"."""
    import hashlib

    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        for block in iter(lambda: handle.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def index_names(path):
    """Every non-autoindex index name in ``path``."""
    return sorted(
        r[0]
        for r in query(
            path,
            "SELECT name FROM sqlite_master WHERE type='index' "
            "AND name NOT LIKE 'sqlite_autoindex%'",
        )
    )


# -- 7a. read-only mode: inspecting a payload must not rewrite it -----------


def test_the_default_constructor_really_does_mutate_the_target(clean_db):
    """The defect that makes ``read_only`` necessary, pinned in both states.

    Without this test the read-only mode below could pass for the wrong
    reason -- if the default constructor stopped writing, ``read_only``
    would be proving nothing. Measured on the campaign's real store:
    ``Reconciler(path)`` alone moved its sha256 and grew it by 16,384 bytes.
    """
    before = sha256_of(clean_db)
    before_indexes = index_names(clean_db)
    rec = Reconciler(clean_db)
    try:
        assert rec.read_only is False
        # the merge indexes exist while the handle is open...
        assert index_names(clean_db) == sorted(before_indexes + TOOL_INDEXES)
    finally:
        rec.close()

    assert sha256_of(clean_db) != before, (
        "the writable constructor no longer mutates the target -- "
        "read_only=True would then be guarding nothing"
    )
    # ...and since 14.11.2026 are dropped at close, so an existing store's
    # index set ends as it began. Its BYTES still moved (pages written, then
    # freed), which is why read_only=True stays necessary for inspection.
    assert index_names(clean_db) == before_indexes


def test_read_only_construction_plus_preflight_changes_not_one_byte(clean_db):
    """The fix: inspection never writes. The post-condition is the sha256."""
    before = sha256_of(clean_db)
    before_size = os.path.getsize(clean_db)
    before_indexes = index_names(clean_db)

    rec = Reconciler(clean_db, read_only=True)
    try:
        assert rec.read_only is True
        report = rec.preflight()
        # and the read-only handle is genuinely usable, not merely safe
        assert report.restorable is True
        assert rec.count_duplicate_pairs() == 0
        assert rec.jid_referrer_columns() == EXPECTED_REFERRERS
    finally:
        rec.close()

    assert sha256_of(clean_db) == before
    assert os.path.getsize(clean_db) == before_size
    assert index_names(clean_db) == before_indexes


@pytest.mark.parametrize("operation", ["ingest", "repair", "deduplicate_jids"])
def test_every_writing_method_refuses_on_a_read_only_handle(clean_db, operation):
    """A write attempt names itself instead of raising a SQLite error.

    ``sqlite3.OperationalError: attempt to write a readonly database`` is
    technically safe but tells the operator nothing about what to do.
    """
    before = sha256_of(clean_db)
    rec = Reconciler(clean_db, read_only=True)
    try:
        with pytest.raises(ValueError) as excinfo:
            if operation == "ingest":
                rec.ingest(clean_db)
            elif operation == "repair":
                rec.repair(RepairOptions.everything())
            else:
                rec.deduplicate_jids()
    finally:
        rec.close()

    message = str(excinfo.value)
    assert operation + "() writes to the target" in message
    assert "read-only" in message
    assert sha256_of(clean_db) == before


def test_read_only_repair_refuses_even_with_no_repairs_requested(clean_db):
    """``repair()`` on a read-only handle refuses before reading options.

    An empty ``repair()`` would otherwise "succeed" on a file it could
    never have written, which reads as a pass.
    """
    rec = Reconciler(clean_db, read_only=True)
    try:
        with pytest.raises(ValueError, match="repair.. writes to the target"):
            rec.repair()
    finally:
        rec.close()


def test_read_only_mode_never_creates_a_database(tmp_path):
    """A read-only open of a non-database is an error, not an invitation.

    The writable constructor bootstraps a fresh store at any path, which is
    right for ``reconcile`` and wrong for ``preflight``: a typo in a path
    would otherwise leave a brand-new empty "payload" on disk that passes
    every check.
    """
    missing = tmp_path / "nested" / "not_here.db"
    with pytest.raises(sqlite3.Error):
        Reconciler(str(missing), read_only=True)
    assert not missing.exists()
    assert not missing.parent.exists()


def test_read_only_close_writes_nothing_because_commit_is_a_no_op(clean_db):
    """``close()`` commits unconditionally, and on a read-only handle that
    is measured to be a no-op rather than assumed to be one.

    An ``if not self._read_only`` guard was written here first and then
    DELETED, because no mutation of it could change behaviour -- it was dead
    code that read like protection. What this test pins instead is the
    SQLite fact the unconditional commit now depends on, asserted three
    ways on a real ``?mode=ro`` connection, plus the only outcome that
    matters: the file's sha256.
    """
    before = sha256_of(clean_db)
    rec = Reconciler(clean_db, read_only=True)
    try:
        rec.preflight()
        # 1. an explicit BEGIN *is* accepted (measured: in_transaction goes
        #    True), so "there is never a transaction to commit" would be the
        #    wrong reason -- the real reason is below.
        rec._conn.execute("BEGIN")
        assert rec._conn.in_transaction is True
        # 2. every write inside it is refused at the VFS layer, so the
        #    transaction can never hold a change ...
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            rec._conn.execute("CREATE TABLE _wv_probe (x)")
        # 3. ... and committing that empty transaction raises nothing.
        rec._conn.commit()
    finally:
        rec.close()  # must not raise
    assert sha256_of(clean_db) == before


# -- 7b. the app's SECOND unique jid index ----------------------------------

#: ``jid`` rows sharing one (user, server, agent, device, type) 5-tuple while
#: carrying DISTINCT raw_strings. Measured in the campaign's v5 payload: 10
#: such groups, against 48 raw_string groups -- so a validator checking only
#: raw_string returned ``restorable=True`` on a payload the app's own
#: ``jid_key_new_index`` DDL rejects.
_JID_INSERT = (
    "INSERT INTO jid (_id, user, server, agent, type, raw_string, device) "
    "VALUES (?,?,?,?,?,?,?)"
)

JID_KEY_DUP_ROWS = (
    (_JID_INSERT, (1, "synthuser", "s.whatsapp.net", 0, 0, ALICE, 0)),
    (_JID_INSERT, (2, "synthuser", "s.whatsapp.net", 0, 0, ALICE + ".alt", 0)),
)

#: The app's own DDL, verbatim from its dex. Running it IS the gate.
JID_KEY_INDEX_DDL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS jid_key_new_index "
    "ON jid (user, server, agent, device, type)"
)
RAW_STRING_INDEX_DDL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS jid_raw_string_index ON jid (raw_string)"
)


def app_index_accepts(path, ddl):
    """Run the app's own ``CREATE UNIQUE INDEX`` and report whether it held.

    Not a proxy for the gate -- it IS the statement whose
    ``SQLiteConstraintException`` the importer catches and only logs.
    """
    con = sqlite3.connect(str(path))
    try:
        con.execute(ddl)
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        con.rollback()
        con.close()


def test_the_jid_key_index_blocker_is_found_and_the_apps_own_ddl_agrees(tmp_path):
    """Both states, on the app's own DDL rather than on a proxy."""
    path = build(tmp_path / "keydup.db", REPAIR_SCHEMA, JID_KEY_DUP_ROWS)

    # the raw_strings are DISTINCT, so the first blocker sees nothing ...
    assert duplicate_raw_strings(path) == []
    assert app_index_accepts(path, RAW_STRING_INDEX_DDL) is True
    # ... while the app's SECOND unique index rejects the very same file
    assert app_index_accepts(path, JID_KEY_INDEX_DDL) is False

    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()

    assert report.counts["jid_raw_string_duplicates"] == 0
    assert report.counts["jid_key_duplicates"] == 1
    assert [f.code for f in report.blockers] == ["jid_key_duplicates"]
    assert report.blockers[0].severity == SEV_BLOCKER
    assert report.blockers[0].repair == ""  # no silent merge of two contacts
    assert "jid_key_new_index" in report.blockers[0].detail
    assert report.restorable is False


def test_the_jid_key_index_blocker_is_silent_when_the_apps_ddl_succeeds(tmp_path):
    """The other state: distinct 5-tuples are not flagged."""
    rows = (
        JID_KEY_DUP_ROWS[0],
        (_JID_INSERT, (2, "synthother", "s.whatsapp.net", 0, 0, BOB, 0)),
    )
    path = build(tmp_path / "keyok.db", REPAIR_SCHEMA, rows)
    assert app_index_accepts(path, JID_KEY_INDEX_DDL) is True

    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    assert report.counts["jid_key_duplicates"] == 0
    assert report.blockers == []
    assert report.restorable is True


def test_a_null_in_the_jid_key_is_not_a_duplicate_because_unique_allows_it(
    tmp_path,
):
    """The NULL exclusion is not an oversight -- SQLite's UNIQUE permits it.

    Two rows whose 5-tuple is identical *except* that a member is NULL do
    NOT violate the index, because SQLite treats NULLs as distinct. Flagging
    them would be the false alarm this validator exists to avoid, so the
    app's own DDL is run here to prove the exclusion is correct rather than
    convenient.
    """
    rows = (
        (_JID_INSERT, (1, "synthuser", "s.whatsapp.net", None, 0, ALICE, 0)),
        (
            _JID_INSERT,
            (2, "synthuser", "s.whatsapp.net", None, 0, ALICE + ".alt", 0),
        ),
    )
    path = build(tmp_path / "keynull.db", REPAIR_SCHEMA, rows)
    # the app's own index ACCEPTS this file ...
    assert app_index_accepts(path, JID_KEY_INDEX_DDL) is True

    rec = opened(path)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    # ... so the validator must too
    assert report.counts["jid_key_duplicates"] == 0
    assert report.restorable is True


def test_dedupe_clears_the_jid_key_blocker_when_the_group_is_also_a_raw_dup(
    tmp_path,
):
    """The measured v5 case: all 10 5-tuple groups were raw_string dups too.

    So ``dedupe_jids`` happens to clear both indexes at once there. Asserted
    on the app's own two DDLs, before and after, because "both indexes now
    build" is the only statement that matters.
    """
    rows = (
        (_JID_INSERT, (1, "synthuser", "s.whatsapp.net", 0, 0, ALICE, 0)),
        (_JID_INSERT, (2, "synthuser", "s.whatsapp.net", 0, 0, ALICE, 0)),
        chat_row(100, 1, "Alice"),
        msg_row(1, 100, "KEY-A1", sender_jid=2),
    )
    path = build(tmp_path / "bothdup.db", REPAIR_SCHEMA, rows)
    assert app_index_accepts(path, RAW_STRING_INDEX_DDL) is False
    assert app_index_accepts(path, JID_KEY_INDEX_DDL) is False

    rec = opened(path)
    try:
        before = rec.preflight()
        assert before.counts["jid_raw_string_duplicates"] == 1
        assert before.counts["jid_key_duplicates"] == 1
        assert before.restorable is False
        rec.deduplicate_jids()
        after = rec.preflight()
    finally:
        rec.close()

    assert after.counts["jid_raw_string_duplicates"] == 0
    assert after.counts["jid_key_duplicates"] == 0
    assert after.restorable is True
    assert app_index_accepts(path, RAW_STRING_INDEX_DDL) is True
    assert app_index_accepts(path, JID_KEY_INDEX_DDL) is True


def test_an_unrunnable_jid_key_check_also_blocks_restorable(tmp_path):
    """A ``jid`` table without the key columns is NOT-CHECKED, never green."""
    path = str(tmp_path / "nokeycols.db")
    rec = Reconciler(path)
    try:
        # _JID_DDL declares all five, so the state has to be reached by
        # replacing the table -- which a caller holding a live handle can do.
        rec._conn.execute("DROP TABLE jid")
        rec._conn.execute("CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT)")
        rec._conn.commit()
        report = rec.preflight()
    finally:
        rec.close()

    codes = {f.code: f for f in report.not_checked}
    assert "jid_key_duplicates" in codes
    assert codes["jid_key_duplicates"].count == -1
    assert "jid.user" in codes["jid_key_duplicates"].detail
    assert "jid_key_duplicates" in [f.code for f in report.unchecked_blockers]
    assert report.restorable is False


# -- 7c. a jid pointer under a single-column PRIMARY KEY --------------------


def test_an_integer_primary_key_pointer_is_detected_as_a_unique_column(dup_db):
    """``PRAGMA index_list`` reports no index for a rowid alias.

    So the UNIQUE-index branch alone cannot see
    ``lid_display_name.lid_row_id INTEGER PRIMARY KEY`` -- the real shape of
    ``jid_map.lid_row_id`` in the app-written v5 file. Proven by asserting
    the pragma is genuinely blind to it, then that detection still works.
    """
    rec = opened(dup_db)
    try:
        listed = [
            r[1] for r in rec._conn.execute("PRAGMA index_list(lid_display_name)")
        ]
        assert listed == [], (
            "sqlite now reports an index for an INTEGER PRIMARY KEY, so this "
            "test no longer proves the PK branch is needed"
        )
        unique = rec._unique_pointer_columns(
            [("lid_display_name", "lid_row_id"), ("message", "sender_jid_row_id")]
        )
    finally:
        rec.close()

    assert ("lid_display_name", "lid_row_id") in unique
    assert ("message", "sender_jid_row_id") not in unique


def test_a_primary_key_collision_is_a_counted_skip_not_a_raised_error(tmp_path):
    """Collapsing into one PK column must be predicted, not discovered.

    Without the PK branch this group would reach the ``UPDATE`` and raise
    ``IntegrityError``, rolling back the whole repair -- safe, but it loses
    every other group's fix too.
    """
    rows = (
        jid_row(1, ALICE),
        jid_row(11, ALICE),
        jid_row(2, BOB),
        jid_row(12, BOB),
        chat_row(300, 2, "Bob"),
        # BOTH members of the ALICE group own a lid_display_name row, so
        # collapsing them would put two rows on lid_row_id = 1.
        (
            "INSERT INTO lid_display_name (lid_row_id, display_name) " "VALUES (?,?)",
            (1, "synth-a"),
        ),
        (
            "INSERT INTO lid_display_name (lid_row_id, display_name) " "VALUES (?,?)",
            (11, "synth-a-alt"),
        ),
    )
    path = build(tmp_path / "pkcollide.db", REPAIR_SCHEMA, rows)

    rec = opened(path)
    try:
        report = rec.deduplicate_jids()
    finally:
        rec.close()

    assert report.groups_found == 2
    assert report.collision_groups_skipped == 1  # ALICE refused
    assert report.groups_collapsed == 1  # BOB still fixed
    # the refused group is still visibly a duplicate, never silently "fixed"
    assert duplicate_raw_strings(path) == [(ALICE, 2)]
    # and both of its lid_display_name rows are byte-identical afterwards
    assert sorted(query(path, "SELECT lid_row_id FROM lid_display_name")) == [
        (1,),
        (11,),
    ]
    assert referrers_to_missing_jids(path, EXPECTED_REFERRERS) == {}


# ===========================================================================
# 9. Index hygiene -- a handle leaves an existing store's index set as found
# ===========================================================================

TOOL_INDEXES = [
    "idx_chat_jid_row_id",
    "idx_jid_raw_string",
    "idx_message_chat_row_id",
    "idx_message_key_id",
]


def _add_indexes(path, *ddl):
    """Run ``CREATE INDEX`` statements against ``path`` (an older run's leftovers)."""
    con = sqlite3.connect(str(path))
    try:
        for statement in ddl:
            con.execute(statement)
        con.commit()
    finally:
        con.close()


def test_the_tool_index_names_are_derived_from_the_ddl():
    """One source of truth for the names preflight and repair look for."""
    from Utility.reconciler import _TOOL_INDEX_NAMES

    assert sorted(_TOOL_INDEX_NAMES) == TOOL_INDEXES


def test_a_writable_handle_leaves_an_existing_store_index_set_as_found(clean_db):
    """The merge indexes live as long as the handle, then go again.

    Measured 2026-11-13: the phone's own store and the v5 payload carry 0
    explicit indexes, and a writable ``wv.py repair`` left these 4 behind in
    both (+43.9 MB on the phone's 724 MB store) -- a shape WhatsApp never
    writes, found only because the real-data gate was extended to schema
    objects after its row check had passed.
    """
    before = index_names(clean_db)
    rec = Reconciler(clean_db)
    try:
        during = index_names(clean_db)
    finally:
        rec.close()

    assert during == sorted(before + TOOL_INDEXES)  # the merge still has them
    assert index_names(clean_db) == before


def test_preflight_reports_the_tool_indexes_that_will_remain(tmp_path, clean_db):
    """Leftovers from an older run, and a bootstrapped store's own, are reported."""
    _add_indexes(clean_db, "CREATE INDEX idx_jid_raw_string ON jid (raw_string)")

    reports = []
    for read_only in (True, False):
        rec = Reconciler(clean_db, read_only=read_only)
        try:
            reports.append(rec.preflight())
        finally:
            rec.close()
    for report in reports:
        finding = {f.code: f for f in report.findings}["tool_indexes_present"]
        assert finding.count == 1
        assert finding.severity == SEV_DEFECT
        assert finding.repair == "strip_tool_indexes"
        assert "idx_jid_raw_string" in finding.detail
        assert report.restorable is True  # a divergence, not an import blocker
    # the leftover survives the writable handle; the 3 it created do not
    assert index_names(clean_db) == ["idx_jid_raw_string"]

    fresh = Reconciler(str(tmp_path / "fresh.db"))
    try:
        bootstrapped = fresh.preflight()
    finally:
        fresh.close()
    # a store this handle bootstrapped keeps its indexes -- so they count
    assert bootstrapped.counts["tool_indexes_present"] == 4


def test_repair_strip_tool_indexes_drops_only_this_tools_indexes(clean_db):
    """Ours go; an index the owner made stays -- even one that borrows a name.

    Identity is the full definition, not the name: the owner's
    ``idx_chat_jid_row_id ON chat (subject)`` is not this tool's index
    (second adversarial review, 14.11.2026).
    """
    _add_indexes(
        clean_db,
        "CREATE INDEX idx_jid_raw_string ON jid (raw_string)",
        "CREATE INDEX idx_message_key_id ON message (key_id)",
        "CREATE INDEX owner_index ON message (timestamp)",
        "CREATE INDEX idx_chat_jid_row_id ON chat (subject)",  # owner's, same name
    )
    rec = Reconciler(clean_db)
    try:
        report = rec.repair(RepairOptions(strip_tool_indexes=True))
        after = rec.preflight()
    finally:
        rec.close()

    assert report.applied == ["strip_tool_indexes"]
    assert report.tool_indexes_stripped == ["idx_jid_raw_string", "idx_message_key_id"]
    assert after.counts["tool_indexes_present"] == 0
    assert index_names(clean_db) == ["idx_chat_jid_row_id", "owner_index"]


def test_repair_strip_tool_indexes_on_a_bootstrapped_store_drops_all_four(tmp_path):
    """A store this tool created keeps its indexes -- unless told otherwise."""
    target = str(tmp_path / "fresh.db")
    rec = Reconciler(target)
    try:
        report = rec.repair(RepairOptions(strip_tool_indexes=True))
    finally:
        rec.close()
    assert report.tool_indexes_stripped == TOOL_INDEXES
    assert index_names(target) == []


# ===========================================================================
# 10. Group-sender backfill -- from a store that still holds the sender
#
# Measured 2026-11-13 on the campaign's v5 payload: 2,779 merged incoming
# group messages carried sender_jid_row_id NULL (the phone's own store: 0).
# 1,069 system messages match the iPhone ChatStorage by key_id (and agree
# 1,069/1,069 with the earlier Android lineage); 1,710 texts were RE-KEYED by
# a converter and match only by content -- same group, same instant (+-1 s),
# same text -- each with exactly one candidate. Every identifier below is a
# synthetic placeholder.
# ===========================================================================

LID_A, LID_B, LID_C, LID_STRANGER = "111@lid", "222@lid", "333@lid", "999@lid"
OTHER_GROUP = "8765-4321@g.us"
APPLE_EPOCH = 978307200

IOS_SCHEMA = """
CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID VARCHAR);
CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID VARCHAR);
CREATE TABLE ZWAMESSAGE (
    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER,
    ZISFROMME INTEGER, ZSTANZAID VARCHAR, ZMESSAGEDATE TIMESTAMP, ZTEXT VARCHAR);
"""


def _sender_target(tmp_path, messages, extra=()):
    """A merged store: group chat 100, one-to-one chat 200, three lids.

    Its jid row ids differ from every reference's, so a backfill that matched
    senders by row id instead of by raw_string would put the wrong author on.
    """
    return build(
        tmp_path / "target.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(5, GROUP, server="g.us"),
            jid_row(6, LID_A, server="lid"),
            jid_row(7, LID_B, server="lid"),
            jid_row(8, LID_C, server="lid"),
            chat_row(100, 5, "Group"),
            chat_row(200, 1, "Alice"),
        )
        + tuple(extra)
        + tuple(messages),
    )


def _android_reference(tmp_path, messages, schema=REPAIR_SCHEMA):
    """The same group in an Android store (chat 900, its own jid row ids)."""
    return build(
        tmp_path / "reference.db",
        schema,
        (
            jid_row(41, GROUP, server="g.us"),
            jid_row(46, LID_A, server="lid"),
            jid_row(47, LID_B, server="lid"),
            jid_row(48, LID_C, server="lid"),
            jid_row(49, LID_STRANGER, server="lid"),
            chat_row(900, 41, "Group"),
        )
        + tuple(messages),
    )


def _ios_row(pk, chat_pk, member_pk, stanza, apple_seconds, text):
    """An ``INSERT`` pair for one ZWAMESSAGE row (incoming)."""
    return (
        "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZGROUPMEMBER, ZISFROMME, "
        "ZSTANZAID, ZMESSAGEDATE, ZTEXT) VALUES (?,?,?,0,?,?,?)",
        (pk, chat_pk, member_pk, stanza, apple_seconds, text),
    )


def senders(path):
    """``{message _id: sender_jid_row_id}``."""
    return dict(query(path, "SELECT _id, sender_jid_row_id FROM message"))


def test_backfill_group_senders_from_an_android_store(tmp_path):
    """Key match first, content match second; every skip is named."""
    target = _sender_target(
        tmp_path,
        (
            msg_row(1, 100, "K1"),  # key match -> LID_A
            msg_row(2, 100, "K2", sender_jid=7),  # attributed: never overwritten
            msg_row(3, 100, "K3", from_me=1),  # own message: not a candidate
            msg_row(4, 200, "K4"),  # one-to-one chat: not a candidate
            msg_row(5, 100, "K5"),  # the reference has no sender either
            msg_row(6, 100, "K6", timestamp=50_000),  # re-keyed: content match
            msg_row(7, 100, "K7"),  # nowhere in the reference
            msg_row(8, 100, "K8"),  # two reference rows, two senders
            msg_row(9, 100, "K9"),  # sender not in the target's jid table
            msg_row(10, 100, "K10"),  # sender's raw_string is two jid rows here
        ),
        # a second jid row for LID_C: the target cannot say which one it is
        extra=(jid_row(9, LID_C, server="lid"),),
    )
    reference = _android_reference(
        tmp_path,
        (
            msg_row(1, 900, "K1", sender_jid=46),
            msg_row(2, 900, "K2", sender_jid=46),
            msg_row(5, 900, "K5", sender_jid=0),
            msg_row(6, 900, "ORIG-6", sender_jid=47, timestamp=50_400),
            msg_row(18, 900, "K8", sender_jid=46),
            msg_row(28, 900, "K8", sender_jid=47),
            msg_row(9, 900, "K9", sender_jid=49),
            msg_row(10, 900, "K10", sender_jid=48),
        ),
    )
    assert Reconciler.sender_reference_kind(reference) == "android"
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
        again = rec.backfill_group_senders(reference)
    finally:
        rec.close()

    assert report.reference_kind == "android"
    assert (report.candidates, report.filled_by_key, report.filled_by_content) == (
        7,
        1,
        1,
    )
    assert report.filled == 2
    assert report.reference_without_sender == 1
    assert report.no_match == 1
    assert report.ambiguous == 2  # K8 (two senders) and K10 (two jid rows)
    assert report.sender_jid_absent == 1
    assert senders(target) == {
        1: 6,  # LID_A, mapped by raw_string (the reference row id is 46)
        2: 7,
        3: None,
        4: None,
        5: None,
        6: 7,  # LID_B, by content
        7: None,
        8: None,
        9: None,
        10: None,
    }
    # idempotent: what it filled is no longer a candidate, the rest stay put
    assert (again.candidates, again.filled) == (5, 0)


def test_backfill_group_senders_from_an_iphone_chatstorage(tmp_path):
    """iPhone stores: ZSTANZAID for the key, ZGROUPMEMBER for the sender."""
    t_ms = 1_700_000_000_000
    d = t_ms / 1000 - APPLE_EPOCH
    target = _sender_target(
        tmp_path,
        (
            msg_row(1, 100, "S1", message_type=7),  # system message: by key
            msg_row(2, 100, "RK-2", timestamp=t_ms),  # re-keyed: by content
            msg_row(3, 100, "RK-3", timestamp=t_ms),  # 5 s off: no match
            msg_row(4, 100, "RK-4", timestamp=t_ms),  # other text: no match
            msg_row(5, 100, "RK-5", timestamp=t_ms),  # two candidates: ambiguous
            msg_row(6, 100, "RK-6", timestamp=t_ms),  # no member on the iPhone
            msg_row(7, 100, "RK-7", timestamp=t_ms),  # member unknown here
            msg_row(8, 100, "RK-8", timestamp=t_ms),  # only in another group
        ),
    )
    reference = build(
        tmp_path / "ChatStorage.sqlite",
        IOS_SCHEMA,
        (
            ("INSERT INTO ZWACHATSESSION VALUES (?,?)", (1, GROUP)),
            ("INSERT INTO ZWACHATSESSION VALUES (?,?)", (2, OTHER_GROUP)),
            ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (1, LID_A)),
            ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (2, LID_B)),
            ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (3, LID_STRANGER)),
            _ios_row(1, 1, 1, "S1", d, None),
            _ios_row(2, 1, 2, "ORIG-2", d + 0.4, "text-2"),
            _ios_row(3, 1, 1, "ORIG-3", d + 5, "text-3"),
            _ios_row(4, 1, 1, "ORIG-4", d, "other"),
            _ios_row(5, 1, 1, "ORIG-5a", d, "text-5"),
            _ios_row(6, 1, 2, "ORIG-5b", d, "text-5"),
            _ios_row(7, 1, None, "ORIG-6", d, "text-6"),
            _ios_row(8, 1, 3, "ORIG-7", d, "text-7"),
            _ios_row(9, 2, 1, "ORIG-8", d, "text-8"),
        ),
    )
    assert Reconciler.sender_reference_kind(reference) == "ios"
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()

    assert report.reference_kind == "ios"
    assert report.candidates == 8
    assert (report.filled_by_key, report.filled_by_content) == (1, 1)
    assert report.no_match == 3
    assert report.ambiguous == 1
    assert report.reference_without_sender == 1
    assert report.sender_jid_absent == 1
    filled = {k: v for k, v in senders(target).items() if v is not None}
    assert filled == {1: 6, 2: 7}


def test_backfill_group_senders_without_a_text_column_matches_by_key_only(
    tmp_path,
):
    """An older reference with no text cannot prove a content match."""
    target = _sender_target(
        tmp_path,
        (msg_row(1, 100, "K1"), msg_row(6, 100, "K6", timestamp=50_000)),
    )
    reference = _android_reference(
        tmp_path,
        (
            (
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "sender_jid_row_id, timestamp) VALUES (?,?,?,?,?,?)",
                (1, 900, 0, "K1", 46, 1000),
            ),
            (
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "sender_jid_row_id, timestamp) VALUES (?,?,?,?,?,?)",
                (6, 900, 0, "ORIG-6", 47, 50_000),
            ),
        ),
        schema=REPAIR_SCHEMA.replace("    text_data TEXT,\n", "", 1),
    )
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    assert (report.filled_by_key, report.filled_by_content, report.no_match) == (
        1,
        0,
        1,
    )


def test_backfill_group_senders_rejects_an_unrecognised_reference(tmp_path):
    """Named refusal, nothing changed, and nothing left attached."""
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    reference = build(tmp_path / "other.db", "CREATE TABLE notes (body TEXT);")
    with pytest.raises(ValueError, match="neither an Android msgstore"):
        Reconciler.sender_reference_kind(reference)
    rec = opened(target)
    try:
        with pytest.raises(ValueError, match="neither an Android msgstore"):
            rec.backfill_group_senders(reference)
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
    finally:
        rec.close()
    assert "wv_ref" not in attached
    assert senders(target) == {1: None}


def test_backfill_group_senders_refuses_a_read_only_handle(tmp_path):
    """It writes, so a read-only handle must say so instead of trying."""
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    rec = Reconciler(target, read_only=True)
    try:
        with pytest.raises(ValueError, match="read-only"):
            rec.backfill_group_senders(target)
    finally:
        rec.close()


def test_backfill_group_senders_names_what_the_target_lacks(tmp_path):
    """No guessing on a target that cannot say which chats are groups."""
    target = build(
        tmp_path / "noserver.db",
        """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY, chat_row_id INTEGER, key_id TEXT,
            from_me INTEGER, sender_jid_row_id INTEGER, timestamp INTEGER,
            text_data TEXT);
        CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY);
        """,
    )
    reference = _android_reference(tmp_path, ())
    rec = opened(target)
    try:
        with pytest.raises(ValueError, match=r"target lacks jid\.server"):
            rec.backfill_group_senders(reference)
    finally:
        rec.close()


def _as_wal(path):
    """Switch an existing store to WAL mode (a clean close leaves no sidecar)."""
    con = sqlite3.connect(str(path))
    try:
        assert con.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    finally:
        con.close()
    return path


def test_read_only_opens_create_nothing_next_to_a_wal_mode_store(tmp_path):
    """Preflight, the reference check and the backfill's ATTACH: no -wal, no -shm.

    Measured 14.11.2026: this module's ``?mode=ro`` open of the iPhone
    ``ChatStorage.sqlite`` (WAL mode) left ``ChatStorage.sqlite-wal`` and
    ``-shm`` in an archive folder meant to stay byte-identical (found by the
    second adversarial review; the two files were moved out again).
    """
    archive = tmp_path / "archive"
    archive.mkdir()
    reference = build(
        archive / "ChatStorage.sqlite",
        IOS_SCHEMA,
        (
            ("INSERT INTO ZWACHATSESSION VALUES (?,?)", (1, GROUP)),
            ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (1, LID_A)),
            _ios_row(1, 1, 1, "K1", 0.0, None),
        ),
    )
    payload = _as_wal(build(archive / "payload.db", REPAIR_SCHEMA))
    before = sorted(p.name for p in archive.iterdir())
    _as_wal(reference)

    assert Reconciler.sender_reference_kind(reference) == "ios"
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    rec = opened(target)
    try:
        assert rec.backfill_group_senders(reference).filled == 1
    finally:
        rec.close()
    ro = Reconciler(payload, read_only=True)
    try:
        ro.preflight()
    finally:
        ro.close()

    assert sorted(p.name for p in archive.iterdir()) == before


def test_preflight_reports_incoming_group_messages_with_no_sender(tmp_path):
    """NULL senders on incoming group messages: counted, and the fix is named."""
    target = _sender_target(
        tmp_path,
        (
            msg_row(1, 100, "K1"),  # counted
            msg_row(2, 100, "K2"),  # counted
            msg_row(3, 100, "K3", sender_jid=0),  # native's own 0: not counted
            msg_row(4, 100, "K4", from_me=1),  # own message: not counted
            msg_row(5, 200, "K5"),  # one-to-one chat: not counted
            msg_row(6, 100, "K6", sender_jid=6),  # attributed
        ),
    )
    rec = opened(target)
    try:
        report = rec.preflight()
    finally:
        rec.close()
    finding = {f.code: f for f in report.findings}["message_group_sender_missing"]
    assert finding.count == 2
    assert finding.severity == SEV_DEFECT
    assert finding.repair == ""  # no boolean fix: the sender must come from a store
    assert "--backfill-group-senders-from" in finding.detail


def _text_msg(mid, chat, key, text, ts, sender=None, from_me=0):
    """An incoming text message with explicit text and timestamp."""
    return (
        "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
        "sender_jid_row_id, status, timestamp, received_timestamp, "
        "receipt_server_timestamp, message_type, text_data, sort_id) "
        "VALUES (?,?,?,?,?,0,?,?,-1,0,?,?)",
        (mid, chat, from_me, key, sender, ts, ts, text, mid),
    )


def test_backfill_never_writes_a_sender_that_would_duplicate_a_message_key(
    tmp_path,
):
    """Two rows of one message must not end up identical, key and sender alike.

    A restored duplicate ``(chat_row_id, from_me, key_id, sender_jid_row_id)``
    would break a UNIQUE message-key index if the importer builds one -- not
    established from the APK, so this is cheap insurance: such a write is
    counted, not made (second adversarial review, 14.11.2026). The v5 payload
    has 0 such twins, so the real run is unaffected.
    """
    target = _sender_target(
        tmp_path,
        (
            msg_row(1, 100, "K1", sender_jid=6),  # attributed to LID_A
            msg_row(2, 100, "K1"),  # its NULL-sender twin
            msg_row(3, 100, "K3"),  # two NULL twins of each other
            msg_row(4, 100, "K3"),
        ),
    )
    reference = _android_reference(
        tmp_path,
        (msg_row(1, 900, "K1", sender_jid=46), msg_row(3, 900, "K3", sender_jid=47)),
    )
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    assert (report.candidates, report.filled, report.key_collision) == (3, 1, 2)
    assert senders(target) == {1: 6, 2: None, 3: 7, 4: None}


def test_a_content_match_never_borrows_another_messages_reference_row(tmp_path):
    """An incomplete reference must not hand one message's author to another.

    The target holds a re-keyed "ok" (author unknown) and Bob's own "ok" half
    a second later, still under its original key. The reference lacks the
    first, so its only content candidate is Bob's row -- which already belongs
    to Bob's message in the target (second adversarial review, 14.11.2026).
    """
    t = 1_700_000_000_000
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "RK-1", "ok", t),
            _text_msg(2, 100, "KB", "ok", t + 500, sender=7),
        ),
    )
    reference = _android_reference(
        tmp_path, (_text_msg(2, 900, "KB", "ok", t + 500, sender=47),)
    )
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    # Named, not hidden under "no match": on the real v5 payload this case is
    # 1,709 re-keyed DUPLICATES of messages the merge also holds under their
    # original iPhone id (measured 14.11.2026).
    assert (report.candidates, report.filled, report.no_match) == (1, 0, 0)
    assert report.duplicate_suspected == 1
    assert senders(target) == {1: None, 2: 7}


def test_two_messages_cannot_take_their_author_from_one_reference_row(tmp_path):
    """A content match is one-to-one: a shared reference row proves neither."""
    t = 1_700_000_000_000
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "RK-1", "ok", t),
            _text_msg(2, 100, "RK-2", "ok", t + 300),
        ),
    )
    reference = _android_reference(
        tmp_path, (_text_msg(5, 900, "ORIG-5", "ok", t + 100, sender=46),)
    )
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    assert (report.candidates, report.filled, report.ambiguous) == (2, 0, 2)


def test_an_android_reference_row_with_null_from_me_counts_as_incoming(tmp_path):
    """Same rule as the iPhone side, where ZISFROMME NULL is not 'from me'."""
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    reference = _android_reference(
        tmp_path, (_text_msg(1, 900, "K1", "t", 1000, sender=46, from_me=None),)
    )
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    assert (report.filled_by_key, senders(target)) == (1, {1: 6})


# ===========================================================================
# 11. Failure paths -- found by the second adversarial review (14.11.2026)
# ===========================================================================


def _zero_root_page(path, table):
    """Overwrite ``table``'s root page with zeros: a damaged page, on purpose."""
    con = sqlite3.connect(str(path))
    try:
        page_size = con.execute("PRAGMA page_size").fetchone()[0]
        root = con.execute(
            "SELECT rootpage FROM sqlite_master WHERE name = ?", (table,)
        ).fetchone()[0]
    finally:
        con.close()
    with open(str(path), "r+b") as handle:
        handle.seek((root - 1) * page_size)
        handle.write(b"\x00" * page_size)


def test_close_closes_and_names_the_fix_when_a_reader_blocks_the_index_drop(
    clean_db,
):
    """A concurrent reader must not leak the connection or hide what is left."""
    rec = Reconciler(clean_db)
    reader = sqlite3.connect(clean_db)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM jid").fetchone()  # holds SHARED
        rec._conn.execute("PRAGMA busy_timeout = 50")
        with pytest.raises(sqlite3.OperationalError, match="strip-tool-indexes"):
            rec.close()
        with pytest.raises(sqlite3.ProgrammingError):
            rec._conn.execute("SELECT 1")  # closed, not leaked
    finally:
        reader.rollback()
        reader.close()
    assert index_names(clean_db) == TOOL_INDEXES  # left behind -- and said so


def test_a_constructor_that_fails_midway_leaves_no_merge_index_behind(tmp_path):
    """Each CREATE INDEX autocommits; a later failure must take them back."""
    path = build(
        tmp_path / "damaged.db",
        REPAIR_SCHEMA,
        (jid_row(1, ALICE), chat_row(100, 1, "Alice"), msg_row(1, 100, "K1")),
    )
    _zero_root_page(path, "message")  # jid + chat indexes build, message fails
    with pytest.raises(sqlite3.DatabaseError):
        Reconciler(path)
    assert index_names(path) == []


def test_an_interrupt_during_the_sender_backfill_rolls_back_and_detaches(
    tmp_path, monkeypatch
):
    """Ctrl-C propagates as itself; nothing written, nothing left attached."""
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    reference = _android_reference(tmp_path, (msg_row(1, 900, "K1", sender_jid=46),))

    def interrupted(self, report):
        raise KeyboardInterrupt

    monkeypatch.setattr(Reconciler, "_resolve_group_senders", interrupted)
    rec = opened(target)
    try:
        with pytest.raises(KeyboardInterrupt):
            rec.backfill_group_senders(reference)
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
        scratch = rec._conn.execute(
            "SELECT name FROM temp.sqlite_master WHERE name LIKE '_wv_sender%'"
        ).fetchall()
    finally:
        rec.close()
    assert "wv_ref" not in attached
    assert scratch == []
    assert senders(target) == {1: None}


def test_an_interrupt_mid_repair_is_rolled_back_not_committed_at_close(
    tmp_path, monkeypatch
):
    """``except Exception`` let Ctrl-C through un-rolled-back; close() then
    COMMITTED the half-applied repair."""
    path = build(
        tmp_path / "interrupted.db",
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            chat_row(100, 1, "Alice"),
            msg_row(1, 100, "K1", message_type=0),
            media_row(1, 100),  # impossible: dropped by the first repair
            msg_row(2, 100, "K2", status=1, from_me=0),
        ),
    )

    def interrupted(self, report):
        raise KeyboardInterrupt

    monkeypatch.setattr(Reconciler, "_repair_normalise_inbound_status", interrupted)
    rec = opened(path)
    try:
        with pytest.raises(KeyboardInterrupt):
            rec.repair(
                RepairOptions(drop_impossible_media=True, normalise_inbound_status=True)
            )
    finally:
        rec.close()
    assert query(path, "SELECT COUNT(*) FROM message_media") == [(1,)]


def test_a_handle_that_must_not_bootstrap_refuses_a_non_msgstore(tmp_path):
    """Swapped paths must not turn an iPhone ChatStorage into a msgstore."""
    other = build(tmp_path / "ChatStorage.sqlite", IOS_SCHEMA)
    before = sha256_of(other)
    with pytest.raises(ValueError, match="not a msgstore"):
        Reconciler(other, bootstrap=False)
    assert sha256_of(other) == before
    missing = tmp_path / "absent.db"
    with pytest.raises(ValueError, match="does not exist"):
        Reconciler(str(missing), bootstrap=False)
    assert not missing.exists()


# ===========================================================================
# 12. Re-keyed duplicates -- removal, and the zero-loss proof that survives it
# ===========================================================================
#
# Measured 14.11.2026 on the campaign's v5 payload: 1,709 incoming group
# messages are second copies of iPhone messages the merge ALSO holds under
# their original id (a converter re-keyed them and dropped the sender); 1,603
# carry text identical to their original -- and the identical instant, to the
# millisecond, in all 1,603 pairs. The owner approved removing those. A copy
# is removed only when the reference ties it to exactly one original that
# carries the reference row's key, text and instant agree exactly, and nothing
# in the store points at the copy. Content cannot prove identity: a message
# the reference lacks that has an identical twin at the identical millisecond
# would be taken for a copy -- the reference must be the store the copies were
# converted from.

DUP_T = 1_700_000_000_000
REFERENCE_KINDS = ("ios", "android")


def _dup_reference(tmp_path, kind, rows, other=()):
    """A reference store of ``kind`` holding ``rows`` in GROUP.

    ``rows`` and ``other`` (rows in OTHER_GROUP) are
    ``(pk, member, key, offset_ms, text)``; member 1 is LID_A, 2 is LID_B.
    """
    if kind == "ios":
        return build(
            tmp_path / "ChatStorage.sqlite",
            IOS_SCHEMA,
            (
                ("INSERT INTO ZWACHATSESSION VALUES (?,?)", (1, GROUP)),
                ("INSERT INTO ZWACHATSESSION VALUES (?,?)", (2, OTHER_GROUP)),
                ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (1, LID_A)),
                ("INSERT INTO ZWAGROUPMEMBER VALUES (?,?)", (2, LID_B)),
            )
            + tuple(
                _ios_row(pk, chat, m, key, (DUP_T + off) / 1000 - APPLE_EPOCH, text)
                for chat, spec in ((1, rows), (2, other))
                for pk, m, key, off, text in spec
            ),
        )
    return build(
        tmp_path / "reference.db",
        REPAIR_SCHEMA,
        (
            jid_row(41, GROUP, server="g.us"),
            jid_row(42, OTHER_GROUP, server="g.us"),
            jid_row(46, LID_A, server="lid"),
            jid_row(47, LID_B, server="lid"),
            chat_row(900, 41, "Group"),
            chat_row(901, 42, "Other"),
        )
        + tuple(
            _text_msg(pk, chat, key, text, DUP_T + off, sender=45 + m)
            for chat, spec in ((900, rows), (901, other))
            for pk, m, key, off, text in spec
        ),
    )


def message_ids(path):
    """Sorted message ``_id`` list."""
    return [r[0] for r in query(path, "SELECT _id FROM message ORDER BY _id")]


def _dup_fixture(tmp_path, kind):
    """One removable copy and one of every reason to keep a copy."""
    t = DUP_T
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "ORIG-1", "hello", t, sender=6),
            _text_msg(2, 100, "RK-2", "hello", t),  # REMOVED
            _text_msg(3, 100, "ORIG-3", None, t),  # bare event stub
            _text_msg(4, 100, "RK-4", "subject", t),  # kept: text differs
            _text_msg(5, 100, "ORIG-5", "late", t + 1, sender=6),
            _text_msg(6, 100, "RK-6", "late", t),  # kept: 1 ms from its original
            _text_msg(7, 100, "ORIG-7", "ok", t, sender=6),
            _text_msg(8, 100, "ORIG-8", "ok", t + 200, sender=7),
            _text_msg(9, 100, "RK-9", "ok", t + 100),  # kept: two reference rows
            _text_msg(10, 100, "ORIG-10", "pinned", t, sender=6),
            _text_msg(11, 100, "RK-11", "pinned", t),  # kept: a receipt row
            _text_msg(12, 100, "RK-12", "twice", t),  # kept: shares its
            _text_msg(13, 100, "RK-13", "twice", t + 300),  # reference row
            _text_msg(14, 100, "ORIG-14", "twice", t, sender=6),
            _text_msg(15, 100, "RK-15", "orphan", t),  # no reference row
            _text_msg(16, 200, "RK-16", "hello", t),  # not a group
            _text_msg(17, 100, "RK-17", "hello", t, from_me=1),  # own message
            _text_msg(18, 100, "ORIG-18", "react", t, sender=6),
            _text_msg(19, 100, "RK-19", "react", t),  # kept: a reaction's parent
            _text_msg(20, 100, "ORIG-20", "nokey", t, sender=6),
            _text_msg(21, 100, None, "nokey", t),  # kept: the copy has no key
            _text_msg(22, 100, "ORIG-22", "known", t, sender=6),
            _text_msg(23, 100, "RK-23", "known", t),  # kept: reference knows its key
            (
                "INSERT INTO receipt_user (_id, message_row_id, "
                "receipt_user_jid_row_id) VALUES (1, 11, 6)",
                (),
            ),
            (
                "CREATE TABLE message_add_on "
                "(_id INTEGER PRIMARY KEY, parent_message_row_id INTEGER)",
                (),
            ),
            ("INSERT INTO message_add_on VALUES (1, 19)", ()),
        ),
    )
    reference = _dup_reference(
        tmp_path,
        kind,
        (
            (1, 1, "ORIG-1", 400, "hello"),
            (3, 1, "ORIG-3", 0, "subject"),
            (5, 1, "ORIG-5", 0, "late"),
            (7, 1, "ORIG-7", 0, "ok"),
            (8, 2, "ORIG-8", 200, "ok"),
            (10, 1, "ORIG-10", 0, "pinned"),
            (14, 1, "ORIG-14", 100, "twice"),
            (18, 1, "ORIG-18", 0, "react"),
            (20, 1, "ORIG-20", 0, "nokey"),
            (22, 1, "ORIG-22", 0, "known"),
        ),
        other=((40, 1, "RK-23", 90_000, "elsewhere"),),
    )
    return target, reference


@pytest.mark.parametrize("kind", REFERENCE_KINDS)
def test_drop_rekeyed_duplicates_removes_only_proven_copies(tmp_path, kind):
    """One copy proven and removed; every other copy kept, with its reason."""
    target, reference = _dup_fixture(tmp_path, kind)
    assert Reconciler.duplicate_reference_kind(reference) == kind
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
        again = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()

    assert report.reference_kind == kind
    assert report.suspected == 10
    assert report.removed == 1
    assert report.kept_differs == 2  # the event stub; the original 1 ms away
    # two reference rows; one row shared by two copies; no key; own key known
    assert report.kept_ambiguous == 5
    assert report.kept_referenced == 2  # a receipt row; a reaction's parent
    assert report.removals == [(GROUP, "RK-2", "ORIG-1")]
    assert message_ids(target) == [1] + list(range(3, 24))
    assert senders(target)[1] == 6  # the original keeps its sender
    # idempotent: the removed copy is gone, the kept ones are still kept
    assert (again.suspected, again.removed, again.removals) == (9, 0, [])


@pytest.mark.parametrize("kind", REFERENCE_KINDS)
def test_two_reference_rows_keep_a_copy_even_with_one_original(tmp_path, kind):
    """The row check alone: the second row's key is carried by an OUTGOING
    message, so there is exactly one incoming original."""
    t = DUP_T
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "ORIG-A", "ok", t, sender=6),
            _text_msg(2, 100, "ORIG-B", "ok", t + 200, from_me=1),
            _text_msg(3, 100, "RK-3", "ok", t),
        ),
    )
    reference = _dup_reference(
        tmp_path, kind, ((1, 1, "ORIG-A", 0, "ok"), (2, 2, "ORIG-B", 200, "ok"))
    )
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert (report.suspected, report.removed, report.kept_ambiguous) == (1, 0, 1)


@pytest.mark.parametrize("kind", REFERENCE_KINDS)
def test_two_originals_keep_a_copy_even_with_one_reference_row(tmp_path, kind):
    """The original check alone: two incoming rows carry the reference key."""
    t = DUP_T
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "ORIG-1", "ok", t, sender=6),
            _text_msg(2, 100, "ORIG-1", "ok", t, sender=7),
            _text_msg(3, 100, "RK-3", "ok", t),
        ),
    )
    reference = _dup_reference(tmp_path, kind, ((1, 1, "ORIG-1", 0, "ok"),))
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert (report.suspected, report.removed, report.kept_ambiguous) == (1, 0, 1)


@pytest.mark.parametrize("kind", REFERENCE_KINDS)
def test_a_copy_whose_reference_key_only_an_outgoing_message_carries_is_kept(
    tmp_path, kind
):
    """No incoming original means nothing proves the copy redundant."""
    t = DUP_T
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "ORIG-1", "hello", t, from_me=1),
            _text_msg(2, 100, "RK-2", "hello", t),
        ),
    )
    reference = _dup_reference(tmp_path, kind, ((1, 1, "ORIG-1", 400, "hello"),))
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert (report.suspected, report.removed, report.kept_ambiguous) == (1, 0, 1)
    assert message_ids(target) == [1, 2]


@pytest.mark.parametrize("original_star, removed", [(0, 0), (1, 1)])
def test_a_star_only_the_copy_carries_keeps_the_copy(
    tmp_path, original_star, removed
):
    """A star lives on the copy's own row: deleting it alone would lose it.

    Measured 14.11.2026: none of the 1,603 v5 copies carries one (starred is
    NULL on every copy, 0 on every original) -- this is cheap insurance.
    """
    t = DUP_T
    target = _sender_target(
        tmp_path,
        (
            _text_msg(1, 100, "ORIG-1", "hello", t, sender=6),
            _text_msg(2, 100, "RK-2", "hello", t),
            ("ALTER TABLE message ADD COLUMN starred INTEGER", ()),
            ("UPDATE message SET starred = 1 WHERE _id = 2", ()),
            ("UPDATE message SET starred = ? WHERE _id = 1", (original_star,)),
        ),
    )
    reference = _dup_reference(tmp_path, "ios", ((1, 1, "ORIG-1", 400, "hello"),))
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert (report.suspected, report.removed, report.kept_differs) == (
        1,
        removed,
        1 - removed,
    )


def test_a_copy_another_message_quotes_by_key_is_kept(tmp_path):
    """A reply quotes by key_id, not by row id -- still a reference."""
    target, reference = _dup_fixture(tmp_path, "ios")
    con = sqlite3.connect(target)
    con.execute("ALTER TABLE message_quoted ADD COLUMN key_id TEXT")
    con.execute(
        "INSERT INTO message_quoted (message_row_id, sender_jid_row_id, key_id) "
        "VALUES (17, NULL, 'RK-2')"
    )
    con.commit()
    con.close()
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert (report.removed, report.kept_referenced) == (0, 3)
    assert 2 in message_ids(target)


def test_the_manifest_is_durable_before_the_removal_commits(tmp_path, monkeypatch):
    """Written and fsync'ed while the DELETE is still uncommitted."""
    target, reference = _dup_fixture(tmp_path, "ios")
    manifest = tmp_path / "removed.json"
    seen, synced = [], []
    real_write = reconciler_module.write_manifest

    def watching_write(path, ref, removals):
        # another connection still sees the copy: nothing is committed yet
        seen.append(query(target, "SELECT COUNT(*) FROM message WHERE _id = 2"))
        real_write(path, ref, removals)

    monkeypatch.setattr(reconciler_module, "write_manifest", watching_write)
    monkeypatch.setattr(
        removal_manifest.os, "fsync", lambda fd: synced.append(fd)
    )
    rec = opened(target)
    try:
        rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
    finally:
        rec.close()
    assert seen == [[(1,)]]
    assert synced, "the manifest was not fsync'ed"
    assert read_manifest(str(manifest)) == [(GROUP, "RK-2", "ORIG-1")]
    assert 2 not in message_ids(target)


def test_a_removal_that_fails_after_its_manifest_renames_the_manifest(
    tmp_path, monkeypatch
):
    """A rolled-back removal must not leave a record of removals it undid."""
    target, reference = _dup_fixture(tmp_path, "ios")
    manifest = tmp_path / "removed.json"
    real_write = reconciler_module.write_manifest

    def write_then_fail(path, ref, removals):
        real_write(path, ref, removals)
        raise OSError("simulated: the disk filled up")

    monkeypatch.setattr(reconciler_module, "write_manifest", write_then_fail)
    rec = opened(target)
    try:
        with pytest.raises(OSError, match="simulated") as caught:
            rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
    finally:
        rec.close()
    retired = tmp_path / "removed.rolled-back.json"
    assert not manifest.exists()
    assert retired.exists()
    assert any(str(retired) in note for note in caught.value.__notes__)
    assert "wv_ref" not in attached
    assert message_ids(target) == list(range(1, 24))


def test_a_write_that_fails_before_creating_the_manifest_renames_nothing(
    tmp_path, monkeypatch
):
    """No file of this run exists, so there is nothing to set aside."""
    target, reference = _dup_fixture(tmp_path, "ios")
    manifest = tmp_path / "removed.json"

    def fail_at_open(path, ref, removals):
        raise PermissionError("simulated: the folder is read-only")

    monkeypatch.setattr(reconciler_module, "write_manifest", fail_at_open)
    rec = opened(target)
    try:
        with pytest.raises(PermissionError) as caught:
            rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
    finally:
        rec.close()
    assert not getattr(caught.value, "__notes__", None)
    assert sorted(p.name for p in tmp_path.glob("removed*")) == []
    assert message_ids(target) == list(range(1, 24))


def test_a_manifest_that_cannot_be_set_aside_is_named_in_the_error(
    tmp_path, monkeypatch
):
    """Renaming can fail too; the error then says which file is stale."""
    target, reference = _dup_fixture(tmp_path, "ios")
    manifest = tmp_path / "removed.json"
    real_write = reconciler_module.write_manifest

    def write_then_fail(path, ref, removals):
        real_write(path, ref, removals)
        raise OSError("simulated: the disk filled up")

    def cannot_rename(path):
        raise OSError("simulated: the file is locked")

    monkeypatch.setattr(reconciler_module, "write_manifest", write_then_fail)
    monkeypatch.setattr(reconciler_module, "retire_manifest", cannot_rename)
    rec = opened(target)
    try:
        with pytest.raises(OSError, match="disk filled up") as caught:
            rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
    finally:
        rec.close()
    (note,) = caught.value.__notes__
    assert str(manifest) in note and "renaming it failed" in note
    assert message_ids(target) == list(range(1, 24))


def test_an_existing_manifest_stops_the_removal_with_nothing_deleted(tmp_path):
    """Never overwrite: the existing file stays, the DELETE is rolled back."""
    target, reference = _dup_fixture(tmp_path, "ios")
    manifest = tmp_path / "removed.json"
    manifest.write_text("an earlier run", encoding="utf-8")
    rec = opened(target)
    try:
        with pytest.raises(FileExistsError):
            rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
    finally:
        rec.close()
    assert "wv_ref" not in attached
    assert manifest.read_text(encoding="utf-8") == "an earlier run"
    assert not (tmp_path / "removed.rolled-back.json").exists()
    assert message_ids(target) == list(range(1, 24))


def test_no_manifest_is_written_when_nothing_is_removed(tmp_path):
    t = DUP_T
    target = _sender_target(tmp_path, (_text_msg(1, 100, "RK-1", "x", t),))
    reference = _dup_reference(tmp_path, "ios", ())
    manifest = tmp_path / "removed.json"
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference, manifest_path=str(manifest))
    finally:
        rec.close()
    assert (report.suspected, report.removed) == (0, 0)
    assert not manifest.exists()


def test_a_failed_cleanup_after_the_commit_still_reports_the_removal(
    tmp_path, monkeypatch
):
    """The deletion is committed; a later cleanup error must not hide that."""
    target, reference = _dup_fixture(tmp_path, "ios")

    def broken_cleanup(self):
        raise sqlite3.OperationalError("simulated: cleanup failed")

    monkeypatch.setattr(Reconciler, "_drop_sender_scratch", broken_cleanup)
    rec = opened(target)
    try:
        report = rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()
    assert report.removed == 1
    assert 2 not in message_ids(target)


def test_a_failed_cleanup_after_the_backfill_commit_still_reports_it(
    tmp_path, monkeypatch
):
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    reference = _android_reference(tmp_path, (msg_row(1, 900, "K1", sender_jid=46),))

    def broken_cleanup(self):
        raise sqlite3.OperationalError("simulated: cleanup failed")

    monkeypatch.setattr(Reconciler, "_drop_sender_scratch", broken_cleanup)
    rec = opened(target)
    try:
        report = rec.backfill_group_senders(reference)
    finally:
        rec.close()
    assert report.filled == 1
    assert senders(target) == {1: 6}


def test_drop_rekeyed_duplicates_needs_a_reference_that_holds_text(tmp_path):
    """Without text there is no content tie, so there is no removal."""
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    reference = _android_reference(
        tmp_path, (), schema=REPAIR_SCHEMA.replace("    text_data TEXT,\n", "", 1)
    )
    with pytest.raises(ValueError, match="holds no message text"):
        Reconciler.duplicate_reference_kind(reference)
    rec = opened(target)
    try:
        with pytest.raises(ValueError, match="holds no message text"):
            rec.drop_rekeyed_duplicates(reference)
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
    finally:
        rec.close()
    assert "wv_ref" not in attached
    assert message_ids(target) == [1]


def test_drop_rekeyed_duplicates_refuses_a_read_only_handle(tmp_path):
    target = _sender_target(tmp_path, (msg_row(1, 100, "K1"),))
    rec = Reconciler(target, read_only=True)
    try:
        with pytest.raises(ValueError, match="read-only"):
            rec.drop_rekeyed_duplicates(target)
    finally:
        rec.close()


def test_drop_rekeyed_duplicates_names_what_the_target_lacks(tmp_path):
    target = build(
        tmp_path / "noserver.db",
        """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY, chat_row_id INTEGER, key_id TEXT,
            from_me INTEGER, sender_jid_row_id INTEGER, timestamp INTEGER,
            text_data TEXT);
        CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY);
        """,
    )
    reference = _dup_reference(tmp_path, "ios", ())
    rec = opened(target)
    try:
        with pytest.raises(
            ValueError,
            match=r"cannot drop re-keyed duplicates: target lacks jid\.server",
        ):
            rec.drop_rekeyed_duplicates(reference)
    finally:
        rec.close()


def test_an_interrupt_during_the_removal_rolls_back_and_detaches(
    tmp_path, monkeypatch
):
    """Ctrl-C after the DELETE ran: rolled back, scratch dropped, detached."""
    target, reference = _dup_fixture(tmp_path, "ios")
    original = Reconciler._delete_rekeyed_copies

    def interrupted(self, removable):
        original(self, removable)
        raise KeyboardInterrupt

    monkeypatch.setattr(Reconciler, "_delete_rekeyed_copies", interrupted)
    rec = opened(target)
    try:
        with pytest.raises(KeyboardInterrupt):
            rec.drop_rekeyed_duplicates(reference)
        attached = [r[1] for r in rec._conn.execute("PRAGMA database_list")]
        scratch = rec._conn.execute(
            "SELECT name FROM temp.sqlite_master WHERE name LIKE '_wv_%'"
        ).fetchall()
    finally:
        rec.close()
    assert "wv_ref" not in attached
    assert scratch == []
    assert message_ids(target) == list(range(1, 24))


# -- the proof -----------------------------------------------------------------


def _proof_store(tmp_path, name, rows):
    """A store with GROUP (chat 100), OTHER_GROUP (101), ALICE (200) and ``rows``."""
    return build(
        tmp_path / name,
        REPAIR_SCHEMA,
        (
            jid_row(1, ALICE),
            jid_row(5, GROUP, server="g.us"),
            jid_row(9, OTHER_GROUP, server="g.us"),
            chat_row(100, 5, "Group"),
            chat_row(101, 9, "Other"),
            chat_row(200, 1, "Alice"),
        )
        + tuple(rows),
    )


def _proof(tmp_path, label, source_rows, target_rows, accepted, sources=1):
    """``(ok, missing, accepted)`` of the target against ``sources`` copies of
    a source built from ``source_rows``."""
    paths = [
        _proof_store(tmp_path, "%s-source-%d.db" % (label, n), source_rows)
        for n in range(sources)
    ]
    target = _proof_store(tmp_path, "%s-target.db" % label, target_rows)
    rec = opened(target)
    try:
        result = rec.verify_zero_loss_detail(paths, accepted)
    finally:
        rec.close()
    return (result.ok, result.missing, result.accepted)


ORIGINAL = _text_msg(1, 100, "ORIG-1", "hello", DUP_T, sender=6)
COPY = _text_msg(2, 100, "RK-2", "hello", DUP_T)
ENTRY = (GROUP, "RK-2", "ORIG-1")


def test_the_proof_accepts_a_removed_copy_while_its_original_stands(tmp_path):
    assert _proof(tmp_path, "good", (ORIGINAL, COPY), (ORIGINAL,), [ENTRY]) == (
        True,
        0,
        1,
    )
    # without the manifest the removal is a loss, exactly as before
    assert _proof(tmp_path, "bare", (ORIGINAL, COPY), (ORIGINAL,), []) == (
        False,
        1,
        0,
    )
    # the same removal carried by two sources is one removal, not two
    assert _proof(
        tmp_path, "twice", (ORIGINAL, COPY), (ORIGINAL,), [ENTRY], sources=2
    ) == (True, 0, 1)


@pytest.mark.parametrize(
    "why, source_rows, target_rows, accepted",
    [
        ("kept key absent", (ORIGINAL, COPY), (ORIGINAL,), [(GROUP, "RK-2", "NOPE")]),
        ("other chat", (ORIGINAL, COPY), (ORIGINAL,), [(OTHER_GROUP, "RK-2", "ORIG-1")]),
        (
            "kept text differs",
            (ORIGINAL, COPY),
            (_text_msg(1, 100, "ORIG-1", "HELLO", DUP_T, sender=6),),
            [ENTRY],
        ),
        (
            "kept 1 ms away",
            (ORIGINAL, COPY),
            (_text_msg(1, 100, "ORIG-1", "hello", DUP_T + 1, sender=6),),
            [ENTRY],
        ),
        (
            "kept is outgoing",
            (ORIGINAL, COPY),
            (_text_msg(1, 100, "ORIG-1", "hello", DUP_T, from_me=1),),
            [ENTRY],
        ),
        (
            "kept text differs; an outgoing row with its key matches",
            (ORIGINAL, COPY),
            (
                _text_msg(1, 100, "ORIG-1", "HELLO", DUP_T, sender=6),
                _text_msg(3, 100, "ORIG-1", "hello", DUP_T, from_me=1),
            ),
            [ENTRY],
        ),
        (
            "kept key carried twice",
            (ORIGINAL, COPY),
            (ORIGINAL, _text_msg(3, 100, "ORIG-1", "hello", DUP_T, sender=7)),
            [ENTRY],
        ),
        (
            "lost row has a sender",
            (ORIGINAL, _text_msg(2, 100, "RK-2", "hello", DUP_T, sender=7)),
            (ORIGINAL,),
            [ENTRY],
        ),
        (
            "lost row is outgoing",
            (ORIGINAL, _text_msg(2, 100, "RK-2", "hello", DUP_T, from_me=1)),
            (ORIGINAL,),
            [ENTRY],
        ),
        (
            "lost row text differs",
            (ORIGINAL, _text_msg(2, 100, "RK-2", "goodbye", DUP_T)),
            (ORIGINAL,),
            [ENTRY],
        ),
        (
            "lost row text differs, original sender-less too",
            (
                _text_msg(1, 100, "ORIG-1", "hello", DUP_T),
                _text_msg(2, 100, "RK-2", "goodbye", DUP_T),
            ),
            (_text_msg(1, 100, "ORIG-1", "hello", DUP_T),),
            [ENTRY],
        ),
        (
            "not a group",
            (
                _text_msg(1, 200, "ORIG-1", "hello", DUP_T, sender=1),
                _text_msg(2, 200, "RK-2", "hello", DUP_T),
            ),
            (_text_msg(1, 200, "ORIG-1", "hello", DUP_T, sender=1),),
            [(ALICE, "RK-2", "ORIG-1")],
        ),
        (
            "empty text",
            (
                _text_msg(1, 100, "ORIG-1", "", DUP_T, sender=6),
                _text_msg(2, 100, "RK-2", "", DUP_T),
            ),
            (_text_msg(1, 100, "ORIG-1", "", DUP_T, sender=6),),
            [ENTRY],
        ),
        (
            "removed key named twice",
            (ORIGINAL, COPY),
            (ORIGINAL,),
            [ENTRY, (GROUP, "RK-2", "ORIG-9")],
        ),
    ],
)
def test_every_way_a_manifest_entry_can_lie_fails_the_proof(
    tmp_path, why, source_rows, target_rows, accepted
):
    """An entry accounts for an absent key only under the repair's own rule."""
    assert _proof(tmp_path, "lie", source_rows, target_rows, accepted) == (
        False,
        1,
        0,
    ), why


def test_one_original_never_accounts_for_two_removed_keys(tmp_path):
    copy3 = _text_msg(3, 100, "RK-3", "hello", DUP_T)
    assert _proof(
        tmp_path,
        "shared",
        (ORIGINAL, COPY, copy3),
        (ORIGINAL,),
        [ENTRY, (GROUP, "RK-3", "ORIG-1")],
    ) == (False, 2, 0)


def test_a_valid_entry_never_covers_another_loss(tmp_path):
    """One accepted removal plus one genuine loss is still a FAIL."""
    lost = _text_msg(9, 100, "LOST-9", "something else", DUP_T + 9000, sender=7)
    assert _proof(
        tmp_path, "mixed", (ORIGINAL, COPY, lost), (ORIGINAL,), [ENTRY]
    ) == (False, 1, 1)


def test_an_entry_accounts_only_for_its_own_chat(tmp_path):
    """The removed key is absent from two chats; the entry names one."""
    elsewhere = (
        _text_msg(5, 101, "X-1", "zzz", DUP_T, sender=6),
        _text_msg(6, 101, "RK-2", "zzz", DUP_T),
    )
    assert _proof(
        tmp_path,
        "chats",
        (ORIGINAL, COPY) + elsewhere,
        (ORIGINAL, elsewhere[0]),
        [ENTRY],
    ) == (False, 1, 1)


def test_a_source_without_the_columns_the_check_reads_accepts_nothing(tmp_path):
    """No sender column: the manifest cannot be checked, so it covers nothing."""
    bare_schema = REPAIR_SCHEMA.replace("    sender_jid_row_id INTEGER,\n", "", 1)
    source = build(
        tmp_path / "nosender.db",
        bare_schema,
        (
            jid_row(5, GROUP, server="g.us"),
            chat_row(100, 5, "Group"),
            (
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "timestamp, text_data) VALUES (1, 100, 0, 'ORIG-1', ?, 'hello')",
                (DUP_T,),
            ),
            (
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "timestamp, text_data) VALUES (2, 100, 0, 'RK-2', ?, 'hello')",
                (DUP_T,),
            ),
        ),
    )
    target = _proof_store(tmp_path, "nosender-target.db", (ORIGINAL,))
    rec = opened(target)
    try:
        result = rec.verify_zero_loss_detail([source], [ENTRY])
    finally:
        rec.close()
    assert (result.ok, result.missing, result.accepted) == (False, 1, 0)


def test_the_bare_proof_still_stops_at_the_first_lossy_source(tmp_path):
    """Unchanged meaning: a loss is reported before a later source is opened."""
    source = _proof_store(tmp_path, "lossy.db", (ORIGINAL, COPY))
    target = _proof_store(tmp_path, "t.db", (ORIGINAL,))
    rec = opened(target)
    try:
        assert rec.verify_zero_loss([source, str(tmp_path / "absent.db")]) is False
    finally:
        rec.close()


def test_a_proof_survives_scratch_left_by_an_interrupted_one(tmp_path):
    source = _proof_store(tmp_path, "s.db", (ORIGINAL,))
    target = _proof_store(tmp_path, "t.db", (ORIGINAL,))
    rec = opened(target)
    try:
        rec._conn.execute("CREATE TEMP TABLE _wv_accept (leftover TEXT)")
        assert rec.verify_zero_loss([source]) is True
        left = rec._conn.execute(
            "SELECT name FROM temp.sqlite_master WHERE name LIKE '_wv_%'"
        ).fetchall()
    finally:
        rec.close()
    assert left == []


# ===========================================================================
# 13. Bare system messages -- type 7 with no message_system* row
# ===========================================================================
#
# Measured 14.11.2026: the phone's own store holds 42,673 type-7 (system)
# messages and every one has a row in one of its 34 message_system* tables;
# the v5 payload holds 1,884 without one -- iPhone group events a converter
# imported as bare stubs. Whether the app minds is not established, so this
# is a DEFECT with no repair: the event type would have to be guessed.

SYSTEM_TABLES = """
CREATE TABLE message_system (
    message_row_id INTEGER PRIMARY KEY, action_type INTEGER NOT NULL);
CREATE TABLE message_system_value_change (
    message_row_id INTEGER PRIMARY KEY, old_data TEXT);
CREATE TABLE message_system_extra (_id INTEGER PRIMARY KEY, message_row_id INTEGER);
CREATE TABLE message_systemic_notes (body TEXT);
"""

BARE = "message_system_row_missing"


def _system_store(tmp_path, rows, schema=REPAIR_SCHEMA + SYSTEM_TABLES):
    return build(
        tmp_path / "system.db",
        schema,
        (jid_row(5, GROUP, server="g.us"), chat_row(100, 5, "Group")) + tuple(rows),
    )


def _preflight_of(path):
    rec = Reconciler(path, read_only=True)
    try:
        return rec.preflight()
    finally:
        rec.close()


def _finding(report, code):
    return [f for f in report.findings if f.code == code]


def test_preflight_counts_system_messages_with_no_system_row(tmp_path):
    """A row in ANY message_system* table counts; a NULL pointer never hides one."""
    path = _system_store(
        tmp_path,
        (
            msg_row(1, 100, "S1", message_type=7),  # message_system row
            msg_row(2, 100, "S2", message_type=7),  # only a detail-table row
            msg_row(3, 100, "S3", message_type=7),  # bare
            msg_row(4, 100, "S4", message_type=7),  # bare
            msg_row(5, 100, "T5", message_type=0),  # not a system message
            ("INSERT INTO message_system VALUES (1, 1)", ()),
            ("INSERT INTO message_system_value_change VALUES (2, 'x')", ()),
            # a NULL pointer: NOT IN (... NULL ...) would make every row unknown
            ("INSERT INTO message_system_extra (message_row_id) VALUES (NULL)", ()),
        ),
    )
    report = _preflight_of(path)
    assert report.counts[BARE] == 2
    (finding,) = _finding(report, BARE)
    assert (finding.severity, finding.count, finding.repair) == (SEV_DEFECT, 2, "")
    assert "42,673" in finding.detail and "1,884" in finding.detail


def test_a_store_without_system_messages_reports_zero(tmp_path):
    """Nothing to compare is not a gap: no type-7 rows means 0, not NOT-CHECKED."""
    path = _system_store(
        tmp_path, (msg_row(1, 100, "T1"),), schema=REPAIR_SCHEMA
    )
    report = _preflight_of(path)
    assert report.counts[BARE] == 0
    assert _finding(report, BARE) == []


def test_system_messages_without_any_system_table_are_not_checked(tmp_path):
    """Type-7 rows but no message_system* table: nothing to measure against."""
    path = _system_store(
        tmp_path, (msg_row(1, 100, "S1", message_type=7),), schema=REPAIR_SCHEMA
    )
    report = _preflight_of(path)
    assert report.counts[BARE] == -1
    (finding,) = _finding(report, BARE)
    assert finding.severity == SEV_NOT_CHECKED
    assert "no message_system" in finding.detail


def test_a_message_table_without_message_type_is_not_checked(tmp_path):
    path = _system_store(
        tmp_path,
        (),
        schema=REPAIR_SCHEMA.replace("    message_type INTEGER,\n", "", 1)
        + SYSTEM_TABLES,
    )
    report = _preflight_of(path)
    assert report.counts[BARE] == -1
    (finding,) = _finding(report, BARE)
    assert "target lacks message.message_type" in finding.detail
