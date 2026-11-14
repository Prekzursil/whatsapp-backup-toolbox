#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Multi-archive msgstore reconciler with a zero-loss proof.

This module merges multiple WhatsApp ``msgstore.db`` SQLite archives into one
canonical store and proves, via a set-based EXCEPT, that no non-orphan message
from any source was lost.

The algorithm and insert conventions follow the whatsapp-reunion campaign's
proven logic (``17-tail-rescue/rescue_tail.py`` insert convention — dedup by
key_id, remapped chat/sender jid rows, fresh sort_id; ``12-dedupe-probe`` set
semantics; schema mirrored from ``99-final-bundle/msgstore-v5-native-base.db``).

Algorithm
---------
1. Open all source DBs (SQLite, read-only). Build the chat mapping by
   ``jid.raw_string`` (exact match).
2. For chats absent in the target: create ``jid`` + ``chat`` rows, copying the
   metadata columns that exist in both schemas (dangling ``*_row_id``
   message pointers are NULLed because they reference source-local ids).
3. For each message: deduplicate by ``(chat_jid_raw_string, key_id)``. Skip if
   the pair already exists in the target (or was inserted earlier in this
   run); otherwise insert with a new ``_id``, remapped ``chat_row_id``,
   remapped ``sender_jid_row_id``, and a fresh ``sort_id`` continuing from the
   target's max. Messages with a NULL ``key_id`` cannot collide and are
   always inserted.
4. Copy ``message_media`` rows for inserted messages, remapping
   ``message_row_id`` and ``chat_row_id``.
5. Orphan messages — rows whose ``chat_row_id`` points at a nonexistent chat
   (or a chat whose jid row is unresolvable, i.e. missing or with a
   NULL/empty ``raw_string``) — are EXCLUDED but counted and reported. So are
   the messages of a source whose schema this merge cannot read at all
   (legacy Android ``messages``, iOS ``ChatStorage``/``ZWAMESSAGE``): such a
   store is not "empty", and ``verify_zero_loss`` refuses to vouch for it.
6. ``verify_zero_loss`` proves the merge: every ``(jid, key_id)`` from every
   source's non-orphan messages must exist in the target (SQL EXCEPT, which
   compares NULL key_ids as equal).

A target store older than the reconciler (one whose ``message`` table predates
``sort_id`` or ``sender_jid_row_id``) is merged into without those columns
rather than aborted — the messages land, and only the ordering/sender
metadata those columns would have carried is unavailable.

Documented consequences of the above (tested in ``tests/test_reconciler.py``)
--------------------------------------------------------------------------
* **First source wins on conflict.** Identity is ``(raw_string, key_id)``, so
  when two sources carry the same pair with *different* payloads the earlier
  ingest's row is kept and the later one is counted as a duplicate. The same
  holds for chat metadata: the chat row is created by the first source that
  carries the jid, and later sources do not refresh its columns.
* **The ``(jid, key_id)`` set is order-independent and idempotent**, so
  ``ingest(A); ingest(B)`` and ``ingest(B); ingest(A)`` converge on the same
  set and re-ingesting a source adds no new pair.
* **NULL-``key_id`` rows are the deliberate exception to row-level
  idempotence**: they carry no stanza id, cannot be compared for identity,
  and are therefore always inserted — re-ingesting a source duplicates them.
  That is chosen on purpose: for an archive-of-record a duplicated row is
  recoverable while a wrongly-collapsed row is permanent loss.

This module deliberately imports nothing from Kivy (or any UI toolkit): it is
pure ``sqlite3`` + stdlib so it can run in tests, CLI batches and CI.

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

import contextlib
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

from Utility.removal_manifest import Removal, retire_manifest, write_manifest
from Utility.sqlite_uri import read_only_uri

__all__ = [
    "Reconciler",
    "IngestReport",
    "ReconciliationReport",
    "ChatGap",
    "JidDedupReport",
    "PreflightFinding",
    "PreflightReport",
    "RekeyedDuplicateReport",
    "RepairOptions",
    "RepairReport",
    "ZeroLossResult",
    "SEV_BLOCKER",
    "SEV_DEFECT",
    "SEV_NOT_CHECKED",
]


# ---------------------------------------------------------------------------
# Canonical schema (column-for-column subset of the campaign's
# msgstore-v5-native-base.db). Used only to bootstrap a fresh target; an
# existing msgstore keeps its own schema and ingest copies the intersecting
# columns.
# ---------------------------------------------------------------------------

_JID_DDL = """
CREATE TABLE IF NOT EXISTS jid (
    _id INTEGER PRIMARY KEY,
    user TEXT,
    server TEXT,
    agent INTEGER,
    type INTEGER,
    raw_string TEXT,
    device INTEGER
)
"""

_CHAT_DDL = """
CREATE TABLE IF NOT EXISTS chat (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER,
    hidden INTEGER,
    subject TEXT,
    created_timestamp INTEGER,
    display_message_row_id INTEGER,
    last_message_row_id INTEGER,
    last_read_message_row_id INTEGER,
    last_read_receipt_sent_message_row_id INTEGER,
    last_important_message_row_id INTEGER,
    archived INTEGER,
    sort_timestamp INTEGER,
    mod_tag INTEGER,
    gen REAL,
    spam_detection INTEGER,
    unseen_earliest_message_received_time INTEGER,
    unseen_message_count INTEGER,
    unseen_missed_calls_count INTEGER,
    unseen_row_count INTEGER,
    plaintext_disabled INTEGER,
    vcard_ui_dismissed INTEGER,
    change_number_notified_message_row_id INTEGER,
    show_group_description INTEGER,
    ephemeral_expiration INTEGER,
    last_read_ephemeral_message_row_id INTEGER,
    ephemeral_setting_timestamp INTEGER,
    unseen_important_message_count INTEGER,
    ephemeral_disappearing_messages_initiator INTEGER,
    group_type INTEGER,
    last_message_reaction_row_id INTEGER,
    last_seen_message_reaction_row_id INTEGER,
    unseen_message_reaction_count INTEGER,
    growth_lock_level INTEGER,
    growth_lock_expiration_ts INTEGER,
    last_read_message_sort_id INTEGER,
    display_message_sort_id INTEGER,
    last_message_sort_id INTEGER,
    last_read_receipt_sent_message_sort_id INTEGER,
    has_new_community_admin_dialog_been_acknowledged INTEGER,
    history_sync_progress INTEGER,
    ephemeral_displayed_exemptions INTEGER,
    participation_status INTEGER,
    account_jid_row_id INTEGER,
    chat_encryption_state INTEGER,
    group_member_count INTEGER,
    limited_sharing INTEGER,
    limited_sharing_setting_timestamp INTEGER,
    is_contact INTEGER,
    ephemeral_after_read_duration INTEGER,
    business_chat_state INTEGER,
    chat_props INTEGER,
    chat_lock INTEGER,
    chat_origin TEXT,
    unseen_comment_message_count INTEGER
)
"""

_MESSAGE_DDL = """
CREATE TABLE IF NOT EXISTS message (
    _id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    from_me INTEGER,
    key_id TEXT,
    sender_jid_row_id INTEGER,
    status INTEGER,
    broadcast INTEGER,
    recipient_count INTEGER,
    participant_hash TEXT,
    origination_flags INTEGER,
    origin INTEGER,
    timestamp INTEGER,
    received_timestamp INTEGER,
    receipt_server_timestamp INTEGER,
    message_type INTEGER,
    text_data TEXT,
    starred INTEGER,
    lookup_tables INTEGER,
    sort_id INTEGER,
    message_add_on_flags INTEGER,
    view_mode INTEGER,
    translated_text TEXT,
    view_replies_thread_id INTEGER,
    server_sts INTEGER
)
"""

_MEDIA_DDL = """
CREATE TABLE IF NOT EXISTS message_media (
    message_row_id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    file_path TEXT,
    file_size INTEGER,
    media_key BLOB,
    media_key_timestamp INTEGER,
    width INTEGER,
    height INTEGER,
    mime_type TEXT,
    file_length INTEGER,
    media_name TEXT,
    file_hash TEXT,
    media_duration INTEGER,
    media_caption TEXT,
    is_offloaded INTEGER
)
"""

_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_jid_raw_string ON jid(raw_string)",
    "CREATE INDEX IF NOT EXISTS idx_chat_jid_row_id ON chat(jid_row_id)",
    "CREATE INDEX IF NOT EXISTS idx_message_chat_row_id ON message(chat_row_id)",
    "CREATE INDEX IF NOT EXISTS idx_message_key_id ON message(key_id)",
)

#: The names of the merge indexes above, derived from the DDL so the two can
#: never drift. A WhatsApp-written store carries none of them -- measured
#: 2026-11-13: the phone's own store and the v5 payload hold 0 explicit
#: indexes -- so a writable handle on an existing store drops the ones it
#: created when it closes (see :meth:`Reconciler.close`).
_TOOL_INDEX_NAMES: Tuple[str, ...] = tuple(ddl.split()[5] for ddl in _INDEX_DDL)


def _normalised_ddl(sql: Optional[str]) -> str:
    """A CREATE statement with case, whitespace and ``IF NOT EXISTS`` removed."""
    return re.sub(r"\s+", "", sql or "").lower().replace("ifnotexists", "")


#: ``{name: normalised definition}``. An index is this tool's only when its
#: name AND its definition match -- an owner's index that merely borrows one
#: of these names is never reported or dropped.
_TOOL_INDEX_DEFINITIONS: Dict[str, str] = {
    name: _normalised_ddl(ddl) for name, ddl in zip(_TOOL_INDEX_NAMES, _INDEX_DDL)
}

# Columns never copied verbatim on insert (they are remapped or freshly
# assigned by the reconciler).
#: Message columns the reconciler assigns itself rather than copying verbatim,
#: in insert order. ``_id`` and ``chat_row_id`` are guaranteed by
#: :data:`_TARGET_REQUIRED_COLUMNS`; the other two are skipped when an older
#: target store predates them (see :meth:`Reconciler._ingest_source`).
_MESSAGE_ASSIGNED = ("_id", "chat_row_id", "sender_jid_row_id", "sort_id")
_MESSAGE_OVERRIDES = set(_MESSAGE_ASSIGNED)
_CHAT_OVERRIDES = {"_id", "jid_row_id"}
_MEDIA_OVERRIDES = {"message_row_id", "chat_row_id"}
_JID_OVERRIDES = {"_id"}

# Columns every operation (ingest, verify, gap report) reads from the target
# unconditionally. Validated once at construction so a foreign target schema
# fails immediately with a clear message instead of raising
# ``OperationalError: no such column: raw_string`` from deep inside a merge.
# Deliberately narrow: ``message.sort_id`` is required by ingest only, so it
# is not demanded of a target that is merely being verified or diffed.
_TARGET_REQUIRED_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "jid": ("_id", "raw_string"),
    "chat": ("_id", "jid_row_id"),
    "message": ("_id", "chat_row_id", "key_id"),
}

# Message tables this merge cannot read, but whose presence means the source
# is NOT empty. A source in one of these shapes holds real messages that the
# canonical ``message``/``chat``/``jid`` merge cannot address, so they are
# counted as excluded (never reported as "nothing happened") and the
# zero-loss proof refuses to vouch for the source.
#
# Only consulted when a ``message`` table is absent: a migrated msgstore can
# keep its legacy table alongside the canonical one, and counting both would
# double-count rows that were already migrated.
_FOREIGN_MESSAGE_TABLES = (
    ("messages", "legacy Android flat 'messages' schema"),
    ("ZWAMESSAGE", "iOS ChatStorage 'ZWAMESSAGE' schema"),
)


# ---------------------------------------------------------------------------
# Restorability constants
#
# Every value below was MEASURED against the campaign's
# ``msgstore-v5-native-base.db`` (726 MB, 615,235 message rows, of which
# 603,486 are WhatsApp-written and 11,749 were inserted by this project) and
# against WhatsApp 2.26.42.74's own importer. None of them is a guess; the
# per-constant comment names the measurement. A constant that could not be
# measured is absent rather than invented.
# ---------------------------------------------------------------------------

#: Values a WhatsApp-written ``*_jid_row_id`` column uses to mean "no jid" /
#: "unknown jid" rather than a real ``jid._id``.
#:
#: Measured: every value in v5 that does not resolve to a ``jid`` row is
#: exactly ``0`` or ``-1`` -- ``message.sender_jid_row_id`` 151,055x ``0``,
#: ``message_quoted.sender_jid_row_id`` 8,261x ``0``,
#: ``call_log.group_jid_row_id`` 884x ``0``,
#: ``missed_call_logs.group_jid_row_id`` 143x ``0`` (100% of its rows),
#: ``message_mentions.jid_row_id`` 32x ``-1``,
#: ``thread_id.sender_jid_row_id`` 71x ``-1``. The ``jid`` table itself is
#: gapless (``_id`` 1..431,199 over 431,199 rows), so there is not one
#: genuinely dangling pointer in the file.
#:
#: Consequences, both load-bearing:
#:  * "zero dangling jid referrers" is NOT a provable post-condition for any
#:    store -- a WhatsApp-written store has ~160k of these by design. The
#:    provable post-condition is "zero referrers pointing at a jid row this
#:    de-duplication REMOVED", which is what the tests assert.
#:  * a de-duplication must never rewrite a sentinel. A ``jid`` row whose
#:    ``_id`` is ``0`` or ``-1`` (``INTEGER PRIMARY KEY`` permits both) is
#:    therefore refused rather than collapsed: remapping it would silently
#:    turn every "no jid" marker in the store into a reference to a real
#:    contact.
_JID_POINTER_SENTINELS: Tuple[int, ...] = (0, -1)

#: Declared column types with INTEGER affinity (SQLite datatype rules 3.1),
#: used to tell a jid *row pointer* from a column holding a raw jid string.
#: Matched by exact declared name rather than SQLite's "the name contains
#: INT" rule, which would also capture a hypothetical ``POINT``. Measured
#: need: ``message_details.author_device_jid`` is declared ``INTEGER`` and
#: is a real pointer (396,795/396,795 resolve), while
#: ``away_messages.jid``, ``group_participants.jid`` and
#: ``group_participants.gjid`` are declared ``TEXT`` and must never be
#: rewritten to an id.
_INTEGER_AFFINITY_TYPES: frozenset = frozenset(
    (
        "INT",
        "INTEGER",
        "TINYINT",
        "SMALLINT",
        "MEDIUMINT",
        "BIGINT",
        "UNSIGNED BIG INT",
        "INT2",
        "INT8",
    )
)

#: ``message.message_type`` values that natively never carry a
#: ``message_media`` row. Measured: media-per-type in v5 is
#: {0: 4281, 1: 36691, 2: 3615, 3: 4084, 4: 3, 5: 10, 7: 237, 9: 8271,
#: 13: 561, 15: 206, 20: 9792, 28: 30, 42: 3243, 43: 427, 62: 5, 64: 3,
#: 81: 4, 82: 1}; types 0/4/5/7 sum to 4,531 and are 0 in the 11-merged
#: Android-era store, so they are the iPhone converter's residue
#: (``convert_iphone.py:198`` evaluates ``if media_fk:`` unconditionally
#: while TYPE_MAP sends iPhone type 7 -> target type 0).
_NON_MEDIA_MESSAGE_TYPES: Tuple[int, ...] = (0, 4, 5, 7)

#: The closed ``jid.server`` vocabulary a WhatsApp-written store uses.
#: Measured: v5 holds 12 distinct values; the 12th is ``'lid.status'``
#: (15 rows) which is this project's own artifact -- native expresses "my
#: status" as ``status_me`` / ``lid_me``. Removing it leaves exactly these 11.
_NATIVE_JID_SERVERS: Tuple[str, ...] = (
    "bot",
    "broadcast",
    "g.us",
    "hosted",
    "hosted.lid",
    "lid",
    "lid_me",
    "newsletter",
    "s.whatsapp.net",
    "status_me",
    "temp",
)

#: The one ``message._id`` that natively carries ``sort_id = 0``. Measured:
#: v5 has exactly one ``sort_id = 0`` row and it is ``_id = 1``, the same
#: sentinel every WhatsApp-written file carries. Flagging it would be the
#: false alarm that destroys trust in the report, so it is excluded by ``_id``.
_NATIVE_SORT_ID_SENTINEL_ROW = 1

#: Value WhatsApp's writer uses for "no server receipt" -- measured ``-1``,
#: non-NULL in 603,486/603,486 WhatsApp-written rows and NULL in all 11,749
#: of ours. ``0`` would be a different (and wrong) claim.
_RECEIPT_SERVER_TIMESTAMP_SENTINEL = -1

#: ``message.status`` for a received message. Measured on the 603,486
#: WhatsApp-written rows: ``from_me = 0`` carries
#: {0: 482073, 13: 4759, 10: 4610, 16: 1334, 6: 432, 17: 278, 12: 245, 9: 3}
#: -- ``1`` occurs ZERO times inbound, and ``0`` is 80% of inbound. Our own
#: inbound rows are {0: 6144, 1: 3348}, so ``0`` both matches the native mode
#: and matches the other two thirds of our own inbound rows.
_NATIVE_INBOUND_STATUS = 0

#: The transient OUTBOUND ``message.status`` that must never appear on an
#: inbound row.
_TRANSIENT_OUTBOUND_STATUS = 1

#: Finding severities. ``SEV_BLOCKER`` means the app's own importer cannot
#: express the state at all (a UNIQUE index or constraint rejects it);
#: ``SEV_DEFECT`` means the state imports but diverges from what WhatsApp's
#: own writer produces; ``SEV_NOT_CHECKED`` means the target lacks the table
#: or column the check reads, which is reported rather than folded into a
#: silent pass.
SEV_BLOCKER = "blocker"
SEV_DEFECT = "defect"
SEV_NOT_CHECKED = "not-checked"

#: States a WhatsApp-written store ALSO exhibits, which this validator
#: therefore must NOT report. Measured counts are from v5 / the native phone
#: DB. Flagging any of these would be a false alarm, and a validator that
#: cries wolf is worse than none -- so there is a test
#: (``test_preflight_is_silent_on_every_native_normal_state``) that builds a
#: store exhibiting all of them and asserts the report is empty.
_NATIVE_NORMAL_NOT_DEFECTS = (
    "orphan messages whose chat_row_id resolves to no chat (12,233)",
    "orphan receipt_user rows (1,727)",
    "message._id gap groups (7,704)",
    "sort_id-vs-timestamp inversions (4,996)",
    "timestamps in the future (1,498)",
    "received_timestamp = 0 (88,684)",
    "chat.last_message_sort_id NULL (93.8% of chats)",
    "message_details rows missing (65.7% native coverage)",
    "jid_map coverage missing (417,716/431,134 native rows lack it)",
    "jid pointers equal to the 0 / -1 sentinels (~160,000)",
    "exactly one message with sort_id = 0, at _id = 1",
)


@dataclass(frozen=True)
class _Check:
    """One declarative pre-flight check.

    Kept declarative on purpose: one loop in :meth:`Reconciler.preflight`
    runs every entry, so adding a check adds no new control flow (and so no
    new untested branch) to the validator.

    Attributes:
        code: Stable machine-readable identifier, used as the key in
            :attr:`PreflightReport.counts` and never translated.
        severity: :data:`SEV_BLOCKER` or :data:`SEV_DEFECT`.
        needs: ``((table, (column, ...)), ...)`` the SQL reads. When any is
            absent the check reports :data:`SEV_NOT_CHECKED` instead of
            raising ``OperationalError`` or silently passing.
        sql: A statement returning exactly one count.
        params: Bound parameters for ``sql`` (identifiers are never bound,
            which is why every check's SQL is a literal).
        detail: Human explanation, including *why* it matters on restore.
        repair: Name of the :class:`RepairOptions` flag that fixes it, or
            ``""`` when no automatic repair is offered.
    """

    code: str
    severity: str
    needs: Tuple[Tuple[str, Tuple[str, ...]], ...]
    sql: str
    detail: str
    repair: str = ""
    params: Tuple[object, ...] = ()


def _format_groups(groups: Iterable[List[str]]) -> str:
    """``"(a, b); (c, d)"`` -- cohort groups for a finding's detail text."""
    return "; ".join("(%s)" % ", ".join(columns) for columns in groups)


def _placeholders(values: Iterable[object]) -> str:
    """``"?, ?, ?"`` for ``values`` -- a bound IN-list, never interpolation."""
    return ", ".join("?" * len(tuple(values)))


#: Every pre-flight check, in report order. Blockers first so a reader sees
#: the restore-breaking states before the cosmetic ones.
_PREFLIGHT_CHECKS: Tuple[_Check, ...] = (
    _Check(
        code="jid_raw_string_duplicates",
        severity=SEV_BLOCKER,
        needs=(("jid", ("raw_string",)),),
        sql=(
            "SELECT COUNT(*) FROM (SELECT raw_string FROM jid "
            "WHERE raw_string IS NOT NULL GROUP BY raw_string "
            "HAVING COUNT(*) > 1)"
        ),
        detail=(
            "duplicate jid.raw_string group(s). The importer runs "
            "'CREATE UNIQUE INDEX IF NOT EXISTS jid_raw_string_index ON "
            "jid (raw_string)' -- the only raw_string index DDL in the APK, "
            "and UNIQUE. A duplicate does NOT fail loudly: the "
            "SQLiteConstraintException is caught per index and logged, "
            "leaving a SILENTLY DE-INDEXED database with "
            "MessagesDBHelper_RestoredIndexesPending=1. Counted in GROUPS, "
            "not rows: the repair cost is the group's surplus jid rows PLUS "
            "every referrer that points at them."
        ),
        repair="dedupe_jids",
    ),
    _Check(
        code="chat_jid_row_id_duplicates",
        severity=SEV_BLOCKER,
        needs=(("chat", ("jid_row_id",)),),
        sql=(
            "SELECT COUNT(*) FROM (SELECT jid_row_id FROM chat "
            "WHERE jid_row_id IS NOT NULL GROUP BY jid_row_id "
            "HAVING COUNT(*) > 1)"
        ),
        detail=(
            "chat rows sharing one jid_row_id. WhatsApp's own chat table "
            "declares 'jid_row_id INTEGER UNIQUE' (enforced by "
            "sqlite_autoindex_chat_1, verified in the app-written v5 file), "
            "so this state cannot be imported at all. This module's own "
            "bootstrap DDL omits that UNIQUE, which is how a store built "
            "here can reach a state the app's schema forbids."
        ),
    ),
    _Check(
        code="jid_key_duplicates",
        severity=SEV_BLOCKER,
        needs=(("jid", ("user", "server", "agent", "device", "type")),),
        sql=(
            "SELECT COUNT(*) FROM (SELECT user, server, agent, device, type "
            "FROM jid WHERE user IS NOT NULL AND server IS NOT NULL "
            "AND agent IS NOT NULL AND device IS NOT NULL "
            "AND type IS NOT NULL "
            "GROUP BY user, server, agent, device, type HAVING COUNT(*) > 1)"
        ),
        detail=(
            "duplicate (user, server, agent, device, type) group(s). This is "
            "the app's SECOND unique jid index, 'jid_key_new_index', UNIQUE "
            "over those five columns -- a distinct invariant from "
            "jid_raw_string_duplicates, and it fails the same silent way "
            "(the CREATE's SQLiteConstraintException is caught per index and "
            "logged, leaving the store de-indexed). Measured 10 groups in "
            "the campaign's v5 payload while raw_string reported 48, so a "
            "validator that checked only raw_string returned restorable=True "
            "on a payload this DDL rejects. Rows with a NULL in any of the "
            "five are excluded on purpose: SQLite's UNIQUE treats NULLs as "
            "distinct, so they cannot collide. No automatic repair is "
            "offered: when the group is also a raw_string duplicate "
            "'dedupe_jids' clears it as a side effect (measured: all 10 v5 "
            "groups are), but a 5-tuple duplicate carrying DISTINCT "
            "raw_strings is two different contacts by the app's other key "
            "and merging them is not a decision this module makes silently."
        ),
    ),
    _Check(
        code="message_media_impossible",
        severity=SEV_DEFECT,
        needs=(
            ("message_media", ("message_row_id",)),
            ("message", ("_id", "message_type")),
        ),
        sql=(
            "SELECT COUNT(*) FROM message_media mm "  # nosec B608 - see below
            "JOIN message m ON m._id = mm.message_row_id "
            # _placeholders interpolates only '?' markers; the values are bound
            # from a module constant via _Check.params and never reach the text.
            "WHERE m.message_type IN (%s)" % _placeholders(_NON_MEDIA_MESSAGE_TYPES)
        ),
        params=_NON_MEDIA_MESSAGE_TYPES,
        detail=(
            "message_media rows on message types that natively never carry "
            "media (0/4/5/7). Native coverage is a clean partition; these "
            "are the iPhone converter's residue and make the restored store "
            "claim media for text messages."
        ),
        repair="drop_impossible_media",
    ),
    _Check(
        code="message_status_inbound_transient",
        severity=SEV_DEFECT,
        needs=(("message", ("status", "from_me")),),
        sql="SELECT COUNT(*) FROM message WHERE status = ? AND from_me = 0",
        params=(_TRANSIENT_OUTBOUND_STATUS,),
        detail=(
            "messages with status=1 AND from_me=0 -- a transient OUTBOUND "
            "state that occurs 0 times in 603,486 WhatsApp-written rows. "
            "They also carry synthetic-looking key_ids and no covering "
            "receipt_user / receipt_device rows."
        ),
        repair="normalise_inbound_status",
    ),
    _Check(
        code="jid_server_out_of_vocabulary",
        severity=SEV_DEFECT,
        needs=(("jid", ("server",)),),
        sql=(
            "SELECT COUNT(*) FROM jid WHERE server IS NOT NULL "  # nosec B608 - only '?' markers are interpolated; the 11 server names are bound from a module constant via _Check.params
            "AND server NOT IN (%s)" % _placeholders(_NATIVE_JID_SERVERS)
        ),
        params=_NATIVE_JID_SERVERS,
        detail=(
            "jid rows whose server is outside the closed 11-value vocabulary "
            "a WhatsApp-written store uses (%s)." % ", ".join(_NATIVE_JID_SERVERS)
        ),
        repair="prune_out_of_vocabulary_jids",
    ),
    _Check(
        code="message_sort_id_zero",
        severity=SEV_DEFECT,
        needs=(("message", ("_id", "sort_id")),),
        sql="SELECT COUNT(*) FROM message WHERE sort_id = 0 AND _id <> ?",
        params=(_NATIVE_SORT_ID_SENTINEL_ROW,),
        detail=(
            "messages with sort_id = 0 other than the _id = 1 sentinel every "
            "WhatsApp-written file carries. Residue of a converter that did "
            "not assign an ordering key."
        ),
        repair="renumber_zero_sort_ids",
    ),
    _Check(
        code="message_receipt_server_timestamp_null",
        severity=SEV_DEFECT,
        needs=(("message", ("receipt_server_timestamp",)),),
        sql=("SELECT COUNT(*) FROM message WHERE receipt_server_timestamp IS NULL"),
        detail=(
            "messages with a NULL receipt_server_timestamp where WhatsApp's "
            "writer uses the sentinel -1 (non-NULL in 603,486/603,486 "
            "native rows)."
        ),
        repair="backfill_receipt_server_timestamp",
    ),
    _Check(
        code="jid_raw_string_blank",
        severity=SEV_DEFECT,
        needs=(("jid", ("raw_string",)),),
        sql="SELECT COUNT(*) FROM jid WHERE raw_string IS NULL OR raw_string = ''",
        detail=(
            "jid rows with no usable raw_string. Not a blocker -- SQLite's "
            "UNIQUE index treats NULLs as distinct, so they do not break "
            "jid_raw_string_index (two '' rows would, and are counted by "
            "jid_raw_string_duplicates as well) -- but every chat keyed on "
            "one is an orphan this module can never place. Measured 0 in the "
            "app-written v5 file."
        ),
    ),
    _Check(
        code="message_group_sender_missing",
        severity=SEV_DEFECT,
        needs=(
            ("message", ("from_me", "sender_jid_row_id", "chat_row_id")),
            ("chat", ("_id", "jid_row_id")),
            ("jid", ("_id", "server")),
        ),
        sql=(
            "SELECT COUNT(*) FROM message m JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id "
            "WHERE m.from_me = 0 AND m.sender_jid_row_id IS NULL AND j.server = ?"
        ),
        params=("g.us",),
        detail=(
            "incoming GROUP message(s) with no sender (sender_jid_row_id "
            "NULL) -- restored as-is they would be expected to show no author. "
            "WhatsApp's own writer leaves none: the phone's own store "
            "attributes 446,594 of its 446,595 incoming group messages and "
            "gives the last one 0, not NULL (measured 2026-11-13). The "
            "campaign's v5 payload held 2,779, from a converter that re-keyed "
            "iPhone messages and dropped their ZGROUPMEMBER. No boolean repair: "
            "the sender has to come from a store that still holds it -- "
            "wv.py repair <target> --backfill-group-senders-from <the source "
            "phone's msgstore, or the iPhone's ChatStorage.sqlite>."
        ),
    ),
)

#: What :meth:`Reconciler.backfill_group_senders` reads in the TARGET: which
#: messages are incoming, which chats are groups, and the text/instant a
#: content match compares.
_SENDER_TARGET_NEEDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (
        "message",
        ("_id", "chat_row_id", "from_me", "key_id", "sender_jid_row_id")
        + ("timestamp", "text_data"),
    ),
    ("chat", ("_id", "jid_row_id")),
    ("jid", ("_id", "raw_string", "server")),
)

#: The two reference shapes a group sender can be recovered from: an Android
#: msgstore and an iPhone ChatStorage.sqlite -- ``{kind: {table: columns}}``.
_SENDER_REFERENCE_SHAPES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "android": {
        "message": ("key_id", "from_me", "chat_row_id", "sender_jid_row_id"),
        "chat": ("_id", "jid_row_id"),
        "jid": ("_id", "raw_string"),
    },
    "ios": {
        "ZWAMESSAGE": ("ZSTANZAID", "ZISFROMME", "ZCHATSESSION", "ZGROUPMEMBER"),
        "ZWACHATSESSION": ("Z_PK", "ZCONTACTJID"),
        "ZWAGROUPMEMBER": ("Z_PK", "ZMEMBERJID"),
    },
}

#: The columns a CONTENT match needs in each reference shape. A reference
#: without them (an older schema with no text) is matched by key_id only.
_SENDER_CONTENT_COLUMNS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "android": ("message", ("timestamp", "text_data")),
    "ios": ("ZWAMESSAGE", ("ZMESSAGEDATE", "ZTEXT")),
}

#: Candidates: incoming group messages with a NULL sender, plus what a match
#: compares. The ``?`` binds ``'g.us'``.
_SENDER_WANT_SQL = (
    "CREATE TEMP TABLE _wv_sender_want AS SELECT m._id AS mid, "
    "m.chat_row_id AS chat_id, j.raw_string AS chat, m.key_id AS key_id, "
    "m.text_data AS txt, m.timestamp AS ts FROM message m "
    "JOIN chat c ON c._id = m.chat_row_id JOIN jid j ON j._id = c.jid_row_id "
    "WHERE m.from_me = 0 AND m.sender_jid_row_id IS NULL AND j.server = ?"
)

#: Stage 1 -- same group, same key_id, incoming. ``sender`` is NULL when the
#: reference row names nobody (Android ``0``/NULL, iPhone no ZGROUPMEMBER).
_SENDER_KEY_SQL: Dict[str, str] = {
    "android": (
        "INSERT INTO _wv_sender_match (mid, sender, how) "
        "SELECT w.mid, rj.raw_string, 'key' FROM _wv_sender_want w "
        "JOIN wv_ref.message rm ON rm.key_id = w.key_id "
        "AND COALESCE(rm.from_me, 0) = 0 "
        "JOIN wv_ref.chat rc ON rc._id = rm.chat_row_id "
        "JOIN wv_ref.jid rcj ON rcj._id = rc.jid_row_id "
        "AND rcj.raw_string = w.chat "
        "LEFT JOIN wv_ref.jid rj ON rj._id = rm.sender_jid_row_id "
        "AND rm.sender_jid_row_id > 0"
    ),
    "ios": (
        "INSERT INTO _wv_sender_match (mid, sender, how) "
        "SELECT w.mid, gm.ZMEMBERJID, 'key' FROM _wv_sender_want w "
        "JOIN wv_ref.ZWAMESSAGE m ON m.ZSTANZAID = w.key_id "
        "AND COALESCE(m.ZISFROMME, 0) = 0 "
        "JOIN wv_ref.ZWACHATSESSION cs ON cs.Z_PK = m.ZCHATSESSION "
        "AND cs.ZCONTACTJID = w.chat "
        "LEFT JOIN wv_ref.ZWAGROUPMEMBER gm ON gm.Z_PK = m.ZGROUPMEMBER"
    ),
}

#: Every key_id the TARGET already holds per group, any direction. A
#: reference row carrying one of them is that message's own row, so a
#: content match must never borrow it for a different (re-keyed) message.
_SENDER_CLAIMED_SQL = (
    "CREATE TEMP TABLE _wv_sender_claimed AS SELECT j.raw_string AS chat, "
    "m.key_id AS key_id FROM message m "
    "JOIN chat c ON c._id = m.chat_row_id JOIN jid j ON j._id = c.jid_row_id "
    "WHERE j.server = ? AND m.key_id IS NOT NULL"
)

#: Stage 2, only for candidates stage 1 did not reach -- a converter that
#: RE-KEYED messages leaves content as the only link: same group, same
#: instant (within 1 s), identical non-empty text, incoming. ``ref_row`` lets
#: the resolution insist on one-to-one; ``claimed`` marks a reference row
#: whose own key_id another message in the target already carries -- then the
#: candidate is a re-keyed DUPLICATE of that message, not an orphan to
#: attribute (1,709 such on the campaign's v5 payload, measured 14.11.2026).
#: iPhone dates are seconds since 2001-01-01 (unix 978307200); Android
#: timestamps are ms.
_SENDER_CONTENT_SQL: Dict[str, str] = {
    "android": (
        "INSERT INTO _wv_sender_match (mid, sender, how, ref_row, claimed) "
        "SELECT w.mid, rj.raw_string, 'content', rm._id, "
        "EXISTS (SELECT 1 FROM _wv_sender_claimed k "
        "WHERE k.chat = w.chat AND k.key_id = rm.key_id) "
        "FROM _wv_sender_want w "
        "JOIN wv_ref.jid rcj ON rcj.raw_string = w.chat "
        "JOIN wv_ref.chat rc ON rc.jid_row_id = rcj._id "
        "JOIN wv_ref.message rm ON rm.chat_row_id = rc._id "
        "AND COALESCE(rm.from_me, 0) = 0 "
        "AND rm.timestamp BETWEEN w.ts - 1000 AND w.ts + 1000 "
        "AND rm.text_data = w.txt "
        "LEFT JOIN wv_ref.jid rj ON rj._id = rm.sender_jid_row_id "
        "AND rm.sender_jid_row_id > 0 "
        "WHERE w.txt IS NOT NULL AND w.txt <> '' "
        "AND w.mid NOT IN (SELECT mid FROM _wv_sender_match)"
    ),
    "ios": (
        "INSERT INTO _wv_sender_match (mid, sender, how, ref_row, claimed) "
        "SELECT w.mid, gm.ZMEMBERJID, 'content', m.Z_PK, "
        "EXISTS (SELECT 1 FROM _wv_sender_claimed k "
        "WHERE k.chat = w.chat AND k.key_id = m.ZSTANZAID) "
        "FROM _wv_sender_want w "
        "JOIN wv_ref.ZWACHATSESSION cs ON cs.ZCONTACTJID = w.chat "
        "JOIN wv_ref.ZWAMESSAGE m ON m.ZCHATSESSION = cs.Z_PK "
        "AND COALESCE(m.ZISFROMME, 0) = 0 "
        "AND m.ZMESSAGEDATE BETWEEN w.ts / 1000.0 - 978307200 - 1 "
        "AND w.ts / 1000.0 - 978307200 + 1 "
        "AND m.ZTEXT = w.txt "
        "LEFT JOIN wv_ref.ZWAGROUPMEMBER gm ON gm.Z_PK = m.ZGROUPMEMBER "
        "WHERE w.txt IS NOT NULL AND w.txt <> '' "
        "AND w.mid NOT IN (SELECT mid FROM _wv_sender_match)"
    ),
}

#: Why a reference without text cannot drive a duplicate removal.
_NO_TEXT_REFERENCE = (
    "the reference holds no message text to compare (%s needs %s), so a "
    "re-keyed copy cannot be tied to its original"
)

#: Per CLAIMED content row of a candidate: the target messages carrying that
#: reference row's key in the candidate's chat -- incoming, never the
#: candidate itself -- and whether text and instant agree EXACTLY (0/1, never
#: NULL). A converter writes a copy and its original from one source row:
#: measured on v5, all 1,603 identical-text pairs share the instant to the
#: millisecond. Exactness is what keeps a distinct message that merely says
#: the same thing a moment later from being taken for a copy.
_DUP_PAIR_SQL: Dict[str, str] = {
    "android": (
        "SELECT x.mid, x.ref_row, o._id, o.key_id, "
        "(o.text_data = w.txt AND o.timestamp = w.ts) IS 1 "
        "FROM temp._wv_sender_match x "
        "JOIN temp._wv_sender_want w ON w.mid = x.mid "
        "JOIN wv_ref.message r ON r._id = x.ref_row "
        "LEFT JOIN message o ON o.chat_row_id = w.chat_id "
        "AND o.key_id = r.key_id AND o.from_me = 0 AND o._id <> x.mid "
        "WHERE x.claimed = 1"
    ),
    "ios": (
        "SELECT x.mid, x.ref_row, o._id, o.key_id, "
        "(o.text_data = w.txt AND o.timestamp = w.ts) IS 1 "
        "FROM temp._wv_sender_match x "
        "JOIN temp._wv_sender_want w ON w.mid = x.mid "
        "JOIN wv_ref.ZWAMESSAGE r ON r.Z_PK = x.ref_row "
        "LEFT JOIN message o ON o.chat_row_id = w.chat_id "
        "AND o.key_id = r.ZSTANZAID AND o.from_me = 0 AND o._id <> x.mid "
        "WHERE x.claimed = 1"
    ),
}

#: Candidates whose OWN key_id the reference holds anywhere (another chat,
#: the other direction): the reference knows them as messages of their own,
#: so they are never taken for a copy of something else (0 on v5).
_DUP_OWN_KEY_SQL: Dict[str, str] = {
    "android": (
        "SELECT DISTINCT w.mid FROM temp._wv_sender_want w "
        "JOIN wv_ref.message r ON r.key_id = w.key_id"
    ),
    "ios": (
        "SELECT DISTINCT w.mid FROM temp._wv_sender_want w "
        "JOIN wv_ref.ZWAMESSAGE r ON r.ZSTANZAID = w.key_id"
    ),
}

#: The zero-loss EXCEPT, kept as a temp table so a removal manifest can be
#: checked against the very pairs it has to account for. ``%(src)s`` is the
#: ``srcv<n>`` alias, built from an int loop index -- never caller input.
_MISSING_PAIRS_SQL = (
    "CREATE TEMP TABLE _wv_miss AS "
    "SELECT j.raw_string AS chat, m.key_id AS key_id FROM %(src)s.message m "
    "JOIN %(src)s.chat c ON c._id = m.chat_row_id "
    "JOIN %(src)s.jid j ON j._id = c.jid_row_id "
    "WHERE j.raw_string IS NOT NULL AND j.raw_string <> '' "
    "EXCEPT "
    "SELECT j.raw_string, t.key_id FROM main.message t "
    "JOIN main.chat c ON c._id = t.chat_row_id "
    "JOIN main.jid j ON j._id = c.jid_row_id"
)

#: The manifest entries that name each removed key and each kept key once per
#: chat: the repair never ties two copies to one original, so a manifest that
#: does is not one it wrote.
_ENTRY_OK_SQL = (
    "CREATE TEMP TABLE _wv_entry_ok AS SELECT a.chat AS chat, "
    "a.removed AS removed, a.kept AS kept FROM temp._wv_accept a "
    "WHERE (SELECT COUNT(*) FROM temp._wv_accept b "
    "WHERE b.chat = a.chat AND b.kept = a.kept) = 1 "
    "AND (SELECT COUNT(*) FROM temp._wv_accept b "
    "WHERE b.chat = a.chat AND b.removed = a.removed) = 1"
)

#: How many incoming target rows carry each named original's key in its chat;
#: the repair only removes a copy whose original is the ONE such row.
_KEPT_CARRIERS_SQL = (
    "CREATE TEMP TABLE _wv_kept AS SELECT k.chat AS chat, k.kept AS kept, "
    "COUNT(t._id) AS n FROM (SELECT DISTINCT chat, kept FROM temp._wv_accept) k "
    "JOIN main.jid j ON j.raw_string = k.chat "
    "JOIN main.chat c ON c.jid_row_id = j._id "
    "JOIN main.message t ON t.chat_row_id = c._id AND t.key_id = k.kept "
    "AND t.from_me = 0 GROUP BY k.chat, k.kept"
)

#: The missing pairs a manifest entry accounts for, re-checking the repair's
#: own rule against the files: the absent source row is an incoming group
#: message with no sender and non-empty text; the named original is incoming,
#: the only incoming row with its key in that chat, named by no other entry,
#: and has the identical text at the identical instant. What this cannot
#: check is that the original is the copy's own -- the repair took that from
#: its reference. ``%(src)s`` as in :data:`_MISSING_PAIRS_SQL`.
_ACCEPTED_PAIRS_SQL = (
    "SELECT DISTINCT x.chat, x.key_id FROM temp._wv_miss x "
    "JOIN temp._wv_entry_ok a ON a.chat = x.chat AND a.removed = x.key_id "
    "JOIN temp._wv_kept k ON k.chat = a.chat AND k.kept = a.kept AND k.n = 1 "
    "JOIN %(src)s.jid sj ON sj.raw_string = a.chat "
    "JOIN %(src)s.chat sc ON sc.jid_row_id = sj._id "
    "JOIN %(src)s.message sm ON sm.chat_row_id = sc._id "
    "AND sm.key_id = a.removed "
    "JOIN main.jid tj ON tj.raw_string = a.chat "
    "JOIN main.chat tc ON tc.jid_row_id = tj._id "
    "JOIN main.message tm ON tm.chat_row_id = tc._id AND tm.key_id = a.kept "
    "AND tm.from_me = 0 "
    "WHERE a.chat LIKE '%%@g.us' "
    "AND sm.from_me = 0 AND sm.sender_jid_row_id IS NULL "
    "AND sm.text_data IS NOT NULL AND sm.text_data <> '' "
    "AND tm.text_data = sm.text_data AND tm.timestamp = sm.timestamp"
)

#: Source columns the manifest check reads; a source without them cannot be
#: checked, so a manifest accounts for none of its absent keys.
_PROOF_SOURCE_COLUMNS = (
    "chat_row_id",
    "key_id",
    "from_me",
    "sender_jid_row_id",
    "text_data",
    "timestamp",
)

#: The proof's scratch tables, dropped before and after every proof.
_PROOF_SCRATCH = ("_wv_accept", "_wv_entry_ok", "_wv_kept", "_wv_miss")

#: ``message_media`` column-level NULL check, run separately because its
#: column list is discovered from the target rather than declared.
_MEDIA_NULL_CODE = "message_media_null_in_populated_column"
_TOOL_INDEX_CODE = "tool_indexes_present"
_BARE_SYSTEM_CODE = "message_system_row_missing"

#: Codes whose severity is :data:`SEV_BLOCKER`. Derived, never re-listed, so
#: it cannot drift from :data:`_PREFLIGHT_CHECKS`. Used by
#: :attr:`PreflightReport.restorable` so a blocker check that could not RUN
#: is not reported as a blocker check that PASSED.
_BLOCKER_CODES = frozenset(
    check.code for check in _PREFLIGHT_CHECKS if check.severity == SEV_BLOCKER
)

#: Repairs, in execution order, with the target columns each one reads or
#: writes. Declarative for the same reason as :data:`_PREFLIGHT_CHECKS`:
#: :meth:`Reconciler.repair` is one loop, so the seventh repair costs no more
#: untested control flow than the first. Each name is both the
#: :class:`RepairOptions` attribute and the ``_repair_<name>`` method.
_REPAIRS: Tuple[Tuple[str, Tuple[Tuple[str, Tuple[str, ...]], ...]], ...] = (
    ("dedupe_jids", (("jid", ("_id", "raw_string")),)),
    (
        "drop_impossible_media",
        (
            ("message_media", ("message_row_id",)),
            ("message", ("_id", "message_type")),
        ),
    ),
    ("normalise_inbound_status", (("message", ("status", "from_me")),)),
    (
        "prune_out_of_vocabulary_jids",
        (("jid", ("_id", "server")), ("chat", ("_id", "jid_row_id"))),
    ),
    (
        "backfill_receipt_server_timestamp",
        (("message", ("receipt_server_timestamp",)),),
    ),
    # message_row_id: the cohort fingerprint SQL in _media_null_cohorts reads
    # it, so a table without it cannot be scoped and the repair must not run.
    ("backfill_media_sentinels", (("message_media", ("message_row_id",)),)),
    ("renumber_zero_sort_ids", (("message", ("_id", "sort_id")),)),
    # Last: the repairs above run faster with the indexes still in place.
    ("strip_tool_indexes", ()),
)

#: ``{repair name: requirements}`` -- the same table as :data:`_REPAIRS`, keyed
#: for the one place that must ask about a repair before the loop reaches it.
_REPAIR_NEEDS = dict(_REPAIRS)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


@dataclass
class IngestReport:
    """Outcome of merging one source archive into the target.

    Attributes:
        source_label: Human label supplied by the caller (or the path).
        source_path: Path of the ingested source DB.
        inserted: Messages inserted into the target.
        duplicates_skipped: Messages skipped because ``(chat_jid, key_id)``
            already existed in the target (or earlier in this run).
        orphans_excluded: Messages excluded because they could not be placed
            in the canonical store — their ``chat_row_id`` has no resolvable
            chat/jid, or they live in a source schema this merge cannot read
            (legacy Android ``messages``, iOS ``ZWAMESSAGE``). Counted and
            reported, never inserted and never silently dropped: every source
            message is accounted for as inserted, duplicate or excluded.
        chats_created: Chats (with their jid rows) created in the target.
        media_copied: ``message_media`` rows copied for inserted messages.
    """

    source_label: str = ""
    source_path: str = ""
    inserted: int = 0
    duplicates_skipped: int = 0
    orphans_excluded: int = 0
    chats_created: int = 0
    media_copied: int = 0


@dataclass
class ChatGap:
    """Per-chat divergence between the phone DB and the canonical archive.

    Attributes:
        jid: Chat jid ``raw_string``.
        name: Chat subject (phone preferred, archive as fallback); ``""``
            when neither side names the chat.
        only_on_phone: Messages present only on the phone.
        only_in_archive: Messages present only in the archive.
        cause: Why the gap exists — exactly one of
            ``"chat absent on phone"`` (no chat row on the phone),
            ``"chat absent in archive"`` (no chat row in the archive) or
            ``"key_id coverage differs"`` (both sides hold the chat).
            An unreadable phone DB is *not* reported as a gap: it raises
            :class:`sqlite3.Error` out of :meth:`Reconciler.gap_report`.
    """

    jid: str
    name: str = ""
    only_on_phone: int = 0
    only_in_archive: int = 0
    cause: str = ""


@dataclass
class ReconciliationReport:
    """Aggregate outcome of a full reconcile run.

    Attributes:
        total_messages: Message count in the target after the merge.
        total_chats: Chat count in the target after the merge.
        per_source_reports: One :class:`IngestReport` per source, in order.
        gaps: Per-chat phone-vs-archive gaps (empty unless ``phone_path`` was
            passed to :meth:`Reconciler.reconcile`).
    """

    total_messages: int = 0
    total_chats: int = 0
    per_source_reports: List[IngestReport] = field(default_factory=list)
    gaps: List[ChatGap] = field(default_factory=list)


@dataclass
class JidDedupReport:
    """Outcome of collapsing duplicate ``jid.raw_string`` rows.

    Attributes:
        groups_found: Duplicate ``raw_string`` groups seen (truthy
            raw_strings only -- a group of ``''`` rows is counted in
            ``blank_groups_found`` instead).
        groups_collapsed: Groups actually collapsed to one canonical row.
        rows_removed: Surplus ``jid`` rows deleted. Always
            ``sum(len(group) - 1)`` over the collapsed groups.
        referrers_updated: Referrer row updates performed. This is the number
            that makes a de-duplication correct rather than cosmetic: fixing
            only the ``jid`` table leaves every pointer aimed at a row that
            no longer exists. Measured scale for the campaign's v5 store:
            48 groups, 48 jid rows removed, 1,938 referrer updates.
        per_column: ``"table.column" -> rows updated``, for every discovered
            referrer that actually pointed at a collapsed row.
        columns_scanned: Referrer columns discovered in the target schema
            (100 in the app-written v5 schema's 312 tables).
        sentinel_groups_skipped: Groups refused because a member's ``_id`` is
            a :data:`_JID_POINTER_SENTINELS` value, so remapping it would
            rewrite every "no jid" marker in the store.
        collision_groups_skipped: Groups refused because collapsing them
            would put two rows in a column under a single-column UNIQUE
            index -- the ``chat.jid_row_id UNIQUE`` case. Reported, not
            forced: merging two chat rows is a semantic decision this module
            does not make silently.
        blank_groups_found: Duplicate groups whose ``raw_string`` is ``''``.
            Reported, never collapsed: two unkeyable jid rows are not
            evidence of one contact, and SQLite's UNIQUE index *does* reject
            them, so they stay visible to :meth:`Reconciler.preflight`.
    """

    groups_found: int = 0
    groups_collapsed: int = 0
    rows_removed: int = 0
    referrers_updated: int = 0
    per_column: Dict[str, int] = field(default_factory=dict)
    columns_scanned: int = 0
    sentinel_groups_skipped: int = 0
    collision_groups_skipped: int = 0
    blank_groups_found: int = 0


@dataclass
class PreflightFinding:
    """One thing wrong with a payload, named and counted.

    Attributes:
        code: Stable machine identifier (see :data:`_PREFLIGHT_CHECKS`).
        severity: :data:`SEV_BLOCKER`, :data:`SEV_DEFECT` or
            :data:`SEV_NOT_CHECKED`.
        count: Rows (or groups, for the duplicate checks) affected. ``-1``
            for :data:`SEV_NOT_CHECKED`, which means "not measured", never
            "zero".
        detail: Human explanation including the restore-time consequence.
        repair: :class:`RepairOptions` flag that fixes it, or ``""``.
    """

    code: str
    severity: str
    count: int
    detail: str
    repair: str = ""


@dataclass
class PreflightReport:
    """What :meth:`Reconciler.preflight` found, before anything is staged.

    Attributes:
        findings: Non-zero findings plus every :data:`SEV_NOT_CHECKED`
            report. A check that ran and found nothing produces no finding --
            its measured ``0`` is in :attr:`counts`.
        counts: ``code -> measured count`` for *every* check, so a caller can
            tell "ran, found none" (``0``) from "could not run" (``-1``).
    """

    findings: List[PreflightFinding] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)

    @property
    def blockers(self) -> List[PreflightFinding]:
        """Findings the app's own importer cannot express at all."""
        return [f for f in self.findings if f.severity == SEV_BLOCKER]

    @property
    def defects(self) -> List[PreflightFinding]:
        """Findings that import but diverge from WhatsApp's own writer."""
        return [f for f in self.findings if f.severity == SEV_DEFECT]

    @property
    def not_checked(self) -> List[PreflightFinding]:
        """Checks that could not run because the target lacks their inputs."""
        return [f for f in self.findings if f.severity == SEV_NOT_CHECKED]

    @property
    def unchecked_blockers(self) -> List[PreflightFinding]:
        """Blocker checks that could not run on this target."""
        return [f for f in self.not_checked if f.code in _BLOCKER_CODES]

    @property
    def restorable(self) -> bool:
        """``True`` only when every blocker check RAN and found nothing.

        A blocker check that could not run is ``NOT-CHECKED``, never green,
        so :attr:`unchecked_blockers` fails this just like a real finding
        does.

        Deliberately *not* named ``ok``: a payload with zero blockers can
        still carry every defect class, and a clean blocker list is not a
        prediction that a restore will succeed -- only that none of the
        importer invariants this validator knows about is violated.
        """
        return not self.blockers and not self.unchecked_blockers


@dataclass
class RepairOptions:
    """Which repairs :meth:`Reconciler.repair` may perform.

    Every flag defaults to ``False``. That is the whole point: the archives
    are records of last resort, so a repair only ever runs because a caller
    named it. :meth:`Reconciler.preflight` is the read-only default and each
    of its findings names the flag that fixes it.
    """

    dedupe_jids: bool = False
    drop_impossible_media: bool = False
    normalise_inbound_status: bool = False
    prune_out_of_vocabulary_jids: bool = False
    backfill_receipt_server_timestamp: bool = False
    backfill_media_sentinels: bool = False
    renumber_zero_sort_ids: bool = False
    strip_tool_indexes: bool = False

    @classmethod
    def everything(cls) -> "RepairOptions":
        """Every repair enabled -- for a caller that has read all of them."""
        return cls(**{f.name: True for f in fields(cls)})


@dataclass
class RepairReport:
    """What :meth:`Reconciler.repair` actually changed.

    Attributes:
        applied: Repair names that ran, in execution order.
        not_applicable: ``"name (target lacks ...)"`` for a repair that was
            requested but whose inputs are absent. Reported rather than
            silently skipped.
        jid_dedup: :class:`JidDedupReport` when ``dedupe_jids`` ran.
        media_dropped: Impossible ``message_media`` rows deleted.
        statuses_normalised: ``status=1 AND from_me=0`` rows rewritten to
            :data:`_NATIVE_INBOUND_STATUS`.
        jids_pruned: Out-of-vocabulary ``jid`` rows deleted (with their
            chats).
        jids_pruned_skipped: Out-of-vocabulary ``jid`` rows left alone
            because something still refers to them or their chats hold
            content -- deleting those would lose data.
        receipt_timestamps_backfilled: NULL ``receipt_server_timestamp``
            values replaced with the native ``-1`` sentinel.
        media_cells_backfilled: NULL ``message_media`` cells filled from a
            value the store itself proves is that column's constant.
        media_columns_unmappable: ``message_media`` cohort columns this
            store carries no single exact constant for, so any fill would be
            fabricated. A cohort group containing one is left whole -- its
            provable columns stay NULL too -- so the preflight keeps
            reporting the gap. Reported on purpose -- see
            :meth:`Reconciler._repair_backfill_media_sentinels`.
        sort_ids_renumbered: ``sort_id = 0`` rows given a fresh ordering key.
        tool_indexes_stripped: This tool's merge indexes dropped by
            ``strip_tool_indexes`` that would otherwise have stayed in the
            file (leftovers of an older run, or a store this tool created).
    """

    applied: List[str] = field(default_factory=list)
    not_applicable: List[str] = field(default_factory=list)
    jid_dedup: Optional[JidDedupReport] = None
    media_dropped: int = 0
    statuses_normalised: int = 0
    jids_pruned: int = 0
    jids_pruned_skipped: int = 0
    receipt_timestamps_backfilled: int = 0
    media_cells_backfilled: int = 0
    media_columns_unmappable: List[str] = field(default_factory=list)
    sort_ids_renumbered: int = 0
    tool_indexes_stripped: List[str] = field(default_factory=list)


@dataclass
class SenderBackfillReport:
    """What :meth:`Reconciler.backfill_group_senders` did, case by case.

    Every candidate lands in exactly one bucket, so the counters always sum
    to :attr:`candidates`: nothing is skipped silently.

    Attributes:
        reference_kind: ``"android"`` or ``"ios"``.
        candidates: Incoming group messages whose sender was NULL.
        filled_by_key: Filled from a reference row with the same key_id.
        filled_by_content: Filled from the ONE reference row with the same
            group, instant (within 1 s) and text -- for re-keyed messages.
        no_match: No reference row matched at all.
        reference_without_sender: The matching reference row names nobody
            either.
        ambiguous: More than one possible sender (two content matches, key
            matches naming different senders, or a sender whose raw_string
            maps to more than one jid row here) -- left NULL, not guessed.
        sender_jid_absent: The reference names a sender this store has no
            jid row for. A jid row is never fabricated.
        key_collision: Writing the sender would make two rows of one message
            identical in ``(chat_row_id, from_me, key_id, sender)`` -- an
            already-attributed twin, or a twin filled earlier in this run.
            Left NULL: a duplicate message key could break a UNIQUE index on
            restore (whether WhatsApp builds one is not established).
        duplicate_suspected: Every content match's reference row carries a
            key_id that ANOTHER message in this store already has, in the same
            group: the candidate is a re-keyed duplicate of that message, not
            an orphan. Left NULL and counted -- removing duplicates is a
            different decision. Measured on the campaign's v5 payload: 1,709.
    """

    reference_kind: str
    candidates: int = 0
    filled_by_key: int = 0
    filled_by_content: int = 0
    no_match: int = 0
    reference_without_sender: int = 0
    ambiguous: int = 0
    sender_jid_absent: int = 0
    key_collision: int = 0
    duplicate_suspected: int = 0

    @property
    def filled(self) -> int:
        """Senders written, by either match."""
        return self.filled_by_key + self.filled_by_content


@dataclass
class RekeyedDuplicateReport:
    """What :meth:`Reconciler.drop_rekeyed_duplicates` did, copy by copy.

    Every suspected copy lands in exactly one of :attr:`removed`,
    :attr:`kept_differs`, :attr:`kept_ambiguous` and :attr:`kept_referenced`,
    so they always sum to :attr:`suspected`: nothing is skipped silently.

    Attributes:
        reference_kind: ``"android"`` or ``"ios"``.
        suspected: Incoming group messages with a NULL sender whose every
            content match is a reference row that ANOTHER message in this
            store already carries -- the set the sender backfill reports as
            ``duplicate_suspected`` (1,709 on the campaign's v5 payload).
        removed: Copies deleted.
        kept_differs: Exactly one original, but its text or its instant (to
            the millisecond) is not identical -- e.g. an iPhone group event
            whose original is a bare system stub with no text (106 on v5).
        kept_ambiguous: The copy has no key, the reference holds the copy's
            own key, it matches more than one reference row or a row another
            copy also matches, or not exactly one incoming original carries
            the key.
        kept_referenced: Something in this store points at the copy (a
            ``*message_row_id`` column, or ``message_quoted.key_id``), so
            deleting it would leave a dangling pointer.
        removals: ``(chat, removed key_id, kept key_id)`` per removed copy,
            sorted -- exactly what the manifest records.
    """

    reference_kind: str
    suspected: int = 0
    removed: int = 0
    kept_differs: int = 0
    kept_ambiguous: int = 0
    kept_referenced: int = 0
    removals: List[Removal] = field(default_factory=list)


@dataclass
class ZeroLossResult:
    """What :meth:`Reconciler.verify_zero_loss_detail` proved.

    Counts are distinct ``(jid, key_id)`` pairs over all sources.

    Attributes:
        ok: ``True`` only when every non-orphan source ``(jid, key_id)`` is in
            the target or accounted for by a removal-manifest entry, and every
            source's messages could be read.
        missing: Source pairs absent from the target and NOT accounted for.
        accepted: Absent source pairs a manifest entry accounts for under the
            repair's own rule (see :meth:`Reconciler.verify_zero_loss_detail`).
    """

    ok: bool
    missing: int = 0
    accepted: int = 0


# ---------------------------------------------------------------------------
# Reconciler
# ---------------------------------------------------------------------------


class Reconciler:
    """Merge multiple WhatsApp ``msgstore.db`` archives into one target store.

    The target may be an existing msgstore (its schema is introspected and
    respected) or a nonexistent/empty path, in which case the canonical
    campaign schema is bootstrapped first.

    Chats are matched by ``jid.raw_string`` exactly; message identity is the
    ``(raw_string, key_id)`` pair. Sources are opened read-only and each
    :meth:`ingest` runs in a single transaction (rolled back on error).
    """

    #: Minimum tables a source/target must have to be meaningful.
    REQUIRED_TABLES = ("jid", "chat", "message", "message_media")

    def __init__(
        self, target_path: str, read_only: bool = False, bootstrap: bool = True
    ):
        """Open (and if needed bootstrap) the canonical target store.

        Args:
            target_path: Path to the target msgstore DB. Created (with the
                canonical schema) if it does not exist or lacks tables --
                unless *read_only*, which never creates anything.
            read_only: Open the target through a ``?mode=ro`` URI and skip
                both bootstrap steps, so merely constructing a
                :class:`Reconciler` cannot change the file by a single byte.
                This is NOT a nicety. The default constructor runs
                :meth:`_ensure_schema` and :meth:`_ensure_indexes`, so
                pointing the *inspection* API at an archive rewrote it:
                measured on a 53,248-byte store, ``Reconciler(path)`` alone
                moved its sha256 and grew it to 69,632 bytes by adding four
                merge indexes. For an archive-of-record -- and for the
                plaintext whose md5 a crypt15 seal covers -- that is a
                mutation nobody asked for. :meth:`preflight`,
                :meth:`gap_report`, :meth:`verify_zero_loss` and
                :meth:`count_duplicate_pairs` are all read-only operations
                and all work in this mode; every writing method refuses with
                a named error instead of an opaque "attempt to write a
                readonly database".
            bootstrap: When ``False`` (what ``wv.py repair`` passes), refuse a
                path that does not exist, or that holds none of the canonical
                tables, instead of creating them there. Measured 14.11.2026:
                swapping ``repair``'s two paths turned an iPhone
                ChatStorage.sqlite into a msgstore -- four tables and four
                indexes written into the one store that still held the
                senders.

        Raises:
            sqlite3.Error: If the path exists but is not a usable SQLite DB,
                or (in *read_only* mode) if it does not exist at all.
            ValueError: If the path holds a foreign schema whose ``jid`` /
                ``chat`` / ``message`` tables lack the columns this module
                identifies messages by.
        """
        self.target_path = str(target_path)
        self._read_only = bool(read_only)
        # Taken by repair() before any repair runs; see
        # _repair_backfill_media_sentinels for why it cannot be recomputed.
        self._media_cohort_snapshot: List[Tuple[List[str], int]] = []
        # Merge indexes this handle created, and whether it created the store
        # itself; together they decide what close() drops (see close()).
        self._created_indexes: List[str] = []
        self._bootstrapped = False
        self._target_file = Path(self.target_path).resolve()
        if self._read_only:
            # No mkdir, no CREATE: a read-only open of a path that is not
            # already a database is an error, not an invitation to make one.
            self._conn = sqlite3.connect(
                self._readonly_uri(self._target_file), uri=True
            )
        else:
            if not bootstrap and not self._target_file.is_file():
                raise ValueError(
                    "%s does not exist; refusing to create a new store here"
                    % self.target_path
                )
            if not self._target_file.parent.exists():
                self._target_file.parent.mkdir(parents=True, exist_ok=True)
            # uri=True so ATTACH can later use read-only file: URIs.
            self._conn = sqlite3.connect(
                "file:" + quote(self._target_file.as_posix(), safe="/:"), uri=True
            )
        try:
            if not self._read_only:
                # A store with none of the canonical tables is being created
                # by this handle: it is this tool's own working store, and it
                # keeps its merge indexes for the next merge.
                self._bootstrapped = not any(
                    self._table_exists(self._conn, table)
                    for table in self.REQUIRED_TABLES
                )
                if self._bootstrapped and not bootstrap:
                    raise ValueError(
                        "%s is not a msgstore (it has none of jid, chat, "
                        "message, message_media); refusing to create those "
                        "tables in it" % self.target_path
                    )
                self._ensure_schema()
            # Validate before the indexes: ``idx_jid_raw_string`` itself needs
            # ``jid.raw_string``, so a foreign target must be rejected with a
            # schema message rather than an OperationalError from the DDL.
            self._validate_target_schema()
            if not self._read_only:
                self._ensure_indexes()
        except BaseException:
            # Never leak the handle: on Windows an open connection keeps a
            # lock on the file the caller is about to inspect or delete. And
            # never strand the indexes already built: each CREATE INDEX
            # autocommits, so a later failure (a damaged page, Ctrl-C, a full
            # disk) left them in an existing store (review, 14.11.2026).
            self._drop_created_indexes_quietly()
            self._conn.close()
            raise

    @property
    def read_only(self) -> bool:
        """``True`` when this handle cannot write to the target."""
        return self._read_only

    def _require_writable(self, operation: str) -> None:
        """Refuse a mutating operation on a read-only handle.

        Args:
            operation: The method name, quoted back to the caller.

        Raises:
            ValueError: Always, when this handle is read-only.
        """
        if self._read_only:
            raise ValueError(
                "%s() writes to the target, but this Reconciler was opened "
                "read-only. Re-open with Reconciler(path) -- and copy the "
                "file first if it is an archive you cannot replace." % operation
            )

    # -- public API ---------------------------------------------------------

    def ingest(self, source_path: str, source_label: str = "") -> IngestReport:
        """Merge one source archive into the target.

        Args:
            source_path: Path to a source ``msgstore.db`` (opened read-only).
            source_label: Optional human label used in the report.

        Returns:
            :class:`IngestReport` with inserted / duplicates_skipped /
            orphans_excluded / chats_created (+ media_copied) counts.

        Raises:
            FileNotFoundError: If ``source_path`` does not exist.
            ValueError: If the source is the target file itself, or if this
                handle was opened read-only.
            sqlite3.Error: On database corruption (transaction rolled back).
        """
        self._require_writable("ingest")
        src = self._open_source(source_path)
        label = source_label or Path(source_path).name
        try:
            try:
                report = self._ingest_source(src, label, str(source_path))
                self._conn.commit()
            except BaseException:
                # BaseException: Ctrl-C included, or close()'s commit would
                # persist a half-merged source.
                self._conn.rollback()
                raise
        finally:
            src.close()
        return report

    def reconcile(
        self, source_paths: List[str], phone_path: Optional[str] = None
    ) -> ReconciliationReport:
        """Ingest every source, then summarize the canonical store.

        Args:
            source_paths: Source DB paths, ingested in the given order.
            phone_path: Optional live-phone DB to diff against the archive
                after the merge; its gaps populate ``report.gaps``.

        Returns:
            :class:`ReconciliationReport` with post-merge totals, one
            :class:`IngestReport` per source and (optionally) chat gaps.
        """
        reports = [self.ingest(p) for p in source_paths]
        total_messages, total_chats = self._conn.execute(
            "SELECT (SELECT COUNT(*) FROM message), (SELECT COUNT(*) FROM chat)"
        ).fetchone()
        gaps = self.gap_report(phone_path) if phone_path else []
        return ReconciliationReport(
            total_messages=int(total_messages or 0),
            total_chats=int(total_chats or 0),
            per_source_reports=reports,
            gaps=gaps,
        )

    def verify_zero_loss(self, source_paths: List[str]) -> bool:
        """Prove (set-based EXCEPT) that no non-orphan source message was lost.

        For every source, computes::

            SELECT jid.raw_string, key_id FROM source non-orphan messages
            EXCEPT
            SELECT jid.raw_string, key_id FROM target messages

        and returns ``True`` only if every source's EXCEPT is empty. NULL
        ``key_id`` rows compare equal under SQL set semantics, matching the
        ingest rule that NULL-key messages are always inserted.

        The source side excludes chats whose jid has a NULL or empty
        ``raw_string``, because :meth:`ingest` classifies exactly those as
        orphans (an unresolvable jid row cannot key a message). Without that
        filter the proof reported a loss for a merge that was correct by its
        own documented contract. The target side is deliberately *not*
        filtered: a target row with a NULL ``raw_string`` can never satisfy a
        source pair, so leaving it in cannot mask a real loss.

        Args:
            source_paths: The source DB paths that were (or will be) merged.

        Returns:
            ``True`` when every ``(jid, key_id)`` from every source's
            non-orphan messages exists in the target; ``False`` otherwise.
        """
        return self.verify_zero_loss_detail(source_paths, stop_at_first_loss=True).ok

    def verify_zero_loss_detail(
        self,
        source_paths: List[str],
        accepted_removals: Iterable[Removal] = (),
        stop_at_first_loss: bool = False,
    ) -> ZeroLossResult:
        """:meth:`verify_zero_loss`, with counts and removal manifests.

        A re-keyed copy removed by :meth:`drop_rekeyed_duplicates` is absent
        from the target by key, exactly like a loss. ``accepted_removals``
        (read from the manifest that removal wrote) accounts for such a pair
        only under the repair's own rule, re-checked against the files: the
        absent source row is an incoming group message with no sender and
        non-empty text, and the named original is still in that chat --
        incoming, the only incoming row carrying its key, named by no other
        entry -- with the identical text at the identical instant. Any other
        absent pair still fails the proof. What no check can establish is that
        the named original is the copy's OWN original: the repair took that
        from its reference store, which must be the store the copies were
        converted from.

        Counts are distinct ``(jid, key_id)`` pairs over all sources, so a
        removal two sources both carried counts once.

        Args:
            source_paths: The source DB paths that were merged.
            accepted_removals: ``(chat, removed key_id, kept key_id)`` entries.
            stop_at_first_loss: Return at the first source with an absent pair
                nothing accounts for, without opening the rest -- what
                :meth:`verify_zero_loss` has always done.

        Returns:
            :class:`ZeroLossResult`.
        """
        entries = [list(entry) for entry in accepted_removals]
        unaccounted: Set[Tuple[str, Optional[str]]] = set()
        accepted: Set[Tuple[str, Optional[str]]] = set()
        self._drop_proof_scratch()  # what an interrupted proof may have left
        try:
            # DDL, not INSERT: Python's sqlite3 opens an implicit transaction
            # before DML, and DETACHing a source inside one fails with
            # "database srcv0 is locked". A proof leaves no transaction behind.
            self._conn.execute(
                "CREATE TEMP TABLE _wv_accept AS SELECT "
                "json_extract(value, '$[0]') AS chat, "
                "json_extract(value, '$[1]') AS removed, "
                "json_extract(value, '$[2]') AS kept FROM json_each(?)",
                (json.dumps(entries),),
            )
            if entries:
                self._conn.execute(_ENTRY_OK_SQL)
                self._conn.execute(_KEPT_CARRIERS_SQL)
            for idx, path in enumerate(source_paths):
                if not self._prove_source(
                    path, idx, bool(entries), unaccounted, accepted
                ):
                    # The source holds messages in a schema the merge cannot
                    # read, so they cannot have landed. A proof that cannot
                    # see a source must not vouch for it.
                    return ZeroLossResult(ok=False, missing=len(unaccounted))
                if stop_at_first_loss and unaccounted:
                    break
        finally:
            self._drop_proof_scratch()
        return ZeroLossResult(
            ok=not unaccounted,
            missing=len(unaccounted),
            accepted=len(accepted - unaccounted),
        )

    def _drop_proof_scratch(self) -> None:
        """Drop the proof's temp tables, whichever exist."""
        for table in _PROOF_SCRATCH:
            self._conn.execute("DROP TABLE IF EXISTS temp.%s" % table)

    def _prove_source(
        self,
        path: str,
        idx: int,
        use_manifest: bool,
        unaccounted: Set[Tuple[str, Optional[str]]],
        accepted: Set[Tuple[str, Optional[str]]],
    ) -> bool:
        """Add one source's absent pairs to ``unaccounted`` / ``accepted``.

        Returns:
            ``False`` only when the source holds messages in a table the
            merge cannot read; ``True`` otherwise.
        """
        src = self._open_source(path)
        try:
            if not self._table_exists(src, "message"):
                # Messages in a FOREIGN table are lost; an empty schema has
                # genuinely nothing to prove.
                return not self._unreadable_message_count(src)
            if not (self._table_exists(src, "chat") and self._jid_is_keyable(src)):
                # No chat table, no jid table, or a jid table with no
                # ``raw_string``: every message is an orphan, which ``ingest``
                # reports as ``orphans_excluded``, so nothing was lost and
                # there is nothing to prove.
                return True
            # A source lacking a column the manifest check reads cannot be
            # checked, so a manifest accounts for none of its absent keys.
            checkable = use_manifest and set(_PROOF_SOURCE_COLUMNS) <= set(
                self._columns(src, "message")
            )
        finally:
            src.close()
        alias = {"src": "srcv%d" % idx}
        self._conn.execute(
            "ATTACH DATABASE ? AS %(src)s" % alias,
            (self._readonly_uri(Path(path).resolve()),),
        )
        try:
            self._conn.execute(
                _MISSING_PAIRS_SQL % alias  # nosec B608 - alias from an int index
            )
            missing = set(self._conn.execute("SELECT chat, key_id FROM temp._wv_miss"))
            ok: Set[Tuple[str, Optional[str]]] = set()
            if missing and checkable:
                ok = set(
                    self._conn.execute(
                        _ACCEPTED_PAIRS_SQL % alias  # nosec B608 - alias from an int
                    )
                )
            unaccounted.update(missing - ok)
            accepted.update(ok)
        finally:
            self._conn.execute("DROP TABLE IF EXISTS temp._wv_miss")
            self._conn.execute("DETACH DATABASE %(src)s" % alias)
        return True

    def gap_report(self, phone_path: str) -> List[ChatGap]:
        """Diff per-chat message coverage between the phone DB and the target.

        Compares the ``(jid, key_id)`` sets (NULL keys included) side by side
        and reports every chat with at least one message on only one side.

        ``cause`` is classified from whether a *chat row* exists on each side,
        not from whether messages exist: a chat that is present but empty on
        one side is "key_id coverage differs", not "absent".

        Args:
            phone_path: Path to the live-phone ``msgstore.db`` (read-only).

        Returns:
            Sorted list of :class:`ChatGap` (only chats with a divergence).

        Raises:
            FileNotFoundError: If ``phone_path`` does not exist.
            ValueError: If ``phone_path`` is the target itself, or holds a
                ``jid`` table with no ``raw_string`` column (its chats have
                no identity to diff against).
            sqlite3.Error: If ``phone_path`` is not a readable SQLite DB.
        """
        phone = self._open_source(phone_path)
        try:
            self._validate_source_keying(phone, phone_path)
            phone_keys = self._jid_key_sets(phone)
            phone_names = self._chat_name_map(phone)
        finally:
            phone.close()
        arch_keys = self._jid_key_sets(self._conn)
        arch_names = self._chat_name_map(self._conn)

        gaps: List[ChatGap] = []
        for jid in sorted(set(phone_keys) | set(arch_keys)):
            p_keys = phone_keys.get(jid, set())
            a_keys = arch_keys.get(jid, set())
            only_phone = len(p_keys - a_keys)
            only_archive = len(a_keys - p_keys)
            if not only_phone and not only_archive:
                continue
            if jid not in phone_names:
                cause = "chat absent on phone"
            elif jid not in arch_names:
                cause = "chat absent in archive"
            else:
                cause = "key_id coverage differs"
            gaps.append(
                ChatGap(
                    jid=jid,
                    name=phone_names.get(jid) or arch_names.get(jid) or "",
                    only_on_phone=only_phone,
                    only_in_archive=only_archive,
                    cause=cause,
                )
            )
        return gaps

    def close(self) -> None:
        """Commit and close the target connection.

        The commit is unconditional even in :attr:`read_only` mode, and
        that is deliberate rather than an oversight. An ``if not
        self._read_only`` guard was written here first and then deleted,
        because it provably could not change behaviour: measured on a
        ``?mode=ro`` connection, ``commit()`` raises nothing and writes
        nothing in every state one can be in -- clean, after an explicit
        ``BEGIN`` (which IS accepted), and after a write inside that
        transaction was refused at the VFS layer with
        ``OperationalError: attempt to write a readonly database``. The
        transaction can therefore never hold a change to flush. A branch that
        cannot be made to behave differently is dead code that reads like
        protection, so the measured fact is pinned by
        ``test_read_only_close_writes_nothing_because_commit_is_a_no_op``
        instead -- that test asserts the file's sha256, which is the thing
        that actually matters and would catch SQLite ever changing.

        On an EXISTING store, the merge indexes this handle created are
        dropped first, so the store's index set ends as it began. Measured
        2026-11-13: the phone's own store and the v5 payload carry 0 explicit
        indexes, and a writable ``repair`` used to leave these 4 behind in
        both (+43.9 MB on the phone's 724 MB store). A store this handle
        bootstrapped is this tool's own and keeps them; the preflight's
        ``tool_indexes_present`` then reports them and ``strip_tool_indexes``
        removes them. Read-only handles create nothing, so drop nothing.
        """
        try:
            # Pending work first, in its own commit: the index cleanup below
            # can be blocked by another reader, and must never put it at risk.
            self._conn.commit()
            if not self._bootstrapped and self._created_indexes:
                try:
                    for name in self._created_indexes:
                        self._conn.execute("DROP INDEX IF EXISTS %s" % self._q(name))
                    self._conn.commit()
                except sqlite3.OperationalError as exc:
                    # Measured (review, 14.11.2026): a concurrent reader made
                    # this raise a bare "database is locked", leak the
                    # connection and silently leave the indexes in the file.
                    self._conn.rollback()
                    raise sqlite3.OperationalError(
                        "could not drop this tool's merge index(es) %s from %s "
                        "(%s) -- another process probably holds the database. "
                        "Nothing else is affected; once it is free, run: "
                        "wv.py repair %s --strip-tool-indexes"
                        % (
                            ", ".join(self._created_indexes),
                            self.target_path,
                            exc,
                            self.target_path,
                        )
                    ) from exc
        finally:
            self._conn.close()

    # -- internals ----------------------------------------------------------

    def _ensure_schema(self) -> None:
        """Create any missing canonical tables in the target.

        ``IF NOT EXISTS`` throughout: an existing msgstore keeps its own
        schema untouched and only genuinely absent tables are added.
        """
        cur = self._conn.cursor()
        for ddl in (_JID_DDL, _CHAT_DDL, _MESSAGE_DDL, _MEDIA_DDL):
            cur.execute(ddl)
        self._conn.commit()

    def _ensure_indexes(self) -> None:
        """Create the lookup indexes the merge joins on.

        Called only after :meth:`_validate_target_schema`, which guarantees
        every indexed column exists. Records which of them did not exist
        before, so :meth:`close` can drop exactly those.
        """
        before = self._index_names()
        cur = self._conn.cursor()
        for name, ddl in zip(_TOOL_INDEX_NAMES, _INDEX_DDL):
            cur.execute(ddl)
            # recorded one by one: if the next CREATE fails, these are known
            if name not in before:
                self._created_indexes.append(name)
        self._conn.commit()

    def _drop_created_indexes_quietly(self) -> None:
        """Best effort, on a failure path only -- the original error matters more."""
        with contextlib.suppress(sqlite3.Error):
            for name in self._created_indexes:
                self._conn.execute("DROP INDEX IF EXISTS %s" % self._q(name))
            self._conn.commit()

    def _index_names(self) -> Set[str]:
        """Every index name in the target (autoindexes included)."""
        return {
            r[0]
            for r in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }

    def _tool_indexes_in_file(self) -> Set[str]:
        """This tool's merge indexes present -- matched by name AND definition."""
        return {
            name
            for name, sql in self._conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index'"
            )
            if _TOOL_INDEX_DEFINITIONS.get(name) == _normalised_ddl(sql)
        }

    def _remaining_tool_indexes(self) -> List[str]:
        """This tool's merge indexes that will still be in the file after close.

        A pre-existing one stays; one this handle created goes at close --
        unless the handle bootstrapped the store, which keeps all of them.
        The prediction assumes no OTHER writable handle is open on the file:
        one that is will drop its own creations when it closes.
        """
        present = self._tool_indexes_in_file()
        leaving = set() if self._bootstrapped else set(self._created_indexes)
        return sorted(present - leaving)

    def _validate_target_schema(self) -> None:
        """Fail fast when the target cannot express ``(jid, key_id)`` identity.

        ``_ensure_schema`` only adds *missing* tables, so a pre-existing file
        keeps whatever schema it already has. Every operation in this module
        joins ``message -> chat -> jid`` and keys rows on ``jid.raw_string``;
        without those columns the merge cannot be done at all.

        Raises:
            ValueError: Naming every table and column that is missing.
        """
        problems: List[str] = []
        for table, required in _TARGET_REQUIRED_COLUMNS.items():
            present = set(self._columns(self._conn, table))
            missing = [c for c in required if c not in present]
            if missing:
                problems.append("%s(%s)" % (table, ", ".join(missing)))
        if problems:
            raise ValueError(
                "target %s is not a usable msgstore: missing %s"
                % (self.target_path, "; ".join(problems))
            )

    def _open_source(self, source_path: str) -> sqlite3.Connection:
        """Open a source DB read-only, guarding against self-ingest.

        Args:
            source_path: Path to the source SQLite DB.

        Returns:
            A read-only :class:`sqlite3.Connection`.

        Raises:
            FileNotFoundError: If the path does not exist.
            ValueError: If the source resolves to the target file.
        """
        p = Path(source_path)
        if not p.exists():
            raise FileNotFoundError("source db not found: %s" % source_path)
        resolved = p.resolve()
        if resolved == self._target_file:
            raise ValueError(
                "source and target are the same database: %s" % source_path
            )
        return sqlite3.connect(self._readonly_uri(resolved), uri=True)

    @staticmethod
    def _readonly_uri(resolved: Path) -> str:
        """Read-only ``file:`` URI for a source database.

        The single source of truth for "a source is never opened writable" —
        used by :meth:`_open_source`, the ``ATTACH`` in
        :meth:`verify_zero_loss` and :meth:`backfill_group_senders`, the
        read-only target, and :meth:`sender_reference_kind`. The archives
        being merged are records of last resort; nothing here may write to
        them -- nor create a file beside them: ``?mode=ro`` alone left
        ``-wal``/``-shm`` next to a WAL-mode archive (measured 14.11.2026), so
        the URI comes from :func:`Utility.sqlite_uri.read_only_uri`, which
        adds ``immutable=1`` whenever that cannot hide data.

        Args:
            resolved: Absolute path to the source DB.

        Returns:
            A read-only ``file:`` URI for ``sqlite3.connect(uri=True)``.
        """
        return read_only_uri(resolved)

    @staticmethod
    def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
        """Return ``True`` when ``table`` exists in ``conn``."""
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        return row is not None

    @classmethod
    def _unreadable_message_count(cls, conn: sqlite3.Connection) -> int:
        """Messages a source holds in a shape this merge cannot read.

        Called only for a source with no ``message`` table, to tell a store
        that is genuinely *empty* apart from one whose messages live in a
        foreign schema (legacy Android ``messages``, iOS ``ZWAMESSAGE``).
        The difference matters: the first loses nothing, the second loses
        everything, and both used to report ``inserted=0`` with no exception.

        Args:
            conn: Open source connection.

        Returns:
            Row count across every known foreign message table (0 if none).
        """
        total = 0
        for table, _label in _FOREIGN_MESSAGE_TABLES:
            if cls._table_exists(conn, table):
                total += int(
                    conn.execute(
                        "SELECT COUNT(*) FROM %s"
                        % cls._q(
                            table
                        )  # nosec B608 - identifiers quoted via _q/_q_list; values are bound
                    ).fetchone()[0]
                )
        return total

    @classmethod
    def _jid_is_keyable(cls, conn: sqlite3.Connection) -> bool:
        """``True`` when ``conn`` has a ``jid`` table carrying ``raw_string``.

        ``raw_string`` is the identity column every join in this module keys
        on. ``_columns`` returns ``[]`` for an absent table, so this single
        check covers "no jid table" and "jid table without raw_string"
        together.
        """
        return "raw_string" in cls._columns(conn, "jid")

    @classmethod
    def _validate_source_keying(cls, conn: sqlite3.Connection, path: str) -> None:
        """Refuse to *diff* a store whose chats cannot be keyed at all.

        The asymmetric counterpart to :meth:`_validate_target_schema`. A
        phone DB whose ``jid`` table exists but has no ``raw_string`` used to
        surface as a raw ``sqlite3.OperationalError: no such column:
        j.raw_string`` out of :meth:`gap_report`.

        Why this RAISES where :meth:`verify_zero_loss` skips: the zero-loss
        proof asks "did anything get lost", and for this shape the answer is
        a truthful no (``ingest`` counts every row as ``orphans_excluded``).
        A gap report instead *reports what the phone holds* -- and silently
        treating an unreadable phone as an empty one would print "chat absent
        on phone" for every chat in the archive, i.e. a confidently wrong
        answer. Better to name the reason.

        Args:
            conn: Open source/phone connection.
            path: Path used in the message.

        Raises:
            ValueError: If a ``jid`` table is present but unkeyable.
        """
        if cls._table_exists(conn, "jid") and not cls._jid_is_keyable(conn):
            raise ValueError(
                "%s cannot be diffed: its jid table has no raw_string column, "
                "so its chats have no identity to compare" % path
            )

    @staticmethod
    def _q(identifier: str) -> str:
        """Quote one SQL identifier so it can never be read as syntax.

        Table and column names cannot be bound as parameters, so they have
        to be interpolated into the statement text. Every name this module
        interpolates ultimately comes from ``PRAGMA table_info`` on an
        *untrusted* source ``msgstore.db``, and a source is free to name a
        column anything at all. Wrapping each name in double quotes with
        internal quotes doubled (the SQL standard escape, which SQLite
        implements) means a hostile name is only ever a name.

        Args:
            identifier: A table or column name.

        Returns:
            The identifier as a double-quoted SQL token.
        """
        return '"' + identifier.replace('"', '""') + '"'

    @classmethod
    def _q_list(cls, identifiers: Iterable[str]) -> str:
        """Comma-joined list of quoted identifiers for a column list."""
        return ", ".join(cls._q(c) for c in identifiers)

    @classmethod
    def _columns(cls, conn: sqlite3.Connection, table: str) -> List[str]:
        """Column names of ``table`` (empty list when the table is absent)."""
        if not cls._table_exists(conn, table):
            return []
        return [r[1] for r in conn.execute("PRAGMA table_info(%s)" % cls._q(table))]

    @staticmethod
    def _rows_as_dicts(conn: sqlite3.Connection, sql: str) -> List[dict]:
        """Fetch every row of ``sql`` as an ordered {column: value} dict."""
        cur = conn.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    # -- ingest -------------------------------------------------------------

    def _ingest_source(
        self, src: sqlite3.Connection, label: str, source_path: str
    ) -> IngestReport:
        """Core ingest of one already-open source (runs in caller's txn)."""
        report = IngestReport(source_label=label, source_path=source_path)

        if not self._table_exists(src, "message"):
            # A store whose messages live in a schema this merge cannot read is
            # not an empty store: count them so the loss lands in the report
            # instead of reading as "nothing to do".
            report.orphans_excluded += self._unreadable_message_count(src)
            return report

        # --- target state -------------------------------------------------
        tgt_jid_cols = self._columns(self._conn, "jid")
        tgt_chat_cols = self._columns(self._conn, "chat")
        tgt_msg_cols = self._columns(self._conn, "message")
        tgt_media_cols = self._columns(self._conn, "message_media")
        src_jid_cols = self._columns(src, "jid")
        src_chat_cols = self._columns(src, "chat")
        src_msg_cols = self._columns(src, "message")
        src_media_cols = self._columns(src, "message_media")

        jid_shared = [c for c in src_jid_cols if c in set(tgt_jid_cols)]
        chat_shared = [c for c in src_chat_cols if c in set(tgt_chat_cols)]
        msg_shared = [c for c in src_msg_cols if c in set(tgt_msg_cols)]
        media_shared = [c for c in src_media_cols if c in set(tgt_media_cols)]

        # raw_string -> target jid._id (first row wins for duplicate raws).
        tgt_jid_by_raw: Dict[str, int] = {}
        for row in self._conn.execute(
            "SELECT raw_string, _id FROM jid "
            "WHERE raw_string IS NOT NULL ORDER BY _id"
        ):
            tgt_jid_by_raw.setdefault(row[0], int(row[1]))
        # raw_string -> target chat._id.
        tgt_chat_by_raw: Dict[str, int] = {}
        for raw, cid in self._conn.execute(
            "SELECT j.raw_string, c._id FROM chat c "
            "JOIN jid j ON j._id = c.jid_row_id "
            "WHERE j.raw_string IS NOT NULL ORDER BY c._id"
        ):
            tgt_chat_by_raw.setdefault(raw, int(cid))
        # (raw_string, key_id) pairs already present in the target.
        tgt_keys: Set[Tuple[str, Optional[str]]] = set()
        for raw, key in self._conn.execute(
            "SELECT j.raw_string, m.key_id FROM message m "
            "JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id "
            "WHERE j.raw_string IS NOT NULL AND m.key_id IS NOT NULL"
        ):
            tgt_keys.add((raw, key))

        next_chat_id = (
            int(
                self._conn.execute("SELECT COALESCE(MAX(_id), 0) FROM chat").fetchone()[
                    0
                ]
            )
            + 1
        )
        next_msg_id = (
            int(
                self._conn.execute(
                    "SELECT COALESCE(MAX(_id), 0) FROM message"
                ).fetchone()[0]
            )
            + 1
        )
        # An older canonical store can predate ``sort_id`` (and even
        # ``sender_jid_row_id``). Those columns are then simply not written —
        # the merge still lands every message rather than aborting with
        # "no such column" from deep inside the transaction.
        tgt_msg_col_set = set(tgt_msg_cols)
        next_sort_id = 1
        if "sort_id" in tgt_msg_col_set:
            next_sort_id = (
                int(
                    self._conn.execute(
                        "SELECT COALESCE(MAX(sort_id), 0) FROM message"
                    ).fetchone()[0]
                )
                + 1
            )

        # --- source chat mapping (chat._id -> jid raw_string) -------------
        src_chat_rows: Dict[int, dict] = {}
        if self._table_exists(src, "chat"):
            for row in self._rows_as_dicts(src, "SELECT * FROM chat"):
                src_chat_rows[int(row["_id"])] = row
        src_jid_rows: Dict[int, dict] = {}
        if self._table_exists(src, "jid"):
            for row in self._rows_as_dicts(src, "SELECT * FROM jid"):
                src_jid_rows[int(row["_id"])] = row

        # A chat is only addressable through a jid row carrying a usable
        # raw_string; chats failing that are left out of the mapping, which
        # is what makes their messages orphans in step 3.
        src_chat_raw: Dict[int, str] = {}
        src_chat_jid_row: Dict[int, dict] = {}
        for cid, row in sorted(src_chat_rows.items()):
            jid_row = src_jid_rows.get(row.get("jid_row_id"))
            raw = jid_row.get("raw_string") if jid_row else None
            if not raw:
                continue
            src_chat_raw[cid] = raw
            src_chat_jid_row[cid] = jid_row

        # --- step 2: create chats absent in target ------------------------
        for cid, raw in sorted(src_chat_raw.items()):
            if raw in tgt_chat_by_raw:
                continue
            tgt_jid = self._get_or_create_jid(
                src_chat_jid_row[cid],
                jid_shared,
                tgt_jid_by_raw,
            )
            chat_id = self._copy_chat(
                src_chat_rows[cid], chat_shared, tgt_jid, next_chat_id
            )
            next_chat_id = chat_id + 1
            tgt_chat_by_raw[raw] = chat_id
            report.chats_created += 1

        # --- step 3: messages ---------------------------------------------
        # Loop-invariant INSERT shape, built once (not per message).
        assigned_cols = [c for c in _MESSAGE_ASSIGNED if c in tgt_msg_col_set]
        msg_shared_copy = [c for c in msg_shared if c not in _MESSAGE_OVERRIDES]
        insert_cols = assigned_cols + msg_shared_copy
        msg_insert_sql = "INSERT INTO message (%s) VALUES (%s)" % (
            self._q_list(insert_cols),
            ", ".join("?" * len(insert_cols)),
        )  # nosec B608 - identifiers quoted via _q/_q_list; values are bound

        src_msg_rows = self._rows_as_dicts(src, "SELECT * FROM message ORDER BY _id")
        src_to_tgt_msg: Dict[int, int] = {}
        for row in src_msg_rows:
            chat_rid = row.get("chat_row_id")
            raw = src_chat_raw.get(chat_rid) if chat_rid is not None else None
            if raw is None:
                report.orphans_excluded += 1  # chat_row_id -> nonexistent chat
                continue
            key_id = row.get("key_id")
            if key_id is not None and (raw, key_id) in tgt_keys:
                report.duplicates_skipped += 1
                continue

            tgt_chat = tgt_chat_by_raw[raw]
            sender = self._remap_sender(
                row.get("sender_jid_row_id"),
                src_jid_rows,
                jid_shared,
                tgt_jid_by_raw,
            )

            assigned = {
                "_id": next_msg_id,
                "chat_row_id": tgt_chat,
                "sender_jid_row_id": sender,
                "sort_id": next_sort_id,
            }
            insert_vals: List[object] = [assigned[c] for c in assigned_cols]
            insert_vals += [row.get(c) for c in msg_shared_copy]
            self._conn.execute(msg_insert_sql, insert_vals)
            src_to_tgt_msg[int(row["_id"])] = next_msg_id
            if key_id is not None:
                tgt_keys.add((raw, key_id))
            next_msg_id += 1
            next_sort_id += 1
            report.inserted += 1

        # --- step 4: message_media ----------------------------------------
        if src_to_tgt_msg and media_shared:
            media_copy = [c for c in media_shared if c not in _MEDIA_OVERRIDES]
            select_cols = self._q_list(["message_row_id"] + media_copy)
            insert_cols = ["message_row_id", "chat_row_id"] + media_copy
            placeholders = ", ".join("?" * len(insert_cols))
            for src_mid, tgt_mid in src_to_tgt_msg.items():
                rows = src.execute(
                    "SELECT %s FROM message_media WHERE message_row_id = ?"
                    % select_cols,  # nosec B608 - identifiers quoted via _q/_q_list; values are bound
                    (src_mid,),
                ).fetchall()
                if not rows:
                    continue
                tgt_chat_id = self._conn.execute(
                    "SELECT chat_row_id FROM message WHERE _id = ?", (tgt_mid,)
                ).fetchone()[0]
                for mrow in rows:
                    vals = [tgt_mid, tgt_chat_id] + list(mrow)[1:]
                    self._conn.execute(
                        "INSERT INTO message_media (%s) VALUES (%s)"
                        % (
                            self._q_list(insert_cols),
                            placeholders,
                        ),  # nosec B608 - identifiers quoted via _q/_q_list; values are bound
                        vals,
                    )
                    report.media_copied += 1
        return report

    def _get_or_create_jid(
        self,
        src_jid_row: dict,
        jid_shared: List[str],
        tgt_jid_by_raw: Dict[str, int],
    ) -> int:
        """Return the target jid ``_id`` for a source jid row, creating it if new.

        The row is the single source of truth for the identity value: callers
        pass the same dict they read the ``raw_string`` from, so the cache key
        and the inserted column can never disagree. ``raw_string`` is always
        among the copied columns — the target schema is validated to have it at
        construction, and a caller can only have read a usable value out of a
        source jid row that has it too, so it is in both schemas and therefore
        in ``jid_shared``.

        Args:
            src_jid_row: Source jid row dict, carrying a truthy ``raw_string``.
            jid_shared: Columns present in both jid schemas.
            tgt_jid_by_raw: Mutable raw -> _id map (updated on creation).

        Returns:
            The target jid ``_id``.
        """
        raw = src_jid_row["raw_string"]
        existing = tgt_jid_by_raw.get(raw)
        if existing is not None:
            return existing
        next_id = (
            int(
                self._conn.execute("SELECT COALESCE(MAX(_id), 0) FROM jid").fetchone()[
                    0
                ]
            )
            + 1
        )
        copy_cols = [c for c in jid_shared if c not in _JID_OVERRIDES]
        cols = ["_id"] + copy_cols
        vals: List[object] = [next_id]
        vals += [src_jid_row.get(c) for c in copy_cols]
        self._conn.execute(
            "INSERT INTO jid (%s) VALUES (%s)"
            % (
                self._q_list(cols),
                ", ".join("?" * len(cols)),
            ),  # nosec B608 - identifiers quoted via _q/_q_list; values are bound
            vals,
        )
        tgt_jid_by_raw[raw] = next_id
        return next_id

    def _copy_chat(
        self, src_chat_row: dict, chat_shared: List[str], tgt_jid: int, new_id: int
    ) -> int:
        """Insert a target chat row copied from a source chat row.

        Metadata columns present in both schemas are copied; ``*_row_id``
        message pointers are NULLed (they reference source-local message ids
        that do not exist in the target).

        Args:
            src_chat_row: Source chat row dict.
            chat_shared: Columns present in both chat schemas.
            tgt_jid: Target jid ``_id`` for the chat.
            new_id: ``_id`` to assign to the new chat row.

        Returns:
            The ``new_id`` assigned.
        """
        copy_cols = []
        for c in chat_shared:
            if c in _CHAT_OVERRIDES:
                continue
            copy_cols.append(c)
        cols = ["_id", "jid_row_id"] + copy_cols
        vals: List[object] = [new_id, tgt_jid]
        for c in copy_cols:
            vals.append(None if c.endswith("_row_id") else src_chat_row.get(c))
        self._conn.execute(
            "INSERT INTO chat (%s) VALUES (%s)"
            % (
                self._q_list(cols),
                ", ".join("?" * len(cols)),
            ),  # nosec B608 - identifiers quoted via _q/_q_list; values are bound
            vals,
        )
        return new_id

    def _remap_sender(
        self,
        sender_jid_row_id: Optional[int],
        src_jid_rows: Dict[int, dict],
        jid_shared: List[str],
        tgt_jid_by_raw: Dict[str, int],
    ) -> Optional[int]:
        """Map a source ``sender_jid_row_id`` to the target jid id-space.

        NULL stays NULL; a row id whose jid row is missing or carries no
        usable ``raw_string`` (damaged source) becomes NULL rather than
        dangling into another database's id-space; a resolvable jid is looked
        up (or created) in the target by ``raw_string``.

        Args:
            sender_jid_row_id: Source ``message.sender_jid_row_id`` value.
            src_jid_rows: Source jid ``_id`` -> row dict map.
            jid_shared: Columns present in both jid schemas.
            tgt_jid_by_raw: Mutable raw -> target ``_id`` map.

        Returns:
            The target ``jid._id`` (or NULL when unresolvable).
        """
        if sender_jid_row_id is None:
            return None
        src_jid_row = src_jid_rows.get(int(sender_jid_row_id))
        if src_jid_row is None:
            return None  # dangling sender pointer in the source
        raw = src_jid_row.get("raw_string")
        if not raw:
            return None  # sender jid row carries no usable raw_string
        return self._get_or_create_jid(src_jid_row, jid_shared, tgt_jid_by_raw)

    # -- gap helpers ---------------------------------------------------------

    def _jid_key_sets(self, conn: sqlite3.Connection) -> Dict[str, set]:
        """Per-jid sets of message key_ids (NULL included) from ``conn``.

        Chats whose jid has a NULL or empty ``raw_string`` are skipped: they
        are the orphans :meth:`ingest` excludes, so reporting them as gaps
        would mean reporting a difference no merge can ever close.
        """
        if not (
            self._table_exists(conn, "message")
            and self._table_exists(conn, "chat")
            and self._table_exists(conn, "jid")
        ):
            return {}
        keys: Dict[str, set] = {}
        query = (
            "SELECT j.raw_string, m.key_id FROM message m "
            "JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id"
        )
        for raw, key in conn.execute(query):
            if not raw:
                continue
            keys.setdefault(raw, set()).add(key)
        return keys

    def _chat_name_map(self, conn: sqlite3.Connection) -> Dict[str, str]:
        """Per-jid chat label map; a key exists for *every* chat row's jid.

        Membership therefore answers "does this side hold the chat at all?"
        (used to classify :class:`ChatGap` causes) while the value is the
        chat's display subject — the first non-empty one wins across
        duplicate jid rows, and ``""`` means the chat exists but is unnamed.

        Both ``chat`` and ``jid`` are checked because the lookup joins them:
        guarding only on ``chat`` let a phone DB with a ``chat`` table but no
        ``jid`` table raise ``OperationalError: no such table: jid`` out of
        :meth:`gap_report`, which ``wv gaps`` does not catch.
        """
        if not (self._table_exists(conn, "chat") and self._table_exists(conn, "jid")):
            return {}
        names: Dict[str, str] = {}
        for raw, subject in conn.execute(
            "SELECT j.raw_string, c.subject FROM chat c "
            "JOIN jid j ON j._id = c.jid_row_id ORDER BY c._id"
        ):
            if not raw:
                continue
            if not names.get(raw):
                names[raw] = subject or ""
        return names

    # -- restorability: pre-flight validation -------------------------------

    def preflight(self) -> PreflightReport:
        """Check the invariants the app's own importer enforces.

        Read-only. Run this *before* anyone stages a file: a payload that
        violates :data:`SEV_BLOCKER` invariants does not fail loudly on
        restore, it de-indexes silently, which is the failure mode that
        cannot be noticed from the phone.

        Every check reports one of three states and never conflates them:
        a measured count > 0 (a finding), a measured ``0`` (no finding, the
        zero is in :attr:`PreflightReport.counts`), or
        :data:`SEV_NOT_CHECKED` because the target lacks the table/column
        the check reads. The states a WhatsApp-written store also exhibits
        (:data:`_NATIVE_NORMAL_NOT_DEFECTS`) are deliberately not checked at
        all -- reporting them would be a false alarm.

        Returns:
            :class:`PreflightReport`.
        """
        report = PreflightReport()
        for check in _PREFLIGHT_CHECKS:
            missing = self._missing_requirements(check.needs)
            if missing:
                report.counts[check.code] = -1
                report.findings.append(
                    PreflightFinding(
                        code=check.code,
                        severity=SEV_NOT_CHECKED,
                        count=-1,
                        detail="not checked: target lacks %s" % ", ".join(missing),
                        repair=check.repair,
                    )
                )
                continue
            count = int(self._conn.execute(check.sql, check.params).fetchone()[0])
            report.counts[check.code] = count
            if count:
                report.findings.append(
                    PreflightFinding(
                        code=check.code,
                        severity=check.severity,
                        count=count,
                        detail=check.detail,
                        repair=check.repair,
                    )
                )
        self._preflight_media_nulls(report)
        self._preflight_tool_indexes(report)
        self._preflight_bare_system_messages(report)
        return report

    def _preflight_tool_indexes(self, report: PreflightReport) -> None:
        """Report this tool's merge indexes that will remain in the file.

        A WhatsApp-written store carries no explicit index at all (measured
        2026-11-13 on the phone's own store and on the v5 payload), so these
        make the file diverge from the shape the app writes. Whether the
        importer minds is not established; a payload meant for a device should
        not carry them. Indexes this handle created and will drop at close are
        not counted -- they will not be in the file.

        Args:
            report: Report to append to (mutated in place).
        """
        remaining = self._remaining_tool_indexes()
        report.counts[_TOOL_INDEX_CODE] = len(remaining)
        if remaining:
            report.findings.append(
                PreflightFinding(
                    code=_TOOL_INDEX_CODE,
                    severity=SEV_DEFECT,
                    count=len(remaining),
                    detail=(
                        "this tool's own merge index(es) are in the file: %s. "
                        "A WhatsApp-written store carries no explicit index "
                        "(measured: 0 in the phone's own store and in the v5 "
                        "payload), so they make the payload diverge from the "
                        "app's own shape -- whether the importer minds is not "
                        "established. Left by an older version of this tool, "
                        "by a run that was interrupted or blocked, or by a "
                        "store this tool created; drop them before building "
                        "a container from it." % ", ".join(remaining)
                    ),
                    repair="strip_tool_indexes",
                )
            )

    def _preflight_bare_system_messages(self, report: PreflightReport) -> None:
        """Report system messages (type 7) with no row in any ``message_system*`` table.

        WhatsApp's own writer never leaves one: the phone's own store holds
        42,673 type-7 messages and every one has a row in one of its 34
        ``message_system*`` tables (measured 2026-11-14). The campaign's v5
        payload held 1,884 without one -- iPhone group events a converter
        imported as bare stubs. The per-message lookup in 2.26.42.74 returns
        -1 for such a row instead of failing, but what the conversation screen
        shows for it was not traced, so this is a DEFECT, not a blocker. No
        repair: the event's type and details would have to be guessed.

        Args:
            report: Report to append to (mutated in place).
        """
        missing = self._missing_requirements((("message", ("_id", "message_type")),))
        system = 0
        if not missing:
            system = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM message WHERE message_type = 7"
                ).fetchone()[0]
            )
        tables = self._system_detail_tables() if system else []
        if missing or (system and not tables):
            report.counts[_BARE_SYSTEM_CODE] = -1
            report.findings.append(
                PreflightFinding(
                    code=_BARE_SYSTEM_CODE,
                    severity=SEV_NOT_CHECKED,
                    count=-1,
                    detail="not checked: "
                    + (
                        "target lacks %s" % ", ".join(missing)
                        if missing
                        else "the target holds system messages but no "
                        "message_system* table to look them up in"
                    ),
                    repair="",
                )
            )
            return
        count = 0
        if system:
            # NOT IN over a UNION, every branch NULL-filtered: one NULL
            # message_row_id would otherwise turn every comparison to NULL
            # and hide every stub.
            union = " UNION ".join(
                "SELECT message_row_id FROM %s WHERE message_row_id IS NOT NULL"
                % self._q(table)  # nosec B608 - table name quoted via _q
                for table in tables
            )
            count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM message WHERE message_type = 7 "
                    "AND _id NOT IN (%s)" % union  # nosec B608 - names via _q
                ).fetchone()[0]
            )
        report.counts[_BARE_SYSTEM_CODE] = count
        if count:
            report.findings.append(
                PreflightFinding(
                    code=_BARE_SYSTEM_CODE,
                    severity=SEV_DEFECT,
                    count=count,
                    detail=(
                        "system messages (type 7) with no row in any "
                        "message_system* table. WhatsApp's own writer never "
                        "leaves one: the phone's own store has 0 of 42,673 "
                        "(measured 2026-11-14). The campaign's v5 payload held "
                        "1,884, all iPhone group events a converter imported "
                        "without their system row. What the app shows for one "
                        "is not established. No repair: the event's type and "
                        "details would have to be guessed."
                    ),
                    repair="",
                )
            )

    def _system_detail_tables(self) -> List[str]:
        """``message_system*`` tables that carry a ``message_row_id`` column."""
        return [
            name
            for (name,) in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name GLOB 'message_system*' ORDER BY name"
            ).fetchall()
            if "message_row_id" in self._columns(self._conn, name)
        ]

    def _preflight_media_nulls(self, report: PreflightReport) -> None:
        """Add the ``message_media`` NULL-vs-sentinel finding to ``report``.

        Separate from :data:`_PREFLIGHT_CHECKS` because the column list is
        discovered from the target, not declared.

        The criterion is narrow on purpose, and the first draft of it was
        wrong in exactly the way section 5 warns about. "NULL in a column
        this store otherwise populates" reports 1,308,650 cells on the
        campaign's v5 store, 27,177 of which are ``file_path`` NULLs that
        WhatsApp's own writer produces too -- a false alarm under a sentence
        claiming native leaves none.

        What IS a divergence is a *cohort*: two or more columns that are NULL
        on exactly the same rows. That is the signature of one writer
        skipping a block of columns on a block of rows, and it is what the
        measurement shows: 15 ``message_media`` columns are non-NULL in
        65,800/65,800 WhatsApp-written rows and NULL in 5,664/5,664 of ours,
        all on the same 5,664 rows. A column with its own distinct NULL
        row-set (``file_path`` 32,040, ``media_job_uuid`` 16,311,
        ``message_url`` 5,673 ...) is native behaviour and is not reported;
        nor are the 5 columns that are NULL in all 71,530 rows, which
        WhatsApp does not write either.

        The groups come from :meth:`_media_null_cohorts`, which the repair
        uses too -- on a snapshot :meth:`repair` takes before any repair runs
        -- so the repair can only ever write cells this check reports.
        Independent cohorts are reported as separate groups. The finding
        advertises ``backfill_media_sentinels`` only when at least one group
        holds a single exact constant in *every* column (the repair fills a
        group completely or not at all); otherwise its repair field is empty,
        because the repair could fill nothing. Measured on the campaign's v5
        store: one group of 15 columns, every one varying natively (2 to
        53,829 distinct values), so the honest state is "reported, no fix".

        Args:
            report: Report to append to (mutated in place).
        """
        cols = self._columns(self._conn, "message_media")
        if "message_row_id" not in cols:
            report.counts[_MEDIA_NULL_CODE] = -1
            report.findings.append(
                PreflightFinding(
                    code=_MEDIA_NULL_CODE,
                    severity=SEV_NOT_CHECKED,
                    count=-1,
                    detail=(
                        "not checked: target lacks message_media"
                        if not cols
                        else "not checked: target lacks message_media.message_row_id"
                    ),
                    # No flag: the repair needs the same column and reports
                    # itself not-applicable on this target.
                    repair="",
                )
            )
            return
        groups = self._media_null_cohorts(cols)
        total = sum(len(columns) * nulls for columns, nulls in groups)
        report.counts[_MEDIA_NULL_CODE] = total
        if not total:
            return
        provable = [
            columns
            for columns, _nulls in groups
            if all(self._media_proven_constant(c)[0] for c in columns)
        ]
        if len(provable) == len(groups):
            outcome = (
                " In this store every group can be filled: each of its "
                "columns holds a single proven value."
            )
        elif provable:
            outcome = (
                " %d of %d group(s) can be filled (every column holds a single "
                "proven value): %s; the others have a column with none, so "
                "they stay NULL and stay reported."
                % (len(provable), len(groups), _format_groups(provable))
            )
        else:
            outcome = (
                " In this store no group holds a single proven value in every "
                "column, so no repair can fill them without fabricating one; "
                "they stay NULL and are reported only."
            )
        report.findings.append(
            PreflightFinding(
                code=_MEDIA_NULL_CODE,
                severity=SEV_DEFECT,
                count=total,
                detail=(
                    "NULL cells across %d message_media column(s) in %d "
                    "group(s), each group NULL on exactly the same rows: %s "
                    "-- the signature of a writer that skipped a block of "
                    "columns. WhatsApp's own writer leaves these non-NULL on "
                    "every media row it writes."
                    % (
                        sum(len(columns) for columns, _nulls in groups),
                        len(groups),
                        _format_groups([columns for columns, _nulls in groups]),
                    )
                    + outcome
                ),
                repair="backfill_media_sentinels" if provable else "",
            )
        )

    def _media_null_cohorts(self, cols: List[str]) -> List[Tuple[List[str], int]]:
        """Groups of ``message_media`` columns NULL on exactly the same rows.

        A column qualifies only when it has NULL *and* non-NULL cells (an
        all-NULL column is a column WhatsApp does not write either) and at
        least one other column is NULL on precisely the same rows; each such
        set of columns is one group. Independent cohorts stay separate.

        Two stages. The fingerprint ``(count, sum, min, max)`` of the NULL
        rows' ``message_row_id`` buckets the candidates cheaply; then every
        bucket is split by an exact row-by-row comparison, because a
        fingerprint collision is possible and :meth:`_repair_backfill_media_sentinels`
        writes exactly what this returns -- a collision must not widen a write.

        Args:
            cols: The ``message_media`` columns (``message_row_id`` included).

        Returns:
            ``[(columns, NULL cells per column), ...]`` -- columns sorted
            within a group, groups sorted by their columns.
        """
        buckets: Dict[Tuple[object, ...], List[str]] = {}
        for col in cols:
            quoted = self._q(col)
            row = self._conn.execute(
                "SELECT SUM(%s IS NULL), SUM(%s IS NOT NULL), "
                "SUM(CASE WHEN %s IS NULL THEN message_row_id END), "
                "MIN(CASE WHEN %s IS NULL THEN message_row_id END), "
                "MAX(CASE WHEN %s IS NULL THEN message_row_id END) "
                "FROM message_media"
                % (quoted, quoted, quoted, quoted, quoted)  # nosec B608 - quoted
            ).fetchone()
            if not (row[0] and row[1]):
                continue
            buckets.setdefault((int(row[0]), row[2], row[3], row[4]), []).append(col)
        found: List[Tuple[List[str], int]] = []
        for fingerprint, bucket in buckets.items():
            groups: List[List[str]] = []
            for col in bucket:
                for group in groups:
                    if self._same_null_rows(group[0], col):
                        group.append(col)
                        break
                else:
                    groups.append([col])
            found += [(sorted(g), int(fingerprint[0])) for g in groups if len(g) > 1]
        return sorted(found)

    def _same_null_rows(self, first: str, second: str) -> bool:
        """``True`` when two ``message_media`` columns are NULL on the same rows."""
        return not self._conn.execute(
            "SELECT EXISTS (SELECT 1 FROM message_media "
            "WHERE (%s IS NULL) <> (%s IS NULL))"
            % (self._q(first), self._q(second))  # nosec B608 - quoted
        ).fetchone()[0]

    def _media_proven_constant(self, col: str) -> Tuple[bool, object]:
        """Whether every non-NULL cell of ``col`` holds one and the same value.

        "Same" is exact: same storage class and same bytes. A plain
        ``COUNT(DISTINCT col)`` honours the column's collation and compares
        numbers by value, so ``'Img'``/``'IMG'`` under ``COLLATE NOCASE`` and
        ``0``/``0.0`` in an untyped column each count as one value -- and a
        fill would then write a case or a type the store never held.

        Args:
            col: A ``message_media`` column.

        Returns:
            ``(True, value)`` when exactly one exact non-NULL value exists,
            else ``(False, None)``.
        """
        quoted = self._q(col)
        distinct = self._conn.execute(
            "SELECT DISTINCT typeof(%s), CAST(%s AS BLOB) FROM message_media "
            "WHERE %s IS NOT NULL LIMIT 2"
            % (quoted, quoted, quoted)  # nosec B608 - identifier quoted via _q
        ).fetchall()
        if len(distinct) != 1:
            return False, None
        return (
            True,
            self._conn.execute(
                "SELECT %s FROM message_media WHERE %s IS NOT NULL LIMIT 1"
                % (quoted, quoted)  # nosec B608 - identifier quoted via _q
            ).fetchone()[0],
        )

    def _missing_requirements(
        self, needs: Tuple[Tuple[str, Tuple[str, ...]], ...]
    ) -> List[str]:
        """Which of ``needs`` the target does not have.

        Args:
            needs: ``((table, (column, ...)), ...)``. An empty column tuple
                requires only the table.

        Returns:
            Human names (``"table"`` or ``"table.column"``) of everything
            absent; empty when the target satisfies ``needs``.
        """
        missing: List[str] = []
        for table, cols in needs:
            if not self._table_exists(self._conn, table):
                missing.append(table)
                continue
            present = set(self._columns(self._conn, table))
            missing += ["%s.%s" % (table, c) for c in cols if c not in present]
        return missing

    def count_duplicate_pairs(self) -> int:
        """Surplus ``message`` rows sharing one ``(raw_string, key_id)`` pair.

        The half of the proof :meth:`verify_zero_loss` structurally cannot
        make. ``verify_zero_loss`` is a set-based ``EXCEPT``: it shows every
        source pair reached the target, and it is blind by construction to a
        target that holds the same pair twice. This counts exactly that.

        NULL ``key_id`` rows are excluded, because they are the documented
        exception to row-level idempotence -- they carry no stanza id, cannot
        be compared for identity, and are always inserted on purpose.

        Invariant under :meth:`deduplicate_jids`: collapsing two ``jid`` rows
        that share a ``raw_string`` cannot change any pair, because both rows
        already resolved to that same ``raw_string``. The tests assert the
        pair multiset is byte-identical across a de-duplication, so the
        zero-loss proof keeps meaning what it claims.

        Returns:
            ``row count - distinct pair count`` (``0`` when every pair is
            unique).
        """
        rows, distinct = self._conn.execute(
            "SELECT COUNT(*), COUNT(DISTINCT j.raw_string || char(31) || m.key_id) "
            "FROM message m "
            "JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id "
            "WHERE j.raw_string IS NOT NULL AND j.raw_string <> '' "
            "AND m.key_id IS NOT NULL"
        ).fetchone()
        return int(rows) - int(distinct)

    # -- restorability: jid referrer discovery ------------------------------

    def jid_referrer_columns(self) -> List[Tuple[str, str]]:
        """Every ``(table, column)`` in the target that points at ``jid._id``.

        Discovered from the live schema, not hardcoded -- WhatsApp's schema
        is 312 tables wide and a hardcoded pair of columns is exactly the
        "naive fix" that leaves the store de-indexed. Two independent
        mechanisms are unioned:

        * **row-id name shape** -- a column named ``jid_row_id`` /
          ``lid_row_id`` or ending in ``_jid_row_id`` / ``_lid_row_id``.
          Measured: ``jid_row_id`` alone finds 100 columns in the v5 schema.
          ``lid_row_id`` was MISSING from an earlier version of this rule
          and is not hypothetical: the real v5 declares ``jid_map
          (lid_row_id INTEGER PRIMARY KEY NOT NULL, ...)`` and
          ``lid_display_name.lid_row_id``, carrying 13,418 and 14,231
          populated pointers that resolve to ``jid._id`` 13,418/13,418 and
          14,231/14,231. It deliberately does *not* match the CSV columns
          that hold several ids at once
          (``message_ephemeral_setting.user_jid_row_id_csv``,
          ``status_privacy_custom_list.member_jids``) -- rewriting one as a
          single integer id would corrupt it.
        * **integer jid-named columns** -- a column named ``jid`` or ending
          in ``_jid`` *whose declared type has INTEGER affinity*. This is
          what catches ``message_details.author_device_jid``, which the real
          v5 declares ``INTEGER`` (396,795 populated, 396,795 resolving) --
          a row pointer despite reading like a string column. The type test
          is what keeps the genuinely textual ones out: measured in v5,
          ``away_messages.jid``, ``group_participants.jid`` and
          ``group_participants.gjid`` are all declared ``TEXT``, and
          rewriting any of them to an integer id would destroy the value.
        * **declared foreign keys** -- any ``REFERENCES jid(_id)``. Measured:
          the app-written v5 file declares ZERO foreign keys, which is
          precisely why the name rules have to carry the work; this branch
          covers a schema that does declare them under another name.

        Soundness was measured, not assumed: for all 100 ``jid_row_id``
        columns in v5, every non-NULL value either resolves to a ``jid`` row
        or is one of the ``0`` / ``-1`` sentinels, and the three columns the
        two widened rules add resolve 424,444/424,444. There is no column in
        that set pointing somewhere other than ``jid``.

        Returns:
            Sorted, de-duplicated ``(table, column)`` pairs, excluding
            ``jid`` itself.
        """
        found = set(self._pointer_columns("jid_row_id", skip="jid"))
        found.update(self._pointer_columns("lid_row_id", skip="jid"))
        found.update(self._integer_jid_named_columns(skip="jid"))
        for table in self._user_tables():
            for row in self._conn.execute(
                "PRAGMA foreign_key_list(%s)" % self._q(table)
            ):
                if str(row[2]).lower() == "jid" and str(row[4] or "_id") == "_id":
                    found.add((table, row[3]))
        return sorted(found)

    def _integer_jid_named_columns(self, skip: str = "") -> List[Tuple[str, str]]:
        """Columns named ``jid`` / ``*_jid`` that are declared INTEGER.

        The type test is the whole point: the same name shape covers both
        real row pointers (``message_details.author_device_jid INTEGER``)
        and raw jid *strings* (``away_messages.jid TEXT``), and repointing a
        string column at a row id would silently destroy it. Affinity is
        matched against :data:`_INTEGER_AFFINITY_TYPES` by exact declared
        name rather than SQLite's "contains INT" rule, which would also
        capture a hypothetical ``POINT``.

        Args:
            skip: A table to leave out (``jid`` never points at itself).

        Returns:
            Sorted ``(table, column)`` pairs.
        """
        found: List[Tuple[str, str]] = []
        for table in self._user_tables():
            if table == skip:
                continue
            for row in self._conn.execute("PRAGMA table_info(%s)" % self._q(table)):
                low = str(row[1]).lower()
                if low != "jid" and not low.endswith("_jid"):
                    continue
                if str(row[2] or "").strip().upper() in _INTEGER_AFFINITY_TYPES:
                    found.append((table, row[1]))
        return sorted(found)

    def _pointer_columns(self, suffix: str, skip: str = "") -> List[Tuple[str, str]]:
        """Columns named ``suffix`` or ending in ``_<suffix>``, by name shape.

        Args:
            suffix: ``"jid_row_id"`` or ``"chat_row_id"``.
            skip: A table to leave out (a table never points at itself).

        Returns:
            Sorted ``(table, column)`` pairs.
        """
        found: List[Tuple[str, str]] = []
        tail = "_" + suffix
        for table in self._user_tables():
            if table == skip:
                continue
            for row in self._conn.execute("PRAGMA table_info(%s)" % self._q(table)):
                low = str(row[1]).lower()
                if low == suffix or low.endswith(tail):
                    found.append((table, row[1]))
        return sorted(found)

    def _user_tables(self) -> List[str]:
        """Target table names, excluding SQLite's own ``sqlite_*`` tables."""
        return [
            r[0]
            for r in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]

    def _unique_pointer_columns(
        self, columns: Iterable[Tuple[str, str]]
    ) -> Set[Tuple[str, str]]:
        """Referrer columns that sit alone under a UNIQUE index.

        Collapsing a duplicate group would put two rows in such a column and
        raise ``IntegrityError`` mid-transaction. Measured: ``chat`` declares
        ``jid_row_id INTEGER UNIQUE`` (``sqlite_autoindex_chat_1``), so this
        is the real case, not a hypothetical.

        Two mechanisms, because one of them is invisible to the other:

        * a *single-column* UNIQUE index, read from ``PRAGMA index_list``.
        * a *single-column* PRIMARY KEY, read from ``PRAGMA table_info``'s
          ``pk`` flag. An ``INTEGER PRIMARY KEY`` is a rowid alias and
          SQLite lists NO index for it, so the first mechanism cannot see
          it -- and the real v5 declares ``jid_map (lid_row_id INTEGER
          PRIMARY KEY NOT NULL, ...)``, a jid pointer in exactly that shape.
          Without this branch such a collision would escape prediction and
          surface as a raised ``IntegrityError`` instead of a counted skip.

        A *composite* UNIQUE or PRIMARY KEY whose member is a jid pointer is
        still not predicted here; it instead raises out of
        :meth:`deduplicate_jids` with the whole repair rolled back, which is
        safe but louder.

        Args:
            columns: ``(table, column)`` pairs to classify.

        Returns:
            The subset under a single-column UNIQUE index or PRIMARY KEY.
        """
        unique: Set[Tuple[str, str]] = set()
        for table, col in columns:
            for idx in self._conn.execute("PRAGMA index_list(%s)" % self._q(table)):
                if not idx[2]:  # not a UNIQUE index
                    continue
                info = [
                    r[2]
                    for r in self._conn.execute(
                        "PRAGMA index_info(%s)" % self._q(idx[1])
                    )
                ]
                if info == [col]:
                    unique.add((table, col))
            pk_cols = [
                r[1]
                for r in self._conn.execute("PRAGMA table_info(%s)" % self._q(table))
                if r[5]
            ]
            if pk_cols == [col]:
                unique.add((table, col))
        return unique

    # -- restorability: jid de-duplication ---------------------------------

    def _duplicate_raw_string_groups(self) -> List[Tuple[str, List[int]]]:
        """Duplicate ``jid.raw_string`` groups with a *usable* raw_string.

        Returns:
            ``[(raw_string, [sorted _ids]), ...]`` ordered by raw_string.
            ``''`` groups are excluded -- see
            :attr:`JidDedupReport.blank_groups_found`.
        """
        out: List[Tuple[str, List[int]]] = []
        for raw, ids in self._conn.execute(
            "SELECT raw_string, GROUP_CONCAT(_id) FROM jid "
            "WHERE raw_string IS NOT NULL AND raw_string <> '' "
            "GROUP BY raw_string HAVING COUNT(*) > 1 ORDER BY raw_string"
        ):
            out.append((raw, sorted(int(x) for x in str(ids).split(","))))
        return out

    def deduplicate_jids(self) -> JidDedupReport:
        """Collapse duplicate ``jid.raw_string`` rows AND repoint referrers.

        The canonical row is the lowest ``_id`` in the group (the oldest, and
        the one this module's own ``tgt_jid_by_raw`` lookup already prefers,
        so ingest and repair agree on identity).

        What makes this correct rather than cosmetic is the second half:
        every column discovered by :meth:`jid_referrer_columns` is repointed
        at the canonical row *before* the surplus rows are deleted. Fixing
        only the ``jid`` table would leave ~1,938 pointers (for the
        campaign's v5 store) aimed at rows that no longer exist, and would
        still leave duplicates behind in any store where a referrer blocks
        the delete.

        A group is refused, counted and left visible to :meth:`preflight`
        rather than forced, when collapsing it would either rewrite a
        :data:`_JID_POINTER_SENTINELS` id or violate a single-column UNIQUE
        index. Runs in one transaction, rolled back on any error.

        Returns:
            :class:`JidDedupReport`.

        Raises:
            ValueError: If this handle was opened read-only.
        """
        self._require_writable("deduplicate_jids")
        report = JidDedupReport()
        groups = self._duplicate_raw_string_groups()
        report.groups_found = len(groups)
        report.blank_groups_found = int(
            self._conn.execute(
                "SELECT COUNT(*) FROM (SELECT raw_string FROM jid "
                "WHERE raw_string = '' GROUP BY raw_string HAVING COUNT(*) > 1)"
            ).fetchone()[0]
        )
        if not groups:
            return report

        columns = self.jid_referrer_columns()
        report.columns_scanned = len(columns)
        unique_cols = self._unique_pointer_columns(columns)

        plan: Dict[int, int] = {}
        for _raw, ids in groups:
            usable = [i for i in ids if i not in _JID_POINTER_SENTINELS]
            if len(usable) != len(ids):
                report.sentinel_groups_skipped += 1
                continue
            if self._would_break_unique(unique_cols, ids):
                report.collision_groups_skipped += 1
                continue
            for drop in usable[1:]:
                plan[drop] = usable[0]
            report.groups_collapsed += 1
        if not plan:
            return report

        try:
            self._apply_jid_plan(plan, columns, report)
            self._conn.commit()
        except BaseException:  # Ctrl-C included: never half a de-duplication
            self._conn.rollback()
            raise
        return report

    def _would_break_unique(
        self, unique_cols: Iterable[Tuple[str, str]], ids: List[int]
    ) -> bool:
        """``True`` when collapsing ``ids`` would duplicate a UNIQUE column.

        Args:
            unique_cols: Referrer columns under a single-column UNIQUE index.
            ids: Every ``jid._id`` in the duplicate group.

        Returns:
            ``True`` when any such column already holds more than one of
            ``ids`` -- after the collapse those rows would collide.
        """
        marks = _placeholders(ids)
        for table, col in sorted(unique_cols):
            distinct = self._conn.execute(
                "SELECT COUNT(DISTINCT %s) FROM %s WHERE %s IN (%s)"
                % (
                    self._q(col),
                    self._q(table),
                    self._q(col),
                    marks,
                ),  # nosec B608 - identifiers quoted via _q; ids are bound
                ids,
            ).fetchone()[0]
            if distinct > 1:
                return True
        return False

    def _apply_jid_plan(
        self,
        plan: Dict[int, int],
        columns: Iterable[Tuple[str, str]],
        report: JidDedupReport,
    ) -> None:
        """Repoint every referrer per ``plan``, then delete the surplus rows.

        One ``UPDATE`` per referrer column (not per row) via a temp mapping
        table, so the cost is proportional to the schema's width rather than
        to the referrer count.

        Args:
            plan: ``surplus jid._id -> canonical jid._id``.
            columns: Referrer columns from :meth:`jid_referrer_columns`.
            report: Mutated with the per-column and total update counts.
        """
        self._conn.execute("DROP TABLE IF EXISTS temp._wv_jid_dedup")
        self._conn.execute(
            "CREATE TEMP TABLE _wv_jid_dedup ("
            "old_id INTEGER PRIMARY KEY, keep_id INTEGER NOT NULL)"
        )
        self._conn.executemany(
            "INSERT INTO _wv_jid_dedup (old_id, keep_id) VALUES (?, ?)",
            sorted(plan.items()),
        )
        for table, col in columns:
            cur = self._conn.execute(
                "UPDATE %s SET %s = "
                "(SELECT keep_id FROM _wv_jid_dedup WHERE old_id = %s.%s) "
                "WHERE %s IN (SELECT old_id FROM _wv_jid_dedup)"
                % (
                    self._q(table),
                    self._q(col),
                    self._q(table),
                    self._q(col),
                    self._q(col),
                )  # nosec B608 - identifiers quoted via _q
            )
            if cur.rowcount > 0:
                report.per_column["%s.%s" % (table, col)] = cur.rowcount
                report.referrers_updated += cur.rowcount
        report.rows_removed = self._conn.execute(
            "DELETE FROM jid WHERE _id IN (SELECT old_id FROM _wv_jid_dedup)"
        ).rowcount
        self._conn.execute("DROP TABLE IF EXISTS temp._wv_jid_dedup")

    # -- restorability: optional repairs ------------------------------------

    def repair(self, options: Optional[RepairOptions] = None) -> RepairReport:
        """Apply the repairs ``options`` names -- and only those.

        Opt-in by construction: ``repair()`` with no arguments changes
        nothing and returns an empty report. The archives are records of
        last resort and a silent mutation of them is unrecoverable, so the
        caller has to name each repair. :meth:`preflight` is the read-only
        default and every finding carries the flag that fixes it.

        A requested repair whose inputs the target lacks is recorded in
        :attr:`RepairReport.not_applicable` instead of being skipped
        silently.

        Args:
            options: Which repairs to run. ``None`` means none.

        Returns:
            :class:`RepairReport` naming what ran and what it changed.

        Raises:
            ValueError: If this handle was opened read-only. The check runs
                before ``options`` is even consulted, so an empty
                ``repair()`` on a read-only handle also refuses rather than
                appearing to succeed on a file it could never have written.
        """
        self._require_writable("repair")
        opts = options or RepairOptions()
        report = RepairReport()
        # The media NULL cohorts are taken NOW, before any repair runs.
        # drop_impossible_media deletes media rows, and cohorts recomputed
        # afterwards can include columns the preflight never reported
        # (adversarial review, 13.11.2026). Only taken when the repair will
        # actually run, because on a ~70k-row table it costs seconds.
        self._media_cohort_snapshot = []
        if opts.backfill_media_sentinels and not self._missing_requirements(
            _REPAIR_NEEDS["backfill_media_sentinels"]
        ):
            self._media_cohort_snapshot = self._media_null_cohorts(
                self._columns(self._conn, "message_media")
            )
        try:
            for name, needs in _REPAIRS:
                if not getattr(opts, name):
                    continue
                missing = self._missing_requirements(needs)
                if missing:
                    report.not_applicable.append(
                        "%s (target lacks %s)" % (name, ", ".join(missing))
                    )
                    continue
                # Dispatch by name so a seventh repair costs no extra branch.
                getattr(self, "_repair_" + name)(report)
                report.applied.append(name)
            self._conn.commit()
        except BaseException:
            # Without this the exception propagates with the transaction still
            # open, and ``close()``'s commit would then PERSIST a half-applied
            # repair. BaseException, not Exception: Ctrl-C did exactly that
            # (adversarial review, 14.11.2026). ``dedupe_jids`` is the one
            # exception: it commits its own work (it is atomic and
            # idempotent), so a later failure leaves it applied and the rest
            # rolled back.
            self._conn.rollback()
            raise
        return report

    # -- restorability: group-sender backfill from a reference store --------

    @classmethod
    def sender_reference_kind(cls, reference_path: str) -> str:
        """``"android"`` or ``"ios"`` for a usable sender reference.

        Opens the file read-only and closes it again; the CLI calls this
        before any repair runs, so an unusable reference fails first.

        Raises:
            ValueError: If the file is neither shape.
            sqlite3.Error: If it cannot be opened or is not a database.
        """
        return cls._inspect_reference(reference_path)[0]

    @classmethod
    def duplicate_reference_kind(cls, reference_path: str) -> str:
        """``"android"`` or ``"ios"`` for a usable duplicate-removal reference.

        Stricter than :meth:`sender_reference_kind`: a duplicate is proven by
        content, so the reference must hold message text and instants.

        Raises:
            ValueError: If the file is neither shape, holds no text, or fails
                SQLite's quick_check.
            sqlite3.Error: If it cannot be opened or is not a database.
        """
        kind, by_content = cls._inspect_reference(reference_path)
        if not by_content:
            table, columns = _SENDER_CONTENT_COLUMNS[kind]
            raise ValueError(_NO_TEXT_REFERENCE % (table, "/".join(columns)))
        return kind

    @classmethod
    def _inspect_reference(cls, reference_path: str) -> Tuple[str, bool]:
        """``(kind, can_match_by_content)``, after a whole-file quick_check.

        Opens the file read-only and closes it again.
        """
        conn = sqlite3.connect(
            cls._readonly_uri(Path(reference_path).resolve()), uri=True
        )
        try:
            shape = cls._detect_sender_reference(conn, "main")
            # The schema alone is not enough: a damaged page passed the old
            # check, the named repairs then COMMITTED, and only the backfill
            # failed -- with an error that named neither file (review,
            # 14.11.2026). Read the whole file once, up front.
            verdict = conn.execute("PRAGMA quick_check(1)").fetchone()[0]
            if verdict != "ok":
                raise ValueError(
                    "the reference fails SQLite's quick_check: %s" % verdict
                )
            return shape
        finally:
            conn.close()

    @classmethod
    def _detect_sender_reference(
        cls, conn: sqlite3.Connection, schema: str
    ) -> Tuple[str, bool]:
        """``(kind, can_match_by_content)`` for the database in ``schema``.

        Args:
            conn: Connection holding the reference.
            schema: ``"main"`` or the ``ATTACH`` alias -- a literal, never
                caller input.

        Raises:
            ValueError: If the reference is neither shape.
        """

        def has(table: str, columns: Tuple[str, ...]) -> bool:
            present = {
                r[1]
                for r in conn.execute(
                    "PRAGMA %s.table_info(%s)" % (schema, cls._q(table))
                )
            }
            return set(columns) <= present

        for kind, shape in _SENDER_REFERENCE_SHAPES.items():
            if all(has(table, columns) for table, columns in shape.items()):
                return kind, has(*_SENDER_CONTENT_COLUMNS[kind])
        raise ValueError(
            "the reference is neither an Android msgstore (message/chat/jid "
            "with sender_jid_row_id) nor an iPhone ChatStorage "
            "(ZWAMESSAGE/ZWACHATSESSION/ZWAGROUPMEMBER)"
        )

    def backfill_group_senders(self, reference_path: str) -> SenderBackfillReport:
        """Fill NULL senders of incoming group messages from a reference store.

        Measured 2026-11-13 on the campaign's v5 payload: 2,779 merged
        incoming group messages had ``sender_jid_row_id IS NULL`` -- the
        phone's own store has 0 -- because the converter that brought the
        iPhone's messages in dropped ``ZGROUPMEMBER``, and re-keyed 1,710 of
        them. Both iPhone snapshots still hold the senders.

        Matching, per candidate (an incoming message in a ``g.us`` chat with
        a NULL sender):

        1. **key** -- same group and key_id in the reference;
        2. **content** -- only if (1) found nothing: same group, same
           instant within 1 s, identical non-empty text, and exactly ONE
           reference row (two candidates are ambiguous, never a coin flip).

        The sender is written only when it is unambiguous, the reference
        actually names one, and this store already has exactly one jid row
        with that raw_string -- a jid row is never fabricated. Only NULL
        senders are written; an existing sender is never overwritten, so the
        repair is idempotent. Every outcome is counted in the report.

        Args:
            reference_path: An Android msgstore or an iPhone
                ChatStorage.sqlite. Attached read-only and detached again.

        Returns:
            :class:`SenderBackfillReport`.

        Raises:
            ValueError: On a read-only handle, a target lacking a column
                this needs, or an unrecognised reference.
        """
        self._require_writable("backfill_group_senders")
        self._attach_reference("backfill group senders", reference_path)
        try:
            kind = self._stage_reference_matches(require_content=False)
            report = SenderBackfillReport(reference_kind=kind)
            self._resolve_group_senders(report)
            self._conn.commit()
        except BaseException:
            # BaseException: Ctrl-C must roll back too -- otherwise the DETACH
            # below meets an open transaction, raises "wv_ref is locked" in
            # place of the interrupt and leaves the reference attached
            # (adversarial review, 14.11.2026). The cleanup is best-effort
            # here, so it can never mask the original error.
            self._conn.rollback()
            with contextlib.suppress(sqlite3.Error):
                self._drop_sender_scratch()
            raise
        self._finish_committed_reference_work()
        return report

    def drop_rekeyed_duplicates(
        self, reference_path: str, manifest_path: Optional[str] = None
    ) -> RekeyedDuplicateReport:
        """Delete re-keyed copies of messages this store also holds as originals.

        Measured 14.11.2026 on the campaign's v5 payload: a converter brought
        1,709 iPhone group messages in TWICE -- once under the original id,
        once re-keyed with the sender dropped. The sender backfill reports
        them as ``duplicate_suspected``; this removes the ones the reference
        ties to a single original (1,603 there). A copy is deleted only when
        ALL of these hold:

        1. it is an incoming group message with a NULL sender and a key,
           whose every content match (same group, within 1 s, identical text)
           is a reference row another message here already carries, and the
           reference does not hold the copy's own key anywhere;
        2. it matches exactly ONE such reference row, and no other copy
           matches that row;
        3. exactly one incoming message in the same chat carries that row's
           key -- the original -- with the identical text at the identical
           instant, to the millisecond (all 1,603 v5 pairs);
        4. nothing in the store points at the copy: no column named
           ``message_row_id`` or ``*_message_row_id`` (225 in a 2.26.42
           msgstore, schema-discovered) and no ``message_quoted.key_id``.
           The two ``message_id`` columns the suffix rule does not match held
           0 references to the 1,603 copies (measured on v5, 14.11.2026).

        The store has no triggers and no foreign keys (measured on v5 and on
        the phone's own store), so a delete cascades nothing and condition 4
        is what keeps it lossless. Every other copy is kept and counted.

        Content cannot prove identity. A message the reference LACKS, whose
        identical twin sits in the same group at the identical millisecond,
        would be taken for a copy of that twin -- and the zero-loss proof,
        which re-checks the same evidence, would accept the removal. The
        reference must therefore be the store the copies were converted from,
        holding the source row of every sender-less group message in the
        affected chats. Measured on v5: copies carry no user state (starred
        and the like) their originals lack.

        Args:
            reference_path: The store the copies were converted from (an
                iPhone ChatStorage.sqlite or an Android msgstore), holding
                message text. Attached read-only and detached again.
            manifest_path: When given, the removals are written there and
                fsync'ed after the DELETE and BEFORE the commit -- so a commit
                never outruns its record -- with exclusive create: an existing
                file stops the removal. If the removal then fails, the file
                this call wrote is renamed to ``*.rolled-back.json`` and the
                error says so. Nothing is written when nothing is removed.

        Returns:
            :class:`RekeyedDuplicateReport`.

        Raises:
            ValueError: On a read-only handle, a target lacking a column this
                needs, or a reference that is unrecognised or holds no text.
            FileExistsError: If ``manifest_path`` already exists.
        """
        self._require_writable("drop_rekeyed_duplicates")
        self._attach_reference("drop re-keyed duplicates", reference_path)
        written: Optional[str] = None
        try:
            kind = self._stage_reference_matches(require_content=True)
            report = RekeyedDuplicateReport(reference_kind=kind)
            removable = self._rekeyed_copies(report, kind)
            for sid in self._referenced_copies(removable):
                del removable[sid]
                report.kept_referenced += 1
            report.removals = sorted(removable.values())
            if removable:
                # The DELETE first: it takes the write lock, so a store another
                # program holds fails here, before any manifest exists.
                report.removed = self._delete_rekeyed_copies(removable)
                if manifest_path is not None:
                    # Marked BEFORE the write: a file the write leaves behind
                    # half-done (disk full, Ctrl-C) is this run's too.
                    written = manifest_path
                    write_manifest(manifest_path, reference_path, report.removals)
            self._conn.commit()
        except BaseException as exc:
            # Same contract as the backfill: roll back, clean up best-effort,
            # re-raise the original error (Ctrl-C included) -- and never leave
            # behind a manifest of removals that were just undone. The
            # exclusive create raises FileExistsError only for a file that was
            # there before: never ours, never touched.
            self._conn.rollback()
            if (
                written is not None
                and not isinstance(exc, FileExistsError)
                and os.path.exists(written)
            ):
                exc.add_note(self._retire_written_manifest(written))
            with contextlib.suppress(sqlite3.Error):
                self._drop_sender_scratch()
            raise
        self._finish_committed_reference_work()
        return report

    @staticmethod
    def _retire_written_manifest(path: str) -> str:
        """Set aside a manifest whose removals were rolled back; say where."""
        try:
            retired = retire_manifest(path)
        except OSError as exc:
            return (
                "the manifest %s lists removals that were rolled back, and "
                "renaming it failed: %s" % (path, exc)
            )
        return (
            "the manifest this run wrote was renamed to %s: the removals it "
            "lists were rolled back" % retired
        )

    def _finish_committed_reference_work(self) -> None:
        """Drop the scratch after a COMMIT, best-effort.

        The work is committed by now; a cleanup error must not be reported as
        a failed repair (review, 14.11.2026). A reference left attached is
        closed with the connection, and a later ATTACH fails loudly.
        """
        with contextlib.suppress(sqlite3.Error):
            self._drop_sender_scratch()

    def _attach_reference(self, operation: str, reference_path: str) -> None:
        """Check the target's columns, then attach the reference as ``wv_ref``.

        Raises:
            ValueError: If the target lacks a column the matching reads.
        """
        missing = self._missing_requirements(_SENDER_TARGET_NEEDS)
        if missing:
            raise ValueError(
                "cannot %s: target lacks %s" % (operation, ", ".join(missing))
            )
        self._conn.execute(
            "ATTACH DATABASE ? AS wv_ref",
            (self._readonly_uri(Path(reference_path).resolve()),),
        )

    def _stage_reference_matches(self, require_content: bool) -> str:
        """Fill the candidate and match temp tables from ``wv_ref``.

        Args:
            require_content: Refuse a reference that holds no text.

        Returns:
            The reference kind.

        Raises:
            ValueError: If the reference is unrecognised, or holds no text
                while ``require_content`` is set.
        """
        kind, by_content = self._detect_sender_reference(self._conn, "wv_ref")
        if require_content and not by_content:
            table, columns = _SENDER_CONTENT_COLUMNS[kind]
            raise ValueError(_NO_TEXT_REFERENCE % (table, "/".join(columns)))
        self._conn.execute(_SENDER_WANT_SQL, ("g.us",))
        self._conn.execute(
            "CREATE TEMP TABLE _wv_sender_match "
            "(mid INTEGER, sender TEXT, how TEXT, ref_row INTEGER, "
            "claimed INTEGER)"
        )
        self._conn.execute(_SENDER_KEY_SQL[kind])
        if by_content:
            self._conn.execute(_SENDER_CLAIMED_SQL, ("g.us",))
            self._conn.execute(
                "CREATE INDEX temp._wv_sender_claimed_k "
                "ON _wv_sender_claimed (chat, key_id)"
            )
            self._conn.execute(_SENDER_CONTENT_SQL[kind])
        return kind

    def _rekeyed_copies(
        self, report: RekeyedDuplicateReport, kind: str
    ) -> Dict[int, Removal]:
        """``{copy _id: (chat, copy key, original key)}`` for proven copies.

        Counts :attr:`~RekeyedDuplicateReport.suspected` and every copy kept
        for its own reason; reference pointers are checked afterwards.
        """
        _found, _shared, duplicates = self._sender_matches()
        report.suspected = len(duplicates)
        ref_rows: Dict[int, Set[int]] = {}
        row_users: Dict[int, Set[int]] = {}
        originals: Dict[int, Set[Tuple[int, str, int]]] = {}
        for mid, ref_row, oid, okey, agrees in self._conn.execute(_DUP_PAIR_SQL[kind]):
            row_users.setdefault(ref_row, set()).add(mid)
            ref_rows.setdefault(mid, set()).add(ref_row)
            if oid is not None:
                originals.setdefault(mid, set()).add((oid, okey, agrees))
        known_own_key = {mid for (mid,) in self._conn.execute(_DUP_OWN_KEY_SQL[kind])}
        stars = self._starred_rows()
        where = {
            mid: (chat, key_id)
            for mid, chat, key_id in self._conn.execute(
                "SELECT mid, chat, key_id FROM temp._wv_sender_want"
            )
        }
        removable: Dict[int, Removal] = {}
        for mid in sorted(duplicates):
            chat, key = where[mid]
            rows = ref_rows[mid]
            found = originals.get(mid, set())
            # Ambiguous: a copy with no key (its removal could never be
            # accounted for), one the reference knows by its own key, more
            # than one reference row, a row another copy shares, or not
            # exactly one incoming original.
            if (
                not key
                or mid in known_own_key
                or len(rows) != 1
                or len(row_users[min(rows)]) != 1
                or len(found) != 1
            ):
                report.kept_ambiguous += 1
                continue
            oid, okey, agrees = found.pop()
            # A star lives on the copy's own row: one its original lacks
            # would be lost with it (none on v5 -- cheap insurance).
            if not agrees or stars.get(mid, 0) > stars.get(oid, 0):
                report.kept_differs += 1
                continue
            removable[mid] = (chat, key, okey)
        return removable

    def _starred_rows(self) -> Dict[int, int]:
        """``{message _id: starred}`` for starred messages (empty if no column)."""
        if "starred" not in self._columns(self._conn, "message"):
            return {}
        return dict(
            self._conn.execute(
                "SELECT _id, starred FROM message WHERE COALESCE(starred, 0) <> 0"
            )
        )

    def _referenced_copies(self, removable: Dict[int, Removal]) -> Set[int]:
        """The copies something in this store points at -- never deleted.

        A row pointer is any column named ``message_row_id`` or ending in
        ``_message_row_id``, discovered from the schema; a reply points by
        ``message_quoted.key_id``. With no triggers and no foreign keys in a
        WhatsApp-written store, nothing else would notice a dangling one.
        """
        self._conn.execute(
            "CREATE TEMP TABLE _wv_dup_drop (sid INTEGER PRIMARY KEY, skey TEXT)"
        )
        self._conn.executemany(
            "INSERT INTO temp._wv_dup_drop (sid, skey) VALUES (?, ?)",
            [(sid, entry[1]) for sid, entry in removable.items()],
        )
        hit: Set[int] = set()
        for table, col in self._pointer_columns("message_row_id"):
            hit.update(
                r[0]
                for r in self._conn.execute(
                    "SELECT DISTINCT d.sid FROM temp._wv_dup_drop d "
                    "JOIN %s t ON t.%s = d.sid"
                    % (self._q(table), self._q(col))  # nosec B608 - quoted names
                )
            )
        if "key_id" in self._columns(self._conn, "message_quoted"):
            hit.update(
                r[0]
                for r in self._conn.execute(
                    "SELECT DISTINCT d.sid FROM temp._wv_dup_drop d "
                    "JOIN message_quoted q ON q.key_id = d.skey"
                )
            )
        return hit

    def _delete_rekeyed_copies(self, removable: Dict[int, Removal]) -> int:
        """Delete the proven copies; returns how many rows went."""
        return self._conn.executemany(
            "DELETE FROM message WHERE _id = ? AND from_me = 0 "
            "AND sender_jid_row_id IS NULL",
            [(sid,) for sid in sorted(removable)],
        ).rowcount

    def _drop_sender_scratch(self) -> None:
        """Drop the matching's temp tables and detach the reference."""
        for table in (
            "_wv_sender_want",
            "_wv_sender_match",
            "_wv_sender_name",
            "_wv_sender_claimed",
            "_wv_dup_drop",
        ):
            self._conn.execute("DROP TABLE IF EXISTS temp.%s" % table)
        self._conn.execute("DETACH DATABASE wv_ref")

    def _resolve_group_senders(self, report: SenderBackfillReport) -> None:
        """Turn the collected matches into writes, counting every case."""
        report.candidates = self._conn.execute(
            "SELECT COUNT(*) FROM temp._wv_sender_want"
        ).fetchone()[0]
        found, shared, duplicates = self._sender_matches()
        report.duplicate_suspected = len(duplicates)
        report.no_match = report.candidates - len(found) - len(duplicates)
        jid_ids = self._sender_jid_ids(found)
        keys = {
            mid: (chat_id, key_id)
            for mid, chat_id, key_id in self._conn.execute(
                "SELECT mid, chat_id, key_id FROM temp._wv_sender_want"
            )
        }
        taken = self._taken_message_keys()

        writes: List[Tuple[int, int]] = []
        for mid, (how, named_rows, ref_rows) in found.items():
            sender = self._unambiguous_sender(report, how, named_rows, ref_rows, shared)
            if sender is None:
                continue
            ids = jid_ids.get(sender, [])
            if not ids:
                report.sender_jid_absent += 1
            elif len(ids) > 1:
                report.ambiguous += 1
            elif keys[mid] + (ids[0],) in taken:
                report.key_collision += 1
            else:
                taken.add(keys[mid] + (ids[0],))
                writes.append((ids[0], mid))
                if how == "key":
                    report.filled_by_key += 1
                else:
                    report.filled_by_content += 1
        self._conn.executemany(
            "UPDATE message SET sender_jid_row_id = ? "
            "WHERE _id = ? AND sender_jid_row_id IS NULL",
            writes,
        )

    def _sender_matches(
        self,
    ) -> Tuple[
        Dict[int, Tuple[str, List[Optional[str]], List[Optional[int]]]],
        Set[int],
        Set[int],
    ]:
        """``(found, shared reference rows, duplicate-only candidates)``.

        ``found`` is ``{mid: (how, senders, ref_rows)}``. A content row whose
        reference key_id another target message already carries is set aside:
        if it was all a candidate matched, that candidate is a re-keyed
        duplicate, reported as such and never attributed.
        """
        found: Dict[int, Tuple[str, List[Optional[str]], List[Optional[int]]]] = {}
        uses: Dict[int, int] = {}
        claimed_by_another: Set[int] = set()
        for mid, sender, how, ref_row, claimed in self._conn.execute(
            "SELECT mid, sender, how, ref_row, claimed "
            "FROM temp._wv_sender_match ORDER BY mid"
        ):
            if claimed:
                claimed_by_another.add(mid)
                continue
            entry = found.setdefault(mid, (how, [], []))
            entry[1].append(sender)
            entry[2].append(ref_row)
            if how == "content":
                uses[ref_row] = uses.get(ref_row, 0) + 1
        shared = {row for row, count in uses.items() if count > 1}
        return found, shared, claimed_by_another - set(found)

    @staticmethod
    def _unambiguous_sender(
        report: SenderBackfillReport,
        how: str,
        named_rows: List[Optional[str]],
        ref_rows: List[Optional[int]],
        shared: Set[int],
    ) -> Optional[str]:
        """The one sender a candidate's matches name -- or ``None``, counted.

        A content match must be one-to-one both ways: exactly one reference
        row for the candidate, and no other candidate content-matching that
        same row (second adversarial review, 14.11.2026).
        """
        named = {s for s in named_rows if s}
        content_doubt = how == "content" and (
            len(named_rows) > 1 or ref_rows[0] in shared
        )
        if content_doubt or len(named) > 1:
            report.ambiguous += 1
            return None
        if not named:
            report.reference_without_sender += 1
            return None
        return named.pop()

    def _sender_jid_ids(
        self,
        found: Dict[int, Tuple[str, List[Optional[str]], List[Optional[int]]]],
    ) -> Dict[str, List[int]]:
        """``{sender raw_string: jid row ids in THIS store}`` in one lookup."""
        self._conn.execute("CREATE TEMP TABLE _wv_sender_name (name TEXT PRIMARY KEY)")
        self._conn.executemany(
            "INSERT INTO temp._wv_sender_name (name) VALUES (?)",
            [
                (name,)
                for name in sorted(
                    {s for _how, ss, _rows in found.values() for s in ss if s}
                )
            ],
        )
        jid_ids: Dict[str, List[int]] = {}
        for name, jid_id in self._conn.execute(
            "SELECT n.name, j._id FROM temp._wv_sender_name n "
            "JOIN jid j ON j.raw_string = n.name"
        ):
            jid_ids.setdefault(name, []).append(jid_id)
        return jid_ids

    def _taken_message_keys(self) -> Set[Tuple[int, str, int]]:
        """``(chat_row_id, key_id, sender)`` already held by attributed rows.

        Only rows sharing a candidate's ``(chat_row_id, key_id)`` matter: a
        write that recreates one of these keys would duplicate a message key.
        """
        return {
            (chat_id, key_id, sender)
            for chat_id, key_id, sender in self._conn.execute(
                "SELECT m.chat_row_id, m.key_id, m.sender_jid_row_id FROM message m "
                "JOIN (SELECT DISTINCT chat_id, key_id FROM temp._wv_sender_want) w "
                "ON w.chat_id = m.chat_row_id AND w.key_id = m.key_id "
                "WHERE m.from_me = 0 AND m.sender_jid_row_id IS NOT NULL"
            )
        }

    def _repair_dedupe_jids(self, report: RepairReport) -> None:
        """Run :meth:`deduplicate_jids` and attach its report."""
        report.jid_dedup = self.deduplicate_jids()

    def _repair_drop_impossible_media(self, report: RepairReport) -> None:
        """Delete ``message_media`` rows on non-media message types.

        DROP, not retype. Retyping the *message* (0 -> 1) to justify the
        media row would invent an image message out of a text message and
        change what the owner's history says; deleting a media row that
        WhatsApp's own type partition says cannot exist only removes a claim
        about a file. The message, its text and its ``key_id`` are untouched,
        so the zero-loss proof is unaffected.
        """
        report.media_dropped = self._conn.execute(
            "DELETE FROM message_media WHERE message_row_id IN "
            "(SELECT _id FROM message WHERE message_type IN (%s))"
            % _placeholders(
                _NON_MEDIA_MESSAGE_TYPES
            ),  # nosec B608 - bound placeholders only
            _NON_MEDIA_MESSAGE_TYPES,
        ).rowcount

    def _repair_normalise_inbound_status(self, report: RepairReport) -> None:
        """Rewrite ``status=1 AND from_me=0`` to the native inbound status."""
        report.statuses_normalised = self._conn.execute(
            "UPDATE message SET status = ? WHERE status = ? AND from_me = 0",
            (_NATIVE_INBOUND_STATUS, _TRANSIENT_OUTBOUND_STATUS),
        ).rowcount

    def _repair_prune_out_of_vocabulary_jids(self, report: RepairReport) -> None:
        """Delete out-of-vocabulary ``jid`` rows that hold nothing.

        A *prune*, not a server rewrite, and that choice was forced by
        measurement. The 15 ``server='lid.status'`` rows in the campaign's v5
        store all have ``raw_string LIKE '%@lid.status'``, so fixing
        ``server`` alone would leave ``raw_string`` inconsistent -- and
        rewriting ``raw_string`` is not available either, because the native
        ``status_me`` / ``lid_me`` rows do NOT use an ``@<server>`` suffix
        (measured: 0 of 2), so there is no native shape to copy. Any value
        written there would be fabricated.

        What *is* measurable is that those rows hold nothing: 15 jid rows,
        15 chats, 0 messages, 0 message_media rows, and no referrer outside
        ``chat.jid_row_id`` (verified against all 100 discovered jid-pointer
        columns). Deleting an empty artifact is provably lossless; inventing
        a raw_string is not. A row that fails that test is counted in
        ``jids_pruned_skipped`` and left exactly as it is.
        """
        candidates = [
            int(r[0])
            for r in self._conn.execute(
                "SELECT _id FROM jid WHERE server IS NOT NULL "
                "AND server NOT IN (%s) ORDER BY _id"
                % _placeholders(_NATIVE_JID_SERVERS),  # nosec B608 - bound
                _NATIVE_JID_SERVERS,
            )
        ]
        if not candidates:
            return
        jid_columns = [
            pair
            for pair in self.jid_referrer_columns()
            if pair != ("chat", "jid_row_id")
        ]
        chat_columns = self._pointer_columns("chat_row_id", skip="chat")
        prunable: List[int] = []
        for jid_id in candidates:
            if self._jid_is_prunable(jid_id, jid_columns, chat_columns):
                prunable.append(jid_id)
            else:
                report.jids_pruned_skipped += 1
        if not prunable:
            return
        marks = _placeholders(prunable)
        self._conn.execute(
            "DELETE FROM chat WHERE jid_row_id IN (%s)" % marks,  # nosec B608 - bound
            prunable,
        )
        report.jids_pruned = self._conn.execute(
            "DELETE FROM jid WHERE _id IN (%s)" % marks,  # nosec B608 - bound
            prunable,
        ).rowcount

    def _jid_is_prunable(
        self,
        jid_id: int,
        jid_columns: Iterable[Tuple[str, str]],
        chat_columns: Iterable[Tuple[str, str]],
    ) -> bool:
        """``True`` when deleting ``jid_id`` and its chats loses nothing.

        Both halves are schema-discovered rather than enumerated, for the
        same reason the de-duplication's referrer list is: the prune deletes
        ``chat`` rows as well as ``jid`` rows, so a hand-written list of
        "things that point at a chat" would miss one and leave a dangling
        ``chat_row_id`` behind.

        Args:
            jid_id: Candidate ``jid._id``.
            jid_columns: jid-pointer columns, ``chat.jid_row_id`` excluded
                (that is the pointer the prune is entitled to delete).
            chat_columns: ``chat_row_id``-shaped columns outside ``chat``.

        Returns:
            ``True`` only when nothing points at the jid's chats and nothing
            but those chats points at the jid.
        """
        chat_ids = [
            int(r[0])
            for r in self._conn.execute(
                "SELECT _id FROM chat WHERE jid_row_id = ?", (jid_id,)
            )
        ]
        if chat_ids and self._any_pointer_in(chat_columns, chat_ids):
            return False
        return not self._any_pointer_in(jid_columns, [jid_id])

    def _any_pointer_in(
        self, columns: Iterable[Tuple[str, str]], ids: List[int]
    ) -> bool:
        """``True`` when any of ``columns`` holds any of ``ids``.

        Args:
            columns: ``(table, column)`` pairs to scan.
            ids: Row ids to look for (bound, never interpolated).

        Returns:
            ``True`` on the first hit.
        """
        marks = _placeholders(ids)
        for table, col in columns:
            found = self._conn.execute(
                "SELECT COUNT(*) FROM %s WHERE %s IN (%s)"
                % (
                    self._q(table),
                    self._q(col),
                    marks,
                ),  # nosec B608 - identifiers quoted via _q; ids are bound
                ids,
            ).fetchone()[0]
            if found:
                return True
        return False

    def _repair_backfill_receipt_server_timestamp(self, report: RepairReport) -> None:
        """Replace NULL ``receipt_server_timestamp`` with the native ``-1``."""
        report.receipt_timestamps_backfilled = self._conn.execute(
            "UPDATE message SET receipt_server_timestamp = ? "
            "WHERE receipt_server_timestamp IS NULL",
            (_RECEIPT_SERVER_TIMESTAMP_SENTINEL,),
        ).rowcount

    def _repair_backfill_media_sentinels(self, report: RepairReport) -> None:
        """Fill the media NULL *cohort* groups the store fully proves.

        Scope is the cohort groups :meth:`repair` snapshotted before any
        repair ran (columns NULL on exactly the same rows: one writer
        skipping a block) and nothing else. A NULL outside them is native
        shape, not a gap. The first version scoped to "any column whose
        non-NULL values are all equal", and on the campaign's v5 store
        (real-data run 2026-11-13) that rewrote 287,657 cells in 65,831
        WhatsApp-written media rows -- e.g. ``metadata_url`` is NULL in
        65,831 of the phone's own 65,866 media rows and ``''`` in 35, so
        equal non-NULL values prove nothing about the NULLs. It also never
        touched the 15 columns the preflight actually reports.

        Three rules, each from a measured failure:

        * **Snapshot, not recompute.** ``drop_impossible_media`` runs first
          and deletes media rows; cohorts recomputed afterwards can include
          columns the preflight never reported. With the snapshot, every
          filled cell was a reported cell: a deletion removes NULL cells, it
          never adds one.
        * **A group is filled completely or not at all.** Filling the
          provable half dissolves the group -- the unprovable column no
          longer shares its row-set with anything -- and the next preflight
          goes silent while the gap is still there.
        * **Proven means exact** (:meth:`_media_proven_constant`), and the
          proof is taken at fill time, after any media drop, so evidence on
          rows WhatsApp's own type partition rules out does not count.

        Measured on v5: one group of 15 columns, every one varying natively
        (2 to 53,829 distinct values), so on that store this repair --
        correctly -- fills nothing and reports all 15.
        """
        for columns, _nulls in self._media_cohort_snapshot:
            proofs = {col: self._media_proven_constant(col) for col in columns}
            unproven = [col for col in columns if not proofs[col][0]]
            if unproven:
                report.media_columns_unmappable += unproven
                continue
            for col in columns:
                quoted = self._q(col)
                report.media_cells_backfilled += self._conn.execute(
                    "UPDATE message_media SET %s = ? WHERE %s IS NULL"
                    % (quoted, quoted),  # nosec B608 - identifier quoted via _q
                    (proofs[col][1],),
                ).rowcount
        report.media_columns_unmappable.sort()

    def _repair_strip_tool_indexes(self, report: RepairReport) -> None:
        """Drop every merge index this tool creates, wherever it came from.

        Reports the ones that would otherwise have stayed in the file; an
        index this handle created on an existing store goes at close anyway.
        An index of any other name -- the owner's, or the app's -- is never
        touched.
        """
        report.tool_indexes_stripped = self._remaining_tool_indexes()
        for name in sorted(self._tool_indexes_in_file()):
            self._conn.execute("DROP INDEX IF EXISTS %s" % self._q(name))

    def _repair_renumber_zero_sort_ids(self, report: RepairReport) -> None:
        """Give every ``sort_id = 0`` row a fresh ordering key.

        The ``_id = 1`` sentinel row every WhatsApp-written file carries is
        left alone -- renumbering it would *introduce* a divergence.
        """
        ids = [
            int(r[0])
            for r in self._conn.execute(
                "SELECT _id FROM message WHERE sort_id = 0 AND _id <> ? ORDER BY _id",
                (_NATIVE_SORT_ID_SENTINEL_ROW,),
            )
        ]
        if not ids:
            return
        next_sort = (
            int(
                self._conn.execute(
                    "SELECT COALESCE(MAX(sort_id), 0) FROM message"
                ).fetchone()[0]
            )
            + 1
        )
        for mid in ids:
            self._conn.execute(
                "UPDATE message SET sort_id = ? WHERE _id = ?", (next_sort, mid)
            )
            next_sort += 1
        report.sort_ids_renumbered = len(ids)
