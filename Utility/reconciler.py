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

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

__all__ = ["Reconciler", "IngestReport", "ReconciliationReport", "ChatGap"]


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

    def __init__(self, target_path: str):
        """Open (and if needed bootstrap) the canonical target store.

        Args:
            target_path: Path to the target msgstore DB. Created (with the
                canonical schema) if it does not exist or lacks tables.

        Raises:
            sqlite3.Error: If the path exists but is not a usable SQLite DB.
            ValueError: If the path holds a foreign schema whose ``jid`` /
                ``chat`` / ``message`` tables lack the columns this module
                identifies messages by.
        """
        self.target_path = str(target_path)
        self._target_file = Path(self.target_path).resolve()
        if not self._target_file.parent.exists():
            self._target_file.parent.mkdir(parents=True, exist_ok=True)
        # uri=True so ATTACH can later use read-only file: URIs.
        self._conn = sqlite3.connect(
            "file:" + quote(self._target_file.as_posix(), safe="/:"), uri=True
        )
        try:
            self._ensure_schema()
            # Validate before the indexes: ``idx_jid_raw_string`` itself needs
            # ``jid.raw_string``, so a foreign target must be rejected with a
            # schema message rather than an OperationalError from the DDL.
            self._validate_target_schema()
            self._ensure_indexes()
        except Exception:
            # Never leak the handle: on Windows an open connection keeps a
            # lock on the file the caller is about to inspect or delete.
            self._conn.close()
            raise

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
            ValueError: If the source is the target file itself.
            sqlite3.Error: On database corruption (transaction rolled back).
        """
        src = self._open_source(source_path)
        label = source_label or Path(source_path).name
        try:
            try:
                report = self._ingest_source(src, label, str(source_path))
                self._conn.commit()
            except Exception:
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
        for idx, path in enumerate(source_paths):
            src = self._open_source(path)
            alias = "srcv%d" % idx
            try:
                if not self._table_exists(src, "message"):
                    if self._unreadable_message_count(src):
                        # The source holds messages in a schema the merge
                        # cannot read, so they cannot have landed. A proof
                        # that cannot see a source must not vouch for it.
                        return False
                    continue  # genuinely nothing to prove from an empty schema
                if not (self._table_exists(src, "chat") and self._jid_is_keyable(src)):
                    # No chat table, no jid table, or a jid table with no
                    # ``raw_string``: every message is an orphan, which
                    # ``ingest`` reports as ``orphans_excluded``, so nothing
                    # was lost and there is nothing to prove. (Contrast a
                    # source whose messages live in a FOREIGN table, handled
                    # above -- those ARE lost, so the proof must fail.)
                    continue
                self._conn.execute(
                    "ATTACH DATABASE ? AS %s" % alias,
                    (self._readonly_uri(Path(path).resolve()),),
                )
                try:
                    missing = self._conn.execute(
                        """
                        SELECT COUNT(*) FROM (
                            SELECT j.raw_string AS raw_string, m.key_id AS key_id
                            FROM %s.message m
                            JOIN %s.chat c ON c._id = m.chat_row_id
                            JOIN %s.jid j ON j._id = c.jid_row_id
                            WHERE j.raw_string IS NOT NULL AND j.raw_string <> ''
                            EXCEPT
                            SELECT j.raw_string, t.key_id
                            FROM main.message t
                            JOIN main.chat c ON c._id = t.chat_row_id
                            JOIN main.jid j ON j._id = c.jid_row_id
                        )
                        """
                        % (
                            alias,
                            alias,
                            alias,
                        )  # nosec B608 - alias is 'srcv%d' built from an int loop index
                    ).fetchone()[0]
                finally:
                    self._conn.execute("DETACH DATABASE %s" % alias)
                if missing:
                    return False
            finally:
                src.close()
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
        """Commit and close the target connection."""
        self._conn.commit()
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
        every indexed column exists.
        """
        cur = self._conn.cursor()
        for idx in _INDEX_DDL:
            cur.execute(idx)
        self._conn.commit()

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
        used both by :meth:`_open_source` and by the ``ATTACH`` in
        :meth:`verify_zero_loss`. The archives being merged are records of
        last resort; nothing here may write to them.

        Args:
            resolved: Absolute path to the source DB.

        Returns:
            A ``file:...?mode=ro`` URI for ``sqlite3.connect(uri=True)``.
        """
        return "file:" + quote(resolved.as_posix(), safe="/:") + "?mode=ro"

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
