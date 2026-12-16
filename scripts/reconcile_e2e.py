#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Real-data reconciliation end-to-end harness with a falsifiable ground truth.

This script drives :class:`Utility.reconciler.Reconciler` over *real* WhatsApp
archives (not fixtures) and proves four separate things, each with a number
that can be checked and each able to fail:

1. ``copy``    -- a fresh working store is made from the archive of record
                  (the archive itself is opened read-only and never touched).
2. ``ingest``  -- the phone pull is merged into the working store; the four
                  ingest counters (inserted / duplicates_skipped /
                  orphans_excluded / chats_created) are printed.
3. ``verify``  -- ``verify_zero_loss`` is run against *both* sources and must
                  return ``True`` (set-based SQL ``EXCEPT`` proof).
4. ``gaps``    -- ``gap_report`` is run and written out as ``gap-report.json``
                  plus a human-readable ``gap-report.md``.
5. ``truth``   -- GROUND TRUTH: a named chat (default: the one whose subject
                  contains ``quillwort``) is known to be short on the phone relative
                  to the archive.  The engine's per-chat numbers are
                  cross-checked against an *independently computed* SQL
                  ``EXCEPT`` over the same two databases.  A zero divergence,
                  or a disagreement between the two instruments, is reported
                  as a FAILURE -- never explained away.
6. ``forward`` -- the ongoing use case: :func:`forward_diff` takes any future
                  phone pull and reports what is new on the phone and what is
                  missing from it, per chat, so nothing can silently disappear.
7. ``delta``   -- proves the ingest and forward-diff paths in *both* states by
                  building a small synthetic "future pull" (synthetic jids,
                  synthetic key ids, plus a few real key ids read at runtime so
                  dedup is exercised against real data) and asserting the exact
                  expected counters, then asserting idempotence on re-ingest.

Every stage runs in order but can also be run on its own (``--stages``), so a
long stage can be given its own process -- state is handed over through
``<out-dir>/e2e-state.json``.

Usage::

    python scripts/reconcile_e2e.py e2e
    python scripts/reconcile_e2e.py e2e --stages copy,ingest
    python scripts/reconcile_e2e.py e2e --archive A.db --phone P.db --out-dir D
    python scripts/reconcile_e2e.py forward-diff --store S.db --phone NEW.db

Paths are arguments, never hardcoded; the module constants below are only the
documented defaults for this campaign's layout.

Privacy: chat identifiers are WhatsApp jids, which embed phone numbers.  They
are therefore REDACTED on stdout by default (``sha8@domain``); pass
``--show-jids`` to print them in full.  The on-disk ``gap-report.json`` /
``gap-report.md`` artifacts under ``--out-dir`` carry the full jid (they are the
owner's private deliverable and are useless without it) alongside ``jid_sha8``.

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

import argparse
import csv
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# python -I keeps the script's directory out of sys.path; anchor the repo root
# so ``Utility.*`` imports resolve no matter where this is run from.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from Utility.reconciler import ChatGap, Reconciler  # noqa: E402

__all__ = [
    "ChatDelta",
    "ForwardDiff",
    "forward_diff",
    "main",
]

# ---------------------------------------------------------------------------
# Documented defaults (campaign layout).
#
# This repository is PUBLIC, so no operator's real storage layout is baked in
# here. The campaign tree is addressed relative to one environment variable:
#
#     WMV_ARCHIVE_ROOT=<path to the whatsapp-reunion tree>
#
# Every default below hangs off it. With the variable unset the defaults are
# plainly-relative placeholders, so the script asks for explicit paths rather
# than silently pointing at a directory that does not exist. Each one is also
# overridable on the command line.
# ---------------------------------------------------------------------------

#: Root of the campaign tree. Set WMV_ARCHIVE_ROOT to use the bare
#: `reconcile_e2e e2e` form; otherwise pass --archive/--phone/--out-dir.
ARCHIVE_ROOT = os.environ.get("WMV_ARCHIVE_ROOT", "whatsapp-reunion")

DEFAULT_ARCHIVE = ARCHIVE_ROOT + "/99-final-bundle/msgstore-v4-complete.db"
DEFAULT_PHONE = ARCHIVE_ROOT + "/20-honor-live-pull/honor-live-msgstore.db"
DEFAULT_OUT_DIR = ARCHIVE_ROOT + "/25-e2e-verify"
DEFAULT_GROUND_TRUTH_EXPORT = ARCHIVE_ROOT + "/21-quillwort-gruP-gap-export"
#: Case-insensitive substring matched against ``chat.subject`` to find the
#: ground-truth chat (the group known to be short on the phone).
DEFAULT_GROUND_TRUTH_NEEDLE = "quillwort"
DEFAULT_STORE_NAME = "e2e-working-store.db"
DEFAULT_SYNTHETIC_NAME = "synthetic-future-phone-pull.db"

#: Stage order. ``--stages`` selects a subset; order is always this one.
STAGES: Tuple[str, ...] = (
    "copy",
    "ingest",
    "verify",
    "gaps",
    "truth",
    "forward",
    "delta",
)

_EXIT_OK = 0
_EXIT_PROOF_FAILED = 1
_EXIT_USAGE = 2

#: Rows written into the synthetic future pull by the ``delta`` stage.
_DELTA_NEW_IN_NEW_CHAT = 3
_DELTA_NEW_IN_EXISTING_CHAT = 2
_DELTA_DUPLICATES = 4
_DELTA_ORPHANS = 1


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _log(message: str) -> None:
    """Print a timestamped line and flush (so background polling sees it)."""
    print("[%s] %s" % (time.strftime("%H:%M:%S"), message), flush=True)


def _ro_uri(path: str) -> str:
    """Return a read-only SQLite ``file:`` URI for ``path``."""
    return "file:" + quote(Path(path).resolve().as_posix(), safe="/:") + "?mode=ro"


def _connect_ro(path: str) -> sqlite3.Connection:
    """Open ``path`` as a read-only SQLite connection."""
    return sqlite3.connect(_ro_uri(path), uri=True)


def _sha8(value: str) -> str:
    """Return the first 8 hex chars of ``sha256(value)``."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _redact(jid: str, show: bool) -> str:
    """Return ``jid`` verbatim when ``show``, else ``sha8@domain``.

    WhatsApp jids embed phone numbers, so stdout defaults to the redacted
    form; the hash is stable, which keeps two runs comparable.
    """
    if show:
        return jid
    domain = jid.rsplit("@", 1)[-1] if "@" in jid else "?"
    return "%s@%s" % (_sha8(jid), domain)


def _sha256_file(path: Path, chunk: int = 1 << 22) -> str:
    """Return the SHA-256 of a (possibly large) file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def _mb(size: int) -> str:
    """Format a byte count as megabytes."""
    return "%.1f MB" % (size / (1024.0 * 1024.0))


def _hash_engine_file() -> dict:
    """Hash ``Utility/reconciler.py`` as it currently sits on disk."""
    module = PROJECT_ROOT / "Utility" / "reconciler.py"
    try:
        return {
            "module": str(module),
            "sha256": _sha256_file(module),
            "bytes": module.stat().st_size,
        }
    except OSError:
        return {"module": str(module), "sha256": "unavailable", "bytes": 0}


#: The engine as it was when this process imported it. Re-hashing the file
#: later reports whatever is on disk *now*, which can be a different build
#: from the module actually executing -- that would mis-attribute every
#: artifact, so the import-time value is the authority.
_ENGINE_AT_IMPORT = _hash_engine_file()


def engine_fingerprint() -> dict:
    """Identify the reconciler build these numbers were produced with.

    Artifacts outlive the code that made them, and a store merged by one
    version must never be read as evidence about another, so every report
    carries the engine's hash -- taken at import, because that is the build
    Python actually loaded.

    Returns:
        ``{"module", "sha256", "bytes"}`` of the loaded engine plus
        ``on_disk_sha256_now`` and ``changed_on_disk_since_import``, which
        reveal an engine edited underneath a running proof.
    """
    record = dict(_ENGINE_AT_IMPORT)
    current = _hash_engine_file()
    record["on_disk_sha256_now"] = current["sha256"]
    record["changed_on_disk_since_import"] = (
        current["sha256"] != _ENGINE_AT_IMPORT["sha256"]
    )
    return record


def _store_totals(path: str) -> Tuple[int, int, int]:
    """Return ``(messages, chats, jids)`` for the store at ``path``."""
    conn = _connect_ro(path)
    try:
        return tuple(  # type: ignore[return-value]
            int(v or 0)
            for v in conn.execute(
                "SELECT (SELECT COUNT(*) FROM message), "
                "(SELECT COUNT(*) FROM chat), (SELECT COUNT(*) FROM jid)"
            ).fetchone()
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# run state (lets each stage run in its own process)
# ---------------------------------------------------------------------------


def _state_path(out_dir: Path) -> Path:
    """Path of the cross-stage state file inside ``out_dir``."""
    return out_dir / "e2e-state.json"


def _load_state(out_dir: Path) -> dict:
    """Load the state file, returning ``{}`` when absent or unreadable."""
    path = _state_path(out_dir)
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(out_dir: Path, state: dict) -> None:
    """Write the state file atomically-ish (write then replace)."""
    path = _state_path(out_dir)
    tmp = path.with_suffix(".json.tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
    tmp.replace(path)


# ---------------------------------------------------------------------------
# write-scope guard
# ---------------------------------------------------------------------------


class ScopeError(Exception):
    """The requested output directory would endanger an input file."""


def _assert_output_scope(out_dir: Path, inputs: Sequence[str]) -> None:
    """Refuse to run when ``out_dir`` and the read-only inputs overlap.

    The archive of record must never be modified, so the harness structurally
    forbids an ``--out-dir`` that contains (or is contained by) any input.

    Args:
        out_dir: Directory every artifact is written into.
        inputs: Read-only input paths (missing ones are ignored).

    Raises:
        ScopeError: If any input lives inside ``out_dir``, or ``out_dir`` lives
            inside a directory that is itself an input file's path.
    """
    resolved_out = out_dir.resolve()
    for raw in inputs:
        if not raw:
            continue
        candidate = Path(raw)
        if not candidate.exists():
            continue
        resolved_in = candidate.resolve()
        if resolved_in == resolved_out:
            raise ScopeError("input and output are the same path: %s" % raw)
        if resolved_out in resolved_in.parents:
            raise ScopeError(
                "refusing to run: input %s lives inside --out-dir %s"
                % (raw, resolved_out)
            )
        if resolved_in in resolved_out.parents:
            raise ScopeError(
                "refusing to run: --out-dir %s lives inside input %s"
                % (resolved_out, raw)
            )


# ---------------------------------------------------------------------------
# forward diff -- the ongoing "nothing disappeared" check
# ---------------------------------------------------------------------------


@dataclass
class ChatDelta:
    """Per-chat divergence between a canonical store and a phone pull.

    Attributes:
        jid: Chat jid ``raw_string``.
        name: Chat subject (phone preferred, store as fallback).
        new_on_phone: ``(jid, key_id)`` pairs on the phone but not in the store
            -- messages the store would gain by ingesting this pull.
        missing_from_phone: pairs in the store but not on the phone -- history
            the phone no longer holds (what must not silently disappear).
        status: ``"chat new on phone"``, ``"chat absent on phone"`` or
            ``"coverage differs"``.
    """

    jid: str
    name: str = ""
    new_on_phone: int = 0
    missing_from_phone: int = 0
    status: str = ""


@dataclass
class ForwardDiff:
    """Result of :func:`forward_diff`.

    Attributes:
        store_path: Canonical store compared against.
        phone_path: Phone pull compared.
        store_messages: Message rows in the store.
        phone_messages: Message rows in the phone pull.
        new_on_phone_total: Total pairs new on the phone.
        missing_from_phone_total: Total pairs missing from the phone.
        chats_new_on_phone: Chats that exist only on the phone.
        chats_absent_on_phone: Chats that exist only in the store.
        per_chat: Divergent chats, worst first.
    """

    store_path: str = ""
    phone_path: str = ""
    store_messages: int = 0
    phone_messages: int = 0
    new_on_phone_total: int = 0
    missing_from_phone_total: int = 0
    chats_new_on_phone: int = 0
    chats_absent_on_phone: int = 0
    per_chat: List[ChatDelta] = field(default_factory=list)


_KEY_VIEW_SQL = (
    "CREATE TEMP VIEW {view} AS "
    "SELECT j.raw_string AS jid, m.key_id AS key_id "
    "FROM {db}.message m "
    "JOIN {db}.chat c ON c._id = m.chat_row_id "
    "JOIN {db}.jid j ON j._id = c.jid_row_id "
    "WHERE j.raw_string IS NOT NULL"
)

_NAME_VIEW_SQL = (
    "CREATE TEMP VIEW {view} AS "
    "SELECT j.raw_string AS jid, c.subject AS subject, c._id AS cid "
    "FROM {db}.chat c "
    "JOIN {db}.jid j ON j._id = c.jid_row_id "
    "WHERE j.raw_string IS NOT NULL"
)


def _open_pair(store_path: str, phone_path: str) -> sqlite3.Connection:
    """Attach ``store_path`` and ``phone_path`` read-only to a scratch conn.

    Both databases are attached with ``mode=ro`` to a private in-memory
    connection, so a diff can never mutate either side.
    """
    conn = sqlite3.connect(":memory:", uri=True)
    conn.execute("ATTACH DATABASE ? AS st", (_ro_uri(store_path),))
    conn.execute("ATTACH DATABASE ? AS ph", (_ro_uri(phone_path),))
    for alias, key_view, name_view in (
        ("st", "k_st", "n_st"),
        ("ph", "k_ph", "n_ph"),
    ):
        conn.execute(_KEY_VIEW_SQL.format(view=key_view, db=alias))
        conn.execute(_NAME_VIEW_SQL.format(view=name_view, db=alias))
    return conn


def _names_map(conn: sqlite3.Connection, view: str) -> Dict[str, str]:
    """Return ``{jid: subject}`` from a name view (first non-empty wins)."""
    names: Dict[str, str] = {}
    for jid, subject, _cid in conn.execute(
        "SELECT jid, subject, cid FROM %s ORDER BY cid" % view
    ):
        if jid and subject:
            names.setdefault(jid, subject)
    return names


def forward_diff(store_path: str, phone_path: str) -> ForwardDiff:
    """Report what a phone pull adds to, and is missing from, a store.

    This is the ongoing use case: run it against every future phone pull and
    nothing can silently disappear -- ``missing_from_phone`` is exactly the
    history the phone no longer holds, and ``new_on_phone`` is exactly what the
    store would gain by ingesting the pull.

    Identity is the ``(chat jid, key_id)`` pair and both directions are plain
    SQL ``EXCEPT`` set differences (so duplicate rows collapse and NULL
    ``key_id`` values compare equal), matching the reconciler's own dedup rule.
    Neither database is modified: both are attached read-only.

    Args:
        store_path: Canonical store (the archive of record, merged).
        phone_path: A phone pull -- today's or any future one.

    Returns:
        :class:`ForwardDiff` with both totals and the divergent chats,
        worst first.
    """
    conn = _open_pair(store_path, phone_path)
    try:
        store_messages = int(
            conn.execute("SELECT COUNT(*) FROM st.message").fetchone()[0] or 0
        )
        phone_messages = int(
            conn.execute("SELECT COUNT(*) FROM ph.message").fetchone()[0] or 0
        )
        new_counts: Dict[str, int] = {
            jid: int(n)
            for jid, n in conn.execute(
                "SELECT jid, COUNT(*) FROM "
                "(SELECT jid, key_id FROM k_ph EXCEPT SELECT jid, key_id FROM k_st) "
                "GROUP BY jid"
            )
        }
        missing_counts: Dict[str, int] = {
            jid: int(n)
            for jid, n in conn.execute(
                "SELECT jid, COUNT(*) FROM "
                "(SELECT jid, key_id FROM k_st EXCEPT SELECT jid, key_id FROM k_ph) "
                "GROUP BY jid"
            )
        }
        store_jids = {
            row[0] for row in conn.execute("SELECT DISTINCT jid FROM n_st")
        }
        phone_jids = {
            row[0] for row in conn.execute("SELECT DISTINCT jid FROM n_ph")
        }
        phone_names = _names_map(conn, "n_ph")
        store_names = _names_map(conn, "n_st")
    finally:
        conn.close()

    per_chat: List[ChatDelta] = []
    for jid in sorted(set(new_counts) | set(missing_counts)):
        new_n = new_counts.get(jid, 0)
        missing_n = missing_counts.get(jid, 0)
        if jid not in store_jids:
            status = "chat new on phone"
        elif jid not in phone_jids:
            status = "chat absent on phone"
        else:
            status = "coverage differs"
        per_chat.append(
            ChatDelta(
                jid=jid,
                name=phone_names.get(jid) or store_names.get(jid) or "",
                new_on_phone=new_n,
                missing_from_phone=missing_n,
                status=status,
            )
        )
    per_chat.sort(
        key=lambda d: (-(d.new_on_phone + d.missing_from_phone), d.jid)
    )
    return ForwardDiff(
        store_path=str(store_path),
        phone_path=str(phone_path),
        store_messages=store_messages,
        phone_messages=phone_messages,
        new_on_phone_total=sum(new_counts.values()),
        missing_from_phone_total=sum(missing_counts.values()),
        chats_new_on_phone=len(phone_jids - store_jids),
        chats_absent_on_phone=len(store_jids - phone_jids),
        per_chat=per_chat,
    )


# ---------------------------------------------------------------------------
# independent cross-check (a second, mechanically different instrument)
# ---------------------------------------------------------------------------


def sql_chat_divergence(
    store_path: str, phone_path: str, jid: str
) -> Tuple[int, int, int, int]:
    """Compute one chat's divergence with SQL only (no Python set logic).

    ``Reconciler.gap_report`` subtracts Python ``set`` objects; this does the
    same arithmetic with SQLite ``EXCEPT``. Two instruments that disagree mean
    one of them is wrong, which is the point.

    Args:
        store_path: Canonical store.
        phone_path: Phone pull.
        jid: Chat jid ``raw_string`` to measure.

    Returns:
        ``(store_keys, phone_keys, only_in_store, only_on_phone)`` -- distinct
        ``key_id`` counts for that chat and the two set differences.
    """
    conn = _open_pair(store_path, phone_path)
    try:
        store_keys = int(
            conn.execute(
                "SELECT COUNT(*) FROM "
                "(SELECT DISTINCT key_id FROM k_st WHERE jid = ?)",
                (jid,),
            ).fetchone()[0]
        )
        phone_keys = int(
            conn.execute(
                "SELECT COUNT(*) FROM "
                "(SELECT DISTINCT key_id FROM k_ph WHERE jid = ?)",
                (jid,),
            ).fetchone()[0]
        )
        only_store = int(
            conn.execute(
                "SELECT COUNT(*) FROM ("
                "SELECT key_id FROM k_st WHERE jid = ? "
                "EXCEPT SELECT key_id FROM k_ph WHERE jid = ?)",
                (jid, jid),
            ).fetchone()[0]
        )
        only_phone = int(
            conn.execute(
                "SELECT COUNT(*) FROM ("
                "SELECT key_id FROM k_ph WHERE jid = ? "
                "EXCEPT SELECT key_id FROM k_st WHERE jid = ?)",
                (jid, jid),
            ).fetchone()[0]
        )
    finally:
        conn.close()
    return store_keys, phone_keys, only_store, only_phone


def find_chats_by_subject(db_path: str, needle: str) -> List[Tuple[str, str, int]]:
    """Find chats whose subject contains ``needle`` (case-insensitive).

    Args:
        db_path: Any msgstore DB.
        needle: Substring to look for in ``chat.subject``.

    Returns:
        ``[(jid, subject, message_rows)]`` sorted by message count, worst last.
    """
    conn = _connect_ro(db_path)
    try:
        rows = conn.execute(
            "SELECT j.raw_string, c.subject, "
            "(SELECT COUNT(*) FROM message m WHERE m.chat_row_id = c._id) "
            "FROM chat c JOIN jid j ON j._id = c.jid_row_id "
            "WHERE j.raw_string IS NOT NULL "
            "AND LOWER(COALESCE(c.subject, '')) LIKE ?",
            ("%" + needle.lower() + "%",),
        ).fetchall()
    finally:
        conn.close()
    return sorted(
        ((str(j), str(s or ""), int(n or 0)) for j, s, n in rows),
        key=lambda t: t[2],
    )


# ---------------------------------------------------------------------------
# report writers
# ---------------------------------------------------------------------------


def _gap_dicts(gaps: Sequence[ChatGap]) -> List[dict]:
    """Serialize gaps, adding a stable redacted id next to the real jid."""
    out: List[dict] = []
    for gap in gaps:
        row = asdict(gap)
        row["jid_sha8"] = _sha8(gap.jid)
        out.append(row)
    return out


def write_gap_json(path: Path, meta: dict, gaps: Sequence[ChatGap]) -> None:
    """Write the machine-readable gap report."""
    payload = {
        "schema": "whatsapp-archive-viewer/gap-report/1",
        "meta": meta,
        "gaps": _gap_dicts(gaps),
    }
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)


def _md_table(rows: Sequence[Sequence[object]], header: Sequence[str]) -> List[str]:
    """Render a Markdown table."""
    lines = ["| " + " | ".join(header) + " |",
             "|" + "|".join(["---"] * len(header)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return lines


def write_gap_markdown(
    path: Path,
    meta: dict,
    gaps: Sequence[ChatGap],
    top: int = 40,
) -> None:
    """Write the human-readable gap summary.

    Args:
        path: Output ``.md`` path.
        meta: Run metadata (paths, totals, timings).
        gaps: Gaps from :meth:`Reconciler.gap_report`.
        top: How many chats to table (worst first).
    """
    only_phone = sum(g.only_on_phone for g in gaps)
    only_archive = sum(g.only_in_archive for g in gaps)
    by_cause: Dict[str, int] = {}
    for gap in gaps:
        by_cause[gap.cause] = by_cause.get(gap.cause, 0) + 1
    worst = sorted(
        gaps, key=lambda g: -(g.only_on_phone + g.only_in_archive)
    )[:top]

    lines: List[str] = [
        "# Phone-vs-archive gap report",
        "",
        "> Contains WhatsApp chat identifiers (jids), which embed phone "
        "numbers. Private artifact.",
        "",
        "Generated: %s" % meta.get("generated_utc", ""),
        "",
        "## Inputs",
        "",
    ]
    lines += _md_table(
        [
            ["archive of record", meta.get("archive", "")],
            ["phone pull", meta.get("phone", "")],
            ["working store", meta.get("store", "")],
            [
                "reconciler engine sha256",
                (meta.get("engine") or {}).get("sha256", ""),
            ],
        ],
        ["role", "path"],
    )
    if meta.get("engine_changed_mid_run") or (meta.get("engine") or {}).get(
        "changed_on_disk_since_import"
    ):
        lines += [
            "",
            "**WARNING: `Utility/reconciler.py` changed while this run was in "
            "progress. The hash above is the build that actually produced "
            "these numbers, but the file on disk has since moved on -- re-run "
            "the whole proof before relying on them.**",
        ]
    lines += [
        "",
        "## Totals",
        "",
    ]
    lines += _md_table(
        [
            ["messages in working store", meta.get("store_messages", "")],
            ["chats in working store", meta.get("store_chats", "")],
            ["chats with a divergence", len(gaps)],
            ["messages only on the phone", only_phone],
            ["messages only in the archive", only_archive],
        ],
        ["metric", "value"],
    )
    lines += ["", "### Divergence causes", ""]
    lines += _md_table(
        sorted(by_cause.items(), key=lambda kv: -kv[1]), ["cause", "chats"]
    )
    lines += [
        "",
        "## How to read this",
        "",
        "* `only on phone` -- messages the phone holds that the archive does "
        "not. After a successful ingest this must be 0: anything else means "
        "the merge lost data.",
        "* `only in archive` -- history the phone no longer holds. This is the "
        "number that matters: it is what would be lost if the phone were ever "
        "treated as the source of truth.",
        "",
        "## Worst %d chats by divergence" % len(worst),
        "",
    ]
    lines += _md_table(
        [
            [
                g.jid,
                (g.name or "").replace("|", "/"),
                g.only_on_phone,
                g.only_in_archive,
                g.cause,
            ]
            for g in worst
        ],
        ["jid", "subject", "only on phone", "only in archive", "cause"],
    )
    lines.append("")
    with path.open("w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def write_forward_markdown(
    path: Path, diff: ForwardDiff, label: str, top: int = 40
) -> None:
    """Write a human-readable forward-diff summary."""
    worst = diff.per_chat[:top]
    lines = [
        "# Forward diff -- %s" % label,
        "",
        "> Contains WhatsApp chat identifiers (jids). Private artifact.",
        "",
        "Run this against every future phone pull: `missing from phone` is "
        "exactly the history that would disappear if the phone were trusted "
        "as the source of truth.",
        "",
    ]
    lines += _md_table(
        [
            ["store", diff.store_path],
            ["phone pull", diff.phone_path],
            ["store message rows", diff.store_messages],
            ["phone message rows", diff.phone_messages],
            ["new on phone (total)", diff.new_on_phone_total],
            ["missing from phone (total)", diff.missing_from_phone_total],
            ["chats new on phone", diff.chats_new_on_phone],
            ["chats absent on phone", diff.chats_absent_on_phone],
            ["divergent chats", len(diff.per_chat)],
        ],
        ["metric", "value"],
    )
    lines += ["", "## Worst %d chats" % len(worst), ""]
    lines += _md_table(
        [
            [
                d.jid,
                (d.name or "").replace("|", "/"),
                d.new_on_phone,
                d.missing_from_phone,
                d.status,
            ]
            for d in worst
        ],
        ["jid", "subject", "new on phone", "missing from phone", "status"],
    )
    lines.append("")
    with path.open("w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


# ---------------------------------------------------------------------------
# synthetic future pull (delta stage)
# ---------------------------------------------------------------------------

_SYNTH_DDL = (
    "CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, "
    "agent INTEGER, type INTEGER, raw_string TEXT, device INTEGER)",
    "CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, "
    "subject TEXT, created_timestamp INTEGER, sort_timestamp INTEGER, "
    "hidden INTEGER)",
    "CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, "
    "from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER, status INTEGER, "
    "timestamp INTEGER, received_timestamp INTEGER, message_type INTEGER, "
    "text_data TEXT, sort_id INTEGER)",
    "CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, "
    "chat_row_id INTEGER, file_path TEXT, file_size INTEGER, mime_type TEXT)",
)

#: Synthetic jid for the brand-new chat. Not a real number: the 999 prefix is
#: not an assignable country code.
_SYNTH_NEW_JID = "999000000001@s.whatsapp.net"
_SYNTH_KEY_PREFIX = "E2EVERIFYSYNTHETICKEY"


def _real_keys_for_dedup(
    store_path: str, jid: str, limit: int
) -> List[str]:
    """Read real ``key_id`` values from the store for a dedup check.

    These are read at runtime and written only into the synthetic DB under
    ``--out-dir``; they are never printed or committed.

    Args:
        store_path: Canonical store.
        jid: Chat whose keys to borrow.
        limit: How many keys to take.

    Returns:
        Up to ``limit`` real ``key_id`` strings.
    """
    conn = _connect_ro(store_path)
    try:
        rows = conn.execute(
            "SELECT DISTINCT m.key_id FROM message m "
            "JOIN chat c ON c._id = m.chat_row_id "
            "JOIN jid j ON j._id = c.jid_row_id "
            "WHERE j.raw_string = ? AND m.key_id IS NOT NULL "
            "ORDER BY m.key_id LIMIT ?",
            (jid, int(limit)),
        ).fetchall()
    finally:
        conn.close()
    return [str(r[0]) for r in rows]


def build_synthetic_future_pull(
    path: Path, existing_jid: str, real_keys: Sequence[str]
) -> dict:
    """Create a small synthetic "future phone pull" with a known delta.

    The file is a minimal msgstore (the reconciler copies only the columns a
    source and the target share, so a subset schema is enough) containing:

    * a brand-new chat on a synthetic jid with
      :data:`_DELTA_NEW_IN_NEW_CHAT` new messages,
    * :data:`_DELTA_NEW_IN_EXISTING_CHAT` new messages in a chat that already
      exists in the store,
    * ``len(real_keys)`` messages reusing real ``key_id`` values from that same
      chat, which must be skipped as duplicates,
    * :data:`_DELTA_ORPHANS` message whose ``chat_row_id`` points nowhere,
      which must be excluded as an orphan.

    Args:
        path: Output DB path (overwritten).
        existing_jid: A jid already present in the store.
        real_keys: Real key ids from ``existing_jid`` for the dedup rows.

    Returns:
        The exact counters the ingest of this file must produce.
    """
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    try:
        for ddl in _SYNTH_DDL:
            conn.execute(ddl)
        conn.execute(
            "INSERT INTO jid (_id, user, server, type, raw_string) "
            "VALUES (1, ?, ?, 0, ?)",
            (
                _SYNTH_NEW_JID.split("@")[0],
                _SYNTH_NEW_JID.split("@")[1],
                _SYNTH_NEW_JID,
            ),
        )
        conn.execute(
            "INSERT INTO jid (_id, user, server, type, raw_string) "
            "VALUES (2, ?, ?, 1, ?)",
            (
                existing_jid.split("@")[0],
                existing_jid.rsplit("@", 1)[-1],
                existing_jid,
            ),
        )
        conn.execute(
            "INSERT INTO chat (_id, jid_row_id, subject, hidden) "
            "VALUES (1, 1, 'E2E synthetic future chat', 0)"
        )
        conn.execute(
            "INSERT INTO chat (_id, jid_row_id, subject, hidden) "
            "VALUES (2, 2, NULL, 0)"
        )

        now = int(time.time() * 1000)
        row_id = 1
        seq = 1
        for _ in range(_DELTA_NEW_IN_NEW_CHAT):
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "status, timestamp, message_type, text_data, sort_id) "
                "VALUES (?, 1, 0, ?, 0, ?, 0, ?, ?)",
                (
                    row_id,
                    "%s%04d" % (_SYNTH_KEY_PREFIX, seq),
                    now + seq,
                    "synthetic e2e message %d" % seq,
                    row_id,
                ),
            )
            row_id += 1
            seq += 1
        for _ in range(_DELTA_NEW_IN_EXISTING_CHAT):
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "status, timestamp, message_type, text_data, sort_id) "
                "VALUES (?, 2, 0, ?, 0, ?, 0, ?, ?)",
                (
                    row_id,
                    "%s%04d" % (_SYNTH_KEY_PREFIX, seq),
                    now + seq,
                    "synthetic e2e message %d" % seq,
                    row_id,
                ),
            )
            row_id += 1
            seq += 1
        for key in real_keys:
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "status, timestamp, message_type, text_data, sort_id) "
                "VALUES (?, 2, 0, ?, 0, ?, 0, NULL, ?)",
                (row_id, key, now, row_id),
            )
            row_id += 1
        for _ in range(_DELTA_ORPHANS):
            conn.execute(
                "INSERT INTO message (_id, chat_row_id, from_me, key_id, "
                "status, timestamp, message_type, text_data, sort_id) "
                "VALUES (?, 99999, 0, ?, 0, ?, 0, 'synthetic orphan', ?)",
                (row_id, "%sORPHAN" % _SYNTH_KEY_PREFIX, now, row_id),
            )
            row_id += 1
        conn.commit()
    finally:
        conn.close()
    return {
        "expected_inserted": _DELTA_NEW_IN_NEW_CHAT + _DELTA_NEW_IN_EXISTING_CHAT,
        "expected_duplicates_skipped": len(real_keys),
        "expected_orphans_excluded": _DELTA_ORPHANS,
        "expected_chats_created": 1,
        "expected_new_on_phone": _DELTA_NEW_IN_NEW_CHAT
        + _DELTA_NEW_IN_EXISTING_CHAT,
        "expected_chats_new_on_phone": 1,
    }


# ---------------------------------------------------------------------------
# stages
# ---------------------------------------------------------------------------


class StageFailure(Exception):
    """A proof step produced a number that contradicts the claim."""


def stage_copy(args, state: dict) -> dict:
    """Stage 1: make a fresh working store from the archive of record."""
    archive = Path(args.archive)
    if not archive.exists():
        raise StageFailure("archive not found: %s" % args.archive)
    store = Path(args.out_dir) / args.store_name
    if store.exists() and args.reuse_store:
        _log("reusing existing working store %s (%s)"
             % (store, _mb(store.stat().st_size)))
    else:
        if store.exists():
            _log("removing stale working store %s" % store)
            store.unlink()
        _log("copying archive -> working store (%s)"
             % _mb(archive.stat().st_size))
        started = time.time()
        shutil.copy2(str(archive), str(store))
        _log("copy done in %.1fs -> %s (%s)"
             % (time.time() - started, store, _mb(store.stat().st_size)))
    engine = engine_fingerprint()
    _log("reconciler engine: %s bytes, sha256 %s"
         % (engine["bytes"], engine["sha256"]))
    out = {
        "archive": str(archive),
        "phone": str(args.phone),
        "store": str(store),
        "archive_bytes": archive.stat().st_size,
        "store_bytes": store.stat().st_size,
        "engine": engine,
    }
    if args.hash_sources:
        _log("hashing sources (sha256) ...")
        started = time.time()
        out["archive_sha256"] = _sha256_file(archive)
        out["phone_sha256"] = _sha256_file(Path(args.phone))
        _log("hashing done in %.1fs" % (time.time() - started))
        _log("archive sha256 = %s" % out["archive_sha256"])
        _log("phone   sha256 = %s" % out["phone_sha256"])
    msgs, chats, jids = _store_totals(str(store))
    out.update(
        store_messages_before_ingest=msgs,
        store_chats_before_ingest=chats,
        store_jids_before_ingest=jids,
    )
    _log("working store before ingest: messages=%d chats=%d jids=%d"
         % (msgs, chats, jids))
    return out


def stage_ingest(args, state: dict) -> dict:
    """Stage 2: ingest the phone pull and print the four ingest counters."""
    store = _require_store(args, state)
    phone = Path(args.phone)
    if not phone.exists():
        raise StageFailure("phone pull not found: %s" % args.phone)
    _log("ingesting phone pull %s (%s) ..." % (phone, _mb(phone.stat().st_size)))
    started = time.time()
    reconciler = Reconciler(store)
    try:
        report = reconciler.ingest(str(phone), source_label="live phone pull")
    finally:
        reconciler.close()
    elapsed = time.time() - started
    _log("ingest finished in %.1fs" % elapsed)
    _log("  inserted           = %d" % report.inserted)
    _log("  duplicates_skipped = %d" % report.duplicates_skipped)
    _log("  orphans_excluded   = %d" % report.orphans_excluded)
    _log("  chats_created      = %d" % report.chats_created)
    _log("  media_copied       = %d" % report.media_copied)
    msgs, chats, jids = _store_totals(store)
    _log("working store after ingest: messages=%d chats=%d jids=%d"
         % (msgs, chats, jids))
    accounted = (
        report.inserted + report.duplicates_skipped + report.orphans_excluded
    )
    phone_conn = _connect_ro(str(phone))
    try:
        phone_rows = int(
            phone_conn.execute("SELECT COUNT(*) FROM message").fetchone()[0]
        )
    finally:
        phone_conn.close()
    if accounted != phone_rows:
        raise StageFailure(
            "ingest counters do not account for every phone row: "
            "%d + %d + %d = %d but the phone has %d message rows"
            % (
                report.inserted,
                report.duplicates_skipped,
                report.orphans_excluded,
                accounted,
                phone_rows,
            )
        )
    _log("counter conservation OK: %d + %d + %d = %d = phone message rows"
         % (report.inserted, report.duplicates_skipped,
            report.orphans_excluded, phone_rows))
    return {
        "ingest": {
            "inserted": report.inserted,
            "duplicates_skipped": report.duplicates_skipped,
            "orphans_excluded": report.orphans_excluded,
            "chats_created": report.chats_created,
            "media_copied": report.media_copied,
            "seconds": round(elapsed, 1),
            "phone_message_rows": phone_rows,
        },
        "store_messages": msgs,
        "store_chats": chats,
        "store_jids": jids,
    }


def stage_verify(args, state: dict) -> dict:
    """Stage 3: ``verify_zero_loss`` against both sources; must be True."""
    store = _require_store(args, state)
    sources = [str(Path(args.archive)), str(Path(args.phone))]
    _log("verify_zero_loss against %d sources ..." % len(sources))
    started = time.time()
    reconciler = Reconciler(store)
    try:
        ok = reconciler.verify_zero_loss(sources)
    finally:
        reconciler.close()
    elapsed = time.time() - started
    _log("verify_zero_loss = %s (%.1fs)" % (ok, elapsed))
    if not ok:
        raise StageFailure(
            "ZERO-LOSS PROOF FAILED: at least one (jid, key_id) pair from a "
            "source is absent from the working store"
        )
    return {"verify_zero_loss": True, "verify_seconds": round(elapsed, 1)}


def stage_gaps(args, state: dict) -> dict:
    """Stage 4: ``gap_report`` -> ``gap-report.json`` + ``gap-report.md``."""
    store = _require_store(args, state)
    out_dir = Path(args.out_dir)
    _log("gap_report(phone) ...")
    started = time.time()
    reconciler = Reconciler(store)
    try:
        gaps = reconciler.gap_report(str(Path(args.phone)))
    finally:
        reconciler.close()
    elapsed = time.time() - started
    msgs, chats, _jids = _store_totals(store)
    only_phone = sum(g.only_on_phone for g in gaps)
    only_archive = sum(g.only_in_archive for g in gaps)
    _log("gap_report finished in %.1fs" % elapsed)
    _log("  chats with a divergence      = %d" % len(gaps))
    _log("  messages only on the phone   = %d" % only_phone)
    _log("  messages only in the archive = %d" % only_archive)
    meta = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "archive": state.get("archive", str(args.archive)),
        "phone": state.get("phone", str(args.phone)),
        "store": store,
        "store_messages": msgs,
        "store_chats": chats,
        "chats_with_gaps": len(gaps),
        "messages_only_on_phone": only_phone,
        "messages_only_in_archive": only_archive,
        "gap_report_seconds": round(elapsed, 1),
        "engine": engine_fingerprint(),
        "engine_changed_mid_run": bool(state.get("engine_changed_mid_run")),
    }
    json_path = out_dir / "gap-report.json"
    md_path = out_dir / "gap-report.md"
    write_gap_json(json_path, meta, gaps)
    write_gap_markdown(md_path, meta, gaps)
    _log("wrote %s (%d bytes)" % (json_path, json_path.stat().st_size))
    _log("wrote %s (%d bytes)" % (md_path, md_path.stat().st_size))
    if only_phone:
        raise StageFailure(
            "after a successful ingest no message may be only on the phone, "
            "but %d are -- the merge lost data" % only_phone
        )
    _log("top divergent chats (jid redacted unless --show-jids):")
    for gap in sorted(
        gaps, key=lambda g: -(g.only_on_phone + g.only_in_archive)
    )[: args.top]:
        _log("  %-28s only_phone=%-6d only_archive=%-6d %s"
             % (_redact(gap.jid, args.show_jids), gap.only_on_phone,
                gap.only_in_archive, gap.cause))
    return {
        "gaps": {
            "chats_with_gaps": len(gaps),
            "messages_only_on_phone": only_phone,
            "messages_only_in_archive": only_archive,
            "seconds": round(elapsed, 1),
            "json": str(json_path),
            "markdown": str(md_path),
        }
    }


def stage_truth(args, state: dict) -> dict:
    """Stage 5: ground-truth check on the known-short chat.

    The archive is known to hold messages the phone lacks for this chat. The
    engine's own numbers are compared against an independent SQL ``EXCEPT``.
    Zero divergence, or a disagreement between the two instruments, fails.
    """
    store = _require_store(args, state)
    needle = args.ground_truth_chat
    matches = find_chats_by_subject(store, needle)
    if not matches:
        raise StageFailure(
            "ground-truth chat not found: no chat subject contains %r" % needle
        )
    _log("ground-truth candidates for %r: %d" % (needle, len(matches)))

    json_path = Path(args.out_dir) / "gap-report.json"
    engine_gaps: Dict[str, dict] = {}
    if json_path.exists():
        try:
            with json_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            for row in payload.get("gaps", []):
                engine_gaps[str(row.get("jid"))] = row
        except (OSError, ValueError) as exc:
            _log("warning: could not read %s (%s)" % (json_path, exc))

    results: List[dict] = []
    for jid, subject, rows in matches:
        store_keys, phone_keys, only_store, only_phone = sql_chat_divergence(
            store, str(Path(args.phone)), jid
        )
        engine = engine_gaps.get(jid)
        entry = {
            "jid": jid,
            "jid_sha8": _sha8(jid),
            "subject_length": len(subject),
            "store_message_rows": rows,
            "sql_store_keys": store_keys,
            "sql_phone_keys": phone_keys,
            "sql_only_in_archive": only_store,
            "sql_only_on_phone": only_phone,
            "engine_only_in_archive": (
                None if engine is None else int(engine.get("only_in_archive", 0))
            ),
            "engine_only_on_phone": (
                None if engine is None else int(engine.get("only_on_phone", 0))
            ),
            "engine_reported": engine is not None,
        }
        results.append(entry)
        _log("  chat %-28s rows=%-6d store_keys=%-6d phone_keys=%-6d "
             "SQL only_in_archive=%-6d only_on_phone=%d"
             % (_redact(jid, args.show_jids), rows, store_keys, phone_keys,
                only_store, only_phone))
        if engine is None:
            _log("    engine gap_report: NOT REPORTED for this chat")
        else:
            _log("    engine gap_report: only_in_archive=%d only_on_phone=%d"
                 % (entry["engine_only_in_archive"],
                    entry["engine_only_on_phone"]))

    primary = max(results, key=lambda r: r["sql_only_in_archive"])
    failures: List[str] = []
    if primary["sql_only_in_archive"] == 0:
        failures.append(
            "GROUND TRUTH BROKEN: the independent SQL EXCEPT finds zero "
            "archive-only messages for every %r chat, but the archive is "
            "known to hold history the phone lacks. Either the inputs are "
            "wrong or the divergence measurement is broken." % needle
        )
    for entry in results:
        if entry["sql_only_in_archive"] <= 0:
            continue
        if not entry["engine_reported"]:
            failures.append(
                "GAP DETECTOR BROKEN: SQL finds %d archive-only messages for "
                "chat %s but Reconciler.gap_report did not report that chat "
                "at all." % (entry["sql_only_in_archive"], entry["jid_sha8"])
            )
            continue
        if entry["engine_only_in_archive"] != entry["sql_only_in_archive"]:
            failures.append(
                "INSTRUMENTS DISAGREE for chat %s: gap_report says "
                "only_in_archive=%d, independent SQL EXCEPT says %d."
                % (
                    entry["jid_sha8"],
                    entry["engine_only_in_archive"],
                    entry["sql_only_in_archive"],
                )
            )
        if entry["engine_only_on_phone"] != entry["sql_only_on_phone"]:
            failures.append(
                "INSTRUMENTS DISAGREE for chat %s: gap_report says "
                "only_on_phone=%d, independent SQL EXCEPT says %d."
                % (
                    entry["jid_sha8"],
                    entry["engine_only_on_phone"],
                    entry["sql_only_on_phone"],
                )
            )

    export = _ground_truth_export_rows(args.ground_truth_export)
    if export is not None:
        _log("ground-truth export: %d data rows in %s"
             % (export["rows"], export["file"]))
        _log("  export date range: %s .. %s"
             % (export["first"], export["last"]))

    out = {
        "ground_truth": {
            "needle": needle,
            "chats": results,
            "primary_jid_sha8": primary["jid_sha8"],
            "primary_only_in_archive": primary["sql_only_in_archive"],
            "primary_only_on_phone": primary["sql_only_on_phone"],
            "export": export,
            "failures": failures,
        }
    }
    if failures:
        for message in failures:
            _log("FAIL: %s" % message)
        raise StageFailure("; ".join(failures))
    _log("GROUND TRUTH CONFIRMED: chat %s is short %d messages on the phone "
         "relative to the archive, and both instruments agree."
         % (primary["jid_sha8"], primary["sql_only_in_archive"]))
    return out


def _ground_truth_export_rows(export_dir: Optional[str]) -> Optional[dict]:
    """Summarize the ground-truth CSV export, if one was supplied.

    Only counts and the date range are read: message bodies are never loaded
    into the report.

    Args:
        export_dir: Directory holding the gap export, or ``None``.

    Returns:
        ``{"file", "rows", "first", "last"}`` or ``None`` when unavailable.
    """
    if not export_dir:
        return None
    directory = Path(export_dir)
    if not directory.exists():
        return None
    candidates = sorted(directory.glob("*.csv"))
    if not candidates:
        return None
    path = candidates[0]
    stamps: List[str] = []
    rows = 0
    with path.open("r", encoding="utf-8", newline="") as handle:
        for record in csv.DictReader(handle):
            rows += 1
            stamp = record.get("datetime_utc")
            if stamp:
                stamps.append(stamp)
    stamps.sort()
    return {
        "file": str(path),
        "rows": rows,
        "first": stamps[0] if stamps else "",
        "last": stamps[-1] if stamps else "",
    }


def stage_forward(args, state: dict) -> dict:
    """Stage 6: the ongoing forward diff against the real phone pull."""
    store = _require_store(args, state)
    phone = str(Path(args.phone))
    _log("forward_diff(store, phone) ...")
    started = time.time()
    diff = forward_diff(store, phone)
    elapsed = time.time() - started
    _log("forward_diff finished in %.1fs" % elapsed)
    _log("  store message rows        = %d" % diff.store_messages)
    _log("  phone message rows        = %d" % diff.phone_messages)
    _log("  new on phone (total)      = %d" % diff.new_on_phone_total)
    _log("  missing from phone (total)= %d" % diff.missing_from_phone_total)
    _log("  chats new on phone        = %d" % diff.chats_new_on_phone)
    _log("  chats absent on phone     = %d" % diff.chats_absent_on_phone)
    _log("  divergent chats           = %d" % len(diff.per_chat))
    for delta in diff.per_chat[: args.top]:
        _log("  %-28s new=%-6d missing=%-6d %s"
             % (_redact(delta.jid, args.show_jids), delta.new_on_phone,
                delta.missing_from_phone, delta.status))
    md_path = Path(args.out_dir) / "forward-diff.md"
    json_path = Path(args.out_dir) / "forward-diff.json"
    write_forward_markdown(md_path, diff, "live phone pull vs working store")
    _write_forward_json(json_path, diff)
    _log("wrote %s / %s" % (json_path, md_path))
    if diff.new_on_phone_total:
        raise StageFailure(
            "the phone still holds %d message(s) the store does not after a "
            "successful ingest -- the merge is incomplete"
            % diff.new_on_phone_total
        )
    return {
        "forward_diff": {
            "new_on_phone_total": diff.new_on_phone_total,
            "missing_from_phone_total": diff.missing_from_phone_total,
            "chats_new_on_phone": diff.chats_new_on_phone,
            "chats_absent_on_phone": diff.chats_absent_on_phone,
            "divergent_chats": len(diff.per_chat),
            "seconds": round(elapsed, 1),
            "json": str(json_path),
            "markdown": str(md_path),
        }
    }


def _write_forward_json(path: Path, diff: ForwardDiff) -> None:
    """Serialize a :class:`ForwardDiff` to JSON (with redacted ids too)."""
    payload = asdict(diff)
    for row in payload["per_chat"]:
        row["jid_sha8"] = _sha8(row["jid"])
    payload["schema"] = "whatsapp-archive-viewer/forward-diff/1"
    payload["generated_utc"] = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
    )
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)


def stage_delta(args, state: dict) -> dict:
    """Stage 7: prove ingest + forward diff in the *other* state too.

    Builds a small synthetic future pull with an exactly known delta, asserts
    the forward diff sees it, ingests it and asserts every ingest counter, then
    asserts the second ingest is a no-op (idempotence).
    """
    store = _require_store(args, state)
    out_dir = Path(args.out_dir)
    needle = args.ground_truth_chat
    matches = find_chats_by_subject(store, needle)
    if not matches:
        raise StageFailure("cannot build a delta: no chat matches %r" % needle)
    existing_jid = matches[-1][0]
    real_keys = _real_keys_for_dedup(store, existing_jid, _DELTA_DUPLICATES)
    if len(real_keys) < _DELTA_DUPLICATES:
        raise StageFailure(
            "cannot build a delta: chat %s has only %d usable key_ids"
            % (_sha8(existing_jid), len(real_keys))
        )
    synth = out_dir / args.synthetic_name
    expected = build_synthetic_future_pull(synth, existing_jid, real_keys)
    _log("built synthetic future pull %s (%d bytes); expected %s"
         % (synth, synth.stat().st_size, expected))

    _log("forward_diff(store, synthetic future pull) ...")
    diff = forward_diff(store, str(synth))
    _log("  new on phone (total)   = %d (expected %d)"
         % (diff.new_on_phone_total, expected["expected_new_on_phone"]))
    _log("  chats new on phone     = %d (expected %d)"
         % (diff.chats_new_on_phone, expected["expected_chats_new_on_phone"]))
    failures: List[str] = []
    if diff.new_on_phone_total != expected["expected_new_on_phone"]:
        failures.append(
            "forward diff missed new phone content: new_on_phone=%d, "
            "expected %d" % (diff.new_on_phone_total,
                             expected["expected_new_on_phone"])
        )
    if diff.chats_new_on_phone != expected["expected_chats_new_on_phone"]:
        failures.append(
            "forward diff missed the new chat: chats_new_on_phone=%d, "
            "expected %d" % (diff.chats_new_on_phone,
                             expected["expected_chats_new_on_phone"])
        )

    _log("ingesting the synthetic future pull ...")
    reconciler = Reconciler(store)
    try:
        first = reconciler.ingest(str(synth), source_label="synthetic future")
        second = reconciler.ingest(str(synth), source_label="synthetic rerun")
    finally:
        reconciler.close()
    _log("  first  ingest: inserted=%d duplicates=%d orphans=%d chats=%d"
         % (first.inserted, first.duplicates_skipped,
            first.orphans_excluded, first.chats_created))
    _log("  second ingest: inserted=%d duplicates=%d orphans=%d chats=%d"
         % (second.inserted, second.duplicates_skipped,
            second.orphans_excluded, second.chats_created))
    checks = (
        ("inserted", first.inserted, expected["expected_inserted"]),
        ("duplicates_skipped", first.duplicates_skipped,
         expected["expected_duplicates_skipped"]),
        ("orphans_excluded", first.orphans_excluded,
         expected["expected_orphans_excluded"]),
        ("chats_created", first.chats_created,
         expected["expected_chats_created"]),
    )
    for name, got, want in checks:
        if got != want:
            failures.append(
                "ingest counter %s = %d, expected %d" % (name, got, want)
            )
    if second.inserted != 0:
        failures.append(
            "re-ingesting the same pull inserted %d more message(s): the "
            "merge is not idempotent" % second.inserted
        )
    if second.chats_created != 0:
        failures.append(
            "re-ingesting the same pull created %d more chat(s): the merge is "
            "not idempotent" % second.chats_created
        )

    after = forward_diff(store, str(synth))
    _log("  forward diff after ingest: new_on_phone=%d (expected 0)"
         % after.new_on_phone_total)
    if after.new_on_phone_total != 0:
        failures.append(
            "after ingesting the synthetic pull the forward diff still reports "
            "%d new message(s) on the phone" % after.new_on_phone_total
        )
    ok = Reconciler(store)
    try:
        zero_loss = ok.verify_zero_loss([str(synth)])
    finally:
        ok.close()
    _log("  verify_zero_loss(synthetic) = %s" % zero_loss)
    if not zero_loss:
        failures.append(
            "verify_zero_loss failed for the synthetic pull after ingesting it"
        )

    out = {
        "delta": {
            "synthetic_path": str(synth),
            "expected": expected,
            "forward_diff_before": {
                "new_on_phone_total": diff.new_on_phone_total,
                "chats_new_on_phone": diff.chats_new_on_phone,
            },
            "first_ingest": {
                "inserted": first.inserted,
                "duplicates_skipped": first.duplicates_skipped,
                "orphans_excluded": first.orphans_excluded,
                "chats_created": first.chats_created,
            },
            "second_ingest": {
                "inserted": second.inserted,
                "duplicates_skipped": second.duplicates_skipped,
                "orphans_excluded": second.orphans_excluded,
                "chats_created": second.chats_created,
            },
            "forward_diff_after_new_on_phone": after.new_on_phone_total,
            "verify_zero_loss": zero_loss,
            "failures": failures,
        }
    }
    if failures:
        for message in failures:
            _log("FAIL: %s" % message)
        raise StageFailure("; ".join(failures))
    _log("DELTA PROOF OK: the engine inserted exactly the %d new message(s), "
         "skipped the %d known duplicate(s), excluded the %d orphan(s), "
         "created the 1 new chat, and the re-run was a no-op."
         % (expected["expected_inserted"],
            expected["expected_duplicates_skipped"],
            expected["expected_orphans_excluded"]))
    return out


def _require_store(args, state: dict) -> str:
    """Return the working store path, failing clearly when it is missing."""
    store = state.get("store") or str(Path(args.out_dir) / args.store_name)
    if not Path(store).exists():
        raise StageFailure(
            "working store %s does not exist -- run the 'copy' stage first"
            % store
        )
    return store


_STAGE_FUNCS = {
    "copy": stage_copy,
    "ingest": stage_ingest,
    "verify": stage_verify,
    "gaps": stage_gaps,
    "truth": stage_truth,
    "forward": stage_forward,
    "delta": stage_delta,
}


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_e2e(args) -> int:
    """Run the selected stages in canonical order."""
    out_dir = Path(args.out_dir)
    try:
        _assert_output_scope(
            out_dir,
            [args.archive, args.phone, args.ground_truth_export],
        )
    except ScopeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return _EXIT_USAGE
    out_dir.mkdir(parents=True, exist_ok=True)

    requested = [s.strip() for s in args.stages.split(",") if s.strip()]
    unknown = [s for s in requested if s not in _STAGE_FUNCS]
    if unknown:
        print("error: unknown stage(s): %s (known: %s)"
              % (", ".join(unknown), ", ".join(STAGES)), file=sys.stderr)
        return _EXIT_USAGE
    ordered = [s for s in STAGES if s in requested]

    state = _load_state(out_dir)
    # A proof is only one proof if every stage ran against one engine. When
    # stages are continued in a later process, catch an engine that changed
    # underneath us and stamp the artifacts so nobody reads them as clean.
    current_engine = engine_fingerprint()
    previous = (state.get("engine") or {}).get("sha256")
    if previous and "copy" not in requested and previous != current_engine["sha256"]:
        _log("WARNING: Utility/reconciler.py changed since the earlier stages "
             "of this run (%s -> %s); the stages no longer share one engine."
             % (previous[:16], current_engine["sha256"][:16]))
        state["engine_changed_mid_run"] = {
            "earlier_sha256": previous,
            "current_sha256": current_engine["sha256"],
            "noticed_before_stages": requested,
        }
    state["engine_current"] = current_engine
    state.setdefault("runs", [])
    state["runs"].append(
        {
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "stages": ordered,
        }
    )
    _log("out dir : %s" % out_dir.resolve())
    _log("archive : %s" % args.archive)
    _log("phone   : %s" % args.phone)
    _log("stages  : %s" % ", ".join(ordered))

    for stage in ordered:
        _log("=== stage %s ===" % stage)
        started = time.time()
        try:
            result = _STAGE_FUNCS[stage](args, state)
        except StageFailure as exc:
            _log("STAGE %s FAILED: %s" % (stage, exc))
            state.setdefault("failed", {})[stage] = str(exc)
            _save_state(out_dir, state)
            return _EXIT_PROOF_FAILED
        except (OSError, sqlite3.Error) as exc:
            _log("STAGE %s ERRORED: %s: %s"
                 % (stage, type(exc).__name__, exc))
            state.setdefault("errored", {})[stage] = "%s: %s" % (
                type(exc).__name__,
                exc,
            )
            _save_state(out_dir, state)
            return _EXIT_PROOF_FAILED
        state.update(result)
        state.setdefault("stage_seconds", {})[stage] = round(
            time.time() - started, 1
        )
        state.setdefault("completed", [])
        if stage not in state["completed"]:
            state["completed"].append(stage)
        _save_state(out_dir, state)
        _log("=== stage %s ok (%.1fs) ==="
             % (stage, state["stage_seconds"][stage]))

    # stage_copy's engine record is a snapshot from the start of the run; take
    # another at the end so the state file itself says whether the engine was
    # edited while the proof was running.
    final_engine = engine_fingerprint()
    state["engine_final_check"] = final_engine
    if final_engine["changed_on_disk_since_import"]:
        _log("NOTE: Utility/reconciler.py was edited on disk while this run "
             "was in progress. These numbers came from the build loaded at "
             "import (%s); the file on disk is now %s."
             % (final_engine["sha256"][:16],
                final_engine["on_disk_sha256_now"][:16]))
    _save_state(out_dir, state)
    _log("ALL REQUESTED STAGES PASSED: %s" % ", ".join(ordered))
    _log("state: %s" % _state_path(out_dir))
    return _EXIT_OK


def cmd_forward_diff(args) -> int:
    """Run a standalone forward diff of a store against a phone pull."""
    for path in (args.store, args.phone):
        if not Path(path).exists():
            print("error: not found: %s" % path, file=sys.stderr)
            return _EXIT_USAGE
    diff = forward_diff(args.store, args.phone)
    print("store              : %s" % diff.store_path)
    print("phone pull         : %s" % diff.phone_path)
    print("store messages     : %d" % diff.store_messages)
    print("phone messages     : %d" % diff.phone_messages)
    print("new on phone       : %d" % diff.new_on_phone_total)
    print("missing from phone : %d" % diff.missing_from_phone_total)
    print("chats new on phone : %d" % diff.chats_new_on_phone)
    print("chats absent on ph.: %d" % diff.chats_absent_on_phone)
    print("divergent chats    : %d" % len(diff.per_chat))
    if diff.per_chat:
        print("")
        print("%-30s %10s %10s  %s"
              % ("chat", "new", "missing", "status"))
        for delta in diff.per_chat[: args.top]:
            print("%-30s %10d %10d  %s"
                  % (_redact(delta.jid, args.show_jids), delta.new_on_phone,
                     delta.missing_from_phone, delta.status))
    if args.json_out:
        _write_forward_json(Path(args.json_out), diff)
        print("")
        print("wrote %s" % args.json_out)
    if args.fail_on_missing and diff.missing_from_phone_total:
        return _EXIT_PROOF_FAILED
    return _EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="reconcile_e2e.py",
        description=(
            "Real-data reconciliation E2E with a falsifiable ground truth."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    p_e2e = sub.add_parser(
        "e2e",
        help="run the end-to-end proof (copy, ingest, verify, gaps, truth, "
             "forward, delta)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p_e2e.add_argument("--archive", default=DEFAULT_ARCHIVE,
                       help="archive of record (read-only)")
    p_e2e.add_argument("--phone", default=DEFAULT_PHONE,
                       help="live phone pull (read-only)")
    p_e2e.add_argument("--out-dir", default=DEFAULT_OUT_DIR,
                       help="the only directory written to")
    p_e2e.add_argument("--store-name", default=DEFAULT_STORE_NAME,
                       help="working store file name inside --out-dir")
    p_e2e.add_argument("--synthetic-name", default=DEFAULT_SYNTHETIC_NAME,
                       help="synthetic future pull file name inside --out-dir")
    p_e2e.add_argument("--stages", default=",".join(STAGES),
                       help="comma-separated subset of: " + ",".join(STAGES))
    p_e2e.add_argument("--ground-truth-chat",
                       default=DEFAULT_GROUND_TRUTH_NEEDLE,
                       help="case-insensitive chat.subject substring whose "
                            "history the phone is known to be missing")
    p_e2e.add_argument("--ground-truth-export",
                       default=DEFAULT_GROUND_TRUTH_EXPORT,
                       help="directory holding the gap CSV export "
                            "(counts only are read)")
    p_e2e.add_argument("--reuse-store", action="store_true",
                       help="keep an existing working store instead of "
                            "re-copying the archive")
    p_e2e.add_argument("--hash-sources", action="store_true", default=True,
                       help="sha256 the archive and phone pull for provenance")
    p_e2e.add_argument("--no-hash-sources", dest="hash_sources",
                       action="store_false",
                       help="skip source hashing")
    p_e2e.add_argument("--top", type=int, default=15,
                       help="how many divergent chats to print")
    p_e2e.add_argument("--show-jids", action="store_true",
                       help="print full jids instead of sha8@domain")
    p_e2e.set_defaults(func=cmd_e2e)

    p_fd = sub.add_parser(
        "forward-diff",
        help="report what a phone pull adds to, and is missing from, a store",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p_fd.add_argument("--store", required=True, help="canonical store (ro)")
    p_fd.add_argument("--phone", required=True, help="phone pull (ro)")
    p_fd.add_argument("--json-out", default=None,
                      help="also write the full diff as JSON here")
    p_fd.add_argument("--top", type=int, default=25,
                      help="how many divergent chats to print")
    p_fd.add_argument("--show-jids", action="store_true",
                      help="print full jids instead of sha8@domain")
    p_fd.add_argument("--fail-on-missing", action="store_true",
                      help="exit 1 when the phone is missing store history")
    p_fd.set_defaults(func=cmd_forward_diff)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point.

    Args:
        argv: Argument list (defaults to ``sys.argv[1:]``).

    Returns:
        ``0`` on success, ``1`` when a proof step failed, ``2`` on usage or
        scope errors.
    """
    args_list = list(sys.argv[1:] if argv is None else argv)
    known = {"e2e", "forward-diff", "-h", "--help"}
    if not args_list or args_list[0] not in known:
        # Convenience: a bare invocation (or bare options) runs the e2e proof.
        args_list = ["e2e"] + args_list
    parser = build_parser()
    args = parser.parse_args(args_list)
    if not getattr(args, "func", None):
        parser.print_help()
        return _EXIT_USAGE
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
