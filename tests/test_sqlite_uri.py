#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for :mod:`Utility.sqlite_uri` -- read-only opens that create nothing.

Measured 14.11.2026: a plain ``?mode=ro`` open of an iPhone
``ChatStorage.sqlite`` (WAL mode) left ``-wal`` and ``-shm`` files beside it,
inside an archive folder that is meant to stay byte-identical. These tests pin
the cure and the one case where it must NOT apply.

Run:
    python -I -X utf8 -m pytest tests/test_sqlite_uri.py -v
"""

import sqlite3

import pytest

from Utility.sqlite_uri import read_only_uri


def _store(path, wal=True):
    """A one-table database, cleanly closed (a clean close removes -wal/-shm)."""
    con = sqlite3.connect(str(path))
    try:
        if wal:
            con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE t (x)")
        con.execute("INSERT INTO t VALUES (1)")
        con.commit()
    finally:
        con.close()
    return path


def neighbours(path):
    """Every other file in ``path``'s folder."""
    return sorted(p.name for p in path.parent.iterdir() if p.name != path.name)


def test_a_clean_wal_store_is_opened_immutable_and_nothing_is_created(tmp_path):
    db = _store(tmp_path / "store.db")
    assert neighbours(db) == []

    uri = read_only_uri(db)
    assert uri.endswith("?mode=ro&immutable=1")
    con = sqlite3.connect(uri, uri=True)
    try:
        assert con.execute("SELECT x FROM t").fetchall() == [(1,)]
    finally:
        con.close()
    assert neighbours(db) == []  # no -wal, no -shm


def test_data_still_in_a_non_empty_wal_is_read_not_ignored(tmp_path):
    """The one case immutable=1 must not be used: it would miss committed data."""
    db = tmp_path / "live.db"
    writer = sqlite3.connect(str(db))
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE t (x)")
        writer.execute("INSERT INTO t VALUES (1)")
        writer.commit()  # committed, but only in the -wal: never checkpointed
        assert (tmp_path / "live.db-wal").stat().st_size > 0

        uri = read_only_uri(db)
        assert uri.endswith("?mode=ro")  # the fallback: no immutable flag
        reader = sqlite3.connect(uri, uri=True)
        try:
            assert reader.execute("SELECT x FROM t").fetchall() == [(1,)]
        finally:
            reader.close()
        # ...and this is what immutable=1 would have done: not even the table
        blind = sqlite3.connect(uri + "&immutable=1", uri=True)
        try:
            with pytest.raises(sqlite3.OperationalError, match="no such table"):
                blind.execute("SELECT x FROM t").fetchall()
        finally:
            blind.close()
    finally:
        writer.close()


def test_a_hot_rollback_journal_also_falls_back(tmp_path):
    db = _store(tmp_path / "crashed.db", wal=False)
    (tmp_path / "crashed.db-journal").write_bytes(b"\x00" * 512)
    assert read_only_uri(db).endswith("?mode=ro")


def test_an_empty_wal_has_nothing_to_miss(tmp_path):
    db = _store(tmp_path / "store.db")
    (tmp_path / "store.db-wal").write_bytes(b"")
    assert read_only_uri(db).endswith("?mode=ro&immutable=1")


def test_the_path_is_quoted_into_the_uri(tmp_path):
    uri = read_only_uri(str(tmp_path / "a b#c.db"))
    location = uri.split("?", 1)[0]
    assert uri.startswith("file:")
    assert " " not in location
    assert "#" not in location  # '#' would end the URI path early
