#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for the record a re-keyed-duplicate removal leaves behind.

The zero-loss proof is set-based on ``(jid, key_id)``: once a re-keyed copy
is deleted, its key is gone from the target and the proof against the source
that carried it fails. The manifest is what lets the proof still close -- so
it must never be overwritten, and a damaged one must be refused, not read as
"nothing was removed".

Run:
    python -I -X utf8 -m pytest tests/test_removal_manifest.py -v --tb=short
"""

import json

import pytest

from Utility import removal_manifest
from Utility.removal_manifest import (
    free_manifest_path,
    read_manifest,
    retire_manifest,
    write_manifest,
)

GROUP = "1234-5678@g.us"


def test_the_manifest_round_trips(tmp_path):
    path = tmp_path / "t.db.removed-duplicates.json"
    removals = [(GROUP, "RK-2", "ORIG-1"), (GROUP, "RK-9", "ORIG-8")]
    write_manifest(str(path), str(tmp_path / "ref.sqlite"), removals)
    assert read_manifest(str(path)) == removals
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["format"] == removal_manifest.FORMAT
    assert doc["version"] == removal_manifest.VERSION
    assert doc["reference"] == str(tmp_path / "ref.sqlite")
    assert doc["removed"][0] == {
        "chat": GROUP,
        "removed_key_id": "RK-2",
        "kept_key_id": "ORIG-1",
    }


def test_an_existing_manifest_is_never_overwritten(tmp_path):
    path = tmp_path / "m.json"
    path.write_text("keep me", encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_manifest(str(path), "ref", [(GROUP, "RK-2", "ORIG-1")])
    assert path.read_text(encoding="utf-8") == "keep me"


def test_the_free_path_takes_the_next_version_suffix(tmp_path):
    target = tmp_path / "payload.db"
    first = free_manifest_path(str(target))
    assert first == str(target) + ".removed-duplicates.json"
    open(first, "w").close()
    second = free_manifest_path(str(target))
    assert second == str(target) + ".removed-duplicates_v2.json"
    open(second, "w").close()
    assert free_manifest_path(str(target)) == (
        str(target) + ".removed-duplicates_v3.json"
    )


@pytest.mark.parametrize(
    "body, reason",
    [
        ("not json", "not valid JSON"),
        ("[]", "not a"),
        ('{"format": "something-else", "version": 1, "removed": []}', "not a"),
        ('{"format": "%s", "version": 2, "removed": []}', "not a"),
        ('{"format": "%s", "version": 1}', "removed"),
        ('{"format": "%s", "version": 1, "removed": {}}', "removed"),
        ('{"format": "%s", "version": 1, "removed": [1]}', "entry 0"),
        (
            '{"format": "%s", "version": 1, "removed": '
            '[{"chat": "c", "removed_key_id": "r"}]}',
            "entry 0",
        ),
        (
            '{"format": "%s", "version": 1, "removed": '
            '[{"chat": "c", "removed_key_id": "r", "kept_key_id": 7}]}',
            "entry 0",
        ),
        (
            '{"format": "%s", "version": 1, "removed": '
            '[{"chat": "", "removed_key_id": "r", "kept_key_id": "k"}]}',
            "entry 0",
        ),
    ],
)
def test_a_damaged_manifest_is_refused_not_read_as_empty(tmp_path, body, reason):
    """A manifest the proof cannot trust must stop the proof, loudly."""
    path = tmp_path / "bad.json"
    if "%s" in body:
        body = body % removal_manifest.FORMAT
    path.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match=reason):
        read_manifest(str(path))


def test_the_manifest_reaches_the_disk_before_write_returns(tmp_path, monkeypatch):
    """fsync'ed: a crash after the removal commits must not lose the record."""
    synced = []
    monkeypatch.setattr(removal_manifest.os, "fsync", lambda fd: synced.append(fd))
    write_manifest(str(tmp_path / "m.json"), "ref", [(GROUP, "RK-2", "ORIG-1")])
    assert len(synced) == 1


def test_a_retired_manifest_takes_the_next_free_rolled_back_name(tmp_path):
    """Set aside, never deleted, never overwriting an earlier one."""
    first = tmp_path / "m.json"
    first.write_text("one", encoding="utf-8")
    assert retire_manifest(str(first)) == str(tmp_path / "m.rolled-back.json")
    first.write_text("two", encoding="utf-8")
    assert retire_manifest(str(first)) == str(tmp_path / "m.rolled-back_v2.json")
    assert (tmp_path / "m.rolled-back.json").read_text(encoding="utf-8") == "one"
    assert not first.exists()
    odd = tmp_path / "manifest"
    odd.write_text("three", encoding="utf-8")
    assert retire_manifest(str(odd)) == str(tmp_path / "manifest.rolled-back.json")
