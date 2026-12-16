#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""The record a re-keyed-duplicate removal leaves behind.

:meth:`Utility.reconciler.Reconciler.verify_zero_loss` is set-based on
``(jid, key_id)``. Once a re-keyed copy is deleted its key is gone from the
target, so the proof against the merge source that carried the copy fails --
correctly, because by key alone a removal and a loss look the same. This
manifest is what tells them apart: for every removed copy it names the chat,
the copy's key and the key of the original that stays. The proof then
accepts an absent key only under the repair's own rule, re-checked against
the files (see :meth:`Utility.reconciler.Reconciler.verify_zero_loss_detail`):
the absent row was an incoming group message with no sender, the named
original is still there -- incoming, the only one carrying its key, named by
no other entry -- with identical text at the identical instant. An entry that
breaks any of that accounts for nothing. What no check can do is prove that
the original is the copy's own: that rests on the reference the repair used.

The manifest holds identifiers only -- never message text.
"""

import json
import os
from typing import Iterable, List, Tuple, Union

__all__ = [
    "FORMAT",
    "VERSION",
    "Removal",
    "free_manifest_path",
    "read_manifest",
    "retire_manifest",
    "write_manifest",
]

#: Identifies the file; checked on read so an unrelated JSON file is refused.
FORMAT = "wv-removed-rekeyed-duplicates"
#: Bumped on any incompatible change to the layout below.
VERSION = 1

#: ``(chat jid raw_string, removed copy's key_id, kept original's key_id)``.
Removal = Tuple[str, str, str]

_FIELDS = ("chat", "removed_key_id", "kept_key_id")


def free_manifest_path(target: Union[str, "os.PathLike[str]"]) -> str:
    """The first unused manifest path beside ``target``.

    ``<target>.removed-duplicates.json``, then ``..._v2.json``, ``_v3`` and
    so on: an earlier run's manifest is never overwritten, because it may be
    the only record that makes that run's removals provable.

    Args:
        target: The payload the removal runs on.

    Returns:
        A path that did not exist when this was called.
    """
    base = os.fspath(target) + ".removed-duplicates"
    candidate = base + ".json"
    version = 2
    while os.path.exists(candidate):
        candidate = "%s_v%d.json" % (base, version)
        version += 1
    return candidate


def write_manifest(
    path: Union[str, "os.PathLike[str]"],
    reference: Union[str, "os.PathLike[str]"],
    removals: Iterable[Removal],
) -> None:
    """Write the manifest durably, refusing to replace an existing file.

    The data is fsync'ed before this returns: the caller commits the deletion
    right after, and a crash between the two must not keep the deletion and
    lose its record.

    Args:
        path: Where to write it.
        reference: The store that tied each copy to its original (recorded
            for the audit trail as an absolute path).
        removals: The removed copies.

    Raises:
        FileExistsError: If ``path`` already exists (exclusive create).
    """
    document = {
        "format": FORMAT,
        "version": VERSION,
        "reference": os.path.abspath(os.fspath(reference)),
        "removed": [dict(zip(_FIELDS, removal)) for removal in removals],
    }
    with open(os.fspath(path), "x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def retire_manifest(path: Union[str, "os.PathLike[str]"]) -> str:
    """Set aside a manifest whose removals were rolled back.

    Renamed, never deleted, to the first free ``<stem>.rolled-back.json``
    (then ``_v2``, ``_v3`` ...): the file no longer describes the store, but
    it is the record of what the failed run attempted.

    Args:
        path: The manifest the failed run wrote.

    Returns:
        Its new path.
    """
    source = os.fspath(path)
    stem = source[:-5] if source.endswith(".json") else source
    candidate = stem + ".rolled-back.json"
    version = 2
    while os.path.exists(candidate):
        candidate = "%s.rolled-back_v%d.json" % (stem, version)
        version += 1
    os.rename(source, candidate)
    return candidate


def read_manifest(path: Union[str, "os.PathLike[str]"]) -> List[Removal]:
    """Read and validate a manifest.

    A manifest the proof cannot trust must stop the proof: every defect
    raises instead of being read as "nothing was removed".

    Args:
        path: A file written by :func:`write_manifest`.

    Returns:
        The removals, in file order.

    Raises:
        OSError: If the file cannot be read.
        ValueError: If it is not valid JSON, not this format or version, or
            an entry is not three non-empty strings.
    """
    with open(os.fspath(path), encoding="utf-8") as handle:
        text = handle.read()
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise ValueError("not valid JSON (%s)" % exc) from exc
    if (
        not isinstance(document, dict)
        or document.get("format") != FORMAT
        or document.get("version") != VERSION
    ):
        raise ValueError("not a %s version %d manifest" % (FORMAT, VERSION))
    entries = document.get("removed")
    if not isinstance(entries, list):
        raise ValueError("'removed' is missing or is not a list")
    removals: List[Removal] = []
    for index, entry in enumerate(entries):
        values = (
            [entry.get(name) for name in _FIELDS] if isinstance(entry, dict) else []
        )
        if len(values) != len(_FIELDS) or not all(
            isinstance(value, str) and value for value in values
        ):
            raise ValueError(
                "entry %d is not {%s} with non-empty strings"
                % (index, ", ".join(_FIELDS))
            )
        removals.append((values[0], values[1], values[2]))
    return removals
