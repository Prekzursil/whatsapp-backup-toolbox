#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Read-only SQLite URIs that never create a file next to the database.

``sqlite3.connect("file:...?mode=ro", uri=True)`` reads only -- but on a
WAL-mode database SQLite still creates ``<db>-wal`` and ``<db>-shm`` beside it
when they are missing and the folder is writable. Measured 14.11.2026: a
read-only open of an iPhone ``ChatStorage.sqlite`` (WAL mode) left both files
in an archive folder that was meant to stay byte-identical.

``immutable=1`` tells SQLite the file cannot change, so it takes no locks and
creates nothing. It would also IGNORE a non-empty ``-wal`` (committed but not
yet checkpointed transactions) or a hot ``-journal`` -- silently reading older
data. So the rule is: immutable whenever neither exists, otherwise plain
``mode=ro``. Correct data comes first; in that case SQLite may create its
sidecar files, which is the lesser harm.

One helper, because the same open was written four times (reconciler,
acquisition twice, the GUI's archive session) and all four had the defect.
"""

import os
from pathlib import Path
from typing import Union
from urllib.parse import quote

__all__ = ["read_only_uri"]


def read_only_uri(path: Union[str, "os.PathLike[str]"]) -> str:
    """A ``file:`` URI that opens ``path`` read-only and creates nothing.

    Args:
        path: The database. Need not exist (``connect`` then fails, as it
            should, instead of creating it).

    Returns:
        ``file:<path>?mode=ro&immutable=1``, or ``file:<path>?mode=ro`` when a
        non-empty ``-wal`` or ``-journal`` sits next to the database.
    """
    absolute = Path(os.path.abspath(os.fspath(path)))
    uri = "file:" + quote(absolute.as_posix(), safe="/:") + "?mode=ro"
    for suffix in ("-wal", "-journal"):
        sidecar = absolute.with_name(absolute.name + suffix)
        if sidecar.is_file() and sidecar.stat().st_size > 0:
            return uri
    return uri + "&immutable=1"
