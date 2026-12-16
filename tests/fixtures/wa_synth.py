#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Synthetic WhatsApp archive/backup builders for the compatibility matrix.

Everything in this module is **synthetic**.  There is no real E2E key, no real
phone number, no real chat subject and no byte copied out of a real backup:
every fixture is generated from a documented layout plus a deterministic
pseudo-random stream (:func:`det_bytes`).

Two properties make these fixtures usable as *proof* rather than decoration:

Independent crypto
    The crypt12/14/15 builders use **stdlib** ``hmac``/``zlib`` plus **raw**
    ``Cryptodome`` primitives.  This module deliberately never imports
    :mod:`Utility.decryptor`, so a successful decrypt in a test is a real
    round-trip against bytes the module under test did not produce.

Determinism
    All "random" material comes from a SHA-256 chain keyed by a caller-supplied
    seed string, so every cell of the matrix is byte-for-byte reproducible.
    That matters for the crypt14 brute-force paths, where a truly random key
    could occasionally make a wrong offset pair pass a 1-in-256 prefilter and
    turn a matrix cell flaky.

Layout references (format documentation, not copied data)
---------------------------------------------------------
crypt15
    ``[varint header len][protobuf header][GCM ciphertext][tag 16][trailer 16]``
    with the IV living at file offset ``[8:24]`` (which only holds while the
    length varint is 2 bytes wide -- see
    :func:`build_crypt15` ``header_suffix_len``).

crypt14
    ``[protobuf header][body]``; the 158-byte key file supplies the AES-256 key
    at ``[126:158]`` and a signature at ``[30:62]`` that must equal the backup's
    ``[15:47]``.  Header geometry varies per WhatsApp build, which is why
    ``Utility.decryptor.CRYPT14_KNOWN_OFFSETS`` carries a list of
    ``(iv_offset, data_offset)`` pairs; :func:`build_crypt14` can synthesise
    any of them, with a GCM or a CBC body.

crypt12
    67-byte header -- ``[0:2]`` version, ``[2]`` key version, ``[3:35]`` the key
    file's signature, ``[35:51]`` salt, ``[51:67]`` IV -- then a GCM body and a
    20-byte footer.  This is the pre-crypt14 Android format; the builder exists
    so the matrix can ask whether the decryptor *correctly rejects* a
    structurally valid crypt12 rather than misreading it.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.  This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
details.  You should have received a copy of the GNU General Public License
along with this program; if not, see <http://www.gnu.org/licenses/>.
"""

import hashlib
import hmac
import os
import sqlite3
import tempfile
import zlib
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from Cryptodome.Cipher import AES

__all__ = [
    "det_bytes",
    "SYNTH_E2E_KEY_HEX",
    "WRONG_E2E_KEY_HEX",
    "ALICE",
    "BOB",
    "CAROL",
    "GROUP",
    "EMOJI_SUBJECT",
    "IOS_REFERENCE_DATE",
    "tiny_sqlite_db",
    "derive_main_key_independently",
    "build_crypt15",
    "crypt15_iv_offset",
    "build_crypt14",
    "build_crypt12",
    "write_bytes",
    "target_key_pairs",
    "target_subjects",
    "target_texts",
    "table_names",
    "android_modern_store",
    "android_reduced_store",
    "android_legacy_store",
    "ios_chat_storage",
    "message_only_store",
    "schema_only_store",
    "blank_sqlite_store",
    "not_a_database",
    "target_without_sort_id",
]


# ---------------------------------------------------------------------------
# Deterministic pseudo-random material
# ---------------------------------------------------------------------------


def det_bytes(seed: str, size: int) -> bytes:
    """Return ``size`` deterministic bytes derived from ``seed``.

    A SHA-256 chain, not a CSPRNG: the point is reproducibility, so a matrix
    cell that passes today passes for the same reason tomorrow.

    Args:
        seed: Any string; different seeds give unrelated streams.
        size: Number of bytes to return.

    Returns:
        Exactly ``size`` bytes.
    """
    out = bytearray()
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    while len(out) < size:
        digest = hashlib.sha256(digest).digest()
        out += digest
    return bytes(out[:size])


#: A synthetic 64-hex-char E2E password.  Generated here from a fixed seed; it
#: is NOT and must never be a real WhatsApp key.
SYNTH_E2E_KEY_HEX = det_bytes("compat-matrix/synthetic-e2e-key/v1", 32).hex()

#: A second synthetic key, used to prove that a wrong key is rejected.
WRONG_E2E_KEY_HEX = det_bytes("compat-matrix/synthetic-wrong-key/v1", 32).hex()

#: Synthetic jids.  Deliberately alphabetic -- no digit strings that could be
#: mistaken for a real phone number.
ALICE = "alice@s.whatsapp.net"
BOB = "bob@s.whatsapp.net"
CAROL = "carol@s.whatsapp.net"
GROUP = "synthetic-group@g.us"

#: iOS stores ``ZWAMESSAGE.ZMESSAGEDATE`` as Core Data reference-date seconds
#: (epoch 2001-01-01), not Unix seconds.  Exposed as a named constant so no
#: test carries a bare 9-digit literal that could be misread as a phone
#: number.  ``7.0e8`` is 2023-03-08.
IOS_REFERENCE_DATE = 7.0e8

#: Unicode / emoji / RTL / combining-mark chat subject, for encoding cells.
EMOJI_SUBJECT = "Familia \U0001F603\U0001F1F7\U0001F1F4 çá שלום"


# ---------------------------------------------------------------------------
# Plaintext SQLite payload (what a decrypted backup contains)
# ---------------------------------------------------------------------------


def tiny_sqlite_db() -> bytes:
    """Build a small, valid SQLite database and return its raw bytes.

    Used as the plaintext payload inside every synthetic crypt backup, so a
    decrypt either returns these exact bytes or the cell fails.
    """
    handle, path = tempfile.mkstemp(suffix=".db")
    os.close(handle)
    try:
        con = sqlite3.connect(path)
        con.executescript(
            """
            CREATE TABLE message (
                _id INTEGER PRIMARY KEY,
                key_id TEXT,
                text_data TEXT,
                timestamp INTEGER
            );
            INSERT INTO message (key_id, text_data, timestamp) VALUES
                ('SYNTH-1', 'synthetic payload row one', 1),
                ('SYNTH-2', 'synthetic payload row two', 2);
            """
        )
        con.commit()
        con.close()
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        os.unlink(path)


def write_bytes(tmp_path, name: str, data: bytes) -> str:
    """Write ``data`` to ``tmp_path / name`` and return the path as ``str``."""
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return str(target)


# ---------------------------------------------------------------------------
# Crypto helpers (independent of Utility.decryptor)
# ---------------------------------------------------------------------------


def derive_main_key_independently(key_hex: str) -> bytes:
    """Derive the crypt15 AES-256 main key with stdlib ``hmac`` only.

    The documented chain is
    ``HMAC(HMAC(b"\\x00"*32, key_stream), b"backup encryption\\x01")``.
    """
    key_stream = bytes.fromhex(key_hex)
    intermediate = hmac.new(b"\x00" * 32, key_stream, hashlib.sha256).digest()
    return hmac.new(intermediate, b"backup encryption\x01", hashlib.sha256).digest()


def _encode_varint(value: int) -> bytes:
    """Encode a non-negative int as a protobuf varint (independent impl)."""
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


#: ``field1=1, field3={16-byte IV}`` -- the prefix a crypt15 protobuf header
#: carries right after its length varint.
CRYPT15_HEADER_PREFIX = bytes.fromhex("08011a120a10")

#: ``field1=0`` -- the prefix of a modern protobuf-headered crypt14.
CRYPT14_HEADER_PREFIX = bytes.fromhex("0800")


# ---------------------------------------------------------------------------
# crypt15
# ---------------------------------------------------------------------------


def build_crypt15(
    plaintext_db: bytes,
    key_hex: str = SYNTH_E2E_KEY_HEX,
    *,
    seed: str = "crypt15",
    header_suffix_len: int = 113,
    trailer: Optional[bytes] = None,
    zlib_level: int = 1,
    corrupt_tag: bool = False,
    raw_payload: Optional[bytes] = None,
) -> bytes:
    """Synthesise a complete crypt15 file.

    Args:
        plaintext_db: SQLite bytes to encrypt.
        key_hex: 64-hex-char E2E password.
        seed: Seed for the deterministic IV / trailer material.
        header_suffix_len: Bytes of synthetic protobuf tail after the IV.
            The default 113 reproduces the real-world geometry (6 + 16 + 113 =
            135 content bytes -> a **2-byte** length varint -> header 137 bytes
            -> IV at file offset ``[8:24]``).  Values below 106 push the
            content under 128 bytes, which shrinks the varint to one byte and
            slides the IV to ``[7:23]`` -- the cross-version geometry cell.
        trailer: The 16 bytes after the GCM tag (deterministic if omitted).
        zlib_level: Compression level; the acceptance recipe mandates 1.
        corrupt_tag: Flip one bit of the GCM tag, to exercise auth failure.
        raw_payload: Encrypt these bytes verbatim instead of
            ``zlib.compress(plaintext_db)``.  Lets a cell build a file that
            authenticates correctly but carries a payload the decryptor must
            still refuse (corrupt zlib, or zlib wrapping non-SQLite data).

    Returns:
        The complete crypt15 file as bytes.
    """
    iv = det_bytes(seed + "/iv", 16)
    content = CRYPT15_HEADER_PREFIX + iv + det_bytes(seed + "/hdr", header_suffix_len)
    header = _encode_varint(len(content)) + content

    if raw_payload is None:
        compressed = zlib.compress(plaintext_db, zlib_level)
    else:
        compressed = raw_payload
    cipher = AES.new(
        derive_main_key_independently(key_hex), AES.MODE_GCM, iv, mac_len=16
    )
    ciphertext, tag = cipher.encrypt_and_digest(compressed)
    if corrupt_tag:
        tag = bytes([tag[0] ^ 0x01]) + tag[1:]
    if trailer is None:
        trailer = det_bytes(seed + "/trailer", 16)
    return header + ciphertext + tag + trailer


def crypt15_iv_offset(header_suffix_len: int = 113) -> int:
    """File offset of the IV for a crypt15 built with that suffix length.

    Mirrors the layout arithmetic in :func:`build_crypt15`: the IV starts right
    after the length varint plus the 6-byte prefix.
    """
    content_len = 6 + 16 + header_suffix_len
    return len(_encode_varint(content_len)) + 6


# ---------------------------------------------------------------------------
# crypt14
# ---------------------------------------------------------------------------


def build_crypt14(
    plaintext_db: bytes,
    iv_offset: int,
    data_offset: int,
    *,
    body: str = "gcm",
    cbc_tail: int = 0,
    seed: str = "crypt14",
    wrong_aes_key: bool = False,
) -> Tuple[bytes, bytes]:
    """Synthesise a crypt14 backup plus its matching 158-byte key file.

    The header is ``data_offset`` bytes long and carries a protobuf-shaped
    prefix (length varint + ``08 00``) so content sniffing can recognise it
    without help from the filename, the key-file signature at ``[15:47]``, and
    the IV at ``[iv_offset:iv_offset + 16]``.

    Args:
        plaintext_db: SQLite bytes to encrypt.
        iv_offset: Offset of the 16-byte IV inside the header.
        data_offset: Offset at which the encrypted body starts (== header size).
        body: ``"gcm"`` (``[ct][tag 16][trailer 16]``) or ``"cbc"``
            (AES-256-CBC + PKCS#7 over ``zlib(sqlite)``).
        cbc_tail: Extra trailing bytes after a CBC body; the decryptor is
            documented to try tail splits of 0, 32 and 66.
        seed: Seed for deterministic key/IV/header material.
        wrong_aes_key: Keep the signature valid but corrupt the AES key, so the
            file is undecryptable with a *structurally correct* key file.

    Returns:
        ``(backup_bytes, key_file_bytes)``.

    Raises:
        ValueError: If the geometry cannot hold the signature and IV, or if
            ``body`` is not ``"gcm"`` / ``"cbc"``.
    """
    if body not in ("gcm", "cbc"):
        raise ValueError("body must be 'gcm' or 'cbc', got %r" % (body,))
    if data_offset < max(47, iv_offset + 16):
        raise ValueError(
            "data_offset %d cannot hold signature[15:47] and IV[%d:%d]"
            % (data_offset, iv_offset, iv_offset + 16)
        )

    cell = "%s/%d-%d-%s-%d" % (seed, iv_offset, data_offset, body, cbc_tail)
    key_file = bytearray(det_bytes(cell + "/keyfile", 158))
    aes_key = bytes(key_file[126:158])
    iv = det_bytes(cell + "/iv", 16)

    header = bytearray(det_bytes(cell + "/header", data_offset))
    # Protobuf-shaped prefix so detect_format can sniff the content.  Pick the
    # varint width w for which (length varint + declared content) lands the
    # payload exactly on data_offset.
    varint = b""
    for width in (1, 2, 3):
        candidate = _encode_varint(data_offset - width)
        if len(candidate) == width:
            varint = candidate
            break
    if not varint:
        raise ValueError("no self-consistent varint width for data_offset %d" % data_offset)
    header[: len(varint)] = varint
    header[len(varint) : len(varint) + len(CRYPT14_HEADER_PREFIX)] = (
        CRYPT14_HEADER_PREFIX
    )
    header[15:47] = key_file[30:62]  # signature slot
    header[iv_offset : iv_offset + 16] = iv

    if wrong_aes_key:
        aes_key = det_bytes(cell + "/other-aes", 32)

    compressed = zlib.compress(plaintext_db, 1)
    if body == "gcm":
        ciphertext, tag = AES.new(
            aes_key, AES.MODE_GCM, iv, mac_len=16
        ).encrypt_and_digest(compressed)
        payload = ciphertext + tag + det_bytes(cell + "/trailer", 16)
    else:
        pad = 16 - (len(compressed) % 16)
        payload = AES.new(aes_key, AES.MODE_CBC, iv).encrypt(
            compressed + bytes([pad]) * pad
        )
        if cbc_tail:
            payload += det_bytes(cell + "/cbctail", cbc_tail)

    return bytes(header) + payload, bytes(key_file)


# ---------------------------------------------------------------------------
# crypt12 (pre-crypt14 Android format)
# ---------------------------------------------------------------------------

#: Header size of a crypt12 file (version + key version + signature + salt + IV).
CRYPT12_HEADER_SIZE = 67

#: crypt12 carries a 20-byte footer after the encrypted body.
CRYPT12_FOOTER_SIZE = 20


def build_crypt12(
    plaintext_db: bytes, *, seed: str = "crypt12"
) -> Tuple[bytes, bytes]:
    """Synthesise a structurally valid crypt12 backup plus its key file.

    The body really is AES-256-GCM over ``zlib(sqlite)`` under the key file's
    ``[126:158]`` key, so a test that shows the decryptor rejecting this file
    is showing a *format support* gap, not a reaction to garbage bytes.

    Returns:
        ``(backup_bytes, key_file_bytes)``.
    """
    key_file = bytearray(det_bytes(seed + "/keyfile", 158))
    aes_key = bytes(key_file[126:158])
    iv = det_bytes(seed + "/iv", 16)

    header = bytearray(CRYPT12_HEADER_SIZE)
    header[0:2] = b"\x00\x01"  # format version
    header[2] = 1  # key version
    header[3:35] = key_file[30:62]  # signature (crypt12 slot, not crypt14's)
    header[35:51] = det_bytes(seed + "/salt", 16)
    header[51:67] = iv

    compressed = zlib.compress(plaintext_db, 1)
    ciphertext, tag = AES.new(
        aes_key, AES.MODE_GCM, iv, mac_len=16
    ).encrypt_and_digest(compressed)
    footer = det_bytes(seed + "/footer", CRYPT12_FOOTER_SIZE)
    return bytes(header) + ciphertext + tag + footer, bytes(key_file)


# ---------------------------------------------------------------------------
# Schema variants
# ---------------------------------------------------------------------------

#: Modern Android ``msgstore.db``: the shape ``Utility.reconciler`` expects.
ANDROID_MODERN_SCHEMA = """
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
    media_caption TEXT
);
"""

#: An older-but-still-modern-naming Android store: same table names, a strict
#: subset of the columns, and **no** ``message_media`` table at all.
ANDROID_REDUCED_SCHEMA = """
CREATE TABLE jid (
    _id INTEGER PRIMARY KEY,
    raw_string TEXT
);
CREATE TABLE chat (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER,
    subject TEXT
);
CREATE TABLE message (
    _id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    key_id TEXT,
    sender_jid_row_id INTEGER,
    timestamp INTEGER,
    text_data TEXT,
    sort_id INTEGER
);
"""

#: Legacy Android ``msgstore.db`` (pre-``message``/``chat`` split): one flat
#: ``messages`` table keyed by ``key_remote_jid``, no ``jid``/``chat`` tables.
ANDROID_LEGACY_SCHEMA = """
CREATE TABLE messages (
    _id INTEGER PRIMARY KEY,
    key_remote_jid TEXT,
    key_from_me INTEGER,
    key_id TEXT,
    status INTEGER,
    data TEXT,
    timestamp INTEGER,
    media_wa_type TEXT,
    media_mime_type TEXT
);
CREATE TABLE chat_list (
    _id INTEGER PRIMARY KEY,
    key_remote_jid TEXT,
    subject TEXT
);
"""

#: iOS ``ChatStorage.sqlite`` (Core Data): ``ZWAMESSAGE`` / ``ZWACHATSESSION``.
IOS_SCHEMA = """
CREATE TABLE ZWACHATSESSION (
    Z_PK INTEGER PRIMARY KEY,
    ZCONTACTJID TEXT,
    ZPARTNERNAME TEXT,
    ZMESSAGECOUNTER INTEGER
);
CREATE TABLE ZWAMESSAGE (
    Z_PK INTEGER PRIMARY KEY,
    ZCHATSESSION INTEGER,
    ZSTANZAID TEXT,
    ZTEXT TEXT,
    ZMESSAGEDATE REAL,
    ZISFROMME INTEGER,
    ZMESSAGETYPE INTEGER
);
CREATE TABLE ZWAMEDIAITEM (
    Z_PK INTEGER PRIMARY KEY,
    ZMESSAGE INTEGER,
    ZLOCALPATH TEXT
);
"""


def _connect(path) -> sqlite3.Connection:
    return sqlite3.connect(str(path))


def android_modern_store(
    path,
    jids: Sequence[Tuple[int, str, Optional[str]]] = (),
    chats: Sequence[Tuple[int, int, Optional[str], int]] = (),
    messages: Sequence[Tuple] = (),
    media: Sequence[Tuple] = (),
) -> str:
    """Write a modern Android ``msgstore.db`` fixture.

    Args:
        path: Destination path.
        jids: ``(jid_id, raw_string, user)`` triples.
        chats: ``(chat_id, jid_row_id, subject, archived)`` tuples.  A
            ``jid_row_id`` of ``None`` produces a chat with a NULL jid pointer.
        messages: ``(msg_id, chat_row_id, key_id, from_me, timestamp,
            text_data, sender_jid_row_id, sort_id)`` tuples.
        media: ``(message_row_id, chat_row_id, file_path, file_size)`` tuples.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(ANDROID_MODERN_SCHEMA)
    con.executemany(
        "INSERT INTO jid (_id, user, server, raw_string) VALUES (?,?,?,?)",
        [
            (
                jid_id,
                user,
                "g.us" if raw.endswith("@g.us") else "s.whatsapp.net",
                raw,
            )
            for jid_id, raw, user in jids
        ],
    )
    con.executemany(
        "INSERT INTO chat (_id, jid_row_id, subject, archived, sort_timestamp)"
        " VALUES (?,?,?,?,0)",
        list(chats),
    )
    con.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, from_me, timestamp,"
        " text_data, sender_jid_row_id, sort_id, status, message_type)"
        " VALUES (?,?,?,?,?,?,?,?,?,1)",
        [
            (mid, cid, key, from_me, ts, text, sender, sort, 13 if from_me else 5)
            for mid, cid, key, from_me, ts, text, sender, sort in messages
        ],
    )
    con.executemany(
        "INSERT INTO message_media (message_row_id, chat_row_id, file_path,"
        " file_size, mime_type) VALUES (?,?,?,?,'image/jpeg')",
        list(media),
    )
    con.commit()
    con.close()
    return str(path)


def android_reduced_store(
    path,
    jids: Sequence[Tuple[int, str]] = (),
    chats: Sequence[Tuple[int, int, Optional[str]]] = (),
    messages: Sequence[Tuple] = (),
) -> str:
    """Write a reduced-column Android store with no ``message_media`` table.

    Args:
        path: Destination path.
        jids: ``(jid_id, raw_string)`` pairs.
        chats: ``(chat_id, jid_row_id, subject)`` tuples.
        messages: ``(msg_id, chat_row_id, key_id, sender_jid_row_id,
            timestamp, text_data, sort_id)`` tuples.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(ANDROID_REDUCED_SCHEMA)
    con.executemany("INSERT INTO jid (_id, raw_string) VALUES (?,?)", list(jids))
    con.executemany(
        "INSERT INTO chat (_id, jid_row_id, subject) VALUES (?,?,?)", list(chats)
    )
    con.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, sender_jid_row_id,"
        " timestamp, text_data, sort_id) VALUES (?,?,?,?,?,?,?)",
        list(messages),
    )
    con.commit()
    con.close()
    return str(path)


def android_legacy_store(
    path, messages: Sequence[Tuple] = (), chats: Sequence[Tuple] = ()
) -> str:
    """Write a legacy Android store (flat ``messages`` table).

    Args:
        path: Destination path.
        messages: ``(msg_id, key_remote_jid, key_id, from_me, text, timestamp)``
            tuples.
        chats: ``(chat_id, key_remote_jid, subject)`` tuples for ``chat_list``.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(ANDROID_LEGACY_SCHEMA)
    con.executemany(
        "INSERT INTO messages (_id, key_remote_jid, key_id, key_from_me, data,"
        " timestamp, status) VALUES (?,?,?,?,?,?,0)",
        list(messages),
    )
    con.executemany(
        "INSERT INTO chat_list (_id, key_remote_jid, subject) VALUES (?,?,?)",
        list(chats),
    )
    con.commit()
    con.close()
    return str(path)


def ios_chat_storage(
    path, sessions: Sequence[Tuple] = (), messages: Sequence[Tuple] = ()
) -> str:
    """Write an iOS ``ChatStorage.sqlite`` fixture.

    Args:
        path: Destination path.
        sessions: ``(z_pk, contact_jid, partner_name)`` tuples.
        messages: ``(z_pk, chat_session, stanza_id, text, date, is_from_me)``
            tuples.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(IOS_SCHEMA)
    con.executemany(
        "INSERT INTO ZWACHATSESSION (Z_PK, ZCONTACTJID, ZPARTNERNAME,"
        " ZMESSAGECOUNTER) VALUES (?,?,?,0)",
        list(sessions),
    )
    con.executemany(
        "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZTEXT,"
        " ZMESSAGEDATE, ZISFROMME, ZMESSAGETYPE) VALUES (?,?,?,?,?,?,0)",
        list(messages),
    )
    con.commit()
    con.close()
    return str(path)


def message_only_store(path, messages: Sequence[Tuple] = ()) -> str:
    """Write a store with a ``message`` table but no ``chat`` / ``jid`` tables.

    Args:
        path: Destination path.
        messages: ``(msg_id, chat_row_id, key_id, text_data, sort_id)`` tuples.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(
        """
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY,
            chat_row_id INTEGER,
            key_id TEXT,
            text_data TEXT,
            sort_id INTEGER
        );
        """
    )
    con.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, text_data, sort_id)"
        " VALUES (?,?,?,?,?)",
        list(messages),
    )
    con.commit()
    con.close()
    return str(path)


def schema_only_store(path) -> str:
    """Write a modern-schema store containing zero rows."""
    con = _connect(path)
    con.executescript(ANDROID_MODERN_SCHEMA)
    con.commit()
    con.close()
    return str(path)


def blank_sqlite_store(path) -> str:
    """Write a valid but completely empty SQLite file (no tables at all)."""
    con = _connect(path)
    # SQLite only materialises the file once something is written to it.
    con.execute("CREATE TABLE _bootstrap (x)")
    con.execute("DROP TABLE _bootstrap")
    con.commit()
    con.close()
    return str(path)


def not_a_database(path, *, kind: str = "zip") -> str:
    """Write a non-SQLite file under a database-looking name.

    Args:
        path: Destination path (typically ending in ``.db``).
        kind: ``"zip"``, ``"png"`` or ``"text"`` -- which non-SQLite magic to
            write, so the matrix can show the behaviour does not depend on one
            particular wrong file type.

    Returns:
        ``str(path)``.
    """
    magic = {
        "zip": b"PK\x03\x04",
        "png": b"\x89PNG\r\n\x1a\n",
        "text": b"this is plainly not a database\n",
    }[kind]
    body = det_bytes("not-a-database/" + kind, 4096)
    with open(str(path), "wb") as fh:
        fh.write(magic + body)
    return str(path)


def target_without_sort_id(path, jids=(), chats=(), messages=()) -> str:
    """Write a pre-existing *target* store whose ``message`` table has no
    ``sort_id`` column (an older canonical store).

    ``Reconciler._ensure_schema`` uses ``CREATE TABLE IF NOT EXISTS``, so this
    schema survives construction untouched -- which makes it the right fixture
    for asking what happens when the target is older than the reconciler.

    Args:
        path: Destination path.
        jids: ``(jid_id, raw_string)`` pairs.
        chats: ``(chat_id, jid_row_id, subject)`` tuples.
        messages: ``(msg_id, chat_row_id, key_id, text_data)`` tuples.

    Returns:
        ``str(path)``.
    """
    con = _connect(path)
    con.executescript(
        """
        CREATE TABLE jid (
            _id INTEGER PRIMARY KEY,
            raw_string TEXT
        );
        CREATE TABLE chat (
            _id INTEGER PRIMARY KEY,
            jid_row_id INTEGER,
            subject TEXT
        );
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY,
            chat_row_id INTEGER,
            key_id TEXT,
            text_data TEXT
        );
        CREATE TABLE message_media (
            message_row_id INTEGER PRIMARY KEY,
            chat_row_id INTEGER
        );
        """
    )
    con.executemany("INSERT INTO jid (_id, raw_string) VALUES (?,?)", list(jids))
    con.executemany(
        "INSERT INTO chat (_id, jid_row_id, subject) VALUES (?,?,?)", list(chats)
    )
    con.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, text_data)"
        " VALUES (?,?,?,?)",
        list(messages),
    )
    con.commit()
    con.close()
    return str(path)


# ---------------------------------------------------------------------------
# Read-back helpers (assertion support)
# ---------------------------------------------------------------------------


def target_key_pairs(path) -> set:
    """Return the ``{(jid raw_string, key_id)}`` set stored in ``path``."""
    con = sqlite3.connect(str(path))
    try:
        return {
            (raw, key)
            for raw, key in con.execute(
                "SELECT j.raw_string, m.key_id FROM message m"
                " JOIN chat c ON c._id = m.chat_row_id"
                " JOIN jid j ON j._id = c.jid_row_id"
            )
        }
    finally:
        con.close()


def target_subjects(path) -> Dict[str, Optional[str]]:
    """Return ``{jid raw_string: chat subject}`` from ``path``."""
    con = sqlite3.connect(str(path))
    try:
        return {
            raw: subject
            for raw, subject in con.execute(
                "SELECT j.raw_string, c.subject FROM chat c"
                " JOIN jid j ON j._id = c.jid_row_id"
            )
        }
    finally:
        con.close()


def target_texts(path) -> List[str]:
    """Return every non-NULL ``message.text_data`` value in ``path``."""
    con = sqlite3.connect(str(path))
    try:
        return [
            row[0]
            for row in con.execute(
                "SELECT text_data FROM message WHERE text_data IS NOT NULL"
                " ORDER BY _id"
            )
        ]
    finally:
        con.close()


def table_names(path) -> Iterable[str]:
    """Return the table names present in the SQLite file at ``path``."""
    con = sqlite3.connect(str(path))
    try:
        return {
            row[0]
            for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    finally:
        con.close()
