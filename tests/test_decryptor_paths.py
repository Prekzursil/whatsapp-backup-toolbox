#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Exhaustive path/branch tests for ``Utility.decryptor``.

Companion to ``tests/test_decryptor.py``.  That file pins the happy paths
against real-backup header shapes; this one drives every error, fallback
and body variant, and carries the synthetic end-to-end round-trip that
actually proves the module works.

Everything here is **synthetic**:

* the E2E password is a fixed placeholder constant (``SYNTH_E2E_KEY_HEX``)
  -- never a real WhatsApp key;
* the crypt15/crypt14 headers are assembled from the layout the module
  documents, with deterministic filler;
* the SQLite databases are created by the tests themselves.

No file outside ``tmp_path`` is read or written, and no real key,
phone number or chat content appears anywhere in this file.

Every fixture is built with *independent* crypto (stdlib ``hmac`` /
``zlib`` + raw ``Cryptodome``), never through the module under test, so a
round-trip proves the decryptor rather than proving it is
self-consistent.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_decryptor_paths.py -q
"""

import hashlib
import hmac
import os
import re
import sqlite3
import sys
import tempfile
import zlib
from pathlib import Path

import pytest
from Cryptodome.Cipher import AES

import Utility.decryptor as decryptor_module
from Utility.decryptor import (
    CRYPT14_DB_SEARCH_LIMIT,
    CRYPT14_IV_SEARCH_LIMIT,
    CRYPT14_KEY_FILE_SIZE,
    CRYPT14_KNOWN_OFFSETS,
    CRYPT14_MIN_SIZE,
    CRYPT14_OFFSET_CANDIDATES,
    CRYPT15_FOOTER_SIZE,
    CRYPT15_IV_PREFIX_SIZE,
    CRYPT15_IV_SIZE,
    CRYPT15_MIN_SIZE,
    CRYPT15_SEAL_SIZE,
    CRYPT15_TAG_SIZE,
    CRYPT15_TRAILER_SIZE,
    ZLIB_LEVEL_DEFAULT,
    ZLIB_LEVEL_MAX,
    ZLIB_LEVEL_MIN,
    DecryptionFailedError,
    Decryptor,
    InvalidKeyError,
    _build_crypt14_offset_candidates,
    _derive_main_enc_key,
    _encode_varint,
    _inflate_to_sqlite,
    _looks_like_zlib,
    _parse_key_hex,
    _pkcs7_unpad,
    _read_varint,
)

# ---------------------------------------------------------------------------
# Synthetic constants
# ---------------------------------------------------------------------------

#: Synthetic 64-hex-char E2E password (32 bytes).  A placeholder pattern,
#: deliberately not a real WhatsApp key.
SYNTH_E2E_KEY_HEX = "deadbeef" * 8

#: A second structurally valid key that is simply the wrong one.
WRONG_E2E_KEY_HEX = "ff" * 32

#: Known-answer values for the documented HMAC chain, computed once from
#: the two synthetic keys above (``HMAC(HMAC(0*32, key), b"backup
#: encryption\\x01")``).  Hard-coded so the test cannot drift along with a
#: live re-implementation of the chain.
SYNTH_MAIN_KEY = bytes.fromhex(
    "dd4726d4300d189536239e79246358eb75ee702dff6aa272c0b57d884cfd9559"
)
WRONG_MAIN_KEY = bytes.fromhex(
    "9ecdfccb73a7479bf1a46102795bf00dbd709f26247e375bd0ae7586e8e1a17d"
)

#: Fixed IV so every fixture (and therefore every branch) is reproducible.
SYNTH_IV = bytes(range(15, -1, -1))        # 0f0e0d..0100, descending

#: Synthetic 16-byte "original file trailer" for the acceptance recipe.
SYNTH_TRAILER = bytes(range(16))           # 000102..0e0f, ascending

#: ``field1=1, field3={IV}`` -- the 6 protobuf bytes that precede the IV
#: slot in a crypt15 message-store header.
CRYPT15_PROTO_PREFIX = bytes.fromhex("08011a120a10")

#: 113 filler bytes, so the header content is 6 + 16 + 113 = 135 bytes:
#: varint ``87 01``, IV at file offset [8:24], payload at 137.
SYNTH_CRYPT15_HEADER_SUFFIX = bytes(range(0x80, 0x80 + 113))

#: 137-byte synthetic crypt15 header; the IV slot is patched per fixture.
SYNTH_CRYPT15_HEADER = (
    b"\x87\x01" + CRYPT15_PROTO_PREFIX + bytes(16) + SYNTH_CRYPT15_HEADER_SUFFIX
)


def synth_bytes(count: int, seed: int) -> bytes:
    """Deterministic filler bytes: same on every run and every platform.

    Derived from SHA-256 of the seed rather than from ``random`` or
    ``os.urandom``, so branch coverage is reproducible and no
    pseudo-random generator appears in a file full of crypto fixtures.
    """
    out = bytearray()
    block = 0
    while len(out) < count:
        out += hashlib.sha256(b"wa-synth/%d/%d" % (seed, block)).digest()
        block += 1
    return bytes(out[:count])


def encode_varint_independently(value: int) -> bytes:
    """Protobuf varint encoder written here, not imported from the module."""
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def iv_slot_start_independently(header: bytes) -> int:
    """Offset of the IV inside *header*, derived without the module.

    The IV starts right after the length varint and the 6-byte protobuf
    prefix, so its position depends on how wide that varint is: 2 bytes
    for the real-world 135-byte header (IV at [8:24]), 1 byte once the
    header content drops under 128 (IV at [7:23]).
    """
    size = 1
    while header[size - 1] & 0x80:
        size += 1
    return size + len(CRYPT15_PROTO_PREFIX)


def synth_crypt15_header(suffix_len: int = 113, seed: int = 15) -> bytes:
    """A crypt15 header with a chosen protobuf tail length.

    ``suffix_len=113`` reproduces the real-world geometry (6 + 16 + 113 =
    135 content bytes -> 2-byte varint -> 137-byte header, IV at [8:24]).
    Values under 106 push the content below 128 bytes, shrinking the
    varint to one byte and sliding the IV to [7:23].
    """
    content = CRYPT15_PROTO_PREFIX + bytes(16) + synth_bytes(suffix_len, seed)
    return encode_varint_independently(len(content)) + content


def _make_synth_crypt14_header() -> bytes:
    """196-byte synthetic crypt14 header (varint ``c2 01`` = 194 content).

    Layout the module documents: ``08 00`` protobuf prefix, signature at
    file [15:47], IV at file [67:83], ciphertext from 196.
    """
    content = bytearray(synth_bytes(194, seed=1400))
    content[0:2] = b"\x08\x00"
    return b"\xc2\x01" + bytes(content)


SYNTH_CRYPT14_HEADER = _make_synth_crypt14_header()

#: Synthetic 158-byte crypt14 device key file: AES key at [126:158],
#: signature at [30:62].
SYNTH_KEY_FILE = synth_bytes(CRYPT14_KEY_FILE_SIZE, seed=158)
SYNTH_CRYPT14_AES_KEY = SYNTH_KEY_FILE[126:158]
SYNTH_CRYPT14_SIGNATURE = SYNTH_KEY_FILE[30:62]


# ---------------------------------------------------------------------------
# Independent fixture builders (never call Utility.decryptor)
# ---------------------------------------------------------------------------

def derive_main_key_independently(key_hex: str) -> bytes:
    """The documented HMAC chain, via stdlib ``hmac``/``hashlib`` only."""
    key_stream = bytes.fromhex(key_hex)
    intermediate = hmac.new(b"\x00" * 32, key_stream, hashlib.sha256).digest()
    return hmac.new(intermediate, b"backup encryption\x01", hashlib.sha256).digest()


def make_sqlite_db(rows: int = 3) -> bytes:
    """Create a small real SQLite message store and return its raw bytes."""
    handle, path = tempfile.mkstemp(suffix=".db")
    os.close(handle)
    try:
        con = sqlite3.connect(path)
        with con:
            con.execute(
                "CREATE TABLE messages ("
                " _id INTEGER PRIMARY KEY,"
                " key_remote_jid TEXT,"
                " key_id TEXT,"
                " data TEXT,"
                " timestamp INTEGER)"
            )
            con.executemany(
                "INSERT INTO messages (key_remote_jid, key_id, data, timestamp)"
                " VALUES (?, ?, ?, ?)",
                [
                    (
                        "synthetic-%d@s.whatsapp.net" % index,
                        "synthetic-key-%06d" % index,
                        "synthetic message body %d" % index,
                        1700000000 + index,
                    )
                    for index in range(rows)
                ],
            )
        con.close()
        return Path(path).read_bytes()
    finally:
        os.unlink(path)


SQLITE_DB = make_sqlite_db()


def pkcs7(data: bytes) -> bytes:
    """Append PKCS#7 padding to the next 16-byte boundary."""
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def gcm_seal(plain: bytes, key: bytes, iv: bytes, *, corrupt_tag: bool = False):
    """AES-256-GCM seal with raw Cryptodome; return ``(ciphertext, tag)``."""
    ciphertext, tag = AES.new(key, AES.MODE_GCM, iv, mac_len=16).encrypt_and_digest(
        plain
    )
    if corrupt_tag:
        tag = bytes(byte ^ 0xFF for byte in tag)
    return ciphertext, tag


def build_crypt15(
    gcm_plaintext: bytes,
    *,
    key_hex: str = SYNTH_E2E_KEY_HEX,
    header: bytes = SYNTH_CRYPT15_HEADER,
    trailer: bytes = SYNTH_TRAILER,
    iv: bytes = SYNTH_IV,
    corrupt_tag: bool = False,
) -> bytes:
    """Assemble a crypt15 file around an already-prepared GCM plaintext."""
    patched = bytearray(header)
    start = iv_slot_start_independently(header)
    patched[start:start + 16] = iv
    ciphertext, tag = gcm_seal(
        gcm_plaintext,
        derive_main_key_independently(key_hex),
        iv,
        corrupt_tag=corrupt_tag,
    )
    return bytes(patched) + ciphertext + tag + trailer


def build_crypt15_from_db(db: bytes, **kwargs) -> bytes:
    """A well-formed crypt15 file holding ``zlib(level 1)`` of *db*."""
    return build_crypt15(zlib.compress(db, 1), **kwargs)


def write_crypt14(
    tmp_path,
    body: bytes,
    *,
    header: bytes = SYNTH_CRYPT14_HEADER,
    key_file: bytes = SYNTH_KEY_FILE,
    iv: bytes = SYNTH_IV,
    match_signature: bool = True,
    name: str = "msgstore.db.crypt14",
):
    """Write a crypt14 backup plus its key file; return ``(backup, key)``."""
    patched = bytearray(header)
    if match_signature:
        patched[15:47] = key_file[30:62]
    patched[67:83] = iv
    backup = tmp_path / name
    backup.write_bytes(bytes(patched) + body)
    key_path = tmp_path / "encrypted_backup.key"
    key_path.write_bytes(key_file)
    return str(backup), str(key_path)


def write_crypt14_at(
    tmp_path,
    body: bytes,
    *,
    iv_offset: int,
    data_offset: int,
    iv: bytes = SYNTH_IV,
    key_file: bytes = SYNTH_KEY_FILE,
    name: str = "msgstore.db.crypt14",
):
    """Write a crypt14 whose IV and ciphertext sit at chosen offsets.

    The header is *data_offset* bytes long and carries the key file's
    signature at [15:47] and the IV at ``[iv_offset:iv_offset + 16]``.
    Header geometry varies per WhatsApp build, which is exactly why
    ``decrypt_crypt14`` searches a grid of offset pairs.

    *iv_offset* must keep the IV clear of the signature slot [15:47]:
    overlapping them would corrupt the signature and the file would be
    rejected for the wrong reason.
    """
    assert iv_offset >= 47 or iv_offset + 16 <= 15, (
        "IV slot [%d:%d] would overwrite the signature slot [15:47]"
        % (iv_offset, iv_offset + 16)
    )
    assert iv_offset + 16 <= data_offset, "the IV must live inside the header"
    header = bytearray(synth_bytes(data_offset, seed=data_offset * 1000 + iv_offset))
    header[0:2] = b"\x08\x00"
    header[15:47] = key_file[30:62]
    header[iv_offset:iv_offset + 16] = iv
    backup = tmp_path / name
    backup.write_bytes(bytes(header) + body)
    key_path = tmp_path / "boundary.key"
    key_path.write_bytes(key_file)
    return str(backup), str(key_path)


def gcm_crypt14_body(plain: bytes, *, corrupt_tag: bool = False) -> bytes:
    """``[ciphertext][tag 16][trailer 16]`` -- the reference GCM variant."""
    ciphertext, tag = gcm_seal(
        plain, SYNTH_CRYPT14_AES_KEY, SYNTH_IV, corrupt_tag=corrupt_tag
    )
    return ciphertext + tag + SYNTH_TRAILER


def cbc_crypt14_body(plain: bytes) -> bytes:
    """AES-256-CBC over *plain* (already a whole number of blocks)."""
    return AES.new(SYNTH_CRYPT14_AES_KEY, AES.MODE_CBC, SYNTH_IV).encrypt(plain)


def write_file(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def open_sqlite_bytes(db: bytes, tmp_path, name: str = "reopened.db"):
    """Write *db* out and read its rows back, proving it still works."""
    path = tmp_path / name
    path.write_bytes(db)
    con = sqlite3.connect(str(path))
    try:
        return con.execute(
            "SELECT key_remote_jid, key_id, data, timestamp"
            " FROM messages ORDER BY _id"
        ).fetchall()
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Fixture sanity: the synthetic headers really have the documented layout
# ---------------------------------------------------------------------------

def test_synthetic_crypt15_header_matches_documented_layout():
    assert len(SYNTH_CRYPT15_HEADER) == 137
    assert _read_varint(SYNTH_CRYPT15_HEADER) == (135, 2)
    assert SYNTH_CRYPT15_HEADER[2:8] == CRYPT15_PROTO_PREFIX
    blob = build_crypt15_from_db(SQLITE_DB)
    assert blob[8:24] == SYNTH_IV          # IV lands in the documented slot
    assert blob[-16:] == SYNTH_TRAILER


def test_synthetic_crypt14_header_matches_documented_layout(tmp_path):
    assert len(SYNTH_CRYPT14_HEADER) == 196
    assert _read_varint(SYNTH_CRYPT14_HEADER) == (194, 2)
    assert SYNTH_CRYPT14_HEADER[2:4] == b"\x08\x00"
    backup, key_path = write_crypt14(tmp_path, gcm_crypt14_body(b"\x78\x01body"))
    raw = Path(backup).read_bytes()
    assert raw[15:47] == SYNTH_CRYPT14_SIGNATURE
    assert raw[67:83] == SYNTH_IV
    assert Path(key_path).read_bytes()[126:158] == SYNTH_CRYPT14_AES_KEY


def test_format_constants_match_the_documented_wire_format():
    """Pinned as literals: these describe the file format, not our choices.

    Everywhere else in this file the constants are used to *build*
    fixtures, which means a fixture would silently move with a changed
    constant.  This test is the one place that refuses to move.
    """
    assert CRYPT15_MIN_SIZE == 131           # exporter's floor for a crypt15
    assert CRYPT15_TAG_SIZE == 16            # AES-GCM tag
    assert CRYPT15_TRAILER_SIZE == 16        # md5 integrity seal
    assert CRYPT15_SEAL_SIZE == 16           # same 16 bytes, correct name
    assert CRYPT15_FOOTER_SIZE == 32         # tag + seal
    assert CRYPT15_IV_PREFIX_SIZE == 6       # 08 01 1a 12 0a 10
    assert CRYPT15_IV_SIZE == 16
    assert CRYPT15_IV_PREFIX_SIZE == len(CRYPT15_PROTO_PREFIX)
    assert CRYPT14_KEY_FILE_SIZE == 158      # key / encrypted_backup.key
    assert CRYPT14_MIN_SIZE == 191           # lowest known data offset
    # ZLIB_LEVEL_DEFAULT is deliberately NOT pinned here: it is a cost
    # preference, not a wire-format fact, and the old pin on 1 encoded a
    # refuted "the stream must start 78 01" conformance rule. The format facts
    # pinned above are what a reader may rely on; the level is a knob, and
    # test_zlib_level_is_a_knob_not_a_conformance_rule proves it is one.
    assert ZLIB_LEVEL_MIN <= ZLIB_LEVEL_DEFAULT <= ZLIB_LEVEL_MAX
    # The DEFAULT VALUE is pinned, the output SHAPE is not. Those are
    # different claims: 'the stream must start 78 01' is refuted and no
    # test asserts it, while 'the cheap level is what we pay by default'
    # is a deliberate cost choice on a 288 MB store and must not drift
    # silently. Measured: with only the range assertion above, a quiet
    # 1 -> 6 edit passed the whole suite.
    assert ZLIB_LEVEL_DEFAULT == 1  # cost preference, NOT conformance
    assert CRYPT14_KNOWN_OFFSETS == (
        (67, 191), (67, 190), (66, 99), (67, 193),
        (67, 194), (67, 158), (67, 196),
    )


def test_this_file_contains_no_key_shaped_literal():
    """Guard rail: no 64-hex-char password literal may appear in this file.

    The synthetic password is deliberately written as a 32-char pattern
    doubled at runtime, so a bare 64-hex literal here would be a red
    flag.  The only 64-hex literals allowed are the two known-answer
    *derived* main keys -- digests of the synthetic password, not
    passwords that open anything.
    """
    source = Path(__file__).read_text(encoding="utf-8")
    hex64 = r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"
    literals = set(re.findall(hex64, source))
    assert literals == {SYNTH_MAIN_KEY.hex(), WRONG_MAIN_KEY.hex()}
    assert len(SYNTH_E2E_KEY_HEX) == 64
    assert SYNTH_E2E_KEY_HEX not in source
    assert SYNTH_E2E_KEY_HEX != WRONG_E2E_KEY_HEX


# ---------------------------------------------------------------------------
# varint helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value", [0, 1, 127, 128, 135, 158, 191, 194, 196, 255, 300, 16383, 16384, 2 ** 28]
)
def test_varint_roundtrip(value):
    encoded = _encode_varint(value)
    assert _read_varint(encoded) == (value, len(encoded))


def test_varint_known_encodings():
    assert _encode_varint(135) == b"\x87\x01"      # crypt15 header length
    assert _encode_varint(194) == b"\xc2\x01"      # crypt14 header length
    assert _encode_varint(16) == b"\x10"           # single-byte form
    assert _read_varint(b"\x87\x01") == (135, 2)
    assert _read_varint(b"\x10") == (16, 1)
    assert _read_varint(b"\xff\x01") == (255, 2)


def test_varint_reads_from_a_non_zero_offset():
    assert _read_varint(b"\xaa\xbb" + b"\x87\x01" + b"junk", 2) == (135, 2)


@pytest.mark.parametrize(
    "blob",
    [
        b"",                 # nothing to read
        b"\x80",             # continuation bit set, buffer exhausted
        b"\x80" * 9,         # still exhausted
        b"\x80" * 10,        # hits the 10-byte guard exactly
        b"\x80" * 12,        # overlong varint
        # A *terminated* 11-byte varint. This is the only input that pins the
        # `consumed < 10` guard itself: every case above runs out of buffer
        # at the same point whether the limit is 10 or 11, so widening the
        # guard left them all green. Protobuf's maximum varint is 10 bytes,
        # so an 11th continuation must be refused rather than decoded.
        b"\x80" * 10 + b"\x01",
    ],
)
def test_varint_truncated_or_overlong_raises(blob):
    with pytest.raises(ValueError, match="truncated varint"):
        _read_varint(blob)


def test_default_reference_header_is_synthetic_and_keeps_its_geometry():
    """Provenance + geometry guard on the fallback crypt15 header.

    The constant this asserts on was originally 113 bytes copied verbatim out
    of a real ``msgstore.db.crypt15``, and a real crypt15 header carries TWO
    account-identifying length-delimited fields: field 1 is the app build
    string and field 3 is the ``jid_suffix``, i.e. digits of the account's own
    phone number. In a public repository that is personal data sitting in a
    production module, so it is now assembled from named placeholders.

    This test fails if anyone pastes a capture back in -- the two fields must
    stay placeholders -- and separately pins the geometry the rest of the
    module depends on (137-byte header, 2-byte varint, IV at [8:24]).
    """
    suffix = decryptor_module._CRYPT15_HEADER_SUFFIX

    # --- geometry (what encrypt_crypt15 and detect_format rely on) ---
    assert len(suffix) == 113
    header = (
        decryptor_module._encode_varint(
            len(decryptor_module._CRYPT15_HEADER_PREFIX) + 16 + len(suffix)
        )
        + decryptor_module._CRYPT15_HEADER_PREFIX
        + bytes(16)
        + suffix
    )
    assert len(header) == 137
    value, consumed = _read_varint(header, 0)
    assert (value, consumed) == (135, 2), "2-byte varint keeps the IV at [8:24]"
    assert consumed + CRYPT15_IV_PREFIX_SIZE == 8

    # --- provenance: the two account-bearing fields are placeholders ---
    assert decryptor_module._PLACEHOLDER_BUILD == b"0.0.0.0000"
    assert decryptor_module._PLACEHOLDER_JID_SUFFIX == b"00"
    # A jid_suffix is phone digits; a placeholder must not look like a real
    # subscriber fragment, and a build string must not look like a release.
    assert set(decryptor_module._PLACEHOLDER_JID_SUFFIX) == {ord("0")}
    assert set(decryptor_module._PLACEHOLDER_BUILD) <= {ord("0"), ord(".")}
    # The flag tail is varints only: no ASCII text can hide in it.
    assert not re.search(rb"[0-9]{3,}", decryptor_module._CRYPT15_FLAG_TAIL), (
        "the flag tail must stay generic varints, not captured text"
    )


def test_crypt15_minimum_size_boundary_is_exact(tmp_path):
    """``len(data) < CRYPT15_MIN_SIZE`` must reject 130 and admit 131.

    The suite tested 130 and never 131, so flipping the comparison to
    ``<=`` was invisible: a file of exactly the minimum size would then be
    rejected with the wrong reason ("must be at least 131 bytes") instead of
    being carried forward and failing on its real defect. The assertion is
    therefore on WHICH message comes back, not merely that it raises.
    """
    decryptor = Decryptor()
    below = write_file(tmp_path, "below.crypt15", bytes(CRYPT15_MIN_SIZE - 1))
    with pytest.raises(DecryptionFailedError, match="at least 131 bytes"):
        decryptor.decrypt_crypt15(below, SYNTH_E2E_KEY_HEX)

    at_floor = write_file(tmp_path, "atfloor.crypt15", bytes(CRYPT15_MIN_SIZE))
    with pytest.raises(DecryptionFailedError) as excinfo:
        decryptor.decrypt_crypt15(at_floor, SYNTH_E2E_KEY_HEX)
    assert "at least 131 bytes" not in str(excinfo.value), (
        "a 131-byte file passed the size floor, so it must fail for its "
        "actual defect, not for being too small"
    )


# ---------------------------------------------------------------------------
# Key parsing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [None, b"ab" * 32, bytearray(32), 12345, ["de", "ad"]])
def test_parse_key_hex_rejects_non_strings(bad):
    with pytest.raises(InvalidKeyError, match="64-character hex string"):
        _parse_key_hex(bad)


@pytest.mark.parametrize(
    "bad", ["zz" * 32, "not hex at all" + "0" * 50, "0" * 63 + "g"]
)
def test_parse_key_hex_rejects_non_hex(bad):
    with pytest.raises(InvalidKeyError, match="not valid hex"):
        _parse_key_hex(bad)


@pytest.mark.parametrize("bad", ["", "ab", "ab" * 16, "ab" * 31, "ab" * 33])
def test_parse_key_hex_rejects_wrong_length(bad):
    with pytest.raises(InvalidKeyError, match="64 hex characters"):
        _parse_key_hex(bad)


def test_parse_key_hex_accepts_surrounding_whitespace():
    assert _parse_key_hex("  \t" + SYNTH_E2E_KEY_HEX + " \n") == bytes.fromhex(
        SYNTH_E2E_KEY_HEX
    )


def test_parse_key_hex_is_case_insensitive():
    assert _parse_key_hex(SYNTH_E2E_KEY_HEX.upper()) == bytes.fromhex(SYNTH_E2E_KEY_HEX)


def test_parse_key_hex_counts_the_key_not_the_whitespace():
    """The length complaint must describe the key the user actually typed.

    ``bytes.fromhex`` ignores ASCII whitespace by itself, so the only
    observable job of the ``strip()`` is this error message: a pasted key
    padded with spaces must not be reported as longer than it is.
    """
    with pytest.raises(InvalidKeyError, match=r"got 4 characters"):
        _parse_key_hex("   abcd \n ")
    with pytest.raises(InvalidKeyError, match=r"got 62 characters"):
        _parse_key_hex("\t" + "ab" * 31 + "  ")


# ---------------------------------------------------------------------------
# Key derivation (the HKDF-style HMAC-SHA256 chain)
# ---------------------------------------------------------------------------

def test_derive_main_enc_key_matches_known_answers():
    """Pinned digests: the chain cannot change without this failing."""
    assert _derive_main_enc_key(bytes.fromhex(SYNTH_E2E_KEY_HEX)) == SYNTH_MAIN_KEY
    assert _derive_main_enc_key(bytes.fromhex(WRONG_E2E_KEY_HEX)) == WRONG_MAIN_KEY


def test_derive_main_enc_key_matches_the_documented_stdlib_chain():
    for key_hex in (SYNTH_E2E_KEY_HEX, WRONG_E2E_KEY_HEX):
        assert _derive_main_enc_key(
            bytes.fromhex(key_hex)
        ) == derive_main_key_independently(key_hex)


def test_derive_main_enc_key_is_32_bytes_and_key_dependent():
    assert len(SYNTH_MAIN_KEY) == 32
    assert SYNTH_MAIN_KEY != WRONG_MAIN_KEY
    assert SYNTH_MAIN_KEY != bytes.fromhex(SYNTH_E2E_KEY_HEX)   # not the input


# ---------------------------------------------------------------------------
# zlib / SQLite payload helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "blob,expected",
    [
        (b"", False),              # too short
        (b"\x78", False),          # one byte only
        (b"\x78\x01", True),       # level 1 (the acceptance recipe)
        (b"\x78\x9c", True),       # level 6 (still a zlib header)
        (b"\x78\xda", True),       # level 9
        (b"\x79\x01", False),      # wrong CMF
        (b"\x00\x78", False),      # 0x78 in the wrong position
    ],
)
def test_looks_like_zlib(blob, expected):
    assert _looks_like_zlib(blob) is expected


def test_inflate_rejects_a_non_zlib_payload():
    with pytest.raises(ValueError, match="not a zlib stream"):
        _inflate_to_sqlite(b"PK\x03\x04 definitely not zlib")


def test_inflate_rejects_a_corrupt_zlib_payload():
    with pytest.raises(ValueError, match="zlib decompression failed"):
        _inflate_to_sqlite(b"\x78\x01" + b"\xff" * 32)


def test_inflate_rejects_a_non_sqlite_payload():
    with pytest.raises(ValueError, match="not a SQLite database"):
        _inflate_to_sqlite(zlib.compress(b"plain text, not a database", 1))


def test_inflate_accepts_a_real_sqlite_payload():
    assert _inflate_to_sqlite(zlib.compress(SQLITE_DB, 1)) == SQLITE_DB
    assert _inflate_to_sqlite(zlib.compress(SQLITE_DB, 9)) == SQLITE_DB


@pytest.mark.parametrize("bad", [b"", b"\x00" * 15, b"\x00" * 17, b"\x00" * 31])
def test_pkcs7_unpad_rejects_non_block_sizes(bad):
    with pytest.raises(ValueError, match="not a CBC block"):
        _pkcs7_unpad(bad)


@pytest.mark.parametrize(
    "bad",
    [
        b"\x00" * 16,              # pad byte 0 -> below range
        b"\x00" * 15 + b"\x11",    # pad byte 17 -> above range
        b"A" * 14 + b"\x00\x02",   # claims 2, but the run does not match
        b"A" * 15 + b"\x10",       # claims a full block that is not there
    ],
)
def test_pkcs7_unpad_rejects_bad_padding(bad):
    with pytest.raises(ValueError, match="bad PKCS#7 padding"):
        _pkcs7_unpad(bad)


def test_pkcs7_unpad_rejects_a_pad_byte_above_the_block_size():
    """PKCS#7 over AES allows 1..16; a self-consistent 17 must still fail.

    17 trailing ``0x11`` bytes satisfy the "the run matches the pad byte"
    half of the check, so only the upper bound stops a 17-byte
    over-strip.  Without it this input would silently lose a byte of
    plaintext.
    """
    data = b"A" * 15 + bytes([17]) * 17
    assert len(data) % 16 == 0
    assert data[-17:] == bytes([17]) * 17       # the run really is consistent
    with pytest.raises(ValueError, match="bad PKCS#7 padding"):
        _pkcs7_unpad(data)


@pytest.mark.parametrize("pad", list(range(1, 17)))
def test_pkcs7_unpad_strips_every_valid_pad_length(pad):
    """Each of the 16 legal pad lengths, including the 1-byte boundary."""
    body = b"A" * (32 - pad)
    assert _pkcs7_unpad(body + bytes([pad]) * pad) == body


def test_pkcs7_unpad_strips_valid_padding():
    assert _pkcs7_unpad(b"A" * 14 + b"\x02\x02") == b"A" * 14
    assert _pkcs7_unpad(bytes([16]) * 16) == b""           # whole-block padding
    assert _pkcs7_unpad(pkcs7(b"x" * 20)) == b"x" * 20
    assert _pkcs7_unpad(b"A" * 15 + b"\x01") == b"A" * 15  # single-byte pad


# ---------------------------------------------------------------------------
# detect_format
# ---------------------------------------------------------------------------

def test_detect_format_crypt15_by_content(tmp_path):
    blob = build_crypt15_from_db(SQLITE_DB)
    # Content sniffing wins: the name says nothing about the format.
    path = write_file(tmp_path, "store.db", blob)
    assert Decryptor().detect_format(path) == "crypt15"


def test_detect_format_crypt14_by_content(tmp_path):
    backup, _key = write_crypt14(
        tmp_path, gcm_crypt14_body(zlib.compress(SQLITE_DB, 1)), name="store.bin"
    )
    assert Decryptor().detect_format(backup) == "crypt14"


def test_detect_format_plaintext_sqlite(tmp_path):
    path = write_file(tmp_path, "msgstore.db", SQLITE_DB)
    assert Decryptor().detect_format(path) == "plaintext"
    # A ".crypt15" name must not override real SQLite magic.
    assert Decryptor().detect_format(
        write_file(tmp_path, "mislabelled.crypt15", SQLITE_DB)
    ) == "plaintext"


def test_detect_format_missing_file_is_unknown(tmp_path):
    assert Decryptor().detect_format(str(tmp_path / "nope.crypt15")) == "unknown"


def test_detect_format_directory_is_unknown(tmp_path):
    """A path that stats but cannot be opened must not raise."""
    assert Decryptor().detect_format(str(tmp_path)) == "unknown"


def test_detect_format_file_shorter_than_eight_bytes(tmp_path):
    assert Decryptor().detect_format(write_file(tmp_path, "tiny.bin", b"\x87\x01")) == (
        "unknown"
    )


def test_detect_format_below_the_crypt15_minimum_size(tmp_path):
    """A fully crypt15-shaped head under CRYPT15_MIN_SIZE is not trusted.

    The header here is self-consistent -- 1-byte varint, real protobuf
    prefix, payload offset well inside the file -- so only the minimum-size
    floor stops it being reported as crypt15.
    """
    head = b"\x16" + CRYPT15_PROTO_PREFIX + SYNTH_IV      # varint 22 -> payload at 23
    blob = head + synth_bytes(CRYPT15_MIN_SIZE - 1 - len(head), seed=130)
    assert len(blob) == CRYPT15_MIN_SIZE - 1
    assert _read_varint(blob) == (22, 1)
    assert 1 + 22 < len(blob)                             # payload really is in range
    assert blob[1:7] == CRYPT15_PROTO_PREFIX
    path = write_file(tmp_path, "short.bin", blob)
    assert Decryptor().detect_format(path) == "unknown"
    # Over the floor the very same shape is accepted, so the floor is the
    # only thing doing the rejecting above.
    over = blob + synth_bytes(64, seed=131)
    assert len(over) >= CRYPT15_MIN_SIZE
    assert Decryptor().detect_format(
        write_file(tmp_path, "long.bin", over)
    ) == "crypt15"


def test_detect_format_truncated_varint_falls_back_to_the_name(tmp_path):
    """An unreadable length varint must not crash detection."""
    blob = b"\x80" * CRYPT15_MIN_SIZE          # every byte sets the continuation bit
    assert Decryptor().detect_format(
        write_file(tmp_path, "weird.bin", blob)
    ) == "unknown"
    assert Decryptor().detect_format(
        write_file(tmp_path, "weird.crypt15", blob)
    ) == "crypt15"


def test_detect_format_header_longer_than_the_file_falls_back(tmp_path):
    """varint claims a 255-byte header in a 182-byte file -> not trusted.

    The protobuf prefix is the genuine crypt15 one, so the only thing that
    can reject this file is the payload-in-range check: a header that does
    not fit inside its own file is not a header.
    """
    blob = b"\xff\x01" + CRYPT15_PROTO_PREFIX + SYNTH_IV + b"\x41" * 158
    assert _read_varint(blob) == (255, 2)
    assert blob[2:8] == CRYPT15_PROTO_PREFIX
    assert len(blob) >= CRYPT15_MIN_SIZE
    assert 2 + 255 > len(blob)              # the declared header overruns the file
    assert Decryptor().detect_format(
        write_file(tmp_path, "overlong.bin", blob)
    ) == "unknown"


def test_detect_format_unrecognised_prefix_falls_back(tmp_path):
    """Readable varint, in-range payload, but neither protobuf prefix."""
    blob = b"\x10" + b"\x99" * 200
    assert _read_varint(blob) == (16, 1)
    assert Decryptor().detect_format(
        write_file(tmp_path, "blob.bin", blob)
    ) == "unknown"


def test_detect_format_extension_fallback_for_raw_headered_files(tmp_path):
    """Pre-protobuf crypt14/15 have no content magic: the name decides."""
    filler = synth_bytes(300, seed=7)
    assert Decryptor().detect_format(
        write_file(tmp_path, "msgstore.db.crypt14", filler)
    ) == "crypt14"
    assert Decryptor().detect_format(
        write_file(tmp_path, "msgstore.db.crypt15", filler)
    ) == "crypt15"
    assert Decryptor().detect_format(
        write_file(tmp_path, "msgstore.db.crypt12", filler)
    ) == "unknown"


def test_detect_format_crypt12_is_not_claimed_as_supported(tmp_path):
    """crypt12 is out of scope: neither content nor name may claim it.

    The module only implements crypt14/crypt15; a crypt12 file must come
    back as ``unknown`` so callers refuse it instead of mis-decrypting.
    """
    # crypt12's own header is a raw 67-byte blob, not a protobuf.
    blob = bytes([0x00, 0x01]) + synth_bytes(300, seed=12)
    assert Decryptor().detect_format(
        write_file(tmp_path, "msgstore.db.crypt12", blob)
    ) == "unknown"
    assert not any("crypt12" in name for name in dir(Decryptor))


def test_detect_format_is_case_insensitive_about_extensions(tmp_path):
    filler = synth_bytes(300, seed=9)
    assert Decryptor().detect_format(
        write_file(tmp_path, "MSGSTORE.DB.CRYPT15", filler)
    ) == "crypt15"


# ---------------------------------------------------------------------------
# crypt15 decryption -- rejection paths
# ---------------------------------------------------------------------------

@pytest.fixture()
def good_crypt15(tmp_path):
    """A well-formed crypt15 file holding SQLITE_DB."""
    return write_file(tmp_path, "good.crypt15", build_crypt15_from_db(SQLITE_DB))


def test_decrypt_crypt15_rejects_a_non_string_key(good_crypt15):
    with pytest.raises(InvalidKeyError, match="64-character hex string"):
        Decryptor().decrypt_crypt15(good_crypt15, None)


def test_decrypt_crypt15_rejects_a_non_hex_key(good_crypt15):
    with pytest.raises(InvalidKeyError, match="not valid hex"):
        Decryptor().decrypt_crypt15(good_crypt15, "zz" * 32)


def test_decrypt_crypt15_rejects_a_wrong_length_key(good_crypt15):
    with pytest.raises(InvalidKeyError, match="64 hex characters"):
        Decryptor().decrypt_crypt15(good_crypt15, "abcd")


def test_decrypt_crypt15_rejects_a_file_below_the_minimum_size(tmp_path):
    path = write_file(tmp_path, "stub.crypt15", bytes(CRYPT15_MIN_SIZE - 1))
    message = "at least %d bytes" % CRYPT15_MIN_SIZE
    with pytest.raises(DecryptionFailedError, match=message):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


def test_decrypt_crypt15_rejects_a_truncated_header_varint(tmp_path):
    path = write_file(tmp_path, "badvarint.crypt15", b"\x80" * 140)
    with pytest.raises(DecryptionFailedError, match="header varint is truncated"):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


def test_decrypt_crypt15_rejects_a_payload_truncated_after_the_header(tmp_path):
    blob = b"\xc8\x01" + b"\x41" * 149          # varint 200, only 151 bytes present
    assert _read_varint(blob) == (200, 2)
    path = write_file(tmp_path, "cut.crypt15", blob)
    with pytest.raises(DecryptionFailedError, match="truncated after header"):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


def test_decrypt_crypt15_accepts_the_exact_footer_boundary(tmp_path):
    """payload_start + footer == len(data) is in range; the body is empty.

    The file is structurally valid but carries a zero-length ciphertext,
    so it must fail on the payload, not on the length arithmetic.
    """
    blob = build_crypt15(b"")
    assert len(blob) == len(SYNTH_CRYPT15_HEADER) + CRYPT15_FOOTER_SIZE
    path = write_file(tmp_path, "empty-body.crypt15", blob)
    with pytest.raises(DecryptionFailedError, match="not a zlib stream"):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


def test_decrypt_crypt15_rejects_the_wrong_key(good_crypt15):
    with pytest.raises(DecryptionFailedError, match="GCM authentication failed"):
        Decryptor().decrypt_crypt15(good_crypt15, WRONG_E2E_KEY_HEX)


def test_decrypt_crypt15_rejects_a_tampered_tag(tmp_path):
    blob = build_crypt15_from_db(SQLITE_DB, corrupt_tag=True)
    path = write_file(tmp_path, "badtag.crypt15", blob)
    with pytest.raises(DecryptionFailedError, match="GCM authentication failed"):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


def test_decrypt_crypt15_rejects_a_tampered_ciphertext(tmp_path):
    blob = bytearray(build_crypt15_from_db(SQLITE_DB))
    blob[len(SYNTH_CRYPT15_HEADER)] ^= 0xFF      # flip the first ciphertext byte
    path = write_file(tmp_path, "flipped.crypt15", bytes(blob))
    with pytest.raises(DecryptionFailedError, match="GCM authentication failed"):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


@pytest.mark.parametrize("suffix_len", [100, 50, 0, 105, 106])
def test_decrypt_crypt15_finds_the_iv_whatever_the_varint_width(tmp_path, suffix_len):
    """Cross-version geometry: the IV slot moves with the varint width.

    A header whose content is under 128 bytes has a one-byte length
    varint, which slides the IV from [8:24] to [7:23].  Reading it from
    the fixed offset produced garbage and then reported a *correct* key
    as wrong; the offset must be derived from the header itself.
    """
    header = synth_crypt15_header(suffix_len)
    expected_start = 7 if (6 + 16 + suffix_len) < 128 else 8
    assert iv_slot_start_independently(header) == expected_start
    blob = build_crypt15_from_db(SQLITE_DB, header=header)
    assert blob[expected_start:expected_start + 16] == SYNTH_IV
    path = write_file(tmp_path, "geometry.crypt15", blob)
    decryptor = Decryptor()
    assert decryptor.detect_format(path) == "crypt15"
    assert decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX) == SQLITE_DB


@pytest.mark.parametrize(
    "bad_prefix",
    [bytes(6), b"\x08\x00\x1a\x12\x0a\x10", CRYPT15_PROTO_PREFIX[::-1]],
)
def test_decrypt_crypt15_blames_the_header_not_the_password(tmp_path, bad_prefix):
    """A geometry mismatch must never be reported as a wrong key.

    The key handed in here is the right one; the header simply is not a
    message-store protobuf, so the IV slot cannot be located.  Sending
    the user to check their password would be a wrong diagnosis.
    """
    header = bytearray(SYNTH_CRYPT15_HEADER)
    header[2:8] = bad_prefix
    blob = build_crypt15_from_db(SQLITE_DB, header=bytes(header))
    path = write_file(tmp_path, "foreign-variant.crypt15", blob)
    with pytest.raises(DecryptionFailedError) as caught:
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)
    message = str(caught.value).lower()
    assert "header" in message
    assert "message-store protobuf" in message
    assert "key" not in message            # the key was correct
    assert "wrong e2e" not in message


@pytest.mark.parametrize(
    "gcm_plaintext,message",
    [
        (b"raw bytes, no zlib header at all", "not a zlib stream"),
        (b"\x78\x01" + b"\xff" * 64, "zlib decompression failed"),
        (zlib.compress(b"valid zlib, but not a database", 1), "not a SQLite database"),
    ],
    ids=["not-zlib", "corrupt-zlib", "not-sqlite"],
)
def test_decrypt_crypt15_rejects_an_authentic_but_wrong_payload(
    tmp_path, gcm_plaintext, message
):
    """The tag verifies, so the failure must come from the payload check."""
    path = write_file(tmp_path, "oddpayload.crypt15", build_crypt15(gcm_plaintext))
    with pytest.raises(DecryptionFailedError, match=message):
        Decryptor().decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)


# ---------------------------------------------------------------------------
# crypt15 re-encryption -- argument validation
# ---------------------------------------------------------------------------

def test_encrypt_crypt15_rejects_an_empty_database():
    with pytest.raises(ValueError, match="must not be empty"):
        Decryptor().encrypt_crypt15(b"", SYNTH_E2E_KEY_HEX)


def test_encrypt_crypt15_rejects_a_bad_key():
    with pytest.raises(InvalidKeyError):
        Decryptor().encrypt_crypt15(SQLITE_DB, "nope")


@pytest.mark.parametrize("bad_iv", [b"", b"\x00" * 15, b"\x00" * 17, b"\x00" * 32])
def test_encrypt_crypt15_rejects_a_wrong_length_iv(bad_iv):
    with pytest.raises(ValueError, match="IV must be 16 bytes"):
        Decryptor().encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX, iv=bad_iv)


def test_encrypt_crypt15_honours_an_explicit_iv():
    blob = Decryptor().encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX, iv=SYNTH_IV)
    assert blob[8:24] == SYNTH_IV
    # Deterministic: same IV + same key + same input -> same bytes.
    assert blob == Decryptor().encrypt_crypt15(
        SQLITE_DB, SYNTH_E2E_KEY_HEX, iv=SYNTH_IV
    )


def test_encrypt_crypt15_generates_a_fresh_iv_per_call(tmp_path):
    decryptor = Decryptor()
    first = decryptor.encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX)
    second = decryptor.encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX)
    assert first[8:24] != second[8:24]
    assert first != second
    # Both still decrypt to the same database.
    for index, blob in enumerate((first, second)):
        path = write_file(tmp_path, "fresh%d.crypt15" % index, blob)
        assert decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX) == SQLITE_DB


@pytest.mark.parametrize(
    "bad_header",
    [
        b"\x87\x01",                                      # 2 bytes: no room at all
        b"\x87\x01" + CRYPT15_PROTO_PREFIX + bytes(15),   # one byte short of 24
        b"\x16" + CRYPT15_PROTO_PREFIX + bytes(15),       # 1-byte varint, short
    ],
)
def test_encrypt_crypt15_rejects_a_short_reference_header(bad_header):
    with pytest.raises(ValueError, match="shorter than the IV slot"):
        Decryptor().encrypt_crypt15(
            SQLITE_DB, SYNTH_E2E_KEY_HEX, reference_header=bad_header
        )


def test_encrypt_crypt15_rejects_a_reference_header_without_a_length_varint():
    with pytest.raises(ValueError, match="does not start with a length varint"):
        Decryptor().encrypt_crypt15(
            SQLITE_DB, SYNTH_E2E_KEY_HEX, reference_header=b"\x80" * 12
        )


@pytest.mark.parametrize(
    "bad_prefix",
    [bytes(6), b"\x08\x00\x1a\x12\x0a\x10", CRYPT15_PROTO_PREFIX[::-1]],
)
def test_encrypt_crypt15_rejects_a_header_that_is_not_a_message_store(bad_prefix):
    """Refusing beats emitting a file decrypt_crypt15 could not read back."""
    reference = b"\x87\x01" + bad_prefix + bytes(129)
    with pytest.raises(ValueError, match="not a crypt15 message-store header"):
        Decryptor().encrypt_crypt15(
            SQLITE_DB, SYNTH_E2E_KEY_HEX, reference_header=reference
        )


def test_encrypt_crypt15_accepts_the_shortest_valid_reference_header(tmp_path):
    """Boundary: varint + 6-byte prefix + IV and nothing else (23 bytes).

    Its content is 22 bytes, so the length varint is one byte wide and the
    IV slot sits at [7:23], not at the familiar [8:24].  The file must
    still round-trip -- that is the cross-version geometry this module
    used to get wrong.
    """
    reference = _encode_varint(22) + CRYPT15_PROTO_PREFIX + bytes(16)
    assert len(reference) == 23
    assert _read_varint(reference) == (22, 1)
    decryptor = Decryptor()
    blob = decryptor.encrypt_crypt15(
        SQLITE_DB, SYNTH_E2E_KEY_HEX, reference_header=reference, iv=SYNTH_IV
    )
    assert blob[:7] == reference[:7]
    assert blob[7:23] == SYNTH_IV       # slot slid down by the 1-byte varint
    assert blob[8:24] != SYNTH_IV       # the old hardcoded slot is wrong here
    path = write_file(tmp_path, "narrow.crypt15", blob)
    assert decryptor.detect_format(path) == "crypt15"
    assert decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX) == SQLITE_DB


@pytest.mark.parametrize("bad_trailer", [b"", b"\x00" * 15, b"\x00" * 17])
def test_encrypt_crypt15_rejects_a_wrong_length_trailer(bad_trailer):
    message = "trailer must be %d bytes" % CRYPT15_TRAILER_SIZE
    with pytest.raises(ValueError, match=message):
        Decryptor().encrypt_crypt15(
            SQLITE_DB, SYNTH_E2E_KEY_HEX, trailer=bad_trailer
        )


def test_encrypt_crypt15_defaults_to_a_computed_seal_never_zeros():
    """Re-pointed: the old default of 16 zero bytes was the measured defect.

    WhatsApp 2.26.42 compares md5(file[:-16]) against file[-16:] and does
    not decrypt at all on a mismatch, so a zero tail is not a harmless
    placeholder -- it closes the importer gate.  Asserted both ways round:
    the tail is the real digest, and it is not zeros.
    """
    blob = Decryptor().encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX, iv=SYNTH_IV)
    assert blob[-CRYPT15_SEAL_SIZE:] != bytes(CRYPT15_SEAL_SIZE)
    assert blob[-CRYPT15_SEAL_SIZE:] == hashlib.md5(blob[:-CRYPT15_SEAL_SIZE]).digest()


def test_encrypt_crypt15_generated_header_has_the_documented_layout(tmp_path):
    decryptor = Decryptor()
    blob = decryptor.encrypt_crypt15(SQLITE_DB, SYNTH_E2E_KEY_HEX, iv=SYNTH_IV)
    assert blob[:2] == b"\x87\x01"                 # 2-byte varint, 135 content bytes
    assert blob[2:8] == CRYPT15_PROTO_PREFIX       # IV slot therefore starts at 8
    assert blob[8:24] == SYNTH_IV
    path = write_file(tmp_path, "generated.crypt15", blob)
    assert decryptor.detect_format(path) == "crypt15"
    assert decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX) == SQLITE_DB


# ---------------------------------------------------------------------------
# Header preservation + a FORCED (deliberately wrong) seal
#
# Re-pointed from "the acceptance recipe": zlib level 1 is no longer a
# requirement (WhatsApp's own writer emits 78 da as well as 78 01) and the
# 16-byte tail is a computed md5, not bytes to carry over from the source.
# What survives here is the part that was real -- the header is copied
# byte-identical apart from the IV slot -- plus proof that forcing the tail
# now needs allow_broken_seal=True.
# ---------------------------------------------------------------------------

def test_forced_trailer_is_honoured_and_header_is_copied_byte_identical():
    """Inspect the module's own output with independent crypto."""
    blob = Decryptor().encrypt_crypt15(
        SQLITE_DB,
        SYNTH_E2E_KEY_HEX,
        reference_header=SYNTH_CRYPT15_HEADER,
        trailer=SYNTH_TRAILER,
        iv=SYNTH_IV,
        allow_broken_seal=True,  # SYNTH_TRAILER is NOT this file's md5 seal
    )
    header_len = len(SYNTH_CRYPT15_HEADER)

    # Header byte-identical apart from the IV slot.
    assert blob[:8] == SYNTH_CRYPT15_HEADER[:8]
    assert blob[24:header_len] == SYNTH_CRYPT15_HEADER[24:]
    assert blob[8:24] == SYNTH_IV

    # The forced tail is written verbatim -- and, being a forced value rather
    # than the file's own digest, it is a BROKEN seal. That is the point of
    # the escape hatch, and the reason it has to be asked for by name.
    assert blob[-CRYPT15_SEAL_SIZE:] == SYNTH_TRAILER
    assert blob[-CRYPT15_SEAL_SIZE:] != hashlib.md5(
        blob[:-CRYPT15_SEAL_SIZE]
    ).digest()

    # The payload still decrypts and inflates under independent crypto. No
    # assertion on the zlib magic bytes: any level inflates, so pinning
    # 78 01 here would re-create the refuted conformance rule.
    ciphertext = blob[header_len:-CRYPT15_FOOTER_SIZE]
    tag = blob[-CRYPT15_FOOTER_SIZE:-CRYPT15_TRAILER_SIZE]
    assert len(tag) == CRYPT15_TAG_SIZE
    compressed = AES.new(
        derive_main_key_independently(SYNTH_E2E_KEY_HEX), AES.MODE_GCM, SYNTH_IV
    ).decrypt_and_verify(ciphertext, tag)
    assert zlib.decompress(compressed) == SQLITE_DB


def test_module_docs_state_the_importer_gate_and_claim_no_restore():
    """The one claim this project must never make again.

    Build 2.26.42 accepts the key for a correctly re-encrypted synthetic
    archive and then never finishes the import, so no docstring or
    comment in this module may say such an archive can be restored.
    """
    source = Path(decryptor_module.__file__).read_text(encoding="utf-8").lower()
    assert "importer gate" in source
    assert "unsolved research problem" in source
    assert "accept the key" in source
    for forbidden in (
        "restore works",
        "will restore",
        "can be restored onto",
        "restores onto",
        "successfully restored",
        "accepted by whatsapp and restored",
    ):
        assert forbidden not in source, forbidden


# ---------------------------------------------------------------------------
# THE ROUND-TRIP: synthetic SQLite -> crypt15 -> SQLite, byte-identical
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rows", [1, 3, 400], ids=["one-row", "small", "multi-block"])
def test_synthetic_roundtrip_is_byte_identical_and_still_a_working_database(
    tmp_path, rows
):
    """Build a tiny SQLite DB -> encrypt (synthetic key) -> decrypt -> identical.

    This is the test that actually proves the module works end to end:

    1. the database is created here by sqlite3;
    2. it is encrypted by ``Decryptor.encrypt_crypt15`` with a synthetic
       key and the acceptance recipe;
    3. the file is classified by ``detect_format`` and decrypted by
       ``Decryptor.decrypt_crypt15``;
    4. the bytes must be identical, *and* the result must still open as
       SQLite with every row readable (byte equality alone would not
       prove the database survived).

    It also checks the other direction -- a file built with independent
    crypto decrypts to the same bytes -- so neither side can hide a bug
    by being consistently wrong.
    """
    decryptor = Decryptor()
    original = make_sqlite_db(rows=rows)
    expected_rows = open_sqlite_bytes(original, tmp_path, "original.db")
    assert len(expected_rows) == rows

    # Forward: module encrypts, module decrypts.  The forced SYNTH_TRAILER
    # keeps this test's subject the crypto round-trip rather than the seal,
    # which tests/test_decryptor_seal.py owns -- hence allow_broken_seal.
    blob = decryptor.encrypt_crypt15(
        original,
        SYNTH_E2E_KEY_HEX,
        reference_header=SYNTH_CRYPT15_HEADER,
        trailer=SYNTH_TRAILER,
        allow_broken_seal=True,
    )
    path = write_file(tmp_path, "roundtrip.crypt15", blob)
    assert decryptor.detect_format(path) == "crypt15"
    decrypted = decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)
    assert decrypted == original
    assert open_sqlite_bytes(decrypted, tmp_path, "roundtrip.db") == expected_rows

    # Independent cross-check of the module's own ciphertext.
    header_len = len(SYNTH_CRYPT15_HEADER)
    compressed = AES.new(
        derive_main_key_independently(SYNTH_E2E_KEY_HEX),
        AES.MODE_GCM,
        blob[8:24],
    ).decrypt_and_verify(
        blob[header_len:-CRYPT15_FOOTER_SIZE],
        blob[-CRYPT15_FOOTER_SIZE:-CRYPT15_TRAILER_SIZE],
    )
    assert compressed[:2] == b"\x78\x01"
    assert zlib.decompress(compressed) == original

    # Reverse: independently built file, module decrypts.
    foreign = build_crypt15_from_db(original)
    foreign_path = write_file(tmp_path, "foreign.crypt15", foreign)
    assert decryptor.decrypt_crypt15(foreign_path, SYNTH_E2E_KEY_HEX) == original
    assert decryptor.decrypt_crypt15(foreign_path, SYNTH_E2E_KEY_HEX) == decrypted

    # And the wrong key never gets there.
    with pytest.raises(DecryptionFailedError):
        decryptor.decrypt_crypt15(path, WRONG_E2E_KEY_HEX)


def test_synthetic_roundtrip_survives_a_second_generation(tmp_path):
    """decrypt -> re-encrypt -> decrypt must still yield the same bytes."""
    decryptor = Decryptor()
    original = make_sqlite_db(rows=5)
    first = write_file(tmp_path, "gen1.crypt15", build_crypt15_from_db(original))
    stage1 = decryptor.decrypt_crypt15(first, SYNTH_E2E_KEY_HEX)
    second = write_file(
        tmp_path,
        "gen2.crypt15",
        decryptor.encrypt_crypt15(
            stage1,
            SYNTH_E2E_KEY_HEX,
            reference_header=SYNTH_CRYPT15_HEADER,
            trailer=SYNTH_TRAILER,
            allow_broken_seal=True,
        ),
    )
    assert decryptor.decrypt_crypt15(second, SYNTH_E2E_KEY_HEX) == original


# ---------------------------------------------------------------------------
# crypt14 -- offset search order
# ---------------------------------------------------------------------------

def test_crypt14_offset_candidates_try_known_pairs_first():
    known = len(CRYPT14_KNOWN_OFFSETS)
    assert CRYPT14_OFFSET_CANDIDATES[:known] == CRYPT14_KNOWN_OFFSETS
    assert (67, 196) in CRYPT14_KNOWN_OFFSETS            # the real-world pair
    # The bounds are pinned as literals, not read back from the module:
    # `len(candidates) == IV_LIMIT * DB_LIMIT` would shrink along with a
    # shrunken bound and prove nothing.
    assert (CRYPT14_IV_SEARCH_LIMIT, CRYPT14_DB_SEARCH_LIMIT) == (100, 200)
    assert len(CRYPT14_OFFSET_CANDIDATES) == 100 * 200
    assert len(set(CRYPT14_OFFSET_CANDIDATES)) == len(CRYPT14_OFFSET_CANDIDATES)
    assert all(
        0 <= iv < CRYPT14_IV_SEARCH_LIMIT and 0 <= db < CRYPT14_DB_SEARCH_LIMIT
        for iv, db in CRYPT14_OFFSET_CANDIDATES
    )
    # Rebuilding is deterministic (the grid depends only on constants).
    assert _build_crypt14_offset_candidates() == CRYPT14_OFFSET_CANDIDATES


def test_crypt14_minimum_size_guarantees_a_full_iv_slice():
    """The invariant that lets decrypt_crypt14 slice the IV unguarded."""
    assert CRYPT14_IV_SEARCH_LIMIT + 16 <= CRYPT14_MIN_SIZE


@pytest.mark.parametrize(
    "corner",
    ["last-cell", "max-iv-known-db", "low-iv-max-db"],
)
def test_crypt14_search_actually_reaches_the_edges_of_its_grid(tmp_path, corner):
    """The brute force must really cover the bounds it advertises.

    A file whose IV or ciphertext sits in the last row/column of the
    ``CRYPT14_IV_SEARCH_LIMIT x CRYPT14_DB_SEARCH_LIMIT`` grid only
    decrypts if the search walks that far.  Shrinking either bound would
    leave such a backup undecryptable while every other test stayed green.

    The corner offsets are literals on purpose: deriving them from the
    constants would make this test shrink along with a shrunken bound and
    prove nothing at all.
    """
    assert (CRYPT14_IV_SEARCH_LIMIT, CRYPT14_DB_SEARCH_LIMIT) == (100, 200)
    max_iv, max_db = 99, 199
    iv_offset, data_offset = {
        "last-cell": (max_iv, max_db),
        "max-iv-known-db": (max_iv, 196),
        # 47 is the lowest offset that clears the signature slot [15:47].
        "low-iv-max-db": (47, max_db),
    }[corner]
    assert (max_iv, max_db) == CRYPT14_OFFSET_CANDIDATES[-1]
    assert (iv_offset, data_offset) in CRYPT14_OFFSET_CANDIDATES
    backup, key_path = write_crypt14_at(
        tmp_path,
        gcm_crypt14_body(zlib.compress(SQLITE_DB, 1)),
        iv_offset=iv_offset,
        data_offset=data_offset,
    )
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


# ---------------------------------------------------------------------------
# crypt14 -- rejection paths
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 100, 157, 159, 256])
def test_crypt14_rejects_a_wrong_length_key_file(tmp_path, size):
    backup, _key = write_crypt14(tmp_path, gcm_crypt14_body(b"\x78\x01padding here"))
    bad_key = write_file(tmp_path, "bad.key", synth_bytes(size, seed=size + 1))
    message = "key file must be %d bytes" % CRYPT14_KEY_FILE_SIZE
    with pytest.raises(InvalidKeyError, match=message):
        Decryptor().decrypt_crypt14(backup, bad_key)


def test_crypt14_rejects_a_file_below_the_minimum_size(tmp_path):
    backup = write_file(
        tmp_path, "stub.crypt14", synth_bytes(CRYPT14_MIN_SIZE - 1, seed=190)
    )
    key_path = write_file(tmp_path, "key", SYNTH_KEY_FILE)
    message = "at least %d bytes" % CRYPT14_MIN_SIZE
    with pytest.raises(DecryptionFailedError, match=message):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_rejects_a_signature_mismatch(tmp_path):
    backup, key_path = write_crypt14(
        tmp_path,
        gcm_crypt14_body(zlib.compress(SQLITE_DB, 1)),
        match_signature=False,
    )
    with pytest.raises(InvalidKeyError, match="signature of key file and backup file"):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_minimum_size_file_skips_bodies_that_are_all_footer(tmp_path):
    """A 191-byte file leaves <= 32 body bytes at most offsets.

    Those candidates must be skipped (not crash on a slice that is only
    tag + trailer), and the search must then fail cleanly.
    """
    header = bytearray(synth_bytes(CRYPT14_MIN_SIZE, seed=191))
    header[15:47] = SYNTH_CRYPT14_SIGNATURE
    backup = write_file(tmp_path, "min.crypt14", bytes(header))
    key_path = write_file(tmp_path, "key", SYNTH_KEY_FILE)
    assert len(Path(backup).read_bytes()) == CRYPT14_MIN_SIZE
    assert (67, CRYPT14_MIN_SIZE) in CRYPT14_KNOWN_OFFSETS   # yields a 0-byte body
    with pytest.raises(DecryptionFailedError, match="any known offset pair"):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_gcm_tag_mismatch_is_not_accepted(tmp_path):
    """The GCM prefilter passes, the tag does not: must not be accepted."""
    body = gcm_crypt14_body(zlib.compress(SQLITE_DB, 1), corrupt_tag=True)
    # Prefilter sanity: the first plaintext block really does look like zlib.
    head = AES.new(SYNTH_CRYPT14_AES_KEY, AES.MODE_GCM, SYNTH_IV).decrypt(
        body[: -CRYPT15_FOOTER_SIZE][:16]
    )
    assert head[:2] == b"\x78\x01"
    backup, key_path = write_crypt14(tmp_path, body)
    with pytest.raises(DecryptionFailedError, match="any known offset pair"):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_authentic_gcm_body_that_is_not_sqlite_is_not_accepted(tmp_path):
    """Tag verifies and the payload inflates, but it is not a database."""
    body = gcm_crypt14_body(zlib.compress(b"authentic, but not a database", 1))
    backup, key_path = write_crypt14(tmp_path, body)
    with pytest.raises(DecryptionFailedError, match="any known offset pair"):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_cbc_body_with_a_misaligned_tail_is_not_accepted(tmp_path):
    """CBC head looks like zlib, but no tail split is block-aligned.

    ``len(body) % 16 == 5``, so the 0 / 32 / 66 tail splits are all
    misaligned and the variant must be abandoned, not guessed at.
    """
    body = cbc_crypt14_body(pkcs7(zlib.compress(SQLITE_DB, 1))) + b"\x5a" * 5
    assert len(body) % 16 == 5
    backup, key_path = write_crypt14(tmp_path, body)
    with pytest.raises(DecryptionFailedError, match="any known offset pair"):
        Decryptor().decrypt_crypt14(backup, key_path)


def test_crypt14_cbc_body_too_short_for_the_largest_tail_split(tmp_path):
    """A 48-byte CBC body: the 66-byte tail split leaves nothing to decrypt.

    Both usable splits carry invalid padding, so the result must be a
    clean failure rather than an exception from an empty slice.
    """
    plain = b"\x78\x01" + b"\x41" * 13 + b"\x00" + b"\x42" * 31 + b"\x00"
    assert len(plain) == 48
    body = cbc_crypt14_body(plain)
    assert CRYPT15_FOOTER_SIZE < len(body) < 66
    backup, key_path = write_crypt14(tmp_path, body)
    with pytest.raises(DecryptionFailedError, match="any known offset pair"):
        Decryptor().decrypt_crypt14(backup, key_path)


# ---------------------------------------------------------------------------
# crypt14 -- the body variants that must work
# ---------------------------------------------------------------------------

def test_crypt14_gcm_body_decrypts_at_the_known_offset(tmp_path):
    backup, key_path = write_crypt14(
        tmp_path, gcm_crypt14_body(zlib.compress(SQLITE_DB, 1))
    )
    decryptor = Decryptor()
    assert decryptor.detect_format(backup) == "crypt14"
    db = decryptor.decrypt_crypt14(backup, key_path)
    assert db == SQLITE_DB
    assert open_sqlite_bytes(db, tmp_path) == open_sqlite_bytes(
        SQLITE_DB, tmp_path, "expected.db"
    )


def test_crypt14_cbc_body_decrypts_without_a_footer(tmp_path):
    """The classic AES-256-CBC + PKCS#7 pre-E2E variant (tail split 0)."""
    body = cbc_crypt14_body(pkcs7(zlib.compress(SQLITE_DB, 1)))
    assert len(body) % 16 == 0
    backup, key_path = write_crypt14(tmp_path, body)
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


def test_crypt14_cbc_body_decrypts_behind_a_32_byte_footer(tmp_path):
    """CBC payload followed by 32 trailing bytes (tail split 32).

    The whole-body split decrypts to invalid padding, so the decrypter
    must fall through to the 32-byte split instead of giving up.
    """
    payload = pkcs7(zlib.compress(SQLITE_DB, 1))
    body = cbc_crypt14_body(payload + bytes(CRYPT15_FOOTER_SIZE))
    assert len(body) == len(payload) + CRYPT15_FOOTER_SIZE
    backup, key_path = write_crypt14(tmp_path, body)
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


def test_crypt14_cbc_body_decrypts_behind_a_66_byte_footer(tmp_path):
    """The widest documented tail split (66 bytes) must also be tried."""
    payload = pkcs7(zlib.compress(SQLITE_DB, 1))
    # 66 trailing bytes keeps body % 16 == 2, so splits 0 and 32 are
    # misaligned and only the 66-byte split can succeed.
    body = cbc_crypt14_body(payload) + b"\x5a" * 66
    assert len(body) % 16 == 2
    backup, key_path = write_crypt14(tmp_path, body)
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


def test_crypt14_gcm_body_is_preferred_over_the_cbc_fallback(tmp_path):
    """A valid GCM body must never be reinterpreted as CBC."""
    backup, key_path = write_crypt14(
        tmp_path, gcm_crypt14_body(zlib.compress(SQLITE_DB, 1))
    )
    body = Path(backup).read_bytes()[len(SYNTH_CRYPT14_HEADER):]
    cbc_head = AES.new(SYNTH_CRYPT14_AES_KEY, AES.MODE_CBC, SYNTH_IV).decrypt(body[:16])
    assert not _looks_like_zlib(cbc_head)        # the CBC reading is nonsense
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


# ---------------------------------------------------------------------------
# detect_format -> decrypt dispatch, the way callers use the module
# ---------------------------------------------------------------------------

def test_detect_then_decrypt_dispatch_covers_every_supported_format(tmp_path):
    decryptor = Decryptor()

    plain_path = write_file(tmp_path, "msgstore.db", SQLITE_DB)
    c15_path = write_file(
        tmp_path, "msgstore.db.crypt15", build_crypt15_from_db(SQLITE_DB)
    )
    c14_path, key_path = write_crypt14(
        tmp_path, gcm_crypt14_body(zlib.compress(SQLITE_DB, 1))
    )

    results = {}
    for path in (plain_path, c15_path, c14_path):
        fmt = decryptor.detect_format(path)
        if fmt == "plaintext":
            results[fmt] = Path(path).read_bytes()
        elif fmt == "crypt15":
            results[fmt] = decryptor.decrypt_crypt15(path, SYNTH_E2E_KEY_HEX)
        elif fmt == "crypt14":
            results[fmt] = decryptor.decrypt_crypt14(path, key_path)

    assert sorted(results) == ["crypt14", "crypt15", "plaintext"]
    assert all(db == SQLITE_DB for db in results.values())


def test_module_exports_are_importable():
    """Everything in __all__ must actually exist (a cheap API guard)."""
    missing = [name for name in decryptor_module.__all__
               if not hasattr(decryptor_module, name)]
    assert missing == []
    assert "Decryptor" in decryptor_module.__all__
    assert sys.modules["Utility.decryptor"] is decryptor_module
