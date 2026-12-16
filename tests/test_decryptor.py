#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for ``Utility.decryptor`` (crypt15 / crypt14 / plaintext).

All fixtures are synthesised with **independent** crypto code inside this
file (stdlib ``hmac``/``zlib`` + raw ``Cryptodome``), never through the
module under test, so the round-trip actually proves the decryptor.

Key and header material
-----------------------
Every constant comes from ``tests/fixtures/synthetic_backup`` and is
generated, not copied.  The generated crypt14/crypt15 headers reproduce
the real wire layout exactly -- same length, same length varint, same
field prefix, same signature/IV/data offsets -- while containing no real
key, no bytes from any real backup, and no account identifiers.
``test_synthetic_fixtures_match_the_real_wire_layout`` below asserts that
layout contract, so the fixtures cannot silently drift into something the
decryptor would never see in the wild.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_decryptor.py -v
"""

import hashlib
import hmac
import os
import sqlite3
import tempfile
import zlib

import pytest
from Cryptodome.Cipher import AES

from Utility.decryptor import (
    CRYPT14_KNOWN_OFFSETS,
    Decryptor,
    DecryptionFailedError,
    InvalidKeyError,
    _read_varint,
    verify_seal,
)
from tests.fixtures.synthetic_backup import (
    encode_varint,
    CRYPT14_DATA_OFFSET,
    CRYPT14_IV_SLOT,
    CRYPT14_SIGNATURE_SLOT,
    CRYPT15_HEADER_SIZE,
    CRYPT15_IV_SLOT,
    CRYPT15_PREFIX,
    SYNTHETIC_CRYPT14_HEADER,
    SYNTHETIC_CRYPT15_HEADER,
    SYNTHETIC_CRYPT15_TRAILER,
    SYNTHETIC_E2E_KEY_HEX,
    WRONG_E2E_KEY_HEX,
)


# ---------------------------------------------------------------------------
# Independent fixture builders (do NOT use Utility.decryptor)
# ---------------------------------------------------------------------------

def derive_main_key_independently(key_hex: str) -> bytes:
    """The documented HMAC chain, via stdlib ``hmac`` only."""
    key_stream = bytes.fromhex(key_hex)
    intermediate = hmac.new(b"\x00" * 32, key_stream, hashlib.sha256).digest()
    return hmac.new(intermediate, b"backup encryption\x01", hashlib.sha256).digest()


def make_sqlite_db() -> bytes:
    """A small real SQLite msgstore-ish database as raw bytes."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE messages (
            _id INTEGER PRIMARY KEY,
            key_remote_jid TEXT,
            data TEXT,
            timestamp INTEGER
        );
        INSERT INTO messages (key_remote_jid, data, timestamp) VALUES
            ('1234@s.whatsapp.net', 'hello from the fixture', 1762300000),
            ('5678@s.whatsapp.net', 'second message', 1762300001);
        """
    )
    con.commit()
    con.close()
    with open(path, "rb") as handle:
        data = handle.read()
    os.unlink(path)
    return data


def build_crypt15_bytes(db: bytes, key_hex: str, header: bytes, trailer: bytes,
                        iv: bytes = None) -> bytes:
    """Build a crypt15 file with raw Cryptodome (no module under test)."""
    iv = iv or os.urandom(16)
    hdr = bytearray(header)
    hdr[8:24] = iv
    compressed = zlib.compress(db, 1)
    cipher = AES.new(derive_main_key_independently(key_hex), AES.MODE_GCM,
                     iv, mac_len=16)
    ct, tag = cipher.encrypt_and_digest(compressed)
    return bytes(hdr) + ct + tag + trailer


def build_crypt14_key_and_file(tmp_path, body_builder):
    """Make a 158-byte key file + a crypt14 backup whose signature matches.

    ``body_builder(aes_key, iv, compressed) -> bytes`` produces the body
    that is appended after the 196-byte protobuf header.
    """
    key_file = bytearray(os.urandom(158))
    aes_key = bytes(key_file[126:158])
    iv = os.urandom(16)

    header = bytearray(SYNTHETIC_CRYPT14_HEADER)
    header[15:47] = key_file[30:62]  # signature slot
    header[67:83] = iv               # IV slot

    blob = bytes(header) + body_builder(aes_key, iv, zlib.compress(SQLITE_DB, 1))

    backup = tmp_path / "msgstore.db.crypt14"
    backup.write_bytes(blob)
    key_path = tmp_path / "encrypted_backup.key"
    key_path.write_bytes(bytes(key_file))
    return str(backup), str(key_path)


def gcm_body(aes_key, iv, compressed):
    cipher = AES.new(aes_key, AES.MODE_GCM, iv, mac_len=16)
    ct, tag = cipher.encrypt_and_digest(compressed)
    return ct + tag + os.urandom(16)  # + 16-byte trailer after the tag


def cbc_body(aes_key, iv, compressed):
    pad = 16 - (len(compressed) % 16)
    return AES.new(aes_key, AES.MODE_CBC, iv).encrypt(compressed + bytes([pad]) * pad)


SQLITE_DB = make_sqlite_db()


def write_tmp(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# ---------------------------------------------------------------------------
# Fixture contract: the synthetic headers must match the real wire layout
# ---------------------------------------------------------------------------

def test_synthetic_fixtures_match_the_real_wire_layout():
    """Pin the layout the generated fixtures claim to reproduce.

    The crypt14/crypt15 headers used below are generated rather than copied
    out of a real backup (no secret, no account data in the repo).  That is
    only equivalent if the generated bytes land on the same offsets a real
    file uses -- so assert the contract here instead of trusting the
    generator.  Each length varint is checked twice: once with the
    generator's encoder and once with the decryptor's own parser.
    """
    # Keys: structurally valid, mutually distinct, and visibly synthetic.
    assert len(SYNTHETIC_E2E_KEY_HEX) == 64
    assert len(WRONG_E2E_KEY_HEX) == 64
    assert SYNTHETIC_E2E_KEY_HEX != WRONG_E2E_KEY_HEX
    assert len(bytes.fromhex(SYNTHETIC_E2E_KEY_HEX)) == 32
    assert len(bytes.fromhex(WRONG_E2E_KEY_HEX)) == 32
    # A repeating pattern, not 32 bytes of entropy: a real key can never
    # satisfy this, so the fixture cannot regress into a live secret.
    assert len(set(SYNTHETIC_E2E_KEY_HEX)) <= 8

    # crypt15: 137 bytes = varint(135) + prefix(6) + IV(16) + suffix(113).
    assert len(SYNTHETIC_CRYPT15_HEADER) == CRYPT15_HEADER_SIZE == 137
    assert SYNTHETIC_CRYPT15_HEADER[:2] == b"\x87\x01"
    assert encode_varint(135) == b"\x87\x01"
    assert _read_varint(SYNTHETIC_CRYPT15_HEADER, 0) == (135, 2)
    assert SYNTHETIC_CRYPT15_HEADER[2:8] == CRYPT15_PREFIX
    assert (CRYPT15_IV_SLOT.start, CRYPT15_IV_SLOT.stop) == (8, 24)
    assert len(SYNTHETIC_CRYPT15_HEADER[CRYPT15_IV_SLOT]) == 16
    assert len(SYNTHETIC_CRYPT15_TRAILER) == 16

    # crypt14: 196 bytes = varint(194) + "08 00" + slots at 15/67, body 196.
    assert len(SYNTHETIC_CRYPT14_HEADER) == CRYPT14_DATA_OFFSET == 196
    assert SYNTHETIC_CRYPT14_HEADER[:2] == b"\xc2\x01"
    assert encode_varint(194) == b"\xc2\x01"
    assert _read_varint(SYNTHETIC_CRYPT14_HEADER, 0) == (194, 2)
    assert SYNTHETIC_CRYPT14_HEADER[2:4] == b"\x08\x00"
    assert (CRYPT14_SIGNATURE_SLOT.start, CRYPT14_SIGNATURE_SLOT.stop) == (15, 47)
    assert len(SYNTHETIC_CRYPT14_HEADER[CRYPT14_SIGNATURE_SLOT]) == 32
    assert (CRYPT14_IV_SLOT.start, CRYPT14_IV_SLOT.stop) == (67, 83)
    assert len(SYNTHETIC_CRYPT14_HEADER[CRYPT14_IV_SLOT]) == 16
    # The offset pair the decryptor must already know about.
    assert (CRYPT14_IV_SLOT.start, CRYPT14_DATA_OFFSET) in CRYPT14_KNOWN_OFFSETS


# ---------------------------------------------------------------------------
# detect_format
# ---------------------------------------------------------------------------

def test_detect_format_crypt15(tmp_path):
    blob = build_crypt15_bytes(SQLITE_DB, SYNTHETIC_E2E_KEY_HEX,
                               SYNTHETIC_CRYPT15_HEADER, SYNTHETIC_CRYPT15_TRAILER)
    assert Decryptor().detect_format(write_tmp(tmp_path, "msgstore.db.crypt15", blob)) == "crypt15"


def test_detect_format_crypt14(tmp_path):
    backup, _key = build_crypt14_key_and_file(tmp_path, gcm_body)
    assert Decryptor().detect_format(backup) == "crypt14"


def test_detect_format_plaintext(tmp_path):
    assert Decryptor().detect_format(
        write_tmp(tmp_path, "msgstore.db", SQLITE_DB)) == "plaintext"


def test_detect_format_unknown(tmp_path):
    assert Decryptor().detect_format(
        write_tmp(tmp_path, "random.bin", os.urandom(512) + b"SQLite format 3")) == "unknown"


def test_detect_format_extension_fallback_for_raw_crypt14(tmp_path):
    """Raw-headered (pre-protobuf) crypt14 has no content magic: filename decides."""
    assert Decryptor().detect_format(
        write_tmp(tmp_path, "msgstore.db.crypt14", os.urandom(300))) == "crypt14"
    assert Decryptor().detect_format(
        write_tmp(tmp_path, "msgstore.db.crypt15", os.urandom(300))) == "crypt15"


def test_detect_format_short_and_missing(tmp_path):
    assert Decryptor().detect_format(write_tmp(tmp_path, "tiny.bin", b"\x87\x01")) == "unknown"
    assert Decryptor().detect_format(str(tmp_path / "missing.bin")) == "unknown"


# ---------------------------------------------------------------------------
# crypt15 decrypt -> encrypt -> decrypt round-trip
# (synthetic key, synthetic reference header -- see tests/fixtures/)
# ---------------------------------------------------------------------------

def test_crypt15_roundtrip_with_synthetic_key_and_reference_header(tmp_path):
    decryptor = Decryptor()

    # 1) decrypt a fixture built independently (proves decrypt against
    #    bytes the module never produced).
    fixture = build_crypt15_bytes(SQLITE_DB, SYNTHETIC_E2E_KEY_HEX,
                                   SYNTHETIC_CRYPT15_HEADER, SYNTHETIC_CRYPT15_TRAILER)
    fixture_path = write_tmp(tmp_path, "fixture.crypt15", fixture)
    assert decryptor.decrypt_crypt15(fixture_path, SYNTHETIC_E2E_KEY_HEX) == SQLITE_DB

    # 2) re-encrypt with a byte-identical header (only the IV slot changes)
    #    and a FORCED tail, so this test stays about the crypto round-trip.
    #    The forced value is not the file's md5 seal, which is why
    #    allow_broken_seal has to be named -- see tests/test_decryptor_seal.py.
    re_encrypted = decryptor.encrypt_crypt15(
        SQLITE_DB,
        SYNTHETIC_E2E_KEY_HEX,
        reference_header=SYNTHETIC_CRYPT15_HEADER,
        trailer=SYNTHETIC_CRYPT15_TRAILER,
        allow_broken_seal=True,
    )
    out_path = write_tmp(tmp_path, "re_encrypted.crypt15", re_encrypted)

    # 3) decrypt our own output.
    assert decryptor.decrypt_crypt15(out_path, SYNTHETIC_E2E_KEY_HEX) == SQLITE_DB

    # Recipe invariants on the re-encrypted file.
    header_len = len(SYNTHETIC_CRYPT15_HEADER)
    assert re_encrypted[:8] == SYNTHETIC_CRYPT15_HEADER[:8]          # header copied
    assert re_encrypted[24:header_len] == SYNTHETIC_CRYPT15_HEADER[24:]  # byte-identical past IV
    assert re_encrypted[8:24] != SYNTHETIC_CRYPT15_HEADER[8:24]      # fresh IV
    assert re_encrypted[-16:] == SYNTHETIC_CRYPT15_TRAILER           # forced tail honoured


def test_crypt15_generated_header_roundtrip(tmp_path):
    decryptor = Decryptor()
    blob = decryptor.encrypt_crypt15(SQLITE_DB, SYNTHETIC_E2E_KEY_HEX)  # no reference header
    assert blob[:2] == b"\x87\x01"          # 2-byte varint, 135-byte content
    assert blob[2:8] == bytes.fromhex("08011a120a10")  # IV slot lands at [8:24]
    path = write_tmp(tmp_path, "generated.crypt15", blob)
    assert decryptor.detect_format(path) == "crypt15"
    assert decryptor.decrypt_crypt15(path, SYNTHETIC_E2E_KEY_HEX) == SQLITE_DB


def test_crypt15_wrong_key_is_rejected(tmp_path):
    fixture = build_crypt15_bytes(SQLITE_DB, SYNTHETIC_E2E_KEY_HEX,
                                   SYNTHETIC_CRYPT15_HEADER, SYNTHETIC_CRYPT15_TRAILER)
    path = write_tmp(tmp_path, "fixture.crypt15", fixture)
    with pytest.raises(DecryptionFailedError):
        Decryptor().decrypt_crypt15(path, WRONG_E2E_KEY_HEX)


def test_crypt15_bad_key_length_is_rejected(tmp_path):
    fixture = build_crypt15_bytes(SQLITE_DB, SYNTHETIC_E2E_KEY_HEX,
                                   SYNTHETIC_CRYPT15_HEADER, SYNTHETIC_CRYPT15_TRAILER)
    path = write_tmp(tmp_path, "fixture.crypt15", fixture)
    with pytest.raises(InvalidKeyError):
        Decryptor().decrypt_crypt15(path, "abcd")  # not 64 hex chars


# ---------------------------------------------------------------------------
# zlib level: a knob, not a conformance rule
#
# Re-pointed.  This test used to assert that the output stream starts 78 01
# and that "default level 6 would be rejected".  Both claims are refuted:
# WhatsApp's own writer emits 78 da (FLEVEL 3) on one backup and 78 01
# (FLEVEL 0) on another, FLEVEL is informational per RFC 1950 2.2, and the
# importer inflates with a bare InflaterInputStream that never reads it.
# What is asserted now is the property that actually matters -- whatever
# level is chosen, the payload inflates back to the same database.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("level", [0, 1, 6, 9, -1])
def test_any_zlib_level_round_trips_and_none_is_a_conformance_rule(tmp_path, level):
    decryptor = Decryptor()
    blob = decryptor.encrypt_crypt15(
        SQLITE_DB, SYNTHETIC_E2E_KEY_HEX,
        reference_header=SYNTHETIC_CRYPT15_HEADER,
        zlib_level=level,
    )

    # Open the encrypted payload with independent crypto (stdlib chain +
    # raw Cryptodome) and inflate it.
    main_key = derive_main_key_independently(SYNTHETIC_E2E_KEY_HEX)
    iv = blob[8:24]
    header_len = len(SYNTHETIC_CRYPT15_HEADER)
    ciphertext = blob[header_len:-32]
    tag = blob[-32:-16]
    compressed = AES.new(main_key, AES.MODE_GCM, iv).decrypt_and_verify(ciphertext, tag)

    assert zlib.decompress(compressed) == SQLITE_DB
    # The module reads the file back at every level too, and the file stays
    # sealed -- the level cannot be chosen in a way that breaks either.
    path = write_tmp(tmp_path, "level%d.crypt15" % level, blob)
    assert decryptor.decrypt_crypt15(path, SYNTHETIC_E2E_KEY_HEX) == SQLITE_DB
    assert verify_seal(blob)[0] is True


# ---------------------------------------------------------------------------
# crypt14
# ---------------------------------------------------------------------------

def test_decrypt_crypt14_gcm_body(tmp_path):
    backup, key_path = build_crypt14_key_and_file(tmp_path, gcm_body)
    assert (67, 196) in CRYPT14_KNOWN_OFFSETS  # real-world offset pair
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


def test_decrypt_crypt14_cbc_body(tmp_path):
    """The classic AES-256-CBC + PKCS#7 variant described for pre-E2E backups."""
    backup, key_path = build_crypt14_key_and_file(tmp_path, cbc_body)
    assert Decryptor().decrypt_crypt14(backup, key_path) == SQLITE_DB


def test_decrypt_crypt14_signature_mismatch(tmp_path):
    backup, _ = build_crypt14_key_and_file(tmp_path, gcm_body)
    other_key = write_tmp(tmp_path, "other.key", os.urandom(158))
    with pytest.raises(InvalidKeyError):
        Decryptor().decrypt_crypt14(backup, other_key)


def test_decrypt_crypt14_bad_key_file_length(tmp_path):
    backup, _ = build_crypt14_key_and_file(tmp_path, gcm_body)
    short_key = write_tmp(tmp_path, "short.key", os.urandom(100))
    with pytest.raises(InvalidKeyError):
        Decryptor().decrypt_crypt14(backup, short_key)
