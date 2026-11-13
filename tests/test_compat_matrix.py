#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Cross-version / cross-device compatibility matrix.

What this file is
-----------------
A matrix, not a grab-bag.  Each test is one *cell*: a (format | schema |
platform | edge-data) input crossed with the behaviour the app contracts to
produce for it.  Every fixture is **synthetic** -- built by
:mod:`tests.fixtures.wa_synth` from documented layouts plus a deterministic
byte stream.  No real backup, no real E2E key, no real phone number and no
real chat content is involved, and the fixture builders never import the
module under test, so a passing round-trip is a genuine proof.

Dimensions covered
------------------
Backup formats
    crypt12 (unsupported-by-design), crypt14 with a GCM body across **all
    seven** known ``(iv_offset, data_offset)`` geometries, crypt14 with a CBC
    body across all three documented tail splits, crypt15 at the real-world
    header geometry and at a narrower one.

Schema variants
    modern Android ``msgstore.db``; a reduced-column store with no
    ``message_media`` table; a ``message``-only store with no ``chat``/``jid``;
    the legacy flat ``messages`` store; and an older *target* whose ``message``
    table predates ``sort_id``.

Source platforms
    Android ``msgstore.db`` vs iOS ``ChatStorage.sqlite`` (``ZWAMESSAGE``),
    through both the acquisition counter and the reconciler.

Edge data
    empty DB, chats with zero messages, NULL ``key_id``, orphan messages,
    duplicate jids, unicode/emoji/RTL subjects, very long text, and a
    non-SQLite file renamed to ``.db``.

Red cells (tests that FAIL on purpose)
--------------------------------------
``TestRedProofs`` holds cells where the measured behaviour is a defect, so the
assertion states what the behaviour **should** be and the test is red until
the code is fixed.  They are not skipped, xfailed or softened -- a red proof
that is hidden is a defect that ships.  Each one names its defect id in the
docstring and is reported upstream.  Everything outside that class passes.

Run:
    cd C:\\Users\\Prekzursil\\source\\whatsapp-msgstore-viewer
    python -I -X utf8 -m pytest tests/test_compat_matrix.py -v

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.  This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
details.  You should have received a copy of the GNU General Public License
along with this program; if not, see <http://www.gnu.org/licenses/>.
"""

import sqlite3
import zlib
from pathlib import Path

import pytest

from Utility.acquisition import (
    Acquirer,
    UnsupportedFileTypeError,
    count_messages,
)
from Utility.decryptor import (
    CRYPT14_KNOWN_OFFSETS,
    CRYPT15_MIN_SIZE,
    DecryptionFailedError,
    Decryptor,
    DecryptorError,
    InvalidKeyError,
)
from Utility.reconciler import Reconciler
from tests.fixtures import wa_synth as syn

#: The decrypted plaintext every synthetic crypt backup wraps.
PAYLOAD = syn.tiny_sqlite_db()


# ===========================================================================
# Dimension 1 -- backup formats
# ===========================================================================


class TestBackupFormatDetectionMatrix:
    """``detect_format`` across every format the app can be handed."""

    def test_crypt15_real_world_geometry_is_detected_by_content(self, tmp_path):
        """137-byte header (2-byte varint): the shipped real-world shape."""
        blob = syn.build_crypt15(PAYLOAD)
        # Name it so the *content* sniffer, not the extension, must decide.
        path = syn.write_bytes(tmp_path, "anonymous-blob.bin", blob)
        assert Decryptor().detect_format(path) == "crypt15"

    @pytest.mark.parametrize("iv_offset,data_offset", CRYPT14_KNOWN_OFFSETS)
    def test_crypt14_every_known_geometry_is_detected_by_content(
        self, tmp_path, iv_offset, data_offset
    ):
        """All seven shipped header geometries sniff as crypt14, not crypt15."""
        backup, _key = syn.build_crypt14(PAYLOAD, iv_offset, data_offset)
        path = syn.write_bytes(
            tmp_path, "c14-%d-%d.bin" % (iv_offset, data_offset), backup
        )
        assert Decryptor().detect_format(path) == "crypt14"

    def test_crypt12_is_not_misclassified(self, tmp_path):
        """crypt12 is unsupported; it must never be read as crypt14/crypt15.

        Misclassifying it would send the CLI down a decrypt path that cannot
        work and blame the user's key.
        """
        backup, _key = syn.build_crypt12(PAYLOAD)
        path = syn.write_bytes(tmp_path, "msgstore.db.crypt12", backup)
        assert Decryptor().detect_format(path) == "unknown"

    def test_plaintext_sqlite_is_detected(self, tmp_path):
        path = syn.write_bytes(tmp_path, "msgstore.db", PAYLOAD)
        assert Decryptor().detect_format(path) == "plaintext"

    @pytest.mark.parametrize("kind", ["zip", "png", "text"])
    def test_non_sqlite_renamed_to_db_is_unknown(self, tmp_path, kind):
        """A renamed non-database must not be mistaken for a backup."""
        path = syn.not_a_database(tmp_path / ("renamed-%s.db" % kind), kind=kind)
        assert Decryptor().detect_format(path) == "unknown"

    @pytest.mark.parametrize(
        "name,expected",
        [("msgstore.db.crypt14", "crypt14"), ("msgstore.db.crypt15", "crypt15")],
    )
    def test_extension_fallback_for_unsniffable_content(
        self, tmp_path, name, expected
    ):
        """Raw-headered (pre-protobuf) archives are classified by filename."""
        path = syn.write_bytes(tmp_path, name, syn.det_bytes("raw-headered", 400))
        assert Decryptor().detect_format(path) == expected

    def test_below_minimum_size_is_unknown(self, tmp_path):
        """A file under the crypt15 floor cannot be a message store."""
        blob = syn.build_crypt15(PAYLOAD)[: CRYPT15_MIN_SIZE - 1]
        path = syn.write_bytes(tmp_path, "truncated.bin", blob)
        assert Decryptor().detect_format(path) == "unknown"

    def test_exactly_at_the_minimum_size_is_still_sniffed_by_content(
        self, tmp_path
    ):
        """Pins the ``>=`` in ``size >= CRYPT15_MIN_SIZE`` at the boundary.

        The cell above tests ``MIN - 1``; without this one, flipping the
        comparison to ``>`` would move the floor by a byte unnoticed.

        The fixture has to be built by hand, and the filename has to be
        neutral, for the cell to discriminate at all: truncating a normal
        crypt15 to 131 bytes leaves ``payload_start`` past EOF, so the
        sniffer declines either way -- and a ``.crypt15`` name makes the
        extension fallback answer "crypt15" even when the sniffer was
        skipped. Both of those mask the mutation. So: a *short* header
        (1-byte varint, 100 content bytes) puts ``payload_start`` at 101,
        genuinely inside a file of exactly 131 bytes, under a ``.bin`` name.
        Measured: ``>=`` -> "crypt15", ``>`` -> "unknown".
        """
        header = syn.CRYPT15_HEADER_PREFIX + bytes(16) + syn.det_bytes("h", 78)
        assert len(header) == 100
        varint = syn._encode_varint(len(header))
        assert len(varint) == 1, "a 1-byte varint is what keeps payload inside"
        blob = varint + header + syn.det_bytes("payload", 30)
        assert len(blob) == CRYPT15_MIN_SIZE == 131
        assert len(varint) + len(header) < len(blob), "payload_start < size"

        anonymous = syn.write_bytes(tmp_path, "atfloor.bin", blob)
        assert Decryptor().detect_format(anonymous) == "crypt15"
        # One byte below the floor and the same bytes are rejected outright.
        below = syn.write_bytes(tmp_path, "belowfloor.bin", blob[:-1])
        assert Decryptor().detect_format(below) == "unknown"

    def test_a_header_declaring_zero_length_is_unknown(self, tmp_path):
        """Pins ``if header_len > 0`` (mutating to ``>=`` classified this
        as crypt15). A varint of 0 describes a header with no content, which
        no real message store has."""
        blob = (
            b"\x00" + syn.CRYPT15_HEADER_PREFIX + bytes(16)
            + syn.det_bytes("z", 400)
        )
        path = syn.write_bytes(tmp_path, "zerolen.bin", blob)
        assert Decryptor().detect_format(path) == "unknown"

    def test_a_header_that_consumes_the_whole_file_is_unknown(self, tmp_path):
        """Pins ``if payload_start < size`` exactly at equality.

        This is the classic off-by-one: mutating ``<`` to ``<=`` survived the
        whole 126-cell matrix, because no cell ever constructed the case
        where the header claims every remaining byte and leaves no payload.
        Such a file is not a decryptable backup, so it must fall through to
        the filename fallback rather than being announced as crypt15.
        """
        # Pick a header_len so that varint_size + header_len == size exactly.
        body = syn.CRYPT15_HEADER_PREFIX + bytes(16) + syn.det_bytes("pad", 200)
        header_len = len(body)
        varint = syn._encode_varint(header_len)
        blob = varint + body
        assert len(varint) + header_len == len(blob), "payload_start == size"
        assert len(blob) >= CRYPT15_MIN_SIZE
        anonymous = syn.write_bytes(tmp_path, "exact.bin", blob)
        assert Decryptor().detect_format(anonymous) == "unknown"
        # One byte of payload and it IS a crypt15 -- proving the only
        # difference is the boundary, not the shape of the fixture.
        one_more = syn.write_bytes(tmp_path, "exact-plus1.bin", blob + b"\x00")
        assert Decryptor().detect_format(one_more) == "crypt15"

    def test_missing_file_is_unknown(self, tmp_path):
        assert Decryptor().detect_format(str(tmp_path / "absent.crypt15")) == "unknown"


class TestCrypt15FormatMatrix:
    """crypt15 accept / reject cells."""

    def test_accepts_real_world_geometry(self, tmp_path):
        blob = syn.build_crypt15(PAYLOAD)
        assert syn.crypt15_iv_offset() == 8, "fixture must put the IV at [8:24]"
        path = syn.write_bytes(tmp_path, "msgstore.db.crypt15", blob)
        assert Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD

    @pytest.mark.parametrize("suffix_len", [106, 113, 200, 400])
    def test_accepts_every_two_byte_varint_header_width(self, tmp_path, suffix_len):
        """Header length varies across WhatsApp builds; the IV stays at [8:24]
        for every header whose content is 128..16383 bytes."""
        assert syn.crypt15_iv_offset(suffix_len) == 8
        blob = syn.build_crypt15(
            PAYLOAD, seed="c15-%d" % suffix_len, header_suffix_len=suffix_len
        )
        path = syn.write_bytes(tmp_path, "w-%d.crypt15" % suffix_len, blob)
        assert Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD

    def test_accepts_narrow_header_where_the_iv_slides_to_seven(self, tmp_path):
        """Cross-version geometry: a header whose content is under 128 bytes has
        a **1-byte** length varint, which slides the IV from ``[8:24]`` to
        ``[7:23]``.

        A fixed ``[8:24]`` read garbage there and then blamed the password, so
        this cell pins the geometry-aware read: a file the app itself
        classifies as crypt15 must decrypt with the correct key.
        """
        narrow = syn.build_crypt15(
            PAYLOAD, seed="narrow-header", header_suffix_len=100
        )
        assert syn.crypt15_iv_offset(100) == 7, "fixture must slide the IV to [7:23]"
        path = syn.write_bytes(tmp_path, "narrow.bin", narrow)
        assert Decryptor().detect_format(path) == "crypt15"
        assert Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD

    def test_rejects_a_foreign_crypt15_variant_without_blaming_the_key(
        self, tmp_path
    ):
        """A crypt15-sized protobuf whose prefix is not the message-store one
        is a different variant, and the error must say so rather than claiming
        the password is wrong -- otherwise users rotate a correct key."""
        content = bytes.fromhex("08021a120a10") + syn.det_bytes("foreign", 129)
        blob = (
            bytes([(len(content) & 0x7F) | 0x80, len(content) >> 7])
            + content
            + syn.det_bytes("foreign/body", 200)
        )
        path = syn.write_bytes(tmp_path, "variant.crypt15", blob)
        with pytest.raises(DecryptionFailedError) as excinfo:
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)
        message = str(excinfo.value).lower()
        assert "header" in message
        assert "password" not in message or "not a bad password" in message

    def test_rejects_wrong_key(self, tmp_path):
        path = syn.write_bytes(tmp_path, "a.crypt15", syn.build_crypt15(PAYLOAD))
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.WRONG_E2E_KEY_HEX)

    def test_rejects_corrupted_authentication_tag(self, tmp_path):
        """A flipped tag bit must fail authentication, never return plaintext."""
        blob = syn.build_crypt15(PAYLOAD, corrupt_tag=True)
        path = syn.write_bytes(tmp_path, "tampered.crypt15", blob)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    @pytest.mark.parametrize("bad_key", ["", "abcd", "zz" * 32, "ab" * 31])
    def test_rejects_structurally_invalid_keys(self, tmp_path, bad_key):
        path = syn.write_bytes(tmp_path, "a.crypt15", syn.build_crypt15(PAYLOAD))
        with pytest.raises(InvalidKeyError):
            Decryptor().decrypt_crypt15(path, bad_key)

    def test_rejects_non_string_key(self, tmp_path):
        path = syn.write_bytes(tmp_path, "a.crypt15", syn.build_crypt15(PAYLOAD))
        with pytest.raises(InvalidKeyError):
            Decryptor().decrypt_crypt15(path, None)

    def test_rejects_file_below_minimum_size(self, tmp_path):
        path = syn.write_bytes(tmp_path, "short.crypt15", syn.det_bytes("s", 100))
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_rejects_truncated_after_header(self, tmp_path):
        """Header declares a payload the file does not contain."""
        blob = syn.build_crypt15(PAYLOAD)
        path = syn.write_bytes(tmp_path, "cut.crypt15", blob[:160])
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_rejects_unterminated_header_varint(self, tmp_path):
        """Ten continuation bytes is not a varint; reject, do not crash."""
        blob = b"\xff" * 10 + syn.det_bytes("junk", 400)
        path = syn.write_bytes(tmp_path, "badvarint.crypt15", blob)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_rejects_payload_that_is_not_zlib(self, tmp_path):
        """Authentication can pass while the plaintext is not a zlib stream."""
        from Cryptodome.Cipher import AES

        iv = syn.det_bytes("nozlib/iv", 16)
        content = syn.CRYPT15_HEADER_PREFIX + iv + syn.det_bytes("nozlib/h", 113)
        header = bytes([(len(content) & 0x7F) | 0x80, len(content) >> 7]) + content
        cipher = AES.new(
            syn.derive_main_key_independently(syn.SYNTH_E2E_KEY_HEX),
            AES.MODE_GCM,
            iv,
            mac_len=16,
        )
        ct, tag = cipher.encrypt_and_digest(b"NOT-A-ZLIB-STREAM" * 8)
        path = syn.write_bytes(
            tmp_path, "nozlib.crypt15", header + ct + tag + bytes(16)
        )
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_rejects_zlib_payload_that_is_not_sqlite(self, tmp_path):
        """Valid zlib that inflates to non-SQLite must still be rejected.

        Authentication passing only proves the bytes came from the key holder,
        not that they are a database.
        """
        blob = syn.build_crypt15(
            PAYLOAD,
            seed="nosqlite",
            raw_payload=zlib.compress(b"plain text, not a database", 1),
        )
        path = syn.write_bytes(tmp_path, "nosqlite.crypt15", blob)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_rejects_corrupt_zlib_payload(self, tmp_path):
        """A payload with a plausible zlib header byte but a broken stream must
        surface as a typed failure, not a raw ``zlib.error``."""
        truncated = zlib.compress(PAYLOAD, 1)[:40]
        assert truncated[0] == 0x78, "precondition: still looks like zlib"
        blob = syn.build_crypt15(
            PAYLOAD, seed="badzlib", raw_payload=truncated
        )
        path = syn.write_bytes(tmp_path, "badzlib.crypt15", blob)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)


class TestCrypt15ReEncryptMatrix:
    """Re-encryption contract (the "acceptance recipe") across inputs.

    Note: proving the *recipe* is applied is all these cells can prove.  No
    test here claims a re-encrypted synthetic archive will restore on a phone
    -- WhatsApp 2.26.42's importer accepts the key and then loops forever, so
    synthetic-archive restore remains an unsolved research problem.
    """

    def test_roundtrip_with_reference_header_and_trailer(self, tmp_path):
        decryptor = Decryptor()
        original = syn.build_crypt15(PAYLOAD)
        # 2-byte length varint + 135 content bytes (6 prefix + 16 IV + 113).
        header_len = 137
        reference_header = original[:header_len]
        trailer = original[-16:]

        out = decryptor.encrypt_crypt15(
            PAYLOAD,
            syn.SYNTH_E2E_KEY_HEX,
            reference_header=reference_header,
            trailer=trailer,
            # Forcing the source file's 16 bytes is now an explicit,
            # named-as-broken act: those bytes are an md5 seal over the
            # SOURCE file, so they cannot be this file's seal. The seal
            # itself is owned by tests/test_decryptor_seal.py.
            allow_broken_seal=True,
        )
        path = syn.write_bytes(tmp_path, "re.crypt15", out)
        assert decryptor.decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD
        assert out[-16:] == trailer, "forced tail honoured verbatim"
        assert out[24:header_len] == reference_header[24:], "header byte-identical"

    @pytest.mark.parametrize("suffix_len", [100, 113, 300])
    def test_reencrypt_roundtrip_at_every_header_geometry(
        self, tmp_path, suffix_len
    ):
        """Re-encrypting against a reference header must patch the IV at that
        header's *own* slot, so the result reads back.

        A 1-byte-varint reference header keeps its IV at ``[7:23]``; patching a
        hardcoded ``[8:24]`` would corrupt byte 7 and produce a file this very
        module could not decrypt.
        """
        decryptor = Decryptor()
        original = syn.build_crypt15(
            PAYLOAD, seed="regeom-%d" % suffix_len, header_suffix_len=suffix_len
        )
        iv_start = syn.crypt15_iv_offset(suffix_len)
        header_len = iv_start + 16 + suffix_len
        reference_header = original[:header_len]
        trailer = original[-16:]

        out = decryptor.encrypt_crypt15(
            PAYLOAD,
            syn.SYNTH_E2E_KEY_HEX,
            reference_header=reference_header,
            trailer=trailer,
            allow_broken_seal=True,  # forced source bytes, not this file's seal
        )
        path = syn.write_bytes(tmp_path, "re-%d.crypt15" % suffix_len, out)
        assert decryptor.decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD
        # Everything except the IV slot is byte-identical to the source header.
        assert out[:iv_start] == reference_header[:iv_start]
        assert out[iv_start + 16 : header_len] == reference_header[iv_start + 16 :]
        assert out[-16:] == trailer

    def test_rejects_reference_header_of_a_foreign_variant(self):
        """Refusing to write a file this module could not read back."""
        bad_content = bytes.fromhex("08021a120a10") + syn.det_bytes("bad", 129)
        bad_header = (
            bytes([(len(bad_content) & 0x7F) | 0x80, len(bad_content) >> 7])
            + bad_content
        )
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(
                PAYLOAD, syn.SYNTH_E2E_KEY_HEX, reference_header=bad_header
            )

    def test_rejects_reference_header_without_a_length_varint(self):
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(
                PAYLOAD, syn.SYNTH_E2E_KEY_HEX, reference_header=b"\xff" * 12
            )

    def test_generated_header_is_two_byte_varint(self, tmp_path):
        """Without a reference header the generated one must still put the IV
        at [8:24], or the file cannot be read back."""
        out = Decryptor().encrypt_crypt15(PAYLOAD, syn.SYNTH_E2E_KEY_HEX)
        assert out[:2] == b"\x87\x01"
        path = syn.write_bytes(tmp_path, "gen.crypt15", out)
        assert Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX) == PAYLOAD

    def test_rejects_empty_plaintext(self):
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(b"", syn.SYNTH_E2E_KEY_HEX)

    @pytest.mark.parametrize("iv_len", [0, 8, 15, 17, 32])
    def test_rejects_wrong_iv_length(self, iv_len):
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(
                PAYLOAD, syn.SYNTH_E2E_KEY_HEX, iv=bytes(iv_len)
            )

    @pytest.mark.parametrize("trailer_len", [0, 8, 15, 17, 32])
    def test_rejects_wrong_trailer_length(self, trailer_len):
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(
                PAYLOAD, syn.SYNTH_E2E_KEY_HEX, trailer=bytes(trailer_len)
            )

    def test_rejects_reference_header_shorter_than_iv_slot(self):
        with pytest.raises(ValueError):
            Decryptor().encrypt_crypt15(
                PAYLOAD, syn.SYNTH_E2E_KEY_HEX, reference_header=bytes(20)
            )


class TestCrypt14FormatMatrix:
    """crypt14 across every geometry and body variant the code documents."""

    @pytest.mark.parametrize("iv_offset,data_offset", CRYPT14_KNOWN_OFFSETS)
    def test_gcm_body_decrypts_at_every_known_geometry(
        self, tmp_path, iv_offset, data_offset
    ):
        """Each pair is a different WhatsApp build's header layout."""
        backup, key_file = syn.build_crypt14(PAYLOAD, iv_offset, data_offset)
        backup_path = syn.write_bytes(tmp_path, "msgstore.db.crypt14", backup)
        key_path = syn.write_bytes(tmp_path, "encrypted_backup.key", key_file)
        assert Decryptor().decrypt_crypt14(backup_path, key_path) == PAYLOAD

    @pytest.mark.parametrize("cbc_tail", [0, 32, 66])
    def test_cbc_body_decrypts_at_every_documented_tail_split(
        self, tmp_path, cbc_tail
    ):
        """The classic pre-E2E CBC+PKCS7 body, with each documented tail."""
        backup, key_file = syn.build_crypt14(
            PAYLOAD, 67, 196, body="cbc", cbc_tail=cbc_tail
        )
        backup_path = syn.write_bytes(tmp_path, "cbc.crypt14", backup)
        key_path = syn.write_bytes(tmp_path, "cbc.key", key_file)
        assert Decryptor().decrypt_crypt14(backup_path, key_path) == PAYLOAD

    def test_rejects_signature_mismatch(self, tmp_path):
        """A key file from a different device must be refused up front."""
        backup, _key = syn.build_crypt14(PAYLOAD, 67, 196)
        backup_path = syn.write_bytes(tmp_path, "a.crypt14", backup)
        _other, other_key = syn.build_crypt14(PAYLOAD, 67, 196, seed="other-device")
        key_path = syn.write_bytes(tmp_path, "other.key", other_key)
        with pytest.raises(InvalidKeyError):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    @pytest.mark.parametrize("key_len", [0, 100, 157, 159, 256])
    def test_rejects_wrong_key_file_length(self, tmp_path, key_len):
        """The rejection must be FOR THE LENGTH, not for something else.

        Without ``match=`` this cell passed against a broken implementation:
        neutering the length guard to ``if len(key_file) < 0`` let execution
        fall through to ``signature = key_file[30:62]``, which raises the
        *same* ``InvalidKeyError`` for a signature mismatch -- so the test
        could not tell "rejected for a wrong key-file length" from "rejected
        for an unrelated reason". Measured: that mutation left all 5 cells
        green before ``match=`` was added, and turns all 5 red after.
        """
        backup, _key = syn.build_crypt14(PAYLOAD, 67, 196)
        backup_path = syn.write_bytes(tmp_path, "a.crypt14", backup)
        key_path = syn.write_bytes(
            tmp_path, "bad.key", syn.det_bytes("badkey", key_len)
        )
        with pytest.raises(
            InvalidKeyError,
            match=r"key file must be 158 bytes, got %d\." % key_len,
        ):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    def test_rejects_undecryptable_body_with_valid_signature(self, tmp_path):
        """Signature matches, AES key does not: exhaust the offsets, then fail
        with a typed error rather than returning garbage."""
        backup, key_file = syn.build_crypt14(
            PAYLOAD, 67, 196, wrong_aes_key=True
        )
        backup_path = syn.write_bytes(tmp_path, "w.crypt14", backup)
        key_path = syn.write_bytes(tmp_path, "w.key", key_file)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    def test_rejects_file_below_minimum_size(self, tmp_path):
        _backup, key_file = syn.build_crypt14(PAYLOAD, 67, 196)
        backup_path = syn.write_bytes(
            tmp_path, "tiny.crypt14", syn.det_bytes("tiny", 190)
        )
        key_path = syn.write_bytes(tmp_path, "k.key", key_file)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    @pytest.mark.parametrize("body", ["gcm", "cbc"])
    def test_rejects_authenticated_body_that_is_not_a_database(
        self, tmp_path, body
    ):
        """A body that decrypts and inflates cleanly but is not SQLite must be
        refused rather than handed on as a "database".

        This is the cell that separates "the MAC checked out" from "this is a
        msgstore", for both body variants.
        """
        backup, key_file = syn.build_crypt14(
            b"this inflates fine but is not a database" * 4,
            67,
            196,
            body=body,
            seed="foreign-payload",
        )
        backup_path = syn.write_bytes(tmp_path, "foreign.crypt14", backup)
        key_path = syn.write_bytes(tmp_path, "foreign.key", key_file)
        with pytest.raises(DecryptionFailedError):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    def test_key_file_path_that_does_not_exist_is_refused(self, tmp_path):
        backup, _key = syn.build_crypt14(PAYLOAD, 67, 196)
        backup_path = syn.write_bytes(tmp_path, "a.crypt14", backup)
        with pytest.raises(OSError):
            Decryptor().decrypt_crypt14(backup_path, str(tmp_path / "absent.key"))


class TestCrypt12UnsupportedMatrix:
    """crypt12 is out of scope for the decryptor; prove it fails *safely*.

    The fixture is a genuinely well-formed crypt12 (GCM over zlib(sqlite) under
    the key file's own AES key), so these cells show a missing-format gap, not
    a reaction to noise.
    """

    def test_crypt15_path_rejects_crypt12_with_typed_error(self, tmp_path):
        backup, _key = syn.build_crypt12(PAYLOAD)
        path = syn.write_bytes(tmp_path, "msgstore.db.crypt12", backup)
        with pytest.raises(DecryptorError):
            Decryptor().decrypt_crypt15(path, syn.SYNTH_E2E_KEY_HEX)

    def test_crypt14_path_rejects_crypt12_with_typed_error(self, tmp_path):
        """crypt12 puts the key signature at [3:35], crypt14 at [15:47], so the
        crypt14 reader cannot authenticate a crypt12 even with its real key."""
        backup, key_file = syn.build_crypt12(PAYLOAD)
        backup_path = syn.write_bytes(tmp_path, "msgstore.db.crypt12", backup)
        key_path = syn.write_bytes(tmp_path, "c12.key", key_file)
        with pytest.raises(DecryptorError):
            Decryptor().decrypt_crypt14(backup_path, key_path)

    def test_crypt12_is_accepted_for_import_but_not_counted(self, tmp_path):
        """Acquisition treats any ``.cryptNN`` as an opaque archive: it is
        imported, counted as 0, and the warning says why."""
        backup, _key = syn.build_crypt12(PAYLOAD)
        path = syn.write_bytes(tmp_path, "msgstore.db.crypt12", backup)
        result = Acquirer().import_manual(path)
        assert result.source_type == "manual"
        assert result.message_count == 0
        assert any("encrypted crypt archive" in w for w in result.warnings)


# ===========================================================================
# Dimension 2 -- schema variants
# ===========================================================================


def _modern_source(path, subject="Alice", text="hello"):
    """A minimal modern-schema source: one chat, one message, one media row."""
    return syn.android_modern_store(
        path,
        jids=[(1, syn.ALICE, "alice")],
        chats=[(1, 1, subject, 0)],
        messages=[(1, 1, "K1", 0, 1000, text, 1, 1)],
        media=[(1, 1, "/WhatsApp/Media/synthetic.jpg", 4096)],
    )


class TestSchemaVariantMatrix:
    """Modern vs reduced vs partial schemas through the reconciler."""

    def test_modern_schema_full_fidelity(self, tmp_path):
        """The baseline cell: everything present, everything carried over."""
        src = _modern_source(tmp_path / "modern.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "modern")
        assert rec.verify_zero_loss([src]) is True
        rec.close()

        assert (report.inserted, report.chats_created, report.media_copied) == (1, 1, 1)
        assert syn.target_key_pairs(target) == {(syn.ALICE, "K1")}

    def test_reduced_column_schema_ingests_via_column_intersection(self, tmp_path):
        """A store with a strict column subset and no ``message_media`` table
        must still merge -- only the shared columns travel."""
        src = syn.android_reduced_store(
            tmp_path / "reduced.db",
            jids=[(1, syn.ALICE), (2, syn.GROUP)],
            chats=[(1, 1, "Alice"), (2, 2, "Grup")],
            messages=[
                (1, 1, "R1", 1, 1000, "reduced one", 1),
                (2, 2, "R2", None, 2000, "reduced two", 2),
            ],
        )
        assert "message_media" not in syn.table_names(src)

        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "reduced")
        assert rec.verify_zero_loss([src]) is True
        rec.close()

        assert (report.inserted, report.chats_created, report.media_copied) == (2, 2, 0)
        assert syn.target_key_pairs(target) == {
            (syn.ALICE, "R1"),
            (syn.GROUP, "R2"),
        }

    def test_message_only_schema_counts_every_row_as_an_orphan(self, tmp_path):
        """No ``chat``/``jid`` means no message can be attributed to a chat.

        Contract: nothing is inserted, every row is reported as an orphan, and
        the count is visible -- silence here would be data loss.
        """
        src = syn.message_only_store(
            tmp_path / "msgonly.db",
            messages=[(1, 1, "O1", "x", 1), (2, 2, "O2", "y", 2), (3, 7, "O3", "z", 3)],
        )
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(src, "message-only")
        # The proof has nothing to prove: every row is an orphan by definition,
        # and orphans are excluded by contract rather than lost.
        proof = rec.verify_zero_loss([src])
        rec.close()
        assert report.inserted == 0
        assert report.orphans_excluded == 3, "all three rows must be reported"
        assert proof is True

    def test_chats_present_but_zero_messages(self, tmp_path):
        """Chat metadata is still worth merging when no message exists yet."""
        src = syn.android_modern_store(
            tmp_path / "chatsonly.db",
            jids=[(1, syn.ALICE, "alice"), (2, syn.GROUP, "grup")],
            chats=[(1, 1, "Alice", 0), (2, 2, "Grup", 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "chats-only")
        assert rec.verify_zero_loss([src]) is True
        assert rec.gap_report(src) == []
        rec.close()
        assert (report.inserted, report.chats_created) == (0, 2)
        assert set(syn.target_subjects(target)) == {syn.ALICE, syn.GROUP}

    def test_schema_only_source_is_a_no_op(self, tmp_path):
        src = syn.schema_only_store(tmp_path / "schema.db")
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(src, "schema-only")
        assert rec.verify_zero_loss([src]) is True
        rec.close()
        assert (report.inserted, report.chats_created, report.orphans_excluded) == (
            0,
            0,
            0,
        )

    def test_blank_sqlite_source_is_a_no_op(self, tmp_path):
        """A valid SQLite file with no tables at all."""
        src = syn.blank_sqlite_store(tmp_path / "blank.db")
        assert syn.table_names(src) == set()
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(src, "blank")
        assert rec.verify_zero_loss([src]) is True
        rec.close()
        assert report.inserted == 0

    def test_chat_with_null_jid_pointer_is_skipped_not_fatal(self, tmp_path):
        """A chat row whose ``jid_row_id`` is NULL cannot be mapped; its
        messages become orphans rather than crashing the merge."""
        src = syn.android_modern_store(
            tmp_path / "nulljid.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0), (2, None, "Dangling", 0)],
            messages=[
                (1, 1, "OK1", 0, 10, "attributable", 1, 1),
                (2, 2, "BAD1", 0, 20, "chat has no jid", None, 2),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "null-jid")
        gaps = rec.gap_report(src)
        rec.close()
        assert report.inserted == 1
        assert report.orphans_excluded == 1
        assert syn.target_key_pairs(target) == {(syn.ALICE, "OK1")}
        assert [g.jid for g in gaps] == []

    def test_reconciler_bootstraps_a_target_that_does_not_exist(self, tmp_path):
        target = str(tmp_path / "deep" / "nested" / "canonical.db")
        rec = Reconciler(target)
        rec.close()
        assert {"jid", "chat", "message", "message_media"} <= set(
            syn.table_names(target)
        )

    def test_foreign_target_schema_is_refused_with_the_missing_columns_named(
        self, tmp_path
    ):
        """A pre-existing target that cannot express ``(jid, key_id)`` identity
        must be refused at construction, naming what is missing.

        ``_ensure_schema`` only creates *absent* tables, so a target carrying
        same-named tables with the wrong columns would otherwise fail deep
        inside a merge.
        """
        path = tmp_path / "foreign-target.db"
        con = sqlite3.connect(str(path))
        con.executescript(
            """
            CREATE TABLE jid (_id INTEGER PRIMARY KEY, jid_text TEXT);
            CREATE TABLE chat (_id INTEGER PRIMARY KEY, peer INTEGER);
            CREATE TABLE message (_id INTEGER PRIMARY KEY, body TEXT);
            CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY);
            """
        )
        con.commit()
        con.close()
        with pytest.raises(ValueError) as excinfo:
            Reconciler(str(path))
        message = str(excinfo.value)
        assert "raw_string" in message
        assert "jid_row_id" in message
        assert "chat_row_id" in message or "key_id" in message

    def test_sender_pointing_at_a_missing_jid_row_becomes_null(self, tmp_path):
        """A dangling ``sender_jid_row_id`` must be NULLed, never carried over
        into the target's id-space where it would point at a stranger."""
        src = syn.android_modern_store(
            tmp_path / "dangling-sender.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "D1", 0, 10, "sender 999 does not exist", 999, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src, "dangling-sender")
        rec.close()
        con = sqlite3.connect(target)
        try:
            sender = con.execute(
                "SELECT sender_jid_row_id FROM message WHERE key_id = 'D1'"
            ).fetchone()[0]
        finally:
            con.close()
        assert sender is None

    def test_sender_jid_row_without_raw_string_becomes_null(self, tmp_path):
        """A jid row that exists but carries no ``raw_string`` is unusable as a
        sender identity; it must resolve to NULL, not create a blank jid."""
        path = tmp_path / "blank-sender.db"
        con = sqlite3.connect(str(path))
        con.executescript(syn.ANDROID_MODERN_SCHEMA)
        con.execute(
            "INSERT INTO jid (_id, raw_string) VALUES (1, ?)", (syn.ALICE,)
        )
        con.execute("INSERT INTO jid (_id, raw_string) VALUES (2, NULL)")
        con.execute("INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice')")
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, sender_jid_row_id,"
            " text_data, sort_id) VALUES (1, 1, 'B1', 2, 'blank sender', 1)"
        )
        con.commit()
        con.close()

        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(str(path), "blank-sender")
        rec.close()
        con = sqlite3.connect(target)
        try:
            sender = con.execute(
                "SELECT sender_jid_row_id FROM message WHERE key_id = 'B1'"
            ).fetchone()[0]
            jid_rows = con.execute("SELECT COUNT(*) FROM jid").fetchone()[0]
        finally:
            con.close()
        assert sender is None
        assert jid_rows == 1, "no blank jid row should have been created"


class TestCrossSchemaMergeMatrix:
    """Merging *different* schema generations into one canonical store."""

    def test_modern_plus_reduced_merge_and_dedup_across_schemas(self, tmp_path):
        """Identity is ``(jid, key_id)``, so the same message arriving from a
        richer and a poorer schema must collapse to one row."""
        modern = syn.android_modern_store(
            tmp_path / "modern.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "SHARED", 0, 1000, "in both", 1, 1),
                (2, 1, "ONLY-MODERN", 0, 2000, "modern only", 1, 2),
            ],
        )
        reduced = syn.android_reduced_store(
            tmp_path / "reduced.db",
            jids=[(50, syn.ALICE)],
            chats=[(60, 50, "Alice")],
            messages=[
                (70, 60, "SHARED", 50, 1000, "in both", 1),
                (71, 60, "ONLY-REDUCED", 50, 3000, "reduced only", 2),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        first = rec.ingest(modern, "modern")
        second = rec.ingest(reduced, "reduced")
        assert rec.verify_zero_loss([modern, reduced]) is True
        rec.close()

        assert (first.inserted, first.duplicates_skipped) == (2, 0)
        assert (second.inserted, second.duplicates_skipped) == (1, 1)
        assert second.chats_created == 0, "same jid -> same canonical chat"
        assert syn.target_key_pairs(target) == {
            (syn.ALICE, "SHARED"),
            (syn.ALICE, "ONLY-MODERN"),
            (syn.ALICE, "ONLY-REDUCED"),
        }

    def test_reduced_then_modern_is_order_independent(self, tmp_path):
        """Ingest order must not change the final key set."""
        def build(prefix):
            return (
                syn.android_modern_store(
                    tmp_path / ("%s-modern.db" % prefix),
                    jids=[(1, syn.ALICE, "alice")],
                    chats=[(1, 1, "Alice", 0)],
                    messages=[(1, 1, "A", 0, 1, "a", 1, 1), (2, 1, "B", 0, 2, "b", 1, 2)],
                ),
                syn.android_reduced_store(
                    tmp_path / ("%s-reduced.db" % prefix),
                    jids=[(9, syn.ALICE)],
                    chats=[(9, 9, "Alice")],
                    messages=[(9, 9, "B", 9, 2, "b", 1), (10, 9, "C", 9, 3, "c", 2)],
                ),
            )

        modern_1, reduced_1 = build("fwd")
        rec = Reconciler(str(tmp_path / "t1.db"))
        rec.ingest(modern_1)
        rec.ingest(reduced_1)
        forward = syn.target_key_pairs(tmp_path / "t1.db")
        rec.close()

        modern_2, reduced_2 = build("rev")
        rec = Reconciler(str(tmp_path / "t2.db"))
        rec.ingest(reduced_2)
        rec.ingest(modern_2)
        reverse = syn.target_key_pairs(tmp_path / "t2.db")
        rec.close()

        assert forward == reverse
        assert forward == {(syn.ALICE, "A"), (syn.ALICE, "B"), (syn.ALICE, "C")}

    def test_full_reconcile_across_schema_generations_with_a_phone_diff(
        self, tmp_path
    ):
        """The headline cross-version journey in one call.

        Three archives of different schema generations plus a live-phone diff:
        totals, per-source reports, the zero-loss proof and the gap report must
        all agree.
        """
        modern = syn.android_modern_store(
            tmp_path / "phone-a.db",
            jids=[(1, syn.ALICE, "alice"), (2, syn.GROUP, "grup")],
            chats=[(1, 1, "Alice", 0), (2, 2, syn.EMOJI_SUBJECT, 0)],
            messages=[
                (1, 1, "A1", 0, 1000, "alice one", 1, 1),
                (2, 2, "G1", 0, 2000, "group one", 2, 2),
            ],
            media=[(2, 2, "/WhatsApp/Media/g1.jpg", 777)],
        )
        reduced = syn.android_reduced_store(
            tmp_path / "phone-b.db",
            jids=[(1, syn.ALICE), (2, syn.BOB)],
            chats=[(1, 1, "Alice"), (2, 2, "Bob")],
            messages=[
                (1, 1, "A1", 1, 1000, "alice one", 1),  # duplicate of modern
                (2, 2, "B1", 2, 3000, "bob one", 2),
            ],
        )
        third = syn.android_modern_store(
            tmp_path / "phone-c.db",
            jids=[(1, syn.CAROL, "carol")],
            chats=[(1, 1, "Carol", 0)],
            messages=[
                (1, 1, "C1", 0, 4000, "carol one", 1, 1),
                (2, 1, None, 0, 4100, "carol null key", None, 2),
                (3, 77, "ORPH", 0, 4200, "orphan", None, 3),
            ],
        )
        # The "live phone": holds A1 and one message nobody archived.
        phone = syn.android_modern_store(
            tmp_path / "live-phone.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "A1", 0, 1000, "alice one", 1, 1),
                (2, 1, "PHONE-ONLY", 0, 9000, "never archived", 1, 2),
            ],
        )

        target = str(tmp_path / "canonical.db")
        rec = Reconciler(target)
        report = rec.reconcile([modern, reduced, third], phone_path=phone)
        assert rec.verify_zero_loss([modern, reduced, third]) is True
        rec.close()

        # A1, G1, B1, C1, carol-NULL == 5; ORPH excluded.
        assert report.total_messages == 5
        assert report.total_chats == 4  # alice, group, bob, carol
        by_label = {r.source_label: r for r in report.per_source_reports}
        assert by_label["phone-a.db"].inserted == 2
        assert by_label["phone-a.db"].media_copied == 1
        assert by_label["phone-b.db"].inserted == 1
        assert by_label["phone-b.db"].duplicates_skipped == 1
        assert by_label["phone-c.db"].inserted == 2
        assert by_label["phone-c.db"].orphans_excluded == 1

        # Emoji subject survived the merge into the canonical store.
        assert syn.target_subjects(target)[syn.GROUP] == syn.EMOJI_SUBJECT

        # The phone holds one message the archive never saw, and the archive
        # holds chats the phone does not have.
        by_jid = {g.jid: g for g in report.gaps}
        assert by_jid[syn.ALICE].only_on_phone == 1
        assert by_jid[syn.ALICE].only_in_archive == 0
        assert by_jid[syn.ALICE].cause == "key_id coverage differs"
        for absent in (syn.GROUP, syn.BOB, syn.CAROL):
            assert by_jid[absent].cause == "chat absent on phone"
            assert by_jid[absent].only_on_phone == 0

    def test_target_richer_than_source_keeps_its_own_columns(self, tmp_path):
        """A canonical (wide) target ingesting a narrow source must not lose
        its extra columns -- they are simply left NULL for the new rows."""
        src = syn.android_reduced_store(
            tmp_path / "narrow.db",
            jids=[(1, syn.ALICE)],
            chats=[(1, 1, "Alice")],
            messages=[(1, 1, "N1", None, 5, "narrow", 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)  # bootstraps the full canonical schema
        rec.ingest(src)
        rec.close()
        con = sqlite3.connect(target)
        try:
            cols = {r[1] for r in con.execute("PRAGMA table_info(message)")}
            view_mode = con.execute(
                "SELECT view_mode FROM message WHERE key_id = 'N1'"
            ).fetchone()[0]
        finally:
            con.close()
        assert "view_mode" in cols, "canonical target keeps its wide schema"
        assert view_mode is None


# ===========================================================================
# Dimension 3 -- source platforms
# ===========================================================================


class TestSourcePlatformMatrix:
    """Android vs iOS store shapes, as seen by the acquisition counter."""

    def test_android_modern_counts_via_message_table(self, tmp_path):
        src = syn.android_modern_store(
            tmp_path / "msgstore.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "A1", 0, 1, "one", 1, 1),
                (2, 1, "A2", 1, 2, "two", None, 2),
            ],
        )
        assert count_messages(Path(src)) == (2, None)

    def test_android_legacy_counts_via_messages_table(self, tmp_path):
        """The legacy flat schema is counted through the plural table name."""
        src = syn.android_legacy_store(
            tmp_path / "msgstore.db",
            messages=[
                (1, syn.ALICE, "L1", 0, "legacy one", 1),
                (2, syn.ALICE, "L2", 1, "legacy two", 2),
                (3, syn.GROUP, "L3", 0, "legacy three", 3),
            ],
            chats=[(1, syn.ALICE, "Alice"), (2, syn.GROUP, "Grup")],
        )
        assert count_messages(Path(src)) == (3, None)

    def test_ios_counts_via_zwamessage_table(self, tmp_path):
        src = syn.ios_chat_storage(
            tmp_path / "ChatStorage.sqlite",
            sessions=[(1, syn.ALICE, "Alice")],
            messages=[
                (1, 1, "S1", "ios one", syn.IOS_REFERENCE_DATE + 0, 0),
                (2, 1, "S2", "ios two", syn.IOS_REFERENCE_DATE + 1, 1),
            ],
        )
        assert count_messages(Path(src)) == (2, None)

    def test_unknown_schema_is_zero_with_an_explanatory_warning(self, tmp_path):
        """A SQLite file that is not a WhatsApp store must say so, not pretend
        it holds zero messages."""
        path = tmp_path / "foreign.db"
        con = sqlite3.connect(str(path))
        con.executescript("CREATE TABLE notes (body TEXT); INSERT INTO notes VALUES('x');")
        con.commit()
        con.close()
        count, warning = count_messages(path)
        assert count == 0
        assert warning is not None and "unknown schema" in warning

    def test_non_sqlite_file_is_zero_with_a_read_warning(self, tmp_path):
        path = Path(syn.not_a_database(tmp_path / "fake.db"))
        count, warning = count_messages(path)
        assert count == 0
        assert warning is not None and "fake.db" in warning

    def test_missing_file_is_zero_with_an_open_warning(self, tmp_path):
        count, warning = count_messages(tmp_path / "absent.db")
        assert count == 0
        assert warning is not None

    @pytest.mark.parametrize(
        "builder,name",
        [
            ("android", "msgstore.db"),
            ("legacy", "msgstore.db"),
            ("ios", "ChatStorage.sqlite"),
        ],
    )
    def test_manual_import_accepts_every_platform_shape(
        self, tmp_path, builder, name
    ):
        """Manual import is the cross-platform entry point; all three shapes
        must come back with their real message count."""
        destination = tmp_path / builder / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if builder == "android":
            src = syn.android_modern_store(
                destination,
                jids=[(1, syn.ALICE, "alice")],
                chats=[(1, 1, "Alice", 0)],
                messages=[(1, 1, "A1", 0, 1, "one", 1, 1)],
            )
        elif builder == "legacy":
            src = syn.android_legacy_store(
                destination, messages=[(1, syn.ALICE, "L1", 0, "one", 1)]
            )
        else:
            src = syn.ios_chat_storage(
                destination,
                sessions=[(1, syn.ALICE, "Alice")],
                messages=[(1, 1, "S1", "one", syn.IOS_REFERENCE_DATE + 0, 0)],
            )
        result = Acquirer().import_manual(src)
        assert result.source_type == "manual"
        assert result.message_count == 1
        assert result.warnings == []

    def test_manual_import_rejects_non_sqlite_renamed_to_db(self, tmp_path):
        path = syn.not_a_database(tmp_path / "renamed.db")
        with pytest.raises(UnsupportedFileTypeError):
            Acquirer().import_manual(path)

    def test_manual_import_rejects_a_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            Acquirer().import_manual(str(tmp_path / "absent.db"))


# ===========================================================================
# Dimension 4 -- edge data
# ===========================================================================


class TestEdgeDataMatrix:
    """Data-shape edge cells that cross every version and platform."""

    def test_null_key_id_rows_are_always_inserted(self, tmp_path):
        """A NULL stanza id cannot collide, so two NULL-key messages from two
        archives must both survive."""
        first = syn.android_modern_store(
            tmp_path / "n1.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, None, 0, 100, "null one", None, 1)],
        )
        second = syn.android_modern_store(
            tmp_path / "n2.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, None, 0, 200, "null two", None, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        r1 = rec.ingest(first)
        r2 = rec.ingest(second)
        assert rec.verify_zero_loss([first, second]) is True
        rec.close()
        assert (r1.inserted, r1.duplicates_skipped) == (1, 0)
        assert (r2.inserted, r2.duplicates_skipped) == (1, 0)
        assert syn.target_texts(target) == ["null one", "null two"]

    def test_orphan_messages_are_excluded_and_counted(self, tmp_path):
        src = syn.android_modern_store(
            tmp_path / "orphans.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, "GOOD", 0, 1, "kept", 1, 1),
                (2, 404, "ORPH1", 0, 2, "no such chat", None, 2),
                (3, 405, "ORPH2", 0, 3, "no such chat either", None, 3),
                (4, None, "ORPH3", 0, 4, "null chat_row_id", None, 4),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "orphans")
        assert rec.verify_zero_loss([src]) is True
        rec.close()
        assert report.inserted == 1
        assert report.orphans_excluded == 3
        assert syn.target_key_pairs(target) == {(syn.ALICE, "GOOD")}

    def test_duplicate_jids_collapse_to_one_canonical_chat(self, tmp_path):
        """Two jid rows with the same ``raw_string`` (seen after a restore) must
        not fork the canonical chat."""
        src = syn.android_modern_store(
            tmp_path / "dupjid.db",
            jids=[(1, syn.ALICE, "alice"), (2, syn.ALICE, "alice-again")],
            chats=[(1, 1, "Alice A", 0), (2, 2, "Alice B", 0)],
            messages=[
                (1, 1, "D1", 0, 10, "from first", None, 1),
                (2, 2, "D2", 0, 20, "from second", None, 2),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "dup-jid")
        assert rec.verify_zero_loss([src]) is True
        rec.close()
        assert report.chats_created == 1
        assert report.inserted == 2
        assert syn.target_key_pairs(target) == {
            (syn.ALICE, "D1"),
            (syn.ALICE, "D2"),
        }

    def test_unicode_emoji_and_rtl_subjects_survive_the_merge(self, tmp_path):
        """Emoji, flags, combining marks and RTL text must round-trip byte-for
        byte through the chat/jid copy."""
        src = syn.android_modern_store(
            tmp_path / "unicode.db",
            jids=[(1, syn.GROUP, "grup")],
            chats=[(1, 1, syn.EMOJI_SUBJECT, 0)],
            messages=[(1, 1, "U1", 0, 1, "mesaj cu diacritice: ăîâșț", 1, 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(src, "unicode")
        rec.close()
        assert syn.target_subjects(target)[syn.GROUP] == syn.EMOJI_SUBJECT
        assert syn.target_texts(target) == ["mesaj cu diacritice: ăîâșț"]

    def test_unicode_jid_is_matched_exactly(self, tmp_path):
        """jid matching is an exact string compare, so a non-ASCII jid must
        still dedup against itself rather than forking a second chat."""
        unicode_jid = "grupul-ăîâșț@g.us"
        args = dict(
            jids=[(1, unicode_jid, "grup")],
            chats=[(1, 1, "Grup", 0)],
            messages=[(1, 1, "X1", 0, 1, "x", 1, 1)],
        )
        first = syn.android_modern_store(tmp_path / "u1.db", **args)
        second = syn.android_modern_store(tmp_path / "u2.db", **args)
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(first)
        report = rec.ingest(second)
        rec.close()
        assert (report.inserted, report.duplicates_skipped, report.chats_created) == (
            0,
            1,
            0,
        )
        assert syn.target_key_pairs(target) == {(unicode_jid, "X1")}

    @pytest.mark.parametrize("length", [10_000, 250_000])
    def test_very_long_message_text_is_not_truncated(self, tmp_path, length):
        """SQLite has no practical TEXT cap; the merge must not introduce one."""
        long_text = "ă" * length
        src = syn.android_modern_store(
            tmp_path / ("long-%d.db" % length),
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "LONG", 0, 1, long_text, 1, 1)],
        )
        target = str(tmp_path / ("t-%d.db" % length))
        rec = Reconciler(target)
        rec.ingest(src, "long-text")
        rec.close()
        stored = syn.target_texts(target)
        assert len(stored) == 1
        assert len(stored[0]) == length
        assert stored[0] == long_text

    def test_very_long_key_id_still_dedups(self, tmp_path):
        """A pathological stanza id must not silently truncate into a false
        duplicate (or a false non-duplicate)."""
        long_key = "K" * 4096
        other_key = long_key[:-1] + "Z"
        src = syn.android_modern_store(
            tmp_path / "longkey.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[
                (1, 1, long_key, 0, 1, "first", None, 1),
                (2, 1, other_key, 0, 2, "second", None, 2),
                (3, 1, long_key, 0, 3, "dup of first", None, 3),
            ],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        report = rec.ingest(src, "long-key")
        rec.close()
        assert report.inserted == 2
        assert report.duplicates_skipped == 1
        assert syn.target_key_pairs(target) == {
            (syn.ALICE, long_key),
            (syn.ALICE, other_key),
        }

    def test_non_sqlite_source_fails_with_a_database_error(self, tmp_path):
        """A renamed non-database must raise a typed SQLite error naming the
        problem, not corrupt the target."""
        src = syn.not_a_database(tmp_path / "renamed.db")
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        with pytest.raises(sqlite3.DatabaseError) as excinfo:
            rec.ingest(src, "not-a-db")
        rec.close()
        assert "not a database" in str(excinfo.value)
        # The failed ingest must not have left rows behind.
        assert syn.target_key_pairs(target) == set()

    def test_non_sqlite_target_fails_at_construction(self, tmp_path):
        src = syn.not_a_database(tmp_path / "target.db")
        with pytest.raises(sqlite3.DatabaseError):
            Reconciler(src)

    def test_ingesting_the_target_itself_is_refused(self, tmp_path):
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        with pytest.raises(ValueError):
            rec.ingest(target)
        rec.close()

    def test_missing_source_is_refused(self, tmp_path):
        rec = Reconciler(str(tmp_path / "t.db"))
        with pytest.raises(FileNotFoundError):
            rec.ingest(str(tmp_path / "absent.db"))
        rec.close()

    def test_zero_byte_file_is_treated_as_an_empty_database(self, tmp_path):
        """SQLite reads a 0-byte file as an empty DB; the merge must agree."""
        path = tmp_path / "zero.db"
        path.write_bytes(b"")
        rec = Reconciler(str(tmp_path / "t.db"))
        report = rec.ingest(str(path), "zero-byte")
        assert rec.verify_zero_loss([str(path)]) is True
        rec.close()
        assert report.inserted == 0

    def test_zero_loss_proof_is_falsifiable_across_schemas(self, tmp_path):
        """The gate must be *seen to fail*.

        A proof that only ever returns True is not a proof.  Hold one source
        back, confirm the proof reports loss, then merge it and confirm the
        proof recovers -- with the two sources on different schemas, so the
        gate is exercised across a version boundary.
        """
        merged = syn.android_modern_store(
            tmp_path / "merged.db",
            jids=[(1, syn.ALICE, "alice")],
            chats=[(1, 1, "Alice", 0)],
            messages=[(1, 1, "IN", 0, 1, "merged", 1, 1)],
        )
        held_back = syn.android_reduced_store(
            tmp_path / "held-back.db",
            jids=[(1, syn.BOB)],
            chats=[(1, 1, "Bob")],
            messages=[(1, 1, "OUT", None, 2, "never merged", 1)],
        )
        rec = Reconciler(str(tmp_path / "t.db"))
        rec.ingest(merged, "merged")
        assert rec.verify_zero_loss([merged]) is True
        assert rec.verify_zero_loss([merged, held_back]) is False, (
            "the proof must detect a source that was never merged"
        )
        rec.ingest(held_back, "late")
        assert rec.verify_zero_loss([merged, held_back]) is True
        rec.close()

    def test_gap_report_skips_chats_whose_jid_has_no_raw_string(self, tmp_path):
        """A chat pointing at a jid row with a NULL ``raw_string`` has no
        identity to diff on.

        Those messages are the orphans ``ingest`` excludes, so surfacing them
        as a gap would report a difference no merge could ever close.
        """
        phone = tmp_path / "phone.db"
        con = sqlite3.connect(str(phone))
        con.executescript(syn.ANDROID_MODERN_SCHEMA)
        con.execute("INSERT INTO jid (_id, raw_string) VALUES (1, ?)", (syn.ALICE,))
        con.execute("INSERT INTO jid (_id, raw_string) VALUES (2, NULL)")
        con.execute("INSERT INTO chat (_id, jid_row_id, subject) VALUES (1, 1, 'Alice')")
        con.execute(
            "INSERT INTO chat (_id, jid_row_id, subject) VALUES (2, 2, 'Nameless')"
        )
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, text_data, sort_id)"
            " VALUES (1, 1, 'P1', 'on phone', 1)"
        )
        con.execute(
            "INSERT INTO message (_id, chat_row_id, key_id, text_data, sort_id)"
            " VALUES (2, 2, 'NOJID', 'unidentifiable', 2)"
        )
        con.commit()
        con.close()

        rec = Reconciler(str(tmp_path / "t.db"))  # empty archive
        gaps = rec.gap_report(str(phone))
        rec.close()
        assert [g.jid for g in gaps] == [syn.ALICE]
        assert gaps[0].only_on_phone == 1
        assert gaps[0].cause == "chat absent in archive"

    def test_gap_report_against_a_legacy_phone_db_reports_no_chats(self, tmp_path):
        """``gap_report`` must survive a phone DB whose schema it cannot read
        instead of raising -- but it then has nothing to compare."""
        archive = _modern_source(tmp_path / "arch.db")
        phone = syn.android_legacy_store(
            tmp_path / "phone.db",
            messages=[(1, syn.ALICE, "P1", 0, "phone only", 1)],
        )
        target = str(tmp_path / "t.db")
        rec = Reconciler(target)
        rec.ingest(archive)
        gaps = rec.gap_report(phone)
        rec.close()
        # Archive-only chats show up; the legacy side contributes nothing.
        assert [g.jid for g in gaps] == [syn.ALICE]
        assert gaps[0].cause == "chat absent on phone"


# ===========================================================================
# Red proofs -- these FAIL until the defects they document are fixed
# ===========================================================================


class TestRedProofs:
    """Cells whose measured behaviour is wrong.

    Each assertion states the contracted behaviour, so the test is red today
    and turns green when the defect is fixed.  Nothing here is skipped or
    xfailed: a hidden red proof is a shipped defect.
    """

    def test_legacy_schema_source_must_not_be_silently_dropped(self, tmp_path):
        """DEFECT compat-1 (critical, data loss).

        A legacy Android ``messages``-schema source carrying three messages
        ingests as ``inserted=0, orphans_excluded=0`` with no exception and no
        warning, so the loss is invisible in the report.

        Contract: either the legacy schema is translated into the canonical
        store, or the ingest fails loudly.  Reporting "nothing happened" for a
        store the acquisition layer counted as 3 messages is not an option.
        """
        src = syn.android_legacy_store(
            tmp_path / "legacy-msgstore.db",
            messages=[
                (1, syn.ALICE, "L1", 0, "legacy one", 1),
                (2, syn.ALICE, "L2", 1, "legacy two", 2),
                (3, syn.GROUP, "L3", 0, "legacy three", 3),
            ],
            chats=[(1, syn.ALICE, "Alice"), (2, syn.GROUP, "Grup")],
        )
        assert count_messages(Path(src)) == (3, None), "fixture really holds 3"

        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            report = rec.ingest(src, "legacy")
        except Exception as exc:  # a loud failure satisfies the contract
            assert "schema" in str(exc).lower() or "messages" in str(exc).lower(), (
                "a refusal must name the unsupported schema, got: %r" % (exc,)
            )
            return
        finally:
            rec.close()
        assert report.inserted + report.orphans_excluded == 3, (
            "3 legacy messages were neither merged nor reported as excluded "
            "(inserted=%d, orphans_excluded=%d)"
            % (report.inserted, report.orphans_excluded)
        )

    def test_zero_loss_proof_must_not_pass_for_an_unreadable_schema(self, tmp_path):
        """DEFECT compat-2 (critical, false green).

        ``verify_zero_loss`` skips any source without a ``message`` table, so
        a legacy store whose messages were all dropped still "proves" zero
        loss.  A proof that cannot see a source must not vouch for it.
        """
        src = syn.android_legacy_store(
            tmp_path / "legacy-msgstore.db",
            messages=[
                (1, syn.ALICE, "L1", 0, "legacy one", 1),
                (2, syn.ALICE, "L2", 1, "legacy two", 2),
            ],
        )
        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            report = rec.ingest(src, "legacy")
            proof = rec.verify_zero_loss([src])
        finally:
            rec.close()
        # The proof may only say "no loss" if the messages actually landed.
        if report.inserted == 2:
            assert proof is True
        else:
            assert proof is False, (
                "verify_zero_loss returned True while only %d of 2 legacy "
                "messages reached the target" % report.inserted
            )

    def test_ios_chatstorage_source_must_not_be_silently_dropped(self, tmp_path):
        """DEFECT compat-3 (critical, data loss on the iOS path).

        An iOS ``ChatStorage.sqlite`` has no ``message`` table, so the
        reconciler ingests 0 of its ``ZWAMESSAGE`` rows and
        ``verify_zero_loss`` still returns True -- while the acquisition layer
        counted every one of them.  The iOS acquisition path therefore
        terminates in silent total loss.

        Contract: the iOS shape is either translated or refused loudly.
        """
        src = syn.ios_chat_storage(
            tmp_path / "ChatStorage.sqlite",
            sessions=[(1, syn.ALICE, "Alice"), (2, syn.GROUP, "Grup")],
            messages=[
                (1, 1, "S1", "ios one", syn.IOS_REFERENCE_DATE + 0, 0),
                (2, 1, "S2", "ios two", syn.IOS_REFERENCE_DATE + 1, 1),
                (3, 2, "S3", "ios three", syn.IOS_REFERENCE_DATE + 2, 0),
            ],
        )
        assert count_messages(Path(src)) == (3, None), "fixture really holds 3"

        rec = Reconciler(str(tmp_path / "t.db"))
        try:
            report = rec.ingest(src, "ios")
            proof = rec.verify_zero_loss([src])
        except Exception as exc:
            assert "ZWAMESSAGE" in str(exc) or "schema" in str(exc).lower(), (
                "a refusal must name the unsupported iOS schema, got: %r" % (exc,)
            )
            return
        finally:
            rec.close()
        assert report.inserted + report.orphans_excluded == 3 or proof is False, (
            "3 iOS messages were dropped with inserted=%d orphans=%d and "
            "verify_zero_loss=%r" % (report.inserted, report.orphans_excluded, proof)
        )

    def test_older_target_schema_must_fail_with_an_actionable_error(self, tmp_path):
        """DEFECT compat-4 (medium, confusing crash).

        ``Reconciler._validate_target_schema`` catches a foreign target at
        construction, but ``_TARGET_REQUIRED_COLUMNS`` deliberately omits
        ``message.sort_id`` so a read-only verify/diff still works on an older
        store.  That is the right call for verify -- but it leaves
        :meth:`ingest`, which *writes* ``sort_id`` unconditionally, raising a
        bare ``sqlite3.OperationalError: no such column: sort_id`` from deep
        inside the merge.  ``_ensure_schema`` uses ``CREATE TABLE IF NOT
        EXISTS``, so an older target is never migrated either.

        Contract: the gap belongs to ``ingest``, not to construction.  Ingest
        must either add/skip ``sort_id`` for an older target, or refuse with a
        message that says the target store is too old and what to do about it.
        """
        target = syn.target_without_sort_id(
            tmp_path / "old-canonical.db",
            jids=[(1, syn.ALICE)],
            chats=[(1, 1, "Alice")],
            messages=[(1, 1, "SEED", "already here")],
        )
        src = _modern_source(tmp_path / "modern.db")
        rec = Reconciler(target)
        try:
            rec.ingest(src, "modern")
        except sqlite3.OperationalError as exc:
            rec.close()
            pytest.fail(
                "ingest into an older target crashed with a raw SQLite error "
                "instead of an actionable message: %s" % exc
            )
        except Exception as exc:
            rec.close()
            message = str(exc).lower()
            assert "target" in message or "schema" in message or "older" in message, (
                "error must explain the target is too old, got: %r" % (exc,)
            )
            return
        rec.close()
        assert syn.target_key_pairs(target) >= {(syn.ALICE, "K1")}

