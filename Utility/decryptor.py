#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Decryption module for WhatsApp backup files (crypt15 / crypt14 / plaintext).

Supported formats
-----------------
crypt15 (E2E encrypted, WhatsApp >= 2.21)
    AES-256-GCM over a zlib-compressed SQLite database.  The 32-byte key
    stream (given as a 64-hex-char E2E password) is expanded through an
    HMAC-SHA256 chain:

        intermediate = HMAC-SHA256(key=b"\\x00"*32, msg=key_stream)
        main_key     = HMAC-SHA256(key=intermediate, msg=b"backup encryption\\x01")

    File layout (message store)::

        [varint header length][protobuf header][GCM ciphertext]
        [16-byte tag][16-byte trailer]

    * the IV lives in the header protobuf right after the length varint
      and the 6-byte ``08 01 1a 12 0a 10`` prefix.  For the real-world
      135-byte header the varint is 2 bytes wide, so that is file offset
      [8:24]; the offset is derived rather than hardcoded, because a
      header whose content is under 128 bytes has a 1-byte varint and
      slides the IV to [7:23]
    * the payload starts right after the header (header bytes + varint size)
    * the 16-byte trailer after the GCM tag is NOT authenticated; it is
      preserved verbatim on re-encryption (see the acceptance recipe below).

    Reference implementation:
    ``Whatsapp_Chat_Exporter/android_crypt.py`` (the ``whatsapp-chat-exporter``
    package on PyPI).

crypt14 (pre-E2E, device key file)
    Key file (``key`` / ``encrypted_backup.key``, 158 bytes):
    ``key[126:158]`` is the AES-256 key, ``key[30:62]`` is a signature that
    must match the backup header at ``file[15:47]``.  Two body variants are
    accepted, selected automatically:

    * AES-256-GCM ``[ciphertext][tag 16][trailer 16]`` — used by every
      reference decrypter (Whatsapp_Chat_Exporter ``_decrypt_crypt14`` and
      the vendored ``WhatsAppCrypt14Crypt15Decrypter``).  Verified against a
      real 2026 backup whose protobuf header is 196 bytes with the IV at
      offset 67 (known-offset pair ``iv=67, db=196``).
    * AES-256-CBC + PKCS7 over ``zlib(sqlite)`` — the classic pre-E2E
      description; tried for tail splits ``[db:]``, ``[db:-32]``, ``[db:-66]``.

    IV/data offsets are tried from a known list first, then brute-forced
    (both raw and protobuf-headered files keep the IV inside the first
    ~100 bytes; data starts before offset 200).

Plaintext ``msgstore.db``
    Pass-through: ``detect_format`` reports it; read it directly.

Acceptance recipe (re-encryption, from the reunion campaign)
------------------------------------------------------------
``encrypt_crypt15`` implements the recipe required to make WhatsApp
2.26.42+ **accept the key** of a re-encrypted backup (levels 6/9 are
key-rejected outright):

1. zlib compression **level 1** — the compressed stream must start with
   the bytes ``78 01``.
2. The original file's 16-byte trailer after the GCM tag must be
   preserved: pass it as the ``trailer`` argument.
3. The header protobuf is copied from the source byte-identical; only the
   IV slot is replaced (with a fresh random IV unless ``iv`` is given).
   The slot is located from the header's own length varint, so a
   re-encrypted file is always readable by ``decrypt_crypt15``.

What the recipe does NOT do (measured — do not overstate)
---------------------------------------------------------
A key being accepted is not an archive being restored.  WhatsApp build
2.26.42 has an undocumented importer gate: for a correctly re-encrypted
synthetic or merged archive it accepts the key and then never completes
the import.  Only a backup the WhatsApp app produced itself has been
observed to restore.  Re-encryption here is therefore useful for
archival, for round-trip verification and for feeding other tools --
pushing a merged archive back onto a phone and having it restore is an
unsolved research problem, not a capability of this module.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more
details. You should have received a copy of the GNU General Public License
along with this program; if not, see <http://www.gnu.org/licenses/>.
"""

import os
import zlib
from hashlib import sha256
import hmac
from typing import Optional, Tuple

from Cryptodome.Cipher import AES

__all__ = [
    "Decryptor",
    "DecryptorError",
    "UnknownFormatError",
    "InvalidKeyError",
    "DecryptionFailedError",
    "CRYPT14_KNOWN_OFFSETS",
    "CRYPT15_IV_PREFIX_SIZE",
    "CRYPT15_IV_SIZE",
    "CRYPT14_OFFSET_CANDIDATES",
    "CRYPT14_IV_SEARCH_LIMIT",
    "CRYPT14_DB_SEARCH_LIMIT",
    "CRYPT14_KEY_FILE_SIZE",
    "CRYPT14_MIN_SIZE",
    "ZLIB_LEVEL_ACCEPTED",
]

# ---------------------------------------------------------------------------
# Format constants
# ---------------------------------------------------------------------------

SQLITE_MAGIC = b"SQLite format 3\x00"

#: Total bytes after the GCM ciphertext: 16-byte tag + 16-byte trailer.
CRYPT15_FOOTER_SIZE = 32
CRYPT15_TAG_SIZE = 16
CRYPT15_TRAILER_SIZE = 16

#: Minimum plausible crypt15 size (header >= 131 bytes, exporter's floor).
CRYPT15_MIN_SIZE = 131

#: crypt14 protobuf headers start with <varint len> + b"\\x08\\x00\\x12" --
#: verified against a real 2026 msgstore.db.crypt14 (header varint 194,
#: IV at offset 67, data at offset 196).
_CRYPT15_HEADER_PREFIX = bytes.fromhex("08011a120a10")  # field1=1, field3={IV}
_CRYPT14_PROTO_PREFIX = b"\x08\x00"

#: Bytes between the header's length varint and the IV: the 6-byte
#: ``08 01 1a 12 0a 10`` prefix above, whose trailing ``0a 10`` is the
#: protobuf tag + length declaring the 16 IV bytes that follow.
CRYPT15_IV_PREFIX_SIZE = len(_CRYPT15_HEADER_PREFIX)
CRYPT15_IV_SIZE = 16

#: crypt14 IV/data offset pairs known to occur in the wild.
#: From Whatsapp_Chat_Exporter/utility.py CRYPT14_OFFSETS (reference venv).
CRYPT14_KNOWN_OFFSETS = (
    (67, 191),
    (67, 190),
    (66, 99),
    (67, 193),
    (67, 194),
    (67, 158),
    (67, 196),
)

#: Brute-force bounds for crypt14 offset discovery: both raw and
#: protobuf-headered files keep the IV inside the first ~100 bytes and
#: start the ciphertext before offset 200.
CRYPT14_IV_SEARCH_LIMIT = 100
CRYPT14_DB_SEARCH_LIMIT = 200

#: Size of the crypt14 device key file (``key`` / ``encrypted_backup.key``).
CRYPT14_KEY_FILE_SIZE = 158

#: Smallest plausible crypt14 file (the lowest known data offset).  It also
#: guarantees that every searched IV offset yields a full 16-byte slice,
#: because ``CRYPT14_IV_SEARCH_LIMIT + 16 <= CRYPT14_MIN_SIZE``.
CRYPT14_MIN_SIZE = 191


def _build_crypt14_offset_candidates() -> Tuple[Tuple[int, int], ...]:
    """Known (IV, data) offset pairs first, then the brute-force grid."""
    known = set(CRYPT14_KNOWN_OFFSETS)
    candidates = list(CRYPT14_KNOWN_OFFSETS)
    for iv_offset in range(CRYPT14_IV_SEARCH_LIMIT):
        for db_offset in range(CRYPT14_DB_SEARCH_LIMIT):
            pair = (iv_offset, db_offset)
            if pair not in known:
                candidates.append(pair)
    return tuple(candidates)


#: The full crypt14 search order, built once at import rather than on
#: every ``decrypt_crypt14`` call (the grid depends on nothing but the
#: constants above).
CRYPT14_OFFSET_CANDIDATES = _build_crypt14_offset_candidates()

#: zlib level mandated by the acceptance recipe (magic bytes 78 01).
ZLIB_LEVEL_ACCEPTED = 1

#: Fallback suffix of a crypt15 header protobuf, used by
#: :meth:`Decryptor.encrypt_crypt15` only when the caller supplies no
#: reference header of its own.
#:
#: Header = b"\\x08\\x01\\x1a\\x12\\x0a\\x10" + IV(16) + this suffix (113 bytes)
#: -> 135 content bytes -> varint 0x87 0x01, payload at offset 137, IV at
#: file offset [8:24]. That geometry is what the rest of this module relies
#: on, and it is asserted by ``test_default_reference_header_geometry``.
#:
#: SYNTHETIC BY CONSTRUCTION. The two length-delimited fields a real
#: WhatsApp header carries are account-identifying -- field 1 is the app
#: build string and field 3 is the ``jid_suffix``, i.e. digits of the
#: account's own phone number -- so both hold obvious placeholders here
#: ("0.0.0.0000" and "00") rather than values copied out of anyone's
#: backup. The remaining entries are generic feature-flag varints. This is
#: a *shape*, not a capture: WhatsApp never sees a file this module writes
#: (see "Restore reality" above), so nothing depends on the placeholders
#: resembling a real build.
#: App build string (protobuf field 1). A real header carries the actual
#: WhatsApp build; this is a placeholder of the same width.
_PLACEHOLDER_BUILD = b"0.0.0.0000"

#: ``jid_suffix`` (protobuf field 3). A real header carries DIGITS OF THE
#: ACCOUNT'S OWN PHONE NUMBER here, which is why this is a placeholder and
#: why no capture from a real backup belongs in this file.
_PLACEHOLDER_JID_SUFFIX = b"00"

#: The feature-flag varints that fill out the rest of the header (fields 4
#: onward, each ``= 1``). Generic on/off switches: no account data, no key
#: material. Assembled rather than pasted as one blob so the two fields that
#: WOULD carry account data stay visible as placeholders above.
_CRYPT15_FLAG_TAIL = bytes.fromhex(
    "200128013001380140014801500158016001680170017801800101880101"
    "900101980101a00101a80101b00101b80101c00101c80101d00101d80101"
    "e00101e80101f00101f80101800201880201900201980201a00201a80201"
    "b80201"
)


#: Assembled from the parts above by
#: :func:`_build_default_crypt15_header_suffix`, which is defined further down
#: because it needs ``_encode_varint``. See ``_CRYPT15_HEADER_SUFFIX`` below.


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DecryptorError(Exception):
    """Base class for decryptor errors."""


class UnknownFormatError(DecryptorError):
    """The file is not a recognised WhatsApp backup format."""


class InvalidKeyError(DecryptorError):
    """The provided key (hex password or key file) is invalid."""


class DecryptionFailedError(DecryptorError):
    """Decryption or authentication failed."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _read_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """Read a protobuf varint from *data*; return (value, bytes_consumed)."""
    value = 0
    shift = 0
    consumed = 0
    while offset + consumed < len(data) and consumed < 10:
        byte = data[offset + consumed]
        value |= (byte & 0x7F) << shift
        consumed += 1
        if not byte & 0x80:
            return value, consumed
        shift += 7
    raise ValueError("truncated varint")


def _encode_varint(value: int) -> bytes:
    """Encode a non-negative integer as a protobuf varint."""
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _length_delimited(field_number: int, payload: bytes) -> bytes:
    """Encode ``payload`` as protobuf field ``field_number`` (wire type 2)."""
    return bytes([field_number << 3 | 2]) + _encode_varint(len(payload)) + payload


def _build_default_crypt15_header_suffix() -> bytes:
    """Assemble the 113-byte fallback header suffix from its named parts."""
    inner = (
        _length_delimited(1, _PLACEHOLDER_BUILD)
        + _length_delimited(3, _PLACEHOLDER_JID_SUFFIX)
        + _CRYPT15_FLAG_TAIL
    )
    # Field 6 = 3 closes the message, after the nested field-4 submessage.
    return _length_delimited(4, inner) + bytes([6 << 3 | 0, 0x03])


_CRYPT15_HEADER_SUFFIX = _build_default_crypt15_header_suffix()


def _derive_main_enc_key(key_stream: bytes) -> bytes:
    """Derive the AES-256 main key from the 32-byte E2E key stream.

    Same chain as ``Whatsapp_Chat_Exporter.android_crypt._derive_main_enc_key``
    (reference venv, lines 50-62) and the vendored decrypter
    ``decrypt14_15.py`` lines 309-312.
    """
    intermediate = hmac.new(b"\x00" * 32, key_stream, sha256).digest()
    return hmac.new(intermediate, b"backup encryption\x01", sha256).digest()


def _parse_key_hex(e2e_key_hex: str) -> bytes:
    """Validate a 64-hex-char E2E password and return the 32-byte stream."""
    if not isinstance(e2e_key_hex, str):
        raise InvalidKeyError("The E2E key must be a 64-character hex string.")
    cleaned = e2e_key_hex.strip()
    try:
        key_stream = bytes.fromhex(cleaned)
    except ValueError:
        raise InvalidKeyError("The E2E key is not valid hex.") from None
    if len(key_stream) != 32:
        raise InvalidKeyError(
            "The E2E key must be 64 hex characters (32 bytes), got %d characters."
            % len(cleaned)
        )
    return key_stream


def _looks_like_zlib(data: bytes) -> bool:
    """Cheap sanity check for a zlib stream header (level bits ignored)."""
    return len(data) >= 2 and data[0] == 0x78


def _inflate_to_sqlite(compressed: bytes) -> bytes:
    """Decompress and require a SQLite database, like the reference."""
    if not _looks_like_zlib(compressed):
        raise ValueError("decrypted payload is not a zlib stream")
    try:
        db = zlib.decompress(compressed)
    except zlib.error as exc:
        raise ValueError("zlib decompression failed: %s" % exc) from exc
    if not db.startswith(b"SQLite"):
        raise ValueError("decompressed payload is not a SQLite database")
    return db


def _pkcs7_unpad(data: bytes) -> bytes:
    """Strip PKCS#7 padding; raise ValueError when the padding is invalid."""
    if not data or len(data) % 16:
        raise ValueError("not a CBC block")
    pad = data[-1]
    if not 1 <= pad <= 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding")
    return data[:-pad]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class Decryptor:
    """Decrypt (and re-encrypt) WhatsApp ``msgstore`` backup files."""

    # -- format detection ---------------------------------------------------

    def detect_format(self, file_path: str) -> str:
        """Classify a backup file by content (with a filename fallback).

        Returns one of ``"crypt15"``, ``"crypt14"``, ``"plaintext"``,
        ``"unknown"``.  Content sniffing recognises protobuf-headered
        crypt15 (``08 01 1a 12 0a 10`` after the length varint) and the
        modern protobuf-headered crypt14 (``08 00``), plus plaintext SQLite
        stores.  When the content is inconclusive the file extension makes
        the final call, mirroring how the reference tools pick the crypt
        version.
        """
        try:
            size = os.path.getsize(file_path)
            with open(file_path, "rb") as handle:
                head = handle.read(512)
        except OSError:
            return "unknown"

        if head.startswith(SQLITE_MAGIC):
            return "plaintext"

        if len(head) >= 8 and size >= CRYPT15_MIN_SIZE:
            try:
                header_len, varint_size = _read_varint(head, 0)
            except ValueError:
                header_len = -1
            if header_len > 0:
                prefix_at = head[varint_size : varint_size + 6]
                payload_start = varint_size + header_len
                if payload_start < size:
                    if prefix_at == _CRYPT15_HEADER_PREFIX:
                        return "crypt15"
                    if prefix_at[:2] == _CRYPT14_PROTO_PREFIX:
                        return "crypt14"

        # Filename fallback for raw-headered (pre-protobuf) crypt14 files.
        name = os.path.basename(file_path).lower()
        if name.endswith(".crypt15"):
            return "crypt15"
        if name.endswith(".crypt14"):
            return "crypt14"
        return "unknown"

    # -- crypt15 -------------------------------------------------------------

    def decrypt_crypt15(self, file_path: str, e2e_key_hex: str) -> bytes:
        """Decrypt a crypt15 backup; return the raw SQLite database bytes.

        *e2e_key_hex* is the 64-hex-char E2E password (32-byte key stream).

        A header that is not a message-store protobuf is reported as a
        header problem, never as a password problem: blaming a correct
        password for a geometry mismatch sends the user hunting for the
        wrong thing.
        """
        key_stream = _parse_key_hex(e2e_key_hex)
        with open(file_path, "rb") as handle:
            data = handle.read()

        if len(data) < CRYPT15_MIN_SIZE:
            raise DecryptionFailedError(
                "crypt15 file must be at least %d bytes" % CRYPT15_MIN_SIZE
            )
        try:
            header_len, varint_size = _read_varint(data, 0)
        except ValueError:
            raise DecryptionFailedError("crypt15 header varint is truncated") from None
        payload_start = varint_size + header_len
        if payload_start + CRYPT15_FOOTER_SIZE > len(data):
            raise DecryptionFailedError("crypt15 file truncated after header")

        # The IV follows the length varint and the 6-byte protobuf prefix,
        # so its offset depends on how wide that varint is.  The real-world
        # 135-byte header gives a 2-byte varint and the familiar [8:24]
        # slot; a header whose content is under 128 bytes shrinks the varint
        # to one byte and slides the IV to [7:23].  Hardcoding [8:24] read
        # garbage there and then reported it as a wrong password.
        prefix_at = data[varint_size : varint_size + CRYPT15_IV_PREFIX_SIZE]
        if prefix_at != _CRYPT15_HEADER_PREFIX:
            raise DecryptionFailedError(
                "crypt15 header is not a message-store protobuf: expected "
                "prefix %s at offset %d, found %s. The file is a different "
                "crypt15 variant -- a header problem, not a bad password."
                % (_CRYPT15_HEADER_PREFIX.hex(), varint_size, prefix_at.hex())
            )
        # varint_size <= 10 and the file is >= CRYPT15_MIN_SIZE bytes, so the
        # 16-byte slice below is always fully present.
        iv_start = varint_size + CRYPT15_IV_PREFIX_SIZE
        iv = data[iv_start : iv_start + CRYPT15_IV_SIZE]
        payload = data[payload_start:]
        ciphertext = payload[:-CRYPT15_FOOTER_SIZE]
        tag = payload[-CRYPT15_FOOTER_SIZE:-CRYPT15_TRAILER_SIZE]

        main_key = _derive_main_enc_key(key_stream)
        try:
            compressed = AES.new(main_key, AES.MODE_GCM, iv).decrypt_and_verify(
                ciphertext, tag
            )
        except ValueError:
            raise DecryptionFailedError(
                "GCM authentication failed (wrong E2E key or corrupted file)."
            ) from None
        try:
            return _inflate_to_sqlite(compressed)
        except ValueError as exc:
            raise DecryptionFailedError(str(exc)) from exc

    def encrypt_crypt15(
        self,
        plaintext_db: bytes,
        e2e_key_hex: str,
        reference_header: Optional[bytes] = None,
        *,
        trailer: Optional[bytes] = None,
        iv: Optional[bytes] = None,
    ) -> bytes:
        """Re-encrypt a plaintext SQLite database as crypt15.

        Key-acceptance recipe (WhatsApp 2.26.42+).  It gets the key
        accepted; it does **not** get a synthetic or merged archive
        imported -- that build's importer gate accepts the key and then
        never finishes the import (see the module docstring):

        1. zlib **level 1** compression (stream starts with ``78 01``);
        2. the original file's 16-byte trailer after the GCM tag is
           preserved -- pass it via *trailer*;
        3. the header protobuf is copied byte-identical from the source
           when *reference_header* is given (only the IV slot changes,
           located from that header's own length varint); otherwise a
           template header modelled on a real
           2.26.37.73 backup is generated.

        Args:
            plaintext_db: the raw SQLite database bytes.
            e2e_key_hex: 64-hex-char E2E password.
            reference_header: header bytes of the original crypt15
                (including the length varint).
            trailer: the original file's final 16 bytes.  Defaults to
                ``\\x00 * 16``, which only older WhatsApp builds take;
                2.26.42+ rejects the key without the original trailer.
            iv: explicit 16-byte IV (mainly for tests); fresh random
                bytes by default.

        Returns:
            The complete crypt15 file as bytes.
        """
        key_stream = _parse_key_hex(e2e_key_hex)
        if not plaintext_db:
            raise ValueError("plaintext_db must not be empty")
        if iv is None:
            iv = os.urandom(16)
        elif len(iv) != 16:
            raise ValueError("IV must be 16 bytes")

        # Recipe step 1: zlib level 1 (magic 78 01).
        compressed = zlib.compress(plaintext_db, ZLIB_LEVEL_ACCEPTED)

        # Recipe step 3: byte-identical header, IV slot patched.  The slot is
        # located the same way ``decrypt_crypt15`` locates it -- after the
        # length varint plus the 6-byte prefix -- so a header with a 1-byte
        # varint is patched at [7:23] rather than at a hardcoded [8:24].
        # Writing a file this module could not read back would be worse than
        # refusing, hence the two checks.
        if reference_header is not None:
            try:
                _ref_len, ref_varint_size = _read_varint(reference_header, 0)
            except ValueError:
                raise ValueError(
                    "reference_header does not start with a length varint"
                ) from None
            iv_start = ref_varint_size + CRYPT15_IV_PREFIX_SIZE
            if len(reference_header) < iv_start + CRYPT15_IV_SIZE:
                raise ValueError("reference_header is shorter than the IV slot")
            ref_prefix = reference_header[ref_varint_size:iv_start]
            if ref_prefix != _CRYPT15_HEADER_PREFIX:
                raise ValueError(
                    "reference_header is not a crypt15 message-store header: "
                    "expected prefix %s at offset %d, found %s"
                    % (
                        _CRYPT15_HEADER_PREFIX.hex(),
                        ref_varint_size,
                        ref_prefix.hex(),
                    )
                )
            header = bytearray(reference_header)
            header[iv_start : iv_start + CRYPT15_IV_SIZE] = iv
            header = bytes(header)
        else:
            content = _CRYPT15_HEADER_PREFIX + iv + _CRYPT15_HEADER_SUFFIX
            header = _encode_varint(len(content)) + content

        # Recipe step 2: preserve the 16-byte trailer after the GCM tag.
        if trailer is None:
            trailer = b"\x00" * CRYPT15_TRAILER_SIZE
        elif len(trailer) != CRYPT15_TRAILER_SIZE:
            raise ValueError("trailer must be %d bytes" % CRYPT15_TRAILER_SIZE)

        main_key = _derive_main_enc_key(key_stream)
        cipher = AES.new(main_key, AES.MODE_GCM, iv, mac_len=CRYPT15_TAG_SIZE)
        ciphertext, tag = cipher.encrypt_and_digest(compressed)
        return header + ciphertext + tag + trailer

    # -- crypt14 -------------------------------------------------------------

    def decrypt_crypt14(self, file_path: str, key_file_path: str) -> bytes:
        """Decrypt a crypt14 backup with a 158-byte device key file.

        The key file (``key`` or ``encrypted_backup.key``) supplies the
        AES key at ``[126:158]``; its signature at ``[30:62]`` must match
        the backup header at ``file[15:47]``.  GCM and CBC bodies are both
        accepted (see the module docstring).
        """
        with open(key_file_path, "rb") as handle:
            key_file = handle.read()
        if len(key_file) != CRYPT14_KEY_FILE_SIZE:
            raise InvalidKeyError(
                "The key file must be %d bytes, got %d."
                % (CRYPT14_KEY_FILE_SIZE, len(key_file))
            )
        main_key = key_file[126:158]

        with open(file_path, "rb") as handle:
            data = handle.read()
        if len(data) < CRYPT14_MIN_SIZE:
            raise DecryptionFailedError(
                "crypt14 file must be at least %d bytes" % CRYPT14_MIN_SIZE
            )

        signature = key_file[30:62]
        if signature != data[15:47]:
            raise InvalidKeyError("The signature of key file and backup file mismatch.")

        for iv_offset, db_offset in CRYPT14_OFFSET_CANDIDATES:
            body = data[db_offset:]
            if len(body) <= CRYPT15_FOOTER_SIZE:
                continue
            # The CRYPT14_MIN_SIZE guard above makes a short IV slice
            # impossible here (99 + 16 < 191), so there is none to check.
            iv = data[iv_offset : iv_offset + 16]
            db = self._decrypt_crypt14_body(body, main_key, iv)
            if db is not None:
                return db
        raise DecryptionFailedError(
            "Could not decrypt the crypt14 file with any known offset pair "
            "(wrong key file or unsupported variant)."
        )

    @staticmethod
    def _decrypt_crypt14_body(
        body: bytes, main_key: bytes, iv: bytes
    ) -> Optional[bytes]:
        """Try GCM then CBC bodies; return the SQLite bytes or None."""
        # 1) GCM: [ciphertext][tag 16][trailer 16] (reference behaviour).
        ciphertext = body[:-CRYPT15_FOOTER_SIZE]
        tag = body[-CRYPT15_FOOTER_SIZE:-CRYPT15_TRAILER_SIZE]
        # Cheap prefilter: GCM is CTR underneath, so decrypting the first
        # block must reveal the zlib magic before we pay for a full pass.
        head = AES.new(main_key, AES.MODE_GCM, iv).decrypt(ciphertext[:16])
        if _looks_like_zlib(head):
            try:
                compressed = AES.new(main_key, AES.MODE_GCM, iv).decrypt_and_verify(
                    ciphertext, tag
                )
            except ValueError:
                compressed = None
            if compressed is not None:
                try:
                    return _inflate_to_sqlite(compressed)
                except ValueError:
                    pass

        # 2) CBC + PKCS7 over zlib(sqlite): classic pre-E2E variant.
        cbc_cipher = AES.new(main_key, AES.MODE_CBC, iv)
        head = cbc_cipher.decrypt(body[:16])
        if _looks_like_zlib(head):
            for tail in (0, CRYPT15_FOOTER_SIZE, 66):
                if tail:
                    chunk = body[:-tail]
                    if len(chunk) % 16 or not chunk:
                        continue
                else:
                    chunk = body
                try:
                    padded = AES.new(main_key, AES.MODE_CBC, iv).decrypt(chunk)
                    db = _inflate_to_sqlite(_pkcs7_unpad(padded))
                except (ValueError, zlib.error):
                    continue
                return db
        return None
