#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Single source of truth for synthetic crypt14 / crypt15 test material.

Why this module exists
----------------------
An earlier revision of ``tests/test_cli.py`` and ``tests/test_decryptor.py``
hard-coded the repository owner's **real** WhatsApp end-to-end backup key
as a 64-hex literal, plus header and trailer bytes lifted verbatim out of
the owner's real ``msgstore.db.crypt15`` / ``.crypt14`` files.  That is a
secret and personal-data leak in a public repository, and the real crypt15
header additionally carries the account's ``jid_suffix`` field (the last
digits of the owner's phone number).

Everything here is generated from scratch instead.  The generated headers
are **byte-for-byte structurally identical** to the real ones -- same total
length, same length varint, same field prefix, same slot offsets -- so the
tests still exercise the genuine wire format.  Only the *values* are fake.

Format facts the generators encode (do not re-derive these)
-----------------------------------------------------------
crypt15:
    file = [len varint][protobuf header][GCM ciphertext][16B tag][16B trailer]
    header is 137 bytes: varint ``87 01`` (= 135 content bytes), then the
    fixed prefix ``08 01 1a 12 0a 10``, then the 16-byte IV at file offset
    ``[8:24]``, then a 113-byte suffix.
    The final 16 bytes are the integrity SEAL: ``md5(every preceding
    byte)``, i.e. md5 over the length varint, the header, the ciphertext
    and the GCM tag.  WhatsApp's own importer hex-compares that digest
    before it decrypts anything (``X/AbstractC3101HAh.A02``), and the
    caller's ``if`` has no ``else`` -- so a wrong seal means nothing is
    decrypted and no progress percentage can ever appear.
    Two earlier beliefs recorded here were REFUTED by measurement and are
    retained only so nobody re-derives them:
      * "zlib level 1 (``78 01``) is required" -- false.  FLEVEL is
        informational, ``inflate`` ignores it (RFC 1950 2.2) and the
        importer uses a bare ``InflaterInputStream``.  The app itself
        emits ``78 da`` on a 4.5 MB backup and ``78 01`` on a 288 MB one.
      * "the source file's original 16-byte trailer must be preserved
        verbatim" -- false, and actively harmful: copying a donor's
        trailer produces a file whose seal is wrong, which is one of the
        two defects that cost this campaign nine attempts (4 of 7
        project-written files carried an all-zero seal, 3 carried a
        donor's).  The trailer is COMPUTED from the finished bytes.

crypt14:
    header is 196 bytes: varint ``c2 01`` (= 194 content bytes) then
    ``08 00``.  The 32-byte key signature sits at file ``[15:47]`` and must
    equal the 158-byte key file's ``[30:62]``; the 16-byte IV sits at file
    ``[67:83]``; the encrypted body starts at file offset 196.  The pair
    ``(67, 196)`` is one of ``Utility.decryptor.CRYPT14_KNOWN_OFFSETS``.

Note on scope
-------------
Decrypting a crypt15 file does not authenticate the header (it is not used
as GCM associated data), and ``decrypt_crypt14`` reads only the signature
and IV slots plus the body offset.  A synthetic header is therefore
exactly as rigorous a fixture as a real one, with none of the exposure.
"""

__all__ = [
    "SYNTHETIC_E2E_KEY_HEX",
    "WRONG_E2E_KEY_HEX",
    "SYNTHETIC_CRYPT15_HEADER",
    "SYNTHETIC_CRYPT15_TRAILER",
    "SYNTHETIC_CRYPT14_HEADER",
    "CRYPT15_HEADER_SIZE",
    "CRYPT15_IV_SLOT",
    "CRYPT15_PREFIX",
    "CRYPT14_HEADER_SIZE",
    "CRYPT14_SIGNATURE_SLOT",
    "CRYPT14_IV_SLOT",
    "CRYPT14_DATA_OFFSET",
    "encode_varint",
]


def encode_varint(value: int) -> bytes:
    """Encode a non-negative int as a protobuf base-128 varint."""
    if value < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        out.append(chunk | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _field_tag(field_number: int, wire_type: int = 0) -> bytes:
    """Protobuf key byte(s) for *field_number* / *wire_type*."""
    return encode_varint((field_number << 3) | wire_type)


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

#: A blatantly synthetic but structurally valid 64-hex E2E backup key.
#: 32 bytes of ``de ad be ef`` -- it decrypts nothing that exists in the
#: wild, and the repeating pattern makes it unmistakable in a secret scan.
SYNTHETIC_E2E_KEY_HEX = "deadbeef" * 8

#: A *different* structurally valid 64-hex key, used to prove that the
#: decryptor rejects a well-formed but cryptographically wrong key.
WRONG_E2E_KEY_HEX = "ab" * 32


# ---------------------------------------------------------------------------
# crypt15
# ---------------------------------------------------------------------------

CRYPT15_HEADER_SIZE = 137
CRYPT15_IV_SLOT = slice(8, 24)
#: ``field1=1`` then ``field3 = {16-byte IV}`` -- the content sniffed by
#: ``Utility.decryptor.detect_format``.
CRYPT15_PREFIX = bytes.fromhex("08011a120a10")


def _build_crypt15_header() -> bytes:
    """Generate a 137-byte crypt15 protobuf header with no real bytes.

    Layout mirrors a genuine header exactly:
      ``[87 01][08 01 1a 12 0a 10][IV 16B][suffix 113B]``
    The suffix is a nested message holding a 10-char app-version string, a
    2-char ``jid_suffix`` and a run of boolean feature flags.  Both the
    version and the ``jid_suffix`` are fake; in a real file the latter
    leaks digits of the account's phone number.
    """
    app_version = b"9.99.99.99"      # 10 bytes, same width as a real build id
    jid_suffix = b"00"               # 2 bytes, synthetic (real files: real digits)

    # Boolean feature flags, fields 5..38 inclusive: fields 5-15 encode as a
    # 1-byte tag (+1 value) and fields 16-38 as a 2-byte tag (+1 value),
    # which sums to exactly the 91 bytes a real header devotes to flags.
    feature_flags = b"".join(_field_tag(n) + b"\x01" for n in range(5, 39))

    inner = (
        _field_tag(1, 2) + bytes([len(app_version)]) + app_version
        + _field_tag(3, 2) + bytes([len(jid_suffix)]) + jid_suffix
        + _field_tag(4) + b"\x01"
        + feature_flags
    )
    suffix = (
        _field_tag(4, 2) + encode_varint(len(inner)) + inner
        + _field_tag(6) + b"\x03"
    )
    content = CRYPT15_PREFIX + bytes(16) + suffix
    return encode_varint(len(content)) + content


SYNTHETIC_CRYPT15_HEADER = _build_crypt15_header()

#: Stand-in for the 16 bytes that follow the GCM tag in a real crypt15 --
#: a DELIBERATELY WRONG seal, used only to build files the importer is meant
#: to reject.  It is not "the trailer to preserve": preserving a trailer that
#: is not ``md5(file[:-16])`` is the defect, not the recipe.  Every call site
#: therefore has to pass ``allow_broken_seal=True`` to use it, and
#: ``Decryptor.encrypt_crypt15`` refuses it otherwise.
SYNTHETIC_CRYPT15_TRAILER = bytes(range(0x10, 0x20))


# ---------------------------------------------------------------------------
# crypt14
# ---------------------------------------------------------------------------

CRYPT14_HEADER_SIZE = 196
CRYPT14_SIGNATURE_SLOT = slice(15, 47)
CRYPT14_IV_SLOT = slice(67, 83)
CRYPT14_DATA_OFFSET = 196
#: ``field1=0`` -- the two bytes ``detect_format`` uses to tell a modern
#: protobuf-headered crypt14 from a crypt15.
CRYPT14_PREFIX = bytes.fromhex("0800")


def _build_crypt14_header() -> bytes:
    """Generate a 196-byte crypt14 protobuf header with no real bytes.

    The field widths are chosen so that the signature, IV and body land on
    the same offsets a real 2026 crypt14 uses (15/67/196), while the header
    remains well-formed protobuf:

      ``[c2 01]``                     file[0:2]    length varint (194)
      ``[08 00]``                     file[2:4]    field 1 = 0
      ``[12 07][7B]``                 file[4:13]   field 2 padding
      ``[1a 20][32B]``                file[13:47]  field 3 = signature slot
      ``[22 10][16B]``                file[47:65]  field 4 padding
      ``[2a 10][16B]``                file[65:83]  field 5 = IV slot
      ``[32 6f][111B]``               file[83:196] field 6 padding
    """
    content = (
        CRYPT14_PREFIX
        + _field_tag(2, 2) + encode_varint(7) + bytes(7)
        + _field_tag(3, 2) + encode_varint(32) + bytes(32)    # signature slot
        + _field_tag(4, 2) + encode_varint(16) + bytes(16)
        + _field_tag(5, 2) + encode_varint(16) + bytes(16)    # IV slot
        + _field_tag(6, 2) + encode_varint(111) + bytes(111)
    )
    return encode_varint(len(content)) + content


SYNTHETIC_CRYPT14_HEADER = _build_crypt14_header()
