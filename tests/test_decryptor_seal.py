#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""The crypt15 integrity seal: the final 16 bytes are md5 of all the rest.

Why this file exists
--------------------
WhatsApp 2.26.42.74's ``X/AbstractC3101HAh.A02()`` digests a backup with
MD5 over ``file.length() - 16`` bytes, hex-encodes the file's final 16
bytes and compares the two strings.  Its caller ``A03()`` puts the
AES/GCM cipher, the ``InflaterInputStream``, the copy loop and the only
progress callback of the encrypted path inside one ``if`` on that
comparison, **with no else**.  A wrong value therefore means nothing is
decrypted and no progress is ever reported -- which is exactly what a
nine-attempt campaign observed while this module was writing 16 zero
bytes into that slot and telling callers to copy the source file's bytes
there instead.

So these tests are about one 16-byte field:

* :func:`Utility.decryptor.compute_seal` computes it, keylessly;
* :func:`Utility.decryptor.verify_seal` checks it, keylessly, from a path
  or from bytes;
* ``encrypt_crypt15`` appends the correct one **by default**, and refuses
  a forced wrong one unless ``allow_broken_seal=True`` says so;
* the zlib level cannot change any of that -- it is a knob, and the tests
  here pin that it is one rather than pinning a magic-byte pair.

Independence
------------
Every expected digest in this file is produced by ``hashlib`` directly on
the finished bytes, never by calling ``compute_seal`` on both sides of an
assertion -- a test that asks the unit under test for its own expected
value proves nothing.  Three of the checks go further and re-derive the
seal from a hand-written hex vector with no WhatsApp bytes in it at all.

No real material
----------------
The key is the visibly-patterned ``"deadbeef" * 8``; the database is a
few bytes of ASCII behind the SQLite magic.  Nothing here is read from a
real backup, a real key or the owner's phone.
"""

import hashlib
import os
import pathlib
import re
import zlib

import pytest

from Utility.decryptor import (
    CRYPT15_FOOTER_SIZE,
    CRYPT15_SEAL_SIZE,
    CRYPT15_TAG_SIZE,
    CRYPT15_TRAILER_SIZE,
    ZLIB_LEVEL_DEFAULT,
    ZLIB_LEVEL_MAX,
    ZLIB_LEVEL_MIN,
    Decryptor,
    compute_seal,
    verify_seal,
)

# ---------------------------------------------------------------------------
# Synthetic material
# ---------------------------------------------------------------------------

#: Visibly synthetic 64-hex-char E2E password (32 bytes of de ad be ef).
SEAL_TEST_KEY_HEX = "deadbeef" * 8

#: A payload that passes the module's "is it SQLite" check without being a
#: database: the seal is computed over the container, so the payload's
#: internals are irrelevant here.
SQLITE_HEAD = b"SQLite format 3\x00"
PAYLOAD = SQLITE_HEAD + b"seal-test-payload " * 16

#: Fixed IV so a file can be rebuilt byte-identically inside one test.
FIXED_IV = bytes.fromhex("0123456789abcdef0123456789abcdef")


def md5_hex(data: bytes) -> str:
    """Independent reference digest -- hashlib, not the module."""
    return hashlib.md5(data).hexdigest()


def write_bytes(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# ---------------------------------------------------------------------------
# compute_seal -- known-answer vectors over hand-written bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "parts, expected_hex",
    [
        # Empty input. md5("") is the most-published MD5 constant there is.
        ((), "d41d8cd98f00b204e9800998ecf8427e"),
        # RFC 1321 test vectors, as a single part and split across parts --
        # a streaming digest must give the same answer either way.
        ((b"abc",), "900150983cd24fb0d6963f7d28e17f72"),
        ((b"a", b"b", b"c"), "900150983cd24fb0d6963f7d28e17f72"),
        ((b"", b"abc", b""), "900150983cd24fb0d6963f7d28e17f72"),
        ((b"message digest",), "f96b697d7cb7938d525a2f31aaf161d0"),
        ((b"message ", b"digest"), "f96b697d7cb7938d525a2f31aaf161d0"),
    ],
    ids=["empty", "abc", "abc-split", "abc-with-empties", "digest", "digest-split"],
)
def test_compute_seal_known_answer_vectors(parts, expected_hex):
    """KAT over synthetic bytes, against published MD5 constants.

    These literals are the RFC 1321 suite, not values read back from the
    implementation, so a broken ``compute_seal`` cannot agree with them.
    """
    assert compute_seal(*parts).hex() == expected_hex
    assert len(compute_seal(*parts)) == CRYPT15_SEAL_SIZE


def test_compute_seal_is_keyless_and_streams_identically_to_one_blob():
    """A seal needs no key, and splitting the input cannot change it."""
    blob = bytes(range(256)) * 7
    whole = compute_seal(blob)
    piecewise = compute_seal(blob[:11], blob[11:1000], blob[1000:])
    assert whole == piecewise == hashlib.md5(blob).digest()
    # Keyless: the only argument is data. Changing one byte changes the seal.
    mutated = bytearray(blob)
    mutated[500] ^= 0x01
    assert compute_seal(bytes(mutated)) != whole


# ---------------------------------------------------------------------------
# verify_seal -- bytes and paths, matching and mismatching
# ---------------------------------------------------------------------------


def test_verify_seal_accepts_a_correctly_sealed_blob():
    body = b"a correctly sealed container" * 4
    sealed = body + hashlib.md5(body).digest()
    ok, computed, stored = verify_seal(sealed)
    assert ok is True
    assert computed == stored == md5_hex(body)


def test_verify_seal_detects_a_corrupted_seal():
    """The negative control: one flipped bit in the seal must be caught."""
    body = b"a container whose seal gets damaged" * 3
    sealed = bytearray(body + hashlib.md5(body).digest())
    sealed[-1] ^= 0x01
    ok, computed, stored = verify_seal(bytes(sealed))
    assert ok is False
    assert computed == md5_hex(body)
    assert stored != computed
    # And the diagnostic is usable: both digests come back, same length,
    # differing in exactly the byte that was flipped.
    assert len(computed) == len(stored) == 2 * CRYPT15_SEAL_SIZE
    assert bytes.fromhex(computed)[:-1] == bytes.fromhex(stored)[:-1]


def test_verify_seal_detects_a_corrupted_body():
    """Damage anywhere before the seal is caught too, not just in the seal."""
    body = bytearray(b"a container whose body gets damaged" * 3)
    sealed = bytearray(bytes(body) + hashlib.md5(bytes(body)).digest())
    sealed[0] ^= 0xFF
    ok, computed, stored = verify_seal(bytes(sealed))
    assert ok is False
    assert stored == md5_hex(bytes(body))
    assert computed != stored


def test_verify_seal_detects_the_all_zero_seal_this_project_used_to_write():
    """The exact historical defect, asserted as detected."""
    body = b"nine attempts and 13.5 hours" * 5
    ok, computed, stored = verify_seal(body + bytes(CRYPT15_SEAL_SIZE))
    assert ok is False
    assert stored == "00" * CRYPT15_SEAL_SIZE
    assert computed == md5_hex(body)


def test_verify_seal_detects_a_seal_copied_from_another_file():
    """The other historical defect: carrying over a donor file's 16 bytes.

    Two different files cannot share a seal, so copying one is not
    preservation -- it is overwriting a checksum with a wrong one.  Both
    files are built here, so the claim is measured rather than argued.
    """
    donor_body = b"the donor container" * 6
    donor = donor_body + hashlib.md5(donor_body).digest()
    assert verify_seal(donor)[0] is True

    ours_body = b"our own container" * 6
    copied = ours_body + donor[-CRYPT15_SEAL_SIZE:]
    ok, computed, stored = verify_seal(copied)
    assert ok is False
    assert stored == md5_hex(donor_body)
    assert computed == md5_hex(ours_body)


@pytest.mark.parametrize("chunk_size", [1, 7, 16, 4096, 1 << 20])
def test_verify_seal_reads_a_path_and_every_chunk_size_agrees(tmp_path, chunk_size):
    """A path is streamed; the chunk size must not change the answer."""
    body = bytes(range(256)) * 41  # 10,496 bytes: many chunks at size 1..16
    path = write_bytes(tmp_path, "sealed.bin", body + hashlib.md5(body).digest())
    ok, computed, stored = verify_seal(path, chunk_size=chunk_size)
    assert ok is True
    assert computed == stored == md5_hex(body)


def test_verify_seal_accepts_a_pathlike_and_agrees_with_the_bytes_path(tmp_path):
    body = b"pathlike" * 9
    blob = body + hashlib.md5(body).digest()
    path = tmp_path / "sealed.bin"
    path.write_bytes(blob)
    assert verify_seal(path) == verify_seal(blob) == (True, md5_hex(body), md5_hex(body))
    assert verify_seal(os.fspath(path)) == verify_seal(blob)


def test_verify_seal_handles_a_file_that_is_exactly_the_seal(tmp_path):
    """A 16-byte file has an empty body, so md5("") is the only valid seal."""
    empty_digest = hashlib.md5(b"").digest()
    assert verify_seal(empty_digest) == (True, md5_hex(b""), md5_hex(b""))
    path = write_bytes(tmp_path, "sealonly.bin", bytes(CRYPT15_SEAL_SIZE))
    ok, computed, stored = verify_seal(path)
    assert ok is False
    assert computed == md5_hex(b"")
    assert stored == "00" * CRYPT15_SEAL_SIZE


@pytest.mark.parametrize("size", [0, 1, 15])
def test_verify_seal_refuses_an_input_too_short_to_hold_a_seal(tmp_path, size):
    message = "a sealed file is at least %d bytes" % CRYPT15_SEAL_SIZE
    with pytest.raises(ValueError, match=message):
        verify_seal(bytes(size))
    path = write_bytes(tmp_path, "short-%d.bin" % size, bytes(size))
    with pytest.raises(ValueError, match=message):
        verify_seal(path)


# ---------------------------------------------------------------------------
# encrypt_crypt15 -- the default must be a correct, computed seal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [SQLITE_HEAD, PAYLOAD, SQLITE_HEAD + bytes(100_000)],
    ids=["minimal", "small", "multi-block"],
)
def test_encrypt_crypt15_output_satisfies_md5_of_file_minus_last_16(payload):
    """The whole task, in one assertion, at three payload sizes.

    ``md5(file[:-16]) == file[-16:]`` is literally the comparison the
    importer makes, and it is checked here with hashlib against the
    finished bytes -- not by asking the module to agree with itself.
    """
    blob = Decryptor().encrypt_crypt15(payload, SEAL_TEST_KEY_HEX)
    assert hashlib.md5(blob[:-16]).digest() == blob[-16:]
    assert blob[-16:] != bytes(16)
    assert verify_seal(blob) == (True, md5_hex(blob[:-16]), md5_hex(blob[:-16]))


def test_encrypt_crypt15_seal_covers_header_ciphertext_and_tag(tmp_path):
    """Not just "some 16 bytes": the seal spans every preceding byte.

    Proven by slicing the file into its four documented parts and showing
    the seal is the digest of the first three, in order -- and that no
    shorter span (dropping the tag, or the header) gives the same value.
    """
    blob = Decryptor().encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV)
    header_len = 137  # 2-byte varint + 135 content bytes
    header = blob[:header_len]
    ciphertext = blob[header_len:-CRYPT15_FOOTER_SIZE]
    tag = blob[-CRYPT15_FOOTER_SIZE:-CRYPT15_TRAILER_SIZE]
    seal = blob[-CRYPT15_SEAL_SIZE:]

    assert len(tag) == CRYPT15_TAG_SIZE
    assert header + ciphertext + tag + seal == blob
    assert seal == hashlib.md5(header + ciphertext + tag).digest()
    # Excluding the tag, or the header, must NOT reproduce it.
    assert seal != hashlib.md5(header + ciphertext).digest()
    assert seal != hashlib.md5(ciphertext + tag).digest()

    # And the sealed file still round-trips through the module.
    path = write_bytes(tmp_path, "sealed.crypt15", blob)
    decryptor = Decryptor()
    assert decryptor.detect_format(path) == "crypt15"
    assert decryptor.decrypt_crypt15(path, SEAL_TEST_KEY_HEX) == PAYLOAD
    assert verify_seal(path)[0] is True


def test_encrypt_crypt15_reseals_per_call_so_a_fresh_iv_gets_a_fresh_seal():
    """A new IV changes the ciphertext, so the seal must change with it.

    This is what a hardcoded or carried-over value could never do, and it
    is why the seal has to be computed after encryption rather than
    chosen up front.
    """
    decryptor = Decryptor()
    first = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX)
    second = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX)
    assert first[8:24] != second[8:24]  # fresh IV per call
    assert first[-16:] != second[-16:]  # therefore a fresh seal per call
    assert verify_seal(first)[0] is True
    assert verify_seal(second)[0] is True

    # Pinning the IV pins the whole file, seal included: the computation is
    # deterministic, not random.
    pinned = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV)
    assert pinned == decryptor.encrypt_crypt15(
        PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV
    )
    assert verify_seal(pinned)[0] is True


def test_encrypt_crypt15_seals_a_reference_header_file_too(tmp_path):
    """The seal is computed over the real header, not the generated one."""
    decryptor = Decryptor()
    generated = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV)
    reference_header = generated[:137]

    blob = decryptor.encrypt_crypt15(
        PAYLOAD, SEAL_TEST_KEY_HEX, reference_header=reference_header, iv=FIXED_IV
    )
    assert blob[:137] == reference_header
    assert hashlib.md5(blob[:-16]).digest() == blob[-16:]
    path = write_bytes(tmp_path, "ref.crypt15", blob)
    assert decryptor.decrypt_crypt15(path, SEAL_TEST_KEY_HEX) == PAYLOAD


# ---------------------------------------------------------------------------
# The escape hatch -- an all-zero or wrong seal cannot be written silently
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forced",
    [
        bytes(CRYPT15_SEAL_SIZE),
        b"\xff" * CRYPT15_SEAL_SIZE,
        bytes(range(0x10, 0x20)),
        hashlib.md5(b"some other file entirely").digest(),
    ],
    ids=["all-zero", "all-ff", "patterned", "another-file's-seal"],
)
def test_encrypt_crypt15_refuses_a_forced_wrong_seal_without_the_flag(forced):
    """The fix for the measured defect: no silent wrong seal, zero or not.

    The old code wrote ``b"\\x00" * 16`` by default and its docstring told
    callers to copy a donor file's 16 bytes.  Both shapes are refused
    here, and the error names the value that *should* be there.
    """
    with pytest.raises(ValueError, match="is not this file's seal"):
        Decryptor().encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, trailer=forced)


def test_encrypt_crypt15_forced_wrong_seal_is_allowed_only_when_declared():
    """With the flag, the hatch works -- and the output is provably broken."""
    forced = bytes(CRYPT15_SEAL_SIZE)
    blob = Decryptor().encrypt_crypt15(
        PAYLOAD, SEAL_TEST_KEY_HEX, trailer=forced, allow_broken_seal=True
    )
    assert blob[-16:] == forced
    ok, computed, stored = verify_seal(blob)
    assert ok is False
    assert stored == "00" * CRYPT15_SEAL_SIZE
    assert computed == md5_hex(blob[:-16])


def test_encrypt_crypt15_accepts_a_forced_trailer_that_is_the_correct_seal():
    """Forcing the *right* value is a no-op and needs no flag."""
    decryptor = Decryptor()
    reference = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV)
    correct_seal = reference[-CRYPT15_SEAL_SIZE:]
    blob = decryptor.encrypt_crypt15(
        PAYLOAD, SEAL_TEST_KEY_HEX, iv=FIXED_IV, trailer=correct_seal
    )
    assert blob == reference
    assert verify_seal(blob)[0] is True


def test_encrypt_crypt15_refuses_the_flag_without_a_forced_trailer():
    """An ignored flag is a footgun, so it is refused instead of ignored."""
    with pytest.raises(ValueError, match="meaningless without trailer"):
        Decryptor().encrypt_crypt15(
            PAYLOAD, SEAL_TEST_KEY_HEX, allow_broken_seal=True
        )


@pytest.mark.parametrize("bad_length", [0, 1, 15, 17, 32])
def test_encrypt_crypt15_still_rejects_a_wrong_length_forced_trailer(bad_length):
    """Length is checked before the value, and the flag does not waive it."""
    message = "trailer must be %d bytes" % CRYPT15_TRAILER_SIZE
    with pytest.raises(ValueError, match=message):
        Decryptor().encrypt_crypt15(
            PAYLOAD, SEAL_TEST_KEY_HEX, trailer=bytes(bad_length)
        )
    with pytest.raises(ValueError, match=message):
        Decryptor().encrypt_crypt15(
            PAYLOAD,
            SEAL_TEST_KEY_HEX,
            trailer=bytes(bad_length),
            allow_broken_seal=True,
        )


# ---------------------------------------------------------------------------
# zlib level -- a knob, not a gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("level", [-1, 0, 1, 6, 9])
def test_zlib_level_is_a_knob_not_a_conformance_rule(tmp_path, level):
    """Every level produces a readable, correctly sealed file.

    The old rule was "the compressed stream must start 78 01 or the key is
    rejected".  Refuted: WhatsApp's own writer emits 78 da as well as
    78 01, FLEVEL is informational (RFC 1950 2.2) and the importer uses a
    bare InflaterInputStream.  Nothing here asserts the magic bytes; what
    is asserted is that the level cannot break the round-trip or the seal.
    """
    decryptor = Decryptor()
    blob = decryptor.encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=level)
    path = write_bytes(tmp_path, "lvl%d.crypt15" % level, blob)
    assert decryptor.decrypt_crypt15(path, SEAL_TEST_KEY_HEX) == PAYLOAD
    assert verify_seal(path)[0] is True
    assert hashlib.md5(blob[:-16]).digest() == blob[-16:]


def test_zlib_levels_really_do_differ_so_the_knob_is_not_a_no_op():
    """Guard rail: if every level produced identical bytes, the test above
    would prove nothing.  Level 0 (stored) must be larger than level 9."""
    decryptor = Decryptor()
    compressible = SQLITE_HEAD + b"A" * 50_000
    stored = decryptor.encrypt_crypt15(
        compressible, SEAL_TEST_KEY_HEX, iv=FIXED_IV, zlib_level=0
    )
    packed = decryptor.encrypt_crypt15(
        compressible, SEAL_TEST_KEY_HEX, iv=FIXED_IV, zlib_level=9
    )
    assert len(stored) > len(packed)
    assert stored[-16:] != packed[-16:]  # different bytes -> different seal
    assert verify_seal(stored)[0] is True
    assert verify_seal(packed)[0] is True
    # FLEVEL really does vary with the level, which is why it cannot be a gate.
    assert zlib.compress(compressible, 1)[:2] != zlib.compress(compressible, 9)[:2]


@pytest.mark.parametrize("bad_level", [-2, 10, 99, -100])
def test_encrypt_crypt15_rejects_an_out_of_range_zlib_level(bad_level):
    with pytest.raises(ValueError, match="zlib_level must be between"):
        Decryptor().encrypt_crypt15(
            PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=bad_level
        )


def test_zlib_level_default_is_a_preference_inside_the_accepted_range():
    assert ZLIB_LEVEL_MIN == -1
    assert ZLIB_LEVEL_MAX == 9
    assert ZLIB_LEVEL_MIN <= ZLIB_LEVEL_DEFAULT <= ZLIB_LEVEL_MAX
    # The DEFAULT VALUE is pinned, the output SHAPE is not. Those are
    # different claims: 'the stream must start 78 01' is refuted and no
    # test asserts it, while 'the cheap level is what we pay by default'
    # is a deliberate cost choice on a 288 MB store and must not drift
    # silently. Measured: with only the range assertion above, a quiet
    # 1 -> 6 edit passed the whole suite.
    assert ZLIB_LEVEL_DEFAULT == 1  # cost preference, NOT conformance
    # Signature default and module constant must not drift apart.
    import inspect

    signature = inspect.signature(Decryptor.encrypt_crypt15)
    assert signature.parameters["zlib_level"].default == ZLIB_LEVEL_DEFAULT
    assert signature.parameters["trailer"].default is None
    assert signature.parameters["allow_broken_seal"].default is False


# ---------------------------------------------------------------------------
# Documentation guard rails
# ---------------------------------------------------------------------------


def test_the_module_no_longer_tells_callers_to_copy_a_trailer():
    """The docstring that caused the loop must not come back.

    Checked as source text because the instruction lived in prose, and
    prose is what the next reader will act on.
    """
    import Utility.decryptor as module

    source = open(module.__file__, encoding="utf-8").read().lower()

    for refuted in (
        "preserved verbatim on re-encryption",
        "must be preserved: pass it",
        "pass it as the ``trailer`` argument",
        "the original file's final 16 bytes",
        "zlib compression **level 1**",
        "the compressed stream must start with",
        "levels 6/9 are",
        "zlib_level_accepted",
    ):
        assert refuted not in source, refuted

    # And the replacement is stated: the seal is md5 over the rest.
    assert "md5" in source
    assert "seal" in source
    assert "allow_broken_seal" in source


def test_the_module_still_refuses_to_claim_a_synthetic_archive_restores():
    """Unchanged obligation: a correct seal is not a successful import."""
    import Utility.decryptor as module

    source = open(module.__file__, encoding="utf-8").read().lower()
    assert "importer gate" in source
    assert "unsolved research problem" in source
    for forbidden in (
        "restore works",
        "will restore",
        "can be restored onto",
        "restores onto",
        "successfully restored",
        "accepted by whatsapp and restored",
        "seal is sufficient",
    ):
        assert forbidden not in source, forbidden


#: The key-shape detector, named so the guard below and its own positive
#: control are provably the SAME instrument. 64 hex characters is the shape
#: of this project's E2E key; nothing of that shape belongs in the tree.
_KEY_SHAPED = re.compile(r"[0-9a-fA-F]{64}")


def test_the_key_shape_detector_really_detects_a_key_shape():
    """Positive control for the guard below.

    The guard is a *scan*: on a clean file it finds nothing and therefore
    asserts nothing, so on its own it can never be seen to fire and would
    stay green if the pattern were broken (``[0-9a-f]{640}``, say, or an
    un-compiled string). This test drives the same compiled pattern with a
    planted 64-hex literal and with near-misses on both sides of the
    boundary, so the guard's silence means "clean", not "blind".
    """
    planted = "ab" * 32  # 64 hex chars, visibly patterned, not a real key
    assert len(planted) == 64
    found = _KEY_SHAPED.findall("prefix " + planted + " suffix")
    assert found == [planted]
    # Boundary: 63 hex chars must NOT match, 64 must.
    assert not _KEY_SHAPED.findall("ab" * 31 + "a")
    assert _KEY_SHAPED.findall("cd" * 32)
    # And a 32-hex md5 digest (what this suite legitimately quotes) is short
    # enough to pass, which is why the guard is scoped to 64.
    assert not _KEY_SHAPED.findall("0123456789abcdef" * 2)


def test_this_file_contains_no_key_shaped_literal():
    """Guard rail: no 64-hex-char password literal may appear in this file."""
    source = open(__file__, encoding="utf-8").read()
    matches = _KEY_SHAPED.findall(source)
    assert matches == [], "64-hex literal in a test file: %s..." % (
        matches[0][:8] if matches else ""
    )


# ---------------------------------------------------------------------------
# Argument types: the holes an adversarial reviewer measured on the new
# parameters. None of them could produce a WRONG seal -- the seal comparison
# catches that -- but each accepted or mis-reported an input that is a caller
# bug, and the whole point of this module is that a mistake here is silent
# until a 288 MB restore has already failed.
# ---------------------------------------------------------------------------


class TestArgumentTypesAreRefusedNotCoerced:
    @pytest.mark.parametrize("level", [True, False])
    def test_a_bool_zlib_level_is_refused_rather_than_read_as_1_or_0(
        self, level
    ):
        """``isinstance(True, int)`` is True and ``True == 1``.

        So a bare range check silently accepted ``zlib_level=True`` as
        level 1 and ``False`` as level 0. A bool is never a deliberate
        compression level; it is a caller who passed the wrong variable.
        """
        with pytest.raises(ValueError, match="zlib_level must be an int"):
            Decryptor().encrypt_crypt15(
                PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=level
            )

    @pytest.mark.parametrize("level", [1.5, 1.0, "1", None, b"1", [1]])
    def test_a_non_int_zlib_level_raises_this_modules_own_valueerror(
        self, level
    ):
        """Previously a float or str escaped as a bare ``TypeError``.

        A ``TypeError`` from a range comparison names neither the argument
        nor the valid range, so the caller learns nothing.
        """
        with pytest.raises(ValueError) as excinfo:
            Decryptor().encrypt_crypt15(
                PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=level
            )
        message = str(excinfo.value)
        assert "zlib_level must be an int" in message
        assert repr(level) in message

    def test_an_int_zlib_level_in_range_still_works(self):
        """The other state: the guard rejects types, not valid levels."""
        for level in (-1, 0, 1, 6, 9):
            blob = Decryptor().encrypt_crypt15(
                PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=level
            )
            ok, computed, stored = verify_seal(blob)
            assert ok, (level, computed, stored)

    @pytest.mark.parametrize("bad", [5, 0, -1, 1.5, None, object()])
    def test_verify_seal_refuses_a_non_path_non_buffer_argument(self, bad):
        """Builtin ``open()`` takes an int as a FILE DESCRIPTOR.

        So ``verify_seal(5)`` used to stat and digest whatever fd 5 happened
        to be in that process -- a result with no relationship to any
        backup, reported in the same ``(ok, computed, stored)`` shape as a
        real answer.
        """
        with pytest.raises(ValueError, match="takes a path or the file's bytes"):
            verify_seal(bad)

    def test_verify_seal_still_accepts_every_shape_it_documents(self, tmp_path):
        """The other state, so the guard above is not just a blanket refusal."""
        blob = Decryptor().encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX)
        target = tmp_path / "shapes.crypt15"
        target.write_bytes(blob)
        for value in (
            blob,
            bytearray(blob),
            memoryview(blob),
            str(target),
            target,
        ):
            ok, computed, stored = verify_seal(value)
            assert ok, type(value).__name__
            assert computed == stored


class TestZlibDefaultIsPinnedAsACostChoice:
    def test_the_default_is_the_cheap_level_and_the_knob_still_moves(self):
        """Pins the VALUE without re-asserting the refuted output SHAPE.

        The old ``ZLIB_LEVEL_ACCEPTED == 1`` assertion was deleted because
        its NAME and its surrounding prose claimed level 1 was a conformance
        requirement, which is measured false (the app itself emits 78da on
        one backup and 7801 on another). What is true is that level 1 is a
        deliberate COST choice on a multi-hundred-megabyte store, and
        nothing was left to notice it changing.
        """
        assert ZLIB_LEVEL_DEFAULT == 1
        # ... and it is genuinely only a preference: another level produces a
        # different encoding that is just as valid, and still seals.
        cheap = Decryptor().encrypt_crypt15(PAYLOAD, SEAL_TEST_KEY_HEX)
        dense = Decryptor().encrypt_crypt15(
            PAYLOAD, SEAL_TEST_KEY_HEX, zlib_level=9
        )
        assert cheap != dense
        assert verify_seal(cheap)[0] is True
        assert verify_seal(dense)[0] is True


# ---------------------------------------------------------------------------
# The escape hatch must stay out of production code
# ---------------------------------------------------------------------------

#: Directories that are build output or a vendored environment, never source.
_NON_SOURCE_DIRS = {"build", "dist", "wmv-venv", "__pycache__", ".git"}

#: The only two places a seal override may legitimately appear: the function
#: that defines it, and the tests that use it to build files the importer is
#: MEANT to reject.
_SEAL_OVERRIDE_ALLOWED = ("Utility/decryptor.py",)


def _repo_python_files():
    """Every tracked-looking ``.py`` under the repo root, excluding output."""
    root = pathlib.Path(__file__).resolve().parent.parent
    for path in root.rglob("*.py"):
        rel = path.relative_to(root)
        if _NON_SOURCE_DIRS & set(rel.parts):
            continue
        if rel.parts[0] == "tests":
            continue
        yield rel.as_posix(), path


class TestSealEscapeHatchIsNotReachableFromProduction:
    """A local twin of the CI job, so the gate runs in the coverage gate too.

    The campaign's measured defect was a container whose final 16 bytes were
    not ``md5(everything before)``: of 7 project-written crypt15 files, 4
    carried an all-zero seal and 3 carried a DONOR file's seal. Both are now
    refused unless a caller passes ``allow_broken_seal=True``, whose only
    legitimate purpose is building a file the importer should reject. A
    production builder that passed it would reinstate the entire defect with
    no visible symptom until a multi-hour restore had already failed.
    """

    def test_allow_broken_seal_appears_only_in_the_decryptor_and_tests(self):
        offenders = [
            rel
            for rel, path in _repo_python_files()
            if rel not in _SEAL_OVERRIDE_ALLOWED
            and "allow_broken_seal" in path.read_text(encoding="utf-8", errors="replace")
        ]
        assert offenders == [], (
            "allow_broken_seal reached production code: %s. That flag only "
            "ever builds a deliberately-unimportable file for a negative "
            "test." % offenders
        )

    def test_a_trailer_override_appears_only_in_the_decryptor_and_tests(self):
        pattern = re.compile(r"\btrailer\s*=")
        offenders = [
            rel
            for rel, path in _repo_python_files()
            if rel not in _SEAL_OVERRIDE_ALLOWED
            and pattern.search(path.read_text(encoding="utf-8", errors="replace"))
        ]
        assert offenders == [], (
            "a trailer= override reached production code: %s. The final 16 "
            "bytes are COMPUTED from the finished file." % offenders
        )

    def test_the_scan_really_reaches_production_files(self):
        """Anti-tautology: an empty file list would pass both tests above.

        So assert the walk actually sees the modules that matter, and that it
        correctly excludes ``tests/`` (which legitimately holds 14 call
        sites) and build output.
        """
        seen = {rel for rel, _ in _repo_python_files()}
        for required in ("Utility/decryptor.py", "Utility/reconciler.py", "wv.py"):
            assert required in seen, required
        assert not [rel for rel in seen if rel.startswith("tests/")]
        assert not [rel for rel in seen if rel.startswith(("build/", "dist/"))]
        # and the scan would genuinely FIND the string if it were there:
        # the one allowed file does contain it.
        root = pathlib.Path(__file__).resolve().parent.parent
        decryptor = (root / "Utility" / "decryptor.py").read_text(encoding="utf-8")
        assert "allow_broken_seal" in decryptor
        assert re.search(r"\btrailer\s*=", decryptor)

    def test_no_production_module_hardcodes_a_sixteen_zero_byte_trailer(self):
        """The literal shape of the historical defect, banned by grep.

        ``encrypt_crypt15`` used to default ``trailer`` to ``b"\x00" * 16``.
        Nothing in production should construct a 16-zero-byte tail again.
        """
        patterns = [
            re.compile(r'b"\\x00"\s*\*\s*16'),
            re.compile(r"b'\\x00'\s*\*\s*16"),
            re.compile(r"b\"\\0\"\s*\*\s*16"),
        ]
        offenders = []
        for rel, path in _repo_python_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            if any(p.search(text) for p in patterns):
                offenders.append(rel)
        assert offenders == [], offenders
