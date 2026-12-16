#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Synthetic fixtures for the backup-format and compatibility-matrix tests.

Everything under this package is **synthesised from scratch**: no real backup,
no real E2E key, no real phone number and no real chat content ever reaches
here.

Two builder modules, both live:

* :mod:`tests.fixtures.wa_synth` -- the cross-version / cross-device
  compatibility matrix (``tests/test_compat_matrix.py``): crypt12/14/15
  backups at every documented header geometry, plus Android modern / reduced /
  legacy and iOS ``ChatStorage`` store shapes.
* :mod:`tests.fixtures.synthetic_backup` -- the crypt15 fixtures used by
  ``tests/test_cli.py`` and ``tests/test_decryptor.py``.

They overlap (both can build a crypt15 archive) because they were written for
different test files; consolidating them is a tidy-up worth doing, but neither
is dead code and the duplication is in fixture builders only, never in a
contract under test. Every key in both is a visibly patterned placeholder
(``"deadbeef" * 8`` and friends) so that neither a secret scanner nor a human
reviewer can mistake one for a real credential.
"""
