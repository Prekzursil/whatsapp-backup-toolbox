#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Make the project root importable when pytest runs under ``python -I``
(isolated mode keeps the working directory out of ``sys.path``)."""

import sys
from pathlib import Path

PROJECT_ROOT = str(Path(__file__).resolve().parents[1])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
