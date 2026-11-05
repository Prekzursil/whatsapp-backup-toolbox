# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for WhatsApp Archive Viewer.
#
# Recipe recovered from the Sep 30 snapshot in the previous install
# (C:\Program Files\WhatsApp Archive Viewer\app\WhatsAppArchiveViewer.spec),
# adapted for the current main.py:
#   - added 'assets' datas  -> ICON_PATH (main.py derives it from __file__) and
#     fonts resolved via resource_add_path(sys._MEIPASS)
#   - added 'about', 'credits', 'LICENSE' -> opened by cwd-relative paths in
#     View/LoginScreen/login_screen.py:81,85,87
#   - collect_submodules('decryption') -> protobuf pb2 modules imported inside
#     functions (decrypt14_15.py:540-541) and Controller/login_screen.py:129
#   - icon switched to the repo's own assets/images/app-icon.ico (the old spec
#     pointed at D:/whatsapp-reunion/tools/wavicon.ico, which no longer exists)
#   - contents_directory='.' -> flat PyInstaller-5-style layout: bundled files
#     sit next to the exe, so sys._MEIPASS == exe dir and the cwd-based lookups
#     (KV_DIRS = cwd/View in main.py:109, open('about') etc.) resolve when the
#     exe is launched with cwd = its own directory (double-click / shortcut
#     with WorkingDirectory set)
#   - upx=False -> UPX is known to corrupt Kivy/SDL2 DLLs
import os
from PyInstaller.utils.hooks import collect_submodules
from PyInstaller.utils.hooks import collect_all


def tree_tuples(src, dest, skip_dirs=('__pycache__', '.serena', '.pytest_cache')):
    """Walk src and emit (src_file, dest_dir) tuples, skipping caches."""
    out = []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            if f.endswith('.pyc'):
                continue
            s = os.path.join(root, f)
            rel = os.path.relpath(s, src)
            out.append((s, os.path.dirname(os.path.join(dest, rel)) or '.'))
    return out


datas = tree_tuples('View', 'View')
datas += tree_tuples('dbs', 'dbs')
datas += tree_tuples('assets', 'assets')
datas += [('about', '.'), ('credits', '.'), ('LICENSE', '.')]
binaries = []
hiddenimports = ['version']
hiddenimports += collect_submodules('Controller')
hiddenimports += collect_submodules('View')
hiddenimports += collect_submodules('dbs')
hiddenimports += collect_submodules('decryption')
tmp_ret = collect_all('kivymd')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='WhatsAppArchiveViewer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='assets/images/app-icon.ico',
    contents_directory='.',
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='WhatsAppArchiveViewer',
)
