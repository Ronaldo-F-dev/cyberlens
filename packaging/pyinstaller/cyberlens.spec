# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the standalone CyberLens binary used by the .deb/.exe/.dmg
packages (see packaging/README.md). Freezes src/cyberlens/cli.py into a single
onefile executable including the Python interpreter and every dependency.

Run from the repo root:
    pyinstaller packaging/pyinstaller/cyberlens.spec --distpath dist --workpath build

Playwright browser binaries are deliberately NOT bundled (they're 300MB+ each) —
end users run `cyberlens install-browsers` after install instead. WeasyPrint's
native Pango/Cairo/GDK-pixbuf libraries are also not bundled; they must be
present on the system (apt Depends on Linux, GTK3 Runtime on Windows, Homebrew
on macOS — see packaging/README.md for the exact per-OS story).
"""

from PyInstaller.utils.hooks import collect_all, collect_data_files

datas = []
binaries = []
hiddenimports = ["cyberlens.cli"]

datas += collect_data_files("pyfiglet")

for package in ("cyberlens", "weasyprint", "playwright"):
    pkg_datas, pkg_binaries, pkg_hiddenimports = collect_all(package)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hiddenimports

a = Analysis(
    ["../../src/cyberlens/cli.py"],
    pathex=["../../src"],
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
    a.binaries,
    a.datas,
    [],
    name="cyberlens",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # PyInstaller only actually embeds this into the binary on Windows (a
    # .ico); on Linux/macOS it's silently ignored, so one spec file can
    # target all three OSes without conditionals.
    icon="../icon/cyberlens.ico",
)
