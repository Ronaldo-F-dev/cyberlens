# CyberLens packaging

Produces a standalone `cyberlens` binary (PyInstaller — bundles the Python
interpreter, so end users don't need Python/pip installed) and wraps it in a
native installer per OS: `.deb` (Debian/Ubuntu), `.exe` (Windows, via Inno
Setup), `.dmg` (macOS, a `.pkg` inside a disk image).

Playwright browser engines are **not** bundled (~300MB+ each) — after
installing, run `cyberlens install-browsers` once to download one. Every
scanner except storage/clickjacking/xss and the crawler's JS-rendering path
works without it.

## Layout

```
packaging/
├── pyinstaller/cyberlens.spec   # shared spec, used by all three OS builds
├── debian/{control,postinst,build.sh}
├── windows/installer.iss
└── macos/{distribution.xml,resources/conclusion.html,build_pkg.sh}
```

## Automated builds (recommended)

`.github/workflows/release.yml` builds all three packages on GitHub-hosted
Linux/Windows/macOS runners whenever a `v*.*.*` tag is pushed (or via manual
`workflow_dispatch`), smoke-tests each binary (`--help` + a `scan-local`
run), and attaches the resulting `.deb`/`.exe`/`.dmg` to a GitHub Release.

```bash
git tag v0.1.0
git push origin v0.1.0
```

## What's actually been tested vs. not

- **Linux `.deb`**: built and installed end-to-end in a real Ubuntu 24.04
  environment during development — the frozen binary runs `scan-local`,
  `scan` (network), and PDF generation (WeasyPrint) all successfully. The
  `.deb`'s file layout was verified by extracting it and running the binary
  from the extracted `usr/bin/cyberlens`. High confidence.
- **Windows `.exe`** and **macOS `.dmg`**: written against each platform's
  standard, well-documented packaging conventions (Inno Setup's PATH-registry
  idiom; `pkgbuild`/`productbuild` with a Distribution XML conclusion
  screen), but **not built or run on an actual Windows/macOS machine** — this
  development environment is Linux-only. The CI workflow's smoke-test step
  is what actually validates them; treat the first real release as the first
  real test of those two jobs, and check the Actions run logs before
  announcing a release.

## WeasyPrint's native dependency (Pango/Cairo/GDK-pixbuf)

WeasyPrint (used for `--format pdf`) binds to system Pango/Cairo/GDK-pixbuf
libraries — PyInstaller bundles the Python code but not these OS-level
shared libraries. `--format html`/`--format json` never need them.

- **Linux**: the `.deb`'s `Depends:` line pulls in `libpango-1.0-0`,
  `libpangocairo-1.0-0`, `libcairo2`, `libgdk-pixbuf-2.0-0`, `libglib2.0-0`
  automatically via apt. Nothing else required.
- **Windows**: requires the "GTK3 Runtime for Windows" (the CI job installs
  it via `choco install gtk-runtime` before building/testing). If an end
  user hits a WeasyPrint import error, that's the fix.
- **macOS**: requires Homebrew's `pango`/`gdk-pixbuf`/`libffi` (the CI job
  installs these via `brew install pango gdk-pixbuf libffi`). Same story for
  end users without Homebrew: PDF generation may not work without it, but
  the rest of the tool still does.

## Building a single platform locally

```bash
# 1. Freeze the binary (from the repo root, in a venv with the project installed)
pip install -e . pyinstaller
pyinstaller packaging/pyinstaller/cyberlens.spec --distpath dist --workpath build

# 2a. Linux: wrap it in a .deb
bash packaging/debian/build.sh 0.1.0 dist/cyberlens dist

# 2b. Windows (after installing Inno Setup): wrap it in an installer
mkdir packaging\windows\input
copy dist\cyberlens.exe packaging\windows\input\cyberlens.exe
iscc packaging\windows\installer.iss /DCyberLensVersion=0.1.0

# 2c. macOS: wrap it in a .pkg + .dmg
bash packaging/macos/build_pkg.sh 0.1.0 dist/cyberlens dist
```
