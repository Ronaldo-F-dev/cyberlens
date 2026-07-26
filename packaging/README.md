# CyberLens packaging

Produces a standalone `cyberlens` binary (PyInstaller — bundles the Python
interpreter, so end users don't need Python/pip installed) and wraps it in a
native installer per OS: `.deb` (Debian/Ubuntu), `.exe` (Windows, via Inno
Setup), `.dmg` (macOS, a `.pkg` inside a disk image). A `snap/snapcraft.yaml`
also exists as a fourth, independent distribution channel (`snap install
cyberlens`) — see the dedicated section below.

Playwright browser engines are **not** bundled (~300MB+ each) — after
installing, run `cyberlens install-browsers` once to download one. Every
scanner except storage/clickjacking/xss and the crawler's JS-rendering path
works without it.

## Layout

```
packaging/
├── icon/{cyberlens.svg,.png,.ico,.icns,generate.py}
├── pyinstaller/cyberlens.spec   # shared spec, used by all three OS builds
├── debian/{control,postinst,build.sh}
├── windows/installer.iss
└── macos/{distribution.xml,resources/conclusion.html,build_pkg.sh}
```

## Icon

`packaging/icon/cyberlens.svg` is the source (a magnifying lens + shield,
hand-written — no design tool used); `generate.py` rasterizes it to the
per-platform formats via `cairosvg`/Pillow. Re-run it after editing the SVG:

```bash
pip install cairosvg pillow  # not runtime dependencies of CyberLens itself
python packaging/icon/generate.py
```

Wired in:
- **Windows**: `cyberlens.ico` is embedded directly into the frozen binary
  (`icon=` in `cyberlens.spec`) and set as the installer's icon (`SetupIconFile`
  in `installer.iss`), so both the exe and its Start Menu/Add-or-Remove-Programs
  entry show it.
- **Snap**: `cyberlens.png` is referenced as `icon:` in `snap/snapcraft.yaml`,
  shown on the Snap Store listing page.
- **macOS**: `cyberlens.icns` exists but isn't wired into `build_pkg.sh` yet —
  a flat `.pkg`/`.dmg` doesn't really have anywhere to show an app icon since
  there's no `.app` bundle or Dock presence for a CLI tool. Customizing the
  `.dmg`'s own Finder icon is possible but needs Finder-driven steps
  (`osascript`/`SetFile`) that are fragile in headless CI — left for later if
  it turns out to matter.
- **Linux `.deb`**: not wired to anything yet — the package installs a bare
  CLI binary with no `.desktop` entry, so there's no icon slot to fill unless
  one gets added deliberately (a separate, larger change than "add an icon").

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

## Snap (`snap install cyberlens`)

`snap/snapcraft.yaml` builds an independent snap package — not related to
the PyInstaller binary above; the Python plugin builds the app straight from
`pyproject.toml`/`src/` inside the snap. Strict confinement, `base: core24`.

**Why not `apt install cyberlens` directly**: getting into Debian/Ubuntu's
own archives requires a sponsoring maintainer and a review process that can
take months; a snap gets `snap install cyberlens` (Ubuntu's own default
package manager since 16.04) without that wait. If genuine `apt install`
support is wanted later, the realistic path is a PPA on Launchpad wrapping
the existing `.deb`, not upstream Debian/Ubuntu inclusion.

- `stage-packages` bundles WeasyPrint's Pango/Cairo/GDK-pixbuf libraries and
  headless Chromium's runtime shared libraries (`libnss3`, `libatk*`, etc. —
  named for Ubuntu 24.04/noble, which renamed several to a `*t64` suffix).
- `PLAYWRIGHT_BROWSERS_PATH` is pointed at `$SNAP_USER_COMMON` (writable,
  survives snap refreshes) since `$SNAP` itself is read-only at runtime —
  same "run `cyberlens install-browsers` once after installing" workflow as
  the other packages, browsers are not bundled in the snap either.
- Plugs: `network`/`network-bind` (scanning targets, OSV.dev lookups),
  `home`/`removable-media` (writing the report to `-o` wherever the user
  points), `browser-support` (Chromium's own internal sandboxing under
  strict confinement).

**Not build-tested** — this sandbox has no `snapcraft` and no passwordless
`sudo` to install it, so `snap/snapcraft.yaml` has only been checked for
valid YAML syntax, not actually built or run. The CI job
(`build-linux-snap` in `release.yml`) does a real build via
`snapcore/action-build` and installs+smoke-tests the result on a GitHub
Actions Ubuntu runner — treat the first tagged release as the first real
test of this package, same caveat as the untested Windows/macOS builds
above. The two highest-risk unknowns to watch in that first run: whether
`browser-support` is sufficient for headless Chromium to actually launch
under strict confinement, and whether the `*t64` package names resolve
correctly in the snap build's base.

**Publishing to the Snap Store requires your own Canonical/Ubuntu One
account** — register the `cyberlens` name once at snapcraft.io, run
`snapcraft export-login` to get a non-interactive credentials file, then add
its contents as the `SNAPCRAFT_STORE_CREDENTIALS` GitHub Actions secret.
Without that secret, `build-linux-snap` still builds and smoke-tests the
snap and attaches the raw `.snap` file to the GitHub Release (installable
locally via `sudo snap install --dangerous cyberlens_VERSION_amd64.snap`),
it just skips the actual Store publish step.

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
