"""Zero-setup helpers: fetch the Camoucat (formerly Camoufox) engine, install enterprise
policies next to it, and download a checksum-verified Tor Expert Bundle.

Honesty notes:
* The Camoucat browser and Tor are downloaded at setup time; they are
  not bundled in this repo or the release exe (size + licensing +
  update cadence). First choice is Dost's slim engine mirror: the
  `mirror-latest` GitHub release tag carries Camoucat stripped of
  debug symbols / crash-reporter / updater bloat and re-packed as
  .tar.xz (plus Tor bundles), each with a .sha256 verified before
  extracting, downloaded resumably (.part + HTTP Range) for slow
  connections. No api.github.com call, so no 60/hr unauthenticated
  rate limit and no breakage if upstream renames/moves. Fallbacks:
  the previous per-release mirror zip, then the official upstream
  distribution point. DOST_NO_MIRROR=1 skips mirrors;
  DOST_MIRROR_BASE overrides the mirror base URL (e.g. a future
  separate dost-engine repo).
* Tor: version is PINNED below. The archive's SHA256 is checked against
  Tor Project's sha256sums-signed-build.txt fetched over HTTPS from
  dist.torproject.org. We do not GPG-verify that sums file (no gpg
  dependency); the trust anchor is HTTPS to dist.torproject.org plus
  the pinned version. Verify manually with the .asc if you need more.
* policies.json is copied into <engine dir>/distribution/ -- that
  modifies the browser install directory, which is exactly Firefox's
  enterprise-policy location. It is done only by `dost setup` / the
  GUI first-run prompt, never silently on launch.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import re
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from . import engine as engine_mod

# Pinned Tor Browser / Expert Bundle release (stable, verified current
# on dist.torproject.org Dec 2026). Bump deliberately, not automatically.
def setup_log(home: Path, log=print):
    """Tee setup messages to <home>/setup.log (v0.3.9: setup errors
    used to flash in the GUI status bar and vanish -- the 1 GB +
    1.4 GB double download left no trace). Best-effort: logging
    failures never break setup."""
    home = Path(home)
    try:
        home.mkdir(parents=True, exist_ok=True)
    except OSError:
        return log
    def tee(*args):
        msg = " ".join(str(a) for a in args)
        try:  # open per write: no persistent handle (Windows locks)
            with open(home / "setup.log", "a", encoding="utf-8",
                      errors="replace") as fh:
                fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
        except OSError:
            pass
        log(msg)
    return tee


TOR_VERSION = "16.0.4"
TOR_BASE = f"https://dist.torproject.org/torbrowser/{TOR_VERSION}"


def tor_bundle_name(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64",
            "arm64": "aarch64", "i686": "i686", "x86": "i686"}.get(machine)
    os_name = {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(system)
    if not arch or not os_name:
        raise RuntimeError(f"no Tor Expert Bundle for {system}/{machine}; "
                           "install tor manually")
    if os_name == "windows" and arch == "aarch64":
        raise RuntimeError("no Windows ARM64 Tor Expert Bundle; install tor manually")
    return f"tor-expert-bundle-{os_name}-{arch}-{TOR_VERSION}.tar.gz"


def parse_sha256sums(text: str, filename: str) -> str:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == filename:
            return parts[0].lower()
    raise RuntimeError(f"{filename} not found in Tor sha256sums file")


def verify_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest().lower() != expected.lower():
        raise RuntimeError(
            f"SHA256 mismatch for {path.name}: got {digest.hexdigest()}, "
            f"expected {expected}; refusing to extract")


def _open_with_headers(url: str, headers: dict, opener=None):
    """Open url with extra headers. Test openers may accept
    (url, headers) or just (url); real requests go through urllib."""
    if opener is not None:
        import inspect
        try:
            params = inspect.signature(opener).parameters
            takes_headers = len(params) >= 2 or any(
                p.kind == inspect.Parameter.VAR_POSITIONAL
                for p in params.values())
        except (TypeError, ValueError):
            takes_headers = False
        return opener(url, headers) if takes_headers else opener(url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "Dost-Setup", **headers})
    return urllib.request.urlopen(request, timeout=120)


def download_with_resume(url: str, dest: Path, log=print, opener=None,
                         progress=None, cancel=None) -> Path:
    """Download url to dest via a .part file with HTTP Range resume.

    If a .part from an interrupted download exists, request
    Range: bytes=<have>-; a 206 response appends, a 200 (server
    ignored Range) restarts from zero, a 416 (part already complete
    or stale) discards the part and retries fresh once. Progress is
    logged at most every 5%. On success the .part is renamed to dest;
    on failure the .part stays for the next attempt to resume.
    progress(downloaded, total) is called as bytes arrive (total 0 =
    unknown length; throttled to 1% steps / 1 MB) for GUI progress
    bars; log keeps its old text signature."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = Path(str(dest) + ".part")
    for attempt in (0, 1):
        existing = part.stat().st_size if part.exists() else 0
        headers = {"Range": f"bytes={existing}-"} if existing else {}
        try:
            response = _open_with_headers(url, headers, opener)
        except urllib.error.HTTPError as exc:
            if exc.code == 416 and existing and attempt == 0:
                part.unlink(missing_ok=True)
                continue
            raise
        with response:
            status = getattr(response, "status", None) or 200
            resp_headers = getattr(response, "headers", None) or {}
            try:
                length = int(resp_headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if status == 206 and existing:
                mode, downloaded = "ab", existing
                total = existing + length
                log(f"resuming {dest.name} at {existing // (1024 * 1024)} MB")
            else:
                mode, downloaded, total = "wb", 0, length
            last_pct = -5
            last_progress = -1
            if progress:
                progress(downloaded, total)
            with open(part, mode) as fh:
                while True:
                    _check_cancel(cancel)
                    chunk = response.read(256 * 1024)
                    if not chunk:
                        break
                    fh.write(chunk)
                    downloaded += len(chunk)
                    if progress and (total <= 0
                                     or downloaded * 100 // total
                                     != last_progress):
                        last_progress = (downloaded * 100 // total
                                         if total > 0 else -1)
                        progress(downloaded, total)
                    if total > 0:
                        pct = downloaded * 100 // total
                        if pct >= last_pct + 5:
                            last_pct = pct
                            log(f"downloading {dest.name}: {pct}% "
                                f"({downloaded // (1024 * 1024)}/"
                                f"{total // (1024 * 1024)} MB)")
            if progress:
                progress(downloaded, total or downloaded)
            if total > 0 and downloaded != total:
                # Short/over read: keep .part so the next attempt
                # resumes instead of producing a corrupt archive
                # that only fails later at checksum (v0.3.9 fix).
                raise RuntimeError(
                    f"incomplete download of {dest.name}: got "
                    f"{downloaded} of {total} bytes; partial file kept "
                    f"at {part.name} -- run setup again to resume")
        break
    for attempt in range(5):
        try:
            part.replace(dest)
            break
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.2 * (attempt + 1))  # Windows AV lock retry
    return dest


def _download(url: str, dest: Path, opener=None, progress=None,
              cancel=None) -> None:
    download_with_resume(url, Path(dest), log=lambda *a: None,
                         opener=opener, progress=progress, cancel=cancel)


# --- Dost slim engine mirror ---------------------------------------------
# The mirror-engine workflow (manual dispatch, only when the engine/Tor
# version changes) publishes to the `mirror-latest` tag:
#   camoucat-<tag>.tar.xz + .sha256  (upstream zip stripped of
#     *.pdb/*.dbg/*.ilk, crashreporter*, minidump-analyzer*,
#     pingsender*, updater*, maintenanceservice*, re-packed xz -6)
#   tor-<tag>.tar.gz + .sha256       (verified Expert Bundle)
# (win64 + linux64 engine; win64 + linux64 + linux-arm64 Tor -- other
# platforms 404 on the mirror and fall back upstream automatically.)
# Normal Dost releases carry only Dost.exe/Dost-windows.zip (~16 MB);
# first-run setup pulls the engine from here, resumably. A future
# separate dost-engine repo only needs DOST_MIRROR_BASE pointed at it.
MIRROR_BASE = "https://github.com/fazalafd/Dost/releases/download/mirror-latest"
# Pre-v0.3.4 per-release mirror (unmodified upstream zip), compat fallback.
LEGACY_MIRROR_BASE = "https://github.com/fazalafd/Dost/releases/latest/download"


class SetupCancelled(RuntimeError):
    """Setup download cancelled by the user (e.g. Import Engine
    pressed while a download was running). .part is kept for resume;
    never fall back to another download after a cancel."""


def _check_cancel(cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise SetupCancelled("setup download cancelled")


class MirrorChecksumError(RuntimeError):
    """Mirror archive downloaded but SHA256 mismatched: refuse outright
    (never silently fall back -- a mismatch means tampering/corruption)."""


def mirror_base() -> str:
    return os.environ.get("DOST_MIRROR_BASE", MIRROR_BASE).rstrip("/")


def mirror_bases() -> list[str]:
    """Mirror bases to try, in order. An explicit DOST_MIRROR_BASE
    (fork / future dost-engine repo) replaces both defaults."""
    override = os.environ.get("DOST_MIRROR_BASE")
    if override:
        return [override.rstrip("/")]
    return [MIRROR_BASE, LEGACY_MIRROR_BASE]


def mirror_platform(system: str | None = None,
                    machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "64", "amd64": "64",
            "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"windows": "win", "linux": "linux", "darwin": "macos"}.get(system)
    if not arch or not os_name:
        raise RuntimeError(f"no mirror asset for {system}/{machine}")
    if os_name == "win":
        return "win64" if arch == "64" else "win-arm64"
    if os_name == "linux":
        return "linux64" if arch == "64" else "linux-arm64"
    return "macos-x64" if arch == "64" else "macos-arm64"


def parse_sha256_file(text: str) -> str:
    """First 64-hex token of a .sha256 file ('<hash>  <filename>')."""
    match = re.search(r"\b[0-9a-fA-F]{64}\b", text)
    if not match:
        raise RuntimeError("no SHA256 digest in .sha256 file")
    return match.group(0).lower()


def verify_sha256_file(path: Path, sha_url: str, opener=None) -> None:
    """Fetch a .sha256 file from sha_url and verify path against it."""
    with _open_with_headers(sha_url, {}, opener) as resp:
        expected = parse_sha256_file(resp.read().decode(errors="replace"))
    verify_sha256(path, expected)


def _mirror_fetch(filename: str, dest: Path, log=print, opener=None,
                  base: str | None = None, progress=None, cancel=None) -> Path:
    """Download <mirror>/<filename> after fetching its .sha256 first
    (so a 404 platform fails fast, before a large download), resumably
    via .part + Range, then verify. Raises MirrorChecksumError on
    mismatch (corrupt archive deleted); any other error means
    'mirror unavailable' and the caller falls back."""
    if os.environ.get("DOST_NO_MIRROR") == "1":
        raise RuntimeError("mirror disabled via DOST_NO_MIRROR=1")
    base = (base or mirror_base()).rstrip("/")
    with _open_with_headers(f"{base}/{filename}.sha256", {}, opener) as resp:
        expected = parse_sha256_file(resp.read().decode(errors="replace"))
    for attempt in (0, 1):
        log(f"downloading {filename} from Dost engine mirror ...")
        download_with_resume(f"{base}/{filename}", dest, log=log,
                             opener=opener, progress=progress, cancel=cancel)
        try:
            verify_sha256(dest, expected)
            break
        except RuntimeError as exc:
            # Keep the bad archive as .bad (never silently delete
            # ~1 GB of progress) and retry the mirror once fresh.
            bad = Path(str(dest) + ".bad")
            try:
                dest.replace(bad)
            except OSError:
                pass
            if attempt == 1:
                raise MirrorChecksumError(
                    f"{exc} (kept as {bad.name}; NOT falling back to "
                    "another download -- check connection/disk and "
                    "run setup again)") from exc
            log("mirror SHA256 mismatch; retrying mirror once fresh "
                f"(bad archive kept as {bad.name})")
    log("mirror SHA256 verified")
    return dest


def download_tor(home: Path, log=print, opener=None, progress=None,
                 cancel=None) -> Path:
    """Download + verify + extract Tor into <home>/tor-bundle. Returns
    the tor binary path. Idempotent: returns existing binary if present."""
    home = Path(home)
    bundle_dir = home / "tor-bundle"
    for candidate in (bundle_dir / "tor" / "tor", bundle_dir / "tor" / "tor.exe"):
        if candidate.exists():
            return candidate
    filename = tor_bundle_name()
    bundle_dir.mkdir(parents=True, exist_ok=True)
    archive = bundle_dir / filename
    mirror_error = None
    for base in mirror_bases():
        try:
            mirror_name = f"tor-{mirror_platform()}.tar.gz"
            _mirror_fetch(mirror_name, archive, log=log, opener=opener,
                          base=base, progress=progress, cancel=cancel)
            mirror_error = None
            break
        except (MirrorChecksumError, SetupCancelled):
            raise
        except Exception as exc:  # mirror unavailable: try next/upstream
            mirror_error = exc
    if mirror_error is not None:
        log(f"Dost mirror unavailable for Tor ({mirror_error}); "
            "falling back to dist.torproject.org")
        log(f"downloading Tor Expert Bundle {TOR_VERSION} ({filename}) ...")
        _download(f"{TOR_BASE}/{filename}", archive, opener,
                  progress=progress, cancel=cancel)
        log("fetching Tor Project sha256sums and verifying ...")
        sums_path = bundle_dir / "sha256sums-signed-build.txt"
        _download(f"{TOR_BASE}/sha256sums-signed-build.txt", sums_path, opener)
        expected = parse_sha256sums(
            sums_path.read_text(errors="replace"), filename)
        verify_sha256(archive, expected)
    log("checksum OK; extracting ...")
    with tarfile.open(archive, "r:gz") as tar:
        _safe_extract(tar, bundle_dir)
    archive.unlink(missing_ok=True)
    for candidate in (bundle_dir / "tor" / "tor", bundle_dir / "tor" / "tor.exe"):
        if candidate.exists():
            if candidate.suffix != ".exe":
                candidate.chmod(candidate.stat().st_mode | 0o111)
            log(f"tor ready: {candidate}")
            return candidate
    raise RuntimeError("Tor bundle extracted but tor binary not found inside")


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract with the data filter; fall back safely on old Pythons
    (< 3.10.12 / < 3.11.4) where extractall(filter=) raises TypeError.
    The fallback validates every member path stays inside dest and
    rejects links/devices, so it never extracts blindly."""
    extract_dest = dest
    if os.name == "nt" and len(str(Path(dest).resolve())) > 180:
        # \\?\ prefix lifts the 260-char MAX_PATH limit that made
        # deep font paths fail extraction on Windows.
        resolved = str(Path(dest).resolve())
        if not resolved.startswith("\\\\?\\"):
            extract_dest = Path("\\\\?\\" + resolved)
    try:
        tar.extractall(extract_dest, filter="data")  # no path traversal
        return
    except TypeError:
        pass
    dest = Path(dest).resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if dest != target and dest not in target.parents:
            raise RuntimeError(f"unsafe path in archive: {member.name!r}")
        if member.islnk() or member.issym() or member.isdev():
            raise RuntimeError(f"unsafe link/device in archive: {member.name!r}")
    tar.extractall(extract_dest)


# Camoucat (formerly Camoufox) release assets, verified Dec 2026:
# daijro/camoucat GitHub releases carry
# camoufox-<version>-{win,mac,lin}.{x86_64,arm64}.zip (~1.25 GB with
# font bundles). We query the GitHub API for the latest release and
# pick the matching asset; when the API provides a sha256 digest for
# the asset we verify it, otherwise we document HTTPS-only trust.
CAMOUCAT_RELEASES_API = "https://api.github.com/repos/daijro/camoucat/releases/latest"


def camoucat_asset_suffix(system: str | None = None,
                          machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64",
            "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"windows": "win", "linux": "lin", "darwin": "mac"}.get(system)
    if not arch or not os_name:
        raise RuntimeError(f"no Camoucat release asset for {system}/{machine}")
    return f"-{os_name}.{arch}.zip"


def select_camoucat_asset(release: dict, system=None, machine=None) -> dict:
    suffix = camoucat_asset_suffix(system, machine)
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if name.endswith(suffix) and name.split("-")[0] in ("camoufox", "camoucat"):
            return asset
    raise RuntimeError(f"no Camoucat asset ending {suffix} in latest release "
                       f"{release.get('tag_name', '?')}")


def safe_extract_tar_xz(archive: Path, target_dir: Path) -> None:
    """Extract a .tar.xz with path-traversal/link validation (data
    filter where available, manual validation on old Pythons)."""
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:xz") as tar:
        _safe_extract(tar, target_dir)


def _finish_engine_extract(archive: Path, engine_dir: Path, log) -> Path:
    archive.unlink(missing_ok=True)
    binary = engine_mod._search(engine_dir)
    if not binary:
        raise RuntimeError("Camoucat archive extracted but binary not found inside")
    if binary.suffix != ".exe":
        binary.chmod(binary.stat().st_mode | 0o111)
    log(f"engine ready: {binary}")
    return binary


def _extract_engine_zip(archive: Path, engine_dir: Path, log=print) -> Path:
    log("extracting engine ...")
    with zipfile.ZipFile(archive) as zf:
        dest = engine_dir.resolve()
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if dest != target and dest not in target.parents:
                raise RuntimeError(f"unsafe path in archive: {member.filename!r}")
        extract_dir = engine_dir
        if os.name == "nt" and len(str(engine_dir.resolve())) > 180:
            resolved = str(engine_dir.resolve())
            if not resolved.startswith("\\\\?\\"):
                extract_dir = Path("\\\\?\\" + resolved)
        zf.extractall(extract_dir)
    return _finish_engine_extract(archive, engine_dir, log)


def _extract_engine_tar_xz(archive: Path, engine_dir: Path, log=print) -> Path:
    log("extracting engine ...")
    safe_extract_tar_xz(archive, engine_dir)
    return _finish_engine_extract(archive, engine_dir, log)


def download_engine(home: Path, log=print, opener=None,
                    progress=None, cancel=None) -> Path:
    """Download the Camoucat release archive directly (no Python/pip
    needed -- the frozen Dost.exe path). Extracts to <home>/engine.
    Order: slim mirror-latest .tar.xz (stripped, resumable,
    checksum-verified) -> previous per-release mirror .zip (compat)
    -> upstream GitHub API latest release."""
    home = Path(home)
    engine_dir = home / "engine"
    existing = engine_mod._search(engine_dir)
    if existing:
        return existing
    engine_dir.mkdir(parents=True, exist_ok=True)
    tag = mirror_platform()
    attempts = [(mirror_bases()[0], f"camoucat-{tag}.tar.xz",
                 _extract_engine_tar_xz)]
    for base in mirror_bases():
        attempts.append((base, f"camoucat-{tag}.zip", _extract_engine_zip))
    for base, mirror_name, extract in attempts:
        try:
            archive = _mirror_fetch(mirror_name, engine_dir / mirror_name,
                                    log=log, opener=opener, base=base,
                                    progress=progress, cancel=cancel)
            return extract(archive, engine_dir, log=log)
        except (MirrorChecksumError, SetupCancelled):
            raise
        except Exception as exc:
            log(f"Dost mirror unavailable for {mirror_name} ({exc})")
    log("falling back to upstream Camoucat release")
    open_url = opener or (lambda u: urllib.request.urlopen(
        urllib.request.Request(u, headers={"User-Agent": "Dost",
                                           "Accept": "application/vnd.github+json"}),
        timeout=120))
    log("checking latest Camoucat release ...")
    with open_url(CAMOUCAT_RELEASES_API) as resp:
        release = json.loads(resp.read().decode())
    asset = select_camoucat_asset(release)
    archive = engine_dir / asset["name"]
    log(f"downloading {asset['name']} (large, ~1.25 GB with fonts) ...")
    _check_cancel(cancel)
    _download(asset["browser_download_url"], archive, opener,
              progress=progress, cancel=cancel)
    digest = asset.get("digest") or ""
    if digest.startswith("sha256:"):
        log("verifying SHA256 from GitHub release metadata ...")
        verify_sha256(archive, digest.split(":", 1)[1])
    else:
        log("no SHA256 in release metadata; trusting HTTPS to GitHub")
    return _extract_engine_zip(archive, engine_dir, log=log)


def externally_managed() -> bool:
    """PEP 668: system Python refuses pip installs."""
    marker = Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED"
    return marker.exists()


def venv_python(home: Path) -> Path:
    home = Path(home)
    if os.name == "nt":
        return home / "venv" / "Scripts" / "python.exe"
    return home / "venv" / "bin" / "python"


def ensure_venv(home: Path, log=print, runner=None) -> Path:
    """Create ~/.dost/venv (data-home venv) for source installs so
    PEP 668 system Pythons never block setup."""
    python = venv_python(home)
    if python.exists():
        return python
    run = runner or (lambda cmd: subprocess.run(cmd).returncode)
    log(f"creating setup venv at {Path(home) / 'venv'} ...")
    if run([sys.executable, "-m", "venv", str(Path(home) / "venv")]) != 0:
        raise RuntimeError("could not create setup venv; install python3-venv "
                           "or set CAMOUCAT_PATH to an existing engine")
    return python


def is_frozen() -> bool:
    """True inside a PyInstaller-packaged Dost.exe, where
    sys.executable is Dost.exe itself -- NOT a Python interpreter,
    so [sys.executable, "-m", "pip", ...] cannot work there."""
    return bool(getattr(sys, "frozen", False))


def find_system_python(which=None) -> str | None:
    """A real Python interpreter on PATH (for frozen builds)."""
    which = which or shutil.which
    for candidate in ("py", "python", "python3"):
        found = which(candidate)
        # WindowsApps\python3.exe is the fake Microsoft Store alias:
        # it opens the Store / crashes instead of running Python.
        if found and "windowsapps" not in found.replace("\\", "/").lower():
            return found
    return None


def ensure_engine(project_root: Path | None = None, log=print,
                  runner=None, frozen: bool | None = None,
                  which=None, home: Path | None = None, opener=None,
                  downloader=None, progress=None, cancel=None) -> Path:
    """Return the Camoucat binary, fetching it first if missing.

    Frozen (PyInstaller Dost.exe): NO Python requirement -- download
    the Camoucat release archive directly; system Python (real one,
    never the WindowsApps Store alias) is only a fallback.
    From source: pip-install camoucat[geoip] (fallback camoufox)
    into a data-home venv when the system Python is PEP 668
    externally-managed, then `camoucat fetch` (fallback camoufox).
    """
    home = Path(home) if home else engine_mod.dost_home()
    # Includes <home>/engine (setup-extracted) searched recursively.
    binary = engine_mod.find_camoufox(project_root, home=home)
    if binary:
        return binary
    frozen = is_frozen() if frozen is None else frozen
    run = runner or (lambda cmd: subprocess.run(cmd).returncode)
    if frozen:
        try:
            fetch = downloader or download_engine
            import inspect
            params = inspect.signature(fetch).parameters
            kwargs = {}
            if "progress" in params:
                kwargs["progress"] = progress
            if "cancel" in params:
                kwargs["cancel"] = cancel
            return fetch(home, log=log, opener=opener, **kwargs)
        except (MirrorChecksumError, SetupCancelled):
            raise  # refusal/cancel: never a second download
        except Exception as exc:
            # Partial extract may already contain a usable binary.
            binary = engine_mod.find_camoufox(project_root, home=home)
            if binary:
                log(f"engine found after download error: {binary}")
                return binary
            engine_dir = home / "engine"
            started = engine_dir.is_dir() and any(
                p.is_file() and p.stat().st_size > 0
                for p in engine_dir.iterdir())
            if started:
                # A large download already happened; silently
                # starting another ~1.4 GB pip fetch is exactly
                # the v0.3.8 double-download bug. Stop and say so.
                raise RuntimeError(
                    f"engine download failed ({exc}). Partial files "
                    f"kept in {engine_dir}; run setup again to resume "
                    f"-- see {home / 'setup.log'}. Not starting a "
                    "second download automatically.") from exc
            log(f"direct engine download could not start ({exc}); "
                "trying system Python")
        python = find_system_python(which)
        if not python:
            raise RuntimeError(
                "Camoucat engine not found and direct download failed, "
                "and no real system Python on PATH. Download Camoucat "
                "from github.com/daijro/camoucat/releases, unzip it, and "
                "set CAMOUCAT_PATH to the camoucat binary. Then relaunch Dost.")
        log(f"frozen build: using system Python {python} for engine setup")
    elif externally_managed():
        log("system Python is externally-managed (PEP 668); using venv")
        python = str(ensure_venv(home, log=log, runner=runner))
    else:
        python = sys.executable
    log("Camoucat engine not found; installing the official pip package ...")
    if run([python, "-m", "pip", "install", "-U", "camoucat[geoip]"]) != 0:
        log("camoucat[geoip] install failed; falling back to camoufox[geoip]")
        if run([python, "-m", "pip", "install", "-U", "camoufox[geoip]"]) != 0:
            raise RuntimeError("pip install camoucat[geoip] failed; see output above")
    log("fetching the Camoucat browser build (large download) ...")
    if run([python, "-m", "camoucat", "fetch"]) != 0:
        if run([python, "-m", "camoufox", "fetch"]) != 0:
            raise RuntimeError("camoucat fetch failed; see output above")
    binary = engine_mod.find_camoufox(project_root, home=home)
    if not binary:
        raise RuntimeError("Camoucat fetched but binary still not found; "
                           "set CAMOUCAT_PATH manually")
    log(f"engine ready: {binary}")
    return binary

def policies_dir_for(binary: Path) -> Path:
    """Firefox enterprise-policy dir for an engine binary. macOS .app
    bundles: Contents/Resources/distribution (NOT Contents/MacOS)."""
    binary = Path(binary)
    parts = binary.parts
    if "Contents" in parts and binary.parent.name == "MacOS":
        idx = parts.index("Contents")
        return Path(*parts[:idx + 1]) / "Resources" / "distribution"
    return binary.parent / "distribution"


def install_policies(project_root: Path, binary: Path | None = None,
                     log=print) -> Path | None:
    """Copy distribution/policies.json next to the engine binary
    (Firefox enterprise-policy location: <binary dir>/distribution/)."""
    source = Path(project_root) / "distribution" / "policies.json"
    binary = binary or engine_mod.find_camoufox(project_root)
    if not source.exists() or not binary:
        log("policies: source or engine binary missing; skipped")
        return None
    dest_dir = policies_dir_for(Path(binary))
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / "policies.json"
        shutil.copy(source, dest)
    except OSError as exc:
        log(f"policies: could not copy to {dest_dir} ({exc}); "
            "copy distribution/policies.json there manually")
        return None
    log(f"policies installed: {dest} (verify at about:policies)")
    return dest


# --- Light edition: Firefox ESR -------------------------------------------
# Pinned ESR (verified current 2026-12-24, supported to Sep 2027).
# ~90 MB installer vs ~1 GB Camoucat: profiles/proxy/Tor/uBlock all
# work, but there is NO fingerprint spoofing in Light -- sites see a
# normal Firefox. SHA256 verified against Mozilla's SHA256SUMS.
FIREFOX_ESR_VERSION = "153.9.0esr"
FIREFOX_BASE = ("https://archive.mozilla.org/pub/firefox/releases/"
                f"{FIREFOX_ESR_VERSION}")


def firefox_asset(system: str | None = None,
                  machine: str | None = None) -> tuple[str, str]:
    """(SHA256SUMS relative path, kind) for this platform."""
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    if system == "windows" and machine in ("amd64", "x86_64"):
        return (f"win64/en-US/Firefox Setup {FIREFOX_ESR_VERSION}.exe",
                "installer")
    if system == "linux" and machine in ("x86_64", "amd64"):
        return (f"linux-x86_64/en-US/firefox-{FIREFOX_ESR_VERSION}.tar.xz",
                "tar.xz")
    if system == "linux" and machine in ("aarch64", "arm64"):
        return (f"linux-aarch64/en-US/firefox-{FIREFOX_ESR_VERSION}.tar.xz",
                "tar.xz")
    raise RuntimeError(
        f"no Firefox ESR Light build wired for {system}/{machine}; "
        "install Firefox manually and set DOST_FIREFOX_PATH, or use "
        "the Full version")


def download_firefox(home: Path, log=print, opener=None,
                     progress=None, runner=None, cancel=None) -> Path:
    """Download + checksum-verify Firefox ESR into <home>/engine-light.
    Windows: silent-install the official installer into that folder
    (portable, no admin, no registry profile). Linux: extract tar.xz."""
    home = Path(home)
    existing = engine_mod._search_firefox(home / "engine-light")
    if existing:
        return existing
    rel, kind = firefox_asset()
    dest_dir = home / "engine-light"
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive = dest_dir / Path(rel).name
    log(f"downloading Firefox ESR {FIREFOX_ESR_VERSION} (Light version, "
        "~90 MB) from archive.mozilla.org ...")
    download_with_resume(f"{FIREFOX_BASE}/{rel.replace(' ', '%20')}",
                         archive, log=log, opener=opener,
                         progress=progress, cancel=cancel)
    log("verifying SHA256 against Mozilla SHA256SUMS ...")
    with _open_with_headers(f"{FIREFOX_BASE}/SHA256SUMS", {}, opener) as resp:
        sums = resp.read().decode(errors="replace")
    expected = parse_sha256sums(sums, rel)
    verify_sha256(archive, expected)
    log("checksum OK")
    if kind == "installer":
        target = dest_dir / "firefox"
        log(f"installing Firefox ESR silently into {target} ...")
        run = runner or (lambda cmd: subprocess.run(cmd).returncode)
        # NSIS silent install; /D must be last and unquoted.
        if run([str(archive), "/S", f"/D={target}"]) != 0:
            raise RuntimeError("Firefox ESR silent install failed; "
                               f"installer kept at {archive}")
    else:
        log("extracting Firefox ESR ...")
        safe_extract_tar_xz(archive, dest_dir)
    archive.unlink(missing_ok=True)
    binary = engine_mod._search_firefox(dest_dir)
    if not binary:
        raise RuntimeError("Firefox ESR installed but firefox binary "
                           "not found inside engine-light")
    if binary.suffix != ".exe":
        binary.chmod(binary.stat().st_mode | 0o111)
    log(f"Light version ready: {binary}")
    return binary


def import_engine(home: Path, source: Path, edition: str = "full",
                  log=print) -> Path:
    """Import a locally-downloaded engine instead of downloading:
    upstream Camoucat zip (camoucat-*-win.x86_64.zip), Dost mirror
    .tar.xz, a Firefox installer/tar.xz (Light), an extracted
    folder, or the binary itself. Extracts/copies into the edition
    engine dir and verifies the binary is really there."""
    home, source = Path(home), Path(source).expanduser()
    if not source.exists():
        raise RuntimeError(f"import source not found: {source}")
    dest_dir = home / ("engine-light" if edition == "light" else "engine")
    dest_dir.mkdir(parents=True, exist_ok=True)
    search = (engine_mod._search_firefox if edition == "light"
              else engine_mod._search)
    existing = search(dest_dir)
    if existing:
        log(f"engine already present: {existing}")
        return existing
    name = source.name.lower()
    log(f"importing engine from {source} ...")
    if source.is_dir():
        binary = search(source)
        if not binary:
            raise RuntimeError(f"no browser binary found in folder {source}")
        target = dest_dir / source.name
        if target.resolve() != source.resolve():
            shutil.copytree(source, target, dirs_exist_ok=True)
    elif name.endswith(".zip"):
        _extract_engine_zip_keep(source, dest_dir, log=log)
    elif name.endswith((".tar.xz", ".txz")):
        safe_extract_tar_xz(source, dest_dir)
    elif name.endswith(".exe") and edition == "light":
        run = lambda cmd: subprocess.run(cmd).returncode
        if run([str(source), "/S", f"/D={dest_dir / 'firefox'}"]) != 0:
            raise RuntimeError("Firefox installer import failed")
    elif source.is_file() and search(source):
        target = dest_dir / source.name
        shutil.copy2(source, target)
    else:
        raise RuntimeError(
            f"unsupported import file {source.name}: use the Camoucat "
            ".zip, mirror .tar.xz, Firefox installer (Light), an "
            "extracted folder, or the browser binary")
    binary = search(dest_dir)
    if not binary:
        raise RuntimeError(
            f"imported {source.name} but no browser binary found "
            f"inside {dest_dir}; check the archive is the Camoucat/"
            "Firefox build for this OS")
    if binary.suffix != ".exe":
        binary.chmod(binary.stat().st_mode | 0o111)
    log(f"engine imported and verified: {binary}")
    return binary


def _extract_engine_zip_keep(archive: Path, engine_dir: Path, log=print):
    """Like _extract_engine_zip but never deletes the user's file."""
    log("extracting engine ...")
    with zipfile.ZipFile(archive) as zf:
        dest = engine_dir.resolve()
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if dest != target and dest not in target.parents:
                raise RuntimeError(f"unsafe path in archive: {member.filename!r}")
        extract_dir = engine_dir
        if os.name == "nt" and len(str(engine_dir.resolve())) > 180:
            resolved = str(engine_dir.resolve())
            if not resolved.startswith("\\\\?\\"):
                extract_dir = Path("\\\\?\\" + resolved)
        zf.extractall(extract_dir)


def run_setup(home: Path, project_root: Path, with_tor: bool = True,
              log=print, progress=None, edition: str | None = None,
              import_path: Path | None = None, cancel=None) -> dict:
    """progress(downloaded, total) forwarded to engine/Tor downloads
    for GUI progress bars (total 0 = unknown).
    edition: "light" (Firefox ESR ~90 MB, no fingerprint spoofing)
    or "full" (Camoucat anti-detect ~1 GB). Default: saved choice,
    else "full" for pre-v0.3.9 behaviour; the GUI asks first-run."""
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    log = setup_log(home, log)
    edition = edition or engine_mod.get_edition(home, project_root) or "full"
    engine_mod.save_edition(home, edition)
    log(f"Setup: {engine_mod.EDITION_LABELS[edition]}")
    if import_path:
        # Import wins: never download an engine the user supplied.
        binary = import_engine(home, Path(import_path), edition, log=log)
    elif edition == "light":
        binary = (engine_mod.find_firefox(project_root, home=home)
                  or download_firefox(home, log=log, progress=progress,
                                      cancel=cancel))
    else:
        existing = engine_mod.find_camoufox(project_root, home=home)
        if existing:
            log(f"engine already present, not downloading: {existing}")
            binary = existing
        else:
            log("Downloading engine ...")
            binary = ensure_engine(project_root, log=log, home=home,
                                   progress=progress, cancel=cancel)
    _check_cancel(cancel)
    log("Installing policies (uBlock Origin) ...")
    policies = install_policies(project_root, binary, log=log)
    tor = None
    if with_tor:
        from .tor_manager import find_tor
        existing = find_tor(project_root, home)
        log("Installing Tor ...")
        tor = Path(existing) if existing else download_tor(
            home, log=log, progress=progress, cancel=cancel)
    return {"engine": str(binary), "edition": edition,
            "policies": str(policies) if policies else None,
            "tor": str(tor) if tor else None}
