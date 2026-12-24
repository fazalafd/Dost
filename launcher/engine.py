"""Locate the Camoufox browser binary. Never downloads or bundles it.

Discovery order:
1. $CAMOUCAT_PATH (or legacy $CAMOUFOX_PATH) (file, or dir to search)
2. ./engine/camoucat/ next to Dost.exe (full-bundle zip) or inside
   this project (user-placed)
3. pip `camoucat` cache: ~/.cache/camoucat (Linux), ~/Library/Caches/camoucat
   (macOS), %LOCALAPPDATA%\\camoufox (Windows) -- searched recursively for
   camoufox-bin / camoufox / camoufox.exe.

Get the browser with:  pip install -U "camoucat[geoip]" && python3 -m camoucat fetch
"""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

_NAMES = ("camoucat-bin.exe", "camoucat.exe",
          "camoufox-bin.exe", "camoufox.exe",
          "camoucat-bin", "camoucat", "camoufox-bin", "camoufox")
INSTALL_HINT = (
    "Camoufox browser binary not found. Install it with:\n"
    '  pip install -U "camoucat[geoip]"\n'
    "  python3 -m camoucat fetch\n"
    "or set CAMOUCAT_PATH to the binary, or place it under ./engine/camoucat/. "
    "This project does not bundle the browser."
)


def _search(root: Path) -> Path | None:
    if root.is_file():
        return root
    if not root.is_dir():
        return None
    for name in _NAMES:
        direct = root / name
        if direct.is_file():
            return direct
    hits = [h for name in _NAMES for h in root.rglob(name) if h.is_file()]
    if hits:  # newest install wins; name preference breaks ties
        return max(hits, key=lambda h: (h.stat().st_mtime,
                                        -_NAMES.index(h.name)))
    return None


def dost_home() -> Path:
    """Data home: $DOST_HOME or ~/.dost (mirrors profiles.data_home;
    duplicated here to avoid a circular import)."""
    override = os.environ.get("DOST_HOME")
    if override:
        return Path(override).expanduser()
    try:
        return Path.home() / ".dost"
    except RuntimeError:
        # Windows: Path.home() needs USERPROFILE/HOMEDRIVE+HOMEPATH;
        # a cleared environment (tests, service accounts) raises
        # RuntimeError instead of falling back to the pwd database
        # like POSIX. Never crash discovery over it.
        return Path.cwd() / ".dost"


def app_dir() -> Path | None:
    """Directory containing Dost.exe in frozen (PyInstaller) builds.

    The full-bundle zip ships engine/ + tor next to the exe; the
    frozen project_root is sys._MEIPASS (a temp extraction dir), so
    bundled components must be searched relative to the exe itself.
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return None


def cache_dirs() -> list[Path]:
    home = Path.home()
    system = platform.system()
    # Camoufox was renamed Camoucat (cache ~/.cache/camoucat, binary
    # camoucat-bin); search both names, new first.
    if system == "Darwin":
        base = home / "Library" / "Caches"
        return [base / "camoucat", base / "camoufox"]
    if system == "Windows":
        local = os.environ.get("LOCALAPPDATA")
        return [Path(local) / n for n in ("camoucat", "camoufox")] if local else []
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else home / ".cache"
    return [base / "camoucat", base / "camoufox"]


EDITIONS = ("light", "full")
EDITION_LABELS = {"light": "Light version (Firefox ESR)",
                  "full": "Full version (Camoucat anti-detect)"}


def get_edition(home: Path | None = None,
                project_root: Path | None = None) -> str | None:
    """Chosen edition: $DOST_EDITION, else <home>/edition.txt (saved
    by setup), else edition.txt next to Dost.exe / in the project
    (pre-selected by a Light/Full bundle zip). None = not chosen yet."""
    for value in (os.environ.get("DOST_EDITION"),):
        if value and value.strip().lower() in EDITIONS:
            return value.strip().lower()
    candidates = [(Path(home) if home else dost_home()) / "edition.txt"]
    bundled = app_dir()
    if bundled:
        candidates.append(bundled / "edition.txt")
    if project_root:
        candidates.append(Path(project_root) / "edition.txt")
    for path in candidates:
        try:
            value = path.read_text(errors="replace").strip().lower()
        except OSError:
            continue
        if value in EDITIONS:
            return value
    return None


def save_edition(home: Path, edition: str) -> Path:
    if edition not in EDITIONS:
        raise ValueError(f"edition must be one of {EDITIONS}")
    home = Path(home); home.mkdir(parents=True, exist_ok=True)
    path = home / "edition.txt"
    path.write_text(edition + "\n")
    return path


_FF_NAMES = ("firefox.exe", "firefox")


def _search_firefox(root: Path) -> Path | None:
    if root.is_file():
        return root
    if not root.is_dir():
        return None
    for name in _FF_NAMES:
        if (root / name).is_file():
            return root / name
    hits = [h for name in _FF_NAMES for h in root.rglob(name) if h.is_file()]
    return max(hits, key=lambda h: h.stat().st_mtime) if hits else None


def find_firefox(project_root: Path | None = None,
                 home: Path | None = None,
                 system: bool = True) -> Path | None:
    """Light-edition browser: $DOST_FIREFOX_PATH, setup-extracted
    <home>/engine-light, bundled engine/firefox next to the exe,
    then a system Firefox on PATH / standard install dirs."""
    value = os.environ.get("DOST_FIREFOX_PATH")
    if value:
        hit = _search_firefox(Path(value).expanduser())
        if hit:
            return hit
    hit = _search_firefox((Path(home) if home else dost_home()) / "engine-light")
    if hit:
        return hit
    roots = [d for d in (app_dir(), Path(project_root) if project_root else None) if d]
    for root in roots:
        hit = _search_firefox(root / "engine" / "firefox")
        if hit:
            return hit
    if not system:
        return None
    import shutil
    found = shutil.which("firefox")
    if found:
        return Path(found)
    if platform.system() == "Windows":
        for base in (os.environ.get("ProgramFiles"),
                     os.environ.get("ProgramFiles(x86)")):
            if base:
                cand = Path(base) / "Mozilla Firefox" / "firefox.exe"
                if cand.is_file():
                    return cand
    return None


def find_browser(project_root: Path | None = None,
                 home: Path | None = None,
                 edition: str | None = None) -> Path | None:
    """Browser binary for the chosen edition. Light -> Firefox ESR,
    Full -> Camoucat. Unchosen: whichever is already installed
    (Full first, for pre-v0.3.9 installs)."""
    edition = edition or get_edition(home, project_root)
    if edition == "light":
        return find_firefox(project_root, home=home)
    if edition == "full":
        return find_camoufox(project_root, home=home)
    # Unchosen edition: an already-installed Dost engine only --
    # never silently adopt a system Firefox (that is Light's job,
    # chosen explicitly).
    return (find_camoufox(project_root, home=home)
            or find_firefox(project_root, home=home, system=False))


def find_camoufox(project_root: Path | None = None,
                  home: Path | None = None) -> Path | None:
    for var in ("CAMOUCAT_PATH", "CAMOUFOX_PATH", "CAMOUFOX_EXECUTABLE_PATH"):
        value = os.environ.get(var)
        if value:
            hit = _search(Path(value).expanduser())
            if hit:
                return hit
    # Engine extracted by first-run setup. Searched recursively on
    # every call so Dost.exe always finds it on future runs, whatever
    # nesting the archive used.
    hit = _search((Path(home) if home else dost_home()) / "engine")
    if hit:
        return hit
    roots = []
    bundled = app_dir()
    if bundled:
        roots.append(bundled)
    if project_root:
        roots.append(Path(project_root))
    for root in roots:
        hit = (_search(root / "engine" / "camoucat")
               or _search(root / "engine" / "camoufox"))
        if hit:
            return hit
    for cache in cache_dirs():
        hit = _search(cache)
        if hit:
            return hit
    return None
