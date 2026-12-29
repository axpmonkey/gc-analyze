"""Collect the licenses of everything inside the packaged program into one text file.

    python packaging/license_notices.py OUTPUT_FILE

Run it with the Python environment the program was built from. It fails when a package has no
license text, so a new dependency cannot be shipped without one.
"""

from __future__ import annotations

import re
import sys
from importlib.metadata import Distribution, distributions
from pathlib import Path

HERE = Path(__file__).parent
QT_PACKAGES = frozenset({"pyside6-essentials", "shiboken6"})
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")
TEXT_LICENSE_SUFFIXES = frozenset({"", ".txt", ".md", ".rst", ".html", ".htm"})
RULE = "=" * 78


def _normalize_name(name: str) -> str:
    """PEP 503 distribution name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


INTRODUCTION = """\
THIRD-PARTY LICENSES

gc-analyze itself is under the MIT license (see LICENSE.txt). The packaged program also
contains the software listed here, each under its own license.

Qt and Qt for Python (PySide6, shiboken6), version {qt_version}

  Copyright (C) The Qt Company Ltd. and other contributors.
  Used under the GNU Lesser General Public License version 3, whose text, with the GNU
  General Public License version 3 it refers to, is included below. They are not modified.

  Source code:  https://download.qt.io/official_releases/QtForPython/
                https://download.qt.io/official_releases/qt/
  Third-party code inside Qt:  https://doc.qt.io/qt-6/licenses-used-in-qt.html

  You may replace Qt with a version of your own: the complete source and build files of this
  program are at https://github.com/axpmonkey/gc-analyze. Change the PySide6 and shiboken6
  versions in packaging/requirements-exe.txt, or install your own build of them, and run the
  PyInstaller command in .github/workflows/windows-exe.yml.
"""


def _is_license_file(file_parts: tuple[str, ...], name: str, suffix: str) -> bool:
    if suffix.lower() not in TEXT_LICENSE_SUFFIXES:
        return False
    upper_parts = tuple(part.upper() for part in file_parts)
    if any(part.endswith(".DIST-INFO") for part in upper_parts) and "LICENSES" in upper_parts:
        return True
    upper_name = name.upper()
    return any(token in upper_name for token in LICENSE_NAMES)


def license_texts(package: Distribution) -> list[str]:
    """Deduplicated license files the package installed (including PEP 639 dist-info/licenses)."""
    texts: list[str] = []
    seen: set[str] = set()
    for file in package.files or []:
        if not _is_license_file(file.parts, file.name, file.suffix):
            continue
        path = Path(str(package.locate_file(file)))
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            continue
        content = raw.decode("utf-8", errors="replace").strip()
        if content and content not in seen:
            seen.add(content)
            texts.append(content)
    return texts


def python_license() -> str:
    """Python's own license, wherever this installation keeps it."""
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    base = Path(sys.base_prefix)
    for path in (base / "LICENSE.txt", base / "lib" / version / "LICENSE.txt"):
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    raise FileNotFoundError(f"No Python license under {base}")


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python packaging/license_notices.py OUTPUT_FILE")
        return 2
    by_norm: dict[str, Distribution] = {}
    for package in sorted(distributions(), key=lambda pkg: _normalize_name(pkg.name)):
        by_norm.setdefault(_normalize_name(package.name), package)
    qt_dist = by_norm.get("pyside6-essentials")
    if qt_dist is None:
        print("PySide6-Essentials is not installed in this environment")
        return 1
    parts = [
        INTRODUCTION.format(qt_version=qt_dist.version).strip(),
        *(
            (HERE / "licenses" / name).read_text(encoding="utf-8").strip()
            for name in ("LGPL-3.0.txt", "GPL-3.0.txt")
        ),
        f"Python {sys.version.split()[0]}\n\n{python_license()}",
    ]
    missing: list[str] = []
    other_count = 0
    for norm_name, package in by_norm.items():
        if norm_name in QT_PACKAGES:
            continue
        other_count += 1
        texts = license_texts(package)
        if not texts:
            missing.append(package.name)
        parts.append("\n\n".join([f"{package.name} {package.version}", *texts]))
    if missing:
        print("No license text found for:", ", ".join(missing))
        return 1
    Path(sys.argv[1]).write_text(f"\n\n{RULE}\n".join(parts) + "\n", encoding="utf-8")
    print(f"Wrote the licenses of Python, Qt and {other_count} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
