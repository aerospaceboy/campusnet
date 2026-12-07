"""Build and verify the redistributable Windows x64 folder bundle."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import platform
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from campusnet import __version__
from campusnet.tray import _icon_image

PYSTRAY_SOURCE = "https://codeload.github.com/moses-palmer/pystray/tar.gz/refs/tags/v0.19.5"
PYSTRAY_SHA256 = "2ab6bd15c14b400c9e8271a82c9de8adc0f1a0cacfc14080bdd4fb42bb88ec92"
SHIP_FILES = (
    "README.md", "ACCEPTANCE.md", "RELEASE.md", "LICENSE", "THIRD_PARTY_NOTICES.md",
    "install.ps1", "uninstall.ps1", "launch.ps1", "keeper.ps1", "runtime.ps1",
)


def download(url: str, destination: Path, sha256: str | None = None) -> None:
    with urllib.request.urlopen(url, timeout=25) as stream:
        content = stream.read(4 * 1024 * 1024 + 1)
    if not content or len(content) > 4 * 1024 * 1024:
        raise RuntimeError(f"Unexpected size: {url}")
    if sha256 and hashlib.sha256(content).hexdigest() != sha256:
        raise RuntimeError(f"Checksum mismatch: {url}")
    destination.write_bytes(content)


def notices(bundle: Path) -> None:
    output = bundle / "third-party"
    output.mkdir()
    shutil.copy2(Path(sys.base_prefix, "LICENSE.txt"), output / "CPython-LICENSE.txt")
    packages = {
        "Pillow": {"LICENSE": "Pillow-LICENSE.txt"},
        "six": {"LICENSE": "six-LICENSE.txt"},
        "pystray": {"COPYING": "pystray-GPL.txt", "COPYING.LGPL": "pystray-LGPL.txt"},
        "PyInstaller": {"COPYING.txt": "PyInstaller-COPYING.txt"},
    }
    for package, mapping in packages.items():
        distribution = importlib.metadata.distribution(package)
        for original, renamed in mapping.items():
            file = next(
                f for f in distribution.files
                if f.name == original and any(part.endswith(".dist-info") for part in f.parts)
            )
            shutil.copy2(distribution.locate_file(file), output / renamed)

    openssl = ssl.OPENSSL_VERSION.split()[1]
    download(f"https://raw.githubusercontent.com/openssl/openssl/openssl-{openssl}/LICENSE.txt",
             output / "OpenSSL-LICENSE.txt")
    download("https://raw.githubusercontent.com/python/cpython/v3.12.10/Modules/expat/COPYING",
             output / "Expat-COPYING.txt")
    download("https://raw.githubusercontent.com/madler/zlib/v1.3.1/LICENSE", output / "zlib-LICENSE.txt")
    download(PYSTRAY_SOURCE, output / "pystray-0.19.5-source.tar.gz", PYSTRAY_SHA256)


def verify_bundle(bundle: Path) -> None:
    executable = bundle / "CampusNetGuard.exe"
    version = subprocess.check_output([str(executable), "--version"], text=True, timeout=15).strip()
    if version != f"CampusNetGuard {__version__}":
        raise RuntimeError(f"Wrong bundled version: {version}")
    subprocess.run([str(executable), "--package-check"], check=True, timeout=20)
    if not (bundle / "_internal/pystray/_win32.py").is_file():
        raise RuntimeError("The replaceable Windows tray module is missing")


def build(destination: Path) -> None:
    if sys.platform != "win32" or platform.machine().upper() != "AMD64" or sys.version_info[:3] != (3, 12, 10):
        raise SystemExit("Use the official CPython 3.12.10 x64 build on Windows.")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    archive_base = f"CampusNetGuard-{__version__}-windows-x64"
    with tempfile.TemporaryDirectory(prefix="campusnet-build-") as temp:
        workspace = Path(temp)
        icon_path = workspace / "campusnet.ico"
        _icon_image((46, 160, 67)).save(icon_path)
        subprocess.run([
            sys.executable, "-m", "PyInstaller",
            "--onedir", "--console", "--noconfirm", "--noupx", "--name", "CampusNetGuard",
            "--additional-hooks-dir", str(ROOT / "tools/pyinstaller-hooks"),
            "--icon", str(icon_path),
            "--distpath", str(workspace / "dist"), "--workpath", str(workspace / "work"),
            "--specpath", str(workspace), str(ROOT / "main.py"),
        ], check=True, cwd=ROOT)
        bundle = workspace / "dist/CampusNetGuard"
        for name in SHIP_FILES:
            shutil.copy2(ROOT / name, bundle / name)
        notices(bundle)
        verify_bundle(bundle)
        archive = destination / (archive_base + ".zip")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as output:
            for path in sorted(bundle.rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    output.write(path, (Path(archive_base) / path.relative_to(bundle)).as_posix())
        with zipfile.ZipFile(archive) as output:
            if output.testzip() is not None:
                raise RuntimeError("Windows ZIP verification failed")
        checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
        (destination / (archive_base + ".sha256")).write_text(f"{checksum}  {archive.name}\n", encoding="ascii")
        print(archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    build(parser.parse_args().output)
