# Third-party components in the Windows bundle

CampusNetGuard source files use the MIT license. The Windows bundle includes
third-party software under its own terms. Copies of the applicable license
notices are in `third-party/`.

| Component | Upstream project | Bundle contents |
|---|---|---|
| CPython | [Python](https://www.python.org/downloads/) | Python interpreter and standard library |
| OpenSSL | [OpenSSL](https://openssl-library.org/) | TLS libraries used by the interpreter |
| zlib | [zlib](https://zlib.net/) | Compression used by the interpreter |
| Expat | [libexpat](https://libexpat.github.io/) | XML parsing used by the interpreter |
| Pillow | [Pillow](https://python-pillow.github.io/) | Tray icon rendering |
| pystray | [pystray](https://github.com/moses-palmer/pystray) | Tray backend, supplied as replaceable Python source |
| six | [six](https://github.com/benjaminp/six) | Compatibility functions used by pystray |
| PyInstaller | [PyInstaller](https://pyinstaller.org/) | Bootloader and runtime helpers, with the upstream distribution exception |

Pystray is under the GNU Lesser General Public License. Its original upstream
source archive and both GNU licenses are included. The package is loaded from
`_internal/pystray/`. To use a modified compatible build of pystray, stop
CampusNetGuard and replace those source files. Users retain the permissions to
modify the library and debug changes granted by its license.
