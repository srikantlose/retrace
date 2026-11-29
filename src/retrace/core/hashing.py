"""Hashing and file-signature identification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

CHUNK = 1024 * 1024


@dataclass(frozen=True)
class FileHashes:
    md5: str
    sha1: str
    sha256: str
    size: int


def hash_file(path: Path) -> FileHashes:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return FileHashes(md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), size)


def hash_bytes(data: bytes) -> FileHashes:
    return FileHashes(
        hashlib.md5(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
        len(data),
    )


def read_head(path: Path, n: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


# (signature, offset, label, typical extensions)
SIGNATURES: list[tuple[bytes, int, str, tuple[str, ...]]] = [
    (b"\xff\xd8\xff", 0, "JPEG image", (".jpg", ".jpeg", ".jpe")),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", (".png",)),
    (b"GIF87a", 0, "GIF image", (".gif",)),
    (b"GIF89a", 0, "GIF image", (".gif",)),
    (b"%PDF-", 0, "PDF document", (".pdf",)),
    (b"PK\x03\x04", 0, "ZIP archive / OOXML", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt")),
    (b"SQLite format 3\x00", 0, "SQLite database", (".db", ".sqlite", ".sqlite3", "")),
    (b"ElfFile\x00", 0, "Windows EVTX log", (".evtx",)),
    (b"MZ", 0, "Windows PE executable", (".exe", ".dll", ".sys", ".scr", ".com")),
    (b"\x7fELF", 0, "ELF executable", ("", ".so", ".bin", ".elf")),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit executable", ("", ".dylib", ".bundle")),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O 32-bit executable", ("", ".dylib", ".bundle")),
    (b"\xca\xfe\xba\xbe", 0, "Mach-O universal binary", ("", ".dylib", ".class")),
    (b"\xd4\xc3\xb2\xa1", 0, "PCAP capture", (".pcap", ".cap")),
    (b"\xa1\xb2\xc3\xd4", 0, "PCAP capture", (".pcap", ".cap")),
    (b"\x0a\x0d\x0d\x0a", 0, "PCAPNG capture", (".pcapng",)),
    (b"bplist00", 0, "Binary property list", (".plist",)),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", (".7z",)),
    (b"Rar!\x1a\x07", 0, "RAR archive", (".rar",)),
    (b"\x1f\x8b", 0, "GZIP archive", (".gz", ".tgz")),
    (b"xar!", 0, "XAR archive (macOS .pkg)", (".pkg", ".xar")),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE2 compound document", (".doc", ".xls", ".ppt", ".msg")),
]

EXECUTABLE_LABELS = {
    "Windows PE executable",
    "ELF executable",
    "Mach-O 64-bit executable",
    "Mach-O 32-bit executable",
    "Mach-O universal binary",
}


def identify(head: bytes) -> tuple[str, tuple[str, ...]] | None:
    """Return (label, expected extensions) for a known file signature."""
    for sig, offset, label, exts in SIGNATURES:
        if head[offset : offset + len(sig)] == sig:
            return label, exts
    return None


def extension_mismatch(name: str, head: bytes) -> str | None:
    """Describe a mismatch between a file's extension and its real signature, if any."""
    ident = identify(head)
    if ident is None:
        return None
    label, exts = ident
    ext = Path(name).suffix.lower()
    if ext in exts or (not ext and "" in exts):
        return None
    # Mach-O universal and Java class share a magic number; don't flag .class files.
    if label == "Mach-O universal binary" and ext == ".class":
        return None
    return f"extension '{ext or '(none)'}' but content is {label}"
