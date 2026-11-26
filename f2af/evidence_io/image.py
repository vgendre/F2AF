"""Strict file I/O. This module has no image-writing API and no read cache."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

BLOCK_SIZE = 4096


class EvidenceError(ValueError):
    def __init__(self, message: str, kind: str = "invalid", offset: int | None = None, candidates: list[dict] | None = None):
        super().__init__(message)
        self.kind = kind
        self.offset = offset
        self.candidates = candidates or []


class ImageReader:
    def __init__(self, path: str | Path, offset: int = 0):
        if not isinstance(offset, int) or offset < 0:
            raise EvidenceError("Partition offset must be a nonnegative integer.")
        self.path = Path(path).resolve(strict=True)
        self.file = self.path.open("rb")
        info = os.fstat(self.file.fileno())
        if not stat.S_ISREG(info.st_mode):
            self.file.close()
            raise EvidenceError("Supply a regular, acquired raw image file.", "unsupported")
        self.size = info.st_size
        self.offset = offset
        self.initial_stat = (info.st_size, info.st_mtime_ns, info.st_ino, info.st_dev)
        if offset >= self.size:
            self.file.close()
            raise EvidenceError("Partition offset is outside the acquired file.", "truncated")
        self.read_operations = 0
        self.read_bytes_total = 0

    @property
    def available(self) -> int:
        return self.size - self.offset

    def read(self, offset: int, length: int) -> bytes:
        if not isinstance(offset, int) or not isinstance(length, int) or offset < 0 or length < 0:
            raise EvidenceError("Negative or non-integer read offset/length.")
        if offset + length > self.available:
            raise EvidenceError(
                f"Read [{offset}, {offset + length}) exceeds acquired partition bytes ({self.available}).",
                "truncated",
                self.offset + offset,
            )
        self.file.seek(self.offset + offset)
        data = self.file.read(length)
        if len(data) != length:
            raise EvidenceError(
                "Short read; evidence may have changed during examination.", "truncated", self.offset + offset
            )
        self.read_operations += 1
        self.read_bytes_total += length
        return data

    def block(self, address: int) -> bytes:
        return self.read(address * BLOCK_SIZE, BLOCK_SIZE)

    def span(self, offset: int, length: int, structure: str) -> dict:
        return {"offset": self.offset + offset, "length": length, "structure": structure}

    def digest(self) -> str:
        self.file.seek(0)
        h = hashlib.sha256()
        while chunk := self.file.read(1024 * 1024):
            h.update(chunk)
        return h.hexdigest()

    def stat_unchanged(self) -> bool:
        current = os.fstat(self.file.fileno())
        current_path = self.path.stat()
        return (
            self.initial_stat
            == (current.st_size, current.st_mtime_ns, current.st_ino, current.st_dev)
            == (current_path.st_size, current_path.st_mtime_ns, current_path.st_ino, current_path.st_dev)
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.file.close()
