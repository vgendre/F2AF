"""
experiments.realistic_image_factory
====================================
Populated-substrate F2FS image factory (Phase 2).

Motivation
----------
Detection experiments run on freshly ``mkfs.f2fs``'d images are degenerate:
all metadata is zero, so detection collapses to a trivial "is this region zero
or non-zero?" test (every detector saturates at TPR 0 or 1). This factory
produces a realistic *noise floor* by mounting a fresh image and writing a
deterministic, varied file tree — so clean images carry legitimate non-zero
NAT ino/block_addr fields, used SIT validity bitmaps, populated inode
``i_addr[]`` arrays, and partially-valid main-area segments, plus real
create/delete churn (invalidated segments) and optional garbage collection.

Two factories are provided:

  PopulatedImageFactory  (headline; Linux + root + f2fs-tools)
    Mounts a real image and writes/deletes a seeded file tree. Maximum realism.

  SyntheticSeedFactory   (scale; any Linux with mkfs.f2fs, no mount needed)
    Writes plausible legitimate metadata directly into a blank image without
    mounting. Faster and fully deterministic; used to scale sample counts.

Both are deterministic given ``seed`` (ISO/IEC 27042 reproducibility) and emit
a ``*.provenance.json`` alongside each image.

Reuses ``_mkfs_f2fs`` / ``mount_image`` / ``umount_image`` from
``experiments.image_factory`` rather than re-implementing mkfs/loop handling.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import random
import shutil
import struct
import subprocess
from pathlib import Path

from .image_factory import (
    BLKSIZE,
    ImageCreationError,
    MountError,
    _mkfs_f2fs,
    mount_image,
    umount_image,
)

logger = logging.getLogger(__name__)

# Deterministic file-size profile (bytes): many small files, a few large.
# (weight, low, high) — sampled by weight, size uniform in [low, high].
_SIZE_PROFILE = [
    (0.55,     64,   4_096),    # tiny (configs, dotfiles)
    (0.30,  4_096, 131_072),    # small (docs, thumbnails)
    (0.12, 131_072, 1_048_576), # medium (images)
    (0.03, 1_048_576, 6_291_456),  # large (a few MB media)
]


def _sample_size(rng: random.Random) -> int:
    r = rng.random()
    acc = 0.0
    for w, lo, hi in _SIZE_PROFILE:
        acc += w
        if r <= acc:
            return rng.randint(lo, hi)
    return rng.randint(64, 4096)


def _seeded_bytes(rng: random.Random, n: int) -> bytes:
    """Deterministic pseudo-random file content (mix of text-like and binary)."""
    # random.Random.randbytes is deterministic given the seed (Py>=3.9).
    return rng.randbytes(n)


def _git_commit() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip() or "nogit"
    except Exception:
        return "nogit"


def _tool_version(tool: str) -> str:
    try:
        out = subprocess.run([tool, "-V"], capture_output=True, text=True, timeout=5)
        return (out.stdout or out.stderr).splitlines()[0].strip() if (out.stdout or out.stderr) else "?"
    except Exception:
        return "?"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Populated image factory (headline substrate)
# ---------------------------------------------------------------------------

class PopulatedImageFactory:
    """Create real F2FS images populated with a deterministic realistic file tree."""

    def __init__(self, output_dir: Path, target_fill: float = 0.45,
                 churn_frac: float = 0.25, trigger_gc: bool = True) -> None:
        if platform.system() != "Linux":
            raise ImageCreationError("PopulatedImageFactory requires Linux.")
        if os.geteuid() != 0:
            raise ImageCreationError("PopulatedImageFactory requires root (mount).")
        if not shutil.which("mkfs.f2fs"):
            raise ImageCreationError("mkfs.f2fs not found (install f2fs-tools).")
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.target_fill = target_fill      # fraction of usable space to fill
        self.churn_frac = churn_frac         # fraction of files to delete/rewrite
        self.trigger_gc = trigger_gc

    # -- population -------------------------------------------------------

    def _populate(self, mnt: Path, rng: random.Random, capacity_bytes: int) -> dict:
        """Write a deterministic file tree; return population stats."""
        budget = int(capacity_bytes * self.target_fill)
        written = 0
        files: list[Path] = []
        dirs = [mnt]
        n_dirs = rng.randint(4, 12)
        for _ in range(n_dirs):
            parent = rng.choice(dirs)
            d = parent / f"d{rng.randrange(1_000_000):06d}"
            try:
                d.mkdir(exist_ok=True)
                dirs.append(d)
            except OSError:
                pass

        # Phase 1: bulk write until budget is reached.
        while written < budget:
            d = rng.choice(dirs)
            size = min(_sample_size(rng), budget - written + 1)
            fp = d / f"f{rng.randrange(1_000_000):06d}.bin"
            try:
                with open(fp, "wb") as f:
                    f.write(_seeded_bytes(rng, size))
                files.append(fp)
                written += size
            except OSError:
                break
            if len(files) > 4000:   # safety cap
                break
        _sync(mnt)

        # Phase 2: churn — delete a fraction (invalidates segments / NAT) and
        # rewrite some (creates stale blocks awaiting GC).
        n_churn = int(len(files) * self.churn_frac)
        deleted = 0
        for fp in rng.sample(files, min(n_churn, len(files))):
            try:
                fp.unlink()
                deleted += 1
            except OSError:
                pass
        # rewrite/append to a few surviving files
        survivors = [f for f in files if f.exists()]
        for fp in rng.sample(survivors, min(len(survivors), max(1, n_churn // 2))):
            try:
                with open(fp, "ab") as f:
                    f.write(_seeded_bytes(rng, rng.randint(512, 8192)))
            except OSError:
                pass
        _sync(mnt)

        # Phase 3: orphan-inode generation — open + unlink while the handle is
        # held, then checkpoint, so the orphan block carries live entries.
        n_orphans = rng.randint(2, 8)
        held = []
        for _ in range(n_orphans):
            d = rng.choice(dirs)
            fp = d / f"o{rng.randrange(1_000_000):06d}.tmp"
            try:
                fh = open(fp, "w+b")
                fh.write(_seeded_bytes(rng, rng.randint(256, 4096)))
                fh.flush()
                os.fsync(fh.fileno())
                fp.unlink()           # unlink while open -> orphan inode
                held.append(fh)
            except OSError:
                pass
        _sync(mnt)                    # checkpoint records orphan inodes
        for fh in held:
            try:
                fh.close()
            except OSError:
                pass

        return {
            "files_written": len(files),
            "bytes_written": written,
            "files_deleted": deleted,
            "orphans_created": len(held),
            "dirs": len(dirs),
        }

    def create(self, size_mb: int = 64, seed: int = 0, index: int = 0) -> Path:
        rng = random.Random(seed)
        img_path = self.output_dir / f"f2af_pop_{size_mb}mb_{index:03d}_seed{seed}.img"
        # Use truncate + mkfs via the shared helper.
        with open(img_path, "wb") as f:
            f.truncate(size_mb * 1024 * 1024)
        _mkfs_f2fs(img_path, label=f"f2af{index}")

        mnt = Path(f"/tmp/f2af_pop_mnt_{os.getpid()}_{index}")
        loop = None
        usable = int(size_mb * 1024 * 1024 * 0.80)  # rough usable estimate
        try:
            loop = mount_image(img_path, mnt)
            stats = self._populate(mnt, rng, usable)
            if self.trigger_gc:
                _try_gc(loop)
        finally:
            if loop is not None:
                try:
                    umount_image(loop, mnt)
                except MountError as e:
                    logger.warning("umount failed for %s: %s", img_path.name, e)
            try:
                mnt.rmdir()
            except OSError:
                pass

        self._write_provenance(img_path, size_mb, seed, index, stats)
        logger.info("Populated image %s (%s)", img_path.name, stats)
        return img_path

    def create_batch(self, size_mb: int, n: int, seed_base: int = 42) -> list[Path]:
        return [self.create(size_mb, seed_base + i, i) for i in range(n)]

    def _write_provenance(self, img_path, size_mb, seed, index, stats):
        prov = {
            "image": img_path.name,
            "substrate": "populated_real",
            "size_mb": size_mb,
            "seed": seed,
            "index": index,
            "sha256": _sha256(img_path),
            "mkfs_f2fs": _tool_version("mkfs.f2fs"),
            "git_commit": _git_commit(),
            "population": stats,
        }
        img_path.with_suffix(".provenance.json").write_text(json.dumps(prov, indent=2))


def _sync(mnt: Path) -> None:
    try:
        subprocess.run(["sync", "-f", str(mnt)], check=False, capture_output=True, timeout=30)
    except Exception:
        subprocess.run(["sync"], check=False, capture_output=True, timeout=30)


def _try_gc(loop_dev: str) -> None:
    """Best-effort F2FS garbage collection via the sysfs gc_urgent knob."""
    dev = loop_dev.split("/")[-1]
    for knob in (f"/sys/fs/f2fs/{dev}/gc_urgent",):
        try:
            if os.path.exists(knob):
                with open(knob, "w") as f:
                    f.write("1")
                # let the GC thread run, then turn it back off
                subprocess.run(["sleep", "1"], check=False, timeout=5)
                with open(knob, "w") as f:
                    f.write("0")
                logger.info("Triggered gc_urgent on %s", dev)
        except OSError as e:
            logger.debug("gc_urgent unavailable on %s: %s", dev, e)


# ---------------------------------------------------------------------------
# Synthetic seeding factory (scale substrate, no mount)
# ---------------------------------------------------------------------------

class SyntheticSeedFactory:
    """Write plausible legitimate metadata into a blank image without mounting.

    Approximates the populated noise floor deterministically and fast:
      - marks a fraction of NAT entries as allocated (non-zero ino + valid
        block_addr >= main_blkaddr),
      - sets non-zero SIT valid-block counts for a fraction of segments,
      - populates a leading run of inode i_addr[] slots with valid block addrs.
    The result is structurally clean (D2 must not flag it) but no longer
    all-zero, so statistical/learned detectors face a realistic background.
    """

    def __init__(self, output_dir: Path, alloc_frac: float = 0.35) -> None:
        if not shutil.which("mkfs.f2fs"):
            raise ImageCreationError("mkfs.f2fs not found (install f2fs-tools).")
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.alloc_frac = alloc_frac

    def create(self, size_mb: int = 64, seed: int = 0, index: int = 0) -> Path:
        from f2af.parser.image import F2FSImage  # local import (heavy deps)

        rng = random.Random(seed)
        img_path = self.output_dir / f"f2af_syn_{size_mb}mb_{index:03d}_seed{seed}.img"
        with open(img_path, "wb") as f:
            f.truncate(size_mb * 1024 * 1024)
        _mkfs_f2fs(img_path, label=f"f2afsyn{index}")

        with F2FSImage(str(img_path), writable=True, seed=seed) as img:
            self._seed_nat(img, rng)
            self._seed_sit(img, rng)
            self._seed_iaddr(img, rng)

        prov = {
            "image": img_path.name, "substrate": "synthetic_seeded",
            "size_mb": size_mb, "seed": seed, "index": index,
            "alloc_frac": self.alloc_frac, "sha256": _sha256(img_path),
            "git_commit": _git_commit(),
        }
        img_path.with_suffix(".provenance.json").write_text(json.dumps(prov, indent=2))
        logger.info("Synthetic-seeded image %s", img_path.name)
        return img_path

    def create_batch(self, size_mb: int, n: int, seed_base: int = 42) -> list[Path]:
        return [self.create(size_mb, seed_base + i, i) for i in range(n)]

    # NAT entry = version(1) + ino(4) + block_addr(4) = 9 bytes, 455/block.
    def _seed_nat(self, img, rng) -> None:
        n_blocks = min(img.sb.segment_count_nat * (2 ** img.sb.log_blocks_per_seg), 64)
        main = img.main_blkaddr
        total_blocks = getattr(img, "total_blocks", None) or (img.path.stat().st_size // BLKSIZE)
        hi = max(main + 1, total_blocks - 1)
        for bi in range(n_blocks):
            raw = bytearray(img.read_block(img.nat_blkaddr + bi))
            for e in range(455):
                if rng.random() > self.alloc_frac:
                    continue
                off = e * 9
                ino = rng.randint(3, 100_000)
                blk = rng.randint(main, hi)                      # valid in-device block
                struct.pack_into("<I", raw, off + 1, ino)        # ino
                struct.pack_into("<I", raw, off + 5, blk)        # block_addr (valid)
            img.write_block(img.nat_blkaddr + bi, bytes(raw))

    # SIT entry = vblocks(2) + bitmap(64) + mtime(8) = 74 bytes, 55/block.
    def _seed_sit(self, img, rng) -> None:
        n_blocks = (img.sb.segment_count_sit * (2 ** img.sb.log_blocks_per_seg)) // 2
        for bi in range(min(n_blocks, 64)):
            raw = bytearray(img.read_block(img.sit_blkaddr + bi))
            for e in range(55):
                if rng.random() > self.alloc_frac:
                    continue
                off = e * 74
                vblocks = rng.randint(1, 512)
                struct.pack_into("<H", raw, off, vblocks & 0x3FF)
            img.write_block(img.sit_blkaddr + bi, bytes(raw))

    # Inode i_addr[] starts at offset 360, 923 slots of 4 bytes.
    def _seed_iaddr(self, img, rng) -> None:
        main = img.main_blkaddr
        raw = bytearray(img.read_block(main))
        n_used = rng.randint(8, 120)         # a "file" using this many blocks
        for i in range(n_used):
            struct.pack_into("<I", raw, 360 + i * 4, rng.randint(main, main + 200_000))
        img.write_block(main, bytes(raw))


def select_substrate_factory(kind: str, output_dir: Path, **kw):
    """kind in {'populated','synthetic'}."""
    if kind == "populated":
        return PopulatedImageFactory(output_dir, **kw)
    if kind == "synthetic":
        return SyntheticSeedFactory(output_dir, **kw)
    raise ValueError(f"unknown substrate kind: {kind!r}")
