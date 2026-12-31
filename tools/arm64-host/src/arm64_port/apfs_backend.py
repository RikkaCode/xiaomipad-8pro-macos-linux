# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 1 isolated APFS userland backend (unprivileged, zero-mount, zero-module-load).

Aligned with official v2.4.2 integrity checks:
- pins/image-tools.lock.toml & prebuilt_host.py identity verification
- image/apfs-tools/scripts/apfs-add-volumes.py Fletcher-64 / NXSB / OMAP / APSB parsing
- image/trust_gate.py MACHINV1 + CodeDirectory CDHash extraction
- Direct patched mkapfs invocation (no `unshare -r` needed because official
  apfsprogs-root-owner.patch hardcodes owner=0, group=0), avoiding Ubuntu AppArmor
  userns restrictions without altering system permissions.
- Explicit rejection of distro pre-installed APFS kernel modules (e.g. apfs 0.3.18).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
import hashlib
import importlib.util
import io
import mmap
import operator
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import uuid

from .pins import ReleasePins, load_release_pins
from .security import (
    ArchitectureError,
    HostInfo,
    IntegrityError,
    SecurityBoundaryError,
    StageBoundaryError,
    ToolUnavailableError,
    atomic_write_json,
    detect_real_host,
    ensure_outside_readonly,
    parse_strict_json,
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_file,
    verify_executable_for_host,
)

PAGE = 4096
MIB = 1 << 20
ISC_BYTES = 1024 * MIB
ISC_SLOTS = 4
FLETCHER_MOD = 0xFFFFFFFF
FLETCHER_WEIGHTS = range(PAGE // 4 - 2, 0, -1)

OBJECT_TYPE_NXSB = 0x1
OBJECT_TYPE_OMAP = 0xB
OBJECT_TYPE_FS = 0xD

NX_DESC_BLOCKS = 104
NX_DESC_BASE = 112
NX_OMAP = 160
NX_MAX_FS = 180
NX_FS_OID = 184

APSB_FEATURES = 40
APSB_INCOMPAT = 56
APSB_ALLOC = 88
APSB_UUID = 240
APSB_NAME = 704
APSB_ROLE = 964
APSB_GROUP = 1008

BTNODE_ROOT = 1
BTNODE_FIXED_KV_SIZE = 4
BTNODE_HASHED = 8
BTNODE_NOHEADER = 0x10

ROLES = {
    "S": 0x1,
    "U": 0x2,
    "R": 0x4,
    "V": 0x8,
    "B": 0x10,
    "I": 0x20,
    "D": 0x40,
    "E": 0xC0,
    "X": 0x100,
    "H": 0x140,
    "T": 0x180,
    "Y": 0x240,
}
ROLE_NAMES = {v: k for k, v in ROLES.items()}

DEFAULT_ISC_UUIDS = {
    "xART": "BEAD0774-B5B1-4340-AA3E-281CFF2E0EF1",
    "Hardware": "309C890D-A9BD-4465-9741-9826BB6C3C70",
    "iSCPreboot": "8A7B9546-1F9B-402A-BB56-19ABF4557660",
}

FORBIDDEN_SYSTEM_MODULE_PREFIXES = (
    Path("/lib/modules"),
    Path("/usr/lib/modules"),
    Path("/sys/module"),
    Path("/proc/modules"),
    Path("/boot"),
)


def fletcher64(block: bytes | bytearray | memoryview) -> bytes:
    """Closed-form APFS Fletcher-64 checksum matching apfs-add-volumes.py:78-85."""
    if len(block) != PAGE:
        raise IntegrityError(f"APFS block must be {PAGE} bytes, got {len(block)}")
    words = memoryview(bytes(block[8:])).cast("I")
    low = sum(words) % FLETCHER_MOD
    high = sum(map(operator.mul, words, FLETCHER_WEIGHTS)) % FLETCHER_MOD
    c0 = FLETCHER_MOD - (low + high) % FLETCHER_MOD
    return struct.pack("<II", c0, FLETCHER_MOD - (low + c0) % FLETCHER_MOD)


def seal_apfs_block(block: bytearray) -> bytes:
    block[:8] = fletcher64(block)
    return bytes(block)


def _u64(data: bytes | bytearray, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


@contextmanager
def _isolated_official_import(release_dir: Path):
    """Temporarily expose read-only release image helper paths on sys.path and capture helper stdout.

    Eliminates any dependency on external PYTHONPATH (e.g. grow-data-store.py importing packed_ramdisk)
    and prevents upstream print() statements (e.g. 'volume 1 ...') from polluting CLI stdout JSON.
    """
    saved_path = list(sys.path)
    saved_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    extra_paths = [
        str((release_dir / "image").resolve()),
        str((release_dir / "image/apfs-tools/scripts").resolve()),
    ]
    buf = io.StringIO()
    for p in reversed(extra_paths):
        if p not in sys.path:
            sys.path.insert(0, p)
    try:
        with redirect_stdout(buf):
            yield buf
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_dwb


class ReadOnlyApfsImage:
    """Strictly read-only APFS container window adapter (`rb` + `mmap.ACCESS_READ`).

    Drop-in read-only replacement for `grow-data-store.py`'s `Image` (which opens `r+b` and
    creates a writable mmap, failing with EROFS on read-only mounts or `chmod 0444` inputs).
    Preserves official Fletcher-64 block verification and explicitly forbids `put()`.
    """

    def __init__(self, path: Path | str, offset: int = 0, length: int | None = None) -> None:
        self.path = Path(path)
        if offset < 0 or offset % PAGE != 0:
            raise ValueError(f"APFS window offset must be non-negative and 4 KiB aligned: {offset}")
        if offset % mmap.ALLOCATIONGRANULARITY != 0:
            raise ValueError(
                f"APFS window offset {offset} must align to mmap.ALLOCATIONGRANULARITY ({mmap.ALLOCATIONGRANULARITY})"
            )
        self.handle = open(self.path, "rb")
        self.map: mmap.mmap | None = None
        try:
            total_size = os.lseek(self.handle.fileno(), 0, os.SEEK_END)
            if length is None:
                length = total_size - offset
            if length <= 0 or offset + length > total_size:
                raise IntegrityError(
                    f"ReadOnlyApfsImage window out of bounds for {self.path}: "
                    f"offset={offset}, length={length}, file_size={total_size}"
                )
            self.length = length
            self.offset = offset
            self.map = mmap.mmap(self.handle.fileno(), length, access=mmap.ACCESS_READ, offset=offset)
            self.changed: frozenset[int] = frozenset()
        except BaseException:
            self.close()
            raise

    def block(self, number: int, kind: int | None = None) -> bytearray:
        if self.map is None:
            raise ValueError("ReadOnlyApfsImage is closed")
        start = number * PAGE
        end = start + PAGE
        if start < 0 or end > self.length:
            raise IntegrityError(f"APFS block {number} out of bounds (window length {self.length})")
        data = bytearray(self.map[start:end])
        if fletcher64(data) != data[:8]:
            raise IntegrityError(f"APFS Fletcher-64 checksum mismatch at block {number}")
        if kind is not None and (struct.unpack_from("<I", data, 24)[0] & 0xFFFF) != kind:
            raise IntegrityError(f"APFS block {number}: expected object type {kind:#x}")
        return data

    def put(self, number: int, data: bytes | bytearray) -> None:
        raise PermissionError(
            f"ReadOnlyApfsImage ({self.path}) is strictly read-only; put(block={number}) is forbidden"
        )

    def close(self) -> None:
        mm = getattr(self, "map", None)
        if mm is not None:
            try:
                mm.close()
            finally:
                self.map = None
        fh = getattr(self, "handle", None)
        if fh is not None and not fh.closed:
            fh.close()

    def __enter__(self) -> "ReadOnlyApfsImage":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def _read_block(fh, block_num: int, total_blocks: int, expected_type: int | None = None) -> bytes:
    if block_num < 0 or block_num >= total_blocks:
        raise IntegrityError(f"APFS block index out of range: {block_num} (total {total_blocks})")
    fh.seek(block_num * PAGE)
    data = fh.read(PAGE)
    if len(data) != PAGE:
        raise IntegrityError(f"Truncated APFS block read at block {block_num}")
    if fletcher64(data) != data[:8]:
        raise IntegrityError(f"APFS Fletcher-64 checksum mismatch at block {block_num}")
    if expected_type is not None:
        obj_type = struct.unpack_from("<I", data, 24)[0] & 0xFFFF
        if obj_type != expected_type:
            raise IntegrityError(
                f"APFS block {block_num}: expected object type {expected_type:#x}, got {obj_type:#x}"
            )
    return data


def _btree_records(node: bytes, fixed: tuple[int, int]) -> list[tuple[int, int, int, int]]:
    flags, level, count = struct.unpack_from("<HHI", node, 32)
    toc_off, toc_len = struct.unpack_from("<HH", node, 40)
    keys = 56 + toc_off + toc_len
    values = PAGE - 40 if (flags & BTNODE_ROOT) else PAGE
    out = []
    for index in range(count):
        if flags & BTNODE_FIXED_KV_SIZE:
            k, v = struct.unpack_from("<HH", node, 56 + toc_off + 4 * index)
            kl, vl = fixed[0], (fixed[1] if level == 0 else 8)
        else:
            k, kl, v, vl = struct.unpack_from("<HHHH", node, 56 + toc_off + 8 * index)
        if keys + k + kl > PAGE or values - v < 0 or values - v + vl > PAGE:
            raise IntegrityError("Corrupt APFS B-tree record bounds")
        out.append((keys + k, kl, values - v, vl))
    return out


def _read_omap_entries(fh, omap_tree_root: int, total_blocks: int, max_xid: int) -> dict[int, tuple[int, int]]:
    """Walk container object-map B-tree and return latest oid -> (xid, paddr) <= max_xid."""
    entries: dict[int, tuple[int, int]] = {}
    queue = [omap_tree_root]
    fixed: tuple[int, int] | None = None
    visited: set[int] = set()
    while queue:
        next_level: list[int] = []
        for blk in queue:
            if blk in visited:
                raise IntegrityError(f"Cycle detected in APFS omap B-tree at block {blk}")
            visited.add(blk)
            node = _read_block(fh, blk, total_blocks)
            flags, level = struct.unpack_from("<HH", node, 32)
            if flags & (BTNODE_HASHED | BTNODE_NOHEADER):
                raise IntegrityError(f"Unsupported hashed/headerless APFS omap node at block {blk}")
            if fixed is None:
                _, _, key_size, val_size = struct.unpack_from("<IIII", node, PAGE - 40)
                fixed = (key_size, val_size)
            for ko, _, vo, _ in _btree_records(node, fixed):
                if level > 0:
                    next_level.append(_u64(node, vo))
                else:
                    oid, xid = struct.unpack_from("<QQ", node, ko)
                    paddr = _u64(node, vo + 8)
                    if xid <= max_xid and (oid not in entries or xid > entries[oid][0]):
                        entries[oid] = (xid, paddr)
        queue = next_level
    return entries


def inspect_apfs_container(image_path: Path | str) -> dict[str, object]:
    """Pure-Python read-only APFS container inspection with Fletcher-64 and checkpoint verification."""
    path = Path(image_path)
    if path.is_symlink() or not path.is_file():
        raise IntegrityError(f"APFS container image missing or symlink: {path}")
    size = path.stat().st_size
    if size < PAGE * 4 or size % PAGE != 0:
        raise IntegrityError(f"Invalid APFS container size ({size} bytes; must be >= 16 KiB and 4 KiB aligned): {path}")
    total_blocks = size // PAGE

    with path.open("rb") as fh:
        block0 = _read_block(fh, 0, total_blocks, OBJECT_TYPE_NXSB)
        if block0[32:36] != b"NXSB":
            raise IntegrityError(f"{path}: block 0 missing NXSB magic")
        block_size = struct.unpack_from("<I", block0, 36)[0]
        if block_size != PAGE:
            raise IntegrityError(f"{path}: unsupported APFS block size {block_size} (expected {PAGE})")
        desc_blocks = struct.unpack_from("<I", block0, NX_DESC_BLOCKS)[0]
        desc_base = struct.unpack_from("<q", block0, NX_DESC_BASE)[0]
        if desc_blocks & 0x80000000 or desc_blocks == 0:
            raise IntegrityError(f"{path}: non-contiguous or empty checkpoint descriptor area ({desc_blocks:#x})")
        if desc_base < 0 or desc_base + desc_blocks > total_blocks:
            raise IntegrityError(f"{path}: checkpoint descriptor area out of image bounds")

        latest: tuple[int, int, bytes] | None = None
        for blk in range(desc_base, desc_base + desc_blocks):
            fh.seek(blk * PAGE)
            raw = fh.read(PAGE)
            if len(raw) == PAGE and raw[32:36] == b"NXSB" and fletcher64(raw) == raw[:8]:
                xid = _u64(raw, 16)
                if latest is None or xid > latest[0]:
                    latest = (xid, blk, raw)
        if latest is None:
            raise IntegrityError(f"{path}: no valid NXSB checkpoint superblock found in descriptor ring")

        xid, cp_block, sb = latest
        block_count = _u64(sb, 40)
        if block_count == 0 or block_count > total_blocks:
            raise IntegrityError(
                f"{path}: checkpoint block_count {block_count} exceeds image capacity {total_blocks}"
            )
        omap_block = _u64(sb, NX_OMAP)
        omap = _read_block(fh, omap_block, total_blocks, OBJECT_TYPE_OMAP)
        omap_entries = _read_omap_entries(fh, _u64(omap, 48), total_blocks, xid)

        max_fs = struct.unpack_from("<I", sb, NX_MAX_FS)[0]
        if max_fs > 100:
            raise IntegrityError(f"{path}: nx_max_file_systems out of range: {max_fs}")

        volumes: list[dict[str, object]] = []
        for idx in range(max_fs):
            fs_oid = _u64(sb, NX_FS_OID + 8 * idx)
            if not fs_oid:
                continue
            if fs_oid not in omap_entries:
                raise IntegrityError(f"{path}: volume slot {idx} oid {fs_oid:#x} absent from container omap")
            _, vol_block = omap_entries[fs_oid]
            apsb = _read_block(fh, vol_block, total_blocks, OBJECT_TYPE_FS)
            if apsb[32:36] != b"APSB":
                raise IntegrityError(f"{path}: volume block {vol_block} missing APSB magic")
            vol_name = apsb[APSB_NAME : APSB_NAME + 256].split(b"\0", 1)[0].decode("utf-8", errors="replace")
            role = struct.unpack_from("<H", apsb, APSB_ROLE)[0]
            vol_uuid = str(uuid.UUID(bytes=apsb[APSB_UUID : APSB_UUID + 16])).upper()
            grp_uuid = str(uuid.UUID(bytes=apsb[APSB_GROUP : APSB_GROUP + 16])).upper()
            volumes.append({
                "index": idx,
                "oid": fs_oid,
                "block": vol_block,
                "name": vol_name,
                "role": role,
                "role_name": ROLE_NAMES.get(role, hex(role)),
                "uuid": vol_uuid,
                "group": grp_uuid,
                "features": _u64(apsb, APSB_FEATURES),
                "incompat": _u64(apsb, APSB_INCOMPAT),
                "alloc_blocks": _u64(apsb, APSB_ALLOC),
            })

    return {
        "image": str(path.resolve()),
        "image_size": size,
        "image_sha256": sha256_file(path),
        "block_size": block_size,
        "block_count": block_count,
        "xid": xid,
        "checkpoint_block": cp_block,
        "max_file_systems": max_fs,
        "omap_entries": len(omap_entries),
        "volumes": volumes,
    }


def parse_macho_inventory_bytes(raw: bytes, *, source: str = "MACHINV1") -> list[dict[str, object]]:
    """Parse MACHINV1 binary output with exact trust_gate.py:48-92 CDHash semantics."""
    if not raw.startswith(b"MACHINV1"):
        raise IntegrityError(f"{source}: incomplete or invalid MACHINV1 header")
    pos = 8
    records: list[dict[str, object]] = []
    hashes = {1: "sha1", 2: "sha256", 3: "sha256", 4: "sha384"}
    rank = {1: 1, 3: 2, 2: 3, 4: 4}

    while True:
        if pos + 20 > len(raw):
            raise IntegrityError(f"{source}: truncated inventory record header")
        length, cpu, sub, kind, sig_size = struct.unpack_from("<5I", raw, pos)
        pos += 20
        if length == 0:
            break
        if pos + length + sig_size > len(raw):
            raise IntegrityError(f"{source}: truncated inventory record body")
        name = raw[pos : pos + length].decode("utf-8", "surrogateescape")
        pos += length
        blob = raw[pos : pos + sig_size]
        pos += sig_size

        directories: list[tuple[int, str]] = []
        if sig_size:
            if sig_size < 12:
                raise IntegrityError(f"{name}: truncated signature SuperBlob")
            magic, total, count = struct.unpack_from(">III", blob, 0)
            if magic != 0xFADE0CC0 or total > sig_size or 12 + count * 8 > total:
                raise IntegrityError(f"{name}: invalid embedded signature SuperBlob")
            for i in range(count):
                _, at = struct.unpack_from(">II", blob, 12 + i * 8)
                if at + 8 > total:
                    raise IntegrityError(f"{name}: invalid signature slot")
                tag, n = struct.unpack_from(">II", blob, at)
                if at + n > total:
                    raise IntegrityError(f"{name}: invalid signature length")
                if tag != 0xFADE0C02:
                    continue
                if n < 44:
                    raise IntegrityError(f"{name}: short CodeDirectory")
                algorithm = blob[at + 37]
                if algorithm not in hashes:
                    raise IntegrityError(f"{name}: unsupported CodeDirectory hash {algorithm}")
                digest = hashlib.new(hashes[algorithm], blob[at : at + n]).digest()[:20]
                directories.append((algorithm, digest.hex()))

        best = max(directories, key=lambda d: rank[d[0]]) if directories else (0, None)
        records.append({
            "path": name,
            "cpu": cpu,
            "subtype": sub,
            "filetype": kind,
            "hash_type": best[0],
            "cdhash": best[1],
        })
    return records


def validate_kernel_module_artifact(
    ko_path: Path | str,
    toolchain_dir: Path | str,
    manifest: dict[str, object],
    pins: ReleasePins,
) -> dict[str, object]:
    """Strictly verify a compiled apfs.ko artifact while explicitly rejecting distro modules (e.g. apfs 0.3.18).

    NEVER loads any kernel module into the host kernel.
    """
    tc_root = Path(toolchain_dir).resolve()
    raw_path = Path(ko_path)
    if raw_path.is_symlink():
        raise SecurityBoundaryError(f"Kernel module path must not be a symlink: {raw_path}")

    resolved = raw_path.resolve()
    for forbidden in FORBIDDEN_SYSTEM_MODULE_PREFIXES:
        if resolved == forbidden or resolved.is_relative_to(forbidden):
            raise SecurityBoundaryError(
                f"Refusing system/distro kernel module path {resolved}; "
                "reusing pre-installed distro apfs modules (such as apfs 0.3.18) is strictly forbidden"
            )
    if not resolved.is_relative_to(tc_root):
        raise SecurityBoundaryError(
            f"Kernel module artifact {resolved} lies outside verified toolchain directory {tc_root}"
        )
    if not resolved.is_file():
        raise IntegrityError(f"Kernel module artifact missing: {resolved}")

    policy = manifest.get("policy")
    if not isinstance(policy, dict) or policy.get("allow_distro_apfs_module") is not False:
        raise IntegrityError("Manifest missing explicit policy.allow_distro_apfs_module=false")
    if manifest.get("linux_apfs_rw_identity") != pins.linux_apfs_rw.identity:
        raise IntegrityError("Manifest linux_apfs_rw_identity does not match official v2.4.2 lockfile + patches")

    files = manifest.get("files")
    if not isinstance(files, dict) or "apfs.ko" not in files:
        raise IntegrityError("Manifest does not register a pinned apfs.ko artifact")

    actual_sha = sha256_file(resolved)
    if actual_sha != files["apfs.ko"]:
        raise IntegrityError(f"apfs.ko SHA-256 mismatch: expected {files['apfs.ko']}, got {actual_sha}")

    blob = resolved.read_bytes()
    if len(blob) < 64 or blob[:4] != b"\x7fELF":
        raise IntegrityError(f"{resolved}: not an ELF kernel module")
    ei_class, ei_data = blob[4], blob[5]
    e_type, e_machine = struct.unpack_from("<HH", blob, 16)
    if ei_class != 2 or ei_data != 1 or e_type != 1 or e_machine != 183:
        raise ArchitectureError(
            f"{resolved}: expected ELF64 LSB ET_REL EM_AARCH64 module, "
            f"got class={ei_class} data={ei_data} type={e_type} machine={e_machine}"
        )

    # Explicitly reject unpatched distro apfs (e.g. version=0.3.18) and require official patch/commit markers.
    if b"version=0.3.18" in blob or b"apfs 0.3.18" in blob:
        raise SecurityBoundaryError(
            f"{resolved}: rejected distro apfs 0.3.18 kernel module (lacks official v2.4.2 patches)"
        )
    if b"trusted.apfs.archive_flags" not in blob:
        raise IntegrityError(
            f"{resolved}: missing official patch marker 'trusted.apfs.archive_flags' "
            "(linux-apfs-rw-archive-flags.patch is required)"
        )
    if pins.linux_apfs_rw.short_commit.encode("ascii") not in blob:
        raise IntegrityError(
            f"{resolved}: missing pinned linux-apfs-rw commit marker {pins.linux_apfs_rw.short_commit!r}"
        )

    return {
        "verified": True,
        "artifact": str(resolved),
        "sha256": actual_sha,
        "linux_apfs_rw_identity": pins.linux_apfs_rw.identity,
        "distro_apfs_rejected": True,
        "loaded_into_host": False,
    }


@dataclass(frozen=True)
class VerifiedToolchain:
    toolchain_dir: Path
    host: HostInfo
    manifest: dict[str, object]
    tool_paths: dict[str, Path]


class ApfsBackend(ABC):
    """Abstract isolated APFS backend contract."""

    ALLOW_KERNEL_MODULE_LOAD: bool = False
    ALLOW_HOST_MOUNT: bool = False
    ALLOW_ROOT_ESCALATION: bool = False
    ALLOW_ARCH_SPOOFING: bool = False
    ALLOW_DISTRO_APFS_MODULE: bool = False

    @abstractmethod
    def verify_toolchain(self) -> VerifiedToolchain:
        """Verify manifest, pinned source identities, host arch, and all tool SHA-256 digests."""

    @abstractmethod
    def format_container(
        self,
        output_rel: str,
        size_mib: int,
        label: str,
        volume_uuid: str | None = None,
        *,
        case_sensitive: bool = False,
    ) -> dict[str, object]:
        """Atomically format and validate a standalone APFS container image inside work_dir."""

    @abstractmethod
    def inspect_container(self, image_path: Path | str) -> dict[str, object]:
        """Read-only structural and Fletcher-64 inspection of an APFS container image."""

    @abstractmethod
    def check_container(self, image_path: Path | str) -> dict[str, object]:
        """Verify an APFS container with pure-Python Fletcher-64 checks and verified apfsck."""

    @abstractmethod
    def inventory_macho_tree(self, scan_dir: Path | str, output_rel: str) -> dict[str, object]:
        """Scan a read-only directory tree with verified macho-inventory and emit CDHash JSON."""

    @abstractmethod
    def populate_volume_files(self, container_path: Path | str, volume_index: int, archive_path: Path | str) -> None:
        """Explicitly deferred to Stage 2 isolated ARM64 helper VM (never loads host apfs.ko)."""


class UnprivilegedUserlandApfsBackend(ApfsBackend):
    """First testable Stage 1 isolated APFS backend running purely in unprivileged userland."""

    def __init__(self, release_dir: Path | str, toolchain_dir: Path | str, work_dir: Path | str) -> None:
        self.pins: ReleasePins = load_release_pins(release_dir)
        self.release_dir = self.pins.release_dir
        self.toolchain_dir = Path(toolchain_dir).resolve()
        self.work_dir = ensure_outside_readonly(work_dir, [self.release_dir])
        if self.work_dir.is_symlink():
            raise SecurityBoundaryError(f"work_dir must not be a symlink: {self.work_dir}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._verified: VerifiedToolchain | None = None

    def verify_toolchain(self) -> VerifiedToolchain:
        host = detect_real_host(require_authorized=True)
        if not self.toolchain_dir.is_dir() or self.toolchain_dir.is_symlink():
            raise IntegrityError(f"Toolchain directory missing or symlink: {self.toolchain_dir}")

        manifest_path = self.toolchain_dir / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise IntegrityError(f"Missing toolchain manifest.json: {manifest_path}")

        manifest = parse_strict_json(manifest_path.read_bytes(), source=str(manifest_path))
        if not isinstance(manifest, dict):
            raise IntegrityError("Toolchain manifest must be a JSON object")
        if manifest.get("schema") != 1:
            raise IntegrityError(f"Unsupported manifest schema: {manifest.get('schema')!r}")
        if manifest.get("release_version") != self.pins.version:
            raise IntegrityError(
                f"Manifest release_version {manifest.get('release_version')!r} != {self.pins.version!r}"
            )

        policy = manifest.get("policy")
        if isinstance(policy, dict):
            for flag in ("allow_distro_apfs_module", "allow_host_module_load", "allow_host_mount", "allow_arch_spoofing"):
                if policy.get(flag) is not False:
                    raise SecurityBoundaryError(f"Manifest security policy violation: {flag}={policy.get(flag)!r}")

        host_entry = manifest.get("host")
        if not isinstance(host_entry, dict):
            raise IntegrityError("Manifest missing host metadata")
        if host_entry.get("platform") != host.platform or host_entry.get("machine") != host.machine:
            raise ArchitectureError(
                f"Manifest host {host_entry.get('platform')}/{host_entry.get('machine')} does not match "
                f"real host {host.platform}/{host.machine}"
            )

        if manifest.get("apfsprogs_identity") != self.pins.apfsprogs.identity:
            raise IntegrityError("Manifest apfsprogs_identity does not match official v2.4.2 lockfile + patches")
        if manifest.get("linux_apfs_rw_identity") != self.pins.linux_apfs_rw.identity:
            raise IntegrityError("Manifest linux_apfs_rw_identity does not match official v2.4.2 lockfile + patches")
        if manifest.get("macho_inventory_sha256") != self.pins.macho_inventory_sha256:
            raise IntegrityError("Manifest macho_inventory_sha256 does not match official image/macho_inventory.c")
        if manifest.get("blkstream_sha256") != self.pins.blkstream_sha256:
            raise IntegrityError("Manifest blkstream_sha256 does not match official boot/installer/blkstream.c")

        files = manifest.get("files")
        tools = manifest.get("tools")
        if not isinstance(files, dict) or not isinstance(tools, dict) or not files:
            raise IntegrityError("Manifest must contain non-empty 'files' and 'tools' maps")
        if set(files.keys()) != set(tools.keys()):
            raise IntegrityError("Manifest 'files' and 'tools' keys differ")

        tool_paths: dict[str, Path] = {}
        for name, expected_sha in files.items():
            meta = tools[name]
            if not isinstance(meta, dict) or not isinstance(expected_sha, str):
                raise IntegrityError(f"Invalid manifest entry for tool {name!r}")
            if meta.get("sha256") != expected_sha:
                raise IntegrityError(f"Inconsistent manifest SHA-256 for tool {name!r}")
            relpath = meta.get("relpath")
            if not isinstance(relpath, str):
                raise IntegrityError(f"Missing relpath for tool {name!r}")
            resolved = resolve_within_sandbox(
                self.toolchain_dir,
                relpath,
                must_exist=True,
                forbid_symlinks=True,
                readonly_roots=(self.release_dir,),
            )
            actual_sha = sha256_file(resolved)
            if actual_sha != expected_sha:
                raise IntegrityError(
                    f"Tool {name!r} SHA-256 mismatch at {resolved}: expected {expected_sha}, got {actual_sha}"
                )
            if name == "apfs.ko":
                validate_kernel_module_artifact(resolved, self.toolchain_dir, manifest, self.pins)
            else:
                require_static = bool(meta.get("static_linked"))
                verify_executable_for_host(resolved, host, require_static=require_static)
            tool_paths[name] = resolved

        self._verified = VerifiedToolchain(
            toolchain_dir=self.toolchain_dir,
            host=host,
            manifest=manifest,
            tool_paths=tool_paths,
        )
        return self._verified

    def _require_tool(self, name: str) -> Path:
        verified = self.verify_toolchain()
        if name not in verified.tool_paths:
            raise ToolUnavailableError(
                f"Required tool {name!r} is not present in verified toolchain {self.toolchain_dir} "
                f"(available: {sorted(verified.tool_paths)})"
            )
        return verified.tool_paths[name]

    def format_container(
        self,
        output_rel: str,
        size_mib: int,
        label: str,
        volume_uuid: str | None = None,
        *,
        case_sensitive: bool = False,
    ) -> dict[str, object]:
        if size_mib < 16 or size_mib > 65536:
            raise ValueError(f"size_mib must be between 16 and 65536, got {size_mib}")
        if not label or len(label) > 128 or "\0" in label:
            raise ValueError(f"Invalid APFS volume label: {label!r}")
        vol_uuid = str(uuid.UUID(volume_uuid)).upper() if volume_uuid else str(uuid.uuid4()).upper()

        mkapfs = self._require_tool("mkapfs")
        dest = resolve_within_sandbox(
            self.work_dir,
            output_rel,
            must_exist=False,
            forbid_symlinks=True,
            readonly_roots=(self.release_dir,),
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        result_path = resolve_within_sandbox(
            self.work_dir,
            str(dest.relative_to(self.work_dir)) + ".result.json",
            must_exist=False,
            forbid_symlinks=True,
            readonly_roots=(self.release_dir,),
        )

        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
        os.close(fd)
        tmp_img = Path(tmp_name)
        try:
            with tmp_img.open("r+b") as handle:
                handle.truncate(size_mib * MIB)
            # Official apfsprogs-root-owner.patch hardcodes root:wheel (0:0) directly inside mkapfs,
            # so no `unshare -r` or root privileges are required even under Ubuntu AppArmor userns restrictions.
            argv: list[str | Path] = [mkapfs]
            if case_sensitive:
                argv.append("-s")
            argv += ["-L", label, "-u", vol_uuid, tmp_img]
            proc = run_sandboxed_command(argv, cwd=self.work_dir, timeout=300)
            if proc.returncode != 0:
                raise IntegrityError(
                    f"mkapfs exited with code {proc.returncode}: "
                    f"{(proc.stderr or proc.stdout).decode('utf-8', errors='replace').strip()}"
                )
            info = inspect_apfs_container(tmp_img)
            os.chmod(tmp_img, 0o600)
            os.replace(tmp_img, dest)
        except BaseException:
            tmp_img.unlink(missing_ok=True)
            raise

        info["image"] = str(dest)
        info["requested"] = {
            "size_mib": size_mib,
            "label": label,
            "uuid": vol_uuid,
            "case_sensitive": case_sensitive,
            "unshare_used": False,
        }
        atomic_write_json(result_path, info, mode=0o644, readonly_roots=(self.release_dir,))
        return info

    def format_isc_container(
        self,
        output_rel: str,
        uuids: dict[str, str] | None = None,
        *,
        verify_slot_bounds: bool = False,
    ) -> dict[str, object]:
        """Build a 1 GiB iBoot System Container (xART, Hardware, iSCPreboot; 4 slots) WITHOUT `unshare -r`.

        Solves Ubuntu ARM64 AppArmor userns blocking of `test_apfsck_isc_slots` without modifying
        AppArmor, sysctl, or the read-only checkout repository.
        """
        vol_uuids = dict(DEFAULT_ISC_UUIDS)
        if uuids:
            for key in ("xART", "Hardware", "iSCPreboot"):
                if key in uuids:
                    vol_uuids[key] = str(uuid.UUID(uuids[key])).upper()

        mkapfs = self._require_tool("mkapfs")
        apfsck = self._require_tool("apfsck")
        dest = resolve_within_sandbox(
            self.work_dir,
            output_rel,
            must_exist=False,
            forbid_symlinks=True,
            readonly_roots=(self.release_dir,),
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        result_path = resolve_within_sandbox(
            self.work_dir,
            str(dest.relative_to(self.work_dir)) + ".result.json",
            must_exist=False,
            forbid_symlinks=True,
            readonly_roots=(self.release_dir,),
        )

        # Load official apfs-add-volumes.py read-only and override empty_volume to call patched mkapfs
        # directly (no `unshare -r`). Keep release_dir/image on sys.path and isolate helper stdout
        # for the entire load + execution span so no external PYTHONPATH is required and stdout JSON
        # stays completely clean.
        script_path = self.release_dir / "image/apfs-tools/scripts/apfs-add-volumes.py"
        if not script_path.is_file():
            raise IntegrityError(f"Missing official apfs-add-volumes.py: {script_path}")

        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
        os.close(fd)
        tmp_img = Path(tmp_name)
        slot_bounds_report: dict[str, object] | None = None
        helper_messages: list[str] = []
        try:
            with _isolated_official_import(self.release_dir) as helper_buf:
                spec = importlib.util.spec_from_file_location("_arm64_port_apfs_add_volumes", script_path)
                if spec is None or spec.loader is None:
                    raise IntegrityError(f"Unable to load {script_path}")
                vol_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(vol_mod)
                vol_mod.MKAPFS = mkapfs

                def direct_empty_volume(path: Path, name: str, sensitive: bool, volume_uuid: str):
                    with open(path, "wb") as handle:
                        handle.truncate(64 * MIB)
                    argv: list[str | Path] = [mkapfs]
                    if sensitive:
                        argv.append("-s")
                    argv += ["-L", name, "-u", volume_uuid, path]
                    proc = run_sandboxed_command(argv, cwd=self.work_dir, timeout=300)
                    if proc.returncode != 0:
                        raise IntegrityError(
                            f"mkapfs failed while creating empty volume {name!r}: "
                            f"{(proc.stderr or proc.stdout).decode('utf-8', errors='replace').strip()}"
                        )
                    img = vol_mod.Image(path)
                    try:
                        source = vol_mod.Blocks(img)
                        (_, _, block, apsb), = vol_mod.Transaction(source).volumes()
                        return vol_mod.Volume(source, block, apsb, files=True)
                    finally:
                        img.map.close()
                        img.handle.close()

                vol_mod.empty_volume = direct_empty_volume

                with tmp_img.open("r+b") as handle:
                    handle.truncate(ISC_BYTES)
                proc = run_sandboxed_command(
                    [mkapfs, "-L", "xART", "-u", vol_uuids["xART"], tmp_img],
                    cwd=self.work_dir,
                    timeout=300,
                )
                if proc.returncode != 0:
                    raise IntegrityError(
                        f"mkapfs failed creating iSC container: "
                        f"{(proc.stderr or proc.stdout).decode('utf-8', errors='replace').strip()}"
                    )

                img = vol_mod.Image(tmp_img)
                try:
                    (_, _, block, apsb), = vol_mod.Container(img).volumes()
                    struct.pack_into("<H", apsb, vol_mod.APSB_ROLE, vol_mod.ROLES["X"])
                    img.put(block, apsb)
                    txn = vol_mod.Transaction(vol_mod.Blocks(img))
                    struct.pack_into("<I", txn.sb, vol_mod.NX_MAX_FS, ISC_SLOTS)
                    vol_mod.put_volumes(
                        txn,
                        [
                            ("Hardware", vol_mod.ROLES["H"], False, vol_uuids["Hardware"]),
                            ("iSCPreboot", vol_mod.ROLES["B"], False, vol_uuids["iSCPreboot"]),
                        ],
                    )
                    txn.apply(img)
                finally:
                    img.map.close()
                    img.handle.close()

                info = inspect_apfs_container(tmp_img)
                if info["max_file_systems"] != ISC_SLOTS:
                    raise IntegrityError(f"Expected iSC NX_MAX_FS={ISC_SLOTS}, got {info['max_file_systems']}")

                ck_proc = run_sandboxed_command([apfsck, tmp_img], cwd=self.work_dir, timeout=300)
                if ck_proc.returncode != 0:
                    raise IntegrityError(
                        f"apfsck rejected generated iSC container (rc={ck_proc.returncode}): "
                        f"{(ck_proc.stdout + ck_proc.stderr).decode('utf-8', errors='replace').strip()}"
                    )

                if verify_slot_bounds:
                    slot_bounds_report = {}
                    with tempfile.TemporaryDirectory(prefix=".isc-bounds-", dir=dest.parent) as btmp:
                        probe = Path(btmp) / "isc-probe.img"
                        shutil.copyfile(tmp_img, probe)
                        pimg = vol_mod.Image(probe)
                        try:
                            cp = vol_mod.Checkpoint(pimg)
                            for bad_slots in (1, 101):
                                struct.pack_into("<I", cp.sb, vol_mod.NX_MAX_FS, bad_slots)
                                cp.put_superblock(pimg)
                                pimg.map.flush()
                                bad_proc = run_sandboxed_command([apfsck, probe], cwd=self.work_dir, timeout=300)
                                out_text = (bad_proc.stdout + bad_proc.stderr).decode("utf-8", errors="replace")
                                if bad_proc.returncode != 1 or "bad maximum volume number" not in out_text:
                                    raise IntegrityError(
                                        f"Expected apfsck to reject NX_MAX_FS={bad_slots}, "
                                        f"got rc={bad_proc.returncode}: {out_text}"
                                    )
                                slot_bounds_report[str(bad_slots)] = "rejected_as_expected"
                        finally:
                            pimg.map.close()
                            pimg.handle.close()

                helper_messages = [line.strip() for line in helper_buf.getvalue().splitlines() if line.strip()]

            os.chmod(tmp_img, 0o600)
            os.replace(tmp_img, dest)
        except BaseException:
            tmp_img.unlink(missing_ok=True)
            raise

        info["image"] = str(dest)
        info["unshare_used"] = False
        info["apfsck_passed"] = True
        info["helper_messages"] = helper_messages
        if slot_bounds_report is not None:
            info["slot_bounds_verified"] = slot_bounds_report
        atomic_write_json(result_path, info, mode=0o644, readonly_roots=(self.release_dir,))
        return info

    def inspect_container(self, image_path: Path | str) -> dict[str, object]:
        return inspect_apfs_container(image_path)

    def check_container(self, image_path: Path | str) -> dict[str, object]:
        apfsck = self._require_tool("apfsck")
        path = Path(image_path)
        if path.is_symlink() or not path.is_file():
            raise IntegrityError(f"Container image missing or symlink: {path}")
        info = inspect_apfs_container(path)
        proc = run_sandboxed_command([apfsck, path.resolve()], cwd=self.work_dir, timeout=300)
        combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
        if proc.returncode != 0:
            raise IntegrityError(f"apfsck failed with exit code {proc.returncode}: {combined}")
        return {
            "checked": True,
            "apfsck_returncode": proc.returncode,
            "apfsck_output": combined,
            "inspection": info,
        }

    def inventory_macho_tree(self, scan_dir: Path | str, output_rel: str) -> dict[str, object]:
        scanner = self._require_tool("macho-inventory")
        scan_root = Path(scan_dir)
        if scan_root.is_symlink() or not scan_root.is_dir():
            raise IntegrityError(f"Scan directory missing or symlink: {scan_root}")

        dest = resolve_within_sandbox(
            self.work_dir,
            output_rel,
            must_exist=False,
            forbid_symlinks=True,
            readonly_roots=(self.release_dir,),
        )
        dest.parent.mkdir(parents=True, exist_ok=True)

        proc = run_sandboxed_command([scanner, scan_root.resolve()], cwd=self.work_dir, timeout=300)
        if proc.returncode != 0:
            raise IntegrityError(
                f"macho-inventory failed with exit code {proc.returncode}: "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        records = parse_macho_inventory_bytes(proc.stdout, source=str(scan_root))
        payload = {
            "schema": 1,
            "scanner_sha256": sha256_file(scanner),
            "scan_root": str(scan_root.resolve()),
            "stderr_summary": proc.stderr.decode("utf-8", errors="replace").strip(),
            "record_count": len(records),
            "records": records,
        }
        atomic_write_json(dest, payload, mode=0o644, readonly_roots=(self.release_dir,))
        payload["output_path"] = str(dest)
        payload["output_sha256"] = sha256_file(dest)
        return payload

    def verify_kernel_module(self, ko_path: Path | str) -> dict[str, object]:
        verified = self.verify_toolchain()
        return validate_kernel_module_artifact(ko_path, self.toolchain_dir, verified.manifest, self.pins)

    def populate_volume_files(self, container_path: Path | str, volume_index: int, archive_path: Path | str) -> None:
        raise StageBoundaryError(
            "Populating file trees into APFS volumes (Data/Preboot/Project/System) is deferred to Stage 2: "
            "it requires an isolated ARM64 QEMU helper VM running a pinned ARM64 guest kernel with the "
            "officially patched linux-apfs-rw module. Stage 1 strictly forbids host module loading, "
            "host mounting, and reusing distro pre-installed apfs modules (such as apfs 0.3.18)."
        )
