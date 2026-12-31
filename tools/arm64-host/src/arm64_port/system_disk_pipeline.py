# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 3 Goal A: ARM64 System Disk Assembly (`system_disk.py` + `build_volumes.py` +
`isc_volumes.py`) and Read-Only Verification Pipeline.

Explicit dual-mode contract (never mixed, never silently downgraded):
- `--mode synthetic`:
    Builds and verifies a complete synthetic system disk + independent Project container:
      1) Primary + Backup GPT (512-byte sectors, exact APFS_ISC + APFS GUIDs, exact CRC32);
      2) iBootSystemContainer (iSC, 1024 MiB, 4 slots: xART, Hardware, iSCPreboot);
      3) Main APFS container (4 volumes with official board.toml UUIDs & Data+System group 0x10:
         vol 0 SystemPlaceholder [S], vol 1 Data [D], vol 2 Preboot [B], vol 3 VM [V]);
      4) Independent Project container (vol 0 Project, official UUID);
      5) Dual throwaway TCG QEMU verification (`readonly=off` write -> host SHA-256 snapshot ->
         `readonly=on` read-only verify -> exact SHA-256 invariance on both images + host apfsck);
      6) Full `system-disk.img` assembly + official PersistOverlay sparse store encapsulation
         (`store_image`, `store_header_image`, `empty_seed`) + readback verification;
      7) 8-output disjoint freshness precheck + transactional exclusive publication with rollback.
    Always explicitly stamps `synthetic_trial: true`, `official_26c62_artifact: false`, `installable: false`.

- `--mode release-26c62`:
    Two strictly verified paths:
    (a) With `--os-apfs-image <path> --os-apfs-sha256 <hex>` (and exact `--disk-size-mib 120740` default,
        matching `installer-pack --print-disk-size-mib` — NEVER truncated to integer GiB):
        - Strictly verifies source OS APFS container SHA-256, keeps source file strictly read-only;
        - Verifies source vol 0 is role `S` (System) and records its exact UUID, trees, and snapshot metadata;
        - Assembles brand-new sparse regular target disk using official `system_disk.geometry` + `gpt` +
          `iSC` (4 slots) + sparse copy of read-only OS APFS container + `apfs-add-volumes.py` adding
          `Data`/`Preboot`/`VM` (official board.toml UUIDs + `Data + System` volume group) grown in place
          to `main[1]` (`119714 MiB` at `120740 MiB` disk), preserving source `System` volume & snapshots intact;
        - Runs full readback verification (Primary/Backup GPT CRC32, embedded iSC + apfsck, embedded Main
          4 volumes + exact System volume & snapshot metadata invariance + source file invariance);
        - Explicitly marks unpopulated stages and `"installable": false` until full Cryptex/Preboot/Data/
          Project/trustcache/store stages are completed;
        - Transactional publish with full rollback preserving third-party files/dirs.
    (b) Without `--os-apfs-image`: audits all 7 pinned 26C62 files from `pins/apple.lock.toml` in
        `--release-inputs-dir`; on ANY gap or mismatch emits exact structured `gaps` and fails closed.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import tomllib
import uuid
import zlib

from .apfs_backend import (
    MIB,
    ROLES,
    ReadOnlyApfsImage,
    UnprivilegedUserlandApfsBackend,
    _isolated_official_import,
    inspect_apfs_container,
)
from .qemu_apfs_experiment import (
    _verify_qemu_binary,
    reject_sensitive_or_device_path,
    validate_qemu_lib_dirs,
    verify_direct_guest_bundle,
    verify_guest_bundle,
)
from .qemu_multivolume_experiment import (
    APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE,
    SYNTHETIC_SYSTEM_PLACEHOLDER_UUID,
    ZERO_UUID,
    _execute_multivolume_qemu,
    _publish_files_transactionally,
    _resolve_mv_guest_bundle,
    build_multivolume_initramfs,
    build_multivolume_qemu_argv,
    default_multivolume_specs,
    load_official_volume_uuids,
    parse_multivolume_write_console,
    validate_disjoint_fresh_outputs,
    verify_multivolume_ro_console,
)
from .security import (
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_file,
)

# Official constants aligned with image/system_disk.py and image/build_volumes.py
PAGE = 4096
SECTOR = 512
ISC_BYTES = 1024 * MIB
ISC_SLOTS = 4
MAIN_SYSTEM_DISK_SLOTS = 6

# Exact default disk capacity in MiB matching official `installer-pack --print-disk-size-mib`
DEFAULT_RELEASE_DISK_SIZE_MIB = 120740

APFS_GPT_TYPE = uuid.UUID("7c3457ef-0000-11aa-aa11-00306543ecac")
APFS_ISC_GPT_TYPE = uuid.UUID("69646961-6700-11aa-aa11-00306543ecac")
GPT_NAMESPACE = uuid.UUID("6a1b2c3d-4e5f-4061-8a72-93b4c5d6e7f8")

OFFICIAL_VM_UUID = "94D9A681-30FD-4E05-A25B-CCC880E223F4"
OFFICIAL_XART_UUID = "BEAD0774-B5B1-4340-AA3E-281CFF2E0EF1"
OFFICIAL_HARDWARE_UUID = "309C890D-A9BD-4465-9741-9826BB6C3C70"
OFFICIAL_ISCPREBOOT_UUID = "8A7B9546-1F9B-402A-BB56-19ABF4557660"

SPARSE_MAGIC = 0xED26FF3A
SPARSE_RAW = 0xCAC1
SHNG_SELF_CONTAINED = 1
SHNG_SYSTEM = 4

EXPECTED_RELEASE_BUILD = "26C62"

REQUIRED_26C62_INPUT_KEYS: tuple[tuple[str, str], ...] = (
    ("OS", "OS"),
    ("Cryptex1,SystemOS", "Cryptex1,SystemOS"),
    ("Cryptex1,AppOS", "Cryptex1,AppOS"),
    ("StaticTrustCache", "StaticTrustCache"),
    ("Cryptex1,SystemTrustCache", "Cryptex1,SystemTrustCache"),
    ("Cryptex1,AppTrustCache", "Cryptex1,AppTrustCache"),
    ("KernelCache", "KernelCache"),
)

# Forbidden host-private markers for release input paths
FORBIDDEN_RELEASE_INPUT_MARKERS = (
    "identity.bin",
    "xiaomi-pad8pro-backup",
    "mipps",
    "private-key",
    "id_rsa",
    "id_ed25519",
)

UNCOMPLETED_RELEASE_LAYOUT_STAGES: tuple[str, ...] = (
    "cryptex_systemos_appos_population_into_preboot",
    "data_volume_userland_population",
    "independent_project_container_population",
    "apple_and_graphics_trustcache_generation",
    "persist_overlay_store_and_boot_bundle_packaging",
)


@dataclass(frozen=True)
class SystemDiskConfig:
    mode: str  # "synthetic" | "release-26c62"
    release_dir: Path
    toolchain_dir: Path
    work_dir: Path
    disk_output_rel: str = "system-disk.img"
    project_output_rel: str = "project.img"
    release_inputs_dir: Path | None = None
    os_apfs_image: Path | None = None
    os_apfs_sha256: str | None = None
    disk_size_mib: int = DEFAULT_RELEASE_DISK_SIZE_MIB
    verify_source_sha256_after: bool = False
    guest_manifest: Path | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    busybox_path: Path | None = None
    busybox_sha256: str | None = None
    apfs_ko_sha256: str | None = None
    qemu_bin: Path | None = None
    qemu_sha256: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()
    main_size_mib: int = 510
    project_size_mib: int = 128
    accel: str = "tcg"
    cpu: str | None = None
    memory_mib: int = 1024
    smp: int = 2
    timeout_sec: int = 600
    preview_only: bool = False


def load_all_official_disk_uuids(release_dir: Path | str, *, board: str = "piano") -> dict[str, str]:
    """Load exact official UUIDs for Main (Data/Preboot/VM), iSC (xART/Hardware/iSCPreboot), and Project."""
    base = load_official_volume_uuids(release_dir, board=board)
    return {
        "Data": base["Data"],
        "Preboot": base["Preboot"],
        "VM": OFFICIAL_VM_UUID,
        "xART": OFFICIAL_XART_UUID,
        "Hardware": OFFICIAL_HARDWARE_UUID,
        "iSCPreboot": OFFICIAL_ISCPREBOOT_UUID,
        "Project": base["Project"],
    }


def _reject_release_input_unsafe_path(path: Path, *, role: str) -> None:
    raw = str(path)
    if raw.startswith("/dev/") or raw == "/dev":
        raise SecurityBoundaryError(f"{role}: host /dev/* block devices are strictly forbidden: {path}")
    if path.exists():
        st = os.lstat(path)
        if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise SecurityBoundaryError(f"{role}: host device node rejected: {path}")
    lowered = raw.lower()
    for marker in FORBIDDEN_RELEASE_INPUT_MARKERS:
        if marker in lowered:
            raise SecurityBoundaryError(f"{role}: private/secret path marker {marker!r} rejected: {path}")


def load_pinned_26c62_spec(release_dir: Path | str) -> dict[str, dict[str, object]]:
    """Parse real pins/apple.lock.toml ([source."26C62"] + [[member]]) from read-only release_dir."""
    root = Path(release_dir).resolve()
    apple_lock = root / "pins/apple.lock.toml"
    if not apple_lock.is_file():
        raise IntegrityError(f"Missing official pins/apple.lock.toml: {apple_lock}")
    data = tomllib.loads(apple_lock.read_text(encoding="utf-8"))

    sources = data.get("source")
    if not isinstance(sources, dict) or EXPECTED_RELEASE_BUILD not in sources:
        raise IntegrityError(f"Missing [source.{EXPECTED_RELEASE_BUILD!r}] in {apple_lock}")
    src_meta = sources[EXPECTED_RELEASE_BUILD]
    if str(src_meta.get("build", "")) != EXPECTED_RELEASE_BUILD:
        raise IntegrityError(
            f"Unexpected [source.{EXPECTED_RELEASE_BUILD!r}].build: got {src_meta.get('build')!r}"
        )

    members = data.get("member")
    if not isinstance(members, list):
        raise IntegrityError(f"Malformed {apple_lock}: missing [[member]] array")

    by_component: dict[str, dict[str, object]] = {}
    for m in members:
        if not isinstance(m, dict):
            continue
        if str(m.get("source", "")) != EXPECTED_RELEASE_BUILD:
            continue
        comp = str(m.get("component", "")).strip()
        if not comp:
            continue
        if comp in by_component:
            raise IntegrityError(f"Duplicate [[member]] for source={EXPECTED_RELEASE_BUILD!r} component={comp!r}")
        by_component[comp] = m

    specs: dict[str, dict[str, object]] = {}
    for key, comp_name in REQUIRED_26C62_INPUT_KEYS:
        m = by_component.get(comp_name)
        if not isinstance(m, dict):
            raise IntegrityError(
                f"Missing [[member]] with source={EXPECTED_RELEASE_BUILD!r} component={comp_name!r} in {apple_lock}"
            )
        member_file = str(m.get("file", "")).strip()
        member_path = str(m.get("path", "")).strip()
        member_sha = str(m.get("sha256", "")).strip().lower()
        member_bytes = int(m.get("bytes", 0))
        if not member_file or not member_path or len(member_sha) != 64 or member_bytes <= 0:
            raise IntegrityError(f"Malformed [[member]] for component={comp_name!r} in {apple_lock}")

        plain_name = str(m.get("plain", "")).strip()
        plain_sha = str(m.get("plain_sha256", "")).strip().lower()
        plain_bytes = int(m.get("plain_bytes", 0)) if plain_name else 0
        if plain_name and (len(plain_sha) != 64 or plain_bytes <= 0):
            raise IntegrityError(f"Malformed plain AEA fields for component={comp_name!r} in {apple_lock}")

        specs[key] = {
            "component": comp_name,
            "build": EXPECTED_RELEASE_BUILD,
            "product": str(src_meta.get("product", "")),
            "identity": str(src_meta.get("identity", "")),
            "file": member_file,
            "relative_path": member_path,
            "sha256": member_sha,
            "bytes": member_bytes,
            "plain": plain_name or None,
            "plain_sha256": plain_sha or None,
            "plain_bytes": plain_bytes or None,
            "fcs_key_sha256": str(m.get("fcs_key_sha256", "")).strip().lower() or None,
        }
    return specs


def audit_release_26c62_inputs(
    release_dir: Path | str,
    release_inputs_dir: Path | None,
) -> dict[str, object]:
    """Strictly verify all pinned 26C62 inputs against real pins/apple.lock.toml; never downgrade or skip SHA-256."""
    specs = load_pinned_26c62_spec(release_dir)
    gaps: list[dict[str, object]] = []
    verified: dict[str, dict[str, object]] = {}

    if release_inputs_dir is None:
        for key, spec in specs.items():
            gaps.append({
                "id": key,
                "expected_build": EXPECTED_RELEASE_BUILD,
                "expected_file": spec["plain"] or spec["file"],
                "expected_sha256": spec["plain_sha256"] or spec["sha256"],
                "expected_bytes": spec["plain_bytes"] or spec["bytes"],
                "reason": "missing_release_inputs_dir: pass --release-inputs-dir or --os-apfs-image + --os-apfs-sha256",
            })
        return {
            "ready": False,
            "build": EXPECTED_RELEASE_BUILD,
            "inputs_dir": None,
            "verified": verified,
            "gaps": gaps,
        }

    _reject_release_input_unsafe_path(release_inputs_dir, role="release_inputs_dir")
    root = release_inputs_dir.resolve()
    if not root.is_dir():
        for key, spec in specs.items():
            gaps.append({
                "id": key,
                "expected_build": EXPECTED_RELEASE_BUILD,
                "expected_file": spec["plain"] or spec["file"],
                "expected_sha256": spec["plain_sha256"] or spec["sha256"],
                "expected_bytes": spec["plain_bytes"] or spec["bytes"],
                "reason": f"release_inputs_dir_not_found: {root}",
            })
        return {
            "ready": False,
            "build": EXPECTED_RELEASE_BUILD,
            "inputs_dir": str(root),
            "verified": verified,
            "gaps": gaps,
        }

    # Explicit anti-spoofing check: reject any directory marked as synthetic_trial or wrong build
    for marker_name in ("manifest.json", "release-manifest.json", "synthetic-marker.json", "system-disk-report.json"):
        marker_file = root / marker_name
        if marker_file.is_file():
            try:
                marker_data = json.loads(marker_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                marker_data = {}
            if isinstance(marker_data, dict):
                if marker_data.get("synthetic_trial") is True or marker_data.get("mode") == "synthetic":
                    raise IntegrityError(
                        f"Refusing synthetic material in --mode release-26c62: {marker_file} is marked synthetic_trial"
                    )
                declared_build = marker_data.get("build") or marker_data.get("version")
                if isinstance(declared_build, str) and declared_build and declared_build != EXPECTED_RELEASE_BUILD:
                    raise IntegrityError(
                        f"Build version mismatch in {marker_file}: expected {EXPECTED_RELEASE_BUILD!r}, got {declared_build!r}"
                    )

    for key, spec in specs.items():
        # For AEA-encrypted components (OS, Cryptex1,SystemOS), prefer decrypted plain (.dmg) verified against
        # plain_sha256/plain_bytes; otherwise accept encrypted .dmg.aea verified against sha256/bytes.
        candidates: list[tuple[str, Path, str, int]] = []
        if spec["plain"]:
            p_name = str(spec["plain"])
            candidates.append(("plain", root / p_name, str(spec["plain_sha256"]), int(spec["plain_bytes"])))
            candidates.append(("plain", root / EXPECTED_RELEASE_BUILD / p_name, str(spec["plain_sha256"]), int(spec["plain_bytes"])))
        m_rel = str(spec["relative_path"])
        m_file = str(spec["file"])
        m_sha = str(spec["sha256"])
        m_bytes = int(spec["bytes"])
        candidates.append(("member", root / m_rel, m_sha, m_bytes))
        candidates.append(("member", root / m_file, m_sha, m_bytes))
        candidates.append(("member", root / EXPECTED_RELEASE_BUILD / m_file, m_sha, m_bytes))

        chosen: tuple[str, Path, str, int] | None = None
        for form, cand_path, exp_sha, exp_bytes in candidates:
            if cand_path.is_file():
                chosen = (form, cand_path, exp_sha, exp_bytes)
                break

        if chosen is None:
            gaps.append({
                "id": key,
                "expected_build": EXPECTED_RELEASE_BUILD,
                "expected_file": spec["plain"] or spec["file"],
                "expected_relative_path": m_rel,
                "expected_sha256": spec["plain_sha256"] or m_sha,
                "expected_bytes": spec["plain_bytes"] or m_bytes,
                "reason": f"missing_file: expected {spec['plain'] or m_file} (or {m_rel}) under {root}",
            })
            continue

        form, cand_path, expected_sha, expected_bytes = chosen
        resolved = cand_path.resolve()
        if not resolved.is_relative_to(root):
            raise SecurityBoundaryError(f"26C62 input escapes release_inputs_dir via symlink: {cand_path} -> {resolved}")

        actual_size = resolved.stat().st_size
        actual_sha = sha256_file(resolved)
        if actual_size != expected_bytes or actual_sha != expected_sha:
            gaps.append({
                "id": key,
                "expected_build": EXPECTED_RELEASE_BUILD,
                "form": form,
                "path": str(resolved),
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
                "expected_bytes": expected_bytes,
                "actual_bytes": actual_size,
                "reason": "sha256_or_size_mismatch",
            })
            continue

        verified[key] = {
            "form": form,
            "path": str(resolved),
            "sha256": actual_sha,
            "bytes": actual_size,
            "build": EXPECTED_RELEASE_BUILD,
        }

    return {
        "ready": len(gaps) == 0,
        "build": EXPECTED_RELEASE_BUILD,
        "inputs_dir": str(root),
        "verified": verified,
        "gaps": gaps,
    }


def official_release_disk_geometry(release_dir: Path, disk_size_mib: int) -> tuple[int, tuple[int, int], tuple[int, int]]:
    """Compute exact (logical_bytes, isc_window, main_window) via official image/system_disk.py geometry().

    Preserves exact MiB precision (e.g. 120740 MiB); never truncates to integer GiB.
    """
    if not isinstance(disk_size_mib, int) or disk_size_mib <= 0:
        raise ValueError(f"disk_size_mib must be a positive integer MiB, got {disk_size_mib!r}")
    logical = disk_size_mib * MIB
    sd_script = release_dir / "image/system_disk.py"
    if not sd_script.is_file():
        raise IntegrityError(f"Missing official image/system_disk.py: {sd_script}")
    with _isolated_official_import(release_dir):
        spec = importlib.util.spec_from_file_location("_arm64_port_sd_geom", sd_script)
        if spec is None or spec.loader is None:
            raise IntegrityError(f"Unable to load {sd_script}")
        sd_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sd_mod)
        try:
            isc, main = sd_mod.geometry(logical)
        except ValueError as exc:
            raise IntegrityError(f"Invalid official disk_size_mib={disk_size_mib}: {exc}") from exc
    return logical, (int(isc[0]), int(isc[1])), (int(main[0]), int(main[1]))


def synthetic_disk_geometry(main_size_mib: int) -> tuple[int, tuple[int, int], tuple[int, int], int]:
    """Return (logical_bytes, isc_window, main_window, partition_bytes) for compact synthetic system disk."""
    if main_size_mib < 256 or main_size_mib > 4096:
        raise ValueError("main_size_mib for synthetic system disk must be between 256 and 4096 MiB")
    isc = (MIB, ISC_BYTES)
    main = (MIB + ISC_BYTES, main_size_mib * MIB)
    logical = MIB + ISC_BYTES + main_size_mib * MIB + MIB
    pages = logical // PAGE
    bitmap_blks = -(-pages // (8 * PAGE))
    min_partition_blocks = 1 + bitmap_blks + pages
    partition_mib = -(-((min_partition_blocks * PAGE) + 4 * MIB) // MIB)
    partition_bytes = partition_mib * MIB
    return logical, isc, main, partition_bytes


def build_gpt_chunks(
    logical: int,
    isc: tuple[int, int],
    main: tuple[int, int],
) -> list[tuple[int, bytes]]:
    """Build Protective MBR + Primary GPT + Backup GPT byte chunks matching image/system_disk.py:67-86."""
    if logical % MIB != 0 or logical < 4 * MIB:
        raise ValueError(f"Logical disk size must be whole MiB >= 4 MiB, got {logical}")
    sectors = logical // SECTOR
    entries = bytearray(128 * 128)
    for index, (kind, name, (first, size)) in enumerate([
        (APFS_ISC_GPT_TYPE, "iBootSystemContainer", isc),
        (APFS_GPT_TYPE, "Container", main),
    ]):
        if first % SECTOR != 0 or size % SECTOR != 0 or first + size > logical - 34 * SECTOR:
            raise ValueError(f"Partition {name!r} out of valid GPT bounds")
        name_utf16 = name.encode("utf-16-le").ljust(72, b"\0")
        struct.pack_into(
            "<16s16sQQQ72s",
            entries,
            128 * index,
            kind.bytes_le,
            uuid.uuid5(GPT_NAMESPACE, name).bytes_le,
            first // SECTOR,
            (first + size) // SECTOR - 1,
            0,
            name_utf16,
        )
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def make_header(current: int, backup: int, table: int) -> bytes:
        block = bytearray(SECTOR)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            block,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            current,
            backup,
            34,
            sectors - 34,
            uuid.uuid5(GPT_NAMESPACE, "disk").bytes_le,
            table,
            128,
            128,
            entries_crc,
        )
        struct.pack_into("<I", block, 16, zlib.crc32(block[:92]) & 0xFFFFFFFF)
        return bytes(block)

    mbr = bytearray(SECTOR)
    struct.pack_into("<8BII", mbr, 446, 0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    return [
        (0, bytes(mbr)),
        (SECTOR, make_header(1, sectors - 1, 2)),
        (2 * SECTOR, bytes(entries)),
        ((sectors - 33) * SECTOR, bytes(entries)),
        ((sectors - 1) * SECTOR, make_header(sectors - 1, 1, sectors - 33)),
    ]


def verify_gpt_disk(
    disk_path: Path,
    *,
    expected_isc: tuple[int, int],
    expected_main: tuple[int, int],
) -> dict[str, object]:
    """Strictly verify Protective MBR, Primary GPT, Backup GPT, CRC32s, LBA symmetry, and partition layout."""
    logical = disk_path.stat().st_size
    if logical % SECTOR != 0 or logical < 4 * MIB:
        raise IntegrityError(f"Invalid system disk size for GPT: {logical}")
    sectors = logical // SECTOR

    with disk_path.open("rb") as fh:
        mbr = fh.read(SECTOR)
        primary_hdr = fh.read(SECTOR)
        primary_entries = fh.read(128 * 128)
        fh.seek((sectors - 33) * SECTOR)
        backup_entries = fh.read(128 * 128)
        fh.seek((sectors - 1) * SECTOR)
        backup_hdr = fh.read(SECTOR)

    if len(mbr) != SECTOR or mbr[510:512] != b"\x55\xaa" or mbr[450] != 0xEE:
        raise IntegrityError("Invalid Protective MBR signature or partition type (expected 0xEE + 0x55AA)")

    def parse_and_check_header(raw: bytes, label: str, exp_cur: int, exp_bak: int, exp_tbl: int) -> dict[str, object]:
        if len(raw) != SECTOR:
            raise IntegrityError(f"{label} GPT header truncated")
        sig, rev, hdr_size, hdr_crc, rsv, cur, bak, first_u, last_u, disk_guid_le, tbl_lba, n_ent, ent_sz, ent_crc = (
            struct.unpack_from("<8sIIIIQQQQ16sQIII", raw, 0)
        )
        if sig != b"EFI PART":
            raise IntegrityError(f"{label} GPT bad signature: {sig!r}")
        if rev != 0x00010000 or hdr_size != 92 or rsv != 0:
            raise IntegrityError(f"{label} GPT invalid header metadata: rev={rev:#x} size={hdr_size} rsv={rsv}")
        zeroed = bytearray(raw[:92])
        struct.pack_into("<I", zeroed, 16, 0)
        calc_crc = zlib.crc32(zeroed) & 0xFFFFFFFF
        if calc_crc != hdr_crc:
            raise IntegrityError(f"{label} GPT header CRC32 mismatch: expected {hdr_crc:#010x}, got {calc_crc:#010x}")
        if (cur, bak, tbl_lba) != (exp_cur, exp_bak, exp_tbl):
            raise IntegrityError(
                f"{label} GPT LBA mismatch: expected ({exp_cur}, {exp_bak}, {exp_tbl}), got ({cur}, {bak}, {tbl_lba})"
            )
        if (first_u, last_u) != (34, sectors - 34):
            raise IntegrityError(f"{label} GPT usable LBA mismatch: got ({first_u}, {last_u})")
        if (n_ent, ent_sz) != (128, 128):
            raise IntegrityError(f"{label} GPT entry table geometry mismatch: ({n_ent}, {ent_sz})")
        disk_guid = str(uuid.UUID(bytes_le=disk_guid_le)).upper()
        expected_disk_guid = str(uuid.uuid5(GPT_NAMESPACE, "disk")).upper()
        if disk_guid != expected_disk_guid:
            raise IntegrityError(f"{label} GPT disk GUID mismatch: expected {expected_disk_guid}, got {disk_guid}")
        return {
            "header_crc32": f"{hdr_crc:#010x}",
            "entries_crc32": f"{ent_crc:#010x}",
            "current_lba": cur,
            "backup_lba": bak,
            "table_lba": tbl_lba,
            "disk_guid": disk_guid,
            "_ent_crc_int": ent_crc,
        }

    p_info = parse_and_check_header(primary_hdr, "primary", 1, sectors - 1, 2)
    b_info = parse_and_check_header(backup_hdr, "backup", sectors - 1, 1, sectors - 33)

    if primary_entries != backup_entries:
        raise IntegrityError("Primary and Backup GPT partition entry tables differ")
    calc_entries_crc = zlib.crc32(primary_entries) & 0xFFFFFFFF
    if calc_entries_crc != p_info["_ent_crc_int"] or calc_entries_crc != b_info["_ent_crc_int"]:
        raise IntegrityError(
            f"GPT entries CRC32 mismatch: calc={calc_entries_crc:#010x}, "
            f"primary={p_info['entries_crc32']}, backup={b_info['entries_crc32']}"
        )

    partitions: list[dict[str, object]] = []
    expected_parts = [
        (0, APFS_ISC_GPT_TYPE, "iBootSystemContainer", expected_isc),
        (1, APFS_GPT_TYPE, "Container", expected_main),
    ]
    for idx, exp_type, exp_name, (exp_off, exp_size) in expected_parts:
        t_le, u_le, first_lba, last_lba, attrs, raw_name = struct.unpack_from(
            "<16s16sQQQ72s", primary_entries, idx * 128
        )
        part_type = uuid.UUID(bytes_le=t_le)
        part_guid = uuid.UUID(bytes_le=u_le)
        part_name = raw_name.decode("utf-16-le").rstrip("\x00")
        exp_guid = uuid.uuid5(GPT_NAMESPACE, exp_name)
        exp_first = exp_off // SECTOR
        exp_last = (exp_off + exp_size) // SECTOR - 1
        if part_type != exp_type or part_guid != exp_guid or part_name != exp_name:
            raise IntegrityError(
                f"GPT partition {idx} identity mismatch: got type={part_type} guid={part_guid} name={part_name!r}"
            )
        if (first_lba, last_lba, attrs) != (exp_first, exp_last, 0):
            raise IntegrityError(
                f"GPT partition {idx} ({exp_name}) LBA mismatch: expected ({exp_first}, {exp_last}), got ({first_lba}, {last_lba})"
            )
        partitions.append({
            "index": idx,
            "name": part_name,
            "type_guid": str(part_type).upper(),
            "unique_guid": str(part_guid).upper(),
            "first_lba": first_lba,
            "last_lba": last_lba,
            "offset_bytes": first_lba * SECTOR,
            "size_bytes": (last_lba - first_lba + 1) * SECTOR,
        })

    if any(b != 0 for b in primary_entries[2 * 128:]):
        raise IntegrityError("Unexpected non-zero GPT partition entries beyond slot 1")

    p_info.pop("_ent_crc_int")
    b_info.pop("_ent_crc_int")
    return {
        "valid": True,
        "logical_bytes": logical,
        "logical_mib": logical // MIB,
        "sectors": sectors,
        "primary": p_info,
        "backup": b_info,
        "entries_match": True,
        "partitions": partitions,
    }


def _inspect_embedded_apfs_window(
    release_dir: Path,
    disk_path: Path,
    offset: int,
    size: int,
) -> dict[str, object]:
    """Strictly read-only inspect an APFS container at (offset, size) via ReadOnlyApfsImage (rb + ACCESS_READ)."""
    script_path = release_dir / "image/apfs-tools/scripts/apfs-add-volumes.py"
    with _isolated_official_import(release_dir):
        spec = importlib.util.spec_from_file_location("_arm64_port_embed_apfs", script_path)
        if spec is None or spec.loader is None:
            raise IntegrityError(f"Unable to load {script_path}")
        vol_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vol_mod)
        with ReadOnlyApfsImage(disk_path, offset, size) as image:
            container = vol_mod.Container(image)
            max_fs = struct.unpack_from("<I", container.sb, vol_mod.NX_MAX_FS)[0]
            xid = vol_mod.u64(container.sb, 16)
            block_count = vol_mod.u64(container.sb, 40)
            entries = []
            for index, _, _, apsb in container.volumes():
                role = struct.unpack_from("<H", apsb, vol_mod.APSB_ROLE)[0]
                entries.append({
                    "index": index,
                    "name": bytes(apsb[vol_mod.APSB_NAME:vol_mod.APSB_NAME + 256]).split(b"\0")[0].decode("utf-8"),
                    "role": role,
                    "uuid": str(uuid.UUID(bytes=bytes(apsb[vol_mod.APSB_UUID:vol_mod.APSB_UUID + 16]))).upper(),
                    "group": str(uuid.UUID(bytes=bytes(apsb[vol_mod.APSB_GROUP:vol_mod.APSB_GROUP + 16]))).upper(),
                    "features": vol_mod.u64(apsb, vol_mod.APSB_FEATURES),
                    "incompat": vol_mod.u64(apsb, vol_mod.APSB_INCOMPAT),
                    "fs_flags": vol_mod.u64(apsb, vol_mod.APSB_FS_FLAGS),
                    "omap_oid": vol_mod.u64(apsb, vol_mod.APSB_OMAP),
                    "root_tree_oid": vol_mod.u64(apsb, vol_mod.APSB_ROOT_TREE),
                    "extentref_tree_oid": vol_mod.u64(apsb, vol_mod.APSB_EXTENTREF),
                    "snap_meta_tree_oid": vol_mod.u64(apsb, vol_mod.APSB_SNAP_META),
                    "num_snapshots": vol_mod.u64(apsb, vol_mod.APSB_SNAPSHOTS),
                })
            return {
                "offset": offset,
                "size": size,
                "block_count": block_count,
                "xid": xid,
                "max_file_systems": max_fs,
                "volumes": entries,
            }


def validate_system_disk_containers(
    isc_info: dict[str, object],
    main_info: dict[str, object],
    project_info: dict[str, object] | None,
    *,
    expected_uuids: dict[str, str],
    expected_system_name: str | None = "SystemPlaceholder",
    source_system_vol: dict[str, object] | None = None,
) -> None:
    """Strictly verify iSC (4 slots), Main (System/Data/Preboot/VM + Data+System group), and optional Project."""
    # 1) iSC container: 4 slots, 3 required volumes
    if int(isc_info.get("max_file_systems", 0)) != ISC_SLOTS:
        raise IntegrityError(f"iSC max_file_systems mismatch: expected {ISC_SLOTS}, got {isc_info.get('max_file_systems')}")
    isc_vols = isc_info.get("volumes")
    if not isinstance(isc_vols, list) or len(isc_vols) != 3:
        raise IntegrityError(f"iSC container must hold exactly 3 volumes (xART/Hardware/iSCPreboot), got {isc_vols!r}")
    isc_by_name = {v["name"]: v for v in isc_vols}
    for vname, role_code in (("xART", "X"), ("Hardware", "H"), ("iSCPreboot", "B")):
        if vname not in isc_by_name:
            raise IntegrityError(f"iSC container missing required volume {vname!r}")
        v = isc_by_name[vname]
        if v["role"] != ROLES[role_code]:
            raise IntegrityError(f"iSC volume {vname!r} role mismatch: expected {ROLES[role_code]:#x}, got {v['role']:#x}")
        if str(v.get("uuid", "")).upper() != expected_uuids[vname]:
            raise IntegrityError(f"iSC volume {vname!r} UUID mismatch: expected {expected_uuids[vname]}, got {v.get('uuid')!r}")

    # 2) Main container: 4 volumes (vol 0 System[S], vol 1 Data[D], vol 2 Preboot[B], vol 3 VM[V])
    main_vols = main_info.get("volumes")
    if not isinstance(main_vols, list) or len(main_vols) != 4:
        raise IntegrityError(f"Main container must hold 4 volumes (System/Data/Preboot/VM), got {main_vols!r}")
    by_idx = {v["index"]: v for v in main_vols}

    if 0 not in by_idx or by_idx[0]["role"] != ROLES["S"]:
        raise IntegrityError(f"Main container slot 0 must have System role S (0x1), got {by_idx.get(0)!r}")
    if expected_system_name is not None and by_idx[0]["name"] != expected_system_name:
        raise IntegrityError(
            f"Main container slot 0 name mismatch: expected {expected_system_name!r}, got {by_idx[0]['name']!r}"
        )
    if source_system_vol is not None:
        # Prove original System volume & snapshots were preserved untouched (only group & features updated)
        for field in (
            "name",
            "uuid",
            "role",
            "incompat",
            "fs_flags",
            "omap_oid",
            "root_tree_oid",
            "extentref_tree_oid",
            "snap_meta_tree_oid",
            "num_snapshots",
        ):
            if by_idx[0].get(field) != source_system_vol.get(field):
                raise IntegrityError(
                    f"Source System volume field {field!r} was not preserved: "
                    f"source={source_system_vol.get(field)!r} vs assembled={by_idx[0].get(field)!r}"
                )

    for idx, (exp_name, exp_role) in {1: ("Data", ROLES["D"]), 2: ("Preboot", ROLES["B"]), 3: ("VM", ROLES["V"])}.items():
        if idx not in by_idx:
            raise IntegrityError(f"Main container missing slot {idx} ({exp_name})")
        v = by_idx[idx]
        if v["name"] != exp_name or v["role"] != exp_role:
            raise IntegrityError(
                f"Main container slot {idx} mismatch: expected name={exp_name!r} role={exp_role:#x}, "
                f"got name={v['name']!r} role={v['role']:#x}"
            )

    for idx, key in ((1, "Data"), (2, "Preboot"), (3, "VM")):
        if str(by_idx[idx].get("uuid", "")).upper() != expected_uuids[key]:
            raise IntegrityError(
                f"Main container {key} UUID mismatch: expected {expected_uuids[key]}, got {by_idx[idx].get('uuid')!r}"
            )

    # Strict Data + System volume group checks
    expected_group = expected_uuids["Data"]
    for idx, label in ((0, "System"), (1, "Data")):
        feats = int(by_idx[idx].get("features", 0))
        grp = str(by_idx[idx].get("group", "")).upper()
        if not (feats & APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE):
            raise IntegrityError(f"{label} (vol {idx}) missing APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE (0x10)")
        if grp != expected_group or grp == ZERO_UUID:
            raise IntegrityError(f"{label} (vol {idx}) group mismatch: expected {expected_group}, got {grp!r}")
    for idx, label in ((2, "Preboot"), (3, "VM")):
        grp = str(by_idx[idx].get("group", "")).upper()
        if grp != ZERO_UUID:
            raise IntegrityError(f"{label} (vol {idx}) must have ZERO_UUID group, got {grp!r}")

    # 3) Optional Project container: vol 0 Project
    if project_info is not None:
        proj_vols = project_info.get("volumes")
        if not isinstance(proj_vols, list) or len(proj_vols) != 1:
            raise IntegrityError(f"Project container must have exactly 1 volume, got {proj_vols!r}")
        if proj_vols[0]["index"] != 0 or proj_vols[0]["name"] != "Project":
            raise IntegrityError(f"Project container vol 0 mismatch: {proj_vols[0]!r}")
        if str(proj_vols[0].get("uuid", "")).upper() != expected_uuids["Project"]:
            raise IntegrityError(
                f"Project UUID mismatch: expected {expected_uuids['Project']}, got {proj_vols[0].get('uuid')!r}"
            )


def _make_direct_empty_volume_helper(vol_mod, mkapfs: Path, work_dir: Path):
    """Return a replacement for apfs-add-volumes.empty_volume that invokes mkapfs directly without unshare -r."""
    def direct_empty_volume(path: Path, name: str, sensitive: bool, volume_uuid: str):
        with open(path, "wb") as handle:
            handle.truncate(64 * MIB)
        argv: list[str | Path] = [mkapfs]
        if sensitive:
            argv.append("-s")
        argv += ["-L", name, "-u", volume_uuid, path]
        proc = run_sandboxed_command(argv, cwd=work_dir, timeout=300)
        if proc.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed creating empty volume {name!r}: "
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

    return direct_empty_volume


def _format_isc_container_direct(
    *,
    vol_mod,
    mkapfs: Path,
    apfsck: Path,
    work_dir: Path,
    isc_img: Path,
    official_uuids: dict[str, str],
) -> dict[str, object]:
    """Format official 1024 MiB 4-slot iSC container (xART, Hardware, iSCPreboot) without unshare -r."""
    with isc_img.open("wb") as handle:
        handle.truncate(ISC_BYTES)
    p_isc = run_sandboxed_command(
        [mkapfs, "-L", "xART", "-u", official_uuids["xART"], isc_img],
        cwd=work_dir,
        timeout=300,
    )
    if p_isc.returncode != 0:
        raise IntegrityError(
            f"mkapfs failed formatting iSC: {(p_isc.stderr or p_isc.stdout).decode('utf-8', errors='replace').strip()}"
        )
    img_isc = vol_mod.Image(isc_img)
    try:
        (_, _, block, apsb), = vol_mod.Container(img_isc).volumes()
        struct.pack_into("<H", apsb, vol_mod.APSB_ROLE, vol_mod.ROLES["X"])
        img_isc.put(block, apsb)
        txn_isc = vol_mod.Transaction(vol_mod.Blocks(img_isc))
        struct.pack_into("<I", txn_isc.sb, vol_mod.NX_MAX_FS, ISC_SLOTS)
        vol_mod.put_volumes(
            txn_isc,
            [
                ("Hardware", vol_mod.ROLES["H"], False, official_uuids["Hardware"]),
                ("iSCPreboot", vol_mod.ROLES["B"], False, official_uuids["iSCPreboot"]),
            ],
        )
        txn_isc.apply(img_isc)
    finally:
        img_isc.map.flush()
        img_isc.map.close()
        img_isc.handle.close()

    ck = run_sandboxed_command([apfsck, isc_img], cwd=work_dir, timeout=300)
    out = (ck.stdout + ck.stderr).decode("utf-8", errors="replace").strip()
    if ck.returncode != 0:
        raise IntegrityError(f"Host apfsck failed on iSC container (rc={ck.returncode}): {out}")
    return {"passed": True, "returncode": ck.returncode, "output": out}


def _format_synthetic_three_containers(
    *,
    release_dir: Path,
    mkapfs: Path,
    apfsck: Path,
    work_dir: Path,
    isc_img: Path,
    main_img: Path,
    project_img: Path,
    main_size_mib: int,
    project_size_mib: int,
    official_uuids: dict[str, str],
) -> tuple[dict[str, object], dict[str, object], dict[str, object], list[str]]:
    """Format iSC (1024 MiB, 4 slots), Main (SystemPlaceholder+Data+Preboot+VM), and Project (vol 0) without unshare -r."""
    script_path = release_dir / "image/apfs-tools/scripts/apfs-add-volumes.py"
    if not script_path.is_file():
        raise IntegrityError(f"Missing official apfs-add-volumes.py: {script_path}")

    with _isolated_official_import(release_dir) as helper_buf:
        spec = importlib.util.spec_from_file_location("_arm64_port_sd_apfs_add_volumes", script_path)
        if spec is None or spec.loader is None:
            raise IntegrityError(f"Unable to load {script_path}")
        vol_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vol_mod)
        vol_mod.MKAPFS = mkapfs
        vol_mod.empty_volume = _make_direct_empty_volume_helper(vol_mod, mkapfs, work_dir)

        _format_isc_container_direct(
            vol_mod=vol_mod,
            mkapfs=mkapfs,
            apfsck=apfsck,
            work_dir=work_dir,
            isc_img=isc_img,
            official_uuids=official_uuids,
        )

        # 2) Main container: vol 0 SystemPlaceholder(S), vol 1 Data(D, grouped with 0), vol 2 Preboot(B), vol 3 VM(V)
        with main_img.open("wb") as handle:
            handle.truncate(main_size_mib * MIB)
        p_main = run_sandboxed_command(
            [mkapfs, "-L", "SystemPlaceholder", "-u", SYNTHETIC_SYSTEM_PLACEHOLDER_UUID, main_img],
            cwd=work_dir,
            timeout=300,
        )
        if p_main.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting Main: {(p_main.stderr or p_main.stdout).decode('utf-8', errors='replace').strip()}"
            )
        img_main = vol_mod.Image(main_img)
        try:
            (_, _, block, apsb), = vol_mod.Container(img_main).volumes()
            struct.pack_into("<H", apsb, vol_mod.APSB_ROLE, vol_mod.ROLES["S"])
            img_main.put(block, apsb)
            txn_main = vol_mod.Transaction(vol_mod.Blocks(img_main))
            struct.pack_into("<I", txn_main.sb, vol_mod.NX_MAX_FS, MAIN_SYSTEM_DISK_SLOTS)
            vol_mod.put_volumes(
                txn_main,
                [
                    ("Data", vol_mod.ROLES["D"], False, official_uuids["Data"]),
                    ("Preboot", vol_mod.ROLES["B"], False, official_uuids["Preboot"]),
                    ("VM", vol_mod.ROLES["V"], False, official_uuids["VM"]),
                ],
                group=uuid.UUID(official_uuids["Data"]),
                group_with=0,
            )
            txn_main.apply(img_main)
        finally:
            img_main.map.flush()
            img_main.map.close()
            img_main.handle.close()

        # 3) Independent Project container: vol 0 Project
        with project_img.open("wb") as handle:
            handle.truncate(project_size_mib * MIB)
        p_proj = run_sandboxed_command(
            [mkapfs, "-L", "Project", "-u", official_uuids["Project"], project_img],
            cwd=work_dir,
            timeout=300,
        )
        if p_proj.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting Project: {(p_proj.stderr or p_proj.stdout).decode('utf-8', errors='replace').strip()}"
            )

    helper_msgs = [line.strip() for line in helper_buf.getvalue().splitlines() if line.strip()]
    isc_info = inspect_apfs_container(isc_img)
    main_info = inspect_apfs_container(main_img)
    proj_info = inspect_apfs_container(project_img)
    validate_system_disk_containers(isc_info, main_info, proj_info, expected_uuids=official_uuids)

    for label, path in (("main", main_img), ("project", project_img)):
        ck = run_sandboxed_command([apfsck, path], cwd=work_dir, timeout=300)
        if ck.returncode != 0:
            out = (ck.stdout + ck.stderr).decode("utf-8", errors="replace").strip()
            raise IntegrityError(f"Initial apfsck failed on synthetic {label} container: {out}")

    return isc_info, main_info, proj_info, helper_msgs


def _read_store_sparse_partition_blocks(sparse_path: Path, start_block: int, count: int) -> bytes:
    """Read raw partition blocks [start_block, start_block + count) directly from an Android sparse store image."""
    with sparse_path.open("rb") as fh:
        hdr = fh.read(28)
        if len(hdr) != 28:
            raise IntegrityError(f"Truncated Android sparse header in {sparse_path}")
        magic, maj, minv, fhs, chs, blk_sz, total_blks, total_chunks, _ = struct.unpack("<IHHHHIIII", hdr)
        if (magic, maj, minv, fhs, chs, blk_sz) != (SPARSE_MAGIC, 1, 0, 28, 12, PAGE):
            raise IntegrityError(f"Invalid Android sparse header in {sparse_path}")
        if start_block < 0 or count < 0 or start_block + count > total_blks:
            raise IntegrityError(f"Requested block range [{start_block}, {start_block + count}) out of bounds ({total_blks})")

        out = bytearray(count * PAGE)
        cursor = 0
        offset = 28
        end_block = start_block + count
        for _ in range(total_chunks):
            fh.seek(offset)
            chdr = fh.read(12)
            if len(chdr) != 12:
                raise IntegrityError(f"Truncated sparse chunk header in {sparse_path}")
            kind, _, blks, sz = struct.unpack("<HHII", chdr)
            chunk_end = cursor + blks
            if kind == SPARSE_RAW:
                if sz != 12 + blks * PAGE:
                    raise IntegrityError(f"Invalid RAW chunk size in {sparse_path}: {sz} vs {12 + blks * PAGE}")
                ov_start = max(start_block, cursor)
                ov_end = min(end_block, chunk_end)
                if ov_start < ov_end:
                    n = ov_end - ov_start
                    fh.seek(offset + 12 + (ov_start - cursor) * PAGE)
                    raw_data = fh.read(n * PAGE)
                    if len(raw_data) != n * PAGE:
                        raise IntegrityError(f"Short read in RAW sparse chunk of {sparse_path}")
                    dst_off = (ov_start - start_block) * PAGE
                    out[dst_off:dst_off + n * PAGE] = raw_data
            elif kind != 0xCAC3:  # DONT_CARE
                raise IntegrityError(f"Unexpected sparse chunk type {kind:#x} in {sparse_path}")
            offset += sz
            cursor = chunk_end
        if cursor != total_blks:
            raise IntegrityError(f"Sparse chunk total blocks mismatch in {sparse_path}: {cursor} vs {total_blks}")
    return bytes(out)


def _encapsulate_and_verify_persist_overlay_store(
    *,
    release_dir: Path,
    disk_path: Path,
    partition_bytes: int,
    store_sparse_path: Path,
    header_sparse_path: Path,
    seed_path: Path,
    main_offset: int,
) -> dict[str, object]:
    """Run official system_disk.store_image/store_header_image/empty_seed and readback-verify via real StoreImage.pages()."""
    sd_script = release_dir / "image/system_disk.py"
    if not sd_script.is_file():
        raise IntegrityError(f"Missing official image/system_disk.py: {sd_script}")

    with _isolated_official_import(release_dir):
        spec = importlib.util.spec_from_file_location("_arm64_port_official_system_disk", sd_script)
        if spec is None or spec.loader is None:
            raise IntegrityError(f"Unable to load {sd_script}")
        sd_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sd_mod)

        logical = disk_path.stat().st_size
        pages, present, header_bitmap_sha256 = sd_mod.store_image(disk_path, store_sparse_path, partition_bytes)
        sd_mod.store_header_image(header_sparse_path, partition_bytes, pages, present)
        sd_mod.empty_seed(seed_path, logical)

        return _verify_persist_overlay_store_artifacts(
            sd_mod=sd_mod,
            logical=logical,
            partition_bytes=partition_bytes,
            pages=pages,
            present=present,
            expected_header_bitmap_sha256=header_bitmap_sha256,
            store_sparse_path=store_sparse_path,
            header_sparse_path=header_sparse_path,
            seed_path=seed_path,
            main_offset=main_offset,
        )


def _verify_persist_overlay_store_artifacts(
    *,
    sd_mod,
    logical: int,
    partition_bytes: int,
    pages: int,
    present: int,
    expected_header_bitmap_sha256: str,
    store_sparse_path: Path,
    header_sparse_path: Path,
    seed_path: Path,
    main_offset: int,
) -> dict[str, object]:
    """Readback-verify DBRDISK1 seed, SHNGDATA/SHNGEXT1 sparse header, raw sparse bitmap digest, and StoreImage.pages()."""
    seed_raw = seed_path.read_bytes()
    s_magic, s_ver, s_page, s_logical, s_count = struct.unpack("<8sIIQQ", seed_raw)
    if (s_magic, s_ver, s_page, s_logical, s_count) != (b"DBRDISK1", 1, PAGE, logical, 0):
        raise IntegrityError(f"Invalid DBRDISK1 seed readback: {(s_magic, s_ver, s_page, s_logical, s_count)!r}")

    hdr_blob = header_sparse_path.read_bytes()
    magic, maj, minv, fhs, chs, blk_sz, total_blks, total_chunks, _ = struct.unpack_from("<IHHHHIIII", hdr_blob, 0)
    if (magic, maj, minv, fhs, chs, blk_sz, total_chunks) != (SPARSE_MAGIC, 1, 0, 28, 12, PAGE, 2):
        raise IntegrityError("Invalid store header Android sparse header")
    if total_blks != partition_bytes // PAGE:
        raise IntegrityError(f"Store header sparse block count mismatch: {total_blks} vs {partition_bytes // PAGE}")
    c_type, _, c_blks, c_sz = struct.unpack_from("<HHII", hdr_blob, 28)
    if (c_type, c_blks, c_sz) != (SPARSE_RAW, 1, 12 + PAGE):
        raise IntegrityError("Store header sparse chunk 0 invalid")
    shng_block = hdr_blob[40:40 + PAGE]
    sh_magic, sh_ver, sh_sz, sh_pages = struct.unpack_from("<8sIIQ", shng_block, 0)
    ext_magic = shng_block[64:72]
    ext_flags, _, ext_present = struct.unpack_from("<IIQ", shng_block, 72)
    crc_main = struct.unpack_from("<I", shng_block, 60)[0]
    crc_ext = struct.unpack_from("<I", shng_block, 124)[0]
    if (sh_magic, sh_ver, sh_sz, sh_pages) != (b"SHNGDATA", 1, 64, pages):
        raise IntegrityError("SHNGDATA header readback mismatch")
    if ext_magic != b"SHNGEXT1" or ext_flags != (SHNG_SELF_CONTAINED | SHNG_SYSTEM) or ext_present != present:
        raise IntegrityError("SHNGEXT1 extension header readback mismatch")
    if crc_main != (zlib.crc32(shng_block[:60]) & 0xFFFFFFFF):
        raise IntegrityError("SHNGDATA main CRC32 mismatch")
    if crc_ext != (zlib.crc32(shng_block[:60] + shng_block[64:124]) & 0xFFFFFFFF):
        raise IntegrityError("SHNGEXT1 extended CRC32 mismatch")

    # Read block 0 (must be zeroed in store.sparse) and real bitmap blocks [1 .. 1 + bitmap_blocks) from RAW metadata chunk
    bm_blocks = int(sd_mod.bitmap_blocks(pages))
    meta_blocks = _read_store_sparse_partition_blocks(store_sparse_path, 0, 1 + bm_blocks)
    if meta_blocks[:PAGE] != bytes(PAGE):
        raise IntegrityError("store.sparse block 0 must be zeroed prior to store_header_image commit")
    actual_bitmap = meta_blocks[PAGE:]
    recomputed_hdr_bitmap_sha = hashlib.sha256(shng_block + actual_bitmap).hexdigest()
    if recomputed_hdr_bitmap_sha != expected_header_bitmap_sha256:
        raise IntegrityError(
            f"StoreImage header+bitmap SHA-256 readback mismatch: "
            f"expected {expected_header_bitmap_sha256}, actual {recomputed_hdr_bitmap_sha}"
        )

    # Verify disk contents via official StoreImage.pages(page, count)
    with sd_mod.StoreImage(store_sparse_path, pages) as si:
        page0 = si.pages(0, 1)
        if page0[510:512] != b"\x55\xaa" or page0[SECTOR:SECTOR + 8] != b"EFI PART":
            raise IntegrityError("StoreImage.pages(0, 1) readback failed GPT signature verification")
        main_first_page = main_offset // PAGE
        main_block0 = si.pages(main_first_page, 1)
        if main_block0[32:36] != b"NXSB":
            raise IntegrityError(
                f"StoreImage.pages({main_first_page}, 1) readback missing NXSB magic: {main_block0[32:36]!r}"
            )

    return {
        "valid": True,
        "partition_bytes": partition_bytes,
        "logical_pages": pages,
        "present_pages": present,
        "bitmap_blocks": bm_blocks,
        "header_bitmap_sha256": recomputed_hdr_bitmap_sha,
        "store_sparse_size": store_sparse_path.stat().st_size,
        "store_sparse_sha256": sha256_file(store_sparse_path),
        "header_sparse_size": header_sparse_path.stat().st_size,
        "header_sparse_sha256": sha256_file(header_sparse_path),
        "seed_size": seed_path.stat().st_size,
        "seed_sha256": sha256_file(seed_path),
        "readback_checks": {
            "seed_dbrdisk1_ok": True,
            "shngdata_crc32_ok": True,
            "shngext1_crc32_ok": True,
            "store_sparse_block0_zero_ok": True,
            "store_image_page0_gpt_ok": True,
            "store_image_main_nxsb_ok": True,
            "header_bitmap_digest_match": True,
        },
    }


def _execute_system_disk_qemu(
    argv: list[str],
    *,
    cwd: Path,
    timeout: int,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Thin wrapper delegating to Stage 2 sandboxed QEMU executor (replaceable only in unit tests)."""
    return _execute_multivolume_qemu(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)


def _run_release_os_apfs_layout_assembly(
    *,
    config: SystemDiskConfig,
    backend: UnprivilegedUserlandApfsBackend,
    vt,
    official_uuids: dict[str, str],
    disk_dest: Path,
    report_dest: Path,
) -> dict[str, object]:
    """Real 120740 MiB (or exact MiB) system disk layout assembly & readback from a verified unpacked OS APFS container."""
    assert config.os_apfs_image is not None
    _reject_release_input_unsafe_path(config.os_apfs_image, role="os_apfs_image")
    os_src = config.os_apfs_image.resolve()

    if not os_src.is_file():
        return {
            "ok": False,
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "release-26c62-layout",
            "status": "blocked_missing_os_apfs_image",
            "synthetic_trial": False,
            "installable": False,
            "published": False,
            "gaps": [{"id": "os_apfs_image", "expected_path": str(os_src), "reason": "missing_os_apfs_image"}],
        }

    # Strictly require expected SHA-256 (never skip integrity verification!)
    expected_sha = (config.os_apfs_sha256 or "").strip().lower()
    if len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha):
        return {
            "ok": False,
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "release-26c62-layout",
            "status": "blocked_missing_os_apfs_sha256",
            "synthetic_trial": False,
            "installable": False,
            "published": False,
            "gaps": [
                {
                    "id": "os_apfs_sha256",
                    "reason": "missing_or_invalid_os_apfs_sha256: explicit 64-hex SHA-256 is mandatory (no verification bypass)",
                }
            ],
        }

    # Reject synthetic marker adjacent to os_apfs_image unless explicitly absent
    for marker_name in ("synthetic-marker.json", "system-disk-report.json"):
        mf = os_src.parent / marker_name
        if mf.is_file():
            try:
                md = json.loads(mf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                md = {}
            if isinstance(md, dict) and md.get("synthetic_trial") is True:
                raise IntegrityError(
                    f"Refusing synthetic-marked source directory in --mode release-26c62: {mf}"
                )

    # Validate exact MiB official geometry (default 120740 MiB — NEVER truncated to GiB)
    logical_bytes, isc_window, main_window = official_release_disk_geometry(backend.release_dir, config.disk_size_mib)

    # Verify source OS APFS image stat, SHA-256, and read-only APFS System volume (vol 0, role S)
    src_stat_before = os.stat(os_src)
    if not stat.S_ISREG(src_stat_before.st_mode):
        raise SecurityBoundaryError(f"os_apfs_image must be a regular file, not device/FIFO: {os_src}")
    if src_stat_before.st_size <= 0 or src_stat_before.st_size > main_window[1]:
        raise IntegrityError(
            f"os_apfs_image size ({src_stat_before.st_size} bytes) must be > 0 and <= main partition ({main_window[1]} bytes)"
        )
    actual_sha_before = sha256_file(os_src)
    if actual_sha_before != expected_sha:
        raise IntegrityError(
            f"os_apfs_image SHA-256 mismatch: expected {expected_sha}, actual {actual_sha_before}"
        )

    # Inspect source container strictly read-only
    src_info = _inspect_embedded_apfs_window(backend.release_dir, os_src, 0, src_stat_before.st_size)
    src_vols = src_info.get("volumes", [])
    if not isinstance(src_vols, list) or len(src_vols) != 1 or src_vols[0]["index"] != 0:
        raise IntegrityError(
            f"Source OS APFS container must contain exactly 1 volume at slot 0 (System), got {src_vols!r}"
        )
    src_sys_vol = src_vols[0]
    if src_sys_vol["role"] != ROLES["S"]:
        raise IntegrityError(
            f"Source OS APFS container slot 0 must have System role S (0x1), got role={src_sys_vol['role']:#x}"
        )

    # Check output paths (fresh, disjoint, non-nested, never colliding with os_src!)
    layout_outputs = [disk_dest, report_dest]
    for p in layout_outputs:
        resolve_within_sandbox(backend.work_dir, p, readonly_roots=(backend.release_dir,))
        if p.resolve() == os_src:
            raise SecurityBoundaryError(f"Output path must not equal read-only source os_apfs_image: {p}")
    validate_disjoint_fresh_outputs(layout_outputs)

    layout_summary = {
        "disk_size_mib": config.disk_size_mib,
        "logical_bytes": logical_bytes,
        "isc_window": {"offset": isc_window[0], "size": isc_window[1], "size_mib": isc_window[1] // MIB},
        "main_window": {"offset": main_window[0], "size": main_window[1], "size_mib": main_window[1] // MIB},
        "official_uuids": official_uuids,
        "source_system_volume": src_sys_vol,
        "source_read_only_enforced": True,
        "target_sparse_regular_file": True,
        "system_volume_and_snapshots_preserved": True,
    }

    if config.preview_only:
        return {
            "ok": True,
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "release-26c62-layout",
            "preview_only": True,
            "synthetic_trial": False,
            "installable": False,
            "layout_assembly_verified": False,
            "published": False,
            "os_apfs_image": str(os_src),
            "os_apfs_sha256": actual_sha_before,
            "os_apfs_size_bytes": src_stat_before.st_size,
            "planned_outputs": [str(p) for p in layout_outputs],
            "disk_layout": layout_summary,
            "uncompleted_stages": list(UNCOMPLETED_RELEASE_LAYOUT_STAGES),
            "note": (
                "Preview-only verified unpacked OS APFS container SHA-256, System volume (role S), and exact "
                f"{config.disk_size_mib} MiB official geometry without writing files."
            ),
        }

    # --- Execute real layout assembly in private staging dir inside work_dir ---
    mkapfs = vt.tool_paths["mkapfs"]
    apfsck = vt.tool_paths["apfsck"]

    with tempfile.TemporaryDirectory(prefix=".stage3-rel-layout-", dir=backend.work_dir) as tmp_str:
        stage = Path(tmp_str)
        tmp_isc = stage / "isc.img"
        tmp_disk = stage / "system-disk.img"

        with _isolated_official_import(backend.release_dir) as helper_buf:
            sd_spec = importlib.util.spec_from_file_location(
                "_arm64_port_sd_release", backend.release_dir / "image/system_disk.py"
            )
            if sd_spec is None or sd_spec.loader is None:
                raise IntegrityError("Unable to load official image/system_disk.py")
            sd_mod = importlib.util.module_from_spec(sd_spec)
            sd_spec.loader.exec_module(sd_mod)

            vol_mod = sd_mod.volume_tools(mkapfs)
            vol_mod.empty_volume = _make_direct_empty_volume_helper(vol_mod, mkapfs, stage)

            # 1) Create brand-new sparse regular target disk of exact logical_bytes (e.g. 120740 MiB)
            with open(tmp_disk, "xb") as fh:
                fh.truncate(logical_bytes)

            # 2) Write exact official Primary + Backup GPT from system_disk.gpt(logical)
            with open(tmp_disk, "r+b") as fh:
                for offset, chunk in sd_mod.gpt(logical_bytes):
                    fh.seek(offset)
                    fh.write(chunk)

            # 3) Format 1024 MiB 4-slot iSC container (no unshare -r), run apfsck, sparse-copy into iSC window
            isc_apfsck = _format_isc_container_direct(
                vol_mod=vol_mod,
                mkapfs=mkapfs,
                apfsck=apfsck,
                work_dir=stage,
                isc_img=tmp_isc,
                official_uuids=official_uuids,
            )
            sd_mod.copy_into(tmp_isc, tmp_disk, isc_window[0])

            # 4) Sparse-copy READ-ONLY source OS APFS container into main_window[0] (source NEVER modified!)
            sd_mod.copy_into(os_src, tmp_disk, main_window[0])

            # 5) Grow Main container in place to main_window[1] & add Data/Preboot/VM grouped with System (vol 0)
            main_img_handle = vol_mod.Image(tmp_disk, main_window[0], main_window[1])
            try:
                vol_mod.add_volumes(
                    main_img_handle,
                    [
                        ("Data", vol_mod.ROLES["D"], False, official_uuids["Data"]),
                        ("Preboot", vol_mod.ROLES["B"], False, official_uuids["Preboot"]),
                        ("VM", vol_mod.ROLES["V"], False, official_uuids["VM"]),
                    ],
                    grow_to=main_window[1],
                    group_with=0,
                )
            finally:
                main_img_handle.map.flush()
                main_img_handle.map.close()
                main_img_handle.handle.close()

        helper_msgs = [line.strip() for line in helper_buf.getvalue().splitlines() if line.strip()]

        # 6) Strict readback verification:
        #    (a) Primary + Backup GPT CRC32 + exact 120740 MiB partition LBA bounds
        gpt_report = verify_gpt_disk(tmp_disk, expected_isc=isc_window, expected_main=main_window)
        #    (b) Embedded iSC & Main APFS containers + exact System volume & snapshot preservation
        emb_isc = _inspect_embedded_apfs_window(backend.release_dir, tmp_disk, isc_window[0], isc_window[1])
        emb_main = _inspect_embedded_apfs_window(backend.release_dir, tmp_disk, main_window[0], main_window[1])
        validate_system_disk_containers(
            emb_isc,
            emb_main,
            None,
            expected_uuids=official_uuids,
            expected_system_name=str(src_sys_vol["name"]),
            source_system_vol=src_sys_vol,
        )
        expected_main_blocks = main_window[1] // PAGE
        if int(emb_main["block_count"]) != expected_main_blocks:
            raise IntegrityError(
                f"Main container failed to grow to exact partition size: "
                f"expected {expected_main_blocks} blocks, got {emb_main['block_count']}"
            )

        #    (c) Verify source OS APFS image remained strictly unmodified
        src_stat_after = os.stat(os_src)
        if (src_stat_after.st_size, src_stat_after.st_mtime_ns, src_stat_after.st_ino) != (
            src_stat_before.st_size,
            src_stat_before.st_mtime_ns,
            src_stat_before.st_ino,
        ):
            raise IntegrityError("Source os_apfs_image stat changed during read-only assembly; refusing publish")
        source_sha_reverified = False
        if config.verify_source_sha256_after or src_stat_before.st_size <= 512 * MIB:
            actual_sha_after = sha256_file(os_src)
            if actual_sha_after != actual_sha_before:
                raise IntegrityError("Source os_apfs_image SHA-256 changed during assembly; refusing publish")
            source_sha_reverified = True

        disk_stat = os.stat(tmp_disk)
        report: dict[str, object] = {
            "ok": True,
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "release-26c62-layout",
            "preview_only": False,
            "synthetic_trial": False,
            "installable": False,
            "layout_assembly_verified": True,
            "published": True,
            "outputs": {
                "system_disk_image": str(disk_dest),
                "report_json": str(report_dest),
            },
            "source_os_apfs": {
                "path": str(os_src),
                "size_bytes": src_stat_before.st_size,
                "sha256": actual_sha_before,
                "read_only_stat_invariant": True,
                "read_only_sha256_reverified": source_sha_reverified,
                "preserved_system_volume": emb_main["volumes"][0],
            },
            "disk_stats": {
                "logical_bytes": disk_stat.st_size,
                "disk_size_mib": config.disk_size_mib,
                "allocated_512b_blocks": getattr(disk_stat, "st_blocks", 0),
                "is_sparse": getattr(disk_stat, "st_blocks", 0) * 512 < disk_stat.st_size,
            },
            "gpt_verification": gpt_report,
            "embedded_containers": {
                "isc": emb_isc,
                "main": emb_main,
            },
            "host_apfsck": {"isc": isc_apfsck},
            "helper_messages": helper_msgs,
            "uncompleted_stages": list(UNCOMPLETED_RELEASE_LAYOUT_STAGES),
            "note": (
                f"Real {config.disk_size_mib} MiB GPT + iSC + Main 4-volume layout assembled and readback-verified "
                "with source System volume & snapshots preserved intact. Marked installable=false until Cryptex, "
                "Preboot, Data, Project, trustcaches, and PersistOverlay store packaging are populated."
            ),
        }

        tmp_report = stage / "staged-release-layout-report.json"
        atomic_write_json(tmp_report, report, mode=0o644, readonly_roots=(backend.release_dir,))

        _publish_files_transactionally([
            (tmp_disk, disk_dest, 0o600),
            (tmp_report, report_dest, 0o644),
        ])
        return report


def run_system_disk_pipeline(config: SystemDiskConfig) -> dict[str, object]:
    """Run Stage 3 Goal A System Disk Assembly & Read-Only Verification pipeline."""
    if config.mode not in ("synthetic", "release-26c62"):
        raise ValueError(f"Unsupported mode {config.mode!r}; expected 'synthetic' or 'release-26c62'")
    if config.accel not in ("tcg", "kvm"):
        raise ValueError(f"Unsupported accel {config.accel!r}; expected 'tcg' or 'kvm'")
    if config.memory_mib < 256 or config.memory_mib > 8192:
        raise ValueError("memory_mib must be between 256 and 8192")
    if config.smp < 1 or config.smp > 16:
        raise ValueError("smp must be between 1 and 16")
    if config.timeout_sec < 10 or config.timeout_sec > 7200:
        raise ValueError("timeout_sec must be between 10 and 7200")
    if config.project_size_mib < 64 or config.project_size_mib > 2048:
        raise ValueError("project_size_mib must be between 64 and 2048")

    # 1) Load official release UUIDs (Data, Preboot from board.toml, VM, xART, Hardware, iSCPreboot, Project)
    official_uuids = load_all_official_disk_uuids(config.release_dir)

    # 2) Verify Stage 1 toolchain & sandbox boundaries
    backend = UnprivilegedUserlandApfsBackend(config.release_dir, config.toolchain_dir, config.work_dir)
    vt = backend.verify_toolchain()

    reject_sensitive_or_device_path(Path(config.disk_output_rel), role="disk_output")
    reject_sensitive_or_device_path(Path(config.project_output_rel), role="project_output")

    disk_dest = resolve_within_sandbox(backend.work_dir, config.disk_output_rel, readonly_roots=(backend.release_dir,))
    proj_dest = resolve_within_sandbox(backend.work_dir, config.project_output_rel, readonly_roots=(backend.release_dir,))
    store_sparse_dest = disk_dest.with_name(f"{disk_dest.name}.store.sparse")
    header_sparse_dest = disk_dest.with_name(f"{disk_dest.name}.store-header.sparse")
    seed_dest = disk_dest.with_name(f"{disk_dest.name}.seed.bin")
    write_log_dest = disk_dest.with_name(f"{disk_dest.name}.write-guest.log")
    ro_log_dest = disk_dest.with_name(f"{disk_dest.name}.ro-guest.log")
    report_dest = disk_dest.with_name(f"{disk_dest.name}.system-disk-report.json")

    # 3) Branch explicitly on --mode release-26c62 vs --mode synthetic
    if config.mode == "release-26c62":
        if config.os_apfs_image is not None:
            return _run_release_os_apfs_layout_assembly(
                config=config,
                backend=backend,
                vt=vt,
                official_uuids=official_uuids,
                disk_dest=disk_dest,
                report_dest=report_dest,
            )

        # Without --os-apfs-image: strictly audit all 7 pinned 26C62 files from pins/apple.lock.toml
        logical_bytes, isc_window, main_window = official_release_disk_geometry(backend.release_dir, config.disk_size_mib)
        audit = audit_release_26c62_inputs(config.release_dir, config.release_inputs_dir)
        gap_report: dict[str, object] = {
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "release-26c62",
            "synthetic_trial": False,
            "official_26c62_artifact": False,
            "installable": False,
            "preview_only": config.preview_only,
            "published": False,
            "ready": audit["ready"],
            "expected_build": EXPECTED_RELEASE_BUILD,
            "disk_size_mib": config.disk_size_mib,
            "logical_bytes": logical_bytes,
            "isc_window": {"offset": isc_window[0], "size": isc_window[1]},
            "main_window": {"offset": main_window[0], "size": main_window[1]},
            "official_uuids": official_uuids,
            "release_inputs_audit": audit,
            "planned_outputs": [str(disk_dest), str(report_dest)],
        }
        if not audit["ready"]:
            gap_report["ok"] = False
            gap_report["status"] = "blocked_missing_or_mismatched_26c62_inputs"
            gap_report["note"] = (
                "Fail-closed: required pinned 26C62 Apple inputs are missing or failed SHA-256 verification. "
                "Refusing to fall back to synthetic data; zero files were written. "
                "To assemble the real 120740 MiB layout from an already-unpacked verified OS APFS container, "
                "pass --os-apfs-image <path> --os-apfs-sha256 <hex>."
            )
            return gap_report

        if config.preview_only:
            gap_report["ok"] = True
            gap_report["status"] = "preview_ready_26c62_inputs_verified"
            gap_report["note"] = (
                "All 7 pinned 26C62 inputs verified against pins/apple.lock.toml. "
                "Pass --os-apfs-image <unpacked_os.apfs> --os-apfs-sha256 <hex> to assemble the real "
                f"{config.disk_size_mib} MiB layout."
            )
            return gap_report

        gap_report["ok"] = False
        gap_report["status"] = "blocked_unpacked_os_apfs_image_required"
        gap_report["gaps"] = [
            {
                "id": "os_apfs_image",
                "reason": (
                    "All 7 pinned 26C62 Apple DMG/trustcache/KC files passed SHA-256 verification; "
                    "pass the locally verified unpacked raw OS APFS container via --os-apfs-image <path> "
                    "--os-apfs-sha256 <hex> to assemble the exact 120740 MiB GPT + iSC + 4-volume layout."
                ),
            }
        ]
        return gap_report

    # --- Synthetic mode (`--mode synthetic`) ---
    all_outputs = [
        disk_dest,
        proj_dest,
        store_sparse_dest,
        header_sparse_dest,
        seed_dest,
        write_log_dest,
        ro_log_dest,
        report_dest,
    ]
    for p in all_outputs:
        resolve_within_sandbox(backend.work_dir, p, readonly_roots=(backend.release_dir,))
    validate_disjoint_fresh_outputs(all_outputs)

    # 4) Verify guest bundle (manifest OR direct offline paths) via Stage 2 exact resolver
    for req_tool in ("mkapfs", "apfsck", "apfs.ko"):
        if req_tool not in vt.tool_paths:
            raise ToolUnavailableError(f"Stage 1 toolchain {vt.toolchain_dir} missing required artifact {req_tool!r}")

    bundle, configured_qemu_bin, qemu_lib_dirs = _resolve_mv_guest_bundle(
        config, vt.toolchain_dir, vt.manifest, backend.pins
    )

    if configured_qemu_bin is not None:
        qemu_resolved: str | None = str(configured_qemu_bin)
    else:
        qemu_resolved = shutil.which("qemu-system-aarch64")
        if qemu_resolved and config.qemu_sha256 is not None:
            _verify_qemu_binary(qemu_resolved, expected_sha256=config.qemu_sha256)

    if not config.preview_only and not qemu_resolved:
        raise ToolUnavailableError(
            "qemu-system-aarch64 not found (pass --qemu-bin <path> or install qemu-system-arm on Ubuntu ARM64)"
        )
    qemu_cmd_bin = qemu_resolved or "qemu-system-aarch64"
    qemu_extra_env = {"LD_LIBRARY_PATH": ":".join(str(d) for d in qemu_lib_dirs)} if qemu_lib_dirs else None

    logical_bytes, isc_window, main_window, partition_bytes = synthetic_disk_geometry(config.main_size_mib)
    active_specs = default_multivolume_specs()

    disk_layout_summary = {
        "synthetic_trial": True,
        "official_26c62_artifact": False,
        "installable": False,
        "logical_bytes": logical_bytes,
        "partition_bytes": partition_bytes,
        "gpt": {
            "sector_bytes": SECTOR,
            "isc_partition": {"name": "iBootSystemContainer", "offset": isc_window[0], "size": isc_window[1]},
            "main_partition": {"name": "Container", "offset": main_window[0], "size": main_window[1]},
        },
        "official_uuids": official_uuids,
        "isc_container": {
            "max_file_systems": ISC_SLOTS,
            "volumes": ["xART (X)", "Hardware (H)", "iSCPreboot (B)"],
        },
        "main_container": {
            "max_file_systems": MAIN_SYSTEM_DISK_SLOTS,
            "volumes": [
                {"index": 0, "name": "SystemPlaceholder", "role": "S", "group": official_uuids["Data"]},
                {"index": 1, "name": "Data", "role": "D", "uuid": official_uuids["Data"], "group": official_uuids["Data"]},
                {"index": 2, "name": "Preboot", "role": "B", "uuid": official_uuids["Preboot"], "group": ZERO_UUID},
                {"index": 3, "name": "VM", "role": "V", "uuid": official_uuids["VM"], "group": ZERO_UUID},
            ],
        },
        "project_container": {
            "volumes": [{"index": 0, "name": "Project", "role": "0x0", "uuid": official_uuids["Project"]}],
        },
        "gap_vs_official_26c62_release": [
            "Synthetic disk uses compact geometry (1.5 GiB default) rather than official 120740 MiB layout.",
            "vol 0 is SystemPlaceholder rather than sealed Apple 26C62 IPSW System volume snapshot.",
            "Preboot holds synthetic tree rather than 26C62 Cryptex1 OS/App dyld shared cache & trustcaches.",
        ],
    }

    with tempfile.TemporaryDirectory(prefix=".stage3-sd-", dir=backend.work_dir) as tmp_str:
        stage = Path(tmp_str)
        tmp_initrd_write = stage / "initramfs-sd-write.cpio.gz"
        tmp_initrd_ro = stage / "initramfs-sd-ro.cpio.gz"
        tmp_isc = stage / "isc.img"
        tmp_main = stage / "main.img"
        tmp_proj = stage / "project.img"
        tmp_disk = stage / "system-disk.img"
        tmp_store_sparse = stage / "system-disk.store.sparse"
        tmp_header_sparse = stage / "system-disk.store-header.sparse"
        tmp_seed = stage / "system-disk.seed.bin"

        write_initrd_info = build_multivolume_initramfs(
            bundle, active_specs, tmp_initrd_write, role="write", readonly_roots=(backend.release_dir,)
        )
        ro_initrd_info = build_multivolume_initramfs(
            bundle, active_specs, tmp_initrd_ro, role="ro", readonly_roots=(backend.release_dir,)
        )
        write_argv = build_multivolume_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_write,
            main_disk_path=tmp_main,
            project_disk_path=tmp_proj,
            readonly=False,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )
        ro_argv = build_multivolume_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_ro,
            main_disk_path=tmp_main,
            project_disk_path=tmp_proj,
            readonly=True,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )

        isolation_audit = {
            "two_guest_isolation": True,
            "accel": config.accel,
            "machine": f"virt,accel={config.accel}",
            "write_guest_block_readonly": False,
            "ro_guest_block_readonly_on": True,
            "ro_sha256_invariance_enforced": True,
            "gpt_primary_backup_crc32_enforced": True,
            "persist_overlay_store_readback_enforced": True,
            "network_disabled": True,
            "shared_fs_disabled": True,
            "host_module_load": False,
            "host_mount": False,
            "distro_apfs_rejected": True,
            "transactional_8_path_publish_rollback": True,
            "isolated_ld_library_path": qemu_extra_env["LD_LIBRARY_PATH"] if qemu_extra_env else None,
        }

        if config.preview_only:
            return {
                "ok": True,
                "schema": 1,
                "stage": "stage3-arm64-system-disk",
                "mode": "synthetic",
                "preview_only": True,
                "synthetic_trial": True,
                "official_26c62_artifact": False,
                "installable": False,
                "qemu_executed": False,
                "published": False,
                "qemu_binary_found": bool(qemu_resolved),
                "qemu_env": qemu_extra_env or {},
                "planned_outputs": [str(p) for p in all_outputs],
                "disk_layout": disk_layout_summary,
                "write_guest": {
                    "block_readonly": False,
                    "initramfs_sha256": write_initrd_info["sha256"],
                    "qemu_command": write_argv,
                    "qemu_command_shell": shlex.join(write_argv),
                },
                "ro_verify_guest": {
                    "block_readonly": True,
                    "initramfs_sha256": ro_initrd_info["sha256"],
                    "qemu_command": ro_argv,
                    "qemu_command_shell": shlex.join(ro_argv),
                },
                "isolation_audit": isolation_audit,
                "note": "Preview-only synthetic system disk audit completed without launching QEMU or publishing files.",
            }

        # --- Real synthetic execution path ---
        mkapfs = vt.tool_paths["mkapfs"]
        apfsck = vt.tool_paths["apfsck"]

        pre_isc_info, pre_main_info, pre_proj_info, helper_messages = _format_synthetic_three_containers(
            release_dir=backend.release_dir,
            mkapfs=mkapfs,
            apfsck=apfsck,
            work_dir=stage,
            isc_img=tmp_isc,
            main_img=tmp_main,
            project_img=tmp_proj,
            main_size_mib=config.main_size_mib,
            project_size_mib=config.project_size_mib,
            official_uuids=official_uuids,
        )

        try:
            write_proc = _execute_system_disk_qemu(
                write_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env
            )
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(f"System disk write guest timed out after {config.timeout_sec}s") from exc
        write_console = (write_proc.stdout + b"\n" + write_proc.stderr).decode("utf-8", errors="replace")
        if write_proc.returncode != 0:
            raise IntegrityError(
                f"System disk write guest exited {write_proc.returncode}:\n" + "\n".join(write_console.splitlines()[-20:])
            )
        write_result = parse_multivolume_write_console(write_console)

        main_sha_before_ro = sha256_file(tmp_main)
        proj_sha_before_ro = sha256_file(tmp_proj)

        try:
            ro_proc = _execute_system_disk_qemu(
                ro_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env
            )
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(f"System disk RO verify guest timed out after {config.timeout_sec}s") from exc
        ro_console = (ro_proc.stdout + b"\n" + ro_proc.stderr).decode("utf-8", errors="replace")
        if ro_proc.returncode != 0:
            raise IntegrityError(
                f"System disk RO verify guest exited {ro_proc.returncode}:\n" + "\n".join(ro_console.splitlines()[-20:])
            )
        ro_result = verify_multivolume_ro_console(ro_console, active_specs)

        main_sha_after_ro = sha256_file(tmp_main)
        proj_sha_after_ro = sha256_file(tmp_proj)
        if main_sha_after_ro != main_sha_before_ro:
            raise IntegrityError(
                f"Main container SHA-256 drifted across RO guest: {main_sha_before_ro} -> {main_sha_after_ro}"
            )
        if proj_sha_after_ro != proj_sha_before_ro:
            raise IntegrityError(
                f"Project container SHA-256 drifted across RO guest: {proj_sha_before_ro} -> {proj_sha_after_ro}"
            )

        apfsck_reports: dict[str, dict[str, object]] = {}
        for label, img_path in (("isc", tmp_isc), ("main", tmp_main), ("project", tmp_proj)):
            ck = run_sandboxed_command([apfsck, img_path], cwd=stage, timeout=300)
            out = (ck.stdout + ck.stderr).decode("utf-8", errors="replace").strip()
            if ck.returncode != 0:
                raise IntegrityError(f"Host apfsck failed on {label} (rc={ck.returncode}): {out}")
            apfsck_reports[label] = {"passed": True, "returncode": ck.returncode, "output": out}

        with tmp_disk.open("wb") as fh:
            fh.truncate(logical_bytes)
            for off, chunk in build_gpt_chunks(logical_bytes, isc_window, main_window):
                fh.seek(off)
                fh.write(chunk)
        with _isolated_official_import(backend.release_dir):
            sd_spec = importlib.util.spec_from_file_location(
                "_arm64_port_sd_copy", backend.release_dir / "image/system_disk.py"
            )
            if sd_spec is None or sd_spec.loader is None:
                raise IntegrityError("Unable to load official image/system_disk.py")
            sd_mod = importlib.util.module_from_spec(sd_spec)
            sd_spec.loader.exec_module(sd_mod)
            sd_mod.copy_into(tmp_isc, tmp_disk, isc_window[0])
            sd_mod.copy_into(tmp_main, tmp_disk, main_window[0])

        gpt_report = verify_gpt_disk(tmp_disk, expected_isc=isc_window, expected_main=main_window)
        emb_isc_info = _inspect_embedded_apfs_window(backend.release_dir, tmp_disk, isc_window[0], isc_window[1])
        emb_main_info = _inspect_embedded_apfs_window(backend.release_dir, tmp_disk, main_window[0], main_window[1])
        post_proj_info = inspect_apfs_container(tmp_proj)
        validate_system_disk_containers(emb_isc_info, emb_main_info, post_proj_info, expected_uuids=official_uuids)

        store_report = _encapsulate_and_verify_persist_overlay_store(
            release_dir=backend.release_dir,
            disk_path=tmp_disk,
            partition_bytes=partition_bytes,
            store_sparse_path=tmp_store_sparse,
            header_sparse_path=tmp_header_sparse,
            seed_path=tmp_seed,
            main_offset=main_window[0],
        )

        report: dict[str, object] = {
            "ok": True,
            "schema": 1,
            "stage": "stage3-arm64-system-disk",
            "mode": "synthetic",
            "preview_only": False,
            "synthetic_trial": True,
            "official_26c62_artifact": False,
            "installable": False,
            "qemu_executed": True,
            "published": True,
            "outputs": {
                "system_disk_image": str(disk_dest),
                "project_image": str(proj_dest),
                "store_sparse": str(store_sparse_dest),
                "store_header_sparse": str(header_sparse_dest),
                "empty_seed": str(seed_dest),
                "write_console_log": str(write_log_dest),
                "ro_console_log": str(ro_log_dest),
                "report_json": str(report_dest),
            },
            "digests": {
                "main_sha256_before_ro": main_sha_before_ro,
                "main_sha256_after_ro": main_sha_after_ro,
                "project_sha256_before_ro": proj_sha_before_ro,
                "project_sha256_after_ro": proj_sha_after_ro,
                "system_disk_sha256": sha256_file(tmp_disk),
            },
            "ro_sha256_invariant": True,
            "gpt_verification": gpt_report,
            "embedded_containers": {
                "isc_xid": emb_isc_info["xid"],
                "main_xid": emb_main_info["xid"],
                "project_xid": post_proj_info["xid"],
                "pre_xid": {"isc": pre_isc_info["xid"], "main": pre_main_info["xid"], "project": pre_proj_info["xid"]},
            },
            "persist_overlay_store": store_report,
            "host_apfsck": apfsck_reports,
            "write_guest_result": write_result,
            "ro_guest_result": ro_result,
            "helper_messages": helper_messages,
            "disk_layout": disk_layout_summary,
            "isolation_audit": isolation_audit,
        }
        tmp_write_log = stage / "staged-write.log"
        tmp_ro_log = stage / "staged-ro.log"
        tmp_report = stage / "staged-report.json"
        atomic_write_bytes(tmp_write_log, write_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_bytes(tmp_ro_log, ro_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_json(tmp_report, report, mode=0o644, readonly_roots=(backend.release_dir,))

        _publish_files_transactionally([
            (tmp_disk, disk_dest, 0o600),
            (tmp_proj, proj_dest, 0o600),
            (tmp_store_sparse, store_sparse_dest, 0o600),
            (tmp_header_sparse, header_sparse_dest, 0o600),
            (tmp_seed, seed_dest, 0o644),
            (tmp_write_log, write_log_dest, 0o644),
            (tmp_ro_log, ro_log_dest, 0o644),
            (tmp_report, report_dest, 0o644),
        ])
        return report
