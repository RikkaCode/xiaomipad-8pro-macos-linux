# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 2 Step 2: ARM64 Multi-Volume (Data vol=1, Preboot vol=2 + independent Project vol=0)
File-Tree & Full Metadata TCG Isolated Verification.

Aligned with official v2.4.2 volume indices and container split (image/build_volumes.py:47-53,
image/system_disk.py:154-177, image/apfs_vm.py:311-340):
- Main synthetic container (`main-volumes.img`, default 256 MiB):
    - vol 0: `SystemPlaceholder` (role S = 0x1) — explicitly synthetic placeholder ONLY to preserve
      official indices vol=1 (Data) and vol=2 (Preboot); NEVER mounted RW, verified empty on RO check.
    - vol 1: `Data` (role D = 0x40, grouped with vol 0) — mounted readwrite,vol=1 / ro,vol=1.
    - vol 2: `Preboot` (role B = 0x10) — mounted readwrite,vol=2 / ro,vol=2.
- Independent synthetic Project container (`project.img`, default 128 MiB):
    - vol 0: `Project` (role 0x0, UUID 5E1D2B7C-93A4-4F06-8C2E-6B0F4D9A71C3) — mounted readwrite,vol=0 / ro,vol=0.

Security & fail-closed invariants:
- Zero host kernel module loading, zero host mounting, zero root/sudo, zero distro apfs 0.3.18.
- Exact TCG isolation parameters (-machine virt,accel=tcg -cpu max -m 1024 -smp 2 -nodefaults
  -no-user-config -no-reboot -nic none -monitor none -serial stdio -display none).
- Two virtio-blk-device drives ONLY (serial=MAINAPFS, serial=PROJAPFS), both freshly created
  synthetic images inside temp sandbox dir.
- Dual throwaway guests:
  1) Write guest (readonly=off on both drives): populates structured non-sensitive trees on
     Data (vol=1), Preboot (vol=2), and Project (vol=0) covering nested directories, file content
     SHA-256, explicit octal modes, explicit uid:gid ownership, relative in-volume symlinks,
     same-volume hardlinks (shared inode & nlink >= 2), and per-volume sentinels; sync + umount.
  2) Host snapshots main_sha256_before_ro and project_sha256_before_ro.
  3) RO verify guest (readonly=on on BOTH drives, verifies /sys/block/*/ro == 1): mounts main
     vol=0/1/2 and project vol=0 read-only (-o ro,vol=...), recursively inspects every entry's
     type, mode, uid, gid, nlink, inode, readlink target, and file SHA-256.
  4) Host verifies 100% exact tree & metadata match (no missing/extra entries, no cross-volume
     bleed, vol 0 untouched, hardlink inode equivalence), asserts sha256_after_ro == sha256_before_ro
     for BOTH images, and runs verified Stage 1 apfsck on BOTH images.
  5) Fail-closed atomic publication: publishes ONLY if every check passes.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import gzip
import importlib.util
import io
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import tomllib
import uuid

from .apfs_backend import (
    MIB,
    ROLES,
    UnprivilegedUserlandApfsBackend,
    _isolated_official_import,
    inspect_apfs_container,
)
from .qemu_apfs_experiment import (
    FORBIDDEN_QEMU_TOKENS,
    FORBIDDEN_SENSITIVE_MARKERS,
    VerifiedGuestBundle,
    _newc_entry,
    _parse_and_audit_qemu_argv_structure,
    _verify_qemu_binary,
    reject_sensitive_or_device_path,
    validate_qemu_lib_dirs,
    verify_direct_guest_bundle,
    verify_guest_bundle,
)
from .security import (
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    resolve_within_sandbox,
    run_sandboxed_command,
    safe_rel_parts,
    sha256_bytes,
    sha256_file,
)

# Official UUIDs aligned with image/build_volumes.py:47-51
OFFICIAL_DATA_UUID = "8748FE31-7E7F-4BFA-A7E2-7A4F5E14D0F6"
OFFICIAL_PROJECT_UUID = "5E1D2B7C-93A4-4F06-8C2E-6B0F4D9A71C3"
SYNTHETIC_SYSTEM_PLACEHOLDER_UUID = "A1B2C3D4-1111-4222-8333-444455556666"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE = 0x10

MAIN_CONTAINER_SLOTS = 4
MAIN_SERIAL = "MAINAPFS"
PROJECT_SERIAL = "PROJAPFS"


@dataclass(frozen=True)
class DirSpec:
    path: str
    mode: int
    uid: int
    gid: int


@dataclass(frozen=True)
class FileSpec:
    path: str
    content: bytes
    mode: int
    uid: int
    gid: int

    @property
    def sha256(self) -> str:
        return sha256_bytes(self.content)


@dataclass(frozen=True)
class SymlinkSpec:
    path: str
    target: str
    uid: int
    gid: int


@dataclass(frozen=True)
class HardlinkSpec:
    path: str
    target_path: str


@dataclass(frozen=True)
class VolumeTreeSpec:
    key: str  # "data" | "preboot" | "project"
    container: str  # "main" | "project"
    vol_index: int
    volume_name: str
    expected_role: int
    sentinel_path: str
    dirs: tuple[DirSpec, ...]
    files: tuple[FileSpec, ...]
    symlinks: tuple[SymlinkSpec, ...]
    hardlinks: tuple[HardlinkSpec, ...]

    def summary_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "container": self.container,
            "vol_index": self.vol_index,
            "volume_name": self.volume_name,
            "expected_role": self.expected_role,
            "sentinel_path": self.sentinel_path,
            "dirs": [{"path": d.path, "mode": oct(d.mode), "uid": d.uid, "gid": d.gid} for d in self.dirs],
            "files": [
                {"path": f.path, "size": len(f.content), "sha256": f.sha256, "mode": oct(f.mode), "uid": f.uid, "gid": f.gid}
                for f in self.files
            ],
            "symlinks": [{"path": s.path, "target": s.target, "uid": s.uid, "gid": s.gid} for s in self.symlinks],
            "hardlinks": [{"path": h.path, "target_path": h.target_path} for h in self.hardlinks],
        }


@dataclass(frozen=True)
class MultiVolumeConfig:
    release_dir: Path
    toolchain_dir: Path
    work_dir: Path
    main_output_rel: str
    project_output_rel: str
    guest_manifest: Path | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    busybox_path: Path | None = None
    busybox_sha256: str | None = None
    apfs_ko_sha256: str | None = None
    qemu_bin: Path | None = None
    qemu_sha256: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()
    main_size_mib: int = 256
    project_size_mib: int = 128
    accel: str = "tcg"
    cpu: str | None = None
    memory_mib: int = 1024
    smp: int = 2
    timeout_sec: int = 600
    preview_only: bool = False


def default_multivolume_specs() -> tuple[VolumeTreeSpec, VolumeTreeSpec, VolumeTreeSpec]:
    """Return canonical non-sensitive multi-volume specs covering hierarchy, content, modes, uid/gid, symlinks, hardlinks, and isolation."""
    data_spec = VolumeTreeSpec(
        key="data",
        container="main",
        vol_index=1,
        volume_name="Data",
        expected_role=ROLES["D"],
        sentinel_path=".sentinel-data",
        dirs=(
            DirSpec("Users", 0o755, 0, 0),
            DirSpec("Users/synthetic", 0o755, 501, 20),
            DirSpec("Users/synthetic/Library", 0o700, 501, 20),
            DirSpec("private", 0o755, 0, 0),
            DirSpec("private/var", 0o755, 0, 0),
            DirSpec("private/var/db", 0o755, 0, 0),
            DirSpec("private/var/db/stage2", 0o700, 0, 0),
        ),
        files=(
            FileSpec(".sentinel-data", b"SENTINEL=DATA_VOL1_STAGE2_STEP2\n", 0o644, 0, 0),
            FileSpec("private/var/db/stage2/config.txt", b"data-restricted-config-0600-v1\n", 0o600, 0, 0),
            FileSpec("Users/synthetic/Library/profile.txt", b"synthetic-user-profile-uid501-gid20\n", 0o644, 501, 20),
            FileSpec("Users/synthetic/bin-tool", b"#!/bin/sh\necho data-exec-0755\n", 0o755, 501, 20),
        ),
        symlinks=(
            SymlinkSpec("Users/synthetic/current-profile", "Library/profile.txt", 501, 20),
        ),
        hardlinks=(
            HardlinkSpec("Users/synthetic/Library/profile-hardlink.txt", "Users/synthetic/Library/profile.txt"),
        ),
    )

    preboot_spec = VolumeTreeSpec(
        key="preboot",
        container="main",
        vol_index=2,
        volume_name="Preboot",
        expected_role=ROLES["B"],
        sentinel_path=".sentinel-preboot",
        dirs=(
            DirSpec("Cryptexes", 0o755, 0, 0),
            DirSpec("Cryptexes/App", 0o755, 0, 80),
            DirSpec("Cryptexes/OS", 0o755, 0, 0),
            DirSpec("Cryptexes/OS/nested", 0o750, 0, 80),
        ),
        files=(
            FileSpec(".sentinel-preboot", b"SENTINEL=PREBOOT_VOL2_STAGE2_STEP2\n", 0o644, 0, 0),
            FileSpec("Cryptexes/OS/nested/manifest.txt", b"synthetic-preboot-cryptex-placeholder-v1\n", 0o640, 0, 80),
            FileSpec("Cryptexes/App/run-check", b"#!/bin/sh\necho preboot-exec-0755\n", 0o755, 0, 0),
        ),
        symlinks=(
            SymlinkSpec("Cryptexes/OS/latest-manifest", "nested/manifest.txt", 0, 80),
        ),
        hardlinks=(
            HardlinkSpec("Cryptexes/OS/nested/manifest-hl.txt", "Cryptexes/OS/nested/manifest.txt"),
        ),
    )

    project_spec = VolumeTreeSpec(
        key="project",
        container="project",
        vol_index=0,
        volume_name="Project",
        expected_role=0,
        sentinel_path=".sentinel-project",
        dirs=(
            DirSpec("opt", 0o755, 0, 0),
            DirSpec("opt/piano", 0o755, 0, 0),
            DirSpec("opt/piano/bin", 0o755, 0, 0),
            DirSpec("opt/piano/share", 0o755, 0, 80),
        ),
        files=(
            FileSpec(".project-mounts", b"opt/piano\n", 0o644, 0, 0),
            FileSpec(".sentinel-project", b"SENTINEL=PROJECT_VOL0_STAGE2_STEP2\n", 0o644, 0, 0),
            FileSpec("opt/piano/bin/probe", b"#!/bin/sh\necho project-probe-0755\n", 0o755, 0, 0),
            FileSpec("opt/piano/share/notice.txt", b"synthetic-project-notice-v1\n", 0o644, 0, 80),
        ),
        symlinks=(
            SymlinkSpec("opt/piano/current-probe", "bin/probe", 0, 0),
        ),
        hardlinks=(
            HardlinkSpec("opt/piano/share/notice-hl.txt", "opt/piano/share/notice.txt"),
        ),
    )

    return (data_spec, preboot_spec, project_spec)


def _check_safe_volume_relpath(rel: str, *, context: str) -> list[str]:
    parts = safe_rel_parts(rel)
    lower = rel.lower()
    for marker in FORBIDDEN_SENSITIVE_MARKERS:
        if marker in lower:
            raise SecurityBoundaryError(f"{context}: forbidden sensitive marker {marker!r} in {rel!r}")
    return parts


def _resolve_relative_symlink_within_volume(link_path: str, target: str) -> PurePosixPath:
    """Validate symlink target is relative and resolves strictly inside the same volume root."""
    if not target or target.startswith("/") or "\\" in target:
        raise SecurityBoundaryError(f"Symlink {link_path!r} target must be relative inside volume: {target!r}")
    lower = target.lower()
    for marker in FORBIDDEN_SENSITIVE_MARKERS:
        if marker in lower:
            raise SecurityBoundaryError(f"Symlink {link_path!r} target contains sensitive marker: {target!r}")
    stack = list(PurePosixPath(link_path).parent.parts)
    if stack == ["."]:
        stack = []
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                raise SecurityBoundaryError(
                    f"Symlink {link_path!r} target {target!r} escapes volume root"
                )
            stack.pop()
        else:
            stack.append(part)
    if not stack:
        raise SecurityBoundaryError(f"Symlink {link_path!r} resolves to empty path")
    return PurePosixPath(*stack)


def validate_volume_tree_specs(specs: tuple[VolumeTreeSpec, ...]) -> None:
    """Strictly validate all multi-volume tree specs against traversal, symlink escape, cross-volume hardlinks, and official layout."""
    if len(specs) != 3:
        raise IntegrityError(f"Expected exactly 3 target volume specs (Data, Preboot, Project), got {len(specs)}")

    by_key = {s.key: s for s in specs}
    expected_layout = {
        "data": ("main", 1, "Data", ROLES["D"]),
        "preboot": ("main", 2, "Preboot", ROLES["B"]),
        "project": ("project", 0, "Project", 0),
    }
    if set(by_key.keys()) != set(expected_layout.keys()):
        raise IntegrityError(f"Invalid volume spec keys: {sorted(by_key.keys())}")

    sentinels: set[str] = set()
    for key, (exp_container, exp_idx, exp_name, exp_role) in expected_layout.items():
        spec = by_key[key]
        if (spec.container, spec.vol_index, spec.volume_name, spec.expected_role) != (
            exp_container,
            exp_idx,
            exp_name,
            exp_role,
        ):
            raise IntegrityError(
                f"Volume spec {key!r} violates official v2.4.2 layout: "
                f"expected ({exp_container}, vol={exp_idx}, {exp_name!r}, role={exp_role:#x}), "
                f"got ({spec.container}, vol={spec.vol_index}, {spec.volume_name!r}, role={spec.expected_role:#x})"
            )

        dir_paths: set[str] = set()
        file_paths: set[str] = set()
        all_paths: set[str] = set()

        for d in spec.dirs:
            parts = _check_safe_volume_relpath(d.path, context=f"{key} dir")
            if d.path in all_paths:
                raise IntegrityError(f"{key}: duplicate path {d.path!r}")
            # Parent directories must be declared
            for i in range(1, len(parts)):
                parent = "/".join(parts[:i])
                if parent not in dir_paths:
                    raise IntegrityError(f"{key}: dir {d.path!r} missing declared parent dir {parent!r}")
            dir_paths.add(d.path)
            all_paths.add(d.path)

        for f in spec.files:
            parts = _check_safe_volume_relpath(f.path, context=f"{key} file")
            if f.path in all_paths:
                raise IntegrityError(f"{key}: duplicate path {f.path!r}")
            if len(parts) > 1 and "/".join(parts[:-1]) not in dir_paths:
                raise IntegrityError(f"{key}: file {f.path!r} missing declared parent dir")
            file_paths.add(f.path)
            all_paths.add(f.path)

        if spec.sentinel_path not in file_paths:
            raise IntegrityError(f"{key}: missing sentinel file {spec.sentinel_path!r}")
        if spec.sentinel_path in sentinels:
            raise IntegrityError(f"Duplicate sentinel filename across volumes: {spec.sentinel_path!r}")
        sentinels.add(spec.sentinel_path)

        for s in spec.symlinks:
            parts = _check_safe_volume_relpath(s.path, context=f"{key} symlink")
            if s.path in all_paths:
                raise IntegrityError(f"{key}: duplicate path {s.path!r}")
            if len(parts) > 1 and "/".join(parts[:-1]) not in dir_paths:
                raise IntegrityError(f"{key}: symlink {s.path!r} missing declared parent dir")
            resolved_target = str(_resolve_relative_symlink_within_volume(s.path, s.target))
            if resolved_target not in all_paths:
                raise SecurityBoundaryError(
                    f"{key}: symlink {s.path!r} -> {s.target!r} resolves outside declared in-volume targets ({resolved_target!r})"
                )
            all_paths.add(s.path)

        for h in spec.hardlinks:
            parts = _check_safe_volume_relpath(h.path, context=f"{key} hardlink")
            _check_safe_volume_relpath(h.target_path, context=f"{key} hardlink target")
            if h.path in all_paths:
                raise IntegrityError(f"{key}: duplicate path {h.path!r}")
            if len(parts) > 1 and "/".join(parts[:-1]) not in dir_paths:
                raise IntegrityError(f"{key}: hardlink {h.path!r} missing declared parent dir")
            if h.target_path not in file_paths:
                raise SecurityBoundaryError(
                    f"{key}: hardlink {h.path!r} -> {h.target_path!r} must target an existing regular file in the SAME volume"
                )
            all_paths.add(h.path)


def load_official_volume_uuids(release_dir: Path | str, *, board: str = "piano") -> dict[str, str]:
    """Load exact official Data/Preboot/Project UUIDs from release board.toml with ZERO guessing/fallback."""
    root = Path(release_dir).resolve()
    board_toml = root / "boards" / board / "board.toml"
    if not board_toml.is_file():
        raise IntegrityError(f"Missing official board configuration: {board_toml}")
    try:
        cfg = tomllib.loads(board_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise IntegrityError(f"Unable to parse official board.toml ({board_toml}): {exc}") from exc

    raw_preboot = cfg.get("adt", {}).get("chosen", {}).get("string", {}).get("owner-preboot-uuid")
    if not isinstance(raw_preboot, str) or not raw_preboot.strip():
        raise IntegrityError(
            f"Missing official [adt.chosen.string] owner-preboot-uuid in {board_toml}; fallback/guessing is forbidden"
        )
    try:
        preboot_uuid = str(uuid.UUID(raw_preboot.strip())).upper()
    except ValueError as exc:
        raise IntegrityError(f"Invalid owner-preboot-uuid {raw_preboot!r} in {board_toml}: {exc}") from exc
    if preboot_uuid == ZERO_UUID:
        raise IntegrityError(f"Zero owner-preboot-uuid is invalid in {board_toml}")

    return {
        "Data": OFFICIAL_DATA_UUID,
        "Preboot": preboot_uuid,
        "Project": OFFICIAL_PROJECT_UUID,
    }


def validate_disjoint_fresh_outputs(paths: list[Path] | tuple[Path, ...]) -> None:
    """Ensure all output paths are fresh (no existing file/dir/symlink), distinct, and non-nested."""
    for p in paths:
        if p.is_symlink() or p.exists():
            raise SecurityBoundaryError(
                f"Output path already exists (refusing to overwrite existing file, directory, or symlink): {p}"
            )
    resolved = [p.resolve() for p in paths]
    for i in range(len(resolved)):
        for j in range(i + 1, len(resolved)):
            a, b = resolved[i], resolved[j]
            if a == b:
                raise SecurityBoundaryError(f"Duplicate output path rejected: {a}")
            if a.is_relative_to(b) or b.is_relative_to(a):
                raise SecurityBoundaryError(
                    f"Output paths must not be parent/child of each other: {a} vs {b}"
                )


def _publish_single_exclusive(src: Path, dst: Path, mode: int) -> None:
    """Exclusively publish a single staged file to dst without ever overwriting existing files or directories."""
    if dst.is_symlink() or dst.exists():
        raise SecurityBoundaryError(f"Refusing to overwrite existing destination during publish: {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
        os.chmod(dst, mode)
    except OSError as exc:
        if exc.errno not in (errno.EXDEV, errno.EPERM, errno.EOPNOTSUPP, errno.EMLINK):
            raise
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(dst, flags, mode)
        try:
            with os.fdopen(fd, "wb") as out_fh, src.open("rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            os.chmod(dst, mode)
        except BaseException:
            dst.unlink(missing_ok=True)
            raise


def _publish_files_transactionally(staged_items: list[tuple[Path, Path, int]]) -> None:
    """Publish all staged outputs exclusively; on any mid-publish failure, roll back ONLY files created in this call."""
    validate_disjoint_fresh_outputs([dst for _, dst, _ in staged_items])
    published_this_run: list[Path] = []
    try:
        for src, dst, mode in staged_items:
            _publish_single_exclusive(src, dst, mode)
            published_this_run.append(dst)
    except BaseException:
        for created in reversed(published_this_run):
            created.unlink(missing_ok=True)
        raise


def validate_multivolume_container_layout(
    main_info: dict[str, object],
    project_info: dict[str, object],
    *,
    expected_uuids: dict[str, str],
) -> None:
    """Strictly verify official indices, roles, board UUIDs (Data/Preboot/Project), and Data+System volume group."""
    main_vols = main_info.get("volumes")
    proj_vols = project_info.get("volumes")
    if not isinstance(main_vols, list) or not isinstance(proj_vols, list):
        raise IntegrityError("Missing container volume inspection lists")

    by_idx = {v["index"]: v for v in main_vols}
    required_main = {
        0: ("SystemPlaceholder", ROLES["S"]),
        1: ("Data", ROLES["D"]),
        2: ("Preboot", ROLES["B"]),
    }
    if len(by_idx) < 3:
        raise IntegrityError(f"Main container must hold 3 volumes (vol 0/1/2), found {len(by_idx)}")
    seen_names: set[str] = set()
    for idx, (exp_name, exp_role) in required_main.items():
        if idx not in by_idx:
            raise IntegrityError(f"Main container missing required volume slot {idx} ({exp_name})")
        v = by_idx[idx]
        if v["name"] != exp_name or v["role"] != exp_role:
            raise IntegrityError(
                f"Main container slot {idx} mismatch: expected name={exp_name!r} role={exp_role:#x}, "
                f"got name={v['name']!r} role={v['role']:#x}"
            )
        if v["name"] in seen_names:
            raise IntegrityError(f"Duplicate volume name in main container: {v['name']!r}")
        seen_names.add(v["name"])

    vol_sys = by_idx[0]
    vol_data = by_idx[1]
    vol_preboot = by_idx[2]

    # Strict official board UUID checks
    if str(vol_data.get("uuid", "")).upper() != expected_uuids["Data"]:
        raise IntegrityError(
            f"Data volume UUID mismatch: expected {expected_uuids['Data']}, got {vol_data.get('uuid')!r}"
        )
    if str(vol_preboot.get("uuid", "")).upper() != expected_uuids["Preboot"]:
        raise IntegrityError(
            f"Preboot volume UUID mismatch: expected {expected_uuids['Preboot']}, got {vol_preboot.get('uuid')!r}"
        )

    # Strict Data + System volume group pairing & APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE (0x10)
    expected_group = expected_uuids["Data"]
    sys_features = int(vol_sys.get("features", 0))
    data_features = int(vol_data.get("features", 0))
    if not (sys_features & APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE):
        raise IntegrityError(
            f"SystemPlaceholder (vol 0) missing APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE (0x10): features={sys_features:#x}"
        )
    if not (data_features & APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE):
        raise IntegrityError(
            f"Data (vol 1) missing APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE (0x10): features={data_features:#x}"
        )
    sys_group = str(vol_sys.get("group", "")).upper()
    data_group = str(vol_data.get("group", "")).upper()
    preboot_group = str(vol_preboot.get("group", "")).upper()
    if sys_group != expected_group or data_group != expected_group or sys_group == ZERO_UUID:
        raise IntegrityError(
            f"Data + System volume group mismatch: expected group={expected_group}, "
            f"got system_group={sys_group!r}, data_group={data_group!r}"
        )
    if preboot_group != ZERO_UUID:
        raise IntegrityError(
            f"Preboot (vol 2) must not belong to System+Data volume group: got group={preboot_group!r}"
        )

    if len(proj_vols) != 1 or proj_vols[0]["index"] != 0 or proj_vols[0]["name"] != "Project":
        raise IntegrityError(f"Project container must have vol 0 named 'Project', got {proj_vols!r}")
    if str(proj_vols[0].get("uuid", "")).upper() != expected_uuids["Project"]:
        raise IntegrityError(
            f"Project volume UUID mismatch: expected {expected_uuids['Project']}, got {proj_vols[0].get('uuid')!r}"
        )


def format_synthetic_multivolume_containers(
    *,
    release_dir: Path,
    mkapfs: Path,
    apfsck: Path,
    work_dir: Path,
    main_img: Path,
    project_img: Path,
    main_size_mib: int,
    project_size_mib: int,
    official_uuids: dict[str, str],
) -> tuple[dict[str, object], dict[str, object], list[str]]:
    """Format brand-new synthetic Main (vol 0/1/2) and Project (vol 0) APFS containers without unshare -r."""
    preboot_uuid = official_uuids["Preboot"]
    data_uuid = official_uuids["Data"]
    project_uuid = official_uuids["Project"]
    script_path = release_dir / "image/apfs-tools/scripts/apfs-add-volumes.py"
    if not script_path.is_file():
        raise IntegrityError(f"Missing official apfs-add-volumes.py: {script_path}")

    with _isolated_official_import(release_dir) as helper_buf:
        spec = importlib.util.spec_from_file_location("_arm64_port_mv_apfs_add_volumes", script_path)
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

        vol_mod.empty_volume = direct_empty_volume

        # 1) Main container: vol 0 = SystemPlaceholder (role S), vol 1 = Data (role D), vol 2 = Preboot (role B)
        with main_img.open("wb") as handle:
            handle.truncate(main_size_mib * MIB)
        p_main = run_sandboxed_command(
            [mkapfs, "-L", "SystemPlaceholder", "-u", SYNTHETIC_SYSTEM_PLACEHOLDER_UUID, main_img],
            cwd=work_dir,
            timeout=300,
        )
        if p_main.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting main container: "
                f"{(p_main.stderr or p_main.stdout).decode('utf-8', errors='replace').strip()}"
            )

        img = vol_mod.Image(main_img)
        try:
            (_, _, block, apsb), = vol_mod.Container(img).volumes()
            struct.pack_into("<H", apsb, vol_mod.APSB_ROLE, vol_mod.ROLES["S"])
            img.put(block, apsb)
            txn = vol_mod.Transaction(vol_mod.Blocks(img))
            struct.pack_into("<I", txn.sb, vol_mod.NX_MAX_FS, MAIN_CONTAINER_SLOTS)
            vol_mod.put_volumes(
                txn,
                [
                    ("Data", vol_mod.ROLES["D"], False, data_uuid),
                    ("Preboot", vol_mod.ROLES["B"], False, preboot_uuid),
                ],
                group=uuid.UUID(data_uuid),
                group_with=0,
            )
            txn.apply(img)
        finally:
            img.map.close()
            img.handle.close()

        # 2) Independent Project container: vol 0 = Project
        with project_img.open("wb") as handle:
            handle.truncate(project_size_mib * MIB)
        p_proj = run_sandboxed_command(
            [mkapfs, "-L", "Project", "-u", project_uuid, project_img],
            cwd=work_dir,
            timeout=300,
        )
        if p_proj.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting project container: "
                f"{(p_proj.stderr or p_proj.stdout).decode('utf-8', errors='replace').strip()}"
            )

        helper_messages = [line.strip() for line in helper_buf.getvalue().splitlines() if line.strip()]

    main_info = inspect_apfs_container(main_img)
    proj_info = inspect_apfs_container(project_img)
    validate_multivolume_container_layout(main_info, proj_info, expected_uuids=official_uuids)

    for label, path in (("main", main_img), ("project", project_img)):
        ck = run_sandboxed_command([apfsck, path], cwd=work_dir, timeout=300)
        if ck.returncode != 0:
            raise IntegrityError(
                f"Pre-guest apfsck failed on synthetic {label} container (rc={ck.returncode}): "
                f"{(ck.stdout + ck.stderr).decode('utf-8', errors='replace').strip()}"
            )

    return main_info, proj_info, helper_messages


def _render_guest_device_discovery(status_prefix: str) -> str:
    return f"""MAIN_DEV=""
PROJ_DEV=""
TRIES=0
while [ "$TRIES" -lt 30 ]; do
  for b in /sys/block/vd*; do
    [ -r "$b/serial" ] || continue
    SER=$(cat "$b/serial")
    NAME=${{b##*/}}
    if [ "$SER" = "{MAIN_SERIAL}" ] && [ -b "/dev/$NAME" ]; then MAIN_DEV="/dev/$NAME"; fi
    if [ "$SER" = "{PROJECT_SERIAL}" ] && [ -b "/dev/$NAME" ]; then PROJ_DEV="/dev/$NAME"; fi
  done
  if [ -n "$MAIN_DEV" ] && [ -n "$PROJ_DEV" ]; then break; fi
  sleep 1
  TRIES=$((TRIES + 1))
done
if [ -z "$MAIN_DEV" ] || [ -z "$PROJ_DEV" ]; then
  echo "{status_prefix} FAIL missing-virtio-drives main=$MAIN_DEV proj=$PROJ_DEV"
  poweroff -f
fi
echo "STAGE2-MV-EVENT DEVICES main=$MAIN_DEV project=$PROJ_DEV"
"""


def render_multivolume_write_init_script(specs: tuple[VolumeTreeSpec, ...]) -> str:
    """Render Guest 1 (write guest) /init assembling Data (vol=1), Preboot (vol=2), and Project (vol=0)."""
    validate_volume_tree_specs(specs)
    lines = [
        "#!/bin/busybox sh",
        "set -u",
        "/bin/busybox --install -s /bin",
        "export PATH=/bin",
        'mount -t proc proc /proc || { echo "STAGE2-MV-WRITE-STATUS FAIL mount-proc"; poweroff -f; }',
        'mount -t sysfs sys /sys || { echo "STAGE2-MV-WRITE-STATUS FAIL mount-sys"; poweroff -f; }',
        'mount -t devtmpfs dev /dev || { echo "STAGE2-MV-WRITE-STATUS FAIL mount-dev"; poweroff -f; }',
        "mkdir -p /mnt/work",
        'echo "STAGE2-MV-EVENT ROLE write-guest"',
        'echo "STAGE2-MV-EVENT KERNEL $(uname -r) $(uname -m)"',
        'insmod /apfs.ko || { echo "STAGE2-MV-WRITE-STATUS FAIL insmod-apfs"; poweroff -f; }',
        'if [ -r /sys/module/apfs/version ]; then',
        '  MODVER=$(cat /sys/module/apfs/version)',
        '  echo "STAGE2-MV-EVENT APFS_MODULE_VERSION $MODVER"',
        '  case "$MODVER" in *0.3.18*) echo "STAGE2-MV-WRITE-STATUS FAIL distro-apfs-0.3.18"; poweroff -f ;; esac',
        'fi',
        _render_guest_device_discovery("STAGE2-MV-WRITE-STATUS"),
    ]

    for spec in specs:
        dev_var = '"$MAIN_DEV"' if spec.container == "main" else '"$PROJ_DEV"'
        lines.append(
            f'mount -t apfs -o readwrite,vol={spec.vol_index} {dev_var} /mnt/work '
            f'|| {{ echo "STAGE2-MV-WRITE-STATUS FAIL mount-{spec.key}"; poweroff -f; }}'
        )
        # Create directories first (parent-before-child) with explicit mode and uid:gid
        for d in spec.dirs:
            q_dest = shlex.quote(f"/mnt/work/{d.path}")
            lines.append(
                f'mkdir -p {q_dest} && chmod {oct(d.mode)[2:]} {q_dest} && chown {d.uid}:{d.gid} {q_dest} '
                f'|| {{ echo "STAGE2-MV-WRITE-STATUS FAIL dir-{spec.key}-{d.path}"; umount /mnt/work; poweroff -f; }}'
            )
        # Copy regular files from /payload/<key>/<path>, set mode and uid:gid
        for f in spec.files:
            q_src = shlex.quote(f"/payload/{spec.key}/{f.path}")
            q_dest = shlex.quote(f"/mnt/work/{f.path}")
            lines.append(
                f'cp {q_src} {q_dest} && chmod {oct(f.mode)[2:]} {q_dest} && chown {f.uid}:{f.gid} {q_dest} '
                f'|| {{ echo "STAGE2-MV-WRITE-STATUS FAIL file-{spec.key}-{f.path}"; umount /mnt/work; poweroff -f; }}'
            )
        # Create relative in-volume symlinks with explicit ownership (chown -h)
        for s in spec.symlinks:
            q_tgt = shlex.quote(s.target)
            q_dest = shlex.quote(f"/mnt/work/{s.path}")
            lines.append(
                f'ln -s {q_tgt} {q_dest} && chown -h {s.uid}:{s.gid} {q_dest} '
                f'|| {{ echo "STAGE2-MV-WRITE-STATUS FAIL symlink-{spec.key}-{s.path}"; umount /mnt/work; poweroff -f; }}'
            )
        # Create same-volume hardlinks
        for h in spec.hardlinks:
            q_tgt = shlex.quote(f"/mnt/work/{h.target_path}")
            q_dest = shlex.quote(f"/mnt/work/{h.path}")
            lines.append(
                f'ln {q_tgt} {q_dest} '
                f'|| {{ echo "STAGE2-MV-WRITE-STATUS FAIL hardlink-{spec.key}-{h.path}"; umount /mnt/work; poweroff -f; }}'
            )
        # Re-apply directory modes/owners bottom-up so nested operations never disturb parent metadata
        for d in reversed(spec.dirs):
            q_dest = shlex.quote(f"/mnt/work/{d.path}")
            lines.append(f'chmod {oct(d.mode)[2:]} {q_dest} && chown {d.uid}:{d.gid} {q_dest}')
        lines.append("sync")
        lines.append(
            f'umount /mnt/work || {{ echo "STAGE2-MV-WRITE-STATUS FAIL umount-{spec.key}"; poweroff -f; }}'
        )
        lines.append(f'echo "STAGE2-MV-EVENT WRITTEN {spec.key} vol={spec.vol_index}"')

    lines.append('echo "STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project"')
    lines.append("sync")
    lines.append("poweroff -f")
    return "\n".join(lines) + "\n"


def render_multivolume_ro_init_script() -> str:
    """Render Guest 2 (RO verify guest, paired with readonly=on on BOTH drives) scanning vol0/vol1/vol2 + project vol0."""
    return f"""#!/bin/busybox sh
set -u
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc || {{ echo "STAGE2-MV-RO-STATUS FAIL mount-proc"; poweroff -f; }}
mount -t sysfs sys /sys || {{ echo "STAGE2-MV-RO-STATUS FAIL mount-sys"; poweroff -f; }}
mount -t devtmpfs dev /dev || {{ echo "STAGE2-MV-RO-STATUS FAIL mount-dev"; poweroff -f; }}
mkdir -p /mnt/ro

echo "STAGE2-MV-EVENT ROLE ro-verify-guest"
echo "STAGE2-MV-EVENT KERNEL $(uname -r) $(uname -m)"

insmod /apfs.ko || {{ echo "STAGE2-MV-RO-STATUS FAIL insmod-apfs"; poweroff -f; }}
if [ -r /sys/module/apfs/version ]; then
  MODVER=$(cat /sys/module/apfs/version)
  echo "STAGE2-MV-EVENT APFS_MODULE_VERSION $MODVER"
  case "$MODVER" in *0.3.18*) echo "STAGE2-MV-RO-STATUS FAIL distro-apfs-0.3.18"; poweroff -f ;; esac
fi

{_render_guest_device_discovery("STAGE2-MV-RO-STATUS")}

MAIN_RO=$(cat "/sys/block/${{MAIN_DEV##*/}}/ro")
PROJ_RO=$(cat "/sys/block/${{PROJ_DEV##*/}}/ro")
echo "STAGE2-MV-EVENT BLOCK_RO main=$MAIN_RO project=$PROJ_RO"
if [ "$MAIN_RO" != "1" ] || [ "$PROJ_RO" != "1" ]; then
  echo "STAGE2-MV-RO-STATUS FAIL block-not-readonly"
  poweroff -f
fi

scan_volume() {{
  VKEY="$1"
  DEV="$2"
  VOL="$3"
  mount -t apfs -o "ro,vol=$VOL" "$DEV" /mnt/ro || {{ echo "STAGE2-MV-RO-STATUS FAIL mount-$VKEY"; poweroff -f; }}
  (
    cd /mnt/ro || exit 1
    find . | sort | while IFS= read -r item; do
      [ "$item" = "." ] && continue
      rel=${{item#./}}
      meta=$(stat -c '%a|%u|%g|%h|%i' "$rel")
      if [ -L "$rel" ]; then
        tgt=$(readlink "$rel")
        echo "STAGE2-MV-ENTRY $VKEY|$rel|symlink|$meta|$tgt"
      elif [ -d "$rel" ]; then
        echo "STAGE2-MV-ENTRY $VKEY|$rel|dir|$meta|-"
      elif [ -f "$rel" ]; then
        sha=$(sha256sum "$rel" | awk '{{print $1}}')
        echo "STAGE2-MV-ENTRY $VKEY|$rel|file|$meta|$sha"
      else
        echo "STAGE2-MV-ENTRY $VKEY|$rel|other|$meta|-"
      fi
    done
  ) || {{ echo "STAGE2-MV-RO-STATUS FAIL scan-$VKEY"; umount /mnt/ro; poweroff -f; }}
  umount /mnt/ro || {{ echo "STAGE2-MV-RO-STATUS FAIL umount-$VKEY"; poweroff -f; }}
  echo "STAGE2-MV-EVENT SCANNED $VKEY vol=$VOL"
}}

scan_volume system_placeholder "$MAIN_DEV" 0
scan_volume data "$MAIN_DEV" 1
scan_volume preboot "$MAIN_DEV" 2
scan_volume project "$PROJ_DEV" 0

echo "STAGE2-MV-RO-STATUS OK volumes=system_placeholder,data,preboot,project"
poweroff -f
"""


def build_multivolume_initramfs(
    bundle: VerifiedGuestBundle,
    specs: tuple[VolumeTreeSpec, ...],
    destination: Path | str,
    *,
    role: str,
    readonly_roots: tuple[Path, ...] = (),
) -> dict[str, object]:
    """Build deterministic pure-userland newc cpio+gzip initramfs for multi-volume write or RO guest."""
    validate_volume_tree_specs(specs)
    if role == "write":
        init_bytes = render_multivolume_write_init_script(specs).encode("utf-8")
    elif role == "ro":
        init_bytes = render_multivolume_ro_init_script().encode("utf-8")
    else:
        raise ValueError(f"Unsupported role {role!r}; expected 'write' or 'ro'")

    entries: dict[str, tuple[int, bytes]] = {
        "apfs.ko": (stat.S_IFREG | 0o644, bundle.apfs_ko_path.read_bytes()),
        "bin": (stat.S_IFDIR | 0o755, b""),
        "bin/busybox": (stat.S_IFREG | 0o755, bundle.busybox_path.read_bytes()),
        "dev": (stat.S_IFDIR | 0o755, b""),
        "etc": (stat.S_IFDIR | 0o755, b""),
        "init": (stat.S_IFREG | 0o755, init_bytes),
        "mnt": (stat.S_IFDIR | 0o755, b""),
        "proc": (stat.S_IFDIR | 0o755, b""),
        "sys": (stat.S_IFDIR | 0o755, b""),
        "tmp": (stat.S_IFDIR | 0o755, b""),
    }

    if role == "write":
        entries["payload"] = (stat.S_IFDIR | 0o755, b"")
        for spec in specs:
            entries[f"payload/{spec.key}"] = (stat.S_IFDIR | 0o755, b"")
            for f in spec.files:
                parts = f.path.split("/")
                for i in range(1, len(parts)):
                    entries[f"payload/{spec.key}/{'/'.join(parts[:i])}"] = (stat.S_IFDIR | 0o755, b"")
                entries[f"payload/{spec.key}/{f.path}"] = (stat.S_IFREG | 0o644, f.content)

    buf = io.BytesIO()
    for ino, name in enumerate(sorted(entries), start=1):
        mode, data = entries[name]
        buf.write(_newc_entry(name, mode, data, ino))
    buf.write(_newc_entry("TRAILER!!!", 0, b"", 0))

    compressed = gzip.compress(buf.getvalue(), compresslevel=9, mtime=0)
    dest = atomic_write_bytes(destination, compressed, mode=0o644, readonly_roots=readonly_roots)
    return {
        "role": role,
        "path": str(dest),
        "size_bytes": len(compressed),
        "sha256": sha256_bytes(compressed),
        "member_count": len(entries),
        "members": sorted(entries),
    }


def build_multivolume_qemu_argv(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    main_disk_path: Path,
    project_disk_path: Path,
    readonly: bool,
    accel: str = "tcg",
    cpu: str | None = None,
    memory_mib: int = 1024,
    smp: int = 2,
) -> list[str]:
    """Build exact TCG-aligned isolated qemu-system-aarch64 argv with 2 synthetic virtio-blk-device drives."""
    if accel not in ("tcg", "kvm"):
        raise ValueError(f"Unsupported accel {accel!r}; expected 'tcg' or 'kvm'")
    if accel == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise ToolUnavailableError("Requested --accel kvm but /dev/kvm is not accessible; use default --accel tcg")
    if memory_mib < 256 or memory_mib > 4096:
        raise ValueError(f"memory_mib must be in [256, 4096], got {memory_mib}")
    if smp < 1 or smp > 8:
        raise ValueError(f"smp must be in [1, 8], got {smp}")

    chosen_cpu = cpu or ("host" if accel == "kvm" else "max")
    if not re.fullmatch(r"[A-Za-z0-9._,-]+", chosen_cpu):
        raise SecurityBoundaryError(f"Invalid QEMU CPU specification: {chosen_cpu!r}")

    ro_flag = "on" if readonly else "off"
    esc_main = str(main_disk_path.resolve()).replace(",", ",,")
    esc_proj = str(project_disk_path.resolve()).replace(",", ",,")
    argv = [
        qemu_bin,
        "-machine",
        f"virt,accel={accel}",
        "-cpu",
        chosen_cpu,
        "-m",
        str(memory_mib),
        "-smp",
        str(smp),
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-nic",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-display",
        "none",
        "-kernel",
        str(kernel_path.resolve()),
        "-initrd",
        str(initrd_path.resolve()),
        "-append",
        "console=ttyAMA0 panic=-1 loglevel=3 rdinit=/init",
        "-drive",
        f"if=none,id=main0,file={esc_main},format=raw,cache=writeback,readonly={ro_flag}",
        "-device",
        f"virtio-blk-device,drive=main0,serial={MAIN_SERIAL}",
        "-drive",
        f"if=none,id=proj0,file={esc_proj},format=raw,cache=writeback,readonly={ro_flag}",
        "-device",
        f"virtio-blk-device,drive=proj0,serial={PROJECT_SERIAL}",
    ]
    validate_multivolume_qemu_argv(
        argv,
        allowed_main_disk=main_disk_path.resolve(),
        allowed_project_disk=project_disk_path.resolve(),
        allowed_kernel_path=kernel_path.resolve(),
        allowed_initrd_path=initrd_path.resolve(),
        expect_readonly=readonly,
    )
    return argv


def validate_multivolume_qemu_argv(
    argv: list[str],
    *,
    allowed_main_disk: Path,
    allowed_project_disk: Path,
    allowed_kernel_path: Path,
    allowed_initrd_path: Path,
    expect_readonly: bool,
) -> dict[str, object]:
    """Fail-closed structural validator for dual-drive multi-volume QEMU argv."""
    parsed = _parse_and_audit_qemu_argv_structure(
        argv,
        allowed_drive_specs={"main0": allowed_main_disk, "proj0": allowed_project_disk},
        expected_devices=[
            f"virtio-blk-device,drive=main0,serial={MAIN_SERIAL}",
            f"virtio-blk-device,drive=proj0,serial={PROJECT_SERIAL}",
        ],
        allowed_kernel_path=allowed_kernel_path,
        allowed_initrd_path=allowed_initrd_path,
        expect_readonly=expect_readonly,
    )
    return {
        "accel": parsed["accel"],
        "machine": parsed["machine"],
        "block_devices": ["virtio-blk-device(MAINAPFS)", "virtio-blk-device(PROJAPFS)"],
        "block_readonly": expect_readonly,
        "network_disabled": True,
        "shared_fs_disabled": True,
        "host_module_load": False,
        "host_mount": False,
        "distro_apfs_rejected": True,
        "synthetic_disks_only": True,
        "drives_count": 2,
    }


def parse_multivolume_write_console(console_text: str) -> dict[str, object]:
    events: list[str] = []
    fails: list[str] = []
    ok_line: str | None = None
    mod_ver: str | None = None
    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE2-MV-WRITE-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE2-MV-WRITE-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE2-MV-EVENT "):
            events.append(line)
            if line.startswith("STAGE2-MV-EVENT APFS_MODULE_VERSION "):
                mod_ver = line.split(" ", 2)[2].strip()
    if fails:
        raise IntegrityError(f"Multi-volume write guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Write guest reported forbidden distro apfs version: {mod_ver!r}")
    if ok_line != "STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project":
        raise IntegrityError(f"Missing or invalid multi-volume write guest OK status: {ok_line!r}")
    return {"guest_ok": True, "apfs_module_version": mod_ver, "events": events}


def verify_multivolume_ro_console(
    console_text: str,
    specs: tuple[VolumeTreeSpec, ...],
) -> dict[str, object]:
    """Strictly verify every entry across vol0(placeholder), Data(vol1), Preboot(vol2), Project(vol0)."""
    validate_volume_tree_specs(specs)
    fails: list[str] = []
    ok_line: str | None = None
    block_ro_line: str | None = None
    mod_ver: str | None = None
    observed: dict[str, dict[str, dict[str, object]]] = {
        "system_placeholder": {},
        "data": {},
        "preboot": {},
        "project": {},
    }

    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE2-MV-RO-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE2-MV-RO-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE2-MV-EVENT BLOCK_RO "):
            block_ro_line = line
        elif line.startswith("STAGE2-MV-EVENT APFS_MODULE_VERSION "):
            mod_ver = line.split(" ", 2)[2].strip()
        elif line.startswith("STAGE2-MV-ENTRY "):
            payload = line[len("STAGE2-MV-ENTRY ") :]
            parts = payload.split("|", 8)
            if len(parts) != 9:
                raise IntegrityError(f"Malformed STAGE2-MV-ENTRY line: {line!r}")
            vkey, rel, kind, mode_oct, uid_s, gid_s, nlink_s, inode_s, extra = parts
            if vkey not in observed:
                raise IntegrityError(f"Unexpected volume key in RO scan: {vkey!r}")
            if rel in observed[vkey]:
                raise IntegrityError(f"Duplicate entry in RO scan for {vkey}:{rel!r}")
            observed[vkey][rel] = {
                "kind": kind,
                "mode": int(mode_oct, 8),
                "uid": int(uid_s),
                "gid": int(gid_s),
                "nlink": int(nlink_s),
                "inode": int(inode_s),
                "extra": extra,
            }

    if fails:
        raise IntegrityError(f"Multi-volume RO verify guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"RO guest reported forbidden distro apfs version: {mod_ver!r}")
    if block_ro_line != "STAGE2-MV-EVENT BLOCK_RO main=1 project=1":
        raise IntegrityError(f"RO guest missing verified block-layer RO proof (main=1 project=1): {block_ro_line!r}")
    if ok_line != "STAGE2-MV-RO-STATUS OK volumes=system_placeholder,data,preboot,project":
        raise IntegrityError(f"Missing or invalid multi-volume RO guest OK status: {ok_line!r}")

    # 1) vol 0 SystemPlaceholder MUST remain completely clean / untouched!
    if observed["system_placeholder"]:
        raise IntegrityError(
            f"Cross-volume pollution detected: main vol=0 SystemPlaceholder is non-empty: "
            f"{sorted(observed['system_placeholder'])}"
        )

    # 2) Verify every declared volume: exact path set (no missing, no extra, no cross-volume sentinels),
    #    kind, content SHA-256, mode, uid:gid, symlink readlink target, and hardlink shared inode + nlink!
    all_sentinels = {s.key: s.sentinel_path for s in specs}
    per_volume_summary: dict[str, dict[str, object]] = {}

    for spec in specs:
        actual = observed[spec.key]
        # Explicit cross-volume sentinel check first
        for other_key, other_sentinel in all_sentinels.items():
            if other_key != spec.key and other_sentinel in actual:
                raise IntegrityError(
                    f"Cross-volume bleed detected: sentinel {other_sentinel!r} from {other_key!r} found in {spec.key!r}"
                )

        # Compute expected link counts for regular files (1 + number of hardlinks pointing to it)
        hardlink_counts: dict[str, int] = {f.path: 1 for f in spec.files}
        for h in spec.hardlinks:
            hardlink_counts[h.target_path] += 1

        expected_paths = (
            {d.path for d in spec.dirs}
            | {f.path for f in spec.files}
            | {s.path for s in spec.symlinks}
            | {h.path for h in spec.hardlinks}
        )
        missing = sorted(expected_paths - set(actual.keys()))
        extra = sorted(set(actual.keys()) - expected_paths)
        if missing or extra:
            raise IntegrityError(
                f"Volume {spec.key!r} tree mismatch: missing={missing}, unexpected_extra={extra}"
            )

        for d in spec.dirs:
            got = actual[d.path]
            if got["kind"] != "dir":
                raise IntegrityError(f"{spec.key}:{d.path}: expected dir, got {got['kind']!r}")
            if got["mode"] != d.mode:
                raise IntegrityError(f"{spec.key}:{d.path}: mode mismatch expected {oct(d.mode)}, got {oct(got['mode'])}")
            if (got["uid"], got["gid"]) != (d.uid, d.gid):
                raise IntegrityError(
                    f"{spec.key}:{d.path}: owner mismatch expected {d.uid}:{d.gid}, got {got['uid']}:{got['gid']}"
                )

        file_by_path = {f.path: f for f in spec.files}
        for f in spec.files:
            got = actual[f.path]
            if got["kind"] != "file":
                raise IntegrityError(f"{spec.key}:{f.path}: expected file, got {got['kind']!r}")
            if got["extra"] != f.sha256:
                raise IntegrityError(
                    f"{spec.key}:{f.path}: content SHA-256 mismatch expected {f.sha256}, got {got['extra']!r}"
                )
            if got["mode"] != f.mode:
                raise IntegrityError(f"{spec.key}:{f.path}: mode mismatch expected {oct(f.mode)}, got {oct(got['mode'])}")
            if (got["uid"], got["gid"]) != (f.uid, f.gid):
                raise IntegrityError(
                    f"{spec.key}:{f.path}: owner mismatch expected {f.uid}:{f.gid}, got {got['uid']}:{got['gid']}"
                )
            if got["nlink"] != hardlink_counts[f.path]:
                raise IntegrityError(
                    f"{spec.key}:{f.path}: nlink mismatch expected {hardlink_counts[f.path]}, got {got['nlink']}"
                )

        for s in spec.symlinks:
            got = actual[s.path]
            if got["kind"] != "symlink":
                raise IntegrityError(f"{spec.key}:{s.path}: expected symlink, got {got['kind']!r}")
            if got["extra"] != s.target:
                raise IntegrityError(
                    f"{spec.key}:{s.path}: symlink target mismatch expected {s.target!r}, got {got['extra']!r}"
                )
            if (got["uid"], got["gid"]) != (s.uid, s.gid):
                raise IntegrityError(
                    f"{spec.key}:{s.path}: symlink owner mismatch expected {s.uid}:{s.gid}, got {got['uid']}:{got['gid']}"
                )

        for h in spec.hardlinks:
            got_hl = actual[h.path]
            got_tgt = actual[h.target_path]
            orig_f = file_by_path[h.target_path]
            if got_hl["kind"] != "file":
                raise IntegrityError(f"{spec.key}:{h.path}: hardlink must be regular file, got {got_hl['kind']!r}")
            if got_hl["inode"] != got_tgt["inode"]:
                raise IntegrityError(
                    f"{spec.key}:{h.path}: hardlink inode split! alias inode={got_hl['inode']} != target inode={got_tgt['inode']}"
                )
            if got_hl["nlink"] < 2 or got_hl["nlink"] != hardlink_counts[h.target_path]:
                raise IntegrityError(
                    f"{spec.key}:{h.path}: hardlink nlink mismatch expected {hardlink_counts[h.target_path]}, got {got_hl['nlink']}"
                )
            if got_hl["extra"] != orig_f.sha256:
                raise IntegrityError(
                    f"{spec.key}:{h.path}: hardlink content SHA-256 mismatch expected {orig_f.sha256}, got {got_hl['extra']!r}"
                )

        per_volume_summary[spec.key] = {
            "verified": True,
            "vol_index": spec.vol_index,
            "container": spec.container,
            "entry_count": len(actual),
            "dirs_verified": len(spec.dirs),
            "files_verified": len(spec.files),
            "symlinks_verified": len(spec.symlinks),
            "hardlinks_verified": len(spec.hardlinks),
            "sentinel_verified": spec.sentinel_path,
        }

    return {
        "guest_ok": True,
        "apfs_module_version": mod_ver,
        "block_ro_verified": True,
        "system_placeholder_untouched": True,
        "cross_volume_isolation_verified": True,
        "volumes": per_volume_summary,
    }


def _execute_multivolume_qemu(
    argv: list[str],
    cwd: Path,
    timeout: int,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute isolated qemu-system-aarch64 subprocess (clean test boundary)."""
    return run_sandboxed_command(argv, cwd=cwd, env=extra_env, timeout=timeout)


def _resolve_mv_guest_bundle(
    config: MultiVolumeConfig,
    toolchain_dir: Path,
    toolchain_manifest: dict[str, object],
    pins,
) -> tuple[VerifiedGuestBundle, Path | None, tuple[Path, ...]]:
    if config.guest_manifest is not None:
        bundle = verify_guest_bundle(config.guest_manifest, toolchain_dir, toolchain_manifest, pins)
        if config.kernel_sha256 and bundle.kernel_sha256 != config.kernel_sha256.strip().lower():
            raise IntegrityError("Kernel SHA-256 mismatch vs CLI override")
        if config.busybox_sha256 and bundle.busybox_sha256 != config.busybox_sha256.strip().lower():
            raise IntegrityError("Busybox SHA-256 mismatch vs CLI override")
        if config.apfs_ko_sha256 and bundle.apfs_ko_sha256 != config.apfs_ko_sha256.strip().lower():
            raise IntegrityError("apfs.ko SHA-256 mismatch vs CLI override")
        qemu_bin = bundle.qemu_bin
        if config.qemu_bin is not None:
            qemu_bin, _ = _verify_qemu_binary(config.qemu_bin, expected_sha256=config.qemu_sha256)
        elif config.qemu_sha256 and qemu_bin is not None:
            qemu_bin, _ = _verify_qemu_binary(qemu_bin, expected_sha256=config.qemu_sha256)
        lib_dirs = (
            validate_qemu_lib_dirs(config.qemu_lib_dirs, readonly_roots=(pins.release_dir,))
            if config.qemu_lib_dirs
            else bundle.qemu_lib_dirs
        )
        return bundle, qemu_bin, lib_dirs

    if config.kernel_path is None or config.busybox_path is None:
        raise ValueError("Supply either --guest-manifest <path> or both --kernel <path> and --busybox <path>")

    bundle = verify_direct_guest_bundle(
        kernel_path=config.kernel_path,
        kernel_sha256=config.kernel_sha256,
        busybox_path=config.busybox_path,
        busybox_sha256=config.busybox_sha256,
        apfs_ko_sha256=config.apfs_ko_sha256,
        qemu_bin=config.qemu_bin,
        qemu_sha256=config.qemu_sha256,
        qemu_lib_dirs=config.qemu_lib_dirs,
        toolchain_dir=toolchain_dir,
        toolchain_manifest=toolchain_manifest,
        pins=pins,
    )
    return bundle, bundle.qemu_bin, bundle.qemu_lib_dirs


def run_multivolume_experiment(
    config: MultiVolumeConfig,
    *,
    specs: tuple[VolumeTreeSpec, ...] | None = None,
) -> dict[str, object]:
    """Run or preview Stage 2 Step 2 dual-container, dual-guest TCG multi-volume metadata verification."""
    if config.main_size_mib < 128 or config.main_size_mib > 2048:
        raise ValueError(f"main_size_mib must be in [128, 2048], got {config.main_size_mib}")
    if config.project_size_mib < 64 or config.project_size_mib > 2048:
        raise ValueError(f"project_size_mib must be in [64, 2048], got {config.project_size_mib}")
    if config.timeout_sec < 10 or config.timeout_sec > 7200:
        raise ValueError(f"timeout_sec must be in [10, 7200], got {config.timeout_sec}")

    active_specs = specs if specs is not None else default_multivolume_specs()
    validate_volume_tree_specs(active_specs)

    for rel in (config.main_output_rel, config.project_output_rel):
        if rel.startswith("/dev/"):
            raise SecurityBoundaryError(f"Output path must never target /dev/*: {rel}")
        low = rel.lower()
        for marker in FORBIDDEN_SENSITIVE_MARKERS:
            if marker in low:
                raise SecurityBoundaryError(f"Output path contains forbidden sensitive marker {marker!r}: {rel}")

    backend = UnprivilegedUserlandApfsBackend(config.release_dir, config.toolchain_dir, config.work_dir)
    official_uuids = load_official_volume_uuids(backend.release_dir)
    vt = backend.verify_toolchain()
    for req_tool in ("mkapfs", "apfsck", "apfs.ko"):
        if req_tool not in vt.tool_paths:
            raise ToolUnavailableError(f"Stage 1 toolchain {vt.toolchain_dir} missing required artifact {req_tool!r}")

    bundle, configured_qemu_bin, qemu_lib_dirs = _resolve_mv_guest_bundle(
        config, vt.toolchain_dir, vt.manifest, backend.pins
    )

    main_dest = resolve_within_sandbox(
        backend.work_dir,
        config.main_output_rel,
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    proj_dest = resolve_within_sandbox(
        backend.work_dir,
        config.project_output_rel,
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    rel_main = str(main_dest.relative_to(backend.work_dir))
    report_path = resolve_within_sandbox(
        backend.work_dir,
        rel_main + ".multivolume-report.json",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    write_log_path = resolve_within_sandbox(
        backend.work_dir,
        rel_main + ".guest-write-console.log",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    ro_log_path = resolve_within_sandbox(
        backend.work_dir,
        rel_main + ".guest-ro-console.log",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )

    # Pre-check ALL 5 output paths before launching any guest or creating directories:
    # all must be fresh (no file/dir/symlink), pairwise distinct, and non-nested.
    all_output_paths = [main_dest, proj_dest, write_log_path, ro_log_path, report_path]
    validate_disjoint_fresh_outputs(all_output_paths)

    if configured_qemu_bin is not None:
        qemu_resolved: str | None = str(configured_qemu_bin)
    else:
        qemu_resolved = shutil.which("qemu-system-aarch64")
        if qemu_resolved and config.qemu_sha256 is not None:
            _verify_qemu_binary(qemu_resolved, expected_sha256=config.qemu_sha256)

    if not config.preview_only and not qemu_resolved:
        raise ToolUnavailableError(
            "qemu-system-aarch64 not found (pass --qemu-bin <unpacked-binary> [--qemu-lib-dir <dir>]); "
            "use --preview-only to audit locks and dual-guest multi-volume commands"
        )
    qemu_cmd_bin = qemu_resolved or "qemu-system-aarch64"
    qemu_extra_env = {"LD_LIBRARY_PATH": ":".join(str(d) for d in qemu_lib_dirs)} if qemu_lib_dirs else None

    volume_layout_map = {
        "official_board_uuids": official_uuids,
        "data_system_volume_group_uuid": official_uuids["Data"],
        "main_container": {
            "serial": MAIN_SERIAL,
            "size_mib": config.main_size_mib,
            "max_file_systems": MAIN_CONTAINER_SLOTS,
            "volumes": [
                {
                    "index": 0,
                    "name": "SystemPlaceholder",
                    "role": ROLES["S"],
                    "role_name": "S",
                    "group": official_uuids["Data"],
                    "synthetic_note": "Synthetic empty placeholder ONLY to preserve official Data(vol=1)/Preboot(vol=2) indices and System+Data volume group; NOT an Apple sealed System volume.",
                },
                {
                    "index": 1,
                    "name": "Data",
                    "role": ROLES["D"],
                    "role_name": "D",
                    "uuid": official_uuids["Data"],
                    "group": official_uuids["Data"],
                    "mount_rw": "readwrite,vol=1",
                    "mount_ro": "ro,vol=1",
                },
                {
                    "index": 2,
                    "name": "Preboot",
                    "role": ROLES["B"],
                    "role_name": "B",
                    "uuid": official_uuids["Preboot"],
                    "group": ZERO_UUID,
                    "mount_rw": "readwrite,vol=2",
                    "mount_ro": "ro,vol=2",
                },
            ],
        },
        "project_container": {
            "serial": PROJECT_SERIAL,
            "size_mib": config.project_size_mib,
            "volumes": [
                {
                    "index": 0,
                    "name": "Project",
                    "role": 0,
                    "role_name": "0x0",
                    "uuid": official_uuids["Project"],
                    "mount_rw": "readwrite,vol=0",
                    "mount_ro": "ro,vol=0",
                },
            ],
        },
        "gap_vs_official_macos_assembly": [
            "vol 0 is a synthetic empty placeholder, not a real Apple IPSW 26C62 sealed System volume/snapshot.",
            "Preboot contains synthetic placeholder tree, not real Apple OS/App Cryptexes (dyld shared cache).",
            "Main container is a standalone synthetic APFS image without GPT, iBootSystemContainer (iSC), PersistOverlay store framing, or apple.trustcache/graphics.trustcache.",
        ],
    }

    with tempfile.TemporaryDirectory(prefix=".stage2-mv-", dir=backend.work_dir) as tmp_str:
        stage = Path(tmp_str)
        tmp_initrd_write = stage / "initramfs-mv-write.cpio.gz"
        tmp_initrd_ro = stage / "initramfs-mv-ro.cpio.gz"
        tmp_main = stage / "main-volumes.img"
        tmp_proj = stage / "project.img"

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
            "dual_container_official_indices": True,
            "accel": config.accel,
            "machine": f"virt,accel={config.accel}",
            "write_guest_block_readonly": False,
            "ro_guest_block_readonly_on": True,
            "ro_both_images_sha256_invariance_enforced": True,
            "metadata_dimensions_verified": [
                "hierarchy",
                "content_sha256",
                "octal_mode",
                "uid_gid",
                "relative_symlink",
                "same_volume_hardlink_inode_nlink",
                "cross_volume_isolation",
                "vol0_placeholder_untouched",
            ],
            "network_disabled": True,
            "shared_fs_disabled": True,
            "host_module_load": False,
            "host_mount": False,
            "distro_apfs_rejected": True,
            "synthetic_disks_only": True,
            "isolated_ld_library_path": qemu_extra_env["LD_LIBRARY_PATH"] if qemu_extra_env else None,
        }

        if config.preview_only:
            return {
                "schema": 1,
                "stage": "stage2-step2-arm64-multivolume-experiment",
                "mode": "preview_only",
                "qemu_executed": False,
                "published": False,
                "target_main_output": str(main_dest),
                "target_project_output": str(proj_dest),
                "qemu_binary_found": bool(qemu_resolved),
                "qemu_env": qemu_extra_env or {},
                "guest_bundle": {
                    "manifest": str(bundle.manifest_path) if bundle.manifest_path else None,
                    "kernel_path": str(bundle.kernel_path),
                    "kernel_release": bundle.kernel_release,
                    "kernel_sha256": bundle.kernel_sha256,
                    "busybox_path": str(bundle.busybox_path),
                    "busybox_sha256": bundle.busybox_sha256,
                    "apfs_ko_path": str(bundle.apfs_ko_path),
                    "apfs_ko_sha256": bundle.apfs_ko_sha256,
                    "apfs_ko_vermagic": bundle.apfs_ko_vermagic,
                    "vermagic_verified": True,
                    "qemu_bin": str(configured_qemu_bin) if configured_qemu_bin else qemu_resolved,
                    "qemu_lib_dirs": [str(d) for d in qemu_lib_dirs],
                },
                "volume_layout": volume_layout_map,
                "file_tree_specs": [s.summary_dict() for s in active_specs],
                "write_guest": {
                    "block_readonly": False,
                    "initramfs": {
                        "size_bytes": write_initrd_info["size_bytes"],
                        "sha256": write_initrd_info["sha256"],
                        "member_count": write_initrd_info["member_count"],
                    },
                    "qemu_command": write_argv,
                    "qemu_command_shell": shlex.join(write_argv),
                },
                "ro_verify_guest": {
                    "block_readonly": True,
                    "initramfs": {
                        "size_bytes": ro_initrd_info["size_bytes"],
                        "sha256": ro_initrd_info["sha256"],
                        "member_count": ro_initrd_info["member_count"],
                    },
                    "qemu_command": ro_argv,
                    "qemu_command_shell": shlex.join(ro_argv),
                },
                "isolation_audit": isolation_audit,
                "note": "Preview-only mode validated locks, vermagic, official multi-volume indices, file-tree specs, dual-guest initramfs, and TCG isolation commands without launching QEMU.",
            }

        # Real execution path:
        mkapfs = vt.tool_paths["mkapfs"]
        apfsck = vt.tool_paths["apfsck"]

        # 1) Format brand-new synthetic Main (vol 0/1/2) & Project (vol 0) containers without unshare -r
        pre_main_info, pre_proj_info, helper_messages = format_synthetic_multivolume_containers(
            release_dir=backend.release_dir,
            mkapfs=mkapfs,
            apfsck=apfsck,
            work_dir=stage,
            main_img=tmp_main,
            project_img=tmp_proj,
            main_size_mib=config.main_size_mib,
            project_size_mib=config.project_size_mib,
            official_uuids=official_uuids,
        )

        # 2) Guest 1: Write guest (readonly=off on both drives)
        try:
            write_proc = _execute_multivolume_qemu(write_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(
                f"Multi-volume write guest timed out after {config.timeout_sec}s; refusing publication"
            ) from exc

        write_console = (write_proc.stdout + b"\n" + write_proc.stderr).decode("utf-8", errors="replace")
        if write_proc.returncode != 0:
            tail = "\n".join(write_console.splitlines()[-25:])
            raise IntegrityError(
                f"Multi-volume write guest exited with code {write_proc.returncode}; refusing publication:\n{tail}"
            )
        write_result = parse_multivolume_write_console(write_console)

        # 3) Host mid-stage SHA-256 snapshot for BOTH containers BEFORE read-only verify guest
        main_sha_before_ro = sha256_file(tmp_main)
        proj_sha_before_ro = sha256_file(tmp_proj)

        # 4) Guest 2: Independent RO verify guest (readonly=on on BOTH drives)
        try:
            ro_proc = _execute_multivolume_qemu(ro_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(
                f"Multi-volume RO verify guest timed out after {config.timeout_sec}s; refusing publication"
            ) from exc

        ro_console = (ro_proc.stdout + b"\n" + ro_proc.stderr).decode("utf-8", errors="replace")
        if ro_proc.returncode != 0:
            tail = "\n".join(ro_console.splitlines()[-25:])
            raise IntegrityError(
                f"Multi-volume RO verify guest exited with code {ro_proc.returncode}; refusing publication:\n{tail}"
            )
        ro_result = verify_multivolume_ro_console(ro_console, active_specs)

        # 5) Host final-stage SHA-256 invariance check for BOTH containers
        main_sha_after_ro = sha256_file(tmp_main)
        proj_sha_after_ro = sha256_file(tmp_proj)
        if main_sha_after_ro != main_sha_before_ro:
            raise IntegrityError(
                f"Main container SHA-256 drifted across RO verify guest: "
                f"before_ro={main_sha_before_ro} after_ro={main_sha_after_ro}; refusing publication"
            )
        if proj_sha_after_ro != proj_sha_before_ro:
            raise IntegrityError(
                f"Project container SHA-256 drifted across RO verify guest: "
                f"before_ro={proj_sha_before_ro} after_ro={proj_sha_after_ro}; refusing publication"
            )

        # 6) Host read-only Fletcher-64 layout + official board UUID + Data+System group verification + apfsck
        post_main_info = inspect_apfs_container(tmp_main)
        post_proj_info = inspect_apfs_container(tmp_proj)
        validate_multivolume_container_layout(post_main_info, post_proj_info, expected_uuids=official_uuids)

        apfsck_reports: dict[str, dict[str, object]] = {}
        for label, img_path in (("main", tmp_main), ("project", tmp_proj)):
            ck_proc = run_sandboxed_command([apfsck, img_path], cwd=stage, timeout=300)
            out_text = (ck_proc.stdout + ck_proc.stderr).decode("utf-8", errors="replace").strip()
            if ck_proc.returncode != 0:
                raise IntegrityError(
                    f"Host read-only apfsck failed on {label} container (rc={ck_proc.returncode}): {out_text}"
                )
            apfsck_reports[label] = {"passed": True, "returncode": ck_proc.returncode, "output": out_text}

        # 7) Stage ALL 5 outputs inside private temp dir first, then publish transactionally with full rollback.
        report: dict[str, object] = {
            "schema": 1,
            "stage": "stage2-step2-arm64-multivolume-experiment",
            "mode": "execute",
            "qemu_executed": True,
            "published": True,
            "main_output_image": str(main_dest),
            "main_sha256_before_ro": main_sha_before_ro,
            "main_sha256_after_ro": main_sha_after_ro,
            "project_output_image": str(proj_dest),
            "project_sha256_before_ro": proj_sha_before_ro,
            "project_sha256_after_ro": proj_sha_after_ro,
            "ro_sha256_invariant": True,
            "data_system_volume_group_verified": True,
            "official_volume_uuids": official_uuids,
            "write_console_log": str(write_log_path),
            "ro_console_log": str(ro_log_path),
            "report_path": str(report_path),
            "helper_messages": helper_messages,
            "volume_layout": volume_layout_map,
            "isolation_audit": isolation_audit,
            "write_guest_result": write_result,
            "ro_guest_result": ro_result,
            "pre_guest_xid": {"main": pre_main_info["xid"], "project": pre_proj_info["xid"]},
            "post_guest_xid": {"main": post_main_info["xid"], "project": post_proj_info["xid"]},
            "host_apfsck": apfsck_reports,
        }
        tmp_write_log = stage / "staged-write-console.log"
        tmp_ro_log = stage / "staged-ro-console.log"
        tmp_report = stage / "staged-multivolume-report.json"
        atomic_write_bytes(tmp_write_log, write_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_bytes(tmp_ro_log, ro_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_json(tmp_report, report, mode=0o644, readonly_roots=(backend.release_dir,))

        _publish_files_transactionally([
            (tmp_main, main_dest, 0o600),
            (tmp_proj, proj_dest, 0o600),
            (tmp_write_log, write_log_path, 0o644),
            (tmp_ro_log, ro_log_path, 0o644),
            (tmp_report, report_path, 0o644),
        ])
        return report
