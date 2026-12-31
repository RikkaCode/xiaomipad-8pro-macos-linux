# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 4 Goal A: ARM64 Isolated Guest Volume Content Population & Independent Read-Only Verification.

Reuses official v2.4.2 (`52775f7`) `image/build_volumes.py` (`ARCHIVE_OPTIONS`, `project_mounts`,
`overlay`, `system-cryptex.sh`, `data-template.sh`, `seed_settings.py`) with strict ARM64
unprivileged TCG isolation:
- NEVER writes the input base system disk (`--base-disk` opened strictly read-only via `rb` /
  `ReadOnlyApfsImage` and verified invariant before & after).
- Hole-preserving sparse working copy (`SEEK_DATA`/`SEEK_HOLE` + zero-block skip + `ftruncate`):
  NEVER expands 120740 MiB sparse holes!
- Strictly separates `--mode synthetic` vs `--mode release-26c62`:
    * `--mode synthetic`: synthetic non-sensitive Preboot/Data/Project specs with modes, uid:gid,
      symlinks, hardlinks, and xattrs. Always stamps `synthetic_trial: true, installable: false`.
    * `--mode release-26c62`: ZERO synthetic specs/files in preview OR execute! Strictly verifies
      pinned `Cryptex1,SystemOS` & `Cryptex1,AppOS`, official `Data`/`Project` overlay TARs (or
      `desktop_recipe` TOML via `build_volumes.overlay`), and offline GNU `tar` 1.35 + shared libs
      (ELF64 aarch64 + SHA-256). Packs official verbatim `system-cryptex.sh`, `data-template.sh`,
      and GNU `tar` 1.35 + libs into one-shot Guest #1 initramfs, attaches `SystemOS`, `AppOS`,
      `Data` TAR, and `Project` TAR strictly as `readonly=on` virtio-blk drives, runs Guest #1
      write population and Guest #2 independent RO verify (`readonly=on`, `ro,vol=...`), verifies
      `apfsck`, `System` vol 0 invariance, source disk invariance, and publishes transactionally.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib

from .apfs_backend import (
    MIB,
    ROLES,
    ReadOnlyApfsImage,
    UnprivilegedUserlandApfsBackend,
    _isolated_official_import,
    inspect_apfs_container,
)
from .qemu_apfs_experiment import (
    _newc_entry,
    _parse_and_audit_qemu_argv_structure,
    _verify_qemu_binary,
    reject_sensitive_or_device_path,
)
from .qemu_multivolume_experiment import (
    MAIN_SERIAL,
    PROJECT_SERIAL,
    _execute_multivolume_qemu,
    _publish_files_transactionally,
    _resolve_mv_guest_bundle,
    validate_disjoint_fresh_outputs,
)
from .security import (
    ArchitectureError,
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    inspect_binary_header,
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_bytes,
    sha256_file,
)
from .system_disk_pipeline import (
    ISC_BYTES,
    PAGE,
    _inspect_embedded_apfs_window,
    _reject_release_input_unsafe_path,
    load_all_official_disk_uuids,
    load_pinned_26c62_spec,
    official_release_disk_geometry,
    validate_system_disk_containers,
    verify_gpt_disk,
)

# Official xattr tar policy copied verbatim from image/build_volumes.py:55
OFFICIAL_ARCHIVE_XATTR_FLAGS = (
    "--xattrs",
    "--xattrs-include=trusted.apfs.archive_flags",
    "--xattrs-include=osx.*",
    "--xattrs-exclude=osx.com.apple.decmpfs",
    "--xattrs-exclude=osx.com.apple.fs.symlink",
    "--xattrs-exclude=osx.com.apple.fs.firmlink",
    "--xattrs-exclude=osx.com.apple.ResourceFork",
)
OFFICIAL_TAR_OPTIONS_EXPORT = "export TAR_OPTIONS='" + " ".join(OFFICIAL_ARCHIVE_XATTR_FLAGS) + "'"

SYSOS_CRYPTEX_SERIAL = "SYSCRYPTEX"
APPOS_CRYPTEX_SERIAL = "APPCRYPTEX"
DATA_OVERLAY_SERIAL = "DATAOVL"
PROJ_OVERLAY_SERIAL = "PROJOVL"


@dataclass(frozen=True)
class PopulatedFileSpec:
    path: str
    content: bytes
    mode: int
    uid: int
    gid: int
    xattrs: tuple[tuple[str, bytes], ...] = ()

    @property
    def sha256(self) -> str:
        return sha256_bytes(self.content)


@dataclass(frozen=True)
class PopulatedDirSpec:
    path: str
    mode: int
    uid: int
    gid: int
    xattrs: tuple[tuple[str, bytes], ...] = ()


@dataclass(frozen=True)
class PopulatedSymlinkSpec:
    path: str
    target: str
    uid: int
    gid: int


@dataclass(frozen=True)
class PopulatedHardlinkSpec:
    path: str
    target_path: str


@dataclass(frozen=True)
class PopulatedVolumeSpec:
    key: str  # "preboot" | "data" | "project"
    container: str  # "main" | "project"
    vol_index: int
    volume_name: str
    sentinel_path: str
    dirs: tuple[PopulatedDirSpec, ...]
    files: tuple[PopulatedFileSpec, ...]
    symlinks: tuple[PopulatedSymlinkSpec, ...]
    hardlinks: tuple[PopulatedHardlinkSpec, ...]

    def summary_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "container": self.container,
            "vol_index": self.vol_index,
            "volume_name": self.volume_name,
            "sentinel_path": self.sentinel_path,
            "dirs": [
                {"path": d.path, "mode": oct(d.mode), "uid": d.uid, "gid": d.gid, "xattrs": {k: v.hex() for k, v in d.xattrs}}
                for d in self.dirs
            ],
            "files": [
                {
                    "path": f.path,
                    "size": len(f.content),
                    "sha256": f.sha256,
                    "mode": oct(f.mode),
                    "uid": f.uid,
                    "gid": f.gid,
                    "xattrs": {k: v.hex() for k, v in f.xattrs},
                }
                for f in self.files
            ],
            "symlinks": [{"path": s.path, "target": s.target, "uid": s.uid, "gid": s.gid} for s in self.symlinks],
            "hardlinks": [{"path": h.path, "target_path": h.target_path} for h in self.hardlinks],
        }


@dataclass(frozen=True)
class VolumePopulationConfig:
    mode: str  # "synthetic" | "release-26c62"
    release_dir: Path
    toolchain_dir: Path
    work_dir: Path
    base_disk: Path
    base_disk_sha256: str | None = None
    disk_output_rel: str = "populated-system-disk.img"
    project_output_rel: str = "populated-project.img"
    system_cryptex_image: Path | None = None
    app_cryptex_image: Path | None = None
    recipe_path: Path | None = None
    data_overlay_tar: Path | None = None
    data_overlay_sha256: str | None = None
    project_overlay_tar: Path | None = None
    project_overlay_sha256: str | None = None
    originals_tar: Path | None = None
    gnu_tar_bin: Path | None = None
    gnu_tar_sha256: str | None = None
    gnu_tar_libs: tuple[Path, ...] = ()
    gnu_tar_lib_dirs: tuple[Path, ...] = ()
    setfattr_bin: Path | None = None
    setfattr_sha256: str | None = None
    getfattr_bin: Path | None = None
    getfattr_sha256: str | None = None
    xattr_libs: tuple[Path, ...] = ()
    xattr_lib_dirs: tuple[Path, ...] = ()
    seed_user: str = ""
    seed_templates: str = ""
    guest_manifest: Path | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    busybox_path: Path | None = None
    busybox_sha256: str | None = None
    apfs_ko_sha256: str | None = None
    qemu_bin: Path | None = None
    qemu_sha256: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()
    project_size_mib: int = 128
    verify_base_disk_sha256_after: bool = False
    accel: str = "tcg"
    cpu: str | None = None
    memory_mib: int = 1024
    smp: int = 2
    timeout_sec: int = 1800
    preview_only: bool = False


def default_stage4_synthetic_population_specs() -> tuple[PopulatedVolumeSpec, PopulatedVolumeSpec, PopulatedVolumeSpec]:
    """Canonical Stage 4 synthetic Preboot, Data, and Project specs (USED EXCLUSIVELY IN --mode synthetic!).

    Namespaced strictly under `Stage4Synthetic/<Volume>/...` so pre-existing Stage 2/3 synthetic
    sentinel files on a Stage 3 synthetic `--base-disk` never collide or trigger false-positive
    extra-entry errors during Guest #2 RO verification.
    """
    preboot = PopulatedVolumeSpec(
        key="preboot",
        container="main",
        vol_index=2,
        volume_name="Preboot",
        sentinel_path="Stage4Synthetic/Preboot/.sentinel-stage4-preboot",
        dirs=(
            PopulatedDirSpec("Stage4Synthetic", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes/OS", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes/OS/System", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes/OS/System/Library", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes/OS/System/Library/dyld", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Preboot/Cryptexes/App", 0o755, 0, 0),
        ),
        files=(
            PopulatedFileSpec("Stage4Synthetic/Preboot/.sentinel-stage4-preboot", b"stage4-preboot-sentinel\n", 0o644, 0, 0),
            PopulatedFileSpec(
                "Stage4Synthetic/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.synthetic",
                b"SYNTHETIC-DYLD-SHARED-CACHE-ARM64E-STAGE4\n",
                0o644,
                0,
                0,
                xattrs=(
                    ("osx.com.apple.stage4.cryptex", b"SystemOS-arm64e"),
                    ("trusted.apfs.archive_flags", b"\x01\x00\x00\x00"),
                ),
            ),
            PopulatedFileSpec(
                "Stage4Synthetic/Preboot/Cryptexes/App/AppCryptex.synthetic.plist",
                b"<plist><dict><key>Synthetic</key><true/></dict></plist>\n",
                0o644,
                0,
                0,
                xattrs=(("osx.com.apple.stage4.cryptex", b"AppOS-arm64e"),),
            ),
        ),
        symlinks=(
            PopulatedSymlinkSpec(
                "Stage4Synthetic/Preboot/Cryptexes/OS/System/Library/dyld/current-cache",
                "dyld_shared_cache_arm64e.synthetic",
                0,
                0,
            ),
        ),
        hardlinks=(
            PopulatedHardlinkSpec(
                "Stage4Synthetic/Preboot/Cryptexes/App/AppCryptex.hardlink.plist",
                "Stage4Synthetic/Preboot/Cryptexes/App/AppCryptex.synthetic.plist",
            ),
        ),
    )

    data = PopulatedVolumeSpec(
        key="data",
        container="main",
        vol_index=1,
        volume_name="Data",
        sentinel_path="Stage4Synthetic/Data/.sentinel-stage4-data",
        dirs=(
            PopulatedDirSpec("Stage4Synthetic", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/Library", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/Library/Apple", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/Users", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/Users/synthetic", 0o750, 501, 20),
            PopulatedDirSpec("Stage4Synthetic/Data/Volumes", 0o1777, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/tmp", 0o1777, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/tmp", 0o1777, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/db", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/db/dslocal", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/db/dslocal/nodes", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/db/dslocal/nodes/Default", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Data/private/var/db/dslocal/nodes/Default/users", 0o700, 0, 0),
        ),
        files=(
            PopulatedFileSpec("Stage4Synthetic/Data/.sentinel-stage4-data", b"stage4-data-sentinel\n", 0o644, 0, 0),
            PopulatedFileSpec(
                "Stage4Synthetic/Data/Users/synthetic/profile.txt",
                b"stage4-synthetic-data-template-profile\n",
                0o600,
                501,
                20,
                xattrs=(
                    ("osx.com.apple.stage4.data", b"template-v242"),
                    ("osx.com.apple.quarantine", b"0081;synthetic"),
                ),
            ),
            PopulatedFileSpec(
                "Stage4Synthetic/Data/private/var/db/dslocal/nodes/Default/users/synthetic.plist",
                b"<plist><dict><key>name</key><array><string>synthetic</string></array></dict></plist>\n",
                0o600,
                0,
                0,
            ),
        ),
        symlinks=(
            PopulatedSymlinkSpec("Stage4Synthetic/Data/Users/synthetic/current-profile.txt", "profile.txt", 501, 20),
        ),
        hardlinks=(
            PopulatedHardlinkSpec("Stage4Synthetic/Data/Users/synthetic/profile-link.txt", "Stage4Synthetic/Data/Users/synthetic/profile.txt"),
        ),
    )

    project = PopulatedVolumeSpec(
        key="project",
        container="project",
        vol_index=0,
        volume_name="Project",
        sentinel_path="Stage4Synthetic/Project/.sentinel-stage4-project",
        dirs=(
            PopulatedDirSpec("Stage4Synthetic", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Project", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Project/Library", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Project/Library/Piano", 0o755, 0, 0),
            PopulatedDirSpec("Stage4Synthetic/Project/Library/Piano/bin", 0o755, 0, 0),
        ),
        files=(
            PopulatedFileSpec("Stage4Synthetic/Project/.sentinel-stage4-project", b"stage4-project-sentinel\n", 0o644, 0, 0),
            PopulatedFileSpec(".project-mounts", b"Stage4Synthetic/Project/Library/Piano\n", 0o644, 0, 0),
            PopulatedFileSpec(
                "Stage4Synthetic/Project/Library/Piano/bin/piano-helper",
                b"#!/bin/sh\necho synthetic-piano-helper\n",
                0o755,
                0,
                0,
                xattrs=(("osx.com.apple.stage4.project", b"piano-v242"),),
            ),
        ),
        symlinks=(
            PopulatedSymlinkSpec("Stage4Synthetic/Project/Library/Piano/bin/piano-helper-current", "piano-helper", 0, 0),
        ),
        hardlinks=(
            PopulatedHardlinkSpec(
                "Stage4Synthetic/Project/Library/Piano/bin/piano-helper-alias",
                "Stage4Synthetic/Project/Library/Piano/bin/piano-helper",
            ),
        ),
    )
    return preboot, data, project


def validate_official_build_volumes_assets(release_dir: Path) -> dict[str, str]:
    """Verify official build_volumes.py, system-cryptex.sh, data-template.sh, and seed_settings.py exist & match."""
    required = {
        "build_volumes_py": release_dir / "image/build_volumes.py",
        "system_cryptex_sh": release_dir / "image/system-cryptex.sh",
        "data_template_sh": release_dir / "image/data-template.sh",
        "seed_settings_py": release_dir / "image/seed_settings.py",
        "packed_ramdisk_py": release_dir / "image/packed_ramdisk.py",
    }
    digests: dict[str, str] = {}
    for key, p in required.items():
        if not p.is_file():
            raise IntegrityError(f"Missing official release volume-population script: {p}")
        digests[key] = sha256_file(p)
    bv_text = required["build_volumes_py"].read_text(encoding="utf-8")
    if "--xattrs-include=trusted.apfs.archive_flags" not in bv_text or "--xattrs-include=osx.*" not in bv_text:
        raise IntegrityError("Official image/build_volumes.py missing expected ARCHIVE_OPTIONS xattr flags")
    return digests


def validate_project_mounts_via_official(release_dir: Path, recipe: dict[str, object]) -> bytes:
    """Delegate Project mount validation directly to official image/build_volumes.py project_mounts()."""
    bv_path = release_dir / "image/build_volumes.py"
    with _isolated_official_import(release_dir):
        spec = importlib.util.spec_from_file_location("_arm64_port_official_bv_mounts", bv_path)
        if spec is None or spec.loader is None:
            raise IntegrityError(f"Unable to load {bv_path}")
        bv_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bv_mod)
        try:
            return bytes(bv_mod.project_mounts(recipe))
        except ValueError as exc:
            raise IntegrityError(f"Official build_volumes.project_mounts rejected recipe: {exc}") from exc


def _sparse_copy_file_region(
    src_path: Path,
    src_offset: int,
    dst_path: Path,
    dst_offset: int,
    length: int,
    *,
    create_dst_size: int | None = None,
) -> dict[str, int]:
    """Hole-preserving sparse copy (`SEEK_DATA`/`SEEK_HOLE` + zero-page skip + `ftruncate`).

    Opens `src_path` strictly `rb` and NEVER writes all-zero blocks into `dst_path`, keeping
    120740 MiB sparse working copies maximally sparse (`st_blocks * 512 << st_size`).
    """
    if length < 0 or src_offset < 0 or dst_offset < 0:
        raise ValueError("Sparse copy offsets and length must be non-negative")
    zero_block = bytes(PAGE)
    chunk_size = 64 * PAGE  # 256 KiB scan chunks
    zero_chunk = bytes(chunk_size)
    written_bytes = 0

    if create_dst_size is not None:
        with open(dst_path, "xb") as fh:
            os.ftruncate(fh.fileno(), create_dst_size)

    with open(src_path, "rb") as src_fh, open(dst_path, "r+b") as dst_fh:
        sfd = src_fh.fileno()
        dfd = dst_fh.fileno()
        src_end = src_offset + length

        # Collect data extents via SEEK_DATA / SEEK_HOLE (fall back to whole range if OS/FS lacks SEEK_DATA)
        ranges: list[tuple[int, int]] = []
        if hasattr(os, "SEEK_DATA") and hasattr(os, "SEEK_HOLE"):
            pos = src_offset
            while pos < src_end:
                try:
                    d_start = os.lseek(sfd, pos, os.SEEK_DATA)
                    if d_start >= src_end:
                        break
                    d_end = min(os.lseek(sfd, d_start, os.SEEK_HOLE), src_end)
                    if d_end > d_start:
                        ranges.append((d_start, d_end))
                    pos = d_end
                except OSError as exc:
                    if exc.errno == errno.ENXIO:
                        break
                    if exc.errno in (errno.EINVAL, errno.EOPNOTSUPP):
                        ranges = [(src_offset, src_end)]
                        break
                    raise
        else:
            ranges = [(src_offset, src_end)]

        for r_start, r_end in ranges:
            cur = r_start
            while cur < r_end:
                to_read = min(chunk_size, r_end - cur)
                buf = os.pread(sfd, to_read, cur)
                if not buf:
                    break
                if len(buf) == chunk_size and buf == zero_chunk:
                    cur += len(buf)
                    continue
                # Write only non-zero 4 KiB pages (or tail) so holes never expand
                off = 0
                blen = len(buf)
                while off < blen:
                    step = min(PAGE, blen - off)
                    seg = buf[off:off + step]
                    if step == PAGE and seg == zero_block:
                        off += step
                        continue
                    if not any(seg):
                        off += step
                        continue
                    w_off = dst_offset + (cur - src_offset) + off
                    n = os.pwrite(dfd, seg, w_off)
                    if n != len(seg):
                        raise OSError(f"Short sparse pwrite at offset {w_off}: {n} != {len(seg)}")
                    written_bytes += n
                    off += step
                cur += blen

    dst_st = os.stat(dst_path)
    return {
        "logical_bytes": dst_st.st_size,
        "written_nonzero_bytes": written_bytes,
        "allocated_bytes": getattr(dst_st, "st_blocks", 0) * 512,
    }


def _collect_and_verify_gnu_tar_bundle(
    gnu_tar_bin: Path | None,
    gnu_tar_sha256: str | None,
    gnu_tar_libs: tuple[Path, ...],
    gnu_tar_lib_dirs: tuple[Path, ...],
) -> tuple[dict[str, object] | None, list[dict[str, object]]]:
    """Verify offline GNU tar 1.35 aarch64 binary + shared library dependencies (SHA-256 + ELF64 aarch64)."""
    gaps: list[dict[str, object]] = []
    if gnu_tar_bin is None:
        gaps.append({
            "id": "gnu_tar_1_35",
            "flag": "--gnu-tar-bin",
            "reason": "missing_gnu_tar_bin: offline aarch64 GNU tar 1.35 binary required for release-26c62 guest",
        })
        return None, gaps

    _reject_release_input_unsafe_path(gnu_tar_bin, role="gnu_tar_bin")
    tpath = gnu_tar_bin.resolve()
    if not tpath.is_file():
        gaps.append({"id": "gnu_tar_1_35", "path": str(tpath), "reason": "gnu_tar_bin_not_found"})
        return None, gaps

    try:
        tinfo = inspect_binary_header(tpath)
    except (IntegrityError, ArchitectureError) as exc:
        gaps.append({"id": "gnu_tar_1_35", "path": str(tpath), "reason": f"invalid_gnu_tar_elf: {exc}"})
        return None, gaps
    if tinfo.format != "elf" or tinfo.arch != "aarch64" or tinfo.bits != 64:
        gaps.append({
            "id": "gnu_tar_1_35",
            "path": str(tpath),
            "reason": f"gnu_tar_arch_mismatch: expected elf/aarch64/64, got {tinfo.as_dict()}",
        })
        return None, gaps

    actual_sha = sha256_file(tpath)
    if gnu_tar_sha256 is not None:
        exp = gnu_tar_sha256.strip().lower()
        if len(exp) != 64 or actual_sha != exp:
            gaps.append({
                "id": "gnu_tar_1_35",
                "path": str(tpath),
                "expected_sha256": exp,
                "actual_sha256": actual_sha,
                "reason": "gnu_tar_sha256_mismatch",
            })
            return None, gaps

    # Collect explicit shared library files (for dynamic GNU tar inside minimal initramfs)
    lib_files: dict[str, dict[str, object]] = {}
    for lp in gnu_tar_libs:
        _reject_release_input_unsafe_path(lp, role="gnu_tar_lib")
        rlp = lp.resolve()
        if not rlp.is_file():
            gaps.append({"id": f"gnu_tar_lib:{lp.name}", "path": str(rlp), "reason": "gnu_tar_lib_not_found"})
            continue
        lib_files[lp.name] = {"path": str(rlp), "sha256": sha256_file(rlp), "size": rlp.stat().st_size}

    for ldir in gnu_tar_lib_dirs:
        _reject_release_input_unsafe_path(ldir, role="gnu_tar_lib_dir")
        rdir = ldir.resolve()
        if not rdir.is_dir():
            gaps.append({"id": f"gnu_tar_lib_dir:{ldir}", "path": str(rdir), "reason": "gnu_tar_lib_dir_not_found"})
            continue
        for entry in sorted(rdir.iterdir()):
            if entry.is_file() and (".so" in entry.name):
                resolved_e = entry.resolve()
                lib_files[entry.name] = {"path": str(resolved_e), "sha256": sha256_file(resolved_e), "size": resolved_e.stat().st_size}

    if not tinfo.static_linked and not lib_files:
        gaps.append({
            "id": "gnu_tar_libs",
            "flag": "--gnu-tar-lib / --gnu-tar-lib-dir",
            "reason": "dynamic_gnu_tar_missing_shared_libs: dynamic ELF tar requires offline ld-linux-aarch64.so.1 + shared libs",
        })
        return None, gaps

    if gaps:
        return None, gaps

    return {
        "path": str(tpath),
        "sha256": actual_sha,
        "size": tpath.stat().st_size,
        "binary": tinfo.as_dict(),
        "libs": lib_files,
    }, []


def _collect_and_verify_xattr_tools_bundle(
    *,
    setfattr_bin: Path | None,
    setfattr_sha256: str | None,
    getfattr_bin: Path | None,
    getfattr_sha256: str | None,
    xattr_libs: tuple[Path, ...],
    xattr_lib_dirs: tuple[Path, ...],
    reused_libs: tuple[Path, ...] = (),
    reused_lib_dirs: tuple[Path, ...] = (),
) -> dict[str, object]:
    """Verify offline aarch64 setfattr + getfattr binaries & required dynamic libs (libc.so.6, ld-linux-aarch64.so.1)."""
    gaps: list[dict[str, object]] = []
    tools_verified: dict[str, dict[str, object]] = {}
    needs_dynamic_libs = False

    for tool_name, bin_path, exp_sha_raw in (
        ("setfattr", setfattr_bin, setfattr_sha256),
        ("getfattr", getfattr_bin, getfattr_sha256),
    ):
        if bin_path is None:
            gaps.append({
                "id": tool_name,
                "flag": f"--{tool_name}-bin",
                "reason": f"missing_{tool_name}_bin: offline aarch64 {tool_name} ELF required for synthetic xattr verification",
            })
            continue
        _reject_release_input_unsafe_path(bin_path, role=f"{tool_name}_bin")
        resolved = bin_path.resolve()
        if not resolved.is_file():
            gaps.append({"id": tool_name, "path": str(resolved), "reason": f"{tool_name}_bin_not_found"})
            continue
        try:
            binfo = inspect_binary_header(resolved)
        except (IntegrityError, ArchitectureError) as exc:
            gaps.append({"id": tool_name, "path": str(resolved), "reason": f"invalid_{tool_name}_elf: {exc}"})
            continue
        if binfo.format != "elf" or binfo.arch != "aarch64" or binfo.bits != 64:
            gaps.append({
                "id": tool_name,
                "path": str(resolved),
                "reason": f"{tool_name}_arch_mismatch: expected elf/aarch64/64, got {binfo.as_dict()}",
            })
            continue
        actual_sha = sha256_file(resolved)
        if exp_sha_raw is not None:
            exp = exp_sha_raw.strip().lower()
            if len(exp) != 64 or actual_sha != exp:
                gaps.append({
                    "id": tool_name,
                    "path": str(resolved),
                    "expected_sha256": exp,
                    "actual_sha256": actual_sha,
                    "reason": f"{tool_name}_sha256_mismatch",
                })
                continue
        if not binfo.static_linked:
            needs_dynamic_libs = True
        tools_verified[tool_name] = {
            "path": str(resolved),
            "sha256": actual_sha,
            "size": resolved.stat().st_size,
            "binary": binfo.as_dict(),
        }

    # Collect explicit xattr libs AND automatically reuse any supplied gnu-tar libs/lib-dirs
    lib_files: dict[str, dict[str, object]] = {}
    all_lib_paths = tuple(xattr_libs) + tuple(reused_libs)
    all_lib_dirs = tuple(xattr_lib_dirs) + tuple(reused_lib_dirs)

    for lp in all_lib_paths:
        _reject_release_input_unsafe_path(lp, role="xattr_lib")
        if not lp.exists():
            gaps.append({"id": f"xattr_lib:{lp.name}", "path": str(lp), "reason": "xattr_lib_not_found"})
            continue
        rlp = lp.resolve()
        if not rlp.is_file():
            gaps.append({"id": f"xattr_lib:{lp.name}", "path": str(rlp), "reason": "xattr_lib_not_regular_file"})
            continue
        lib_files.setdefault(lp.name, {"path": str(rlp), "sha256": sha256_file(rlp), "size": rlp.stat().st_size})

    for ldir in all_lib_dirs:
        _reject_release_input_unsafe_path(ldir, role="xattr_lib_dir")
        rdir = ldir.resolve()
        if not rdir.is_dir():
            gaps.append({"id": f"xattr_lib_dir:{ldir}", "path": str(rdir), "reason": "xattr_lib_dir_not_found"})
            continue
        for entry in sorted(rdir.iterdir()):
            if entry.is_file() and (".so" in entry.name):
                resolved_e = entry.resolve()
                lib_files.setdefault(
                    entry.name,
                    {"path": str(resolved_e), "sha256": sha256_file(resolved_e), "size": resolved_e.stat().st_size},
                )

    if needs_dynamic_libs or (setfattr_bin is None and getfattr_bin is None):
        has_ld = any(name == "ld-linux-aarch64.so.1" or name.startswith("ld-linux-aarch64.so") for name in lib_files)
        has_libc = "libc.so.6" in lib_files
        if needs_dynamic_libs and not has_ld:
            gaps.append({
                "id": "xattr_ld_linux",
                "flag": "--xattr-lib / --xattr-lib-dir",
                "expected_soname": "ld-linux-aarch64.so.1",
                "reason": "missing_ld_linux_aarch64_so_1: dynamically linked setfattr/getfattr requires /lib/ld-linux-aarch64.so.1",
            })
        if needs_dynamic_libs and not has_libc:
            gaps.append({
                "id": "xattr_libc",
                "flag": "--xattr-lib / --xattr-lib-dir",
                "expected_soname": "libc.so.6",
                "reason": "missing_libc_so_6: dynamically linked setfattr/getfattr requires libc.so.6",
            })

    ready = len(gaps) == 0 and "setfattr" in tools_verified and "getfattr" in tools_verified
    return {
        "ready": ready,
        "needs_dynamic_libs": needs_dynamic_libs,
        "verified": {
            "setfattr": tools_verified.get("setfattr"),
            "getfattr": tools_verified.get("getfattr"),
            "libs": lib_files,
        },
        "gaps": gaps,
    }


def parse_getfattr_hex_value(raw_val: str) -> str:
    """Normalize a single getfattr value (attr 2.5.2 -e hex, quoted text, or --only-values raw) into '0x<hex>'."""
    s = raw_val.strip()
    if s.startswith(("0x", "0X")):
        hex_part = s[2:]
        if not hex_part or len(hex_part) % 2 != 0:
            raise IntegrityError(f"Malformed hex xattr value from getfattr: {raw_val!r}")
        try:
            bytes.fromhex(hex_part)
        except ValueError as exc:
            raise IntegrityError(f"Invalid hex digits in getfattr value: {raw_val!r}") from exc
        return "0x" + hex_part.lower()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        return "0x" + inner.encode("utf-8").hex()
    return "0x" + s.encode("utf-8").hex()


def parse_getfattr_output(text: str) -> dict[str, str]:
    """Parse attr 2.5.2 getfattr -h -d -e hex --absolute-names output into {name: '0x<hex>'}."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = parse_getfattr_hex_value(v)
    return out


def audit_release_26c62_population_inputs(
    *,
    release_dir: Path,
    system_cryptex_image: Path | None,
    app_cryptex_image: Path | None,
    recipe_path: Path | None,
    data_overlay_tar: Path | None,
    data_overlay_sha256: str | None,
    project_overlay_tar: Path | None,
    project_overlay_sha256: str | None,
    gnu_tar_bin: Path | None,
    gnu_tar_sha256: str | None,
    gnu_tar_libs: tuple[Path, ...],
    gnu_tar_lib_dirs: tuple[Path, ...],
) -> dict[str, object]:
    """Strictly verify ALL real 26C62 volume population inputs (ZERO synthetic fallback!)."""
    specs = load_pinned_26c62_spec(release_dir)
    gaps: list[dict[str, object]] = []
    verified: dict[str, object] = {}

    # 1) Pinned Cryptex1,SystemOS & Cryptex1,AppOS images
    for label, arg_path, comp_key in (
        ("system_cryptex_image", system_cryptex_image, "Cryptex1,SystemOS"),
        ("app_cryptex_image", app_cryptex_image, "Cryptex1,AppOS"),
    ):
        pin = specs[comp_key]
        exp_sha = str(pin["plain_sha256"] or pin["sha256"])
        exp_bytes = int(pin["plain_bytes"] or pin["bytes"])
        exp_file = str(pin["plain"] or pin["file"])

        if arg_path is None:
            gaps.append({
                "id": comp_key,
                "flag": f"--{label.replace('_', '-')}",
                "expected_file": exp_file,
                "expected_sha256": exp_sha,
                "expected_bytes": exp_bytes,
                "reason": f"missing_{label}",
            })
            continue

        _reject_release_input_unsafe_path(arg_path, role=label)
        rp = arg_path.resolve()
        if not rp.is_file():
            gaps.append({
                "id": comp_key,
                "path": str(rp),
                "expected_sha256": exp_sha,
                "expected_bytes": exp_bytes,
                "reason": f"{label}_not_found",
            })
            continue

        st = os.stat(rp)
        actual_sha = sha256_file(rp)
        if st.st_size != exp_bytes or actual_sha != exp_sha:
            gaps.append({
                "id": comp_key,
                "path": str(rp),
                "expected_sha256": exp_sha,
                "actual_sha256": actual_sha,
                "expected_bytes": exp_bytes,
                "actual_bytes": st.st_size,
                "reason": "sha256_or_size_mismatch",
            })
            continue
        verified[comp_key] = {"path": str(rp), "sha256": actual_sha, "bytes": st.st_size}

    # 2) Overlay TARs (Data + Project) and/or official desktop_recipe TOML
    has_recipe = False
    if recipe_path is not None:
        _reject_release_input_unsafe_path(recipe_path, role="recipe")
        rpath = recipe_path.resolve()
        if not rpath.is_file():
            gaps.append({"id": "recipe", "path": str(rpath), "reason": "recipe_not_found"})
        else:
            try:
                rec = tomllib.loads(rpath.read_text(encoding="utf-8"))
                if rec.get("project_mounts") or any(i.get("volume") == "Project" for i in rec.get("file", [])):
                    validate_project_mounts_via_official(release_dir, rec)
                verified["recipe"] = {"path": str(rpath), "sha256": sha256_file(rpath), "settings": rec.get("settings", {})}
                has_recipe = True
            except Exception as exc:
                gaps.append({"id": "recipe", "path": str(rpath), "reason": f"invalid_recipe: {exc}"})

    for ov_key, ov_path, ov_sha in (
        ("data_overlay_tar", data_overlay_tar, data_overlay_sha256),
        ("project_overlay_tar", project_overlay_tar, project_overlay_sha256),
    ):
        if ov_path is None:
            if not has_recipe:
                gaps.append({
                    "id": ov_key,
                    "flag": f"--{ov_key.replace('_', '-')}",
                    "reason": f"missing_{ov_key}: supply --{ov_key.replace('_', '-')} (or --recipe with --originals-tar)",
                })
            continue
        _reject_release_input_unsafe_path(ov_path, role=ov_key)
        rp = ov_path.resolve()
        if not rp.is_file():
            gaps.append({"id": ov_key, "path": str(rp), "reason": f"{ov_key}_not_found"})
            continue
        try:
            with tarfile.open(rp, "r") as tf:
                names = tf.getnames()
        except Exception as exc:
            gaps.append({"id": ov_key, "path": str(rp), "reason": f"invalid_tar_archive: {exc}"})
            continue
        act_sha = sha256_file(rp)
        if ov_sha is not None:
            exp = ov_sha.strip().lower()
            if len(exp) != 64 or act_sha != exp:
                gaps.append({
                    "id": ov_key,
                    "path": str(rp),
                    "expected_sha256": exp,
                    "actual_sha256": act_sha,
                    "reason": "sha256_mismatch",
                })
                continue
        verified[ov_key] = {"path": str(rp), "sha256": act_sha, "bytes": rp.stat().st_size, "member_count": len(names)}

    # 3) Offline GNU tar 1.35 + shared libs
    gtar_info, gtar_gaps = _collect_and_verify_gnu_tar_bundle(
        gnu_tar_bin, gnu_tar_sha256, gnu_tar_libs, gnu_tar_lib_dirs
    )
    if gtar_gaps:
        gaps.extend(gtar_gaps)
    elif gtar_info is not None:
        verified["gnu_tar"] = gtar_info

    return {"ready": len(gaps) == 0, "verified": verified, "gaps": gaps}


def _detect_disk_geometry_from_base_disk(release_dir: Path, base_disk: Path) -> tuple[int, tuple[int, int], tuple[int, int]]:
    """Infer & verify exact GPT geometry (synthetic compact OR official >= 64 GiB e.g. 120740 MiB) read-only."""
    logical = base_disk.stat().st_size
    if logical <= 0 or logical % MIB != 0:
        raise IntegrityError(f"Base system disk size must be a positive whole MiB, got {logical}")
    isc_w = (MIB, ISC_BYTES)
    main_size = logical - MIB - ISC_BYTES - MIB
    if main_size < 256 * MIB:
        raise IntegrityError(f"Base system disk too small for iSC + Main containers: {logical} bytes")
    main_w = (MIB + ISC_BYTES, main_size)
    if logical >= 64 * 1024 * MIB - 16 * MIB:
        off_log, off_isc, off_main = official_release_disk_geometry(release_dir, logical // MIB)
        if (off_log, off_isc, off_main) != (logical, isc_w, main_w):
            raise IntegrityError("Base system disk geometry mismatch against official system_disk.geometry()")
    return logical, isc_w, main_w


_MOUNT_APFS_RE = re.compile(
    r'^mount\s+-t\s+apfs\s+-o\s+(readwrite|ro),vol=(\d+)\s+"?([^"\s]+)"?\s+(\S+)'
)
_UMOUNT_RE = re.compile(r'^umount\s+(\S+)')


def _classify_apfs_device_token(dev_token: str) -> str:
    if "MAIN_DEV" in dev_token or "MAIN_BN" in dev_token:
        return "main"
    if "PROJ_DEV" in dev_token or "PROJ_BN" in dev_token:
        return "project"
    if "SYSOS_BN" in dev_token:
        return "sysos_cryptex"
    if "APPOS_BN" in dev_token:
        return "appos_cryptex"
    return dev_token


def assert_serial_apfs_mounts(script_text: str, *, mode: str) -> None:
    """Strictly verify generated guest /init scripts NEVER mount two RW volumes on the same APFS container
    simultaneously, enforce serial RO verification, and cleanly unmount in reverse order.

    Modes:
    - 'synthetic-write': strictly 1 active APFS mount at a time (mount -> write -> sync -> umount -> next).
    - 'synthetic-ro' / 'release-ro': strictly 1 active RO APFS mount at a time (no readwrite allowed).
    - 'release-write': at most 1 RW mount on 'main' at a time; Preboot (vol=2) RW MUST unmount before Data (vol=1) RW;
      when System (vol=0) RO is co-mounted with Data (vol=1) RW on 'main', Data RW mounts FIRST and System RO unmounts FIRST.
    """
    if mode not in ("synthetic-write", "synthetic-ro", "release-write", "release-ro"):
        raise ValueError(f"Unsupported serial mount audit mode: {mode!r}")

    active: list[tuple[str, str, str, int]] = []  # stack of (mountpoint, container, rw_or_ro, vol)
    last_was_sync = False

    for lineno, raw in enumerate(script_text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "sync":
            last_was_sync = True
            continue

        m = _MOUNT_APFS_RE.match(line)
        if m:
            rw_mode, vol_s, dev_tok, mp = m.group(1), m.group(2), m.group(3), m.group(4)
            vol = int(vol_s)
            container = _classify_apfs_device_token(dev_tok)

            if mode in ("synthetic-ro", "release-ro"):
                if rw_mode != "ro":
                    raise IntegrityError(f"Line {lineno}: RO guest must not mount {mp} as {rw_mode}")
                if active:
                    raise IntegrityError(
                        f"Line {lineno}: RO guest must mount strictly serially; {active[-1]} still mounted before {mp}"
                    )
            elif mode == "synthetic-write":
                if active:
                    raise IntegrityError(
                        f"Line {lineno}: synthetic write guest must mount strictly serially (one volume at a time); "
                        f"{active[-1]} still mounted before {container}:vol={vol} ({mp})"
                    )
            elif mode == "release-write":
                if rw_mode == "readwrite":
                    same_rw = [a for a in active if a[1] == container and a[2] == "readwrite"]
                    if same_rw:
                        raise IntegrityError(
                            f"Line {lineno}: forbidden simultaneous RW mounts on container {container!r}: "
                            f"{same_rw} still mounted before vol={vol} ({mp})"
                        )
                    same_any = [a for a in active if a[1] == container]
                    if same_any:
                        raise IntegrityError(
                            f"Line {lineno}: container {container!r} already has active mount {same_any} before RW vol={vol}"
                        )
                else:
                    # RO mount on main in release-write is ONLY allowed for System (vol=0) AFTER Data (vol=1) RW!
                    if container == "main":
                        main_active = [a for a in active if a[1] == "main"]
                        if not (vol == 0 and len(main_active) == 1 and main_active[0][2] == "readwrite" and main_active[0][3] == 1):
                            raise IntegrityError(
                                f"Line {lineno}: release-write main RO mount must mount System vol=0 ONLY after Data vol=1 RW; "
                                f"got vol={vol} with active={main_active}"
                            )

            active.append((mp, container, rw_mode, vol))
            last_was_sync = False
            continue

        u = _UMOUNT_RE.match(line)
        if u:
            mp = u.group(1)
            matches = [idx for idx, a in enumerate(active) if a[0] == mp]
            if not matches:
                raise IntegrityError(f"Line {lineno}: umount {mp} without matching active APFS mount")
            idx = matches[-1]
            entry = active[idx]
            if mode == "synthetic-write" and not last_was_sync:
                raise IntegrityError(f"Line {lineno}: synthetic-write must run sync immediately before umount {mp}")
            # Enforce LIFO reverse-order unmount on same container (e.g. /in/os vol=0 before /mnt/data vol=1)
            same_container_after = [a for a in active[idx + 1:] if a[1] == entry[1]]
            if same_container_after:
                raise IntegrityError(
                    f"Line {lineno}: non-reverse-order umount on container {entry[1]!r}: "
                    f"tried to unmount {entry} while {same_container_after} still mounted"
                )
            active.pop(idx)
            continue

        last_was_sync = False

    if active:
        raise IntegrityError(f"Unclosed APFS mounts at end of {mode} /init script: {active}")


def _render_stage4_write_init_script(specs: tuple[PopulatedVolumeSpec, ...]) -> bytes:
    """Render Guest #1 /init for --mode synthetic (STRICTLY SERIAL + real /usr/bin/setfattr!)."""
    lines: list[str] = [
        "#!/bin/busybox sh",
        "set -u",
        "export PATH=/usr/bin:/bin:/sbin:/usr/sbin",
        "export LD_LIBRARY_PATH=/lib:/lib/aarch64-linux-gnu:/usr/lib:/usr/lib/aarch64-linux-gnu",
        "mount -t proc proc /proc",
        "mount -t sysfs sysfs /sys",
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true",
        "fail() { echo \"STAGE4-POP-WRITE-STATUS FAIL $1\"; sync; poweroff -f; exit 1; }",
        "echo \"STAGE4-POP-EVENT ROLE write-population-guest\"",
        "insmod /lib/modules/apfs.ko || fail insmod-apfs",
        "MODVER=$(cat /sys/module/apfs/version 2>/dev/null || echo unknown)",
        "echo \"STAGE4-POP-EVENT APFS_MODULE_VERSION $MODVER\"",
        "case \"$MODVER\" in *0.3.18*) fail forbidden-distro-apfs ;; esac",
        "/usr/bin/setfattr --version >/dev/null 2>&1 || fail setfattr-missing",
        "find_dev() {",
        "  for s in /sys/block/vd*/serial; do",
        "    [ -r \"$s\" ] || continue",
        "    if [ \"$(cat \"$s\")\" = \"$1\" ]; then",
        "      d=$(basename \"$(dirname \"$s\")\")",
        "      echo \"/dev/$d\"; return 0",
        "    fi",
        "  done; return 1",
        "}",
        f"MAIN_DEV=$(find_dev {MAIN_SERIAL}) || fail find-main-dev",
        f"PROJ_DEV=$(find_dev {PROJECT_SERIAL}) || fail find-proj-dev",
        "mkdir -p /mnt/preboot /mnt/data /mnt/project",
    ]
    # STRICTLY SERIAL: never mount two volumes on the same container simultaneously!
    for spec in specs:
        mp = f"/mnt/{spec.key}"
        dev = "$MAIN_DEV" if spec.container == "main" else "$PROJ_DEV"
        lines.append(f"# Serial RW population for {spec.volume_name} ({spec.container} vol={spec.vol_index})")
        lines.append(f"mount -t apfs -o readwrite,vol={spec.vol_index} \"{dev}\" {mp} || fail mount-{spec.key}-rw")
        for d in spec.dirs:
            full = shlex.quote(f"{mp}/{d.path}")
            lines.append(f"mkdir -p {full} || fail mkdir-{spec.key}")
            lines.append(f"chmod {oct(d.mode)[2:]} {full} || fail chmod-dir-{spec.key}")
            lines.append(f"chown {d.uid}:{d.gid} {full} || fail chown-dir-{spec.key}")
            for xk, xv in d.xattrs:
                lines.append(
                    f"/usr/bin/setfattr -n {shlex.quote(xk)} -v 0x{xv.hex()} {full} || fail setxattr-dir-{spec.key}"
                )
        for idx, f in enumerate(spec.files):
            src = shlex.quote(f"/payload/{spec.key}/{idx}.bin")
            full = shlex.quote(f"{mp}/{f.path}")
            lines.append(f"cp {src} {full} || fail write-{spec.key}")
            lines.append(f"chmod {oct(f.mode)[2:]} {full} || fail chmod-file-{spec.key}")
            lines.append(f"chown {f.uid}:{f.gid} {full} || fail chown-file-{spec.key}")
            for xk, xv in f.xattrs:
                lines.append(
                    f"/usr/bin/setfattr -n {shlex.quote(xk)} -v 0x{xv.hex()} {full} || fail setxattr-file-{spec.key}"
                )
        for s in spec.symlinks:
            full = shlex.quote(f"{mp}/{s.path}")
            lines.append(f"ln -s {shlex.quote(s.target)} {full} || fail symlink-{spec.key}")
            lines.append(f"chown -h {s.uid}:{s.gid} {full} || fail chown-symlink-{spec.key}")
        for h in spec.hardlinks:
            lines.append(
                f"ln {shlex.quote(f'{mp}/{h.target_path}')} {shlex.quote(f'{mp}/{h.path}')} || fail hardlink-{spec.key}"
            )
        lines.append("sync")
        lines.append(f"umount {mp} || fail umount-{spec.key}")
    lines += [
        "sync",
        "echo \"STAGE4-POP-WRITE-STATUS OK volumes=preboot,data,project\"",
        "poweroff -f",
    ]
    script = "\n".join(lines) + "\n"
    assert_serial_apfs_mounts(script, mode="synthetic-write")
    return script.encode("utf-8")


def _render_stage4_ro_verify_init_script(specs: tuple[PopulatedVolumeSpec, ...]) -> bytes:
    """Render Guest #2 RO-verify /init for --mode synthetic (STRICTLY SERIAL + real /usr/bin/getfattr!)."""
    lines: list[str] = [
        "#!/bin/busybox sh",
        "set -u",
        "export PATH=/usr/bin:/bin:/sbin:/usr/sbin",
        "export LD_LIBRARY_PATH=/lib:/lib/aarch64-linux-gnu:/usr/lib:/usr/lib/aarch64-linux-gnu",
        "mount -t proc proc /proc",
        "mount -t sysfs sysfs /sys",
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true",
        "fail() { echo \"STAGE4-POP-RO-STATUS FAIL $1\"; poweroff -f; exit 1; }",
        "echo \"STAGE4-POP-EVENT ROLE ro-verify-guest\"",
        "insmod /lib/modules/apfs.ko || fail insmod-apfs",
        "MODVER=$(cat /sys/module/apfs/version 2>/dev/null || echo unknown)",
        "echo \"STAGE4-POP-EVENT APFS_MODULE_VERSION $MODVER\"",
        "case \"$MODVER\" in *0.3.18*) fail forbidden-distro-apfs ;; esac",
        "/usr/bin/getfattr --version >/dev/null 2>&1 || fail getfattr-missing",
        "find_dev() {",
        "  for s in /sys/block/vd*/serial; do",
        "    [ -r \"$s\" ] || continue",
        "    if [ \"$(cat \"$s\")\" = \"$1\" ]; then",
        "      basename \"$(dirname \"$s\")\"; return 0",
        "    fi",
        "  done; return 1",
        "}",
        f"MAIN_BN=$(find_dev {MAIN_SERIAL}) || fail find-main-dev",
        f"PROJ_BN=$(find_dev {PROJECT_SERIAL}) || fail find-proj-dev",
        "MAIN_RO=$(cat \"/sys/block/$MAIN_BN/ro\" 2>/dev/null || echo 0)",
        "PROJ_RO=$(cat \"/sys/block/$PROJ_BN/ro\" 2>/dev/null || echo 0)",
        "echo \"STAGE4-POP-EVENT BLOCK_RO main=$MAIN_RO project=$PROJ_RO\"",
        "[ \"$MAIN_RO\" = \"1\" ] || fail main-not-ro",
        "[ \"$PROJ_RO\" = \"1\" ] || fail project-not-ro",
        "mkdir -p /mnt/system /mnt/preboot /mnt/data /mnt/project",
        "scan_tree() {",
        "  key=\"$1\"; root=\"$2\"; scope=\"$3\"",
        "  (",
        "    cd \"$root\" || exit 1",
        "    if [ -f .project-mounts ] && [ \"$key\" = \"project\" ]; then",
        "      meta=\"$(stat -c '%a|%u|%g|%h|%i' .project-mounts)\"",
        "      extra=\"$(sha256sum .project-mounts | awk '{print $1}')\"",
        "      echo \"STAGE4-POP-ENTRY ${key}|.project-mounts|file|${meta}|${extra}\"",
        "    fi",
        "    [ -d \"$scope\" ] || exit 2",
        "    find \"$scope\" | sort | while IFS= read -r p; do",
        "      if [ -L \"$p\" ]; then kind=symlink; extra=\"$(readlink \"$p\")\"",
        "      elif [ -d \"$p\" ]; then kind=dir; extra=\"-\"",
        "      elif [ -f \"$p\" ]; then kind=file; extra=\"$(sha256sum \"$p\" | awk '{print $1}')\"",
        "      else kind=other; extra=\"-\"; fi",
        "      meta=\"$(stat -c '%a|%u|%g|%h|%i' \"$p\")\"",
        "      echo \"STAGE4-POP-ENTRY ${key}|${p}|${kind}|${meta}|${extra}\"",
        "      xout=$(/usr/bin/getfattr -h -d -e hex --absolute-names -m '^(osx\\.|trusted\\.apfs\\.archive_flags)' \"$p\") || exit 3",
        "      if [ -n \"$xout\" ]; then",
        "        printf '%s\\n' \"$xout\" | while IFS= read -r xl; do",
        "          case \"$xl\" in *=0x*) echo \"STAGE4-POP-XATTR ${key}|${p}|${xl}\" ;; esac",
        "        done",
        "      fi",
        "    done",
        "  ) || fail \"scan-$key\"",
        "}",
        "# STRICTLY SERIAL RO VERIFICATION: one volume mounted at a time",
        "mount -t apfs -o ro,vol=0 \"/dev/$MAIN_BN\" /mnt/system || fail mount-system-ro",
        "umount /mnt/system || fail umount-system",
        "mount -t apfs -o ro,vol=2 \"/dev/$MAIN_BN\" /mnt/preboot || fail mount-preboot-ro",
        "scan_tree preboot /mnt/preboot Stage4Synthetic",
        "umount /mnt/preboot || fail umount-preboot",
        "mount -t apfs -o ro,vol=1 \"/dev/$MAIN_BN\" /mnt/data || fail mount-data-ro",
        "scan_tree data /mnt/data Stage4Synthetic",
        "umount /mnt/data || fail umount-data",
        "mount -t apfs -o ro,vol=0 \"/dev/$PROJ_BN\" /mnt/project || fail mount-project-ro",
        "scan_tree project /mnt/project Stage4Synthetic",
        "umount /mnt/project || fail umount-project",
        "echo \"STAGE4-POP-RO-STATUS OK volumes=system,preboot,data,project\"",
        "poweroff -f",
    ]
    script = "\n".join(lines) + "\n"
    assert_serial_apfs_mounts(script, mode="synthetic-ro")
    return script.encode("utf-8")


def _render_release_26c62_write_init_script(*, seed_user: str, seed_templates: str) -> bytes:
    """Render Guest #1 /init for REAL --mode release-26c62 using official system-cryptex.sh, data-template.sh, and GNU tar 1.35."""
    lines = [
        "#!/bin/busybox sh",
        "set -euo pipefail",
        "export PATH=/usr/bin:/bin:/sbin:/usr/sbin",
        "export LD_LIBRARY_PATH=/lib:/lib/aarch64-linux-gnu:/usr/lib:/usr/lib/aarch64-linux-gnu",
        OFFICIAL_TAR_OPTIONS_EXPORT,
        "mount -t proc proc /proc",
        "mount -t sysfs sysfs /sys",
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true",
        "fail() { echo \"STAGE4-REL-WRITE-STATUS FAIL $1\"; sync; poweroff -f; exit 1; }",
        "echo \"STAGE4-REL-EVENT ROLE release-26c62-write-guest\"",
        "insmod /lib/modules/apfs.ko || fail insmod-apfs",
        "MODVER=$(cat /sys/module/apfs/version 2>/dev/null || echo unknown)",
        "echo \"STAGE4-REL-EVENT APFS_MODULE_VERSION $MODVER\"",
        "case \"$MODVER\" in *0.3.18*) fail forbidden-distro-apfs ;; esac",
        "/usr/bin/tar --version | head -n 1 | sed 's/^/STAGE4-REL-EVENT GNU_TAR /' || fail gnu-tar-check",
        "find_dev() {",
        "  for s in /sys/block/vd*/serial; do",
        "    [ -r \"$s\" ] || continue",
        "    if [ \"$(cat \"$s\")\" = \"$1\" ]; then",
        "      basename \"$(dirname \"$s\")\"; return 0",
        "    fi",
        "  done; return 1",
        "}",
        f"MAIN_BN=$(find_dev {MAIN_SERIAL}) || fail find-main-dev",
        f"PROJ_BN=$(find_dev {PROJECT_SERIAL}) || fail find-proj-dev",
        f"SYSOS_BN=$(find_dev {SYSOS_CRYPTEX_SERIAL}) || fail find-sysos-cryptex",
        f"APPOS_BN=$(find_dev {APPOS_CRYPTEX_SERIAL}) || fail find-appos-cryptex",
        f"DATAOVL_BN=$(find_dev {DATA_OVERLAY_SERIAL}) || fail find-data-overlay",
        f"PROJOVL_BN=$(find_dev {PROJ_OVERLAY_SERIAL}) || fail find-project-overlay",
        "# Verify all 4 input drives are strictly read-only at kernel block layer",
        "for b in \"$SYSOS_BN\" \"$APPOS_BN\" \"$DATAOVL_BN\" \"$PROJOVL_BN\"; do",
        "  [ \"$(cat /sys/block/$b/ro)\" = \"1\" ] || fail \"input-not-ro-$b\"",
        "done",
        "mkdir -p /mnt/preboot /mnt/data /mnt/project /in/os /in/app",
        "# 1) Preboot (vol=2): run official image/system-cryptex.sh with busybox sh -eo pipefail",
        "mount -t apfs -o readwrite,vol=2 \"/dev/$MAIN_BN\" /mnt/preboot || fail mount-preboot-rw",
        "mount -t apfs -o ro,vol=0 \"/dev/$SYSOS_BN\" /in/os || fail mount-sysos-cryptex-ro",
        "mount -t apfs -o ro,vol=0 \"/dev/$APPOS_BN\" /in/app || fail mount-appos-cryptex-ro",
        "(cd /mnt/preboot && PART=preboot IN_SYSTEM=0 /bin/busybox sh -eo pipefail /scripts/system-cryptex.sh) || fail system-cryptex-sh",
        "sync",
        "umount /in/app || fail umount-app-cryptex",
        "umount /in/os || fail umount-os-cryptex",
        "umount /mnt/preboot || fail umount-preboot",
        "# 2) Data (vol=1): mount Data (vol=1) RW FIRST, then System (vol=0) RO on same disk; reverse-order unmount!",
        "mount -t apfs -o readwrite,vol=1 \"/dev/$MAIN_BN\" /mnt/data || fail mount-data-rw",
        "mount -t apfs -o ro,vol=0 \"/dev/$MAIN_BN\" /in/os || fail mount-system-ro-for-data",
        f"export SEED_USER={shlex.quote(seed_user)}",
        f"export SEED_TEMPLATES={shlex.quote(seed_templates)}",
        "export overlay=\"/dev/$DATAOVL_BN\"",
        "(cd /mnt/data && /bin/busybox sh -eo pipefail /scripts/data-template.sh) || fail data-template-sh",
        "sync",
        "umount /in/os || fail umount-system-ro",
        "umount /mnt/data || fail umount-data",
        "# 3) Project (vol=0): extract official Project overlay tar with GNU tar --xattrs",
        "mount -t apfs -o readwrite,vol=0 \"/dev/$PROJ_BN\" /mnt/project || fail mount-project-rw",
        "(cd /mnt/project && /usr/bin/tar -xpf \"/dev/$PROJOVL_BN\") || fail project-tar-extract",
        "sync",
        "umount /mnt/project || fail umount-project",
        "sync",
        "echo \"STAGE4-REL-WRITE-STATUS OK volumes=preboot,data,project\"",
        "poweroff -f",
    ]
    script = "\n".join(lines) + "\n"
    assert_serial_apfs_mounts(script, mode="release-write")
    return script.encode("utf-8")


def _first_tar_payload_member(tar_path: Path) -> str | None:
    """Return the first non-directory member in TAR_PATH (matching official build_volumes.py:165 --starting-file)."""
    with tarfile.open(tar_path, "r") as tf:
        for member in tf.getmembers():
            if not member.isdir():
                return member.name
    return None


def _render_release_26c62_ro_verify_init_script(*, data_starting_file: str | None = None) -> bytes:
    """Render Guest #2 RO-verify /init for REAL --mode release-26c62 (STRICTLY SERIAL RO mount -> verify -> umount)."""
    data_diff_cmd = (
        f'(cd /mnt/data && /usr/bin/tar -df "/dev/$DATAOVL_BN" --starting-file={shlex.quote(data_starting_file)}) || fail data-tar-diff'
        if data_starting_file
        else '(cd /mnt/data && /usr/bin/tar -tf "/dev/$DATAOVL_BN" >/dev/null) || fail data-tar-list'
    )
    lines = [
        "#!/bin/busybox sh",
        "set -euo pipefail",
        "export PATH=/usr/bin:/bin:/sbin:/usr/sbin",
        "export LD_LIBRARY_PATH=/lib:/lib/aarch64-linux-gnu:/usr/lib:/usr/lib/aarch64-linux-gnu",
        OFFICIAL_TAR_OPTIONS_EXPORT,
        "mount -t proc proc /proc",
        "mount -t sysfs sysfs /sys",
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true",
        "fail() { echo \"STAGE4-REL-RO-STATUS FAIL $1\"; poweroff -f; exit 1; }",
        "echo \"STAGE4-REL-EVENT ROLE release-26c62-ro-verify-guest\"",
        "insmod /lib/modules/apfs.ko || fail insmod-apfs",
        "MODVER=$(cat /sys/module/apfs/version 2>/dev/null || echo unknown)",
        "echo \"STAGE4-REL-EVENT APFS_MODULE_VERSION $MODVER\"",
        "case \"$MODVER\" in *0.3.18*) fail forbidden-distro-apfs ;; esac",
        "find_dev() {",
        "  for s in /sys/block/vd*/serial; do",
        "    [ -r \"$s\" ] || continue",
        "    if [ \"$(cat \"$s\")\" = \"$1\" ]; then",
        "      basename \"$(dirname \"$s\")\"; return 0",
        "    fi",
        "  done; return 1",
        "}",
        f"MAIN_BN=$(find_dev {MAIN_SERIAL}) || fail find-main-dev",
        f"PROJ_BN=$(find_dev {PROJECT_SERIAL}) || fail find-proj-dev",
        f"DATAOVL_BN=$(find_dev {DATA_OVERLAY_SERIAL}) || fail find-data-overlay",
        f"PROJOVL_BN=$(find_dev {PROJ_OVERLAY_SERIAL}) || fail find-project-overlay",
        "MAIN_RO=$(cat \"/sys/block/$MAIN_BN/ro\")",
        "PROJ_RO=$(cat \"/sys/block/$PROJ_BN/ro\")",
        "DATAOVL_RO=$(cat \"/sys/block/$DATAOVL_BN/ro\")",
        "PROJOVL_RO=$(cat \"/sys/block/$PROJOVL_BN/ro\")",
        "echo \"STAGE4-REL-EVENT BLOCK_RO main=$MAIN_RO project=$PROJ_RO dataovl=$DATAOVL_RO projovl=$PROJOVL_RO\"",
        "[ \"$MAIN_RO\" = \"1\" ] && [ \"$PROJ_RO\" = \"1\" ] && [ \"$DATAOVL_RO\" = \"1\" ] && [ \"$PROJOVL_RO\" = \"1\" ] || fail block-not-ro",
        "mkdir -p /mnt/system /mnt/preboot /mnt/data /mnt/project",
        "# STRICTLY SERIAL RO VERIFICATION: one volume mounted at a time",
        "mount -t apfs -o ro,vol=0 \"/dev/$MAIN_BN\" /mnt/system || fail mount-system-ro",
        "umount /mnt/system || fail umount-system",
        "mount -t apfs -o ro,vol=2 \"/dev/$MAIN_BN\" /mnt/preboot || fail mount-preboot-ro",
        "test -d /mnt/preboot/Cryptexes/OS/System/Library/dyld || fail preboot-missing-os-dyld",
        "test -d /mnt/preboot/Cryptexes/App || fail preboot-missing-app",
        "umount /mnt/preboot || fail umount-preboot",
        "mount -t apfs -o ro,vol=1 \"/dev/$MAIN_BN\" /mnt/data || fail mount-data-ro",
        "test -d /mnt/data/private/var/db/dslocal/nodes/Default/users || fail data-missing-dslocal",
        "test -d /mnt/data/Library/Apple || fail data-missing-library-apple",
        "test -d /mnt/data/Users && test -d /mnt/data/Volumes && test -d /mnt/data/private/var || fail data-missing-roots",
        data_diff_cmd,
        "umount /mnt/data || fail umount-data",
        "mount -t apfs -o ro,vol=0 \"/dev/$PROJ_BN\" /mnt/project || fail mount-project-ro",
        "(cd /mnt/project && /usr/bin/tar -df \"/dev/$PROJOVL_BN\" && test -f .project-mounts) || fail project-tar-diff",
        "umount /mnt/project || fail umount-project",
        "echo \"STAGE4-REL-RO-STATUS OK volumes=system,preboot,data,project\"",
        "poweroff -f",
    ]
    script = "\n".join(lines) + "\n"
    assert_serial_apfs_mounts(script, mode="release-ro")
    return script.encode("utf-8")


def build_stage4_initramfs(
    bundle,
    specs: tuple[PopulatedVolumeSpec, ...],
    output_path: Path,
    *,
    role: str,
    xattr_tools: dict[str, object] | None = None,
    readonly_roots: tuple[Path, ...],
) -> dict[str, object]:
    """Build unprivileged cpio+gzip initramfs for --mode synthetic (packing real setfattr/getfattr + ARM64 ELF PT_INTERP libs)."""
    if role not in ("write", "ro"):
        raise ValueError(f"Unsupported Stage 4 initramfs role: {role!r}")

    chunks: list[bytes] = []
    members: list[str] = []
    ino = 1

    def add_dir(name: str, mode: int = 0o755) -> None:
        nonlocal ino
        chunks.append(_newc_entry(name, stat.S_IFDIR | mode, b"", ino))
        members.append(name)
        ino += 1

    def add_file(name: str, data: bytes, mode: int = 0o644) -> None:
        nonlocal ino
        chunks.append(_newc_entry(name, stat.S_IFREG | mode, data, ino))
        members.append(name)
        ino += 1

    def add_symlink(name: str, target: str) -> None:
        nonlocal ino
        chunks.append(_newc_entry(name, stat.S_IFLNK | 0o777, target.encode("utf-8"), ino))
        members.append(name)
        ino += 1

    for d in ("bin", "sbin", "usr", "usr/bin", "dev", "proc", "sys", "mnt", "lib", "lib/modules", "lib/aarch64-linux-gnu", "payload"):
        add_dir(d)
    add_file("bin/busybox", bundle.busybox_path.read_bytes(), 0o755)
    for alias in (
        "sh", "mount", "umount", "insmod", "mkdir", "cp", "chmod", "chown", "ln",
        "sync", "poweroff", "find", "sort", "stat", "readlink", "sha256sum",
        "awk", "cat", "basename", "dirname", "printf",
    ):
        add_symlink(f"bin/{alias}", "busybox")
    add_file("lib/modules/apfs.ko", bundle.apfs_ko_path.read_bytes(), 0o644)

    # Pack verified offline setfattr / getfattr + ARM64 ELF PT_INTERP dynamic loader & libc.so.6
    if isinstance(xattr_tools, dict):
        sf = xattr_tools.get("setfattr")
        gf = xattr_tools.get("getfattr")
        if isinstance(sf, dict) and sf.get("path"):
            add_file("usr/bin/setfattr", Path(str(sf["path"])).read_bytes(), 0o755)
        if isinstance(gf, dict) and gf.get("path"):
            add_file("usr/bin/getfattr", Path(str(gf["path"])).read_bytes(), 0o755)
        libs = xattr_tools.get("libs", {})
        if isinstance(libs, dict):
            for lib_name, lib_meta in sorted(libs.items()):
                lib_bytes = Path(str(lib_meta["path"])).read_bytes()
                if lib_name.startswith("ld-linux"):
                    add_file(f"lib/{lib_name}", lib_bytes, 0o755)
                    add_symlink(f"lib/aarch64-linux-gnu/{lib_name}", f"../{lib_name}")
                else:
                    add_file(f"lib/aarch64-linux-gnu/{lib_name}", lib_bytes, 0o755)
                    add_symlink(f"lib/{lib_name}", f"aarch64-linux-gnu/{lib_name}")

    if role == "write":
        for spec in specs:
            add_dir(f"payload/{spec.key}")
            for idx, f in enumerate(spec.files):
                add_file(f"payload/{spec.key}/{idx}.bin", f.content, 0o644)
        init_bytes = _render_stage4_write_init_script(specs)
    else:
        init_bytes = _render_stage4_ro_verify_init_script(specs)

    add_file("init", init_bytes, 0o755)
    chunks.append(_newc_entry("TRAILER!!!", 0, b"", 0))

    raw_cpio = b"".join(chunks)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=0) as gz:
        gz.write(raw_cpio)
    gz_bytes = gz_buf.getvalue()
    atomic_write_bytes(output_path, gz_bytes, mode=0o600, readonly_roots=readonly_roots)
    return {"path": str(output_path), "size_bytes": len(gz_bytes), "sha256": sha256_bytes(gz_bytes), "member_count": len(members), "members": members}


def build_release_26c62_initramfs(
    *,
    release_dir: Path,
    bundle,
    gnu_tar_info: dict[str, object],
    output_path: Path,
    role: str,
    seed_user: str,
    seed_templates: str,
    data_starting_file: str | None = None,
    readonly_roots: tuple[Path, ...],
) -> dict[str, object]:
    """Build unprivileged cpio+gzip initramfs for REAL --mode release-26c62 (ZERO synthetic files!).

    Packs:
    - static busybox + applet symlinks
    - verified Stage 1 patched `lib/modules/apfs.ko`
    - offline GNU `tar` 1.35 at `usr/bin/tar` + its verified shared libraries in `lib/` & `lib/aarch64-linux-gnu/`
    - official verbatim `image/system-cryptex.sh` & `image/data-template.sh` at `scripts/`
    """
    if role not in ("write", "ro"):
        raise ValueError(f"Unsupported release-26c62 initramfs role: {role!r}")

    chunks: list[bytes] = []
    members: list[str] = []
    ino = 1

    def add_dir(name: str, mode: int = 0o755) -> None:
        nonlocal ino
        chunks.append(_newc_entry(name, stat.S_IFDIR | mode, b"", ino))
        members.append(name)
        ino += 1

    def add_file(name: str, data: bytes, mode: int = 0o644) -> None:
        nonlocal ino
        chunks.append(_newc_entry(name, stat.S_IFREG | mode, data, ino))
        members.append(name)
        ino += 1

    for d in ("bin", "sbin", "usr", "usr/bin", "dev", "proc", "sys", "mnt", "in", "lib", "lib/modules", "lib/aarch64-linux-gnu", "scripts"):
        add_dir(d)

    add_file("bin/busybox", bundle.busybox_path.read_bytes(), 0o755)
    for alias in ("sh", "mount", "umount", "insmod", "mkdir", "cp", "chmod", "chown", "ln", "sync", "poweroff", "ls", "du", "cat", "basename", "dirname", "test", "printf", "head", "sed"):
        chunks.append(_newc_entry(f"bin/{alias}", stat.S_IFLNK | 0o777, b"busybox", ino))
        members.append(f"bin/{alias}")
        ino += 1

    add_file("lib/modules/apfs.ko", bundle.apfs_ko_path.read_bytes(), 0o644)

    # Pack offline verified GNU tar 1.35 binary + shared libraries
    add_file("usr/bin/tar", Path(str(gnu_tar_info["path"])).read_bytes(), 0o755)
    libs = gnu_tar_info.get("libs", {})
    if isinstance(libs, dict):
        for lib_name, lib_meta in sorted(libs.items()):
            lib_bytes = Path(str(lib_meta["path"])).read_bytes()
            if lib_name.startswith("ld-linux"):
                add_file(f"lib/{lib_name}", lib_bytes, 0o755)
            else:
                add_file(f"lib/aarch64-linux-gnu/{lib_name}", lib_bytes, 0o755)

    # Pack official verbatim release scripts (ZERO synthetic payloads!)
    add_file("scripts/system-cryptex.sh", (release_dir / "image/system-cryptex.sh").read_bytes(), 0o755)
    add_file("scripts/data-template.sh", (release_dir / "image/data-template.sh").read_bytes(), 0o755)

    if role == "write":
        init_bytes = _render_release_26c62_write_init_script(seed_user=seed_user, seed_templates=seed_templates)
    else:
        init_bytes = _render_release_26c62_ro_verify_init_script(data_starting_file=data_starting_file)

    add_file("init", init_bytes, 0o755)
    chunks.append(_newc_entry("TRAILER!!!", 0, b"", 0))

    raw_cpio = b"".join(chunks)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=0) as gz:
        gz.write(raw_cpio)
    gz_bytes = gz_buf.getvalue()
    atomic_write_bytes(output_path, gz_bytes, mode=0o600, readonly_roots=readonly_roots)
    return {
        "path": str(output_path),
        "size_bytes": len(gz_bytes),
        "sha256": sha256_bytes(gz_bytes),
        "member_count": len(members),
        "members": members,
    }


def build_stage4_qemu_argv(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    main_container_path: Path,
    project_disk_path: Path,
    readonly: bool,
    extra_ro_drives: tuple[tuple[str, str, Path], ...] = (),
    accel: str = "tcg",
    cpu: str | None = None,
    memory_mib: int = 1024,
    smp: int = 2,
) -> list[str]:
    """Construct structurally verified TCG QEMU argv for Stage 4 (extra Cryptex/TAR drives strictly readonly=on!)."""
    ro_flag = "on" if readonly else "off"
    eff_cpu = cpu or ("max" if accel == "tcg" else "host")
    esc_main = str(main_container_path.resolve()).replace(",", ",,")
    esc_proj = str(project_disk_path.resolve()).replace(",", ",,")
    argv = [
        qemu_bin,
        "-machine",
        f"virt,accel={accel}",
        "-cpu",
        eff_cpu,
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
    allowed_drives: dict[str, Path | tuple[Path, bool]] = {
        "main0": (main_container_path, readonly),
        "proj0": (project_disk_path, readonly),
    }
    expected_devices = [
        f"virtio-blk-device,drive=main0,serial={MAIN_SERIAL}",
        f"virtio-blk-device,drive=proj0,serial={PROJECT_SERIAL}",
    ]
    for drv_id, serial, drv_path in extra_ro_drives:
        esc = str(drv_path.resolve()).replace(",", ",,")
        argv += [
            "-drive",
            f"if=none,id={drv_id},file={esc},format=raw,cache=writeback,readonly=on",
            "-device",
            f"virtio-blk-device,drive={drv_id},serial={serial}",
        ]
        allowed_drives[drv_id] = (drv_path, True)
        expected_devices.append(f"virtio-blk-device,drive={drv_id},serial={serial}")

    _parse_and_audit_qemu_argv_structure(
        argv,
        allowed_drive_specs=allowed_drives,
        expected_devices=expected_devices,
        allowed_kernel_path=kernel_path,
        allowed_initrd_path=initrd_path,
        expect_readonly=readonly,
    )
    return argv


def parse_stage4_write_console(console_text: str) -> dict[str, object]:
    """Parse Guest #1 write console status for --mode synthetic."""
    fails: list[str] = []
    ok_line: str | None = None
    mod_ver: str | None = None
    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE4-POP-WRITE-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE4-POP-WRITE-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE4-POP-EVENT APFS_MODULE_VERSION "):
            mod_ver = line.split(" ", 2)[2].strip()
    if fails:
        raise IntegrityError(f"Stage 4 population write guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Forbidden distro apfs 0.3.18 detected in Stage 4 write guest: {mod_ver!r}")
    if ok_line != "STAGE4-POP-WRITE-STATUS OK volumes=preboot,data,project":
        raise IntegrityError(f"Missing/invalid Stage 4 write guest OK marker: {ok_line!r}")
    return {"guest_ok": True, "apfs_module_version": mod_ver}


def parse_release_26c62_write_console(console_text: str) -> dict[str, object]:
    """Parse Guest #1 write console status for REAL --mode release-26c62."""
    fails: list[str] = []
    ok_line: str | None = None
    mod_ver: str | None = None
    gnu_tar_ver: str | None = None
    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE4-REL-WRITE-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE4-REL-WRITE-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE4-REL-EVENT APFS_MODULE_VERSION "):
            mod_ver = line.split(" ", 2)[2].strip()
        elif line.startswith("STAGE4-REL-EVENT GNU_TAR "):
            gnu_tar_ver = line.split(" ", 2)[2].strip()
    if fails:
        raise IntegrityError(f"release-26c62 write guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Forbidden distro apfs 0.3.18 detected in release-26c62 write guest: {mod_ver!r}")
    if ok_line != "STAGE4-REL-WRITE-STATUS OK volumes=preboot,data,project":
        raise IntegrityError(f"Missing/invalid release-26c62 write guest OK marker: {ok_line!r}")
    return {"guest_ok": True, "apfs_module_version": mod_ver, "gnu_tar_version": gnu_tar_ver}


def parse_release_26c62_ro_console(console_text: str) -> dict[str, object]:
    """Parse Guest #2 RO-verify console status for REAL --mode release-26c62."""
    fails: list[str] = []
    ok_line: str | None = None
    block_ro: str | None = None
    mod_ver: str | None = None
    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE4-REL-RO-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE4-REL-RO-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE4-REL-EVENT BLOCK_RO "):
            block_ro = line
        elif line.startswith("STAGE4-REL-EVENT APFS_MODULE_VERSION "):
            mod_ver = line.split(" ", 2)[2].strip()
    if fails:
        raise IntegrityError(f"release-26c62 RO verify guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Forbidden distro apfs 0.3.18 detected in release-26c62 RO guest: {mod_ver!r}")
    if block_ro != "STAGE4-REL-EVENT BLOCK_RO main=1 project=1 dataovl=1 projovl=1":
        raise IntegrityError(f"release-26c62 RO guest failed block readonly=1 assertion: {block_ro!r}")
    if ok_line != "STAGE4-REL-RO-STATUS OK volumes=system,preboot,data,project":
        raise IntegrityError(f"Missing/invalid release-26c62 RO guest OK marker: {ok_line!r}")
    return {"guest_ok": True, "block_ro_verified": True, "apfs_module_version": mod_ver}


def verify_stage4_ro_console(
    console_text: str,
    specs: tuple[PopulatedVolumeSpec, ...],
) -> dict[str, object]:
    """Strictly verify every entry's content, hierarchy, mode, uid:gid, symlinks, hardlinks, AND xattrs (--mode synthetic)."""
    fails: list[str] = []
    ok_line: str | None = None
    block_ro: str | None = None
    mod_ver: str | None = None
    entries: dict[str, dict[str, dict[str, object]]] = {"preboot": {}, "data": {}, "project": {}}
    xattrs: dict[str, dict[str, dict[str, str]]] = {"preboot": {}, "data": {}, "project": {}}

    for raw in console_text.splitlines():
        line = raw.strip()
        if line.startswith("STAGE4-POP-RO-STATUS FAIL"):
            fails.append(line)
        elif line.startswith("STAGE4-POP-RO-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE4-POP-EVENT BLOCK_RO "):
            block_ro = line
        elif line.startswith("STAGE4-POP-EVENT APFS_MODULE_VERSION "):
            mod_ver = line.split(" ", 2)[2].strip()
        elif line.startswith("STAGE4-POP-ENTRY "):
            parts = line[len("STAGE4-POP-ENTRY "):].split("|", 8)
            if len(parts) != 9:
                raise IntegrityError(f"Malformed STAGE4-POP-ENTRY line: {line!r}")
            vkey, rel, kind, mode_oct, uid_s, gid_s, nlink_s, ino_s, extra = parts
            if vkey not in entries:
                raise IntegrityError(f"Unexpected volume key in RO console: {vkey!r}")
            entries[vkey][rel] = {
                "kind": kind,
                "mode": int(mode_oct, 8),
                "uid": int(uid_s),
                "gid": int(gid_s),
                "nlink": int(nlink_s),
                "ino": int(ino_s),
                "extra": extra,
            }
        elif line.startswith("STAGE4-POP-XATTR "):
            parts = line[len("STAGE4-POP-XATTR "):].split("|", 2)
            if len(parts) != 3 or "=" not in parts[2]:
                raise IntegrityError(f"Malformed STAGE4-POP-XATTR line: {line!r}")
            vkey, rel, kv = parts
            xk, xv = kv.split("=", 1)
            if vkey not in xattrs:
                raise IntegrityError(f"Unexpected xattr volume key: {vkey!r}")
            xattrs[vkey].setdefault(rel, {})[xk.strip()] = parse_getfattr_hex_value(xv)

    if fails:
        raise IntegrityError(f"Stage 4 RO verify guest failed: {'; '.join(fails)}")
    if mod_ver and "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Forbidden distro apfs 0.3.18 detected in Stage 4 RO guest: {mod_ver!r}")
    if block_ro != "STAGE4-POP-EVENT BLOCK_RO main=1 project=1":
        raise IntegrityError(f"Stage 4 RO guest failed block readonly=1 assertion: {block_ro!r}")
    if ok_line != "STAGE4-POP-RO-STATUS OK volumes=system,preboot,data,project":
        raise IntegrityError(f"Missing/invalid Stage 4 RO guest OK marker: {ok_line!r}")

    all_sentinels = {s.sentinel_path for s in specs}
    summary: dict[str, dict[str, int]] = {}

    for spec in specs:
        obs = entries[spec.key]
        obs_x = xattrs[spec.key]
        expected_paths: set[str] = set()
        hl_counts: dict[str, int] = {f.path: 1 for f in spec.files}
        for h in spec.hardlinks:
            hl_counts[h.target_path] += 1

        for foreign in all_sentinels - {spec.sentinel_path}:
            if foreign in obs:
                raise IntegrityError(f"Cross-volume isolation breach: {foreign!r} appeared in {spec.key}")

        xattr_verified_count = 0
        for d in spec.dirs:
            expected_paths.add(d.path)
            got = obs.get(d.path)
            if not got or got["kind"] != "dir":
                raise IntegrityError(f"{spec.key}: missing dir {d.path!r}")
            if (got["mode"], got["uid"], got["gid"]) != (d.mode, d.uid, d.gid):
                raise IntegrityError(f"{spec.key}: dir {d.path!r} metadata mismatch: {got}")
            for xk, xv in d.xattrs:
                exp_hex = f"0x{xv.hex()}"
                if obs_x.get(d.path, {}).get(xk) != exp_hex:
                    raise IntegrityError(f"{spec.key}: dir {d.path!r} xattr {xk!r} mismatch")
                xattr_verified_count += 1

        file_inodes: dict[str, int] = {}
        for f in spec.files:
            expected_paths.add(f.path)
            got = obs.get(f.path)
            if not got or got["kind"] != "file":
                raise IntegrityError(f"{spec.key}: missing file {f.path!r}")
            if got["extra"] != f.sha256:
                raise IntegrityError(f"{spec.key}: file {f.path!r} SHA-256 mismatch")
            if (got["mode"], got["uid"], got["gid"], got["nlink"]) != (f.mode, f.uid, f.gid, hl_counts[f.path]):
                raise IntegrityError(f"{spec.key}: file {f.path!r} metadata/nlink mismatch: {got}")
            file_inodes[f.path] = int(got["ino"])
            for xk, xv in f.xattrs:
                exp_hex = f"0x{xv.hex()}"
                if obs_x.get(f.path, {}).get(xk) != exp_hex:
                    raise IntegrityError(
                        f"{spec.key}: file {f.path!r} xattr {xk!r} mismatch: expected {exp_hex}, got {obs_x.get(f.path, {}).get(xk)!r}"
                    )
                xattr_verified_count += 1

        for s in spec.symlinks:
            expected_paths.add(s.path)
            got = obs.get(s.path)
            if not got or got["kind"] != "symlink":
                raise IntegrityError(f"{spec.key}: missing symlink {s.path!r}")
            if got["extra"] != s.target or (got["uid"], got["gid"]) != (s.uid, s.gid):
                raise IntegrityError(f"{spec.key}: symlink {s.path!r} mismatch: {got}")

        for h in spec.hardlinks:
            expected_paths.add(h.path)
            got = obs.get(h.path)
            if not got or got["kind"] != "file":
                raise IntegrityError(f"{spec.key}: missing hardlink {h.path!r}")
            if int(got["ino"]) != file_inodes[h.target_path] or int(got["nlink"]) != hl_counts[h.target_path]:
                raise IntegrityError(f"{spec.key}: hardlink {h.path!r} inode/nlink mismatch vs {h.target_path!r}: {got}")

        extra_unexpected = sorted(set(obs) - expected_paths)
        if extra_unexpected:
            raise IntegrityError(f"{spec.key}: unexpected extra entries found on RO verify: {extra_unexpected}")

        summary[spec.key] = {
            "dirs": len(spec.dirs),
            "files": len(spec.files),
            "symlinks": len(spec.symlinks),
            "hardlinks": len(spec.hardlinks),
            "xattrs_verified": xattr_verified_count,
        }

    return {
        "guest_ok": True,
        "block_ro_verified": True,
        "xattrs_verified": True,
        "apfs_module_version": mod_ver,
        "volumes": summary,
    }


def _execute_stage4_qemu(
    argv: list[str],
    *,
    cwd: Path,
    timeout: int,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Isolated Stage 4 QEMU subprocess wrapper (replaceable only in unit tests)."""
    return _execute_multivolume_qemu(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)


def _build_overlay_tars_from_recipe_if_needed(
    *,
    release_dir: Path,
    stage: Path,
    config: VolumePopulationConfig,
) -> tuple[Path, Path, str, str]:
    """Resolve read-only Data & Project overlay TARs (either directly supplied or generated via official build_volumes.overlay)."""
    seed_user = config.seed_user
    seed_templates = config.seed_templates

    if config.data_overlay_tar is not None and config.project_overlay_tar is not None:
        return (
            config.data_overlay_tar.resolve(),
            config.project_overlay_tar.resolve(),
            seed_user,
            seed_templates,
        )

    if config.recipe_path is None:
        raise IntegrityError("release-26c62 requires --data-overlay-tar + --project-overlay-tar or --recipe")

    rec_path = config.recipe_path.resolve()
    recipe = tomllib.loads(rec_path.read_text(encoding="utf-8"))
    recipe["base"] = rec_path.parent
    settings = recipe.get("settings", {})

    with _isolated_official_import(release_dir):
        bv_spec = importlib.util.spec_from_file_location(
            "_arm64_port_official_bv_ovl", release_dir / "image/build_volumes.py"
        )
        bv_mod = importlib.util.module_from_spec(bv_spec)
        bv_spec.loader.exec_module(bv_mod)
        if not seed_user:
            seed_user = str(settings.get("user", ""))
        if not seed_templates:
            seed_templates = " ".join(bv_mod.seed.user_templates(settings))

        if config.project_overlay_tar is not None:
            proj_tar = config.project_overlay_tar.resolve()
        else:
            proj_tar = stage / "official-project-overlay.tar"
            bv_mod.overlay(proj_tar, "Project", recipe, {}, {})

        if config.data_overlay_tar is not None:
            data_tar = config.data_overlay_tar.resolve()
        else:
            originals: dict[str, bytes] = {}
            if config.originals_tar is not None:
                _reject_release_input_unsafe_path(config.originals_tar, role="originals_tar")
                with tarfile.open(config.originals_tar.resolve(), "r") as tf:
                    originals = {e.name: tf.extractfile(e).read() for e in tf if e.isfile()}
            data_tar = stage / "official-data-overlay.tar"
            bv_mod.overlay(data_tar, "Data", recipe, settings, originals)

    return data_tar, proj_tar, seed_user, seed_templates


def run_volume_population_pipeline(config: VolumePopulationConfig) -> dict[str, object]:
    """Run Stage 4 Goal A: ARM64 isolated guest volume population + independent RO verification."""
    if config.mode not in ("synthetic", "release-26c62"):
        raise ValueError(f"Unsupported mode {config.mode!r}; expected 'synthetic' or 'release-26c62'")
    if config.accel not in ("tcg", "kvm"):
        raise ValueError(f"Unsupported accel {config.accel!r}; expected 'tcg' or 'kvm'")
    if config.project_size_mib < 64 or config.project_size_mib > 2048:
        raise ValueError("project_size_mib must be between 64 and 2048")

    # 1) Verify Stage 1 toolchain, official board UUIDs, and official build_volumes.py scripts
    backend = UnprivilegedUserlandApfsBackend(config.release_dir, config.toolchain_dir, config.work_dir)
    vt = backend.verify_toolchain()
    for req_tool in ("mkapfs", "apfsck", "apfs.ko"):
        if req_tool not in vt.tool_paths:
            raise ToolUnavailableError(f"Stage 1 toolchain missing required artifact {req_tool!r}")

    official_uuids = load_all_official_disk_uuids(backend.release_dir)
    bv_digests = validate_official_build_volumes_assets(backend.release_dir)

    # 2) Validate read-only --base-disk (NEVER opened writable!)
    _reject_release_input_unsafe_path(config.base_disk, role="base_disk")
    base_disk = config.base_disk.resolve()
    if not base_disk.is_file():
        raise IntegrityError(f"Missing read-only --base-disk: {base_disk}")
    base_stat_before = os.stat(base_disk)
    if not stat.S_ISREG(base_stat_before.st_mode):
        raise SecurityBoundaryError(f"--base-disk must be a regular file: {base_disk}")

    base_sha_before: str | None = None
    if config.base_disk_sha256 is not None:
        exp_base_sha = config.base_disk_sha256.strip().lower()
        if len(exp_base_sha) != 64:
            raise IntegrityError(f"Invalid --base-disk-sha256: {config.base_disk_sha256!r}")
        base_sha_before = sha256_file(base_disk)
        if base_sha_before != exp_base_sha:
            raise IntegrityError(f"--base-disk SHA-256 mismatch: expected {exp_base_sha}, actual {base_sha_before}")
    elif base_stat_before.st_size <= 512 * MIB:
        base_sha_before = sha256_file(base_disk)

    # Strictly read-only verify GPT + embedded iSC & Main containers via ReadOnlyApfsImage (rb + ACCESS_READ!)
    logical_bytes, isc_window, main_window = _detect_disk_geometry_from_base_disk(backend.release_dir, base_disk)
    base_gpt = verify_gpt_disk(base_disk, expected_isc=isc_window, expected_main=main_window)
    base_isc = _inspect_embedded_apfs_window(backend.release_dir, base_disk, isc_window[0], isc_window[1])
    base_main = _inspect_embedded_apfs_window(backend.release_dir, base_disk, main_window[0], main_window[1])
    source_sys_vol = base_main["volumes"][0]
    validate_system_disk_containers(
        base_isc,
        base_main,
        None,
        expected_uuids=official_uuids,
        expected_system_name=str(source_sys_vol["name"]),
        source_system_vol=source_sys_vol,
    )

    # 3) Validate 6 disjoint fresh outputs (NEVER colliding with --base-disk!)
    reject_sensitive_or_device_path(Path(config.disk_output_rel), role="disk_output")
    reject_sensitive_or_device_path(Path(config.project_output_rel), role="project_output")
    disk_dest = resolve_within_sandbox(backend.work_dir, config.disk_output_rel, readonly_roots=(backend.release_dir,))
    proj_dest = resolve_within_sandbox(backend.work_dir, config.project_output_rel, readonly_roots=(backend.release_dir,))
    packed_proj_dest = proj_dest.with_name(f"scratch-{proj_dest.name}")
    write_log_dest = disk_dest.with_name(f"{disk_dest.name}.populate-write.log")
    ro_log_dest = disk_dest.with_name(f"{disk_dest.name}.populate-ro.log")
    report_dest = disk_dest.with_name(f"{disk_dest.name}.volume-population-report.json")
    all_outputs = [disk_dest, proj_dest, packed_proj_dest, write_log_dest, ro_log_dest, report_dest]
    for p in all_outputs:
        resolve_within_sandbox(backend.work_dir, p, readonly_roots=(backend.release_dir,))
        if p.resolve() == base_disk:
            raise SecurityBoundaryError(f"Output path must never overwrite read-only --base-disk: {p}")
    validate_disjoint_fresh_outputs(all_outputs)

    # 4) Verify guest bundle & QEMU binary / LD_LIBRARY_PATH
    bundle, configured_qemu_bin, qemu_lib_dirs = _resolve_mv_guest_bundle(
        config, vt.toolchain_dir, vt.manifest, backend.pins
    )
    if configured_qemu_bin is not None:
        qemu_resolved: str | None = str(configured_qemu_bin)
    else:
        qemu_resolved = shutil.which("qemu-system-aarch64")
        if qemu_resolved and config.qemu_sha256 is not None:
            _verify_qemu_binary(qemu_resolved, expected_sha256=config.qemu_sha256)
    qemu_cmd_bin = qemu_resolved or "qemu-system-aarch64"
    qemu_extra_env = {"LD_LIBRARY_PATH": ":".join(str(d) for d in qemu_lib_dirs)} if qemu_lib_dirs else None

    # =========================================================================
    # BRANCH 1: --mode release-26c62 (ZERO synthetic specs/files in preview OR execute!)
    # =========================================================================
    if config.mode == "release-26c62":
        rel_audit = audit_release_26c62_population_inputs(
            release_dir=backend.release_dir,
            system_cryptex_image=config.system_cryptex_image,
            app_cryptex_image=config.app_cryptex_image,
            recipe_path=config.recipe_path,
            data_overlay_tar=config.data_overlay_tar,
            data_overlay_sha256=config.data_overlay_sha256,
            project_overlay_tar=config.project_overlay_tar,
            project_overlay_sha256=config.project_overlay_sha256,
            gnu_tar_bin=config.gnu_tar_bin,
            gnu_tar_sha256=config.gnu_tar_sha256,
            gnu_tar_libs=config.gnu_tar_libs,
            gnu_tar_lib_dirs=config.gnu_tar_lib_dirs,
        )
        if not rel_audit["ready"]:
            return {
                "ok": False,
                "schema": 1,
                "stage": "stage4-arm64-volume-population",
                "mode": "release-26c62",
                "status": "blocked_missing_or_mismatched_26c62_inputs",
                "synthetic_trial": False,
                "synthetic_specs_included": False,
                "installable": False,
                "published": False,
                "preview_only": config.preview_only,
                "base_disk": str(base_disk),
                "base_disk_logical_mib": logical_bytes // MIB,
                "official_build_volumes_digests": bv_digests,
                "release_inputs_audit": rel_audit,
                "gaps": rel_audit["gaps"],
                "planned_outputs": [str(p) for p in all_outputs],
                "note": (
                    "Fail-closed: required release-26c62 Cryptex1,SystemOS / Cryptex1,AppOS / overlay TARs / "
                    "offline GNU tar 1.35 inputs are missing or invalid. Zero synthetic specs included; zero files written."
                ),
            }

        assert config.system_cryptex_image is not None and config.app_cryptex_image is not None
        sysos_src = config.system_cryptex_image.resolve()
        appos_src = config.app_cryptex_image.resolve()
        sysos_stat_before = os.stat(sysos_src)
        appos_stat_before = os.stat(appos_src)
        gnu_tar_info = rel_audit["verified"]["gnu_tar"]

        with tempfile.TemporaryDirectory(prefix=".stage4-rel-", dir=backend.work_dir) as tmp_str:
            stage = Path(tmp_str)
            data_ovl_path, proj_ovl_path, eff_seed_user, eff_seed_templates = _build_overlay_tars_from_recipe_if_needed(
                release_dir=backend.release_dir,
                stage=stage,
                config=config,
            )
            tmp_initrd_write = stage / "initramfs-rel26c62-write.cpio.gz"
            tmp_initrd_ro = stage / "initramfs-rel26c62-ro.cpio.gz"
            tmp_main_window = stage / "main-container.img"
            tmp_proj = stage / "project.img"
            tmp_work_disk = stage / "populated-system-disk.img"
            tmp_packed_proj = stage / "scratch-project.img"

            data_starting_file = _first_tar_payload_member(data_ovl_path)
            w_initrd = build_release_26c62_initramfs(
                release_dir=backend.release_dir,
                bundle=bundle,
                gnu_tar_info=gnu_tar_info,
                output_path=tmp_initrd_write,
                role="write",
                seed_user=eff_seed_user,
                seed_templates=eff_seed_templates,
                readonly_roots=(backend.release_dir,),
            )
            ro_initrd = build_release_26c62_initramfs(
                release_dir=backend.release_dir,
                bundle=bundle,
                gnu_tar_info=gnu_tar_info,
                output_path=tmp_initrd_ro,
                role="ro",
                seed_user=eff_seed_user,
                seed_templates=eff_seed_templates,
                data_starting_file=data_starting_file,
                readonly_roots=(backend.release_dir,),
            )

            write_extra_ro = (
                ("sysos0", SYSOS_CRYPTEX_SERIAL, sysos_src),
                ("appos0", APPOS_CRYPTEX_SERIAL, appos_src),
                ("dataovl0", DATA_OVERLAY_SERIAL, data_ovl_path),
                ("projovl0", PROJ_OVERLAY_SERIAL, proj_ovl_path),
            )
            ro_extra_ro = (
                ("dataovl0", DATA_OVERLAY_SERIAL, data_ovl_path),
                ("projovl0", PROJ_OVERLAY_SERIAL, proj_ovl_path),
            )
            write_argv = build_stage4_qemu_argv(
                qemu_bin=qemu_cmd_bin,
                kernel_path=bundle.kernel_path,
                initrd_path=tmp_initrd_write,
                main_container_path=tmp_main_window,
                project_disk_path=tmp_proj,
                readonly=False,
                extra_ro_drives=write_extra_ro,
                accel=config.accel,
                cpu=config.cpu,
                memory_mib=config.memory_mib,
                smp=config.smp,
            )
            ro_argv = build_stage4_qemu_argv(
                qemu_bin=qemu_cmd_bin,
                kernel_path=bundle.kernel_path,
                initrd_path=tmp_initrd_ro,
                main_container_path=tmp_main_window,
                project_disk_path=tmp_proj,
                readonly=True,
                extra_ro_drives=ro_extra_ro,
                accel=config.accel,
                cpu=config.cpu,
                memory_mib=config.memory_mib,
                smp=config.smp,
            )

            isolation_audit = {
                "synthetic_specs_included": False,
                "base_disk_strictly_readonly": True,
                "sparse_hole_preserving_copy": True,
                "cryptex_drives_strictly_readonly_on": True,
                "overlay_tar_drives_strictly_readonly_on": True,
                "official_scripts_embedded": ["scripts/system-cryptex.sh", "scripts/data-template.sh"],
                "gnu_tar_embedded": "usr/bin/tar",
                "official_build_volumes_xattr_policy": list(OFFICIAL_ARCHIVE_XATTR_FLAGS),
                "two_guest_isolation": True,
                "serial_main_rw_mounts_enforced": True,
                "serial_ro_mounts_enforced": True,
                "ro_guest_block_readonly_on": True,
                "system_vol0_preserved_untouched": True,
                "ro_sha256_invariance_enforced": True,
                "network_disabled": True,
                "shared_fs_disabled": True,
                "host_module_load": False,
                "host_mount": False,
                "distro_apfs_rejected": True,
                "isolated_ld_library_path": qemu_extra_env["LD_LIBRARY_PATH"] if qemu_extra_env else None,
            }

            if config.preview_only:
                return {
                    "ok": True,
                    "schema": 1,
                    "stage": "stage4-arm64-volume-population",
                    "mode": "release-26c62",
                    "preview_only": True,
                    "synthetic_trial": False,
                    "synthetic_specs_included": False,
                    "installable": False,
                    "qemu_executed": False,
                    "published": False,
                    "base_disk": {
                        "path": str(base_disk),
                        "logical_bytes": logical_bytes,
                        "logical_mib": logical_bytes // MIB,
                        "sha256": base_sha_before,
                        "system_volume": source_sys_vol,
                        "gpt_valid": base_gpt["valid"],
                    },
                    "official_build_volumes_digests": bv_digests,
                    "release_inputs_audit": rel_audit,
                    "planned_outputs": [str(p) for p in all_outputs],
                    "write_guest": {
                        "block_readonly_targets": False,
                        "cryptex_and_overlays_readonly_on": True,
                        "initramfs_sha256": w_initrd["sha256"],
                        "initramfs_members": w_initrd["members"],
                        "qemu_command": write_argv,
                        "qemu_command_shell": shlex.join(write_argv),
                    },
                    "ro_verify_guest": {
                        "block_readonly_all": True,
                        "initramfs_sha256": ro_initrd["sha256"],
                        "qemu_command": ro_argv,
                        "qemu_command_shell": shlex.join(ro_argv),
                    },
                    "isolation_audit": isolation_audit,
                    "note": "Preview-only release-26c62 audit passed with zero synthetic specs and all inputs verified read-only.",
                }

            if not qemu_resolved:
                raise ToolUnavailableError("qemu-system-aarch64 not found (pass --qemu-bin <path> on Ubuntu ARM64)")

            mkapfs = vt.tool_paths["mkapfs"]
            apfsck = vt.tool_paths["apfsck"]

            # 1) Hole-preserving sparse copy of --base-disk -> tmp_work_disk AND main window -> tmp_main_window!
            work_sparse_stats = _sparse_copy_file_region(
                base_disk, 0, tmp_work_disk, 0, logical_bytes, create_dst_size=logical_bytes
            )
            _sparse_copy_file_region(
                base_disk, main_window[0], tmp_main_window, 0, main_window[1], create_dst_size=main_window[1]
            )

            # 2) Format brand-new independent Project container
            with tmp_proj.open("wb") as fh:
                os.ftruncate(fh.fileno(), config.project_size_mib * MIB)
            p_mkp = run_sandboxed_command(
                [mkapfs, "-L", "Project", "-u", official_uuids["Project"], tmp_proj], cwd=stage, timeout=300
            )
            if p_mkp.returncode != 0:
                raise IntegrityError(
                    f"mkapfs failed formatting Project: {(p_mkp.stderr or p_mkp.stdout).decode('utf-8', errors='replace')}"
                )

            # 3) Guest #1 (real release-26c62 write population via official scripts + GNU tar 1.35)
            try:
                w_proc = _execute_stage4_qemu(write_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
            except subprocess.TimeoutExpired as exc:
                raise IntegrityError(f"release-26c62 write guest timed out after {config.timeout_sec}s") from exc
            w_console = (w_proc.stdout + b"\n" + w_proc.stderr).decode("utf-8", errors="replace")
            if w_proc.returncode != 0:
                raise IntegrityError(
                    f"release-26c62 write guest exited {w_proc.returncode}:\n" + "\n".join(w_console.splitlines()[-25:])
                )
            write_result = parse_release_26c62_write_console(w_console)

            # 4) Snapshot SHA-256 BEFORE independent RO verify guest
            main_sha_before_ro = sha256_file(tmp_main_window)
            proj_sha_before_ro = sha256_file(tmp_proj)

            # 5) Guest #2 (independent RO verify, readonly=on on ALL drives)
            try:
                ro_proc = _execute_stage4_qemu(ro_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
            except subprocess.TimeoutExpired as exc:
                raise IntegrityError(f"release-26c62 RO verify guest timed out after {config.timeout_sec}s") from exc
            ro_console = (ro_proc.stdout + b"\n" + ro_proc.stderr).decode("utf-8", errors="replace")
            if ro_proc.returncode != 0:
                raise IntegrityError(
                    f"release-26c62 RO verify guest exited {ro_proc.returncode}:\n" + "\n".join(ro_console.splitlines()[-25:])
                )
            ro_result = parse_release_26c62_ro_console(ro_console)

            # 6) Assert exact SHA-256 invariance across RO verify guest
            main_sha_after_ro = sha256_file(tmp_main_window)
            proj_sha_after_ro = sha256_file(tmp_proj)
            if main_sha_after_ro != main_sha_before_ro:
                raise IntegrityError(f"Main container SHA-256 drifted across RO guest: {main_sha_before_ro} -> {main_sha_after_ro}")
            if proj_sha_after_ro != proj_sha_before_ro:
                raise IntegrityError(f"Project container SHA-256 drifted across RO guest: {proj_sha_before_ro} -> {proj_sha_after_ro}")

            # 7) Host read-only apfsck on populated main & project containers
            apfsck_reports: dict[str, dict[str, object]] = {}
            for label, pth in (("main", tmp_main_window), ("project", tmp_proj)):
                ck = run_sandboxed_command([apfsck, pth], cwd=stage, timeout=config.timeout_sec)
                out = (ck.stdout + ck.stderr).decode("utf-8", errors="replace").strip()
                if ck.returncode != 0:
                    raise IntegrityError(f"Host apfsck failed on release-26c62 {label} container (rc={ck.returncode}): {out}")
                apfsck_reports[label] = {"passed": True, "returncode": ck.returncode, "output": out}

            # 8) Hole-preserving sparse writeback of populated main window into tmp_work_disk + pack Project
            copyback_sparse_stats = _sparse_copy_file_region(
                tmp_main_window, 0, tmp_work_disk, main_window[0], main_window[1]
            )
            with _isolated_official_import(backend.release_dir):
                from packed_ramdisk import pack as pack_ramdisk
                packed_project_digest = pack_ramdisk(tmp_proj, tmp_packed_proj)

            # 9) Read-only verify GPT + embedded containers + System vol 0 invariance + ALL inputs unchanged!
            post_gpt = verify_gpt_disk(tmp_work_disk, expected_isc=isc_window, expected_main=main_window)
            post_isc = _inspect_embedded_apfs_window(backend.release_dir, tmp_work_disk, isc_window[0], isc_window[1])
            post_main = _inspect_embedded_apfs_window(backend.release_dir, tmp_work_disk, main_window[0], main_window[1])
            post_proj = inspect_apfs_container(tmp_proj)
            validate_system_disk_containers(
                post_isc,
                post_main,
                post_proj,
                expected_uuids=official_uuids,
                expected_system_name=str(source_sys_vol["name"]),
                source_system_vol=source_sys_vol,
            )

            for name, pth, st_before in (
                ("base_disk", base_disk, base_stat_before),
                ("system_cryptex_image", sysos_src, sysos_stat_before),
                ("app_cryptex_image", appos_src, appos_stat_before),
            ):
                st_after = os.stat(pth)
                if (st_after.st_size, st_after.st_mtime_ns, st_after.st_ino) != (
                    st_before.st_size, st_before.st_mtime_ns, st_before.st_ino
                ):
                    raise IntegrityError(f"Read-only source {name} stat changed during population; refusing publish")
            if base_sha_before is not None and (config.verify_base_disk_sha256_after or base_stat_before.st_size <= 512 * MIB):
                if sha256_file(base_disk) != base_sha_before:
                    raise IntegrityError("Read-only --base-disk SHA-256 changed during population; refusing publish")

            report: dict[str, object] = {
                "ok": True,
                "schema": 1,
                "stage": "stage4-arm64-volume-population",
                "mode": "release-26c62",
                "preview_only": False,
                "synthetic_trial": False,
                "synthetic_specs_included": False,
                "installable": False,
                "qemu_executed": True,
                "published": True,
                "base_disk": {"path": str(base_disk), "sha256": base_sha_before, "read_only_invariant": True},
                "sparse_copy_stats": {
                    "initial_work_copy": work_sparse_stats,
                    "post_writeback_disk": copyback_sparse_stats,
                },
                "outputs": {
                    "populated_system_disk": str(disk_dest),
                    "populated_project_image": str(proj_dest),
                    "packed_project_image": str(packed_proj_dest),
                    "write_console_log": str(write_log_dest),
                    "ro_console_log": str(ro_log_dest),
                    "report_json": str(report_dest),
                },
                "digests": {
                    "main_sha256_before_ro": main_sha_before_ro,
                    "main_sha256_after_ro": main_sha_after_ro,
                    "project_sha256_before_ro": proj_sha_before_ro,
                    "project_sha256_after_ro": proj_sha_after_ro,
                    "packed_project_logical_sha256": packed_project_digest,
                    "packed_project_file_sha256": sha256_file(tmp_packed_proj),
                },
                "ro_sha256_invariant": True,
                "gpt_verification": post_gpt,
                "preserved_system_volume": post_main["volumes"][0],
                "host_apfsck": apfsck_reports,
                "write_guest_result": write_result,
                "ro_guest_result": ro_result,
                "official_build_volumes_digests": bv_digests,
                "isolation_audit": isolation_audit,
            }
            tmp_wlog = stage / "staged-w.log"
            tmp_rlog = stage / "staged-r.log"
            tmp_rep = stage / "staged-rep.json"
            atomic_write_bytes(tmp_wlog, w_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
            atomic_write_bytes(tmp_rlog, ro_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
            atomic_write_json(tmp_rep, report, mode=0o644, readonly_roots=(backend.release_dir,))

            _publish_files_transactionally([
                (tmp_work_disk, disk_dest, 0o600),
                (tmp_proj, proj_dest, 0o600),
                (tmp_packed_proj, packed_proj_dest, 0o600),
                (tmp_wlog, write_log_dest, 0o644),
                (tmp_rlog, ro_log_dest, 0o644),
                (tmp_rep, report_dest, 0o644),
            ])
            return report

    # =========================================================================
    # BRANCH 2: --mode synthetic (strictly isolated synthetic trial)
    # =========================================================================
    active_specs = default_stage4_synthetic_population_specs()
    validate_project_mounts_via_official(
        backend.release_dir,
        {
            "project_mounts": ["Stage4Synthetic/Project/Library/Piano"],
            "file": [{"volume": "Project", "path": "Stage4Synthetic/Project/Library/Piano/bin/piano-helper"}],
        },
    )

    xattr_audit = _collect_and_verify_xattr_tools_bundle(
        setfattr_bin=config.setfattr_bin,
        setfattr_sha256=config.setfattr_sha256,
        getfattr_bin=config.getfattr_bin,
        getfattr_sha256=config.getfattr_sha256,
        xattr_libs=config.xattr_libs,
        xattr_lib_dirs=config.xattr_lib_dirs,
        reused_libs=config.gnu_tar_libs,
        reused_lib_dirs=config.gnu_tar_lib_dirs,
    )
    if not xattr_audit["ready"] and not config.preview_only:
        return {
            "ok": False,
            "schema": 1,
            "stage": "stage4-arm64-volume-population",
            "mode": "synthetic",
            "status": "blocked_missing_xattr_tools",
            "synthetic_trial": True,
            "synthetic_specs_included": True,
            "installable": False,
            "published": False,
            "preview_only": False,
            "ready": False,
            "xattr_tools_ready": False,
            "xattr_tools_audit": xattr_audit,
            "gaps": xattr_audit["gaps"],
            "base_disk": str(base_disk),
            "planned_outputs": [str(p) for p in all_outputs],
            "note": (
                "Fail-closed preflight: synthetic execution requires offline aarch64 setfattr + getfattr "
                "(and ld-linux-aarch64.so.1 + libc.so.6 when dynamically linked). Zero QEMU runs; zero files written."
            ),
        }

    with tempfile.TemporaryDirectory(prefix=".stage4-pop-", dir=backend.work_dir) as tmp_str:
        stage = Path(tmp_str)
        tmp_initrd_write = stage / "initramfs-stage4-write.cpio.gz"
        tmp_initrd_ro = stage / "initramfs-stage4-ro.cpio.gz"
        tmp_main_window = stage / "main-container.img"
        tmp_proj = stage / "project.img"
        tmp_work_disk = stage / "populated-system-disk.img"
        tmp_packed_proj = stage / "scratch-project.img"

        xattr_verified = xattr_audit["verified"] if xattr_audit["ready"] else None
        w_initrd = build_stage4_initramfs(
            bundle, active_specs, tmp_initrd_write, role="write", xattr_tools=xattr_verified, readonly_roots=(backend.release_dir,)
        )
        ro_initrd = build_stage4_initramfs(
            bundle, active_specs, tmp_initrd_ro, role="ro", xattr_tools=xattr_verified, readonly_roots=(backend.release_dir,)
        )
        write_argv = build_stage4_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_write,
            main_container_path=tmp_main_window,
            project_disk_path=tmp_proj,
            readonly=False,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )
        ro_argv = build_stage4_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_ro,
            main_container_path=tmp_main_window,
            project_disk_path=tmp_proj,
            readonly=True,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )

        isolation_audit = {
            "synthetic_specs_included": True,
            "base_disk_strictly_readonly": True,
            "sparse_hole_preserving_copy": True,
            "official_build_volumes_xattr_policy": list(OFFICIAL_ARCHIVE_XATTR_FLAGS),
            "two_guest_isolation": True,
            "serial_main_rw_mounts_enforced": True,
            "serial_ro_mounts_enforced": True,
            "ro_guest_block_readonly_on": True,
            "xattrs_verified_in_ro_guest": True,
            "xattr_tools_ready": xattr_audit["ready"],
            "system_vol0_preserved_untouched": True,
            "ro_sha256_invariance_enforced": True,
            "network_disabled": True,
            "shared_fs_disabled": True,
            "host_module_load": False,
            "host_mount": False,
            "distro_apfs_rejected": True,
            "isolated_ld_library_path": qemu_extra_env["LD_LIBRARY_PATH"] if qemu_extra_env else None,
        }

        if config.preview_only:
            return {
                "ok": True,
                "schema": 1,
                "stage": "stage4-arm64-volume-population",
                "mode": "synthetic",
                "preview_only": True,
                "ready": xattr_audit["ready"],
                "xattr_tools_ready": xattr_audit["ready"],
                "xattr_tools_audit": xattr_audit,
                "gaps": xattr_audit["gaps"],
                "synthetic_trial": True,
                "synthetic_specs_included": True,
                "installable": False,
                "qemu_executed": False,
                "published": False,
                "base_disk": {
                    "path": str(base_disk),
                    "logical_bytes": logical_bytes,
                    "logical_mib": logical_bytes // MIB,
                    "sha256": base_sha_before,
                    "system_volume": source_sys_vol,
                    "gpt_valid": base_gpt["valid"],
                },
                "official_build_volumes_digests": bv_digests,
                "planned_outputs": [str(p) for p in all_outputs],
                "population_specs": [s.summary_dict() for s in active_specs],
                "write_guest": {
                    "block_readonly": False,
                    "initramfs_sha256": w_initrd["sha256"],
                    "initramfs_members": w_initrd["members"],
                    "qemu_command": write_argv,
                    "qemu_command_shell": shlex.join(write_argv),
                },
                "ro_verify_guest": {
                    "block_readonly": True,
                    "initramfs_sha256": ro_initrd["sha256"],
                    "initramfs_members": ro_initrd["members"],
                    "qemu_command": ro_argv,
                    "qemu_command_shell": shlex.join(ro_argv),
                },
                "isolation_audit": isolation_audit,
                "note": (
                    "Preview-only Stage 4 synthetic volume population audit completed with base disk opened strictly read-only."
                    if xattr_audit["ready"]
                    else "Preview-only audit completed; supply --setfattr-bin, --getfattr-bin, and dynamic libs (--xattr-lib/--xattr-lib-dir) before execution."
                ),
            }

        if not qemu_resolved:
            raise ToolUnavailableError("qemu-system-aarch64 not found (pass --qemu-bin <path> on Ubuntu ARM64)")

        mkapfs = vt.tool_paths["mkapfs"]
        apfsck = vt.tool_paths["apfsck"]

        work_sparse_stats = _sparse_copy_file_region(
            base_disk, 0, tmp_work_disk, 0, logical_bytes, create_dst_size=logical_bytes
        )
        _sparse_copy_file_region(
            base_disk, main_window[0], tmp_main_window, 0, main_window[1], create_dst_size=main_window[1]
        )

        with tmp_proj.open("wb") as fh:
            os.ftruncate(fh.fileno(), config.project_size_mib * MIB)
        p_mkp = run_sandboxed_command(
            [mkapfs, "-L", "Project", "-u", official_uuids["Project"], tmp_proj], cwd=stage, timeout=300
        )
        if p_mkp.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting Project: {(p_mkp.stderr or p_mkp.stdout).decode('utf-8', errors='replace')}"
            )

        try:
            w_proc = _execute_stage4_qemu(write_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(f"Stage 4 write guest timed out after {config.timeout_sec}s") from exc
        w_console = (w_proc.stdout + b"\n" + w_proc.stderr).decode("utf-8", errors="replace")
        if w_proc.returncode != 0:
            raise IntegrityError(f"Stage 4 write guest exited {w_proc.returncode}:\n" + "\n".join(w_console.splitlines()[-20:]))
        write_result = parse_stage4_write_console(w_console)

        main_sha_before_ro = sha256_file(tmp_main_window)
        proj_sha_before_ro = sha256_file(tmp_proj)

        try:
            ro_proc = _execute_stage4_qemu(ro_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(f"Stage 4 RO verify guest timed out after {config.timeout_sec}s") from exc
        ro_console = (ro_proc.stdout + b"\n" + ro_proc.stderr).decode("utf-8", errors="replace")
        if ro_proc.returncode != 0:
            raise IntegrityError(f"Stage 4 RO verify guest exited {ro_proc.returncode}:\n" + "\n".join(ro_console.splitlines()[-20:]))
        ro_result = verify_stage4_ro_console(ro_console, active_specs)

        main_sha_after_ro = sha256_file(tmp_main_window)
        proj_sha_after_ro = sha256_file(tmp_proj)
        if main_sha_after_ro != main_sha_before_ro:
            raise IntegrityError(f"Main container SHA-256 drifted across RO guest: {main_sha_before_ro} -> {main_sha_after_ro}")
        if proj_sha_after_ro != proj_sha_before_ro:
            raise IntegrityError(f"Project container SHA-256 drifted across RO guest: {proj_sha_before_ro} -> {proj_sha_after_ro}")

        apfsck_reports: dict[str, dict[str, object]] = {}
        for label, pth in (("main", tmp_main_window), ("project", tmp_proj)):
            ck = run_sandboxed_command([apfsck, pth], cwd=stage, timeout=300)
            out = (ck.stdout + ck.stderr).decode("utf-8", errors="replace").strip()
            if ck.returncode != 0:
                raise IntegrityError(f"Host apfsck failed on populated {label} container (rc={ck.returncode}): {out}")
            apfsck_reports[label] = {"passed": True, "returncode": ck.returncode, "output": out}

        copyback_sparse_stats = _sparse_copy_file_region(
            tmp_main_window, 0, tmp_work_disk, main_window[0], main_window[1]
        )
        with _isolated_official_import(backend.release_dir):
            from packed_ramdisk import pack as pack_ramdisk
            packed_project_digest = pack_ramdisk(tmp_proj, tmp_packed_proj)

        post_gpt = verify_gpt_disk(tmp_work_disk, expected_isc=isc_window, expected_main=main_window)
        post_isc = _inspect_embedded_apfs_window(backend.release_dir, tmp_work_disk, isc_window[0], isc_window[1])
        post_main = _inspect_embedded_apfs_window(backend.release_dir, tmp_work_disk, main_window[0], main_window[1])
        post_proj = inspect_apfs_container(tmp_proj)
        validate_system_disk_containers(
            post_isc,
            post_main,
            post_proj,
            expected_uuids=official_uuids,
            expected_system_name=str(source_sys_vol["name"]),
            source_system_vol=source_sys_vol,
        )

        base_stat_after = os.stat(base_disk)
        if (base_stat_after.st_size, base_stat_after.st_mtime_ns, base_stat_after.st_ino) != (
            base_stat_before.st_size, base_stat_before.st_mtime_ns, base_stat_before.st_ino
        ):
            raise IntegrityError("Input --base-disk stat changed during read-only population; refusing publish")
        if base_sha_before is not None and (config.verify_base_disk_sha256_after or base_stat_before.st_size <= 512 * MIB):
            if sha256_file(base_disk) != base_sha_before:
                raise IntegrityError("Input --base-disk SHA-256 changed during read-only population; refusing publish")

        report: dict[str, object] = {
            "ok": True,
            "schema": 1,
            "stage": "stage4-arm64-volume-population",
            "mode": "synthetic",
            "preview_only": False,
            "synthetic_trial": True,
            "synthetic_specs_included": True,
            "installable": False,
            "qemu_executed": True,
            "published": True,
            "base_disk": {"path": str(base_disk), "sha256": base_sha_before, "read_only_invariant": True},
            "sparse_copy_stats": {
                "initial_work_copy": work_sparse_stats,
                "post_writeback_disk": copyback_sparse_stats,
            },
            "outputs": {
                "populated_system_disk": str(disk_dest),
                "populated_project_image": str(proj_dest),
                "packed_project_image": str(packed_proj_dest),
                "write_console_log": str(write_log_dest),
                "ro_console_log": str(ro_log_dest),
                "report_json": str(report_dest),
            },
            "digests": {
                "main_sha256_before_ro": main_sha_before_ro,
                "main_sha256_after_ro": main_sha_after_ro,
                "project_sha256_before_ro": proj_sha_before_ro,
                "project_sha256_after_ro": proj_sha_after_ro,
                "packed_project_logical_sha256": packed_project_digest,
                "packed_project_file_sha256": sha256_file(tmp_packed_proj),
            },
            "ro_sha256_invariant": True,
            "gpt_verification": post_gpt,
            "preserved_system_volume": post_main["volumes"][0],
            "host_apfsck": apfsck_reports,
            "write_guest_result": write_result,
            "ro_guest_result": ro_result,
            "official_build_volumes_digests": bv_digests,
            "isolation_audit": isolation_audit,
        }
        tmp_wlog = stage / "staged-w.log"
        tmp_rlog = stage / "staged-r.log"
        tmp_rep = stage / "staged-rep.json"
        atomic_write_bytes(tmp_wlog, w_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_bytes(tmp_rlog, ro_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_json(tmp_rep, report, mode=0o644, readonly_roots=(backend.release_dir,))

        _publish_files_transactionally([
            (tmp_work_disk, disk_dest, 0o600),
            (tmp_proj, proj_dest, 0o600),
            (tmp_packed_proj, packed_proj_dest, 0o600),
            (tmp_wlog, write_log_dest, 0o644),
            (tmp_rlog, ro_log_dest, 0o644),
            (tmp_rep, report_dest, 0o644),
        ])
        return report
