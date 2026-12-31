# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 3 Goal B: Isolated ARM64 Kernel Collection (`collection.py --persistent-data`)
Offline Linking & Mach-O `MH_FILESET` Readback Verification Pipeline.

Aligned with the Ubuntu ARM64 verified non-nested bubblewrap baseline:
- Supports three explicit isolation modes (`--isolation-mode`):
    1) `existing-stage`: Run directly inside an externally prepared unprivileged bubblewrap
       (network-off) stage where read-only `/project` (e.g. `52775f7a4c3f0c127ec12dedc84f08e591142858`)
       and independent `/build` (cwd `/build/builder`) are already mounted.
       NEVER invokes nested `bwrap` and NEVER requires Docker!
       Requires explicit `--confirm-isolated-stage` and read-only `/project` verification when
       referencing `/project` or `/build` so an unisolated host root can never be polluted.
    2) `bwrap`: Outer single-layer unprivileged bubblewrap command preview/execution
       (`--ro-bind <release_dir> /project --bind <staged_build> /build --chdir /build/builder
       --setenv PROJECT_REVISION 52775f7a4c3f --setenv BOARD piano --unshare-net`).
       NEVER touches host `/project` or `/build` and NEVER calls Docker.
    3) `sandbox-rewrite` (default outside bwrap): Pure-Python descriptor rewriting inside private
       staging (works on macOS arm64 & Ubuntu ARM64 without root, userns, bwrap, or Docker).
- Aligns with official `prebuilt.py hydrate`, `builder/out/k27/kernel.macho`, local `liblzfse.so.1`
  via isolated subprocess `LD_LIBRARY_PATH`, `PROJECT_REVISION=52775f7a4c3f`, `BOARD=piano`, and
  `collection.py --persistent-data`.
- Fail-closed: on ANY missing/mismatched input (including missing `liblzfse.so.1`, missing
  `prebuilt` artifacts, or missing/tampered `desktop_collection.bin`), emits exact structured
  `gaps` and halts with zero published files.
- Deep Mach-O `MH_FILESET` readback verification (records exact byte size, fileset entry count,
  top-level & total entry segment count, SHA-256) + 4-output transactional publish & rollback.
"""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import runpy
import shlex
import shutil
import struct
import sys
import tempfile
import tomllib
from typing import Iterator

from .qemu_apfs_experiment import reject_sensitive_or_device_path
from .qemu_multivolume_experiment import (
    _publish_files_transactionally,
    validate_disjoint_fresh_outputs,
)
from .security import (
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    ensure_outside_readonly,
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_file,
)

MACHO_MAGIC_64 = 0xFEEDFACF
MACHO_CPU_ARM64 = 0x0100000C
MACHO_MH_FILESET = 12

DEFAULT_PROJECT_REVISION = "52775f7a4c3f"
DEFAULT_BOARD = "piano"

FORBIDDEN_HOST_ROOTS = (Path("/project"), Path("/build"))

FORBIDDEN_COLLECTION_MARKERS = (
    "identity.bin",
    "xiaomi-pad8pro-backup",
    "mipps",
    "private-key",
    "id_rsa",
    "id_ed25519",
)


@dataclass(frozen=True)
class CollectionLinkConfig:
    release_dir: Path
    build_dir: Path | None
    work_dir: Path
    output_rel: str = "kernelcollection-persistent.bin"
    persistent_data: bool = True
    isolation_mode: str = "sandbox-rewrite"  # "sandbox-rewrite" | "bwrap" | "existing-stage"
    confirm_isolated_stage: bool = False
    stage_project_dir: Path | None = None
    stage_build_dir: Path | None = None
    stage_work_subdir: str = "builder"
    prebuilt_dir: Path | None = None
    lzfse_lib_dirs: tuple[Path, ...] = ()
    project_revision: str = DEFAULT_PROJECT_REVISION
    board: str = DEFAULT_BOARD
    preview_only: bool = False
    verify_existing_kc: Path | None = None
    verify_existing_natives: Path | None = None
    expected_native_bundles: tuple[str, ...] = ()
    expected_codeless_bundles: tuple[str, ...] = ()
    timeout_sec: int = 900


def reject_host_root_project_or_build(path: Path | str, *, role: str) -> None:
    """Strictly forbid targeting or writing unisolated host root `/project` or `/build`."""
    raw = str(path)
    if raw.startswith("/dev/") or raw == "/dev":
        raise SecurityBoundaryError(f"{role}: host device path rejected: {path}")
    lowered = raw.lower()
    for marker in FORBIDDEN_COLLECTION_MARKERS:
        if marker in lowered:
            raise SecurityBoundaryError(f"{role}: private/secret path marker {marker!r} rejected: {path}")

    p_raw = Path(raw)
    candidates = [p_raw]
    try:
        candidates.append(p_raw.resolve())
    except OSError:
        pass
    for cand in candidates:
        for forbidden in FORBIDDEN_HOST_ROOTS:
            if cand == forbidden or cand.is_relative_to(forbidden):
                raise SecurityBoundaryError(
                    f"{role}: direct access to unisolated host root {forbidden} is strictly forbidden ({path}); "
                    f"use an isolated sandbox dir or --isolation-mode existing-stage --confirm-isolated-stage inside bwrap"
                )


def _check_safe_markers_only(path: Path | str, *, role: str) -> None:
    raw = str(path)
    if raw.startswith("/dev/") or raw == "/dev":
        raise SecurityBoundaryError(f"{role}: host device path rejected: {path}")
    lowered = raw.lower()
    for marker in FORBIDDEN_COLLECTION_MARKERS:
        if marker in lowered:
            raise SecurityBoundaryError(f"{role}: private/secret path marker {marker!r} rejected: {path}")


def _verify_path_not_writable(path: Path) -> bool:
    """Return True if path is read-only (cannot create a file inside or OS reports read-only/non-writable)."""
    try:
        st_vfs = os.statvfs(path)
        if hasattr(os, "ST_RDONLY") and (st_vfs.f_flag & os.ST_RDONLY):
            return True
    except OSError:
        pass
    return not os.access(path, os.W_OK)


def _find_lzfse_library(lzfse_lib_dirs: tuple[Path, ...]) -> tuple[Path | None, list[Path]]:
    """Locate liblzfse.so.1 / liblzfse.dylib inside explicit --lzfse-lib-dir or standard system paths."""
    validated_dirs: list[Path] = []
    for d in lzfse_lib_dirs:
        _check_safe_markers_only(d, role="lzfse_lib_dir")
        rd = d.resolve()
        if not rd.is_dir():
            raise SecurityBoundaryError(f"lzfse_lib_dir does not exist or is not a directory: {d}")
        validated_dirs.append(rd)

    lib_names = ("liblzfse.so.1", "liblzfse.so", "liblzfse.dylib")
    for d in validated_dirs:
        for name in lib_names:
            cand = d / name
            if cand.is_file():
                return cand, validated_dirs

    # Fallback probe in standard non-mutating library directories if no explicit dir matched
    std_dirs = (
        Path("/usr/lib/aarch64-linux-gnu"),
        Path("/lib/aarch64-linux-gnu"),
        Path("/usr/lib"),
        Path("/usr/local/lib"),
        Path("/opt/homebrew/lib"),
    )
    for d in std_dirs:
        if d.is_dir():
            for name in lib_names:
                cand = d / name
                if cand.is_file():
                    return cand, validated_dirs
    return None, validated_dirs


def _load_official_fileset_kc(release_dir: Path):
    """Read-only load official tools/build-support/kc/fileset_kc.py."""
    kc_mod_path = release_dir / "tools/build-support/kc/fileset_kc.py"
    if not kc_mod_path.is_file():
        raise IntegrityError(f"Missing official kc/fileset_kc.py: {kc_mod_path}")
    spec = importlib.util.spec_from_file_location("_arm64_port_official_fileset_kc", kc_mod_path)
    if spec is None or spec.loader is None:
        raise IntegrityError(f"Unable to load {kc_mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _check_arm64_macho_header(path: Path, *, require_fileset: bool = False) -> dict[str, int]:
    """Validate 64-bit ARM64 Mach-O header (and optionally MH_FILESET filetype == 12)."""
    with path.open("rb") as fh:
        hdr = fh.read(32)
    if len(hdr) < 32:
        raise IntegrityError(f"Mach-O file truncated (< 32 bytes): {path}")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack("<8I", hdr)
    if magic != MACHO_MAGIC_64 or cputype != MACHO_CPU_ARM64:
        raise IntegrityError(
            f"Not an ARM64 64-bit Mach-O binary ({path}): magic={magic:#x} cputype={cputype:#x}"
        )
    if require_fileset and filetype != MACHO_MH_FILESET:
        raise IntegrityError(
            f"Expected MH_FILESET (filetype={MACHO_MH_FILESET}) for {path}, got filetype={filetype}"
        )
    return {
        "magic": magic,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": flags,
    }


def load_collection_pins(release_dir: Path | str, *, board: str = DEFAULT_BOARD) -> dict[str, object]:
    """Load official pinned KC hashes from real pins/kernel-build.lock.toml ([desktop_collection], [mac17j_segments])
    and real pins/apple.lock.toml ([source."26C62"] + [[member]] component=="KernelCache")."""
    root = Path(release_dir).resolve()
    kbuild_lock = root / "pins/kernel-build.lock.toml"
    apple_lock = root / "pins/apple.lock.toml"
    keep_file = root / "kernel/config/desktop-kc-keep.txt"
    modules_file = root / "boards" / board / "kc-modules.txt"
    identity_file = root / "tools/project_identity.py"

    for req in (kbuild_lock, apple_lock, keep_file, modules_file, identity_file):
        if not req.is_file():
            raise IntegrityError(f"Missing official release file required for KC link: {req}")

    kb = tomllib.loads(kbuild_lock.read_text(encoding="utf-8"))
    ap = tomllib.loads(apple_lock.read_text(encoding="utf-8"))

    # Real schema of pins/kernel-build.lock.toml: [desktop_collection] + [mac17j_segments]
    desktop_col = kb.get("desktop_collection")
    if not isinstance(desktop_col, dict):
        raise IntegrityError(f"Missing [desktop_collection] in {kbuild_lock}")
    build_ver = str(desktop_col.get("build", "")).strip()
    base_col_sha = str(desktop_col.get("sha256", "")).strip().lower()
    segments = kb.get("mac17j_segments")

    # Real schema of pins/apple.lock.toml: [source."26C62"] + [[member]] matching source==build_ver & component=="KernelCache"
    sources = ap.get("source")
    if not isinstance(sources, dict) or build_ver not in sources:
        raise IntegrityError(f"Missing [source.{build_ver!r}] in {apple_lock}")
    members = ap.get("member")
    if not isinstance(members, list):
        raise IntegrityError(f"Missing [[member]] array in {apple_lock}")
    kc_matches = [
        m for m in members
        if isinstance(m, dict) and str(m.get("source", "")) == build_ver and str(m.get("component", "")) == "KernelCache"
    ]
    if len(kc_matches) != 1:
        raise IntegrityError(
            f"Expected exactly 1 KernelCache [[member]] for source={build_ver!r} in {apple_lock}, found {len(kc_matches)}"
        )
    kc_im4p = kc_matches[0]
    kc_im4p_sha = str(kc_im4p.get("sha256", "")).strip().lower()
    kc_im4p_path = str(kc_im4p.get("path", "")).strip()
    kc_im4p_file = str(kc_im4p.get("file", "")).strip()

    if len(base_col_sha) != 64 or len(kc_im4p_sha) != 64 or not isinstance(segments, dict) or not kc_im4p_file:
        raise IntegrityError("Malformed kernel-build.lock.toml or apple.lock.toml KC pins")

    keep = [w for w in keep_file.read_text(encoding="utf-8").split() if w]
    modules = [
        line.partition("#")[0].strip()
        for line in modules_file.read_text(encoding="utf-8").splitlines()
        if line.partition("#")[0].strip()
    ]
    if not modules or "NativeUfs" not in modules:
        raise IntegrityError(f"Invalid boards/{board}/kc-modules.txt: expected module list containing NativeUfs")

    identity = runpy.run_path(str(identity_file))
    bundle_version = str(identity["bundle_version"]())

    return {
        "board": board,
        "build_version": build_ver,
        "bundle_version": bundle_version,
        "desktop_collection_sha256": base_col_sha,
        "kernelcache_im4p_path": kc_im4p_path,
        "kernelcache_im4p_basename": kc_im4p_file,
        "kernelcache_im4p_sha256": kc_im4p_sha,
        "mac17j_segments": dict(segments),
        "keep_count": len(keep),
        "keep_bundles": keep,
        "modules": modules,
        "module_count": len(modules),
    }


def _map_virtual_build_path(virtual_path: str, sandbox_build_dir: Path, *, owner: str) -> Path:
    """Safely translate an official `/build/<rel>` descriptor reference into `<sandbox_build_dir>/<rel>`."""
    if not isinstance(virtual_path, str) or not virtual_path.startswith("/build/"):
        raise SecurityBoundaryError(
            f"{owner}: descriptor path must be rooted under virtual '/build/', got {virtual_path!r}"
        )
    rel = virtual_path[len("/build/"):]
    if not rel or rel.startswith("/") or ".." in Path(rel).parts:
        raise SecurityBoundaryError(f"{owner}: unsafe virtual /build path {virtual_path!r}")
    root = sandbox_build_dir.resolve()
    resolved = (root / rel).resolve()
    if not resolved.is_relative_to(root):
        raise SecurityBoundaryError(f"{owner}: virtual path {virtual_path!r} escapes sandbox build dir {root}")
    return resolved


def audit_prebuilt_dir(prebuilt_dir: Path) -> dict[str, object]:
    """Audit a public prebuilt release directory (PREBUILT-SHA256SUMS + prebuilt-manifest.json + archives)."""
    _check_safe_markers_only(prebuilt_dir, role="prebuilt_dir")
    pdir = prebuilt_dir.resolve()
    required_files = (
        "PREBUILT-SHA256SUMS",
        "prebuilt-manifest.json",
        "piano-prebuilt-boot.tar.zst",
        "piano-prebuilt-host-tools.tar.zst",
        "piano-prebuilt-kernel.tar.zst",
        "piano-prebuilt-userland.tar.zst",
    )
    gaps: list[dict[str, object]] = []
    if not pdir.is_dir():
        gaps.append({"id": "prebuilt_dir", "kind": "prebuilt", "expected_path": str(pdir), "reason": "prebuilt_dir_not_found"})
        return {"ready": False, "prebuilt_dir": str(pdir), "gaps": gaps}
    for fname in required_files:
        fp = pdir / fname
        if not fp.is_file():
            gaps.append({"id": f"prebuilt/{fname}", "kind": "prebuilt", "expected_path": str(fp), "reason": "missing_prebuilt_member"})
    return {"ready": len(gaps) == 0, "prebuilt_dir": str(pdir), "gaps": gaps}


def audit_collection_inputs(
    release_dir: Path | str,
    build_dir: Path | None,
    *,
    persistent_data: bool = True,
    board: str = DEFAULT_BOARD,
    lzfse_lib_dirs: tuple[Path, ...] = (),
    prebuilt_dir: Path | None = None,
    allow_stage_build_root: bool = False,
) -> dict[str, object]:
    """Strictly verify all inputs needed for `collection.py --persistent-data`; fail closed with exact gaps."""
    pins = load_collection_pins(release_dir, board=board)
    gaps: list[dict[str, object]] = []
    lzfse_found, validated_lzfse_dirs = _find_lzfse_library(lzfse_lib_dirs)
    verified: dict[str, object] = {
        "base_collection": None,
        "kernel_macho": None,
        "lzfse_library": str(lzfse_found) if lzfse_found else None,
        "lzfse_lib_dirs": [str(d) for d in validated_lzfse_dirs],
        "modules_verified": 0,
        "modules_total": pins["module_count"],
        "descriptor_paths": {},
    }

    if prebuilt_dir is not None:
        pb_audit = audit_prebuilt_dir(prebuilt_dir)
        verified["prebuilt_audit"] = pb_audit
        if not pb_audit["ready"]:
            gaps.extend(pb_audit["gaps"])

    if build_dir is None:
        gaps.append({
            "id": "build_dir",
            "kind": "directory",
            "reason": "missing_build_dir: --build-dir (or --stage-build-dir in existing-stage mode) was not supplied",
        })
        gaps.append({
            "id": "desktop_collection.bin",
            "kind": "base_collection",
            "expected_sha256": pins["desktop_collection_sha256"],
            "alternate_im4p": pins["kernelcache_im4p_basename"],
            "alternate_im4p_sha256": pins["kernelcache_im4p_sha256"],
            "reason": "missing_base_collection",
        })
        gaps.append({
            "id": "builder/out/k27/kernel.macho",
            "kind": "kernel_macho",
            "reason": "missing_kernel_macho",
        })
        gaps.append({
            "id": "kc_modules",
            "kind": "kext_descriptors",
            "expected_count": pins["module_count"],
            "reason": f"missing_all_{pins['module_count']}_kext_descriptors",
        })
        return {"ready": False, "build_dir": None, "pins": pins, "verified": verified, "gaps": gaps}

    if not allow_stage_build_root:
        reject_host_root_project_or_build(build_dir, role="build_dir")
    else:
        _check_safe_markers_only(build_dir, role="stage_build_dir")

    broot = build_dir.resolve()
    if not broot.is_dir():
        gaps.append({
            "id": "build_dir",
            "kind": "directory",
            "expected_path": str(broot),
            "reason": f"build_dir_not_found: {broot}",
        })
        return {"ready": False, "build_dir": str(broot), "pins": pins, "verified": verified, "gaps": gaps}

    # 1) Base collection: driver-inputs/desktop_collection.bin OR driver-inputs/kernelcache.release.mac17j
    base_bin = broot / "driver-inputs/desktop_collection.bin"
    base_im4p = broot / "driver-inputs" / str(pins["kernelcache_im4p_basename"])
    if base_bin.is_file():
        actual_sha = sha256_file(base_bin)
        if actual_sha != pins["desktop_collection_sha256"]:
            gaps.append({
                "id": "desktop_collection.bin",
                "kind": "base_collection",
                "path": str(base_bin),
                "expected_sha256": pins["desktop_collection_sha256"],
                "actual_sha256": actual_sha,
                "reason": "sha256_mismatch",
            })
        else:
            try:
                hdr = _check_arm64_macho_header(base_bin, require_fileset=True)
                verified["base_collection"] = {
                    "kind": "decompressed_mh_fileset",
                    "path": str(base_bin),
                    "sha256": actual_sha,
                    "header": hdr,
                }
            except IntegrityError as exc:
                gaps.append({
                    "id": "desktop_collection.bin",
                    "kind": "base_collection",
                    "path": str(base_bin),
                    "reason": f"invalid_macho_header: {exc}",
                })
    elif base_im4p.is_file():
        actual_sha = sha256_file(base_im4p)
        if actual_sha != pins["kernelcache_im4p_sha256"]:
            gaps.append({
                "id": str(pins["kernelcache_im4p_basename"]),
                "kind": "base_collection_im4p",
                "path": str(base_im4p),
                "expected_sha256": pins["kernelcache_im4p_sha256"],
                "actual_sha256": actual_sha,
                "reason": "sha256_mismatch",
            })
        else:
            if lzfse_found is None:
                gaps.append({
                    "id": "liblzfse.so.1",
                    "kind": "shared_library",
                    "reason": (
                        "missing_liblzfse: compressed kernelcache.release.mac17j requires liblzfse.so.1 "
                        "(pass --lzfse-lib-dir <dir> for isolated LD_LIBRARY_PATH)"
                    ),
                })
            else:
                verified["base_collection"] = {
                    "kind": "compressed_im4p_requires_lzfse",
                    "path": str(base_im4p),
                    "sha256": actual_sha,
                    "lzfse_library": str(lzfse_found),
                }
    else:
        gaps.append({
            "id": "desktop_collection.bin",
            "kind": "base_collection",
            "expected_path": str(base_bin),
            "expected_sha256": pins["desktop_collection_sha256"],
            "alternate_path": str(base_im4p),
            "alternate_sha256": pins["kernelcache_im4p_sha256"],
            "reason": "missing_base_collection",
        })

    # 2) Kernel binary: canonical official prebuilt layout builder/out/k27/kernel.macho (cwd /build/builder)
    kernel_path = broot / "builder/out/k27/kernel.macho"
    if not kernel_path.is_file():
        gaps.append({
            "id": "builder/out/k27/kernel.macho",
            "kind": "kernel_macho",
            "expected_path": str(kernel_path),
            "reason": "missing_kernel_macho",
        })
    else:
        try:
            khdr = _check_arm64_macho_header(kernel_path, require_fileset=False)
            verified["kernel_macho"] = {
                "path": str(kernel_path),
                "sha256": sha256_file(kernel_path),
                "size": kernel_path.stat().st_size,
                "header": khdr,
            }
        except IntegrityError as exc:
            gaps.append({
                "id": "builder/out/k27/kernel.macho",
                "kind": "kernel_macho",
                "path": str(kernel_path),
                "reason": f"invalid_kernel_macho: {exc}",
            })

    # 3) All 37 kext descriptors (and their objects.json + .o files if native)
    descriptor_map: dict[str, str] = {}
    ok_modules = 0
    for mod_name in pins["modules"]:
        subdir = "persistent-kexts" if (persistent_data and mod_name == "NativeUfs") else "native-kexts"
        desc_path = broot / subdir / f"{mod_name}.json"
        if not desc_path.is_file():
            gaps.append({
                "id": f"{subdir}/{mod_name}.json",
                "kind": "kext_descriptor",
                "module": mod_name,
                "expected_path": str(desc_path),
                "reason": "missing_descriptor",
            })
            continue
        try:
            spec = json.loads(desc_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            gaps.append({
                "id": f"{subdir}/{mod_name}.json",
                "kind": "kext_descriptor",
                "module": mod_name,
                "path": str(desc_path),
                "reason": f"invalid_json: {exc}",
            })
            continue

        if not isinstance(spec, dict) or spec.get("name") != mod_name or not spec.get("bundle"):
            gaps.append({
                "id": f"{subdir}/{mod_name}.json",
                "kind": "kext_descriptor",
                "module": mod_name,
                "path": str(desc_path),
                "reason": "descriptor_name_or_bundle_invalid",
            })
            continue

        obj_field = spec.get("objects")
        if obj_field is not None:
            try:
                obj_index = _map_virtual_build_path(obj_field, broot, owner=f"{subdir}/{mod_name}.json")
            except SecurityBoundaryError as exc:
                gaps.append({
                    "id": f"{subdir}/{mod_name}.json",
                    "kind": "kext_objects_index",
                    "module": mod_name,
                    "reason": str(exc),
                })
                continue
            if not obj_index.is_file():
                gaps.append({
                    "id": f"{subdir}/{mod_name}/objects.json",
                    "kind": "kext_objects_index",
                    "module": mod_name,
                    "expected_path": str(obj_index),
                    "reason": "missing_objects_json",
                })
                continue
            try:
                obj_items = json.loads(obj_index.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                gaps.append({
                    "id": f"{subdir}/{mod_name}/objects.json",
                    "kind": "kext_objects_index",
                    "module": mod_name,
                    "reason": f"invalid_objects_json: {exc}",
                })
                continue
            if not isinstance(obj_items, list) or not obj_items:
                gaps.append({
                    "id": f"{subdir}/{mod_name}/objects.json",
                    "kind": "kext_objects_index",
                    "module": mod_name,
                    "reason": "empty_or_non_list_objects_json",
                })
                continue
            obj_missing = False
            for item in obj_items:
                try:
                    obj_file = _map_virtual_build_path(item, broot, owner=str(obj_index))
                except SecurityBoundaryError as exc:
                    gaps.append({
                        "id": f"{mod_name}:object",
                        "kind": "kext_object",
                        "module": mod_name,
                        "reason": str(exc),
                    })
                    obj_missing = True
                    break
                if not obj_file.is_file():
                    gaps.append({
                        "id": f"{mod_name}:{obj_file.name}",
                        "kind": "kext_object",
                        "module": mod_name,
                        "expected_path": str(obj_file),
                        "reason": "missing_object_file",
                    })
                    obj_missing = True
                    break
            if obj_missing:
                continue

        descriptor_map[mod_name] = str(desc_path)
        ok_modules += 1

    verified["modules_verified"] = ok_modules
    verified["descriptor_paths"] = descriptor_map
    return {
        "ready": len(gaps) == 0,
        "build_dir": str(broot),
        "pins": pins,
        "verified": verified,
        "gaps": gaps,
    }


def stage_rewritten_descriptors(
    *,
    build_dir: Path,
    staging_dir: Path,
    descriptor_paths: dict[str, str],
    modules: list[str],
    readonly_roots: tuple[Path, ...],
) -> tuple[list[Path], Path]:
    """Copy & rewrite descriptor .json and objects.json inside staging_dir so `/build/...` maps to `<build_dir>/...`.

    CRITICAL: Driver descriptor JSONs (dicts) go into `staged-descriptors/`, while rewritten object-list JSONs
    (lists) go into a separate sibling directory `staged-objects/` so `kc27-layout.py --natives staged-descriptors`
    only globs dict descriptors (never list `*.objects.json`).
    """
    broot = build_dir.resolve()
    staged_natives_dir = staging_dir / "staged-descriptors"
    staged_objects_dir = staging_dir / "staged-objects"
    staged_natives_dir.mkdir(parents=True, exist_ok=True)
    staged_objects_dir.mkdir(parents=True, exist_ok=True)
    staged_specs: list[Path] = []

    for mod_name in modules:
        src_desc = Path(descriptor_paths[mod_name])
        spec = json.loads(src_desc.read_text(encoding="utf-8"))
        if "objects" in spec:
            orig_obj_idx = _map_virtual_build_path(spec["objects"], broot, owner=str(src_desc))
            orig_items = json.loads(orig_obj_idx.read_text(encoding="utf-8"))
            rewritten_items = [
                str(_map_virtual_build_path(item, broot, owner=str(orig_obj_idx))) for item in orig_items
            ]
            staged_obj_idx = staged_objects_dir / f"{mod_name}.objects.json"
            atomic_write_json(staged_obj_idx, rewritten_items, mode=0o600, readonly_roots=readonly_roots)
            spec["objects"] = str(staged_obj_idx)
        dst_desc = staged_natives_dir / f"{mod_name}.json"
        atomic_write_json(dst_desc, spec, mode=0o600, readonly_roots=readonly_roots)
        staged_specs.append(dst_desc)

    return staged_specs, staged_natives_dir


def verify_kc_readback(
    *,
    release_dir: Path,
    kc_path: Path,
    natives_json_path: Path | None = None,
    expected_native_bundles: set[str] | None = None,
    expected_codeless_bundles: set[str] | None = None,
) -> dict[str, object]:
    """Deep Mach-O MH_FILESET readback verification using read-only official kc/fileset_kc.py.

    Records exact byte size, fileset entry count, top-level segment count, total entry segment count,
    and SHA-256 (aligned with Ubuntu ARM64 baseline: 114753536 bytes, 126 entries, 513 segments).
    """
    if not kc_path.is_file():
        raise IntegrityError(f"Kernel collection file not found for readback: {kc_path}")

    hdr = _check_arm64_macho_header(kc_path, require_fileset=True)
    raw = kc_path.read_bytes()
    file_size = len(raw)

    fileset_mod = _load_official_fileset_kc(release_dir)
    try:
        kc = fileset_mod.Kernelcache(raw)
    except Exception as exc:
        raise IntegrityError(f"Official fileset_kc.Kernelcache parse failed: {exc}") from exc

    if not kc.segments:
        raise IntegrityError("MH_FILESET kernel collection has zero top-level segments")

    # 1) Check top-level segments: bounds + zero VA overlap + zero file-range overlap
    va_spans: list[tuple[int, int, str]] = []
    file_spans: list[tuple[int, int, str]] = []
    for seg in kc.segments:
        name = seg["name"]
        va, vsize = int(seg["va"]), int(seg["size"])
        foff, fsize = int(seg["fileoff"]), int(seg["filesize"])
        if foff + fsize > file_size:
            raise IntegrityError(
                f"Segment {name!r} exceeds file bounds: fileoff={foff:#x} + filesize={fsize:#x} > {file_size:#x}"
            )
        if fsize > vsize and vsize > 0:
            raise IntegrityError(f"Segment {name!r} filesize ({fsize:#x}) exceeds vmsize ({vsize:#x})")
        if vsize > 0:
            va_spans.append((va, va + vsize, name))
        if fsize > 0:
            file_spans.append((foff, foff + fsize, name))

    va_spans.sort()
    for (a0, a1, na), (b0, b1, nb) in zip(va_spans, va_spans[1:]):
        if b0 < a1:
            raise IntegrityError(f"Top-level segment VA overlap: {na} [{a0:#x},{a1:#x}) overlaps {nb} [{b0:#x},{b1:#x})")

    file_spans.sort()
    for (a0, a1, na), (b0, b1, nb) in zip(file_spans, file_spans[1:]):
        if b0 < a1:
            raise IntegrityError(
                f"Top-level segment file range overlap: {na} [{a0:#x},{a1:#x}) overlaps {nb} [{b0:#x},{b1:#x})"
            )

    # 2) Verify com.apple.kernel entry parses cleanly
    if "com.apple.kernel" not in kc.entries:
        raise IntegrityError("MH_FILESET missing mandatory 'com.apple.kernel' fileset entry")
    kernel_macho = kc.macho("com.apple.kernel")
    if not kernel_macho["segments"]:
        raise IntegrityError("'com.apple.kernel' fileset entry has no Mach-O segments")

    # 3) Verify __PRELINK_INFO plist integrity and unique CFBundleIdentifier set
    prelink_segs = [s for s in kc.segments if s["name"] == "__PRELINK_INFO"]
    if not prelink_segs or not prelink_segs[0]["sections"]:
        raise IntegrityError("MH_FILESET missing __PRELINK_INFO segment/section")
    psec = prelink_segs[0]["sections"][0]
    pblob = raw[psec["fileoff"]:psec["fileoff"] + psec["size"]].split(b"\0")[0]
    try:
        plist = plistlib.loads(pblob)
    except Exception as exc:
        raise IntegrityError(f"Corrupt __PRELINK_INFO plist: {exc}") from exc
    entries_list = plist.get("_PrelinkInfoDictionary")
    if not isinstance(entries_list, list):
        raise IntegrityError("__PRELINK_INFO missing _PrelinkInfoDictionary list")

    bundle_ids: set[str] = set()
    for entry in entries_list:
        if not isinstance(entry, dict) or not isinstance(entry.get("CFBundleIdentifier"), str):
            raise IntegrityError("__PRELINK_INFO entry missing string CFBundleIdentifier")
        bid = entry["CFBundleIdentifier"]
        if bid in bundle_ids:
            raise IntegrityError(f"Duplicate CFBundleIdentifier in __PRELINK_INFO: {bid!r}")
        bundle_ids.add(bid)

    # 4) Verify every fileset entry parses as a valid ARM64 Mach-O and count total segments
    total_entry_segments = 0
    for ename, emeta in kc.entries.items():
        if int(emeta["fileoff"]) + 32 > file_size:
            raise IntegrityError(f"Fileset entry {ename!r} fileoff out of bounds")
        emacho = kc.macho(ename)
        if not emacho["segments"]:
            raise IntegrityError(f"Fileset entry {ename!r} has zero segments")
        total_entry_segments += len(emacho["segments"])

    # 5) Check expected native & codeless bundles if provided
    if expected_native_bundles:
        missing_entries = sorted(expected_native_bundles - set(kc.entries))
        missing_plist = sorted(expected_native_bundles - bundle_ids)
        if missing_entries or missing_plist:
            raise IntegrityError(
                f"Expected native bundles missing from KC readback: "
                f"entries={missing_entries}, prelink_info={missing_plist}"
            )
    if expected_codeless_bundles:
        missing_codeless = sorted(expected_codeless_bundles - bundle_ids)
        unexpected_binary = sorted(expected_codeless_bundles & set(kc.entries))
        if missing_codeless or unexpected_binary:
            raise IntegrityError(
                f"Expected codeless bundles mismatch in KC readback: "
                f"missing_prelink={missing_codeless}, unexpected_entries={unexpected_binary}"
            )

    # 6) Optional natives.json consistency check
    natives_info: dict[str, object] | None = None
    if natives_json_path is not None:
        if not natives_json_path.is_file():
            raise IntegrityError(f"Expected natives.json missing: {natives_json_path}")
        try:
            natives_obj = json.loads(natives_json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise IntegrityError(f"Invalid natives.json ({natives_json_path}): {exc}") from exc
        if not isinstance(natives_obj, dict):
            raise IntegrityError("natives.json must be a JSON object mapping symbol -> address")
        natives_info = {
            "path": str(natives_json_path),
            "sha256": sha256_file(natives_json_path),
            "symbol_count": len(natives_obj),
        }

    return {
        "valid": True,
        "kc_path": str(kc_path),
        "size_bytes": file_size,
        "sha256": sha256_file(kc_path),
        "header": hdr,
        "base_va": f"{kc.base:#x}",
        "segment_count": len(kc.segments),
        "total_entry_segment_count": total_entry_segments,
        "segments": [s["name"] for s in kc.segments],
        "fileset_entry_count": len(kc.entries),
        "fileset_entries": sorted(kc.entries),
        "prelink_bundle_count": len(bundle_ids),
        "natives_json": natives_info,
    }


@contextmanager
def _load_isolated_collection_module(release_dir: Path) -> Iterator[object]:
    """Load official tools/build-support/collection.py with KC_DIR rebound to release_dir without touching host /project."""
    col_path = release_dir / "tools/build-support/collection.py"
    if not col_path.is_file():
        raise IntegrityError(f"Missing official collection.py: {col_path}")
    saved_path = list(sys.path)
    saved_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    kc_dir = release_dir / "tools/build-support/kc"
    support_dir = release_dir / "tools/build-support"
    buf = io.StringIO()
    try:
        sys.path.insert(0, str(kc_dir))
        sys.path.insert(0, str(support_dir))
        with redirect_stdout(buf):
            spec = importlib.util.spec_from_file_location("_arm64_port_official_collection", col_path)
            if spec is None or spec.loader is None:
                raise IntegrityError(f"Unable to load {col_path}")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.KC_DIR = kc_dir
            mod.KEEP = release_dir / "kernel/config/desktop-kc-keep.txt"
        yield mod
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_dwb


def _build_collection_subproc_env(
    *,
    project_revision: str,
    board: str,
    lzfse_lib_dirs: list[Path],
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "PROJECT_REVISION": project_revision,
        "BOARD": board,
    }
    if lzfse_lib_dirs:
        joined = ":".join(str(d) for d in lzfse_lib_dirs)
        env["LD_LIBRARY_PATH"] = joined
        env["DYLD_LIBRARY_PATH"] = joined
    if extra:
        env.update(extra)
    return env


def build_bwrap_collection_argv(
    *,
    bwrap_bin: str,
    release_dir: Path,
    sandbox_build_dir: Path,
    persistent_data: bool,
    project_revision: str = DEFAULT_PROJECT_REVISION,
    board: str = DEFAULT_BOARD,
    lzfse_lib_dirs: tuple[Path, ...] = (),
) -> list[str]:
    """Construct outer single-layer unprivileged bwrap argv matching the verified Ubuntu ARM64 KC baseline."""
    argv = [
        bwrap_bin,
        "--unshare-net",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/bin",
        "/bin",
        "--ro-bind",
        "/lib",
        "/lib",
    ]
    if Path("/lib64").exists():
        argv += ["--ro-bind", "/lib64", "/lib64"]
    for idx, ldir in enumerate(lzfse_lib_dirs):
        argv += ["--ro-bind", str(ldir.resolve()), f"/opt/lzfse-{idx}"]
    argv += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(release_dir.resolve()),
        "/project",
        "--bind",
        str(sandbox_build_dir.resolve()),
        "/build",
        "--chdir",
        "/build/builder",
        "--setenv",
        "PROJECT_REVISION",
        project_revision,
        "--setenv",
        "BOARD",
        board,
    ]
    if lzfse_lib_dirs:
        ld_val = ":".join(f"/opt/lzfse-{idx}" for idx in range(len(lzfse_lib_dirs)))
        argv += ["--setenv", "LD_LIBRARY_PATH", ld_val]
    argv += [
        "--",
        "python3",
        "/project/tools/build-support/collection.py",
    ]
    if persistent_data:
        argv.append("--persistent-data")
    return argv


def _execute_existing_stage_collection(
    *,
    stage_project_dir: Path,
    stage_build_dir: Path,
    stage_work_subdir: str,
    audit: dict[str, object],
    persistent_data: bool,
    project_revision: str,
    board: str,
    lzfse_lib_dirs: list[Path],
    timeout_sec: int,
) -> tuple[Path, Path, Path, dict[str, object]]:
    """Run official collection.py directly inside an already-isolated stage (ZERO nested bwrap, ZERO docker)."""
    support = stage_project_dir / "tools/build-support"
    sub_env = _build_collection_subproc_env(
        project_revision=project_revision,
        board=board,
        lzfse_lib_dirs=lzfse_lib_dirs,
    )

    # 1) Decompress kernelcache.release.mac17j -> driver-inputs/desktop_collection.bin if needed
    base_meta = audit["verified"]["base_collection"]
    if base_meta["kind"] == "compressed_im4p_requires_lzfse":
        dest_kc = stage_build_dir / "driver-inputs/desktop_collection.bin"
        dec_proc = run_sandboxed_command(
            [sys.executable, support / "decompress-kernelcache.py", base_meta["path"], dest_kc],
            cwd=stage_build_dir,
            env=sub_env,
            timeout=timeout_sec,
        )
        if dec_proc.returncode != 0:
            err = (dec_proc.stderr or dec_proc.stdout).decode("utf-8", errors="replace").strip()
            raise ToolUnavailableError(f"decompress-kernelcache.py failed (check liblzfse.so.1): {err}")
        dec_sha = sha256_file(dest_kc)
        if dec_sha != audit["pins"]["desktop_collection_sha256"]:
            raise IntegrityError(
                f"Decompressed desktop_collection.bin SHA-256 mismatch: "
                f"expected {audit['pins']['desktop_collection_sha256']}, got {dec_sha}"
            )

    # 2) Execute official /project/tools/build-support/collection.py directly with cwd=/build/builder
    work_cwd = stage_build_dir / stage_work_subdir
    work_cwd.mkdir(parents=True, exist_ok=True)
    argv: list[str | Path] = [sys.executable, support / "collection.py"]
    if persistent_data:
        argv.append("--persistent-data")
    proc = run_sandboxed_command(argv, cwd=work_cwd, env=sub_env, timeout=timeout_sec)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[-2000:]
        raise IntegrityError(f"existing-stage collection.py failed (rc={proc.returncode}): {err}")

    suffix = "-persistent" if persistent_data else ""
    cand_kc = stage_build_dir / f"kernelcollection{suffix}.bin"
    cand_natives = cand_kc.with_suffix(".natives.json")
    cand_log = stage_build_dir / f"collection{suffix}.log"
    readback = verify_kc_readback(
        release_dir=stage_project_dir,
        kc_path=cand_kc,
        natives_json_path=cand_natives,
    )
    return cand_kc, cand_natives, cand_log, readback


def _execute_collection_link_sandbox_rewrite(
    *,
    release_dir: Path,
    build_dir: Path,
    stage: Path,
    audit: dict[str, object],
    persistent_data: bool,
    project_revision: str,
    board: str,
    lzfse_lib_dirs: list[Path],
    timeout_sec: int,
) -> tuple[Path, Path, Path, dict[str, object]]:
    """Run the exact official collection.py --persistent-data workflow in pure Python inside `stage`."""
    pins = audit["pins"]
    verified = audit["verified"]
    support = release_dir / "tools/build-support"
    kc_dir = support / "kc"
    xhci_abi = release_dir / "drivers/soc/usb/host/tooling/k27/xhci-abi.py"
    keep_file = release_dir / "kernel/config/desktop-kc-keep.txt"
    keep = list(pins["keep_bundles"])
    modules = list(pins["modules"])
    base_env = _build_collection_subproc_env(
        project_revision=project_revision,
        board=board,
        lzfse_lib_dirs=lzfse_lib_dirs,
    )

    # 1) Base collection (decompress IM4P if needed)
    base_meta = verified["base_collection"]
    if base_meta["kind"] == "compressed_im4p_requires_lzfse":
        base_kc = stage / "desktop_collection.bin"
        dec_proc = run_sandboxed_command(
            [sys.executable, support / "decompress-kernelcache.py", base_meta["path"], base_kc],
            cwd=stage,
            env=base_env,
            timeout=timeout_sec,
        )
        if dec_proc.returncode != 0:
            err = (dec_proc.stderr or dec_proc.stdout).decode("utf-8", errors="replace").strip()
            raise ToolUnavailableError(f"decompress-kernelcache.py failed (liblzfse.so.1 required): {err}")
        dec_sha = sha256_file(base_kc)
        if dec_sha != pins["desktop_collection_sha256"]:
            raise IntegrityError(
                f"Decompressed desktop_collection.bin SHA-256 mismatch: expected {pins['desktop_collection_sha256']}, got {dec_sha}"
            )
    else:
        base_kc = Path(base_meta["path"])

    kernel = Path(verified["kernel_macho"]["path"])

    # 2) Stage rewritten descriptor JSONs + objects.json (mapping /build -> build_dir without touching host /build!)
    specs, staged_natives_dir = stage_rewritten_descriptors(
        build_dir=build_dir,
        staging_dir=stage,
        descriptor_paths=verified["descriptor_paths"],
        modules=modules,
        readonly_roots=(release_dir,),
    )

    # 3) Route IR0 & normalize Bluetooth codeless kexts
    routed = stage / "desktop_collection.ir0.bin"
    p_ir0 = run_sandboxed_command(
        [sys.executable, xhci_abi, "route-ir0", base_kc, routed], cwd=stage, env=base_env, timeout=timeout_sec
    )
    if p_ir0.returncode != 0:
        raise IntegrityError(f"xhci-abi.py route-ir0 failed: {(p_ir0.stderr or p_ir0.stdout).decode('utf-8', errors='replace')}")

    normalized = stage / "desktop_collection.normalized.bin"
    p_bt = run_sandboxed_command(
        [sys.executable, support / "normalize-bluetooth-codeless.py", routed, normalized],
        cwd=stage,
        env=base_env,
        timeout=timeout_sec,
    )
    if p_bt.returncode != 0:
        raise IntegrityError(
            f"normalize-bluetooth-codeless.py failed: {(p_bt.stderr or p_bt.stdout).decode('utf-8', errors='replace')}"
        )

    # 4) USB profile personality gate + stamp copyrights & version + evict()
    bluetooth = None
    if "Sm8750Bluetooth" in modules:
        bt_idx = modules.index("Sm8750Bluetooth")
        bluetooth = json.loads(specs[bt_idx].read_text(encoding="utf-8"))
        bluetooth.get("patch_personalities", {}).pop("com.apple.iokit.IOUSBHostFamily", None)
        atomic_write_json(specs[bt_idx], bluetooth, mode=0o600, readonly_roots=(release_dir,))

    with _load_isolated_collection_module(release_dir) as col_mod:
        copyrights = col_mod.load_copyrights(specs, release_dir / "drivers")
        version = str(pins["bundle_version"])
        descriptors = [json.loads(p.read_text(encoding="utf-8")) for p in specs]
        identifiers = {spec["bundle"] for spec in descriptors}
        for idx, spec in enumerate(descriptors):
            spec["copyright"] = copyrights[spec["bundle"]]["copyright"]
            spec["version"] = version
            for dep in spec.get("libraries", {}):
                if dep in identifiers:
                    spec["libraries"][dep] = version
            atomic_write_json(specs[idx], spec, mode=0o600, readonly_roots=(release_dir,))
        col_mod.evict(normalized, kernel, keep, descriptors)

    copyrights_file = stage / "copyrights.json"
    atomic_write_json(copyrights_file, copyrights, mode=0o600, readonly_roots=(release_dir,))

    # 5) Layout headroom check (kc27-layout.py) using staged descriptors dir
    p_layout = run_sandboxed_command(
        [
            sys.executable,
            kc_dir / "kc27-layout.py",
            normalized,
            kernel,
            "--keep-file",
            keep_file,
            "--natives",
            staged_natives_dir,
        ],
        cwd=stage,
        env=base_env,
        timeout=timeout_sec,
    )
    if p_layout.returncode != 0:
        raise IntegrityError(
            f"kc27-layout.py failed: {(p_layout.stderr or p_layout.stdout).decode('utf-8', errors='replace')}"
        )

    # 6) Link with kc-build273.py using official mac17j_segments
    segments = pins["mac17j_segments"]
    layout_json = stage / "segments.json"
    atomic_write_json(
        layout_json,
        {"DATA_CONST_START": segments["__DATA_CONST"], "DATA_START": segments["__KLDDATA"]},
        mode=0o600,
        readonly_roots=(release_dir,),
    )
    candidate = stage / "collection.bin"
    link_env = _build_collection_subproc_env(
        project_revision=project_revision,
        board=board,
        lzfse_lib_dirs=lzfse_lib_dirs,
        extra={"KC_NATIVE_PLACEMENT": "best-fit", "KC_SEGADDRS_JSON": str(layout_json)},
    )
    link_argv: list[str | Path] = [
        sys.executable,
        kc_dir / "kc-build273.py",
        normalized,
        kernel,
        candidate,
        "--copyrights",
        copyrights_file,
        "--keep",
        *keep,
        "--native",
        *specs,
    ]
    p_link = run_sandboxed_command(link_argv, cwd=stage, env=link_env, timeout=timeout_sec)
    link_log_bytes = p_link.stdout + p_link.stderr
    link_log_path = stage / "collection-link.log"
    atomic_write_bytes(link_log_path, link_log_bytes, mode=0o644, readonly_roots=(release_dir,))
    if p_link.returncode != 0:
        raise IntegrityError(
            f"kc-build273.py failed (rc={p_link.returncode}): {link_log_bytes.decode('utf-8', errors='replace')[-2000:]}"
        )
    for line in link_log_bytes.decode("utf-8", errors="replace").splitlines():
        if "problem slots" in line and not line.endswith(": 0 problem slots"):
            raise IntegrityError(f"kc-build273.py reported problem slots: {line}")

    # 7) Compact LINKEDIT
    compacted = stage / "collection.compact.bin"
    p_cmp = run_sandboxed_command(
        [sys.executable, support / "compact-kc-linkedit.py", candidate, compacted],
        cwd=stage,
        env=base_env,
        timeout=timeout_sec,
    )
    if p_cmp.returncode != 0:
        raise IntegrityError(
            f"compact-kc-linkedit.py failed: {(p_cmp.stderr or p_cmp.stdout).decode('utf-8', errors='replace')}"
        )
    compacted.replace(candidate)

    # 8) Official verify_bluetooth_stack + official readback + our deep verify_kc_readback
    final_descriptors = [json.loads(p.read_text(encoding="utf-8")) for p in specs]
    native_bundles = {s["bundle"] for s in final_descriptors if "objects" in s}
    codeless_bundles = {s["bundle"] for s in final_descriptors if "objects" not in s}
    with _load_isolated_collection_module(release_dir) as col_mod:
        if bluetooth is not None:
            standin = json.loads(specs[modules.index("ARMPlatformStandIn")].read_text(encoding="utf-8"))
            col_mod.verify_bluetooth_stack(candidate, bluetooth, standin)
        col_mod.readback(candidate, native_bundles, codeless_bundles)

    natives_json = candidate.with_suffix(".natives.json")
    readback_summary = verify_kc_readback(
        release_dir=release_dir,
        kc_path=candidate,
        natives_json_path=natives_json,
        expected_native_bundles=native_bundles,
        expected_codeless_bundles=codeless_bundles,
    )
    return candidate, natives_json, link_log_path, readback_summary


def run_collection_pipeline(config: CollectionLinkConfig) -> dict[str, object]:
    """Run Stage 3 Goal B Kernel Collection (`--persistent-data`) linking or readback verification."""
    if config.isolation_mode not in ("sandbox-rewrite", "bwrap", "existing-stage"):
        raise ValueError(
            f"Unsupported isolation_mode {config.isolation_mode!r}; expected 'sandbox-rewrite', 'bwrap', or 'existing-stage'"
        )
    if config.timeout_sec < 10 or config.timeout_sec > 7200:
        raise ValueError("timeout_sec must be between 10 and 7200")

    # Resolve project & build roots according to explicit isolation boundary
    if config.isolation_mode == "existing-stage":
        effective_project = (config.stage_project_dir or Path("/project")).resolve()
        effective_build = (config.stage_build_dir or config.build_dir or Path("/build")).resolve()
        _check_safe_markers_only(effective_project, role="stage_project_dir")
        _check_safe_markers_only(effective_build, role="stage_build_dir")
        _check_safe_markers_only(config.work_dir, role="work_dir")

        touches_root_project_or_build = any(
            p == f or p.is_relative_to(f)
            for p in (effective_project, effective_build, config.work_dir.resolve())
            for f in FORBIDDEN_HOST_ROOTS
        )
        if touches_root_project_or_build:
            if not config.confirm_isolated_stage:
                raise SecurityBoundaryError(
                    "Refusing to access /project or /build in existing-stage mode without --confirm-isolated-stage "
                    "(prevents polluting an unisolated host filesystem)"
                )
            if effective_project.exists() and not _verify_path_not_writable(effective_project):
                raise SecurityBoundaryError(
                    f"existing-stage safety check failed: {effective_project} is writable! "
                    "Mount /project strictly read-only (--ro-bind) before running existing-stage mode."
                )
        release_dir = effective_project
        build_dir_for_audit: Path | None = effective_build
    else:
        reject_host_root_project_or_build(config.work_dir, role="work_dir")
        if config.build_dir is not None:
            reject_host_root_project_or_build(config.build_dir, role="build_dir")
        release_dir = config.release_dir.resolve()
        build_dir_for_audit = config.build_dir

    if not (release_dir / "tools/build-support/collection.py").is_file():
        raise IntegrityError(f"Invalid release/project dir (missing tools/build-support/collection.py): {release_dir}")

    work_dir = ensure_outside_readonly(config.work_dir, [release_dir])
    work_dir.mkdir(parents=True, exist_ok=True)

    # Standalone readback-only verification mode (--verify-existing)
    if config.verify_existing_kc is not None:
        if config.isolation_mode != "existing-stage":
            reject_host_root_project_or_build(config.verify_existing_kc, role="verify_existing_kc")
            if config.verify_existing_natives is not None:
                reject_host_root_project_or_build(config.verify_existing_natives, role="verify_existing_natives")
        else:
            _check_safe_markers_only(config.verify_existing_kc, role="verify_existing_kc")
        rb = verify_kc_readback(
            release_dir=release_dir,
            kc_path=config.verify_existing_kc.resolve(),
            natives_json_path=config.verify_existing_natives.resolve() if config.verify_existing_natives else None,
            expected_native_bundles=set(config.expected_native_bundles) or None,
            expected_codeless_bundles=set(config.expected_codeless_bundles) or None,
        )
        return {
            "ok": True,
            "schema": 1,
            "stage": "stage3-arm64-collection-link",
            "mode": "verify_existing",
            "isolation_mode": config.isolation_mode,
            "nested_bwrap_invoked": False,
            "docker_invoked": False,
            "published": False,
            "host_root_project_touched": False,
            "host_root_build_touched": False,
            "readback": rb,
        }

    # Resolve and precheck all 4 planned outputs (fresh, disjoint, non-nested, inside work_dir)
    reject_sensitive_or_device_path(Path(config.output_rel), role="output")
    kc_dest = resolve_within_sandbox(work_dir, config.output_rel, readonly_roots=(release_dir,))
    natives_dest = kc_dest.with_suffix(".natives.json")
    log_dest = kc_dest.with_name(f"{kc_dest.stem}.log")
    report_dest = kc_dest.with_name(f"{kc_dest.name}.collection-report.json")
    all_outputs = [kc_dest, natives_dest, log_dest, report_dest]
    for p in all_outputs:
        resolve_within_sandbox(work_dir, p, readonly_roots=(release_dir,))
        if config.isolation_mode != "existing-stage":
            reject_host_root_project_or_build(p, role="output")
    validate_disjoint_fresh_outputs(all_outputs)

    # Audit all required inputs against official pins, prebuilt_dir, liblzfse.so.1 & kc-modules.txt
    audit = audit_collection_inputs(
        release_dir,
        build_dir_for_audit,
        persistent_data=config.persistent_data,
        board=config.board,
        lzfse_lib_dirs=config.lzfse_lib_dirs,
        prebuilt_dir=config.prebuilt_dir,
        allow_stage_build_root=(config.isolation_mode == "existing-stage"),
    )
    validated_lzfse_dirs = [Path(d) for d in audit["verified"]["lzfse_lib_dirs"]]
    bwrap_resolved = shutil.which("bwrap")

    isolation_plan: dict[str, object] = {
        "strategy": config.isolation_mode,
        "persistent_data": config.persistent_data,
        "project_revision": config.project_revision,
        "board": config.board,
        "stage_work_subdir": config.stage_work_subdir,
        "virtual_project_mapping": f"{release_dir} -> /project (read-only)",
        "virtual_build_mapping": (
            f"{build_dir_for_audit.resolve()} -> /build"
            if build_dir_for_audit is not None
            else "unset (--build-dir required)"
        ),
        "host_root_project_touched": False,
        "host_root_build_touched": False,
        "nested_bwrap_invoked": False,
        "docker_invoked": False,
        "bwrap_available": bool(bwrap_resolved),
        "lzfse_library": audit["verified"]["lzfse_library"],
        "lzfse_lib_dirs": audit["verified"]["lzfse_lib_dirs"],
    }
    if config.isolation_mode == "bwrap" and build_dir_for_audit is not None:
        bwrap_cmd = build_bwrap_collection_argv(
            bwrap_bin=bwrap_resolved or "bwrap",
            release_dir=release_dir,
            sandbox_build_dir=build_dir_for_audit.resolve(),
            persistent_data=config.persistent_data,
            project_revision=config.project_revision,
            board=config.board,
            lzfse_lib_dirs=tuple(validated_lzfse_dirs),
        )
        isolation_plan["bwrap_command"] = bwrap_cmd
        isolation_plan["bwrap_command_shell"] = shlex.join(bwrap_cmd)
    elif config.isolation_mode == "existing-stage":
        direct_cmd = [
            "python3",
            str(release_dir / "tools/build-support/collection.py"),
            *(["--persistent-data"] if config.persistent_data else []),
        ]
        isolation_plan["direct_stage_command"] = direct_cmd
        isolation_plan["direct_stage_cwd"] = str((build_dir_for_audit or Path("/build")) / config.stage_work_subdir)
        isolation_plan["direct_stage_env"] = {
            "PROJECT_REVISION": config.project_revision,
            "BOARD": config.board,
            **(
                {"LD_LIBRARY_PATH": ":".join(str(d) for d in validated_lzfse_dirs)}
                if validated_lzfse_dirs
                else {}
            ),
        }

    if config.preview_only:
        return {
            "ok": bool(audit["ready"]),
            "schema": 1,
            "stage": "stage3-arm64-collection-link",
            "mode": "preview_only",
            "ready": audit["ready"],
            "published": False,
            "isolation": isolation_plan,
            "planned_outputs": [str(p) for p in all_outputs],
            "pins": audit["pins"],
            "inputs_verified": {
                "base_collection": audit["verified"]["base_collection"],
                "kernel_macho": audit["verified"]["kernel_macho"],
                "lzfse_library": audit["verified"]["lzfse_library"],
                "modules_verified": audit["verified"]["modules_verified"],
                "modules_total": audit["verified"]["modules_total"],
            },
            "gaps": audit["gaps"],
            "note": (
                f"Preview-only KC link audit ({config.isolation_mode}) completed without touching host /project or /build "
                "and without nested bwrap or Docker."
            ),
        }

    # Fail-closed immediately when any required KC link input is missing or mismatched!
    if not audit["ready"]:
        return {
            "ok": False,
            "schema": 1,
            "stage": "stage3-arm64-collection-link",
            "mode": "execute",
            "status": "blocked_missing_or_mismatched_kc_inputs",
            "ready": False,
            "published": False,
            "isolation": isolation_plan,
            "planned_outputs": [str(p) for p in all_outputs],
            "gaps": audit["gaps"],
            "note": (
                "Fail-closed: required KernelCache / liblzfse.so.1 / prebuilt / kernel.macho / kext descriptor inputs "
                "are missing or failed SHA-256 verification. Linking halted with zero files published."
            ),
        }

    assert build_dir_for_audit is not None
    broot = build_dir_for_audit.resolve()

    with tempfile.TemporaryDirectory(prefix=".stage3-kc-", dir=work_dir) as tmp_str:
        stage = Path(tmp_str)
        if config.isolation_mode == "existing-stage":
            # Execute directly inside the externally-prepared bubblewrap stage (ZERO nested bwrap, ZERO docker!)
            cand_kc, cand_natives, cand_log, readback = _execute_existing_stage_collection(
                stage_project_dir=release_dir,
                stage_build_dir=broot,
                stage_work_subdir=config.stage_work_subdir,
                audit=audit,
                persistent_data=config.persistent_data,
                project_revision=config.project_revision,
                board=config.board,
                lzfse_lib_dirs=validated_lzfse_dirs,
                timeout_sec=config.timeout_sec,
            )
        elif config.isolation_mode == "bwrap":
            if not bwrap_resolved:
                raise ToolUnavailableError(
                    "bwrap not found in PATH; use --isolation-mode sandbox-rewrite or existing-stage"
                )
            bwrap_build = stage / "bwrap-build"
            shutil.copytree(broot, bwrap_build, symlinks=False)
            (bwrap_build / config.stage_work_subdir).mkdir(parents=True, exist_ok=True)
            argv = build_bwrap_collection_argv(
                bwrap_bin=bwrap_resolved,
                release_dir=release_dir,
                sandbox_build_dir=bwrap_build,
                persistent_data=config.persistent_data,
                project_revision=config.project_revision,
                board=config.board,
                lzfse_lib_dirs=tuple(validated_lzfse_dirs),
            )
            proc = run_sandboxed_command(argv, cwd=stage, timeout=config.timeout_sec)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[-2000:]
                raise IntegrityError(f"bwrap collection.py failed (rc={proc.returncode}): {err}")
            suffix = "-persistent" if config.persistent_data else ""
            cand_kc = bwrap_build / f"kernelcollection{suffix}.bin"
            cand_natives = cand_kc.with_suffix(".natives.json")
            cand_log = bwrap_build / f"collection{suffix}.log"
            readback = verify_kc_readback(
                release_dir=release_dir,
                kc_path=cand_kc,
                natives_json_path=cand_natives,
            )
        else:
            cand_kc, cand_natives, cand_log, readback = _execute_collection_link_sandbox_rewrite(
                release_dir=release_dir,
                build_dir=broot,
                stage=stage,
                audit=audit,
                persistent_data=config.persistent_data,
                project_revision=config.project_revision,
                board=config.board,
                lzfse_lib_dirs=validated_lzfse_dirs,
                timeout_sec=config.timeout_sec,
            )

        report: dict[str, object] = {
            "ok": True,
            "schema": 1,
            "stage": "stage3-arm64-collection-link",
            "mode": "execute",
            "ready": True,
            "published": True,
            "isolation": isolation_plan,
            "outputs": {
                "kernelcollection_bin": str(kc_dest),
                "natives_json": str(natives_dest),
                "link_log": str(log_dest),
                "report_json": str(report_dest),
            },
            "digests": {
                "kernelcollection_sha256": sha256_file(cand_kc),
                "natives_json_sha256": sha256_file(cand_natives),
                "link_log_sha256": sha256_file(cand_log),
            },
            "readback": readback,
        }
        tmp_report = stage / "staged-collection-report.json"
        atomic_write_json(tmp_report, report, mode=0o644, readonly_roots=(release_dir,))

        _publish_files_transactionally([
            (cand_kc, kc_dest, 0o600),
            (cand_natives, natives_dest, 0o644),
            (cand_log, log_dest, 0o644),
            (tmp_report, report_dest, 0o644),
        ])
        return report
