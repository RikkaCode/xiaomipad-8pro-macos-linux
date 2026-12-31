# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 4 Goal B: Official Trust Cache Verification, PersistOverlay Alignment, and
`tools/installer-pack` Format-2 USB Bundle Preflight & Fail-Closed Packaging.

Aligned with official v2.4.2 (`52775f7`) release files (strictly read-only):
- `image/apple_trust.py` & `image/trust_gate.py` (version-2 trust cache modules, CDHash gate)
- `image/system_disk.py` (`store_image`, `store_header_image`, `empty_seed`, `StoreImage.pages`)
- `tools/installer/layout.py` (`disk_capacity_mib("android-macos")` = `454910 MiB` on 512 GB / `205953 MiB` on 256 GB; `macos_bytes`)
- `tools/installer/esp_firmware.py` & `tools/build-support/firmware_cache.py` (17 pinned piano firmware)
- `tools/boot-hook.py` (`validate_stage0_template`, `read_uefi_input` splash DTB)
- `boot/menu/config.py` (`generate_unixnu_toml`)
- `tools/installer-pack` (format-2 `install.json`, `VERSION`, `BOOT.BIN` seed binding, `AVBf` footer)

Fail-closed invariants:
- NEVER weakens identity, signature, trust-cache, AVB, seed, or SHA-256 checks.
- Missing ANY required component or firmware (when `require_firmware=True`, default) emits exact
  structured `gaps` and refuses to publish any USB bundle (zero output files).
- Pre-checks all output paths (fresh, distinct, non-nested) and rolls back partial publications on
  any mid-publish error without deleting pre-existing third-party files or directories.
"""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import sys
import tempfile
from typing import Iterator

from .apfs_backend import (
    MIB,
    UnprivilegedUserlandApfsBackend,
    _isolated_official_import,
)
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
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_bytes,
    sha256_file,
)
from .system_disk_pipeline import (
    PAGE,
    SECTOR,
    _encapsulate_and_verify_persist_overlay_store,
    _reject_release_input_unsafe_path,
    verify_gpt_disk,
)

OFFICIAL_VERSION = "2.4.2"
OFFICIAL_SHORT_REVISION = "52775f7"
BUNDLE_FORMAT_VERSION = 2
DEFAULT_LAYOUT = "android-macos"
DEFAULT_DISK_GIB = 512

REQUIRED_BASE_ROLES: tuple[str, ...] = (
    "payload",
    "installer",
    "stage0",
    "uefi_esp",
    "uni_xnu_efi",
    "unixnu_toml",
    "disk",
    "disk_header",
    "version",
    "esp",
)


@dataclass(frozen=True)
class UsbBundleConfig:
    release_dir: Path
    toolchain_dir: Path
    work_dir: Path
    bundle_dir_rel: str = "usb-bundle"
    layout: str = DEFAULT_LAYOUT
    disk_gib: int = DEFAULT_DISK_GIB
    disk_sectors: int | None = None
    android_gib: int | None = None
    linux_gib: int | None = None
    version: str = OFFICIAL_VERSION
    revision: str = OFFICIAL_SHORT_REVISION
    disk_path: Path | None = None
    payload_path: Path | None = None
    installer_image_path: Path | None = None
    stage0_path: Path | None = None
    uefi_esp_path: Path | None = None
    esp_files_dir: Path | None = None
    apple_trustcache_path: Path | None = None
    graphics_trustcache_path: Path | None = None
    require_firmware: bool = True
    preview_only: bool = False
    verify_bundle_dir: Path | None = None


@contextmanager
def _isolated_installer_import(release_dir: Path) -> Iterator[io.StringIO]:
    """Temporarily expose official tools/installer, tools, image, boot/menu on sys.path (strict restore)."""
    saved = list(sys.path)
    saved_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    extras = [
        str((release_dir / "tools/installer").resolve()),
        str((release_dir / "tools").resolve()),
        str((release_dir / "image").resolve()),
        str((release_dir / "boot/menu").resolve()),
    ]
    buf = io.StringIO()
    for p in reversed(extras):
        if p not in sys.path:
            sys.path.insert(0, p)
    try:
        with redirect_stdout(buf):
            yield buf
    finally:
        sys.path[:] = saved
        sys.dont_write_bytecode = saved_dwb


def _load_official_module(release_dir: Path, rel_path: str, mod_name: str):
    target = release_dir / rel_path
    if not target.is_file():
        raise IntegrityError(f"Missing official release file: {target}")
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise IntegrityError(f"Unable to load official module: {target}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def compute_official_layout_geometry(
    release_dir: Path,
    *,
    layout: str = DEFAULT_LAYOUT,
    disk_gib: int = DEFAULT_DISK_GIB,
    disk_sectors: int | None = None,
    android_gib: int | None = None,
    linux_gib: int | None = None,
) -> dict[str, object]:
    """Compute exact disk capacity (e.g. 454910 MiB for android-macos 512 GB, 205953 MiB for 256 GB) and store_bytes via official tools/installer/layout.py."""
    with _isolated_installer_import(release_dir):
        layout_mod = _load_official_module(release_dir, "tools/installer/layout.py", "_arm64_port_official_layout")
        if layout not in layout_mod.LAYOUTS:
            raise ValueError(f"Unsupported official layout {layout!r}; expected one of {layout_mod.LAYOUTS!r}")
        if disk_sectors is None:
            if disk_gib not in layout_mod.DISK_PRESETS:
                raise ValueError(f"Unsupported disk_gib {disk_gib}; expected one of {sorted(layout_mod.DISK_PRESETS)}")
            eff_sectors = int(layout_mod.DISK_PRESETS[disk_gib])
        else:
            eff_sectors = int(disk_sectors)
        sizes = dict(disk_sectors=eff_sectors, android_gib=android_gib, linux_gib=linux_gib)
        capacity_mib = int(layout_mod.disk_capacity_mib(layout, **sizes))
        store_bytes = int(layout_mod.macos_bytes(layout, **sizes))
        systems = list(layout_mod.LAYOUT_SYSTEMS[layout])
    return {
        "layout": layout,
        "systems": systems,
        "disk_sectors": eff_sectors,
        "capacity_mib": capacity_mib,
        "capacity_bytes": capacity_mib * MIB,
        "store_bytes": store_bytes,
    }


def verify_trustcache_blob(
    release_dir: Path,
    blob: bytes,
    *,
    expected_cdhashes: set[tuple[str, int]] | None = None,
) -> dict[str, object]:
    """Strictly verify a DarwinBoot version-2 trust cache bundle via official image/trust_gate.py."""
    if not blob:
        raise IntegrityError("Trust cache blob is empty")
    with _isolated_official_import(release_dir):
        tg_mod = _load_official_module(release_dir, "image/trust_gate.py", "_arm64_port_official_trust_gate")
        try:
            mods = tg_mod.modules(blob)
            hashes = tg_mod.trusted(blob)
        except Exception as exc:
            raise IntegrityError(f"Invalid version-2 trust cache structure: {exc}") from exc

    if expected_cdhashes is not None:
        missing = sorted(expected_cdhashes - hashes)
        if missing:
            raise IntegrityError(f"Trust cache missing {len(missing)} expected CDHash entries (first: {missing[0]})")

    return {
        "valid": True,
        "size_bytes": len(blob),
        "sha256": sha256_bytes(blob),
        "module_count": len(mods),
        "entry_count": len(hashes),
    }


def build_trustcache_from_inventory(
    release_dir: Path,
    records: list[dict[str, object]],
    base_trustcache_blob: bytes,
) -> tuple[bytes, dict[str, object]]:
    """Build combined trust cache via official image/trust_gate.py make_trust() and readback-verify it."""
    verify_trustcache_blob(release_dir, base_trustcache_blob)
    with _isolated_official_import(release_dir):
        tg_mod = _load_official_module(release_dir, "image/trust_gate.py", "_arm64_port_official_trust_gate")
        try:
            combined = tg_mod.make_trust(records, base_trustcache_blob)
        except Exception as exc:
            raise IntegrityError(f"Official trust_gate.make_trust failed: {exc}") from exc
        checked, _ = tg_mod.signable_records(records)
        expected = {(r["cdhash"], r["hash_type"]) for r in checked}
    readback = verify_trustcache_blob(release_dir, combined, expected_cdhashes=expected)
    return combined, readback


def build_apple_trustcache_from_im4p(release_dir: Path, cache_dir: Path) -> tuple[bytes, dict[str, object]]:
    """Build official Apple-only trust cache sidecar via image/apple_trust.py and readback-verify it."""
    _reject_release_input_unsafe_path(cache_dir, role="apple_trustcache_cache_dir")
    cdir = cache_dir.resolve()
    apple_lock = release_dir / "pins/apple.lock.toml"
    import tomllib
    members = tomllib.loads(apple_lock.read_text(encoding="utf-8"))["member"]
    scoped = [m for m in members if m.get("source") == cdir.name]
    with _isolated_official_import(release_dir):
        at_mod = _load_official_module(release_dir, "image/apple_trust.py", "_arm64_port_official_apple_trust")
        try:
            blob = at_mod.apple_bundle(cdir, scoped)
        except Exception as exc:
            raise IntegrityError(f"Official apple_trust.apple_bundle failed: {exc}") from exc
    readback = verify_trustcache_blob(release_dir, blob)
    return blob, readback


def _parse_boot_bin_payload(release_dir: Path, payload_path: Path) -> dict[str, object]:
    """Read-only inspect BOOT.BIN (4 sizes + 1024-byte cmdline + KC + DT + packed RAM disks + trustcache)."""
    with _isolated_official_import(release_dir):
        tg_mod = _load_official_module(release_dir, "image/trust_gate.py", "_arm64_port_official_trust_gate")
        pr_mod = _load_official_module(release_dir, "image/packed_ramdisk.py", "_arm64_port_official_packed_ramdisk")
        try:
            parts = tg_mod.payload(payload_path)
        except Exception as exc:
            raise IntegrityError(f"Invalid BOOT.BIN payload ({payload_path}): {exc}") from exc
        disks = pr_mod.split(parts[2])
        if not (1 <= len(disks) <= 2):
            raise IntegrityError(f"BOOT.BIN must carry 1 or 2 RAM disks (seed [+ project]), got {len(disks)}")
        seed = disks[0]
        if len(seed) < 32:
            raise IntegrityError("BOOT.BIN system disk seed truncated")
        magic, ver, page, logical, count = struct.unpack_from("<8sIIQQ", seed)
        if (magic, ver, page, count) != (b"DBRDISK1", 1, PAGE, 0):
            raise IntegrityError(f"BOOT.BIN does not carry an empty DBRDISK1 seed: {(magic, ver, page, count)!r}")
        tc_info = verify_trustcache_blob(release_dir, parts[3])
    return {
        "valid": True,
        "sha256": sha256_file(payload_path),
        "size_bytes": payload_path.stat().st_size,
        "seed_logical_bytes": logical,
        "seed_sha256": sha256_bytes(seed),
        "has_project_ramdisk": len(disks) == 2,
        "project_ramdisk_sha256": sha256_bytes(disks[1]) if len(disks) == 2 else None,
        "embedded_trustcache": tc_info,
    }


def _compute_root_code_sha256(release_dir: Path, disk_path: Path) -> str:
    """Replicate official tools/installer-pack root_code(disk) against sibling root-inventory.json."""
    inv_path = disk_path.parent / "root-inventory.json"
    if not inv_path.is_file():
        raise IntegrityError(f"Missing sibling root-inventory.json beside {disk_path}")
    with _isolated_official_import(release_dir):
        ri_mod = _load_official_module(release_dir, "image/root_inputs.py", "_arm64_port_official_root_inputs")
        inventory = json.loads(inv_path.read_text(encoding="utf-8"))
        if inventory.get("root_stat") != ri_mod.disk_stat(disk_path):
            raise IntegrityError(f"{inv_path} root_stat does not match current {disk_path}; rebuild volumes")
        records = sorted(inventory["records"], key=lambda r: (r["path"], r["cpu"], r["subtype"]))
        return hashlib.sha256(json.dumps(records, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def verify_usb_bundle_manifest(release_dir: Path, bundle_dir: Path, *, require_firmware: bool = True) -> dict[str, object]:
    """Read-only verify a packaged format-2 USB bundle directory (install.json, VERSION, roles, SHA-256s, firmware)."""
    _reject_release_input_unsafe_path(bundle_dir, role="bundle_dir")
    bdir = bundle_dir.resolve()
    inst_json = bdir / "install.json"
    if not inst_json.is_file():
        raise IntegrityError(f"Missing install.json in bundle directory: {bdir}")
    manifest = json.loads(inst_json.read_text(encoding="utf-8"))
    if manifest.get("format") != BUNDLE_FORMAT_VERSION:
        raise IntegrityError(f"Unsupported install.json format: {manifest.get('format')!r} (expected {BUNDLE_FORMAT_VERSION})")
    files = manifest.get("files")
    if not isinstance(files, dict):
        raise IntegrityError("install.json missing 'files' map")

    # Verify all mandatory format-2 roles exist
    missing_roles = [r for r in REQUIRED_BASE_ROLES if r not in files]
    if missing_roles:
        raise IntegrityError(f"install.json missing mandatory role(s): {missing_roles}")

    verified_files: dict[str, dict[str, object]] = {}
    for role, meta in files.items():
        if not isinstance(meta, dict):
            raise IntegrityError(f"Malformed file entry for role {role!r}")
        name = str(meta.get("name", ""))
        exp_bytes = meta.get("bytes")
        exp_sha = str(meta.get("sha256", "")).lower()
        if not name or "/" in name or name in (".", ".."):
            raise IntegrityError(f"Unsafe bundle filename for role {role!r}: {name!r}")
        fpath = bdir / name
        if fpath.is_symlink() or not fpath.is_file():
            raise IntegrityError(f"Bundle member missing or symlink for role {role!r}: {fpath}")
        act_bytes = fpath.stat().st_size
        act_sha = sha256_file(fpath)
        if act_bytes != exp_bytes or act_sha != exp_sha:
            raise IntegrityError(
                f"Bundle member SHA-256/size mismatch for role {role!r} ({name}): "
                f"expected ({exp_bytes}, {exp_sha}), got ({act_bytes}, {act_sha})"
            )
        verified_files[role] = {"name": name, "bytes": act_bytes, "sha256": act_sha}

    # Verify VERSION file matches manifest metadata
    ver_obj = json.loads((bdir / files["version"]["name"]).read_text(encoding="utf-8"))
    if ver_obj.get("version") != manifest.get("version") or ver_obj.get("disk_bytes") != manifest.get("disk_bytes"):
        raise IntegrityError("VERSION file disagrees with install.json metadata")
    if ver_obj.get("root_code_sha256") != manifest.get("root_code_sha256"):
        raise IntegrityError("VERSION root_code_sha256 disagrees with install.json")

    # Verify firmware roles if required or present
    fw_roles = {r for r in files if r.startswith("esp_firmware")}
    if require_firmware or fw_roles:
        with _isolated_installer_import(release_dir):
            fw_cache = runpy.run_path(str(release_dir / "tools/build-support/firmware_cache.py"))
            pins = fw_cache["pins"]()
        expected_fw_roles = {"esp_firmware", *(f"esp_firmware_{i:02}" for i in range(len(pins)))}
        if fw_roles != expected_fw_roles:
            raise IntegrityError(
                f"Incomplete ESP firmware roles in install.json: missing {sorted(expected_fw_roles - fw_roles)}"
            )
        if ver_obj.get("esp_firmware_sha256") != files["esp_firmware"]["sha256"]:
            raise IntegrityError("VERSION esp_firmware_sha256 does not match esp-firmware.json SHA-256")

    return {
        "valid": True,
        "bundle_dir": str(bdir),
        "format": manifest["format"],
        "layout": manifest.get("layout"),
        "version": manifest.get("version"),
        "disk_bytes": manifest.get("disk_bytes"),
        "store_bytes": manifest.get("store_bytes"),
        "root_code_sha256": manifest.get("root_code_sha256"),
        "firmware_roles_count": len(fw_roles),
        "verified_role_count": len(verified_files),
    }


def audit_usb_bundle_inputs(config: UsbBundleConfig, release_dir: Path, vt) -> dict[str, object]:
    """Comprehensive fail-closed preflight audit of every official `tools/installer-pack` component."""
    geom = compute_official_layout_geometry(
        release_dir,
        layout=config.layout,
        disk_gib=config.disk_gib,
        disk_sectors=config.disk_sectors,
        android_gib=config.android_gib,
        linux_gib=config.linux_gib,
    )
    gaps: list[dict[str, object]] = []
    present: dict[str, object] = {}

    # 0) Check Stage 1 native host tools (`blkstream-host`, `macho-inventory`)
    for tool_name in ("blkstream-host", "macho-inventory"):
        if tool_name not in vt.tool_paths:
            gaps.append({"id": tool_name, "role": "host_tool", "reason": f"missing_stage1_tool_{tool_name}"})
        else:
            present[tool_name] = str(vt.tool_paths[tool_name])

    # 1) System disk + exact capacity + GPT + sibling root-inventory.json
    disk_bytes: int | None = None
    root_code_sha: str | None = None
    if config.disk_path is None:
        gaps.append({
            "id": "disk",
            "flag": "--disk",
            "expected_mib": geom["capacity_mib"],
            "reason": "missing_system_disk",
        })
    else:
        _reject_release_input_unsafe_path(config.disk_path, role="disk")
        dp = config.disk_path.resolve()
        if not dp.is_file():
            gaps.append({"id": "disk", "path": str(dp), "reason": "disk_not_found"})
        else:
            disk_bytes = dp.stat().st_size
            if disk_bytes != geom["capacity_bytes"]:
                gaps.append({
                    "id": "disk",
                    "path": str(dp),
                    "expected_bytes": geom["capacity_bytes"],
                    "actual_bytes": disk_bytes,
                    "reason": f"disk_size_mismatch_expected_{geom['capacity_mib']}_mib",
                })
            else:
                try:
                    isc_w = (MIB, 1024 * MIB)
                    main_w = (MIB + 1024 * MIB, disk_bytes - MIB - 1024 * MIB - MIB)
                    gpt_ok = verify_gpt_disk(dp, expected_isc=isc_w, expected_main=main_w)
                    root_code_sha = _compute_root_code_sha256(release_dir, dp)
                    present["disk"] = {
                        "path": str(dp),
                        "bytes": disk_bytes,
                        "gpt_valid": gpt_ok["valid"],
                        "root_code_sha256": root_code_sha,
                    }
                except Exception as exc:
                    gaps.append({"id": "disk", "path": str(dp), "reason": f"disk_or_inventory_invalid: {exc}"})

    # 2) BOOT.BIN payload + DBRDISK1 seed match + embedded trust cache
    if config.payload_path is None:
        gaps.append({"id": "payload", "flag": "--payload", "reason": "missing_boot_bin_payload"})
    else:
        _reject_release_input_unsafe_path(config.payload_path, role="payload")
        pp = config.payload_path.resolve()
        if not pp.is_file():
            gaps.append({"id": "payload", "path": str(pp), "reason": "payload_not_found"})
        else:
            try:
                pinfo = _parse_boot_bin_payload(release_dir, pp)
                if pinfo["seed_logical_bytes"] != geom["capacity_bytes"]:
                    gaps.append({
                        "id": "payload",
                        "path": str(pp),
                        "expected_seed_bytes": geom["capacity_bytes"],
                        "actual_seed_bytes": pinfo["seed_logical_bytes"],
                        "reason": "boot_bin_seed_size_mismatch",
                    })
                else:
                    present["payload"] = {"path": str(pp), **pinfo}
            except Exception as exc:
                gaps.append({"id": "payload", "path": str(pp), "reason": f"invalid_boot_bin: {exc}"})

    # 3) installer.img (must have AVBf footer at -64)
    if config.installer_image_path is None:
        gaps.append({"id": "installer", "flag": "--installer-image", "reason": "missing_installer_image"})
    else:
        _reject_release_input_unsafe_path(config.installer_image_path, role="installer_image")
        ip = config.installer_image_path.resolve()
        if not ip.is_file():
            gaps.append({"id": "installer", "path": str(ip), "reason": "installer_image_not_found"})
        else:
            sz = ip.stat().st_size
            with ip.open("rb") as fh:
                if sz < 64:
                    magic = b""
                else:
                    fh.seek(-64, os.SEEK_END)
                    magic = fh.read(4)
            if magic != b"AVBf":
                gaps.append({"id": "installer", "path": str(ip), "reason": "installer_image_not_avb_sealed"})
            else:
                present["installer"] = {"path": str(ip), "bytes": sz, "sha256": sha256_file(ip), "avb_footer": "AVBf"}

    # 4) stage0.bin & uefi-esp.img via official tools/boot-hook.py
    hook_mod = runpy.run_path(str(release_dir / "tools/boot-hook.py"))
    if config.stage0_path is None:
        gaps.append({"id": "stage0", "flag": "--stage0", "reason": "missing_stage0_bin"})
    else:
        _reject_release_input_unsafe_path(config.stage0_path, role="stage0")
        sp = config.stage0_path.resolve()
        if not sp.is_file():
            gaps.append({"id": "stage0", "path": str(sp), "reason": "stage0_not_found"})
        else:
            try:
                hook_mod["validate_stage0_template"](sp.read_bytes())
                present["stage0"] = {"path": str(sp), "bytes": sp.stat().st_size, "sha256": sha256_file(sp)}
            except Exception as exc:
                gaps.append({"id": "stage0", "path": str(sp), "reason": f"invalid_stage0: {exc}"})

    if config.uefi_esp_path is None:
        gaps.append({"id": "uefi_esp", "flag": "--uefi-esp", "reason": "missing_uefi_esp_img"})
    else:
        _reject_release_input_unsafe_path(config.uefi_esp_path, role="uefi_esp")
        up = config.uefi_esp_path.resolve()
        if not up.is_file():
            gaps.append({"id": "uefi_esp", "path": str(up), "reason": "uefi_esp_not_found"})
        else:
            try:
                uinfo = hook_mod["read_uefi_input"](up.read_bytes())
                if not uinfo.get("dtb"):
                    raise ValueError("missing ABL splash handoff DTB")
                present["uefi_esp"] = {"path": str(up), "bytes": up.stat().st_size, "sha256": sha256_file(up), "has_dtb": True}
            except Exception as exc:
                gaps.append({"id": "uefi_esp", "path": str(up), "reason": f"invalid_uefi_esp: {exc}"})

    # 5) esp_files (EFI/UniXNU/UniXNU.efi + Ext4Dxe.efi for linux layouts + 17 pinned piano firmware)
    if config.esp_files_dir is None:
        gaps.append({"id": "esp_files", "flag": "--esp-files", "reason": "missing_esp_files_dir"})
    else:
        _reject_release_input_unsafe_path(config.esp_files_dir, role="esp_files")
        ep = config.esp_files_dir.resolve()
        if not ep.is_dir():
            gaps.append({"id": "esp_files", "path": str(ep), "reason": "esp_files_dir_not_found"})
        else:
            unixnu = ep / "EFI/UniXNU/UniXNU.efi"
            if not unixnu.is_file():
                gaps.append({"id": "uni_xnu_efi", "expected_path": str(unixnu), "reason": "missing_unixnu_efi"})
            else:
                present["uni_xnu_efi"] = {"path": str(unixnu), "sha256": sha256_file(unixnu)}
            if "linux" in geom["systems"]:
                ext4 = ep / "EFI/UniXNU/Ext4Dxe.efi"
                if not ext4.is_file():
                    gaps.append({"id": "ext4_dxe", "expected_path": str(ext4), "reason": "missing_ext4_dxe_efi"})
                else:
                    present["ext4_dxe"] = {"path": str(ext4), "sha256": sha256_file(ext4)}

            # Check official 17 pinned piano firmware files under EFI/DARWIN/firmware/current
            fw_base = ep / "EFI/DARWIN/firmware/current"
            with _isolated_installer_import(release_dir):
                fw_cache = runpy.run_path(str(release_dir / "tools/build-support/firmware_cache.py"))
                pins = fw_cache["pins"]()
            if config.require_firmware or fw_base.exists():
                complete_path = fw_base / "COMPLETE"
                missing_paths = [pin["path"] for pin in pins if not (fw_base / pin["path"]).is_file()]
                if not complete_path.is_file():
                    gaps.append({
                        "id": "esp_firmware",
                        "expected_path": str(complete_path),
                        "expected_firmware_count": len(pins),
                        "present_firmware_count": len(pins) - len(missing_paths),
                        "missing_firmware_count": len(missing_paths),
                        "missing_firmware_paths": missing_paths,
                        "reason": "missing_owner_esp_firmware_complete_inventory",
                    })
                else:
                    try:
                        data = fw_cache["read_file"](fw_base, "COMPLETE", 65536)
                        rec = fw_cache["parse_inventory"](data, pins)
                        verified_fw = []
                        for pin in pins:
                            try:
                                info, _ = fw_cache["inspect_file"](fw_base, pin, rec)
                                verified_fw.append(info)
                            except Exception as exc:
                                gaps.append({
                                    "id": f"esp_firmware:{pin['path']}",
                                    "firmware_path": pin["path"],
                                    "expected_path": str(fw_base / pin["path"]),
                                    "reason": f"invalid_or_missing_firmware: {exc}",
                                })
                        if len(verified_fw) == len(pins):
                            present["esp_firmware"] = {
                                "count": len(verified_fw),
                                "complete_sha256": sha256_bytes(data),
                            }
                    except Exception as exc:
                        gaps.append({
                            "id": "esp_firmware",
                            "path": str(complete_path),
                            "missing_firmware_paths": missing_paths,
                            "reason": f"invalid_firmware_inventory: {exc}",
                        })

    # 6) Official trust caches (apple.trustcache required; graphics.trustcache optional/verified when supplied)
    if config.apple_trustcache_path is None:
        gaps.append({"id": "apple_trustcache", "flag": "--apple-trustcache", "reason": "missing_apple_trustcache"})
    else:
        _reject_release_input_unsafe_path(config.apple_trustcache_path, role="apple_trustcache")
        ap_tc = config.apple_trustcache_path.resolve()
        if not ap_tc.is_file():
            gaps.append({"id": "apple_trustcache", "path": str(ap_tc), "reason": "apple_trustcache_not_found"})
        else:
            try:
                present["apple_trustcache"] = verify_trustcache_blob(release_dir, ap_tc.read_bytes())
            except IntegrityError as exc:
                gaps.append({"id": "apple_trustcache", "path": str(ap_tc), "reason": str(exc)})

    if config.graphics_trustcache_path is not None:
        _reject_release_input_unsafe_path(config.graphics_trustcache_path, role="graphics_trustcache")
        gr_tc = config.graphics_trustcache_path.resolve()
        if not gr_tc.is_file():
            gaps.append({"id": "graphics_trustcache", "path": str(gr_tc), "reason": "graphics_trustcache_not_found"})
        else:
            try:
                present["graphics_trustcache"] = verify_trustcache_blob(release_dir, gr_tc.read_bytes())
            except IntegrityError as exc:
                gaps.append({"id": "graphics_trustcache", "path": str(gr_tc), "reason": str(exc)})

    # 7) mtools availability (`mformat`, `mmd`, `mcopy`) required by official tools/installer-pack for esp.fat
    for mtool in ("mformat", "mmd", "mcopy"):
        found = shutil.which(mtool)
        if not found:
            gaps.append({"id": f"mtools:{mtool}", "role": "host_tool", "reason": f"missing_mtools_binary_{mtool}"})
        else:
            present[f"mtools:{mtool}"] = found

    return {
        "ready": len(gaps) == 0,
        "geometry": geom,
        "require_firmware": config.require_firmware,
        "present": present,
        "gaps": gaps,
    }


def _pack_esp_fat_with_mtools(
    *,
    stage: Path,
    esp_fat_out: Path,
    esp_files_dir: Path,
    unixnu_toml: Path,
    boot_bin: Path,
    version_file: Path,
) -> None:
    """Create 1 GiB FAT32 esp.fat matching tools/installer-pack:304-314."""
    gib = 1024 * MIB
    commands = [
        [
            "mformat", "-i", esp_fat_out, "-C", "-F", "-S", "5", "-M", "4096",
            "-T", str(gib // SECTOR), "-h", "1", "-s", "1", "-c", "1", "-H", "0",
            "-v", "MACOS_ESP", "::",
        ],
        ["mmd", "-i", esp_fat_out, "::/EFI"],
        ["mmd", "-i", esp_fat_out, "::/EFI/DARWIN"],
        ["mmd", "-i", esp_fat_out, "::/EFI/UniXNU"],
    ]
    for entry in sorted(esp_files_dir.iterdir()):
        commands.append(["mcopy", "-i", esp_fat_out, "-s", "-o", entry, "::/"])
    commands += [
        ["mcopy", "-i", esp_fat_out, "-o", unixnu_toml, "::/EFI/UniXNU/unixnu.toml"],
        ["mcopy", "-i", esp_fat_out, "-o", boot_bin, "::/EFI/DARWIN/BOOT.BIN"],
        ["mcopy", "-i", esp_fat_out, "-o", version_file, "::/EFI/DARWIN/VERSION"],
    ]
    for argv in commands:
        proc = run_sandboxed_command(argv, cwd=stage, timeout=300)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise IntegrityError(f"mtools command failed ({argv[0]} rc={proc.returncode}): {err}")


def run_usb_bundle_pipeline(config: UsbBundleConfig) -> dict[str, object]:
    """Run Stage 4 Goal B: USB bundle preflight, standalone verify, or fail-closed format-2 packaging."""
    backend = UnprivilegedUserlandApfsBackend(config.release_dir, config.toolchain_dir, config.work_dir)
    vt = backend.verify_toolchain()

    if config.verify_bundle_dir is not None:
        vrep = verify_usb_bundle_manifest(
            backend.release_dir,
            config.verify_bundle_dir,
            require_firmware=config.require_firmware,
        )
        return {
            "ok": True,
            "schema": 1,
            "stage": "stage4-arm64-usb-bundle",
            "mode": "verify_bundle",
            "published": False,
            "verification": vrep,
        }

    bundle_dest = resolve_within_sandbox(backend.work_dir, config.bundle_dir_rel, readonly_roots=(backend.release_dir,))
    report_dest = bundle_dest.with_name(f"{bundle_dest.name}.usb-bundle-report.json")
    validate_disjoint_fresh_outputs([bundle_dest, report_dest])

    audit = audit_usb_bundle_inputs(config, backend.release_dir, vt)

    if config.preview_only:
        return {
            "ok": bool(audit["ready"]),
            "schema": 1,
            "stage": "stage4-arm64-usb-bundle",
            "mode": "preview_only",
            "ready": audit["ready"],
            "installable": False,
            "published": False,
            "version": config.version,
            "revision": config.revision,
            "geometry": audit["geometry"],
            "require_firmware": config.require_firmware,
            "planned_bundle_dir": str(bundle_dest),
            "planned_report_path": str(report_dest),
            "present": audit["present"],
            "gaps": audit["gaps"],
            "note": "Preview-only format-2 USB bundle preflight completed with zero files written.",
        }

    # Fail-closed gate: ANY missing component, missing firmware (when required), or failed check blocks publication!
    if not audit["ready"]:
        return {
            "ok": False,
            "schema": 1,
            "stage": "stage4-arm64-usb-bundle",
            "mode": "pack",
            "status": "blocked_incomplete_usb_bundle_inputs",
            "ready": False,
            "installable": False,
            "published": False,
            "version": config.version,
            "revision": config.revision,
            "geometry": audit["geometry"],
            "require_firmware": config.require_firmware,
            "present": audit["present"],
            "gaps": audit["gaps"],
            "note": (
                "Fail-closed: refusing to publish USB bundle because one or more mandatory components, "
                "owner firmware files, trust caches, or host tools are missing or failed integrity verification."
            ),
        }

    # --- All mandatory inputs & checks passed: stage complete format-2 USB bundle inside private temp dir ---
    assert config.disk_path is not None
    assert config.payload_path is not None
    assert config.installer_image_path is not None
    assert config.stage0_path is not None
    assert config.uefi_esp_path is not None
    assert config.esp_files_dir is not None
    assert config.apple_trustcache_path is not None

    geom = audit["geometry"]
    store_bytes = int(geom["store_bytes"])
    disk_bytes = int(geom["capacity_bytes"])
    disk_src = config.disk_path.resolve()
    payload_src = config.payload_path.resolve()
    installer_src = config.installer_image_path.resolve()
    stage0_src = config.stage0_path.resolve()
    uefi_src = config.uefi_esp_path.resolve()
    esp_dir = config.esp_files_dir.resolve()
    apple_tc_src = config.apple_trustcache_path.resolve()

    with tempfile.TemporaryDirectory(prefix=".stage4-usb-", dir=backend.work_dir) as tmp_str:
        stage = Path(tmp_str)
        staged_bundle = stage / "bundle"
        staged_bundle.mkdir(mode=0o700)

        files: dict[str, dict[str, object]] = {}

        def add_role(role: str, src: Path, dest_name: str) -> dict[str, object]:
            dst = staged_bundle / dest_name
            if src.resolve() != dst.resolve():
                shutil.copyfile(src, dst)
            entry = {"name": dest_name, "bytes": dst.stat().st_size, "sha256": sha256_file(dst)}
            files[role] = entry
            return entry

        add_role("payload", payload_src, "BOOT.BIN")
        add_role("installer", installer_src, "installer.img")
        add_role("stage0", stage0_src, "stage0.bin")
        add_role("uefi_esp", uefi_src, "uefi-esp.img")
        add_role("uni_xnu_efi", esp_dir / "EFI/UniXNU/UniXNU.efi", "UniXNU.efi")
        if "linux" in geom["systems"]:
            add_role("ext4_dxe", esp_dir / "EFI/UniXNU/Ext4Dxe.efi", "Ext4Dxe.efi")
        add_role("apple_trustcache", apple_tc_src, "apple.trustcache")
        if config.graphics_trustcache_path is not None:
            add_role("graphics_trustcache", config.graphics_trustcache_path.resolve(), "graphics.trustcache")

        with _isolated_installer_import(backend.release_dir):
            menu_cfg = _load_official_module(backend.release_dir, "boot/menu/config.py", "_arm64_port_menu_cfg")
            toml_text = menu_cfg.generate_unixnu_toml(geom["systems"])
        unixnu_toml_path = staged_bundle / "unixnu.toml"
        atomic_write_bytes(unixnu_toml_path, toml_text.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        add_role("unixnu_toml", unixnu_toml_path, "unixnu.toml")

        # PersistOverlay sparse store encapsulation + StoreImage.pages() / RAW bitmap readback verification!
        disk_sparse = staged_bundle / "disk.sparse"
        disk_hdr_sparse = staged_bundle / "disk-header.sparse"
        tmp_seed = stage / "empty-seed.bin"
        store_report = _encapsulate_and_verify_persist_overlay_store(
            release_dir=backend.release_dir,
            disk_path=disk_src,
            partition_bytes=store_bytes,
            store_sparse_path=disk_sparse,
            header_sparse_path=disk_hdr_sparse,
            seed_path=tmp_seed,
            main_offset=MIB + 1024 * MIB,
        )
        add_role("disk", disk_sparse, "disk.sparse")
        add_role("disk_header", disk_hdr_sparse, "disk-header.sparse")

        root_code_sha = str(audit["present"]["disk"]["root_code_sha256"])
        version_obj: dict[str, object] = {
            "version": config.version,
            "disk_bytes": disk_bytes,
            "root_code_sha256": root_code_sha,
        }
        if audit["present"]["payload"]["has_project_ramdisk"]:
            version_obj["project_sha256"] = audit["present"]["payload"]["project_ramdisk_sha256"]

        with _isolated_installer_import(backend.release_dir):
            esp_fw = _load_official_module(backend.release_dir, "tools/installer/esp_firmware.py", "_arm64_port_esp_fw")
            esp_fw.add_to_bundle(esp_dir, version_obj, add_role, required=config.require_firmware)

        version_path = staged_bundle / "VERSION"
        atomic_write_json(version_path, version_obj, mode=0o644, readonly_roots=(backend.release_dir,))
        add_role("version", version_path, "VERSION")

        esp_fat_path = staged_bundle / "esp.fat"
        _pack_esp_fat_with_mtools(
            stage=stage,
            esp_fat_out=esp_fat_path,
            esp_files_dir=esp_dir,
            unixnu_toml=unixnu_toml_path,
            boot_bin=staged_bundle / "BOOT.BIN",
            version_file=version_path,
        )
        add_role("esp", esp_fat_path, "esp.fat")

        manifest = {
            "format": BUNDLE_FORMAT_VERSION,
            "layout": config.layout,
            **version_obj,
            "store_bytes": store_bytes,
            "files": files,
        }
        install_json_path = staged_bundle / "install.json"
        atomic_write_json(install_json_path, manifest, mode=0o644, readonly_roots=(backend.release_dir,))

        # Self-verify staged bundle read-only BEFORE publishing!
        verify_rep = verify_usb_bundle_manifest(
            backend.release_dir,
            staged_bundle,
            require_firmware=config.require_firmware,
        )

        # Publish all staged files transactionally inside bundle_dest + report_dest (rollback on mid-publish error)
        staged_items: list[tuple[Path, Path, int]] = []
        for f in sorted(staged_bundle.iterdir()):
            if f.is_file():
                staged_items.append((f, bundle_dest / f.name, 0o600 if f.suffix in (".sparse", ".fat", ".img", ".BIN") else 0o644))

        report: dict[str, object] = {
            "ok": True,
            "schema": 1,
            "stage": "stage4-arm64-usb-bundle",
            "mode": "pack",
            "ready": True,
            "published": True,
            "installable": bool(config.require_firmware),
            "version": config.version,
            "revision": config.revision,
            "bundle_dir": str(bundle_dest),
            "install_json": str(bundle_dest / "install.json"),
            "report_path": str(report_dest),
            "geometry": geom,
            "persist_overlay_store": store_report,
            "bundle_verification": verify_rep,
        }
        tmp_rep = stage / "staged-usb-report.json"
        atomic_write_json(tmp_rep, report, mode=0o644, readonly_roots=(backend.release_dir,))
        staged_items.append((tmp_rep, report_dest, 0o644))

        try:
            _publish_files_transactionally(staged_items)
        except BaseException:
            # Clean empty newly created bundle_dest dir if rollback removed all staged files inside it
            if bundle_dest.is_dir():
                try:
                    bundle_dest.rmdir()
                except OSError:
                    pass
            raise

        return report
