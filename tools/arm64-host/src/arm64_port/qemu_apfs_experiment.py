# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 2 Step 1: Minimal qemu-system-aarch64 (TCG) dual-guest isolated APFS RW/RO loopback experiment.

Aligned with Ubuntu ARM64 TCG verification parameters:
- Offline artifact support with explicit SHA-256 verification: raw ARM64 kernel Image (plus offline
  PE `.linux` / EFI `zimg` + Zstd/gzip/xz extractor), static aarch64 busybox, Stage 1 patched
  apfs.ko (vermagic + SHA-256 verified, rejecting distro apfs 0.3.18 and /lib/modules), and local
  unpacked qemu-system-aarch64 with isolated subprocess-only LD_LIBRARY_PATH.
- Exact TCG isolation flags (no /dev/kvm required):
  -machine virt,accel=tcg -cpu max -m 1024 -smp 2 -nodefaults -no-user-config -no-reboot
  -nic none -monitor none -serial stdio -display none
  -drive if=none,id=apfs0,file=<tmp_apfs>,format=raw,cache=writeback,readonly=<off|on>
  -device virtio-blk-device,drive=apfs0
- Dual throwaway guest loopback with block-layer readonly=on and image SHA-256 invariance:
  1) Write guest (readonly=off, mount -t apfs -o readwrite,vol=0): writes fixed non-sensitive test file,
     sync, umount, clean poweroff.
  2) Host computes sha256_before_ro of the synthetic image.
  3) Read-only verify guest (readonly=on, mount -t apfs -o ro,vol=0): reads back and compares bytes +
     SHA-256, umount, clean poweroff.
  4) Host recomputes sha256_after_ro and asserts sha256_after_ro == sha256_before_ro, runs Fletcher-64
     inspection and verified Stage 1 apfsck.
  5) Fail-closed atomic publication: publishes image and report ONLY if every gate passes.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import io
import lzma
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import uuid

from .apfs_backend import (
    MIB,
    UnprivilegedUserlandApfsBackend,
    inspect_apfs_container,
    validate_kernel_module_artifact,
)
from .pins import ReleasePins
from .security import (
    ArchitectureError,
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    has_control_chars,
    inspect_binary_header,
    parse_strict_json,
    resolve_within_sandbox,
    run_sandboxed_command,
    sha256_bytes,
    sha256_file,
)

EXPERIMENT_PAYLOAD_FILENAME = "stage2-loopback.txt"
EXPERIMENT_PAYLOAD_BYTES = (
    b"piano-arm64-port-stage2-step1-apfs-rw-ro-loopback-v1\n"
    b"non-sensitive-synthetic-verification-payload\n"
)
EXPERIMENT_PAYLOAD_SHA256 = sha256_bytes(EXPERIMENT_PAYLOAD_BYTES)

ALLOWED_INITRAMFS_MEMBERS = frozenset({
    "bin",
    "bin/busybox",
    "dev",
    "etc",
    "init",
    "mnt",
    "payload.txt",
    "proc",
    "sys",
    "tmp",
    "apfs.ko",
})

FORBIDDEN_SENSITIVE_MARKERS = (
    "identity.bin",
    "xiaomi-pad8pro-backup",
    "mipps_keys_local",
    "mipps-keys",
    "mipps",
    "piano-firmware",
    ".fcs.pem",
    "private-key",
    ".ssh",
)

FORBIDDEN_QEMU_TOKENS = (
    "-virtfs",
    "-fsdev",
    "9p",
    "virtio-fs",
    "vvfat",
    "-netdev",
    "-usb",
    "hostfwd",
    "smb=",
    "chardev=socket",
)

KERNEL_RELEASE_RE = re.compile(rb"Linux version ([A-Za-z0-9._+-]+)")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class VerifiedGuestBundle:
    manifest_path: Path | None
    kernel_path: Path
    kernel_release: str
    kernel_sha256: str
    busybox_path: Path
    busybox_sha256: str
    apfs_ko_path: Path
    apfs_ko_sha256: str
    apfs_ko_vermagic: str
    modinfo: dict[str, str]
    qemu_bin: Path | None = None
    qemu_sha256: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()


@dataclass(frozen=True)
class ExperimentConfig:
    release_dir: Path
    toolchain_dir: Path
    work_dir: Path
    output_rel: str
    guest_manifest: Path | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    busybox_path: Path | None = None
    busybox_sha256: str | None = None
    apfs_ko_sha256: str | None = None
    qemu_bin: Path | None = None
    qemu_sha256: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()
    size_mib: int = 128
    label: str = "Stage2Loopback"
    volume_uuid: str = "6F3D4B12-8C2A-4D19-9E7B-1A2B3C4D5E6F"
    accel: str = "tcg"  # tcg | kvm
    cpu: str | None = None
    memory_mib: int = 1024
    smp: int = 2
    timeout_sec: int = 600
    preview_only: bool = False


def _validate_sha256_hex(value: str, *, field: str) -> str:
    norm = value.strip().lower()
    if not SHA256_RE.fullmatch(norm):
        raise IntegrityError(f"Invalid SHA-256 hex digest for {field}: {value!r}")
    return norm


def reject_sensitive_or_device_path(path: Path | str, *, role: str, allow_dir: bool = False) -> Path:
    """Reject /dev/*, special device nodes, symlinks, and sensitive/private paths."""
    raw = str(path)
    if not raw or has_control_chars(raw):
        raise SecurityBoundaryError(f"{role}: invalid empty or control-char path: {raw!r}")
    lower = raw.lower()
    if raw.startswith("/dev/") or raw == "/dev":
        raise SecurityBoundaryError(f"{role}: host block/character device path forbidden: {raw}")
    for marker in FORBIDDEN_SENSITIVE_MARKERS:
        if marker in lower:
            raise SecurityBoundaryError(f"{role}: forbidden sensitive/private path marker {marker!r}: {raw}")
    p = Path(path)
    if ".." in p.parts:
        raise SecurityBoundaryError(f"{role}: path traversal '..' forbidden: {raw}")
    if p.is_symlink():
        raise SecurityBoundaryError(f"{role}: symbolic link forbidden: {p}")
    resolved = p.resolve()
    resolved_lower = str(resolved).lower()
    if str(resolved).startswith("/dev/") or str(resolved) == "/dev":
        raise SecurityBoundaryError(f"{role}: resolved host device path forbidden: {resolved}")
    for marker in FORBIDDEN_SENSITIVE_MARKERS:
        if marker in resolved_lower:
            raise SecurityBoundaryError(f"{role}: resolved path contains sensitive marker {marker!r}: {resolved}")
    if resolved.exists():
        st = resolved.stat()
        if allow_dir:
            if not stat.S_ISDIR(st.st_mode):
                raise SecurityBoundaryError(f"{role}: expected directory, got mode {oct(st.st_mode)}: {resolved}")
        elif not stat.S_ISREG(st.st_mode):
            raise SecurityBoundaryError(f"{role}: expected regular file, got mode {oct(st.st_mode)}: {resolved}")
    return resolved


def validate_qemu_lib_dirs(
    lib_dirs: tuple[Path | str, ...] | list[Path | str],
    *,
    readonly_roots: tuple[Path, ...] = (),
) -> tuple[Path, ...]:
    """Strictly validate local QEMU shared-library directories for isolated subprocess LD_LIBRARY_PATH."""
    resolved_dirs: list[Path] = []
    ro_roots = [r.resolve() for r in readonly_roots]
    for raw_dir in lib_dirs:
        raw_str = str(raw_dir)
        if not raw_str or has_control_chars(raw_str) or ":" in raw_str:
            raise SecurityBoundaryError(f"Invalid LD_LIBRARY_PATH entry: {raw_str!r}")
        p = Path(raw_str)
        if not p.is_absolute():
            raise SecurityBoundaryError(f"LD_LIBRARY_PATH directory must be an absolute path: {raw_str!r}")
        if ".." in p.parts:
            raise SecurityBoundaryError(f"LD_LIBRARY_PATH traversal '..' forbidden: {raw_str!r}")
        resolved = reject_sensitive_or_device_path(p, role="qemu LD_LIBRARY_PATH dir", allow_dir=True)
        if not resolved.is_dir():
            raise ToolUnavailableError(f"Configured QEMU library directory does not exist: {resolved}")
        for ro in ro_roots:
            if resolved == ro or resolved.is_relative_to(ro):
                raise SecurityBoundaryError(f"QEMU library directory must not point inside read-only {ro}: {resolved}")
        if resolved not in resolved_dirs:
            resolved_dirs.append(resolved)
    return tuple(resolved_dirs)


def _extract_pe_section(raw: bytes, section_name: bytes) -> bytes | None:
    """Extract a named PE/COFF section (e.g. b'.linux') from an EFI UKI/stub binary in pure Python."""
    if len(raw) < 0x40 or raw[0:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    num_sections = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", raw, pe_off + 20)[0]
    sec_table = pe_off + 24 + opt_hdr_size
    if sec_table + num_sections * 40 > len(raw):
        return None
    for idx in range(num_sections):
        off = sec_table + idx * 40
        name = raw[off : off + 8].rstrip(b"\x00")
        if name == section_name:
            vsize, _, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, off + 8)
            size = min(vsize, raw_size) if vsize else raw_size
            if raw_ptr + size <= len(raw):
                return raw[raw_ptr : raw_ptr + size]
    return None


def _decompress_kernel_blob(raw: bytes, source: Path) -> bytes:
    """Unwrap PE `.linux` + EFI zboot (`MZ..zimg`) and decompress zstd/gzip/xz into raw ARM64 Image."""
    blob = raw
    # 1) Optional outer PE `.linux` section (Ubuntu UKI / EFI signed wrapper)
    linux_sec = _extract_pe_section(blob, b".linux")
    if linux_sec is not None and len(linux_sec) >= 56:
        blob = linux_sec

    # 2) Linux EFI zboot wrapper (CONFIG_EFI_ZBOOT): MZ + "zimg" at offset 4, payload_off/size at 8..16
    if len(blob) >= 56 and blob[0:2] == b"MZ" and blob[4:8] == b"zimg":
        payload_off, payload_size = struct.unpack_from("<II", blob, 8)
        if not payload_off or not payload_size or payload_off + payload_size > len(blob):
            raise IntegrityError(f"Invalid EFI zimg header bounds in {source}: off={payload_off} size={payload_size}")
        blob = blob[payload_off : payload_off + payload_size]

    # 3) Decompress inner payload if compressed
    if blob.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(blob)
        except OSError as exc:
            raise IntegrityError(f"Failed decompressing gzip guest kernel {source}: {exc}") from exc
    if blob.startswith(b"\xfd7zXZ\x00"):
        try:
            return lzma.decompress(blob)
        except lzma.LZMAError as exc:
            raise IntegrityError(f"Failed decompressing xz guest kernel {source}: {exc}") from exc
    if blob.startswith(b"\x28\xb5\x2f\xfd"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise ToolUnavailableError(
                f"Guest kernel {source} is zstd-compressed, but 'zstd' is not installed on PATH"
            )
        proc = run_sandboxed_command([zstd_bin, "-q", "-d", "-c"], cwd=source.parent, input_bytes=blob, timeout=120)
        if proc.returncode != 0:
            raise IntegrityError(f"Failed decompressing zstd guest kernel {source}: {proc.stderr.decode(errors='replace')}")
        return proc.stdout
    return blob


def extract_raw_arm64_image(
    *,
    release_dir: Path | str,
    work_dir: Path | str,
    source_kernel: Path | str,
    output_rel: str,
) -> dict[str, object]:
    """Offline read-only helper: extract raw ARM64 Image from PE `.linux`/EFI `zimg`/compressed vmlinuz."""
    release_root = Path(release_dir).resolve()
    work_root = Path(work_dir).resolve()
    src = reject_sensitive_or_device_path(source_kernel, role="source kernel")
    if not src.is_file():
        raise IntegrityError(f"Source kernel image not found: {src}")
    raw = _decompress_kernel_blob(src.read_bytes(), src)
    match = KERNEL_RELEASE_RE.search(raw)
    if not match:
        raise IntegrityError(f"Extracted kernel image from {src} missing 'Linux version <release>' banner")
    release = match.group(1).decode("ascii")
    dest = resolve_within_sandbox(
        work_root,
        output_rel,
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(release_root,),
    )
    atomic_write_bytes(dest, raw, mode=0o644, readonly_roots=(release_root,))
    return {
        "source_kernel": str(src),
        "source_sha256": sha256_file(src),
        "raw_image": str(dest),
        "raw_image_size": len(raw),
        "raw_image_sha256": sha256_file(dest),
        "kernel_release": release,
    }


def extract_kernel_release(kernel_path: Path | str) -> str:
    """Extract Linux kernel release string from raw, gzip, xz, zstd, PE .linux, or EFI zboot ARM64 kernel."""
    p = reject_sensitive_or_device_path(kernel_path, role="guest kernel")
    if not p.is_file():
        raise IntegrityError(f"Guest kernel image missing: {p}")
    raw = p.read_bytes()
    if len(raw) < 64:
        raise IntegrityError(f"Guest kernel image too small: {p}")

    image = _decompress_kernel_blob(raw, p)
    match = KERNEL_RELEASE_RE.search(image)
    if not match:
        raise IntegrityError(f"Unable to locate 'Linux version <release>' banner in guest kernel {p}")
    return match.group(1).decode("ascii")


def parse_elf64_modinfo(ko_path: Path | str) -> dict[str, str]:
    """Parse ELF64 LSB ET_REL EM_AARCH64 .modinfo section into key->value dictionary."""
    p = Path(ko_path)
    if p.is_symlink() or not p.is_file():
        raise IntegrityError(f"Kernel module missing or symlink: {p}")
    raw = p.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        raise IntegrityError(f"{p}: not an ELF file")
    ei_class, ei_data = raw[4], raw[5]
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    if ei_class != 2 or ei_data != 1 or e_type != 1 or e_machine != 183:
        raise ArchitectureError(
            f"{p}: expected ELF64 LSB ET_REL EM_AARCH64, "
            f"got class={ei_class} data={ei_data} type={e_type} machine={e_machine}"
        )

    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    if not e_shoff or e_shentsize < 64 or not e_shnum or e_shstrndx >= e_shnum:
        raise IntegrityError(f"{p}: missing or invalid ELF64 section header table for .modinfo verification")
    if e_shoff + e_shentsize * e_shnum > len(raw):
        raise IntegrityError(f"{p}: truncated ELF64 section header table")

    str_sh_off = e_shoff + e_shstrndx * e_shentsize
    _, _, _, _, shstr_off, shstr_size = struct.unpack_from("<IIQQQQ", raw, str_sh_off)
    if shstr_off + shstr_size > len(raw):
        raise IntegrityError(f"{p}: truncated ELF64 section name string table")
    shstr = raw[shstr_off : shstr_off + shstr_size]

    modinfo_bytes: bytes | None = None
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, _, _, _, sec_off, sec_size = struct.unpack_from("<IIQQQQ", raw, off)
        if sh_name >= len(shstr):
            continue
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name : end if end != -1 else len(shstr)]
        if name == b".modinfo":
            if sec_off + sec_size > len(raw):
                raise IntegrityError(f"{p}: truncated .modinfo section")
            modinfo_bytes = raw[sec_off : sec_off + sec_size]
            break

    if modinfo_bytes is None:
        raise IntegrityError(f"{p}: missing .modinfo section (cannot verify vermagic)")

    entries: dict[str, str] = {}
    for item in modinfo_bytes.split(b"\x00"):
        if not item:
            continue
        text = item.decode("utf-8", errors="replace")
        if "=" in text:
            k, v = text.split("=", 1)
            entries[k] = v
    if "vermagic" not in entries:
        raise IntegrityError(f"{p}: .modinfo missing vermagic entry")
    return entries


def verify_apfs_ko_vermagic(modinfo: dict[str, str], expected_kernel_release: str) -> str:
    """Verify apfs.ko vermagic matches target guest kernel release and aarch64, rejecting distro 0.3.18."""
    version = modinfo.get("version", "")
    if "0.3.18" in version:
        raise SecurityBoundaryError(
            f"Rejected distro apfs kernel module version={version!r} (unpatched 0.3.18 forbidden)"
        )
    vermagic = modinfo.get("vermagic", "").strip()
    if not vermagic.startswith(expected_kernel_release + " "):
        raise IntegrityError(
            f"apfs.ko vermagic mismatch: expected prefix {expected_kernel_release!r}, got {vermagic!r}"
        )
    tokens = vermagic.split()
    if "aarch64" not in tokens:
        raise ArchitectureError(f"apfs.ko vermagic is not aarch64: {vermagic!r}")
    return vermagic


def _verify_qemu_binary(
    qemu_path: Path | str,
    *,
    expected_sha256: str | None = None,
) -> tuple[Path, str]:
    p = reject_sensitive_or_device_path(qemu_path, role="qemu-system-aarch64")
    if p.name != "qemu-system-aarch64":
        raise SecurityBoundaryError(f"QEMU binary basename must be 'qemu-system-aarch64', got {p.name!r}")
    if not p.is_file() or not (p.stat().st_mode & 0o111):
        raise ToolUnavailableError(f"QEMU binary missing or not executable: {p}")
    actual_sha = sha256_file(p)
    if expected_sha256 is not None:
        want = _validate_sha256_hex(expected_sha256, field="qemu_sha256")
        if actual_sha != want:
            raise IntegrityError(f"qemu-system-aarch64 SHA-256 mismatch: expected {want}, got {actual_sha}")
    return p, actual_sha


def create_guest_manifest(
    *,
    release_dir: Path | str,
    toolchain_dir: Path | str,
    work_dir: Path | str,
    kernel_path: Path | str,
    busybox_path: Path | str,
    output_rel: str,
    qemu_bin: Path | str | None = None,
    qemu_lib_dirs: tuple[Path | str, ...] = (),
) -> dict[str, object]:
    """Inspect and lock guest kernel, static aarch64 busybox, Stage 1 patched apfs.ko, and optional local QEMU."""
    backend = UnprivilegedUserlandApfsBackend(release_dir, toolchain_dir, work_dir)
    vt = backend.verify_toolchain()
    if "apfs.ko" not in vt.tool_paths:
        raise ToolUnavailableError(
            f"Stage 1 toolchain {vt.toolchain_dir} missing compiled 'apfs.ko' artifact; "
            "build with --components ...,apfs-ko --kernel-headers <headers>"
        )

    kernel = reject_sensitive_or_device_path(kernel_path, role="guest kernel")
    if not kernel.is_file():
        raise IntegrityError(f"Guest kernel image not found: {kernel}")
    kernel_release = extract_kernel_release(kernel)
    kernel_sha = sha256_file(kernel)

    busybox = reject_sensitive_or_device_path(busybox_path, role="guest busybox")
    if not busybox.is_file():
        raise IntegrityError(f"Guest busybox binary not found: {busybox}")
    bb_info = inspect_binary_header(busybox)
    if bb_info.format != "elf" or bb_info.arch != "aarch64" or not bb_info.static_linked:
        raise ArchitectureError(
            f"Guest busybox must be a statically linked ELF64 aarch64 executable, "
            f"got {bb_info.format}/{bb_info.arch} static={bb_info.static_linked}: {busybox}"
        )
    bb_sha = sha256_file(busybox)

    ko_path = vt.tool_paths["apfs.ko"]
    validate_kernel_module_artifact(ko_path, vt.toolchain_dir, vt.manifest, backend.pins)
    modinfo = parse_elf64_modinfo(ko_path)
    vermagic = verify_apfs_ko_vermagic(modinfo, kernel_release)
    ko_sha = sha256_file(ko_path)

    qemu_section: dict[str, object] | None = None
    validated_libs = validate_qemu_lib_dirs(qemu_lib_dirs, readonly_roots=(backend.release_dir,))
    if qemu_bin is not None:
        qpath, qsha = _verify_qemu_binary(qemu_bin)
        qemu_section = {
            "path": str(qpath),
            "sha256": qsha,
            "lib_dirs": [str(d) for d in validated_libs],
        }
    elif validated_libs:
        qemu_section = {
            "path": None,
            "sha256": None,
            "lib_dirs": [str(d) for d in validated_libs],
        }

    dest = resolve_within_sandbox(
        backend.work_dir,
        output_rel,
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    manifest: dict[str, object] = {
        "schema": 1,
        "stage": "stage2-step1-qemu-apfs-experiment",
        "release_version": backend.pins.version,
        "policy": {
            "allow_distro_apfs_module": False,
            "allow_host_module_load": False,
            "allow_host_mount": False,
            "allow_network": False,
            "allow_shared_fs": False,
            "allow_host_block_device": False,
            "require_dual_guest_ro_invariance": True,
        },
        "kernel": {
            "path": str(kernel),
            "release": kernel_release,
            "sha256": kernel_sha,
        },
        "busybox": {
            "path": str(busybox),
            "sha256": bb_sha,
            "format": bb_info.format,
            "arch": bb_info.arch,
            "static_linked": bb_info.static_linked,
        },
        "apfs_ko": {
            "relpath": "modules/apfs.ko",
            "sha256": ko_sha,
            "vermagic": vermagic,
            "linux_apfs_rw_identity": backend.pins.linux_apfs_rw.identity,
        },
    }
    if qemu_section is not None:
        manifest["qemu"] = qemu_section

    atomic_write_json(dest, manifest, mode=0o644, readonly_roots=(backend.release_dir,))
    return {
        "guest_manifest": str(dest),
        "guest_manifest_sha256": sha256_file(dest),
        "manifest": manifest,
    }


def verify_guest_bundle(
    guest_manifest_path: Path | str,
    toolchain_dir: Path | str,
    toolchain_manifest: dict[str, object],
    pins: ReleasePins,
) -> VerifiedGuestBundle:
    """Strictly verify guest-manifest.json, SHA-256 digests, ELF aarch64 headers, apfs.ko vermagic, and local QEMU."""
    gm_path = reject_sensitive_or_device_path(guest_manifest_path, role="guest manifest")
    if not gm_path.is_file():
        raise IntegrityError(f"Guest manifest missing: {gm_path}")

    obj = parse_strict_json(gm_path.read_bytes(), source=str(gm_path))
    if not isinstance(obj, dict):
        raise IntegrityError("Guest manifest must be a JSON object")
    if obj.get("schema") != 1 or obj.get("stage") != "stage2-step1-qemu-apfs-experiment":
        raise IntegrityError(f"Invalid guest manifest schema/stage: {obj.get('schema')!r}/{obj.get('stage')!r}")
    if obj.get("release_version") != pins.version:
        raise IntegrityError(f"Guest manifest release_version {obj.get('release_version')!r} != {pins.version!r}")

    policy = obj.get("policy")
    required_false = (
        "allow_distro_apfs_module",
        "allow_host_module_load",
        "allow_host_mount",
        "allow_network",
        "allow_shared_fs",
        "allow_host_block_device",
    )
    if not isinstance(policy, dict) or any(policy.get(flag) is not False for flag in required_false):
        raise SecurityBoundaryError("Guest manifest violates mandatory Stage 2 isolation policy flags")

    kernel_cfg = obj.get("kernel")
    bb_cfg = obj.get("busybox")
    ko_cfg = obj.get("apfs_ko")
    if not (isinstance(kernel_cfg, dict) and isinstance(bb_cfg, dict) and isinstance(ko_cfg, dict)):
        raise IntegrityError("Guest manifest must contain kernel, busybox, and apfs_ko sections")

    # 1) Verify guest kernel
    kernel_path = reject_sensitive_or_device_path(str(kernel_cfg.get("path", "")), role="guest kernel")
    if not kernel_path.is_file():
        raise IntegrityError(f"Guest kernel missing: {kernel_path}")
    actual_k_sha = sha256_file(kernel_path)
    if actual_k_sha != kernel_cfg.get("sha256"):
        raise IntegrityError(
            f"Guest kernel SHA-256 mismatch: expected {kernel_cfg.get('sha256')}, got {actual_k_sha}"
        )
    actual_k_rel = extract_kernel_release(kernel_path)
    if actual_k_rel != kernel_cfg.get("release"):
        raise IntegrityError(
            f"Guest kernel release mismatch: manifest says {kernel_cfg.get('release')!r}, binary has {actual_k_rel!r}"
        )

    # 2) Verify static ELF64 aarch64 busybox
    bb_path = reject_sensitive_or_device_path(str(bb_cfg.get("path", "")), role="guest busybox")
    if not bb_path.is_file():
        raise IntegrityError(f"Guest busybox missing: {bb_path}")
    actual_bb_sha = sha256_file(bb_path)
    if actual_bb_sha != bb_cfg.get("sha256"):
        raise IntegrityError(
            f"Guest busybox SHA-256 mismatch: expected {bb_cfg.get('sha256')}, got {actual_bb_sha}"
        )
    bb_info = inspect_binary_header(bb_path)
    if bb_info.format != "elf" or bb_info.arch != "aarch64" or not bb_info.static_linked:
        raise ArchitectureError(
            f"Guest busybox must be static ELF64 aarch64, got {bb_info.format}/{bb_info.arch} static={bb_info.static_linked}"
        )

    # 3) Verify Stage 1 patched apfs.ko + .modinfo vermagic matching guest kernel
    ko_rel = str(ko_cfg.get("relpath", ""))
    if ko_rel.startswith("/") or "/lib/modules" in ko_rel or "/usr/lib/modules" in ko_rel:
        raise SecurityBoundaryError(f"Refusing system/absolute apfs.ko path in guest manifest: {ko_rel!r}")
    ko_path = resolve_within_sandbox(
        toolchain_dir,
        ko_rel,
        must_exist=True,
        forbid_symlinks=True,
        readonly_roots=(pins.release_dir,),
    )
    validate_kernel_module_artifact(ko_path, toolchain_dir, toolchain_manifest, pins)
    actual_ko_sha = sha256_file(ko_path)
    if actual_ko_sha != ko_cfg.get("sha256"):
        raise IntegrityError(f"apfs.ko SHA-256 mismatch vs guest manifest: expected {ko_cfg.get('sha256')}, got {actual_ko_sha}")
    if ko_cfg.get("linux_apfs_rw_identity") != pins.linux_apfs_rw.identity:
        raise IntegrityError("Guest manifest linux_apfs_rw_identity mismatch vs official pins")
    modinfo = parse_elf64_modinfo(ko_path)
    vermagic = verify_apfs_ko_vermagic(modinfo, actual_k_rel)

    # 4) Optional local QEMU binary + isolated LD_LIBRARY_PATH directories
    qemu_path: Path | None = None
    qemu_sha: str | None = None
    qemu_lib_dirs: tuple[Path, ...] = ()
    qemu_cfg = obj.get("qemu")
    if qemu_cfg is not None:
        if not isinstance(qemu_cfg, dict):
            raise IntegrityError("Guest manifest 'qemu' section must be a JSON object")
        if qemu_cfg.get("path"):
            qemu_path, qemu_sha = _verify_qemu_binary(
                str(qemu_cfg["path"]),
                expected_sha256=str(qemu_cfg["sha256"]) if qemu_cfg.get("sha256") else None,
            )
        if qemu_cfg.get("lib_dirs"):
            if not isinstance(qemu_cfg["lib_dirs"], list):
                raise IntegrityError("Guest manifest qemu.lib_dirs must be a list")
            qemu_lib_dirs = validate_qemu_lib_dirs(qemu_cfg["lib_dirs"], readonly_roots=(pins.release_dir,))

    return VerifiedGuestBundle(
        manifest_path=gm_path,
        kernel_path=kernel_path,
        kernel_release=actual_k_rel,
        kernel_sha256=actual_k_sha,
        busybox_path=bb_path,
        busybox_sha256=actual_bb_sha,
        apfs_ko_path=ko_path,
        apfs_ko_sha256=actual_ko_sha,
        apfs_ko_vermagic=vermagic,
        modinfo=modinfo,
        qemu_bin=qemu_path,
        qemu_sha256=qemu_sha,
        qemu_lib_dirs=qemu_lib_dirs,
    )


def verify_direct_guest_bundle(
    *,
    kernel_path: Path,
    kernel_sha256: str | None,
    busybox_path: Path,
    busybox_sha256: str | None,
    apfs_ko_sha256: str | None,
    qemu_bin: Path | None,
    qemu_sha256: str | None,
    qemu_lib_dirs: tuple[Path, ...],
    toolchain_dir: Path,
    toolchain_manifest: dict[str, object],
    pins: ReleasePins,
) -> VerifiedGuestBundle:
    """Verify explicit offline artifact paths and SHA-256 digests directly without requiring a manifest file."""
    kernel = reject_sensitive_or_device_path(kernel_path, role="guest kernel")
    if not kernel.is_file():
        raise IntegrityError(f"Guest kernel missing: {kernel}")
    actual_k_sha = sha256_file(kernel)
    if kernel_sha256 is not None:
        want = _validate_sha256_hex(kernel_sha256, field="kernel_sha256")
        if actual_k_sha != want:
            raise IntegrityError(f"Guest kernel SHA-256 mismatch: expected {want}, got {actual_k_sha}")
    actual_k_rel = extract_kernel_release(kernel)

    bb = reject_sensitive_or_device_path(busybox_path, role="guest busybox")
    if not bb.is_file():
        raise IntegrityError(f"Guest busybox missing: {bb}")
    actual_bb_sha = sha256_file(bb)
    if busybox_sha256 is not None:
        want = _validate_sha256_hex(busybox_sha256, field="busybox_sha256")
        if actual_bb_sha != want:
            raise IntegrityError(f"Guest busybox SHA-256 mismatch: expected {want}, got {actual_bb_sha}")
    bb_info = inspect_binary_header(bb)
    if bb_info.format != "elf" or bb_info.arch != "aarch64" or not bb_info.static_linked:
        raise ArchitectureError(
            f"Guest busybox must be static ELF64 aarch64, got {bb_info.format}/{bb_info.arch} static={bb_info.static_linked}"
        )

    ko_path = resolve_within_sandbox(
        toolchain_dir,
        "modules/apfs.ko",
        must_exist=True,
        forbid_symlinks=True,
        readonly_roots=(pins.release_dir,),
    )
    validate_kernel_module_artifact(ko_path, toolchain_dir, toolchain_manifest, pins)
    actual_ko_sha = sha256_file(ko_path)
    if apfs_ko_sha256 is not None:
        want = _validate_sha256_hex(apfs_ko_sha256, field="apfs_ko_sha256")
        if actual_ko_sha != want:
            raise IntegrityError(f"apfs.ko SHA-256 mismatch: expected {want}, got {actual_ko_sha}")
    modinfo = parse_elf64_modinfo(ko_path)
    vermagic = verify_apfs_ko_vermagic(modinfo, actual_k_rel)

    verified_qemu: Path | None = None
    verified_qemu_sha: str | None = None
    if qemu_bin is not None:
        verified_qemu, verified_qemu_sha = _verify_qemu_binary(qemu_bin, expected_sha256=qemu_sha256)
    validated_libs = validate_qemu_lib_dirs(qemu_lib_dirs, readonly_roots=(pins.release_dir,))

    return VerifiedGuestBundle(
        manifest_path=None,
        kernel_path=kernel,
        kernel_release=actual_k_rel,
        kernel_sha256=actual_k_sha,
        busybox_path=bb,
        busybox_sha256=actual_bb_sha,
        apfs_ko_path=ko_path,
        apfs_ko_sha256=actual_ko_sha,
        apfs_ko_vermagic=vermagic,
        modinfo=modinfo,
        qemu_bin=verified_qemu,
        qemu_sha256=verified_qemu_sha,
        qemu_lib_dirs=validated_libs,
    )


def render_write_guest_init_script(expected_payload_sha256: str = EXPERIMENT_PAYLOAD_SHA256) -> str:
    """Render Guest 1 (write-only throwaway guest) /init script: readwrite,vol=0 -> write -> sync -> umount -> poweroff."""
    return f"""#!/bin/busybox sh
set -u
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc || {{ echo "STAGE2-WRITE-STATUS FAIL mount-proc"; poweroff -f; }}
mount -t sysfs sys /sys || {{ echo "STAGE2-WRITE-STATUS FAIL mount-sys"; poweroff -f; }}
mount -t devtmpfs dev /dev || {{ echo "STAGE2-WRITE-STATUS FAIL mount-dev"; poweroff -f; }}
mkdir -p /mnt/apfs

echo "STAGE2-EVENT ROLE write-guest"
echo "STAGE2-EVENT KERNEL $(uname -r) $(uname -m)"

insmod /apfs.ko || {{ echo "STAGE2-WRITE-STATUS FAIL insmod-apfs"; poweroff -f; }}
if [ -r /sys/module/apfs/version ]; then
  MODVER=$(cat /sys/module/apfs/version)
  echo "STAGE2-EVENT APFS_MODULE_VERSION $MODVER"
  case "$MODVER" in
    *0.3.18*)
      echo "STAGE2-WRITE-STATUS FAIL distro-apfs-0.3.18-detected"
      poweroff -f
      ;;
  esac
fi

TRIES=0
while [ ! -b /dev/vda ] && [ "$TRIES" -lt 30 ]; do
  sleep 1
  TRIES=$((TRIES + 1))
done
if [ ! -b /dev/vda ]; then
  echo "STAGE2-WRITE-STATUS FAIL missing-vda"
  poweroff -f
fi

mount -t apfs -o readwrite,vol=0 /dev/vda /mnt/apfs || {{ echo "STAGE2-WRITE-STATUS FAIL mount-rw"; poweroff -f; }}
cp /payload.txt /mnt/apfs/{EXPERIMENT_PAYLOAD_FILENAME} || {{ echo "STAGE2-WRITE-STATUS FAIL write-payload"; umount /mnt/apfs; poweroff -f; }}
WRITE_SHA=$(sha256sum /mnt/apfs/{EXPERIMENT_PAYLOAD_FILENAME} | awk '{{print $1}}')
echo "STAGE2-EVENT WRITE_SHA256 $WRITE_SHA"
if [ "$WRITE_SHA" != "{expected_payload_sha256}" ]; then
  echo "STAGE2-WRITE-STATUS FAIL write-sha256-mismatch"
  umount /mnt/apfs
  poweroff -f
fi
sync
umount /mnt/apfs || {{ echo "STAGE2-WRITE-STATUS FAIL umount-rw"; poweroff -f; }}

echo "STAGE2-WRITE-STATUS OK write=$WRITE_SHA"
sync
poweroff -f
"""


def render_ro_guest_init_script(expected_payload_sha256: str = EXPERIMENT_PAYLOAD_SHA256) -> str:
    """Render Guest 2 (read-only verify throwaway guest, paired with QEMU readonly=on): ro,vol=0 -> cmp -> sha256 -> umount."""
    return f"""#!/bin/busybox sh
set -u
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc || {{ echo "STAGE2-RO-STATUS FAIL mount-proc"; poweroff -f; }}
mount -t sysfs sys /sys || {{ echo "STAGE2-RO-STATUS FAIL mount-sys"; poweroff -f; }}
mount -t devtmpfs dev /dev || {{ echo "STAGE2-RO-STATUS FAIL mount-dev"; poweroff -f; }}
mkdir -p /mnt/apfs

echo "STAGE2-EVENT ROLE ro-verify-guest"
echo "STAGE2-EVENT KERNEL $(uname -r) $(uname -m)"

insmod /apfs.ko || {{ echo "STAGE2-RO-STATUS FAIL insmod-apfs"; poweroff -f; }}
if [ -r /sys/module/apfs/version ]; then
  MODVER=$(cat /sys/module/apfs/version)
  echo "STAGE2-EVENT APFS_MODULE_VERSION $MODVER"
  case "$MODVER" in
    *0.3.18*)
      echo "STAGE2-RO-STATUS FAIL distro-apfs-0.3.18-detected"
      poweroff -f
      ;;
  esac
fi

TRIES=0
while [ ! -b /dev/vda ] && [ "$TRIES" -lt 30 ]; do
  sleep 1
  TRIES=$((TRIES + 1))
done
if [ ! -b /dev/vda ]; then
  echo "STAGE2-RO-STATUS FAIL missing-vda"
  poweroff -f
fi

mount -t apfs -o ro,vol=0 /dev/vda /mnt/apfs || {{ echo "STAGE2-RO-STATUS FAIL mount-ro"; poweroff -f; }}
cmp -s /payload.txt /mnt/apfs/{EXPERIMENT_PAYLOAD_FILENAME} || {{ echo "STAGE2-RO-STATUS FAIL ro-cmp-mismatch"; umount /mnt/apfs; poweroff -f; }}
READ_SHA=$(sha256sum /mnt/apfs/{EXPERIMENT_PAYLOAD_FILENAME} | awk '{{print $1}}')
echo "STAGE2-EVENT READ_RO_SHA256 $READ_SHA"
if [ "$READ_SHA" != "{expected_payload_sha256}" ]; then
  echo "STAGE2-RO-STATUS FAIL ro-sha256-mismatch"
  umount /mnt/apfs
  poweroff -f
fi
umount /mnt/apfs || {{ echo "STAGE2-RO-STATUS FAIL umount-ro"; poweroff -f; }}

echo "STAGE2-RO-STATUS OK read_ro=$READ_SHA"
poweroff -f
"""


def _newc_entry(name: str, mode: int, data: bytes, ino: int) -> bytes:
    nb = name.encode("utf-8") + b"\x00"
    fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
    header = b"070701" + b"".join(f"{n:08x}".encode("ascii") for n in fields)
    pad_name = bytes(-(len(header) + len(nb)) % 4)
    pad_data = bytes(-len(data) % 4)
    return header + nb + pad_name + data + pad_data


def build_guest_initramfs(
    bundle: VerifiedGuestBundle,
    destination: Path | str,
    *,
    role: str = "write",
    readonly_roots: tuple[Path, ...] = (),
) -> dict[str, object]:
    """Build deterministic pure-userland newc cpio+gzip initramfs for 'write' or 'ro' guest."""
    if role == "write":
        init_script = render_write_guest_init_script(EXPERIMENT_PAYLOAD_SHA256)
    elif role == "ro":
        init_script = render_ro_guest_init_script(EXPERIMENT_PAYLOAD_SHA256)
    else:
        raise ValueError(f"Unsupported guest initramfs role {role!r}; expected 'write' or 'ro'")

    init_bytes = init_script.encode("utf-8")
    busybox_bytes = bundle.busybox_path.read_bytes()
    ko_bytes = bundle.apfs_ko_path.read_bytes()

    entries: list[tuple[str, int, bytes]] = [
        ("apfs.ko", stat.S_IFREG | 0o644, ko_bytes),
        ("bin", stat.S_IFDIR | 0o755, b""),
        ("bin/busybox", stat.S_IFREG | 0o755, busybox_bytes),
        ("dev", stat.S_IFDIR | 0o755, b""),
        ("etc", stat.S_IFDIR | 0o755, b""),
        ("init", stat.S_IFREG | 0o755, init_bytes),
        ("mnt", stat.S_IFDIR | 0o755, b""),
        ("payload.txt", stat.S_IFREG | 0o644, EXPERIMENT_PAYLOAD_BYTES),
        ("proc", stat.S_IFDIR | 0o755, b""),
        ("sys", stat.S_IFDIR | 0o755, b""),
        ("tmp", stat.S_IFDIR | 0o755, b""),
    ]

    buf = io.BytesIO()
    for ino, (name, mode, data) in enumerate(sorted(entries, key=lambda x: x[0]), start=1):
        if name not in ALLOWED_INITRAMFS_MEMBERS:
            raise SecurityBoundaryError(f"Disallowed initramfs member: {name!r}")
        buf.write(_newc_entry(name, mode, data, ino))
    buf.write(_newc_entry("TRAILER!!!", 0, b"", 0))

    compressed = gzip.compress(buf.getvalue(), compresslevel=9, mtime=0)
    members = inspect_initramfs_members(compressed)
    if set(members) != ALLOWED_INITRAMFS_MEMBERS:
        raise IntegrityError(f"Initramfs member set mismatch: {sorted(members)}")

    dest = atomic_write_bytes(destination, compressed, mode=0o644, readonly_roots=readonly_roots)
    return {
        "role": role,
        "path": str(dest),
        "size_bytes": len(compressed),
        "sha256": sha256_bytes(compressed),
        "members": sorted(members),
        "payload_filename": EXPERIMENT_PAYLOAD_FILENAME,
        "payload_sha256": EXPERIMENT_PAYLOAD_SHA256,
    }


def inspect_initramfs_members(compressed_blob: bytes) -> list[str]:
    """Parse gzip+newc cpio archive and return member names while enforcing whitelist/safety."""
    raw = gzip.decompress(compressed_blob)
    pos = 0
    names: list[str] = []
    while pos + 110 <= len(raw):
        if raw[pos : pos + 6] != b"070701":
            raise IntegrityError(f"Invalid cpio newc magic at offset {pos}")
        mode = int(raw[pos + 14 : pos + 22], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        namesize = int(raw[pos + 94 : pos + 102], 16)
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        pos = (data_start + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        if stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISLNK(mode):
            raise SecurityBoundaryError(f"Initramfs contains forbidden device/symlink node: {name!r}")
        if name not in ALLOWED_INITRAMFS_MEMBERS:
            raise SecurityBoundaryError(f"Initramfs contains non-whitelisted member: {name!r}")
        names.append(name)
    return names


def build_qemu_argv(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    disk_path: Path,
    readonly: bool,
    accel: str = "tcg",
    cpu: str | None = None,
    memory_mib: int = 1024,
    smp: int = 2,
) -> list[str]:
    """Construct exact TCG-aligned isolated qemu-system-aarch64 command line using virtio-blk-device."""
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

    escaped_disk = str(disk_path.resolve()).replace(",", ",,")
    ro_flag = "on" if readonly else "off"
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
        f"if=none,id=apfs0,file={escaped_disk},format=raw,cache=writeback,readonly={ro_flag}",
        "-device",
        "virtio-blk-device,drive=apfs0",
    ]
    validate_qemu_argv(
        argv,
        allowed_disk_path=disk_path.resolve(),
        allowed_kernel_path=kernel_path.resolve(),
        allowed_initrd_path=initrd_path.resolve(),
        expect_readonly=readonly,
    )
    return argv


FORBIDDEN_QEMU_FLAGS = frozenset({
    "-virtfs",
    "-fsdev",
    "-netdev",
    "-net",
    "-usb",
    "-usbdevice",
    "-smb",
    "-chardev",
    "-blockdev",
    "-hda",
    "-hdb",
    "-hdc",
    "-hdd",
    "-cdrom",
    "-fda",
    "-fdb",
    "-hostfwd",
})

FORBIDDEN_QEMU_DEVICE_PREFIXES = (
    "virtio-9p",
    "virtio-fs",
    "vhost-user-fs",
    "virtio-net",
    "usb-host",
    "vfio-pci",
    "scsi-block",
    "e1000",
    "rtl8139",
)

FORBIDDEN_DRIVE_PROTOCOLS = (
    "fat:",
    "vvfat:",
    "nbd:",
    "http:",
    "https:",
    "ssh:",
    "rbd:",
    "iscsi:",
    "gluster:",
    "json:",
    "null-co:",
    "blkdebug:",
    "host_device:",
    "host_cdrom:",
)

ALLOWED_QEMU_BOOL_FLAGS = frozenset({"-nodefaults", "-no-user-config", "-no-reboot", "-nographic"})
ALLOWED_QEMU_VALUE_FLAGS = frozenset({
    "-machine",
    "-cpu",
    "-m",
    "-smp",
    "-nic",
    "-monitor",
    "-serial",
    "-display",
    "-kernel",
    "-initrd",
    "-append",
    "-drive",
    "-device",
})


def _parse_qemu_kv_options(spec: str, *, context: str) -> dict[str, str]:
    """Parse QEMU comma-separated key=value options, respecting ',,' comma escaping."""
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(spec)
    while i < n:
        ch = spec[i]
        if ch == ",":
            if i + 1 < n and spec[i + 1] == ",":
                cur.append(",")
                i += 2
                continue
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))

    parsed: dict[str, str] = {}
    for item in parts:
        if not item or "=" not in item:
            raise SecurityBoundaryError(f"{context}: malformed QEMU option token {item!r} in {spec!r}")
        k, v = item.split("=", 1)
        k_low = k.strip().lower()
        if not k_low:
            raise SecurityBoundaryError(f"{context}: empty option key in {spec!r}")
        if k_low in parsed:
            raise SecurityBoundaryError(f"{context}: duplicate option key {k_low!r} in {spec!r}")
        parsed[k_low] = v
    return parsed


def _parse_and_audit_qemu_argv_structure(
    argv: list[str],
    *,
    allowed_drive_specs: dict[str, Path | tuple[Path, bool]],
    expected_devices: list[str],
    allowed_kernel_path: Path,
    allowed_initrd_path: Path,
    expect_readonly: bool,
) -> dict[str, object]:
    """Structurally parse & audit QEMU argv by flag/option/key=value (no flat path substring false positives)."""
    if not argv or Path(argv[0]).name != "qemu-system-aarch64":
        raise SecurityBoundaryError(f"QEMU executable must be qemu-system-aarch64, got {argv[:1]!r}")

    for arg in argv:
        low = arg.lower()
        for marker in FORBIDDEN_SENSITIVE_MARKERS:
            if marker in low:
                raise SecurityBoundaryError(f"Forbidden sensitive marker {marker!r} in QEMU argv")

    seen_bools: set[str] = set()
    values: dict[str, list[str]] = {k: [] for k in ALLOWED_QEMU_VALUE_FLAGS}

    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        tok_low = tok.lower()
        if not tok.startswith("-"):
            raise SecurityBoundaryError(f"Unexpected positional QEMU argument: {tok!r}")
        if tok_low in FORBIDDEN_QEMU_FLAGS:
            raise SecurityBoundaryError(f"Forbidden QEMU option/flag detected: {tok!r}")
        if tok_low in ALLOWED_QEMU_BOOL_FLAGS:
            seen_bools.add(tok_low)
            idx += 1
            continue
        if tok_low in ALLOWED_QEMU_VALUE_FLAGS:
            if idx + 1 >= len(argv):
                raise SecurityBoundaryError(f"QEMU flag {tok!r} missing value")
            values[tok_low].append(argv[idx + 1])
            idx += 2
            continue
        raise SecurityBoundaryError(f"Unauthorized QEMU flag rejected: {tok!r}")

    for required in ("-nodefaults", "-no-user-config", "-no-reboot"):
        if required not in seen_bools:
            raise SecurityBoundaryError(f"Missing required QEMU isolation flag: {required}")

    if values["-nic"] != ["none"]:
        raise SecurityBoundaryError(f"QEMU argv must disable networking via '-nic none', got {values['-nic']!r}")
    if values["-monitor"] != ["none"]:
        raise SecurityBoundaryError(f"QEMU argv must disable monitor via '-monitor none', got {values['-monitor']!r}")
    if values["-display"] != ["none"]:
        raise SecurityBoundaryError(f"QEMU argv must disable display via '-display none', got {values['-display']!r}")
    if values["-serial"] != ["stdio"]:
        raise SecurityBoundaryError(f"QEMU argv must use '-serial stdio', got {values['-serial']!r}")

    machines = values["-machine"]
    if len(machines) != 1 or machines[0] not in ("virt,accel=tcg", "virt,accel=kvm"):
        raise SecurityBoundaryError(f"QEMU -machine must be 'virt,accel=tcg' or 'virt,accel=kvm', got {machines!r}")
    accel = machines[0].split("accel=", 1)[1]

    # Audit -kernel and -initrd strictly as ordinary file paths (immune to '9p'/'virtfs'/'net' in dir names)
    if values["-kernel"] != [str(allowed_kernel_path.resolve())]:
        raise SecurityBoundaryError("QEMU -kernel does not match verified guest kernel path")
    if values["-initrd"] != [str(allowed_initrd_path.resolve())]:
        raise SecurityBoundaryError("QEMU -initrd does not match verified initramfs path")

    # Structurally audit every -device option
    devices = values["-device"]
    for dev in devices:
        driver = dev.split(",", 1)[0].strip().lower()
        for bad_pref in FORBIDDEN_QEMU_DEVICE_PREFIXES:
            if driver.startswith(bad_pref):
                raise SecurityBoundaryError(f"Forbidden QEMU device driver rejected: {driver!r}")
    if devices != expected_devices:
        raise SecurityBoundaryError(f"QEMU -device mismatch: expected {expected_devices!r}, got {devices!r}")

    # Structurally audit every -drive option (key=value parsed with ',,' unescaping)
    drives = values["-drive"]
    if len(drives) != len(allowed_drive_specs):
        raise SecurityBoundaryError(
            f"QEMU argv must attach exactly {len(allowed_drive_specs)} synthetic -drive(s), found {len(drives)}"
        )
    default_want_ro = "on" if expect_readonly else "off"
    allowed_drive_keys = frozenset({"if", "id", "file", "format", "cache", "readonly"})
    seen_ids: set[str] = set()
    for drv in drives:
        kv = _parse_qemu_kv_options(drv, context="QEMU -drive")
        unknown_keys = set(kv) - allowed_drive_keys
        if unknown_keys:
            raise SecurityBoundaryError(f"Forbidden/unexpected QEMU -drive option key(s): {sorted(unknown_keys)!r}")
        drv_id = kv.get("id", "")
        if drv_id not in allowed_drive_specs or drv_id in seen_ids:
            raise SecurityBoundaryError(f"Unexpected or duplicate QEMU -drive id: {drv_id!r}")
        seen_ids.add(drv_id)
        spec_entry = allowed_drive_specs[drv_id]
        if isinstance(spec_entry, tuple):
            exp_path, exp_drv_ro = spec_entry
            want_ro = "on" if exp_drv_ro else "off"
        else:
            exp_path = spec_entry
            want_ro = default_want_ro
        if kv.get("if") != "none":
            raise SecurityBoundaryError(f"QEMU -drive {drv_id!r} must use if=none, got {kv.get('if')!r}")
        if kv.get("format") != "raw":
            raise SecurityBoundaryError(f"QEMU -drive {drv_id!r} must use format=raw, got {kv.get('format')!r}")
        if kv.get("readonly") != want_ro:
            raise SecurityBoundaryError(
                f"QEMU -drive {drv_id!r} readonly contract mismatch: expected readonly={want_ro}, got {kv.get('readonly')!r}"
            )
        file_val = kv.get("file", "")
        file_low = file_val.lower()
        for proto in FORBIDDEN_DRIVE_PROTOCOLS:
            if file_low.startswith(proto):
                raise SecurityBoundaryError(f"Forbidden QEMU -drive file protocol rejected: {file_val!r}")
        if file_val.startswith("/dev/") or file_val == "/dev":
            raise SecurityBoundaryError(f"QEMU -drive must never reference /dev/*: {file_val!r}")
        expected_path_str = str(exp_path.resolve())
        if file_val != expected_path_str:
            raise SecurityBoundaryError(
                f"QEMU -drive {drv_id!r} file path mismatch (or comma injection): expected {expected_path_str!r}, got {file_val!r}"
            )

    return {"accel": accel, "machine": machines[0], "drives_count": len(drives)}


def validate_qemu_argv(
    argv: list[str],
    *,
    allowed_disk_path: Path,
    allowed_kernel_path: Path,
    allowed_initrd_path: Path,
    expect_readonly: bool,
) -> dict[str, object]:
    """Fail-closed structural validator over QEMU argv enforcing strict isolation and readonly=on/off invariants."""
    parsed = _parse_and_audit_qemu_argv_structure(
        argv,
        allowed_drive_specs={"apfs0": allowed_disk_path},
        expected_devices=["virtio-blk-device,drive=apfs0"],
        allowed_kernel_path=allowed_kernel_path,
        allowed_initrd_path=allowed_initrd_path,
        expect_readonly=expect_readonly,
    )
    return {
        "accel": parsed["accel"],
        "machine": parsed["machine"],
        "block_device": "virtio-blk-device",
        "block_readonly": expect_readonly,
        "network_disabled": True,
        "shared_fs_disabled": True,
        "host_module_load": False,
        "host_mount": False,
        "distro_apfs_rejected": True,
        "single_synthetic_disk_only": True,
        "drives_count": 1,
    }


def parse_write_guest_console(
    console_text: str,
    *,
    expected_payload_sha256: str = EXPERIMENT_PAYLOAD_SHA256,
) -> dict[str, object]:
    """Parse structured markers from Guest 1 (write guest) serial console output."""
    events: dict[str, str] = {}
    fail_reasons: list[str] = []
    ok_line: str | None = None

    for raw_line in console_text.splitlines():
        line = raw_line.strip()
        if line.startswith("STAGE2-WRITE-STATUS FAIL"):
            fail_reasons.append(line)
        elif line.startswith("STAGE2-WRITE-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE2-EVENT "):
            parts = line.split(" ", 2)
            if len(parts) == 3:
                events[parts[1]] = parts[2].strip()

    if fail_reasons:
        raise IntegrityError(f"Write guest reported failure: {'; '.join(fail_reasons)}")

    mod_ver = events.get("APFS_MODULE_VERSION", "")
    if "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"Write guest reported forbidden distro apfs module version: {mod_ver!r}")

    write_sha = events.get("WRITE_SHA256")
    if write_sha != expected_payload_sha256:
        raise IntegrityError(
            f"Write guest payload SHA-256 mismatch or missing: expected {expected_payload_sha256}, got {write_sha!r}"
        )
    expected_ok = f"STAGE2-WRITE-STATUS OK write={expected_payload_sha256}"
    if ok_line != expected_ok:
        raise IntegrityError(f"Missing or invalid final write-guest OK line: got {ok_line!r}")

    return {
        "guest_ok": True,
        "role": "write-guest",
        "mount_options": "readwrite,vol=0",
        "block_readonly": False,
        "guest_kernel": events.get("KERNEL"),
        "apfs_module_version": mod_ver or None,
        "write_sha256": write_sha,
    }


def parse_ro_guest_console(
    console_text: str,
    *,
    expected_payload_sha256: str = EXPERIMENT_PAYLOAD_SHA256,
) -> dict[str, object]:
    """Parse structured markers from Guest 2 (read-only verify guest) serial console output."""
    events: dict[str, str] = {}
    fail_reasons: list[str] = []
    ok_line: str | None = None

    for raw_line in console_text.splitlines():
        line = raw_line.strip()
        if line.startswith("STAGE2-RO-STATUS FAIL"):
            fail_reasons.append(line)
        elif line.startswith("STAGE2-RO-STATUS OK"):
            ok_line = line
        elif line.startswith("STAGE2-EVENT "):
            parts = line.split(" ", 2)
            if len(parts) == 3:
                events[parts[1]] = parts[2].strip()

    if fail_reasons:
        raise IntegrityError(f"RO verify guest reported failure: {'; '.join(fail_reasons)}")

    mod_ver = events.get("APFS_MODULE_VERSION", "")
    if "0.3.18" in mod_ver:
        raise SecurityBoundaryError(f"RO verify guest reported forbidden distro apfs module version: {mod_ver!r}")

    read_sha = events.get("READ_RO_SHA256")
    if read_sha != expected_payload_sha256:
        raise IntegrityError(
            f"RO verify guest readback SHA-256 mismatch or missing: expected {expected_payload_sha256}, got {read_sha!r}"
        )
    expected_ok = f"STAGE2-RO-STATUS OK read_ro={expected_payload_sha256}"
    if ok_line != expected_ok:
        raise IntegrityError(f"Missing or invalid final RO-guest OK line: got {ok_line!r}")

    return {
        "guest_ok": True,
        "role": "ro-verify-guest",
        "mount_options": "ro,vol=0",
        "block_readonly": True,
        "guest_kernel": events.get("KERNEL"),
        "apfs_module_version": mod_ver or None,
        "read_ro_sha256": read_sha,
    }


def _execute_qemu(
    argv: list[str],
    cwd: Path,
    timeout: int,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute isolated qemu-system-aarch64 subprocess (clean test boundary, isolated LD_LIBRARY_PATH)."""
    return run_sandboxed_command(argv, cwd=cwd, env=extra_env, timeout=timeout)


def _resolve_guest_bundle(
    config: ExperimentConfig,
    toolchain_dir: Path,
    toolchain_manifest: dict[str, object],
    pins: ReleasePins,
) -> tuple[VerifiedGuestBundle, Path | None, tuple[Path, ...]]:
    """Resolve and strictly verify guest artifacts from --guest-manifest and/or explicit offline CLI arguments."""
    if config.guest_manifest is not None:
        bundle = verify_guest_bundle(config.guest_manifest, toolchain_dir, toolchain_manifest, pins)
        # Optional CLI SHA-256 assertions / local QEMU overrides still strictly verified
        if config.kernel_sha256 is not None:
            want = _validate_sha256_hex(config.kernel_sha256, field="kernel_sha256")
            if bundle.kernel_sha256 != want:
                raise IntegrityError(f"Kernel SHA-256 mismatch vs CLI override: expected {want}, got {bundle.kernel_sha256}")
        if config.busybox_sha256 is not None:
            want = _validate_sha256_hex(config.busybox_sha256, field="busybox_sha256")
            if bundle.busybox_sha256 != want:
                raise IntegrityError(f"Busybox SHA-256 mismatch vs CLI override: expected {want}, got {bundle.busybox_sha256}")
        if config.apfs_ko_sha256 is not None:
            want = _validate_sha256_hex(config.apfs_ko_sha256, field="apfs_ko_sha256")
            if bundle.apfs_ko_sha256 != want:
                raise IntegrityError(f"apfs.ko SHA-256 mismatch vs CLI override: expected {want}, got {bundle.apfs_ko_sha256}")
        qemu_bin = bundle.qemu_bin
        if config.qemu_bin is not None:
            qemu_bin, _ = _verify_qemu_binary(config.qemu_bin, expected_sha256=config.qemu_sha256)
        elif config.qemu_sha256 is not None and qemu_bin is not None:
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


def run_qemu_apfs_experiment(config: ExperimentConfig) -> dict[str, object]:
    """Run or preview Stage 2 Step 1 dual-guest TCG isolated APFS RW/RO loopback experiment."""
    if config.size_mib < 16 or config.size_mib > 2048:
        raise ValueError(f"size_mib must be in [16, 2048], got {config.size_mib}")
    if config.timeout_sec < 10 or config.timeout_sec > 7200:
        raise ValueError(f"timeout_sec must be in [10, 7200], got {config.timeout_sec}")
    vol_uuid = str(uuid.UUID(config.volume_uuid)).upper()
    if not config.label or len(config.label) > 64 or "\0" in config.label:
        raise ValueError(f"Invalid synthetic APFS label: {config.label!r}")

    raw_out_lower = config.output_rel.lower()
    for marker in FORBIDDEN_SENSITIVE_MARKERS:
        if marker in raw_out_lower:
            raise SecurityBoundaryError(f"Output path contains forbidden sensitive marker {marker!r}: {config.output_rel}")
    if config.output_rel.startswith("/dev/"):
        raise SecurityBoundaryError(f"Output path must never target /dev/*: {config.output_rel}")

    backend = UnprivilegedUserlandApfsBackend(config.release_dir, config.toolchain_dir, config.work_dir)
    vt = backend.verify_toolchain()
    for req_tool in ("mkapfs", "apfsck", "apfs.ko"):
        if req_tool not in vt.tool_paths:
            raise ToolUnavailableError(
                f"Stage 1 toolchain {vt.toolchain_dir} missing required artifact {req_tool!r} "
                f"(available: {sorted(vt.tool_paths)})"
            )

    bundle, configured_qemu_bin, qemu_lib_dirs = _resolve_guest_bundle(
        config, vt.toolchain_dir, vt.manifest, backend.pins
    )

    dest = resolve_within_sandbox(
        backend.work_dir,
        config.output_rel,
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    if dest.exists():
        raise SecurityBoundaryError(
            f"Refusing to reuse or overwrite existing image {dest}; "
            "Stage 2 experiment requires a brand-new synthetic output path"
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    rel_dest = str(dest.relative_to(backend.work_dir))
    report_path = resolve_within_sandbox(
        backend.work_dir,
        rel_dest + ".stage2-report.json",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    write_log_path = resolve_within_sandbox(
        backend.work_dir,
        rel_dest + ".guest-write-console.log",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )
    ro_log_path = resolve_within_sandbox(
        backend.work_dir,
        rel_dest + ".guest-ro-console.log",
        must_exist=False,
        forbid_symlinks=True,
        readonly_roots=(backend.release_dir,),
    )

    if configured_qemu_bin is not None:
        qemu_resolved: str | None = str(configured_qemu_bin)
    else:
        qemu_resolved = shutil.which("qemu-system-aarch64")
        if qemu_resolved and config.qemu_sha256 is not None:
            _verify_qemu_binary(qemu_resolved, expected_sha256=config.qemu_sha256)

    if not config.preview_only and not qemu_resolved:
        raise ToolUnavailableError(
            "qemu-system-aarch64 not found (pass --qemu-bin <unpacked-binary> [--qemu-lib-dir <dir>] "
            "or install qemu-system-arm); use --preview-only to audit locks and dual-guest commands"
        )
    qemu_cmd_bin = qemu_resolved or "qemu-system-aarch64"
    qemu_extra_env = {"LD_LIBRARY_PATH": ":".join(str(d) for d in qemu_lib_dirs)} if qemu_lib_dirs else None

    with tempfile.TemporaryDirectory(prefix=".stage2-qemu-", dir=dest.parent) as tmp_str:
        stage = Path(tmp_str)
        tmp_initrd_write = stage / "initramfs-write.cpio.gz"
        tmp_initrd_ro = stage / "initramfs-ro.cpio.gz"
        tmp_apfs = stage / "synthetic-apfs.img"

        write_initrd_info = build_guest_initramfs(
            bundle,
            tmp_initrd_write,
            role="write",
            readonly_roots=(backend.release_dir,),
        )
        ro_initrd_info = build_guest_initramfs(
            bundle,
            tmp_initrd_ro,
            role="ro",
            readonly_roots=(backend.release_dir,),
        )

        write_argv = build_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_write,
            disk_path=tmp_apfs,
            readonly=False,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )
        ro_argv = build_qemu_argv(
            qemu_bin=qemu_cmd_bin,
            kernel_path=bundle.kernel_path,
            initrd_path=tmp_initrd_ro,
            disk_path=tmp_apfs,
            readonly=True,
            accel=config.accel,
            cpu=config.cpu,
            memory_mib=config.memory_mib,
            smp=config.smp,
        )
        write_audit = validate_qemu_argv(
            write_argv,
            allowed_disk_path=tmp_apfs,
            allowed_kernel_path=bundle.kernel_path,
            allowed_initrd_path=tmp_initrd_write,
            expect_readonly=False,
        )
        ro_audit = validate_qemu_argv(
            ro_argv,
            allowed_disk_path=tmp_apfs,
            allowed_kernel_path=bundle.kernel_path,
            allowed_initrd_path=tmp_initrd_ro,
            expect_readonly=True,
        )

        combined_audit = {
            "two_guest_isolation": True,
            "accel": write_audit["accel"],
            "machine": write_audit["machine"],
            "block_device": "virtio-blk-device",
            "write_guest_block_readonly": False,
            "write_guest_mount_options": "readwrite,vol=0",
            "ro_guest_block_readonly_on": True,
            "ro_guest_mount_options": "ro,vol=0",
            "ro_image_sha256_invariance_enforced": True,
            "network_disabled": True,
            "shared_fs_disabled": True,
            "host_module_load": False,
            "host_mount": False,
            "distro_apfs_rejected": True,
            "single_synthetic_disk_only": True,
            "isolated_ld_library_path": qemu_extra_env["LD_LIBRARY_PATH"] if qemu_extra_env else None,
        }

        if config.preview_only:
            return {
                "schema": 1,
                "stage": "stage2-step1-qemu-apfs-experiment",
                "mode": "preview_only",
                "qemu_executed": False,
                "published": False,
                "target_output": str(dest),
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
                    "qemu_sha256": bundle.qemu_sha256,
                    "qemu_lib_dirs": [str(d) for d in qemu_lib_dirs],
                },
                "synthetic_image_plan": {
                    "size_mib": config.size_mib,
                    "label": config.label,
                    "uuid": vol_uuid,
                    "unshare_used": False,
                },
                "write_guest": {
                    "mount_options": "readwrite,vol=0",
                    "block_readonly": False,
                    "initramfs": {
                        "size_bytes": write_initrd_info["size_bytes"],
                        "sha256": write_initrd_info["sha256"],
                        "members": write_initrd_info["members"],
                        "payload_filename": write_initrd_info["payload_filename"],
                        "payload_sha256": write_initrd_info["payload_sha256"],
                    },
                    "qemu_command": write_argv,
                    "qemu_command_shell": shlex.join(write_argv),
                },
                "ro_verify_guest": {
                    "mount_options": "ro,vol=0",
                    "block_readonly": True,
                    "initramfs": {
                        "size_bytes": ro_initrd_info["size_bytes"],
                        "sha256": ro_initrd_info["sha256"],
                        "members": ro_initrd_info["members"],
                        "payload_filename": ro_initrd_info["payload_filename"],
                        "payload_sha256": ro_initrd_info["payload_sha256"],
                    },
                    "qemu_command": ro_argv,
                    "qemu_command_shell": shlex.join(ro_argv),
                },
                "isolation_audit": combined_audit,
                "note": "Preview-only mode verified all locks, vermagic, dual-guest initramfs, LD_LIBRARY_PATH, and isolation commands without launching QEMU.",
            }

        # Real execution path:
        # 1) Create and format brand-new synthetic APFS file using verified Stage 1 mkapfs (no unshare -r).
        mkapfs = vt.tool_paths["mkapfs"]
        apfsck = vt.tool_paths["apfsck"]
        with tmp_apfs.open("wb") as handle:
            handle.truncate(config.size_mib * MIB)
        fmt_proc = run_sandboxed_command(
            [mkapfs, "-L", config.label, "-u", vol_uuid, tmp_apfs],
            cwd=stage,
            timeout=300,
        )
        if fmt_proc.returncode != 0:
            raise IntegrityError(
                f"mkapfs failed formatting synthetic Stage 2 image (rc={fmt_proc.returncode}): "
                f"{(fmt_proc.stderr or fmt_proc.stdout).decode('utf-8', errors='replace').strip()}"
            )
        pre_inspect = inspect_apfs_container(tmp_apfs)

        # 2) Guest 1: Write guest (readonly=off, mount -t apfs -o readwrite,vol=0)
        try:
            write_proc = _execute_qemu(write_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(
                f"Write guest qemu-system-aarch64 timed out after {config.timeout_sec}s; refusing publication"
            ) from exc

        write_console = (write_proc.stdout + b"\n" + write_proc.stderr).decode("utf-8", errors="replace")
        if write_proc.returncode != 0:
            tail = "\n".join(write_console.splitlines()[-25:])
            raise IntegrityError(
                f"Write guest qemu-system-aarch64 exited with code {write_proc.returncode}; refusing publication:\n{tail}"
            )
        write_guest_result = parse_write_guest_console(write_console, expected_payload_sha256=EXPERIMENT_PAYLOAD_SHA256)

        # 3) Host mid-stage SHA-256 snapshot BEFORE read-only verify guest
        sha256_before_ro = sha256_file(tmp_apfs)

        # 4) Guest 2: Read-only verify guest (QEMU block-layer readonly=on, mount -t apfs -o ro,vol=0)
        try:
            ro_proc = _execute_qemu(ro_argv, cwd=stage, timeout=config.timeout_sec, extra_env=qemu_extra_env)
        except subprocess.TimeoutExpired as exc:
            raise IntegrityError(
                f"RO verify guest qemu-system-aarch64 timed out after {config.timeout_sec}s; refusing publication"
            ) from exc

        ro_console = (ro_proc.stdout + b"\n" + ro_proc.stderr).decode("utf-8", errors="replace")
        if ro_proc.returncode != 0:
            tail = "\n".join(ro_console.splitlines()[-25:])
            raise IntegrityError(
                f"RO verify guest qemu-system-aarch64 exited with code {ro_proc.returncode}; refusing publication:\n{tail}"
            )
        ro_guest_result = parse_ro_guest_console(ro_console, expected_payload_sha256=EXPERIMENT_PAYLOAD_SHA256)

        # 5) Host final-stage invariance check: image SHA-256 MUST NOT change across RO verify guest!
        sha256_after_ro = sha256_file(tmp_apfs)
        if sha256_after_ro != sha256_before_ro:
            raise IntegrityError(
                f"Synthetic APFS image SHA-256 drifted across read-only verify guest: "
                f"before_ro={sha256_before_ro} after_ro={sha256_after_ro}; refusing publication"
            )

        # 6) Host read-only Fletcher-64 inspection + verified Stage 1 apfsck
        post_inspect = inspect_apfs_container(tmp_apfs)
        ck_proc = run_sandboxed_command([apfsck, tmp_apfs], cwd=stage, timeout=300)
        apfsck_out = (ck_proc.stdout + ck_proc.stderr).decode("utf-8", errors="replace").strip()
        if ck_proc.returncode != 0:
            raise IntegrityError(
                f"Host read-only apfsck failed after dual-guest RW/RO cycle (rc={ck_proc.returncode}): {apfsck_out}"
            )

        # 7) Fail-closed atomic publication
        os.chmod(tmp_apfs, 0o600)
        os.replace(tmp_apfs, dest)
        final_sha = sha256_file(dest)

        atomic_write_bytes(write_log_path, write_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))
        atomic_write_bytes(ro_log_path, ro_console.encode("utf-8"), mode=0o644, readonly_roots=(backend.release_dir,))

        report: dict[str, object] = {
            "schema": 1,
            "stage": "stage2-step1-qemu-apfs-experiment",
            "mode": "execute",
            "qemu_executed": True,
            "published": True,
            "output_image": str(dest),
            "output_image_sha256": final_sha,
            "sha256_before_ro": sha256_before_ro,
            "sha256_after_ro": sha256_after_ro,
            "ro_sha256_invariant": True,
            "write_console_log": str(write_log_path),
            "ro_console_log": str(ro_log_path),
            "report_path": str(report_path),
            "guest_bundle": {
                "manifest": str(bundle.manifest_path) if bundle.manifest_path else None,
                "kernel_release": bundle.kernel_release,
                "kernel_sha256": bundle.kernel_sha256,
                "busybox_sha256": bundle.busybox_sha256,
                "apfs_ko_sha256": bundle.apfs_ko_sha256,
                "apfs_ko_vermagic": bundle.apfs_ko_vermagic,
                "qemu_bin": qemu_cmd_bin,
                "qemu_sha256": bundle.qemu_sha256,
                "qemu_lib_dirs": [str(d) for d in qemu_lib_dirs],
            },
            "isolation_audit": combined_audit,
            "write_guest_result": write_guest_result,
            "ro_guest_result": ro_guest_result,
            "pre_guest_xid": pre_inspect["xid"],
            "post_guest_xid": post_inspect["xid"],
            "host_apfsck": {
                "passed": True,
                "returncode": ck_proc.returncode,
                "output": apfsck_out,
            },
        }
        atomic_write_json(report_path, report, mode=0o644, readonly_roots=(backend.release_dir,))
        return report
