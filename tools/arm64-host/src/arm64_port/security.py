# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Shared security, integrity, architecture, and sandbox primitives.

Hard invariants:
- Never spoof platform/architecture (no uname wrappers or env overrides).
- Never bypass SHA-256 / pinned identity checks.
- Never invoke privileged or host-mutating commands (sudo, mount, losetup, insmod, modprobe).
- Never write into the read-only release reference directory.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Iterable, Mapping, Sequence


class PortError(Exception):
    """Base error for tools/arm64-host."""


class SecurityBoundaryError(PortError):
    """Raised on path traversal, symlink escape, readonly write, or forbidden command."""


class IntegrityError(PortError):
    """Raised on SHA-256 mismatch, commit mismatch, invalid manifest, or corrupt image."""


class ArchitectureError(PortError):
    """Raised when host platform/architecture or binary header arch is unauthorized or mismatched."""


class ToolUnavailableError(PortError):
    """Raised when a required compiler, host tool, or cached source input is missing."""


class StageBoundaryError(NotImplementedError):
    """Raised when invoking an operation explicitly deferred to Stage 2/3."""


AUTHORIZED_HOSTS = frozenset({
    ("linux", "aarch64"),
    ("darwin", "arm64"),
})

FORBIDDEN_EXECUTABLES = frozenset({
    "sudo",
    "su",
    "doas",
    "mount",
    "umount",
    "losetup",
    "insmod",
    "modprobe",
    "rmmod",
    "depmod",
    "kexec",
    "chroot",
})

ELF_MACHINES = {
    183: "aarch64",
    62: "x86_64",
    40: "arm",
    3: "x86",
}

MACHO_CPUTYPES = {
    0x0100000C: "arm64",
    0x01000007: "x86_64",
}


@dataclass(frozen=True)
class HostInfo:
    platform: str
    machine: str

    def as_dict(self) -> dict[str, str]:
        return {"platform": self.platform, "machine": self.machine}


@dataclass(frozen=True)
class BinaryInfo:
    format: str
    arch: str
    bits: int
    static_linked: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "format": self.format,
            "arch": self.arch,
            "bits": self.bits,
            "static_linked": self.static_linked,
        }


def detect_real_host(*, require_authorized: bool = True) -> HostInfo:
    """Detect real runtime platform and machine without any spoofing or env override."""
    info = HostInfo(platform=sys.platform, machine=platform.machine())
    if require_authorized and (info.platform, info.machine) not in AUTHORIZED_HOSTS:
        raise ArchitectureError(
            f"Unsupported host platform/architecture: {info.platform}/{info.machine}; "
            f"authorized ARM64 hosts are {sorted(AUTHORIZED_HOSTS)}"
        )
    return info


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    p = Path(path)
    if p.is_symlink():
        raise SecurityBoundaryError(f"Refusing to hash symbolic link directly: {p}")
    if not p.is_file():
        raise IntegrityError(f"Expected regular file for SHA-256 verification: {p}")
    with p.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def parse_strict_json(raw: str | bytes, *, source: str = "<json>") -> object:
    """Parse JSON while rejecting duplicate keys and NaN/Infinity."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IntegrityError(f"{source}: invalid UTF-8 JSON: {exc}") from exc
    else:
        text = raw

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise IntegrityError(f"{source}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def reject_constants(token: str) -> None:
        raise IntegrityError(f"{source}: disallowed JSON constant {token!r}")

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constants,
        )
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"{source}: invalid JSON: {exc}") from exc


def canonical_json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def safe_rel_parts(rel: str) -> list[str]:
    """Validate a safe relative POSIX path without traversal, backslashes, or control characters."""
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or "\\" in rel
        or has_control_chars(rel)
    ):
        raise SecurityBoundaryError(f"Unsafe relative path: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SecurityBoundaryError(f"Path traversal or empty segment rejected: {rel!r}")
    return parts


def default_repo_root() -> Path:
    """Resolve the enclosing checkout repository root (tools/arm64-host/src/arm64_port/security.py -> parents[4])."""
    return Path(__file__).resolve().parents[4]


def _normalize_readonly_roots(readonly_roots: Iterable[Path | str]) -> list[Path]:
    roots: list[Path] = [default_repo_root()]
    for root in readonly_roots:
        resolved = Path(root).resolve()
        if resolved not in roots:
            roots.append(resolved)
    return roots


def ensure_outside_readonly(path: Path | str, readonly_roots: Iterable[Path | str] = ()) -> Path:
    """Ensure a target write path never resolves inside the checkout repository or any read-only reference directory."""
    resolved = Path(path).resolve()
    for root in _normalize_readonly_roots(readonly_roots):
        if resolved == root or resolved.is_relative_to(root):
            raise SecurityBoundaryError(
                f"Refusing to write inside read-only repository/reference directory {root}: {resolved}"
            )
    return resolved


def resolve_within_sandbox(
    sandbox_root: Path | str,
    target: Path | str,
    *,
    must_exist: bool = False,
    forbid_symlinks: bool = True,
    readonly_roots: Iterable[Path | str] = (),
) -> Path:
    """Resolve TARGET strictly within SANDBOX_ROOT, rejecting traversal and symlink escape."""
    base = Path(sandbox_root).resolve()
    ensure_outside_readonly(base, readonly_roots)

    raw_str = str(target)
    if not raw_str or has_control_chars(raw_str) or "\\" in raw_str:
        raise SecurityBoundaryError(f"Invalid sandbox path: {target!r}")

    target_path = Path(target)
    if target_path.is_absolute():
        # Reject raw '..' segments even before resolve.
        if ".." in target_path.parts:
            raise SecurityBoundaryError(f"Path traversal rejected: {target!r}")
        try:
            rel_parts = target_path.resolve().relative_to(base).parts
        except ValueError as exc:
            raise SecurityBoundaryError(
                f"Path escapes sandbox {base}: {target}"
            ) from exc
        if not rel_parts:
            raise SecurityBoundaryError(f"Target must name a file inside sandbox {base}, not the root itself")
        rel_str = "/".join(rel_parts)
        parts = safe_rel_parts(rel_str)
    else:
        parts = safe_rel_parts(raw_str)

    cur = base
    for part in parts:
        cur = cur / part
        if forbid_symlinks and cur.is_symlink():
            raise SecurityBoundaryError(f"Symbolic link forbidden inside sandbox: {cur}")

    resolved = cur.resolve()
    if not resolved.is_relative_to(base) or resolved == base:
        raise SecurityBoundaryError(f"Resolved path escapes sandbox {base}: {resolved}")
    ensure_outside_readonly(resolved, readonly_roots)
    if must_exist and not resolved.exists():
        raise IntegrityError(f"Required sandbox path does not exist: {resolved}")
    return resolved


def atomic_write_bytes(
    destination: Path | str,
    data: bytes,
    *,
    mode: int = 0o644,
    readonly_roots: Iterable[Path | str] = (),
) -> Path:
    """Atomically write bytes via sibling temp file + fsync + os.replace."""
    dest = ensure_outside_readonly(destination, readonly_roots)
    if dest.is_symlink():
        raise SecurityBoundaryError(f"Refusing to overwrite symbolic link: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def atomic_write_json(
    destination: Path | str,
    obj: object,
    *,
    mode: int = 0o644,
    readonly_roots: Iterable[Path | str] = (),
) -> Path:
    return atomic_write_bytes(
        destination,
        canonical_json_bytes(obj),
        mode=mode,
        readonly_roots=readonly_roots,
    )


def inspect_binary_header(path: Path | str) -> BinaryInfo:
    """Inspect ELF or Mach-O header directly to verify target architecture and static linkage."""
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise IntegrityError(f"Expected regular executable file: {p}")
    with p.open("rb") as stream:
        head = stream.read(64)
        if len(head) < 28:
            raise IntegrityError(f"Binary too small to have a valid executable header: {p}")

        # ELF
        if head[:4] == b"\x7fELF":
            ei_class = head[4]
            ei_data = head[5]
            if ei_class != 2 or ei_data != 1:
                raise ArchitectureError(
                    f"Expected 64-bit little-endian ELF, got class={ei_class} data={ei_data}: {p}"
                )
            e_machine = struct.unpack_from("<H", head, 18)[0]
            e_phoff = struct.unpack_from("<Q", head, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", head, 54)
            arch = ELF_MACHINES.get(e_machine, f"unknown-elf-{e_machine}")
            has_interp = False
            if e_phoff and e_phentsize >= 4 and e_phnum:
                stream.seek(e_phoff)
                ph_bytes = stream.read(e_phentsize * e_phnum)
                for idx in range(e_phnum):
                    off = idx * e_phentsize
                    if off + 4 <= len(ph_bytes):
                        p_type = struct.unpack_from("<I", ph_bytes, off)[0]
                        if p_type == 3:  # PT_INTERP
                            has_interp = True
                            break
            return BinaryInfo(format="elf", arch=arch, bits=64, static_linked=not has_interp)

        # Mach-O 64-bit little-endian (MH_MAGIC_64)
        magic_le = struct.unpack_from("<I", head, 0)[0]
        if magic_le == 0xFEEDFACF:
            cputype = struct.unpack_from("<I", head, 4)[0]
            arch = MACHO_CPUTYPES.get(cputype, f"unknown-macho-{cputype:#x}")
            return BinaryInfo(format="macho", arch=arch, bits=64, static_linked=False)

        raise IntegrityError(f"Unsupported binary header magic {head[:4]!r}: {p}")


def expected_binary_for_host(host: HostInfo) -> tuple[str, str]:
    """Return expected (format, arch) for real host binaries."""
    if host.platform == "linux" and host.machine == "aarch64":
        return ("elf", "aarch64")
    if host.platform == "darwin" and host.machine == "arm64":
        return ("macho", "arm64")
    raise ArchitectureError(f"No native binary expectation defined for {host.platform}/{host.machine}")


def verify_executable_for_host(
    path: Path | str,
    host: HostInfo,
    *,
    require_static: bool = False,
) -> BinaryInfo:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise IntegrityError(f"Tool binary missing or symlink: {p}")
    mode = p.stat().st_mode
    if not (stat.S_ISREG(mode) and (mode & 0o111)):
        raise IntegrityError(f"Tool binary is not executable: {p}")
    info = inspect_binary_header(p)
    want_fmt, want_arch = expected_binary_for_host(host)
    if info.format != want_fmt or info.arch != want_arch:
        raise ArchitectureError(
            f"Binary {p.name} architecture mismatch: expected {want_fmt}/{want_arch} for host "
            f"{host.platform}/{host.machine}, got {info.format}/{info.arch}"
        )
    if require_static and not info.static_linked:
        raise IntegrityError(f"Expected statically linked binary for {p.name}, got dynamic")
    return info


def require_host_program(name: str) -> str:
    if name in FORBIDDEN_EXECUTABLES:
        raise SecurityBoundaryError(f"Forbidden executable requested: {name}")
    found = shutil.which(name)
    if not found:
        raise ToolUnavailableError(f"Required host program not found on PATH: {name}")
    return found


def run_sandboxed_command(
    argv: Sequence[str | Path],
    *,
    cwd: Path | str,
    env: Mapping[str, str] | None = None,
    timeout: int = 600,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a subprocess without shell, blocking forbidden privileged executables."""
    if not argv:
        raise SecurityBoundaryError("Empty command argv")
    cmd = [str(part) for part in argv]
    exe_name = Path(cmd[0]).name
    if exe_name in FORBIDDEN_EXECUTABLES:
        raise SecurityBoundaryError(f"Forbidden executable blocked: {exe_name}")

    work_cwd = Path(cwd).resolve()
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": str(work_cwd),
        "TMPDIR": str(work_cwd),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if env:
        for k, v in env.items():
            base_env[str(k)] = str(v)

    return subprocess.run(
        cmd,
        cwd=work_cwd,
        env=base_env,
        input=input_bytes,
        stdin=subprocess.DEVNULL if input_bytes is None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
