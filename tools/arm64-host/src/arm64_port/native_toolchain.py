# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 1 unprivileged ARM64 native build toolchain driver.

Builds real native ARM64 binaries from official v2.4.2 pinned sources without
root, Docker, mounting, kernel module loading, or architecture spoofing:
- macho-inventory (from image/macho_inventory.c)
- blkstream-host  (from boot/installer/blkstream.c with -DBLKSTREAM_HOST_TEST)
- mkapfs          (Linux aarch64: pinned apfsprogs commit + 3 official patches)
- apfsck          (Linux aarch64: pinned apfsprogs commit + 3 official patches)
- apfs-ko         (optional Linux aarch64 build artifact only, NEVER loaded:
                   pinned linux-apfs-rw commit + 2 official patches against explicit --kernel-headers)

Also supports deterministic offline tarball reproduction matching official lockfile
archive_sha256 via `git archive --format=tar --prefix=<name>-<short>/ <commit> | gzip -n -9`.

Produces atomic manifest.json (compatible with prebuilt_host.py identity fields)
and SHA256SUMS.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import os
from pathlib import Path
import shutil
import struct
import tarfile
import tempfile

from .pins import ReleasePins, SourcePin, load_release_pins
from .security import (
    ArchitectureError,
    HostInfo,
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    atomic_write_bytes,
    atomic_write_json,
    detect_real_host,
    ensure_outside_readonly,
    require_host_program,
    run_sandboxed_command,
    safe_rel_parts,
    sha256_file,
    verify_executable_for_host,
)

ALL_USERLAND_COMPONENTS = ("macho-inventory", "blkstream-host", "mkapfs", "apfsck")
ALL_COMPONENTS = ("macho-inventory", "blkstream-host", "mkapfs", "apfsck", "apfs-ko")
PORTABLE_COMPONENTS = ("macho-inventory", "blkstream-host")
LINUX_ONLY_COMPONENTS = ("mkapfs", "apfsck", "apfs-ko")


@dataclass(frozen=True)
class BuildConfig:
    release_dir: Path
    output_dir: Path
    components: tuple[str, ...]
    source_cache: Path | None = None
    allow_network: bool = False
    link_mode: str = "auto"  # auto | static | dynamic
    jobs: int = 1
    kernel_headers: Path | None = None


def select_components(requested: str, host: HostInfo) -> tuple[str, ...]:
    """Resolve requested components against real host capabilities (never spoofing arch)."""
    if requested == "auto":
        if host.platform == "linux" and host.machine == "aarch64":
            return ALL_USERLAND_COMPONENTS
        if host.platform == "darwin" and host.machine == "arm64":
            return PORTABLE_COMPONENTS
        raise ArchitectureError(f"Unsupported host: {host.platform}/{host.machine}")

    if requested == "all":
        chosen = ALL_USERLAND_COMPONENTS
    else:
        chosen = tuple(dict.fromkeys(part.strip() for part in requested.split(",") if part.strip()))
        if not chosen:
            raise ValueError("At least one component must be requested")
        unknown = [c for c in chosen if c not in ALL_COMPONENTS]
        if unknown:
            raise ValueError(f"Unknown component(s): {', '.join(unknown)}; valid: {', '.join(ALL_COMPONENTS)}")

    linux_req = [c for c in chosen if c in LINUX_ONLY_COMPONENTS]
    if linux_req and not (host.platform == "linux" and host.machine == "aarch64"):
        raise ArchitectureError(
            f"Component(s) {', '.join(linux_req)} require native linux/aarch64 (Ubuntu ARM64 Linux UAPI headers); "
            f"current real host is {host.platform}/{host.machine} (architecture spoofing is forbidden)"
        )
    return chosen


def resolve_link_mode(link_mode: str, host: HostInfo) -> bool:
    """Return True for static linking, False for dynamic linking."""
    if link_mode not in ("auto", "static", "dynamic"):
        raise ValueError(f"Invalid link_mode {link_mode!r}; expected auto, static, or dynamic")
    if link_mode == "auto":
        return host.platform == "linux"
    if link_mode == "static" and host.platform == "darwin":
        raise ArchitectureError(
            "Static userland linking (-static) is unsupported on macOS Darwin; use --link-mode auto or dynamic"
        )
    return link_mode == "static"


def _select_c_compiler(host: HostInfo) -> str:
    candidates = ("gcc", "cc", "clang") if host.platform == "linux" else ("clang", "cc")
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise ToolUnavailableError(
        f"No native C compiler found for {host.platform}/{host.machine}; tried {', '.join(candidates)}"
    )


def _compiler_version(cc: str, work_dir: Path) -> str:
    proc = run_sandboxed_command([cc, "--version"], cwd=work_dir, timeout=30)
    if proc.returncode != 0:
        raise ToolUnavailableError(f"Failed to query C compiler version ({cc}): {proc.stderr.decode(errors='replace')}")
    first_line = proc.stdout.decode("utf-8", errors="replace").splitlines()
    return first_line[0].strip() if first_line else cc


def reproduce_pinned_tarball(
    pin: SourcePin,
    git_repo: Path,
    dest_tarball: Path,
    *,
    readonly_roots: tuple[Path, ...] = (),
) -> str:
    """Reproduce official pinned tar.gz from a local git repository via `git archive` + `gzip -n -9`.

    Strictly verifies the resulting archive SHA-256 matches `pin.archive_sha256` before atomic write.
    """
    repo = Path(git_repo).resolve()
    if not repo.is_dir():
        raise ToolUnavailableError(f"Git repository not found: {repo}")
    dest = ensure_outside_readonly(dest_tarball, readonly_roots)
    git_bin = require_host_program("git")

    check_commit = run_sandboxed_command(
        [git_bin, "-C", str(repo), "cat-file", "-e", f"{pin.commit}^{{commit}}"],
        cwd=repo,
        timeout=30,
    )
    if check_commit.returncode != 0:
        raise IntegrityError(f"Git repo {repo} does not contain pinned commit {pin.commit}")

    prefix = f"{pin.name}-{pin.short_commit}/"
    tar_proc = run_sandboxed_command(
        [git_bin, "-C", str(repo), "archive", "--format=tar", f"--prefix={prefix}", pin.commit],
        cwd=repo,
        timeout=120,
    )
    if tar_proc.returncode != 0:
        raise IntegrityError(f"git archive failed for {pin.name}: {tar_proc.stderr.decode(errors='replace')}")

    # Prefer GNU gzip -n -9 when available to match upstream byte-for-byte; fallback to Python gzip mtime=0 level=9.
    gzip_bin = shutil.which("gzip")
    if gzip_bin:
        gz_proc = run_sandboxed_command([gzip_bin, "-n", "-9", "-c"], cwd=repo, input_bytes=tar_proc.stdout, timeout=120)
        if gz_proc.returncode != 0:
            raise IntegrityError(f"gzip -n -9 failed: {gz_proc.stderr.decode(errors='replace')}")
        compressed = gz_proc.stdout
    else:
        compressed = gzip.compress(tar_proc.stdout, compresslevel=9, mtime=0)

    actual_sha = sha256_bytes_direct(compressed)
    if actual_sha != pin.archive_sha256:
        raise IntegrityError(
            f"Reproduced tarball SHA-256 mismatch for {pin.name}: expected {pin.archive_sha256}, got {actual_sha} "
            "(ensure GNU gzip -n -9 and unmodified pinned commit)"
        )

    atomic_write_bytes(dest, compressed, mode=0o644, readonly_roots=readonly_roots)
    return actual_sha


def sha256_bytes_direct(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _safe_extract_tar_gz(archive: Path, dest_dir: Path) -> None:
    """Extract tar.gz archive safely, rejecting path traversal, absolute paths, and device/symlink escapes."""
    dest_root = dest_dir.resolve()
    with tarfile.open(archive, mode="r:gz") as tar:
        members = tar.getmembers()
        if not members:
            raise IntegrityError(f"Empty source archive: {archive}")
        for member in members:
            rel = member.name.rstrip("/")
            if not rel:
                continue
            parts = safe_rel_parts(rel)
            if member.isdev() or member.isfifo():
                raise SecurityBoundaryError(f"Archive contains forbidden special file: {member.name}")
            if member.issym() or member.islnk():
                raise SecurityBoundaryError(f"Archive contains disallowed link member: {member.name}")
            target = (dest_root / Path(*parts)).resolve()
            if not target.is_relative_to(dest_root):
                raise SecurityBoundaryError(f"Archive member escapes destination: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tar.extractfile(member)
                if extracted is None:
                    raise IntegrityError(f"Unable to read archive member: {member.name}")
                with extracted, target.open("wb") as out:
                    shutil.copyfileobj(extracted, out)
                os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)
            else:
                raise SecurityBoundaryError(f"Unsupported archive member type for {member.name}")


def stage_pinned_source(
    pin: SourcePin,
    pins: ReleasePins,
    work_dir: Path,
    *,
    source_cache: Path | None = None,
    allow_network: bool = False,
) -> Path:
    """Stage pinned source tree with strict SHA-256 / commit verification and official patch series."""
    dest = work_dir / f"{pin.name}-{pin.short_commit}"
    if dest.exists():
        shutil.rmtree(dest)

    archive_path = (source_cache / pin.archive_filename) if source_cache else None
    git_cache_path = (source_cache / "git" / pin.name) if source_cache else None

    if archive_path is not None and archive_path.exists():
        actual_sha = sha256_file(archive_path)
        if actual_sha != pin.archive_sha256:
            raise IntegrityError(
                f"{archive_path}: SHA-256 mismatch for pinned {pin.name} archive "
                f"(expected {pin.archive_sha256}, got {actual_sha})"
            )
        _safe_extract_tar_gz(archive_path, work_dir)
        if not dest.is_dir():
            raise IntegrityError(
                f"{archive_path}: verified archive missing expected top-level directory {dest.name}/"
            )
    elif git_cache_path is not None and git_cache_path.is_dir():
        git_bin = require_host_program("git")
        partial = work_dir / f".{pin.name}.git.partial"
        shutil.rmtree(partial, ignore_errors=True)
        proc = run_sandboxed_command(
            [git_bin, "clone", "--quiet", "--no-hardlinks", "--no-checkout", str(git_cache_path), str(partial)],
            cwd=work_dir,
        )
        if proc.returncode != 0:
            raise IntegrityError(f"git clone from local cache failed: {proc.stderr.decode(errors='replace')}")
        proc = run_sandboxed_command([git_bin, "-C", str(partial), "checkout", "--quiet", "--detach", pin.commit], cwd=work_dir)
        if proc.returncode != 0:
            shutil.rmtree(partial, ignore_errors=True)
            raise IntegrityError(
                f"Local git cache {git_cache_path} does not contain pinned commit {pin.commit}: "
                f"{proc.stderr.decode(errors='replace').strip()}"
            )
        head_proc = run_sandboxed_command([git_bin, "-C", str(partial), "rev-parse", "HEAD"], cwd=work_dir)
        head = head_proc.stdout.decode("utf-8", errors="replace").strip()
        if head_proc.returncode != 0 or head != pin.commit:
            shutil.rmtree(partial, ignore_errors=True)
            raise IntegrityError(f"{pin.name}: expected commit {pin.commit}, got {head!r}")
        shutil.rmtree(partial / ".git")
        partial.rename(dest)
    elif allow_network:
        git_bin = require_host_program("git")
        partial = work_dir / f".{pin.name}.net.partial"
        shutil.rmtree(partial, ignore_errors=True)
        partial.mkdir(parents=True)
        steps = [
            [git_bin, "init", "-q", str(partial)],
            [git_bin, "-C", str(partial), "remote", "add", "origin", pin.git_url],
            [git_bin, "-C", str(partial), "fetch", "-q", "--depth=1", "origin", pin.commit],
            [git_bin, "-C", str(partial), "checkout", "-q", "--detach", pin.commit],
        ]
        for step_cmd in steps:
            proc = run_sandboxed_command(step_cmd, cwd=work_dir, timeout=300)
            if proc.returncode != 0:
                shutil.rmtree(partial, ignore_errors=True)
                raise IntegrityError(
                    f"Failed fetching pinned {pin.name} ({pin.commit}) from {pin.git_url}: "
                    f"{proc.stderr.decode(errors='replace').strip()}"
                )
        head_proc = run_sandboxed_command([git_bin, "-C", str(partial), "rev-parse", "HEAD"], cwd=work_dir)
        head = head_proc.stdout.decode("utf-8", errors="replace").strip()
        if head_proc.returncode != 0 or head != pin.commit:
            shutil.rmtree(partial, ignore_errors=True)
            raise IntegrityError(f"{pin.name}: fetched HEAD {head!r} != pinned {pin.commit}")
        shutil.rmtree(partial / ".git")
        partial.rename(dest)
    else:
        raise ToolUnavailableError(
            f"Pinned source for {pin.name} not found in source cache ({source_cache}). "
            f"Supply {pin.archive_filename} (SHA-256 {pin.archive_sha256}, reproducible via "
            f"`git archive --format=tar --prefix={pin.name}-{pin.short_commit}/ {pin.commit} | gzip -n -9`) "
            f"or git/{pin.name} via --source-cache, or pass --allow-network."
        )

    patch_bin = require_host_program("patch")
    for patch_path in pins.patch_paths(pin):
        proc = run_sandboxed_command(
            [patch_bin, "-s", "-p1", "-d", str(dest), "-i", str(patch_path)],
            cwd=work_dir,
        )
        if proc.returncode != 0:
            raise IntegrityError(
                f"Failed applying official patch {patch_path.name} to {pin.name}: "
                f"{proc.stderr.decode(errors='replace').strip()}"
            )

    (dest / ".pinned").write_text(pin.identity, encoding="utf-8")
    return dest


def _compile_macho_inventory(
    pins: ReleasePins,
    cc: str,
    dest_bin: Path,
    work_dir: Path,
    *,
    static_link: bool,
) -> list[str]:
    cmd = [cc, "-O2", "-Wall", "-Wextra"]
    if static_link:
        cmd.append("-static")
    cmd += [str(pins.macho_inventory_src), "-o", str(dest_bin)]
    proc = run_sandboxed_command(cmd, cwd=work_dir, timeout=180)
    if proc.returncode != 0:
        raise IntegrityError(
            f"Failed compiling macho-inventory:\n{proc.stderr.decode(errors='replace')}"
        )
    os.chmod(dest_bin, 0o755)
    return cmd


def _compile_blkstream_host(
    pins: ReleasePins,
    cc: str,
    dest_bin: Path,
    work_dir: Path,
    *,
    static_link: bool,
) -> list[str]:
    cmd = [cc, "-DBLKSTREAM_HOST_TEST", "-O2", "-Wall", "-Wextra", "-Werror"]
    if static_link:
        cmd.append("-static")
    cmd += [str(pins.blkstream_src), "-o", str(dest_bin)]
    proc = run_sandboxed_command(cmd, cwd=work_dir, timeout=180)
    if proc.returncode != 0:
        raise IntegrityError(
            f"Failed compiling blkstream-host:\n{proc.stderr.decode(errors='replace')}"
        )
    os.chmod(dest_bin, 0o755)
    return cmd


def _compile_apfsprogs_tool(
    tool_name: str,
    src_tree: Path,
    pins: ReleasePins,
    cc: str,
    dest_bin: Path,
    work_dir: Path,
    *,
    static_link: bool,
    jobs: int,
) -> list[str]:
    make_bin = require_host_program("make")
    ar_bin = require_host_program("ar")
    cflags = f"-O2 -ffile-prefix-map={work_dir}=."
    ldflags = "-static" if static_link else ""
    tool_dir = src_tree / tool_name
    if not tool_dir.is_dir():
        raise IntegrityError(f"Expected {tool_name}/ inside staged apfsprogs source tree: {src_tree}")
    cmd = [
        make_bin,
        "-s",
        f"-j{max(1, jobs)}",
        "-C",
        str(tool_dir),
        f"CC={cc}",
        f"AR={ar_bin}",
        f"CFLAGS={cflags}",
        f"LDFLAGS={ldflags}",
        f"GIT_COMMIT={pins.apfsprogs.short_commit}",
    ]
    proc = run_sandboxed_command(cmd, cwd=work_dir, timeout=300)
    if proc.returncode != 0:
        raise IntegrityError(
            f"Failed building {tool_name}:\n{proc.stderr.decode(errors='replace')}"
        )
    built = tool_dir / tool_name
    if not built.is_file():
        raise IntegrityError(f"Build succeeded but {built} was not produced")
    shutil.copyfile(built, dest_bin)
    os.chmod(dest_bin, 0o755)
    return cmd


def _verify_elf_aarch64_ko(ko_path: Path, expected_short_commit: str) -> None:
    """Verify compiled apfs.ko artifact is ELF64 AArch64 ET_REL with official patch markers (NEVER loaded)."""
    raw = ko_path.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        raise IntegrityError(f"{ko_path}: not a valid ELF kernel object")
    ei_class, ei_data = raw[4], raw[5]
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    if ei_class != 2 or ei_data != 1 or e_type != 1 or e_machine != 183:
        raise ArchitectureError(
            f"{ko_path}: expected ELF64 LSB ET_REL EM_AARCH64 (class=2 data=1 type=1 machine=183), "
            f"got class={ei_class} data={ei_data} type={e_type} machine={e_machine}"
        )
    if b"trusted.apfs.archive_flags" not in raw:
        raise IntegrityError(
            f"{ko_path}: missing official linux-apfs-rw-archive-flags.patch marker 'trusted.apfs.archive_flags'"
        )
    if expected_short_commit.encode("ascii") not in raw:
        raise IntegrityError(
            f"{ko_path}: missing pinned linux-apfs-rw commit marker {expected_short_commit!r}"
        )


def _compile_linux_apfs_ko(
    src_tree: Path,
    pins: ReleasePins,
    kernel_headers: Path,
    dest_ko: Path,
    work_dir: Path,
    *,
    jobs: int,
) -> list[str]:
    """Unprivileged out-of-tree build of patched linux-apfs-rw artifact ONLY (NEVER loaded into host kernel)."""
    headers = Path(kernel_headers).resolve()
    if not (headers / "Makefile").is_file():
        raise ToolUnavailableError(f"Kernel headers directory missing Makefile: {headers}")
    make_bin = require_host_program("make")
    (src_tree / "version.h").write_text(
        f'#define GIT_COMMIT "{pins.linux_apfs_rw.short_commit}"\n',
        encoding="utf-8",
    )
    cmd = [
        make_bin,
        "-s",
        f"-j{max(1, jobs)}",
        "-C",
        str(headers),
        f"M={src_tree}",
        f"KCFLAGS=-ffile-prefix-map={work_dir}=.",
        "modules",
    ]
    proc = run_sandboxed_command(cmd, cwd=work_dir, timeout=600)
    if proc.returncode != 0:
        raise IntegrityError(
            f"Failed building patched linux-apfs-rw apfs.ko artifact:\n{proc.stderr.decode(errors='replace')}"
        )
    built = src_tree / "apfs.ko"
    if not built.is_file():
        raise IntegrityError(f"Build succeeded but {built} was not produced")
    strip_bin = shutil.which("strip")
    if strip_bin:
        run_sandboxed_command([strip_bin, "--strip-debug", str(built)], cwd=work_dir, timeout=60)
    _verify_elf_aarch64_ko(built, pins.linux_apfs_rw.short_commit)
    shutil.copyfile(built, dest_ko)
    os.chmod(dest_ko, 0o644)
    return cmd


def build_native_toolchain(config: BuildConfig) -> dict[str, object]:
    """Build selected native ARM64 host tools and atomically publish manifest.json + SHA256SUMS."""
    host = detect_real_host(require_authorized=True)
    pins = load_release_pins(config.release_dir)

    out_dir = ensure_outside_readonly(config.output_dir, [pins.release_dir])
    if out_dir.is_symlink():
        raise SecurityBoundaryError(f"Output directory must not be a symlink: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    static_link = resolve_link_mode(config.link_mode, host)
    for comp in config.components:
        if comp not in ALL_COMPONENTS:
            raise ValueError(f"Unknown component: {comp}")
        if comp in LINUX_ONLY_COMPONENTS and not (host.platform == "linux" and host.machine == "aarch64"):
            raise ArchitectureError(
                f"Component {comp} requires native linux/aarch64; current real host is {host.platform}/{host.machine}"
            )
    if "apfs-ko" in config.components and config.kernel_headers is None:
        raise ToolUnavailableError("Component apfs-ko requires explicit --kernel-headers <dir> (artifact only, never loaded)")

    cc = _select_c_compiler(host)
    with tempfile.TemporaryDirectory(prefix=".arm64-build-", dir=out_dir) as tmp_str:
        stage = Path(tmp_str)
        bin_stage = stage / "bin"
        bin_stage.mkdir(parents=True)
        mod_stage = stage / "modules"
        mod_stage.mkdir(parents=True)
        compiler_ver = _compiler_version(cc, stage)

        apfsprogs_tree: Path | None = None
        if any(c in ("mkapfs", "apfsck") for c in config.components):
            apfsprogs_tree = stage_pinned_source(
                pins.apfsprogs,
                pins,
                stage,
                source_cache=config.source_cache,
                allow_network=config.allow_network,
            )

        linux_apfs_tree: Path | None = None
        if "apfs-ko" in config.components:
            linux_apfs_tree = stage_pinned_source(
                pins.linux_apfs_rw,
                pins,
                stage,
                source_cache=config.source_cache,
                allow_network=config.allow_network,
            )

        tools_meta: dict[str, dict[str, object]] = {}
        files_map: dict[str, str] = {}
        artifacts_to_publish: list[tuple[Path, Path, int]] = []

        for comp in config.components:
            if comp == "apfs-ko":
                assert linux_apfs_tree is not None and config.kernel_headers is not None
                target_ko = mod_stage / "apfs.ko"
                build_cmd = _compile_linux_apfs_ko(
                    linux_apfs_tree,
                    pins,
                    config.kernel_headers,
                    target_ko,
                    stage,
                    jobs=config.jobs,
                )
                digest = sha256_file(target_ko)
                files_map["apfs.ko"] = digest
                tools_meta["apfs.ko"] = {
                    "relpath": "modules/apfs.ko",
                    "sha256": digest,
                    "size": target_ko.stat().st_size,
                    "format": "elf-ko",
                    "arch": "aarch64",
                    "bits": 64,
                    "static_linked": False,
                    "loadable_into_host": False,
                    "kernel_headers": str(config.kernel_headers.resolve()),
                    "build_argv": [Path(build_cmd[0]).name, *build_cmd[1:]],
                }
                artifacts_to_publish.append((target_ko, out_dir / "modules/apfs.ko", 0o644))
                continue

            target_bin = bin_stage / comp
            if comp == "macho-inventory":
                build_cmd = _compile_macho_inventory(pins, cc, target_bin, stage, static_link=static_link)
            elif comp == "blkstream-host":
                build_cmd = _compile_blkstream_host(pins, cc, target_bin, stage, static_link=static_link)
            elif comp in ("mkapfs", "apfsck"):
                assert apfsprogs_tree is not None
                build_cmd = _compile_apfsprogs_tool(
                    comp,
                    apfsprogs_tree,
                    pins,
                    cc,
                    target_bin,
                    stage,
                    static_link=static_link,
                    jobs=config.jobs,
                )
            else:
                raise ValueError(f"Unhandled component: {comp}")

            bin_info = verify_executable_for_host(target_bin, host, require_static=static_link)
            digest = sha256_file(target_bin)
            files_map[comp] = digest
            tools_meta[comp] = {
                "relpath": f"bin/{comp}",
                "sha256": digest,
                "size": target_bin.stat().st_size,
                "format": bin_info.format,
                "arch": bin_info.arch,
                "bits": bin_info.bits,
                "static_linked": bin_info.static_linked,
                "compiler": Path(cc).name,
                "build_argv": [Path(build_cmd[0]).name, *build_cmd[1:]],
            }
            artifacts_to_publish.append((target_bin, out_dir / "bin" / comp, 0o755))

        for src_path, dst_path, mode in artifacts_to_publish:
            atomic_write_bytes(dst_path, src_path.read_bytes(), mode=mode, readonly_roots=[pins.release_dir])

        manifest: dict[str, object] = {
            "schema": 1,
            "stage": "stage1-arm64-port",
            "release_version": pins.version,
            "policy": {
                "allow_distro_apfs_module": False,
                "allow_host_module_load": False,
                "allow_host_mount": False,
                "allow_arch_spoofing": False,
            },
            "host": {
                **host.as_dict(),
                "compiler": Path(cc).name,
                "compiler_version": compiler_ver,
            },
            "apfsprogs_identity": pins.apfsprogs.identity,
            "linux_apfs_rw_identity": pins.linux_apfs_rw.identity,
            "macho_inventory_sha256": pins.macho_inventory_sha256,
            "blkstream_sha256": pins.blkstream_sha256,
            "upstream_guest_release": pins.guest_release,
            "files": files_map,
            "tools": tools_meta,
        }

        manifest_path = out_dir / "manifest.json"
        atomic_write_json(manifest_path, manifest, mode=0o644, readonly_roots=[pins.release_dir])

        sums_lines = [f"{sha256_file(manifest_path)}  manifest.json\n"]
        for comp in sorted(tools_meta):
            entry = tools_meta[comp]
            sums_lines.append(f"{entry['sha256']}  {entry['relpath']}\n")
        atomic_write_bytes(
            out_dir / "SHA256SUMS",
            "".join(sums_lines).encode("utf-8"),
            mode=0o644,
            readonly_roots=[pins.release_dir],
        )

    return manifest


def parse_jobs(value: int | None) -> int:
    if value is None:
        return max(1, min(8, os.cpu_count() or 1))
    if value < 1:
        raise ValueError(f"--jobs must be >= 1, got {value}")
    return value
