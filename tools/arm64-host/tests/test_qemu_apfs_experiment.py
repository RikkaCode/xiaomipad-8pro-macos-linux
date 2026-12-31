# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 2 Step 1 positive and negative tests for dual-guest qemu-system-aarch64 (TCG) APFS experiment.

All tests run purely in unprivileged userland with zero real QEMU launch, zero VM,
zero root, zero host mount, and zero host kernel module loading.
"""
from __future__ import annotations

import ast
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
CLI_STAGE2 = PORT_ROOT / "scripts/apfs-qemu-experiment.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.native_toolchain import BuildConfig, build_native_toolchain  # noqa: E402
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.qemu_apfs_experiment import (  # noqa: E402
    ALLOWED_INITRAMFS_MEMBERS,
    EXPERIMENT_PAYLOAD_FILENAME,
    EXPERIMENT_PAYLOAD_SHA256,
    ExperimentConfig,
    build_guest_initramfs,
    create_guest_manifest,
    extract_kernel_release,
    extract_raw_arm64_image,
    inspect_initramfs_members,
    render_ro_guest_init_script,
    render_write_guest_init_script,
    run_qemu_apfs_experiment,
    validate_qemu_argv,
    validate_qemu_lib_dirs,
    verify_guest_bundle,
)
from arm64_port.security import (  # noqa: E402
    ArchitectureError,
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    inspect_binary_header,
    sha256_file,
)
from test_apfs_backend import (  # noqa: E402
    FIXTURE_APFSCK_C,
    FIXTURE_FAIL_C,
    FIXTURE_MKAPFS_C,
    _compile_native_test_binary,
    make_valid_apfs_container_bytes,
)


def _clean_env_without_pythonpath() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    return env


def _make_elf64_aarch64_ko_with_modinfo(
    vermagic: str,
    *,
    extra_modinfo: list[str] | None = None,
    extra_markers: bytes = b"trusted.apfs.archive_flags\0" b"03187127\0",
    e_machine: int = 183,
) -> bytes:
    """Build a minimal valid ELF64 LSB ET_REL object with a real .modinfo section header table."""
    modinfo_entries = [f"vermagic={vermagic}", "name=apfs", "license=GPL"]
    if extra_modinfo:
        modinfo_entries.extend(extra_modinfo)
    modinfo_data = b"\x00".join(s.encode("utf-8") for s in modinfo_entries) + b"\x00"
    shstrtab_data = b"\x00.shstrtab\x00.modinfo\x00.rodata\x00"
    rodata_data = extra_markers

    ehdr_size = 64
    shstr_off = ehdr_size
    modinfo_off = shstr_off + len(shstrtab_data)
    rodata_off = modinfo_off + len(modinfo_data)
    pad = (-rodata_off) % 8
    shoff = rodata_off + len(rodata_data) + pad
    if shoff % 8:
        extra_pad = 8 - (shoff % 8)
        pad += extra_pad
        shoff += extra_pad

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 1, e_machine, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHHHHH", ehdr, 52, ehdr_size, 0, 0, 64, 4, 1)

    def make_shdr(sh_name: int, sh_type: int, offset: int, size: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", sh_name, sh_type, 0, 0, offset, size, 0, 0, 1, 0)

    sh_null = make_shdr(0, 0, 0, 0)
    sh_shstr = make_shdr(1, 3, shstr_off, len(shstrtab_data))
    sh_modinfo = make_shdr(11, 1, modinfo_off, len(modinfo_data))
    sh_rodata = make_shdr(20, 1, rodata_off, len(rodata_data))

    return bytes(ehdr) + shstrtab_data + modinfo_data + rodata_data + (b"\x00" * pad) + sh_null + sh_shstr + sh_modinfo + sh_rodata


def _make_static_elf64_aarch64_exec(*, dynamic: bool = False, e_machine: int = 183) -> bytes:
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 2, e_machine, 1)
    struct.pack_into("<Q", ehdr, 32, 64)
    struct.pack_into("<HHH", ehdr, 52, 64, 56, 1)
    phdr = bytearray(56)
    struct.pack_into("<I", phdr, 0, 3 if dynamic else 1)
    return bytes(ehdr) + bytes(phdr) + (b"\x00" * 64)


def _make_raw_arm64_kernel(release: str = "7.0.0-56-generic") -> bytes:
    return (b"\x00" * 64) + f"Linux version {release} (buildd@arm64) #56-Ubuntu SMP\x00".encode("ascii") + (b"\x00" * 128)


def _make_efi_zboot_pe_linux_kernel(release: str = "7.0.0-56-generic") -> bytes:
    """Wrap raw Image inside gzip -> EFI zimg -> outer PE `.linux` section (matching Ubuntu 7.0.0-56)."""
    gz = gzip.compress(_make_raw_arm64_kernel(release), compresslevel=6, mtime=0)
    zimg = bytearray(64)
    zimg[0:2] = b"MZ"
    zimg[4:8] = b"zimg"
    struct.pack_into("<II", zimg, 8, 64, len(gz))
    zimg[24:28] = b"gzip"
    zimg_blob = bytes(zimg) + gz

    # Outer PE/COFF with a single `.linux` section starting at offset 0x100
    pe = bytearray(0x100)
    pe[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", pe, 0x3C, pe_off)
    pe[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, pe_off + 6, 1)  # NumberOfSections = 1
    struct.pack_into("<H", pe, pe_off + 20, 0)  # SizeOfOptionalHeader = 0
    sec_off = pe_off + 24
    pe[sec_off : sec_off + 8] = b".linux\x00\x00"
    struct.pack_into("<IIII", pe, sec_off + 8, len(zimg_blob), 0, len(zimg_blob), 0x100)
    return bytes(pe) + zimg_blob


class Stage2QemuApfsExperimentTests(unittest.TestCase):
    def _setup_stage2_fixture(
        self,
        tmp_path: Path,
        *,
        kernel_release: str = "7.0.0-56-generic",
        ko_vermagic: str | None = None,
        ko_extra_modinfo: list[str] | None = None,
        ko_extra_markers: bytes | None = None,
        apfsck_source: str = FIXTURE_APFSCK_C,
        pe_zboot: bool = False,
    ) -> dict[str, Path]:
        pins = load_release_pins(RELEASE_DIR)
        tc_dir = tmp_path / "toolchain"
        work_dir = tmp_path / "work"
        guest_dir = tmp_path / "guest-inputs"
        qemu_lib_dir = tmp_path / "qemu-libs"
        guest_dir.mkdir(parents=True)
        qemu_lib_dir.mkdir(parents=True)

        build_native_toolchain(
            BuildConfig(
                release_dir=RELEASE_DIR,
                output_dir=tc_dir,
                components=("macho-inventory", "blkstream-host"),
                link_mode="auto",
            )
        )

        fixture_img = tmp_path / "apfs-template.bin"
        fixture_img.write_bytes(
            make_valid_apfs_container_bytes(
                label="Stage2Loopback",
                vol_uuid="6F3D4B12-8C2A-4D19-9E7B-1A2B3C4D5E6F",
            )
        )
        mkapfs_bin = _compile_native_test_binary(
            FIXTURE_MKAPFS_C.replace("__FIXTURE_PATH__", str(fixture_img)),
            tc_dir / "bin/mkapfs",
        )
        apfsck_bin = _compile_native_test_binary(apfsck_source, tc_dir / "bin/apfsck")

        ko_path = tc_dir / "modules/apfs.ko"
        ko_path.parent.mkdir(parents=True, exist_ok=True)
        markers = (
            ko_extra_markers
            if ko_extra_markers is not None
            else (b"trusted.apfs.archive_flags\0" + pins.linux_apfs_rw.short_commit.encode("ascii") + b"\0")
        )
        vermagic = ko_vermagic or f"{kernel_release} SMP preempt mod_unload aarch64"
        ko_bytes = _make_elf64_aarch64_ko_with_modinfo(
            vermagic,
            extra_modinfo=ko_extra_modinfo,
            extra_markers=markers,
        )
        ko_path.write_bytes(ko_bytes)

        manifest_path = tc_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for name, path in (("mkapfs", mkapfs_bin), ("apfsck", apfsck_bin)):
            digest = sha256_file(path)
            info = inspect_binary_header(path)
            manifest["files"][name] = digest
            manifest["tools"][name] = {
                "relpath": f"bin/{name}",
                "sha256": digest,
                "size": path.stat().st_size,
                **info.as_dict(),
            }
        ko_sha = sha256_file(ko_path)
        manifest["files"]["apfs.ko"] = ko_sha
        manifest["tools"]["apfs.ko"] = {
            "relpath": "modules/apfs.ko",
            "sha256": ko_sha,
            "size": len(ko_bytes),
            "format": "elf-ko",
            "arch": "aarch64",
            "bits": 64,
            "static_linked": False,
            "loadable_into_host": False,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        kernel_path = guest_dir / (f"vmlinuz-{kernel_release}" if pe_zboot else f"Image-{kernel_release}")
        kernel_path.write_bytes(
            _make_efi_zboot_pe_linux_kernel(kernel_release) if pe_zboot else _make_raw_arm64_kernel(kernel_release)
        )
        busybox_path = guest_dir / "busybox-static-aarch64"
        busybox_path.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(busybox_path, 0o755)

        qemu_stub = guest_dir / "qemu-system-aarch64"
        qemu_stub.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(qemu_stub, 0o755)

        return {
            "tc_dir": tc_dir,
            "work_dir": work_dir,
            "kernel": kernel_path,
            "busybox": busybox_path,
            "apfs_ko": ko_path,
            "qemu_bin": qemu_stub,
            "qemu_lib_dir": qemu_lib_dir,
        }

    # ---------------- POSITIVE TESTS ----------------

    def test_extract_raw_arm64_image_from_pe_linux_zimg_and_dual_initramfs_whitelist(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path, pe_zboot=True)
            self.assertEqual(extract_kernel_release(env_paths["kernel"]), "7.0.0-56-generic")

            extracted = extract_raw_arm64_image(
                release_dir=RELEASE_DIR,
                work_dir=env_paths["work_dir"],
                source_kernel=env_paths["kernel"],
                output_rel="kernel/Image",
            )
            self.assertEqual(extracted["kernel_release"], "7.0.0-56-generic")
            raw_img = Path(extracted["raw_image"])
            self.assertTrue(raw_img.is_file())
            self.assertEqual(extract_kernel_release(raw_img), "7.0.0-56-generic")

            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=raw_img,
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                qemu_lib_dirs=(env_paths["qemu_lib_dir"],),
                output_rel="guest-manifest.json",
            )
            pins = load_release_pins(RELEASE_DIR)
            tc_manifest = json.loads((env_paths["tc_dir"] / "manifest.json").read_text(encoding="utf-8"))
            bundle = verify_guest_bundle(Path(locked["guest_manifest"]), env_paths["tc_dir"], tc_manifest, pins)

            for role in ("write", "ro"):
                initrd = env_paths["work_dir"] / f"initramfs-{role}.cpio.gz"
                info = build_guest_initramfs(bundle, initrd, role=role, readonly_roots=(RELEASE_DIR,))
                self.assertEqual(set(info["members"]), ALLOWED_INITRAMFS_MEMBERS)
                self.assertEqual(set(inspect_initramfs_members(initrd.read_bytes())), ALLOWED_INITRAMFS_MEMBERS)

            w_init = render_write_guest_init_script()
            r_init = render_ro_guest_init_script()
            self.assertIn("mount -t apfs -o readwrite,vol=0 /dev/vda /mnt/apfs", w_init)
            self.assertIn("STAGE2-WRITE-STATUS OK", w_init)
            self.assertNotIn("mount -t apfs -o ro,vol=0", w_init)
            self.assertIn("mount -t apfs -o ro,vol=0 /dev/vda /mnt/apfs", r_init)
            self.assertIn("STAGE2-RO-STATUS OK", r_init)
            self.assertNotIn("readwrite,vol=0", r_init)

    def test_cli_preview_only_shows_dual_guest_tcg_readonly_on_and_ld_library_path_without_pythonpath(self):
        clean_env = _clean_env_without_pythonpath()
        self.assertNotIn("PYTHONPATH", clean_env)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)

            res_prev = subprocess.run(
                [
                    sys.executable,
                    str(CLI_STAGE2),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(env_paths["tc_dir"]),
                    "--work-dir",
                    str(env_paths["work_dir"]),
                    "run",
                    "--kernel",
                    str(env_paths["kernel"]),
                    "--kernel-sha256",
                    sha256_file(env_paths["kernel"]),
                    "--busybox",
                    str(env_paths["busybox"]),
                    "--busybox-sha256",
                    sha256_file(env_paths["busybox"]),
                    "--apfs-ko-sha256",
                    sha256_file(env_paths["apfs_ko"]),
                    "--qemu-bin",
                    str(env_paths["qemu_bin"]),
                    "--qemu-sha256",
                    sha256_file(env_paths["qemu_bin"]),
                    "--qemu-lib-dir",
                    str(env_paths["qemu_lib_dir"]),
                    "--output",
                    "out/stage2-loopback.apfs",
                    "--preview-only",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_prev.returncode, 0, res_prev.stderr)
            self.assertTrue(res_prev.stdout.lstrip().startswith("{"))
            preview = json.loads(res_prev.stdout)
            self.assertEqual(preview["mode"], "preview_only")
            self.assertIs(preview["qemu_executed"], False)
            self.assertIs(preview["published"], False)
            self.assertEqual(preview["synthetic_image_plan"]["size_mib"], 128)
            self.assertEqual(preview["qemu_env"]["LD_LIBRARY_PATH"], str(env_paths["qemu_lib_dir"].resolve()))

            w_cmd = preview["write_guest"]["qemu_command"]
            r_cmd = preview["ro_verify_guest"]["qemu_command"]
            for cmd in (w_cmd, r_cmd):
                self.assertEqual(cmd[cmd.index("-machine") + 1], "virt,accel=tcg")
                self.assertEqual(cmd[cmd.index("-cpu") + 1], "max")
                self.assertEqual(cmd[cmd.index("-m") + 1], "1024")
                self.assertEqual(cmd[cmd.index("-smp") + 1], "2")
                self.assertIn("-nodefaults", cmd)
                self.assertIn("-no-user-config", cmd)
                self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
                self.assertEqual(cmd[cmd.index("-monitor") + 1], "none")
                self.assertEqual(cmd[cmd.index("-serial") + 1], "stdio")
                self.assertEqual(cmd[cmd.index("-display") + 1], "none")
                self.assertEqual(cmd[cmd.index("-device") + 1], "virtio-blk-device,drive=apfs0")

            self.assertIn("readonly=off", w_cmd[w_cmd.index("-drive") + 1])
            self.assertIn("readonly=on", r_cmd[r_cmd.index("-drive") + 1])
            self.assertEqual(preview["write_guest"]["mount_options"], "readwrite,vol=0")
            self.assertEqual(preview["ro_verify_guest"]["mount_options"], "ro,vol=0")
            self.assertIs(preview["isolation_audit"]["ro_guest_block_readonly_on"], True)
            self.assertIs(preview["isolation_audit"]["ro_image_sha256_invariance_enforced"], True)
            self.assertFalse((env_paths["work_dir"] / "out/stage2-loopback.apfs").exists())

    def test_controlled_dual_guest_fake_qemu_e2e_publishes_only_when_ro_sha_invariant(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                qemu_lib_dirs=(env_paths["qemu_lib_dir"],),
                output_rel="guest-manifest.json",
            )

            seen_calls: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_qemu(argv, cwd, timeout, extra_env=None):
                seen_calls.append((list(argv), extra_env))
                drive = argv[argv.index("-drive") + 1]
                if "readonly=off" in drive:
                    out = (
                        "STAGE2-EVENT ROLE write-guest\n"
                        "STAGE2-EVENT KERNEL 7.0.0-56-generic aarch64\n"
                        "STAGE2-EVENT APFS_MODULE_VERSION 03187127\n"
                        f"STAGE2-EVENT WRITE_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
                        f"STAGE2-WRITE-STATUS OK write={EXPERIMENT_PAYLOAD_SHA256}\n"
                    ).encode("utf-8")
                    return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")
                out = (
                    "STAGE2-EVENT ROLE ro-verify-guest\n"
                    "STAGE2-EVENT KERNEL 7.0.0-56-generic aarch64\n"
                    "STAGE2-EVENT APFS_MODULE_VERSION 03187127\n"
                    f"STAGE2-EVENT READ_RO_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
                    f"STAGE2-RO-STATUS OK read_ro={EXPERIMENT_PAYLOAD_SHA256}\n"
                ).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")

            cfg = ExperimentConfig(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]),
                output_rel="published/loopback.apfs",
                size_mib=16,
                preview_only=False,
            )
            with patch("arm64_port.qemu_apfs_experiment._execute_qemu", side_effect=fake_qemu):
                report = run_qemu_apfs_experiment(cfg)

            self.assertEqual(len(seen_calls), 2)
            self.assertIn("readonly=off", seen_calls[0][0][seen_calls[0][0].index("-drive") + 1])
            self.assertIn("readonly=on", seen_calls[1][0][seen_calls[1][0].index("-drive") + 1])
            self.assertEqual(seen_calls[0][1], {"LD_LIBRARY_PATH": str(env_paths["qemu_lib_dir"].resolve())})
            self.assertEqual(seen_calls[1][1], {"LD_LIBRARY_PATH": str(env_paths["qemu_lib_dir"].resolve())})

            self.assertTrue(report["published"])
            self.assertTrue(report["ro_sha256_invariant"])
            self.assertEqual(report["sha256_before_ro"], report["sha256_after_ro"])
            self.assertTrue(report["host_apfsck"]["passed"])
            self.assertTrue((env_paths["work_dir"] / "published/loopback.apfs").is_file())
            self.assertTrue((env_paths["work_dir"] / "published/loopback.apfs.stage2-report.json").is_file())
            self.assertTrue((env_paths["work_dir"] / "published/loopback.apfs.guest-write-console.log").is_file())
            self.assertTrue((env_paths["work_dir"] / "published/loopback.apfs.guest-ro-console.log").is_file())

    # ---------------- EXPLICIT NEGATIVE TESTS ----------------

    def test_neg_ro_guest_image_sha256_drift_blocks_publication(self):
        """If even 1 byte of the synthetic image changes during RO guest, publication MUST be rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )

            def drifting_qemu(argv, cwd, timeout, extra_env=None):
                drive = argv[argv.index("-drive") + 1]
                if "readonly=off" in drive:
                    out = (
                        f"STAGE2-EVENT WRITE_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
                        f"STAGE2-WRITE-STATUS OK write={EXPERIMENT_PAYLOAD_SHA256}\n"
                    ).encode("utf-8")
                    return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")
                # Simulate unexpected mutation during RO guest
                img_path = Path(cwd) / "synthetic-apfs.img"
                with img_path.open("r+b") as fh:
                    fh.seek(100 * 4096)
                    fh.write(b"\xaa")
                out = (
                    f"STAGE2-EVENT READ_RO_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
                    f"STAGE2-RO-STATUS OK read_ro={EXPERIMENT_PAYLOAD_SHA256}\n"
                ).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")

            cfg = ExperimentConfig(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]),
                output_rel="blocked/ro-drift.apfs",
                size_mib=16,
                preview_only=False,
            )
            with patch("arm64_port.qemu_apfs_experiment._execute_qemu", side_effect=drifting_qemu):
                with self.assertRaisesRegex(IntegrityError, "drifted across read-only verify guest"):
                    run_qemu_apfs_experiment(cfg)

            self.assertFalse((env_paths["work_dir"] / "blocked/ro-drift.apfs").exists())
            self.assertFalse((env_paths["work_dir"] / "blocked/ro-drift.apfs.stage2-report.json").exists())

    def test_neg_ro_guest_missing_readonly_on_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            kernel = tmp_path / "Image"
            initrd = tmp_path / "initrd.gz"
            disk = tmp_path / "syn.img"
            argv_without_ro = [
                "qemu-system-aarch64",
                "-machine",
                "virt,accel=tcg",
                "-cpu",
                "max",
                "-m",
                "1024",
                "-smp",
                "2",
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
                str(kernel.resolve()),
                "-initrd",
                str(initrd.resolve()),
                "-drive",
                f"if=none,id=apfs0,file={disk.resolve()},format=raw,cache=writeback,readonly=off",
                "-device",
                "virtio-blk-device,drive=apfs0",
            ]
            with self.assertRaisesRegex(SecurityBoundaryError, "readonly contract mismatch"):
                validate_qemu_argv(
                    argv_without_ro,
                    allowed_disk_path=disk,
                    allowed_kernel_path=kernel,
                    allowed_initrd_path=initrd,
                    expect_readonly=True,
                )

    def test_neg_ld_library_path_missing_relative_traversal_symlink_or_readonly_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            real_dir = tmp_path / "real-libs"
            real_dir.mkdir()
            link_dir = tmp_path / "link-libs"
            link_dir.symlink_to(real_dir)

            # Missing directory
            with self.assertRaises(ToolUnavailableError):
                validate_qemu_lib_dirs((tmp_path / "does-not-exist",), readonly_roots=(RELEASE_DIR,))
            # Relative path
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_lib_dirs(("relative/libs",), readonly_roots=(RELEASE_DIR,))
            # Traversal
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_lib_dirs((str(real_dir) + "/../real-libs",), readonly_roots=(RELEASE_DIR,))
            # Symlink
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_lib_dirs((link_dir,), readonly_roots=(RELEASE_DIR,))
            # Colon injection
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_lib_dirs((f"{real_dir}:/tmp",), readonly_roots=(RELEASE_DIR,))
            # Inside readonly release_dir
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_lib_dirs((RELEASE_DIR / "tools",), readonly_roots=(RELEASE_DIR,))

    def test_neg_vermagic_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(
                tmp_path,
                kernel_release="7.0.0-56-generic",
                ko_vermagic="7.0.0-29-generic SMP preempt mod_unload aarch64",
            )
            with self.assertRaises(IntegrityError):
                create_guest_manifest(
                    release_dir=RELEASE_DIR,
                    toolchain_dir=env_paths["tc_dir"],
                    work_dir=env_paths["work_dir"],
                    kernel_path=env_paths["kernel"],
                    busybox_path=env_paths["busybox"],
                    output_rel="guest-manifest.json",
                )

    def test_neg_distro_apfs_0_3_18_and_lib_modules_path_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path, ko_extra_modinfo=["version=0.3.18"])
            with self.assertRaises(SecurityBoundaryError):
                create_guest_manifest(
                    release_dir=RELEASE_DIR,
                    toolchain_dir=env_paths["tc_dir"],
                    work_dir=env_paths["work_dir"],
                    kernel_path=env_paths["kernel"],
                    busybox_path=env_paths["busybox"],
                    output_rel="guest-manifest.json",
                )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                output_rel="guest-manifest.json",
            )
            gm_path = Path(locked["guest_manifest"])
            gm = json.loads(gm_path.read_text(encoding="utf-8"))
            gm["apfs_ko"]["relpath"] = "/lib/modules/7.0.0-56-generic/extra/apfs.ko"
            gm_path.write_text(json.dumps(gm), encoding="utf-8")
            pins = load_release_pins(RELEASE_DIR)
            tc_manifest = json.loads((env_paths["tc_dir"] / "manifest.json").read_text(encoding="utf-8"))
            with self.assertRaises(SecurityBoundaryError):
                verify_guest_bundle(gm_path, env_paths["tc_dir"], tc_manifest, pins)

    def test_neg_kernel_busybox_apfs_ko_and_qemu_sha256_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )
            gm_path = Path(locked["guest_manifest"])
            pins = load_release_pins(RELEASE_DIR)
            tc_manifest = json.loads((env_paths["tc_dir"] / "manifest.json").read_text(encoding="utf-8"))

            for target_key in ("kernel", "busybox", "apfs_ko", "qemu_bin"):
                with self.subTest(tampered=target_key):
                    p = env_paths[target_key]
                    orig = p.read_bytes()
                    try:
                        p.write_bytes(orig + b"\x00")
                        with self.assertRaises(IntegrityError):
                            verify_guest_bundle(gm_path, env_paths["tc_dir"], tc_manifest, pins)
                    finally:
                        p.write_bytes(orig)

    def test_neg_non_static_busybox_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            env_paths["busybox"].write_bytes(_make_static_elf64_aarch64_exec(dynamic=True))
            with self.assertRaises(ArchitectureError):
                create_guest_manifest(
                    release_dir=RELEASE_DIR,
                    toolchain_dir=env_paths["tc_dir"],
                    work_dir=env_paths["work_dir"],
                    kernel_path=env_paths["kernel"],
                    busybox_path=env_paths["busybox"],
                    output_rel="guest-manifest.json",
                )

    def test_neg_forbidden_dev_existing_outside_sensitive_sharedfs_and_net_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_paths = self._setup_stage2_fixture(tmp_path)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                output_rel="guest-manifest.json",
            )
            gm_path = Path(locked["guest_manifest"])

            with self.assertRaises(SecurityBoundaryError):
                run_qemu_apfs_experiment(
                    ExperimentConfig(
                        release_dir=RELEASE_DIR,
                        toolchain_dir=env_paths["tc_dir"],
                        work_dir=env_paths["work_dir"],
                        guest_manifest=gm_path,
                        output_rel="/dev/sda1",
                        preview_only=True,
                    )
                )

            existing = env_paths["work_dir"] / "already-exists.apfs"
            existing.write_bytes(b"preexisting")
            with self.assertRaises(SecurityBoundaryError):
                run_qemu_apfs_experiment(
                    ExperimentConfig(
                        release_dir=RELEASE_DIR,
                        toolchain_dir=env_paths["tc_dir"],
                        work_dir=env_paths["work_dir"],
                        guest_manifest=gm_path,
                        output_rel="already-exists.apfs",
                        preview_only=True,
                    )
                )

            with self.assertRaises(SecurityBoundaryError):
                run_qemu_apfs_experiment(
                    ExperimentConfig(
                        release_dir=RELEASE_DIR,
                        toolchain_dir=env_paths["tc_dir"],
                        work_dir=env_paths["work_dir"],
                        guest_manifest=gm_path,
                        output_rel="../escape.apfs",
                        preview_only=True,
                    )
                )

            for bad_name in ("IDENTITY.BIN.apfs", "xiaomi-pad8pro-backup.apfs", "mipps_keys_local.apfs"):
                with self.subTest(sensitive=bad_name):
                    with self.assertRaises(SecurityBoundaryError):
                        run_qemu_apfs_experiment(
                            ExperimentConfig(
                                release_dir=RELEASE_DIR,
                                toolchain_dir=env_paths["tc_dir"],
                                work_dir=env_paths["work_dir"],
                                guest_manifest=gm_path,
                                output_rel=bad_name,
                                preview_only=True,
                            )
                        )

            disk = tmp_path / "syn.img"
            initrd = tmp_path / "initrd.gz"
            base_argv = [
                "qemu-system-aarch64",
                "-machine",
                "virt,accel=tcg",
                "-cpu",
                "max",
                "-m",
                "1024",
                "-smp",
                "2",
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
                str(env_paths["kernel"].resolve()),
                "-initrd",
                str(initrd.resolve()),
                "-drive",
                f"if=none,id=apfs0,file={disk.resolve()},format=raw,cache=writeback,readonly=off",
                "-device",
                "virtio-blk-device,drive=apfs0",
            ]
            for extra in (
                ["-virtfs", "local,path=/tmp,mount_tag=host0,security_model=none"],
                ["-fsdev", "local,id=f0,path=/tmp,security_model=none"],
                ["-device", "virtio-9p-pci,fsdev=f0,mount_tag=host0"],
                ["-device", "virtio-fs-pci,chardev=char0,tag=myfs"],
                ["-device", "vhost-user-fs-pci,chardev=char0,tag=myfs"],
                ["-device", "virtio-net-device,netdev=n0"],
                ["-device", "usb-host,vendorid=0x1234"],
                ["-device", "vfio-pci,host=00:01.0"],
                ["-device", "scsi-block,drive=d0"],
                ["-netdev", "user,id=n0"],
                ["-net", "nic"],
                ["-drive", "file=/dev/sda,format=raw,if=none,id=bad0,readonly=off"],
                ["-drive", "file=fat:rw:/tmp,format=raw,if=none,id=bad0,readonly=off"],
                ["-drive", "file=vvfat:/tmp,format=raw,if=none,id=bad0,readonly=off"],
            ):
                with self.subTest(extra=extra):
                    with self.assertRaises(SecurityBoundaryError):
                        validate_qemu_argv(
                            base_argv + extra,
                            allowed_disk_path=disk,
                            allowed_kernel_path=env_paths["kernel"],
                            allowed_initrd_path=initrd,
                            expect_readonly=False,
                        )

            # Replacing -nic none -> -nic user and injecting smb= / comma injection must be rejected
            nic_user_argv = list(base_argv)
            nic_user_argv[nic_user_argv.index("-nic") + 1] = "user"
            with self.assertRaises(SecurityBoundaryError):
                validate_qemu_argv(
                    nic_user_argv,
                    allowed_disk_path=disk,
                    allowed_kernel_path=env_paths["kernel"],
                    allowed_initrd_path=initrd,
                    expect_readonly=False,
                )

            # Deterministic POSITIVE: benign directory names containing 9p/virtfs/net/vvfat pass structural validation
            from arm64_port.qemu_apfs_experiment import build_qemu_argv

            tricky_dir = tmp_path / "work-9p-virtfs-net-vvfat"
            tricky_dir.mkdir()
            tricky_disk = tricky_dir / "img.raw"
            tricky_kernel = tricky_dir / "Image-9p"
            tricky_initrd = tricky_dir / "initrd-virtfs-vvfat.cpio.gz"
            tricky_argv = build_qemu_argv(
                qemu_bin="qemu-system-aarch64",
                kernel_path=tricky_kernel,
                initrd_path=tricky_initrd,
                disk_path=tricky_disk,
                readonly=True,
                accel="tcg",
            )
            audit_ok = validate_qemu_argv(
                tricky_argv,
                allowed_disk_path=tricky_disk,
                allowed_kernel_path=tricky_kernel,
                allowed_initrd_path=tricky_initrd,
                expect_readonly=True,
            )
            self.assertTrue(audit_ok["block_readonly"])
            self.assertTrue(audit_ok["shared_fs_disabled"])

    def test_neg_guest_failures_timeout_and_host_apfsck_failure_block_publication(self):
        write_ok = (
            f"STAGE2-EVENT WRITE_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
            f"STAGE2-WRITE-STATUS OK write={EXPERIMENT_PAYLOAD_SHA256}\n"
        ).encode("utf-8")
        ro_ok = (
            f"STAGE2-EVENT READ_RO_SHA256 {EXPERIMENT_PAYLOAD_SHA256}\n"
            f"STAGE2-RO-STATUS OK read_ro={EXPERIMENT_PAYLOAD_SHA256}\n"
        ).encode("utf-8")

        scenarios = [
            ("write-guest-write-fail", (0, b"STAGE2-WRITE-STATUS FAIL write-payload\n"), (0, ro_ok), FIXTURE_APFSCK_C),
            ("write-guest-umount-fail", (0, b"STAGE2-WRITE-STATUS FAIL umount-rw\n"), (0, ro_ok), FIXTURE_APFSCK_C),
            ("write-guest-timeout", ("timeout", b""), (0, ro_ok), FIXTURE_APFSCK_C),
            ("ro-guest-cmp-mismatch", (0, write_ok), (0, b"STAGE2-RO-STATUS FAIL ro-cmp-mismatch\n"), FIXTURE_APFSCK_C),
            ("ro-guest-nonzero-exit", (0, write_ok), (1, b"kernel panic\n"), FIXTURE_APFSCK_C),
            ("ro-guest-timeout", (0, write_ok), ("timeout", b""), FIXTURE_APFSCK_C),
            ("host-apfsck-fail", (0, write_ok), (0, ro_ok), FIXTURE_FAIL_C),
        ]

        for name, w_resp, r_resp, apfsck_src in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                env_paths = self._setup_stage2_fixture(tmp_path, apfsck_source=apfsck_src)
                locked = create_guest_manifest(
                    release_dir=RELEASE_DIR,
                    toolchain_dir=env_paths["tc_dir"],
                    work_dir=env_paths["work_dir"],
                    kernel_path=env_paths["kernel"],
                    busybox_path=env_paths["busybox"],
                    qemu_bin=env_paths["qemu_bin"],
                    output_rel="guest-manifest.json",
                )

                def fake_qemu(argv, cwd, timeout, extra_env=None, _w=w_resp, _r=r_resp):
                    drive = argv[argv.index("-drive") + 1]
                    rc_or_to, out = _w if "readonly=off" in drive else _r
                    if rc_or_to == "timeout":
                        raise subprocess.TimeoutExpired(argv, timeout)
                    return subprocess.CompletedProcess(argv, rc_or_to, stdout=out, stderr=b"")

                cfg = ExperimentConfig(
                    release_dir=RELEASE_DIR,
                    toolchain_dir=env_paths["tc_dir"],
                    work_dir=env_paths["work_dir"],
                    guest_manifest=Path(locked["guest_manifest"]),
                    output_rel=f"blocked/{name}.apfs",
                    size_mib=16,
                    preview_only=False,
                )
                with patch("arm64_port.qemu_apfs_experiment._execute_qemu", side_effect=fake_qemu):
                    with self.assertRaises(IntegrityError):
                        run_qemu_apfs_experiment(cfg)

                self.assertFalse((env_paths["work_dir"] / f"blocked/{name}.apfs").exists())
                self.assertFalse((env_paths["work_dir"] / f"blocked/{name}.apfs.stage2-report.json").exists())

    def test_static_audit_stage2_never_invokes_host_privileged_commands(self):
        forbidden_host_cmds = {"mount", "umount", "insmod", "modprobe", "rmmod", "losetup", "sudo", "apt", "apt-get"}
        for path in (
            PORT_ROOT / "src/arm64_port/qemu_apfs_experiment.py",
            PORT_ROOT / "scripts/apfs-qemu-experiment.py",
        ):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    if func_name in ("run_sandboxed_command", "run", "Popen", "check_output", "check_call"):
                        if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                            first = node.args[0].elts[0]
                            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                                self.assertNotIn(Path(first.value).name, forbidden_host_cmds)


if __name__ == "__main__":
    unittest.main()
