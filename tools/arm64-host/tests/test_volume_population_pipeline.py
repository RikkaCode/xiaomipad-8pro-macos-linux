# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 4 Goal A positive and negative tests for ARM64 Isolated Guest Volume Population & RO Verification.

Covers:
- No-PYTHONPATH subprocess CLI `--preview-only` for `--mode synthetic` and `--mode release-26c62`
  against the read-only checkout repository and a `chmod 0444` base system disk.
- End-to-end synthetic volume population (Preboot Cryptexes/OS+App, Data template+xattrs, Project)
  under `chmod 0444` + inode-accurate EROFS `open`/`mmap` interceptor proving `--base-disk` is
  strictly read-only, `xattrs` / modes / uid:gid / symlinks / hardlinks / System vol 0 are verified,
  and all 6 outputs (including official `packed_ramdisk.pack` `scratch-populated-project.img`) publish cleanly.
- Negative tests: xattr mismatch/missing, mode/symlink/hardlink/sentinel breach, RO SHA drift,
  missing 26C62 cryptex inputs (fail-closed rc=2), colliding output dir, and mid-publish rollback
  preserving pre-existing third-party files/dirs.
"""
from __future__ import annotations

import builtins
import errno
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
CLI_POP = PORT_ROOT / "scripts/arm64-populate-volumes.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.qemu_multivolume_experiment import (  # noqa: E402
    _publish_single_exclusive,
    default_multivolume_specs,
)
from arm64_port.security import IntegrityError, SecurityBoundaryError, sha256_file  # noqa: E402
from arm64_port.system_disk_pipeline import SystemDiskConfig, run_system_disk_pipeline  # noqa: E402
from arm64_port.volume_population_pipeline import (  # noqa: E402
    PopulatedVolumeSpec,
    VolumePopulationConfig,
    _render_release_26c62_ro_verify_init_script,
    _render_release_26c62_write_init_script,
    _render_stage4_ro_verify_init_script,
    _render_stage4_write_init_script,
    assert_serial_apfs_mounts,
    default_stage4_synthetic_population_specs,
    parse_getfattr_hex_value,
    parse_getfattr_output,
    run_volume_population_pipeline,
    verify_stage4_ro_console,
)
from test_qemu_apfs_experiment import _clean_env_without_pythonpath  # noqa: E402
from test_qemu_multivolume_experiment import _synthesize_matching_ro_console  # noqa: E402


def _setup_stage3_sandbox(root: Path):
    """Instantiate Stage 3 sandbox helper without exposing Stage3SystemDiskPipelineTests at module level."""
    from test_system_disk_pipeline import Stage3SystemDiskPipelineTests
    return Stage3SystemDiskPipelineTests()._setup_sandbox(root)


def _synthesize_stage4_ro_console(
    specs: tuple[PopulatedVolumeSpec, ...],
    *,
    mutate: dict[str, object] | None = None,
) -> str:
    """Build a matching Guest #2 RO console output including STAGE4-POP-ENTRY and STAGE4-POP-XATTR lines."""
    mutate = mutate or {}
    lines = [
        "STAGE4-POP-EVENT ROLE ro-verify-guest",
        "STAGE4-POP-EVENT APFS_MODULE_VERSION 03187127",
        mutate.get("block_ro", "STAGE4-POP-EVENT BLOCK_RO main=1 project=1"),
    ]
    next_ino = 500
    for spec in specs:
        hl_counts = {f.path: 1 for f in spec.files}
        for h in spec.hardlinks:
            hl_counts[h.target_path] += 1
        file_inodes: dict[str, int] = {}

        for d in spec.dirs:
            next_ino += 1
            mode = oct(d.mode)[2:]
            if mutate.get("bad_dir_mode") == (spec.key, d.path):
                mode = "777"
            lines.append(f"STAGE4-POP-ENTRY {spec.key}|{d.path}|dir|{mode}|{d.uid}|{d.gid}|2|{next_ino}|-")
            for xk, xv in d.xattrs:
                lines.append(f"STAGE4-POP-XATTR {spec.key}|{d.path}|{xk}=0x{xv.hex()}")

        for f in spec.files:
            next_ino += 1
            file_inodes[f.path] = next_ino
            sha = f.sha256
            if mutate.get("bad_sha") == (spec.key, f.path):
                sha = "0" * 64
            lines.append(
                f"STAGE4-POP-ENTRY {spec.key}|{f.path}|file|{oct(f.mode)[2:]}|{f.uid}|{f.gid}|{hl_counts[f.path]}|{next_ino}|{sha}"
            )
            for xk, xv in f.xattrs:
                if mutate.get("drop_xattr") == (spec.key, f.path, xk):
                    continue
                hex_val = "deadbeef" if mutate.get("bad_xattr") == (spec.key, f.path, xk) else xv.hex()
                lines.append(f"STAGE4-POP-XATTR {spec.key}|{f.path}|{xk}=0x{hex_val}")

        for s in spec.symlinks:
            next_ino += 1
            tgt = "wrong/link" if mutate.get("bad_symlink") == (spec.key, s.path) else s.target
            lines.append(f"STAGE4-POP-ENTRY {spec.key}|{s.path}|symlink|777|{s.uid}|{s.gid}|1|{next_ino}|{tgt}")

        for h in spec.hardlinks:
            ino = file_inodes[h.target_path]
            nlink = hl_counts[h.target_path]
            if mutate.get("split_hardlink") == (spec.key, h.path):
                next_ino += 1
                ino = next_ino
                nlink = 1
            orig = next(f for f in spec.files if f.path == h.target_path)
            lines.append(
                f"STAGE4-POP-ENTRY {spec.key}|{h.path}|file|{oct(orig.mode)[2:]}|{orig.uid}|{orig.gid}|{nlink}|{ino}|{orig.sha256}"
            )

        if mutate.get("bleed") == spec.key:
            other = next(s.sentinel_path for s in specs if s.key != spec.key)
            next_ino += 1
            lines.append(f"STAGE4-POP-ENTRY {spec.key}|{other}|file|644|0|0|1|{next_ino}|{'a' * 64}")

    lines.append("STAGE4-POP-RO-STATUS OK volumes=system,preboot,data,project")
    return "\n".join(lines) + "\n"


class Stage4VolumePopulationTests(unittest.TestCase):
    def _build_base_disk(self, root: Path):
        """Create a verified Stage 3 synthetic base system disk (GPT + iSC + Main 4-vol)."""
        tc, s3_work, guest_dir, gm_path, kernel_path, busybox_path, fake_qemu = _setup_stage3_sandbox(root)
        mv_specs = default_multivolume_specs()

        def fake_s3_qemu(argv, *, cwd, timeout, extra_env=None):
            if "readonly=off" in " ".join(argv):
                return subprocess.CompletedProcess(argv, 0, b"STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n", b"")
            return subprocess.CompletedProcess(argv, 0, _synthesize_matching_ro_console(mv_specs).encode("utf-8"), b"")

        with patch("arm64_port.system_disk_pipeline._execute_system_disk_qemu", side_effect=fake_s3_qemu):
            s3_res = run_system_disk_pipeline(
                SystemDiskConfig(
                    mode="synthetic",
                    release_dir=RELEASE_DIR,
                    toolchain_dir=tc,
                    work_dir=s3_work,
                    guest_manifest=gm_path,
                    main_size_mib=256,
                    project_size_mib=128,
                )
            )
        base_disk = Path(s3_res["outputs"]["system_disk_image"])
        s4_work = root / "stage4-work"
        s4_work.mkdir()
        return tc, s4_work, gm_path, base_disk

    def _make_fake_xattr_tools(self, root: Path):
        """Create dynamic ELF64 aarch64 setfattr + getfattr + libc.so.6 + ld-linux-aarch64.so.1."""
        from test_qemu_apfs_experiment import _make_static_elf64_aarch64_exec

        xdir = root / "xattr-tools"
        xdir.mkdir(exist_ok=True)
        sf = xdir / "setfattr"
        gf = xdir / "getfattr"
        sf.write_bytes(_make_static_elf64_aarch64_exec(dynamic=True))
        gf.write_bytes(_make_static_elf64_aarch64_exec(dynamic=True))
        os.chmod(sf, 0o755)
        os.chmod(gf, 0o755)
        ldir = xdir / "libs"
        ldir.mkdir(exist_ok=True)
        (ldir / "ld-linux-aarch64.so.1").write_bytes(b"\x7fELF-ld-linux-aarch64")
        (ldir / "libc.so.6").write_bytes(b"\x7fELF-libc-so-6")
        return sf, gf, ldir

    def test_cli_preview_synthetic_and_release_26c62_no_pythonpath_on_0444_base_disk(self):
        """Real CLI --preview-only (synthetic & release-26c62) works without PYTHONPATH on a chmod 0444 base disk."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, gm_path, base_disk = self._build_base_disk(root)
            os.chmod(base_disk, 0o444)
            try:
                # 1) --mode synthetic --preview-only
                p1 = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_POP),
                        "--mode",
                        "synthetic",
                        "--release-dir",
                        str(RELEASE_DIR),
                        "--toolchain-dir",
                        str(tc),
                        "--work-dir",
                        str(work),
                        "--base-disk",
                        str(base_disk),
                        "--guest-manifest",
                        str(gm_path),
                        "--preview-only",
                    ],
                    env=_clean_env_without_pythonpath(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p1.returncode, 0, f"stderr={p1.stderr}\nstdout={p1.stdout}")
                d1 = json.loads(p1.stdout)
                self.assertTrue(d1["ok"])
                self.assertTrue(d1["synthetic_trial"])
                self.assertFalse(d1["published"])
                self.assertFalse(d1["ready"])
                self.assertFalse(d1["xattr_tools_ready"])
                self.assertIn("setfattr", {g["id"] for g in d1["gaps"]})
                self.assertIn("getfattr", {g["id"] for g in d1["gaps"]})
                self.assertTrue(d1["isolation_audit"]["base_disk_strictly_readonly"])
                self.assertTrue(d1["isolation_audit"]["xattrs_verified_in_ro_guest"])
                self.assertIn("readonly=on", d1["ro_verify_guest"]["qemu_command_shell"])
                self.assertEqual(list(work.iterdir()), [])

                # 1b) --mode synthetic --preview-only WITH setfattr/getfattr + libs -> ready=True & exact initramfs paths
                sf, gf, xlib_dir = self._make_fake_xattr_tools(root)
                p1b = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_POP),
                        "--mode",
                        "synthetic",
                        "--release-dir",
                        str(RELEASE_DIR),
                        "--toolchain-dir",
                        str(tc),
                        "--work-dir",
                        str(work),
                        "--base-disk",
                        str(base_disk),
                        "--guest-manifest",
                        str(gm_path),
                        "--setfattr-bin",
                        str(sf),
                        "--getfattr-bin",
                        str(gf),
                        "--xattr-lib-dir",
                        str(xlib_dir),
                        "--preview-only",
                    ],
                    env=_clean_env_without_pythonpath(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p1b.returncode, 0, f"stderr={p1b.stderr}\nstdout={p1b.stdout}")
                d1b = json.loads(p1b.stdout)
                self.assertTrue(d1b["ready"])
                self.assertTrue(d1b["xattr_tools_ready"])
                self.assertEqual(d1b["gaps"], [])
                for guest_key in ("write_guest", "ro_verify_guest"):
                    members = set(d1b[guest_key]["initramfs_members"])
                    for req_m in (
                        "usr/bin/setfattr",
                        "usr/bin/getfattr",
                        "lib/ld-linux-aarch64.so.1",
                        "lib/aarch64-linux-gnu/libc.so.6",
                        "lib/libc.so.6",
                    ):
                        self.assertIn(req_m, members)

                # 2) --mode release-26c62 without cryptex inputs -> fail-closed rc=2 with exact pinned 26C62 gaps
                p2 = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_POP),
                        "--mode",
                        "release-26c62",
                        "--release-dir",
                        str(RELEASE_DIR),
                        "--toolchain-dir",
                        str(tc),
                        "--work-dir",
                        str(work),
                        "--base-disk",
                        str(base_disk),
                        "--guest-manifest",
                        str(gm_path),
                    ],
                    env=_clean_env_without_pythonpath(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p2.returncode, 2, f"stderr={p2.stderr}\nstdout={p2.stdout}")
                d2 = json.loads(p2.stdout)
                self.assertFalse(d2["ok"])
                self.assertFalse(d2["published"])
                gap_ids = {g["id"] for g in d2["gaps"]}
                self.assertIn("Cryptex1,SystemOS", gap_ids)
                self.assertIn("Cryptex1,AppOS", gap_ids)
                self.assertIn("gnu_tar_1_35", gap_ids)
                self.assertFalse(d2["synthetic_specs_included"])
                self.assertEqual(list(work.iterdir()), [])
            finally:
                os.chmod(base_disk, 0o600)

    def test_release_26c62_zero_synthetic_specs_ro_cryptex_gnu_tar_initramfs_and_120740_mib_sparse_copy(self):
        """Real --mode release-26c62 preview & fake-QEMU run: zero synthetic specs, readonly=on Cryptex+TAR drives,
        official scripts + GNU tar 1.35 + libs in initramfs, and 120740 MiB hole-preserving sparse working copy."""
        import gzip
        import tarfile
        from arm64_port.volume_population_pipeline import _sparse_copy_file_region
        from test_qemu_apfs_experiment import _make_static_elf64_aarch64_exec
        from test_system_disk_pipeline import _make_synthetic_system_os_apfs_fixture

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, gm_path, base_disk = self._build_base_disk(root)

            # 1) Verify hole-preserving sparse copy on a 120740 MiB sparse disk NEVER expands holes!
            big_src = root / "sparse-120740.img"
            big_dst = root / "sparse-120740-copy.img"
            big_size = 120740 * (1 << 20)
            with big_src.open("wb") as fh:
                os.ftruncate(fh.fileno(), big_size)
                fh.seek(0)
                fh.write(b"GPT-HEADER-MARKER" + b"\x00" * 4079)
                fh.seek(1025 * (1 << 20))
                fh.write(b"MAIN-NXSB-MARKER" + b"\x00" * 4080)
            os.chmod(big_src, 0o444)
            try:
                stats = _sparse_copy_file_region(big_src, 0, big_dst, 0, big_size, create_dst_size=big_size)
                self.assertEqual(stats["logical_bytes"], big_size)
                self.assertEqual(stats["written_nonzero_bytes"], 8192)
                dst_st = os.stat(big_dst)
                self.assertLess(dst_st.st_blocks * 512, 16 * (1 << 20), "120740 MiB sparse copy expanded holes!")
            finally:
                os.chmod(big_src, 0o600)
                big_src.unlink(missing_ok=True)
                big_dst.unlink(missing_ok=True)

            # 2) Prepare controlled release-26c62 inputs (SystemOS, AppOS, Data TAR, Project TAR, dynamic GNU tar + libs)
            rel_in = root / "rel-inputs"
            rel_in.mkdir()
            sysos_img = _make_synthetic_system_os_apfs_fixture(rel_in / "sysos.dmg", name="SystemOS")
            appos_img = _make_synthetic_system_os_apfs_fixture(rel_in / "appos.dmg", name="AppOS")

            data_tar = rel_in / "data-overlay.tar"
            with tarfile.open(data_tar, "w") as tf:
                import io
                ti = tarfile.TarInfo("private/etc/synthetic-marker")
                payload = b"data-overlay-content\n"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

            proj_tar = rel_in / "project-overlay.tar"
            with tarfile.open(proj_tar, "w") as tf:
                import io
                ti = tarfile.TarInfo(".project-mounts")
                payload = b"Library/Piano\n"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

            gnu_tar_bin = rel_in / "tar-1.35"
            gnu_tar_bin.write_bytes(_make_static_elf64_aarch64_exec(dynamic=True))
            os.chmod(gnu_tar_bin, 0o755)
            tar_libs = rel_in / "tar-libs"
            tar_libs.mkdir()
            (tar_libs / "ld-linux-aarch64.so.1").write_bytes(b"\x7fELF-ld-linux")
            (tar_libs / "libc.so.6").write_bytes(b"\x7fELF-libc")

            fake_pins = {
                "Cryptex1,SystemOS": {
                    "file": "sysos.dmg",
                    "plain": "sysos.dmg",
                    "plain_sha256": sha256_file(sysos_img),
                    "plain_bytes": sysos_img.stat().st_size,
                    "sha256": sha256_file(sysos_img),
                    "bytes": sysos_img.stat().st_size,
                },
                "Cryptex1,AppOS": {
                    "file": "appos.dmg",
                    "plain": "appos.dmg",
                    "plain_sha256": sha256_file(appos_img),
                    "plain_bytes": appos_img.stat().st_size,
                    "sha256": sha256_file(appos_img),
                    "bytes": appos_img.stat().st_size,
                },
            }

            cfg_base = dict(
                mode="release-26c62",
                release_dir=RELEASE_DIR,
                toolchain_dir=tc,
                work_dir=work,
                base_disk=base_disk,
                base_disk_sha256=sha256_file(base_disk),
                system_cryptex_image=sysos_img,
                app_cryptex_image=appos_img,
                data_overlay_tar=data_tar,
                data_overlay_sha256=sha256_file(data_tar),
                project_overlay_tar=proj_tar,
                project_overlay_sha256=sha256_file(proj_tar),
                gnu_tar_bin=gnu_tar_bin,
                gnu_tar_sha256=sha256_file(gnu_tar_bin),
                gnu_tar_lib_dirs=(tar_libs,),
                guest_manifest=gm_path,
                verify_base_disk_sha256_after=True,
            )

            # Preview mode: verify ZERO synthetic specs, official scripts + GNU tar + libs in initramfs, readonly=on drives!
            with patch("arm64_port.volume_population_pipeline.load_pinned_26c62_spec", return_value=fake_pins):
                prev = run_volume_population_pipeline(VolumePopulationConfig(**cfg_base, preview_only=True))
            self.assertTrue(prev["ok"])
            self.assertFalse(prev["synthetic_trial"])
            self.assertFalse(prev["synthetic_specs_included"])
            self.assertNotIn("population_specs", prev)
            members = set(prev["write_guest"]["initramfs_members"])
            for req_m in (
                "scripts/system-cryptex.sh",
                "scripts/data-template.sh",
                "usr/bin/tar",
                "lib/ld-linux-aarch64.so.1",
                "lib/aarch64-linux-gnu/libc.so.6",
                "lib/modules/apfs.ko",
            ):
                self.assertIn(req_m, members)
            self.assertFalse(any("Stage4Synthetic" in m or "payload/" in m for m in members))
            w_cmd = prev["write_guest"]["qemu_command_shell"]
            self.assertIn("id=sysos0", w_cmd)
            self.assertIn("id=appos0", w_cmd)
            self.assertIn("id=dataovl0", w_cmd)
            self.assertIn("id=projovl0", w_cmd)
            self.assertEqual(w_cmd.count("readonly=on"), 4)

            # Controlled execute mode: real release-26c62 dual-guest flow runs WITHOUT unconditional stop!
            seen_initrd_bytes: list[bytes] = []

            def fake_rel_qemu(argv, *, cwd, timeout, extra_env=None):
                initrd_p = Path(argv[argv.index("-initrd") + 1])
                seen_initrd_bytes.append(gzip.decompress(initrd_p.read_bytes()))
                if len(seen_initrd_bytes) == 1:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        b"STAGE4-REL-EVENT APFS_MODULE_VERSION 03187127\n"
                        b"STAGE4-REL-EVENT GNU_TAR tar (GNU tar) 1.35\n"
                        b"STAGE4-REL-WRITE-STATUS OK volumes=preboot,data,project\n",
                        b"",
                    )
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    b"STAGE4-REL-EVENT APFS_MODULE_VERSION 03187127\n"
                    b"STAGE4-REL-EVENT BLOCK_RO main=1 project=1 dataovl=1 projovl=1\n"
                    b"STAGE4-REL-RO-STATUS OK volumes=system,preboot,data,project\n",
                    b"",
                )

            with (
                patch("arm64_port.volume_population_pipeline.load_pinned_26c62_spec", return_value=fake_pins),
                patch("arm64_port.volume_population_pipeline._execute_stage4_qemu", side_effect=fake_rel_qemu),
            ):
                res = run_volume_population_pipeline(VolumePopulationConfig(**cfg_base, preview_only=False))
            self.assertTrue(res["ok"])
            self.assertTrue(res["published"])
            self.assertFalse(res["synthetic_trial"])
            self.assertFalse(res["synthetic_specs_included"])
            self.assertEqual(len(seen_initrd_bytes), 2)
            # Confirm Guest #1 & #2 initramfs have zero Stage4Synthetic contamination, pipefail, RW vol=1 before RO vol=0, reverse unmount, and --starting-file
            self.assertNotIn(b"Stage4Synthetic", seen_initrd_bytes[0])
            self.assertIn(b"busybox sh -eo pipefail /scripts/system-cryptex.sh", seen_initrd_bytes[0])
            self.assertIn(b"busybox sh -eo pipefail /scripts/data-template.sh", seen_initrd_bytes[0])
            self.assertIn(b"--no-overwrite-dir", seen_initrd_bytes[0])
            idx_rw_vol1 = seen_initrd_bytes[0].index(b'mount -t apfs -o readwrite,vol=1 "/dev/$MAIN_BN" /mnt/data')
            idx_ro_vol0 = seen_initrd_bytes[0].index(b'mount -t apfs -o ro,vol=0 "/dev/$MAIN_BN" /in/os')
            self.assertLess(idx_rw_vol1, idx_ro_vol0, "Must mount Data (vol=1) RW BEFORE System (vol=0) RO!")
            idx_um_os = seen_initrd_bytes[0].index(b"umount /in/os || fail umount-system-ro")
            idx_um_data = seen_initrd_bytes[0].index(b"umount /mnt/data || fail umount-data")
            self.assertLess(idx_um_os, idx_um_data, "Must unmount System (vol=0) BEFORE Data (vol=1)!")
            self.assertIn(b"/sys/block/vd*/serial", seen_initrd_bytes[0])
            self.assertIn(b"--starting-file=private/etc/synthetic-marker", seen_initrd_bytes[1])
            for p_str in res["outputs"].values():
                self.assertTrue(Path(p_str).is_file())

    def test_synthetic_end_to_end_population_with_xattrs_0444_base_disk_erofs_guard(self):
        """End-to-end synthetic population + RO verify with xattrs under chmod 0444 + EROFS guard on --base-disk."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, gm_path, base_disk = self._build_base_disk(root)
            base_sha = sha256_file(base_disk)
            os.chmod(base_disk, 0o444)
            base_resolved = base_disk.resolve()
            base_inode = (os.stat(base_disk).st_dev, os.stat(base_disk).st_ino)

            real_open = builtins.open
            real_path_open = Path.open
            real_mmap = mmap.mmap

            def _is_write(mode: str) -> bool:
                return any(ch in mode for ch in ("+", "w", "a", "x"))

            def guarded_open(file, mode="r", *args, **kwargs):
                if not isinstance(file, int):
                    try:
                        if Path(file).resolve() == base_resolved and _is_write(str(mode)):
                            raise OSError(errno.EROFS, "base_disk is read-only", str(file))
                    except OSError as exc:
                        if exc.errno == errno.EROFS:
                            raise
                return real_open(file, mode, *args, **kwargs)

            def guarded_path_open(self_path, mode="r", *args, **kwargs):
                if self_path.resolve() == base_resolved and _is_write(str(mode)):
                    raise OSError(errno.EROFS, "base_disk is read-only", str(self_path))
                return real_path_open(self_path, mode, *args, **kwargs)

            def guarded_mmap(fileno, length, *args, **kwargs):
                if fileno >= 0:
                    st = os.fstat(fileno)
                    if (st.st_dev, st.st_ino) == base_inode and kwargs.get("access") != mmap.ACCESS_READ:
                        raise OSError(errno.EROFS, "writable mmap on base_disk rejected")
                return real_mmap(fileno, length, *args, **kwargs)

            specs = default_stage4_synthetic_population_specs()
            sf, gf, xlib_dir = self._make_fake_xattr_tools(root)
            calls: list[list[str]] = []
            seen_initrds: list[bytes] = []

            def fake_s4_qemu(argv, *, cwd, timeout, extra_env=None):
                import gzip as _gz
                calls.append(list(argv))
                initrd_p = Path(argv[argv.index("-initrd") + 1])
                seen_initrds.append(_gz.decompress(initrd_p.read_bytes()))
                if len(calls) == 1:
                    self.assertIn("readonly=off", " ".join(argv))
                    return subprocess.CompletedProcess(
                        argv, 0, b"STAGE4-POP-WRITE-STATUS OK volumes=preboot,data,project\n", b""
                    )
                self.assertIn("readonly=on", " ".join(argv))
                return subprocess.CompletedProcess(argv, 0, _synthesize_stage4_ro_console(specs).encode("utf-8"), b"")

            try:
                with (
                    patch("builtins.open", side_effect=guarded_open),
                    patch.object(Path, "open", guarded_path_open),
                    patch("mmap.mmap", side_effect=guarded_mmap),
                    patch("arm64_port.volume_population_pipeline._execute_stage4_qemu", side_effect=fake_s4_qemu),
                ):
                    res = run_volume_population_pipeline(
                        VolumePopulationConfig(
                            mode="synthetic",
                            release_dir=RELEASE_DIR,
                            toolchain_dir=tc,
                            work_dir=work,
                            base_disk=base_disk,
                            base_disk_sha256=base_sha,
                            setfattr_bin=sf,
                            setfattr_sha256=sha256_file(sf),
                            getfattr_bin=gf,
                            getfattr_sha256=sha256_file(gf),
                            xattr_lib_dirs=(xlib_dir,),
                            guest_manifest=gm_path,
                            verify_base_disk_sha256_after=True,
                        )
                    )

                self.assertEqual(len(calls), 2)
                self.assertEqual(len(seen_initrds), 2)
                # Confirm BOTH initramfs archives contain real setfattr/getfattr + PT_INTERP ld-linux + libc + LD_LIBRARY_PATH
                for raw_cpio in seen_initrds:
                    for marker in (
                        b"usr/bin/setfattr",
                        b"usr/bin/getfattr",
                        b"lib/ld-linux-aarch64.so.1",
                        b"lib/aarch64-linux-gnu/libc.so.6",
                        b"lib/libc.so.6",
                        b"LD_LIBRARY_PATH=/lib:/lib/aarch64-linux-gnu",
                    ):
                        self.assertIn(marker, raw_cpio)
                self.assertIn(b"/usr/bin/setfattr -n ", seen_initrds[0])
                self.assertNotIn(b"if command -v setfattr", seen_initrds[0])
                self.assertIn(b"/usr/bin/getfattr -h -d -e hex --absolute-names", seen_initrds[1])
                self.assertNotIn(b"if command -v getfattr", seen_initrds[1])
                self.assertTrue(res["ok"])
                self.assertTrue(res["published"])
                self.assertTrue(res["ro_sha256_invariant"])
                self.assertTrue(res["ro_guest_result"]["xattrs_verified"])
                self.assertEqual(res["ro_guest_result"]["volumes"]["preboot"]["xattrs_verified"], 3)
                self.assertEqual(res["ro_guest_result"]["volumes"]["data"]["xattrs_verified"], 2)
                self.assertEqual(res["ro_guest_result"]["volumes"]["project"]["xattrs_verified"], 1)
                self.assertEqual(sha256_file(base_disk), base_sha)
                for p_str in res["outputs"].values():
                    self.assertTrue(Path(p_str).is_file(), f"Missing output: {p_str}")
                # Verify packed project starts with official DBRDISK1 magic
                packed_proj = Path(res["outputs"]["packed_project_image"])
                self.assertEqual(packed_proj.read_bytes()[:8], b"DBRDISK1")
            finally:
                os.chmod(base_disk, 0o600)

    def test_negatives_xattr_mode_link_mismatch_ro_drift_and_mid_publish_rollback(self):
        """Xattr/mode/link/isolation mismatches, RO SHA drift, and mid-publish faults all fail closed without residue."""
        specs = default_stage4_synthetic_population_specs()

        # 1) Metadata & xattr fault matrix
        for name, mut in (
            ("missing-xattr", {"drop_xattr": ("preboot", "Stage4Synthetic/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.synthetic", "trusted.apfs.archive_flags")}),
            ("corrupt-xattr", {"bad_xattr": ("data", "Stage4Synthetic/Data/Users/synthetic/profile.txt", "osx.com.apple.stage4.data")}),
            ("bad-dir-mode", {"bad_dir_mode": ("data", "Stage4Synthetic/Data/private/tmp")}),
            ("bad-sha", {"bad_sha": ("project", "Stage4Synthetic/Project/Library/Piano/bin/piano-helper")}),
            ("bad-symlink", {"bad_symlink": ("data", "Stage4Synthetic/Data/Users/synthetic/current-profile.txt")}),
            ("split-hardlink", {"split_hardlink": ("preboot", "Stage4Synthetic/Preboot/Cryptexes/App/AppCryptex.hardlink.plist")}),
            ("cross-volume-bleed", {"bleed": "data"}),
            ("block-not-ro", {"block_ro": "STAGE4-POP-EVENT BLOCK_RO main=0 project=1"}),
        ):
            with self.subTest(fault=name):
                with self.assertRaises(IntegrityError):
                    verify_stage4_ro_console(_synthesize_stage4_ro_console(specs, mutate=mut), specs)

        # 2) Mid-publish fault injection rolls back partial outputs & preserves third-party directory
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, gm_path, base_disk = self._build_base_disk(root)
            third_party = work / "third-party-keep"
            third_party.mkdir()
            (third_party / "marker.txt").write_text("safe", encoding="utf-8")

            def ok_qemu(argv, *, cwd, timeout, extra_env=None):
                if "readonly=off" in " ".join(argv):
                    return subprocess.CompletedProcess(
                        argv, 0, b"STAGE4-POP-WRITE-STATUS OK volumes=preboot,data,project\n", b""
                    )
                return subprocess.CompletedProcess(argv, 0, _synthesize_stage4_ro_console(specs).encode("utf-8"), b"")

            def fail_on_report(src: Path, dst: Path, mode: int):
                if dst.name.endswith(".volume-population-report.json"):
                    raise OSError("injected mid-publish error")
                _publish_single_exclusive(src, dst, mode)

            with (
                patch("arm64_port.volume_population_pipeline._execute_stage4_qemu", side_effect=ok_qemu),
                patch("arm64_port.qemu_multivolume_experiment._publish_single_exclusive", side_effect=fail_on_report),
            ):
                sf, gf, xlib_dir = self._make_fake_xattr_tools(root)
                with self.assertRaises(OSError):
                    run_volume_population_pipeline(
                        VolumePopulationConfig(
                            mode="synthetic",
                            release_dir=RELEASE_DIR,
                            toolchain_dir=tc,
                            work_dir=work,
                            base_disk=base_disk,
                            setfattr_bin=sf,
                            getfattr_bin=gf,
                            xattr_lib_dirs=(xlib_dir,),
                            guest_manifest=gm_path,
                        )
                    )
            self.assertEqual([p.name for p in work.iterdir()], ["third-party-keep"])
            self.assertEqual((third_party / "marker.txt").read_text(encoding="utf-8"), "safe")

            # 3) Pre-existing directory at report path rejected before launch
            collision = work / "populated-system-disk.img.volume-population-report.json"
            collision.mkdir()
            with self.assertRaises(SecurityBoundaryError):
                run_volume_population_pipeline(
                    VolumePopulationConfig(
                        mode="synthetic",
                        release_dir=RELEASE_DIR,
                        toolchain_dir=tc,
                        work_dir=work,
                        base_disk=base_disk,
                        guest_manifest=gm_path,
                        preview_only=True,
                    )
                )
            self.assertTrue(collision.is_dir())

    def test_serial_apfs_mount_order_in_synthetic_and_release_init_scripts(self):
        """Both synthetic and release /init scripts strictly serialize main-container RW mounts & RO verification."""
        specs = default_stage4_synthetic_population_specs()

        syn_w = _render_stage4_write_init_script(specs).decode("utf-8")
        syn_ro = _render_stage4_ro_verify_init_script(specs).decode("utf-8")
        rel_w = _render_release_26c62_write_init_script(seed_user="", seed_templates="").decode("utf-8")
        rel_ro = _render_release_26c62_ro_verify_init_script(data_starting_file="private/etc/rc.server").decode("utf-8")

        # 1) Positive: all 4 generated /init scripts pass strict serial mount auditing
        assert_serial_apfs_mounts(syn_w, mode="synthetic-write")
        assert_serial_apfs_mounts(syn_ro, mode="synthetic-ro")
        assert_serial_apfs_mounts(rel_w, mode="release-write")
        assert_serial_apfs_mounts(rel_ro, mode="release-ro")

        # Exact ordering checks on synthetic write: umount /mnt/preboot MUST precede mount Data RW
        self.assertLess(syn_w.index("umount /mnt/preboot"), syn_w.index("mount -t apfs -o readwrite,vol=1"))
        self.assertLess(syn_w.index("umount /mnt/data"), syn_w.index("mount -t apfs -o readwrite,vol=0"))

        # Exact ordering checks on synthetic RO & release RO: strictly one volume at a time
        for ro_script in (syn_ro, rel_ro):
            self.assertLess(ro_script.index("umount /mnt/system"), ro_script.index("mount -t apfs -o ro,vol=2"))
            self.assertLess(ro_script.index("umount /mnt/preboot"), ro_script.index("mount -t apfs -o ro,vol=1"))
            self.assertLess(ro_script.index("umount /mnt/data"), ro_script.index('mount -t apfs -o ro,vol=0 "/dev/$PROJ_BN"'))

        # Exact ordering checks on release write: Preboot unmounted before Data RW, Data RW before System RO, reverse umount
        self.assertLess(rel_w.index("umount /mnt/preboot"), rel_w.index("mount -t apfs -o readwrite,vol=1"))
        self.assertLess(rel_w.index("mount -t apfs -o readwrite,vol=1"), rel_w.index('mount -t apfs -o ro,vol=0 "/dev/$MAIN_BN" /in/os'))
        self.assertLess(rel_w.index("umount /in/os || fail umount-system-ro"), rel_w.index("umount /mnt/data"))

        # 2) Negative: simultaneous RW mounts of Preboot (vol=2) + Data (vol=1) on main container MUST be rejected!
        bad_dual_rw = (
            'mount -t apfs -o readwrite,vol=2 "$MAIN_DEV" /mnt/preboot\n'
            'mount -t apfs -o readwrite,vol=1 "$MAIN_DEV" /mnt/data\n'
            "sync\numount /mnt/data\nsync\numount /mnt/preboot\n"
        )
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_dual_rw, mode="synthetic-write")
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_dual_rw, mode="release-write")

        # 3) Negative: non-serial RO mounts MUST be rejected!
        bad_parallel_ro = (
            'mount -t apfs -o ro,vol=2 "/dev/$MAIN_BN" /mnt/preboot\n'
            'mount -t apfs -o ro,vol=1 "/dev/$MAIN_BN" /mnt/data\n'
            "umount /mnt/data\numount /mnt/preboot\n"
        )
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_parallel_ro, mode="synthetic-ro")
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_parallel_ro, mode="release-ro")

        # 4) Negative: release-write mounting System RO before Data RW OR unmounting Data before System MUST be rejected!
        bad_sys_first = (
            'mount -t apfs -o ro,vol=0 "/dev/$MAIN_BN" /in/os\n'
            'mount -t apfs -o readwrite,vol=1 "/dev/$MAIN_BN" /mnt/data\n'
            "umount /mnt/data\numount /in/os\n"
        )
        bad_umount_order = (
            'mount -t apfs -o readwrite,vol=1 "/dev/$MAIN_BN" /mnt/data\n'
            'mount -t apfs -o ro,vol=0 "/dev/$MAIN_BN" /in/os\n'
            "umount /mnt/data\numount /in/os\n"
        )
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_sys_first, mode="release-write")
        with self.assertRaises(IntegrityError):
            assert_serial_apfs_mounts(bad_umount_order, mode="release-write")

    def test_xattr_tools_preflight_blocks_missing_tools_or_libs_and_parses_attr_2_5_2_getfattr(self):
        """Missing setfattr/getfattr or dynamic libs fail closed before QEMU; gnu-tar-lib-dir auto-reused; attr 2.5.2 getfattr parsed cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, gm_path, base_disk = self._build_base_disk(root)
            sf, gf, xlib_dir = self._make_fake_xattr_tools(root)

            # 1) Negative: CLI execute without setfattr/getfattr fails closed with rc=2 and zero files written
            p_miss = subprocess.run(
                [
                    sys.executable,
                    str(CLI_POP),
                    "--mode",
                    "synthetic",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--base-disk",
                    str(base_disk),
                    "--guest-manifest",
                    str(gm_path),
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_miss.returncode, 2, f"stderr={p_miss.stderr}\nstdout={p_miss.stdout}")
            d_miss = json.loads(p_miss.stdout)
            self.assertFalse(d_miss["ok"])
            self.assertFalse(d_miss["published"])
            self.assertEqual(d_miss["status"], "blocked_missing_xattr_tools")
            self.assertIn("setfattr", {g["id"] for g in d_miss["gaps"]})
            self.assertIn("getfattr", {g["id"] for g in d_miss["gaps"]})
            self.assertEqual(list(work.iterdir()), [])

            # 2) Negative: dynamic setfattr/getfattr WITHOUT libc.so.6 & ld-linux-aarch64.so.1 fails closed rc=2
            p_nolib = subprocess.run(
                [
                    sys.executable,
                    str(CLI_POP),
                    "--mode",
                    "synthetic",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--base-disk",
                    str(base_disk),
                    "--guest-manifest",
                    str(gm_path),
                    "--setfattr-bin",
                    str(sf),
                    "--getfattr-bin",
                    str(gf),
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_nolib.returncode, 2, f"stderr={p_nolib.stderr}\nstdout={p_nolib.stdout}")
            d_nolib = json.loads(p_nolib.stdout)
            self.assertFalse(d_nolib["ok"])
            gap_ids = {g["id"] for g in d_nolib["gaps"]}
            self.assertIn("xattr_ld_linux", gap_ids)
            self.assertIn("xattr_libc", gap_ids)
            self.assertEqual(list(work.iterdir()), [])

            # 3) Positive: automatically reuses --gnu-tar-lib-dir for dynamic setfattr/getfattr!
            p_reuse = subprocess.run(
                [
                    sys.executable,
                    str(CLI_POP),
                    "--mode",
                    "synthetic",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--base-disk",
                    str(base_disk),
                    "--guest-manifest",
                    str(gm_path),
                    "--setfattr-bin",
                    str(sf),
                    "--getfattr-bin",
                    str(gf),
                    "--gnu-tar-lib-dir",
                    str(xlib_dir),
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_reuse.returncode, 0, f"stderr={p_reuse.stderr}\nstdout={p_reuse.stdout}")
            d_reuse = json.loads(p_reuse.stdout)
            self.assertTrue(d_reuse["ready"])
            self.assertTrue(d_reuse["xattr_tools_ready"])
            self.assertEqual(d_reuse["gaps"], [])

        # 4) Ubuntu attr 2.5.2 getfattr output parsing (both -h -d -e hex --absolute-names & --only-values / quoted)
        sample_attr_2_5_2 = (
            "# file: Stage4Synthetic/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.synthetic\n"
            "osx.com.apple.stage4.cryptex=0x53797374656d4f532d61726d363465\n"
            "trusted.apfs.archive_flags=0x01000000\n"
            "\n"
        )
        parsed = parse_getfattr_output(sample_attr_2_5_2)
        self.assertEqual(
            parsed,
            {
                "osx.com.apple.stage4.cryptex": "0x" + b"SystemOS-arm64e".hex(),
                "trusted.apfs.archive_flags": "0x01000000",
            },
        )
        # --only-values raw string & quoted text both normalize to exact 0x<hex>
        self.assertEqual(parse_getfattr_hex_value("SystemOS-arm64e"), "0x" + b"SystemOS-arm64e".hex())
        self.assertEqual(parse_getfattr_hex_value('"SystemOS-arm64e"'), "0x" + b"SystemOS-arm64e".hex())
        self.assertEqual(parse_getfattr_hex_value("0X01000000\r\n"), "0x01000000")
        with self.assertRaises(IntegrityError):
            parse_getfattr_hex_value("0xZZZ")


if __name__ == "__main__":
    unittest.main()
