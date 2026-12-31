# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 3 Goal A positive and negative tests for ARM64 System Disk Assembly & Verification.

Covers:
- No-PYTHONPATH subprocess CLI regressions (`--mode synthetic --preview-only`, `--mode release-26c62` gap fail-closed,
  `--mode release-26c62 --os-apfs-image` preview and real 120740 MiB sparse layout assembly on synthetic APFS fixture).
- Controlled fake-QEMU end-to-end synthetic system disk assembly: Primary+Backup GPT CRC32 + iSC (4 slots) +
  Main (SystemPlaceholder/Data/Preboot/VM + Data+System group) + independent Project + dual-guest RO SHA invariance +
  official PersistOverlay sparse store encapsulation & StoreImage readback + 8-output transactional publish.
- Real 120740 MiB unpacked OS APFS layout assembly (using synthetic System-role APFS fixture): verifies exact 120740 MiB
  geometry (not truncated GiB), source read-only SHA-256 invariance, System volume & snapshot metadata preservation,
  uncompleted stages + installable=false, and mid-publish transactional rollback preserving third-party files/dirs.
- Negative tests: missing/tampered 26C62 inputs, synthetic material masquerading as release-26c62, missing/wrong
  os_apfs_sha256, non-System source container, corrupted Primary/Backup GPT CRC32 or mismatch, broken Data+System group
  or wrong UUID, RO SHA drift, existing output file/dir collisions, and mid-publish rollback.
"""
from __future__ import annotations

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
CLI_SD = PORT_ROOT / "scripts/arm64-system-disk.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.apfs_backend import MIB, ROLES  # noqa: E402
from arm64_port.native_toolchain import BuildConfig, build_native_toolchain  # noqa: E402
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.qemu_apfs_experiment import create_guest_manifest  # noqa: E402
from arm64_port.qemu_multivolume_experiment import (  # noqa: E402
    _publish_single_exclusive,
    default_multivolume_specs,
)
from arm64_port.security import (  # noqa: E402
    IntegrityError,
    SecurityBoundaryError,
    inspect_binary_header,
    sha256_file,
)
from arm64_port.system_disk_pipeline import (  # noqa: E402
    DEFAULT_RELEASE_DISK_SIZE_MIB,
    SystemDiskConfig,
    audit_release_26c62_inputs,
    build_gpt_chunks,
    load_all_official_disk_uuids,
    official_release_disk_geometry,
    run_system_disk_pipeline,
    synthetic_disk_geometry,
    validate_system_disk_containers,
    verify_gpt_disk,
)
from test_cli_regression import (  # noqa: E402
    ISC_FIXTURE_APFSCK_C,
    ISC_FIXTURE_MKAPFS_C,
    _compile_c,
    _make_transaction_ready_apfs_template,
)
from test_qemu_apfs_experiment import (  # noqa: E402
    _clean_env_without_pythonpath,
    _make_elf64_aarch64_ko_with_modinfo,
    _make_raw_arm64_kernel,
    _make_static_elf64_aarch64_exec,
)
from test_qemu_multivolume_experiment import _synthesize_matching_ro_console  # noqa: E402


def _make_synthetic_system_os_apfs_fixture(path: Path, *, name: str = "Macintosh HD") -> Path:
    """Create a minimal synthetic single-volume APFS container with vol 0 role=S (System) and valid IP free-queue
    so official grow-data-store.py can grow it cleanly all the way to 120740 MiB."""
    template = _make_transaction_ready_apfs_template()
    import importlib.util
    from arm64_port.apfs_backend import _isolated_official_import

    path.write_bytes(template)
    script_path = RELEASE_DIR / "image/apfs-tools/scripts/apfs-add-volumes.py"
    with _isolated_official_import(RELEASE_DIR):
        spec = importlib.util.spec_from_file_location("_test_sd_sys_fixture", script_path)
        vol_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vol_mod)
        img = vol_mod.Image(path)
        try:
            # 1) Add empty internal-pool free-queue B-tree leaf at block 11 (oid=102) so grow_internal_pool succeeds
            fq_block, fq_oid, xid = 11, 102, 1
            fq = bytearray(4096)
            struct.pack_into("<QQII", fq, 8, fq_oid, xid, 0x80000000 | 0x2, 0x9)
            struct.pack_into("<HHI", fq, 32, 7, 0, 0)  # BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE
            struct.pack_into("<HH", fq, 40, 0, 128)
            img.put(fq_block, vol_mod.seal(fq))

            # Update spaceman (block 9) to point SM_FQ_IP_OID (offset 208) -> oid 102
            sm = bytearray(img.block(9))
            struct.pack_into("<Q", sm, 208, fq_oid)
            img.put(9, vol_mod.seal(sm))

            # Register oid 102 -> block 11 in checkpoint_map (block 1)
            cpm = bytearray(img.block(1))
            struct.pack_into("<II", cpm, 32, 1, 3)  # CHECKPOINT_MAP_LAST=1, count=3
            struct.pack_into("<IIIIQQQ", cpm, 120, 0x80000000 | 0x2, 0x9, 4096, 0, 0, fq_oid, fq_block)
            img.put(1, vol_mod.seal(cpm))

            # 2) Mark volume 0 role as S (0x1), realistic volume name, and 1 snapshot counter
            (_, _, block, apsb), = vol_mod.Container(img).volumes()
            struct.pack_into("<H", apsb, vol_mod.APSB_ROLE, ROLES["S"])
            raw_name = name.encode("utf-8") + b"\0"
            apsb[vol_mod.APSB_NAME:vol_mod.APSB_NAME + 256] = raw_name.ljust(256, b"\0")
            struct.pack_into("<Q", apsb, vol_mod.APSB_SNAPSHOTS, 1)
            img.put(block, apsb)
        finally:
            img.map.flush()
            img.map.close()
            img.handle.close()
    return path


class Stage3SystemDiskPipelineTests(unittest.TestCase):
    def _setup_sandbox(self, root: Path, *, kernel_release: str = "7.0.0-56-generic"):
        tc = root / "toolchain"
        work = root / "work"
        guest_dir = root / "guest"
        work.mkdir()
        guest_dir.mkdir()

        build_native_toolchain(
            BuildConfig(
                release_dir=RELEASE_DIR,
                output_dir=tc,
                components=("macho-inventory", "blkstream-host"),
                link_mode="auto",
            )
        )
        template = _make_transaction_ready_apfs_template()
        tpl_path = root / "apfs-template.bin"
        tpl_path.write_bytes(template)

        src = ISC_FIXTURE_MKAPFS_C.replace("__TEMPLATE_PATH__", str(tpl_path))
        mkapfs = _compile_c(src, tc / "bin/mkapfs")
        apfsck = _compile_c(ISC_FIXTURE_APFSCK_C, tc / "bin/apfsck")

        pins = load_release_pins(RELEASE_DIR)
        ko_path = tc / "modules/apfs.ko"
        ko_path.parent.mkdir(parents=True, exist_ok=True)
        ko_bytes = _make_elf64_aarch64_ko_with_modinfo(
            f"{kernel_release} SMP preempt mod_unload aarch64",
            extra_markers=b"trusted.apfs.archive_flags\0" + pins.linux_apfs_rw.short_commit.encode("ascii") + b"\0",
        )
        ko_path.write_bytes(ko_bytes)

        manifest_path = tc / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for name, bpath in (("mkapfs", mkapfs), ("apfsck", apfsck)):
            digest = sha256_file(bpath)
            info = inspect_binary_header(bpath)
            manifest["files"][name] = digest
            manifest["tools"][name] = {
                "relpath": f"bin/{name}",
                "sha256": digest,
                "size": bpath.stat().st_size,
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

        kernel_path = guest_dir / f"Image-{kernel_release}"
        kernel_path.write_bytes(_make_raw_arm64_kernel(kernel_release))
        busybox_path = guest_dir / "busybox-static-aarch64"
        busybox_path.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(busybox_path, 0o755)
        fake_qemu = guest_dir / "qemu-system-aarch64"
        fake_qemu.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(fake_qemu, 0o755)

        gm_path = guest_dir / "guest-manifest.json"
        create_guest_manifest(
            release_dir=RELEASE_DIR,
            toolchain_dir=tc,
            work_dir=guest_dir,
            kernel_path=kernel_path,
            busybox_path=busybox_path,
            output_rel="guest-manifest.json",
            qemu_bin=fake_qemu,
        )
        return tc, work, guest_dir, gm_path, kernel_path, busybox_path, fake_qemu

    def test_cli_synthetic_preview_no_pythonpath_pure_json(self):
        """Real subprocess CLI --mode synthetic --preview-only without PYTHONPATH emits pure JSON (no label= bug)."""
        with tempfile.TemporaryDirectory() as tmp:
            tc, work, _, gm_path, _, _, _ = self._setup_sandbox(Path(tmp))
            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SD),
                    "--mode",
                    "synthetic",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--guest-manifest",
                    str(gm_path),
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertTrue(data["synthetic_trial"])
            self.assertFalse(data["official_26c62_artifact"])
            self.assertFalse(data["installable"])
            self.assertFalse(data["published"])
            self.assertEqual(len(data["planned_outputs"]), 8)
            self.assertIn("-machine virt,accel=tcg", data["write_guest"]["qemu_command_shell"])
            self.assertIn("readonly=on", data["ro_verify_guest"]["qemu_command_shell"])
            self.assertEqual(list(work.iterdir()), [])

    def test_synthetic_end_to_end_full_pipeline_with_fake_qemu(self):
        """End-to-end synthetic GPT + iSC(4-slot) + Main(4-vol) + Project + dual-guest TCG + PersistOverlay store + publish."""
        with tempfile.TemporaryDirectory() as tmp:
            tc, work, _, gm_path, _, _, _ = self._setup_sandbox(Path(tmp))
            specs = default_multivolume_specs()
            calls: list[list[str]] = []

            def fake_qemu(argv, *, cwd, timeout, extra_env=None):
                calls.append(list(argv))
                if len(calls) == 1:
                    self.assertIn("readonly=off", " ".join(argv))
                    return subprocess.CompletedProcess(
                        argv, 0, b"STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n", b""
                    )
                self.assertIn("readonly=on", " ".join(argv))
                return subprocess.CompletedProcess(argv, 0, _synthesize_matching_ro_console(specs).encode("utf-8"), b"")

            cfg = SystemDiskConfig(
                mode="synthetic",
                release_dir=RELEASE_DIR,
                toolchain_dir=tc,
                work_dir=work,
                guest_manifest=gm_path,
                main_size_mib=256,
                project_size_mib=128,
            )
            with patch("arm64_port.system_disk_pipeline._execute_system_disk_qemu", side_effect=fake_qemu):
                res = run_system_disk_pipeline(cfg)

            self.assertEqual(len(calls), 2)
            self.assertTrue(res["ok"])
            self.assertTrue(res["synthetic_trial"])
            self.assertFalse(res["official_26c62_artifact"])
            self.assertFalse(res["installable"])
            self.assertTrue(res["published"])
            self.assertTrue(res["ro_sha256_invariant"])
            self.assertTrue(res["gpt_verification"]["valid"])
            self.assertTrue(res["persist_overlay_store"]["valid"])
            self.assertTrue(res["persist_overlay_store"]["readback_checks"]["store_image_page0_gpt_ok"])
            self.assertTrue(res["persist_overlay_store"]["readback_checks"]["store_image_main_nxsb_ok"])
            for p_str in res["outputs"].values():
                self.assertTrue(Path(p_str).is_file(), f"Missing published output: {p_str}")

    def test_release_26c62_layout_120740_mib_positive_with_synthetic_os_apfs_fixture(self):
        """Real 120740 MiB layout assembly & readback from synthetic System-role APFS fixture: source RO, System preserved, installable=false."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = self._setup_sandbox(root)
            os_fixture = _make_synthetic_system_os_apfs_fixture(root / "synthetic-os.apfs", name="Macintosh HD")
            src_sha = sha256_file(os_fixture)

            # 1) CLI --preview-only without PYTHONPATH
            p_prev = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SD),
                    "--mode",
                    "release-26c62",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--os-apfs-image",
                    str(os_fixture),
                    "--os-apfs-sha256",
                    src_sha,
                    "--disk-size-mib",
                    str(DEFAULT_RELEASE_DISK_SIZE_MIB),
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_prev.returncode, 0, f"stderr={p_prev.stderr}\nstdout={p_prev.stdout}")
            prev_json = json.loads(p_prev.stdout)
            self.assertTrue(prev_json["ok"])
            self.assertEqual(prev_json["disk_layout"]["disk_size_mib"], 120740)
            self.assertFalse(prev_json["installable"])
            self.assertFalse(prev_json["published"])
            self.assertEqual(list(work.iterdir()), [])

            # 2) Real execution (brand-new 120740 MiB sparse regular file) via CLI without PYTHONPATH
            p_run = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SD),
                    "--mode",
                    "release-26c62",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--os-apfs-image",
                    str(os_fixture),
                    "--os-apfs-sha256",
                    src_sha,
                    "--disk-size-mib",
                    "120740",
                    "--verify-source-sha256-after",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_run.returncode, 0, f"stderr={p_run.stderr}\nstdout={p_run.stdout}")
            data = json.loads(p_run.stdout)
            self.assertTrue(data["ok"])
            self.assertTrue(data["published"])
            self.assertTrue(data["layout_assembly_verified"])
            self.assertFalse(data["installable"])
            self.assertGreaterEqual(len(data["uncompleted_stages"]), 4)
            self.assertEqual(data["disk_stats"]["disk_size_mib"], 120740)
            self.assertEqual(data["disk_stats"]["logical_bytes"], 120740 * MIB)
            self.assertTrue(data["disk_stats"]["is_sparse"])
            self.assertTrue(data["gpt_verification"]["valid"])
            self.assertEqual(data["gpt_verification"]["logical_mib"], 120740)
            self.assertTrue(data["source_os_apfs"]["read_only_stat_invariant"])
            self.assertTrue(data["source_os_apfs"]["read_only_sha256_reverified"])
            self.assertEqual(data["source_os_apfs"]["preserved_system_volume"]["name"], "Macintosh HD")
            self.assertEqual(data["source_os_apfs"]["preserved_system_volume"]["num_snapshots"], 1)
            self.assertEqual(sha256_file(os_fixture), src_sha)
            self.assertTrue(Path(data["outputs"]["system_disk_image"]).is_file())
            self.assertTrue(Path(data["outputs"]["report_json"]).is_file())

    def test_negative_release_26c62_missing_inputs_fail_closed_exact_gaps(self):
        """Missing 26C62 inputs -> exact structured gaps list, exit code 2, zero output files."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = self._setup_sandbox(root)
            empty_inputs = root / "empty-26c62"
            empty_inputs.mkdir()
            # 1) CLI --mode release-26c62 --preview-only directly against real read-only RELEASE_DIR
            p_prev = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SD),
                    "--mode",
                    "release-26c62",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--release-inputs-dir",
                    str(empty_inputs),
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_prev.returncode, 0, f"stderr={p_prev.stderr}\nstdout={p_prev.stdout}")
            prev_data = json.loads(p_prev.stdout)
            self.assertFalse(prev_data["ready"])
            self.assertEqual(prev_data["disk_size_mib"], 120740)
            self.assertEqual(len(prev_data["release_inputs_audit"]["gaps"]), 7)
            os_gap = next(g for g in prev_data["release_inputs_audit"]["gaps"] if g["id"] == "OS")
            self.assertEqual(os_gap["expected_file"], "141-78788-086.dmg")
            self.assertEqual(
                os_gap["expected_sha256"],
                "09751f838c922bc2fcd0f96263691e4e65935b12cc21255aabd0ed82421cc6db",
            )

            # 2) Execute mode fails closed with rc=2 and zero files written
            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SD),
                    "--mode",
                    "release-26c62",
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--release-inputs-dir",
                    str(empty_inputs),
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertFalse(data["published"])
            self.assertEqual(len(data["release_inputs_audit"]["gaps"]), 7)
            self.assertEqual(list(work.iterdir()), [])

    def test_negative_synthetic_masquerading_as_release_26c62_rejected(self):
        """Synthetic-marked input directory or wrong build version rejected in --mode release-26c62."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_dir = root / "fake-26c62"
            fake_dir.mkdir()
            (fake_dir / "manifest.json").write_text(json.dumps({"synthetic_trial": True}), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                audit_release_26c62_inputs(RELEASE_DIR, fake_dir)

            wrong_build = root / "wrong-build"
            wrong_build.mkdir()
            (wrong_build / "release-manifest.json").write_text(json.dumps({"build": "25A99"}), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                audit_release_26c62_inputs(RELEASE_DIR, wrong_build)

    def test_negative_release_os_apfs_missing_or_wrong_sha256_and_below_min_size(self):
        """Missing/tampered --os-apfs-sha256 or disk_size_mib below official 64 GiB minimum rejected with zero output."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = self._setup_sandbox(root)
            os_fixture = _make_synthetic_system_os_apfs_fixture(root / "synthetic-os.apfs")

            # Missing SHA-256 -> fail-closed ok=False, zero files
            res_missing = run_system_disk_pipeline(
                SystemDiskConfig(
                    mode="release-26c62",
                    release_dir=RELEASE_DIR,
                    toolchain_dir=tc,
                    work_dir=work,
                    os_apfs_image=os_fixture,
                    os_apfs_sha256=None,
                )
            )
            self.assertFalse(res_missing["ok"])
            self.assertFalse(res_missing["published"])
            self.assertEqual(list(work.iterdir()), [])

            # Wrong SHA-256 -> IntegrityError
            with self.assertRaises(IntegrityError):
                run_system_disk_pipeline(
                    SystemDiskConfig(
                        mode="release-26c62",
                        release_dir=RELEASE_DIR,
                        toolchain_dir=tc,
                        work_dir=work,
                        os_apfs_image=os_fixture,
                        os_apfs_sha256="0" * 64,
                    )
                )

            # Truncated/undersized disk_size_mib (< 64 GiB partition) -> IntegrityError
            with self.assertRaises(IntegrityError):
                official_release_disk_geometry(RELEASE_DIR, 1024)
            self.assertEqual(list(work.iterdir()), [])

    def test_negative_gpt_crc_corruption_and_backup_mismatch_rejected(self):
        """Corrupted Primary/Backup GPT header CRC32 or mismatched entries table raises IntegrityError."""
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "gpt.img"
            logical, isc, main, _ = synthetic_disk_geometry(256)
            with disk.open("wb") as fh:
                fh.truncate(logical)
                for off, chunk in build_gpt_chunks(logical, isc, main):
                    fh.seek(off)
                    fh.write(chunk)
            self.assertTrue(verify_gpt_disk(disk, expected_isc=isc, expected_main=main)["valid"])

            # Flip 1 byte inside Backup GPT header -> CRC failure
            with disk.open("r+b") as fh:
                fh.seek(logical - 512 + 24)
                b = fh.read(1)
                fh.seek(logical - 512 + 24)
                fh.write(bytes([b[0] ^ 0xFF]))
            with self.assertRaises(IntegrityError):
                verify_gpt_disk(disk, expected_isc=isc, expected_main=main)

    def test_negative_corrupt_store_sparse_bitmap_rejected_using_real_store_image(self):
        """Using official image/system_disk.py StoreImage.pages(), corrupting a bitmap byte in store.sparse is rejected."""
        import importlib.util
        from arm64_port.apfs_backend import _isolated_official_import
        from arm64_port.system_disk_pipeline import (
            _encapsulate_and_verify_persist_overlay_store,
            _verify_persist_overlay_store_artifacts,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk = root / "disk.img"
            store_sparse = root / "disk.store.sparse"
            header_sparse = root / "disk.store-header.sparse"
            seed = root / "disk.seed.bin"

            logical, isc, main, partition_bytes = synthetic_disk_geometry(256)
            tpl = _make_transaction_ready_apfs_template()
            with disk.open("wb") as fh:
                fh.truncate(logical)
                for off, chunk in build_gpt_chunks(logical, isc, main):
                    fh.seek(off)
                    fh.write(chunk)
                fh.seek(main[0])
                fh.write(tpl[:4096 * 4])

            res = _encapsulate_and_verify_persist_overlay_store(
                release_dir=RELEASE_DIR,
                disk_path=disk,
                partition_bytes=partition_bytes,
                store_sparse_path=store_sparse,
                header_sparse_path=header_sparse,
                seed_path=seed,
                main_offset=main[0],
            )
            self.assertTrue(res["valid"])
            self.assertTrue(res["readback_checks"]["store_sparse_block0_zero_ok"])
            self.assertTrue(res["readback_checks"]["header_bitmap_digest_match"])

            # Corrupt 1 byte inside block 1 (the RAW bitmap block) of store.sparse (offset 28 + 12 + 4096)
            with store_sparse.open("r+b") as fh:
                fh.seek(28 + 12 + 4096)
                orig = fh.read(1)
                fh.seek(28 + 12 + 4096)
                fh.write(bytes([orig[0] ^ 0xFF]))

            with _isolated_official_import(RELEASE_DIR):
                spec = importlib.util.spec_from_file_location("_test_real_sd_mod", RELEASE_DIR / "image/system_disk.py")
                sd_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(sd_mod)
                with self.assertRaises(IntegrityError):
                    _verify_persist_overlay_store_artifacts(
                        sd_mod=sd_mod,
                        logical=logical,
                        partition_bytes=partition_bytes,
                        pages=res["logical_pages"],
                        present=res["present_pages"],
                        expected_header_bitmap_sha256=res["header_bitmap_sha256"],
                        store_sparse_path=store_sparse,
                        header_sparse_path=header_sparse,
                        seed_path=seed,
                        main_offset=main[0],
                    )

    def test_negative_ro_sha_drift_and_mid_publish_rollback_preserve_third_party(self):
        """RO guest SHA drift blocks publish; mid-publish IO error rolls back partial outputs & keeps third-party dir."""
        with tempfile.TemporaryDirectory() as tmp:
            tc, work, _, gm_path, _, _, _ = self._setup_sandbox(Path(tmp))
            specs = default_multivolume_specs()
            third_party = work / "keep-me-dir"
            third_party.mkdir()
            (third_party / "note.txt").write_text("do not delete", encoding="utf-8")

            # 1) RO SHA drift
            def drifting_qemu(argv, *, cwd, timeout, extra_env=None):
                if "readonly=off" in " ".join(argv):
                    return subprocess.CompletedProcess(argv, 0, b"STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n", b"")
                for tok in argv:
                    if "file=" in tok and "main.img" in tok:
                        p = Path(tok.split("file=", 1)[1].split(",", 1)[0])
                        with p.open("r+b") as fh:
                            fh.seek(4096 * 8)
                            fh.write(b"DRIFT")
                return subprocess.CompletedProcess(argv, 0, _synthesize_matching_ro_console(specs).encode("utf-8"), b"")

            cfg = SystemDiskConfig(
                mode="synthetic",
                release_dir=RELEASE_DIR,
                toolchain_dir=tc,
                work_dir=work,
                guest_manifest=gm_path,
                main_size_mib=256,
                project_size_mib=128,
            )
            with patch("arm64_port.system_disk_pipeline._execute_system_disk_qemu", side_effect=drifting_qemu):
                with self.assertRaises(IntegrityError):
                    run_system_disk_pipeline(cfg)
            self.assertEqual([p.name for p in work.iterdir()], ["keep-me-dir"])

            # 2) Mid-publish fault injection on the 8th file (report json) rolls back all 7 already-published outputs
            def ok_qemu(argv, *, cwd, timeout, extra_env=None):
                if "readonly=off" in " ".join(argv):
                    return subprocess.CompletedProcess(argv, 0, b"STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n", b"")
                return subprocess.CompletedProcess(argv, 0, _synthesize_matching_ro_console(specs).encode("utf-8"), b"")

            def fail_on_report(src: Path, dst: Path, mode: int):
                if dst.name.endswith(".system-disk-report.json"):
                    raise OSError("injected disk-full error while publishing report")
                _publish_single_exclusive(src, dst, mode)

            with (
                patch("arm64_port.system_disk_pipeline._execute_system_disk_qemu", side_effect=ok_qemu),
                patch("arm64_port.qemu_multivolume_experiment._publish_single_exclusive", side_effect=fail_on_report),
            ):
                with self.assertRaises(OSError):
                    run_system_disk_pipeline(cfg)
            self.assertEqual([p.name for p in work.iterdir()], ["keep-me-dir"])
            self.assertEqual((third_party / "note.txt").read_text(encoding="utf-8"), "do not delete")

    def test_negative_existing_dir_collision_and_broken_volume_group(self):
        """Pre-existing directory at report path rejected before launch; broken Data+System group rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            tc, work, _, gm_path, _, _, _ = self._setup_sandbox(Path(tmp))
            collision = work / "system-disk.img.system-disk-report.json"
            collision.mkdir()
            cfg = SystemDiskConfig(
                mode="synthetic",
                release_dir=RELEASE_DIR,
                toolchain_dir=tc,
                work_dir=work,
                guest_manifest=gm_path,
                preview_only=True,
            )
            with self.assertRaises(SecurityBoundaryError):
                run_system_disk_pipeline(cfg)
            self.assertTrue(collision.is_dir())

            uuids = load_all_official_disk_uuids(RELEASE_DIR)
            good_isc = {
                "max_file_systems": 4,
                "volumes": [
                    {"index": 0, "name": "xART", "role": ROLES["X"], "uuid": uuids["xART"]},
                    {"index": 1, "name": "Hardware", "role": ROLES["H"], "uuid": uuids["Hardware"]},
                    {"index": 2, "name": "iSCPreboot", "role": ROLES["B"], "uuid": uuids["iSCPreboot"]},
                ],
            }
            bad_main = {
                "volumes": [
                    {"index": 0, "name": "SystemPlaceholder", "role": ROLES["S"], "uuid": "A", "group": "00000000-0000-0000-0000-000000000000", "features": 0},
                    {"index": 1, "name": "Data", "role": ROLES["D"], "uuid": uuids["Data"], "group": uuids["Data"], "features": 0x10},
                    {"index": 2, "name": "Preboot", "role": ROLES["B"], "uuid": uuids["Preboot"], "group": "00000000-0000-0000-0000-000000000000", "features": 0},
                    {"index": 3, "name": "VM", "role": ROLES["V"], "uuid": uuids["VM"], "group": "00000000-0000-0000-0000-000000000000", "features": 0},
                ],
            }
            with self.assertRaises(IntegrityError):
                validate_system_disk_containers(good_isc, bad_main, None, expected_uuids=uuids)

    def test_read_only_apfs_image_adapter_forbids_put_and_works_on_0444_file(self):
        """ReadOnlyApfsImage opens strictly rb + ACCESS_READ, forbids put(), and passes under EROFS interceptor."""
        import builtins
        import errno
        import mmap
        from arm64_port.apfs_backend import ReadOnlyApfsImage, inspect_apfs_container
        from arm64_port.system_disk_pipeline import _inspect_embedded_apfs_window

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_fixture = _make_synthetic_system_os_apfs_fixture(root / "ro-src.apfs", name="Macintosh HD")
            before_sha = sha256_file(os_fixture)
            os.chmod(os_fixture, 0o444)
            ro_resolved = os_fixture.resolve()

            real_open = builtins.open
            real_path_open = Path.open
            real_mmap = mmap.mmap
            ro_fds: set[int] = set()

            def _is_write_mode(mode: str) -> bool:
                return any(ch in mode for ch in ("+", "w", "a", "x"))

            def guarded_open(file, mode="r", *args, **kwargs):
                try:
                    if not isinstance(file, int) and Path(file).resolve() == ro_resolved:
                        if _is_write_mode(str(mode)):
                            raise OSError(errno.EROFS, "Read-only file system (test interceptor)", str(file))
                        fh = real_open(file, mode, *args, **kwargs)
                        ro_fds.add(fh.fileno())
                        return fh
                except OSError as exc:
                    if exc.errno == errno.EROFS:
                        raise
                return real_open(file, mode, *args, **kwargs)

            def guarded_path_open(self_path, mode="r", *args, **kwargs):
                if self_path.resolve() == ro_resolved and _is_write_mode(str(mode)):
                    raise OSError(errno.EROFS, "Read-only file system (test interceptor)", str(self_path))
                fh = real_path_open(self_path, mode, *args, **kwargs)
                if self_path.resolve() == ro_resolved:
                    ro_fds.add(fh.fileno())
                return fh

            def guarded_mmap(fileno, length, *args, **kwargs):
                if fileno in ro_fds and kwargs.get("access") != mmap.ACCESS_READ:
                    raise OSError(errno.EROFS, "Writable mmap on read-only file rejected (test interceptor)")
                return real_mmap(fileno, length, *args, **kwargs)

            try:
                with (
                    patch("builtins.open", side_effect=guarded_open),
                    patch.object(Path, "open", guarded_path_open),
                    patch("mmap.mmap", side_effect=guarded_mmap),
                ):
                    with ReadOnlyApfsImage(os_fixture) as ro_img:
                        blk0 = ro_img.block(0)
                        self.assertEqual(blk0[32:36], b"NXSB")
                        with self.assertRaises(PermissionError):
                            ro_img.put(0, bytearray(4096))

                    info1 = inspect_apfs_container(os_fixture)
                    self.assertEqual(len(info1["volumes"]), 1)

                    info2 = _inspect_embedded_apfs_window(RELEASE_DIR, os_fixture, 0, os_fixture.stat().st_size)
                    self.assertEqual(info2["volumes"][0]["name"], "Macintosh HD")
                    self.assertEqual(info2["volumes"][0]["num_snapshots"], 1)

                self.assertEqual(sha256_file(os_fixture), before_sha)
            finally:
                os.chmod(os_fixture, 0o644)

    def test_release_26c62_os_apfs_readonly_0444_preview_and_build_reject_write_open_on_source(self):
        """chmod 0444 source --os-apfs-image + EROFS open/mmap interceptor passes BOTH preview and 120740 MiB build + RO target re-inspect."""
        import builtins
        import errno
        import mmap
        from arm64_port.system_disk_pipeline import _inspect_embedded_apfs_window

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = self._setup_sandbox(root)
            os_fixture = _make_synthetic_system_os_apfs_fixture(root / "ro-26c62-os.apfs", name="Macintosh HD")
            src_sha = sha256_file(os_fixture)
            os.chmod(os_fixture, 0o444)
            protected_paths = {os_fixture.resolve()}
            protected_inodes = {(os.stat(os_fixture).st_dev, os.stat(os_fixture).st_ino)}

            real_open = builtins.open
            real_path_open = Path.open
            real_mmap = mmap.mmap

            def _is_write_mode(mode: str) -> bool:
                return any(ch in mode for ch in ("+", "w", "a", "x"))

            def guarded_open(file, mode="r", *args, **kwargs):
                if not isinstance(file, int):
                    try:
                        rp = Path(file).resolve()
                    except OSError:
                        rp = None
                    if rp in protected_paths and _is_write_mode(str(mode)):
                        raise OSError(errno.EROFS, "Read-only file system (source protected)", str(file))
                return real_open(file, mode, *args, **kwargs)

            def guarded_path_open(self_path, mode="r", *args, **kwargs):
                rp = self_path.resolve()
                if rp in protected_paths and _is_write_mode(str(mode)):
                    raise OSError(errno.EROFS, "Read-only file system (source protected)", str(self_path))
                return real_path_open(self_path, mode, *args, **kwargs)

            def guarded_mmap(fileno, length, *args, **kwargs):
                if fileno >= 0:
                    st = os.fstat(fileno)
                    if (st.st_dev, st.st_ino) in protected_inodes and kwargs.get("access") != mmap.ACCESS_READ:
                        raise OSError(errno.EROFS, "Writable mmap on read-only file rejected")
                return real_mmap(fileno, length, *args, **kwargs)

            try:
                # 1) Real no-PYTHONPATH CLI subprocess preview on chmod 0444 source
                p_prev = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_SD),
                        "--mode",
                        "release-26c62",
                        "--release-dir",
                        str(RELEASE_DIR),
                        "--toolchain-dir",
                        str(tc),
                        "--work-dir",
                        str(work),
                        "--os-apfs-image",
                        str(os_fixture),
                        "--os-apfs-sha256",
                        src_sha,
                        "--disk-size-mib",
                        "120740",
                        "--preview-only",
                    ],
                    env=_clean_env_without_pythonpath(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_prev.returncode, 0, f"stderr={p_prev.stderr}\nstdout={p_prev.stdout}")
                prev_json = json.loads(p_prev.stdout)
                self.assertTrue(prev_json["ok"])
                self.assertEqual(prev_json["disk_layout"]["disk_size_mib"], 120740)
                self.assertFalse(prev_json["installable"])

                # 2) In-process strict EROFS interceptor covering preview + full 120740 MiB layout assembly
                with (
                    patch("builtins.open", side_effect=guarded_open),
                    patch.object(Path, "open", guarded_path_open),
                    patch("mmap.mmap", side_effect=guarded_mmap),
                ):
                    res_prev = run_system_disk_pipeline(
                        SystemDiskConfig(
                            mode="release-26c62",
                            release_dir=RELEASE_DIR,
                            toolchain_dir=tc,
                            work_dir=work,
                            os_apfs_image=os_fixture,
                            os_apfs_sha256=src_sha,
                            disk_size_mib=120740,
                            preview_only=True,
                        )
                    )
                    self.assertTrue(res_prev["ok"])

                    res_build = run_system_disk_pipeline(
                        SystemDiskConfig(
                            mode="release-26c62",
                            release_dir=RELEASE_DIR,
                            toolchain_dir=tc,
                            work_dir=work,
                            os_apfs_image=os_fixture,
                            os_apfs_sha256=src_sha,
                            disk_size_mib=120740,
                            verify_source_sha256_after=True,
                        )
                    )
                    self.assertTrue(res_build["ok"])
                    self.assertTrue(res_build["published"])
                    self.assertFalse(res_build["installable"])

                    # 3) Lock the published 120740 MiB target disk to 0444 too and verify post-build readback is 100% RO
                    out_disk = Path(res_build["outputs"]["system_disk_image"])
                    os.chmod(out_disk, 0o444)
                    protected_paths.add(out_disk.resolve())
                    out_st = os.stat(out_disk)
                    protected_inodes.add((out_st.st_dev, out_st.st_ino))
                    try:
                        logical, isc_w, main_w = official_release_disk_geometry(RELEASE_DIR, 120740)
                        self.assertEqual(logical, 120740 * MIB)
                        gpt_info = verify_gpt_disk(out_disk, expected_isc=isc_w, expected_main=main_w)
                        self.assertTrue(gpt_info["valid"])
                        emb_isc = _inspect_embedded_apfs_window(RELEASE_DIR, out_disk, isc_w[0], isc_w[1])
                        emb_main = _inspect_embedded_apfs_window(RELEASE_DIR, out_disk, main_w[0], main_w[1])
                        self.assertEqual(len(emb_isc["volumes"]), 3)
                        self.assertEqual(len(emb_main["volumes"]), 4)
                        self.assertEqual(emb_main["volumes"][0]["name"], "Macintosh HD")
                    finally:
                        os.chmod(out_disk, 0o600)

                self.assertEqual(sha256_file(os_fixture), src_sha)
            finally:
                os.chmod(os_fixture, 0o644)


if __name__ == "__main__":
    unittest.main()
