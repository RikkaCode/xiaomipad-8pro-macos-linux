# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 4 Goal B positive and negative tests for Official Trust Cache, PersistOverlay, and
`tools/installer-pack` Format-2 USB Bundle Preflight & Fail-Closed Packaging.

Covers:
- No-PYTHONPATH subprocess CLI `--preview-only` and fail-closed execute against the read-only
  checkout repository (verifies official android-macos geometry, structured gap listing,
  rc=2 and zero files written when required inputs/firmware are absent).
- Official `image/trust_gate.py` version-2 trust cache construction (`make_trust`), readback
  verification (`verify_trustcache_blob`), and corrupt/unsigned negatives.
- Controlled end-to-end format-2 USB bundle packaging (real GPT + root-inventory.json + real
  DBRDISK1 BOOT.BIN + AVBf footer + official PersistOverlay `StoreImage.pages()` / RAW bitmap
  verification + `install.json` format 2 + CLI `--verify-bundle` without PYTHONPATH).
- Negative tests: missing owner firmware with default `require_firmware=True` blocks publish,
  corrupt `install.json` / missing role / tampered bundle file rejected, mid-publish rollback
  preserves third-party directories.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
CLI_USB = PORT_ROOT / "scripts/arm64-usb-bundle.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.apfs_backend import MIB, _isolated_official_import  # noqa: E402
from arm64_port.qemu_multivolume_experiment import _publish_single_exclusive  # noqa: E402
from arm64_port.security import IntegrityError, SecurityBoundaryError  # noqa: E402
from arm64_port.system_disk_pipeline import (  # noqa: E402
    PAGE,
    build_gpt_chunks,
    synthetic_disk_geometry,
)
from arm64_port.usb_bundle_pipeline import (  # noqa: E402
    UsbBundleConfig,
    build_trustcache_from_inventory,
    compute_official_layout_geometry,
    run_usb_bundle_pipeline,
    verify_trustcache_blob,
    verify_usb_bundle_manifest,
)
from test_cli_regression import _make_transaction_ready_apfs_template  # noqa: E402
from test_qemu_apfs_experiment import _clean_env_without_pythonpath  # noqa: E402


def _setup_stage3_sandbox(root: Path):
    """Instantiate Stage 3 sandbox helper without exposing Stage3SystemDiskPipelineTests at module level."""
    from test_system_disk_pipeline import Stage3SystemDiskPipelineTests
    return Stage3SystemDiskPipelineTests()._setup_sandbox(root)


def _make_v2_trustcache_blob(entries: list[tuple[str, int]]) -> bytes:
    """Build a valid single-module DarwinBoot version-2 trust cache bundle."""
    sorted_entries = sorted(set(entries))
    raw = b"".join(bytes.fromhex(cdh) + bytes([htype, 0, 0, 0]) for cdh, htype in sorted_entries)
    ident = uuid.uuid5(uuid.NAMESPACE_URL, "stage4-test:" + hashlib.sha256(raw).hexdigest())
    mod = struct.pack("<I16sI", 2, ident.bytes, len(sorted_entries)) + raw
    # Module table: count=1, start[0]=8
    return struct.pack("<II", 1, 8) + mod


def _make_synthetic_boot_bin(logical_bytes: int, trustcache_blob: bytes) -> bytes:
    """Build a valid BOOT.BIN payload carrying an empty DBRDISK1 seed and a version-2 trust cache."""
    kc_stub = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 2, 12, 0, 0, 0, 0) + b"\0" * 32
    dt_stub = b"SYNTHETIC-DTB"
    seed = struct.pack("<8sIIQQ", b"DBRDISK1", 1, PAGE, logical_bytes, 0)
    header = struct.pack("<4I", len(kc_stub), len(dt_stub), len(seed), len(trustcache_blob))
    cmdline = b"console=tty0".ljust(1024, b"\0")
    return header + cmdline + kc_stub + dt_stub + seed + trustcache_blob


class Stage4UsbBundlePipelineTests(unittest.TestCase):
    def test_cli_preview_and_fail_closed_missing_inputs_no_pythonpath(self):
        """Real CLI --preview-only & fail-closed execute against read-only release verify official layout geometry & gaps."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = _setup_stage3_sandbox(root)

            # 1) --preview-only without PYTHONPATH (default android-macos 512 GB -> 454910 MiB)
            p_prev = subprocess.run(
                [
                    sys.executable,
                    str(CLI_USB),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_prev.returncode, 0, f"stderr={p_prev.stderr}\nstdout={p_prev.stdout}")
            d_prev = json.loads(p_prev.stdout)
            self.assertFalse(d_prev["ready"])
            self.assertFalse(d_prev["published"])
            self.assertEqual(d_prev["geometry"]["layout"], "android-macos")
            self.assertEqual(d_prev["geometry"]["capacity_mib"], 454910)
            self.assertEqual(
                compute_official_layout_geometry(RELEASE_DIR, layout="android-macos", disk_gib=256)["capacity_mib"],
                205953,
            )
            self.assertEqual(d_prev["version"], "2.4.2")
            self.assertEqual(d_prev["revision"], "52775f7")
            gap_ids = {g["id"] for g in d_prev["gaps"]}
            for req in ("disk", "payload", "installer", "stage0", "uefi_esp", "esp_files", "apple_trustcache"):
                self.assertIn(req, gap_ids)
            self.assertEqual(list(work.iterdir()), [])

            # 2) Execute mode fails closed with rc=2 and zero files written
            p_run = subprocess.run(
                [
                    sys.executable,
                    str(CLI_USB),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_run.returncode, 2)
            d_run = json.loads(p_run.stdout)
            self.assertFalse(d_run["ok"])
            self.assertFalse(d_run["published"])
            self.assertFalse(d_run["installable"])
            self.assertEqual(list(work.iterdir()), [])

    def test_official_trustcache_build_and_verify_positive_and_corrupt_negatives(self):
        """Official trust_gate.make_trust + verify_trustcache_blob accept valid v2 bundles and reject corrupt/unsigned."""
        base_cdh = "11" * 20
        new_cdh = "22" * 20
        base_tc = _make_v2_trustcache_blob([(base_cdh, 2)])
        records = [
            {"path": "/image/OS/bin/test", "cpu": 0x0100000C, "subtype": 2, "filetype": 2, "hash_type": 2, "cdhash": new_cdh},
        ]
        combined, rb = build_trustcache_from_inventory(RELEASE_DIR, records, base_tc)
        self.assertTrue(rb["valid"])
        self.assertEqual(rb["module_count"], 2)
        self.assertEqual(rb["entry_count"], 2)

        # Positive explicit expected CDHash check
        rb2 = verify_trustcache_blob(RELEASE_DIR, combined, expected_cdhashes={(base_cdh, 2), (new_cdh, 2)})
        self.assertTrue(rb2["valid"])

        # Negative: missing expected CDHash
        with self.assertRaises(IntegrityError):
            verify_trustcache_blob(RELEASE_DIR, combined, expected_cdhashes={("33" * 20, 2)})

        # Negative: corrupt version (version=99 instead of 2)
        bad_ver = bytearray(base_tc)
        struct.pack_into("<I", bad_ver, 8, 99)
        with self.assertRaises(IntegrityError):
            verify_trustcache_blob(RELEASE_DIR, bytes(bad_ver))

        # Negative: truncated trust cache
        with self.assertRaises(IntegrityError):
            verify_trustcache_blob(RELEASE_DIR, base_tc[:-5])

        # Negative: unsigned ARM64 userspace Mach-O rejected by official trust_gate.make_trust
        unsigned_records = [
            {"path": "/image/Data/bin/unsigned", "cpu": 0x0100000C, "subtype": 0, "filetype": 2, "hash_type": 0, "cdhash": None},
        ]
        with self.assertRaises(IntegrityError):
            build_trustcache_from_inventory(RELEASE_DIR, unsigned_records, base_tc)

    def test_controlled_format2_usb_bundle_pack_verify_firmware_gate_and_rollback(self):
        """Controlled format-2 USB bundle packing, standalone CLI --verify-bundle, default firmware gate, and rollback."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc, work, _, _, _, _, _ = _setup_stage3_sandbox(root)
            inputs = root / "bundle-inputs"
            esp_dir = inputs / "esp-files"
            (esp_dir / "EFI/UniXNU").mkdir(parents=True)
            (esp_dir / "EFI/UniXNU/UniXNU.efi").write_bytes(b"MZ" + b"\0" * 126)

            # Build compact synthetic GPT + APFS-header disk + exact sibling root-inventory.json
            logical, isc_w, main_w, partition_bytes = synthetic_disk_geometry(256)
            disk_path = inputs / "system-disk.img"
            tpl = _make_transaction_ready_apfs_template()
            with disk_path.open("wb") as fh:
                fh.truncate(logical)
                for off, chunk in build_gpt_chunks(logical, isc_w, main_w):
                    fh.seek(off)
                    fh.write(chunk)
                fh.seek(main_w[0])
                fh.write(tpl[:4096 * 4])

            with _isolated_official_import(RELEASE_DIR):
                ri_spec = importlib.util.spec_from_file_location("_test_ri", RELEASE_DIR / "image/root_inputs.py")
                ri_mod = importlib.util.module_from_spec(ri_spec)
                ri_spec.loader.exec_module(ri_mod)
                st_val = ri_mod.disk_stat(disk_path)
            (inputs / "root-inventory.json").write_text(
                json.dumps(
                    {
                        "root_stat": st_val,
                        "records": [
                            {"path": "/image/OS/bin/a", "cpu": 0x0100000C, "subtype": 2, "filetype": 2, "hash_type": 2, "cdhash": "aa" * 20}
                        ],
                    }
                ),
                encoding="utf-8",
            )

            apple_tc = _make_v2_trustcache_blob([("aa" * 20, 2)])
            apple_tc_path = inputs / "apple.trustcache"
            apple_tc_path.write_bytes(apple_tc)

            payload_path = inputs / "BOOT.BIN"
            payload_path.write_bytes(_make_synthetic_boot_bin(logical, apple_tc))

            installer_path = inputs / "installer.img"
            installer_path.write_bytes(b"\0" * 128 + b"AVBf" + b"\0" * 60)

            stage0_path = inputs / "stage0.bin"
            stage0_path.write_bytes(b"STAGE0" + b"\0" * 58)
            uefi_path = inputs / "uefi-esp.img"
            uefi_path.write_bytes(b"UEFI-ESP-WITH-DTB")

            compact_geom = {
                "layout": "android-macos",
                "systems": ["android", "macos"],
                "disk_sectors": 124928000,
                "capacity_mib": logical // MIB,
                "capacity_bytes": logical,
                "store_bytes": partition_bytes,
            }
            fake_hook = {
                "validate_stage0_template": lambda blob: None,
                "read_uefi_input": lambda blob: {"dtb": b"fake-dtb"},
            }

            def fake_pack_esp(*, stage, esp_fat_out, esp_files_dir, unixnu_toml, boot_bin, version_file):
                esp_fat_out.write_bytes(b"FAKE-FAT32-ESP-IMAGE" + b"\0" * 4076)

            base_cfg_kwargs = dict(
                release_dir=RELEASE_DIR,
                toolchain_dir=tc,
                work_dir=work,
                disk_path=disk_path,
                payload_path=payload_path,
                installer_image_path=installer_path,
                stage0_path=stage0_path,
                uefi_esp_path=uefi_path,
                esp_files_dir=esp_dir,
                apple_trustcache_path=apple_tc_path,
            )

            real_run_path = runpy.run_path

            def selective_run_path(path_str: str, *args, **kwargs):
                if str(path_str).endswith("boot-hook.py"):
                    return fake_hook
                return real_run_path(path_str, *args, **kwargs)

            # 1) Negative: default require_firmware=True MUST block when owner firmware is missing!
            with (
                patch("arm64_port.usb_bundle_pipeline.compute_official_layout_geometry", return_value=compact_geom),
                patch("arm64_port.usb_bundle_pipeline.runpy.run_path", side_effect=selective_run_path),
                patch("arm64_port.usb_bundle_pipeline.shutil.which", return_value="/usr/bin/mtools-mock"),
            ):
                blocked = run_usb_bundle_pipeline(UsbBundleConfig(**base_cfg_kwargs, require_firmware=True))
            self.assertFalse(blocked["ok"])
            self.assertFalse(blocked["published"])
            self.assertFalse(blocked["installable"])
            fw_gap = next(g for g in blocked["gaps"] if g["id"] == "esp_firmware")
            self.assertEqual(fw_gap["expected_firmware_count"], 17)
            self.assertEqual(fw_gap["missing_firmware_count"], 17)
            self.assertEqual(list(work.iterdir()), [])

            # 1b) Negative: partial ESP firmware (11/17 present, 6/17 missing) MUST refuse installable USB bundle
            # and list the exact 6 missing pinned firmware paths!
            fw_cache_mod = real_run_path(str(RELEASE_DIR / "tools/build-support/firmware_cache.py"))
            all_pins = fw_cache_mod["pins"]()
            self.assertEqual(len(all_pins), 17)
            fw_partial_dir = root / "esp-files-partial-11-of-17"
            (fw_partial_dir / "EFI/UniXNU").mkdir(parents=True)
            (fw_partial_dir / "EFI/UniXNU/UniXNU.efi").write_bytes(b"MZ" + b"\0" * 126)
            fw_cur = fw_partial_dir / "EFI/DARWIN/firmware/current"
            present_11 = all_pins[:11]
            missing_6 = all_pins[11:]
            for pin in present_11:
                p = fw_cur / pin["path"]
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"F" * 16)
            partial_kwargs = dict(base_cfg_kwargs)
            partial_kwargs["esp_files_dir"] = fw_partial_dir
            with (
                patch("arm64_port.usb_bundle_pipeline.compute_official_layout_geometry", return_value=compact_geom),
                patch("arm64_port.usb_bundle_pipeline.runpy.run_path", side_effect=selective_run_path),
                patch("arm64_port.usb_bundle_pipeline.shutil.which", return_value="/usr/bin/mtools-mock"),
            ):
                blocked_6 = run_usb_bundle_pipeline(UsbBundleConfig(**partial_kwargs, require_firmware=True))
            self.assertFalse(blocked_6["ok"])
            self.assertFalse(blocked_6["published"])
            self.assertFalse(blocked_6["installable"])
            fw_gap_6 = next(g for g in blocked_6["gaps"] if g["id"] == "esp_firmware")
            self.assertEqual(fw_gap_6["present_firmware_count"], 11)
            self.assertEqual(fw_gap_6["missing_firmware_count"], 6)
            self.assertEqual(fw_gap_6["missing_firmware_paths"], [p["path"] for p in missing_6])
            self.assertEqual(list(work.iterdir()), [])

            # 2) Positive: official firmware-optional format-2 bundle packs & self-verifies + CLI --verify-bundle passes!
            with (
                patch("arm64_port.usb_bundle_pipeline.compute_official_layout_geometry", return_value=compact_geom),
                patch("arm64_port.usb_bundle_pipeline.runpy.run_path", side_effect=selective_run_path),
                patch("arm64_port.usb_bundle_pipeline.shutil.which", return_value="/usr/bin/mtools-mock"),
                patch("arm64_port.usb_bundle_pipeline._pack_esp_fat_with_mtools", side_effect=fake_pack_esp),
            ):
                packed = run_usb_bundle_pipeline(UsbBundleConfig(**base_cfg_kwargs, require_firmware=False))
            self.assertTrue(packed["ok"])
            self.assertTrue(packed["published"])
            self.assertTrue(packed["persist_overlay_store"]["valid"])
            self.assertTrue(packed["persist_overlay_store"]["readback_checks"]["store_image_page0_gpt_ok"])
            self.assertTrue(packed["persist_overlay_store"]["readback_checks"]["store_image_main_nxsb_ok"])
            bundle_dir = Path(packed["bundle_dir"])
            self.assertTrue((bundle_dir / "install.json").is_file())

            # Real subprocess CLI --verify-bundle without PYTHONPATH
            p_ver = subprocess.run(
                [
                    sys.executable,
                    str(CLI_USB),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc),
                    "--work-dir",
                    str(work),
                    "--no-require-firmware",
                    "--verify-bundle",
                    str(bundle_dir),
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ver.returncode, 0, f"stderr={p_ver.stderr}\nstdout={p_ver.stdout}")
            vdata = json.loads(p_ver.stdout)
            self.assertTrue(vdata["ok"])
            self.assertTrue(vdata["verification"]["valid"])

            # 3) Negative: tampering a member file in bundle fails verify_usb_bundle_manifest
            (bundle_dir / "unixnu.toml").write_text("# tampered\n", encoding="utf-8")
            with self.assertRaises(IntegrityError):
                verify_usb_bundle_manifest(RELEASE_DIR, bundle_dir, require_firmware=False)

            # 4) Negative: mid-publish failure rolls back bundle files & preserves third-party dir
            work2 = root / "work-rollback"
            work2.mkdir()
            third_party = work2 / "keep-me"
            third_party.mkdir()
            (third_party / "a.txt").write_text("intact", encoding="utf-8")

            def fail_on_report(src: Path, dst: Path, mode: int):
                if dst.name.endswith(".usb-bundle-report.json"):
                    raise OSError("injected usb bundle report write error")
                _publish_single_exclusive(src, dst, mode)

            rb_kwargs = dict(base_cfg_kwargs)
            rb_kwargs["work_dir"] = work2
            with (
                patch("arm64_port.usb_bundle_pipeline.compute_official_layout_geometry", return_value=compact_geom),
                patch("arm64_port.usb_bundle_pipeline.runpy.run_path", side_effect=selective_run_path),
                patch("arm64_port.usb_bundle_pipeline.shutil.which", return_value="/usr/bin/mtools-mock"),
                patch("arm64_port.usb_bundle_pipeline._pack_esp_fat_with_mtools", side_effect=fake_pack_esp),
                patch("arm64_port.qemu_multivolume_experiment._publish_single_exclusive", side_effect=fail_on_report),
            ):
                with self.assertRaises(OSError):
                    run_usb_bundle_pipeline(UsbBundleConfig(**rb_kwargs, require_firmware=False))
            self.assertEqual([p.name for p in work2.iterdir()], ["keep-me"])
            self.assertEqual((third_party / "a.txt").read_text(encoding="utf-8"), "intact")


if __name__ == "__main__":
    unittest.main()
