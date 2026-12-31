# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 2 Step 2 positive and negative tests for ARM64 Multi-Volume (Data vol=1, Preboot vol=2 + Project vol=0)
File-Tree & Full Metadata TCG Isolated Verification.

Runs purely in unprivileged userland with zero real QEMU launch, zero VM, zero root,
zero host mount, and zero host kernel module loading.
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
CLI_MV = PORT_ROOT / "scripts/apfs-multivolume-experiment.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.apfs_backend import ROLES  # noqa: E402
from arm64_port.native_toolchain import BuildConfig, build_native_toolchain  # noqa: E402
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.qemu_apfs_experiment import create_guest_manifest  # noqa: E402
from arm64_port.qemu_multivolume_experiment import (  # noqa: E402
    APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE,
    DirSpec,
    FileSpec,
    HardlinkSpec,
    MultiVolumeConfig,
    OFFICIAL_DATA_UUID,
    OFFICIAL_PROJECT_UUID,
    SymlinkSpec,
    VolumeTreeSpec,
    ZERO_UUID,
    _publish_single_exclusive,
    default_multivolume_specs,
    load_official_volume_uuids,
    run_multivolume_experiment,
    validate_disjoint_fresh_outputs,
    validate_multivolume_container_layout,
    validate_multivolume_qemu_argv,
    validate_volume_tree_specs,
    verify_multivolume_ro_console,
)
from arm64_port.security import (  # noqa: E402
    IntegrityError,
    SecurityBoundaryError,
    inspect_binary_header,
    sha256_file,
)
from test_apfs_backend import FIXTURE_FAIL_C  # noqa: E402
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


def _synthesize_matching_ro_console(
    specs: tuple[VolumeTreeSpec, ...],
    *,
    mutate: dict[str, object] | None = None,
) -> str:
    """Synthesize a complete RO guest console output matching SPECS, with optional single-dimension fault injection."""
    mutate = mutate or {}
    lines = [
        "STAGE2-MV-EVENT ROLE ro-verify-guest",
        "STAGE2-MV-EVENT KERNEL 7.0.0-56-generic aarch64",
        "STAGE2-MV-EVENT APFS_MODULE_VERSION 03187127",
        "STAGE2-MV-EVENT DEVICES main=/dev/vda project=/dev/vdb",
        mutate.get("block_ro_line", "STAGE2-MV-EVENT BLOCK_RO main=1 project=1"),
    ]
    if mutate.get("pollute_vol0"):
        lines.append("STAGE2-MV-ENTRY system_placeholder|leaked.txt|file|644|0|0|1|9001|" + ("a" * 64))

    next_inode = 100
    for spec in specs:
        hardlink_counts: dict[str, int] = {f.path: 1 for f in spec.files}
        for h in spec.hardlinks:
            hardlink_counts[h.target_path] += 1

        file_inodes: dict[str, int] = {}
        file_shas: dict[str, str] = {}

        for d in spec.dirs:
            next_inode += 1
            mode = oct(d.mode)[2:]
            uid, gid = d.uid, d.gid
            if mutate.get("bad_dir_mode") == (spec.key, d.path):
                mode = "777"
            if mutate.get("bad_dir_owner") == (spec.key, d.path):
                uid, gid = 999, 999
            lines.append(f"STAGE2-MV-ENTRY {spec.key}|{d.path}|dir|{mode}|{uid}|{gid}|2|{next_inode}|-")

        for f in spec.files:
            if mutate.get("drop_file") == (spec.key, f.path):
                continue
            next_inode += 1
            file_inodes[f.path] = next_inode
            sha = f.sha256
            if mutate.get("bad_content") == (spec.key, f.path):
                sha = "0" * 64
            file_shas[f.path] = sha
            mode = oct(f.mode)[2:]
            uid, gid = f.uid, f.gid
            if mutate.get("bad_file_mode") == (spec.key, f.path):
                mode = "666"
            if mutate.get("bad_file_owner") == (spec.key, f.path):
                uid, gid = 1000, 1000
            nlink = hardlink_counts[f.path]
            lines.append(f"STAGE2-MV-ENTRY {spec.key}|{f.path}|file|{mode}|{uid}|{gid}|{nlink}|{next_inode}|{sha}")

        for s in spec.symlinks:
            next_inode += 1
            tgt = s.target
            if mutate.get("bad_symlink_target") == (spec.key, s.path):
                tgt = "wrong/target.txt"
            lines.append(f"STAGE2-MV-ENTRY {spec.key}|{s.path}|symlink|777|{s.uid}|{s.gid}|1|{next_inode}|{tgt}")

        for h in spec.hardlinks:
            ino = file_inodes[h.target_path]
            nlink = hardlink_counts[h.target_path]
            if mutate.get("split_hardlink_inode") == (spec.key, h.path):
                next_inode += 1
                ino = next_inode
                nlink = 1
            sha = file_shas[h.target_path]
            orig = next(f for f in spec.files if f.path == h.target_path)
            lines.append(
                f"STAGE2-MV-ENTRY {spec.key}|{h.path}|file|{oct(orig.mode)[2:]}|{orig.uid}|{orig.gid}|{nlink}|{ino}|{sha}"
            )

        if mutate.get("extra_file") == spec.key:
            next_inode += 1
            lines.append(f"STAGE2-MV-ENTRY {spec.key}|unexpected-extra.txt|file|644|0|0|1|{next_inode}|{'f' * 64}")
        if mutate.get("bleed_sentinel") == spec.key:
            next_inode += 1
            other_sentinel = next(s.sentinel_path for s in specs if s.key != spec.key)
            lines.append(f"STAGE2-MV-ENTRY {spec.key}|{other_sentinel}|file|644|0|0|1|{next_inode}|{'e' * 64}")

        lines.append(f"STAGE2-MV-EVENT SCANNED {spec.key} vol={spec.vol_index}")

    lines.append("STAGE2-MV-RO-STATUS OK volumes=system_placeholder,data,preboot,project")
    return "\n".join(lines) + "\n"


class Stage2MultiVolumeExperimentTests(unittest.TestCase):
    def _setup_fixture(self, tmp_path: Path, *, apfsck_src: str = ISC_FIXTURE_APFSCK_C) -> dict[str, Path]:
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

        # Use real transaction-ready APFS template so official apfs-add-volumes.py executes end-to-end!
        template_path = tmp_path / "tx-template.bin"
        template_path.write_bytes(_make_transaction_ready_apfs_template())
        mkapfs_bin = _compile_c(
            ISC_FIXTURE_MKAPFS_C.replace("__TEMPLATE_PATH__", str(template_path)),
            tc_dir / "bin/mkapfs",
        )
        apfsck_bin = _compile_c(apfsck_src, tc_dir / "bin/apfsck")

        ko_path = tc_dir / "modules/apfs.ko"
        ko_path.parent.mkdir(parents=True, exist_ok=True)
        ko_bytes = _make_elf64_aarch64_ko_with_modinfo(
            "7.0.0-56-generic SMP preempt mod_unload aarch64",
            extra_markers=b"trusted.apfs.archive_flags\0" + pins.linux_apfs_rw.short_commit.encode("ascii") + b"\0",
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

        kernel_path = guest_dir / "Image-7.0.0-56-generic"
        kernel_path.write_bytes(_make_raw_arm64_kernel("7.0.0-56-generic"))
        busybox_path = guest_dir / "busybox-static-aarch64"
        busybox_path.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(busybox_path, 0o755)
        qemu_bin = guest_dir / "qemu-system-aarch64"
        qemu_bin.write_bytes(_make_static_elf64_aarch64_exec(dynamic=False))
        os.chmod(qemu_bin, 0o755)

        return {
            "tc_dir": tc_dir,
            "work_dir": work_dir,
            "kernel": kernel_path,
            "busybox": busybox_path,
            "apfs_ko": ko_path,
            "qemu_bin": qemu_bin,
            "qemu_lib_dir": qemu_lib_dir,
        }

    # ---------------- POSITIVE TESTS ----------------

    def test_cli_multivolume_preview_only_without_pythonpath_is_pure_json(self):
        clean_env = _clean_env_without_pythonpath()
        self.assertNotIn("PYTHONPATH", clean_env)
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
            res = subprocess.run(
                [
                    sys.executable,
                    str(CLI_MV),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(env_paths["tc_dir"]),
                    "--work-dir",
                    str(env_paths["work_dir"]),
                    "--kernel",
                    str(env_paths["kernel"]),
                    "--kernel-sha256",
                    sha256_file(env_paths["kernel"]),
                    "--busybox",
                    str(env_paths["busybox"]),
                    "--busybox-sha256",
                    sha256_file(env_paths["busybox"]),
                    "--qemu-bin",
                    str(env_paths["qemu_bin"]),
                    "--qemu-lib-dir",
                    str(env_paths["qemu_lib_dir"]),
                    "--main-output",
                    "mv/main-volumes.img",
                    "--project-output",
                    "mv/project.img",
                    "--preview-only",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(res.stdout.lstrip().startswith("{"))
            data = json.loads(res.stdout)
            self.assertEqual(data["mode"], "preview_only")
            self.assertIs(data["qemu_executed"], False)
            self.assertIs(data["published"], False)
            self.assertEqual(data["qemu_env"]["LD_LIBRARY_PATH"], str(env_paths["qemu_lib_dir"].resolve()))

            # Official volume indices & gap transparency
            main_vols = data["volume_layout"]["main_container"]["volumes"]
            self.assertEqual([(v["index"], v["name"]) for v in main_vols], [(0, "SystemPlaceholder"), (1, "Data"), (2, "Preboot")])
            proj_vols = data["volume_layout"]["project_container"]["volumes"]
            self.assertEqual([(v["index"], v["name"]) for v in proj_vols], [(0, "Project")])
            self.assertGreaterEqual(len(data["volume_layout"]["gap_vs_official_macos_assembly"]), 3)

            # Dual guest commands with readonly=off / readonly=on and TCG flags
            w_cmd = data["write_guest"]["qemu_command"]
            r_cmd = data["ro_verify_guest"]["qemu_command"]
            w_drives = [w_cmd[i + 1] for i in range(len(w_cmd) - 1) if w_cmd[i] == "-drive"]
            r_drives = [r_cmd[i + 1] for i in range(len(r_cmd) - 1) if r_cmd[i] == "-drive"]
            self.assertEqual(len(w_drives), 2)
            self.assertEqual(len(r_drives), 2)
            self.assertTrue(all("readonly=off" in d for d in w_drives))
            self.assertTrue(all("readonly=on" in d for d in r_drives))
            self.assertEqual(r_cmd[r_cmd.index("-machine") + 1], "virt,accel=tcg")
            self.assertFalse((env_paths["work_dir"] / "mv/main-volumes.img").exists())

    def test_controlled_multivolume_e2e_verifies_all_metadata_and_publishes_atomically(self):
        specs = default_multivolume_specs()
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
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

            write_out = (
                "STAGE2-MV-EVENT ROLE write-guest\n"
                "STAGE2-MV-EVENT APFS_MODULE_VERSION 03187127\n"
                "STAGE2-MV-EVENT WRITTEN data vol=1\n"
                "STAGE2-MV-EVENT WRITTEN preboot vol=2\n"
                "STAGE2-MV-EVENT WRITTEN project vol=0\n"
                "STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n"
            ).encode("utf-8")
            ro_out = _synthesize_matching_ro_console(specs).encode("utf-8")

            calls: list[list[str]] = []

            def fake_qemu(argv, cwd, timeout, extra_env=None):
                calls.append(list(argv))
                drive0 = argv[argv.index("-drive") + 1]
                return subprocess.CompletedProcess(argv, 0, stdout=(write_out if "readonly=off" in drive0 else ro_out), stderr=b"")

            cfg = MultiVolumeConfig(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]),
                main_output_rel="out/main-volumes.img",
                project_output_rel="out/project.img",
                main_size_mib=128,
                project_size_mib=64,
                preview_only=False,
            )
            with patch("arm64_port.qemu_multivolume_experiment._execute_multivolume_qemu", side_effect=fake_qemu):
                report = run_multivolume_experiment(cfg, specs=specs)

            self.assertEqual(len(calls), 2)
            self.assertTrue(report["published"])
            self.assertTrue(report["ro_sha256_invariant"])
            self.assertEqual(report["main_sha256_before_ro"], report["main_sha256_after_ro"])
            self.assertEqual(report["project_sha256_before_ro"], report["project_sha256_after_ro"])
            self.assertTrue(report["ro_guest_result"]["system_placeholder_untouched"])
            self.assertTrue(report["ro_guest_result"]["cross_volume_isolation_verified"])
            self.assertTrue(report["host_apfsck"]["main"]["passed"])
            self.assertTrue(report["host_apfsck"]["project"]["passed"])
            self.assertTrue((env_paths["work_dir"] / "out/main-volumes.img").is_file())
            self.assertTrue((env_paths["work_dir"] / "out/project.img").is_file())
            self.assertTrue((env_paths["work_dir"] / "out/main-volumes.img.multivolume-report.json").is_file())

    # ---------------- EXPLICIT NEGATIVE TESTS ----------------

    def test_neg_spoofed_same_name_empty_volumes_and_wrong_indices_rejected(self):
        official_uuids = load_official_volume_uuids(RELEASE_DIR)
        # 1) Three same-name empty volumes spoofing layout
        spoofed_main = {
            "volumes": [
                {"index": 0, "name": "Empty", "role": 0, "uuid": ZERO_UUID, "group": ZERO_UUID, "features": 0},
                {"index": 1, "name": "Empty", "role": 0, "uuid": ZERO_UUID, "group": ZERO_UUID, "features": 0},
                {"index": 2, "name": "Empty", "role": 0, "uuid": ZERO_UUID, "group": ZERO_UUID, "features": 0},
            ]
        }
        valid_proj = {
            "volumes": [
                {"index": 0, "name": "Project", "role": 0, "uuid": official_uuids["Project"], "group": ZERO_UUID, "features": 0}
            ]
        }
        with self.assertRaises(IntegrityError):
            validate_multivolume_container_layout(spoofed_main, valid_proj, expected_uuids=official_uuids)

        # 2) Swapped indices (Data at vol=0 instead of vol=1)
        swapped_main = {
            "volumes": [
                {"index": 0, "name": "Data", "role": ROLES["D"], "uuid": official_uuids["Data"], "group": official_uuids["Data"], "features": APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE},
                {"index": 1, "name": "Preboot", "role": ROLES["B"], "uuid": official_uuids["Preboot"], "group": ZERO_UUID, "features": 0},
                {"index": 2, "name": "SystemPlaceholder", "role": ROLES["S"], "uuid": ZERO_UUID, "group": official_uuids["Data"], "features": APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE},
            ]
        }
        with self.assertRaises(IntegrityError):
            validate_multivolume_container_layout(swapped_main, valid_proj, expected_uuids=official_uuids)

    def test_neg_missing_preboot_uuid_wrong_board_uuids_and_broken_data_system_group_rejected(self):
        # 1) Missing board.toml or missing owner-preboot-uuid MUST fail (zero guessing/fallback)
        with tempfile.TemporaryDirectory() as tmp:
            fake_release = Path(tmp) / "fake-release"
            (fake_release / "boards/piano").mkdir(parents=True)
            with self.assertRaises(IntegrityError):
                load_official_volume_uuids(fake_release)

            (fake_release / "boards/piano/board.toml").write_text("[adt.chosen.string]\nother = 'x'\n", encoding="utf-8")
            with self.assertRaisesRegex(IntegrityError, "owner-preboot-uuid"):
                load_official_volume_uuids(fake_release)

        # 2) Wrong Data/Preboot/Project UUID or broken/missing Data+System volume group rejected
        official = load_official_volume_uuids(RELEASE_DIR)
        wrong_uuid = "11111111-2222-4333-8444-555555555555"

        def make_valid_pair():
            main_info = {
                "volumes": [
                    {
                        "index": 0, "name": "SystemPlaceholder", "role": ROLES["S"],
                        "uuid": "A1B2C3D4-1111-4222-8333-444455556666",
                        "group": official["Data"], "features": APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE,
                    },
                    {
                        "index": 1, "name": "Data", "role": ROLES["D"],
                        "uuid": official["Data"],
                        "group": official["Data"], "features": APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE,
                    },
                    {
                        "index": 2, "name": "Preboot", "role": ROLES["B"],
                        "uuid": official["Preboot"],
                        "group": ZERO_UUID, "features": 0,
                    },
                ]
            }
            proj_info = {
                "volumes": [
                    {"index": 0, "name": "Project", "role": 0, "uuid": official["Project"], "group": ZERO_UUID, "features": 0}
                ]
            }
            return main_info, proj_info

        # Sanity: valid pair passes
        m0, p0 = make_valid_pair()
        validate_multivolume_container_layout(m0, p0, expected_uuids=official)

        faults = [
            ("wrong-data-uuid", lambda m, p: m["volumes"][1].__setitem__("uuid", wrong_uuid)),
            ("wrong-preboot-uuid", lambda m, p: m["volumes"][2].__setitem__("uuid", wrong_uuid)),
            ("wrong-project-uuid", lambda m, p: p["volumes"][0].__setitem__("uuid", wrong_uuid)),
            ("missing-system-volgrp-flag", lambda m, p: m["volumes"][0].__setitem__("features", 0)),
            ("missing-data-volgrp-flag", lambda m, p: m["volumes"][1].__setitem__("features", 0)),
            ("system-group-mismatch", lambda m, p: m["volumes"][0].__setitem__("group", wrong_uuid)),
            ("data-group-zero", lambda m, p: m["volumes"][1].__setitem__("group", ZERO_UUID)),
            ("preboot-unexpected-group", lambda m, p: m["volumes"][2].__setitem__("group", official["Data"])),
        ]
        for label, mutate_fn in faults:
            with self.subTest(fault=label):
                m, p = make_valid_pair()
                mutate_fn(m, p)
                with self.assertRaises(IntegrityError):
                    validate_multivolume_container_layout(m, p, expected_uuids=official)

    def test_neg_five_output_paths_precheck_blocks_dir_collision_duplicates_and_parent_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )
            gm = Path(locked["guest_manifest"])

            # 1) Pre-existing empty dir occupying report JSON path -> rejected BEFORE running, dir preserved!
            blocking_report_dir = env_paths["work_dir"] / "main-volumes.img.multivolume-report.json"
            blocking_report_dir.mkdir(parents=True)
            with self.assertRaises(SecurityBoundaryError):
                run_multivolume_experiment(
                    MultiVolumeConfig(
                        release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                        guest_manifest=gm, main_output_rel="main-volumes.img", project_output_rel="project.img",
                        preview_only=False,
                    )
                )
            self.assertTrue(blocking_report_dir.is_dir())
            self.assertFalse((env_paths["work_dir"] / "main-volumes.img").exists())
            self.assertFalse((env_paths["work_dir"] / "project.img").exists())
            self.assertFalse((env_paths["work_dir"] / "main-volumes.img.guest-write-console.log").exists())
            self.assertFalse((env_paths["work_dir"] / "main-volumes.img.guest-ro-console.log").exists())

            # 2) Pre-existing dangling symlink occupying write-log path -> rejected, symlink preserved!
            dangling = env_paths["work_dir"] / "m2.img.guest-write-console.log"
            dangling.symlink_to(env_paths["work_dir"] / "nonexistent-target")
            with self.assertRaises(SecurityBoundaryError):
                run_multivolume_experiment(
                    MultiVolumeConfig(
                        release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                        guest_manifest=gm, main_output_rel="m2.img", project_output_rel="p2.img", preview_only=True,
                    )
                )
            self.assertTrue(dangling.is_symlink())

            # 3) Duplicate output path (project_output collides with main report path)
            with self.assertRaises(SecurityBoundaryError):
                run_multivolume_experiment(
                    MultiVolumeConfig(
                        release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                        guest_manifest=gm, main_output_rel="m3.img",
                        project_output_rel="m3.img.multivolume-report.json", preview_only=True,
                    )
                )

            # 4) Parent/child nested output paths (main="nested", project="nested/project.img")
            with self.assertRaises(SecurityBoundaryError):
                run_multivolume_experiment(
                    MultiVolumeConfig(
                        release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                        guest_manifest=gm, main_output_rel="nested", project_output_rel="nested/project.img",
                        preview_only=True,
                    )
                )

    def test_neg_mid_publish_failure_rolls_back_all_partial_artifacts_preserving_third_party(self):
        """Inject failure on the 5th published file (report JSON) after first 4 files published; assert exact rollback."""
        specs = default_multivolume_specs()
        write_ok = (
            "STAGE2-MV-EVENT ROLE write-guest\n"
            "STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n"
        ).encode("utf-8")
        ro_ok = _synthesize_matching_ro_console(specs).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )

            # Create pre-existing third-party file and directory that MUST survive rollback untouched
            out_dir = env_paths["work_dir"] / "pub"
            out_dir.mkdir(parents=True)
            third_party_file = out_dir / "keep-third-party.txt"
            third_party_file.write_text("do-not-delete\n", encoding="utf-8")
            third_party_dir = out_dir / "keep-third-party-dir"
            third_party_dir.mkdir()

            def fake_qemu(argv, cwd, timeout, extra_env=None):
                drive0 = argv[argv.index("-drive") + 1]
                return subprocess.CompletedProcess(
                    argv, 0, stdout=(write_ok if "readonly=off" in drive0 else ro_ok), stderr=b""
                )

            publish_count = 0

            def failing_on_fifth(src: Path, dst: Path, mode: int) -> None:
                nonlocal publish_count
                publish_count += 1
                if publish_count == 5:
                    # Simulate directory appearing mid-publish at report path (IsADirectoryError)
                    dst.mkdir(parents=True, exist_ok=True)
                    raise IsADirectoryError(f"Simulated mid-publish directory conflict at {dst}")
                _publish_single_exclusive(src, dst, mode)

            cfg = MultiVolumeConfig(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]),
                main_output_rel="pub/main-volumes.img",
                project_output_rel="pub/project.img",
                main_size_mib=128,
                project_size_mib=64,
                preview_only=False,
            )
            with patch("arm64_port.qemu_multivolume_experiment._execute_multivolume_qemu", side_effect=fake_qemu), \
                 patch("arm64_port.qemu_multivolume_experiment._publish_single_exclusive", side_effect=failing_on_fifth):
                with self.assertRaises(IsADirectoryError):
                    run_multivolume_experiment(cfg, specs=specs)

            self.assertEqual(publish_count, 5)
            # All 4 partially published files MUST be rolled back cleanly!
            self.assertFalse((out_dir / "main-volumes.img").exists())
            self.assertFalse((out_dir / "project.img").exists())
            self.assertFalse((out_dir / "main-volumes.img.guest-write-console.log").exists())
            self.assertFalse((out_dir / "main-volumes.img.guest-ro-console.log").exists())
            # Simulated conflicting directory & third-party files MUST NOT be deleted!
            self.assertTrue((out_dir / "main-volumes.img.multivolume-report.json").is_dir())
            self.assertEqual(third_party_file.read_text(encoding="utf-8"), "do-not-delete\n")
            self.assertTrue(third_party_dir.is_dir())

    def test_neg_traversal_symlink_escape_and_cross_volume_hardlink_rejected(self):
        data, preboot, project = default_multivolume_specs()

        # 1) File path traversal `..`
        bad_file_spec = VolumeTreeSpec(
            key=data.key, container=data.container, vol_index=data.vol_index,
            volume_name=data.volume_name, expected_role=data.expected_role, sentinel_path=data.sentinel_path,
            dirs=data.dirs,
            files=data.files + (FileSpec("../escape.txt", b"x", 0o644, 0, 0),),
            symlinks=data.symlinks, hardlinks=data.hardlinks,
        )
        with self.assertRaises(SecurityBoundaryError):
            validate_volume_tree_specs((bad_file_spec, preboot, project))

        # 2) Absolute symlink target
        bad_abs_sym = VolumeTreeSpec(
            key=data.key, container=data.container, vol_index=data.vol_index,
            volume_name=data.volume_name, expected_role=data.expected_role, sentinel_path=data.sentinel_path,
            dirs=data.dirs, files=data.files,
            symlinks=data.symlinks + (SymlinkSpec("Users/synthetic/bad-abs", "/etc/passwd", 0, 0),),
            hardlinks=data.hardlinks,
        )
        with self.assertRaises(SecurityBoundaryError):
            validate_volume_tree_specs((bad_abs_sym, preboot, project))

        # 3) Relative symlink escaping volume root (`../../../../etc/passwd`)
        bad_esc_sym = VolumeTreeSpec(
            key=data.key, container=data.container, vol_index=data.vol_index,
            volume_name=data.volume_name, expected_role=data.expected_role, sentinel_path=data.sentinel_path,
            dirs=data.dirs, files=data.files,
            symlinks=data.symlinks + (SymlinkSpec("Users/synthetic/bad-esc", "../../../escape", 0, 0),),
            hardlinks=data.hardlinks,
        )
        with self.assertRaises(SecurityBoundaryError):
            validate_volume_tree_specs((bad_esc_sym, preboot, project))

        # 4) Hardlink targeting another volume's file (not present in this volume)
        bad_hl = VolumeTreeSpec(
            key=data.key, container=data.container, vol_index=data.vol_index,
            volume_name=data.volume_name, expected_role=data.expected_role, sentinel_path=data.sentinel_path,
            dirs=data.dirs, files=data.files, symlinks=data.symlinks,
            hardlinks=data.hardlinks + (HardlinkSpec("Users/synthetic/cross-hl", "opt/piano/share/notice.txt"),),
        )
        with self.assertRaises(SecurityBoundaryError):
            validate_volume_tree_specs((bad_hl, preboot, project))

    def test_neg_existing_output_dev_and_sensitive_paths_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR,
                toolchain_dir=env_paths["tc_dir"],
                work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"],
                busybox_path=env_paths["busybox"],
                qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )
            gm = Path(locked["guest_manifest"])

            # Existing output file refused
            (env_paths["work_dir"] / "existing.img").write_bytes(b"keep-me")
            with self.assertRaises(SecurityBoundaryError):
                run_multivolume_experiment(
                    MultiVolumeConfig(
                        release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                        guest_manifest=gm, main_output_rel="existing.img", project_output_rel="proj.img", preview_only=True,
                    )
                )

            # /dev/* and sensitive paths refused
            for bad_main, bad_proj in (
                ("/dev/sda1", "proj.img"),
                ("main.img", "/dev/sdb1"),
                ("IDENTITY.BIN.img", "proj.img"),
                ("main.img", "xiaomi-pad8pro-backup.img"),
                ("../escape.img", "proj.img"),
            ):
                with self.subTest(main=bad_main, proj=bad_proj):
                    with self.assertRaises(SecurityBoundaryError):
                        run_multivolume_experiment(
                            MultiVolumeConfig(
                                release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                                guest_manifest=gm, main_output_rel=bad_main, project_output_rel=bad_proj, preview_only=True,
                            )
                        )

    def test_neg_every_metadata_mismatch_and_cross_volume_pollution_blocked(self):
        specs = default_multivolume_specs()
        mutations = [
            ("content-mismatch", {"bad_content": ("data", "Users/synthetic/Library/profile.txt")}),
            ("file-mode-mismatch", {"bad_file_mode": ("data", "private/var/db/stage2/config.txt")}),
            ("dir-mode-mismatch", {"bad_dir_mode": ("preboot", "Cryptexes/OS/nested")}),
            ("file-owner-mismatch", {"bad_file_owner": ("data", "Users/synthetic/Library/profile.txt")}),
            ("dir-owner-mismatch", {"bad_dir_owner": ("preboot", "Cryptexes/App")}),
            ("symlink-target-mismatch", {"bad_symlink_target": ("project", "opt/piano/current-probe")}),
            ("hardlink-inode-split", {"split_hardlink_inode": ("data", "Users/synthetic/Library/profile-hardlink.txt")}),
            ("missing-file", {"drop_file": ("preboot", "Cryptexes/App/run-check")}),
            ("extra-unexpected-file", {"extra_file": "project"}),
            ("cross-volume-sentinel-bleed", {"bleed_sentinel": "data"}),
            ("vol0-placeholder-polluted", {"pollute_vol0": True}),
            ("block-not-readonly", {"block_ro_line": "STAGE2-MV-EVENT BLOCK_RO main=0 project=1"}),
        ]
        for label, mut in mutations:
            with self.subTest(fault=label):
                bad_console = _synthesize_matching_ro_console(specs, mutate=mut)
                with self.assertRaises(IntegrityError):
                    verify_multivolume_ro_console(bad_console, specs)

    def test_neg_ro_sha_drift_and_apfsck_failure_block_multivolume_publication(self):
        specs = default_multivolume_specs()
        write_ok = (
            "STAGE2-MV-EVENT ROLE write-guest\n"
            "STAGE2-MV-WRITE-STATUS OK volumes=data,preboot,project\n"
        ).encode("utf-8")
        ro_ok = _synthesize_matching_ro_console(specs).encode("utf-8")

        # 1) Project container SHA-256 drift during RO verify guest
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp))
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"], busybox_path=env_paths["busybox"], qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )

            def drift_project_qemu(argv, cwd, timeout, extra_env=None):
                drive0 = argv[argv.index("-drive") + 1]
                if "readonly=off" in drive0:
                    return subprocess.CompletedProcess(argv, 0, stdout=write_ok, stderr=b"")
                with (Path(cwd) / "project.img").open("r+b") as fh:
                    fh.seek(100 * 4096)
                    fh.write(b"\x55")
                return subprocess.CompletedProcess(argv, 0, stdout=ro_ok, stderr=b"")

            cfg = MultiVolumeConfig(
                release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]), main_output_rel="blocked/main.img",
                project_output_rel="blocked/project.img", main_size_mib=128, project_size_mib=64, preview_only=False,
            )
            with patch("arm64_port.qemu_multivolume_experiment._execute_multivolume_qemu", side_effect=drift_project_qemu):
                with self.assertRaisesRegex(IntegrityError, "Project container SHA-256 drifted"):
                    run_multivolume_experiment(cfg, specs=specs)
            self.assertFalse((env_paths["work_dir"] / "blocked/main.img").exists())
            self.assertFalse((env_paths["work_dir"] / "blocked/project.img").exists())

        # 2) Host apfsck failure blocks publication of BOTH containers
        with tempfile.TemporaryDirectory() as tmp:
            env_paths = self._setup_fixture(Path(tmp), apfsck_src=FIXTURE_FAIL_C)
            locked = create_guest_manifest(
                release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                kernel_path=env_paths["kernel"], busybox_path=env_paths["busybox"], qemu_bin=env_paths["qemu_bin"],
                output_rel="guest-manifest.json",
            )
            cfg = MultiVolumeConfig(
                release_dir=RELEASE_DIR, toolchain_dir=env_paths["tc_dir"], work_dir=env_paths["work_dir"],
                guest_manifest=Path(locked["guest_manifest"]), main_output_rel="blocked2/main.img",
                project_output_rel="blocked2/project.img", main_size_mib=128, project_size_mib=64, preview_only=False,
            )
            with self.assertRaises(IntegrityError):
                run_multivolume_experiment(cfg, specs=specs)
            self.assertFalse((env_paths["work_dir"] / "blocked2/main.img").exists())
            self.assertFalse((env_paths["work_dir"] / "blocked2/project.img").exists())

    def test_deterministic_qemu_argv_9p_virtfs_path_positive_and_structured_negatives(self):
        """Benign paths containing 9p/virtfs/net/vvfat pass; real forbidden flags/devices/protocols are strictly rejected."""
        from arm64_port.qemu_multivolume_experiment import build_multivolume_qemu_argv

        with tempfile.TemporaryDirectory() as tmp:
            tricky = Path(tmp) / "work-9p-virtfs-net-vvfat"
            tricky.mkdir()
            main_img = tricky / "main.raw"
            proj_img = tricky / "proj.raw"
            kernel = tricky / "Image-9p"
            initrd = tricky / "initrd-virtfs-net.gz"

            argv = build_multivolume_qemu_argv(
                qemu_bin="qemu-system-aarch64",
                kernel_path=kernel,
                initrd_path=initrd,
                main_disk_path=main_img,
                project_disk_path=proj_img,
                readonly=True,
                accel="tcg",
            )
            audit = validate_multivolume_qemu_argv(
                argv,
                allowed_main_disk=main_img,
                allowed_project_disk=proj_img,
                allowed_kernel_path=kernel,
                allowed_initrd_path=initrd,
                expect_readonly=True,
            )
            self.assertEqual(audit["drives_count"], 2)
            self.assertTrue(audit["block_readonly"])

            for extra in (
                ["-virtfs", "local,path=/tmp,mount_tag=host0,security_model=none"],
                ["-fsdev", "local,id=f0,path=/tmp,security_model=none"],
                ["-device", "virtio-9p-pci,fsdev=f0,mount_tag=host0"],
                ["-device", "virtio-fs-pci,chardev=c0,tag=t0"],
                ["-device", "vhost-user-fs-pci,chardev=c0,tag=t0"],
                ["-device", "virtio-net-device,netdev=n0"],
                ["-device", "usb-host,vendorid=0x1234"],
                ["-device", "vfio-pci,host=00:01.0"],
                ["-device", "scsi-block,drive=d0"],
                ["-netdev", "user,id=n0"],
                ["-net", "nic"],
                ["-drive", "if=none,id=bad0,file=/dev/sda,format=raw,readonly=on"],
                ["-drive", "if=none,id=bad0,file=fat:rw:/tmp,format=raw,readonly=on"],
            ):
                with self.subTest(extra=extra):
                    with self.assertRaises(SecurityBoundaryError):
                        validate_multivolume_qemu_argv(
                            argv + extra,
                            allowed_main_disk=main_img,
                            allowed_project_disk=proj_img,
                            allowed_kernel_path=kernel,
                            allowed_initrd_path=initrd,
                            expect_readonly=True,
                        )

            # Replacing -nic none -> -nic user must be rejected
            bad_nic = list(argv)
            bad_nic[bad_nic.index("-nic") + 1] = "user"
            with self.assertRaises(SecurityBoundaryError):
                validate_multivolume_qemu_argv(
                    bad_nic,
                    allowed_main_disk=main_img,
                    allowed_project_disk=proj_img,
                    allowed_kernel_path=kernel,
                    allowed_initrd_path=initrd,
                    expect_readonly=True,
                )

            # Replacing file= with fat:rw:... or host /dev/sda or comma-injected smb= must be rejected
            for bad_drive_val in (
                "if=none,id=main0,file=fat:rw:/tmp,format=raw,cache=writeback,readonly=on",
                "if=none,id=main0,file=/dev/sda,format=raw,cache=writeback,readonly=on",
                f"if=none,id=main0,file={main_img.resolve()},smb=/tmp,format=raw,cache=writeback,readonly=on",
            ):
                with self.subTest(bad_drive=bad_drive_val):
                    mut = list(argv)
                    mut[mut.index("-drive") + 1] = bad_drive_val
                    with self.assertRaises(SecurityBoundaryError):
                        validate_multivolume_qemu_argv(
                            mut,
                            allowed_main_disk=main_img,
                            allowed_project_disk=proj_img,
                            allowed_kernel_path=kernel,
                            allowed_initrd_path=initrd,
                            expect_readonly=True,
                        )

    def test_static_audit_multivolume_never_invokes_host_privileged_commands(self):
        forbidden = {"mount", "umount", "insmod", "modprobe", "rmmod", "losetup", "sudo", "apt", "apt-get"}
        for path in (
            PORT_ROOT / "src/arm64_port/qemu_multivolume_experiment.py",
            PORT_ROOT / "scripts/apfs-multivolume-experiment.py",
        ):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    if fn in ("run_sandboxed_command", "run", "Popen", "check_output", "check_call"):
                        if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                            first = node.args[0].elts[0]
                            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                                self.assertNotIn(Path(first.value).name, forbidden)


if __name__ == "__main__":
    unittest.main()
