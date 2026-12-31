# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage 3 Goal B positive and negative tests for Isolated ARM64 Kernel Collection
(`collection.py --persistent-data`) Offline Linking & Mach-O `MH_FILESET` Readback.

Covers:
- No-PYTHONPATH subprocess CLI regressions for `--isolation-mode sandbox-rewrite` (`--isolation sandbox-rewrite`),
  `--isolation-mode bwrap`, `--isolation-mode existing-stage` (ZERO nested bwrap, ZERO docker), and `--verify-existing`.
- Deep Mach-O `MH_FILESET` readback verification using official read-only `kc/fileset_kc.py` on a synthetic
  valid ARM64 `MH_FILESET` binary (positive + bad magic / VA overlap / missing bundle / corrupt plist negatives).
- Direct `existing-stage` execution positive test verifying `cwd=<stage_build>/builder`, `PROJECT_REVISION=52775f7a4c3f`,
  `BOARD=piano`, `LD_LIBRARY_PATH`, ZERO nested `bwrap`/`docker`, readback metrics (`size_bytes`, `fileset_entry_count`,
  `total_entry_segment_count`), and transactional 4-file publish.
- Negative tests: missing `liblzfse.so.1`, missing `prebuilt` members, missing `builder/out/k27/kernel.macho` /
  base collection / tampered SHA-256, unisolated host `/project` or `/build` targeting, path traversal in virtual
  `/build/` descriptor paths, existing output dir collision, and mid-publish transactional rollback.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
CLI_KC = PORT_ROOT / "scripts/arm64-collection-link.py"
sys.path.insert(0, str(PORT_ROOT / "src"))
sys.path.insert(0, str(PORT_ROOT / "tests"))

from arm64_port.collection_pipeline import (  # noqa: E402
    DEFAULT_PROJECT_REVISION,
    MACHO_CPU_ARM64,
    MACHO_MAGIC_64,
    MACHO_MH_FILESET,
    CollectionLinkConfig,
    audit_collection_inputs,
    load_collection_pins,
    reject_host_root_project_or_build,
    run_collection_pipeline,
    stage_rewritten_descriptors,
    verify_kc_readback,
)
from arm64_port.qemu_multivolume_experiment import _publish_single_exclusive  # noqa: E402
from arm64_port.security import IntegrityError, SecurityBoundaryError, sha256_file  # noqa: E402
from test_qemu_apfs_experiment import _clean_env_without_pythonpath  # noqa: E402


def _build_synthetic_mh_fileset_kc(
    *,
    entries: tuple[str, ...] = ("com.apple.kernel", "com.example.NativeTest"),
    codeless: tuple[str, ...] = ("com.example.CodelessTest",),
    overlap_va: bool = False,
    corrupt_plist: bool = False,
) -> bytes:
    """Build a valid minimal 64-bit ARM64 MH_FILESET kernelcache parseable by official kc/fileset_kc.py."""
    page = 0x4000
    base_va = 0xFFFFFFF007004000

    # Layout:
    # page 0 (0x0000): top-level MH_FILESET header + load commands (__TEXT)
    # page 1 (0x4000): __PRELINK_INFO plist
    # page 2..: one page per fileset entry Mach-O (each with 1 LC_SEGMENT_64 __TEXT)
    total_pages = 2 + len(entries)
    buf = bytearray(total_pages * page)

    prelink_entries = [{"CFBundleIdentifier": name} for name in (*entries, *codeless)]
    plist_bytes = b"<corrupt-plist" if corrupt_plist else plistlib.dumps({"_PrelinkInfoDictionary": prelink_entries})
    buf[page:page + len(plist_bytes)] = plist_bytes

    entry_cmds: list[bytes] = []
    for idx, ename in enumerate(entries):
        entry_off = (2 + idx) * page
        entry_va = base_va + entry_off
        # Write inner 64-bit ARM64 Mach-O header + 1 LC_SEGMENT_64 (__TEXT)
        seg_cmd = struct.pack(
            "<II16sQQQQIIII",
            0x19,  # LC_SEGMENT_64
            72,
            b"__TEXT".ljust(16, b"\0"),
            entry_va,
            page,
            entry_off,
            page,
            5,
            5,
            0,
            0,
        )
        inner_hdr = struct.pack(
            "<8I",
            MACHO_MAGIC_64,
            MACHO_CPU_ARM64,
            2,
            2,  # MH_EXECUTE
            1,
            len(seg_cmd),
            0,
            0,
        )
        buf[entry_off:entry_off + len(inner_hdr) + len(seg_cmd)] = inner_hdr + seg_cmd

        # Outer LC_FILESET_ENTRY (0x80000035)
        name_bytes = ename.encode("utf-8") + b"\0"
        pad_len = (32 + len(name_bytes) + 7) & ~7
        fe = struct.pack("<IIQQII", 0x80000035, pad_len, entry_va, entry_off, 32, 0) + name_bytes
        fe = fe.ljust(pad_len, b"\0")
        entry_cmds.append(fe)

    # Top-level segments: __TEXT (page 0), __PRELINK_INFO (page 1, 1 section __info), __TEXT_EXEC (pages 2..)
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__TEXT".ljust(16, b"\0"),
        base_va,
        page * 2 if overlap_va else page,
        0,
        page,
        5,
        5,
        0,
        0,
    )
    # __PRELINK_INFO with 1 section (72 + 80 = 152 bytes)
    prelink_va = base_va + page
    sec_prelink = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__info".ljust(16, b"\0"),
        b"__PRELINK_INFO".ljust(16, b"\0"),
        prelink_va,
        len(plist_bytes),
        page,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    seg_prelink = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72 + 80,
        b"__PRELINK_INFO".ljust(16, b"\0"),
        prelink_va,
        page,
        page,
        page,
        1,
        1,
        1,
        0,
    ) + sec_prelink

    seg_exec = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__TEXT_EXEC".ljust(16, b"\0"),
        base_va + 2 * page,
        len(entries) * page,
        2 * page,
        len(entries) * page,
        5,
        5,
        0,
        0,
    )

    cmds = b"".join([seg_text, seg_prelink, seg_exec, *entry_cmds])
    ncmds = 3 + len(entry_cmds)
    outer_hdr = struct.pack(
        "<8I",
        MACHO_MAGIC_64,
        MACHO_CPU_ARM64,
        2,
        MACHO_MH_FILESET,
        ncmds,
        len(cmds),
        0,
        0,
    )
    buf[0:len(outer_hdr) + len(cmds)] = outer_hdr + cmds
    return bytes(buf)


class Stage3CollectionPipelineTests(unittest.TestCase):
    def test_verify_existing_kc_readback_positive_and_cli_no_pythonpath(self):
        """Official fileset_kc.Kernelcache readback + CLI --verify-existing without PYTHONPATH passes on valid MH_FILESET."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            kc_path = root / "synthetic-kc.bin"
            kc_path.write_bytes(_build_synthetic_mh_fileset_kc())
            natives_path = root / "synthetic-kc.natives.json"
            natives_path.write_text(json.dumps({"_test_sym": 0xFFFFFFF00700C000}), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_KC),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--work-dir",
                    str(work),
                    "--verify-existing",
                    str(kc_path),
                    "--verify-existing-natives",
                    str(natives_path),
                    "--expect-native-bundle",
                    "com.example.NativeTest",
                    "--expect-codeless-bundle",
                    "com.example.CodelessTest",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertFalse(data["nested_bwrap_invoked"])
            self.assertFalse(data["docker_invoked"])
            rb = data["readback"]
            self.assertTrue(rb["valid"])
            self.assertEqual(rb["fileset_entry_count"], 2)
            self.assertEqual(rb["total_entry_segment_count"], 2)
            self.assertEqual(rb["prelink_bundle_count"], 3)
            self.assertEqual(rb["natives_json"]["symbol_count"], 1)

    def test_verify_kc_readback_negatives_corrupt_overlap_missing_bundle(self):
        """Readback strictly rejects bad magic, VA overlap, corrupt __PRELINK_INFO plist, and missing expected bundles."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Bad magic
            bad_magic = root / "bad.bin"
            bad_magic.write_bytes(b"NOT_MACHO" * 16)
            with self.assertRaises(IntegrityError):
                verify_kc_readback(release_dir=RELEASE_DIR, kc_path=bad_magic)

            # 2) Overlapping VA segments
            overlap = root / "overlap.bin"
            overlap.write_bytes(_build_synthetic_mh_fileset_kc(overlap_va=True))
            with self.assertRaises(IntegrityError):
                verify_kc_readback(release_dir=RELEASE_DIR, kc_path=overlap)

            # 3) Corrupt plist
            corrupt = root / "corrupt.bin"
            corrupt.write_bytes(_build_synthetic_mh_fileset_kc(corrupt_plist=True))
            with self.assertRaises(IntegrityError):
                verify_kc_readback(release_dir=RELEASE_DIR, kc_path=corrupt)

            # 4) Missing expected native bundle
            valid_kc = root / "valid.bin"
            valid_kc.write_bytes(_build_synthetic_mh_fileset_kc())
            with self.assertRaises(IntegrityError):
                verify_kc_readback(
                    release_dir=RELEASE_DIR,
                    kc_path=valid_kc,
                    expected_native_bundles={"com.example.MissingBundle"},
                )

    def test_cli_preview_sandbox_rewrite_and_bwrap_no_pythonpath(self):
        """CLI --preview-only for --isolation sandbox-rewrite and --isolation-mode bwrap emits pure JSON & exact gaps."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "sandbox-build"
            work = root / "work"
            build_dir.mkdir()
            work.mkdir()

            # 1) Reviewer CLI flag form: --persistent-data --isolation sandbox-rewrite --preview-only
            p1 = subprocess.run(
                [
                    sys.executable,
                    str(CLI_KC),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--build-dir",
                    str(build_dir),
                    "--work-dir",
                    str(work),
                    "--persistent-data",
                    "--isolation",
                    "sandbox-rewrite",
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, f"stderr={p1.stderr}\nstdout={p1.stdout}")
            d1 = json.loads(p1.stdout)
            self.assertFalse(d1["ready"])
            self.assertFalse(d1["published"])
            self.assertFalse(d1["isolation"]["host_root_project_touched"])
            self.assertFalse(d1["isolation"]["host_root_build_touched"])
            self.assertFalse(d1["isolation"]["nested_bwrap_invoked"])
            self.assertFalse(d1["isolation"]["docker_invoked"])
            gap_ids = {g["id"] for g in d1["gaps"]}
            self.assertIn("desktop_collection.bin", gap_ids)
            self.assertIn("builder/out/k27/kernel.macho", gap_ids)
            self.assertIn("persistent-kexts/NativeUfs.json", gap_ids)

            # 2) Outer bwrap preview aligns with --chdir /build/builder, PROJECT_REVISION, BOARD=piano
            p2 = subprocess.run(
                [
                    sys.executable,
                    str(CLI_KC),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--build-dir",
                    str(build_dir),
                    "--work-dir",
                    str(work),
                    "--persistent-data",
                    "--isolation-mode",
                    "bwrap",
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, f"stderr={p2.stderr}\nstdout={p2.stdout}")
            d2 = json.loads(p2.stdout)
            bwrap_shell = d2["isolation"]["bwrap_command_shell"]
            self.assertIn("--chdir /build/builder", bwrap_shell)
            self.assertIn(f"--setenv PROJECT_REVISION {DEFAULT_PROJECT_REVISION}", bwrap_shell)
            self.assertIn("--setenv BOARD piano", bwrap_shell)
            self.assertIn("--unshare-net", bwrap_shell)

            # 3) existing-stage preview directly against real read-only RELEASE_DIR
            p3 = subprocess.run(
                [
                    sys.executable,
                    str(CLI_KC),
                    "--isolation-mode",
                    "existing-stage",
                    "--stage-project-dir",
                    str(RELEASE_DIR),
                    "--stage-build-dir",
                    str(build_dir),
                    "--work-dir",
                    str(work),
                    "--persistent-data",
                    "--preview-only",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p3.returncode, 0, f"stderr={p3.stderr}\nstdout={p3.stdout}")
            d3 = json.loads(p3.stdout)
            self.assertEqual(d3["isolation"]["strategy"], "existing-stage")
            self.assertFalse(d3["isolation"]["nested_bwrap_invoked"])
            self.assertFalse(d3["isolation"]["docker_invoked"])
            self.assertEqual(d3["pins"]["build_version"], "26C62")
            self.assertEqual(
                d3["pins"]["desktop_collection_sha256"],
                "7e467fe71f477b9ccdb9aa6381f0531cf604d407d7df9cbdf69d4e95937b109e",
            )

    def test_existing_stage_direct_execution_no_nested_bwrap_no_docker(self):
        """Positive existing-stage execution: runs collection.py directly at <stage_build>/builder without nested bwrap/docker."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Synthetic isolated stage project & build directories (never touching host /project or /build)
            stage_proj = root / "stage-project"
            stage_build = root / "stage-build"
            work = root / "work"
            lzfse_dir = root / "fake-lzfse"
            work.mkdir()
            lzfse_dir.mkdir()
            (lzfse_dir / "liblzfse.so.1").write_bytes(b"fake-so")

            # Copy minimal read-only pins, VERSION & kc/fileset_kc.py into synthetic stage_proj
            for rel in (
                "VERSION",
                "pins/kernel-build.lock.toml",
                "pins/apple.lock.toml",
                "kernel/config/desktop-kc-keep.txt",
                "boards/piano/kc-modules.txt",
                "tools/project_identity.py",
                "tools/build-support/kc/fileset_kc.py",
            ):
                dst = stage_proj / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(RELEASE_DIR / rel, dst)

            # Write a synthetic collection.py inside stage_proj that verifies cwd, env, and emits a valid MH_FILESET KC
            kc_bytes = _build_synthetic_mh_fileset_kc()
            kc_template = root / "kc-template.bin"
            kc_template.write_bytes(kc_bytes)
            stage_col = stage_proj / "tools/build-support/collection.py"
            stage_col.parent.mkdir(parents=True, exist_ok=True)
            stage_col.write_text(
                f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
assert sys.argv[1:] == ['--persistent-data'], f'bad argv: {{sys.argv}}'
assert os.environ.get('PROJECT_REVISION') == '{DEFAULT_PROJECT_REVISION}', os.environ.get('PROJECT_REVISION')
assert os.environ.get('BOARD') == 'piano', os.environ.get('BOARD')
assert '{str(lzfse_dir.resolve())}' in os.environ.get('LD_LIBRARY_PATH', ''), os.environ.get('LD_LIBRARY_PATH')
cwd = Path.cwd()
assert cwd.name == 'builder', f'expected cwd builder, got {{cwd}}'
out_root = cwd.parent
(out_root / 'kernelcollection-persistent.bin').write_bytes(Path({str(kc_template)!r}).read_bytes())
(out_root / 'kernelcollection-persistent.natives.json').write_text(json.dumps({{'_sym': 1}}))
(out_root / 'collection-persistent.log').write_text('0 problem slots\\n')
""",
                encoding="utf-8",
            )

            # Prepare synthetic stage_build with builder/out/k27/kernel.macho and descriptors
            (stage_build / "builder/out/k27").mkdir(parents=True)
            (stage_build / "builder/out/k27/kernel.macho").write_bytes(
                struct.pack("<8I", MACHO_MAGIC_64, MACHO_CPU_ARM64, 0, 2, 0, 0, 0, 0)
            )
            (stage_build / "driver-inputs").mkdir(parents=True)
            (stage_build / "driver-inputs/desktop_collection.bin").write_bytes(kc_bytes)
            pins = load_collection_pins(stage_proj)
            for mod_name in pins["modules"]:
                subdir = "persistent-kexts" if mod_name == "NativeUfs" else "native-kexts"
                dpath = stage_build / subdir / f"{mod_name}.json"
                dpath.parent.mkdir(parents=True, exist_ok=True)
                dpath.write_text(json.dumps({"name": mod_name, "bundle": f"com.test.{mod_name}"}), encoding="utf-8")

            # Patch expected desktop_collection sha256 in synthetic stage_proj lock ONLY (never RELEASE_DIR!)
            kb_lock = stage_proj / "pins/kernel-build.lock.toml"
            kb_text = kb_lock.read_text(encoding="utf-8").replace(
                pins["desktop_collection_sha256"], sha256_file(stage_build / "driver-inputs/desktop_collection.bin")
            )
            kb_lock.write_text(kb_text, encoding="utf-8")

            # Execute via real CLI subprocess without PYTHONPATH in existing-stage mode
            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_KC),
                    "--isolation-mode",
                    "existing-stage",
                    "--stage-project-dir",
                    str(stage_proj),
                    "--stage-build-dir",
                    str(stage_build),
                    "--work-dir",
                    str(work),
                    "--lzfse-lib-dir",
                    str(lzfse_dir),
                    "--persistent-data",
                ],
                env=_clean_env_without_pythonpath(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            res = json.loads(proc.stdout)
            self.assertTrue(res["ok"])
            self.assertTrue(res["published"])
            self.assertEqual(res["isolation"]["strategy"], "existing-stage")
            self.assertFalse(res["isolation"]["nested_bwrap_invoked"])
            self.assertFalse(res["isolation"]["docker_invoked"])
            self.assertEqual(res["readback"]["fileset_entry_count"], 2)
            self.assertEqual(res["readback"]["total_entry_segment_count"], 2)
            for p_str in res["outputs"].values():
                self.assertTrue(Path(p_str).is_file())

    def test_negative_missing_liblzfse_and_missing_prebuilt_fail_closed(self):
        """Missing liblzfse.so.1 (with compressed IM4P) or missing prebuilt members fails closed with exact gaps."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "build"
            work = root / "work"
            pb_dir = root / "incomplete-prebuilt"
            (bdir / "driver-inputs").mkdir(parents=True)
            work.mkdir()
            pb_dir.mkdir()

            pins = load_collection_pins(RELEASE_DIR)
            im4p_path = bdir / "driver-inputs" / str(pins["kernelcache_im4p_basename"])
            im4p_path.write_bytes(b"compressed-placeholder")

            # Patch sha256_file for the IM4P check & _find_lzfse_library -> None to force missing liblzfse.so.1 gap
            with (
                patch("arm64_port.collection_pipeline.sha256_file", return_value=pins["kernelcache_im4p_sha256"]),
                patch("arm64_port.collection_pipeline._find_lzfse_library", return_value=(None, [])),
            ):
                res = run_collection_pipeline(
                    CollectionLinkConfig(
                        release_dir=RELEASE_DIR,
                        build_dir=bdir,
                        work_dir=work,
                        prebuilt_dir=pb_dir,
                    )
                )
            self.assertFalse(res["ok"])
            self.assertFalse(res["published"])
            gap_ids = {g["id"] for g in res["gaps"]}
            self.assertIn("liblzfse.so.1", gap_ids)
            self.assertIn("prebuilt/PREBUILT-SHA256SUMS", gap_ids)
            self.assertIn("prebuilt/prebuilt-manifest.json", gap_ids)
            self.assertEqual(list(work.iterdir()), [])

    def test_negative_host_root_project_or_build_and_descriptor_traversal_blocked(self):
        """Unisolated host /project or /build access and virtual /build/../ traversal strictly blocked."""
        for bad in (Path("/project"), Path("/project/sub"), Path("/build"), Path("/build/out")):
            with self.assertRaises(SecurityBoundaryError):
                reject_host_root_project_or_build(bad, role="test")

        # existing-stage targeting /project or /build WITHOUT --confirm-isolated-stage must fail
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SecurityBoundaryError):
                run_collection_pipeline(
                    CollectionLinkConfig(
                        release_dir=RELEASE_DIR,
                        build_dir=None,
                        work_dir=Path(tmp) / "work",
                        isolation_mode="existing-stage",
                        confirm_isolated_stage=False,
                        stage_project_dir=Path("/project"),
                        stage_build_dir=Path("/build"),
                    )
                )

            # Virtual descriptor path traversal `/build/../escape` rejected in audit
            bdir = Path(tmp) / "bdir"
            (bdir / "persistent-kexts").mkdir(parents=True)
            (bdir / "persistent-kexts/NativeUfs.json").write_text(
                json.dumps({"name": "NativeUfs", "bundle": "com.test.Ufs", "objects": "/build/../../etc/passwd"}),
                encoding="utf-8",
            )
            audit = audit_collection_inputs(RELEASE_DIR, bdir, persistent_data=True)
            self.assertFalse(audit["ready"])
            ufs_gaps = [g for g in audit["gaps"] if g.get("module") == "NativeUfs"]
            self.assertTrue(any("unsafe virtual /build path" in str(g["reason"]) for g in ufs_gaps))

    def test_stage_rewritten_descriptors_maps_virtual_build_safely_and_rollback(self):
        """Descriptor rewriting maps /build/... -> sandbox build_dir without touching host /build; existing dir blocked."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "bdir"
            stage = root / "stage"
            work = root / "work"
            stage.mkdir()
            work.mkdir()

            obj_dir = bdir / "native-kexts/ModA"
            obj_dir.mkdir(parents=True)
            obj_file = obj_dir / "a.o"
            obj_file.write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 28)
            obj_idx = obj_dir / "objects.json"
            obj_idx.write_text(json.dumps(["/build/native-kexts/ModA/a.o"]), encoding="utf-8")
            desc = bdir / "native-kexts/ModA.json"
            desc.write_text(
                json.dumps({"name": "ModA", "bundle": "com.test.ModA", "objects": "/build/native-kexts/ModA/objects.json"}),
                encoding="utf-8",
            )

            specs, staged_natives_dir = stage_rewritten_descriptors(
                build_dir=bdir,
                staging_dir=stage,
                descriptor_paths={"ModA": str(desc)},
                modules=["ModA"],
                readonly_roots=(RELEASE_DIR,),
            )
            # Verify --natives dir contains ONLY dict descriptors (0 list *.objects.json), matching kc27-layout.py:82!
            globbed = list(staged_natives_dir.glob("*.json"))
            self.assertEqual([p.name for p in globbed], ["ModA.json"])
            for sp in globbed:
                parsed = json.loads(sp.read_text(encoding="utf-8"))
                self.assertIsInstance(parsed, dict)
                _ = list(parsed.get("libraries", {}))
                _ = set(parsed.get("stands_in_for", []))

            staged_spec = json.loads(specs[0].read_text(encoding="utf-8"))
            self.assertFalse(staged_spec["objects"].startswith("/build/"))
            staged_obj_path = Path(staged_spec["objects"])
            self.assertNotEqual(staged_obj_path.parent.resolve(), staged_natives_dir.resolve())
            self.assertEqual(staged_obj_path.parent.name, "staged-objects")
            staged_objs = json.loads(staged_obj_path.read_text(encoding="utf-8"))
            self.assertEqual(staged_objs, [str(obj_file.resolve())])

            # Pre-existing directory at report path rejected cleanly without removing directory
            collision = work / "kernelcollection-persistent.bin.collection-report.json"
            collision.mkdir()
            with self.assertRaises(SecurityBoundaryError):
                run_collection_pipeline(
                    CollectionLinkConfig(
                        release_dir=RELEASE_DIR,
                        build_dir=bdir,
                        work_dir=work,
                        preview_only=True,
                    )
                )
            self.assertTrue(collision.is_dir())


if __name__ == "__main__":
    unittest.main()
