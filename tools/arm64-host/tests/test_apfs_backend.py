# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Positive and negative tests for Stage 1 isolated APFS userland backend."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PORT_ROOT / "src"))

from arm64_port.apfs_backend import (  # noqa: E402
    APSB_ALLOC,
    APSB_FEATURES,
    APSB_GROUP,
    APSB_INCOMPAT,
    APSB_NAME,
    APSB_ROLE,
    APSB_UUID,
    BTNODE_FIXED_KV_SIZE,
    BTNODE_ROOT,
    NX_DESC_BASE,
    NX_DESC_BLOCKS,
    NX_FS_OID,
    NX_MAX_FS,
    NX_OMAP,
    OBJECT_TYPE_FS,
    OBJECT_TYPE_NXSB,
    OBJECT_TYPE_OMAP,
    PAGE,
    UnprivilegedUserlandApfsBackend,
    inspect_apfs_container,
    seal_apfs_block,
    validate_kernel_module_artifact,
)
from arm64_port.native_toolchain import BuildConfig, build_native_toolchain  # noqa: E402
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.security import (  # noqa: E402
    ArchitectureError,
    IntegrityError,
    SecurityBoundaryError,
    StageBoundaryError,
    ToolUnavailableError,
    detect_real_host,
    inspect_binary_header,
    sha256_file,
)


def make_valid_apfs_container_bytes(
    label: str = "PianoStage1",
    vol_uuid: str = "5E1D2B7C-93A4-4F06-8C2E-6B0F4D9A71C3",
    total_blocks: int = 64,
    max_fs: int = 1,
    role: int = 0,
) -> bytes:
    """Create a minimal spec-valid Fletcher-64 APFS container image (NXSB + checkpoint + omap + APSB)."""
    buf = bytearray(total_blocks * PAGE)

    def put_block(blk_no: int, blk: bytearray) -> None:
        buf[blk_no * PAGE : (blk_no + 1) * PAGE] = seal_apfs_block(blk)

    xid = 1
    omap_block = 2
    leaf_block = 3
    vol_block = 4
    vol_oid = 0x402

    # Container NXSB (block 0 and checkpoint block 1)
    nxsb = bytearray(PAGE)
    struct.pack_into("<QQII", nxsb, 8, 1, xid, 0x80000000 | OBJECT_TYPE_NXSB, 0)
    nxsb[32:36] = b"NXSB"
    struct.pack_into("<I", nxsb, 36, PAGE)
    struct.pack_into("<Q", nxsb, 40, total_blocks)
    struct.pack_into("<I", nxsb, NX_DESC_BLOCKS, 1)
    struct.pack_into("<q", nxsb, NX_DESC_BASE, 1)
    struct.pack_into("<Q", nxsb, NX_OMAP, omap_block)
    struct.pack_into("<I", nxsb, NX_MAX_FS, max_fs)
    struct.pack_into("<Q", nxsb, NX_FS_OID, vol_oid)
    put_block(0, bytearray(nxsb))
    put_block(1, bytearray(nxsb))

    # Container OMAP (block 2) pointing to leaf_block (block 3)
    omap = bytearray(PAGE)
    struct.pack_into("<QQII", omap, 8, omap_block, xid, 0x40000000 | OBJECT_TYPE_OMAP, 0)
    struct.pack_into("<Q", omap, 48, leaf_block)
    put_block(omap_block, omap)

    # OMAP B-tree root leaf (block 3) with 1 fixed KV entry: (vol_oid, xid) -> (flags=0, size=4096, paddr=vol_block)
    leaf = bytearray(PAGE)
    struct.pack_into("<QQII", leaf, 8, leaf_block, xid, 0x40000000 | 0x2, 0)
    struct.pack_into("<HHI", leaf, 32, BTNODE_ROOT | 2 | BTNODE_FIXED_KV_SIZE, 0, 1)
    toc_off, toc_len = 0, 16
    struct.pack_into("<HH", leaf, 40, toc_off, toc_len)
    keys_base = 56 + toc_off + toc_len
    values_end = PAGE - 40
    struct.pack_into("<HH", leaf, 56 + toc_off, 0, 16)
    struct.pack_into("<QQ", leaf, keys_base, vol_oid, xid)
    struct.pack_into("<IIQ", leaf, values_end - 16, 0, PAGE, vol_block)
    # btree_info_t at PAGE - 40: flags, node_size, key_size=16, val_size=16
    struct.pack_into("<IIII", leaf, PAGE - 40, 0, PAGE, 16, 16)
    put_block(leaf_block, leaf)

    # Volume APSB (block 4)
    apsb = bytearray(PAGE)
    struct.pack_into("<QQII", apsb, 8, vol_oid, xid, OBJECT_TYPE_FS, 0)
    apsb[32:36] = b"APSB"
    struct.pack_into("<Q", apsb, APSB_FEATURES, 0)
    struct.pack_into("<Q", apsb, APSB_INCOMPAT, 0)
    struct.pack_into("<Q", apsb, APSB_ALLOC, 1)
    apsb[APSB_UUID : APSB_UUID + 16] = uuid.UUID(vol_uuid).bytes
    apsb[APSB_GROUP : APSB_GROUP + 16] = b"\x00" * 16
    encoded_label = label.encode("utf-8")[:255]
    apsb[APSB_NAME : APSB_NAME + len(encoded_label)] = encoded_label
    struct.pack_into("<H", apsb, APSB_ROLE, role)
    put_block(vol_block, apsb)

    return bytes(buf)


def _compile_native_test_binary(c_source: str, output_path: Path) -> Path:
    cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
    assert cc is not None, "C compiler required for native backend tests"
    src_path = output_path.with_suffix(".c")
    src_path.write_text(c_source, encoding="utf-8")
    subprocess.run([cc, "-O2", str(src_path), "-o", str(output_path)], check=True)
    os.chmod(output_path, 0o755)
    src_path.unlink()
    return output_path


def _make_fake_elf_ko(payload_strings: bytes, e_machine: int = 183) -> bytes:
    """Build a minimal ELF64 LSB ET_REL header with embedded strings for artifact verification tests."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HH", hdr, 16, 1, e_machine)  # ET_REL, EM_AARCH64=183
    return bytes(hdr) + payload_strings


def _make_signed_macho() -> tuple[bytes, str]:
    cd = bytearray(64)
    struct.pack_into(">II", cd, 0, 0xFADE0C02, len(cd))
    cd[37] = 2
    expected = hashlib.sha256(bytes(cd)).digest()[:20].hex()
    sb = bytearray(20 + len(cd))
    struct.pack_into(">III", sb, 0, 0xFADE0CC0, len(sb), 1)
    struct.pack_into(">II", sb, 12, 0, 20)
    sb[20:] = cd
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    lc = struct.pack("<IIII", 0x1D, 16, 48, len(sb))
    return hdr + lc + bytes(sb), expected


# Native C test fixture that writes a pre-built Fletcher-64 APFS fixture file into argv[argc-1].
FIXTURE_MKAPFS_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *target = argv[argc - 1];
    FILE *src = fopen("__FIXTURE_PATH__", "rb");
    if (!src) return 3;
    FILE *dst = fopen(target, "r+b");
    if (!dst) { fclose(src); return 4; }
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
        if (fwrite(buf, 1, n, dst) != n) { fclose(src); fclose(dst); return 5; }
    }
    fclose(src);
    fclose(dst);
    return 0;
}
"""

FIXTURE_APFSCK_C = r"""
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    unsigned char blk[64];
    if (fread(blk, 1, sizeof(blk), f) != sizeof(blk)) { fclose(f); return 4; }
    fclose(f);
    if (memcmp(blk + 32, "NXSB", 4) != 0) {
        fprintf(stderr, "invalid NXSB\n");
        return 1;
    }
    printf("apfsck fixture ok\n");
    return 0;
}
"""

FIXTURE_FAIL_C = r"""
#include <stdio.h>
int main(void) {
    fprintf(stderr, "simulated tool failure\n");
    return 7;
}
"""


class ApfsBackendTests(unittest.TestCase):
    def _build_base_toolchain(self, tc_dir: Path) -> dict[str, object]:
        cfg = BuildConfig(
            release_dir=RELEASE_DIR,
            output_dir=tc_dir,
            components=("macho-inventory", "blkstream-host"),
            link_mode="auto",
        )
        return build_native_toolchain(cfg)

    def _register_tool(self, tc_dir: Path, name: str, binary: Path) -> None:
        manifest_path = tc_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        digest = sha256_file(binary)
        info = inspect_binary_header(binary)
        relpath = str(binary.relative_to(tc_dir).as_posix())
        manifest["files"][name] = digest
        manifest["tools"][name] = {
            "relpath": relpath,
            "sha256": digest,
            "size": binary.stat().st_size,
            **info.as_dict(),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def test_inspect_valid_fletcher64_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "valid.apfs"
            vol_uuid = "5E1D2B7C-93A4-4F06-8C2E-6B0F4D9A71C3"
            img.write_bytes(make_valid_apfs_container_bytes(label="Stage1Vol", vol_uuid=vol_uuid, max_fs=4, role=0x100))
            info = inspect_apfs_container(img)
            self.assertEqual(info["xid"], 1)
            self.assertEqual(info["block_size"], PAGE)
            self.assertEqual(info["block_count"], 64)
            self.assertEqual(info["max_file_systems"], 4)
            self.assertEqual(len(info["volumes"]), 1)
            self.assertEqual(info["volumes"][0]["name"], "Stage1Vol")
            self.assertEqual(info["volumes"][0]["uuid"], vol_uuid)
            self.assertEqual(info["volumes"][0]["role"], 0x100)
            self.assertEqual(info["volumes"][0]["role_name"], "X")

    def test_format_check_and_inventory_e2e_in_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "toolchain"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)

            # Build real native test-fixture mkapfs & apfsck matching real host arch & SHA-256
            vol_uuid = "5E1D2B7C-93A4-4F06-8C2E-6B0F4D9A71C3"
            fixture_img = tmp_path / "apfs-fixture.bin"
            fixture_img.write_bytes(make_valid_apfs_container_bytes(label="PianoTest", vol_uuid=vol_uuid))

            mkapfs_bin = _compile_native_test_binary(
                FIXTURE_MKAPFS_C.replace("__FIXTURE_PATH__", str(fixture_img)),
                tc_dir / "bin/mkapfs",
            )
            apfsck_bin = _compile_native_test_binary(FIXTURE_APFSCK_C, tc_dir / "bin/apfsck")
            self._register_tool(tc_dir, "mkapfs", mkapfs_bin)
            self._register_tool(tc_dir, "apfsck", apfsck_bin)

            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)
            vt = backend.verify_toolchain()
            self.assertIn("mkapfs", vt.tool_paths)
            self.assertIn("apfsck", vt.tool_paths)

            fmt = backend.format_container("out/container.apfs", 16, "PianoTest", vol_uuid)
            self.assertEqual(fmt["volumes"][0]["name"], "PianoTest")
            self.assertIs(fmt["requested"]["unshare_used"], False)
            out_img = work_dir / "out/container.apfs"
            self.assertTrue(out_img.is_file())
            self.assertTrue((work_dir / "out/container.apfs.result.json").is_file())
            self.assertEqual(out_img.stat().st_size, 16 << 20)

            chk = backend.check_container(out_img)
            self.assertTrue(chk["checked"])
            self.assertEqual(chk["apfsck_returncode"], 0)

            # Real macho-inventory e2e through backend
            scan_dir = tmp_path / "macho-scan"
            scan_dir.mkdir()
            macho_bytes, expected_cdhash = _make_signed_macho()
            (scan_dir / "sample.macho").write_bytes(macho_bytes)
            inv = backend.inventory_macho_tree(scan_dir, "inv/macho.json")
            self.assertEqual(inv["record_count"], 1)
            self.assertEqual(inv["records"][0]["cdhash"], expected_cdhash)
            self.assertTrue((work_dir / "inv/macho.json").is_file())

    def test_verify_ko_accepts_patched_elf_aarch64_artifact(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "toolchain"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)

            ko_path = tc_dir / "modules/apfs.ko"
            ko_path.parent.mkdir(parents=True, exist_ok=True)
            ko_bytes = _make_fake_elf_ko(
                b"vermagic=7.0.0-29-generic SMP preempt mod_unload aarch64\0"
                b"trusted.apfs.archive_flags\0"
                + pins.linux_apfs_rw.short_commit.encode("ascii")
                + b"\0"
            )
            ko_path.write_bytes(ko_bytes)
            manifest_path = tc_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            digest = sha256_file(ko_path)
            manifest["files"]["apfs.ko"] = digest
            manifest["tools"]["apfs.ko"] = {
                "relpath": "modules/apfs.ko",
                "sha256": digest,
                "size": len(ko_bytes),
                "format": "elf-ko",
                "arch": "aarch64",
                "bits": 64,
                "static_linked": False,
                "loadable_into_host": False,
            }
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)
            report = backend.verify_kernel_module(ko_path)
            self.assertTrue(report["verified"])
            self.assertTrue(report["distro_apfs_rejected"])
            self.assertFalse(report["loaded_into_host"])

    # ---------------- EXPLICIT NEGATIVE TESTS ----------------

    def test_neg_missing_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "empty-tc"
            tc_dir.mkdir()
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(IntegrityError):
                backend.verify_toolchain()

    def test_neg_duplicate_json_key_in_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "dup-tc"
            tc_dir.mkdir()
            (tc_dir / "manifest.json").write_text('{"schema": 1, "schema": 1}\n', encoding="utf-8")
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(IntegrityError):
                backend.verify_toolchain()

    def test_neg_binary_sha256_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)
            # Tamper 1 byte of macho-inventory
            bin_path = tc_dir / "bin/macho-inventory"
            data = bytearray(bin_path.read_bytes())
            data[-1] ^= 0xFF
            bin_path.write_bytes(bytes(data))
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(IntegrityError):
                backend.verify_toolchain()

    def test_neg_tampered_pinned_identities_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)
            manifest_path = tc_dir / "manifest.json"
            original = json.loads(manifest_path.read_text(encoding="utf-8"))

            for field in ("apfsprogs_identity", "linux_apfs_rw_identity", "macho_inventory_sha256", "blkstream_sha256"):
                with self.subTest(tampered_field=field):
                    bad = dict(original)
                    bad[field] = "tampered-value"
                    manifest_path.write_text(json.dumps(bad), encoding="utf-8")
                    backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
                    with self.assertRaises(IntegrityError):
                        backend.verify_toolchain()

    def test_neg_manifest_host_arch_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)
            manifest_path = tc_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["host"] = {"platform": "linux", "machine": "x86_64"}
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(ArchitectureError):
                backend.verify_toolchain()

    def test_neg_missing_required_tool_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)  # only macho-inventory + blkstream-host
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(ToolUnavailableError):
                backend.format_container("missing-mkapfs.apfs", 16, "Fail")
            with self.assertRaises(ToolUnavailableError):
                backend.check_container(Path(tmp) / "nonexistent.apfs")

    def test_neg_path_traversal_and_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "tc"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)
            scan_dir = tmp_path / "scan"
            scan_dir.mkdir()
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)

            # Traversal
            with self.assertRaises(SecurityBoundaryError):
                backend.inventory_macho_tree(scan_dir, "../escape.json")

            # Absolute path outside sandbox
            with self.assertRaises(SecurityBoundaryError):
                backend.inventory_macho_tree(scan_dir, str(tmp_path / "outside.json"))

            # Symlink inside sandbox pointing outside
            outside_dir = tmp_path / "outside-dir"
            outside_dir.mkdir()
            (work_dir / "escape-link").symlink_to(outside_dir)
            with self.assertRaises(SecurityBoundaryError):
                backend.inventory_macho_tree(scan_dir, "escape-link/out.json")

    def test_neg_write_into_readonly_release_dir_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)
            with self.assertRaises(SecurityBoundaryError):
                UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, RELEASE_DIR / "forbidden-work")

    def test_neg_corrupt_apfs_fletcher64_bitflip_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "corrupt.apfs"
            raw = bytearray(make_valid_apfs_container_bytes())
            # Flip 1 bit in block 0 payload
            raw[100] ^= 0x01
            img.write_bytes(bytes(raw))
            with self.assertRaises(IntegrityError):
                inspect_apfs_container(img)

            # Flip 1 bit in APSB volume superblock (block 4)
            raw2 = bytearray(make_valid_apfs_container_bytes())
            raw2[4 * PAGE + 100] ^= 0x01
            img.write_bytes(bytes(raw2))
            with self.assertRaises(IntegrityError):
                inspect_apfs_container(img)

    def test_neg_nonzero_tool_exit_cleans_up_temp_and_refuses_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "tc"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)
            fail_bin = _compile_native_test_binary(FIXTURE_FAIL_C, tc_dir / "bin/mkapfs")
            self._register_tool(tc_dir, "mkapfs", fail_bin)

            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)
            with self.assertRaises(IntegrityError):
                backend.format_container("should-not-commit.apfs", 16, "Fail")
            self.assertFalse((work_dir / "should-not-commit.apfs").exists())
            self.assertEqual(list(work_dir.glob("*.tmp")), [])

    def test_neg_mkapfs_corrupt_output_refuses_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "tc"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)

            # Binary exits 0 but writes zeros/garbage instead of valid Fletcher-64 APFS
            bad_fixture = tmp_path / "garbage.bin"
            bad_fixture.write_bytes(b"\xde\xad\xbe\xef" * 1024)
            bad_mkapfs = _compile_native_test_binary(
                FIXTURE_MKAPFS_C.replace("__FIXTURE_PATH__", str(bad_fixture)),
                tc_dir / "bin/mkapfs",
            )
            self._register_tool(tc_dir, "mkapfs", bad_mkapfs)

            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)
            with self.assertRaises(IntegrityError):
                backend.format_container("corrupt-out.apfs", 16, "BadOut")
            self.assertFalse((work_dir / "corrupt-out.apfs").exists())
            self.assertEqual(list(work_dir.glob("*.tmp")), [])

    def test_neg_distro_apfs_0_3_18_and_system_module_paths_rejected(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "tc"
            work_dir = tmp_path / "work"
            self._build_base_toolchain(tc_dir)
            manifest_path = tc_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

            # 1) System distro module path rejected immediately
            with self.assertRaises(SecurityBoundaryError):
                validate_kernel_module_artifact(
                    Path("/lib/modules/7.0.0-29-generic/extra/apfs.ko"), tc_dir, manifest, pins
                )

            # 2) Distro apfs 0.3.18 binary copied into toolchain dir must STILL be rejected!
            ko_path = tc_dir / "modules/apfs.ko"
            ko_path.parent.mkdir(parents=True, exist_ok=True)
            distro_ko = _make_fake_elf_ko(
                b"version=0.3.18\0vermagic=7.0.0-29-generic SMP preempt mod_unload aarch64\0"
            )
            ko_path.write_bytes(distro_ko)
            manifest["files"]["apfs.ko"] = sha256_file(ko_path)
            with self.assertRaises(SecurityBoundaryError):
                validate_kernel_module_artifact(ko_path, tc_dir, manifest, pins)

            # 3) Unpatched module missing trusted.apfs.archive_flags rejected
            unpatched_ko = _make_fake_elf_ko(
                b"vermagic=7.0.0-29-generic SMP preempt mod_unload aarch64\0"
                + pins.linux_apfs_rw.short_commit.encode("ascii")
            )
            ko_path.write_bytes(unpatched_ko)
            manifest["files"]["apfs.ko"] = sha256_file(ko_path)
            with self.assertRaises(IntegrityError):
                validate_kernel_module_artifact(ko_path, tc_dir, manifest, pins)

            # 4) Manifest attempting to relax policy.allow_distro_apfs_module=True rejected
            manifest["policy"]["allow_distro_apfs_module"] = True
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, work_dir)
            with self.assertRaises(SecurityBoundaryError):
                backend.verify_toolchain()

    def test_neg_stage2_populate_volume_files_rejected_explicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc_dir = Path(tmp) / "tc"
            self._build_base_toolchain(tc_dir)
            backend = UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_dir, Path(tmp) / "work")
            with self.assertRaises(StageBoundaryError):
                backend.populate_volume_files(Path(tmp) / "disk.apfs", 1, Path(tmp) / "overlay.tar")


if __name__ == "__main__":
    unittest.main()
