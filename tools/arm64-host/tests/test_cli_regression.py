# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Subprocess CLI regression tests without PYTHONPATH, verifying pure JSON stdout and format-isc."""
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
CLI_BUILD = PORT_ROOT / "scripts/build-arm64-native-tools.py"
CLI_BACKEND = PORT_ROOT / "scripts/apfs-backend-cli.py"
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
    seal_apfs_block,
)
from arm64_port.security import inspect_binary_header, sha256_file  # noqa: E402


def _clean_env_without_pythonpath() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    return env


def _make_transaction_ready_apfs_template(total_blocks: int = 1024) -> bytes:
    """Create a complete minimal APFS container accepted by official apfs-add-volumes.py Transaction + put_volumes."""
    buf = bytearray(total_blocks * PAGE)

    def put_block(blk_no: int, blk: bytearray) -> None:
        buf[blk_no * PAGE : (blk_no + 1) * PAGE] = seal_apfs_block(blk)

    xid = 1
    desc_base, desc_blocks = 1, 8
    data_base, data_blocks = 9, 8
    # Checkpoint 1: cpm at block 1, nxsb at block 2; ephemeral objects: spaceman at 9 (oid 100), reaper at 10 (oid 101)
    cpm_block = 1
    cp_nxsb_block = 2
    sm_block = 9
    reaper_block = 10

    # Internal pool bitmap ring at blocks 20..23; internal pool blocks at 24..55 (ip_count=32)
    ip_bm_base = 20
    ip_base = 24
    ip_count = 32
    cib_block = 24
    chunk_bm_block = 25

    # Container OMAP at 60, leaf at 61
    nx_omap_block = 60
    nx_omap_leaf = 61

    # Initial volume (oid 0x402): APSB at 64, vol omap at 65, vol omap leaf at 66,
    # fs root at 67 (oid 0x403), extref root at 68, snap root at 69 -> total alloc = 5 metadata blocks
    vol_oid = 0x402
    fs_root_oid = 0x403
    apsb_block = 64
    vol_omap_block = 65
    vol_omap_leaf = 66
    fs_root_block = 67
    extref_block = 68
    snap_block = 69

    # Mark blocks 0..79 as used in chunk 0 bitmap; blocks 80..total_blocks-1 are free!
    used_upto = 80
    chunk_bm = bytearray(PAGE)
    for b in range(used_upto):
        chunk_bm[b // 8] |= 1 << (b % 8)
    buf[chunk_bm_block * PAGE : (chunk_bm_block + 1) * PAGE] = chunk_bm

    # Mark internal pool blocks 0 (cib_block=24) and 1 (chunk_bm_block=25) used in ip_bitmap
    ip_bm = bytearray(PAGE)
    ip_bm[0] = 0b00000011
    buf[ip_bm_base * PAGE : (ip_bm_base + 1) * PAGE] = ip_bm

    # CIB (object type 0x7) at cib_block
    cib = bytearray(PAGE)
    struct.pack_into("<QQII", cib, 8, cib_block, xid, 0x40000000 | 0x7, 0)
    struct.pack_into("<II", cib, 32, 0, 1)  # index=0, chunk_info_count=1
    struct.pack_into("<QQIIQ", cib, 40, xid, 0, total_blocks, total_blocks - used_upto, chunk_bm_block)
    put_block(cib_block, cib)

    # Space manager (ephemeral oid=100, object type 0x5)
    sm = bytearray(PAGE)
    struct.pack_into("<QQII", sm, 8, 100, xid, 0x80000000 | 0x5, 0)
    struct.pack_into("<III", sm, 32, PAGE, 32768, 126)  # block_size, blocks_per_chunk, chunks_per_cib
    struct.pack_into("<QQIIQI", sm, 48, total_blocks, 1, 1, 0, total_blocks - used_upto, 512)
    struct.pack_into("<Q", sm, 512, cib_block)  # dev cib addr array at offset 512
    struct.pack_into("<Q", sm, 152, ip_count)  # SM_IP_COUNT
    struct.pack_into("<IIQQ", sm, 160, 1, 4, ip_bm_base, ip_base)  # bm_size=1, bm_count=4, bm_base, ip_base
    # IP bitmap ring offsets: head=1, tail=3; free_next[1]=2, [2]=3, [3]=0xffff; active bitmap offset=0
    struct.pack_into("<HH", sm, 320, 1, 3)  # SM_IP_FREE_HEAD (head=1, tail=3)
    struct.pack_into("<III", sm, 324, 600, 640, 680)  # xid_offset, bitmap_offset, free_next_offset
    struct.pack_into("<Q", sm, 600, xid)
    struct.pack_into("<H", sm, 640, 0)
    struct.pack_into("<HHHH", sm, 680, 0xFFFF, 2, 3, 0xFFFF)
    put_block(sm_block, sm)

    # Idle reaper (ephemeral oid=101, object type 0x11)
    reaper = bytearray(PAGE)
    struct.pack_into("<QQII", reaper, 8, 101, xid, 0x80000000 | 0x11, 0)
    put_block(reaper_block, reaper)

    # Checkpoint map (object type 0xc) at cpm_block mapping oid 100->sm_block and 101->reaper_block
    cpm = bytearray(PAGE)
    struct.pack_into("<QQII", cpm, 8, cpm_block, xid, 0x40000000 | 0xC, 0)
    struct.pack_into("<II", cpm, 32, 1, 2)  # CHECKPOINT_MAP_LAST=1, count=2
    struct.pack_into("<IIIIQQQ", cpm, 40, 0x80000000 | 0x5, 0, PAGE, 0, 0, 100, sm_block)
    struct.pack_into("<IIIIQQQ", cpm, 80, 0x80000000 | 0x11, 0, PAGE, 0, 0, 101, reaper_block)
    put_block(cpm_block, cpm)

    def write_fixed_omap_leaf(blk_no: int, entries: list[tuple[int, int, int]]) -> None:
        leaf = bytearray(PAGE)
        struct.pack_into("<QQII", leaf, 8, blk_no, xid, 0x40000000 | 0x2, 0)
        toc_off, toc_len = 0, 128
        struct.pack_into("<HHI", leaf, 32, BTNODE_ROOT | 2 | BTNODE_FIXED_KV_SIZE, 0, len(entries))
        struct.pack_into("<HH", leaf, 40, toc_off, toc_len)
        keys_base = 56 + toc_off + toc_len
        values_end = PAGE - 40
        for i, (oid, ox, paddr) in enumerate(entries):
            struct.pack_into("<HH", leaf, 56 + toc_off + 4 * i, 16 * i, 16 * (i + 1))
            struct.pack_into("<QQ", leaf, keys_base + 16 * i, oid, ox)
            struct.pack_into("<IIQ", leaf, values_end - 16 * (i + 1), 0, PAGE, paddr)
        struct.pack_into("<IIII", leaf, PAGE - 40, 0, PAGE, 16, 16)
        put_block(blk_no, leaf)

    # Container OMAP + leaf
    nx_omap = bytearray(PAGE)
    struct.pack_into("<QQII", nx_omap, 8, nx_omap_block, xid, 0x40000000 | OBJECT_TYPE_OMAP, 0)
    struct.pack_into("<Q", nx_omap, 48, nx_omap_leaf)
    put_block(nx_omap_block, nx_omap)
    write_fixed_omap_leaf(nx_omap_leaf, [(vol_oid, xid, apsb_block)])

    # Volume OMAP + leaf
    vol_omap = bytearray(PAGE)
    struct.pack_into("<QQII", vol_omap, 8, vol_omap_block, xid, 0x40000000 | OBJECT_TYPE_OMAP, 0)
    struct.pack_into("<Q", vol_omap, 48, vol_omap_leaf)
    put_block(vol_omap_block, vol_omap)
    write_fixed_omap_leaf(vol_omap_leaf, [(fs_root_oid, xid, fs_root_block)])

    # Empty FS root (virtual oid=fs_root_oid), extref root (physical), snap root (physical)
    for blk_no, oid, storage_flag in (
        (fs_root_block, fs_root_oid, 0x0),
        (extref_block, extref_block, 0x40000000),
        (snap_block, snap_block, 0x40000000),
    ):
        node = bytearray(PAGE)
        struct.pack_into("<QQII", node, 8, oid, xid, storage_flag | 0x2, 0)
        struct.pack_into("<HHI", node, 32, BTNODE_ROOT | 2, 0, 0)
        struct.pack_into("<HH", node, 40, 0, 16)
        struct.pack_into("<IIII", node, PAGE - 40, 0, PAGE, 0, 0)
        put_block(blk_no, node)

    # Volume APSB (block 64)
    apsb = bytearray(PAGE)
    struct.pack_into("<QQII", apsb, 8, vol_oid, xid, OBJECT_TYPE_FS, 0)
    apsb[32:36] = b"APSB"
    struct.pack_into("<Q", apsb, APSB_FEATURES, 0)
    struct.pack_into("<Q", apsb, APSB_INCOMPAT, 0)
    struct.pack_into("<Q", apsb, APSB_ALLOC, 5)  # vol_omap + vol_omap_leaf + fs_root + extref + snap
    struct.pack_into("<Q", apsb, 128, vol_omap_block)  # APSB_OMAP
    struct.pack_into("<Q", apsb, 136, fs_root_oid)  # APSB_ROOT_TREE
    struct.pack_into("<Q", apsb, 144, extref_block)  # APSB_EXTENTREF
    struct.pack_into("<Q", apsb, 152, snap_block)  # APSB_SNAP_META
    struct.pack_into("<Q", apsb, 264, 1)  # APFS_FS_UNENCRYPTED
    apsb[APSB_UUID : APSB_UUID + 16] = uuid.UUID("BEAD0774-B5B1-4340-AA3E-281CFF2E0EF1").bytes
    apsb[APSB_NAME : APSB_NAME + 4] = b"xART"
    struct.pack_into("<H", apsb, APSB_ROLE, 0)
    put_block(apsb_block, apsb)

    # Container NXSB (block 0 and checkpoint block 2)
    nxsb = bytearray(PAGE)
    struct.pack_into("<QQII", nxsb, 8, 1, xid, 0x80000000 | OBJECT_TYPE_NXSB, 0)
    nxsb[32:36] = b"NXSB"
    struct.pack_into("<I", nxsb, 36, PAGE)
    struct.pack_into("<Q", nxsb, 40, total_blocks)
    struct.pack_into("<QQ", nxsb, 88, 0x500, xid + 1)  # NX_NEXT_OID, NX_NEXT_XID
    struct.pack_into("<II", nxsb, NX_DESC_BLOCKS, desc_blocks, data_blocks)
    struct.pack_into("<qq", nxsb, NX_DESC_BASE, desc_base, data_base)
    # desc_next=2, data_next=2, desc_index=0, desc_len=2, data_index=0, data_len=2
    struct.pack_into("<IIIIII", nxsb, 128, 2, 2, 0, 2, 0, 2)
    struct.pack_into("<QQQ", nxsb, 152, 100, nx_omap_block, 101)  # spaceman, omap, reaper
    struct.pack_into("<I", nxsb, NX_MAX_FS, 2)
    struct.pack_into("<Q", nxsb, NX_FS_OID, vol_oid)
    put_block(0, bytearray(nxsb))
    put_block(cp_nxsb_block, bytearray(nxsb))

    return bytes(buf)


# Native C test-fixture mkapfs that stamps the requested -L label and -u UUID onto the
# transaction-ready APFS container template and seals APSB Fletcher-64.
ISC_FIXTURE_MKAPFS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seal_fletcher64(unsigned char *blk) {
    uint64_t low = 0, high = 0;
    const uint64_t mod = 0xFFFFFFFFULL;
    for (size_t i = 8; i < 4096; i += 4) {
        uint32_t w = (uint32_t)blk[i] | ((uint32_t)blk[i+1] << 8) |
                     ((uint32_t)blk[i+2] << 16) | ((uint32_t)blk[i+3] << 24);
        low = (low + w) % mod;
        high = (high + low) % mod;
    }
    uint32_t c0 = (uint32_t)(mod - ((low + high) % mod));
    uint32_t c1 = (uint32_t)(mod - ((low + c0) % mod));
    blk[0] = c0 & 0xFF; blk[1] = (c0 >> 8) & 0xFF; blk[2] = (c0 >> 16) & 0xFF; blk[3] = (c0 >> 24) & 0xFF;
    blk[4] = c1 & 0xFF; blk[5] = (c1 >> 8) & 0xFF; blk[6] = (c1 >> 16) & 0xFF; blk[7] = (c1 >> 24) & 0xFF;
}

static int parse_uuid(const char *s, unsigned char out[16]) {
    unsigned int vals[16];
    if (sscanf(s, "%2x%2x%2x%2x-%2x%2x-%2x%2x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5], &vals[6], &vals[7],
               &vals[8], &vals[9], &vals[10], &vals[11], &vals[12], &vals[13], &vals[14], &vals[15]) != 16)
        return -1;
    for (int i = 0; i < 16; ++i) out[i] = (unsigned char)vals[i];
    return 0;
}

int main(int argc, char **argv) {
    const char *label = "xART";
    const char *uuid_str = NULL;
    const char *target = argv[argc - 1];
    for (int i = 1; i + 1 < argc; ++i) {
        if (strcmp(argv[i], "-L") == 0) label = argv[++i];
        else if (strcmp(argv[i], "-u") == 0) uuid_str = argv[++i];
    }
    FILE *src = fopen("__TEMPLATE_PATH__", "rb");
    if (!src) return 3;
    FILE *dst = fopen(target, "r+b");
    if (!dst) { fclose(src); return 4; }
    unsigned char blk[4096];
    size_t idx = 0;
    while (fread(blk, 1, 4096, src) == 4096) {
        if (idx == 64) {
            memset(blk + 704, 0, 256);
            strncpy((char *)(blk + 704), label, 255);
            if (uuid_str) parse_uuid(uuid_str, blk + 240);
            seal_fletcher64(blk);
        }
        if (fwrite(blk, 1, 4096, dst) != 4096) { fclose(src); fclose(dst); return 5; }
        ++idx;
    }
    fclose(src);
    fclose(dst);
    return 0;
}
"""

# Native C test-fixture apfsck matching official apfsprogs-volume-limit.patch NX_MAX_FS check.
ISC_FIXTURE_APFSCK_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    unsigned char blk[4096];
    if (fread(blk, 1, 4096, f) != 4096) { fclose(f); return 4; }
    fclose(f);
    if (memcmp(blk + 32, "NXSB", 4) != 0) {
        fprintf(stdout, "Container superblock: bad magic.\n");
        return 1;
    }
    uint32_t max_fs = (uint32_t)blk[180] | ((uint32_t)blk[181] << 8) |
                      ((uint32_t)blk[182] << 16) | ((uint32_t)blk[183] << 24);
    if (max_fs < 2 || max_fs > 100) {
        fprintf(stdout, "Container superblock: bad maximum volume number.\n");
        return 1;
    }
    return 0;
}
"""


def _compile_c(source: str, dest: Path) -> Path:
    cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
    assert cc is not None
    src = dest.with_suffix(".c")
    src.write_text(source, encoding="utf-8")
    subprocess.run([cc, "-O2", str(src), "-o", str(dest)], check=True)
    os.chmod(dest, 0o755)
    src.unlink()
    return dest


class CliRegressionTests(unittest.TestCase):
    def test_cli_build_verify_inventory_and_format_isc_without_pythonpath(self):
        clean_env = _clean_env_without_pythonpath()
        self.assertNotIn("PYTHONPATH", clean_env)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tc_dir = tmp_path / "toolchain"
            work_dir = tmp_path / "work"

            # 1) build-arm64-native-tools.py without PYTHONPATH -> pure JSON stdout
            res_build = subprocess.run(
                [
                    sys.executable,
                    str(CLI_BUILD),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--output-dir",
                    str(tc_dir),
                    "--components",
                    "macho-inventory,blkstream-host",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_build.returncode, 0, res_build.stderr)
            built = json.loads(res_build.stdout)
            self.assertEqual(built["release_version"], "2.4.2")

            # 2) Register native fixture mkapfs + apfsck backed by transaction-ready APFS template
            template_path = tmp_path / "isc-template.bin"
            template_path.write_bytes(_make_transaction_ready_apfs_template())
            mkapfs_bin = _compile_c(
                ISC_FIXTURE_MKAPFS_C.replace("__TEMPLATE_PATH__", str(template_path)),
                tc_dir / "bin/mkapfs",
            )
            apfsck_bin = _compile_c(ISC_FIXTURE_APFSCK_C, tc_dir / "bin/apfsck")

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
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            # 3) verify-manifest CLI without PYTHONPATH -> pure JSON stdout
            res_verify = subprocess.run(
                [
                    sys.executable,
                    str(CLI_BACKEND),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc_dir),
                    "--work-dir",
                    str(work_dir),
                    "verify-manifest",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_verify.returncode, 0, res_verify.stderr)
            verified = json.loads(res_verify.stdout)
            self.assertTrue(verified["verified"])

            # 4) format-isc --output isc.img --verify-slot-bounds WITHOUT PYTHONPATH:
            #    - must NOT fail with ModuleNotFoundError: packed_ramdisk
            #    - stdout must parse directly with json.loads() with ZERO 'volume 1'/'volume 2' pollution
            res_isc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_BACKEND),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc_dir),
                    "--work-dir",
                    str(work_dir),
                    "format-isc",
                    "--output",
                    "isc.img",
                    "--verify-slot-bounds",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_isc.returncode, 0, f"stderr:\n{res_isc.stderr}\nstdout:\n{res_isc.stdout}")
            self.assertNotIn("ModuleNotFoundError", res_isc.stderr)
            self.assertTrue(res_isc.stdout.lstrip().startswith("{"), f"stdout polluted: {res_isc.stdout[:200]!r}")
            parsed = json.loads(res_isc.stdout)
            self.assertEqual(parsed["max_file_systems"], 4)
            self.assertIs(parsed["unshare_used"], False)
            self.assertIs(parsed["apfsck_passed"], True)
            self.assertEqual(
                parsed["slot_bounds_verified"],
                {"1": "rejected_as_expected", "101": "rejected_as_expected"},
            )
            names = [v["name"] for v in parsed["volumes"]]
            self.assertEqual(names, ["xART", "Hardware", "iSCPreboot"])
            # Official apfs-add-volumes.py prints 'volume 1 ...' / 'volume 2 ...'; verify they were captured cleanly
            self.assertTrue(any("volume 1" in line for line in parsed["helper_messages"]))
            self.assertTrue(any("volume 2" in line for line in parsed["helper_messages"]))

            # 5) inspect & check CLI without PYTHONPATH -> pure JSON stdout
            for subcmd in ("inspect", "check"):
                res_sub = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_BACKEND),
                        "--release-dir",
                        str(RELEASE_DIR),
                        "--toolchain-dir",
                        str(tc_dir),
                        "--work-dir",
                        str(work_dir),
                        subcmd,
                        "--image",
                        str(work_dir / "isc.img"),
                    ],
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_sub.returncode, 0, res_sub.stderr)
                json.loads(res_sub.stdout)

            # 6) Negative CLI: path traversal must exit non-zero and leave stdout empty
            res_neg = subprocess.run(
                [
                    sys.executable,
                    str(CLI_BACKEND),
                    "--release-dir",
                    str(RELEASE_DIR),
                    "--toolchain-dir",
                    str(tc_dir),
                    "--work-dir",
                    str(work_dir),
                    "format-isc",
                    "--output",
                    "../escape.img",
                ],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_neg.returncode, 0)
            self.assertEqual(res_neg.stdout, "")
            self.assertIn("ERROR:", res_neg.stderr)


if __name__ == "__main__":
    unittest.main()
