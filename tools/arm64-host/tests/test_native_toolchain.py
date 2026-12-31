# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Tests for Stage 1 ARM64 native build toolchain (real compilation, execution, and negative cases)."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PORT_ROOT / "src"))

from arm64_port.apfs_backend import parse_macho_inventory_bytes  # noqa: E402
from arm64_port.native_toolchain import (  # noqa: E402
    BuildConfig,
    _safe_extract_tar_gz,
    build_native_toolchain,
    reproduce_pinned_tarball,
    select_components,
    stage_pinned_source,
)
from arm64_port.pins import SourcePin, load_release_pins  # noqa: E402
from arm64_port.security import (  # noqa: E402
    ArchitectureError,
    HostInfo,
    IntegrityError,
    SecurityBoundaryError,
    ToolUnavailableError,
    detect_real_host,
    sha256_file,
)


def _make_signed_arm64_macho() -> tuple[bytes, str]:
    """Construct a minimal valid 64-bit ARM64 Mach-O with LC_CODE_SIGNATURE (SHA-256 CodeDirectory)."""
    # Build CodeDirectory (magic=0xfade0c02, hashType=2 (SHA-256) at byte offset 37)
    cd = bytearray(64)
    struct.pack_into(">II", cd, 0, 0xFADE0C02, len(cd))
    cd[37] = 2  # CS_HASHTYPE_SHA256
    expected_cdhash = hashlib.sha256(bytes(cd)).digest()[:20].hex()

    # Build SuperBlob (magic=0xfade0cc0, count=1, slot=0, offset=20)
    superblob = bytearray(20 + len(cd))
    struct.pack_into(">III", superblob, 0, 0xFADE0CC0, len(superblob), 1)
    struct.pack_into(">II", superblob, 12, 0, 20)
    superblob[20:] = cd

    # Mach-O 64-bit header (32 bytes) + LC_CODE_SIGNATURE (16 bytes) + SuperBlob
    sig_off = 48
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    lc_sig = struct.pack("<IIII", 0x1D, 16, sig_off, len(superblob))
    return hdr + lc_sig + bytes(superblob), expected_cdhash


def _pblk_frame(op: int, start_block: int, block_count: int, crc: int = 0) -> bytes:
    return struct.pack("<4sIQII", b"PBLK", op, start_block, block_count, crc)


class NativeToolchainTests(unittest.TestCase):
    def test_real_native_compile_and_execute_macho_inventory_and_blkstream(self):
        host = detect_real_host(require_authorized=True)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "toolchain"
            cfg = BuildConfig(
                release_dir=RELEASE_DIR,
                output_dir=out_dir,
                components=("macho-inventory", "blkstream-host"),
                link_mode="auto",
            )
            manifest = build_native_toolchain(cfg)
            self.assertEqual(manifest["schema"], 1)
            self.assertEqual(manifest["release_version"], "2.4.2")
            self.assertEqual(manifest["host"]["platform"], host.platform)
            self.assertEqual(manifest["host"]["machine"], host.machine)
            self.assertIs(manifest["policy"]["allow_distro_apfs_module"], False)
            self.assertIs(manifest["policy"]["allow_host_module_load"], False)
            self.assertTrue((out_dir / "manifest.json").is_file())
            self.assertTrue((out_dir / "SHA256SUMS").is_file())

            macho_bin = out_dir / "bin/macho-inventory"
            blkstream_bin = out_dir / "bin/blkstream-host"
            self.assertEqual(sha256_file(macho_bin), manifest["files"]["macho-inventory"])
            self.assertEqual(sha256_file(blkstream_bin), manifest["files"]["blkstream-host"])

            # 1) Execute real macho-inventory on a synthetic signed ARM64 Mach-O
            scan_dir = Path(tmp) / "scan-tree"
            scan_dir.mkdir()
            macho_bytes, expected_cdhash = _make_signed_arm64_macho()
            (scan_dir / "signed-arm64.macho").write_bytes(macho_bytes)
            (scan_dir / "plain.txt").write_text("not a macho\n", encoding="utf-8")

            inv_proc = subprocess.run(
                [str(macho_bin), str(scan_dir)],
                capture_output=True,
                check=True,
            )
            records = parse_macho_inventory_bytes(inv_proc.stdout)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["cpu"], 0x0100000C)
            self.assertEqual(records[0]["hash_type"], 2)
            self.assertEqual(records[0]["cdhash"], expected_cdhash)

            # 2) Execute real blkstream-host: positive WRITE + FILL_ZERO + FLUSH + DONE
            img = Path(tmp) / "blk.img"
            hb = Path(tmp) / "heartbeat"
            img.write_bytes(b"\x00" * (4 * 4096))
            payload = (b"ARM64PORT" * 512)[:4096]
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            stream = (
                _pblk_frame(1, 0, 1, crc)
                + payload
                + _pblk_frame(1, 1, 1, crc)
                + payload
                + _pblk_frame(2, 1, 1, 0)  # FILL_ZERO block 1
                + _pblk_frame(3, 0, 0, 0)  # FLUSH
                + _pblk_frame(4, 0, 0, 0)  # DONE
            )
            bs_proc = subprocess.run(
                [str(blkstream_bin), str(img), str(4 * 4096), str(hb)],
                input=stream,
                capture_output=True,
                check=True,
            )
            self.assertEqual(bs_proc.stdout.decode(), "READY\nOK\nOK\nOK\nOK\nOK\n")
            data = img.read_bytes()
            self.assertEqual(data[:4096], payload)
            self.assertEqual(data[4096:8192], b"\x00" * 4096)
            self.assertTrue(hb.is_file())

            # 3) Negative blkstream-host: bad CRC must fail before overwriting block 0
            bad_stream = _pblk_frame(1, 0, 1, crc ^ 1) + (b"\xff" * 4096)
            bad_proc = subprocess.run(
                [str(blkstream_bin), str(img), str(4 * 4096), str(hb)],
                input=bad_stream,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("ERR crc", bad_proc.stdout.decode())
            self.assertEqual(img.read_bytes()[:4096], payload)

    def test_reproducible_tarball_and_offline_archive_verification(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "sample-repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "hello.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "hello.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Compute exact expected digest via git archive | gzip -n -9
            tar_bytes = subprocess.check_output(
                ["git", "-C", str(repo), "archive", "--format=tar", f"--prefix=sample-{commit[:8]}/", commit]
            )
            gz_proc = subprocess.run(["gzip", "-n", "-9", "-c"], input=tar_bytes, capture_output=True, check=True)
            expected_sha = hashlib.sha256(gz_proc.stdout).hexdigest()

            pin = SourcePin(
                name="sample",
                git_url="https://example.invalid/sample.git",
                commit=commit,
                archive_sha256=expected_sha,
                archive_env="SAMPLE_ARCHIVE",
                patches=(),
                patch_sha256s=(),
            )
            out_tar = tmp_path / "cache" / pin.archive_filename
            sha = reproduce_pinned_tarball(pin, repo, out_tar, readonly_roots=(RELEASE_DIR,))
            self.assertEqual(sha, expected_sha)

            # Stage offline archive with verified SHA-256
            staged = stage_pinned_source(pin, pins, tmp_path / "work", source_cache=tmp_path / "cache")
            self.assertEqual((staged / "hello.txt").read_text(encoding="utf-8"), "v1\n")
            self.assertEqual((staged / ".pinned").read_text(encoding="utf-8"), pin.identity)

            # Negative: wrong archive_sha256 must be rejected
            bad_pin = SourcePin(
                name="sample",
                git_url=pin.git_url,
                commit=commit,
                archive_sha256="0" * 64,
                archive_env="SAMPLE_ARCHIVE",
                patches=(),
                patch_sha256s=(),
            )
            with self.assertRaises(IntegrityError):
                reproduce_pinned_tarball(bad_pin, repo, tmp_path / "bad.tar.gz", readonly_roots=(RELEASE_DIR,))

    def test_neg_pinned_archive_sha256_mismatch_rejected(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            cache.mkdir()
            (cache / pins.apfsprogs.archive_filename).write_bytes(b"corrupted-tarball")
            work = Path(tmp) / "work"
            work.mkdir()
            with self.assertRaises(IntegrityError):
                stage_pinned_source(pins.apfsprogs, pins, work, source_cache=cache)
            self.assertFalse((work / f"apfsprogs-{pins.apfsprogs.short_commit}").exists())

    def test_neg_local_git_cache_wrong_commit_rejected(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            git_repo = cache / "git/apfsprogs"
            git_repo.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(git_repo)], check=True)
            subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "t@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "T"], check=True)
            (git_repo / "README").write_text("wrong commit\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(git_repo), "add", "README"], check=True)
            subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "wrong"], check=True)
            work = Path(tmp) / "work"
            work.mkdir()
            with self.assertRaises(IntegrityError):
                stage_pinned_source(pins.apfsprogs, pins, work, source_cache=cache)

    def test_neg_missing_source_cache_without_network_rejected(self):
        pins = load_release_pins(RELEASE_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ToolUnavailableError):
                stage_pinned_source(pins.apfsprogs, pins, Path(tmp), source_cache=None, allow_network=False)

    def test_neg_archive_traversal_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # 1) Traversal member
            bad_tar = tmp_path / "traversal.tar.gz"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                info = tarfile.TarInfo("../escape.txt")
                info.size = 4
                tar.addfile(info, io.BytesIO(b"nope"))
            bad_tar.write_bytes(buf.getvalue())
            with self.assertRaises(SecurityBoundaryError):
                _safe_extract_tar_gz(bad_tar, tmp_path / "out1")

            # 2) Symlink member
            sym_tar = tmp_path / "symlink.tar.gz"
            buf2 = io.BytesIO()
            with tarfile.open(fileobj=buf2, mode="w:gz") as tar:
                info = tarfile.TarInfo("dir/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            sym_tar.write_bytes(buf2.getvalue())
            with self.assertRaises(SecurityBoundaryError):
                _safe_extract_tar_gz(sym_tar, tmp_path / "out2")

    def test_neg_unauthorized_arch_and_darwin_linux_only_components_rejected(self):
        with self.assertRaises(ArchitectureError):
            select_components("auto", HostInfo(platform="linux", machine="x86_64"))
        with self.assertRaises(ArchitectureError):
            select_components("mkapfs", HostInfo(platform="darwin", machine="arm64"))
        with self.assertRaises(ArchitectureError):
            select_components("all", HostInfo(platform="darwin", machine="arm64"))

    def test_neg_write_into_readonly_release_dir_rejected(self):
        cfg = BuildConfig(
            release_dir=RELEASE_DIR,
            output_dir=RELEASE_DIR / "should-never-exist",
            components=("macho-inventory",),
        )
        with self.assertRaises(SecurityBoundaryError):
            build_native_toolchain(cfg)
        self.assertFalse((RELEASE_DIR / "should-never-exist").exists())


if __name__ == "__main__":
    unittest.main()
