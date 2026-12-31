# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 AND LicenseRef-MITNC-1.1
"""Unit tests for APFS checkpoint identity and commit readback helpers in image/system_disk.py."""
import base64
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
from types import SimpleNamespace
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import time
import tomllib
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'image'))

import apfs_vm  # noqa: E402
import build_volumes  # noqa: E402
import system_disk  # noqa: E402


class IscVolumeLimitTests(unittest.TestCase):
    def test_apfsprogs_volume_limit_patch(self):
        pin = tomllib.loads(apfs_vm.LOCK.read_text())['apfsprogs']
        name = 'patches/apfsprogs-volume-limit.patch'
        self.assertIn(name, pin['patches'])
        self.assertIn('+++ b/apfsck/super.c', (apfs_vm.HERE / name).read_text())
        self.assertEqual((apfs_vm.HERE / (name + '.license')).read_text().splitlines(), [
            'SPDX-License-Identifier: GPL-2.0-only',
            'SPDX-FileCopyrightText: 2026 yzddmr6',
        ])
        self.assertIn('image/' + name, (REPO / 'NOTICE').read_text())

    @unittest.skipUnless(os.environ.get('APFSPROGS_ARCHIVE'), 'set APFSPROGS_ARCHIVE to build the pinned tools')
    def test_apfsck_isc_slots(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, APFS_PREBUILT_DIR=''):
            builder = apfs_vm.Tools(tmp)
            pin = builder.lock['apfsprogs']
            self.assertEqual(pin['archive_env'], 'APFSPROGS_ARCHIVE')
            os.environ['MAKEFLAGS'] = f'GIT_COMMIT={pin["commit"][:8]}'
            mkapfs, apfsck = builder.mkapfs(), builder.apfsck()
            tools = system_disk.volume_tools(mkapfs)
            path = Path(tmp) / 'isc.img'
            system_disk.isc_container(tools, mkapfs, path, build_volumes.UUID)
            self.assertEqual(path.stat().st_size, 1 << 30)
            image = tools.Image(path)
            with image.handle, image.map:
                cp = tools.Checkpoint(image)
                self.assertEqual(struct.unpack_from('<I', cp.sb, tools.NX_MAX_FS)[0], 4)
                subprocess.run([apfsck, path], check=True)
                for slots in (1, 101):
                    with self.subTest(slots=slots):
                        struct.pack_into('<I', cp.sb, tools.NX_MAX_FS, slots)
                        cp.put_superblock(image)  # Recompute checksums for both copies.
                        image.map.flush()
                        result = subprocess.run([apfsck, path], capture_output=True, text=True)
                        self.assertEqual(result.returncode, 1, result)
                        self.assertIn('Container superblock: bad maximum volume number.', result.stdout)


class SystemDiskCheckpointTests(unittest.TestCase):
    def _store(self, pages=32768):
        bitmap_count = system_disk.bitmap_blocks(pages)
        raw = {0: system_disk.store_header(pages, 0)}
        for b in range(1, 1 + bitmap_count):
            raw[b] = bytes(system_disk.PAGE)
        return system_disk.Store(lambda nums: {n: raw[n] for n in nums}, pages), bitmap_count

    def test_commit_check_of_hashes_partition_blocks_in_sorted_order(self):
        store, bitmap_count = self._store()
        first = 100
        sb = b'\xAB' * system_disk.PAGE
        commit = {5: sb, 0: sb}
        blocks, digest = system_disk.commit_check_of(store, first, commit)
        expected_blocks = [1 + bitmap_count + first, 1 + bitmap_count + first + 5]
        self.assertEqual(blocks, expected_blocks)
        self.assertEqual(digest, hashlib.sha256(sb + sb).hexdigest())

    def test_update_images_keeps_three_tuple_return(self):
        store, bitmap_count = self._store()
        first = 0
        writes = {1: b'\x11' * system_disk.PAGE}
        commit = {0: b'\x22' * system_disk.PAGE, 2: b'\x22' * system_disk.PAGE}
        with tempfile.TemporaryDirectory() as tmp:
            changed_count, pages_written, (check_blocks, digest) = system_disk.update_images(
                store, first, writes, [], commit, (1 + bitmap_count + store.pages) * system_disk.PAGE, Path(tmp)
            )
        self.assertEqual(changed_count, 1)
        self.assertEqual(pages_written, 3)
        self.assertEqual(len(check_blocks), 4)
        self.assertEqual(len(digest), 64)

    def test_transaction_exposes_checkpoint_block(self):
        tools = system_disk.volume_tools()
        desc_base, desc_blocks = 1, 2
        data_base, data_blocks = 3, 2
        omap_block, leaf_block = 5, 6
        sm_block = 7
        cib_block = 8
        ip_bm_block = 9

        def make_nxsb(xid):
            sb = bytearray(system_disk.PAGE)
            struct.pack_into('<QQII', sb, 8, 0, xid, 0x80000000 | tools.OBJECT_TYPE_NXSB, 0)
            sb[32:36] = b'NXSB'
            struct.pack_into('<II', sb, tools.NX_DESC_BLOCKS, desc_blocks, data_blocks)
            struct.pack_into('<qq', sb, tools.NX_DESC_BASE, desc_base, data_base)
            struct.pack_into('<IIIIII', sb, tools.NX_DESC_NEXT, 0, 0, 0, 2, 0, 0)
            struct.pack_into('<Q', sb, tools.NX_OMAP, omap_block)
            struct.pack_into('<Q', sb, tools.NX_SPACEMAN, 100)
            tools.seal(sb)
            return bytes(sb)

        old_sb = make_nxsb(7)
        new_sb = make_nxsb(8)
        cpm = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', cpm, 8, desc_base, 8, tools.OBJ_PHYSICAL | tools.OBJECT_TYPE_CHECKPOINT_MAP, 0)
        struct.pack_into('<II', cpm, 32, tools.CHECKPOINT_MAP_LAST, 1)
        struct.pack_into('<IIIIQQQ', cpm, 40, 0x80000000 | 0x5, 0, system_disk.PAGE, 0, 0, 100, sm_block)
        tools.seal(cpm)

        sm = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', sm, 8, 100, 8, 0x80000000 | 0x5, 0)
        struct.pack_into('<I', sm, tools.SM_PER_CHUNK, 16)
        struct.pack_into('<II', sm, 64, 1, 0)
        struct.pack_into('<I', sm, tools.SM_IP_BM_SIZE, 1)
        struct.pack_into('<I', sm, tools.SM_DEV_ADDR, 256)
        struct.pack_into('<Q', sm, 256, cib_block)
        struct.pack_into('<Q', sm, tools.SM_IP_COUNT, 1)
        struct.pack_into('<QQ', sm, tools.SM_IP_BM_BASE, ip_bm_block, 10)
        struct.pack_into('<I', sm, tools.SM_IP_BITMAP_OFFSET, 272)
        struct.pack_into('<H', sm, 272, 0)
        tools.seal(sm)

        cib = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', cib, 8, cib_block, 8, tools.OBJ_PHYSICAL | tools.OBJECT_TYPE_CIB, 0)
        struct.pack_into('<I', cib, 36, 0)
        tools.seal(cib)

        leaf = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', leaf, 8, leaf_block, 8, tools.OBJ_PHYSICAL | 0x2, 0)
        struct.pack_into('<HHII', leaf, 32, tools.BTNODE_ROOT | 2 | tools.BTNODE_FIXED_KV_SIZE, 0, 0, 0)
        tools.seal(leaf)

        omap = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', omap, 8, omap_block, 8, tools.OBJ_PHYSICAL | tools.OBJECT_TYPE_OMAP, 0)
        struct.pack_into('<Q', omap, 48, leaf_block)
        tools.seal(omap)

        blocks = {
            0: old_sb,
            desc_base: bytes(cpm),
            desc_base + 1: new_sb,
            sm_block: bytes(sm),
            cib_block: bytes(cib),
            ip_bm_block: bytes(system_disk.PAGE),
            omap_block: bytes(omap),
            leaf_block: bytes(leaf),
        }

        class FakeSource:
            def read(self, numbers):
                return {n: blocks[n] for n in numbers}

        txn = tools.Transaction(FakeSource())
        self.assertEqual(txn.checkpoint_block, desc_base + 1)
        self.assertEqual(bytes(txn.sb), new_sb)

    def test_system_update_exposes_checkpoint_identity_and_commit_check(self):
        pages = 32768
        bitmap_count = system_disk.bitmap_blocks(pages)
        installed_sb = b'\x33' * system_disk.PAGE
        new_sb = b'\x44' * system_disk.PAGE
        commit_block = 42
        commit = {0: new_sb, commit_block: new_sb}
        writes = {10: b'\x55' * system_disk.PAGE}
        part_bytes = (1 + bitmap_count + pages) * system_disk.PAGE

        class FakeStore:
            def __init__(self, read, count):
                self.pages = count
                self.bitmap = bytearray(bitmap_count * system_disk.PAGE)

            def has(self, page):
                return 0

            def block(self, page):
                return 1 + bitmap_count + page

            def window(self, first):
                return object()

        class FakeTxn:
            def __init__(self, win):
                self.checkpoint_block = 17
                self.sb = bytearray(installed_sb)
                self.old_xid = 7
                self.xid = 8
                self.copies = []
                self.freed = []

            def volumes(self):
                return []

            def commit(self):
                return writes, commit

        class FakeTools:
            APSB_ROLE = 0
            APSB_UUID = 0
            APSB_INCOMPAT = 0

            def Transaction(self, win):
                return FakeTxn(win)

            def Volume(self, win, block, apsb, files=False):
                return object()

            def replace_volumes(self, live, sources):
                return FakeTxn(live)

            def u64(self, buf, off):
                return 7

        fake_tools = FakeTools()
        first = 10
        with patch.object(system_disk, 'Store', FakeStore), \
             patch.object(system_disk, 'main_window', return_value=first), \
             patch.object(system_disk, 'volume_tools', return_value=fake_tools), \
             patch.object(system_disk, 'volumes_of', return_value={0: (0x1, 'OLD', 0), 2: (0x10, 'PRE', 0)}):
            upd = system_disk.SystemUpdate(lambda nums: {}, pages, image=None)
            upd.new = {0: (0x1, 'NEW', 0), 2: (0x10, 'PRE', 0)}
            upd.writers = {0: [], 2: ['linux-apfs']}
            self.assertEqual(upd.installed_checkpoint_block, 17)
            self.assertEqual(upd.installed_checkpoint_sha256, hashlib.sha256(installed_sb).hexdigest())
            plan, write = upd.replace(part_bytes)
            self.assertEqual(plan['commit_block'], commit_block)
            self.assertEqual(plan['commit_sha256'], hashlib.sha256(new_sb).hexdigest())
            self.assertNotIn('commit_check', plan)
            with tempfile.TemporaryDirectory() as tmp:
                result = write(Path(tmp))
            expected_blocks = [1 + bitmap_count + first, 1 + bitmap_count + first + commit_block]
            self.assertEqual(result['commit_check'], (expected_blocks, hashlib.sha256(new_sb + new_sb).hexdigest()))

            # Reject mismatched block 0 vs checkpoint superblock copies.
            commit.clear()
            commit.update({0: b'\x66' * system_disk.PAGE, commit_block: new_sb})
            with self.assertRaisesRegex(ValueError, 'matching checkpoint superblock pair'):
                upd.replace(part_bytes)

    def test_checkpoint_scanners_reject_missing_nxsb(self):
        import importlib.util
        tools = system_disk.volume_tools()
        desc_base, desc_blocks = 1, 2
        block0 = bytearray(system_disk.PAGE)
        struct.pack_into('<QQII', block0, 8, 0, 7, 0x80000000 | tools.OBJECT_TYPE_NXSB, 0)
        block0[32:36] = b'NXSB'
        struct.pack_into('<II', block0, tools.NX_DESC_BLOCKS, desc_blocks, 2)
        struct.pack_into('<qq', block0, tools.NX_DESC_BASE, desc_base, 3)
        tools.seal(block0)
        blocks = {0: bytes(block0), 1: bytes(system_disk.PAGE), 2: bytes(system_disk.PAGE)}

        class FakeSource:
            def read(self, numbers):
                return {n: blocks[n] for n in numbers}

        with self.assertRaisesRegex(SystemExit, 'no valid NXSB'):
            tools.Transaction(FakeSource())

        grow_path = REPO / 'image/apfs-tools/scripts/grow-data-store.py'
        spec = importlib.util.spec_from_file_location('grow_data_store', grow_path)
        grow = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(grow)

        class FakeImage:
            def __init__(self, buf):
                self.map = buf

            def block(self, number, kind=None):
                return bytearray(self.map[number * system_disk.PAGE:(number + 1) * system_disk.PAGE])

        buf = bytearray(4 * system_disk.PAGE)
        buf[:system_disk.PAGE] = block0
        with self.assertRaisesRegex(SystemExit, 'no valid NXSB'):
            grow.Checkpoint(FakeImage(buf))

    def test_copy_into_raises_eof_on_zero_copy_file_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'src.bin'
            dst = Path(tmp) / 'dst.bin'
            src.write_bytes(b'x' * 4096)
            dst.write_bytes(b'\0' * 4096)
            with patch.object(system_disk.os, 'copy_file_range', return_value=0, create=True):
                with self.assertRaisesRegex(EOFError, 'unexpected short copy'):
                    system_disk.copy_into(src, dst, 0)

    def test_sparse_copy_without_copy_file_range(self):
        with tempfile.TemporaryDirectory() as folder:
            source, disk = Path(folder) / 'source', Path(folder) / 'disk'
            with source.open('wb') as stream:
                stream.write(b'x' * (4 * system_disk.MIB + system_disk.PAGE))
                stream.seek(6 * system_disk.MIB)
                stream.write(b'end')
            data = source.read_bytes()
            expected = bytearray(b'.' * (len(data) + 2 * system_disk.PAGE))
            disk.write_bytes(expected)
            with source.open('rb') as stream:
                for start, end in system_disk.data_ranges(stream, len(data)):
                    expected[system_disk.PAGE + start:system_disk.PAGE + end] = data[start:end]
            with patch.object(system_disk, 'os', wraps=os) as host:
                del host.copy_file_range
                system_disk.copy_into(source, disk, system_disk.PAGE)
            self.assertEqual(disk.read_bytes(), expected)

    def test_store_image_rejects_short_raw_chunks(self):
        base = 1 + system_disk.bitmap_blocks(1)
        payload = bytes(range(256)) * (system_disk.PAGE // 256)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'store.img'
            writer = system_disk.SparseWriter(path, base + 1)
            writer.put(base, payload)
            writer.close()
            with system_disk.StoreImage(path, 1) as store:
                self.assertEqual(store.pages(0, 1), payload)
            size = path.stat().st_size
            for cut in (1, system_disk.PAGE):
                with self.subTest(cut=cut), path.open('r+b') as handle:
                    handle.truncate(size - cut)
                    with system_disk.StoreImage(path, 1) as store:
                        with self.assertRaisesRegex(OSError, 'short read'):
                            store.pages(0, 1)


class VolumePermissions(unittest.TestCase):
    def test_job_resets_private_installer_umask(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with tarfile.open(root / 'files.tar', 'w') as archive:
            archive.addfile(tarfile.TarInfo('Library/Displays/file'))
        with patch.object(apfs_vm, 'job') as job:
            apfs_vm.volume_job(None, 'Data', 'disk', 0, 'mkdir -p Cryptexes/OS\ntar -xpf files.tar', 'log')
        script = job.call_args.args[2]
        self.assertTrue(script.startswith('set -eu\nset -o pipefail\numask 022\n'))
        script = script.replace('cd /m', 'cd .')
        previous = os.umask(0o077)
        try:
            subprocess.run(['bash', '-c', 'mount() { :; }\numount() { :; }\n' + script], cwd=root, check=True)
        finally:
            os.umask(previous)
        for directory in ('Cryptexes', 'Cryptexes/OS', 'Library', 'Library/Displays'):
            self.assertEqual((root / directory).stat().st_mode & 0o777, 0o755)

    def test_overlay_parents(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / 'file').write_bytes(b'test')
        for volume in ('Project', 'Data'):
            recipe = dict(base=root, project_mounts=['usr/local'], file=[
                dict(volume=volume, path='usr/local/bin/tool', source='file', uid=os.getuid(), gid=os.getgid()),
                dict(volume=volume, path='usr/local/lib/link', link='../bin/tool')])
            path = root / volume
            first = build_volumes.overlay(path, volume, recipe, {}, {})
            with tarfile.open(path) as archive:
                entries = archive.getmembers()
                dirs = [e for e in entries if e.isdir()]
                self.assertEqual(entries[:len(dirs)], dirs)
                expected = {str(p) for e in entries if not e.isdir() for p in Path(e.name).parents if p.parts}
                self.assertEqual([e.name for e in dirs], sorted(expected, key=Path))
                self.assertTrue(all((e.mode, e.uid, e.gid) == (0o755, 0, 0) for e in dirs))
                self.assertTrue(archive.getmember('usr/local/lib/link').issym())
            if volume == 'Data':
                (root / 'usr').mkdir(mode=0o700)
                subprocess.run(['tar', '--no-overwrite-dir', '-xpf', path], cwd=root, check=True)
                self.assertEqual((root / 'usr').stat().st_mode & 0o777, 0o700)
                subprocess.run(['tar', '-df', path, '--starting-file', first], cwd=root, check=True)


class GuestJobCleanup(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.disk = self.root / 'disk.img'
        self.archive = self.root / 'test.initramfs'

    def run_job(self, timeout=False):
        tools = SimpleNamespace(work=self.root / 'sub', kernel=lambda: 'vmlinuz')

        def initramfs(_tools, _script, path, _binaries):
            path.write_bytes(b'initramfs')
            return path

        def run(command, stdout, **kwargs):
            if timeout:
                raise subprocess.TimeoutExpired(command, kwargs['timeout'])
            stdout.write(apfs_vm.OK + '\n')
            return subprocess.CompletedProcess(command, 0)

        with patch.object(apfs_vm, 'initramfs', initramfs), patch.object(apfs_vm.subprocess, 'run', run):
            return apfs_vm.job(tools, 'test', 'true', [(self.disk, False)], self.root / 'guest.log', timeout=5)

    def test_timeout_removes_initramfs(self):
        self.disk.touch()
        with self.assertRaisesRegex(apfs_vm.Failed, 'no result in 5 s'):
            self.run_job(timeout=True)
        self.assertFalse(self.archive.exists())

    def test_non_regular_disk_removes_initramfs(self):
        with self.assertRaisesRegex(apfs_vm.Failed, 'regular image files'):
            self.run_job()
        self.assertFalse(self.archive.exists())

    def test_success_removes_initramfs(self):
        self.disk.touch()
        self.assertIn(apfs_vm.OK, self.run_job())
        self.assertFalse(self.archive.exists())


# Guest sizing, 128 MiB disk, and timeout match prototype ref eff4fbd
# (tools/arm64-host/scripts/apfs-qemu-experiment.py:103,117-119); the 600 s per-guest
# budget also caps native test tools (qemu --version, mkapfs, apfsck) to avoid unbounded waits.
ARM64_CPUS = 2
ARM64_MEMORY_MIB = 1024
ARM64_JOB_TIMEOUT_S = 600
ARM64_DISK_MIB = 128


def _fake_elf(machine=183, endian=1, tail=b''):
    head = bytearray(64)
    head[0:6] = bytes((0x7F, ord('E'), ord('L'), ord('F'), 2, endian))
    struct.pack_into('<H', head, 18, machine)
    return bytes(head) + tail


def _fake_arm64_image(magic=b'ARMd'):
    head = bytearray(64)
    head[56:60] = magic
    return bytes(head)


def _write_arm64_kit(root, overrides=None, release='7.0.0-56-generic', drop=()):
    kit = root / 'kit'
    kit.mkdir(exist_ok=True)
    overrides = overrides or {}
    lines = ['[guest]', f'release = "{release}"', '', '[files]']
    for name in sorted(apfs_vm.ARM64_KIT_FILES):
        if name in drop:
            continue
        if name in overrides:
            data = overrides[name]
        elif name == 'Image':
            data = _fake_arm64_image()
        elif name == 'apfs.ko':
            data = _fake_elf(tail=f'\x00vermagic={release} SMP preempt mod_unload aarch64\x00'.encode())
        else:
            data = _fake_elf(tail=name.encode())
        path = kit / name
        path.write_bytes(data)
        lines.append(f'"{name}" = "{hashlib.sha256(data).hexdigest()}"')
    lock = root / 'arm64-apfs.lock.toml'
    lock.write_text('\n'.join(lines) + '\n')
    return kit, lock


class Arm64ApfsVmTests(unittest.TestCase):
    def test_default_x86_pins_and_command_unchanged(self):
        expected_release = tomllib.loads(apfs_vm.LOCK.read_text())['guest']['release']
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('APFS_')}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, clean_env, clear=True), \
             patch.object(apfs_vm.os, 'access', return_value=True):
            root = Path(tmp)
            disk = root / 'disk.img'
            disk.touch()
            tools = apfs_vm.Tools(root)
            self.assertEqual(tools.release, expected_release)
            seen = {}

            def fake_initramfs(_tools, _script, path, _binaries):
                path.write_bytes(b'cpio')
                return path

            def fake_run(command, stdout, **kwargs):
                seen['command'] = command
                seen['timeout'] = kwargs['timeout']
                stdout.write(apfs_vm.OK + '\n')
                return subprocess.CompletedProcess(command, 0)

            with patch.object(apfs_vm, 'initramfs', fake_initramfs), patch.object(apfs_vm.subprocess, 'run', fake_run):
                apfs_vm.job(tools, 'x86', 'true', [(disk, True)], root / 'x86.log')
            self.assertEqual(seen['timeout'], 7200)
            self.assertEqual(seen['command'], [
                'qemu-system-x86_64', '-enable-kvm', '-cpu', 'host', '-m', '4096', '-smp', '4',
                '-kernel', f'/boot/vmlinuz-{expected_release}', '-initrd', str(root / 'x86.initramfs'),
                '-append', 'console=ttyS0 panic=-1 loglevel=3', '-nographic', '-no-reboot',
                '-nodefaults', '-serial', 'stdio', '-drive',
                f'file={disk.resolve()},format=raw,if=virtio,cache=writeback,aio=threads,readonly=off,discard=unmap',
            ])

    def test_arm64_kit_validation_rejects_mixed_or_stale_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit, lock = _write_arm64_kit(root)
            with patch.object(apfs_vm, 'ARM64_LOCK', lock), \
                 patch.dict(os.environ, {'APFS_PREBUILT_DIR': str(root / 'nope'), 'APFS_GUEST_ROOT': str(root / 'nope')}):
                tools = apfs_vm.Arm64Tools(root / 'work', kit)
                self.assertEqual(tools.kernel(), (kit / 'Image').resolve())
                self.assertEqual(tools.module(), (kit / 'apfs.ko').resolve())
                self.assertEqual(tools.mkapfs(), (kit / 'mkapfs').resolve())
                self.assertEqual(tools.apfsck(), (kit / 'apfsck').resolve())
                self.assertEqual(tools.qemu(), (kit / 'qemu-system-aarch64').resolve())
                with self.assertRaisesRegex(apfs_vm.Failed, 'offline kit'):
                    tools.source('apfsprogs')

            with patch.object(apfs_vm, 'ARM64_LOCK', lock):
                with self.assertRaisesRegex(apfs_vm.Failed, 'does not exist'):
                    apfs_vm.Arm64Tools(root / 'work', root / 'missing-kit')

                # Stale/corrupted file fails SHA-256 verification.
                (kit / 'tar').write_bytes(_fake_elf(tail=b'tampered'))
                with self.assertRaisesRegex(apfs_vm.Failed, 'digest mismatch for tar'):
                    apfs_vm.Arm64Tools(root / 'work', kit)

                # Missing file fails verification.
                (kit / 'tar').unlink()
                with self.assertRaisesRegex(apfs_vm.Failed, 'missing regular file: tar'):
                    apfs_vm.Arm64Tools(root / 'work', kit)

            cases = [
                ('x86_64_elf', {'tar': _fake_elf(machine=62)}, 'AArch64 little-endian ELF64'),
                ('big_endian_elf', {'busybox': _fake_elf(endian=2)}, 'AArch64 little-endian ELF64'),
                ('bad_image_magic', {'Image': _fake_elf()}, 'raw AArch64 Linux Image'),
                ('wrong_vermagic', {'apfs.ko': _fake_elf(tail=b'\x00vermagic=6.14.0-29-generic SMP\x00')}, 'vermagic'),
                ('missing_vermagic', {'apfs.ko': _fake_elf(tail=b'no-vermagic')}, 'vermagic'),
            ]
            for label, overrides, pattern in cases:
                with self.subTest(case=label), tempfile.TemporaryDirectory() as sub:
                    sub_kit, sub_lock = _write_arm64_kit(Path(sub), overrides=overrides)
                    with patch.object(apfs_vm, 'ARM64_LOCK', sub_lock):
                        with self.assertRaisesRegex(apfs_vm.Failed, pattern):
                            apfs_vm.Arm64Tools(Path(sub) / 'work', sub_kit)

            with tempfile.TemporaryDirectory() as sub:
                sub_kit, sub_lock = _write_arm64_kit(Path(sub), drop=('tar',))
                with patch.object(apfs_vm, 'ARM64_LOCK', sub_lock):
                    with self.assertRaisesRegex(apfs_vm.Failed, 'required 14 kit files'):
                        apfs_vm.Arm64Tools(Path(sub) / 'work', sub_kit)

    def test_arm64_initramfs_layout_and_extra_binary_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit, lock = _write_arm64_kit(root)
            with patch.object(apfs_vm, 'ARM64_LOCK', lock):
                tools = apfs_vm.Arm64Tools(root / 'work', kit)
            with self.assertRaisesRegex(apfs_vm.Failed, 'extra guest binaries'):
                apfs_vm.initramfs(tools, 'true\n', root / 'bad.initramfs', binaries={'/usr/bin/x': kit / 'tar'})

            staged = {}

            def fake_find(cmd, cwd):
                stage = Path(cwd)
                for item in stage.rglob('*'):
                    rel = item.relative_to(stage).as_posix()
                    staged[rel] = ('link', os.readlink(item)) if item.is_symlink() else (
                        'dir' if item.is_dir() else ('file', item.stat().st_mode & 0o777, item.read_bytes()))
                return b'.\0'

            def fake_cpio(cmd, cwd, input, stdout, check):
                stdout.write(b'cpio')
                return subprocess.CompletedProcess(cmd, 0)

            with patch.object(apfs_vm.shutil, 'which', side_effect=AssertionError('must not search host PATH')), \
                 patch.object(apfs_vm.subprocess, 'check_output', fake_find), \
                 patch.object(apfs_vm.subprocess, 'run', fake_cpio):
                archive = apfs_vm.initramfs(tools, 'echo hi\n', root / 'arm64.initramfs')

            self.assertTrue(archive.is_file())
            self.assertFalse(archive.with_suffix('.d').exists())
            self.assertEqual(staged['lib/aarch64-linux-gnu'], ('link', '../usr/lib/aarch64-linux-gnu'))
            for name, guest in apfs_vm.ARM64_GUEST_BINS.items():
                self.assertEqual(staged[guest], ('file', 0o755, (kit / name).read_bytes()))
            for name in apfs_vm.ARM64_GUEST_LIBS:
                self.assertEqual(staged[f'usr/lib/aarch64-linux-gnu/{name}'], ('file', 0o644, (kit / name).read_bytes()))
            self.assertEqual(staged['apfs.ko'][2], (kit / 'apfs.ko').read_bytes())
            self.assertEqual(staged['init'], ('file', 0o755, apfs_vm.INIT.encode()))
            self.assertEqual(staged['job.sh'][2], b'echo hi\n')

    def test_arm64_job_command_and_fault_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit, lock = _write_arm64_kit(root)
            with patch.object(apfs_vm, 'ARM64_LOCK', lock):
                tools = apfs_vm.Arm64Tools(root / 'work', kit)
            disk = root / 'disk.img'
            disk.touch()
            archive = root / 'work/arm64.initramfs'

            def fake_initramfs(_tools, _script, path, _binaries):
                path.write_bytes(b'cpio')
                return path

            def run_with(rc=0, output=apfs_vm.OK + '\n', *, timeout_exc=False, disks=None, ranges=None,
                         binaries=None, writable=False):
                seen = {}

                def fake_run(command, stdout, **kwargs):
                    seen['command'] = command
                    seen['timeout'] = kwargs['timeout']
                    if timeout_exc:
                        raise subprocess.TimeoutExpired(command, kwargs['timeout'])
                    stdout.write(output)
                    return subprocess.CompletedProcess(command, rc)

                with patch.object(apfs_vm, 'initramfs', fake_initramfs), patch.object(apfs_vm.subprocess, 'run', fake_run):
                    out = apfs_vm.job(
                        tools, 'arm64', 'true', [(disk, writable)] if disks is None else disks,
                        root / 'arm64.log', memory_mib=ARM64_MEMORY_MIB, cpus=ARM64_CPUS, timeout=5,
                        ranges=ranges, binaries=binaries,
                    )
                return out, seen

            for writable, ro_flag in ((True, 'off'), (False, 'on')):
                with self.subTest(writable=writable):
                    out, seen = run_with(writable=writable)
                    self.assertIn(apfs_vm.OK, out)
                    self.assertEqual(seen['timeout'], 5)
                    self.assertFalse(archive.exists())
                    self.assertEqual(seen['command'], [
                        str((kit / 'qemu-system-aarch64').resolve()), '-machine', 'virt,accel=tcg', '-cpu', 'max',
                        '-m', '1024', '-smp', '2', '-kernel', str((kit / 'Image').resolve()),
                        '-initrd', str(archive), '-append', 'console=ttyAMA0 panic=-1 loglevel=3',
                        '-no-reboot', '-nodefaults', '-nic', 'none', '-no-user-config',
                        '-monitor', 'none', '-display', 'none', '-serial', 'stdio',
                        '-drive', f'id=disk0,file={disk.resolve()},format=raw,if=none,cache=writeback,aio=threads,'
                                  f'readonly={ro_flag},discard=unmap',
                        '-device', 'virtio-blk-pci,drive=disk0,serial=apfs0',
                    ])

            comma_disk = root / 'dir,one/disk,a.img'
            comma_disk.parent.mkdir()
            comma_disk.touch()
            base = str(root.resolve()).replace(',', ',,')
            _, seen = run_with(disks=[(comma_disk, False)])
            self.assertEqual(seen['timeout'], 5)
            self.assertEqual(
                seen['command'][seen['command'].index('-drive') + 1],
                f'id=disk0,file={base}/dir,,one/disk,,a.img,format=raw,if=none,cache=writeback,aio=threads,'
                'readonly=on,discard=unmap',
            )

            for output in ('job output\r\nAPFS-JOB-OK\r\n', 'job output\nAPFS-JOB-OK\nAPFS-JOB-OK\n'):
                with self.subTest(accept=output):
                    out, seen = run_with(0, output)
                    self.assertIn(apfs_vm.OK, out)
                    self.assertEqual(seen['timeout'], 5)
                    self.assertFalse(archive.exists())
                    if '\r\n' in output:
                        self.assertIn(b'APFS-JOB-OK\r\n', (root / 'arm64.log').read_bytes())

            faults = [
                ('zero_disks', dict(disks=[]), 'single disk'),
                ('two_disks', dict(disks=[(disk, True), (disk, False)]), 'single disk'),
                ('ranges', dict(ranges={0: (0, 4096)}), 'disk ranges'),
                ('extra_binaries', dict(binaries={'/usr/bin/x': kit / 'tar'}), 'extra guest binaries'),
                ('non_regular_disk', dict(disks=[(root, False)]), 'regular image files'),
            ]
            for label, kwargs, pattern in faults:
                with self.subTest(fault=label):
                    with self.assertRaisesRegex(apfs_vm.Failed, pattern):
                        run_with(**kwargs)
                    self.assertFalse(archive.exists())

            for rc, output in (
                (1, 'APFS-JOB-OK\n'), (1, 'APFS-JOB-FAILED 1\n'),
                (0, 'booted without marker\n'), (0, 'prefix APFS-JOB-OK suffix\n'),
                (0, 'xAPFS-JOB-OK\n'), (0, ' APFS-JOB-OK\n'),
                (0, 'APFS-JOB-OKx\n'), (0, 'APFS-JOB-OK \n'),
                (0, 'APFS-JOB-FAILED 1\nAPFS-JOB-OK\n'), (0, 'APFS-JOB-OK\nAPFS-JOB-FAILED 1\n'),
                (0, 'APFS-JOB-FAILED insmod\nAPFS-JOB-OK\n'), (0, 'APFS-JOB-OK\nAPFS-JOB-FAILED insmod\n'),
                (0, 'APFS-JOB-FAILED\n'), (0, 'APFS-JOB-FAILED\nAPFS-JOB-OK\n'),
                (0, 'APFS-JOB-OK\nAPFS-JOB-FAILED\n'),
            ):
                with self.subTest(rc=rc, output=output):
                    with self.assertRaisesRegex(apfs_vm.Failed, 'helper arm64 failed'):
                        run_with(rc, output)
                    self.assertFalse(archive.exists())
            with self.subTest(reject='timeout'):
                with self.assertRaisesRegex(apfs_vm.Failed, 'no result in 5 s'):
                    run_with(timeout_exc=True)
                self.assertFalse(archive.exists())

            # Common volume_job protocol works unchanged for single disk and rejects ranges/multi-disk inputs.
            def fake_ok_run(command, stdout, **kwargs):
                stdout.write(apfs_vm.OK + '\n')
                return subprocess.CompletedProcess(command, 0)

            with patch.object(apfs_vm, 'initramfs', fake_initramfs), patch.object(apfs_vm.subprocess, 'run', fake_ok_run):
                self.assertIn(apfs_vm.OK, apfs_vm.volume_job(
                    tools, 'arm64', disk, 0, 'true', root / 'vol.log', writable=False,
                    memory_mib=ARM64_MEMORY_MIB, cpus=ARM64_CPUS, timeout=5,
                ))
                with self.assertRaisesRegex(apfs_vm.Failed, 'disk ranges'):
                    apfs_vm.volume_job(tools, 'arm64', (disk, 0, 4096), 0, 'true', root / 'vol.log')
                with self.assertRaisesRegex(apfs_vm.Failed, 'single disk'):
                    apfs_vm.volume_job(tools, 'arm64', disk, 0, 'true', root / 'vol.log', inputs={'in0': (disk, 'file')})

    def test_arm64_log_dir_creates_unique_subdirs_preserving_prior_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parent = root / 'logs-parent'
            fallback_tmp = root / 'work-tmp'
            with patch.dict(os.environ, {'APFS_ARM64_LOGS': str(parent)}):
                run1 = _arm64_log_dir(fallback_tmp)
                self.assertEqual(run1.parent, parent)
                self.assertTrue(run1.name.startswith('apfs-'))
                self.assertTrue(run1.is_dir())
                (run1 / 'summary.json').write_text('{"run": 1}\n')

                run2 = _arm64_log_dir(fallback_tmp)
                self.assertNotEqual(run2, run1)
                self.assertEqual(run2.parent, parent)
                self.assertTrue(run2.name.startswith('apfs-'))
                self.assertTrue(run2.is_dir())
                self.assertEqual((run1 / 'summary.json').read_text(), '{"run": 1}\n')
                self.assertFalse((run2 / 'summary.json').exists())

            clean_env = {k: v for k, v in os.environ.items() if k != 'APFS_ARM64_LOGS'}
            with patch.dict(os.environ, clean_env, clear=True):
                fallback = _arm64_log_dir(fallback_tmp)
                self.assertEqual(fallback, fallback_tmp / 'logs')
                self.assertTrue(fallback.is_dir())

    def test_initramfs_cleanup_and_publish_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit, lock = _write_arm64_kit(root)
            with patch.object(apfs_vm, 'ARM64_LOCK', lock):
                arm_tools = apfs_vm.Arm64Tools(root / 'work', kit)

            out_dir = root / 'out'
            sentinel = out_dir / 'sample.d/sentinel'
            sentinel.parent.mkdir(parents=True)
            sentinel.write_bytes(b'do-not-delete')
            archive, fresh = out_dir / 'sample.initramfs', out_dir / 'fresh.initramfs'

            def assert_clean(expected_names):
                self.assertEqual({p.name for p in out_dir.iterdir()}, expected_names)
                self.assertEqual(sentinel.read_bytes(), b'do-not-delete')

            for payload in (b'cpio-v1', b'cpio-v2'):
                def ok_cpio(cmd, stdout, data=payload, **_):
                    stdout.write(data)
                    return subprocess.CompletedProcess(cmd, 0)

                with patch.object(apfs_vm.subprocess, 'check_output', return_value=b'.\0'), \
                     patch.object(apfs_vm.subprocess, 'run', ok_cpio):
                    self.assertEqual(apfs_vm.initramfs(arm_tools, 'echo ok\n', archive), archive)
                self.assertEqual(archive.read_bytes(), payload)
                assert_clean({'sample.d', 'sample.initramfs'})

            real_copy2 = shutil.copy2

            def fail_copy2(src, dst, *args, **kwargs):
                fail_copy2.n += 1
                if fail_copy2.n == 3:
                    raise OSError('injected copy2 failure')
                return real_copy2(src, dst, *args, **kwargs)

            def fail_cpio(exc):
                def run(cmd, stdout, **_):
                    stdout.write(b'partial-cpio-data')
                    stdout.flush()
                    raise exc
                return run

            cases = [
                ('copy2', fresh, OSError, patch.object(apfs_vm.shutil, 'copy2', fail_copy2)),
                ('find', archive, subprocess.CalledProcessError,
                 patch.object(apfs_vm.subprocess, 'check_output', side_effect=subprocess.CalledProcessError(1, ['find']))),
                ('cpio_fresh', fresh, subprocess.CalledProcessError,
                 patch.object(apfs_vm.subprocess, 'run', fail_cpio(subprocess.CalledProcessError(2, ['cpio'])))),
                ('cpio_existing', archive, subprocess.CalledProcessError,
                 patch.object(apfs_vm.subprocess, 'run', fail_cpio(subprocess.CalledProcessError(2, ['cpio'])))),
                ('cpio_interrupt', fresh, KeyboardInterrupt,
                 patch.object(apfs_vm.subprocess, 'run', fail_cpio(KeyboardInterrupt()))),
            ]
            for label, target, exc_type, ctx in cases:
                with self.subTest(case=label):
                    fail_copy2.n = 0
                    with patch.object(apfs_vm.subprocess, 'check_output', return_value=b'.\0'), ctx:
                        with self.assertRaises(exc_type):
                            apfs_vm.initramfs(arm_tools, 'echo fail\n', target)
                    self.assertFalse(fresh.exists())
                    self.assertEqual(archive.read_bytes(), b'cpio-v2')
                    assert_clean({'sample.d', 'sample.initramfs'})

    def test_real_arm64_lock_schema_digests_and_provenance(self):
        self.assertEqual(apfs_vm.ARM64_LOCK, REPO / 'pins/arm64-apfs.lock.toml')
        lock = tomllib.loads(apfs_vm.ARM64_LOCK.read_text())
        expected = {
            'Image', 'apfs.ko', 'apfsck', 'busybox', 'getfattr', 'ld-linux-aarch64.so.1',
            'libacl.so.1', 'libc.so.6', 'libpcre2-8.so.0', 'libselinux.so.1',
            'mkapfs', 'qemu-system-aarch64', 'setfattr', 'tar',
        }
        self.assertEqual(apfs_vm.ARM64_KIT_FILES, expected)
        self.assertEqual(set(lock['files']), expected)
        for name, digest in lock['files'].items():
            self.assertRegex(digest, r'^[0-9a-f]{64}$', msg=name)

        guest = lock['guest']
        self.assertEqual((guest['release'], guest['version']), ('7.0.0-56-generic', '7.0.0-56.56'))
        self.assertEqual(
            (guest['image_deb'], guest['headers_deb'], guest['common_headers_deb']),
            ('linux-image-7.0.0-56-generic_7.0.0-56.56_arm64.deb',
             'linux-headers-7.0.0-56-generic_7.0.0-56.56_arm64.deb',
             'linux-headers-7.0.0-56_7.0.0-56.56_all.deb'),
        )
        self.assertEqual(guest['config_sha256'], '1e26ab952c3936690280aaa77da4eee1dc5f57348ffb7b1510748645c0d52e95')
        for key in ('image_deb_sha256', 'headers_deb_sha256', 'common_headers_deb_sha256', 'config_sha256'):
            self.assertRegex(guest[key], r'^[0-9a-f]{64}$', msg=key)

        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / 'kit'
            kit.mkdir()
            (kit / 'Image').write_bytes(_fake_arm64_image())
            with self.assertRaisesRegex(apfs_vm.Failed, f"digest mismatch for Image:.*expected {lock['files']['Image']}"):
                apfs_vm.Arm64Tools(Path(tmp) / 'work', kit)

    def test_arm64_integration_apfsck_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit, lock = _write_arm64_kit(root)
            for mode in ('timeout', 'nonzero', 'success'):
                with self.subTest(mode=mode):
                    logs_parent = root / f'logs-{mode}'
                    events, seen = [], {}

                    def fake_run(cmd, **kwargs):
                        exe = Path(cmd[0]).name
                        events.append(exe)
                        if exe == 'mkapfs':
                            seen['disk'] = cmd[-1]
                            return subprocess.CompletedProcess(cmd, 0, stdout='mkapfs ok\n', stderr='')
                        if exe == 'apfsck':
                            seen['apfsck'] = (cmd, kwargs.get('timeout'))
                            if mode == 'timeout':
                                kwargs['stdout'].write('checking...\n')
                                raise subprocess.TimeoutExpired(cmd, kwargs['timeout'])
                            kwargs['stdout'].write('corrupt container\n' if mode == 'nonzero' else 'container clean\n')
                            return subprocess.CompletedProcess(cmd, 1 if mode == 'nonzero' else 0)
                        raise AssertionError(f'unexpected subprocess.run: {cmd}')

                    def fake_volume_job(_tools, name, *args, **kwargs):
                        events.append(name)
                        return {
                            'pr1-write': 'WRITER-ZERO-ENODATA-OK\nAPFS-JOB-OK\n',
                            'pr1-read-ro': 'READER-ZERO-ENODATA-OK\nREADER-VERIFY-OK\nAPFS-JOB-OK\n',
                        }[name]

                    case = Arm64ApfsIntegrationTests('test_arm64_tcg_apfs_roundtrip')
                    with patch.dict(os.environ, {'APFS_ARM64_KIT': str(kit), 'APFS_ARM64_LOGS': str(logs_parent)}), \
                         patch.object(apfs_vm, 'ARM64_LOCK', lock), \
                         patch.object(sys.modules[__name__], 'ARM64_DISK_MIB', 1), \
                         patch.object(subprocess, 'check_output', return_value='QEMU emulator version 10.2.1\n'), \
                         patch.object(subprocess, 'run', fake_run), \
                         patch.object(apfs_vm, 'volume_job', fake_volume_job):
                        if mode == 'timeout':
                            with self.assertRaises(subprocess.TimeoutExpired):
                                case.test_arm64_tcg_apfs_roundtrip()
                        elif mode == 'nonzero':
                            with self.assertRaisesRegex(AssertionError, 'corrupt container'):
                                case.test_arm64_tcg_apfs_roundtrip()
                        else:
                            case.test_arm64_tcg_apfs_roundtrip()

                    self.assertEqual(seen['apfsck'], ([str((kit / 'apfsck').resolve()), seen['disk']], 600))
                    self.assertEqual(Path(seen['disk']).name, 'apfs-sample.img')
                    log_dir, = logs_parent.glob('apfs-*')
                    apfsck_text = (log_dir / 'apfsck.log').read_text()
                    if mode == 'success':
                        self.assertEqual(events, ['mkapfs', 'pr1-write', 'apfsck', 'pr1-read-ro'])
                        self.assertIn('[apfsck rc=0]', apfsck_text)
                        self.assertEqual(json.loads((log_dir / 'summary.json').read_text())['apfsck_rc'], 0)
                    else:
                        self.assertEqual(events, ['mkapfs', 'pr1-write', 'apfsck'])
                        self.assertFalse((log_dir / 'summary.json').exists())
                        expected_tag = '[apfsck timeout after 600 s]' if mode == 'timeout' else '[apfsck rc=1]'
                        self.assertIn(expected_tag, apfsck_text)


def _arm64_log_dir(tmp):
    parent_env = os.environ.get('APFS_ARM64_LOGS')
    if parent_env:
        parent = Path(parent_env)
        parent.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix='apfs-', dir=parent))
    log_dir = tmp / 'logs'
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def _exclusion_probe_tar_b64():
    buf = io.BytesIO()
    payload = b'exclude-check\n'
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo('excl.txt')
        # QEMU TCG guest starts near the Unix epoch; use mtime 0 so GNU tar does not emit a future-timestamp warning.
        info.size, info.mode, info.uid, info.gid, info.mtime = len(payload), 0o644, 501, 20, 0
        info.pax_headers = {
            'SCHILY.xattr.osx.example': 'kept',
            'SCHILY.xattr.osx.com.apple.decmpfs': 'blocked-decmpfs',
            'SCHILY.xattr.osx.com.apple.fs.symlink': 'blocked-symlink',
            'SCHILY.xattr.osx.com.apple.fs.firmlink': 'blocked-firmlink',
            'SCHILY.xattr.osx.com.apple.ResourceFork': 'blocked-resource-fork',
        }
        archive.addfile(info, io.BytesIO(payload))
    return base64.b64encode(buf.getvalue()).decode('ascii')


@unittest.skipUnless(os.environ.get('APFS_ARM64_KIT'), 'set APFS_ARM64_KIT to run the ARM64 TCG APFS integration test')
class Arm64ApfsIntegrationTests(unittest.TestCase):
    """Opt-in unprivileged ARM64 TCG synthetic single-volume APFS test (RFC #240 PR 1).

    Requires APFS_ARM64_KIT pointing to a trusted, read-only offline ARM64 kit directory matching
    pins/arm64-apfs.lock.toml. When APFS_ARM64_LOGS is set, it is treated as a parent directory
    and each run writes job/tool logs and summary.json into a unique apfs-* subdirectory beneath
    it without removing or overwriting prior runs (when unset, logs stay under the temporary
    directory):

        APFS_ARM64_KIT=/path/to/kit APFS_ARM64_LOGS=/path/to/logs \\
            python3 -m unittest tests.image.test_system_disk.Arm64ApfsIntegrationTests

    Exercises a synthetic 128 MiB APFS image only (2 vCPU, 1024 MiB RAM, 600 s timeout); does not
    claim real Apple volume, KVM, or full bundle support. Any tar warning in this test is treated
    as fatal.
    """

    def test_arm64_tcg_apfs_roundtrip(self):
        kit = Path(os.environ['APFS_ARM64_KIT'])
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_dir = _arm64_log_dir(tmp)
            print(f'ARM64 APFS logs: {log_dir}')
            tools = apfs_vm.Arm64Tools(tmp / 'work', kit)
            qemu_ver = subprocess.check_output(
                [str(tools.qemu()), '--version'], text=True, timeout=ARM64_JOB_TIMEOUT_S,
            ).splitlines()[0]

            disk = tmp / 'apfs-sample.img'
            with disk.open('wb') as stream:
                stream.truncate(ARM64_DISK_MIB << 20)

            t0 = time.monotonic()
            mkapfs_res = subprocess.run(
                [str(tools.mkapfs()), '-L', 'PR1Sample', str(disk)],
                capture_output=True, text=True, check=False, timeout=ARM64_JOB_TIMEOUT_S,
            )
            t_mkapfs = time.monotonic() - t0
            (log_dir / 'mkapfs.log').write_text(mkapfs_res.stdout + mkapfs_res.stderr)
            self.assertEqual(mkapfs_res.returncode, 0, mkapfs_res.stdout + mkapfs_res.stderr)

            hello_sha = hashlib.sha256(b'hello-tmpfs-payload\n').hexdigest()
            tool_sha = hashlib.sha256(b'#!/bin/sh\necho ok\n').hexdigest()
            meta_sha = hashlib.sha256(b'hello-apfs-xattr\n').hexdigest()
            excl_sha = hashlib.sha256(b'exclude-check\n').hexdigest()

            tar_helper = """run_tar() {
    rm -f /tmp/tar.err
    rc=0
    /usr/bin/tar "$@" 2>/tmp/tar.err || rc=$?
    if [ -s /tmp/tar.err ]; then
        cat /tmp/tar.err >&2
        return 1
    fi
    return "$rc"
}
"""
            writer_script = build_volumes.ARCHIVE_OPTIONS + tar_helper + """test "$(cat /sys/block/vda/serial)" = apfs0
test "$(cat /sys/block/vda/ro)" = 0

mkdir -p /tmp/src/dir /tmp/src/bin /m/from-tmpfs
printf 'hello-tmpfs-payload\\n' > /tmp/src/dir/hello.txt
chmod 0640 /tmp/src/dir/hello.txt
chown 501:20 /tmp/src/dir/hello.txt
ln /tmp/src/dir/hello.txt /tmp/src/dir/hello.hard
ln -s hello.txt /tmp/src/dir/hello.sym
chmod 0750 /tmp/src/dir
chown 501:20 /tmp/src/dir
printf '#!/bin/sh\\necho ok\\n' > /tmp/src/bin/tool
chmod 0755 /tmp/src/bin/tool
chown 0:0 /tmp/src/bin/tool
run_tar -C /tmp/src -cpf /tmp/tmpfs.tar dir bin
run_tar -C /m/from-tmpfs --numeric-owner -xpf /tmp/tmpfs.tar

mkdir -p /m/.scratch/sub /m/from-apfs
printf 'hello-apfs-xattr\\n' > /m/.scratch/sub/meta.txt
chmod 0640 /m/.scratch/sub/meta.txt
chown 501:20 /m/.scratch/sub/meta.txt
ln /m/.scratch/sub/meta.txt /m/.scratch/sub/meta.hard
ln -s meta.txt /m/.scratch/sub/meta.sym
/usr/bin/setfattr -n osx.example -v sample-value /m/.scratch/sub/meta.txt
/usr/bin/setfattr -n trusted.apfs.archive_flags -v 0x01000000 /m/.scratch/sub/meta.txt
printf 'zero-flags\\n' > /m/.scratch/sub/zero.txt
chmod 0644 /m/.scratch/sub/zero.txt
/usr/bin/setfattr -n trusted.apfs.archive_flags -v 0x01000000 /m/.scratch/sub/zero.txt
/usr/bin/setfattr -n trusted.apfs.archive_flags -v 0x00000000 /m/.scratch/sub/zero.txt
if err=$(/usr/bin/getfattr --absolute-names -n trusted.apfs.archive_flags /m/.scratch/sub/zero.txt 2>&1); then
    echo "unexpected archive_flags on zero.txt: $err" >&2
    exit 1
fi
case "$err" in
    *"No such attribute"*|*"No data available"*) echo "WRITER-ZERO-ENODATA-OK" ;;
    *) echo "unexpected zero archive_flags error: $err" >&2; exit 1 ;;
esac
chmod 0750 /m/.scratch/sub
chown 501:20 /m/.scratch/sub
run_tar -C /m/.scratch -cpf /tmp/apfs.tar sub
run_tar -C /m/from-apfs --numeric-owner -xpf /tmp/apfs.tar
rm -rf /m/.scratch

mkdir -p /m/from-excl
printf '%s' "$EXCL_TAR_B64" | base64 -d > /tmp/excl.tar
run_tar -C /m/from-excl --numeric-owner -xpf /tmp/excl.tar
sync
"""
            t_w0 = time.monotonic()
            write_out = apfs_vm.volume_job(
                tools, 'pr1-write', disk, 0, writer_script, log_dir / 'write.log',
                env={'EXCL_TAR_B64': _exclusion_probe_tar_b64()}, writable=True,
                memory_mib=ARM64_MEMORY_MIB, cpus=ARM64_CPUS, timeout=ARM64_JOB_TIMEOUT_S,
            )
            t_write = time.monotonic() - t_w0
            self.assertIn('WRITER-ZERO-ENODATA-OK', write_out)
            sha_after_write = apfs_vm.sha256_file(disk)

            t_c0 = time.monotonic()
            apfsck_log = log_dir / 'apfsck.log'
            with apfsck_log.open('w') as log:
                try:
                    apfsck_res = subprocess.run(
                        [str(tools.apfsck()), str(disk)],
                        stdout=log, stderr=subprocess.STDOUT, check=False, timeout=ARM64_JOB_TIMEOUT_S,
                    )
                except subprocess.TimeoutExpired:
                    log.write(f'\n[apfsck timeout after {ARM64_JOB_TIMEOUT_S} s]\n')
                    raise
                log.write(f'\n[apfsck rc={apfsck_res.returncode}]\n')
            t_apfsck = time.monotonic() - t_c0
            self.assertEqual(apfsck_res.returncode, 0, apfsck_log.read_text(errors='replace'))
            apfsck_rc = apfsck_res.returncode
            sha_before_read = apfs_vm.sha256_file(disk)
            self.assertEqual(sha_before_read, sha_after_write)

            reader_script = build_volumes.ARCHIVE_OPTIONS + tar_helper + f"""test "$(cat /sys/block/vda/serial)" = apfs0
test "$(cat /sys/block/vda/ro)" = 1
grep -q ' /m apfs ro[, ]' /proc/mounts
if touch /m/ro-write-check 2>/dev/null; then
    echo "unexpected write on RO mount" >&2
    exit 1
fi

test "$(stat -c '%u %g %a' /m/from-tmpfs/dir)" = "501 20 750"
test "$(stat -c '%h %u %g %a' /m/from-tmpfs/dir/hello.txt)" = "2 501 20 640"
test "$(stat -c '%i' /m/from-tmpfs/dir/hello.txt)" = "$(stat -c '%i' /m/from-tmpfs/dir/hello.hard)"
test "$(readlink /m/from-tmpfs/dir/hello.sym)" = "hello.txt"
set -- $(sha256sum /m/from-tmpfs/dir/hello.txt)
test "$1" = "{hello_sha}"
test "$(stat -c '%u %g %a' /m/from-tmpfs/bin/tool)" = "0 0 755"
set -- $(sha256sum /m/from-tmpfs/bin/tool)
test "$1" = "{tool_sha}"

test "$(stat -c '%u %g %a' /m/from-apfs/sub)" = "501 20 750"
test "$(stat -c '%h %u %g %a' /m/from-apfs/sub/meta.txt)" = "2 501 20 640"
test "$(stat -c '%i' /m/from-apfs/sub/meta.txt)" = "$(stat -c '%i' /m/from-apfs/sub/meta.hard)"
test "$(readlink /m/from-apfs/sub/meta.sym)" = "meta.txt"
set -- $(sha256sum /m/from-apfs/sub/meta.txt)
test "$1" = "{meta_sha}"
meta_osx=$(/usr/bin/getfattr --absolute-names -e text -n osx.example /m/from-apfs/sub/meta.txt)
grep -qx 'osx\\.example="sample-value"' <<EOF
$meta_osx
EOF
meta_flags=$(/usr/bin/getfattr --absolute-names -e hex -n trusted.apfs.archive_flags /m/from-apfs/sub/meta.txt)
grep -qx 'trusted\\.apfs\\.archive_flags=0x01000000' <<EOF
$meta_flags
EOF
if err=$(/usr/bin/getfattr --absolute-names -n trusted.apfs.archive_flags /m/from-apfs/sub/zero.txt 2>&1); then
    echo "unexpected archive_flags on zero.txt: $err" >&2
    exit 1
fi
case "$err" in
    *"No such attribute"*|*"No data available"*) echo "READER-ZERO-ENODATA-OK" ;;
    *) echo "unexpected zero archive_flags error: $err" >&2; exit 1 ;;
esac

test "$(stat -c '%u %g %a' /m/from-excl/excl.txt)" = "501 20 644"
set -- $(sha256sum /m/from-excl/excl.txt)
test "$1" = "{excl_sha}"
excl_dump=$(/usr/bin/getfattr --absolute-names -d -m - -e text /m/from-excl/excl.txt)
grep -qx 'osx\\.example="kept"' <<EOF
$excl_dump
EOF
for forbidden in osx.com.apple.decmpfs osx.com.apple.fs.symlink osx.com.apple.fs.firmlink osx.com.apple.ResourceFork; do
    if grep -Fq "$forbidden" <<EOF
$excl_dump
EOF
    then
        echo "excluded xattr present on APFS: $forbidden" >&2
        exit 1
    fi
done

run_tar -C /m -cpf /tmp/readback.tar from-tmpfs from-apfs from-excl
echo "READER-VERIFY-OK"
"""
            t_r0 = time.monotonic()
            read_out = apfs_vm.volume_job(
                tools, 'pr1-read-ro', disk, 0, reader_script, log_dir / 'read-ro.log',
                writable=False, memory_mib=ARM64_MEMORY_MIB, cpus=ARM64_CPUS, timeout=ARM64_JOB_TIMEOUT_S,
            )
            t_read = time.monotonic() - t_r0
            self.assertIn('READER-ZERO-ENODATA-OK', read_out)
            self.assertIn('READER-VERIFY-OK', read_out)
            sha_after_read = apfs_vm.sha256_file(disk)
            self.assertEqual(sha_after_read, sha_before_read)

            summary = {
                'host': platform.platform(),
                'qemu_version': qemu_ver,
                'cpus': ARM64_CPUS,
                'memory_mib': ARM64_MEMORY_MIB,
                'job_timeout_s': ARM64_JOB_TIMEOUT_S,
                'disk_mib': ARM64_DISK_MIB,
                'apfsck_rc': apfsck_rc,
                'timings_s': {
                    'mkapfs': round(t_mkapfs, 3),
                    'write_job': round(t_write, 3),
                    'apfsck': round(t_apfsck, 3),
                    'read_ro_job': round(t_read, 3),
                    'total': round(time.monotonic() - t0, 3),
                },
                'disk_sha256': {
                    'after_write': sha_after_write,
                    'before_read': sha_before_read,
                    'after_read': sha_after_read,
                },
                'limitations': (
                    'Synthetic single-volume 128 MiB TCG test only; no real Apple volume, KVM, or full bundle '
                    'support claimed.'
                ),
            }
            (log_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')


if __name__ == '__main__':
    unittest.main()
