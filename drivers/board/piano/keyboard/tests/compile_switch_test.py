#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Pure-state unit tests for drivers/board/piano/keyboard/compile.py opt-in TA switch.

Uses synthetic temporary placeholder bytes only (never touches any real owner TA).
"""
import os
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

COMPILE_PY = Path(__file__).resolve().parents[1] / 'compile.py'


def _make_synthetic_aarch64_elf(total_bytes):
    buf = bytearray(total_bytes)
    buf[0:4] = b'\x7fELF'
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into('<HHI', buf, 16, 3, 0xb7, 1)  # ET_DYN, EM_AARCH64, EV_CURRENT
    struct.pack_into('<Q', buf, 32, 64)            # e_phoff = 64
    struct.pack_into('<HHH', buf, 52, 64, 56, 1)   # e_ehsize=64, e_phentsize=56, e_phnum=1
    return bytes(buf)


class CompileSwitchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = runpy.run_path(str(COMPILE_PY))

    def test_default_off_removes_stale_header_without_touching_ta(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            stale = work / self.mod['DEVAUTH_TA_HEADER']
            stale.write_text('// stale\n', encoding='ascii')
            self.assertFalse(self.mod['stage_devauth_ta_header'](work, env={}))
            self.assertFalse(stale.exists())
            stale.write_text('// stale\n', encoding='ascii')
            self.assertFalse(
                self.mod['stage_devauth_ta_header'](work, env={'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '0'})
            )
            self.assertFalse(stale.exists())

    def test_invalid_switch_value_fails_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.mod['stage_devauth_ta_header'](
                    Path(tmp), env={'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '2'}
                )

    def test_enabled_missing_file_fails_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            missing = root / 'nonexistent_devauth.mbn'
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(missing),
                    },
                )
            self.assertIn('requires verified regular file', str(ctx.exception))

    def test_enabled_symlink_file_or_parent_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            real = root / 'real.mbn'
            real.write_bytes(_make_synthetic_aarch64_elf(self.mod['DEVAUTH_TA_BYTES']))
            link = root / 'link.mbn'
            os.symlink(real, link)
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(link),
                    },
                )
            self.assertIn('symlink', str(ctx.exception))

            dir_real = root / 'real_dir'
            dir_real.mkdir()
            (dir_real / 'devauth.mbn').write_bytes(_make_synthetic_aarch64_elf(self.mod['DEVAUTH_TA_BYTES']))
            dir_link = root / 'link_dir'
            os.symlink(dir_real, dir_link)
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(dir_link / 'devauth.mbn'),
                    },
                )
            self.assertIn('symlink', str(ctx.exception))

    def test_enabled_wrong_size_non_elf_and_wrong_sha256_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()

            # Wrong size
            bad_size = root / 'bad_size.mbn'
            bad_size.write_bytes(b'short')
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(bad_size),
                    },
                )
            self.assertIn('length mismatch', str(ctx.exception))

            # Exact size but not ELF64
            not_elf = root / 'not_elf.mbn'
            not_elf.write_bytes(b'\x00' * self.mod['DEVAUTH_TA_BYTES'])
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(not_elf),
                    },
                )
            self.assertIn('ELF64', str(ctx.exception))

            # Exact size + valid AArch64 ELF64 header + wrong SHA-256
            bad_hash = root / 'bad_hash.mbn'
            bad_hash.write_bytes(_make_synthetic_aarch64_elf(self.mod['DEVAUTH_TA_BYTES']))
            with self.assertRaises(SystemExit) as ctx:
                self.mod['stage_devauth_ta_header'](
                    root,
                    env={
                        'PIANO_KEYBOARD_EMBED_DEVAUTH_TA': '1',
                        'PIANO_KEYBOARD_DEVAUTH_TA': str(bad_hash),
                    },
                )
            self.assertIn('SHA-256 mismatch', str(ctx.exception))
            self.assertFalse((root / self.mod['DEVAUTH_TA_HEADER']).exists())


if __name__ == '__main__':
    unittest.main()
