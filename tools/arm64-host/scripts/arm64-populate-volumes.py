#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 4 Goal A: ARM64 Isolated Guest Volume Content Population & RO Verification.

Operates ONLY on a brand-new hole-preserving sparse working copy of --base-disk (never writes input disk),
supports both `--mode synthetic` and real `--mode release-26c62` (with zero synthetic contamination,
readonly=on Cryptex/overlay drives, official system-cryptex.sh & data-template.sh, and offline GNU tar 1.35),
requires zero external PYTHONPATH, and emits pure JSON on stdout.
"""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from arm64_port.security import PortError, StageBoundaryError  # noqa: E402
from arm64_port.volume_population_pipeline import (  # noqa: E402
    VolumePopulationConfig,
    run_volume_population_pipeline,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 4 Goal A: ARM64 Isolated Guest Volume Population (Preboot/Data/Project) & RO Verification."
    )
    parser.add_argument("--mode", choices=("synthetic", "release-26c62"), required=True)
    parser.add_argument("--release-dir", type=Path, default=REPO_ROOT, help="Read-only path to official v2.4.2 checkout repository (default: enclosing repo root)")
    parser.add_argument("--toolchain-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--base-disk", type=Path, required=True, help="Strictly read-only Stage 3 system-disk.img")
    parser.add_argument("--base-disk-sha256", default=None, help="Optional expected SHA-256 of --base-disk")
    parser.add_argument("--disk-output", default="populated-system-disk.img")
    parser.add_argument("--project-output", default="populated-project.img")
    parser.add_argument("--system-cryptex-image", type=Path, default=None, help="Read-only 26C62 Cryptex1,SystemOS image")
    parser.add_argument("--app-cryptex-image", type=Path, default=None, help="Read-only 26C62 Cryptex1,AppOS image")
    parser.add_argument("--recipe", type=Path, default=None, help="Official desktop_recipe TOML file")
    parser.add_argument("--data-overlay-tar", type=Path, default=None, help="Read-only Data overlay.tar from build_volumes.overlay")
    parser.add_argument("--data-overlay-sha256", default=None)
    parser.add_argument("--project-overlay-tar", type=Path, default=None, help="Read-only Project overlay.tar from build_volumes.overlay")
    parser.add_argument("--project-overlay-sha256", default=None)
    parser.add_argument("--originals-tar", type=Path, default=None, help="Optional originals.tar when generating Data overlay from --recipe")
    parser.add_argument("--gnu-tar-bin", type=Path, default=None, help="Offline aarch64 GNU tar 1.35 binary for release-26c62 guest")
    parser.add_argument("--gnu-tar-sha256", default=None, help="Expected SHA-256 of --gnu-tar-bin")
    parser.add_argument("--gnu-tar-lib", action="append", default=[], help="Offline shared library for GNU tar (repeatable)")
    parser.add_argument("--gnu-tar-lib-dir", action="append", default=[], help="Directory of offline shared libraries for GNU tar (repeatable)")
    parser.add_argument("--setfattr-bin", type=Path, default=None, help="Offline aarch64 setfattr ELF (Ubuntu attr 2.5.2) for synthetic xattr write")
    parser.add_argument("--setfattr-sha256", default=None, help="Optional expected SHA-256 of --setfattr-bin")
    parser.add_argument("--getfattr-bin", type=Path, default=None, help="Offline aarch64 getfattr ELF (Ubuntu attr 2.5.2) for synthetic xattr RO verify")
    parser.add_argument("--getfattr-sha256", default=None, help="Optional expected SHA-256 of --getfattr-bin")
    parser.add_argument("--xattr-lib", action="append", default=[], help="Offline shared library for setfattr/getfattr (e.g. libc.so.6, ld-linux-aarch64.so.1; repeatable)")
    parser.add_argument("--xattr-lib-dir", action="append", default=[], help="Directory of offline shared libraries for setfattr/getfattr (repeatable; also auto-reuses --gnu-tar-lib-dir)")
    parser.add_argument("--seed-user", default="", help="Optional SEED_USER exported to official data-template.sh")
    parser.add_argument("--seed-templates", default="", help="Optional SEED_TEMPLATES exported to official data-template.sh")
    parser.add_argument("--guest-manifest", type=Path, default=None)
    parser.add_argument("--kernel", type=Path, default=None)
    parser.add_argument("--kernel-sha256", default=None)
    parser.add_argument("--busybox", type=Path, default=None)
    parser.add_argument("--busybox-sha256", default=None)
    parser.add_argument("--apfs-ko-sha256", default=None)
    parser.add_argument("--qemu-bin", type=Path, default=None)
    parser.add_argument("--qemu-sha256", default=None)
    parser.add_argument("--qemu-lib-dir", action="append", default=[])
    parser.add_argument("--project-size-mib", type=int, default=128)
    parser.add_argument("--verify-base-disk-sha256-after", action="store_true")
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--cpu", default=None)
    parser.add_argument("--memory-mib", type=int, default=1024)
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--preview-only", action="store_true")

    args = parser.parse_args(argv)
    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            cfg = VolumePopulationConfig(
                mode=args.mode,
                release_dir=args.release_dir,
                toolchain_dir=args.toolchain_dir,
                work_dir=args.work_dir,
                base_disk=args.base_disk,
                base_disk_sha256=args.base_disk_sha256,
                disk_output_rel=args.disk_output,
                project_output_rel=args.project_output,
                system_cryptex_image=args.system_cryptex_image,
                app_cryptex_image=args.app_cryptex_image,
                recipe_path=args.recipe,
                data_overlay_tar=args.data_overlay_tar,
                data_overlay_sha256=args.data_overlay_sha256,
                project_overlay_tar=args.project_overlay_tar,
                project_overlay_sha256=args.project_overlay_sha256,
                originals_tar=args.originals_tar,
                gnu_tar_bin=args.gnu_tar_bin,
                gnu_tar_sha256=args.gnu_tar_sha256,
                gnu_tar_libs=tuple(Path(p) for p in args.gnu_tar_lib),
                gnu_tar_lib_dirs=tuple(Path(d) for d in args.gnu_tar_lib_dir),
                setfattr_bin=args.setfattr_bin,
                setfattr_sha256=args.setfattr_sha256,
                getfattr_bin=args.getfattr_bin,
                getfattr_sha256=args.getfattr_sha256,
                xattr_libs=tuple(Path(p) for p in args.xattr_lib),
                xattr_lib_dirs=tuple(Path(d) for d in args.xattr_lib_dir),
                seed_user=args.seed_user,
                seed_templates=args.seed_templates,
                guest_manifest=args.guest_manifest,
                kernel_path=args.kernel,
                kernel_sha256=args.kernel_sha256,
                busybox_path=args.busybox,
                busybox_sha256=args.busybox_sha256,
                apfs_ko_sha256=args.apfs_ko_sha256,
                qemu_bin=args.qemu_bin,
                qemu_sha256=args.qemu_sha256,
                qemu_lib_dirs=tuple(Path(d) for d in args.qemu_lib_dir),
                project_size_mib=args.project_size_mib,
                verify_base_disk_sha256_after=args.verify_base_disk_sha256_after,
                accel=args.accel,
                cpu=args.cpu,
                memory_mib=args.memory_mib,
                smp=args.smp,
                timeout_sec=args.timeout,
                preview_only=args.preview_only,
            )
            result = run_volume_population_pipeline(cfg)
    except (PortError, StageBoundaryError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    real_stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    real_stdout.flush()
    if result.get("ok") is False and not args.preview_only:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
