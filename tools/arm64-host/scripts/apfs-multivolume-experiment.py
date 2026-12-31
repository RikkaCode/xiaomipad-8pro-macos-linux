#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 2 Step 2: ARM64 Multi-Volume (Data vol=1, Preboot vol=2 + Project vol=0)
File-Tree & Full Metadata TCG Isolated Verification.

Requires no external PYTHONPATH and emits pure JSON on stdout.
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

from arm64_port.qemu_multivolume_experiment import (  # noqa: E402
    MultiVolumeConfig,
    run_multivolume_experiment,
)
from arm64_port.security import PortError, StageBoundaryError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 2 Step 2: ARM64 Multi-Volume (Data vol=1/Preboot vol=2 + Project vol=0) TCG Metadata Verification."
    )
    parser.add_argument(
        "--release-dir",
        type=Path,
        default=REPO_ROOT,
        help="Read-only path to official v2.4.2 checkout repository (default: enclosing repo root)",
    )
    parser.add_argument(
        "--toolchain-dir",
        type=Path,
        required=True,
        help="Stage 1 verified toolchain directory containing mkapfs, apfsck, modules/apfs.ko, and manifest.json",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Sandbox output directory (must lie outside --release-dir)",
    )
    parser.add_argument("--guest-manifest", type=Path, default=None, help="Locked guest-manifest.json path")
    parser.add_argument("--kernel", type=Path, default=None, help="Explicit offline raw ARM64 guest kernel Image")
    parser.add_argument("--kernel-sha256", default=None, help="Expected SHA-256 of guest kernel")
    parser.add_argument("--busybox", type=Path, default=None, help="Explicit offline static aarch64 busybox")
    parser.add_argument("--busybox-sha256", default=None, help="Expected SHA-256 of guest busybox")
    parser.add_argument("--apfs-ko-sha256", default=None, help="Optional expected SHA-256 of Stage 1 modules/apfs.ko")
    parser.add_argument("--qemu-bin", type=Path, default=None, help="Optional local unpacked qemu-system-aarch64 path")
    parser.add_argument("--qemu-sha256", default=None, help="Optional expected SHA-256 of qemu-system-aarch64")
    parser.add_argument(
        "--qemu-lib-dir",
        action="append",
        default=[],
        help="Optional local QEMU shared library directory for isolated subprocess LD_LIBRARY_PATH (repeatable)",
    )
    parser.add_argument(
        "--main-output",
        default="main-volumes.img",
        help="Brand-new relative output path inside --work-dir for main container (vol 0/1/2)",
    )
    parser.add_argument(
        "--project-output",
        default="project.img",
        help="Brand-new relative output path inside --work-dir for independent Project container (vol 0)",
    )
    parser.add_argument("--main-size-mib", type=int, default=256, help="Main synthetic container size in MiB (default: 256)")
    parser.add_argument(
        "--project-size-mib",
        type=int,
        default=128,
        help="Project synthetic container size in MiB (default: 128)",
    )
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg", help="QEMU accelerator (default: tcg)")
    parser.add_argument("--cpu", default=None, help="Optional QEMU CPU model (default: max for TCG)")
    parser.add_argument("--memory-mib", type=int, default=1024, help="Guest RAM in MiB (default: 1024)")
    parser.add_argument("--smp", type=int, default=2, help="Guest vCPUs (default: 2)")
    parser.add_argument("--timeout", type=int, default=600, help="Per-guest timeout in seconds (default: 600)")
    parser.add_argument(
        "--preview-only",
        action="store_true",
        help="Validate locks, vermagic, official volume indices, file-tree specs, and dual-guest TCG commands without launching QEMU",
    )

    args = parser.parse_args(argv)

    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            cfg = MultiVolumeConfig(
                release_dir=args.release_dir,
                toolchain_dir=args.toolchain_dir,
                work_dir=args.work_dir,
                main_output_rel=args.main_output,
                project_output_rel=args.project_output,
                guest_manifest=args.guest_manifest,
                kernel_path=args.kernel,
                kernel_sha256=args.kernel_sha256,
                busybox_path=args.busybox,
                busybox_sha256=args.busybox_sha256,
                apfs_ko_sha256=args.apfs_ko_sha256,
                qemu_bin=args.qemu_bin,
                qemu_sha256=args.qemu_sha256,
                qemu_lib_dirs=tuple(Path(d) for d in args.qemu_lib_dir),
                main_size_mib=args.main_size_mib,
                project_size_mib=args.project_size_mib,
                accel=args.accel,
                cpu=args.cpu,
                memory_mib=args.memory_mib,
                smp=args.smp,
                timeout_sec=args.timeout,
                preview_only=args.preview_only,
            )
            result = run_multivolume_experiment(cfg)
    except (PortError, StageBoundaryError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    real_stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
