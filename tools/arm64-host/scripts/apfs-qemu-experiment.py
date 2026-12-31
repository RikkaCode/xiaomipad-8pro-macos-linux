#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 2 Step 1 minimal qemu-system-aarch64 (TCG) dual-guest APFS experiment.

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

from arm64_port.qemu_apfs_experiment import (  # noqa: E402
    ExperimentConfig,
    create_guest_manifest,
    extract_raw_arm64_image,
    run_qemu_apfs_experiment,
)
from arm64_port.security import PortError, StageBoundaryError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 2 Step 1: Minimal qemu-system-aarch64 (TCG) dual-guest isolated APFS RW/RO loopback experiment."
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
        required=False,
        default=None,
        help="Stage 1 verified toolchain directory containing mkapfs, apfsck, modules/apfs.ko, and manifest.json",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Sandbox output directory (must lie outside --release-dir)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser(
        "extract-raw-image",
        help="Offline read-only helper: extract raw ARM64 Image from PE .linux / EFI zimg / compressed vmlinuz",
    )
    p_ext.add_argument("--source-kernel", type=Path, required=True, help="Source vmlinuz / EFI zimg kernel file")
    p_ext.add_argument("--output", required=True, help="Relative output path inside --work-dir for raw ARM64 Image")

    p_lock = sub.add_parser(
        "lock-guest",
        help="Verify guest kernel, static aarch64 busybox, apfs.ko vermagic, and optional local QEMU, then write guest-manifest.json",
    )
    p_lock.add_argument("--kernel", type=Path, required=True, help="Read-only raw ARM64 guest kernel Image (or vmlinuz)")
    p_lock.add_argument("--busybox", type=Path, required=True, help="Read-only static ELF64 aarch64 busybox")
    p_lock.add_argument("--qemu-bin", type=Path, default=None, help="Optional local unpacked qemu-system-aarch64 path")
    p_lock.add_argument(
        "--qemu-lib-dir",
        action="append",
        default=[],
        help="Optional local QEMU shared library directory for isolated subprocess LD_LIBRARY_PATH (repeatable)",
    )
    p_lock.add_argument(
        "--output",
        default="guest-manifest.json",
        help="Relative output path inside --work-dir (default: guest-manifest.json)",
    )

    p_run = sub.add_parser(
        "run",
        help="Run (or --preview-only audit) dual-guest TCG isolated APFS RW -> RO (readonly=on) -> SHA invariance -> apfsck",
    )
    p_run.add_argument("--guest-manifest", type=Path, default=None, help="Locked guest-manifest.json path")
    p_run.add_argument("--kernel", type=Path, default=None, help="Explicit offline guest kernel Image path")
    p_run.add_argument("--kernel-sha256", default=None, help="Expected SHA-256 digest of guest kernel")
    p_run.add_argument("--busybox", type=Path, default=None, help="Explicit offline static aarch64 busybox path")
    p_run.add_argument("--busybox-sha256", default=None, help="Expected SHA-256 digest of guest busybox")
    p_run.add_argument("--apfs-ko-sha256", default=None, help="Optional explicit expected SHA-256 of Stage 1 modules/apfs.ko")
    p_run.add_argument("--qemu-bin", type=Path, default=None, help="Optional local unpacked qemu-system-aarch64 path")
    p_run.add_argument("--qemu-sha256", default=None, help="Optional expected SHA-256 digest of qemu-system-aarch64")
    p_run.add_argument(
        "--qemu-lib-dir",
        action="append",
        default=[],
        help="Optional local QEMU shared library directory for isolated subprocess LD_LIBRARY_PATH (repeatable)",
    )
    p_run.add_argument(
        "--output",
        required=True,
        help="Brand-new relative output APFS image path inside --work-dir (must not already exist)",
    )
    p_run.add_argument("--size-mib", type=int, default=128, help="Synthetic APFS image size in MiB (default: 128)")
    p_run.add_argument("--label", default="Stage2Loopback", help="Synthetic APFS volume label")
    p_run.add_argument(
        "--uuid",
        default="6F3D4B12-8C2A-4D19-9E7B-1A2B3C4D5E6F",
        help="Synthetic APFS volume UUID",
    )
    p_run.add_argument(
        "--accel",
        choices=("tcg", "kvm"),
        default="tcg",
        help="QEMU accelerator (default: tcg; no /dev/kvm required)",
    )
    p_run.add_argument("--cpu", default=None, help="Optional QEMU CPU model (default: max for TCG, host for KVM)")
    p_run.add_argument("--memory-mib", type=int, default=1024, help="Guest RAM in MiB (default: 1024)")
    p_run.add_argument("--smp", type=int, default=2, help="Guest vCPUs (default: 2)")
    p_run.add_argument("--timeout", type=int, default=600, help="Per-guest timeout in seconds (default: 600)")
    p_run.add_argument(
        "--preview-only",
        action="store_true",
        help="Verify all locks, vermagic, dual-guest initramfs, LD_LIBRARY_PATH, and QEMU isolation commands without launching QEMU",
    )

    args = parser.parse_args(argv)

    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            if args.command == "extract-raw-image":
                result = extract_raw_arm64_image(
                    release_dir=args.release_dir,
                    work_dir=args.work_dir,
                    source_kernel=args.source_kernel,
                    output_rel=args.output,
                )
            elif args.command == "lock-guest":
                if args.toolchain_dir is None:
                    raise ValueError("lock-guest requires --toolchain-dir")
                result = create_guest_manifest(
                    release_dir=args.release_dir,
                    toolchain_dir=args.toolchain_dir,
                    work_dir=args.work_dir,
                    kernel_path=args.kernel,
                    busybox_path=args.busybox,
                    output_rel=args.output,
                    qemu_bin=args.qemu_bin,
                    qemu_lib_dirs=tuple(Path(d) for d in args.qemu_lib_dir),
                )
            elif args.command == "run":
                if args.toolchain_dir is None:
                    raise ValueError("run requires --toolchain-dir")
                cfg = ExperimentConfig(
                    release_dir=args.release_dir,
                    toolchain_dir=args.toolchain_dir,
                    work_dir=args.work_dir,
                    output_rel=args.output,
                    guest_manifest=args.guest_manifest,
                    kernel_path=args.kernel,
                    kernel_sha256=args.kernel_sha256,
                    busybox_path=args.busybox,
                    busybox_sha256=args.busybox_sha256,
                    apfs_ko_sha256=args.apfs_ko_sha256,
                    qemu_bin=args.qemu_bin,
                    qemu_sha256=args.qemu_sha256,
                    qemu_lib_dirs=tuple(Path(d) for d in args.qemu_lib_dir),
                    size_mib=args.size_mib,
                    label=args.label,
                    volume_uuid=args.uuid,
                    accel=args.accel,
                    cpu=args.cpu,
                    memory_mib=args.memory_mib,
                    smp=args.smp,
                    timeout_sec=args.timeout,
                    preview_only=args.preview_only,
                )
                result = run_qemu_apfs_experiment(cfg)
            else:
                raise ValueError(f"Unknown command: {args.command}")
    except (PortError, StageBoundaryError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    real_stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
