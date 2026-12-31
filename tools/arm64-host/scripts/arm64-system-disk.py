#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 3 Goal A: ARM64 System Disk Assembly & Verification Pipeline.

Supports:
- `--mode synthetic`: full synthetic GPT + iSC + Main(4-vol) + Project + dual-guest TCG + PersistOverlay trial.
- `--mode release-26c62 --os-apfs-image <path> --os-apfs-sha256 <hex> [--disk-size-mib 120740]`:
  executable real 120740 MiB GPT + iSC + Main(4-vol) layout assembly & readback from a verified
  unpacked OS APFS container (source strictly read-only, System volume & snapshots preserved,
  explicitly marked installable=false with uncompleted stages listed).
- `--mode release-26c62 --release-inputs-dir <dir>`: fail-closed 7-file pinned 26C62 input audit.

Requires zero external PYTHONPATH and emits pure JSON on stdout.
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
from arm64_port.system_disk_pipeline import (  # noqa: E402
    DEFAULT_RELEASE_DISK_SIZE_MIB,
    SystemDiskConfig,
    run_system_disk_pipeline,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 3 Goal A: ARM64 System Disk Assembly (GPT + iSC + Main 4-vol + Project + PersistOverlay)."
    )
    parser.add_argument(
        "--mode",
        choices=("synthetic", "release-26c62"),
        required=True,
        help="Explicit execution mode: 'synthetic' or 'release-26c62'.",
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
    parser.add_argument(
        "--release-inputs-dir",
        type=Path,
        default=None,
        help="Explicit local directory of pinned 26C62 Apple inputs for --mode release-26c62 audit",
    )
    parser.add_argument(
        "--os-apfs-image",
        type=Path,
        default=None,
        help="Explicit read-only path to locally verified unpacked 26C62 OS raw APFS container",
    )
    parser.add_argument(
        "--os-apfs-sha256",
        default=None,
        help="Mandatory expected 64-hex SHA-256 of --os-apfs-image",
    )
    parser.add_argument(
        "--disk-size-mib",
        type=int,
        default=DEFAULT_RELEASE_DISK_SIZE_MIB,
        help=f"Exact target disk capacity in MiB for --mode release-26c62 (default: {DEFAULT_RELEASE_DISK_SIZE_MIB}, matching installer-pack --print-disk-size-mib)",
    )
    parser.add_argument(
        "--verify-source-sha256-after",
        action="store_true",
        help="Re-hash --os-apfs-image after layout assembly (always done for files <= 512 MiB)",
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
    parser.add_argument("--disk-output", default="system-disk.img", help="Brand-new relative output path for system disk")
    parser.add_argument("--project-output", default="project.img", help="Brand-new relative output path for Project image")
    parser.add_argument("--main-size-mib", type=int, default=510, help="Synthetic Main container size in MiB (default: 510)")
    parser.add_argument("--project-size-mib", type=int, default=128, help="Project container size in MiB (default: 128)")
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg", help="QEMU accelerator (default: tcg)")
    parser.add_argument("--cpu", default=None, help="Optional QEMU CPU model (default: max for TCG)")
    parser.add_argument("--memory-mib", type=int, default=1024, help="Guest RAM in MiB (default: 1024)")
    parser.add_argument("--smp", type=int, default=2, help="Guest vCPUs (default: 2)")
    parser.add_argument("--timeout", type=int, default=600, help="Per-guest timeout in seconds (default: 600)")
    parser.add_argument(
        "--preview-only",
        action="store_true",
        help="Run strict prechecks, input/gap audits, and preview commands without launching QEMU or publishing files",
    )

    args = parser.parse_args(argv)
    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            cfg = SystemDiskConfig(
                mode=args.mode,
                release_dir=args.release_dir,
                toolchain_dir=args.toolchain_dir,
                work_dir=args.work_dir,
                disk_output_rel=args.disk_output,
                project_output_rel=args.project_output,
                release_inputs_dir=args.release_inputs_dir,
                os_apfs_image=args.os_apfs_image,
                os_apfs_sha256=args.os_apfs_sha256,
                disk_size_mib=args.disk_size_mib,
                verify_source_sha256_after=args.verify_source_sha256_after,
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
            result = run_system_disk_pipeline(cfg)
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
