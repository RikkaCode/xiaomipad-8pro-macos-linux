#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 1 isolated userland APFS backend."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from arm64_port.apfs_backend import UnprivilegedUserlandApfsBackend  # noqa: E402
from arm64_port.security import PortError, StageBoundaryError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 1 isolated userland APFS backend (no root, no mount, no host kernel module)."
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
        help="Directory holding built binaries and manifest.json",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Sandbox output directory (must lie outside --release-dir)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("verify-manifest", help="Verify toolchain manifest, pinned identities, host arch, and SHA-256s")

    p_fmt = sub.add_parser("format", help="Atomically format and validate a standalone APFS container image")
    p_fmt.add_argument("--output", required=True, help="Relative output filename inside --work-dir")
    p_fmt.add_argument("--size-mib", type=int, default=64, help="Container size in MiB (default: 64)")
    p_fmt.add_argument("--label", required=True, help="Initial APFS volume label")
    p_fmt.add_argument("--uuid", default=None, help="Optional initial volume UUID")
    p_fmt.add_argument("--case-sensitive", action="store_true", help="Create case-sensitive APFS volume")

    p_isc = sub.add_parser(
        "format-isc",
        help="Build 1 GiB iBoot System Container (xART/Hardware/iSCPreboot, 4 slots) without `unshare -r`",
    )
    p_isc.add_argument("--output", required=True, help="Relative output filename inside --work-dir")
    p_isc.add_argument(
        "--verify-slot-bounds",
        action="store_true",
        help="Also verify apfsck rejects invalid NX_MAX_FS (1 and 101) on a scratch copy",
    )

    p_ins = sub.add_parser("inspect", help="Pure-Python Fletcher-64 / NXSB / APSB read-only container inspection")
    p_ins.add_argument("--image", type=Path, required=True, help="APFS container image path")

    p_chk = sub.add_parser("check", help="Run Fletcher-64 inspection + verified apfsck on container image")
    p_chk.add_argument("--image", type=Path, required=True, help="APFS container image path")

    p_inv = sub.add_parser("inventory", help="Run verified macho-inventory and emit CDHash JSON manifest")
    p_inv.add_argument("--scan-dir", type=Path, required=True, help="Directory tree to scan read-only")
    p_inv.add_argument("--output", required=True, help="Relative output JSON path inside --work-dir")

    p_ko = sub.add_parser(
        "verify-ko",
        help="Verify a compiled apfs.ko artifact and reject distro modules (never loads into host)",
    )
    p_ko.add_argument("--ko", type=Path, required=True, help="Candidate apfs.ko path")

    args = parser.parse_args(argv)

    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            backend = UnprivilegedUserlandApfsBackend(args.release_dir, args.toolchain_dir, args.work_dir)
            if args.command == "verify-manifest":
                vt = backend.verify_toolchain()
                result = {
                    "verified": True,
                    "toolchain_dir": str(vt.toolchain_dir),
                    "host": vt.host.as_dict(),
                    "release_version": vt.manifest["release_version"],
                    "apfsprogs_identity": vt.manifest["apfsprogs_identity"],
                    "tools": {k: str(v) for k, v in sorted(vt.tool_paths.items())},
                }
            elif args.command == "format":
                result = backend.format_container(
                    args.output,
                    args.size_mib,
                    args.label,
                    args.uuid,
                    case_sensitive=args.case_sensitive,
                )
            elif args.command == "format-isc":
                result = backend.format_isc_container(args.output, verify_slot_bounds=args.verify_slot_bounds)
            elif args.command == "inspect":
                result = backend.inspect_container(args.image)
            elif args.command == "check":
                result = backend.check_container(args.image)
            elif args.command == "inventory":
                result = backend.inventory_macho_tree(args.scan_dir, args.output)
            elif args.command == "verify-ko":
                result = backend.verify_kernel_module(args.ko)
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
