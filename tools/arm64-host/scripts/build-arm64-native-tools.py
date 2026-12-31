#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 1 ARM64 native host toolchain compilation."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from arm64_port.native_toolchain import (  # noqa: E402
    BuildConfig,
    build_native_toolchain,
    parse_jobs,
    reproduce_pinned_tarball,
    select_components,
)
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.security import PortError, detect_real_host  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build Stage 1 native ARM64 host tools from official v2.4.2 pinned sources."
    )
    parser.add_argument(
        "--release-dir",
        type=Path,
        default=REPO_ROOT,
        help="Read-only path to official v2.4.2 checkout repository (default: enclosing repo root)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Output directory for compiled binaries, manifest.json, and SHA256SUMS",
    )
    parser.add_argument(
        "--source-cache",
        type=Path,
        default=None,
        help="Optional offline source cache directory holding apfsprogs-1bd1c1c2.tar.gz or git/apfsprogs",
    )
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="Allow fetching pinned commit from official git URL if absent from --source-cache",
    )
    parser.add_argument(
        "--components",
        default="auto",
        help="auto | all | comma-separated subset of macho-inventory,blkstream-host,mkapfs,apfsck,apfs-ko",
    )
    parser.add_argument(
        "--kernel-headers",
        type=Path,
        default=None,
        help="Optional kernel headers directory for unprivileged apfs-ko artifact build ONLY (never loaded)",
    )
    parser.add_argument(
        "--reproduce-tarball",
        choices=("apfsprogs", "linux-apfs-rw"),
        default=None,
        help="Reproduce official pinned tar.gz from --git-repo into --output-dir and verify exact archive_sha256",
    )
    parser.add_argument(
        "--git-repo",
        type=Path,
        default=None,
        help="Local git repository used with --reproduce-tarball",
    )
    parser.add_argument(
        "--link-mode",
        choices=("auto", "static", "dynamic"),
        default="auto",
        help="Linking mode (default: auto -> static on Linux aarch64, dynamic on macOS arm64)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Parallel make jobs (positive integer)",
    )
    args = parser.parse_args(argv)

    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            if args.reproduce_tarball:
                if not args.git_repo:
                    raise ValueError("--reproduce-tarball requires --git-repo <path>")
                pins = load_release_pins(args.release_dir)
                pin = pins.apfsprogs if args.reproduce_tarball == "apfsprogs" else pins.linux_apfs_rw
                dest = args.output_dir / pin.archive_filename
                sha = reproduce_pinned_tarball(pin, args.git_repo, dest, readonly_roots=(pins.release_dir,))
                payload = {"tarball": str(dest.resolve()), "sha256": sha, "verified": True}
            else:
                host = detect_real_host(require_authorized=True)
                components = select_components(args.components, host)
                jobs = parse_jobs(args.jobs)
                cfg = BuildConfig(
                    release_dir=args.release_dir,
                    output_dir=args.output_dir,
                    components=components,
                    source_cache=args.source_cache,
                    allow_network=args.allow_network,
                    link_mode=args.link_mode,
                    jobs=jobs,
                    kernel_headers=args.kernel_headers,
                )
                payload = build_native_toolchain(cfg)
    except (PortError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    real_stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
