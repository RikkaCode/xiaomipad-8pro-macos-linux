#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 3 Goal B: Isolated ARM64 Kernel Collection (`collection.py --persistent-data`)
Offline Linking & Mach-O `MH_FILESET` Readback Verification.

Supports:
- `--isolation-mode existing-stage`: Run directly inside an externally prepared unprivileged
  bubblewrap (network-off) stage with read-only `/project` and independent `/build` (cwd `/build/builder`),
  ZERO nested `bwrap` and ZERO `docker`.
- `--isolation-mode bwrap`: Outer single-layer unprivileged `bwrap` mapping (`--unshare-net`).
- `--isolation-mode sandbox-rewrite` (default): Pure-Python descriptor rewriting inside private staging.

Never pollutes unisolated host root `/project` or `/build`, requires zero external PYTHONPATH,
and emits pure JSON on stdout.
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

from arm64_port.collection_pipeline import (  # noqa: E402
    DEFAULT_BOARD,
    DEFAULT_PROJECT_REVISION,
    CollectionLinkConfig,
    run_collection_pipeline,
)
from arm64_port.security import PortError, StageBoundaryError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 3 Goal B: Isolated ARM64 Kernel Collection (--persistent-data) Offline Link & Readback."
    )
    parser.add_argument(
        "--release-dir",
        type=Path,
        default=REPO_ROOT,
        help="Read-only path to official v2.4.2 checkout repository (default: enclosing repo root)",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=None,
        help="Isolated sandbox build input directory (substitutes virtual /build; unisolated host /build is forbidden)",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Isolated sandbox output directory (must lie outside --release-dir and unisolated host /project, /build)",
    )
    parser.add_argument(
        "--output",
        default="kernelcollection-persistent.bin",
        help="Brand-new relative output path inside --work-dir (default: kernelcollection-persistent.bin)",
    )
    parser.add_argument(
        "--persistent-data",
        action="store_true",
        default=True,
        help="Link with persistent-kexts/NativeUfs (default: enabled, matching collection.py --persistent-data)",
    )
    parser.add_argument(
        "--no-persistent-data",
        action="store_false",
        dest="persistent_data",
        help="Link standard non-persistent collection instead of --persistent-data",
    )
    parser.add_argument(
        "--isolation-mode",
        "--isolation",
        dest="isolation_mode",
        choices=("sandbox-rewrite", "bwrap", "existing-stage"),
        default="sandbox-rewrite",
        help="Isolation mode: 'sandbox-rewrite' (default), 'bwrap' (outer single-layer), or 'existing-stage' (inside existing bwrap, no nested bwrap/docker)",
    )
    parser.add_argument(
        "--confirm-isolated-stage",
        action="store_true",
        help="Required when --isolation-mode existing-stage accesses /project or /build (verifies /project is read-only)",
    )
    parser.add_argument(
        "--stage-project-dir",
        type=Path,
        default=None,
        help="Read-only project root inside existing-stage (default: /project)",
    )
    parser.add_argument(
        "--stage-build-dir",
        type=Path,
        default=None,
        help="Independent build root inside existing-stage (default: /build)",
    )
    parser.add_argument(
        "--stage-work-subdir",
        default="builder",
        help="Working subdirectory inside stage build root (default: builder -> /build/builder)",
    )
    parser.add_argument(
        "--prebuilt-dir",
        type=Path,
        default=None,
        help="Optional public prebuilt release directory (PREBUILT-SHA256SUMS + prebuilt-manifest.json + archives)",
    )
    parser.add_argument(
        "--lzfse-lib-dir",
        action="append",
        default=[],
        help="Optional directory containing local liblzfse.so.1 / liblzfse.dylib for isolated subprocess LD_LIBRARY_PATH (repeatable)",
    )
    parser.add_argument(
        "--project-revision",
        default=DEFAULT_PROJECT_REVISION,
        help=f"PROJECT_REVISION env value (default: {DEFAULT_PROJECT_REVISION})",
    )
    parser.add_argument(
        "--board",
        default=DEFAULT_BOARD,
        help=f"BOARD env value (default: {DEFAULT_BOARD})",
    )
    parser.add_argument(
        "--preview-only",
        action="store_true",
        help="Audit pins, inputs, gaps, and isolation plan without linking or publishing files",
    )
    parser.add_argument(
        "--verify-existing",
        type=Path,
        default=None,
        help="Standalone deep Mach-O MH_FILESET readback verification on an existing kernel collection binary",
    )
    parser.add_argument(
        "--verify-existing-natives",
        type=Path,
        default=None,
        help="Optional companion .natives.json path when using --verify-existing",
    )
    parser.add_argument(
        "--expect-native-bundle",
        action="append",
        default=[],
        help="Optional expected native CFBundleIdentifier during --verify-existing (repeatable)",
    )
    parser.add_argument(
        "--expect-codeless-bundle",
        action="append",
        default=[],
        help="Optional expected codeless CFBundleIdentifier during --verify-existing (repeatable)",
    )
    parser.add_argument("--timeout", type=int, default=900, help="Subprocess timeout in seconds (default: 900)")

    args = parser.parse_args(argv)
    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            cfg = CollectionLinkConfig(
                release_dir=args.release_dir,
                build_dir=args.build_dir,
                work_dir=args.work_dir,
                output_rel=args.output,
                persistent_data=args.persistent_data,
                isolation_mode=args.isolation_mode,
                confirm_isolated_stage=args.confirm_isolated_stage,
                stage_project_dir=args.stage_project_dir,
                stage_build_dir=args.stage_build_dir,
                stage_work_subdir=args.stage_work_subdir,
                prebuilt_dir=args.prebuilt_dir,
                lzfse_lib_dirs=tuple(Path(d) for d in args.lzfse_lib_dir),
                project_revision=args.project_revision,
                board=args.board,
                preview_only=args.preview_only,
                verify_existing_kc=args.verify_existing,
                verify_existing_natives=args.verify_existing_natives,
                expected_native_bundles=tuple(args.expect_native_bundle),
                expected_codeless_bundles=tuple(args.expect_codeless_bundle),
                timeout_sec=args.timeout,
            )
            result = run_collection_pipeline(cfg)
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
