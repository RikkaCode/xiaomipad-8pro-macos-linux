#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""CLI entrypoint for Stage 4 Goal B: Official Trust Cache, PersistOverlay & Format-2 USB Bundle
Preflight and Fail-Closed Packaging.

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
from arm64_port.usb_bundle_pipeline import (  # noqa: E402
    DEFAULT_DISK_GIB,
    DEFAULT_LAYOUT,
    OFFICIAL_SHORT_REVISION,
    OFFICIAL_VERSION,
    UsbBundleConfig,
    run_usb_bundle_pipeline,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 4 Goal B: Official Trust Cache, PersistOverlay & tools/installer-pack Format-2 USB Bundle."
    )
    parser.add_argument("--release-dir", type=Path, default=REPO_ROOT, help="Read-only path to official v2.4.2 checkout repository (default: enclosing repo root)")
    parser.add_argument("--toolchain-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--bundle-dir", default="usb-bundle", help="Brand-new relative output dir inside --work-dir")
    parser.add_argument("--layout", default=DEFAULT_LAYOUT, help=f"Official install layout (default: {DEFAULT_LAYOUT})")
    parser.add_argument("--disk-gib", type=int, default=DEFAULT_DISK_GIB, help=f"Target UFS SKU GiB (default: {DEFAULT_DISK_GIB})")
    parser.add_argument("--disk-sectors", type=int, default=None)
    parser.add_argument("--android-gib", type=int, default=None)
    parser.add_argument("--linux-gib", type=int, default=None)
    parser.add_argument("--version", default=OFFICIAL_VERSION)
    parser.add_argument("--revision", default=OFFICIAL_SHORT_REVISION)
    parser.add_argument("--disk", type=Path, default=None, help="Read-only system disk image (with sibling root-inventory.json)")
    parser.add_argument("--payload", type=Path, default=None, help="Matching persistent-data BOOT.BIN")
    parser.add_argument("--installer-image", type=Path, default=None, help="AVB-sealed installer.img")
    parser.add_argument("--stage0", type=Path, default=None, help="Stage 0 flat binary (stage0.bin)")
    parser.add_argument("--uefi-esp", type=Path, default=None, help="ESP-loader v2 image with splash DTB")
    parser.add_argument("--esp-files", type=Path, default=None, help="ESP file tree (EFI/UniXNU/UniXNU.efi + optional firmware)")
    parser.add_argument("--apple-trustcache", type=Path, default=None, help="Official version-2 apple.trustcache")
    parser.add_argument("--graphics-trustcache", type=Path, default=None, help="Optional graphics.trustcache")
    parser.add_argument(
        "--require-firmware",
        action="store_true",
        default=True,
        help="Require all 17 pinned owner ESP firmware files + COMPLETE inventory (default: enabled)",
    )
    parser.add_argument(
        "--no-require-firmware",
        action="store_false",
        dest="require_firmware",
        help="Allow official firmware-optional format-2 bundle preflight/packing (still verifies all other checks)",
    )
    parser.add_argument("--preview-only", action="store_true", help="Audit all required components and list exact gaps without writing")
    parser.add_argument("--verify-bundle", type=Path, default=None, help="Read-only verify an existing format-2 USB bundle directory")

    args = parser.parse_args(argv)
    real_stdout = sys.stdout
    try:
        with redirect_stdout(sys.stderr):
            cfg = UsbBundleConfig(
                release_dir=args.release_dir,
                toolchain_dir=args.toolchain_dir,
                work_dir=args.work_dir,
                bundle_dir_rel=args.bundle_dir,
                layout=args.layout,
                disk_gib=args.disk_gib,
                disk_sectors=args.disk_sectors,
                android_gib=args.android_gib,
                linux_gib=args.linux_gib,
                version=args.version,
                revision=args.revision,
                disk_path=args.disk,
                payload_path=args.payload,
                installer_image_path=args.installer_image,
                stage0_path=args.stage0,
                uefi_esp_path=args.uefi_esp,
                esp_files_dir=args.esp_files,
                apple_trustcache_path=args.apple_trustcache,
                graphics_trustcache_path=args.graphics_trustcache,
                require_firmware=args.require_firmware,
                preview_only=args.preview_only,
                verify_bundle_dir=args.verify_bundle,
            )
            result = run_usb_bundle_pipeline(cfg)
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
