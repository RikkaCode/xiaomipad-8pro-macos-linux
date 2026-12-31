#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Traceless automated test runner for tools/arm64-host (zero in-repo logs or bytecode).

By default, writes logs/summaries only to an out-of-repo temporary directory that is cleaned up
automatically. Pass `--log-dir <path-outside-repo>` to persist logs outside the checkout.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import platform
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

PORT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
TESTS_DIR = PORT_ROOT / "tests"
sys.path.insert(0, str(PORT_ROOT / "src"))

from arm64_port.security import SecurityBoundaryError, ensure_outside_readonly  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run all tools/arm64-host offline unit and CLI regression tests (zero in-repo writes)."
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=None,
        help="Optional out-of-repo directory to archive test log and JSON summary (default: temporary dir, auto-cleaned).",
    )
    args = parser.parse_args(argv)

    persist_dir: Path | None = None
    if args.log_dir is not None:
        try:
            persist_dir = ensure_outside_readonly(args.log_dir, [REPO_ROOT])
        except SecurityBoundaryError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 1
        persist_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(TESTS_DIR), top_level_dir=str(TESTS_DIR), pattern="test_*.py")

    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=2)
    result = runner.run(suite)

    output = stream.getvalue()
    header = (
        f"# tools/arm64-host automated test log\n"
        f"# timestamp_utc: {stamp}\n"
        f"# host: {sys.platform} / {platform.machine()}\n"
        f"# python: {platform.python_version()}\n"
        f"# tests_run: {result.testsRun}, failures: {len(result.failures)}, "
        f"errors: {len(result.errors)}, skipped: {len(result.skipped)}\n\n"
    )
    full_log = header + output

    summary = {
        "timestamp_utc": stamp,
        "host": {"platform": sys.platform, "machine": platform.machine()},
        "python": platform.python_version(),
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "ok": result.wasSuccessful(),
    }

    sys.stdout.write(full_log)
    if persist_dir is not None:
        log_path = persist_dir / f"test-run-{platform.system().lower()}-{platform.machine()}-{stamp}.log"
        latest_path = persist_dir / "latest-test-run.log"
        summary_path = persist_dir / "latest-test-summary.json"
        log_path.write_text(full_log, encoding="utf-8")
        latest_path.write_text(full_log, encoding="utf-8")
        summary["log_file"] = str(log_path)
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sys.stdout.write(f"\nSaved log to: {log_path}\n")
    else:
        with tempfile.TemporaryDirectory(prefix="arm64-host-test-logs-") as tmp_dir:
            tmp_log = Path(tmp_dir) / f"test-run-{platform.system().lower()}-{platform.machine()}-{stamp}.log"
            tmp_log.write_text(full_log, encoding="utf-8")
            sys.stdout.write("\nTraceless mode: logs written only to auto-cleaned out-of-repo temp dir.\n")

    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
