# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Static, syntax, security-invariant, out-of-repo output guard, and read-only repo integrity tests."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import unittest

PORT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PORT_ROOT / "src"))

from arm64_port.apfs_backend import UnprivilegedUserlandApfsBackend  # noqa: E402
from arm64_port.collection_pipeline import CollectionLinkConfig, run_collection_pipeline  # noqa: E402
from arm64_port.native_toolchain import BuildConfig, build_native_toolchain  # noqa: E402
from arm64_port.pins import load_release_pins  # noqa: E402
from arm64_port.security import (  # noqa: E402
    FORBIDDEN_EXECUTABLES,
    SecurityBoundaryError,
    default_repo_root,
    ensure_outside_readonly,
    run_sandboxed_command,
    sha256_file,
)


EXPECTED_RELEASE_DIGESTS = {
    "image/macho_inventory.c": "db26ce5dc6c31aa589c2c999af2470979e8f5444af22b7cfa3cd08fefed9dad7",
    "boot/installer/blkstream.c": "194ee5bdf38df2523393376352672255cb21ad256693afb0590134232827902b",
    "image/patches/apfsprogs-root-owner.patch": "7bd5119e94fda2dc9525a48df9ffa892993d79e2e1406c18cebcf2458b78af50",
    "image/patches/apfsprogs-volume-limit.patch": "d373449aeec55f57cd6f4b44d28b078bddc6cc05a89461908054c2d0b5ea106d",
    "image/apfs-tools/patches/apfsprogs/0001-apfsck-weird-compressed-metadata.patch": "8b05e52228a5e0dbacd5a3a9771c4b28294aaa4f37a4d156ce7e62b8f1b72072",
    "image/patches/linux-apfs-rw-user-data-block-counters.patch": "ee27dd9df90a22920d68b1d94d90465978e4537100561fa0e7f2ff28c95774da",
    "image/patches/linux-apfs-rw-archive-flags.patch": "288aed78457b25d60d39824744ce2c56da4236ebddc8e6b9cf6ee69332a5b414",
}

DISALLOWED_FLAGS = ("--skip-verify", "--no-verify", "--insecure", "--spoof-arch", "--fake-uname")
DISALLOWED_COMMANDS_IN_PROD = ("sudo", "mount", "umount", "losetup", "insmod", "modprobe", "rmmod", "unshare")


class StaticInvariantTests(unittest.TestCase):
    def test_all_python_files_compile_cleanly(self):
        py_files = sorted(
            p
            for folder in (PORT_ROOT / "src", PORT_ROOT / "scripts", PORT_ROOT / "tests")
            for p in folder.rglob("*.py")
        )
        self.assertEqual(len(py_files), 30)
        # Compile into an out-of-repo temp dir so zero __pycache__ / .pyc artifacts land inside the repo.
        with tempfile.TemporaryDirectory(prefix="arm64-host-compile-") as tmp:
            for idx, path in enumerate(py_files):
                with self.subTest(file=str(path.relative_to(PORT_ROOT))):
                    py_compile.compile(str(path), cfile=os.path.join(tmp, f"mod_{idx}.pyc"), doraise=True)

    def test_production_code_has_no_shell_true_or_privileged_command_calls(self):
        prod_files = sorted(
            p
            for folder in (PORT_ROOT / "src", PORT_ROOT / "scripts")
            for p in folder.rglob("*.py")
        )
        for path in prod_files:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            for flag in DISALLOWED_FLAGS:
                self.assertNotIn(flag, text, f"{path}: disallowed verification-bypass flag {flag}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"{path}:{node.lineno}: shell=True is strictly forbidden")
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    if func_name in ("run_sandboxed_command", "run", "Popen", "check_output", "check_call"):
                        if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                            first = node.args[0].elts[0]
                            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                                exe = Path(first.value).name
                                self.assertNotIn(
                                    exe,
                                    DISALLOWED_COMMANDS_IN_PROD,
                                    f"{path}:{node.lineno}: forbidden command {exe!r}",
                                )

    def test_sandboxed_command_blocks_forbidden_executables(self):
        with tempfile.TemporaryDirectory() as tmp:
            for forbidden in ("sudo", "mount", "losetup", "insmod", "modprobe", "rmmod"):
                self.assertIn(forbidden, FORBIDDEN_EXECUTABLES)
                with self.subTest(cmd=forbidden):
                    with self.assertRaises(SecurityBoundaryError):
                        run_sandboxed_command([forbidden, "--version"], cwd=Path(tmp))

    def test_release_reference_directory_unchanged_and_pins_match(self):
        self.assertEqual(default_repo_root(), RELEASE_DIR)
        pins = load_release_pins(RELEASE_DIR)
        self.assertEqual(pins.version, "2.4.2")
        self.assertEqual(pins.apfsprogs.commit, "1bd1c1c2140d13d1b6d2e03379316572bee70aa3")
        self.assertEqual(
            pins.apfsprogs.archive_sha256,
            "6055716b3c3f8a6db71b899a7b9340ecf801c24f06ba86e30c0a6129beb3e546",
        )
        self.assertEqual(pins.linux_apfs_rw.commit, "03187127cd2e62cf78321cdb942eb3a7b17981f9")
        self.assertEqual(
            pins.linux_apfs_rw.archive_sha256,
            "8e320bddadcab2153cf4ab577953a35470384659d23a24719c0873b9894357c0",
        )
        for rel, expected_sha in EXPECTED_RELEASE_DIGESTS.items():
            with self.subTest(path=rel):
                self.assertEqual(sha256_file(RELEASE_DIR / rel), expected_sha)

    def test_out_of_repo_output_guard_blocks_writes_inside_checkout(self):
        """Output/work/log paths inside the checkout repository root MUST be rejected even with custom release_dir."""
        in_repo_targets = (
            RELEASE_DIR,
            RELEASE_DIR / "out-not-allowed",
            PORT_ROOT,
            PORT_ROOT / "logs",
            PORT_ROOT / "work-inside-repo",
        )
        for bad_target in in_repo_targets:
            with self.subTest(target=str(bad_target)):
                with self.assertRaises(SecurityBoundaryError):
                    ensure_outside_readonly(bad_target, ())

        with tempfile.TemporaryDirectory() as tmp:
            tc_stub = Path(tmp) / "tc"
            tc_stub.mkdir()
            with self.assertRaises(SecurityBoundaryError):
                build_native_toolchain(
                    BuildConfig(
                        release_dir=RELEASE_DIR,
                        output_dir=PORT_ROOT / "build-in-repo",
                        components=("macho-inventory",),
                    )
                )
            with self.assertRaises(SecurityBoundaryError):
                UnprivilegedUserlandApfsBackend(RELEASE_DIR, tc_stub, PORT_ROOT / "work-in-repo")
            with self.assertRaises(SecurityBoundaryError):
                run_collection_pipeline(
                    CollectionLinkConfig(
                        release_dir=RELEASE_DIR,
                        build_dir=None,
                        work_dir=RELEASE_DIR / "kc-work-in-repo",
                        preview_only=True,
                    )
                )

            # run_all.py --log-dir inside repo MUST fail closed without creating directory
            clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
            p = subprocess.run(
                [sys.executable, "-B", str(PORT_ROOT / "tests/run_all.py"), "--log-dir", str(PORT_ROOT / "logs")],
                cwd=tmp,
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("Refusing to write inside read-only repository", p.stderr)
            self.assertFalse((PORT_ROOT / "logs").exists())

    def test_all_cli_scripts_default_release_dir_and_clean_tree_from_arbitrary_cwd(self):
        """All 8 CLI scripts default --release-dir to checkout root from any cwd & tree has zero stale/personal refs."""
        scripts = sorted((PORT_ROOT / "scripts").glob("*.py"))
        self.assertEqual(len(scripts), 8)
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        clean_env["PYTHONDONTWRITEBYTECODE"] = "1"

        with tempfile.TemporaryDirectory(prefix="arm64-host-cwd-") as ext_cwd:
            for script in scripts:
                with self.subTest(script=script.name):
                    p = subprocess.run(
                        [sys.executable, "-B", str(script), "--help"],
                        cwd=ext_cwd,
                        env=clean_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(p.returncode, 0, f"{script.name} --help failed: {p.stderr}")
                    self.assertIn("--release-dir", p.stdout)

        # Verify zero stale personal or sibling-directory references across all archived .py files
        forbidden_tokens = (
            "rikka" + "code",
            "v242-" + "host",
            "../" + "release",
        )
        for path in sorted(PORT_ROOT.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                self.assertNotIn(tok, text, f"Forbidden stale reference {tok!r} found in {path.relative_to(PORT_ROOT)}")


if __name__ == "__main__":
    unittest.main()
