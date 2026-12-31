# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only parser for official v2.4.2 pinned sources and patch identities.

Computes exact identities compatible with:
- tools/build-support/prebuilt_host.py:identity()
- image/apfs_vm.py:Tools._pin_identity()
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib

from .security import IntegrityError, sha256_file


@dataclass(frozen=True)
class SourcePin:
    name: str
    git_url: str
    commit: str
    archive_sha256: str
    archive_env: str
    patches: tuple[str, ...]
    patch_sha256s: tuple[str, ...]

    @property
    def short_commit(self) -> str:
        return self.commit[:8]

    @property
    def archive_filename(self) -> str:
        return f"{self.name}-{self.short_commit}.tar.gz"

    @property
    def identity(self) -> str:
        """Exact identity string matching prebuilt_host.py and apfs_vm.py."""
        return "\n".join([self.commit, *self.patch_sha256s])


@dataclass(frozen=True)
class ReleasePins:
    release_dir: Path
    version: str
    apfsprogs: SourcePin
    linux_apfs_rw: SourcePin
    macho_inventory_src: Path
    macho_inventory_sha256: str
    blkstream_src: Path
    blkstream_sha256: str
    guest_release: str

    def patch_paths(self, pin: SourcePin) -> list[Path]:
        return [self.release_dir / "image" / rel for rel in pin.patches]

    def summary_dict(self) -> dict[str, object]:
        return {
            "release_version": self.version,
            "apfsprogs_commit": self.apfsprogs.commit,
            "apfsprogs_archive_sha256": self.apfsprogs.archive_sha256,
            "apfsprogs_identity": self.apfsprogs.identity,
            "linux_apfs_rw_commit": self.linux_apfs_rw.commit,
            "linux_apfs_rw_archive_sha256": self.linux_apfs_rw.archive_sha256,
            "linux_apfs_rw_identity": self.linux_apfs_rw.identity,
            "macho_inventory_sha256": self.macho_inventory_sha256,
            "blkstream_sha256": self.blkstream_sha256,
            "upstream_guest_release": self.guest_release,
        }


def _load_source_pin(name: str, entry: dict[str, object], image_dir: Path) -> SourcePin:
    try:
        git_url = str(entry["git"])
        commit = str(entry["commit"])
        archive_sha256 = str(entry["archive_sha256"])
        archive_env = str(entry["archive_env"])
        patches = tuple(str(p) for p in entry.get("patches", ()))
    except KeyError as exc:
        raise IntegrityError(f"pins/image-tools.lock.toml [{name}] missing field: {exc}") from exc

    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise IntegrityError(f"Invalid pinned commit for {name}: {commit!r}")
    if len(archive_sha256) != 64 or any(c not in "0123456789abcdef" for c in archive_sha256):
        raise IntegrityError(f"Invalid pinned archive_sha256 for {name}: {archive_sha256!r}")

    patch_hashes = []
    for rel in patches:
        patch_path = image_dir / rel
        if not patch_path.is_file():
            raise IntegrityError(f"Pinned patch missing from release tree: {patch_path}")
        patch_hashes.append(sha256_file(patch_path))

    return SourcePin(
        name=name,
        git_url=git_url,
        commit=commit,
        archive_sha256=archive_sha256,
        archive_env=archive_env,
        patches=patches,
        patch_sha256s=tuple(patch_hashes),
    )


def load_release_pins(release_dir: Path | str) -> ReleasePins:
    """Load and validate all Stage 1 pinned sources from the read-only checkout repository."""
    root = Path(release_dir).resolve()
    version_path = root / "VERSION"
    lock_path = root / "pins/image-tools.lock.toml"
    image_dir = root / "image"
    macho_src = image_dir / "macho_inventory.c"
    blkstream_src = root / "boot/installer/blkstream.c"

    for required in (version_path, lock_path, macho_src, blkstream_src):
        if not required.is_file():
            raise IntegrityError(f"Missing expected official release file: {required}")

    version = version_path.read_text(encoding="utf-8").strip()
    if not version:
        raise IntegrityError(f"Empty VERSION file in {root}")

    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    for section in ("apfsprogs", "linux-apfs-rw", "guest"):
        if section not in lock:
            raise IntegrityError(f"Missing [{section}] section in {lock_path}")

    apfsprogs = _load_source_pin("apfsprogs", lock["apfsprogs"], image_dir)
    linux_apfs_rw = _load_source_pin("linux-apfs-rw", lock["linux-apfs-rw"], image_dir)
    guest_release = str(lock["guest"]["release"])

    return ReleasePins(
        release_dir=root,
        version=version,
        apfsprogs=apfsprogs,
        linux_apfs_rw=linux_apfs_rw,
        macho_inventory_src=macho_src,
        macho_inventory_sha256=sha256_file(macho_src),
        blkstream_src=blkstream_src,
        blkstream_sha256=sha256_file(blkstream_src),
        guest_release=guest_release,
    )
