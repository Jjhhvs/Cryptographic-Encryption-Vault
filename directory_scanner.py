"""
Directory Scanner module for the Cryptographic Encryption Vault.

Recursively scans a source directory to discover all files and subdirectories,
prepares normalized relative paths to preserve directory structure, and guards
against symbolic-link loops and path-traversal attacks.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from logger import get_logger


class DirectoryScanError(Exception):
    """Raised when a target directory cannot be scanned safely."""


@dataclass(frozen=True)
class ScannedFile:
    """Metadata describing a single discovered file ready for processing."""

    source_path: Path
    relative_path: Path
    relative_posix: str
    size_bytes: int


@dataclass
class ScannedDirectory:
    """Complete scan result for a directory tree."""

    root_dir: Path
    files: list[ScannedFile] = field(default_factory=list)
    directories: list[str] = field(default_factory=list)
    skipped_entries: list[tuple[str, str]] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def directory_count(self) -> int:
        return len(self.directories)

    @property
    def total_bytes(self) -> int:
        return sum(item.size_bytes for item in self.files)


def validate_safe_relative_path(base_dir: Path, relative_path: str | Path) -> Path:
    """
    Resolve a relative path inside `base_dir` and guarantee it cannot escape
    `base_dir` (protection against Zip-Slip / directory traversal attacks).

    Args:
        base_dir: Trusted root directory.
        relative_path: Relative path from a manifest or vault tree.

    Returns:
        Resolved safe destination `Path` inside `base_dir`.

    Raises:
        DirectoryScanError: If the path is absolute or attempts traversal (`..`).
    """
    rel = Path(relative_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise DirectoryScanError(
            f"Unsafe relative path detected (traversal blocked): '{relative_path}'"
        )

    resolved_base = base_dir.expanduser().resolve()
    candidate = (resolved_base / rel).resolve()
    try:
        candidate.relative_to(resolved_base)
    except ValueError as exc:
        raise DirectoryScanError(
            f"Path '{relative_path}' resolves outside destination '{resolved_base}'."
        ) from exc

    return candidate


def ensure_non_overlapping_directories(source_dir: Path, destination_dir: Path) -> None:
    """
    Verify that `destination_dir` is not the same as or nested inside `source_dir`
    (and vice versa when dangerous), preventing recursive self-encryption or
    accidental source overwrites.
    """
    src = source_dir.expanduser().resolve()
    dst = destination_dir.expanduser().resolve()

    if src == dst:
        raise DirectoryScanError(
            "Destination directory cannot be the same as the source directory."
        )

    try:
        dst.relative_to(src)
        raise DirectoryScanError(
            "Destination directory cannot be located inside the source directory."
        )
    except ValueError:
        pass


def scan_directory(
    directory_path: str | Path,
    include_hidden: bool = True,
    follow_symlinks: bool = False,
    log_file: str | Path | None = None,
) -> ScannedDirectory:
    """
    Recursively scan a directory, identifying all files and subfolders while
    preserving relative path structure.

    Args:
        directory_path: Path to the directory to scan.
        include_hidden: Whether to include dotfiles/dot-folders (default True).
        follow_symlinks: Whether to follow symbolic links (default False for safety).
        log_file: Optional log file path for audit messages.

    Returns:
        `ScannedDirectory` containing discovered files, folders, and skipped items.

    Raises:
        FileNotFoundError: If `directory_path` does not exist.
        DirectoryScanError: If `directory_path` is not a directory or unreadable.
    """
    logger = get_logger(log_file=log_file)
    root = Path(directory_path).expanduser()

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    if not root.is_dir():
        raise DirectoryScanError(f"Path is not a directory: {root}")

    resolved_root = root.resolve()
    result = ScannedDirectory(root_dir=resolved_root)

    def _on_walk_error(err: OSError) -> None:
        bad_path = getattr(err, "filename", None) or str(resolved_root)
        reason = f"{type(err).__name__}: {err.strerror or err}"
        result.skipped_entries.append((str(bad_path), reason))
        logger.warning("Skipped unreadable entry during scan '%s': %s", bad_path, reason)

    for current_root, dirnames, filenames in os.walk(
        resolved_root,
        topdown=True,
        onerror=_on_walk_error,
        followlinks=follow_symlinks,
    ):
        current_path = Path(current_root)
        rel_root = current_path.relative_to(resolved_root)

        # Filter out hidden directories if requested and skip symlinks for safety
        filtered_dirs: list[str] = []
        for dname in sorted(dirnames):
            dir_full = current_path / dname
            if not include_hidden and dname.startswith("."):
                continue
            if not follow_symlinks and dir_full.is_symlink():
                result.skipped_entries.append((str(dir_full), "Symbolic link skipped"))
                logger.warning("Skipped symbolic link directory: %s", dir_full)
                continue
            filtered_dirs.append(dname)
            rel_dir = (rel_root / dname).as_posix()
            result.directories.append(rel_dir)

        dirnames[:] = filtered_dirs

        for fname in sorted(filenames):
            if not include_hidden and fname.startswith("."):
                continue

            file_full = current_path / fname
            if not follow_symlinks and file_full.is_symlink():
                result.skipped_entries.append((str(file_full), "Symbolic link skipped"))
                logger.warning("Skipped symbolic link file: %s", file_full)
                continue

            try:
                stat_info = file_full.stat()
            except OSError as exc:
                reason = f"{type(exc).__name__}: {exc.strerror or exc}"
                result.skipped_entries.append((str(file_full), reason))
                logger.warning("Skipped inaccessible file '%s': %s", file_full, reason)
                continue

            rel_file = rel_root / fname
            result.files.append(
                ScannedFile(
                    source_path=file_full,
                    relative_path=rel_file,
                    relative_posix=rel_file.as_posix(),
                    size_bytes=stat_info.st_size,
                )
            )

    logger.info(
        "Scanned directory '%s': %d files, %d subfolders, %d skipped entries.",
        resolved_root,
        result.file_count,
        result.directory_count,
        len(result.skipped_entries),
    )
    return result
