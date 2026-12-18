"""
Encryption module for the Cryptographic Encryption Vault.

Implements AES-256-GCM authenticated file and directory encryption using:
- Scrypt memory-hard key derivation from a master passphrase (or wrapped vault key).
- A unique 128-bit random salt and 96-bit random nonce per encrypted file.
- Authenticated headers (CEV1) bound via AES-GCM Additional Authenticated Data (AAD).
- Atomic writes, overwrite protection, and preservation of original files and folders.
"""

from __future__ import annotations

import json
import os
import struct
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from directory_scanner import (
    ensure_non_overlapping_directories,
    scan_directory,
    validate_safe_relative_path,
)
from key_manager import (
    NONCE_SIZE,
    SALT_SIZE,
    SCRYPT_LOG2_N,
    SCRYPT_P,
    SCRYPT_R,
    compute_key_fingerprint,
    derive_key_scrypt,
    generate_nonce,
    generate_salt,
    recover_key_from_bundle,
    secure_zero_bytearray,
)
from logger import get_logger

# Binary file format constants for Cryptographic Encryption Vault v1 (.vault)
MAGIC_HEADER = b"CEV1"
HEADER_STRUCT = struct.Struct(">4sBBBB")  # magic(4), log2_n(1), r(1), p(1), flags(1)
HEADER_FIXED_SIZE = HEADER_STRUCT.size + SALT_SIZE + NONCE_SIZE  # 36 bytes total
ENCRYPTED_EXTENSION = ".vault"
MANIFEST_FILENAME = "vault_manifest.json"

FLAG_PASSPHRASE = 0x00
FLAG_VAULT_KEY = 0x01


class EncryptionError(Exception):
    """Raised when file or directory encryption fails."""


@dataclass(frozen=True)
class EncryptedFileRecord:
    """Metadata recorded for a single encrypted file inside a vault."""

    relative_path: str
    encrypted_relative_path: str
    original_size: int
    encrypted_size: int
    ciphertext_sha256: str


@dataclass
class EncryptionSummary:
    """Summary returned after encrypting a directory."""

    source_dir: Path
    vault_dir: Path
    encrypted_files: list[EncryptedFileRecord] = field(default_factory=list)
    directories: list[str] = field(default_factory=list)
    skipped_entries: list[tuple[str, str]] = field(default_factory=list)
    manifest_path: Path | None = None

    @property
    def total_original_bytes(self) -> int:
        return sum(item.original_size for item in self.encrypted_files)

    @property
    def total_encrypted_bytes(self) -> int:
        return sum(item.encrypted_size for item in self.encrypted_files)


def write_bytes_atomically(target_path: Path, data: bytes) -> None:
    """
    Write bytes safely to a temporary file in the destination directory and
    atomically replace the target path so interrupted writes cannot corrupt output.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def build_encrypted_file_path(
    input_path: str | Path,
    output_path: str | Path | None = None,
) -> Path:
    """
    Determine the destination `.vault` path and guarantee it never matches
    the original plaintext source file.
    """
    source = Path(input_path).expanduser().resolve()
    if output_path is None:
        target = Path(f"{source}{ENCRYPTED_EXTENSION}")
    else:
        target = Path(output_path).expanduser()
        if target.suffix.lower() != ENCRYPTED_EXTENSION:
            target = Path(f"{target}{ENCRYPTED_EXTENSION}")
        target = target.resolve()

    if target == source:
        raise EncryptionError(
            "Encrypted output path cannot be identical to the original source file."
        )
    return target


def _pack_header(flags: int, salt: bytes, nonce: bytes) -> bytes:
    """Construct the 36-byte authenticated CEV1 header."""
    prefix = HEADER_STRUCT.pack(
        MAGIC_HEADER,
        SCRYPT_LOG2_N,
        SCRYPT_R,
        SCRYPT_P,
        flags,
    )
    return prefix + salt + nonce


def _encrypt_with_secret(
    input_path: Path,
    output_path: Path,
    secret: str | bytes,
    flags: int,
    overwrite: bool,
) -> tuple[int, int, str]:
    """
    Core file encryption routine using Scrypt + AES-256-GCM.
    Returns (original_size, encrypted_size, ciphertext_sha256).
    """
    if not input_path.exists():
        raise FileNotFoundError(f"Source file not found: {input_path}")
    if not input_path.is_file():
        raise EncryptionError(f"Source path is not a regular file: {input_path}")
    if output_path.exists() and not overwrite:
        raise FileExistsError(
            f"Encrypted file '{output_path}' already exists. Refusing to overwrite."
        )

    plaintext = input_path.read_bytes()
    salt = generate_salt()
    nonce = generate_nonce()
    header = _pack_header(flags=flags, salt=salt, nonce=nonce)

    derived_key = bytearray(derive_key_scrypt(secret, salt))
    try:
        ciphertext_with_tag = AESGCM(bytes(derived_key)).encrypt(
            nonce, plaintext, header
        )
    finally:
        secure_zero_bytearray(derived_key)

    payload = header + ciphertext_with_tag
    write_bytes_atomically(output_path, payload)
    digest = sha256(payload).hexdigest()
    return len(plaintext), len(payload), digest


def encrypt_file(
    input_path: str | Path,
    passphrase: str,
    output_path: str | Path | None = None,
    *,
    overwrite: bool = False,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> Path:
    """
    Encrypt a single file using AES-256-GCM and Scrypt key derivation.

    The original file is never modified or deleted. Each encryption operation
    uses a freshly generated random 16-byte salt and 12-byte nonce.
    """
    if not passphrase:
        raise EncryptionError("Master passphrase cannot be empty.")

    logger = get_logger(log_file=log_file)
    source = Path(input_path).expanduser().resolve()
    target = build_encrypted_file_path(source, output_path)

    vault_key_buf: bytearray | None = None
    try:
        if key_bundle_path is not None:
            vault_key_buf = bytearray(
                recover_key_from_bundle(key_bundle_path, passphrase, log_file=log_file)
            )
            secret: str | bytes = bytes(vault_key_buf)
            flags = FLAG_VAULT_KEY
        else:
            secret = passphrase
            flags = FLAG_PASSPHRASE

        orig_size, enc_size, _ = _encrypt_with_secret(
            input_path=source,
            output_path=target,
            secret=secret,
            flags=flags,
            overwrite=overwrite,
        )
        logger.info(
            "Encrypted file '%s' -> '%s' (%d bytes -> %d bytes).",
            source,
            target,
            orig_size,
            enc_size,
        )
        return target
    finally:
        if vault_key_buf is not None:
            secure_zero_bytearray(vault_key_buf)


def encrypt_directory(
    source_dir: str | Path,
    vault_dir: str | Path,
    passphrase: str,
    *,
    overwrite: bool = False,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> EncryptionSummary:
    """
    Recursively encrypt all files inside `source_dir` into `vault_dir` while
    preserving the complete directory hierarchy and original files.

    Args:
        source_dir: Path to the plaintext directory to protect.
        vault_dir: Destination directory where `.vault` files and manifest are stored.
        passphrase: Master passphrase used for Scrypt derivation (or unwrapping key bundle).
        overwrite: Whether existing `.vault` files in `vault_dir` may be replaced.
        key_bundle_path: Optional path to an encrypted `.vaultkey.json` bundle.
        log_file: Optional path for execution logs.

    Returns:
        `EncryptionSummary` detailing encrypted files, folder count, and manifest path.
    """
    if not passphrase:
        raise EncryptionError("Master passphrase cannot be empty.")

    logger = get_logger(log_file=log_file)
    src_root = Path(source_dir).expanduser().resolve()
    dst_root = Path(vault_dir).expanduser().resolve()

    ensure_non_overlapping_directories(src_root, dst_root)
    scan_result = scan_directory(src_root, log_file=log_file)

    # Pre-compute destination paths and check for overwrite conflicts before writing anything
    planned_targets: list[tuple[Path, Path, str, str, int]] = []
    for item in scan_result.files:
        enc_rel_posix = f"{item.relative_posix}{ENCRYPTED_EXTENSION}"
        dest_file = validate_safe_relative_path(dst_root, enc_rel_posix)
        if dest_file.exists() and not overwrite:
            raise FileExistsError(
                f"Destination encrypted file already exists: '{dest_file}'. "
                "Enable overwrite or choose a different vault directory."
            )
        planned_targets.append(
            (item.source_path, dest_file, item.relative_posix, enc_rel_posix, item.size_bytes)
        )

    manifest_path = dst_root / MANIFEST_FILENAME
    if manifest_path.exists() and not overwrite:
        raise FileExistsError(
            f"Vault manifest already exists at '{manifest_path}'. "
            "Enable overwrite or choose a different vault directory."
        )

    vault_key_buf: bytearray | None = None
    key_id: str | None = None
    try:
        if key_bundle_path is not None:
            vault_key_buf = bytearray(
                recover_key_from_bundle(key_bundle_path, passphrase, log_file=log_file)
            )
            secret: str | bytes = bytes(vault_key_buf)
            key_id = compute_key_fingerprint(secret)
            flags = FLAG_VAULT_KEY
            key_mode = "vault_key"
        else:
            secret = passphrase
            flags = FLAG_PASSPHRASE
            key_mode = "passphrase"

        # Create root vault directory and preserve empty/nested subfolders
        dst_root.mkdir(parents=True, exist_ok=True)
        for rel_dir in scan_result.directories:
            safe_dir = validate_safe_relative_path(dst_root, rel_dir)
            safe_dir.mkdir(parents=True, exist_ok=True)

        records: list[EncryptedFileRecord] = []
        for src_file, dest_file, rel_posix, enc_rel_posix, _ in planned_targets:
            orig_size, enc_size, digest = _encrypt_with_secret(
                input_path=src_file,
                output_path=dest_file,
                secret=secret,
                flags=flags,
                overwrite=overwrite,
            )
            records.append(
                EncryptedFileRecord(
                    relative_path=rel_posix,
                    encrypted_relative_path=enc_rel_posix,
                    original_size=orig_size,
                    encrypted_size=enc_size,
                    ciphertext_sha256=digest,
                )
            )

        manifest_payload = {
            "vault_version": 1,
            "algorithm": "AES-256-GCM",
            "kdf": "Scrypt",
            "key_mode": key_mode,
            "key_id": key_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "directories": scan_result.directories,
            "files": [
                {
                    "relative_path": rec.relative_path,
                    "encrypted_relative_path": rec.encrypted_relative_path,
                    "original_size": rec.original_size,
                    "encrypted_size": rec.encrypted_size,
                    "ciphertext_sha256": rec.ciphertext_sha256,
                }
                for rec in records
            ],
        }
        write_bytes_atomically(
            manifest_path,
            json.dumps(manifest_payload, indent=2).encode("utf-8"),
        )

        logger.info(
            "Directory encryption completed: '%s' -> '%s' (%d files, %d folders).",
            src_root,
            dst_root,
            len(records),
            len(scan_result.directories),
        )
        return EncryptionSummary(
            source_dir=src_root,
            vault_dir=dst_root,
            encrypted_files=records,
            directories=scan_result.directories,
            skipped_entries=scan_result.skipped_entries,
            manifest_path=manifest_path,
        )
    finally:
        if vault_key_buf is not None:
            secure_zero_bytearray(vault_key_buf)
