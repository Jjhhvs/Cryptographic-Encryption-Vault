"""
Decryption and Integrity Verification module for the Cryptographic Encryption Vault.

Verifies the CEV1 header and AES-256-GCM authentication tag BEFORE writing any
restored plaintext file to disk. Restores original filenames and directory
structure safely without modifying or deleting encrypted vault files.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from directory_scanner import (
    ensure_non_overlapping_directories,
    scan_directory,
    validate_safe_relative_path,
)
from encryption import (
    ENCRYPTED_EXTENSION,
    FLAG_PASSPHRASE,
    FLAG_VAULT_KEY,
    HEADER_FIXED_SIZE,
    HEADER_STRUCT,
    MAGIC_HEADER,
    MANIFEST_FILENAME,
    write_bytes_atomically,
)
from key_manager import (
    NONCE_SIZE,
    SALT_SIZE,
    derive_key_scrypt,
    recover_key_from_bundle,
    secure_zero_bytearray,
)
from logger import get_logger

GCM_TAG_SIZE = 16
MIN_ENCRYPTED_SIZE = HEADER_FIXED_SIZE + GCM_TAG_SIZE  # 36 + 16 = 52 bytes
MIN_SCRYPT_LOG2_N = 10
MAX_SCRYPT_LOG2_N = 22


class DecryptionError(Exception):
    """Raised when decryption, header parsing, or AES-GCM authentication fails."""


@dataclass(frozen=True)
class ParsedVaultHeader:
    """Structured header extracted from a `.vault` file."""

    log2_n: int
    scrypt_n: int
    scrypt_r: int
    scrypt_p: int
    flags: int
    salt: bytes
    nonce: bytes
    header_bytes: bytes


@dataclass
class DecryptionSummary:
    """Summary returned after decrypting a vault directory."""

    vault_dir: Path
    output_dir: Path
    restored_files: list[Path] = field(default_factory=list)
    directories_created: int = 0


@dataclass
class IntegrityReport:
    """Detailed integrity and authentication report for a vault or `.vault` file."""

    target_path: Path
    checked_files: int = 0
    valid_files: list[str] = field(default_factory=list)
    corrupted_files: list[tuple[str, str]] = field(default_factory=list)
    missing_files: list[str] = field(default_factory=list)
    authenticated_with_passphrase: bool = False

    @property
    def is_healthy(self) -> bool:
        return (
            self.checked_files > 0
            and not self.corrupted_files
            and not self.missing_files
        )


def parse_vault_header(payload: bytes) -> tuple[ParsedVaultHeader, bytes]:
    """
    Validate and unpack the 36-byte CEV1 header and return (header, ciphertext_with_tag).
    """
    if len(payload) < MIN_ENCRYPTED_SIZE:
        raise DecryptionError(
            "Corrupted or truncated encrypted file: file is smaller than minimum CEV1 size."
        )

    header_bytes = payload[:HEADER_FIXED_SIZE]
    magic, log2_n, r, p, flags = HEADER_STRUCT.unpack(
        header_bytes[:HEADER_STRUCT.size]
    )
    if magic != MAGIC_HEADER:
        raise DecryptionError(
            "Invalid encrypted file format: unrecognized magic header (expected CEV1)."
        )
    if not (MIN_SCRYPT_LOG2_N <= log2_n <= MAX_SCRYPT_LOG2_N) or r < 1 or p < 1:
        raise DecryptionError("Corrupted encrypted file: invalid Scrypt parameters.")
    if flags not in (FLAG_PASSPHRASE, FLAG_VAULT_KEY):
        raise DecryptionError("Corrupted encrypted file: unsupported key mode flag.")

    salt_start = HEADER_STRUCT.size
    nonce_start = salt_start + SALT_SIZE
    salt = header_bytes[salt_start:nonce_start]
    nonce = header_bytes[nonce_start:nonce_start + NONCE_SIZE]
    ciphertext_with_tag = payload[HEADER_FIXED_SIZE:]

    parsed = ParsedVaultHeader(
        log2_n=log2_n,
        scrypt_n=1 << log2_n,
        scrypt_r=r,
        scrypt_p=p,
        flags=flags,
        salt=salt,
        nonce=nonce,
        header_bytes=header_bytes,
    )
    return parsed, ciphertext_with_tag


def build_decrypted_file_path(
    encrypted_path: str | Path,
    output_path: str | Path | None = None,
) -> Path:
    """
    Determine the restored plaintext path from a `.vault` file path.
    Strips the `.vault` extension by default and prevents overwriting the source.
    """
    source = Path(encrypted_path).expanduser().resolve()
    if output_path is not None:
        target = Path(output_path).expanduser().resolve()
    elif source.suffix.lower() == ENCRYPTED_EXTENSION:
        target = source.with_suffix("")
    else:
        target = Path(f"{source}.restored")

    if target == source:
        raise DecryptionError(
            "Restored output path cannot be identical to the encrypted file."
        )
    return target


def get_non_conflicting_path(path: Path) -> Path:
    """Generate a non-overwriting path if `path` already exists on disk."""
    if not path.exists():
        return path
    candidate = path.with_name(f"{path.stem}_restored{path.suffix}")
    counter = 2
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}_restored_{counter}{path.suffix}")
        counter += 1
    return candidate


def _decrypt_payload_with_secret(
    payload: bytes,
    passphrase: str,
    *,
    vault_key_bytes: bytes | None = None,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> bytes:
    """
    Parse CEV1 header, derive key with Scrypt, and verify/decrypt AES-256-GCM payload.
    """
    header, ciphertext_with_tag = parse_vault_header(payload)

    local_vault_key: bytearray | None = None
    try:
        if header.flags == FLAG_VAULT_KEY:
            if vault_key_bytes is not None:
                secret: str | bytes = vault_key_bytes
            elif key_bundle_path is not None:
                local_vault_key = bytearray(
                    recover_key_from_bundle(
                        key_bundle_path, passphrase, log_file=log_file
                    )
                )
                secret = bytes(local_vault_key)
            else:
                raise DecryptionError(
                    "This file was encrypted using a Vault Key bundle. "
                    "Please provide the corresponding `.vaultkey.json` file."
                )
        else:
            secret = passphrase

        derived_key = bytearray(
            derive_key_scrypt(
                secret,
                header.salt,
                n=header.scrypt_n,
                r=header.scrypt_r,
                p=header.scrypt_p,
            )
        )
        try:
            return AESGCM(bytes(derived_key)).decrypt(
                header.nonce, ciphertext_with_tag, header.header_bytes
            )
        except InvalidTag as exc:
            raise DecryptionError(
                "Authentication failed: incorrect passphrase or corrupted/tampered file."
            ) from exc
        finally:
            secure_zero_bytearray(derived_key)
    finally:
        if local_vault_key is not None:
            secure_zero_bytearray(local_vault_key)


def decrypt_file(
    encrypted_path: str | Path,
    passphrase: str,
    output_path: str | Path | None = None,
    *,
    overwrite: bool = False,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> Path:
    """
    Decrypt a single `.vault` file after verifying its AES-256-GCM authentication tag.
    No output file is written if authentication fails.
    """
    if not passphrase:
        raise DecryptionError("Master passphrase cannot be empty.")

    logger = get_logger(log_file=log_file)
    source = Path(encrypted_path).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Encrypted file not found: {source}")
    if not source.is_file():
        raise DecryptionError(f"Encrypted path is not a file: {source}")

    target = build_decrypted_file_path(source, output_path)
    if target.exists() and not overwrite:
        raise FileExistsError(
            f"Restored file '{target}' already exists. Refusing to overwrite."
        )

    payload = source.read_bytes()
    try:
        plaintext = _decrypt_payload_with_secret(
            payload,
            passphrase,
            key_bundle_path=key_bundle_path,
            log_file=log_file,
        )
    except DecryptionError:
        logger.warning("Decryption failed for '%s'.", source)
        raise

    write_bytes_atomically(target, plaintext)
    logger.info("Decrypted '%s' -> '%s' (%d bytes).", source, target, len(plaintext))
    return target


def _load_manifest(vault_dir: Path) -> dict[str, object] | None:
    """Load `vault_manifest.json` if present, raising DecryptionError if malformed."""
    manifest_path = vault_dir / MANIFEST_FILENAME
    if not manifest_path.exists():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError(f"Corrupted vault manifest '{manifest_path}': {exc}") from exc

    if not isinstance(data, dict) or "files" not in data:
        raise DecryptionError("Invalid vault manifest structure.")
    return data


def decrypt_directory(
    vault_dir: str | Path,
    output_dir: str | Path,
    passphrase: str,
    *,
    overwrite: bool = False,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> DecryptionSummary:
    """
    Decrypt an entire encrypted vault directory into `output_dir`, verifying all
    AES-256-GCM authentication tags before writing restored files and preserving
    the original directory hierarchy.
    """
    if not passphrase:
        raise DecryptionError("Master passphrase cannot be empty.")

    logger = get_logger(log_file=log_file)
    src_vault = Path(vault_dir).expanduser().resolve()
    dst_output = Path(output_dir).expanduser().resolve()

    if not src_vault.exists():
        raise FileNotFoundError(f"Encrypted vault directory not found: {src_vault}")
    if not src_vault.is_dir():
        raise DecryptionError(f"Vault path is not a directory: {src_vault}")

    ensure_non_overlapping_directories(src_vault, dst_output)

    manifest = _load_manifest(src_vault)
    subdirectories: list[str] = []
    file_pairs: list[tuple[Path, Path]] = []

    if manifest is not None:
        subdirectories = [str(d) for d in manifest.get("directories", [])]
        for entry in manifest.get("files", []):
            enc_rel = str(entry["encrypted_relative_path"])
            orig_rel = str(entry["relative_path"])
            enc_file = validate_safe_relative_path(src_vault, enc_rel)
            if not enc_file.is_file():
                raise FileNotFoundError(
                    f"Missing encrypted file referenced by manifest: {enc_file}"
                )
            restored_file = validate_safe_relative_path(dst_output, orig_rel)
            file_pairs.append((enc_file, restored_file))
    else:
        scan_result = scan_directory(src_vault, log_file=log_file)
        subdirectories = scan_result.directories
        for item in scan_result.files:
            if item.relative_path.suffix.lower() != ENCRYPTED_EXTENSION:
                continue
            orig_rel = item.relative_path.with_suffix("")
            restored_file = validate_safe_relative_path(dst_output, orig_rel)
            file_pairs.append((item.source_path, restored_file))

    if not file_pairs and not subdirectories:
        raise DecryptionError(f"No encrypted '.vault' files found in '{src_vault}'.")

    # Pre-check destination paths so we never partially overwrite existing files
    if not overwrite:
        for _, restored_file in file_pairs:
            if restored_file.exists():
                raise FileExistsError(
                    f"Destination file already exists: '{restored_file}'. "
                    "Refusing to overwrite."
                )

    vault_key_buf: bytearray | None = None
    try:
        if key_bundle_path is not None:
            vault_key_buf = bytearray(
                recover_key_from_bundle(key_bundle_path, passphrase, log_file=log_file)
            )
            vault_key_bytes: bytes | None = bytes(vault_key_buf)
        else:
            vault_key_bytes = None

        # Authenticate and decrypt all files in memory BEFORE creating/writing files
        # so an incorrect passphrase or corrupted vault leaves no partial output.
        decrypted_items: list[tuple[Path, bytes]] = []
        for enc_file, restored_file in file_pairs:
            payload = enc_file.read_bytes()
            try:
                plaintext = _decrypt_payload_with_secret(
                    payload,
                    passphrase,
                    vault_key_bytes=vault_key_bytes,
                    key_bundle_path=key_bundle_path,
                    log_file=log_file,
                )
            except DecryptionError as exc:
                logger.error(
                    "Directory decryption aborted at '%s': %s", enc_file.name, exc
                )
                raise DecryptionError(
                    f"Failed to decrypt '{enc_file.name}': {exc}"
                ) from exc
            decrypted_items.append((restored_file, plaintext))

        dst_output.mkdir(parents=True, exist_ok=True)
        created_dirs = 0
        for rel_dir in subdirectories:
            target_dir = validate_safe_relative_path(dst_output, rel_dir)
            if not target_dir.exists():
                created_dirs += 1
            target_dir.mkdir(parents=True, exist_ok=True)

        restored_paths: list[Path] = []
        for restored_file, plaintext in decrypted_items:
            write_bytes_atomically(restored_file, plaintext)
            restored_paths.append(restored_file)

        logger.info(
            "Directory decryption completed: '%s' -> '%s' (%d files restored).",
            src_vault,
            dst_output,
            len(restored_paths),
        )
        return DecryptionSummary(
            vault_dir=src_vault,
            output_dir=dst_output,
            restored_files=restored_paths,
            directories_created=created_dirs,
        )
    finally:
        if vault_key_buf is not None:
            secure_zero_bytearray(vault_key_buf)


def verify_vault_integrity(
    target_path: str | Path,
    passphrase: str | None = None,
    *,
    key_bundle_path: str | Path | None = None,
    log_file: str | Path | None = None,
) -> IntegrityReport:
    """
    Verify integrity of a `.vault` file or an encrypted vault directory.

    - Always validates CEV1 headers, minimum file sizes, and manifest SHA-256 hashes.
    - When `passphrase` is provided, also performs full AES-256-GCM authentication
      tag verification in memory without writing plaintext files to disk.
    """
    logger = get_logger(log_file=log_file)
    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path not found: {target}")

    report = IntegrityReport(
        target_path=target,
        authenticated_with_passphrase=bool(passphrase),
    )

    vault_key_buf: bytearray | None = None
    vault_key_bytes: bytes | None = None
    try:
        if passphrase and key_bundle_path is not None:
            vault_key_buf = bytearray(
                recover_key_from_bundle(key_bundle_path, passphrase, log_file=log_file)
            )
            vault_key_bytes = bytes(vault_key_buf)

        if target.is_file():
            files_to_check: list[tuple[str, Path, str | None]] = [
                (target.name, target, None)
            ]
        else:
            manifest = _load_manifest(target)
            files_to_check = []
            if manifest is not None:
                for entry in manifest.get("files", []):
                    enc_rel = str(entry["encrypted_relative_path"])
                    expected_hash = str(entry.get("ciphertext_sha256", "")) or None
                    enc_file = validate_safe_relative_path(target, enc_rel)
                    files_to_check.append((enc_rel, enc_file, expected_hash))
            else:
                scanned = scan_directory(target, log_file=log_file)
                for item in scanned.files:
                    if item.relative_path.suffix.lower() == ENCRYPTED_EXTENSION:
                        files_to_check.append(
                            (item.relative_posix, item.source_path, None)
                        )

        for label, file_path, expected_sha256 in files_to_check:
            report.checked_files += 1
            if not file_path.exists():
                report.missing_files.append(label)
                continue

            try:
                payload = file_path.read_bytes()
                parse_vault_header(payload)
                if expected_sha256 is not None:
                    actual_sha256 = sha256(payload).hexdigest()
                    if actual_sha256 != expected_sha256:
                        raise DecryptionError(
                            "Ciphertext SHA-256 mismatch against vault manifest."
                        )
                if passphrase:
                    _decrypt_payload_with_secret(
                        payload,
                        passphrase,
                        vault_key_bytes=vault_key_bytes,
                        key_bundle_path=key_bundle_path,
                        log_file=log_file,
                    )
                report.valid_files.append(label)
            except (DecryptionError, OSError, Exception) as exc:
                report.corrupted_files.append((label, str(exc)))

        logger.info(
            "Integrity check on '%s': checked=%d, valid=%d, corrupted=%d, missing=%d.",
            target,
            report.checked_files,
            len(report.valid_files),
            len(report.corrupted_files),
            len(report.missing_files),
        )
        return report
    finally:
        if vault_key_buf is not None:
            secure_zero_bytearray(vault_key_buf)
