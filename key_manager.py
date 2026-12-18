"""
Key Management module for the Cryptographic Encryption Vault.

Handles:
- Cryptographically secure random key, salt, and nonce generation.
- Memory-hard password-based key derivation using Scrypt.
- Passphrase strength evaluation (without ever storing or logging passphrases).
- Secure key wrapping, backup, and recovery bundles protected with Scrypt + AES-256-GCM.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from logger import get_logger

# Cryptographic sizing constants
SALT_SIZE = 16       # 128-bit random salt per key derivation
NONCE_SIZE = 12      # 96-bit random nonce recommended for AES-GCM
KEY_SIZE = 32        # 256-bit symmetric key for AES-256

# Scrypt work factors (N=2^15=32768, r=8, p=1 -> ~32 MiB per derivation)
SCRYPT_LOG2_N = 15
SCRYPT_N = 1 << SCRYPT_LOG2_N
SCRYPT_R = 8
SCRYPT_P = 1

KEY_BUNDLE_VERSION = 1
KEY_BUNDLE_AAD = b"CEV-KEY-BUNDLE-V1"
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Unambiguous Base32-like set


class KeyManagementError(Exception):
    """Raised when key generation, derivation, wrapping, or recovery fails."""


@dataclass(frozen=True)
class KeyBackupResult:
    """Result returned after generating a wrapped key and encrypted recovery backup."""

    key_id: str
    primary_bundle_path: Path
    recovery_bundle_path: Path
    recovery_code: str


def secure_zero_bytearray(buffer: bytearray) -> None:
    """Overwrite a mutable bytearray with zeros (best-effort memory hygiene)."""
    for idx in range(len(buffer)):
        buffer[idx] = 0


def generate_salt(size: int = SALT_SIZE) -> bytes:
    """Generate a cryptographically secure random salt."""
    if size < 16:
        raise KeyManagementError("Salt size must be at least 16 bytes.")
    return os.urandom(size)


def generate_nonce(size: int = NONCE_SIZE) -> bytes:
    """Generate a cryptographically secure random AES-GCM nonce."""
    if size != NONCE_SIZE:
        raise KeyManagementError(f"AES-GCM nonce must be {NONCE_SIZE} bytes.")
    return os.urandom(size)


def generate_encryption_key(size: int = KEY_SIZE) -> bytes:
    """Generate a fresh 256-bit symmetric key using the OS CSPRNG."""
    if size != KEY_SIZE:
        raise KeyManagementError(f"AES-256 key size must be {KEY_SIZE} bytes.")
    return os.urandom(size)


def generate_recovery_code(groups: int = 6, group_len: int = 4) -> str:
    """
    Generate a high-entropy human-readable recovery code for offline storage.
    With 6 groups of 4 chars from a 32-symbol alphabet, entropy is 120 bits.
    """
    parts = [
        "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(group_len))
        for _ in range(groups)
    ]
    return "-".join(parts)


def compute_key_fingerprint(key: bytes) -> str:
    """
    Return a non-reversible 16-hex-char identifier for a key.
    Allows identifying a key bundle without exposing the key itself.
    """
    return sha256(b"CEV-KEY-ID:" + key).hexdigest()[:16]


def evaluate_passphrase_strength(passphrase: str) -> dict[str, object]:
    """
    Assess master passphrase quality without storing or returning the passphrase.
    """
    issues: list[str] = []
    if len(passphrase) < 8:
        issues.append("Use at least 8 characters (12+ recommended).")
    elif len(passphrase) < 12:
        issues.append("Consider using 12+ characters for stronger resistance.")

    has_lower = any(c.islower() for c in passphrase)
    has_upper = any(c.isupper() for c in passphrase)
    has_digit = any(c.isdigit() for c in passphrase)
    has_symbol = any(not c.isalnum() for c in passphrase)

    variety_count = sum([has_lower, has_upper, has_digit, has_symbol])
    if variety_count < 3:
        issues.append("Mix uppercase, lowercase, numbers, and special characters.")

    if len(passphrase) >= 14 and variety_count >= 3:
        rating = "Strong"
    elif len(passphrase) >= 10 and variety_count >= 2:
        rating = "Moderate"
    else:
        rating = "Weak"

    return {
        "valid_minimum": len(passphrase) >= 8,
        "rating": rating,
        "recommendations": issues,
    }


def derive_key_scrypt(
    secret: str | bytes,
    salt: bytes,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
    length: int = KEY_SIZE,
) -> bytes:
    """
    Derive a 256-bit key from a master passphrase (or key material) and salt
    using the memory-hard Scrypt KDF.

    Args:
        secret: Master passphrase (str) or raw key bytes.
        salt: Unique random salt (at least 16 bytes).
        n: Scrypt CPU/memory cost parameter (power of 2).
        r: Scrypt block size parameter.
        p: Scrypt parallelization parameter.
        length: Output key length in bytes (default 32 for AES-256).

    Returns:
        Derived key bytes of length `length`.
    """
    if isinstance(secret, str):
        if not secret:
            raise KeyManagementError("Master passphrase cannot be empty.")
        secret_bytes = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray)):
        if not secret:
            raise KeyManagementError("Secret material cannot be empty.")
        secret_bytes = bytes(secret)
    else:
        raise KeyManagementError("Secret must be a string or bytes.")

    if not isinstance(salt, (bytes, bytearray)) or len(salt) < SALT_SIZE:
        raise KeyManagementError(f"Salt must be at least {SALT_SIZE} bytes.")

    kdf = Scrypt(
        salt=bytes(salt),
        length=length,
        n=n,
        r=r,
        p=p,
    )
    return kdf.derive(secret_bytes)


def _atomic_write_json(target_path: Path, payload: dict[str, object]) -> None:
    """Atomically write JSON data to `target_path` to prevent partial writes."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def create_protected_key_bundle(
    key: bytes,
    passphrase: str,
    output_path: str | Path,
    overwrite: bool = False,
    purpose: str = "primary",
    log_file: str | Path | None = None,
) -> Path:
    """
    Encrypt (wrap) a 256-bit key using a Scrypt-derived Key Encryption Key (KEK)
    and AES-256-GCM, then save the encrypted bundle without plaintext secrets.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise KeyManagementError(f"Key must be exactly {KEY_SIZE} bytes.")
    if not passphrase:
        raise KeyManagementError("Passphrase cannot be empty.")

    dest = Path(output_path).expanduser().resolve()
    if dest.exists() and not overwrite:
        raise FileExistsError(
            f"Key bundle '{dest}' already exists. Refusing to overwrite."
        )

    salt = generate_salt()
    nonce = generate_nonce()
    kek = bytearray(derive_key_scrypt(passphrase, salt))
    try:
        wrapped_key = AESGCM(bytes(kek)).encrypt(nonce, bytes(key), KEY_BUNDLE_AAD)
    finally:
        secure_zero_bytearray(kek)

    key_id = compute_key_fingerprint(bytes(key))
    bundle = {
        "version": KEY_BUNDLE_VERSION,
        "purpose": purpose,
        "key_id": key_id,
        "algorithm": "AES-256-GCM",
        "kdf": "Scrypt",
        "kdf_params": {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write_json(dest, bundle)

    logger = get_logger(log_file=log_file)
    logger.info(
        "Created %s encrypted key bundle '%s' (key_id=%s).",
        purpose,
        dest.name,
        key_id,
    )
    return dest


def create_key_with_backup(
    passphrase: str,
    key_dir: str | Path,
    key_name: str = "vault_master",
    overwrite: bool = False,
    log_file: str | Path | None = None,
) -> KeyBackupResult:
    """
    Generate a new 256-bit encryption key, wrap it in a primary passphrase-
    protected bundle, and create an encrypted recovery backup protected by a
    freshly generated Recovery Code. Plaintext keys and passphrases are never
    written to disk.
    """
    if not passphrase:
        raise KeyManagementError("Master passphrase cannot be empty.")

    safe_name = Path(key_name).name.strip() or "vault_master"
    target_dir = Path(key_dir).expanduser().resolve()
    primary_path = target_dir / f"{safe_name}.vaultkey.json"
    recovery_path = target_dir / f"{safe_name}.recovery.vaultkey.json"

    if not overwrite and (primary_path.exists() or recovery_path.exists()):
        raise FileExistsError(
            "Key bundle or recovery backup already exists in target directory."
        )

    raw_key = bytearray(generate_encryption_key())
    recovery_code = generate_recovery_code()
    try:
        key_id = compute_key_fingerprint(bytes(raw_key))
        create_protected_key_bundle(
            key=bytes(raw_key),
            passphrase=passphrase,
            output_path=primary_path,
            overwrite=overwrite,
            purpose="primary",
            log_file=log_file,
        )
        create_protected_key_bundle(
            key=bytes(raw_key),
            passphrase=recovery_code,
            output_path=recovery_path,
            overwrite=overwrite,
            purpose="recovery",
            log_file=log_file,
        )
    finally:
        secure_zero_bytearray(raw_key)

    return KeyBackupResult(
        key_id=key_id,
        primary_bundle_path=primary_path,
        recovery_bundle_path=recovery_path,
        recovery_code=recovery_code,
    )


def _load_bundle_json(bundle_path: Path) -> dict[str, object]:
    """Load and validate structural fields of an encrypted key bundle."""
    if not bundle_path.exists():
        raise FileNotFoundError(f"Key bundle not found: {bundle_path}")
    if not bundle_path.is_file():
        raise KeyManagementError(f"Key bundle path is not a file: {bundle_path}")

    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KeyManagementError(f"Corrupted or unreadable key bundle: {exc}") from exc

    required = {
        "version",
        "key_id",
        "kdf",
        "kdf_params",
        "salt_b64",
        "nonce_b64",
        "wrapped_key_b64",
    }
    if not isinstance(data, dict) or not required.issubset(data.keys()):
        raise KeyManagementError("Invalid key bundle format: missing required fields.")
    if data.get("version") != KEY_BUNDLE_VERSION or data.get("kdf") != "Scrypt":
        raise KeyManagementError("Unsupported key bundle version or KDF.")
    return data


def recover_key_from_bundle(
    bundle_path: str | Path,
    secret: str,
    log_file: str | Path | None = None,
) -> bytes:
    """
    Unwrap and return the 256-bit key from an encrypted key bundle using the
    original passphrase or recovery code.
    """
    if not secret:
        raise KeyManagementError("Passphrase or recovery code cannot be empty.")

    path = Path(bundle_path).expanduser().resolve()
    data = _load_bundle_json(path)
    logger = get_logger(log_file=log_file)

    try:
        kdf_params = data["kdf_params"]
        n = int(kdf_params["n"])
        r = int(kdf_params["r"])
        p = int(kdf_params["p"])
        salt = base64.b64decode(str(data["salt_b64"]), validate=True)
        nonce = base64.b64decode(str(data["nonce_b64"]), validate=True)
        wrapped_key = base64.b64decode(str(data["wrapped_key_b64"]), validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise KeyManagementError(f"Malformed key bundle parameters: {exc}") from exc

    kek = bytearray(derive_key_scrypt(secret, salt, n=n, r=r, p=p))
    try:
        unwrapped = AESGCM(bytes(kek)).decrypt(nonce, wrapped_key, KEY_BUNDLE_AAD)
    except InvalidTag as exc:
        logger.warning("Failed to unwrap key bundle '%s': authentication failed.", path.name)
        raise KeyManagementError(
            "Invalid passphrase/recovery code or corrupted key bundle."
        ) from exc
    finally:
        secure_zero_bytearray(kek)

    if len(unwrapped) != KEY_SIZE:
        raise KeyManagementError("Recovered key has invalid length.")
    if compute_key_fingerprint(unwrapped) != data["key_id"]:
        raise KeyManagementError("Recovered key fingerprint mismatch.")

    logger.info("Successfully unwrapped key bundle '%s' (key_id=%s).", path.name, data["key_id"])
    return unwrapped


def verify_key_bundle(
    bundle_path: str | Path,
    secret: str,
    log_file: str | Path | None = None,
) -> dict[str, object]:
    """
    Verify that a passphrase or recovery code unlocks a key bundle and return
    safe metadata without returning raw key bytes.
    """
    path = Path(bundle_path).expanduser().resolve()
    data = _load_bundle_json(path)
    key_bytes = bytearray(recover_key_from_bundle(path, secret, log_file=log_file))
    secure_zero_bytearray(key_bytes)
    return {
        "key_id": data["key_id"],
        "purpose": data.get("purpose", "unknown"),
        "algorithm": data.get("algorithm", "AES-256-GCM"),
        "kdf": data["kdf"],
        "created_at": data.get("created_at", ""),
    }
