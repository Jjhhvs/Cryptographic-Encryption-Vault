"""
Automated test suite for the Cryptographic Encryption Vault.

Covers:
- Recursive directory scanning & path-traversal protection
- Scrypt key derivation, wrapped key generation, backup & recovery
- AES-256-GCM file and directory encryption/decryption (text, binary, empty)
- Byte-for-byte restoration and directory structure preservation
- Wrong passphrase rejection, corruption/tampering detection, missing files
- Overwrite protection & preservation of original files
- Vault integrity verification and sanitized execution logging
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

# Ensure project root is importable regardless of test runner working directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from decryption import (
    DecryptionError,
    decrypt_directory,
    decrypt_file,
    verify_vault_integrity,
)
from directory_scanner import (
    DirectoryScanError,
    ensure_non_overlapping_directories,
    scan_directory,
    validate_safe_relative_path,
)
from encryption import (
    HEADER_FIXED_SIZE,
    encrypt_directory,
    encrypt_file,
)
from key_manager import (
    KeyManagementError,
    create_key_with_backup,
    derive_key_scrypt,
    recover_key_from_bundle,
    verify_key_bundle,
)
from logger import read_recent_logs


class TestCryptographicVault(unittest.TestCase):
    """End-to-end and unit tests for Cryptographic Encryption Vault."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.source_dir = self.root / "source"
        self.vault_dir = self.root / "vault"
        self.restored_dir = self.root / "restored"
        self.keys_dir = self.root / "keys"
        self.log_file = self.root / "logs" / "test_vault.log"

        # Populate nested sample directory with text, binary, empty file, and empty subfolder
        (self.source_dir / "docs").mkdir(parents=True, exist_ok=True)
        (self.source_dir / "nested" / "deep").mkdir(parents=True, exist_ok=True)
        (self.source_dir / "empty_folder").mkdir(parents=True, exist_ok=True)

        (self.source_dir / "root_note.txt").write_text(
            "Top-level secret note.\nLine 2.", encoding="utf-8"
        )
        (self.source_dir / "docs" / "design.md").write_text(
            "# Architecture\nAES-256-GCM + Scrypt", encoding="utf-8"
        )
        (self.source_dir / "nested" / "deep" / "random.bin").write_bytes(
            os.urandom(4096)
        )
        (self.source_dir / "nested" / "empty.txt").write_bytes(b"")

        self.passphrase = "CorrectVaultPassphrase!2026"

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_directory_scanner_discovers_files_and_subfolders(self) -> None:
        scan = scan_directory(self.source_dir, log_file=self.log_file)
        self.assertEqual(scan.file_count, 4)
        self.assertIn("docs", scan.directories)
        self.assertIn("nested", scan.directories)
        self.assertIn("nested/deep", scan.directories)
        self.assertIn("empty_folder", scan.directories)

        rel_files = {item.relative_posix for item in scan.files}
        self.assertEqual(
            rel_files,
            {
                "root_note.txt",
                "docs/design.md",
                "nested/deep/random.bin",
                "nested/empty.txt",
            },
        )

    def test_directory_scanner_errors_and_traversal_guards(self) -> None:
        with self.assertRaises(FileNotFoundError):
            scan_directory(self.root / "does_not_exist", log_file=self.log_file)

        with self.assertRaises(DirectoryScanError):
            scan_directory(self.source_dir / "root_note.txt", log_file=self.log_file)

        with self.assertRaises(DirectoryScanError):
            validate_safe_relative_path(self.restored_dir, "../escape.txt")

        with self.assertRaises(DirectoryScanError):
            ensure_non_overlapping_directories(self.source_dir, self.source_dir / "sub")

    def test_scrypt_key_derivation_and_key_backup_recovery(self) -> None:
        salt1 = os.urandom(16)
        salt2 = os.urandom(16)
        k1 = derive_key_scrypt(self.passphrase, salt1)
        k1_again = derive_key_scrypt(self.passphrase, salt1)
        k2 = derive_key_scrypt(self.passphrase, salt2)

        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k1_again)
        self.assertNotEqual(k1, k2)

        backup = create_key_with_backup(
            passphrase=self.passphrase,
            key_dir=self.keys_dir,
            key_name="unit_key",
            log_file=self.log_file,
        )
        self.assertTrue(backup.primary_bundle_path.exists())
        self.assertTrue(backup.recovery_bundle_path.exists())

        # Plaintext passphrase and recovery code must NEVER appear in bundle files
        primary_text = backup.primary_bundle_path.read_text(encoding="utf-8")
        recovery_text = backup.recovery_bundle_path.read_text(encoding="utf-8")
        self.assertNotIn(self.passphrase, primary_text)
        self.assertNotIn(backup.recovery_code, recovery_text)

        key_from_pass = recover_key_from_bundle(
            backup.primary_bundle_path, self.passphrase, log_file=self.log_file
        )
        key_from_recovery = recover_key_from_bundle(
            backup.recovery_bundle_path, backup.recovery_code, log_file=self.log_file
        )
        self.assertEqual(key_from_pass, key_from_recovery)

        meta = verify_key_bundle(
            backup.primary_bundle_path, self.passphrase, log_file=self.log_file
        )
        self.assertEqual(meta["key_id"], backup.key_id)

        with self.assertRaises(KeyManagementError):
            recover_key_from_bundle(
                backup.primary_bundle_path, "WrongPassphrase!", log_file=self.log_file
            )

    def test_single_file_encryption_unique_salt_nonce_and_decryption(self) -> None:
        src = self.source_dir / "root_note.txt"
        enc1 = self.root / "note1.txt.vault"
        enc2 = self.root / "note2.txt.vault"
        dec = self.root / "note_restored.txt"

        encrypt_file(src, self.passphrase, enc1, log_file=self.log_file)
        encrypt_file(src, self.passphrase, enc2, log_file=self.log_file)

        # Unique random salt and nonce ensure distinct ciphertexts for identical plaintext
        self.assertNotEqual(enc1.read_bytes(), enc2.read_bytes())

        decrypt_file(enc1, self.passphrase, dec, log_file=self.log_file)
        self.assertEqual(dec.read_bytes(), src.read_bytes())
        # Original file remains untouched
        self.assertTrue(src.exists())

    def test_directory_encryption_and_lossless_restoration(self) -> None:
        summary = encrypt_directory(
            self.source_dir,
            self.vault_dir,
            self.passphrase,
            log_file=self.log_file,
        )
        self.assertEqual(len(summary.encrypted_files), 4)
        self.assertTrue((self.vault_dir / "vault_manifest.json").exists())
        self.assertTrue((self.vault_dir / "empty_folder").is_dir())

        dec_summary = decrypt_directory(
            self.vault_dir,
            self.restored_dir,
            self.passphrase,
            log_file=self.log_file,
        )
        self.assertEqual(len(dec_summary.restored_files), 4)
        self.assertTrue((self.restored_dir / "empty_folder").is_dir())

        # Verify byte-for-byte parity using SHA-256 across all source files
        for rel in ("root_note.txt", "docs/design.md", "nested/deep/random.bin", "nested/empty.txt"):
            orig_bytes = (self.source_dir / rel).read_bytes()
            restored_bytes = (self.restored_dir / rel).read_bytes()
            self.assertEqual(
                sha256(orig_bytes).hexdigest(),
                sha256(restored_bytes).hexdigest(),
                f"Mismatch in restored file: {rel}",
            )

        # Original files must still exist untouched
        self.assertTrue((self.source_dir / "root_note.txt").exists())

    def test_directory_encryption_with_wrapped_key_bundle(self) -> None:
        backup = create_key_with_backup(
            passphrase=self.passphrase,
            key_dir=self.keys_dir,
            key_name="vault_key",
            log_file=self.log_file,
        )
        encrypt_directory(
            self.source_dir,
            self.vault_dir,
            self.passphrase,
            key_bundle_path=backup.primary_bundle_path,
            log_file=self.log_file,
        )
        decrypt_directory(
            self.vault_dir,
            self.restored_dir,
            self.passphrase,
            key_bundle_path=backup.primary_bundle_path,
            log_file=self.log_file,
        )
        self.assertEqual(
            (self.source_dir / "docs" / "design.md").read_bytes(),
            (self.restored_dir / "docs" / "design.md").read_bytes(),
        )

    def test_wrong_password_rejected_without_creating_output(self) -> None:
        encrypt_directory(
            self.source_dir,
            self.vault_dir,
            self.passphrase,
            log_file=self.log_file,
        )
        with self.assertRaises(DecryptionError):
            decrypt_directory(
                self.vault_dir,
                self.restored_dir,
                "WrongMasterPassword999",
                log_file=self.log_file,
            )
        # No partial restored files should exist
        self.assertFalse(self.restored_dir.exists())

    def test_corrupted_header_and_tampered_ciphertext_detected(self) -> None:
        src = self.source_dir / "docs" / "design.md"
        enc = self.root / "design.md.vault"
        dec = self.root / "design.md"
        encrypt_file(src, self.passphrase, enc, log_file=self.log_file)

        original_payload = bytearray(enc.read_bytes())

        # 1. Flip one byte in ciphertext/tag body
        tampered_body = bytearray(original_payload)
        tampered_body[-1] ^= 0xFF
        enc.write_bytes(bytes(tampered_body))
        with self.assertRaises(DecryptionError):
            decrypt_file(enc, self.passphrase, dec, log_file=self.log_file)
        self.assertFalse(dec.exists())

        # 2. Flip one byte in authenticated header (salt/AAD)
        tampered_header = bytearray(original_payload)
        tampered_header[HEADER_FIXED_SIZE - 1] ^= 0x01
        enc.write_bytes(bytes(tampered_header))
        with self.assertRaises(DecryptionError):
            decrypt_file(enc, self.passphrase, dec, log_file=self.log_file)

        # 3. Truncated file
        enc.write_bytes(b"CEV1short")
        with self.assertRaises(DecryptionError):
            decrypt_file(enc, self.passphrase, dec, log_file=self.log_file)

    def test_overwrite_protection_and_missing_file_handling(self) -> None:
        src = self.source_dir / "root_note.txt"
        enc = self.root / "root_note.txt.vault"
        encrypt_file(src, self.passphrase, enc, log_file=self.log_file)

        with self.assertRaises(FileExistsError):
            encrypt_file(src, self.passphrase, enc, overwrite=False, log_file=self.log_file)

        with self.assertRaises(FileNotFoundError):
            decrypt_file(
                self.root / "missing.vault",
                self.passphrase,
                self.root / "out.txt",
                log_file=self.log_file,
            )

        decrypt_file(enc, self.passphrase, self.root / "out.txt", log_file=self.log_file)
        with self.assertRaises(FileExistsError):
            decrypt_file(
                enc, self.passphrase, self.root / "out.txt", overwrite=False, log_file=self.log_file
            )

    def test_integrity_verification_and_sanitized_logs(self) -> None:
        encrypt_directory(
            self.source_dir,
            self.vault_dir,
            self.passphrase,
            log_file=self.log_file,
        )
        healthy = verify_vault_integrity(
            self.vault_dir, self.passphrase, log_file=self.log_file
        )
        self.assertTrue(healthy.is_healthy)
        self.assertEqual(healthy.checked_files, 4)

        # Tamper with one encrypted file in the vault
        target_enc = self.vault_dir / "root_note.txt.vault"
        blob = bytearray(target_enc.read_bytes())
        blob[-5] ^= 0xAA
        target_enc.write_bytes(bytes(blob))

        damaged = verify_vault_integrity(
            self.vault_dir, self.passphrase, log_file=self.log_file
        )
        self.assertFalse(damaged.is_healthy)
        self.assertEqual(len(damaged.corrupted_files), 1)

        # Verify logs were recorded and never expose the plaintext passphrase
        logs = read_recent_logs(self.log_file, max_lines=100)
        self.assertGreater(len(logs), 0)
        joined = "\n".join(logs)
        self.assertNotIn(self.passphrase, joined)


if __name__ == "__main__":
    unittest.main()
