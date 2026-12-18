"""
Cryptographic Encryption Vault - Interactive Command-Line Interface (CLI).

Provides a beginner-friendly menu for:
1. Encrypting a directory (AES-256-GCM + Scrypt)
2. Decrypting a directory (with full authentication tag verification)
3. Generating, backing up, verifying, and recovering encryption keys
4. Verifying encrypted vault/file integrity
5. Viewing execution logs
6. Exiting safely
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path
from typing import Optional

from decryption import (
    DecryptionError,
    decrypt_directory,
    verify_vault_integrity,
)
from directory_scanner import DirectoryScanError
from encryption import (
    EncryptionError,
    MANIFEST_FILENAME,
    encrypt_directory,
)
from key_manager import (
    KeyManagementError,
    create_key_with_backup,
    create_protected_key_bundle,
    evaluate_passphrase_strength,
    recover_key_from_bundle,
    secure_zero_bytearray,
    verify_key_bundle,
)
from logger import DEFAULT_LOG_FILE, get_logger, read_recent_logs

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_SAMPLE_DIR = PROJECT_ROOT / "sample_files"
DEFAULT_VAULT_DIR = PROJECT_ROOT / "encrypted_vault"
DEFAULT_RESTORED_DIR = PROJECT_ROOT / "restored_files"
DEFAULT_KEYS_DIR = PROJECT_ROOT / "keys"


def clean_path_input(raw_value: str) -> str:
    """Trim whitespace and surrounding quotes from user-entered paths."""
    return raw_value.strip().strip('"').strip("'")


def prompt_with_default(prompt_text: str, default_value: Path) -> Path:
    """Prompt for a directory/file path with a convenient default."""
    raw = clean_path_input(input(f"{prompt_text} [{default_value}]: "))
    if not raw:
        return default_value
    return Path(raw).expanduser()


def prompt_secret(prompt_text: str) -> str:
    """Prompt securely for a passphrase or recovery code without echoing."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt_text)
    print(prompt_text, end="", flush=True)
    return sys.stdin.readline().rstrip("\r\n")


def prompt_confirmed_passphrase(require_min_length: bool = True) -> Optional[str]:
    """Prompt for a master passphrase twice and provide strength feedback."""
    passphrase = prompt_secret("Enter master passphrase: ")
    if not passphrase:
        print("Error: Master passphrase cannot be empty.")
        return None

    strength = evaluate_passphrase_strength(passphrase)
    print(f"Passphrase strength: {strength['rating']}")
    for tip in strength["recommendations"]:
        print(f"  Tip: {tip}")

    if require_min_length and not strength["valid_minimum"]:
        proceed = input("Passphrase is under 8 characters. Continue anyway? (y/n): ").strip().lower()
        if proceed not in ("y", "yes"):
            print("Operation cancelled. Please choose a stronger passphrase.")
            return None

    confirm = prompt_secret("Confirm master passphrase: ")
    if passphrase != confirm:
        print("Error: Passphrases do not match. Operation cancelled.")
        return None
    return passphrase


def resolve_directory_overwrite(target_dir: Path, purpose: str) -> tuple[bool, Path] | None:
    """
    Prevent accidental overwriting when `target_dir` already has files.
    Returns (overwrite_flag, chosen_dir) or None if cancelled.
    """
    if not target_dir.exists():
        return False, target_dir

    existing_items = list(target_dir.iterdir())
    if not existing_items:
        return False, target_dir

    print(f"\nWarning: Destination '{target_dir}' already contains {len(existing_items)} item(s).")
    choice = input(
        f"Overwrite conflicting {purpose} files in '{target_dir.name}'? (y/n/new): "
    ).strip().lower()

    if choice in ("y", "yes"):
        return True, target_dir
    if choice in ("n", "no", "new"):
        alt = clean_path_input(
            input("Enter a new destination directory path (or 'cancel'): ")
        )
        if not alt or alt.lower() == "cancel":
            print("Operation cancelled.")
            return None
        alt_path = Path(alt).expanduser()
        return resolve_directory_overwrite(alt_path, purpose)

    print("Operation cancelled.")
    return None


def handle_encrypt_directory() -> None:
    """Menu Option 1: Recursively encrypt a directory using AES-256-GCM and Scrypt."""
    print("\n--- Encrypt a Directory ---")
    source_dir = prompt_with_default("Source directory to encrypt", DEFAULT_SAMPLE_DIR)
    if not source_dir.exists() or not source_dir.is_dir():
        print(f"Error: Source directory not found or invalid -> '{source_dir}'")
        return

    vault_dir = prompt_with_default("Destination vault directory", DEFAULT_VAULT_DIR)
    resolved = resolve_directory_overwrite(vault_dir, "encrypted vault")
    if resolved is None:
        return
    overwrite, chosen_vault_dir = resolved

    use_bundle = input(
        "Use an existing encrypted key bundle (.vaultkey.json)? (y/n) [n]: "
    ).strip().lower()
    key_bundle_path: Optional[Path] = None
    if use_bundle in ("y", "yes"):
        raw_bundle = clean_path_input(input("Path to .vaultkey.json bundle: "))
        if not raw_bundle:
            print("Error: No key bundle path provided.")
            return
        key_bundle_path = Path(raw_bundle).expanduser()
        passphrase = prompt_secret("Enter passphrase to unlock key bundle: ")
        if not passphrase:
            print("Error: Passphrase cannot be empty.")
            return
    else:
        passphrase = prompt_confirmed_passphrase()
        if passphrase is None:
            return

    try:
        print("\nScanning directory, deriving Scrypt keys, and encrypting files...")
        summary = encrypt_directory(
            source_dir=source_dir,
            vault_dir=chosen_vault_dir,
            passphrase=passphrase,
            overwrite=overwrite,
            key_bundle_path=key_bundle_path,
        )
        print("\nEncryption completed successfully!")
        print(f"  Source Directory    : {summary.source_dir}")
        print(f"  Vault Directory     : {summary.vault_dir}")
        print(f"  Files Encrypted     : {len(summary.encrypted_files)}")
        print(f"  Subfolders Preserved: {len(summary.directories)}")
        print(f"  Original Size       : {summary.total_original_bytes} bytes")
        print(f"  Encrypted Size      : {summary.total_encrypted_bytes} bytes")
        print(f"  Manifest File       : {summary.manifest_path}")
        if summary.skipped_entries:
            print(f"  Skipped Entries     : {len(summary.skipped_entries)} (see logs)")
        print("  Note: Original source files were NOT modified or deleted.")
    except (
        EncryptionError,
        DirectoryScanError,
        KeyManagementError,
        FileNotFoundError,
        FileExistsError,
        PermissionError,
        OSError,
    ) as exc:
        print(f"Encryption failed: {exc}")


def handle_decrypt_directory() -> None:
    """Menu Option 2: Decrypt a vault directory and restore original structure."""
    print("\n--- Decrypt a Directory ---")
    vault_dir = prompt_with_default("Encrypted vault directory", DEFAULT_VAULT_DIR)
    if not vault_dir.exists() or not vault_dir.is_dir():
        print(f"Error: Vault directory not found or invalid -> '{vault_dir}'")
        return

    output_dir = prompt_with_default("Destination folder for restored files", DEFAULT_RESTORED_DIR)
    resolved = resolve_directory_overwrite(output_dir, "restored")
    if resolved is None:
        return
    overwrite, chosen_output_dir = resolved

    key_bundle_path: Optional[Path] = None
    manifest_file = vault_dir / MANIFEST_FILENAME
    needs_bundle_hint = False
    if manifest_file.exists():
        try:
            needs_bundle_hint = '"key_mode": "vault_key"' in manifest_file.read_text(encoding="utf-8")
        except OSError:
            needs_bundle_hint = False

    if needs_bundle_hint:
        print("Notice: This vault was encrypted using a Vault Key bundle.")
        raw_bundle = clean_path_input(input("Enter path to .vaultkey.json bundle: "))
        if not raw_bundle:
            print("Error: Key bundle path is required for this vault.")
            return
        key_bundle_path = Path(raw_bundle).expanduser()
    else:
        use_bundle = input(
            "Was this vault encrypted with a .vaultkey.json bundle? (y/n) [n]: "
        ).strip().lower()
        if use_bundle in ("y", "yes"):
            raw_bundle = clean_path_input(input("Enter path to .vaultkey.json bundle: "))
            if not raw_bundle:
                print("Error: Key bundle path cannot be empty.")
                return
            key_bundle_path = Path(raw_bundle).expanduser()

    passphrase = prompt_secret("Enter master passphrase: ")
    if not passphrase:
        print("Error: Master passphrase cannot be empty.")
        return

    try:
        print("\nVerifying AES-256-GCM tags and decrypting files...")
        summary = decrypt_directory(
            vault_dir=vault_dir,
            output_dir=chosen_output_dir,
            passphrase=passphrase,
            overwrite=overwrite,
            key_bundle_path=key_bundle_path,
        )
        print("\nDecryption completed successfully!")
        print(f"  Vault Directory : {summary.vault_dir}")
        print(f"  Restored Folder : {summary.output_dir}")
        print(f"  Files Restored  : {len(summary.restored_files)}")
        print("  Integrity Check : All AES-256-GCM authentication tags verified.")
    except (
        DecryptionError,
        DirectoryScanError,
        KeyManagementError,
        FileNotFoundError,
        FileExistsError,
        PermissionError,
        OSError,
    ) as exc:
        print(f"Decryption failed: {exc}")


def handle_generate_key() -> None:
    """Menu Option 3: Generate, verify, and recover encrypted vault keys."""
    print("\n--- Key Management & Backup ---")
    print("1. Generate New 256-bit Encryption Key + Recovery Backup")
    print("2. Verify Existing Key Bundle or Recovery Backup")
    print("3. Recover Key with Recovery Code & Re-protect with New Passphrase")
    sub_choice = input("Select key operation (1-3): ").strip()

    if sub_choice == "1":
        key_dir = prompt_with_default("Directory to save encrypted key bundles", DEFAULT_KEYS_DIR)
        key_name = clean_path_input(input("Key name [vault_master]: ")) or "vault_master"
        passphrase = prompt_confirmed_passphrase()
        if passphrase is None:
            return

        overwrite = False
        primary_candidate = key_dir / f"{Path(key_name).name}.vaultkey.json"
        if primary_candidate.exists():
            ans = input(
                f"Key bundle '{primary_candidate.name}' already exists. Overwrite? (y/n): "
            ).strip().lower()
            if ans not in ("y", "yes"):
                print("Key generation cancelled.")
                return
            overwrite = True

        try:
            result = create_key_with_backup(
                passphrase=passphrase,
                key_dir=key_dir,
                key_name=key_name,
                overwrite=overwrite,
            )
            print("\n256-bit Vault Key generated and securely wrapped!")
            print(f"  Key Fingerprint (ID) : {result.key_id}")
            print(f"  Primary Key Bundle   : {result.primary_bundle_path}")
            print(f"  Recovery Backup File : {result.recovery_bundle_path}")
            print("\nIMPORTANT - OFFLINE RECOVERY CODE (save safely, shown ONCE):")
            print(f"  {result.recovery_code}")
            print("  (Neither the master passphrase nor the raw key was saved in plaintext.)")
        except (KeyManagementError, FileExistsError, OSError) as exc:
            print(f"Key generation failed: {exc}")

    elif sub_choice == "2":
        raw_bundle = clean_path_input(input("Path to key bundle (.vaultkey.json): "))
        if not raw_bundle:
            print("Error: No bundle path provided.")
            return
        secret = prompt_secret("Enter passphrase or recovery code: ")
        if not secret:
            print("Error: Secret cannot be empty.")
            return
        try:
            info = verify_key_bundle(raw_bundle, secret)
            print("\nKey bundle verified successfully!")
            print(f"  Key ID    : {info['key_id']}")
            print(f"  Purpose   : {info['purpose']}")
            print(f"  Algorithm : {info['algorithm']} ({info['kdf']})")
            print(f"  Created   : {info['created_at']}")
        except (KeyManagementError, FileNotFoundError, OSError) as exc:
            print(f"Key verification failed: {exc}")

    elif sub_choice == "3":
        raw_recovery = clean_path_input(input("Path to recovery backup (.recovery.vaultkey.json): "))
        if not raw_recovery:
            print("Error: No recovery bundle path provided.")
            return
        recovery_code = prompt_secret("Enter your offline Recovery Code: ")
        if not recovery_code:
            print("Error: Recovery code cannot be empty.")
            return
        new_passphrase = prompt_confirmed_passphrase()
        if new_passphrase is None:
            return
        new_bundle_raw = clean_path_input(
            input(f"Path to save re-protected primary bundle [{DEFAULT_KEYS_DIR / 'vault_master_recovered.vaultkey.json'}]: ")
        )
        new_bundle_path = (
            Path(new_bundle_raw).expanduser()
            if new_bundle_raw
            else DEFAULT_KEYS_DIR / "vault_master_recovered.vaultkey.json"
        )
        overwrite = False
        if new_bundle_path.exists():
            ans = input(f"'{new_bundle_path}' exists. Overwrite? (y/n): ").strip().lower()
            if ans not in ("y", "yes"):
                print("Recovery cancelled.")
                return
            overwrite = True

        recovered_buf: Optional[bytearray] = None
        try:
            recovered_buf = bytearray(recover_key_from_bundle(raw_recovery, recovery_code))
            saved = create_protected_key_bundle(
                key=bytes(recovered_buf),
                passphrase=new_passphrase,
                output_path=new_bundle_path,
                overwrite=overwrite,
                purpose="recovered-primary",
            )
            print(f"\nKey recovered and re-protected successfully at: {saved}")
        except (KeyManagementError, FileNotFoundError, FileExistsError, OSError) as exc:
            print(f"Key recovery failed: {exc}")
        finally:
            if recovered_buf is not None:
                secure_zero_bytearray(recovered_buf)
    else:
        print("Invalid selection. Returning to main menu.")


def handle_verify_integrity() -> None:
    """Menu Option 4: Verify CEV1 headers, SHA-256 manifest, and AES-GCM tags."""
    print("\n--- Verify File Integrity ---")
    target = prompt_with_default(
        "Path to encrypted vault directory or .vault file", DEFAULT_VAULT_DIR
    )
    if not target.exists():
        print(f"Error: Target not found -> '{target}'")
        return

    verify_auth = input(
        "Verify AES-256-GCM authentication tags with master passphrase? (y/n) [y]: "
    ).strip().lower()
    passphrase: Optional[str] = None
    key_bundle_path: Optional[Path] = None

    if verify_auth in ("", "y", "yes"):
        use_bundle = input("Use a .vaultkey.json bundle? (y/n) [n]: ").strip().lower()
        if use_bundle in ("y", "yes"):
            raw_bundle = clean_path_input(input("Enter path to .vaultkey.json bundle: "))
            if raw_bundle:
                key_bundle_path = Path(raw_bundle).expanduser()
        passphrase = prompt_secret("Enter master passphrase: ")
        if not passphrase:
            print("Error: Passphrase cannot be empty for tag authentication.")
            return

    try:
        report = verify_vault_integrity(
            target_path=target,
            passphrase=passphrase,
            key_bundle_path=key_bundle_path,
        )
        print("\nIntegrity Verification Report:")
        print(f"  Target        : {report.target_path}")
        print(f"  Files Checked : {report.checked_files}")
        print(f"  Valid Files   : {len(report.valid_files)}")
        print(f"  Corrupted     : {len(report.corrupted_files)}")
        print(f"  Missing       : {len(report.missing_files)}")
        print(
            "  GCM Tag Check : "
            + ("Performed" if report.authenticated_with_passphrase else "Header & SHA-256 only")
        )
        if report.corrupted_files:
            print("\n  Failed / Tampered Files:")
            for fname, reason in report.corrupted_files:
                print(f"    - {fname}: {reason}")
        if report.missing_files:
            print("\n  Missing Files:")
            for fname in report.missing_files:
                print(f"    - {fname}")

        status = "PASSED" if report.is_healthy else "FAILED"
        print(f"\nOverall Integrity Status: {status}")
    except (DecryptionError, KeyManagementError, FileNotFoundError, OSError) as exc:
        print(f"Integrity verification failed: {exc}")


def handle_view_logs() -> None:
    """Menu Option 5: Display recent execution logs from `logs/vault.log`."""
    print("\n--- Execution Logs ---")
    raw_count = input("Number of recent log lines to display [30]: ").strip()
    try:
        count = int(raw_count) if raw_count else 30
    except ValueError:
        count = 30

    lines = read_recent_logs(DEFAULT_LOG_FILE, max_lines=max(1, count))
    if not lines:
        print(f"No execution logs found yet at '{DEFAULT_LOG_FILE}'.")
        return

    print(f"\nShowing last {len(lines)} entries from '{DEFAULT_LOG_FILE}':")
    print("-" * 72)
    for line in lines:
        print(line)
    print("-" * 72)


def print_menu() -> None:
    """Render the main CLI menu."""
    print("\n==========================================")
    print("       CRYPTOGRAPHIC ENCRYPTION VAULT     ")
    print("   AES-256-GCM | Scrypt KDF | Safe Vault  ")
    print("==========================================")
    print("1. Encrypt a Directory")
    print("2. Decrypt a Directory")
    print("3. Generate Encryption Key")
    print("4. Verify File Integrity")
    print("5. View Execution Logs")
    print("6. Exit")


def main() -> None:
    """Run the interactive command-line loop."""
    get_logger().info("Cryptographic Encryption Vault CLI started.")
    while True:
        print_menu()
        choice = input("\nSelect an option (1-6): ").strip()

        if choice == "1":
            handle_encrypt_directory()
        elif choice == "2":
            handle_decrypt_directory()
        elif choice == "3":
            handle_generate_key()
        elif choice == "4":
            handle_verify_integrity()
        elif choice == "5":
            handle_view_logs()
        elif choice == "6":
            get_logger().info("Cryptographic Encryption Vault CLI exited.")
            print("Exiting Cryptographic Encryption Vault. Goodbye!")
            break
        else:
            print("Invalid choice. Please enter a number between 1 and 6.")


if __name__ == "__main__":
    main()
