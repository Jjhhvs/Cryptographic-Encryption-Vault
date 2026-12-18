# Cryptographic Encryption Vault

**Secure Directory Encryption and Decryption System** built with Python using **AES-256-GCM** authenticated encryption and **Scrypt** memory-hard key derivation.

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [Key Features](#key-features)
3. [Cryptographic Architecture](#cryptographic-architecture)
4. [Project Structure](#project-structure)
5. [Prerequisites & Installation](#prerequisites--installation)
6. [Running the Application (PowerShell)](#running-the-application-powershell)
7. [Menu Walkthrough](#menu-walkthrough)
8. [Running Automated Tests](#running-automated-tests)
9. [Security Guarantees & Safety Checks](#security-guarantees--safety-checks)

---

## Project Overview

The **Cryptographic Encryption Vault** protects entire directories containing multiple files and nested subfolders. Each file is encrypted independently with a fresh random salt and nonce using **AES-256-GCM**, ensuring both **confidentiality** (data cannot be read without the passphrase) and **integrity/authenticity** (any tampering or wrong passphrase is detected before restoring files).

---

## Key Features

- **Recursive Directory Scanning (`directory_scanner.py`)**
  - Scans nested folders and files while preserving the exact directory hierarchy (including empty subfolders).
  - Blocks symbolic-link loops and directory-traversal (`..`) paths.
- **AES-256-GCM Authenticated Encryption (`encryption.py`)**
  - Encrypts every file with a unique 256-bit key derived via **Scrypt** (`N=32768, r=8, p=1`), a unique 128-bit random salt, and a unique 96-bit random nonce.
  - Binds the 36-byte `CEV1` binary header as Additional Authenticated Data (AAD).
  - Generates `vault_manifest.json` recording directory layout and ciphertext SHA-256 hashes.
- **Verified Decryption & Integrity Checking (`decryption.py`)**
  - Verifies the AES-256-GCM authentication tag **before** writing any restored file to disk.
  - Supports standalone vault integrity verification (header format, SHA-256 manifest checks, and in-memory GCM tag verification).
- **Secure Key Management (`key_manager.py`)**
  - Never stores master passphrases or raw encryption keys in plaintext.
  - Generates 256-bit CSPRNG master keys wrapped in `.vaultkey.json` bundles using Scrypt + AES-256-GCM, plus offline Recovery Code backup bundles (`.recovery.vaultkey.json`).
- **Execution Audit Logging (`logger.py`)**
  - Records timestamped operations and security warnings in `logs/vault.log` without ever logging secrets.

---

## Cryptographic Architecture

### Encrypted File Layout (`.vault`, Format `CEV1`)

| Offset | Length | Field | Purpose |
| --- | --- | --- | --- |
| `0` | 4 bytes | Magic (`CEV1`) | Identifies Cryptographic Encryption Vault v1 format |
| `4` | 1 byte | `log2(N)` | Scrypt cost exponent (`15` -> `N = 32768`) |
| `5` | 1 byte | `r` | Scrypt block size (`8`) |
| `6` | 1 byte | `p` | Scrypt parallelization (`1`) |
| `7` | 1 byte | `flags` | `0x00` = passphrase mode, `0x01` = wrapped vault-key mode |
| `8` | 16 bytes | `salt` | Unique per-file CSPRNG salt |
| `24` | 12 bytes | `nonce` | Unique per-file CSPRNG AES-GCM nonce |
| `36` | Variable | `ciphertext + tag` | AES-256-GCM ciphertext with 16-byte authentication tag |

The entire 36-byte header is passed as **AAD** to `AESGCM`, so modifying even a single bit in the header, salt, nonce, ciphertext, or tag fails authentication immediately.

---

## Project Structure

```text
Cryptographic-Encryption-Vault/
│
├── main.py                  # Interactive beginner-friendly CLI menu
├── encryption.py            # AES-256-GCM file and directory encryption
├── decryption.py            # Tag-verified decryption and integrity checks
├── key_manager.py           # Scrypt KDF, key generation, wrapped backup & recovery
├── directory_scanner.py     # Recursive scanning and path-traversal guards
├── logger.py                # Centralized audit logging to logs/vault.log
├── requirements.txt         # Python dependencies (cryptography, pytest)
├── README.md                # Documentation and execution guide
├── sample_files/            # Sample nested files for testing
├── encrypted_vault/         # Default destination for encrypted .vault files
├── restored_files/          # Default destination for decrypted restored files
├── logs/                    # Execution log directory (vault.log)
└── tests/                   # Automated unittest/pytest suite
    ├── __init__.py
    └── test_vault.py
```

---

## Prerequisites & Installation

1. Open PowerShell in Antigravity and navigate to the project folder:
   ```powershell
   cd "c:\Users\Soumi ghosh\Desktop\Port_Status_Checker\Cryptographic-Encryption-Vault"
   ```
2. Activate the virtual environment (create one first if needed):
   ```powershell
   .\venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, or invoke `.\venv\Scripts\python.exe` and `.\venv\Scripts\pip.exe` directly.)*
3. Install dependencies:
   ```powershell
   .\venv\Scripts\pip.exe install -r requirements.txt
   ```

---

## Running the Application (PowerShell)

Launch the interactive CLI:
```powershell
.\venv\Scripts\python.exe main.py
```

You will see the main menu:
```text
==========================================
       CRYPTOGRAPHIC ENCRYPTION VAULT     
   AES-256-GCM | Scrypt KDF | Safe Vault  
==========================================
1. Encrypt a Directory
2. Decrypt a Directory
3. Generate Encryption Key
4. Verify File Integrity
5. View Execution Logs
6. Exit
```

---

## Menu Walkthrough

1. **Option 1 – Encrypt a Directory**:
   - Press `Enter` to accept `sample_files` as the source directory and `encrypted_vault` as the vault destination.
   - Enter and confirm a strong master passphrase (passphrase input is hidden).
   - Original files in `sample_files/` are preserved untouched; encrypted `.vault` files and `vault_manifest.json` are written to `encrypted_vault/`.
2. **Option 4 – Verify File Integrity**:
   - Verify `encrypted_vault` both structurally (headers + SHA-256 manifest) and cryptographically (AES-256-GCM tag check with your passphrase).
3. **Option 2 – Decrypt a Directory**:
   - Press `Enter` to select `encrypted_vault` and `restored_files`.
   - Enter your master passphrase. All original files and subdirectories are restored to `restored_files/`.
4. **Option 3 – Generate Encryption Key**:
   - Generate a 256-bit master key saved inside `keys/` as a passphrase-wrapped `.vaultkey.json` bundle plus an offline Recovery Code and `.recovery.vaultkey.json` backup.
5. **Option 5 – View Execution Logs**:
   - Inspect recent audit entries from `logs/vault.log`.

---

## Running Automated Tests

Run the full automated test suite with `unittest`:
```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

Or with `pytest`:
```powershell
.\venv\Scripts\pytest.exe -v
```

---

## Security Guarantees & Safety Checks

- **Never deletes original files automatically** during encryption or decryption.
- **Overwrite protection**: refuses to silently overwrite existing `.vault` files, restored files, or key bundles unless explicitly confirmed.
- **Atomic writes**: writes to temporary files and uses `os.replace()` after `fsync()` so interrupted writes never corrupt files.
- **Path-traversal & overlap protection**: prevents restoring files outside the destination directory and blocks encrypting a directory into itself.
- **No plaintext secret storage**: master passphrases, recovery codes, and raw keys are never saved to disk or written to logs.
