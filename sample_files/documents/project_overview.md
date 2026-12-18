# Cryptographic Encryption Vault - Sample Document

## Security Properties
- Symmetric Cipher: AES-256-GCM (Authenticated Encryption with Associated Data)
- Key Derivation: Scrypt (N=32768, r=8, p=1)
- Per-File Uniqueness: 128-bit random salt + 96-bit random nonce
- Integrity Protection: 128-bit GCM authentication tag + header AAD
