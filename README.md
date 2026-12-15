# Nullkey

A password-based file encryption tool (Argon2id + AES-256-GCM) with a custom container format.

## Installation

- git clone https://github.com/NoSo4eK9/nullkey.git
- cd nullkey
- python3 -m venv .venv
- source .venv/bin/activate
- pip install -r requirements.txt

## Usage

```bash
python nullkey.py {encrypt, decrypt} -i INPUT -o OUTPUT [--force]
```

### Options / Arguments

- `--input` (`-i`): Path to the source file (required)
- `--output` (`-o`): Path ro write the result to (required)
- `--force`: Overwrite the output file if it exists

## Examples

Encryption:
```bash
$ python nullkey.py encrypt -i a.txt -o a.bin
Password: 
Repeat password:

```

Decryption:
```bash
$ python nullkey.py decrypt -i a.bin -o b.txt --force
Password: 

```

The password is requested interactively, and it must be entered twice during encryption

Exit codes:
- 0 - success
- 1 - error
- 130 - cancelled via Ctrl+C

## File format

| Field              | Size     | Description                                            |
|--------------------|---------:|--------------------------------------------------------|
| `magic`            | 4 B      | File signature `NKEY`                                  |
| `version`          | 1 B      | Format version number (currently 1)                    |
| `m`                | 4 B      | Argon2id memory cost in KiB                            |
| `t`                | 4 B      | Argon2id time cost                                     |
| `p`                | 1 B      | Argon2id parallelism                                   |
| `salt`             | 16 B     | Random salt for Argon2id                               |
| `nonce`            | 12 B     | Random nonce for AES-GCM                               |
| `ciphertext + tag` | N + 16 B | Encrypted data (N bytes) followed by a 16-byte auth tag|

**Header size:** 42 bytes, all integers big-endian.

The whole header is passed to AES-GCM as associated data (AAD), so any modification of it is detected.

Argon2id default parameters:
- m = 512 MiB
- t = 3
- p = 4

Limits:
- m <= 1 GiB
- 1 <= t <= 100
- m >= 8 * p

Password processing:
- NFC-normalization, then UTF-8 encoding

## Design decisions

- Argon2id instead of PBKDF2: memory-hard, brute-forcing on a GPU is expensive
- AES-256-GCM: AEAD, encryption and authentication together
- Header as AAD: any modification to the header is detected
- Random salt and nonce for each file: a new key for every encryption, nonce MUST NOT BE reused with the same key
- The plaintext is released only after the tag is verified

## Security notes

- Protects against the alteration of any byte within a file, as well as if an attacker who obains the file but not the password 
- Will not provide protection against a keylogger or a compromised system, a weak password, the mere existence of a file, or its approximate size: the encrypted file is exactly 58 bytes larger than the original (42-byte header + 16 byte tag), so its size reveals the size of the plaintext down to the exact byte.
- Python does not allow for the reliable erasure of keys and passwords from memory, as bytes and str objects are immutable; furthermore, the entire file is read into memory at once, which means large files might not fit 
