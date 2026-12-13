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
