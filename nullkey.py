import struct
import secrets

from argon2.low_level import Type, hash_secret_raw


MAGIC = b"NKEY"
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
DEFAULT_T = 3
DEFAULT_M = 64 * 1024  # KiB
DEFAULT_P = 4
MAX_M = 1024 * 1024  # KiB


HEADER_FMT = ">4sBIIB16s12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def pack_header(m, t, p, salt, nonce):
    if len(salt) != SALT_LEN:
        raise ValueError(f"Invalid salt length: expected {SALT_LEN}, got {len(salt)}")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Invalid nonce length: expected {NONCE_LEN}, got {len(nonce)}")
    return struct.pack(HEADER_FMT, MAGIC, VERSION, m, t, p, salt, nonce)

