import struct
import secrets

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


MAGIC = b"NKEY"
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
DEFAULT_T = 3
DEFAULT_M = 512 * 1024  # KiB
DEFAULT_P = 4
MAX_M = 1024 * 1024  # KiB
MAX_T = 100


HEADER_FMT = ">4sBIIB16s12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def pack_header(m, t, p, salt, nonce):
    if len(salt) != SALT_LEN:
        raise ValueError(f"Invalid salt length: expected {SALT_LEN}, got {len(salt)}")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Invalid nonce length: expected {NONCE_LEN}, got {len(nonce)}")
    return struct.pack(HEADER_FMT, MAGIC, VERSION, m, t, p, salt, nonce)


def unpack_header(data):
    if len(data) < HEADER_SIZE:
        raise ValueError(f"File too short: {len(data)} bytes, header needs {HEADER_SIZE}")
    magic, version, m, t, p, salt, nonce = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])
    if magic != MAGIC:
        raise ValueError(f"Not a nullkey file: received {magic}, expected {MAGIC}")
    if version != VERSION:
        raise ValueError(f"Unsupported version: {version}, expected {VERSION}")
    if p < 1:
        raise ValueError("Parallelism must be more than 0")
    if not (1 <= t <= MAX_T):
        raise ValueError(f"Invalid time cost: {t} (allowed 1..{MAX_T})")
    if not (8 * p <= m <= MAX_M):
        raise ValueError(f"Invalid memory cost: {m} KiB (allowed {8 * p}..{MAX_M})")
    return m, t, p, salt, nonce


def derive_key(password, salt, m, t, p):
    return hash_secret_raw(secret=password, salt=salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=KEY_LEN, type=Type.ID)


def encrypt(plaintext, password, m=DEFAULT_M, t=DEFAULT_T, p=DEFAULT_P) -> bytes:
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    key = derive_key(password, salt, m, t, p)
    header = pack_header(m, t, p, salt, nonce)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)  # ciphertext with tag
    return header + ciphertext


def decrypt(data, password) -> bytes:
    m, t, p, salt, nonce = unpack_header(data)
    if len(data[HEADER_SIZE:]) < TAG_LEN:
        raise ValueError(f"File too short: {len(data)} bytes, need at least {HEADER_SIZE + TAG_LEN}")
    key = derive_key(password, salt, m, t, p)
    header = data[:HEADER_SIZE]
    ciphertext = data[HEADER_SIZE:]  # ciphertext with tag
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise ValueError("Wrong password or corrupted file") from None
