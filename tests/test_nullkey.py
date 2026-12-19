import pytest
import nullkey

SALT = b"A" * 16
NONCE = b"B" * 12
FAST = {"m": 1024, "t": 1, "p": 1}


def test_header_roundtrip():
    m, t, p = 65536, 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    unpacked_header = nullkey.unpack_header(packed_header)
    assert unpacked_header == (m, t, p, SALT, NONCE)
    

def test_unpack_rejects_short_data():
    m, t, p = 65536, 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    with pytest.raises(ValueError, match="File too short"):
        nullkey.unpack_header(packed_header[:41])


def test_unpack_rejects_bad_magic():
    m, t, p = 65536, 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    wrong_file = b"XKEY" + packed_header[4:]
    with pytest.raises(ValueError, match="Not a nullkey file"):
        nullkey.unpack_header(wrong_file)


def test_unpack_rejects_bad_version():
    m, t, p = 65536, 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    wrong_version = packed_header[:4] + b"\x02" + packed_header[5:]
    with pytest.raises(ValueError, match="Unsupported version"):
        nullkey.unpack_header(wrong_version)


def test_unpack_rejects_zero_parallelism():
    m, t, p = 65536, 3, 0
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    with pytest.raises(ValueError, match="Parallelism must be"):
        nullkey.unpack_header(packed_header)


@pytest.mark.parametrize("t", [1, 100])
def test_unpack_accepts_timecost_boundaries(t):
    m, p = 65536, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    assert nullkey.unpack_header(packed_header)[1] == t


@pytest.mark.parametrize("t", [0, 101])
def test_unpack_rejects_bad_timecost(t):
    m, p = 65536, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    with pytest.raises(ValueError, match="Invalid time cost"):
        nullkey.unpack_header(packed_header)


@pytest.mark.parametrize("m", [8 * nullkey.DEFAULT_P, nullkey.MAX_M])
def test_unpack_accepts_memorycost_boundaries(m):
    t, p = 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    assert nullkey.unpack_header(packed_header)[0] == m


@pytest.mark.parametrize("m", [31, nullkey.MAX_M + 1])
def test_unpack_rejects_bad_memorycost(m):
    t, p = 3, 4
    packed_header = nullkey.pack_header(m, t, p, SALT, NONCE)
    with pytest.raises(ValueError, match="Invalid memory cost"):
        nullkey.unpack_header(packed_header)


def test_derive_key_is_deterministic():
    key1 = nullkey.derive_key(b"null", SALT, **FAST)
    key2 = nullkey.derive_key(b"null", SALT, **FAST)
    assert key1 == key2


def test_derive_key_diff_salt():
    key1 = nullkey.derive_key(b"null", SALT, **FAST)
    key2 = nullkey.derive_key(b"null", b"X" * 16, **FAST)
    assert key1 != key2


def test_derive_key_diff_password():
    key1 = nullkey.derive_key(b"null", SALT, **FAST)
    key2 = nullkey.derive_key(b"Null", SALT, **FAST)
    assert key1 != key2


def test_derive_key_valid_len():
    key1 = nullkey.derive_key(b"null", SALT, **FAST)
    assert len(key1) == nullkey.KEY_LEN


def test_encryption_decrypt_roundtrip():
    plaintext = b"nullnullnull"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    assert nullkey.decrypt(ciphertext, password) == plaintext


def test_encryption_empty_plaintext():
    plaintext = b""
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    assert nullkey.decrypt(ciphertext, password) == plaintext


def test_encryption_len():
    plaintext = b"null123"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    assert len(ciphertext) == len(plaintext) + nullkey.HEADER_SIZE + nullkey.TAG_LEN


def test_encryption_parameters():
    m, t, p = 1024, 2, 3
    plaintext = b"null123"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, m, t, p)
    assert nullkey.unpack_header(ciphertext)[:3] == (m, t, p)


def test_encryption_isnt_deterministic():
    plaintext = b"null123"
    password = b"null"
    ciphertext1 = nullkey.encrypt(plaintext, password, **FAST)
    ciphertext2 = nullkey.encrypt(plaintext, password, **FAST)
    assert ciphertext1 != ciphertext2


def test_encryption_wrong_password():
    plaintext = b"null123"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    with pytest.raises(ValueError, match="Wrong password"):
        nullkey.decrypt(ciphertext, b"wrong")


def test_encryption_short_file():
    plaintext = b"null123"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    with pytest.raises(ValueError, match="need at least"):
        nullkey.decrypt(ciphertext[:nullkey.HEADER_SIZE], password)


@pytest.mark.parametrize("pos, expected", [
    (13, "Parallelism must be"),
    (14, "corrupted file"),
    (30, "corrupted file"),
    (42, "corrupted file"),
    (-1, "corrupted file"),
])
def test_decrypt_detects_bit_flip(pos, expected):
    plaintext = b"null123"
    password = b"null"
    ciphertext = nullkey.encrypt(plaintext, password, **FAST)
    if pos < 0:
        pos = len(ciphertext) + pos
    tampered = ciphertext[:pos] + bytes([ciphertext[pos] ^ 1]) + ciphertext[pos + 1:]
    with pytest.raises(ValueError, match=expected):
        nullkey.decrypt(tampered, password)
