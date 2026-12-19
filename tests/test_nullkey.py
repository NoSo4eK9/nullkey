import pytest
import nullkey

SALT = b"A" * 16
NONCE = b"B" * 12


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
