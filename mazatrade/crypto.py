"""Elliptic-curve cryptography for Mazatrade (standard library only).

secp256k1 ECDSA with deterministic nonces (RFC 6979), low-S DER signatures as
the Bitcoin-family script rules require, compact recoverable signatures for
order authentication, HASH160, base58check addresses and WIF private keys.

Hashing rule for this chain family: base58check checksums and transaction
sighash are DOUBLE SHA-256; hash160 is a single SHA-256 followed by RIPEMD-160.
"""
import hashlib
import hmac
import os

# secp256k1 curve parameters (Standards for Efficient Cryptography, sec2-v2, 2.4.1)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


# ---------------------------------------------------------------- hashing
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return sha256(sha256(data))


def _ripemd160_pure(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 for hosts whose OpenSSL lacks the legacy provider.

    Tables transcribed from pycryptodome src/RIPEMD160.c (Legrandin/pycryptodome),
    the same reference implementation OpenSSL output is compared against in tests.
    """
    # Message-word selection, left line (round 1 = identity, then rho^k).
    RL = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
          (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
          (3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
          (1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
          (4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13))
    # Message-word selection, right line (round 1 = pi, then rho^k pi).
    RR = ((5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
          (6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
          (15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
          (8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
          (12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11))
    # Left rotations, with the word permutations pre-applied.
    SL = ((11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
          (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
          (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
          (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
          (9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6))
    SR = ((8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
          (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
          (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
          (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
          (8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11))
    KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
    M = 0xFFFFFFFF

    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & M

    def f(j, x, y, z):
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x) & z)
        if j < 48:
            return (x | ((~y) & M)) ^ z
        if j < 64:
            return (x & z) | (y & ((~z) & M))
        return x ^ (y | ((~z) & M))

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (len(data) * 8).to_bytes(8, "little")
    for off in range(0, len(padded), 64):
        w = [int.from_bytes(padded[off + 4 * i: off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for rnd in range(5):
            for j in range(16):
                t = (rol((al + f(rnd * 16 + j, bl, cl, dl) + w[RL[rnd][j]] + KL[rnd]) & M, SL[rnd][j]) + el) & M
                al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t
                t = (rol((ar + f(79 - (rnd * 16 + j), br, cr, dr) + w[RR[rnd][j]] + KR[rnd]) & M, SR[rnd][j]) + er) & M
                ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t
        t = (h[1] + cl + dr) & M
        h[1] = (h[2] + dl + er) & M
        h[2] = (h[3] + el + ar) & M
        h[3] = (h[4] + al + br) & M
        h[4] = (h[0] + bl + cr) & M
        h[0] = t
    return b"".join(x.to_bytes(4, "little") for x in h)


try:
    hashlib.new("ripemd160", b"probe")
    _HAS_RIPEMD = True
except Exception:  # OpenSSL 3 without the legacy provider
    _HAS_RIPEMD = False


def ripemd160(data: bytes) -> bytes:
    if _HAS_RIPEMD:
        return hashlib.new("ripemd160", data).digest()
    return _ripemd160_pure(data)


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# ------------------------------------------------------------ point math
def _inv(a: int, m: int) -> int:
    return pow(a, -1, m)


def is_on_curve(pt) -> bool:
    if pt is None:
        return True
    x, y = pt
    return (y * y - x * x * x - 7) % P == 0


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def point_mul(k: int, pt):
    result = None
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def point_neg(pt):
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % P)


# ---------------------------------------------------------- serialization
def encode_pubkey(pt, compressed: bool = True) -> bytes:
    x, y = pt
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def decode_pubkey(data: bytes):
    """Decode a compressed (33 byte) or uncompressed (65 byte) SEC public key."""
    if len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= P:
            raise ValueError("pubkey x out of range")
        y_sq = (pow(x, 3, P) + 7) % P
        y = pow(y_sq, (P + 1) // 4, P)
        if (y * y) % P != y_sq:
            raise ValueError("pubkey is not on the curve")
        if (y & 1) != (data[0] & 1):
            y = P - y
        return (x, y)
    if len(data) == 65 and data[0] == 4:
        pt = (int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big"))
        if not is_on_curve(pt):
            raise ValueError("pubkey is not on the curve")
        return pt
    raise ValueError("unsupported pubkey encoding")


def privkey_to_pubkey(priv: int):
    if not 1 <= priv < N:
        raise ValueError("private key out of range")
    return point_mul(priv, G)


def _der_encode(r: int, s: int) -> bytes:
    def integer(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = integer(r) + integer(s)
    return b"\x30" + bytes([len(body)]) + body


def der_decode(sig: bytes):
    """Decode a DER signature; returns (r, s). Strict: rejects trailing bytes."""
    if len(sig) < 8 or sig[0] != 0x30:
        raise ValueError("bad DER sequence tag")
    seq_len = sig[1]
    if seq_len != len(sig) - 2:
        raise ValueError("bad DER sequence length")
    pos = 2

    def read_int() -> int:
        nonlocal pos
        if sig[pos] != 0x02:
            raise ValueError("expected DER integer")
        n = sig[pos + 1]
        val = int.from_bytes(sig[pos + 2: pos + 2 + n], "big")
        pos += 2 + n
        return val

    r = read_int()
    s = read_int()
    if pos != len(sig):
        raise ValueError("trailing bytes after DER signature")
    return r, s


# ------------------------------------------------------------------- ECDSA
def _rfc6979_k(priv: int, z: int) -> int:
    """Deterministic nonce per RFC 6979 with HMAC-SHA256."""
    x = priv.to_bytes(32, "big")
    h = z.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    # Step H2: V = HMAC_K(V) is a NEW iteration after step G (RFC 6979 3.2).
    v = hmac.new(k, v, hashlib.sha256).digest()
    return int.from_bytes(v, "big")


def sign_digest(priv: int, z: int) -> bytes:
    """Sign a 32-byte digest value. Returns a low-S DER signature."""
    if not 1 <= priv < N:
        raise ValueError("private key out of range")
    z %= N
    for extra in range(16):  # retry with extra entropy if r or s is zero (never in practice)
        k = _rfc6979_k(priv, z + extra) if extra == 0 else int.from_bytes(sha256d(_rfc6979_k(priv, z).to_bytes(32, "big") + bytes([extra])), "big")
        R = point_mul(k, G)
        r = R[0] % N
        s = _inv(k, N) * (z + r * priv) % N
        if r and s:
            break
    else:
        raise RuntimeError("signing failed")
    if s > N // 2:
        s = N - s
        R = (R[0], P - R[1])
    return _der_encode(r, s)


def sign(priv: int, digest: bytes) -> bytes:
    """Sign a 32-byte digest (ECDSA over sha256-family hashes)."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    return sign_digest(priv, int.from_bytes(digest, "big"))


def verify(pub, digest: bytes, der_sig: bytes) -> bool:
    """Verify a DER signature over a 32-byte digest."""
    try:
        if len(digest) != 32 or not is_on_curve(pub):
            return False
        r, s = der_decode(der_sig)
        if not 1 <= r < N or not 1 <= s < N:
            return False
        z = int.from_bytes(digest, "big")
        w = _inv(s, N)
        pt = point_add(point_mul(z * w % N, G), point_mul(r * w % N, pub))
        if pt is None:
            return False
        return pt[0] % N == r
    except (ValueError, ZeroDivisionError):
        return False


def recovery_id(pub, digest: bytes, der_sig: bytes):
    """Return the compact-signature recovery id (0-3) for a signature, or None."""
    try:
        r, s = der_decode(der_sig)
    except ValueError:
        return None
    z = int.from_bytes(digest, "big")
    for recid in range(4):
        try:
            if recover_digest(r, s, recid, z) == pub:
                return recid
        except ValueError:
            continue
    return None


def recover_digest(r: int, s: int, recid: int, z: int):
    if not 0 <= recid <= 3 or not 1 <= r < N or not 1 <= s < N:
        raise ValueError("bad recovery parameters")
    x = r + (N if recid & 2 else 0)
    if x >= P:
        raise ValueError("recovered x out of range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("recovered point not on curve")
    if (y & 1) != (recid & 1):
        y = P - y
    R = (x, y)
    r_inv = _inv(r, N)
    q = point_mul(r_inv, point_add(point_mul(s, R), point_neg(point_mul(z, G))))
    return q


# ------------------------------------------- compact signed messages (orders)
MESSAGE_DOMAIN = b"Mazatrade signed message v1\n"


def _message_digest(message: bytes) -> bytes:
    return sha256d(MESSAGE_DOMAIN + message)


def sign_message(priv: int, message: bytes) -> str:
    """Sign arbitrary bytes; returns 65 hex chars: r (32) || s (32) || recovery id (1)."""
    digest = _message_digest(message)
    der = sign_digest(priv, int.from_bytes(digest, "big"))
    recid = recovery_id(privkey_to_pubkey(priv), digest, der)
    r, s = der_decode(der)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid])).hex()


def recover_message(message: bytes, compact_hex: str):
    """Recover the signer's public key point from a compact signature."""
    try:
        raw = bytes.fromhex(compact_hex)
    except ValueError:
        raise ValueError("signature is not hex")
    if len(raw) != 65:
        raise ValueError("compact signature must be 65 bytes")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    return recover_digest(r, s, raw[64], int.from_bytes(_message_digest(message), "big"))


def verify_message(pub, message: bytes, compact_hex: str) -> bool:
    try:
        return recover_message(message, compact_hex) == pub
    except ValueError:
        return False


# ------------------------------------------------------------- base58 / keys
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(_B58[rem])
    pad = 0
    for b in data:
        if b:
            break
        pad += 1
    return "1" * pad + "".join(reversed(out))


def base58_decode(text: str) -> bytes:
    n = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = 0
    for ch in text:
        if ch != "1":
            break
        pad += 1
    return b"\x00" * pad + body


def base58check_encode(payload: bytes) -> str:
    return base58_encode(payload + sha256d(payload)[:4])


def base58check_decode(text: str) -> bytes:
    raw = base58_decode(text)
    if len(raw) < 5 or sha256d(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("base58check checksum failed")
    return raw[:-4]


def pubkey_hash(pub, compressed: bool = True) -> bytes:
    return hash160(encode_pubkey(pub, compressed))


def pubkey_to_address(pub, version: int, compressed: bool = True) -> str:
    return base58check_encode(bytes([version]) + pubkey_hash(pub, compressed))


def address_to_pubkey_hash(address: str, version: int) -> bytes:
    raw = base58check_decode(address)
    if raw[0] != version or len(raw) != 21:
        raise ValueError("address has the wrong version byte")
    return raw[1:]


def privkey_to_wif(priv: int, version: int, compressed: bool = True) -> str:
    payload = bytes([version]) + priv.to_bytes(32, "big") + (b"\x01" if compressed else b"")
    return base58check_encode(payload)


def wif_to_privkey(wif: str, version: int) -> tuple:
    """Decode WIF -> (private key, compressed flag). Rejects a wrong version byte,
    a bad length or a number outside the curve order."""
    raw = base58check_decode(wif)
    if raw[0] != version or len(raw) not in (33, 34):
        raise ValueError("WIF key has the wrong version byte")
    if len(raw) == 34 and raw[33] != 1:
        raise ValueError("WIF compression marker must be 0x01")
    priv = int.from_bytes(raw[1:33], "big")
    if not 1 <= priv < N:
        raise ValueError("private key out of range")
    return priv, len(raw) == 34


def random_privkey() -> int:
    while True:
        k = int.from_bytes(os.urandom(32), "big")
        if 1 <= k < N:
            return k
