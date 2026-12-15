import hashlib
import random
import sys
import unittest
from decimal import Decimal  # noqa: F401  (kept out: money rules live in test_book)

sys.path.insert(0, ".")
sys.path.insert(0, "tests")

from mazatrade import crypto  # noqa: E402
from vectors import BASE58_PAIRS, RFC6979_P256_K, SECP256K1_K, SECP256K1_SIG  # noqa: E402


class Ripemd160(unittest.TestCase):
    def test_pure_python_matches_openssl(self):
        if not crypto._HAS_RIPEMD:
            self.skipTest("openssl lacks ripemd160; pure path is the only path here")
        rng = random.Random(7)
        for n in (0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 1000, 4097):
            data = bytes(rng.randrange(256) for _ in range(n))
            self.assertEqual(crypto._ripemd160_pure(data), hashlib.new("ripemd160", data).digest(), n)
        self.assertEqual(crypto._ripemd160_pure(b"abc"), hashlib.new("ripemd160", b"abc").digest())

    def test_hash160_shape(self):
        self.assertEqual(len(crypto.hash160(b"x")), 20)
        self.assertEqual(crypto.sha256d(b"hello").hex(), hashlib.sha256(hashlib.sha256(b"hello").digest()).hexdigest())


class DeterministicNonce(unittest.TestCase):
    """RFC 6979 k derivation: the RFC's own P-256/SHA-256 values + secp256k1 references."""

    def test_rfc6979_p256_nonce_values(self):
        self.assertEqual(len(RFC6979_P256_K), 2)
        for v in RFC6979_P256_K:
            k = crypto._rfc6979_k(int(v["x"], 16), int.from_bytes(hashlib.sha256(v["msg"].encode()).digest(), "big"))
            self.assertEqual("%064x" % k, v["k"].lower(), v["msg"])

    def test_secp256k1_nonce_values(self):
        self.assertGreaterEqual(len(SECP256K1_K), 2)
        for v in SECP256K1_K:
            k = crypto._rfc6979_k(int(v["x"], 16), int.from_bytes(hashlib.sha256(v["msg"].encode()).digest(), "big"))
            self.assertEqual("%064x" % k, v["k"].lower(), v["x"][:8])


class Ecdsa(unittest.TestCase):
    def test_independent_implementation_vectors(self):
        self.assertGreaterEqual(len(SECP256K1_SIG), 12)
        for v in SECP256K1_SIG:
            priv = int(v["x"], 16)
            pub = crypto.privkey_to_pubkey(priv)
            self.assertEqual(crypto.decode_pubkey(b"\x04" + bytes.fromhex(v["pub"])), pub)
            der = crypto.sign(priv, bytes.fromhex(v["digest"]))
            r, s = crypto.der_decode(der)
            self.assertEqual([r, s], [int(v["r"], 16), int(v["s"], 16)])
            self.assertTrue(crypto.verify(pub, bytes.fromhex(v["digest"]), der))

    def test_low_s_always(self):
        rng = random.Random(11)
        for _ in range(50):
            priv = rng.randrange(1, crypto.N)
            der = crypto.sign(priv, crypto.sha256d(bytes(rng.randrange(256) for _ in range(16))))
            _, s = crypto.der_decode(der)
            self.assertLessEqual(s, crypto.N // 2)

    def test_tamper_fails(self):
        priv = 0x1234ABCDEF
        pub = crypto.privkey_to_pubkey(priv)
        digest = crypto.sha256d(b"order")
        der = crypto.sign(priv, digest)
        self.assertTrue(crypto.verify(pub, digest, der))
        self.assertFalse(crypto.verify(pub, crypto.sha256d(b"ordeR"), der))
        other = crypto.privkey_to_pubkey(priv + 1)
        self.assertFalse(crypto.verify(other, digest, der))
        bad = der[:-1] + bytes([der[-1] ^ 1])
        self.assertFalse(crypto.verify(pub, digest, bad))

    def test_der_strictness(self):
        priv = 0xC0FFEE
        der = crypto.sign(priv, crypto.sha256(b"a"))
        with self.assertRaises(ValueError):
            crypto.der_decode(der + b"\x00")
        with self.assertRaises(ValueError):
            crypto.der_decode(b"\x31" + der[1:])

    def test_recovery_roundtrip(self):
        rng = random.Random(5)
        for _ in range(20):
            priv = rng.randrange(1, crypto.N)
            pub = crypto.privkey_to_pubkey(priv)
            digest = crypto.sha256(rng.randbytes(10))
            der = crypto.sign(priv, digest)
            recid = crypto.recovery_id(pub, digest, der)
            self.assertIsNotNone(recid)
            r, s = crypto.der_decode(der)
            self.assertEqual(crypto.recover_digest(r, s, recid, int.from_bytes(digest, "big")), pub)

    def test_pubkey_decode_rejects_invalid(self):
        with self.assertRaises(ValueError):
            crypto.decode_pubkey(b"\x05" + b"\x00" * 32)
        with self.assertRaises(ValueError):
            crypto.decode_pubkey(b"\x02" + b"\xff" * 32)


class SignedMessages(unittest.TestCase):
    def test_sign_recover_verify(self):
        priv = 0xDEADBEEF1234567890
        pub = crypto.privkey_to_pubkey(priv)
        msg = b'{"side":"sell","qty":"1.5"}'
        sig = crypto.sign_message(priv, msg)
        self.assertEqual(len(bytes.fromhex(sig)), 65)
        self.assertEqual(crypto.recover_message(msg, sig), pub)
        self.assertTrue(crypto.verify_message(pub, msg, sig))
        self.assertFalse(crypto.verify_message(pub, msg + b" ", sig))
        self.assertFalse(crypto.verify_message(crypto.privkey_to_pubkey(priv + 1), msg, sig))
        with self.assertRaises(ValueError):
            crypto.recover_message(msg, "zz")

    def test_two_parties_have_different_signatures(self):
        msg = b"same message"
        a = crypto.sign_message(1, msg)
        b = crypto.sign_message(2, msg)
        self.assertNotEqual(a, b)
        self.assertEqual(crypto.recover_message(msg, a), crypto.privkey_to_pubkey(1))
        self.assertEqual(crypto.recover_message(msg, b), crypto.privkey_to_pubkey(2))


class Base58(unittest.TestCase):
    def test_bitcoin_core_vectors(self):
        self.assertGreaterEqual(len(BASE58_PAIRS), 20)
        for hex_payload, encoded in BASE58_PAIRS:
            data = bytes.fromhex(hex_payload)
            self.assertEqual(crypto.base58_encode(data), encoded, hex_payload)
            self.assertEqual(crypto.base58_decode(encoded), data, encoded)

    def test_check_roundtrip_and_checksum(self):
        payload = bytes([50]) + crypto.hash160(crypto.encode_pubkey(crypto.privkey_to_pubkey(7)))
        text = crypto.base58check_encode(payload)
        self.assertEqual(text[0], "M")
        self.assertEqual(crypto.base58check_decode(text), payload)
        with self.assertRaises(ValueError):
            crypto.base58check_decode(text[:-1] + ("1" if text[-1] != "1" else "2"))
        with self.assertRaises(ValueError):
            crypto.base58_decode("0OIl")

    def test_wif_roundtrip(self):
        priv = 0x18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725
        wif = crypto.privkey_to_wif(priv, 224)
        self.assertEqual(crypto.wif_to_privkey(wif, 224), (priv, True))
        uncompressed = crypto.privkey_to_wif(priv, 224, compressed=False)
        self.assertEqual(len(uncompressed), 51)
        self.assertEqual(crypto.wif_to_privkey(uncompressed, 224), (priv, False))
        with self.assertRaises(ValueError):
            crypto.wif_to_privkey(wif, 128)                     # another chain's version byte
        with self.assertRaises(ValueError):
            crypto.wif_to_privkey(crypto.privkey_to_wif(0, 224), 224)   # zero is not a key
        with self.assertRaises(ValueError):
            crypto.wif_to_privkey(crypto.privkey_to_wif(crypto.N, 224), 224)

    def test_address_inverse(self):
        pub = crypto.privkey_to_pubkey(0xABCDEF)
        addr = crypto.pubkey_to_address(pub, 50)
        self.assertEqual(crypto.address_to_pubkey_hash(addr, 50), crypto.pubkey_hash(pub))
        with self.assertRaises(ValueError):
            crypto.address_to_pubkey_hash(addr, 9)


if __name__ == "__main__":
    unittest.main()
