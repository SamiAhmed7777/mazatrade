"""Tests for mazatrade.script: pushes, numbers, the swap contract, transaction
encoding and the script interpreter - including signatures mined in real
Bitcoin mainnet blocks (see tests/vectors.py for provenance)."""
import unittest

from mazatrade import crypto, script
from tests import vectors


def key(seed: bytes) -> int:
    """Deterministic test key (never used outside the test-suite)."""
    k = int.from_bytes(crypto.sha256(b"mazatrade-test:" + seed), "big")
    return k % crypto.N or 1


TAKER_PRIV, MAKER_PRIV, OTHER_PRIV = key(b"taker"), key(b"maker"), key(b"other")
def pub_of(priv: int) -> bytes:
    return crypto.encode_pubkey(crypto.privkey_to_pubkey(priv), compressed=True)


TAKER_PUB, MAKER_PUB, OTHER_PUB = pub_of(TAKER_PRIV), pub_of(MAKER_PRIV), pub_of(OTHER_PRIV)
INVALID_PUB = bytes([2]) + crypto.P.to_bytes(32, "big")   # x >= field prime: never a curve point
SECRET = bytes(range(32))
AMOUNT = 150000


def make_contract(lock_height: int = 1000) -> script.Contract:
    return script.Contract(crypto.sha256(SECRET), TAKER_PUB, MAKER_PUB, lock_height)


def funding_tx(contract: script.Contract, amount: int = AMOUNT) -> script.Tx:
    return script.Tx(version=2, outputs=[script.TxOut(amount, contract.script_pubkey)])


def spend_tx(funding: script.Tx, script_sig: bytes, locktime: int = 0,
             sequence: int = script.SEQUENCE_FINAL) -> script.Tx:
    txin = script.TxIn(bytes.fromhex(funding.txid())[::-1], 0, script_sig, sequence)
    return script.Tx(version=2, inputs=[txin], outputs=[script.TxOut(AMOUNT - 10000, script.p2pkh_script_for_pub(OTHER_PUB))],
                     locktime=locktime)


def signed_spend(contract: script.Contract, funding: script.Tx, path: str, locktime: int = 0,
                 sequence: int = script.SEQUENCE_FINAL, signer: int = None) -> script.Tx:
    """Build the spending transaction and fill its scriptSig with a real signature."""
    blank = spend_tx(funding, b"", locktime, sequence)
    der = script.sign_input(blank, 0, contract.redeem_script, signer or (TAKER_PRIV if path == "redeem" else MAKER_PRIV))
    if path == "redeem":
        sig = contract.script_sig_redeem(der, SECRET)
    else:
        sig = contract.script_sig_refund(der)
    return spend_tx(funding, sig, locktime, sequence)


def assert_rejected(test, tx: script.Tx, funding_spk: bytes, height: int, reason: str, low_s: bool = True):
    with test.assertRaises(script.ScriptError) as ctx:
        script.verify_input(tx.inputs[0].script_sig, funding_spk, tx, 0, height, low_s)
    test.assertEqual(str(ctx.exception), reason)


class PushTests(unittest.TestCase):
    def test_minimal_forms(self):
        self.assertEqual(script.push(b""), b"\x00")
        self.assertEqual(script.push(b"\x01"), b"\x51")
        self.assertEqual(script.push(b"\x10"), b"\x60")
        self.assertEqual(script.push(b"\x81"), b"\x4f")
        self.assertEqual(script.push(b"\x11"), b"\x01\x11")
        self.assertEqual(script.push(b"\x00"), b"\x01\x00")  # not OP_0: it is a one-byte push of zero

    def test_roundtrip_all_size_classes(self):
        blob = bytes(range(256)) * 300
        for n in (0, 1, 2, 16, 17, 32, 33, 75, 76, 77, 255, 256, 257, 65535, 65536):
            data = blob[:n]
            encoded = script.push(data)
            items = list(script.parse_script(encoded))
            self.assertEqual(items, [(encoded[0] if n else script.OP_0, data)], n)
            self.assertTrue(script.minimal_push_ok(encoded[0], data), n)

    def test_script_roundtrip_keeps_order(self):
        parts = [b"", b"\x05", bytes(32), bytes(65), bytes(200), b"\x81"]
        built = b"".join(script.push(p) for p in parts)
        self.assertEqual([d for _, d in script.parse_script(built)], parts)

    def test_truncated_push_is_an_error(self):
        with self.assertRaises(script.ScriptError):
            list(script.parse_script(b"\x4d\x05\x00\x01\x02"))

    def test_non_minimal_push_rejected(self):
        tx = script.Tx(outputs=[script.TxOut(1, b"\x51")])
        non_minimal = bytes([script.OP_PUSHDATA1, 1, 5])
        with self.assertRaisesRegex(script.ScriptError, "non-minimal"):
            script.verify_input(non_minimal, b"\x51", tx, 0, 1)


class NumberTests(unittest.TestCase):
    def test_roundtrip(self):
        for value in (0, 1, 16, 17, 127, 128, 255, 256, 16383, 16384, 2105603, script.LOCKTIME_THRESHOLD - 1,
                      -1, -16, -127, -128, -255):
            encoded = script.number_bytes(value)
            self.assertEqual(script.decode_number(encoded, 5), value, value)
        for value in (0, 1, 16, 17, 1351, script.LOCKTIME_THRESHOLD - 1):
            pushed = script.push_number(value)
            self.assertEqual([d for _, d in script.parse_script(pushed)], [script.number_bytes(value)], value)

    def test_short_forms(self):
        self.assertEqual(script.number_bytes(0), b"")
        self.assertEqual(script.number_bytes(-1), b"\x81")
        self.assertEqual(script.number_bytes(128), b"\x80\x00")
        self.assertEqual(script.number_bytes(255), b"\xff\x00")
        self.assertEqual(script.push_number(0), b"\x00")
        self.assertEqual(script.push_number(1), b"\x51")
        self.assertEqual(script.push_number(16), b"\x60")
        self.assertEqual(script.push_number(-1), b"\x4f")
        self.assertEqual(script.push_number(17), b"\x01\x11")
        self.assertEqual(script.push_number(1351), b"\x02\x47\x05")
        self.assertEqual(script.decode_number(b""), 0)
        self.assertEqual(script.decode_number(b"\x01"), 1)
        self.assertEqual(script.decode_number(b"\x80\x00"), 128)
        self.assertEqual(script.decode_number(b"\x81\x80"), -129)
        self.assertEqual(script.decode_number(b"\xff\x80"), -255)

    def test_rejects_bad_encodings(self):
        with self.assertRaises(script.ScriptError):
            script.decode_number(b"\x01\x00")              # non-minimal
        with self.assertRaises(script.ScriptError):
            script.decode_number(b"\x01\x01\x01\x01\x01\x01", 5)  # longer than the CLTV limit
        self.assertEqual(script.decode_number(b"\x01\x01\x01\x01\x01", 5), 4311810305)
        self.assertEqual(script.decode_number(b"\xff\x80", 5), -255)      # the case named in CScriptNum's own comment
        with self.assertRaises(script.ScriptError):
            script.decode_number(b"\x80", 5)                              # negative zero is never minimal


class TransactionCodecTests(unittest.TestCase):
    def test_roundtrip_including_large_scripts_and_compact_sizes(self):
        tx = script.Tx(version=2, locktime=500000,
                       inputs=[script.TxIn(bytes(32), 7, bytes(range(256)) * 2, 0xFFFFFFFE),
                               script.TxIn(bytes(range(32)), 0, b"", 1)],
                       outputs=[script.TxOut(1000 + i, script.p2pkh_script(bytes([i % 256]) * 20)) for i in range(300)])
        raw = tx.serialize()
        self.assertIn(b"\xfd\x2c\x01", raw)          # 300 outputs -> 3-byte compact size
        again = script.decode_tx(raw)
        self.assertEqual(again.serialize(), raw)
        self.assertEqual(again, tx)
        self.assertEqual(len(again.txid()), 64)

    def test_decode_rejects_trailing_bytes(self):
        raw = funding_tx(make_contract()).serialize()
        with self.assertRaises(ValueError):
            script.decode_tx(raw + b"\x00")
        with self.assertRaises(ValueError):
            script.decode_tx(raw[:-1])

    def test_only_sighash_all(self):
        tx = funding_tx(make_contract())
        with self.assertRaises(ValueError):
            script.sighash_legacy(tx, 0, b"", script.SIGHASH_ALL + 1)


class ContractTests(unittest.TestCase):
    def test_redeem_script_roundtrip(self):
        for height in (1, 16, 17, 1351, 2105603, 499999999):
            contract = make_contract(height)
            self.assertEqual(script.parse_contract(contract.redeem_script), contract, height)
        self.assertIsNone(script.parse_contract(b"\x51"))

    def test_script_shape(self):
        contract = make_contract(1351)
        ops = [op for op, _ in script.parse_script(contract.redeem_script)]
        self.assertEqual(ops[0], script.OP_IF)
        self.assertEqual(ops[-1], script.OP_ENDIF)
        self.assertIn(script.OP_CHECKLOCKTIMEVERIFY, ops)
        self.assertTrue(script.is_p2sh(contract.script_pubkey))
        self.assertEqual(len(contract.redeem_script), 113)   # 1+1+33+1+34+1+1+3+1+1+34+1+1; well under the 520-byte P2SH limit

    def test_rejects_bad_parameters(self):
        with self.assertRaises(ValueError):
            script.Contract(bytes(31), TAKER_PUB, MAKER_PUB, 100)
        with self.assertRaises(ValueError):
            script.Contract(crypto.sha256(SECRET), TAKER_PUB, MAKER_PUB, script.LOCKTIME_THRESHOLD)
        with self.assertRaises(ValueError):
            script.Contract(crypto.sha256(SECRET), TAKER_PUB, MAKER_PUB, -1)
        with self.assertRaises(ValueError):
            script.Contract(crypto.sha256(SECRET), TAKER_PUB, INVALID_PUB, 100)  # not a curve point

    def test_address_uses_the_chain_version_byte(self):
        contract = make_contract()
        address = contract.address(9)
        raw = crypto.base58check_decode(address)
        self.assertEqual(raw[0], 9)
        self.assertEqual(raw[1:], crypto.hash160(contract.redeem_script))

    def test_redeem_with_the_secret(self):
        contract = make_contract()
        funding = funding_tx(contract)
        tx = signed_spend(contract, funding, "redeem")
        script.verify_input(tx.inputs[0].script_sig, funding.outputs[0].script_pubkey, tx, 0, height=500)

    def test_redeem_rejects_wrong_secret_and_wrong_signer(self):
        contract = make_contract()
        funding = funding_tx(contract)
        blank = spend_tx(funding, b"")
        der = script.sign_input(blank, 0, contract.redeem_script, TAKER_PRIV)
        wrong = script.push(der) + script.push(bytes(32)) + b"\x51" + script.push(contract.redeem_script)
        assert_rejected(self, spend_tx(funding, wrong), funding.outputs[0].script_pubkey, 500, "EQUALVERIFY failed")
        with self.assertRaises(ValueError):
            contract.script_sig_redeem(der, bytes(32))
        assert_rejected(self, signed_spend(contract, funding, "redeem", signer=OTHER_PRIV),
                        funding.outputs[0].script_pubkey, 500, "non-empty failing signature (NULLFAIL)")

    def test_refund_waits_for_the_lock_height(self):
        contract = make_contract(1000)
        funding = funding_tx(contract)
        spk = funding.outputs[0].script_pubkey
        # locktime 0: the transaction has not committed to the lock at all
        assert_rejected(self, signed_spend(contract, funding, "refund"), spk, 1500, "locktime not reached")
        # committed, but the chain is not there yet
        assert_rejected(self, signed_spend(contract, funding, "refund", locktime=1000), spk, 999,
                        "chain has not reached the lock height")
        # committed and tall enough, but the final sequence disables locktime
        assert_rejected(self, signed_spend(contract, funding, "refund", locktime=1000,
                                           sequence=script.SEQUENCE_FINAL), spk, 1000,
                        "final sequence disables locktime")
        # timestamp-type locktime against a height-type contract
        assert_rejected(self, signed_spend(contract, funding, "refund", locktime=600000000,
                                           sequence=0xFFFFFFFE), spk, 1500, "locktime type mismatch")
        # the refund signer must be the refund key
        assert_rejected(self, signed_spend(contract, funding, "refund", locktime=1000, sequence=0xFFFFFFFE,
                                           signer=OTHER_PRIV), spk, 1000, "non-empty failing signature (NULLFAIL)")
        # all rules satisfied
        for sequence in (0xFFFFFFFE, 1):
            tx = signed_spend(contract, funding, "refund", locktime=1000, sequence=sequence)
            script.verify_input(tx.inputs[0].script_sig, spk, tx, 0, 1000)

    def test_refund_path_cannot_be_used_with_the_secret(self):
        contract = make_contract(1000)
        funding = funding_tx(contract)
        blank = spend_tx(funding, b"", locktime=1000, sequence=0xFFFFFFFE)
        der = script.sign_input(blank, 0, contract.redeem_script, TAKER_PRIV)
        sig = script.push(der) + b"\x51" + script.push(contract.redeem_script)  # IF-true branch without the secret
        assert_rejected(self, spend_tx(funding, sig, locktime=1000, sequence=0xFFFFFFFE),
                        funding.outputs[0].script_pubkey, 1000, "EQUALVERIFY failed")

    def test_find_output(self):
        contract = make_contract()
        tx = script.Tx(outputs=[script.TxOut(5, b"\x51"), script.TxOut(AMOUNT, contract.script_pubkey)])
        self.assertEqual(script.find_output(tx, contract.script_pubkey), (1, AMOUNT))
        with self.assertRaises(script.ScriptError):
            script.find_output(script.Tx(outputs=[script.TxOut(5, b"\x51")]), contract.script_pubkey)


class RealMainnetTransactionTests(unittest.TestCase):
    """Signatures that were mined in real blocks must verify with our decoder,
    legacy sighash, ECDSA and interpreter. Nothing here is generated by our own code."""

    def test_every_vector(self):
        self.assertGreaterEqual(len(vectors.MAINNET_TXS), 2)

    def test_decoding_reproduces_the_canonical_txid(self):
        for v in vectors.MAINNET_TXS:
            tx = script.decode_tx(bytes.fromhex(v["hex"]))
            self.assertEqual(tx.txid(), v["txid"], v["txid"][:16])
            self.assertEqual(len(tx.inputs), len(v["prevouts"]))

    def test_mined_signatures_verify(self):
        odd = set(vectors.MAINNET_UNVERIFIABLE)
        checked = 0
        for v in vectors.MAINNET_TXS:
            tx = script.decode_tx(bytes.fromhex(v["hex"]))
            for i, prevout_hex in enumerate(v["prevouts"]):
                prevout = bytes.fromhex(prevout_hex)
                if (v["txid"], i) in odd:
                    # see vectors.MAINNET_UNVERIFIABLE: rejected here exactly as the reference library rejects it
                    with self.assertRaisesRegex(script.ScriptError, "NULLFAIL"):
                        script.verify_input(tx.inputs[i].script_sig, prevout, tx, i, v["height"], low_s=False)
                    continue
                checked += 1
                sigs = [d for _, d in script.parse_script(tx.inputs[i].script_sig)]
                high_s = any(len(d) > 60 and crypto.der_decode(d[:-1])[1] > crypto.N // 2 for d in sigs)
                script.verify_input(tx.inputs[i].script_sig, prevout, tx, i, v["height"], low_s=not high_s)
                if high_s:
                    # consensus-valid but non-standard: the mempool policy switch must reject it
                    with self.assertRaisesRegex(script.ScriptError, "non-low-S"):
                        script.verify_input(tx.inputs[i].script_sig, prevout, tx, i, v["height"])
        self.assertGreaterEqual(checked, 2)

    def test_tampering_with_the_transaction_breaks_the_signatures(self):
        v = vectors.MAINNET_TXS[0]
        tx = script.decode_tx(bytes.fromhex(v["hex"]))
        prevout = bytes.fromhex(v["prevouts"][0])
        for mutate in (
            lambda t: setattr(t.outputs[0], "value", t.outputs[0].value + 1),
            lambda t: setattr(t, "locktime", t.locktime + 1),
            lambda t: setattr(t.inputs[0], "sequence", t.inputs[0].sequence - 1),
            lambda t: setattr(t, "version", t.version + 1),
        ):
            broken = script.decode_tx(bytes.fromhex(v["hex"]))
            mutate(broken)
            with self.assertRaisesRegex(script.ScriptError, "NULLFAIL"):
                script.verify_input(broken.inputs[0].script_sig, prevout, broken, 0, v["height"], low_s=False)


if __name__ == "__main__":
    unittest.main()
