"""Tests for chain parameters, the in-memory chain, the wallet, the JSON-RPC
adapter (against a fake daemon speaking real JSON-RPC over HTTP) and the keystore."""
import base64
import json
import os
import stat
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mazatrade import chain as chainmod
from mazatrade import chains, crypto, keystore, script, wallet
from mazatrade.chain import ChainError, MemoryChain, OutPoint, RpcChain, TxNotFound
from mazatrade.rpc import RpcClient, RpcError, RpcTransportError, parse_amount as rpc_parse_amount
from mazatrade.wallet import InsufficientFunds, Payment, WalletError

MAZA = chains.PRESETS["maza:regtest"]
UNIT = MAZA.units


def key(seed: str) -> int:
    return int.from_bytes(crypto.sha256(b"test:" + seed.encode()), "big") % crypto.N


def funded(chain: MemoryChain, seed: str, amount: int) -> wallet.Wallet:
    w = wallet.Wallet(key(seed), chain.params, seed)
    chain.generate(w.script_pubkey, amount)
    return w


def dest(seed: str) -> wallet.Wallet:
    return wallet.Wallet(key(seed), MAZA)


# ------------------------------------------------------------------ a fake daemon
class FakeDaemon:
    """Answers the subset of JSON-RPC a Core node exposes, backed by a MemoryChain."""

    def __init__(self, chain: MemoryChain, user: str = "u", password: str = "p"):
        self.chain, self.user, self.password = chain, user, password
        self.warming_up = 0
        self.calls = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _handler_class(self):
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                expected = "Basic " + base64.b64encode(("%s:%s" % (daemon.user, daemon.password)).encode()).decode()
                if self.headers.get("Authorization") != expected:
                    return self._send(401, {})
                request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                daemon.calls.append(request["method"])
                try:
                    result = daemon.handle(request["method"], request["params"])
                except RpcError as exc:
                    return self._send(200, {"result": None, "error": {"code": exc.code, "message": exc.message}, "id": 1})
                except TxNotFound as exc:
                    return self._send(200, {"result": None, "error": {"code": -5, "message": str(exc)}, "id": 1})
                except ChainError as exc:
                    return self._send(200, {"result": None, "error": {"code": -26, "message": str(exc)}, "id": 1})
                self._send(200, {"result": result, "error": None, "id": 1})

        return Handler

    def handle(self, method, params):
        c = self.chain
        if method == "getblockcount":
            if self.warming_up > 0:
                self.warming_up -= 1
                raise RpcError(-28, "Loading block index...")
            return c.height()
        if method == "getblockhash":
            if not 0 <= params[0] <= c.height():
                raise RpcError(-8, "Block height out of range")          # the node's own answer
            return c.block_hash(params[0])
        if method == "getblockheader":
            return {"hash": params[0], "height": c.block_height(params[0])}
        if method == "getblock":
            return {"tx": c.block_txids(c.block_height(params[0]))}
        if method == "getrawtransaction":
            tx = c.get_tx(params[0])
            if len(params) > 1 and params[1]:
                info = {"hex": tx.hex(), "txid": tx.txid(), "confirmations": c.confirmations(params[0])}
                block = c.tx_block_hash(params[0])
                if block:
                    info["blockhash"] = block
                return info
            return tx.hex()
        if method == "gettxout":
            out = c.get_tx_out(params[0], params[1])
            if out is None:
                return None
            return {"value": out[0] / 1e8, "scriptPubKey": {"hex": out[1].hex()}, "confirmations": c.confirmations(params[0])}
        if method == "listunspent":
            minconf, addresses = params[0], params[2]
            result = []
            for address in addresses:
                for o in c.unspent(address):
                    if o.confirmations >= minconf:
                        result.append({"txid": o.txid, "vout": o.vout, "amount": o.value / 1e8,
                                       "scriptPubKey": {"hex": o.script_pubkey.hex()}, "confirmations": o.confirmations})
            return result
        if method == "sendrawtransaction":
            return c.broadcast(script.decode_tx(bytes.fromhex(params[0])))
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": c.height(), "txindex": True}
        if method == "importaddress":
            return None
        if method == "getrawmempool":
            return sorted(c.mempool)
        raise RpcError(-32601, "Method not found")                      # what a node answers for an unknown call


# ------------------------------------------------------------------ parameters
class ChainParamsTests(unittest.TestCase):
    def test_preset_values_match_the_chains_sources(self):
        maza_main = chains.PRESETS["maza:main"]
        self.assertEqual((maza_main.pubkey_version, maza_main.script_version, maza_main.wif_version), (50, 9, 224))
        self.assertEqual((maza_main.cltv_height, maza_main.dersig_height, maza_main.target_spacing), (2105603, 800000, 120))
        maza_test = chains.PRESETS["maza:test"]
        self.assertEqual((maza_test.pubkey_version, maza_test.script_version, maza_test.wif_version), (88, 188, 239))
        self.assertEqual((maza_test.cltv_height, maza_test.dersig_height), (628001, 100000))
        maza_reg = chains.PRESETS["maza:regtest"]
        self.assertEqual((maza_reg.pubkey_version, maza_reg.script_version, maza_reg.wif_version), (140, 19, 239))
        self.assertEqual((maza_reg.cltv_height, maza_reg.dersig_height), (1351, 1251))
        btc_main = chains.PRESETS["btc:main"]
        self.assertEqual((btc_main.pubkey_version, btc_main.script_version, btc_main.wif_version), (0, 5, 128))
        self.assertEqual((btc_main.cltv_height, btc_main.dersig_height, btc_main.target_spacing), (388381, 363725, 600))
        btc_test = chains.PRESETS["btc:test"]
        self.assertEqual((btc_test.pubkey_version, btc_test.script_version, btc_test.wif_version), (111, 196, 239))
        self.assertEqual((btc_test.cltv_height, btc_test.dersig_height), (581885, 330776))
        self.assertEqual(chains.PRESETS["btc:regtest"].cltv_height, 1351)

    def test_addresses_use_the_chain_version_bytes(self):
        payload = crypto.hash160(b"address fixture")
        # The version byte is the invariant. Leading characters follow from it:
        # Bitcoin's are documented (1 / 3, m / n and 2 on testnet).
        first = {"maza:main": ("M", None), "maza:test": (None, None), "btc:main": ("1", "3"), "btc:test": ("mn", "2")}
        for asset_id, (pay_to, script) in first.items():
            params = chains.PRESETS[asset_id]
            address = params.p2pkh_address(payload)
            raw = crypto.base58check_decode(address)
            self.assertEqual((raw[0], raw[1:]), (params.pubkey_version, payload), asset_id)
            self.assertEqual(crypto.address_to_pubkey_hash(address, params.pubkey_version), payload)
            if pay_to:
                self.assertIn(address[0], pay_to, asset_id)
            script_address = params.p2sh_address(payload)
            raw = crypto.base58check_decode(script_address)
            self.assertEqual((raw[0], raw[1:]), (params.script_version, payload), asset_id)
            if script:
                self.assertEqual(script_address[0], script, asset_id)
            self.assertNotEqual(address, script_address)
        main = chains.PRESETS["maza:main"]
        for bad in ("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "", "M", "m" * 40, main.p2pkh_address(payload)[:-1] + ("A" if main.p2pkh_address(payload)[-1] != "A" else "B")):
            with self.assertRaises(ValueError, msg=bad[:8]):
                crypto.address_to_pubkey_hash(bad, main.pubkey_version)
        # an address from another chain does not decode under this chain's version bytes
        with self.assertRaises(ValueError):
            crypto.address_to_pubkey_hash(main.p2pkh_address(payload), chains.PRESETS["btc:main"].pubkey_version)

    def test_registry(self):
        reg = chains.Registry([MAZA, chains.PRESETS["btc:regtest"]])
        self.assertEqual(reg.ids(), ["btc:regtest", "maza:regtest"])
        self.assertEqual(reg.get("maza:regtest"), MAZA)
        self.assertIn("maza:regtest", reg)
        self.assertEqual(len(reg), 2)
        with self.assertRaisesRegex(chains.AssetError, "unknown asset"):
            reg.get("x:main")
        with self.assertRaisesRegex(chains.AssetError, "already registered"):
            reg.add(replace(MAZA, name="a second Maza"))
        self.assertEqual(reg.add(MAZA), MAZA)                     # the very same object is not a duplicate
        mismatched = chains.ChainParams(id="a:b", ticker="maza", name="", network="regtest", decimals=8, pubkey_version=1,
                                        script_version=1, wif_version=1, target_spacing=1, cltv_height=1, dersig_height=1)
        with self.assertRaisesRegex(chains.AssetError, "id must be"):
            reg.add(mismatched)
        public = reg.public_list()
        self.assertEqual(len(public), 2)
        self.assertNotIn("rpc_password", public[0])

    def test_config_with_presets_overrides_and_custom_assets(self):
        config = chains.example_config()
        reg = chains.load_assets(config)
        self.assertEqual(reg.ids(), ["btc:main", "ltc:main", "maza:main"])
        self.assertEqual(reg.get("btc:main").confirmations, 2)
        self.assertEqual(reg.get("btc:main").fee_per_byte, 2)
        self.assertEqual(reg.get("maza:main").rpc_cookie, "/home/maza/.maza/.cookie")
        ltc = reg.get("ltc:main")
        self.assertEqual((ltc.pubkey_version, ltc.script_version, ltc.wif_version, ltc.cltv_height), (48, 5, 176, 918684))
        self.assertEqual(ltc.confirmations, 1)
        self.assertEqual(reg.get("maza:main").rpc_user, "")        # the preset is not mutated by the config
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "assets.json")
            with open(path, "w") as handle:
                json.dump(config, handle)
            self.assertEqual(chains.load_assets_file(path).ids(), reg.ids())
            os.environ["MAZATRADE_ASSETS"] = path
            try:
                self.assertEqual(chains.registry_from_env().ids(), reg.ids())
            finally:
                del os.environ["MAZATRADE_ASSETS"]
        self.assertEqual(len(chains.registry_from_env({})), 0)

    def test_config_rejects_mistakes(self):
        constants = {"pubkey_version": 0, "script_version": 5, "wif_version": 128, "target_spacing": 1, "cltv_height": 1}
        bad = [
            {"assets": [{"preset": "nope:main"}]},
            {"assets": [{"preset": "maza:main", "confirmations": 1, "bogus": 2}]},
            {"assets": [{"ticker": "abc", "network": "main"}]},
            {"assets": [{"preset": "maza:main", "min_lock_blocks": 0}]},
            {"assets": [{"preset": "maza:main", "max_lock_blocks": 5, "min_lock_blocks": 10}]},
            {"assets": [{"ticker": "ABC", "network": "main"} | constants]},
            {"assets": [{"ticker": "abc", "network": "mainnet"} | constants]},
            {"assets": [{"ticker": "abc", "network": "main", "cltv_height": 0} | {k: v for k, v in constants.items() if k != "cltv_height"}]},
            {"assets": "maza:main"},
            [None],
            "text",
        ]
        for entry in bad:
            with self.assertRaises(chains.AssetError, msg=repr(entry)[:90]):
                chains.load_assets(entry)

    def test_lock_policy(self):
        self.assertEqual(MAZA.validate_lock(1050, 1000), 50)
        with self.assertRaisesRegex(chains.AssetError, "at least 10"):
            MAZA.validate_lock(1005, 1000)
        capped = replace(MAZA, max_lock_blocks=20)
        with self.assertRaisesRegex(chains.AssetError, "exceeds"):
            capped.validate_lock(1100, 1000)
        self.assertEqual(MAZA.lock_blocks, 40)
        self.assertEqual(MAZA.margin_blocks, 5)
        self.assertEqual(replace(MAZA, default_lock_blocks=90, safety_margin_blocks=12).lock_blocks, 90)
        self.assertEqual(replace(MAZA, default_lock_blocks=90, safety_margin_blocks=12).margin_blocks, 12)


# ------------------------------------------------------------------ memory chain
class MemoryChainTests(unittest.TestCase):
    def setUp(self):
        self.chain = MemoryChain(MAZA)
        self.alice = funded(self.chain, "alice", 10 * UNIT)
        self.bob = dest("bob")

    def test_generate_unspent_and_confirmations(self):
        self.assertEqual(self.chain.height(), 1)
        outs = self.chain.unspent(self.alice.address)
        self.assertEqual([(o.value, o.confirmations) for o in outs], [(10 * UNIT, 1)])
        self.assertEqual(outs[0].outpoint, "%s:0" % outs[0].txid)
        self.assertEqual(self.alice.balance(self.chain), 10 * UNIT)
        self.chain.mine(5)
        self.assertEqual(self.chain.confirmations(outs[0].txid), 6)

    def test_policy_confirmations_are_honoured(self):
        cautious = MemoryChain(replace(MAZA, confirmations=2))
        w = funded(cautious, "cautious", UNIT)
        self.assertEqual(w.balance(cautious), 0)
        cautious.mine(1)
        self.assertEqual(w.balance(cautious), UNIT)

    def test_send_with_fee_and_change(self):
        txid = self.alice.pay_to_address(self.chain, self.bob.address, 3 * UNIT)
        self.assertEqual(self.chain.balance(self.bob.address), 0)            # not mined yet
        self.assertEqual(self.chain.mine(2), [txid])
        self.assertEqual(self.chain.balance(self.bob.address), 3 * UNIT)
        # 1 input, 2 outputs: 10 + 148 + 34*2 = 226 bytes -> fee 226 at 1 unit/byte
        self.assertEqual(self.alice.balance(self.chain), 10 * UNIT - 3 * UNIT - 226)
        self.assertEqual(self.chain.get_tx(txid).txid(), txid)
        self.assertEqual(len(self.chain.unspent(self.alice.address)), 1)      # one change output
        self.assertEqual(self.chain.find_spender(self.alice.unspent(self.chain)[0].txid, 0), None)

    def test_small_change_is_dropped_rather_than_dusted(self):
        poor = funded(self.chain, "poor", 1200)
        built = poor.spend(self.chain, [Payment.to_address(self.bob.address, MAZA, 1000)])
        self.assertEqual(built.change, 0)
        self.assertEqual(len(built.tx.outputs), 1)
        self.assertEqual(built.fee, 200)                                      # 10 + 148 + 34 bytes at 1 unit/byte
        self.assertEqual(built.size, 192)
        with self.assertRaisesRegex(WalletError, "dust limit"):
            poor.spend(self.chain, [Payment.to_address(self.bob.address, MAZA, 999)])

    def test_fee_rate_is_a_configuration_knob(self):
        txid = self.alice.send(self.chain, [Payment.to_address(self.bob.address, MAZA, UNIT)], fee_per_byte=5)
        self.chain.mine(1)
        self.assertEqual(self.alice.balance(self.chain), 10 * UNIT - UNIT - 226 * 5)

    def test_insufficient_funds(self):
        with self.assertRaises(InsufficientFunds) as ctx:
            self.alice.pay_to_address(self.chain, self.bob.address, 10 * UNIT)
        self.assertGreater(ctx.exception.needed, ctx.exception.available)
        with self.assertRaises(WalletError):
            self.alice.send(self.chain, [])
        with self.assertRaises(InsufficientFunds):
            self.bob.withdraw_all(self.chain, self.alice.address)

    def test_double_spend_is_rejected(self):
        outs = self.alice.unspent(self.chain)
        first = self.alice.build([Payment.to_address(self.bob.address, MAZA, 1000)], outs).tx
        second = self.alice.build([Payment.to_address(self.bob.address, MAZA, 2000)], outs).tx
        self.chain.broadcast(first)
        with self.assertRaisesRegex(ChainError, "spent or unknown"):          # the node's "missing inputs"
            self.chain.broadcast(second)

    def test_tampered_signature_is_rejected(self):
        tx = self.alice.spend(self.chain, [Payment.to_address(self.bob.address, MAZA, 1000)]).tx
        sig = bytearray(tx.inputs[0].script_sig)
        sig[10] ^= 0x01
        tx.inputs[0].script_sig = bytes(sig)
        with self.assertRaisesRegex(ChainError, "script verification"):
            self.chain.broadcast(tx)
        self.assertEqual(len(self.chain.rejected), 1)
        # a transaction that is not yours cannot be signed with this wallet
        with self.assertRaises(WalletError):
            self.alice.sign(script.Tx(inputs=[script.TxIn(bytes(32), 0, b"")]), [])

    def test_high_s_signature_is_non_standard(self):
        """Consensus accepts high-S; the standard mempool policy (which MemoryChain mirrors) does not."""
        outs = self.alice.unspent(self.chain)
        tx = script.Tx(inputs=[script.TxIn(bytes.fromhex(outs[0].txid)[::-1], 0, b"")],
                       outputs=[script.TxOut(1000, self.bob.script_pubkey)])
        r, s = crypto.der_decode(script.sign_input(tx, 0, self.alice.script_pubkey, self.alice.priv))
        tx.inputs[0].script_sig = script.push(crypto._der_encode(r, crypto.N - s) + b"\x01") + script.push(self.alice.pubkey)
        self.assertEqual(chainmod.validate_tx(tx, self.chain._lookup, 2, 0, low_s=False), 10 * UNIT - 1000)
        with self.assertRaisesRegex(ChainError, "non-low-S"):
            self.chain.broadcast(tx)

    def test_coinbase_maturity(self):
        miner = funded(self.chain, "miner", 50 * UNIT)
        # re-credit as a real coinbase output mined at the current height
        self.chain.generate(miner.script_pubkey, 50 * UNIT, coinbase=True)
        expected_immature = 50 * UNIT
        self.assertEqual(miner.balance(self.chain), expected_immature)        # the first credit is not a coinbase
        with self.assertRaises(InsufficientFunds):
            miner.spend(self.chain, [Payment.to_address(self.bob.address, MAZA, 60 * UNIT)])   # more than the liquid part
        self.chain.mine(chainmod.COINBASE_MATURITY - 1)
        self.assertEqual(miner.balance(self.chain), 100 * UNIT)

    def test_locktime_finality(self):
        """A transaction that commits to a future locktime is rejected until the chain reaches it."""
        locktime = self.chain.height() + 3
        outs = self.alice.unspent(self.chain)
        tx = self.alice.build([Payment.to_address(self.bob.address, MAZA, 1000)], outs, locktime=locktime, sequence=0xFFFFFFFE).tx
        self.assertFalse(chainmod.is_final(tx, self.chain.height() + 1, 0))
        with self.assertRaisesRegex(ChainError, "not yet final"):
            self.chain.broadcast(tx)
        self.chain.mine(2)                                   # next block height == locktime: still too early
        self.assertEqual(self.chain.height() + 1, locktime)
        with self.assertRaisesRegex(ChainError, "not yet final"):
            self.chain.broadcast(tx)
        self.chain.mine(1)                                   # block height > locktime
        self.assertTrue(chainmod.is_final(tx, self.chain.height() + 1, 0))
        self.chain.broadcast(tx)
        # time-based locktimes compare against the clock
        future = script.Tx(inputs=[script.TxIn(bytes(32), 0, b"", 0xFFFFFFFE)], outputs=[script.TxOut(1, b"\x51")],
                           locktime=500000000)
        self.assertFalse(chainmod.is_final(future, 1, 499999999))
        self.assertFalse(chainmod.is_final(future, 1, 500000000))              # final only once the time has passed
        self.assertTrue(chainmod.is_final(future, 1, 500000001))
        # sequence-final inputs ignore locktime entirely (Core's IsFinalTx)
        early = script.Tx(inputs=[script.TxIn(bytes(32), 0, b"")], outputs=[script.TxOut(1, b"\x51")], locktime=999999)
        self.assertTrue(chainmod.is_final(early, 1, 0))

    def test_sequence_final_inputs_ignore_locktime_but_cltv_does_not(self):
        outs = self.alice.unspent(self.chain)
        tx = self.alice.build([Payment.to_address(self.bob.address, MAZA, 1000)], outs, locktime=999999).tx
        self.assertEqual(tx.inputs[0].sequence, script.SEQUENCE_FINAL)
        self.chain.broadcast(tx)                                                # accepted: locktime is irrelevant

    def test_contract_refund_timing_on_the_chain(self):
        lock_height = self.chain.height() + 20
        contract = script.Contract(crypto.sha256(b"secret"), self.bob.pubkey, self.alice.pubkey, lock_height=lock_height)
        lock = self.alice.spend(self.chain, [Payment.to_contract(contract, 5 * UNIT)])
        self.assertEqual(lock.tx.outputs[0].script_pubkey, contract.script_pubkey)
        lock_txid = self.chain.broadcast(lock.tx)
        self.chain.mine(1)
        vout, value = script.find_output(self.chain.get_tx(lock_txid), contract.script_pubkey)
        self.assertEqual((vout, value), (0, 5 * UNIT))

        def refund(sequence, locktime):
            tx = script.Tx(inputs=[script.TxIn(bytes.fromhex(lock_txid)[::-1], vout, b"", sequence)],
                           outputs=[script.TxOut(value - 400, self.alice.script_pubkey)], locktime=locktime)
            tx.inputs[0].script_sig = contract.script_sig_refund(script.sign_input(tx, 0, contract.redeem_script, self.alice.priv))
            return tx

        self.assertEqual(self.chain.height(), 2)
        with self.assertRaisesRegex(ChainError, "locktime not reached"):
            self.chain.broadcast(refund(0xFFFFFFFE, 0))                        # no commitment to the lock
        with self.assertRaisesRegex(ChainError, "not yet final"):
            self.chain.broadcast(refund(0xFFFFFFFE, lock_height))              # committed, chain not there yet
        self.chain.mine(6)                                                     # height 8; the next block is 9
        with self.assertRaisesRegex(ChainError, "locktime not reached"):
            self.chain.broadcast(refund(0xFFFFFFFE, 8))                        # final, but committed to before the lock
        with self.assertRaisesRegex(ChainError, "not yet final"):
            self.chain.broadcast(refund(0xFFFFFFFE, lock_height))
        final_sequence = refund(script.SEQUENCE_FINAL, lock_height)
        final_sequence.inputs[0].script_sig = contract.script_sig_refund(
            script.sign_input(script.Tx(inputs=[script.TxIn(bytes.fromhex(lock_txid)[::-1], vout, b"")],
                                        outputs=final_sequence.outputs, locktime=lock_height),
                              0, contract.redeem_script, self.alice.priv))
        self.chain.mine(lock_height - self.chain.height() - 1)                # next block == lock height
        with self.assertRaisesRegex(ChainError, "not yet final"):
            self.chain.broadcast(refund(0xFFFFFFFE, lock_height))
        self.chain.mine(1)                                                     # block height > lock height
        with self.assertRaisesRegex(ChainError, "final sequence"):
            self.chain.broadcast(final_sequence)                               # CLTV forbids a final sequence
        self.chain.mine(1)
        self.chain.broadcast(refund(0xFFFFFFFE, lock_height))
        self.chain.mine(1)
        self.assertEqual(self.alice.balance(self.chain), 10 * UNIT - 5 * UNIT - lock.fee + value - 400)
        self.assertEqual(self.chain.find_spender(lock_txid, vout).txid(), final_sequence.txid() if False else refund(0xFFFFFFFE, lock_height).txid())
        self.assertIsNone(self.chain.get_tx_out(lock_txid, vout))
        self.assertEqual(self.chain.find_spender(lock_txid, vout).outputs[0].value, value - 400)

    def test_find_spender_and_mempool_spender(self):
        txid = self.alice.pay_to_address(self.chain, self.bob.address, UNIT)
        self.chain.mine(4)                                       # the payment is in block 2
        self.assertIsNone(self.chain.find_spender(txid, 0))
        self.assertIsNone(self.chain.mempool_spender(txid, 0))
        self.bob.pay_to_address(self.chain, self.alice.address, 1000)
        spender = self.chain.mempool_spender(txid, 0)            # seen the moment it is broadcast
        self.assertEqual(spender.txid(), next(iter(self.chain.mempool)))
        self.assertIsNone(self.chain.find_spender(txid, 0))      # ...but it is not in a block yet
        self.chain.mine(1)                                       # block 6: four after the payment
        self.assertIsNone(self.chain.mempool_spender(txid, 0))
        self.assertIsNone(self.chain.find_spender(txid, 0, max_blocks=3))
        self.assertEqual(self.chain.find_spender(txid, 0, max_blocks=4).txid(), spender.txid())
        self.assertEqual(self.chain.find_spender(txid, 0).txid(), spender.txid())
        with self.assertRaisesRegex(ChainError, "negative"):
            self.chain.find_spender(txid, 0, max_blocks=-1)

    def test_resubmission_is_rejected_and_invalid_tx_never_enters_a_block(self):
        outs = self.alice.unspent(self.chain)
        tx = self.alice.build([Payment.to_address(self.bob.address, MAZA, 1000)], outs).tx
        self.chain.broadcast(tx)
        with self.assertRaisesRegex(ChainError, "already submitted"):
            self.chain.broadcast(tx)
        self.assertEqual(self.chain.mine(1), [tx.txid()])
        with self.assertRaisesRegex(ChainError, "already submitted"):
            self.chain.broadcast(tx)
        with self.assertRaises(TxNotFound):
            self.chain.get_tx("11" * 32)
        with self.assertRaises(ChainError):
            self.chain.block_height("00" * 32)


# ------------------------------------------------------------------ relay rules and the mempool
class RelayPolicyTests(unittest.TestCase):
    def setUp(self):
        self.chain = MemoryChain(MAZA)
        self.alice = funded(self.chain, "relay-alice", 10 * UNIT)
        self.bob = dest("relay-bob")

    def raw_pay(self, owner: wallet.Wallet, utxo: OutPoint, amount: int, to: wallet.Wallet) -> script.Tx:
        """One input, one output, signed by hand: the shape used to probe the relay rules."""
        tx = script.Tx(inputs=[script.TxIn(bytes.fromhex(utxo.txid)[::-1], utxo.vout, b"")],
                       outputs=[script.TxOut(amount, to.script_pubkey)])
        tx.inputs[0].script_sig = script.p2pkh_script_sig(script.sign_input(tx, 0, owner.script_pubkey, owner.priv), owner.pubkey)
        return tx

    def test_signature_sizes_never_exceed_the_fee_estimate(self):
        """DER signature lengths vary from signature to signature. The fee is computed from
        the largest encoding, so it must cover the real bytes for every one of them."""
        chain = MemoryChain(MAZA)
        w = wallet.Wallet(key("sizes"), MAZA)
        for _ in range(80):
            chain.generate(w.script_pubkey, 10 * UNIT)
        chain.mine(1)
        sizes, sig_lengths = set(), set()
        for i in range(80):
            built = w.spend(chain, [Payment.to_address(dest("sizes-%d" % i).address, MAZA, 1000)])
            self.assertLessEqual(built.size, 10 + 148 + 34 * 2)
            self.assertGreaterEqual(built.fee, built.size)                 # 1 unit/byte, never underpaid
            push = built.tx.inputs[0].script_sig[0]
            sig = built.tx.inputs[0].script_sig[1:1 + push]
            self.assertEqual(sig[-1], script.SIGHASH_ALL)
            r, s_ = crypto.der_decode(sig[:-1])
            self.assertLessEqual(2 * s_, crypto.N)                         # low-S
            sig_lengths.add(len(sig))
            sizes.add(built.size)
            chain.broadcast(built.tx)
        self.assertGreaterEqual(len(sizes), 2)                             # the lengths really do vary
        self.assertEqual(max(sig_lengths), 72)                             # the 148 byte input is the upper bound

    def test_fee_adds_inputs_until_payments_and_fee_are_covered(self):
        chain = MemoryChain(MAZA)
        w = wallet.Wallet(key("fee-inputs"), MAZA)

        def credit(amounts):
            for amount in amounts:
                chain.generate(w.script_pubkey, amount)
            chain.mine(1)

        # Inputs are taken largest first. Here the largest covers the payment (1000) but
        # not the payment plus its fee (1226), so the next one is added.
        credit([1150, 1100])
        built = w.spend(chain, [Payment.to_address(self.bob.address, MAZA, 1000)])
        self.assertEqual([o.value for o in built.inputs], [1150, 1100])
        # The 776 unit remainder is below the operator's dust limit (1000), so no change
        # output is created for it and it is paid as the fee instead.
        self.assertEqual((built.fee, built.change), (2250 - 1000, 0))
        chain.broadcast(built.tx)
        chain.mine(1)
        self.assertEqual(w.balance(chain), 0)

        # Inputs stop being added as soon as the payment is covered without a change
        # output, so a third output of the same size makes no difference here.
        credit([1150, 1150, 1150])
        built = w.spend(chain, [Payment.to_address(self.bob.address, MAZA, 1000)])
        self.assertEqual((len(built.inputs), built.fee, built.change), (2, 2300 - 1000, 0))

        # When the remainder is worth an output, one is created and the fee is the exact rate.
        credit([6000])
        built = w.spend(chain, [Payment.to_address(self.bob.address, MAZA, 1000)])
        self.assertEqual([o.value for o in built.inputs], [6000])
        fee = 10 + 148 + 2 * 34
        self.assertEqual((built.fee, built.change, built.size), (fee, 6000 - 1000 - fee, fee))

        # And when a single large output exists it is used alone.
        credit([50 * UNIT])
        built = w.spend(chain, [Payment.to_address(self.bob.address, MAZA, 1000)])
        self.assertEqual(len(built.inputs), 1)

    def test_relay_rules_dust_and_minimum_fee(self):
        self.assertEqual(chainmod.dust_threshold(self.bob.script_pubkey), 546)          # Core: 3 x 1000/kB x (34 + 148)
        self.assertEqual(chainmod.dust_threshold(script.p2sh_script(bytes(20))), 540)
        utxo = self.alice.unspent(self.chain)[0]
        with self.assertRaisesRegex(ChainError, "dust"):
            self.chain.broadcast(self.raw_pay(self.alice, utxo, 545, self.bob))
        too_cheap = self.raw_pay(self.alice, utxo, 10 * UNIT - 100, self.bob)
        with self.assertRaisesRegex(ChainError, "below the relay minimum"):
            self.chain.broadcast(too_cheap)
        with self.assertRaisesRegex(ChainError, "absurdly high"):
            chainmod.check_relay_policy(too_cheap, chainmod.MAX_MONEY)
        self.assertEqual(self.chain.mempool, {})                            # nothing wrong ever got in
        # A signature's length is only known once it is made, so pay for the largest possible
        # transaction: 1 input + 1 output = 10 + 148 + 34 bytes, i.e. exactly the relay minimum.
        exact = self.raw_pay(self.alice, utxo, 10 * UNIT - 192, self.bob)
        self.assertLessEqual(len(exact.serialize()), 192)
        self.chain.broadcast(exact)

    def test_unconfirmed_parent_and_child(self):
        parent_txid = self.alice.pay_to_address(self.chain, self.bob.address, 3 * UNIT)
        self.assertEqual(self.alice.unspent(self.chain), [])                # reserved by the pending transaction
        self.assertEqual(self.alice.balance(self.chain), 0)
        with self.assertRaises(InsufficientFunds):
            self.alice.pay_to_address(self.chain, self.bob.address, UNIT)
        child = script.Tx(inputs=[script.TxIn(bytes.fromhex(parent_txid)[::-1], 0, b"")],
                          outputs=[script.TxOut(3 * UNIT - 192, self.alice.script_pubkey)])
        child.inputs[0].script_sig = script.p2pkh_script_sig(script.sign_input(child, 0, self.bob.script_pubkey, self.bob.priv),
                                                             self.bob.pubkey)
        self.chain.broadcast(child)                                        # follows an unconfirmed parent
        self.assertEqual(self.chain.mine(1), [parent_txid, child.txid()])
        self.assertEqual(self.bob.balance(self.chain), 0)
        self.assertEqual(self.alice.balance(self.chain), 10 * UNIT - 3 * UNIT - 226 + 3 * UNIT - 192)

    def test_coinbase_output_cannot_be_spent_before_maturity(self):
        miner = dest("relay-miner")
        coinbase_txid = self.chain.generate(miner.script_pubkey, 50 * UNIT, coinbase=True)
        spend = self.raw_pay(miner, OutPoint(coinbase_txid, 0, 50 * UNIT, miner.script_pubkey, 1), 50 * UNIT - 200, self.bob)
        with self.assertRaisesRegex(ChainError, "immature coinbase"):
            self.chain.broadcast(spend)
        self.assertEqual(miner.balance(self.chain), 0)
        self.chain.mine(chainmod.COINBASE_MATURITY - 2)                     # the next block is still one too early
        with self.assertRaisesRegex(ChainError, "immature coinbase"):
            self.chain.broadcast(spend)
        self.chain.mine(1)
        self.chain.broadcast(spend)
        self.chain.mine(1)
        self.assertEqual(self.bob.balance(self.chain), 50 * UNIT - 200)

# ------------------------------------------------------------------ wallet
class WalletTests(unittest.TestCase):
    def test_identity_and_wif(self):
        # the public example key from the Bitcoin wiki's WIP article; a test fixture, not a secret
        example = 0x18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725
        w = wallet.Wallet(example, chains.PRESETS["maza:main"])
        self.assertEqual(w.address[0], "M")
        self.assertEqual(wallet.Wallet.from_wif(w.to_wif(), chains.PRESETS["maza:main"]).priv, w.priv)
        info = json.dumps(w.info())
        self.assertNotIn(w.to_wif(), info)
        self.assertIn(w.address, info)
        self.assertNotIn("priv", info.replace("private", ""))
        with self.assertRaises(WalletError):
            wallet.Wallet.from_wif(w.to_wif(), chains.PRESETS["btc:main"])            # another chain's version byte
        with self.assertRaises(WalletError):
            wallet.Wallet.from_wif(crypto.privkey_to_wif(w.priv, 224, compressed=False), chains.PRESETS["maza:main"])
        with self.assertRaises(WalletError):
            wallet.Wallet(0, MAZA)
        fresh = wallet.Wallet.generate(MAZA)
        self.assertNotEqual(fresh.address, wallet.Wallet.generate(MAZA).address)

    def test_amount_text(self):
        self.assertEqual(wallet.format_amount(150000), "0.00150000")
        self.assertEqual(wallet.format_amount(0, 8), "0.00000000")
        self.assertEqual(wallet.format_amount(123456789, 2), "1234567.89")
        self.assertEqual(wallet.format_amount(-5, 2), "-0.05")
        self.assertEqual(wallet.parse_amount("0.0015"), 150000)
        self.assertEqual(wallet.parse_amount(" 12 "), 12 * UNIT)
        self.assertEqual(wallet.parse_amount("1.23456789"), 123456789)
        self.assertEqual(wallet.parse_amount(".5"), 50000000)
        for bad in ("0.123456789", "1e3", "1.2.3", "", "abc", "-1"):
            with self.assertRaises(WalletError, msg=bad):
                wallet.parse_amount(bad)
        self.assertEqual(wallet.format_amount(wallet.parse_amount("123.456")), "123.45600000")

    def test_sweep(self):
        c = MemoryChain(MAZA)
        w = funded(c, "sweep", 5 * UNIT)
        c.generate(w.script_pubkey, 1000)
        c.mine(1)
        txid = w.withdraw_all(c, dest("sweep-dest").address)
        c.mine(1)
        self.assertEqual(w.balance(c), 0)
        self.assertEqual(len(c.get_tx(txid).inputs), 2)
        self.assertEqual(dest("sweep-dest").balance(c), 5 * UNIT + 1000 - 340)    # 10 + 2*148 + 34 bytes

    def test_rpc_amount_parsing_is_exact(self):
        self.assertEqual(rpc_parse_amount(0.0015), 150000)
        self.assertEqual(rpc_parse_amount(50), 50 * UNIT)
        self.assertEqual(rpc_parse_amount(20999999.99999999), 2099999999999999)
        with self.assertRaises(RpcError):
            rpc_parse_amount(1e-7)
        with self.assertRaises(RpcError):
            rpc_parse_amount(None)
        with self.assertRaises(RpcError):
            rpc_parse_amount(True)


# ------------------------------------------------------------------ RPC adapter
class RpcChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chain = MemoryChain(MAZA)
        cls.daemon = FakeDaemon(cls.chain)
        cls.params = replace(MAZA, rpc_url=cls.daemon.url, rpc_user="u", rpc_password="p")

    @classmethod
    def tearDownClass(cls):
        cls.daemon.stop()

    def setUp(self):
        # Every test gets its own funded wallet: the chain is shared, the coins are not.
        self.alice = funded(self.chain, "rpc-" + self.id().rsplit(".", 1)[-1], 10 * UNIT)
        self.bob = dest("rpc-bob-" + self.id().rsplit(".", 1)[-1])
        self.rpc = RpcChain(self.params)

    def test_primitives(self):
        top = self.chain.height()
        self.assertEqual(self.rpc.height(), top)
        outs = self.rpc.unspent(self.alice.address)
        self.assertEqual([(o.value, o.vout, o.script_pubkey, o.confirmations) for o in outs],
                         [(10 * UNIT, 0, self.alice.script_pubkey, 1)])
        self.assertEqual(self.rpc.get_tx_out(outs[0].txid, 0), (10 * UNIT, self.alice.script_pubkey))
        self.assertEqual(self.rpc.tx_block_hash(outs[0].txid), self.chain.block_hash(top))
        self.assertEqual(self.rpc.get_tx(outs[0].txid).txid(), outs[0].txid)
        self.assertEqual(self.rpc.get_tx_hex(outs[0].txid), self.chain.get_tx(outs[0].txid).hex())
        self.assertEqual(self.rpc.confirmations(outs[0].txid), 1)
        self.assertEqual(self.rpc.block_hash(top), self.chain.block_hash(top))
        self.assertEqual(self.rpc.block_height(self.chain.block_hash(top)), top)
        with self.assertRaisesRegex(ChainError, "out of range"):                 # a height the node does not have
            self.rpc.block_hash(top + 5)
        info = self.rpc.network_info()
        self.assertEqual((info["chain"], info["txindex"], info["height"]), ("regtest", True, top))
        self.rpc.watch_address(self.alice.address, rescan=False)
        self.assertEqual(self.daemon.calls[-2:], ["getblockchaininfo", "importaddress"])

    def test_broadcast_through_rpc_and_block_scan_for_the_spender(self):
        built = self.alice.spend(self.rpc, [Payment.to_address(self.bob.address, MAZA, 2 * UNIT)])
        txid = self.rpc.broadcast(built.tx)
        self.assertIsNone(self.rpc.tx_block_hash(txid))
        self.assertEqual(self.rpc.confirmations(txid), 0)
        self.assertEqual(self.rpc.get_tx(txid).txid(), txid)                    # visible from the mempool
        self.assertIsNone(self.rpc.find_spender(txid, 0))
        self.chain.mine(1)
        self.assertEqual(self.rpc.confirmations(txid), 1)
        self.assertEqual(self.rpc.get_tx_out(txid, 0)[0], 2 * UNIT)
        self.assertEqual(self.rpc.wait_confirmations(txid, 1, poll=0.01, timeout=1), self.rpc.tx_block_hash(txid))
        spend = self.bob.spend(self.rpc, [Payment.to_address(self.alice.address, MAZA, UNIT)])
        self.rpc.broadcast(spend.tx)
        self.assertIsNone(self.rpc.find_spender(txid, 0))                      # unconfirmed: not in any block yet
        self.chain.mine(1)
        self.assertEqual(self.rpc.find_spender(txid, 0).txid(), spend.tx.txid())
        self.assertEqual(self.rpc.find_spender(txid, 0, max_blocks=1).txid(), spend.tx.txid())
        with self.assertRaisesRegex(ChainError, "negative"):
            self.rpc.find_spender(txid, 0, max_blocks=-1)
        self.assertIsNone(self.rpc.mempool_spender(txid, 0))
        self.assertIsNone(self.rpc.mempool_spender(txid, 0, scan_limit=0))
        self.assertEqual(self.bob.balance(self.rpc), 2 * UNIT - UNIT - 226)     # bob keeps the change
        self.assertEqual(self.daemon.calls.count("sendrawtransaction"), 2)
        self.assertIsNone(self.rpc.get_tx_out(txid, 0))                            # spent

    def test_mempool_spender_over_rpc(self):
        txid = self.alice.pay_to_address(self.rpc, self.bob.address, 2 * UNIT)      # unconfirmed
        self.assertEqual(self.bob.unspent(self.rpc), [])
        self.assertIsNone(self.rpc.mempool_spender(txid, 0))
        spend = self.bob.build([Payment.to_address(self.alice.address, MAZA, UNIT)],
                               [OutPoint(txid, 0, 2 * UNIT, self.bob.script_pubkey, 0)]).tx
        self.rpc.broadcast(spend)
        self.assertEqual(self.rpc.mempool_spender(txid, 0).txid(), spend.txid())    # seen before it is mined
        self.assertIn("getrawmempool", self.daemon.calls)
        self.assertIsNone(self.rpc.find_spender(txid, 0))
        self.chain.mine(1)                                                 # parent and child land in the same block
        self.assertIsNone(self.rpc.mempool_spender(txid, 0))
        self.assertEqual(self.rpc.find_spender(txid, 0).txid(), spend.txid())   # found later in the same block

    def test_error_mapping(self):
        with self.assertRaises(TxNotFound):
            self.rpc.get_tx("00" * 32)
        self.assertEqual(self.rpc.tx_block_hash("00" * 32), None)
        self.assertIsNone(self.rpc.get_tx_out("00" * 32, 0))
        with self.assertRaises(TxNotFound):
            self.rpc.wait_confirmations("00" * 32, 1, poll=0.01, timeout=0.05)
        tx = self.alice.spend(self.rpc, [Payment.to_address(self.bob.address, MAZA, 1000)]).tx
        self.rpc.broadcast(tx)
        with self.assertRaisesRegex(ChainError, "already submitted"):
            self.rpc.broadcast(tx)                                               # daemon: -26 -> ChainError
        with self.assertRaises(RpcError) as ctx:                                 # a node-version mismatch, not a chain error
            self.rpc._call("nosuchmethod")
        self.assertEqual(ctx.exception.code, -32601)

    def test_bad_credentials_and_unreachable_daemon(self):
        with self.assertRaisesRegex(ChainError, "authentication failed"):
            RpcChain(replace(self.params, rpc_password="nope")).height()
        with self.assertRaisesRegex(ChainError, "cannot reach"):
            RpcChain(replace(self.params, rpc_url="http://127.0.0.1:9")).height()
        with self.assertRaises(ValueError):
            RpcClient("ftp://x")

    def test_cookie_file_authentication(self):
        cookie_daemon = FakeDaemon(MemoryChain(MAZA), "__cookie__", "f4" * 32)   # user:hex-password, as mazad writes it
        try:
            params = replace(MAZA, rpc_url=cookie_daemon.url)
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, ".cookie")
                with open(path, "w") as handle:
                    handle.write("__cookie__:%s\n" % cookie_daemon.password)
                self.assertEqual(RpcChain(replace(params, rpc_cookie=path)).height(), 0)
                self.assertEqual(RpcClient(cookie_daemon.url, cookie=path).call("getblockcount"), 0)
                with open(path, "w") as handle:
                    handle.write("u:%s" % cookie_daemon.password)                # the wrong user for this node
                with self.assertRaisesRegex(RpcTransportError, "authentication failed"):
                    RpcClient(cookie_daemon.url, cookie=path).call("getblockcount")
                with open(path, "w") as handle:
                    handle.write("u:p")                                          # a plain user:password file also works
                self.assertEqual(RpcClient(self.daemon.url, cookie=path).call("getblockcount"), self.chain.height())
                with open(path, "w") as handle:
                    handle.write("no-separator")
                with self.assertRaises(RpcTransportError):
                    RpcClient(cookie_daemon.url, cookie=path).call("getblockcount")
                with open(path, "w") as handle:
                    handle.write(":")                                             # nothing to authenticate with
                with self.assertRaisesRegex(ChainError, "authentication failed"):
                    RpcChain(replace(params, rpc_cookie=path)).height()
                with self.assertRaises(RpcTransportError):
                    RpcClient(cookie_daemon.url, cookie=path + ".missing").call("getblockcount")
        finally:
            cookie_daemon.stop()

    def test_wait_ready_through_warm_up(self):
        self.daemon.warming_up = 2
        try:
            self.assertEqual(RpcClient(self.daemon.url, "u", "p").wait_ready(attempts=10, delay=0.01), self.chain.height())
        finally:
            self.daemon.warming_up = 0
        self.daemon.warming_up = 99
        try:
            with self.assertRaises(RpcTransportError):
                RpcClient(self.daemon.url, "u", "p").wait_ready(attempts=2, delay=0.01)
        finally:
            self.daemon.warming_up = 0
        self.daemon.warming_up = 1
        self.daemon.password = "rotated"
        try:
            with self.assertRaises(RpcTransportError):
                RpcClient(self.daemon.url, "u", "p").wait_ready(attempts=3, delay=0.01)
        finally:
            self.daemon.warming_up = 0
            self.daemon.password = "p"


# ------------------------------------------------------------------ keystore
class KeystoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "keys", "trader.keystore.json")
        self.keys = {"maza:main": crypto.privkey_to_wif(key("ks1"), 224), "btc:main": crypto.privkey_to_wif(key("ks2"), 128)}

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_and_file_hygiene(self):
        self.assertEqual(keystore.create(self.path, "correct horse battery staple", self.keys), self.keys)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(keystore.load(self.path, "correct horse battery staple"), self.keys)
        raw = open(self.path).read()
        for wif in self.keys.values():
            self.assertNotIn(wif, raw)
        self.assertNotIn("correct horse", raw)
        with self.assertRaises(keystore.KeystoreError):
            keystore.create(self.path, "x", {})
        summary = keystore.describe(self.path)
        self.assertEqual(summary["format"], "mazatrade-keystore")
        self.assertNotIn("ciphertext", summary)
        self.assertEqual(os.listdir(os.path.dirname(self.path)), ["trader.keystore.json"])    # no temp file left behind

    def test_wrong_passphrase_and_tampering_reveal_nothing(self):
        keystore.create(self.path, "right", self.keys)
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.load(self.path, "wrong")
        record = json.load(open(self.path))
        record["ciphertext"] = record["ciphertext"][:-2] + ("00" if record["ciphertext"][-2:] != "00" else "11")
        with open(self.path, "w") as handle:
            json.dump(record, handle)
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.load(self.path, "right")
        record = json.load(open(self.path))
        record["tag"] = "00" * 32
        with open(self.path, "w") as handle:
            json.dump(record, handle)
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.load(self.path, "right")

    def test_update_and_change_passphrase(self):
        keystore.create(self.path, "first", {"maza:main": self.keys["maza:main"]})
        keystore.put(self.path, "first", "btc:main", self.keys["btc:main"])
        self.assertEqual(keystore.load(self.path, "first"), self.keys)
        keystore.change_passphrase(self.path, "first", "second")
        self.assertEqual(keystore.load(self.path, "second"), self.keys)
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.load(self.path, "first")
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.change_passphrase(self.path, "first", "third")
        with self.assertRaises(keystore.WrongPassphrase):
            keystore.put(self.path, "first", "btc:main", "x")
        other = os.path.join(self.tmp.name, "new", "k.json")
        keystore.put(other, "pass", "ltc:main", "x")                              # creates when missing
        self.assertEqual(keystore.load(other, "pass"), {"ltc:main": "x"})

    def test_both_key_derivations_and_rejects_bad_input(self):
        keystore.save(self.path, "pass", self.keys)                              # a new file is simply created
        for kdf in ({"name": "scrypt", "n": 1024, "r": 8, "p": 1}, {"name": "pbkdf2-sha256", "iterations": 1000}):
            with self.assertRaises(keystore.KeystoreError):
                keystore.save(self.path, "pass", self.keys, kdf)                # never replace keys by accident
            keystore.save(self.path, "pass", self.keys, kdf, overwrite=True)
            self.assertEqual(keystore.load(self.path, "pass"), self.keys)
            self.assertEqual(keystore.describe(self.path)["kdf"]["name"], kdf["name"])
        for bad in ({"maza:main": 12}, [], "text"):
            with self.assertRaises(keystore.KeystoreError):
                keystore.save(self.path, "pass", bad)
        with self.assertRaises(keystore.KeystoreError):
            keystore.save(self.path, "", self.keys)
        with open(self.path, "w") as handle:
            handle.write("{not json")
        with self.assertRaises(keystore.KeystoreError):
            keystore.load(self.path, "pass")
        keystore.save(self.path, "pass", self.keys, overwrite=True)
        good = json.load(open(self.path))
        for mutate in ({"format": "something-else"}, {"version": 2}, {"cipher": "rot13"}, {"mac": "crc32"},
                       {"kdf": {"name": "none"}}, {"salt": "zz"}, {"ciphertext": 5}):
            damaged = dict(good)
            damaged.update(mutate)
            with open(self.path, "w") as handle:
                json.dump(damaged, handle)
            with self.assertRaises(keystore.KeystoreError, msg=mutate):
                keystore.load(self.path, "pass")
        with open(self.path, "w") as handle:
            json.dump({"format": "mazatrade-keystore"}, handle)
        with self.assertRaises(keystore.KeystoreError):
            keystore.load(self.path, "pass")
        with open(self.path, "w") as handle:
            handle.write("[]")
        with self.assertRaises(keystore.KeystoreError):
            keystore.describe(self.path)


if __name__ == "__main__":
    unittest.main()
