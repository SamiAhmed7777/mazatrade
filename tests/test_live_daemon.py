"""End-to-end against a real MazaCoin daemon (mazad, regtest).

Here MazaCore's own consensus code is the judge of every transaction this
library builds: wallet payments and the swap contract's lock, redeem and refund
paths, sent through the real JSON-RPC interface.

A mazad binary is needed, so the class is skipped unless one is configured:

    MAZATRADE_TEST_MAZAD=/path/to/mazad python3 -m unittest tests.test_live_daemon

The daemon runs a private regtest chain in a temporary data directory, talks to
no network (``-listen=0 -connect=0``) and is stopped afterwards.
"""
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from dataclasses import replace

from mazatrade import chains, crypto, script
from mazatrade.chain import ChainError, RpcChain
from mazatrade.rpc import RpcClient
from mazatrade.wallet import Payment, Wallet

MAZAD = os.environ.get("MAZATRADE_TEST_MAZAD", "")
MAZA = chains.PRESETS["maza:regtest"]
UNIT = MAZA.units
USER = "mazatrade"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def key(seed: str) -> int:
    return int.from_bytes(crypto.sha256(b"live:" + seed.encode()), "big") % crypto.N


@unittest.skipUnless(MAZAD, "set MAZATRADE_TEST_MAZAD to a mazad binary to run the live daemon tests")
class LiveDaemonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="mazatrade-live-", dir=os.environ.get("TMPDIR") or None)
        cls.port = free_port()
        cls.password = crypto.random_privkey().to_bytes(32, "big")[:16].hex()
        cls.log = open(os.path.join(cls.work, "mazad.log"), "w")
        cls.daemon = subprocess.Popen(
            [MAZAD, "-regtest", "-datadir=%s" % cls.work, "-txindex=1", "-server", "-listen=0", "-connect=0",
             "-dnsseed=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-rpcport=%d" % cls.port,
             "-rpcuser=%s" % USER, "-rpcpassword=%s" % cls.password,
             "-fallbackfee=0.00001000"],                # 1000 units/kB: the default relay minimum
            stdout=cls.log, stderr=subprocess.STDOUT)
        cls.client = RpcClient("http://127.0.0.1:%d" % cls.port, USER, cls.password)
        cls.params = replace(MAZA, rpc_url="http://127.0.0.1:%d" % cls.port, rpc_user=USER, rpc_password=cls.password)
        cls.rpc = RpcChain(cls.params)
        cls.alice = Wallet(key("alice"), MAZA)
        cls.bob = Wallet(key("bob"), MAZA)
        try:
            cls.client.wait_ready(attempts=200, delay=0.25)
            # CHECKLOCKTIMEVERIFY is height-activated (1351 on regtest). Until then the
            # daemon does not enforce it, and the refund tests would prove nothing.
            cls.client.call("generate", MAZA.cltv_height - cls.rpc.height())
            cls.rpc.watch_address(cls.alice.address, rescan=False)
            cls.rpc.watch_address(cls.bob.address, rescan=False)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "daemon", None) is not None and cls.daemon.poll() is None:
            try:
                cls.client.call("stop")
            except Exception:
                cls.daemon.terminate()
            try:
                cls.daemon.wait(timeout=60)
            except subprocess.TimeoutExpired:
                cls.daemon.kill()
                cls.daemon.wait()
        if getattr(cls, "log", None) is not None:
            cls.log.close()
        # Keep the directory when a test failed or the daemon crashed, so its log can be read.
        keep = os.environ.get("MAZATRADE_TEST_KEEP") or cls.daemon.returncode not in (0, None)
        if getattr(cls, "work", None) is not None and not keep:
            shutil.rmtree(cls.work, ignore_errors=True)
        elif getattr(cls, "work", None) is not None:
            print("\nmazad log kept in %s" % os.path.join(cls.work, "mazad.log"))

    def setUp(self):
        # Independent tests: each starts with a freshly confirmed pile of coins for Alice.
        self.funding_txid = self.client.call("sendtoaddress", self.alice.address, 10)
        self.mine()

    def mine(self, count: int = 1) -> None:
        self.client.call("generate", count)

    def hand_pay(self, owner: Wallet, utxo, amount: int, to: Wallet, sequence: int = script.SEQUENCE_FINAL,
                 locktime: int = 0) -> script.Tx:
        """One input, one output, signed by hand: used to probe the node's rules."""
        tx = script.Tx(version=2, inputs=[script.TxIn.spend(utxo.txid, utxo.vout, b"", sequence)],
                       outputs=[script.TxOut(amount, to.script_pubkey)], locktime=locktime)
        der = script.sign_input(tx, 0, owner.script_pubkey, owner.priv)
        tx.inputs[0].script_sig = script.p2pkh_script_sig(der, owner.pubkey)
        return tx

    def fund_contract(self, lock_ahead: int = 20):
        """Alice locks 5 MAZA into a fresh contract; returns (contract, txid, vout, value, secret)."""
        secret = crypto.sha256(os.urandom(32))
        contract = script.Contract(crypto.sha256(secret), self.bob.pubkey, self.alice.pubkey,
                                   lock_height=self.rpc.height() + lock_ahead)
        txid = self.alice.send(self.rpc, [Payment.to_contract(contract, 5 * UNIT)])
        self.mine()
        vout, value = script.find_output(self.rpc.get_tx(txid), contract.script_pubkey)
        return contract, txid, vout, value, secret

    def contract_spend(self, contract, txid, vout, value, claimant: Wallet, secret=None, locktime: int = 0,
                       sequence: int = 0xFFFFFFFE, fee: int = 400) -> script.Tx:
        """Spend a contract output: with ``secret`` the redeem (hash-lock) path, without it the refund (time-lock) path."""
        tx = script.Tx(version=2, inputs=[script.TxIn.spend(txid, vout, b"", sequence)],
                       outputs=[script.TxOut(value - fee, claimant.script_pubkey)], locktime=locktime)
        der = script.sign_input(tx, 0, contract.redeem_script, claimant.priv)
        if secret is None:
            tx.inputs[0].script_sig = contract.script_sig_refund(der)
        else:
            tx.inputs[0].script_sig = contract.script_sig_redeem(der, secret)
        return tx

    # ------------------------------------------------------------------ the node
    def test_node_is_what_the_framework_assumes(self):
        info = self.rpc.network_info()
        self.assertEqual((info["chain"], info["txindex"], info["pruned"]), ("regtest", True, False))
        softforks = self.client.call("getblockchaininfo")["softforks"]
        self.assertTrue(softforks["cltv"]["active"])                 # enforced since setUpClass
        self.assertTrue(softforks["bip66"]["active"])
        self.assertGreaterEqual(self.rpc.height(), MAZA.cltv_height)
        self.assertEqual(self.rpc.height(), self.client.call("getblockcount"))
        self.assertEqual(crypto.address_to_pubkey_hash(self.alice.address, MAZA.pubkey_version),
                         crypto.hash160(self.alice.pubkey))

    # ------------------------------------------------------------------ wallet
    def test_wallet_payment_is_accepted_by_the_consensus_rules(self):
        built = self.alice.spend(self.rpc, [Payment.to_address(self.bob.address, MAZA, 3 * UNIT)])
        self.assertEqual((built.fee, built.size), (226, built.size))
        txid = self.rpc.broadcast(built.tx)
        self.assertEqual(txid, built.tx.txid())
        self.assertEqual(self.rpc.confirmations(txid), 0)            # in the node's mempool
        self.assertEqual(self.rpc.get_tx_hex(txid), built.tx.hex())  # the node stored exactly these bytes
        self.mine()
        self.assertEqual(self.rpc.confirmations(txid), 1)
        self.assertEqual(self.rpc.get_tx_out(txid, 0), (3 * UNIT, self.bob.script_pubkey))
        self.assertEqual(self.bob.balance(self.rpc), 3 * UNIT)
        self.assertEqual(self.alice.balance(self.rpc), 10 * UNIT - 3 * UNIT - 226)
        self.assertEqual(self.rpc.find_spender(self.funding_txid, 0).txid(), txid)
        self.assertEqual(self.rpc.get_tx(txid).hex(), built.tx.hex())

    def test_unconfirmed_coins_are_not_listed_and_conflicting_spends_are_refused(self):
        txid = self.alice.pay_to_address(self.rpc, self.bob.address, 3 * UNIT)
        self.assertEqual(self.bob.unspent(self.rpc), [])              # Bob's output has no confirmation yet
        with self.assertRaisesRegex(ChainError, "already"):
            self.rpc.broadcast(self.rpc.get_tx(txid))                # the node already has it
        first = self.alice.unspent(self.rpc)                          # reserved while the first spends it
        self.assertEqual(first, [])
        self.mine()

    def test_relay_rules_are_the_nodes(self):
        utxo = self.alice.unspent(self.rpc)[0]
        with self.assertRaisesRegex(ChainError, "dust"):
            self.rpc.broadcast(self.hand_pay(self.alice, utxo, 545, self.bob))
        with self.assertRaisesRegex(ChainError, "minimum|fee"):
            self.rpc.broadcast(self.hand_pay(self.alice, utxo, 10 * UNIT - 100, self.bob))
        # Exactly the relay minimum (192 units for a 1-in/1-out P2PKH payment of at most 192 bytes).
        exact = self.hand_pay(self.alice, utxo, 10 * UNIT - 192, self.bob)
        self.assertLessEqual(len(exact.serialize()), 192)
        self.rpc.broadcast(exact)

    def test_high_s_signature_is_not_relayed(self):
        utxo = self.alice.unspent(self.rpc)[0]
        tx = script.Tx(version=2, inputs=[script.TxIn.spend(utxo.txid, utxo.vout)],
                       outputs=[script.TxOut(1000, self.bob.script_pubkey)])
        r, s = crypto.der_decode(script.sign_input(tx, 0, self.alice.script_pubkey, self.alice.priv))
        tx.inputs[0].script_sig = script.push(crypto._der_encode(r, crypto.N - s) + bytes([script.SIGHASH_ALL])) \
            + script.push(self.alice.pubkey)
        with self.assertRaisesRegex(ChainError, "low-S|non-mandatory|VERIFY"):
            self.rpc.broadcast(tx)

    # ------------------------------------------------------------------ the swap contract
    def test_lock_then_redeem_with_the_secret(self):
        contract, txid, vout, value, secret = self.fund_contract()
        self.assertEqual(self.rpc.get_tx_out(txid, vout), (5 * UNIT, contract.script_pubkey))
        self.assertTrue(script.is_p2sh(contract.script_pubkey))
        self.assertEqual(script.parse_contract(contract.redeem_script), contract)
        before = self.bob.balance(self.rpc)
        redeem = self.contract_spend(contract, txid, vout, value, self.bob, secret=secret)
        redeem_txid = self.rpc.broadcast(redeem)                      # the node accepts the hash-lock path
        self.assertEqual(self.rpc.mempool_spender(txid, vout).txid(), redeem_txid)
        self.mine()
        self.assertEqual(self.rpc.find_spender(txid, vout).txid(), redeem_txid)
        self.assertEqual(self.bob.balance(self.rpc), before + 5 * UNIT - 400)
        self.assertIsNone(self.rpc.get_tx_out(txid, vout))
        # The secret is public in the redeem: anyone watching can recover it from the scriptSig.
        recovered = script.data_pushes(self.rpc.get_tx(redeem_txid).inputs[0].script_sig)
        self.assertIn(secret, recovered)

    def test_redeem_needs_the_secret_and_the_right_key(self):
        contract, txid, vout, value, secret = self.fund_contract()
        # The library will not even build a redeem for a secret that does not match the hash...
        for bad in (crypto.sha256(b"wrong"), secret[:-1] + bytes([secret[-1] ^ 1]), secret + b"\x00"):
            with self.assertRaises(ValueError):
                self.contract_spend(contract, txid, vout, value, self.bob, secret=bad)
        # ...and when the scriptSig is assembled by hand anyway, the node rejects it.
        spend = self.contract_spend(contract, txid, vout, value, self.bob, secret=secret)
        good_sig = script.data_pushes(spend.inputs[0].script_sig)
        for bad in (crypto.sha256(b"wrong"), secret[:-1]):
            spend.inputs[0].script_sig = script.push(good_sig[0]) + script.push(bad) + bytes([script.OP_1]) \
                + script.push(contract.redeem_script)
            with self.assertRaisesRegex(ChainError, "VERIFY|verify"):
                self.rpc.broadcast(spend)
        # Only Bob's key opens the hash-lock branch.
        with self.assertRaises(ChainError):
            self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.alice, secret=secret))
        self.assertEqual(self.rpc.get_tx_out(txid, vout)[0], 5 * UNIT)   # untouched

    def test_refund_only_after_the_lock(self):
        contract, txid, vout, value, _ = self.fund_contract()
        lock = contract.lock_height
        # Too early: the script refuses a locktime below the contract's.
        for locktime in (0, self.rpc.height() + 1):
            with self.assertRaisesRegex(ChainError, "locktime|LOCKTIME|final"):
                self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.alice, locktime=locktime))
        # A final sequence cannot satisfy CHECKLOCKTIMEVERIFY, whatever the locktime says.
        with self.assertRaisesRegex(ChainError, "sequence|LOCKTIME|verify"):
            self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.alice, locktime=lock,
                                                   sequence=script.SEQUENCE_FINAL))
        # Bob cannot use the refund branch: it checks Alice's key.
        with self.assertRaises(ChainError):
            self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.bob, locktime=lock))
        while self.rpc.height() < lock:                              # next block == lock height: still too early
            self.mine(lock - self.rpc.height())
        with self.assertRaisesRegex(ChainError, "locktime|final|LOCKTIME"):
            self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.alice, locktime=lock))
        self.mine()                                                  # now a block above the lock height exists
        before = self.alice.balance(self.rpc)
        refund_txid = self.rpc.broadcast(self.contract_spend(contract, txid, vout, value, self.alice, locktime=lock))
        self.mine()
        self.assertEqual(self.rpc.find_spender(txid, vout).txid(), refund_txid)
        self.assertEqual(self.alice.balance(self.rpc), before + 5 * UNIT - 400)

    def test_locktime_transaction_is_held_until_final(self):
        utxo = self.alice.unspent(self.rpc)[0]
        locktime = self.rpc.height() + 2
        tx = self.hand_pay(self.alice, utxo, 1000, self.bob, sequence=0xFFFFFFFE, locktime=locktime)
        with self.assertRaisesRegex(ChainError, "final|locktime|LOCKTIME"):
            self.rpc.broadcast(tx)
        self.mine()
        with self.assertRaisesRegex(ChainError, "final|locktime|LOCKTIME"):
            self.rpc.broadcast(tx)                                   # next block == locktime
        self.mine()
        self.rpc.broadcast(tx)
        self.mine()
        self.assertEqual(self.rpc.confirmations(tx.txid()), 1)


if __name__ == "__main__":
    unittest.main()
