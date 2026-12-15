"""Single-key wallet for one asset. Standard library only.

The wallet holds one private key, receives at its P2PKH address and spends
with signatures made locally. Keys never leave the process (or the device the
process runs on); the chain adapter is only asked for UTXOs and to broadcast.

Transaction building is deliberately conservative:
- inputs are this address's confirmed P2PKH outputs, largest first;
- the fee is computed from the exact size the signed transaction will have;
- the change goes back to the same address, and is dropped only if it would
  cost more than it is worth.
"""
import math
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from . import crypto, script
from .chain import Chain, OutPoint
from .chains import ChainParams

# Largest serialized size of a P2PKH input with a canonical (DER, low-S) signature:
# 36 (outpoint) + 1 + 107 (scriptSig: a <=73 byte signature push and a 34 byte pubkey push) + 4.
# Real inputs are at most 2 bytes shorter. Fees are computed from this upper bound.
P2PKH_INPUT_BYTES = 148      # 36 outpoint + 1 length + 107 scriptSig (72-byte sig, 33-byte key) + 4 sequence
P2PKH_OUTPUT_BYTES = 34


class WalletError(RuntimeError):
    pass


class InsufficientFunds(WalletError):
    def __init__(self, needed: int, available: int):
        super().__init__("need %d units, wallet has %d" % (needed, available))
        self.needed = needed
        self.available = available


@dataclass
class Payment:
    script_pubkey: bytes
    value: int
    label: str = ""

    @classmethod
    def to_address(cls, address: str, params: ChainParams, value: int, label: str = "") -> "Payment":
        return cls(script.p2pkh_script(crypto.address_to_pubkey_hash(address, params.pubkey_version)), value, label)

    @classmethod
    def to_contract(cls, contract: script.Contract, value: int, label: str = "contract") -> "Payment":
        return cls(contract.script_pubkey, value, label)


@dataclass
class BuiltTx:
    tx: script.Tx
    fee: int
    inputs: List[OutPoint]
    change: int
    size: int


class Wallet:
    def __init__(self, priv: int, params: ChainParams, label: str = ""):
        if not 1 <= priv < crypto.N:
            raise WalletError("private key out of range")
        self.priv = priv
        self.params = params
        self.label = label
        self.pubkey = crypto.encode_pubkey(crypto.privkey_to_pubkey(priv), compressed=True)
        self.pubkey_hash = crypto.hash160(self.pubkey)
        self.script_pubkey = script.p2pkh_script(self.pubkey_hash)
        self.address = crypto.base58check_encode(bytes([params.pubkey_version]) + self.pubkey_hash)

    # ---------------------------------------------------------------- keys
    @classmethod
    def generate(cls, params: ChainParams, label: str = "") -> "Wallet":
        return cls(crypto.random_privkey(), params, label)

    @classmethod
    def from_wif(cls, wif: str, params: ChainParams, label: str = "") -> "Wallet":
        try:
            priv, compressed = crypto.wif_to_privkey(wif, params.wif_version)
        except ValueError as exc:
            raise WalletError("not a %s private key: %s" % (params.ticker, exc)) from None
        if not compressed:
            raise WalletError("only compressed keys are supported")
        return cls(priv, params, label)

    def to_wif(self) -> str:
        return crypto.privkey_to_wif(self.priv, self.params.wif_version, compressed=True)

    def info(self) -> dict:
        return {"asset": self.params.id, "address": self.address, "label": self.label, "public_key": self.pubkey.hex()}

    # ------------------------------------------------------------- building
    def unspent(self, chain: Chain) -> List[OutPoint]:
        return chain.unspent(self.address)

    def balance(self, chain: Chain) -> int:
        return sum(o.value for o in self.unspent(chain))

    @staticmethod
    def _candidates(utxos: Sequence[OutPoint]) -> List[OutPoint]:
        """This wallet's plain P2PKH outputs, largest first (fewer inputs, smaller
        transaction) and in a deterministic order."""
        return [o for o in sorted(utxos, key=lambda o: (-o.value, o.outpoint))
                if o.script_pubkey[:2] == bytes([script.OP_DUP, script.OP_HASH160]) and len(o.script_pubkey) == 25]

    def build(self, payments: Sequence[Payment], utxos: Sequence[OutPoint], fee_per_byte: Optional[int] = None,
              locktime: int = 0, sequence: int = script.SEQUENCE_FINAL) -> BuiltTx:
        """Create a signed transaction paying ``payments`` from ``utxos``.

        Every output is at least the dust limit and the fee covers at least
        ``fee_per_byte`` for the transaction's real serialized size: it is
        computed from the largest encoding a P2PKH input can have and then
        checked against the signed bytes (so it may be a couple of units per
        input above the requested rate, never below it).
        """
        if not payments:
            raise WalletError("nothing to pay")
        if any(p.value < 0 for p in payments):
            raise WalletError("negative payment")
        rate = self.params.fee_per_byte if fee_per_byte is None else fee_per_byte
        if rate <= 0:
            raise WalletError("fee rate must be positive")
        dust_limit = max(self.params.dust, rate * P2PKH_OUTPUT_BYTES)
        needed = sum(p.value for p in payments)
        if any(p.value < dust_limit for p in payments):
            raise WalletError("payments must be at least %d units (dust limit)" % dust_limit)
        outputs = [script.TxOut(p.value, p.script_pubkey) for p in payments]
        out_bytes = sum(8 + len(script._varint(len(o.script_pubkey))) + len(o.script_pubkey) for o in outputs)

        candidates = self._candidates(utxos)
        picked: List[OutPoint] = []
        total = 0
        change_minimum = max(dust_limit, rate * P2PKH_OUTPUT_BYTES)

        def size(with_change: bool) -> int:
            return 10 + len(picked) * P2PKH_INPUT_BYTES + out_bytes + (P2PKH_OUTPUT_BYTES if with_change else 0)

        # Add inputs until they cover the payments, the fee and a worthwhile change output.
        fee = change = 0
        while True:
            if picked:
                fee = math.ceil(size(True) * rate)
                change = total - needed - fee
                if change >= change_minimum:
                    break
                fee_without = math.ceil(size(False) * rate)
                if total - needed >= fee_without:
                    fee, change = total - needed, 0              # no change: the remainder is the fee
                    break
            if len(picked) == len(candidates):
                raise InsufficientFunds(needed + math.ceil(size(True) * rate), total)
            picked.append(candidates[len(picked)])
            total += picked[-1].value
        if change:
            outputs.append(script.TxOut(change, self.script_pubkey))
        tx = script.Tx(version=2,
                       inputs=[script.TxIn(bytes.fromhex(o.txid)[::-1], o.vout, b"", sequence) for o in picked],
                       outputs=outputs, locktime=locktime)
        self.sign(tx, picked)
        actual = len(tx.serialize())
        if total - needed - change < math.ceil(actual * rate):
            # The fee was computed from the largest input encoding, so this can only
            # happen if the signing code changed; refuse rather than underpay.
            raise WalletError("fee %d is below the requested rate for %d bytes" % (total - needed - change, actual))
        return BuiltTx(tx, total - needed - change, picked, change, actual)

    def sign(self, tx: script.Tx, utxos: Sequence[OutPoint]) -> script.Tx:
        """Fill in P2PKH scriptSigs for every input, using ``utxos`` for the script codes."""
        codes = {(o.txid, o.vout): o.script_pubkey for o in utxos}
        for txin in tx.inputs:
            code = codes.get((txin.txid_hex, txin.prev_vout))
            if code != self.script_pubkey:
                raise WalletError("input %s:%d is not one of this wallet's P2PKH outputs"
                                  % (txin.txid_hex[:16], txin.prev_vout))
        for index, txin in enumerate(tx.inputs):
            der = script.sign_input(tx, index, self.script_pubkey, self.priv)
            txin.script_sig = script.p2pkh_script_sig(der, self.pubkey)
        return tx

    # -------------------------------------------------------------- sending
    def spend(self, chain: Chain, payments: Sequence[Payment], fee_per_byte: Optional[int] = None,
              utxos: Optional[Sequence[OutPoint]] = None, locktime: int = 0, sequence: int = script.SEQUENCE_FINAL) -> BuiltTx:
        return self.build(payments, self.unspent(chain) if utxos is None else utxos, fee_per_byte, locktime, sequence)

    def send(self, chain: Chain, payments: Sequence[Payment], fee_per_byte: Optional[int] = None) -> str:
        return chain.broadcast(self.spend(chain, payments, fee_per_byte).tx)

    def pay_to_address(self, chain: Chain, address: str, value: int, fee_per_byte: Optional[int] = None) -> str:
        return self.send(chain, [Payment.to_address(address, self.params, value)], fee_per_byte)

    def deposit_address(self) -> str:
        return self.address

    def withdraw_all(self, chain: Chain, address: str, fee_per_byte: Optional[int] = None) -> str:
        """Sweep every spendable output to ``address`` (fee included)."""
        utxos = self.unspent(chain)
        if not utxos:
            raise InsufficientFunds(0, 0)
        target = script.p2pkh_script(crypto.address_to_pubkey_hash(address, self.params.pubkey_version))
        rate = self.params.fee_per_byte if fee_per_byte is None else fee_per_byte
        total = sum(o.value for o in utxos)
        fee = math.ceil((10 + len(utxos) * P2PKH_INPUT_BYTES + 8 + 1 + len(target)) * rate)
        if total - fee < max(self.params.dust, 0):
            raise InsufficientFunds(fee, total)
        tx = script.Tx(version=2, inputs=[script.TxIn(bytes.fromhex(o.txid)[::-1], o.vout, b"") for o in utxos],
                       outputs=[script.TxOut(total - fee, target)])
        self.sign(tx, utxos)
        if fee < math.ceil(len(tx.serialize()) * rate):
            raise WalletError("fee %d is below the requested rate for %d bytes" % (fee, len(tx.serialize())))
        return chain.broadcast(tx)


def format_amount(units: int, decimals: int = 8) -> str:
    """Fixed-point text without float rounding (e.g. 150000 -> "0.00150000")."""
    sign = "-" if units < 0 else ""
    units = abs(units)
    scale = 10 ** decimals
    return "%s%d.%0*d" % (sign, units // scale, decimals, units % scale) if decimals else "%s%d" % (sign, units)


def parse_amount(text: str, decimals: int = 8) -> int:
    """Exact text -> integer units; rejects more precision than the chain has."""
    text = text.strip()
    if not text or any(c not in "0123456789." for c in text) or text.count(".") > 1:
        raise WalletError("not a number: %r" % text)
    whole, _, frac = text.partition(".")
    if len(frac) > decimals:
        raise WalletError("more than %d decimal places: %r" % (decimals, text))
    return int(whole or 0) * 10 ** decimals + int((frac + "0" * decimals)[:decimals] or 0)
