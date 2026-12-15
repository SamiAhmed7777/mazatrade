"""Chain access: one interface, two implementations.

``Chain`` is what the rest of Mazatrade talks to. It is deliberately small:
height, fetch a transaction, fetch an unspent output, list what an address can
spend, broadcast, and find the transaction that spent a given output.

- ``RpcChain``  - a real daemon (mazad, bitcoind, any Bitcoin Core fork) over JSON-RPC.
- ``MemoryChain`` - an in-memory chain for tests. It is not a toy bypass: every
  transaction it accepts goes through the same script interpreter (P2SH, CLTV,
  strict DER, low-S policy), the same finality rule as Core's ``IsFinalTx``, and
  coinbase maturity - so the settlement code is exercised against the rules it
  will meet on a real network.

Nothing here knows about orders or swaps; nothing outside this module needs to
know which implementation is in use.
"""
import abc
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import script
from .chains import ChainParams
from .rpc import RpcClient, RpcError, RpcTransportError, parse_amount

LOCKTIME_THRESHOLD = script.LOCKTIME_THRESHOLD
COINBASE_MATURITY = 100
# Relay policy of a node at default settings (MazaCore src/policy/policy.h):
# transactions must pay at least 1000 units per 1000 bytes and no output may be
# "dust" - worth less than 3x that rate for the space it takes plus a 148 byte input.
MIN_RELAY_FEE_PER_1000_BYTES = 1000
DUST_RELAY_FEE_PER_1000_BYTES = 3 * MIN_RELAY_FEE_PER_1000_BYTES
MAX_MONEY = 2_400_000_000 * 100_000_000   # MazaCore src/amount.h MAX_MONEY


class ChainError(RuntimeError):
    """A transaction was rejected or the chain is in an unexpected state."""


class TxNotFound(ChainError):
    """The chain does not know this transaction (yet)."""


class ReorgDetected(ChainError):
    """A transaction that had confirmations is no longer in the block we recorded."""


@dataclass(frozen=True)
class OutPoint:
    txid: str              # hex, display order
    vout: int
    value: int             # integer units
    script_pubkey: bytes
    confirmations: int

    @property
    def outpoint(self) -> str:
        return "%s:%d" % (self.txid, self.vout)


def is_final(tx: script.Tx, next_height: int, now: int) -> bool:
    """Core's IsFinalTx (src/consensus/consensus.h) for a block at ``next_height``."""
    if tx.locktime == 0:
        return True
    threshold = next_height if tx.locktime < LOCKTIME_THRESHOLD else now
    if tx.locktime < threshold:
        return True
    return all(txin.sequence == script.SEQUENCE_FINAL for txin in tx.inputs)


def output_size(script_pubkey: bytes) -> int:
    return 8 + len(script._varint(len(script_pubkey))) + len(script_pubkey)


def dust_threshold(script_pubkey: bytes) -> int:
    """Smallest value a default node will relay for this script (Core's IsDust)."""
    return (output_size(script_pubkey) + 148) * DUST_RELAY_FEE_PER_1000_BYTES // 1000


def check_relay_policy(tx: script.Tx, fee: int) -> None:
    """The standardness rules a Core node applies before admitting a transaction
    to its mempool (consensus rules are in :func:`validate_tx`). Raises ChainError."""
    for index, txout in enumerate(tx.outputs):
        if txout.value < dust_threshold(txout.script_pubkey):
            raise ChainError("output %d (%d units) is dust and would not be relayed" % (index, txout.value))
    size = len(tx.serialize())
    if fee * 1000 < size * MIN_RELAY_FEE_PER_1000_BYTES:
        raise ChainError("fee %d is below the relay minimum %d for a %d byte transaction"
                         % (fee, size * MIN_RELAY_FEE_PER_1000_BYTES // 1000, size))
    if fee > MAX_MONEY // 10:
        raise ChainError("fee %d is absurdly high" % fee)


def validate_tx(tx: script.Tx, lookup, next_height: int, now: int, low_s: bool = True) -> int:
    """Consensus-style validation shared by both chains. ``lookup(txid_hex, vout)``
    returns (value, script_pubkey, coinbase_height_or_None) or None.

    Returns the fee (inputs minus outputs). Raises ChainError on any rule breach.
    """
    if not tx.inputs or not tx.outputs:
        raise ChainError("transaction needs inputs and outputs")
    if len(tx.inputs) > 100000 or len(tx.outputs) > 100000:
        raise ChainError("transaction too large")
    if len(tx.serialize()) > 100_000:
        raise ChainError("transaction larger than 100,000 bytes")
    if not is_final(tx, next_height, now):
        raise ChainError("transaction locktime %d is not yet final" % tx.locktime)
    total_in = 0
    seen = set()
    for i, txin in enumerate(tx.inputs):
        key = (txin.txid_hex, txin.prev_vout)
        if key in seen:
            raise ChainError("duplicate input %s:%d" % key)
        seen.add(key)
        prev = lookup(*key)
        if prev is None:
            raise ChainError("input %s:%d is spent or unknown" % key)
        value, script_pubkey, coinbase_height = prev
        if coinbase_height is not None and next_height - coinbase_height < COINBASE_MATURITY:
            raise ChainError("input %s:%d is an immature coinbase output" % key)
        try:
            script.verify_input(txin.script_sig, script_pubkey, tx, i, next_height, low_s)
        except script.ScriptError as exc:
            raise ChainError("input %d failed script verification: %s" % (i, exc)) from None
        total_in += value
    total_out = tx.total_out()
    if total_out > MAX_MONEY or total_in > MAX_MONEY:
        raise ChainError("amount out of range")
    fee = total_in - total_out
    if fee < 0:
        raise ChainError("outputs (%d) exceed inputs (%d)" % (total_out, total_in))
    return fee


class Chain(abc.ABC):
    params: ChainParams

    @abc.abstractmethod
    def height(self) -> int:
        """Current best-block height."""

    @abc.abstractmethod
    def get_tx(self, txid: str) -> script.Tx:
        """A confirmed or mempool transaction. Raises TxNotFound."""

    @abc.abstractmethod
    def tx_block_hash(self, txid: str) -> Optional[str]:
        """Hash of the block that holds the transaction, or None if it is only in the mempool."""

    @abc.abstractmethod
    def get_tx_out(self, txid: str, vout: int) -> Optional[Tuple[int, bytes]]:
        """(value, scriptPubKey) if the output is still unspent in the best chain, else None."""

    @abc.abstractmethod
    def unspent(self, address: str) -> List[OutPoint]:
        """Spendable outputs paying to ``address`` with the policy confirmations."""

    @abc.abstractmethod
    def broadcast(self, tx: script.Tx) -> str:
        """Push a signed transaction. Returns its txid."""

    @abc.abstractmethod
    def find_spender(self, txid: str, vout: int, max_blocks: int = 0) -> Optional[script.Tx]:
        """The transaction that spent ``txid:vout`` once it is in a block, scanning
        forward from the block holding it; None if unspent, the spender is still
        only in the mempool (see ``mempool_spender``) or it lies further than
        ``max_blocks`` after it (0 = no limit)."""

    @abc.abstractmethod
    def mempool_spender(self, txid: str, vout: int) -> Optional[script.Tx]:
        """The not-yet-mined transaction spending ``txid:vout``, if the node has one."""

    # ---- shared helpers built on the primitives above ----
    def confirmations(self, txid: str) -> int:
        block = self.tx_block_hash(txid)
        if block is None:
            return 0
        return self.height() - self.block_height(block) + 1

    def block_height(self, block_hash: str) -> int:
        raise NotImplementedError

    def wait_confirmations(self, txid: str, needed: int, poll: float = 2.0, timeout: float = 3600.0,
                           on_change=None) -> str:
        """Wait until ``txid`` has ``needed`` confirmations; returns its block hash.

        Raises TxNotFound after ``timeout`` seconds if the transaction never
        appears, and ReorgDetected if the block it was in disappears (the caller
        decides whether to keep waiting; this method keeps waiting as long as the
        transaction comes back before the timeout).
        """
        deadline = time.monotonic() + timeout
        seen_block = None
        reorged = False
        while time.monotonic() < deadline:
            block = self.tx_block_hash(txid)
            if block is not None:
                conf = self.height() - self.block_height(block) + 1
                if seen_block is not None and block != seen_block and not reorged:
                    reorged = True
                    if on_change:
                        on_change(ReorgDetected("%s moved from block %s to %s" % (txid[:16], seen_block[:12], block[:12])))
                seen_block = block
                if conf >= needed:
                    return block
            time.sleep(poll)
        raise TxNotFound("%s did not reach %d confirmations in time" % (txid, needed))


# ---------------------------------------------------------------- in-memory
class MemoryChain(Chain):
    """A rule-enforcing chain used by the test-suite and by ``mazatrade demo``.

    ``generate`` pays coins to a script the way mining would (the outputs are
    spendable immediately). ``mine`` puts every mempool transaction into a block
    once it validates.
    """

    def __init__(self, params: ChainParams, start_height: int = 0):
        self.params = params
        self.blocks: List[dict] = [{"height": 0, "hash": _block_hash(0, []), "txids": []}]
        self.txs: Dict[str, script.Tx] = {}
        self.tx_block: Dict[str, str] = {}
        self.utxo: Dict[Tuple[str, int], Tuple[int, bytes, Optional[int]]] = {}
        self.spent: Dict[Tuple[str, int], str] = {}
        self.mempool: Dict[str, script.Tx] = {}
        self.generated = 0
        self.rejected: List[Tuple[str, str]] = []

    # -- ledger primitives
    def height(self) -> int:
        return self.blocks[-1]["height"]

    def block_height(self, block_hash: str) -> int:
        for block in self.blocks:
            if block["hash"] == block_hash:
                return block["height"]
        raise ChainError("unknown block %s" % block_hash)

    def block_hash(self, height: int) -> str:
        return self.blocks[height]["hash"]

    def block_txids(self, height: int) -> List[str]:
        return list(self.blocks[height]["txids"])

    def get_tx(self, txid: str) -> script.Tx:
        if txid in self.txs:
            return self.txs[txid]
        if txid in self.mempool:
            return self.mempool[txid]
        raise TxNotFound(txid)

    def tx_block_hash(self, txid: str) -> Optional[str]:
        return self.tx_block.get(txid)

    def get_tx_out(self, txid: str, vout: int) -> Optional[Tuple[int, bytes]]:
        entry = self.utxo.get((txid, vout))
        return (entry[0], entry[1]) if entry else None

    def unspent(self, address: str) -> List[OutPoint]:
        from . import crypto
        prefix = bytes([self.params.pubkey_version])
        result = []
        reserved = self._spent_in_mempool()
        for (txid, vout), (value, spk, coinbase_height) in sorted(self.utxo.items()):
            if (txid, vout) in reserved:
                continue                                   # a pending transaction already spends it
            if len(spk) == 25 and spk[0] == script.OP_DUP and spk[1] == script.OP_HASH160 and spk[23] == script.OP_EQUALVERIFY:
                if crypto.base58check_encode(prefix + spk[3:23]) == address and self._mature(coinbase_height):
                    conf = self.height() - self.block_height(self.tx_block[txid]) + 1
                    if conf >= self.params.confirmations:
                        result.append(OutPoint(txid, vout, value, spk, conf))
        return result

    # -- consensus
    def _mature(self, coinbase_height: Optional[int]) -> bool:
        return coinbase_height is None or self.height() + 1 - coinbase_height >= COINBASE_MATURITY

    def _lookup(self, txid: str, vout: int):
        """A confirmed, unspent output (or None)."""
        return self.utxo.get((txid, vout))

    def _spent_in_mempool(self) -> set:
        return {(txin.txid_hex, txin.prev_vout) for tx in self.mempool.values() for txin in tx.inputs}

    def validate(self, tx: script.Tx) -> int:
        """Validate against the next block, as a node's mempool would; returns the
        fee without applying anything.

        The view a new transaction sees is the UTXO set minus whatever pending
        transactions already spend, plus whatever they create - so a transaction
        may follow an unconfirmed parent, exactly as in a Core mempool.
        """
        pending = dict(self.utxo)
        for txid, other in self.mempool.items():
            for txin in other.inputs:
                pending.pop((txin.txid_hex, txin.prev_vout), None)
            for vout, txout in enumerate(other.outputs):
                pending[(txid, vout)] = (txout.value, txout.script_pubkey, None)
        fee = validate_tx(tx, lambda txid, vout: pending.get((txid, vout)), self.height() + 1, int(time.time()), low_s=True)
        check_relay_policy(tx, fee)
        return fee

    def broadcast(self, tx: script.Tx) -> str:
        txid = tx.txid()
        if txid in self.txs or txid in self.mempool:
            raise ChainError("%s was already submitted" % txid[:16])
        try:
            self.validate(tx)
        except ChainError as exc:
            self.rejected.append((txid, str(exc)))
            raise
        self.mempool[txid] = tx
        return txid

    def mine(self, count: int = 1) -> List[str]:
        """Build ``count`` blocks; the first takes the whole current mempool."""
        mined: List[str] = []
        for index in range(count):
            txids: List[str] = []
            if index == 0:
                pending = list(self.mempool.items())
                self.mempool.clear()
                for txid, tx in pending:
                    try:
                        self.validate(tx)
                    except ChainError as exc:
                        self.rejected.append((txid, str(exc)))
                        continue
                    self.txs[txid] = tx
                    for txin in tx.inputs:
                        key = (txin.txid_hex, txin.prev_vout)
                        self.utxo.pop(key, None)
                        self.spent[key] = txid
                    for vout, txout in enumerate(tx.outputs):
                        self.utxo[(txid, vout)] = (txout.value, txout.script_pubkey, None)
                    txids.append(txid)
            height = self.height() + 1
            block_hash = _block_hash(height, txids)
            for txid in txids:
                self.tx_block[txid] = block_hash
            self.blocks.append({"height": height, "hash": block_hash, "txids": txids})
            mined.extend(txids)
        return mined

    def generate(self, script_pubkey: bytes, amount: int, coinbase: bool = False) -> str:
        """Credit ``amount`` to ``script_pubkey`` as if mined in the next block.

        With ``coinbase=True`` the output honours the 100-block maturity rule,
        exactly like a real coinbase output.
        """
        self.generated += 1
        height = self.height() + 1
        tx = script.Tx(version=1, inputs=[script.TxIn(bytes(32), height, b"\x51\x51", 0xFFFFFFFF)],
                       outputs=[script.TxOut(amount, script_pubkey)])
        txid = tx.txid()
        self.txs[txid] = tx
        block_hash = _block_hash(height, [txid])
        self.tx_block[txid] = block_hash
        self.utxo[(txid, 0)] = (amount, script_pubkey, height if coinbase else None)
        self.blocks.append({"height": height, "hash": block_hash, "txids": [txid]})
        return txid

    def find_spender(self, txid: str, vout: int, max_blocks: int = 0) -> Optional[script.Tx]:
        if max_blocks < 0:
            raise ChainError("max_blocks must not be negative")
        spender = self.spent.get((txid, vout))
        if spender is None or spender not in self.tx_block:
            return None                                   # unspent, or spent only in the mempool
        if max_blocks:
            depth = self.block_height(self.tx_block[spender]) - self.block_height(self.tx_block[txid])
            if depth > max_blocks:
                return None                               # deeper than the window
        return self.txs[spender]

    def mempool_spender(self, txid: str, vout: int) -> Optional[script.Tx]:
        for pending_txid, tx in sorted(self.mempool.items()):
            if any((txin.txid_hex, txin.prev_vout) == (txid, vout) for txin in tx.inputs):
                return tx
        return None

    def balance(self, address: str) -> int:
        return sum(o.value for o in self.unspent(address))


def _block_hash(height: int, txids: List[str]) -> str:
    """Block hashes follow the same rule at every height, genesis (height 0, no
    transactions) included, so nothing downstream can special-case the first block."""
    from . import crypto
    return crypto.sha256d(b"memory-block:%d:%s" % (height, ":".join(txids).encode()))[::-1].hex()


# ------------------------------------------------------------------- daemon
class RpcChain(Chain):
    """A Bitcoin Core-compatible daemon over JSON-RPC.

    The node must run with ``-txindex=1`` (Mazatrade fetches arbitrary transactions,
    such as the counterparty's contract) and with its wallet enabled if you want
    ``unspent`` to work for a watch-only address.
    """

    def __init__(self, params: ChainParams, client: Optional[RpcClient] = None):
        self.params = params
        self.client = client or RpcClient(params.rpc_url, params.rpc_user, params.rpc_password, params.rpc_cookie)

    def _call(self, method: str, *args):
        try:
            return self.client.call(method, *args)
        except RpcError as exc:
            if exc.code == -5:
                raise TxNotFound(exc.message) from None
            if exc.code in (-27, -26, -25, -8, -10, -4):       # already in chain / mempool rejected / bad tx
                raise ChainError(exc.message) from None
            raise
        except RpcTransportError as exc:
            raise ChainError(str(exc)) from None

    def height(self) -> int:
        return int(self._call("getblockcount"))

    def block_height(self, block_hash: str) -> int:
        return int(self._call("getblockheader", block_hash)["height"])

    def block_hash(self, height: int) -> str:
        return self._call("getblockhash", height)

    def get_tx(self, txid: str) -> script.Tx:
        return script.decode_tx(bytes.fromhex(self.get_tx_hex(txid)))

    def get_tx_hex(self, txid: str) -> str:
        return self._call("getrawtransaction", txid)

    def tx_block_hash(self, txid: str) -> Optional[str]:
        try:
            return self._call("getrawtransaction", txid, True).get("blockhash")
        except TxNotFound:
            return None

    def get_tx_out(self, txid: str, vout: int) -> Optional[Tuple[int, bytes]]:
        result = self._call("gettxout", txid, vout, False)      # confirmed chain only
        if not result:
            return None
        return parse_amount(result["value"], self.params.decimals), bytes.fromhex(result["scriptPubKey"]["hex"])

    def unspent(self, address: str) -> List[OutPoint]:
        result = self._call("listunspent", self.params.confirmations, 9999999, [address], True)
        return [OutPoint(u["txid"], int(u["vout"]), parse_amount(u["amount"], self.params.decimals),
                         bytes.fromhex(u["scriptPubKey"]["hex"]), int(u.get("confirmations", 0)))
                for u in result]

    def watch_address(self, address: str, rescan: bool = True) -> None:
        """Let a node track ``address`` without holding its key (watch-only)."""
        self._call("importaddress", address, "mazatrade", rescan)

    def broadcast(self, tx: script.Tx) -> str:
        return self._call("sendrawtransaction", tx.hex())

    def find_spender(self, txid: str, vout: int, max_blocks: int = 0) -> Optional[script.Tx]:
        """Scan for the transaction that spent ``txid:vout`` once it is in a block.

        A Core node cannot be asked "who spent this output", so this walks the
        blocks forward, starting with the rest of the block that holds ``txid``
        (a transaction may be spent later in its own block) and bounded by
        ``max_blocks`` blocks after it. This is the fallback path: normally the
        counterparty announces the redeem, or :meth:`mempool_spender` sees it
        before it is mined. Nothing is cached between calls - a skipped
        transaction could mean a missed redeem.
        """
        if max_blocks < 0:
            raise ChainError("max_blocks must not be negative")
        block = self.tx_block_hash(txid)
        if block is None:
            return None
        start = self.block_height(block)
        height = self.height()
        if max_blocks and height - start > max_blocks:
            height = start + max_blocks
        for candidate in range(start, height + 1):
            txids = list(self._call("getblock", self.block_hash(candidate), 1)["tx"])
            if candidate == start and txid in txids:
                txids = txids[txids.index(txid) + 1:]         # only what comes after it in its own block
            for candidate_txid in txids:
                try:
                    raw = self.get_tx_hex(candidate_txid)
                except TxNotFound:
                    continue                                   # not available here (pruned, or no txindex)
                tx = script.decode_tx(bytes.fromhex(raw))
                if any(i.txid_hex == txid and i.prev_vout == vout for i in tx.inputs):
                    return tx
        return None

    def mempool_spender(self, txid: str, vout: int, scan_limit: int = 2000) -> Optional[script.Tx]:
        """Look for the spender of ``txid:vout`` among unconfirmed transactions.

        A Core node cannot be asked "who spent this output", so each mempool
        transaction is fetched and its inputs checked (at most ``scan_limit``).
        On a quiet chain that is a handful of calls - the price of seeing a
        redeem the moment it is broadcast instead of when it is mined.
        """
        try:
            pending = self._call("getrawmempool", False)
        except RpcError as exc:
            raise ChainError(str(exc)) from None
        for candidate in list(pending)[:scan_limit]:
            try:
                tx = self.get_tx(candidate)
            except TxNotFound:
                continue                                   # left the mempool between the two calls
            if any(i.txid_hex == txid and i.prev_vout == vout for i in tx.inputs):
                return tx
        return None

    def network_info(self) -> dict:
        info = self._call("getblockchaininfo")
        return {"chain": info.get("chain"), "height": info.get("blocks"), "headers": info.get("headers"),
                "txindex": info.get("txindex", False), "pruned": info.get("pruned", False),
                "softforks": {name: sf.get("reject", sf.get("active")) for name, sf in (info.get("softforks") or {}).items()
                              if isinstance(sf, dict)}}
