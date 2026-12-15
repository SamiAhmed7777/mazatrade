"""Bitcoin-family scripts and transactions for Mazatrade (standard library only).

Covers exactly what an atomic swap needs on a Bitcoin Core-compatible chain:
P2PKH / P2SH scriptPubKeys, the two hash-time-locked contract scripts, legacy
transaction encoding, the legacy sighash algorithm, and a strict script
interpreter for the subset of opcodes those scripts use (so an in-memory test
chain can enforce the same rules MazaCore enforces).

Script rules mirrored from MazaCore (0.16.4):
- CHECKLOCKTIMEVERIFY (src/script/interpreter.cpp:378-414, 1300-1333): the
  value must be a 0..5-byte non-negative number, the same locktime TYPE as the
  transaction (block height when < 500000000), tx.nLockTime >= value, and the
  spending input's nSequence must not be 0xFFFFFFFF.
- STANDARD_SCRIPT_VERIFY_FLAGS (src/policy/policy.h:52-64) = mandatory P2SH plus
  DERSIG, STRICTENC, MINIMALDATA, NULLDUMMY, DISCOURAGE_UPGRADABLE_NOPS, CLEANSTACK,
  MINIMALIF, NULLFAIL, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, LOW_S and WITNESS.
  The interpreter enforces the ones that can apply to the scripts this framework
  builds (legacy P2PKH and P2SH; no witness programs, so WITNESS is never reached).
  LOW_S is a switch: consensus accepts high-S, the standard mempool policy does not.
- ``verify_input`` additionally takes the chain height and refuses a CLTV input whose
  lock height is above it - MazaCore enforces that when accepting a transaction
  into the mempool or a block, not inside script verification itself.
"""
from dataclasses import dataclass, field
from typing import List, Optional

from . import crypto

# ------------------------------------------------------------------ opcodes
OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_RESERVED = 0x50
OP_1 = 0x51
OP_16 = 0x60
OP_NOP = 0x61
OP_IF = 0x63
OP_NOTIF = 0x64
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_RETURN = 0x6A
OP_DROP = 0x75
OP_DUP = 0x76
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_SHA256 = 0xA8
OP_HASH160 = 0xA9
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG = 0xAC
OP_CHECKLOCKTIMEVERIFY = 0xB1

SIGHASH_ALL = 0x01
LOCKTIME_THRESHOLD = 500000000
SEQUENCE_FINAL = 0xFFFFFFFF


class ScriptError(ValueError):
    """A script failed to verify (the reason is in the message)."""


# --------------------------------------------------------------- encoding
def push(data: bytes) -> bytes:
    """Minimal push of a byte string (MINIMALDATA rule)."""
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 + data[0] - 1])
    if n == 1 and data[0] == 0x81:
        return bytes([OP_1NEGATE])
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 65535:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    return bytes([OP_PUSHDATA4]) + n.to_bytes(4, "little") + data


def number_bytes(value: int) -> bytes:
    """Minimal sign-magnitude little-endian encoding, exactly CScriptNum::serialize
    (MazaCore src/script/script.h): a top bit on the last byte marks a negative
    number, so a positive value whose top byte has that bit gets a 0x00 byte appended
    and a negative one gets 0x80 appended."""
    if value == 0:
        return b""
    negative = value < 0
    absvalue = -value if negative else value
    result = bytearray()
    while absvalue:
        result.append(absvalue & 0xFF)
        absvalue >>= 8
    if result[-1] & 0x80:
        result.append(0x80 if negative else 0x00)
    elif negative:
        result[-1] |= 0x80
    return bytes(result)


def push_number(value: int) -> bytes:
    """Push an integer the minimal way (MINIMALDATA): OP_0, OP_1..OP_16, OP_1NEGATE
    or a byte push of number_bytes(value)."""
    if value == 0:
        return bytes([OP_0])
    if 1 <= value <= 16:
        return bytes([OP_1 + value - 1])
    if value == -1:
        return bytes([OP_1NEGATE])
    return push(number_bytes(value))


def minimal_push_ok(opcode: int, data: bytes) -> bool:
    """Reject non-minimal pushes as MINIMALDATA requires."""
    n = len(data)
    if n == 0:
        return opcode == OP_0
    if n == 1 and 1 <= data[0] <= 16:
        return OP_1 <= opcode <= OP_16
    if n == 1 and data[0] == 0x81:
        return opcode == OP_1NEGATE
    if n <= 75:
        return opcode == n
    if n <= 255:
        return opcode == OP_PUSHDATA1
    if n <= 65535:
        return opcode == OP_PUSHDATA2
    return opcode == OP_PUSHDATA4


def parse_script(script: bytes):
    """Yield (opcode, pushed_data) pairs. Raises ScriptError on truncated pushes."""
    i = 0
    n = len(script)
    while i < n:
        opcode = script[i]
        i += 1
        if opcode > OP_16:
            yield opcode, b""
            continue
        if opcode == OP_0:
            yield opcode, b""
            continue
        if opcode == OP_1NEGATE:
            yield opcode, b"\x81"
            continue
        if OP_1 <= opcode <= OP_16:
            yield opcode, bytes([opcode - OP_1 + 1])
            continue
        if opcode < OP_PUSHDATA1:
            length = opcode
        elif opcode == OP_PUSHDATA1:
            if i + 1 > n:
                raise ScriptError("truncated PUSHDATA1")
            length = script[i]
            i += 1
        elif opcode == OP_PUSHDATA2:
            if i + 2 > n:
                raise ScriptError("truncated PUSHDATA2")
            length = int.from_bytes(script[i:i + 2], "little")
            i += 2
        else:
            if i + 4 > n:
                raise ScriptError("truncated PUSHDATA4")
            length = int.from_bytes(script[i:i + 4], "little")
            i += 4
        if i + length > n:
            raise ScriptError("push runs past end of script")
        yield opcode, script[i:i + length]
        i += length


def decode_number(data: bytes, max_size: int = 4) -> int:
    """Decode a script number exactly as CScriptNum(vch, fRequireMinimal=true)
    does (MazaCore src/script/script.h): at most ``max_size`` bytes, minimally
    encoded, sign-magnitude with the sign in the top bit of the last byte."""
    if len(data) > max_size:
        raise ScriptError("script number overflow")
    if len(data) == 0:
        return 0
    if (data[-1] & 0x7F) == 0 and (len(data) <= 1 or (data[-2] & 0x80) == 0):
        raise ScriptError("non-minimally encoded script number")
    result = int.from_bytes(data, "little")
    if data[-1] & 0x80:
        return -(result & ~(0x80 << (8 * (len(data) - 1))))
    return result


# ----------------------------------------------------------- common scripts
def p2pkh_script(pubkey_hash: bytes) -> bytes:
    return bytes([OP_DUP, OP_HASH160]) + push(pubkey_hash) + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


def p2pkh_script_for_pub(pub: bytes) -> bytes:
    """P2PKH scriptPubKey for an encoded (33- or 65-byte) public key."""
    return p2pkh_script(crypto.hash160(pub))


def p2sh_script(redeem_script: bytes) -> bytes:
    return bytes([OP_HASH160]) + push(crypto.hash160(redeem_script)) + bytes([OP_EQUAL])


def is_p2sh(script_pubkey: bytes) -> bool:
    return (len(script_pubkey) == 23 and script_pubkey[0] == OP_HASH160
            and script_pubkey[1] == 0x14 and script_pubkey[22] == OP_EQUAL)


def data_pushes(script: bytes) -> List[bytes]:
    """All pushed byte strings in a script, in order (static analysis helper)."""
    return [data for opcode, data in parse_script(script) if is_push_opcode(opcode)]


# -------------------------------------------------------- the swap contract
@dataclass(frozen=True)
class Contract:
    """One side of an atomic swap.

    Whoever can REDEEM must present the 32-byte secret preimage of ``secret_hash``
    and a signature for ``redeem_pubkey``. Whoever can REFUND signs with
    ``refund_pubkey`` and must wait until chain height ``lock_height``.
    """
    secret_hash: bytes
    redeem_pubkey: bytes
    refund_pubkey: bytes
    lock_height: int

    def __post_init__(self):
        if len(self.secret_hash) != 32:
            raise ValueError("secret_hash must be 32 bytes")
        for pub in (self.redeem_pubkey, self.refund_pubkey):
            if len(pub) != 33 or pub[0] not in (2, 3):
                raise ValueError("contract pubkeys must be compressed 33-byte keys")
            crypto.decode_pubkey(pub)  # must be a valid curve point
        if not 0 <= self.lock_height < LOCKTIME_THRESHOLD:
            raise ValueError("lock_height must be a block height")

    @property
    def redeem_script(self) -> bytes:
        return (bytes([OP_IF, OP_SHA256]) + push(self.secret_hash) + bytes([OP_EQUALVERIFY])
                + push(self.redeem_pubkey) + bytes([OP_CHECKSIG, OP_ELSE])
                + push_number(self.lock_height) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
                + push(self.refund_pubkey) + bytes([OP_CHECKSIG, OP_ENDIF]))

    @property
    def script_pubkey(self) -> bytes:
        return p2sh_script(self.redeem_script)

    def address(self, version: int) -> str:
        return crypto.base58check_encode(bytes([version]) + crypto.hash160(self.redeem_script))

    def script_sig_redeem(self, der_sig: bytes, secret: bytes) -> bytes:
        if len(secret) != 32 or crypto.sha256(secret) != self.secret_hash:
            raise ValueError("secret does not match the contract hash")
        return push(der_sig + bytes([SIGHASH_ALL])) + push(secret) + bytes([OP_1]) + push(self.redeem_script)

    def script_sig_refund(self, der_sig: bytes) -> bytes:
        return push(der_sig + bytes([SIGHASH_ALL])) + bytes([OP_0]) + push(self.redeem_script)


def parse_contract(redeem_script: bytes) -> Optional[Contract]:
    """Recover the Contract parameters from a redeem script, or None if it is not one."""
    try:
        items = list(parse_script(redeem_script))
    except ScriptError:
        return None
    shape = [op for op, _ in items]
    wanted = [OP_IF, OP_SHA256, 0x20, OP_EQUALVERIFY, 33, OP_CHECKSIG, OP_ELSE, -1, OP_CHECKLOCKTIMEVERIFY, OP_DROP, 33, OP_CHECKSIG, OP_ENDIF]
    if len(shape) != len(wanted):
        return None
    for got, exp in zip(shape, wanted):
        if exp != -1 and got != exp:
            return None
    height_op, height_data = items[7]
    if not is_push_opcode(height_op):
        return None
    try:
        return Contract(items[2][1], items[4][1], items[10][1], decode_number(height_data, 5))
    except ValueError:
        return None


def is_push_opcode(opcode: int) -> bool:
    return opcode <= OP_PUSHDATA4 or opcode == OP_1NEGATE or OP_1 <= opcode <= OP_16


# ------------------------------------------------------------ transactions
def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _read_varint(raw: bytes, pos: int):
    if pos >= len(raw):
        raise ValueError("truncated varint")
    first = raw[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if pos + width > len(raw):
        raise ValueError("truncated varint")
    return int.from_bytes(raw[pos:pos + width], "little"), pos + width


@dataclass
class TxIn:
    prev_txid: bytes      # 32 bytes, internal byte order (as serialized)
    prev_vout: int
    script_sig: bytes = b""
    sequence: int = SEQUENCE_FINAL

    @classmethod
    def spend(cls, txid_hex: str, vout: int, script_sig: bytes = b"", sequence: int = SEQUENCE_FINAL):
        return cls(bytes.fromhex(txid_hex)[::-1], vout, script_sig, sequence)

    @property
    def txid_hex(self) -> str:
        return self.prev_txid[::-1].hex()

    def serialize(self) -> bytes:
        return self.prev_txid + self.prev_vout.to_bytes(4, "little") + _varint(len(self.script_sig)) + self.script_sig + self.sequence.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int           # integer coin units (satoshis)
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return self.value.to_bytes(8, "little") + _varint(len(self.script_pubkey)) + self.script_pubkey


@dataclass
class Tx:
    version: int = 2
    inputs: List[TxIn] = field(default_factory=list)
    outputs: List[TxOut] = field(default_factory=list)
    locktime: int = 0

    def serialize(self) -> bytes:
        return (self.version.to_bytes(4, "little") + _varint(len(self.inputs))
                + b"".join(i.serialize() for i in self.inputs) + _varint(len(self.outputs))
                + b"".join(o.serialize() for o in self.outputs) + self.locktime.to_bytes(4, "little"))

    def hex(self) -> str:
        return self.serialize().hex()

    def txid(self) -> str:
        return crypto.sha256d(self.serialize())[::-1].hex()

    def total_out(self) -> int:
        return sum(o.value for o in self.outputs)


def decode_tx(raw: bytes) -> Tx:
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(raw):
            raise ValueError("truncated transaction")
        chunk = raw[pos:pos + n]
        pos += n
        return chunk

    version = int.from_bytes(take(4), "little")
    n_in, pos = _read_varint(raw, pos)
    inputs = []
    for _ in range(n_in):
        prev_txid = take(32)
        vout = int.from_bytes(take(4), "little")
        script_len, pos = _read_varint(raw, pos)
        script_sig = take(script_len)
        sequence = int.from_bytes(take(4), "little")
        inputs.append(TxIn(prev_txid, vout, script_sig, sequence))
    n_out, pos = _read_varint(raw, pos)
    outputs = []
    for _ in range(n_out):
        value = int.from_bytes(take(8), "little")
        script_len, pos = _read_varint(raw, pos)
        outputs.append(TxOut(value, take(script_len)))
    locktime = int.from_bytes(take(4), "little")
    if pos != len(raw):
        raise ValueError("trailing bytes after transaction")
    return Tx(version, inputs, outputs, locktime)


def sighash_legacy(tx: Tx, index: int, script_code: bytes, sighash_type: int = SIGHASH_ALL) -> bytes:
    """Legacy (pre-segwit) signature hash for input ``index``.

    Only SIGHASH_ALL is supported; it is the only type the swap uses.
    """
    if sighash_type != SIGHASH_ALL:
        raise ValueError("only SIGHASH_ALL is supported")
    if not 0 <= index < len(tx.inputs):
        raise ValueError("input index out of range")
    code = script_code.replace(bytes([OP_CODESEPARATOR]), b"")
    serialized = (tx.version.to_bytes(4, "little") + _varint(len(tx.inputs)))
    for i, txin in enumerate(tx.inputs):
        script = code if i == index else b""
        serialized += txin.prev_txid + txin.prev_vout.to_bytes(4, "little") + _varint(len(script)) + script + txin.sequence.to_bytes(4, "little")
    serialized += _varint(len(tx.outputs)) + b"".join(o.serialize() for o in tx.outputs)
    serialized += tx.locktime.to_bytes(4, "little") + sighash_type.to_bytes(4, "little")
    return crypto.sha256d(serialized)


def sign_input(tx: Tx, index: int, script_code: bytes, priv: int, sighash_type: int = SIGHASH_ALL) -> bytes:
    """Sign input ``index`` of ``tx`` and return the bare DER signature.

    The hash-type byte is NOT included: it is appended exactly once, where the
    signature is placed into a script (``Contract.script_sig_*``, ``p2pkh_script_sig``).
    """
    return crypto.sign(priv, sighash_legacy(tx, index, script_code, sighash_type))


def p2pkh_script_sig(der_sig: bytes, pub: bytes) -> bytes:
    """scriptSig spending a P2PKH output (signature then public key)."""
    if len(der_sig) < 8 or der_sig[0] != 0x30:
        raise ValueError("expected a DER signature without the hash-type byte")
    return push(der_sig + bytes([SIGHASH_ALL])) + push(pub)


def decode_signature(sig_with_type: bytes, low_s: bool = True):
    """Split a signature into (DER, hashtype) enforcing DERSIG and STRICTENC.

    ``low_s`` adds the LOW-S policy rule (standard mempool acceptance); consensus
    itself accepts high-S signatures, so the in-memory chain can run either way.
    """
    if len(sig_with_type) < 9:
        raise ScriptError("signature too short")
    hashtype = sig_with_type[-1]
    if hashtype == 0 or (hashtype & 0x80) and hashtype & 0x1F == 0:
        raise ScriptError("invalid hashtype (STRICTENC)")
    der = sig_with_type[:-1]
    r, s = crypto.der_decode(der)
    if low_s and s > crypto.N // 2:
        raise ScriptError("non-low-S signature")
    return der, hashtype


# -------------------------------------------------------------- interpreter
def _as_bool(data: bytes) -> bool:
    return any(b != 0 for b in data[:-1]) or (data[-1] not in (0, 0x80) if data else False)


def _run(script: bytes, stack: List[bytes], tx: Optional[Tx], index: int, height: int, script_code: bytes,
        low_s: bool = True):
    """Execute ``script`` against ``stack``. Raises ScriptError on any failure."""
    if len(script) > 10000:
        raise ScriptError("script too long")
    cond_stack = []  # True = executing this branch
    executing = True
    op_count = 0
    for opcode, data in parse_script(script):
        executing_now = executing and all(cond_stack)
        if opcode > OP_16:
            op_count += 1
            if op_count > 201:
                raise ScriptError("operation limit exceeded")
        push_op = (opcode <= OP_PUSHDATA4) or opcode in (OP_0, OP_1NEGATE) or OP_1 <= opcode <= OP_16
        if push_op and opcode != OP_0 and opcode != OP_RESERVED:
            if opcode <= OP_PUSHDATA4 and not minimal_push_ok(opcode, data):
                raise ScriptError("non-minimal push (MINIMALDATA)")
            if len(stack) > 1000:
                raise ScriptError("stack limit exceeded")
        if not executing_now and opcode not in (OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF):
            continue
        if opcode <= OP_PUSHDATA4:
            stack.append(data)
        elif opcode == OP_0:
            stack.append(b"")
        elif opcode == OP_1NEGATE:
            stack.append(b"\x81")
        elif OP_1 <= opcode <= OP_16:
            stack.append(bytes([opcode - OP_1 + 1]))
        elif opcode in (OP_IF, OP_NOTIF):
            if len(stack) < 1:
                raise ScriptError("IF without condition")
            flag = stack.pop()
            if len(flag) > 1 or (flag and flag[0] not in (0, 1)):
                raise ScriptError("non-minimal IF condition (MINIMALIF)")
            truthy = _as_bool(flag)
            cond_stack.append((not truthy) if opcode == OP_NOTIF else truthy)
        elif opcode == OP_ELSE:
            if not cond_stack:
                raise ScriptError("ELSE without IF")
            cond_stack[-1] = not cond_stack[-1]
        elif opcode == OP_ENDIF:
            if not cond_stack:
                raise ScriptError("ENDIF without IF")
            cond_stack.pop()
        elif opcode == OP_VERIFY:
            if len(stack) < 2:
                raise ScriptError("VERIFY with short stack")
            if not _as_bool(stack.pop()):
                raise ScriptError("VERIFY failed")
        elif opcode == OP_RETURN:
            raise ScriptError("OP_RETURN")
        elif opcode == OP_DROP:
            stack.pop()
        elif opcode == OP_DUP:
            if not stack:
                raise ScriptError("DUP on empty stack")
            stack.append(stack[-1])
        elif opcode in (OP_EQUAL, OP_EQUALVERIFY):
            if len(stack) < 2:
                raise ScriptError("EQUAL with short stack")
            a, b = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"")
            if opcode == OP_EQUALVERIFY:
                if not _as_bool(stack.pop()):
                    raise ScriptError("EQUALVERIFY failed")
        elif opcode == OP_SHA256:
            if not stack:
                raise ScriptError("SHA256 on empty stack")
            stack.append(crypto.sha256(stack.pop()))
        elif opcode == OP_HASH160:
            if not stack:
                raise ScriptError("HASH160 on empty stack")
            stack.append(crypto.hash160(stack.pop()))
        elif opcode == OP_CHECKLOCKTIMEVERIFY:
            if tx is None:
                raise ScriptError("CLTV needs a transaction")
            assert tx is not None
            if len(stack) < 1:
                raise ScriptError("CLTV with empty stack")
            value = decode_number(stack[-1], 5)
            if value < 0:
                raise ScriptError("negative locktime")
            if not ((tx.locktime < LOCKTIME_THRESHOLD) == (value < LOCKTIME_THRESHOLD)):
                raise ScriptError("locktime type mismatch")
            if tx.locktime < value:
                raise ScriptError("locktime not reached")
            if height < value:
                raise ScriptError("chain has not reached the lock height")
            if tx.inputs[index].sequence == SEQUENCE_FINAL:
                raise ScriptError("final sequence disables locktime")
        elif opcode == OP_CHECKSIG:
            if len(stack) < 2:
                raise ScriptError("CHECKSIG with short stack")
            pubkey = stack.pop()
            sig = stack.pop()
            ok = False
            if sig:
                # The swap only ever uses SIGHASH_ALL; anything else is rejected here
                # (the framework never builds other hash types).
                if len(pubkey) not in (33, 65) or pubkey[0] not in ((2, 3) if len(pubkey) == 33 else (4,)):
                    raise ScriptError("bad pubkey encoding (STRICTENC)")
                if tx is None:
                    raise ScriptError("CHECKSIG needs a transaction")
                assert tx is not None
                point = crypto.decode_pubkey(pubkey)  # raises if not a curve point
                der, hashtype = decode_signature(sig, low_s)
                if (hashtype & 0x1F) != SIGHASH_ALL:
                    raise ScriptError("unsupported hash type")
                ok = crypto.verify(point, sighash_legacy(tx, index, script_code, SIGHASH_ALL), der)
            if sig and not ok:
                raise ScriptError("non-empty failing signature (NULLFAIL)")
            stack.append(b"\x01" if ok else b"")
        else:
            raise ScriptError("disabled or unsupported opcode 0x%02x" % opcode)
    if cond_stack:
        raise ScriptError("unbalanced IF/ENDIF")


def verify_input(script_sig: bytes, script_pubkey: bytes, tx: Tx, index: int, height: int, low_s: bool = True) -> None:
    """Verify one input with the standard flags (P2SH included). Raises ScriptError.

    ``low_s=False`` drops the LOW-S mempool policy rule and runs consensus rules only.
    """
    if len(script_sig) > 1650:
        raise ScriptError("scriptSig too large")
    stack: List[bytes] = []
    _run(script_sig, stack, tx, index, height, script_sig, low_s)  # scriptSig may only push (checked below)
    for opcode, _ in parse_script(script_sig):
        if opcode > OP_16:
            raise ScriptError("scriptSig contains a non-push opcode")
    stack2 = list(stack)
    _run(script_pubkey, stack2, tx, index, height, script_pubkey, low_s)
    if not stack2 or not _as_bool(stack2.pop()):
        raise ScriptError("script evaluated to false")
    if is_p2sh(script_pubkey):
        # The scriptSig stack (minus the redeem script) carries into the redeem script;
        # CLEANSTACK is judged only after it, never in between.
        if not stack:
            raise ScriptError("P2SH with empty scriptSig stack")
        redeem = stack.pop()
        if len(redeem) > 520:
            raise ScriptError("redeem script too large")
        _run(redeem, stack, tx, index, height, redeem, low_s)
        if not stack or not _as_bool(stack.pop()) or stack:
            raise ScriptError("redeem script evaluated to false (CLEANSTACK)")
    elif stack2:
        raise ScriptError("leftover stack elements (CLEANSTACK)")


def find_output(tx: Tx, script_pubkey: bytes):
    """Locate the (vout, value) paying to ``script_pubkey``; raises if absent or ambiguous."""
    hits = [(i, o.value) for i, o in enumerate(tx.outputs) if o.script_pubkey == script_pubkey]
    if len(hits) != 1:
        raise ScriptError("expected exactly one output paying the contract, found %d" % len(hits))
    return hits[0]
