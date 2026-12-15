"""Encrypted keystore for trader keys. Standard library only.

A keystore is one JSON file holding the private keys of every asset a trader
uses (as WIF strings), encrypted with a passphrase:

    key material : scrypt(passphrase, salt) -> 64 bytes (or PBKDF2-HMAC-SHA256 on
                   platforms whose OpenSSL lacks scrypt; the file records which)
    encryption   : keystream blocks SHA256(enc_key || nonce || counter) XOR plaintext
    integrity    : HMAC-SHA256(mac_key, nonce || ciphertext), verified before any
                   decryption happens

The file records its own parameters, so they can be raised later without
breaking old files. A wrong passphrase fails with KeystoreError and reveals
nothing about the keys.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Dict, Optional

FORMAT = "mazatrade-keystore"
SALT_BYTES = 16
NONCE_BYTES = 16
SCRYPT_N, SCRYPT_R, SCRYPT_P = 1 << 14, 8, 1
PBKDF2_ITERATIONS = 600_000


class KeystoreError(RuntimeError):
    pass


class WrongPassphrase(KeystoreError):
    pass


def _derive(passphrase: str, salt: bytes, kdf: dict) -> bytes:
    if kdf.get("name") == "scrypt":
        return hashlib.scrypt(passphrase.encode(), salt=salt, n=int(kdf["n"]), r=int(kdf["r"]), p=int(kdf["p"]),
                              dklen=64, maxmem=64 * 1024 * 1024)
    if kdf.get("name") == "pbkdf2-sha256":
        return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, int(kdf["iterations"]), dklen=64)
    raise KeystoreError("unsupported key derivation %r" % (kdf.get("name"),))


def _default_kdf() -> dict:
    if hasattr(hashlib, "scrypt"):
        return {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
    return {"name": "pbkdf2-sha256", "iterations": PBKDF2_ITERATIONS}


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, pad: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, pad))


def _seal(keys: Dict[str, str], passphrase: str, kdf: Optional[dict] = None) -> dict:
    # An empty mapping is a legitimate keystore (filled in later with ``put``); anything
    # that is not a mapping of strings would silently store the wrong thing.
    if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
        raise KeystoreError("keys must map asset id -> WIF string")
    if not passphrase:
        raise KeystoreError("an empty passphrase is not allowed")
    kdf = kdf or _default_kdf()
    salt, nonce = os.urandom(SALT_BYTES), os.urandom(NONCE_BYTES)
    material = _derive(passphrase, salt, kdf)
    plain = json.dumps(keys, sort_keys=True, separators=(",", ":")).encode()
    ciphertext = _xor(plain, _keystream(material[:32], nonce, len(plain)))
    tag = hmac.new(material[32:], nonce + ciphertext, hashlib.sha256).digest()
    return {"format": FORMAT, "version": 1, "created": int(time.time()), "kdf": kdf, "salt": salt.hex(),
            "nonce": nonce.hex(), "cipher": "sha256-ctr", "mac": "hmac-sha256", "tag": tag.hex(),
            "ciphertext": ciphertext.hex()}


def _open(record: dict, passphrase: str) -> Dict[str, str]:
    if not isinstance(record, dict) or record.get("format") != FORMAT:
        raise KeystoreError("not a Mazatrade keystore")
    if record.get("version") != 1:
        raise KeystoreError("unsupported keystore version %r" % (record.get("version"),))
    if record.get("cipher") != "sha256-ctr" or record.get("mac") != "hmac-sha256":
        raise KeystoreError("unsupported keystore cipher/mac")
    try:
        salt, nonce = bytes.fromhex(record["salt"]), bytes.fromhex(record["nonce"])
        ciphertext, tag = bytes.fromhex(record["ciphertext"]), bytes.fromhex(record["tag"])
    except (KeyError, ValueError, TypeError) as exc:
        raise KeystoreError("malformed keystore: %s" % exc) from None
    material = _derive(passphrase, salt, record.get("kdf") or {})
    expected = hmac.new(material[32:], nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise WrongPassphrase("wrong passphrase (or the keystore was modified)")
    try:
        keys = json.loads(_xor(ciphertext, _keystream(material[:32], nonce, len(ciphertext))).decode())
    except (ValueError, UnicodeDecodeError) as exc:
        raise KeystoreError("keystore contents are damaged: %s" % exc) from None
    if not isinstance(keys, dict) or not all(isinstance(v, str) and isinstance(k, str) for k, v in keys.items()):
        raise KeystoreError("keystore contents are not an asset -> key mapping")
    return keys


def create(path: str, passphrase: str, keys: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Create a new keystore at ``path`` (must not exist). Returns the keys stored."""
    keys = dict(keys or {})
    save(path, passphrase, keys)                    # refuses when the file exists
    return keys


def load(path: str, passphrase: str) -> Dict[str, str]:
    with open(path, "r", encoding="utf-8") as handle:
        try:
            record = json.load(handle)
        except ValueError as exc:
            raise KeystoreError("%s is not valid JSON: %s" % (path, exc)) from None
    return _open(record, passphrase)


def save(path: str, passphrase: str, keys: Dict[str, str], kdf: Optional[dict] = None, overwrite: bool = False) -> None:
    """Write ``keys`` to ``path`` encrypted with ``passphrase``.

    Refuses to replace an existing keystore unless ``overwrite`` is given: a file
    that already holds keys must not be replaced by accident. ``put`` and
    ``change_passphrase`` open the existing file first and then overwrite it.
    """
    if os.path.exists(path) and not overwrite:
        raise KeystoreError("%s already exists - refusing to overwrite a keystore" % path)
    record = _seal(keys, passphrase, kdf)
    _write(path, record)


def put(path: str, passphrase: str, asset_id: str, wif: str) -> Dict[str, str]:
    """Add or replace one key. The passphrase must open the existing file."""
    keys = load(path, passphrase) if os.path.exists(path) else {}
    keys[asset_id] = wif
    save(path, passphrase, keys, overwrite=True)
    return keys


def change_passphrase(path: str, old: str, new: str) -> None:
    """Re-encrypt the keystore with a new passphrase (the old one must still open it)."""
    save(path, new, load(path, old), overwrite=True)


def describe(path: str) -> dict:
    """Non-secret summary (no passphrase needed)."""
    with open(path, "r", encoding="utf-8") as handle:
        try:
            record = json.load(handle)
        except ValueError as exc:
            raise KeystoreError("%s is not valid JSON: %s" % (path, exc)) from None
    if not isinstance(record, dict) or record.get("format") != FORMAT:
        raise KeystoreError("%s is not a Mazatrade keystore" % path)
    return {"format": FORMAT, "version": record.get("version"), "created": record.get("created"),
            "kdf": record.get("kdf"), "cipher": record.get("cipher"), "mac": record.get("mac")}


def _write(path: str, record: dict) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp-%s" % (path, secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=1, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
