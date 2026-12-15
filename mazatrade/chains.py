"""Chain parameters for every asset Mazatrade can trade.

An "asset" here is any Bitcoin Core-compatible chain (a UTXO chain with P2SH and
CHECKLOCKTIMEVERIFY). Connecting a new asset is a configuration entry, not a code
change: the presets below cover Maza and Bitcoin on each network, and anything
else goes into ``assets.json`` (see ``load_assets``).

Every preset value was read from the chain's own source, never from memory:
- MAZA:  MazaCore 0.16.4, src/chainparams.cpp and src/chainparamsbase.cpp
- BTC:   Bitcoin Core v0.20.1, same files (tag v0.20.1 on github.com/bitcoin/bitcoin)
"""
import json
import os
from dataclasses import dataclass, replace
from typing import Dict, Iterable, Optional

COIN = 100_000_000


class AssetError(ValueError):
    """Unknown or inconsistent asset configuration."""


@dataclass(frozen=True)
class ChainParams:
    id: str                 # unique id, "<ticker>:<network>", e.g. "maza:main"
    ticker: str             # short name used in market ids, lowercase
    name: str               # display name
    network: str            # "main", "test" or "regtest"
    decimals: int           # 8 for Bitcoin-family chains (1 coin = 100,000,000 units)
    pubkey_version: int     # base58 version byte for P2PKH addresses
    script_version: int     # base58 version byte for P2SH addresses
    wif_version: int        # base58 version byte for private keys in WIF
    target_spacing: int     # intended seconds between blocks
    cltv_height: int        # first height at which CHECKLOCKTIMEVERIFY is enforced
    dersig_height: int      # first height at which strict DER signatures are enforced
    # --- trading policy knobs (set by the operator, not by the chain) ---
    rpc_url: str = ""                       # JSON-RPC endpoint of a node for this asset
    rpc_user: str = ""
    rpc_password: str = ""
    rpc_cookie: str = ""                    # alternative to user/password: path to the daemon's .cookie file
    confirmations: int = 1                  # depth before a transaction is treated as final (wallet policy D1: 1 trusted, 6 recommended)
    min_lock_blocks: int = 10               # never accept a contract that locks funds for fewer blocks than this
    max_lock_blocks: int = 0                # never accept a contract locking funds longer than this (0 = no limit)
    default_lock_blocks: int = 0            # what this node proposes when it initiates; 0 = auto (min_lock_blocks * 4)
    safety_margin_blocks: int = 0           # initiator's lock must outlast the counterparty's by this much; 0 = auto
    fee_per_byte: int = 1                   # fee rate used when building transactions (units per virtual byte)
    dust: int = 1000                        # smallest output the framework will create

    @property
    def units(self) -> int:
        return 10 ** self.decimals

    @property
    def lock_blocks(self) -> int:
        return self.default_lock_blocks or self.min_lock_blocks * 4

    @property
    def margin_blocks(self) -> int:
        return self.safety_margin_blocks or max(2, self.min_lock_blocks // 2)

    def p2pkh_address(self, pubkey_hash: bytes) -> str:
        from . import crypto
        return crypto.base58check_encode(bytes([self.pubkey_version]) + pubkey_hash)

    def p2sh_address(self, script_hash: bytes) -> str:
        from . import crypto
        return crypto.base58check_encode(bytes([self.script_version]) + script_hash)

    def validate_lock(self, lock_height: int, current_height: int) -> int:
        """Check a proposed contract lock height; returns the lock duration in blocks.

        Raises AssetError if the lock is already too close or shorter than policy allows.
        """
        blocks = lock_height - current_height
        if blocks < self.min_lock_blocks:
            raise AssetError("%s: lock expires in %d blocks, policy requires at least %d"
                             % (self.id, blocks, self.min_lock_blocks))
        if self.max_lock_blocks and blocks > self.max_lock_blocks:
            raise AssetError("%s: lock of %d blocks exceeds the %d block limit"
                             % (self.id, blocks, self.max_lock_blocks))
        return blocks

    def to_json(self, include_secrets: bool = False) -> dict:
        data = dict(id=self.id, ticker=self.ticker, name=self.name, network=self.network, decimals=self.decimals,
                    pubkey_version=self.pubkey_version, script_version=self.script_version, wif_version=self.wif_version,
                    target_spacing=self.target_spacing, cltv_height=self.cltv_height, dersig_height=self.dersig_height,
                    rpc_url=self.rpc_url, confirmations=self.confirmations, min_lock_blocks=self.min_lock_blocks,
                    max_lock_blocks=self.max_lock_blocks, default_lock_blocks=self.default_lock_blocks,
                    safety_margin_blocks=self.safety_margin_blocks, fee_per_byte=self.fee_per_byte, dust=self.dust)
        if include_secrets:
            data.update(rpc_user=self.rpc_user, rpc_password=self.rpc_password, rpc_cookie=self.rpc_cookie)
        return data


def _preset(ticker: str, name: str, network: str, pub: int, script: int, wif: int, spacing: int, cltv: int, dersig: int) -> ChainParams:
    return ChainParams(id="%s:%s" % (ticker, network), ticker=ticker, name=name, network=network, decimals=8,
                       pubkey_version=pub, script_version=script, wif_version=wif, target_spacing=spacing,
                       cltv_height=cltv, dersig_height=dersig)


# MazaCore 0.16.4
#   main:    src/chainparams.cpp:84-85 (BIP65 2105603, BIP66 800000), :89 (2 min), :100-102 (50 / 9 / 224)
#   test:    :220-221 (628001 / 100000),            :225 (2 min), :305-307 (88 / 188 / 239)
#   regtest: :273-274 (1351 / 1251),                :276 (2 min), :410-412 (140 / 19 / 239)
MAZA = {
    "main": _preset("maza", "MazaCoin", "main", 50, 9, 224, 120, 2105603, 800000),
    "test": _preset("maza", "MazaCoin", "test", 88, 188, 239, 120, 628001, 100000),
    "regtest": _preset("maza", "MazaCoin", "regtest", 140, 19, 239, 120, 1351, 1251),
}
# Bitcoin Core v0.20.1
#   main:    src/chainparams.cpp:70-71 (388381 / 363725), :77 (10 min), :125-127 (0 / 5 / 128)
#   test:    :178-179 (581885 / 330776), :185 (10 min), :222-224 (111 / 196 / 239)
#   regtest: :263-264 (1351 / 1251),     :270 (10 min), :321-323 (111 / 196 / 239)
BTC = {
    "main": _preset("btc", "Bitcoin", "main", 0, 5, 128, 600, 388381, 363725),
    "test": _preset("btc", "Bitcoin", "test", 111, 196, 239, 600, 581885, 330776),
    "regtest": _preset("btc", "Bitcoin", "regtest", 111, 196, 239, 600, 1351, 1251),
}
PRESETS = {}
for _group in (MAZA, BTC):
    for _params in _group.values():
        PRESETS[_params.id] = _params


class Registry:
    """The set of assets this node trades, keyed by asset id (``maza:main``...)."""

    def __init__(self, assets: Iterable[ChainParams] = ()):
        self.assets: Dict[str, ChainParams] = {}
        for asset in assets:
            self.add(asset)

    def add(self, asset: ChainParams) -> ChainParams:
        if asset.id in self.assets and self.assets[asset.id] is not asset:
            raise AssetError("asset %s is already registered" % asset.id)
        if asset.id != "%s:%s" % (asset.ticker, asset.network):
            raise AssetError("asset id must be '<ticker>:<network>', got %r" % asset.id)
        self.assets[asset.id] = asset
        return asset

    def get(self, asset_id: str) -> ChainParams:
        try:
            return self.assets[asset_id]
        except KeyError:
            raise AssetError("unknown asset %r (connected: %s)" % (asset_id, ", ".join(sorted(self.assets)) or "none"))

    def require_many(self, asset_ids: Iterable[str]) -> None:
        for asset_id in asset_ids:
            self.get(asset_id)

    def __contains__(self, asset_id: str) -> bool:
        return asset_id in self.assets

    def __len__(self) -> int:
        return len(self.assets)

    def ids(self) -> list:
        return sorted(self.assets)

    def public_list(self) -> list:
        return [self.assets[a].to_json() for a in self.ids()]


def _from_config(entry: dict) -> ChainParams:
    """Build a ChainParams from a JSON config entry.

    Either ``preset`` (a known asset id such as "maza:main") plus overrides, or the
    full set of chain constants for an asset that has no preset.
    """
    entry = dict(entry)
    preset_id = entry.pop("preset", None)
    if preset_id:
        if preset_id not in PRESETS:
            raise AssetError("unknown preset %r (available: %s)" % (preset_id, ", ".join(sorted(PRESETS))))
        base = PRESETS[preset_id]
    else:
        base = ChainParams(id="", ticker="", name="", network="", decimals=8, pubkey_version=-1, script_version=-1,
                           wif_version=-1, target_spacing=0, cltv_height=0, dersig_height=0)
    unknown = set(entry) - {f.name for f in base.__dataclass_fields__.values()}
    if unknown:
        raise AssetError("unknown asset settings for %r: %s" % (entry.get("id", preset_id), ", ".join(sorted(unknown))))
    asset = replace(base, **entry) if entry else base
    if not asset.id:
        asset = replace(asset, id="%s:%s" % (asset.ticker, asset.network))
    _check(asset)
    return asset


def _check(asset: ChainParams) -> None:
    problems = []
    if not asset.ticker or not asset.ticker.isalnum() or not asset.ticker.islower():
        problems.append("ticker must be lowercase letters/digits")
    if asset.network not in ("main", "test", "regtest"):
        problems.append("network must be main, test or regtest")
    if asset.id != "%s:%s" % (asset.ticker, asset.network):
        problems.append("id must be '<ticker>:<network>'")
    if not 0 <= asset.pubkey_version <= 255 or not 0 <= asset.script_version <= 255 or not 0 <= asset.wif_version <= 255:
        problems.append("base58 version bytes must be 0..255")
    if asset.pubkey_version < 0:
        problems.append("chain constants missing (use a preset or give pubkey_version/script_version/wif_version)")
    if not 0 <= asset.decimals <= 18:
        problems.append("decimals must be 0..18")
    if asset.target_spacing <= 0:
        problems.append("target_spacing must be positive")
    if asset.network == "main" and asset.cltv_height <= 0:
        problems.append("cltv_height is required (the height CHECKLOCKTIMEVERIFY activated)")
    if asset.confirmations < 0 or asset.min_lock_blocks < 1 or asset.dust < 0 or asset.fee_per_byte < 0:
        problems.append("invalid policy values (confirmations >= 0, min_lock_blocks >= 1, fee/dust >= 0)")
    if asset.max_lock_blocks and asset.max_lock_blocks < asset.min_lock_blocks:
        problems.append("max_lock_blocks is below min_lock_blocks")
    if problems:
        raise AssetError("bad asset configuration: " + "; ".join(problems))


def load_assets(config: dict) -> Registry:
    """Build a Registry from parsed JSON: ``{"assets": [ {...}, ... ]}``.

    Entries that are not dicts or that lack both ``preset`` and ``ticker`` raise AssetError.
    """
    if not isinstance(config, dict):
        raise AssetError("assets configuration must be a JSON object")
    entries = config.get("assets", config if isinstance(config, list) else [])
    if not isinstance(entries, list):
        raise AssetError("'assets' must be a list")
    return Registry(_from_config(e) for e in entries)


def load_assets_file(path: str) -> Registry:
    with open(path, "r", encoding="utf-8") as handle:
        return load_assets(json.load(handle))


def example_config() -> dict:
    """A minimal, valid configuration documenting every setting."""
    return {
        "assets": [
            {"preset": "maza:main", "rpc_url": "http://127.0.0.1:12832", "rpc_cookie": "/home/maza/.maza/.cookie",
             "confirmations": 1, "min_lock_blocks": 10, "fee_per_byte": 1},
            {"preset": "btc:main", "rpc_url": "http://127.0.0.1:8332", "rpc_user": "trader", "rpc_password": "change-me",
             "confirmations": 2, "min_lock_blocks": 6, "fee_per_byte": 2},
            # an asset with no preset - every chain constant spelled out.
            # Values from litecoin-project/litecoin, src/chainparams.cpp (master, fetched 2026-11-24):
            # BIP65Height 918684, BIP66Height 811879, 2.5 minute blocks, 48 / 5 / 176.
            {"ticker": "ltc", "name": "Litecoin", "network": "main", "pubkey_version": 48, "script_version": 5,
             "wif_version": 176, "target_spacing": 150, "cltv_height": 918684, "rpc_url": "http://10.0.0.5:9332"},
        ]
    }


def registry_from_env(env: Optional[Dict[str, str]] = None) -> Registry:
    """Convenience: ``MAZATRADE_ASSETS=/path/assets.json``. Empty registry if unset."""
    env = os.environ if env is None else env
    path = env.get("MAZATRADE_ASSETS")
    return load_assets_file(path) if path else Registry()
