"""JSON-RPC client for Bitcoin Core-style daemons (mazad, bitcoind, ...).

Standard library only. Supports HTTP basic authentication and the ``.cookie``
file a daemon writes when started without ``-rpcpassword``.
"""
import base64
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Tuple


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str):
        super().__init__("rpc error %s: %s" % (code, message))
        self.code = code
        self.message = message


class RpcTransportError(RuntimeError):
    """The daemon could not be reached or answered with something that is not JSON-RPC."""


class RpcClient:
    def __init__(self, url: str, user: str = "", password: str = "", cookie: str = "", timeout: float = 30.0):
        if not url.startswith(("http://", "https://")):
            raise ValueError("rpc url must start with http:// or https://")
        self.url = url
        self.user = user
        self.password = password
        self.cookie = cookie
        self.timeout = timeout

    def _auth_header(self) -> str:
        if self.cookie:
            # The daemon writes "<username>:<hex password>" and compares the Basic
            # credentials against that text verbatim (MazaCore 0.16.4 src/rpc/protocol.cpp,
            # GenerateAuthCookie / GetAuthCookie; src/httprpc.cpp). No decoding.
            try:
                with open(self.cookie, "r", encoding="utf-8") as handle:
                    text = handle.readline().strip()
            except OSError as exc:
                raise RpcTransportError("cannot read rpc cookie file %s: %s" % (self.cookie, exc)) from None
            if ":" not in text:
                raise RpcTransportError("malformed rpc cookie file %s" % self.cookie)
            user, password = text.split(":", 1)
        else:
            user, password = self.user, self.password
        if not user and not password:
            return ""
        token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
        return "Basic " + token

    def call(self, method: str, *params: Any) -> Any:
        """One RPC call. Returns ``result``; raises RpcError for daemon errors."""
        payload = json.dumps({"jsonrpc": "1.0", "id": "mazatrade", "method": method, "params": list(params)}).encode()
        request = urllib.request.Request(self.url, data=payload, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("Authorization", self._auth_header())
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise RpcTransportError("rpc authentication failed (%d) for %s" % (exc.code, self.url)) from None
            raise RpcTransportError("rpc http error %d for %s" % (exc.code, self.url)) from None
        except (urllib.error.URLError, OSError) as exc:
            raise RpcTransportError("cannot reach rpc at %s: %s" % (self.url, exc)) from None
        try:
            reply = json.loads(body)
        except ValueError:
            raise RpcTransportError("rpc at %s did not return JSON (%r)" % (self.url, body[:80])) from None
        if not isinstance(reply, dict):
            raise RpcTransportError("unexpected rpc reply %r" % (reply,))
        if reply.get("error") is not None:
            error = reply["error"]
            raise RpcError(int(error.get("code", -1)), str(error.get("message", error)))
        return reply.get("result")

    def wait_ready(self, attempts: int = 60, delay: float = 1.0) -> int:
        """Block until the daemon answers ``getblockcount``; returns the height."""
        last = None
        for _ in range(attempts):
            try:
                return int(self.call("getblockcount"))
            except RpcError as exc:
                last = exc
                if exc.code != -28:      # -28: warming up / loading block index
                    raise
            except RpcTransportError as exc:
                last = exc
            time.sleep(delay)
        raise RpcTransportError("daemon at %s not ready: %s" % (self.url, last))


def parse_amount(value: Any, decimals: int = 8) -> int:
    """Convert an RPC amount (a JSON float in coins) to integer units exactly."""
    if isinstance(value, bool) or value is None:
        raise RpcError(-1, "missing amount")
    if isinstance(value, int):
        return value * 10 ** decimals
    text = repr(float(value))
    if "e" in text or "E" in text:
        raise RpcError(-1, "unexpected scientific notation in amount %r" % (value,))
    whole, _, frac = text.partition(".")
    frac = (frac + "0" * decimals)[:decimals]
    return int(whole) * 10 ** decimals + int(frac)


def split_address_port(url: str) -> Tuple[str, int]:
    """``http://host:port`` -> (host, port); defaults to 80/443 when absent."""
    rest = url.split("://", 1)[-1]
    rest = rest.split("/", 1)[0]
    host, _, port = rest.rpartition(":")
    if not host:
        host, port = rest, ""
    if port.isdigit():
        return host, int(port)
    return rest, 443 if url.startswith("https://") else 80
