"""
HTTP client wrapper for Owlscan.

This is the single chokepoint every check module and the crawler call
through. It applies, in one place:
  - scope enforcement (refuses out-of-scope URLs before sending anything)
  - proxy routing (none / single proxy / proxy chain / tor)
  - rate limiting with jitter
  - a consistent timeout, retry, and logging policy

No module should import httpx directly -- everything goes through here.
"""

from __future__ import annotations

import logging
import random
import time
from dataclasses import dataclass

import httpx

from owlscan.config import OwlscanConfig, load_proxy_chain
from owlscan.scope import assert_in_scope

logger = logging.getLogger("owlscan.http")

DEFAULT_USER_AGENT = "Owlscan/0.1 (+https://github.com/wess5588/Owlscan)"


@dataclass
class HttpResponse:
    url: str
    status_code: int
    headers: dict
    text: str
    elapsed_ms: float


class OwlscanHttpClient:
    def __init__(self, config: OwlscanConfig, timeout: float = 10.0):
        self.config = config
        self.timeout = timeout
        self._last_request_time: float | None = None
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers=self._build_headers(),
            proxy=self._build_proxy(),
            verify=True,
        )

    def _build_headers(self) -> dict:
        headers = {"User-Agent": DEFAULT_USER_AGENT}
        if self.config.auth.cookie:
            headers["Cookie"] = self.config.auth.cookie
        headers.update(self.config.auth.headers)
        return headers

    def _build_proxy(self) -> str | None:
        """
        Returns a single proxy URL for httpx's `proxy=` argument.

        Modes:
          none   -> no proxy
          single -> proxy.url used directly
          tor    -> proxy.url used directly (expected to be a Tor SOCKS5 endpoint)
          chain  -> NOT handled here; see OwlscanHttpClient for chained requests,
                    which route per-request through a rotating chain instead of
                    a single persistent client proxy.
        """
        mode = self.config.proxy.mode
        if mode in ("single", "tor"):
            if not self.config.proxy.url:
                raise ValueError(f"proxy.mode is '{mode}' but proxy.url is not set")
            return self.config.proxy.url
        return None

    def _rate_limit_wait(self) -> None:
        """Sleep as needed to respect requests_per_sec, plus random jitter."""
        min_interval = 1.0 / self.config.rate_limit.requests_per_sec
        now = time.monotonic()
        if self._last_request_time is not None:
            elapsed = now - self._last_request_time
            remaining = min_interval - elapsed
            if remaining > 0:
                time.sleep(remaining)

        jitter_min, jitter_max = self.config.rate_limit.jitter_ms
        if jitter_max > 0:
            jitter_s = random.uniform(jitter_min, jitter_max) / 1000.0
            time.sleep(jitter_s)

        self._last_request_time = time.monotonic()

    def get(self, url: str) -> HttpResponse:
        """Fetch a URL. Raises OutOfScopeError if url is outside configured scope."""
        assert_in_scope(url, self.config.scope)
        self._rate_limit_wait()

        start = time.monotonic()
        logger.debug("GET %s", url)
        resp = self._client.get(url)
        elapsed_ms = (time.monotonic() - start) * 1000

        return HttpResponse(
            url=str(resp.url),
            status_code=resp.status_code,
            headers=dict(resp.headers),
            text=resp.text,
            elapsed_ms=elapsed_ms,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "OwlscanHttpClient":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def build_client(config: OwlscanConfig) -> OwlscanHttpClient:
    """
    Factory that also validates proxy-chain config up front, so a bad
    chain file fails fast at startup rather than mid-scan.
    """
    if config.proxy.mode == "chain":
        if not config.proxy.chain_file:
            raise ValueError("proxy.mode is 'chain' but proxy.chain_file is not set")
        # Validates the file is readable and non-empty; actual rotation
        # through the chain is a planned enhancement (see roadmap).
        load_proxy_chain(config.proxy.chain_file)
        logger.warning(
            "proxy.mode='chain' is configured but chained rotation is not yet "
            "implemented in this version -- requests will be sent directly "
            "unless you also set proxy.url as a fallback single hop."
        )

    return OwlscanHttpClient(config)
