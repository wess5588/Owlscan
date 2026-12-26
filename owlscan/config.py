"""
Config loader for Owlscan.

Reads a YAML config file describing scope, auth, proxy, and rate-limit
settings. Scope is mandatory -- Owlscan refuses to run without it, since
scope is the thing that keeps the crawler from touching anything the
operator did not explicitly authorize.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(Exception):
    """Raised when the config file is missing, malformed, or missing scope."""


@dataclass
class ScopeConfig:
    allowed_domains: list[str] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=lambda: ["/"])
    auto: bool = False  # if True, allowed_domains is populated at runtime from the target


@dataclass
class AuthConfig:
    cookie: str | None = None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ProxyConfig:
    mode: str = "none"          # none | single | chain | tor
    url: str | None = None      # used when mode == single or tor
    chain_file: str | None = None  # used when mode == chain


@dataclass
class RateLimitConfig:
    requests_per_sec: float = 5.0
    jitter_ms: tuple[int, int] = (0, 0)


@dataclass
class OwlscanConfig:
    scope: ScopeConfig
    auth: AuthConfig
    proxy: ProxyConfig
    rate_limit: RateLimitConfig
    checks: list[str]
    raw: dict[str, Any]


DEFAULT_CHECKS = [
    "headers",
    "cookies",
    "cors",
    "exposed_files",
    "outdated_components",
    "reflected_xss",
    "sqli_basic",
]


def load_config(path: str | Path) -> OwlscanConfig:
    """Load and validate a YAML config file. Raises ConfigError on problems."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"Config file not found: {p}")

    try:
        with p.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Could not parse YAML in {p}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Config file {p} must contain a YAML mapping at the top level")

    scope_raw = data.get("scope") or {}
    auto_scope = bool(scope_raw.get("auto"))

    if not auto_scope and not scope_raw.get("allowed_domains"):
        raise ConfigError(
            "Config must define scope.allowed_domains with at least one domain, "
            "or set scope.auto: true to derive it from the target you pass on "
            "the command line. Owlscan will not run without an explicit scope."
        )

    scope = ScopeConfig(
        allowed_domains=list(scope_raw.get("allowed_domains", [])),
        allowed_paths=list(scope_raw.get("allowed_paths", ["/"])),
        auto=auto_scope,
    )

    auth_raw = data.get("auth", {}) or {}
    auth = AuthConfig(
        cookie=auth_raw.get("cookie"),
        headers=dict(auth_raw.get("headers", {}) or {}),
    )

    proxy_raw = data.get("proxy", {}) or {}
    proxy = ProxyConfig(
        mode=proxy_raw.get("mode", "none"),
        url=proxy_raw.get("url"),
        chain_file=proxy_raw.get("chain_file"),
    )
    if proxy.mode not in ("none", "single", "chain", "tor"):
        raise ConfigError(f"proxy.mode must be one of none/single/chain/tor, got: {proxy.mode}")

    rl_raw = data.get("rate_limit", {}) or {}
    jitter = rl_raw.get("jitter_ms", [0, 0])
    if not (isinstance(jitter, (list, tuple)) and len(jitter) == 2):
        raise ConfigError("rate_limit.jitter_ms must be a two-item list, e.g. [200, 800]")
    rate_limit = RateLimitConfig(
        requests_per_sec=float(rl_raw.get("requests_per_sec", 5.0)),
        jitter_ms=(int(jitter[0]), int(jitter[1])),
    )

    checks = list(data.get("checks", DEFAULT_CHECKS)) or DEFAULT_CHECKS

    return OwlscanConfig(
        scope=scope,
        auth=auth,
        proxy=proxy,
        rate_limit=rate_limit,
        checks=checks,
        raw=data,
    )


def load_proxy_chain(path: str | Path) -> list[str]:
    """Read a proxy chain file: one proxy URL per line, '#' comments ignored."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"Proxy chain file not found: {p}")

    proxies = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        proxies.append(line)

    if not proxies:
        raise ConfigError(f"Proxy chain file {p} has no usable proxy entries")

    return proxies


if __name__ == "__main__":
    # Quick manual check: `python3 -m owlscan.config owlscan.yaml`
    if len(sys.argv) != 2:
        print("Usage: python3 -m owlscan.config <config.yaml>")
        sys.exit(1)
    try:
        cfg = load_config(sys.argv[1])
        print(cfg)
    except ConfigError as e:
        print(f"Config error: {e}")
        sys.exit(1)
