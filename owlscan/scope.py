"""
Scope validator for Owlscan.

Every URL must pass through is_in_scope() before it is fetched, crawled,
or tested. This is a hard gate, not a courtesy check -- it is what keeps
the crawler from wandering onto hosts the operator never authorized.
"""

from __future__ import annotations

from urllib.parse import urlparse

from owlscan.config import ScopeConfig


def _domain_matches(host: str, allowed_domain: str) -> bool:
    """Exact match or subdomain match. 'example.com' allows 'app.example.com'."""
    host = host.lower().rstrip(".")
    allowed_domain = allowed_domain.lower().rstrip(".")
    return host == allowed_domain or host.endswith("." + allowed_domain)


def _path_matches(path: str, allowed_paths: list[str]) -> bool:
    if not path:
        path = "/"
    for allowed in allowed_paths:
        if path.startswith(allowed):
            return True
    return False


def is_in_scope(url: str, scope: ScopeConfig) -> bool:
    """Return True only if url's host and path are explicitly allowed."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    if parsed.scheme not in ("http", "https"):
        return False

    host = parsed.hostname or ""
    if not host:
        return False

    if not any(_domain_matches(host, d) for d in scope.allowed_domains):
        return False

    if not _path_matches(parsed.path, scope.allowed_paths):
        return False

    return True


class OutOfScopeError(Exception):
    """Raised by the HTTP wrapper when asked to fetch a URL outside scope."""


def assert_in_scope(url: str, scope: ScopeConfig) -> None:
    if not is_in_scope(url, scope):
        raise OutOfScopeError(f"Refusing to fetch out-of-scope URL: {url}")
