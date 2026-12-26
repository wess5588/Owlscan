"""
Common interface that every check module implements.

A check module is a plain function (or small class) that takes an
HttpResponse for a URL and returns a list of Finding objects. Modules
do not fetch their own URLs beyond what they're given -- that keeps
rate limiting and scope enforcement centralized in the HTTP wrapper.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]


@dataclass
class Finding:
    url: str
    owasp_category: str
    check_name: str
    title: str
    severity: Severity
    confidence: Confidence
    evidence: str
    param: str | None = None
    recommendation: str | None = None


@dataclass
class CheckResult:
    check_name: str
    findings: list[Finding] = field(default_factory=list)


class Check:
    """Base class for check modules. Subclass and implement `name` and `run`."""

    name: str = "base"
    owasp_category: str = "Uncategorized"

    def run(self, response, client) -> list[Finding]:
        """
        response: owlscan.http_client.HttpResponse for the URL being checked
        client:   owlscan.http_client.OwlscanHttpClient, for modules that need
                  to issue extra requests (e.g. sending an XSS probe)
        """
        raise NotImplementedError
