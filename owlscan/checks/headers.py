"""
Security misconfiguration check: missing or weak security headers.

This is the simplest possible check module, used to prove out the
module interface end-to-end: it only looks at a response already
fetched by the HTTP wrapper and returns findings, with no extra
requests needed.
"""

from __future__ import annotations

from owlscan.checks.base import Check, Finding

# header_name -> (severity, recommendation)
EXPECTED_HEADERS = {
    "content-security-policy": (
        "medium",
        "Add a Content-Security-Policy header to restrict script/style sources.",
    ),
    "x-frame-options": (
        "medium",
        "Add X-Frame-Options (or frame-ancestors in CSP) to prevent clickjacking.",
    ),
    "x-content-type-options": (
        "low",
        "Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.",
    ),
    "strict-transport-security": (
        "medium",
        "Add Strict-Transport-Security (HSTS) to enforce HTTPS on future requests.",
    ),
    "referrer-policy": (
        "low",
        "Add a Referrer-Policy header to limit what's leaked via the Referer header.",
    ),
}

# header_name -> value substrings considered unsafe, with a note why
UNSAFE_VALUES = {
    "access-control-allow-origin": (
        "*",
        "high",
        "CORS is wide open (Access-Control-Allow-Origin: *). "
        "Restrict to specific trusted origins, especially if credentials are allowed.",
    ),
}


class HeadersCheck(Check):
    name = "headers"
    owasp_category = "A05:2021 Security Misconfiguration"

    def run(self, response, client) -> list[Finding]:
        findings: list[Finding] = []
        # Normalize header names to lowercase for lookup; httpx already
        # gives case-insensitive access, but we iterate our own dict.
        lower_headers = {k.lower(): v for k, v in response.headers.items()}

        for header_name, (severity, recommendation) in EXPECTED_HEADERS.items():
            if header_name not in lower_headers:
                findings.append(
                    Finding(
                        url=response.url,
                        owasp_category=self.owasp_category,
                        check_name=self.name,
                        title=f"Missing security header: {header_name}",
                        severity=severity,
                        confidence="high",
                        evidence=f"Response headers did not include '{header_name}'.",
                        recommendation=recommendation,
                    )
                )

        for header_name, (bad_value, severity, recommendation) in UNSAFE_VALUES.items():
            value = lower_headers.get(header_name)
            if value and bad_value in value:
                findings.append(
                    Finding(
                        url=response.url,
                        owasp_category=self.owasp_category,
                        check_name=self.name,
                        title=f"Unsafe value for {header_name}",
                        severity=severity,
                        confidence="high",
                        evidence=f"{header_name}: {value}",
                        recommendation=recommendation,
                    )
                )

        return findings
