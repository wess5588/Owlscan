"""
Owlscan CLI.

This first slice wires together: config loading, scope validation (via
the HTTP wrapper), a single-URL fetch, and whichever check modules are
requested. No crawler yet -- it scans exactly the URL you give it.
"""

from __future__ import annotations

import argparse
import logging
import sys
from urllib.parse import urlparse

from owlscan.checks import get_checks
from owlscan.config import ConfigError, load_config
from owlscan.http_client import build_client
from owlscan.scope import OutOfScopeError


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="owlscan",
        description="Owlscan -- OWASP Top 10 command-line scanner (authorized targets only).",
    )
    parser.add_argument("target", help="Base URL to scan, e.g. https://app.example-lab.com")
    parser.add_argument("-c", "--config", required=True, help="Path to YAML config file")
    parser.add_argument(
        "--checks",
        help="Comma-separated check modules to run (default: all from config)",
        default=None,
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.version:
        print("owlscan 0.1.0")
        return 0

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"[owlscan] config error: {exc}", file=sys.stderr)
        return 1

    if config.scope.auto:
        target_host = urlparse(args.target).hostname
        if not target_host:
            print(f"[owlscan] could not parse a hostname from target: {args.target}", file=sys.stderr)
            return 1
        if target_host not in config.scope.allowed_domains:
            config.scope.allowed_domains.append(target_host)
        print(f"[owlscan] scope.auto is on -- scope limited to: {target_host}")

    check_names = args.checks.split(",") if args.checks else config.checks
    checks = get_checks(check_names)
    if not checks:
        print("[owlscan] no valid checks selected, nothing to do.", file=sys.stderr)
        return 1

    try:
        client = build_client(config)
    except ValueError as exc:
        print(f"[owlscan] proxy config error: {exc}", file=sys.stderr)
        return 1

    all_findings = []
    try:
        try:
            response = client.get(args.target)
        except OutOfScopeError as exc:
            print(f"[owlscan] {exc}", file=sys.stderr)
            print(
                "[owlscan] add this host to scope.allowed_domains in your config file.",
                file=sys.stderr,
            )
            return 1

        print(f"[owlscan] fetched {response.url} -> {response.status_code}")

        for check in checks:
            findings = check.run(response, client)
            all_findings.extend(findings)
    finally:
        client.close()

    _print_report(all_findings)
    return 0


def _print_report(findings) -> None:
    if not findings:
        print("\n[owlscan] no findings.")
        return

    print(f"\n[owlscan] {len(findings)} finding(s):\n")
    for f in findings:
        print(f"- [{f.severity.upper()}] ({f.confidence} confidence) {f.title}")
        print(f"    category: {f.owasp_category}")
        print(f"    url:      {f.url}")
        print(f"    evidence: {f.evidence}")
        if f.recommendation:
            print(f"    fix:      {f.recommendation}")
        print()


if __name__ == "__main__":
    sys.exit(main())
