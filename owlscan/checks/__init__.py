"""
Check module registry.

Add new check modules here as they're built. The CLI's --checks flag
filters against the keys in this dict.
"""

from owlscan.checks.headers import HeadersCheck

AVAILABLE_CHECKS = {
    "headers": HeadersCheck,
    # "cookies": CookiesCheck,            # next module to add
    # "cors": CorsCheck,
    # "exposed_files": ExposedFilesCheck,
    # "outdated_components": OutdatedComponentsCheck,
    # "reflected_xss": ReflectedXssCheck,
    # "sqli_basic": SqliBasicCheck,
}


def get_checks(names: list[str]):
    """Return instantiated Check objects for the given names.

    Unknown names are skipped with a note, rather than crashing the scan.
    """
    checks = []
    for name in names:
        cls = AVAILABLE_CHECKS.get(name)
        if cls is None:
            print(f"[owlscan] warning: unknown check '{name}', skipping (not yet implemented?)")
            continue
        checks.append(cls())
    return checks
