# Owlscan

A Linux terminal tool for identifying the most commonly occurring and
reliably detectable issues from the OWASP Top 10 web application risk
categories.

> **Status: early / in development.** Owlscan currently scans a single
> URL with one check module (security headers). See
> [Roadmap](#roadmap) below for what's coming next.

## ⚠️ Authorized use only

Owlscan sends crafted HTTP requests, and future versions will send
payloads used to detect injection flaws. **Only run it against:**

- Systems you own
- Lab targets built for testing (e.g. [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), DVWA)
- Targets covered by a signed penetration testing authorization

Running it against a system without the owner's permission may be
illegal in your jurisdiction, regardless of intent.

## What it does

Owlscan is built around a scope-limited HTTP client and a set of
independent, pluggable check modules. It currently includes:

| Module | OWASP Category | What it checks |
|---|---|---|
| `headers` | A05:2021 Security Misconfiguration | Missing/weak security headers (CSP, HSTS, X-Frame-Options, etc.), overly permissive CORS |

More modules (cookies, exposed files, outdated components, reflected
XSS, basic SQL injection) and a crawler are planned — see
[Roadmap](#roadmap).

## Installation

Requires Linux and Python 3.10+.

```bash
git clone https://github.com/wess5588/Owlscan.git
cd Owlscan

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

## Usage

1. Copy the example config and edit it:

```bash
cp owlscan.yaml.example owlscan.yaml
```

2. Set a scope. Either list the domains you're authorized to scan:

```yaml
scope:
  allowed_domains:
    - app.example-lab.com
  allowed_paths:
    - /
```

or use `auto: true` to automatically scope each run to whatever target
you pass on the command line, so you don't have to edit the config
every time:

```yaml
scope:
  auto: true
  allowed_paths:
    - /
```

Owlscan refuses to run without an explicit scope — this is a hard
gate, not a default, and it's what keeps a scan from touching anything
you didn't authorize.

3. Run a scan:

```bash
python3 -m owlscan.cli http://localhost:3000/ -c owlscan.yaml -v
```

Example output:

```
[owlscan] scope.auto is on -- scope limited to: localhost
[owlscan] fetched http://localhost:3000/ -> 200

[owlscan] 4 finding(s):

- [MEDIUM] (high confidence) Missing security header: content-security-policy
    category: A05:2021 Security Misconfiguration
    url:      http://localhost:3000/
    evidence: Response headers did not include 'content-security-policy'.
    fix:      Add a Content-Security-Policy header to restrict script/style sources.
...
```

### Testing locally with Juice Shop

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop
python3 -m owlscan.cli http://localhost:3000/ -c owlscan.yaml -v
```

## Configuration reference

See [`owlscan.yaml.example`](./owlscan.yaml.example) for the full set
of options, including proxy and rate-limit settings (proxy chaining
and rate limiting are configured but not yet fully wired into every
code path — see Roadmap).

## Architecture

```
Config/CLI -> Scope Validator -> HTTP Client -> Check Modules -> Report
                                      |
                        (proxy + rate limiting applied here)
```

- **Config loader** (`owlscan/config.py`) — reads scope, auth, proxy,
  and rate-limit settings from YAML.
- **Scope validator** (`owlscan/scope.py`) — the mandatory gate every
  URL passes through before being fetched.
- **HTTP client wrapper** (`owlscan/http_client.py`) — the single
  chokepoint for all outbound requests; applies scope enforcement,
  proxy routing, and rate limiting.
- **Check modules** (`owlscan/checks/`) — independent, pluggable
  modules, each implementing a common interface and returning a list
  of `Finding` objects.
- **CLI** (`owlscan/cli.py`) — wires the above together and prints a
  report.

## Roadmap

- [ ] `cookies` check (missing Secure/HttpOnly/SameSite flags)
- [ ] `exposed_files` check (`.env`, `.git`, backups, debug endpoints)
- [ ] `outdated_components` check (version fingerprinting + OSV lookup)
- [ ] `reflected_xss` check
- [ ] `sqli_basic` check (error-based + boolean-based detection)
- [ ] Crawler (currently Owlscan only scans the single URL you give it)
- [ ] Proxy chain rotation (config exists, rotation logic not yet implemented)
- [ ] JSON/HTML report output
- [ ] Authenticated scan support (cookie/header auth is parsed but not
      fully exercised end-to-end yet)

## Disclaimer

Owlscan is a personal/educational project in active development.
Findings should be verified manually — automated scanners produce
false positives and false negatives, and several OWASP Top 10
categories (e.g. Broken Access Control, Insecure Design) cannot be
reliably detected by automated tooling at all. Use judgment, not just
tool output.
