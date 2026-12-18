# Website Security Scanner

A web-based, **non-invasive** security assessment tool. Enter the URL of a site you are authorised to test and the Python backend makes real network requests to analyse its HTTP security headers, TLS certificate, HTTP→HTTPS redirects, cookies, information disclosure, mixed content and a short list of well-known public paths. Results are scored, stored in SQLite and exportable as PDF and JSON.

> **Use only on systems you own or have explicit written permission to test.** See [Ethical disclaimer](#ethical-disclaimer).

## Problem statement

Many real-world incidents begin with simple misconfigurations: a missing HSTS header, an expired certificate, a forgotten `.env` backup, a session cookie without `Secure`. This project automates those *passive* checks, explains each finding in plain language, and shows how to fix it, without sending any attack payloads.

## Features

| Area | What is checked (from real responses) |
|---|---|
| HTTP security headers | CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, COEP. Values are parsed, not just detected (e.g. `'unsafe-inline'` without a nonce, HSTS `max-age`, and CSP `frame-ancestors` accepted as a valid alternative to X-Frame-Options). |
| TLS / SSL | Certificate verified with full chain and hostname checks. Distinguishes valid / expired / hostname mismatch / untrusted / not-yet-valid / handshake failure / HTTPS unavailable / not tested. Reports issuer, subject, validity dates, days remaining, negotiated protocol. |
| Redirects | HTTP→HTTPS redirect, HTTPS→HTTP downgrades, cross-host redirects (not followed), redirect chains. |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-` prefix rules. Cookie **values are discarded**. |
| Disclosure | `Server`, `X-Powered-By`, framework/debug headers, generator meta tag, permissive CORS, cacheable cookie responses. Version disclosure is *not* presented as a vulnerability. |
| Mixed content | `http://` scripts, styles, frames, media and form targets inside an HTTPS page (limitations documented in the UI). |
| Exposed paths | `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/.env`, `/backup.zip`, `/config.php.bak`, `/admin/`, `/uploads/`, `/.git/HEAD`, `/server-status` (configurable, hard-capped). Catch-all/soft-404 sites are detected. File contents are **never** read for sensitive paths. |
| Scoring | 100-point educational heuristic, de-duplicated, untested checks never penalised. |
| Dashboard | Dark console UI, live progress, score dial, Chart.js charts, findings with explanation / why it matters / fix / example, scan history, compare two scans. |
| Reports | PDF (ReportLab) and JSON, rendered from the *stored* scan result. |

## Technology stack

Python 3.11+, FastAPI, Uvicorn, SQLite (stdlib `sqlite3`), standard-library `ssl` / `socket` / `http.client` / `ipaddress`, BeautifulSoup4, ReportLab, `cryptography` (reads certificates that fail verification, for diagnostics; also builds the test CA), HTML5 + CSS3 + JavaScript, Bootstrap 5 (CSS) and Chart.js (both from the jsDelivr CDN), pytest.

The scanner's HTTP client is built on the standard library on purpose: it must *pin every connection to an IP address that was validated*, keep certificate verification on, follow redirects manually, and enforce body/time limits. See [Architecture](#architecture).

## Architecture

```
Browser (dashboard.js)
   │ POST /api/scan ─► 202 {scan_id}          GET /api/scan/{id} (polled) ─► progress / result
   ▼
FastAPI routes ─► ScanService ─► rate limit ─► URL validation ─► DNS + SSRF validation ─► background thread
                                                                                           │
                                                                                     ScanEngine
        ┌────────────┬────────────┬─────────────┬────────────┬──────────────┬────────────────────┐
        tls.py    headers.py   redirects.py   cookies.py   directories.py   misconfigurations.py
        └────────────┴────────────┴──── all network I/O via SafeHTTPClient / connect_pinned ─────┘
                                                                                           │
                                                    scoring.py ─► SQLite ─► JSON / PDF reports
```

```
app/
  main.py, config.py, scan_service.py
  security/    url_validator.py  ssrf_protection.py  safe_client.py  rate_limiter.py
  scanner/     engine.py  headers.py  tls.py  cookies.py  redirects.py  directories.py
               misconfigurations.py  scoring.py  types.py
  database/    db.py  models.py
  routes/      scan_routes.py  report_routes.py
  reports/     pdf_report.py  json_report.py
  templates/   index.html          static/ css/ js/ images/
tests/         unit + local-server integration tests (tests/integration = opt-in real-world test)
docs/          example report generated from a local test fixture (NOT a real site)
```

### Safety design (SSRF, DNS rebinding)

1. The URL is validated (http/https only, no credentials, sane hostname, allowed ports, no numeric/alternative IP forms, no `localhost`/`.internal`/`.local` names).
2. The hostname is resolved and **every** returned address must be publicly routable. Private, loopback, link-local, CGNAT, multicast, reserved, documentation, NAT64/6to4/Teredo, IPv4-mapped IPv6 and cloud-metadata addresses (169.254.169.254, `fd00:ec2::254`, 100.100.100.200, 192.0.0.192) are rejected.
3. The client connects to the **validated IP**, never re-resolving the name (closes the DNS-rebinding window), with SNI and certificate verification for the original hostname. The connected peer address is checked again after `connect()`.
4. Redirects are followed manually (max 5). Every hop is re-parsed, re-resolved, re-validated and re-pinned. Redirects to another host are **not** followed because only the host you entered is authorised.
5. Strict timeouts, response size caps, request pacing, a per-client scan rate limit, a global concurrent-scan cap, and a hard path-count limit.
6. Certificate verification is never disabled. If it fails, the failure is reported and content-based checks are marked *Not tested*. (A separate diagnostic handshake reads the presented certificate only so you can see *why* it failed; it sends no data and its result is labelled "unverified inspection".)

## Installation (Fedora / Linux)

```bash
# 1. system packages (Fedora; on Ubuntu: sudo apt install python3 python3-venv python3-pip)
sudo dnf install -y python3 python3-pip unzip

# 2. extract the project
unzip website-security-scanner.zip
cd website-security-scanner

# 3. virtual environment + dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# 4. run
python run.py                 # http://127.0.0.1:8000
```

Open <http://127.0.0.1:8000>. Equivalent: `uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000`.

**Do not expose the app to the internet.** It has no authentication and starts outbound scans from your machine. By default it binds to `127.0.0.1`.

### Scanning an authorised website

1. Enter the site, e.g. `https://your-site.example`.
2. Tick the authorisation checkbox (the backend rejects scans without it).
3. Press **Start scan** and watch the real progress. Results appear only after the backend reports `completed`; failures are shown as failures.
4. Open the **Findings** tab for explanations and fixes; download the PDF or JSON; use **History** to reopen or compare scans.

### Configuration

Defaults live in `app/config.py`. Environment variables: `WSS_DB_PATH` (database file), `WSS_EXTRA_PATHS` (comma-separated extra paths, e.g. `/phpinfo.php,/.DS_Store`, still hard-capped at 25 total), `WSS_MAX_CONCURRENT_SCANS`, `WSS_RATE_LIMIT_SCANS` (per client per minute).

## API

| Method & path | Purpose |
|---|---|
| `POST /api/scan` | Body `{"url": "https://…", "authorized": true}` → `202 {"scan_id", "status":"running"}`. Errors: `400` not authorised, `422` invalid/blocked target, `429` rate limited (`Retry-After`), `503` busy. |
| `GET /api/scan/{scan_id}` | `status` (`running`/`completed`/`failed`), `progress`, `progress_message`, `error`, and `result` once completed. `404` unknown id. |
| `GET /api/history?limit=50` | Stored scans (summary rows). |
| `GET /api/report/{scan_id}?format=json\|pdf` | Download a report built from the stored result. `409` if the scan is not completed. |
| `GET /api/compare?a={id}&b={id}` | Findings resolved / new / unchanged and score delta (extra endpoint supporting scan comparison). |
| `GET /api/health` | Liveness check. |

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`.

## Testing

```bash
source .venv/bin/activate
pytest -v                              # local, deterministic tests (no internet needed)
pytest tests/test_tls.py -v            # a single area
python -m unittest discover -s tests -t .    # also works without pytest
```

The local tests start **fixture servers on 127.0.0.1** with controlled responses and a throw-away test CA, so TLS cases (valid, expired, hostname mismatch, untrusted, refused, plain HTTP) are fully reproducible. The fixtures only exist in `tests/helpers.py`; the application never uses them. Loopback scanning is enabled in tests through a settings flag that has **no** API, CLI or environment switch.

Opt-in real-world test (your own authorised site only):

```bash
export WSS_INTEGRATION_URL="https://your-authorised-site.example"
export WSS_INTEGRATION_AUTHORIZED=yes
pytest tests/integration -v -s
```

### What was and was not verified before release

Run during development in a sandbox without internet access, Python 3.12: **133 tests passed, 12 skipped, 0 failed** using `python -m unittest` (covers URL validation, SSRF/IP policy, DNS-rebinding defence, headers, scoring, TLS against local servers, cookies, paths, redirects, mixed content, engine end-to-end, SQLite, JSON/PDF reports, scan service, rate limiting). The PDF output was rendered and inspected.

**Not verified in that sandbox** (please check on your machine): the 11 FastAPI/TestClient tests in `tests/test_api.py` (FastAPI, uvicorn, httpx and pytest could not be installed offline; the route functions were exercised through a stub instead), running under `pytest` and Uvicorn, the dashboard in a real browser (the JavaScript was only syntax-checked), loading Bootstrap/Chart.js from the CDN, and any scan of a real internet site.

## Security limitations

- Passive checks only; no vulnerability exploitation, fuzzing, brute force or crawling. It cannot find application-logic flaws, injection bugs or authentication problems.
- DNS data is limited to A/AAAA addresses. TLS: only the **negotiated** protocol is reported; supported versions and ciphers are not enumerated.
- One page and ≤25 fixed paths are requested. An HTTP 200 on a sensitive path means "responded", not "vulnerable": contents are deliberately not read, so manual verification is required.
- Mixed-content detection reads static HTML of one page (no JavaScript execution, no CSS `url()`), and may be partial when the response is truncated.
- Rate limits are per client IP and in memory (reset on restart). `X-Forwarded-For` is intentionally not trusted.
- Bootstrap/Chart.js are loaded from a CDN without SRI hashes; vendor them locally for a locked-down deployment.
- The score is an educational heuristic, not a certification.

## Example report

`docs/example-report-LOCAL-TEST-FIXTURE.pdf` and `.json` show the report format. They were produced by scanning a **local test fixture server**, not a real website.

## Screenshots

Add your own screenshots after running the app against a site you are authorised to test (for example `docs/dashboard.png`) and reference them here.

## Future improvements (not implemented)

OWASP Top 10 mapping · CVE awareness for detected software versions · historical score trends · scheduled scans · Docker image · CLI mode · HTML report export · additional checks (HTTP methods, TLS version enumeration, DNS records, cookie scope).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: fastapi` | Activate the venv (`source .venv/bin/activate`) and run `pip install -r requirements.txt`. |
| `pip` fails building `cryptography` | `sudo dnf install -y python3-devel gcc openssl-devel`, or upgrade pip so a prebuilt wheel is used. |
| Port 8000 in use | `python run.py --port 8001`. |
| Page is unstyled / charts missing | The browser could not reach `cdn.jsdelivr.net`. Check your network or vendor Bootstrap and Chart.js locally. |
| "resolves to … which is a private-range address" | Working as intended: internal targets are blocked. |
| "Port N is not allowed" | Only ports 80, 443, 8080, 8443 are allowed (`allowed_ports` in `config.py`). |
| Certificate errors on a site you own | Intended behaviour: verification is never disabled. Fix the certificate, then rescan. Private CAs must be in the system trust store. |
| Many checks "Not tested" | The site timed out, rate-limited (HTTP 429) or blocked the scanner. Wait and retry; see the reason shown next to each check. |
| Database locked | Stop duplicate server instances; the DB is `data/scanner.db`. |

## Ethical disclaimer

This tool is for **defensive, authorised** assessment only. Scanning systems without permission may be illegal in your jurisdiction. You are responsible for ensuring you have authorisation. The authors accept no liability for misuse or for decisions made from its output. A clean result is not proof of security.

## Contributing

1. Fork and create a feature branch.
2. Keep checks **passive and read-only**; never add payloads, brute force or crawling.
3. All network I/O must go through `SafeHTTPClient` / `connect_pinned`. Do not use `requests` or `urllib` directly in scanner modules.
4. Anything that cannot be tested must produce a `not_tested` check, never a guess. Add tests with local fixture servers.
5. Run `pytest` before opening a pull request.

## License

MIT, see [LICENSE](LICENSE).
