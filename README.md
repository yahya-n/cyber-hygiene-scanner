# Cyber Hygiene Scanner

[![PyPI](https://img.shields.io/pypi/v/cyber-hygiene-scanner)](https://pypi.org/project/cyber-hygiene-scanner/)
[![CI](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-287d65)](LICENSE)

Review HTTP security headers before a deployment. Get a weighted score, a recommendation for each check, and a JSON or PDF report you can keep locally.

## Try the offline demo

Use a Python 3.11 or 3.12 virtual environment. Installation downloads the package. The demo uses synthetic data and makes no network requests.

```sh
python -m pip install cyber-hygiene-scanner
cyber-hygiene --demo
```

On **Windows PowerShell**, create the virtual environment and run the installed executables directly:

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install cyber-hygiene-scanner
& .\.venv\Scripts\python.exe --version
$PSVersionTable.PSVersion
& .\.venv\Scripts\cyber-hygiene.exe --demo
```

Use `py -3.11` in the first command when using Python 3.11. Calling the executables inside `.venv\Scripts` avoids activating the environment, so no PowerShell execution-policy change is needed.

Already use [uv](https://docs.astral.sh/uv/)? Try the published version in an isolated environment.

```sh
uvx --python 3.12 --from cyber-hygiene-scanner==0.2.1 cyber-hygiene --demo
```

**Expected result for v0.2.1 · 68/100**. Four checks pass. These three account for the remaining 30 of 95 applicable points.

| Check to review | Weight | What to decide |
| --- | ---: | --- |
| Content-Security-Policy | 20 | Which sources should the browser allow? |
| Referrer-Policy | 5 | How much URL information should other sites receive? |
| Permissions-Policy | 5 | Which browser features does the page need? |

[Download and open the interactive HTML demo](https://github.com/yahya-n/cyber-hygiene-scanner/raw/refs/heads/main/examples/demo.html) (save the file locally and open it in your browser; no installation or live requests) · [Read the original JSON example](examples/demo.json) · [Share demo feedback](https://github.com/yahya-n/cyber-hygiene-scanner/issues/new?template=feedback.yml) · [Browse starter issues](https://github.com/yahya-n/cyber-hygiene-scanner/labels/good%20first%20issue)

**What would you do after seeing the score?** Tell us which recommendation you could act on and which needs a better example. Please keep feedback public-safe and use synthetic data. If you find the project useful, a GitHub star helps others discover it.

Only check sites you own or have permission to assess. Header checks cannot establish that a site is secure or compliant.

## Local team workspace

[Set up shared history, role-based access and scheduled offline reviews](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/WORKSPACE.md). Use the snapshot worker to review supplied configuration evidence from multiple pages, including protected pages, without sharing credentials. Compare scores, track remediation, print evidence sheets and read results through the local API.

## Features

- Single-read HTTP HEAD request to explicitly authorized public origins.
- HTTPS certificate verification and destination IP pinning; no automatic redirects.
- Checks for HTTPS, HSTS, Content Security Policy, clickjacking controls, MIME sniffing, Referrer Policy and Permissions Policy.
- Weighted, transparent header-hygiene score and remediation guidance.
- Local Flask dashboard, command-line JSON reports and optional PDF export.
- Session-bound, expiring dashboard reports, no public report directory.
- Automated tests using mocks; no live scans in CI.

## Docker demo

For a disposable CLI container, build once with network access and run the demo offline.

```sh
docker build -t hygiene .
docker run --rm --network none hygiene --demo
```

## Run the dashboard from source

Requires Python 3.11 or 3.12. Clone the repository and install:

```sh
git clone https://github.com/yahya-n/cyber-hygiene-scanner.git
cd cyber-hygiene-scanner
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`. Set your authorized origins in the environment before starting the app. The following is a placeholder; replace it with a domain you control.

```sh
export CYBERHYGIENE_ALLOWED_ORIGINS="https://your-owned-domain.example"
python run.py
```

Open `http://127.0.0.1:5000`. On PowerShell, set the variable with `$env:CYBERHYGIENE_ALLOWED_ORIGINS = "https://your-owned-domain.example"`. Multiple comma-separated origins are supported. Leave the allowlist empty to use only the offline demo.

**Keep the dashboard on loopback.** The default mode is single-operator. Optional accounts share one local workspace. Do not publish the Flask development server or put it behind a reverse proxy.

## Command line

The CLI uses the exact same allowlist, validates authorization and prints JSON. The PDF output path is optional; existing files are not overwritten.

```sh
python -m app.cli https://your-owned-domain.example --authorized
python -m app.cli https://your-owned-domain.example --authorized --pdf ./report.pdf
```

## Check reports in GitHub Actions

After checking out this repository, use the local action on a trusted runner. For other projects replace `./` with `yahya-n/cyber-hygiene-scanner@<reviewed-commit-sha>`. The action installs its validator, then reads a local file without contacting the target.

```yaml
- uses: ./
  with:
    report: examples/demo.json
    minimum: "68"
    allow-demo: "true"
```

For real reports, omit `allow-demo` and pass a private, freshly generated file. The action validates the schema, recomputes the weighted score and checks the threshold. It cannot authenticate the report or prove a site is safe. Never commit live reports.

## Scope and interpretation

| Check | Weight | Meaning |
|---|---:|---|
| HTTPS | 25 | Transport uses HTTPS with TLS validation |
| HSTS (HTTPS responses only) | 15 | Positive max-age present |
| CSP | 20 | Policy header exists; effectiveness not assessed |
| Clickjacking | 15 | Framing restricted by frame-ancestors, or by X-Frame-Options when that directive is absent |
| MIME sniffing | 10 | nosniff present |
| Referrer policy | 5 | Header present |
| Permissions policy | 5 | Header present |

The score is the passing weight divided by the applicable total, multiplied by 100. Headers can differ by URL, HTTP method and status. A proxy or CDN may alter the result. The clickjacking check is a bounded header heuristic: it flags source lists that allow every site, but does not fully validate CSP or judge whether listed sites are trustworthy. Redirect responses are evaluated as received, and a failed DNS/TLS/network check does not produce a score.

### Safety and privacy

* Explicit exact-origin scope is enforced before resolving DNS.
* Only standard HTTP(S) ports; no credentials, paths, query strings or private/reserved/non-unicast addresses.
* DNS answers are checked and one address is pinned to reduce rebinding risk. Standard TLS verification uses the original hostname.
* The server sends a HEAD request to the root, never follows redirects, submits forms, uploads files or invokes network scanning tools.
* The web UI binds to 127.0.0.1, validates local Host headers, requires a session CSRF token and confirmation, limits scan concurrency and keeps PDF downloads briefly in memory. Opt-in history retains results until deletion.
* Operate only in authorized environments. DNS and network activity can be logged by the target. The per-socket timeout is not an overall execution deadline.
* No reports or credentials should be checked into git. See [SECURITY.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/SECURITY.md).

## Contribute

Start with the [contributor guide](CONTRIBUTING.md). Pick an open [good first issue](https://github.com/yahya-n/cyber-hygiene-scanner/labels/good%20first%20issue) or [report a bug](https://github.com/yahya-n/cyber-hygiene-scanner/issues/new?template=bug.yml) using synthetic data.

### Run the tests

```sh
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m compileall -q app run.py
```

See [CONTRIBUTING.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CONTRIBUTING.md), [ROADMAP.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/ROADMAP.md) and [CHANGELOG.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CHANGELOG.md).

## License

Released under the [MIT license](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/LICENSE). Dependencies retain their own licenses.
