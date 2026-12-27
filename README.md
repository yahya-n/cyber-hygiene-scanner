<div align="center">

# 🛡️ Cyber Hygiene Scanner

**Pre-deployment HTTP security header audits with weighted scoring, actionable remediation, and local JSON/PDF reporting.**

[![PyPI](https://img.shields.io/pypi/v/cyber-hygiene-scanner?style=flat-square&color=287d65)](https://pypi.org/project/cyber-hygiene-scanner/)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776ab?style=flat-square)](https://www.python.org/)
[![CI](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-287d65?style=flat-square)](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/LICENSE)

[Try the Offline Demo](#-try-the-offline-demo) •
[Features](#-features) •
[Dashboard & CLI](#-usage) •
[GitHub Actions](#-check-reports-in-github-actions) •
[Scoring](#-scope-and-interpretation) •
[Security](#-safety-and-privacy)

</div>

---

> [!IMPORTANT]
> **Authorized use only.** Only scan sites you own or have explicit permission to assess. HTTP header checks are a pre-deployment hygiene signal and cannot prove that a site is secure or compliant.

## ⚡ Try the Offline Demo

Test the scanner immediately using synthetic data. Installing downloads the package; running `--demo` makes **zero network requests**. Requires Python `3.11` or `3.12`.

```sh
python -m pip install cyber-hygiene-scanner
cyber-hygiene --demo
```

<details>
<summary><strong>Windows PowerShell</strong> (no execution-policy change required)</summary>

Create a virtual environment and invoke the executables directly inside `.venv\Scripts` to avoid activating the environment:

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install cyber-hygiene-scanner
& .\.venv\Scripts\python.exe --version
$PSVersionTable.PSVersion
& .\.venv\Scripts\cyber-hygiene.exe --demo
```

*Use `py -3.11` in the first command if running Python 3.11.*

</details>

<details>
<summary><strong>Run with uv</strong> (isolated environment)</summary>

Already use [uv](https://docs.astral.sh/uv/)? Run the published version directly without modifying your local environment:

```sh
uvx --python 3.12 --from cyber-hygiene-scanner==0.2.1 cyber-hygiene --demo
```

</details>

<details>
<summary><strong>Run with Docker</strong> (disposable offline container)</summary>

Build once with network access, then run the demo completely offline:

```sh
docker build -t hygiene .
docker run --rm --network none hygiene --demo
```

</details>

### Expected Output (`v0.2.1` · `68/100`)

Four checks pass out of the box. The following three account for the remaining **30 of 95** applicable points:

| Check to Review | Weight | Decision to Make |
| :--- | :---: | :--- |
| **`Content-Security-Policy`** | `20` | Which sources should the browser allow? |
| **`Referrer-Policy`** | `5` | How much URL information should other sites receive? |
| **`Permissions-Policy`** | `5` | Which browser features does the page need? |

**Explore without installing:**
- 🌐 [Download the interactive HTML demo](https://github.com/yahya-n/cyber-hygiene-scanner/raw/refs/heads/main/examples/demo.html) *(save locally and open in your browser—no install, no live requests)*
- 📄 [Inspect the raw JSON example](examples/demo.json)

> [!TIP]
> **What would you do after seeing the score?** [Share demo feedback](https://github.com/yahya-n/cyber-hygiene-scanner/issues/new?template=feedback.yml) to tell us which recommendation you could act on and which needs a better example (please keep feedback public-safe and use synthetic data). If you find the project useful, a GitHub star helps others discover it!

---

## ✨ Features

- **Strict Target Authorization:** Single-read HTTP `HEAD` request restricted to explicitly allowlisted public origins.
- **Hardened Transport:** Full HTTPS certificate verification, destination IP pinning, and zero automatic redirects.
- **7 Core Security Checks:** Evaluates HTTPS, HSTS, Content Security Policy, clickjacking controls, MIME sniffing, Referrer Policy, and Permissions Policy.
- **Transparent Remediation:** Weighted header-hygiene scoring paired with actionable fix guidance for every check.
- **Flexible Outputs:** Local Flask dashboard, CLI JSON output, and optional local PDF report exports.
- **Privacy-First Reports:** Session-bound, expiring dashboard reports with no public report directory.
- **Offline CI Testing:** Automated mock-based test suite with zero live scans in CI.

---

## 👥 Local Team Workspace

Need multi-page reviews or team history? [Set up the Local Team Workspace](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/WORKSPACE.md) for shared history, role-based access, and scheduled offline reviews.

Use the snapshot worker to review supplied configuration evidence from multiple pages—including protected pages—without sharing credentials. Compare scores over time, track remediation, print evidence sheets, and query results through the local API.

---

## 🚀 Usage

### 1. Local Dashboard (From Source)

Requires Python `3.11` or `3.12`. Clone the repository and install dependencies:

```sh
git clone [https://github.com/yahya-n/cyber-hygiene-scanner.git](https://github.com/yahya-n/cyber-hygiene-scanner.git)
cd cyber-hygiene-scanner
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Set your authorized origins in the environment (replace the placeholder with a domain you control), then launch the app:

```sh
# macOS / Linux
export CYBERHYGIENE_ALLOWED_ORIGINS="[https://your-owned-domain.example](https://your-owned-domain.example)"
python run.py
```

```powershell
# Windows PowerShell
$env:CYBERHYGIENE_ALLOWED_ORIGINS = "[https://your-owned-domain.example](https://your-owned-domain.example)"
python run.py
```

Open **`http://127.0.0.1:5000`** in your browser. Multiple comma-separated origins are supported. Leave `CYBERHYGIENE_ALLOWED_ORIGINS` empty to run in offline demo mode only.

> [!CAUTION]
> **Keep the dashboard on loopback (`127.0.0.1`).** The default mode is single-operator, and optional accounts share one local workspace. Do not expose the Flask development server publicly or place it behind a reverse proxy.

### 2. Command Line Interface (CLI)

The CLI enforces the exact same allowlist, validates authorization, and prints JSON to stdout. PDF export is optional and will never overwrite existing files.

```sh
# Print JSON report
python -m app.cli [https://your-owned-domain.example](https://your-owned-domain.example) --authorized

# Print JSON and save a local PDF report
python -m app.cli [https://your-owned-domain.example](https://your-owned-domain.example) --authorized --pdf ./report.pdf
```

---

## ⚙️ Check Reports in GitHub Actions

Validate freshly generated reports in CI without contacting the target server. After checking out this repository, run the local action on a trusted runner (for external repositories, replace `./` with `yahya-n/cyber-hygiene-scanner@<reviewed-commit-sha>`):

```yaml
- uses: ./
  with:
    report: examples/demo.json
    minimum: "68"
    allow-demo: "true"
```

> [!NOTE]
> For real scans, omit `allow-demo` and pass a private, freshly generated report. The action validates the schema, recomputes the weighted score, and enforces the `minimum` threshold. It cannot authenticate report provenance or prove a site is safe. **Never commit live reports to git.**

---

## 📊 Scope and Interpretation

The overall score is calculated as:

$$\text{Score} = \left(\frac{\text{Passing Weight}}{\text{Applicable Total}}\right) \times 100$$

| Check | Weight | Criteria Evaluated |
| :--- | :---: | :--- |
| **HTTPS** | `25` | Transport uses HTTPS with valid TLS verification |
| **CSP** | `20` | `Content-Security-Policy` header exists *(policy effectiveness is not assessed)* |
| **HSTS** *(HTTPS only)* | `15` | Positive `max-age` directive present |
| **Clickjacking** | `15` | Supported `X-Frame-Options` header or CSP `frame-ancestors` directive present |
| **MIME Sniffing** | `10` | `X-Content-Type-Options: nosniff` present |
| **Referrer Policy** | `5` | `Referrer-Policy` header present |
| **Permissions Policy** | `5` | `Permissions-Policy` header present |

*Caveats:* Headers can vary by URL, HTTP method, and status code, and proxies or CDNs may alter responses. Redirect responses are evaluated as received. Failed DNS, TLS, or network checks do not produce a score.

---

## 🔒 Safety and Privacy

Cyber Hygiene Scanner is engineered with strict guardrails for safe, predictable operation:

- **Exact-Origin Enforcement:** Scope is validated before any DNS resolution occurs.
- **Network Restrictions:** Standard HTTP(S) ports only; rejects credentials, paths, query strings, and private, reserved, or non-unicast IP addresses.
- **DNS Rebinding Protection:** DNS answers are validated and pinned to a single IP address while maintaining standard TLS hostname verification.
- **Minimal Footprint:** Sends a single `HEAD` request to `/`. Never follows redirects, submits forms, uploads files, or invokes external network scanning tools.
- **Hardened Local UI:** Binds strictly to `127.0.0.1`, validates local `Host` headers, enforces session CSRF tokens and explicit scan confirmation, limits concurrency, and holds PDF exports briefly in memory. Opt-in history retains results only until deleted.
- **Operational Awareness:** DNS and network requests may be logged by the target. Per-socket timeouts do not act as a global execution deadline.
- **Zero Secrets in Git:** Never commit live scan reports or credentials. Read [SECURITY.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/SECURITY.md) for our full security policy.

---

## 🤝 Contributing

Contributions are welcome! Start by reading [CONTRIBUTING.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CONTRIBUTING.md), pick up a [good first issue](https://github.com/yahya-n/cyber-hygiene-scanner/labels/good%20first%20issue), or [report a bug](https://github.com/yahya-n/cyber-hygiene-scanner/issues/new?template=bug.yml) using synthetic data.

### Running the Test Suite

```sh
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m compileall -q app run.py
```

**Project Documentation:** [Roadmap](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/ROADMAP.md) • [Changelog](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CHANGELOG.md) • [Security Policy](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/SECURITY.md)

---

## 📄 License

Released under the [MIT License](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/LICENSE). Third-party dependencies retain their own licenses.
