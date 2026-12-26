"""Bounded, read-only HTTP hygiene checks for explicitly configured origins."""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit

TIMEOUT = 8
USER_AGENT = "CyberHygieneScanner/0.2"
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# frame-ancestors sources that match every site: a bare web scheme or host wildcard.
ANY_ANCESTOR = re.compile(r"https?:|(?:https?://)?\*(?::(?:\*|[0-9]+))?/?", re.I)


class ScanError(ValueError):
    """A safe, user-facing scan failure."""


def normalize_origin(value: str) -> str:
    """Require an explicit HTTP(S) origin, no credentials, paths or nonstandard ports."""
    if not isinstance(value, str) or len(value) > 300 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ScanError("Enter a valid HTTP(S) origin.")
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
        port = parsed.port
    except (ValueError, UnicodeError):
        raise ScanError("Enter a valid HTTP(S) origin.") from None
    if (parsed.scheme not in {"http", "https"} or not DOMAIN.fullmatch(host)
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
            or "?" in value or "#" in value or "\\" in value):
        raise ScanError("Use an HTTP(S) domain origin without credentials, query, or path.")
    default_port = 443 if parsed.scheme == "https" else 80
    if port not in {None, default_port}:
        raise ScanError("Only standard HTTP and HTTPS ports are supported.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScanError("IP literals are not supported.")
    return f"{parsed.scheme}://{host}"


def public_address(host: str, port: int) -> str:
    """Resolve once; reject the entire answer if any destination is non-public."""
    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(result[4][0]) for result in results]
    except (OSError, ValueError):
        raise ScanError("Target DNS resolution failed.") from None
    if not addresses or any(not a.is_global or a.is_multicast or a.is_reserved
                            or a.is_loopback or a.is_link_local or a.is_unspecified
                            or getattr(a, "ipv4_mapped", None) is not None
                            for a in addresses):
        raise ScanError("Target must resolve exclusively to public unicast addresses.")
    return str(addresses[0])


def frame_ancestors(policies: list[str]) -> list[list[str]]:
    """Return the effective frame-ancestors sources of each policy that sets them."""
    found = []
    for policy in ",".join(policies).split(","):
        for directive in policy.split(";"):
            # CSP separates tokens with ASCII whitespace only; str.split() also accepts Unicode.
            name, *sources = re.split(r"[\t\n\f\r ]+", directive.strip("\t\n\f\r "))
            if name.lower() == "frame-ancestors":
                found.append(sources)
                break  # Browsers ignore repeated directives within one policy.
    return found


def clickjacking_protected(policies: list[str], frame_options: list[str]) -> bool:
    ancestors = frame_ancestors(policies)
    if ancestors:
        # Browsers ignore X-Frame-Options when frame-ancestors is present. All
        # policies are enforced, so one restrictive source list is sufficient.
        return any(not any(ANY_ANCESTOR.fullmatch(s) for s in sources) for sources in ancestors)
    return any(re.search(r"^\s*(?:deny|sameorigin)\s*$", v, re.I) for v in frame_options)


def inspect_headers(origin: str, headers: list[tuple[str, str]]) -> list[dict]:
    values: dict[str, list[str]] = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value)
    findings = []

    def record(check, passed, remediation, weight):
        findings.append({"check": check, "status": "pass" if passed else "review",
                         "recommendation": remediation, "weight": weight})

    def has(name):
        return any(v.strip() for v in values.get(name, []))

    def contains(name, pattern):
        return any(re.search(pattern, v, re.I) for v in values.get(name, []))

    https = origin.startswith("https://")
    record("HTTPS transport", https, "Serve the site over HTTPS with a valid certificate.", 25)
    if https:
        record("Strict-Transport-Security", contains("strict-transport-security", r"(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*\s*(?:;|$)"),
               "Set a positive HSTS max-age after validating HTTPS readiness.", 15)
    record("Content-Security-Policy", has("content-security-policy"),
           "Define and test a restrictive Content Security Policy.", 20)
    record("Clickjacking protection",
           clickjacking_protected(values.get("content-security-policy", []), values.get("x-frame-options", [])),
           "Define frame-ancestors or an appropriate X-Frame-Options policy.", 15)
    record("X-Content-Type-Options", contains("x-content-type-options", r"^\s*nosniff\s*$"),
           "Use X-Content-Type-Options: nosniff.", 10)
    record("Referrer-Policy", has("referrer-policy"),
           "Set a privacy-conscious policy such as strict-origin-when-cross-origin.", 5)
    record("Permissions-Policy", has("permissions-policy"),
           "Restrict browser features to those needed by the application.", 5)
    return findings


def score(findings: list[dict]) -> int:
    total = sum(f["weight"] for f in findings)
    passed = sum(f["weight"] for f in findings if f["status"] == "pass")
    return round(100 * passed / total) if total else 0


def scan(origin: str, allowed_origins: set[str]) -> dict:
    origin = normalize_origin(origin)
    if origin not in allowed_origins:
        raise ScanError("Target is not in the operator's configured authorization scope.")
    parsed = urlsplit(origin)
    host = parsed.hostname
    port = 443 if parsed.scheme == "https" else 80
    address = public_address(host, port)
    # The verified address is pinned for the connection. The original hostname
    # remains the HTTP Host header and HTTPS TLS verification/SNI identity.
    connection = (http.client.HTTPSConnection(host, port, timeout=TIMEOUT,
                                              context=ssl.create_default_context())
                  if parsed.scheme == "https" else http.client.HTTPConnection(host, port, timeout=TIMEOUT))
    # Establish the socket to the validated address before invoking HTTPConnection.
    # http.client does not follow redirects; no bodies, cookies or credentials are sent.
    try:
        sock = socket.create_connection((address, port), timeout=TIMEOUT)
        try:
            if parsed.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            connection.sock = sock
        except BaseException:
            sock.close()
            raise
        connection.request("HEAD", "/", headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
        response = connection.getresponse()
        findings = inspect_headers(origin, response.getheaders())
        return {"schema_version": "1", "mode": "live",
                "origin": origin, "http_status": response.status,
                "score": score(findings), "findings": findings,
                "limitations": "Header presence is not proof of security or OWASP compliance; redirects are not followed."}
    except (OSError, http.client.HTTPException):
        raise ScanError("The target could not be reached securely. No findings were produced.") from None
    finally:
        connection.close()
