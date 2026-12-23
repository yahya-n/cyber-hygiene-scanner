"""CLI for authorized assessments and automation."""
import argparse
import json
import os
import sys
from pathlib import Path

from .scanner import ScanError, normalize_origin, scan, inspect_headers, score


def demo():
    origin = "https://demo.example"
    findings = inspect_headers(origin, [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
    ])
    return {"schema_version": "1", "mode": "demo", "origin": origin,
            "http_status": 200, "score": score(findings), "findings": findings,
            "limitations": "Synthetic example only. No network request or TLS verification occurred."}


def summary(result):
    reviews = [f["check"] for f in result["findings"] if f["status"] == "review"]
    return "\n".join(["Offline demo (synthetic data)", f"Score: {result['score']}/100",
                      f"Checks to review ({len(reviews)}):", *(f"- {name}" for name in reviews)])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", nargs="?", help="Explicit HTTP(S) origin")
    parser.add_argument("--authorized", action="store_true", help="Confirm authorization")
    parser.add_argument("--pdf", type=Path, help="Optional local PDF path; existing files are not overwritten")
    parser.add_argument("--demo", action="store_true", help="Generate a synthetic report offline")
    parser.add_argument("--summary", action="store_true", help="With --demo, print a short text summary instead of JSON")
    args = parser.parse_args(argv)
    if args.demo and (args.origin or args.authorized):
        parser.error("--demo cannot be combined with a target or --authorized")
    if args.summary and not args.demo:
        parser.error("--summary requires --demo")
    if not args.demo and not (args.origin and args.authorized):
        parser.error("an origin and --authorized are required")
    try:
        if args.demo:
            result = demo()
        else:
            scope = {normalize_origin(item.strip()) for item in os.environ.get("CYBERHYGIENE_ALLOWED_ORIGINS", "").split(",") if item.strip()}
            result = scan(args.origin, scope)
        if args.pdf:
            from .report import pdf_report
            with args.pdf.open("xb") as output:
                output.write(pdf_report(result))
        print(summary(result) if args.summary else json.dumps(result, indent=2))
    except (ScanError, OSError) as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
