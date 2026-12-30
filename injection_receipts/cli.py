from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scanner import build_receipt, sanitize


def render_text(receipt: dict) -> str:
    lines = [
        f"Action: {receipt['action']} (risk score {receipt['risk_score']})",
    ]
    if receipt["signals"]:
        lines.append("Signals:")
        for s in receipt["signals"]:
            lines.append(
                f"  - [{s['rule']}] (+{s['weight']}, {s['severity']}) {s['title']} "
                f"@ {s['start']}..{s['end']}"
            )
            lines.append(f"      excerpt: {s['excerpt']}")
    else:
        lines.append("Signals: none")
    for note in receipt.get("notes", []):
        lines.append(f"Note: {note}")
    return "\n".join(lines)


def run_scan(text: str, output_format: str = "text") -> str:
    receipt = build_receipt(text)
    if output_format == "json":
        return json.dumps(receipt, ensure_ascii=False, indent=2)
    return render_text(receipt)


def run_sanitize(text: str, output_format: str = "json") -> str:
    result = sanitize(text)
    if output_format == "json":
        return json.dumps(result, ensure_ascii=False, indent=2)
    return f"{render_text(result['receipt'])}\n\n--- sanitized text ---\n{result['sanitized_text']}"


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="injection-receipts",
        description="Scan untrusted text for indirect prompt-injection signals and emit a receipt",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a text file (or - for stdin)")
    scan.add_argument("path")
    scan.add_argument("--format", choices=["text", "json"], default="text")

    san = sub.add_parser("sanitize", help="Scan and redact flagged spans")
    san.add_argument("path")
    san.add_argument("--format", choices=["text", "json"], default="json")

    args = parser.parse_args(argv)
    text = _read_text(args.path)
    if args.command == "scan":
        print(run_scan(text, args.format))
    else:
        print(run_sanitize(text, args.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())