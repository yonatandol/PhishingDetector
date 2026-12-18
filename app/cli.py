"""CLI entrypoint for the Email Phishing Detector (Assignment 1).

Usage examples:
    python app/cli.py app/samples/phishing_plain.txt
    python app/cli.py app/samples/phishing_paypal.eml --json
    python app/cli.py --history
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Allow running both as `python app/cli.py` and `python -m app.cli`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.detector import ScanResult, analyze_email_bytes  # noqa: E402

HISTORY_FILE = PROJECT_ROOT / ".local_history.json"
MAX_HISTORY_ITEMS = 100


def _load_history() -> list[dict]:
    if not HISTORY_FILE.exists():
        return []
    try:
        return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def _record_history(file_path: Path, result: ScanResult) -> None:
    history = _load_history()
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "cli",
        "filename": file_path.name,
        "sender": result.metadata.get("sender", ""),
        "subject": result.metadata.get("subject", ""),
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "is_phishing": result.is_phishing,
        "indicator_count": len(result.indicators),
    }
    history.insert(0, entry)
    HISTORY_FILE.write_text(
        json.dumps(history[:MAX_HISTORY_ITEMS], indent=2),
        encoding="utf-8",
    )


def _print_history(limit: int = 15) -> None:
    history = _load_history()[:limit]
    if not history:
        print("No scan history recorded yet.")
        return

    print("=" * 72)
    print("  RECENT SCAN HISTORY (CLI)")
    print("=" * 72)
    for idx, item in enumerate(history, start=1):
        ts = item.get("timestamp", "")[:19].replace("T", " ")
        verdict_tag = "PHISHING" if item.get("is_phishing") else "SAFE/REV"
        print(
            f"{idx:>2}. [{ts} UTC] {item.get('filename', 'unknown')} | "
            f"Score: {item.get('risk_score', 0):>3}/100 ({item.get('risk_level')}) | "
            f"{verdict_tag} | Indicators: {item.get('indicator_count', 0)}"
        )
    print("=" * 72)


def _print_report(file_path: Path, result: ScanResult) -> None:
    verdict_banner = "LIKELY PHISHING" if result.is_phishing else "NOT FLAGGED AS PHISHING"
    print("=" * 72)
    print("  EMAIL PHISHING DETECTOR - SCAN SUMMARY")
    print("=" * 72)
    print(f"  File       : {file_path.name}")
    if result.metadata.get("sender"):
        sender_line = result.metadata["sender"]
        if result.metadata.get("sender_display_name"):
            sender_line = f"{result.metadata['sender_display_name']} <{sender_line}>"
        print(f"  From       : {sender_line}")
    if result.metadata.get("reply_to"):
        print(f"  Reply-To   : {result.metadata['reply_to']}")
    if result.metadata.get("subject"):
        print(f"  Subject    : {result.metadata['subject']}")
    print("-" * 72)
    print(f"  Result     : {verdict_banner}")
    print(f"  Risk Score : {result.risk_score} / 100 ({result.risk_level})")
    print(f"  Verdict    : {result.verdict}")
    print(f"  Scan Time  : {result.scan_duration_ms:.2f} ms")
    print("-" * 72)

    if not result.indicators:
        print("  Detected Indicators: None")
    else:
        print(f"  Detected Indicators ({len(result.indicators)}):")
        for idx, ind in enumerate(result.indicators, start=1):
            print(
                f"    {idx}. [{ind.severity.upper()} | +{ind.weight} pts] "
                f"{ind.title} ({ind.category})"
            )
            print(f"       Why      : {ind.detail}")
            if ind.evidence:
                print(f"       Evidence : {ind.evidence}")
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan an email file (.txt or .eml) for phishing indicators."
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Path to the .txt or .eml file containing email content.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output the scan result as formatted JSON.",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="Display recent scan history and exit.",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not save this scan to local history.",
    )

    args = parser.parse_args(argv)

    if args.history:
        _print_history()
        return 0

    if not args.file:
        parser.error("Please provide an email file path to scan, or use --history.")

    file_path = Path(args.file)
    if not file_path.is_file():
        print(f"Error: File not found: {file_path}", file=sys.stderr)
        return 2

    raw_bytes = file_path.read_bytes()
    result = analyze_email_bytes(raw_bytes)

    if not args.no_save:
        _record_history(file_path, result)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        _print_report(file_path, result)

    # Return 0 on normal execution so scripts don't misinterpret verdicts as crashes
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
