"""AgentCred CLI — generate trust reports for AI agents."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scorer import generate_report
from .renderer import render_markdown, render_summary


def load_card(path: str) -> dict:
    """Load a KYA agent card from JSON file."""
    p = Path(path)
    if not p.exists():
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in {path}: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_report(args: argparse.Namespace) -> None:
    """Generate a trust report for an agent card."""
    card = load_card(args.card)

    # Optional: GitHub stars
    github_stars = args.github_stars

    # Optional: external audit score
    audit_score = args.audit_score

    report = generate_report(
        card,
        audit_score=audit_score,
        github_stars=github_stars,
    )

    if args.json_output:
        output = report.to_json()
    else:
        output = render_markdown(report)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(render_summary(report))
        print(f"Report written to: {args.output}")
    else:
        if args.json_output:
            print(output)
        else:
            # Print summary to stderr, full report to stdout
            print(render_summary(report), file=sys.stderr)
            print(output)

    sys.exit(0 if report.composite_score >= 40 else 1)


def cmd_quick(args: argparse.Namespace) -> None:
    """Quick score — one-line output."""
    card = load_card(args.card)
    report = generate_report(card)
    print(render_summary(report))
    sys.exit(0 if report.composite_score >= 40 else 1)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="agentcred",
        description="AgentCred — Agent Credit Bureau. Trust scoring for AI agents.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # report
    report_parser = subparsers.add_parser("report", help="Generate a full trust report")
    report_parser.add_argument("card", help="Path to KYA agent card JSON file")
    report_parser.add_argument("-o", "--output", help="Output file path (default: stdout)")
    report_parser.add_argument("--json", action="store_true", dest="json_output", help="Output as JSON")
    report_parser.add_argument("--github-stars", type=int, default=None, help="GitHub star count (manual input)")
    report_parser.add_argument("--audit-score", type=int, default=None, help="mcp-security-audit score (0-100)")

    # quick
    quick_parser = subparsers.add_parser("quick", help="Quick one-line trust score")
    quick_parser.add_argument("card", help="Path to KYA agent card JSON file")

    args = parser.parse_args()

    if args.command == "report":
        cmd_report(args)
    elif args.command == "quick":
        cmd_quick(args)
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
