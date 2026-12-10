from __future__ import annotations

import argparse
import sys

from escapewatch import __version__
from escapewatch.models import Category, Severity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="escapewatch",
        description="Defensive container escape risk assessment framework",
        epilog="Example: escapewatch --format json --output report.json",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"escapewatch {__version__}",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["terminal", "compact", "json", "sarif"],
        default="terminal",
        help="Output format (default: terminal)",
    )
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Write output to file instead of stdout",
    )
    parser.add_argument(
        "--category", "-c",
        action="append",
        choices=[c.value for c in Category],
        help="Restrict to specific check categories (can be repeated)",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="CI mode: exit non-zero if findings exceed threshold",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info"],
        default="high",
        help="Minimum severity to trigger non-zero exit in CI mode (default: high)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--verify",
        choices=["safe", "exploit"],
        help=(
            "Validate findings operationally. 'safe' uses non-mutating probes; "
            "'exploit' may create/delete a disposable container or Pod and a "
            "temporary host /tmp marker"
        ),
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Allow non-mutating network/API probes that may create server audit logs",
    )
    parser.add_argument(
        "--confirmed-only",
        action="store_true",
        help="Report only findings whose operational validation succeeded",
    )
    parser.add_argument(
        "--include-candidates",
        action="store_true",
        help="In CI mode, include unverified posture candidates in the threshold",
    )
    parser.add_argument(
        "--exploit-image",
        default="",
        help="Existing shell-capable image used by disposable exploit proofs",
    )
    parser.add_argument(
        "--verify-id",
        action="append",
        default=[],
        metavar="FINDING_ID",
        help="Validate only this finding ID (can be repeated)",
    )
    parser.add_argument(
        "--payload-command",
        default="",
        help=(
            "With a Docker/Kubernetes exploit proof, execute this command as host UID 0 "
            "through the mounted node root and include its output in validation details"
        ),
    )
    parser.add_argument(
        "--verify-timeout",
        type=float,
        default=5,
        help="Per-validation timeout in seconds; exploit proofs enforce a minimum of 30/60",
    )
    parser.add_argument(
        "--allow-mutating-exploits",
        action="store_true",
        help="Required with --verify exploit; permits disposable runtime/cluster resources",
    )
    return parser


def severity_from_str(s: str) -> Severity:
    return Severity(s)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.verify == "exploit" and not args.allow_mutating_exploits:
        parser.error("--verify exploit requires --allow-mutating-exploits")
    if args.payload_command and args.verify != "exploit":
        parser.error("--payload-command requires --verify exploit")
    if args.verify_timeout <= 0:
        parser.error("--verify-timeout must be positive")

    # Import here to avoid import-time side effects
    from escapewatch.runner import run_assessment
    from escapewatch.formatters.terminal_fmt import TerminalFormatter
    from escapewatch.formatters.json_fmt import JSONFormatter
    from escapewatch.formatters.sarif_fmt import SARIFFormatter

    # Determine categories
    categories = None
    if args.category:
        categories = [Category(c) for c in args.category]

    # Run assessment
    # CI defaults to safe operational validation so weak version/name-only
    # candidates cannot fail a build. Use --include-candidates for the legacy
    # posture-only threshold behavior.
    verification_mode = args.verify
    confirmed_only = args.confirmed_only
    if args.verify_id and not verification_mode:
        verification_mode = "safe"
    if args.ci and not args.include_candidates:
        verification_mode = verification_mode or "safe"
        confirmed_only = True
    if confirmed_only and not verification_mode:
        verification_mode = "safe"

    result = run_assessment(
        categories=categories,
        verification_mode=verification_mode,
        confirmed_only=confirmed_only,
        exploit_image=args.exploit_image,
        active=args.active,
        verification_ids=set(args.verify_id) or None,
        verification_timeout=args.verify_timeout,
        payload_command=args.payload_command,
    )

    # Format output
    if args.format == "json":
        formatter = JSONFormatter()
    elif args.format == "sarif":
        formatter = SARIFFormatter()
    elif args.format == "compact":
        formatter = TerminalFormatter(compact=True, no_color=args.no_color)
    else:
        formatter = TerminalFormatter(no_color=args.no_color)

    output_text = formatter.format(result)

    # Write output
    if args.output:
        with open(args.output, "w") as f:
            f.write(output_text)
            f.write("\n")
        sys.stderr.write(f"Report written to {args.output}\n")
    else:
        print(output_text)

    # CI mode exit code
    if args.ci:
        if result.check_errors:
            sys.stderr.write(
                f"CI ERROR: assessment incomplete ({len(result.check_errors)} check error(s))\n"
            )
            return 2
        threshold = severity_from_str(args.fail_on)
        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        threshold_idx = severity_order.index(threshold)
        triggering = [
            f for f in result.findings
            if severity_order.index(f.severity) <= threshold_idx
        ]
        if triggering:
            sys.stderr.write(
                f"CI FAIL: {len(triggering)} finding(s) at or above "
                f"{threshold.value} severity\n"
            )
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
