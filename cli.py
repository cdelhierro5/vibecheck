"""
VibeCheck CLI

Usage:
    vibecheck pr https://github.com/owner/repo/pull/123
    vibecheck local ./src/
    vibecheck local ./my_file.py
"""

import sys
import os
import argparse
from vibecheck.models import Severity


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]

COLORS = {
    "red": "\033[91m", "orange": "\033[93m", "yellow": "\033[33m",
    "blue": "\033[94m", "green": "\033[92m", "dim": "\033[2m",
    "bold": "\033[1m", "reset": "\033[0m",
}

def c(text, color):
    if not sys.stdout.isatty():
        return text
    return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"


def print_findings(result, verbose: bool = False):
    if not result.findings:
        print(c("✅ No issues found.", "green"))
        return

    # Sort by severity then file
    sorted_findings = sorted(
        result.findings,
        key=lambda f: (SEVERITY_ORDER.index(f.severity), f.file, f.line)
    )

    severity_icons = {
        Severity.CRITICAL: ("🔴", "red"),
        Severity.HIGH: ("🟠", "orange"),
        Severity.MEDIUM: ("🟡", "yellow"),
        Severity.LOW: ("🔵", "blue"),
    }

    current_file = None
    for f in sorted_findings:
        if f.file != current_file:
            current_file = f.file
            print(f"\n{c(f.file, 'bold')}")
            print(c("─" * 60, "dim"))

        icon, color = severity_icons[f.severity]
        print(f"  {icon} {c(f'Line {f.line}', color)} · {c(f.category.value, 'dim')} · {f.title}")
        print(f"     {f.explanation}")
        if verbose and f.code_snippet:
            print(c(f"     Code: {f.code_snippet[:100]}", "dim"))
        print(f"     {c('→', 'green')} {f.suggestion}")
        if f.ai_generated_probability >= 0.65:
            print(c(f"     🤖 {f.ai_generated_probability:.0%} probability of AI-generated code", "dim"))
        print()


def print_summary(result):
    print(c("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "dim"))
    print(c("  VIBECHECK SUMMARY", "bold"))
    print(c("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "dim"))
    print(f"  Files reviewed:   {result.files_reviewed}")
    print(f"  Lines reviewed:   {result.lines_reviewed:,}")
    print(f"  Total findings:   {len(result.findings)}")
    print(f"  Processing time:  {result.processing_time_ms:.0f}ms")

    if result.ai_generated_files:
        print(f"\n  {c('Likely AI-generated files:', 'dim')}")
        for f in result.ai_generated_files[:5]:
            print(f"    🤖 {f}")

    print(f"\n  {result.summary()}")

    if result.should_block:
        print(f"\n  {c('⛔ MERGE BLOCKED — critical issues must be resolved.', 'red')}")
    elif result.findings:
        print(f"\n  {c('⚠️  Review findings before merging.', 'orange')}")
    else:
        print(f"\n  {c('✅ Safe to merge.', 'green')}")
    print()


def cmd_pr(args):
    token = args.token or os.environ.get("GITHUB_TOKEN")
    if not token:
        print(c("Error: GITHUB_TOKEN required. Use --token or set GITHUB_TOKEN env var.", "red"))
        sys.exit(1)

    print(c(f"🛡️  VibeCheck — reviewing {args.url}", "bold"))
    print(c("Fetching PR diff...", "dim"))

    from vibecheck.reviewer import review_pr
    result = review_pr(
        pr_url=args.url,
        github_token=token,
        post_comments=not args.no_post,
        block_on_critical=not args.no_block,
    )

    print_findings(result, verbose=args.verbose)
    print_summary(result)

    if result.should_block and not args.no_exit_code:
        sys.exit(1)


def cmd_local(args):
    print(c(f"🛡️  VibeCheck — scanning {args.path}", "bold"))

    from vibecheck.reviewer import review_local
    result = review_local(args.path)

    print_findings(result, verbose=args.verbose)
    print_summary(result)

    if result.should_block and not args.no_exit_code:
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="vibecheck",
        description="🛡️  VibeCheck — AI-aware code review that catches what generic reviewers miss",
    )
    parser.add_argument("--version", action="version", version="VibeCheck 1.0.0")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # PR subcommand
    pr_parser = subparsers.add_parser("pr", help="Review a GitHub Pull Request")
    pr_parser.add_argument("url", help="GitHub PR URL (https://github.com/owner/repo/pull/N)")
    pr_parser.add_argument("--token", help="GitHub token (or set GITHUB_TOKEN env var)")
    pr_parser.add_argument("--no-post", action="store_true", help="Don't post comments to GitHub")
    pr_parser.add_argument("--no-block", action="store_true", help="Don't block merge on critical issues")
    pr_parser.add_argument("--no-exit-code", action="store_true", help="Always exit 0")
    pr_parser.add_argument("--verbose", "-v", action="store_true", help="Show code snippets")
    pr_parser.set_defaults(func=cmd_pr)

    # Local subcommand
    local_parser = subparsers.add_parser("local", help="Review local files or directory")
    local_parser.add_argument("path", help="File or directory to review")
    local_parser.add_argument("--verbose", "-v", action="store_true", help="Show code snippets")
    local_parser.add_argument("--no-exit-code", action="store_true", help="Always exit 0")
    local_parser.set_defaults(func=cmd_local)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
