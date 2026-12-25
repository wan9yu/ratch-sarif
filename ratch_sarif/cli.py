"""CLI for ratch-sarif."""
import argparse
import pathlib
import sys

from ratch_sarif import __version__
from ratch_sarif.convert import ReportError, load_report, to_github, to_sarif


def build_parser():
    parser = argparse.ArgumentParser(prog="ratch-sarif")
    parser.add_argument(
        "input", nargs="?", default="-",
        help="ratch JSON report path, or - for stdin (default: -)",
    )
    parser.add_argument(
        "--format", choices=("sarif", "github"), default="sarif",
        help="output format (default: sarif)",
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="write output to this file instead of stdout",
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.input in ("-", None):
            text = sys.stdin.read()
        else:
            text = pathlib.Path(args.input).read_text(encoding="utf-8")
        report = load_report(text)
        rendered = (
            to_sarif(report) if args.format == "sarif"
            else to_github(report)
        )
        if args.output:
            pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    except (OSError, ReportError, UnicodeDecodeError) as exc:
        print(f"ratch-sarif: {exc}", file=sys.stderr)
        return 2
    if not args.output:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
