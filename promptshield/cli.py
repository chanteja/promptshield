import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .scanner import load_config, scan_path

ORDER = {"low": 1, "medium": 2, "high": 3}

def build_parser():
    parser = argparse.ArgumentParser(prog="promptshield", description="Static security checks for LLM application repositories.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a file or directory.")
    scan.add_argument("target", nargs="?", default=".")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--output")
    scan.add_argument("--min-severity", choices=("low", "medium", "high"), default="low")
    scan.add_argument("--config", type=Path)
    return parser

def render_text(findings, target):
    lines = [f"PromptShield {__version__}", f"Scanning: {target}", ""]
    if not findings:
        lines.append("No findings.")
    for f in findings:
        lines.extend([f"{f.severity.upper():6} {f.rule_id}  {f.path}:{f.line}", f"      {f.message}", f"      {f.snippet}"])
    counts = {level: sum(x.severity == level for x in findings) for level in ORDER}
    summary = ", ".join(f"{counts[k]} {k}" for k in ("high", "medium", "low") if counts[k])
    lines.extend(["", f"Summary: {len(findings)} finding(s)" + (f" ({summary})" if summary else "")])
    return "\n".join(lines)

def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        findings = scan_path(Path(args.target), load_config(args.config))
    except (OSError, ValueError) as exc:
        print(f"promptshield: error: {exc}", file=sys.stderr)
        return 2
    findings = [f for f in findings if ORDER[f.severity] >= ORDER[args.min_severity]]
    report = json.dumps([f.to_dict() for f in findings], indent=2) if args.format == "json" else render_text(findings, args.target)
    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"promptshield: cannot write report: {exc}", file=sys.stderr)
            return 2
    else:
        print(report)
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
