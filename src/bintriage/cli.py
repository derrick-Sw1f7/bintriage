from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import Finding, Report, analyze_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bintriage",
        description="Defensive binary triage for PE and ELF files.",
    )
    parser.add_argument("target", type=Path, help="Path to the binary to inspect.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    parser.add_argument(
        "--min-string-length",
        type=int,
        default=5,
        help="Minimum string length for printable string extraction.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Recursively analyze files under a directory target.",
    )
    parser.add_argument(
        "--external",
        choices=("none", "auto", "r2", "ghidra", "all"),
        default="none",
        help="Optional read-only external analysis providers.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    reports = _analyze_target(
        args.target,
        recursive=args.recursive,
        min_string_length=args.min_string_length,
        external_tool=args.external,
    )
    if args.format == "json":
        payload = [report.to_dict() for report in reports]
        if len(payload) == 1 and args.target.is_file():
            print(json.dumps(payload[0], indent=2))
        else:
            print(json.dumps(payload, indent=2))
    else:
        if len(reports) == 1 and args.target.is_file():
            print(reports[0].to_text())
        else:
            print(_render_text_batch(reports))
    return 0


def _analyze_target(
    target: Path,
    *,
    recursive: bool,
    min_string_length: int,
    external_tool: str,
) -> list[Report]:
    if target.is_file():
        return [analyze_file(target, min_string_length=min_string_length, external_tool=external_tool)]
    if not target.is_dir():
        raise FileNotFoundError(f"Target does not exist: {target}")
    iterator = target.rglob("*") if recursive else target.glob("*")
    reports = []
    for path in sorted(item for item in iterator if item.is_file() and not _should_skip_path(item, target)):
        try:
            reports.append(
                analyze_file(path, min_string_length=min_string_length, external_tool=external_tool)
            )
        except (OSError, ValueError) as exc:
            error_report = Report(
                path=str(path),
                file_type="error",
                architecture="unknown",
                bitness=None,
            )
            error_report.findings.append(
                Finding("low", "Read error", str(exc))
            )
            reports.append(error_report)
    return reports


def _render_text_batch(reports: list[Report]) -> str:
    lines = [f"Scanned files: {len(reports)}"]
    total_findings = sum(len(report.findings) for report in reports)
    lines.append(f"Total findings: {total_findings}")
    lines.append("")
    for report in reports:
        lines.append(report.to_text())
        lines.append("")
    return "\n".join(lines).rstrip()


def _should_skip_path(path: Path, root: Path) -> bool:
    ignored = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache"}
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = path.parts
    return any(part in ignored for part in parts)
