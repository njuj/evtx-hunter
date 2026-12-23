"""Command-line entry point. Exit codes: 0 nothing at/above --fail-on · 1 findings at/above it · 2 error."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import unicodedata
import sys
import traceback
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .correlate import Settings
from .hunter import LogStats, hunt
from .rules import LEVELS, RuleError, load_builtin, load_path, rank
from . import sigma

COLORS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}
UNICODE = {"sep": "·", "fix": "└", "arrow": "→"}
ASCII = {"sep": "|", "fix": "`-", "arrow": "->"}
# Event fields come from whoever wrote the event: escape sequences, bidi overrides and newlines in them
# could retitle or clear the terminal, reverse a file name or forge a finding line, so they print as \x1b.
# Decided by Unicode category (control, format, line and paragraph separator, lone surrogate, unassigned), so tag
# characters and any other format character are caught too, and a code point this Python's Unicode table does not
# know yet (it may be a format character in a newer Unicode) is escaped, not passed raw; private-use characters (Co)
# stay as they are. The listed ones stay escaped whatever the category table says.
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_ESCAPED = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
_FORMULA = ("=", "+", "-", "@", "\t", "\r")                     # a CSV cell starting with these is a formula


def _hex(ch: str) -> str:
    n = ord(ch)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def _escape(text: str) -> str:
    if text.isprintable():                       # no Cc, Cf, Zl, Zp, Cs or Cn in it: the common case, at C speed
        return text
    return "".join(_hex(c) if _UNSAFE.match(c) or unicodedata.category(c) in _ESCAPED else c for c in text)


def _cell(value):
    return "'" + value if isinstance(value, str) and value.startswith(_FORMULA) else value


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(_escape(message))     # argparse quotes the offending argument (a file name can start with -)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="evtx-hunter",
        description="Hunt for attacker activity in Windows .evtx logs: a from-scratch parser, ATT&CK-mapped "
                    "rules, multi-event correlation and log-tampering checks. Zero dependencies.")
    ap.add_argument("paths", nargs="+", type=Path, help=".evtx files or directories")
    ap.add_argument("-r", "--recursive", action="store_true", help="search directories recursively")
    ap.add_argument("--rules", action="append", type=Path, default=[], metavar="PATH",
                    help="extra rule file or directory of *.json rules (repeatable)")
    ap.add_argument("--sigma", action="append", type=Path, default=[], metavar="PATH",
                    help="Sigma rule file or directory of *.yml rules, e.g. SigmaHQ's rules/windows (repeatable)")
    ap.add_argument("--no-builtin", action="store_true", help="skip the built-in rules")
    ap.add_argument("--min-level", choices=LEVELS, default="low", help="hide findings below this (default: low)")
    ap.add_argument("--fail-on", choices=LEVELS, default="high",
                    help="lowest level that makes the exit code 1 (default: high)")
    ap.add_argument("--since", metavar="DATE", help="only events at/after this UTC date or datetime")
    ap.add_argument("--until", metavar="DATE", help="only events at/before this UTC date or datetime")
    ap.add_argument("--brute-threshold", type=int, default=10, metavar="N",
                    help="failed logons in 10 minutes that count as brute force (default: 10)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--csv", type=Path, metavar="FILE", help="also write the timeline to a CSV file")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def parse_date(text: str | None, end_of_day: bool = False) -> datetime | None:
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if fmt == "%Y-%m-%d" and end_of_day:
            dt += timedelta(days=1) - timedelta(microseconds=1)
        return dt
    raise ValueError(f"unrecognised date {text!r} (use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS)")


def collect(paths: list[Path], recursive: bool) -> list[Path]:
    files = []
    for p in paths:
        # resolve "..\.." away: on Windows an unresolved relative path can blow past MAX_PATH (260)
        p = p.resolve()
        if p.is_dir():
            # regular files only: a FIFO or device named *.evtx would block the run on open()
            files += sorted(f for f in (p.rglob("*.evtx") if recursive else p.glob("*.evtx")) if f.is_file())
        elif p.is_file():
            files.append(p)
        else:
            print(_escape(f"evtx-hunter: no such file or directory: {p}"), file=sys.stderr)
    return sorted(files)            # the same logs give the same report whatever order they are named in


def _glyphs(stream) -> dict:
    try:
        "".join(UNICODE.values()).encode(getattr(stream, "encoding", None) or "ascii")
        return UNICODE
    except (UnicodeEncodeError, LookupError):
        return ASCII


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _when(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-" * 19


def render(findings, stats: list[LogStats], elapsed: float, color: bool, g: dict) -> str:
    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    sep = f"  {g['sep']}  "
    total = sum(s.events for s in stats)
    firsts = [s.first for s in stats if s.first]
    lasts = [s.last for s in stats if s.last]
    span = f"{min(firsts):%Y-%m-%d} {g['arrow']} {max(lasts):%Y-%m-%d}" if firsts else "no events"
    lines = [paint(f" evtx-hunter v{__version__}", "1;36") +
             paint(f"{sep}{len(stats)} log(s){sep}{total:,} events{sep}{span}{sep}{elapsed:.1f}s", "2"), "",
             paint(" LOGS", "1")]
    width = max((len(_escape(Path(s.path).name)) for s in stats), default=10)
    for s in stats:
        if s.error:
            state = paint(f"unreadable: {_escape(s.error)}", "31")
        elif s.intact:
            state = paint("intact", "32")
        else:
            problems = []
            if s.recovered:
                problems.append(_plural(len(s.recovered), "hidden record") + " recovered")
            if s.missing:
                problems.append(_plural(sum(b - a + 1 for a, b in s.missing), "record") + " missing")
            if s.bad_checksums:
                problems.append("checksum mismatch")
            if s.errors:
                problems.append(_plural(s.errors, "unreadable record"))
            if s.incomplete:
                problems.append("not fully analysed (work limit)")
            if s.truncated:
                problems.append("truncated")
            if s.time_mismatches:
                problems.append(_plural(len(s.time_mismatches), "event time") + " not matching the record time")
            state = paint(", ".join(problems), "31")
        dirty = paint("  (dirty: copied while in use)", "2") if s.dirty else ""
        lines.append(f"   {_escape(Path(s.path).name):<{width}}  {s.events:>8,} events  {state}{dirty}")
    lines.append("")

    if not findings:
        lines.append(paint(" nothing found at or above the selected level", "32"))
        return "\n".join(lines)

    lines.append(paint(" FINDINGS  (UTC timeline)", "1"))
    title_w = min(58, max(len(_escape(f.title)) for f in findings))
    for f in findings:
        color_code = COLORS[f.level]
        badge = paint(f"{f.level.upper():<8}", color_code)
        repeat = paint(f" ×{f.count}", "1") if f.count > 1 else ""
        mitre = paint(" ".join(f.mitre), "35")
        where = paint(_escape(f.computer or f.source), "2")
        recovered = paint("  [recovered: hidden from Windows]", "1;35") if f.source.endswith("(recovered)") else ""
        lines.append(f"  {_when(f.time)}  {badge} {_escape(f.title):<{title_w}}{repeat}  {mitre}  {where}{recovered}")
        detail = _escape(f.summary)
        if f.count > 1 and f.last_time and f.time and f.last_time != f.time:
            detail += f"  (until {_when(f.last_time)})"
        if detail:
            lines.append(f"  {' ' * 19}  {' ' * 8} " + paint(f"{g['fix']} {detail}", "2"))
    lines.append("")
    counts = [paint(f"{sum(f.level == lv for f in findings)} {lv}", COLORS[lv]) for lv in reversed(LEVELS)
              if any(f.level == lv for f in findings)]
    techniques = sorted({t for f in findings for t in f.mitre})
    lines.append(" " + paint(sep, "2").join(counts) + (paint(f"{sep}ATT&CK: ", "2") + paint(" ".join(techniques), "35")
                                                       if techniques else ""))
    return "\n".join(lines)


def _finding_dict(f) -> dict:
    return {"time": f.time.isoformat() if f.time else None, "level": f.level, "title": f.title,
            "rule_id": f.rule_id, "mitre": list(f.mitre), "computer": f.computer, "summary": f.summary,
            "source": f.source, "record_id": f.record_id, "event_id": f.event_id, "count": f.count,
            "last_time": f.last_time.isoformat() if f.last_time else None, "record_ids": f.record_ids,
            "record_offsets": f.record_offsets, "record_files": f.record_files, "time_source": f.time_source}


def _stats_dict(s: LogStats) -> dict:
    return {"path": s.path, "sha256": s.sha256, "events": s.events, "unreadable_records": s.errors, "chunks": s.chunks,
            "dirty": s.dirty, "first": s.first.isoformat() if s.first else None,
            "last": s.last.isoformat() if s.last else None, "bad_checksums": s.bad_checksums,
            "missing_record_ranges": s.missing, "recovered_record_ids": s.recovered, "intact": s.intact,
            "error": s.error, "incomplete": s.incomplete, "backward_steps": s.backward_steps,
            "largest_backward_steps": s.largest_backward_steps, "time_mismatches": s.time_mismatches[:100],
            "truncated": s.truncated, "incomplete_script_blocks": s.incomplete_script_blocks}


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote the input), and 2, the error code
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(errors="backslashreplace")   # a cp1252 console must not fail here
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(_escape(line), file=sys.stderr)
        return 2


def _main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        since, until = parse_date(args.since), parse_date(args.until, end_of_day=True)
        rules = [] if args.no_builtin else load_builtin()
        for p in args.rules:
            rules += load_path(p)
        for p in args.sigma:
            if not p.exists():
                raise OSError(f"no such Sigma rule file or directory: {p}")
            loaded = sigma.load(p)
            rules += loaded.rules
            skipped = sum(loaded.skipped.values())
            why = ", ".join(f"{k} {v}" for k, v in sorted(loaded.skipped.items(), key=lambda kv: -kv[1])[:4])
            print(_escape(f"evtx-hunter: Sigma {p.name}: {len(loaded.rules):,} rules loaded from {loaded.files:,} files"
                          + (f" ({skipped} skipped: {why})" if skipped else "")), file=sys.stderr)
    except (RuleError, ValueError, OSError) as e:      # the text can quote a rule file or a path: escaped
        print(_escape(f"evtx-hunter: {e}"), file=sys.stderr)
        return 2
    files = collect(args.paths, args.recursive)
    if not files:
        print("evtx-hunter: no .evtx files to scan", file=sys.stderr)
        return 2

    started = time.perf_counter()
    findings, stats = hunt(files, rules, Settings(brute_threshold=args.brute_threshold), since, until,
                           args.min_level)
    elapsed = time.perf_counter() - started

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(_finding_dict(findings[0]) if findings else
                                                        ["time", "level", "title"]))
            writer.writeheader()
            for f in findings:
                row = _finding_dict(f)
                row["mitre"] = " ".join(row["mitre"])
                row["record_ids"] = " ".join(map(str, row["record_ids"]))
                row["record_offsets"] = " ".join(map(str, row["record_offsets"]))
                row["record_files"] = ";".join(row["record_files"])          # paths can hold spaces
                writer.writerow({k: _cell(v) for k, v in row.items()})
    if args.json:
        print(json.dumps({"version": __version__, "schema_version": 2, "logs": [_stats_dict(s) for s in stats],
                          "findings": [_finding_dict(f) for f in findings]}, indent=2))
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
        print(render(findings, stats, elapsed, color, _glyphs(sys.stdout)))

    if all(s.error for s in stats):
        return 2
    return 1 if any(rank(f.level) >= rank(args.fail_on) for f in findings) else 0
