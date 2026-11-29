#!/usr/bin/env python3
"""Summarize Apache/Nginx access logs (Common and Combined Log Format)."""

import argparse
import gzip
import json
import re
import sys
from contextlib import nullcontext
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

# 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.gif HTTP/1.0" 200 2326 "http://ref/" "Mozilla/5.0"
LINE_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referrer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class Entry:
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int
    referrer: str = ""
    agent: str = ""


def parse_line(line):
    """Parse one log line into an Entry, or return None if it is not a valid log line."""
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    try:
        time = datetime.strptime(match["time"], TIME_FORMAT)
    except ValueError:
        return None
    parts = match["request"].split()
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("-", match["request"] or "-")
    return Entry(
        ip=match["ip"],
        time=time,
        method=method,
        path=path,
        status=int(match["status"]),
        size=0 if match["size"] == "-" else int(match["size"]),
        referrer=match["referrer"] or "",
        agent=match["agent"] or "",
    )


def status_class(status):
    """200 -> '2xx'."""
    return f"{status // 100}xx"


@dataclass
class Report:
    requests: int = 0
    malformed: int = 0
    bytes: int = 0
    first: datetime | None = None
    last: datetime | None = None
    ips: Counter = field(default_factory=Counter)
    paths: Counter = field(default_factory=Counter)
    not_found: Counter = field(default_factory=Counter)
    statuses: Counter = field(default_factory=Counter)
    methods: Counter = field(default_factory=Counter)
    agents: Counter = field(default_factory=Counter)
    hours: Counter = field(default_factory=Counter)

    def add(self, entry):
        self.requests += 1
        self.bytes += entry.size
        self.first = entry.time if self.first is None else min(self.first, entry.time)
        self.last = entry.time if self.last is None else max(self.last, entry.time)
        self.ips[entry.ip] += 1
        self.paths[entry.path.split("?", 1)[0]] += 1
        self.statuses[status_class(entry.status)] += 1
        self.methods[entry.method] += 1
        if entry.agent and entry.agent != "-":
            self.agents[entry.agent] += 1
        if entry.status == 404:
            self.not_found[entry.path] += 1
        self.hours[entry.time.strftime("%H:00")] += 1

    @property
    def error_rate(self):
        """Share of requests that ended in a 4xx or 5xx status."""
        if not self.requests:
            return 0.0
        return (self.statuses["4xx"] + self.statuses["5xx"]) / self.requests

    def breakdowns(self, top):
        """(json key, heading, [(key, count), ...]) for every counted breakdown, in display order."""
        return [
            ("status_classes", "Status classes", sorted(self.statuses.items())),
            ("methods", "Methods", self.methods.most_common()),
            ("top_paths", f"Top {top} paths", self.paths.most_common(top)),
            ("top_ips", f"Top {top} IPs", self.ips.most_common(top)),
            ("top_404s", f"Top {top} not-found paths", self.not_found.most_common(top)),
            ("top_agents", f"Top {top} user agents", self.agents.most_common(top)),
            ("busiest_hours", "Busiest hours", self.hours.most_common(top)),
        ]


def analyze(lines, status_filter=None):
    """Build a Report from log lines. ``status_filter`` like '5xx' keeps only that class."""
    report = Report()
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            report.malformed += 1
        elif status_filter is None or status_class(entry.status) == status_filter:
            report.add(entry)
    return report


def open_log(name):
    """Open a log file for reading text; '-' is stdin and '.gz' files are decompressed."""
    if name == "-":
        return nullcontext(sys.stdin)
    if name.endswith(".gz"):
        return gzip.open(name, "rt", encoding="utf-8", errors="replace")
    return open(name, encoding="utf-8", errors="replace")


def format_bytes(size):
    """Format a byte count for humans, e.g. 1536 -> '1.5 KiB'."""
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


# Breakdowns over a small, fixed set of keys are emitted as JSON objects; ranked lists stay lists.
JSON_OBJECT_SECTIONS = {"status_classes", "methods"}


def to_dict(report, top):
    result = {
        "requests": report.requests,
        "malformed_lines": report.malformed,
        "unique_ips": len(report.ips),
        "bytes": report.bytes,
        "error_rate": round(report.error_rate, 4),
        "first": report.first.isoformat() if report.first else None,
        "last": report.last.isoformat() if report.last else None,
    }
    for key, _, items in report.breakdowns(top):
        result[key] = dict(items) if key in JSON_OBJECT_SECTIONS else items
    return result


def print_report(report, top, out=None):
    out = out or sys.stdout

    def section(title, items):
        if not items:
            return
        print(f"\n{title}", file=out)
        width = max(len(str(count)) for _, count in items)
        for key, count in items:
            print(f"  {count:>{width}}  {key}", file=out)

    if not report.requests:
        print("No matching requests.", file=out)
    else:
        print(f"Requests      {report.requests}", file=out)
        print(f"Unique IPs    {len(report.ips)}", file=out)
        print(f"Data served   {format_bytes(report.bytes)}", file=out)
        print(f"Error rate    {report.error_rate:.1%}", file=out)
        print(f"Time range    {report.first:%Y-%m-%d %H:%M} to {report.last:%Y-%m-%d %H:%M}", file=out)
        for _, title, items in report.breakdowns(top):
            section(title, items)
    if report.malformed:
        print(f"\n({report.malformed} malformed line(s) skipped)", file=out)


def build_parser():
    parser = argparse.ArgumentParser(description="Summarize Apache/Nginx access logs.")
    parser.add_argument("files", nargs="*", default=["-"], help="log files, plain or .gz (default: stdin)")
    parser.add_argument("-n", "--top", type=int, default=5, help="entries to show per list (default: 5)")
    parser.add_argument("-s", "--status", choices=["1xx", "2xx", "3xx", "4xx", "5xx"],
                        help="only count requests with this status class")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be at least 1")

    def all_lines():
        for name in args.files:
            with open_log(name) as handle:
                yield from handle

    try:
        report = analyze(all_lines(), args.status)
    except (OSError, EOFError) as error:
        where = f"{error.filename}: " if getattr(error, "filename", None) else ""
        print(f"error: {where}{getattr(error, 'strerror', None) or error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(to_dict(report, args.top), indent=2))
    else:
        print_report(report, args.top)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
