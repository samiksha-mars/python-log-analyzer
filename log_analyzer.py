#!/usr/bin/env python3
"""Summarize Apache/Nginx access logs (Common and Combined Log Format)."""

import re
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
