# Python Log Analyzer

A command-line tool that summarizes web server access logs in the Common or Combined Log Format
used by Apache and Nginx. Uses only the Python standard library.

## Features

- Totals: requests, unique visitors (IPs), bytes served, error rate
- Breakdown by status class (2xx, 3xx, 4xx, 5xx) and HTTP method
- Top requested paths, top client IPs, top 404 paths, and top user agents
- Busiest hours
- Reads plain or gzip-compressed logs (`access.log.1.gz`), several files at once, or stdin
- Filter to a status class (`--status 5xx`)
- Malformed lines are counted and skipped instead of crashing
- JSON output (`--json`)
