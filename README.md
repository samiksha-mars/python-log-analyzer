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

## Usage

```bash
# Analyze the bundled sample log
python3 log_analyzer.py sample_access.log

# Current and rotated logs together, top 10 of each list
python3 log_analyzer.py /var/log/nginx/access.log /var/log/nginx/access.log.*.gz --top 10

# Only server errors
python3 log_analyzer.py access.log --status 5xx

# From a pipe, as JSON
tail -n 10000 access.log | python3 log_analyzer.py --json
```

Example output (excerpt) for `sample_access.log` with `--top 3`:

```
Requests      120
Unique IPs    7
Data served   2.4 MiB
Error rate    11.7%
Time range    2026-11-20 08:05 to 2026-11-20 15:26

Status classes
  100  2xx
    6  3xx
   11  4xx
    3  5xx

Top 3 paths
  26  /
  15  /static/style.css
  14  /favicon.ico

Top 3 not-found paths
  7  /wp-admin
  4  /missing.png

(1 malformed line(s) skipped)
```

## Supported format

Lines in the Common Log Format, optionally followed by the referrer and user agent (Combined Log Format):

```
203.0.113.5 - alice [20/Nov/2026:10:15:00 +0000] "GET /blog HTTP/1.1" 200 1024 "https://example.com/" "Mozilla/5.0"
```

This is the default `combined` format in Nginx and the `common`/`combined` formats in Apache.
Query strings are ignored when counting top paths (`/blog?page=2` counts as `/blog`).

## Tests

```bash
python3 -m unittest
```
