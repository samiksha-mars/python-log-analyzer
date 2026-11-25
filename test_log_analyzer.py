import gzip
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from log_analyzer import analyze, format_bytes, main, parse_line, status_class

COMBINED = ('203.0.113.5 - alice [20/Nov/2026:10:15:00 +0000] "GET /blog?page=2 HTTP/1.1" 200 1024 '
            '"https://example.com/" "Mozilla/5.0"')
COMMON = '198.51.100.7 - - [20/Nov/2026:11:00:00 +0000] "POST /login HTTP/1.1" 302 -'
NOT_FOUND = '198.51.100.7 - - [20/Nov/2026:11:30:00 +0000] "GET /wp-admin HTTP/1.1" 404 120 "-" "curl/8.0"'
SERVER_ERROR = '192.0.2.1 - - [20/Nov/2026:09:00:00 +0000] "GET /api HTTP/1.1" 500 50 "-" "-"'


class ParseLineTest(unittest.TestCase):

    def test_combined_format(self):
        entry = parse_line(COMBINED)
        self.assertEqual(entry.ip, "203.0.113.5")
        self.assertEqual((entry.method, entry.path, entry.status, entry.size), ("GET", "/blog?page=2", 200, 1024))
        self.assertEqual(entry.referrer, "https://example.com/")
        self.assertEqual(entry.agent, "Mozilla/5.0")
        self.assertEqual(entry.time.hour, 10)

    def test_common_format_with_dash_size(self):
        entry = parse_line(COMMON)
        self.assertEqual((entry.method, entry.status, entry.size, entry.agent), ("POST", 302, 0, ""))

    def test_escaped_quotes_in_agent(self):
        line = '192.0.2.1 - - [20/Nov/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "say \\"hi\\""'
        self.assertEqual(parse_line(line).agent, 'say \\"hi\\"')

    def test_garbage_request_line(self):
        line = '192.0.2.1 - - [20/Nov/2026:09:00:00 +0000] "-" 400 0'
        entry = parse_line(line)
        self.assertEqual((entry.method, entry.path, entry.status), ("-", "-", 400))

    def test_invalid_lines(self):
        self.assertIsNone(parse_line("not a log line"))
        self.assertIsNone(parse_line(COMBINED.replace("20/Nov/2026", "99/Nov/2026")))

    def test_status_class(self):
        self.assertEqual(status_class(204), "2xx")
        self.assertEqual(status_class(503), "5xx")


class AnalyzeTest(unittest.TestCase):

    def setUp(self):
        self.lines = [COMBINED, COMMON, NOT_FOUND, SERVER_ERROR, "", "junk"]

    def test_totals(self):
        report = analyze(self.lines)
        self.assertEqual(report.requests, 4)
        self.assertEqual(report.malformed, 1)
        self.assertEqual(report.bytes, 1024 + 120 + 50)
        self.assertEqual(len(report.ips), 3)
        self.assertAlmostEqual(report.error_rate, 0.5)
        self.assertEqual((report.first.hour, report.last.hour), (9, 11))

    def test_counters(self):
        report = analyze(self.lines)
        self.assertEqual(report.paths["/blog"], 1)  # query string stripped
        self.assertEqual(dict(report.not_found), {"/wp-admin": 1})
        self.assertEqual(report.statuses["3xx"], 1)
        self.assertEqual(report.methods.most_common(1), [("GET", 3)])
        self.assertNotIn("-", report.agents)
        self.assertEqual(report.hours["11:00"], 2)

    def test_status_filter(self):
        report = analyze(self.lines, status_filter="4xx")
        self.assertEqual(report.requests, 1)
        self.assertEqual(report.malformed, 1)

    def test_empty(self):
        report = analyze([])
        self.assertEqual((report.requests, report.error_rate, report.first), (0, 0.0, None))


class FormatBytesTest(unittest.TestCase):

    def test_units(self):
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(2048), "2.0 KiB")
        self.assertEqual(format_bytes(5 * 1024 ** 4), "5.0 TiB")


class MainTest(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.log = self.root / "access.log"
        self.log.write_text("\n".join([COMBINED, COMMON, NOT_FOUND, "junk"]) + "\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_text_report(self):
        code, out, _ = self.run_main(str(self.log))
        self.assertEqual(code, 0)
        self.assertIn("Requests      3", out)
        self.assertIn("/wp-admin", out)
        self.assertIn("1 malformed line(s) skipped", out)

    def test_gzip_and_multiple_files(self):
        gz = self.root / "access.log.1.gz"
        with gzip.open(gz, "wt", encoding="utf-8") as handle:
            handle.write(SERVER_ERROR + "\n")
        code, out, _ = self.run_main("--json", str(self.log), str(gz))
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["requests"], 4)
        self.assertEqual(data["status_classes"]["5xx"], 1)

    def test_no_matches(self):
        code, out, _ = self.run_main("--status", "5xx", str(self.log))
        self.assertEqual(code, 0)
        self.assertIn("No matching requests.", out)

    def test_missing_file(self):
        code, _, err = self.run_main(str(self.root / "nope.log"))
        self.assertEqual(code, 1)
        self.assertIn("nope.log", err)

    def test_top_must_be_positive(self):
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            main(["--top", "0", str(self.log)])


if __name__ == "__main__":
    unittest.main()
