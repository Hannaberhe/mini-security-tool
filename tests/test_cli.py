import json
import os
import tempfile
import unittest
from unittest import mock

import cli
from cli import (
    build_findings,
    find_risky_ports,
    format_finding,
    service_name,
    severity,
    suggest_fix,
)


class FindRiskyPortsTests(unittest.TestCase):
    def test_finds_rdp(self):
        lines = ["open_ports: 3389,80\n"]
        self.assertEqual(find_risky_ports(lines), ["3389"])

    def test_finds_several_risky_ports(self):
        lines = ["open_ports: 21,22,23\n"]
        self.assertEqual(find_risky_ports(lines), ["21", "23"])

    def test_safe_ports_are_ignored(self):
        lines = ["open_ports: 22,80,443\n"]
        self.assertEqual(find_risky_ports(lines), [])

    def test_lines_without_open_ports_are_ignored(self):
        lines = ["host: 10.0.0.5\n", "os: windows\n"]
        self.assertEqual(find_risky_ports(lines), [])

    def test_empty_input(self):
        self.assertEqual(find_risky_ports([]), [])

    def test_new_ports_are_detected(self):
        lines = ["open_ports: 445,6379\n"]
        self.assertEqual(find_risky_ports(lines), ["445", "6379"])


class SuggestFixTests(unittest.TestCase):
    def test_rdp_fix_mentions_vpn(self):
        self.assertIn("VPN", suggest_fix("3389"))

    def test_telnet_fix_mentions_ssh(self):
        self.assertIn("SSH", suggest_fix("23"))

    def test_unknown_port(self):
        self.assertEqual(suggest_fix("9999"), "No known fix.")


class ServiceNameTests(unittest.TestCase):
    def test_service_name(self):
        self.assertEqual(service_name("3389"), "RDP")

    def test_unknown_service(self):
        self.assertEqual(service_name("9999"), "Unknown")


class SeverityTests(unittest.TestCase):
    def test_rdp_is_high(self):
        self.assertEqual(severity("3389"), "High")

    def test_ftp_is_medium(self):
        self.assertEqual(severity("21"), "Medium")

    def test_unknown_port_is_low(self):
        self.assertEqual(severity("9999"), "Low")


class FormatFindingTests(unittest.TestCase):
    def test_format_finding(self):
        expected = "[High] Port 3389 (RDP): " + suggest_fix("3389")
        self.assertEqual(format_finding("3389"), expected)


class BuildFindingsTests(unittest.TestCase):
    def test_build_findings(self):
        self.assertEqual(
            build_findings(["3389"]),
            [{
                "port": "3389",
                "service": "RDP",
                "severity": "High",
                "fix": suggest_fix("3389"),
            }],
        )

    def test_build_findings_empty(self):
        self.assertEqual(build_findings([]), [])


class JsonReportTests(unittest.TestCase):
    def test_json_report_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_path = os.path.join(tmp, "data.txt")
            out_path = os.path.join(tmp, "out.json")
            with open(data_path, "w") as f:
                f.write("open_ports: 3389,80\n")
            args = ["cli.py", data_path, "-f", "json", "-o", out_path]
            with mock.patch("sys.argv", args):
                self.assertEqual(cli.main(), 0)
            with open(out_path) as f:
                result = json.load(f)
        self.assertEqual(result[0]["port"], "3389")
        self.assertEqual(result[0]["severity"], "High")
