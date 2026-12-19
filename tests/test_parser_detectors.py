import ipaddress
import unittest

from threat_monitor.detectors import DetectorConfig, detect, severity_level, severity_score
from threat_monitor.parser import is_allowlisted, parse_line, parse_lines


def kinds(lines, **kw):
    return {i.kind for i in detect(parse_lines(lines).events, **kw)}


BENIGN = [
    "2026-01-05T09:02:11Z 192.0.2.10 AUTH_SUCCESS user=priya port=443 path=/login status=200",
    "2026-01-05T09:11:03Z 192.0.2.11 AUTH_FAIL user=rahul port=443 path=/login status=401",
    "2026-01-05T09:11:35Z 192.0.2.11 AUTH_SUCCESS user=rahul port=443 path=/login status=200",
    "2026-01-05T10:21:00Z 192.0.2.12 HTTP port=443 path=/old-page status=404",
]


class TestParser(unittest.TestCase):
    def test_parses_valid_line(self):
        ev = parse_line(BENIGN[0])
        self.assertEqual((ev.ip, ev.event, ev.user, ev.port, ev.status),
                         ("192.0.2.10", "AUTH_SUCCESS", "priya", 443, 200))
        self.assertEqual(ev.timestamp.hour, 9)

    def test_malformed_lines_skipped_and_counted(self):
        result = parse_lines(BENIGN + [
            "", "# comment", "garbage line",
            "2026-13-99T99:99:99Z 999.1.1.1 AUTH_FAIL user=x port=99999",
            "2026-01-05T09:00:00Z 192.0.2.1 UNKNOWN_EVENT user=x",
            "2026-01-05T09:00:00Z 192.0.2.1 HTTP port=70000 status=200",
            "2026-01-05T09:00:00Z not-an-ip HTTP port=443 status=200",
        ])
        self.assertEqual(len(result.events), 4)
        self.assertEqual(result.skipped, 5)

    def test_allowlist_ip_and_cidr(self):
        nets = [ipaddress.ip_network("192.0.2.10"), ipaddress.ip_network("198.51.100.0/24")]
        self.assertTrue(is_allowlisted("192.0.2.10", nets))
        self.assertTrue(is_allowlisted("198.51.100.55", nets))
        self.assertFalse(is_allowlisted("203.0.113.1", nets))


class TestDetectors(unittest.TestCase):
    def test_benign_log_triggers_nothing(self):
        self.assertEqual(kinds(BENIGN), set())

    def test_brute_force_triggers_and_spread_out_fails_do_not(self):
        burst = [f"2026-01-05T11:0{i}:00Z 203.0.113.66 AUTH_FAIL user=root port=22 status=401"
                 for i in range(6)]
        self.assertIn("brute_force", kinds(burst))
        spread = [f"2026-01-05T{10 + i}:00:00Z 203.0.113.66 AUTH_FAIL user=root port=22 status=401"
                  for i in range(6)]  # one per hour: outside 10-min window
        self.assertNotIn("brute_force", kinds(spread))

    def test_port_scan_needs_distinct_ports(self):
        scan = [f"2026-01-05T12:00:{i * 5:02d}Z 198.51.100.23 PORT_CONNECT port={p}"
                for i, p in enumerate([21, 22, 23, 25, 53, 80, 110, 443])]
        self.assertIn("port_scan", kinds(scan))
        same_port = [f"2026-01-05T12:00:{i * 5:02d}Z 198.51.100.23 PORT_CONNECT port=443"
                     for i in range(10)]
        self.assertNotIn("port_scan", kinds(same_port))

    def test_off_hours_success_only(self):
        self.assertIn("off_hours", kinds(
            ["2026-01-06T02:14:00Z 198.51.100.77 AUTH_SUCCESS user=priya port=443 status=200"]))
        self.assertNotIn("off_hours", kinds(
            ["2026-01-06T02:14:00Z 198.51.100.77 AUTH_FAIL user=priya port=443 status=401"]))

    def test_repeated_404_probing(self):
        probing = [f"2026-01-05T13:0{i}:10Z 203.0.113.99 HTTP port=443 path=/probe{i} status=404"
                   for i in range(6)]
        self.assertIn("not_found_probing", kinds(probing))
        self.assertNotIn("not_found_probing", kinds(probing[:5]))

    def test_allowlisted_ip_is_ignored(self):
        burst = [f"2026-01-05T11:0{i}:00Z 192.0.2.10 AUTH_FAIL user=root port=22 status=401"
                 for i in range(8)]
        allow = [ipaddress.ip_network("192.0.2.10")]
        self.assertEqual(kinds(burst, allowlist=allow), set())

    def test_custom_threshold_and_config_validation(self):
        burst = [f"2026-01-05T11:0{i}:00Z 203.0.113.66 AUTH_FAIL user=root port=22 status=401"
                 for i in range(3)]
        self.assertIn("brute_force", kinds(burst, config=DetectorConfig(brute_force_threshold=3)))
        with self.assertRaises(ValueError):
            DetectorConfig(brute_force_threshold=0)

    def test_severity_scoring(self):
        self.assertEqual(severity_score("brute_force", 5, 5), 60)
        self.assertGreater(severity_score("brute_force", 15, 5), severity_score("brute_force", 6, 5))
        self.assertEqual(severity_score("brute_force", 1000, 5), 100)  # capped
        self.assertEqual(severity_level(90), "critical")
        self.assertEqual(severity_level(70), "high")
        self.assertEqual(severity_level(50), "medium")
        self.assertEqual(severity_level(10), "low")
        with self.assertRaises(ValueError):
            severity_score("nope", 1, 1)


if __name__ == "__main__":
    unittest.main()
