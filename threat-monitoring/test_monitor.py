"""Автотесты учебного проекта. Запуск: python -m unittest -v."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from monitor import (
    ROOT, aggregate_events, assess_ip, calculate_risk, correlate, demo_api,
    load_config, load_suricata, main, notify_telegram, query_virustotal,
    respond, save_outputs,
)


class TestMonitor(unittest.TestCase):
    def setUp(self):
        self.settings = load_config(ROOT / "nonexistent_config_for_tests.json")
        self.settings.update({"mode": "demo", "send_telegram": False})

    def test_risk_levels(self):
        cases = [
            (1, 1, {"malicious": 0, "suspicious": 0}, 9.0, "Низкий"),
            (10, 0, {"malicious": 0, "suspicious": 0}, 40.0, "Средний"),
            (12, 3, {"malicious": 2, "suspicious": 1}, 65.5, "Высокий"),
            (15, 5, {"malicious": 8, "suspicious": 3}, 100.0, "Критический"),
        ]
        for dns, alerts, rep, score, level in cases:
            with self.subTest(level=level):
                self.assertEqual(calculate_risk(dns, alerts, rep, self.settings), (score, level))

    def test_missing_reputation_marks_incomplete(self):
        event = {"ip": "192.0.2.10", "event_count": 11, "dns_requests": 10,
                 "max_dns_per_minute": 10, "alerts": 1}
        row = assess_ip(event, None, self.settings, "VirusTotal live")
        self.assertIsNone(row["vt_malicious"])
        self.assertFalse(row["risk_complete"])
        self.assertTrue(row["is_threat"])
        self.assertEqual(row["risk_score"], 45.0)

    def test_aggregate_dns_peak_per_minute(self):
        data = aggregate_events(load_suricata(ROOT / "eve.jsonl"))
        self.assertEqual(len(data), 5)
        by_ip = {row["ip"]: row for row in data}
        self.assertEqual(by_ip["192.0.2.10"]["max_dns_per_minute"], 15)
        self.assertEqual(by_ip["192.0.2.10"]["alerts"], 5)

    def test_corrupted_log_continues(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "eve.jsonl"
            valid = {"timestamp": "2026-12-23T12:00:00Z", "src_ip": "192.0.2.10",
                     "event_type": "dns", "dns": {"type": "query"}}
            path.write_text("{broken\n" + json.dumps(valid) + "\n", encoding="utf-8")
            self.assertEqual(len(load_suricata(path)), 1)

    def test_invalid_field_types_do_not_break_aggregation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "eve.jsonl"
            valid = {"timestamp": "2026-12-23T12:00:00Z", "src_ip": "192.0.2.10",
                     "event_type": "dns", "dns": {"type": "query"}}
            items = [
                {**valid, "timestamp": [valid["timestamp"]]},
                {**valid, "timestamp": {"value": valid["timestamp"]}},
                {**valid, "src_ip": 42},
                {**valid, "src_ip": "not-an-ip"},
                {**valid, "timestamp": "not-a-date"},
                valid,
            ]
            path.write_text("\n".join(json.dumps(item) for item in items), encoding="utf-8")
            rows = aggregate_events(load_suricata(path))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["max_dns_per_minute"], 1)

    def test_missing_log_continues(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(load_suricata(Path(temporary) / "absent.jsonl"), [])
            self.assertEqual(aggregate_events([]), [])

    def test_api_429(self):
        with patch("monitor.requests.get", return_value=Mock(status_code=429)):
            self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))

    def test_api_timeout(self):
        with patch("monitor.requests.get", side_effect=requests.Timeout):
            self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))

    def test_api_connection_error(self):
        with patch("monitor.requests.get", side_effect=requests.ConnectionError):
            self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))

    def test_api_server_error(self):
        response = Mock(status_code=503)
        response.raise_for_status.side_effect = requests.HTTPError("503")
        with patch("monitor.requests.get", return_value=response):
            self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))

    def test_api_invalid_payload(self):
        for stats in ({}, {"malicious": -1, "suspicious": 0},
                      {"malicious": 1.5, "suspicious": 0},
                      {"malicious": True, "suspicious": 0}):
            with self.subTest(stats=stats):
                response = Mock(status_code=200)
                response.json.return_value = {"data": {"attributes": {"last_analysis_stats": stats}}}
                with patch("monitor.requests.get", return_value=response):
                    self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))
        response = Mock(status_code=200)
        response.json.side_effect = ValueError("Not JSON")
        with patch("monitor.requests.get", return_value=response):
            self.assertIsNone(query_virustotal("192.0.2.10", "http://test", 1))

    def test_partial_api_failure_continues_for_other_ips(self):
        events = aggregate_events(load_suricata(ROOT / "eve.jsonl"))
        fixtures = json.loads((ROOT / "virustotal_demo.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "partial.json"
            path.write_text(json.dumps({"192.0.2.10": fixtures["192.0.2.10"]}), encoding="utf-8")
            with demo_api(path) as url:
                rows = correlate(events, self.settings, url)
        self.assertEqual(len(rows), 5)
        self.assertEqual(sum(row["risk_complete"] for row in rows), 1)
        self.assertTrue(any(row["is_threat"] and not row["risk_complete"] for row in rows))

    def test_demo_http_correlation_and_reaction(self):
        events = aggregate_events(load_suricata(ROOT / "eve.jsonl"))
        with demo_api(ROOT / "virustotal_demo.json") as url:
            rows = correlate(events, self.settings, url)
        critical = rows[0]
        self.assertEqual(critical["ip"], "192.0.2.10")
        self.assertEqual(critical["vt_malicious"], 8)
        self.assertTrue(critical["risk_complete"])
        self.assertEqual(critical["response"], "simulated_block_and_notify")
        self.assertEqual(critical["notification_status"], "simulated")
        self.assertEqual(sum(row["is_threat"] for row in rows), 4)
        self.assertEqual({row["risk_level"] for row in rows}, {"Низкий", "Средний", "Высокий", "Критический"})

    def test_response_policies(self):
        base = {"ip": "192.0.2.10", "risk_score": 50, "risk_complete": True, "is_threat": True}
        self.assertEqual(respond({**base, "risk_level": "Низкий"}, self.settings), ("log", "not_required"))
        self.assertEqual(respond({**base, "risk_level": "Высокий"}, self.settings), ("notify", "simulated"))
        self.assertEqual(respond({**base, "risk_level": "Критический"}, self.settings), ("simulated_block_and_notify", "simulated"))
        self.assertEqual(respond({**base, "risk_level": "Низкий", "is_threat": False}, self.settings), ("no_action", "not_required"))

    def test_telegram_failure_is_logged_without_token(self):
        settings = {**self.settings, "send_telegram": True,
                    "telegram_bot_token": "test-secret-not-a-real-token", "telegram_chat_id": "123"}
        response = Mock(status_code=200)
        response.json.return_value = []
        with patch("monitor.requests.post", return_value=response), self.assertLogs("threat_monitor", level="WARNING") as logs:
            self.assertEqual(notify_telegram("Test message", settings), "failed_logged")
        self.assertNotIn(settings["telegram_bot_token"], "\n".join(logs.output))

    def test_invalid_config_number_rejected_gracefully(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            path.write_text('{"dns_threshold": NaN}', encoding="utf-8")
            with self.assertRaises(SystemExit) as result:
                main(["--config", str(path)])
            self.assertIn("dns_threshold", str(result.exception))

    def test_outputs_even_if_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            save_outputs([], self.settings, path)
            self.assertEqual(json.loads((path / "report.json").read_text(encoding="utf-8"))["total_ips"], 0)
            for name in ("top_ips.png", "risk_levels.png"):
                self.assertTrue((path / name).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
