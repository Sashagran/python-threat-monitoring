import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from analysis import analyze, read_log, risk_level, risk_score, summarize
from services import query_virustotal, react, read_samples

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
API = dict(CONFIG, vt_api_key="test")


class AnalysisTests(unittest.TestCase):
    def test_dns_threshold(self):
        self.assertEqual(risk_score(0, 4, 0, 5), 0)
        self.assertEqual(risk_score(0, 5, 0, 5), 15)

    def test_limits(self):
        self.assertEqual(risk_score(50, 52, 30, 5), 100)
        self.assertEqual(risk_score(2, 6, 4, 5), 70)

    def test_boundaries(self):
        for score, expected in [(19, "Низкий"), (20, "Средний"), (44, "Средний"),
                                (45, "Высокий"), (74, "Высокий"), (75, "Критический")]:
            with self.subTest(score=score):
                self.assertEqual(risk_level(score, [20, 45, 75]), expected)

    def test_minute_groups(self):
        summary = summarize(read_log(ROOT / "data/eve.json"))
        self.assertEqual(summary["192.0.2.40"]["dns_peak"], 6)
        self.assertEqual(summary["192.0.2.40"]["dns_total"], 9)

    def test_join_by_ip(self):
        summary = summarize(read_log(ROOT / "data/eve.json"))
        vt = read_samples(ROOT / "data/virustotal.json")
        threats = analyze(summary, vt, CONFIG)
        self.assertEqual(len(threats), 6)
        self.assertEqual([t["risk_score"] for t in threats], [100, 70, 33, 24, 18, 10])
        self.assertNotIn("31.139.65.245", [t["ip"] for t in threats])

    def test_missing_verdict(self):
        summary = {"192.0.2.11": {"alerts": 1, "dns_peak": 0, "dns_total": 0}}
        threat = analyze(summary, {}, CONFIG)[0]
        self.assertIsNone(threat["vt_malicious"])
        self.assertEqual(threat["risk_score"], 10)

    def test_invalid_lines_and_dns_answers(self):
        event = {"timestamp": "2026-12-01T10:00:00Z", "src_ip": "192.0.2.1",
                 "event_type": "dns", "dns": {"type": "request"}}
        answer = dict(event, dns={"type": "response"})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("bad\n" + json.dumps(answer) + "\n" + json.dumps(event))
            with self.assertLogs(level="WARNING"):
                events = read_log(path)
            self.assertEqual(len(events), 1)

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertLogs(level="ERROR"):
            self.assertTrue(read_log(Path(tmp) / "missing.json").empty)


class ServiceTests(unittest.TestCase):
    @patch("services.requests.get")
    def test_live_response(self, get):
        ip = "8.8.8.8"
        response = Mock(status_code=200)
        response.json.return_value = {"data": {
            "id": ip, "type": "ip_address",
            "attributes": {"last_analysis_stats": {"malicious": 0}},
        }}
        get.return_value = response
        self.assertEqual(query_virustotal(["10.0.0.1", ip], API), {ip: 0})
        get.assert_called_once_with(
            "https://www.virustotal.com/api/v3/ip_addresses/" + ip,
            headers={"x-apikey": "test"}, timeout=API["timeout"], allow_redirects=False,
        )

    @patch("services.requests.get")
    def test_rate_limit(self, get):
        get.return_value.status_code = 429
        with self.assertLogs(level="WARNING"):
            self.assertEqual(query_virustotal(["8.8.8.8", "1.1.1.1"], API), {})
        self.assertEqual(get.call_count, 1)

    @patch("services.requests.get")
    def test_network_errors(self, get):
        get.side_effect = [requests.Timeout(), requests.ConnectionError()]
        with self.assertLogs(level="WARNING"):
            self.assertEqual(query_virustotal(["8.8.8.8", "1.1.1.1"], API), {})
        self.assertEqual(get.call_count, 2)

    @patch("services.requests.post")
    def test_telegram_and_block(self, post):
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"ok": True}
        config = dict(CONFIG, telegram_bot_token="test", telegram_chat_id="123")
        threat = {"ip": "192.0.2.10", "risk_score": 100, "risk_level": "Критический"}
        with redirect_stdout(StringIO()):
            actions = react(threat, config, True)
        self.assertIn("Имитация блокировки", actions)
        self.assertIn("Telegram отправлен", actions)
        self.assertEqual(post.call_count, 1)

    @patch("services.requests.post")
    def test_simulation(self, post):
        threat = {"ip": "192.0.2.10", "risk_score": 55, "risk_level": "Высокий"}
        with redirect_stdout(StringIO()):
            actions = react(threat, CONFIG, False)
        self.assertNotIn("Имитация блокировки", actions)
        self.assertIn("Имитация уведомления Telegram", actions)
        post.assert_not_called()


class RunTests(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            subprocess.run(
                [sys.executable, str(ROOT / "monitor.py"), "--output", tmp,
                 "--config", str(ROOT / "config.example.json"), "--dns-threshold", "7"],
                check=True, stdout=subprocess.PIPE,
            )
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["dns_threshold"], 7)
            self.assertEqual(report["threat_count"], 5)
            for filename in ("risk_levels.png", "top_ips.png"):
                self.assertTrue((folder / filename).read_bytes().startswith(b"\x89PNG"))
            self.assertTrue((folder / "monitor.log").is_file())


if __name__ == "__main__":
    unittest.main()
