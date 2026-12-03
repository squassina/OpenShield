from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

NODE_DIR = Path(__file__).resolve().parents[1]
if str(NODE_DIR) not in sys.path:
    sys.path.insert(0, str(NODE_DIR))

TOKEN = "test-token"
_TEMP_DIR = tempfile.TemporaryDirectory()
os.environ["OPENSHIELD_NODE_DB_PATH"] = str(Path(_TEMP_DIR.name) / "test-node.sqlite3")

try:
    import app as node_app  # noqa: E402
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
    HAS_TEST_CLIENT = True
except Exception:
    node_app = None  # type: ignore[assignment]
    TestClient = None  # type: ignore[assignment]
    HAS_FASTAPI = False
    HAS_TEST_CLIENT = False


@unittest.skipUnless(HAS_FASTAPI and node_app is not None, "fastapi not installed in host python")
class TestFastApiNode(unittest.TestCase):
    def test_router_access_line_parser_and_ip_normalization(self) -> None:
        self.assertEqual(node_app._normalize_ip("::ffff:203.0.113.50:54321"), "203.0.113.50")
        self.assertFalse(node_app._is_usable_source_ip("127.0.0.1"))
        self.assertTrue(node_app._is_usable_source_ip("203.0.113.50"))

        sample_log = "\n".join(
            [
                "dropbear[101]: Bad password attempt for root from 203.0.113.50:55001",
                "dropbear[102]: Bad password attempt for root from 203.0.113.50:55002",
                "uhttpd[200]: luci: failed login for admin from 198.51.100.22",
                "kernel: fw4 DROP IN=wan SRC=192.0.2.88 DST=192.168.1.1 PROTO=TCP DPT=22",
            ]
        )
        entries = node_app._parse_router_access_lines(sample_log, "2026-11-15T01:00:00Z")
        self.assertEqual(len(entries), 3)
        ssh = next(e for e in entries if e["service"] == "ssh")
        self.assertEqual(ssh["attemptsCount"], 2)
        self.assertEqual(ssh["srcIp"], "203.0.113.50")

    def setUp(self) -> None:
        patcher = mock.patch.dict(os.environ, {"OPENSHIELD_INGEST_TOKEN": TOKEN})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _client(self, **kwargs):
        if not HAS_TEST_CLIENT or TestClient is None:
            self.skipTest("fastapi TestClient (httpx) unavailable in environment")
        try:
            return TestClient(node_app.app, **kwargs)
        except RuntimeError:
            self.skipTest("httpx not installed for FastAPI TestClient")

    def _data_requests(self) -> list[tuple[str, str]]:
        schema = node_app.app.openapi()["paths"]
        found = [(m.upper(), p) for p, methods in schema.items() for m in methods if p.startswith("/api/v1")]
        self.assertGreaterEqual(len(found), 7)
        return found

    def test_every_data_route_requires_the_token(self) -> None:
        client = self._client()
        refused = [
            {},
            {"X-OpenShield-Ingest-Token": "wrong"},
            {"X-OpenShield-Ingest-Token": ""},
            {"Authorization": "Bearer wrong"},
            {"Authorization": TOKEN},
            {"X-OpenShield-Ingest-Token": "t\u00e9st".encode("latin-1")},
        ]
        for method, path in self._data_requests():
            for headers in refused:
                with self.subTest(method=method, path=path, headers=headers):
                    self.assertEqual(client.request(method, path, headers=headers).status_code, 401)
            for headers in ({"X-OpenShield-Ingest-Token": TOKEN}, {"Authorization": f"Bearer {TOKEN}"}):
                with self.subTest(method=method, path=path, headers=headers):
                    self.assertNotIn(client.request(method, path, headers=headers).status_code, (401, 503))

    def test_data_is_refused_when_no_token_is_configured(self) -> None:
        client = self._client()
        for configured in ("", "   "):
            with mock.patch.dict(os.environ, {"OPENSHIELD_INGEST_TOKEN": configured}):
                for method, path in self._data_requests():
                    with self.subTest(method=method, path=path):
                        res = client.request(method, path, headers={"X-OpenShield-Ingest-Token": configured})
                        self.assertEqual(res.status_code, 503)
                        self.assertIn("OPENSHIELD_INGEST_TOKEN", res.json()["detail"])

    def test_open_routes_need_no_token_and_do_not_show_the_database_path(self) -> None:
        client = self._client()
        with mock.patch.dict(os.environ, {"OPENSHIELD_INGEST_TOKEN": ""}):
            for path in ("/", "/health", "/api/health", "/favicon.ico"):
                with self.subTest(path=path):
                    res = client.get(path)
                    self.assertLess(res.status_code, 300)
                    self.assertNotIn(node_app.DB_PATH, res.text)
                    self.assertNotIn("dbPath", res.text)

    def test_http_endpoints_if_httpx_available(self) -> None:
        client = self._client(headers={"X-OpenShield-Ingest-Token": TOKEN})

        health_res = client.get("/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.json()["status"], "ready")

        raw_log = "dropbear[99]: Bad password attempt for root from 203.0.113.99:44112\n"
        r1 = client.post(
            "/api/v1/ingest/router-logs?sourceIntegrationId=openwrt-node",
            content=raw_log,
            headers={"content-type": "text/plain"},
        )
        self.assertEqual(r1.status_code, 202)
        self.assertEqual(r1.json()["eventsIngested"], 1)

        r2 = client.post(
            "/api/v1/ingest/router-logs",
            json={
                "sourceIntegrationId": "openwrt-node",
                "entries": [{"srcIp": "198.51.100.80", "service": "luci", "attemptsCount": 4}],
            },
        )
        self.assertEqual(r2.status_code, 202)
        self.assertEqual(r2.json()["eventsIngested"], 1)

        events_res = client.get("/api/v1/events?limit=10")
        self.assertEqual(events_res.status_code, 200)
        events = events_res.json()["events"]
        self.assertGreaterEqual(len(events), 2)
        self.assertTrue(any(ev["eventType"] == "router.access_attempt" for ev in events))


if __name__ == "__main__":
    unittest.main()
