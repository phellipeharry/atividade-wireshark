"""Tests for the FastAPI gateway, off-grid policy enforcement, and 50-request async client."""

import json
import pathlib
import sys
import unittest

import httpx

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "client"))

from app.config import Settings, is_local_or_private_host  # noqa: E402
from app.main import create_app  # noqa: E402
from load_test import format_tabela_1_markdown, is_local_url, run_load_test  # noqa: E402


def _build_mock_ollama_transport() -> httpx.MockTransport:
    """Simulate a local Ollama daemon returning quantized Llama 3 8B eval timings."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3:8b"}]})
        if request.url.path in {"/api/generate", "/api/chat"}:
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "model": payload.get("model", "llama3:8b"),
                    "response": "Execução 100% local elimina latência de WAN e protege dados.",
                    "done": True,
                    "eval_count": 12,
                    "eval_duration": 240_000_000,  # 240 ms -> 20 ms/token
                    "total_duration": 260_000_000,
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


class GatewayAndLoadTestSuite(unittest.IsolatedAsyncioTestCase):
    """End-to-end verification of the FastAPI gateway and 50-request async client."""

    async def test_local_host_policy_validation(self) -> None:
        self.assertTrue(is_local_or_private_host("http://ollama:11434"))
        self.assertTrue(is_local_or_private_host("http://192.168.100.10:11434"))
        self.assertTrue(is_local_or_private_host("http://127.0.0.1:11434"))
        self.assertFalse(is_local_or_private_host("https://api.openai.com/v1"))
        self.assertFalse(is_local_or_private_host("http://8.8.8.8:11434"))

        self.assertTrue(is_local_url("http://192.168.100.10:11434"))
        self.assertFalse(is_local_url("https://api.openai.com"))

    async def test_blocks_external_upstream_when_offgrid_enforced(self) -> None:
        app = create_app(
            Settings(
                ollama_host="https://api.openai.com",
                ollama_model="llama3:8b",
                enforce_local_only=True,
            )
        )
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:11434") as client:
                resp = await client.post("/v1/infer", json={"prompt": "Teste"})
                self.assertEqual(resp.status_code, 403)
                metrics_resp = await client.get("/metrics")
                self.assertEqual(metrics_resp.json()["external_egress_blocked"], 1)

    async def test_50_concurrent_requests_and_tabela_1(self) -> None:
        app = create_app(
            Settings(
                ollama_host="http://ollama:11434",
                ollama_model="llama3:8b",
                lan_subnet="192.168.100.0/24",
                enforce_local_only=True,
            )
        )
        async with app.router.lifespan_context(app):
            # Replace upstream Ollama HTTP client with deterministic local mock transport.
            await app.state.http_client.aclose()
            app.state.http_client = httpx.AsyncClient(
                base_url="http://ollama:11434",
                transport=_build_mock_ollama_transport(),
            )

            asgi_transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=asgi_transport, base_url="http://127.0.0.1:11434") as client:
                health = await client.get("/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["status"], "ok")
                self.assertIn("llama3:8b", health.json()["available_models"])

            report, results = await run_load_test(
                target_url="http://192.168.100.10:11434",
                model="llama3:8b",
                prompt="Teste de carga off-grid",
                concurrency=50,
                endpoint="/v1/infer",
                transport=asgi_transport,
            )

            self.assertEqual(len(results), 50)
            self.assertEqual(report.successful_requests, 50)
            self.assertEqual(report.failed_requests, 0)
            self.assertEqual(report.http_packet_loss_pct, 0.0)
            self.assertEqual(report.wan_traffic_bytes, 0)
            self.assertAlmostEqual(report.avg_ms_per_token, 20.0, places=1)
            self.assertGreater(report.peak_throughput_mbps, 0.0)

            markdown = format_tabela_1_markdown(report)
            self.assertIn("Tabela 1", markdown)
            self.assertIn("0 Bytes", markdown)

            async with httpx.AsyncClient(transport=asgi_transport, base_url="http://127.0.0.1:11434") as client:
                metrics = (await client.get("/metrics")).json()
                self.assertEqual(metrics["total_requests"], 50)
                self.assertEqual(metrics["successful_requests"], 50)
                self.assertEqual(metrics["total_tokens_generated"], 600)
                self.assertEqual(metrics["packet_loss_pct"], 0.0)

    async def test_ollama_compatible_generate_endpoint(self) -> None:
        app = create_app(Settings(ollama_host="http://ollama:11434", ollama_model="llama3:8b"))
        async with app.router.lifespan_context(app):
            await app.state.http_client.aclose()
            app.state.http_client = httpx.AsyncClient(
                base_url="http://ollama:11434",
                transport=_build_mock_ollama_transport(),
            )
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:11434") as client:
                resp = await client.post("/api/generate", json={"prompt": "Olá"})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json()["eval_count"], 12)


if __name__ == "__main__":
    unittest.main()
