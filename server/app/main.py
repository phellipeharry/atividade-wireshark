"""FastAPI REST gateway intermediating local client requests to Ollama."""

from contextlib import asynccontextmanager
import json
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, Field

from app.config import Settings, get_settings, is_local_or_private_host
from app.metrics import MetricsCollector


class InferRequest(BaseModel):
    """Structured inference payload for the /v1/infer REST endpoint."""

    prompt: str = Field(..., min_length=1, description="Prompt sent to the local LLM.")
    model: str | None = Field(default=None, description="Ollama model name override.")
    options: dict[str, Any] | None = Field(default=None, description="Optional Ollama generation parameters.")


class InferResponse(BaseModel):
    """Structured inference response including GPU token latency telemetry."""

    model: str
    response: str
    eval_count: int
    eval_duration_ms: float
    ms_per_token: float
    total_duration_ms: float
    gateway_latency_ms: float
    bytes_tx: int
    bytes_rx: int


def _extract_eval_metrics(data: dict[str, Any], fallback_elapsed_ms: float) -> tuple[int, float, float]:
    """Extract token count, eval duration (ms), and total duration (ms) from Ollama payload."""
    eval_count = int(data.get("eval_count") or 0)
    # Ollama reports durations in nanoseconds.
    eval_duration_ns = int(data.get("eval_duration") or 0)
    total_duration_ns = int(data.get("total_duration") or 0)

    eval_duration_ms = eval_duration_ns / 1_000_000.0 if eval_duration_ns > 0 else fallback_elapsed_ms
    total_duration_ms = total_duration_ns / 1_000_000.0 if total_duration_ns > 0 else fallback_elapsed_ms
    return eval_count, eval_duration_ms, total_duration_ms


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = custom_settings or get_settings()
    collector = MetricsCollector()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        limits = httpx.Limits(max_connections=128, max_keepalive_connections=64)
        client = httpx.AsyncClient(
            base_url=settings.ollama_host,
            timeout=httpx.Timeout(settings.request_timeout),
            limits=limits,
        )
        app_instance.state.http_client = client
        app_instance.state.settings = settings
        app_instance.state.metrics = collector
        try:
            yield
        finally:
            await client.aclose()

    app = FastAPI(
        title="Edge AI Off-Grid Inference Gateway",
        description="API REST em FastAPI intermediando inferência local no Ollama (Llama 3 8B) em topologia LAN isolada.",
        version="1.0.0",
        lifespan=lifespan,
    )

    def _ensure_local_upstream() -> None:
        if settings.enforce_local_only and not is_local_or_private_host(settings.ollama_host):
            raise HTTPException(
                status_code=403,
                detail="Off-grid policy violation: OLLAMA_HOST must be a local/private address.",
            )

    async def _forward_ollama(path: str, payload: dict[str, Any]) -> tuple[dict[str, Any], float, int, int]:
        """Forward a JSON request to the local Ollama instance and record telemetry."""
        if settings.enforce_local_only and not is_local_or_private_host(settings.ollama_host):
            await collector.record_blocked_egress()
            raise HTTPException(
                status_code=403,
                detail="Off-grid policy violation: external upstream host blocked.",
            )

        client: httpx.AsyncClient = app.state.http_client
        raw_req = json.dumps(payload).encode("utf-8")
        started = time.perf_counter()

        try:
            resp = await client.post(path, content=raw_req, headers={"Content-Type": "application/json"})
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            await collector.record_failure()
            raise HTTPException(status_code=502, detail=f"Ollama upstream error: {exc}") from exc

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        raw_resp = resp.content
        data = resp.json()

        eval_count, eval_duration_ms, _ = _extract_eval_metrics(data, elapsed_ms)
        total_bytes = len(raw_req) + len(raw_resp)
        await collector.record_success(
            latency_ms=elapsed_ms,
            tokens=eval_count,
            eval_duration_ms=eval_duration_ms,
            bytes_transferred=total_bytes,
        )
        return data, elapsed_ms, len(raw_req), len(raw_resp)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        """Verify local gateway status, zero-trust egress policy, and Ollama reachability."""
        _ensure_local_upstream()
        client: httpx.AsyncClient = app.state.http_client
        ollama_ok = False
        models: list[str] = []
        error: str | None = None

        try:
            resp = await client.get("/api/tags")
            resp.raise_for_status()
            tags_data = resp.json()
            models = [m.get("name", "") for m in tags_data.get("models", []) if m.get("name")]
            ollama_ok = True
        except httpx.HTTPError as exc:
            error = str(exc)

        return {
            "status": "ok" if ollama_ok else "degraded",
            "off_grid_enforced": settings.enforce_local_only,
            "lan_subnet": settings.lan_subnet,
            "ollama_host": settings.ollama_host,
            "configured_model": settings.ollama_model,
            "available_models": models,
            "ollama_reachable": ollama_ok,
            "error": error,
        }

    @app.get("/metrics")
    async def get_metrics() -> dict[str, Any]:
        """Return live gateway inference and LAN network metrics."""
        snap = await collector.snapshot()
        return {
            "total_requests": snap.total_requests,
            "successful_requests": snap.successful_requests,
            "failed_requests": snap.failed_requests,
            "total_tokens_generated": snap.total_tokens_generated,
            "avg_ms_per_token": snap.avg_ms_per_token,
            "avg_request_latency_ms": snap.avg_request_latency_ms,
            "peak_throughput_mbps": snap.peak_throughput_mbps,
            "packet_loss_pct": snap.packet_loss_pct,
            "total_bytes_lan": snap.total_bytes_lan,
            "external_egress_blocked": snap.external_egress_blocked,
        }

    @app.post("/metrics/reset")
    async def reset_metrics() -> dict[str, str]:
        """Reset accumulated telemetry counters."""
        await collector.reset()
        return {"status": "reset"}

    @app.post("/v1/infer", response_model=InferResponse)
    async def infer(body: InferRequest) -> InferResponse:
        """Execute non-streaming LLM inference through the local REST API."""
        model_name = body.model or settings.ollama_model
        payload: dict[str, Any] = {
            "model": model_name,
            "prompt": body.prompt,
            "stream": False,
        }
        if body.options:
            payload["options"] = body.options

        data, elapsed_ms, bytes_tx, bytes_rx = await _forward_ollama("/api/generate", payload)
        eval_count, eval_duration_ms, total_duration_ms = _extract_eval_metrics(data, elapsed_ms)
        ms_per_token = (eval_duration_ms / eval_count) if eval_count > 0 else 0.0

        return InferResponse(
            model=data.get("model", model_name),
            response=data.get("response", ""),
            eval_count=eval_count,
            eval_duration_ms=round(eval_duration_ms, 2),
            ms_per_token=round(ms_per_token, 2),
            total_duration_ms=round(total_duration_ms, 2),
            gateway_latency_ms=round(elapsed_ms, 2),
            bytes_tx=bytes_tx,
            bytes_rx=bytes_rx,
        )

    @app.post("/api/generate")
    async def ollama_generate_proxy(request: Request) -> JSONResponse:
        """Ollama-compatible /api/generate proxy on port 11434."""
        payload = await request.json()
        payload.setdefault("model", settings.ollama_model)
        payload["stream"] = False
        data, _, _, _ = await _forward_ollama("/api/generate", payload)
        return JSONResponse(content=data)

    @app.post("/api/chat")
    async def ollama_chat_proxy(request: Request) -> JSONResponse:
        """Ollama-compatible /api/chat proxy on port 11434."""
        payload = await request.json()
        payload.setdefault("model", settings.ollama_model)
        payload["stream"] = False
        data, _, _, _ = await _forward_ollama("/api/chat", payload)
        return JSONResponse(content=data)

    @app.get("/api/tags")
    async def ollama_tags_proxy() -> JSONResponse:
        """Ollama-compatible /api/tags proxy."""
        _ensure_local_upstream()
        client: httpx.AsyncClient = app.state.http_client
        try:
            resp = await client.get("/api/tags")
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Ollama upstream error: {exc}") from exc
        return JSONResponse(content=resp.json())

    return app


app = create_app()
