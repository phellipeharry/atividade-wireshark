"""Asynchronous 50-request load tester targeting port 11434 on the Edge AI server."""

import argparse
import asyncio
from dataclasses import asdict, dataclass
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import time
from typing import Any
from urllib.parse import urlparse

import httpx


DEFAULT_PROMPT = (
    "Resuma em duas frases por que a execução local de modelos LLM reduz a latência de rede."
)


@dataclass
class RequestResult:
    """Telemetry captured from a single concurrent inference request."""

    request_id: int
    ok: bool
    status_code: int | None
    latency_ms: float
    eval_count: int
    eval_duration_ms: float
    ms_per_token: float
    bytes_tx: int
    bytes_rx: int
    start_offset_s: float
    end_offset_s: float
    error: str | None = None


@dataclass
class BenchmarkReport:
    """Summary aligned with Tabela 1 (Métricas de Rede e Processamento na Topologia Off-Grid)."""

    target_url: str
    model: str
    concurrency: int
    total_requests: int
    successful_requests: int
    failed_requests: int
    lan_rtt_ms: float | None
    ping_packet_loss_pct: float | None
    http_packet_loss_pct: float
    avg_ms_per_token: float
    avg_request_latency_ms: float
    peak_throughput_mbps: float
    total_bytes_lan: int
    wan_traffic_bytes: int
    total_wall_time_s: float


def is_local_url(url: str) -> bool:
    """Verify the target URL points to a private LAN or loopback host."""
    host = urlparse(url).hostname
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip_obj.is_private or ip_obj.is_loopback


def measure_lan_ping_rtt(host: str, count: int = 4) -> tuple[float | None, float | None]:
    """Measure average ICMP ping RTT (ms) and packet loss (%) to the target LAN host."""
    is_windows = platform.system().lower().startswith("win")
    cmd = ["ping", "-n" if is_windows else "-c", str(count), host]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="oem" if is_windows else "utf-8",
            errors="replace",
            timeout=15,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return None, None

    loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:loss|perdidos)", output, re.IGNORECASE)
    ping_loss = float(loss_match.group(1)) if loss_match else None

    if is_windows:
        rtt_match = re.search(r"(?:M.{1,2}dia|Average)\s*=\s*(\d+)\s*ms", output, re.IGNORECASE)
        rtt_ms = float(rtt_match.group(1)) if rtt_match else None
    else:
        rtt_match = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", output)
        rtt_ms = float(rtt_match.group(1)) if rtt_match else None

    return rtt_ms, ping_loss


def measure_tcp_rtt(host: str, port: int) -> float | None:
    """Fallback TCP handshake RTT measurement in milliseconds."""
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=3.0):
            return round((time.perf_counter() - started) * 1000.0, 2)
    except OSError:
        return None


def compute_peak_throughput_mbps(results: list[RequestResult], bucket_seconds: float = 0.25) -> float:
    """Compute peak LAN throughput in Mbps by bucketing completed payloads over time."""
    ok_results = [r for r in results if r.ok and (r.bytes_tx + r.bytes_rx) > 0]
    if not ok_results:
        return 0.0

    max_end = max(r.end_offset_s for r in ok_results)
    num_buckets = max(1, int(max_end / bucket_seconds) + 1)
    buckets = [0] * num_buckets

    for item in ok_results:
        idx = min(num_buckets - 1, max(0, int(item.end_offset_s / bucket_seconds)))
        buckets[idx] += item.bytes_tx + item.bytes_rx

    peak_bytes = max(buckets)
    return round((peak_bytes * 8.0) / bucket_seconds / 1_000_000.0, 4)


async def send_single_request(
    client: httpx.AsyncClient,
    request_id: int,
    endpoint: str,
    model: str,
    prompt: str,
    bench_t0: float,
) -> RequestResult:
    """Send one async inference request and capture latency and token metrics."""
    if endpoint == "/v1/infer":
        payload: dict[str, Any] = {"model": model, "prompt": prompt}
    else:
        payload = {"model": model, "prompt": prompt, "stream": False}

    raw_req = json.dumps(payload).encode("utf-8")
    req_start = time.perf_counter()
    start_offset = req_start - bench_t0

    try:
        resp = await client.post(
            endpoint,
            content=raw_req,
            headers={"Content-Type": "application/json"},
        )
        end_time = time.perf_counter()
        latency_ms = (end_time - req_start) * 1000.0
        end_offset = end_time - bench_t0

        if resp.status_code != 200:
            return RequestResult(
                request_id=request_id,
                ok=False,
                status_code=resp.status_code,
                latency_ms=latency_ms,
                eval_count=0,
                eval_duration_ms=0.0,
                ms_per_token=0.0,
                bytes_tx=len(raw_req),
                bytes_rx=len(resp.content),
                start_offset_s=start_offset,
                end_offset_s=end_offset,
                error=f"HTTP {resp.status_code}: {resp.text[:200]}",
            )

        data = resp.json()
        eval_count = int(data.get("eval_count") or 0)
        if "eval_duration_ms" in data:
            eval_duration_ms = float(data["eval_duration_ms"])
        else:
            eval_duration_ms = float(data.get("eval_duration") or 0) / 1_000_000.0
            if eval_duration_ms == 0.0:
                eval_duration_ms = latency_ms

        ms_per_token = (
            float(data["ms_per_token"])
            if "ms_per_token" in data
            else (eval_duration_ms / eval_count if eval_count > 0 else 0.0)
        )

        return RequestResult(
            request_id=request_id,
            ok=True,
            status_code=resp.status_code,
            latency_ms=latency_ms,
            eval_count=eval_count,
            eval_duration_ms=eval_duration_ms,
            ms_per_token=ms_per_token,
            bytes_tx=len(raw_req),
            bytes_rx=len(resp.content),
            start_offset_s=start_offset,
            end_offset_s=end_offset,
        )
    except Exception as exc:  # noqa: BLE001 - capture network/timeout errors for loss reporting
        end_time = time.perf_counter()
        return RequestResult(
            request_id=request_id,
            ok=False,
            status_code=None,
            latency_ms=(end_time - req_start) * 1000.0,
            eval_count=0,
            eval_duration_ms=0.0,
            ms_per_token=0.0,
            bytes_tx=len(raw_req),
            bytes_rx=0,
            start_offset_s=start_offset,
            end_offset_s=end_time - bench_t0,
            error=str(exc),
        )


async def run_load_test(
    target_url: str,
    model: str,
    prompt: str,
    concurrency: int = 50,
    endpoint: str = "/v1/infer",
    timeout: float = 180.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[BenchmarkReport, list[RequestResult]]:
    """Execute `concurrency` simultaneous requests against the local inference gateway."""
    parsed = urlparse(target_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 11434

    lan_rtt_ms: float | None = None
    ping_loss: float | None = None
    if transport is None:
        lan_rtt_ms, ping_loss = measure_lan_ping_rtt(host)
        if lan_rtt_ms is None:
            lan_rtt_ms = measure_tcp_rtt(host, port)

    limits = httpx.Limits(max_connections=max(100, concurrency * 2), max_keepalive_connections=concurrency)
    client_kwargs: dict[str, Any] = {
        "base_url": target_url.rstrip("/"),
        "timeout": httpx.Timeout(timeout),
        "limits": limits,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    bench_t0 = time.perf_counter()
    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [
            send_single_request(client, idx, endpoint, model, prompt, bench_t0)
            for idx in range(1, concurrency + 1)
        ]
        results = await asyncio.gather(*tasks)
    total_wall_time_s = time.perf_counter() - bench_t0

    successful = [r for r in results if r.ok]
    failed = [r for r in results if not r.ok]
    total_tokens = sum(r.eval_count for r in successful)
    total_eval_ms = sum(r.eval_duration_ms for r in successful)
    avg_ms_per_token = (total_eval_ms / total_tokens) if total_tokens > 0 else 0.0
    avg_latency_ms = (
        sum(r.latency_ms for r in successful) / len(successful) if successful else 0.0
    )
    total_bytes = sum(r.bytes_tx + r.bytes_rx for r in results)
    http_loss_pct = (len(failed) / len(results)) * 100.0 if results else 0.0
    peak_mbps = compute_peak_throughput_mbps(results)

    report = BenchmarkReport(
        target_url=target_url,
        model=model,
        concurrency=concurrency,
        total_requests=len(results),
        successful_requests=len(successful),
        failed_requests=len(failed),
        lan_rtt_ms=lan_rtt_ms,
        ping_packet_loss_pct=ping_loss,
        http_packet_loss_pct=round(http_loss_pct, 2),
        avg_ms_per_token=round(avg_ms_per_token, 2),
        avg_request_latency_ms=round(avg_latency_ms, 2),
        peak_throughput_mbps=peak_mbps,
        total_bytes_lan=total_bytes,
        wan_traffic_bytes=0 if is_local_url(target_url) else -1,
        total_wall_time_s=round(total_wall_time_s, 3),
    )
    return report, results


def format_tabela_1_markdown(report: BenchmarkReport) -> str:
    """Format benchmark results into a Markdown table matching Tabela 1 from the paper."""
    wan_str = "0 Bytes (Zero-trust local)" if report.wan_traffic_bytes == 0 else "N/A (Alvo externo)"
    rtt_str = f"{report.lan_rtt_ms} ms" if report.lan_rtt_ms is not None else "N/A"
    loss_val = report.ping_packet_loss_pct if report.ping_packet_loss_pct is not None else report.http_packet_loss_pct

    lines = [
        "### Tabela 1: Métricas de Rede e Processamento na Topologia Off-Grid",
        "",
        "| Métrica | Valor Médio Observado |",
        "| --- | --- |",
        f"| Tráfego WAN (Internet) | {wan_str} |",
        f"| Latência de Rede (Ping/RTT na LAN) | {rtt_str} |",
        f"| Tempo Médio de Inferência (GPU) | {report.avg_ms_per_token} ms por token gerado |",
        f"| Throughput da LAN (Pico) | {report.peak_throughput_mbps} Mbps |",
        f"| Perda de Pacotes (Packet Loss) | {loss_val}% (HTTP loss: {report.http_packet_loss_pct}%) |",
        "",
        f"- Requisições simultâneas: `{report.concurrency}` (`{report.successful_requests}/{report.total_requests}` OK)",
        f"- Tempo total da bateria: `{report.total_wall_time_s} s` | Latência média HTTP: `{report.avg_request_latency_ms} ms`",
    ]
    return "\n".join(lines)


def main() -> int:
    """CLI entry point for the 50-request Edge AI load test."""
    parser = argparse.ArgumentParser(
        description="Dispara N requisições simultâneas contra a porta 11434 do servidor Edge AI."
    )
    parser.add_argument(
        "--url",
        default=os.getenv("TARGET_URL", "http://192.168.100.10:11434"),
        help="URL base do servidor (padrão: http://192.168.100.10:11434)",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("OLLAMA_MODEL", "llama3:8b"),
        help="Modelo no Ollama (padrão: llama3:8b)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=50,
        help="Número de requisições simultâneas (padrão: 50)",
    )
    parser.add_argument(
        "--endpoint",
        choices=["/v1/infer", "/api/generate"],
        default="/v1/infer",
        help="Endpoint REST intermediado pelo FastAPI",
    )
    parser.add_argument("--prompt", default=DEFAULT_PROMPT, help="Prompt enviado às requisições")
    parser.add_argument("--timeout", type=float, default=180.0, help="Timeout por requisição em segundos")
    parser.add_argument(
        "--allow-external",
        action="store_true",
        help="Permite testar URL não-privada (desabilita bloqueio off-grid no cliente)",
    )
    parser.add_argument("--output-json", help="Salva relatório completo em JSON")
    parser.add_argument("--output-md", help="Salva Tabela 1 em Markdown")

    args = parser.parse_args()

    if not args.allow_external and not is_local_url(args.url):
        print(f"[BLOQUEADO] '{args.url}' não é um endereço local/privado. Use --allow-external se intencional.")
        return 2

    print(f"Iniciando {args.concurrency} requisições simultâneas para {args.url}{args.endpoint} (modelo={args.model})...")
    report, results = asyncio.run(
        run_load_test(
            target_url=args.url,
            model=args.model,
            prompt=args.prompt,
            concurrency=args.concurrency,
            endpoint=args.endpoint,
            timeout=args.timeout,
        )
    )

    markdown = format_tabela_1_markdown(report)
    print("\n" + markdown)

    if report.failed_requests > 0:
        sample_errors = [r.error for r in results if not r.ok and r.error][:3]
        print("\nErros observados (amostra):", sample_errors)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump({"report": asdict(report), "requests": [asdict(r) for r in results]}, fh, indent=2, ensure_ascii=False)
    if args.output_md:
        with open(args.output_md, "w", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    return 0 if report.failed_requests == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
