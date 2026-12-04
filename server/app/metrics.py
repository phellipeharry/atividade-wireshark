"""In-memory telemetry collector for Edge LLM inference and LAN throughput."""

import asyncio
from dataclasses import dataclass, field


@dataclass
class MetricsSnapshot:
    """Aggregated telemetry snapshot aligned with Tabela 1 metrics."""

    total_requests: int
    successful_requests: int
    failed_requests: int
    total_tokens_generated: int
    avg_ms_per_token: float
    avg_request_latency_ms: float
    peak_throughput_mbps: float
    packet_loss_pct: float
    total_bytes_lan: int
    external_egress_blocked: int


@dataclass
class MetricsCollector:
    """Async-safe accumulator for inference latency, token rate, and LAN bytes."""

    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    total_tokens_generated: int = 0
    total_eval_duration_ms: float = 0.0
    total_latency_ms: float = 0.0
    peak_throughput_mbps: float = 0.0
    total_bytes_lan: int = 0
    external_egress_blocked: int = 0

    async def record_success(
        self,
        latency_ms: float,
        tokens: int,
        eval_duration_ms: float,
        bytes_transferred: int,
    ) -> None:
        """Record a completed inference call and update peak LAN throughput."""
        async with self._lock:
            self.total_requests += 1
            self.successful_requests += 1
            self.total_tokens_generated += max(tokens, 0)
            self.total_eval_duration_ms += max(eval_duration_ms, 0.0)
            self.total_latency_ms += max(latency_ms, 0.0)
            self.total_bytes_lan += max(bytes_transferred, 0)

            if latency_ms > 0 and bytes_transferred > 0:
                mbps = (bytes_transferred * 8.0) / (latency_ms / 1000.0) / 1_000_000.0
                if mbps > self.peak_throughput_mbps:
                    self.peak_throughput_mbps = mbps

    async def record_failure(self) -> None:
        """Record a failed or timed-out inference request."""
        async with self._lock:
            self.total_requests += 1
            self.failed_requests += 1

    async def record_blocked_egress(self) -> None:
        """Increment counter when a non-local upstream target is blocked."""
        async with self._lock:
            self.external_egress_blocked += 1

    async def reset(self) -> None:
        """Clear all accumulated metrics before starting a new test run."""
        async with self._lock:
            self.total_requests = 0
            self.successful_requests = 0
            self.failed_requests = 0
            self.total_tokens_generated = 0
            self.total_eval_duration_ms = 0.0
            self.total_latency_ms = 0.0
            self.peak_throughput_mbps = 0.0
            self.total_bytes_lan = 0
            self.external_egress_blocked = 0

    async def snapshot(self) -> MetricsSnapshot:
        """Return a consistent summary of recorded metrics."""
        async with self._lock:
            avg_ms_per_token = (
                self.total_eval_duration_ms / self.total_tokens_generated
                if self.total_tokens_generated > 0
                else 0.0
            )
            avg_latency = (
                self.total_latency_ms / self.successful_requests
                if self.successful_requests > 0
                else 0.0
            )
            loss_pct = (
                (self.failed_requests / self.total_requests) * 100.0
                if self.total_requests > 0
                else 0.0
            )
            return MetricsSnapshot(
                total_requests=self.total_requests,
                successful_requests=self.successful_requests,
                failed_requests=self.failed_requests,
                total_tokens_generated=self.total_tokens_generated,
                avg_ms_per_token=round(avg_ms_per_token, 2),
                avg_request_latency_ms=round(avg_latency, 2),
                peak_throughput_mbps=round(self.peak_throughput_mbps, 4),
                packet_loss_pct=round(loss_pct, 2),
                total_bytes_lan=self.total_bytes_lan,
                external_egress_blocked=self.external_egress_blocked,
            )
