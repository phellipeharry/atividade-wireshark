"""Runtime configuration and local-network validation for the Edge AI gateway."""

from dataclasses import dataclass
import ipaddress
import os
from urllib.parse import urlparse


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def is_local_or_private_host(url: str) -> bool:
    """Return True if the target URL resolves to loopback, RFC1918/private IP, or internal service name."""
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return False

    lowered = host.lower()
    if lowered in {"localhost", "ollama"} or lowered.endswith((".local", ".internal")):
        return True

    # Single-label Docker service hostnames (no dots) stay inside the local container bridge.
    if "." not in lowered and ":" not in lowered:
        return True

    try:
        ip_obj = ipaddress.ip_address(lowered)
    except ValueError:
        return False

    return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment variables."""

    ollama_host: str = os.getenv("OLLAMA_HOST", "http://ollama:11434").rstrip("/")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3:8b")
    lan_subnet: str = os.getenv("LAN_SUBNET", "192.168.100.0/24")
    enforce_local_only: bool = _parse_bool(os.getenv("ENFORCE_LOCAL_ONLY"), default=True)
    request_timeout: float = float(os.getenv("OLLAMA_REQUEST_TIMEOUT", "180.0"))


def get_settings() -> Settings:
    """Build current Settings from environment variables."""
    return Settings(
        ollama_host=os.getenv("OLLAMA_HOST", "http://ollama:11434").rstrip("/"),
        ollama_model=os.getenv("OLLAMA_MODEL", "llama3:8b"),
        lan_subnet=os.getenv("LAN_SUBNET", "192.168.100.0/24"),
        enforce_local_only=_parse_bool(os.getenv("ENFORCE_LOCAL_ONLY"), default=True),
        request_timeout=float(os.getenv("OLLAMA_REQUEST_TIMEOUT", "180.0")),
    )
