"""Local network diagnostics & Edge AI off-grid dashboard backend (loopback only)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
import urllib.request

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
CLIENT_DIR = REPO_ROOT / "client"
CAPTURES_DIR = REPO_ROOT / "captures"
RESULTS_JSON = REPO_ROOT / "resultados.json"
TABELA_MD = REPO_ROOT / "tabela1.md"

TSHARK_PATH = Path(r"C:\Program Files\Wireshark\tshark.exe")
HOST = "127.0.0.1"
PORT = int(os.environ.get("NETWORK_DASHBOARD_PORT", "8765"))
DEFAULT_GATEWAY_URL = os.environ.get("EDGE_GATEWAY_URL", "http://127.0.0.1:11434")

_BENCHMARK_LOCK = threading.Lock()

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_pcap  # noqa: E402
import check_offgrid  # noqa: E402


def _resolve_python() -> str:
    """Return the repo virtualenv Python executable if present, else current Python."""
    candidates = [
        REPO_ROOT / ".venv" / "Scripts" / "python.exe",
        REPO_ROOT / ".venv" / "bin" / "python",
    ]
    for cand in candidates:
        if cand.exists():
            return str(cand)
    return sys.executable


def _is_safe_local_url(url: str) -> bool:
    """Restrict dashboard Edge requests to loopback or RFC1918 private hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip_obj.is_loopback or ip_obj.is_private


def _http_json(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    """Perform a simple JSON HTTP request using Python stdlib."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(raw) if raw else {}


def _run_powershell(script: str, timeout: int = 20) -> str:
    """Execute a PowerShell snippet and return UTF-8 stdout."""
    completed = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0 and not completed.stdout.strip():
        raise RuntimeError(completed.stderr.strip() or f"PowerShell exited with {completed.returncode}")
    return completed.stdout.strip()


def _parse_json_list(raw: str) -> list[dict[str, Any]]:
    if not raw:
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return []


def _is_laa_mac(mac: str) -> bool:
    """Return True if the Locally Administered Address (LAA) bit is set."""
    cleaned = mac.replace("-", "").replace(":", "").strip()
    if len(cleaned) < 2:
        return False
    try:
        first_octet = int(cleaned[:2], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def _check_tshark_status() -> dict[str, Any]:
    """Check whether tshark and Npcap live capture are available."""
    if not TSHARK_PATH.exists():
        return {
            "tshark_installed": False,
            "tshark_path": str(TSHARK_PATH),
            "npcap_available": False,
            "interfaces": [],
            "message": "tshark.exe não encontrado no caminho padrão.",
        }

    completed = subprocess.run(
        [str(TSHARK_PATH), "-D"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=8,
        check=False,
    )
    interfaces = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    stderr_text = completed.stderr.strip()
    npcap_missing = "Unable to load Npcap" in stderr_text or "wpcap.dll" in stderr_text
    return {
        "tshark_installed": True,
        "tshark_path": str(TSHARK_PATH),
        "npcap_available": not npcap_missing and completed.returncode == 0,
        "interfaces": interfaces,
        "message": (
            "Npcap ausente: captura ao vivo indisponível (análise de arquivos .pcap/.pcapng funciona normalmente)."
            if npcap_missing
            else "tshark e captura ao vivo disponíveis."
        ),
    }


def _collect_network_state(active_scan: bool = False) -> dict[str, Any]:
    """Gather interfaces, routes, ARP neighbors, optional active ping sweep, and security observations."""
    adapters_script = (
        "Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress "
        "| ConvertTo-Json -Compress"
    )
    ips_script = (
        "Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress, PrefixLength "
        "| ConvertTo-Json -Compress"
    )
    routes_script = (
        "Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or "
        "$_.PrefixLength -lt 32 } | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric "
        "| ConvertTo-Json -Compress"
    )

    adapters = _parse_json_list(_run_powershell(adapters_script))
    ip_entries = _parse_json_list(_run_powershell(ips_script))
    routes = _parse_json_list(_run_powershell(routes_script))

    ip_by_alias: dict[str, list[dict[str, Any]]] = {}
    for entry in ip_entries:
        alias = str(entry.get("InterfaceAlias", ""))
        ip_by_alias.setdefault(alias, []).append(entry)

    interfaces: list[dict[str, Any]] = []
    for adapter in adapters:
        name = str(adapter.get("Name", ""))
        ipv4_list = ip_by_alias.get(name, [])
        interfaces.append(
            {
                "name": name,
                "description": adapter.get("InterfaceDescription", ""),
                "status": adapter.get("Status", ""),
                "link_speed": adapter.get("LinkSpeed", ""),
                "mac": adapter.get("MacAddress", ""),
                "ipv4": [f"{item.get('IPAddress')}/{item.get('PrefixLength')}" for item in ipv4_list],
            }
        )

    default_route = next((r for r in routes if r.get("DestinationPrefix") == "0.0.0.0/0"), None)
    primary_alias = str(default_route.get("InterfaceAlias", "Ethernet")) if default_route else "Ethernet"
    gateway_ip = str(default_route.get("NextHop", "")) if default_route else ""

    primary_ip_entry = next(iter(ip_by_alias.get(primary_alias, [])), None)
    local_ip = str(primary_ip_entry.get("IPAddress", "")) if primary_ip_entry else ""
    prefix_len = int(primary_ip_entry.get("PrefixLength", 24)) if primary_ip_entry else 24

    subnet_prefix = ".".join(local_ip.split(".")[:3]) if local_ip.count(".") == 3 else "192.168.100"
    subnet_cidr = f"{subnet_prefix}.0/{prefix_len}"

    ping_results: dict[str, str] = {}
    if active_scan and local_ip.count(".") == 3:
        sweep_script = f"""
$ips = 1..254 | ForEach-Object {{ "{subnet_prefix}.$_" }}
$tasks = foreach ($ip in $ips) {{
    $p = [System.Net.NetworkInformation.Ping]::new()
    [PSCustomObject]@{{ IP = $ip; Ping = $p; Task = $p.SendPingAsync($ip, 500) }}
}}
[System.Threading.Tasks.Task]::WaitAll(($tasks.Task))
$res = @{{}}
foreach ($t in $tasks) {{
    $r = $t.Task.Result
    if ($r.Status -eq 'Success') {{ $res[$t.IP] = "$($r.RoundtripTime) ms" }}
    $t.Ping.Dispose()
}}
$res | ConvertTo-Json -Compress
"""
        raw_ping = _run_powershell(sweep_script, timeout=25)
        if raw_ping:
            ping_results = json.loads(raw_ping)

    arp_script = (
        f"Get-NetNeighbor -InterfaceAlias '{primary_alias}' -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        f"| Where-Object {{ $_.IPAddress -like '{subnet_prefix}.*' -and $_.IPAddress -ne '{subnet_prefix}.255' "
        "-and $_.State -ne 'Unreachable' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } "
        "| Select-Object IPAddress, LinkLayerAddress, State | ConvertTo-Json -Compress"
    )
    arp_entries = _parse_json_list(_run_powershell(arp_script))
    arp_by_ip = {str(item.get("IPAddress")): item for item in arp_entries}

    all_ips = set(arp_by_ip.keys()) | set(ping_results.keys())
    if local_ip:
        all_ips.add(local_ip)

    local_mac = next((i["mac"] for i in interfaces if i["name"] == primary_alias), "")

    def _ip_sort_key(ip: str) -> tuple[int, ...]:
        return tuple(int(part) for part in ip.split("."))

    hosts: list[dict[str, Any]] = []
    mac_to_ips: dict[str, list[str]] = {}
    for ip in sorted(all_ips, key=_ip_sort_key):
        arp = arp_by_ip.get(ip)
        is_local = ip == local_ip
        is_gateway = ip == gateway_ip
        mac = local_mac if is_local else str(arp.get("LinkLayerAddress", "-")) if arp else "-"
        arp_state = "Local" if is_local else str(arp.get("State", "-")) if arp else "-"
        if mac and mac != "-":
            mac_to_ips.setdefault(mac, []).append(ip)

        icmp_status = ping_results.get(ip)
        if icmp_status is None:
            icmp_status = "0 ms (local)" if is_local else ("Não testado" if not active_scan else "Sem resposta")

        tags: list[str] = []
        if is_gateway:
            tags.append("Gateway")
        if is_local:
            tags.append("Esta máquina")
        if mac != "-" and _is_laa_mac(mac):
            tags.append("MAC LAA")

        hosts.append(
            {
                "ip": ip,
                "mac": mac,
                "arp_state": arp_state,
                "icmp": icmp_status,
                "is_gateway": is_gateway,
                "is_local": is_local,
                "laa": mac != "-" and _is_laa_mac(mac),
                "tags": tags,
            }
        )

    duplicate_macs = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
    for host in hosts:
        if host["mac"] in duplicate_macs:
            host["tags"].append("MAC duplicado")

    alerts: list[dict[str, Any]] = []
    for mac, ips in duplicate_macs.items():
        mac_wireshark = mac.lower().replace("-", ":")
        ip_filter = " || ".join(f"arp.src.proto_ipv4 == {ip}" for ip in ips)
        alerts.append(
            {
                "severity": "Média",
                "title": f"Múltiplos IPs compartilhando o mesmo MAC ({mac})",
                "fact": f"Os IPs {', '.join(ips)} estão mapeados para o mesmo endereço MAC {mac} na tabela ARP.",
                "hypothesis": (
                    "Pode indicar um host com IP secundário/alias, troca recente de IP via DHCP com entrada "
                    "em cache ou, em cenário malicioso, proxy ARP / ARP spoofing."
                ),
                "wireshark_filter": f"arp && (arp.src.hw_mac == {mac_wireshark} || {ip_filter})",
                "tshark_command": f'tshark -r captura.pcapng -Y "arp.src.hw_mac == {mac_wireshark}"',
            }
        )

    laa_hosts = [h for h in hosts if h["laa"]]
    if laa_hosts:
        laa_ips = ", ".join(h["ip"] for h in laa_hosts)
        alerts.append(
            {
                "severity": "Informativa",
                "title": f"{len(laa_hosts)} dispositivo(s) com endereço MAC aleatório/LAA",
                "fact": f"Os IPs {laa_ips} possuem o bit LAA ativo no MAC, típico de randomização de privacidade ou interfaces virtuais.",
                "hypothesis": "Comum em smartphones, notebooks modernos ou máquinas virtuais/containers.",
                "wireshark_filter": " || ".join(f"ip.addr == {h['ip']}" for h in laa_hosts),
                "tshark_command": f'tshark -r captura.pcapng -Y "{" || ".join(f"ip.addr == {h["ip"]}" for h in laa_hosts)}"',
            }
        )

    tshark_status = _check_tshark_status()
    if not tshark_status["npcap_available"]:
        alerts.append(
            {
                "severity": "Baixa",
                "title": "Captura ao vivo indisponível (Npcap não instalado)",
                "fact": tshark_status["message"],
                "hypothesis": "Use scripts/capture_docker_pcap.ps1 para capturar pacotes em .pcap diretamente dos containers Docker.",
                "wireshark_filter": "tcp.port == 11434 || icmp",
                "tshark_command": '"C:\\Program Files\\Wireshark\\tshark.exe" -D',
            }
        )

    unique_non_gw_macs = {h["mac"] for h in hosts if not h["is_gateway"] and h["mac"] != "-"}

    return {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "scan_mode": "active" if active_scan else "passive",
        "summary": {
            "primary_interface": primary_alias,
            "subnet": subnet_cidr,
            "local_ip": local_ip,
            "gateway_ip": gateway_ip,
            "gateway_mac": next((h["mac"] for h in hosts if h["is_gateway"]), "-"),
            "total_ips": len(hosts),
            "unique_devices_excluding_gateway": len(unique_non_gw_macs),
            "alert_count": len(alerts),
        },
        "hosts": hosts,
        "interfaces": interfaces,
        "routes": routes,
        "alerts": alerts,
        "wireshark": tshark_status,
    }


def _analyze_captures(lan_cidr: str = "172.16.0.0/12") -> list[dict[str, Any]]:
    """Analyze all .pcap / .pcapng files stored under CAPTURES_DIR."""
    if not CAPTURES_DIR.exists():
        return []

    files = sorted(
        [p for p in CAPTURES_DIR.iterdir() if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng"}],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    items: list[dict[str, Any]] = []
    for path in files:
        stat = path.stat()
        modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
        entry: dict[str, Any] = {
            "filename": path.name,
            "size_bytes": stat.st_size,
            "modified_at": modified,
            "error": None,
            "report": None,
            "wireshark_filter": "tcp.port == 11434 || tcp.port == 8000",
            "zero_wan_filter": "ip && !(ip.addr == 192.168.100.0/24 || ip.addr == 127.0.0.0/8 || ip.addr == 172.16.0.0/12)",
        }
        try:
            if path.suffix.lower() == ".pcap":
                records = analyze_pcap.parse_classic_pcap(str(path))
            elif shutil.which("tshark") or TSHARK_PATH.exists():
                records = analyze_pcap.parse_with_tshark(str(path))
            else:
                raise RuntimeError("Arquivo .pcapng requer tshark instalado.")
            report = analyze_pcap.analyze_packet_records(records, lan_cidr=lan_cidr)
            entry["report"] = asdict(report)
        except Exception as exc:  # noqa: BLE001
            entry["error"] = str(exc)
        items.append(entry)
    return items


def _read_latest_benchmark() -> dict[str, Any] | None:
    """Load the latest saved benchmark report from resultados.json if available."""
    if not RESULTS_JSON.exists():
        return None
    try:
        data = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
        stat = RESULTS_JSON.stat()
        modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
        return {
            "updated_at": modified,
            "report": data.get("report"),
            "tabela_md": TABELA_MD.read_text(encoding="utf-8") if TABELA_MD.exists() else None,
        }
    except Exception:  # noqa: BLE001
        return None


def _collect_edge_status(target_url: str = DEFAULT_GATEWAY_URL) -> dict[str, Any]:
    """Gather Edge AI gateway health, metrics, off-grid isolation, benchmark report, and PCAP audits."""
    clean_url = target_url.rstrip("/")
    if not _is_safe_local_url(clean_url):
        raise ValueError("URL alvo bloqueada pela política off-grid: informe apenas endereço local/privado.")

    health: dict[str, Any] | None = None
    metrics: dict[str, Any] | None = None
    gateway_error: str | None = None

    try:
        _, health = _http_json(f"{clean_url}/health", timeout=4.0)
        _, metrics = _http_json(f"{clean_url}/metrics", timeout=4.0)
    except (URLError, HTTPError, OSError, ValueError) as exc:
        gateway_error = str(exc)

    isolation = asdict(check_offgrid.verify_off_grid(allow_lan_router_default=False))
    return {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "target_url": clean_url,
        "gateway_reachable": health is not None,
        "gateway_error": gateway_error,
        "health": health,
        "metrics": metrics,
        "isolation": isolation,
        "benchmark": _read_latest_benchmark(),
        "captures": _analyze_captures(),
    }


def _run_edge_infer(target_url: str, prompt: str, model: str | None = None) -> dict[str, Any]:
    """Send a single interactive prompt to the local FastAPI /v1/infer endpoint."""
    clean_url = target_url.rstrip("/")
    if not _is_safe_local_url(clean_url):
        raise ValueError("URL alvo bloqueada pela política off-grid.")
    if not prompt.strip():
        raise ValueError("Informe um prompt para enviar ao modelo.")

    payload: dict[str, Any] = {"prompt": prompt.strip()}
    if model and model.strip():
        payload["model"] = model.strip()

    _, resp_data = _http_json(f"{clean_url}/v1/infer", method="POST", payload=payload, timeout=180.0)
    return resp_data


def _run_edge_benchmark(
    target_url: str = DEFAULT_GATEWAY_URL,
    concurrency: int = 50,
    capture_pcap: bool = True,
) -> dict[str, Any]:
    """Execute load_test.py (with optional Docker PCAP capture) and return updated Edge AI state."""
    clean_url = target_url.rstrip("/")
    if not _is_safe_local_url(clean_url):
        raise ValueError("URL alvo bloqueada pela política off-grid.")
    if concurrency < 1 or concurrency > 200:
        raise ValueError("Concorrência deve ficar entre 1 e 200 requisições.")

    if not _BENCHMARK_LOCK.acquire(blocking=False):
        raise RuntimeError("Já existe um teste de carga/captura em execução. Aguarde a conclusão.")

    try:
        py_exec = _resolve_python()
        if capture_pcap:
            if os.name == "nt":
                script_ps1 = SCRIPTS_DIR / "capture_docker_pcap.ps1"
                cmd = [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script_ps1),
                    "-TargetUrl",
                    clean_url,
                    "-Concurrency",
                    str(concurrency),
                ]
            else:
                script_sh = SCRIPTS_DIR / "capture_docker_pcap.sh"
                cmd = ["bash", str(script_sh), clean_url, str(concurrency)]
        else:
            cmd = [
                py_exec,
                str(CLIENT_DIR / "load_test.py"),
                "--url",
                clean_url,
                "--concurrency",
                str(concurrency),
                "--output-json",
                str(RESULTS_JSON),
                "--output-md",
                str(TABELA_MD),
            ]

        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=620,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Execução finalizou com código {proc.returncode}: {detail[-600:]}")

        status = _collect_edge_status(clean_url)
        status["command_output"] = (proc.stdout or "").strip()[-2000:]
        return status
    finally:
        _BENCHMARK_LOCK.release()


class DashboardHandler(SimpleHTTPRequestHandler):
    """Serve static frontend assets, live network diagnostics, and Edge AI / PCAP endpoints."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path == "/api/snapshot":
            try:
                self._send_json(_collect_network_state(active_scan=False))
            except Exception as exc:  # pragma: no cover - defensive error boundary
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed.path == "/api/edge/status":
            try:
                target_url = (query.get("target_url") or [DEFAULT_GATEWAY_URL])[0]
                self._send_json(_collect_edge_status(target_url))
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            except Exception as exc:  # pragma: no cover
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed.path == "/api/edge/download-pcap":
            filename = (query.get("file") or [""])[0]
            if not filename or Path(filename).name != filename:
                self._send_json({"error": "Nome de arquivo inválido."}, status=HTTPStatus.BAD_REQUEST)
                return
            target = (CAPTURES_DIR / filename).resolve()
            if not CAPTURES_DIR.exists() or target.parent != CAPTURES_DIR.resolve() or not target.is_file():
                self._send_json({"error": "Captura não encontrada."}, status=HTTPStatus.NOT_FOUND)
                return
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            try:
                self._send_json(_collect_network_state(active_scan=True))
            except Exception as exc:  # pragma: no cover - defensive error boundary
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed.path == "/api/edge/infer":
            try:
                body = self._read_json_body()
                target_url = str(body.get("target_url") or DEFAULT_GATEWAY_URL)
                prompt = str(body.get("prompt") or "")
                model = body.get("model")
                self._send_json(_run_edge_infer(target_url, prompt, str(model) if model else None))
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            except (URLError, HTTPError) as exc:
                self._send_json({"error": f"Falha ao contatar gateway local: {exc}"}, status=HTTPStatus.BAD_GATEWAY)
            except Exception as exc:  # pragma: no cover
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed.path == "/api/edge/run-benchmark":
            try:
                body = self._read_json_body()
                target_url = str(body.get("target_url") or DEFAULT_GATEWAY_URL)
                concurrency = int(body.get("concurrency") or 50)
                capture_pcap = bool(body.get("capture_pcap", True))
                self._send_json(_run_edge_benchmark(target_url, concurrency, capture_pcap))
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            except RuntimeError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.CONFLICT)
            except Exception as exc:  # pragma: no cover
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self._send_json({"error": "Endpoint não encontrado"}, status=HTTPStatus.NOT_FOUND)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)
    print(f"Network Dashboard running at http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
