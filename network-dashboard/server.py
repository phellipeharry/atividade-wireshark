"""Local network diagnostics & discovery dashboard backend (loopback only)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
TSHARK_PATH = Path(r"C:\Program Files\Wireshark\tshark.exe")
HOST = "127.0.0.1"
PORT = int(os.environ.get("NETWORK_DASHBOARD_PORT", "8765"))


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

    subnet_prefix = ".".join(local_ip.split(".")[:3]) if local_ip.count(".") == 3 else "192.168.101"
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
                "hypothesis": "O instalador do Wireshark via winget não inclui o driver Npcap automaticamente.",
                "wireshark_filter": "arp || dns || http",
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


class DashboardHandler(SimpleHTTPRequestHandler):
    """Serve static frontend assets and live JSON network endpoints."""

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

    def do_GET(self) -> None:
        if self.path == "/api/snapshot":
            try:
                self._send_json(_collect_network_state(active_scan=False))
            except Exception as exc:  # pragma: no cover - defensive error boundary
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        super().do_GET()

    def do_POST(self) -> None:
        if self.path == "/api/scan":
            try:
                self._send_json(_collect_network_state(active_scan=True))
            except Exception as exc:  # pragma: no cover - defensive error boundary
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
