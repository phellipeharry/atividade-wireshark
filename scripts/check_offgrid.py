"""Step 1 validator: verify off-grid LAN isolation and absence of external WAN gateway."""

import argparse
import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import dataclass


@dataclass
class IsolationCheckResult:
    """Result of local routing table and WAN reachability checks."""

    os_name: str
    default_gateways: list[str]
    external_default_gateways: list[str]
    wan_probe_reachable: bool
    dns_probe_reachable: bool
    off_grid_verified: bool


def parse_default_gateways_windows(route_output: str) -> list[str]:
    """Extract IPv4 default gateways (0.0.0.0/0) from Windows `route print -4` output."""
    gateways: list[str] = []
    for line in route_output.splitlines():
        parts = line.split()
        # Typical Windows route print row: 0.0.0.0  0.0.0.0  192.168.100.1  192.168.100.20  25
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            gw = parts[2]
            if gw.lower() not in {"on-link", "em"}:
                gateways.append(gw)
    return gateways


def parse_default_gateways_linux(route_output: str) -> list[str]:
    """Extract IPv4 default gateways from Linux `ip route show` output."""
    gateways: list[str] = []
    for line in route_output.splitlines():
        if line.strip().startswith("default"):
            match = re.search(r"via\s+([\d.]+)", line)
            if match:
                gateways.append(match.group(1))
            else:
                gateways.append("on-link")
    return gateways


def is_private_gateway(gw: str) -> bool:
    """Return True if gateway string is an RFC1918 private IP or on-link."""
    if gw == "on-link":
        return True
    try:
        return ipaddress.ip_address(gw).is_private
    except ValueError:
        return False


def get_default_gateways() -> list[str]:
    """Inspect OS IPv4 routing table and return configured default gateways."""
    system = platform.system().lower()
    if system.startswith("win"):
        proc = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        return parse_default_gateways_windows(proc.stdout or "")

    proc = subprocess.run(
        ["ip", "-4", "route", "show"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    return parse_default_gateways_linux(proc.stdout or "")


def probe_wan_connectivity(host: str = "1.1.1.1", port: int = 53, timeout: float = 1.5) -> bool:
    """Return True if an external WAN socket connection succeeds (unexpected in off-grid mode)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_external_dns(domain: str = "api.openai.com") -> bool:
    """Return True if external DNS resolution succeeds."""
    try:
        socket.gethostbyname(domain)
        return True
    except OSError:
        return False


def verify_off_grid(allow_lan_router_default: bool = True) -> IsolationCheckResult:
    """Run routing table and external egress probes to confirm off-grid isolation."""
    gateways = get_default_gateways()
    if allow_lan_router_default:
        # A disconnected Wi-Fi 5 router still advertises its LAN IP (e.g. 192.168.100.1) via DHCP,
        # while physical WAN unplugging guarantees external probes fail.
        external_gws = [g for g in gateways if not is_private_gateway(g)]
    else:
        external_gws = list(gateways)

    wan_ok = probe_wan_connectivity()
    dns_ok = probe_external_dns()
    verified = (not wan_ok) and (not dns_ok) and (len(external_gws) == 0)

    return IsolationCheckResult(
        os_name=platform.system(),
        default_gateways=gateways,
        external_default_gateways=external_gws,
        wan_probe_reachable=wan_ok,
        dns_probe_reachable=dns_ok,
        off_grid_verified=verified,
    )


def main() -> int:
    """CLI entry point for off-grid isolation verification."""
    parser = argparse.ArgumentParser(
        description="Valida isolamento off-grid: tabela de roteamento e bloqueio de egresso WAN."
    )
    parser.add_argument(
        "--strict-no-default-gw",
        action="store_true",
        help="Exige ausência total de rota padrão 0.0.0.0/0 (inclusive roteador LAN).",
    )
    args = parser.parse_args()

    res = verify_off_grid(allow_lan_router_default=not args.strict_no_default_gw)
    print("=== Validação Prévia de Isolamento Off-Grid ===")
    print(f"Sistema Operacional      : {res.os_name}")
    print(f"Gateways padrão (0.0.0.0): {res.default_gateways or ['Nenhum']}")
    print(f"Conexão WAN (1.1.1.1:53) : {'ATIVA (FALHA)' if res.wan_probe_reachable else 'Bloqueada (OK)'}")
    print(f"Resolução DNS externa    : {'ATIVA (FALHA)' if res.dns_probe_reachable else 'Bloqueada (OK)'}")
    print(f"Status Off-Grid          : {'ISOLADO (ZERO-TRUST OK)' if res.off_grid_verified else 'NÃO ISOLADO'}")

    return 0 if res.off_grid_verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
