# Atividade Wireshark — Edge AI Off-Grid, Skill & Painel de Rede Local

Repositório unificado contendo:
1. **Sistema Edge AI 100% Local e Off-Grid** (`Ollama` + `Llama 3 8B` quantizado + `FastAPI` + `Docker`) com captura e auditoria de pacotes **Wireshark/PCAP** para comprovar **0 Bytes de tráfego WAN**.
2. **Skill `engenheiro-redes-seguranca`** ([SKILL.md](SKILL.md)) para uso com [Wireshark MCP](https://github.com/bx33661/Wireshark-MCP) e análise forense via `tshark`.
3. **Painel Web de Rede Local** ([network-dashboard/](network-dashboard/)) para inspeção da sub-rede, dispositivos conectados, rotas e status do `tshark`.

---

## Topologia do Sistema Edge AI (Figura 1)

![Figura 1: Topologia da rede isolada para inferência do Agente IA](docs/figura1_topologia.svg)

```mermaid
flowchart LR
    C["Cliente Laptop\n192.168.100.20/24\n50 reqs assíncronas + Wireshark"] -->|WLAN 5 GHz| R["Roteador Wi-Fi 5\n192.168.100.1\nWAN isolada"]
    R -->|LAN :11434| GW["FastAPI REST Gateway\nDocker Container"]
    GW -->|Rede interna Docker| OL["Ollama + Llama 3 (8B)\nGPU RTX 3060 12GB"]
    R -.-x|0 Bytes| WAN["Internet (WAN)"]
```

## Capturas Wireshark (`.pcap`) e Resultados Reais

As capturas reais geradas durante a bateria de **50 requisições simultâneas** estão versionadas em [`captures/`](captures/):

- [`captures/capture_offgrid_lan_11434.pcap`](captures/capture_offgrid_lan_11434.pcap) — Tráfego Cliente ↔ FastAPI Gateway (`803` pacotes IPv4, `108.645 Bytes` LAN, **`0 Bytes WAN`**, RTT TCP médio `0.014 ms`, pico `1.3136 Mbps`).
- [`captures/capture_offgrid_ollama_11434.pcap`](captures/capture_offgrid_ollama_11434.pcap) — Tráfego FastAPI Gateway ↔ Ollama GPU `:11434` (`672` pacotes IPv4, `139.715 Bytes` LAN, **`0 Bytes WAN`**, RTT TCP médio `0.028 ms`, pico `1.4058 Mbps`).
- [`tabela1.md`](tabela1.md) e [`resultados.json`](resultados.json) — Relatório completo da bateria de **50/50 requisições OK** (`23.65 ms/token` na RTX 3060 12GB, `0.0%` de perda de pacotes, tempo total `32.242 s`).

## Estrutura do Repositório

- `SKILL.md` — Definição da skill **Engenheiro Sênior de Redes e Especialista em Segurança Defensiva** para análise de `.pcap`/`.pcapng` via `wireshark-mcp` / `tshark`.
- `network-dashboard/` — Frontend web (`index.html`, `styles.css`, `app.js`) + servidor Python (`server.py`) em `http://127.0.0.1:8765`.
- `docker-compose.yml` / `docker-compose.cpu.yml` — Orquestração do `ollama` (GPU NVIDIA em rede `internal: true`) e `fastapi-gateway` na porta `11434`.
- `server/` — API REST em Python + FastAPI (`/v1/infer`, `/api/generate`, `/api/chat`, `/api/tags`, `/health`, `/metrics`) com bloqueio off-grid (`ENFORCE_LOCAL_ONLY=true`).
- `client/load_test.py` — Script assíncrono que dispara **50 requisições simultâneas** para a porta `11434` e gera a **Tabela 1**.
- `scripts/check_offgrid.py` — Validação prévia de tabela de roteamento e bloqueio de egresso WAN.
- `scripts/capture_docker_pcap.ps1` — Captura Ethernet `.pcap` nas interfaces dos containers durante o teste de 50 requisições.
- `scripts/capture_wireshark.ps1` / `scripts/capture_wireshark.sh` — Captura via `tshark` na interface LAN (`port 11434 or icmp`).
- `scripts/analyze_pcap.py` — Analisador `.pcap`/`.pcapng` (0 Bytes WAN, RTT SYN/SYN-ACK, pico em Mbps).
- `tests/` — Suíte automatizada de testes unitários e de integração.

---

## Como Executar

### A) Sistema Edge AI + Captura PCAP (Docker + Python)

1. Subir os containers e baixar o modelo `llama3:8b`:
   ```powershell
   copy .env.example .env
   docker compose up -d --build
   .\scripts\pull_model.ps1 -Model llama3:8b
   ```
   *(Em Linux/macOS use `./scripts/pull_model.sh llama3:8b`. Sem GPU NVIDIA, adicione `-f docker-compose.cpu.yml`.)*

2. Validar o isolamento off-grid:
   ```powershell
   python scripts/check_offgrid.py --strict-no-default-gw
   ```

3. Capturar pacotes `.pcap` + disparar as 50 requisições simultâneas:
   ```powershell
   .\scripts\capture_docker_pcap.ps1
   ```
   Ou com Wireshark/`tshark` local:
   ```powershell
   .\scripts\capture_wireshark.ps1 -Interface "Wi-Fi" -DurationSeconds 60
   python client/load_test.py --url http://192.168.100.10:11434 --concurrency 50 --output-json resultados.json --output-md tabela1.md
   ```

4. Auditar uma captura `.pcap`:
   ```powershell
   python scripts/analyze_pcap.py captures/capture_offgrid_lan_11434.pcap --lan-cidr 172.18.0.0/16
   python scripts/analyze_pcap.py captures/capture_offgrid_ollama_11434.pcap --lan-cidr 172.19.0.0/16
   ```

### B) Painel Web de Rede Local (`network-dashboard`)

```powershell
python "network-dashboard/server.py"
```
Abra `http://127.0.0.1:8765` no navegador (pré-requisito opcional: Wireshark/`tshark` em `C:\Program Files\Wireshark\tshark.exe`).
