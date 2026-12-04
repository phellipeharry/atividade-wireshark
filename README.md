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

- [`captures/capture_offgrid_lan_11434.pcap`](captures/capture_offgrid_lan_11434.pcap) — Tráfego Cliente ↔ FastAPI Gateway (`780` pacotes IPv4, `107.563 Bytes` LAN, **`0 Bytes WAN`**, RTT TCP médio `0.016 ms`, pico `1.3136 Mbps`).
- [`captures/capture_offgrid_ollama_11434.pcap`](captures/capture_offgrid_ollama_11434.pcap) — Tráfego FastAPI Gateway ↔ Ollama GPU `:11434` (`616` pacotes IPv4, `136.561 Bytes` LAN, **`0 Bytes WAN`**, RTT TCP médio `0.02 ms`, pico `1.3487 Mbps`).
- [`tabela1.md`](tabela1.md) e [`resultados.json`](resultados.json) — Relatório completo da bateria de **50/50 requisições OK** (`20.3 ms/token` na RTX 3060 12GB, `0.0%` de perda de pacotes, tempo total `27.434 s`).

---

## Como Executar do Zero (Passo a Passo)

### Pré-requisitos
- **Docker** + **Docker Compose** (com **NVIDIA Container Toolkit** se tiver GPU NVIDIA).
- **Python 3.10+**.
- *(Opcional)* **Wireshark** (`tshark`) para o painel `network-dashboard` ou captura direta na placa Wi-Fi/Ethernet.

### 1. Criar ambiente virtual Python e instalar dependências

No Windows (PowerShell):
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r client/requirements.txt -r server/requirements.txt
```

No Linux / macOS:
```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r client/requirements.txt -r server/requirements.txt
```

### 2. Subir os containers e preparar o ambiente offline (com internet ligada)

No Windows (PowerShell):
```powershell
copy .env.example .env
docker compose up -d --build
.\scripts\pull_model.ps1 -Model llama3:8b
```

No Linux / macOS:
```bash
cp .env.example .env
docker compose up -d --build
./scripts/pull_model.sh llama3:8b
```

> **Sem GPU NVIDIA?** Use `docker compose -f docker-compose.yml -f docker-compose.cpu.yml up -d --build`. Os scripts `pull_model` já baixam o `llama3:8b` (~4,7 GB) e constroem a imagem `edge-pcap-sniffer` (`tcpdump`) antes de desconectar a internet. Em modo CPU, use `--timeout 600` (ou `--concurrency 10`) no teste de carga.

### 3. Isolar a rede e validar modo *off-grid*

- **Com 2 máquinas e roteador sem cabo WAN removível (ex.: ONT fibra):** remova o Gateway Padrão e o DNS na configuração IPv4 estática do servidor (`192.168.100.10`) e do cliente (`192.168.100.20`), ou desative a interface WAN no painel do roteador.
- **Em máquina única (`127.0.0.1`):** desconecte o cabo Ethernet / Wi-Fi do computador.

Valide o isolamento antes do teste:
```powershell
.\.venv\Scripts\python.exe scripts\check_offgrid.py --strict-no-default-gw
```

### 4. Capturar pacotes `.pcap` + disparar as 50 requisições simultâneas

No Windows (PowerShell, 100% offline usando a imagem `edge-pcap-sniffer`):
```powershell
.\scripts\capture_docker_pcap.ps1
```

No Linux / macOS:
```bash
./scripts/capture_docker_pcap.sh
```

*(Para capturar direto na interface Wi-Fi/Ethernet do Windows com Wireshark instalado, use `.\scripts\capture_wireshark.ps1 -Interface "Wi-Fi"` e rode `.\.venv\Scripts\python.exe client\load_test.py --url http://192.168.100.10:11434 --concurrency 50`.)*

### 5. Auditar capturas e rodar testes automatizados

```powershell
.\.venv\Scripts\python.exe scripts\analyze_pcap.py captures\capture_offgrid_lan_11434.pcap --lan-cidr 172.16.0.0/12
.\.venv\Scripts\python.exe scripts\analyze_pcap.py captures\capture_offgrid_ollama_11434.pcap --lan-cidr 172.16.0.0/12
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 6. Painel Web de Rede Local (`network-dashboard`)

```powershell
python "network-dashboard/server.py"
```
Abra `http://127.0.0.1:8765` no navegador.
