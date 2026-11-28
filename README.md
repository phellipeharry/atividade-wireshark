# Atividade Wireshark — Skill & Painel de Rede Local

Repositório com a skill `engenheiro-redes-seguranca` (para uso com [Wireshark MCP](https://github.com/bx33661/Wireshark-MCP)) e um painel web local para inspeção da sub-rede, dispositivos conectados, rotas e alertas baseados em evidências.

## Estrutura

- `SKILL.md`: Definição da skill **Engenheiro Sênior de Redes e Especialista em Segurança Defensiva (SOC / Forense de Redes)** para análise de capturas `.pcap`/`.pcapng` via `wireshark-mcp` / `tshark`.
- `network-dashboard/`: Frontend web (`index.html`, `styles.css`, `app.js`) com servidor Python local (`server.py`) que coleta informações reais do Windows (`Get-NetAdapter`, `Get-NetIPAddress`, `Get-NetRoute`, `Get-NetNeighbor`, varredura ICMP/ARP sob demanda e status do `tshark`).

## Como executar o painel local

Pré-requisitos: Python 3.10+ no Windows (e Wireshark/`tshark` instalado em `C:\Program Files\Wireshark\tshark.exe` para checagem de captura).

```powershell
python "network-dashboard/server.py"
```

Depois, abra no navegador:

http://127.0.0.1:8765
