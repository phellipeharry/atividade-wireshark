param(
    [string]$TargetUrl = "http://127.0.0.1:11434",
    [int]$Concurrency = 50,
    [string]$OutDir = "captures"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

$absOut = (Resolve-Path $OutDir).Path

Write-Host "Resetando métricas do gateway..."
.\.venv\Scripts\python.exe -c "import httpx; httpx.post('$TargetUrl/metrics/reset', timeout=10).raise_for_status()"

Write-Host "Iniciando captura Ethernet (PCAP) em eth0 (FastAPI<->Ollama :11434) e eth1 (Cliente<->Gateway)..."
docker rm -f edge-pcap-sniffer 2>$null | Out-Null
docker run -d --name edge-pcap-sniffer --net=container:edge-fastapi-gateway -v "${absOut}:/captures" alpine:latest sh -c "apk add --no-cache tcpdump >/dev/null && { tcpdump -i eth1 -s 0 -U -w /captures/capture_offgrid_lan_11434.pcap & tcpdump -i eth0 -s 0 -U -w /captures/capture_offgrid_ollama_11434.pcap & wait; }" | Out-Null

# Aguarda o tcpdump iniciar dentro do container
$ready = $false
for ($i = 0; $i -lt 20; $i++) {
    $logs = docker exec edge-pcap-sniffer sh -c "pgrep tcpdump" 2>$null
    if ($logs) {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 1
}
if (-not $ready) {
    docker rm -f edge-pcap-sniffer 2>$null | Out-Null
    throw "tcpdump não iniciou a tempo no container edge-pcap-sniffer."
}

try {
    Write-Host "Disparando $Concurrency requisições simultâneas para $TargetUrl..."
    .\.venv\Scripts\python.exe client\load_test.py --url $TargetUrl --concurrency $Concurrency --output-json resultados.json --output-md tabela1.md
    Start-Sleep -Seconds 2
}
finally {
    Write-Host "Finalizando captura PCAP..."
    docker exec edge-pcap-sniffer sh -c "pkill -INT tcpdump" 2>$null | Out-Null
    Start-Sleep -Seconds 1
    docker rm -f edge-pcap-sniffer 2>$null | Out-Null
}

Write-Host "Analisando capturas PCAP..."
.\.venv\Scripts\python.exe scripts\analyze_pcap.py "$OutDir\capture_offgrid_lan_11434.pcap" --lan-cidr 172.18.0.0/16
.\.venv\Scripts\python.exe scripts\analyze_pcap.py "$OutDir\capture_offgrid_ollama_11434.pcap" --lan-cidr 172.19.0.0/16
