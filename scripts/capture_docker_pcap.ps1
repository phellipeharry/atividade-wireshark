param(
    [string]$TargetUrl = "http://127.0.0.1:11434",
    [int]$Concurrency = 50,
    [double]$Timeout = 180.0,
    [string]$OutDir = "captures"
)

$ErrorActionPreference = "Stop"

# Detecta Python (.venv local ou python/py do sistema)
$PythonCmd = $null
if (Test-Path ".\.venv\Scripts\python.exe") {
    $PythonCmd = ".\.venv\Scripts\python.exe"
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonCmd = "python"
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $PythonCmd = "py"
} else {
    throw "Python não encontrado. Instale Python 3.10+ e crie a .venv conforme o README."
}

& $PythonCmd -c "import httpx" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Pacote 'httpx' não encontrado em '$PythonCmd'. Execute: $PythonCmd -m pip install -r client/requirements.txt"
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}
$absOut = (Resolve-Path $OutDir).Path

# Garante imagem local com tcpdump (funciona 100% offline se já construída antes de desconectar)
docker image inspect edge-pcap-sniffer 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Construindo imagem local 'edge-pcap-sniffer' (requer internet apenas na 1a vez)..."
    docker build -t edge-pcap-sniffer -f scripts/Dockerfile.sniffer scripts
    if ($LASTEXITCODE -ne 0) {
        throw "Falha ao construir 'edge-pcap-sniffer'."
    }
}

Write-Host "Resetando métricas do gateway..."
& $PythonCmd -c "import httpx; httpx.post('$TargetUrl/metrics/reset', timeout=10).raise_for_status()"

Write-Host "Iniciando captura Ethernet (PCAP) em eth0 e eth1 do container edge-fastapi-gateway..."
docker rm -f edge-pcap-sniffer 2>$null | Out-Null
docker run -d --name edge-pcap-sniffer --net=container:edge-fastapi-gateway -v "${absOut}:/captures" edge-pcap-sniffer sh -c "tcpdump -i eth1 -s 0 -U -w /captures/capture_offgrid_lan_11434.pcap & tcpdump -i eth0 -s 0 -U -w /captures/capture_offgrid_ollama_11434.pcap & wait" | Out-Null

$ready = $false
for ($i = 0; $i -lt 15; $i++) {
    $pids = docker exec edge-pcap-sniffer sh -c "pgrep tcpdump" 2>$null
    if ($pids) {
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
    & $PythonCmd client\load_test.py --url $TargetUrl --concurrency $Concurrency --timeout $Timeout --output-json resultados.json --output-md tabela1.md
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "load_test.py finalizou com código $LASTEXITCODE."
    }
    Start-Sleep -Seconds 2
}
finally {
    Write-Host "Finalizando captura PCAP..."
    docker exec edge-pcap-sniffer sh -c "pkill -INT tcpdump" 2>$null | Out-Null
    Start-Sleep -Seconds 1
    docker rm -f edge-pcap-sniffer 2>$null | Out-Null
}

Write-Host "Analisando capturas PCAP..."
& $PythonCmd scripts\analyze_pcap.py "$OutDir\capture_offgrid_lan_11434.pcap" --lan-cidr 172.16.0.0/12
& $PythonCmd scripts\analyze_pcap.py "$OutDir\capture_offgrid_ollama_11434.pcap" --lan-cidr 172.16.0.0/12
