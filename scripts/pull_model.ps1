param(
    [string]$Model = "llama3:8b"
)

$ErrorActionPreference = "Stop"

Write-Host "Conectando temporariamente o container 'edge-ollama' à rede bridge para baixar '$Model'..."
$connectedBridge = $false
try {
    docker network connect bridge edge-ollama 2>$null
    if ($LASTEXITCODE -eq 0) {
        $connectedBridge = $true
    }
    docker exec edge-ollama ollama pull $Model
    if ($LASTEXITCODE -ne 0) {
        throw "Falha ao baixar o modelo '$Model'."
    }
}
finally {
    if ($connectedBridge) {
        Write-Host "Desconectando rede bridge para restaurar isolamento interno do container..."
        docker network disconnect bridge edge-ollama 2>$null
    }
}

Write-Host "Modelos disponíveis localmente:"
docker exec edge-ollama ollama list
