#!/usr/bin/env bash
set -euo pipefail

MODEL="${1:-llama3:8b}"
CONNECTED_BRIDGE=0

cleanup() {
  if [ "${CONNECTED_BRIDGE}" -eq 1 ]; then
    echo "Desconectando rede bridge para restaurar isolamento interno..."
    docker network disconnect bridge edge-ollama >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Conectando temporariamente 'edge-ollama' à rede bridge para baixar '${MODEL}'..."
if docker network connect bridge edge-ollama >/dev/null 2>&1; then
  CONNECTED_BRIDGE=1
fi

docker exec edge-ollama ollama pull "${MODEL}"
echo "Modelos disponíveis localmente:"
docker exec edge-ollama ollama list
