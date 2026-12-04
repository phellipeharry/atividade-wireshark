#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${1:-http://127.0.0.1:11434}"
CONCURRENCY="${2:-50}"
TIMEOUT="${3:-180.0}"
OUT_DIR="${4:-captures}"

if [ -x "./.venv/bin/python" ]; then
  PYTHON_CMD="./.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_CMD="python3"
else
  echo "Python 3 não encontrado." >&2
  exit 1
fi

if ! "${PYTHON_CMD}" -c "import httpx" >/dev/null 2>&1; then
  echo "Pacote 'httpx' não encontrado em '${PYTHON_CMD}'. Execute: ${PYTHON_CMD} -m pip install -r client/requirements.txt" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
ABS_OUT="$(cd "${OUT_DIR}" && pwd)"

if ! docker image inspect edge-pcap-sniffer >/dev/null 2>&1; then
  echo "Construindo imagem local 'edge-pcap-sniffer' (requer internet apenas na 1a vez)..."
  docker build -t edge-pcap-sniffer -f scripts/Dockerfile.sniffer scripts
fi

cleanup() {
  docker exec edge-pcap-sniffer sh -c "pkill -INT tcpdump" >/dev/null 2>&1 || true
  sleep 1
  docker rm -f edge-pcap-sniffer >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Resetando métricas do gateway..."
"${PYTHON_CMD}" -c "import httpx; httpx.post('${TARGET_URL}/metrics/reset', timeout=10).raise_for_status()"

docker rm -f edge-pcap-sniffer >/dev/null 2>&1 || true
docker run -d --name edge-pcap-sniffer --net=container:edge-fastapi-gateway -v "${ABS_OUT}:/captures" edge-pcap-sniffer \
  sh -c "tcpdump -i eth1 -s 0 -U -w /captures/capture_offgrid_lan_11434.pcap & tcpdump -i eth0 -s 0 -U -w /captures/capture_offgrid_ollama_11434.pcap & wait" >/dev/null

for _ in $(seq 1 15); do
  if docker exec edge-pcap-sniffer sh -c "pgrep tcpdump" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "Disparando ${CONCURRENCY} requisições simultâneas para ${TARGET_URL}..."
"${PYTHON_CMD}" client/load_test.py --url "${TARGET_URL}" --concurrency "${CONCURRENCY}" --timeout "${TIMEOUT}" --output-json resultados.json --output-md tabela1.md
sleep 2

cleanup
trap - EXIT

echo "Analisando capturas PCAP..."
"${PYTHON_CMD}" scripts/analyze_pcap.py "${OUT_DIR}/capture_offgrid_lan_11434.pcap" --lan-cidr 172.16.0.0/12
"${PYTHON_CMD}" scripts/analyze_pcap.py "${OUT_DIR}/capture_offgrid_ollama_11434.pcap" --lan-cidr 172.16.0.0/12
