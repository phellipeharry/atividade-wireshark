param(
    [string]$Interface = "Wi-Fi",
    [string]$OutputFile = "capture_offgrid_11434.pcap",
    [int]$DurationSeconds = 60
)

Write-Host "Iniciando captura tshark na interface '$Interface' por $DurationSeconds s..."
Write-Host "Filtro de captura: host 192.168.100.10 or port 11434"

tshark -i $Interface -a duration:$DurationSeconds -F pcap -w $OutputFile -f "port 11434 or icmp"
if ($LASTEXITCODE -eq 0) {
    Write-Host "Captura salva em $OutputFile. Analisando vazamento WAN..."
    python scripts/analyze_pcap.py $OutputFile --lan-cidr 192.168.100.0/24
}
