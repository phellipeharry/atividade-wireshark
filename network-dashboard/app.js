const state = {
  data: null,
  edge: null,
  filter: "all",
  query: "",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function makeBadge(text, variant = "") {
  return el("span", `badge ${variant}`.trim(), text);
}

function makeCodeRow(label, value) {
  const wrap = el("div", "code-row");
  const code = el("code", "", `${label}: ${value}`);
  const btn = el("button", "copy-btn", "Copiar");
  btn.type = "button";
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(value);
      btn.textContent = "Copiado";
      setTimeout(() => {
        btn.textContent = "Copiar";
      }, 1400);
    } catch {
      btn.textContent = "Erro";
    }
  });
  wrap.append(code, btn);
  return wrap;
}

function setEdgeBanner(message, kind = "ok") {
  const banner = document.getElementById("edge-banner");
  if (!message) {
    banner.className = "edge-banner hidden";
    banner.textContent = "";
    return;
  }
  banner.className = `edge-banner ${kind}`;
  banner.textContent = message;
}

function renderSummary(data) {
  const s = data.summary;
  document.getElementById("kpi-subnet").textContent = s.subnet || "—";
  document.getElementById("kpi-iface").textContent = `Interface: ${s.primary_interface || "—"}`;
  document.getElementById("kpi-gateway").textContent = s.gateway_ip || "—";
  document.getElementById("kpi-gateway-mac").textContent = `MAC: ${s.gateway_mac || "—"}`;
  document.getElementById("kpi-hosts").textContent = `${s.total_ips} IPs`;
  document.getElementById("kpi-unique").textContent =
    `${s.unique_devices_excluding_gateway} MACs únicos (sem gateway)`;
  document.getElementById("kpi-local-ip").textContent = s.local_ip || "—";

  const ws = data.wireshark;
  const wsBadge = ws.npcap_available
    ? "tshark + Npcap prontos"
    : ws.tshark_installed
      ? "tshark instalado (sem Npcap)"
      : "tshark ausente (Docker PCAP disponível)";
  document.getElementById("kpi-tshark-badge").textContent = wsBadge;

  const modeLabel = data.scan_mode === "active" ? "Varredura ativa" : "Coleta passiva";
  document.getElementById("last-updated").textContent = `${modeLabel} • ${data.generated_at}`;
}

function matchesFilter(host) {
  if (state.filter === "gateway" && !host.is_gateway) return false;
  if (state.filter === "laa" && !host.laa) return false;
  if (state.filter === "duplicate" && !host.tags.includes("MAC duplicado")) return false;

  if (state.query) {
    const q = state.query.toLowerCase();
    const haystack = [host.ip, host.mac, host.arp_state, host.icmp, ...(host.tags || [])]
      .join(" ")
      .toLowerCase();
    if (!haystack.includes(q)) return false;
  }
  return true;
}

function renderHosts(data) {
  const tbody = document.getElementById("hosts-tbody");
  tbody.replaceChildren();

  const filtered = (data.hosts || []).filter(matchesFilter);
  if (!filtered.length) {
    const tr = el("tr");
    const td = el("td", "empty", "Nenhum dispositivo corresponde ao filtro.");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const host of filtered) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", host.ip));
    tr.appendChild(el("td", "mono", host.mac));

    const arpTd = el("td");
    const arpVariant =
      host.arp_state === "Reachable" || host.arp_state === "Local" ? "badge-ok" : "badge-info";
    arpTd.appendChild(makeBadge(host.arp_state, arpVariant));
    tr.appendChild(arpTd);

    tr.appendChild(el("td", "mono", host.icmp));

    const tagsTd = el("td");
    if (!host.tags || !host.tags.length) {
      tagsTd.appendChild(el("span", "subtitle", "Host padrão"));
    } else {
      for (const tag of host.tags) {
        const variant = tag === "MAC duplicado" ? "badge-warn" : "badge-info";
        tagsTd.appendChild(makeBadge(tag, variant));
      }
    }
    tr.appendChild(tagsTd);
    tbody.appendChild(tr);
  }
}

function renderAlerts(data) {
  const list = document.getElementById("alerts-list");
  list.replaceChildren();
  const alerts = data.alerts || [];
  document.getElementById("alert-count").textContent = String(alerts.length);

  if (!alerts.length) {
    list.appendChild(el("div", "empty", "Nenhuma anomalia detectada."));
    return;
  }

  for (const alert of alerts) {
    const card = el("article", "alert-card");
    const badgeVariant =
      alert.severity === "Média" || alert.severity === "Alta" ? "badge-warn" : "badge-info";
    card.appendChild(makeBadge(alert.severity, badgeVariant));
    card.appendChild(el("h3", "", alert.title));

    const fact = el("p");
    fact.append(el("strong", "", "Fato: "), alert.fact);
    card.appendChild(fact);

    const hyp = el("p");
    hyp.append(el("strong", "", "Hipótese: "), alert.hypothesis);
    card.appendChild(hyp);

    if (alert.wireshark_filter) {
      card.appendChild(makeCodeRow("Filtro Wireshark", alert.wireshark_filter));
    }
    if (alert.tshark_command) {
      card.appendChild(makeCodeRow("tshark", alert.tshark_command));
    }
    list.appendChild(card);
  }
}

function renderInterfacesAndWireshark(data) {
  const list = document.getElementById("interfaces-list");
  list.replaceChildren();

  for (const iface of data.interfaces || []) {
    const card = el("article", "iface-card");
    const statusVariant = iface.status === "Up" ? "badge-ok" : "badge-warn";
    card.appendChild(makeBadge(iface.status || "Desconhecido", statusVariant));
    card.appendChild(el("h3", "", iface.name));
    card.appendChild(el("p", "", iface.description));
    card.appendChild(
      el(
        "p",
        "mono",
        `IPv4: ${(iface.ipv4 && iface.ipv4.length ? iface.ipv4.join(", ") : "—")} • MAC: ${iface.mac || "—"} • ${iface.link_speed || "—"}`
      )
    );
    list.appendChild(card);
  }

  const wsBox = document.getElementById("wireshark-box");
  wsBox.replaceChildren();
  const ws = data.wireshark;
  wsBox.appendChild(el("h3", "", "Ambiente Wireshark / tshark"));
  wsBox.appendChild(el("p", "", ws.message));
  wsBox.appendChild(el("p", "mono", `Caminho: ${ws.tshark_path}`));
}

function renderEdgeSection(edge) {
  state.edge = edge;

  // Gateway card
  const gwStatus = document.getElementById("edge-gw-status");
  const gwModel = document.getElementById("edge-gw-model");
  if (edge.gateway_reachable && edge.health) {
    const models = edge.health.available_models || [];
    gwStatus.textContent = "Online (Zero-Trust)";
    gwStatus.style.color = "var(--ok)";
    gwModel.textContent = `Modelo: ${edge.health.configured_model} • Carregados: ${models.join(", ") || "nenhum"}`;
  } else {
    gwStatus.textContent = "Offline";
    gwStatus.style.color = "var(--danger)";
    gwModel.textContent = edge.gateway_error || "Inicie docker compose up -d";
  }

  // Isolation card
  const iso = edge.isolation || {};
  const isoStatus = document.getElementById("edge-iso-status");
  const isoDetail = document.getElementById("edge-iso-detail");
  if (iso.off_grid_verified) {
    isoStatus.textContent = "ISOLADO (0 Bytes WAN)";
    isoStatus.style.color = "var(--ok)";
  } else {
    isoStatus.textContent = "WAN ATIVA (Online)";
    isoStatus.style.color = "var(--warn)";
  }
  const gws = (iso.default_gateways || []).join(", ") || "Nenhum";
  isoDetail.textContent = `Gateways: ${gws} • WAN 1.1.1.1:53 ${iso.wan_probe_reachable ? "ativa" : "bloqueada"}`;

  // Latest benchmark card + Tabela 1
  const benchStatus = document.getElementById("edge-bench-status");
  const benchDetail = document.getElementById("edge-bench-detail");
  const tbody = document.getElementById("tabela1-tbody");
  const tabelaMeta = document.getElementById("tabela1-meta");
  tbody.replaceChildren();

  const report = edge.benchmark && edge.benchmark.report ? edge.benchmark.report : null;
  if (report) {
    benchStatus.textContent = `${report.successful_requests}/${report.total_requests} OK (${report.avg_ms_per_token} ms/tok)`;
    benchStatus.style.color = report.failed_requests === 0 ? "var(--ok)" : "var(--warn)";
    benchDetail.textContent = `Duração: ${report.total_wall_time_s} s • ${edge.benchmark.updated_at}`;
    tabelaMeta.textContent = `Alvo: ${report.target_url} • Modelo: ${report.model} • Concorrência: ${report.concurrency}`;

    const lossVal =
      report.ping_packet_loss_pct !== null && report.ping_packet_loss_pct !== undefined
        ? report.ping_packet_loss_pct
        : report.http_packet_loss_pct;
    const rows = [
      ["Tráfego WAN (Internet)", report.wan_traffic_bytes === 0 ? "0 Bytes (Zero-trust local)" : "Alvo externo"],
      ["Latência de Rede (Ping/RTT na LAN)", report.lan_rtt_ms !== null ? `${report.lan_rtt_ms} ms` : "N/A"],
      ["Tempo Médio de Inferência (GPU)", `${report.avg_ms_per_token} ms por token gerado`],
      ["Throughput da LAN (Pico)", `${report.peak_throughput_mbps} Mbps`],
      ["Perda de Pacotes (Packet Loss)", `${lossVal}% (HTTP loss: ${report.http_packet_loss_pct}%)`],
      ["Latência Média HTTP", `${report.avg_request_latency_ms} ms (${report.total_wall_time_s} s total)`],
    ];
    for (const [metric, val] of rows) {
      const tr = el("tr");
      tr.appendChild(el("td", "", metric));
      tr.appendChild(el("td", "mono", val));
      tbody.appendChild(tr);
    }
  } else {
    benchStatus.textContent = "Sem execução";
    benchStatus.style.color = "var(--muted)";
    benchDetail.textContent = "Clique em Executar Teste + PCAP";
    tabelaMeta.textContent = "Nenhum relatório salvo ainda.";
    const tr = el("tr");
    const td = el("td", "empty", "Nenhum relatório executado ainda.");
    td.colSpan = 2;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  // Live metrics card
  const liveTitle = document.getElementById("edge-live-metrics");
  const liveDetail = document.getElementById("edge-live-detail");
  if (edge.metrics) {
    const m = edge.metrics;
    liveTitle.textContent = `${m.successful_requests}/${m.total_requests} reqs • ${m.total_tokens_generated} tokens`;
    liveDetail.textContent = `Média: ${m.avg_ms_per_token} ms/tok • Perda: ${m.packet_loss_pct}%`;
  } else {
    liveTitle.textContent = "—";
    liveDetail.textContent = "Gateway indisponível";
  }

  // Captures list
  const captures = edge.captures || [];
  const capList = document.getElementById("captures-list");
  capList.replaceChildren();
  document.getElementById("captures-count").textContent = String(captures.length);

  if (!captures.length) {
    capList.appendChild(el("div", "empty", "Nenhuma captura .pcap encontrada em captures/."));
    return;
  }

  for (const cap of captures) {
    const card = el("article", "capture-card");
    const head = el("div", "capture-head");
    const titleGroup = el("div");
    titleGroup.appendChild(el("strong", "mono", cap.filename));
    head.appendChild(titleGroup);

    const actionsGroup = el("div", "controls");
    if (cap.report) {
      const ok = cap.report.zero_wan_verified;
      actionsGroup.appendChild(
        makeBadge(ok ? "APROVADO • 0 Bytes WAN" : "VAZAMENTO WAN", ok ? "badge-ok" : "badge-danger")
      );
    } else {
      actionsGroup.appendChild(makeBadge("Erro na análise", "badge-warn"));
    }

    const dl = el("a", "btn btn-secondary btn-sm", "Baixar .pcap");
    dl.href = `/api/edge/download-pcap?file=${encodeURIComponent(cap.filename)}`;
    actionsGroup.appendChild(dl);
    head.appendChild(actionsGroup);
    card.appendChild(head);

    if (cap.report) {
      const r = cap.report;
      const grid = el("div", "capture-metrics mono");
      grid.appendChild(el("span", "", `Pacotes IPv4: ${r.total_packets}`));
      grid.appendChild(el("span", "", `LAN: ${r.lan_bytes} Bytes`));
      grid.appendChild(el("span", "", `WAN: ${r.wan_bytes} Bytes`));
      grid.appendChild(el("span", "", `Pico: ${r.peak_throughput_mbps} Mbps`));
      grid.appendChild(el("span", "", `RTT SYN/ACK: ${r.avg_tcp_syn_rtt_ms ?? "N/A"} ms`));
      grid.appendChild(el("span", "", `Hosts: ${(r.unique_hosts || []).join(", ")}`));
      card.appendChild(grid);
    } else if (cap.error) {
      card.appendChild(el("p", "", cap.error));
    }

    card.appendChild(makeCodeRow("Filtro Porta 11434", cap.wireshark_filter));
    card.appendChild(makeCodeRow("Filtro Prova 0-WAN", cap.zero_wan_filter));
    capList.appendChild(card);
  }
}

function renderAll(data) {
  state.data = data;
  renderSummary(data);
  renderHosts(data);
  renderAlerts(data);
  renderInterfacesAndWireshark(data);
}

async function fetchNetwork(endpoint, method = "GET") {
  const btnRefresh = document.getElementById("btn-refresh");
  const btnScan = document.getElementById("btn-scan");
  btnRefresh.disabled = true;
  btnScan.disabled = true;
  try {
    const res = await fetch(endpoint, { method });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Falha ao consultar backend");
    renderAll(data);
  } catch (err) {
    document.getElementById("last-updated").textContent = `Erro: ${err.message}`;
  } finally {
    btnRefresh.disabled = false;
    btnScan.disabled = false;
  }
}

async function fetchEdgeStatus() {
  const targetUrl = document.getElementById("edge-url-input").value.trim() || "http://127.0.0.1:11434";
  const btn = document.getElementById("btn-edge-refresh");
  btn.disabled = true;
  try {
    const res = await fetch(`/api/edge/status?target_url=${encodeURIComponent(targetUrl)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Falha ao consultar Edge AI");
    renderEdgeSection(data);
  } catch (err) {
    setEdgeBanner(`Erro ao consultar Edge AI: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
}

async function runEdgeBenchmark() {
  const targetUrl = document.getElementById("edge-url-input").value.trim() || "http://127.0.0.1:11434";
  const concurrency = Number(document.getElementById("edge-concurrency").value || "50");
  const capturePcap = document.getElementById("edge-capture-pcap").checked;

  const btnRun = document.getElementById("btn-edge-run");
  const btnRefresh = document.getElementById("btn-edge-refresh");
  btnRun.disabled = true;
  btnRefresh.disabled = true;
  setEdgeBanner(
    `Executando ${concurrency} requisições simultâneas${capturePcap ? " + captura Ethernet PCAP" : ""} em ${targetUrl}... aguarde (~30-45 s).`,
    "warn"
  );

  try {
    const res = await fetch("/api/edge/run-benchmark", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url: targetUrl,
        concurrency,
        capture_pcap: capturePcap,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Falha na execução");
    renderEdgeSection(data);
    const rep = data.benchmark && data.benchmark.report ? data.benchmark.report : null;
    if (rep) {
      setEdgeBanner(
        `Concluído: ${rep.successful_requests}/${rep.total_requests} OK • ${rep.avg_ms_per_token} ms/token • ${rep.total_wall_time_s} s.`,
        "ok"
      );
    } else {
      setEdgeBanner("Teste e captura PCAP concluídos.", "ok");
    }
  } catch (err) {
    setEdgeBanner(`Erro no benchmark: ${err.message}`, "err");
  } finally {
    btnRun.disabled = false;
    btnRefresh.disabled = false;
  }
}

async function runQuickInfer() {
  const targetUrl = document.getElementById("edge-url-input").value.trim() || "http://127.0.0.1:11434";
  const prompt = document.getElementById("infer-prompt").value;
  const btn = document.getElementById("btn-infer");
  const meta = document.getElementById("infer-meta");
  const output = document.getElementById("infer-output");

  btn.disabled = true;
  meta.textContent = "Processando na GPU local...";
  try {
    const res = await fetch("/api/edge/infer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: targetUrl, prompt }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Falha na inferência");
    output.textContent = data.response || "(resposta vazia)";
    meta.textContent = `${data.model} • ${data.eval_count} tokens • ${data.ms_per_token} ms/token • TX ${data.bytes_tx}B / RX ${data.bytes_rx}B`;
    fetchEdgeStatus();
  } catch (err) {
    output.textContent = `Erro: ${err.message}`;
    meta.textContent = "Falha na chamada local";
  } finally {
    btn.disabled = false;
  }
}

document.getElementById("search-input").addEventListener("input", (event) => {
  state.query = event.target.value.trim();
  if (state.data) renderHosts(state.data);
});

for (const chip of document.querySelectorAll(".chip")) {
  chip.addEventListener("click", () => {
    for (const c of document.querySelectorAll(".chip")) c.classList.remove("active");
    chip.classList.add("active");
    state.filter = chip.dataset.filter;
    if (state.data) renderHosts(state.data);
  });
}

document.getElementById("btn-refresh").addEventListener("click", () => {
  fetchNetwork("/api/snapshot", "GET");
});

document.getElementById("btn-scan").addEventListener("click", () => {
  fetchNetwork("/api/scan", "POST");
});

document.getElementById("btn-edge-refresh").addEventListener("click", fetchEdgeStatus);
document.getElementById("btn-edge-run").addEventListener("click", runEdgeBenchmark);
document.getElementById("btn-infer").addEventListener("click", runQuickInfer);

fetchNetwork("/api/snapshot", "GET");
fetchEdgeStatus();
