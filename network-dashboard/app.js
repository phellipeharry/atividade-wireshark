const state = {
  data: null,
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
      : "tshark ausente";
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

fetchNetwork("/api/snapshot", "GET");
