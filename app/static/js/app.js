let lastScanResult = null;
let clientDemoExamples = {};

function setAlert(message, type = "info") {
  const box = document.getElementById("alert-box");
  if (!box) return;
  if (!message) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.classList.remove("hidden");
  box.className = "rounded-lg p-3.5 text-sm border";
  if (type === "error") {
    box.classList.add("bg-rose-950/50", "border-rose-500/40", "text-rose-200");
  } else if (type === "warn") {
    box.classList.add("bg-amber-950/40", "border-amber-500/40", "text-amber-200");
  } else {
    box.classList.add("bg-cyan-950/40", "border-cyan-500/40", "text-cyan-200");
  }
  box.textContent = message;
}

function setLoading(isLoading) {
  const loadingBox = document.getElementById("loading-box");
  const scanBtn = document.getElementById("scan-btn");
  if (loadingBox) loadingBox.classList.toggle("hidden", !isLoading);
  if (scanBtn) scanBtn.disabled = isLoading;
}

function setExportEnabled(enabled) {
  document.querySelectorAll(".export-btn").forEach((btn) => {
    btn.disabled = !enabled;
  });
}

function renderListRow(label, values) {
  const text = values && values.length ? values.join(", ") : "Nessun record rilevato";
  return `
    <div class="rounded-lg bg-slate-950/80 border border-slate-800 p-3">
      <div class="text-xs font-mono text-slate-400">${label}</div>
      <div class="text-sm font-mono text-slate-100 mt-1 break-all">${text}</div>
    </div>
  `;
}

function renderResult(data) {
  lastScanResult = data;
  setExportEnabled(true);

  document.getElementById("ethics-standalone")?.classList.add("hidden");
  document.getElementById("score-section")?.classList.remove("hidden");
  const grid = document.getElementById("results-grid");
  if (grid) {
    grid.classList.remove("hidden");
    grid.classList.add("grid");
  }

  // Score
  document.getElementById("score-value").textContent = `${data.score.score}/100`;
  document.getElementById("score-grade").textContent = data.score.grade;
  document.getElementById("score-summary").textContent = `${data.domain} — ${data.score.summary}`;

  const breakdownList = document.getElementById("score-breakdown-list");
  breakdownList.innerHTML = data.score.items
    .map((item) => {
      const badgeClass = item.passed
        ? "text-emerald-300 bg-emerald-500/10 border-emerald-500/30"
        : "text-amber-300 bg-amber-500/10 border-amber-500/30";
      return `
        <div class="rounded-lg bg-slate-950/80 border border-slate-800 p-3.5 space-y-1">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold text-slate-200">${item.label}</span>
            <span class="text-xs font-mono px-2 py-0.5 rounded border ${badgeClass}">+${item.points}/${item.max_points}</span>
          </div>
          <p class="text-xs text-slate-400">${item.detail}</p>
        </div>
      `;
    })
    .join("");

  // DNS
  const dnsEl = document.getElementById("dns-content");
  dnsEl.innerHTML = [
    renderListRow("Record A (IPv4)", data.dns.a),
    renderListRow("Record AAAA (IPv6)", data.dns.aaaa),
    renderListRow("Record MX (Mail Exchange)", data.dns.mx),
    renderListRow("Record NS (Name Servers)", data.dns.ns),
    renderListRow("SPF (TXT)", data.dns.spf ? [data.dns.spf] : []),
    renderListRow("DMARC (_dmarc TXT)", data.dns.dmarc ? [data.dns.dmarc] : []),
  ].join("");

  // Headers
  const headersEl = document.getElementById("headers-content");
  const metaLine = `<div class="text-xs text-slate-400 font-mono">URL: ${data.headers.final_url || "-"} | HTTP: ${data.headers.status_code || "-"}</div>`;
  const rows = data.headers.checks
    .map((chk) => {
      const statusBadge = chk.present
        ? `<span class="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">PRESENTE</span>`
        : `<span class="text-xs font-mono px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">ASSENTE</span>`;
      return `
        <div class="rounded-lg bg-slate-950/80 border border-slate-800 p-3 flex flex-col gap-1">
          <div class="flex items-center justify-between gap-2">
            <span class="font-mono text-xs sm:text-sm font-semibold text-slate-100">${chk.name}</span>
            ${statusBadge}
          </div>
          <div class="text-xs font-mono text-cyan-200 break-all">${chk.value ? chk.value : "Valore non impostato"}</div>
          <div class="text-xs text-slate-400">${chk.recommendation}</div>
        </div>
      `;
    })
    .join("");
  headersEl.innerHTML = metaLine + rows;

  // Certificate Transparency
  const ctEl = document.getElementById("ct-content");
  const ctNote = `<p class="text-xs text-slate-400">${data.ct.note || ""}</p>`;
  const subsList = data.ct.subdomains.length
    ? `<div class="flex flex-wrap gap-1.5">${data.ct.subdomains
        .map((s) => `<span class="text-xs font-mono px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-cyan-200">${s}</span>`)
        .join("")}</div>`
    : `<p class="text-xs text-slate-400">Nessun sottodominio/nome elencato.</p>`;
  ctEl.innerHTML = ctNote + subsList;

  if (data.warnings && data.warnings.length > 0) {
    setAlert(data.warnings.join(" • "), "warn");
  } else {
    setAlert("");
  }
}

async function runScan() {
  const input = document.getElementById("domain-input");
  const offlineToggle = document.getElementById("offline-demo-toggle");
  const rawDomain = (input?.value || "").trim().toLowerCase();

  setAlert("");
  if (!rawDomain) {
    setAlert("Inserisci un dominio pubblico prima di avviare l'analisi.", "error");
    return;
  }

  // Modalità Offline pura dal browser (zero round-trip API)
  if (offlineToggle?.checked) {
    const cleanKey = rawDomain.replace(/^https?:\/\//, "").split("/")[0].replace(/\.$/, "");
    const localMatch = clientDemoExamples[cleanKey];
    if (localMatch) {
      renderResult({ ...localMatch, scanned_at: new Date().toISOString() });
      return;
    }
    setAlert(
      `In Modalità Demo/Offline locale sono disponibili i preset JSON precaricati (${Object.keys(clientDemoExamples).join(", ")}). Disattiva la spunta per interrogare l'API del server.`,
      "warn"
    );
    return;
  }

  setLoading(true);
  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: rawDomain, allow_demo_fallback: true }),
    });
    const body = await resp.json();
    if (!resp.ok) {
      setAlert(body.message || "Errore durante l'analisi del dominio.", "error");
      return;
    }
    renderResult(body);
  } catch (err) {
    setAlert("Errore di rete nel contattare il server. Se il servizio era in sleep su Render, riprova tra pochi secondi.", "error");
  } finally {
    setLoading(false);
  }
}

async function exportReport(format) {
  if (!lastScanResult) return;
  try {
    const resp = await fetch("/api/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, result: lastScanResult }),
    });
    if (!resp.ok) {
      setAlert("Impossibile esportare il report.", "error");
      return;
    }
    const blob = await resp.blob();
    const ext = format === "markdown" ? "md" : format;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `openlens-${lastScanResult.domain.replaceAll(".", "_")}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch {
    setAlert("Errore durante il download del report.", "error");
  }
}

async function checkHealth() {
  const badge = document.getElementById("api-status-badge");
  try {
    const resp = await fetch("/api/health");
    const data = await resp.json();
    if (badge && resp.ok) {
      badge.textContent = data.demo_mode ? "API: DEMO_MODE" : "API: ONLINE";
      badge.className = "text-xs font-mono px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30";
    }
  } catch {
    if (badge) {
      badge.textContent = "API: OFFLINE";
      badge.className = "text-xs font-mono px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30";
    }
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  const defaultDemo = document.body.getAttribute("data-default-demo") === "true";
  const toggle = document.getElementById("offline-demo-toggle");
  if (toggle && defaultDemo) {
    toggle.checked = true;
  }

  try {
    const resp = await fetch("/static/data/demo_examples.json");
    if (resp.ok) {
      clientDemoExamples = await resp.json();
    }
  } catch {
    clientDemoExamples = {};
  }

  document.getElementById("scan-btn")?.addEventListener("click", runScan);
  document.getElementById("domain-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runScan();
    }
  });

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = btn.getAttribute("data-preset");
      const input = document.getElementById("domain-input");
      if (input && preset) {
        input.value = preset;
        runScan();
      }
    });
  });

  document.getElementById("export-json-btn")?.addEventListener("click", () => exportReport("json"));
  document.getElementById("export-md-btn")?.addEventListener("click", () => exportReport("markdown"));
  document.getElementById("export-html-btn")?.addEventListener("click", () => exportReport("html"));

  checkHealth();
});
