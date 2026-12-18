const API = "";
const titles = {
  dashboard: "Security overview", "url-detector": "Phishing URL Detector",
  "sms-detector": "SMS Fraud Detector", "upi-awareness": "UPI Fraud Awareness",
  "network-monitor": "Network Monitoring", "threat-history": "Threat History",
  "model-performance": "AI Model Performance", "hardware-status": "ESP32 Hardware Status",
  awareness: "Cybersecurity Awareness", about: "About Project"
};
let threatChart;
let toastTimer;

async function api(path, options = {}) {
  const response = await fetch(`${API}/api${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = payload.detail;
    const message = typeof detail === "string"
      ? detail
      : Array.isArray(detail)
        ? detail.map(item => item.msg).join("; ")
        : "Request failed. Check the API and try again.";
    throw new Error(message);
  }
  return payload;
}

function showToast(message) {
  const toast = document.querySelector("#toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 3200);
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

function setView(id) {
  if (!titles[id]) id = "dashboard";
  document.querySelectorAll(".view").forEach(view => view.classList.toggle("active", view.id === `view-${id}`));
  document.querySelectorAll("#main-nav .nav-link").forEach(link => link.classList.toggle("active", link.dataset.view === id));
  document.querySelector("#page-title").textContent = titles[id];
  document.querySelector(".sidebar").classList.remove("open");
  if (id === "dashboard") loadDashboard();
  if (id === "threat-history") loadHistory();
  if (id === "network-monitor") loadNetwork();
  if (id === "upi-awareness") loadUpi();
}

document.querySelector("#dashboard-date").textContent = new Date().toLocaleDateString("en-IN", {
  weekday: "long", day: "2-digit", month: "long", year: "numeric"
}).toUpperCase();

function timeLabel(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function categoryClass(category) {
  return category.toLowerCase();
}

function historyRows(items, extended = false) {
  if (!items.length) return `<tr><td colspan="${extended ? 5 : 4}" class="empty-row">No analyses yet. Try the URL or SMS detector.</td></tr>`;
  return items.map(item => {
    const type = item.kind === "url" ? "URL" : "SMS";
    const excerpt = escapeHTML(item.input.length > 78 ? `${item.input.slice(0, 78)}…` : item.input);
    const riskClass = categoryClass(item.category);
    const explanation = escapeHTML(item.explanation || (item.reasons || []).join(", "));
    return `<tr><td><span class="soft-chip">${type}</span><div class="table-input mt-2" title="${excerpt}">${excerpt}</div></td><td><span class="severity-tag ${riskClass}">${escapeHTML(item.category)}</span></td><td>${Number(item.risk_score)} / 100</td>${extended ? `<td>${explanation}</td>` : ""}<td>${escapeHTML(timeLabel(item.created_at))}</td></tr>`;
  }).join("");
}

async function loadHealth() {
  try {
    const data = await api("/health");
    document.querySelector("#storage-mode").textContent = data.storage;
    document.querySelector("#storage-label").textContent = data.storage;
  } catch (error) {
    document.querySelector("#storage-mode").textContent = "API unavailable";
    document.querySelector("#storage-label").textContent = "API unavailable";
    showToast(`Cannot reach API: ${error.message}`);
  }
}

async function loadDashboard() {
  try {
    const data = await api("/dashboard");
    document.querySelector("#metric-urls").textContent = data.total_urls;
    document.querySelector("#metric-safe").textContent = data.safe_urls;
    document.querySelector("#metric-suspicious").textContent = data.suspicious_urls;
    document.querySelector("#metric-sms").textContent = data.fraudulent_sms;
    document.querySelector("#metric-alerts").textContent = data.security_alerts;
    document.querySelector("#recent-table").innerHTML = historyRows(data.history);
    const values = [data.severity.safe, data.severity.suspicious, data.severity.threat];
    document.querySelector("#chart-empty").style.display = values.reduce((a, b) => a + b, 0) ? "none" : "grid";
    if (window.Chart) {
      if (threatChart) threatChart.destroy();
      threatChart = new Chart(document.querySelector("#threat-chart"), {
        type: "bar",
        data: { labels: ["Safe", "Suspicious", "Threat"], datasets: [{ data: values, backgroundColor: ["#32d49a", "#f5b84b", "#ff6677"], borderRadius: 5, maxBarThickness: 45 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false }, ticks: { color: "#8799b0", font: { size: 10 } } }, y: { beginAtZero: true, ticks: { precision: 0, color: "#71849b" }, grid: { color: "#1a293a" } } } }
      });
    }
  } catch (error) {
    showToast(`Dashboard unavailable: ${error.message}`);
  }
}

function showResult(target, result) {
  const box = document.querySelector(target);
  const riskClass = categoryClass(result.category);
  const reasons = (result.reasons || []).map(reason => `<li>${escapeHTML(reason)}</li>`).join("");
  box.classList.remove("d-none");
  box.innerHTML = `<div class="result-header"><h4>Analysis result</h4><span class="risk-pill risk-${riskClass}">${escapeHTML(result.category)}</span></div><div class="risk-score">Risk score: <b>${Number(result.risk_score)} / 100</b></div><div class="risk-track"><i style="width:${Math.min(100, Math.max(0, Number(result.risk_score)))}%"></i></div><p>${escapeHTML(result.explanation)}</p><b class="small">Signals found</b><ul>${reasons}</ul>${result.payment_related ? '<div class="info-callout mt-3">This message appears payment-related. This is awareness triage only; no UPI transaction was checked.</div>' : ""}`;
}

async function submitAnalysis(event, kind) {
  event.preventDefault();
  const isUrl = kind === "url";
  const input = document.querySelector(isUrl ? "#url-input" : "#sms-input");
  const button = event.currentTarget.querySelector('button[type="submit"]');
  const original = button.innerHTML;
  button.disabled = true;
  button.textContent = "Analysing…";
  try {
    const result = await api(`/analyze/${kind}`, { method: "POST", body: JSON.stringify(isUrl ? { url: input.value.trim() } : { message: input.value.trim() }) });
    showResult(isUrl ? "#url-result" : "#sms-result", result);
    await loadDashboard();
    showToast("Analysis saved to history.");
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

async function loadHistory() {
  try {
    const data = await api("/history?limit=100");
    document.querySelector("#history-table").innerHTML = historyRows(data.items, true);
  } catch (error) {
    showToast(`History unavailable: ${error.message}`);
  }
}

async function loadNetwork() {
  try {
    const data = await api("/network/events");
    const flagged = data.events.filter(item => item.category !== "Safe").length;
    document.querySelector("#network-count").textContent = data.events.length;
    document.querySelector("#network-alert-count").textContent = flagged;
    document.querySelector("#network-table").innerHTML = data.events.map(event => `<tr><td><div class="table-input">${escapeHTML(event.source)} → ${escapeHTML(event.destination)}</div><small class="muted">${escapeHTML(event.timestamp)} · simulated</small></td><td>${Number(event.port)}</td><td>${Number(event.connection_count)}</td><td>${(Number(event.bytes_sent) / 1000000).toFixed(2)} MB</td><td><span class="severity-tag ${categoryClass(event.category)}">${escapeHTML(event.category)}</span><div class="muted mt-1">${escapeHTML(event.reasons[0])}</div></td></tr>`).join("");
  } catch (error) {
    showToast(`Network samples unavailable: ${error.message}`);
  }
}

async function loadUpi() {
  try {
    const data = await api("/upi/awareness");
    document.querySelector("#upi-content").innerHTML = `<div class="col-12"><div class="info-callout">${escapeHTML(data.notice)}</div></div><div class="col-lg-6"><div class="panel upi-card"><h3>Protect your payments</h3><ul>${data.recommendations.map(item => `<li class="mb-2 muted">${escapeHTML(item)}</li>`).join("")}</ul></div></div>${data.examples.map(example => `<div class="col-lg-6"><div class="panel upi-card"><span class="risk-label">${escapeHTML(example.risk.toUpperCase())}</span><h3 class="mt-2">${escapeHTML(example.label)}</h3><blockquote>“${escapeHTML(example.message)}”</blockquote></div></div>`).join("")}`;
  } catch (error) {
    showToast(`Awareness guidance unavailable: ${error.message}`);
  }
}

document.querySelector("#main-nav").addEventListener("click", event => {
  const link = event.target.closest("[data-view]");
  if (!link) return;
  event.preventDefault();
  history.replaceState(null, "", `#${link.dataset.view}`);
  setView(link.dataset.view);
});
document.querySelector("#menu-toggle").addEventListener("click", () => document.querySelector(".sidebar").classList.toggle("open"));
document.querySelector("#url-form").addEventListener("submit", event => submitAnalysis(event, "url"));
document.querySelector("#sms-form").addEventListener("submit", event => submitAnalysis(event, "sms"));
document.querySelector("#refresh-history").addEventListener("click", loadHistory);
document.querySelector("#refresh-network").addEventListener("click", loadNetwork);
document.querySelector("#view-dashboard").addEventListener("click", event => {
  if (event.target.closest("[data-go]")) setView("threat-history");
});
window.addEventListener("hashchange", () => setView(location.hash.slice(1)));
loadHealth();
setView(location.hash.slice(1) || "dashboard");
