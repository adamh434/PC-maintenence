// ---------------- Key Info panel ----------------
// Ports the original Tkinter app's line classification: pull out the
// results/warnings/errors from a command's raw output and show only
// those, one row per finding. The full unfiltered text is kept only for
// the current run, viewable via "View Full Console". Rendered as a table
// (Time / Check / Status / Details) to match the look of Remediation
// history and the other endpoint-management tables, rather than a
// console-style scrolling feed.

const keyInfoBox = document.getElementById("key-info-box"); // <tbody>
const consoleModal = document.getElementById("console-modal");
const consoleText = document.getElementById("console-text");
const consoleModalLabel = document.getElementById("console-modal-label");
const KEY_INFO_COLSPAN = 4;

let currentConsoleSections = []; // [{label, output}] for the run in progress / just finished

const SUCCESS_KEYWORDS = [
  "no pending os updates", "no installed package", "no applicable",
  "up to date", "exported", "opened settings", "quick scan started",
  "look good", "created", "scheduled task",
];
const WARNING_KEYWORDS = [
  "warning", "pending", "upgrade available", "upgrades available",
  "not enabled", "low disk", "cancelled", "check manually", "false",
];

function classifyLine(rawLine) {
  const stripped = rawLine.trim();
  if (!stripped) return null;

  if (stripped.startsWith("=====")) {
    return { category: "header", text: stripped.replace(/^=+\s*|\s*=+$/g, "").trim() };
  }

  const low = stripped.toLowerCase();

  const finished = low.match(/^\[finished with exit code (\d+)\]/);
  if (finished) {
    return { category: finished[1] === "0" ? "success" : "error", text: stripped };
  }

  if (low.startsWith("[error]") || low.includes("error") || low.includes("traceback")) {
    return { category: "error", text: stripped };
  }
  if (SUCCESS_KEYWORDS.some(k => low.includes(k))) {
    return { category: "success", text: stripped };
  }
  if (WARNING_KEYWORDS.some(k => low.includes(k))) {
    return { category: "warning", text: stripped };
  }
  return null;
}

// Maps the assorted status vocabularies used across the app (ok/success,
// warn/warning, error, info/changed) onto the same pill styling already
// used for Compliance/Remediation status badges (ep-status ep-*).
const KI_STATUS_BADGE = {
  ok: { cls: "ep-ok", text: "OK" },
  success: { cls: "ep-ok", text: "OK" },
  warn: { cls: "ep-warn", text: "Warning" },
  warning: { cls: "ep-warn", text: "Warning" },
  error: { cls: "ep-error", text: "Error" },
  info: { cls: "ep-info", text: "Info" },
  changed: { cls: "ep-info", text: "Changed" },
};

function kiStatusBadge(status) {
  const meta = KI_STATUS_BADGE[status] || KI_STATUS_BADGE.info;
  const span = document.createElement("span");
  span.className = `ep-status ${meta.cls}`;
  span.textContent = meta.text;
  return span;
}

function kiScrollToBottom() {
  const wrap = keyInfoBox.closest(".key-info-box-wrap");
  if (wrap) wrap.scrollTop = wrap.scrollHeight;
}

function kiTimestamp() {
  return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function kiPlaceholderRow(text) {
  keyInfoBox.innerHTML = "";
  const row = document.createElement("tr");
  row.className = "key-info-placeholder-row";
  const cell = document.createElement("td");
  cell.colSpan = KEY_INFO_COLSPAN;
  cell.className = "key-info-placeholder";
  cell.textContent = text;
  row.appendChild(cell);
  keyInfoBox.appendChild(row);
}

// Appends one history row: Time | Check | Status badge | Details. `detailNode`
// can be a string (safely set as text) or a DOM node (e.g. a details line
// with an inline colored span for just part of the text).
function kiAppendRow(label, status, detailNode) {
  const placeholder = keyInfoBox.querySelector(".key-info-placeholder-row");
  if (placeholder) placeholder.remove();

  const row = document.createElement("tr");
  row.className = "key-info-row";

  const timeCell = document.createElement("td");
  timeCell.className = "key-info-time";
  timeCell.textContent = kiTimestamp();

  const checkCell = document.createElement("td");
  checkCell.className = "key-info-check";
  checkCell.textContent = label;

  const statusCell = document.createElement("td");
  statusCell.appendChild(kiStatusBadge(status));

  const detailCell = document.createElement("td");
  detailCell.className = "key-info-details";
  if (typeof detailNode === "string") detailCell.textContent = detailNode;
  else if (detailNode) detailCell.appendChild(detailNode);

  row.append(timeCell, checkCell, statusCell, detailCell);
  keyInfoBox.appendChild(row);
  return row;
}

function clearKeyInfo() {
  kiPlaceholderRow("Working…");
  currentConsoleSections = [];
}

function startRun(label, { revealConsole = true } = {}) {
  if (revealConsole) setOperationsConsoleCollapsed(false);
  clearKeyInfo();
  kiPlaceholderRow(`Running: ${label}…`);
}

function setOperationsConsoleCollapsed(collapsed) {
  const wrap = document.querySelector(".key-info-wrap");
  const toggle = document.getElementById("toggle-key-info");
  if (!wrap || !toggle) return;
  wrap.classList.toggle("collapsed", collapsed);
  toggle.textContent = collapsed ? "Expand" : "Collapse";
  toggle.setAttribute("aria-expanded", String(!collapsed));
  try { localStorage.setItem("localrmm.operationsConsole", collapsed ? "collapsed" : "expanded"); } catch (_) { }
}

function appendKeyInfoSection(label, rawOutput, extra) {
  currentConsoleSections.push({ label, output: rawOutput || "" });

  const diff = extra && extra.diff;
  if (diff && ((diff.added && diff.added.length) || (diff.removed && diff.removed.length))) {
    kiAppendRow(label, "changed", diff.summary);
  }

  const items = extra && Array.isArray(extra.items) ? extra.items : null;

  if (items && items.length) {
    // Structured list from the backend (app names, process names, etc.) —
    // show it directly instead of guessing from raw text. An item can be a
    // plain string, {text, status}, or {prefix, value, status} for a line
    // where only part of the text (e.g. "Enabled") should be colored.
    items.forEach(entry => {
      if (entry && typeof entry === "object" && "value" in entry) {
        const wrap = document.createElement("span");
        wrap.appendChild(document.createTextNode(entry.prefix || ""));
        const valueSpan = document.createElement("span");
        valueSpan.className = `key-info-value key-info-value-${entry.status || "info"}`;
        valueSpan.textContent = entry.value;
        wrap.appendChild(valueSpan);
        kiAppendRow(label, entry.status || "info", wrap);
      } else if (entry && typeof entry === "object" && "text" in entry) {
        kiAppendRow(label, entry.status || "info", entry.text);
      } else {
        kiAppendRow(label, "info", String(entry));
      }
    });
    kiScrollToBottom();
    loadActivity();
    return;
  }

  // No structured items — if the backend already gave us a clean status
  // (e.g. Defender's "Enabled"), show that as one row instead of falling
  // through to a generic "Done" scanned from raw console text.
  if (extra && extra.detail) {
    kiAppendRow(label, extra.status || "info", extra.detail);
    kiScrollToBottom();
    loadActivity();
    return;
  }

  const lines = (rawOutput || "").split("\n");
  let any = false;
  lines.forEach(line => {
    const c = classifyLine(line);
    if (!c || c.category === "header") return;
    any = true;
    kiAppendRow(label, c.category, c.text);
  });

  if (!any) {
    kiAppendRow(label, "info", "Done — open the full console for details.");
  }

  kiScrollToBottom();
  loadActivity();
}

function escapeHtml(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

document.getElementById("clear-output").addEventListener("click", () => {
  kiPlaceholderRow("Pick a check from any tab, or refresh the dashboard above — the important lines from it will show up here.");
  currentConsoleSections = [];
});

document.getElementById("view-console").addEventListener("click", () => {
  if (currentConsoleSections.length === 0) {
    consoleText.textContent = "Nothing has been run yet.";
    consoleModalLabel.textContent = "last run";
  } else {
    consoleModalLabel.textContent = currentConsoleSections.map(s => s.label).join(", ");
    consoleText.textContent = currentConsoleSections
      .map(s => `===== ${s.label} =====\n${s.output}`)
      .join("\n\n");
  }
  consoleModal.classList.remove("hidden");
});
document.getElementById("close-console").addEventListener("click", () => {
  consoleModal.classList.add("hidden");
});
consoleModal.addEventListener("click", (e) => {
  if (e.target === consoleModal) consoleModal.classList.add("hidden");
});

const operationsConsoleStartsCollapsed = (() => {
  try { return localStorage.getItem("localrmm.operationsConsole") !== "expanded"; }
  catch (_) { return true; }
})();
setOperationsConsoleCollapsed(operationsConsoleStartsCollapsed);
document.getElementById("toggle-key-info")?.addEventListener("click", () => {
  setOperationsConsoleCollapsed(!document.querySelector(".key-info-wrap")?.classList.contains("collapsed"));
});

// ---------------- Tabs ----------------
const PRIMARY_TAB_TITLES = {
  dashboard: ["Fleet workspace", "Command center"],
  endpoint: ["Device workspace", "Endpoints"],
  alerts: ["Detection & response", "Alert center"],
  policies: ["Configuration library", "Policies"],
};

function updateTopbarContext(tabName) {
  const [overline, title] = PRIMARY_TAB_TITLES[tabName] || ["Fleet workspace", "localRMM"];
  const overlineNode = document.querySelector(".topbar-overline");
  const titleNode = document.getElementById("topbar-page-title");
  if (overlineNode) overlineNode.textContent = overline;
  if (titleNode) titleNode.textContent = title;
  document.title = `${title} · localRMM`;
}

function openPrimaryTab(tabName) {
  document.querySelector(`.tab-btn[data-tab="${tabName}"]`)?.click();
}

document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => {
      b.classList.remove("active");
      b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-current", "page");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    updateTopbarContext(btn.dataset.tab);
    if (btn.dataset.tab === "analytics") loadAnalytics();
    if (btn.dataset.tab === "endpoint") { loadEndpointOverview(); loadFleet(); }
    if (btn.dataset.tab === "alerts") { loadAlerts(); loadAlertSettings(); loadCredentials(); }
  });
});

// ---------------- Fleet alerts and outbound delivery ----------------
function updateAlertBadges(openCount) {
  const count = Number(openCount) || 0;
  ["alert-open-count", "dashboard-alert-count", "topbar-alert-count"].forEach(id => {
    const node = document.getElementById(id);
    if (node) node.textContent = String(count);
  });
  const sidebarBadge = document.getElementById("sidebar-alert-count");
  if (sidebarBadge) {
    sidebarBadge.textContent = count > 99 ? "99+" : String(count);
    sidebarBadge.hidden = count === 0;
  }
  const topbarButton = document.getElementById("topbar-alert-button");
  if (topbarButton) {
    topbarButton.classList.toggle("has-alerts", count > 0);
    topbarButton.setAttribute("aria-label", count ? `${count} active alerts` : "No active alerts");
  }
}

async function loadAlerts() {
  const body = document.getElementById("alerts-list");
  if (!body) return;
  const status = document.getElementById("alert-status-filter")?.value || "";
  try {
    const data = await epJson(`/api/alerts${status ? `?status=${encodeURIComponent(status)}` : ""}`);
    updateAlertBadges(data.open_count || 0);
    const alerts = data.alerts || [];
    body.innerHTML = alerts.length ? alerts.map(alert => `<tr>
      <td><span class="alert-severity severity-${epEsc(alert.severity)}">${epEsc(alert.severity)}</span></td>
      <td><strong>${epEsc(alert.endpoint_name)}</strong></td>
      <td><strong>${epEsc(alert.title)}</strong><div class="alert-detail">${epEsc(alert.details)}</div><small class="muted">${epEsc(alert.category)} · ${alert.occurrence_count || 1} occurrence(s)</small></td>
      <td><span class="ep-status ep-${alert.status === "resolved" ? "ok" : alert.status === "acknowledged" ? "warn" : "error"}">${epEsc(alert.status)}</span></td><td>${epEsc(formatRelativeTime(alert.last_seen))}</td>
      <td class="alert-actions">${alert.status !== "acknowledged" ? `<button class="btn small" data-alert-status="acknowledged" data-alert-id="${alert.id}">Acknowledge</button>` : ""}${alert.status !== "resolved" ? `<button class="btn small" data-alert-status="resolved" data-alert-id="${alert.id}">Resolve</button>` : `<button class="btn small" data-alert-status="open" data-alert-id="${alert.id}">Reopen</button>`}</td>
    </tr>`).join("") : '<tr><td colspan="6" class="muted">No alerts match this filter.</td></tr>';
    body.querySelectorAll("[data-alert-status]").forEach(button => button.addEventListener("click", async () => {
      await epJson(`/api/alerts/${button.dataset.alertId}/status`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: button.dataset.alertStatus }) });
      await loadAlerts();
    }));
  } catch (err) { body.innerHTML = `<tr><td colspan="6" class="ki-error">${epEsc(err.message)}</td></tr>`; }
}

async function loadAlertSettings() {
  if (!document.getElementById("alert-cpu-threshold")) return;
  try {
    const s = await epJson("/api/settings");
    const set = (id, value) => { const node = document.getElementById(id); if (node) node.value = value ?? ""; };
    const check = (id, value) => { const node = document.getElementById(id); if (node) node.checked = !!value; };
    check("alert-generic-enabled", s.generic_webhook_enabled); set("alert-generic-url", s.generic_webhook_url);
    check("alert-slack-enabled", s.slack_webhook_enabled); set("alert-slack-url", s.slack_webhook_url);
    check("alert-email-enabled", s.email_alerts_enabled); set("alert-smtp-host", s.smtp_host); set("alert-smtp-port", s.smtp_port || 587);
    check("alert-smtp-tls", s.smtp_use_tls); set("alert-smtp-user", s.smtp_username); set("alert-smtp-password", "");
    set("alert-email-from", s.alert_email_from); set("alert-email-to", s.alert_email_to);
    set("alert-cpu-threshold", s.sustained_cpu_threshold_percent || 90); set("alert-memory-threshold", s.sustained_memory_threshold_percent || 90); set("alert-duration", s.sustained_usage_minutes || 3);
    check("rotation-enabled", s.password_rotation_enabled); set("rotation-username", s.password_rotation_username || "LocalRmmAdmin"); set("rotation-days", s.password_rotation_days || 30);
  } catch (err) { document.getElementById("alert-settings-status").textContent = err.message; }
}

async function saveAlertSettings() {
  const value = id => document.getElementById(id)?.value || "";
  const checked = id => !!document.getElementById(id)?.checked;
  const payload = {
    generic_webhook_enabled: checked("alert-generic-enabled"), generic_webhook_url: value("alert-generic-url"),
    slack_webhook_enabled: checked("alert-slack-enabled"), slack_webhook_url: value("alert-slack-url"),
    email_alerts_enabled: checked("alert-email-enabled"), smtp_host: value("alert-smtp-host"), smtp_port: Number(value("alert-smtp-port")), smtp_use_tls: checked("alert-smtp-tls"),
    smtp_username: value("alert-smtp-user"), smtp_password: value("alert-smtp-password"), alert_email_from: value("alert-email-from"), alert_email_to: value("alert-email-to"),
    sustained_cpu_threshold_percent: Number(value("alert-cpu-threshold")), sustained_memory_threshold_percent: Number(value("alert-memory-threshold")), sustained_usage_minutes: Number(value("alert-duration")),
    password_rotation_enabled: checked("rotation-enabled"), password_rotation_username: value("rotation-username"), password_rotation_days: Number(value("rotation-days")),
  };
  const status = document.getElementById("alert-settings-status");
  try { await epJson("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) }); status.textContent = "Saved."; document.getElementById("alert-smtp-password").value = ""; }
  catch (err) { status.textContent = err.message; }
}

async function loadCredentials() {
  const body = document.getElementById("credentials-list"); if (!body) return;
  try {
    const data = await epJson("/api/credentials"); const rows = data.credentials || [];
    body.innerHTML = rows.length ? rows.map(row => `<tr><td>${epEsc(row.endpoint_name)}</td><td>${epEsc(row.username)}</td><td>${epEsc(formatRelativeTime(row.rotated_at))}</td><td><button class="btn small danger" data-reveal-credential="${row.id}">Reveal</button></td></tr>`).join("") : '<tr><td colspan="4" class="muted">No passwords have been rotated yet.</td></tr>';
    body.querySelectorAll("[data-reveal-credential]").forEach(button => button.addEventListener("click", async () => {
      if (!confirm("Reveal this administrator password? This action will be recorded in Activity.")) return;
      try { const item = await epJson(`/api/credentials/${button.dataset.revealCredential}/reveal`, { method: "POST" }); window.prompt(`${item.endpoint_name}\\${item.username} — copy the password now:`, item.password); loadActivity(); }
      catch (err) { alert(err.message); }
    }));
  } catch (err) { body.innerHTML = `<tr><td colspan="4" class="ki-error">${epEsc(err.message)}</td></tr>`; }
}

document.getElementById("refresh-alerts")?.addEventListener("click", loadAlerts);
document.getElementById("alert-status-filter")?.addEventListener("change", loadAlerts);
document.getElementById("save-alert-settings")?.addEventListener("click", saveAlertSettings);
document.getElementById("refresh-credentials")?.addEventListener("click", loadCredentials);
document.getElementById("test-alert-notifications")?.addEventListener("click", async () => {
  try { await epJson("/api/alerts/test", { method: "POST" }); document.getElementById("alert-settings-status").textContent = "Test alert queued."; await loadAlerts(); }
  catch (err) { document.getElementById("alert-settings-status").textContent = err.message; }
});

document.querySelectorAll("[data-alert-view]").forEach(button => button.addEventListener("click", () => {
  const view = button.dataset.alertView;
  document.querySelectorAll("[data-alert-view]").forEach(item => {
    const active = item === button;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll("[data-alert-panel]").forEach(panel => panel.classList.toggle("active", panel.dataset.alertPanel === view));
  const queueControl = view === "queue";
  const filter = document.getElementById("alert-status-filter");
  const refresh = document.getElementById("refresh-alerts");
  if (filter) filter.hidden = !queueControl;
  if (refresh) refresh.hidden = !queueControl;
  if (view === "queue") void loadAlerts();
  if (view === "rules") void loadAlertSettings();
  if (view === "credentials") void loadCredentials();
}));

// ---------------- Fleet: groups, endpoints, and the current target ----------------
// Every Endpoint Management action (checks, settings, remediation, scans,
// apps) runs against "currentTarget" instead of always meaning this PC.
// currentTarget is one of:
//   { type: "local" }
//   { type: "agent", id: "<agent_id>" }
//   { type: "group", name: "<group name>" }
// Local behaves exactly as before (existing /api/... routes). Agent and
// group targets are routed through the existing approved agent-command
// protocol (/api/agents/{id}/commands + /api/agents/commands/{id}), the
// same protocol the old separate "Agents" page used — it's just reachable
// from every tile now instead of one dedicated form.
let managedAgents = [];
let groupsSummary = [];
let currentTarget = { type: "local" };
try {
  const savedTarget = JSON.parse(localStorage.getItem("localrmm.selectedEndpoint") || "null");
  if (savedTarget && ["local", "agent", "group"].includes(savedTarget.type)) currentTarget = savedTarget;
} catch (_) { /* Use the controller endpoint when no valid selection was saved. */ }
let localDeviceInfo = { hostname: "Local computer", os: "This controller", compliance: "Run a scan" };

function getAgentById(id) { return managedAgents.find(a => a.agent_id === id); }
function agentsInGroup(name) { return managedAgents.filter(a => !a.revoked && (a.group || "Ungrouped") === name); }
function isLocalTarget() { return currentTarget.type === "local"; }
function targetKey() { return currentTarget.type === "local" ? "local" : `${currentTarget.type}:${currentTarget.id || currentTarget.name || ""}`; }

function targetLabel() {
  if (currentTarget.type === "local") return `${localDeviceInfo.hostname} (controller endpoint)`;
  if (currentTarget.type === "agent") { const a = getAgentById(currentTarget.id); return a ? a.hostname : "Unknown endpoint"; }
  if (currentTarget.type === "group") return `${currentTarget.name} (group)`;
  return "This PC (local)";
}

function targetOnline() {
  if (currentTarget.type === "local") return true;
  if (currentTarget.type === "agent") return !!getAgentById(currentTarget.id)?.online;
  if (currentTarget.type === "group") return agentsInGroup(currentTarget.name).some(a => a.online);
  return true;
}

const targetPillText = document.getElementById("target-pill-text");
const targetPillDot = document.getElementById("target-pill-dot");
const targetSwitcherHint = document.getElementById("target-switcher-hint");
const remoteFeatureNotice = document.getElementById("remote-feature-notice");
const endpointRemoveAgent = document.getElementById("endpoint-remove-agent");

function updateTargetUi() {
  if (targetPillText) targetPillText.textContent = targetLabel();
  if (targetPillDot) targetPillDot.className = "target-pill-dot" + (targetOnline() ? " online" : " offline");
  if (targetSwitcherHint) {
    targetSwitcherHint.textContent = isLocalTarget()
      ? "Every action below runs against this target."
      : (targetOnline() ? "Every action below runs against this target." : "This target has no online endpoints right now.");
  }
  if (remoteFeatureNotice) remoteFeatureNotice.classList.toggle("hidden", currentTarget.type !== "group");
  if (endpointRemoveAgent) endpointRemoveAgent.hidden = currentTarget.type !== "agent";
  const reportHtml = document.getElementById("endpoint-report-html");
  const reportJson = document.getElementById("endpoint-report-json");
  const supportBundle = document.getElementById("endpoint-support-bundle");
  const supportBundleNote = document.getElementById("endpoint-support-bundle-note");
  if (reportHtml && reportJson) {
    const base = isLocalTarget() ? "/api/endpoint/report" : currentTarget.type === "agent" ? `/api/agents/${encodeURIComponent(currentTarget.id)}/report` : null;
    reportHtml.href = base ? `${base}?format=html` : "#";
    reportJson.href = base ? base : "#";
    reportHtml.classList.toggle("disabled", !base);
    reportJson.classList.toggle("disabled", !base);
  }
  if (supportBundle && supportBundleNote) {
    supportBundle.style.display = isLocalTarget() ? "" : "none";
    supportBundleNote.style.display = isLocalTarget() ? "none" : "";
  }
  const automationTab = document.querySelector('.endpoint-tab[data-endpoint-view="automation"]');
  if (automationTab) {
    automationTab.hidden = !isLocalTarget();
    if (automationTab.classList.contains("active") && !isLocalTarget())
      document.querySelector('.endpoint-tab[data-endpoint-view="overview"]')?.click();
  }
  const identityTarget = document.getElementById("hardware-identity-target");
  if (identityTarget) identityTarget.textContent = currentTarget.type === "group"
    ? `Members of ${targetLabel()}. Select one endpoint for full hardware details.`
    : `Hardware and identity reported by ${targetLabel()}.`;
  updateRemoteToolsState();
}

function selectTarget(target) {
  const jumpToWorkspace = endpointPickerJumpAfterSelect;
  currentTarget = target;
  try { localStorage.setItem("localrmm.selectedEndpoint", JSON.stringify(target)); } catch (_) { }
  renderEndpointSelectionState();
  updateTargetUi();
  closeEndpointPicker();
  if (jumpToWorkspace) openManagedEndpoint();
  else if (document.getElementById("tab-endpoint")?.classList.contains("active")) {
    void loadEndpointOverview();
    void loadAnalytics();
  }
}

// ---------------- Fleet data (agents + groups) ----------------
async function loadFleet() {
  try {
    const [agentsData, groupsData] = await Promise.all([
      epJson("/api/agents"),
      epJson("/api/agents/groups"),
    ]);
    managedAgents = agentsData.agents || [];
    groupsSummary = groupsData.groups || [];
    if (currentTarget.type === "agent" && !getAgentById(currentTarget.id))
      currentTarget = { type: "local" };
    if (currentTarget.type === "group" && !groupsSummary.some(group => group.name === currentTarget.name))
      currentTarget = { type: "local" };
    try { localStorage.setItem("localrmm.selectedEndpoint", JSON.stringify(currentTarget)); } catch (_) { }
  } catch (err) {
    managedAgents = []; groupsSummary = [];
  }
  updateTargetUi();
  renderFleetDashboard();
  if (!endpointPickerModal.classList.contains("hidden")) renderEndpointPicker();
}

// ---------------- Dashboard: groups instead of a single-device row ----------------
const groupListEl = document.getElementById("rmm-group-list");
let expandedGroups = new Set(["Local"]);

function renderFleetDashboard() {
  if (!groupListEl) return;
  const remoteGroups = [...groupsSummary];
  const localOnline = 1; // this PC is always the controller
  const totalDevices = 1 + managedAgents.filter(a => !a.revoked).length;
  const totalOnline = localOnline + managedAgents.filter(a => a.online && !a.revoked).length;

  document.getElementById("rmm-managed-count").textContent = String(totalDevices);
  document.getElementById("rmm-managed-detail").textContent = `${totalDevices} Windows device${totalDevices === 1 ? "" : "s"}`;
  document.getElementById("rmm-online-count").textContent = String(totalOnline);
  document.getElementById("rmm-online-detail").textContent = `${Math.round(100 * totalOnline / totalDevices)}% availability`;
  document.getElementById("rmm-group-count").textContent = String(1 + remoteGroups.length);
  document.getElementById("rmm-group-detail").textContent = remoteGroups.length ? `Local + ${remoteGroups.length} more` : "Local";

  const localCard = groupCardMarkup({ name: "Local", device_count: 1, online_count: 1 }, [{
    agent_id: null, hostname: localDeviceInfo.hostname,
    operating_system: localDeviceInfo.os, online: true, last_seen: "Now", isLocal: true,
  }]);
  const remoteCards = remoteGroups.map(g => groupCardMarkup(g, agentsInGroup(g.name)));
  groupListEl.innerHTML = localCard + (remoteCards.join("") || (managedAgents.length ? "" : '<p class="muted">No endpoint agents enrolled yet. Use "Deploy agent" to add one.</p>'));

  groupListEl.querySelectorAll("[data-group-toggle]").forEach(btn => btn.addEventListener("click", () => {
    const name = btn.dataset.groupToggle;
    if (expandedGroups.has(name)) expandedGroups.delete(name); else expandedGroups.add(name);
    renderFleetDashboard();
  }));
  groupListEl.querySelectorAll("[data-group-manage]").forEach(btn => btn.addEventListener("click", () => {
    selectTarget({ type: "group", name: btn.dataset.groupManage });
    openManagedEndpoint();
  }));
  groupListEl.querySelectorAll("[data-agent-manage]").forEach(btn => btn.addEventListener("click", () => {
    if (btn.dataset.agentManage === "__local__") selectTarget({ type: "local" });
    else selectTarget({ type: "agent", id: btn.dataset.agentManage });
    openManagedEndpoint();
  }));
}

function groupCardMarkup(group, members) {
  const expanded = expandedGroups.has(group.name);
  const pct = group.device_count ? Math.round(100 * group.online_count / group.device_count) : 0;
  return `<article class="group-card">
    <div class="group-card-header">
      <button class="group-card-toggle" data-group-toggle="${epEsc(group.name)}" type="button">
        <svg class="group-chevron${expanded ? " open" : ""}" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" viewbox="0 0 24 24"><polyline points="9 18 15 12 9 6"></polyline></svg>
        <span class="group-card-name">${epEsc(group.name)}</span>
      </button>
      <span class="group-card-stats">${group.online_count}/${group.device_count} online · ${pct}%</span>
      ${group.name === "Local" ? "" : `<button class="btn small" data-group-manage="${epEsc(group.name)}">Manage group</button>`}
    </div>
    ${expanded ? `<div class="group-device-list">${members.map(m => `
      <div class="group-device-row">
        <span class="fleet-online-dot ${m.online ? "online" : "offline"}"></span>
        <span class="group-device-name"><strong>${epEsc(m.hostname)}</strong><small>${epEsc(m.operating_system || "")}</small></span>
        ${m.isLocal ? `<div class="fleet-signal-row">
          <span class="mini-signal pending" data-card="os_updates"><b>OS</b><span class="card-detail">Checking…</span></span>
          <span class="mini-signal pending" data-card="app_updates"><b>Apps</b><span class="card-detail">Checking…</span></span>
          <span class="mini-signal pending" data-card="defender"><b>AV</b><span class="card-detail">Checking…</span></span>
          <span class="mini-signal pending" data-card="disk"><b>Disk</b><span class="card-detail">Checking…</span></span>
        </div>` : `<span class="muted compact">${epEsc(m.online ? "Online" : `Last seen ${m.last_seen || "—"}`)}</span>`}
        <button class="btn small" data-agent-manage="${m.isLocal ? "__local__" : epEsc(m.agent_id)}">Manage</button>
      </div>`).join("") || '<p class="muted compact">No endpoints in this group yet.</p>'}</div>` : ""}
  </article>`;
}

document.getElementById("refresh-dashboard")?.addEventListener("click", () => { runDashboard(); loadFleet(); loadEndpointOverview(); });

function openManagedEndpoint() {
  openPrimaryTab("endpoint");
}
// ---------------- Endpoint picker modal ----------------
const endpointPickerModal = document.getElementById("endpoint-picker-modal");
const endpointPickerList = document.getElementById("endpoint-picker-list");
const endpointPickerSearch = document.getElementById("endpoint-picker-search");
let endpointPickerJumpAfterSelect = false;

function openEndpointPicker(jumpToWorkspace = false) {
  endpointPickerJumpAfterSelect = jumpToWorkspace === true;
  endpointPickerModal.classList.remove("hidden");
  renderEndpointPicker();
  loadFleet();
  window.setTimeout(() => endpointPickerSearch?.focus(), 0);
}
function closeEndpointPicker() {
  endpointPickerModal.classList.add("hidden");
  endpointPickerJumpAfterSelect = false;
}

async function moveAgentGroup(agentId, currentGroup) {
  const next = prompt("Move this endpoint to which group?", currentGroup === "Ungrouped" ? "" : currentGroup);
  if (next === null) return;
  try {
    await epJson(`/api/agents/${encodeURIComponent(agentId)}/group`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ group: next || "Ungrouped" }),
    });
    await loadFleet();
    renderEndpointPicker();
  } catch (err) {
    alert(`Could not move endpoint: ${err.message}`);
  }
}

async function removeManagedAgent(agentId) {
  const agent = getAgentById(agentId);
  if (!agent) return;
  const onlineWarning = agent.online ? "\n\nThis endpoint is currently online and will immediately lose controller access." : "";
  if (!window.confirm(`Remove ${agent.hostname} from the controller?${onlineWarning}\n\nIts saved deployment package will no longer reconnect it. Generate a new package if you want to add this PC again.`)) return;
  try {
    await epJson(`/api/agents/${encodeURIComponent(agentId)}`, { method: "DELETE" });
    if (remoteViewRunning && remoteViewAgentId === agentId)
      stopRemoteViewing("The endpoint was removed from the controller.");
    if (currentTarget.type === "agent" && currentTarget.id === agentId)
      currentTarget = { type: "local" };
    await loadFleet();
    if (!endpointPickerModal.classList.contains("hidden")) renderEndpointPicker();
  } catch (err) {
    window.alert(`Could not remove endpoint: ${err.message}`);
  }
}

function renderEndpointPicker() {
  if (!endpointPickerList) return;
  const query = (endpointPickerSearch?.value || "").trim().toLowerCase();
  const matchesLocal = !query || "this pc local".includes(query) || (document.getElementById("ep-device-name")?.textContent || "").toLowerCase().includes(query);

  const groupsByName = {};
  managedAgents.filter(a => !a.revoked).forEach(a => { (groupsByName[a.group || "Ungrouped"] ||= []).push(a); });

  let html = "";
  if (matchesLocal) {
    html += `<button class="picker-row picker-row-local" data-pick-local type="button">
      <span class="fleet-online-dot online"></span>
      <span class="picker-row-main"><strong>${epEsc(localDeviceInfo.hostname)} (controller endpoint)</strong><small>Controller endpoint · Online</small></span>
    </button>`;
  }

  Object.keys(groupsByName).sort((a, b) => a.localeCompare(b)).forEach(groupName => {
    const groupMatches = !query || groupName.toLowerCase().includes(query);
    const shown = groupsByName[groupName].filter(a => groupMatches || a.hostname.toLowerCase().includes(query));
    if (!shown.length) return;
    const online = groupsByName[groupName].filter(a => a.online).length;
    html += `<div class="picker-group">
      <div class="picker-group-header">
        <span>${epEsc(groupName)} <span class="muted compact">(${online}/${groupsByName[groupName].length} online)</span></span>
        <button class="btn small" data-pick-group="${epEsc(groupName)}" type="button">Manage whole group</button>
      </div>
      ${shown.map(a => `<button class="picker-row" data-pick-agent="${epEsc(a.agent_id)}" type="button">
        <span class="fleet-online-dot ${a.online ? "online" : "offline"}"></span>
        <span class="picker-row-main"><strong>${epEsc(a.hostname)}</strong><small>${epEsc(a.operating_system || "Unknown OS")} · ${a.online ? "Online" : "Offline"}</small></span>
        <span class="picker-row-move" data-move-agent="${epEsc(a.agent_id)}" data-move-group="${epEsc(groupName)}" title="Move to a different group">Move…</span>
        <span class="picker-row-remove" data-remove-agent="${epEsc(a.agent_id)}" title="Remove this endpoint from the controller">Remove…</span>
      </button>`).join("")}
    </div>`;
  });

  endpointPickerList.innerHTML = html || '<p class="muted">No endpoints match that search.</p>';
  endpointPickerList.querySelector("[data-pick-local]")?.addEventListener("click", () => selectTarget({ type: "local" }));
  endpointPickerList.querySelectorAll("[data-pick-group]").forEach(btn => btn.addEventListener("click", () => selectTarget({ type: "group", name: btn.dataset.pickGroup })));
  endpointPickerList.querySelectorAll("[data-pick-agent]").forEach(btn => btn.addEventListener("click", (e) => {
    if (e.target.closest("[data-move-agent], [data-remove-agent]")) return;
    selectTarget({ type: "agent", id: btn.dataset.pickAgent });
  }));
  endpointPickerList.querySelectorAll("[data-move-agent]").forEach(el => el.addEventListener("click", (e) => {
    e.stopPropagation();
    moveAgentGroup(el.dataset.moveAgent, el.dataset.moveGroup);
  }));
  endpointPickerList.querySelectorAll("[data-remove-agent]").forEach(el => el.addEventListener("click", (e) => {
    e.stopPropagation();
    void removeManagedAgent(el.dataset.removeAgent);
  }));
}

document.getElementById("target-pill")?.addEventListener("click", () => openEndpointPicker(false));
document.getElementById("endpoint-picker-close")?.addEventListener("click", closeEndpointPicker);
endpointPickerModal?.addEventListener("click", (e) => { if (e.target === endpointPickerModal) closeEndpointPicker(); });
endpointPickerSearch?.addEventListener("input", renderEndpointPicker);
endpointRemoveAgent?.addEventListener("click", () => {
  if (currentTarget.type === "agent") void removeManagedAgent(currentTarget.id);
});

// ---------------- Deploy agent modal (was the "Create deployable agent" card) ----------------
const deployAgentModal = document.getElementById("deploy-agent-modal");
function openDeployModal() {
  deployAgentModal.classList.remove("hidden");
  loadAgentNetworkSuggestions();
}
function closeDeployModal() { deployAgentModal.classList.add("hidden"); }
document.getElementById("dashboard-deploy-agent")?.addEventListener("click", openDeployModal);
document.getElementById("endpoint-deploy-agent")?.addEventListener("click", openDeployModal);
document.getElementById("sidebar-deploy-agent")?.addEventListener("click", openDeployModal);
document.getElementById("deploy-agent-close")?.addEventListener("click", closeDeployModal);
deployAgentModal?.addEventListener("click", (e) => { if (e.target === deployAgentModal) closeDeployModal(); });

for (const id of ["sidebar-find-device", "global-device-search", "brief-find-device"]) {
  document.getElementById(id)?.addEventListener("click", () => openEndpointPicker(true));
}
document.getElementById("topbar-alert-button")?.addEventListener("click", () => openPrimaryTab("alerts"));
document.getElementById("brief-open-alerts")?.addEventListener("click", () => openPrimaryTab("alerts"));
document.querySelectorAll("[data-quick-tab]").forEach(button => button.addEventListener("click", () => {
  openPrimaryTab(button.dataset.quickTab);
  if (button.dataset.quickView) {
    document.querySelector(`.endpoint-tab[data-endpoint-view="${button.dataset.quickView}"]`)?.click();
    if (button.dataset.quickView === "overview") openEndpointPicker(true);
  }
}));
document.addEventListener("keydown", event => {
  const typing = event.target instanceof HTMLElement && !!event.target.closest("input, textarea, select, [contenteditable='true']");
  if (event.key.toLowerCase() !== "f" || event.ctrlKey || event.metaKey || event.altKey || typing) return;
  event.preventDefault();
  openEndpointPicker(true);
});

function setAgentStatus(element, message, kind = "") {
  if (!element) return;
  element.textContent = message;
  element.classList.remove("error", "success");
  if (kind) element.classList.add(kind);
}

async function loadAgentNetworkSuggestions() {
  const box = document.getElementById("agent-url-suggestions");
  try {
    const data = await epJson("/api/agents/network-suggestions");
    const urls = data.controller_urls || [];
    box.innerHTML = urls.map(url => `<button class="agent-url-suggestion" data-controller-url="${epEsc(url)}" type="button">${epEsc(url)}</button>`).join("");
    box.querySelectorAll("[data-controller-url]").forEach(button => button.addEventListener("click", () => {
      document.getElementById("agent-controller-url").value = button.dataset.controllerUrl;
    }));
    if (urls.length === 1) document.getElementById("agent-controller-url").value = urls[0];
  } catch (err) {
    box.innerHTML = `<span class="ki-error">Could not detect a LAN address: ${epEsc(err.message)}</span>`;
  }
}

document.getElementById("create-agent-package")?.addEventListener("click", async () => {
  const button = document.getElementById("create-agent-package");
  const status = document.getElementById("agent-package-status");
  const controllerUrl = document.getElementById("agent-controller-url").value.trim();
  button.disabled = true;
  setAgentStatus(status, "Creating a device-bound deployment package…");
  try {
    const response = await fetch("/api/agents/package", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ controller_url: controllerUrl })
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.error || `Request failed (${response.status})`);
    }
    const blob = await response.blob();
    const disposition = response.headers.get("Content-Disposition") || "";
    const name = disposition.match(/filename\*?=(?:UTF-8''|\")?([^\";]+)/i)?.[1] || "local-rmm-agent.zip";
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = decodeURIComponent(name.trim());
    link.click();
    URL.revokeObjectURL(link.href);
    setAgentStatus(status, "Package created. Extract it on one endpoint and run install-agent.bat as Administrator. It will appear in the endpoint picker once enrolled.", "success");
  } catch (err) {
    setAgentStatus(status, err.message, "error");
  } finally {
    button.disabled = false;
  }
});

// ---------------- Running catalog actions against a remote target ----------------
// Local target keeps using the original synchronous /api/... routes
// (unchanged below). A remote agent or group target queues an approved
// command (check / remediation / settings_get / settings_set / apps_list /
// apps_uninstall / endpoint_scan) through the same protocol the endpoint
// agent already speaks, waits for the result, and folds it back into the
// same Key Info panel every other action already reports into.
async function waitForRemoteCommand(commandId) {
  const deadline = Date.now() + 17 * 60 * 1000;
  while (Date.now() < deadline) {
    const command = await epJson(`/api/agents/commands/${encodeURIComponent(commandId)}`);
    if (["completed", "failed", "expired"].includes(command.status)) return command;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  throw new Error("Timed out waiting for the endpoint result.");
}

function targetsForRun() {
  if (currentTarget.type === "agent") { const a = getAgentById(currentTarget.id); return a ? [a] : []; }
  if (currentTarget.type === "group") return agentsInGroup(currentTarget.name).filter(a => a.online);
  return [];
}

// Runs one approved command kind/action against every online agent in the
// current (non-local) target and returns one result per agent.
async function runOnTarget(kind, actionKey, payload) {
  const targets = targetsForRun();
  if (!targets.length) throw new Error("No online endpoints in this selection.");
  const results = [];
  for (const agent of targets) {
    try {
      const queued = await epJson(`/api/agents/${encodeURIComponent(agent.agent_id)}/commands`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, action_key: actionKey || "", payload: payload || null }),
      });
      const command = await waitForRemoteCommand(queued.command_id);
      results.push({ agent, command });
    } catch (err) {
      results.push({ agent, error: err.message });
    }
  }
  return results;
}

// Folds one or more per-agent results into Key Info, prefixing the
// hostname when more than one device was targeted (group runs).
function reportRemoteResults(label, results) {
  const multi = results.length > 1;
  results.forEach(({ agent, command, error }) => {
    const rowLabel = multi ? `${label} · ${agent.hostname}` : label;
    if (error) { appendKeyInfoSection(rowLabel, `[Error] ${error}`); return; }
    const result = command.result || {};
    const ok = command.status === "completed";
    appendKeyInfoSection(rowLabel, result.output || command.error || `Remote command ${command.status}.`,
      result.data || { status: ok ? "ok" : "error", detail: result.error || command.error });
  });
  loadFleet();
}

// ---------------- Consent-based remote view and file sharing ----------------
const remoteToolsGrid = document.getElementById("remote-tools-grid");
const remoteToolsDisabled = document.getElementById("remote-tools-disabled");
const remoteViewImage = document.getElementById("remote-view-image");
const remoteViewStage = document.getElementById("remote-view-stage");
const remoteViewPlaceholder = document.getElementById("remote-view-placeholder");
const remoteViewState = document.getElementById("remote-view-state");
const remoteViewStatus = document.getElementById("remote-view-status");
const remoteViewStart = document.getElementById("remote-view-start");
const remoteViewStop = document.getElementById("remote-view-stop");
const remoteControlStart = document.getElementById("remote-control-start");
const remoteControlHint = document.getElementById("remote-control-hint");
const remoteFileStatus = document.getElementById("remote-file-status");
const remoteTransferList = document.getElementById("remote-transfer-list");
let remoteViewRunning = false;
let remoteViewGeneration = 0;
let remoteViewAgentId = null;
let remoteToolsAgentId = null;
let remoteControlActive = false;
let remoteControlToken = null;
let remoteControlAgentId = null;
let remoteControlTimer = null;
let remoteInputChain = Promise.resolve();
let remoteControlGeneration = 0;
let remoteFrameObjectUrl = null;
let remotePointerButton = null;
let remoteMovePending = null;
let remoteMovePumpActive = false;

// The interactive surface (stage/actions/hint/status) is reparented into a large
// modal for the duration of a session, then returned to its home card so the
// endpoint tab layout is unaffected while idle. Element identities and their
// event listeners are unaffected by moving parent nodes.
const remoteViewHomeCard = remoteViewStage.parentElement;
const remoteViewActions = document.getElementById("remote-view-actions");
const remoteViewModal = document.getElementById("remote-view-modal");
const remoteViewModalBody = document.getElementById("remote-view-modal-body");
const remoteViewModalHostname = document.getElementById("remote-view-modal-hostname");
const remoteViewModalClose = document.getElementById("remote-view-modal-close");

function openRemoteViewModal(agent) {
  remoteViewModalHostname.textContent = agent?.hostname || "—";
  remoteViewModalBody.append(remoteViewStage, remoteViewActions, remoteControlHint, remoteViewStatus);
  remoteViewModal.classList.remove("hidden");
}

function closeRemoteViewModal() {
  if (remoteViewModal.classList.contains("hidden")) return;
  remoteViewHomeCard.append(remoteViewStage, remoteViewActions, remoteControlHint, remoteViewStatus);
  remoteViewModal.classList.add("hidden");
}

remoteViewModalClose?.addEventListener("click", () => stopRemoteViewing());

function selectedRemoteAgent() {
  if (currentTarget.type !== "agent") return null;
  const agent = getAgentById(currentTarget.id);
  return agent && agent.online && !agent.revoked ? agent : null;
}

function setRemoteStatus(element, message, kind = "") {
  if (!element) return;
  element.textContent = message;
  element.classList.remove("error", "success");
  if (kind) element.classList.add(kind);
}

function updateRemoteToolsState() {
  if (!remoteToolsGrid) return;
  const agent = selectedRemoteAgent();
  const enabled = !!agent;
  if (remoteToolsAgentId !== (agent?.agent_id || null)) {
    remoteToolsAgentId = agent?.agent_id || null;
    remoteViewImage.hidden = true;
    remoteViewPlaceholder.hidden = false;
  }
  remoteToolsGrid.classList.toggle("disabled", !enabled);
  remoteToolsDisabled?.classList.toggle("visible", !enabled);
  if (remoteViewRunning && agent?.agent_id !== remoteViewAgentId)
    stopRemoteViewing("Viewing stopped because the selected target changed or went offline.");
}

function setRemoteViewUi(running, label) {
  remoteViewStart.disabled = running;
  remoteViewStop.disabled = !running;
  remoteControlStart.hidden = !running;
  remoteControlStart.disabled = !running || remoteViewImage.hidden;
  remoteViewState.textContent = label;
  remoteViewState.className = `ep-status ${running ? "ep-ok" : "ep-unknown"}`;
}

function setRemoteControlUi(active) {
  remoteControlActive = active;
  remoteControlStart.textContent = active ? "End control" : "Request control";
  remoteControlStart.classList.toggle("accent", active);
  remoteControlStart.disabled = !remoteViewRunning || remoteViewImage.hidden;
  remoteViewStage.classList.toggle("controlling", active);
  remoteControlHint.hidden = !active;
  remoteViewImage.setAttribute("aria-label", active ? "Remote screen control surface" : "Latest remote screen frame");
  if (active) remoteViewImage.focus({ preventScroll: true });
}

function clearRemoteControlState(message = "") {
  remoteControlGeneration += 1;
  if (remoteControlTimer) window.clearTimeout(remoteControlTimer);
  remoteControlTimer = null;
  remoteControlToken = null;
  remoteControlAgentId = null;
  remotePointerButton = null;
  remoteMovePending = null;
  setRemoteControlUi(false);
  if (message) setRemoteStatus(remoteViewStatus, message);
}

function endRemoteControlSession(notifyEndpoint = true) {
  const token = remoteControlToken;
  const agentId = remoteControlAgentId;
  clearRemoteControlState();
  if (!notifyEndpoint || !token || !agentId) return;
  void epJson(`/api/agents/${encodeURIComponent(agentId)}/remote-control/stop`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ session_token: token })
  }).catch(() => {});
}

function stopRemoteViewing(message = "Remote viewing stopped.") {
  endRemoteControlSession(true);
  remoteViewRunning = false;
  remoteViewAgentId = null;
  remoteViewGeneration += 1;
  remoteViewImage.hidden = true;
  if (remoteFrameObjectUrl) URL.revokeObjectURL(remoteFrameObjectUrl);
  remoteFrameObjectUrl = null;
  remoteViewImage.removeAttribute("src");
  remoteViewPlaceholder.hidden = false;
  remoteViewPlaceholder.textContent = message;
  setRemoteViewUi(false, "Stopped");
  setRemoteStatus(remoteViewStatus, message);
  closeRemoteViewModal();
}

async function requestRemoteFrame(agent, generation) {
  const started = performance.now();
  const response = await fetch(`/api/agents/${encodeURIComponent(agent.agent_id)}/remote-view/live-frame`, { cache: "no-store" });
  if (!response.ok) {
    let message = `Frame request failed (${response.status}).`;
    try { message = (await response.json()).error || message; } catch (_) { }
    throw new Error(message);
  }
  const blob = await response.blob();
  const nextUrl = URL.createObjectURL(blob);
  if (!remoteViewRunning || generation !== remoteViewGeneration) { URL.revokeObjectURL(nextUrl); return false; }
  const previousUrl = remoteFrameObjectUrl;
  remoteFrameObjectUrl = nextUrl;
  remoteViewImage.src = nextUrl;
  remoteViewImage.hidden = false;
  remoteViewPlaceholder.hidden = true;
  try { await remoteViewImage.decode(); } catch (_) { }
  if (previousUrl) URL.revokeObjectURL(previousUrl);
  remoteControlStart.disabled = false;
  const frameMs = Math.round(performance.now() - started);
  if (!remoteControlActive)
    setRemoteStatus(remoteViewStatus, `Viewing ${agent.hostname} · latest frame ${frameMs} ms. Request control to use the mouse and keyboard.`, "success");
  else
    setRemoteStatus(remoteViewStatus, `Controlling ${agent.hostname} · latest frame ${frameMs} ms. Dragging is enabled.`, "success");
  return frameMs;
}

async function startRemoteViewing() {
  const agent = selectedRemoteAgent();
  if (!agent) { setRemoteStatus(remoteViewStatus, "Select one online endpoint first.", "error"); return; }
  remoteViewImage.hidden = true;
  remoteViewPlaceholder.hidden = false;
  remoteViewPlaceholder.textContent = "Waiting for the signed-in user to approve viewing…";
  remoteViewRunning = true;
  remoteViewAgentId = agent.agent_id;
  const generation = ++remoteViewGeneration;
  setRemoteViewUi(true, "Requesting consent");
  setRemoteStatus(remoteViewStatus, "Waiting for the signed-in user to approve viewing…");
  openRemoteViewModal(agent);
  // View and control still require two separate consent prompts on the endpoint
  // (deliberately — a user may want to allow watching without handing over their
  // mouse and keyboard), but the controller no longer makes the admin click twice:
  // control is requested automatically right after the first frame lands.
  let controlRequested = false;
  while (remoteViewRunning && generation === remoteViewGeneration && selectedRemoteAgent()?.agent_id === agent.agent_id) {
    try {
      const gotFrame = await requestRemoteFrame(agent, generation);
      if (!remoteViewRunning || generation !== remoteViewGeneration) break;
      if (gotFrame && !controlRequested) {
        controlRequested = true;
        requestRemoteControl();
      }
      setRemoteViewUi(true, remoteControlActive ? "Live · control" : "Live · view only");
      await new Promise(resolve => setTimeout(resolve, remoteControlActive ? 75 : 300));
    } catch (err) {
      if (generation !== remoteViewGeneration) break;
      stopRemoteViewing(err.message);
      remoteViewPlaceholder.textContent = `Remote view could not start: ${err.message}`;
      setRemoteStatus(remoteViewStatus, err.message, "error");
    }
  }
}

remoteViewStart?.addEventListener("click", startRemoteViewing);
remoteViewStop?.addEventListener("click", () => stopRemoteViewing());

async function requestRemoteControl() {
  if (remoteControlActive) { endRemoteControlSession(true); setRemoteStatus(remoteViewStatus, "Remote control ended; viewing remains active."); return; }
  const agent = selectedRemoteAgent();
  if (!agent || !remoteViewRunning || remoteViewImage.hidden) return;
  remoteControlStart.disabled = true;
  const viewGeneration = remoteViewGeneration;
  setRemoteStatus(remoteViewStatus, "Waiting for the signed-in user to approve mouse and keyboard control…");
  try {
    const queued = await epJson(`/api/agents/${encodeURIComponent(agent.agent_id)}/remote-control/start`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}"
    });
    remoteControlToken = queued.session_token;
    remoteControlAgentId = agent.agent_id;
    const command = await waitForRemoteCommand(queued.command_id);
    if (command.status !== "completed")
      throw new Error(command.result?.error || command.error || command.result?.output || "The endpoint did not approve remote control.");
    if (!remoteViewRunning || viewGeneration !== remoteViewGeneration || selectedRemoteAgent()?.agent_id !== agent.agent_id) {
      endRemoteControlSession(true);
      return;
    }
    remoteControlGeneration += 1;
    setRemoteControlUi(true);
    setRemoteViewUi(true, "Live · control");
    setRemoteStatus(remoteViewStatus, `Controlling ${agent.hostname}. Control expires automatically after 10 minutes.`, "success");
    remoteControlTimer = window.setTimeout(() => {
      clearRemoteControlState("Remote-control approval expired. Request control again to continue.");
      if (remoteViewRunning) setRemoteViewUi(true, "Live · view only");
    }, 10 * 60 * 1000);
  } catch (err) {
    endRemoteControlSession(true);
    setRemoteStatus(remoteViewStatus, err.message, "error");
  } finally {
    if (!remoteControlActive) remoteControlStart.disabled = !remoteViewRunning || remoteViewImage.hidden;
  }
}

remoteControlStart?.addEventListener("click", requestRemoteControl);

function remotePointerPosition(event) {
  const bounds = remoteViewImage.getBoundingClientRect();
  return {
    x: Math.max(0, Math.min(1, (event.clientX - bounds.left) / bounds.width)),
    y: Math.max(0, Math.min(1, (event.clientY - bounds.top) / bounds.height))
  };
}

function queueRemoteInput(input) {
  if (!remoteControlActive || !remoteControlToken || !remoteControlAgentId) return;
  const agentId = remoteControlAgentId;
  const controlGeneration = remoteControlGeneration;
  const payload = { ...input, session_token: remoteControlToken };
  remoteInputChain = remoteInputChain.then(async () => {
    if (!remoteControlActive || controlGeneration !== remoteControlGeneration) return;
    await epJson(`/api/agents/${encodeURIComponent(agentId)}/remote-control/input`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload)
    });
  }).catch(err => {
    if (controlGeneration !== remoteControlGeneration) return;
    endRemoteControlSession(false);
    if (remoteViewRunning) setRemoteViewUi(true, "Live · view only");
    setRemoteStatus(remoteViewStatus, `Remote control ended: ${err.message}`, "error");
  });
}

function queueRemoteMove(position) {
  if (!remoteControlActive) return;
  remoteMovePending = { type: "mouse_move", ...position };
  if (remoteMovePumpActive) return;
  remoteMovePumpActive = true;
  const controlGeneration = remoteControlGeneration;
  const agentId = remoteControlAgentId;
  const sessionToken = remoteControlToken;
  remoteInputChain = remoteInputChain.then(async () => {
    while (remoteMovePending && remoteControlActive && controlGeneration === remoteControlGeneration) {
      const input = remoteMovePending; remoteMovePending = null;
      await epJson(`/api/agents/${encodeURIComponent(agentId)}/remote-control/input`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...input, session_token: sessionToken })
      });
    }
  }).catch(err => {
    if (controlGeneration !== remoteControlGeneration) return;
    endRemoteControlSession(false);
    if (remoteViewRunning) setRemoteViewUi(true, "Live · view only");
    setRemoteStatus(remoteViewStatus, `Remote control ended: ${err.message}`, "error");
  }).finally(() => {
    remoteMovePumpActive = false;
    if (remoteMovePending && remoteControlActive) queueRemoteMove(remoteMovePending);
  });
}

remoteViewImage?.addEventListener("pointerdown", event => {
  if (!remoteControlActive || ![0, 2].includes(event.button)) return;
  event.preventDefault();
  remotePointerButton = event.button === 2 ? "right" : "left";
  remoteViewImage.setPointerCapture?.(event.pointerId);
  queueRemoteInput({ type: "mouse_button", ...remotePointerPosition(event), button: remotePointerButton, state: "down" });
  remoteViewImage.focus({ preventScroll: true });
});
remoteViewImage?.addEventListener("pointermove", event => {
  if (!remoteControlActive || remotePointerButton === null) return;
  event.preventDefault();
  queueRemoteMove(remotePointerPosition(event));
});
function finishRemotePointer(event) {
  if (!remoteControlActive || remotePointerButton === null) return;
  event.preventDefault?.();
  const button = remotePointerButton; remotePointerButton = null;
  const position = remotePointerPosition(event);
  remoteMovePending = null;
  queueRemoteInput({ type: "mouse_button", ...position, button, state: "up" });
  try { remoteViewImage.releasePointerCapture?.(event.pointerId); } catch (_) { }
}
remoteViewImage?.addEventListener("pointerup", finishRemotePointer);
remoteViewImage?.addEventListener("pointercancel", finishRemotePointer);
remoteViewImage?.addEventListener("contextmenu", event => {
  if (remoteControlActive) event.preventDefault();
});
remoteViewImage?.addEventListener("wheel", event => {
  if (!remoteControlActive) return;
  event.preventDefault();
  const position = remotePointerPosition(event);
  queueRemoteInput({ type: "wheel", ...position, delta: event.deltaY > 0 ? -120 : 120 });
}, { passive: false });
remoteViewImage?.addEventListener("keydown", event => {
  if (!remoteControlActive || event.isComposing || event.repeat || ["Shift", "Control", "Alt", "Meta"].includes(event.key)) return;
  event.preventDefault();
  queueRemoteInput({ type: "key", key: event.key, ctrl: event.ctrlKey, alt: event.altKey, shift: event.shiftKey });
});
remoteViewImage?.addEventListener("dragstart", event => event.preventDefault());

function addRemoteTransfer(label, detail, downloadUrl = "") {
  const row = document.createElement("div");
  row.className = "remote-transfer-item";
  const text = document.createElement("span");
  text.textContent = `${label} · ${detail}`;
  row.appendChild(text);
  if (downloadUrl) {
    const link = document.createElement("a");
    link.className = "btn small";
    link.href = downloadUrl;
    link.textContent = "Download";
    row.appendChild(link);
  }
  remoteTransferList.prepend(row);
}

document.getElementById("remote-file-send-form")?.addEventListener("submit", async event => {
  event.preventDefault();
  const agent = selectedRemoteAgent();
  const fileInput = document.getElementById("remote-file-input");
  const destination = document.getElementById("remote-file-destination").value.trim();
  const file = fileInput.files?.[0];
  if (!agent || !file) { setRemoteStatus(remoteFileStatus, "Select an online endpoint and choose a file.", "error"); return; }
  if (file.size > 50 * 1024 * 1024) { setRemoteStatus(remoteFileStatus, "The selected file exceeds 50 MB.", "error"); return; }
  const button = document.getElementById("remote-file-send");
  button.disabled = true;
  setRemoteStatus(remoteFileStatus, `Sending ${file.name} to ${agent.hostname}…`);
  try {
    const form = new FormData();
    form.append("file", file, file.name);
    form.append("destination_path", destination);
    const response = await fetch(`/api/agents/${encodeURIComponent(agent.agent_id)}/files`, { method: "POST", body: form });
    const queued = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(queued.error || `Request failed (${response.status})`);
    const command = await waitForRemoteCommand(queued.command_id);
    if (command.status !== "completed") throw new Error(command.result?.error || command.error || command.result?.output || "File delivery failed.");
    const finalPath = command.result?.data?.path || destination;
    setRemoteStatus(remoteFileStatus, `Sent ${file.name} to ${finalPath}.`, "success");
    addRemoteTransfer("Sent", `${file.name} → ${agent.hostname}`);
    fileInput.value = "";
  } catch (err) {
    setRemoteStatus(remoteFileStatus, err.message, "error");
  } finally { button.disabled = false; }
});

document.getElementById("remote-file-request-form")?.addEventListener("submit", async event => {
  event.preventDefault();
  const agent = selectedRemoteAgent();
  const sourcePath = document.getElementById("remote-file-source").value.trim();
  if (!agent || !sourcePath) { setRemoteStatus(remoteFileStatus, "Select an online endpoint and enter a file path.", "error"); return; }
  const button = document.getElementById("remote-file-request");
  button.disabled = true;
  setRemoteStatus(remoteFileStatus, `Retrieving the file from ${agent.hostname}…`);
  try {
    const queued = await epJson(`/api/agents/${encodeURIComponent(agent.agent_id)}/files/request`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source_path: sourcePath })
    });
    const command = await waitForRemoteCommand(queued.command_id);
    if (command.status !== "completed") throw new Error(command.result?.error || command.error || command.result?.output || "File retrieval failed.");
    const name = command.result?.data?.file_name || sourcePath.replaceAll("\\", "/").split("/").pop();
    const url = `/api/agents/transfers/${encodeURIComponent(queued.transfer_id)}`;
    setRemoteStatus(remoteFileStatus, `${name} is ready to download.`, "success");
    addRemoteTransfer("Retrieved", `${name} ← ${agent.hostname}`, url);
  } catch (err) {
    setRemoteStatus(remoteFileStatus, err.message, "error");
  } finally { button.disabled = false; }
});
// ---------------- Job polling ----------------
function pollJob(jobId, onDone) {
  const timer = setInterval(async () => {
    const res = await fetch(`/api/job/${jobId}`);
    if (!res.ok) { clearInterval(timer); appendKeyInfoSection("Error", "Could not check job status."); return; }
    const job = await res.json();
    if (job.status === "running") return;
    clearInterval(timer);
    if (onDone) onDone(job);
  }, 800);
}

async function runAction(action, label) {
  if (isLocalTarget()) {
    startRun(label);
    const res = await fetch(`/api/run/${action}`, { method: "POST" });
    if (!res.ok) { appendKeyInfoSection(label, `[Error] Could not start "${action}".`); return; }
    const data = await res.json();
    pollJob(data.job_id, (job) => appendKeyInfoSection(label, job.output, job.extra));
    return;
  }
  startRun(`${label} · ${targetLabel()}`);
  try {
    const results = await runOnTarget("check", action);
    reportRemoteResults(label, results);
  } catch (err) {
    appendKeyInfoSection(label, `[Error] ${err.message}`);
  }
}

// Wire up every simple tile button (data-run + optional data-confirm)
document.querySelectorAll("[data-run]").forEach(btn => {
  btn.addEventListener("click", () => {
    const confirmMsg = btn.dataset.confirm;
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    runAction(btn.dataset.run, btn.textContent.trim());
  });
});

async function openWindowsUpdateSettings() {
  startRun("Opening Windows Update Settings");
  await fetch("/api/windows-update-settings", { method: "POST" });
  appendKeyInfoSection("Opening Windows Update Settings", "Opened Settings > Windows Update on the machine running this server.");
}

document.querySelectorAll("[data-open-settings]").forEach(btn => {
  btn.addEventListener("click", openWindowsUpdateSettings);
});

// ---------------- Settings panels ----------------
// Small per-feature menus opened from a tile: instead of a single one-shot
// status check, clicking the tile opens a menu where related toggles and
// options for that feature can be viewed and changed together.

const SETTINGS_PANEL_DEFS = {
  uac: {
    title: "UAC (User Account Control)",
    note: "Changes take effect after your next sign-in or restart. Running this app as Administrator is required to apply changes.",
    fields: [
      { key: "enable_lua", type: "toggle", label: "User Account Control (UAC)", desc: "Turn UAC on or off entirely." },
      {
        key: "consent_prompt_behavior_admin", type: "select", label: "Admin approval prompt level",
        desc: "How administrators are prompted when an app requests elevation.",
        options: [
          [0, "Elevate without prompting"],
          [1, "Prompt for credentials on the secure desktop"],
          [2, "Prompt for consent on the secure desktop"],
          [3, "Prompt for credentials"],
          [4, "Prompt for consent"],
          [5, "Prompt for consent for non-Windows binaries (default)"],
        ],
      },
      { key: "prompt_on_secure_desktop", type: "toggle", label: "Use the secure desktop when prompting", desc: "Dims the screen and isolates the UAC prompt from other apps." },
    ],
  },
  firewall: {
    title: "Windows Firewall",
    note: "Applies to Windows Firewall on this computer.",
    fields: [
      { key: "domain", type: "toggle", label: "Domain network profile" },
      { key: "private", type: "toggle", label: "Private network profile" },
      { key: "public", type: "toggle", label: "Public network profile" },
    ],
  },
  rdp: {
    title: "Remote Desktop (RDP)",
    note: "Requires running this app as Administrator to apply changes.",
    fields: [
      { key: "enabled", type: "toggle", label: "Allow Remote Desktop connections to this computer" },
      { key: "require_nla", type: "toggle", label: "Require Network Level Authentication (NLA)", desc: "Recommended — requires authentication before a full session starts." },
    ],
  },
  wu_service: {
    title: "Windows Update Service",
    note: "Controls the Windows Update background service (wuauserv). Requires Administrator.",
    fields: [
      {
        key: "start_type", type: "select", label: "Startup type",
        options: [["Automatic", "Automatic"], ["Manual", "Manual"], ["Disabled", "Disabled"]],
      },
    ],
    actions: [
      { action: "start", label: "Start service now" },
      { action: "stop", label: "Stop service now" },
    ],
  },
  defender: {
    title: "Windows Defender Protection",
    note: "Requires Administrator. If a change here doesn't stick, Windows Defender Tamper Protection is almost always why — turn it off in Windows Security > Virus & threat protection settings > Manage settings if you want to control this from here, or manage it centrally via Group Policy/Intune instead.",
    fields: [
      { key: "real_time_protection", type: "toggle", label: "Real-time protection" },
      { key: "cloud_protection", type: "toggle", label: "Cloud-delivered protection", desc: "Sends telemetry to Microsoft for faster threat detection." },
    ],
  },
  resource_usage: {
    title: "Resource Usage Snapshot",
    note: "When the Windows service is installed, automatic snapshots run inside the service instead of creating a separate Scheduled Task. This provides a closer CPU/RAM/disk trend line on the Analytics tab.",
    fields: [
      { key: "auto_enabled", type: "toggle", label: "Automatic snapshots", desc: "Capture a CPU / RAM / disk sample on a recurring schedule." },
      {
        key: "frequency", type: "select", label: "Frequency",
        desc: "How often to capture a snapshot when automatic snapshots are on.",
        options: [
          ["15min", "Every 15 minutes"],
          ["30min", "Every 30 minutes"],
          ["hourly", "Hourly"],
          ["6hours", "Every 6 hours"],
          ["daily", "Daily"],
        ],
      },
    ],
    actions: [
      { action: "run_now", label: "Run snapshot now" },
    ],
  },
};

let settingsPanelCurrentKey = null;
let settingsPanelLoadedValues = {};
let settingsPanelGroupMode = false;

const settingsPanelModal = document.getElementById("settings-panel-modal");
const settingsPanelTitle = document.getElementById("settings-panel-title");
const settingsPanelBody = document.getElementById("settings-panel-body");
const settingsPanelStatus = document.getElementById("settings-panel-status");

function renderSettingsField(field, value) {
  const wrap = document.createElement("div");
  wrap.className = "settings-field";
  if (field.type === "toggle") {
    const desc = field.desc ? `<div class="settings-field-desc">${escapeHtml(field.desc)}</div>` : "";
    wrap.innerHTML = `
      <div class="settings-field-row">
        <div>
          <div class="settings-field-label">${escapeHtml(field.label)}</div>
          ${desc}
        </div>
        <label class="switch">
          <input type="checkbox" data-field="${field.key}" ${value ? "checked" : ""} ${value === null || value === undefined ? "disabled" : ""}>
          <span class="switch-slider"></span>
        </label>
      </div>`;
  } else if (field.type === "select") {
    const desc = field.desc ? `<div class="settings-field-desc">${escapeHtml(field.desc)}</div>` : "";
    const opts = field.options.map(([val, optLabel]) =>
      `<option value="${escapeHtml(String(val))}" ${String(value) === String(val) ? "selected" : ""}>${escapeHtml(optLabel)}</option>`
    ).join("");
    wrap.innerHTML = `
      <div class="settings-field-label">${escapeHtml(field.label)}</div>
      ${desc}
      <select data-field="${field.key}">${opts}</select>`;
  }
  return wrap;
}

function renderSettingsPanelBody(panelKey) {
  const def = SETTINGS_PANEL_DEFS[panelKey];
  const values = settingsPanelLoadedValues;
  settingsPanelBody.innerHTML = "";

  if (settingsPanelGroupMode) {
    const banner = document.createElement("p");
    banner.className = "settings-panel-status warn";
    banner.style.marginTop = "0";
    banner.textContent = `Applying to a group — current values aren't shown because devices may differ. Only fields you change here are sent to ${targetLabel()}.`;
    settingsPanelBody.appendChild(banner);
  } else if (values.status) {
    const info = document.createElement("p");
    info.className = "muted";
    info.style.marginTop = "0";
    info.textContent = `Current service status: ${values.status}`;
    settingsPanelBody.appendChild(info);
  }

  def.fields.forEach(field => {
    const fieldEl = renderSettingsField(field, values[field.key]);
    if (settingsPanelGroupMode) {
      const input = fieldEl.querySelector(`[data-field="${field.key}"]`);
      input?.addEventListener("change", () => { input.dataset.dirty = "1"; });
    }
    settingsPanelBody.appendChild(fieldEl);
  });

  if (def.actions && def.actions.length) {
    const row = document.createElement("div");
    row.className = "button-row";
    row.style.marginTop = "16px";
    def.actions.forEach(a => {
      const b = document.createElement("button");
      b.className = "btn";
      b.textContent = a.label;
      b.addEventListener("click", () => applySettingsPanel(panelKey, { action: a.action }));
      row.appendChild(b);
    });
    settingsPanelBody.appendChild(row);
  }

  if (def.note) {
    const note = document.createElement("p");
    note.className = "muted";
    note.style.marginTop = "16px";
    note.textContent = def.note;
    settingsPanelBody.appendChild(note);
  }
}

async function loadSettingsPanelValues(panelKey) {
  settingsPanelStatus.textContent = "";
  settingsPanelStatus.className = "muted";
  settingsPanelGroupMode = currentTarget.type === "group";

  if (settingsPanelGroupMode) {
    settingsPanelLoadedValues = {};
    renderSettingsPanelBody(panelKey);
    return;
  }

  settingsPanelBody.innerHTML = '<p class="muted">Loading current settings…</p>';

  if (isLocalTarget()) {
    try {
      const res = await fetch(`/api/settings-panel/${panelKey}`);
      const data = await res.json();
      if (!data.ok) {
        settingsPanelBody.innerHTML = `<p class="settings-panel-status error">Could not load current settings: ${escapeHtml(data.error || "unknown error")}</p>`;
        return;
      }
      settingsPanelLoadedValues = data.values || {};
      renderSettingsPanelBody(panelKey);
    } catch (err) {
      settingsPanelBody.innerHTML = `<p class="settings-panel-status error">Could not reach the server: ${escapeHtml(err.message)}</p>`;
    }
    return;
  }

  if (!targetOnline()) {
    settingsPanelBody.innerHTML = `<p class="settings-panel-status error">${escapeHtml(targetLabel())} is offline right now.</p>`;
    return;
  }
  try {
    const [result] = await runOnTarget("settings_get", panelKey);
    if (result.error || result.command.status !== "completed") {
      const message = result.error || result.command.error || `Command ${result.command.status}.`;
      settingsPanelBody.innerHTML = `<p class="settings-panel-status error">Could not load current settings: ${escapeHtml(message)}</p>`;
      return;
    }
    const data = result.command.result?.data;
    settingsPanelLoadedValues = (data && typeof data === "object" ? data.values || data : {}) || {};
    renderSettingsPanelBody(panelKey);
  } catch (err) {
    settingsPanelBody.innerHTML = `<p class="settings-panel-status error">${escapeHtml(err.message)}</p>`;
  }
}

function openSettingsPanel(panelKey) {
  const def = SETTINGS_PANEL_DEFS[panelKey];
  if (!def) return;
  settingsPanelCurrentKey = panelKey;
  settingsPanelTitle.textContent = isLocalTarget() ? def.title : `${def.title} · ${targetLabel()}`;
  settingsPanelModal.classList.remove("hidden");
  loadSettingsPanelValues(panelKey);
}

function collectSettingsPanelChanges(panelKey) {
  const def = SETTINGS_PANEL_DEFS[panelKey];
  const payload = {};
  def.fields.forEach(field => {
    const el = settingsPanelBody.querySelector(`[data-field="${field.key}"]`);
    if (!el || el.disabled) return;
    let current;
    if (field.type === "toggle") current = el.checked;
    else if (field.type === "select") current = isNaN(Number(el.value)) ? el.value : Number(el.value);
    else current = el.value;
    if (settingsPanelGroupMode) {
      // No shared current-value snapshot is loaded for a group (each device may differ), so only
      // fields the user actually touched are sent — everything else is left
      // alone on every device in the group.
      if (el.dataset.dirty === "1") payload[field.key] = current;
      return;
    }
    const original = settingsPanelLoadedValues[field.key];
    if (current !== original) payload[field.key] = current;
  });
  return payload;
}

async function applySettingsPanel(panelKey, overridePayload) {
  const payload = overridePayload || collectSettingsPanelChanges(panelKey);
  if (Object.keys(payload).length === 0) {
    settingsPanelStatus.textContent = "No changes to apply.";
    settingsPanelStatus.className = "muted";
    return;
  }
  const def = SETTINGS_PANEL_DEFS[panelKey];

  if (isLocalTarget()) {
    settingsPanelStatus.textContent = "Applying…";
    settingsPanelStatus.className = "muted";
    try {
      const res = await fetch(`/api/settings-panel/${panelKey}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!data.ok) {
        settingsPanelStatus.textContent = `Error: ${data.error || "could not apply changes"}`;
        settingsPanelStatus.className = "settings-panel-status error";
        if (data.values) { settingsPanelLoadedValues = data.values; renderSettingsPanelBody(panelKey); }
        appendKeyInfoSection(def.title, data.raw_output || "", { status: "error", detail: data.error || "Could not apply changes." });
        return;
      }
      settingsPanelLoadedValues = data.values || settingsPanelLoadedValues;
      renderSettingsPanelBody(panelKey);
      if (data.warning) {
        settingsPanelStatus.textContent = data.warning;
        settingsPanelStatus.className = "settings-panel-status warn";
        appendKeyInfoSection(def.title, data.raw_output || "", { status: "warn", detail: data.warning });
      } else {
        settingsPanelStatus.textContent = "Applied.";
        settingsPanelStatus.className = "settings-panel-status ok";
        appendKeyInfoSection(def.title, data.raw_output || "", { status: "ok", detail: `${def.title} updated.` });
      }
    } catch (err) {
      settingsPanelStatus.textContent = `Error: ${err.message}`;
      settingsPanelStatus.className = "settings-panel-status error";
    }
    return;
  }

  if (!targetOnline()) {
    settingsPanelStatus.textContent = `${targetLabel()} is offline right now.`;
    settingsPanelStatus.className = "settings-panel-status error";
    return;
  }
  settingsPanelStatus.textContent = `Applying to ${targetLabel()}…`;
  settingsPanelStatus.className = "muted";
  try {
    const results = await runOnTarget("settings_set", panelKey, payload);
    reportRemoteResults(def.title, results);
    const ok = results.filter(r => !r.error && r.command?.status === "completed").length;
    settingsPanelStatus.textContent = `Applied to ${ok} of ${results.length} endpoint${results.length === 1 ? "" : "s"}. See Key Info for details.`;
    settingsPanelStatus.className = ok === results.length ? "settings-panel-status ok" : "settings-panel-status warn";
    if (results.length === 1 && !results[0].error) loadSettingsPanelValues(panelKey);
  } catch (err) {
    settingsPanelStatus.textContent = `Error: ${err.message}`;
    settingsPanelStatus.className = "settings-panel-status error";
  }
}

document.querySelectorAll("[data-settings]").forEach(btn => {
  btn.addEventListener("click", () => openSettingsPanel(btn.dataset.settings));
});
document.getElementById("settings-panel-close")?.addEventListener("click", () => settingsPanelModal.classList.add("hidden"));
document.getElementById("settings-panel-refresh")?.addEventListener("click", () => settingsPanelCurrentKey && loadSettingsPanelValues(settingsPanelCurrentKey));
document.getElementById("settings-panel-apply")?.addEventListener("click", () => settingsPanelCurrentKey && applySettingsPanel(settingsPanelCurrentKey));
settingsPanelModal?.addEventListener("click", (e) => {
  if (e.target === settingsPanelModal) settingsPanelModal.classList.add("hidden");
});

// ---------------- Dashboard ----------------
function setCard(name, status, detail) {
  const card = document.querySelector(`[data-card="${name}"]`);
  if (!card) return;
  card.classList.remove("ok", "warn", "error", "pending");
  card.classList.add(status);
  card.querySelector(".card-detail").textContent = detail;
}

const CARD_LABELS = {
  os_updates: "OS Updates",
  app_updates: "App Updates",
  defender: "Defender Protection",
  disk: "Disk Space",
};

async function runDashboard(options = {}) {
  const revealConsole = options instanceof Event ? true : options.revealConsole !== false;
  const cardNames = ["os_updates", "app_updates", "defender", "disk"];
  cardNames.forEach(name => setCard(name, "pending", "Checking…"));
  startRun("Dashboard refresh", { revealConsole });
  try {
    const res = await fetch("/api/dashboard/run", { method: "POST" });
    if (!res.ok) throw new Error(`Dashboard request failed (${res.status})`);
    const jobs = await res.json();
    Object.entries(jobs).forEach(([cardName, jobId]) => {
      let polls = 0;
      const timer = setInterval(async () => {
        try {
          polls += 1;
          const jres = await fetch(`/api/job/${jobId}`);
          if (!jres.ok) throw new Error(`Status request failed (${jres.status})`);
          const job = await jres.json();
          if (job.status === "running" && polls < 375) return;
          clearInterval(timer);
          if (job.status === "running") {
            setCard(cardName, "error", "Check timed out");
            return;
          }
          const extra = job.extra || {};
          setCard(cardName, extra.status || (job.status === "done" ? "ok" : "error"), extra.detail || (job.status === "done" ? "Complete" : "Check failed"));
          appendKeyInfoSection(CARD_LABELS[cardName] || cardName, job.output, job.extra);
        } catch (err) {
          clearInterval(timer);
          setCard(cardName, "error", "Check unavailable");
          appendKeyInfoSection(CARD_LABELS[cardName] || cardName, `[Error] ${err.message}`);
        }
      }, 800);
    });
  } catch (err) {
    cardNames.forEach(name => setCard(name, "error", "Check unavailable"));
    appendKeyInfoSection("Dashboard refresh", `[Error] ${err.message}`);
  }
}

window.addEventListener("DOMContentLoaded", async () => {
  runDashboard({ revealConsole: false });
  loadActivity();
  loadAlerts();
  ensureEndpointSearchCatalogs();
  loadPolicyProfiles();
  await loadFleet();
  renderEndpointSelectionState();
  updateTargetUi();
  loadEndpointOverview();
  loadAnalytics();
});

// ---------------- Recent Activity ----------------
// Every click that goes through runAction/runDashboard/apps/etc. gets
// logged server-side (SQLite). This renders the last N of those so you
// can see "Defender quick scan ran 2 hours ago, came back clean" without
// re-running it — and clicking any entry brings its full result (and any
// new-vs-last-time diff) back into Key Info below.
const RESULT_ICONS = { ok: "✅", warn: "⚠️", error: "❌" };

function formatRelativeTime(isoString) {
  const then = new Date(isoString.includes("T") ? isoString : isoString.replace(" ", "T"));
  const diffMs = Date.now() - then.getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min${mins === 1 ? "" : "s"} ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days} day${days === 1 ? "" : "s"} ago`;
  return then.toLocaleDateString();
}

async function loadActivity() {
  const list = document.getElementById("activity-list");
  if (!list) return;
  let data;
  try {
    const res = await fetch("/api/activity?limit=15");
    if (!res.ok) return;
    data = await res.json();
  } catch (e) {
    return;
  }

  list.innerHTML = "";
  if (!data.activity || data.activity.length === 0) {
    list.innerHTML = '<li class="activity-item activity-empty muted">No activity yet — run a check above or from any tab.</li>';
    return;
  }

  data.activity.forEach(entry => {
    const li = document.createElement("li");
    li.className = `activity-item activity-${entry.result}`;
    const icon = RESULT_ICONS[entry.result] || "•";
    const showDiff = entry.diff_summary && entry.diff_summary !== "No changes since last check.";

    const main = document.createElement("div");
    main.className = "activity-main";
    main.innerHTML = `
      <span class="activity-icon">${icon}</span>
      <span class="activity-label">${escapeHtml(entry.label)}</span>
      <span class="activity-summary">${escapeHtml(entry.summary || "")}</span>
      ${showDiff ? `<span class="activity-diff">${escapeHtml(entry.diff_summary)}</span>` : ""}
    `;

    const time = document.createElement("span");
    time.className = "activity-time";
    time.textContent = formatRelativeTime(entry.ts);

    li.appendChild(main);
    li.appendChild(time);

    li.addEventListener("click", async () => {
      const r = await fetch(`/api/activity/${entry.id}`);
      if (!r.ok) return;
      const full = await r.json();
      startRun(full.label);
      appendKeyInfoSection(full.label, full.raw_output, { items: full.items, diff: full.diff });
    });

    list.appendChild(li);
  });
}

document.getElementById("refresh-activity").addEventListener("click", loadActivity);

// Background disk and Windows Event Log monitors can add Recent Activity
// entries independently of this tab. A light periodic refresh surfaces them
// without requiring a manual click.
setInterval(loadActivity, 30000);

// Endpoint-side changes (a device coming online/offline, last-seen, a group
// move made from another admin session, etc.) previously only reached this
// screen when something else happened to call loadFleet — switching tabs,
// clicking Refresh, and so on. There was no periodic refresh at all, so the
// dashboard could sit stale indefinitely even though the underlying data
// (agents heartbeat every 10s — see RemoteEndpointAgentWorker) was current.
setInterval(loadFleet, 10000);

// ---------------- Apps & Inventory ----------------
// The installed-apps list renders straight into the Key Info panel (rather
// than a separate list elsewhere on the page): load it, click an app there
// to select it, then use the uninstall button that appears alongside it.
let installedApps = [];
let selectedAppIndex = null;

document.getElementById("load-apps").addEventListener("click", async () => {
  startRun("Load Installed Apps List");
  if (isLocalTarget()) {
    const res = await fetch("/api/apps/list", { method: "POST" });
    const data = await res.json();
    pollJob(data.job_id, (job) => {
      renderAppsKeyInfo((job.extra && job.extra.apps) || []);
    });
    return;
  }
  try {
    const results = await runOnTarget("apps_list", "apps_list");
    if (results.length === 1 && !results[0].error && results[0].command.status === "completed") {
      // Single online endpoint: reuse the interactive picker so uninstall
      // still works exactly like it does locally.
      const apps = results[0].command.result?.data?.apps || [];
      renderAppsKeyInfo(apps);
    } else {
      // A group has more than one app list at once, so there's no single
      // list to make interactively selectable — show each device's result
      // as its own Key Info entry instead.
      reportRemoteResults("Installed apps", results);
    }
  } catch (err) {
    appendKeyInfoSection("Load Installed Apps List", `[Error] ${err.message}`);
  }
});

function buildAppRows(listEl) {
  listEl.innerHTML = "";
  installedApps.forEach((app, idx) => {
    const row = document.createElement("div");
    row.className = "ki-app-row";
    if (idx === selectedAppIndex) row.classList.add("selected");
    row.textContent = app.name;
    row.addEventListener("click", () => {
      selectedAppIndex = idx;
      listEl.querySelectorAll(".ki-app-row").forEach(el => el.classList.remove("selected"));
      row.classList.add("selected");
      const btn = document.getElementById("ki-uninstall-selected");
      if (btn) btn.disabled = false;
    });
    listEl.appendChild(row);
  });
}

function renderAppsKeyInfo(apps) {
  installedApps = apps;
  selectedAppIndex = null;

  const placeholder = keyInfoBox.querySelector(".key-info-placeholder-row");
  if (placeholder) placeholder.remove();
  const oldPanel = document.getElementById("ki-apps-panel-row");
  if (oldPanel) oldPanel.remove();

  // The apps browser is an interactive picker rather than a log entry, so
  // it gets one wide row (spanning all four columns) instead of its own
  // Time/Check/Status/Details row.
  const row = document.createElement("tr");
  row.id = "ki-apps-panel-row";
  const cell = document.createElement("td");
  cell.colSpan = KEY_INFO_COLSPAN;

  const header = document.createElement("div");
  header.className = "key-info-panel-title";
  header.textContent = "Load Installed Apps List";
  cell.appendChild(header);

  const controls = document.createElement("div");
  controls.className = "ki-apps-controls";

  const countSpan = document.createElement("span");
  countSpan.className = "ki-apps-count";
  countSpan.textContent = `${installedApps.length} apps loaded — click one below to select it`;

  const uninstallBtn = document.createElement("button");
  uninstallBtn.className = "btn danger small";
  uninstallBtn.id = "ki-uninstall-selected";
  uninstallBtn.textContent = "Uninstall Selected App";
  uninstallBtn.disabled = true;
  uninstallBtn.addEventListener("click", uninstallSelectedApp);

  controls.appendChild(countSpan);
  controls.appendChild(uninstallBtn);
  cell.appendChild(controls);

  const list = document.createElement("div");
  list.className = "ki-apps-list";
  cell.appendChild(list);
  buildAppRows(list);

  row.appendChild(cell);
  keyInfoBox.appendChild(row);

  kiScrollToBottom();
  loadActivity();
}

async function uninstallSelectedApp() {
  if (selectedAppIndex === null) return;
  const app = installedApps[selectedAppIndex];
  if (!app) return;
  if (!window.confirm(`Uninstall '${app.name}' on ${targetLabel()}?`)) return;

  const btn = document.getElementById("ki-uninstall-selected");
  if (btn) btn.disabled = true;

  const statusRow = kiAppendRow("Uninstall App", "info", `Uninstalling ${app.name}…`);
  kiScrollToBottom();

  const finish = (ok, detail) => {
    statusRow.querySelector(".key-info-details").textContent = detail;
    const badge = kiStatusBadge(ok ? "ok" : "error");
    const statusCell = statusRow.children[2];
    statusCell.innerHTML = "";
    statusCell.appendChild(badge);
    if (ok) installedApps.splice(selectedAppIndex, 1);
    selectedAppIndex = null;
    const list = document.getElementById("ki-apps-panel-row")?.querySelector(".ki-apps-list");
    const countEl = document.getElementById("ki-apps-panel-row")?.querySelector(".ki-apps-count");
    if (list) buildAppRows(list);
    if (countEl) countEl.textContent = `${installedApps.length} apps loaded — click one below to select it`;
    const uninstallBtnAgain = document.getElementById("ki-uninstall-selected");
    if (uninstallBtnAgain) uninstallBtnAgain.disabled = true;
    kiScrollToBottom();
    loadActivity();
  };

  if (isLocalTarget()) {
    const res = await fetch("/api/apps/uninstall", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: app.name, id: app.id }),
    });
    const data = await res.json();
    pollJob(data.job_id, (job) => {
      const ok = job.status === "done";
      finish(ok, ok ? `Uninstalled ${app.name}.` : `Failed to uninstall ${app.name} — see full console for details.`);
    });
    return;
  }

  try {
    const [result] = await runOnTarget("apps_uninstall", "", { name: app.name, id: app.id });
    const ok = !result.error && result.command.status === "completed";
    finish(ok, ok ? `Uninstalled ${app.name} on ${targetLabel()}.` : `Failed to uninstall ${app.name}: ${result.error || result.command.error || "see Key Info"}.`);
    appendKeyInfoSection(`Uninstall: ${app.name}`, result.command?.result?.output || result.error || "");
  } catch (err) {
    finish(false, `Failed to uninstall ${app.name}: ${err.message}`);
  }
}

document.getElementById("export-inventory").addEventListener("click", async () => {
  if (isLocalTarget()) {
    window.location.href = "/api/apps/export.csv";
    return;
  }
  try {
    const results = await runOnTarget("apps_list", "apps_list");
    const csv = value => `"${String(value ?? "").replaceAll('"', '""')}"`;
    const rows = [["Endpoint", "Name", "Id"]];
    results.forEach(({ agent, command, error }) => {
      if (error || command?.status !== "completed") {
        rows.push([agent.hostname, "Inventory unavailable", error || command?.error || "Command failed"]);
        return;
      }
      (command.result?.data?.apps || []).forEach(app => rows.push([agent.hostname, app.name, app.id]));
    });
    const blob = new Blob([rows.map(row => row.map(csv).join(",")).join("\r\n")], { type: "text/csv;charset=utf-8" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `software-inventory-${targetLabel().replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase() || "endpoints"}.csv`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  } catch (err) {
    appendKeyInfoSection("Export inventory", `[Error] ${err.message}`);
  }
});

// ---------------- Settings ----------------
const timeSelect = document.getElementById("time-select");
for (let h = 0; h < 24; h++) {
  const opt = document.createElement("option");
  const val = String(h).padStart(2, "0") + ":00";
  opt.value = val;
  opt.textContent = val;
  timeSelect.appendChild(opt);
}

const notifToggle = document.getElementById("notif-toggle");
const watcherToggle = document.getElementById("watcher-toggle");
const thresholdSlider = document.getElementById("threshold-slider");
const thresholdLabel = document.getElementById("threshold-label");
const freqSelect = document.getElementById("freq-select");

const historyValue = document.getElementById("history-value");
const historyUnit = document.getElementById("history-unit");
const historyNever = document.getElementById("history-never");
const historyRetentionSentence = document.getElementById("history-retention-sentence");

function applyHistoryNeverUI() {
  const never = historyNever.checked;
  historyRetentionSentence.classList.toggle("disabled", never);
  historyValue.disabled = never;
  historyUnit.disabled = never;
}

function saveHistoryRetention() {
  let value = parseInt(historyValue.value, 10);
  if (isNaN(value)) value = 30;
  value = Math.max(1, Math.min(31, value));
  historyValue.value = value;

  fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      history_retention_value: value,
      history_retention_unit: historyUnit.value,
      history_retention_never: historyNever.checked,
    }),
  });
}

async function loadSettings() {
  const res = await fetch("/api/settings");
  const s = await res.json();
  notifToggle.checked = !!s.notifications_enabled;
  watcherToggle.checked = s.watcher_enabled !== false;
  thresholdSlider.value = s.disk_threshold_percent;
  thresholdLabel.textContent = `${s.disk_threshold_percent}% free`;
  freqSelect.value = s.schedule_frequency;
  timeSelect.value = s.schedule_time;

  historyValue.value = s.history_retention_value;
  historyUnit.value = s.history_retention_unit;
  historyNever.checked = !!s.history_retention_never;
  applyHistoryNeverUI();
}
loadSettings();

notifToggle.addEventListener("change", () => {
  fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ notifications_enabled: notifToggle.checked }),
  });
});

watcherToggle.addEventListener("change", () => {
  fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ watcher_enabled: watcherToggle.checked }),
  });
});

thresholdSlider.addEventListener("input", () => {
  thresholdLabel.textContent = `${thresholdSlider.value}% free`;
});
thresholdSlider.addEventListener("change", () => {
  fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ disk_threshold_percent: parseInt(thresholdSlider.value, 10) }),
  });
});

document.getElementById("save-schedule").addEventListener("click", async () => {
  startRun("Saving schedule");
  const res = await fetch("/api/schedule", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ frequency: freqSelect.value, time: timeSelect.value }),
  });
  const data = await res.json();
  appendKeyInfoSection("Saving schedule", data.output || "Done.");
});

document.getElementById("remove-schedule").addEventListener("click", async () => {
  freqSelect.value = "Disabled";
  startRun("Removing schedule");
  const res = await fetch("/api/schedule/remove", { method: "POST" });
  const data = await res.json();
  appendKeyInfoSection("Removing schedule", data.output || "Done.");
});

const maintenanceControls = {
  enabled: document.getElementById("maintenance-enabled"),
  start: document.getElementById("maintenance-start"),
  end: document.getElementById("maintenance-end"),
  installUpdates: document.getElementById("maintenance-install-updates"),
  allowReboot: document.getElementById("maintenance-allow-reboot"),
  deferFullScreen: document.getElementById("maintenance-defer-fullscreen"),
  deferRdp: document.getElementById("maintenance-defer-rdp"),
  requireAc: document.getElementById("maintenance-require-ac"),
  warning: document.getElementById("maintenance-warning"),
  postpone: document.getElementById("maintenance-postpone"),
  maxPostponements: document.getElementById("maintenance-max-postponements"),
  minUptime: document.getElementById("maintenance-min-uptime"),
};
let maintenancePolicyLoaded = false;

function selectedMaintenanceDays() {
  return [...document.querySelectorAll("#maintenance-days input[data-day]:checked")].map(input => input.dataset.day);
}

function setMaintenancePolicy(policy) {
  if (!policy) return;
  maintenanceControls.enabled.checked = !!policy.enabled;
  maintenanceControls.start.value = policy.window_start || "02:00";
  maintenanceControls.end.value = policy.window_end || "05:00";
  maintenanceControls.installUpdates.checked = policy.install_updates !== false;
  maintenanceControls.allowReboot.checked = !!policy.allow_reboot;
  maintenanceControls.deferFullScreen.checked = policy.defer_full_screen !== false;
  maintenanceControls.deferRdp.checked = policy.defer_rdp !== false;
  maintenanceControls.requireAc.checked = policy.require_ac_power !== false;
  maintenanceControls.warning.value = policy.warning_minutes ?? 15;
  maintenanceControls.postpone.value = policy.postpone_minutes ?? 60;
  maintenanceControls.maxPostponements.value = policy.max_postponements ?? 3;
  maintenanceControls.minUptime.value = policy.minimum_uptime_hours ?? 24;
  const days = new Set(policy.days || []);
  document.querySelectorAll("#maintenance-days input[data-day]").forEach(input => { input.checked = days.has(input.dataset.day); });
  maintenancePolicyLoaded = true;
}

async function loadMaintenanceStatus() {
  const box = document.getElementById("maintenance-status");
  const phase = document.getElementById("maintenance-phase");
  const detail = document.getElementById("maintenance-detail");
  const conditions = document.getElementById("maintenance-conditions");
  const postponeButton = document.getElementById("postpone-maintenance");
  try {
    const res = await fetch("/api/maintenance/status");
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `status ${res.status}`);
    if (!maintenancePolicyLoaded) setMaintenancePolicy(data.policy);
    const state = data.state || {};
    const condition = data.conditions || {};
    const labels = {
      disabled: "Maintenance disabled", waiting_window: "Waiting for maintenance window",
      deferred: "Maintenance deferred", installing_updates: "Installing Windows updates",
      restart_warning: "Restart warning active", postponed: "Restart postponed",
      restart_scheduled: "Restart scheduled", completed: "Maintenance completed", error: "Maintenance error", idle: "Maintenance idle",
    };
    let countdown = "";
    if (state.next_action_at) {
      const seconds = Math.max(0, Math.ceil((new Date(state.next_action_at).getTime() - Date.now()) / 1000));
      countdown = ` · next action in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
    }
    phase.textContent = (labels[state.phase] || state.phase || "Maintenance status") + countdown;
    detail.textContent = state.detail || "";
    conditions.textContent = `AC power: ${condition.on_ac_power ? "yes" : "no"} · Full-screen/presentation: ${condition.presentation_or_fullscreen ? "active" : "no"} · Session signal: ${condition.interactive_presence_available === false ? "unavailable" : "available"} · RDP: ${condition.active_rdp_session ? "active" : "no"} · Postponements remaining: ${state.postponements_remaining ?? 0}`;
    box.classList.toggle("warn", ["deferred", "restart_warning", "postponed", "restart_scheduled"].includes(state.phase));
    box.classList.toggle("error", state.phase === "error");
    postponeButton.disabled = !["restart_warning", "postponed", "restart_scheduled"].includes(state.phase) || (state.postponements_remaining ?? 0) <= 0;
  } catch (err) {
    phase.textContent = "Maintenance agent unavailable";
    detail.textContent = err.message;
    conditions.textContent = "";
    box.classList.add("error");
    postponeButton.disabled = true;
  }
}

document.getElementById("save-maintenance")?.addEventListener("click", async () => {
  const days = selectedMaintenanceDays();
  if (days.length === 0) {
    appendKeyInfoSection("Maintenance policy", "[Error] Select at least one maintenance day.", { status: "error", detail: "Select at least one maintenance day." });
    return;
  }
  const payload = {
    enabled: maintenanceControls.enabled.checked,
    window_start: maintenanceControls.start.value,
    window_end: maintenanceControls.end.value,
    days,
    install_updates: maintenanceControls.installUpdates.checked,
    allow_reboot: maintenanceControls.allowReboot.checked,
    defer_full_screen: maintenanceControls.deferFullScreen.checked,
    defer_rdp: maintenanceControls.deferRdp.checked,
    require_ac_power: maintenanceControls.requireAc.checked,
    warning_minutes: Number(maintenanceControls.warning.value),
    postpone_minutes: Number(maintenanceControls.postpone.value),
    max_postponements: Number(maintenanceControls.maxPostponements.value),
    minimum_uptime_hours: Number(maintenanceControls.minUptime.value),
  };
  const res = await fetch("/api/maintenance/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  const data = await res.json();
  appendKeyInfoSection("Maintenance policy", data.message || (res.ok ? "Saved." : "Could not save."), { status: res.ok ? "ok" : "error", detail: data.message });
  if (res.ok) { maintenancePolicyLoaded = false; await loadMaintenanceStatus(); }
});

document.getElementById("postpone-maintenance")?.addEventListener("click", async () => {
  const res = await fetch("/api/maintenance/postpone", { method: "POST" });
  const data = await res.json();
  appendKeyInfoSection("Maintenance restart", data.message || "Postpone request completed.", { status: res.ok ? "warn" : "error", detail: data.message });
  await loadMaintenanceStatus();
});

loadMaintenanceStatus();
setInterval(loadMaintenanceStatus, 15000);

// ---- History retention ("Delete any history older than <A> <B>", or Never) ----
historyValue.addEventListener("change", saveHistoryRetention);
historyUnit.addEventListener("change", saveHistoryRetention);
historyNever.addEventListener("change", () => {
  applyHistoryNeverUI();
  saveHistoryRetention();
});

document.getElementById("view-history").addEventListener("click", async () => {
  const res = await fetch("/api/history");
  const data = await res.json();
  const list = document.getElementById("history-list");
  list.classList.remove("hidden");
  list.innerHTML = "";
  if (!data.files || data.files.length === 0) {
    appendKeyInfoSection("Scan history", "No scans have been logged yet.", {
      status: "info",
      detail: "No scans have been logged yet.",
    });
    return;
  }
  data.files.slice(0, 15).forEach(name => {
    const li = document.createElement("li");
    li.textContent = name;
    li.addEventListener("click", async () => {
      const r = await fetch(`/api/history/${encodeURIComponent(name)}`);
      const text = await r.text();
      startRun(name);
      appendKeyInfoSection(name, text);
    });
    list.appendChild(li);
  });
  appendKeyInfoSection("Scan history", `${data.total} total log files. Click a file above to view it in Key Info.`);
});

// ---------------- Analytics ----------------
// Everything here reads from /api/analytics, which is built entirely from
// rows already written to history.db by every check that runs elsewhere
// in the app — no extra system commands are triggered by this tab.

function scoreColor(score) {
  if (score === null || score === undefined) return "var(--muted)";
  if (score >= 80) return "var(--ok)";
  if (score >= 50) return "var(--warn)";
  return "var(--error)";
}

// Renders a simple line chart (no external chart library) into `container`
// from a series of {ts, value} points, oldest first.
function renderTrendChart(container, series, opts = {}) {
  container.innerHTML = "";
  if (!series || series.length === 0) {
    container.innerHTML = '<p class="muted">Not enough data yet — this fills in as checks keep running.</p>';
    return;
  }
  const width = 600, height = 80, pad = 8;
  const values = series.map(p => p.value);
  const min = Math.min(...values), max = Math.max(...values);
  const range = (max - min) || 1;
  const stepX = series.length > 1 ? (width - pad * 2) / (series.length - 1) : 0;
  const coords = series.map((p, i) => {
    const x = series.length > 1 ? pad + i * stepX : width / 2;
    const y = height - pad - ((p.value - min) / range) * (height - pad * 2);
    return [x, y];
  });

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.classList.add("trend-svg");

  if (coords.length > 1) {
    const poly = document.createElementNS(svgNS, "polyline");
    poly.setAttribute("points", coords.map(c => c.join(",")).join(" "));
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", opts.color || "var(--accent)");
    poly.setAttribute("stroke-width", "2");
    svg.appendChild(poly);
  }
  const last = coords[coords.length - 1];
  const dot = document.createElementNS(svgNS, "circle");
  dot.setAttribute("cx", last[0]);
  dot.setAttribute("cy", last[1]);
  dot.setAttribute("r", "3");
  dot.setAttribute("fill", opts.color || "var(--accent)");
  svg.appendChild(dot);
  container.appendChild(svg);

  const labels = document.createElement("div");
  labels.className = "trend-labels";
  const firstVal = opts.formatValue ? opts.formatValue(series[0].value) : series[0].value;
  const lastVal = opts.formatValue ? opts.formatValue(series[series.length - 1].value) : series[series.length - 1].value;
  labels.innerHTML = `<span>${escapeHtml(formatRelativeTime(series[0].ts))} — ${escapeHtml(String(firstVal))}</span>` +
    `<span>${escapeHtml(formatRelativeTime(series[series.length - 1].ts))} — ${escapeHtml(String(lastVal))}</span>`;
  container.appendChild(labels);
}

// Storage donut chart — total space on the system drive as a single ring:
// one wedge for free space, and the rest split into what's using the used
// portion (OS / Applications / User files / Other).
const STORAGE_SEGMENTS = [
  { key: "free", label: "Free", color: "var(--muted-soft)" },
  { key: "os", label: "Operating System", color: "var(--accent)" },
  { key: "apps", label: "Applications", color: "var(--teal)" },
  { key: "user_files", label: "User files", color: "var(--warn-border)" },
  { key: "other", label: "Other", color: "var(--muted)" },
];

function renderStorageDonut(container, diskUsage) {
  container.innerHTML = "";
  if (!diskUsage || !diskUsage.total) {
    container.innerHTML = '<p class="muted">Not enough data yet — run "Disk Usage Breakdown" from the Apps &amp; Inventory tab to populate this.</p>';
    return;
  }

  const total = diskUsage.total;
  const values = { free: diskUsage.free, os: diskUsage.os, apps: diskUsage.apps, user_files: diskUsage.user_files, other: diskUsage.other };
  const gb = n => (n / (1024 ** 3));
  const pctUsed = ((total - diskUsage.free) / total) * 100;

  const size = 200, stroke = 26, r = (size - stroke) / 2, cx = size / 2, cy = size / 2;
  const circumference = 2 * Math.PI * r;
  let offset = 0;

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
  svg.classList.add("storage-donut-svg");

  const bg = document.createElementNS(svgNS, "circle");
  bg.setAttribute("cx", cx); bg.setAttribute("cy", cy); bg.setAttribute("r", r);
  bg.setAttribute("fill", "none"); bg.setAttribute("stroke", "var(--border)"); bg.setAttribute("stroke-width", stroke);
  svg.appendChild(bg);

  STORAGE_SEGMENTS.forEach(seg => {
    const value = values[seg.key] || 0;
    if (value <= 0) return;
    const fraction = value / total;
    const dash = fraction * circumference;
    const circle = document.createElementNS(svgNS, "circle");
    circle.setAttribute("cx", cx); circle.setAttribute("cy", cy); circle.setAttribute("r", r);
    circle.setAttribute("fill", "none");
    circle.setAttribute("stroke", seg.color);
    circle.setAttribute("stroke-width", stroke);
    circle.setAttribute("stroke-dasharray", `${dash} ${circumference - dash}`);
    circle.setAttribute("stroke-dashoffset", -offset);
    circle.setAttribute("transform", `rotate(-90 ${cx} ${cy})`);
    svg.appendChild(circle);
    offset += dash;
  });

  const wrap = document.createElement("div");
  wrap.className = "storage-donut";
  const ringWrap = document.createElement("div");
  ringWrap.className = "storage-donut-ring";
  ringWrap.appendChild(svg);
  const center = document.createElement("div");
  center.className = "storage-donut-center";
  center.innerHTML = `<strong>${pctUsed.toFixed(0)}%</strong><span>used</span>`;
  ringWrap.appendChild(center);
  wrap.appendChild(ringWrap);

  const legend = document.createElement("div");
  legend.className = "storage-donut-legend";
  STORAGE_SEGMENTS.forEach(seg => {
    const value = values[seg.key] || 0;
    const row = document.createElement("div");
    row.className = "storage-legend-row";
    row.innerHTML = `<span class="storage-legend-dot" style="background:${seg.color}"></span>` +
      `<span class="storage-legend-label">${escapeHtml(seg.label)}</span>` +
      `<span class="storage-legend-value">${gb(value).toFixed(1)} GB</span>`;
    legend.appendChild(row);
  });
  const totalRow = document.createElement("div");
  totalRow.className = "storage-legend-total muted";
  totalRow.textContent = `Drive ${diskUsage.drive || ""}  ·  ${gb(total).toFixed(1)} GB total`;
  legend.appendChild(totalRow);
  wrap.appendChild(legend);

  container.appendChild(wrap);
}

// Renders one of the two "days since ___" Update Compliance cards. `days`
// may be null (nothing logged yet, so there's nothing to compare against).
function renderComplianceCard(idPrefix, days, { warnAt, errorAt }) {
  const valueEl = document.getElementById(`${idPrefix}-value`);
  const cardEl = document.getElementById(`${idPrefix}-card`);
  if (days === null || days === undefined) {
    valueEl.textContent = "—";
    cardEl.style.setProperty("--score-color", "var(--muted)");
    return;
  }
  valueEl.textContent = days;
  let color = "var(--ok)";
  if (days >= errorAt) color = "var(--error)";
  else if (days >= warnAt) color = "var(--warn-border)";
  cardEl.style.setProperty("--score-color", color);
}

async function loadAnalytics() {
  const localHistory = document.getElementById("analytics-local-history");
  const remoteNote = document.getElementById("analytics-remote-note");
  if (localHistory) localHistory.hidden = !isLocalTarget();
  if (remoteNote) remoteNote.hidden = isLocalTarget();
  if (!isLocalTarget()) return;

  let data;
  try {
    const res = await fetch("/api/analytics");
    if (!res.ok) return;
    data = await res.json();
  } catch (e) {
    return;
  }

  // Health score
  const score = data.health_score.current;
  document.getElementById("health-score-value").textContent = (score === null || score === undefined) ? "—" : score;
  document.getElementById("health-score-card").style.setProperty("--score-color", scoreColor(score));
  const scoreSeries = data.health_score.history.map(h => ({ ts: h.date, value: h.score }));
  renderTrendChart(document.getElementById("health-score-chart"), scoreSeries, { color: "var(--accent)" });

  // Storage donut — total space, used vs. free, and the used-space breakdown
  renderStorageDonut(document.getElementById("storage-donut-wrap"), data.disk_usage);

  // SMART summary — latest reading per disk, from the last Disk Health check
  const smartBox = document.getElementById("smart-summary-box");
  smartBox.innerHTML = "";
  if (!data.smart_summary || data.smart_summary.length === 0) {
    smartBox.innerHTML = '<p class="muted">Run "Disk Health &amp; Space" from the Apps &amp; Inventory tab to populate this.</p>';
  } else {
    const statusIcon = { ok: "✅", warn: "⚠️", error: "❌" };
    const statusClass = { ok: "ki-success", warn: "ki-warning", error: "ki-error" };
    data.smart_summary.forEach(entry => {
      const div = document.createElement("div");
      div.className = `ki-line ${statusClass[entry.status] || "ki-item"}`;
      div.textContent = `${statusIcon[entry.status] || "•"}  ${entry.text}`;
      smartBox.appendChild(div);
    });
  }

  // Resource usage trend — CPU / RAM / disk-activity mini charts
  const resourceWrap = document.getElementById("resource-trend-chart");
  resourceWrap.innerHTML = "";
  const RESOURCE_SERIES = [
    { key: "cpu", label: "CPU", color: "var(--accent)" },
    { key: "mem", label: "Memory", color: "var(--warn-border)" },
    { key: "disk", label: "Disk", color: "var(--error)" },
  ];
  const resourceData = data.resource_trend || {};
  const hasAnyResourceData = RESOURCE_SERIES.some(s => (resourceData[s.key] || []).length > 0);
  if (!hasAnyResourceData) {
    resourceWrap.innerHTML = '<p class="muted">Not enough data yet — this fills in as scheduled scans (or manual "Resource Usage Snapshot" runs) keep running.</p>';
  } else {
    RESOURCE_SERIES.forEach(s => {
      const row = document.createElement("div");
      row.className = "trend-row";
      const label = document.createElement("div");
      label.className = "trend-row-label";
      label.textContent = s.label;
      const chart = document.createElement("div");
      row.appendChild(label);
      row.appendChild(chart);
      resourceWrap.appendChild(row);
      renderTrendChart(chart, resourceData[s.key], { color: s.color, formatValue: v => `${v}%` });
    });
  }

  // Update compliance stat cards
  const compliance = data.update_compliance || {};
  renderComplianceCard("os-update-compliance", compliance.days_since_os_update, {
    warnAt: 30, errorAt: 90,
  });
  renderComplianceCard("app-update-compliance", compliance.days_since_app_update_run, {
    warnAt: 30, errorAt: 90,
  });

  // "What changed" digest
  const digestList = document.getElementById("digest-list");
  digestList.innerHTML = "";
  if (!data.digest || data.digest.length === 0) {
    digestList.innerHTML = '<li class="muted">No changes detected in the last 7 days.</li>';
  } else {
    data.digest.forEach(d => {
      const li = document.createElement("li");
      li.innerHTML = `<strong>${escapeHtml(d.label)}:</strong> ${escapeHtml(d.summary)} <span class="muted">(${escapeHtml(formatRelativeTime(d.ts))})</span>`;
      digestList.appendChild(li);
    });
  }
}


// ---------------- Selected endpoint management ----------------
const epEsc = value => escapeHtml(value == null ? "Unknown" : String(value));
const epStatus = status => `<span class="ep-status ep-${epEsc(String(status).toLowerCase())}">${epEsc(status)}</span>`;
let endpointPolicyRows = [];
let selectedPolicyProfileId = null;
let policyProfiles = [];

const endpointPolicyMeta = {
  firewall_required: {label:"Require Windows Firewall", help:"All firewall profiles must be enabled.", group:"Protection"},
  defender_required: {label:"Require Microsoft Defender", help:"Antivirus and real-time protection must be active.", group:"Protection"},
  bitlocker_required: {label:"Require BitLocker", help:"All detected fixed volumes must be protected.", group:"Encryption"},
  secure_boot_required: {label:"Require Secure Boot", help:"Secure Boot must be enabled and available.", group:"Platform security"},
  rdp_allowed: {label:"Disable Remote Desktop", help:"Remote Desktop must remain disabled.", group:"Remote access"},
  maximum_update_age_days: {label:"Maximum Windows update age", help:"Flag devices whose latest installed update is older than this.", group:"Updates", field:"days", min:1, max:365, suffix:"days"},
  maximum_signature_age_days: {label:"Maximum Defender signature age", help:"Flag stale Defender signatures.", group:"Protection", field:"days", min:1, max:30, suffix:"days"},
  minimum_free_disk_percent: {label:"Minimum free disk space", help:"Flag fixed disks below this free-space threshold.", group:"Device health", field:"percent", min:1, max:95, suffix:"%"},
  pending_reboot: {label:"No pending restart", help:"Flag the device when Windows reports that a restart is required.", group:"Device health"}
};

async function epJson(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

// Renders an ISO-ish timestamp (e.g. "2026-07-28T14:03:00Z") as a readable
// local date/time. Falls back to the raw value if it can't be parsed so we
// never hide data behind a bad conversion.
function epFormatDate(value) {
  if (!value) return null;
  const d = new Date(value);
  if (isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
  });
}

// The BIOS/motherboard serial is frequently left at a generic placeholder
// by the OEM (e.g. "To Be Filled By O.E.M."). The backend already tries a
// chassis/baseboard fallback and reports null when nothing usable was
// found — show that clearly instead of implying a real serial exists.
function epFormatSerial(value) {
  if (!value || !String(value).trim()) return "Not provided by manufacturer";
  return value;
}

function endpointDeviceMarkup(device) {
  if (!device) return '<p class="muted">Run a scan to collect this device.</p>';
  const fields = [
    ["Hostname", device.hostname], ["Manufacturer", device.Manufacturer], ["Model", device.Model],
    ["Serial number", epFormatSerial(device.SerialNumber)], ["Windows", device.WindowsEdition || device.platform],
    ["Build", device.WindowsBuild || device.os_version], ["CPU", device.CPU || device.processor],
    ["RAM", device.TotalRAMGB != null ? `${device.TotalRAMGB} GB` : null], ["GPU", device.GPU],
    ["Signed-in user", device.CurrentUser || device.current_user], ["Domain / workgroup", device.Domain],
    ["IP address", device.IPAddress], ["MAC address", device.MACAddress],
    ["Last boot", epFormatDate(device.LastBoot)],
    ["Collected", epFormatDate(device.collected_at)]
  ];
  return fields.map(([k,v]) => `<div class="endpoint-field"><span>${epEsc(k)}</span><strong>${epEsc(v)}</strong></div>`).join("");
}

function renderEndpointDevice(device) {
  const box = document.getElementById("endpoint-device-inventory");
  if (box) box.innerHTML = endpointDeviceMarkup(device);
  if (device) document.getElementById("ep-device-name").textContent = device.hostname || "Unknown";
}

const endpointStateCache = new Map();
const epAsArray = value => Array.isArray(value) ? value : (value ? [value] : []);
const epRead = (value, ...keys) => {
  if (!value || typeof value !== "object") return null;
  for (const key of keys) if (value[key] !== undefined && value[key] !== null) return value[key];
  return null;
};
const epBool = value => value === true || value === 1 || String(value).toLowerCase() === "true" || String(value) === "1";

function setEndpointPosture(name, value, state = "unknown") {
  const valueEl = document.getElementById(`ep-${name}-state`);
  const card = document.getElementById(`ep-${name}-card`);
  if (valueEl) valueEl.textContent = value;
  if (card) card.style.setProperty("--score-color", state === "ok" ? "var(--ok)" : state === "warn" ? "var(--warn-border)" : state === "error" ? "var(--error)" : "var(--muted)");
}

function renderEndpointHealth(state) {
  if (!state) {
    ["firewall", "defender", "disk", "update", "reboot"].forEach(name => setEndpointPosture(name, "—"));
    return;
  }

  const firewall = epAsArray(state.firewall);
  const firewallOk = firewall.length > 0 && firewall.every(profile => epBool(epRead(profile, "Enabled", "enabled")));
  setEndpointPosture("firewall", firewall.length ? (firewallOk ? "Protected" : "Attention") : "Unknown", firewall.length ? (firewallOk ? "ok" : "error") : "unknown");

  const defender = state.defender;
  const defenderKnown = defender && epRead(defender, "AntivirusEnabled", "antivirus_enabled") !== null;
  const defenderOk = defenderKnown && epBool(epRead(defender, "AntivirusEnabled", "antivirus_enabled")) && epBool(epRead(defender, "RealTimeProtectionEnabled", "real_time_protection_enabled"));
  setEndpointPosture("defender", defenderKnown ? (defenderOk ? "Protected" : "Attention") : "Unknown", defenderKnown ? (defenderOk ? "ok" : "error") : "unknown");

  const diskValues = epAsArray(state.disks).map(disk => Number(epRead(disk, "FreePercent", "free_percent"))).filter(Number.isFinite);
  const lowestFree = diskValues.length ? Math.min(...diskValues) : null;
  setEndpointPosture("disk", lowestFree === null ? "Unknown" : `${lowestFree.toFixed(1)}%`, lowestFree === null ? "unknown" : lowestFree < 10 ? "error" : lowestFree < 15 ? "warn" : "ok");

  const installedRaw = epRead(state.last_update, "InstalledOn", "installed_on");
  const installed = installedRaw ? new Date(installedRaw) : null;
  const updateDays = installed && !isNaN(installed.getTime()) ? Math.max(0, Math.floor((Date.now() - installed.getTime()) / 86400000)) : null;
  setEndpointPosture("update", updateDays === null ? "Unknown" : `${updateDays}d ago`, updateDays === null ? "unknown" : updateDays >= 90 ? "error" : updateDays >= 30 ? "warn" : "ok");

  const rebootValue = epRead(state.pending_reboot, "Required", "required");
  const rebootKnown = rebootValue !== null;
  const reboot = rebootKnown && epBool(rebootValue);
  setEndpointPosture("reboot", rebootKnown ? (reboot ? "Required" : "None") : "Unknown", rebootKnown ? (reboot ? "warn" : "ok") : "unknown");
}

function renderEndpointSelectionState() {
  const inventory = document.getElementById("endpoint-device-inventory");
  const findings = document.getElementById("endpoint-findings");
  const policies = document.getElementById("endpoint-policies");
  const remediations = document.getElementById("endpoint-remediations");
  document.getElementById("ep-device-name").textContent = targetLabel();
  document.getElementById("ep-findings-count").textContent = "—";
  document.getElementById("ep-compliance").textContent = "Loading…";
  document.getElementById("ep-endpoint-status").textContent = targetOnline() ? "Online" : "Offline";
  if (findings) findings.innerHTML = '<tr><td colspan="5" class="muted">Loading the selected endpoint…</td></tr>';
  if (policies) policies.innerHTML = '<tr><td colspan="4" class="muted">Loading the selected endpoint…</td></tr>';
  if (remediations) remediations.innerHTML = '<tr><td colspan="5" class="muted">Loading the selected endpoint…</td></tr>';
  if (inventory) inventory.innerHTML = '<p class="muted">Loading hardware and identity for the selected endpoint…</p>';
  renderEndpointHealth(null);

  if (currentTarget.type === "group") {
    const members = agentsInGroup(currentTarget.name);
    const online = members.filter(agent => agent.online).length;
    document.getElementById("ep-compliance").textContent = "Multiple endpoints";
    document.getElementById("ep-findings-count").textContent = "—";
    document.getElementById("ep-endpoint-status").textContent = `${online}/${members.length} online`;
    if (inventory) inventory.innerHTML = members.length ? members.map(agent => `<div class="endpoint-field"><span>${epEsc(agent.operating_system || "Unknown OS")}</span><strong>${epEsc(agent.hostname)}</strong><small>${epEsc(agent.online ? "Online" : `Last seen ${agent.last_seen || "Unknown"}`)}</small></div>`).join("") : '<p class="muted">This group has no endpoints.</p>';
    if (findings) findings.innerHTML = '<tr><td colspan="5" class="muted">Select one endpoint to view its findings.</td></tr>';
    if (policies) policies.innerHTML = '<tr><td colspan="4" class="muted">Run Scan &amp; evaluate to execute across the online group, or select one endpoint for its compliance table.</td></tr>';
    if (remediations) remediations.innerHTML = '<tr><td colspan="5" class="muted">Select one endpoint to view its remediation history.</td></tr>';
  } else if (currentTarget.type === "agent" && !targetOnline()) {
    const agent = getAgentById(currentTarget.id);
    document.getElementById("ep-compliance").textContent = "Endpoint offline";
    if (inventory && agent) inventory.innerHTML = [
      ["Hostname", agent.hostname], ["Operating system", agent.operating_system], ["Agent version", agent.agent_version],
      ["Last controller address", agent.remote_address], ["Last seen", epFormatDate(agent.last_seen)], ["Connection", "Offline"]
    ].map(([label, value]) => `<div class="endpoint-field"><span>${epEsc(label)}</span><strong>${epEsc(value)}</strong></div>`).join("");
    if (findings) findings.innerHTML = '<tr><td colspan="5" class="muted">This endpoint is offline; current findings could not be loaded.</td></tr>';
    if (policies) policies.innerHTML = '<tr><td colspan="4" class="muted">This endpoint is offline; current compliance could not be loaded.</td></tr>';
    if (remediations) remediations.innerHTML = '<tr><td colspan="5" class="muted">This endpoint is offline; remediation history could not be loaded.</td></tr>';
  }
}

function parsePolicyConfig(row) {
  try { return typeof row.config_json === "string" ? JSON.parse(row.config_json || "{}") : (row.config_json || {}); }
  catch (_) { return {}; }
}

function renderPolicyEditor(rows) {
  endpointPolicyRows = rows || [];
  const editor = document.getElementById("endpoint-policy-editor");
  const groups = {};
  endpointPolicyRows.forEach(row => {
    const meta = endpointPolicyMeta[row.policy_key] || {label:row.policy_key.replaceAll("_"," "), help:"Local compliance rule.", group:"Other"};
    (groups[meta.group] ||= []).push({row, meta});
  });
  editor.innerHTML = Object.entries(groups).map(([group, items]) => `
    <section class="policy-group">
      <h4>${epEsc(group)}</h4>
      ${items.map(({row,meta}) => {
        const cfg = parsePolicyConfig(row);
        const threshold = meta.field ? `<label class="policy-threshold"><input type="number" min="${meta.min}" max="${meta.max}" value="${epEsc(cfg[meta.field] ?? meta.min)}" data-policy-field="${epEsc(meta.field)}"><span>${epEsc(meta.suffix)}</span></label>` : "";
        return `<div class="policy-row" data-policy-key="${epEsc(row.policy_key)}">
          <label class="policy-main">
            <input type="checkbox" class="policy-enabled" ${Number(row.enabled) ? "checked" : ""}>
            <span><strong>${epEsc(meta.label)}</strong><small>${epEsc(meta.help)}</small></span>
          </label>
          <div class="policy-controls">
            ${threshold}
            <label class="policy-severity">Severity
              <select>
                ${["low","medium","high","critical"].map(s=>`<option value="${s}" ${row.severity===s?"selected":""}>${s}</option>`).join("")}
              </select>
            </label>
          </div>
        </div>`;
      }).join("")}
    </section>`).join("");
}

function renderEndpointOverview(data) {
  const device = data.device || data.state?.device;
  const cached = endpointStateCache.get(targetKey()) || {};
  const state = data.state || cached.state || null;
  const evaluatedPolicies = (data.policies || []).filter(policy => policy && policy.status);
  const policiesForDisplay = evaluatedPolicies.length ? evaluatedPolicies : (cached.policies || []);
  renderEndpointDevice(device);
  renderEndpointHealth(state);
  document.getElementById("ep-endpoint-status").textContent = targetOnline() ? "Online" : "Offline";

  const policyTable = document.getElementById("endpoint-policies");
  if (policyTable) policyTable.innerHTML = policiesForDisplay.length ? policiesForDisplay.map(policy => `<tr>
    <td><strong>${epEsc(policy.title)}</strong></td><td>${epStatus(policy.severity)}</td><td>${epStatus(policy.status)}</td><td>${epEsc(policy.details)}</td>
  </tr>`).join("") : '<tr><td colspan="4" class="muted">Run Scan &amp; evaluate to collect compliance for this endpoint.</td></tr>';
  const compliant = policiesForDisplay.filter(policy => policy.status === "compliant").length;
  document.getElementById("ep-compliance").textContent = policiesForDisplay.length ? `${compliant} of ${policiesForDisplay.length} compliant` : "Run a scan";

  const findings = data.findings || [];
  const open = findings.filter(f => f.status === "Open" || f.status === "Acknowledged");
  document.getElementById("ep-findings-count").textContent = String(open.length);

  const tbody = document.getElementById("endpoint-findings");
  tbody.innerHTML = open.length ? open.map(f => `<tr>
    <td>${epStatus(f.severity)}</td><td><strong>${epEsc(f.title)}</strong><div class="muted">${epEsc(f.details)}</div></td>
    <td>${epStatus(f.status)}</td><td>${epEsc(f.last_seen)}</td><td>
      ${isLocalTarget() ? `<button class="btn small" onclick="setEndpointFinding(${Number(f.id)},'Acknowledged')">Acknowledge</button>
      <button class="btn small" onclick="setEndpointFinding(${Number(f.id)},'Ignored')">Ignore</button>` : '<span class="muted">Endpoint record</span>'}
    </td></tr>`).join("") : '<tr><td colspan="5" class="muted">No findings recorded.</td></tr>';

  const rem = document.getElementById("endpoint-remediations");
  rem.innerHTML = (data.remediations || []).length ? data.remediations.map(r => `<tr>
    <td>${epEsc(r.action_key)}</td><td>${epStatus(r.result || "running")}</td><td>${epEsc(r.started_at)}</td>
    <td>${epEsc(r.exit_code)}</td><td>${r.reboot_required ? "Required" : "No"}</td></tr>`).join("")
    : '<tr><td colspan="5" class="muted">No remediation actions have run.</td></tr>';

  // Keep the controller endpoint's group row synchronized only with its own
  // scan, while the dashboard's findings queue follows whichever individual
  // endpoint is selected. This avoids showing localhost data for a remote.
  const fleetFindings = document.getElementById("rmm-open-findings");
  const findingsScope = document.getElementById("rmm-findings-scope");
  const attention = document.getElementById("rmm-attention-queue");
  if (fleetFindings) fleetFindings.textContent = String(open.length);
  if (findingsScope) findingsScope.textContent = targetLabel();
  if (attention) attention.innerHTML = open.length
    ? open.slice(0,4).map(f => `<div class="priority-finding">${epStatus(f.severity)}<div><strong>${epEsc(f.title)}</strong><p>${epEsc(f.details)}</p></div></div>`).join("")
    : `<p class="ki-success">${epEsc(targetLabel())} has no open policy findings.</p>`;
  if (isLocalTarget()) {
    if (data.device) {
      localDeviceInfo.hostname = data.device.hostname || data.device.computer_name || localDeviceInfo.hostname;
      localDeviceInfo.os = [data.device.os_caption || data.device.os, data.device.os_version].filter(Boolean).join(" · ") || localDeviceInfo.os;
    }
    localDeviceInfo.compliance = document.getElementById("ep-compliance").textContent;
  }
  renderFleetDashboard();
}

async function loadEndpointOverview() {
  const requestedTarget = targetKey();
  try {
    let data = null;
    if (isLocalTarget()) {
      data = await epJson("/api/endpoint/overview");
    } else if (currentTarget.type === "agent" && targetOnline()) {
      const [{ command, error }] = await runOnTarget("endpoint_report", "endpoint_report");
      if (error || command.status !== "completed") throw new Error(error || command.error || "The endpoint did not respond.");
      const report = command.result?.data || {};
      data = { state: report.state, device: report.state?.device, findings: report.findings, policies: report.policies, remediations: report.remediations };
      endpointStateCache.set(requestedTarget, { state: report.state, policies: report.policies || [] });
    } else {
      renderEndpointSelectionState();
    }
    if (requestedTarget !== targetKey()) return;
    if (data) renderEndpointOverview(data);
    const scripts = await epJson("/api/endpoint/scripts");
    if (requestedTarget !== targetKey()) return;
    document.getElementById("endpoint-scripts").innerHTML = scripts.map(s => `<button class="tile remediation-tile" data-search-key="${epEsc(s.key)}" data-search-label="${epEsc(s.label || s.key.replaceAll("_"," "))}" onclick="runEndpointAction('${epEsc(s.key)}')">
      <span class="tile-icon remediation-icon" aria-hidden="true">›</span>
      <span class="remediation-copy"><strong>${epEsc(s.label || s.key.replaceAll("_"," "))}</strong><small>${epEsc(s.description)}</small>
      <span class="remediation-meta">${s.requires_admin ? "Administrator required" : "Standard user"}${s.reboot_possible ? " · Restart may be required" : ""}</span></span>
    </button>`).join("");
    refreshEndpointSearchResults();
    ensureEndpointSearchCatalogs();
  } catch (err) {
    if (requestedTarget !== targetKey()) return;
    renderEndpointSelectionState();
    appendKeyInfoSection("Endpoint management", `Error: ${err.message}`);
  }
}

const endpointSearchInput = document.getElementById("endpoint-action-search");
const endpointSearchResults = document.getElementById("endpoint-search-results");
const endpointSearchStatus = document.getElementById("endpoint-search-status");
const endpointSearchClear = document.getElementById("endpoint-search-clear");
let endpointSearchMatches = [];
let endpointSearchActiveIndex = -1;

async function ensureEndpointSearchCatalogs() {
  await Promise.allSettled([loadGetCatalog(), loadSetCatalog()]);
  refreshEndpointSearchResults();
}

function endpointButtonLabel(button) {
  const preferred = button.dataset.searchLabel || button.querySelector("[data-search-title], strong")?.textContent;
  if (preferred) return preferred.replace(/\s+/g, " ").trim();

  // Plain tiles keep their title as a text node beside an icon. Work from a
  // clone so descriptions, categories, metadata, and visual hints can never
  // leak into the result title when a feature has no explicit search label.
  const titleOnly = button.cloneNode(true);
  titleOnly.querySelectorAll("svg, small, .tile-icon, .tile-settings-hint, .remediation-meta, .get-result-category").forEach(node => node.remove());
  return (titleOnly.textContent || "").replace(/\s+/g, " ").trim();
}

function isEndpointSearchFeatureButton(button) {
  if (button.matches(".endpoint-search-clear, .get-category-chip, .policy-profile-delete")) return false;
  if (button.closest(".endpoint-search-results, .get-category-filters, .endpoint-tabs, tbody")) return false;
  return true;
}

function collectEndpointSearchItems() {
  const items = [];
  const seen = new Set();

  const addItem = item => {
    // A rendered GET/SET tile and its API catalog entry are the same
    // destination. Deduplicate those by their stable catalog key rather than
    // their visible text; the catalog entry is added first and carries the
    // more useful location (for example, "SET · Security").
    const targetKey = item.catalogKey || item.target?.dataset?.searchKey || item.target?.dataset?.setKey || item.target?.dataset?.run || item.target?.dataset?.settings;
    const key = targetKey
      ? `control:${item.view}:${String(targetKey).toLowerCase()}`
      : item.target?.id
        ? `element:${item.view}:${item.target.id.toLowerCase()}`
        : `label:${item.view}:${item.label.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push(item);
  };

  // Index the API catalogs themselves. The global search must not depend on
  // whether a hidden tab has rendered its tiles, or on the GET/SET tab's
  // current category and text filters.
  (getCatalogItems || []).forEach(item => addItem({
    label: item.label,
    section: `GET · ${item.category}`,
    view: "get",
    catalogKey: item.key,
    target: findEndpointCatalogTarget("get", item.key),
    searchText: `${item.label} ${item.description} ${item.category} ${item.key} get`.replace(/\s+/g, " ").toLowerCase()
  }));
  (setCatalogItems || []).forEach(item => addItem({
    label: item.label,
    section: `SET · ${item.category}`,
    view: "set",
    catalogKey: item.key,
    target: findEndpointCatalogTarget("set", item.key),
    searchText: `${item.label} ${item.description} ${item.category} ${item.key} set`.replace(/\s+/g, " ").toLowerCase()
  }));

  document.querySelectorAll("#tab-endpoint > .panel-title-row button, #tab-endpoint .endpoint-view button").forEach(button => {
    if (!isEndpointSearchFeatureButton(button)) return;
    const label = endpointButtonLabel(button);
    if (!label) return;
    const panel = button.closest(".endpoint-view");
    const view = panel?.dataset.endpointPanel || "overview";
    const tab = document.querySelector(`.endpoint-tab[data-endpoint-view="${view}"]`);
    const section = tab ? tab.textContent.trim() : "Endpoint Management";
    const catalogKey = view === "get" ? button.dataset.run : view === "set" ? button.dataset.setKey : null;
    addItem({
      label,
      section,
      view,
      catalogKey,
      target: button,
      searchText: `${label} ${button.textContent} ${section} ${view}`.replace(/\s+/g, " ").toLowerCase()
    });
  });

  return items;
}

function findEndpointCatalogTarget(view, key) {
  const selector = view === "get" ? "#get-results-list [data-run]" : "#set-results-list [data-set-key]";
  return [...document.querySelectorAll(selector)].find(button =>
    (view === "get" ? button.dataset.run : button.dataset.setKey) === key
  ) || null;
}

function endpointSearchScore(item, query) {
  const label = item.label.toLowerCase();
  const section = item.section.toLowerCase();
  if (label === query) return 0;
  if (label.startsWith(query)) return 1;
  if (label.includes(query)) return 2;
  if (section.startsWith(query)) return 3;
  if (section.includes(query)) return 4;
  return 5;
}

function setEndpointSearchActive(index) {
  const buttons = [...endpointSearchResults.querySelectorAll(".endpoint-search-result")];
  if (!buttons.length) {
    endpointSearchActiveIndex = -1;
    return;
  }
  endpointSearchActiveIndex = (index + buttons.length) % buttons.length;
  buttons.forEach((button, buttonIndex) => {
    const active = buttonIndex === endpointSearchActiveIndex;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });
  buttons[endpointSearchActiveIndex].scrollIntoView?.({block: "nearest"});
}

function closeEndpointSearchResults() {
  endpointSearchResults.hidden = true;
  endpointSearchInput.setAttribute("aria-expanded", "false");
  endpointSearchActiveIndex = -1;
}

function refreshEndpointSearchResults() {
  if (!endpointSearchInput) return;
  const query = endpointSearchInput.value.trim().toLowerCase();
  endpointSearchClear.hidden = !query;
  if (!query) {
    endpointSearchStatus.textContent = "";
    endpointSearchResults.innerHTML = "";
    closeEndpointSearchResults();
    return;
  }

  const terms = query.split(/\s+/).filter(Boolean);
  endpointSearchMatches = collectEndpointSearchItems()
    .filter(item => terms.every(term => item.searchText.includes(term)))
    .sort((a, b) => endpointSearchScore(a, query) - endpointSearchScore(b, query) || a.label.localeCompare(b.label))
    .slice(0, 12);

  endpointSearchStatus.textContent = endpointSearchMatches.length
    ? `${endpointSearchMatches.length} matching ${endpointSearchMatches.length === 1 ? "result" : "results"}`
    : "No matching features";
  endpointSearchResults.innerHTML = endpointSearchMatches.length
    ? endpointSearchMatches.map((item, index) => `<button aria-selected="false" class="endpoint-search-result" data-search-index="${index}" role="option" type="button"><span>${epEsc(item.label)}</span><small>${epEsc(item.section)}</small></button>`).join("")
    : '<p class="endpoint-search-empty muted">Try a feature name such as “pending reboot”, “disk health”, “updates”, or “scan”.</p>';
  endpointSearchResults.hidden = false;
  endpointSearchInput.setAttribute("aria-expanded", "true");
  endpointSearchActiveIndex = -1;
}

async function openEndpointSearchItem(item) {
  if (!item) return;
  const tab = document.querySelector(`.endpoint-tab[data-endpoint-view="${item.view}"]`);
  const panel = document.querySelector(`.endpoint-view[data-endpoint-panel="${item.view}"]`);
  tab?.click();

  // A catalog result may currently be hidden by the GET/SET tab's own
  // filters. Wait for the catalog, reset that local view, and render the
  // destination before trying to scroll or highlight it.
  if (item.catalogKey && item.view === "get") {
    await loadGetCatalog();
    getCatalogActiveCategory = "All";
    getSearchInput.value = "";
    renderGetCategoryFilters();
    renderGetResults();
  } else if (item.catalogKey && item.view === "set") {
    await loadSetCatalog();
    setCatalogActiveCategory = "All";
    setSearchInput.value = "";
    renderSetCategoryFilters();
    renderSetResults();
  }
  endpointSearchInput.value = "";
  endpointSearchClear.hidden = true;
  endpointSearchStatus.textContent = `Opened ${item.label} in ${item.section}.`;
  closeEndpointSearchResults();

  // Two frames let the formerly hidden panel become measurable and ensure
  // dynamically rebuilt GET/SET tiles have completed layout.
  await new Promise(resolve => window.requestAnimationFrame(resolve));
  await new Promise(resolve => window.requestAnimationFrame(resolve));
  const target = item.catalogKey ? findEndpointCatalogTarget(item.view, item.catalogKey) : item.target;
  const destination = target || panel;
  if (target) {
    target.classList.add("endpoint-search-target");
    target.focus?.({preventScroll: true});
  } else {
    tab?.focus?.({preventScroll: true});
  }
  destination?.scrollIntoView?.({behavior: "smooth", block: target ? "center" : "start"});
  if (target) window.setTimeout(() => target.classList.remove("endpoint-search-target"), 2400);
}

endpointSearchInput?.addEventListener("input", () => {
  refreshEndpointSearchResults();
  if (!getCatalogItems || !setCatalogItems) ensureEndpointSearchCatalogs();
});
endpointSearchInput?.addEventListener("focus", () => {
  if (endpointSearchInput.value.trim()) refreshEndpointSearchResults();
});
endpointSearchInput?.addEventListener("keydown", event => {
  if (event.key === "ArrowDown") {
    event.preventDefault();
    setEndpointSearchActive(endpointSearchActiveIndex + 1);
  } else if (event.key === "ArrowUp") {
    event.preventDefault();
    setEndpointSearchActive(endpointSearchActiveIndex - 1);
  } else if (event.key === "Enter" && endpointSearchMatches.length) {
    event.preventDefault();
    openEndpointSearchItem(endpointSearchMatches[endpointSearchActiveIndex < 0 ? 0 : endpointSearchActiveIndex]);
  } else if (event.key === "Escape") {
    closeEndpointSearchResults();
  }
});
endpointSearchResults?.addEventListener("click", event => {
  const result = event.target.closest("[data-search-index]");
  if (result) openEndpointSearchItem(endpointSearchMatches[Number(result.dataset.searchIndex)]);
});
endpointSearchClear?.addEventListener("click", () => {
  endpointSearchInput.value = "";
  refreshEndpointSearchResults();
  endpointSearchInput.focus();
});
document.addEventListener("click", event => {
  if (!event.target.closest(".endpoint-command-search")) closeEndpointSearchResults();
});


function renderPolicyProfiles(data) {
  policyProfiles = data.profiles || [];
  if (!selectedPolicyProfileId) selectedPolicyProfileId = data.assigned_profile_id || (policyProfiles[0] && policyProfiles[0].id);
  const list = document.getElementById("policy-profile-list");
  const select = document.getElementById("policy-assignment-select");
  if (list) {
    list.innerHTML = policyProfiles.length ? policyProfiles.map(profile => `
      <div class="policy-profile-card ${Number(profile.id) === Number(selectedPolicyProfileId) ? "active" : ""}" data-profile-id="${Number(profile.id)}" role="button" tabindex="0">
        <strong>${epEsc(profile.name)}</strong>
        <small>${Number(profile.id) === Number(data.assigned_profile_id) ? "Assigned to local computer" : "Reusable policy"}</small>
        <button class="policy-profile-delete" type="button" data-delete-profile-id="${Number(profile.id)}" title="Delete this policy" aria-label="Delete ${epEsc(profile.name)}">✕</button>
      </div>`).join("") : '<p class="muted">No policies yet — create one to get started.</p>';
    list.querySelectorAll("[data-profile-id]").forEach(card => {
      card.addEventListener("click", () => {
        selectedPolicyProfileId = Number(card.dataset.profileId);
        const selected = policyProfiles.find(p => Number(p.id) === selectedPolicyProfileId);
        document.getElementById("policy-editor-title").textContent = selected ? selected.name : "Policy";
        renderPolicyEditor(selected ? selected.rules : []);
        renderPolicyProfiles({profiles: policyProfiles, assigned_profile_id: data.assigned_profile_id});
      });
    });
    list.querySelectorAll("[data-delete-profile-id]").forEach(btn => {
      btn.addEventListener("click", event => {
        event.stopPropagation();
        deletePolicyProfile(Number(btn.dataset.deleteProfileId), data.assigned_profile_id);
      });
    });
  }
  if (select) {
    select.innerHTML = policyProfiles.map(profile =>
      `<option value="${Number(profile.id)}" ${Number(profile.id) === Number(data.assigned_profile_id) ? "selected" : ""}>${epEsc(profile.name)}</option>`
    ).join("");
  }
  const selected = policyProfiles.find(p => Number(p.id) === Number(selectedPolicyProfileId));
  if (selected) {
    document.getElementById("policy-editor-title").textContent = selected.name;
    renderPolicyEditor(selected.rules || []);
  } else {
    document.getElementById("policy-editor-title").textContent = "No policy selected";
    renderPolicyEditor([]);
  }
}

async function deletePolicyProfile(profileId, assignedProfileId) {
  const profile = policyProfiles.find(p => Number(p.id) === profileId);
  const name = profile ? profile.name : "this policy";
  const warning = Number(profileId) === Number(assignedProfileId)
    ? `"${name}" is currently assigned to the local computer. Deleting it will unassign it — no policy will be enforced until you assign another one. Delete anyway?`
    : `Delete policy "${name}"? This cannot be undone.`;
  if (!window.confirm(warning)) return;
  try {
    await epJson(`/api/policy-profiles/${profileId}`, { method: "DELETE" });
    if (Number(selectedPolicyProfileId) === profileId) selectedPolicyProfileId = null;
    await loadPolicyProfiles();
    appendKeyInfoSection("Policies", `Deleted policy "${name}".`);
  } catch (err) {
    appendKeyInfoSection("Policies", `Error: ${err.message}`);
  }
}

async function loadPolicyProfiles() {
  try {
    renderPolicyProfiles(await epJson("/api/policy-profiles"));
  } catch (err) {
    appendKeyInfoSection("Policies", `Error: ${err.message}`);
  }
}

async function createPolicyProfile() {
  const name = window.prompt("Policy name");
  if (!name || !name.trim()) return;
  try {
    const created = await epJson("/api/policy-profiles", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({name: name.trim()})
    });
    selectedPolicyProfileId = created.id;
    await loadPolicyProfiles();
    appendKeyInfoSection("Policies", `Created policy "${created.name}".`);
  } catch (err) {
    appendKeyInfoSection("Policies", `Error: ${err.message}`);
  }
}

async function assignDevicePolicy() {
  const select = document.getElementById("policy-assignment-select");
  if (!select || !select.value) return;
  try {
    await epJson("/api/device-policy-assignment", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({profile_id: Number(select.value)})
    });
    appendKeyInfoSection("Policies", "Policy assigned to the local endpoint. Run a compliance scan to evaluate it.");
    await loadPolicyProfiles();
    await loadEndpointOverview();
  } catch (err) {
    appendKeyInfoSection("Policies", `Error: ${err.message}`);
  }
}

async function saveEndpointPolicies() {
  const button = document.getElementById("endpoint-save-policies");
  if (!selectedPolicyProfileId) return;
  button.disabled = true; button.textContent = "Saving…";
  try {
    const rules = [...document.querySelectorAll(".policy-row")].map(el => {
      const original = endpointPolicyRows.find(p => p.policy_key === el.dataset.policyKey) || {};
      const config = parsePolicyConfig(original);
      const field = el.querySelector("[data-policy-field]");
      if (field) config[field.dataset.policyField] = Number(field.value);
      return {
        policy_key: el.dataset.policyKey,
        enabled: el.querySelector(".policy-enabled").checked ? 1 : 0,
        severity: el.querySelector("select").value,
        config_json: JSON.stringify(config)
      };
    });
    await epJson(`/api/policy-profiles/${selectedPolicyProfileId}`, {
      method:"PUT", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({rules})
    });
    appendKeyInfoSection("Policies", "Policy profile saved. Assigned devices use the updated rules.");
    await loadPolicyProfiles();
    await loadEndpointOverview();
  } catch (err) {
    appendKeyInfoSection("Policies", `Error: ${err.message}`);
  } finally {
    button.disabled = false; button.textContent = "Save policy";
  }
}

async function runEndpointScan() {
  const btn = document.getElementById("endpoint-scan");
  btn.disabled = true; btn.textContent = "Scanning…";
  try {
    if (isLocalTarget()) {
      const data = await epJson("/api/endpoint/scan", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"});
      const rows = data.policies || [];
      endpointStateCache.set(targetKey(), { state: data.state, policies: rows });
      document.getElementById("endpoint-policies").innerHTML = rows.length ? rows.map(p => `<tr>
        <td><strong>${epEsc(p.title)}</strong></td><td>${epStatus(p.severity)}</td><td>${epStatus(p.status)}</td><td>${epEsc(p.details)}</td>
      </tr>`).join("") : '<tr><td colspan="4" class="muted">No policies are enabled. Configure them in Policies.</td></tr>';
      const compliant = rows.filter(p => p.status === "compliant").length;
      document.getElementById("ep-compliance").textContent = rows.length ? `${compliant} of ${rows.length} compliant` : "No policies enabled";
      renderEndpointDevice(data.state && data.state.device);
      appendKeyInfoSection("Endpoint compliance", rows.length ? `${compliant} of ${rows.length} enabled policies compliant.` : "No policies are enabled.");
      await loadEndpointOverview();
      // The scan just fed fresh defender/disk/update-age readings into the
      // action log (see _log_endpoint_scan_health on the backend) — refresh
      // the Health Score and Update Compliance cards so they reflect it now,
      // rather than waiting for a scheduled scan or a manual tab switch.
      await loadAnalytics();
      return;
    }
    if (currentTarget.type !== "agent") {
      // Groups have more than one device, so there's no single compliance
      // card to update here — a full scan still runs on every online
      // member and its raw results land in Key Info per endpoint.
      const results = await runOnTarget("endpoint_scan", "endpoint_scan");
      reportRemoteResults("Endpoint scan", results);
      return;
    }
    const [{ command, error }] = await runOnTarget("endpoint_scan", "endpoint_scan");
    if (error || command.status !== "completed") { appendKeyInfoSection("Endpoint scan", `Error: ${error || command.error || "Scan failed."}`); return; }
    const rows = command.result?.data?.policies || [];
    endpointStateCache.set(targetKey(), { state: command.result?.data?.state, policies: rows });
    document.getElementById("endpoint-policies").innerHTML = rows.length ? rows.map(p => `<tr>
      <td><strong>${epEsc(p.title)}</strong></td><td>${epStatus(p.severity)}</td><td>${epStatus(p.status)}</td><td>${epEsc(p.details)}</td>
    </tr>`).join("") : '<tr><td colspan="4" class="muted">No policies are enabled on this endpoint.</td></tr>';
    const compliant = rows.filter(p => p.status === "compliant").length;
    document.getElementById("ep-compliance").textContent = rows.length ? `${compliant} of ${rows.length} compliant` : "No policies enabled";
    renderEndpointDevice(command.result?.data?.state?.device);
    appendKeyInfoSection("Endpoint compliance", rows.length ? `${compliant} of ${rows.length} enabled policies compliant on ${targetLabel()}.` : "No policies are enabled.");
    await loadEndpointOverview();
  } catch (err) {
    appendKeyInfoSection("Endpoint scan", `Error: ${err.message}`);
  } finally {
    btn.disabled = false; btn.textContent = "Scan & evaluate";
  }
}

async function setEndpointFinding(id, status) {
  await epJson(`/api/endpoint/findings/${id}`, {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({status})});
  loadEndpointOverview();
}

async function runEndpointAction(actionKey) {
  if (!confirm(`Run approved action "${actionKey.replaceAll("_"," ")}" on ${targetLabel()}?`)) return;
  if (isLocalTarget()) {
    try {
      const data = await epJson("/api/endpoint/remediate", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action_key:actionKey})});
      appendKeyInfoSection(`Remediation: ${actionKey}`, data.output || `Finished with ${data.result}.`);
      await loadEndpointOverview();
    } catch (err) {
      appendKeyInfoSection("Remediation", `Error: ${err.message}`);
    }
    return;
  }
  try {
    const results = await runOnTarget("remediation", actionKey);
    reportRemoteResults(`Remediation: ${actionKey}`, results);
    if (currentTarget.type === "agent") await loadEndpointOverview();
  } catch (err) {
    appendKeyInfoSection("Remediation", `Error: ${err.message}`);
  }
}

async function runResponseAction(actionKey, payload = {}) {
  if (currentTarget.type === "group" && ["terminate_process", "lock_session", "logoff_session"].includes(actionKey)) {
    alert("Select one endpoint for process or session response actions."); return;
  }
  if (!confirm(`Run ${actionKey.replaceAll("_", " ")} on ${targetLabel()}?`)) return;
  startRun(`Response: ${actionKey}`);
  try {
    if (isLocalTarget()) {
      const result = await epJson("/api/endpoint/respond", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action_key: actionKey, payload }) });
      appendKeyInfoSection(`Response: ${actionKey}`, result.output, result.data || { status: result.status, detail: result.output });
    } else {
      const results = await runOnTarget("response_action", actionKey, payload);
      reportRemoteResults(`Response: ${actionKey}`, results);
    }
    if (actionKey === "rotate_local_admin_password") loadCredentials();
  } catch (err) { appendKeyInfoSection(`Response: ${actionKey}`, `[Error] ${err.message}`); }
}

document.getElementById("response-terminate-process")?.addEventListener("click", () => {
  const rawPid = document.getElementById("response-process-pid").value; const name = document.getElementById("response-process-name").value.trim();
  const payload = { expected_name: name || null }; if (rawPid !== "") payload.pid = Number(rawPid);
  if ((!Number.isInteger(payload.pid) || payload.pid <= 4) && !name) { alert("Enter a PID greater than 4, an exact process name, or both."); return; }
  runResponseAction("terminate_process", payload);
});
function sessionPayload() { const value = document.getElementById("response-session-id").value; return value === "" ? {} : { session_id: Number(value) }; }
document.getElementById("response-lock-session")?.addEventListener("click", () => runResponseAction("lock_session", sessionPayload()));
document.getElementById("response-logoff-session")?.addEventListener("click", () => runResponseAction("logoff_session", sessionPayload()));
document.getElementById("response-rotate-password")?.addEventListener("click", () => runResponseAction("rotate_local_admin_password", { username: document.getElementById("response-admin-username").value.trim() }));

async function loadCuratedPackages() {
  const list = document.getElementById("catalog-package-list"); if (!list) return;
  try {
    const data = await epJson("/api/curated-packages"); const packages = data.packages || [];
    list.innerHTML = packages.length ? packages.map(item => `<div class="catalog-package-row"><span><strong>${epEsc(item.name)}</strong><small>${epEsc(item.winget_id)}</small></span><div class="button-row"><button class="btn small accent" data-install-package="${item.id}">Install on target</button><button class="btn small" data-delete-package="${item.id}">Remove</button></div></div>`).join("") : '<p class="muted">No packages approved yet.</p>';
    list.querySelectorAll("[data-install-package]").forEach(button => button.addEventListener("click", () => runResponseAction("install_catalog_app", { catalog_id: Number(button.dataset.installPackage) })));
    list.querySelectorAll("[data-delete-package]").forEach(button => button.addEventListener("click", async () => {
      if (!confirm("Remove this application from the approved catalog?")) return;
      await epJson(`/api/curated-packages/${button.dataset.deletePackage}`, { method: "DELETE" }); await loadCuratedPackages();
    }));
  } catch (err) { list.innerHTML = `<p class="ki-error">${epEsc(err.message)}</p>`; }
}
document.getElementById("catalog-add")?.addEventListener("click", async () => {
  const name = document.getElementById("catalog-package-name").value.trim(); const winget_id = document.getElementById("catalog-winget-id").value.trim();
  try { await epJson("/api/curated-packages", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, winget_id }) }); document.getElementById("catalog-package-name").value = ""; document.getElementById("catalog-winget-id").value = ""; await loadCuratedPackages(); }
  catch (err) { alert(err.message); }
});

document.querySelectorAll(".endpoint-tab").forEach(tab => tab.addEventListener("click", () => {
  document.querySelectorAll(".endpoint-tab").forEach(x => x.classList.toggle("active", x === tab));
  document.querySelectorAll(".endpoint-view").forEach(x => x.classList.toggle("active", x.dataset.endpointPanel === tab.dataset.endpointView));
  if (tab.dataset.endpointView === "analytics") loadAnalytics();
  if (tab.dataset.endpointView === "get") loadGetCatalog();
  if (tab.dataset.endpointView === "set") loadSetCatalog();
  if (tab.dataset.endpointView === "remediation") loadCuratedPackages();
}));

document.getElementById("endpoint-save-policies").addEventListener("click", saveEndpointPolicies);
document.getElementById("endpoint-scan").addEventListener("click", runEndpointScan);
document.getElementById("policy-create-profile")?.addEventListener("click", createPolicyProfile);
document.getElementById("policy-assign-device")?.addEventListener("click", assignDevicePolicy);
document.getElementById("endpoint-accounts-load").addEventListener("click", async () => {
  startRun("Load Account Audit");
  if (!isLocalTarget()) {
    try {
      const [accounts, administrators] = await Promise.all([
        runOnTarget("check", "local_accounts_audit"),
        runOnTarget("check", "local_admins")
      ]);
      reportRemoteResults("Local accounts", accounts);
      reportRemoteResults("Local administrators", administrators);
    } catch (err) {
      appendKeyInfoSection("Account Audit", "", { status: "error", detail: `Error: ${err.message}` });
    }
    return;
  }
  try {
    const data = await epJson("/api/endpoint/accounts");
    const accounts = Array.isArray(data.accounts) ? data.accounts : (data.accounts ? [data.accounts] : []);
    const admins = Array.isArray(data.administrators) ? data.administrators : (data.administrators ? [data.administrators] : []);
    const items = [];
    if (accounts.length) {
      accounts.forEach(a => items.push({
        text: `Local user: ${a.Name} — ${a.Enabled ? "Enabled" : "Disabled"} · Password required: ${a.PasswordRequired} · Last logon: ${a.LastLogon || "Never"}`,
        status: a.Enabled ? "info" : "warn",
      }));
    } else {
      items.push({ text: "No local user accounts found.", status: "warn" });
    }
    if (admins.length) {
      admins.forEach(a => items.push({
        text: `Administrator: ${a.Name} (${a.ObjectClass}, ${a.PrincipalSource})`,
        status: "info",
      }));
    } else {
      items.push({ text: "No administrator accounts found.", status: "warn" });
    }
    appendKeyInfoSection("Account Audit", "", { items });
  } catch (err) {
    appendKeyInfoSection("Account Audit", "", { status: "error", detail: `Error: ${err.message}` });
  }
});

// ---------------- GET tab: searchable catalog of every read-only pull ----------------
// Fetches the backend's GET_CATALOG (one entry per read-only SIMPLE_ACTIONS key),
// renders it as a filterable/searchable tile list, and reuses the existing
// runAction()/appendKeyInfoSection() pipeline so results land in Key Info exactly
// like every other tile in the app.

let getCatalogItems = null;
let getCatalogLoadPromise = null;
let getCatalogActiveCategory = "All";
const getSearchInput = document.getElementById("get-search-input");
const getSearchClear = document.getElementById("get-search-clear");
const getSearchStatus = document.getElementById("get-search-status");
const getResultsList = document.getElementById("get-results-list");
const getCategoryFilters = document.getElementById("get-category-filters");

async function loadGetCatalog() {
  if (getCatalogItems) { renderGetResults(); return; }
  if (getCatalogLoadPromise) return getCatalogLoadPromise;
  getCatalogLoadPromise = (async () => {
    try {
      getCatalogItems = await epJson("/api/endpoint/get-catalog");
      renderGetCategoryFilters();
      renderGetResults();
    } catch (err) {
      getResultsList.innerHTML = `<p class="ki-error">Could not load the catalog: ${epEsc(err.message)}</p>`;
    } finally {
      getCatalogLoadPromise = null;
    }
  })();
  return getCatalogLoadPromise;
}

function renderGetCategoryFilters() {
  const categories = ["All", ...new Set(getCatalogItems.map(i => i.category))];
  getCategoryFilters.innerHTML = categories.map(cat =>
    `<button class="get-category-chip${cat === getCatalogActiveCategory ? " active" : ""}" data-category="${epEsc(cat)}" type="button">${epEsc(cat)}</button>`
  ).join("");
  getCategoryFilters.querySelectorAll(".get-category-chip").forEach(chip => {
    chip.addEventListener("click", () => {
      getCatalogActiveCategory = chip.dataset.category;
      getCategoryFilters.querySelectorAll(".get-category-chip").forEach(c => c.classList.toggle("active", c === chip));
      renderGetResults();
    });
  });
}

function renderGetResults() {
  if (!getCatalogItems) return;
  const query = (getSearchInput?.value || "").trim().toLowerCase();
  getSearchClear.hidden = !query;

  let matches = getCatalogItems.filter(item => getCatalogActiveCategory === "All" || item.category === getCatalogActiveCategory);
  if (query) {
    matches = matches.filter(item =>
      item.label.toLowerCase().includes(query) ||
      item.category.toLowerCase().includes(query) ||
      item.description.toLowerCase().includes(query) ||
      item.key.toLowerCase().includes(query)
    );
  }

  getSearchStatus.textContent = query
    ? `${matches.length} matching ${matches.length === 1 ? "result" : "results"}`
    : `${matches.length} data point${matches.length === 1 ? "" : "s"} available`;

  getResultsList.innerHTML = matches.length
    ? matches.map(item => `<button class="get-result-tile" role="option" data-run="${epEsc(item.key)}" data-search-label="${epEsc(item.label)}" type="button">
        <span class="get-result-main"><strong>${epEsc(item.label)}</strong><small>${epEsc(item.description)}</small></span>
        <span class="get-result-category">${epEsc(item.category)}</span>
      </button>`).join("")
    : `<p class="muted">No matching data points. Try a different search term.</p>`;

  // These tiles use the same [data-run] convention as every other tile in
  // the app, but they're injected after the page's initial `[data-run]`
  // wiring pass ran — so wire them explicitly, right here, instead.
  getResultsList.querySelectorAll("[data-run]").forEach(btn => {
    btn.addEventListener("click", () => runAction(btn.dataset.run, btn.dataset.searchLabel || btn.textContent.trim()));
  });
}

getSearchInput?.addEventListener("input", renderGetResults);
getSearchClear?.addEventListener("click", () => {
  getSearchInput.value = "";
  renderGetResults();
  getSearchInput.focus();
});

// ---------------------------------------------------------------------------
// SET catalog — the write-action counterpart to the GET catalog above.
// Same fetch/search/category-filter shape, but each entry is one of two
// kinds instead of a single data-run pull:
//   "action" -> a one-shot REMEDIATIONS command; dispatched through the
//               existing runEndpointAction(), which already confirms and
//               posts to /api/endpoint/remediate.
//   "panel"  -> a multi-field SETTINGS_PANELS dialog; dispatched through
//               the existing openSettingsPanel(), which opens the same
//               modal used elsewhere in the app.
// Nothing here runs without the confirm dialog or the modal's own Apply
// button — browsing the SET tab never changes anything by itself.
// ---------------------------------------------------------------------------

let setCatalogItems = null;
let setCatalogLoadPromise = null;
let setCatalogActiveCategory = "All";
const setSearchInput = document.getElementById("set-search-input");
const setSearchClear = document.getElementById("set-search-clear");
const setSearchStatus = document.getElementById("set-search-status");
const setResultsList = document.getElementById("set-results-list");
const setCategoryFilters = document.getElementById("set-category-filters");

async function loadSetCatalog() {
  if (setCatalogItems) { renderSetResults(); return; }
  if (setCatalogLoadPromise) return setCatalogLoadPromise;
  setCatalogLoadPromise = (async () => {
    try {
      setCatalogItems = await epJson("/api/endpoint/set-catalog");
      renderSetCategoryFilters();
      renderSetResults();
    } catch (err) {
      setResultsList.innerHTML = `<p class="ki-error">Could not load the catalog: ${epEsc(err.message)}</p>`;
    } finally {
      setCatalogLoadPromise = null;
    }
  })();
  return setCatalogLoadPromise;
}

function renderSetCategoryFilters() {
  const categories = ["All", ...new Set(setCatalogItems.map(i => i.category))];
  setCategoryFilters.innerHTML = categories.map(cat =>
    `<button class="get-category-chip${cat === setCatalogActiveCategory ? " active" : ""}" data-category="${epEsc(cat)}" type="button">${epEsc(cat)}</button>`
  ).join("");
  setCategoryFilters.querySelectorAll(".get-category-chip").forEach(chip => {
    chip.addEventListener("click", () => {
      setCatalogActiveCategory = chip.dataset.category;
      setCategoryFilters.querySelectorAll(".get-category-chip").forEach(c => c.classList.toggle("active", c === chip));
      renderSetResults();
    });
  });
}

function renderSetResults() {
  if (!setCatalogItems) return;
  const query = (setSearchInput?.value || "").trim().toLowerCase();
  setSearchClear.hidden = !query;

  let matches = setCatalogItems.filter(item => setCatalogActiveCategory === "All" || item.category === setCatalogActiveCategory);
  if (query) {
    matches = matches.filter(item =>
      item.label.toLowerCase().includes(query) ||
      item.category.toLowerCase().includes(query) ||
      item.description.toLowerCase().includes(query) ||
      item.key.toLowerCase().includes(query)
    );
  }

  setSearchStatus.textContent = query
    ? `${matches.length} matching ${matches.length === 1 ? "result" : "results"}`
    : `${matches.length} action${matches.length === 1 ? "" : "s"} available`;

  setResultsList.innerHTML = matches.length
    ? matches.map(item => `<button class="get-result-tile${item.risk === "caution" ? " tile-caution" : ""}" role="option" data-set-key="${epEsc(item.key)}" data-set-kind="${epEsc(item.kind)}" data-search-label="${epEsc(item.label)}" type="button">
        <span class="get-result-main"><strong>${epEsc(item.label)}</strong><small>${epEsc(item.description)}${item.reboot ? " Restart may be required." : ""}</small></span>
        <span class="get-result-category">${epEsc(item.category)}</span>
      </button>`).join("")
    : `<p class="muted">No matching actions. Try a different search term.</p>`;

  setResultsList.querySelectorAll("[data-set-key]").forEach(btn => {
    btn.addEventListener("click", () => {
      const item = setCatalogItems.find(i => i.key === btn.dataset.setKey);
      const kind = btn.dataset.setKind;
      if (kind === "panel") {
        openSettingsPanel(btn.dataset.setKey);
      } else if (kind === "action") {
        runEndpointAction(btn.dataset.setKey);
      } else if (kind === "simple") {
        if (item?.confirm && !window.confirm(item.confirm)) return;
        runAction(btn.dataset.setKey, item ? item.label : btn.dataset.setKey);
      } else if (kind === "link") {
        openWindowsUpdateSettings();
      }
    });
  });
}

setSearchInput?.addEventListener("input", renderSetResults);
setSearchClear?.addEventListener("click", () => {
  setSearchInput.value = "";
  renderSetResults();
  setSearchInput.focus();
});
