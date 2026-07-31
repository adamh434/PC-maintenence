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

function startRun(label) {
  clearKeyInfo();
  kiPlaceholderRow(`Running: ${label}…`);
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

// ---------------- Tabs ----------------
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "analytics") loadAnalytics();
    if (btn.dataset.tab === "endpoint") loadEndpointOverview();
  });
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
  startRun(label);
  const res = await fetch(`/api/run/${action}`, { method: "POST" });
  if (!res.ok) { appendKeyInfoSection(label, `[Error] Could not start "${action}".`); return; }
  const data = await res.json();
  pollJob(data.job_id, (job) => appendKeyInfoSection(label, job.output, job.extra));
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
    note: "Automatic snapshots run via a dedicated scheduled task, independent of the main Automatic Scans schedule — useful for a closer-together CPU/RAM/disk trend line on the Analytics tab.",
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

  if (values.status) {
    const info = document.createElement("p");
    info.className = "muted";
    info.style.marginTop = "0";
    info.textContent = `Current service status: ${values.status}`;
    settingsPanelBody.appendChild(info);
  }

  def.fields.forEach(field => {
    settingsPanelBody.appendChild(renderSettingsField(field, values[field.key]));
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
  settingsPanelBody.innerHTML = '<p class="muted">Loading current settings…</p>';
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
}

function openSettingsPanel(panelKey) {
  const def = SETTINGS_PANEL_DEFS[panelKey];
  if (!def) return;
  settingsPanelCurrentKey = panelKey;
  settingsPanelTitle.textContent = def.title;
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
  settingsPanelStatus.textContent = "Applying…";
  settingsPanelStatus.className = "muted";
  try {
    const res = await fetch(`/api/settings-panel/${panelKey}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    const def = SETTINGS_PANEL_DEFS[panelKey];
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

async function runDashboard() {
  const cardNames = ["os_updates", "app_updates", "defender", "disk"];
  cardNames.forEach(name => setCard(name, "pending", "Checking…"));
  startRun("Dashboard refresh");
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

document.getElementById("refresh-dashboard").addEventListener("click", runDashboard);

function openManagedEndpoint() {
  const endpointTab = document.querySelector('.tab-btn[data-tab="endpoint"]');
  if (endpointTab) endpointTab.click();
}

document.getElementById("dashboard-open-endpoint")?.addEventListener("click", openManagedEndpoint);
document.getElementById("dashboard-manage-device")?.addEventListener("click", openManagedEndpoint);

window.addEventListener("DOMContentLoaded", () => {
  runDashboard();
  loadActivity();
  loadEndpointOverview();
  loadPolicyProfiles();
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

// The proactive background watcher (see app.py's background_watcher_loop)
// can log a new Recent Activity entry — and fire a native toast — at any
// moment, independent of anything clicked in this tab. A light periodic
// refresh is what surfaces that here too, instead of requiring a manual
// click to notice it happened.
setInterval(loadActivity, 30000);

// ---------------- Apps & Inventory ----------------
// The installed-apps list renders straight into the Key Info panel (rather
// than a separate list elsewhere on the page): load it, click an app there
// to select it, then use the uninstall button that appears alongside it.
let installedApps = [];
let selectedAppIndex = null;

document.getElementById("load-apps").addEventListener("click", async () => {
  startRun("Load Installed Apps List");
  const res = await fetch("/api/apps/list", { method: "POST" });
  const data = await res.json();
  pollJob(data.job_id, (job) => {
    renderAppsKeyInfo((job.extra && job.extra.apps) || []);
  });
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
  if (!window.confirm(`Uninstall '${app.name}'?`)) return;

  const btn = document.getElementById("ki-uninstall-selected");
  if (btn) btn.disabled = true;

  const statusRow = kiAppendRow("Uninstall App", "info", `Uninstalling ${app.name}…`);
  kiScrollToBottom();

  const res = await fetch("/api/apps/uninstall", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: app.name, id: app.id }),
  });
  const data = await res.json();
  pollJob(data.job_id, (job) => {
    const ok = job.status === "done";
    statusRow.querySelector(".key-info-details").textContent = ok
      ? `Uninstalled ${app.name}.`
      : `Failed to uninstall ${app.name} — see full console for details.`;
    const badge = kiStatusBadge(ok ? "ok" : "error");
    const statusCell = statusRow.children[2];
    statusCell.innerHTML = "";
    statusCell.appendChild(badge);

    if (ok) {
      installedApps.splice(selectedAppIndex, 1);
    }
    selectedAppIndex = null;

    const list = document.getElementById("ki-apps-panel-row")?.querySelector(".ki-apps-list");
    const countEl = document.getElementById("ki-apps-panel-row")?.querySelector(".ki-apps-count");
    if (list) buildAppRows(list);
    if (countEl) countEl.textContent = `${installedApps.length} apps loaded — click one below to select it`;
    const uninstallBtnAgain = document.getElementById("ki-uninstall-selected");
    if (uninstallBtnAgain) uninstallBtnAgain.disabled = true;

    kiScrollToBottom();
    loadActivity();
  });
}

document.getElementById("export-inventory").addEventListener("click", () => {
  window.location.href = "/api/apps/export.csv";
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


// ---------------- Local endpoint management ----------------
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
    ["User", device.current_user], ["Domain / workgroup", device.Domain],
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
  renderEndpointDevice(data.device);
  const findings = data.findings || [];
  const open = findings.filter(f => f.status === "Open" || f.status === "Acknowledged");
  document.getElementById("ep-findings-count").textContent = String(open.length);
  document.getElementById("ep-baseline-name").textContent = data.baseline ? `${data.baseline.name} · ${data.baseline.created_at}` : "None";

  const tbody = document.getElementById("endpoint-findings");
  tbody.innerHTML = open.length ? open.map(f => `<tr>
    <td>${epStatus(f.severity)}</td><td><strong>${epEsc(f.title)}</strong><div class="muted">${epEsc(f.details)}</div></td>
    <td>${epStatus(f.status)}</td><td>${epEsc(f.last_seen)}</td><td>
      <button class="btn small" onclick="setEndpointFinding(${Number(f.id)},'Acknowledged')">Acknowledge</button>
      <button class="btn small" onclick="setEndpointFinding(${Number(f.id)},'Ignored')">Ignore</button>
    </td></tr>`).join("") : '<tr><td colspan="5" class="muted">No findings recorded.</td></tr>';

  const rem = document.getElementById("endpoint-remediations");
  rem.innerHTML = (data.remediations || []).length ? data.remediations.map(r => `<tr>
    <td>${epEsc(r.action_key)}</td><td>${epStatus(r.result || "running")}</td><td>${epEsc(r.started_at)}</td>
    <td>${epEsc(r.exit_code)}</td><td>${r.reboot_required ? "Required" : "No"}</td></tr>`).join("")
    : '<tr><td colspan="5" class="muted">No remediation actions have run.</td></tr>';

  // Keep the fleet dashboard synchronized with the selected local endpoint.
  const fleetName = document.getElementById("rmm-device-name");
  const fleetOs = document.getElementById("rmm-device-os");
  const fleetFindings = document.getElementById("rmm-open-findings");
  const fleetCompliance = document.getElementById("rmm-compliance");
  const attention = document.getElementById("rmm-attention-queue");
  if (fleetName && data.device) fleetName.textContent = data.device.hostname || data.device.computer_name || "Local computer";
  if (fleetOs && data.device) fleetOs.textContent = [data.device.os_caption || data.device.os, data.device.os_version].filter(Boolean).join(" · ") || "Windows endpoint";
  if (fleetFindings) fleetFindings.textContent = String(open.length);
  if (fleetCompliance) fleetCompliance.textContent = document.getElementById("ep-compliance").textContent;
  if (attention) attention.innerHTML = open.length
    ? open.slice(0,4).map(f => `<div class="priority-finding">${epStatus(f.severity)}<div><strong>${epEsc(f.title)}</strong><p>${epEsc(f.details)}</p></div></div>`).join("")
    : '<p class="ki-success">No endpoints currently require attention.</p>';
}

async function loadEndpointOverview() {
  try {
    const data = await epJson("/api/endpoint/overview");
    renderEndpointOverview(data);
    const scripts = await epJson("/api/endpoint/scripts");
    document.getElementById("endpoint-scripts").innerHTML = scripts.map(s => `<button class="tile remediation-tile" onclick="runEndpointAction('${epEsc(s.key)}')">
      <span class="tile-icon remediation-icon" aria-hidden="true">›</span>
      <span class="remediation-copy"><strong>${epEsc(s.key.replaceAll("_"," "))}</strong><small>${epEsc(s.description)}</small>
      <span class="remediation-meta">${s.requires_admin ? "Administrator required" : "Standard user"}${s.reboot_possible ? " · Restart may be required" : ""}</span></span>
    </button>`).join("");
    refreshEndpointSearchResults();
    // GET/SET tiles are otherwise only built the first time their tab is
    // clicked (loadGetCatalog/loadSetCatalog), so until then their buttons
    // don't exist in the DOM and the command search can't find them. Load
    // both catalogs up front so everything is searchable immediately.
    loadGetCatalog().then(refreshEndpointSearchResults);
    loadSetCatalog().then(refreshEndpointSearchResults);
  } catch (err) {
    appendKeyInfoSection("Endpoint management", `Error: ${err.message}`);
  }
}

const endpointSearchInput = document.getElementById("endpoint-action-search");
const endpointSearchResults = document.getElementById("endpoint-search-results");
const endpointSearchStatus = document.getElementById("endpoint-search-status");
const endpointSearchClear = document.getElementById("endpoint-search-clear");
let endpointSearchMatches = [];
let endpointSearchActiveIndex = -1;

function endpointButtonLabel(button) {
  const preferred = button.dataset.searchLabel || button.querySelector(".remediation-copy strong")?.textContent;
  return (preferred || button.textContent || "").replace(/\s+/g, " ").trim();
}

function collectEndpointSearchItems() {
  const items = [];
  const seen = new Set();

  document.querySelectorAll("#tab-endpoint > .panel-title-row button, #tab-endpoint .endpoint-view button").forEach(button => {
    if (button.id === "endpoint-search-clear" || button.closest(".endpoint-search-results")) return;
    const label = endpointButtonLabel(button);
    if (!label) return;
    const panel = button.closest(".endpoint-view");
    const view = panel?.dataset.endpointPanel || "overview";
    const tab = document.querySelector(`.endpoint-tab[data-endpoint-view="${view}"]`);
    const section = tab ? tab.textContent.trim() : "Endpoint Management";
    const key = `action:${view}:${label.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({
      label,
      section,
      view,
      target: button,
      searchText: `${label} ${button.textContent} ${section} ${view}`.replace(/\s+/g, " ").toLowerCase()
    });
  });

  return items;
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
    : "No matching tools or sections";
  endpointSearchResults.innerHTML = endpointSearchMatches.length
    ? endpointSearchMatches.map((item, index) => `<button aria-selected="false" class="endpoint-search-result" data-search-index="${index}" role="option" type="button"><span>${epEsc(item.label)}</span><small>${epEsc(item.section)}</small></button>`).join("")
    : '<p class="endpoint-search-empty muted">Try a section or action name such as “security”, “disk”, “updates”, or “scan”.</p>';
  endpointSearchResults.hidden = false;
  endpointSearchInput.setAttribute("aria-expanded", "true");
  endpointSearchActiveIndex = -1;
}

function openEndpointSearchItem(item) {
  if (!item) return;
  const tab = document.querySelector(`.endpoint-tab[data-endpoint-view="${item.view}"]`);
  const panel = document.querySelector(`.endpoint-view[data-endpoint-panel="${item.view}"]`);
  tab?.click();
  endpointSearchInput.value = "";
  endpointSearchClear.hidden = true;
  endpointSearchStatus.textContent = `Opened ${item.label} in ${item.section}.`;
  closeEndpointSearchResults();

  window.requestAnimationFrame(() => {
    const destination = item.target || panel;
    destination?.scrollIntoView?.({behavior: "smooth", block: item.target ? "center" : "start"});
    if (item.target) {
      item.target.focus?.({preventScroll: true});
      item.target.classList.add("endpoint-search-target");
      window.setTimeout(() => item.target?.classList.remove("endpoint-search-target"), 1700);
    } else {
      tab?.focus?.({preventScroll: true});
    }
  });
}

endpointSearchInput?.addEventListener("input", refreshEndpointSearchResults);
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
    const data = await epJson("/api/endpoint/scan", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"});
    const rows = data.policies || [];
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
  if (!confirm(`Run approved action "${actionKey.replaceAll("_"," ")}" on this PC?`)) return;
  try {
    const data = await epJson("/api/endpoint/remediate", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action_key:actionKey})});
    appendKeyInfoSection(`Remediation: ${actionKey}`, data.output || `Finished with ${data.result}.`);
    await loadEndpointOverview();
  } catch (err) {
    appendKeyInfoSection("Remediation", `Error: ${err.message}`);
  }
}

document.querySelectorAll(".endpoint-tab").forEach(tab => tab.addEventListener("click", () => {
  document.querySelectorAll(".endpoint-tab").forEach(x => x.classList.toggle("active", x === tab));
  document.querySelectorAll(".endpoint-view").forEach(x => x.classList.toggle("active", x.dataset.endpointPanel === tab.dataset.endpointView));
  if (tab.dataset.endpointView === "analytics") loadAnalytics();
  if (tab.dataset.endpointView === "get") loadGetCatalog();
  if (tab.dataset.endpointView === "set") loadSetCatalog();
}));

document.getElementById("endpoint-save-policies").addEventListener("click", saveEndpointPolicies);
document.getElementById("endpoint-scan").addEventListener("click", runEndpointScan);
document.getElementById("policy-create-profile")?.addEventListener("click", createPolicyProfile);
document.getElementById("policy-assign-device")?.addEventListener("click", assignDevicePolicy);
document.getElementById("endpoint-baseline").addEventListener("click", async () => {
  const name = prompt("Baseline name", "Local baseline") || "Local baseline";
  try {
    const data = await epJson("/api/endpoint/baseline", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name})});
    appendKeyInfoSection("Baseline", `Created "${data.name}".`); loadEndpointOverview();
  } catch (err) { appendKeyInfoSection("Baseline", `Error: ${err.message}`); }
});
document.getElementById("endpoint-drift").addEventListener("click", async () => {
  const box=document.getElementById("endpoint-drift-results"); box.innerHTML='<p class="muted">Comparing current state…</p>';
  try {
    const data=await epJson("/api/endpoint/drift");
    box.innerHTML=data.changes.length ? data.changes.map(c=>`<div class="drift-item"><strong>${epEsc(c.category)}</strong><details><summary>View before / after</summary><pre>${epEsc(JSON.stringify({before:c.before,after:c.after},null,2))}</pre></details></div>`).join("")
      : '<p class="ki-success">No tracked configuration drift detected.</p>';
  } catch(err) { box.innerHTML=`<p class="ki-error">${epEsc(err.message)}</p>`; }
});
document.getElementById("endpoint-accounts-load").addEventListener("click", async () => {
  startRun("Load Account Audit");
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
let getCatalogActiveCategory = "All";
const getSearchInput = document.getElementById("get-search-input");
const getSearchClear = document.getElementById("get-search-clear");
const getSearchStatus = document.getElementById("get-search-status");
const getResultsList = document.getElementById("get-results-list");
const getCategoryFilters = document.getElementById("get-category-filters");

async function loadGetCatalog() {
  if (getCatalogItems) { renderGetResults(); return; }
  try {
    getCatalogItems = await epJson("/api/endpoint/get-catalog");
    renderGetCategoryFilters();
    renderGetResults();
  } catch (err) {
    getResultsList.innerHTML = `<p class="ki-error">Could not load the catalog: ${epEsc(err.message)}</p>`;
  }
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
let setCatalogActiveCategory = "All";
const setSearchInput = document.getElementById("set-search-input");
const setSearchClear = document.getElementById("set-search-clear");
const setSearchStatus = document.getElementById("set-search-status");
const setResultsList = document.getElementById("set-results-list");
const setCategoryFilters = document.getElementById("set-category-filters");

async function loadSetCatalog() {
  if (setCatalogItems) { renderSetResults(); return; }
  try {
    setCatalogItems = await epJson("/api/endpoint/set-catalog");
    renderSetCategoryFilters();
    renderSetResults();
  } catch (err) {
    setResultsList.innerHTML = `<p class="ki-error">Could not load the catalog: ${epEsc(err.message)}</p>`;
  }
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
    ? matches.map(item => `<button class="get-result-tile${item.risk === "caution" ? " tile-caution" : ""}" role="option" data-set-key="${epEsc(item.key)}" data-set-kind="${epEsc(item.kind)}" type="button">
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
