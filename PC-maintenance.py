"""
PC Maintenance Dashboard
-------------------------
A single-machine "endpoint management lite" tool for Windows. Tabs for
Dashboard / Updates / Apps & Inventory / Security / Scheduling & Settings,
all built on the Python standard library (Tkinter) plus PowerShell/winget
commands that already ship with Windows 10/11.

Requirements:
  - Windows 10/11
  - Python 3.8+ (python.org, check "Add to PATH" during install)
  - winget (Microsoft Store "App Installer" if it's somehow missing)
  - Run "as Administrator" for full results on: Defender scan, BitLocker,
    local admin audit, and the detailed OS update scan.

Run it:
    python pc_maintenance_gui.py

Silent/background mode (used by the built-in scheduler):
    python pc_maintenance_gui.py --silent
    -> runs all checks with no window, writes a log file, and (if enabled
       in Settings) shows a Windows toast notification with the summary.

Everything here only reads information or triggers well-known Windows/
winget commands. Nothing installs or changes anything unless you click an
"Update" / "Uninstall" button, and those still ask for confirmation.
"""

import csv
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
from datetime import datetime

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog

# ---------------------------------------------------------------------------
# Paths / settings persistence
# ---------------------------------------------------------------------------

APP_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(APP_DIR, "logs")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")

DEFAULT_SETTINGS = {
    "notifications_enabled": True,
    "disk_threshold_percent": 15,
    "schedule_frequency": "Disabled",   # Disabled / Daily / Weekly
    "schedule_time": "09:00",
}


def load_settings():
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r") as f:
                data = json.load(f)
            merged = DEFAULT_SETTINGS.copy()
            merged.update(data)
            return merged
        except Exception:
            pass
    return DEFAULT_SETTINGS.copy()


def save_settings(settings):
    os.makedirs(APP_DIR, exist_ok=True)
    with open(SETTINGS_FILE, "w") as f:
        json.dump(settings, f, indent=2)


# ---------------------------------------------------------------------------
# Toast notifications (uses the Windows-native toast API, no extra modules)
# ---------------------------------------------------------------------------

def send_toast_notification(title, message):
    ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$textNodes = $template.GetElementsByTagName('text')
$textNodes.Item(0).AppendChild($template.CreateTextNode('{title}')) > $null
$textNodes.Item(1).AppendChild($template.CreateTextNode('{message}')) > $null
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('PC Maintenance Dashboard').Show($toast)
"""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        pass  # Notifications are best-effort; never crash a scan over this.


# ---------------------------------------------------------------------------
# Shared command helpers (used by both silent mode and the GUI)
# ---------------------------------------------------------------------------

def run_capture(cmd, timeout=120):
    """Run a shell command and return combined stdout+stderr as text."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return (result.stdout or "") + (result.stderr or "")
    except Exception as e:
        return f"[Error running command] {e}"


def check_os_updates():
    ps = (
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$r = $s.CreateUpdateSearcher().Search('IsInstalled=0'); "
        "if ($r.Updates.Count -eq 0) { Write-Host 'No pending OS updates found.' } "
        "else { $r.Updates | ForEach-Object { Write-Host ('- ' + $_.Title) } }"
    )
    return run_capture(f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{ps}"', timeout=180)


def check_app_updates():
    return run_capture("winget upgrade --accept-source-agreements", timeout=90)


def check_defender_status():
    ps = (
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, "
        "RealTimeProtectionEnabled, AntivirusSignatureLastUpdated | Format-List"
    )
    return run_capture(f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{ps}"')


def check_firewall_status():
    return run_capture("netsh advfirewall show allprofiles state")


def check_bitlocker_status():
    ps = "Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, ProtectionStatus | Format-Table -AutoSize"
    return run_capture(f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{ps}"')


def check_disk_space(threshold_percent):
    lines = []
    status = "ok"
    drives = [f"{d}:\\" for d in "CDEFGH" if os.path.exists(f"{d}:\\")]
    for drive in drives:
        try:
            total, used, free = shutil.disk_usage(drive)
            pct_free = (free / total) * 100
            lines.append(f"{drive}  {pct_free:.1f}% free  ({free // (1024**3)} GB free of {total // (1024**3)} GB)")
            if pct_free < threshold_percent:
                status = "warn"
        except Exception:
            continue
    return status, "\n".join(lines) if lines else "No fixed drives detected."


# ---------------------------------------------------------------------------
# Silent / scheduled mode
# ---------------------------------------------------------------------------

def run_silent_scan():
    os.makedirs(LOGS_DIR, exist_ok=True)
    settings = load_settings()
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_path = os.path.join(LOGS_DIR, f"scan_{timestamp}.log")

    warnings = []
    lines = [f"PC Maintenance Dashboard - Silent Scan - {datetime.now()}\n"]

    os_updates = check_os_updates()
    lines.append("=== OS Updates ===\n" + os_updates)
    if "No pending OS updates found." not in os_updates:
        warnings.append("OS updates pending")

    app_updates = check_app_updates()
    lines.append("\n=== App Updates (winget) ===\n" + app_updates)
    if re.search(r"\d+\s+upgrades? available", app_updates) or " Upgrade Available" in app_updates:
        warnings.append("App updates available")

    defender = check_defender_status()
    lines.append("\n=== Defender Status ===\n" + defender)
    if "RealTimeProtectionEnabled" in defender and "True" not in defender.split("RealTimeProtectionEnabled")[1][:20]:
        warnings.append("Real-time protection may be off")

    disk_status, disk_report = check_disk_space(settings["disk_threshold_percent"])
    lines.append("\n=== Disk Space ===\n" + disk_report)
    if disk_status == "warn":
        warnings.append("Low disk space on one or more drives")

    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    summary = "All checks look good." if not warnings else "; ".join(warnings)
    if settings.get("notifications_enabled", True):
        send_toast_notification("PC Maintenance Dashboard", summary)

    print(summary)


# ---------------------------------------------------------------------------
# GUI - color palette / style constants
# ---------------------------------------------------------------------------

BG = "#eef1f6"          # app background
CARD_BG = "#ffffff"     # card / panel background
BORDER = "#dfe3ea"      # neutral card border
TEXT = "#1f2430"        # primary text
MUTED = "#6b7280"       # secondary text
ACCENT = "#2f6fed"      # primary accent (buttons, active tab)
ACCENT_DARK = "#1f56c9"
ACCENT_DISABLED = "#a9c1f5"

STATUS_COLORS = {
    "ok": "#1a7f37",
    "warn": "#9a6700",
    "error": "#cf222e",
    "pending": MUTED,
}
STATUS_BORDER = {
    "ok": "#1a7f37",
    "warn": "#c88f1f",
    "error": "#cf222e",
    "pending": BORDER,
}

FONT_FAMILY = "Segoe UI"

# Fixed height for the tab area. Without this, the window resizes every
# time you switch tabs (a tab with fewer buttons is "shorter" than one
# with more), which reads as the window shrinking/jumping. Pinning the
# height to fit the tallest tab makes switching tabs perfectly stable.
# Lower this if you'd rather have some resizing back in exchange for a
# more compact window.
NOTEBOOK_HEIGHT = 560

# Icon + color used for each category of message in the Key Info panel.
KEYINFO_STYLES = {
    "header": ("📌", "#2f6fed"),
    "error": ("❌", "#cf222e"),
    "warning": ("⚠️", "#9a6700"),
    "success": ("✅", "#1a7f37"),
}


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class PCMaintenanceApp:
    def __init__(self, root):
        self.root = root
        self.root.title("PC Maintenance Dashboard")
        self.root.geometry("1040x920")
        self.root.minsize(940, 780)
        self.root.configure(bg=BG)

        self.settings = load_settings()
        self.output_queue = queue.Queue()
        self.dashboard_cards = {}
        self._checks_remaining = 0

        # Installed-apps state: populated by "Load Installed Apps List" and
        # rendered as selectable lines directly inside the Key Info panel
        # (no separate listbox section). (name, winget_id) tuples.
        self.installed_apps = []
        self.selected_app_index = None
        self.uninstall_selected_btn = None

        self._build_style()
        self._build_header()
        self._build_notebook()
        self._build_output_area()
        self._poll_queue()

        # Auto-run the dashboard checks shortly after launch, once the
        # window has finished drawing.
        self.root.after(400, self.run_all_checks)

    # ---------- styling ----------

    def _build_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure(".", background=BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("SectionTitle.TLabel", background=BG, foreground=TEXT,
                         font=(FONT_FAMILY, 12, "bold"))

        style.configure("Card.TFrame", background=CARD_BG)
        style.configure("Card.TLabel", background=CARD_BG, foreground=TEXT)

        style.configure("Header.TFrame", background=ACCENT)
        style.configure("HeaderTitle.TLabel", background=ACCENT, foreground="white",
                         font=(FONT_FAMILY, 16, "bold"))
        style.configure("HeaderSubtitle.TLabel", background=ACCENT, foreground="#dbe6ff",
                         font=(FONT_FAMILY, 9))

        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(4, 6, 4, 0))
        style.configure("TNotebook.Tab", background=BG, foreground=MUTED,
                         font=(FONT_FAMILY, 10), padding=(16, 10), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", CARD_BG)],
                  foreground=[("selected", ACCENT)])

        style.configure("TButton", background=CARD_BG, foreground=TEXT,
                         font=(FONT_FAMILY, 9), padding=(10, 8), borderwidth=1,
                         relief="solid", bordercolor=BORDER, focuscolor=BG)
        style.map("TButton",
                  background=[("active", "#eef2fb"), ("pressed", "#e2e8f7"), ("disabled", CARD_BG)],
                  bordercolor=[("active", ACCENT), ("pressed", ACCENT_DARK), ("!disabled", BORDER)],
                  relief=[("pressed", "sunken"), ("!pressed", "solid")])

        style.configure("Tile.TButton", background=CARD_BG, foreground=TEXT,
                         font=(FONT_FAMILY, 9), padding=(12, 10), borderwidth=1,
                         relief="solid", bordercolor=BORDER, anchor="w", focuscolor=BG)
        style.map("Tile.TButton",
                  background=[("active", "#eef2fb"), ("pressed", "#e2e8f7"), ("disabled", CARD_BG)],
                  bordercolor=[("active", ACCENT), ("pressed", ACCENT_DARK), ("!disabled", BORDER)],
                  relief=[("pressed", "sunken"), ("!pressed", "solid")])

        style.configure("Accent.TButton", background=ACCENT, foreground="white",
                         font=(FONT_FAMILY, 10, "bold"), padding=(16, 10), borderwidth=1,
                         relief="solid", bordercolor=ACCENT_DARK, focuscolor=ACCENT)
        style.map("Accent.TButton",
                  background=[("active", ACCENT_DARK), ("pressed", "#173f99"), ("disabled", ACCENT_DISABLED)],
                  bordercolor=[("active", ACCENT_DARK), ("pressed", "#173f99"), ("disabled", ACCENT_DISABLED)],
                  foreground=[("disabled", "#eef2fb")],
                  relief=[("pressed", "sunken"), ("!pressed", "solid")])

        style.configure("TCheckbutton", background=BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("Card.TCheckbutton", background=CARD_BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.map("Card.TCheckbutton", background=[("active", CARD_BG)])
        style.configure("TCombobox", padding=4)
        style.configure("Horizontal.TScale", background=BG)
        style.configure("TSeparator", background=BORDER)

    def _build_header(self):
        header = ttk.Frame(self.root, style="Header.TFrame")
        header.pack(fill="x")
        inner = ttk.Frame(header, style="Header.TFrame")
        inner.pack(fill="x", padx=20, pady=16)
        ttk.Label(inner, text="🖥️  PC Maintenance Dashboard", style="HeaderTitle.TLabel").pack(anchor="w")
        ttk.Label(inner, text="Automated health checks and maintenance tools for this PC",
                  style="HeaderSubtitle.TLabel").pack(anchor="w", pady=(2, 0))

    # ---------- shared output/log helpers ----------

    def log(self, text):
        self.output_queue.put(text)

    def _poll_queue(self):
        try:
            while True:
                line = self.output_queue.get_nowait()
                self.console_lines.append(line)
                if self.console_text is not None:
                    self.console_text.configure(state="normal")
                    self.console_text.insert("end", line + "\n")
                    self.console_text.see("end")
                    self.console_text.configure(state="disabled")
                for raw_line in (line.splitlines() or [line]):
                    classified = self._classify_line(raw_line)
                    if classified:
                        category, text = classified
                        self._append_key_info(category, text)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _classify_line(self, text):
        """Decide whether a console line is worth surfacing in the Key
        Info panel, and if so, which category it belongs to. Returns
        (category, display_text) or None to skip (leave it in the full
        console only)."""
        stripped = text.strip()
        if not stripped:
            return None

        if stripped.startswith("====="):
            return "header", stripped.strip("= ").strip()

        low = stripped.lower()

        m = re.match(r"\[finished with exit code (\d+)\]", low)
        if m:
            return ("success" if m.group(1) == "0" else "error"), stripped

        if stripped.startswith("[error]") or "error" in low or "traceback" in low:
            return "error", stripped

        if any(k in low for k in (
            "no pending os updates", "no installed package", "no applicable",
            "up to date", "exported", "opened settings", "quick scan started",
            "look good", "created", "scheduled task",
        )):
            return "success", stripped

        if any(k in low for k in (
            "warning", "pending", "upgrade available", "upgrades available",
            "not enabled", "low disk", "cancelled", "check manually", "false",
        )):
            return "warning", stripped

        return None

    def _append_key_info(self, category, text):
        icon, color = KEYINFO_STYLES.get(category, ("•", MUTED))
        self.key_info_box.configure(state="normal")
        if category == "header":
            self.key_info_box.insert("end", f"\n{icon}  {text}\n", ("header",))
        else:
            self.key_info_box.insert("end", f"   {icon}  {text}\n", (category,))
        self.key_info_box.see("end")
        self.key_info_box.configure(state="disabled")

    def clear_output(self):
        self.key_info_box.configure(state="normal")
        self.key_info_box.delete("1.0", "end")
        self.key_info_box.configure(state="disabled")
        self._clear_console_window()

    def open_console_window(self):
        """Pop out the raw, unfiltered console output in its own window."""
        if self.console_window is not None and self.console_window.winfo_exists():
            self.console_window.lift()
            self.console_window.focus_force()
            return

        win = tk.Toplevel(self.root)
        win.title("PC Maintenance Dashboard - Full Console")
        win.geometry("820x520")
        win.configure(bg=BG)
        self.console_window = win

        header_row = tk.Frame(win, bg=BG)
        header_row.pack(fill="x", padx=14, pady=(14, 6))
        tk.Label(header_row, text="🖥️  Full Console Output", bg=BG, fg=TEXT,
                 font=(FONT_FAMILY, 11, "bold")).pack(side="left")
        ttk.Button(header_row, text="Clear", command=self._clear_console_window).pack(side="right")

        self.console_text = scrolledtext.ScrolledText(
            win, wrap="word", font=("Consolas", 9), bg="#0d1117", fg="#c9d1d9",
            insertbackground="#c9d1d9", borderwidth=0, highlightthickness=0,
        )
        self.console_text.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        if self.console_lines:
            self.console_text.insert("end", "\n".join(self.console_lines) + "\n")
        self.console_text.see("end")
        self.console_text.configure(state="disabled")

        def on_close():
            self.console_window = None
            self.console_text = None
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", on_close)

    def _clear_console_window(self):
        self.console_lines = []
        if self.console_text is not None:
            self.console_text.configure(state="normal")
            self.console_text.delete("1.0", "end")
            self.console_text.configure(state="disabled")

    def set_status(self, text):
        self.status_label.config(text=f" {text}")
        busy = not text.strip().lower().startswith("ready")
        self.status_dot.config(fg=ACCENT if busy else STATUS_COLORS["ok"])

    def header(self, title):
        self.log(f"\n===== [{datetime.now().strftime('%H:%M:%S')}] {title} =====")

    def run_in_background(self, label, command):
        """Stream a command's output live into the shared log."""
        self.header(label)
        self.set_status(f"Running: {label} ...")

        def worker():
            try:
                process = subprocess.Popen(
                    command, shell=True, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                for line in process.stdout:
                    self.log(line.rstrip())
                process.wait()
                self.log(f"[Finished with exit code {process.returncode}]")
            except FileNotFoundError:
                self.log("[Error] Command not found. Is it installed and on PATH?")
            except Exception as e:
                self.log(f"[Error] {e}")
            finally:
                self.root.after(0, lambda: self.set_status("Ready."))

        threading.Thread(target=worker, daemon=True).start()

    def run_captured(self, label, func, on_complete):
        """Run a Python function (that returns text) in a thread, then callback on the main thread."""
        self.header(label)
        self.set_status(f"Running: {label} ...")

        def worker():
            output = func()
            self.log(output if isinstance(output, str) else str(output))
            self.root.after(0, lambda: on_complete(output))
            self.root.after(0, lambda: self.set_status("Ready."))

        threading.Thread(target=worker, daemon=True).start()

    # ---------- layout ----------

    def _build_notebook(self):
        # Fixed-height holder so the notebook always occupies the same
        # amount of space, regardless of which tab (and how much content)
        # is currently selected. pack_propagate(False) is what pins it.
        notebook_holder = tk.Frame(self.root, bg=BG, height=NOTEBOOK_HEIGHT)
        notebook_holder.pack(fill="x", padx=16, pady=(16, 0))
        notebook_holder.pack_propagate(False)

        self.notebook = ttk.Notebook(notebook_holder)
        self.notebook.pack(fill="both", expand=True)

        self.tab_dashboard = ttk.Frame(self.notebook, style="TFrame")
        self.tab_updates = ttk.Frame(self.notebook, style="TFrame")
        self.tab_inventory = ttk.Frame(self.notebook, style="TFrame")
        self.tab_security = ttk.Frame(self.notebook, style="TFrame")
        self.tab_settings = ttk.Frame(self.notebook, style="TFrame")

        self.notebook.add(self.tab_dashboard, text="🏠  Dashboard")
        self.notebook.add(self.tab_updates, text="⬆️  Updates")
        self.notebook.add(self.tab_inventory, text="🗂️  Apps & Inventory")
        self.notebook.add(self.tab_security, text="🛡️  Security")
        self.notebook.add(self.tab_settings, text="⚙️  Scheduling & Settings")

        self._build_dashboard_tab()
        self._build_updates_tab()
        self._build_inventory_tab()
        self._build_security_tab()
        self._build_settings_tab()

    def _build_output_area(self):
        # Full, unfiltered command output is always kept in memory and
        # can be viewed in its own window via "View Full Console".
        self.console_lines = []
        self.console_window = None
        self.console_text = None

        outer = ttk.Frame(self.root, style="TFrame")
        outer.pack(fill="both", expand=True, padx=16, pady=(12, 8))

        card = tk.Frame(outer, bg=CARD_BG, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True)

        header_row = tk.Frame(card, bg=CARD_BG)
        header_row.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(header_row, text="📋  Key Info", bg=CARD_BG, fg=TEXT,
                 font=(FONT_FAMILY, 10, "bold")).pack(side="left")
        tk.Label(header_row, text="only the important lines - warnings, errors, results",
                 bg=CARD_BG, fg=MUTED, font=(FONT_FAMILY, 8)).pack(side="left", padx=(10, 0))
        ttk.Button(header_row, text="View Full Console", command=self.open_console_window).pack(side="right")
        ttk.Button(header_row, text="Clear", command=self.clear_output).pack(side="right", padx=(0, 8))
        self.uninstall_selected_btn = ttk.Button(
            header_row, text="Uninstall Selected App", command=self.uninstall_selected_app,
            state="disabled",
        )
        self.uninstall_selected_btn.pack(side="right", padx=(0, 8))

        self.key_info_box = tk.Text(
            card, wrap="word", font=(FONT_FAMILY, 10), bg=CARD_BG, fg=TEXT,
            insertbackground=TEXT, height=14, borderwidth=0, highlightthickness=0,
            padx=14, pady=6, spacing1=1, spacing3=6, cursor="arrow",
        )
        self.key_info_box.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.key_info_box.tag_configure("header", foreground=ACCENT, font=(FONT_FAMILY, 10, "bold"),
                                         spacing1=12)
        self.key_info_box.tag_configure("error", foreground=STATUS_COLORS["error"])
        self.key_info_box.tag_configure("warning", foreground=STATUS_COLORS["warn"])
        self.key_info_box.tag_configure("success", foreground=STATUS_COLORS["ok"])
        self.key_info_box.configure(state="disabled")

        bottom_frame = ttk.Frame(self.root, style="TFrame")
        bottom_frame.pack(fill="x", padx=16, pady=(0, 14))
        self.status_dot = tk.Label(bottom_frame, text="●", bg=BG, fg=STATUS_COLORS["ok"],
                                    font=(FONT_FAMILY, 10))
        self.status_dot.pack(side="left")
        self.status_label = ttk.Label(bottom_frame, text=" Ready.", style="Muted.TLabel")
        self.status_label.pack(side="left")

    def _grid_buttons(self, parent, buttons, columns=2):
        card = tk.Frame(parent, bg=CARD_BG, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x", padx=4, pady=10)
        inner = ttk.Frame(card, style="Card.TFrame")
        inner.pack(fill="both", expand=True, padx=16, pady=16)
        for i, (text, command) in enumerate(buttons):
            row, col = divmod(i, columns)
            btn = self._make_tile_button(inner, text, command)
            btn.grid(row=row, column=col, padx=8, pady=6, sticky="ew")
        for c in range(columns):
            inner.columnconfigure(c, weight=1)
        return card

    def _make_tile_button(self, parent, text, command):
        """A small card-style button: a visible border all the way around,
        and the border lights up accent-blue on hover so it's obvious
        it's clickable."""
        wrapper = tk.Frame(parent, bg=BORDER)
        inner = tk.Frame(wrapper, bg=CARD_BG)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        btn = tk.Button(
            inner, text=text, command=command, bg=CARD_BG, fg=TEXT,
            font=(FONT_FAMILY, 9), bd=0, relief="flat", padx=12, pady=10,
            activebackground="#eef2fb", activeforeground=TEXT,
            highlightthickness=0, cursor="hand2", anchor="w", justify="left",
        )
        btn.pack(fill="both", expand=True)

        def on_enter(_e):
            wrapper.config(bg=ACCENT)
            btn.config(bg="#eef2fb")

        def on_leave(_e):
            wrapper.config(bg=BORDER)
            btn.config(bg=CARD_BG)

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        return wrapper

    def _tab_title(self, parent, text):
        ttk.Label(parent, text=text, style="SectionTitle.TLabel").pack(anchor="w", padx=4, pady=(14, 0))

    # ---------- Dashboard tab ----------

    def _build_dashboard_tab(self):
        frame = self.tab_dashboard
        container = ttk.Frame(frame, style="TFrame")
        container.pack(fill="both", expand=True, padx=12, pady=16)

        top_row = ttk.Frame(container, style="TFrame")
        top_row.pack(fill="x")
        ttk.Label(top_row, text="System Health Overview", style="SectionTitle.TLabel").pack(side="left")
        self.rerun_button = ttk.Button(
            top_row, text="🔄  Re-run Checks", style="Accent.TButton", command=self.run_all_checks
        )
        self.rerun_button.pack(side="right")

        self.last_checked_label = ttk.Label(
            container, text="Checks run automatically on launch.", style="Muted.TLabel"
        )
        self.last_checked_label.pack(anchor="w", pady=(4, 16))

        grid = ttk.Frame(container, style="TFrame")
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        cards = [
            ("OS Updates", "🪟"),
            ("App Updates", "📦"),
            ("Defender Protection", "🛡️"),
            ("Disk Space", "💽"),
        ]
        for i, (name, icon) in enumerate(cards):
            row, col = divmod(i, 2)
            self.dashboard_cards[name] = self._make_status_card(grid, icon, name, row, col)

    def _make_status_card(self, parent, icon, name, row, col):
        wrapper = tk.Frame(parent, bg=BORDER)
        wrapper.grid(row=row, column=col, sticky="nsew", padx=8, pady=8)
        parent.rowconfigure(row, weight=1)

        inner = tk.Frame(wrapper, bg=CARD_BG)
        inner.pack(fill="both", expand=True, padx=2, pady=2)

        top = tk.Frame(inner, bg=CARD_BG)
        top.pack(fill="x", padx=16, pady=(14, 0))
        tk.Label(top, text=icon, bg=CARD_BG, font=(FONT_FAMILY, 15)).pack(side="left")
        tk.Label(top, text=name, bg=CARD_BG, fg=MUTED, font=(FONT_FAMILY, 9, "bold")).pack(
            side="left", padx=(8, 0)
        )

        status_label = tk.Label(inner, text="Not checked yet", bg=CARD_BG, fg=MUTED,
                                 font=(FONT_FAMILY, 13, "bold"))
        status_label.pack(anchor="w", padx=16, pady=(6, 16))

        return {"wrapper": wrapper, "status": status_label}

    def _set_dash(self, name, status, text):
        card = self.dashboard_cards[name]
        card["wrapper"].config(bg=STATUS_BORDER.get(status, BORDER))
        card["status"].config(text=text, fg=STATUS_COLORS.get(status, MUTED))

    def run_all_checks(self):
        self.header("Running all dashboard checks")
        self.rerun_button.config(state="disabled")
        self._checks_remaining = 4
        for name in self.dashboard_cards:
            self._set_dash(name, "pending", "Checking…")

        def one_done():
            self._checks_remaining -= 1
            if self._checks_remaining <= 0:
                self.rerun_button.config(state="normal")
                self.last_checked_label.config(
                    text=f"Last checked at {datetime.now().strftime('%H:%M:%S')}"
                )

        def os_done(out):
            ok = "No pending OS updates found." in out
            self._set_dash("OS Updates", "ok" if ok else "warn",
                            "Up to date" if ok else "Updates pending")
            one_done()
        self.run_captured("OS update check", check_os_updates, os_done)

        def app_done(out):
            ok = "No installed package" in out or "No applicable" in out
            self._set_dash("App Updates", "ok" if ok else "warn",
                            "Up to date" if ok else "Updates available")
            one_done()
        self.run_captured("App update check (winget)", check_app_updates, app_done)

        def defender_done(out):
            protected = "RealTimeProtectionEnabled" in out and "True" in out.split("RealTimeProtectionEnabled")[1][:20]
            self._set_dash("Defender Protection", "ok" if protected else "error",
                            "Enabled" if protected else "Check manually")
            one_done()
        self.run_captured("Defender status check", check_defender_status, defender_done)

        def disk_done(_):
            status, report = check_disk_space(self.settings["disk_threshold_percent"])
            self._set_dash("Disk Space", "ok" if status == "ok" else "warn",
                            "OK" if status == "ok" else "Low on one or more drives")
            one_done()
        self.run_captured(
            "Disk space check",
            lambda: check_disk_space(self.settings["disk_threshold_percent"])[1],
            disk_done,
        )

    # ---------- Updates tab ----------

    def _build_updates_tab(self):
        self._tab_title(self.tab_updates, "Windows & App Updates")
        buttons = [
            ("Open Windows Update Settings", self.open_windows_update_settings),
            ("Scan for OS Updates (detailed)", lambda: self.run_in_background(
                "Scanning for OS updates",
                'powershell -NoProfile -ExecutionPolicy Bypass -Command "'
                "$s = New-Object -ComObject Microsoft.Update.Session; "
                "$r = $s.CreateUpdateSearcher().Search('IsInstalled=0'); "
                "if ($r.Updates.Count -eq 0) { Write-Host 'No pending OS updates found.' } "
                "else { $r.Updates | ForEach-Object { Write-Host ('- ' + $_.Title) } }\"")),
            ("Check for App Updates (winget)", lambda: self.run_in_background(
                "Checking for app updates", "winget upgrade --accept-source-agreements")),
            ("Update All Apps (winget)", self.update_all_apps),
        ]
        self._grid_buttons(self.tab_updates, buttons)

    def open_windows_update_settings(self):
        self.header("Opening Windows Update Settings")
        subprocess.Popen("start ms-settings:windowsupdate", shell=True)
        self.log("Opened Settings > Windows Update.")

    def update_all_apps(self):
        if not messagebox.askyesno("Confirm Update", "Run 'winget upgrade --all' now? This installs updates."):
            self.log("Update all apps: cancelled by user.")
            return
        self.run_in_background(
            "Updating all apps",
            "winget upgrade --all --accept-source-agreements --accept-package-agreements",
        )

    # ---------- Apps & Inventory tab ----------

    def _build_inventory_tab(self):
        frame = self.tab_inventory
        self._tab_title(frame, "Apps & Inventory")

        top_buttons = [
            ("Load Installed Apps List", self.load_installed_apps),
            ("Export Inventory to CSV", self.export_inventory_csv),
            ("View Startup Programs", lambda: self.run_in_background(
                "Startup programs",
                'powershell -NoProfile -Command "Get-CimInstance Win32_StartupCommand | '
                'Select-Object Name, Command, Location | Format-Table -AutoSize"')),
            ("View Running Services", lambda: self.run_in_background(
                "Running services",
                'powershell -NoProfile -Command "Get-Service | Where-Object {$_.Status -eq \'Running\'} | '
                'Select-Object Name, DisplayName | Format-Table -AutoSize"')),
            ("Top Processes by CPU", lambda: self.run_in_background(
                "Top processes by CPU",
                'powershell -NoProfile -Command "Get-Process | Sort-Object CPU -Descending | '
                'Select-Object -First 20 Name, Id, CPU | Format-Table -AutoSize"')),
            ("Disk Health & Space", lambda: self.run_in_background(
                "Disk health & space",
                'powershell -NoProfile -Command "Get-Volume | Select-Object DriveLetter, FileSystemLabel, '
                'SizeRemaining, Size | Format-Table -AutoSize; Get-PhysicalDisk | Select-Object FriendlyName, '
                'HealthStatus, OperationalStatus | Format-Table -AutoSize"')),
        ]
        self._grid_buttons(frame, top_buttons)

        note = ("Installed apps load directly into the Key Info panel below - click an "
                "app there to select it, then use \"Uninstall Selected App\" in that panel's header.")
        ttk.Label(frame, text=note, wraplength=820, style="Muted.TLabel").pack(
            anchor="w", padx=4, pady=(0, 10))

    def load_installed_apps(self):
        self.header("Loading installed apps")
        self.set_status("Loading installed apps ...")

        def worker():
            output = run_capture("winget list --accept-source-agreements", timeout=60)
            self.log(output)
            apps = []
            for line in output.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("-"):
                    continue
                if "Name" in line and "Id" in line:
                    continue
                parts = re.split(r"\s{2,}", stripped)
                if parts and len(parts[0]) > 1:
                    name = parts[0]
                    app_id = parts[1] if len(parts) > 1 else None
                    apps.append((name, app_id))

            self.root.after(0, lambda: self._render_apps_in_key_info(apps))
            self.root.after(0, lambda: self.set_status("Ready."))

        threading.Thread(target=worker, daemon=True).start()

    def _render_apps_in_key_info(self, apps):
        """Show the installed-apps list as selectable lines inside the Key
        Info panel itself - no separate section, no different border, just
        more rows in the same box. Click a row to select it, then use the
        Uninstall Selected App button in the panel header."""
        self.installed_apps = apps
        self.selected_app_index = None
        if self.uninstall_selected_btn is not None:
            self.uninstall_selected_btn.config(state="disabled")

        self.key_info_box.configure(state="normal")
        self.key_info_box.insert(
            "end", f"\n📦  Installed Apps ({len(apps)}) - click one to select\n", ("header",)
        )
        for idx, (name, _app_id) in enumerate(apps):
            tag = f"app_{idx}"
            self.key_info_box.insert("end", f"   •  {name}\n", (tag,))
            self.key_info_box.tag_configure(tag, foreground=TEXT, background=CARD_BG)
            self.key_info_box.tag_bind(tag, "<Button-1>", lambda _e, i=idx: self._select_app_in_key_info(i))
            self.key_info_box.tag_bind(tag, "<Enter>", lambda _e: self.key_info_box.config(cursor="hand2"))
            self.key_info_box.tag_bind(tag, "<Leave>", lambda _e: self.key_info_box.config(cursor="arrow"))
        self.key_info_box.see("end")
        self.key_info_box.configure(state="disabled")

    def _select_app_in_key_info(self, index):
        self.key_info_box.configure(state="normal")
        if self.selected_app_index is not None:
            prev_tag = f"app_{self.selected_app_index}"
            self.key_info_box.tag_configure(prev_tag, background=CARD_BG, foreground=TEXT)
        self.selected_app_index = index
        tag = f"app_{index}"
        self.key_info_box.tag_configure(tag, background=ACCENT, foreground="white")
        self.key_info_box.configure(state="disabled")

        if self.uninstall_selected_btn is not None:
            self.uninstall_selected_btn.config(state="normal")
        name = self.installed_apps[index][0]
        self.set_status(f"Selected: {name}")

    def uninstall_selected_app(self):
        if self.selected_app_index is None or not self.installed_apps:
            messagebox.showinfo("No selection", "Click an app in the Key Info panel first.")
            return
        name, app_id = self.installed_apps[self.selected_app_index]
        if not messagebox.askyesno("Confirm Uninstall", f"Uninstall '{name}'?"):
            return
        if app_id:
            cmd = f'winget uninstall --id "{app_id}" --accept-source-agreements'
        else:
            cmd = f'winget uninstall "{name}" --accept-source-agreements'
        self.run_in_background(f"Uninstalling {name}", cmd)

    def export_inventory_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile="software_inventory.csv",
        )
        if not path:
            return
        self.header("Exporting software inventory")
        self.set_status("Exporting inventory ...")

        def worker():
            output = run_capture("winget list --accept-source-agreements", timeout=60)
            rows = []
            for line in output.splitlines():
                if not line.strip() or line.strip().startswith("-"):
                    continue
                parts = re.split(r"\s{2,}", line.strip())
                if len(parts) >= 2 and parts[0] != "Name":
                    rows.append(parts)
            try:
                with open(path, "w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(["Name", "Id", "Version", "Available", "Source"][:max(2, len(rows[0]) if rows else 2)])
                    writer.writerows(rows)
                self.log(f"Inventory exported to {path}")
            except Exception as e:
                self.log(f"[Error] Could not write CSV: {e}")
            self.root.after(0, lambda: self.set_status("Ready."))

        threading.Thread(target=worker, daemon=True).start()

    # ---------- Security tab ----------

    def _build_security_tab(self):
        self._tab_title(self.tab_security, "Security & Compliance")
        buttons = [
            ("Defender: Protection Status", lambda: self.run_in_background(
                "Defender status",
                'powershell -NoProfile -Command "Get-MpComputerStatus | Select-Object AntivirusEnabled, '
                'RealTimeProtectionEnabled, AntivirusSignatureLastUpdated | Format-List"')),
            ("Defender: Quick Scan", self.defender_quick_scan),
            ("Firewall Status (all profiles)", lambda: self.run_in_background(
                "Firewall status", "netsh advfirewall show allprofiles state")),
            ("BitLocker Status", lambda: self.run_in_background(
                "BitLocker status",
                'powershell -NoProfile -Command "Get-BitLockerVolume | Select-Object MountPoint, '
                'VolumeStatus, ProtectionStatus | Format-Table -AutoSize"')),
            ("Local Admin Account Audit", lambda: self.run_in_background(
                "Local admin accounts",
                'powershell -NoProfile -Command "Get-LocalGroupMember -Group \'Administrators\' | '
                'Select-Object Name, ObjectClass | Format-Table -AutoSize"')),
        ]
        self._grid_buttons(self.tab_security, buttons)

        note = ("Note: BitLocker and the local admin audit need Administrator privileges and, for "
                "BitLocker, Windows Pro/Enterprise. Run this app as Administrator for full results.")
        ttk.Label(self.tab_security, text=note, wraplength=820, style="Muted.TLabel").pack(pady=10, padx=10)

    def defender_quick_scan(self):
        if not messagebox.askyesno("Confirm Scan", "Start a Windows Defender Quick Scan now?"):
            return
        self.run_in_background(
            "Defender Quick Scan",
            'powershell -NoProfile -Command "Start-MpScan -ScanType QuickScan; Write-Host \'Quick scan started/completed.\'"',
        )

    # ---------- Scheduling & Settings tab ----------

    def _build_settings_tab(self):
        self._tab_title(self.tab_settings, "Scheduling & Settings")

        card = tk.Frame(self.tab_settings, bg=CARD_BG, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x", padx=16, pady=10)
        frame = ttk.Frame(card, style="Card.TFrame")
        frame.pack(fill="both", expand=True, padx=16, pady=16)
        pad = {"padx": 12, "pady": 8}

        # Notifications toggle
        self.notif_var = tk.BooleanVar(value=self.settings.get("notifications_enabled", True))
        ttk.Checkbutton(
            frame, text="Enable desktop notifications for scheduled scans",
            variable=self.notif_var, command=self._save_settings_from_ui,
            style="Card.TCheckbutton",
        ).grid(row=0, column=0, columnspan=3, sticky="w", **pad)

        # Disk threshold slider
        ttk.Label(frame, text="Low disk space warning threshold:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", **pad)
        self.threshold_var = tk.IntVar(value=self.settings.get("disk_threshold_percent", 15))
        self.threshold_label = ttk.Label(frame, text=f"{self.threshold_var.get()}% free", style="Card.TLabel")
        scale = ttk.Scale(
            frame, from_=5, to=50, orient="horizontal", variable=self.threshold_var,
            command=lambda v: self._on_threshold_change(v),
        )
        scale.grid(row=1, column=1, sticky="ew", **pad)
        self.threshold_label.grid(row=1, column=2, sticky="w", **pad)

        # Schedule frequency + time
        ttk.Label(frame, text="Automatic scan frequency:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", **pad)
        self.freq_var = tk.StringVar(value=self.settings.get("schedule_frequency", "Disabled"))
        freq_combo = ttk.Combobox(frame, textvariable=self.freq_var, state="readonly",
                                   values=["Disabled", "Daily", "Weekly"], width=15)
        freq_combo.grid(row=2, column=1, sticky="w", **pad)

        ttk.Label(frame, text="Time (24h):", style="Card.TLabel").grid(row=3, column=0, sticky="w", **pad)
        self.time_var = tk.StringVar(value=self.settings.get("schedule_time", "09:00"))
        time_combo = ttk.Combobox(frame, textvariable=self.time_var, state="readonly",
                                   values=[f"{h:02d}:00" for h in range(24)], width=15)
        time_combo.grid(row=3, column=1, sticky="w", **pad)

        ttk.Button(frame, text="Save Schedule", command=self.save_schedule).grid(row=4, column=0, **pad)
        ttk.Button(frame, text="Remove Schedule", command=self.remove_schedule).grid(row=4, column=1, sticky="w", **pad)

        ttk.Separator(frame, orient="horizontal").grid(row=5, column=0, columnspan=3, sticky="ew", pady=15)

        ttk.Button(frame, text="View Scan History", command=self.view_scan_history).grid(row=6, column=0, **pad)
        ttk.Button(frame, text="Open Logs Folder", command=self.open_logs_folder).grid(row=6, column=1, sticky="w", **pad)

        frame.columnconfigure(1, weight=1)

    def _on_threshold_change(self, value):
        val = int(float(value))
        self.threshold_label.config(text=f"{val}% free")
        self.settings["disk_threshold_percent"] = val
        save_settings(self.settings)

    def _save_settings_from_ui(self):
        self.settings["notifications_enabled"] = self.notif_var.get()
        save_settings(self.settings)

    def save_schedule(self):
        freq = self.freq_var.get()
        time_str = self.time_var.get()
        self.settings["schedule_frequency"] = freq
        self.settings["schedule_time"] = time_str
        save_settings(self.settings)

        # Always clear any existing task first
        run_capture('schtasks /Delete /TN "PCMaintenanceDashboard" /F')

        if freq == "Disabled":
            self.log("Schedule disabled. No scheduled task created.")
            return

        python_exe = sys.executable
        script_path = os.path.abspath(__file__)
        task_run = f'"{python_exe}" "{script_path}" --silent'

        if freq == "Daily":
            cmd = f'schtasks /Create /SC DAILY /TN "PCMaintenanceDashboard" /TR {task_run!r} /ST {time_str} /F'
        else:  # Weekly
            cmd = f'schtasks /Create /SC WEEKLY /D MON /TN "PCMaintenanceDashboard" /TR {task_run!r} /ST {time_str} /F'

        self.header(f"Creating scheduled task ({freq} at {time_str})")
        self.run_in_background("Creating scheduled task", cmd)

    def remove_schedule(self):
        self.settings["schedule_frequency"] = "Disabled"
        self.freq_var.set("Disabled")
        save_settings(self.settings)
        self.run_in_background("Removing scheduled task", 'schtasks /Delete /TN "PCMaintenanceDashboard" /F')

    def view_scan_history(self):
        self.header("Scan history")
        if not os.path.isdir(LOGS_DIR):
            self.log("No scans have been logged yet.")
            return
        files = sorted(os.listdir(LOGS_DIR), reverse=True)
        if not files:
            self.log("No scans have been logged yet.")
            return
        for f in files[:15]:
            self.log(f)
        self.log(f"\n({len(files)} total log files in {LOGS_DIR})")

    def open_logs_folder(self):
        os.makedirs(LOGS_DIR, exist_ok=True)
        subprocess.Popen(f'explorer "{LOGS_DIR}"')


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if "--silent" in sys.argv:
        run_silent_scan()
    else:
        root = tk.Tk()
        app = PCMaintenanceApp(root)
        root.mainloop()
