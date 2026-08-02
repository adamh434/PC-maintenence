"""
PC Maintenance Dashboard — Web Edition
---------------------------------------
Same checks as the original Tkinter app (Dashboard / Updates / Apps &
Inventory / Security / Scheduling & Settings), now served as a local web
app instead of a desktop window. Runs on Windows 10/11 using the
PowerShell/winget commands that already ship with Windows.

This is a LOCAL admin tool: it executes real system commands (Defender
scans, winget installs/uninstalls, scheduled tasks, etc.) with no
authentication layer. Run it only on localhost, on a machine you control.
Do not expose this to a network or the internet as-is.

Requirements:
  pip install flask
  Windows 10/11, Python 3.8+, winget on PATH.
  Run "as Administrator" for full results on: Defender scan, BitLocker,
  local admin audit, and the detailed OS update scan.

Run it:
    python app.py
    -> then open http://127.0.0.1:5000 in a browser

Silent/background mode (used by the built-in scheduler, same as before):
    python app.py --silent
"""

import csv
import io
import json
import os
import platform
import socket
import tempfile
import zipfile
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime, timedelta

from flask import Flask, jsonify, request, render_template, send_file, abort

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Paths / settings persistence
# ---------------------------------------------------------------------------

APP_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(APP_DIR, "logs")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")
DB_FILE = os.path.join(APP_DIR, "history.db")

DEFAULT_SETTINGS = {
    "notifications_enabled": True,
    "disk_threshold_percent": 15,
    "schedule_frequency": "Disabled",   # Disabled / Daily / Weekly
    "schedule_time": "09:00",
    # History retention: "Delete any history older than <value> <unit>",
    # unless "never" is set, in which case history is kept forever
    # (the original, pre-existing behavior — kept as the default).
    "history_retention_never": True,
    "history_retention_value": 30,
    "history_retention_unit": "days",  # days / months / years
    # Proactive background watcher (see background_watcher_loop below) —
    # separate from notifications_enabled, since someone might want
    # scheduled-scan toasts but not a background thread polling every
    # minute, or vice versa.
    "watcher_enabled": True,
    # Automatic Resource Usage Snapshots — separate, optionally more
    # frequent schedule than the main Daily/Weekly scan above, since a
    # useful CPU/RAM/disk trend line benefits from closer-together samples.
    "resource_snapshot_enabled": False,
    "resource_snapshot_frequency": "Disabled",
}

# Allowed values for resource_snapshot_frequency, mapped to the schtasks
# arguments used to (re)create the dedicated scheduled task.
RESOURCE_SNAPSHOT_FREQUENCIES = {
    "15min": {"sc": "MINUTE", "mo": "15"},
    "30min": {"sc": "MINUTE", "mo": "30"},
    "hourly": {"sc": "HOURLY", "mo": "1"},
    "6hours": {"sc": "HOURLY", "mo": "6"},
    "daily": {"sc": "DAILY", "mo": "1"},
}
RESOURCE_SNAPSHOT_TASK_NAME = "PCMaintenanceDashboard_ResourceSnapshot"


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
# Action history (SQLite) — every button click gets a row: timestamp,
# action, result (ok/warn/error), a short human summary, and the parsed
# "items" list where one exists (so the dashboard's Recent Activity view
# and result-diffing below have real data to work with, not just raw text).
# ---------------------------------------------------------------------------

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs(APP_DIR, exist_ok=True)
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            label TEXT NOT NULL,
            result TEXT NOT NULL,
            summary TEXT,
            items TEXT,
            raw_output TEXT,
            diff TEXT,
            metrics TEXT
        )
        """
    )
    # Backward-compat: older history.db files won't have this column yet.
    cols = [row[1] for row in conn.execute("PRAGMA table_info(actions)").fetchall()]
    if "metrics" not in cols:
        conn.execute("ALTER TABLE actions ADD COLUMN metrics TEXT")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS device_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT, collected_at TEXT NOT NULL, data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policies (
            policy_key TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
            severity TEXT NOT NULL, config_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, finding_key TEXT UNIQUE NOT NULL,
            policy_key TEXT, severity TEXT NOT NULL, title TEXT NOT NULL, details TEXT,
            status TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT
        );
        CREATE TABLE IF NOT EXISTS remediations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, action_key TEXT NOT NULL,
            started_at TEXT NOT NULL, finished_at TEXT, result TEXT, exit_code INTEGER,
            output TEXT, reboot_required INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, name TEXT NOT NULL,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS software_states (
            app_key TEXT PRIMARY KEY, management_state TEXT NOT NULL DEFAULT 'Approved',
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policy_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rules_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_policy_assignments (
            device_id TEXT PRIMARY KEY, profile_id INTEGER NOT NULL,
            assigned_at TEXT NOT NULL
        );
    """)
    defaults = {
        "firewall_required": ("high", {"required": True}),
        "defender_required": ("critical", {"required": True}),
        "bitlocker_required": ("high", {"required": True, "label": "Require BitLocker"}),
        "secure_boot_required": ("medium", {"required": True}),
        "rdp_allowed": ("high", {"allowed": False}),
        "maximum_update_age_days": ("medium", {"days": 30}),
        "maximum_signature_age_days": ("high", {"days": 3}),
        "minimum_free_disk_percent": ("medium", {"percent": 15}),
        "pending_reboot": ("low", {"allowed": False})
    }
    for key, (severity, config) in defaults.items():
        # BitLocker is useful for many managed workstations but should not be
        # assumed mandatory on every local PC.
        default_enabled = 0 if key == "bitlocker_required" else 1
        conn.execute("INSERT OR IGNORE INTO policies(policy_key,enabled,severity,config_json) VALUES(?,?,?,?)",
                     (key, default_enabled, severity, json.dumps(config)))
    default_rules = [dict(r) for r in conn.execute("SELECT * FROM policies ORDER BY policy_key").fetchall()]
    now = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    conn.execute(
        "INSERT OR IGNORE INTO policy_profiles(name,created_at,updated_at,rules_json) VALUES(?,?,?,?)",
        ("Default policy", now, now, json.dumps(default_rules)),
    )
    default_profile = conn.execute("SELECT id FROM policy_profiles WHERE name='Default policy'").fetchone()
    if default_profile:
        conn.execute(
            "INSERT OR IGNORE INTO device_policy_assignments(device_id,profile_id,assigned_at) VALUES(?,?,?)",
            ("local", default_profile["id"], now),
        )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# History retention — "Delete any history older than <N> <days/months/years>",
# or never (kept forever) if the user checks the "Never" box. Applies to both
# the scan log files in logs/ and the action rows in history.db.
# ---------------------------------------------------------------------------

LOG_FILENAME_RE = re.compile(r"^scan_(\d{4}-\d{2}-\d{2})_(\d{2}-\d{2}-\d{2})\.log$")


def _retention_cutoff(settings):
    """UTC cutoff datetime before which history should be deleted, or None
    if retention is disabled (the 'Never' checkbox is on)."""
    if settings.get("history_retention_never", True):
        return None
    try:
        value = int(settings.get("history_retention_value", 30))
    except (TypeError, ValueError):
        value = 30
    value = max(1, min(31, value))
    unit = settings.get("history_retention_unit", "days")
    if unit == "years":
        days = value * 365
    elif unit == "months":
        days = value * 30
    else:
        days = value
    return datetime.utcnow() - timedelta(days=days)


def purge_old_history(settings=None):
    """Delete scan log files and action-log DB rows older than the
    configured retention window. No-op if 'Never' is set."""
    settings = settings or load_settings()
    cutoff = _retention_cutoff(settings)
    if cutoff is None:
        return

    if os.path.isdir(LOGS_DIR):
        for fname in os.listdir(LOGS_DIR):
            m = LOG_FILENAME_RE.match(fname)
            if not m:
                continue
            try:
                ts = datetime.strptime(f"{m.group(1)} {m.group(2).replace('-', ':')}", "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            if ts < cutoff:
                try:
                    os.remove(os.path.join(LOGS_DIR, fname))
                except OSError:
                    pass

    # Action rows store ts as ISO8601 UTC ("2026-07-29T12:00:00Z"), which
    # sorts/compares correctly as plain strings in that exact format.
    cutoff_iso = cutoff.isoformat(timespec="seconds") + "Z"
    try:
        conn = get_db()
        conn.execute("DELETE FROM actions WHERE ts < ?", (cutoff_iso,))
        conn.commit()
        conn.close()
    except Exception:
        pass


# Actions where a before/after comparison of the parsed items is actually
# useful ("3 new updates since last check"). Left out: things like running
# processes or services, which change on every single run and would just
# generate diff noise instead of a meaningful signal.
DIFFABLE_ACTIONS = {
    "os_updates", "app_updates", "os_updates_detailed", "app_updates_check",
    "apps_list", "startup_programs", "local_admins", "firewall_status",
    "bitlocker_status", "defender_status", "wu_service", "uac_status",
    "rdp_status", "network_ports", "event_log_errors", "defender_sig_age",
    "secureboot_tpm",
}

RESULT_ERROR_KEYWORDS = ["error", "traceback", "exception", "failed"]
RESULT_WARN_KEYWORDS = [
    "warning", "pending", "upgrade available", "upgrades available",
    "not enabled", "low disk", "cancelled", "check manually", "false",
]
RESULT_SUCCESS_KEYWORDS = [
    "no pending os updates", "no installed package", "no applicable",
    "up to date", "exported", "opened settings", "quick scan started",
    "look good", "created", "scheduled task", "no upgrades found",
]


def classify_result(output):
    """Best-effort ok/warn/error classification for actions that don't set
    their own status (mirrors the Key Info panel's line classification)."""
    low = (output or "").lower()
    if any(k in low for k in RESULT_ERROR_KEYWORDS):
        return "error"
    if any(k in low for k in RESULT_WARN_KEYWORDS):
        return "warn"
    return "ok"


def _real_items(items):
    """Drop placeholder single-line messages ("No pending OS updates
    found.", "Could not read ...") so they don't get diffed as if they
    were real content."""
    if not items:
        return []
    if len(items) == 1 and (items[0].startswith("No ") or items[0].startswith("Could not")):
        return []
    return items


def summarize_result(output, extra):
    if extra.get("detail"):
        return extra["detail"]
    items = extra.get("items")
    if items is not None:
        real = _real_items(items)
        if not real:
            return items[0] if items else "Completed."
        return f"{len(real)} item(s) found."
    for line in (output or "").splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if any(k in low for k in RESULT_ERROR_KEYWORDS) or any(k in low for k in RESULT_SUCCESS_KEYWORDS):
            return s
    return "Completed."


def diff_items(old_items, new_items):
    """Compare two parsed-item lists and describe what changed. Returns
    None when there's no prior run to compare against."""
    if old_items is None:
        return None
    old_real, new_real = _real_items(old_items), _real_items(new_items)
    old_set, new_set = set(old_real), set(new_real)
    added = [i for i in new_real if i not in old_set]
    removed = [i for i in old_real if i not in new_set]
    if not added and not removed:
        return {"added": [], "removed": [], "summary": "No changes since last check."}
    parts = []
    if added:
        parts.append(f"{len(added)} new")
    if removed:
        parts.append(f"{len(removed)} resolved")
    return {"added": added, "removed": removed, "summary": " and ".join(parts) + " since last check."}


def get_last_items(action_key):
    conn = get_db()
    row = conn.execute(
        "SELECT items FROM actions WHERE action = ? AND items IS NOT NULL ORDER BY id DESC LIMIT 1",
        (action_key,),
    ).fetchone()
    conn.close()
    if row and row["items"]:
        try:
            return json.loads(row["items"])
        except Exception:
            return None
    return None


def compute_metrics(action, output, extra):
    """Pull a small numeric point out of a check's result for the
    Analytics tab's trend charts, e.g. {"C:": 82.0} for disk space or
    {"age_days": 2} for Defender signature age. Purely additive — reads
    from data the check already produced, doesn't change what's shown
    anywhere else. Returns None for actions with nothing to chart."""
    if action == "disk":
        metrics = {}
        for item in (extra.get("items") or []):
            if not isinstance(item, dict):
                continue
            m = re.search(r"Drive (\w:)\s+(\d+)% free", item.get("text", ""))
            if m:
                metrics[m.group(1)] = float(m.group(2))
        return metrics or None
    if action == "defender_sig_age":
        m = re.search(r"AgeDays:\s*(-?\d+)", output or "")
        return {"age_days": float(m.group(1))} if m else None
    if action == "uptime":
        boot_m = re.search(r"LastBootUpTime:\s*(.+)", output or "")
        days_m = re.search(r"UptimeDays:\s*([\d.]+)", output or "")
        if not boot_m or not days_m:
            return None
        try:
            return {"uptime_days": float(days_m.group(1)), "last_boot": boot_m.group(1).strip()}
        except ValueError:
            return None
    if action == "os_update_age":
        m = re.search(r"DaysSince:\s*(-?\d+)", output or "")
        return {"days_since_os_update": float(m.group(1))} if m else None
    if action == "disk_usage_breakdown":
        return extra.get("disk_usage_bytes") or None
    if action == "resource_usage":
        cpu_m = re.search(r"CpuPercent:\s*([\d.]+)", output or "")
        mem_m = re.search(r"MemPercent:\s*([\d.]+)", output or "")
        disk_m = re.search(r"DiskPercent:\s*(-?[\d.]+)", output or "")
        metrics = {}
        if cpu_m:
            metrics["cpu_percent"] = float(cpu_m.group(1))
        if mem_m:
            metrics["mem_percent"] = float(mem_m.group(1))
        if disk_m and float(disk_m.group(1)) >= 0:
            metrics["disk_percent"] = float(disk_m.group(1))
        return metrics or None
    return None


def log_action(action, label, output, extra=None):
    """Write one row to the action log. Returns (result, summary, diff) so
    callers can fold the diff straight back into the in-progress job's
    'extra' without a second DB round trip."""
    extra = extra or {}
    result = extra.get("status") or classify_result(output)
    summary = summarize_result(output, extra)
    items = extra.get("items")
    diff = None
    if items is not None and action in DIFFABLE_ACTIONS:
        diff = diff_items(get_last_items(action), items)
    metrics = compute_metrics(action, output, extra)

    conn = get_db()
    conn.execute(
        "INSERT INTO actions (ts, action, label, result, summary, items, raw_output, diff, metrics) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.utcnow().isoformat(timespec="seconds") + "Z",
            action,
            label,
            result,
            summary,
            json.dumps(items) if items is not None else None,
            output,
            json.dumps(diff) if diff else None,
            json.dumps(metrics) if metrics else None,
        ),
    )
    conn.commit()
    conn.close()
    return result, summary, diff


# ---------------------------------------------------------------------------
# Toast notifications (native Windows toast API, no extra modules)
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
# Proactive background watcher — a different execution model from the rest
# of this app. Everything else here is pull-based: a check only runs when
# someone clicks a tile, or when the Windows Scheduled Task fires
# `python app.py --silent`. That means a drive that crosses the low-disk
# threshold five minutes after a scheduled scan just sits there unreported
# until the next scan (which could be a day away) or until someone happens
# to open the dashboard.
#
# This is a daemon thread, started once when the server starts, that polls
# disk space on its own short interval and pushes a toast the moment a
# drive's status actually *changes* — not on every poll, only on a
# transition — so a drive that's already been low for days doesn't
# re-notify every minute. It deliberately only watches something cheap and
# side-effect-free to poll frequently (shutil.disk_usage()); it never
# shells out to PowerShell/winget on this loop, unlike every other check
# in this file, so running it every 60 seconds costs nothing noticeable.
# ---------------------------------------------------------------------------

WATCHER_POLL_SECONDS = 60

# In-memory only: drive label -> last known status ("ok"/"warn"/"error").
# Resets on server restart, which just means the first poll after startup
# establishes a fresh baseline instead of alerting — correct behavior,
# since "the server just started" isn't itself a disk-space event.
WATCHER_STATE = {}
WATCHER_LOCK = threading.Lock()


def _watcher_check_disk_space():
    """One polling pass. Re-derives each drive's status using the same
    threshold check_disk_space() uses (so a manual check and the watcher
    always agree), diffs it against the last known status per drive, and
    only acts on a transition."""
    settings = load_settings()
    if not settings.get("watcher_enabled", True):
        return
    threshold = settings.get("disk_threshold_percent", 15)
    notify = settings.get("notifications_enabled", True)

    drives = [f"{d}:\\" for d in "CDEFGH" if os.path.exists(f"{d}:\\")]
    for drive in drives:
        drive_label = drive.rstrip("\\")
        try:
            total, used, free = shutil.disk_usage(drive)
        except Exception:
            continue
        if total <= 0:
            continue
        pct_free = (free / total) * 100
        status = "error" if pct_free < threshold else ("warn" if pct_free < threshold * 2 else "ok")

        with WATCHER_LOCK:
            previous = WATCHER_STATE.get(drive_label)
            WATCHER_STATE[drive_label] = status

        if previous is None or status == previous:
            continue  # first reading (baseline) or no change — nothing to report

        free_gb = free // (1024**3)
        if status in ("warn", "error") and previous == "ok":
            message = (f"Drive {drive_label} dropped to {pct_free:.0f}% free "
                       f"({free_gb} GB free) — below your {threshold}% threshold.")
            log_action("disk_watch", f"Proactive Alert: {drive_label} Low on Space", message,
                        {"status": status, "detail": message})
            if notify:
                send_toast_notification("PC Maintenance Dashboard — Low Disk Space", message)
        elif status == "ok" and previous in ("warn", "error"):
            message = f"Drive {drive_label} is back up to {pct_free:.0f}% free ({free_gb} GB free)."
            log_action("disk_watch", f"Proactive Alert: {drive_label} Recovered", message,
                        {"status": "ok", "detail": message})
            if notify:
                send_toast_notification("PC Maintenance Dashboard", message)


def background_watcher_loop():
    """Runs for the lifetime of the server process in its own daemon
    thread. Reloads settings every pass, so toggling the watcher off, or
    dragging the disk-threshold slider, takes effect on the very next poll
    with no restart needed."""
    while True:
        try:
            _watcher_check_disk_space()
        except Exception:
            pass  # A bad reading should never kill the watcher thread.
        time.sleep(WATCHER_POLL_SECONDS)


# ---------------------------------------------------------------------------
# Shared command helpers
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


def run_capture_args(args, timeout=120):
    """Run a trusted executable with an argument list (no shell parsing)."""
    try:
        result = subprocess.run(
            args, shell=False, capture_output=True, text=True, timeout=timeout
        )
        return (result.stdout or "") + (result.stderr or "")
    except Exception as e:
        return f"[Error running command] {e}"


def run_powershell(ps, timeout=120, bypass=True):
    """Wrap and run a PowerShell command string via run_capture. Most
    checks need `-ExecutionPolicy Bypass` (bypass=True, the default); a
    few (startup programs, running services, top processes, disk health)
    don't set it, matching their original commands exactly."""
    flag = " -ExecutionPolicy Bypass" if bypass else ""
    return run_capture(f'powershell -NoProfile{flag} -Command "{ps}"', timeout=timeout)


def check_os_updates():
    ps = (
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$r = $s.CreateUpdateSearcher().Search('IsInstalled=0'); "
        "if ($r.Updates.Count -eq 0) { Write-Host 'No pending OS updates found.' } "
        "else { $r.Updates | ForEach-Object { Write-Host ('- ' + $_.Title) } }"
    )
    return run_powershell(ps, timeout=180)


def check_app_updates():
    return run_capture("winget upgrade --accept-source-agreements", timeout=90)


def check_defender_status():
    ps = (
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, "
        "RealTimeProtectionEnabled, AntivirusSignatureLastUpdated | Format-List"
    )
    return run_powershell(ps)


def check_firewall_status():
    return run_capture("netsh advfirewall show allprofiles state")


def check_bitlocker_status():
    ps = "Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, ProtectionStatus | Format-Table -AutoSize"
    return run_powershell(ps)


def check_local_admins():
    ps = (
        "Get-LocalGroupMember -Group 'Administrators' | "
        "Select-Object Name, ObjectClass | Format-Table -AutoSize"
    )
    return run_powershell(ps)


def check_wu_service():
    ps = (
        "$s = Get-Service -Name wuauserv -ErrorAction SilentlyContinue; "
        "if ($s -eq $null) { Write-Host 'Service: Not found' } else { "
        "Write-Host ('Status: ' + $s.Status); "
        "Write-Host ('StartType: ' + $s.StartType) }"
    )
    return run_powershell(ps)


def check_pending_reboot():
    # Same three indicators already used to compute state["pending_reboot"]
    # for policy compliance, but reported individually here instead of
    # collapsed into one boolean, so Key Info can say *which* one is set.
    ps = (
        "$cbs = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'; "
        "$wu = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'; "
        "$pfro = $null -ne (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' "
        "-Name PendingFileRenameOperations -ErrorAction SilentlyContinue); "
        "Write-Host ('ComponentBasedServicing: ' + $cbs); "
        "Write-Host ('WindowsUpdateAutoUpdate: ' + $wu); "
        "Write-Host ('PendingFileRenameOperations: ' + $pfro)"
    )
    return run_powershell(ps)


def check_uac_status():
    ps = (
        "$k = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "-ErrorAction SilentlyContinue; "
        "Write-Host ('EnableLUA: ' + $k.EnableLUA); "
        "Write-Host ('ConsentPromptBehaviorAdmin: ' + $k.ConsentPromptBehaviorAdmin); "
        "Write-Host ('PromptOnSecureDesktop: ' + $k.PromptOnSecureDesktop)"
    )
    return run_powershell(ps)


def check_rdp_status():
    ps = (
        "$v = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
        "-Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections; "
        "Write-Host ('fDenyTSConnections: ' + $v)"
    )
    return run_powershell(ps)


def check_network_ports():
    ps = (
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress, LocalPort, "
        "@{Name='Process';Expression={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | "
        "Sort-Object LocalPort | Format-Table -AutoSize"
    )
    return run_powershell(ps, timeout=60)


def check_event_log_errors(max_events=15):
    ps = (
        f"Get-WinEvent -FilterHashtable @{{LogName='System','Application'; Level=1,2}} "
        f"-MaxEvents {max_events} -ErrorAction SilentlyContinue | "
        "Select-Object TimeCreated, LogName, LevelDisplayName, Id, ProviderName, Message | Format-List"
    )
    return run_powershell(ps, timeout=60)


def check_defender_sig_age():
    ps = (
        "$s = Get-MpComputerStatus; "
        "$age = (New-TimeSpan -Start $s.AntivirusSignatureLastUpdated -End (Get-Date)).Days; "
        "Write-Host ('LastUpdated: ' + $s.AntivirusSignatureLastUpdated); "
        "Write-Host ('AgeDays: ' + $age)"
    )
    return run_powershell(ps)


def check_secureboot_tpm():
    ps = (
        "try { $sb = Confirm-SecureBootUEFI } catch { $sb = 'Unsupported' }; "
        "Write-Host ('SecureBoot: ' + $sb); "
        "try { $tpm = Get-Tpm; "
        "Write-Host ('TpmPresent: ' + $tpm.TpmPresent); "
        "Write-Host ('TpmReady: ' + $tpm.TpmReady); "
        "Write-Host ('TpmEnabled: ' + $tpm.TpmEnabled) } "
        "catch { Write-Host 'Tpm: Unsupported' }"
    )
    return run_powershell(ps)


# ---------------------------------------------------------------------------
# GET tab — read-only inventory/telemetry checks. Each of these only reads
# information off the machine (no state is changed), which is what keeps
# them safe to expose as a single searchable catalog instead of requiring
# a confirm dialog like the Remediation tiles.
# ---------------------------------------------------------------------------

def check_hwid_info():
    ps = (
        "$cs = Get-CimInstance Win32_ComputerSystemProduct; "
        "$bios = Get-CimInstance Win32_BIOS; "
        "$board = Get-CimInstance Win32_BaseBoard; "
        "$enc = Get-CimInstance Win32_SystemEnclosure; "
        "Write-Host ('Manufacturer: ' + $cs.Vendor); "
        "Write-Host ('Model: ' + $cs.Name); "
        "Write-Host ('HardwareUUID: ' + $cs.UUID); "
        "Write-Host ('BIOSSerial: ' + $bios.SerialNumber); "
        "Write-Host ('MotherboardSerial: ' + $board.SerialNumber); "
        "Write-Host ('AssetTag: ' + $enc.SMBIOSAssetTag)"
    )
    return run_powershell(ps)


def check_cpu_info():
    ps = (
        "Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, "
        "NumberOfLogicalProcessors, MaxClockSpeed, VirtualizationFirmwareEnabled | Format-List"
    )
    return run_powershell(ps)


def check_ram_info():
    ps = (
        "$mods = Get-CimInstance Win32_PhysicalMemory; "
        "$total = ($mods | Measure-Object -Property Capacity -Sum).Sum; "
        "Write-Host ('TotalRAMGB: ' + [math]::Round($total/1GB,1)); "
        "$mods | ForEach-Object { Write-Host ('Stick: ' + [math]::Round($_.Capacity/1GB,1) + "
        "'GB @ ' + $_.Speed + 'MHz in ' + $_.DeviceLocator + ' (' + $_.Manufacturer + ')') }"
    )
    return run_powershell(ps)


def check_gpu_info():
    ps = (
        "Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, "
        "@{Name='VRAM_GB';Expression={[math]::Round($_.AdapterRAM/1GB,2)}} | Format-List"
    )
    return run_powershell(ps)


def check_bios_info():
    ps = (
        "$b = Get-CimInstance Win32_BIOS; "
        "Write-Host ('Manufacturer: ' + $b.Manufacturer); "
        "Write-Host ('Version: ' + $b.SMBIOSBIOSVersion); "
        "Write-Host ('ReleaseDate: ' + $b.ReleaseDate)"
    )
    return run_powershell(ps)


def check_battery_health():
    ps = (
        "$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue; "
        "if (-not $bat) { Write-Host 'NoBattery: No battery detected (likely a desktop).' } else { "
        "Write-Host ('ChargeRemainingPercent: ' + $bat.EstimatedChargeRemaining); "
        "Write-Host ('BatteryStatus: ' + $bat.BatteryStatus); "
        "try { "
        "$design = (Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction Stop | "
        "Select-Object -First 1).DesignedCapacity; "
        "$full = (Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | "
        "Select-Object -First 1).FullChargedCapacity; "
        "Write-Host ('DesignCapacity_mWh: ' + $design); "
        "Write-Host ('FullChargeCapacity_mWh: ' + $full); "
        "if ($design -gt 0) { Write-Host ('WearPercent: ' + [math]::Round((1 - ($full/$design))*100,1)) } "
        "} catch { Write-Host 'WearPercent: not available on this device/driver' } }"
    )
    return run_powershell(ps)


def check_usb_devices():
    ps = (
        "Get-PnpDevice -PresentOnly | Where-Object { $_.Class -eq 'USB' } | "
        "Select-Object -First 30 FriendlyName, Status | Format-Table -AutoSize"
    )
    return run_powershell(ps, timeout=45)


def check_network_adapters():
    ps = "Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, LinkSpeed, Status | Format-Table -AutoSize"
    return run_powershell(ps, timeout=45)


def check_ip_config():
    ps = (
        "Get-NetIPConfiguration | Select-Object InterfaceAlias, "
        "@{N='IPv4';E={$_.IPv4Address.IPAddress -join ','}}, "
        "@{N='Gateway';E={$_.IPv4DefaultGateway.NextHop}}, "
        "@{N='DNS';E={$_.DNSServer.ServerAddresses -join ','}} | Format-List"
    )
    return run_powershell(ps, timeout=45)


def check_public_ip():
    ps = (
        "try { $ip = (Invoke-RestMethod -Uri 'https://api.ipify.org?format=json' -TimeoutSec 5).ip; "
        "Write-Host ('PublicIP: ' + $ip) } "
        "catch { Write-Host 'PublicIP: Could not reach external lookup service (no internet or blocked).' }"
    )
    return run_powershell(ps, timeout=15)


def check_proxy_config():
    ps = (
        "$p = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' "
        "-ErrorAction SilentlyContinue; "
        "Write-Host ('ProxyEnable: ' + $p.ProxyEnable); "
        "Write-Host ('ProxyServer: ' + $p.ProxyServer)"
    )
    return run_powershell(ps)


def check_wifi_status():
    return run_capture("netsh wlan show interfaces", timeout=20)


def check_domain_status():
    ps = (
        "$cs = Get-CimInstance Win32_ComputerSystem; "
        "Write-Host ('PartOfDomain: ' + $cs.PartOfDomain); "
        "Write-Host ('Domain: ' + $cs.Domain); "
        "Write-Host ('Workgroup: ' + $cs.Workgroup)"
    )
    return run_powershell(ps)


def check_local_accounts_audit():
    ps = (
        "Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, LastLogon | "
        "Format-Table -AutoSize"
    )
    return run_powershell(ps)


def check_password_policy():
    return run_capture("net accounts", timeout=20)


def check_installed_av_products():
    ps = (
        "Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct "
        "-ErrorAction SilentlyContinue | Select-Object displayName, productState | Format-Table -AutoSize"
    )
    return run_powershell(ps)


def check_network_shares():
    ps = "Get-SmbShare | Select-Object Name, Path, Description | Format-Table -AutoSize"
    return run_powershell(ps, timeout=45)


def check_smb1_status():
    ps = (
        "$f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue; "
        "if ($f) { Write-Host ('SMB1State: ' + $f.State) } else { Write-Host 'SMB1State: Unknown' }"
    )
    return run_powershell(ps, timeout=45)


def check_remote_access_tools():
    ps = (
        "$names = 'TeamViewer','AnyDesk','RealVNC','TightVNC','VNC','LogMeIn','Splashtop','ConnectWise','ScreenConnect'; "
        "$found = @(); "
        "foreach ($n in $names) { "
        "$svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match $n }; "
        "$proc = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $n }; "
        "if (($svc -or $proc) -and $found -notcontains $n) { $found += $n } } "
        "if ($found.Count -eq 0) { Write-Host 'None of the common third-party remote-access tools were detected.' } "
        "else { $found | ForEach-Object { Write-Host ('Detected: ' + $_) } }"
    )
    return run_powershell(ps, timeout=30)


def check_browser_versions():
    ps = (
        "$targets = @("
        "@{Name='Chrome';Path=(Join-Path ${env:ProgramFiles} 'Google\\Chrome\\Application\\chrome.exe')},"
        "@{Name='Chrome (x86)';Path=(Join-Path ${env:ProgramFiles(x86)} 'Google\\Chrome\\Application\\chrome.exe')},"
        "@{Name='Edge';Path=(Join-Path ${env:ProgramFiles(x86)} 'Microsoft\\Edge\\Application\\msedge.exe')},"
        "@{Name='Firefox';Path=(Join-Path ${env:ProgramFiles} 'Mozilla Firefox\\firefox.exe')}"
        "); "
        "$any = $false; "
        "foreach ($t in $targets) { if (Test-Path $t.Path) { $any = $true; "
        "Write-Host ($t.Name + ': ' + (Get-Item $t.Path).VersionInfo.ProductVersion) } } "
        "if (-not $any) { Write-Host 'No common browsers found in their default install locations.' }"
    )
    return run_powershell(ps, timeout=30)


def check_crash_history():
    ps = (
        "$errs = Get-WinEvent -FilterHashtable @{LogName='Application';Level=2;Id=1000} "
        "-MaxEvents 5 -ErrorAction SilentlyContinue; "
        "$errs | ForEach-Object { Write-Host ('AppCrash: ' + $_.TimeCreated + ' - ' + "
        "(($_.Message -split \"`n\")[0])) }; "
        "$bsod = Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-WER-SystemErrorReporting'} "
        "-MaxEvents 5 -ErrorAction SilentlyContinue; "
        "$bsod | ForEach-Object { Write-Host ('BSOD: ' + $_.TimeCreated + ' - ' + (($_.Message -split \"`n\")[0])) }; "
        "if (-not $errs -and -not $bsod) { Write-Host 'No recent application crashes or BSOD events found.' }"
    )
    return run_powershell(ps, timeout=45)


def check_page_file_info():
    ps = "Get-CimInstance Win32_PageFileUsage | Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage | Format-List"
    return run_powershell(ps)


def check_logged_in_users():
    return run_capture("query user", timeout=15)


def check_printers_info():
    ps = "Get-Printer | Select-Object Name, Default, PrinterStatus | Format-Table -AutoSize"
    return run_powershell(ps, timeout=30)


def check_win11_readiness():
    ps = (
        "try { $sb = Confirm-SecureBootUEFI } catch { $sb = 'Unsupported' }; "
        "try { $tpm = (Get-Tpm).TpmVersion } catch { $tpm = 'Unknown' }; "
        "$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1); "
        "$disk = (Get-CimInstance -ClassName Win32_LogicalDisk -Filter \"DeviceID='C:'\").Size/1GB; "
        "Write-Host ('SecureBoot: ' + $sb); "
        "Write-Host ('TPMVersion: ' + $tpm); "
        "Write-Host ('RAM_GB: ' + $ram); "
        "Write-Host ('SystemDrive_GB: ' + [math]::Round($disk,1))"
    )
    return run_powershell(ps)


def check_disk_space(threshold_percent):
    """Returns (status, report_text, items). Each item is a
    {"text": ..., "status": "ok"/"warn"/"error"} dict so the Key Info panel
    can show free-space % per drive in green (good) / yellow (okay) / red
    (bad), graded relative to the configured low-disk threshold."""
    lines = []
    items = []
    status = "ok"
    drives = [f"{d}:\\" for d in "CDEFGH" if os.path.exists(f"{d}:\\")]
    for drive in drives:
        try:
            drive_label = drive.rstrip("\\")  # "C:\\" -> "C:"
            total, used, free = shutil.disk_usage(drive)
            pct_free = (free / total) * 100
            free_gb = free // (1024**3)
            total_gb = total // (1024**3)
            lines.append(f"{drive}  {pct_free:.1f}% free  ({free_gb} GB free of {total_gb} GB)")
            if pct_free < threshold_percent:
                item_status = "error"       # bad — at/under the low-disk threshold
                status = "warn"
            elif pct_free < threshold_percent * 2:
                item_status = "warn"        # okay — getting close to the threshold
            else:
                item_status = "ok"          # good — plenty of free space
            items.append({
                "text": f"Drive {drive_label}   {pct_free:.0f}% free   ({free_gb:,} GB free of {total_gb:,} GB)",
                "status": item_status,
            })
        except Exception:
            continue
    if not lines:
        return "ok", "No fixed drives detected.", ["No fixed drives detected."]
    return status, "\n".join(lines), items


# ---- Disk usage breakdown (for the Analytics storage donut chart) ----
# check_disk_space() above answers "how much free space is left"; this
# answers "what's actually using the space that's used" by walking a
# handful of well-known top-level folders on the system drive. Deliberately
# left out of the scheduled/silent scan (folder walks can take a while on
# a large drive) — it's a manual, on-demand tile like Disk Health.
def _folder_bytes(path):
    if not os.path.isdir(path):
        return 0
    total = 0
    for root, dirs, files in os.walk(path, onerror=lambda e: None):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def check_disk_usage_breakdown():
    system_drive = os.environ.get("SystemDrive", "C:") + "\\"
    total, used, free = shutil.disk_usage(system_drive)

    windows_bytes = _folder_bytes(os.path.join(system_drive, "Windows"))
    apps_bytes = (
        _folder_bytes(os.path.join(system_drive, "Program Files")) +
        _folder_bytes(os.path.join(system_drive, "Program Files (x86)"))
    )
    users_bytes = _folder_bytes(os.path.join(system_drive, "Users"))
    other_bytes = max(0, used - windows_bytes - apps_bytes - users_bytes)

    gb = lambda n: n / (1024 ** 3)
    pct_used = (used / total) * 100 if total else 0
    lines = [
        f"Drive {system_drive.rstrip(chr(92))}  {pct_used:.1f}% used  ({gb(used):.1f} GB used of {gb(total):.1f} GB)",
        f"Operating System (Windows): {gb(windows_bytes):.1f} GB",
        f"Applications (Program Files): {gb(apps_bytes):.1f} GB",
        f"User files (Users): {gb(users_bytes):.1f} GB",
        f"Other: {gb(other_bytes):.1f} GB",
        f"Free: {gb(free):.1f} GB",
    ]
    overall_status = "warn" if pct_used >= 80 else "ok"
    items = [{"text": lines[0], "status": overall_status}]
    items += [{"text": line, "status": "info"} for line in lines[1:]]

    extra = {
        "items": items,
        "status": overall_status,
        "detail": f"{gb(used):.1f} GB used of {gb(total):.1f} GB",
        "disk_usage_bytes": {
            "drive": system_drive.rstrip("\\"),
            "total": total, "used": used, "free": free,
            "os": windows_bytes, "apps": apps_bytes,
            "user_files": users_bytes, "other": other_bytes,
        },
    }
    return "\n".join(lines), extra


def check_startup_programs():
    # Emit only full display names. Format-Table truncates long values and can
    # leak column fragments such as "HK" or split words into the parsed list.
    ps = (
        "Get-CimInstance Win32_StartupCommand | ForEach-Object { "
        "$n = [string]$_.Name; if (-not [string]::IsNullOrWhiteSpace($n)) { "
        "Write-Output ('STARTUP|' + $n.Trim()) } }"
    )
    return run_powershell(ps, bypass=False)


def check_running_services():
    ps = (
        "Get-Service | Where-Object {$_.Status -eq 'Running'} | "
        "Select-Object Name, DisplayName | Format-Table -AutoSize"
    )
    return run_powershell(ps, bypass=False)


def check_top_processes():
    ps = (
        "Get-Process | Sort-Object CPU -Descending | "
        "Select-Object -First 20 Name, Id, CPU | Format-Table -AutoSize"
    )
    return run_powershell(ps, bypass=False)


def check_disk_health():
    # Emit simple "|"-delimited lines (rather than a Format-Table block)
    # so the Key Info panel can turn this into clean, colored per-volume /
    # per-disk lines instead of a raw, hard-to-read console table.
    #
    # HealthStatus alone only ever says "Healthy" right up until the
    # moment it doesn't — Get-StorageReliabilityCounter surfaces the
    # underlying SMART-style counters (temperature, wear, uncorrected
    # read/write errors, power-on hours) so problems show up as an early
    # warning trend instead of a binary flag that flips too late. Not
    # every disk/driver exposes these (common on plain consumer
    # SSDs/HDDs without Storage Spaces), so it's wrapped in try/catch and
    # reported as "NA" rather than failing the whole check.
    ps = (
        "Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object { "
        "Write-Host ('VOLUME|' + $_.DriveLetter + '|' + $_.SizeRemaining + '|' + $_.Size) }; "
        "Get-PhysicalDisk | ForEach-Object { "
        "$d = $_; "
        "Write-Host ('DISK|' + $d.FriendlyName + '|' + $d.HealthStatus + '|' + $d.OperationalStatus); "
        "try { "
        "$rel = $d | Get-StorageReliabilityCounter -ErrorAction Stop; "
        "Write-Host ('SMART|' + $d.FriendlyName + '|' + $rel.Temperature + '|' + $rel.TemperatureMax + "
        "'|' + $rel.Wear + '|' + $rel.ReadErrorsUncorrected + '|' + $rel.WriteErrorsUncorrected + "
        "'|' + $rel.PowerOnHours) "
        "} catch { Write-Host ('SMART|' + $d.FriendlyName + '|NA|NA|NA|NA|NA|NA') } "
        "}"
    )
    return run_powershell(ps, bypass=False)


# ---- Boot time / uptime ----

def check_uptime():
    ps = (
        "$os = Get-CimInstance Win32_OperatingSystem; "
        "$boot = $os.LastBootUpTime; "
        "$up = (Get-Date) - $boot; "
        "Write-Host ('LastBootUpTime: ' + $boot.ToString('yyyy-MM-dd HH:mm:ss')); "
        "Write-Host ('UptimeDays: ' + [math]::Round($up.TotalDays, 3))"
    )
    return run_powershell(ps, bypass=False)


def _format_uptime(days):
    d = int(days)
    h = int(round((days - d) * 24))
    if h == 24:
        d, h = d + 1, 0
    if d == 0:
        return f"{h} hour{'s' if h != 1 else ''}"
    return f"{d} day{'s' if d != 1 else ''}, {h} hour{'s' if h != 1 else ''}"


def parse_uptime(output):
    boot_m = re.search(r"LastBootUpTime:\s*(.+)", output)
    days_m = re.search(r"UptimeDays:\s*([\d.]+)", output)
    if not boot_m or not days_m:
        return ["Could not read system uptime — see full console."]
    return [
        f"Last boot: {boot_m.group(1).strip()}",
        f"Uptime: {_format_uptime(float(days_m.group(1)))}",
    ]


UPTIME_WARN_DAYS = 30            # flags machines that are never restarted (updates never apply)
REBOOT_LOOP_WINDOW_HOURS = 24
REBOOT_LOOP_THRESHOLD = 3        # distinct boots within the window = possible crash-reboot loop


def _recent_boot_times(exclude_boot=None, hours=REBOOT_LOOP_WINDOW_HOURS):
    """Distinct LastBootUpTime values this app has logged for the 'uptime'
    check in the last `hours` hours — lets classify_uptime() notice a
    machine that's rebooted several times recently (a crash loop) rather
    than judging each reading in isolation."""
    cutoff = (datetime.utcnow() - timedelta(hours=hours)).isoformat(timespec="seconds") + "Z"
    boots = set()
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT metrics FROM actions WHERE action = 'uptime' AND metrics IS NOT NULL AND ts >= ?",
            (cutoff,),
        ).fetchall()
        conn.close()
        for row in rows:
            try:
                m = json.loads(row["metrics"])
            except (TypeError, ValueError):
                continue
            if m.get("last_boot"):
                boots.add(m["last_boot"])
    except Exception:
        pass
    if exclude_boot:
        boots.discard(exclude_boot)
    return boots


def classify_uptime(output):
    boot_m = re.search(r"LastBootUpTime:\s*(.+)", output)
    days_m = re.search(r"UptimeDays:\s*([\d.]+)", output)
    if not boot_m or not days_m:
        return "error", "Could not read system uptime"
    boot = boot_m.group(1).strip()
    days = float(days_m.group(1))

    recent_boots = _recent_boot_times(exclude_boot=boot)
    boot_count = len(recent_boots) + 1
    if boot_count >= REBOOT_LOOP_THRESHOLD:
        return "warn", (f"{boot_count} reboots in the last {REBOOT_LOOP_WINDOW_HOURS}h — "
                         f"possible crash-reboot loop")
    if days >= UPTIME_WARN_DAYS:
        return "warn", f"Up {_format_uptime(days)} — restart to finish applying pending updates"
    return "ok", f"Up {_format_uptime(days)}"


# ---- Days since last OS update was actually installed ----

def check_os_update_age():
    ps = (
        "$hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | "
        "Sort-Object InstalledOn -Descending | Select-Object -First 1; "
        "if ($hf) { "
        "Write-Host ('LastInstalledOn: ' + $hf.InstalledOn.ToString('yyyy-MM-dd')); "
        "Write-Host ('HotFixID: ' + $hf.HotFixID); "
        "$days = (New-TimeSpan -Start $hf.InstalledOn -End (Get-Date)).Days; "
        "Write-Host ('DaysSince: ' + $days) "
        "} else { Write-Host 'LastInstalledOn: Unknown' }"
    )
    return run_powershell(ps, bypass=False, timeout=60)


OS_UPDATE_AGE_WARN_DAYS = 30
OS_UPDATE_AGE_ERROR_DAYS = 90


def parse_os_update_age(output):
    date_m = re.search(r"LastInstalledOn:\s*(.+)", output)
    id_m = re.search(r"HotFixID:\s*(\S+)", output)
    days_m = re.search(r"DaysSince:\s*(-?\d+)", output)
    if not date_m or date_m.group(1).strip() == "Unknown" or not days_m:
        return ["Could not determine when an OS update was last installed — see full console."]
    days = int(days_m.group(1))
    day_word = "day" if days == 1 else "days"
    kb = f" ({id_m.group(1)})" if id_m else ""
    return [f"Last OS update installed {days} {day_word} ago — {date_m.group(1).strip()}{kb}"]


def classify_os_update_age(output):
    days_m = re.search(r"DaysSince:\s*(-?\d+)", output)
    if not days_m:
        return "warn", "Could not determine last-installed date — check manually"
    days = int(days_m.group(1))
    if days >= OS_UPDATE_AGE_ERROR_DAYS:
        return "error", f"{days} days since the last OS update was installed"
    if days >= OS_UPDATE_AGE_WARN_DAYS:
        return "warn", f"{days} days since the last OS update was installed"
    return "ok", f"{days} day(s) since the last OS update was installed"


# ---- Resource usage snapshot (CPU / RAM / disk) — sampled periodically by
# the scheduler so the Analytics tab can chart a trend, catching a slow
# leak or a creeping bottleneck that a single check_top_processes snapshot
# never would. ----

def check_resource_usage():
    ps = (
        "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
        "$os = Get-CimInstance Win32_OperatingSystem; "
        "$memPct = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1); "
        "$diskPct = -1; "
        "try { "
        "$c = Get-Counter '\\PhysicalDisk(_Total)\\% Disk Time' -ErrorAction Stop; "
        "$diskPct = [math]::Round(($c.CounterSamples | Select-Object -First 1).CookedValue, 1) "
        "} catch {}; "
        "Write-Host ('CpuPercent: ' + $cpu); "
        "Write-Host ('MemPercent: ' + $memPct); "
        "Write-Host ('DiskPercent: ' + $diskPct)"
    )
    return run_powershell(ps, bypass=False, timeout=30)


RESOURCE_WARN_PCT = 85
RESOURCE_ERROR_PCT = 95


def parse_resource_usage(output):
    cpu_m = re.search(r"CpuPercent:\s*([\d.]+)", output)
    mem_m = re.search(r"MemPercent:\s*([\d.]+)", output)
    disk_m = re.search(r"DiskPercent:\s*(-?[\d.]+)", output)
    if not cpu_m and not mem_m:
        return ["Could not read resource usage — see full console."]

    def grade(pct):
        if pct is None:
            return "ok"
        if pct >= RESOURCE_ERROR_PCT:
            return "error"
        if pct >= RESOURCE_WARN_PCT:
            return "warn"
        return "ok"

    items = []
    cpu = float(cpu_m.group(1)) if cpu_m else None
    mem = float(mem_m.group(1)) if mem_m else None
    disk = float(disk_m.group(1)) if disk_m and float(disk_m.group(1)) >= 0 else None
    if cpu is not None:
        items.append({"text": f"CPU load: {cpu:.0f}%", "status": grade(cpu)})
    if mem is not None:
        items.append({"text": f"Memory used: {mem:.0f}%", "status": grade(mem)})
    if disk is not None:
        items.append({"text": f"Disk activity: {disk:.0f}%", "status": grade(disk)})
    else:
        items.append("Disk activity: not available on this system")
    return items


def classify_resource_usage(output):
    cpu_m = re.search(r"CpuPercent:\s*([\d.]+)", output)
    mem_m = re.search(r"MemPercent:\s*([\d.]+)", output)
    if not cpu_m and not mem_m:
        return "error", "Could not read resource usage"
    cpu = float(cpu_m.group(1)) if cpu_m else 0
    mem = float(mem_m.group(1)) if mem_m else 0
    worst = max(cpu, mem)
    if worst >= RESOURCE_ERROR_PCT:
        return "error", f"CPU {cpu:.0f}% / RAM {mem:.0f}% — sustained high load"
    if worst >= RESOURCE_WARN_PCT:
        return "warn", f"CPU {cpu:.0f}% / RAM {mem:.0f}%"
    return "ok", f"CPU {cpu:.0f}% / RAM {mem:.0f}%"


def defender_quick_scan():
    # Start the Defender command-line scanner asynchronously. Start-MpScan
    # blocks until the scan completes, which caused the web job to hit its
    # 120-second timeout even though Defender continued scanning.
    ps = (
        "$exe = Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'; "
        "if (-not (Test-Path $exe)) { throw 'Microsoft Defender scanner was not found.' }; "
        "Start-Process -FilePath $exe -ArgumentList '-Scan','-ScanType','1' -WindowStyle Hidden; "
        "Write-Host 'Quick scan started in the background. Check Defender status for completion.'"
    )
    return run_powershell(ps, timeout=30, bypass=False)


def list_installed_apps():
    output = run_capture("winget list --accept-source-agreements", timeout=60)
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
            apps.append({"name": name, "id": app_id})
    return output, apps


# ---------------------------------------------------------------------------
# Key Info parsers — turn a command's raw text into a short list of the
# actual items someone cares about (app names, process names, etc.),
# deliberately leaving out things like file paths (Command/Location
# columns) rather than just filtering by keyword.
# ---------------------------------------------------------------------------

DASH_LINE_RE = re.compile(r"^-{2,}(\s+-{2,})*$")


def _parse_format_table_rows(output, min_cols=1):
    """Parse a `Format-Table -AutoSize` block: first non-blank line is the
    header, an optional dashed line follows, everything else is data."""
    lines = [l for l in output.splitlines() if l.strip()]
    if not lines:
        return []
    data_lines = lines[1:]
    if data_lines and DASH_LINE_RE.match(data_lines[0].strip()):
        data_lines = data_lines[1:]
    rows = []
    for line in data_lines:
        if DASH_LINE_RE.match(line.strip()):
            continue
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) >= min_cols:
            rows.append(parts)
    return rows


def parse_os_update_titles(output):
    if "No pending OS updates found." in output:
        return ["No pending OS updates found."]
    items = [l.strip()[2:].strip() for l in output.splitlines() if l.strip().startswith("- ")]
    return items or ["Could not read OS update list — see full console."]


def parse_winget_updates(output):
    items = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("-"):
            continue
        if "Name" in line and "Id" in line:
            continue
        parts = re.split(r"\s{2,}", stripped)
        if len(parts) >= 3 and len(parts[0]) > 1:
            name, version = parts[0], parts[2]
            available = parts[3] if len(parts) > 3 else "?"
            items.append(f"{name}: {version} → {available}")
    if not items:
        low = output.lower()
        if "no installed package" in low or "no applicable" in low or "no upgrades found" in low:
            items = ["No app updates available."]
        else:
            items = ["Could not read winget output — see full console."]
    return items


def parse_processes(output):
    rows = _parse_format_table_rows(output, min_cols=3)
    items = [r[0] for r in rows]
    return items or ["Could not read process list — see full console."]


def parse_services(output):
    rows = _parse_format_table_rows(output, min_cols=1)
    items = [f"{r[0]} — {r[1]}" if len(r) >= 2 else r[0] for r in rows]
    return items or ["No running services found — see full console."]


def parse_startup_programs(output):
    items = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("STARTUP|"):
            name = line.split("|", 1)[1].strip()
            if name and name.lower() not in {"hk", "ca", "ti", "on"}:
                items.append(name)
    return sorted(set(items), key=str.casefold) or ["No startup programs found."]


def parse_local_admins(output):
    rows = _parse_format_table_rows(output, min_cols=1)
    items = [" — ".join(r) for r in rows]
    return items or ["Could not read local admin list — see full console."]


def parse_bitlocker(output):
    rows = _parse_format_table_rows(output, min_cols=1)
    items = [" — ".join(r) for r in rows]
    return items or ["Could not read BitLocker status — see full console."]


def parse_disk_health(output):
    items = []
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split("|")
        if parts[0] == "VOLUME" and len(parts) == 4:
            letter, remaining_raw, size_raw = parts[1], parts[2], parts[3]
            try:
                remaining, size = int(remaining_raw), int(size_raw)
            except ValueError:
                continue
            if size <= 0:
                continue
            free_gb = remaining / (1024**3)
            total_gb = size / (1024**3)
            pct_free = (remaining / size) * 100
            item_status = "error" if pct_free < 10 else ("warn" if pct_free < 20 else "ok")
            items.append({
                "text": f"Drive {letter}:   {pct_free:.0f}% free   ({free_gb:.1f} GB free of {total_gb:.1f} GB)",
                "status": item_status,
            })
        elif parts[0] == "DISK" and len(parts) == 4:
            name, health, op_status = parts[1].strip(), parts[2].strip(), parts[3].strip()
            healthy = health.lower() == "healthy"
            items.append({
                "text": f"{name or 'Disk'}   —   Health: {health or 'Unknown'}, Status: {op_status or 'Unknown'}",
                "status": "ok" if healthy else "error",
            })
        elif parts[0] == "SMART" and len(parts) == 8:
            item = _format_smart_item(*parts[1:])
            if item:
                items.append(item)
    return items or ["Could not read disk info — see full console."]


SMART_TEMP_WARN_C = 55       # elevated drive temperature
SMART_WEAR_WARN_PCT = 80     # SSD wear leveling getting used up
SMART_WEAR_ERROR_PCT = 95


def _smart_num(raw):
    """Parse one SMART field, treating PowerShell's blank/'NA'/null as
    'not reported' rather than 0 (0 would be a false all-clear)."""
    raw = (raw or "").strip()
    if not raw or raw.upper() in ("NA", "NULL"):
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _format_smart_item(name, temp, temp_max, wear, read_err, write_err, power_on):
    name = name.strip() or "Disk"
    temp_v, wear_v = _smart_num(temp), _smart_num(wear)
    read_v, write_v = _smart_num(read_err), _smart_num(write_err)
    power_v = _smart_num(power_on)

    if temp_v is None and wear_v is None and read_v is None and write_v is None:
        # Reliability counters simply aren't exposed for this disk.
        return f"{name} SMART — not available on this disk/driver"

    status = "ok"
    notes = []
    if read_v is not None and read_v > 0:
        notes.append(f"{int(read_v)} uncorrected read error(s)")
        status = "error"
    if write_v is not None and write_v > 0:
        notes.append(f"{int(write_v)} uncorrected write error(s)")
        status = "error"
    if wear_v is not None:
        if wear_v >= SMART_WEAR_ERROR_PCT:
            status = "error"
        elif wear_v >= SMART_WEAR_WARN_PCT and status == "ok":
            status = "warn"
    if temp_v is not None and temp_v >= SMART_TEMP_WARN_C and status == "ok":
        status = "warn"
        notes.append(f"running hot ({int(temp_v)}°C)")

    temp_max_v = _smart_num(temp_max)
    parts_txt = []
    if temp_v is not None:
        temp_txt = f"Temp {int(temp_v)}°C"
        if temp_max_v is not None:
            temp_txt += f" (max {int(temp_max_v)}°C)"
        parts_txt.append(temp_txt)
    if wear_v is not None:
        parts_txt.append(f"Wear {int(wear_v)}%")
    if power_v is not None:
        parts_txt.append(f"Power-on {int(power_v)}h")
    if read_v is not None or write_v is not None:
        parts_txt.append(f"Uncorrected R/W errors: {int(read_v or 0)}/{int(write_v or 0)}")

    text = f"{name} SMART — " + ", ".join(parts_txt)
    if notes:
        text += "  ⟶ " + "; ".join(notes)
    return {"text": text, "status": status}


def parse_defender_status(output):
    """Turn the raw Get-MpComputerStatus output into a short, colored
    summary — "Real-time protection: Enabled" in green rather than a
    generic "Done" or raw 'RealTimeProtectionEnabled : True' line."""
    items = []
    rtp_m = re.search(r"RealTimeProtectionEnabled\s*:\s*(\w+)", output)
    av_m = re.search(r"AntivirusEnabled\s*:\s*(\w+)", output)
    last_m = re.search(r"AntivirusSignatureLastUpdated\s*:\s*(.+)", output)

    if rtp_m:
        on = rtp_m.group(1).strip().lower() == "true"
        items.append({"prefix": "Real-time protection: ", "value": "Enabled" if on else "Disabled",
                      "status": "ok" if on else "error"})
    if av_m:
        on = av_m.group(1).strip().lower() == "true"
        items.append({"prefix": "Antivirus: ", "value": "Enabled" if on else "Disabled",
                      "status": "ok" if on else "error"})
    if last_m and last_m.group(1).strip():
        items.append(f"Signatures last updated: {last_m.group(1).strip()}")

    return items or ["Could not read Defender status — see full console."]


def parse_firewall_status(output):
    items = []
    current_profile = "Profile"
    for line in output.splitlines():
        s = line.strip()
        if s.endswith("Profile Settings:"):
            current_profile = s.replace("Profile Settings:", "").strip()
        elif s.startswith("State"):
            parts = s.split()
            if len(parts) >= 2:
                state = parts[-1].strip().upper()
                items.append({"prefix": f"{current_profile}: ", "value": state,
                              "status": "ok" if state == "ON" else "error"})
    return items or ["Could not read firewall status — see full console."]


# ---- Windows Update service health ----

def parse_wu_service(output):
    status_m = re.search(r"Status:\s*(\w+)", output)
    start_m = re.search(r"StartType:\s*(\w+)", output)
    if not status_m and not start_m:
        return ["Could not read Windows Update service status — see full console."]
    return [f"Service status: {status_m.group(1) if status_m else 'Unknown'}",
            f"Startup type: {start_m.group(1) if start_m else 'Unknown'}"]


def classify_wu_service(output):
    start_m = re.search(r"StartType:\s*(\w+)", output)
    status_m = re.search(r"Status:\s*(\w+)", output)
    if not start_m and not status_m:
        return "error", "Could not read service status"
    start_type = start_m.group(1) if start_m else "Unknown"
    status = status_m.group(1) if status_m else "Unknown"
    if start_type == "Disabled":
        return "error", "Disabled — updates cannot run until re-enabled"
    return "ok", f"{start_type} / {status}"


PENDING_REBOOT_TRIGGERS = [
    ("ComponentBasedServicing", "A Windows feature/servicing update finished installing and is waiting on a restart to complete."),
    ("WindowsUpdateAutoUpdate", "Windows Update installed an update that requires a restart to finish applying."),
    ("PendingFileRenameOperations", "A file replace/rename is queued for the next boot — usually left by an app installer or an in-use file it couldn't update live."),
]


def parse_pending_reboot(output):
    triggered = []
    for flag, explanation in PENDING_REBOOT_TRIGGERS:
        m = re.search(rf"{flag}:\s*(True|False)", output)
        if m is None:
            continue
        if m.group(1) == "True":
            triggered.append(f"{flag}: {explanation}")
    if not re.search(r"(ComponentBasedServicing|WindowsUpdateAutoUpdate|PendingFileRenameOperations):", output):
        return ["Could not read pending-restart indicators — see full console."]
    return triggered if triggered else ["No pending restart detected."]


def classify_pending_reboot(output):
    found_any_flag = re.search(r"(ComponentBasedServicing|WindowsUpdateAutoUpdate|PendingFileRenameOperations):", output)
    if not found_any_flag:
        return "error", "Could not read pending-restart indicators"
    triggered = [flag for flag, _ in PENDING_REBOOT_TRIGGERS
                 if re.search(rf"{flag}:\s*True", output)]
    if triggered:
        return "warn", f"Restart pending — triggered by: {', '.join(triggered)}"
    return "ok", "No pending restart detected"


# ---- UAC status ----

def parse_uac_status(output):
    items = []
    lua_m = re.search(r"EnableLUA:\s*(\d+)", output)
    consent_m = re.search(r"ConsentPromptBehaviorAdmin:\s*(\d+)", output)
    desktop_m = re.search(r"PromptOnSecureDesktop:\s*(\d+)", output)
    if lua_m:
        items.append("UAC is ENABLED" if lua_m.group(1) == "1" else "UAC is DISABLED")
    if consent_m:
        items.append(f"Admin consent prompt level: {consent_m.group(1)} (default is 5)")
    if desktop_m:
        items.append("Secure desktop prompts: on" if desktop_m.group(1) == "1" else "Secure desktop prompts: off")
    return items or ["Could not read UAC settings — see full console."]


def classify_uac(output):
    lua_m = re.search(r"EnableLUA:\s*(\d+)", output)
    consent_m = re.search(r"ConsentPromptBehaviorAdmin:\s*(\d+)", output)
    if not lua_m:
        return "error", "Could not read UAC settings"
    if lua_m.group(1) == "0":
        return "error", "UAC is disabled"
    if consent_m and consent_m.group(1) != "5":
        return "warn", f"Non-default prompt level ({consent_m.group(1)})"
    return "ok", "Default level"


# ---- Remote Desktop (RDP) status ----

def parse_rdp_status(output):
    m = re.search(r"fDenyTSConnections:\s*(\d+)", output)
    if not m:
        return ["Could not read RDP status — see full console."]
    return ["Remote Desktop is ENABLED"] if m.group(1) == "0" else ["Remote Desktop is disabled"]


def classify_rdp(output):
    m = re.search(r"fDenyTSConnections:\s*(\d+)", output)
    if not m:
        return "error", "Could not read RDP status"
    return ("warn", "Enabled") if m.group(1) == "0" else ("ok", "Disabled")


# ---- Open listening ports ----

def parse_network_ports(output):
    rows = _parse_format_table_rows(output, min_cols=2)
    items = []
    for r in rows:
        addr = r[0]
        port = r[1] if len(r) > 1 else "?"
        proc = r[2] if len(r) > 2 and r[2].strip() else "Unknown"
        items.append(f"Port {port} — {proc} ({addr})")
    return items or ["No listening ports found — see full console."]


def classify_network_ports(output):
    rows = _parse_format_table_rows(output, min_cols=2)
    if not rows:
        return "ok", "No listening ports detected"
    unresolved = [r for r in rows if len(r) < 3 or not r[2].strip()]
    if unresolved:
        return "warn", f"{len(unresolved)} of {len(rows)} port(s) with an unidentified process"
    return "ok", f"{len(rows)} listening port(s)"


# ---- Recent Windows Event Log errors/criticals ----

def _parse_format_list_records(output):
    """Parse a `Format-List` block containing one or more records — each
    record is "Key : Value" lines with a blank line between records."""
    records = []
    current = {}
    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            if current:
                records.append(current)
                current = {}
            continue
        if ":" in line and re.match(r"^\S", line):
            key, _, val = line.partition(":")
            current[key.strip()] = val.strip()
        elif current:
            # Wrapped continuation of the previous field (usually Message).
            last_key = list(current.keys())[-1]
            current[last_key] += " " + line.strip()
    if current:
        records.append(current)
    return records


def parse_event_log_errors(output):
    if not output.strip() or "no events were found" in output.lower():
        return ["No critical/error events found in the last check."]
    records = _parse_format_list_records(output)
    items = []
    for r in records:
        msg = r.get("Message", "").strip()
        if len(msg) > 140:
            msg = msg[:140] + "…"
        items.append(
            f"[{r.get('LevelDisplayName', '?')}] {r.get('LogName', '?')} "
            f"(ID {r.get('Id', '?')}) — {r.get('ProviderName', '?')} @ {r.get('TimeCreated', '?')}: {msg}"
        )
    return items or ["Could not read Event Log — see full console."]


def classify_event_log_errors(output):
    if not output.strip() or "no events were found" in output.lower():
        return "ok", "No recent critical/error events"
    records = _parse_format_list_records(output)
    if not records:
        return "ok", "No recent critical/error events"
    if any(r.get("LevelDisplayName", "").strip().lower() == "critical" for r in records):
        return "error", f"{len(records)} recent event(s), including Critical"
    return "warn", f"{len(records)} recent error event(s)"


# ---- Defender signature age ----

def parse_defender_sig_age(output):
    age_m = re.search(r"AgeDays:\s*(-?\d+)", output)
    last_m = re.search(r"LastUpdated:\s*(.+)", output)
    if not age_m:
        return ["Could not determine signature age — see full console."]
    age = int(age_m.group(1))
    last = last_m.group(1).strip() if last_m else "unknown"
    day_word = "day" if age == 1 else "days"
    return [f"Signatures last updated {age} {day_word} ago ({last})"]


def classify_defender_sig_age(output):
    m = re.search(r"AgeDays:\s*(-?\d+)", output)
    if not m:
        return "error", "Could not read signature age"
    age = int(m.group(1))
    if age >= 7:
        return "error", f"{age} days old"
    if age >= 3:
        return "warn", f"{age} days old"
    return "ok", f"{age} day(s) old"


# ---- Secure Boot / TPM status ----

def parse_secureboot_tpm(output):
    items = []
    sb_m = re.search(r"SecureBoot:\s*(\S+)", output)
    if sb_m:
        val = sb_m.group(1)
        items.append({"True": "Secure Boot: Enabled", "False": "Secure Boot: Disabled"}.get(val, f"Secure Boot: {val}"))
    for label, key in [("TPM present", "TpmPresent"), ("TPM ready", "TpmReady"), ("TPM enabled", "TpmEnabled")]:
        m = re.search(fr"{key}:\s*(\S+)", output)
        if m:
            items.append(f"{label}: {m.group(1)}")
    if not items:
        return ["Could not read Secure Boot/TPM status — see full console."]
    return items


def classify_secureboot_tpm(output):
    sb_m = re.search(r"SecureBoot:\s*(\S+)", output)
    tpm_present_m = re.search(r"TpmPresent:\s*(\S+)", output)
    tpm_ready_m = re.search(r"TpmReady:\s*(\S+)", output)
    tpm_enabled_m = re.search(r"TpmEnabled:\s*(\S+)", output)
    if not sb_m and not tpm_present_m:
        return "error", "Could not read Secure Boot / TPM status"
    sb_ok = bool(sb_m and sb_m.group(1) == "True")
    tpm_ok = bool(
        tpm_present_m and tpm_present_m.group(1) == "True"
        and tpm_ready_m and tpm_ready_m.group(1) == "True"
        and tpm_enabled_m and tpm_enabled_m.group(1) == "True"
    )
    if sb_ok and tpm_ok:
        return "ok", "Secure Boot and TPM both enabled"
    missing = [name for name, ok in (("Secure Boot", sb_ok), ("TPM", tpm_ok)) if not ok]
    return "warn", f"{' and '.join(missing)} not fully enabled — see Windows 11 hardware requirements"


# ---- GET tab parsers/classifiers ----

def _generic_lines_parser(output, empty_msg="No data returned — see full console."):
    items = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
    return items or [empty_msg]


def _format_list_items(output, empty_msg="No data returned — see full console."):
    records = _parse_format_list_records(output)
    items = []
    for r in records:
        items.append(" | ".join(f"{k}: {v}" for k, v in r.items() if v))
    return items or [empty_msg]


def _format_table_items(output, columns, empty_msg="No data returned — see full console."):
    rows = _parse_format_table_rows(output, min_cols=1)
    items = []
    for r in rows:
        parts = [f"{columns[i]}: {r[i]}" for i in range(min(len(columns), len(r))) if r[i].strip()]
        if parts:
            items.append(" — ".join(parts))
    return items or [empty_msg]


parse_hwid_info = lambda output: _generic_lines_parser(output, "Could not read hardware identity — see full console.")
parse_ram_info = lambda output: _generic_lines_parser(output, "Could not read RAM info — see full console.")
parse_bios_info = lambda output: _generic_lines_parser(output, "Could not read BIOS info — see full console.")
parse_proxy_config = lambda output: _generic_lines_parser(output, "Could not read proxy config — see full console.")
parse_domain_status = lambda output: _generic_lines_parser(output, "Could not read domain status — see full console.")
parse_password_policy = lambda output: _generic_lines_parser(output, "Could not read password policy — see full console.")
parse_logged_in_users = lambda output: _generic_lines_parser(output, "No active sessions found.")
parse_public_ip = lambda output: _generic_lines_parser(output, "Could not determine public IP.")
parse_cpu_info = lambda output: _format_list_items(output, "Could not read CPU info — see full console.")
parse_gpu_info = lambda output: _format_list_items(output, "Could not read GPU info — see full console.")
parse_page_file_info = lambda output: _format_list_items(output, "Could not read page file info — see full console.")
parse_ip_config = lambda output: _format_list_items(output, "Could not read IP configuration — see full console.")
parse_usb_devices = lambda output: _format_table_items(output, ["Device", "Status"], "No USB devices found.")
parse_network_adapters = lambda output: _format_table_items(
    output, ["Adapter", "Description", "MAC", "LinkSpeed", "Status"], "No network adapters found.")
parse_local_accounts_audit = lambda output: _format_table_items(
    output, ["Name", "Enabled", "PasswordRequired", "PasswordExpires", "LastLogon"], "Could not read local accounts.")
parse_installed_av_products = lambda output: _format_table_items(
    output, ["Product", "ProductState"], "No third-party AV registered with Security Center.")
parse_network_shares = lambda output: _format_table_items(output, ["Share", "Path", "Description"], "No SMB shares found.")
parse_printers_info = lambda output: _format_table_items(output, ["Printer", "Default", "Status"], "No printers found.")


def parse_battery_health(output):
    if "NoBattery" in output:
        return ["No battery detected (likely a desktop)."]
    return _generic_lines_parser(output, "Could not read battery health — see full console.")


def classify_battery_health(output):
    if "NoBattery" in output:
        return "ok", "No battery (desktop)"
    m = re.search(r"WearPercent:\s*(-?[\d.]+)", output)
    if not m:
        return "ok", "Battery present"
    wear = float(m.group(1))
    if wear >= 30:
        return "error", f"{wear}% capacity wear"
    if wear >= 15:
        return "warn", f"{wear}% capacity wear"
    return "ok", f"{wear}% capacity wear"


def parse_wifi_status(output):
    keep = ("SSID", "Signal", "State", "Authentication", "Radio type")
    items = [ln.strip() for ln in output.splitlines() if ln.strip() and any(k in ln for k in keep)]
    return items or ["No connected Wi-Fi interface found (may be wired or Wi-Fi off)."]


def parse_smb1_status(output):
    return _generic_lines_parser(output, "Could not read SMBv1 feature state — see full console.")


def classify_smb1_status(output):
    m = re.search(r"SMB1State:\s*(\S+)", output)
    if not m:
        return "info", "Could not determine"
    if m.group(1) == "Enabled":
        return "warn", "SMBv1 is enabled (legacy protocol, disable if unused)"
    if m.group(1) == "Disabled":
        return "ok", "SMBv1 disabled"
    return "info", m.group(1)


def parse_remote_access_tools(output):
    return _generic_lines_parser(output, "None of the common third-party remote-access tools were detected.")


def classify_remote_access_tools(output):
    found = [ln for ln in output.splitlines() if ln.strip().startswith("Detected:")]
    if found:
        return "warn", f"{len(found)} remote-access tool(s) present — verify authorized"
    return "ok", "None detected"


def parse_browser_versions(output):
    return _generic_lines_parser(output, "No common browsers found in their default install locations.")


def parse_crash_history(output):
    return _generic_lines_parser(output, "No recent application crashes or BSOD events found.")


def classify_crash_history(output):
    hits = [ln for ln in output.splitlines() if ln.strip().startswith(("AppCrash:", "BSOD:"))]
    bsod = [ln for ln in hits if ln.strip().startswith("BSOD:")]
    if bsod:
        return "error", f"{len(bsod)} recent BSOD event(s)"
    if hits:
        return "warn", f"{len(hits)} recent application crash(es)"
    return "ok", "No recent crashes found"


def parse_win11_readiness(output):
    return _generic_lines_parser(output, "Could not read Windows 11 readiness signals — see full console.")


def classify_win11_readiness(output):
    sb_m = re.search(r"SecureBoot:\s*(\S+)", output)
    tpm_m = re.search(r"TPMVersion:\s*(\S+)", output)
    ram_m = re.search(r"RAM_GB:\s*([\d.]+)", output)
    disk_m = re.search(r"SystemDrive_GB:\s*([\d.]+)", output)
    reasons = []
    if not sb_m or sb_m.group(1) != "True":
        reasons.append("Secure Boot not confirmed enabled")
    if not tpm_m or not tpm_m.group(1).startswith("2."):
        reasons.append("TPM 2.0 not confirmed")
    if ram_m and float(ram_m.group(1)) < 4:
        reasons.append("RAM below 4GB minimum")
    if disk_m and float(disk_m.group(1)) < 64:
        reasons.append("system drive below 64GB minimum")
    if reasons:
        return "warn", "Not confirmed ready: " + "; ".join(reasons)
    return "ok", "Meets the TPM/Secure Boot/RAM/disk minimums checked here"


def with_items(fn, parser):
    """Wrap a check function so its job result includes extra['items'] —
    the short, curated list Key Info shows instead of raw/filtered text."""
    def inner():
        output = fn()
        return output, {"items": parser(output)}
    return inner


def with_status(fn, parser, classifier):
    """Like with_items, but for checks that need a precise ok/warn/error
    call (UAC level, RDP on/off, signature age, ...) rather than the
    generic success/warning keyword scan classify_result() falls back to."""
    def inner():
        output = fn()
        status, detail = classifier(output)
        return output, {"items": parser(output), "status": status, "detail": detail}
    return inner


# ---------------------------------------------------------------------------
# Silent / scheduled mode (unchanged behavior, invoked via `python app.py --silent`)
# ---------------------------------------------------------------------------

def run_silent_scan():
    os.makedirs(LOGS_DIR, exist_ok=True)
    init_db()
    settings = load_settings()
    purge_old_history(settings)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_path = os.path.join(LOGS_DIR, f"scan_{timestamp}.log")

    warnings = []
    lines = [f"PC Maintenance Dashboard - Silent Scan - {datetime.now()}\n"]

    # Each check below uses the same action key as its dashboard counterpart
    # ("os_updates", "app_updates", ...) so a scheduled scan and a manual
    # "Refresh checks" click diff against each other in Recent Activity,
    # instead of scheduled runs living in their own separate history.
    os_updates = check_os_updates()
    lines.append("=== OS Updates ===\n" + os_updates)
    os_pending = "No pending OS updates found." not in os_updates
    if os_pending:
        warnings.append("OS updates pending")
    log_action("os_updates", "OS Updates (scheduled scan)", os_updates, {
        "status": "warn" if os_pending else "ok",
        "detail": "Updates pending" if os_pending else "Up to date",
        "items": parse_os_update_titles(os_updates),
    })

    app_updates = check_app_updates()
    lines.append("\n=== App Updates (winget) ===\n" + app_updates)
    app_pending = bool(re.search(r"\d+\s+upgrades? available", app_updates)) or " Upgrade Available" in app_updates
    if app_pending:
        warnings.append("App updates available")
    log_action("app_updates", "App Updates (scheduled scan)", app_updates, {
        "status": "warn" if app_pending else "ok",
        "detail": "Updates available" if app_pending else "Up to date",
        "items": parse_winget_updates(app_updates),
    })

    defender = check_defender_status()
    lines.append("\n=== Defender Status ===\n" + defender)
    protected = "RealTimeProtectionEnabled" in defender and "True" in defender.split("RealTimeProtectionEnabled")[1][:20]
    if not protected:
        warnings.append("Real-time protection may be off")
    log_action("defender", "Defender Protection (scheduled scan)", defender, {
        "status": "ok" if protected else "error",
        "detail": "Enabled" if protected else "Check manually",
    })

    disk_status, disk_report, disk_items = check_disk_space(settings["disk_threshold_percent"])
    lines.append("\n=== Disk Space ===\n" + disk_report)
    if disk_status == "warn":
        warnings.append("Low disk space on one or more drives")
    log_action("disk", "Disk Space (scheduled scan)", disk_report, {
        "status": disk_status,
        "detail": "OK" if disk_status == "ok" else "Low on one or more drives",
        "items": disk_items,
    })

    # Uptime, OS-update compliance, and a resource-usage sample are all
    # cheap to grab, so they ride along with every scheduled scan too —
    # that's what turns them from a single point-in-time reading into an
    # actual trend on the Analytics tab.
    uptime_out = check_uptime()
    lines.append("\n=== System Uptime ===\n" + uptime_out)
    up_status, up_detail = classify_uptime(uptime_out)
    if up_status != "ok":
        warnings.append(up_detail)
    log_action("uptime", "System Uptime & Boot Time (scheduled scan)", uptime_out, {
        "status": up_status, "detail": up_detail, "items": parse_uptime(uptime_out),
    })

    os_age_out = check_os_update_age()
    lines.append("\n=== Days Since Last OS Update ===\n" + os_age_out)
    age_status, age_detail = classify_os_update_age(os_age_out)
    if age_status != "ok":
        warnings.append(age_detail)
    log_action("os_update_age", "Days Since Last OS Update Installed (scheduled scan)", os_age_out, {
        "status": age_status, "detail": age_detail, "items": parse_os_update_age(os_age_out),
    })

    # Resource usage is a single instantaneous sample — a busy moment at
    # scan time doesn't necessarily mean anything is wrong, so it's logged
    # for the Analytics trend chart but deliberately left out of the toast
    # notification (unlike the checks above, which reflect real state).
    resource_out = check_resource_usage()
    lines.append("\n=== Resource Usage ===\n" + resource_out)
    res_status, res_detail = classify_resource_usage(resource_out)
    log_action("resource_usage", "Resource Usage Snapshot (scheduled scan)", resource_out, {
        "status": res_status, "detail": res_detail, "items": parse_resource_usage(resource_out),
    })

    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    summary = "All checks look good." if not warnings else "; ".join(warnings)
    if settings.get("notifications_enabled", True):
        send_toast_notification("PC Maintenance Dashboard", summary)

    print(summary)


# ---------------------------------------------------------------------------
# Background job manager — the web UI polls these instead of blocking a
# Tkinter thread. Every long-running command runs in a worker thread and
# reports into JOBS[job_id], which the frontend polls every ~800ms.
# ---------------------------------------------------------------------------

JOBS = {}
JOBS_LOCK = threading.Lock()


def start_job(fn, *args, action=None, label=None, **kwargs):
    job_id = uuid.uuid4().hex
    with JOBS_LOCK:
        JOBS[job_id] = {"status": "running", "output": "", "extra": {}}

    def worker():
        try:
            result = fn(*args, **kwargs)
            if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
                output, extra = result
            else:
                output, extra = result, {}
            if action:
                res, summary, diff = log_action(action, label or action, output, extra)
                extra.setdefault("status", res)
                extra.setdefault("detail", summary)
                if diff:
                    extra["diff"] = diff
            with JOBS_LOCK:
                JOBS[job_id] = {"status": "done", "output": output, "extra": extra}
        except Exception as e:
            err_output = f"[Error] {e}"
            if action:
                log_action(action, label or action, err_output, {"status": "error"})
            with JOBS_LOCK:
                JOBS[job_id] = {"status": "error", "output": err_output, "extra": {}}

    threading.Thread(target=worker, daemon=True).start()
    return job_id


# ---- wrappers that attach dashboard card status to their raw output ----

def _job_os_updates():
    out = check_os_updates()
    pending = "No pending OS updates found." not in out
    return out, {"card": "os_updates", "status": "warn" if pending else "ok",
                 "detail": "Updates pending" if pending else "Up to date",
                 "items": parse_os_update_titles(out)}


def _job_app_updates():
    out = check_app_updates()
    pending = bool(re.search(r"\d+\s+upgrades? available", out)) or " Upgrade Available" in out
    return out, {"card": "app_updates", "status": "warn" if pending else "ok",
                 "detail": "Updates available" if pending else "Up to date",
                 "items": parse_winget_updates(out)}


def _job_defender():
    out = check_defender_status()
    protected = "RealTimeProtectionEnabled" in out and "True" in out.split("RealTimeProtectionEnabled")[1][:20]
    return out, {"card": "defender", "status": "ok" if protected else "error",
                 "detail": "Enabled" if protected else "Check manually",
                 "items": parse_defender_status(out)}


def _job_disk(threshold):
    status, report, items = check_disk_space(threshold)
    return report, {"card": "disk", "status": status,
                     "detail": "OK" if status == "ok" else "Low on one or more drives",
                     "items": items}


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Local endpoint-management layer
# ---------------------------------------------------------------------------

def _utcnow():
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def _ps_json(script, timeout=45):
    if os.name != "nt":
        return None
    wrapped = f"& {{ {script} }} | ConvertTo-Json -Depth 6 -Compress"
    proc = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped],
                          capture_output=True, text=True, timeout=timeout, shell=False)
    if proc.returncode != 0:
        return None
    text = proc.stdout.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def collect_device_snapshot():
    data = {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor(),
        "current_user": os.environ.get("USERNAME") or os.environ.get("USER") or "Unknown",
        "collected_at": _utcnow(),
    }
    ps = _ps_json(r"""
      $cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS;
      $os=Get-CimInstance Win32_OperatingSystem; $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
      $gpu=Get-CimInstance Win32_VideoController | Select-Object -First 1;
      $net=Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled} | Select-Object -First 1;

      # BIOS-reported serial numbers are frequently left at a generic
      # placeholder by the motherboard/OEM (e.g. "To Be Filled By O.E.M.").
      # Fall back to the chassis or baseboard serial when that happens, and
      # surface $null (rather than the placeholder text) if nothing usable
      # is found so the UI can show a clear "not provided" message instead.
      $placeholder = '(?i)^\s*(to be filled by o\.?e\.?m\.?|system serial number|default string|none|n/?a|not specified|not available|invalid|0+)\s*$'
      $serial = $bios.SerialNumber
      if ([string]::IsNullOrWhiteSpace($serial) -or $serial -match $placeholder) {
        $csp = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
        $board = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
        $serial = @($csp.IdentifyingNumber, $board.SerialNumber) |
          Where-Object { $_ -and $_ -notmatch $placeholder } |
          Select-Object -First 1
      }

      # LastBootUpTime comes back as a .NET DateTime from Get-CimInstance;
      # format it explicitly as UTC ISO-8601 so it survives ConvertTo-Json
      # (and later JS Date parsing) without locale-dependent ambiguity.
      $lastBoot = $null
      if ($os.LastBootUpTime) { $lastBoot = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

      [pscustomobject]@{
        Manufacturer=$cs.Manufacturer; Model=$cs.Model; SerialNumber=$serial;
        Domain=$cs.Domain; TotalRAMGB=[math]::Round($cs.TotalPhysicalMemory/1GB,1);
        WindowsEdition=$os.Caption; WindowsBuild=$os.BuildNumber; LastBoot=$lastBoot;
        CPU=$cpu.Name; GPU=$gpu.Name; IPAddress=($net.IPAddress | Select-Object -First 1);
        MACAddress=$net.MACAddress
      }
    """)
    if isinstance(ps, dict):
        data.update({k: v for k, v in ps.items() if v is not None})
    conn = get_db()
    conn.execute("INSERT INTO device_snapshots(collected_at,data_json) VALUES(?,?)",
                 (data["collected_at"], json.dumps(data)))
    conn.commit(); conn.close()
    return data


def _command_state(script):
    value = _ps_json(script)
    return value


def collect_endpoint_state():
    state = {"collected_at": _utcnow(), "device": collect_device_snapshot()}
    if os.name != "nt":
        state.update({"collection_status": "unknown", "collection_error": "Windows-only checks are unavailable on this host."})
        return state
    state["firewall"] = _command_state("Get-NetFirewallProfile | Select-Object Name,Enabled")
    state["defender"] = _command_state("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge")
    state["bitlocker"] = _command_state("Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus,VolumeStatus")
    state["secure_boot"] = _command_state("[pscustomobject]@{Enabled=(Confirm-SecureBootUEFI -ErrorAction SilentlyContinue)}")
    state["rdp"] = _command_state("$v=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections; [pscustomobject]@{Enabled=($v -eq 0)}")
    state["last_update"] = _command_state(
        "$h=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1; "
        "$installed=$null; if ($h -and $h.InstalledOn) { $installed=$h.InstalledOn.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }; "
        "[pscustomobject]@{InstalledOn=$installed; HotFixID=$h.HotFixID}"
    )
    state["disks"] = _command_state("Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\" | Select-Object DeviceID,@{n='FreePercent';e={[math]::Round(100*$_.FreeSpace/$_.Size,1)}}")
    state["pending_reboot"] = _command_state("""
      $r=(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or
         (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or
         ($null -ne (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue));
      [pscustomobject]@{Required=[bool]$r}
    """)
    state["local_accounts"] = _command_state("Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,PasswordExpires,LastLogon")
    state["local_admins"] = _command_state("Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectClass,PrincipalSource")
    state["startup"] = _command_state("Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User")
    state["listening_ports"] = _command_state("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess")
    state["collection_status"] = "ok"
    return state


def _as_list(value):
    if value is None: return []
    return value if isinstance(value, list) else [value]


def _apply_policy_rules(conn, rules):
    """Make a profile's rules the effective rules for the local endpoint.

    Policy profiles are the editable source of truth.  The ``policies``
    table is the local endpoint's materialized policy set used by the
    compliance evaluator.  Keeping the synchronization in one helper
    prevents profile saves and device assignments from behaving
    differently.
    """
    now = _utcnow()
    valid_severities = {"low", "medium", "high", "critical"}
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        policy_key = str(rule.get("policy_key") or "")
        if not policy_key:
            continue
        enabled = int(bool(rule.get("enabled")))
        severity = str(rule.get("severity") or "medium").lower()
        if severity not in valid_severities:
            severity = "medium"
        config = rule.get("config_json", {})
        if isinstance(config, str):
            try:
                config = json.dumps(json.loads(config or "{}"))
            except (TypeError, ValueError):
                config = "{}"
        else:
            config = json.dumps(config if isinstance(config, dict) else {})
        conn.execute(
            "UPDATE policies SET enabled=?,severity=?,config_json=? WHERE policy_key=?",
            (enabled, severity, config, policy_key),
        )
        if not enabled:
            # A disabled requirement cannot remain an active endpoint
            # finding. Resolve it immediately so Overview and Compliance
            # reflect a saved/assigned profile without requiring a scan.
            conn.execute(
                "UPDATE findings SET status='Resolved',last_seen=?,resolved_at=? "
                "WHERE finding_key=? AND status!='Resolved'",
                (now, now, "policy:" + policy_key),
            )


def evaluate_policies(state):
    conn = get_db()
    # Heal stale findings left by earlier builds where disabled policies
    # were simply skipped during evaluation.
    now = _utcnow()
    for disabled in conn.execute("SELECT policy_key FROM policies WHERE enabled=0").fetchall():
        conn.execute(
            "UPDATE findings SET status='Resolved',last_seen=?,resolved_at=? "
            "WHERE finding_key=? AND status!='Resolved'",
            (now, now, "policy:" + disabled["policy_key"]),
        )
    policies = conn.execute("SELECT * FROM policies WHERE enabled=1").fetchall()
    results = []
    for row in policies:
        key, severity = row["policy_key"], row["severity"]
        cfg = json.loads(row["config_json"] or "{}")
        status, title, details = "unknown", key.replace("_"," ").title(), "Could not collect the required state."
        try:
            if key == "firewall_required":
                vals = _as_list(state.get("firewall")); ok = bool(vals) and all(bool(x.get("Enabled")) for x in vals)
                status, details = ("compliant" if ok else "noncompliant"), ("All firewall profiles enabled." if ok else "One or more firewall profiles are disabled.")
            elif key == "defender_required":
                d=state.get("defender") or {}; ok=bool(d.get("AntivirusEnabled")) and bool(d.get("RealTimeProtectionEnabled"))
                status, details=("compliant" if ok else "noncompliant"), ("Defender protection is active." if ok else "Defender antivirus or real-time protection is disabled.")
            elif key == "bitlocker_required":
                vals=_as_list(state.get("bitlocker")); ok=bool(vals) and all(str(x.get("ProtectionStatus")).lower() in ("on","1") for x in vals)
                status, details=("compliant" if ok else "noncompliant"), ("BitLocker protection is active." if ok else "One or more volumes are not protected by BitLocker.")
            elif key == "secure_boot_required":
                ok=bool((state.get("secure_boot") or {}).get("Enabled"))
                status, details=("compliant" if ok else "noncompliant"), ("Secure Boot is enabled." if ok else "Secure Boot is disabled or unavailable.")
            elif key == "rdp_allowed":
                enabled=bool((state.get("rdp") or {}).get("Enabled")); ok=not enabled
                status, details=("compliant" if ok else "noncompliant"), ("Remote Desktop is disabled." if ok else "Remote Desktop is enabled.")
            elif key == "maximum_signature_age_days":
                age=(state.get("defender") or {}).get("AntivirusSignatureAge")
                status="unknown" if age is None else ("compliant" if int(age)<=int(cfg.get("days",3)) else "noncompliant")
                details=f"Defender signature age: {age if age is not None else 'unknown'} day(s)."
            elif key == "minimum_free_disk_percent":
                vals=_as_list(state.get("disks")); bad=[x for x in vals if float(x.get("FreePercent",100))<float(cfg.get("percent",15))]
                status="unknown" if not vals else ("noncompliant" if bad else "compliant")
                details="Low disk space: "+", ".join(f"{x.get('DeviceID')} {x.get('FreePercent')}%" for x in bad) if bad else "All fixed disks meet the free-space threshold."
            elif key == "pending_reboot":
                required=bool((state.get("pending_reboot") or {}).get("Required")); status="noncompliant" if required else "compliant"
                details="A restart is required." if required else "No pending restart detected."
            elif key == "maximum_update_age_days":
                raw=(state.get("last_update") or {}).get("InstalledOn")
                if raw:
                    try:
                        dt=datetime.fromisoformat(str(raw).replace("Z",""))
                        age=(datetime.now()-dt).days; status="compliant" if age<=int(cfg.get("days",30)) else "noncompliant"
                        details=f"Last installed Windows update was {age} day(s) ago."
                    except Exception: status="unknown"
            finding_key="policy:"+key
            if status=="noncompliant":
                old=conn.execute("SELECT id FROM findings WHERE finding_key=?",(finding_key,)).fetchone()
                if old:
                    conn.execute("UPDATE findings SET severity=?,title=?,details=?,status='Open',last_seen=?,resolved_at=NULL WHERE finding_key=?",
                                 (severity,title,details,now,finding_key))
                else:
                    conn.execute("INSERT INTO findings(finding_key,policy_key,severity,title,details,status,first_seen,last_seen) VALUES(?,?,?,?,?,'Open',?,?)",
                                 (finding_key,key,severity,title,details,now,now))
            elif status=="compliant":
                conn.execute("UPDATE findings SET status='Resolved',last_seen=?,resolved_at=? WHERE finding_key=? AND status!='Resolved'",
                             (now,now,finding_key))
            results.append({"policy_key":key,"severity":severity,"status":status,"title":title,"details":details})
        except Exception as exc:
            results.append({"policy_key":key,"severity":severity,"status":"unknown","title":title,"details":str(exc)})
    conn.commit(); conn.close()
    return results


def clear_temp_files():
    """Clear entries from the temp folder used by this app's Windows account."""
    temp_dir = os.path.abspath(tempfile.gettempdir())
    if not os.path.isdir(temp_dir):
        return 1, f"Temp folder was not found: {temp_dir}"

    removed = 0
    skipped = 0
    errors = []

    def remove_readonly(func, path, _exc_info):
        os.chmod(path, stat.S_IWRITE)
        func(path)

    try:
        entries = list(os.scandir(temp_dir))
    except OSError as exc:
        return 1, f"Could not read temp folder {temp_dir}: {exc}"

    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path, onerror=remove_readonly)
            else:
                try:
                    os.chmod(entry.path, stat.S_IWRITE)
                except OSError:
                    pass
                os.unlink(entry.path)
            removed += 1
        except FileNotFoundError:
            # Another process already removed this entry after enumeration.
            continue
        except OSError as exc:
            skipped += 1
            if len(errors) < 5:
                errors.append(f"{entry.name}: {exc}")

    output = [
        f"Temp folder: {temp_dir}",
        f"Removed {removed} item(s); skipped {skipped} item(s).",
    ]
    if errors:
        output.append("Skipped items (usually files currently in use):")
        output.extend(f"- {message}" for message in errors)
    return 0, "\n".join(output)


REMEDIATIONS = {
    "enable_firewall": (["powershell","-NoProfile","-Command","Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"], False),
    "disable_rdp": (["powershell","-NoProfile","-Command","Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1"], False),
    "update_defender": (["powershell","-NoProfile","-Command","Update-MpSignature"], False),
    "defender_quick_scan": (["powershell","-NoProfile","-Command","Start-MpScan -ScanType QuickScan"], False),
    "enable_uac": (["powershell","-NoProfile","-Command","Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1"], True),
    "repair_windows": (["powershell","-NoProfile","-Command","DISM /Online /Cleanup-Image /RestoreHealth; sfc /scannow"], True),
    "flush_dns": (["ipconfig","/flushdns"], False),
    "clear_temp": (None, False),
    "restart_spooler": (["powershell","-NoProfile","-Command","Restart-Service Spooler"], False),
}

def run_remediation(action_key, finding_id=None):
    if action_key not in REMEDIATIONS:
        raise ValueError("Unknown remediation")
    cmd, reboot = REMEDIATIONS[action_key]; start=_utcnow()
    conn=get_db(); cur=conn.execute("INSERT INTO remediations(finding_id,action_key,started_at,reboot_required) VALUES(?,?,?,?)",
                                   (finding_id,action_key,start,int(reboot))); rid=cur.lastrowid; conn.commit()
    try:
        if action_key == "clear_temp":
            code, output = clear_temp_files()
        else:
            proc=subprocess.run(cmd,capture_output=True,text=True,timeout=900,shell=False)
            output=(proc.stdout or "")+("\n"+proc.stderr if proc.stderr else "")
            code=proc.returncode
        result="ok" if code==0 else "error"
    except Exception as exc:
        output=str(exc); result="error"; code=-1
    conn.execute("UPDATE remediations SET finished_at=?,result=?,exit_code=?,output=? WHERE id=?",
                 (_utcnow(),result,code,output[-12000:],rid)); conn.commit(); conn.close()
    return {"id":rid,"result":result,"exit_code":code,"output":output,"reboot_required":reboot}


# ---------------------------------------------------------------------------
# Settings panels — the small per-feature menus opened from a tile (e.g.
# clicking the "UAC" tile opens a menu to enable/disable UAC, change the
# admin consent prompt level, and toggle the secure desktop, instead of a
# single one-shot status check). Each panel has a get_* (reads current
# state) and set_* (applies only the keys present in the posted payload).
# ---------------------------------------------------------------------------

def _re1(pattern, text):
    m = re.search(pattern, text or "")
    return m.group(1) if m else None


def _ps_bool(value):
    """Normalize a PowerShell 'True'/'False'/'1'/'0'/None string to a Python bool or None."""
    if value is None:
        return None
    v = str(value).strip()
    if v in ("True", "1"):
        return True
    if v in ("False", "0"):
        return False
    return None


def run_ps_apply(cmds):
    """Run one or more PowerShell commands meant to *change* a setting, and
    actually detect whether each one succeeded, instead of assuming success
    just because the process exited. Some cmdlets (notably Set-MpPreference
    when Windows Defender Tamper Protection is on) fail silently under a
    default $ErrorActionPreference, so this forces terminating errors and
    catches them per-command.

    Returns (raw_output, ok, error_messages).
    """
    if not cmds:
        return "", True, []
    script_lines = ["$ErrorActionPreference = 'Stop'"]
    for i, cmd in enumerate(cmds):
        script_lines.append(
            f"try {{ {cmd} | Out-Null; Write-Host 'CMD_OK_{i}' }} "
            f"catch {{ Write-Host ('CMD_ERROR_{i}: ' + $_.Exception.Message) }}"
        )
    output = run_powershell("; ".join(script_lines))
    errors = re.findall(r"CMD_ERROR_\d+: (.+)", output)
    ok_count = len(re.findall(r"CMD_OK_\d+", output))
    ok = ok_count == len(cmds) and not errors
    return output, ok, errors


def get_uac_settings():
    output = run_powershell(
        "$k = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "-ErrorAction SilentlyContinue; "
        "Write-Host ('EnableLUA=' + $k.EnableLUA); "
        "Write-Host ('ConsentPromptBehaviorAdmin=' + $k.ConsentPromptBehaviorAdmin); "
        "Write-Host ('PromptOnSecureDesktop=' + $k.PromptOnSecureDesktop)"
    )
    consent = _re1(r"ConsentPromptBehaviorAdmin=(\S+)", output)
    return {
        "enable_lua": _ps_bool(_re1(r"EnableLUA=(\S+)", output)),
        "consent_prompt_behavior_admin": int(consent) if consent and consent.isdigit() else None,
        "prompt_on_secure_desktop": _ps_bool(_re1(r"PromptOnSecureDesktop=(\S+)", output)),
    }


def set_uac_settings(data):
    cmds = []
    if "enable_lua" in data:
        cmds.append(
            "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            f"-Name EnableLUA -Value {1 if data['enable_lua'] else 0}"
        )
    if "consent_prompt_behavior_admin" in data:
        try:
            level = int(data["consent_prompt_behavior_admin"])
        except (TypeError, ValueError):
            raise ValueError("Admin approval prompt level must be a number 0-5")
        if not 0 <= level <= 5:
            raise ValueError("Admin approval prompt level must be between 0 and 5")
        cmds.append(
            "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            f"-Name ConsentPromptBehaviorAdmin -Value {level}"
        )
    if "prompt_on_secure_desktop" in data:
        cmds.append(
            "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            f"-Name PromptOnSecureDesktop -Value {1 if data['prompt_on_secure_desktop'] else 0}"
        )
    return run_ps_apply(cmds)


def get_firewall_settings():
    output = run_powershell("Get-NetFirewallProfile | ForEach-Object { Write-Host ($_.Name + '=' + $_.Enabled) }")
    result = {}
    for name, key in (("Domain", "domain"), ("Private", "private"), ("Public", "public")):
        result[key] = _ps_bool(_re1(rf"{name}=(\S+)", output))
    return result


def set_firewall_settings(data):
    mapping = {"domain": "Domain", "private": "Private", "public": "Public"}
    cmds = []
    for key, ps_name in mapping.items():
        if key in data:
            cmds.append(f"Set-NetFirewallProfile -Profile {ps_name} -Enabled {'True' if data[key] else 'False'}")
    return run_ps_apply(cmds)


def get_rdp_settings():
    output = run_powershell(
        "$v = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
        "-Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections; "
        "Write-Host ('fDenyTSConnections=' + $v); "
        "$n = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
        "-Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication; "
        "Write-Host ('UserAuthentication=' + $n)"
    )
    deny = _re1(r"fDenyTSConnections=(\S+)", output)
    nla = _re1(r"UserAuthentication=(\S+)", output)
    return {
        "enabled": (deny == "0") if deny is not None else None,
        "require_nla": (nla == "1") if nla is not None else None,
    }


def set_rdp_settings(data):
    cmds = []
    if "enabled" in data:
        cmds.append(
            "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
            f"-Name fDenyTSConnections -Value {0 if data['enabled'] else 1}"
        )
    if "require_nla" in data:
        cmds.append(
            "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
            f"-Name UserAuthentication -Value {1 if data['require_nla'] else 0}"
        )
    return run_ps_apply(cmds)


def get_wu_service_settings():
    output = run_powershell(
        "$s = Get-Service -Name wuauserv -ErrorAction SilentlyContinue; "
        "if ($s -ne $null) { Write-Host ('Status=' + $s.Status); Write-Host ('StartType=' + $s.StartType) }"
    )
    return {
        "status": _re1(r"Status=(\S+)", output),
        "start_type": _re1(r"StartType=(\S+)", output),
    }


def set_wu_service_settings(data):
    cmds = []
    if "start_type" in data:
        start_type = str(data["start_type"])
        if start_type not in ("Automatic", "Manual", "Disabled"):
            raise ValueError("Startup type must be Automatic, Manual, or Disabled")
        cmds.append(f"Set-Service -Name wuauserv -StartupType {start_type}")
    if data.get("action") == "start":
        cmds.append("Start-Service -Name wuauserv")
    elif data.get("action") == "stop":
        cmds.append("Stop-Service -Name wuauserv -Force")
    return run_ps_apply(cmds)


def get_defender_settings():
    output = run_powershell(
        "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
        "Write-Host ('RealTimeProtectionEnabled=' + $s.RealTimeProtectionEnabled); "
        "Write-Host ('MAPSReporting=' + $s.MAPSReporting)"
    )
    rt = _re1(r"RealTimeProtectionEnabled=(\S+)", output)
    maps = _re1(r"MAPSReporting=(\S+)", output)
    return {
        "real_time_protection": _ps_bool(rt),
        "cloud_protection": (maps is not None and maps != "0"),
    }


def set_defender_settings(data):
    cmds = []
    if "real_time_protection" in data:
        cmds.append(f"Set-MpPreference -DisableRealtimeMonitoring {'$false' if data['real_time_protection'] else '$true'}")
    if "cloud_protection" in data:
        cmds.append(f"Set-MpPreference -MAPSReporting {'Advanced' if data['cloud_protection'] else 'Disabled'}")
    return run_ps_apply(cmds)


def get_resource_snapshot_settings():
    settings = load_settings()
    return {
        "auto_enabled": bool(settings.get("resource_snapshot_enabled", False)),
        "frequency": settings.get("resource_snapshot_frequency", "Disabled"),
    }


def set_resource_snapshot_settings(data):
    settings = load_settings()
    errors = []
    lines = []

    if "auto_enabled" in data:
        settings["resource_snapshot_enabled"] = bool(data["auto_enabled"])
    if "frequency" in data:
        freq = str(data["frequency"])
        if freq not in RESOURCE_SNAPSHOT_FREQUENCIES:
            raise ValueError("Invalid snapshot frequency")
        settings["resource_snapshot_frequency"] = freq
    save_settings(settings)

    # Recreate the dedicated scheduled task from scratch so enabling,
    # disabling, and changing the frequency all converge on the same state.
    run_capture(f'schtasks /Delete /TN "{RESOURCE_SNAPSHOT_TASK_NAME}" /F')
    freq = settings.get("resource_snapshot_frequency", "Disabled")
    if settings.get("resource_snapshot_enabled") and freq in RESOURCE_SNAPSHOT_FREQUENCIES:
        python_exe = sys.executable
        script_path = os.path.abspath(__file__)
        task_run = f'"{python_exe}" "{script_path}" --silent-resource-usage'
        sched = RESOURCE_SNAPSHOT_FREQUENCIES[freq]
        cmd = (
            f'schtasks /Create /SC {sched["sc"]} /MO {sched["mo"]} '
            f'/TN "{RESOURCE_SNAPSHOT_TASK_NAME}" /TR {task_run!r} /F'
        )
        out = run_capture(cmd)
        lines.append(out.strip())
        ok = "SUCCESS" in out.upper()
        if not ok:
            errors.append(out.strip() or "Could not create the scheduled task.")
    else:
        lines.append("Automatic snapshots disabled. No scheduled task created.")
        ok = True

    if data.get("action") == "run_now":
        output = check_resource_usage()
        status, detail = classify_resource_usage(output)
        log_action("resource_usage", "Resource Usage Snapshot", output, {
            "status": status, "detail": detail, "items": parse_resource_usage(output),
        })
        lines.append(f"Snapshot captured now: {detail}")

    return "\n".join(l for l in lines if l), ok, errors


SETTINGS_PANELS = {
    "uac": (get_uac_settings, set_uac_settings, "UAC settings"),
    "firewall": (get_firewall_settings, set_firewall_settings, "Firewall settings"),
    "rdp": (get_rdp_settings, set_rdp_settings, "Remote Desktop settings"),
    "wu_service": (get_wu_service_settings, set_wu_service_settings, "Windows Update service settings"),
    "defender": (get_defender_settings, set_defender_settings, "Defender protection settings"),
    "resource_usage": (get_resource_snapshot_settings, set_resource_snapshot_settings, "Resource usage snapshot settings"),
}


@app.route("/api/settings-panel/<panel>", methods=["GET"])
def api_settings_panel_get(panel):
    if panel not in SETTINGS_PANELS:
        abort(404)
    get_fn, _, _ = SETTINGS_PANELS[panel]
    try:
        values = get_fn()
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": True, "values": values})


@app.route("/api/settings-panel/<panel>", methods=["POST"])
def api_settings_panel_set(panel):
    if panel not in SETTINGS_PANELS:
        abort(404)
    get_fn, set_fn, label = SETTINGS_PANELS[panel]
    data = request.get_json(force=True) or {}
    try:
        raw, ok, errors = set_fn(data)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        log_action(f"settings_{panel}", label, str(exc), {"status": "error", "detail": str(exc)})
        return jsonify({"ok": False, "error": str(exc)}), 500

    try:
        values = get_fn()
    except Exception:
        values = {}

    if not ok:
        message = "; ".join(errors) if errors else "The command did not report success — see the full console for details."
        log_action(f"settings_{panel}", label, raw or "", {"status": "error", "detail": message})
        return jsonify({"ok": False, "error": message, "raw_output": raw, "values": values}), 500

    # The command reported success, but some controls (Defender under
    # Tamper Protection, settings locked by Group Policy/MDM, etc.) can
    # accept a change without an error and simply not apply it. Re-read the
    # setting and confirm the requested fields actually took effect before
    # telling the person it worked.
    unconfirmed = [
        key for key, requested in data.items()
        if key != "action" and values.get(key) is not None and values.get(key) != requested
    ]

    if unconfirmed:
        warning = (
            "The command ran without error, but " + ", ".join(unconfirmed) +
            " did not actually change on the system. This is commonly caused by Windows "
            "Defender Tamper Protection, Group Policy, or MDM management locking that "
            "control. For Defender, check Windows Security > Virus & threat protection "
            "settings > Manage settings, and turn Tamper Protection off there if you want "
            "to control it from this app."
        )
        log_action(f"settings_{panel}", label, raw or "", {"status": "warn", "detail": warning})
        return jsonify({"ok": True, "warning": warning, "raw_output": raw, "values": values})

    log_action(f"settings_{panel}", label, raw or "", {"status": "ok", "detail": f"{label} updated."})
    return jsonify({"ok": True, "raw_output": raw, "values": values})


@app.route("/api/endpoint/overview")
def api_endpoint_overview():
    conn=get_db()
    latest=conn.execute("SELECT data_json FROM device_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    findings=[dict(x) for x in conn.execute("SELECT * FROM findings ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,last_seen DESC").fetchall()]
    policies=[dict(x) for x in conn.execute("SELECT * FROM policies ORDER BY policy_key").fetchall()]
    remediations=[dict(x) for x in conn.execute("SELECT * FROM remediations ORDER BY id DESC LIMIT 20").fetchall()]
    baseline=conn.execute("SELECT id,name,created_at FROM baselines ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return jsonify({"device":json.loads(latest["data_json"]) if latest else None,"findings":findings,"policies":policies,
                    "remediations":remediations,"baseline":dict(baseline) if baseline else None})


def _log_endpoint_scan_health(state):
    """Fold a Scan & evaluate run into the Health Score / Update Compliance
    signals the Analytics tab reads (see DASHBOARD_ACTIONS / api_analytics),
    so those metrics move as soon as a scan finishes instead of only after
    a scheduled dashboard check runs. Best-effort: skipped fields are left
    for the scheduled scan to fill in later."""
    if state.get("collection_status") != "ok":
        return

    defender = state.get("defender")
    if isinstance(defender, dict):
        protected = bool(defender.get("AntivirusEnabled")) and bool(defender.get("RealTimeProtectionEnabled"))
        log_action("defender", "Defender Protection (endpoint scan)", json.dumps(defender), {
            "status": "ok" if protected else "error",
            "detail": "Enabled" if protected else "Check manually",
        })

    disks = _as_list(state.get("disks"))
    disk_items, low = [], False
    for d in disks:
        device, free = d.get("DeviceID"), d.get("FreePercent")
        if device is None or free is None:
            continue
        free = float(free)
        if free < 15:
            low = True
        disk_items.append({"text": f"Drive {device} {free}% free"})
    if disk_items:
        log_action("disk", "Disk Space (endpoint scan)",
                    "\n".join(i["text"] for i in disk_items), {
                        "status": "warn" if low else "ok",
                        "detail": "Low on one or more drives" if low else "OK",
                        "items": disk_items,
                    })

    installed_on = (state.get("last_update") or {}).get("InstalledOn")
    if installed_on:
        try:
            days = (datetime.utcnow() - datetime.fromisoformat(str(installed_on).replace("Z", ""))).days
        except ValueError:
            days = None
        if days is not None:
            output = f"LastInstalledOn: {installed_on}\nDaysSince: {days}"
            status, detail = classify_os_update_age(output)
            log_action("os_update_age", "Days Since Last OS Update Installed (endpoint scan)", output, {
                "status": status, "detail": detail, "items": parse_os_update_age(output),
            })


@app.route("/api/endpoint/scan", methods=["POST"])
def api_endpoint_scan():
    state=collect_endpoint_state(); policies=evaluate_policies(state)
    _log_endpoint_scan_health(state)
    return jsonify({"state":state,"policies":policies})


@app.route("/api/policy-profiles")
def api_policy_profiles():
    conn = get_db()
    profiles = [dict(r) for r in conn.execute(
        "SELECT id,name,created_at,updated_at FROM policy_profiles ORDER BY name"
    ).fetchall()]
    assignment = conn.execute(
        "SELECT profile_id FROM device_policy_assignments WHERE device_id='local'"
    ).fetchone()
    for profile in profiles:
        row = conn.execute("SELECT rules_json FROM policy_profiles WHERE id=?", (profile["id"],)).fetchone()
        profile["rules"] = json.loads(row["rules_json"]) if row else []
    conn.close()
    return jsonify({"profiles": profiles, "assigned_profile_id": assignment["profile_id"] if assignment else None})


@app.route("/api/policy-profiles", methods=["POST"])
def api_create_policy_profile():
    data = request.get_json(force=True) or {}
    name = str(data.get("name") or "").strip()[:80]
    if not name:
        return jsonify({"error": "Policy name is required"}), 400
    conn = get_db()
    rules = [dict(r) for r in conn.execute("SELECT * FROM policies ORDER BY policy_key").fetchall()]
    now = _utcnow()
    try:
        cur = conn.execute(
            "INSERT INTO policy_profiles(name,created_at,updated_at,rules_json) VALUES(?,?,?,?)",
            (name, now, now, json.dumps(rules)),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "A policy with that name already exists"}), 409
    profile_id = cur.lastrowid
    conn.close()
    return jsonify({"id": profile_id, "name": name, "rules": rules})


@app.route("/api/policy-profiles/<int:profile_id>", methods=["PUT"])
def api_update_policy_profile(profile_id):
    data = request.get_json(force=True) or {}
    rules = data.get("rules")
    if not isinstance(rules, list):
        return jsonify({"error": "Rules must be a list"}), 400
    conn = get_db()
    if not conn.execute("SELECT 1 FROM policy_profiles WHERE id=?", (profile_id,)).fetchone():
        conn.close()
        return jsonify({"error": "Unknown policy profile"}), 404
    conn.execute(
        "UPDATE policy_profiles SET rules_json=?,updated_at=? WHERE id=?",
        (json.dumps(rules), _utcnow(), profile_id),
    )
    assigned = conn.execute(
        "SELECT 1 FROM device_policy_assignments WHERE device_id='local' AND profile_id=?",
        (profile_id,),
    ).fetchone()
    if assigned:
        _apply_policy_rules(conn, rules)
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/policy-profiles/<int:profile_id>", methods=["DELETE"])
def api_delete_policy_profile(profile_id):
    conn = get_db()
    row = conn.execute("SELECT name FROM policy_profiles WHERE id=?", (profile_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Unknown policy profile"}), 404
    conn.execute("DELETE FROM policy_profiles WHERE id=?", (profile_id,))
    # If this profile was assigned to the local endpoint, clear that
    # assignment too — an assignment pointing at a deleted profile would
    # otherwise dangle and break the compliance scan.
    conn.execute("DELETE FROM device_policy_assignments WHERE profile_id=?", (profile_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "name": row["name"]})


@app.route("/api/device-policy-assignment", methods=["POST"])
def api_assign_device_policy():
    data = request.get_json(force=True) or {}
    profile_id = int(data.get("profile_id") or 0)
    conn = get_db()
    row = conn.execute("SELECT rules_json FROM policy_profiles WHERE id=?", (profile_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Unknown policy profile"}), 404
    now = _utcnow()
    conn.execute(
        "INSERT INTO device_policy_assignments(device_id,profile_id,assigned_at) VALUES('local',?,?) "
        "ON CONFLICT(device_id) DO UPDATE SET profile_id=excluded.profile_id,assigned_at=excluded.assigned_at",
        (profile_id, now),
    )
    _apply_policy_rules(conn, json.loads(row["rules_json"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/endpoint/policies", methods=["POST"])
def api_endpoint_policies():
    data=request.get_json(force=True) or {}; key=data.get("policy_key")
    if not re.fullmatch(r"[a-z0-9_]{2,64}", str(key or "")): return jsonify({"error":"Invalid policy key"}),400
    conn=get_db(); row=conn.execute("SELECT * FROM policies WHERE policy_key=?",(key,)).fetchone()
    if not row: conn.close(); return jsonify({"error":"Unknown policy"}),404
    enabled=int(bool(data.get("enabled",row["enabled"]))); severity=data.get("severity",row["severity"])
    if severity not in ("low","medium","high","critical"): return jsonify({"error":"Invalid severity"}),400
    config=data.get("config",json.loads(row["config_json"]))
    conn.execute("UPDATE policies SET enabled=?,severity=?,config_json=? WHERE policy_key=?",(enabled,severity,json.dumps(config),key))
    # A disabled policy is ignored, so any finding created by it must no
    # longer remain open. Re-enabling it will recreate the finding on scan.
    if not enabled:
        now = _utcnow()
        conn.execute("""UPDATE findings SET status='Resolved',last_seen=?,resolved_at=?
                        WHERE finding_key=? AND status!='Resolved'""",
                     (now, now, "policy:" + key))
    conn.commit(); conn.close(); return jsonify({"ok":True,"enabled":bool(enabled)})


@app.route("/api/endpoint/findings/<int:finding_id>", methods=["POST"])
def api_endpoint_finding(finding_id):
    status=(request.get_json(force=True) or {}).get("status")
    if status not in ("Open","Acknowledged","Ignored","Resolved"): return jsonify({"error":"Invalid status"}),400
    conn=get_db(); conn.execute("UPDATE findings SET status=? WHERE id=?",(status,finding_id)); conn.commit(); conn.close()
    return jsonify({"ok":True})


@app.route("/api/endpoint/remediate", methods=["POST"])
def api_endpoint_remediate():
    data=request.get_json(force=True) or {}
    try: return jsonify(run_remediation(data.get("action_key"),data.get("finding_id")))
    except ValueError as exc: return jsonify({"error":str(exc)}),400


@app.route("/api/endpoint/baseline", methods=["POST"])
def api_endpoint_baseline():
    data=request.get_json(silent=True) or {}; state=collect_endpoint_state(); name=str(data.get("name") or "Local baseline")[:80]
    conn=get_db(); cur=conn.execute("INSERT INTO baselines(created_at,name,data_json) VALUES(?,?,?)",(_utcnow(),name,json.dumps(state)))
    conn.commit(); conn.close(); return jsonify({"id":cur.lastrowid,"name":name,"created_at":_utcnow()})


@app.route("/api/endpoint/drift")
def api_endpoint_drift():
    conn=get_db(); row=conn.execute("SELECT * FROM baselines ORDER BY id DESC LIMIT 1").fetchone(); conn.close()
    if not row: return jsonify({"error":"No baseline exists"}),404
    old=json.loads(row["data_json"]); new=collect_endpoint_state(); changes=[]
    for key in ("firewall","defender","bitlocker","secure_boot","rdp","local_admins","startup","listening_ports"):
        if json.dumps(old.get(key),sort_keys=True,default=str)!=json.dumps(new.get(key),sort_keys=True,default=str):
            changes.append({"category":key.replace("_"," ").title(),"before":old.get(key),"after":new.get(key)})
    return jsonify({"baseline":{"id":row["id"],"name":row["name"],"created_at":row["created_at"]},"changes":changes})


@app.route("/api/endpoint/accounts")
def api_endpoint_accounts():
    state=collect_endpoint_state()
    return jsonify({"accounts":state.get("local_accounts"),"administrators":state.get("local_admins")})


@app.route("/api/endpoint/scripts")
def api_endpoint_scripts():
    descriptions={"clear_temp":"Clear current-user temporary files","flush_dns":"Flush the DNS resolver cache",
                  "restart_spooler":"Restart the Print Spooler service","update_defender":"Update Defender signatures",
                  "defender_quick_scan":"Run a Defender quick scan","repair_windows":"Run DISM and System File Checker"}
    return jsonify([{"key":k,"description":descriptions.get(k,k.replace("_"," ").title()),"requires_admin":k not in ("flush_dns","clear_temp"),
                     "reboot_possible":v[1]} for k,v in REMEDIATIONS.items()])


@app.route("/api/endpoint/report")
def api_endpoint_report():
    state=collect_endpoint_state(); policies=evaluate_policies(state)
    conn=get_db(); findings=[dict(x) for x in conn.execute("SELECT * FROM findings ORDER BY last_seen DESC").fetchall()]
    rem=[dict(x) for x in conn.execute("SELECT * FROM remediations ORDER BY id DESC LIMIT 100").fetchall()]; conn.close()
    payload={"generated_at":_utcnow(),"state":state,"policies":policies,"findings":findings,"remediations":rem}
    fmt=request.args.get("format","json")
    if fmt=="html":
        rows="".join(f"<tr><td>{x['title']}</td><td>{x['status']}</td><td>{x['details']}</td></tr>" for x in policies)
        body=f"<!doctype html><meta charset='utf-8'><title>Endpoint Report</title><h1>Endpoint Report</h1><p>Generated {payload['generated_at']}</p><h2>{state['device'].get('hostname')}</h2><table border='1' cellpadding='6'><tr><th>Policy</th><th>Status</th><th>Details</th></tr>{rows}</table><pre>{json.dumps(state,indent=2,default=str)}</pre>"
        return body,200,{"Content-Type":"text/html; charset=utf-8","Content-Disposition":"attachment; filename=endpoint-report.html"}
    return jsonify(payload)


@app.route("/api/endpoint/support-bundle")
def api_endpoint_support_bundle():
    tmp=tempfile.NamedTemporaryFile(delete=False,suffix=".zip"); tmp.close()
    state=collect_endpoint_state(); policies=evaluate_policies(state)
    with zipfile.ZipFile(tmp.name,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("endpoint-state.json",json.dumps(state,indent=2,default=str))
        z.writestr("compliance.json",json.dumps(policies,indent=2,default=str))
        if os.path.exists(DB_FILE): z.write(DB_FILE,"history.db")
        if os.path.isdir(LOGS_DIR):
            for name in os.listdir(LOGS_DIR)[-20:]:
                path=os.path.join(LOGS_DIR,name)
                if os.path.isfile(path): z.write(path,"logs/"+name)
    return send_file(tmp.name,as_attachment=True,download_name="endpoint-support-bundle.zip")



@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "POST":
        settings = load_settings()
        data = request.get_json(force=True) or {}
        if "notifications_enabled" in data:
            settings["notifications_enabled"] = bool(data["notifications_enabled"])
        if "disk_threshold_percent" in data:
            try:
                settings["disk_threshold_percent"] = max(5, min(50, int(data["disk_threshold_percent"])))
            except (TypeError, ValueError):
                pass
        if "history_retention_value" in data:
            try:
                settings["history_retention_value"] = max(1, min(31, int(data["history_retention_value"])))
            except (TypeError, ValueError):
                pass
        if "history_retention_unit" in data:
            if data["history_retention_unit"] in ("days", "months", "years"):
                settings["history_retention_unit"] = data["history_retention_unit"]
        if "history_retention_never" in data:
            settings["history_retention_never"] = bool(data["history_retention_never"])
        if "watcher_enabled" in data:
            settings["watcher_enabled"] = bool(data["watcher_enabled"])
        save_settings(settings)
        purge_old_history(settings)
        return jsonify(settings)
    return jsonify(load_settings())


@app.route("/api/dashboard/run", methods=["POST"])
def api_dashboard_run():
    settings = load_settings()
    jobs = {
        "os_updates": start_job(_job_os_updates, action="os_updates", label="OS Updates"),
        "app_updates": start_job(_job_app_updates, action="app_updates", label="App Updates"),
        "defender": start_job(_job_defender, action="defender", label="Defender Protection"),
        "disk": start_job(_job_disk, settings["disk_threshold_percent"], action="disk", label="Disk Space"),
    }
    return jsonify(jobs)


# Simple named actions -> functions. Used for all the one-off buttons that
# don't need special handling (Updates / Apps & Inventory / Security tabs).
SIMPLE_ACTIONS = {
    "os_updates_detailed": with_items(check_os_updates, parse_os_update_titles),
    "app_updates_check": with_items(check_app_updates, parse_winget_updates),
    "app_updates_all": lambda: run_capture(
        "winget upgrade --all --accept-source-agreements --accept-package-agreements", timeout=600),
    "startup_programs": with_items(check_startup_programs, parse_startup_programs),
    "running_services": with_items(check_running_services, parse_services),
    "top_processes": with_items(check_top_processes, parse_processes),
    "disk_health": with_items(check_disk_health, parse_disk_health),
    "disk_usage_breakdown": check_disk_usage_breakdown,
    "defender_status": with_items(check_defender_status, parse_defender_status),
    "defender_sig_age": with_status(check_defender_sig_age, parse_defender_sig_age, classify_defender_sig_age),
    "defender_quick_scan": defender_quick_scan,
    "firewall_status": with_items(check_firewall_status, parse_firewall_status),
    "bitlocker_status": with_items(check_bitlocker_status, parse_bitlocker),
    "secureboot_tpm": with_status(check_secureboot_tpm, parse_secureboot_tpm, classify_secureboot_tpm),
    "uac_status": with_status(check_uac_status, parse_uac_status, classify_uac),
    "rdp_status": with_status(check_rdp_status, parse_rdp_status, classify_rdp),
    "wu_service": with_status(check_wu_service, parse_wu_service, classify_wu_service),
    "pending_reboot_check": with_status(check_pending_reboot, parse_pending_reboot, classify_pending_reboot),
    "network_ports": with_status(check_network_ports, parse_network_ports, classify_network_ports),
    "event_log_errors": with_status(check_event_log_errors, parse_event_log_errors, classify_event_log_errors),
    "local_admins": with_items(check_local_admins, parse_local_admins),
    "uptime": with_status(check_uptime, parse_uptime, classify_uptime),
    "os_update_age": with_status(check_os_update_age, parse_os_update_age, classify_os_update_age),
    "resource_usage": with_status(check_resource_usage, parse_resource_usage, classify_resource_usage),

    # ---- GET tab: read-only inventory/telemetry pulls ----
    "hwid_info": with_items(check_hwid_info, parse_hwid_info),
    "cpu_info": with_items(check_cpu_info, parse_cpu_info),
    "ram_info": with_items(check_ram_info, parse_ram_info),
    "gpu_info": with_items(check_gpu_info, parse_gpu_info),
    "bios_info": with_items(check_bios_info, parse_bios_info),
    "battery_health": with_status(check_battery_health, parse_battery_health, classify_battery_health),
    "usb_devices": with_items(check_usb_devices, parse_usb_devices),
    "network_adapters": with_items(check_network_adapters, parse_network_adapters),
    "ip_config": with_items(check_ip_config, parse_ip_config),
    "public_ip": with_items(check_public_ip, parse_public_ip),
    "proxy_config": with_items(check_proxy_config, parse_proxy_config),
    "wifi_status": with_items(check_wifi_status, parse_wifi_status),
    "domain_status": with_items(check_domain_status, parse_domain_status),
    "local_accounts_audit": with_items(check_local_accounts_audit, parse_local_accounts_audit),
    "password_policy": with_items(check_password_policy, parse_password_policy),
    "installed_av_products": with_items(check_installed_av_products, parse_installed_av_products),
    "network_shares": with_items(check_network_shares, parse_network_shares),
    "smb1_status": with_status(check_smb1_status, parse_smb1_status, classify_smb1_status),
    "remote_access_tools": with_status(check_remote_access_tools, parse_remote_access_tools, classify_remote_access_tools),
    "browser_versions": with_items(check_browser_versions, parse_browser_versions),
    "crash_history": with_status(check_crash_history, parse_crash_history, classify_crash_history),
    "page_file_info": with_items(check_page_file_info, parse_page_file_info),
    "logged_in_users": with_items(check_logged_in_users, parse_logged_in_users),
    "printers_info": with_items(check_printers_info, parse_printers_info),
    "win11_readiness": with_status(check_win11_readiness, parse_win11_readiness, classify_win11_readiness),
}


# Human-readable labels for the action log — kept in sync with the button
# text in templates/index.html so "Recent Activity" reads the same as the
# tile the person clicked.
ACTION_LABELS = {
    "os_updates_detailed": "Scan for OS Updates (detailed)",
    "app_updates_check": "Check for App Updates (winget)",
    "app_updates_all": "Update All Apps (winget)",
    "startup_programs": "View Startup Programs",
    "running_services": "View Running Services",
    "top_processes": "Top Processes by CPU",
    "disk_health": "Disk Health & Space",
    "disk_usage_breakdown": "Disk Usage Breakdown",
    "defender_status": "Defender: Protection Status",
    "defender_sig_age": "Defender: Signature Age",
    "defender_quick_scan": "Defender: Quick Scan",
    "firewall_status": "Firewall Status (all profiles)",
    "bitlocker_status": "BitLocker Status",
    "secureboot_tpm": "Secure Boot & TPM Status",
    "uac_status": "UAC Status",
    "rdp_status": "Remote Desktop (RDP) Status",
    "wu_service": "Windows Update Service Health",
    "pending_reboot_check": "Pending Reboot Check",
    "network_ports": "Open Listening Ports",
    "event_log_errors": "Recent Event Log Errors (Critical/Error)",
    "local_admins": "Local Admin Account Audit",
    "uptime": "System Uptime & Boot Time",
    "os_update_age": "Days Since Last OS Update Installed",
    "resource_usage": "Resource Usage Snapshot (CPU / RAM / Disk)",

    "hwid_info": "Hardware ID & Serials",
    "cpu_info": "CPU Info",
    "ram_info": "RAM Info",
    "gpu_info": "GPU Info",
    "bios_info": "BIOS Info",
    "battery_health": "Battery Health",
    "usb_devices": "Connected USB Devices",
    "network_adapters": "Network Adapters",
    "ip_config": "IP Configuration",
    "public_ip": "Public IP Address",
    "proxy_config": "Proxy Configuration",
    "wifi_status": "Wi-Fi Status",
    "domain_status": "Domain / Workgroup Status",
    "local_accounts_audit": "Local Account Audit",
    "password_policy": "Password Policy",
    "installed_av_products": "Installed Antivirus Products",
    "network_shares": "Network Shares (SMB)",
    "smb1_status": "SMBv1 Status",
    "remote_access_tools": "Third-Party Remote Access Tools",
    "browser_versions": "Browser Versions",
    "crash_history": "Crash History (App Errors / BSOD)",
    "page_file_info": "Page File Info",
    "logged_in_users": "Logged-In Users",
    "printers_info": "Printers",
    "win11_readiness": "Windows 11 Upgrade Readiness",
}


# GET tab catalog — every read-only pull this build supports, one entry per
# SIMPLE_ACTIONS key, grouped by category for the GET tab's search/list UI.
# Deliberately excludes actions that change state (defender_quick_scan,
# app_updates_all, etc.) since GET is read-only telemetry, not remediation.
GET_CATALOG = [
    {"key": "hwid_info", "category": "Hardware & Identity", "description": "Hardware UUID, BIOS/motherboard serials, asset tag, manufacturer and model."},
    {"key": "cpu_info", "category": "Hardware & Identity", "description": "CPU model, core/thread count, clock speed, virtualization firmware support."},
    {"key": "ram_info", "category": "Hardware & Identity", "description": "Total RAM plus per-stick size, speed, manufacturer, and slot."},
    {"key": "gpu_info", "category": "Hardware & Identity", "description": "GPU model(s), driver version, and VRAM."},
    {"key": "bios_info", "category": "Hardware & Identity", "description": "BIOS manufacturer, version, and release date."},
    {"key": "battery_health", "category": "Hardware & Identity", "description": "Charge remaining, design vs. full-charge capacity, and wear percentage."},
    {"key": "usb_devices", "category": "Hardware & Identity", "description": "Currently connected USB devices and their status."},
    {"key": "network_adapters", "category": "Network", "description": "Every network adapter with MAC address, link speed, and status."},
    {"key": "ip_config", "category": "Network", "description": "IPv4 address, gateway, and DNS servers per adapter."},
    {"key": "public_ip", "category": "Network", "description": "This machine's external/public IP address."},
    {"key": "proxy_config", "category": "Network", "description": "WinINET proxy settings — often tampered with by malware/adware."},
    {"key": "wifi_status", "category": "Network", "description": "Connected Wi-Fi SSID, signal strength, and authentication type."},
    {"key": "domain_status", "category": "Network", "description": "Whether the machine is domain-joined or in a workgroup."},
    {"key": "network_ports", "category": "Network", "description": "Open listening TCP ports and the process that owns each one."},
    {"key": "local_accounts_audit", "category": "Security", "description": "Every local user account — enabled state, password requirements, last logon."},
    {"key": "local_admins", "category": "Security", "description": "Members of the local Administrators group."},
    {"key": "password_policy", "category": "Security", "description": "Local password policy — minimum length, lockout threshold, age limits."},
    {"key": "installed_av_products", "category": "Security", "description": "Antivirus/security products registered with Windows Security Center."},
    {"key": "network_shares", "category": "Security", "description": "SMB shares exposed by this machine, including default admin shares."},
    {"key": "smb1_status", "category": "Security", "description": "Whether the legacy, vulnerable SMBv1 protocol is enabled."},
    {"key": "remote_access_tools", "category": "Security", "description": "Detects common third-party remote-access tools installed or running."},
    {"key": "uac_status", "category": "Security", "description": "User Account Control enabled state and prompt level."},
    {"key": "rdp_status", "category": "Security", "description": "Whether Remote Desktop connections are allowed."},
    {"key": "firewall_status", "category": "Security", "description": "Windows Firewall state across all network profiles."},
    {"key": "bitlocker_status", "category": "Security", "description": "BitLocker encryption and protection status per volume."},
    {"key": "secureboot_tpm", "category": "Security", "description": "Secure Boot and TPM presence/readiness."},
    {"key": "defender_status", "category": "Security", "description": "Defender real-time protection and antivirus enabled state."},
    {"key": "defender_sig_age", "category": "Security", "description": "Days since Defender signatures were last updated."},
    {"key": "event_log_errors", "category": "Security", "description": "Most recent Critical/Error entries from System and Application logs."},
    {"key": "wu_service", "category": "Security", "description": "Windows Update background service health and startup type."},
    {"key": "pending_reboot_check", "category": "Security", "description": "Whether a restart is pending, and which specific trigger (servicing, Windows Update, or a queued file rename) is causing it."},
    {"key": "browser_versions", "category": "Software & Patch", "description": "Installed versions of Chrome, Edge, and Firefox."},
    {"key": "os_updates_detailed", "category": "Software & Patch", "description": "Every pending Windows Update, listed by title."},
    {"key": "app_updates_check", "category": "Software & Patch", "description": "Installed apps with a newer version available via winget."},
    {"key": "os_update_age", "category": "Software & Patch", "description": "Days since the last Windows Update was actually installed."},
    {"key": "startup_programs", "category": "Software & Patch", "description": "Programs configured to launch at sign-in."},
    {"key": "running_services", "category": "Performance & Health", "description": "All Windows services and their current run state."},
    {"key": "top_processes", "category": "Performance & Health", "description": "Processes using the most CPU right now."},
    {"key": "resource_usage", "category": "Performance & Health", "description": "One-off CPU / RAM / disk activity snapshot."},
    {"key": "disk_health", "category": "Performance & Health", "description": "Per-disk SMART reliability counters — temperature, wear, error counts."},
    {"key": "disk_usage_breakdown", "category": "Performance & Health", "description": "What's consuming space on each drive, folder by folder."},
    {"key": "uptime", "category": "Performance & Health", "description": "Last boot time, current uptime, and reboot-loop detection."},
    {"key": "page_file_info", "category": "Performance & Health", "description": "Page file allocated size, current usage, and peak usage."},
    {"key": "crash_history", "category": "Performance & Health", "description": "Recent application crash and BSOD/bugcheck events."},
    {"key": "win11_readiness", "category": "Compliance & Lifecycle", "description": "Rolls up TPM, Secure Boot, RAM, and disk size against Windows 11 minimums."},
    {"key": "logged_in_users", "category": "User & Session", "description": "Who is currently logged in, and on which session."},
    {"key": "printers_info", "category": "User & Session", "description": "Installed printers and which one is set as default."},
]


# ---------------------------------------------------------------------------
# SET catalog — the write-action counterpart to GET_CATALOG above. Every
# entry here changes something on the machine instead of just reading it.
# Two existing execution paths are reused rather than duplicated:
#   kind="action" -> a one-shot REMEDIATIONS command, run via
#                    POST /api/endpoint/remediate (same as the Remediation
#                    tab's script grid, so it shows up in remediation
#                    history either way).
#   kind="panel"  -> a multi-field SETTINGS_PANELS dialog, opened via
#                    GET/POST /api/settings-panel/<panel> (same as before).
# "risk" is "safe" (quick, reversible, no downside) or "caution" (changes
# security posture, can require a reboot, or can disrupt an active session
# — e.g. disabling RDP over an RDP session). The frontend confirms before
# running anything regardless of risk level.
# ---------------------------------------------------------------------------

SET_CATALOG = [
    # -- One-shot actions (REMEDIATIONS) --
    {"key": "enable_firewall", "kind": "action", "category": "Security",
     "label": "Firewall: Enable All Profiles",
     "description": "Turns on Windows Firewall for the Domain, Private, and Public network profiles.",
     "risk": "caution", "reboot": False},
    {"key": "disable_rdp", "kind": "action", "category": "Security",
     "label": "Remote Desktop: Disable",
     "description": "Blocks incoming Remote Desktop connections. Avoid running this over an active RDP session — it can lock out remote access.",
     "risk": "caution", "reboot": False},
    {"key": "update_defender", "kind": "action", "category": "Security",
     "label": "Defender: Update Signatures",
     "description": "Downloads and installs the latest Windows Defender virus/spyware definitions.",
     "risk": "safe", "reboot": False},
    {"key": "defender_quick_scan", "kind": "action", "category": "Security",
     "label": "Defender: Quick Scan",
     "description": "Runs a Windows Defender quick scan of common infection locations.",
     "risk": "caution", "reboot": False},
    {"key": "enable_uac", "kind": "action", "category": "Security",
     "label": "UAC: Enable",
     "description": "Turns User Account Control back on if it has been disabled.",
     "risk": "caution", "reboot": True},
    {"key": "repair_windows", "kind": "action", "category": "Performance & Health",
     "label": "Repair Windows (DISM + SFC)",
     "description": "Runs DISM /RestoreHealth followed by System File Checker to repair corrupted system files. Can take a long time.",
     "risk": "caution", "reboot": True},
    {"key": "flush_dns", "kind": "action", "category": "Network",
     "label": "Flush DNS Cache",
     "description": "Clears the local DNS resolver cache — fixes stale-record connectivity issues.",
     "risk": "safe", "reboot": False},
    {"key": "clear_temp", "kind": "action", "category": "Performance & Health",
     "label": "Clear Temporary Files",
     "description": "Deletes files in the current user's temp folder to free up disk space.",
     "risk": "safe", "reboot": False},
    {"key": "restart_spooler", "kind": "action", "category": "Performance & Health",
     "label": "Restart Print Spooler",
     "description": "Restarts the Print Spooler service — the standard fix for a stuck print queue. Cancels print jobs in progress.",
     "risk": "caution", "reboot": False},
    # -- Multi-field settings panels (SETTINGS_PANELS) --
    {"key": "uac", "kind": "panel", "category": "Security",
     "label": "UAC (User Account Control)",
     "description": "View and change the UAC on/off state, admin approval prompt level, and secure desktop setting.",
     "risk": "caution", "reboot": True},
    {"key": "firewall", "kind": "panel", "category": "Security",
     "label": "Windows Firewall",
     "description": "Turn the Domain, Private, and Public firewall profiles on or off individually.",
     "risk": "caution", "reboot": False},
    {"key": "rdp", "kind": "panel", "category": "Security",
     "label": "Remote Desktop (RDP)",
     "description": "Allow or block Remote Desktop connections and require Network Level Authentication.",
     "risk": "caution", "reboot": False},
    {"key": "wu_service", "kind": "panel", "category": "Software & Patch",
     "label": "Windows Update Service",
     "description": "Change the Windows Update background service's startup type, or start/stop it now.",
     "risk": "caution", "reboot": False},
    {"key": "defender", "kind": "panel", "category": "Security",
     "label": "Windows Defender Protection",
     "description": "Turn real-time protection and cloud-delivered protection on or off.",
     "risk": "caution", "reboot": False},
    # -- Moved over from the removed Updates tab --
    {"key": "app_updates_all", "kind": "simple", "category": "Software & Patch",
     "label": "Update All Apps (winget)",
     "description": "Runs 'winget upgrade --all' to install every available application update.",
     "risk": "caution", "reboot": False,
     "confirm": "Run 'winget upgrade --all' now? This installs updates."},
    {"key": "windows_update_settings", "kind": "link", "category": "Software & Patch",
     "label": "Open Windows Update Settings",
     "description": "Opens Settings > Windows Update on the machine running this server.",
     "risk": "safe", "reboot": False},
]


@app.route("/api/endpoint/set-catalog")
def api_set_catalog():
    return jsonify(SET_CATALOG)


@app.route("/api/endpoint/get-catalog")
def api_get_catalog():
    return jsonify([
        {**item, "label": ACTION_LABELS.get(item["key"], item["key"])}
        for item in GET_CATALOG
    ])


@app.route("/api/run/<action>", methods=["POST"])
def api_run(action):
    if action not in SIMPLE_ACTIONS:
        abort(404)
    job_id = start_job(SIMPLE_ACTIONS[action], action=action, label=ACTION_LABELS.get(action, action))
    return jsonify({"job_id": job_id})


@app.route("/api/job/<job_id>")
def api_job(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if job is None:
        abort(404)
    return jsonify(job)


@app.route("/api/apps/list", methods=["POST"])
def api_apps_list():
    def worker():
        output, apps = list_installed_apps()
        # "items" here is just the app names, so a rerun can be diffed
        # against the last load ("3 apps installed since last check").
        return output, {"apps": apps, "items": [a["name"] for a in apps],
                         "detail": f"{len(apps)} apps installed"}
    job_id = start_job(worker, action="apps_list", label="Load Installed Apps List")
    return jsonify({"job_id": job_id})


@app.route("/api/apps/uninstall", methods=["POST"])
def api_apps_uninstall():
    data = request.get_json(force=True) or {}
    name = (data.get("name") or "").strip()
    app_id = (data.get("id") or "").strip()
    if not name:
        return jsonify({"error": "Missing app name"}), 400
    if len(name) > 300 or len(app_id) > 300:
        return jsonify({"error": "App identifier is too long"}), 400
    if app_id:
        cmd = ["winget", "uninstall", "--id", app_id, "--accept-source-agreements"]
    else:
        cmd = ["winget", "uninstall", "--name", name, "--accept-source-agreements"]
    job_id = start_job(run_capture_args, cmd, 120, action="apps_uninstall", label=f"Uninstall {name}")
    return jsonify({"job_id": job_id})


@app.route("/api/apps/export.csv")
def api_apps_export():
    _output, apps = list_installed_apps()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Name", "Id"])
    for a in apps:
        writer.writerow([a["name"], a.get("id") or ""])
    mem = io.BytesIO(buf.getvalue().encode("utf-8"))
    return send_file(mem, mimetype="text/csv", as_attachment=True,
                      download_name="software_inventory.csv")


@app.route("/api/schedule", methods=["POST"])
def api_schedule():
    data = request.get_json(force=True) or {}
    freq = data.get("frequency", "Disabled")
    time_str = data.get("time", "09:00")
    if freq not in ("Disabled", "Daily", "Weekly"):
        return jsonify({"error": "Invalid schedule frequency"}), 400
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", str(time_str)):
        return jsonify({"error": "Invalid schedule time; expected HH:MM"}), 400

    settings = load_settings()
    settings["schedule_frequency"] = freq
    settings["schedule_time"] = time_str
    save_settings(settings)

    run_capture('schtasks /Delete /TN "PCMaintenanceDashboard" /F')

    if freq == "Disabled":
        log_action("schedule_save", "Save Schedule (Disabled)",
                    "Schedule disabled. No scheduled task created.", {})
        return jsonify({"output": "Schedule disabled. No scheduled task created."})

    python_exe = sys.executable
    script_path = os.path.abspath(__file__)
    task_run = f'"{python_exe}" "{script_path}" --silent'

    if freq == "Daily":
        cmd = f'schtasks /Create /SC DAILY /TN "PCMaintenanceDashboard" /TR {task_run!r} /ST {time_str} /F'
    else:  # Weekly
        cmd = f'schtasks /Create /SC WEEKLY /D MON /TN "PCMaintenanceDashboard" /TR {task_run!r} /ST {time_str} /F'

    output = run_capture(cmd)
    log_action("schedule_save", f"Save Schedule ({freq})", output, {})
    return jsonify({"output": output})


@app.route("/api/schedule/remove", methods=["POST"])
def api_schedule_remove():
    settings = load_settings()
    settings["schedule_frequency"] = "Disabled"
    save_settings(settings)
    output = run_capture('schtasks /Delete /TN "PCMaintenanceDashboard" /F')
    log_action("schedule_remove", "Remove Schedule", output, {})
    return jsonify({"output": output})


@app.route("/api/history")
def api_history():
    if not os.path.isdir(LOGS_DIR):
        return jsonify({"files": []})
    files = sorted(os.listdir(LOGS_DIR), reverse=True)
    return jsonify({"files": files, "total": len(files)})


@app.route("/api/history/<path:filename>")
def api_history_file(filename):
    safe_path = os.path.normpath(os.path.join(LOGS_DIR, filename))
    if not safe_path.startswith(os.path.abspath(LOGS_DIR)):
        abort(400)
    if not os.path.isfile(safe_path):
        abort(404)
    return send_file(safe_path, mimetype="text/plain")


# Actions that make up the dashboard cards — used to compute the rolling
# health score below (100 minus a penalty per warn/error among these four).
DASHBOARD_ACTIONS = ("os_updates", "app_updates", "defender", "disk")


def _health_score(results):
    errors = sum(1 for r in results if r == "error")
    warns = sum(1 for r in results if r == "warn")
    return max(0, 100 - errors * 30 - warns * 15)


@app.route("/api/analytics")
def api_analytics():
    """Everything for the Analytics tab: a rolling health score, disk-space
    and Defender-signature-age trends, and a 'what changed' digest — all
    derived from rows already written to history.db by log_action(), no
    extra system commands run."""
    try:
        days = max(7, min(90, int(request.args.get("days", 14))))
    except ValueError:
        days = 14
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat(timespec="seconds") + "Z"

    conn = get_db()

    # ---- Health score: rolling point after every completed dashboard check ----
    # Keep the latest known result for each signal and append a point whenever
    # one signal completes. This preserves multiple points per day instead of
    # collapsing the entire day into a single value.
    placeholders = ",".join("?" * len(DASHBOARD_ACTIONS))
    rows = conn.execute(
        f"SELECT ts, action, result FROM actions "
        f"WHERE action IN ({placeholders}) AND ts >= ? ORDER BY id ASC",
        (*DASHBOARD_ACTIONS, cutoff),
    ).fetchall()
    latest_status = {}
    history = []
    for row in rows:
        latest_status[row["action"]] = row["result"]
        history.append({
            "date": row["ts"],
            "score": _health_score(latest_status.values()),
        })
    current_score = history[-1]["score"] if history else None

    # ---- Storage: latest disk usage breakdown (total/used/free plus a
    # category split of the used space), from the last "Disk Usage
    # Breakdown" check — no new folder scan triggered by loading this tab ----
    disk_usage = None
    disk_usage_row = conn.execute(
        "SELECT ts, metrics FROM actions WHERE action = 'disk_usage_breakdown' "
        "AND metrics IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if disk_usage_row:
        try:
            disk_usage = json.loads(disk_usage_row["metrics"])
            disk_usage["ts"] = disk_usage_row["ts"]
        except (TypeError, ValueError):
            disk_usage = None

    sig_age_trend = []
    for row in conn.execute(
        "SELECT ts, metrics FROM actions WHERE action = 'defender_sig_age' "
        "AND metrics IS NOT NULL AND ts >= ? ORDER BY id ASC",
        (cutoff,),
    ).fetchall():
        try:
            metrics = json.loads(row["metrics"])
        except (TypeError, ValueError):
            continue
        if "age_days" in metrics:
            sig_age_trend.append({"ts": row["ts"], "value": metrics["age_days"]})

    # ---- Uptime trend: a sawtooth (frequent drops to ~0) flags a
    # crash-reboot loop; a flat line climbing for weeks flags a machine
    # that's never restarted (so updates never actually finish applying).
    uptime_trend = []
    for row in conn.execute(
        "SELECT ts, metrics FROM actions WHERE action = 'uptime' "
        "AND metrics IS NOT NULL AND ts >= ? ORDER BY id ASC",
        (cutoff,),
    ).fetchall():
        try:
            metrics = json.loads(row["metrics"])
        except (TypeError, ValueError):
            continue
        if "uptime_days" in metrics:
            uptime_trend.append({"ts": row["ts"], "value": metrics["uptime_days"]})

    # ---- OS-update-age trend: days since an OS update was last installed,
    # sampled over time (resets to ~0 whenever updates actually land) ----
    os_update_age_trend = []
    for row in conn.execute(
        "SELECT ts, metrics FROM actions WHERE action = 'os_update_age' "
        "AND metrics IS NOT NULL AND ts >= ? ORDER BY id ASC",
        (cutoff,),
    ).fetchall():
        try:
            metrics = json.loads(row["metrics"])
        except (TypeError, ValueError):
            continue
        if "days_since_os_update" in metrics:
            os_update_age_trend.append({"ts": row["ts"], "value": metrics["days_since_os_update"]})

    # ---- Resource usage trend: CPU / RAM / disk-activity samples over
    # time — a snapshot never shows a slow leak, a chart does ----
    resource_trend = {"cpu": [], "mem": [], "disk": []}
    for row in conn.execute(
        "SELECT ts, metrics FROM actions WHERE action = 'resource_usage' "
        "AND metrics IS NOT NULL AND ts >= ? ORDER BY id ASC",
        (cutoff,),
    ).fetchall():
        try:
            metrics = json.loads(row["metrics"])
        except (TypeError, ValueError):
            continue
        if "cpu_percent" in metrics:
            resource_trend["cpu"].append({"ts": row["ts"], "value": metrics["cpu_percent"]})
        if "mem_percent" in metrics:
            resource_trend["mem"].append({"ts": row["ts"], "value": metrics["mem_percent"]})
        if "disk_percent" in metrics:
            resource_trend["disk"].append({"ts": row["ts"], "value": metrics["disk_percent"]})

    # ---- Latest SMART summary: pulled straight from the items already
    # stored by the most recent Disk Health & Space check — no new scan
    # triggered by loading this tab ----
    smart_summary = []
    smart_row = conn.execute(
        "SELECT items, ts FROM actions WHERE action = 'disk_health' "
        "AND items IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if smart_row:
        try:
            for item in json.loads(smart_row["items"]) or []:
                text = item.get("text") if isinstance(item, dict) else item
                if text and "SMART" in text:
                    smart_summary.append(item if isinstance(item, dict) else {"text": text, "status": "ok"})
        except (TypeError, ValueError):
            pass

    # ---- Update compliance: not just a point-in-time list of pending
    # updates, but how long it's actually been since updates last landed ----
    os_update_row = conn.execute(
        "SELECT metrics FROM actions WHERE action = 'os_update_age' "
        "AND metrics IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    days_since_os_update = None
    if os_update_row:
        try:
            days_since_os_update = json.loads(os_update_row["metrics"]).get("days_since_os_update")
        except (TypeError, ValueError):
            pass

    last_app_update_row = conn.execute(
        "SELECT ts FROM actions WHERE action = 'app_updates_all' AND result = 'ok' "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    days_since_app_update_run = None
    if last_app_update_row:
        try:
            last_ts = datetime.fromisoformat(last_app_update_row["ts"].rstrip("Z"))
            days_since_app_update_run = (datetime.utcnow() - last_ts).days
        except ValueError:
            pass

    # ---- "What changed" digest: most recent real diff per action, 7 days ----
    digest_cutoff = (datetime.utcnow() - timedelta(days=7)).isoformat(timespec="seconds") + "Z"
    digest, seen = [], set()
    for row in conn.execute(
        "SELECT action, label, ts, diff FROM actions "
        "WHERE diff IS NOT NULL AND ts >= ? ORDER BY id DESC",
        (digest_cutoff,),
    ).fetchall():
        if row["action"] in seen:
            continue
        try:
            diff = json.loads(row["diff"])
        except (TypeError, ValueError):
            continue
        summary = diff.get("summary")
        if not summary or summary == "No changes since last check.":
            continue
        seen.add(row["action"])
        digest.append({"label": row["label"], "summary": summary, "ts": row["ts"]})

    conn.close()

    return jsonify({
        "health_score": {"current": current_score, "history": history},
        "disk_usage": disk_usage,
        "defender_sig_age_trend": sig_age_trend,
        "uptime_trend": uptime_trend,
        "os_update_age_trend": os_update_age_trend,
        "resource_trend": resource_trend,
        "smart_summary": smart_summary,
        "update_compliance": {
            "days_since_os_update": days_since_os_update,
            "days_since_app_update_run": days_since_app_update_run,
        },
        "digest": digest,
        "days": days,
    })


@app.route("/api/activity")
def api_activity():
    try:
        limit = max(1, min(100, int(request.args.get("limit", 15))))
    except ValueError:
        limit = 15
    conn = get_db()
    rows = conn.execute(
        "SELECT id, ts, action, label, result, summary, diff FROM actions "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    activity = []
    for r in rows:
        diff = json.loads(r["diff"]) if r["diff"] else None
        activity.append({
            "id": r["id"], "ts": r["ts"], "action": r["action"], "label": r["label"],
            "result": r["result"], "summary": r["summary"],
            "diff_summary": diff["summary"] if diff else None,
        })
    return jsonify({"activity": activity})


@app.route("/api/activity/<int:entry_id>")
def api_activity_detail(entry_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM actions WHERE id = ?", (entry_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    return jsonify({
        "id": row["id"], "ts": row["ts"], "action": row["action"], "label": row["label"],
        "result": row["result"], "summary": row["summary"],
        "items": json.loads(row["items"]) if row["items"] else None,
        "raw_output": row["raw_output"],
        "diff": json.loads(row["diff"]) if row["diff"] else None,
    })


@app.route("/api/windows-update-settings", methods=["POST"])
def api_open_windows_update_settings():
    # Best-effort: opens the native Settings app on the machine running the
    # server (only meaningful when you're browsing from that same machine).
    subprocess.Popen("start ms-settings:windowsupdate", shell=True)
    log_action("open_settings", "Open Windows Update Settings",
                "Opened Settings > Windows Update on the machine running this server.",
                {"status": "ok"})
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if "--silent" in sys.argv:
        run_silent_scan()
    elif "--silent-resource-usage" in sys.argv:
        # Invoked by the dedicated "Automatic snapshots" scheduled task —
        # captures just one CPU/RAM/disk sample, not a full scan.
        os.makedirs(LOGS_DIR, exist_ok=True)
        init_db()
        output = check_resource_usage()
        status, detail = classify_resource_usage(output)
        log_action("resource_usage", "Resource Usage Snapshot (auto)", output, {
            "status": status, "detail": detail, "items": parse_resource_usage(output),
        })
        print(detail)
    else:
        os.makedirs(LOGS_DIR, exist_ok=True)
        init_db()
        purge_old_history()
        print("PC Maintenance Dashboard running at http://127.0.0.1:5000")
        print("(Local admin tool — do not expose this port to a network.)")
        print("Your browser should open automatically. Keep this window open")
        print("while you use the dashboard — closing it stops the server.")
        threading.Timer(1.2, lambda: webbrowser.open("http://127.0.0.1:5000")).start()
        threading.Thread(target=background_watcher_loop, daemon=True).start()
        try:
            app.run(host="127.0.0.1", port=5000, debug=False)
        except Exception as e:
            print(f"\n[Server error] {e}")
            input("\nPress Enter to close this window...")
