# PC Maintenance Dashboard — Web Edition

A browser-based version of the original Tkinter app. Same checks (OS/app
updates, Defender, firewall, BitLocker, disk space, installed apps,
startup programs, services, top processes) — now served from a small local
Flask server instead of a desktop window.

## Setup

**Double-click `run.bat`** — it installs Flask if needed, starts the
server, and opens your browser automatically. The window it opens is the
server console: leave it running while you use the dashboard, and closing
it stops the server. If something goes wrong, the window stays open and
shows the error instead of vanishing, so you can read it.

(You can still run `pip install -r requirements.txt` then `python app.py`
directly from a terminal instead, if you prefer.)

Then open **http://127.0.0.1:5000** in your browser (this happens
automatically via `run.bat`).

Run it "as Administrator" (right-click your terminal → Run as
administrator, then run the command above) for full results on: Defender
scan, BitLocker, local admin audit, and the detailed OS update scan.

## New security checks

The Security tab now also covers:

- **Windows Update service health** — checks the `wuauserv` service itself
  isn't disabled (a common, easy-to-miss way updates silently stop
  working; the service normally shows "Stopped" between runs, that's
  expected — only a Disabled startup type is flagged).
- **UAC status** — whether User Account Control is on and at its default
  prompt level, flagging both fully-disabled and non-default configs.
- **Remote Desktop (RDP) status** — whether RDP is enabled, since it's
  often on without anyone realizing.
- **Open listening ports** — `Get-NetTCPConnection` filtered to listening
  ports with the owning process name, flagging ports where the process
  couldn't be resolved.
- **Recent Event Log errors** — the last 15 Critical/Error entries from
  the System and Application logs, previously not surfaced anywhere.
- **Defender signature age** — a dedicated day-count check (warns at 3+
  days, errors at 7+), instead of only seeing the raw last-updated
  timestamp inside the general Defender status check.
- **Secure Boot / TPM status** — quick check for anyone tracking Windows
  11 hardware requirements or general hardening.

All seven feed into the same action history, Recent Activity view, and
result diffing described above — e.g. flipping RDP on, a service getting
disabled, or new Critical events showing up will surface as a diff badge
just like an app update would.

## Proactive alerting (background watcher)

Every check described above is pull-based: it runs because someone clicked
a tile, or because the Windows Scheduled Task fired `python app.py
--silent`. That means a drive that crosses the low-disk threshold five
minutes after a scheduled scan just sits there unreported until the next
scan — which could be a day away.

The server now also starts a **background watcher thread** the moment it
starts up (not in `--silent` mode, only the persistent web server) — a
different execution model from everything else in this app:

- It polls each drive's free space every **60 seconds** using
  `shutil.disk_usage()` — no PowerShell/winget calls, so it's cheap enough
  to run constantly.
- It only acts on a **transition** — crossing from OK into warn/error, or
  back — not on every poll, so a drive that's already been low for days
  doesn't re-notify every minute. The very first poll after the server
  starts just establishes a baseline; it never alerts on startup.
- On a crossing, it fires a native Windows toast immediately (if
  notifications are enabled) and logs a `disk_watch` entry to
  `history.db`, so it shows up in Recent Activity too — the Dashboard tab
  polls Recent Activity every 30 seconds so this appears without a manual
  refresh.
- It re-reads Settings on every poll, so toggling it off or dragging the
  low-disk threshold slider takes effect on the very next pass — no
  restart needed.
- A new checkbox in the Settings tab — "Proactively watch disk space in
  the background" — turns this on/off independently of the "desktop
  notifications for scheduled scans" toggle, since you might want one
  without the other.

This currently watches disk space specifically (the concrete case that
motivated it), but the loop is structured as its own function
(`_watcher_check_disk_space()`, called from `background_watcher_loop()`)
so another cheap, frequently-pollable condition could be added the same
way later without changing the execution model again.

## Deeper health signal (SMART, uptime, update compliance, resource trend)

Four additions build on the same "collect it, log it to history.db, chart
it on Analytics" pattern already used for disk space and Defender
signature age:

- **SMART disk health** — "Disk Health & Space" (Apps & Inventory tab) now
  also pulls each physical disk's reliability counters (temperature,
  wear level, uncorrected read/write errors, power-on hours) via
  `Get-StorageReliabilityCounter`, instead of only the binary
  `HealthStatus` flag that stays "Healthy" right up until it doesn't. Any
  uncorrected read/write error flags the disk red immediately; high wear
  or temperature shows as a yellow warning. Not every disk/driver exposes
  these counters (common on plain consumer drives without Storage
  Spaces) — those show as "not available on this disk/driver" rather
  than failing the check. The latest reading also appears on the
  Analytics tab under **Disk SMART Health**.
- **Update compliance over time** — the Analytics tab now shows **days
  since the last OS update was actually installed** (`Get-HotFix`, not
  just what's pending) and **days since the last successful app-update
  run**, plus a day-count trend chart for the OS-update figure — instead
  of only ever seeing a point-in-time list of what's outstanding. A new
  "Days Since Last OS Update Installed" tile on the Updates tab runs this
  check on demand; it also rides along with every scheduled scan so the
  trend fills in on its own.
- **Boot time / uptime tracking** — a new "System Uptime & Boot Time"
  tile (Apps & Inventory tab) reports the last boot time and how long
  the system has been up, flags machines that haven't restarted in 30+
  days (a common reason updates never actually finish applying), and
  cross-checks recent scan history to flag several reboots within 24
  hours as a possible crash-reboot loop. The Analytics tab charts uptime
  over time — a sawtooth pattern reads as a reboot loop, a flat line
  climbing for weeks reads as a machine that never restarts.
- **Resource usage trend** — a new "Resource Usage Snapshot (CPU / RAM /
  Disk)" tile takes a one-off CPU/memory/disk-activity reading, and the
  same sample is taken automatically during every scheduled scan so the
  Analytics tab can chart it over time — catching a slow memory leak or
  a creeping bottleneck that a single `Top Processes by CPU` snapshot
  never would.

All four log into the same `history.db` used everywhere else, so they
show up in Recent Activity and get purged by the existing history
retention setting like any other check.

## Action history & Recent Activity

Every button click now gets written to `history.db` (a single SQLite file
created automatically next to `app.py` the first time you run it — no
setup needed). Each row records the timestamp, which action ran, the
result (ok / warn / error), a short summary, and the parsed items where
there are any (update names, app names, etc.), so nothing is thrown away
the moment you leave a tab.

Two things are built on top of that log:

- **Recent Activity** (on the Dashboard tab) shows the last 15 actions —
  e.g. "Defender: Quick Scan · Quick scan started/completed. · 2 hours
  ago" — so you can see what already ran without re-running it. Click any
  entry to bring its full result (and any diff, see below) back into the
  Key Info panel underneath, which is how this also solves Key Info not
  persisting: nothing you've run is ever really gone, it's one click away
  in Recent Activity.
- **Result diffing**: for checks where a before/after comparison is
  actually useful (OS updates, app updates, installed apps, startup
  programs, local admins, firewall, BitLocker, Defender status), each new
  run is compared against the last time that same check ran. If anything
  changed, you'll see a badge like "2 new since last check" or "3 new and
  1 resolved since last check" both in Recent Activity and inline in Key
  Info — instead of having to eyeball two flat lists to spot the
  difference. High-churn checks (running processes, running services)
  are deliberately left out of diffing since they change on every single
  run and a diff wouldn't mean anything useful there.

Scheduled silent scans (`--silent`) log into the same history — using the
same action keys as the Dashboard's own checks — so a scheduled scan and a
manual "Refresh checks" click diff against each other rather than living
in two separate histories. The old per-scan `.log` files in `logs/` still
get written too, since "View Scan History" in Settings still reads from
them.

## Silent / scheduled mode

Unchanged from the original:

```
python app.py --silent
```

Runs all checks with no window, writes a log file to `logs/`, and (if
enabled in Settings) shows a Windows toast notification with the summary.
The "Save Schedule" button in the Settings tab creates a Windows
Scheduled Task that calls this same command.

## Important: this is a local admin tool, not a hosted service

This app executes real system commands (PowerShell, winget, schtasks) —
including things like starting a Defender scan, uninstalling software, and
creating scheduled tasks — with **no login or authentication**. Anyone who
can reach the port can trigger those actions.

- It binds to `127.0.0.1` (localhost) only, by default, so only the same
  machine can reach it.
- Don't change the host binding to `0.0.0.0`, don't port-forward it, and
  don't put it behind a reverse proxy without adding real authentication
  first — doing so would let anyone on that network run these commands on
  your PC.
- If you want to reach it from another device on your own network (e.g. a
  phone), the safer path is an authenticated tunnel (like Tailscale) rather
  than exposing the Flask port directly.

## What changed vs. the original script

- The Tkinter GUI is replaced by `templates/index.html` +
  `static/style.css` + `static/app.js`, using the same color palette.
- Every button click now calls a Flask route in `app.py`, which starts a
  background thread and returns a job id; the page polls
  `/api/job/<id>` until it finishes (this replaces the old
  `queue.Queue` + `root.after` polling loop).
- All the underlying PowerShell/winget/disk-space logic is unchanged from
  the original — only the UI layer and the "how a click reaches that
  logic" plumbing changed.
- "Open Logs Folder" (which opened Windows Explorer) is replaced by
  "View Scan History", which lists log files in the browser and lets you
  click one to view its contents.


## Endpoint Management workspace

Version 0.2 adds a local-only Endpoint Management tab with:

- Device identity snapshots (hardware, Windows build, user, network, and boot data)
- Configurable compliance policies and persistent finding lifecycle
- Fixed allow-listed remediation and maintenance actions with audit history
- Configuration baselines and drift comparison
- Local user and administrator auditing
- Pending-restart detection
- Downloadable HTML/JSON reports and a support bundle
- Safer application uninstall argument handling and strict scheduler input validation

The management APIs remain bound to the local Flask application. Remediation actions
are intentionally allow-listed; the browser cannot submit arbitrary commands.
Run as Administrator for complete Windows security state and remediation access.


## Endpoint Management workspace

The Endpoint Management page is divided into Overview, Compliance, Policies,
Inventory, Security, Remediation, Baselines, and Reports.

Use **Policies** to define the desired state of this PC. A disabled policy is
ignored and cannot create a finding. Saving a policy as disabled also resolves
any existing finding created by that policy. BitLocker is optional by default
for new databases.

After changing policy settings, run **Scan & evaluate** to refresh compliance.

## v0.5 fixes and pending-reboot check

- **Command search now only lists actual actions.** The Endpoint Management
  search bar previously also returned the section/tab names themselves (e.g.
  typing "security" matched the *Security tab* as a result, not just the
  checks inside it). It now only matches real actions and data points.
- **Priority findings actually clears.** The findings table was rendering
  every finding regardless of status, so a finding the backend had already
  marked `Resolved` (e.g. because you disabled or changed its policy) stayed
  visible until a page reload masked it. It now only shows `Open`/
  `Acknowledged` findings, matching the Open Findings count and the
  Overview attention queue.
- **New GET check: Pending Reboot Check** (Security category). Reports
  whether a restart is pending and, in Key Info, names the specific
  trigger — Windows servicing, a Windows Update, or a queued file
  rename/replace — instead of only a yes/no flag.

## v0.4 navigation and RMM dashboard

- Dashboard is now a fleet-style RMM operations view while still representing the local computer as the first managed endpoint.
- Updates, Apps & Inventory, Security, Scheduling, and Analytics now live inside Endpoint Management workspaces.
- Remediation actions use the same tile interaction pattern as the original check tools.
- The Flask application object remains defined near the top of `app.py`, before every route.
