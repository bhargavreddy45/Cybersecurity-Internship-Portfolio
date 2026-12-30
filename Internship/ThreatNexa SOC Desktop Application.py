# ThreatNexa SOC Monitor - Desktop Client
# Annamreddy Bhargav Reddy | ElevanceSkills SOC Internship Project
# Uses Python stdlib only (tkinter, json, csv, pathlib, datetime).

from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


MITRE_MAP = {
    "4625": "T1110 — Brute Force / Credential Stuffing",
    "4672": "T1078 — Special Privileges Assigned",
    "4688": "T1059 — Process Creation / Scripting",
    "4698": "T1053.005 — Scheduled Task Persistence",
}

DEMO_TELEMETRY = {
    "updated_at": "2026-12-28T14:16:33+05:30",
    "system": {
        "hostname": "WORKSTATION-PREVIEW",
        "user": "analyst_preview",
        "os": "Windows 11 Pro (Sample Fixture)",
        "ip": "10.4.10.132",
    },
    "events": [
        {
            "TimeCreated": "2026-12-28 14:10:02",
            "Id": 4625,
            "Message": "An account failed to log on. Account Name: svc_sql. Source Network Address: 185.220.101.4.",
        },
        {
            "TimeCreated": "2026-12-28 14:11:19",
            "Id": 4625,
            "Message": "An account failed to log on. Account Name: admin. Source Network Address: 65.2.161.68.",
        },
        {
            "TimeCreated": "2026-12-28 14:12:45",
            "Id": 4672,
            "Message": "Special privileges assigned to new logon. Subject: SYSTEM. Privileges: SeDebugPrivilege.",
        },
        {
            "TimeCreated": "2026-12-28 14:14:08",
            "Id": 4688,
            "Message": "A new process has been created. Process Name: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        },
        {
            "TimeCreated": "2026-12-28 14:16:33",
            "Id": 4698,
            "Message": "A scheduled task was created. Task Name: \\TelemetrySync.",
        },
    ],
}

RULES_DATA = [
    (
        "Credential Stuffing (EQL)",
        "#34d399",
        'sequence by source.ip, user.name with maxspan=5m\n'
        '  [any where event.category == "authentication" and event.outcome == "failure"]\n'
        '  [any where event.category == "authentication" and event.outcome == "success"]',
    ),
    (
        "DNS Tunneling (KQL)",
        "#fbbf24",
        'event.category: "network" AND network.protocol: "dns"\n'
        'AND dns.question.type: ("TXT" OR "NULL")\n'
        'AND dns.question.name: *.*.*.*',
    ),
    (
        "PowerShell Exploitation (KQL)",
        "#22d3ee",
        'event.code: "4104" AND (\n'
        '  message: *DownloadString* OR\n'
        '  message: *FromBase64String* OR\n'
        '  message: *Invoke-Expression*\n'
        ')',
    ),
    (
        "Sigma — Scheduled Task Persistence",
        "#e2e8f0",
        'title: Suspicious Scheduled Task Creation\n'
        'logsource: { category: process_creation, product: windows }\n'
        'detection:\n'
        '  sel_task: { Image|endswith: "\\schtasks.exe", CommandLine|contains: "/create" }\n'
        '  sel_ps:   { CommandLine|contains: "Register-ScheduledTask" }\n'
        '  condition: sel_task or sel_ps\n'
        'level: high',
    ),
    (
        "YARA — PowerShell Dropper",
        "#f87171",
        'rule APT_Simulated_PowerShell_Dropper {\n'
        '  meta: author = "Annamreddy Bhargav Reddy", mitre = "T1059.001"\n'
        '  strings:\n'
        '    $s1 = "FromBase64String" nocase\n'
        '    $s2 = "Invoke-Expression" nocase\n'
        '    $s3 = "DownloadString" nocase\n'
        '  condition: 2 of ($s*)\n'
        '}',
    ),
]


class ThreatNexaSOCApp:
    """Enterprise-style native Tkinter desktop console for ThreatNexa SOC."""

    BG_DARK = "#060b14"
    BG_PANEL = "#0c1424"
    BG_ALT = "#111c32"
    BORDER = "#1e3a5f"
    TEXT_MAIN = "#f1f5f9"
    TEXT_MUTED = "#94a3b8"
    ACCENT_CYAN = "#22d3ee"
    ACCENT_GREEN = "#34d399"
    ACCENT_AMBER = "#fbbf24"
    ACCENT_ROSE = "#f43f5e"

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.geometry("1320x840")
        self.root.minsize(1060, 700)
        self.root.configure(bg=self.BG_DARK)

        # Runtime state
        self.mode = "preview"
        self.telemetry_path: Path | None = None
        self.polling_active = False
        self.poll_after_id: str | None = None
        self.system_info: dict = dict(DEMO_TELEMETRY["system"])
        self.events: list[dict] = [dict(e) for e in DEMO_TELEMETRY["events"]]
        self.watchlist = [
            {"ip": "185.220.101.4", "vector": "SSH / Stuffing", "hits": 142, "state": "Active"},
            {"ip": "217.182.138.150", "vector": "HawkEye Dropper", "hits": 64, "state": "Active"},
            {"ip": "23.229.162.69", "vector": "SMTP Exfil (:587)", "hits": 37, "state": "Active"},
            {"ip": "65.2.161.68", "vector": "Brutus SSH Origin", "hits": 29, "state": "Active"},
        ]
        self.current_view = "overview"

        self._configure_styles()
        self._build_shell()

        # Auto-detect telemetry.json in the same folder as this script
        local_json = Path(__file__).resolve().parent / "telemetry.json"
        if local_json.exists():
            self._load_json_file(local_json, silent_on_error=True)
        else:
            self._render_all()

        self.root.bind("<Configure>", self._on_resize)
        self.root.after(120, self._draw_wallpaper)
        self._tick_clock()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "SOC.Treeview",
            background=self.BG_PANEL,
            foreground=self.TEXT_MAIN,
            fieldbackground=self.BG_PANEL,
            borderwidth=0,
            rowheight=26,
            font=("Consolas", 9),
        )
        style.configure(
            "SOC.Treeview.Heading",
            background=self.BG_ALT,
            foreground=self.ACCENT_CYAN,
            borderwidth=1,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "SOC.Treeview",
            background=[("selected", "#1d4ed8")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "SOC.Vertical.TScrollbar",
            background=self.BG_ALT,
            troughcolor=self.BG_DARK,
            bordercolor=self.BORDER,
            arrowcolor=self.TEXT_MUTED,
        )

    def _build_shell(self) -> None:
        # Full-window cyber-grid wallpaper canvas
        self.bg_canvas = tk.Canvas(
            self.root, bg=self.BG_DARK, highlightthickness=0, bd=0
        )
        self.bg_canvas.place(x=0, y=0, relwidth=1, relheight=1)

        # Top Command Header
        self.header = tk.Frame(
            self.root, bg=self.BG_PANEL, highlightbackground=self.BORDER, highlightthickness=1
        )
        self.header.pack(fill="x", padx=12, pady=(12, 0))
        tk.Frame(self.root, bg=self.ACCENT_CYAN, height=2).pack(fill="x", padx=12, pady=(0, 6))

        brand_frame = tk.Frame(self.header, bg=self.BG_PANEL)
        brand_frame.pack(side="left", padx=14, pady=10)

        tk.Label(
            brand_frame,
            text="THREATNEXA SOC MONITOR",
            bg=self.BG_PANEL,
            fg=self.TEXT_MAIN,
            font=("Segoe UI", 13, "bold"),
        ).pack(side="left")

        self.feed_badge = tk.Label(
            brand_frame,
            text="SAMPLE PREVIEW",
            bg="#422006",
            fg=self.ACCENT_AMBER,
            font=("Consolas", 8, "bold"),
            padx=8,
            pady=3,
        )
        self.feed_badge.pack(side="left", padx=(12, 6))

        self.posture_badge = tk.Label(
            brand_frame,
            text="STATUS: ELEVATED",
            bg="#4c0519",
            fg="#fda4af",
            font=("Consolas", 8, "bold"),
            padx=8,
            pady=3,
        )
        self.posture_badge.pack(side="left")

        ctrl_frame = tk.Frame(self.header, bg=self.BG_PANEL)
        ctrl_frame.pack(side="right", padx=14, pady=8)

        self.sync_lbl = tk.Label(
            ctrl_frame,
            text="SYNC: --:--:--",
            bg=self.BG_PANEL,
            fg=self.TEXT_MUTED,
            font=("Consolas", 9),
        )
        self.sync_lbl.pack(side="left", padx=(0, 10))

        self._make_button(ctrl_frame, "Load telemetry.json", self._browse_json, "#0284c7").pack(
            side="left", padx=4
        )
        self.poll_btn = self._make_button(
            ctrl_frame, "Auto-Poll (5s): OFF", self._toggle_polling, "#1e293b"
        )
        self.poll_btn.pack(side="left", padx=4)
        self._make_button(ctrl_frame, "Demo Fixture", self._load_demo_fixture, "#334155").pack(
            side="left", padx=4
        )

        # Body: Left Sidebar + Main Content Area
        body = tk.Frame(self.root, bg=self.BG_DARK)
        body.pack(fill="both", expand=True, padx=12, pady=(0, 6))

        self.sidebar = tk.Frame(
            body,
            width=240,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        self.sidebar.pack(side="left", fill="y", padx=(0, 8))
        self.sidebar.pack_propagate(False)

        tk.Label(
            self.sidebar,
            text="NAVIGATION",
            bg=self.BG_PANEL,
            fg="#64748b",
            font=("Consolas", 8, "bold"),
        ).pack(anchor="w", padx=14, pady=(14, 6))

        self.nav_buttons: dict[str, tk.Button] = {}
        for key, label in [
            ("overview", "Overview"),
            ("detections", "Detection Rules"),
        ]:
            btn = tk.Button(
                self.sidebar,
                text=label,
                anchor="w",
                bg=self.BG_ALT if key == "overview" else self.BG_PANEL,
                fg=self.ACCENT_CYAN if key == "overview" else self.TEXT_MAIN,
                activebackground="#1e3a5f",
                activeforeground="#ffffff",
                relief="flat",
                bd=0,
                padx=14,
                pady=9,
                font=("Segoe UI", 10, "bold"),
                cursor="hand2",
                command=lambda k=key: self.switch_view(k),
            )
            btn.pack(fill="x", padx=8, pady=2)
            self.nav_buttons[key] = btn

        # Host Metadata Card inside Sidebar
        meta_frame = tk.Frame(
            self.sidebar,
            bg=self.BG_DARK,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        meta_frame.pack(fill="x", padx=10, pady=18)

        tk.Label(
            meta_frame,
            text="HOST METADATA",
            bg=self.BG_DARK,
            fg=self.ACCENT_CYAN,
            font=("Consolas", 8, "bold"),
        ).pack(anchor="w", padx=10, pady=(10, 6))

        self.meta_labels: dict[str, tk.Label] = {}
        for field_key, field_title in [
            ("hostname", "Host"),
            ("ip", "IPv4"),
            ("user", "User"),
            ("os", "OS"),
        ]:
            row = tk.Frame(meta_frame, bg=self.BG_DARK)
            row.pack(fill="x", padx=10, pady=2)
            tk.Label(
                row, text=f"{field_title}:", bg=self.BG_DARK, fg=self.TEXT_MUTED, font=("Consolas", 8)
            ).pack(side="left")
            lbl = tk.Label(
                row,
                text="-",
                bg=self.BG_DARK,
                fg=self.TEXT_MAIN,
                font=("Consolas", 8, "bold"),
                anchor="e",
                wraplength=150,
                justify="right",
            )
            lbl.pack(side="right")
            self.meta_labels[field_key] = lbl

        tk.Frame(meta_frame, height=8, bg=self.BG_DARK).pack()

        tk.Label(
            self.sidebar,
            text="Annamreddy Bhargav Reddy\nElevanceSkills SOC Project",
            bg=self.BG_PANEL,
            fg="#64748b",
            font=("Segoe UI", 8),
            justify="left",
        ).pack(side="bottom", anchor="w", padx=14, pady=12)

        # Main Views Container
        self.content = tk.Frame(body, bg=self.BG_DARK)
        self.content.pack(side="left", fill="both", expand=True)

        self.views = {
            "overview": self._build_overview_view(self.content),
            "detections": self._build_detections_view(self.content),
        }

        # Footer Status Strip
        self.footer = tk.Frame(
            self.root,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
            height=28,
        )
        self.footer.pack(fill="x", padx=12, pady=(0, 10))
        self.footer.pack_propagate(False)

        self.status_lbl = tk.Label(
            self.footer,
            text="Ready.",
            bg=self.BG_PANEL,
            fg=self.TEXT_MUTED,
            font=("Consolas", 8),
        )
        self.status_lbl.pack(side="left", padx=12)

        self.blocked_lbl = tk.Label(
            self.footer,
            text="BLOCKED IPs: 0",
            bg=self.BG_PANEL,
            fg=self.ACCENT_GREEN,
            font=("Consolas", 8, "bold"),
        )
        self.blocked_lbl.pack(side="right", padx=12)

        self.switch_view("overview")

    def _make_button(self, parent: tk.Widget, text: str, cmd, bg: str) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=cmd,
            bg=bg,
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            padx=10,
            pady=5,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        )

    def _build_overview_view(self, parent: tk.Frame) -> tk.Frame:
        frame = tk.Frame(parent, bg=self.BG_DARK)

        # Row 1: KPI Cards
        kpi_row = tk.Frame(frame, bg=self.BG_DARK)
        kpi_row.pack(fill="x", pady=(0, 8))

        self.kpi_values: dict[str, tk.Label] = {}
        kpi_specs = [
            ("total", "TOTAL EVENTS", self.ACCENT_CYAN, "Normalized Security Log"),
            ("4625", "AUTH FAILURES (4625)", self.ACCENT_ROSE, "MITRE T1110 Brute Force"),
            ("4672", "PRIV GRANTS (4672)", self.ACCENT_AMBER, "MITRE T1078 Escalation"),
            ("proc", "PROC / TASK (4688/4698)", self.ACCENT_GREEN, "MITRE T1059 / T1053"),
        ]
        for idx, (key, title, color, sub) in enumerate(kpi_specs):
            card = tk.Frame(
                kpi_row,
                bg=self.BG_PANEL,
                highlightbackground=self.BORDER,
                highlightthickness=1,
            )
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            tk.Frame(card, bg=color, height=3).pack(fill="x")
            tk.Label(
                card, text=title, bg=self.BG_PANEL, fg=self.TEXT_MUTED, font=("Consolas", 8, "bold")
            ).pack(anchor="w", padx=12, pady=(8, 2))
            val_lbl = tk.Label(
                card, text="0", bg=self.BG_PANEL, fg=color, font=("Consolas", 22, "bold")
            )
            val_lbl.pack(anchor="w", padx=12)
            tk.Label(
                card, text=sub, bg=self.BG_PANEL, fg="#64748b", font=("Segoe UI", 8)
            ).pack(anchor="w", padx=12, pady=(0, 8))
            self.kpi_values[key] = val_lbl

        # Row 2: Charts (Event Velocity Bar + Donut Distribution)
        charts_row = tk.Frame(frame, bg=self.BG_DARK)
        charts_row.pack(fill="x", pady=(0, 8))

        bar_card = tk.Frame(
            charts_row,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        bar_card.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(
            bar_card,
            text="EVENT VELOCITY & TRENDLINE",
            bg=self.BG_PANEL,
            fg=self.TEXT_MAIN,
            font=("Consolas", 9, "bold"),
        ).pack(anchor="w", padx=12, pady=(8, 2))
        self.bar_canvas = tk.Canvas(
            bar_card, height=185, bg=self.BG_PANEL, highlightthickness=0
        )
        self.bar_canvas.pack(fill="x", padx=10, pady=(0, 8))

        donut_card = tk.Frame(
            charts_row,
            width=350,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        donut_card.pack(side="left", fill="y")
        donut_card.pack_propagate(False)
        tk.Label(
            donut_card,
            text="EVENT ID DISTRIBUTION",
            bg=self.BG_PANEL,
            fg=self.TEXT_MAIN,
            font=("Consolas", 9, "bold"),
        ).pack(anchor="w", padx=12, pady=(8, 2))
        self.donut_canvas = tk.Canvas(
            donut_card, width=326, height=185, bg=self.BG_PANEL, highlightthickness=0
        )
        self.donut_canvas.pack(padx=10, pady=(0, 8))

        # Row 3: Watchlist IPs + Live Event Inspector
        bottom_row = tk.Frame(frame, bg=self.BG_DARK)
        bottom_row.pack(fill="both", expand=True)

        # Watchlist IPs Card
        ip_card = tk.Frame(
            bottom_row,
            width=390,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        ip_card.pack(side="left", fill="y", padx=(0, 6))
        ip_card.pack_propagate(False)

        ip_hdr = tk.Frame(ip_card, bg=self.BG_PANEL)
        ip_hdr.pack(fill="x", padx=12, pady=(8, 4))
        tk.Label(
            ip_hdr,
            text="WATCHLIST IPs",
            bg=self.BG_PANEL,
            fg=self.TEXT_MAIN,
            font=("Consolas", 9, "bold"),
        ).pack(side="left")
        self._make_button(ip_hdr, "Block / Unblock", self._toggle_selected_ip, "#be123c").pack(
            side="right"
        )

        self.ip_tree = ttk.Treeview(
            ip_card,
            columns=("ip", "vector", "hits", "state"),
            show="headings",
            style="SOC.Treeview",
        )
        for col, title, w in [
            ("ip", "Source IP", 122),
            ("vector", "Vector", 120),
            ("hits", "Hits", 48),
            ("state", "State", 68),
        ]:
            self.ip_tree.heading(col, text=title)
            self.ip_tree.column(col, width=w, anchor="w" if col in ("ip", "vector") else "center")
        self.ip_tree.tag_configure("Blocked", foreground=self.ACCENT_ROSE)
        self.ip_tree.tag_configure("Active", foreground=self.ACCENT_GREEN)
        self.ip_tree.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        # Live Event Inspector Card
        ev_card = tk.Frame(
            bottom_row,
            bg=self.BG_PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1,
        )
        ev_card.pack(side="left", fill="both", expand=True)

        ev_hdr = tk.Frame(ev_card, bg=self.BG_PANEL)
        ev_hdr.pack(fill="x", padx=12, pady=(8, 6))
        tk.Label(
            ev_hdr,
            text="LIVE EVENT INSPECTOR",
            bg=self.BG_PANEL,
            fg=self.TEXT_MAIN,
            font=("Consolas", 9, "bold"),
        ).pack(side="left")

        self.ev_count_lbl = tk.Label(
            ev_hdr,
            text="0 events",
            bg=self.BG_ALT,
            fg=self.ACCENT_CYAN,
            font=("Consolas", 8, "bold"),
            padx=6,
            pady=2,
        )
        self.ev_count_lbl.pack(side="left", padx=(8, 0))

        self._make_button(ev_hdr, "Export JSON", self._export_json, "#1e3a5f").pack(
            side="right", padx=(4, 0)
        )
        self._make_button(ev_hdr, "Export CSV", self._export_csv, "#1e3a5f").pack(
            side="right", padx=(6, 0)
        )

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._render_events_table())
        search_entry = tk.Entry(
            ev_hdr,
            textvariable=self.search_var,
            width=22,
            bg=self.BG_DARK,
            fg=self.TEXT_MAIN,
            insertbackground=self.TEXT_MAIN,
            relief="flat",
            highlightbackground=self.BORDER,
            highlightthickness=1,
            font=("Consolas", 9),
        )
        search_entry.pack(side="right", padx=6)

        self.id_filter_var = tk.StringVar(value="ALL")
        id_menu = ttk.Combobox(
            ev_hdr,
            textvariable=self.id_filter_var,
            values=["ALL", "4625", "4672", "4688", "4698"],
            width=6,
            state="readonly",
        )
        id_menu.pack(side="right")
        id_menu.bind("<<ComboboxSelected>>", lambda *_: self._render_events_table())

        ev_table_frame = tk.Frame(ev_card, bg=self.BG_PANEL)
        ev_table_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.ev_tree = ttk.Treeview(
            ev_table_frame,
            columns=("id", "time", "mitre", "msg"),
            show="headings",
            style="SOC.Treeview",
        )
        for col, title, w in [
            ("id", "EID", 54),
            ("time", "Timestamp", 145),
            ("mitre", "MITRE", 80),
            ("msg", "Message", 420),
        ]:
            self.ev_tree.heading(col, text=title)
            self.ev_tree.column(col, width=w, anchor="w")

        self.ev_tree.tag_configure("4625", foreground="#fda4af")
        self.ev_tree.tag_configure("4672", foreground="#fcd34d")
        self.ev_tree.tag_configure("4688", foreground="#67e8f9")
        self.ev_tree.tag_configure("4698", foreground="#6ee7b7")
        self.ev_tree.tag_configure("even", background="#0c1424")
        self.ev_tree.tag_configure("odd", background="#0f1a2e")

        ev_scroll = ttk.Scrollbar(
            ev_table_frame,
            orient="vertical",
            command=self.ev_tree.yview,
            style="SOC.Vertical.TScrollbar",
        )
        self.ev_tree.configure(yscrollcommand=ev_scroll.set)
        self.ev_tree.pack(side="left", fill="both", expand=True)
        ev_scroll.pack(side="right", fill="y")
        self.ev_tree.bind("<Double-1>", self._open_event_detail)

        return frame

    def _build_detections_view(self, parent: tk.Frame) -> tk.Frame:
        frame = tk.Frame(parent, bg=self.BG_DARK)
        tk.Label(
            frame,
            text="DETECTION & APT RULES (EQL / KQL / SIGMA / YARA)",
            bg=self.BG_DARK,
            fg=self.ACCENT_CYAN,
            font=("Consolas", 11, "bold"),
        ).pack(anchor="w", padx=4, pady=(4, 8))

        for title, color, body_text in RULES_DATA:
            card = tk.Frame(
                frame,
                bg=self.BG_PANEL,
                highlightbackground=self.BORDER,
                highlightthickness=1,
            )
            card.pack(fill="x", pady=4)
            hdr = tk.Frame(card, bg=self.BG_PANEL)
            hdr.pack(fill="x", padx=12, pady=(6, 2))
            tk.Label(
                hdr, text=title, bg=self.BG_PANEL, fg=color, font=("Segoe UI", 9, "bold")
            ).pack(side="left")
            self._make_button(
                hdr,
                "Copy Rule",
                lambda t=body_text, n=title: self._copy_to_clipboard(t, n),
                "#1e3a5f",
            ).pack(side="right")

            txt = tk.Text(
                card,
                height=min(6, body_text.count("\n") + 2),
                bg=self.BG_DARK,
                fg=color,
                relief="flat",
                font=("Consolas", 9),
                padx=10,
                pady=6,
            )
            txt.insert("1.0", body_text)
            txt.configure(state="disabled")
            txt.pack(fill="x", padx=10, pady=(0, 8))
        return frame

    def switch_view(self, view_key: str) -> None:
        self.current_view = view_key
        for k, frame in self.views.items():
            if k == view_key:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for k, btn in self.nav_buttons.items():
            if k == view_key:
                btn.configure(bg=self.BG_ALT, fg=self.ACCENT_CYAN)
            else:
                btn.configure(bg=self.BG_PANEL, fg=self.TEXT_MAIN)
        if view_key == "overview":
            self.root.after(60, self._draw_charts)

    def _draw_wallpaper(self) -> None:
        c = self.bg_canvas
        c.delete("all")
        w = max(self.root.winfo_width(), 1200)
        h = max(self.root.winfo_height(), 800)

        step = 48
        for x in range(0, w, step):
            c.create_line(x, 0, x, h, fill="#0b1628")
        for y in range(0, h, step):
            c.create_line(0, y, w, y, fill="#0b1628")

        for x in range(0, w, step * 4):
            c.create_line(x, 0, x, h, fill="#11243f")
        for y in range(0, h, step * 4):
            c.create_line(0, y, w, y, fill="#11243f")

    def _on_resize(self, _event=None) -> None:
        self._draw_wallpaper()
        if self.current_view == "overview":
            self._draw_charts()

    def _tick_clock(self) -> None:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        feed = "LIVE" if self.mode == "live" else "PREVIEW"
        self.root.title(f"ThreatNexa SOC Command — [{feed}] — {now_str}")
        self.root.after(1000, self._tick_clock)

    def _browse_json(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select telemetry.json",
            filetypes=[("JSON Telemetry", "*.json"), ("All Files", "*.*")],
        )
        if selected:
            self._load_json_file(Path(selected))

    def _load_json_file(self, path: Path, silent_on_error: bool = False) -> None:
        """Read telemetry.json with automatic UTF-8 / UTF-16 / CP1252 detection."""
        try:
            raw_bytes = path.read_bytes()
            text: str | None = None
            for enc in ("utf-8-sig", "utf-16", "utf-16-le", "cp1252"):
                try:
                    text = raw_bytes.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
            if text is None:
                text = raw_bytes.decode("utf-8", errors="replace")

            raw = json.loads(text)
            if not isinstance(raw, dict):
                raise ValueError("JSON root must be an object.")

            self.telemetry_path = path
            self.mode = "live"
            sys_data = raw.get("system")
            self.system_info = sys_data if isinstance(sys_data, dict) else {}
            ev = raw.get("events", [])
            self.events = ev if isinstance(ev, list) else ([ev] if ev else [])
            self.sync_lbl.configure(text=f"SYNC: {datetime.now().strftime('%H:%M:%S')}")
            self.status_lbl.configure(
                text=f"LIVE — Loaded {len(self.events)} events from {path.name}"
            )
            self._render_all()
        except Exception as exc:
            self.status_lbl.configure(text=f"ERROR — Failed reading {path.name}: {exc}")
            if not silent_on_error:
                messagebox.showerror("Telemetry Load Error", f"Could not load {path.name}:\n{exc}")

    def _load_demo_fixture(self) -> None:
        self.mode = "preview"
        self.telemetry_path = None
        self.system_info = dict(DEMO_TELEMETRY["system"])
        self.events = [dict(e) for e in DEMO_TELEMETRY["events"]]
        self.sync_lbl.configure(text=f"SYNC: {datetime.now().strftime('%H:%M:%S')}")
        self.status_lbl.configure(text="PREVIEW — Loaded built-in Demo Fixture.")
        self._render_all()

    def _toggle_polling(self) -> None:
        if self.polling_active:
            self.polling_active = False
            if self.poll_after_id:
                self.root.after_cancel(self.poll_after_id)
                self.poll_after_id = None
            self.poll_btn.configure(text="Auto-Poll (5s): OFF", bg="#1e293b")
            self.status_lbl.configure(text="Auto-polling stopped.")
            return

        if self.telemetry_path is None:
            local = Path(__file__).resolve().parent / "telemetry.json"
            if local.exists():
                self.telemetry_path = local
            else:
                self._browse_json()
                if self.telemetry_path is None:
                    return

        self.polling_active = True
        self.poll_btn.configure(text="Auto-Poll (5s): ON", bg="#047857")
        self._poll_loop()

    def _poll_loop(self) -> None:
        if not self.polling_active:
            return
        if self.telemetry_path and self.telemetry_path.exists():
            self._load_json_file(self.telemetry_path, silent_on_error=True)
        self.poll_after_id = self.root.after(5000, self._poll_loop)

    def _render_all(self) -> None:
        # Update feed badge & posture badge
        if self.mode == "live":
            self.feed_badge.configure(text="LIVE LOCAL", bg="#064e3b", fg=self.ACCENT_GREEN)
        else:
            self.feed_badge.configure(text="SAMPLE PREVIEW", bg="#422006", fg=self.ACCENT_AMBER)

        for k in ("hostname", "ip", "user", "os"):
            self.meta_labels[k].configure(text=str(self.system_info.get(k, "-")))

        counts = Counter(str(ev.get("Id", "unknown")) for ev in self.events)
        c4625 = counts.get("4625", 0)
        c4672 = counts.get("4672", 0)
        c_proc = counts.get("4688", 0) + counts.get("4698", 0)

        self.kpi_values["total"].configure(text=str(len(self.events)))
        self.kpi_values["4625"].configure(text=str(c4625))
        self.kpi_values["4672"].configure(text=str(c4672))
        self.kpi_values["proc"].configure(text=str(c_proc))

        if c4625 >= 5:
            self.posture_badge.configure(text="STATUS: CRITICAL", bg="#4c0519", fg="#fda4af")
        elif c4625 > 0 or c4672 > 0:
            self.posture_badge.configure(text="STATUS: ELEVATED", bg="#422006", fg="#fcd34d")
        else:
            self.posture_badge.configure(text="STATUS: NORMAL", bg="#064e3b", fg="#6ee7b7")

        self._render_watchlist()
        self._render_events_table()
        self._draw_charts()

    def _render_watchlist(self) -> None:
        for item in self.ip_tree.get_children():
            self.ip_tree.delete(item)
        blocked_count = 0
        for row in self.watchlist:
            if row["state"] == "Blocked":
                blocked_count += 1
            self.ip_tree.insert(
                "",
                "end",
                values=(row["ip"], row["vector"], row["hits"], row["state"]),
                tags=(row["state"],),
            )
        self.blocked_lbl.configure(text=f"BLOCKED IPs: {blocked_count}")

    def _toggle_selected_ip(self) -> None:
        sel = self.ip_tree.selection()
        if not sel:
            messagebox.showinfo("Watchlist Containment", "Select an IP row first.")
            return
        ip_val = self.ip_tree.item(sel[0], "values")[0]
        for row in self.watchlist:
            if row["ip"] == ip_val:
                row["state"] = "Active" if row["state"] == "Blocked" else "Blocked"
                self.status_lbl.configure(text=f"Containment updated: {ip_val} -> {row['state']}")
                break
        self._render_watchlist()

    def _render_events_table(self) -> None:
        for item in self.ev_tree.get_children():
            self.ev_tree.delete(item)

        id_filter = self.id_filter_var.get()
        query = self.search_var.get().strip().lower()
        shown = 0

        for idx, ev in enumerate(self.events[:200]):
            eid = str(ev.get("Id", "unknown"))
            if id_filter != "ALL" and eid != id_filter:
                continue
            if query and query not in json.dumps(ev).lower():
                continue
            mitre_short = MITRE_MAP.get(eid, "Security").split("—")[0].strip()
            msg = str(ev.get("Message", "")).replace("\r", " ").replace("\n", " ")
            stripe = "even" if shown % 2 == 0 else "odd"
            self.ev_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(eid, str(ev.get("TimeCreated", "-"))[:19], mitre_short, msg),
                tags=(eid, stripe),
            )
            shown += 1

        if hasattr(self, "ev_count_lbl"):
            self.ev_count_lbl.configure(text=f"{shown} shown")

    def _open_event_detail(self, _event=None) -> None:
        sel = self.ev_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx < 0 or idx >= len(self.events):
            return
        ev = self.events[idx]
        eid = str(ev.get("Id", "unknown"))

        win = tk.Toplevel(self.root)
        win.title(f"Event Inspector — ID {eid}")
        win.geometry("680x440")
        win.configure(bg=self.BG_PANEL)

        tk.Label(
            win,
            text=f"Event ID {eid}  |  {MITRE_MAP.get(eid, 'Windows Security Event')}",
            bg=self.BG_PANEL,
            fg=self.ACCENT_CYAN,
            font=("Consolas", 10, "bold"),
        ).pack(anchor="w", padx=14, pady=(12, 6))

        txt = tk.Text(
            win,
            bg=self.BG_DARK,
            fg=self.TEXT_MAIN,
            font=("Consolas", 9),
            wrap="word",
            relief="flat",
            padx=10,
            pady=10,
        )
        txt.insert("1.0", json.dumps(ev, indent=2))
        txt.configure(state="disabled")
        txt.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def _draw_charts(self) -> None:
        counts = Counter(str(ev.get("Id", "unknown")) for ev in self.events)
        keys = ["4625", "4672", "4688", "4698"]
        vals = [counts.get(k, 0) for k in keys]
        colors = [self.ACCENT_ROSE, self.ACCENT_AMBER, self.ACCENT_CYAN, self.ACCENT_GREEN]

        # Bar Chart + Trendline + Gridlines
        bc = self.bar_canvas
        bc.delete("all")
        bw_total = max(bc.winfo_width(), 520)
        max_v = max(1, max(vals))
        slot = (bw_total - 80) / len(keys)

        for step_i in range(5):
            gy = 150 - step_i * 30
            bc.create_line(42, gy, bw_total - 18, gy, fill="#162844", dash=(2, 4))
            bc.create_text(
                22, gy, text=str(int(round(max_v * step_i / 4))), fill="#64748b", font=("Consolas", 8)
            )

        pts = []
        for i, (k, v, col) in enumerate(zip(keys, vals, colors)):
            cx = 42 + slot * i + slot / 2
            bar_h = (v / max_v) * 120
            x0, x1 = cx - min(42, slot * 0.28), cx + min(42, slot * 0.28)
            y0, y1 = 150 - bar_h, 150
            bc.create_rectangle(x0, y0, x1, y1, fill=col, outline="")
            bc.create_text(cx, y0 - 10, text=str(v), fill=self.TEXT_MAIN, font=("Consolas", 9, "bold"))
            bc.create_text(cx, 168, text=f"ID {k}", fill=self.TEXT_MUTED, font=("Consolas", 9))
            pts.extend([cx, max(20, y0 - 14)])

        if len(pts) >= 4:
            bc.create_line(*pts, fill="#e2e8f0", width=2, dash=(4, 3))

        # Donut Chart
        dc = self.donut_canvas
        dc.delete("all")
        total = max(1, sum(vals))
        cx, cy, r = 95, 92, 66
        start = 90.0
        if sum(vals) == 0:
            dc.create_oval(cx - r, cy - r, cx + r, cy + r, fill="#1e293b", outline="")
        else:
            for v, col in zip(vals, colors):
                extent = (v / total) * 360.0
                if extent > 0:
                    dc.create_arc(
                        cx - r,
                        cy - r,
                        cx + r,
                        cy + r,
                        start=start,
                        extent=-extent,
                        fill=col,
                        outline=self.BG_PANEL,
                        width=2,
                    )
                    start -= extent
        ir = 38
        dc.create_oval(cx - ir, cy - ir, cx + ir, cy + ir, fill=self.BG_PANEL, outline="")
        dc.create_text(cx, cy, text=str(len(self.events)), fill=self.TEXT_MAIN, font=("Consolas", 14, "bold"))

        ly = 44
        for label, v, col in zip(["4625 Auth", "4672 Priv", "4688 Proc", "4698 Task"], vals, colors):
            dc.create_rectangle(192, ly - 5, 204, ly + 7, fill=col, outline="")
            dc.create_text(
                214, ly + 1, anchor="w", text=f"{label}: {v}", fill=self.TEXT_MAIN, font=("Consolas", 9)
            )
            ly += 28

    def _export_csv(self) -> None:
        out = filedialog.asksaveasfilename(
            defaultextension=".csv",
            initialfile="threatnexa_events.csv",
            filetypes=[("CSV Files", "*.csv")],
        )
        if not out:
            return
        try:
            with open(out, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(["EventID", "TimeCreated", "MITRE", "Message"])
                for ev in self.events:
                    eid = str(ev.get("Id", ""))
                    writer.writerow([eid, ev.get("TimeCreated", ""), MITRE_MAP.get(eid, ""), ev.get("Message", "")])
            self.status_lbl.configure(text=f"Exported CSV -> {Path(out).name}")
        except Exception as exc:
            messagebox.showerror("Export Error", str(exc))

    def _export_json(self) -> None:
        out = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile="threatnexa_events.json",
            filetypes=[("JSON Files", "*.json")],
        )
        if not out:
            return
        try:
            payload = {"system": self.system_info, "events": self.events}
            Path(out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
            self.status_lbl.configure(text=f"Exported JSON -> {Path(out).name}")
        except Exception as exc:
            messagebox.showerror("Export Error", str(exc))

    def _copy_to_clipboard(self, text: str, title: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_lbl.configure(text=f"Copied rule: {title}")


def main() -> None:
    root = tk.Tk()
    ThreatNexaSOCApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()