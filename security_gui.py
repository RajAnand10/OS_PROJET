#!/usr/bin/env python3
"""Simpler Tkinter GUI for the OS security simulation framework."""

from __future__ import annotations

import tkinter as tk
from tkinter import scrolledtext, ttk
from typing import List, Optional

from security_framework import AttackSimulator, Alert, MonitoringSession, TelemetryEvent


SCENARIO_OPTIONS = [
    "Normal safe activity",
    "All attacks",
    "Memory attack (buffer overflow)",
    "Hidden backdoor access (trapdoor)",
    "Fake cache redirection (cache poisoning)",
]

SCENARIO_KEY_MAP = {
    "Normal safe activity": "normal_activity",
    "All attacks": "all",
    "Memory attack (buffer overflow)": "buffer_overflow",
    "Hidden backdoor access (trapdoor)": "trapdoor",
    "Fake cache redirection (cache poisoning)": "cache_poisoning",
}

SCENARIO_INFO = {
    "normal_activity": {
        "name": "Normal safe activity",
        "what": "Simulates regular system behavior with no attack and no warning expected.",
    },
    "all": {
        "name": "All attacks",
        "what": "Runs all three simulations one after another.",
    },
    "buffer_overflow": {
        "name": "Memory attack",
        "what": "A program receives more data than it can safely handle.",
    },
    "trapdoor": {
        "name": "Hidden backdoor access",
        "what": "A suspicious program tries to gain hidden administrator access.",
    },
    "cache_poisoning": {
        "name": "Fake cache redirection",
        "what": "A fake cache entry redirects the system to an untrusted source.",
    },
}

SEVERITY_COLORS = {
    "safe": "#166534",
    "warning": "#b45309",
    "high": "#b91c1c",
    "critical": "#7f1d1d",
}

INPUT_HINT = (
    "Try normal text like 'open calculator', or suspicious text like "
    "'--maintenance-bypass', 'spoofed update source', or a very long string."
)


class SecurityFrameworkGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("OS Security Vulnerability Detection Framework")
        self.root.geometry("1240x820")
        self.root.minsize(1040, 720)

        self.simulator = AttackSimulator(seed=7)
        self.session = MonitoringSession(delay=0, json_output=False, emit_output=False)
        self.events: List[TelemetryEvent] = []
        self.current_index = 0
        self.running_job: Optional[str] = None
        self.alerts_seen: List[Alert] = []

        self.scenario_label_var = tk.StringVar(value=SCENARIO_OPTIONS[0])
        self.speed_var = tk.IntVar(value=450)
        self.status_var = tk.StringVar(value="Ready. Pick a test and press Start.")
        self.summary_var = tk.StringVar(value="No simulation has been run yet.")
        self.risk_title_var = tk.StringVar(value="System status: Safe")
        self.risk_body_var = tk.StringVar(
            value="No attack has been simulated yet. Start a test to see live detection and recovery guidance."
        )
        self.input_var = tk.StringVar()
        self.warning_count_var = tk.StringVar(value="0")
        self.current_risk_var = tk.StringVar(value="Safe")

        self._build_layout()
        self._refresh_state_view()
        self._show_intro_text()

    def _build_layout(self) -> None:
        self.root.configure(bg="#f4efe6")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#f4efe6")
        style.configure("Card.TFrame", background="#fffaf5")
        style.configure("TLabel", background="#f4efe6", foreground="#1e293b", font=("Helvetica", 11))
        style.configure("Header.TLabel", font=("Helvetica", 20, "bold"), foreground="#7c2d12")
        style.configure("Subhead.TLabel", font=("Helvetica", 12, "bold"), foreground="#5b6778")
        style.configure("TButton", font=("Helvetica", 11, "bold"), padding=8)
        style.configure("Accent.TButton", background="#c2410c", foreground="white")
        style.map("Accent.TButton", background=[("active", "#9a3412")])
        style.configure("TCombobox", padding=6)

        outer = ttk.Frame(self.root, padding=18)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x")

        title_block = ttk.Frame(header)
        title_block.pack(side="left", fill="x", expand=True)
        ttk.Label(title_block, text="Operating System Security Lab", style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            title_block,
            text="Simple security demo: run an attack simulation, see the warning level, and read what to do next.",
            style="Subhead.TLabel",
        ).pack(anchor="w", pady=(4, 12))

        metrics = ttk.Frame(header)
        metrics.pack(side="right", anchor="n")

        warning_card = tk.Frame(
            metrics,
            bg="#fffaf5",
            padx=14,
            pady=10,
            highlightthickness=1,
            highlightbackground="#e7ddd0",
        )
        warning_card.pack(side="left", padx=(0, 10))
        tk.Label(
            warning_card,
            text="No. of Warnings",
            bg="#fffaf5",
            fg="#64748b",
            font=("Helvetica", 10, "bold"),
        ).pack(anchor="w")
        tk.Label(
            warning_card,
            textvariable=self.warning_count_var,
            bg="#fffaf5",
            fg="#1e293b",
            font=("Helvetica", 18, "bold"),
        ).pack(anchor="w", pady=(4, 0))

        current_risk_card = tk.Frame(
            metrics,
            bg="#fffaf5",
            padx=14,
            pady=10,
            highlightthickness=1,
            highlightbackground="#e7ddd0",
        )
        current_risk_card.pack(side="left")
        tk.Label(
            current_risk_card,
            text="Current Risk",
            bg="#fffaf5",
            fg="#64748b",
            font=("Helvetica", 10, "bold"),
        ).pack(anchor="w")
        tk.Label(
            current_risk_card,
            textvariable=self.current_risk_var,
            bg="#fffaf5",
            fg="#1e293b",
            font=("Helvetica", 18, "bold"),
        ).pack(anchor="w", pady=(4, 0))

        risk_card = tk.Frame(
            outer,
            bg="#ecfdf3",
            bd=0,
            highlightthickness=1,
            highlightbackground="#d5ebdc",
            padx=16,
            pady=14,
        )
        risk_card.pack(fill="x", pady=(0, 14))
        self.risk_card = risk_card
        self.risk_title_label = tk.Label(
            risk_card,
            textvariable=self.risk_title_var,
            bg="#ecfdf3",
            fg=SEVERITY_COLORS["safe"],
            font=("Helvetica", 16, "bold"),
            anchor="w",
        )
        self.risk_title_label.pack(fill="x")
        self.risk_body_label = tk.Label(
            risk_card,
            textvariable=self.risk_body_var,
            bg="#ecfdf3",
            fg="#334155",
            font=("Helvetica", 11),
            justify="left",
            wraplength=1100,
            anchor="w",
        )
        self.risk_body_label.pack(fill="x", pady=(6, 0))

        controls = ttk.Frame(outer, style="Card.TFrame", padding=14)
        controls.pack(fill="x", pady=(0, 14))

        ttk.Label(controls, text="Choose a test").grid(row=0, column=0, sticky="w")
        scenario_box = ttk.Combobox(
            controls,
            textvariable=self.scenario_label_var,
            values=SCENARIO_OPTIONS,
            state="readonly",
            width=34,
        )
        scenario_box.grid(row=1, column=0, sticky="w", padx=(0, 18), pady=(6, 0))

        ttk.Label(controls, text="Playback speed").grid(row=0, column=1, sticky="w")
        speed_scale = ttk.Scale(controls, from_=150, to=1200, orient="horizontal", variable=self.speed_var)
        speed_scale.grid(row=1, column=1, sticky="ew", padx=(0, 18), pady=(6, 0))

        self.speed_label = ttk.Label(controls, text=self._speed_text())
        self.speed_label.grid(row=1, column=2, sticky="w", pady=(6, 0))
        speed_scale.configure(command=lambda _value: self.speed_label.configure(text=self._speed_text()))

        button_frame = ttk.Frame(controls)
        button_frame.grid(row=1, column=3, sticky="e", pady=(6, 0))
        ttk.Button(button_frame, text="Start Simulation", style="Accent.TButton", command=self.start_simulation).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_frame, text="Stop", command=self.stop_simulation).pack(side="left", padx=(0, 8))
        ttk.Button(button_frame, text="Reset", command=self.reset_ui).pack(side="left")

        controls.columnconfigure(1, weight=1)
        controls.columnconfigure(3, weight=1)

        input_card = ttk.Frame(outer, style="Card.TFrame", padding=14)
        input_card.pack(fill="x", pady=(0, 14))
        ttk.Label(input_card, text="Try your own input").grid(row=0, column=0, sticky="w")
        ttk.Label(input_card, text=INPUT_HINT, wraplength=980, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(4, 10)
        )
        input_entry = ttk.Entry(input_card, textvariable=self.input_var)
        input_entry.grid(row=2, column=0, sticky="ew", padx=(0, 12))
        try:
            input_entry.configure(insertcolor="#0f172a")
        except tk.TclError:
            pass
        input_entry.bind("<Return>", lambda _event: self.analyze_input())
        ttk.Button(input_card, text="Analyze Input", style="Accent.TButton", command=self.analyze_input).grid(
            row=2, column=1, sticky="e"
        )
        input_card.columnconfigure(0, weight=1)

        status_bar = ttk.Frame(outer)
        status_bar.pack(fill="x", pady=(0, 12))
        ttk.Label(status_bar, textvariable=self.status_var).pack(anchor="w")

        content = ttk.Frame(outer)
        content.pack(fill="both", expand=True)
        content.columnconfigure(0, weight=3)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(0, weight=1)

        left_panel = ttk.Frame(content)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        left_panel.rowconfigure(0, weight=1)
        left_panel.rowconfigure(1, weight=1)

        story_card = ttk.Frame(left_panel, style="Card.TFrame", padding=12)
        story_card.grid(row=0, column=0, sticky="nsew", pady=(0, 10))
        ttk.Label(story_card, text="What Is Happening", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        self.story_text = self._make_textbox(story_card)

        alert_card = ttk.Frame(left_panel, style="Card.TFrame", padding=12)
        alert_card.grid(row=1, column=0, sticky="nsew")
        ttk.Label(alert_card, text="Warnings Found", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        self.alert_text = self._make_textbox(alert_card)

        right_panel = ttk.Frame(content)
        right_panel.grid(row=0, column=1, sticky="nsew")
        right_panel.rowconfigure(0, weight=0)
        right_panel.rowconfigure(1, weight=1)
        right_panel.rowconfigure(2, weight=1)
        right_panel.rowconfigure(3, weight=1)

        summary_card = ttk.Frame(right_panel, style="Card.TFrame", padding=12)
        summary_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(summary_card, text="Simple Summary", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        ttk.Label(summary_card, textvariable=self.summary_var, wraplength=380, justify="left").pack(anchor="w")

        explain_card = ttk.Frame(right_panel, style="Card.TFrame", padding=12)
        explain_card.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        ttk.Label(explain_card, text="What This Means", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        self.explain_text = self._make_textbox(explain_card, height=10)

        state_card = ttk.Frame(right_panel, style="Card.TFrame", padding=12)
        state_card.grid(row=2, column=0, sticky="nsew", pady=(0, 10))
        ttk.Label(state_card, text="Protection Steps Taken", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        self.state_text = self._make_textbox(state_card, height=10)

        mitigation_card = ttk.Frame(right_panel, style="Card.TFrame", padding=12)
        mitigation_card.grid(row=3, column=0, sticky="nsew")
        ttk.Label(mitigation_card, text="What To Do Next", style="Subhead.TLabel").pack(anchor="w", pady=(0, 8))
        self.mitigation_text = self._make_textbox(mitigation_card, height=12)

    def _make_textbox(self, parent: ttk.Frame, height: int = 14) -> scrolledtext.ScrolledText:
        widget = scrolledtext.ScrolledText(
            parent,
            height=height,
            wrap=tk.WORD,
            bg="#fffefb",
            fg="#0f172a",
            insertbackground="#0f172a",
            relief="flat",
            font=("Menlo", 11),
            highlightthickness=1,
            highlightbackground="#e8ddcf",
            highlightcolor="#d6c2a8",
            padx=8,
            pady=8,
        )
        widget.pack(fill="both", expand=True)
        widget.configure(state="disabled")
        return widget

    def _speed_text(self) -> str:
        return f"{self.speed_var.get()} ms/event"

    def _append_text(self, widget: scrolledtext.ScrolledText, message: str) -> None:
        widget.configure(state="normal")
        widget.insert(tk.END, message + "\n")
        widget.see(tk.END)
        widget.configure(state="disabled")

    def _set_text(self, widget: scrolledtext.ScrolledText, message: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", message)
        widget.configure(state="disabled")

    def _selected_scenario(self) -> str:
        return SCENARIO_KEY_MAP[self.scenario_label_var.get()]

    def _scenario_from_input(self, user_text: str) -> str:
        normalized = user_text.strip().lower()
        if not normalized:
            return "normal_activity"
        if len(normalized) > 80:
            return "buffer_overflow"
        trapdoor_tokens = [
            "--maintenance-bypass",
            "root access",
            "admin bypass",
            "hidden flag",
            "backdoor",
            "sudo exploit",
        ]
        cache_tokens = [
            "spoofed update",
            "spoffed update",
            "fake cache",
            "dns spoof",
            "poisoned cache",
            "redirect update",
            "untrusted source",
        ]
        if any(token in normalized for token in trapdoor_tokens):
            return "trapdoor"
        if any(token in normalized for token in cache_tokens):
            return "cache_poisoning"
        if "update" in normalized and any(token in normalized for token in ("spoof", "spoff", "fake", "redirect")):
            return "cache_poisoning"
        if any(len(chunk) > 32 for chunk in normalized.split()):
            return "buffer_overflow"
        return "normal_activity"

    def _input_reason(self, scenario_key: str, user_text: str) -> str:
        if scenario_key == "buffer_overflow":
            return "The input looked unusually large or unsafe, so it was treated like a memory attack."
        if scenario_key == "trapdoor":
            return "The input contained hidden-access or admin-bypass terms, so it was treated like a backdoor attempt."
        if scenario_key == "cache_poisoning":
            return "The input mentioned spoofing, fake cache, or redirect behavior, so it was treated like cache poisoning."
        return "The input looked normal, so it was treated as safe system activity."

    def _run_scenario(self, scenario_key: str, intro_message: Optional[str] = None) -> None:
        self.stop_simulation(update_status=False)
        self.session = MonitoringSession(delay=0, json_output=False, emit_output=False)
        self.events = self.simulator.simulate(scenario_key)
        self.current_index = 0
        self.alerts_seen = []
        self.warning_count_var.set("0")
        self.current_risk_var.set("Warning")
        self._set_text(self.story_text, "")
        self._set_text(self.alert_text, "")
        self._set_text(self.explain_text, "")
        self._set_text(self.mitigation_text, "Simple action steps will appear here when a warning is detected.")
        self._refresh_state_view()
        info = SCENARIO_INFO[scenario_key]
        self.summary_var.set(f"Running: {info['name']}. {info['what']}")
        self.status_var.set(f"Running {info['name']} simulation.")
        if intro_message:
            self._append_text(self.story_text, intro_message)
        self._update_risk_banner("warning", f"Monitoring started. {info['what']}")
        self._run_next_event()

    def _friendly_event_text(self, event: TelemetryEvent) -> str:
        if event.scenario == "normal_activity":
            if event.stage == "service_start":
                return "A trusted system service started normally."
            if event.stage == "user_login":
                return "A normal user login completed successfully."
            return "The system checked for updates using a trusted and clean source."
        if event.scenario == "buffer_overflow":
            if event.stage == "input_received":
                return (
                    f"A program received too much input: {event.details['payload_size']} bytes "
                    f"for a safe limit of {event.details['buffer_limit']} bytes."
                )
            if event.stage == "memory_write":
                return "The extra data started changing protected memory, which is a strong danger sign."
            return "The attack tried to change where the program would continue running."
        if event.scenario == "trapdoor":
            if event.stage == "binary_loaded":
                return "An untrusted system tool was loaded from an unsafe source."
            if event.stage == "privilege_escalation":
                return "The suspicious tool tried to gain administrator-level access."
            return "The attacker tried to make the hidden access return again after reboot."
        if event.scenario == "cache_poisoning":
            if event.stage == "cache_fill":
                return "The system saved a normal cache entry for a trusted update location."
            if event.stage == "cache_collision":
                return "A fake cache response tried to replace the trusted information."
            return "The poisoned cache redirected the system to an unsafe destination."
        return f"Event detected: {event.stage}"

    def _friendly_alert_title(self, alert: Alert) -> str:
        mapping = {
            "buffer_overflow": "Memory attack warning",
            "trapdoor": "Hidden backdoor warning",
            "cache_poisoning": "Fake cache warning",
        }
        return mapping.get(alert.attack_type, "Security warning")

    def _plain_english_explanation(self, alert: Alert) -> str:
        if alert.attack_type == "buffer_overflow":
            return (
                "A program was given more data than it could safely handle. "
                "This can let an attacker crash the program or take control of it."
            )
        if alert.attack_type == "trapdoor":
            return (
                "A suspicious program found a hidden way to get administrator access. "
                "This is similar to a backdoor and could let someone control the system secretly."
            )
        return (
            "The system cache was manipulated with false data. "
            "That can redirect updates or traffic to an unsafe source."
        )

    def _simple_actions_text(self, alert: Alert) -> str:
        recovery = "\n".join(f"- {self._simplify_action(step)}" for step in alert.recovery_actions)
        prevention = "\n".join(f"- {self._simplify_action(step)}" for step in alert.prevention_measures)
        return f"Do this now:\n{recovery}\n\nTo prevent this later:\n{prevention}"

    def _simplify_action(self, text: str) -> str:
        replacements = {
            "Terminate or isolate the impacted process and preserve a memory snapshot.": "Stop or isolate the affected program immediately.",
            "Block the malicious input source at the socket or firewall layer.": "Block the suspicious connection or source.",
            "Rebuild the affected binary with stack canaries, ASLR, and non-executable memory protections enabled.": "Strengthen the program with safer memory protections.",
            "Quarantine the suspicious binary and revoke any active privileged sessions it created.": "Isolate the suspicious file and end any admin sessions it opened.",
            "Remove persistence entries and trigger a host-wide integrity scan.": "Remove the hidden restart entry and scan the whole system.",
            "Rotate credentials and redeploy trusted binaries from a verified image.": "Change passwords or keys and restore trusted system files.",
            "Flush the resolver or application cache immediately and reject stale records.": "Clear the poisoned cache and stop using old cached data.",
            "Fail closed on signature mismatch while switching clients to a trusted upstream source.": "Reject files that fail safety checks and use a trusted source instead.",
            "Re-fetch update metadata over a pinned and verified channel.": "Download update details again from a verified source.",
            "Use memory-safe languages or enforce bounds-checked APIs for parser code.": "Use safer coding methods that stop memory mistakes.",
            "Enable compiler hardening flags such as stack protection and control-flow integrity.": "Turn on build protections that make attacks harder.",
            "Fuzz all privileged input handlers and alert on canary or crash anomalies.": "Test risky inputs often and alert on unusual crashes.",
            "Enforce signed binaries and verified boot for privileged executables.": "Allow only trusted signed system files to run.",
            "Monitor privilege changes, startup jobs, and undocumented command-line flags.": "Watch for strange admin access, startup tasks, or hidden program options.",
            "Apply least privilege, code review gates, and reproducible builds for system tools.": "Limit permissions and review important system code carefully.",
            "Adopt DNSSEC or equivalent record authentication where available.": "Use trusted record validation where possible.",
            "Pin package repositories and validate responses with cryptographic signatures.": "Only trust approved update sources and verify them.",
            "Shorten cache TTLs for sensitive destinations and monitor collisions or answer churn.": "Keep sensitive cache entries short-lived and watch for suspicious changes.",
            "Escalate to incident response immediately.": "Treat this as urgent and report it immediately.",
        }
        return replacements.get(text, text)

    def _update_risk_banner(self, level: str, message: str) -> None:
        bg_map = {
            "safe": "#ecfdf3",
            "warning": "#fef3c7",
            "high": "#fee2e2",
            "critical": "#fecaca",
        }
        title_map = {
            "safe": "System status: Safe",
            "warning": "System status: Warning",
            "high": "System status: High risk",
            "critical": "System status: Critical danger",
        }
        bg = bg_map[level]
        fg = SEVERITY_COLORS[level]
        self.risk_card.configure(bg=bg)
        self.risk_title_label.configure(bg=bg, fg=fg)
        self.risk_body_label.configure(bg=bg)
        self.risk_title_var.set(title_map[level])
        self.risk_body_var.set(message)
        risk_text = {
            "safe": "Safe",
            "warning": "Warning",
            "high": "High Risk",
            "critical": "Critical",
        }
        self.current_risk_var.set(risk_text[level])

    def _update_metrics(self) -> None:
        self.warning_count_var.set(str(len(self.alerts_seen)))
        if not self.alerts_seen:
            self.current_risk_var.set("Safe")
        elif any(alert.severity.value == "critical" for alert in self.alerts_seen):
            self.current_risk_var.set("Critical")
        else:
            self.current_risk_var.set("High Risk")

    def _show_intro_text(self) -> None:
        self._set_text(
            self.story_text,
            "Choose a test and press Start.\n\nThis panel will explain the attack in simple language as it happens.",
        )
        self._set_text(
            self.alert_text,
            "Warnings will appear here.\n\nGreen means safe, yellow means warning, red means dangerous.",
        )
        self._set_text(
            self.explain_text,
            "This panel will explain why the activity matters and what risk it creates for a normal user.",
        )
        self._set_text(
            self.mitigation_text,
            "This panel will show simple actions to take after a warning is found.",
        )
        self.warning_count_var.set("0")
        self.current_risk_var.set("Safe")

    def reset_ui(self) -> None:
        self.stop_simulation(update_status=False)
        self.session = MonitoringSession(delay=0, json_output=False, emit_output=False)
        self.events = []
        self.current_index = 0
        self.alerts_seen = []
        self.status_var.set("Reset complete. Pick a test and press Start.")
        self.summary_var.set("No simulation has been run yet.")
        self.input_var.set("")
        self._show_intro_text()
        self._refresh_state_view()
        self._update_risk_banner(
            "safe",
            "No attack has been simulated yet. Start a test to see live detection and recovery guidance.",
        )

    def start_simulation(self) -> None:
        scenario_key = self._selected_scenario()
        self._run_scenario(scenario_key)

    def analyze_input(self) -> None:
        user_text = self.input_var.get()
        scenario_key = self._scenario_from_input(user_text)
        info = SCENARIO_INFO[scenario_key]
        intro = (
            f"User input: {user_text or '[empty input]'}\n"
            f"Decision: {info['name']}\n"
            f"Reason: {self._input_reason(scenario_key, user_text)}\n"
        )
        self.scenario_label_var.set(next(label for label, key in SCENARIO_KEY_MAP.items() if key == scenario_key))
        self._run_scenario(scenario_key, intro_message=intro)

    def stop_simulation(self, update_status: bool = True) -> None:
        if self.running_job is not None:
            self.root.after_cancel(self.running_job)
            self.running_job = None
        if update_status:
            self.status_var.set("Simulation stopped.")

    def _run_next_event(self) -> None:
        if self.current_index >= len(self.events):
            self.running_job = None
            critical_count = sum(1 for alert in self.alerts_seen if alert.severity.value == "critical")
            if self.alerts_seen:
                self.summary_var.set(
                    f"Finished. {len(self.alerts_seen)} warning(s) found and {critical_count} critical issue(s) detected. "
                    "Protection steps were applied automatically where possible."
                )
            else:
                self.summary_var.set("Finished. No warnings were found in this test.")
            self.status_var.set("Simulation finished.")
            if critical_count:
                self._update_risk_banner(
                    "critical",
                    "Critical activity was detected. Review the warnings and follow the recovery steps.",
                )
            elif self.alerts_seen:
                self._update_risk_banner(
                    "high",
                    "Suspicious activity was detected. Review the explanation and recommended actions.",
                )
            else:
                self._update_risk_banner("safe", "The test finished without any warnings.")
            return

        event = self.events[self.current_index]
        self.current_index += 1
        self._append_text(self.story_text, self._friendly_event_text(event))
        alerts = self.session.process_event(event)
        for alert in alerts:
            self.alerts_seen.append(alert)
            self._show_alert(alert)
        self._update_metrics()
        self._refresh_state_view()
        self.running_job = self.root.after(self.speed_var.get(), self._run_next_event)

    def _show_alert(self, alert: Alert) -> None:
        self._append_text(
            self.alert_text,
            f"{alert.severity.value.upper()}: {self._friendly_alert_title(alert)}\n"
            f"{self._plain_english_explanation(alert)}\n",
        )
        self._set_text(self.explain_text, self._plain_english_explanation(alert))
        self._set_text(self.mitigation_text, self._simple_actions_text(alert))
        banner_level = "critical" if alert.severity.value == "critical" else "high"
        self._update_risk_banner(
            banner_level,
            f"{self._friendly_alert_title(alert)} detected. {self._plain_english_explanation(alert)}",
        )

    def _refresh_state_view(self) -> None:
        state = self.session.state.snapshot()
        protections: List[str] = []
        if state["process_isolated"]:
            protections.append("- The affected program was isolated.")
        if state["binary_quarantined"]:
            protections.append("- The suspicious file was quarantined.")
        if state["cache_flushed"]:
            protections.append("- The unsafe cache was cleared.")
        if state["privileged_session_revoked"]:
            protections.append("- Suspicious administrator access was revoked.")
        if state["hardened_stack_protection"]:
            protections.append("- Memory protection steps were marked as required.")
        if state["integrity_scan_requested"]:
            protections.append("- A full system safety scan was requested.")
        if not protections:
            protections.append("- No protection steps have been triggered yet.")
        self._set_text(self.state_text, "\n".join(protections))


def main() -> None:
    root = tk.Tk()
    SecurityFrameworkGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
