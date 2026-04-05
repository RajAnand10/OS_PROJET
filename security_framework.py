#!/usr/bin/env python3
"""OS security simulation and mitigation framework.

This prototype simulates operating-system attack telemetry, detects
high-risk behavior in real time, raises structured alerts, and recommends
mitigations or recovery actions.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Deque, Dict, Iterable, List, Optional


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class TelemetryEvent:
    scenario: str
    stage: str
    source: str
    target: str
    details: Dict[str, object]
    timestamp: str = field(
        default_factory=lambda: datetime.now().isoformat(timespec="seconds")
    )


@dataclass
class Alert:
    attack_type: str
    severity: Severity
    title: str
    indicator: str
    recovery_actions: List[str]
    prevention_measures: List[str]
    event: Dict[str, object]
    timestamp: str = field(
        default_factory=lambda: datetime.now().isoformat(timespec="seconds")
    )


@dataclass
class SystemState:
    process_isolated: bool = False
    binary_quarantined: bool = False
    cache_flushed: bool = False
    privileged_session_revoked: bool = False
    hardened_stack_protection: bool = False
    integrity_scan_requested: bool = False
    notes: List[str] = field(default_factory=list)

    def add_note(self, note: str) -> None:
        if note not in self.notes:
            self.notes.append(note)

    def snapshot(self) -> Dict[str, object]:
        return asdict(self)


class AttackSimulator:
    """Generates telemetry for supported operating-system attack scenarios."""

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = random.Random(seed)

    def simulate(self, scenario: str) -> List[TelemetryEvent]:
        generators = {
            "normal_activity": self._simulate_normal_activity,
            "buffer_overflow": self._simulate_buffer_overflow,
            "trapdoor": self._simulate_trapdoor,
            "cache_poisoning": self._simulate_cache_poisoning,
            "all": self._simulate_all,
        }
        if scenario not in generators:
            supported = ", ".join(sorted(g for g in generators if g != "all"))
            raise ValueError(f"Unsupported scenario '{scenario}'. Supported: {supported}")
        return generators[scenario]()

    def _simulate_all(self) -> List[TelemetryEvent]:
        events: List[TelemetryEvent] = []
        for name in ("buffer_overflow", "trapdoor", "cache_poisoning"):
            events.extend(self.simulate(name))
        return events

    def _simulate_normal_activity(self) -> List[TelemetryEvent]:
        return [
            TelemetryEvent(
                scenario="normal_activity",
                stage="service_start",
                source="launchd",
                target="authd",
                details={"status": "ok", "signature_valid": True},
            ),
            TelemetryEvent(
                scenario="normal_activity",
                stage="user_login",
                source="console_user",
                target="authd",
                details={"login_result": "success", "attempts": 1},
            ),
            TelemetryEvent(
                scenario="normal_activity",
                stage="trusted_update_check",
                source="pkg/update-agent",
                target="updates.internal",
                details={"signature_valid": True, "cache_status": "clean"},
            ),
        ]

    def _simulate_buffer_overflow(self) -> List[TelemetryEvent]:
        payload = "A" * self._rng.randint(640, 900)
        return [
            TelemetryEvent(
                scenario="buffer_overflow",
                stage="input_received",
                source="net/socket",
                target="authd",
                details={"buffer_limit": 128, "payload_size": len(payload)},
            ),
            TelemetryEvent(
                scenario="buffer_overflow",
                stage="memory_write",
                source="authd",
                target="stack_segment",
                details={"write_offset": self._rng.randint(132, 196), "stack_canary": "modified"},
            ),
            TelemetryEvent(
                scenario="buffer_overflow",
                stage="control_flow_change",
                source="stack_segment",
                target="return_address",
                details={"return_target": "0x41414141", "nx_bypass_attempt": True},
            ),
        ]

    def _simulate_trapdoor(self) -> List[TelemetryEvent]:
        return [
            TelemetryEvent(
                scenario="trapdoor",
                stage="binary_loaded",
                source="pkg/update-agent",
                target="/usr/local/bin/sys_helper",
                details={"signature_valid": False, "origin": "unauthorized_mirror"},
            ),
            TelemetryEvent(
                scenario="trapdoor",
                stage="privilege_escalation",
                source="/usr/local/bin/sys_helper",
                target="root_session",
                details={"uid_change": "1000->0", "hidden_flag": "--maintenance-bypass"},
            ),
            TelemetryEvent(
                scenario="trapdoor",
                stage="persistence",
                source="root_session",
                target="cron.d/system_sync",
                details={"new_job": "@reboot /usr/local/bin/sys_helper --silent"},
            ),
        ]

    def _simulate_cache_poisoning(self) -> List[TelemetryEvent]:
        return [
            TelemetryEvent(
                scenario="cache_poisoning",
                stage="cache_fill",
                source="resolverd",
                target="dns_cache",
                details={"domain": "updates.internal", "ttl": 86400, "record_ip": "10.8.8.66"},
            ),
            TelemetryEvent(
                scenario="cache_poisoning",
                stage="cache_collision",
                source="untrusted_peer",
                target="dns_cache",
                details={"domain": "updates.internal", "spoofed_response": True, "record_ip": "185.199.110.153"},
            ),
            TelemetryEvent(
                scenario="cache_poisoning",
                stage="client_redirect",
                source="dns_cache",
                target="pkg/update-agent",
                details={"domain": "updates.internal", "served_ip": "185.199.110.153", "signature_mismatch": True},
            ),
        ]


class DetectorEngine:
    """Rule-driven detector that evaluates telemetry incrementally."""

    def __init__(self) -> None:
        self._history: Dict[str, Deque[TelemetryEvent]] = defaultdict(lambda: deque(maxlen=8))

    def ingest(self, event: TelemetryEvent) -> List[Alert]:
        alerts: List[Alert] = []
        self._history[event.scenario].append(event)

        if event.scenario == "buffer_overflow":
            alerts.extend(self._detect_buffer_overflow(event))
        elif event.scenario == "trapdoor":
            alerts.extend(self._detect_trapdoor(event))
        elif event.scenario == "cache_poisoning":
            alerts.extend(self._detect_cache_poisoning(event))

        return alerts

    def _detect_buffer_overflow(self, event: TelemetryEvent) -> List[Alert]:
        payload = int(event.details.get("payload_size", 0))
        buffer_limit = int(event.details.get("buffer_limit", 0))
        if event.stage == "input_received" and payload > buffer_limit:
            return [
                self._build_alert(
                    attack_type="buffer_overflow",
                    severity=Severity.HIGH,
                    title="Oversized input exceeds stack buffer",
                    indicator=f"Received {payload} bytes for a {buffer_limit}-byte buffer.",
                    event=event,
                )
            ]
        if event.stage == "memory_write" and event.details.get("stack_canary") == "modified":
            return [
                self._build_alert(
                    attack_type="buffer_overflow",
                    severity=Severity.CRITICAL,
                    title="Stack canary integrity failure",
                    indicator="Write activity modified a protected stack canary.",
                    event=event,
                )
            ]
        if event.stage == "control_flow_change" and event.details.get("nx_bypass_attempt"):
            return [
                self._build_alert(
                    attack_type="buffer_overflow",
                    severity=Severity.CRITICAL,
                    title="Hijacked control flow detected",
                    indicator="Return address corruption and NX bypass behavior observed.",
                    event=event,
                )
            ]
        return []

    def _detect_trapdoor(self, event: TelemetryEvent) -> List[Alert]:
        if event.stage == "binary_loaded" and not event.details.get("signature_valid", True):
            return [
                self._build_alert(
                    attack_type="trapdoor",
                    severity=Severity.HIGH,
                    title="Unsigned privileged binary loaded",
                    indicator="Executable entered the system without a trusted signature.",
                    event=event,
                )
            ]
        if event.stage == "privilege_escalation" and event.details.get("uid_change") == "1000->0":
            return [
                self._build_alert(
                    attack_type="trapdoor",
                    severity=Severity.CRITICAL,
                    title="Hidden privileged execution path",
                    indicator="Unexpected user-to-root transition matches trapdoor behavior.",
                    event=event,
                )
            ]
        if event.stage == "persistence":
            return [
                self._build_alert(
                    attack_type="trapdoor",
                    severity=Severity.CRITICAL,
                    title="Persistence mechanism planted",
                    indicator="Unauthorized reboot persistence was added to the system.",
                    event=event,
                )
            ]
        return []

    def _detect_cache_poisoning(self, event: TelemetryEvent) -> List[Alert]:
        if event.stage == "cache_collision" and event.details.get("spoofed_response"):
            return [
                self._build_alert(
                    attack_type="cache_poisoning",
                    severity=Severity.HIGH,
                    title="Spoofed cache response accepted",
                    indicator="Resolver cache received a forged response for an active record.",
                    event=event,
                )
            ]
        if event.stage == "client_redirect" and event.details.get("signature_mismatch"):
            return [
                self._build_alert(
                    attack_type="cache_poisoning",
                    severity=Severity.CRITICAL,
                    title="Package source redirected by poisoned cache",
                    indicator="Client consumed cache data that failed downstream integrity checks.",
                    event=event,
                )
            ]
        return []

    def _build_alert(
        self,
        attack_type: str,
        severity: Severity,
        title: str,
        indicator: str,
        event: TelemetryEvent,
    ) -> Alert:
        mitigation = MitigationEngine.recommend(attack_type, severity)
        return Alert(
            attack_type=attack_type,
            severity=severity,
            title=title,
            indicator=indicator,
            recovery_actions=mitigation["recovery_actions"],
            prevention_measures=mitigation["prevention_measures"],
            event=asdict(event),
        )


class MitigationEngine:
    """Maps alert types to recovery and prevention guidance."""

    @staticmethod
    def recommend(attack_type: str, severity: Severity) -> Dict[str, List[str]]:
        recovery: Dict[str, List[str]] = {
            "buffer_overflow": [
                "Terminate or isolate the impacted process and preserve a memory snapshot.",
                "Block the malicious input source at the socket or firewall layer.",
                "Rebuild the affected binary with stack canaries, ASLR, and non-executable memory protections enabled.",
            ],
            "trapdoor": [
                "Quarantine the suspicious binary and revoke any active privileged sessions it created.",
                "Remove persistence entries and trigger a host-wide integrity scan.",
                "Rotate credentials and redeploy trusted binaries from a verified image.",
            ],
            "cache_poisoning": [
                "Flush the resolver or application cache immediately and reject stale records.",
                "Fail closed on signature mismatch while switching clients to a trusted upstream source.",
                "Re-fetch update metadata over a pinned and verified channel.",
            ],
        }
        prevention: Dict[str, List[str]] = {
            "buffer_overflow": [
                "Use memory-safe languages or enforce bounds-checked APIs for parser code.",
                "Enable compiler hardening flags such as stack protection and control-flow integrity.",
                "Fuzz all privileged input handlers and alert on canary or crash anomalies.",
            ],
            "trapdoor": [
                "Enforce signed binaries and verified boot for privileged executables.",
                "Monitor privilege changes, startup jobs, and undocumented command-line flags.",
                "Apply least privilege, code review gates, and reproducible builds for system tools.",
            ],
            "cache_poisoning": [
                "Adopt DNSSEC or equivalent record authentication where available.",
                "Pin package repositories and validate responses with cryptographic signatures.",
                "Shorten cache TTLs for sensitive destinations and monitor collisions or answer churn.",
            ],
        }
        if severity == Severity.CRITICAL:
            recovery[attack_type] = ["Escalate to incident response immediately."] + recovery[attack_type]
        return {
            "recovery_actions": recovery[attack_type],
            "prevention_measures": prevention[attack_type],
        }

    @staticmethod
    def apply(state: SystemState, alert: Alert) -> None:
        if alert.attack_type == "buffer_overflow":
            state.process_isolated = True
            state.hardened_stack_protection = True
            state.add_note("Process isolated after overflow indicators.")
        elif alert.attack_type == "trapdoor":
            state.binary_quarantined = True
            state.privileged_session_revoked = True
            state.integrity_scan_requested = True
            state.add_note("Backdoor binary quarantined and privileged sessions revoked.")
        elif alert.attack_type == "cache_poisoning":
            state.cache_flushed = True
            state.integrity_scan_requested = True
            state.add_note("Poisoned cache flushed and package trust chain re-validated.")


class MonitoringSession:
    """Streams telemetry through the detection and mitigation pipeline."""

    def __init__(
        self,
        delay: float = 0.5,
        json_output: bool = False,
        emit_output: bool = True,
    ) -> None:
        self.delay = delay
        self.json_output = json_output
        self.emit_output = emit_output
        self.detector = DetectorEngine()
        self.state = SystemState()

    def run(self, events: Iterable[TelemetryEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        for event in events:
            event_alerts = self.process_event(event)
            alerts.extend(event_alerts)
            if self.delay > 0:
                time.sleep(self.delay)
        self._emit_summary(alerts)
        return alerts

    def process_event(self, event: TelemetryEvent) -> List[Alert]:
        alerts: List[Alert] = []
        self._emit_event(event)
        for alert in self.detector.ingest(event):
            MitigationEngine.apply(self.state, alert)
            alerts.append(alert)
            self._emit_alert(alert)
        return alerts

    def _emit_event(self, event: TelemetryEvent) -> None:
        if not self.emit_output:
            return
        if self.json_output:
            payload = {"type": "telemetry", "payload": asdict(event)}
            print(json.dumps(payload))
            return
        print(
            f"[telemetry] {event.timestamp} | {event.scenario} | {event.stage} | "
            f"{event.source} -> {event.target} | {event.details}"
        )

    def _emit_alert(self, alert: Alert) -> None:
        if not self.emit_output:
            return
        if self.json_output:
            payload = {"type": "alert", "payload": asdict(alert)}
            print(json.dumps(payload))
            return
        print(
            f"[alert] {alert.timestamp} | {alert.severity.value.upper()} | "
            f"{alert.attack_type} | {alert.title}"
        )
        print(f"         indicator: {alert.indicator}")
        print(f"         recovery: {', '.join(alert.recovery_actions)}")
        print(f"         prevention: {', '.join(alert.prevention_measures)}")

    def _emit_summary(self, alerts: List[Alert]) -> None:
        if not self.emit_output:
            return
        summary = {
            "total_alerts": len(alerts),
            "critical_alerts": sum(1 for a in alerts if a.severity == Severity.CRITICAL),
            "system_state": self.state.snapshot(),
        }
        if self.json_output:
            print(json.dumps({"type": "summary", "payload": summary}))
            return
        print("\n[summary]")
        print(f"  total alerts: {summary['total_alerts']}")
        print(f"  critical alerts: {summary['critical_alerts']}")
        print(f"  system state: {summary['system_state']}")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simulate OS attacks and detect security vulnerabilities in real time."
    )
    parser.add_argument(
        "--scenario",
        choices=["normal_activity", "buffer_overflow", "trapdoor", "cache_poisoning", "all"],
        default="all",
        help="Attack scenario to simulate.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.3,
        help="Seconds to wait between events. Use 0 for fast batch output.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=7,
        help="Random seed used by the simulator for reproducible values.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit telemetry, alerts, and summary as JSON lines.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    simulator = AttackSimulator(seed=args.seed)
    session = MonitoringSession(delay=args.delay, json_output=args.json)
    try:
        events = simulator.simulate(args.scenario)
        session.run(events)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
