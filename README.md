# OS Security Vulnerability Detection Framework

This project provides a lightweight operating-system security framework that:

- Simulates attacks for `buffer_overflow`, `trapdoor`, and `cache_poisoning`
- Streams telemetry events in real time
- Detects suspicious behavior with rule-based analysis
- Raises structured alerts with severity, indicators, and mitigation guidance
- Applies automatic response steps to a simulated system state
- Includes a desktop GUI for interactive simulations

## Features

- Attack simulation engine for three common OS vulnerability classes
- Real-time alerting in human-readable or JSON-line mode
- Recovery and prevention recommendations for each detected threat
- Extensible architecture for adding new scenarios and rules

## Project Files

- `security_framework.py`: CLI, simulator, detectors, and mitigation engine
- `security_gui.py`: Tkinter GUI for interactive use on macOS

## Open The GUI On Mac

```bash
cd /Users/rajanand/Desktop/OS_Project
python3 security_gui.py
```

If macOS asks for permission to open a Python GUI window, allow it.

## Run It

```bash
python3 security_framework.py --scenario all
```

Run a single scenario:

```bash
python3 security_framework.py --scenario buffer_overflow --delay 0
python3 security_framework.py --scenario trapdoor --delay 0
python3 security_framework.py --scenario cache_poisoning --delay 0
```

Emit JSON for integration with dashboards or SIEM pipelines:

```bash
python3 security_framework.py --scenario all --delay 0 --json
```

## How It Works

1. The simulator generates staged telemetry for an attack sequence.
2. The monitoring session ingests each event as if it were arriving live.
3. The detector engine evaluates each event against vulnerability rules.
4. Alerts are emitted immediately when suspicious indicators are observed.
5. The mitigation engine suggests recovery and prevention measures and updates the simulated system state.

## Example Threat Coverage

### Buffer Overflow

- Oversized input exceeding a fixed buffer limit
- Stack canary modification
- Return-address corruption and code-execution indicators

### Trapdoor

- Unsigned privileged binaries
- Hidden privilege-escalation paths
- Unauthorized persistence after compromise

### Cache Poisoning

- Forged responses inserted into resolver cache
- Mismatch between trusted content and cached records
- Client redirection toward a malicious update source

## Extending the Framework

To add a new vulnerability type:

1. Add a simulator method in `AttackSimulator`.
2. Add matching detection logic in `DetectorEngine`.
3. Register recovery and prevention guidance in `MitigationEngine`.

## Notes

This is a safe simulation framework for education, prototyping, and demonstration. It does not exploit real systems or modify host security settings outside of the simulated runtime state.
