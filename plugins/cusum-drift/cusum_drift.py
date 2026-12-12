#!/usr/bin/env python3
"""
HEALER External Polyglot Plugin #5: cusum-drift (Python 3)
Protocol: reads PluginRequest JSON from stdin, writes PluginFinding JSON to stdout.
Computes Page's one-sided CUSUM S_t = max(0, S_{t-1} + x_t - k) over signing traces or actions.
"""
import json
import sys


def main() -> None:
    req = json.loads(sys.stdin.read() or "{}")
    events = []

    trace_path = req.get("trace_jsonl_path")
    if trace_path:
        with open(trace_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                # Treat differential / 0x04 / wildcard / high-risk events as x_t = 1.0
                val = 1.0 if (
                    rec.get("label") == 1
                    or rec.get("policy_differential") is True
                    or rec.get("is_eip7702") is True
                ) else 0.0
                events.append(val)
    else:
        for act in req.get("candidate_actions", []):
            payload = act.get("payload", {})
            persistent = payload.get("persistence") == "PersistentState"
            wildcard = payload.get("replay_scope") == "CrossDomainWildcard"
            nonces = len(act.get("pending_nonces", []))
            events.append(1.0 + 0.25 * nonces if (persistent or wildcard) else 0.0)

    # Page's CUSUM parameters: reference drift k = 0.25, alarm threshold h = 1.5
    k = 0.25
    h = 1.5
    s = 0.0
    max_s = 0.0
    alarm_index = None

    for idx, x in enumerate(events):
        s = max(0.0, s + x - k)
        if s > max_s:
            max_s = s
        if alarm_index is None and s >= h:
            alarm_index = idx

    alarm = alarm_index is not None
    finding = {
        "plugin_name": "cusum-drift",
        "language": "python3",
        "advisory_only": True,
        "severity": "high" if alarm else ("low" if max_s > 0 else "info"),
        "score": round(min(1.0, max_s / 3.0), 4),
        "summary": (
            f"CUSUM alarm triggered at event #{alarm_index} (max S_t = {max_s:.2f} >= {h:.2f})."
            if alarm
            else f"No CUSUM drift alarm across {len(events)} event(s) (max S_t = {max_s:.2f})."
        ),
        "details": {
            "events_scanned": len(events),
            "max_cusum": round(max_s, 4),
            "threshold_h": h,
            "alarm_triggered": alarm,
            "alarm_index": alarm_index,
        },
    }
    print(json.dumps(finding))


if __name__ == "__main__":
    main()
