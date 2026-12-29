#!/usr/bin/env python3
import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path


def validate(root, mode):
    checks = []
    run_id = root.name.removeprefix(".").removesuffix(".completing")

    def check(name, passed, details=""):
        checks.append(dict(check=name, passed=bool(passed), details=str(details)))

    def read(name):
        return json.loads((root / name).read_text(encoding="utf-8-sig"))

    def rows(name):
        with (root / name).open(encoding="utf-8-sig") as src:
            for line in src:
                if line.strip():
                    yield json.loads(line)

    summaries = {"preflight.json": "passed", "rollback.json": "success",
                 "endpoint-export-summary.json": "complete", "wazuh-export-report.json": "complete",
                 "suricata-export-report.json": "complete"}
    streams = {"sysmon-events.jsonl": "record_id", "osqueryd.snapshots.log": "name",
               "wazuh-alerts.jsonl": "_source", "suricata-events.jsonl": "timestamp"}
    for name in ["manifest-start.json", "manifest-complete.json", "action-log.jsonl",
                 "resource-samples.csv", *summaries, *streams]:
        path = root / name
        check("required:" + name, path.is_file() and not path.is_symlink(), name)
    try:
        if not all(c["passed"] for c in checks):
            raise ValueError("Missing or linked evidence file")
        start, end = read("manifest-start.json"), read("manifest-complete.json")
        for key in ("run_id", "session_id", "family_id", "variant_id", "label", "mode"):
            check("manifest_match:" + key, start[key] == end[key], start[key])
        check("directory", start["run_id"] == run_id)
        check("mode_expected", start["mode"] == mode)
        check("protocol_id", start["protocol_id"] == "EDR-MSC-FINAL")
        for key, expected in {"status": "completed", "action_record_count": 4,
                              "failed_action_count": 0, "expected_window_count": 4}.items():
            check(key, end[key] == expected, end[key])
        reports = {}
        for name, flag in summaries.items():
            obj = reports[name] = read(name)
            check(name + ":" + flag, obj[flag] is True and obj.get("run_id", run_id) == run_id)
        actions = list(rows("action-log.jsonl"))
        check("action_log_four_completed", len(actions) == 4 and all(
            a["status"] == "completed" and a.get("run_id", run_id) == run_id for a in actions))
        if any(a.get("workload") == "local-fixture-v1" for a in actions):
            check("reconstructed_workload", all(a.get("workload") == "local-fixture-v1" for a in actions)
                  and [a["phase"] for a in actions] == [1, 2, 3, 4], "local-fixture-v1")
        for name, key in streams.items():
            count = 0
            for row in rows(name):
                if not isinstance(row, dict) or key not in row:
                    raise ValueError("Invalid record in " + name)
                count += 1
            if name.startswith(("suricata", "wazuh")):
                report = reports[name.split("-")[0] + "-export-report.json"]
                check(name, count == report["count"] and report["start_utc"] == start["envelope_start_utc"]
                      and report["end_utc"] == end["collection_end_utc"], count)
            else:
                check(name, count > 0, count)
        with (root / "resource-samples.csv").open(encoding="utf-8-sig") as src:
            sample = next(csv.DictReader(src), {})
            check("resource_samples", bool(sample.get("timestamp_utc")))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, csv.Error) as exc:
        check("read_evidence", False, exc)
    return dict(run_id=run_id, validated_utc=datetime.now(timezone.utc).isoformat(),
                expected_mode=mode, passed=all(c["passed"] for c in checks), checks=checks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--expected-mode", required=True, choices=["Pilot", "Formal", "Validation"])
    args = parser.parse_args()
    report = validate(args.run_dir, args.expected_mode)
    out = args.run_dir / "run-validation-report.json"
    temp = out.with_suffix(".json.tmp")
    with temp.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    temp.replace(out)
    raise SystemExit(0 if report["passed"] else 1)
