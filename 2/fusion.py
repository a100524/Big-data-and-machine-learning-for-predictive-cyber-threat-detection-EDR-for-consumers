import json
from hashlib import sha256
from pathlib import Path
import re
import socket
import subprocess
import time

import event
import indicators
import services


def connection(assigned):
    if not assigned:
        return {"status": "not_assigned"}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(1.2)
            client.bind(("10.50.0.30", 0))
            client.connect(("10.50.0.40", 8888))
            return {"status": "connected", "port": client.getsockname()[1]}
    except OSError:
        return {"status": "unavailable"}


def join(row, start, token=None, port=None):
    began = time.perf_counter()
    try:
        batch = services.window(start, start + 30, token, port)
        remote = indicators.remote(batch["wazuh"], batch["suricata"])
        remote["coverage"] = batch["coverage"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError) as error:
        # Preserve the measured local result even when a remote read fails.
        remote = indicators.remote(None, None)
        remote["coverage"] = {"status": type(error).__name__}

    remote["read_seconds"] = time.perf_counter() - began
    central = remote["rule_baseline_prediction"]
    local = [row.get(k) for k in ("a", "exact", "b")]
    complete = not remote["missing"]
    valid = row.get("valid", False)
    all_available = valid and complete and None not in local
    positive = central == 1 or (valid and any(local))
    # A missing arm can never turn an incomplete observation into a negative.
    combined = 1 if positive else (0 if all_available else None)
    row.update(remote=remote, central=central, central_complete=complete,
               joined=combined, joined_complete=all_available, supplement=None)

    if central:
        sources = []
        if remote["suricata_alert_count"]:
            sources.append("Suricata")
        if any(remote[f"wazuh_level_{n:02d}_count"] for n in range(7, 16)):
            sources.append("Wazuh")
        first = time.perf_counter()
        case = row.get("id", "live")
        print(f"[CENTRAL] {case} | {' + '.join(sources)} | "
              "Alert within the window. Its cause is unconfirmed.", flush=True)
        row["supplement"] = [first, time.perf_counter()]
    if not complete and token:
        print("[COVERAGE] Rule evidence incomplete for", ", ".join(remote["missing"]),
              "| Local scoring continues.", flush=True)


def forensic(rows, block):
    choice = next((r for r in rows if r["block"] == block and r["forecast_valid"]
                   and not r["prior_interruptions"]), None)
    if choice is None:
        return {"status": "unavailable", "reason": "No eligible observation"}
    result = dict(status="unavailable", id=choice["id"])
    binary = Path(r"C:\Program Files\Velociraptor\Velociraptor.exe")
    token = choice.get("token", "")
    if not re.fullmatch("[0-9a-f]{32}", token):
        return dict(result, reason="Invalid study identifier")
    target = event.WORK / token / "proof.bin"
    try:
        # Resolve only known local paths and keep user input out of the query.
        if not binary.is_file() or binary.resolve() != binary.absolute():
            return dict(result, reason="Local executable unavailable")
        if (target.resolve(strict=True) != target.absolute() or target.stat().st_nlink != 1
                or target.stat().st_size > 256):
            return dict(result, reason="Unexpected object identity or size")
        expected = sha256(event.payload(token, choice["changed"])).hexdigest()
        before = sha256(target.read_bytes()).hexdigest()
        # Pass the full path as data outside the fixed VQL expression.
        query = "SELECT hash(path=StudyProof).SHA256 AS Digest FROM scope()"
        answer = subprocess.run([str(binary), "query", query, "--format", "jsonl",
                                 "--env", "StudyProof=" + str(target)],
                                cwd=binary.parent, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=10, check=True)
        digest = json.loads(answer.stdout)["Digest"].lower()
        if not re.fullmatch("[0-9a-f]{64}", digest):
            return dict(result, reason="Invalid digest")
        after = sha256(target.read_bytes()).hexdigest()
        same = before == digest == after == expected
        return dict(result, status="match" if same else "mismatch",
                    before=before, velociraptor=digest, after=after, expected=expected)
    except (KeyError, AttributeError, OSError, TypeError, ValueError,
            subprocess.SubprocessError) as error:
        return dict(result, reason=type(error).__name__)

