from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid

import endpoint
import event
import forecast
import fusion


def new_folder():
    base = event.WORK
    if not base.parent.is_dir():
        raise FileNotFoundError("The C:\\EDR_LAB folder is required.")
    if base.parent.resolve() != base.parent.absolute():
        raise ValueError("Unexpected lab folder redirection.")
    base.mkdir(exist_ok=True)
    if base.resolve() != base.absolute():
        raise ValueError("Unexpected study folder redirection.")
    folder = base / uuid.uuid4().hex
    folder.mkdir()
    return folder


def save_new(path, record):
    with path.open("x", encoding="utf-8") as file:
        json.dump(record, file, sort_keys=True, allow_nan=False)
        file.flush()
        os.fsync(file.fileno())


def until(at):
    time.sleep(max(0.0, at - time.perf_counter()))


def workload(folder, burst, variant, marker=False):
    count = ((12, 40), (40, 72))[burst][variant]
    started = time.perf_counter()
    files = {}
    for i in range(count):
        # A known name replaces one ordinary name. The file count does not change.
        name = "s1v1-indicator.dat" if marker and i == 0 else f"item{i:03}.dat"
        content = sha256(f"{folder.name}/{i}".encode()).digest() * 8
        files[name] = content
        with (folder / name).open("xb") as file:
            file.write(content)
        if not burst:
            time.sleep(0.15)
    for name, content in files.items():
        if (folder / name).read_bytes() != content:
            raise ValueError("Unexpected generated file contents.")
    return files.keys(), started, time.perf_counter()


def discard_partial(folder):
    try:
        if folder.parent != event.WORK or folder.resolve() != folder.absolute():
            return
        candidates = [(0, "s1v1-indicator.dat")] + [(i, f"item{i:03}.dat") for i in range(72)]
        for i, name in candidates:
            source = folder / name
            expected = sha256(f"{folder.name}/{i}".encode()).digest() * 8
            if (source.is_file() and source.resolve() == source.absolute()
                    and source.stat().st_nlink == 1 and source.stat().st_size == len(expected)
                    and source.read_bytes() == expected):
                source.unlink()
        # The proof, decision and interruption record stay available for auditing.
    except OSError:
        print("[PRESERVED] Some scratch files were in use. No prior result changed.")


def observe_file(path, stop, record):
    token = path.parent.name
    initial, final = event.payload(token, 0), event.payload(token, 1)
    previous = None
    try:
        while not stop.is_set():
            lo = time.perf_counter()
            with path.open("rb") as file:
                state = file.read(256)
            hi = time.perf_counter()
            record.setdefault("start", lo)
            record["end"] = hi
            record["count"] += 1
            if previous is not None:
                record["gap"] = max(record["gap"], hi - previous)
            previous = lo
            if state == initial and "first_changed" not in record:
                record["last_unchanged"] = lo
            elif state == final and "last_unchanged" in record:
                record.setdefault("first_changed", hi)
            else:
                record["error"] = "Unrecognised state or reversal."
                return
            stop.wait(0.1)
    except OSError:
        record["error"] = "Read failed."


def confirm(row, seen, receipt, origin):
    before, after = row["commit"]
    if ("error" in seen or seen.get("start", float("inf")) > origin + 2
            or seen["gap"] > 1 or seen.get("end", 0) < after + 30):
        raise ValueError("Incomplete witness interval.")
    if receipt is None or not origin + 42 <= receipt["begin"] <= receipt["end"] <= origin + 61:
        raise ValueError("Writer record unavailable or late.")
    changed = "first_changed" in seen
    if changed != bool(receipt["wrote"]) or "last_unchanged" not in seen:
        raise ValueError("Writer and observation disagree.")
    if not changed and seen["last_unchanged"] < after + 30:
        raise ValueError("No unchanged read began after the full horizon.")
    if not changed:
        row["changed"] = 0
    if changed:
        lo, hi = seen["last_unchanged"], seen["first_changed"]
        if receipt["begin"] > hi or receipt["end"] < lo:
            raise ValueError("Writer interval does not overlap observed change.")
        row["changed"] = 1
        row["low"], row["high"] = lo - after, hi - before
        if row.get("dispatch") is not None:
            row.update(dispatch_low=lo - row["dispatch"][1], dispatch_high=hi - row["dispatch"][0])
        if not 0 < row["low"] <= row["high"] <= 30:
            raise ValueError("Advance interval indeterminate or outside horizon.")
    row["forecast_valid"] = bool(row["valid"])


def score(x, forest, model, selection, exact=None):
    value = endpoint.score(forest, x)
    result = dict(a_score=value, a=int(value >= endpoint.THRESHOLD),
                  exact=exact, rule=int(x[8] >= 32), b=None, b_score=None)
    if model and selection.get("cutoff") is not None:
        b = forecast.predict(model, x)
        result.update(b_score=b, b=int(b >= selection["cutoff"]))
    return result


def announce(row, selection):
    notices = []
    if row.get("exact"):
        notices.append("I | Fixed laboratory indicator observed.")
    if row["a"]:
        notices.append("A | Suspicious activity pattern now.")
    if row["b"]:
        level = "B" if selection.get("qualified") else "B exploratory"
        notices.append(f"{level} | Possible protected test-file change in the next 30 seconds.")
    if notices:
        started = time.perf_counter()
        print("[WARNING] " + " ".join(notices) + " Review the study record. No automatic block.",
              flush=True)
        return [started, time.perf_counter()]
    return None


def collect(item, attempt, forest, model, selection):
    folder = new_folder()
    proof = folder / "proof.bin"
    with proof.open("xb") as file:
        file.write(event.payload(folder.name, 0))
    origin = time.perf_counter() + 1
    epoch = time.time() + (origin - time.perf_counter())
    token = folder.name
    row = dict(id=item["id"], block=item["block"], variant=item["variant"],
               marker=item.get("marker", False), probe=item.get("probe", False),
               exact=None, central=None, central_complete=False, joined=None,
               joined_complete=False, local_dispatch=None, supplement=None,
               token=token, burst=None, valid=False, forecast_valid=False, changed=None,
               a=None, b=None, rule=None, low=None, high=None, dispatch_low=None,
               dispatch_high=None, records=0, data_bytes=0, reason="", epoch=epoch, start=origin)
    # A worker launched before the window cannot receive a detector decision.
    request = dict(controller=os.getpid(), token=token, origin=origin, offset=item["offset"], change=item["effect"])
    child = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-I", "-B", str(Path(__file__).with_name("event.py"))],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    seen = dict(count=0, gap=0.0)
    stop = threading.Event()
    watcher = threading.Thread(target=observe_file, args=(proof, stop, seen), daemon=True)
    watcher.start()
    interrupted = False
    try:
        child.stdin.write(json.dumps(request) + "\n")
        child.stdin.flush()
        until(origin + 3)
        names, left, right = workload(folder, item["burst"], item["variant"], row["marker"])
        row.update(action=[left, right], expected=len(names))
        if not origin <= left < right < origin + 30:
            raise ValueError("Activity crossed a window boundary.")
        row["burst"] = item["burst"]
        row["connection"] = fusion.connection(row["probe"])
        until(origin + 32)
        report = endpoint.observe(epoch, epoch + 30)
        if abs(time.time() - epoch - (time.perf_counter() - origin)) > 0.25:
            raise ValueError("Local time discontinuity during capture.")
        groups = report.pop("object_groups")
        report.pop("objects")
        row.update(report)
        row["matched"] = len(set(names) & set(groups.get(token, [])))
        row["valid"] = row["matched"] == len(names)
        if not row["valid"]:
            row["reason"] = "Incomplete file-create telemetry."
        # The durable record below deliberately contains no label or planned time.
        row["exact_hits"] = report["exact_indicator_hit_count"]
        decision = score(row["x"], forest, model, selection, report["exact_indicator_prediction"])
        row.update(decision)
        lower = time.perf_counter()
        save_new(attempt / "decision.json", dict(decision, x=row["x"], lower=lower, token=token))
        row["commit"] = [lower, time.perf_counter()]
        row["local_dispatch"] = announce(row, selection) if row["valid"] else None
        # A current alert can never take credit for a forecast that did not fire.
        row["dispatch"] = row["local_dispatch"] if row["b"] else None
        # Read remote evidence only after saving the local decision.
        until(origin + 36)
        fusion.join(row, epoch, token, row["connection"].get("port"))
        until(origin + 66)
        stdout, _ = child.communicate(timeout=2)
        row["writer_exit"] = child.returncode
        receipt = json.loads(stdout) if child.returncode == 0 else None
        row["writer"] = receipt
        stop.set()
        watcher.join(2)
        if watcher.is_alive():
            raise ValueError("Observation has not closed.")
        confirm(row, seen, receipt, origin)
    except KeyboardInterrupt:
        interrupted = True
        raise
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        if "commit" not in row:
            row["valid"] = False
        row["reason"] = str(exc)[:280]
    finally:
        stop.set()
        if child.poll() is None:
            child.kill()
        child.wait(timeout=3)
        watcher.join(2)
        row["witness"] = seen.copy()
        if interrupted:
            discard_partial(folder)
    return row
