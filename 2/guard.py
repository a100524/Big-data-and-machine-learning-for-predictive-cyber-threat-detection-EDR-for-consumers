from hashlib import sha256
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import threading
import time

import endpoint
import event
import trial


def plan(seed):
    rng = random.Random(f"guard-{seed}")
    variants = [rng.randrange(2), rng.randrange(2)]
    rows = [dict(burst=b, variant=variants[b], effect=c, offset=rng.randint(43, 58))
            for b in (0, 1) for c in (0, 1)]
    rng.shuffle(rows)
    return [dict(row, id=f"guard-{i}") for i, row in enumerate(rows, 1)]


def _check(path, identity, expected):
    if path.resolve(strict=True) != path.absolute():
        raise ValueError("Redirected guard object.")
    with path.open("rb") as handle:
        current = os.fstat(handle.fileno())
        if current.st_nlink != 1 or not os.path.samestat(current, identity):
            raise ValueError("Guard identity changed.")
        data = handle.read(256)
    if data != expected:
        raise ValueError("Unexpected guard contents.")
    return sha256(data).hexdigest()


def _move(src, dest, identity, initial):
    _check(src, identity, initial)
    if os.path.lexists(dest):
        raise ValueError("Guard destination occupied.")
    src.rename(dest)
    return _check(dest, identity, initial)


def _request(twin, held, identity, initial, final, change):
    begin = time.perf_counter()
    withheld = os.path.lexists(held)
    if withheld:
        if os.path.lexists(twin):
            raise ValueError("Ambiguous hold.")
        _check(held, identity, initial)
    elif change:
        _check(twin, identity, initial)
        with twin.open("r+b") as handle:
            current = os.fstat(handle.fileno())
            if not os.path.samestat(identity, current) or current.st_nlink != 1:
                raise ValueError("Unexpected guard file handle.")
            handle.write(final)
            handle.flush()
            os.fsync(handle.fileno())
    return dict(begin=begin, end=time.perf_counter(), held=withheld,
                denied=bool(withheld and change), wrote=bool(change and not withheld))


def _verify(row, seen, receipt, origin, item):
    trial.confirm(row, seen, receipt, origin)
    gate = row["gate"]
    due = origin + item["offset"]
    if not (due <= gate["begin"] <= gate["end"] <= due + 2
            and due <= receipt["begin"] <= receipt["end"] <= due + 2):
        raise ValueError("Requests outside the paired interval.")
    if (row["changed"] != item["effect"] or gate["held"] != bool(row["b"])
            or gate["wrote"] != bool(item["effect"] and not row["b"])
            or gate["denied"] != bool(item["effect"] and row["b"])
            or (row["twin_sha256"] != row["original_sha256"]) != gate["wrote"]):
        raise ValueError("Observed pair disagrees with the request or guard.")
    if not row["commit"][1] < gate["begin"] <= gate["end"] <= row["commit"][0] + 30:
        raise ValueError("Gate outside the forecast horizon.")
    if row["b"]:
        row["gate_lead_s"] = gate["begin"] - row["hold"][1]
        if row["gate_lead_s"] <= 0 or (row["changed"] and
                row["hold"][1] >= seen["last_unchanged"]):
            raise ValueError("Advance hold not established.")
        if (not row["released"] or row["release_time"] < gate["end"]
                or row["release_time"] < row["commit"][1] + 30
                or row["held_sha256"] != row["original_sha256"]
                or row["restored_sha256"] != row["original_sha256"]):
            raise ValueError("Release unverified.")
    if row["changed"]:
        row["outcome"] = "correct_hold" if gate["denied"] else "miss"
    else:
        row["outcome"] = "false_hold" if gate["held"] else "correct_pass"


def _run(row, item, attempt, forest, model, selection, folder):
    token = folder.name
    initial, final = event.payload(token, 0), event.payload(token, 1)
    shadow = folder / "proof.bin"
    twin, held = folder / "twin.bin", folder / "held.bin"
    for path in (shadow, twin):
        with path.open("xb") as file:
            file.write(initial)
    identity, shadow_identity = twin.stat(), shadow.stat()
    row.update(token=token, original_sha256=_check(twin, identity, initial))
    origin = time.perf_counter() + 1
    epoch = time.time() + (origin - time.perf_counter())
    row.update(start=origin, epoch=epoch)
    request = dict(controller=os.getpid(), token=token, origin=origin,
                   offset=item["offset"], change=item["effect"])
    seen = dict(count=0, gap=0.0)
    stop = threading.Event()
    watcher = threading.Thread(target=trial.observe_file, args=(shadow, stop, seen), daemon=True)
    child = subprocess.Popen([getattr(sys, "_base_executable", sys.executable),
                              "-I", "-B", str(Path(event.__file__).resolve())],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    try:
        watcher.start()
        child.stdin.write(json.dumps(request) + "\n")
        child.stdin.flush()
        trial.until(origin + 3)
        names, left, right = trial.workload(folder, item["burst"], item["variant"])
        if not origin <= left < right < origin + 30:
            raise ValueError("Guard workload crossed window boundary.")
        row.update(action=[left, right], expected=len(names))
        trial.until(origin + 32)
        report = endpoint.observe(epoch, epoch + 30)
        row["matched"] = len(set(names) & set(report["object_groups"].get(token, [])))
        if row["matched"] != len(names) or report["gaps"]:
            raise ValueError("Incomplete guard telemetry.")
        if abs(time.time() - epoch - (time.perf_counter() - origin)) > 0.25:
            raise ValueError("Local time discontinuity during guard capture.")

        # Lock the identical endpoint decision before any preventive action.
        decision = trial.score(report["x"], forest, model, selection,
                               report.get("exact_indicator_prediction"))
        if decision["b"] not in (0, 1):
            raise ValueError("No frozen forecast.")
        row.update(decision, x=report["x"])
        begin = time.perf_counter()
        trial.save_new(attempt / "decision.json", dict(decision, x=row["x"], lower=begin, token=token))
        row["commit"] = [begin, time.perf_counter()]
        if row["b"]:
            before = time.perf_counter()
            row["held_sha256"] = _move(twin, held, identity, initial)
            row["hold"] = [before, time.perf_counter()]
            dispatched = time.perf_counter()
            print("[LAB HOLD] Forecast B held one generated twin. Shadow unchanged by the guard.",
                  flush=True)
            row["dispatch"] = [dispatched, time.perf_counter()]

        trial.until(origin + item["offset"])
        row["gate"] = _request(twin, held, identity, initial, final, item["effect"])
        trial.until(origin + 66)
        stdout, _ = child.communicate(timeout=2)
        if child.returncode != 0:
            raise ValueError("Shadow worker failed.")
        row["writer"] = json.loads(stdout)
        stop.set()
        watcher.join(2)
        if watcher.is_alive():
            raise ValueError("Shadow witness did not close.")
        # Verify both files before release. Never infer a change from the plan.
        row["shadow_sha256"] = _check(shadow, shadow_identity,
                                      final if row["writer"]["wrote"] else initial)
        row["twin_sha256"] = _check(held if row["b"] else twin, identity,
                                    final if row["gate"]["wrote"] else initial)
    finally:
        stop.set()
        try:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            if watcher.ident is not None:
                watcher.join(2)
            row["witness"] = seen.copy()
        finally:
            # Release even if a cancellation interrupted the assessment.
            if os.path.lexists(held):
                row["restored_sha256"] = _move(held, twin, identity, initial)
                row.update(released=True, release_time=time.perf_counter())
    row["valid"] = True
    _verify(row, seen, row["writer"], origin, item)


def exercise(item, attempt, forest, model, selection):
    row = dict(id=item["id"], assignment=item, valid=False, released=False,
               outcome="unavailable", reason="")
    if not model or not selection or selection.get("qualified") is not True:
        row["reason"] = "No qualified forecast. No request issued."
        return row
    folder = None
    try:
        folder = trial.new_folder()
        _run(row, item, attempt, forest, model, selection, folder)
    except KeyboardInterrupt:
        if folder:
            trial.discard_partial(folder)
        raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        row.update(valid=False, forecast_valid=False, outcome="unavailable",
                   reason=str(error)[:200] if isinstance(error, ValueError) else type(error).__name__)
    return row


def summary(rows):
    counts = dict(correct_holds=0, false_holds=0, misses=0, correct_passes=0)
    labels = dict(correct_hold="correct_holds", false_hold="false_holds",
                  miss="misses", correct_pass="correct_passes")
    for number in range(1, 5):
        group = [r for r in rows if isinstance(r, dict) and r.get("id") == f"guard-{number}"]
        if len(group) != 1:
            continue
        r = group[0]
        if r.get("valid") is True and r.get("prior_interruptions", 0) == 0 and r.get("outcome") in labels:
            counts[labels[r["outcome"]]] += 1
    n = sum(counts.values())
    text = (f'Generated file pairs {n}/4 eligible. {counts["correct_holds"]} edits refused, '
            f'{counts["misses"]} missed, {counts["false_holds"]} unnecessary holds, '
            f'{counts["correct_passes"]} unchanged without a hold. Application scope only.')
    return dict(summary=text, rows=rows, eligible=n, unavailable=4-n,
                held=counts["correct_holds"] + counts["false_holds"], **counts)
