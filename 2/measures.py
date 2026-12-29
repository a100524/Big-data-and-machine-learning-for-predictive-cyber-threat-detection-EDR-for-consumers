from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import secrets
from statistics import median
import time
import tracemalloc

import endpoint


def _snapshot(process, psutil):
    guest = psutil.cpu_times()
    local = process.cpu_times()
    return dict(guest=[guest.user, guest.system, guest.idle],
                process_s=local.user + local.system, rss_bytes=process.memory_info().rss)


def gap_record(pair, combined, reason):
    return dict(pair=pair, combined=combined, valid=False, gaps=[reason])


def resource(pair: int, combined: bool, model, predict):
    trial = dict(pair=pair, combined=combined, valid=False, gaps=[])
    try:
        # Use the installed package without fetching dependencies.
        import psutil
        if combined and (model is None or not callable(predict)):
            raise ValueError("Both models are required for combined scoring.")
        process = psutil.Process()
        trial["before"] = _snapshot(process, psutil)
        start = time.time()
        clock = time.perf_counter()
        trial["started_utc_s"] = start
        time.sleep(32)
        sample = endpoint.observe(start, start + 30)
        trial["records"] = sample["records"]
        if sample["gaps"]:
            raise ValueError("Telemetry gap in resource interval.")
        if combined:
            x = sample["x"]
            scoring = time.perf_counter()
            values = [endpoint.score(model, x), predict(x)]
            trial["score_s"] = time.perf_counter() - scoring
            if not all(math.isfinite(v) and 0 <= v <= 1 for v in values):
                raise ValueError("Invalid resource trial score.")
            trial["scores"] = values

        # Measure elapsed time including host scheduling delays.
        trial["after"] = _snapshot(process, psutil)
        trial["seconds"] = time.perf_counter() - clock
        before, after = trial["before"], trial["after"]
        ticks = [a - b for a, b in zip(after["guest"], before["guest"])]
        cpu = after["process_s"] - before["process_s"]
        if min(ticks) < 0 or sum(ticks) <= 0 or cpu < 0:
            raise ValueError("Invalid CPU interval.")
        if not 32 <= trial["seconds"] <= 36:
            raise ValueError("Resource interval outside 32 to 36 seconds.")
        trial.update(valid=True, guest_cpu_pct=100 * sum(ticks[:2]) / sum(ticks),
                     process_cpu_s=cpu, end_rss_bytes=after["rss_bytes"])
    except Exception as error:
        # An unavailable measurement is not a zero cost. Ctrl+C still propagates.
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        trial["gaps"].append(reason)
    return trial


def resources(items):
    differences = []
    fields = ("guest_cpu_pct", "process_cpu_s", "end_rss_bytes")
    for pair in sorted({item["pair"] for item in items}):
        rows = [r for r in items if r["pair"] == pair]
        if len(rows) != 2 or not all(r.get("valid") for r in rows):
            continue
        arms = {r["combined"]: r for r in rows}
        if set(arms) == {True, False}:
            delta = {key: arms[True][key] - arms[False][key] for key in fields}
            differences.append(dict(pair=pair, **delta))
    typical = {key: median(r[key] for r in differences) for key in fields} if differences else {}
    summary = f'Idle combined minus capture-only. {len(differences)}/3 complete pairs.'
    if typical:
        summary += (f' Median guest CPU {typical["guest_cpu_pct"]:+.3f} percentage points,'
                    f' process CPU {typical["process_cpu_s"]:+.4f} s,'
                    f' end working set {typical["end_rss_bytes"] / 2**20:+.3f} MiB.')
    return dict(summary=summary, observations=items, differences=differences, medians=typical)


# Extra replays put the small index under load without collecting any new files.
STRESS = (1_000, 10_000, 100_000)
STRESS_SECONDS = 60
NS = 1_000_000_000


def _replay(source, target, deadline=None):
    seen = {}
    duplicates = byte_count = finish = peak_waiting = 0
    stop = None
    tracemalloc.start()
    try:
        started = previous = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        for i in range(target + 1):
            # Share one monotonic budget across all three stress loads.
            if deadline is not None and time.perf_counter_ns() >= deadline:
                stop = "Time budget exhausted."
                break
            # Submit the very first identity again as a final duplicate control.
            replica, slot = divmod(i if i < target else 0, len(source))
            key, data = source[slot]
            identity = (replica, key)
            digest = sha256(data).digest()
            if identity in seen:
                if seen[identity] != digest:
                    raise ValueError("Conflicting replay identity.")
                duplicates += 1
            else:
                seen[identity] = digest
            byte_count += len(data)

            # Simulate one coded arrival every 30 s using per-row service times.
            now = time.perf_counter_ns()
            if i < target:
                finish = max(finish, i * 30 * NS) + (now - previous)
                arrived = min(target, 1 + finish // (30 * NS))
                peak_waiting = max(peak_waiting, arrived - (i + 1))
            previous = now
        cpu = time.process_time_ns() - cpu_start
        elapsed = time.perf_counter_ns() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    count = len(seen)
    if elapsed <= 0 or (stop is None and (count != target or duplicates != 1)):
        raise ValueError("Replay counts or duration invalid.")
    return dict(target=target, complete=stop is None, reason=stop,
                distinct_replay_ids=count, unfinished=target - count, duplicates=duplicates,
                elapsed_ns=elapsed, process_cpu_ns=cpu, bytes_scanned=byte_count,
                peak_python_bytes=peak, distinct_ids_per_second=NS * count / elapsed if count else None,
                modelled_peak_waiting_30s=peak_waiting if count else None)


def scale(rows):
    try:
        if not rows or len(rows) > 80 or len({r["id"] for r in rows}) != len(rows):
            raise ValueError("Missing or repeated source identity or unexpected row count.")
        if tracemalloc.is_tracing():
            raise ValueError("Existing memory tracer left untouched.")
        source = [(r["id"], json.dumps(r, sort_keys=True, allow_nan=False).encode("utf-8"))
                  for r in rows]
        tests = [dict(_replay(source, n * len(source)), factor=n) for n in (1, 2, 4, 8)]
    except (ValueError, KeyError, TypeError) as error:
        return dict(summary=f"Replay unavailable. {error}", valid=False)

    # Keep completed tests and partial counts when time or memory runs short.
    stress = []
    deadline = time.perf_counter_ns() + STRESS_SECONDS * NS
    for target in STRESS:
        if time.perf_counter_ns() >= deadline:
            break
        try:
            step = _replay(source, target, deadline)
        except (MemoryError, ValueError) as error:
            step = dict(target=target, complete=False, reason=type(error).__name__)
        stress.append(step)
        if not step["complete"]:
            break
    completed = sum(test["complete"] for test in stress)
    summary = (f'{len(rows)} coded rows. Four short replays and {completed}/3 stress loads'
               ' completed (1,000 / 10,000 / 100,000 replica keys).'
               ' The queue assumes one coded arrival per 30 s. No live throughput inference.')
    return dict(summary=summary, valid=completed == len(STRESS), replays=tests,
                stress=stress, unattempted=list(STRESS[len(stress):]), budget_s=STRESS_SECONDS,
                source_rows=len(rows), valid_rows=sum(r.get("valid") is True for r in rows),
                source_bytes=sum(len(data) for _, data in source))


def _plain(path):
    for node in (*reversed(path.parents), path):
        if node.is_symlink() or getattr(node.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked response path.")


def response(folder: Path):
    test = dict(valid=False)
    try:
        if not folder.is_absolute() or not re.fullmatch("[0-9a-f]{32}", folder.name):
            raise ValueError("A fresh local study token is required.")
        if os.name == "nt" and folder.parent != Path(r"C:\EDR_LAB\LightWork"):
            raise ValueError("Unexpected response root.")
        _plain(folder)
        if any(folder.iterdir()):
            raise ValueError("Response folder already in use.")
        work = folder / "response"
        work.mkdir()
        original, held = work / "example.dat", work / "held.dat"
        content = secrets.token_bytes(64)
        digest = sha256(content).hexdigest()
        with original.open("xb") as stream:
            stream.write(content)
        identity = original.stat()

        def verify(path):
            _plain(path)
            if not path.is_file() or not os.path.samestat(identity, path.stat()):
                raise ValueError("Response file identity changed.")
            with path.open("rb") as stream:
                current = sha256(stream.read(65)).hexdigest()
            if current != digest:
                raise ValueError("Response content changed.")
            return current

        test["original_sha256"] = verify(original)
        for step, src, dest in (("move", original, held), ("restore", held, original)):
            if os.path.lexists(dest):
                raise ValueError("Occupied response destination.")
            start = time.perf_counter_ns()
            src.rename(dest)
            test[step + "_ns"] = time.perf_counter_ns() - start
            if os.path.lexists(src):
                raise ValueError("Response source still present.")
            test[step + "_sha256"] = verify(dest)
        test.update(valid=True, summary="One generated file moved and restored with matching hashes."
                                        " No access restriction or automatic prevention tested.")
    except (OSError, ValueError) as error:
        why = str(error) if isinstance(error, ValueError) else type(error).__name__
        test["summary"] = f"Generated file response unverified. {why}"
    return test
