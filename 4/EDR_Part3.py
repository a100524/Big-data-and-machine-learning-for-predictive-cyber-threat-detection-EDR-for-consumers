from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import random
import re
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

SOURCE = Path(__file__).absolute()
HERE = SOURCE.parent
STAGING = Path(r"C:\EDR_LAB\Staging")
PART_ONE = "Part 1 - Integrated Endpoint Detection and Response Implementation"
PART_TWO = "Part 2 - Supplementary Evidence Collection and Verification"
PART_THREE = "Part 3 - Additional Experimental Observations and Evaluation"
ROOT = HERE if (HERE / PART_ONE).is_dir() else HERE.parent
BASE = ROOT / PART_ONE
PYTHON = Path(r"C:\EDR_LAB\Inference\.venv\Scripts\python.exe")
SUBJECT = "4c8d506b6b244a05ac4fc10ef6bf1802"
IMPLEMENTATION = "c8d16098e9bfa6ee06ac2a54ad82ee4ec464fc89d3bd2f1274ffe7b0b0d49b06"
RELEASE = "770e6109fe258e5fba93788d0aa472e24e5a6e429137134316aba97f1bdff9bf"
EVENT_HASH = "f540dabe3c6ab3a571d54c7472587a6afb36c4c4d6f38bc68f0743a25011b1bd"
FOREST = "5ebdb2e57c7d9833c6823d83a2f8b5303bcae1556f504c46a11194e4a6b083d6"
LOGISTIC = "02424cf6832bab09480747d7389c47b5732ffca82b1aebcad129f87481320fb2"
CHAIN = "0738bfda4c78cde1ff69862f647d04849b47e1091efe7660d4113f928fbaed05"
VERSION = "20261218-P3-01"
SEED = 2026121803
DEFER = threading.Event()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def unique():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:10]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(encode(value))


def regular(p, directory=False):
    st = p.lstat()
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    check(kind and not p.is_symlink() and not getattr(st, "st_file_attributes", 0) & 1024
          and p.resolve(strict=True) == p.absolute(), "Check local path " + p.name)
    return p


def folder(p):
    p.mkdir(exist_ok=True)
    return regular(p, True)


def read(p, maximum=8 * 1024**2):
    with regular(p).open("rb") as f:
        content = f.read(maximum + 1)
    check(len(content) <= maximum, "Unexpected file size " + p.name)
    return content


def save(p, data):
    check(not os.path.lexists(p), "Will not replace " + p.name)
    tmp = p.with_name(".writing-" + uuid.uuid4().hex)
    with tmp.open("xb") as h:
        h.write(data)
        h.flush()
        os.fsync(h.fileno())
    tmp.rename(p)


def record(p, value):
    save(p, encode(value))


def get(p):
    return json.loads(read(p))


def problem(exc):
    # Avoid recording identifying absolute paths or raw event values.
    if isinstance(exc, (ValueError, RuntimeError)) and re.fullmatch(r"[a-zA-Z0-9 ._()/-]{1,190}", str(exc)):
        return str(exc)
    return type(exc).__name__


def source_manifest(base):
    # Verify the installed Part 1 files separately from the historical ledger.
    names = {p.name for p in regular(base, True).iterdir()} - {"__pycache__", "desktop.ini"}
    check(names == set(['Run.cmd', 'Run.py', 'endpoint.py', 'event.py', 'forecast.py', 'fusion.py', 'guard.py', 'indicators.py', 'journal.py', 'measures.py', 'results.py', 'services.py', 'trial.py']), "Unexpected Part 1 files.")
    files = {name: sha(read(base / name).replace(b"\r\n", b"\n")) for name in names}
    check(sha(json.dumps(files, sort_keys=True).encode()) == IMPLEMENTATION, "Part 1 files changed.")
    return files


def bind():
    source_manifest(BASE)
    sys.path.insert(0, str(BASE))
    try:
        global endpoint, trial, event, guard, fusion
        import endpoint, trial, event, guard, fusion
        for name in ("endpoint", "trial", "event", "guard", "fusion", "services", "indicators", "forecast"):
            check(Path(sys.modules[name].__file__).resolve() == BASE / (name + ".py"),
                  "Unexpected module " + name)
    finally:
        sys.path.pop(0)
    check(endpoint.DIGEST == FOREST and sha(read(endpoint.MODEL)) == FOREST, "Original forest required")
    check(event.WORK == Path(r"C:\EDR_LAB\LightWork"), "Wrong study object area")
    regular(event.WORK.parent, True)
    if event.WORK.exists():
        regular(event.WORK, True)
    return endpoint.load_model()


def original_book(root, parity_forest=None):
    source = regular(root, True) / "Study.sqlite"
    for suffix in ("-wal", "-journal"):
        side = source.with_name(source.name + suffix)
        check(not side.exists() or not regular(side).stat().st_size, "Old database has pending writes")
    raw = read(source)
    memory = hasattr(sqlite3.Connection, "deserialize")
    uri = ":memory:" if memory else source.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=not memory)) as db:
        if memory:
            db.deserialize(raw)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        check(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Database integrity check failed")
        [(config, chain)] = db.execute("SELECT config, hash FROM setup").fetchall()
        cfg = json.loads(config)
        check(cfg["id"] == SUBJECT and cfg["release"] == RELEASE and digest(cfg) == chain,
              "Use the same account and completed Part 1 campaign")
        done = {}
        receipts = 0
        attempts = regular(root / "Attempts", True)
        for step, stage, token, data, expected in db.execute("SELECT * FROM ledger ORDER BY step"):
            check(step == len(done) + 1 and stage not in done and re.fullmatch("[0-9a-f]{32}", token),
                  "Invalid previous ledger order")
            row = json.loads(data)
            chain = digest([chain, stage, token, row])
            check(chain == expected, "Prior ledger digest differs")
            done[stage] = row
            if row.get("decision_hash"):
                sub = regular(attempts / token, True)
                check(sha(read(sub / "decision.json", 65536)) == row["decision_hash"],
                      "Previous decision digest differs")
                receipts += 1
        check(len(done) == 109 and receipts == 83 and chain == CHAIN and "finish" in done,
              "Incomplete or different previous campaign")
        model, selection = done["fit"]["model"], done["freeze"]
        check(digest(model) == LOGISTIC and selection["qualified"] is True and selection["cutoff"] == 0.5,
              "Original predictive model or threshold differs")
        threshold = dict(qualified=True, cutoff=selection["cutoff"])
        if parity_forest is not None:
            # Positive and negative cases both enter this compatibility check.
            tests = [r for stage, r in done.items() if stage.startswith(("test-", "diagnostic-"))
                     and r.get("forecast_valid") and not r.get("prior_interruptions")]
            check(len(tests) == 38, "Prior eligible test count differs")
            for r in tests:
                check_answer(r, (parity_forest, model, threshold))
        return model, threshold, sha(raw)


def prior_fingerprint(home):
    files = {}
    for name in (PART_ONE, PART_TWO):
        parent = home / name
        if not parent.exists() and name == PART_TWO:
            continue
        def walk(sub):
            for p in regular(sub, True).iterdir():
                if p.is_dir():
                    walk(p)
                elif p.name != "Session.lock":
                    files[str(p.relative_to(home))] = sha(read(p, 64 * 1024**2))
        walk(parent)
    return dict(count=len(files), tree_sha256=digest(files))


@contextmanager
def exclusive(path):
    import msvcrt
    with regular(path).open("r+b") as f:
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError("Part 1 session busy. Close the other study monitor or runner and retry.") from exc
        yield


def schedule():
    rng = random.Random(SEED)
    by_cycle = [[] for _ in range(4)]
    for block, repeats in (("workflow", 16), ("balanced", 8)):
        for burst in (0, 1):
            for count in ((40, 56) if burst else (24, 40)):
                edits = (12 if burst else 4) if block == "workflow" else 4
                cell = []
                for effect, n in [(1, edits), (0, repeats - edits)]:
                    # Balance marker and contact combinations across outcomes at each pace and volume.
                    if burst:
                        cues = [(True, True), (True, False), (False, True), (False, False)]
                    else:
                        contact_first = count == 40
                        cues = [(True, contact_first), (False, not contact_first),
                                (False, True), (False, False)]
                    for tag, contact in cues * (n // 4):
                        cell.append(dict(block=block, burst=burst, count=count, effect=effect,
                                         task="batch" if burst else "draft", marker=tag, probe=contact))
                rng.shuffle(cell)
                for j, spec in enumerate(cell):
                    by_cycle[j % 4].append(spec)
    for cycle, part in enumerate(by_cycle):
        for j, task in enumerate(("notes", "basket", "album", "budget", "contacts", "archive")):
            part.append(dict(block="home", task=task, count=(24, 40)[(cycle + j) % 2],
                             burst=None, marker=False, probe=False, effect=0))
        for burst in (0, 1):
            for variant, count in enumerate((40, 72) if burst else (12, 40)):
                for effect in (0, 1):
                    part.append(dict(block="guard", task="pair", burst=burst, variant=variant, count=count,
                                     effect=effect, marker=False, probe=False))
        rng.shuffle(part)
    plan = []
    for cycle, part in enumerate(by_cycle, 1):
        for spec in part:
            plan.append(dict(spec, cycle=cycle, id="P3-%03d" % (len(plan) + 1), offset=rng.randint(48, 56)))
    check(Counter(a["block"] for a in plan) == {"workflow": 64, "balanced": 32, "home": 24, "guard": 32},
          "Design error")
    return plan


def startup_snapshot():
    import os
    import re
    import subprocess
    import time
    import xml.etree.ElementTree as ET
    from datetime import datetime, timezone
    from pathlib import Path
    import psutil

    def utc(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def stamp(t):
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            raise ValueError("Missing UTC offset")
        return dt.timestamp()

    def records(channel, query, count, reverse=False):
        # Read event XML locally and omit paths and command lines from the output.
        exe = r"C:\Windows\System32\wevtutil.exe"
        args = [exe, "qe", channel, "/q:" + query, "/c:" + str(count),
                "/rd:" + str(reverse).lower(), "/uni:true", "/f:xml", "/e:Events"]
        try:
            run = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL, timeout=5, check=False)
            if run.returncode:
                return "exit_" + str(run.returncode), []
            if not run.stdout:
                return "empty", []
            raw = run.stdout.decode("utf-16-le").lstrip("\ufeff").strip()
            root = ET.fromstring(raw)
            rows = []
            for entry in root.findall("{*}Event"):
                system = entry.find("{*}System")
                values = {v.get("Name"): v.text or "" for v in entry.findall("{*}EventData/{*}Data")}
                rows.append((stamp(system.find("{*}TimeCreated").get("SystemTime")),
                             int(system.findtext("{*}EventRecordID")), int(system.findtext("{*}EventID")), values))
            return ("read" if rows else "empty"), rows
        except subprocess.TimeoutExpired:
            return "timeout", []
        except (OSError, ValueError, ET.ParseError, AttributeError, TypeError, OverflowError) as err:
            return type(err).__name__, []

    # Bound historical queries before this invocation to avoid counting the observer.
    now = time.time()
    cutoff = min(now, psutil.Process().create_time())
    boot = psutil.boot_time()
    result = dict(observed_utc=utc(now), history_before_utc=utc(cutoff),
                  boot_estimate_utc=utc(boot), boot_id=None, services={}, recent_boots=[],
                  unattended_start="undetermined", first_usable_decision="undetermined")
    # Capture the current Windows service states.
    for name in ("Sysmon64", "Sysmon", "osqueryd", "WazuhSvc", "Velociraptor", "VelociraptorClient"):
        try:
            result["services"][name] = psutil.win_service_get(name).status()
        except (psutil.Error, OSError, AttributeError):
            result["services"][name] = "unknown"

    # One launcher may spawn a second Python process. Record presence, not a launch count.
    launcher = re.compile(r'(?i)(?:^|[\\/])' + re.escape(PART_ONE) + r'[\\/]Run\.py"?(?:\s+(run|monitor))?\s*$')
    hits, unknown = [], 0
    for proc in psutil.process_iter(["name"], ad_value=None):
        if (proc.info.get("name") or "").lower() not in ("python.exe", "pythonw.exe"):
            continue
        try:
            match = launcher.search(" ".join(proc.cmdline()))
            if match:
                hits.append(match.group(1).lower() if match.group(1) else "run")
        except (psutil.Error, OSError):
            unknown += 1
    result.update(joined_modes_observed=sorted(set(hits)), unreadable_python_processes=unknown)

    # Read the most recent monitor status.
    result["latest_monitor_status"] = "unavailable"
    try:
        path = STAGING / "Results" / PART_ONE / "Reports" / "Monitor.txt"
        if path.resolve(strict=True) == path.absolute() and path.is_file():
            with path.open("rb") as stream:
                row = stream.read(1024).decode("utf-8-sig")
            t = stamp(row.split(" | ", 1)[0])
            result["latest_monitor_utc"] = utc(t)
            result["latest_monitor_status"] = ("outside_current_boot" if not boot <= t <= now
                else "both_scores_recorded" if re.search(r"\| A=[01] I=[01] B=[01] ", row)
                else "no_confirmed_score_pair")
    except (OSError, ValueError, KeyError, RuntimeError, OverflowError):
        pass

    # Last three retained Kernel-General starts. Pair snapshots by boot_id, never by invocation.
    query = "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]"
    status, starts = records("System", query, 3, reverse=True)
    result["boot_query"] = status
    end = cutoff
    for logged, number, _, data in starts:
        try:
            start = stamp(data["StartTime"])
        except (KeyError, ValueError, TypeError, OSError, OverflowError):
            start = logged
        key = str(number) + "-" + utc(start)
        if end == cutoff and abs(start - boot) <= 10:
            result["boot_id"] = key
        stop = min(end, start + 300)
        end = start
        if start >= stop:
            result["boot_query"] = "clock_order_uncertain"
            continue
        obs = dict(boot_id=key, start_utc=utc(start), stop_exclusive_utc=utc(stop),
                   first_record_utc=None, first_process_utc=None, first_joined_candidate_utc=None,
                   first_desktop_process_utc=None, first_sysmon_start_utc=None, drop_notice_seen=False,
                   first_joined_parent_class=None)
        result["recent_boots"].append(obs)
        # Earliest retained evidence in at most five minutes. Missing is not a negative result.
        xpath = f"*[System[TimeCreated[@SystemTime >= '{utc(start)}' and @SystemTime < '{utc(stop)}']]]"
        status, events = records("Microsoft-Windows-Sysmon/Operational", xpath, 1025)
        obs.update(query=status, capped=len(events) > 1024, examined=min(len(events), 1024))
        for t, _, event, fields in events[:1024]:
            if not start <= t < stop:
                continue
            def first(field):
                if obs[field] is None or utc(t) < obs[field]:
                    obs[field] = utc(t)
            first("first_record_utc")
            if event == 4 and fields.get("State", "").lower() == "started":
                first("first_sysmon_start_utc")
            if event == 255 and "drop" in str(fields.get("Description", "")).lower():
                obs["drop_notice_seen"] = True
            if event == 1:
                first("first_process_utc")
                image = fields.get("Image", "").split("\\")[-1].lower()
                if image == "explorer.exe":
                    first("first_desktop_process_utc")
                if image in ("python.exe", "pythonw.exe") and launcher.search(fields.get("CommandLine", "")):
                    if obs["first_joined_candidate_utc"] is None or utc(t) < obs["first_joined_candidate_utc"]:
                        parent = fields.get("ParentImage", "").replace("/", "\\").split("\\")[-1].lower()
                        obs["first_joined_parent_class"] = (
                            "shell" if parent in ("powershell.exe", "cmd.exe", "pwsh.exe") else
                            "desktop" if parent == "explorer.exe" else
                            "python" if parent in ("python.exe", "pythonw.exe") else
                            "other" if parent else "unknown")
                    first("first_joined_candidate_utc")
        desktop, monitor = obs["first_desktop_process_utc"], obs["first_joined_candidate_utc"]
        obs["candidate_preceded_desktop"] = monitor < desktop if monitor and desktop else None
    return result


def until(target):
    while True:
        seconds = target - time.perf_counter()
        if seconds <= 0:
            return
        time.sleep(seconds)


def writer():
    import ctypes
    from ctypes import wintypes

    check(sys.platform == "win32" and sys.flags.isolated and sys.dont_write_bytecode,
          "Isolated Windows worker required")
    check(socket.gethostname().split(".")[0].lower() == "edr-endpoint", "Wrong guest")
    check(sha(read(regular(BASE, True) / "event.py").replace(b"\r\n", b"\n")) == EVENT_HASH, "Object writer changed")
    sys.path.insert(0, str(BASE))
    import event as worker
    sys.path.pop(0)
    check(Path(worker.__file__).resolve() == BASE / "event.py", "Writer path mismatch")
    job = json.loads(sys.stdin.readline(1024))
    parent = job.pop("controller")
    check(type(parent) is int and parent > 0 and set(job) == {"token", "origin", "offset", "change"}
          and job["change"] in (0, 1) and job["offset"] in range(48, 57), "Invalid worker request")
    # SYNCHRONIZE only. Loss of the controller cancels the future write.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x00100000, False, parent)
    check(handle, "Parent handle unavailable")
    try:
        def running():
            return kernel.WaitForSingleObject(handle, 0) == 258

        def wait(_):
            target = job["origin"] + job["offset"] + 0.060
            while (left := target - time.perf_counter()) > 0:
                delay = min(500, max(1, math.ceil(left * 1000)))
                check(kernel.WaitForSingleObject(handle, delay) == 258, "Controller closed")

        # The existing writer validates object identity, initial bytes and the upper bound.
        ticket = worker.perform(**job, wait=wait, alive=running)
        print(json.dumps(ticket), flush=True)
    finally:
        kernel.CloseHandle(handle)


def payloads(spec):
    kind, n = spec["task"], spec["count"]
    if kind == "archive":
        # Count the ZIP as one output. Extract only our own in-memory entries.
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for j in range(n - 1):
                info = zipfile.ZipInfo("note-%03d.txt" % j)
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, ("Test note %d\n" % j).encode() * 32)
        with zipfile.ZipFile(io.BytesIO(stream.getvalue())) as archive:
            return [stream.getvalue()] + [archive.read(f) for f in archive.namelist()]
    result = []
    for j in range(n):
        if kind in ("draft", "batch"):
            # Identical record format and length for both activity labels.
            value = hashlib.sha256(f"{spec['id']}/{j}".encode()).digest() * 8
        elif kind == "notes":
            value = ("Study note %d\n" % j).encode() * 96
        elif kind == "basket":
            value = encode(dict(basket=j, items=[dict(id=k, units=1+k % 3) for k in range(j+3)]))
        elif kind == "contacts":
            value = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Test %d\r\n"
                     "EMAIL:test%d@example.invalid\r\nEND:VCARD\r\n" % (j, j)).encode()
        elif kind == "album":
            pixels = bytes([j, 152, 92]) * (128*128)
            value = struct.pack("<2sIHHIIiiHHIIiiII", b"BM", 54+len(pixels), 0, 0, 54, 40,
                                128, 128, 1, 24, 0, len(pixels), 2835, 2835, 0, 0) + pixels
        elif kind == "budget":
            value = ("month,item,cents\n" + "".join(
                f"{j%12+1},{i},{(j+1)*(i+4)}\n" for i in range(120))).encode()
        else:
            raise ValueError("Unrecognised generated task")
        result.append(value)
    return result


def generate(area, spec):
    if spec["block"] == "guard":
        return trial.workload(area, spec["burst"], spec["variant"])
    start = time.perf_counter()
    files = {}
    for j, data in enumerate(payloads(spec)):
        name = "s1v1-indicator.dat" if j == 0 and spec["marker"] else f"item{j:03}.dat"
        with (area / name).open("xb") as f:
            f.write(data)
        files[name] = data
        if spec["burst"] == 0:
            time.sleep(0.15)
    stop = time.perf_counter()
    for name, value in files.items():
        check(read(area / name) == value, "Generated data did not match")
    return files.keys(), start, stop


def verify_clock(epoch, origin):
    check(abs((time.time() - epoch) - (time.perf_counter() - origin)) <= 0.25,
          "Local clock discontinuity")


def check_answer(row, models):
    check(len(row["x"]) == 12 and all(type(v) is int for v in row["x"]), "Unexpected features")
    answer = trial.score(row["x"], *models, int(row["exact_indicator_hit_count"] > 0))
    check(all(row[k] == v for k, v in answer.items()), "Decision replay mismatch")


def one_trial(spec, out, area, models, result, remote_allowed=True):
    pair = spec["block"] == "guard"
    key = area.name
    initial, final = event.payload(key, 0), event.payload(key, 1)
    proof, twin, held = (area / n for n in ("proof.bin", "twin.bin", "held.bin"))
    for p in ([proof, twin] if pair else [proof]):
        with p.open("xb") as f:
            f.write(initial)
    proof_id = proof.stat()
    if pair:
        identity = twin.stat()
        result["original_sha256"] = guard._check(twin, identity, initial)
        result["released"] = False
    # Spawn before observation. The writer is independent of every decision.
    child = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-I", "-B",
                              str(SOURCE), "--writer"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    result["writer_started"] = True
    seen = dict(count=0, gap=0.0)
    stop = threading.Event()
    watcher = threading.Thread(target=trial.observe_file, args=(proof, stop, seen), daemon=True)
    try:
        origin = time.perf_counter() + 2.0
        epoch = time.time() + (origin - time.perf_counter())
        due = origin + spec["offset"]
        result.update(epoch=epoch, start=origin, token=key, expected=spec["count"])
        watcher.start()
        request = dict(controller=os.getpid(), token=key, origin=origin,
                       offset=spec["offset"], change=spec["effect"])
        child.stdin.write(json.dumps(request) + "\n")
        child.stdin.flush()

        until(origin + 3)
        if child.poll() is not None:
            result["writer_exited_early"] = True
            raise ValueError("Isolated writer exited before activity")
        names, left, right = generate(area, spec)
        result.update(action=[left, right])
        check(origin <= left < right < origin + 30 and len(names) == spec["count"],
              "Activity outside assigned window")
        if spec["burst"] == 0:
            check(right - left >= 0.14 * (len(names) - 1), "Paced exposure not verified")
        if spec["burst"] == 1:
            check(right - left < 0.14 * (len(names) - 1), "Rapid exposure not verified")
        result["connection"] = (fusion.connection(spec["probe"]) if remote_allowed
                                else {"status": "lab_address_unavailable"})
        until(origin + 32)
        sample = endpoint.observe(epoch, epoch + 30)
        verify_clock(epoch, origin)
        visible = set(sample["object_groups"].get(key, []))
        result["matched"] = len(set(names) & visible)
        check(result["matched"] == spec["count"] and not sample["gaps"],
              "Incomplete generated-file telemetry")
        # No raw log, home path, command line, schedule or outcome enters the model.
        for field in ("x", "records", "sysmon_count", "snapshot_times", "exact_indicator_hit_count"):
            result[field] = sample[field]
        answer = trial.score(sample["x"], *models, sample["exact_indicator_prediction"])
        check(answer.get("b") in (0, 1), "Unavailable frozen forecast")
        result.update(answer)
        before = time.perf_counter()
        locked = dict(answer, x=sample["x"], token=key, lower=before)
        save(out / "Decision.json", encode(locked))
        result.update(commit=[before, time.perf_counter()], decision_sha256=digest(locked))
        check(result["commit"][1] <= origin + 35, "Decision exceeded receipt allowance")
        result["local_valid"] = True

        # A hold applies only to the generated twin. The shadow has no such gate.
        if pair:
            if answer["b"]:
                begin = time.perf_counter()
                result["held_sha256"] = guard._move(twin, held, identity, initial)
                result["hold"] = [begin, time.perf_counter()]
                first = time.perf_counter()
                print("[LAB HOLD] Temporary restriction of this generated twin only.", flush=True)
                result["dispatch"] = [first, time.perf_counter()]
        else:
            call = trial.announce(result, models[2])
            result.update(local_dispatch=call, dispatch=call if answer["b"] else None)

        # Collect remote evidence through the trusted service after committing the prediction.
        until(origin + 36)
        if remote_allowed:
            remote = {k: result[k] for k in ("id", "a", "exact", "b")}
            remote["valid"] = True
            try:
                fusion.join(remote, epoch, key, result["connection"].get("port"))
                for field in ("remote", "central", "central_complete", "joined", "joined_complete", "supplement"):
                    result[field] = remote[field]
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
                result["remote"] = dict(coverage=dict(status=type(error).__name__))
        else:
            result["remote"] = dict(coverage=dict(status="lab_address_unavailable"))

        if pair:
            until(due + 0.060)
            check(time.perf_counter() <= due + 2, "Paired request too late")
            result["gate"] = guard._request(twin, held, identity, initial, final, spec["effect"])
        until(origin + 66)
        stdout, _ = child.communicate(timeout=3)
        result["writer_exit"] = child.returncode
        check(child.returncode == 0, "Independent writer unavailable")
        receipt = json.loads(stdout)
        result["writer"] = receipt
        stop.set()
        watcher.join(2)
        check(not watcher.is_alive(), "File observer unavailable")
        verify_clock(epoch, origin)
        check(receipt["wrote"] == spec["effect"] and
              due <= receipt["begin"] <= receipt["end"] <= due + 2, "Writer outside assigned interval")
        result["shadow_sha256"] = guard._check(proof, proof_id, final if receipt["wrote"] else initial)
        if pair:
            result["twin_sha256"] = guard._check(held if answer["b"] else twin, identity,
                                                 final if result["gate"]["wrote"] else initial)
    finally:
        stop.set()
        try:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            if watcher.ident is not None:
                watcher.join(2)
            result["witness"] = seen.copy()
        finally:
            if pair and os.path.lexists(held):
                result["restored_sha256"] = guard._move(held, twin, identity, initial)
                result.update(released=True, release_time=time.perf_counter())
    # Both original verifiers consume the validity of the earlier local read.
    result["valid"] = True
    if pair:
        guard._verify(result, seen, receipt, origin, spec)
    else:
        trial.confirm(result, seen, receipt, origin)
    check(result.get("forecast_valid") and result["changed"] == spec["effect"],
          "Writer and later independent observation differ")
    check_answer(result, models)


def analyse(plan, rows):
    from collections import Counter
    from math import isfinite, sqrt
    from statistics import median

    def ratio(a, b):
        return a / b if b else None

    def binary(x):
        return type(x) in (bool, int) and x in (0, 1)

    def confusion(group, target, method):
        # One decision per eligible episode. An undefined denominator remains null.
        counts = Counter((row[target], row[method]) for row in group)
        tp, fp, tn, fn = (counts[k] for k in ((1, 1), (0, 1), (0, 0), (1, 0)))
        den = sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        return dict(n=len(group), tp=tp, fp=fp, tn=tn, fn=fn,
                    accuracy=ratio(tp + tn, len(group)), sensitivity=ratio(tp, tp + fn),
                    specificity=ratio(tn, tn + fp), fpr=ratio(fp, fp + tn),
                    precision=ratio(tp, tp + fp), mcc=ratio(tp * tn - fp * fn, den))

    def matched(group, target, methods, first):
        # Pair decisions on the same features and target. Never pool blocks.
        tables = {m: confusion(group, target, m) for m in methods}
        pairs = {}
        for other in methods:
            if other == first:
                continue
            left = sum(r[first] == r[target] != r[other] for r in group)
            right = sum(r[other] == r[target] != r[first] for r in group)
            both = sum(r[first] == r[target] == r[other] for r in group)
            pairs[other] = dict(both_correct=both, first_only_correct=left,
                                other_only_correct=right, neither_correct=len(group)-left-right-both,
                                accuracy_difference=ratio(left - right, len(group)))
        return dict(n=len(group), tables=tables, first=first, paired=pairs)

    def leads(hits, prefix):
        # Separate decision time and console output. A late call is not advance notice.
        bounds = [(r.get(prefix + "low"), r.get(prefix + "high")) for r in hits]
        good = [(lo, hi) for lo, hi in bounds if all(type(t) in (int, float) and
                isfinite(t) for t in (lo, hi)) and 0 < lo <= hi <= 30]
        return dict(hits=len(hits), bounded_advance=len(good),
                    earliest_lower_s=min((lo for lo, hi in good), default=None),
                    latest_upper_s=max((hi for lo, hi in good), default=None),
                    median_lower_s=median(lo for lo, hi in good) if good else None,
                    median_upper_s=median(hi for lo, hi in good) if good else None)

    def burden(group):
        # Count episodes with at least one console call, regardless of repeated notices.
        return dict(n=len(group), flags={k: sum(r[k] for r in group)
                                        for k in ("a", "exact", "rule", "b", "a_or_b")},
                    local_calls=sum(r.get("local_dispatch") is not None for r in group),
                    later_calls=sum(r.get("supplement") is not None for r in group),
                    any_call=sum(r.get("local_dispatch") is not None or
                                 r.get("supplement") is not None for r in group),
                    complete_central=sum(r.get("central_complete") is True for r in group))

    def coverage(group):
        # Keep partial positives visible. No central comparison treats a gap as zero.
        meta = [(r.get("remote") or {}).get("coverage") or {} for r in group]
        probes = [r for r in group if by_id[r["id"]].get("probe")]
        connected = [r for r in probes if (r.get("connection") or {}).get("status") == "connected"]
        links = [((r.get("remote") or {}).get("coverage") or {}).get("same_indexed_syn")
                 for r in connected]
        return dict(attempted=len(group),
                    assigned_probes=len(probes), connected=len(connected),
                    link_observed=sum(v is True for v in links),
                    link_available=sum(binary(v) for v in links),
                    complete=sum(r.get("central_complete") is True for r in group),
                    partial_positives=sum(r.get("central_complete") is not True
                                          and r.get("central") == 1 for r in group),
                    reader=dict(Counter(m.get("status", "unavailable") for m in meta)),
                    **{source: dict(Counter((m.get(source) or {}).get("status", "unavailable")
                                            for m in meta)) for source in ("wazuh", "suricata")})

    def comparisons(group):
        current = matched(group, "burst", ("a", "exact", "rule"), "a")
        future = matched(group, "changed", ("b", "a", "rule", "exact", "a_or_b",
                                           "always", "never"), "b")
        future["added_hits_over_a"] = sum(r["changed"] and r["b"] and not r["a"] for r in group)
        future["added_false_warnings_over_a"] = sum(not r["changed"] and r["b"] and
                                                   not r["a"] for r in group)
        hits = [r for r in group if r["b"] and r["changed"]]
        future["decision_lead"] = leads(hits, "")
        future["console_lead"] = leads(hits, "dispatch_")
        return dict(current=current, future=future)

    # Every assignment has a unique ID. Missing rows remain pending on a partial run.
    by_id = {p["id"]: p for p in plan}
    done = {r["id"]: r for r in rows}
    if len(by_id) != len(plan) or len(done) != len(rows) or not done.keys() <= by_id.keys():
        raise ValueError("Duplicate or unknown assignment in summary.")
    blocks = ("workflow", "balanced", "home", "guard")
    if any(p["block"] not in blocks for p in plan):
        raise ValueError("Unknown block in summary.")
    report = {}
    lines = ["Descriptive counts. An episode can appear in more than one subgroup."]
    for block in blocks:
        expected = [p for p in plan if p["block"] == block]
        attempts = [done[p["id"]] for p in expected if p["id"] in done]
        good, gaps = [], {}
        outcomes = ("correct_hold", "miss", "false_hold", "correct_pass")
        for r in attempts:
            ident = r["id"]
            p = by_id[ident]
            if r.get("valid") is not True:
                gaps[ident] = r.get("reason") or "unavailable"
            elif block == "guard":
                if r.get("outcome") in outcomes:
                    good.append(r)
                else:
                    gaps[ident] = "unverified pair"
            elif not all(binary(r.get(k)) for k in ("a", "exact", "rule", "b")):
                gaps[ident] = "incomplete local decisions"
            elif block != "home" and not (binary(p["burst"]) and binary(r.get("changed"))):
                gaps[ident] = "missing reference label"
            else:
                # Derive the outcome from observed file changes.
                good.append(dict(r, burst=p["burst"], task=p["task"], count=p["count"],
                                 a_or_b=int(r["a"] or r["b"]), always=1, never=0))
        part = dict(planned=len(expected), attempted=len(attempts), eligible=len(good),
                    ids=[r["id"] for r in good], gaps=gaps,
                    pending=[p["id"] for p in expected if p["id"] not in done])
        report[block] = part
        lines.append(f"{block} | {len(good)}/{len(expected)} eligible, {len(gaps)} gaps, "
                     f"{len(part['pending'])} pending.")
        if block == "guard":
            counts = {name: sum(r["outcome"] == name for r in good) for name in outcomes}
            due = counts["correct_hold"] + counts["miss"]
            not_due = counts["false_hold"] + counts["correct_pass"]
            part.update(counts=counts, edit_due=due, no_edit_due=not_due,
                        successful_hold_rate=ratio(counts["correct_hold"], due),
                        unnecessary_hold_rate=ratio(counts["false_hold"], not_due))
            lines.append(f"  Eligible pairs | {counts['correct_hold']}/{due} edits withheld, "
                         f"{counts['false_hold']}/{not_due} unnecessary holds.")
            continue

        part["coverage"] = coverage(attempts)
        if block == "home":
            part["all_tasks"] = burden(good)
            part["by_task"] = {name: burden([r for r in good if r["task"] == name])
                               for name in sorted({p["task"] for p in expected})}
            lines.append(f"  Generated tasks with any warning | {burden(good)['any_call']}/{len(good)}.")
            continue

        part.update(comparisons(good))
        part["generated_40"] = comparisons([r for r in good if r["count"] == 40])
        # Record the assignment separately from evidence of delivery.
        for cue in ("marker", "probe"):
            part["by_" + cue] = {
                name: comparisons([r for r in good if by_id[r["id"]].get(cue) == flag])
                for name, flag in (("assigned", 1), ("absent", 0))}
        part["by_activity"] = {name: comparisons([r for r in good if r["burst"] == label])["future"]
                               for name, label in (("paced", 0), ("burst", 1))}
        part["paced_unchanged"] = burden([r for r in good if not r["burst"] and not r["changed"]])
        complete = [r for r in good if all(r.get(k + "_complete") is True and binary(r.get(k))
                                           for k in ("central", "joined"))]
        part["complete_current"] = matched(complete, "burst", ("a", "exact", "rule", "central", "joined"), "a")
        part["complete_current"]["ids"] = [r["id"] for r in complete]
        for question, methods in (("current", ("a", "exact", "rule")), ("future", ("b", "a", "a_or_b"))):
            values = part[question]["tables"]
            lines.append("  " + question + " TP/FP/TN/FN | " + "   ".join(
                name + " " + "/".join(str(values[name][cell]) for cell in ("tp", "fp", "tn", "fn"))
                for name in methods))
        lines.append(f"  Fully matched central comparisons | {len(complete)}/{len(good)}.")
    lines.append("Read zero denominators as unavailable. Console calls do not show human receipt.")
    report["overview"] = "\n".join(lines)
    return report


def prerequisites():
    import ctypes
    check(sys.platform == "win32" and socket.gethostname().split(".")[0].lower() == "edr-endpoint",
          "Run only in Windows EDR-ENDPOINT.")
    check(ctypes.windll.shell32.IsUserAnAdmin(), "Open elevated PowerShell under the original lab account.")
    check(sys.version_info[:2] == (3, 12) and struct.calcsize("P") == 8
          and sys.flags.isolated and sys.dont_write_bytecode and Path(sys.executable) == PYTHON,
          "Use the specified existing 64-bit Python environment with -I -B.")
    check(regular(SOURCE).parent == regular(HERE, True), "Invalid Part 3 directory.")
    return folder(folder(STAGING) / "Results")


def lab_address():
    import psutil
    return any(a.family == socket.AF_INET and a.address == "10.50.0.30"
               for values in psutil.net_if_addrs().values() for a in values)


def take_startup():
    try:
        return startup_snapshot()
    except Exception as exc:
        return dict(boot_query="unavailable", reason=problem(exc), unattended_start="undetermined")


def local_check(models):
    deadline = time.perf_counter() + 85
    while not DEFER.is_set():
        try:
            if endpoint.ready():
                end = time.time() - 2
                sample = endpoint.observe(end - 30, end)
                score = trial.score(sample["x"], *models, sample["exact_indicator_prediction"])
                if score["b"] in (0, 1):
                    return True
        except (ValueError, KeyError, TypeError, OSError):
            pass
        if time.perf_counter() >= deadline:
            return False
        DEFER.wait(3)
    return False


def manifest(models, plan):
    return dict(version=VERSION, seed=SEED, subject=SUBJECT, source_sha256=sha(read(SOURCE)),
                release_sha256=RELEASE, implementation_sha256=IMPLEMENTATION, forest_sha256=FOREST, model_b_sha256=digest(models[1]),
                previous_ledger=CHAIN, forest_threshold=endpoint.THRESHOLD, cutoff=models[2]["cutoff"],
                feature_order=endpoint.FEATURES, assignments=plan)


def begin(root, models, plan):
    spec = manifest(models, plan)
    path = root / "Plan.json"
    if path.exists():
        check(get(path) == spec, "This directory already has a different plan or script. Preserve it.")
    else:
        check(not any(root.glob("P3-*")), "Missing plan for prior follow-up records")
        record(path, spec)
    return digest(spec)


def safe_area(token):
    check(re.fullmatch("[0-9a-f]{32}", token), "Invalid object token")
    return regular(regular(event.WORK, True) / token, True)


def release_after_interruption(token):
    area = safe_area(token)
    held = area / "held.bin"
    if not os.path.lexists(held):
        return False
    check(not os.path.lexists(area / "twin.bin"), "Ambiguous interrupted study object")
    initial = event.payload(token, 0)
    identity = regular(held).stat()
    guard._move(held, area / "twin.bin", identity, initial)
    return True


def close_case(out, assignment, row, previous):
    payload = dict(row=row, previous=previous, reservation=digest(assignment))
    item = dict(payload=payload, sha256=digest(payload))
    record(out / "Result.json", item)
    return item["sha256"]


def reopen(root, plan, models, chain):
    rows, pending = [], False
    check(set(p.name for p in root.glob("P3-*")) <= {s["id"] for s in plan}, "Unexpected record")
    for spec in plan:
        out = root / spec["id"]
        if not out.exists():
            pending = True
            continue
        check(not pending, "Missing earlier follow-up record")
        regular(out, True)
        path = out / "Start.json"
        if path.exists():
            start = get(path)
            check(start["spec"] == spec and start["previous"] == chain, "Reservation mismatch")
        else:
            # Recover a reserved slot that has no Start.json record.
            check(not (out / "Result.json").exists() and not (out / "Decision.json").exists(),
                  "Missing reservation for a stored result")
            start = dict(spec=spec, previous=chain, token=None, unsealed=True, recovered=now())
            record(path, start)
        if not (out / "Result.json").exists():
            released = False
            if spec["block"] == "guard" and start.get("token"):
                released = release_after_interruption(start["token"])
            row = dict(id=spec["id"], block=spec["block"], valid=False, reason="Interrupted reservation",
                       recovered_utc=now(), released_on_resume=released)
            if (out / "Decision.json").exists():
                row["decision_sha256"] = sha(read(out / "Decision.json"))
            close_case(out, start, row, chain)
        item = get(out / "Result.json")
        payload = item["payload"]
        row = payload["row"]
        check(item["sha256"] == digest(payload) and payload["previous"] == chain
              and payload["reservation"] == digest(start) and row["id"] == spec["id"]
              and row["block"] == spec["block"], "Damaged follow-up record")
        # Recover only the interrupted process’s temporary twin and retain the original failure.
        if row.get("reason") == "Study twin needs review" and not (out / "Recovery.json").exists():
            released = release_after_interruption(start["token"])
            twin = safe_area(start["token"]) / "twin.bin"
            check(read(twin, 256) == event.payload(start["token"], 0),
                  "Verify incomplete twin before continuing")
            record(out / "Recovery.json", dict(utc=now(), released_on_resume=released, valid=False))
        if row.get("decision_sha256") or (out / "Decision.json").exists():
            check(sha(read(out / "Decision.json")) == row.get("decision_sha256"), "Changed decision")
        if row.get("valid"):
            check_answer(row, models)
            decision = get(out / "Decision.json")
            check(decision["token"] == row["token"] == start["token"] and
                  decision["lower"] == row["commit"][0] and
                  all(row[k] == decision[k] for k in ("b", "b_score", "a", "a_score", "rule", "exact", "x")),
                  "Saved decision mismatch")
            replay = row.copy()
            if spec["block"] == "guard":
                guard._verify(replay, row["witness"], row["writer"], row["start"], spec)
                check(replay["outcome"] == row["outcome"], "Pair verification mismatch")
            else:
                trial.confirm(replay, row["witness"], row["writer"], row["start"])
            check(replay["changed"] == row["changed"] == spec["effect"] and replay["forecast_valid"],
                  "Outcome mismatch")
        rows.append(row)
        chain = item["sha256"]
    return rows, chain


def do_case(root, session, models, spec, chain):
    area = trial.new_folder()
    out = root / spec["id"]
    out.mkdir()
    regular(out, True)
    start = dict(spec=spec, previous=chain, session=session, token=area.name, utc=now())
    record(out / "Start.json", start)
    row = dict(id=spec["id"], block=spec["block"], utc=start["utc"], session=session, token=area.name,
               valid=False, reason="", local_valid=False, forecast_valid=False, central=None,
               central_complete=False, joined=None, joined_complete=False, supplement=None,
               local_dispatch=None, dispatch=None, changed=None, outcome="unavailable")
    try:
        one_trial(spec, out, area, models, row, lab_address())
    except Exception as exc:
        row.update(valid=False, forecast_valid=False, reason=problem(exc), outcome="unavailable")
        row["writer_fault"] = ("writer_started" not in row or
                               ("writer" not in row and (row.get("local_valid") or
                                row.get("writer_exited_early"))))
        if (out / "Decision.json").exists():
            row["decision_sha256"] = sha(read(out / "Decision.json"))
    row["end_utc"] = now()
    unresolved = os.path.lexists(area / "held.bin")
    if unresolved:
        row.update(valid=False, forecast_valid=False, reason="Study twin needs review")
    chain = close_case(out, start, row, chain)
    return row, chain


def tabulate(plan, rows):
    stream = io.StringIO(newline="")
    writer_csv = csv.writer(stream)
    columns = ("id", "block", "cycle", "task", "burst", "count", "effect", "marker", "probe", "offset")
    fields = ("session", "utc", "valid", "reason", "changed", "matched", "a_score", "a", "exact", "rule",
              "b_score", "b", "low", "high", "dispatch_low", "dispatch_high", "central", "central_complete",
              "joined", "joined_complete", "outcome", "released", "gate_lead_s", "decision_sha256")
    writer_csv.writerow(list(columns) + ["status"] + list(fields) + ["index_status", "sensor_status"])
    lookup = {r["id"]: r for r in rows}
    for spec in plan:
        row = lookup.get(spec["id"], {})
        status = "pending" if not row else ("eligible" if row.get("valid") else "gap")
        meta = (row.get("remote") or {}).get("coverage", {})
        writer_csv.writerow([spec[k] for k in columns] + [status] + [row.get(k) for k in fields] +
                            [(meta.get(n) or {}).get("status") for n in ("wazuh", "suricata")])
    return stream.getvalue().encode("utf-8-sig")


def bundle(root, session, plan, rows, status, chain, audit, target):
    report = analyse(plan, rows)
    event = dict(status=status, planned=len(plan), attempted=len(rows), final_digest=chain,
                 utc=now(), audit=audit)
    record(root / ("End-" + session + ".json"), event)
    summary = ("Additional laboratory tests\n" + status + "\n" +
               str(len(rows)) + " of " + str(len(plan)) + " assignments closed.\n\n" +
               report["overview"] + "\n\nReview Analysis.json for separate denominators. "
               "BootEvidence contains startup coverage. Pending and gap rows cannot establish a negative.\n")
    content = {"Readout.txt": summary.encode(), "Analysis.json": encode(report),
               "Results.csv": tabulate(plan, rows),
               "Plan.json": read(root / "Plan.json"),
               "Closure.json": encode(event)}
    for p in root.iterdir():
        if re.fullmatch(r"(?:Session|End)-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{10}\.json", p.name):
            content["Sessions/" + p.name] = read(p)
    history = root.parent / "BootEvidence"
    if history.exists():
        for p in regular(history, True).iterdir():
            if re.fullmatch(r"Boot-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{10}\.json", p.name):
                content["BootEvidence/" + p.name] = read(p, 65536)
    for row in rows:
        for name in ("Start.json", "Decision.json", "Result.json", "Recovery.json"):
            p = root / row["id"] / name
            if p.exists():
                content["Evidence/" + row["id"] + "/" + name] = read(p)
    content["SHA256SUMS.txt"] = "".join(sha(b) + "  " + k + "\n"
                                         for k, b in sorted(content.items())).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, value in content.items():
            archive.writestr(name, value)
    name = "EDR_Part3-" + status + "-" + session + ".zip"
    location = target / name
    raw = output.getvalue()
    save(location, raw)
    check(sha(read(location, 32 * 1024**2)) == sha(raw), "Archive readback failed")
    with zipfile.ZipFile(location) as z:
        check(z.testzip() is None and all(z.read(k) == v for k, v in content.items()), "Return ZIP failed")
    print("\n" + summary, flush=True)
    print("[RETURN] " + str(location), flush=True)
    print("[SHA256] " + sha(raw), flush=True)
    return location


def pause_requested(signum, frame):
    # Finish the active slot and release the twin before stopping.
    DEFER.set()


def run():
    home = prerequisites()
    import psutil
    started = now()
    session = unique()
    parent = folder(home / PART_THREE)
    snapshot = take_startup()
    # Record the current state without reserving a test or closing the monitored process.
    history = folder(parent / "BootEvidence")
    record(history / ("Boot-" + session + ".json"), snapshot)
    # A preserved historical campaign can coexist with the current Part 1 results.
    prior = STAGING / "Prior"
    previous = regular(prior, True) if (prior / PART_ONE).exists() else home
    old = regular(previous / PART_ONE, True)
    lock = old / "Session.lock"
    with exclusive(lock):
        root = folder(parent / VERSION)
        forest = bind()
        model, decision_rule, database = original_book(old, forest)
        models = (forest, model, decision_rule)
        baseline = prior_fingerprint(previous)
        print("[VERIFIED] Original release, frozen models, 109 ledger entries, 83 decisions and 38 numerical checks.", flush=True)
        plan = schedule()
        first_hash = begin(root, models, plan)
        signal.signal(signal.SIGINT, pause_requested)
        rows, chain = reopen(root, plan, models, first_hash)
        info = dict(utc=started, session=session, software=VERSION, python=sys.version.split()[0],
                    psutil=psutil.__version__, previous=baseline, sqlite_sha256=database,
                    boot_record="Boot-" + session + ".json", first_pending=len(rows)+1 if len(rows) < len(plan) else None)
        record(root / ("Session-" + session + ".json"), info)
        print("[STATE]", root, flush=True)
        if not lab_address():
            print("[COVERAGE] Expected isolated address unavailable. Local observations only.", flush=True)
        print("[STARTUP] Boot records in scope:", len(snapshot.get("recent_boots", [])), flush=True)
        print("[PLAN] 64 workflow, 32 balanced, 24 ordinary, 32 intervention.", flush=True)
        print("[PAUSE] Ctrl+C once. Wait for the current observation and ZIP to finish.", flush=True)
        # Recheck dependencies after every pause and if consecutive windows are unavailable.
        status, failure = "PAUSED", None
        try:
            gaps = writer_faults = total_gaps = 0
            ready = False
            for index in range(len(rows), len(plan)):
                if DEFER.is_set():
                    break
                if not ready:
                    print("[CHECK] Reading current Sysmon events and osquery snapshots.", flush=True)
                    ready = local_check(models)
                    if DEFER.is_set():
                        break
                    check(ready, "Local telemetry unavailable. Wait for the original services and resume.")
                check(shutil.disk_usage(root).free >= 128 * 1024**2, "Insufficient space for new evidence")
                check(sha(read(SOURCE)) == sha_at_start and source_manifest(BASE),
                      "Controller changed during observation")
                spec = plan[index]
                print(f"[{index+1:03d}/{len(plan)}] {spec['block']}  |  {now()}  |  "
                      f"about {math.ceil((len(plan)-index)*68/60)} min of windows left", flush=True)
                row, chain = do_case(root, session, models, spec, chain)
                rows.append(row)
                if row.get("reason") == "Study twin needs review":
                    raise RuntimeError("Held study twin. Resume with the same command for checked recovery.")
                writer_faults = (writer_faults + 1 if row.get("writer_fault") else 0)
                check(writer_faults < 3, "Three consecutive writer failures. Preserve the partial ZIP.")
                if row["valid"]:
                    gaps = total_gaps = 0
                else:
                    print("[GAP]", spec["id"], row["reason"], flush=True)
                    gaps += 1
                    total_gaps += 1
                    check(total_gaps < 6, "Six consecutive unavailable observations. Technical pause.")
                    if gaps >= 3:
                        ready, gaps = False, 0
            if len(rows) == len(plan):
                status = "COMPLETE" if all(r.get("valid") for r in rows) else "COMPLETE-WITH-GAPS"
        except Exception as exc:
            status, failure = "INCOMPLETE", problem(exc)
        # Verify the original inputs again and replay every completed result before export.
        audit = dict(previous_before=baseline, db_before=database, reason=failure)
        after = prior_fingerprint(previous)
        _, _, final_db = original_book(old)
        source_manifest(BASE)
        audit.update(previous_after=after, db_after=final_db,
                     identical=after == baseline and database == final_db and sha(read(endpoint.MODEL)) == FOREST)
        if not audit["identical"]:
            status = "REVIEW-PRIOR-CHANGE"
        if failure is None:
            checked, tail = reopen(root, plan, models, first_hash)
            check(checked == rows and tail == chain, "Final result verification failed")
        bundle(root, session, plan, rows, status, chain, audit, parent)
        if status == "PAUSED":
            print("Resume with the same command.", flush=True)
        if failure or not audit["identical"]:
            print("[REVIEW]", failure or "Previous evidence changed externally. Preserve both records.")
            return 2
    return 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--writer":
        writer()
        return 0
    check(len(sys.argv) == 1, "Run EDR_Part3.py without arguments.")
    global sha_at_start
    sha_at_start = sha(read(SOURCE))
    return run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("[STOP] No additional launch scheduled. Reuse the same command to resume.")
        sys.exit(130)
    except Exception as exc:
        print("[STOP]", type(exc).__name__, str(exc), flush=True)
        print("Preserve all study folders. Do not reinstall, reset or retrain.", flush=True)
        sys.exit(2)
