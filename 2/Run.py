import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import sys
import time

PACKAGE = Path(__file__).resolve().parent
STAGING = Path(r"C:\EDR_LAB\Staging")
MODES = ("run", "check", "train", "select", "test", "diagnostic", "measure", "report", "monitor")


def study_directory():
    # Keep writable study records separate from the verified source files.
    return STAGING / "Results" / PACKAGE.name


def verify_files():
    expected = {
        "Run.cmd": "3f1ca2158616abfd60fcccc135f5f5ac1fc0f4a0eceaee71138b35ab40ff505c",
        "endpoint.py": "f0b88eecb1d6ba5f84d7f56a8bab8596b437fa572415ac765e58ff03ebf5c6f6",
        "event.py": "f540dabe3c6ab3a571d54c7472587a6afb36c4c4d6f38bc68f0743a25011b1bd",
        "forecast.py": "34d7eaf36c130e58af238ac73d5d4d6aeeaf11397420178ddd73755fb9a4a9ce",
        "fusion.py": "fde488f0659068924a389a8a9422dfd0d9ad521221a87ffb5536550fc8d67cda",
        "guard.py": "896adc089e2fa4af6ec6edda59956a7d784e8b764ddb5f30b411802f2a39d156",
        "indicators.py": "36761b13260f13c40ba0c4850b40503df2b13fce2c881670fa8bb4e773e978b2",
        "journal.py": "38b0472fd0882d940de5232fb099fac99706b6c5e09647cb057aba7166eac1aa",
        "measures.py": "0bd1ef11ee2a2a3f638109bfbf0d5aaa21a339123b362f3cc0390721cd79f972",
        "results.py": "dc4923c914072dec7de38d48a3c0ecdb15b744360208a63c2a3537ecf832821a",
        "services.py": "0bc04eea96cbb1c031ff59085f966da8ecde2772da15dd9ef928cb9f600f4400",
        "trial.py": "e067c77ea16c022c355f86417472320141e65c240d749bd4f03520f467e782a9"
    }
    allowed = set(expected) | {"Run.py", "__pycache__", "desktop.ini"}
    for item in PACKAGE.iterdir():
        if item.name not in allowed or item.is_symlink():
            raise ValueError("Unexpected package entry " + item.name)
    hashes = {}
    for name in sorted(set(expected) | {"Run.py"}):
        source = PACKAGE / name
        if not source.is_file() or source.is_symlink():
            raise ValueError("Missing or invalid file " + name)
        # Ignore line-ending conversions during Git checkout.
        hashes[name] = sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if name in expected and hashes[name] != expected[name]:
            raise ValueError("Changed file " + name)
    return sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def preflight():
    import psutil
    print("[CHECK] Python", sys.version.split()[0], "| psutil", psutil.__version__, flush=True)
    forest = endpoint.load_model()
    print("[OK] Original forest verified. Waiting up to 75 s for active sources.", flush=True)
    deadline = time.monotonic() + 75
    reason = "Sysmon service or two recent edr_processes snapshots unavailable."
    while True:
        if endpoint.ready():
            end = time.time() - 2
            try:
                view = endpoint.observe(end - 30, end)
                endpoint.score(forest, view["x"])
                print("[OK] Sysmon log and osquery read. No measurement counted.", flush=True)
                return forest
            except (OSError, ValueError) as error:
                reason = str(error)
        if time.monotonic() >= deadline:
            raise RuntimeError(reason + " Check the original Sysmon service and osquery snapshot log.")
        time.sleep(3)


class Campaign:
    def __init__(self, book):
        self.book = book
        self.plan = book.config["plan"]
        self.done = book.done

    def rows(self):
        return [self.done[r["id"]] for r in self.plan if r["id"] in self.done]

    def report(self):
        done = self.done
        complete = "finish" in done
        extra = dict(
            campaign=self.book.config["id"], release=self.book.config["release"],
            plan=journal.digest(self.plan), chain=self.book.chain, detector=endpoint.DIGEST,
            attempts=self.book.count(), elapsed_seconds=self.book.elapsed(),
            status="Campaign recorded. Check gaps." if complete else "In progress.",
            selection=done.get("freeze"), fit=done.get("fit"),
            services={k: v for k, v in done.items() if k.startswith("guests-")},
            forensic={b: done["digest-" + b] for b in forecast.BLOCKS if "digest-" + b in done},
            guard=guard.summary([done[k] for k in done if k.startswith("guard-")]))
        for key in ("resources", "response", "scale"):
            extra[key] = done.get(key) or {"summary": "Pending"}
        results.publish(self.book.reports, self.rows(), extra)

    def start_phase(self, name):
        def query(_):
            data = services.sample()
            print("[COVERAGE] TCP", data.get("tcp"), "| sensor", data.get("eve"),
                  "| missing records stay unknown.", flush=True)
            return data
        self.book.stage("guests-" + name, query)

    def phase(self, block, forest):
        self.start_phase(block)
        deploy = block in ("test", "diagnostic")
        predictor = self.done["fit"]["model"] if deploy else None
        release = self.done["freeze"] if deploy else {}
        failed = 0
        for item in self.plan:
            if item["block"] != block or item["id"] in self.done:
                continue
            row = self.book.stage(
                item["id"], lambda folder: trial.collect(item, folder, forest, predictor, release), block)
            print(f"[{len(self.rows())}/80] {row['reason'] or 'Observation recorded.'}", flush=True)
            failed = 0 if row["forecast_valid"] else failed + 1
            if len(self.rows()) % 4 == 0:
                self.report()
            if failed >= 3 and any(r["block"] == block and r["id"] not in self.done for r in self.plan):
                self.report()
                raise RuntimeError("Three consecutive evidence gaps. Review Results.txt and Analysis.json before resuming.")
        # Select the first eligible proof regardless of detector output or outcome.
        check = self.book.stage("digest-" + block, lambda _: fusion.forensic(self.rows(), block))
        print("[FORENSIC]", block, "| Velociraptor", check["status"], flush=True)
        if block == "train":
            self.book.stage("fit", lambda _: {"model": forecast.fit(self.rows())}, "train")
        if block == "select":
            pick = self.book.stage("freeze", lambda _: forecast.select(self.rows(), self.done["fit"]["model"]),
                                   "select")
            print("[B] Fixed cutoff", pick["cutoff"], "|", pick["reason"], flush=True)
        self.book.stage("end-" + block, lambda _: dict(utc=journal.utc()))
        self.report()

    def measure(self, forest):
        self.start_phase("measure")
        if "resources" not in self.done:
            model = self.done["fit"]["model"]
            active = model and self.done["freeze"].get("cutoff") is not None
            evaluate = (lambda x: forecast.predict(model, x)) if active else None
            slots = []
            for pair in range(1, 4):
                for both in ((False, True) if pair % 2 else (True, False)):
                    r = self.book.stage(
                        f"cost-{pair}-{int(both)}",
                        lambda _: measures.resource(pair, both, forest, evaluate))
                    if r["prior_interruptions"]:
                        r = measures.gap_record(pair, both, "Interrupted first slot")
                    slots.append(r)
            self.book.stage("resources", lambda _: measures.resources(slots))
        self.book.stage("response", lambda _: measures.response(trial.new_folder()))
        self.book.stage("scale", lambda _: measures.scale(self.rows()))
        # Apply forecast-based holds only to the new disposable file pairs.
        for request in self.book.config["guard"]:
            def exercise(folder):
                return guard.exercise(request, folder, forest,
                                      self.done["fit"]["model"], self.done["freeze"])
            self.book.stage(request["id"], exercise)
        self.report()
        self.book.stage("finish", lambda _: dict(utc=journal.utc()))
        self.report()

    def monitor(self, forest):
        selection = self.done["freeze"]
        model = self.done["fit"]["model"]
        print("[MONITOR] Advisory mode. Ctrl+C exits. No test actions or file blocking.", flush=True)
        if selection["cutoff"] is None:
            print("[LIMIT] B unavailable. Current behaviour only.", flush=True)
        elif not selection["qualified"]:
            print("[LIMIT] B exploratory only. Check the selection record.", flush=True)
        print("[SCOPE] B concerns the study canary under test conditions. Ordinary activity is outside validation.")
        start = time.time()
        while True:
            end = start + 30
            time.sleep(max(0, min(32, end + 2 - time.time())))
            try:
                report = endpoint.observe(start, end)
                call = trial.score(report["x"], forest, model, selection,
                                   report["exact_indicator_prediction"])
                display = trial.announce(call, selection)
                call["valid"] = True
                # Defer the central observation until the same point as a trial.
                time.sleep(max(0, min(6, end + 6 - time.time())))
                fusion.join(call, start)
                message = (f"{journal.utc()} | A={call['a']} I={call['exact']} B={call['b']} "
                           f"central={call['central']} joined={call['joined']} "
                           f"complete={call['joined_complete']} | "
                           f"warning={bool(display or call['supplement'])}")
            except (OSError, ValueError) as error:
                message = f"{journal.utc()} | unavailable | {error}"
            # Replace the latest status only. Keep personal activity out of the study.
            results.replace_text(self.book.reports, "Monitor.txt", message + "\n")
            print("[LIVE]", message, flush=True)
            # Wait for the SSH readers to close so the next score excludes their launch.
            start = time.time()

    def run(self, mode):
        print(f"[RESUME] {len(self.rows())}/80 assignments recorded | {self.book.count()} attempts.")
        if mode == "report":
            self.report()
            return
        forest = preflight()
        if mode == "monitor":
            if "finish" not in self.done:
                raise RuntimeError("Finish the study with Run.cmd before monitor-only use.")
            return self.monitor(forest)
        order = list(forecast.BLOCKS)
        for i, block in enumerate(order):
            if "end-" + block in self.done:
                if mode == block:
                    self.report()
                    return
                continue
            if mode not in ("run", block):
                raise RuntimeError("Next incomplete phase is " + block + ". Run.cmd resumes automatically.")
            self.phase(block, forest)
            if mode == block:
                return
        self.measure(forest)
        print("[RECORDED] Review coverage and outcomes in", self.book.reports / "Results.txt", flush=True)
        if mode == "run":
            self.monitor(forest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", nargs="?", choices=MODES, default="run")
    mode = parser.parse_args().phase
    if sys.platform != "win32" or socket.gethostname().split(".")[0].lower() != "edr-endpoint":
        raise RuntimeError("Use the restored EDR-ENDPOINT guest.")
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("This lab run requires an elevated Windows terminal on EDR-ENDPOINT.")
    if sys.version_info[:2] != (3, 12) or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise RuntimeError("Use Run.cmd with the laboratory Python 3.12 environment.")
    release = verify_files()
    print("[OK] Package fingerprint", release, flush=True)
    # Add the verified source directory to the isolated Python search path.
    sys.path.insert(0, str(PACKAGE))
    global endpoint, forecast, journal, measures, results, services, trial, fusion, guard
    import endpoint, forecast, journal, measures, results, services, trial, fusion, guard
    for name in ("endpoint", "forecast", "journal", "measures", "results", "services",
                 "trial", "event", "indicators", "fusion", "guard"):
        if Path(sys.modules[name].__file__).resolve() != PACKAGE / (name + ".py"):
            raise RuntimeError("Import path mismatch for " + name)
    root = study_directory()
    print("[REPORTS]", root / "Reports", flush=True)
    with journal.locked(root):
        if mode == "check":
            preflight()
            return
        book = journal.Journal(root, release, mode, mode in ("run", "train"))
        try:
            application = Campaign(book)
            application.run(mode)
        except KeyboardInterrupt:
            Campaign(book).report()
            raise
        finally:
            book.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[PAUSED] Run the same command to continue. Only complete records count.")
        sys.exit(130)
    except Exception as error:
        print(f"[HOLD] {type(error).__name__} | {error}")
        sys.exit(1)
