from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

import forecast
import guard


def utc():
    return datetime.now(timezone.utc).isoformat()


def encode(value):
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return sha256(encode(value).encode("utf-8")).hexdigest()


@contextmanager
def locked(root):
    root.mkdir(exist_ok=True, parents=True)
    if root.resolve() != root.absolute():
        raise ValueError("Unexpected results directory redirection.")
    with (root / "Session.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("The study is already open or the session lock is unavailable.") from exc
        yield


class Journal:
    def __init__(self, root, release, mode, initialise=False):
        self.root = root
        self.reports = root / "Reports"
        self.reports.mkdir(exist_ok=True)
        self.attempts = root / "Attempts"
        self.attempts.mkdir(exist_ok=True)
        self.db = db = sqlite3.connect(root / "Study.sqlite")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Study database needs recovery. Preserve the directory.")
        for sub in (self.reports, self.attempts):
            if sub.resolve() != sub.absolute():
                raise ValueError("Redirected state folder.")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS setup (id INTEGER PRIMARY KEY, config TEXT, hash TEXT);
            CREATE TABLE IF NOT EXISTS attempts (
                token TEXT PRIMARY KEY, stage TEXT, started TEXT, ended TEXT,
                state TEXT, cost REAL, phase TEXT);
            CREATE TABLE IF NOT EXISTS ledger (
                step INTEGER PRIMARY KEY, stage TEXT UNIQUE, token TEXT UNIQUE, data TEXT, hash TEXT);
            CREATE TABLE IF NOT EXISTS commands (started TEXT, mode TEXT, release TEXT);
        """)
        row = db.execute("SELECT config,hash FROM setup WHERE id=1").fetchone()
        if not row:
            if not initialise or db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0]:
                raise ValueError("No matching campaign. Use Run.cmd for initial operation.")
            seed = secrets.randbits(64)
            config = dict(seed=seed, release=release, id=uuid.uuid4().hex,
                          plan=forecast.schedule(seed), guard=guard.plan(seed), created=utc())
            row = encode(config), digest(config)
            with db:
                db.execute("INSERT INTO setup VALUES (1,?,?)", row)
        self.config = json.loads(row[0])
        if (row[1] != digest(self.config) or release != self.config["release"]
                or self.config["plan"] != forecast.schedule(self.config["seed"])
                or self.config["guard"] != guard.plan(self.config["seed"])):
            raise ValueError("Changed campaign plan, Python shuffle or package. Keep this study separate.")
        self.chain = row[1]
        self.done = {}
        for step, stage, token, data, check in db.execute("SELECT * FROM ledger ORDER BY step"):
            item = json.loads(data)
            if step != len(self.done) + 1 or check != digest([self.chain, stage, token, item]):
                raise ValueError("Changed study entry " + stage)
            status = db.execute("SELECT state FROM attempts WHERE token=? AND stage=?", (token, stage)).fetchone()
            prior = db.execute("SELECT COUNT(*) FROM attempts WHERE stage=? AND state='interrupted'",
                               (stage,)).fetchone()[0]
            if token != item.get("attempt") or item.get("prior_interruptions") != prior:
                raise ValueError("Inconsistent attempts for " + stage)
            if status != ("complete",):
                raise ValueError("Missing completion record at " + stage)
            if item.get("decision_hash"):
                file = self.attempts / token / "decision.json"
                if sha256(file.read_bytes()).hexdigest() != item["decision_hash"]:
                    raise ValueError("Changed decision at " + stage)
            self.chain = check
            self.done[stage] = item
        completed = db.execute("SELECT COUNT(*) FROM attempts WHERE state='complete'").fetchone()[0]
        if completed != len(self.done):
            raise ValueError("A completed attempt has no corresponding record.")
        # A forced power-off leaves a reservation. Charge it and exclude the retry.
        with db:
            db.execute("UPDATE attempts SET state='interrupted' WHERE state='open'")
            db.execute("INSERT INTO commands VALUES (?,?,?)", (utc(), mode, release))

    def elapsed(self):
        return dict(self.db.execute("SELECT phase,SUM(cost) FROM attempts GROUP BY phase"))

    def count(self):
        return self.db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0]

    def stage(self, key, work, phase="other"):
        if key in self.done:
            return self.done[key]
        token = uuid.uuid4().hex
        path = self.attempts / token
        path.mkdir()
        repeats = self.db.execute("SELECT COUNT(*) FROM attempts WHERE stage=?", (key,)).fetchone()[0]
        if phase in ("train", "select") and self.elapsed().get(phase, 0) + 120 > 14400:
            raise RuntimeError("Four-hour development allowance reached for " + phase)
        start = time.monotonic()
        with self.db:
            self.db.execute("INSERT INTO attempts VALUES (?,?,?,NULL,'open',120,?)",
                            (token, key, utc(), phase))
        print(f"[RUN] {key} | attempt {repeats + 1}", flush=True)
        try:
            item = work(path)
            item.update(attempt=token, prior_interruptions=repeats)
            proof = path / "decision.json"
            if proof.exists():
                item["decision_hash"] = sha256(proof.read_bytes()).hexdigest()
            if item.get("commit") and not proof.exists():
                raise ValueError("Missing decision record.")
            check = digest([self.chain, key, token, item])
            elapsed = time.monotonic() - start
            if phase in ("train", "select") and elapsed > 120:
                raise RuntimeError("Development stage exceeded its reservation. Evidence excluded.")
            with self.db:
                self.db.execute("INSERT INTO ledger VALUES (?,?,?,?,?)",
                                (len(self.done) + 1, key, token, encode(item), check))
                self.db.execute("UPDATE attempts SET state='complete',ended=?,cost=? WHERE token=?",
                                (utc(), elapsed, token))
            self.done[key] = item
            self.chain = check
            return item
        finally:
            # Partial results never reach analysis. Keep the receipt and actual effort.
            with self.db:
                self.db.execute("UPDATE attempts SET state='interrupted',ended=?,cost=? "
                                "WHERE token=? AND state='open'", (utc(), time.monotonic() - start, token))

    def close(self):
        self.db.close()
