from collections import Counter
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PureWindowsPath
import csv
import json
import math
import os
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import uuid

ROOT = OUT = META = None
HERE = Path(__file__).resolve().parent
STAGING = Path(r"C:\EDR_LAB\Staging")
BASE = HERE.parent / "Part 1 - Integrated Endpoint Detection and Response Implementation"
PIN = "c8d16098e9bfa6ee06ac2a54ad82ee4ec464fc89d3bd2f1274ffe7b0b0d49b06"
BUNDLED = {
    "selected-telemetry-model.joblib": "5ebdb2e57c7d9833c6823d83a2f8b5303bcae1556f504c46a11194e4a6b083d6",
    "selected-telemetry-model.json": "235a5da348ed52f6b233d6f2a2a23400693cde67bf1cc629a69f552972430486",
    "feature-schema-formal-30s.json": "b28998811d12d07b79be680b905b375b35acf1be2ac525413f30071cabb4bd64",
    "selected-benign-reference.json": "23f8855d8aa917a8116eed786950c7541b435cf216a1b07c8c6002a2d54f795e",
    "predict_one.py": "a945405399b238b76d13c4d87f8f410b02470638423e686b343fdcbed81e0856",
}
ORIGINAL_PREDICTOR = "c54c6016c7d94e71b9a452edbb5fd0ab92328941caa0bc673720c76c27b36713"
PHASES = ("train", "select", "test", "diagnostic", "measure")
ID = re.compile("[0-9a-f]{32}")
def require(cond, reason):
    if not cond:
        raise ValueError(reason)


def utc():
    return datetime.now(timezone.utc).isoformat()


def encode(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(x):
    return sha256(encode(x).encode()).hexdigest()


def plain(p, isdir=False):
    st = p.lstat()
    require(p.resolve(strict=True) == p.absolute() and not p.is_symlink()
            and not (getattr(st, "st_file_attributes", 0) & 1024)
            and (stat.S_ISDIR(st.st_mode) if isdir else stat.S_ISREG(st.st_mode) and st.st_nlink == 1),
            "Check ordinary local file or directory: " + p.name)
    return p


def local(p):
    p.mkdir(exist_ok=True)
    return plain(p, True)


def read(p, limit=8*1024**2):
    with plain(p).open("rb") as f:
        b = f.read(limit+1)
    require(len(b) <= limit, "Unexpected file size " + p.name)
    return b


def put(p, x):
    with p.open("xb") as f:
        f.write(encode(x).encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())


def csvfile(p, rows, fields):
    with p.open("x", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: ("" if v is None else v) for k,v in row.items()})


def verify(base):
    # Check the local implementation before importing it or resuming a campaign.
    core = ['Run.cmd', 'Run.py', 'endpoint.py', 'event.py', 'forecast.py', 'fusion.py', 'guard.py', 'indicators.py', 'journal.py', 'measures.py', 'results.py', 'services.py', 'trial.py']
    supplement = set(['Audit.cmd', 'Check.cmd', 'Checks', 'Extra.cmd', 'Link.cmd', 'Study.cmd', 'evidence.py'])
    entries = {item.name for item in plain(base, True).iterdir()}
    require(entries - {"__pycache__", "desktop.ini"} == set(core), "Unexpected Part 1 folder contents")
    require(all((HERE / n).is_file() for n in supplement - {"Checks"}), "Incomplete Part 2 folder")
    plain(HERE / "Checks", True)
    hashes = {name: sha256(read(base / name).replace(b"\r\n", b"\n")).hexdigest() for name in core}
    require(sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest() == PIN,
            "Part 1 implementation differs from the expected release")


def bind(base):
    verify(base)
    sys.path.insert(0,str(base))
    global endpoint, forecast, trial, guard, services, fusion, results, event, indicators
    import endpoint, forecast, trial, guard, services, fusion, results, event, indicators
    for name in ("endpoint","forecast","trial","guard","services","fusion","results","event","indicators"):
        require(Path(sys.modules[name].__file__).resolve()==base/(name+".py"),"Module conflict "+name)
    require(endpoint.DIGEST==BUNDLED[PureWindowsPath(endpoint.MODEL).name], "Unexpected forest")


def check_assets(folder):
    # Compare exact file bytes and report the earlier deployment separately.
    assets = {}
    for name, expected in BUNDLED.items():
        path = folder / name
        if not path.is_file():
            assets[name] = "missing"
            continue
        actual = sha256(read(path)).hexdigest()
        if actual == expected:
            assets[name] = "matched"
        elif name == "predict_one.py" and actual == ORIGINAL_PREDICTOR:
            assets[name] = "original deployment"
        else:
            assets[name] = "different"
    return assets


def study_directories():
    # Read Part 1 records and write supplementary results in separate folders.
    results = local(local(STAGING) / "Results")
    return results / BASE.name, local(results / HERE.name)


def setup():
    import ctypes
    require(sys.platform=="win32" and socket.gethostname().split(".")[0].lower()=="edr-endpoint",
            "Use EDR-ENDPOINT only.")
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:2]==(3,12)
            and sys.maxsize>2**32 and ctypes.windll.shell32.IsUserAnAdmin(),
            "Use the supplied launcher in elevated 64-bit Windows PowerShell with the laboratory Python environment.")
    require(Path(sys.executable)==Path(r"C:\EDR_LAB\Inference\.venv\Scripts\python.exe"),
            "Unexpected laboratory Python executable.")
    bind(BASE)
    global ROOT, OUT, META
    import psutil
    ROOT, OUT = study_directories()
    if ROOT.exists():
        plain(ROOT,True)
    assets = check_assets(endpoint.MODEL.parent)
    require(assets[endpoint.MODEL.name]=="matched","Forest differs from the original. Do not substitute or fit another model.")
    META=dict(utc=utc(),release=PIN,extension=sha256(read(HERE/"evidence.py")).hexdigest(),
              python=sys.version.split()[0],psutil=psutil.__version__,boot=psutil.boot_time(),
              windows=sys.getwindowsversion().build,assets=assets,vm="EDR-ENDPOINT")
    print("[FILES] Part 1 verified (13 files). Repository file matches:",list(assets.values()).count("matched"),"/5")
    for k,v in assets.items():
        if v!="matched":print("[REVIEW]",k,v)
    print("[OUTPUT]", OUT,flush=True)
    return endpoint.load_model()


@contextmanager
def lock(path, create):
    import msvcrt
    if path.exists(): plain(path)
    elif not create:raise ValueError("No Part 1 session to inspect.")
    with path.open("a+b" if create else "r+b") as f:
        f.seek(0)
        try:
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        except OSError as exc:
            raise ValueError("Close the monitor and any other study console first.") from exc
        yield


def destination(parent, prefix):
    folder=parent/(prefix+"-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8])
    folder.mkdir()
    return plain(folder,True)


def original(phase):
    require(phase=="check" or phase in PHASES,"Unknown phase")
    verify(BASE)
    return [sys.executable,"-I","-B",str(BASE/"Run.py"),phase]


def start_check():
    t=time.perf_counter()
    code=subprocess.run(original("check"),cwd=BASE).returncode
    result=dict(meta=META,local_exit=code,check_seconds=time.perf_counter()-t,
                campaign_exists=(ROOT/"Study.sqlite").exists())
    put(destination(OUT,"Check")/"Check.json",result)
    require(code==0,"Local source check failed. Preserve the message above.")
    print("[LOCAL] Endpoint check passed. Remote evidence and B have not been tested.")
    if result["campaign_exists"]:
        print("[EXISTING] Preserve this campaign. Do not initialise a replacement.")


def link_check(forest):
    import psutil
    ips=[a.address for values in psutil.net_if_addrs().values() for a in values if a.family==socket.AF_INET]
    require("10.50.0.30" in ips,"Restore the documented isolated guest network.")
    require(not (ROOT/"Study.sqlite").exists(),"The trace belongs before a new campaign. Use Audit for a completed run.")
    target=destination(OUT,"Link")
    r=dict(meta=META,scope="pre-study only",linked=False)
    put(target/"Start.json",r)
    print("[LINK] Allow about a minute. This does not train either model.",flush=True)
    try:
        # Draw service state before this window to keep the reader launches outside it.
        left=time.time()
        g=services._collect()
        right=time.time()
        r["endpoint_services"]=services._agents()
        r["guests"]=g
        r["clock_bounds_s"]={}
        for name,guest in [("mgmt",g),("sensor",g.get("sensor",{}))]:
            if isinstance(guest.get("guest_unix_s"),(int,float)):
                stamp=guest["guest_unix_s"]
                r["clock_bounds_s"][name]=[stamp-right,stamp-left]
        folder=trial.new_folder()
        token=folder.name
        r["token"]=token
        with (folder/"proof.bin").open("xb") as f:f.write(event.payload(token,0))
        start=time.time()
        t=time.perf_counter()
        trial.until(t+3)
        names,_,end=trial.workload(folder,0,0,True)
        r["connection"]=fusion.connection(True)
        require(end<t+30,"Link workload too slow.")
        trial.until(t+32)
        sample=endpoint.observe(start,start+30)
        require(abs(time.time()-start-(time.perf_counter()-t))<=.25,"Clock discontinuity.")
        x=sample["x"]
        hits=len(set(names)&set(sample["object_groups"].get(token,[])))
        call=trial.score(x,forest,None,{},sample["exact_indicator_prediction"])
        call["valid"]=hits==len(names)
        r.update(local=call,expected=len(names),matched=hits,records=sample["records"],
                 snapshots=sample["snapshot_times"])
        trial.until(t+36)
        fusion.join(call,start,token,r["connection"].get("port"))
        cov=call["remote"]["coverage"]
        r["forensic"]=fusion.forensic([dict(id="link",block="link",forecast_valid=True,
              prior_interruptions=0,token=token,changed=0)],"link")
        checks=dict(local_files=call["valid"],literal=call["exact"]==1,
                    connected=r["connection"]["status"]=="connected",
                    both_sources=call["central_complete"],
                    sensor_to_index=cov.get("same_indexed_syn") is True,
                    file_at_index=(cov.get("wazuh",{}).get("files") or 0)>0,
                    local_digest=r["forensic"]["status"]=="match")
        r.update(checks=checks,linked=all(checks.values()))
        for k,v in checks.items():print("[YES]" if v else "[GAP]",k)
    except Exception as exc:
        r["error_type"]=type(exc).__name__
        raise
    finally:
        put(target/"Link.json",r)
        print("[RECORD]",target)
    require(r["linked"],"One or more paths unconfirmed. See Link.json. Do not claim full integration.")
    print("[LINK] One pre-study trace linked. Check clocks. B was not involved.")


class Watch:
    def __init__(self, work, attempts):
        self.work,self.attempts=work,attempts
        self.oldw=self.names(work)
        self.olda=self.names(attempts)
        self.objects={}
        self.receipts={}
        self.watching=set()
        self.pending=set()

    @staticmethod
    def names(parent):
        if not parent.exists():return set()
        plain(parent,True)
        return {p.name for p in parent.iterdir() if ID.fullmatch(p.name)}

    def tick(self):
        for name in self.names(self.work)-self.oldw:
            self.oldw.add(name)
            self.watching.add(name)
        for name in self.names(self.attempts)-self.olda:
            self.olda.add(name)
            self.pending.add(name)
        for name in list(self.pending):
            p=self.attempts/name/"decision.json"
            if not p.exists():continue
            try:
                raw=read(p,65536)
                # Keep the first observation and require the exact final digest to confirm a write.
                if raw:
                    h=sha256(raw).hexdigest()
                    self.receipts.setdefault(name,{}).setdefault(h,time.perf_counter())
                    if raw.endswith(b"}"):self.pending.discard(name)
            except OSError:pass
        for name in list(self.watching):
            p=self.work/name/"proof.bin"
            if name not in self.objects and not p.exists():continue
            item=self.objects.setdefault(name,dict(gap=0,count=0))
            lo=time.perf_counter()
            try:
                b=read(p,256)
                hi=time.perf_counter()
                if not item["count"] and not b:continue
                if item["count"]:
                    item["gap"]=max(item["gap"],hi-item["previous"])
                item.setdefault("start",lo)
                item.update(end=hi,previous=lo,count=item["count"]+1)
                if b==event.payload(name,0) and "first_changed" not in item:
                    item["last_unchanged"]=lo
                elif b==event.payload(name,1) and "last_unchanged" in item:
                    item.setdefault("first_changed",hi)
                else:item["error"]="unexpected state"
            except (OSError,ValueError):
                item["error"]="unavailable read"
            if item.get("error") or lo-item.get("start",lo)>72:
                self.watching.discard(name)

    def close(self):
        return dict(objects=self.objects,receipts=self.receipts)


def corroborate(row,marks):
    seen=marks["objects"].get(row["token"],{})
    receipt=marks["receipts"].get(row["attempt"],{}).get(row["decision_hash"])
    if not seen or receipt is None:return "absent",None
    if (seen.get("error") or seen["gap"]>1 or seen["start"]>row["start"]+2
            or seen["end"]<row["commit"][1]+30 or receipt<row["commit"][0]):
        return "coverage_gap",None
    changed="first_changed" in seen
    if changed!=bool(row["changed"]):return "disagrees",None
    if not changed:
        end=row["commit"][1]+30
        return ("unchanged",None) if seen["last_unchanged"]>=end and receipt<end else ("late",None)
    lo=seen["last_unchanged"]
    hi=seen["first_changed"]
    writer=row["writer"]
    if lo>writer["end"] or hi<writer["begin"]:return "writer_gap",None
    margin=lo-max(receipt,row["commit"][1])
    if not (margin>0 and hi-row["commit"][0]<=30):return "late",None
    return "changed",margin


def stages(config):
    order=[]
    for phase in PHASES[:-1]:
        order.append("guests-"+phase)
        order.extend(r["id"] for r in config["plan"] if r["block"]==phase)
        order.append("digest-"+phase)
        if phase in ("train","select"):order.append("fit" if phase=="train" else "freeze")
        order.append("end-"+phase)
    order+=["guests-measure","cost-1-0","cost-1-1","cost-2-1","cost-2-0",
            "cost-3-0","cost-3-1","resources","response","scale"]
    return order+[r["id"] for r in config["guard"]]+["finish"]


def load_book(root,forest,allow_partial=False):
    filename=plain(root/"Study.sqlite")
    plain(root/"Attempts",True)
    with closing(sqlite3.connect(filename.as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        require(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)],"SQLite integrity check failed")
        [(raw,chain)]=db.execute("SELECT config,hash FROM setup WHERE id=1")
        conf=json.loads(raw)
        require(ID.fullmatch(conf["id"]) and digest(conf)==chain and conf["release"]==PIN
                and conf["plan"]==forecast.schedule(conf["seed"]) and conf["guard"]==guard.plan(conf["seed"]),
                "Campaign release or schedule mismatch")
        attempts=list(db.execute("SELECT token,stage,state FROM attempts"))
        ledger=list(db.execute("SELECT step,stage,token,data,hash FROM ledger ORDER BY step"))
    order=stages(conf)
    require(len(ledger)<=len(order),"Extra ledger records")
    states={}
    prior=Counter()
    for token,name,status in attempts:
        require(ID.fullmatch(token) and name in order and status in ("complete","interrupted","open"),
                "Attempt status or identity invalid")
        states[token]=(name,status)
        if status=="interrupted":prior[name]+=1
        if status=="open":require(allow_partial,"An open attempt requires Part 1 recovery")
    require(sum(s=="complete" for _,s in states.values())==len(ledger),"Completion count mismatch")
    done={}
    stamps={}
    plan={r["id"]:r for r in conf["plan"]}
    for index,(step,name,token,data,stamp) in enumerate(ledger):
        row=json.loads(data)
        require(step==index+1 and name==order[index] and row.get("attempt")==token
                and states.get(token)==(name,"complete") and prior[name]==row.get("prior_interruptions")
                and stamp==digest([chain,name,token,row]),"Stage order or hash mismatch at "+order[index])
        chain=stamp
        done[name]=row
        stamps[name]=stamp
        if name in plan:
            q=plan[name]
            require(all(q[k]==row.get(k) for k in ("block","id","marker","probe","variant"))
                    and (row["burst"] is None or row["burst"]==q["burst"]), "Plan mismatch "+name)
            require(not row["valid"] or (row.get("commit") and row["expected"]==row["matched"]
                    ==((12,40),(40,72))[row["burst"]][row["variant"]]),"Incomplete valid episode "+name)
            if row["forecast_valid"]:
                # Reconstruct the label from recorded bounds, never from the planned effect.
                copy=dict(row,forecast_valid=False,changed=None,low=None,high=None,
                          dispatch_low=None,dispatch_high=None)
                trial.confirm(copy,row["witness"],row["writer"],row["start"])
                require(copy["forecast_valid"] and all(copy.get(k)==row.get(k) for k in
                        ("changed","low","high","dispatch_low","dispatch_high")),"Witness mismatch "+name)
        if name.startswith("guard-") and row["valid"]:
            req=next(a for a in conf["guard"] if a["id"]==name)
            require(row["assignment"]==req and row["id"]==name and done["freeze"]["qualified"],
                    "Guard assignment mismatch")
            cp=dict(row)
            guard._verify(cp,row["witness"],row["writer"],row["start"],req)
            require(cp["outcome"]==row["outcome"],"Guard outcome mismatch")
        if row.get("decision_hash") or row.get("commit"):
            path=plain(root/"Attempts"/token,True)/"decision.json"
            raw=read(path,65536)
            require(sha256(raw).hexdigest()==row.get("decision_hash"),"Changed decision "+name)
            if row.get("commit"):
                require(ID.fullmatch(row["token"]) and row["commit"][0]<=row["commit"][1],
                        "Invalid timing or object token "+name)
                predicted=trial.score(row["x"],forest,done.get("fit",{}).get("model"),
                                      done.get("freeze",{}),row.get("exact"))
                expected=dict(predicted,x=row["x"],lower=row["commit"][0],token=row["token"])
                require(json.loads(raw)==expected and all(row.get(k)==v for k,v in predicted.items()),
                        "Decision and numeric replay disagree at "+name)
                if name in plan:
                    require(row["exact"]==int(row["exact_indicator_hit_count"]>0),
                            "Indicator count mismatch "+name)
        if name=="freeze":
            # Recheck the existing threshold grid. No fitting and no use of later rows.
            chosen=forecast.select([v for k,v in done.items() if k in plan],done["fit"]["model"])
            require(all(row.get(k)==v for k,v in chosen.items()),"Threshold selection mismatch")
    if not allow_partial:require("finish" in done,"Primary campaign incomplete. Do not mix in extra tasks.")
    rows=[done[k] for k in plan if k in done]
    require(len({r["token"] for r in rows})==len(rows),"Reused object token")
    identity=dict(campaign=conf["id"],release=PIN,detector=endpoint.DIGEST,
                  plan=digest(conf["plan"]),chain=chain)
    return dict(identity=identity,rows=rows,done=done,stamps=stamps,attempts=len(attempts))


def read_session(forest,partial=False):
    with lock(ROOT/"Session.lock",False):
        return load_book(ROOT,forest,partial)


def phase_end(phase):
    return "finish" if phase=="measure" else "end-"+phase


def seal(book,phase):
    return dict(campaign=book["identity"]["campaign"],plan=book["identity"]["plan"],
                end=book["stamps"][phase_end(phase)],release=PIN,
                extension=META["extension"])


def check_seals(folder,book):
    known=[]
    for phase in PHASES:
        path=folder/(phase+".json")
        if not path.exists():break
        expected=seal(book,phase)
        require(json.loads(read(path))["seal"]==expected,"Earlier phase stamp differs. Preserve both copies.")
        known.append(phase)
    return known


def execute(phase,folder):
    watch=Watch(event.WORK,ROOT/"Attempts") if phase!="measure" else None
    status=None
    errors=[]
    run=destination(folder,phase)
    put(run/"Start.json",dict(meta=META,phase=phase))
    print("[STAGE]",phase,flush=True)
    child=subprocess.Popen(original(phase),cwd=BASE)
    try:
        while child.poll() is None:
            if watch is not None:
                try:watch.tick()
                except (OSError,ValueError) as err:
                    errors.append(type(err).__name__)
                    watch=None
            time.sleep(.2)
        status=child.returncode
    finally:
        # Allow the controller to finish restoration and journal handling after a console interrupt.
        if child.poll() is None:
            print("[WAIT] Waiting for the original phase to close.",flush=True)
            child.wait()
        log=dict(phase=phase,exit=status,ended=utc(),meta=META,errors=errors,
                 observed=watch.close() if watch else dict(objects={},receipts={}))
        put(run/"Watch.json",log)
    require(status==0,"Phase stopped. Check the saved reports before resuming.")


def study(forest):
    folder=local(OUT/"Study")
    start=folder/"Protocol.json"
    db=ROOT/"Study.sqlite"
    if not start.exists():
        require(not db.exists(),"Existing Part 1 campaign. Use Audit once finished. No backdated observation.")
        put(start,dict(meta=META,phases=PHASES,predeclared=plan_extra(),
                       aim="File change within 30 seconds. Primary and diagnostic blocks separate."))
    saved=json.loads(read(start))
    require(saved["meta"]["extension"]==META["extension"] and saved["predeclared"]==plan_extra(),
            "Use the same supplement for the whole campaign")
    book=None
    if db.exists():
        book=read_session(forest,True)
        known=check_seals(folder,book)
        require([p for p in PHASES if phase_end(p) in book["done"]]==known,
                "Unstamped completed phase. Do not backdate a stamp. Preserve records and review.")
        if "finish" in book["done"]:
            print("[COMPLETE] Already recorded. Rebuilding the supplement only.")
            return audit(forest)
    elif any((folder/(p+".json")).exists() for p in PHASES) or (ROOT/"Attempts").exists():
        raise ValueError("Prior evidence but missing database. Preserve files and investigate.")
    for phase in PHASES:
        if book and phase_end(phase) in book["done"]:continue
        execute(phase,folder)
        book=read_session(forest,True)
        check_seals(folder,book)
        require(phase_end(phase) in book["done"],"Phase not complete")
        put(folder/(phase+".json"),dict(seal=seal(book,phase),utc=utc()))
        if phase=="select":
            print("[FROZEN] B qualified:",book["done"]["freeze"]["qualified"],flush=True)
    audit(forest)


def watches(folder,book):
    marks=dict(objects={},receipts={})
    stamps=check_seals(folder,book) if folder.exists() else []
    if not folder.exists():return marks,stamps
    plain(folder,True)
    for path in sorted(folder.glob("*/Watch.json")):
        row=json.loads(read(path))
        require(row["meta"]["extension"]==META["extension"],"Observer version mismatch")
        for group in marks:
            d=row["observed"][group]
            require(not set(d).intersection(marks[group]),"Duplicate observation " + group)
            marks[group].update(d)
    return marks,stamps


def contrasts(rows, comparator):
    b_only=[r for r in rows if r["b"] and not r[comparator]]
    other=[r for r in rows if r[comparator] and not r["b"]]
    return dict(added_hits=sum(r["changed"] for r in b_only),
                added_false=sum(1-r["changed"] for r in b_only),
                missed_hits=sum(r["changed"] for r in other),
                avoided_false=sum(1-r["changed"] for r in other),
                b_only_ids=results.ids(b_only),comparator_only_ids=results.ids(other))


def matched(rows):
    sets={}
    for name in ("b","a","exact","rule","burst"):
        sets[name]=results.metrics(rows,"changed",lambda r:r[name])
    # Exclude late central alerts from the simulated advance warning.
    for name in ("a_or_b","a_or_literal","a_or_literal_or_b"):
        names=name.split("_or_")
        keys=["exact" if k=="literal" else k for k in names]
        sets[name]=results.metrics(rows,"changed",lambda r:any(r[k] for k in keys))
    return dict(n=len(rows),ids=results.ids(rows),future=sets,
                differences={k:contrasts(rows,k) for k in ("a","exact","rule","burst")})


def inspect_block(rows,n,marks,report):
    details=results.analyse(rows,n)
    require(details==report,"Stock report and recomputed primary comparisons differ")
    current=set(details["a_ids"])
    eligible=set(details["b_ids"])
    first=[r for r in rows if r["id"] in eligible]
    ledger=[]
    good=[]
    for r in rows:
        key=r["id"]
        remote=r.get("remote") or {}
        cov=remote.get("coverage") or {}
        wc=cov.get("wazuh",{})
        sc=cov.get("suricata",{})
        complete=r.get("central_complete") is True
        if complete:
            remote_call=indicators.combine([remote["wazuh_level_%02d_count"%i] for i in range(16)],
                                            remote["suricata_alert_count"])["rule_baseline_prediction"]
            require(wc.get("status")==sc.get("status")=="observed" and remote_call==r.get("central"),
                    "Central source mismatch at "+key)
        if key in eligible:
            witness,lead=corroborate(r,marks)
            if witness in ("changed","unchanged"):good.append(r)
        else:witness,lead="not_eligible",None
        if key in eligible:reason=""
        elif r["prior_interruptions"]:reason="prior_interruption"
        elif not r.get("valid"):reason="local_gap"
        elif not r.get("forecast_valid"):reason="witness_or_timing_gap"
        elif r.get("b") is None:reason="no_B"
        else:reason="review"
        record={k:r.get(k) for k in ("block","id","attempt","token","prior_interruptions","expected","marker",
                 "probe","burst","matched","valid","a","a_score","exact","rule","b","b_score","forecast_valid",
                 "changed","low","high","dispatch_low","dispatch_high","central","central_complete","joined",
                 "joined_complete","records","data_bytes","decision_hash")}
        extra=key in eligible and r.get("joined_complete") and complete
        prior=int(bool(r["a"] or r["exact"] or r["central"])) if extra else None
        record.update(current_pair=key in current,future_pair=key in eligible,future_exclusion=reason,
                      existing_union=prior,extra_B=int(bool(r["b"] and not prior)) if extra else None,
                      connection=(r.get("connection") or {}).get("status"),wazuh=wc.get("status"),
                      suricata=sc.get("status"),file_links=wc.get("files"),
                      forwarded_syn=cov.get("same_indexed_syn"),read_seconds=remote.get("read_seconds"),
                      local_dispatch=r.get("local_dispatch") is not None,
                      supplement=r.get("supplement") is not None,second_process=witness,
                      second_min_lead_s=lead)
        ledger.append(record)
    # Use the current detector as a forecast comparator at the shared decision time.
    slips=[r for r in first if r["b"] and r["changed"] and results.lead(r,"dispatch_")]
    net=sum(r["changed"]==r["b"] for r in first)-sum(r["changed"]==r["a"] for r in first)
    lost=n-len(first)
    common=[r for r in first if r.get("joined_complete") and r.get("central_complete")]
    ordinary=[r for r in common if not r["burst"] and not r["changed"]]
    def flags(seq):
        return dict(n=len(seq),ids=results.ids(seq),
             original_alerts=sum(bool(r["a"] or r["exact"] or r["central"]) for r in seq),
             A=sum(r["a"] for r in seq),B=sum(r["b"] for r in seq),
             A_or_B=sum(bool(r["a"] or r["b"]) for r in seq),literal=sum(r["exact"] for r in seq),
             central=sum(r["central"] for r in seq),full=sum(r["joined"] for r in seq),
             B_alone=sum(r["b"] and not (r["a"] or r["exact"] or r["central"]) for r in seq),
             central_alone=sum(r["central"] and not (r["a"] or r["exact"] or r["b"]) for r in seq))
    # Count each window with any alert once when measuring warning burden.
    for x in (common,ordinary):
        require(all(r["joined"]==int(any(r[k] for k in ("a","exact","b","central"))) for r in x),
                "Joined union inconsistent")
    # Keep a staged coverage count, including negative evidence and failures.
    linked=[r for r in ledger if r["current_pair"] and r["probe"]]
    connected=[r for r in linked if r["connection"]=="connected"]
    route=dict(assigned_in_local_pairs=len(linked),connected=len(connected),
          assessable_forwarding=sum(r["forwarded_syn"] is not None for r in connected),
          linked_forwarding=sum(r["forwarded_syn"] is True for r in connected),
          file_check_available=sum(r["current_pair"] and r["wazuh"]=="observed" for r in ledger),
          indexed_file_seen=sum(r["current_pair"] and r["wazuh"]=="observed" and (r["file_links"] or 0)>0 for r in ledger))
    return dict(route=route,all_matched=matched(first),corroborated=matched(good),
                coverage=Counter(r["second_process"] for r in ledger),
                on_time_console_for_hits=results.ids(slips),planned=n,unassessed=lost,
                difference_bounds_vs_A=[(net-lost)/n,(net+lost)/n],
                all_sources=flags(common),ordinary_unchanged=flags(ordinary),
                diagnostics={key:matched([r for r in first if fn(r)]) for key,fn in {
                    "shared_40":lambda r:r["expected"]==40,
                    "no_marker":lambda r:not r["marker"],"no_probe":lambda r:not r["probe"],
                    "neither_cue":lambda r:not r["marker"] and not r["probe"]}.items()}),ledger


def audit(forest):
    with lock(ROOT/"Session.lock",False):
        book=load_book(ROOT,forest)
        report=json.loads(read(plain(ROOT/"Reports",True)/"Analysis.json",32*1024**2))
    return export(book,report,OUT,ROOT)


def export(book,report,output,root):
    require(report["schema"]=="EDR-Lab-Analysis-1" and report["identity"]==book["identity"]
            and report["assignments"]==book["rows"] and report["all_recorded"] is True,
            "Stale Analysis.json or mixed campaigns.")
    done=book["done"]
    for field,key in [("fit","fit"),("selection","freeze"),("scale","scale"),
                      ("resources","resources"),("response","response")]:
        require(report["evidence"][field]==done[key],"Mismatched "+field)
    require(report["evidence"]["guard"]==guard.summary([v for k,v in done.items() if k.startswith("guard-")]),
            "Guard mismatch")
    marks,stamps=watches(output/"Study",book)
    q=done["freeze"]
    summary=dict(meta=META,identity=book["identity"],stamped=stamps,
                 threshold=q["cutoff"],qualified=q["qualified"],blocks={})
    allrows=[]
    lines=["Private supplementary analysis | "+book["identity"]["campaign"],
           "Use with Reports/Results.txt and Analysis.json. No historical outcomes included.",
           "Threshold qualification: "+str(q["qualified"])+". "+q["reason"],
           "Earlier phase stamps found: "+str(len(stamps))+"/5.",
           "No participant receipt, comprehension or harmful event has been established."]
    if not q["qualified"]:lines.append("B unavailable or exploratory. No confirmed forecasting conclusion.")
    for phase,count in [("test",24),("diagnostic",16)]:
        rows=[r for r in book["rows"] if r["block"]==phase]
        result,records=inspect_block(rows,count,marks,report["comparisons"][phase])
        for r in records:r["campaign"]=book["identity"]["campaign"]
        summary["blocks"][phase]=result
        allrows+=records
        c=result["all_matched"]
        d=c["differences"]["a"]
        lines+=["",phase.upper()+" | Separate analysis",
                f"Matched current decisions {sum(t['current_pair'] for t in records)}/{count}. See primary paired and by_expected tables.",
                f"Future outcome pairs {c['n']}/{count}. Second-process confirmation {result['corroborated']['n']}/{c['n']}.",
                "Future prediction comparison. TP / FP / TN / FN"]
        for k,m in c["future"].items():
            lines.append(k+"   "+ " / ".join(str(m[x]) for x in ("tp","fp","tn","fn")))
        lines+=["a = A treated as a warning. burst = task cue only. Neither implies a delivered future warning.",
            f"B vs A: {d['added_hits']} extra hits, {d['added_false']} extra false warnings, {d['missed_hits']} lost hits, {d['avoided_false']} avoided false warnings.",
            "Worst / best B minus A correctness if all missing pairs favour one arm: "+str(result["difference_bounds_vs_A"]),
            "Coverage sensitivity only. These are not confidence limits.",
            "A-or-B and other unions at decision time are hypothetical controls, not user notifications.",
            "Ordinary unchanged, all sources present: "+encode(result["ordinary_unchanged"]),
            "Console dispatch in time for B true positives: "+str(len(result["on_time_console_for_hits"])),
            "Second-process reading: "+encode(result["coverage"]),
            "Source path counts within matched pairs: "+encode(result["route"])]
    if not stamps:lines.append("Original-only campaign. No retrospective observer evidence.")
    if any(r["second_process"]=="disagrees" for r in allrows):
        lines.append("REVIEW REQUIRED. Conflicting file states. Do not infer forecast benefit.")
    lines+=["","Guard exercise: "+report["evidence"]["guard"]["summary"],
            "Index exercise: "+done["scale"]["summary"],
            "Service and investigation checks: see Analysis.json > evidence > services and forensic.",
            "Interpret missing links separately. A forwarded alarm is one event. An observed action may have other causes."]
    folder=destination(output,"Audit")
    put(folder/"Comparisons.json",summary)
    csvfile(folder/"Evidence.csv",allrows,["campaign"]+[k for k in allrows[0] if k!="campaign"])
    (folder/"Readout.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    print("[AUDIT]",folder,flush=True)
    if any(r["second_process"]=="disagrees" for r in allrows):
        print("[REVIEW] Second-process conflict. Withhold claims of a forecast benefit.")
    return book


def plan_extra():
    plan=[]
    for repeat,order in enumerate(("PAXB","ABPX","BXAP","XPBA"),1):
        for task in ("idle","notes","archive"):
            for arm in order:
                plan.append(dict(id=f"s{len(plan)+1:02}",task=task,arm=arm,repeat=repeat))
    # Short unfamiliar ordinary workloads are kept apart from the cost comparison.
    for task,count in (("basket",16),("album",48),("budget",20),("album",16),("budget",60),("basket",48)):
        plan.append(dict(id=f"s{len(plan)+1:02}",task=task,arm="home",repeat=0,count=count))
    return plan


def generated(folder,task,count):
    import io
    import struct
    import zipfile
    if task=="idle":return [],0
    payloads=[]
    if task=="archive":
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w",zipfile.ZIP_DEFLATED) as z:
            for i in range(count):
                info=zipfile.ZipInfo(f"note-{i}.txt")
                info.compress_type=zipfile.ZIP_DEFLATED
                z.writestr(info,("Sample note %d\n"%i).encode()*128)
        payloads=[data.getvalue()]
        with zipfile.ZipFile(io.BytesIO(payloads[0])) as z:
            payloads.extend(z.read(n) for n in z.namelist())
    else:
        for i in range(count):
            if task=="notes":b=("Draft %d\n"%i).encode()*96
            elif task=="basket":b=encode(dict(basket=i,items=[dict(product=k,units=1+k%3) for k in range(i+3)])).encode()
            elif task=="budget":
                b=("month,item,cents\n"+"".join(f"{i%12+1},{j},{(i+1)*(j+4)}\n" for j in range(120))).encode()
            elif task=="album":
                pixels=bytes([i%255,152,92])*(128*128)
                b=struct.pack("<2sIHHIIiiHHIIiiII",b"BM",54+len(pixels),0,0,54,40,128,128,1,24,
                              0,len(pixels),2835,2835,0,0)+pixels
            else:raise ValueError("Unknown generated task")
            payloads.append(b)
    names=[]
    for i,b in enumerate(payloads):
        name=f"item{i:03}.dat"
        with (folder/name).open("xb") as f:f.write(b)
        names.append(name)
    for name,b in zip(names,payloads):
        require(read(folder/name)==b,"Synthetic task verification failed")
    return names,sum(map(len,payloads))


def counters(ps,process):
    c=ps.cpu_times()
    p=process.cpu_times()
    io=process.io_counters()
    return dict(system=[c.user,c.system,c.idle],cpu=p.user+p.system,
                rss=process.memory_info().rss,read_bytes=io.read_bytes,write_bytes=io.write_bytes)


def sample_slot(q,forest,model,selection):
    import psutil
    arm=q["arm"]
    row=dict(q,utc=utc(),valid=False)
    try:
        process=psutil.Process()
        folder=trial.new_folder() if q["task"]!="idle" else None
        row["token"]=folder.name if folder else None
        before=counters(psutil,process)
        t=time.perf_counter()
        start=time.time()
        row["epoch"]=start
        trial.until(t+3)
        begin=time.perf_counter()
        names,nbytes=generated(folder,q["task"],q.get("count",24))
        end=time.perf_counter()
        row.update(task_s=end-begin,generated_bytes=nbytes,expected=len(names))
        require(end<t+30,"Task exceeded window")
        trial.until(t+32)
        sample=endpoint.observe(start,start+30)
        require(abs(time.time()-start-(time.perf_counter()-t))<=.25,"Time discontinuity")
        visible=set(sample["object_groups"].get(row["token"],[]))
        row.update(matched=len(visible.intersection(names)),records=sample["records"],
                   data_bytes=sample["data_bytes"],snapshot_times=sample["snapshot_times"])
        require(row["matched"]==len(names),"Missing generated file telemetry")
        x=sample["x"]
        call=dict(a=None,b=None,exact=sample["exact_indicator_prediction"])
        clock=time.perf_counter_ns()
        if arm in ("A","X","home"):
            call["a_score"]=endpoint.score(forest,x)
            call["a"]=int(call["a_score"]>=endpoint.THRESHOLD)
        if arm in ("B","X","home"):
            call["b_score"]=forecast.predict(model,x)
            call["b"]=int(call["b_score"]>=selection["cutoff"])
        row["score_ns"]=time.perf_counter_ns()-clock if arm!="P" else None
        after=counters(psutil,process)
        duration=time.perf_counter()-t
        ticks=[a-b for a,b in zip(after["system"],before["system"])]
        require(32<=duration<=36 and min(ticks)>=0 and sum(ticks)>0
                and all(after[f]>=before[f] for f in ("cpu","read_bytes","write_bytes")),
                "Cost interval or counter gap")
        row.update(x=x,before=before,after=after,seconds=duration,
            guest_cpu_pct=100*sum(ticks[:2])/sum(ticks),process_cpu_s=after["cpu"]-before["cpu"],
            read_bytes=after["read_bytes"]-before["read_bytes"],
            write_bytes=after["write_bytes"]-before["write_bytes"],
            end_rss_bytes=after["rss"],valid=True,**call)
        if arm=="home":
            # Record the combined flag separately from forecast outcomes and primary results.
            trial.until(t+36)
            fusion.join(row,start,row["token"],None)
    except Exception as exc:
        row.update(valid=False,error=type(exc).__name__)
        if isinstance(exc,ValueError):row["detail"]=str(exc)[:155]
    return row


def extra_statistics(slots):
    from statistics import median
    summaries={}
    fields=("guest_cpu_pct","process_cpu_s","read_bytes","write_bytes","end_rss_bytes","seconds","task_s")
    for task in ("idle","notes","archive"):
        complete=[]
        for repeat in range(1,5):
            cells=[r for r in slots if r["task"]==task and r["repeat"]==repeat]
            by_arm={r["arm"]:r for r in cells}
            if len(cells)==4 and set(by_arm)==set("PABX") and all(r["valid"] for r in cells):
                complete.append(by_arm)
        result={"complete_sets":len(complete),"planned":4}
        for a,b in (("A","P"),("B","P"),("X","P"),("X","A"),("X","B")):
            pairs=[dict(repeat=g[a]["repeat"],**{k:g[a][k]-g[b][k] for k in fields}) for g in complete]
            result[a+"_minus_"+b]=dict(pairs=pairs,median={
                k:median(r[k] for r in pairs) if pairs else None for k in fields})
        summaries[task]=result
    good=[r for r in slots if r["arm"]=="home" and r["valid"]]
    all_known=[r for r in good if r.get("joined_complete")]
    summaries["home"]=dict(planned=6,eligible=len(good),ids=results.ids(good),
         a=sum(r["a"] for r in good),b=sum(r["b"] for r in good),
         literal=sum(r["exact"] for r in good),
         a_or_b=sum(bool(r["a"] or r["b"]) for r in good),
         all_known=len(all_known),all_ids=results.ids(all_known),
         full_flags=sum(r["joined"] for r in all_known),
         partial_positives=results.ids(r for r in good if not r.get("joined_complete") and r.get("joined")==1))
    return summaries


def score_replay(book,forest,targets=(1000,10000,100000),budget=60):
    from statistics import median
    source=[r for r in book["rows"] if r["block"]=="test" and r.get("valid")
            and not r["prior_interruptions"] and r.get("b") is not None]
    model=book["done"]["fit"]["model"]
    select=book["done"]["freeze"]
    info=dict(source_rows=len(source),source_ids=results.ids(source),
              distinct_vectors=len({tuple(r["x"]) for r in source}),loads=[])
    if not source:return info
    deadline=time.perf_counter()+budget
    for target in targets:
        lat=[]
        start=time.perf_counter()
        cpu=time.process_time()
        for i in range(target):
            if time.perf_counter()>=deadline:break
            r=source[i%len(source)]
            t=time.perf_counter_ns()
            a=endpoint.score(forest,r["x"])
            b=forecast.predict(model,r["x"])
            lat.append(time.perf_counter_ns()-t)
            require((int(a>=endpoint.THRESHOLD),int(b>=select["cutoff"]))==(r["a"],r["b"]),
                    "A repeated score changed")
        seconds=time.perf_counter()-start
        cpu=time.process_time()-cpu
        n=len(lat)
        info["loads"].append(dict(requested=target,processed=n,complete=n==target,seconds=seconds,
            process_cpu_s=cpu,checked_pairs_s=n/seconds if n and seconds>0 else None,
            median_inference_ns=median(lat) if n else None,
            p95_inference_ns=sorted(lat)[math.ceil(.95*n)-1] if n else None))
    return info


def extra(forest):
    with lock(ROOT/"Session.lock",False):
        book=load_book(ROOT,forest)
        report=json.loads(read(plain(ROOT/"Reports",True)/"Analysis.json",32*1024**2))
        require(report["identity"]==book["identity"] and report["assignments"]==book["rows"],
                "Primary report mismatch. Review the audit before extras.")
        model=book["done"]["fit"]["model"]
        q=book["done"]["freeze"]
        require(q["qualified"] is True and model and q["cutoff"] is not None,
                "No qualified B. Keep the primary report. Do not force a threshold.")
        extra_run(book,forest,model,q)


def extra_run(book,forest,model,q):
    plan=plan_extra()
    run=local(OUT/("Extra-"+book["identity"]["campaign"]))
    start=run/"Plan.json"
    ident=dict(origin=book["identity"],extension=META["extension"],plan=plan)
    if start.exists():
        require(json.loads(read(start))==ident,"Mismatched extra plan or campaign")
    else:
        require(not list(run.iterdir()),"Incomplete extra set without plan")
        put(start,ident)
    previous=digest(ident)
    rows=[]
    for slot in plan:
        name=slot["id"]
        flag=run/(name+"-start.json")
        entry=run/(name+".json")
        if not entry.exists():
            if flag.exists():
                row=dict(slot,valid=False,error="Previous interruption")
            else:
                put(flag,dict(meta=META,slot=slot,previous=previous))
                print("[EXTRA]",name,"of 54",slot["task"],slot["arm"],flush=True)
                row=sample_slot(slot,forest,model,q)
            put(entry,dict(data=row,hash=digest([previous,row])))
        start_data=json.loads(read(flag))
        record=json.loads(read(entry))
        r=record["data"]
        require(start_data["slot"]==slot and start_data["previous"]==previous and
                record["hash"]==digest([previous,r]) and all(r[k]==v for k,v in slot.items()),
                "Changed or out-of-sequence extra slot "+name)
        previous=record["hash"]
        rows.append(r)
        if len(rows)>=3 and not any(v["valid"] for v in rows[-3:]) and not (run/(name+"-pause.json")).exists():
            put(run/(name+"-pause.json"),dict(meta=META))
            raise ValueError("Three consecutive extra gaps. Inspect slot files before resuming.")
    replay=run/"Inference.json"
    if not replay.exists():
        reserved=run/"Replay-start.json"
        if reserved.exists():
            result=dict(status="interrupted")
        else:
            put(reserved,dict(meta=META))
            result=score_replay(book,forest)
        put(replay,result)
    data=json.loads(read(replay))
    summary=dict(analysis=extra_statistics(rows),last=previous,identity=book["identity"],inference=data)
    completed=run/"Summary.json"
    if completed.exists():require(json.loads(read(completed))==summary,"Extra summary mismatch")
    else:put(completed,summary)
    report=destination(OUT,"ExtraReport")
    csvfile(report/"Slots.csv",rows,["id","task","repeat","arm","utc","valid","error","expected","matched",
        "generated_bytes","seconds","task_s","guest_cpu_pct","process_cpu_s","end_rss_bytes","read_bytes",
        "write_bytes","score_ns","a","b","exact","central","joined","joined_complete","data_bytes","records"])
    lines=["Private supplementary measurements | "+book["identity"]["campaign"],
           "X = A+B. P = capture and fixed literal check. All models resident.",
           "Guest CPU in percentage points, process CPU in seconds, memory in bytes."]
    for name in ("idle","notes","archive"):
        part=summary["analysis"][name]
        lines.append(name+" | complete sets "+str(part["complete_sets"])+"/4")
        for arm in ("A","B","X"):
            lines.append(arm+" minus P median differences: "+encode(part[arm+"_minus_P"]["median"]))
    lines+=["Six synthetic tasks, flag counts only. No forecast outcome, household rate or comprehension measure.",
            encode(summary["analysis"]["home"]),"Repeated local score pairs, not live input:",encode(data),
            "Raw records and full summary in "+run.name]
    (report/"Readout.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    print("[EXTRA RECORDED]",report)


def main():
    commands={"check":lambda _:start_check(),"link":link_check,"study":study,"audit":audit,"extra":extra}
    require(len(sys.argv)==2 and sys.argv[1] in commands,"Choose one supplied launcher")
    forest=setup()
    with lock(OUT/"Session.lock",True):
        commands[sys.argv[1]](forest)


if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:
        print("[PAUSED] Keep evidence. Allow the current child to finish closing.")
        sys.exit(130)
    except Exception as error:
        print("[HOLD]",type(error).__name__,str(error)[:275])
        sys.exit(1)
