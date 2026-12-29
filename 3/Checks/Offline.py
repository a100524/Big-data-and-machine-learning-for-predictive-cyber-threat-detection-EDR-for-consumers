from pathlib import Path
import contextlib
from unittest.mock import patch
import unittest
import io
import csv
import json
import hashlib
import shutil
import sqlite3
import tempfile
import sys
import os
import itertools
from types import SimpleNamespace
import copy
import time

PACKAGE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PACKAGE))
import evidence as e
e.bind(e.BASE)
import Run,endpoint,forecast,journal,measures,services,trial,fusion,guard,results,event,indicators
for mod in (endpoint,forecast,journal,measures,services,trial,fusion,guard,results,event,indicators):
    setattr(Run,mod.__name__,mod)
TREES=[[(8,45,1,2),.12,.8]]
MODEL=dict(centre=[0]*12,spread=[10]*12,n=24,weights=[-3.]+[0]*8+[1.]+[0]*3)
def empty(*args):
    return dict(wazuh=[],suricata=[],coverage=dict(wazuh=dict(status="observed",files=0),
                                                   suricata=dict(status="observed")))
def sample(item,attempt,forest,model,select):
    burst=item["burst"]
    count=((12,40),(40,72))[burst][item["variant"]]
    x=[0]*12
    x[8]=count
    token=hashlib.md5(item["id"].encode()).hexdigest()
    d=trial.score(x,forest,model,select,int(item["marker"]))
    trial.save_new(attempt/"decision.json",dict(d,x=x,lower=32.,token=token))
    r=dict(d,token=token,id=item["id"],marker=item["marker"],probe=item["probe"],
        exact_indicator_hit_count=int(item["marker"]),expected=count,matched=count,start=0.,
        block=item["block"],burst=burst,variant=item["variant"],x=x,valid=True,forecast_valid=False,
        changed=None,commit=[32.,32.1],reason="",data_bytes=892,records=42,
        dispatch=[32.2,32.3] if d["b"] else None,local_dispatch=None,low=None,high=None,
        dispatch_low=None,dispatch_high=None,writer=dict(begin=48.,end=48.04,wrote=item["effect"]),
        witness=dict(start=.02,count=650,end=65.,gap=.2,last_unchanged=64.7))
    if item["effect"]:r["witness"].update(last_unchanged=47.99,first_changed=48.1)
    trial.confirm(r,r["witness"],r["writer"],0.)
    fusion.join(r,0)
    return r


def slot(q,*args):
    return dict(q,valid=True,guest_cpu_pct=1.,process_cpu_s=.1,end_rss_bytes=1,write_bytes=0,
          read_bytes=0,task_s=0,seconds=32.,a=0,b=1,exact=0,joined_complete=True,joined=1)


ORIGINAL_EXECUTE=e.execute
class Suite(unittest.TestCase):
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.temp=Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.root=e.local(self.temp/"stock")
        self.out=e.local(self.temp/"supplement")
        self.stack=stack
        self.patch(e,"META",dict(extension="offline",utc="fixture"))
        self.patch(e,"ROOT",self.root)
        self.patch(e,"OUT",self.out)
        self.patch(event,"WORK",self.temp/"objects")
        self.patch(services,"sample",lambda: {})
        self.patch(services,"window",empty)
        self.patch(Run,"preflight",lambda: TREES)
        self.patch(fusion,"forensic",lambda *a:dict(status="fixture"))
        self.patch(trial,"collect",sample)
        self.patch(forecast,"fit",lambda rows:copy.deepcopy(MODEL))
        self.patch(guard,"exercise",lambda q,*args:dict(id=q["id"],valid=False))
        self.patch(measures,"resource",lambda pair,both,*a:dict(pair=pair,combined=both,
                valid=True,guest_cpu_pct=1.,process_cpu_s=.1,end_rss_bytes=1))
        self.patch(measures,"response",lambda folder:dict(summary="fixture"))
        self.patch(measures,"scale",lambda rows:dict(summary="fixture"))
        self.patch(fusion,"connection",lambda *args: (_ for _ in ()).throw(AssertionError("network forbidden")))
        self.patch(services,"_collect",lambda: (_ for _ in ()).throw(AssertionError("guest forbidden")))
        self.patch(e,"lock",lambda path,create:contextlib.nullcontext())
        self.patch(e,"execute",self.run_phase)
        self.patch(journal.secrets,"randbits",lambda n:43)
        self.patch(subprocess_module(),"Popen",forbidden)
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    def patch(self,m,name,v):
        self.stack.enter_context(patch.object(m,name,v))
    def run_phase(self,phase,folder):
        with journal.locked(self.root):
            book=journal.Journal(self.root,e.PIN,phase,phase=="train")
            try:Run.Campaign(book).run(phase)
            finally:book.close()
    def build(self):
        e.study(TREES)
        return e.load_book(self.root,TREES)
    def test_release(self):
        e.verify(e.BASE)
        self.assertEqual(e.BASE, PACKAGE.parent / "Part 1 - Integrated Endpoint Detection and Response Implementation")
        self.assertFalse((PACKAGE / "Run.py").exists())
        self.assertEqual(Run.verify_files(), e.PIN)
        copy=shutil.copytree(e.BASE,self.temp/"copy")
        (copy/"x").touch()
        with self.assertRaises(ValueError):e.verify(copy)
        (copy/"x").unlink()
        (copy/"forecast.py").write_text("wrong")
        with self.assertRaises(ValueError):e.verify(copy)
        for k in ("Audit","Check","Extra","Link","Study"):
            b=(e.HERE/(k+".cmd")).read_bytes()
            self.assertIn(b"-I -B",b)
            self.assertIn(('evidence.py" '+k.lower()+'\r\n').encode(),b)
        with self.assertRaises(ValueError):e.original("run")
    def test_whole_five_phases_and_repeat(self):
        b=self.build()
        self.assertEqual(80,len(b["rows"]))
        self.assertEqual(5,len(e.check_seals(self.out/"Study",b)))
        h=hashlib.sha256((self.root/"Study.sqlite").read_bytes()).digest()
        e.study(TREES)
        self.assertEqual(h,hashlib.sha256((self.root/"Study.sqlite").read_bytes()).digest())
        folders=list(self.out.glob("Audit-*"))
        self.assertEqual(len(folders),2)
        for p in folders:
            data=json.loads((p/"Comparisons.json").read_bytes())
            with (p/"Evidence.csv").open(encoding="utf-8-sig") as f:rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),40)
            for phase,count in [("test",24),("diagnostic",16)]:
                report=data["blocks"][phase]
                self.assertEqual(count,report["all_matched"]["n"])
                self.assertEqual(report["corroborated"]["n"],0)
                self.assertEqual(report["all_matched"]["future"]["burst"]["accuracy"],
                                  .75 if phase=="test" else .50)
                self.assertEqual(1,len({m["n"] for m in report["all_matched"]["future"].values()}))
    def test_no_model(self):
        self.patch(forecast,"fit",lambda rs:None)
        b=self.build()
        self.assertFalse(b["done"]["freeze"]["qualified"])
        with self.assertRaises(ValueError):e.extra(TREES)
        p=next(self.out.glob("Audit-*"))
        self.assertIsNone(json.loads((p/"Comparisons.json").read_bytes())["blocks"]["test"]
                          ["all_matched"]["future"]["a"]["precision"])
    def test_exploratory_model(self):
        self.patch(forecast,"fit",lambda rs:dict(MODEL,weights=[0.]*13))
        b=self.build()
        self.assertEqual(.5,b["done"]["freeze"]["cutoff"])
        with self.assertRaises(ValueError):e.extra(TREES)
    def test_incomplete(self):
        self.run_phase("train",None)
        with self.assertRaises(ValueError):e.audit(TREES)
        with self.assertRaises(ValueError):e.study(TREES)
    def test_original_only(self):
        for p in e.PHASES:self.run_phase(p,None)
        self.assertTrue(e.audit(TREES))
        with self.assertRaises(ValueError):e.study(TREES)
    def test_interruption(self):
        class Stop(Exception):pass
        def fail(q,*args):
            if q["id"]=="test-03":raise Stop()
            return sample(q,*args)
        with patch.object(trial,"collect",fail):
            with self.assertRaises(Stop):e.study(TREES)
        b=self.build()
        self.assertEqual(b["done"]["test-03"]["prior_interruptions"],1)
        p=next(self.out.glob("Audit-*"))
        self.assertEqual(json.loads((p/"Comparisons.json").read_bytes())["blocks"]["test"]["all_matched"]["n"],23)
    def test_mixed_report(self):
        self.build()
        p=self.root/"Reports"/"Analysis.json"
        report=json.loads(p.read_bytes())
        report["identity"]["campaign"]="wrong"
        p.write_text(json.dumps(report))
        with self.assertRaises(ValueError):e.audit(TREES)
    def test_changed_decision(self):
        book=self.build()
        p=self.root/"Attempts"/book["done"]["test-01"]["attempt"]/"decision.json"
        p.write_bytes(b"{}")
        with self.assertRaises(ValueError):e.audit(TREES)
    def test_changed_seal(self):
        self.build()
        (self.out/"Study"/"select.json").write_text('{"seal":{}}')
        with self.assertRaises(ValueError):e.audit(TREES)
    def test_changed_database(self):
        self.build()
        with contextlib.closing(sqlite3.connect(self.root/"Study.sqlite")) as db:
            db.execute("UPDATE ledger SET hash='x' WHERE stage='test-02'")
            db.commit()
        with self.assertRaises(ValueError):e.audit(TREES)
    def test_ledger_consistency(self):
        b=self.build()
        r=b["done"]["test-03"]
        r["x"][8]+=1
        with self.assertRaises(ValueError):
            e.export(b,json.loads((self.root/"Reports"/"Analysis.json").read_bytes()),self.out,self.root)
    def test_second_reader_bounds(self):
        book=self.build()
        for value in (0,1):
            r=next(r for r in book["rows"] if r["block"]=="test" and r["changed"]==value)
            marks=dict(objects={r["token"]:dict(r["witness"])},receipts={r["attempt"]:{r["decision_hash"]:32.5}})
            status,lead=e.corroborate(r,marks)
            self.assertEqual(status,"changed" if value else "unchanged")
            if value:self.assertGreater(lead,0)
            marks["receipts"][r["attempt"]][r["decision_hash"]]=66.
            self.assertEqual(e.corroborate(r,marks)[0],"late")
            marks["objects"][r["token"]]["gap"]=1.1
            self.assertEqual(e.corroborate(r,marks)[0],"coverage_gap")
    def test_observe_real_temp_file(self):
        w=e.Watch(event.WORK,self.temp/"A")
        folder=e.local(e.local(event.WORK)/("a"*32))
        attempt=e.local(e.local(self.temp/"A")/("b"*32))
        p=folder/"proof.bin"
        p.write_bytes(event.payload(folder.name,0))
        w.tick()
        e.put(attempt/"decision.json",{"test":True})
        w.tick()
        p.write_bytes(event.payload(folder.name,1))
        w.tick()
        marks=w.close()
        self.assertEqual(len(marks["receipts"][attempt.name]),1)
        o=marks["objects"][folder.name]
        self.assertGreater(o["first_changed"],o["last_unchanged"])
        p.write_bytes(event.payload(folder.name,0))
        w.tick()
        self.assertIn("error",o)
    def test_source_loss(self):
        missing=dict(wazuh=None,suricata=[dict(event_type="alert")],coverage={})
        self.patch(services,"window",lambda *args:missing)
        self.build()
        data=json.loads((next(self.out.glob("Audit-*"))/"Comparisons.json").read_bytes())["blocks"]["test"]
        self.assertEqual(data["all_matched"]["n"],24)
        self.assertEqual(data["all_sources"]["n"],0)
    def test_contrasts(self):
        rows=[dict(id=str(j),a=a,b=b,changed=y) for j,(a,b,y) in enumerate(itertools.product((0,1),repeat=3))]
        r=e.contrasts(rows,"a")
        for field in ("added_hits","added_false","missed_hits","avoided_false"):self.assertEqual(r[field],1)
        self.assertIsNone(e.matched([])["future"]["b"]["accuracy"])
    def test_schedule(self):
        plan=e.plan_extra()
        self.assertEqual(len(plan),54)
        self.assertEqual(len(set(q["id"] for q in plan)),54)
        for t in ("notes","idle","archive"):
            a=[r["arm"] for r in plan if r["task"]==t]
            self.assertTrue(all(len(set(a[k::4]))==4 for k in range(4)))
            pairs=[(a[i],a[i+1]) for i in range(len(a)-1) if i%4!=3]
            self.assertEqual(len(set(pairs)),12)
    def test_data_tasks(self):
        for k,n in [("notes",24),("idle",0),("archive",25),("album",24),("budget",24),("basket",24)]:
            p=e.local(self.temp/k)
            names,size=e.generated(p,k,24)
            self.assertEqual(n,len(names))
            self.assertEqual(sum(f.stat().st_size for f in p.iterdir()),size)
            if n:
                with self.assertRaises(FileExistsError):e.generated(p,k,24)
    def test_supplement(self):
        b=self.build()
        self.patch(e,"sample_slot",slot)
        self.patch(e,"score_replay",lambda *_:dict(status="fixture"))
        e.extra(TREES)
        d=next(self.out.glob("Extra-*"))
        before=(d/"Summary.json").read_bytes()
        self.patch(e,"sample_slot",forbidden)
        e.extra(TREES)
        self.assertEqual(before,(d/"Summary.json").read_bytes())
        self.assertEqual(json.loads(before)["analysis"]["home"]["full_flags"],6)
        (d/"s01.json").write_text('{"data":{},"hash":""}')
        with self.assertRaises(ValueError):e.extra(TREES)
    def test_resume_failed_slot(self):
        self.build()
        def fail(q,*args):
            if q["id"]=="s07":raise KeyboardInterrupt
            return slot(q,*args)
        with patch.object(e,"sample_slot",fail):
            with self.assertRaises(KeyboardInterrupt):e.extra(TREES)
        self.patch(e,"sample_slot",slot)
        self.patch(e,"score_replay",lambda *_:dict(status="fixture"))
        e.extra(TREES)
        d=next(self.out.glob("Extra-*"))
        self.assertFalse(json.loads((d/"s07.json").read_bytes())["data"]["valid"])
        self.assertEqual(json.loads((d/"Summary.json").read_bytes())["analysis"]["notes"]["complete_sets"],3)
    def test_replay_boundary(self):
        b=self.build()
        self.assertTrue(e.score_replay(b,TREES,(9,39))["loads"][-1]["complete"])
        self.assertFalse(e.score_replay(b,TREES,(12,),0)["loads"][0]["complete"])
    def test_link_stub(self):
        import psutil
        def local_snapshot(*unused):
            p=next(event.WORK.iterdir())
            return dict(x=[0]*12,exact_indicator_prediction=1,object_groups={p.name:[x.name for x in p.iterdir()]},
                        records=15,snapshot_times=[30,60])
        def both(*args):
            return dict(wazuh=[dict(rule=dict(level=7))],suricata=[dict(event_type="alert")],
                   coverage=dict(wazuh=dict(files=1,status="observed"),suricata=dict(status="observed"),same_indexed_syn=True))
        self.patch(endpoint,"observe",local_snapshot)
        self.patch(services,"_agents",lambda:{})
        self.patch(services,"_collect",lambda:{})
        self.patch(services,"window",both)
        self.patch(psutil,"net_if_addrs",lambda:dict(mock=[SimpleNamespace(address="10.50.0.30",family=e.socket.AF_INET)]))
        self.patch(fusion,"connection",lambda _:dict(status="connected",port=32701))
        self.patch(fusion,"forensic",lambda *a:dict(status="match"))
        self.patch(trial,"until",lambda *a:None)
        self.patch(trial.time,"sleep",lambda *a:None)
        e.link_check(TREES)
        record=json.loads((next(self.out.glob("Link-*"))/"Link.json").read_bytes())
        self.assertTrue(record["linked"])
        self.patch(services,"window",empty)
        with self.assertRaises(ValueError):e.link_check(TREES)

    def test_virtual_workload_counter_paths(self):
        # Time and telemetry are stubs. The real task generator writes only here.
        import psutil
        tick=[0.]
        self.patch(e.time,"perf_counter",lambda:tick[0])
        self.patch(e.time,"time",lambda:10000.+tick[0])
        self.patch(trial,"until",lambda at:tick.__setitem__(0,at))
        self.patch(psutil,"Process",lambda:object())
        self.patch(e,"counters",lambda a,b:dict(system=[tick[0],tick[0],tick[0]],
           cpu=0.,rss=11,read_bytes=12,write_bytes=13))
        def local_snapshot(*unused):
            return dict(x=[0]*12,exact_indicator_prediction=0,object_groups={
                d.name:[f.name for f in d.iterdir()] for d in event.WORK.iterdir()},
                records=15,snapshot_times=[30,60],data_bytes=301)
        self.patch(endpoint,"observe",local_snapshot)
        e.local(event.WORK)
        for q in e.plan_extra():
            row=e.sample_slot(q,TREES,MODEL,dict(cutoff=.5,qualified=True))
            self.assertTrue(row["valid"],row)
            self.assertEqual(row["a"] is not None,q["arm"] in ("A","X","home"))
            self.assertEqual(row["b"] is not None,q["arm"] in ("B","X","home"))
            self.assertEqual("joined" in row,q["arm"]=="home")
        self.patch(endpoint,"observe",lambda *a:dict(object_groups={},records=1,
                       snapshot_times=[3,4],data_bytes=50))
        self.assertFalse(e.sample_slot(e.plan_extra()[-1],TREES,MODEL,dict(cutoff=.5))["valid"])
    def test_saved_observer_conflict_and_missing(self):
        b=self.build()
        r=next(i for i in b["rows"] if i["block"]=="test" and i["changed"])
        folder=e.local(self.out/"Study"/"unit")
        seen=dict(r["witness"])
        seen.pop("first_changed")
        mark=dict(objects={r["token"]:seen},receipts={r["attempt"]:{r["decision_hash"]:32.5}})
        e.put(folder/"Watch.json",dict(meta=e.META,observed=mark))
        e.audit(TREES)
        text=' '.join((p/"Readout.txt").read_text(encoding="utf-8") for p in self.out.glob("Audit-*"))
        self.assertIn("REVIEW REQUIRED",text)
    def test_unions(self):
        rows=[dict(id=str(j),a=a,b=b,changed=y,exact=x,rule=a,burst=y)
           for j,(a,b,y,x) in enumerate(itertools.product((0,1),repeat=4))]
        result=e.matched(rows)["future"]
        for k,pos in [("a",8),("a_or_b",12),("a_or_literal",12),("a_or_literal_or_b",14)]:
            self.assertEqual(result[k]["tp"]+result[k]["fp"],pos)
    def test_complete_pairs_only(self):
        rows=[slot(q) for q in e.plan_extra()]
        for r in rows:
            if r["arm"]=="X":r["guest_cpu_pct"]+=r["repeat"]
        rows[0]["valid"]=False
        rows[-1]["joined_complete"]=False
        a=e.extra_statistics(rows)
        self.assertEqual(a["idle"]["X_minus_P"]["median"]["guest_cpu_pct"],3)
        self.assertEqual(a["archive"]["X_minus_P"]["median"]["guest_cpu_pct"],2.5)
        self.assertEqual(a["home"]["all_known"],5)
        self.assertEqual(a["home"]["eligible"],6)
    def test_stage_driver(self):
        class Fake:
            returncode=0
            def poll(self):return 0
        self.patch(subprocess_module(),"Popen",lambda *args,**kw:Fake())
        # Exercise the actual wrapper without starting a child in this fixture.
        driver=ORIGINAL_EXECUTE
        driver("train",self.out)
        item=json.loads(next(self.out.glob("train-*/Watch.json")).read_bytes())
        self.assertEqual(item["exit"],0)
        self.assertEqual(item["observed"]["objects"],{})
    def test_guard_records(self):
        def fake(q,attempt,forest,model,select):
            x=[0]*12
            x[8]=72 if q["burst"] else 12
            token=hashlib.md5(q["id"].encode()).hexdigest()
            d=trial.score(x,forest,model,select,0)
            trial.save_new(attempt/"decision.json",dict(d,x=x,lower=32.,token=token))
            at=q["offset"]
            held=bool(d["b"])
            effect=q["effect"]
            writes=bool(effect and not held)
            row=dict(d,id=q["id"],x=x,assignment=q,token=token,commit=[32.,32.1],start=0.,valid=True,
                gate=dict(begin=at+.01,end=at+.1,held=held,wrote=writes,denied=bool(effect and held)),
                witness=dict(start=.02,count=650,end=65.,gap=.2,last_unchanged=64.7),
                writer=dict(begin=at,end=at+.03,wrote=effect),released=held,release_time=63.,
                hold=[33.,33.1],original_sha256="initial",twin_sha256="new" if writes else "initial",
                held_sha256="initial",restored_sha256="initial")
            if effect:row["witness"].update(last_unchanged=at-.03,first_changed=at+.07)
            guard._verify(row,row["witness"],row["writer"],0.,q)
            return row
        self.patch(guard,"exercise",fake)
        b=self.build()
        g=guard.summary([r for k,r in b["done"].items() if k.startswith("guard-")])
        self.assertEqual(g["eligible"],4)
        self.assertEqual(g["correct_holds"],1)
        self.assertEqual(g["false_holds"],1)
        self.assertEqual(g["misses"],1)
        self.assertEqual(g["correct_passes"],1)
    def test_corrupted_union(self):
        b=self.build()
        rs=[x for x in b["rows"] if x["block"]=="test"]
        r=next(i for i in rs if i["burst"])
        r["joined"]=1-r["joined"]
        with self.assertRaises(ValueError):
            e.inspect_block(rs,24,dict(objects={},receipts={}),results.analyse(rs,24))

def forbidden(*args,**kwargs):raise AssertionError("Unexpected call")
def subprocess_module():return e.subprocess
if __name__=="__main__":unittest.main(verbosity=2)
