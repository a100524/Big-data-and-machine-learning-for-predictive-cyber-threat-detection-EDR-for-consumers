import json
from pathlib import Path
import tempfile
import subprocess
import sys
import time
import hashlib
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

FOLDER=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(FOLDER))
import evidence as e
e.bind(e.BASE)
import event,trial,services,fusion,endpoint
run=subprocess.Popen


def child(command,**kwargs):
    # Execute the existing synthetic writer only in a sealed temporary tree.
    code=("import sys,json;sys.path.insert(0,"+repr(str(e.BASE))+");import event;"
          "from pathlib import Path;event.WORK=Path("+repr(str(event.WORK))+");"
          "r=json.loads(input());r.pop('controller');print(json.dumps(event.perform(**r)))")
    return run([sys.executable,"-I","-B","-c",code],**kwargs)


def sensor(*args):
    return dict(wazuh=[],suricata=[dict(event_type="alert")],
       coverage=dict(wazuh=dict(status="observed"),suricata=dict(status="observed")))


def synthetic(start,end):
    groups={p.name:[q.name for q in p.glob("*.dat")] for p in event.WORK.iterdir()}
    return dict(x=[0]*8+[40,0,0,0],object_groups=groups,objects=[],records=42,data_bytes=3000,
        exact_indicator_prediction=1,exact_indicator_hit_count=1)


def action(effect,root):
    # Both cases have exactly 40 generated files. Neither makes a connection.
    item=dict(id="fixture",block="test",burst=effect,effect=effect,marker=True,variant=1-effect,
              offset=(43,58)[effect])
    path=root/("Attempts/"+str(effect)*32)
    path.mkdir()
    m=dict(centre=[0]*12,spread=[1]*12,weights=[2.]+[0]*12)
    r=trial.collect(item,path,[[.1]],m,dict(qualified=True,cutoff=.5))
    r.update(attempt=path.name,decision_hash=hashlib.sha256((path/"decision.json").read_bytes()).hexdigest())
    if not (r["valid"] and r["forecast_valid"] and r["changed"]==effect and r["joined_complete"]):
        raise AssertionError("Synthetic event did not reach expected state: "+r["reason"])
    e.put(root/("row"+str(effect)),r)


def driver(root):
    event.WORK=root/"work"
    event.WORK.mkdir()
    (root/"Attempts").mkdir()
    with patch.object(subprocess,"Popen",child),patch.object(endpoint,"observe",synthetic),patch.object(services,"window",sensor),patch.object(fusion,"connection",lambda _:dict(status="not_assigned")):
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(action,n,root) for n in (0,1)]
            for j in jobs:j.result()


if __name__=="__main__":
    if len(sys.argv)==2:
        # Only the parent below creates a fresh fixture root and matching marker.
        path=Path(sys.argv[1]).resolve()
        if path.parent!=Path(tempfile.gettempdir()).resolve() or not path.name.startswith("edr-lab-fixture-") or list(path.iterdir()):
            raise SystemExit("Require empty temporary test directory")
        driver(path)
    else:
        with tempfile.TemporaryDirectory(prefix="edr-lab-fixture-") as name:
            root=Path(name).resolve()
            watcher=e.Watch(root/"work",root/"Attempts")
            proc=run([sys.executable,"-I","-B",str(Path(__file__).resolve()),str(root)])
            while proc.poll() is None:
                watcher.tick()
                time.sleep(.2)
            if proc.returncode:raise SystemExit(proc.returncode)
            for effect in (0,1):
                r=json.loads((root/("row"+str(effect))).read_bytes())
                status,lead=e.corroborate(r,watcher.close())
                if status!=("unchanged","changed")[effect]:raise AssertionError(status)
                print("Verified synthetic observer state",status)
            print("PASS 2 isolated software fixtures. No endpoint measurements.")
