import json
import os
from pathlib import Path
import re
import sys
import time

WORK = Path(r"C:\EDR_LAB\LightWork")


def payload(token, state):
    return f"EDR Light / {token} / {state}\n".encode("ascii")


def perform(token, origin, offset, change, wait=time.sleep, alive=lambda: True):
    if not re.fullmatch("[a-f0-9]{32}", token) or offset not in range(43, 59):
        raise ValueError("Invalid generated object or delay.")
    path = WORK / token / "proof.bin"
    due = origin + offset
    remaining = due - time.perf_counter()
    if not 0 < remaining <= 65:
        raise ValueError("Invalid or expired appointment.")
    wait(remaining)
    if not alive() or time.perf_counter() > due + 2:
        raise ValueError("Writer missed its appointment.")
    if path.resolve(strict=True) != path.absolute() or path.stat().st_nlink != 1:
        raise ValueError("Unexpected object identity.")
    with path.open("r+b") as f:
        if not os.path.samestat(path.stat(), os.fstat(f.fileno())) or os.fstat(f.fileno()).st_nlink != 1:
            raise ValueError("Generated file identity changed.")
        if f.read(256) != payload(token, 0):
            raise ValueError("Object changed before action.")
        left = time.perf_counter()
        if not alive():
            raise ValueError("Parent controller closed.")
        if change:
            f.seek(0)
            f.write(payload(token, 1))
            f.flush()
            os.fsync(f.fileno())
        right = time.perf_counter()
    return dict(begin=left, end=right, wrote=int(change))


if __name__ == "__main__":
    # Explicit parent handle prevents a delayed write after the controller exits.
    if sys.platform != "win32" or len(sys.argv) != 1:
        raise SystemExit(2)
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    job = json.loads(sys.stdin.readline())
    parent = kernel.OpenProcess(0x00100000, False, job.pop("controller"))
    if not parent:
        raise SystemExit(3)
    try:
        def running():
            return kernel.WaitForSingleObject(parent, 0) == 258

        def parent_wait(delay):
            if kernel.WaitForSingleObject(parent, int(1000 * delay) + 1) != 258:
                raise SystemExit(4)
        print(json.dumps(perform(**job, wait=parent_wait, alive=running)))
    finally:
        kernel.CloseHandle(parent)
