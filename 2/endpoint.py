from __future__ import annotations

import ctypes as win
import indicators
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import time
from xml.etree import ElementTree

# The order is part of the fitted detector. The watcher and outcome have no slot.
FEATURES = [
    "sysmon_process_create_count",
    "sysmon_unique_process_image_count",
    "sysmon_powershell_process_count",
    "sysmon_cmd_process_count",
    "sysmon_unique_parent_child_pair_count",
    "sysmon_network_connect_count",
    "sysmon_unique_destination_count",
    "sysmon_dns_query_count",
    "sysmon_file_create_count",
    "sysmon_file_delete_count",
    "sysmon_registry_event_count",
    "osquery_process_count_delta",
]
THRESHOLD = 0.36000000000000004
MODEL = Path(r"C:\EDR_LAB\Model\selected-telemetry-model.joblib")
DIGEST = "5ebdb2e57c7d9833c6823d83a2f8b5303bcae1556f504c46a11194e4a6b083d6"
LOG = Path(r"C:\ProgramData\osquery\log\osqueryd.snapshots.log")
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def load_model():
    with MODEL.open("rb") as stream:
        raw = stream.read(343481 + 1)
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError(f"{MODEL} differs from the expected 200-tree model.")

    # Resolve both the named values key and its memo references in the fitted model.
    key = rb"\x95[\x30\x29]\x00{7}(?:\x8c\x06values\x94|h\x91)"
    prefix = re.escape(b"h*)\x81\x94}\x94(h-h0h1K")
    suffix = re.escape(b"K\x01K\x02\x87\x94h3h4h5hRh=\x88h>K\x10ub")
    forest = []
    for frame in re.finditer(key + prefix + b"(.)" + suffix, raw, re.DOTALL):
        count = frame[1][0]
        nodes = frame.start() - 64 * count
        values = frame.end() + 1 + raw[frame.end()]
        tree = []
        for i in range(count):
            left, right, feature, split = struct.unpack_from("<qqqd", raw, nodes + 64 * i)
            negative, positive = struct.unpack_from("<dd", raw, values + 16 * i)
            if abs(negative + positive - 1) > 1e-10 or not 0 <= positive <= 1:
                raise ValueError("Invalid tree class fractions.")
            if left == right == -1:
                tree.append(positive)
            elif i < left < right < count and 0 <= feature < len(FEATURES):
                tree.append((feature, split, left, right))
            else:
                raise ValueError("Invalid tree branch.")
        forest.append(tree)
    if len(forest) != 200:
        raise ValueError("Incomplete tree data.")
    return forest


def score(model, x):
    if len(x) != len(FEATURES) or any(type(v) is not int or abs(v) > 2**24 for v in x):
        raise ValueError("Expected twelve integer features representable in float32.")
    total = 0.0
    for tree in model:
        node = tree[0]
        while isinstance(node, tuple):
            column, split, left, right = node
            node = tree[left if x[column] <= split else right]
        total += node
    return total / len(model)


def _snapshots(raw, start, end):
    samples = {}
    for line in reversed(raw.splitlines()):
        if not line.strip():
            continue
        row = json.loads(line.decode("utf-8-sig"))
        if row.get("name") != "edr_processes":
            continue
        stamp = int(row["unixTime"])
        if start - 35 <= stamp <= end:
            if not isinstance(row.get("snapshot"), list):
                raise ValueError("Expected a complete edr_processes snapshot.")
            count = len(row["snapshot"])
            samples.setdefault(stamp, set()).add((count, len(line)))

    # Missing data cannot be converted into a zero process delta.
    def select(boundary):
        stamp = max((t for t in samples if 0 <= boundary - t <= 35), default=None)
        if stamp is None:
            raise ValueError("Missing or stale 30-second edr_processes snapshot.")
        if len({n for n, length in samples[stamp]}) != 1:
            raise ValueError("Contradictory process counts at one timestamp.")
        count, length = min(samples[stamp])
        return stamp, count, length

    first, last = select(start), select(end)
    if first[0] == last[0]:
        raise ValueError("Both boundaries used a single snapshot.")
    return first, last


def _read_log(start, end):
    with LOG.open("rb") as stream:
        size = stream.seek(0, 2)
        offset = max(0, size - 2**21)
        stream.seek(offset)
        raw = stream.read(size - offset)
    if offset:
        raw = raw.partition(b"\n")[2]
    raw = raw.rpartition(b"\n")[0]
    return _snapshots(raw, start, end)


def _sysmon_running():
    try:
        import psutil
    except ImportError as error:
        raise ValueError("The inference environment needs psutil.") from error
    for service in ("Sysmon64", "Sysmon"):
        try:
            if psutil.win_service_get(service).status() == "running":
                return True
        except (psutil.Error, OSError, AttributeError):
            continue
    return False


def ready():
    end = time.time() - 2
    try:
        _read_log(end - 30, end)
        return _sysmon_running()
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def _xml_rows(start, end):
    api = win.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)
    handle, word, text = win.c_void_p, win.c_uint32, win.c_wchar_p
    out = win.POINTER(word)
    api.EvtQuery.argtypes = [handle, text, text, word]
    api.EvtQuery.restype = handle
    api.EvtNext.argtypes = [handle, word, win.POINTER(handle), word, word, out]
    api.EvtRender.argtypes = [handle, handle, word, word, handle, out, out]
    api.EvtClose.argtypes = [handle]

    # Query an enclosing range. Apply the exact half-open test after parsing.
    def utc(t):
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    interval = f"@SystemTime >= '{utc(start)}' and @SystemTime < '{utc(end + 1)}'"
    query = api.EvtQuery(None, CHANNEL, f"*[System[TimeCreated[{interval}]]]", 1)
    if not query:
        raise win.WinError(win.get_last_error())
    buf = win.create_unicode_buffer(65536)
    events = (handle * 16)()
    count, used, properties = word(), word(), word()
    try:
        while True:
            if not api.EvtNext(query, 16, events, 1000, 0, win.byref(count)):
                error = win.get_last_error()
                if error == 259:
                    return
                raise win.WinError(error)
            try:
                for i in range(count.value):
                    if not api.EvtRender(None, events[i], 1, win.sizeof(buf), buf,
                                         win.byref(used), win.byref(properties)):
                        raise win.WinError(win.get_last_error())
                    yield buf.value
            finally:
                for i in range(count.value):
                    api.EvtClose(events[i])
    finally:
        api.EvtClose(query)


def _event_ns(stamp):
    whole, _, digits = stamp.removesuffix("Z").partition(".")
    if not stamp.endswith("Z") or len(digits) > 9:
        raise ValueError("Unexpected event time format.")
    second = datetime.fromisoformat(whole).replace(tzinfo=timezone.utc)
    return int(second.timestamp()) * 10**9 + int(digits.ljust(9, "0"))


def _boundary_ns(posix):
    whole = int(posix)
    return whole * 10**9 + round((posix - whole) * 10**9)


def _sysmon(start, end):
    records = {}
    size = 0
    lower, upper = _boundary_ns(start), _boundary_ns(end)
    for xml in _xml_rows(start, end):
        if time.time() > end + 5:
            raise ValueError("Sysmon retrieval exceeded the five-second receipt limit.")
        root = ElementTree.fromstring(xml)
        system = root.find("{*}System")
        stamp = system.find("{*}TimeCreated").attrib["SystemTime"]
        if lower <= _event_ns(stamp) < upper:
            number = int(system.findtext("{*}EventRecordID"))
            event = int(system.findtext("{*}EventID"))
            fields = {e.attrib["Name"]: e.text or "" for e in root.findall("{*}EventData/{*}Data")
                      if "Name" in e.attrib}
            if number in records:
                raise ValueError("Duplicate Sysmon record identity.")
            size += len(xml.encode("utf-8"))
            if size > 16 * 1024**2 or len(records) >= 10000:
                raise ValueError("Sysmon window exceeded the local collection bound.")
            records[number] = (event, fields)
    return list(records.values()), size


# Keep just the generated laboratory object names. They never enter scoring.
LAB_FILE = re.compile(
    r"c:\\edr_lab\\lightwork\\([0-9a-f]{32})\\(item[0-9]{3}\.dat|proof\.bin|s1v1-indicator\.dat)"
)


def _path(value):
    return re.sub(r"[\\/]+", r"\\", value.strip().lower())


def _features(rows, delta):
    x = [0] * len(FEATURES)
    images, edges, destinations = set(), set(), set()
    objects = {}
    for event, fields in rows:
        if event == 1:
            x[0] += 1
            image = _path(fields.get("Image", ""))
            if image:
                images.add(image)
                edges.add((_path(fields.get("ParentImage", "")), image))
                filename = image.rsplit("\\", 1)[-1]
                x[2] += filename in ("pwsh.exe", "powershell.exe")
                x[3] += filename == "cmd.exe"
        elif event == 3:
            x[5] += 1
            if fields.get("DestinationIp") or fields.get("DestinationPort"):
                destinations.add(tuple(fields.get(k, "").strip().lower()
                                       for k in ("DestinationIp", "DestinationPort", "Protocol")))
        elif event == 22:
            x[7] += 1
        elif event == 11:
            x[8] += 1
            match = LAB_FILE.fullmatch(_path(fields.get("TargetFilename", "")))
            if match:
                objects.setdefault(match[1], []).append(match[2])
        elif event == 26:
            x[9] += 1
        elif event in (12, 13, 14):
            x[10] += 1
    x[1], x[4], x[6] = len(images), len(edges), len(destinations)
    x[11] = delta
    return x, objects


def observe(start, end):
    if abs(end - start - 30) > 1e-5 or not end <= time.time() <= end + 5:
        raise ValueError("Expected a closed 30-second window within the receipt allowance.")
    if not _sysmon_running():
        raise ValueError("No running Sysmon64 or Sysmon service could be confirmed.")
    try:
        first, last = _read_log(start, end)
        rows, size = _sysmon(start, end)
    except (ElementTree.ParseError, KeyError, AttributeError, TypeError, json.JSONDecodeError) as error:
        raise ValueError("Malformed event or snapshot. The window is unavailable.") from error
    x, groups = _features(rows, last[1] - first[1])
    # Keep these two results outside the twelve numeric model inputs.
    literal = indicators.sysmon(rows)
    received = time.time()
    if not end <= received <= end + 5:
        raise ValueError("Telemetry was unavailable before the deadline.")

    # Bytes describe UTF-8 rendered events and two matched snapshot rows, not disk I/O.
    return dict(**literal, x=x, records=len(rows) + 2, data_bytes=size + first[2] + last[2],
                sysmon_count=len(rows), snapshot_times=[first[0], last[0]],
                object_groups=groups, objects=[name for group in groups.values() for name in group],
                received=received, gaps=[])
