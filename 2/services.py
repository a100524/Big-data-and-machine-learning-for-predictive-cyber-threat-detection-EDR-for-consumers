from datetime import datetime, timezone
import inspect
import json
import os
import socket
import subprocess
import time


# Use fixed keys and trusted hosts without interactive prompts or forwarding.
SSH_OPTIONS = [
    "-T", "-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
    "-o", "ConnectTimeout=2", "-o", "ConnectionAttempts=1",
]


# Run only fixed, read-only Python source on the two authorised Linux guests.
def _remote(command, program, limit):
    try:
        job = subprocess.run(
            command, input=program, text=True, encoding="utf-8",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=limit,
        )
        if job.returncode:
            return {"status": "ssh_or_command_failed"}
        data = json.loads(job.stdout)
        if isinstance(data, dict):
            return data
    except subprocess.TimeoutExpired:
        return {"status": "timed_out"}
    except (OSError, ValueError, RecursionError):
        pass
    return {"status": "unavailable"}


# Read the guest as a whole. A short point sample cannot isolate a tool's cost.
def _guest(expected, units):
    import pwd
    from pathlib import Path

    if socket.gethostname().split(".")[0].lower() != expected:
        return {"status": "unexpected_guest"}
    if pwd.getpwuid(os.geteuid()).pw_name != "edradmin":
        return {"status": "unexpected_account"}

    def ticks():
        values = Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
        counts = list(map(int, values))
        # Idle includes I/O wait. Linux already counts guest ticks in user time.
        return sum(counts), counts[3] + counts[4]

    record = {"status": "observed", "guest_unix_s": time.time()}
    try:
        total, idle = ticks()
        start = time.monotonic()
        time.sleep(0.20)
        later, still = ticks()
        record["cpu_interval_s"] = round(time.monotonic() - start, 4)
        if later > total and 0 <= still - idle <= later - total:
            record["cpu_busy_pct"] = round(100 * (1 - (still - idle) / (later - total)), 2)
        memory = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                memory[line.split(":")[0]] = int(line.split()[1])
        used = memory["MemTotal"] - memory["MemAvailable"]
        record["used_mib"] = round(used / 1024, 2)
    except (OSError, IndexError, KeyError, ValueError):
        record["resources"] = "incomplete"

    # Unlisted unit names stay unknown. A running unit proves no event receipt.
    states = dict.fromkeys(units, "unknown")
    try:
        query = ["/usr/bin/systemctl", "list-units", "--all", "--plain",
                 "--no-legend", "--no-pager"] + [name + ".service" for name in units]
        result = subprocess.run(query, capture_output=True, timeout=1, text=True)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 4 and fields[0].removesuffix(".service") in states:
                    states[fields[0].removesuffix(".service")] = fields[2]
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    record["services"] = states
    return record


# Only the sensor reads EVE. Transmit no raw packets, log lines or user data.
def _eve(cursor=None, port=None):
    import stat

    try:
        path = "/var/log/suricata/eve.json"
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return {"status": "invalid_log"}
            if cursor is None:
                return {"status": "marked", "cursor": [info.st_dev, info.st_ino, info.st_size]}
            device, inode, offset = cursor
            if (device, inode) != (info.st_dev, info.st_ino) or offset > info.st_size:
                return {"status": "log_rotated_or_truncated"}
            size = info.st_size - offset
            if size > 2 * 1024 * 1024:
                return {"status": "read_limit_exceeded"}
            stream.seek(offset)
            block = stream.read(size)
            if len(block) != size:
                return {"status": "short_read"}
    except OSError:
        return {"status": "log_unavailable"}

    # One connection can produce several records. Count a match only once.
    matches = set()
    invalid = 0
    for line in block.split(b"\n")[:-1]:
        try:
            event = json.loads(line)
            if (isinstance(event, dict) and event.get("src_ip") == "10.50.0.30"
                    and event.get("src_port") == port and event.get("dest_ip") == "10.50.0.40"
                    and event.get("dest_port") == 8888 and event.get("proto") == "TCP"
                    and event.get("event_type") in ("alert", "flow")):
                matches.add(event["event_type"])
        except (ValueError, RecursionError):
            invalid += 1
    return {"status": "matched" if matches else "no_immediate_match",
            "types": sorted(matches), "invalid_lines": invalid,
            "partial_tail": bool(block and not block.endswith(b"\n"))}


# Use one definition of each helper for the local tests and remote readers.
def _collect(cursor=None, port=None):
    imports = "import json, os, socket, subprocess, time\n"
    manager_units = ("wazuh-manager", "wazuh-indexer", "wazuh-dashboard",
                     "velociraptor", "velociraptor_server", "mlflow", "smbd")
    sensor_units = ("suricata", "wazuh-agent", "edr-promisc")
    sensor_command = ["/usr/bin/ssh", *SSH_OPTIONS, "edradmin@10.50.0.20",
                      "/usr/bin/python3 -I -B -"]
    sensor = imports + inspect.getsource(_guest) + inspect.getsource(_eve)
    sensor += f"""
record = _guest('edr-sensor', {sensor_units!r})
if record['status'] == 'observed':
    record['eve'] = _eve({cursor!r}, {port!r})
print(json.dumps(record))
"""
    program = imports + inspect.getsource(_guest) + inspect.getsource(_remote)
    program += f"""
record = _guest('edr-mgmt', {manager_units!r})
if record['status'] == 'observed':
    record['sensor'] = _remote({sensor_command!r}, {sensor!r}, 3.8)
print(json.dumps(record))
"""
    command = [r"C:\Windows\System32\OpenSSH\ssh.exe", *SSH_OPTIONS,
               "edradmin@10.50.0.10", "/usr/bin/python3 -I -B -"]
    return _remote(command, program, 5.9)


# Check only the known agent service names, with no attempt to start them.
def _agents():
    names = ("Sysmon64", "Sysmon", "osqueryd", "WazuhSvc", "Velociraptor", "VelociraptorClient")
    states = dict.fromkeys(names, "unknown")
    try:
        import psutil
        for name in names:
            try:
                states[name] = psutil.win_service_get(name).status()
            except (psutil.Error, OSError):
                pass
    except (ImportError, AttributeError):
        pass
    return states


# Leave the sensor a small observation period before asking for the new rows.
def sample():
    result = {"utc": datetime.now(timezone.utc).isoformat(),
              "tcp": "not_attempted", "eve": {"status": "unavailable"}}
    try:
        if os.name != "nt" or socket.gethostname().split(".")[0].lower() != "edr-endpoint":
            result["scope"] = "requires_edr_endpoint"
            return result
        result["endpoint"] = _agents()
        manager = _collect()
        result["mgmt"] = manager
        sensor = manager.pop("sensor", {"status": "unavailable"})
        result["sensor"] = sensor
        marker = sensor.pop("eve", {})
        cursor = marker.get("cursor")

        # Connect once with an ephemeral source port. Send no application data.
        result["tcp"] = "connection_unavailable"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(1.2)
            client.bind(("10.50.0.30", 0))
            client.connect(("10.50.0.40", 8888))
            port = client.getsockname()[1]
        result.update(tcp="connected", source_port=port)
        if not (isinstance(cursor, list) and len(cursor) == 3
                and all(type(value) is int and 0 <= value < 2 ** 64 for value in cursor)):
            result["eve"] = {"status": marker.get("status", "unavailable")}
            return result

        time.sleep(0.40)
        second = _collect(cursor, port)
        result["eve"] = second.get("sensor", {}).get("eve", {"status": "readback_unavailable"})
    except OSError:
        result["gap"] = "optional_read_or_connection_failed"
    except (AttributeError, TypeError, ValueError):
        result["gap"] = "optional_response_unavailable"
    return result


# Read rule evidence after the local prediction without opening another test connection.
def _epoch(text):
    from datetime import datetime
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if text[-5:-4] in ("+", "-") and text[-4:].isdigit():
        text = text[:-2] + ":" + text[-2:]
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError("unqualified_time")
    return value.timestamp()


def _tail(path):
    import stat
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("invalid_file")
        offset = max(0, info.st_size - 4 * 1024 * 1024)
        stream.seek(offset)
        chunk = stream.read(info.st_size - offset)
        after = os.stat(path, follow_symlinks=False)
        if (not os.path.samestat(info, after) or after.st_size < info.st_size
                or len(chunk) != info.st_size - offset):
            raise ValueError("unstable_log")
    if offset:
        chunk = chunk.partition(b"\n")[2]
    if not chunk or not chunk.endswith(b"\n"):
        raise ValueError("empty_or_partial")
    return [json.loads(line) for line in chunk.split(b"\n")[:-1]]


def _syn(data, port):
    from hashlib import sha256
    if (port is None or data.get("event_type") != "alert"
            or data.get("src_ip") != "10.50.0.30" or str(data.get("src_port")) != str(port)
            or data.get("dest_ip") != "10.50.0.40" or str(data.get("dest_port")) != "8888"
            or data.get("proto") != "TCP" or str(data["alert"]["signature_id"]) != "1000003"):
        return None
    # Normalise the six trailing zeros added to integer flow IDs by the Wazuh decoder.
    flow = str(data["flow_id"]).removesuffix(".000000")
    if not flow.isdigit():
        return None
    key = [data["timestamp"], flow, "TCP", "10.50.0.30", port, "10.50.0.40", 8888, 1000003]
    return sha256(json.dumps(key).encode()).hexdigest()


def _eve_rows(events, start, end, port):
    seen, keys = set(), set()
    duplicates = 0
    before = after = False
    for event in events:
        stamp = _epoch(event["timestamp"])
        before |= stamp <= start
        after |= stamp >= end
        if not start <= stamp < end or event["event_type"] != "alert":
            continue
        key = (event["timestamp"], event.get("flow_id"), "alert", event["alert"]["signature_id"])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        link = _syn(event, port)
        if link:
            keys.add(link)
    # A quiet, truncated or rotated log is not enough for a negative decision.
    return dict(status="observed" if before and after else "unbracketed",
                before=before, after=after, counted=len(seen), duplicates=duplicates,
                network=sorted(keys))


def _file_event(source, token):
    if token is None or source["agent"]["name"] != "EDR-ENDPOINT":
        return False
    win = source.get("data", {}).get("win", {})
    system = win.get("system", {})
    if (str(system.get("eventID")) != "11"
            or system.get("providerName") != "Microsoft-Windows-Sysmon"
            or system.get("channel") != "Microsoft-Windows-Sysmon/Operational"):
        return False
    # Archive exports sometimes retain doubled separators after JSON decoding.
    target = win["eventdata"]["targetFilename"].lower()
    for name in ("item000.dat", "s1v1-indicator.dat"):
        expected = rf"c:\edr_lab\lightwork\{token}\{name}"
        if target in (expected, expected.replace("\\", "\\\\")):
            return True
    return False


def _wazuh_rows(hits, start, end, token, port):
    seen, keys = set(), set()
    levels = []
    duplicates = files = 0
    for hit in hits:
        source = hit["_source"]
        agent = source["agent"]["name"]
        if agent not in ("EDR-SENSOR", "EDR-ENDPOINT") or not start <= _epoch(source["timestamp"]) < end:
            continue
        key = hit["_index"], hit["_id"]
        if not key[0].startswith("wazuh-alerts-4.x-") or not key[1]:
            raise ValueError("bad_index_identity")
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        level = source["rule"]["level"]
        if type(level) not in (int, str) or not str(level).isdigit() or int(level) > 15:
            raise ValueError("bad_rule")
        levels.append(int(level))
        files += int(_file_event(source, token))
        if agent == "EDR-SENSOR" and source.get("location") == "/var/log/suricata/eve.json":
            link = _syn(source.get("data", {}), port)
            if link:
                keys.add(link)
    return dict(status="observed", counted=len(seen), duplicates=duplicates,
                levels=levels, files=files, network=sorted(keys))


def _secondary(start, end, token, port):
    try:
        files = False
        keys = set()
        for source in _tail("/var/ossec/logs/alerts/alerts.json"):
            if not start <= _epoch(source["timestamp"]) < end:
                continue
            files |= _file_event(source, token)
            if (source["agent"]["name"] == "EDR-SENSOR"
                    and source.get("location") == "/var/log/suricata/eve.json"):
                link = _syn(source.get("data", {}), port)
                if link:
                    keys.add(link)
        return dict(status="secondary_only", file_match=files, network=sorted(keys))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return dict(status="unavailable")


def _authorization():
    import base64
    import shlex
    import stat
    from pathlib import Path
    path = Path("/home/edradmin/.config/edr-lab/wazuh.env")
    if path.resolve() != path:
        raise ValueError("redirected_config")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 8192):
            raise ValueError("unexpected_permissions")
        lines = stream.read(8193).decode().splitlines()
    settings = {}
    for line in lines:
        words = shlex.split(line, comments=True)
        if not words:
            continue
        if len(words) != 2 or words[0] != "export":
            raise ValueError("unexpected_setting")
        name, _, value = words[1].partition("=")
        if name in settings or not value:
            raise ValueError("invalid_setting")
        settings[name] = value
    if (set(settings) != {"WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"}
            or settings["WAZUH_INDEXER_URL"].rstrip("/") != "https://127.0.0.1:9200"
            or ":" in settings["WAZUH_INDEXER_USER"]):
        raise ValueError("unexpected_account_config")
    pair = settings["WAZUH_INDEXER_USER"] + ":" + settings["WAZUH_INDEXER_PASSWORD"]
    return "Basic " + base64.b64encode(pair.encode()).decode("ascii")


def _public_leaf():
    import pwd
    import stat
    from pathlib import Path
    path = Path("/etc/wazuh-indexer/certs/indexer.pem")
    try:
        owner = path.lstat()
        if (not stat.S_ISREG(owner.st_mode) or owner.st_mode & 0o022 or path.resolve() != path
                or (owner.st_uid != 0 and pwd.getpwuid(owner.st_uid).pw_name != "wazuh-indexer")
                or not 0 < owner.st_size < 32768):
            return None
        raw = path.read_bytes()
    except PermissionError:
        # Only use a pre-authorised noninteractive read of this one public file.
        sudo = ["/usr/bin/sudo", "-n"]
        read = ["/usr/bin/cat", str(path)]
        for command in (sudo + ["-l", "--"] + read, sudo + ["--"] + read):
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=0.4)
            if proc.returncode:
                return None
        raw = proc.stdout
    if len(raw) >= 32768 or b"PRIVATE" in raw or raw.count(b"BEGIN CERTIFICATE") != 1:
        return None
    return raw.decode("ascii").strip()


def _index(start, end, token, port):
    import http.client
    import ssl
    from contextlib import closing
    method = "system"
    status = "trust_unavailable"
    try:
        trust = ssl.create_default_context()
        pin = None
        if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
            try:
                pem = _public_leaf()
            except (OSError, KeyError, subprocess.TimeoutExpired):
                pem = None
            if pem:
                pin = ssl.PEM_cert_to_DER_cert(pem)
                trust = ssl.create_default_context(cadata=pem)
                trust.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
                # A trusted local leaf must match byte for byte before any GET.
                trust.check_hostname = False
                method = "installed_leaf"
        status = "loopback_unavailable"
        with closing(http.client.HTTPSConnection("127.0.0.1", 9200, context=trust, timeout=1.2)) as client:
            client.connect()
            if pin and client.sock.getpeercert(binary_form=True) != pin:
                return {"status": "leaf_mismatch"}
            status = "private_config_unavailable"
            auth = _authorization()
            # Fetch whole millisecond buckets and apply the exact half-open time interval locally.
            agents = ["EDR-ENDPOINT", "EDR-SENSOR"]
            bounds = {"gte": int(start * 1000), "lte": int(end * 1000)}
            filters = [{"range": {"timestamp": bounds}}, {"bool": {"minimum_should_match": 1,
                        "should": [{"terms": {key: agents}} for key in ("agent.name", "agent.name.keyword")]}}]
            fields = ["agent.name", "timestamp", "rule.level", "location", "data.win.system.providerName",
                      "data.win.system.channel", "data.win.system.eventID", "data.win.eventdata.targetFilename",
                      "data.timestamp", "data.flow_id", "data.event_type", "data.src_ip", "data.dest_ip",
                      "data.src_port", "data.dest_port", "data.proto", "data.alert.signature_id"]
            query = {"size": 1000, "track_total_hits": True, "_source": fields,
                     "query": {"bool": {"filter": filters}}}
            status = "search_failed"
            client.request("GET", "/wazuh-alerts-4.x-*/_search", body=json.dumps(query),
                           headers={"Content-Type": "application/json", "Authorization": auth})
            reply = client.getresponse()
            if reply.status != 200:
                return {"status": "search_rejected", "http_status": reply.status}
            raw = reply.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            return {"status": "index_size_limit"}
        status = "incomplete_search"
        result = json.loads(raw)
        hits = result["hits"]["hits"]
        total = result["hits"]["total"]
        shards = result["_shards"]
        if (result["timed_out"] or result.get("terminated_early") or not shards["total"]
                or shards["failed"] or shards["successful"] != shards["total"]
                or total != {"value": len(hits), "relation": "eq"} or len(hits) > 1000):
            return {"status": status}
        status = "invalid_index_data"
        return dict(_wazuh_rows(hits, start, end, token, port), trust=method)
    except ssl.SSLCertVerificationError:
        return dict(status="tls_verification_failed", trust=method)
    except (OSError, http.client.HTTPException, KeyError, ValueError, AttributeError, TypeError, RecursionError):
        return dict(status=status, trust=method)


def _read_sensor(start, end, port):
    state = _guest("edr-sensor", ("suricata",))
    if state["status"] != "observed":
        return {"status": state["status"]}
    if state["services"]["suricata"] != "active":
        return {"status": "sensor_service_unconfirmed"}
    try:
        records = _tail("/var/log/suricata/eve.json")
        return _eve_rows(records, start, end, port)
    except OSError:
        return {"status": "eve_unavailable"}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {"status": "eve_incomplete"}


def _read_manager(start, end, token, port, command, sensor):
    from concurrent.futures import ThreadPoolExecutor
    state = _guest("edr-mgmt", ("wazuh-manager", "wazuh-indexer"))
    if state["status"] != "observed":
        return {"status": state["status"]}
    with ThreadPoolExecutor(max_workers=1) as pool:
        other = pool.submit(_remote, command, sensor, 4.5)
        if all(value == "active" for value in state["services"].values()):
            index = _index(start, end, token, port)
        else:
            index = {"status": "index_services_unconfirmed"}
        if index["status"] != "observed":
            index["secondary"] = _secondary(start, end, token, port)
        return {"status": "read", "wazuh": index, "suricata": other.result()}


def _request(start, end, token, port):
    imports = "import json, os, socket, subprocess, time\n"
    common = imports + "\n".join(map(inspect.getsource, (_guest, _epoch, _tail, _syn)))
    sensor = common + "\n".join(map(inspect.getsource, (_eve_rows, _read_sensor)))
    sensor += f"\nprint(json.dumps(_read_sensor({start!r}, {end!r}, {port!r})))\n"
    hop = ["/usr/bin/ssh", *SSH_OPTIONS, "edradmin@10.50.0.20", "/usr/bin/python3 -I -B -"]
    helpers = (_remote, _file_event, _wazuh_rows, _secondary, _authorization,
               _public_leaf, _index, _read_manager)
    program = common + "\n".join(map(inspect.getsource, helpers))
    args = start, end, token, port, hop, sensor
    program += f"\nprint(json.dumps(_read_manager(*{args!r})))\n"
    command = [r"C:\Windows\System32\OpenSSH\ssh.exe", *SSH_OPTIONS,
               "edradmin@10.50.0.10", "/usr/bin/python3 -I -B -"]
    return _remote(command, program, 7.5)


def window(start, end, token=None, port=None):
    import math
    import re
    meta = {"status": "outside_scope", "wazuh_scope": ["EDR-ENDPOINT", "EDR-SENSOR"],
            "suricata_scope": "all_EVE_alerts", "snapshot": True}
    result = {"wazuh": None, "suricata": None, "coverage": meta}
    if os.name != "nt" or socket.gethostname().split(".")[0].lower() != "edr-endpoint":
        return result
    meta["status"] = "invalid_window"
    if (any(type(x) not in (int, float) or not math.isfinite(x) for x in (start, end))
            or abs(end - start - 30) > 0.000001 or not 0 <= time.time() - end <= 30
            or (token is not None and (type(token) is not str or not re.fullmatch("[0-9a-f]{32}", token)))
            or (port is not None and (type(port) is not int or not 1 <= port <= 65535))):
        return result
    meta.update(start=start, end=end, source_port=port)
    reply = _request(start, end, token, port)
    meta["status"] = reply.get("status", "unavailable")
    if meta["status"] != "read":
        return result

    # A missing read must not become an all-zero set of alert counts.
    for name in ("wazuh", "suricata"):
        values = reply.get(name)
        if not isinstance(values, dict) or type(values.get("status")) is not str:
            values = {"status": "invalid_response"}
        meta[name] = values
    index, eve = meta["wazuh"], meta["suricata"]
    levels = index.pop("levels", None)
    if index["status"] == "observed":
        if (type(index.get("counted")) is int and isinstance(levels, list)
                and len(levels) == index["counted"] <= 1000
                and all(type(value) is int and 0 <= value <= 15 for value in levels)):
            result["wazuh"] = [{"rule": {"level": level}} for level in levels]
        else:
            index = meta["wazuh"] = {"status": "invalid_counts"}
    if eve["status"] == "observed":
        if type(eve.get("counted")) is int and 0 <= eve["counted"] <= 2**20:
            result["suricata"] = [{"event_type": "alert"}] * eve["counted"]
        else:
            eve = meta["suricata"] = {"status": "invalid_counts"}

    # A shared Wazuh / EVE record is one forwarded event, not two incidents.
    if port is not None:
        links = set(eve.get("network", []))
        keys = index.get("network", [])
        meta["same_indexed_syn"] = (bool(links.intersection(keys))
                                    if index["status"] == eve["status"] == "observed" else None)
        secondary = index.get("secondary", {})
        if secondary.get("status") == "secondary_only":
            meta["same_secondary_syn"] = bool(links.intersection(secondary["network"]))
    return result


# Standalone use produces only the technical snapshot on standard output.
if __name__ == "__main__":
    print(json.dumps(sample(), indent=2))
