#!/usr/bin/env python3
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def utc(text):
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("UTC offset required")
    return value.astimezone(timezone.utc)


def main():
    parser = argparse.ArgumentParser()
    for name in ("source", "output", "report"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("start-utc", "end-utc", "run-id"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    start, end = utc(args.start_utc), utc(args.end_utc)
    if start >= end or args.report.exists():
        raise ValueError("Invalid interval or existing report")
    count = 0
    low = high = None
    # Limit the scan to the original file length and reject rotation during export.
    before = args.source.stat()
    with args.source.open("rb") as src, args.output.open("x", encoding="utf-8") as out:
        while src.tell() < before.st_size:
            raw = src.readline(16 * 1024 * 1024)
            if not raw.endswith(b"\n"):
                raise ValueError("Incomplete or oversized EVE record")
            if not raw.strip():
                continue
            row = json.loads(raw)
            stamp = utc(row["timestamp"])
            low = min(low or stamp, stamp)
            high = max(high or stamp, stamp)
            if start <= stamp < end:
                out.write(json.dumps(row, separators=(",", ":")) + "\n")
                count += 1
    after = args.source.stat()
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) or after.st_size < before.st_size:
        raise ValueError("EVE file changed during export")
    complete = low is not None and low <= start and high >= end
    report = dict(run_id=args.run_id, start_utc=args.start_utc, end_utc=args.end_utc,
                  count=count, complete=complete, first=str(low), last=str(high))
    with args.report.open("x", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
    if not complete:
        raise SystemExit("EVE records do not bracket the requested interval")


if __name__ == "__main__":
    main()
