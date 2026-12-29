#!/usr/bin/env python3
import argparse
import base64
import http.client
import json
import os
import ssl
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit


def timestamp(text):
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("UTC offset required")
    return value


def export(args, post):
    start, end = timestamp(args.start_utc), timestamp(args.end_utc)
    if start >= end or args.report.exists():
        raise ValueError("Invalid interval or existing report")
    # Include boundary milliseconds and apply the precise interval to each hit.
    bounds = {"gte": start.isoformat(timespec="milliseconds"), "lte": end.isoformat(timespec="milliseconds")}
    query = {"query": {"range": {"timestamp": bounds}}, "size": 500,
             "sort": ["_doc"], "track_total_hits": True}
    seen = set()
    count = 0
    cursor = None
    with args.output.open("x", encoding="utf-8") as out:
        try:
            page = post("/wazuh-alerts-*/_search?scroll=1m", query)
            total = page["hits"]["total"]
            if isinstance(total, dict):
                if total.get("relation") != "eq":
                    raise ValueError("Incomplete hit count")
                total = total["value"]
            while True:
                cursor = page.get("_scroll_id", cursor)
                if page.get("timed_out") or page["_shards"]["failed"] or not page["_shards"]["total"]:
                    raise ValueError("Incomplete Wazuh search")
                hits = page["hits"]["hits"]
                for hit in hits:
                    key = hit["_index"], hit["_id"]
                    if key in seen:
                        raise ValueError("Duplicate search result")
                    seen.add(key)
                    if start <= timestamp(hit["_source"]["timestamp"]) < end:
                        out.write(json.dumps(hit, separators=(",", ":")) + "\n")
                        count += 1
                if len(seen) == total:
                    break
                if not hits or not cursor or len(seen) > total:
                    raise ValueError("Incomplete Wazuh results")
                page = post("/_search/scroll", {"scroll": "1m", "scroll_id": cursor})
        finally:
            if cursor:
                post("/_search/scroll", {"scroll_id": [cursor]}, "DELETE")
    with args.report.open("x", encoding="utf-8") as out:
        json.dump(dict(run_id=args.run_id, start_utc=args.start_utc, end_utc=args.end_utc,
                       count=count, complete=True), out, indent=2)


def main():
    parser = argparse.ArgumentParser()
    for name in ("start-utc", "end-utc", "run-id", "url"):
        parser.add_argument("--" + name, required=True)
    for name in ("output", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--verify-tls", action="store_true", help="TLS verification is always enabled")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if url.scheme != "https" or not url.hostname or url.username or url.path not in ("", "/"):
        raise ValueError("Expected HTTPS indexer origin")
    user, password = os.environ.get("WAZUH_INDEXER_USER"), os.environ.get("WAZUH_INDEXER_PASSWORD")
    if not user or not password:
        raise ValueError("Missing indexer credentials")
    context = ssl.create_default_context(cafile=os.getenv("WAZUH_CA_FILE") or None)
    token = base64.b64encode(f"{user}:{password}".encode()).decode()

    def post(path, body, method="POST"):
        conn = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=30, context=context)
        try:
            conn.request(method, path, json.dumps(body), {"Content-Type": "application/json",
                                                        "Authorization": "Basic " + token})
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"Indexer returned HTTP {response.status}")
            return json.load(response)
        finally:
            conn.close()

    export(args, post)


if __name__ == "__main__":
    main()
