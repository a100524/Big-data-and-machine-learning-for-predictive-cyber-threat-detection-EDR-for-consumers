import hashlib
import json
import math
import os
from pathlib import Path
import tempfile

PLANNED = {"train": 24, "select": 16, "test": 24, "diagnostic": 16}


def ratio(number, total):
    return number / total if total else None


def binary(value):
    return type(value) in (bool, int) and value in (0, 1)


def metrics(rows, target, call):
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for row in rows:
        actual, decision = row[target], call(row)
        if not (binary(actual) and binary(decision)):
            raise ValueError("A matched comparison requires observed labels and decisions.")
        key = ("t" if actual == decision else "f") + ("p" if decision else "n")
        counts[key] += 1
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    root = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return dict(counts, n=len(rows), accuracy=ratio(tp + tn, len(rows)),
                sensitivity=ratio(tp, tp + fn), specificity=ratio(tn, tn + fp),
                fpr=ratio(fp, tn + fp), precision=ratio(tp, tp + fp),
                mcc=ratio(tp * tn - fp * fn, root))


def lead(row, prefix=""):
    low, high = row.get(prefix + "low"), row.get(prefix + "high")
    return (all(type(v) in (int, float) and math.isfinite(v) for v in (low, high))
            and 0 < low <= high <= 30)


def matched_class(known, pairs, label, comparator):
    n = sum(row["burst"] == label for row in known)
    group = [row for row in pairs if row["burst"] == label]
    both = sum(row["a"] == row[comparator] == label for row in group)
    a_only = sum(row["a"] == label != row[comparator] for row in group)
    other_only = sum(row["a"] != label == row[comparator] for row in group)
    difference, missing = a_only - other_only, n - len(group)
    return dict(paired=len(group), both=both, a_only=a_only, other_only=other_only,
                neither=len(group) - both - a_only - other_only, missing=missing,
                difference=ratio(difference, len(group)), lower=ratio(difference - missing, n),
                upper=ratio(difference + missing, n))


def paired(known, pairs, comparator):
    return {"ordinary": matched_class(known, pairs, 0, comparator),
            "burst": matched_class(known, pairs, 1, comparator)}


def ids(rows):
    return [r["id"] for r in rows]


def source_counts(rows):
    sensor, manager = [], []
    for row in rows:
        remote = row.get("remote") or {}
        alerts = remote.get("suricata_alert_count")
        levels = [remote.get(f"wazuh_level_{n:02d}_count") for n in range(7, 16)]
        if type(alerts) is int and alerts >= 0:
            sensor.append(alerts > 0)
        if all(type(v) is int and v >= 0 for v in levels):
            manager.append(any(levels))
    return dict(n=len(rows), sensor_known=len(sensor), sensor_positive=sum(sensor),
                manager_known=len(manager), manager_positive=sum(manager))


def corroboration(pairs):
    assigned = [r for r in pairs if r.get("probe") == 1]
    connected = [r for r in assigned if (r.get("connection") or {}).get("status") == "connected"]
    linked, indexed = [], []
    for row in pairs:
        coverage = (row.get("remote") or {}).get("coverage") or {}
        manager = coverage.get("wazuh") or {}
        if manager.get("status") == "observed" and type(manager.get("files")) is int:
            indexed.append(manager["files"] > 0)
        if row.get("probe") and (row.get("connection") or {}).get("status") == "connected":
            if binary(coverage.get("same_indexed_syn")):
                linked.append(coverage["same_indexed_syn"])
    return dict(assigned=len(assigned), connected=len(connected),
                link_available=len(linked), link_observed=sum(linked),
                files_available=len(indexed), file_observed=sum(indexed))


def compare(known):
    # The exact-string indicator and the count rule use the same local window.
    pairs = [r for r in known if r.get("valid") is True
             and all(binary(r.get(k)) for k in ("a", "exact", "rule"))]
    current = {"A": metrics(pairs, "burst", lambda r: r["a"]),
               "exact": metrics(pairs, "burst", lambda r: r["exact"]),
               "count": metrics(pairs, "burst", lambda r: r["rule"])}

    # Count central-only evidence separately so remote gaps leave local comparisons intact.
    whole = [r for r in pairs if r.get("central_complete") is True and binary(r.get("central"))]
    central = dict(n=len(whole), ids=ids(whole),
                   A=metrics(whole, "burst", lambda r: r["a"]),
                   central=metrics(whole, "burst", lambda r: r["central"]),
                   sources=source_counts(pairs), corroboration=corroboration(pairs),
                   paired=paired(known, whole, "central"),
                   partial_positives=ids(r for r in pairs if r.get("central_complete") is not True
                                         and r.get("central") == 1))

    # Future truth comes from the observed file, never the task or requested effect.
    eligible = [r for r in pairs if r.get("forecast_valid") is True
                and binary(r.get("b")) and binary(r.get("changed"))
                and (not r["changed"] or lead(r))]
    controls = {"B": lambda r: r["b"], "exact": lambda r: r["exact"], "count": lambda r: r["rule"],
                "always": lambda r: True, "never": lambda r: False, "observed_cue": lambda r: r["burst"]}
    future = {name: metrics(eligible, "changed", call) for name, call in controls.items()}
    return dict(known=len(known), current=current, future=future, central=central,
                paired=paired(known, pairs, "exact"), paired_count=paired(known, pairs, "rule"),
                a_pairs=len(pairs), b_pairs=len(eligible), a_ids=ids(pairs), b_ids=ids(eligible))


def by_expected(known):
    groups = {}
    for count, role in [(12, None), (40, None), (72, None), (40, 0), (40, 1)]:
        key = str(count) if role is None else ("40_burst" if role else "40_ordinary")
        groups[key] = compare([r for r in known if r.get("expected") == count
                               and (role is None or r["burst"] == role)])
    return groups


def by_assignment(known, field):
    return {name: compare([r for r in known if r.get(field) == level])
            for name, level in (("assigned", 1), ("absent", 0))}


def warning_ids(rows):
    return {"ordinary_unchanged": ids(rows),
            "A": ids(r for r in rows if r["a"]),
            "B": ids(r for r in rows if r["b"]),
            "C": ids(r for r in rows if r["a"] or r["b"])}


def joined_burden(ordinary):
    complete = [r for r in ordinary if r.get("joined_complete") is True
                and r.get("central_complete") is True and binary(r.get("central"))
                and binary(r.get("joined"))]
    for r in complete:
        if bool(r["joined"]) != any(r[k] for k in ("a", "b", "exact", "central")):
            raise ValueError("Joined warning disagrees with its inputs in " + r["id"])
    alerts = warning_ids(complete)
    alerts.update(exact=ids(r for r in complete if r["exact"]),
                  central=ids(r for r in complete if r["central"]),
                  local=ids(r for r in complete if r["a"] or r["b"] or r["exact"]),
                  union=ids(r for r in complete if r["joined"]))
    # These are additional warning opportunities attributable only to remote input.
    alerts["central_only"] = [i for i in alerts["union"] if i not in alerts["local"]]
    alerts["local_sent"] = ids(r for r in complete if r.get("local_dispatch") is not None)
    alerts["supplement_sent"] = ids(r for r in complete if r.get("supplement") is not None)
    return dict(burden={k: len(v) for k, v in alerts.items()}, warning_ids=alerts,
                sources=source_counts(complete),
                missing=len(ordinary) - len(complete),
                partial_positives=ids(r for r in ordinary if r["id"] not in alerts["ordinary_unchanged"]
                                      and r.get("joined") == 1))


def analyse(rows, planned):
    first = [r for r in rows if r["prior_interruptions"] == 0]
    known = [r for r in first if binary(r.get("burst"))]
    scores = compare(known)
    eligible = [r for r in known if r["id"] in scores["b_ids"]]
    ordinary = [r for r in eligible if not r["burst"] and not r["changed"]]
    warnings = warning_ids(ordinary)
    hits = [r for r in eligible if r["changed"] and r["b"]]
    intervals = [{k: r.get(k) for k in ("id", "low", "high", "dispatch_low", "dispatch_high")}
                 for r in hits]
    return dict(planned=planned, recorded=len(rows), interrupted=len(rows) - len(first),
                unverified_role=len(first) - len(known), **scores,
                warning_ids=warnings, burden={k: len(v) for k, v in warnings.items()},
                joined=joined_burden(ordinary), by_expected=by_expected(known),
                by_marker=by_assignment(known, "marker"), by_probe=by_assignment(known, "probe"),
                witnessed_changes=sum(r.get("changed") == 1 for r in first),
                unknown_outcomes=sum(not binary(r.get("changed")) for r in first),
                unassessed_b_positives=sum(r.get("b") == 1 and r["id"] not in scores["b_ids"] for r in first),
                lead_intervals=intervals, timely_dispatch=sum(lead(r, "dispatch_") for r in hits))


def fmt(value):
    return "undefined" if value is None else f"{value:.3f}"


def describe_table(text, title, methods):
    text.append(title + " | TP FP TN FN   sensitivity   specificity   false positive rate   precision   accuracy   MCC")
    for method, m in methods.items():
        text.append(f"  {method:<13} {m['tp']:2} {m['fp']:2} {m['tn']:2} {m['fn']:2}   "
                    f"{m['tp']}/{m['tp']+m['fn']}   {m['tn']}/{m['tn']+m['fp']}   "
                    f"{m['fp']}/{m['fp']+m['tn']}   {m['tp']}/{m['tp']+m['fp']}   "
                    f"{m['tp']+m['tn']}/{m['n']}   {fmt(m['mcc'])}")


def describe_pairs(text, title, groups):
    for label, p in groups.items():
        text.append(f"  {label} | both correct {p['both']}, A alone {p['a_only']}, {title} alone "
                    f"{p['other_only']}, neither {p['neither']}. A minus {title} correctness "
                    f"{fmt(p['difference'])} on {p['paired']} pairs. Missing {p['missing']}. "
                    f"Bounds [{fmt(p['lower'])}, {fmt(p['upper'])}].")


def describe(name, result):
    central = result["central"]
    sources = central["sources"]
    links = central["corroboration"]
    text = ["", name.upper(),
            f"{result['recorded']}/{result['planned']} records. Interrupted assignments excluded "
            f"{result['interrupted']}. Other unverified roles {result['unverified_role']}.",
            f"Current activity | {result['a_pairs']} pairs. Future change | {result['b_pairs']} pairs."]
    describe_table(text, "Current activity", result["current"])
    describe_pairs(text, "exact", result["paired"])
    describe_pairs(text, "count", result["paired_count"])
    text.append(f"Central rule available on {central['n']}/{result['a_pairs']} local pairs. "
                f"Additional partial positives {len(central['partial_positives'])}.")
    text.append(f"Positive per readable channel | Wazuh {sources['manager_positive']}/{sources['manager_known']}, "
                f"Suricata {sources['sensor_positive']}/{sources['sensor_known']}.")
    text.append(f"Connected per assigned probe {links['connected']}/{links['assigned']}. "
                f"Same alert in sensor and index {links['link_observed']}/{links['link_available']} comparable probes. "
                f"First file in index {links['file_observed']}/{links['files_available']} readable episodes.")
    describe_table(text, "Complete remote evidence", {k: central[k] for k in ("A", "central")})
    describe_pairs(text, "central", central["paired"])
    methods = result["future"]
    describe_table(text, "Future change", methods)
    if result["b_pairs"]:
        text.append("  B minus comparator on matched opportunities | signed count differences")
        for control in ("exact", "count", "always", "never", "observed_cue"):
            hits = methods["B"]["tp"] - methods[control]["tp"]
            errors = methods["B"]["fp"] - methods[control]["fp"]
            text.append(f"  {control:<13} timely decisions {hits:+d}, false warnings {errors:+d}.")
    burden = result["burden"]
    joined = result["joined"]
    full = joined["burden"]
    text.extend([f"Observed changes {result['witnessed_changes']}. Unknown outcomes {result['unknown_outcomes']}. "
                 f"Unassessed B warnings {result['unassessed_b_positives']}.",
                 f"Timely console dispatch among credited B alerts {result['timely_dispatch']}/{len(result['lead_intervals'])}.",
                 f"Warnings over {burden['ordinary_unchanged']} unchanged ordinary opportunities | "
                 f"A {burden['A']}, B {burden['B']}, either {burden['C']}.",
                 f"Within {full['ordinary_unchanged']} complete joined opportunities | A or B {full['C']}, "
                 f"exact {full['exact']}, local union {full['local']}, central {full['central']}, "
                 f"central alone {full['central_only']}, any {full['union']}.",
                 f"Console dispatches within this subset | local {full['local_sent']}, "
                 f"supplement {full['supplement_sent']}. One episode can have both.",
                 f"Missing joined observations {joined['missing']}, including {len(joined['partial_positives'])} "
                 "partial positives outside the matched comparison."])
    for row in result["lead_intervals"]:
        text.append(f"  {row['id']} | B decision preceded the change by [{row['low']:.6g}, {row['high']:.6g}] s.")

    text.append("Diagnostic subsets overlap. Never add their totals. Each cell gives TP/FP/TN/FN.")
    text.append("  Subset               A             Exact         Count         Central       B")
    for key in ("expected", "marker", "probe"):
        for label, group in result["by_" + key].items():
            methods = group["current"]
            entries = [methods["A"], methods["exact"], methods["count"],
                       group["central"]["central"], group["future"]["B"]]
            counts = ["/".join(str(m[k]) for k in ("tp", "fp", "tn", "fn")) for m in entries]
            text.append(f"  {key + ' ' + label:<21}" + "".join(f"{cell:<14}" for cell in counts).rstrip())
    return text


def build(rows, extras):
    by_block = {block: [r for r in rows if r["block"] == block] for block in PLANNED}
    if (len(set(r["id"] for r in rows)) != len(rows)
            or sum(map(len, by_block.values())) != len(rows)
            or any(len(group) > PLANNED[k] for k, group in by_block.items())):
        raise ValueError("Repeated assignment, unknown block or more assignments than planned.")
    comparisons = {k: analyse(by_block[k], PLANNED[k]) for k in ("test", "diagnostic")}
    # Replace prior snapshots of the same ledger and keep campaigns with matching row IDs separate.
    complete = len(rows) == sum(PLANNED.values())
    identity = {key: extras.get(key) for key in ("campaign", "release", "detector", "plan", "chain")}
    runs = {r["id"]: i for i, r in enumerate(rows)}
    report = dict(schema="EDR-Lab-Analysis-1", identity=identity, all_recorded=complete,
                  planned=PLANNED, assignments=rows, index_by_id=runs,
                  comparisons=comparisons, evidence=extras)
    selection = extras.get("selection") or {}
    progress = ("All assignments recorded. Check exclusions and evidence before interpretation."
                if complete else "PROVISIONAL | Incomplete assignment record. All estimates may change.")
    text = ["Part 1 | Controlled endpoint study", str(extras.get("status", "Partial")), progress,
            f"Campaign {identity['campaign']}   Ledger {identity['chain']}",
            f"Total attempts {extras.get('attempts', 'unavailable')}. Completed records {len(rows)}/80.",
            "   ".join(f"{k} {len(v)}/{PLANNED[k]}" for k, v in by_block.items()),
            f"B cutoff {selection.get('cutoff')}. Qualified {selection.get('qualified')}. "
            f"{selection.get('reason', 'Selection pending.')}",
            "A recognises a burst. Exact matches a fixed substring in Sysmon fields.",
            "Count flags at least 32 creations. Central flags a Wazuh level 7-15 record or a Suricata alert.",
            "The central rule arrives separately. Its observations never enter B or receive advance credit.",
            "B forecasts a later change to a generated file. Only matched B observations enter future tables.",
            "A non-qualifying B is exploratory or unavailable. A missing comparison supplies no negative verdict."]
    gaps = [r for r in rows if r.get("reason") or r["prior_interruptions"]]
    if gaps:
        text.extend(["", "Recorded gaps and retries | check both eligibility flags in Analysis.json."])
        for r in gaps:
            text.append(f"  {r['id']} | {r['prior_interruptions']} interruptions | "
                        f"{r.get('reason') or 'Retry excluded from comparisons.'}")
    text.extend(["", "Detection comparisons"])
    for key, result in comparisons.items():
        text.extend(describe(key, result))
    text.extend(["", "Ratios with zero denominators are undefined. See Analysis.json for decimal rates.",
                 "Bounds show extremes for missing pairs with verified labels. They have no confidence level.",
                 "Forecast controls share one decision time. Always warns every time. Observed cue uses the verified",
                 "activity class retrospectively. The test links the cue and outcome by design. Diagnostic breaks",
                 "that link by assignment. Exclusions can change these proportions. Inspect the raw assignments.",
                 "A stored positive requires a verified lead wholly above 0 and at most 30 s for advance credit.",
                 "Console dispatch does not establish that a user saw the warning.",
                 "", "Operational evidence"])
    for key in ("services", "forensic", "resources", "response", "guard", "scale"):
        evidence = extras.get(key)
        summary = evidence.get("summary") if isinstance(evidence, dict) else None
        text.append(f"  {key} | {summary or ('See Analysis.json' if evidence else 'unavailable or pending')}")
        if key == "services" and isinstance(evidence, dict):
            for stage, sample in sorted(evidence.items()):
                if stage.startswith("guests-"):
                    sensor = sample.get("eve", {}).get("status", "unavailable")
                    text.append(f"    {stage} | TCP {sample.get('tcp', 'unavailable')} | sensor {sensor}")
        if key == "forensic" and isinstance(evidence, dict):
            for block, check in evidence.items():
                if isinstance(check, dict):
                    text.append(f"    {block} | {check.get('id', 'no eligible record')} | "
                                f"{check.get('status', 'unavailable')}")
    text.extend(["", "Interpretation limits",
                 "No automatic verdict. Review performance against each simple alternative, missed and unavailable",
                 "decisions, delivery, resource readings and throughput together. Replayed records do not add trials.",
                 "These controlled opportunities cannot establish malware prediction, general prevention, daily warning rates",
                 "or household acceptance."])
    return report, "\n".join(text) + "\n"

def replace_text(folder, name, text):
    data = text.encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            handle.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        try:
            os.replace(temporary, folder / name)
        except PermissionError:
            # An open Windows editor can deny replacement. Preserve both versions.
            alternate = f"{Path(name).stem}-{hashlib.sha256(data).hexdigest()[:12]}{Path(name).suffix}"
            os.replace(temporary, folder / alternate)
            print(f"[REPORT] {name} is locked. The current copy is {alternate}.")
    finally:
        temporary.unlink(missing_ok=True)


def publish(folder: Path, rows: list[dict], extras: dict) -> None:
    report, summary = build(rows, extras)
    encoded = json.dumps(report, sort_keys=True, indent=2, allow_nan=False)
    replace_text(folder, "Analysis.json", encoded + "\n")
    replace_text(folder, "Results.txt", summary)
