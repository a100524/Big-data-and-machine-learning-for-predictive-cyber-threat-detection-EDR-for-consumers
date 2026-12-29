# Search all field values for fixed substrings.
PATTERNS = ("s1v1-indicator", "\\s1v1\\", "s2v1-changed", "\\s2v1\\", "host-discovery.txt")


def sysmon(rows):
    hits = 0
    for _, fields in rows:
        # A single record can match several indicators. Count it only once.
        text = " ".join(str(value) for value in fields.values()).lower()
        if any(pattern in text for pattern in PATTERNS):
            hits += 1
    return dict(exact_indicator_hit_count=hits, exact_indicator_prediction=int(hits > 0))


def combine(levels, alerts):
    missing = []
    if levels is None:
        missing.append("wazuh")
    elif len(levels) != 16 or any(type(n) is not int or n < 0 for n in levels):
        raise ValueError("Expected sixteen nonnegative Wazuh counts.")
    if alerts is None:
        missing.append("suricata")
    elif type(alerts) is not int or alerts < 0:
        raise ValueError("Expected a nonnegative Suricata alert count.")

    fired = bool(alerts) or (levels is not None and any(levels[7:]))
    decision = int(fired) if fired or not missing else None
    result = dict(wazuh_alert_total_count=None if levels is None else sum(levels),
                  suricata_alert_count=alerts, rule_baseline_prediction=decision,
                  missing=missing)
    for level in range(16):
        result[f"wazuh_level_{level:02d}_count"] = None if levels is None else levels[level]
    return result


def remote(wazuh, suricata):
    levels = None
    if wazuh is not None:
        levels = [0] * 16
        for event in wazuh:
            source = event.get("_source", event)
            rule = source.get("rule") or {}
            try:
                level = int(rule.get("level", 0))
            except (TypeError, ValueError):
                level = 0
            levels[max(0, min(15, level))] += 1

    # Other EVE records, including connections and statistics, cannot trigger.
    alerts = None
    if suricata is not None:
        alerts = sum(event.get("event_type") == "alert" for event in suricata)
    return combine(levels, alerts)
