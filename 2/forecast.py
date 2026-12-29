import math
import random
from statistics import mean, pstdev

BLOCKS = {"train": (9, 3, 3, 9), "select": (6, 2, 2, 6),
          "test": (9, 3, 3, 9), "diagnostic": (4, 4, 4, 4)}


def schedule(seed):
    rng = random.Random(seed)
    plan = []
    for block, cells in BLOCKS.items():
        group = []
        for (burst, change), count in zip(((1, 1), (1, 0), (0, 1), (0, 0)), cells):
            first = rng.randrange(2)
            for i in range(count):
                group.append(dict(burst=burst, effect=change, variant=(i + first) % 2,
                                  offset=rng.randint(43, 58)))
        rng.shuffle(group)
        # Assign marker and service cues by current activity independently of future outcomes.
        for role in (0, 1):
            indices = [i for i, row in enumerate(group) if row["burst"] == role]
            marked = rng.sample(indices, len(indices) // (2 if role else 4))
            contacted = rng.sample(indices, len(indices) // 2)
            for i in indices:
                group[i].update(marker=i in marked, probe=i in contacted)
        for i, row in enumerate(group, 1):
            plan.append(dict(row, block=block, id=f"{block}-{i:02}"))
    return plan


def standardise(x, model):
    if len(x) != 12:
        raise ValueError("Twelve inputs required.")
    return [max(-5, min(5, (v - m) / d))
            for v, m, d in zip(x, model["centre"], model["spread"])]


def probability(weights, z):
    logit = sum(w * v for w, v in zip(weights, [1.0] + z))
    return 1 / (1 + math.exp(-max(-60, min(60, logit))))


def predict(model, x):
    return probability(model["weights"], standardise(x, model))


def eligible(rows, block):
    return [r for r in rows if r["block"] == block and r["forecast_valid"]
            and r["prior_interruptions"] == 0 and r["changed"] in (0, 1)]


def fit(rows):
    train = eligible(rows, "train")
    if len(train) < 16 or len({r["changed"] for r in train}) != 2:
        return None
    cols = list(zip(*(r["x"] for r in train)))
    model = dict(centre=[mean(c) for c in cols], spread=[pstdev(c) or 1 for c in cols],
                 n=len(train), weights=[0.0] * 13)
    z = [standardise(r["x"], model) for r in train]
    w = model["weights"]
    # Fixed steps keep small data costs predictable. Never penalise the intercept.
    for _ in range(400):
        grad = [0.0] * 13
        for features, r in zip(z, train):
            error = probability(w, features) - r["changed"]
            for j, v in enumerate([1.0] + features):
                grad[j] += error * v
        for j in range(len(w)):
            penalty = 0.1 * w[j] if j else 0
            w[j] -= 0.1 * (grad[j] / len(train) + penalty)
    return model


def select(rows, model):
    valid = eligible(rows, "select")
    outcome = dict(qualified=False, cutoff=None, n=len(valid), grid=[])
    if not model or len(valid) < 12 or len({r["changed"] for r in valid}) != 2:
        outcome["reason"] = "Too few usable development episodes or missing class."
        return outcome
    pairs = [(predict(model, r["x"]), r["changed"]) for r in valid]
    for threshold in (0.25, 0.50, 0.75):
        tp = sum(s >= threshold and y == 1 for s, y in pairs)
        tn = sum(s < threshold and y == 0 for s, y in pairs)
        fp = sum(s >= threshold and y == 0 for s, y in pairs)
        fn = len(valid) - tp - tn - fp
        den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        mcc = (tp * tn - fp * fn) / den if den else None
        outcome["grid"].append(dict(threshold=threshold, mcc=mcc, fp=fp, fn=fn, tp=tp, tn=tn))
    candidates = [c for c in outcome["grid"] if c["mcc"] is not None]
    if candidates:
        winner = max(candidates, key=lambda c: (c["mcc"], -c["fp"], c["threshold"]))
        outcome.update(qualified=True, cutoff=winner["threshold"],
                       reason="Selection complete. No effectiveness verdict.")
    else:
        outcome.update(cutoff=0.5, reason="Undefined MCC throughout. Exploratory only.")
    return outcome
