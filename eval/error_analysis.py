import csv
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.services.mapping_service import (
    DEFAULT_THRESHOLD,
    _encode,
    _technique_index,
)
from backend.attck.loader import load_techniques

SPLIT = sys.argv[1] if len(sys.argv) > 1 else "dev"
LABELED = ROOT / "data" / "labeling" / f"{SPLIT}_candidates_labeled.csv"
OUT_DIR = ROOT / "eval" / "results" / SPLIT
OUT_OF_SCOPE = "OUT_OF_SCOPE"
THRESHOLDS = [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60]
STATUS_ORDER = [
    "wrong_technique",
    "missed_abstained",
    "false_mapping",
    "correct",
    "correct_abstain",
]


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(LABELED, newline="", encoding="utf-8-sig") as f:
        all_rows = list(csv.DictReader(f))

    ids, matrix = _technique_index()
    names = {item["technique_id"]: item["technique_name"] for item in load_techniques()}

    behavior = [
        (index, row)
        for index, row in enumerate(all_rows, start=1)
        if row["is_behavior"] == "1"
    ]
    false_positives = [
        (index, row)
        for index, row in enumerate(all_rows, start=1)
        if row["is_behavior"] == "0" and row["filter_pass"].strip().lower() == "true"
    ]
    if not behavior:
        print("No behavior rows found in", LABELED)
        return

    scores = _encode([row["sentence"] for _, row in behavior]) @ matrix.T
    records = []
    counts = {}
    for (index, row), line in zip(behavior, scores):
        order = np.argsort(-line)[:3]
        top = [(ids[position], float(line[position])) for position in order]
        gold = row["technique_id"]
        confident = top[0][1] >= DEFAULT_THRESHOLD
        if gold == OUT_OF_SCOPE:
            status = "false_mapping" if confident else "correct_abstain"
        elif not confident:
            status = "missed_abstained"
        elif top[0][0] == gold:
            status = "correct"
        else:
            status = "wrong_technique"
        counts[status] = counts.get(status, 0) + 1
        records.append(
            {
                "row_id": index,
                "status": status,
                "gold": gold,
                "gold_name": names.get(gold, ""),
                "top1": top[0][0],
                "top1_name": names[top[0][0]],
                "top1_score": round(top[0][1], 3),
                "top2": top[1][0],
                "top2_score": round(top[1][1], 3),
                "top3": top[2][0],
                "top3_score": round(top[2][1], 3),
                "report": row["report"],
                "page": row["page"],
                "sentence": row["sentence"],
            }
        )

    records.sort(key=lambda record: (STATUS_ORDER.index(record["status"]), record["row_id"]))
    fieldnames = list(records[0].keys())
    with open(OUT_DIR / "behavior_predictions.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    print("Behavior rows:", len(behavior), "| threshold:", DEFAULT_THRESHOLD)
    for status in STATUS_ORDER:
        print("  %-18s %d" % (status, counts.get(status, 0)))

    if false_positives:
        fp_scores = _encode([row["sentence"] for _, row in false_positives]) @ matrix.T
        best = fp_scores.max(axis=1)
        print("\nFilter false positives (passed the filter, labeled not_behavior):", len(false_positives))
        print("  thr    abstained")
        for threshold in THRESHOLDS:
            print("  %.2f   %.3f" % (threshold, float((best < threshold).mean())))
        with open(OUT_DIR / "filter_false_positives.csv", "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["row_id", "best_score", "best_technique", "sentence"])
            for (index, row), line in zip(false_positives, fp_scores):
                position = int(np.argmax(line))
                writer.writerow([index, round(float(line[position]), 3), ids[position], row["sentence"]])

    print("Saved to", OUT_DIR)


if __name__ == "__main__":
    main()