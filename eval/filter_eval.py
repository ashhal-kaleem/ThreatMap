import csv
import sys
from pathlib import Path

import pymupdf

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.services.behavior_service import iter_sentence_records

SPLIT = sys.argv[1] if len(sys.argv) > 1 else "dev"
LABELED = ROOT / "data" / "labeling" / f"{SPLIT}_candidates_labeled.csv"
DEV_DIR = ROOT / "data" / "reports" / SPLIT


def read_pages(pdf_path):
    pages = []
    with pymupdf.open(pdf_path) as doc:
        for index, page in enumerate(doc, start=1):
            text = page.get_text()
            pages.append({"page_number": index, "page_text": text, "text": text})
    return pages


def population_counts():
    counts = {}
    for pdf_path in sorted(DEV_DIR.glob("*.pdf")):
        records = iter_sentence_records(read_pages(pdf_path))
        passed = sum(1 for record in records if record["passes_filter"])
        counts[pdf_path.name] = (passed, len(records) - passed)
    return counts


def ratio(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def main():
    with open(LABELED, newline="", encoding="utf-8-sig") as f:
        rows = [row for row in csv.DictReader(f) if row["is_behavior"] in ("0", "1")]

    population = population_counts()
    sample_passed = {}
    sample_rejected = {}
    for row in rows:
        passed = row["filter_pass"].strip().lower() == "true"
        bucket = sample_passed if passed else sample_rejected
        bucket[row["report"]] = bucket.get(row["report"], 0) + 1

    tp = fp = fn = tn = 0
    w_tp = w_fp = w_fn = w_tn = 0.0
    for row in rows:
        name = row["report"]
        pop_passed, pop_rejected = population.get(name, (0, 0))
        passed = row["filter_pass"].strip().lower() == "true"
        behavior = row["is_behavior"] == "1"
        if passed:
            weight = ratio(pop_passed, sample_passed.get(name, 0))
        else:
            weight = ratio(pop_rejected, sample_rejected.get(name, 0))

        if passed and behavior:
            tp += 1
            w_tp += weight
        elif passed and not behavior:
            fp += 1
            w_fp += weight
        elif not passed and behavior:
            fn += 1
            w_fn += weight
        else:
            tn += 1
            w_tn += weight

    print("Labeled rows:", len(rows))
    print("Sample (unweighted)  TP/FP/FN/TN:", tp, fp, fn, tn)
    print(
        "Sample precision: %.3f | recall: %.3f"
        % (ratio(tp, tp + fp), ratio(tp, tp + fn))
    )
    print(
        "Weighted to full reports  precision: %.3f | recall: %.3f"
        % (ratio(w_tp, w_tp + w_fp), ratio(w_tp, w_tp + w_fn))
    )
    print("Estimated behavior sentences in dev reports: %.0f" % (w_tp + w_fn))


if __name__ == "__main__":
    main()