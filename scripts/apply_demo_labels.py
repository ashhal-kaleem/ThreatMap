import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "labeling" / "demo_candidates.csv"
INPUT = ROOT / "data" / "labeling" / "demo_labels.txt"
OUT = ROOT / "data" / "labeling" / "demo_candidates_labeled.csv"
TECHNIQUES = ROOT / "backend" / "attck" / "techniques.json"
OUT_OF_SCOPE = "OUT_OF_SCOPE"


def main():
    with open(TECHNIQUES, encoding="utf-8") as f:
        valid_ids = {item["technique_id"] for item in json.load(f)}

    with open(SOURCE, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)

    labels = {}
    errors = []
    with open(INPUT, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("```"):
                continue
            parts = [part.strip() for part in line.split("|")]
            try:
                row_id = int(parts[0])
            except ValueError:
                errors.append("bad line: " + line[:80])
                continue
            behavior = parts[1] if len(parts) > 1 else ""
            technique = parts[2] if len(parts) > 2 else ""
            if not 1 <= row_id <= len(rows):
                errors.append(f"id out of range: {row_id}")
            elif behavior == "not_behavior":
                labels[row_id] = ("0", "")
            elif behavior == "behavior" and (technique == OUT_OF_SCOPE or technique in valid_ids):
                labels[row_id] = ("1", technique)
            else:
                errors.append(f"row {row_id}: invalid label '{behavior}' / '{technique}'")

    missing = []
    for index, row in enumerate(rows, start=1):
        if index in labels:
            row["is_behavior"], row["technique_id"] = labels[index]
        else:
            row["is_behavior"], row["technique_id"] = "", ""
            missing.append(index)

    try:
        with open(OUT, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    except PermissionError:
        print("Close the CSV in Excel and run the script again.")
        return

    behavior_count = sum(1 for value in labels.values() if value[0] == "1")
    print("Labeled:", len(labels), "of", len(rows))
    print("Behavior:", behavior_count, "| Not behavior:", len(labels) - behavior_count)
    print("Unlabeled rows:", missing)
    for error in errors:
        print("ERROR:", error)


if __name__ == "__main__":
    main()