import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "labeling" / "dev_candidates.csv"
EXPORT = ROOT / "data" / "labeling" / "ls_export.json"
OUT = ROOT / "data" / "labeling" / "dev_candidates_labeled.csv"
TECHNIQUES = ROOT / "backend" / "attck" / "techniques.json"
OUT_OF_SCOPE = "OUT_OF_SCOPE"


def first_value(value):
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "").strip()


def main():
    with open(TECHNIQUES, encoding="utf-8") as f:
        valid_ids = {item["technique_id"] for item in json.load(f)}

    with open(SOURCE, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)

    with open(EXPORT, encoding="utf-8") as f:
        items = json.load(f)

    labels = {}
    for item in items:
        behavior = first_value(item.get("is_behavior"))
        technique = first_value(item.get("technique")).split(" ")[0]
        labels[int(item["row_id"])] = (behavior, technique)

    missing = []
    errors = []
    counts = {"behavior": 0, "not_behavior": 0, "out_of_scope": 0}

    for index, row in enumerate(rows, start=1):
        behavior, technique = labels.get(index, ("", ""))
        row["is_behavior"] = ""
        row["technique_id"] = ""
        if behavior == "not_behavior":
            row["is_behavior"] = "0"
            counts["not_behavior"] += 1
        elif behavior == "behavior":
            if technique != OUT_OF_SCOPE and technique not in valid_ids:
                errors.append(f"row {index}: missing or unknown technique '{technique}'")
                continue
            row["is_behavior"] = "1"
            row["technique_id"] = technique
            counts["behavior"] += 1
            if technique == OUT_OF_SCOPE:
                counts["out_of_scope"] += 1
        else:
            missing.append(index)

    try:
        with open(OUT, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    except PermissionError:
        print("Close the CSV in Excel and run the script again.")
        return

    print("Rows:", len(rows))
    print("Behavior:", counts["behavior"], "| of which OUT_OF_SCOPE:", counts["out_of_scope"])
    print("Not behavior:", counts["not_behavior"])
    print("Unlabeled rows:", missing)
    for error in errors:
        print("ERROR:", error)


if __name__ == "__main__":
    main()