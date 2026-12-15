import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "labeling" / "dev_candidates.csv"
OUT = ROOT / "data" / "labeling" / "ls_tasks.csv"

with open(SOURCE, newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))

with open(OUT, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["row_id", "report", "page", "sentence"])
    for index, row in enumerate(rows, start=1):
        writer.writerow([index, row["report"], row["page"], row["sentence"]])

print("Tasks written:", len(rows))