import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
split = sys.argv[1] if len(sys.argv) > 1 else "demo"
with open(ROOT / "data" / "labeling" / f"{split}_candidates.csv", newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))
out = ROOT / "data" / "labeling" / f"{split}_sentences.txt"
with open(out, "w", encoding="utf-8") as f:
    for index, row in enumerate(rows, start=1):
        f.write(f"{index} | {row['sentence']}\n")
print("Wrote", len(rows), "sentences to", out)