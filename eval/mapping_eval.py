import csv
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.services.mapping_service import DEFAULT_THRESHOLD, _encode
from backend.attck.loader import load_techniques, technique_embedding_text
from eval.baseline_tfidf import tfidf_scores

SPLIT = sys.argv[1] if len(sys.argv) > 1 else "dev"
LABELED = ROOT / "data" / "labeling" / f"{SPLIT}_candidates_labeled.csv"
OUT_DIR = ROOT / "eval" / "results" / SPLIT
OUT_OF_SCOPE = "OUT_OF_SCOPE"
THRESHOLDS = [round(0.05 * step, 2) for step in range(1, 15)]
CHOSEN = "name_and_description"


def load_behavior_rows():
    with open(LABELED, newline="", encoding="utf-8-sig") as f:
        return [row for row in csv.DictReader(f) if row["is_behavior"] == "1"]


def variant_texts(techniques):
    return {
        "description_only": [item["description"] for item in techniques],
        "name_and_description": [technique_embedding_text(item) for item in techniques],
        "name_description_tactic": [
            f"{technique_embedding_text(item)} Tactic: {item['tactic']}."
            for item in techniques
        ],
    }


def topk_accuracy(scores, gold, ids, k):
    hits = 0
    for row, label in zip(scores, gold):
        top = [ids[index] for index in np.argsort(-row)[:k]]
        hits += label in top
    return hits / len(gold) if gold else 0.0


def threshold_table(method, scores, gold, ids):
    best_score = scores.max(axis=1)
    best_id = [ids[index] for index in scores.argmax(axis=1)]
    n_in_scope = sum(1 for label in gold if label != OUT_OF_SCOPE)
    n_out_of_scope = len(gold) - n_in_scope
    table = []
    for threshold in THRESHOLDS:
        predicted = best_score >= threshold
        n_predicted = int(predicted.sum())
        correct = sum(
            1
            for made, guess, label in zip(predicted, best_id, gold)
            if made and guess == label
        )
        precision = correct / n_predicted if n_predicted else 0.0
        recall = correct / n_in_scope if n_in_scope else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        abstained_out_of_scope = sum(
            1 for made, label in zip(predicted, gold) if not made and label == OUT_OF_SCOPE
        )
        table.append(
            {
                "method": method,
                "threshold": threshold,
                "coverage": n_predicted / len(gold),
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "out_of_scope_abstained": (
                    abstained_out_of_scope / n_out_of_scope if n_out_of_scope else 0.0
                ),
            }
        )
    return table


def write_csv(path, rows, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def save_plot(table):
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed, skipping the threshold plot")
        return
    xs = [row["threshold"] for row in table]
    plt.figure(figsize=(7, 4))
    for key in ("precision", "recall", "coverage"):
        plt.plot(xs, [row[key] for row in table], marker="o", label=key)
    plt.xlabel("similarity threshold")
    plt.ylabel("value")
    plt.title("Threshold analysis (embeddings, dev set)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "threshold_curve.png", dpi=150)
    plt.close()


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = load_behavior_rows()
    if not rows:
        print("No behavior rows found in", LABELED)
        return

    techniques = load_techniques()
    ids = [item["technique_id"] for item in techniques]
    sentences = [row["sentence"] for row in rows]
    gold = [row["technique_id"] for row in rows]
    in_scope = [index for index, label in enumerate(gold) if label != OUT_OF_SCOPE]
    gold_in = [gold[index] for index in in_scope]

    print("Behavior rows:", len(rows))
    print("In scope:", len(in_scope), "| OUT_OF_SCOPE:", len(rows) - len(in_scope))
    unseen = sorted({label for label in gold_in if label not in ids})
    if unseen:
        print("WARNING: labels not in techniques.json:", unseen)

    sentence_vectors = _encode(sentences)
    all_scores = {}
    for name, texts in variant_texts(techniques).items():
        all_scores[name] = sentence_vectors @ _encode(texts).T
    all_scores["tfidf_baseline"] = tfidf_scores(
        sentences, [technique_embedding_text(item) for item in techniques]
    )

    print("\nTop-k accuracy on in-scope rows (no threshold):")
    for name, scores in all_scores.items():
        scores_in = scores[in_scope]
        print(
            "  %-26s top-1: %.3f | top-3: %.3f"
            % (
                name,
                topk_accuracy(scores_in, gold_in, ids, 1),
                topk_accuracy(scores_in, gold_in, ids, 3),
            )
        )

    table = threshold_table(CHOSEN, all_scores[CHOSEN], gold, ids)
    table += threshold_table("tfidf_baseline", all_scores["tfidf_baseline"], gold, ids)
    write_csv(
        OUT_DIR / "threshold_analysis.csv",
        table,
        ["method", "threshold", "coverage", "precision", "recall", "f1", "out_of_scope_abstained"],
    )
    save_plot([row for row in table if row["method"] == CHOSEN])

    print("\nThreshold analysis (%s):" % CHOSEN)
    print("  thr   coverage  precision  recall    f1     oos_abstained")
    for row in table:
        if row["method"] != CHOSEN:
            continue
        print(
            "  %.2f   %.3f     %.3f      %.3f   %.3f   %.3f"
            % (
                row["threshold"],
                row["coverage"],
                row["precision"],
                row["recall"],
                row["f1"],
                row["out_of_scope_abstained"],
            )
        )

    chosen_scores = all_scores[CHOSEN]
    best_score = chosen_scores.max(axis=1)
    best_id = [ids[index] for index in chosen_scores.argmax(axis=1)]
    predicted = [
        guess if score >= DEFAULT_THRESHOLD else "ABSTAIN"
        for guess, score in zip(best_id, best_score)
    ]

    classes = sorted(set(gold) | set(predicted))
    matrix = confusion_matrix(gold, predicted, labels=classes)
    with open(OUT_DIR / "confusion_matrix.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["true \\ predicted"] + classes)
        for label, line in zip(classes, matrix):
            writer.writerow([label] + list(line))

    technique_labels = sorted({label for label in gold if label != OUT_OF_SCOPE})
    precision, recall, f1, support = precision_recall_fscore_support(
        gold, predicted, labels=technique_labels, zero_division=0
    )
    write_csv(
        OUT_DIR / "per_technique.csv",
        [
            {
                "technique_id": label,
                "precision": round(float(p), 3),
                "recall": round(float(r), 3),
                "f1": round(float(f), 3),
                "support": int(s),
            }
            for label, p, r, f, s in zip(technique_labels, precision, recall, f1, support)
        ],
        ["technique_id", "precision", "recall", "f1", "support"],
    )
    macro = f1_score(gold, predicted, labels=technique_labels, average="macro", zero_division=0)
    print("\nAt threshold %.2f: macro-F1 over techniques present: %.3f" % (DEFAULT_THRESHOLD, macro))
    print("Techniques with labels:", len(technique_labels))
    print("Saved to", OUT_DIR)


if __name__ == "__main__":
    main()