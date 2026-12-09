"""Simple evaluation runner for SupplyShield synthetic samples (no AI)."""

import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(ROOT, "backend")
DATASET_PATH = os.path.join(ROOT, "eval", "dataset.csv")
RESULTS_PATH = os.path.join(ROOT, "eval", "results.csv")


def compute_metrics(records):
    """Compute TP, FP, FN, TN, precision, and recall from (actual, predicted) rows."""
    tp = sum(1 for r in records if r["actual"] == "suspicious" and r["predicted"] == "suspicious")
    fp = sum(1 for r in records if r["actual"] == "benign" and r["predicted"] == "suspicious")
    fn = sum(1 for r in records if r["actual"] == "suspicious" and r["predicted"] == "benign")
    tn = sum(1 for r in records if r["actual"] == "benign" and r["predicted"] == "benign")
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall}


def run_evaluation():
    """Run existing scanner on each dataset row, save results.csv, and print metrics."""
    # Allow host subprocess fallback ONLY if Docker is not available for these synthetic tests.
    os.environ.setdefault("SUPPLYSHIELD_ALLOW_WEAK_MODE", "1")
    if BACKEND_DIR not in sys.path:
        sys.path.insert(0, BACKEND_DIR)
    from cli import scan_file_local

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    records = []
    for row in rows:
        sample_path = os.path.join(ROOT, row["path"])
        assessment = scan_file_local(sample_path)
        verdict = assessment.get("verdict", "CLEAN")
        predicted = "benign" if verdict == "CLEAN" else "suspicious"
        records.append({
            "name": row["name"],
            "actual": row["label"],
            "predicted": predicted,
            "verdict": verdict,
            "score": assessment.get("composite_risk_score", 0),
        })

    with open(RESULTS_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["name", "actual", "predicted", "verdict", "score"])
        writer.writeheader()
        writer.writerows(records)

    metrics = compute_metrics(records)
    print(f"Samples: {len(records)} | TP={metrics['tp']} FP={metrics['fp']} FN={metrics['fn']} TN={metrics['tn']}")
    print(f"Precision: {metrics['precision']:.2%} | Recall: {metrics['recall']:.2%}")
    print(f"Saved: {RESULTS_PATH}")
    return metrics


if __name__ == "__main__":
    run_evaluation()
