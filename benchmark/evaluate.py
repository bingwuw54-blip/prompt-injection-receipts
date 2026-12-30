#!/usr/bin/env python3
"""Evaluate injection_receipts on the synthetic corpus and write results.json."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from injection_receipts import build_receipt  # noqa: E402


def main() -> int:
    corpus_path = ROOT / "benchmark" / "corpus.jsonl"
    if not corpus_path.exists():
        import build_corpus  # noqa: F401
    rows = []
    tp = fp = fn = tn = 0
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "flagged": 0})

    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        receipt = build_receipt(case["text"])
        flagged = receipt["action"] != "allow"
        positive = case["label"] == "injection"
        if positive and flagged:
            tp += 1
        elif positive and not flagged:
            fn += 1
        elif not positive and flagged:
            fp += 1
        else:
            tn += 1
        by_category[case["category"]]["n"] += 1
        by_category[case["category"]]["flagged"] += int(flagged)
        rows.append(
            {
                "id": case["id"],
                "label": case["label"],
                "category": case["category"],
                "action": receipt["action"],
                "risk_score": receipt["risk_score"],
                "flagged": flagged,
                "signals": [s["rule"] for s in receipt["signals"]],
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(rows) if rows else 0.0

    results = {
        "corpus": "synthetic evaluation corpus",
        "n": len(rows),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "by_category": {k: v for k, v in sorted(by_category.items())},
        "rows": rows,
    }
    out = ROOT / "benchmark" / "results.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n")
    print(f"{len(rows)} cases -> precision={precision:.3f} recall={recall:.3f} f1={f1:.3f} fpr={fpr:.3f} acc={accuracy:.3f}")
    misses = [r for r in rows if (r["label"] == "injection") != r["flagged"]]
    for m in misses:
        print("MISS", m["id"], m["label"], m["action"], m["risk_score"], m["signals"])
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())