"""
Evaluation harness: runs pipeline against ground-truth test cases.
Reports triage accuracy, reasoning faithfulness, playbook completeness.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import json
import time
from pathlib import Path
from typing import List, Dict

from models.schemas import Alert, TriageResult, Playbook
from pipeline.graph import run_pipeline
from rag.ingest import run_ingestion

TEST_CASES_PATH = Path(__file__).parent / "test_cases.json"

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

REQUIRED_PLAYBOOK_SECTIONS = [
    "executive_summary", "attack_chain", "containment_steps",
    "eradication_steps", "recovery_steps", "lessons_learned"
]


def severity_accuracy(predicted: str, expected: str) -> float:
    """Exact match = 1.0, adjacent = 0.5, far off = 0.0"""
    if predicted == expected:
        return 1.0
    diff = abs(SEVERITY_ORDER.get(predicted, 0) - SEVERITY_ORDER.get(expected, 0))
    return 0.5 if diff == 1 else 0.0


def reasoning_faithfulness(triage: TriageResult) -> float:
    """Score based on reasoning chain completeness (5 steps expected)."""
    steps = triage.reasoning_chain
    if not steps:
        return 0.0
    score = min(len(steps) / 5.0, 1.0)
    # Bonus if each step has substantive reasoning (>20 chars)
    substantive = sum(1 for s in steps if len(s.reasoning) > 20)
    score = (score + min(substantive / 5.0, 1.0)) / 2
    return round(score, 3)


def playbook_completeness(playbook: Playbook) -> float:
    """Score based on presence and non-emptiness of all required sections."""
    scores = []
    for section in REQUIRED_PLAYBOOK_SECTIONS:
        val = getattr(playbook, section, None)
        if val is None:
            scores.append(0.0)
        elif isinstance(val, list):
            scores.append(1.0 if len(val) >= 2 else 0.5)
        elif isinstance(val, str):
            scores.append(1.0 if len(val) > 30 else 0.5)
    return round(sum(scores) / len(scores), 3)


def run_eval(test_cases: List[Dict] = None, max_cases: int = None) -> Dict:
    if test_cases is None:
        with open(TEST_CASES_PATH) as f:
            test_cases = json.load(f)

    if max_cases:
        test_cases = test_cases[:max_cases]

    run_ingestion()

    results = []
    for tc in test_cases:
        print(f"\n[eval] Running {tc['alert_id']}: {tc['description']}")
        alert = Alert(alert_id=tc["alert_id"], raw_text=tc["raw_text"])
        start = time.time()
        try:
            output = run_pipeline(alert)
            elapsed = round(time.time() - start, 2)

            sev_score = severity_accuracy(output.triage.severity.value, tc["expected_severity"])
            faith_score = reasoning_faithfulness(output.triage)
            complete_score = playbook_completeness(output.playbook)

            results.append({
                "alert_id": tc["alert_id"],
                "description": tc["description"],
                "expected_severity": tc["expected_severity"],
                "predicted_severity": output.triage.severity.value,
                "severity_score": sev_score,
                "faithfulness_score": faith_score,
                "completeness_score": complete_score,
                "elapsed_seconds": elapsed,
                "status": "pass",
            })
            print(f"  ✓ Severity: {output.triage.severity.value} (expected {tc['expected_severity']}) | Faith: {faith_score} | Complete: {complete_score} | {elapsed}s")
        except Exception as e:
            results.append({
                "alert_id": tc["alert_id"],
                "description": tc["description"],
                "status": "error",
                "error": str(e),
            })
            print(f"  ✗ Error: {e}")

    passed = [r for r in results if r["status"] == "pass"]
    triage_accuracy = round(sum(r["severity_score"] for r in passed) / len(passed) * 100, 1) if passed else 0
    avg_faithfulness = round(sum(r["faithfulness_score"] for r in passed) / len(passed), 3) if passed else 0
    avg_completeness = round(sum(r["completeness_score"] for r in passed) / len(passed), 3) if passed else 0

    summary = {
        "total_cases": len(test_cases),
        "passed": len(passed),
        "failed": len(test_cases) - len(passed),
        "triage_accuracy_pct": triage_accuracy,
        "avg_reasoning_faithfulness": avg_faithfulness,
        "avg_playbook_completeness": avg_completeness,
        "results": results,
    }

    print(f"\n{'='*60}")
    print(f"EVAL RESULTS")
    print(f"{'='*60}")
    print(f"Total cases:          {summary['total_cases']}")
    print(f"Passed:               {summary['passed']}")
    print(f"Triage accuracy:      {summary['triage_accuracy_pct']}%")
    print(f"Avg faithfulness:     {summary['avg_reasoning_faithfulness']}")
    print(f"Avg completeness:     {summary['avg_playbook_completeness']}")
    print(f"{'='*60}")

    return summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--max", type=int, default=None, help="Max test cases to run")
    parser.add_argument("--output", type=str, default=None, help="Save results to JSON file")
    args = parser.parse_args()

    summary = run_eval(max_cases=args.max)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"\nResults saved to {args.output}")
