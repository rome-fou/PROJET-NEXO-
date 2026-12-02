
import json
from pathlib import Path

from evaluate import evaluate_cases


DATASET = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "evaluation_cases.json"
)


def load_cases():
    with DATASET.open("r", encoding="utf-8") as file:
        return json.load(file)


def test_dataset_contains_12_cases():
    cases = load_cases()

    assert len(cases) == 12

    assert sum(
        case["label"] == "phishing"
        for case in cases
    ) == 6

    assert sum(
        case["label"] == "legitimate"
        for case in cases
    ) == 6


def test_evaluation_metrics():
    results = evaluate_cases(load_cases())

    matrix = results["confusion_matrix"]

    assert matrix["TP"] == 5
    assert matrix["TN"] == 6
    assert matrix["FP"] == 0
    assert matrix["FN"] == 1

    assert results["evaluated"] == 12
    assert results["metrics"]["precision"] == 1.0

    assert round(
        results["metrics"]["recall"], 2
    ) == 0.83


def test_indeterminate_is_not_a_negative():
    cases = [{
        "id": "URL-INVALID",
        "type": "url",
        "label": "phishing",
        "data": {
            "url": "not-a-url"
        }
    }]

    results = evaluate_cases(cases)

    assert results["indeterminate"] == 1
    assert results["evaluated"] == 0
    assert results["confusion_matrix"]["FN"] == 0
    assert results["metrics"]["coverage"] == 0
