
import json

import pytest

from evaluate_holdout import (
    load_dataset,
    run_holdout_evaluation
)


def test_holdout_dataset_size():
    """Verifie le nombre de nouveaux scenarios."""

    cases = load_dataset()

    assert len(cases) == 20

    identifiers = [case["id"] for case in cases]

    assert len(identifiers) == len(set(identifiers))


def test_holdout_dataset_distribution():
    """Verifie la repartition des scenarios."""

    cases = load_dataset()

    for analysis_type in ("email", "url"):

        selected = [
            case for case in cases
            if case["type"] == analysis_type
        ]

        assert len(selected) == 10

        assert sum(
            case["label"] == "phishing"
            for case in selected
        ) == 5

        assert sum(
            case["label"] == "legitimate"
            for case in selected
        ) == 5


def test_holdout_evaluation_consistency():
    """Verifie la coherence des statistiques."""

    cases = load_dataset()

    results = run_holdout_evaluation(cases)

    assert results["overall"]["total"] == 20
    assert results["email"]["total"] == 10
    assert results["url"]["total"] == 10

    for group in ("overall", "email", "url"):

        current = results[group]
        matrix = current["confusion_matrix"]

        classified = sum(matrix.values())

        assert classified == current["evaluated"]

        assert (
            current["evaluated"]
            + current["indeterminate"]
            == current["total"]
        )

        assert len(current["details"]) == current["total"]

        for metric in current["metrics"].values():
            assert metric is None or 0 <= metric <= 1

    overall_matrix = results["overall"]["confusion_matrix"]
    email_matrix = results["email"]["confusion_matrix"]
    url_matrix = results["url"]["confusion_matrix"]

    for key in ("TP", "TN", "FP", "FN"):
        assert overall_matrix[key] == (
            email_matrix[key] + url_matrix[key]
        )


def test_holdout_rejects_duplicate_ids(tmp_path):
    """Refuse les identifiants dupliques."""

    cases = load_dataset()

    invalid_cases = [cases[0], cases[0]]

    path = tmp_path / "duplicate_cases.json"

    path.write_text(
        json.dumps(invalid_cases),
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        load_dataset(path)
