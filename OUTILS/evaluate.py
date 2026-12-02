
import argparse
import json
from pathlib import Path

from reports.report_generator import build_report


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = BASE_DIR / "examples" / "evaluation_cases.json"

POSITIVE_LEVELS = {"modere", "eleve"}


def evaluate_cases(cases: list[dict]) -> dict:
    """Compare les prédictions NEXO aux étiquettes attendues."""

    tp = 0
    tn = 0
    fp = 0
    fn = 0
    indeterminate = 0
    details = []

    for case in cases:
        expected = case["label"]

        if expected not in ("phishing", "legitimate"):
            raise ValueError(
                f"Étiquette invalide pour {case['id']}"
            )

        report = build_report(
            case["type"],
            case["data"]
        )

        risk_level = report["risk_level"]

        if risk_level == "indetermine":
            prediction = "indeterminate"
            category = "INDETERMINATE"
            indeterminate += 1

        else:
            prediction = (
                "phishing"
                if risk_level in POSITIVE_LEVELS
                else "legitimate"
            )

            if expected == "phishing":
                if prediction == "phishing":
                    tp += 1
                    category = "TP"
                else:
                    fn += 1
                    category = "FN"

            else:
                if prediction == "phishing":
                    fp += 1
                    category = "FP"
                else:
                    tn += 1
                    category = "TN"

        details.append({
            "id": case["id"],
            "expected": expected,
            "predicted": prediction,
            "category": category,
            "risk_score": report["risk_score"],
            "risk_level": risk_level,
            "status": report["status"],
            "indicators": [
                item["type"]
                for item in report["indicators"]
            ]
        })

    evaluated = tp + tn + fp + fn
    total = len(cases)

    precision = (
        tp / (tp + fp)
        if tp + fp > 0 else None
    )

    recall = (
        tp / (tp + fn)
        if tp + fn > 0 else None
    )

    accuracy = (
        (tp + tn) / evaluated
        if evaluated > 0 else None
    )

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None
        and recall is not None
        and precision + recall > 0
        else None
    )

    coverage = (
        evaluated / total
        if total > 0 else None
    )

    return {
        "total": total,
        "evaluated": evaluated,
        "indeterminate": indeterminate,
        "confusion_matrix": {
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn
        },
        "metrics": {
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "coverage": coverage
        },
        "details": details
    }


def main():
    parser = argparse.ArgumentParser(
        description="Évaluation du moteur NEXO"
    )

    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=None
    )

    args = parser.parse_args()

    with args.dataset.open(
        "r", encoding="utf-8"
    ) as file:
        cases = json.load(file)

    results = evaluate_cases(cases)

    print("\n=== NEXO - ÉVALUATION V0.6 ===")
    print(f"Scénarios : {results['total']}")
    print(f"Évalués : {results['evaluated']}")
    print(f"Indéterminés : {results['indeterminate']}")

    print("\nMatrice de confusion :")

    for key, value in results["confusion_matrix"].items():
        print(f"  {key}: {value}")

    print("\nIndicateurs de performance :")

    for name, value in results["metrics"].items():
        formatted = (
            f"{value:.2%}"
            if value is not None
            else "Non calculable"
        )
        print(f"  {name}: {formatted}")

    print("\nDétail des scénarios :")

    for item in results["details"]:
        print(
            f"  {item['id']}: "
            f"{item['category']} "
            f"(score={item['risk_score']})"
        )

    if args.output is not None:
        args.output.parent.mkdir(
            parents=True, exist_ok=True
        )

        with args.output.open(
            "w", encoding="utf-8"
        ) as file:
            json.dump(
                results,
                file,
                ensure_ascii=False,
                indent=2
            )

        print(f"\nRapport enregistré : {args.output}")


if __name__ == "__main__":
    main()
