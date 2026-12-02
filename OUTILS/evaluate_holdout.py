
"""
NEXO V0.7 - Evaluation avancee

Analyse un nouveau jeu de donnees et compare
les performances des modules e-mail et URL.

Aucune connexion reseau n'est effectuee.
"""

import json
from pathlib import Path

from evaluate import evaluate_cases


BASE_DIR = Path(__file__).resolve().parent

DATASET_PATH = (
    BASE_DIR
    / "examples"
    / "holdout_cases.json"
)


def load_dataset(path=DATASET_PATH):
    """Charge et valide la structure du jeu de donnees."""

    with Path(path).open("r", encoding="utf-8") as file:
        cases = json.load(file)

    if not isinstance(cases, list) or not cases:
        raise ValueError(
            "Le jeu de donnees doit etre une liste non vide."
        )

    identifiers = set()

    for case in cases:

        if not isinstance(case, dict):
            raise ValueError("Scenario invalide.")

        identifier = case.get("id")

        if not isinstance(identifier, str) or not identifier:
            raise ValueError("Identifiant de scenario invalide.")

        if identifier in identifiers:
            raise ValueError(
                f"Identifiant duplique : {identifier}"
            )

        identifiers.add(identifier)

        if case.get("type") not in ("email", "url"):
            raise ValueError(
                f"Type invalide : {identifier}"
            )

        if case.get("label") not in (
            "phishing",
            "legitimate"
        ):
            raise ValueError(
                f"Etiquette invalide : {identifier}"
            )

        data = case.get("data")

        if not isinstance(data, dict):
            raise ValueError(
                f"Donnees invalides : {identifier}"
            )

        if case["type"] == "email":
            required = ("sender", "subject", "body")
        else:
            required = ("url",)

        for field in required:
            if (
                field not in data
                or not isinstance(data[field], str)
            ):
                raise ValueError(
                    f"Champ {field} invalide : {identifier}"
                )

    return cases


def run_holdout_evaluation(cases):
    """
    Calcule les resultats globaux et par module.
    """

    overall = evaluate_cases(cases)

    email_cases = [
        case for case in cases
        if case["type"] == "email"
    ]

    url_cases = [
        case for case in cases
        if case["type"] == "url"
    ]

    return {
        "dataset": "NEXO V0.7 - scenarios synthetiques",
        "overall": overall,
        "email": evaluate_cases(email_cases),
        "url": evaluate_cases(url_cases)
    }


def format_percentage(value):
    """Formate un indicateur de performance."""

    if value is None:
        return "Non calculable"

    return f"{value * 100:.2f} %"


def print_results(title, results):
    """Affiche les statistiques d'un groupe."""

    matrix = results["confusion_matrix"]
    metrics = results["metrics"]

    print(f"\n--- {title} ---")

    print(f"Scenarios : {results['total']}")
    print(f"Evalues : {results['evaluated']}")
    print(f"Indetermines : {results['indeterminate']}")

    print("\nMatrice de confusion :")

    print(f"  TP : {matrix['TP']}")
    print(f"  TN : {matrix['TN']}")
    print(f"  FP : {matrix['FP']}")
    print(f"  FN : {matrix['FN']}")

    print("\nPerformances :")

    for key in (
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "coverage"
    ):
        print(
            f"  {key} : "
            f"{format_percentage(metrics[key])}"
        )


def print_errors(results):
    """Identifie les scenarios mal classes."""

    print("\n--- SCENARIOS A EXAMINER ---")

    errors = [
        detail
        for detail in results["details"]
        if detail["category"] in (
            "FP",
            "FN",
            "INDETERMINATE"
        )
    ]

    if not errors:
        print("Aucune erreur ou abstention dans ce jeu.")
        return

    for detail in errors:
        print(
            f"\nID : {detail['id']}"
            f"\n  Categorie : {detail['category']}"
            f"\n  Attendu : {detail['expected']}"
            f"\n  Predit : {detail['predicted']}"
            f"\n  Score : {detail['risk_score']}"
            f"\n  Indices : {detail['indicators']}"
        )


def main():
    cases = load_dataset()

    results = run_holdout_evaluation(cases)

    print("=" * 50)
    print("NEXO V0.7 - EVALUATION AVANCEE")
    print("=" * 50)

    print_results(
        "RESULTATS GLOBAUX",
        results["overall"]
    )

    print_results(
        "ANALYSE DES E-MAILS",
        results["email"]
    )

    print_results(
        "ANALYSE DES URL",
        results["url"]
    )

    print_errors(results["overall"])

    print("\n" + "=" * 50)
    print("LIMITES DE L'EVALUATION")
    print("=" * 50)

    print(
        "Jeu synthetique cree pour le projet NEXO."
    )
    print(
        "Les resultats ne mesurent pas la detection "
        "du phishing en conditions reelles."
    )
    print(
        "Les scores ne sont pas des probabilites "
        "de fraude."
    )


if __name__ == "__main__":
    main()
