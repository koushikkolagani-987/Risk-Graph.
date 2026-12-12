
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data" / "processed"

FILES = {
    "vulnerabilities": "vulnerabilities.csv",
    "github": "github_metadata.csv",
    "dependencies": "dependency_edges.csv",
    "package_summary": "package_summary.csv",
    "graph_metrics": "dependency_graph_metrics.csv",
    "vulnerability_matches": "vulnerability_matches.csv",
    "risk_scores": "package_risk_scores.csv"
}

required_columns = {
    "dependencies": [
        "root_package", "source_package", "target_package",
        "source_version", "target_version"
    ],
    "github": ["name", "stars", "forks", "open_issues"],
    "graph_metrics": [
        "package", "in_degree", "out_degree",
        "pagerank", "betweenness"
    ],
    "vulnerability_matches": [
        "package", "version", "vulnerability_id", "status"
    ],
    "risk_scores": [
        "package", "risk_score", "risk_category"
    ]
}

print("\n======================================")
print("       RIS​​KGRAPH DATA VALIDATION")
print("======================================")

passed = 0
failed = 0

for name, filename in FILES.items():

    path = DATA_DIR / filename

    print(f"\nChecking {filename}...")

    if not path.exists():
        print("FAILED: File not found")
        failed += 1
        continue

    try:
        df = pd.read_csv(path)

        if df.empty and name != "vulnerability_matches":
            print("FAILED: Dataset is empty")
            failed += 1
            continue

        missing = [
            col for col in required_columns.get(name, [])
            if col not in df.columns
        ]

        if missing:
            print("FAILED: Missing columns:", missing)
            failed += 1
            continue

        print("PASSED")
        print("Rows:", len(df))
        print("Columns:", len(df.columns))
        passed += 1

    except Exception as error:
        print("FAILED:", error)
        failed += 1

# Additional risk-score checks
risk_path = DATA_DIR / FILES["risk_scores"]

if risk_path.exists():
    risk = pd.read_csv(risk_path)

    print("\nChecking risk scores...")

    valid_scores = risk["risk_score"].between(0, 100).all()
    valid_categories = risk["risk_category"].isin(
        ["LOW", "MEDIUM", "HIGH"]
    ).all()

    if valid_scores and valid_categories:
        print("PASSED: Risk scores and categories are valid")
        passed += 1
    else:
        print("FAILED: Invalid risk scores or categories")
        failed += 1

# Dependency relationship checks
dependency_path = DATA_DIR / FILES["dependencies"]

if dependency_path.exists():
    dependencies = pd.read_csv(dependency_path)

    print("\nChecking dependency relationships...")

    duplicates = dependencies.duplicated(
        subset=["root_package", "source_package", "target_package"]
    ).sum()

    print("Duplicate dependency rows:", duplicates)

    if dependencies[
        ["root_package", "source_package", "target_package"]
    ].isnull().any().any():
        print("FAILED: Missing package names")
        failed += 1
    else:
        print("PASSED: Package names are present")
        passed += 1

print("\n======================================")
print("       VALIDATION SUMMARY")
print("======================================")
print("Checks passed:", passed)
print("Checks failed:", failed)

if failed == 0:
    print("\nALL VALIDATION CHECKS PASSED!")
else:
    print("\nSome checks need attention.")