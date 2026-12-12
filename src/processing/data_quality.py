
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data" / "processed"

FILES = {
    "risk": "package_risk_scores.csv",
    "dependencies": "dependency_edges.csv",
    "graph": "dependency_graph_metrics.csv",
    "github": "github_metadata.csv",
    "vulnerabilities": "vulnerability_matches.csv"
}

print("=" * 65)
print("             RISKG​RAPH DATA QUALITY ENGINE")
print("=" * 65)

passed = 0
failed = 0


def check(condition, message):
    global passed, failed

    if condition:
        print(f"[PASS] {message}")
        passed += 1
    else:
        print(f"[FAIL] {message}")
        failed += 1


# 1. Check files and load datasets
datasets = {}

for name, filename in FILES.items():
    path = DATA_DIR / filename

    if path.exists():
        try:
            datasets[name] = pd.read_csv(path)
            check(True, f"{filename} exists and loads")
        except Exception as e:
            check(False, f"{filename} loads: {e}")
    else:
        check(False, f"{filename} exists")


# Stop if essential datasets are missing
if "risk" not in datasets or "dependencies" not in datasets:
    print("\nEssential datasets missing. Cannot continue.")
    raise SystemExit(1)


risk = datasets["risk"]
dependencies = datasets["dependencies"]

# 2. Risk data checks
check(
    not risk.empty,
    "Risk dataset is not empty"
)

check(
    {"package", "risk_score", "risk_category"}.issubset(risk.columns),
    "Required risk columns exist"
)

if {"package", "risk_score", "risk_category"}.issubset(risk.columns):

    check(
        risk["package"].notna().all(),
        "No missing package names in risk data"
    )

    check(
        risk["package"].is_unique,
        "No duplicate root package risk records"
    )

    scores = pd.to_numeric(
        risk["risk_score"],
        errors="coerce"
    )

    check(
        scores.notna().all()
        and scores.between(0, 100).all(),
        "All risk scores are numeric and between 0 and 100"
    )

    if scores.notna().all():

        expected_categories = pd.Series(
            "LOW",
            index=risk.index
        )

        expected_categories.loc[scores >= 40] = "MEDIUM"
        expected_categories.loc[scores >= 70] = "HIGH"

        check(
            (
                risk["risk_category"].astype(str).str.upper()
                == expected_categories
            ).all(),
            "Risk categories match scoring thresholds"
        )


# 3. Dependency checks
check(
    not dependencies.empty,
    "Dependency dataset is not empty"
)

required_dependency_columns = {
    "root_package",
    "source_package",
    "target_package"
}

check(
    required_dependency_columns.issubset(
        dependencies.columns
    ),
    "Required dependency columns exist"
)

if required_dependency_columns.issubset(dependencies.columns):

    check(
        dependencies[
            ["root_package", "source_package", "target_package"]
        ].notna().all().all(),
        "No missing package names in dependency relationships"
    )

    check(
        not dependencies.duplicated(
            ["root_package", "source_package", "target_package"]
        ).any(),
        "No duplicate dependency relationships"
    )


# 4. Vulnerability status checks
if "vulnerabilities" in datasets:

    vulnerabilities = datasets["vulnerabilities"]

    if "status" in vulnerabilities.columns:

        valid_statuses = {
            "AFFECTED",
            "NO_MATCH_FOUND",
            "UNKNOWN",
            "NOT_CHECKED",
            "NOT_AFFECTED"
        }

        actual_statuses = set(
            vulnerabilities["status"]
            .dropna()
            .astype(str)
            .str.upper()
        )

        check(
            actual_statuses.issubset(valid_statuses),
            "Vulnerability statuses are valid"
        )

    else:
        check(
            False,
            "Vulnerability status column exists"
        )


# 5. Graph metric checks
if "graph" in datasets:

    graph = datasets["graph"]

    check(
        not graph.empty,
        "Dependency graph metrics are not empty"
    )

    numeric_columns = graph.select_dtypes(
        include="number"
    ).columns

    if len(numeric_columns) > 0:

        check(
            graph[numeric_columns].notna().all().all(),
            "Graph numeric metrics contain no missing values"
        )


# 6. GitHub metadata checks
if "github" in datasets:

    github = datasets["github"]

    check(
        not github.empty,
        "GitHub metadata is not empty"
    )

    if "stars" in github.columns:

        check(
            pd.to_numeric(
                github["stars"],
                errors="coerce"
            ).notna().all(),
            "GitHub star counts are numeric"
        )


# Final report
print("\n" + "=" * 65)
print("                 DATA QUALITY REPORT")
print("=" * 65)

print(f"Total checks passed : {passed}")
print(f"Total checks failed : {failed}")

if failed == 0:
    print("\nALL DATA QUALITY CHECKS PASSED!")
else:
    print("\nSOME CHECKS NEED ATTENTION.")

print("=" * 65)
