
import pandas as pd
from pathlib import Path

# ==========================================================
# RIS​​KGRAPH - EXPLAINABLE RISK SCORING ENGINE
# ==========================================================

BASE_DIR = Path(__file__).resolve().parents[2]

DEPENDENCY_FILE = BASE_DIR / "data" / "processed" / "dependency_edges.csv"
VULNERABILITY_FILE = BASE_DIR / "data" / "processed" / "vulnerability_matches.csv"
GITHUB_FILE = BASE_DIR / "data" / "processed" / "github_metadata.csv"

OUTPUT_FILE = BASE_DIR / "data" / "processed" / "package_risk_scores.csv"


print("\n" + "=" * 65)
print("             RIS​​KGRAPH RISK SCORING ENGINE")
print("=" * 65)


# ==========================================================
# 1. LOAD DATASETS
# ==========================================================

print("\n[1] LOADING DATASETS")

dependencies = pd.read_csv(DEPENDENCY_FILE)
vulnerabilities = pd.read_csv(
    VULNERABILITY_FILE,
    keep_default_na=False
)
github = pd.read_csv(GITHUB_FILE)

required_dependency_columns = [
    "root_package",
    "root_version",
    "source_package",
    "source_version",
    "target_package",
    "target_version"
]

required_vulnerability_columns = [
    "package",
    "version",
    "vulnerability_id",
    "status"
]

required_github_columns = [
    "name",
    "pushed_at"
]

for df, columns, dataset_name in [
    (dependencies, required_dependency_columns, "Dependencies"),
    (vulnerabilities, required_vulnerability_columns, "Vulnerabilities"),
    (github, required_github_columns, "GitHub")
]:
    missing = [col for col in columns if col not in df.columns]

    if missing:
        raise ValueError(
            f"{dataset_name} dataset missing columns: {missing}"
        )

print("All datasets loaded successfully.")


# ==========================================================
# 2. NORMALIZE DATA
# ==========================================================

print("\n[2] NORMALIZING DATA")

for column in [
    "root_package",
    "source_package",
    "target_package"
]:
    dependencies[column] = (
        dependencies[column].astype(str).str.strip().str.lower()
    )

for column in ["package", "version"]:
    vulnerabilities[column] = (
        vulnerabilities[column].astype(str).str.strip().str.lower()
    )

vulnerabilities["status"] = (
    vulnerabilities["status"].astype(str).str.strip().str.upper()
)

vulnerabilities["vulnerability_id"] = (
    vulnerabilities["vulnerability_id"].astype(str).str.strip()
)

# Handle legacy status labels.
vulnerabilities["status"] = vulnerabilities["status"].replace({
    "NOT_AFFECTED": "NO_MATCH_FOUND"
})

valid_statuses = [
    "AFFECTED",
    "NO_MATCH_FOUND",
    "UNKNOWN"
]

invalid_statuses = set(
    vulnerabilities["status"].unique()
) - set(valid_statuses)

if invalid_statuses:
    raise ValueError(
        f"Unexpected vulnerability statuses: {invalid_statuses}"
    )

print("Data normalization completed.")


# ==========================================================
# 3. BUILD DEPENDENCY EXPOSURE RECORDS
# ==========================================================

print("\n[3] BUILDING DEPENDENCY EXPOSURE")

exposure_records = []

for _, row in dependencies.iterrows():

    root = row["root_package"]

    package_versions = [
        (root, row["root_version"]),
        (row["source_package"], row["source_version"]),
        (row["target_package"], row["target_version"])
    ]

    for package, version in package_versions:

        if package in ["", "nan", "none"]:
            continue

        if pd.isna(version) or str(version).strip() == "":
            continue

        exposure_records.append({
            "root_package": root,
            "package": package,
            "version": str(version).strip().lower()
        })

exposure = pd.DataFrame(exposure_records)

if exposure.empty:
    raise ValueError("No dependency exposure records found.")

exposure = exposure.drop_duplicates()

print("Unique exposure records:", len(exposure))


# ==========================================================
# 4. MATCH VULNERABILITY EVIDENCE
# ==========================================================

print("\n[4] ANALYSING VULNERABILITY EVIDENCE")

merged = exposure.merge(
    vulnerabilities,
    on=["package", "version"],
    how="left"
)

merged["status"] = merged["status"].fillna("NOT_CHECKED")

# Confirmed vulnerability findings.
affected = merged[
    merged["status"] == "AFFECTED"
].copy()

affected = affected[
    affected["vulnerability_id"] != ""
]

affected = affected.drop_duplicates([
    "root_package",
    "package",
    "version",
    "vulnerability_id"
])

affected_counts = (
    affected.groupby("root_package")["vulnerability_id"]
    .nunique()
    .to_dict()
)


# Unknown API results: count distinct package/version pairs.
unknown = merged[
    merged["status"] == "UNKNOWN"
][["root_package", "package", "version"]].drop_duplicates()

unknown_counts = (
    unknown.groupby("root_package")
    .size()
    .to_dict()
)


# OSV returned no advisory: count distinct package/version pairs.
no_match = merged[
    merged["status"] == "NO_MATCH_FOUND"
][["root_package", "package", "version"]].drop_duplicates()

no_match_counts = (
    no_match.groupby("root_package")
    .size()
    .to_dict()
)


# No matching record in the vulnerability CSV.
not_checked = merged[
    merged["status"] == "NOT_CHECKED"
][["root_package", "package", "version"]].drop_duplicates()

not_checked_counts = (
    not_checked.groupby("root_package")
    .size()
    .to_dict()
)

print("Confirmed advisory findings:", len(affected))
print("Unknown package versions:", sum(unknown_counts.values()))
print("No advisory returned:", sum(no_match_counts.values()))
print("Not checked:", sum(not_checked_counts.values()))


# ==========================================================
# 5. REPOSITORY MAINTENANCE ANALYSIS
# ==========================================================

print("\n[5] ANALYSING REPOSITORY MAINTENANCE")

github_lookup = {}

current_time = pd.Timestamp.now(tz="UTC")

for _, row in github.iterrows():

    repo_name = str(row["name"]).strip().lower()

    if not repo_name or repo_name == "nan":
        continue

    package_name = repo_name.split("/")[-1]

    pushed_at = pd.to_datetime(
        row["pushed_at"],
        utc=True,
        errors="coerce"
    )

    if pd.notna(pushed_at):

        days_since_update = max(
            0,
            (current_time - pushed_at).days
        )

        maintenance_score = min(
            100,
            (days_since_update / 365) * 100
        )

        maintenance_status = "AVAILABLE"

    else:

        days_since_update = None
        maintenance_score = None
        maintenance_status = "MISSING"

    stars = pd.to_numeric(row.get("stars", 0), errors="coerce")
    open_issues = pd.to_numeric(row.get("open_issues", 0), errors="coerce")

    github_lookup[package_name] = {
        "repository": repo_name,
        "stars": int(stars) if pd.notna(stars) else 0,
        "open_issues": int(open_issues) if pd.notna(open_issues) else 0,
        "days_since_update": days_since_update,
        "maintenance_score": maintenance_score,
        "maintenance_status": maintenance_status
    }


# ==========================================================
# 6. CALCULATE PACKAGE RISK
# ==========================================================

print("\n[6] CALCULATING PACKAGE RISK")

root_packages = sorted(
    dependencies["root_package"]
    .dropna()
    .astype(str)
    .str.lower()
    .unique()
)

results = []

for package in root_packages:

    affected_count = affected_counts.get(package, 0)
    unknown_count = unknown_counts.get(package, 0)
    no_match_count = no_match_counts.get(package, 0)
    not_checked_count = not_checked_counts.get(package, 0)

    # Confirmed vulnerability findings only.
    security_score = min(100, affected_count * 20)

    repo = github_lookup.get(package)

    if repo:

        maintenance_score = repo["maintenance_score"]
        repository = repo["repository"]
        stars = repo["stars"]
        open_issues = repo["open_issues"]
        days_since_update = repo["days_since_update"]
        maintenance_status = repo["maintenance_status"]

    else:

        maintenance_score = None
        repository = "Not found"
        stars = 0
        open_issues = 0
        days_since_update = None
        maintenance_status = "MISSING"

    # Overall heuristic score.
    if maintenance_score is not None:

        risk_score = (
            0.85 * security_score
            + 0.15 * maintenance_score
        )

        score_basis = "SECURITY_AND_MAINTENANCE"

    else:

        risk_score = security_score
        score_basis = "SECURITY_ONLY_MAINTENANCE_MISSING"

    risk_score = round(risk_score, 2)

    if risk_score >= 70:
        risk_category = "HIGH"
    elif risk_score >= 40:
        risk_category = "MEDIUM"
    else:
        risk_category = "LOW"

    # Evidence-based assessment.
    if affected_count > 0 and (
        unknown_count > 0 or not_checked_count > 0
    ):
        security_assessment = (
            "CONFIRMED_FINDINGS_AND_REVIEW_REQUIRED"
        )

    elif affected_count > 0:
        security_assessment = (
            "CONFIRMED_VULNERABILITY_FINDINGS"
        )

    elif unknown_count > 0 or not_checked_count > 0:
        security_assessment = "REVIEW_REQUIRED"

    elif no_match_count > 0:
        security_assessment = (
            "NO_MATCH_FOUND_NOT_PROOF_OF_SAFETY"
        )

    else:
        security_assessment = (
            "NO_VULNERABILITY_EVIDENCE_RECORDED"
        )

    results.append({

        "package": package,

        "affected_vulnerabilities": affected_count,

        "unknown_package_versions": unknown_count,

        "no_match_found_versions": no_match_count,

        "not_checked_versions": not_checked_count,

        "security_score": round(security_score, 2),

        "maintenance_score": (
            round(maintenance_score, 2)
            if maintenance_score is not None
            else None
        ),

        "risk_score": risk_score,

        "risk_category": risk_category,

        "score_basis": score_basis,

        "security_assessment": security_assessment,

        "repository": repository,

        "stars": stars,

        "open_issues": open_issues,

        "days_since_update": days_since_update,

        "maintenance_data_status": maintenance_status
    })


# ==========================================================
# 7. SAVE RESULTS
# ==========================================================

print("\n[7] SAVING RISK RESULTS")

result = pd.DataFrame(results)

result = result.sort_values(
    by="risk_score",
    ascending=False
)

OUTPUT_FILE.parent.mkdir(
    parents=True,
    exist_ok=True
)

result.to_csv(
    OUTPUT_FILE,
    index=False
)


# ==========================================================
# 8. DISPLAY RISK RANKING
# ==========================================================

print("\n" + "=" * 90)
print("                    PACKAGE RISK RANKING")
print("=" * 90)

display_columns = [
    "package",
    "affected_vulnerabilities",
    "unknown_package_versions",
    "no_match_found_versions",
    "security_score",
    "maintenance_score",
    "risk_score",
    "risk_category"
]

print(result[display_columns].to_string(index=False))


# ==========================================================
# 9. FINAL SUMMARY
# ==========================================================

print("\n" + "=" * 65)
print("                    RISK SCORING SUMMARY")
print("=" * 65)

print("Packages analysed:", len(result))

print(
    "Packages with confirmed findings:",
    int((result["affected_vulnerabilities"] > 0).sum())
)

print(
    "Packages requiring review:",
    int((
        (result["unknown_package_versions"] > 0)
        | (result["not_checked_versions"] > 0)
    ).sum())
)

print(
    "Packages with no advisory returned:",
    int((result["no_match_found_versions"] > 0).sum())
)

print(
    "Packages with missing maintenance data:",
    int((
        result["maintenance_data_status"] == "MISSING"
    ).sum())
)

print("\nRisk scores saved to:")
print(OUTPUT_FILE)

print("\nRisk scoring completed successfully!")
