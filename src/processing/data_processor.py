
import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]

OSV_FILE = ROOT / "data/raw/osv/osv_packages.json"
GITHUB_FILE = ROOT / "data/raw/github/github_repositories.json"
DEPENDENCY_FILE = ROOT / "data/raw/dependencies/dependency_graphs.json"

OUTPUT_DIR = ROOT / "data/processed"


def load_json(file_path):
    if not file_path.exists():
        print(f"WARNING: File not found: {file_path}")
        return []

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def process_osv(records):
    rows = []

    for package_record in records:
        package = package_record.get("package", "unknown")
        ecosystem = package_record.get("ecosystem", "unknown")

        for vulnerability in package_record.get("vulnerabilities", []):
            rows.append({
                "package": package,
                "ecosystem": ecosystem,
                "vulnerability_id": vulnerability.get("id"),
                "summary": vulnerability.get("summary"),
                "modified": vulnerability.get("modified"),
                "published": vulnerability.get("published"),
            })

    return rows


def process_dependencies(records):
    rows = []

    for record in records:
        graph = record.get("dependency_data", {})
        nodes = graph.get("nodes", [])
        edges = graph.get("edges", [])

        for edge in edges:
            source_index = edge.get("fromNode")
            target_index = edge.get("toNode")

            if (
                isinstance(source_index, int)
                and isinstance(target_index, int)
                and source_index < len(nodes)
                and target_index < len(nodes)
            ):
                source = nodes[source_index].get("versionKey", {})
                target = nodes[target_index].get("versionKey", {})

                rows.append({
                    "root_package": record.get("package"),
                    "root_version": record.get("version"),
                    "source_package": source.get("name"),
                    "source_version": source.get("version"),
                    "target_package": target.get("name"),
                    "target_version": target.get("version"),
                    "requirement": edge.get("requirement"),
                })

    return rows


def main():
    print("\n===================================")
    print("       RISKG​RAPH DATA PROCESSOR")
    print("===================================")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    osv_records = load_json(OSV_FILE)
    github_records = load_json(GITHUB_FILE)
    dependency_records = load_json(DEPENDENCY_FILE)

    print("\nLoaded datasets:")
    print("OSV package records:", len(osv_records))
    print("GitHub repositories:", len(github_records))
    print("Dependency graphs:", len(dependency_records))

    # Process vulnerability records
    vulnerability_rows = process_osv(osv_records)
    vulnerabilities_df = pd.DataFrame(vulnerability_rows)

    # Process GitHub metadata
    github_df = pd.DataFrame(github_records)

    # Process dependency relationships
    dependency_rows = process_dependencies(dependency_records)
    dependencies_df = pd.DataFrame(dependency_rows)

    # Save processed datasets
    vulnerabilities_df.to_csv(
        OUTPUT_DIR / "vulnerabilities.csv", index=False
    )

    github_df.to_csv(
        OUTPUT_DIR / "github_metadata.csv", index=False
    )

    dependencies_df.to_csv(
        OUTPUT_DIR / "dependency_edges.csv", index=False
    )

    # Build a package-level summary
    package_names = set()

    for record in osv_records:
        package_names.add(record.get("package"))

    for record in dependency_records:
        package_names.add(record.get("package"))

    github_lookup = {
        record.get("full_name", "").split("/")[-1].lower(): record
        for record in github_records
    }

    osv_lookup = {
        record.get("package", "").lower(): record
        for record in osv_records
    }

    dependency_lookup = {
        record.get("package", "").lower(): record
        for record in dependency_records
    }

    summary_rows = []

    for package in sorted(name for name in package_names if name):
        key = package.lower()

        github = github_lookup.get(key, {})
        osv = osv_lookup.get(key, {})
        dependency = dependency_lookup.get(key, {})

        summary_rows.append({
            "package": package,
            "stars": github.get("stars", 0),
            "forks": github.get("forks", 0),
            "open_issues": github.get("open_issues", 0),
            "last_updated": github.get("updated_at"),
            "vulnerability_count": osv.get("vulnerability_count", 0),
            "dependency_version": dependency.get("version"),
            "dependency_node_count": len(
                dependency.get("dependency_data", {}).get("nodes", [])
            ),
        })

    summary_df = pd.DataFrame(summary_rows)

    summary_df.to_csv(
        OUTPUT_DIR / "package_summary.csv", index=False
    )

    print("\nProcessing completed!")
    print("Vulnerability records:", len(vulnerabilities_df))
    print("Dependency relationships:", len(dependencies_df))
    print("Package summary records:", len(summary_df))
    print("\nOutput folder:", OUTPUT_DIR)
    print("===================================")


if __name__ == "__main__":
    main()
