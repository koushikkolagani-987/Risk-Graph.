
import json
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

osv_file = BASE_DIR / "data/raw/osv/osv_packages.json"
matches_file = BASE_DIR / "data/processed/vulnerability_matches.csv"

with open(osv_file, "r", encoding="utf-8") as f:
    records = json.load(f)

matches = pd.read_csv(matches_file)
unknown = matches[matches["status"] == "UNKNOWN"]

print("\nUNKNOWN MATCH DIAGNOSTICS")
print("=" * 65)

shown = 0

for _, match in unknown.iterrows():

    for record in records:
        for vulnerability in record.get("vulnerabilities", []):

            if vulnerability.get("id") != match["vulnerability_id"]:
                continue

            for affected in vulnerability.get("affected", []):

                package = affected.get("package", {})
                name = str(package.get("name", "")).lower()
                ecosystem = str(package.get("ecosystem", "")).lower()

                if (
                    name != str(match["package"]).lower()
                    or ecosystem != str(match["ecosystem"]).lower()
                ):
                    continue

                print(f"\nPackage: {match['package']}")
                print(f"Version: {match['version']}")
                print(f"Vulnerability: {match['vulnerability_id']}")
                print("Range types:", [
                    r.get("type") for r in affected.get("ranges", [])
                ])
                print("Events:", [
                    r.get("events") for r in affected.get("ranges", [])
                ])
                print("Explicit affected versions:",
                      len(affected.get("versions", [])))

                shown += 1
                break

            if shown >= 8:
                break

        if shown >= 8:
            break

    if shown >= 8:
        break

print("\nRecords inspected:", shown)
