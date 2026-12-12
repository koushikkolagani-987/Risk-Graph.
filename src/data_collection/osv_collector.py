
import requests
import json
from pathlib import Path

API_URL = "https://api.osv.dev/v1/query"


# Packages to investigate
PACKAGES = [
    ("requests", "PyPI"),
    ("django", "PyPI"),
    ("flask", "PyPI"),
    ("numpy", "PyPI"),
    ("express", "npm"),
    ("lodash", "npm")
]


def collect_vulnerabilities(package_name, ecosystem):

    payload = {
        "package": {
            "name": package_name,
            "ecosystem": ecosystem
        }
    }

    response = requests.post(
        API_URL,
        json=payload,
        timeout=30
    )

    response.raise_for_status()

    return response.json()


def main():

    print("=" * 45)
    print("       RISKG​RAPH DATA COLLECTION")
    print("=" * 45)

    all_data = []

    for package_name, ecosystem in PACKAGES:

        print(f"\nCollecting: {package_name} ({ecosystem})")

        try:
            data = collect_vulnerabilities(
                package_name,
                ecosystem
            )

            vulnerabilities = data.get("vulns", [])

            print(
                "Vulnerability records:",
                len(vulnerabilities)
            )

            all_data.append({
                "package": package_name,
                "ecosystem": ecosystem,
                "vulnerability_count": len(vulnerabilities),
                "vulnerabilities": vulnerabilities
            })

        except requests.RequestException as error:

            print("Collection failed:", error)

    output_folder = Path("data/raw/osv")
    output_folder.mkdir(parents=True, exist_ok=True)

    output_file = output_folder / "osv_packages.json"

    with open(output_file, "w", encoding="utf-8") as file:

        json.dump(
            all_data,
            file,
            indent=4
        )

    print("\n" + "=" * 45)
    print("COLLECTION COMPLETED")
    print("Packages processed:", len(all_data))
    print("Saved:", output_file)
    print("=" * 45)


if __name__ == "__main__":
    main()
