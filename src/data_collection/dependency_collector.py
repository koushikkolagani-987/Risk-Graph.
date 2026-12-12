
import json
import time
from pathlib import Path
from urllib.parse import quote

import requests

BASE_URL = "https://api.deps.dev/v3"

PACKAGES = [
    ("requests", "PYPI"),
    ("django", "PYPI"),
    ("flask", "PYPI"),
    ("numpy", "PYPI"),
    ("express", "NPM"),
    ("lodash", "NPM"),
]


def collect_dependencies(name, ecosystem):
    print(f"\nCollecting: {name} ({ecosystem})")

    package_url = (
        f"{BASE_URL}/systems/{ecosystem}/packages/{quote(name, safe='')}"
    )

    response = requests.get(package_url, timeout=30)
    response.raise_for_status()
    package_data = response.json()

    versions = package_data.get("versions", [])
    if not versions:
        print("No package versions found.")
        return None

    # Use the default version when available.
    selected = next(
        (v for v in versions if v.get("isDefault")),
        versions[-1]
    )

    version = selected["versionKey"]["version"]
    print(f"Selected version: {version}")

    dependency_url = (
        f"{BASE_URL}/systems/{ecosystem}/packages/"
        f"{quote(name, safe='')}/versions/{quote(version, safe='')}"
        ":dependencies"
    )

    dependency_response = requests.get(
        dependency_url, timeout=30
    )
    dependency_response.raise_for_status()

    dependency_data = dependency_response.json()

    result = {
        "package": name,
        "ecosystem": ecosystem,
        "version": version,
        "dependency_data": dependency_data,
    }

    print(
        "Dependency nodes:",
        len(dependency_data.get("nodes", []))
    )

    return result


def main():
    output_dir = Path("data/raw/dependencies")
    output_dir.mkdir(parents=True, exist_ok=True)

    results = []

    for name, ecosystem in PACKAGES:
        try:
            result = collect_dependencies(name, ecosystem)
            if result:
                results.append(result)
        except requests.RequestException as error:
            print(f"Collection failed: {error}")
        except (KeyError, ValueError) as error:
            print(f"Data processing failed: {error}")

        time.sleep(1)

    output_file = output_dir / "dependency_graphs.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\n===================================")
    print("DEPENDENCY COLLECTION COMPLETED")
    print("Successful packages:", len(results))
    print("Saved to:", output_file)
    print("===================================")


if __name__ == "__main__":
    main()
