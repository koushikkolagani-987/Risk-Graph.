
import requests
import json
import os
from pathlib import Path

GITHUB_API = "https://api.github.com"

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")

REPOSITORIES = [
    "psf/requests",
    "django/django",
    "pallets/flask",
    "numpy/numpy",
    "expressjs/express",
    "lodash/lodash"
]

def collect_repository(repo_name):

    url = f"{GITHUB_API}/repos/{repo_name}"

    headers = {
        "Accept": "application/vnd.github+json"
    }

    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    response = requests.get(
        url,
        headers=headers,
        timeout=30
    )

    if response.status_code == 403:
        raise Exception(
            "GitHub rate limit or permission issue. "
            f"Response: {response.text}"
        )

    response.raise_for_status()

    return response.json()


def main():

    print("RISKG​RAPH GITHUB COLLECTION")

    if not GITHUB_TOKEN:
        print("Warning: No GitHub token found.")

    all_repositories = []

    for repo_name in REPOSITORIES:

        print(f"\nCollecting: {repo_name}")

        try:

            data = collect_repository(repo_name)

            repository = {
                "name": data.get("full_name"),
                "description": data.get("description"),
                "stars": data.get("stargazers_count"),
                "forks": data.get("forks_count"),
                "open_issues": data.get("open_issues_count"),
                "language": data.get("language"),
                "created_at": data.get("created_at"),
                "updated_at": data.get("updated_at"),
                "pushed_at": data.get("pushed_at")
            }

            all_repositories.append(repository)

            print("Stars:", repository["stars"])
            print("Forks:", repository["forks"])

        except Exception as error:
            print("Collection failed:", error)

    output_folder = Path("data/raw/github")
    output_folder.mkdir(parents=True, exist_ok=True)

    output_file = output_folder / "github_repositories.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(all_repositories, file, indent=4)

    print("\nCollection completed!")
    print("Successful repositories:", len(all_repositories))
    print("Saved:", output_file)


if __name__ == "__main__":
    main()
