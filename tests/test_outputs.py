
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"
REPORT_DIR = BASE_DIR / "reports"


def test_required_output_files_exist():
    required_files = [
        DATA_DIR / "vulnerabilities.csv",
        DATA_DIR / "github_metadata.csv",
        DATA_DIR / "dependency_edges.csv",
        DATA_DIR / "package_risk_scores.csv",
        DATA_DIR / "dependency_graph_metrics.csv",
        DATA_DIR / "vulnerability_matches.csv",
        REPORT_DIR / "dependency_graph.png"
    ]

    for file in required_files:
        assert file.exists(), f"Missing output file: {file.name}"


def test_risk_scores_dataset():
    file = DATA_DIR / "package_risk_scores.csv"
    df = pd.read_csv(file)

    assert not df.empty
    assert "package" in df.columns
    assert "risk_score" in df.columns

    assert pd.to_numeric(
        df["risk_score"], errors="coerce"
    ).notna().all()

    assert df["risk_score"].between(0, 100).all()


def test_dependency_dataset():
    file = DATA_DIR / "dependency_edges.csv"
    df = pd.read_csv(file)

    assert not df.empty
    assert "source_package" in df.columns
    assert "target_package" in df.columns

    assert df["source_package"].notna().all()
    assert df["target_package"].notna().all()


def test_vulnerability_dataset():
    file = DATA_DIR / "vulnerability_matches.csv"
    df = pd.read_csv(file)

    assert not df.empty
    assert "package" in df.columns
    assert "status" in df.columns

    valid_statuses = {
        "AFFECTED",
        "NO_MATCH_FOUND",
        "UNKNOWN",
        "NOT_CHECKED",
        "NOT_AFFECTED"
    }

    assert set(df["status"].dropna()).issubset(valid_statuses)


def test_graph_metrics_dataset():
    file = DATA_DIR / "dependency_graph_metrics.csv"
    df = pd.read_csv(file)

    assert not df.empty
    assert "package" in df.columns

    assert df["package"].notna().all()
