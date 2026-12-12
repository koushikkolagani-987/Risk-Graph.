
import matplotlib
matplotlib.use("Agg")  # Prevents the graph window from blocking the pipeline

import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt

from pathlib import Path


# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = BASE_DIR / "data" / "processed"
REPORT_DIR = BASE_DIR / "reports"

DEPENDENCY_FILE = DATA_DIR / "dependency_edges.csv"
RISK_FILE = DATA_DIR / "package_risk_scores.csv"

OUTPUT_FILE = REPORT_DIR / "dependency_graph.png"


# --------------------------------------------------
# LOAD DATA
# --------------------------------------------------

def load_data():

    print("\nLoading dependency data...")

    if not DEPENDENCY_FILE.exists():
        raise FileNotFoundError(
            f"Dependency file not found: {DEPENDENCY_FILE}"
        )

    if not RISK_FILE.exists():
        raise FileNotFoundError(
            f"Risk score file not found: {RISK_FILE}"
        )

    dependencies = pd.read_csv(DEPENDENCY_FILE)
    risk_data = pd.read_csv(RISK_FILE)

    required_columns = {
        "source_package",
        "target_package"
    }

    if not required_columns.issubset(dependencies.columns):
        raise ValueError(
            "dependency_edges.csv must contain "
            "'source_package' and 'target_package' columns."
        )

    if "package" not in risk_data.columns or "risk_score" not in risk_data.columns:
        raise ValueError(
            "package_risk_scores.csv must contain "
            "'package' and 'risk_score' columns."
        )

    print(f"Dependency records loaded: {len(dependencies)}")
    print(f"Risk records loaded: {len(risk_data)}")

    return dependencies, risk_data


# --------------------------------------------------
# BUILD DEPENDENCY GRAPH
# --------------------------------------------------

def build_graph(dependencies):

    print("\nBuilding dependency graph...")

    graph = nx.DiGraph()

    for _, row in dependencies.iterrows():

        source = str(row["source_package"]).strip()
        target = str(row["target_package"]).strip()

        if source and target and source != "nan" and target != "nan":
            graph.add_edge(source, target)

    print(f"Total packages: {graph.number_of_nodes()}")
    print(f"Total dependency relationships: {graph.number_of_edges()}")

    return graph


# --------------------------------------------------
# PREPARE RISK SCORES
# --------------------------------------------------

def prepare_risk_scores(risk_data):

    risk_scores = {}

    for _, row in risk_data.iterrows():

        package = str(row["package"]).strip()

        try:
            score = float(row["risk_score"])
        except (ValueError, TypeError):
            score = 0.0

        risk_scores[package] = score

    return risk_scores


# --------------------------------------------------
# VISUALIZE GRAPH
# --------------------------------------------------

def visualize_graph(graph, risk_scores):

    print("\nGenerating dependency graph visualization...")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    if graph.number_of_nodes() == 0:
        raise ValueError("The dependency graph contains no nodes.")

    # Assign risk scores to graph nodes.
    node_scores = [
        risk_scores.get(node, 0.0)
        for node in graph.nodes()
    ]

    # Larger graph layout.
    plt.figure(figsize=(20, 14))

    # Calculate node positions.
    positions = nx.spring_layout(
        graph,
        seed=42,
        k=0.8,
        iterations=100
    )

    # Draw dependency connections.
    nx.draw_networkx_edges(
        graph,
        positions,
        edge_color="gray",
        alpha=0.35,
        arrows=True,
        arrowsize=8,
        width=0.7
    )

    # Draw package nodes.
    nodes = nx.draw_networkx_nodes(
        graph,
        positions,
        node_color=node_scores,
        cmap=plt.cm.RdYlGn_r,
        node_size=450,
        alpha=0.9,
        vmin=0,
        vmax=100
    )

    # Label nodes.
    nx.draw_networkx_labels(
        graph,
        positions,
        font_size=6,
        font_weight="bold"
    )

    # Add risk score color scale.
    colorbar = plt.colorbar(nodes)
    colorbar.set_label("Package Risk Score (0–100)")

    plt.title(
        "RiskGraph - Software Dependency Network",
        fontsize=18,
        fontweight="bold"
    )

    plt.axis("off")
    plt.tight_layout()

    # Save graph without opening a GUI window.
    plt.savefig(
        OUTPUT_FILE,
        dpi=300,
        bbox_inches="tight"
    )

    # Close the figure to prevent blocking.
    plt.close("all")

    print(f"\nGraph saved successfully:")
    print(OUTPUT_FILE)


# --------------------------------------------------
# MAIN EXECUTION
# --------------------------------------------------

def main():

    print("\n==============================================")
    print("       RIS​​KGRAPH GRAPH VISUALIZATION")
    print("==============================================")

    dependencies, risk_data = load_data()

    graph = build_graph(dependencies)

    risk_scores = prepare_risk_scores(risk_data)

    visualize_graph(graph, risk_scores)

    print("\nGraph visualization completed successfully!")


if __name__ == "__main__":
    main()
