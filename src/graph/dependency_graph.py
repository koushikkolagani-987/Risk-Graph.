
import pandas as pd
import networkx as nx
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parents[2]

INPUT_FILE = BASE_DIR / "data" / "processed" / "dependency_edges.csv"
OUTPUT_DIR = BASE_DIR / "data" / "processed"

# Load dependency relationships
print("\nLoading dependency data...")

df = pd.read_csv(INPUT_FILE)

# Create directed graph
G = nx.DiGraph()

for _, row in df.iterrows():
    source = str(row["source_package"]).lower()
    target = str(row["target_package"]).lower()

    G.add_edge(source, target)

print("\nDEPENDENCY GRAPH SUMMARY")
print("------------------------")
print("Total nodes:", G.number_of_nodes())
print("Total edges:", G.number_of_edges())

# Dependencies with highest number of incoming connections
print("\nMOST DEPENDED-ON PACKAGES")

in_degree = dict(G.in_degree())

for package, count in sorted(
    in_degree.items(),
    key=lambda x: x[1],
    reverse=True
)[:10]:
    print(f"{package}: {count}")

# Packages with the most outgoing dependencies
print("\nPACKAGES WITH MOST DEPENDENCIES")

out_degree = dict(G.out_degree())

for package, count in sorted(
    out_degree.items(),
    key=lambda x: x[1],
    reverse=True
)[:10]:
    print(f"{package}: {count}")

# PageRank
print("\nCALCULATING PAGERANK")

pagerank = nx.pagerank(G)

for package, score in sorted(
    pagerank.items(),
    key=lambda x: x[1],
    reverse=True
)[:10]:
    print(f"{package}: {score:.4f}")

# Betweenness centrality
print("\nCALCULATING BETWEENNESS CENTRALITY")

betweenness = nx.betweenness_centrality(G)

for package, score in sorted(
    betweenness.items(),
    key=lambda x: x[1],
    reverse=True
)[:10]:
    print(f"{package}: {score:.4f}")

# Save graph edges
output_file = OUTPUT_DIR / "dependency_graph_metrics.csv"

metrics = pd.DataFrame({
    "package": list(G.nodes()),
    "in_degree": [in_degree[n] for n in G.nodes()],
    "out_degree": [out_degree[n] for n in G.nodes()],
    "pagerank": [pagerank[n] for n in G.nodes()],
    "betweenness": [betweenness[n] for n in G.nodes()]
})

metrics.to_csv(output_file, index=False)

print("\nGraph metrics saved to:", output_file)
print("\nDependency graph analysis completed!")
