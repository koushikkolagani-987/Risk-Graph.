
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import networkx as nx

from pathlib import Path

# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"

RISK_FILE = DATA_DIR / "package_risk_scores.csv"
DEPENDENCY_FILE = DATA_DIR / "dependency_edges.csv"
GRAPH_FILE = DATA_DIR / "dependency_graph_metrics.csv"
GITHUB_FILE = DATA_DIR / "github_metadata.csv"
VULN_FILE = DATA_DIR / "vulnerability_matches.csv"

st.set_page_config(
    page_title="RiskGraph | Dependency Intelligence",
    page_icon="🛡️",
    layout="wide"
)

# =========================================================
# DATA LOADING
# =========================================================

@st.cache_data
def load_data():
    files = {
        "risk": RISK_FILE,
        "dependencies": DEPENDENCY_FILE,
        "graph": GRAPH_FILE,
        "github": GITHUB_FILE,
        "vulnerabilities": VULN_FILE
    }

    for name, path in files.items():
        if not path.exists():
            raise FileNotFoundError(
                f"Missing {name} file: {path}"
            )

    return {
        name: pd.read_csv(path)
        for name, path in files.items()
    }


try:
    data = load_data()

    risk = data["risk"]
    dependencies = data["dependencies"]
    graph_metrics = data["graph"]
    github = data["github"]
    vulnerabilities = data["vulnerabilities"]

except Exception as e:
    st.error(f"Could not load project data: {e}")
    st.stop()


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def get_column(df, possible_names):
    """Find the first available column from a list."""
    for column in possible_names:
        if column in df.columns:
            return column
    return None


def show_empty(message):
    st.info(message)


# =========================================================
# HEADER
# =========================================================

st.title("🛡️ RiskGraph")
st.caption(
    "Large-Scale Software Dependency Intelligence "
    "& Risk Analytics Platform"
)

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Dashboard",
    [
        "Overview",
        "Package Risk Analysis",
        "Dependency Explorer",
        "Repository Intelligence"
    ]
)

st.sidebar.divider()
st.sidebar.caption("RiskGraph | Analytics Dashboard")


# =========================================================
# OVERVIEW
# =========================================================

if page == "Overview":

    st.header("Platform Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Packages Analyzed",
        risk["package"].nunique()
    )

    col2.metric(
        "Dependency Relationships",
        len(dependencies)
    )

    col3.metric(
        "Vulnerability Checks",
        len(vulnerabilities)
    )

    col4.metric(
        "Repositories",
        len(github)
    )

    st.divider()

    # Package Risk Ranking
    st.subheader("Package Risk Ranking")

    if not risk.empty:

        hover_columns = [
            column for column in [
                "affected_vulnerabilities",
                "unknown_package_versions",
                "no_match_found_versions"
            ]
            if column in risk.columns
        ]

        fig = px.bar(
            risk.sort_values(
                "risk_score",
                ascending=False
            ),
            x="package",
            y="risk_score",
            color="risk_category",
            hover_data=hover_columns,
            title="Risk Score by Package",
            labels={
                "package": "Package",
                "risk_score": "Risk Score",
                "risk_category": "Risk Category"
            }
        )

        fig.update_layout(
            yaxis_range=[0, 100],
            template="plotly_dark"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:
        show_empty("No package risk data available.")

    # Risk Distribution
    st.subheader("Risk Distribution")

    if not risk.empty:

        distribution = (
            risk["risk_category"]
            .value_counts()
            .reset_index()
        )

        distribution.columns = [
            "Risk Category",
            "Packages"
        ]

        fig = px.pie(
            distribution,
            names="Risk Category",
            values="Packages",
            title="Package Risk Categories",
            hole=0.4
        )

        fig.update_layout(template="plotly_dark")

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    # Risk summary table
    st.subheader("Risk Summary")

    display_columns = [
        column for column in [
            "package",
            "risk_score",
            "risk_category",
            "affected_vulnerabilities",
            "unknown_package_versions",
            "no_match_found_versions"
        ]
        if column in risk.columns
    ]

    st.dataframe(
        risk[display_columns].sort_values(
            "risk_score",
            ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )


# =========================================================
# PACKAGE RISK ANALYSIS
# =========================================================

elif page == "Package Risk Analysis":

    st.header("Package Risk Analysis")

    if risk.empty:
        show_empty("No risk records available.")
        st.stop()

    selected = st.selectbox(
        "Select a package",
        sorted(risk["package"].dropna().unique())
    )

    details = risk[
        risk["package"] == selected
    ].iloc[0]

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Risk Score",
        f"{details['risk_score']:.2f}/100"
    )

    col2.metric(
        "Risk Category",
        str(details["risk_category"])
    )

    col3.metric(
        "Confirmed Vulnerabilities",
        int(details.get("affected_vulnerabilities", 0))
    )

    st.divider()

    # Risk Components
    st.subheader("Risk Components")

    component_data = pd.DataFrame({
        "Component": [
            "Security",
            "Maintenance"
        ],
        "Score": [
            details.get("security_score", 0),
            details.get("maintenance_score", 0)
        ]
    })

    fig = px.bar(
        component_data,
        x="Component",
        y="Score",
        color="Component",
        range_y=[0, 100],
        title="Risk Score Components"
    )

    fig.update_layout(template="plotly_dark")

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    # Assessment
    st.subheader("Security Assessment")

    if "security_assessment" in risk.columns:
        st.write(details["security_assessment"])

    if "score_basis" in risk.columns:
        st.caption(
            f"Score basis: {details['score_basis']}"
        )

    # Vulnerability Evidence
    st.subheader("Vulnerability Evidence")

    selected_vulns = vulnerabilities[
        vulnerabilities["package"].astype(str).str.lower()
        == str(selected).lower()
    ]

    if not selected_vulns.empty:

        st.dataframe(
            selected_vulns,
            use_container_width=True,
            hide_index=True
        )

    else:
        show_empty(
            "No direct vulnerability records found "
            "for this package."
        )

    st.warning(
        "NO_MATCH_FOUND means no advisory was returned "
        "for the exact package/version query. It does "
        "not establish that the version is vulnerability-free."
    )

    # Maintenance Information
    st.subheader("Repository Maintenance")

    maintenance_columns = [
        column for column in [
            "repository",
            "stars",
            "open_issues",
            "days_since_update",
            "maintenance_data_status"
        ]
        if column in risk.columns
    ]

    if maintenance_columns:
        st.dataframe(
            pd.DataFrame([details[maintenance_columns]]),
            use_container_width=True,
            hide_index=True
        )


# =========================================================
# DEPENDENCY EXPLORER
# =========================================================

elif page == "Dependency Explorer":

    st.header("Dependency Explorer")

    if dependencies.empty:
        show_empty("No dependency relationships available.")
        st.stop()

    required_columns = [
        "root_package",
        "source_package",
        "target_package"
    ]

    missing = [
        column for column in required_columns
        if column not in dependencies.columns
    ]

    if missing:
        st.error(
            f"Missing dependency columns: {missing}"
        )
        st.stop()

    selected = st.selectbox(
        "Select root package",
        sorted(dependencies["root_package"].dropna().unique())
    )

    filtered = dependencies[
        dependencies["root_package"] == selected
    ]

    st.metric(
        "Recorded Dependency Relationships",
        len(filtered)
    )

    display_columns = [
        column for column in [
            "source_package",
            "target_package",
            "source_version",
            "target_version",
            "requirement"
        ]
        if column in filtered.columns
    ]

    st.subheader("Dependency Details")

    st.dataframe(
        filtered[display_columns],
        use_container_width=True,
        hide_index=True
    )

    # Build dependency network
    st.subheader("Dependency Network")

    subgraph = nx.DiGraph()

    for _, row in filtered.iterrows():
        subgraph.add_edge(
            str(row["source_package"]),
            str(row["target_package"])
        )

    if subgraph.number_of_nodes() == 0:
        show_empty("No graph nodes available.")

    else:

        pos = nx.spring_layout(
            subgraph,
            seed=42,
            k=0.8
        )

        edge_x = []
        edge_y = []

        for source, target in subgraph.edges():

            x0, y0 = pos[source]
            x1, y1 = pos[target]

            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])

        edge_trace = go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(
                width=1,
                color="#888888"
            ),
            hoverinfo="none"
        )

        nodes = list(subgraph.nodes())

        node_trace = go.Scatter(
            x=[pos[node][0] for node in nodes],
            y=[pos[node][1] for node in nodes],
            mode="markers+text",
            text=nodes,
            textposition="top center",
            marker=dict(
                size=15,
                color="#20B2AA",
                line=dict(width=1, color="white")
            ),
            hovertext=nodes,
            hoverinfo="text"
        )

        fig = go.Figure(
            data=[
                edge_trace,
                node_trace
            ]
        )

        fig.update_layout(
            title=f"{selected} Dependency Network",
            showlegend=False,
            hovermode="closest",
            template="plotly_dark",
            margin=dict(
                l=10,
                r=10,
                t=50,
                b=10
            )
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    # Graph Metrics
    st.subheader("Dependency Graph Metrics")

    if not graph_metrics.empty:

        st.dataframe(
            graph_metrics,
            use_container_width=True,
            hide_index=True
        )


# =========================================================
# REPOSITORY INTELLIGENCE
# =========================================================

elif page == "Repository Intelligence":

    st.header("GitHub Repository Intelligence")

    if github.empty:
        show_empty("No GitHub repository data available.")
        st.stop()

    # Identify repository name column
    name_column = get_column(
        github,
        ["name", "repository", "repo"]
    )

    if name_column is None:
        st.error(
            "Could not identify the repository name column."
        )
        st.write("Available columns:", github.columns.tolist())
        st.stop()

    # Repository Table
    st.subheader("Repository Information")

    stars_column = get_column(
        github,
        ["stars", "stargazers_count"]
    )

    if stars_column:

        github_sorted = github.sort_values(
            stars_column,
            ascending=False
        )

    else:
        github_sorted = github

    st.dataframe(
        github_sorted,
        use_container_width=True,
        hide_index=True
    )

    # Repository Popularity Chart
    st.subheader("Repository Popularity vs Open Issues")

    forks_column = get_column(
        github,
        ["forks", "forks_count"]
    )

    issues_column = get_column(
        github,
        ["open_issues", "open_issues_count"]
    )

    language_column = get_column(
        github,
        ["language"]
    )

    if stars_column and issues_column:

        chart_options = {
            "x": stars_column,
            "y": issues_column,
            "hover_name": name_column,
            "title": "Repository Popularity vs Open Issues"
        }

        if forks_column:
            chart_options["size"] = forks_column

        if language_column:
            chart_options["color"] = language_column

        fig = px.scatter(
            github,
            **chart_options
        )

        fig.update_layout(
            template="plotly_dark"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:
        show_empty(
            "Stars or open issues columns are unavailable."
        )

    st.caption(
        "Open issue counts are context indicators, "
        "not proof of poor maintenance."
    )


# =========================================================
# FOOTER
# =========================================================

st.divider()

st.caption(
    "RiskGraph | Large-Scale Software Dependency "
    "Intelligence & Risk Analytics Platform"
)
