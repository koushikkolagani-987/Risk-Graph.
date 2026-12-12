# RiskGraph – Large-Scale Software Dependency Intelligence and Risk Analytics Platform

## Overview

RiskGraph is a data analytics platform designed to analyze software dependencies, collect vulnerability intelligence, examine repository maintenance activity, and calculate explainable package risk scores.

Modern software applications rely on large dependency networks. A vulnerability or maintenance issue in one package can potentially affect other packages that depend on it.

RiskGraph combines vulnerability intelligence, dependency graph analysis, repository metadata, and Apache Spark-based data processing to provide a consolidated view of software dependency risk.

## Key Features

- **Vulnerability Intelligence:** Collects vulnerability information from OSV.dev.
- **Repository Intelligence:** Collects repository metadata from GitHub.
- **Dependency Analysis:** Retrieves package dependency relationships using deps.dev.
- **Big Data Processing:** Uses PySpark for structured data processing and analytics.
- **Dependency Graph:** Builds a directed dependency network using NetworkX.
- **Graph Metrics:** Calculates degree metrics, PageRank, and betweenness centrality.
- **Vulnerability Matching:** Checks package and version combinations against OSV.dev.
- **Risk Scoring:** Combines security evidence and repository maintenance indicators.
- **Data Quality Validation:** Checks processed datasets, required fields, and scoring consistency.
- **Interactive Dashboard:** Uses Streamlit and Plotly to explore analytical results.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Big Data Processing | Apache Spark, PySpark |
| Data Analysis | Pandas, NumPy |
| Dependency Graph | NetworkX |
| Visualization | Matplotlib, Plotly |
| Dashboard | Streamlit |
| Vulnerability Intelligence | OSV.dev API |
| Repository Intelligence | GitHub REST API |
| Dependency Data | deps.dev API |
| Development Environment | Visual Studio Code |

## System Architecture

RiskGraph follows a multi-stage data analytics pipeline:

1. **Data Collection**
   - Collect package vulnerability information from OSV.dev.
   - Collect repository metadata from GitHub.
   - Collect dependency relationships from deps.dev.

2. **Data Processing**
   - Normalize collected datasets.
   - Prepare structured CSV files.
   - Generate package-level summaries.

3. **Big Data Analytics**
   - Process structured datasets using PySpark.
   - Perform aggregation and analytical operations.

4. **Dependency Graph Analysis**
   - Build a directed dependency graph.
   - Calculate graph centrality and connectivity metrics.
   - Identify packages with significant dependency relationships.

5. **Vulnerability Matching**
   - Query OSV.dev using package ecosystem and version information.
   - Record advisory matches and unresolved results.

6. **Risk Scoring**
   - Analyze vulnerability evidence.
   - Evaluate repository maintenance indicators.
   - Calculate explainable package risk scores.

7. **Visualization**
   - Generate dependency network visualizations.
   - Display analytics through an interactive Streamlit dashboard.

8. **Validation**
   - Execute pipeline validation.
   - Perform data quality checks.

## Project Structure

```text
Risk Graph/
│
├── data/
│   ├── raw/
│   │   ├── osv/
│   │   ├── github/
│   │   └── dependencies/
│   │
│   └── processed/
│
├── src/
│   ├── data_collection/
│   ├── processing/
│   ├── graph/
│   ├── risk/
│   └── ml/
│
├── dashboard/
│   └── app.py
│
├── notebooks/
├── reports/
├── requirements.txt
├── run_analysis.py
└── README.md
```

## Data Sources

| Source | Purpose |
|---|---|
| OSV.dev | Open-source vulnerability information |
| GitHub REST API | Repository metadata and maintenance indicators |
| deps.dev | Package dependency information |

The current implementation analyzes a selected set of six package ecosystems/repository targets:

- requests
- django
- flask
- numpy
- express
- lodash

## Analytical Results

The current collected and processed dataset contains:

| Metric | Result |
|---|---:|
| Vulnerability records normalized | 381 |
| Dependency relationships | 141 |
| Dependency graph nodes | 83 |
| GitHub repositories collected | 6 |
| Package/version exposure records | 83 |
| Packages with calculated risk scores | 4 |
| Confirmed advisory findings in the latest exact-version matching run | 0 |

These figures describe the current collected dataset and execution, not the entire open-source ecosystem.

### Risk Scoring Methodology

RiskGraph uses a heuristic scoring approach that combines security evidence and repository maintenance information.

The current scoring formula is:

`Risk Score = (0.85 × Security Score) + (0.15 × Maintenance Score)`

Risk categories:

- **LOW:** Score below 40
- **MEDIUM:** Score from 40 to below 70
- **HIGH:** Score of 70 or above

The score is an analytical indicator, not a calibrated probability of exploitation.

## Important Limitations

- The current dataset covers a limited selection of packages and repositories.
- Dependency graph nodes are currently aggregated by package name rather than fully separated by package version.
- An OSV query returning no advisory does not prove that a package version is vulnerability-free.
- A dependency relationship indicates potential downstream exposure, not confirmed exploitability.
- Repository update activity is only one indicator of maintenance quality.
- The risk score is heuristic and has not been validated as a predictive probability model.
- The current exact-version matching run returned no confirmed advisory findings; this should not be interpreted as proof that the analyzed packages are secure.

## Installation and Setup

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd "Risk Graph"
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment on Windows

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the analysis pipeline

```bash
python run_analysis.py
```

### 6. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

## Dashboard Modules

The Streamlit dashboard provides four main sections:

1. **Overview:** Displays project-wide analytical metrics.
2. **Package Risk Analysis:** Explores package risk scores and related indicators.
3. **Dependency Explorer:** Examines package dependency relationships.
4. **Repository Intelligence:** Displays collected repository metadata.

## Future Enhancements

- Version-aware dependency graph modeling.
- Improved vulnerability range matching and validation.
- Larger-scale package and repository ingestion.
- Automated periodic vulnerability monitoring.
- Kafka-based real-time event ingestion.
- Advanced anomaly detection and machine learning, subject to reliable evaluation data.
- Cloud deployment and scalable distributed analytics.

## Project Objective

RiskGraph aims to demonstrate how big data technologies, software dependency graphs, vulnerability intelligence, and explainable analytics can be combined to improve visibility into open-source software supply-chain risks.

---

**Project:** RiskGraph  
**Domain:** Big Data Analytics | Software Supply Chain Security | Graph Analytics  
**Status:** Working MVP
