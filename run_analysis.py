
import subprocess
import sys
from pathlib import Path

# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent

PIPELINE_STEPS = [
    # -----------------------------------------------------
    # STAGE 1: DATA COLLECTION
    # -----------------------------------------------------

    (
        "OSV Vulnerability Data Collection",
        "src/data_collection/osv_collector.py"
    ),

    (
        "GitHub Repository Data Collection",
        "src/data_collection/github_collector.py"
    ),

    (
        "Dependency Data Collection",
        "src/data_collection/dependency_collector.py"
    ),

    # -----------------------------------------------------
    # STAGE 2: DATA PROCESSING
    # -----------------------------------------------------

    (
        "Data Processing",
        "src/processing/data_processor.py"
    ),

    # -----------------------------------------------------
    # STAGE 3: BIG DATA ANALYTICS
    # -----------------------------------------------------

    (
        "Spark Analytics",
        "src/processing/spark_processor.py"
    ),

    # -----------------------------------------------------
    # STAGE 4: DEPENDENCY GRAPH ANALYSIS
    # -----------------------------------------------------

    (
        "Dependency Graph Analysis",
        "src/graph/dependency_graph.py"
    ),

    # -----------------------------------------------------
    # STAGE 5: VULNERABILITY ANALYSIS
    # -----------------------------------------------------

    (
        "Vulnerability Matching",
        "src/risk/vulnerability_matcher.py"
    ),

    # -----------------------------------------------------
    # STAGE 6: RISK SCORING
    # -----------------------------------------------------

    (
        "Risk Scoring",
        "src/risk/risk_scorer.py"
    ),

    # -----------------------------------------------------
    # STAGE 7: GRAPH VISUALIZATION
    # -----------------------------------------------------

    (
        "Graph Visualization",
        "src/graph/visualize_graph.py"
    ),

    # -----------------------------------------------------
    # STAGE 8: PIPELINE VALIDATION
    # -----------------------------------------------------

    (
        "Data Validation",
        "src/processing/validate_pipeline.py"
    ),

    # -----------------------------------------------------
    # STAGE 9: DATA QUALITY TESTING
    # -----------------------------------------------------

    (
        "Data Quality Testing",
        "src/processing/data_quality.py"
    )
]


# =========================================================
# PIPELINE EXECUTION
# =========================================================

def run_pipeline():

    print("\n" + "=" * 65)
    print("          RISKGRAPH AUTOMATED ANALYTICS PIPELINE")
    print("=" * 65)

    total_steps = len(PIPELINE_STEPS)
    completed_steps = []

    for index, (step_name, script) in enumerate(
        PIPELINE_STEPS,
        start=1
    ):

        print("\n")
        print("=" * 65)
        print(f"STEP {index}/{total_steps}: {step_name}")
        print("=" * 65)

        script_path = BASE_DIR / script

        # Check whether script exists.
        if not script_path.exists():

            print(f"\nERROR: Script not found: {script}")

            print("\nPipeline stopped.")

            return False

        print(f"\nExecuting: {script}")

        try:

            result = subprocess.run(
                [
                    sys.executable,
                    "-u",
                    str(script_path)
                ],
                cwd=BASE_DIR,
                check=False
            )

        except KeyboardInterrupt:

            print("\n\nPipeline interrupted by user.")

            return False

        except Exception as error:

            print(f"\nERROR while executing {step_name}:")
            print(error)

            return False

        # Stop if a stage fails.
        if result.returncode != 0:

            print("\n" + "!" * 65)
            print(f"PIPELINE FAILED: {step_name}")
            print(f"Exit code: {result.returncode}")
            print("!" * 65)

            return False

        completed_steps.append(step_name)

        print(f"\nCOMPLETED: {step_name}")


    # =====================================================
    # FINAL PIPELINE REPORT
    # =====================================================

    print("\n\n" + "=" * 65)
    print("                 RISKGRAPH PIPELINE REPORT")
    print("=" * 65)

    print(f"\nTotal stages     : {total_steps}")
    print(f"Completed stages : {len(completed_steps)}")
    print(f"Failed stages    : {total_steps - len(completed_steps)}")

    print("\nCompleted stages:")

    for index, step in enumerate(
        completed_steps,
        start=1
    ):

        print(f"{index}. {step}")

    print("\n" + "=" * 65)
    print(" ALL PIPELINE STAGES COMPLETED SUCCESSFULLY!")
    print("=" * 65)

    print("\nRiskGraph analysis pipeline is ready.")

    print(
        "Data collection, processing, Spark analytics,\n"
        "dependency analysis, vulnerability matching,\n"
        "risk scoring, visualization and validation completed."
    )

    return True


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    success = run_pipeline()

    if not success:
        sys.exit(1)

    sys.exit(0)
