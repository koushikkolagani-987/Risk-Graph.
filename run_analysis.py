
import subprocess
import sys
from pathlib import Path

# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent

PIPELINE_STEPS = [
    ("Data Processing", "src/processing/data_processor.py"),
    ("Spark Analytics", "src/processing/spark_processor.py"),
    ("Dependency Graph Analysis", "src/graph/dependency_graph.py"),
    ("Vulnerability Matching", "src/risk/vulnerability_matcher.py"),
    ("Risk Scoring", "src/risk/risk_scorer.py"),
    ("Graph Visualization", "src/graph/visualize_graph.py"),
    ("Data Validation", "src/processing/validate_pipeline.py"),
    ("Data Quality Testing", "src/processing/data_quality.py")
]

# =========================================================
# PIPELINE EXECUTION
# =========================================================

print("\n" + "=" * 55)
print("          RIS​​KGRAPH AUTOMATED PIPELINE")
print("=" * 55)

total_steps = len(PIPELINE_STEPS)
completed_steps = []

for index, (step_name, script) in enumerate(PIPELINE_STEPS, start=1):

    print("\n")
    print("=" * 55)
    print(f"STEP {index}/{total_steps}: {step_name}")
    print("=" * 55)

    script_path = BASE_DIR / script

    # Check script availability
    if not script_path.exists():
        print(f"\nERROR: Script not found: {script}")
        sys.exit(1)

    try:
        result = subprocess.run(
            [sys.executable, "-u", str(script_path)],
            cwd=BASE_DIR,
            check=False
        )

    except Exception as error:
        print(f"\nERROR while executing {step_name}: {error}")
        sys.exit(1)

    # Stop pipeline if execution fails
    if result.returncode != 0:
        print("\n" + "!" * 55)
        print(f"PIPELINE FAILED: {step_name}")
        print(f"Exit code: {result.returncode}")
        print("!" * 55)
        sys.exit(result.returncode)

    completed_steps.append(step_name)

    print(f"\nCOMPLETED: {step_name}")


# =========================================================
# FINAL PIPELINE REPORT
# =========================================================

print("\n\n" + "=" * 55)
print("          RIS​​KG​RAPH PIPELINE REPORT")
print("=" * 55)

print(f"\nTotal stages     : {total_steps}")
print(f"Completed stages : {len(completed_steps)}")
print(f"Failed stages    : {total_steps - len(completed_steps)}")

print("\nCompleted stages:")

for index, step in enumerate(completed_steps, start=1):
    print(f"{index}. {step}")

print("\n" + "=" * 55)
print(" ALL ANALYSIS STEPS COMPLETED SUCCESSFULLY!")
print("=" * 55)

print("\nRiskGraph analysis pipeline is ready.")
print("Data processing, analytics, risk scoring,")
print("visualization, validation and quality testing completed.")
