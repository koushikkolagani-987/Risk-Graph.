
from pathlib import Path

from pyspark.sql import SparkSession
from pyspark.sql.functions import count, desc, avg, sum as spark_sum


# Project paths
ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data" / "processed"


def main():

    # Initialize Spark
    spark = (
        SparkSession.builder
        .appName("RiskGraph-BigData-Processing")
        .master("local[2]")
        .config("spark.sql.shuffle.partitions", "4")
        .config("spark.driver.memory", "2g")
        .getOrCreate()
    )

    spark.sparkContext.setLogLevel("ERROR")

    print("\n======================================")
    print("       RIS​​KGRAPH PYSPARK ENGINE")
    print("======================================")

    # 1. Load vulnerability dataset
    print("\n[1] LOADING VULNERABILITY DATA")

    vulnerabilities = (
        spark.read
        .option("header", True)
        .option("inferSchema", True)
        .csv(str(DATA_DIR / "vulnerabilities.csv"))
    )

    print("Total vulnerability records:", vulnerabilities.count())

    print("\nVulnerability schema:")
    vulnerabilities.printSchema()

    print("\nSample vulnerability records:")
    vulnerabilities.show(5, truncate=False)

    # 2. Vulnerability analysis
    print("\n[2] VULNERABILITY ANALYSIS")

    vulnerability_analysis = (
        vulnerabilities
        .groupBy("package")
        .agg(
            count("*").alias("vulnerability_count")
        )
        .orderBy(desc("vulnerability_count"))
    )

    print("\nVulnerabilities by package:")
    vulnerability_analysis.show(truncate=False)

    # 3. Load dependency dataset
    print("\n[3] LOADING DEPENDENCY DATA")

    dependencies = (
        spark.read
        .option("header", True)
        .option("inferSchema", True)
        .csv(str(DATA_DIR / "dependency_edges.csv"))
    )

    print("Total dependency relationships:", dependencies.count())

    print("\nSample dependency relationships:")
    dependencies.show(10, truncate=False)

    # 4. Dependency analysis
    print("\n[4] DEPENDENCY ANALYSIS")

    dependency_analysis = (
        dependencies
        .groupBy("root_package")
        .agg(
            count("*").alias("dependency_count")
        )
        .orderBy(desc("dependency_count"))
    )

    print("\nDependencies by root package:")
    dependency_analysis.show(truncate=False)

    # 5. Load GitHub dataset
    print("\n[5] LOADING GITHUB DATA")

    github = (
        spark.read
        .option("header", True)
        .option("inferSchema", True)
        .csv(str(DATA_DIR / "github_metadata.csv"))
    )

    print("Total GitHub repositories:", github.count())

    print("\nRepository information:")
    github.show(truncate=False)

    # 6. Repository popularity analysis
    print("\n[6] REPOSITORY ANALYSIS")

    github_analysis = (
        github
        .select(
            "name",
            "stars",
            "forks",
            "open_issues"
        )
        .orderBy(desc("stars"))
    )

    print("\nRepositories ranked by stars:")
    github_analysis.show(truncate=False)

    # 7. Final summary
    print("\n======================================")
    print("       RIS​​KG​RAPH ANALYSIS SUMMARY")
    print("======================================")

    print(
        "Vulnerability records:",
        vulnerabilities.count()
    )

    print(
        "Dependency relationships:",
        dependencies.count()
    )

    print(
        "GitHub repositories:",
        github.count()
    )

    print("\nSpark processing completed successfully!")

    spark.stop()


if __name__ == "__main__":
    main()
