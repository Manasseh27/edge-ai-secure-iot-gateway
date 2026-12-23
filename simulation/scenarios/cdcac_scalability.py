import argparse
import json
import resource
import statistics
import subprocess
import sys
import time

from datetime import datetime, timezone

from intelligence.cdcac.engine import CDCACEngine
from intelligence.cdcac.schema import (
    RiskObservation,
    CommunicationEvidence
)

from simulation.scenarios.cdcac_benchmark import (
    ROOT,
    timestamp,
    percentile,
    load_configuration
)


CASES = (
    ("sparse", 5),
    ("sparse", 20),
    ("sparse", 50),
    ("sparse", 100),
    ("dense", 5),
    ("dense", 10),
    ("dense", 15),
    ("dense", 20),
    ("dense", 25)
)


def build_workload(workload, size):

    if workload not in ("sparse", "dense"):
        raise ValueError("Unknown workload")

    if size < 5 or size % 5 != 0:
        raise ValueError(
            "Observation count must be a multiple of five"
        )

    if (workload, size) not in CASES:
        raise ValueError("Unsupported workload size")

    session = f"scalability-{workload}-{size}"

    observations = []
    communications = []

    for index in range(size):

        device_number = (
            index if workload == "sparse"
            else index % 5
        )

        observations.append(
            RiskObservation(
                observation_id=f"{session}-obs-{index}",
                device_id=f"IOT-BENCH-{device_number:04d}",
                timestamp=timestamp(index * 2),
                risk_score=80.0,
                capture_session=session
            )
        )

    if workload == "sparse":

        pairs = [
            (index, index + 1)
            for index in range(size - 1)
            if index % 5 != 4
        ]

    else:

        pairs = [
            (earlier, later)
            for earlier in range(size)
            for later in range(earlier + 1, size)

            if observations[earlier].device_id
            != observations[later].device_id
        ]

    for index, (earlier, later) in enumerate(pairs):

        communications.append(
            CommunicationEvidence(
                evidence_id=f"{session}-flow-{index}",
                source_device=observations[later].device_id,
                destination_device=observations[earlier].device_id,
                timestamp=timestamp(earlier + later),
                protocol="tcp",
                capture_session=session,
                protocol_evidence=True
            )
        )

    return observations, communications


def execute_case(workload, size, repeats):

    configuration = load_configuration()

    engine = CDCACEngine(configuration)

    observations, communications = build_workload(
        workload,
        size
    )

    wall_times = []
    cpu_times = []

    graph_statistics = None

    initial_peak_memory = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    for _ in range(repeats):

        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()

        result = engine.correlate(
            observations,
            communications
        )

        cpu_times.append(
            (time.process_time_ns() - cpu_start)
            / 1_000_000
        )

        wall_times.append(
            (time.perf_counter_ns() - wall_start)
            / 1_000_000
        )

        current_statistics = {
            "graph_nodes": result["node_count"],
            "graph_edges": result["edge_count"],
            "correlation_chains": len(result["chains"]),
            "alert_candidates": len(
                result["alert_candidates"]
            )
        }

        if (
            graph_statistics is not None
            and current_statistics != graph_statistics
        ):
            raise RuntimeError(
                "Non-deterministic correlation result"
            )

        graph_statistics = current_statistics

        del result

    peak_memory = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    return {
        "status": "completed",
        "workload": workload,
        "input_observations": len(observations),
        "input_communications": len(communications),
        "unique_devices": len({
            observation.device_id
            for observation in observations
        }),
        "repeats": repeats,
        **graph_statistics,
        "mean_wall_ms": statistics.mean(wall_times),
        "median_wall_ms": statistics.median(wall_times),
        "p95_wall_ms": percentile(wall_times, 95),
        "maximum_wall_ms": max(wall_times),
        "mean_cpu_ms": statistics.mean(cpu_times),
        "peak_process_memory_mib": peak_memory / 1024,
        "peak_memory_growth_mib": (
            max(0, peak_memory - initial_peak_memory)
            / 1024
        ),
        "wall_samples_ms": wall_times,
        "cpu_samples_ms": cpu_times
    }


def run_isolated(workload, size, repeats, timeout):

    command = [
        sys.executable,
        "-m",
        "simulation.scenarios.cdcac_scalability",
        "--case",
        f"{workload}:{size}",
        "--repeats",
        str(repeats)
    ]

    try:

        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True
        )

        return json.loads(process.stdout)

    except subprocess.TimeoutExpired:

        return {
            "status": "timeout",
            "workload": workload,
            "input_observations": size,
            "timeout_seconds": timeout
        }

    except subprocess.CalledProcessError as error:

        return {
            "status": "failed",
            "workload": workload,
            "input_observations": size,
            "error": error.stderr.strip()
        }


def main():

    parser = argparse.ArgumentParser(
        description="CDCAC graph scalability benchmark"
    )

    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=30)

    parser.add_argument(
        "--case",
        help=argparse.SUPPRESS
    )

    args = parser.parse_args()

    if not 1 <= args.repeats <= 20:
        parser.error("repeats must be between 1 and 20")

    if not 1 <= args.timeout <= 120:
        parser.error("timeout must be between 1 and 120 seconds")

    if args.case:

        workload, size = args.case.split(":", 1)

        print(json.dumps(
            execute_case(
                workload,
                int(size),
                args.repeats
            ),
            allow_nan=False
        ))

        return 0

    print("=" * 100)
    print("CDCAC PERFORMANCE AND SCALABILITY BENCHMARK")
    print("=" * 100)

    results = []

    for workload, size in CASES:

        result = run_isolated(
            workload,
            size,
            args.repeats,
            args.timeout
        )

        results.append(result)

        if result["status"] != "completed":

            print(
                f"{workload:8} observations={size:3} "
                f"status={result['status']}",
                flush=True
            )

            continue

        print(
            f"{workload:8} "
            f"devices={result['unique_devices']:3} "
            f"nodes={result['graph_nodes']:3} "
            f"edges={result['graph_edges']:4} "
            f"chains={result['correlation_chains']:4} "
            f"P95={result['p95_wall_ms']:10.3f}ms "
            f"RSS={result['peak_process_memory_mib']:7.2f}MiB",
            flush=True
        )

    output = ROOT / "runtime" / (
        "cdcac_scalability_"
        + datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%S%fZ"
        )
    )

    output.mkdir(parents=True, exist_ok=False)

    report = {
        "evaluation_type": "synthetic_graph_scalability",
        "configuration": load_configuration(),
        "repeats_per_case": args.repeats,
        "timeout_seconds": args.timeout,
        "results": results,
        "limitations": [
            "Workloads use synthetic risk and communication evidence.",
            "Latency measures graph correlation, not end-to-end detection.",
            "Peak RSS includes the Python process and dependencies.",
            "P95 estimates use a small number of repeated measurements.",
            "Only tested workload sizes are supported by the results."
        ]
    }

    (output / "scalability.json").write_text(
        json.dumps(report, indent=2, allow_nan=False) + "\n"
    )

    completed = sum(
        item["status"] == "completed"
        for item in results
    )

    print("\nCompleted workloads:", completed, "/", len(CASES))
    print("Report:", output)

    return 0 if completed == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
