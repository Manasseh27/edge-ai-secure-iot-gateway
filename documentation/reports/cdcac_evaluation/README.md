# CDCAC Quantitative Research Evaluation

## Edge AI Secure IoT Gateway

This report presents controlled experimental evaluation of
the proposed CDCAC correlation algorithm.

## Experimental Methodology

- Four comparative detection approaches.
- Nine synthetic scenario categories.
- Thirty trials per scenario.
- 270 scenario instances.
- 1,080 comparative detector evaluations.
- Nine sparse and dense scalability workloads.
- Forty-five graph-processing repetitions.
- Twelve parameter configurations.
- 3,240 parameter sensitivity evaluations.
- Reproducible random seeds.
- SHA-256 integrity records for archived source data.

## Comparative Detection Results

| Algorithm | Precision | Recall | F1-score | FP | FN |
|---|---:|---:|---:|---:|---:|
| Individual Risk | 50.00% | 100.00% | 66.67% | 120 | 0 |
| Temporal Only | 45.70% | 84.17% | 59.24% | 120 | 19 |
| Communication Aware | 33.33% | 25.00% | 28.57% | 60 | 90 |
| Proposed CDCAC | 50.00% | 25.00% | 33.33% | 30 | 90 |

![Comparative Detection](comparative_detection.png)

## Scenario-Level Evaluation

CDCAC detected all thirty valid multi-device chain scenarios.

It correctly rejected ordinary behavior, unrelated device
risks, unqualified communications and incorrect direction.

Missed detections occurred under incomplete sensor visibility,
low-risk activity and slow propagation.

Benign qualified coincidence remains a false-positive limitation.

![Scenario-Level Accuracy](scenario_accuracy_heatmap.png)

## Performance and Scalability

| Workload | Observations | Edges | P95 Latency |
|---|---:|---:|---:|
| Sparse | 5 | 4 | 0.697 ms |
| Sparse | 20 | 16 | 0.763 ms |
| Sparse | 50 | 40 | 1.652 ms |
| Sparse | 100 | 80 | 4.151 ms |
| Dense | 5 | 10 | 0.438 ms |
| Dense | 10 | 40 | 1.128 ms |
| Dense | 15 | 90 | 3.970 ms |
| Dense | 20 | 160 | 14.870 ms |
| Dense | 25 | 250 | 47.786 ms |

All nine tested workloads completed successfully.

Peak process memory remained below 37 MiB under these
experimental conditions.

![Graph Scalability](graph_scalability.png)

## Parameter Sensitivity

The baseline CDCAC configuration achieved 25% recall.

Reducing the minimum device risk threshold to 35 or reducing
the propagation alert threshold to 60 or 65 increased recall
to 50% in the exploratory synthetic experiments.

Operational policy thresholds were not modified.

![Parameter Sensitivity](parameter_sensitivity.png)

## Research Findings

- CDCAC reduced false positives by 75% relative to
  individual risk thresholding in the comparative experiment.
- CDCAC reduced false positives by 50% relative to
  communication-aware correlation.
- The reduction in false positives comes with lower
  detection sensitivity.
- Dense graph traversal introduces increasing computational
  overhead as observation density grows.
- Evidence-qualified correlation complements rather than
  replaces individual anomaly detection.

## Limitations

- Synthetic experiments do not establish real-world detection
  accuracy.
- Propagation scores are heuristic, not calibrated probabilities.
- Temporal communication associations do not prove causality.
- Graph-processing latency excludes telemetry ingestion,
  feature extraction and model inference.
- Testing a graph containing 100 synthetic devices does not
  establish production gateway capacity.
- Fully live positive multi-device incident validation
  remains outstanding.

## Reproducibility

The original experimental summaries and source checksums
are available in the source_data directory.

The visualization generator is available at:

simulation/scenarios/cdcac_visualization.py
