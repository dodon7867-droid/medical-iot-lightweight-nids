# Model validation v4 — what the data supports

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-05 KST
- Verification Status: VERIFIED_DEVELOPMENT_EXECUTION; INDEPENDENT RTSP ATTACK EFFECTIVENESS NOT VERIFIED
- Version Label: model_validation_v4

The user asked for model optimization and a dashboard whose alerts visibly come from trained models. This bounded experiment does not change the active model or dashboard, read lab RunB, or make public-test predictions. It preserves the previous development limitations.

## Findings

The previous 18-candidate study already selected a seven-feature v3 bundle (Flood ExtraTrees16 / Guess DT10 / Stage DT10). Here 64 eligible seven-feature tree/forest head combinations were reconstructed from saved early/middle/late development predictions. None of their train-only versions classified both camera-A normal flows as benign. This is a domain-mismatch diagnostic, not evidence that a generic model cannot work.

Frozen main and v3 were compiled into private C libraries and given the same two packet-audited, normal RTSP camera-A flows:

| Model | Raw flags / normal camera-A flows | Interpretation |
|---|---:|---|
| Frozen main K100 | 2/2 | Stage classified both as Exfiltration; not a detected real attack |
| Experimental v3 | 1/2 | Stage classified one as Exfiltration; camera-A had already influenced v3 development |
| Additional adapted v4 | 0/2 | Both rows were used for training; this is calibration, not generalization |

The additional candidate was genuinely fitted: the original MedSec training partition, v3 head families, and the two known-normal camera-A rows with one fixed sample weight 100. No parameter search followed this result. Its binary union validation FPR was 9/6,049 = 0.148785%, equal to the corresponding train-only v3-family reference. Original per-head attack-recall/macro-F1 gates passed. Estimated static model storage was 21,992 bytes; this does not replace process-RSS/capture-memory measurement. Python/C labels agreed for 3,000 predictions on 1,000 validation rows; that verifies implementation, not attack accuracy.

This is a candidate for new evaluation, not a deployment-qualified winner. In particular, the two normal camera examples are inadequate for estimating operational FPR, and there is no independently labelled physical RTSP attack set in this study.

## Feature insights, not model rankings

Original validation contains 77,320 rows, only 6,049 benign rows (7.8233%). An always-attack classifier therefore reaches 92.1767% accuracy while falsely flagging every benign flow. Accuracy alone is a misleading success criterion for this dataset.

Impurity-based importance in the fitted adapted candidate is concentrated:

| Head | Strongest input dependence | Importance |
|---|---|---:|
| Flood | w60_flows: recent source flow count | 75.27% |
| Guess | Flow IAT Min: minimum inter-arrival time | 93.58% |
| Stage | Fwd IAT Min | 32.03% |
| Stage | w60_dports: recent distinct destination ports | 22.17% |

These are descriptive model dependencies. A high weight does not prove that a timing value causes malicious activity. Benign real-time video and the training network can have different timing, packet and source-window distributions.

Three fixed-seed marginal permutation probes give the following changes in union false-positive rate on the reused validation rows:

| Shuffled feature | Mean FPR increase (percentage points) |
|---|---:|
| w60_flows | 86.824 |
| w60_dports | 72.960 |
| Flow Pkts/s | 70.855 |
| Fwd IAT Min | 23.712 |
| Pkt Len Max | 8.178 |
| SYN Flag Cnt | 5.235 |
| Flow IAT Min | 1.119 |

Marginal shuffling mixes values across normal/attack/capture rows and breaks correlations. These deliberately implausible combinations show reliance on joint context and model fragility; they are not predictions of real-world FPR changes. Three shuffle ranges are not confidence intervals. Tree impurity importance may prefer continuous or high-cardinality features.

Raw IP addresses are absent from the seven model inputs, but labels were reconstructed using testbed identities, and w60_* features use source-based windows. Removing IP columns does not remove topology, workload or label-construction artifacts. The original group-wise time split is not a globally disjoint time/new-device holdout; k7 validation/train feature-vector overlap was 0.687%. The repository also notes missing benign SSH/FTP/Telnet traffic and no DoS/DDoS dataset traffic. Do not present the MQTT-attack head as demonstrated camera DoS detection.

## Dashboard interpretation

- Show actual Flow model verdicts, head labels, model hash, seven-feature schema and capture health. A class-only frozen header cannot supply calibrated probabilities; `-1` means unavailable.
- Keep observed RTSP authentication outcomes and the 3-failures/60sec rule in a separately named rule/audit lane. A 13-row normal-only OneClassSVM is not evidence that the team's Flow classifier detects password guessing.
- A model raw flag is a review signal. It is not a verified incident, malicious intent or a reason to interrupt monitoring without operator review.
- Compare rule-only, model-only and combined alert decisions on the same independently labelled sessions. Comparing a Flow classifier's row metrics with an authentication-count rule's session metrics is not a valid ablation.
- Keep normal video reception, authentication gating and explicit IP/TTL operator approval observable in the demonstration. Report a normal stream's false model flag as a limitation rather than hide it.

## Readiness feedback and concrete gates

This is internal evidence-based feedback against the requested themes, not an invented teacher grading scale.

| Theme | Current evidence | Required next evidence |
|---|---|---|
| VM/network implementation | Existing OpenWrt C execution and camera/approval integration checks | Fresh end-to-end run manifest matching the current binary/config/model hashes |
| ML contribution | Real training/inference, actual feature dependencies, explicit domain false flags | Same-session rule-only/model-only/combined ablation; cases where model changes a correct decision |
| Model optimization | One bounded adaptation; no validation-FPR regression; Python/C parity | Complete normal and deliberately abnormal physical sessions excluded from fitting/selection |
| Data-driven insight | Class imbalance, timing/context dependence, normal camera domain mismatch | Explain these findings before listing model scores; no causal or clinical claim |
| School reproducibility | Code, exact schema and dataset source are available | On-site laptop→camera reachability and VM path, then normal-video continuity plus controlled failed-login/HITL test; no claim before that run |
| Social impact | Local processing and operator approval support privacy/continuity by design | State benefits as intended protections; no measured clinical safety/outcome benefit is established |

Before model promotion, freeze intended normal/error/attack session definitions, alert-level metrics, acceptable false-alert rate and latency, per-class minimum support, and stop/rollback rules. Split by complete run/time/device before fitting. Include legitimate typos, successful logins, reconnects and changed networks among benign cases; otherwise failure-count labels can become circular. Preserve the team's single-use lab RunB. Track capture drops and late discard; a lossy input path invalidates claims about the model's operating distribution.

An independent session test should report event/episode false positives, missed episodes, time-to-alert, per-IP block outcome and normal-stream continuity. A normal-only stream check cannot estimate attack recall, and correct camera credentials cannot by themselves distinguish benign intent from misuse.

## Statistical/methodological claim check

| Check | Assessment |
|---|---|
| Simpson's paradox | Capture/class pooled metrics can conceal group errors; retain per-class/fold results |
| Ecological fallacy | Flow-level results must not be generalized to users, hospitals or patient outcomes |
| Berkson/selection bias | Testbed and filtered retained flows are selected populations; field generalization not established |
| Collider bias | No causal covariate-adjusted claim made; retained-flow selection remains a possible distortion |
| Base-rate neglect | Explicitly report 7.8233% benign validation share and avoid field precision extrapolation |
| Regression to mean | Camera-A was selected after failure; 0/2 after fitting is calibration, not controlled improvement |
| Survivorship bias | Prior interrupted camera-B/SSH/capture failures remain documented; no successful-run-only claim |
| Look-elsewhere effect | Prior 18 candidates and 64 current combinations are declared; no significance tests or best-model claim |
| Forking paths | Prior adaptive development is disclosed; current fixed weight 100 and seeds are locked |
| Correlation/causation | Importances and shuffles are explicitly noncausal |
| Reverse causality | No claim that changing a feature causes attack/benign intent |

## Source and citation appendix

Dataset: [MedSec-25: IoMT Cybersecurity Dataset](https://www.kaggle.com/datasets/abdullah001234/medsec-25-iomt-cybersecurity-dataset).
The official [Kaggle metadata API](https://www.kaggle.com/api/v1/datasets/list?search=medsec-25) confirmed title and **CC BY-SA 4.0**. The local CSV is 248,987,757 bytes, 84 columns, SHA256 `8e9d838eb0a06f1a1c08f5d4a36b07fb9c11af7e81b6c8bf9dc59bceea3cfa94`, matching the repository. Share code plus the source URL and attribution; private camera recordings and credentials are not the dataset and are not redistributed here.

W. Almobaideen, M. Abdullah, U. Alam, S. B. Hussain, A. Bouharrat, “MedSec-25: Creating an IoMT Dataset for a Healthcare IoT Environment,” 2025 7th International Conference on Blockchain Computing and Applications (BCCA), DOI [10.1109/BCCA66705.2025.11229535](https://doi.org/10.1109/BCCA66705.2025.11229535).
The [Crossref DOI metadata](https://api.crossref.org/works/10.1109/BCCA66705.2025.11229535) confirms the authors/title and reports pp. 628–634; the repository data/README says 628–633. Omit pages in the presentation until the publisher record/proceedings is checked. Dataset CC BY-SA licensing should not be attributed automatically to the paper.

## Files and reproduction

- [Plan](PLAN.md), [lock](plan.lock.json), [aggregate model comparison](comparison.json).
- [Feature protocol](FEATURE_PLAN.md), [feature lock](feature_plan.lock.json), [feature analysis](feature_analysis.json).
- [Official source verification](source_verification.json).
- `compare_development.py`: bounded development/camera-A comparison and one adapted candidate.
- `feature_analysis.py`: fixed-model validation sensitivity only.
- `evaluate_probe.py`: compare a newly supplied private seven-feature probe without fitting/deployment.
- `verify_sources.py`: read-only official dataset/DOI metadata verification.

Private fitted models, C bundles and logs are under `~/nids-lab/model-study/validation-v4/` and are not committed. This report does not authorize or perform automatic response or model promotion.

## Reproduce without private camera Flow/PCAP

[camera_calibration_features.json](camera_calibration_features.json) contains only the two derived seven-feature vectors, benign labels and hashes/audit provenance. It contains no IPs, ports, timestamps, MACs, payloads, account data or private source filenames. These rows were already used in development/training and are explicitly not an independent test. The exact float32 matrix round-trip was verified. The raw packet-audit acquisition itself cannot be independently repeated from these two rows alone.

Download the CSV from the official dataset URL and run the original preprocessing/development commands to create private run-v1 and run-v2 directories. The earlier source files are in experiments/model_selection; do not call finalize.py to obtain these development-only results, because finalize.py additionally predicts the exposed public test.

```bash
# Run in the repository root with the study requirements installed.
python experiments/model_selection/compare_models.py /private/MedSec-25.csv /private/run-v1
python experiments/model_selection/rolling_compare.py /private/run-v1 /private/run-v2
python experiments/model_validation_v4/compare_development.py \
  --repo "$PWD" --private /private/new-v4-run \
  --first /private/run-v1 --rolling /private/run-v2 \
  --camera-features experiments/model_validation_v4/camera_calibration_features.json
```

The original experiment used the audited private CSV; the published numeric rows produce the same float32 camera matrix. Completed private result directories are rejected instead of overwritten. The frozen run metadata retains its original source hashes. Dataset license/attribution and privacy restrictions still apply.
