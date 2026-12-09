# Development-only model validation v4

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-05 KST
- Verification Status: PLAN_LOCKED_BEFORE_EXECUTION
- Version Label: model_validation_v4

## Scope and frozen criteria
Read existing MedSec prepared train/validation and saved early/middle/late development predictions only. Do not predict the public test, read lab RunB, read raw PCAP, or control camera/VM/runtime.

1. Compile frozen main K100 and experimental v3 class ABIs into private host libraries; compare their predictions on the two packet-audited camera-A normal RTSP flows. Camera-A was already used in v3 development and is not a fresh holdout.
2. Enumerate existing seven-feature tree/forest head combinations satisfying every original forward-fold attack/macro-F1 gate and 512KiB static estimate. Report the frontier, prioritizing camera-A normal errors then worst-fold FPR; this is a development diagnostic and cannot select a deployment-qualified winner.
3. Train exactly one additional candidate: v3 head families (ExtraTrees16 / DT10 / DT10), original MedSec training rows only, plus camera-A benign examples with fixed sample weight100. Evaluate on the original validation partition only. Camera-A prediction is an in-training calibration check, not accuracy evidence. No further hyperparameter adjustment after this result.
4. Export the additional candidate privately and check Python/C parity on up to1000 validation rows. This checks numerical implementation only.

The validation partition and camera-A have been repeatedly used in earlier development. Report negative results; no independent attack accuracy or deployment-best claim. No score-driven promotion to active runtime. Hard runtime budget:15min, one CPU per model, process/output monitoring. A failure is retained rather than silently retried.
