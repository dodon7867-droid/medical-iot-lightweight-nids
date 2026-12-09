# RTSP authentication model v5

This physical-camera branch preserves the team's three frozen Flow classifiers.
An independent classifier uses actual OpenWrt RTSP authentication audit episodes
to predict **password guessing patterns**, rather than interpreting an unrelated
Flow stage label as an authenticated camera attack type.

## Evidence and limits

See [results/REPORT.md](results/REPORT.md), [results/report.json](results/report.json),
[collection_plan.json](collection_plan.json), and [PLAN.lock.json](PLAN.lock.json).
The 44 episodes are controlled scenarios, not observations of real attackers.
Train/validation use one client VM path; holdout uses another, with the same
camera and router. Only six normal and six guessing holdout episodes are available.
No school-network, new-camera, clinical, malicious-intent, or field qualification
is claimed. Fixed-count rules and a counts-only learned baseline are reported;
ML's added value must not be assumed merely because a learned model is present.

Nine features: failures, successes, challenges, failure ratio, maximum failure
streak, distinct user count, active duration, mean failure gap, successes after
failure. Account values, passwords, source IP and absolute timestamps are not
model inputs. A successful login does not by itself establish benign intent.

An episode completes after **10 seconds without new authentication activity**.
This delay plus scoring is part of detection latency. The model does not claim
an attack label for unfinished episodes. Prediction is `guessing_pattern`,
`typical`, or `uncertain`; the score is not a calibrated real-world attack probability.
Duplicate, stale, gateway-restart and event-overflow records are handled explicitly.

## Runtime

```mermaid
flowchart LR
  C[Owned client VM] --> G[OpenWrt RTSP gateway]
  G --> A[Camera: actual ID/PW validation]
  G --> L[OpenWrt sanitized audit log]
  L --> E[WSL: bounded per-source episodes]
  E --> M[OpenWrt: exported native C classifier]
  M --> D[Dashboard: learned evidence / uncertainty]
  L --> R[Separate failure-count rule]
  R --> D
  D --> O[Operator review]
  O --> F[OpenWrt nftables IP block]
```

Feature aggregation runs on WSL. **Native C model inference runs inside the
OpenWrt VM**, through numeric-only inputs over the existing management SSH path.
The runtime does not load sklearn/joblib. Matching model identity and qualified
metadata are required; missing models or inference errors do not generate learned
alerts. Normal-user IP protection and manual operator approval remain enforced.
The model does not automatically apply firewall rules.

Generic Flow outputs, including `Lateral movement`, remain visible as raw
diagnostics. Their RTSP attack-type accuracy remains unqualified. Rule alerts
and learned authentication alerts have separate sources and counters.

## Reproduce

Use the existing physical-camera lab setup and private saved credentials. Never
copy raw audit logs, RTSP Authorization headers, camera images, secrets or joblib
into Git. The published numeric dataset and model sources suffice for offline
reproduction; see the locked training parameters before running.

```sh
# Offline: use a fresh private output directory; do not overwrite a used holdout.
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
  /home/medsec/nids-lab/model-study/venv/bin/python experiments/rtsp_auth_v5/train.py \
  --dataset experiments/rtsp_auth_v5/results/dataset.json \
  --output /tmp/medsec-rtsp-v5-reproduction \
  --public-output /tmp/medsec-rtsp-v5-reproduction-public

# Original lab only: SDK cross-build and 44-row native parity before activation.
# Requires private collected dataset, active router management and qualified result.
python3 experiments/rtsp_auth_v5/install_native.py --apply

# Start/restart the dashboard using the existing lab integration launcher.
bash deploy/integration/run_console.sh
```

`collect.py --apply` creates its own private client clone and sends bounded known
valid/invalid test credentials to the owned camera. It preserves operator blocks
and checks that normal video stays live. The original collection is completed;
do not rerun it over these records or silently retune against its holdout.

Post-deployment `validate_live.py` is a smoke check only, never training data or
a replacement for the fixed holdout. Read its result separately from test-set metrics.
