#!/usr/bin/env bash
# Runs every stage in order and keeps the logs in results/.
set -euo pipefail
CSV=${1:-data/MedSec-25.csv}   # LAB_A_FLOWS=<runA_v2_flows.csv> ./run_all.sh for the final trees (WBS 13)
mkdir -p results outputs
for s in s01_baselines s02_detector_weights s03_feature_count s04_backward_elimination s05_final_models; do
  echo "== $s"
  python3 src/$s.py "$CSV" | tee results/$s.log
done
# WBS 13: final trees = MedSec-25 + lab recording A v2 (flows CSV from the team Drive run_result_v2)
if [ -n "${LAB_A_FLOWS:-}" ]; then
  python3 src/s10_retrain.py "$CSV" --flows "$LAB_A_FLOWS" --timelog results/alerts/runA_v2_timelog_pcap.csv | tee results/s10_retrain.log
else
  echo "!! LAB_A_FLOWS not set: stage 10 skipped, so c/models gets the MedSec-25-only trees of stage 5, not the final ones"
fi
python3 src/s06_export_c.py | tee results/s06_export_c.log
make -C c check size | tee -a results/s06_export_c.log
python3 src/s07_eda.py "$CSV" | tee results/s07_eda.log   # EDA figures -> results/eda/
python3 src/s08_alert_filters.py medsec "$CSV" | tee results/s08_alert_filters.log   # WBS 7 (lab mode: see README)
