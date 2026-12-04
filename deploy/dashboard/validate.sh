#!/usr/bin/env bash
# Synthetic/data-free regression suite; does not operate the physical-camera VMs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
PYTHON=${PYTHON:-python3}
"$PYTHON" -c 'import numpy,pandas,sklearn'
test_dir=$(mktemp -d /tmp/medsec-validation.XXXXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT
cd "$root"
"$PYTHON" -m unittest discover -s deploy/auth -p test_auth*.py -v
for directory in deploy/dashboard deploy/runtime experiments/model_selection; do
  case "$directory" in
    deploy/dashboard) pattern=test*.py;;
    deploy/runtime) pattern=test_detector.py;;
    *) pattern=test_export.py;;
  esac
  "$PYTHON" -m unittest discover -s "$directory" -p "$pattern" -v
done
"$PYTHON" -m unittest discover -s deploy/physical-camera -p test_profile.py -v
"$PYTHON" -m unittest discover -s deploy/physical-camera -p test_network_switch.py -v
"$PYTHON" -m unittest discover -s deploy/physical-camera -p test_prepare_disk.py -v
STATE_DIR="$test_dir/receiver" bash deploy/physical-camera/test_receiver.sh
gcc -O2 -Wall -Wextra -Werror deploy/extractor/flow_extractor.c -lpcap -lm -o "$test_dir/flow_extractor"
"$PYTHON" deploy/extractor/regression_check.py "$test_dir/flow_extractor" "$test_dir/boundary"
python3 deploy/runtime/fuzz_smoke.py --output "$test_dir/sanitizer.json"
if command -v node >/dev/null; then
  node --check deploy/dashboard/static/app.js
  node --check deploy/dashboard/static/recovery.js
  node deploy/dashboard/test_recovery_ui.cjs
  node --check deploy/dashboard/static/model.js
  node deploy/dashboard/test_model_ui.cjs
fi
printf 'Synthetic regression suite passed. No physical-camera action was applied.\n'
