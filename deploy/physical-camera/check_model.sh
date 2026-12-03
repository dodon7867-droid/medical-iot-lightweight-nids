#!/usr/bin/env bash
# Platform/input agreement, not an attack-detection performance evaluation.
set -euo pipefail
source "$(dirname "$0")/common.sh"
root=$(cd "$HERE/../.." && pwd)
capture=${1:-$(cat "$STATE_DIR/latest_capture")}
[[ -f "$capture/flows.csv" ]] || die 'Flow 수집 결과가 없습니다.'
SDK_DIR=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
compilers=("$SDK_DIR"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
[[ ${#compilers[@]} == 1 && -x ${compilers[0]} ]] || die 'SDK_DIR을 지정하세요.'
output="$capture/model"
mkdir -p "$output"
python3 - "$capture/flows.csv" "$output/camera_flows.csv" "$CAMERA_IP" <<'PY'
import csv, sys
with open(sys.argv[1], newline='') as source, open(sys.argv[2], 'w', newline='') as target:
    reader = csv.DictReader(source)
    writer = csv.DictWriter(target, fieldnames=reader.fieldnames)
    writer.writeheader()
    for row in reader:
        if ((row['Dst IP'] == sys.argv[3] and row['Dst Port'] == '554') or
            (row['Src IP'] == sys.argv[3] and row['Src Port'] == '554')):
            writer.writerow(row)
PY
python3 "$root/deploy/extractor/to_model_input.py" "$output/camera_flows.csv" \
  "$root/c/meta.json" "$output/input.csv" "$output/input.bin"
gcc -O2 -Wall -Wextra -I"$root/c/models" "$root/deploy/extractor/model_input_check.c" \
  -lm -o "$STATE_DIR/build/model_input_check_host"
"$STATE_DIR/build/model_input_check_host" "$output/input.bin" > "$output/predictions_host.csv"
export STAGING_DIR="$SDK_DIR/staging_dir/target-x86_64_musl"
"${compilers[0]}" -Os -Wall -Wextra -I"$root/c/models" "$root/deploy/extractor/model_input_check.c" \
  -lm -o "$STATE_DIR/build/model_input_check_openwrt"
remote=$("${SSH[@]}" mktemp -d /tmp/physical-model.XXXXXX)
[[ "$remote" =~ ^/tmp/physical-model\.[A-Za-z0-9]+$ ]] || die '잘못된 원격 경로입니다.'
"${SCP[@]}" "$STATE_DIR/build/model_input_check_openwrt" "$output/input.bin" "root@127.0.0.1:$remote/"
"${SSH[@]}" sh -s -- "$remote" > "$output/predictions_openwrt.csv" <<'REMOTE'
set -eu
chmod +x "$1/model_input_check_openwrt"
"$1/model_input_check_openwrt" "$1/input.bin"
REMOTE
cmp "$output/predictions_host.csv" "$output/predictions_openwrt.csv"
python3 - "$output" "$root/c/meta.json" <<'PY'
import csv, json, sys
from pathlib import Path
output = Path(sys.argv[1])
meta = json.loads(Path(sys.argv[2]).read_text())
rows = list(csv.DictReader((output / 'predictions_host.csv').open()))
report = {'features': meta['features'], 'n_features': meta['n_features'],
          'rows': len(rows), 'binary_bytes': (output / 'input.bin').stat().st_size,
          'platform_predictions_equal': True, 'attack_detection_performance_evaluated': False}
(output / 'agreement.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
PY
