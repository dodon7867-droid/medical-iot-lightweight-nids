#!/bin/bash
set -euo pipefail
root=/home/medsec/medical-iot-lightweight-nids-physical-camera
source "$root/deploy/physical-camera/common.sh"
private="$HOME/nids-lab/model-study/validation-v4"
out="$private/vm_abi"
sdk="$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64"
export STAGING_DIR="$sdk/staging_dir/target-x86_64_musl"
cc="$sdk/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-gcc"
"$cc" -Os -Wall -Wextra -Werror -I"$private/adapted_c" "$root/deploy/runtime/model_harness.c" "$private/adapted_c/model_bundle.c" -lm -o "$out/model_harness"
work=$("${SSH[@]}" mktemp -d /tmp/medsec-v4-abi.XXXXXXXX)
[[ "$work" =~ ^/tmp/medsec-v4-abi\.[A-Za-z0-9]+$ ]]
trap '"${SSH[@]}" "rm -f $work/model_harness $work/input.bin; rmdir $work"' EXIT
"${SCP[@]}" "$out/model_harness" "$out/input.bin" "root@127.0.0.1:$work/"
"${SSH[@]}" "chmod +x $work/model_harness; $work/model_harness $work/input.bin" > "$out/openwrt.csv"
cmp "$out/expected.csv" "$out/openwrt.csv"
python3 - "$out" "$root" <<'PY'
from pathlib import Path
import hashlib,json,sys,time
p=Path(sys.argv[1]);r=Path(sys.argv[2]);report=json.loads((p/'plan.json').read_text())
report.update(openwrt_predictions_matched=3000,mismatches=0,openwrt_binary_sha256=hashlib.sha256((p/'model_harness').read_bytes()).hexdigest(),
              executed_on='dedicated OpenWrt25.12.6 x86_64 VM',active_runtime_changed=False,completed_at_unix=time.time())
(p/'result.json').write_text(json.dumps(report,indent=2)+'\n')
(r/'experiments/model_validation_v4/openwrt_abi.json').write_text(json.dumps(report,indent=2)+'\n')
print('PASS: newly trained v4 Python/OpenWrt3000/3000 classes; active model unchanged; qualification remains false')
PY
