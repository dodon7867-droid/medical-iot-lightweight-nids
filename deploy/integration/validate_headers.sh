#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
source "$root/deploy/physical-camera/common.sh"
out="$STATE_DIR/team-main-build"
models="$root/deploy/integration/models"
python3 "$root/deploy/integration/build_models.py"
mkdir -p "$out"
sdk=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
export STAGING_DIR="$sdk/staging_dir/target-x86_64_musl"
cc="$sdk/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-gcc"
python3 "$root/deploy/runtime/make_config.py" "$root/configs/alert_config.json" "$out/runtime_config.h" "$models/model_bundle.c"
gcc -O2 -Wall -Wextra -Werror -I"$models" -I"$out" "$root/deploy/runtime/detector.c" "$models/model_bundle.c" -lm -o "$out/detector_host"
for name in model_harness benchmark detector; do
    "$cc" -Os -Wall -Wextra -Werror -I"$models" -I"$out" "$root/deploy/runtime/$name.c" "$models/model_bundle.c" -lm -o "$out/$name"
done
gcc -O2 -Wall -Wextra -Werror -I"$models" "$root/deploy/runtime/model_harness.c" "$models/model_bundle.c" -lm -o "$out/harness_host"
input=${1:?Pass a private float32 matrix: 10000 rows x 7 features in c/meta.json order}
test "$(stat -c %s "$input")" = 280000
"$out/harness_host" "$input" > "$out/expected.csv"
work=$("${SSH[@]}" 'mktemp -d /tmp/medsec-team-check.XXXXXXXX')
[[ "$work" =~ ^/tmp/medsec-team-check\.[A-Za-z0-9]+$ ]]
trap '"${SSH[@]}" "rm -f $work/model_harness $work/benchmark $work/input.bin; rmdir $work"' EXIT
"${SCP[@]}" "$out/model_harness" "$out/benchmark" "root@127.0.0.1:$work/"
"${SCP[@]}" "$input" "root@127.0.0.1:$work/input.bin"
"${SSH[@]}" "chmod +x $work/model_harness $work/benchmark; $work/model_harness $work/input.bin" > "$out/openwrt.csv"
cmp "$out/expected.csv" "$out/openwrt.csv"
"${SSH[@]}" "$work/benchmark $work/input.bin" > "$out/benchmark.json"
"$sdk/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-size" "$out/detector" > "$out/size.txt"
cat "$out/benchmark.json" "$out/size.txt"
echo 'Latest main headers: host/OpenWrt 30000/30000 class agreement; Python agreement not remeasured.'
