#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
out=${OUTPUT_DIR:-$root/.build/response}
mkdir -p "$out"
python3 "$here/build_models.py"
python3 deploy/runtime/make_config.py configs/alert_config.json "$out/runtime_config.h" "$here/models/model_bundle.c"
read -r -a cflags <<< "${CFLAGS:--O2 -Wall -Wextra -Werror}"
read -r -a cppflags <<< "${CPPFLAGS:-}"
read -r -a ldflags <<< "${LDFLAGS:-}"
"${CC:-gcc}" "${cflags[@]}" "${cppflags[@]}" -I"$here/models" -I"$out" deploy/runtime/detector.c "$here/models/model_bundle.c" "${ldflags[@]}" -lm -o "$out/detector"
"${CC:-gcc}" "${cflags[@]}" "${cppflags[@]}" deploy/extractor/flow_extractor.c "${ldflags[@]}" -lpcap -lm -o "$out/flow_extractor"
printf 'Built extractor and team-header JSONL producer in %s\n' "$out"
