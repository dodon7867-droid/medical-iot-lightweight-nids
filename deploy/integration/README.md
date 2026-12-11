# Team-model producer and WBS8/16 KIT integration

This is common code intended for main review, built from main7f7fbd9. Physical-camera authentication/UI/real-camera settings are kept on physical-camera-nids. See [branch comparison](../../docs/WBS_BRANCH_COMPARISON_20261207.md).

## Current WBS16 integration

The reviewed wbs16-stage-response commit1d3945d is integrated into this common
branch, with the WBS9 GRO change83556b7. Main remains unchanged. See
[WBS16 policy](../response/lab_16_README.md) and
[current native KIT acceptance](results/kit_acceptance_wbs16_20261208.json).
Ten integration checks passed:31 native verdicts accepted, zero automatic actions
in that short probe run, same-stage repetition alert-only, distinct-stage fixture
block and protected-admin/release. Observe mode emitted19 verdicts with no
controller input or actions. [Five targeted policy/network checks](results/wbs16_policy_acceptance_20261208.json)
passed the three chat requirements and real virtual-camera quarantine/release.
These fixture checks do not measure ML attack-detection accuracy.

The physical camera's RTSP proxy also required GSO/TSO off after GRO alone still
produced32768-byte payloads. That physical fix is on physical-camera-nids. Generic
Flow RTSP classification remains unqualified; correct packet sizes do not prove
correct classes. WBS16 has not been installed into the physical HITL profile.

## Earlier WBS8 evidence and limit

[Actual KIT validation](results/kit_acceptance_20261207.json) passed9 checks: active OpenWrt response/profile services, native binary hashes, real virtual-camera reachability, explicit fixture block/protected-admin/release, and33 real native Flow verdicts accepted without rejection. Four separately cloned VMs were used. All original kit checksums match.

The latest shared ZIP (31748 bytes; SOURCE_MANIFEST.json) includes the final WBS7 filter and configuration migration. Live testing passed first-candidate/reset/forged-qualification gates, native input acceptance and all cleanup checks. Filter/date behavior passed12 additional actual OpenWrt cases. A separate observe-mode run produced no controller input or automatic action.

**A historical older local ZIP produced an unintended virtual-camera quarantine during normal probes.** Its results are retained separately. The latest short run had 0 automatic actions; these different diagnostics are not a controlled improvement estimate. Neither establishes independent attack effectiveness. The launcher remains observe by default.

## Build and inspect

```sh
bash deploy/integration/build_response.sh
python3 deploy/integration/preflight_response.py deploy/response
# Require the latest shared WBS7 configuration (now passes):
python3 deploy/integration/preflight_response.py deploy/response --require-final-policy
```

Host output is `.build/response`. `CC`, `CPPFLAGS`, `CFLAGS`, `LDFLAGS`, `OUTPUT_DIR` and SDK `STAGING_DIR` select an OpenWrt toolchain. The wrapper uses only existing c/models/tree_*.h and c/meta.json, with7 inputs and class-only results. -1 probability means unavailable. No model/header/alert settings are replaced. Run unit checks with the project's numpy/pandas environment:

```sh
python -m unittest discover -s deploy/runtime -p test_detector.py -v
python -m unittest discover -s deploy/integration -p test_preflight.py -v
```

## Dedicated repeatable KIT test

Prepare the original lab-v1 images and the OpenWrt25.12.6 x86_64 musl SDK. This explicit command creates private copies and starts router/camera/admin/remote on multicast230.0.0.3, SSH2224, HTTP8082, then installs automatic KIT policy into that cloned router. It never uses the physical camera:

```sh
python3 deploy/integration/prepare_test_kit.py --apply --sdk-dir /path/to/openwrt-sdk --kit-dir "$HOME/nids-lab/lab-v1"
python3 deploy/integration/verify_kit_live.py --apply
python3 deploy/integration/verify_wbs16_policy.py
python3 deploy/integration/validate_filter.py
python3 deploy/integration/verify_observe_mode.py --apply
```

Private key/disks/logs are under `~/nids-lab/wbs9-integration`; do not upload that folder. The verifier checks the owned clone processes and absence of eth6 before exercising automatic block/release. The key and optional known-hosts path can also be supplied to the install command via `NIDS_SSH_KEY` and `NIDS_KNOWN_HOSTS`. The default installation target remains the original KIT SSH2222:

```sh
# Install only on the intended KIT router; this starts automatic response/profile services:
bash deploy/response/install.sh root@127.0.0.1 2222
```

## Native execution inside the KIT router

Copy the SDK-built `flow_extractor`, `detector`, `gro_ctl` and `run_response_pipeline.sh` to `/opt/nids-detector` and make them executable. The runner turns GRO off on every captured interface before capture and refuses to start without `gro_ctl` (OpenWrt has no ethtool by default). With GRO on, the live capture saw merged packets up to ~37 KB while the training pcaps never exceed 1,448 bytes, and normal remote viewing was blocked as Exfiltration in the WBS 15 KIT run. Run inside OpenWrt:

```sh
# Default: JSONL observations on stdout, without feeding ML verdicts to response:
sh /opt/nids-detector/run_response_pipeline.sh eth0 eth1 eth2 eth3 eth4
# Explicit automatic-response exercise in an isolated KIT only:
NIDS_RESPONSE_MODE=respond NIDS_ALLOW_AUTOMATIC_RESPONSE=1 sh /opt/nids-detector/run_response_pipeline.sh eth0 eth1 eth2 eth3 eth4
```

The exact response connection is `flow_extractor --live-multi ... | detector --response-jsonl | /opt/nids-response/responder`. One row produces one verdict, including Benign; source order/older timestamps are preserved and labels are normalized. Diagnostics go to stderr. This raw mode applies no duplicate WBS7 filter. The latest shared controller applies enabled final source streak2, source/behavior60sec grouping with minimum1 and no allowlist. The producer sends Benign rows and does not duplicate that filter. Twelve actual ucode cases cover key semantics; full batch/live equivalence under arbitrary late input is not claimed. Off-profile and kernel connection observations are separate from model evidence. Enabling only observe mode does not turn off the WBS16 daemon's independent kernel/profile rules or camera Off-profile quarantine; stop that service in your isolated router when testing a detector-only baseline.

The supplied source is attributed in deploy/response/SOURCE_MANIFEST.json. A precompiled admin-syslog binary was excluded; its C source is retained. The WBS8 source attribution is retained. The current response/controller, stage module, setup and configuration migration are the reviewed WBS16 revision, recorded in WBS16_INTEGRATION.json; optional SSH identity arguments are preserved.

## WBS9 resource and fixture timing handoff

`results/combined_resources.json` records the actual combined extractor/detector/controller/profile sample. Capture dropped561/17331 packets in that measured interval; this is not a lossless-qualified path. Fixture enqueue-to-nft timing includes SSH and excludes Flow-completion/ML detection waiting.

```sh
python3 deploy/integration/measure_resources.py --seconds 90 --output deploy/integration/results/combined_resources.json
python3 notebooks/execute_results.py
```

Use the configured analysis environment (pandas/matplotlib). The notebook retains executed tables and PNG/SVG. Sequential Python execution is explicitly recorded; no Jupyter-kernel compatibility claim is made. Independent attack effectiveness and team WBS13/15 results remain pending.
