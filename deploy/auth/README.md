# Physical camera access-control prototype

Current evidence semantics were corrected on2026-12-05. See [model vs rule](../../docs/MODEL_EVIDENCE.md).

- Correct camera ID/PW is required for trial video. Normal video uses a separately saved valid account; trial input never falls back to it.
- OpenWrt records actual RTSP outcomes. The first401challenge is not an authentication failure. Logs are collected overSSH and can be exported by an operator; passwords/DigestAuthorization are not logged.
- Learned Flow classifiers run natively inOpenWrt and their Benign/risk classifications appear in the primary dashboard. They are not a validated RTSP authentication detector.
- Three authentication failures in60seconds produce an explicitly labeled `auth_rule` warning. The old13-rowOneClassSVM is an unqualified shadow diagnostic and does not decide this warning.
- An operator reviews evidence and authorizes selective IP/TTL blocking. New and existing trial connections are denied while the protected normal viewer continues.
- Status refresh, normal-only receiver reconnect and private operator-session recovery are available. See [recovery](RECOVERY_GUIDE.md).

```bash
bash deploy/auth/install_gateway.sh --install-lab
bash deploy/integration/run_console.sh
```

For a changed camera address, use `deploy/physical-camera/network_switch.py --camera-ip NEW_IP` for a read-only check; `--apply` explicitly restarts the dedicated profile, verifies camera authentication through the normalVM and saves `STATE_DIR/camera_ip` privately. Follow [school/hotspot reproduction](../../docs/SCHOOL_REPRO_GUIDE.md). Original kit disks are preserved; viewer profiles are separated by cameraIP.

Logs in `/tmp/medsec-auth/events.jsonl` are bounded and volatile. Shared localRTSP transport, sourceIP trust and long-term audit persistence require additional deployment hardening. This is not a clinical deployment.

The original2026-12-04 [acceptance record](results/acceptance.json) and [architecture diagrams](../../docs/architecture/README.md) describe that historical prototype. Current [v5acceptance/VM evidence](../integration/results/v5/), [new model experiment](../../experiments/model_validation_v4/REPORT.md) and [English presentation](../../docs/final-presentation/README.md) state the updated scope.
