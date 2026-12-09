# Reproducing the presentation and demonstration

## Current demonstration controls

The physical authentication count rule has been removed from event generation and the monitor. Failure counts remain audit/model features, and the laboratory request-rate limit remains a resource bound; neither is an alert rule. If the qualified authentication model is unavailable, no count-rule fallback creates an alert.

Slide six now offers **Camera access** and **Repeat ML scenarios** in the same page. Switching preserves the scenario workspace. Select 03/06 (Stage), 04 (Flood) or 05 (Guess), then press Enter or **Run again**. Each explicit run re-infers saved feature rows using the native C detector inside the disposable OpenWrt VM and records a distinct REPLAY run. Repeat 04 to compare two executions. Inspect the event evidence or the recorded-trend appendix. This is genuine model execution on saved inputs, not a fresh physical-camera attack or a new accuracy evaluation. Old connection-count example 02 is retired from the visible workflow; device-profile policy examples remain separate.

The real camera authentication model remains available under Camera access. It consumes current RTSP audit episodes and supports operator-approved selective response. The separate virtual KIT's team response policy has not been rewritten as an ML model.


The HTML presentation, physical-camera service and virtual KIT are distinct layers. The public checkout supports reviewing the presentation without private camera credentials. A full live run needs the lab images and local setup described below.

## Review the slides without a lab

```bash
git clone --branch physical-camera-nids https://github.com/dodon7867-droid/medical-iot-lightweight-nids.git
cd medical-iot-lightweight-nids
python presentation/doctor.py --profile slides
python presentation/start_integration.py
```

Open `http://127.0.0.1:8883/`. The gateway binds to loopback. It does not expose a public website or install VMs. Static final results remain visible when the live services are absent; the monitor reports a connection failure rather than generating example traffic.

On a prepared WSL host, run the physical and virtual services in separate terminals. On Windows, use the provided presentation launcher for the gateway. Do not start a second owner on the same port.

## Physical-camera prerequisites

* WSL/Linux and Python 3; QEMU x86_64, `qemu-img`, `debugfs`, OpenSSH client, `socat`, a C compiler and the matching OpenWrt SDK.
* The team's approved `lab-v1` source images: `openwrt.img`, `admin.qcow2`, `remote.qcow2`. Original images are not edited. Viewer profiles are separate local raw copies.
* A supported authenticated RTSP/TCP camera. This prototype uses the existing YI RTSP path `/ch0_0.h264`; other paths require an explicit code/configuration adaptation.
* A local Python environment with the dashboard's declared dependencies, including PyAV and Pillow.
* The frozen traffic-model build and checked offload/extractor helpers. Follow [team-header integration](../deploy/integration/README.md), [physical profile](../deploy/physical-camera/README.md) and [authentication recovery](../deploy/auth/RECOVERY_GUIDE.md). Use an approved non-Run-B input matrix for ABI verification; do not reopen Run B to rebuild or tune a model.

For consistency with existing defaults, the prepared checkout is usually named `~/medical-iot-lightweight-nids-physical-camera` and local state lives in `~/nids-lab/physical-camera`. Pass documented path overrides when using a different layout. The SDK default is defined in the deployment scripts; a generic Linux compiler is not a substitute for the guest's musl toolchain.

Initial profile preparation, after the prerequisites and approved builds are available:

```bash
cd ~/medical-iot-lightweight-nids-physical-camera
read -r -p 'Camera IPv4: ' CAMERA_IP
export CAMERA_IP
python3 deploy/physical-camera/configure_credentials.py
bash deploy/physical-camera/up.sh router
bash deploy/physical-camera/apply.sh
bash deploy/physical-camera/start_viewers.sh
bash deploy/auth/install_gateway.sh --install-lab
python3 experiments/rtsp_auth_v5/install_native.py --apply
# Use the local environment containing av/Pillow:
~/nids-lab/model-study/venv/bin/python presentation/doctor.py --profile physical
bash deploy/integration/run_console.sh
```

Camera credentials are entered locally, not copied into a command URL. Keep the credential file, SSH keys, operator link, recovery code, VM disks and raw personal logs outside the checkout. Configuration does not change the camera password. Do not factory-reset or reflash a working camera for a Wi-Fi move.

For a subsequent network change, use `deploy/physical-camera/network_switch.py --camera-ip "$CAMERA_IP"` to check the real authentication challenge, then explicitly add `--apply`. The helper preserves previous per-IP profiles, waits for cold viewer startup, and attempts rollback on failure. Start the console and restore the operator session again after a migration.

## Virtual KIT prerequisites and launch

This is the separate disposable four-guest lab, not the physical profile. It needs the existing `openwrt.img` and `camera.qcow2`. The reviewed WBS16 response bundle is included with its source revision. Images, personal state and management keys are not bundled.

```bash
P=presentation/integrated-dashboard/presentation
STATE="$HOME/nids-lab/dashboard-integration"
python3 "$P/lab/dashboard_lab.py" up --state-dir "$STATE" --image-dir "$HOME/nids-lab/lab-v1"
# Start the local relay in a separate terminal:
python3 "$P/operator_relay.py" --ssh-config "$STATE/ssh-config" --port 8884
```

Raw live C verdict capture additionally requires the checked `flow_extractor`, `detector`, `gro_ctl` and offload helper from the approved response build. `lab/setup_live.py --help` lists the path overrides; `--state`, `--shared-repo`, `--physical-repo`, `--binary-dir` and `--offload-helper` must refer to actual reviewed local artifacts. Install this observer once per fresh owned snapshot. Do not repeatedly install into an already-running capture pipeline.

Saved scenarios re-infer previously recorded feature rows with the source-built detector; they retain original timestamps and are labeled replay. They do not become current firewall candidates. `/virtual-probe` generates only the two bounded fixed-target lab commands. The FTP connection probe sends no password attempts. HTTP receiver fixtures are not camera video. Raw traffic inference in this integration lab is observational; independent profile/connection policy remains separate.

## Address and port ownership

| Layer | Service | Role |
|---|---|---|
| Windows or local host | loopback 8883 | Slides, paper-style monitor and fixed upstream gateway |
| WSL | loopback 8765 | Physical authentication, video, audit and reviewed response |
| WSL | loopback 8884 | Separate virtual KIT relay |
| Physical guests | owned management/viewer ports | Normal/trial identities routed through OpenWrt |
| Camera | DHCP address on the current AP | Real RTSP target; discover and verify at each move |

Only the deliberately VM-routed trial path is governed by the physical OpenWrt firewall. Other Wi-Fi clients do not automatically pass through this laptop. An operational deployment must force the intended traffic through the enforcement point.

## Acceptance and presentation

Verify anonymous video denial, correct authentication, a fresh native-C `auth_model` event, explicit approval, normal-frame continuity, denial of a new blocked login, release and reauthentication. Raw traffic labels, count warnings, device-profile violations and authentication-model alerts are different evidence sources.

Review [the Korean team guide](TEAM_GUIDE_KO.md) and [presentation strategy](PRESENTATION_STRATEGY.md). Export the substantive HTML slides to English PDF or PowerPoint for submission. Live private camera frames are suppressed in print; slide six contains the service path and viewing instructions instead. Add a frozen video URL and test access from another account before submission. Localhost is not that video URL.

Do not modify main model headers, rerun the final Run B inputs, merge the physical branch into main, or represent functional tests as a field attack-accuracy estimate. A same-AP lab reproduction is not a school-site RF test or hospital deployment.
