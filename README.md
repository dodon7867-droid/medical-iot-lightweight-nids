# Lightweight NIDS with Tiered Automated Response for Medical IoT

## Unified presentation and demonstration

Start with [the Korean team guide](docs/TEAM_GUIDE_KO.md), [reproduction instructions](docs/REPRODUCTION.md), [the five-minute strategy](docs/PRESENTATION_STRATEGY.md), and [architecture and decision flow](docs/ARCHITECTURE.md).

The team's paper-style eight-slide deck now embeds a real physical-camera monitor. Authentication-model alerts, count rules, raw flow verdicts and saved replay remain distinct. An operator reviews a fresh qualified model alert before a bounded trial-IP block; the normal viewer stays protected. The physical profile and separate virtual KIT retain their own state and response policies.

For slides only, run `python presentation/doctor.py --profile slides` and `python presentation/start_integration.py`, then open `http://127.0.0.1:8883/`. Live operation needs the approved images, local dependencies, SDK builds and camera setup in the reproduction guide. Private camera footage and credentials are not included. Final English PDF/video publication and the school-site rehearsal remain team tasks.


Physical-camera prototype update (2026-12-05, dedicated branch): [current model/rule evidence](docs/MODEL_EVIDENCE.md), [VM/acceptance results](deploy/integration/results/v5/), [school hotspot guide](docs/SCHOOL_REPRO_GUIDE.md), [English HTML/PDF presentation](docs/final-presentation/README.md). Authentication count-rule warnings are explicitly separate from trained Flow ML; independent camera-attack and school-field qualification remain open.

## WBS 2.1 integration on this branch

Physical-camera changes remain on **physical-camera-nids**; no changes are pushed to main and no PR is merged into main by this task.
The team integration uses the frozen **main K=100 headers** through [deploy/integration](deploy/integration/README.md).
The 18-candidate/v3 study below is a separate experiment, not the team's final-model replacement.
See [WBS roles and contracts](docs/WBS_ALIGNMENT.md) and the executed [results notebook](notebooks/results_overview.ipynb).
Operational video/HITL tests passed; the capture session had packet loss and is not qualified as lossless capture.
The supplied response/profile ZIP still needs final filtering and physical-device mapping before automatic response installation.

## Physical-camera prototype on this branch

`physical-camera-nids` now includes a [local operator console](deploy/dashboard/README.md)
with two **real decoded camera streams**, native OpenWrt flow inference, and explicit human approval
for a receiver-specific TCP 554 block/unblock with a 5–600 second kernel timeout.
T1/admin targets cannot be blocked through this console. Predictions never apply firewall actions automatically.

The [18-candidate model study](experiments/model_selection/REPORT.md) selected a 7-input hybrid
(ExtraTrees Flood, DT10 Guess, DT10 Stage), after a real-camera diagnostic rejected v2's Guess head. Its public-test union benign FPR
was 84/12,958 (0.648%), compared with the original baseline's reported 1.94%.
That public test was already exposed and the development protocol changed after a failed first candidate;
this is **not independent attack validation**. Real benign camera traffic still produces some raw flags.
Client-edge ingress plus camera-origin post-NAT egress restores complete camera flows; earlier ingress-only observations are superseded.
[Integration evidence and limitations](deploy/dashboard/VALIDATION.md) distinguish model scores,
actual video continuity, capture drops and manually approved response tests.

The sections below retain the original main baseline and tier-response design. The new prototype uses
`deploy/runtime/models/`; the existing `c/models/` remains the original fallback.

A network intrusion detection system small enough to run on a clinic's router
(OpenWrt, 1 vCPU, 128 MB RAM). Three small decision trees, named by behavior, check every flow
(about 3.7 KB of C code in total); the device tier only decides the response.

- **Problem:** CCTV and IP cameras in small clinics leak video because of weak or default passwords.
  Small clinics have no security staff and cannot install agents on medical devices.
- **Approach:** passive flow-based detection on the router, plus automated response through the
  router firewall (nftables). The response depends on the device tier, because blocking a
  life-support device is more dangerous than the attack itself.
- **Data:** [MedSec-25](data/README.md), relabeled at flow level.

## Detection by behavior, response by device tier

Detection does not depend on the device. Every flow goes through the same three trees:

| Detector (code name) | Behavior | MedSec-25 labels it learns |
|---|---|---|
| `flood` | Service flood | MQTT attack |
| `guess` | Login guessing | Server SSH guess |
| `stage` | Attack stages | Reconnaissance, Device PW guess, Lateral movement, Exfiltration |

In MedSec-25 each behavior happened to hit one kind of device (the flood hit the MQTT broker, SSH
guessing hit one server), which is why the labels look device-specific; the trees are not. Password
guessing is also checked by a count rule on the router (same source → same device's login port,
about 10 per minute), and the model's guessing verdict only raises an alert (see SHAP below).

The device tier is a table the clinic fills in by IP. It decides only what happens after a detection:

| Tier | Devices | Response |
|---|---|---|
| 1 | Life-support / patient monitoring | Alert only, never auto-block |
| 2 | Clinical support servers | Alert; block external sources only when confident |
| 3 | CCTV / IP cameras | Auto-block external sources; quarantine a camera that spreads inside |

So the same login guessing is blocked when it targets a camera and only alerted when it targets
a patient monitor. The presentation demo covers the CCTV scenario.

## Repository layout

```
src/common.py               data pipeline shared by every stage (relabel, windows, split)
src/s01_baselines.py        rule vs Random Forest vs tree, 5 classes; capture-trace check
src/s02_detector_weights.py one tree per detector; cost weights; probability thresholds
src/s03_feature_count.py    many features vs few: Random Forest and tree on 69 features vs tree on 32 candidates
src/s04_backward_elimination.py  backward elimination 32 → 1 scored on all three detectors, weight re-check, curve
src/s05_final_models.py     SHAP check (validation), refit, scores the test split once, saves the trees
src/s06_export_c.py         export trees to C (emlearn, float)
src/s07_eda.py              EDA figures (PNG + the plotted numbers as CSV) into results/eda/
src/s08_alert_filters.py    WBS 7: fewer false alerts at the alert stage (allowlist, streak, grouping)
src/s10_retrain.py          WBS 13: retrain the trees with lab recording A mixed in (final trees for the router)
src/s11_final_eval.py       WBS 13: final evaluation on recording B, once (trees / + filters / + profile)
src/alerts.py               the three alert filters and their scoring (used by s08)
src/s09_profile.py          WBS 14: communication profile (who talks to whom) learned from lab recording A
src/lab.py                  lab recordings (CICFlowMeter CSVs + time log) -> labelled flows (WBS 7, 10)
configs/allowlist_*.json    allowlists written from device roles (MedSec-25, lab)
configs/profile_lab.json    the learned communication profile, read by the router side (WBS 14)
c/                          C check harness (agreement, latency, code size) and exported trees
results/                    logs of our run; results/selection/ (elimination path + curve), results/shap/
data/README.md              where to download the dataset
run_all.sh                  runs everything in order
```

## How to run

Requires Python 3.12 or newer (the pinned numpy 2.5 does not install on older versions),
a C compiler and `make`. On Windows, use WSL2 with Ubuntu 24.04.

```bash
pip install -r requirements.txt
# download MedSec-25.csv into data/ (see data/README.md)
./run_all.sh            # about 25 minutes on a 2-core laptop (stage 4 alone about 10); logs go to results/
```

Each stage can also run alone, e.g. `python3 src/s05_final_models.py data/MedSec-25.csv`.
Stage 5 needs stage 4's `outputs/selection.json`, stage 6 needs stage 5's output, and `make -C c check size` needs a C compiler.
`python3 src/s04_backward_elimination.py data/MedSec-25.csv --plot-only` redraws the curve without searching again.
On Python 3.12, emlearn needs `setuptools` (it imports `distutils`); it is in `requirements.txt`.
Keep the clone inside the WSL home folder, not under `/mnt/c`: Windows file times confuse `make`
(if you see clock-skew warnings, run `make -B -C c check size`).

## EDA figures

`python3 src/s07_eda.py data/MedSec-25.csv` draws seven figures into `results/eda/`, each with a CSV of the plotted numbers:

| File | Used for | What it shows |
|---|---|---|
| `eda1_relabel` | preprocessing | share of benign flows inside each attack capture (lateral movement capture: 91.5%) → we relabel per flow |
| `eda2_classes` | preprocessing | flows per label after relabel, log axis (largest/smallest = 1,132×) → class weights |
| `eda4_timeline` | preprocessing | flows per minute in each capture, train (first 56%) / validation (next 14%) / test (last 30%); the benign capture is from 2022, the attack captures from 2025 → chronological split inside each capture |
| `eda3_windows` | feature selection | `w60_dports` and `w10_flows` by label (box 25–75%, whiskers 5–95%, log axis): reconnaissance and the MQTT service attack stand far from benign; password guessing and lateral movement overlap with it → two source time-window features added |
| `eda7_corr` | feature selection | Spearman \|rho\| among the 32 candidate features (same 100k training sample as stage 4); 26 candidate pairs have \|rho\| >= 0.9, and backward elimination kept no such pair together (final 7: max 0.86), because removing one twin costs nothing on the validation split |
| `eda5_services` | notable trait | destination service mix per label (row %): benign is 77% DNS and has no remote-login (21/22/23) flow at all → false alarms on normal remote logins are measured in the lab network |
| `eda6_shape` | notable trait | two per-flow CICFlowMeter features by label: share of TCP flows with `Flow IAT Min` = 0 (100% for both password-guessing labels, 2.8% for benign) and `Flow Duration` (benign median 2.0 s, attacks mostly much shorter) |

## Preprocessing

MedSec-25 labels each **capture** (every flow in an attack capture gets the attack label, including
normal background traffic). We relabel each **flow**:

1. Non-benign capture and the flow touches an attacker host → keep the capture label
   (attacker background traffic such as DNS, DHCP, mDNS is removed).
2. Exfiltration capture and the flow is device ↔ server → Exfiltration.
3. Lateral-movement capture and the flow is pivot device ↔ other internal host → Lateral movement.
4. Everything else → Benign.

Then: drop Protocol 0 flows, add four causal source time-window features
(`w10_flows`, `w60_flows`, `w60_dports`, `w60_dsts`), drop flows with negative time values
from training and evaluation, remove identifiers (IPs, ports, flow ID, timestamp), constants and
identity columns (`Protocol`, `Init Bwd Win Byts`), and split chronologically 56/14/30
(train / validation / test) inside each (capture × label × attack source). Everything before the split
is either a fixed rule or computed from the past only (the windows), so the split can come after it;
everything chosen by looking at scores comes after the split. Weights and the feature
set are chosen on the validation split (weights in stage 2, features in stage 4); the test split is scored once, at the end of stage 5. "Initial access" is split by target into
MQTT attack, Server SSH guess and Device PW guess.

## Feature selection: backward elimination (validation split)

Our course (lecture 7) treats feature selection as a search: a state is a feature set, an operator adds or
removes one feature, and the score is the tuning-set accuracy of a fixed learning method. We use
**backward elimination** because it keeps features that only help together with others (lecture p. 24);
our candidates combine what a source did in the last minute (windows) with the shape of one connection
(flow), so such pairs are likely.

- Learning method: the three detector trees (depth 10, at least 5 flows per leaf) with the weights chosen in
  stage 2 on all 32 candidates, the start state of the search.
- Score: refit the flood, guess and stage trees on the train split without one feature, score them on the
  validation split. The three trees share one feature vector, because the router computes it once per flow.
- Acceptable set: against the 32-feature start, flood recall does not drop; guess and stage recall drop by at most 0.5 %p.
- Each step removes the feature whose acceptable removal gives the lowest benign false positive rate of
  the three trees together (a benign flow counts once if any tree flags it). The path runs down to one
  feature to draw the curve.
- Final set: the smallest acceptable set within 0.05 %p of the lowest acceptable FPR. The weights are then
  checked again with the final features (stage 2 rule); they did not change, so one round was enough.

![Backward elimination curve](results/selection/backward_curve.png)

Result: **7 features**: `Flow Pkts/s`, `Flow IAT Min`, `Fwd IAT Min`, `Pkt Len Max`, `SYN Flag Cnt`,
`w60_flows`, `w60_dports`. The validation FPR of the three trees together fell from 0.43% (32 features)
to 0.10%. The first features removed were `Flow Duration`, `Flow IAT Mean` and `Flow IAT Max`:
`Flow Duration` was the top feature of a tree importance ranking, yet removing it helped most on held-out
data. Full path: `results/selection/backward_path_round1.csv`.

SHAP check (TreeSHAP on validation flows, trees fit on the train split; diagnostic only, it does not
change the selection, because stage 4 already tried removing every feature). Share of mean |SHAP|
(`results/shap/`):

- flood: `w60_flows` 85%, i.e. how many flows the source opened in the last minute.
- guess: `Flow IAT Min` 54% + `Fwd IAT Min` 42%, the zero-interval shortcut seen in
  EDA figure 6. MedSec-25 cannot show whether real logins look the same, so password guessing is handled
  by a count rule on the router, and the lab recordings test the model.
- stage: `Fwd IAT Min` 36%, `w60_flows` 18%, `Flow Pkts/s` 15%; on device password guessing flows the
  two IAT-min features carry 60%.

## Results (test split, scored once)

Refit on train + validation with the 7 features and weights flood balanced, guess balanced, stage benign ×10
(`results/s05_final_models.log`):

| Detector | Nodes | Macro-F1 | Attack recall | Benign FPR |
|---|---|---|---|---|
| flood | 105 | 0.995 | 100% | 1.40% |
| guess | 21 | 0.998 | 100% | 0.01% |
| stage | 293 | 0.957 | 99.78% | 0.59% |

stage per-class F1: reconnaissance 0.998, device password guessing 0.998, exfiltration 0.986, lateral movement 0.819.

All three trees on every flow (as on the router): benign FPR 1.94%, 11 false alerts over about 2.4 hours
of benign test traffic (without the guess tree: the same). 172 of the 252 false positive flows are one host's DNS burst
(192.168.1.107 → port 53) late in the reconnaissance capture, which the validation split does not contain.
Without it the FPR is 0.78% (80 of 10,297 flows), well above the 0.10% seen on the validation split:
the validation split has only 6,049 benign flows and backward elimination compares 528 feature sets on
it, so the search partly fits its noise. We report the test as is and do not re-tune on it; false alerts
go to the false-alarm reduction step (WBS 7), and WBS 10 adds lab recording A to the validation data.
C export: all 60,000 sample predictions (20,000 × 3 trees) match scikit-learn; code size 3,667 bytes
(904 + 448 + 2,315). These are the stage 5 trees (MedSec-25 only). The trees in `c/models/` are now the
stage 10 ones (WBS 13 below, 3,843 bytes; see `results/s06_export_c.log`).
emlearn writes each split as `x < threshold` while scikit-learn uses `x <= threshold`; many of our thresholds are whole numbers (flow counts), so `s06_export_c.py` rewrites the comparison to `<=`.

Many vs few features (validation split, benign FPR when the three detector trees run on every flow;
`results/s03` and `s04` logs):

| Feature set | Union FPR |
|---|---|
| Random Forest, all 65 + 4 | 0.03% |
| Tree, all 65 + 4 | 0.17% |
| Tree, 32 candidates (start of backward elimination) | 0.43% |
| **Tree, 7 by backward elimination (final; chosen on this split, so optimistic)** | **0.10%** |

## False alerts at the alert stage (WBS 7)

The trees judge single flows; the operator gets alerts. `src/alerts.py` turns flagged flows into alerts with
three filters, none of which touches the model or the split:

1. **allowlist** (`configs/allowlist_*.json`): internal services written down by device role before looking at
   any false positives, e.g. sensors → MQTT broker. Kept narrow on purpose: no DNS (tunnelling), nothing from
   outside, no login ports. A listed flow is never alerted.
2. **streak k**: a flagged flow counts only as the k-th (or later) flagged flow in a row from its source;
   a benign verdict from that source resets the streak.
3. **group N, M**: one alert when a source has at least M counted flows of one behavior within N minutes,
   then N minutes quiet for that source and behavior (a new behavior alerts at once).

`s08_alert_filters.py` tries 160 settings (N 1–30 min, M 1–10, k 1–5, allowlist off/on) and picks one with a
rule fixed in advance: catch every attack session that no filtering catches, each at most 60 s later; then the
fewest false alerts, the smallest worst-case delay, the fewest filters.

**Where the settings are chosen.** With the stage 5 trees the MedSec-25 validation split has 6 false alerts
without filtering and 0 with almost any filter, so it cannot rank the filters. The settings are chosen on the
last 30% of lab recording A (WBS 6), and recording B and the MedSec-25 test split are never used to choose.

```bash
python3 src/s08_alert_filters.py medsec data/MedSec-25.csv          # attack side on validation + code check
python3 src/s08_alert_filters.py lab --flows <run_A CSV folder> --timelog <timelog.csv> --run A
# -> results/alerts/grid_lab_A_tail30.csv, outputs/alert_config.json (settings for the response module, WBS 8)
```

MedSec-25 validation (`results/s08_alert_filters.log`): no filtering gives 6 false alerts in 1.0 benign hour
and catches all 8 attack sessions; streak k = 2 alone removes all 6 and still catches all 8 (worst delay 33 s).
The current rule (N = 10, M = 3 per source and behavior) also removes them but misses a 5-flow exfiltration
session. The code check reproduces stage 5's test count (11 alerts with N = 10, M = 3 per source).

`lab.py` reads one recording: flow CSVs named after the zone pcap (the WBS 3 extractor's output in
`deploy/extractor`, preferred, or Java CICFlowMeter's) (`admin`, `wan`, `cctv`, `clinic`,
`monitor`), keeps each flow from the zone it started in, computes the same source windows, labels flows from the
time log (stage rows: time span ± 2 s and both ends; normal rows give the memo), and splits each (label, memo)
70/30 in time order.

## Retraining with lab recording A (WBS 13)

MedSec-25 has no benign remote login, and the stage 5 trees flag most benign flows of our virtual clinic
(859 of the 1,035 benign flows in the last 30% of recording A v2, mostly the admin PC pulling the camera video
every 5 s). `s10_retrain.py` adds recording A v2 to training: its first 70% (per label and memo, in time
order) with a sample weight of K times the MedSec-25 class weight; the last 30% only chooses. K is chosen by
a rule fixed before the run (printed first in the log): candidates 0, 1, 3, 10, 30, 100; keep every K whose
MedSec-25 validation recall stays within 1 point of K = 0 for each tree; among them the fewest benign flows of
A's last 30% flagged by any tree; ties → the smaller K. Features, their order, the tree settings and the class
order stay those of stage 5, so the C interface does not change. Recording B is never read (final test).

```bash
python3 src/s10_retrain.py data/MedSec-25.csv --flows <runA_v2_flows.csv> --timelog results/alerts/runA_v2_timelog_pcap.csv
python3 src/s06_export_c.py && make -C c check size
mkdir -p /tmp/runA && cp <runA_v2_flows.csv> /tmp/runA/all.csv      # lab.py reads a folder with all.csv
python3 src/s08_alert_filters.py lab --flows /tmp/runA --timelog results/alerts/runA_v2_timelog_pcap.csv --run A --recall-on all
cp outputs/alert_config.json configs/alert_config.json
```

Choosing (`results/s10_retrain.log`, `results/retrain/k_grid.csv`; trees fit on the train split + A's first 70%):

| K | MedSec-25 validation recall (flood / guess / stage) | A last 30%: benign flows flagged |
|---|---|---|
| 0 | 1.000 / 1.000 / 0.9998 | 696 of 1,035 |
| 1 | 1.000 / 1.000 / 0.9995 | 6 |
| 3 | 1.000 / 1.000 / 0.9997 | 3 |
| 10 | 1.000 / 1.000 / 0.9993 | 4 |
| 30 | 1.000 / 1.000 / 0.9991 | 3 |
| **100 (chosen)** | 1.000 / 1.000 / 0.9991 | **2** |

Final trees (train + validation + A's first 70%, K = 100): nodes 105 / 23 / 323. On A's last 30% they flag
2 of 1,035 benign flows (both from the admin PC). C: 60,000 of 60,000 sample predictions match, 3,843 bytes
(931 + 448 + 2,464). Re-chosen alert settings (same command as WBS 7): group 1 min, M = 1, streak k = 2,
no allowlist; 0 false alerts in 1.06 benign hours.

What the rule could not see, found after the choice:
- Recording A has 10 attack flows, too few to split, so all of them are in the first 70% and the rule could not
  check attack recall on the lab. With any K > 0 the trees no longer flag A's three reconnaissance flows
  (connections from outside to the camera's open ports 21, 23 and 80, which look like the vendor's benign
  logins); the stage 5 trees flagged them while flagging 83% of benign flows. Password guessing and lateral
  movement: 2 of 2 flows each, exfiltration 1 of 3 (training flows, so optimistic). The alert settings catch
  3 of 4 attack sessions, all but reconnaissance.
- MedSec-25 test (chooses nothing): all three trees on every flow, benign FPR 1.94% → 3.00% and false alerts
  11 → 14 over about 2.4 hours; stage tree lateral movement F1 0.819 → 0.759.

Recording B (WBS 13 final evaluation) is the clean test of both.

**Final evaluation (once, after WBS 16).** `s11_final_eval.py` reads only what is already fixed (the final trees,
`configs/alert_config.json`, `configs/profile_lab.json`) and compares three configurations on recording B:
trees alone (no alert filter), + alert filters, + communication profile (one alert per pair per 10 minutes, as
on the router). It reports false alerts per day, attack sessions caught with the delay, and attack flows per
stage. The stage accumulation (WBS 16) changes the response (alert, block, quarantine), not what is alerted:
once its rules are fixed, its response levels (e.g. benign sources blocked) are added to this script before the
one run on recording B. Recording B is read only with `--final`; on recording A the script runs as a code check.

```bash
python3 src/s11_final_eval.py --flows <runA_v2_flows.csv> --timelog results/alerts/runA_v2_timelog_pcap.csv --run A   # code check
python3 src/s11_final_eval.py --flows <runB_v2_flows.csv> --timelog results/alerts/runB_v2_timelog_pcap.csv --run B --final
# -> results/final/three_configs_B.csv, sessions_B.csv, stages_B.csv
```

## Communication profile (WBS 14)

A medical device talks to a fixed set of peers. `s09_profile.py` learns that set from the start of lab
recording A and flags any flow whose (initiator, responder, protocol, service port) is not in it: the idea of
MUD (RFC 8520), learned instead of declared by the vendor. Outside addresses count as one wildcard, because
outside clients change address. FTP data connections are left out; the kit router has no FTP conntrack helper,
so its side lets them pass by a similar rule. The learning length is fixed by a rule: the shortest of 10, 30, 60 and 90 minutes after which no
benign flow of the recording falls outside. Recording B is never learned on (`--check-run B` only with
`--final`, for the final evaluation, WBS 13).

```bash
python3 src/s09_profile.py --flows <runA_v2_flows.csv> --timelog results/alerts/runA_v2_timelog_pcap.csv \
    --run A --model outputs/detectors_k7.pkl | tee results/profile/s09_profile_A.log
cp outputs/profile_A.json configs/profile_lab.json      # what the router side reads
```

Results (`results/profile/s09_profile_A.log`): 60 minutes are too short, because the vendor's FTP and Telnet
maintenance first appears at 70.6 min (92 benign flows outside). 90 minutes give 7 keys and no benign flow
outside, on the rest of recording A v2 (740 flows) and on the whole first recording A of 12/1 (41,605 flows).
The profile flags the lateral (camera → server SSH) and exfiltration (camera → outside port 9000) stages; it
cannot see reconnaissance or password guessing, which use the camera's exposed services. Next to the trees'
flow verdicts (before the alert stage): on recording A v2 the trees already flag a flow of every attack session
and the profile adds one exfiltration flow; on the 12/1 recording the trees miss the lateral session and the
profile catches it. On neither recording does the profile add a benign flow to the trees' verdicts.

On the router, `deploy/response/profile_setup.uc` loads the profile (`/opt/nids-response/profile.json`, a copy
of `configs/profile_lab.json`) into nftables sets, and `profile.uc` reports each new connection that the firewall
let through and the profile does not list to the response module, which records it in `events.jsonl` as
`Off-profile` (alert only). Admin → camera Telnet never appeared in either recording, so it is not in the profile.

## Known limitations

- MedSec-25 has no benign SSH, FTP or Telnet traffic, so false positives on legitimate remote
  administration are not measured here; we test them in our own lab.
- Password-guess detection leans on the zero-interval shortcut (SHAP above); the router uses a count
  rule for password guessing, and the model's guess verdict only raises an alert.
- MedSec-25 has no DoS/DDoS traffic.
- The guess tree's test set has only 122 attack flows (validation 77), so its scores may be optimistic.
- Each behavior hit one kind of device in MedSec-25, so whether a tree catches the same behavior on another
  device (for example login guessing against the patient monitor) is tested only in our lab.
- The validation split (14%) has 6,049 benign flows: settings chosen on it look better than they are
  (validation 0.10% vs test 0.78% without the DNS burst), and it can miss rare benign events such as the DNS burst.
- Earlier versions of this pipeline also scored the MedSec-25 test split (the first version chose its
  settings on it), so treat MedSec-25 test numbers as slightly optimistic. Lab recording B is the untouched test.
- False alerts are still far above our target of one per day.
- The router deployment (flow extraction on OpenWrt and nftables blocking) is in progress.
- The communication profile was learned and checked on recordings of one lab with the same benign traffic
  scripts. A clinic needs a learning period that covers every normal task at least once (a vendor's
  maintenance visit, for example), or the vendor's declared profile.

## References

- Dataset: Almobaideen et al., "MedSec-25: Creating an IoMT Dataset for a Healthcare IoT Environment," BCCA 2025, doi:10.1109/BCCA66705.2025.11229535
- Feature selection as a search (forward selection, backward elimination): course lecture 7, after Y. Liang, CS760 lecture 25, https://pages.cs.wisc.edu/~yliang/cs760_fall18/slides/lecture25-feature-selection.pdf
- SHAP: S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," NeurIPS 2017; TreeSHAP: Lundberg et al., Nature Machine Intelligence 2, 2020
- emlearn: https://github.com/emlearn/emlearn
- CICFlowMeter: https://github.com/ahlashkari/CICFlowMeter

## 실제 IP 카메라 실험

실제 카메라용 독립 실행 프로필과 검증 방법은 [deploy/physical-camera/README.md](deploy/physical-camera/README.md), 1차 검증 결과는 [VALIDATION.md](deploy/physical-camera/VALIDATION.md)를 참조한다.

WBS9/11 update (2026-12-07): [branch comparison, actual KIT integration and management-port audit](docs/WBS_BRANCH_COMPARISON_20261207.md).
