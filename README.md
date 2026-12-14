# Medguard

Medguard is a lightweight network intrusion detection system for small hospitals and clinics.
It analyzes a copy of the traffic on an OpenWrt router and uses the router’s firewall to restrict access
when the device policy permits. Medical devices need no additional software.
We tested it on a virtual router with one processor core and 128 MiB of memory in a
[virtual clinic](deploy/lab/TOPOLOGY.md) with a patient monitor, a clinical server and a camera.

## Motivation

Small clinics may have little dedicated security support. Staff still need remote access to cameras
and maintenance services, and an unnecessary block could interrupt patient monitoring.
We chose the router because it can observe traffic between network segments without changing
device firmware. To fit the router's limited resources, we reduced the number of model inputs
and converted the trained models to C code.

## System architecture

In the proposed clinic network, the camera, clinical server and patient monitor each have their
own network zone. The OpenWrt firewall controls remote access and traffic between zones.

[![Clinic topology showing remote access, the OpenWrt router and its three detection methods, the device zones and the operator dashboard](docs/clinic-topology.svg)](docs/clinic-topology.svg)

- **Machine learning.** The [flow extractor](deploy/extractor/README.md) groups packets into **flows**,
  each describing one network conversation. All three trees use the same seven measurements, or
  **features**, from each flow. The first tree checks for service flooding and the second for
  server login guessing. The **attack stage** tree checks for reconnaissance, device password
  guessing, lateral movement and data exfiltration. An alert filter groups repeated warnings
  and suppresses isolated model predictions.
- **Additional rules.** The router counts repeated connections to login services and reports when
  an external client connects to a camera's management service.
- **Communication profile.** The router checks whether a new connection matches the clinic's usual
  communication patterns. A camera contacting a clinical server for the first time can trigger an
  alert even if the trees classify the flow as benign.

The same models check every device. The [response policy](deploy/response/lab_16_README.md)
uses the device's **tier** and evidence about the traffic source to decide how to respond.
Protected sources can trigger alerts but are exempt from blocking.

The dashboard reads the router's event log (`events.jsonl`). An operator can review an alert
and ask the response policy to block or unblock the source address.

| Tier | Example | Response |
| --- | --- | --- |
| 1 | Patient monitor | Alert staff and keep the device connected. |
| 2 | Clinical server | Temporarily block a source when evidence from multiple attack stages meets the policy criteria. |
| 3 | Clinic camera | Apply the same source checks. The router can also isolate a camera that initiates a connection outside its profile. |

## Datasets and experimental workflow

| Data | Source | How we used it |
| --- | --- | --- |
| [MedSec-25](data/README.md) | Public dataset of medical device traffic | Relabel flows, select features and train the initial models. |
| [Recording A](data/lab/README.md) | First recording from our [virtual clinic](deploy/lab/TOPOLOGY.md) | Retrain the models, choose alert settings and learn which connections to expect. |
| [Recording B](data/lab/README.md) | Separate recording from the same clinic | Keep all settings fixed and measure false alerts, detected attack sessions and detection delay. |

**Where to get the data**

- MedSec-25: https://www.kaggle.com/datasets/abdullah001234/medsec-25-iomt-cybersecurity-dataset (file hash and license in [`data/README.md`](data/README.md))
- Recordings A and B: [`data/lab/`](data/lab) in this repository

1. **Training** → [Clean and label flows](#preprocessing) → [Reduce 32 candidate features to seven](#feature-selection-by-backward-elimination) → Train three trees
2. **Lab evaluation** → [Retrain with recording A](#model-retraining) → [Fix the alert settings](#alert-filtering-and-communication-profile) → [Evaluate on recording B](#final-lab-evaluation)

## Source code

All source code is in this repository. The `main` branch holds the offline analysis, the router
flow extractor, the response policy and the virtual clinic. The live detector and the physical
camera demo are on their own branches.

| Part | Location | Branch |
| --- | --- | --- |
| Analysis, training and evaluation | [`src/`](src), [`run_all.sh`](run_all.sh), [`notebooks/`](notebooks) | `main` |
| Trained trees as C code | [`c/`](c) | `main` |
| Router flow extractor | [`deploy/extractor/`](deploy/extractor) | `main` |
| Response policy and firewall control | [`deploy/response/`](deploy/response) | `main` |
| Virtual clinic and traffic scenarios | [`deploy/lab/`](deploy/lab), [`deploy/scenario/`](deploy/scenario) | `main` |
| Live detector on the router and the pipeline from flow extractor to response | [`deploy/runtime/`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/codex/wbs9-response-integration/deploy/runtime), [`deploy/integration/`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/codex/wbs9-response-integration/deploy/integration) | [`codex/wbs9-response-integration`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/codex/wbs9-response-integration) |
| Physical camera demo and operator dashboard | [`deploy/physical-camera/`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids/deploy/physical-camera), [`deploy/dashboard/`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids/deploy/dashboard), [`presentation/`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids/presentation) | [`physical-camera-nids`](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids) |

## Run the analysis

You can [read the final results](#final-lab-evaluation) without downloading any data.
The commands below analyze saved traffic offline. To build the virtual network, see the
[lab setup](deploy/lab/README.md) and [router flow extractor](deploy/extractor/README.md).

### Set up the environment

Use Python 3.12 or newer, a C compiler, `make` and GNU `size`. On Windows, use Ubuntu 24.04 under WSL 2.
[Download MedSec-25](data/README.md) to `data/MedSec-25.csv`. Run the following commands from the repository root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

### Train on the public dataset

Use this command to reproduce the initial models using MedSec-25 alone.
For the retrained models and final evaluation, use the commands in the expandable section below.

**Both options overwrite the model headers in `c/models/` with the trees from that run.**

```bash
./run_all.sh
```

This selects features, trains the MedSec-25 models, exports and checks the C code, and generates
figures and logs in [results/](results/).

<details>
<summary>Reproduce the final evaluation with lab recordings A and B</summary>

In addition to MedSec-25, this run uses the two [flow files from our virtual clinic](data/lab/README.md),
`data/lab/runA_v2_flows.csv` and `data/lab/runB_v2_flows.csv`. The repository also includes the
[time logs](results/alerts/) that identify the attack periods, the [alert settings](configs/alert_config.json) and the
[communication profile](configs/profile_lab.json).

The first command runs the training pipeline and retrains the trees with recording A.
The second evaluates those trees and the saved settings on recording B.

```bash
LAB_A_FLOWS=data/lab/runA_v2_flows.csv ./run_all.sh
python3 src/s11_final_eval.py --flows data/lab/runB_v2_flows.csv \
  --timelog results/alerts/runB_v2_timelog_pcap.csv --run B --final
```

The evaluation writes the [final tables](results/final/), including the outcome of each attack session.

</details>

## Exploratory data analysis

[MedSec-25](data/README.md) contains **554,534 flows and 84 columns**. Each recording has one
label, even when routine traffic and attacks occur together. The seven figures show what we found
after cleaning and relabeling individual flows.

| Figure | Finding |
| --- | --- |
| [1. Background traffic](results/eda/eda1_relabel.png) | In the lateral movement capture, 11,193 of 12,239 flows (91.5%) were benign under the flow-level rules. |
| [2. Class balance](results/eda/eda2_classes.png) | Reconnaissance accounted for 391,612 flows. Server login guessing accounted for 346, a difference of about 1,132 to 1. |
| [3. Source activity](results/eda/eda3_windows.png) | For each flow, we counted distinct ports its source contacted in the last 60 seconds. The median was 21,370 for reconnaissance and 2 for benign traffic. |
| [4. Capture dates](results/eda/eda4_timeline.png) | The dataset authors recorded benign traffic in 2022 and the four attack scenarios in 2025. |
| [5. Services](results/eda/eda5_services.png) | Domain name lookups made up 76.7% of benign flows. None of the 43,203 benign flows used remote login ports 21, 22 or 23. |
| [6. Packet timing](results/eda/eda6_shape.png) | Every TCP flow in the two password-guessing classes had a minimum packet interval of zero. Only 2.8% of benign TCP flows did. |
| [7. Feature overlap](results/eda/eda7_corr.png) | Among the 32 candidates, 26 pairs had an absolute Spearman correlation of at least 0.90. None of those pairs survived together in the final seven. |

We relabeled individual flows to separate routine traffic from attacks in the same recording.
Because some attack types were rare, we [compared class weights](results/s02_detector_weights.log)
to adjust how much each class influenced training. We also added counts of recent activity and
tested whether we could remove overlapping features without losing detection performance.

## Preprocessing

The [preprocessing code](src/common.py) uses addresses and timestamps to reconstruct what happened
in each capture. It excludes those identifiers from the model inputs so the trees cannot rely on
the identities of particular lab machines or recording dates.

| Step | What we did and why | Result |
| --- | --- | --- |
| 1. Inspect the records | Set aside the flow identifier, addresses, ports, timestamp and label. | 77 numeric columns out of 84. |
| 2. Relabel each flow | To separate attacks from routine traffic in the same capture, check for known attack hosts, device–server transfers during exfiltration and internal connections involving the compromised device during lateral movement. Label unrelated traffic as benign. | After cleaning, **31,921 flows** from attack captures had benign labels. |
| 3. Measure recent activity | Remove 1,488 rows with protocol 0. To capture patterns across connections, count each source's flows over 10 and 60 seconds, plus distinct ports and destinations over 60 seconds. | 553,046 rows with four additional features. |
| 4. Clean the training data | Count activity before removing rows so the counts reflect what the router observed. Then exclude 385 background flows involving attack hosts and 370 other flows with negative timing or rate values. | **552,291 usable flows.** |
| 5. Split by time | Keep earlier observations for training and later ones for evaluation. Within each capture, label and attack-source group, use the first 56% for training, the next 14% for validation and the last 30% for testing. | 309,289 training, 77,320 validation and 165,682 test flows. |
| 6. Prepare the inputs | Remove 10 constants and two fields that could identify the test environment. From the remaining 65, keep 28 measurements the router can calculate from packet counts, lengths, timing and flags. Add the four activity counts. | **32 candidate features.** |
| 7. Split the original `Initial access` label | This label covered three behaviors. Use the known attack host and whether the server was involved to distinguish service flooding, server login guessing and device password guessing before training. | Six attack classes and one benign class. |

[Preprocessing counts](results/s10_retrain.log) · [Label distribution](results/eda/eda2_classes.csv)

## Model selection

We chose one decision tree per detection task so the router could evaluate all three using a
small set of shared inputs and simple comparisons in C. Two validation experiments illustrate the trade-offs.
The **false positive rate (FPR)** is the share of benign flows flagged as attacks.
**Attack recall** is the share of attack flows that the detector flags.

- **Random forests and single trees.** With 69 inputs, the [random forests](results/s03_feature_count.log)
  achieved a lower combined FPR (0.03%) than the single trees (0.17%) on MedSec-25 validation data.
  Each forest used 100 trees. We kept one tree per task to limit the work on the router and then
  tested how far we could reduce the input set.
- **Decision trees and logistic regression.** A separate [comparison notebook](notebooks/model_choice_lr_vs_dt.ipynb)
  tested both approaches on the same seven selected inputs. The largest difference was in the attack
  stage detector, where the best tree flagged 0.10% of benign validation flows and the best logistic
  regression model flagged 1.29%. The notebook explored alternative tree settings. The final evaluation
  used the [retraining script](src/s10_retrain.py) with a maximum depth of 10 and at least five flows per leaf.

## Feature selection by backward elimination

The router needs to supply every model input for every flow. We used **backward elimination** to
reduce the number of inputs while testing how each feature contributes alongside the others. The timing
of a single connection can be useful in combination with a source’s recent activity.

1. **Establish a baseline.** Train all three trees with the same 32 features, a maximum depth of 10 and at least five flows per leaf.
2. **Test one removal at a time.** Omit each remaining feature in turn, refit the trees and evaluate them on validation flows. For the combined FPR, count a benign flow once if any tree flags it.
3. **Protect attack recall.** Require the flood tree to retain its baseline recall. Allow the other two trees to lose at most 0.5 percentage points each. Among acceptable removals, choose the one with the lowest combined FPR.
4. **Choose the smallest qualifying set.** Search down to one feature. Among the sets that meet the recall limits, take the smallest within 0.05 percentage points of the lowest FPR. Rechecking the class weights gave the same choices.

Read the curve from right to left. Validation FPR fell from **0.43% with 32 features** to
**0.10% with seven**. Removing one more feature raised it to **0.18%**, outside the allowed margin
above the best rate of about 0.07%.

![Backward elimination curve](results/selection/backward_curve.png)

The [seven inputs](c/meta.json) describe packet rate, the two minimum packet intervals (overall
and forward), maximum packet length, the number of SYN flags, and the source’s flow and destination
port counts over the last minute.

<details>
<summary>Which inputs influenced each tree?</summary>

We used TreeSHAP on validation samples to inspect the original trees. The percentages below are
shares of mean absolute feature contributions.

| Tree | Most influential inputs |
| --- | --- |
| Service flooding | Flow count over the last minute (`w60_flows`, 85%). |
| Server login guessing | Minimum packet intervals overall (`Flow IAT Min`, 54%) and in the forward direction (`Fwd IAT Min`, 42%). |
| Attack stage | Forward minimum interval (36%), flow count over the last minute (18%) and packet rate (`Flow Pkts/s`, 15%). |

The other inputs were `Pkt Len Max`, `SYN Flag Cnt` and `w60_dports`. The server login tree relied
heavily on packet timing, which made testing with legitimate remote logins especially important.

</details>

[Elimination results](results/selection/backward_path_round1.csv) · [Feature contributions](results/shap/)

## Model retraining

MedSec-25 had no benign examples of remote login traffic on ports 21, 22 or 23. Our virtual
clinic included remote maintenance and routine video viewing. When we tested the initial trees
on normal traffic from **recording A**, video viewing alone accounted for 608 of 696 false positives.

1. **Split recording A by time.** Add the earliest 70% of each activity group to the MedSec-25
   training data. Reserve the rest for choosing how much weight to give the lab examples.
2. **Compare six weights.** Keep settings where each tree's MedSec-25 validation recall falls
   by at most one percentage point from its baseline. Among those, choose the setting that flags
   the fewest benign flows in the reserved part of recording A.
3. **Fit the final trees.** The best setting gave each lab flow 100 times the weight of a public
   flow of the same class. We refit the trees on the public training and validation splits plus
   the same training portion of recording A.

| Recording A validation set | Public data only | With lab training data |
| --- | ---: | ---: |
| Benign flows evaluated | 1,035 | 1,035 |
| Benign flows flagged by any tree | 696 | **2** |
| Combined false positive rate | 67.25% | **0.19%** |

This comparison measures how well the trees recognized routine clinic traffic during tuning.
The reserved portion of recording A contained no attack flows. On the separate **MedSec-25 test
split**, the combined FPR rose from **1.94% to 3.00%** after retraining.

[Weight comparison](results/retrain/k_grid.csv) · [Retraining log](results/s10_retrain.log)

## Alert filtering and communication profile

A tree flags an individual flow. Staff may receive a single alert for several related flows.
We used recording A to decide when to alert staff and which connections to expect.

- **Alert filter.** Two consecutive suspicious flows from the same source qualify for an alert. A benign verdict resets the count. Repeated alerts for the same source and behavior are grouped for one minute. [Filter evaluation](results/alerts/lab_A.log)
- **Communication profile.** The first 90 minutes of normal traffic revealed seven expected communication patterns. The profile checks who contacted whom, over which protocol and service. An unexpected connection can trigger an alert even when the trees classify it as benign. [Profile evaluation](results/profile/s09_profile_A.log)

## Model performance and size

**How well did each tree classify individual flows?** We scored the retrained trees on the
**MedSec-25 test split**. Each tree saw all benign flows and the attack types it was trained to
detect. F1 combines precision and recall. Macro F1 gives each class equal weight in the average.

| Tree | Nodes | Macro F1 | Attack recall | Benign FPR |
| --- | ---: | ---: | ---: | ---: |
| Service flooding | 105 | 0.992 | 100% | 2.22% |
| Server login guessing | 23 | 0.998 | 100% | 0.01% |
| Attack stage | 323 | 0.945 | 99.82% | 0.86% |

The three compiled trees totaled **3,843 bytes** of model code. We checked the C export by
comparing each tree's predictions with scikit-learn on 20,000 sampled flows.
The two implementations agreed on **60,000 of 60,000** predictions.

[Model scores](results/s10_retrain.log) · [C export checks](results/s06_export_c.log)

## Final lab evaluation

**Which attacks triggered alerts?** We evaluated the alert logic offline on **recording B**
after fixing the trees, filter and profile. The recording contains 4,240 benign flows and 15 attack
flows across four attack sessions. A **session** is one recorded attack episode. It counts once,
even if it contains several flows.

The public test scores individual flows. In the virtual clinic, a session counts as detected
when the alert system identifies it. For example, a tree flagged one of the three device password
guessing flows in recording B. That single flag did not meet the two-flow alert threshold.

| Configuration | False alerts in 2.21 hours | Sessions detected | Detected activity | Median delay |
| --- | ---: | ---: | --- | ---: |
| Trees alone | 20 | 2 of 4 | Device password guessing, lateral movement | 9.5 s |
| Trees with alert filtering | 4 | 0 of 4 | None | — |
| **Trees with filtering and the communication profile** | **4** | **2 of 4** | **Lateral movement, exfiltration** | **3.5 s** |

The trees flagged 129 benign flows. Grouping repeated notifications produced 20 false alerts.
Requiring two consecutive flags reduced that count to four but also suppressed the alerts for both
detected attacks. The profile picked up two sessions without adding false alerts. **Reconnaissance
and device password guessing went undetected in the final configuration.**

Median delay measures the time from the first flow to detection for the sessions caught.
The two medians cover different pairs of sessions.

In a separate replay of the response policy, **one benign flow triggered an incorrect block**.
The replay estimates what the router would have done with the recorded traffic.

[Configuration comparison](results/final/three_configs_B.csv) · [Flow counts by activity](results/final/stages_B.csv) · [Session outcomes](results/final/sessions_B.csv) · [Response replay](results/final/response_actions_profile_B.csv) · [Evaluation log](results/s11_final_eval_B.log)

## Limitations

- Recording B covers four attack sessions in one virtual network. More sites and longer recordings are needed to estimate performance in clinics.
- MedSec-25 contains only 122 server login guessing flows in the test split. Earlier experiments also used that split for tuning, which may make the public scores optimistic.
- Normal maintenance first appeared after 70 minutes in recording A. A shorter learning period would have caused the profile to flag routine work. Each site needs a profile that covers its regular activities.

## References

- Almobaideen et al., [MedSec-25: Creating an IoMT Dataset for a Healthcare IoT Environment](https://doi.org/10.1109/BCCA66705.2025.11229535), BCCA 2025.
- Y. Liang, [Feature selection](https://pages.cs.wisc.edu/~yliang/cs760_fall18/slides/lecture25-feature-selection.pdf), CS760, lecture 25. Course lecture 7 covers forward selection and backward elimination.
- S. M. Lundberg and S.-I. Lee, *A Unified Approach to Interpreting Model Predictions*, NeurIPS 2017. Lundberg et al., *From local explanations to global understanding with explainable AI for trees*, Nature Machine Intelligence, 2020.
- [emlearn](https://github.com/emlearn/emlearn) for exporting the trees to C.
- [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) for network flow measurements.
- [RFC 8520](https://www.rfc-editor.org/rfc/rfc8520) for the concept of a device communication profile.
