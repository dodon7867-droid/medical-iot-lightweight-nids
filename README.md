# Medguard

Medguard is a lightweight network intrusion detection system for small hospitals and clinics.
It analyzes a copy of the traffic on an OpenWrt router and uses the router’s firewall to restrict access
when the device policy permits. Medical devices need no additional software.
We tested it on a virtual router with one processor core and 128 MiB of memory in a
[virtual clinic](deploy/lab/TOPOLOGY.md) with a patient monitor, a clinical server and a camera.

Three decision trees share **seven inputs**. In the [final lab evaluation](#final-lab-evaluation),
the system detected **two of four attack sessions** and raised **four false alerts** in 2.21 hours.

## How it works

The router groups packets into **flows**, each describing a network conversation. It computes the
features once per flow and runs all three trees. One checks for service flooding, one for server
login guessing, and one for reconnaissance, device password guessing, lateral movement and data
exfiltration. The router also counts repeated login connections and checks for unexpected communication.

The clinic assigns each device a tier. The [response policy](deploy/response/lab_16_README.md)
uses that tier and the evidence collected from each source to decide what action to take.

| Tier | Example | Response |
| --- | --- | --- |
| 1 | Patient monitor | Alert staff and keep the device connected. |
| 2 | Clinical server | Temporarily block an unprotected source when the evidence meets the policy criteria across multiple attack stages. |
| 3 | Clinic camera | Apply the same source checks. The router can also isolate a camera that initiates an unexpected connection. |

## Run the analysis

Use Python 3.12 or newer, a C compiler, `make` and GNU `size`. On Windows, use Ubuntu 24.04 under WSL 2.
From the repository root, [download MedSec-25](data/README.md) into `data/MedSec-25.csv` and set up the environment.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

### Public dataset

```bash
./run_all.sh
```

This selects features, trains the MedSec-25 models, exports and checks the C code, and generates
figures and logs in [results/](results/). Each run replaces the model headers in `c/models/` with the
trees trained in that run.

<details>
<summary>Reproduce the final evaluation with lab recordings A and B</summary>

The two flow files are available separately from the project team. Save them as
`data/lab/runA_v2_flows.csv` and `data/lab/runB_v2_flows.csv`. The repository includes the
[time logs](results/alerts/), [alert settings](configs/alert_config.json) and
[communication profile](configs/profile_lab.json).

Use recording A to retrain the trees. Then evaluate the fixed configuration on recording B.

```bash
LAB_A_FLOWS=data/lab/runA_v2_flows.csv ./run_all.sh
python3 src/s11_final_eval.py --flows data/lab/runB_v2_flows.csv \
  --timelog results/alerts/runB_v2_timelog_pcap.csv --run B --final
```

The [final tables](results/final/) can also be read directly. For the virtual network, see the
[lab setup](deploy/lab/README.md) and [router flow extractor](deploy/extractor/README.md).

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
| [4. Capture dates](results/eda/eda4_timeline.png) | The benign capture dates from 2022. The four attack captures date from 2025. |
| [5. Services](results/eda/eda5_services.png) | Domain name lookups made up 76.7% of benign flows. None of the 43,203 benign flows used remote login ports 21, 22 or 23. |
| [6. Packet timing](results/eda/eda6_shape.png) | Every TCP flow in the two password-guessing classes had a minimum packet interval of zero. Only 2.8% of benign TCP flows did. |
| [7. Feature overlap](results/eda/eda7_corr.png) | Among the 32 candidates, 26 pairs had an absolute Spearman correlation of at least 0.90. None of those pairs survived together in the final seven. |

## Preprocessing

The [preprocessing code](src/common.py) uses addresses and timestamps to reconstruct what happened
in each capture. It excludes those identifiers from the model inputs.

| Step | Method | Result |
| --- | --- | --- |
| 1. Inspect the records | Set aside the flow identifier, addresses, ports, timestamp and label. | 77 numeric columns out of 84. |
| 2. Relabel each flow | Match the endpoints to known attack hosts, device–server transfers during exfiltration and internal connections involving the compromised device during lateral movement. Mark unrelated traffic as benign. | After cleaning, **31,921 flows** from attack captures had benign labels. |
| 3. Measure recent activity | Remove 1,488 rows with protocol 0. For each source, count flows over 10 and 60 seconds, plus distinct ports and destinations over 60 seconds. | 553,046 rows with four additional features. |
| 4. Clean the training data | After counting activity, exclude 385 background flows involving attack hosts and 370 other flows with negative timing or rate values. | **552,291 usable flows.** |
| 5. Split by time | Within each capture, label and attack-source group, use the first 56% for training, the next 14% for validation and the last 30% for testing. | 309,289 training, 77,320 validation and 165,682 test flows. |
| 6. Prepare the inputs | Remove 10 constants and two fields that could identify the test environment. Select 28 lightweight measurements from the remaining 65 and add the four activity counts. | **32 candidate features.** |
| 7. Separate initial access behaviors | Use the source and target to distinguish service flooding, server login guessing and device password guessing. | Six attack classes and one benign class. |

[Preprocessing counts](results/s10_retrain.log) · [Label distribution](results/eda/eda2_classes.csv)

## Feature selection by backward elimination

The router has to compute every input for every flow. We used **backward elimination** to reduce
that work while testing how each feature contributes alongside the others. For example, the timing
of a single connection can be useful in combination with a source’s recent activity.

1. **Establish a baseline.** Train all three trees with the same 32 features, a maximum depth of 10 and at least five flows per leaf.
2. **Test one removal at a time.** Omit each remaining feature in turn, refit the trees and evaluate them on validation flows. Count a benign flow once if any tree flags it. The share of benign flows flagged is the false positive rate (FPR).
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

[Elimination results](results/selection/backward_path_round1.csv) · [Model comparison](notebooks/model_choice_lr_vs_dt.ipynb) · [Feature contributions](results/shap/)

## Adapting the model to the clinic

**Recording A** includes routine video viewing and remote maintenance. We added the earliest
70% of each activity group to the MedSec-25 training data. We compared six weights for the lab
examples and required each tree to stay within one percentage point of its baseline validation
recall. The selected weight (100 times the weight of a same-class public example) yielded
**2 false positives among 1,035 benign validation flows** from recording A. After retraining,
the combined FPR on the MedSec-25 test split rose from **1.94% to 3.00%**.
[Weight comparison](results/retrain/k_grid.csv) · [Retraining log](results/s10_retrain.log)

We also used recording A to decide when staff should receive an alert.

- **Alert filter.** Two consecutive suspicious flows from the same source qualify for an alert. A benign verdict resets the count. Repeated alerts for the same source and behavior are grouped for one minute. [Filter evaluation](results/alerts/lab_A.log)
- **Communication profile.** The first 90 minutes of normal traffic revealed seven expected communication patterns. The profile checks who contacted whom, over which protocol and service. An unexpected connection can trigger an alert even when the trees classify it as benign. [Profile evaluation](results/profile/s09_profile_A.log)

## Final lab evaluation

We reserved **recording B** for evaluation after fixing the trees, filter and profile. The recording
contains 4,240 benign flows and 15 attack flows across four attack sessions. A session is one recorded
attack episode. Each session counts once, even if it contains several flows.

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

[Configuration comparison](results/final/three_configs_B.csv) · [Session outcomes](results/final/sessions_B.csv) · [Response replay](results/final/response_actions_profile_B.csv) · [Evaluation log](results/s11_final_eval_B.log)

## Retrained trees on MedSec-25

These scores measure individual flows in the public test split. Attack recall is the share of each
tree’s attack flows that it flagged.

| Tree | Nodes | Macro F1 | Attack recall | Benign FPR |
| --- | ---: | ---: | ---: | ---: |
| Service flooding | 105 | 0.992 | 100% | 2.22% |
| Server login guessing | 23 | 0.998 | 100% | 0.01% |
| Attack stage | 323 | 0.945 | 99.82% | 0.86% |

The three compiled trees totaled **3,843 bytes**. Their C predictions matched scikit-learn on
**60,000 of 60,000** comparisons across 20,000 sampled flows.
[Model scores](results/s10_retrain.log) · [C export checks](results/s06_export_c.log)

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
