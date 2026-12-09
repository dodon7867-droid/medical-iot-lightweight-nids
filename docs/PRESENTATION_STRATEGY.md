# Five minute presentation strategy

## Current demonstration controls

The physical authentication count rule has been removed from event generation and the monitor. Failure counts remain audit/model features, and the laboratory request-rate limit remains a resource bound; neither is an alert rule. If the qualified authentication model is unavailable, no count-rule fallback creates an alert.

Slide six now offers **Camera access** and **Repeat ML scenarios** in the same page. Switching preserves the scenario workspace. Select 03/06 (Stage), 04 (Flood) or 05 (Guess), then press Enter or **Run again**. Each explicit run re-infers saved feature rows using the native C detector inside the disposable OpenWrt VM and records a distinct REPLAY run. Repeat 04 to compare two executions. Inspect the event evidence or the recorded-trend appendix. This is genuine model execution on saved inputs, not a fresh physical-camera attack or a new accuracy evaluation. Old connection-count example 02 is retired from the visible workflow; device-profile policy examples remain separate.

The real camera authentication model remains available under Camera access. It consumes current RTSP audit episodes and supports operator-approved selective response. The separate virtual KIT's team response policy has not been rewritten as an ML model.


The service proposition is evidence-based access control that preserves legitimate monitoring. The presentation should answer three questions: whose harm matters, what the dataset changed in the design, and what the working prototype actually proves. Preserve the supplied eight-slide paper design and use the integrated monitor as the demonstration, not a separate unrelated application.

## Timing and argument

| Slide | Seconds | Audience takeaway | Three speaking cues |
|---|---:|---|---|
| 1. Clinic privacy and monitoring gap | 20 | Small sites face a privacy and operating problem | Privacy harm / monitoring-program gap / continuity |
| 2. Deployment alternatives | 25 | Installation and operating constraints shape the service | Legacy devices / market scope / reviewed response |
| 3. Architecture | 35 | Observation and enforcement have explicit boundaries | Router path / device policy / host versus guest |
| 4. Data and model roles | 35 | Traffic timing is not authentication meaning | Domain gap / three flow heads plus auth model / C parity |
| 5. Communication profile | 30 | Expected peers add context to a model label | Who talks to whom / maintenance exceptions / tier policy |
| 6. One service demonstration | 90 | A legitimate viewer continues while a trial source is restricted | Real log / learned output / explicit approval |
| 7. Final results and implications | 30 | Lower noise does not mean complete protection | 20→4 / 2 of 4 / Recon missed |
| 8. Sources and viewing instructions | 10 | The work can be inspected and reproduced | Code / dataset / frozen recording |

Main content totals 275 seconds. Keep 25 seconds for transitions or a slow camera response. Rehearse to the hard five-minute stop. The notes are reference material; use the three cues instead of reading a script.

## Why this balances social impact and technical depth

The social problem is the privacy and availability of monitoring at sites with limited operating resources. The market comparison is about deployment trade-offs, not a claim that this prototype is equivalent to an enterprise platform. The Armis listing is a broader-service benchmark, not a full cost comparison. No survey, adoption, clinical-outcome or total-cost result has been measured.

The technical argument is a chain: dataset timing/source-activity features can carry testbed artifacts; their labels do not establish whether a password was correct; therefore authentication outcomes need their own episode model and operator review. The three traffic heads share seven inputs. The separate authentication model uses nine completed-episode features. Camera authentication, rule warnings, model predictions, profile exceptions and firewall decisions remain distinct.

Native scoring and enforcement run on OpenWrt; episode aggregation and video decoding run on the laptop. The 3,843-byte figure describes traffic-tree headers, not the whole application. Python/C agreement checks implementation parity, not accuracy. The controlled authentication holdout is small; the counts-only baseline had the same aggregate result, so added-feature superiority is unproven.

## Ninety second demonstration

Prepare the camera, VMs and private operator session before the talk. Start with the normal viewer receiving real video, trial video black and no unexpected active block.

1. Enter an intentionally incorrect account and explicitly request six attempts. The UI sends two supported batches of three, respecting the lab limit.
2. Show actual `Authentication rejected` router records. The first 401 challenge is not counted as a wrong password.
3. During the ten-second episode close and the lab cooldown, explain failure ratio/streak, host aggregation and OpenWrt C scoring. Point to a fresh `auth_model` result, not the three-failure rule.
4. After cooldown, authenticate correctly so the trial stream opens while the alert remains. This makes the separation between detection and authorization visible.
5. Review that model event and approve a short trial-IP block. The trial stream stops while normal frames continue. State that the backend verifies the actual kernel state.
6. Release and reauthenticate. Show restored trial viewing if the timing budget permits; the frozen recording must include the full recovery.

Use a measured, frozen 75–90 second recording as the fallback if typing, rate limits or cold video decoding make live timing unreliable. Label any time cut across an idle interval. A recording remains recorded evidence; do not call it a live attack. The virtual KIT's full attack sequence remains a separate team option and appendix, not a silent substitute for the physical demonstration.

## Evidence hierarchy and claims

| Evidence | Valid conclusion | Invalid conclusion |
|---|---|---|
| Immutable final Run B | In 2.21 benign hours: 20/4/4 false alerts and 2/0/2 of four attack sessions | A full-day field rate, all attacks caught, or zero-second ML response |
| Team WBS15 KIT report | A separate final-policy integration report; profile-driven camera quarantine | Our independent reproduction of all KIT trials or ML-driven lateral/exfiltration isolation |
| Physical service acceptance | Real authentication, native model event, approved VM-path block and normal continuity worked in the lab | General attack accuracy, clinical safety or control over every hotspot client |
| Saved scenario re-inference | Current code can process the recorded feature rows with preserved provenance | A fresh attack, current response authorization or physical camera video |

The response scorer's zero held-session delay can overlap a previous benign-source block. It is not causal proof of instant detection. Reconnaissance was missed. Present these findings as reasons for better context and review, not inconvenient numbers to hide.

## Stakeholder validation to collect

No responses are currently claimed. Ask a small, clearly labeled exploratory sample:

1. Which interruption would matter most in your workflow: lost monitoring, blocked maintenance or privacy exposure?
2. What evidence would you need before approving a temporary viewer block?
3. How many false alerts could you realistically review during a shift?
4. Who would maintain device profiles and approve legitimate new services?
5. What existing device, installation and operating-budget constraints would affect adoption?

Record participant role, sample size, recruitment and limitations. Student opinions are not clinician validation. Use the results to refine the service proposition and operating burden; do not fabricate survey percentages.

## Questions to answer without a script

* **Is it really ML?** A real completed authentication episode is scored by the learned C model in the VM. The count rule is separately labeled; the model does not auto-block.
* **Why did the flow model call guessing lateral movement?** Flow timing does not encode credential correctness and can transfer poorly. The specialized auth path adds semantic evidence; it does not universally fix the frozen traffic classifier.
* **Why does normal video survive?** The response scope is one reviewed trial source and camera service, with protected normal addresses and a bounded TTL.
* **Does it protect all Wi-Fi users?** Only traffic forced through the lab OpenWrt path is governed. Deployment must place that enforcement point inline.
* **What is new socially?** The prototype tests an accessible operating workflow with visible evidence and continuity. Real benefit and adoption remain hypotheses for stakeholder study.

## Source checks

The original reference URLs remain in the deck. Background figures were checked against [Yonhap's camera investigation](https://www.yna.co.kr/amp/view/AKR20261006195300004), [monitoring-program enrollment report](https://www.yna.co.kr/view/AKR20261017027400530), [Unit 42's scanned-pump study](https://unit42.paloaltonetworks.com/infusion-pump-vulnerabilities/) and the [AWS Armis listing](https://aws.amazon.com/marketplace/pp/prodview-zhbfuevcbnjfw). Government-program enrollment is not the share with any cybersecurity protection; the pump study is its scanned sample, not a population estimate.

Final evaluation uses [immutable main results](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/822c259c7419e91f95c237cc6da7e1d38327c420/results/final). Do not reopen final Run B inputs for tuning. Add and test the actual frozen video URL before submission.
