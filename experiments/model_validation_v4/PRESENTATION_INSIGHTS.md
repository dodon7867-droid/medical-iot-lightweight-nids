# Evidence for the five-minute English presentation

These are evidence/wording inputs for the main presenter, not a completed slide deck or a model-ranking talk.

1. **Why accuracy is not enough.** “In our validation data, 92.2 percent of the rows represent attacks. An always-alert system would therefore achieve 92.2 percent accuracy while flagging every legitimate flow. We focus on false alarms and monitoring continuity instead.”
2. **What the model learned.** “The flood classifier relies heavily on recent connection counts, while the guessing classifier relies heavily on minimum packet timing. These patterns can describe a training network, not just malicious intent.” Evidence: 75.27% and 93.58% impurity importances respectively; noncausal.
3. **The domain-gap result.** “Two packet-audited legitimate camera flows were both flagged by the frozen model. This is not an attack-detection success; it reveals why a real device test matters.” Sample size 2; same camera and development-used data, not operational FPR estimate.
4. **What adaptation can and cannot prove.** “Adding those legitimate examples made them normal to a newly fitted candidate without worsening the reused validation false-positive count. Because they were training examples, that result proves calibration, not generalization.” Evidence: 9/6,049 validation false flags before/after; 0/2 in-training camera examples.
5. **Social implications.** “In medical monitoring, a false alarm can lead to an unnecessary service interruption. We separate observed authentication failures from model classifications, require an operator to approve blocking, and keep the normal receiver observable.” Intended design protection, no demonstrated clinical outcome claim.
6. **Reproducibility.** “We provide the source code, exact feature schema, model/config identity and the MedSec-25 dataset URL. Camera video and passwords stay out of the public repository. A new school-network run must be verified before we claim reproducibility there.”

Suggested appendix: dataset URL/DOI/license, split limitations and label construction, rule/model/combined ablation design, capture quality, normal-stream continuity and rollback test. Keep training scores/model rankings out of the main story.
