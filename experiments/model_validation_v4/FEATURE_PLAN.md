# Feature sensitivity protocol

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-04 KST
- Verification Status: PLAN_LOCKED_BEFORE_EXECUTION
- Version Label: model_validation_v4_feature_sensitivity

Use the already-fitted adapted v4 candidate and original validation partition only. No new fitting, model selection, threshold selection, public test, RunB, or runtime action. Freeze seeds202612040/041/042 and shuffle each of seven feature columns marginally across validation rows. Report mean/range deltas in union binary false-positive rate, missed-attack rate, F1 and balanced accuracy. Also report each head's impurity-based feature importance. Three shuffles measure sensitivity, not a confidence interval or causal effect. Correlated features, unrealistic shuffled combinations, capture/time/label artifacts and source-window construction limit interpretation. Hard timeout300sec, one thread, output/process monitoring.
