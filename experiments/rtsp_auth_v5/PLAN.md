# RTSP authentication episode study v5

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-07 KST
- Verification Status: PLAN_FROZEN_BEFORE_COLLECTION
- Version Label: rtsp_auth_v5

Use only root-collected real OpenWrt authentication episodes. Each completed episode is finalized after >=10 seconds of inactivity; active duration excludes that waiting period. Never use prefix rows. Exact feature order:
failure_count, success_count, challenge_count, failure_ratio, max_failure_streak, distinct_users, duration_s, mean_failure_gap_s, successes_after_failure.

Labels are normal / controlled_guess from predeclared scenarios, not count rules. Train24(12/12), validation8(4/4), holdout12(6/6). Train/validation use one owned client path; holdout uses another. One camera/router and two paths do not establish field, new-device, school, clinical or population generalization. IPs/users/passwords/timestamps are excluded from published input vectors.

Frozen candidates:
1. StandardScaler + LogisticRegression(C=1, balanced, seed17, lbfgs, max_iter2000, tol1e-8).
2. DecisionTree(max_depth3, min_samples_leaf2, balanced, seed17).

Fit training only. Evaluate thresholds0.8/0.9 on validation. Eligible recall>=0.75; choose minimum episode FPR, then preferLR, then threshold0.9. Freeze learned model identity and threshold before accessing holdout features/labels. No eligible option =>lab_qualified=false, preserve validation results, do not evaluate holdout or export.

Baselines: failures>=3; failures>=3 AND successes_after_failure==0; single-feature failure_count LR with identical LR settings and validation-only threshold selection. If that baseline has no eligible threshold, use fixed0.9 for diagnostics and mark it unqualified.

Score is raw positive-class model score, NOT calibrated real-world malicious-intent probability. Output guessing_pattern ifscore>=threshold, typical ifscore<=1-threshold, otherwise uncertain. Success never automatically establishes benign intent.

One-shot holdout gate: normalfalsealerts<=1/6 and controlledguessdetections>=5/6, plus Python/C parity. Never retune or refit after holdout. Failed gate leaves lab_qualified=false; no automatic promotion or blocking.

Export pure C scorer.c/model.h/metadata.json. Accept argv9floats or one nine-number whitespace-delimited stdin row per line. Emit JSON model_id,score,threshold,prediction,features. Runtime needs no sklearn/joblib. Check all44suppliedrows against sklearn: score error<=1e-9, exact three-way label. Pickle stays private; only sanitized derived data and aggregate/learned artifacts may be public.

Labels describe scripted observed patterns, not intent: identical observations can have different intentions. Completed-episode output is delayed by >=10s inactivity plus processing. Existing Flow heads are frozen and unmodified; this task-specific classifier does not globally repair lateral-movement classification. No camera/VM/network/deployment/main-header/Git changes here. Preserve failures and original logs.
