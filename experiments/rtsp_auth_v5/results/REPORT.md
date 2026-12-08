# RTSP episode model v5

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-07 KST
- Verification Status: LAB_ACCEPTANCE_ONLY

This is a completed-episode pattern classifier, not a malicious-intent detector. No automatic promotion/blocking or Flow-head changes.

## Validation
- logistic threshold0.8: FP0/4, detected3/4, uncertain2.
- logistic threshold0.9: FP0/4, detected3/4, uncertain2.
- tree threshold0.8: FP0/4, detected4/4, uncertain0.
- tree threshold0.9: FP0/4, detected4/4, uncertain0.

Selection locked before holdout: logistic, threshold0.9. Model ID: db163d891618c0c55e3c45ab36bf3eda0178b60aeddb7318184ee576e2c69a97.

## One-shot holdout

False alerts 0/6; controlled guessing detections 5/6; uncertain 3.
Lab gate: <=1 false alert, >=5 detections and C parity. lab_qualified=true.
- rule_failures_ge3: FP1/6; detected6/6.
- rule_failures_ge3_no_later_success: FP0/6; detected4/6.
- counts_only_logistic: FP0/6; detected5/6.

## Limits

- Finalization waits at least10s after the final event, plus collection/scoring. Active duration excludes the idle wait.
- Labels reflect predeclared controlled scenarios, not a count rule or a person's intent. Success is not automatically benign.
- Identical observations can have different intentions; scores cannot establish malicious intent.
- One camera/router and two client paths, only six episodes per holdout class: no field, school, clinical or population qualification.
- Scores are raw positive-class model scores, not calibrated real-world attack probabilities.
- The uncertain band is between 1-threshold and threshold. Inspect abstention coverage with false alarms and recall.
- No holdout retuning or refitting; negative results retained. Existing Flow heads remain frozen.

## C runtime

Compile: gcc -O2 -std=c99 -Wall -Wextra -Werror scorer.c -lm -o scorer
Input: exactly9floats as argv, or one whitespace-delimited9-number row per stdin line.
Output JSON: model_id,score,threshold,prediction,features. Runtime needs no sklearn/joblib; pickle remains private.

## Locked-result interpretation

The predeclared selection criterion minimizes validation false alerts subject to recall >=0.75, then prefers logistic regression and the higher threshold. Consequently LR at0.9 was chosen even though the tree detected4/4 validation guesses versus3/4 for LR. This criterion was not changed after observing holdout. No train+validation refit occurred.

Holdout three-way decisions: normal4 typical +2 uncertain +0 guessing_pattern; controlled guesses5 guessing_pattern +1 uncertain +0 typical. Coverage outside the uncertain band is9/12 (75%). Binary false-negative1/6 means no alert on that controlled guess; it was uncertain, not confidently typical. Likewise the binary true-negative6/6 counts2 uncertain normal episodes as no alerts.

Compared with the failures>=3 rule, the selected operating point avoids the one normal false alert but loses one controlled-guess alert. The rule requiring no later success misses2/6 controlled guesses. Counts-only logistic regression has the same holdout confusion counts as the nine-feature model, so these data do not establish incremental value from the additional eight features or overall model superiority.

Standardized LR coefficients: failure_count +0.8100; max_failure_streak +0.8100; challenge_count +0.6993; successes_after_failure -0.6968; failure_ratio +0.5346; success_count -0.4710; duration_s +0.3812; distinct_users +0.3765; mean_failure_gap_s +0.2899. These conditional coefficients are descriptive, noncausal and dependent on correlated features. Failure count equals maximum failure streak in all24 training episodes, preventing separate attribution. Successful authentication lowers this fitted score conditional on other inputs, but it does not establish benign intent. See feature_interpretation.json for exact coefficients and holdout decisions.

Runtime recommendations: score only completed episodes; require matching model_id and lab_qualified metadata before displaying a qualified lab-model alert; retain uncertain as uncertain; report score rather than real-world attack probability; keep any count-rule alert separate. Operator review and selective enforcement remain separate steps. At least10 seconds of inactivity is required before finalization; this is not immediate per-request detection.
