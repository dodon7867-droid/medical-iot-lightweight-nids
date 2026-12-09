# Presentation integration acceptance — 2026-12-09

## Current demonstration controls

The physical authentication count rule has been removed from event generation and the monitor. Failure counts remain audit/model features, and the laboratory request-rate limit remains a resource bound; neither is an alert rule. If the qualified authentication model is unavailable, no count-rule fallback creates an alert.

Slide six now offers **Camera access** and **Repeat ML scenarios** in the same page. Switching preserves the scenario workspace. Select 03/06 (Stage), 04 (Flood) or 05 (Guess), then press Enter or **Run again**. Each explicit run re-infers saved feature rows using the native C detector inside the disposable OpenWrt VM and records a distinct REPLAY run. Repeat 04 to compare two executions. Inspect the event evidence or the recorded-trend appendix. This is genuine model execution on saved inputs, not a fresh physical-camera attack or a new accuracy evaluation. Old connection-count example 02 is retired from the visible workflow; device-profile policy examples remain separate.

The real camera authentication model remains available under Camera access. It consumes current RTSP audit episodes and supports operator-approved selective response. The separate virtual KIT's team response policy has not been rewritten as an ML model.


This is an aggregate functional summary. Private credentials, raw camera logs, camera addresses, SSIDs, footage and operator tickets are not included.

## Automated checks

* Gateway/evidence checks: 12 passed. These cover local origin/host restrictions, explicit routes, masking of audited account IDs, and separation of replay from live response candidates.
* Monitor contract checks: 12 passed. Count rules, replay, stale/unqualified events, protected normal sources, wrong targets and below-threshold scores cannot authorize the model approval control. Trial video still requires successful camera authentication.
* JavaScript syntax checks passed. The virtual setup CLI `--help` works after repairing a default that previously referenced the unparsed arguments.
* The slides-only read-only prerequisite profile passes in the public checkout. This does not establish that a fresh machine has the VM images, SDK or working live path.

## Actual physical path exercised

On the prepared local same-AP environment, with an actual camera and owned OpenWrt/viewer VMs:

1. Normal video was live and trial video began unauthenticated.
2. The new English monitor submitted two supported batches of three deliberately invalid authentications. The router recorded six credential failures separately from initial RTSP challenges.
3. A fresh qualified `auth_model` event from `OpenWrt native C` appeared. It crossed its model threshold; the count-rule warning remained separate. These six requests are not an estimate of detection accuracy.
4. Correct camera authentication opened real trial video while the alert remained available for review.
5. Approval through the integrated monitor installed the trial-IP block. Refreshed actual router state showed one block, trial video denied and normal frames continuing.
6. Release through the monitor removed the block. Correct reauthentication restored trial video while normal frames continued.

A response connection was interrupted once during approval. The monitor did not automatically repeat the action; a state refresh established that the router had applied the block. Therefore a disconnected response must be treated as unknown until readback, not as proof of either success or failure. The interface now explains this recovery explicitly.

Earlier physical acceptance separately exercised anonymous JPEG denial, an independent RTSP receiver stopping after the same selective block, a blocked correct-password attempt producing kernel-drop evidence, and release/recovery. Its six checks passed. Raw evidence remains local; the acceptance source and scope are documented in the project. This is distinct from the frozen final Run B evaluation and the separate WBS15 KIT report.

## Trial-session recovery

A rejected new login must not be confused with revocation of a previously authenticated RTSP receiver. The operator-only `End trial viewing session` control explicitly revokes trial viewing, closes that receiver, records a router audit event and preserves normal video, history and active blocks. It rejects an in-flight authentication job to prevent a competing grant. Three unit checks cover those invariants; the actual route is also checked in the prepared environment.

## Presentation checks and limits

The eight-slide flow, original paper palette, topology/profile visual language and editable native HTML remain. Model and result claims were corrected in the HTML itself, so they do not depend on a late runtime replacement. Private live frames are suppressed in print and slide six retains substantive demonstration instructions. Mobile/narrow layouts and the original slide designs were visually reviewed; a final check on the actual classroom projector and exported PDF is still required.

This update does not retrain the frozen main traffic trees, retune against Run B, prove nine-feature superiority over a count baseline, measure clinical outcomes, establish total deployment cost, or complete an actual school-site RF rehearsal. The final externally accessible recording and submitted English PDF/PPT must be frozen and tested by the team.
