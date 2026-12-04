# Final presentation draft

The presentation is in English. The seven main slides total **275 seconds**, leaving25seconds before the five-minute cutoff. Three appendices are for review/Q&A, not the main talk.

## Access

1. Download this complete folder and open `index.html` in a browser. It works offline; no service/API requests are made automatically.
2. Use arrow keys or Previous/Next. Outline opens the table of contents. Cues shows short rehearsal prompts, not a script. Start/pause runs a five-minute timer. Reading view shows all sections; Print includes the appendices.
3. `presentation.pdf` is the English submission-format draft. It contains the substantive analysis, architecture, evidence limits and code/data access; HTML is supplementary.
4. To reproduce the live demo, prepare the dedicated WSL/QEMU/OpenWrt profile and open `http://127.0.0.1:8765/` on that computer. This localhost address is not a public demo server. Restore the private operator session locally. Follow [camera authentication](../../deploy/auth/README.md) and [school reproduction](../SCHOOL_REPRO_GUIDE.md).

## Five-minute delivery

| Main slide | Seconds | Cue |
|---|---:|---|
| Protect Access. Preserve Monitoring. | 25 | Access and continuity / One normal, one trial client / Prototype scope |
| High Accuracy Can Hide a Bad Service | 40 | Majority-class trap / False alarms matter / Service-level evaluation |
| Learned Patterns Depend on Operating Context | 45 | Counts and timing / A legitimate-video counterexample / No intent or causality claim |
| Separate Inference, Observation and Decision | 45 | Observation versus inference / The rule is labelled honestly / Human approval |
| One Selective Security Service | 60 | Real VM path / Selective before-and-after blocking / Normal stream stays available |
| The Outcome Is an Accountable Service | 40 | Privacy, continuity, accountability / Measured prototype limits / Service—not a model ranking |
| Inspect the Evidence. Reproduce the Prototype. | 20 | Offline first / Local live demo / Remaining field-validation gate |

Rehearse transitions without reading paragraphs. End after main slide7; keep appendices for questions. Do not spend the main talk ranking classifiers. Explain why packet-pattern scores need authentication context and reviewed enforcement, and distinguish validated service behavior from unverified clinical benefit.

## Reproducibility and claims

- [Source code](https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids)
- [MedSec-25 dataset](https://www.kaggle.com/datasets/abdullah001234/medsec-25-iomt-cybersecurity-dataset), CC BY-SA4.0; [publication](https://doi.org/10.1109/BCCA66705.2025.11229535)
- [Model development and feature analysis](../../experiments/model_validation_v4/REPORT.md)
- [Processed two-row camera calibration data](../../experiments/model_validation_v4/camera_calibration_features.json); explicitly used in training/development, not an independent test
- [Current model/rule interpretation](../MODEL_EVIDENCE.md)
- [Actual VM and acceptance evidence](../../deploy/integration/results/v5/)
- [Rubric self-review and remaining gates](PROJECT_REVIEW.md)

The reference lecture's1920x1080canvas and blue/navy theme informed the new HTML design. No lecture text, exam material or original embedded assets are republished. The PDF was rendered page by page; HTML script syntax and offline behavior were checked statically. Automated browser interaction/layout testing was unavailable.

**Draft readiness:** functional prototype verified; independent RTSP attack effectiveness, actual school-hotspot operation and stakeholder/clinical outcomes remain unverified. No survey, adoption or market-size numbers are fabricated. Submit only the final presentation materials to the course, with the source/data links and demo-viewing instructions retained. Deadline2026-12-14 23:59KST; presentation2026-12-15.

## Rebuild and inspect

Install `requirements.txt` with Python and Arial (Windows) or DejaVu Sans (Linux). From the repository root:

```sh
python docs/final-presentation/build.py --content docs/final-presentation/content.json --output docs/final-presentation
python docs/final-presentation/validate.py
```

The validator writes PNG previews and checks page count, English text, visible source/data URLs and offline scripts. Inspect every page visually after content changes. It does not run a browser or validate real presentation delivery time.
