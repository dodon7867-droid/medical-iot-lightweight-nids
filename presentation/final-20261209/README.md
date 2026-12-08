# English presentation draft — 09 Dec 2026

`presentation.pdf` contains eight main slides (275 seconds + 25-second buffer) and three Q&A appendices. It is a review draft, not the agreed final team submission. WBS18 recording and its tested viewing link must still be added. School hotspot testing remains pending.

The frozen Run B tables, team-reported WBS15 KIT test and independently checked physical-camera extension are presented as separate evidence scopes. Zero held-session delay in the offline response table is not zero detection latency. Raw KIT logs have not been received. No Run B inputs were reopened and no main model headers changed.

Rebuild with Python 3, the pinned requirements, and Arial/Georgia (Windows) or DejaVu Sans/Serif (Linux):

    python -m pip install -r requirements.txt
    python build.py

Defaults read `../integrated-dashboard/evidence`; use `--evidence-dir` and `--output` to override. WBS17 chart values come directly from the immutable final CSV. Source hashes are in `evidence_manifest.json`.

The prepared laptop serves the integration at `http://127.0.0.1:8883/`. This is a local address, not a public demonstration video. Read the integration guide before starting the VM and camera services. Camera credentials and operator recovery information remain private.
