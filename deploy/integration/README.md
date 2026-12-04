# Team final-model integration

This directory uses the frozen **main K=100 headers**, separately from the experimental v3 bundle.
See [WBS alignment](../../docs/WBS_ALIGNMENT.md) for roles, input contracts and outstanding module differences.

```bash
python3 deploy/integration/build_models.py
# Private little-endian float32 matrix, 10000 x 7, in c/meta.json order:
bash deploy/integration/validate_headers.sh /private/input.bin
bash deploy/integration/run_console.sh --demo
```

The console retains explicit human approval. It does not silently install the team's automatic response service.
The native input producer is `$STATE_DIR/team-main-build/detector --response-jsonl` (CSV on stdin).
This producer deliberately performs no streak/group filtering; the validated response module must own it once.
Before installing a supplied module, inspect it:

```bash
python3 deploy/integration/preflight_response.py /private/module/deploy/response
```

`results/main_headers.json` distinguishes model inference timing, static binary/BSS size, and the measured platform.
Host/OpenWrt class agreement is not a new attack-accuracy evaluation or independent Python parity proof.
Main headers expose classes only. Probability fields set to -1 mean unavailable.
