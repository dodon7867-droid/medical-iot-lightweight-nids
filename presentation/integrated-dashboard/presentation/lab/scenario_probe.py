"""Run fixed, offline-dataset diagnostics for the operator's virtual clinic."""
import argparse
import csv
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import subprocess

LAB = Path(__file__).resolve().parent
PROJECT = LAB.parents[1]
EVIDENCE = PROJECT / "nids-lab/logs/wbs12-virtual-dashboard"
BINARY = LAB / "bin/nids-replay-x86_64"
DIGEST = "8a0ddbdb841d01e02ff0e9d220102ee17c81da3b095cededfd5d3c89c1c78a10"
REMOTE = "/tmp/nids-operator-model-" + DIGEST[:12]
MODEL_CASES = {3: ("Recon",), 4: ("Service flood",), 5: ("Login guess",),
               6: ("Lateral movement", "Exfiltration")}


def json_lines(filename):
    return [json.loads(line) for line in (EVIDENCE / filename).read_text().splitlines() if line.strip()]


def rule_observation(scenario, config):
    facts = json.loads((EVIDENCE / "network-checks.json").read_text())["observations"]
    rows = json_lines("network-events.jsonl")
    if scenario == 1:
        matches = [e for e in rows if e["label"] == "Exposure" and e["dport"] == 80]
        valid = (80 in facts["established_camera_exposure_ports"]
                 and any(p["check"] == "external_camera_stream_before" and "200 OK" in p["output"]
                         for p in facts["client_console"]))
        valid = valid and len(matches) == 1 and matches[0]["why"]["established_connection"] == 1
        if valid and config is not None:
            # Each new success counter is a separate confirmed HTTP camera response in the external VM.
            probe = "cat /tmp/nids-viewer.json"
            initial = json.loads(guest_command(config, probe, alias="test"))
            later = json.loads(guest_command(config, "sleep 4; "+probe, alias="test"))
            valid = later["ok"] is True and later["seq"] > initial["seq"]
    elif scenario == 2:
        matches = [e for e in rows if e["label"] == "Login guess"]
        count = facts["login_connections"]
        valid = len(matches) == 1 and not count["send_credentials"]
        if valid and config is not None:
            current = json.loads(guest_command(config, "cat /opt/nids-response/config.json"))
            valid = current["login_connections_per_60s"] == count["threshold"]
        if valid:
            why = matches[0]["why"]
            valid = (why["login_connections_in_60s_bucket"] == count["completed_server_greetings"]
                     and why["threshold"] == count["threshold"] < count["completed_server_greetings"]
                     and why["window_seconds"] == count["window_seconds"] == 60
                     and matches[0]["action"] == count["response"])
    else:
        matches = [e for e in rows if e["label"] == "Off-profile"]
        profile = json.loads(guest_command(config, "cat /opt/nids-response/profile.json")
                             if config is not None else (PROJECT / "deploy/response/profile.json").read_text())
        obs = facts["off_profile"]
        valid = len(matches) == 1 and obs["new_connections"] == 1 and obs["service_greeting_bytes"] > 0
        if valid:
            e = matches[0]
            valid = (e["src"] == obs["source"] and e["dport"] == obs["target_port"]
                     and e["why"]["profile_keys"] == profile["keys"]
                     and [e["src"],e["dst"],"tcp",e["dport"]] not in profile["inside"])
    if not valid:
        raise ValueError("The stored network observation no longer matches the rule evidence.")
    return matches


def guest_command(config, command, data=b"", alias="router"):
    args = ["ssh", "-F", str(config), "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            alias, command]
    try:
        result = subprocess.run(args, input=data, capture_output=True, timeout=12)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("The virtual router did not respond to the diagnostic.") from exc
    if result.returncode:
        raise RuntimeError("The diagnostic could not run on the virtual router.")
    return result.stdout


def classify(config, csv_bytes):
    if config is None:
        raise ValueError("A virtual lab SSH configuration is required for model replay.")
    blob = BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != DIGEST:
        raise ValueError("The packaged detector does not match the verified OpenWrt build.")
    # The guest is disposable. Publish the binary only after it verifies its own copy.
    command = f"""set -eu
dest={REMOTE}
if [ -x "$dest" ] && echo '{DIGEST}  {REMOTE}' | sha256sum -c - >/dev/null 2>&1; then
    echo ready
else
    echo missing
fi"""
    if guest_command(config, command).strip() != b"ready":
        install = f"""set -eu
umask 077
tmp=$(mktemp /tmp/nids-operator-install.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
printf '%s  %s\\n' '{DIGEST}' "$tmp" | sha256sum -c - >/dev/null
chmod 700 "$tmp"
mv -f "$tmp" {REMOTE}"""
        guest_command(config, install, blob)
    raw = guest_command(config, REMOTE + " --replay --response-jsonl", csv_bytes)
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def evaluate(scenario, ssh_config=None):
    """Return original evidence only after the selected rule or classifier check succeeds."""
    if type(scenario) is not int or not 1 <= scenario <= 7:
        raise ValueError("Unknown scenario.")
    if scenario not in MODEL_CASES:
        return rule_observation(scenario, ssh_config)

    labels = MODEL_CASES[scenario]
    with (EVIDENCE / "model-features.csv").open(newline="") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        features = {int(row["Timestamp_us"]): row for row in reader}
    expected = [v for v in json_lines("model-verdicts.jsonl") if v["label"] in (*labels, "Benign")]
    data = io.StringIO()
    writer = csv.DictWriter(data, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for original in expected:
        writer.writerow(features[original["ts"] * 1_000_000])
    actual = classify(ssh_config, data.getvalue().encode())
    if actual != expected or sum(v["label"] == "Benign" for v in actual) != 1:
        raise ValueError("Live classifier output differs from the verified router verdicts.")

    baseline = json_lines("model-events.jsonl")
    result = []
    for label in labels:
        positives = [v for v in actual if v["label"] == label]
        if len(positives) != 2:
            raise ValueError("The expected pair of source-consecutive positive verdicts is missing.")
        last = positives[-1]
        joined = [e for e in baseline if e["label"] == label
                  and int(datetime.fromisoformat(e["ts"].replace("Z","+00:00")).timestamp()) == last["ts"]
                  and all(e[k] == last[k] for k in ("src","dst","dport","why"))]
        if len(joined) != 1:
            raise ValueError("The positive verdict did not join to a recorded operator alert.")
        result.append(joined[0])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", type=int, choices=range(1,8))
    parser.add_argument("--ssh-config", type=Path)
    args = parser.parse_args()
    for row in evaluate(args.scenario, args.ssh_config):
        print(json.dumps(row, ensure_ascii=False))
