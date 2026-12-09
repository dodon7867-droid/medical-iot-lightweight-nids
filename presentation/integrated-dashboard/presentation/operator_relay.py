#!/usr/bin/env python3
"""Local operator console for the disposable four-VM clinic."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.server
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit

from manual_relay import (
    ALERT_SECONDS,
    CHAIN,
    DECK,
    SET,
    TABLE,
    TEST,
    Handler,
    RelayError,
    Router,
    event_time,
    port_arg,
)

CAMERA, NORMAL = "10.0.30.21", "10.0.40.10"
VIEWER_IP = {"normal": NORMAL, "test": TEST}
JOURNAL = "/tmp/nids/operator-rehearsal.jsonl"
GROUP = {
    "Exposure": 1,
    "Recon": 3,
    "Service flood": 4,
    "Lateral movement": 6,
    "Exfiltration": 6,
    "Off-profile": 7,
}
FRESH = 12


def scenario_of(event):
    if event.get("label") == "Login guess":
        why = event.get("why") or {}
        if "login_connections_in_60s_bucket" in why:
            return 2
        if "Flow Pkts/s" in why or "모델 대입 판정" in str(event.get("msg", "")):
            return 5
    return GROUP.get(event.get("label"))


def guest_command(config, alias):
    return [
        "ssh",
        "-T",
        "-F",
        str(config),
        "-o",
        "BatchMode=yes",
        "-o",
        "ControlMaster=auto",
        "-o",
        "ControlPersist=5",
        "-o",
        f"ControlPath={config.parent}/operator-{alias}.sock",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ServerAliveInterval=2",
        "-o",
        "ServerAliveCountMax=1",
        "--",
        alias,
    ]


def policy_from_text(text, camera=CAMERA):
    # OpenWrt also ships nft without JSON. Accept only the exact dedicated table shape.
    lines = [" ".join(line.split()) for line in text.splitlines() if line.strip()]
    rule_start = [f"table inet {TABLE} {{", f"set {SET} {{"]
    rules = [
        "}",
        f"chain {CHAIN} {{",
        "type filter hook forward priority -40; policy accept;",
        f"ip saddr @{SET} ip daddr {camera} drop",
        f"ip saddr {camera} ip daddr @{SET} drop",
        "}",
        "}",
    ]
    if lines[:2] != rule_start or lines[-len(rules) :] != rules:
        raise RelayError("Unexpected firewall chain. Check the operator table in the lab.")
    settings = lines[2 : -len(rules)]
    members = [line for line in settings if line.startswith("elements = ")]
    required = {"type ipv4_addr", "size 1", "flags timeout"}
    nonmembers = [line for line in settings if line not in members]
    timeout_lines = [line for line in nonmembers if line in {"timeout 1m", "timeout 60s"}]
    if (
        len(members) > 1
        or len(timeout_lines) != 1
        or sorted(nonmembers) != sorted(required | set(timeout_lines))
    ):
        raise RelayError("Unexpected firewall set configuration.")
    if not members:
        return False
    pattern = (
        r"elements = \{ "
        + re.escape(TEST)
        + r"(?: timeout (?:1m|60s))?(?: expires (?:[0-9]+(?:ms|[smh]))+)? \}"
    )
    if not re.fullmatch(pattern, members[0]):
        raise RelayError("Unexpected member in the dedicated test-viewer set.")
    return True


class LabRouter(Router):
    def __init__(self, config):
        self.config = config
        self.camera, self.args = CAMERA, guest_command(config, "router")

    def policy(self):
        try:
            return super().policy()
        except RelayError:
            # OpenWrt kit variants may omit or encode nft JSON differently.
            return policy_from_text(self.call(f"nft -y list table inet {TABLE}"))

    def journal(self):
        raw = self.call(f"if test -f {JOURNAL}; then cat {JOURNAL}; fi")
        try:
            return [json.loads(line) for line in raw.splitlines() if line]
        except ValueError as exc:
            raise RelayError("Unreadable rehearsal journal on the router.") from exc

    def append(self, record):
        # One line per complete command (including both outputs for scenario 6).
        self.call(f"umask 077; cat >> {JOURNAL}", json.dumps(record, ensure_ascii=False) + "\n")


def read_viewer(config, role):
    empty = {
        "ip": VIEWER_IP[role],
        "status": "waiting",
        "seq": 0,
        "checked": None,
        "seen": None,
        "ok": None,
        "fresh": False,
    }
    try:
        result = subprocess.run(
            [*guest_command(config, role), "date +%s && cat /tmp/nids-viewer.json"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        clock, row = result.stdout.strip().split("\n", 1)
        tick, data = int(clock), json.loads(row)
        checked, seen, seq, ok = (data[key] for key in ("checked", "seen", "seq", "ok"))
        if (
            any(type(x) is not int or x < 0 for x in (checked, seen, seq))
            or type(ok) is not bool
            or checked > tick + 1
            or seen > checked + 1
            or tick - checked > FRESH
        ):
            return empty
        recent = ok and seq > 0 and seen > 0 and tick - seen <= FRESH
        return {
            **empty,
            "status": "streaming" if recent else "waiting",
            "seq": seq,
            "checked": checked,
            "seen": seen,
            "ok": ok,
            "fresh": True,
        }
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return empty


def replay_rows(number, originals, now, run_id):
    if not originals or any(scenario_of(e) != number for e in originals):
        raise RelayError("The saved evidence does not match the selected scenario.")
    stamp = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return [
        {
            "id": secrets.token_hex(12),
            "ts": e["ts"],
            "replayed_at": stamp,
            "src": e["src"],
            "dst": e["dst"],
            "dport": e["dport"],
            "tier": 3,
            "why": e["why"],
            "label": e["label"],
            "action": "alert",
            "scenario": number,
            "source": "scenario-replay",
            "runId": run_id,
            "originalAction": e["action"],
            "original": {k: e[k] for k in ("ts", "src", "dst", "dport", "tier", "action")},
        }
        for e in originals
    ]


class Operator:
    def __init__(self, router, viewer, evaluate):
        self.router, self.viewer, self.evaluate = router, viewer, evaluate
        self.token = secrets.token_urlsafe(32)
        self.pool = ThreadPoolExecutor(max_workers=5)
        self.lock, self.operations = threading.Lock(), threading.Lock()
        self.sample = {
            "routerTime": None,
            "blocked": None,
            "events": [],
            "candidate": None,
            "error": "",
            "viewers": {
                r: {"status": "waiting", "ip": ip, "seq": 0, "seen": None, "checked": None}
                for r, ip in VIEWER_IP.items()
            },
        }
        self.at = 0.0
        self.closed = threading.Event()

    def refresh(self):
        jobs = {r: self.pool.submit(self.viewer, r) for r in VIEWER_IP}
        origin = self.pool.submit(self.router.events)
        journal = self.pool.submit(self.router.journal)
        policy = self.pool.submit(self.router.policy)
        viewers = {r: job.result() for r, job in jobs.items()}
        try:
            now, raw = origin.result()
            entries, blocked = journal.result(), policy.result()
            events = [dict(e, source="router", scenario=scenario_of(e)) for e in raw]
            handled = set()
            for entry in entries:
                if entry.get("kind") == "replay":
                    events.extend(entry["events"])
                elif entry.get("kind") == "decision":
                    handled.update(entry["handled"])
                    if "event" in entry:
                        events.append(entry["event"])
            events.sort(key=lambda e: event_time(e["ts"]))
            candidate = (
                None
                if blocked
                else next(
                    (
                        e["id"]
                        for e in reversed(events)
                        if e.get("source") == "router"
                        and e.get("notify") is not False
                        and e.get("qualified") is not False
                        and e.get("id") not in handled
                        and e["src"] == TEST
                        and e["dst"] == CAMERA
                        and e.get("tier") == 3
                        and e.get("action") == "alert"
                        and e.get("scenario")
                        and 0 <= now - event_time(e["ts"]) <= ALERT_SECONDS
                    ),
                    None,
                )
            )
            if blocked and viewers["test"].get("fresh") and viewers["test"].get("ok") is False:
                viewers["test"]["status"] = "blocked"
            snapshot = dict(
                routerTime=now, events=events, blocked=blocked, candidate=candidate, viewers=viewers, error=""
            )
            observed = time.monotonic()
        except (RelayError, ValueError, KeyError, TypeError) as exc:
            with self.lock:
                snapshot = dict(self.sample, blocked=None, candidate=None, viewers=viewers, error=str(exc))
            observed = 0
        with self.lock:
            self.at, self.sample = observed, snapshot
        return self.state()

    def state(self):
        with self.lock:
            fresh = bool(self.at and time.monotonic() - self.at <= FRESH)
            snap = dict(self.sample)
        if not fresh:
            snap.update(
                blocked=None, candidate=None, error=snap["error"] or "Waiting for a fresh router observation."
            )
            snap["viewers"] = {k: dict(v, status="waiting") for k, v in snap["viewers"].items()}
        return dict(
            snap, mode="vm", fresh=fresh, token=self.token, testIp=TEST, normalIp=NORMAL, camera=CAMERA
        )

    def poll(self):
        while not self.closed.is_set():
            with self.operations:
                self.refresh()
            self.closed.wait(0.65)

    def run(self, number, request_id=None):
        if type(number) is not int or number not in range(1, 8):
            raise ValueError("Choose a scenario from 1 to 7.")
        if request_id is None:
            request_id = str(uuid.uuid4())
        if not isinstance(request_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", request_id
        ):
            raise ValueError("Invalid request identifier.")
        with self.operations:
            snapshot = self.refresh()
            if not snapshot["fresh"]:
                raise RelayError(snapshot["error"])
            existing = [e for e in snapshot["events"] if e.get("runId") == request_id]
            if existing:
                if any(e["scenario"] != number for e in existing):
                    raise RelayError("This request identifier belongs to a different scenario.")
                return {
                    "events": existing,
                    "message": f"Scenario {number}: this replay was already recorded.",
                }
            try:
                originals = self.evaluate(number)
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
                raise RelayError("Evidence validation failed: " + str(exc)) from exc
            # The exercise timestamp is taken on OpenWrt after the diagnostic finishes.
            clock = self.router.call("date +%s").strip()
            if not clock.isdigit():
                raise RelayError("Router clock is unavailable.")
            batch = replay_rows(number, originals, int(clock), request_id)
            self.router.append({"kind": "replay", "events": batch})
            fresh = self.refresh()
            ids = {e["id"] for e in fresh["events"]}
            if not fresh["fresh"] or not all(e["id"] in ids for e in batch):
                raise RelayError("Could not confirm the rehearsal entries on OpenWrt.")
            return {
                "events": batch,
                "message": f"Scenario {number}: {len(batch)} verified replay event(s) on OpenWrt.",
            }

    def probe(self, kind):
        commands = {
            'http': "wget -q -T 3 -O /dev/null http://10.0.30.21/stream.bin && echo HTTP_OK",
            'connections': "i=0; seen=0; while [ $i -lt 12 ]; do printf 'QUIT\\r\\n' | nc 10.0.30.21 21 >/tmp/nids-probe-response 2>/dev/null & peer=$!; sleep 1; kill $peer 2>/dev/null || true; wait $peer 2>/dev/null || true; if grep -q '^220' /tmp/nids-probe-response; then seen=$((seen+1)); fi; i=$((i+1)); done; [ $seen -gt 0 ] || exit 1; echo TCP_PROBES_FINISHED_FTP_BANNERS=$seen",
        }
        if kind not in commands:raise ValueError('Choose a fixed VM probe')
        with self.operations:
            now=time.monotonic()
            if now-getattr(self,'last_probe',0)<30:raise RelayError('Wait 30 seconds between probes')
            self.last_probe=now
            result=subprocess.run(guest_command(self.router.config,'test')+[commands[kind]],capture_output=True,text=True,timeout=25)
            if result.returncode:raise RelayError('VM probe failed; no alert was synthesized')
            self.refresh()
        return {'message':result.stdout.strip()+'; actual fixed-target VM traffic only. Connection rules and ML verdicts are separate. No attack label was injected.'}

    def decide(self, operation, event_id=None):
        with self.operations:
            snap = self.refresh()
            if not snap["fresh"]:
                raise RelayError(snap["error"])
            handled = []
            if operation == "release":
                if not snap["blocked"]:
                    raise RelayError("There is no manual block to release.")
                self.router.check_devices()
                self.router.change(False)
            else:
                if not event_id or event_id != snap["candidate"]:
                    raise RelayError("This alert is no longer the active decision.")
                if operation == "block":
                    if any(v["status"] != "streaming" for v in snap["viewers"].values()):
                        raise RelayError("Waiting for both viewer VMs to confirm receipt.")
                    self.router.check_devices()
                    self.router.change(True)
                # Both labels from a single scenario-6 command share one operator decision.
                chosen = next(e for e in snap["events"] if e["id"] == event_id)
                batch = chosen.get("runId")
                handled = [
                    e["id"]
                    for e in snap["events"]
                    if e["id"] == event_id or (batch is not None and e.get("runId") == batch)
                ]
            audit = {
                "id": secrets.token_hex(12),
                "ts": snap["routerTime"],
                "source": "operator",
                "src": TEST,
                "dst": CAMERA,
                "tier": 3,
                "action": operation,
                "scenario": None,
                "label": {"block": "Manual block", "release": "Manual release", "dismiss": "Keep streaming"}[
                    operation
                ],
                "eventId": event_id,
            }
            self.router.append({"kind": "decision", "event": audit, "handled": handled})
            self.refresh()
        return {
            "message": {
                "block": "OpenWrt confirmed the temporary block.",
                "release": "OpenWrt confirmed release.",
                "dismiss": "Kept streaming.",
            }[operation]
        }


class OperatorHandler(Handler):
    def do_GET(self):
        if not self.local():
            return self.reply(403, {"error": "Use the local operator URL."})
        route = urlsplit(self.path).path
        if route in ("/", "/nids-presentation.html"):
            try:
                return self.reply(200, DECK.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                return self.reply(404, {"error": "Presentation not found."})
        if route == "/api/operator":
            return self.reply(200, self.server.monitor.state())
        if route == "/api/verdicts":
            try:
                raw=self.server.monitor.router.call("tail -n 80 /tmp/nids/live-verdicts.jsonl")
                rows=[json.loads(x) for x in raw.splitlines() if x.strip()]
                return self.reply(200, {"source":"actual VM live packets", "runtime":"OpenWrt native C", "response_mode":"observe", "verdicts":rows})
            except (RelayError, ValueError):
                return self.reply(503, {"error":"Native live verdict feed unavailable"})
        if route == "/events.jsonl":
            state = self.server.monitor.state()
            if not state["fresh"]:
                return self.reply(503, {"error": state["error"]})
            raw = "".join(
                json.dumps(e, ensure_ascii=False) + "\n" for e in state["events"] if e["source"] == "router"
            )
            return self.reply(
                200,
                raw.encode(),
                "application/x-ndjson; charset=utf-8",
                (("X-NIDS-Event-Source", "router"), ("X-Router-Time", str(state["routerTime"]))),
            )
        return self.reply(404, {"error": "Unknown resource."})

    def do_POST(self):
        operator = self.server.monitor
        if (
            not self.local()
            or self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
            or not secrets.compare_digest(
                self.headers.get("X-NIDS-Token", "").encode(), operator.token.encode()
            )
        ):
            return self.reply(403, {"ok": False, "error": "Open the local operator console and refresh."})
        keys = {
            "/api/scenario": {"scenario"},
            "/api/probe": {"probe"},
            "/api/block": {"eventId"},
            "/api/dismiss": {"eventId"},
            "/api/release": set(),
        }
        if self.path not in keys:
            return self.reply(404, {"ok": False, "error": "Unknown operation."})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"ok": False, "error": "Expected a JSON object."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 512:
                raise ValueError
            args = json.loads(self.rfile.read(size))
            if not isinstance(args, dict):
                raise ValueError
            allowed_fields = [keys[self.path]]
            if self.path == "/api/scenario":
                allowed_fields.append({"scenario", "requestId"})
            if set(args) not in allowed_fields:
                raise ValueError
            if "eventId" in args and (
                not isinstance(args["eventId"], str) or not re.fullmatch("[a-f0-9]{24}", args["eventId"])
            ):
                raise ValueError
            result = (
                operator.probe(args["probe"]) if self.path == "/api/probe" else
                operator.run(args["scenario"], args.get("requestId")) if self.path == "/api/scenario"
                else operator.decide(self.path.rsplit("/", 1)[-1], args.get("eventId"))
            )
        except (ValueError, TypeError, UnicodeDecodeError):
            return self.reply(400, {"ok": False, "error": "Invalid scenario or operation fields."})
        except RelayError as exc:
            return self.reply(409, {"ok": False, "error": str(exc)})
        self.reply(200, dict(result, ok=True))


def serve_lab(server, config):
    # The lab removes its private configuration only on explicit shutdown.
    server.timeout = 0.75
    while config.is_file():
        server.handle_request()


def main():
    from lab.scenario_probe import evaluate

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-config", type=Path, required=True, help="Local four-VM lab SSH configuration")
    parser.add_argument("--port", type=port_arg, default=8765)
    args = parser.parse_args()
    config = args.ssh_config.resolve(strict=True)
    router = LabRouter(config)
    with http.server.ThreadingHTTPServer(("127.0.0.1", args.port), OperatorHandler) as server:
        router.prepare()
        monitor = Operator(router, lambda role: read_viewer(config, role), lambda n: evaluate(n, config))
        server.monitor = monitor
        monitor.refresh()
        worker = threading.Thread(target=monitor.poll, daemon=True)
        worker.start()
        print(f"Open http://127.0.0.1:{args.port}/nids-presentation.html?mode=live#slide-6", flush=True)
        try:
            serve_lab(server, config)
        finally:
            monitor.closed.set()
            worker.join()
            monitor.pool.shutdown()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, RelayError) as error:
        sys.exit(str(error))
